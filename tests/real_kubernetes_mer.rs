//! Riktiga test av mer Kubernetes: Ingress, NetworkPolicy och volym i ett
//! kluster med en server, och tre servrar med etcd. Körs bara med
//! `NATLABB_REAL=1` som root. Hoppas över om ingen motor fungerar eller om
//! avbilderna inte går att hämta. `NATLABB_K8S_WAIT` ändrar väntetiden i
//! sekunder (förval 600), t.ex. för en långsam, emulerad maskin.

mod common;

use common::*;
use natlabb::backend::{ApplyMode, NetworkBackend};
use natlabb::k8s::{self, Access, App, K8sNode, Role, Status, Volume};
use natlabb::model::{Engine, NodeKind, Topology};
use natlabb::plan::{self, PlanOptions};
use std::time::{Duration, Instant};

fn limit() -> Duration {
    Duration::from_secs(
        std::env::var("NATLABB_K8S_WAIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600),
    )
}

fn usable(e: Engine, images: &[String]) -> bool {
    let p = e.program();
    if !run(&[p, "info"]).ok {
        eprintln!("SKIPPAR {p}: finns inte eller har ingen demon som svarar");
        return false;
    }
    for image in images {
        if run(&[p, "image", "inspect", image]).ok {
            continue;
        }
        let o = run(&["timeout", "600", p, "pull", image]);
        if !o.ok {
            eprintln!("SKIPPAR {p}: kan inte hämta {image}: {}", o.text().trim());
            return false;
        }
    }
    true
}

/// Motorn att testa med, när den har allt klustret behöver.
fn engine(cluster: &k8s::Cluster) -> Option<Engine> {
    let mut images = k8s::cluster_images(cluster);
    images.push(k8s::VERSIONS[0].k3s.into());
    [Engine::Docker, Engine::Podman]
        .into_iter()
        .find(|e| usable(*e, &images))
}

/// Noderna på en switch, en router och en dator utanför klustret. Namnen får
/// `prefix`; noderna får adresserna `10.77.{net}.11` och uppåt.
fn lab(e: Engine, cluster: &k8s::Cluster, prefix: &str, net: u8, roles: &[Role]) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{prefix}sw"));
    let r = node(&mut t, NodeKind::Router, &format!("{prefix}r"));
    let pc = node(&mut t, NodeKind::Pc, &format!("{prefix}pc"));
    let gw = format!("10.77.{net}.1");
    cable(
        &mut t,
        (sw, &format!("{prefix}-r"), None),
        (r, "eth0", Some(&format!("{gw}/24"))),
    );
    let out = net + 1;
    cable(
        &mut t,
        (r, "eth1", Some(&format!("10.77.{out}.1/24"))),
        (pc, "eth0", Some(&format!("10.77.{out}.10/24"))),
    );
    t.node_mut(pc).unwrap().ns.gateway = format!("10.77.{out}.1");
    for (i, role) in roles.iter().enumerate() {
        let n = node(&mut t, NodeKind::Container, &format!("{prefix}{}", i + 1));
        cable(
            &mut t,
            (sw, &format!("{prefix}-{}", i + 1), None),
            (n, "eth0", Some(&format!("10.77.{net}.{}/24", 11 + i))),
        );
        let node = t.node_mut(n).unwrap();
        node.ns.gateway = gw.clone();
        node.container.engine = e;
        node.container.image = k8s::VERSIONS[0].k3s.into();
        node.container.k8s = Some(K8sNode {
            cluster: cluster.name.clone(),
            role: *role,
        });
    }
    t.clusters = vec![cluster.clone()];
    t
}

fn output(argv: Vec<String>) -> natlabb::exec::Output {
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    natlabb::exec::Output {
        code: Some(i32::from(!o.ok)),
        stdout: o.stdout,
        stderr: o.stderr,
    }
}

/// `kubectl` i noden `server`.
fn kubectl(e: Engine, server: &str, args: &[&str]) -> Out {
    let mut a = vec![
        "timeout",
        "120",
        e.program(),
        "exec",
        server,
        "kubectl",
        "--request-timeout=30s",
    ];
    a.extend(args);
    run(&a)
}

/// Väntar tills `ready` ger ett värde; vid tidsgränsen skrivs nodernas loggar.
fn until<T>(what: &str, e: Engine, nodes: &[String], mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = ready() {
            eprintln!("{what}: efter {} s", start.elapsed().as_secs());
            return v;
        }
        if start.elapsed() > limit() {
            for n in nodes {
                let o = run(&["timeout", "30", e.program(), "logs", "--tail", "40", n]);
                eprintln!("--- {n}:\n{}", o.text());
            }
            let o = kubectl(e, &nodes[nodes.len() - 1], &["get", "pods,events", "-A"]);
            eprintln!("{}", o.text());
            panic!("{what}: inte inom {} s", limit().as_secs());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn status(t: &Topology, cluster: &str) -> Option<Status> {
    k8s::read_status(t, cluster, &output).ok()
}

/// Tar bort containrar och sparade avbilder när testet slutar, även vid panik.
struct Cleanup(Engine, Vec<String>, String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for n in &self.1 {
            let _ = run(&[self.0.program(), "rm", "-f", n]);
            let _ = std::fs::remove_dir_all(k8s::data_dir(n));
        }
        let _ = std::fs::remove_dir_all(k8s::image_dir(&self.2));
    }
}

fn gone(e: Engine, nodes: &[String], sw: &str) {
    for n in nodes {
        assert!(
            !run(&[e.program(), "inspect", "--type", "container", n]).ok,
            "{n} finns kvar"
        );
        assert!(!netns_exists(n), "namnrymd {n} blev kvar");
        assert!(
            !std::path::Path::new(&k8s::data_dir(n)).exists(),
            "data för {n} blev kvar"
        );
    }
    assert!(link_gone(sw));
}

#[test]
fn ingress_regler_och_volym() {
    if !real("kubernetes") {
        return;
    }
    let app = |name: &str| App {
        name: name.into(),
        image: "nginx:alpine".into(),
        replicas: 1,
        port: 80,
        ..App::default()
    };
    let mut cluster = k8s::Cluster::named("imk");
    cluster.apps = vec![
        App {
            host: "web.lab".into(),
            ..app("web")
        },
        App {
            access: Access::Apps,
            allowed_from: vec!["web".into()],
            volume: Some(Volume {
                size_mb: 50,
                path: "/data".into(),
            }),
            ..app("db")
        },
        app("gast"),
    ];
    let Some(e) = engine(&cluster) else { return };
    let t = lab(e, &cluster, "imk", 70, &[Role::Server]);
    let nodes = vec!["imk1".to_string()];
    let state = StateDir::new("imk");
    let _clean = Cleanup(e, nodes.clone(), "imk".into());
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let problems = natlabb::validate::validate(&t);
    assert!(!natlabb::validate::has_errors(&problems), "{problems:?}");
    let opts = PlanOptions::detect(None).with_lab("imk");
    let mut b = state.backend("imk");
    let start = Instant::now();
    let r = b.apply(&plan::build_plan(&t, &opts), ApplyMode::StopAndRollback);
    assert!(r.ok, "bygget misslyckades:\n{}", r.report());
    eprintln!("bygget tog {} s", start.elapsed().as_secs());

    // Ingressen: port 80 med värdnamnet, från datorn utanför.
    let fetch = |host: &str| {
        ns(
            "imkpc",
            &[
                "curl",
                "-sS",
                "-m",
                "10",
                "-H",
                &format!("Host: {host}"),
                "http://10.77.70.11/",
            ],
        )
    };
    until("Ingressen svarar", e, &nodes, || {
        fetch("web.lab")
            .stdout
            .contains("Welcome to nginx")
            .then_some(())
    });
    let other = fetch("annan.lab");
    assert!(!other.stdout.contains("Welcome to nginx"), "{}", other.text());

    // Reglerna, med riktiga försök. Policykontrollen kan behöva en stund.
    let probe = |from: &str| k8s::probe(&t, "imk", from, "db", &output);
    until("web når db", e, &nodes, || {
        probe("web").ok().filter(|p| p.reached)
    });
    let denied = until("gast nekas", e, &nodes, || {
        probe("gast").ok().filter(|p| !p.reached)
    });
    assert!(!denied.allowed, "{denied:?}");
    let allowed = probe("web").unwrap();
    assert!(allowed.reached && allowed.allowed, "{allowed:?}");
    // Den öppna appen nås av alla.
    let open = k8s::probe(&t, "imk", "gast", "web", &output).unwrap();
    assert!(open.reached && open.allowed, "{open:?}");

    // Volymen: en fil finns kvar när podden tas bort och startas om.
    let o = kubectl(
        e,
        "imk1",
        &["exec", "deploy/db", "--", "sh", "-c", "echo kvar > /data/fil"],
    );
    assert!(o.ok, "{}", o.text());
    let pod = |s: Status| {
        s.pods
            .into_iter()
            .find(|p| p.app == "db" && p.ready && p.status == "Running")
            .map(|p| p.name)
    };
    let old = status(&t, "imk").and_then(pod).expect("db-podden kör");
    let o = kubectl(e, "imk1", &["delete", "pod", &old, "--wait=true"]);
    assert!(o.ok, "{}", o.text());
    until("ny db-podd", e, &nodes, || {
        status(&t, "imk").and_then(pod).filter(|p| *p != old)
    });
    let o = kubectl(e, "imk1", &["exec", "deploy/db", "--", "cat", "/data/fil"]);
    assert_eq!(o.stdout.trim(), "kvar", "{}", o.text());

    let td = b.teardown(&t, false);
    assert!(td.ok, "{}", td.report());
    gone(e, &nodes, "imksw");
}

#[test]
fn tre_servrar_klarar_att_en_stannar() {
    if !real("kubernetes") {
        return;
    }
    let cluster = k8s::Cluster::named("imh");
    let Some(e) = engine(&cluster) else { return };
    let t = lab(e, &cluster, "imh", 72, &[Role::Server; 3]);
    let nodes: Vec<String> = (1..=3).map(|i| format!("imh{i}")).collect();
    let state = StateDir::new("imh");
    let _clean = Cleanup(e, nodes.clone(), "imh".into());
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let problems = natlabb::validate::validate(&t);
    assert!(!natlabb::validate::has_errors(&problems), "{problems:?}");
    let opts = PlanOptions::detect(None).with_lab("imh");
    let mut b = state.backend("imh");
    let r = b.apply(&plan::build_plan(&t, &opts), ApplyMode::StopAndRollback);
    assert!(r.ok, "bygget misslyckades:\n{}", r.report());

    let all = until("tre servrar redo", e, &nodes, || {
        status(&t, "imh").filter(|s| s.quorum.ready == 3)
    });
    assert!(all.quorum.ok && all.quorum.servers == 3, "{:?}", all.quorum);

    // Den första servern stannar: API:t svarar fortfarande på de andra.
    let o = run(&[e.program(), "stop", "-t", "5", "imh1"]);
    assert!(o.ok, "{}", o.text());
    let left = until("två av tre servrar", e, &nodes, || {
        status(&t, "imh").filter(|s| s.quorum.ready == 2)
    });
    assert!(left.quorum.ok, "{:?}", left.quorum);
    // Det går fortfarande att skriva i klustret (etcd har kvorum).
    until("en ändring går igenom", e, &nodes, || {
        kubectl(e, "imh2", &["create", "configmap", "prov"])
            .ok
            .then_some(())
    });

    let td = b.teardown(&t, false);
    assert!(td.ok, "{}", td.report());
    gone(e, &nodes, "imhsw");
}
