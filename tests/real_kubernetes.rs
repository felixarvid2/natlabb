//! Riktigt test av ett Kubernetes-kluster (k3s) i Docker eller Podman. Körs bara
//! med `NATLABB_REAL=1` som root. Hoppas över om ingen motor fungerar eller om
//! avbilderna inte går att hämta. `NATLABB_K8S_WAIT` ändrar väntetiden i
//! sekunder (förval 600), t.ex. för en långsam, emulerad maskin.

mod common;

use common::*;
use natlabb::backend::{ApplyMode, NetworkBackend};
use natlabb::k8s::{self, Expose, K8sNode, Role, Status};
use natlabb::model::{Engine, NodeKind, Topology};
use natlabb::plan::{self, PlanOptions};
use std::time::{Duration, Instant};

const CLUSTER: &str = "itk";
const NODES: [&str; 3] = ["itk-s", "itk-a1", "itk-a2"];
/// Datorns inställningar som kubelet vill ändra: de ska stå kvar orörda.
const HOST_SYSCTL: [&str; 5] = [
    "/proc/sys/vm/overcommit_memory",
    "/proc/sys/vm/panic_on_oom",
    "/proc/sys/kernel/panic",
    "/proc/sys/kernel/panic_on_oops",
    "/proc/sys/kernel/keys/root_maxkeys",
];

fn images() -> Vec<String> {
    let v = &k8s::VERSIONS[0];
    [v.k3s, v.pause, v.coredns, "docker.io/library/nginx:alpine"]
        .map(String::from)
        .to_vec()
}

fn usable(e: Engine) -> bool {
    let p = e.program();
    if !run(&[p, "info"]).ok {
        eprintln!("SKIPPAR {p}: finns inte eller har ingen demon som svarar");
        return false;
    }
    for image in images() {
        if run(&[p, "image", "inspect", &image]).ok {
            continue;
        }
        let o = run(&["timeout", "600", p, "pull", &image]);
        if !o.ok {
            eprintln!("SKIPPAR {p}: kan inte hämta {image}: {}", o.text().trim());
            return false;
        }
    }
    true
}

fn lab(e: Engine) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "itksw");
    let r = node(&mut t, NodeKind::Router, "itkr");
    let pc = node(&mut t, NodeKind::Pc, "itkpc");
    cable(&mut t, (sw, "itk-r", None), (r, "eth0", Some("10.77.60.1/24")));
    cable(
        &mut t,
        (r, "eth1", Some("10.77.61.1/24")),
        (pc, "eth0", Some("10.77.61.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.77.61.1".into();
    for (i, name) in NODES.iter().enumerate() {
        let n = node(&mut t, NodeKind::Container, name);
        cable(
            &mut t,
            (sw, &format!("itk-{}", i + 1), None),
            (n, "eth0", Some(&format!("10.77.60.{}/24", 11 + i))),
        );
        let node = t.node_mut(n).unwrap();
        node.ns.gateway = "10.77.60.1".into();
        node.container.engine = e;
        node.container.image = k8s::VERSIONS[0].k3s.into();
        node.container.k8s = Some(K8sNode {
            cluster: CLUSTER.into(),
            role: if i == 0 { Role::Server } else { Role::Agent },
        });
    }
    k8s::cluster_mut(&mut t, CLUSTER).apps = vec![k8s::App {
        name: "web".into(),
        image: "nginx:alpine".into(),
        replicas: 2,
        port: 80,
        expose: Expose::NodePort,
        node_port: 30080,
        ..Default::default()
    }];
    t
}

fn status(t: &Topology) -> Result<Status, String> {
    k8s::read_status(t, CLUSTER, &|argv| {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        natlabb::exec::Output {
            code: Some(i32::from(!o.ok)),
            stdout: o.stdout,
            stderr: o.stderr,
        }
    })
}

/// Noderna som kör en app-podd, när `count` poddar kör och alla tre noder är redo.
fn placement(s: &Status, count: usize) -> Option<Vec<String>> {
    let ready = s.nodes.iter().filter(|n| n.ready).count();
    let on: Vec<String> = s
        .pods
        .iter()
        .filter(|p| p.namespace == "default" && p.status == "Running")
        .map(|p| p.node.clone())
        .collect();
    (ready == NODES.len() && on.len() == count).then_some(on)
}

fn wait_for(t: &Topology, count: usize, limit: Duration) -> Vec<String> {
    let start = Instant::now();
    loop {
        let s = status(t);
        if let Ok(s) = &s
            && let Some(on) = placement(s, count)
        {
            eprintln!("{count} poddar kör efter {} s", start.elapsed().as_secs());
            return on;
        }
        if start.elapsed() > limit {
            for n in NODES {
                let o = run(&["timeout", "30", e_of(t), "logs", "--tail", "40", n]);
                eprintln!("--- {n}:\n{}", o.text());
            }
            panic!("klustret blev inte klart inom {} s: {s:?}", limit.as_secs());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn e_of(t: &Topology) -> &'static str {
    t.nodes
        .iter()
        .find(|n| k8s::of(n).is_some())
        .map_or("podman", |n| n.container.engine.program())
}

/// Tar bort containrar och data när testet slutar, även om det panikar.
struct Cleanup(Engine);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for n in NODES {
            let _ = run(&[self.0.program(), "rm", "-f", n]);
        }
        let _ = std::fs::remove_dir_all(k8s::image_dir(CLUSTER));
    }
}

fn started(e: Engine, name: &str) -> String {
    run(&[e.program(), "inspect", "-f", "{{.State.StartedAt}}", name])
        .stdout
        .trim()
        .to_string()
}

fn fetch(url: &str) -> Out {
    ns("itkpc", &["curl", "-sS", "-m", "10", url])
}

#[test]
fn kluster_med_tre_noder() {
    if !real("kubernetes") {
        return;
    }
    let Some(e) = [Engine::Docker, Engine::Podman].into_iter().find(|e| usable(*e)) else {
        return;
    };
    let limit = Duration::from_secs(
        std::env::var("NATLABB_K8S_WAIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600),
    );
    let sysctl = || HOST_SYSCTL.map(|f| std::fs::read_to_string(f).unwrap_or_default());
    let before = sysctl();

    let t = lab(e);
    let state = StateDir::new("itk");
    let _clean = Cleanup(e);
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let problems = natlabb::validate::validate(&t);
    assert!(!natlabb::validate::has_errors(&problems), "{problems:?}");
    let opts = PlanOptions::detect(None).with_lab("itk");
    let mut b = state.backend("itk");
    let start = Instant::now();
    let r = b.apply(&plan::build_plan(&t, &opts), ApplyMode::StopAndRollback);
    assert!(r.ok, "bygget misslyckades:\n{}", r.report());
    eprintln!("bygget tog {} s", start.elapsed().as_secs());

    let on = wait_for(&t, 2, limit);
    assert_ne!(on[0], on[1], "replikerna ska ligga på olika noder");
    eprintln!("klart efter {} s", start.elapsed().as_secs());
    for n in NODES {
        let o = run(&[
            "timeout",
            "30",
            e.program(),
            "stats",
            "--no-stream",
            "--format",
            "{{.MemUsage}}",
            n,
        ]);
        eprintln!("minne {n}: {}", o.stdout.trim());
    }
    let o = run(&["du", "-sh", "/var/lib/natlabb/k8s"]);
    eprintln!("disk: {}", o.stdout.trim());
    assert_eq!(sysctl(), before, "datorns sysctl ändrades");

    // NodePort på varje nod, från en dator bakom routern.
    for ip in ["10.77.60.11", "10.77.60.12"] {
        let url = format!("http://{ip}:30080/");
        let ok = (0..30).any(|_| {
            let o = fetch(&url);
            if !o.stdout.contains("Welcome to nginx") {
                std::thread::sleep(Duration::from_secs(2));
            }
            o.stdout.contains("Welcome to nginx")
        });
        assert!(ok, "{url}: {}", fetch(&url).text());
    }

    // Skala med en diff: noderna startas inte om.
    let was: Vec<String> = NODES.iter().map(|n| started(e, n)).collect();
    let mut bigger = t.clone();
    k8s::cluster_mut(&mut bigger, CLUSTER).apps[0].replicas = 3;
    guard.topos_register(&bigger);
    let r = b.apply(&plan::diff_plan(&t, &bigger, &opts), ApplyMode::StopAndRollback);
    assert!(r.ok, "diffen misslyckades:\n{}", r.report());
    wait_for(&bigger, 3, limit);
    let now: Vec<String> = NODES.iter().map(|n| started(e, n)).collect();
    assert_eq!(was, now, "noderna startades om");

    let td = b.teardown(&bigger, false);
    assert!(td.ok, "{}", td.report());
    for n in NODES {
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
    assert!(link_gone("itksw"));
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !mounts.contains("/var/lib/natlabb/k8s/noder/"),
        "monteringar kvar: {mounts}"
    );
    assert_eq!(sysctl(), before, "datorns sysctl ändrades");
}
