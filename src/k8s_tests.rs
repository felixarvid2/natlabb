use super::*;
use crate::allow;
use crate::model::Appliance;
use crate::plan::{self, PlanOptions};

/// En server, en agent och en switch.
fn lab() -> Topology {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    for (i, pos) in [(1u8, [100.0, 0.0]), (2, [200.0, 0.0])] {
        let id = t.add_appliance(Appliance::Kubernetes, pos);
        t.add_link(sw, id);
        let n = t.node_mut(id).unwrap();
        n.ns.gateway = "10.9.0.254".into();
        let l = t.links.last_mut().unwrap();
        l.b.iface.addrs = vec![format!("10.9.0.{i}/24")];
    }
    cluster_mut(&mut t, DEFAULT_CLUSTER).apps = vec![App {
        name: "web".into(),
        image: "nginx:alpine".into(),
        replicas: 2,
        port: 80,
        expose: Expose::NodePort,
        node_port: 0,
    }];
    t
}

fn argvs(p: &plan::Plan) -> Vec<Vec<String>> {
    p.cmds().map(|c| c.argv.clone()).collect()
}

fn allowed(argv: &[String]) -> bool {
    allow::check(argv).is_ok()
}

#[test]
fn forsta_noden_blir_server_och_resten_agenter() {
    let t = lab();
    let roles: Vec<Role> = t.nodes.iter().filter_map(of).map(|k| k.role).collect();
    assert_eq!(roles, [Role::Server, Role::Agent]);
    assert_eq!(cluster_names(&t), [DEFAULT_CLUSTER]);
    assert_eq!(server(&t, DEFAULT_CLUSTER).unwrap().name, "k8s1");
}

#[test]
fn avbildsnamn_skrivs_ut_fullt() {
    for (short, full) in [
        ("nginx", "docker.io/library/nginx:latest"),
        ("nginx:alpine", "docker.io/library/nginx:alpine"),
        ("traefik/whoami", "docker.io/traefik/whoami:latest"),
        ("ghcr.io/a/b:1", "ghcr.io/a/b:1"),
        ("localhost:5000/a", "localhost:5000/a:latest"),
    ] {
        assert_eq!(full_image(short).as_deref(), Some(full));
    }
    for bad in ["", "-x", "a b", "a@sha256:00"] {
        assert_eq!(full_image(bad), None, "{bad}");
    }
}

#[test]
fn lagringsdrivrutinen_foljer_filsystemet() {
    assert_eq!(snapshotter("/dev/a / ext4 rw 0 0\n"), "overlayfs");
    assert_eq!(snapshotter("overlay / overlay rw 0 0\n"), "native");
    assert_eq!(
        snapshotter("overlay / overlay rw 0 0\ntmpfs /var/lib/natlabb tmpfs rw 0 0\n"),
        "overlayfs"
    );
}

#[test]
fn gamla_labbfiler_far_inga_nya_falt() {
    let mut t = Topology::default();
    t.add_node(NodeKind::Container, [0.0, 0.0]);
    let s = serde_json::to_string(&t).unwrap();
    assert!(!s.contains("k8s") && !s.contains("clusters"), "{s}");
}

#[test]
fn bygget_hamtar_avbilder_startar_noderna_och_apparna() {
    let t = lab();
    let p = plan::build_plan(&t, &PlanOptions::detect(None));
    let cmds = argvs(&p);
    let runs: Vec<_> = cmds.iter().filter(|a| is_privileged_run(a)).collect();
    assert_eq!(runs.len(), 2);
    for r in &runs {
        let spec = RunSpec::parse(r).expect("formen ska kunna tolkas tillbaka");
        assert_eq!(spec.image, VERSIONS[0].k3s);
        assert!(allowed(r), "{r:?}");
    }
    assert!(runs[0].contains(&"server".to_string()));
    assert!(
        runs[1].contains(&"--server=https://10.9.0.1:6443".to_string()),
        "{:?}",
        runs[1]
    );
    for name in [IMAGES_NAME, APPLY_NAME, CLEAN_NAME] {
        assert!(cmds.iter().any(|a| a.iter().any(|x| x == name)), "{name}");
    }
    for a in &cmds {
        assert!(allowed(a), "{a:?}");
    }
    // Ingen vanlig `run` för Kubernetes-noderna, och token syns inte.
    assert!(!cmds.iter().any(|a| a.contains(&"--cap-add".to_string())));
    let shown = p.cmds().map(|c| plan::cmd_line(&c.argv)).collect::<Vec<_>>();
    assert!(!shown.join("\n").contains("natlabb-kluster "), "token syns");
    assert!(shown.iter().any(|l| l.contains("--token=<dolt>")));
    // Varje körning har ett ångra-kommando.
    for c in p.cmds().filter(|c| is_privileged_run(&c.argv)) {
        assert!(c.undo.is_some());
    }
}

#[test]
fn privilegierad_run_nekas_i_andra_former() {
    let t = lab();
    let p = plan::build_plan(&t, &PlanOptions::detect(None));
    let run = argvs(&p).into_iter().find(|a| is_privileged_run(a)).unwrap();
    let change = |f: &dyn Fn(&mut Vec<String>)| {
        let mut a = run.clone();
        f(&mut a);
        a
    };
    let bad = [
        // Annan avbild, annan volym, extra flagga, annat skript, annat k3s-argument.
        change(&|a| a[24] = "docker.io/library/alpine:latest".into()),
        change(&|a| a[19] = "/:/var/lib/rancher/k3s".into()),
        change(&|a| a[19] = "/var/lib/natlabb/k8s/noder/../..:/var/lib/rancher/k3s".into()),
        change(&|a| a.insert(3, "--pid=host".into())),
        change(&|a| a[26] = "sh".into()),
        change(&|a| a.push("--kubelet-arg=x=y".into())),
    ];
    for b in bad {
        assert!(!allowed(&b), "{b:?}");
    }
    // Utan skriptet faller den på den vanliga regeln, som nekar --privileged.
    let plain: Vec<String> = [
        "docker",
        "run",
        "-d",
        "--name",
        "x",
        "--network",
        "none",
        "--label",
        "natlabb=a",
        "--privileged",
        "alpine",
    ]
    .map(String::from)
    .to_vec();
    assert!(!allowed(&plain));
}

#[test]
fn kubectl_bara_lasande() {
    let ok = |args: &[&str]| {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        allowed(&kubectl_argv(Engine::Podman, "k8s1", &a))
    };
    assert!(ok(&["get", "pods", "-A", "-o", "wide"]));
    assert!(ok(&["logs", "web-1", "--tail=10"]));
    for bad in [
        &["delete", "pod", "x"][..],
        &["apply", "-f", "-"],
        &["get", "pods", "--server=https://x"],
        &["get", "pods", "--kubeconfig=/x"],
        &["get", "--raw", "/"],
        &["get", "-f", "/etc/shadow"],
    ] {
        assert!(!ok(bad), "{bad:?}");
    }
}

#[test]
fn manifestet_kan_bara_vara_natlabbs() {
    let t = lab();
    let m = manifest(&cluster(&t, DEFAULT_CLUSTER));
    assert!(manifest_ok(&m), "{m}");
    assert!(m.contains("\"nodePort\":30080"));
    assert!(m.contains("docker.io/library/nginx:alpine"));
    assert!(m.contains("\"imagePullPolicy\":\"Never\""));
    assert!(!m.contains("privileged"));
    let evil = m.replace(
        "\"imagePullPolicy\":\"Never\"",
        "\"imagePullPolicy\":\"Never\",\"securityContext\":{\"privileged\":true}",
    );
    assert!(!manifest_ok(&evil));
    assert!(!manifest_ok("{}"));
    // Utan appar finns ConfigMap kvar, så att prune kan ta bort den sista.
    assert!(manifest_ok(&manifest(&Cluster::named("x"))));
}

#[test]
fn appandring_startar_inte_om_noderna() {
    let t = lab();
    let mut t2 = t.clone();
    let apps = &mut cluster_mut(&mut t2, DEFAULT_CLUSTER).apps;
    apps[0].replicas = 3;
    let p = plan::diff_plan(&t, &t2, &PlanOptions::detect(None));
    let cmds = argvs(&p);
    assert!(!cmds.iter().any(|a| is_privileged_run(a)), "{cmds:?}");
    assert!(cmds.iter().any(|a| a.iter().any(|x| x == APPLY_NAME)));
    assert!(cmds.iter().any(|a| a.iter().any(|x| x == IMPORT_NAME)));
    assert!(
        !cmds
            .iter()
            .any(|a| a.iter().any(|x| x == crate::container::RM_NAME))
    );
    for a in &cmds {
        assert!(allowed(a), "{a:?}");
    }
    // Inget att göra när inget ändrats.
    assert!(
        plan::diff_plan(&t, &t, &PlanOptions::detect(None))
            .cmds()
            .next()
            .is_none()
    );
}

#[test]
fn ny_agent_startar_bara_den() {
    let t = lab();
    let mut t2 = t.clone();
    let sw = t2.nodes[0].id;
    let id = t2.add_appliance(Appliance::Kubernetes, [300.0, 0.0]);
    t2.add_link(sw, id);
    t2.links.last_mut().unwrap().b.iface.addrs = vec!["10.9.0.3/24".into()];
    t2.node_mut(id).unwrap().ns.gateway = "10.9.0.254".into();
    let cmds = argvs(&plan::diff_plan(&t, &t2, &PlanOptions::detect(None)));
    let runs: Vec<_> = cmds.iter().filter(|a| is_privileged_run(a)).collect();
    assert_eq!(runs.len(), 1, "{cmds:?}");
    assert!(runs[0].contains(&"agent".to_string()));
    // Byter servern adress byggs hela klustret om.
    let mut t3 = t.clone();
    t3.links[0].b.iface.addrs = vec!["10.9.0.9/24".into()];
    let cmds = argvs(&plan::diff_plan(&t, &t3, &PlanOptions::detect(None)));
    assert_eq!(cmds.iter().filter(|a| is_privileged_run(a)).count(), 2);
}

#[test]
fn rivningen_tar_bort_containrar_och_data() {
    let t = lab();
    let cmds = argvs(&plan::teardown_plan(&t));
    let n = |name: &str| cmds.iter().filter(|a| a.iter().any(|x| x == name)).count();
    assert_eq!(n(crate::container::RM_NAME), 2);
    assert_eq!(n(CLEAN_NAME), 2);
    for a in &cmds {
        assert!(allowed(a), "{a:?}");
    }
}

#[test]
fn forhandsgranskningen_varnar_for_full_tillgang() {
    let t = lab();
    let p = crate::preview::preview(None, &t, &PlanOptions::detect(None), None, None);
    assert!(p.needs_confirmation);
    assert!(
        p.risks
            .iter()
            .any(|r| r.level == crate::preview::RiskLevel::Danger && r.text == PRIVILEGED_WARNING)
    );
    // En ändring av apparna startar ingen nod och varnar inte igen.
    let mut t2 = t.clone();
    cluster_mut(&mut t2, DEFAULT_CLUSTER).apps[0].replicas = 1;
    let p = crate::preview::preview(Some(&t), &t2, &PlanOptions::detect(None), None, None);
    assert!(p.risks.iter().all(|r| r.text != PRIVILEGED_WARNING));
}

fn errors(t: &Topology) -> Vec<String> {
    problems(t, "MemAvailable: 100000000 kB\n")
        .into_iter()
        .filter(|p| p.0)
        .map(|p| p.2)
        .collect()
}

#[test]
fn kontrollen_hittar_felen() {
    let t = lab();
    assert_eq!(errors(&t), Vec::<String>::new());
    let has = |t: &Topology, part: &str| {
        let e = errors(t);
        assert!(e.iter().any(|m| m.contains(part)), "{part}: {e:?}");
    };
    let mut x = t.clone();
    x.nodes[1].container.k8s.as_mut().unwrap().role = Role::Agent;
    has(&x, "ingen server");
    let mut x = t.clone();
    x.nodes[2].container.k8s.as_mut().unwrap().role = Role::Server;
    has(&x, "flera servrar");
    let mut x = t.clone();
    x.nodes[1].ns.gateway.clear();
    has(&x, "gateway");
    let mut x = t.clone();
    cluster_mut(&mut x, DEFAULT_CLUSTER).pod_cidr = "10.9.0.0/16".into();
    has(&x, "krockar");
    let mut x = t.clone();
    x.links.remove(1);
    has(&x, "kabel");
    let mut x = t.clone();
    cluster_mut(&mut x, DEFAULT_CLUSTER).apps[0].name = "Web".into();
    has(&x, "ogiltig");
    // Lite minne: en varning, inget fel.
    let w = problems(&t, "MemAvailable: 1000 kB\n");
    assert!(w.iter().any(|p| !p.0 && p.2.contains("minne")));
}

#[test]
fn status_tolkas() {
    let objects = r#"{"items":[
      {"kind":"Node","metadata":{"name":"k8s1","labels":{"node-role.kubernetes.io/control-plane":"true"}},
       "spec":{"podCIDR":"10.42.0.0/24"},
       "status":{"conditions":[{"type":"Ready","status":"True"}],"addresses":[{"type":"InternalIP","address":"10.9.0.1"}]}},
      {"kind":"Pod","metadata":{"name":"web-1","namespace":"default","labels":{"app":"web"}},
       "spec":{"nodeName":"k8s1"},"status":{"phase":"Running","podIP":"10.42.0.5",
       "containerStatuses":[{"ready":true,"restartCount":2,"state":{"running":{}}}]}},
      {"kind":"Pod","metadata":{"name":"x","namespace":"default"},"spec":{},
       "status":{"phase":"Pending","containerStatuses":[{"ready":false,"state":{"waiting":{"reason":"ErrImageNeverPull"}}}]}},
      {"kind":"Service","metadata":{"name":"web","namespace":"default"},
       "spec":{"clusterIP":"10.43.1.1","ports":[{"port":80,"nodePort":30080}]}}]}"#;
    let events = r#"{"items":[{"type":"Warning","reason":"ErrImageNeverPull","message":"m","involvedObject":{"name":"x"}},
      {"type":"Normal","reason":"Started","involvedObject":{"name":"y"}}]}"#;
    let s = parse_status(objects, events);
    assert_eq!(s.nodes[0].role, "server");
    assert!(s.nodes[0].ready);
    assert_eq!(s.pods_on("k8s1"), 1);
    assert_eq!(s.pods[0].restarts, 2);
    assert_eq!(s.pods[1].status, "Avbilden finns inte i labbet");
    assert_eq!(s.services[0].node_port, 30080);
    assert_eq!(s.problems.len(), 1);
}

#[test]
fn nodeport_flodet_gar_via_vxlan() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "kubernetes")
        .map(|x| (x.build)())
        .unwrap();
    let id = |n: &str| t.nodes.iter().find(|x| x.name == n).unwrap().id;
    let flow = crate::packetflow::simulate_ping(&t, id("pc1"), "10.60.0.11:30080", None).unwrap();
    assert!(flow.delivered, "{}", flow.summary);
    use crate::packetflow::StepKind;
    assert!(flow.steps.iter().any(|s| s.kind == StepKind::Nat));
    let enc = flow
        .steps
        .iter()
        .find(|s| s.kind == StepKind::VxlanEncap)
        .unwrap();
    assert_eq!(enc.headers.vxlan.as_ref().unwrap().udp_dst, 8472);
    assert_eq!(
        enc.headers.ip.as_ref().unwrap().dst.to_string(),
        "10.60.0.12",
        "yttre adress"
    );
    let inner = enc.headers.inner.as_ref().unwrap().ip.as_ref().unwrap();
    assert_eq!(inner.dst.to_string(), "10.42.1.2", "poddens adress");
    let tr = crate::pathtrace::trace(&t, id("pc1"), "10.60.0.11:30080", None).unwrap();
    assert!(tr.hops.last().unwrap().note.contains("NodePort 30080"));

    let pods = crate::packetflow::simulate_ping(&t, id("k8s1"), "10.42.2.2", None).unwrap();
    assert!(pods.delivered);
    assert!(pods.steps.iter().any(|s| s.kind == StepKind::VxlanDecap));
}

#[test]
fn datakatalogen_gors_om_bara_under_natlabb() {
    assert!(crate::allow::check(&fresh_argv("k1")).is_ok());
    let mut bad = fresh_argv("k1");
    bad[4] = "/var/lib/natlabb/k8s/noder/../..".into();
    assert!(crate::allow::check(&bad).is_err());
    let mut bad = fresh_argv("k1");
    bad[5] = "annat".into();
    assert!(crate::allow::check(&bad).is_err());
}

#[test]
fn hemligheten_gar_inte_att_gissa() {
    let a = derived_token("dator-a", "k3s");
    assert_eq!(a, derived_token("dator-a", "k3s"));
    assert_ne!(a, derived_token("dator-b", "k3s"));
    assert_ne!(a, derived_token("dator-a", "annat"));
    assert!(token_ok(&a) && !a.contains("dator") && a.len() == 40, "{a}");
}

#[test]
fn poddnatet_ritas_mellan_alla_noder() {
    let mut t = lab();
    assert_eq!(overlays(&t).len(), 1);
    for i in 0..5 {
        t.add_appliance(Appliance::Kubernetes, [i as f32 * 100.0, 300.0]);
    }
    // Sju noder: bara tunnlarna till servern.
    assert_eq!(overlays(&t).len(), 6);
    assert!(overlays(&Topology::default()).is_empty());
}
