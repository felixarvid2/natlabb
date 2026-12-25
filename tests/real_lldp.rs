//! Riktigt test av LLDP: datorer, en router, en Linuxbrygga och en Open
//! vSwitch hittar sina grannar, och jämförelsen med ritningen ser en kabel
//! som saknas. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::lldp::{self, Deviation, Neighbor};
use natlabb::model::{NodeId, NodeKind, Topology};
use natlabb::rstpd;

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !run(&["lldpd", "-v"]).ok || !run(&["lldpcli", "-v"]).ok {
        eprintln!("SKIPPAR {test}: lldpd saknas");
        return false;
    }
    true
}

fn neighbors(id: NodeId) -> Option<Vec<Neighbor>> {
    let argv = lldp::show_argv(id);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    o.ok.then(|| lldp::parse_neighbors(&o.stdout)).flatten()
}

/// Väntar tills jämförelsen för `id` uppfyller `done`.
fn wait(t: &Topology, id: NodeId, what: &str, done: impl Fn(&[Deviation]) -> bool) {
    let start = Instant::now();
    loop {
        let seen = neighbors(id);
        let diff = seen
            .as_deref()
            .map(|s| lldp::compare(t, id, s, &lldp::host_name()));
        if diff.as_deref().is_some_and(&done) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{what}: {seen:?} {diff:?}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn check_all(t: &Topology) {
    for n in t.nodes.iter().filter(|n| lldp::applies(n)) {
        // Grannarna ska vara precis ritningens, och minst en.
        assert!(!lldp::expected(t, n.id).is_empty(), "{}", n.name);
        wait(t, n.id, &n.name, |d| d.is_empty());
    }
}

#[test]
fn lldp_hittar_grannarna() {
    if !ready("lldp_hittar_grannarna") {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let ovs = have_ovs();
    let own = pids("lldpd");
    let mut t = Topology::default();
    let br = node(&mut t, NodeKind::Switch, "ldbr");
    let kind = if ovs {
        NodeKind::OvsSwitch
    } else {
        NodeKind::Switch
    };
    let sw = node(&mut t, kind, "ldsw");
    let a = node(&mut t, NodeKind::Pc, "lda");
    let b = node(&mut t, NodeKind::Pc, "ldb");
    let r = node(&mut t, NodeKind::Router, "ldr");
    let trunk = cable(&mut t, (br, "ld-ut", None), (sw, "ld-in", None));
    let la = cable(&mut t, (br, "ld-a", None), (a, "eth0", Some("10.77.1.1/24")));
    cable(&mut t, (sw, "ld-b", None), (b, "eth0", Some("10.77.1.2/24")));
    cable(&mut t, (br, "ld-r", None), (r, "eth0", Some("10.77.1.3/24")));
    for n in &mut t.nodes {
        n.lldp = true;
    }
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts)
        .cmds()
        .chain(natlabb::plan::teardown_plan(&t).cmds())
    {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);
    check_all(&t);
    // Switcharna ser varandra och sina datorer, med rätt portar.
    let seen = neighbors(sw).unwrap();
    assert!(
        seen.iter()
            .any(|n| n.local == "ld-in" && n.name == "ldbr" && n.port == "ld-ut"),
        "{seen:?}"
    );

    // En kabel som ritningen har men som är nere i verkligheten saknas.
    assert!(run(&["ip", "link", "set", "ld-a", "down"]).ok);
    wait(&t, br, "saknad", |d| {
        d.iter()
            .any(|d| matches!(d, Deviation::Missing { name, .. } if name == "lda"))
    });
    assert!(run(&["ip", "link", "set", "ld-a", "up"]).ok);
    wait(&t, br, "tillbaka", |d| d.is_empty());

    // Ritningen säger en annan port: fel port.
    let mut wrong = t.clone();
    end(&mut wrong, la, a).name = "eth9".into();
    let d = lldp::compare(&wrong, br, &neighbors(br).unwrap(), &lldp::host_name());
    assert!(matches!(&d[..], [Deviation::WrongPort { .. }]), "{d:?}");
    // Och utan kabeln i ritningen är grannen oväntad.
    wrong.links.retain(|l| l.id != trunk);
    let d = lldp::compare(&wrong, br, &neighbors(br).unwrap(), &lldp::host_name());
    assert!(
        d.iter()
            .any(|d| matches!(d, Deviation::Unexpected(n) if n.name == "ldsw")),
        "{d:?}"
    );

    // En ny kabel läggs in i det byggda nätet: lldpd startas om på berörda noder.
    let mut more = t.clone();
    cable(&mut more, (br, "ld-r2", None), (r, "eth1", Some("10.77.2.3/24")));
    lab.apply_diff(&t, &more);
    check_all(&more);

    lab.teardown();
    assert!(link_gone("ldbr") && !netns_exists("lda"));
    assert!(!Path::new(lldp::RUN_DIR).exists());
    let start = Instant::now();
    while pids("lldpd") != own {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "lldpd lever kvar: {:?}",
            run(&["pgrep", "-af", "lldpd"]).stdout
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}
