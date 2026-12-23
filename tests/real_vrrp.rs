//! Riktigt test av redundant gateway med VRRP (keepalived). Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`), och bara när `keepalived`
//! finns på datorn. Namnen har prefixet `vrr`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::vrrp::{self, State};

/// Mallen **Redundant gateway** med egna namn på allt som hamnar i kärnan.
fn template() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "vrrp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("vrr{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-vrr{rest}");
            }
        }
    }
    t
}

/// Vad den byggda noden säger om sin första virtuella adress, lästa som
/// liveinfon gör, med hjälpprocessens kontroll.
fn state(t: &Topology, node: &str) -> State {
    let n = t.nodes.iter().find(|n| n.name == node).unwrap();
    let argv = vrrp::show_argv(node);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    vrrp::parse_status(&o.stdout, n).states[0]
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["vrrr1", "vrrr2"] {
        out.push_str(&format!("--- {r} ---\n{}", ns(r, &["ip", "-br", "addr"]).stdout));
        for f in ["keepalived.conf", "keepalived.log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", vrrp::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

/// Väntar tills routrarna har tillstånden och klienten når servern.
fn wait(t: &Topology, what: &str, r1: State, r2: State) {
    let start = Instant::now();
    loop {
        let now = (state(t, "vrrr1"), state(t, "vrrr2"));
        if now == (r1, r2) && ping_ok("vrrpc1", "203.0.113.10").ok {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{what}: nu {now:?}, väntade på {:?}\n{}",
            (r1, r2),
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

fn keepalived_pids() -> Vec<u32> {
    ["vrrr1", "vrrr2"]
        .iter()
        .flat_map(|r| ["keepalived.pid", "vrrp.pid"].map(|f| format!("{}/{f}", vrrp::node_dir(r))))
        .filter_map(|f| std::fs::read_to_string(f).ok()?.trim().parse().ok())
        .collect()
}

fn link(node: &str, iface: &str, state: &str) {
    let o = ns(node, &["ip", "link", "set", iface, state]);
    assert!(o.ok, "{}", o.text());
}

#[test]
fn klienten_nar_malet_nar_den_aktiva_routern_faller_bort() {
    if !real("klienten_nar_malet_nar_den_aktiva_routern_faller_bort") {
        return;
    }
    if !vrrp::installed() {
        eprintln!("SKIPPAR VRRP: keepalived saknas");
        return;
    }
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait(&t, "start", State::Master, State::Backup);
    let pids = keepalived_pids();
    assert_eq!(pids.len(), 4, "{pids:?}");

    // Den virtuella adressen är ingen främmande adress för felsökningen.
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&argv);
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(&t, &runner);
    let findings = natlabb::pathtrace::troubleshoot(&t, Some(&live));
    assert!(
        !findings.iter().any(|f| f.message.contains("skiljer sig")),
        "{findings:?}"
    );

    // Routerns gränssnitt mot datorerna går ner och kommer tillbaka.
    link("vrrr1", "eth0", "down");
    wait(&t, "eth0 nere på r1", State::Fault, State::Master);
    link("vrrr1", "eth0", "up");
    wait(&t, "r1 tar tillbaka rollen", State::Master, State::Backup);

    // Bara upplänken går ner: bevakningen lämnar över.
    link("vrrr1", "eth1", "down");
    wait(&t, "upplänken nere på r1", State::Fault, State::Master);
    link("vrrr1", "eth1", "up");
    // Standardrutten försvann med upplänken.
    let o = ns(
        "vrrr1",
        &["ip", "route", "replace", "default", "via", "100.64.1.1"],
    );
    assert!(o.ok, "{}", o.text());
    wait(&t, "upplänken tillbaka", State::Master, State::Backup);

    // En ändrad prioritet startar bara om keepalived.
    let mut new = t.clone();
    let r2 = new.nodes.iter_mut().find(|n| n.name == "vrrr2").unwrap();
    r2.ns.vrrp[0].priority = 200;
    lab.apply_diff(&t, &new);
    wait(&new, "r2 får högre prioritet", State::Backup, State::Master);

    let pids = keepalived_pids();
    lab.teardown();
    for p in pids {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            stat.is_empty() || stat.contains(") Z "),
            "processen {p} lever kvar: {stat}"
        );
    }
    assert!(!std::path::Path::new(vrrp::RUN_DIR).exists());
}
