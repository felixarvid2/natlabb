//! Riktigt test av EIGRP (`natlabb eigrp-vakt`). Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `eig`.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::eigrp::{self, Status};
use natlabb::model::Topology;

const ROUTERS: [&str; 3] = ["eigr1", "eigr2", "eigr3"];
const PC2: &str = "10.3.0.10";
/// Direktlänken mellan r1 och r3, och omvägen över r2, sett från r1.
const DIRECT: &str = "via 10.0.13.2 dev eth2";
const AROUND: &str = "via 10.0.12.2 dev eth1";

/// Mallen **EIGRP i en triangel** med egna namn på allt i kärnan.
fn template() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "eigrp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("eig{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-eig{rest}");
            }
        }
    }
    t
}

/// Tjänstens läge, läst som liveinfon gör, med hjälpprocessens kontroll.
fn status(node: &str) -> Option<Status> {
    let argv = eigrp::show_argv(node);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    eigrp::parse_status(&run(&argv).stdout)
}

fn neighbors(node: &str) -> usize {
    status(node).map_or(0, |s| s.neighbors.iter().filter(|n| n.up).count())
}

fn routes(node: &str) -> String {
    ns(node, &["ip", "route", "show", "proto", "eigrp"]).stdout
}

fn route_to_pc2() -> String {
    ns("eigr1", &["ip", "route", "show", "10.3.0.0/24"]).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for r in ROUTERS {
        out.push_str(&format!("--- {r} ---\n{}", ns(r, &["ip", "route"]).stdout));
        for f in ["config.json", "state.json", "log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", eigrp::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

fn until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "{what} hände inte inom {secs} s\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Alla är grannar med varandra, r1 går direkt till pc2:s nät och pc1 når pc2.
fn converged(what: &str) {
    until(what, 90, || {
        ROUTERS.iter().all(|r| neighbors(r) == 2)
            && route_to_pc2().contains(DIRECT)
            && ns("eigpc1", &["ping", "-c", "1", "-W", "1", PC2]).ok
    });
}

/// Trafiken går över r2.
fn rerouted(what: &str, secs: u64) {
    until(what, secs, || {
        route_to_pc2().contains(AROUND) && ns("eigpc1", &["ping", "-c", "1", "-W", "1", PC2]).ok
    });
}

fn link(node: &str, iface: &str, state: &str) {
    let o = ns(node, &["ip", "link", "set", iface, state]);
    assert!(o.ok, "{}", o.text());
}

fn pid(node: &str) -> Option<u32> {
    std::fs::read_to_string(format!("{}/pid", eigrp::node_dir(node)))
        .ok()
        .and_then(|p| p.trim().parse().ok())
}

/// Kör ett kommando i routern, prövat som hjälpprocessen gör.
fn helper(node: &str, command: Vec<String>) {
    let mut argv: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    argv.extend(command);
    natlabb::allow::check(&argv).unwrap();
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.ok, "{}", o.text());
}

#[test]
fn rutterna_lars_in_och_kopplas_om() {
    if !real("rutterna_lars_in_och_kopplas_om") {
        return;
    }
    natlabb::rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    converged("start");
    let r1 = routes("eigr1");
    assert!(r1.contains("10.3.0.0/24") && r1.contains("metric 19"), "{r1}");
    assert!(r1.contains("10.0.23.0/30"), "{}", diag());

    // Tjänsten kör som nobody med bara CAP_NET_ADMIN.
    for r in ROUTERS {
        let status = std::fs::read_to_string(format!("/proc/{}/status", pid(r).unwrap())).unwrap();
        assert!(status.contains("Uid:\t65534\t65534\t65534\t65534"), "{status}");
        assert!(status.contains("CapEff:\t0000000000001000"), "{status}");
    }

    // Kabeln mellan r1 och r3 går ner: gränssnittet märker det direkt.
    link("eigr1", "eth2", "down");
    rerouted("omkoppling när gränssnittet går ner", 30);
    link("eigr1", "eth2", "up");
    converged("tillbaka efter gränssnittet");

    // Länken tystnar utan att gränssnittet går ner: hold-tiden (6 s) avgör.
    let tyst = "table inet tyst { \
        chain in { type filter hook input priority 0; iifname \"eth2\" drop; }; \
        chain fwd { type filter hook forward priority 0; iifname \"eth2\" drop; oifname \"eth2\" drop; }; \
        chain out { type filter hook output priority 0; oifname \"eth2\" drop; }; }";
    let o = ns("eigr1", &["nft", tyst]);
    assert!(o.ok, "{}", o.text());
    rerouted("omkoppling när länken tystnar", 30);
    assert!(ns("eigr1", &["nft", "delete", "table", "inet", "tyst"]).ok);
    converged("tillbaka efter tystnaden");

    // Tjänsten på r3 dör utan avsked och startas igen.
    helper("eigr3", eigrp::crash_argv("eigr3"));
    until("r1 tappar r3 efter hold-tiden", 30, || neighbors("eigr1") == 1);
    helper("eigr3", eigrp::start_argv("eigr3"));
    converged("r3 tillbaka");

    // Stoppas tjänsten säger den adjö och tar bort sina rutter.
    helper("eigr2", eigrp::stop_argv("eigr2"));
    assert_eq!(routes("eigr2"), "", "{}", diag());
    until("grannarna släpper r2", 10, || {
        neighbors("eigr1") == 1 && neighbors("eigr3") == 1
    });
    helper("eigr2", eigrp::start_argv("eigr2"));
    converged("r2 tillbaka");

    // En ändrad fördröjning på direktlänken startar bara om tjänsten och
    // flyttar vägen.
    let old = pid("eigr2");
    let mut new = t.clone();
    let r1 = new.nodes.iter_mut().find(|n| n.name == "eigr1").unwrap();
    r1.ns.eigrp.as_mut().unwrap().iface_mut("eth2").delay = 1000;
    lab.apply_diff(&t, &new);
    rerouted("dyrare direktlänk", 60);
    assert_eq!(pid("eigr2"), old, "r2:s tjänst startades om i onödan");

    let pids: Vec<u32> = ROUTERS.iter().filter_map(|r| pid(r)).collect();
    assert_eq!(pids.len(), 3);
    lab.teardown();
    for p in pids {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            stat.is_empty() || stat.contains(") Z "),
            "processen {p} lever kvar: {stat}"
        );
    }
    assert!(!Path::new(eigrp::RUN_DIR).exists());
}
