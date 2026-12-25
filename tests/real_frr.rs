//! Riktiga tester av dynamisk routing med FRR (OSPF, BGP och RIP). Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`), och bara när `zebra` och
//! `ospfd` finns på datorn. Namnen har prefixet `frr`.
//!
//! ```text
//!   frrpc1 -- frrr1 ---------- frrr2 -- frrpc2
//!                \            /
//!                 +-- frrr3 -+
//! ```

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use common::*;
use natlabb::frr::{self, Bgp, BgpNeighbor, Ospf, OspfIface, Rip, RipIface};
use natlabb::model::{LinkId, NodeId, NodeKind, Topology};

struct Triangle {
    t: Topology,
    r1: NodeId,
    r2: NodeId,
    r3: NodeId,
    /// Den direkta länken mellan `frrr1` och `frrr2`.
    r12: LinkId,
}

fn ospf(ifaces: &[(&str, bool)]) -> Ospf {
    Ospf {
        ifaces: ifaces
            .iter()
            .map(|(i, passive)| OspfIface {
                iface: (*i).into(),
                passive: *passive,
                ..OspfIface::default()
            })
            .collect(),
        hello: 1,
        ..Ospf::default()
    }
}

fn triangle() -> Triangle {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "frrr1");
    let r2 = node(&mut t, NodeKind::Router, "frrr2");
    let r3 = node(&mut t, NodeKind::Router, "frrr3");
    let pc1 = node(&mut t, NodeKind::Pc, "frrpc1");
    let pc2 = node(&mut t, NodeKind::Pc, "frrpc2");
    cable(
        &mut t,
        (pc1, "eth0", Some("10.88.1.10/24")),
        (r1, "eth0", Some("10.88.1.1/24")),
    );
    cable(
        &mut t,
        (pc2, "eth0", Some("10.88.2.10/24")),
        (r2, "eth0", Some("10.88.2.1/24")),
    );
    let r12 = cable(
        &mut t,
        (r1, "eth1", Some("10.88.12.1/30")),
        (r2, "eth1", Some("10.88.12.2/30")),
    );
    cable(
        &mut t,
        (r1, "eth2", Some("10.88.13.1/30")),
        (r3, "eth1", Some("10.88.13.2/30")),
    );
    cable(
        &mut t,
        (r2, "eth2", Some("10.88.23.1/30")),
        (r3, "eth2", Some("10.88.23.2/30")),
    );
    for (id, ifaces) in [
        (r1, vec![("eth0", true), ("eth1", false), ("eth2", false)]),
        (r2, vec![("eth0", true), ("eth1", false), ("eth2", false)]),
        (r3, vec![("eth1", false), ("eth2", false)]),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(ospf(&ifaces));
    }
    // En standardrutt som r1 annonserar, och en statisk rutt som ska ligga kvar.
    let n = t.node_mut(r1).unwrap();
    n.ns.gateway = "10.88.1.10".into();
    n.ns.routing.ospf.as_mut().unwrap().default_originate = true;
    t.node_mut(r3).unwrap().ns.routes = vec![natlabb::model::Route {
        dest: "10.88.99.0/24".into(),
        via: "10.88.13.1".into(),
        dev: String::new(),
        vrf: String::new(),
    }];
    t.node_mut(pc1).unwrap().ns.gateway = "10.88.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.88.2.1".into();
    Triangle { t, r1, r2, r3, r12 }
}

fn routes(node: &str) -> String {
    ns(node, &["ip", "route"]).stdout
}

/// Raden i routingtabellen för `dest`.
fn route(node: &str, dest: &str) -> String {
    routes(node)
        .lines()
        .find(|l| l.split_whitespace().next() == Some(dest))
        .unwrap_or_default()
        .to_string()
}

/// Rutter och FRR:s loggar, för felmeddelanden.
fn diag() -> String {
    let mut out = String::new();
    for r in ["frrr1", "frrr2", "frrr3"] {
        out.push_str(&format!("--- {r} ---\n{}", routes(r)));
        for f in [
            "error.log",
            "zebra.log",
            "ospfd.log",
            "ospfd.conf",
            "bgpd.log",
            "bgpd.conf",
            "ripd.log",
            "ripd.conf",
        ] {
            let body = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

/// Väntar tills rutten till `dest` i `node` innehåller `want`.
fn wait_route(node: &str, dest: &str, want: &str) -> String {
    let start = Instant::now();
    loop {
        let r = route(node, dest);
        if r.contains(want) {
            return r;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{node}: rutten till {dest} fick aldrig \"{want}\" (nu \"{r}\")\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Pid:erna i nodernas pid-filer.
fn frr_pids() -> Vec<u32> {
    let mut out = Vec::new();
    for r in ["frrr1", "frrr2", "frrr3"] {
        for d in frr::DAEMONS {
            let f = format!("{}/{d}.pid", frr::node_dir(r));
            if let Ok(s) = std::fs::read_to_string(f)
                && let Ok(p) = s.trim().parse()
            {
                out.push(p);
            }
        }
    }
    out
}

/// Innehållet i värdens `/run/frr`, som labbet inte får röra.
fn host_frr() -> Vec<(String, std::time::SystemTime)> {
    let mut out: Vec<_> = std::fs::read_dir("/run/frr")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let m = e.metadata().ok()?.modified().ok()?;
            Some((e.file_name().to_string_lossy().into_owned(), m))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn ospf_i_en_triangel_byter_vag_nar_en_lank_gar_ner() {
    if !real("ospf_i_en_triangel_byter_vag_nar_en_lank_gar_ner") {
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR ospf: FRR (zebra och ospfd) saknas");
        return;
    }
    let tr = triangle();
    let before = host_frr();
    let mut lab = Lab::new();
    lab.apply(&tr.t);

    // r1 lär sig nätet bakom r2 direkt, och r3 lär sig båda och standardrutten.
    let r = wait_route("frrr1", "10.88.2.0/24", "via 10.88.12.2");
    assert!(r.contains("proto ospf"), "{r}");
    wait_route("frrr2", "10.88.1.0/24", "via 10.88.12.1");
    wait_route("frrr3", "10.88.1.0/24", "via 10.88.13.1");
    wait_route("frrr3", "10.88.2.0/24", "via 10.88.23.1");
    let d = wait_route("frrr3", "default", "via 10.88.13.1");
    assert!(d.contains("proto ospf"), "{d}");
    // Den statiska rutten ligger kvar bredvid OSPF-rutterna.
    let s = route("frrr3", "10.88.99.0/24");
    assert!(s.contains("proto static"), "{s}\n{}", diag());
    let d = route("frrr1", "default");
    assert!(d.contains("proto static"), "{d}");
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    let pids = frr_pids();
    assert_eq!(pids.len(), 6, "{}", diag());
    same_as_model(&tr.t, &["frrr1", "frrr2", "frrr3"], true);

    // Länken r1-r2 går ner: trafiken går via r3.
    let down = ns("frrr1", &["ip", "link", "set", "eth1", "down"]);
    assert!(down.ok, "{}", down.text());
    wait_route("frrr1", "10.88.2.0/24", "via 10.88.13.2");
    wait_route("frrr2", "10.88.1.0/24", "via 10.88.23.2");
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    same_as_model(&without(&tr.t, tr.r1, "eth1"), &["frrr1", "frrr2", "frrr3"], true);

    // Och tillbaka när länken kommer upp igen.
    let up = ns("frrr1", &["ip", "link", "set", "eth1", "up"]);
    assert!(up.ok, "{}", up.text());
    wait_route("frrr1", "10.88.2.0/24", "via 10.88.12.2");

    // En ändrad kostnad startar bara om r1:s demoner och väljer vägen via r3.
    // Länken ändras inte.
    let mut dyr = tr.t.clone();
    dyr.node_mut(tr.r1)
        .unwrap()
        .ns
        .routing
        .ospf
        .as_mut()
        .unwrap()
        .ifaces[1]
        .cost = 1000;
    lab.apply_diff(&tr.t, &dyr);
    wait_route("frrr1", "10.88.2.0/24", "via 10.88.13.2");
    assert!(route("frrr3", "10.88.99.0/24").contains("proto static"));
    same_as_model(&dyr, &["frrr1", "frrr2", "frrr3"], true);
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    // Kabeln tas bort ur ritningen: demonerna fortsätter och vägen går via r3.
    let mut utan = tr.t.clone();
    utan.remove_link(tr.r12);
    for id in [tr.r1, tr.r2] {
        let o = utan.node_mut(id).unwrap().ns.routing.ospf.as_mut().unwrap();
        o.ifaces.retain(|i| i.iface != "eth1");
    }
    lab.apply_diff(&dyr, &utan);
    wait_route("frrr1", "10.88.2.0/24", "via 10.88.13.2");
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    // OSPF av på r3: r1 tappar vägen dit och r3 har bara sina statiska rutter.
    let mut av = utan.clone();
    av.node_mut(tr.r3).unwrap().ns.routing = Default::default();
    lab.apply_diff(&utan, &av);
    assert!(!routes("frrr3").contains("proto ospf"), "{}", routes("frrr3"));
    assert!(!std::path::Path::new(&frr::node_dir("frrr3")).exists());
    let last = frr_pids();
    lab.teardown();
    for p in pids.iter().chain(&last) {
        // En avslutad process kan ligga kvar som zombie tills den städas.
        let state = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            state.is_empty() || state.contains(") Z "),
            "processen {p} lever kvar: {state}"
        );
    }
    assert!(
        !std::path::Path::new(frr::RUN_DIR).exists(),
        "kvar: {}",
        frr::RUN_DIR
    );
    assert_eq!(host_frr(), before, "värdens /run/frr ändrades");
}

#[test]
fn mallen_bygger_och_grannarna_lases_av() {
    if !real("mallen_bygger_och_grannarna_lases_av") {
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR ospf-mallen: FRR (zebra och ospfd) saknas");
        return;
    }
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "ospf")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("frrm{}", n.name);
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    let start = Instant::now();
    loop {
        let live = natlabb::inspect::collect(&t, &run_checked);
        let full = live
            .ospf
            .get("frrmr1")
            .is_some_and(|n| n.len() == 2 && n.iter().all(|x| x.state.starts_with("Full")));
        let route = live.ns["frrmr1"]
            .routes
            .iter()
            .any(|r| r.dst == "10.2.0.0/24" && r.source() == "OSPF" && r.via == "10.0.12.2");
        if full && route {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(120), "{live:?}");
        std::thread::sleep(Duration::from_secs(1));
    }
    let p = ping_ok("frrmpc1", "10.2.0.10");
    assert!(p.ok, "{}", p.text());
    lab.teardown();
}

/// Kör kommandon som hjälpprocessen gör: först kontrollen, sedan kommandot.
fn run_checked(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

/// Väntar tills `ok` säger ja om det avlästa nätet.
fn wait_live(t: &Topology, ok: impl Fn(&natlabb::inspect::LiveState) -> bool) -> natlabb::inspect::LiveState {
    let start = Instant::now();
    loop {
        let live = natlabb::inspect::collect(t, &run_checked);
        if ok(&live) {
            return live;
        }
        assert!(start.elapsed() < Duration::from_secs(180), "{live:?}\n{}", diag());
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `frrpc1 -- frrr1 -(eBGP)- frrr2 -(iBGP)- frrr3 -- frrpc2`
fn bgp_line() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "frrr1");
    let r2 = node(&mut t, NodeKind::Router, "frrr2");
    let r3 = node(&mut t, NodeKind::Router, "frrr3");
    let pc1 = node(&mut t, NodeKind::Pc, "frrpc1");
    let pc2 = node(&mut t, NodeKind::Pc, "frrpc2");
    cable(
        &mut t,
        (pc1, "eth0", Some("10.89.1.10/24")),
        (r1, "eth0", Some("10.89.1.1/24")),
    );
    cable(
        &mut t,
        (pc2, "eth0", Some("10.89.3.10/24")),
        (r3, "eth0", Some("10.89.3.1/24")),
    );
    cable(
        &mut t,
        (r1, "eth1", Some("10.89.12.1/30")),
        (r2, "eth1", Some("10.89.12.2/30")),
    );
    cable(
        &mut t,
        (r2, "eth2", Some("10.89.23.1/30")),
        (r3, "eth1", Some("10.89.23.2/30")),
    );
    let neighbor = |address: &str, remote_as, next_hop_self| BgpNeighbor {
        address: address.into(),
        remote_as,
        next_hop_self,
        ..BgpNeighbor::default()
    };
    for (id, bgp) in [
        (
            r1,
            Bgp {
                asn: 65001,
                neighbors: vec![neighbor("10.89.12.2", 65002, false)],
                networks: vec!["10.89.1.0/24".into()],
                ..Bgp::default()
            },
        ),
        (
            r2,
            Bgp {
                asn: 65002,
                neighbors: vec![
                    neighbor("10.89.12.1", 65001, false),
                    neighbor("10.89.23.2", 65002, true),
                ],
                ..Bgp::default()
            },
        ),
        (
            r3,
            Bgp {
                asn: 65002,
                neighbors: vec![neighbor("10.89.23.1", 65002, false)],
                redistribute_connected: true,
                ..Bgp::default()
            },
        ),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.bgp = Some(bgp);
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.89.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.89.3.1".into();
    t
}

#[test]
fn bgp_mellan_tva_as_med_ibgp() {
    if !real("bgp_mellan_tva_as_med_ibgp") {
        return;
    }
    if !frr::installed(&["bgpd"]) {
        eprintln!("SKIPPAR bgp: FRR (zebra och bgpd) saknas");
        return;
    }
    let t = bgp_line();
    let mut lab = Lab::new();
    lab.apply(&t);
    let r = wait_route("frrr1", "10.89.3.0/24", "via 10.89.12.2");
    assert!(r.contains("proto bgp"), "{r}");
    // iBGP med next-hop-self: nästa hopp är r2 och inte r1.
    wait_route("frrr3", "10.89.1.0/24", "via 10.89.23.1");
    let live = wait_live(&t, |l| {
        l.bgp
            .get("frrr2")
            .is_some_and(|p| p.len() == 2 && p.iter().all(|x| x.state == "Established"))
    });
    assert!(
        live.ns["frrr1"].routes.iter().any(|r| r.source() == "BGP"),
        "{live:?}"
    );
    let p = ping_ok("frrpc1", "10.89.3.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    same_as_model(&t, &["frrr1", "frrr2", "frrr3"], true);

    // Fel AS-nummer hos r1: sessionen går ner och rutten försvinner.
    let mut fel = t.clone();
    let r1 = fel.nodes.iter().find(|n| n.name == "frrr1").unwrap().id;
    fel.node_mut(r1)
        .unwrap()
        .ns
        .routing
        .bgp
        .as_mut()
        .unwrap()
        .neighbors[0]
        .remote_as = 65009;
    lab.apply_diff(&t, &fel);
    wait_live(&fel, |l| {
        l.bgp
            .get("frrr1")
            .is_some_and(|p| p.len() == 1 && p[0].state != "Established")
    });
    assert!(route("frrr1", "10.89.3.0/24").is_empty(), "{}", diag());
    same_as_model(&fel, &["frrr1", "frrr2", "frrr3"], true);
    lab.teardown();
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
}

#[test]
fn rip_byter_vag_nar_en_lank_gar_ner() {
    if !real("rip_byter_vag_nar_en_lank_gar_ner") {
        return;
    }
    if !frr::installed(&["ripd"]) {
        eprintln!("SKIPPAR rip: FRR (zebra och ripd) saknas");
        return;
    }
    let mut tr = triangle();
    for id in [tr.r1, tr.r2, tr.r3] {
        let n = tr.t.node_mut(id).unwrap();
        let o = n.ns.routing.ospf.take().unwrap();
        n.ns.routing.rip = Some(Rip {
            ifaces: o
                .ifaces
                .into_iter()
                .map(|i| RipIface {
                    iface: i.iface,
                    passive: i.passive,
                })
                .collect(),
            update: 5,
        });
    }
    let mut lab = Lab::new();
    lab.apply(&tr.t);
    let r = wait_route("frrr1", "10.88.2.0/24", "via 10.88.12.2");
    assert!(r.contains("proto rip"), "{r}");
    wait_route("frrr3", "10.88.2.0/24", "via 10.88.23.1");
    wait_live(&tr.t, |l| l.rip.get("frrr1").is_some_and(|s| s.len() == 2));
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());

    same_as_model(&tr.t, &["frrr1", "frrr2", "frrr3"], false);
    let down = ns("frrr1", &["ip", "link", "set", "eth1", "down"]);
    assert!(down.ok, "{}", down.text());
    wait_route("frrr1", "10.88.2.0/24", "via 10.88.13.2");
    same_as_model(
        &without(&tr.t, tr.r1, "eth1"),
        &["frrr1", "frrr2", "frrr3"],
        false,
    );
    let p = ping_ok("frrpc1", "10.88.2.10");
    assert!(p.ok, "{}\n{}", p.text(), diag());
    lab.teardown();
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
}

#[test]
fn bgp_mallen_bygger() {
    if !real("bgp_mallen_bygger") {
        return;
    }
    if !frr::installed(&["bgpd"]) {
        eprintln!("SKIPPAR bgp-mallen: FRR (zebra och bgpd) saknas");
        return;
    }
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "bgp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("frrb{}", n.name);
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    wait_live(&t, |l| {
        l.bgp
            .get("frrbr1")
            .is_some_and(|p| p.len() == 1 && p[0].state == "Established")
            && l.ns["frrbr1"]
                .routes
                .iter()
                .any(|r| r.dst == "10.2.0.0/24" && r.source() == "BGP")
    });
    let p = ping_ok("frrbpc1", "10.2.0.10");
    assert!(p.ok, "{}", p.text());
    lab.teardown();
}

/// (mål, nästa hopp) för rutterna från routingprotokollen i kärnan.
fn kernel_learned(node: &str) -> BTreeSet<(String, String)> {
    let out = ns(node, &["ip", "-j", "route", "show"]).stdout;
    natlabb::inspect::parse_routes(&out)
        .unwrap()
        .into_iter()
        .filter(|r| ["ospf", "bgp", "rip"].contains(&r.proto.as_str()))
        .map(|r| (r.dst, r.via))
        .collect()
}

/// (mål, nästa hopp) för rutterna från routingprotokollen enligt FRR:s egen
/// routingtabell.
fn frr_learned(node: &str) -> BTreeSet<(String, String)> {
    let dir = frr::node_dir(node);
    let out = run(&["vtysh", "--vty_socket", &dir, "-c", "show ip route json"]).stdout;
    let v: serde_json::Value = serde_json::from_str(&out[out.find('{').unwrap_or(0)..]).unwrap_or_default();
    let mut found = BTreeSet::new();
    for (dst, entries) in v.as_object().into_iter().flatten() {
        let dst = if dst == "0.0.0.0/0" { "default" } else { dst };
        for e in entries.as_array().into_iter().flatten() {
            let learned = ["ospf", "bgp", "rip"].contains(&e["protocol"].as_str().unwrap_or(""));
            if !learned || e["selected"] != true {
                continue;
            }
            for hop in e["nexthops"].as_array().into_iter().flatten() {
                // FRR 10 visar även vägar över en länk som är nere, utan "active".
                if hop["recursive"] != true
                    && hop["active"] == true
                    && let Some(ip) = hop["ip"].as_str()
                {
                    found.insert((dst.to_string(), ip.to_string()));
                }
            }
        }
    }
    found
}

/// Ritningens modell ska ge samma nät och samma nästa hopp som FRR. Med `ecmp`
/// ska alla lika bra vägar stämma med FRR:s tabell (RIP väljer en av dem).
/// Kärnan har ibland bara en väg av flera lika bra, så där räcker det att dess
/// hopp finns i modellen.
fn same_as_model(t: &Topology, routers: &[&str], ecmp: bool) {
    let start = Instant::now();
    loop {
        let diff: Vec<String> = routers
            .iter()
            .filter_map(|name| {
                let id = t.nodes.iter().find(|n| n.name == *name).unwrap().id;
                let model: BTreeSet<(String, String)> = natlabb::pathtrace::model_routes(t, id)
                    .into_iter()
                    .filter(|r| ["ospf", "bgp", "rip"].contains(&r.proto.as_str()))
                    .map(|r| (r.dst, r.via))
                    .collect();
                let kernel = kernel_learned(name);
                let dsts = |s: &BTreeSet<(String, String)>| -> BTreeSet<String> {
                    s.iter().map(|x| x.0.clone()).collect()
                };
                let rib = frr_learned(name);
                let same = dsts(&model) == dsts(&kernel)
                    && kernel.is_subset(&model)
                    && if ecmp {
                        model == rib
                    } else {
                        dsts(&model) == dsts(&rib) && rib.is_subset(&model)
                    };
                (!same).then(|| format!("{name}: modellen {model:?}, FRR {rib:?}, kärnan {kernel:?}"))
            })
            .collect();
        if diff.is_empty() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{}\n{}",
            diff.join("\n"),
            diag()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Ritningen med gränssnittet `iface` i `node` avstängt.
fn without(t: &Topology, node: NodeId, iface: &str) -> Topology {
    let mut t = t.clone();
    for l in &mut t.links {
        for end in [&mut l.a, &mut l.b] {
            if end.node == node && end.iface.name == iface {
                end.iface.up = false;
            }
        }
    }
    t
}
