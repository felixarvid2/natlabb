//! Riktigt test av EVPN med distribuerad gateway, byggt på mallen "EVPN med
//! distribuerad gateway": två VNI:er routas över leafarna utan central router,
//! ARP för kända datorer går inte över underlaget, och en dator som flyttar
//! till en annan leaf har samma gateway-MAC. Körs bara med `NATLABB_REAL=1`
//! som root. Namnen har prefixet `eg`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};

const MAC: &str = "02:00:00:00:00:fe";

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "spineleaf-gateway")
        .unwrap()
        .build)();
    // En reserv på leaf3, som tar över h1:s adresser vid flytten.
    let leaf3 = t.nodes.iter().find(|n| n.name == "leaf3").unwrap().id;
    let h5 = node(&mut t, NodeKind::Pc, "h5");
    cable(
        &mut t,
        (h5, "eth0", Some("192.168.10.5/24")),
        (leaf3, "eth3", None),
    );
    t.node_mut(h5).unwrap().ns.gateway = "192.168.10.254".into();
    let e = t.node_mut(leaf3).unwrap().ns.routing.evpn.as_mut().unwrap();
    e.vnis.push(natlabb::evpn::Vni {
        vni: 10010,
        ifaces: vec!["eth3".into()],
    });
    e.gateways.push(natlabb::evpn_gw::Gateway {
        vni: 10010,
        addresses: vec!["192.168.10.254/24".into()],
        ..Default::default()
    });
    for n in &mut t.nodes {
        n.name = format!("eg{}", n.name);
    }
    t
}

fn show(name: &str, args: &[&str]) -> String {
    ns(name, args).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["egleaf1", "egleaf2", "egleaf3"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}{}{}\n",
            show(r, &["ip", "route", "show", "vrf", "tenant"]),
            show(r, &["ip", "-br", "addr"]),
            show(r, &["ip", "neigh"]),
            show(r, &["bridge", "fdb", "show"]),
        ));
        for f in ["zebra.conf", "bgpd.conf", "bgpd.log", "error.log"] {
            let body =
                std::fs::read_to_string(format!("{}/{f}", natlabb::frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(30);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    start.elapsed()
}

fn pings(from: &str, to: &str) -> bool {
    ns(from, &["ping", "-n", "-c", "1", "-W", "1", to]).ok
}

fn gateway_mac(host: &str, gateway: &str) -> String {
    show(host, &["ip", "neigh", "show", gateway, "dev", "eth0"])
}

#[test]
fn evpn_distribuerad_gateway() {
    if !real("evpn_distribuerad_gateway") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "ospfd", "bgpd"]) {
        eprintln!("SKIPPAR evpn-gateway: FRR saknas");
        return;
    }
    for m in ["vxlan", "vrf"] {
        if !run(&["modprobe", "-n", m]).ok && !std::path::Path::new(&format!("/sys/module/{m}")).exists() {
            eprintln!("SKIPPAR evpn-gateway: kärnmodulen {m} saknas");
            return;
        }
    }
    let t = lab();
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts).cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);

    // h4 (leaf3) har inte sagt något än. leaf2 har samma VNI och frågar själv
    // efter den, men svaret går till den gemensamma MAC:en och stannar i leaf3.
    wait_for("ping h2 till den tysta h4", || pings("egh2", "192.168.20.4"));
    // Två VNI:er över tre leafs, routat i leafarna: h1 (leaf1) till h4 (leaf3)
    // och h3 (leaf2) till h2 (leaf2).
    wait_for("ping h1 till h4", || pings("egh1", "192.168.20.4"));
    wait_for("ping h3 till h2", || pings("egh3", "192.168.10.2"));
    wait_for("ping h2 till sin gateway", || pings("egh2", "192.168.10.254"));
    // Två routrar på vägen (båda leafarna), ingen central.
    let o = ns("egh1", &["ping", "-n", "-c", "1", "-W", "2", "192.168.20.4"]);
    assert!(o.stdout.contains("ttl=62"), "{}\n{}", o.text(), diag());
    assert!(gateway_mac("egh1", "192.168.10.254").contains(MAC));
    let routes = show("egleaf1", &["ip", "route", "show", "vrf", "tenant"]);
    assert!(routes.contains("192.168.20.4"), "{routes}\n{}", diag());

    // ARP-dämpning: en känd dator besvaras av leafen, en okänd frågas det om.
    wait_for("h2:s adress i leaf1", || {
        show("egleaf1", &["ip", "neigh", "show", "dev", "br10010"]).contains("192.168.10.2 ")
    });
    assert!(ns("egh1", &["ip", "neigh", "flush", "dev", "eth0"]).ok);
    let child = Command::new("ip")
        .args(["netns", "exec", "egleaf1", "timeout", "8"])
        .args(["tcpdump", "-n", "-l", "-i", "any", "udp", "port", "4789"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dump = listening(child);
    assert!(pings("egh1", "192.168.10.2"), "{}", diag());
    ns("egh1", &["ping", "-n", "-c", "2", "-W", "1", "192.168.10.99"]);
    let seen = dump.text();
    assert!(
        seen.contains("who-has 192.168.10.99"),
        "okänd ska frågas om: {seen}"
    );
    assert!(seen.contains("192.168.10.2: ICMP echo request"), "{seen}");
    assert!(
        !seen.contains("who-has 192.168.10.2 "),
        "känd ska inte frågas om: {seen}"
    );

    // h1 flyttar till leaf3: h5 får dess MAC och adress. Gatewayen är densamma.
    let mac1 = show("egh1", &["cat", "/sys/class/net/eth0/address"])
        .trim()
        .to_string();
    for (host, args) in [
        ("egh1", &["link", "set", "eth0", "down"][..]),
        ("egh5", &["link", "set", "eth0", "down"]),
        ("egh5", &["link", "set", "eth0", "address", &mac1]),
        ("egh5", &["addr", "flush", "dev", "eth0"]),
        ("egh5", &["addr", "add", "192.168.10.1/24", "dev", "eth0"]),
        ("egh5", &["link", "set", "eth0", "up"]),
        ("egh5", &["route", "add", "default", "via", "192.168.10.254"]),
    ] {
        let o = ns(host, &[&["ip"][..], args].concat());
        assert!(o.ok, "{}", o.text());
    }
    wait_for("ping från den flyttade datorn", || pings("egh5", "192.168.20.4"));
    assert!(gateway_mac("egh5", "192.168.10.254").contains(MAC), "{}", diag());
    wait_for("ping till den flyttade datorn", || pings("egh3", "192.168.10.1"));

    lab.teardown();
    assert!(!netns_exists("egleaf1"));
    assert!(!std::path::Path::new(&natlabb::frr::node_dir("egleaf1")).exists());
}
