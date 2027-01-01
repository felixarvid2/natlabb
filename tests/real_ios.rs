//! Riktigt test av kommandoraden (IOS-lik): en router på en pinne och en switch
//! med två VLAN. `show` läser det byggda nätet genom motorn, en ändring i
//! konfigurationsläget byggs som skillnad, och `natlabb kommandorad --bygg`
//! kör samma sak från ett skal. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `ios`.
//!
//! ```text
//!   iospc10 -- iosp-a (VLAN 10)  iossw  iosp-r (trunk) -- eth0 iosr1
//!   iospc20 -- iosp-b (VLAN 20)
//! ```

mod common;

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::ios::{self, Context, Reply, Session};
use natlabb::model::{NodeId, NodeKind, SubIface, Topology, VlanMode};

struct Net {
    t: Topology,
    r1: NodeId,
    sw: NodeId,
}

fn lab() -> Net {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "iosr1");
    let sw = node(&mut t, NodeKind::Switch, "iossw");
    let trunk = cable(&mut t, (r1, "eth0", None), (sw, "iosp-r", None));
    end(&mut t, trunk, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    for vid in [10, 20] {
        end(&mut t, trunk, r1).vlans.push(SubIface {
            vid,
            addrs: vec![format!("10.77.{vid}.1/24")],
            mtu: None,
            vrf: String::new(),
            down: false,
        });
    }
    for (name, port, vid) in [("iospc10", "iosp-a", 10), ("iospc20", "iosp-b", 20)] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let addr = format!("10.77.{vid}.10/24");
        let l = cable(&mut t, (pc, "eth0", Some(&addr)), (sw, port, None));
        end(&mut t, l, sw).vlan = VlanMode::Access(vid);
        t.node_mut(pc).unwrap().ns.gateway = format!("10.77.{vid}.1");
    }
    t.node_mut(r1).unwrap().ns.forwarding = true;
    Net { t, r1, sw }
}

/// Kör raderna på en kommandorad. Läsningarna går genom hjälpprocessens lista,
/// som fönstrets gör. Ger allt som skrevs ut; `t` ändras av konfigurationen.
fn cli(t: &mut Topology, built: &Topology, device: NodeId, lines: &str) -> String {
    let mut s = Session::new(device);
    let mut all = String::new();
    for line in lines.lines().map(str::trim) {
        let ctx = Context {
            topo: t,
            built: Some(built),
        };
        let out = match s.execute(ctx, line) {
            Err(f) => panic!("{line}: {}", f.msg),
            Ok(Reply::Text(out)) => out,
            Ok(Reply::Edits { edits, note }) => {
                let (new, out) = ios::apply(t, &edits, &note).unwrap_or_else(|e| panic!("{line}: {e}"));
                *t = new;
                out
            }
            Ok(Reply::Show(show)) => show.run(&mut |argv| {
                natlabb::allow::check(argv).unwrap_or_else(|e| panic!("nekas: {argv:?}: {e}"));
                let v: Vec<&str> = argv.iter().map(String::as_str).collect();
                let o = run(&v);
                if o.ok { Ok(o.stdout) } else { Err(o.text()) }
            }),
            Ok(_) => String::new(),
        };
        all.push_str(&format!("{line}\n{out}\n"));
    }
    all
}

/// Raden i `out` som innehåller `what`.
fn row<'a>(out: &'a str, what: &str) -> &'a str {
    out.lines()
        .find(|l| l.contains(what))
        .unwrap_or_else(|| panic!("ingen rad med {what} i:\n{out}"))
}

#[test]
fn show_och_konfiguration_mot_ett_byggt_nat() {
    if !real("show_och_konfiguration_mot_ett_byggt_nat") {
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR ios: kärnan saknar VLAN-undergränssnitt (modulen 8021q)");
        return;
    }
    let net = lab();
    let mut lab = Lab::new();
    lab.apply(&net.t);
    for (pc, ip) in [("iospc10", "10.77.20.10"), ("iospc20", "10.77.10.10")] {
        let o = ping_ok(pc, ip);
        assert!(o.ok, "{pc}: {}", o.text());
    }

    // Routern.
    let mut t = net.t.clone();
    let out = cli(
        &mut t,
        &net.t,
        net.r1,
        "enable\nsh ip int br\nshow interfaces gi0/0\nshow ip route\nping 10.77.10.10 repeat 2\nshow arp\nshow running-config",
    );
    assert!(
        row(&out, "Gi0/0.10 ").contains("10.77.10.1") && row(&out, "Gi0/0.20").contains("up"),
        "{out}"
    );
    assert!(out.contains("Gi0/0 (eth0) is up, line protocol is up"), "{out}");
    assert!(out.contains("packets input"), "{out}");
    assert!(row(&out, "10.77.20.0/24").contains("directly connected"), "{out}");
    assert!(out.contains("Success rate is 100 percent (2/2)"), "{out}");
    let arp = out.split("show arp").nth(1).unwrap();
    assert!(row(arp, "10.77.10.10 ").contains("eth0.10"), "{out}");
    assert!(
        out.contains("interface Gi0/0.10\n encapsulation dot1q 10\n ip address 10.77.10.1 255.255.255.0"),
        "{out}"
    );

    // Switchen.
    let out = cli(
        &mut t,
        &net.t,
        net.sw,
        "enable\nshow vlan brief\nshow interfaces trunk\nshow mac address-table\nshow spanning-tree\nshow ip interface brief",
    );
    assert!(
        row(&out, "VLAN0010").contains("iosp-a") && row(&out, "VLAN0020").contains("iosp-b"),
        "{out}"
    );
    let trunk = out.split("show interfaces trunk").nth(1).unwrap();
    assert!(row(trunk, "iosp-r").contains("10,20"), "{out}");
    let macs = out.split("show mac address-table").nth(1).unwrap();
    assert!(macs.contains("DYNAMIC") && macs.contains("iosp-a"), "{out}");

    // Ändra: ny gateway på routern och iosp-b till VLAN 10, byggt som skillnad.
    cli(
        &mut t,
        &net.t,
        net.r1,
        "enable\nconfigure terminal\ninterface gi0/0.10\nno ip address\nip address 10.77.10.254 255.255.255.0\nend",
    );
    cli(
        &mut t,
        &net.t,
        net.sw,
        "enable\nconfigure terminal\ninterface iosp-b\nswitchport access vlan 10\nend",
    );
    assert_ne!(t, net.t);
    lab.apply_diff(&net.t, &t);
    let o = ping_ok("iospc10", "10.77.10.254");
    assert!(o.ok, "{}", o.text());
    assert!(ping_fails("iospc10", "10.77.10.1"));
    assert!(
        ping_fails("iospc20", "10.77.20.1"),
        "porten ligger kvar i VLAN 20"
    );
    let out = cli(&mut t.clone(), &t, net.sw, "enable\nshow vlan brief");
    let ten = row(&out, "VLAN0010");
    assert!(ten.contains("iosp-a") && ten.contains("iosp-b"), "{out}");
    let out = cli(&mut t.clone(), &t, net.r1, "enable\nshow ip interface brief");
    assert!(row(&out, "Gi0/0.10 ").contains("10.77.10.254"), "{out}");

    // Samma sak från ett skal: filen sparas vid write och skillnaden byggs.
    let state = StateDir::new("ios");
    let file = state.0.join("ios.json");
    t.save(&file).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .arg("kommandorad")
        .arg(&file)
        .args(["iossw", "--bygg", "--yes"])
        .env("NATLABB_STATE_DIR", &state.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"en\nconf t\nint iosp-b\nswitchport access vlan 20\nend\nwrite memory\nshow vlan brief\n")
        .unwrap();
    let o = child.wait_with_output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let saved = Topology::load(&file).unwrap();
    lab.topos_register(&saved);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("Ändringen är byggd"), "{out}");
    assert!(row(&out, "VLAN0020").contains("iosp-b"), "{out}");
    let o = ping_ok("iospc20", "10.77.20.1");
    assert!(o.ok, "{}\n{out}", o.text());
}

/// Väntar tills `done`, högst 90 sekunder.
fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what} hände aldrig");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Ping-förfrågningarna till 10.99.0.1 som nått `router`.
fn pings(router: &str) -> u64 {
    ns(router, &["nft", "list", "table", "inet", "rakna"])
        .stdout
        .split("packets ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("ingen räknare på {router}"))
}

/// Pingar 10.99.0.1 från `pc` och ger vilken router som fick förfrågan.
fn via(pc: &str) -> &'static str {
    let before = (pings("iosva"), pings("iosvb"));
    let o = ping_ok(pc, "10.99.0.1");
    assert!(o.ok, "{pc}: {}", o.text());
    match (pings("iosva") > before.0, pings("iosvb") > before.1) {
        (true, false) => "a",
        (false, true) => "b",
        other => panic!("{pc}: {other:?}"),
    }
}

/// `interface vlan`, `route-map` och `standby` skrivna på en switch utan
/// router i ritningen, byggda som skillnad.
///
/// ```text
///   iosvpc1 (VLAN 10) \
///   iosvpc2 (VLAN 20)  -- iossv -- iossv-l3 (skapas av interface vlan)
///   iosva   (VLAN 30) /
///   iosvb   (VLAN 40)
/// ```
#[test]
fn svi_route_map_och_standby_pa_en_switch() {
    if !real("svi_route_map_och_standby_pa_en_switch") {
        return;
    }
    // `standby` är HSRP, vars tjänst är programmet självt.
    natlabb::rstpd::set_exe(std::path::Path::new(env!("CARGO_BIN_EXE_natlabb")));
    if !have_8021q() {
        eprintln!("SKIPPAR ios: kärnan saknar VLAN-undergränssnitt (modulen 8021q)");
        return;
    }
    if !run(&["nft", "--version"]).ok || !run(&["keepalived", "--version"]).ok {
        eprintln!("SKIPPAR ios: nft eller keepalived saknas");
        return;
    }

    let mut base = Topology::default();
    let sw = node(&mut base, NodeKind::Switch, "iossv");
    for (name, kind, vid, host) in [
        ("iosvpc1", NodeKind::Pc, 10, 10),
        ("iosvpc2", NodeKind::Pc, 20, 10),
        ("iosva", NodeKind::Router, 30, 2),
        ("iosvb", NodeKind::Router, 40, 2),
    ] {
        let id = node(&mut base, kind, name);
        let addr = format!("10.78.{vid}.{host}/24");
        let port = format!("{name}-p");
        let l = cable(&mut base, (id, "eth0", Some(&addr)), (sw, &port, None));
        end(&mut base, l, sw).vlan = VlanMode::Access(vid);
        if kind == NodeKind::Router {
            end(&mut base, l, id).addrs.push("10.99.0.1/32".into());
        }
        base.node_mut(id).unwrap().ns.gateway = format!("10.78.{vid}.1");
    }
    let mut lab = Lab::new();
    lab.apply(&base);
    for r in ["iosva", "iosvb"] {
        let table = "table inet rakna { chain in { type filter hook input priority 0; \
                     ip daddr 10.99.0.1 icmp type echo-request counter; }; }";
        assert!(ns(r, &["nft", table]).ok);
    }

    // Allt skrivet på switchen.
    let mut t = base.clone();
    let out = cli(
        &mut t,
        &base,
        sw,
        "enable\nconf t\nvlan 10\nname Kontor\nexit\n\
         interface vlan 10\nip address 10.78.10.1 255.255.255.0\nstandby 1 ip 10.78.10.254\nstandby 1 priority 120\n\
         interface vlan 20\nip address 10.78.20.1 255.255.255.0\n\
         interface vlan 30\nip address 10.78.30.1 255.255.255.0\n\
         interface vlan 40\nip address 10.78.40.1 255.255.255.0\n\
         exit\nip default-gateway 10.78.30.2\n\
         ip access-list extended PC10\npermit icmp 10.78.10.0 0.0.0.255 host 10.99.0.1\nexit\n\
         route-map VALJ permit 10\nmatch ip address PC10\nset ip next-hop 10.78.40.2\n\
         interface vlan 10\nip policy route-map VALJ\n\
         interface vlan 20\nip policy route-map VALJ\nend",
    );
    assert!(out.contains("iossv-l3"), "{out}");
    // Klienten på VLAN 10 använder den virtuella adressen.
    let pc1 = t.nodes.iter().find(|n| n.name == "iosvpc1").unwrap().id;
    t.node_mut(pc1).unwrap().ns.gateway = "10.78.10.254".into();
    let plan = natlabb::plan::diff_plan(&base, &t, &lab.opts);
    for c in plan.cmds() {
        natlabb::allow::check(&c.argv).unwrap_or_else(|e| panic!("nekas: {:?}: {e}", c.argv));
    }
    lab.apply_diff(&base, &t);
    wait("den virtuella adressen svarar", || {
        ping_ok("iosvpc1", "10.78.10.254").ok
    });
    wait("servern svarar", || ping_ok("iosvpc2", "10.99.0.1").ok);
    // Ensam router: HSRP blir Active efter holdtiden två gånger.
    wait("HSRP blir Active", || {
        let argv = natlabb::hsrp::show_argv("iossv-l3");
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        natlabb::hsrp::parse_status(&o.stdout)
            .first()
            .is_some_and(|g| g.state == natlabb::hsrp::State::Active)
    });

    // Listan träffar pc1 (nät 10.78.10.0/24) men inte pc2.
    assert_eq!(via("iosvpc1"), "b");
    assert_eq!(via("iosvpc2"), "a");

    let out = cli(
        &mut t.clone(),
        &t,
        sw,
        "enable\nshow vlan brief\nshow ip interface brief\nshow ip route\nshow route-map\nshow ip policy\nshow standby brief",
    );
    assert!(row(&out, "Kontor").contains("iosvpc1-p"), "{out}");
    assert!(row(&out, "Vlan10 ").contains("10.78.10.1"), "{out}");
    assert!(row(&out, "0.0.0.0/0").contains("10.78.30.2"), "{out}");
    let counted = row(&out, "VALJ 10: ");
    assert!(!counted.contains("VALJ 10: 0,"), "{out}");
    assert!(out.contains("Vlan20"), "{out}");
    assert!(row(&out, "10.78.10.254").contains("Vlan10"), "{out}");

    // `no ip policy` på VLAN 10: pc1 går som alla andra igen.
    let mut after = t.clone();
    cli(
        &mut after,
        &t,
        sw,
        "enable\nconf t\ninterface vlan 10\nno ip policy route-map VALJ\nend",
    );
    lab.apply_diff(&t, &after);
    wait("servern svarar", || ping_ok("iosvpc1", "10.99.0.1").ok);
    assert_eq!(via("iosvpc1"), "a");
}
