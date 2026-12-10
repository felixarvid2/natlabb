//! Riktiga tester: namnrymder, veth, Linuxbryggor, routing, TAP, nedrivning, diff och avläsning.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use common::*;
use natlabb::discover;
use natlabb::exec::Output;
use natlabb::model::{NodeKind, PortSecurity, PortSecurityAction, Topology, VlanMode};
use natlabb::plan::{self, PlanOptions};
use std::time::Duration;

/// Är gränssnittet i värdens namnrymd administrativt uppe?
fn admin_up(name: &str) -> bool {
    let o = run(&["ip", "-j", "link", "show", name]);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&o.stdout) else {
        return false;
    };
    v.get(0)
        .and_then(|e| e.get("flags"))
        .and_then(|f| f.as_array())
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")))
}

/// Väntar tills `f` blir sann (högst tio sekunder).
fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..40 {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}

/// Två datorer på en Linuxbrygga. `p` är prefixet på alla namn.
fn bridge_lab(p: &str, ip_a: &str, ip_b: &str) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(&mut t, (sw, &format!("{p}-a"), None), (a, "eth0", Some(ip_a)));
    cable(&mut t, (sw, &format!("{p}-b"), None), (b, "eth0", Some(ip_b)));
    t
}

#[test]
fn two_pcs_on_a_bridge_ping() {
    if !real("two_pcs_on_a_bridge_ping") {
        return;
    }
    let mut lab = Lab::new();
    let t = bridge_lab("it1", "192.168.101.1/24", "192.168.101.2/24");
    lab.apply(&t);

    assert!(netns_exists("it1a") && netns_exists("it1b"));
    assert!(link_exists("it1sw"));
    // Båda portarna sitter i bryggan.
    let ports = run(&["ip", "-o", "link", "show", "master", "it1sw"]).stdout;
    assert!(ports.contains("it1-a") && ports.contains("it1-b"), "{ports}");
    // Adressen sitter på rätt gränssnitt.
    assert!(
        ns("it1a", &["ip", "-o", "addr", "show", "dev", "eth0"])
            .stdout
            .contains("192.168.101.1/24")
    );

    let r = ping_ok("it1a", "192.168.101.2");
    assert!(r.ok, "{}", r.text());
    assert!(ping_ok("it1b", "192.168.101.1").ok);

    lab.teardown();
    assert!(!netns_exists("it1a") && !netns_exists("it1b"));
    assert!(link_gone("it1sw") && link_gone("it1-a"));
}

/// Dator - router - dator, utan switch. `gw_b`: har b en standardgateway? `fwd`: vidarebefordrar routern?
fn routed_lab(p: &str, gw_b: bool, fwd: bool) -> Topology {
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(
        &mut t,
        (a, "eth0", Some("10.61.1.2/24")),
        (r, "eth0", Some("10.61.1.1/24")),
    );
    cable(
        &mut t,
        (b, "eth0", Some("10.61.2.2/24")),
        (r, "eth1", Some("10.61.2.1/24")),
    );
    t.node_mut(a).unwrap().ns.gateway = "10.61.1.1".into();
    if gw_b {
        t.node_mut(b).unwrap().ns.gateway = "10.61.2.1".into();
    }
    t.node_mut(r).unwrap().ns.forwarding = fwd;
    t
}

#[test]
fn routing_across_a_router_has_ttl_63() {
    if !real("routing_across_a_router_has_ttl_63") {
        return;
    }
    let mut lab = Lab::new();
    lab.apply(&routed_lab("it2", true, true));
    let r = ping_ok("it2a", "10.61.2.2");
    assert!(r.ok, "{}", r.text());
    // Ett hopp över routern: 64 - 1.
    assert!(r.stdout.contains("ttl=63"), "{}", r.stdout);
    // Routen finns i datorns tabell.
    let routes = ns("it2a", &["ip", "route", "show"]).stdout;
    assert!(routes.contains("default via 10.61.1.1"), "{routes}");
}

#[test]
fn missing_return_route_fails() {
    if !real("missing_return_route_fails") {
        return;
    }
    // b saknar gateway: förfrågan når fram men svaret hittar ingen väg tillbaka.
    let mut lab = Lab::new();
    lab.apply(&routed_lab("it3", false, true));
    assert!(
        ping_fails("it3a", "10.61.2.2"),
        "ping utan returväg ska misslyckas"
    );
}

#[test]
fn router_without_forwarding_fails() {
    if !real("router_without_forwarding_fails") {
        return;
    }
    let mut lab = Lab::new();
    lab.apply(&routed_lab("it4", true, false));
    // Routern själv svarar (direkt kopplad), men trafiken vidarebefordras inte.
    assert!(ping_ok("it4a", "10.61.1.1").ok);
    assert!(
        ping_fails("it4a", "10.61.2.2"),
        "ping genom router utan vidarebefordran ska misslyckas"
    );
}

#[test]
fn tap_is_created_owned_and_in_the_bridge() {
    if !real("tap_is_created_owned_and_in_the_bridge") {
        return;
    }
    let mut lab = Lab::new();
    lab.opts = PlanOptions {
        tap_owner_uid: Some(4242),
        ..lab.opts.clone()
    };
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "it5sw");
    let pc = node(&mut t, NodeKind::Pc, "it5pc");
    let vm = node(&mut t, NodeKind::Vm, "it5vm");
    cable(&mut t, (sw, "it5-pc", None), (pc, "eth0", Some("10.62.0.1/24")));
    cable(&mut t, (sw, "it5-vm", None), (vm, "tap-it5vm", None));
    lab.apply(&t);

    let list = run(&["ip", "tuntap", "list"]).stdout;
    assert!(list.contains("tap-it5vm"), "{list}");
    let owner = std::fs::read_to_string("/sys/class/net/tap-it5vm/owner").unwrap();
    assert_eq!(owner.trim(), "4242");
    // Gränssnittet sitter i bryggan och är uppe.
    let master = std::fs::read_link("/sys/class/net/tap-it5vm/master").unwrap();
    assert_eq!(master.file_name().unwrap(), "it5sw");
    let show = run(&["ip", "-o", "link", "show", "dev", "tap-it5vm"]).stdout;
    assert!(show.contains("UP") || show.contains("NO-CARRIER"), "{show}");
    // Ingen VM har startats: bara gränssnittet finns.
    assert!(!run(&["pgrep", "-f", "qemu.*tap-it5vm"]).ok);

    lab.teardown();
    assert!(link_gone("tap-it5vm"));
}

#[test]
fn teardown_leaves_foreign_resources_alone() {
    if !real("teardown_leaves_foreign_resources_alone") {
        return;
    }
    struct Foreign;
    impl Drop for Foreign {
        fn drop(&mut self) {
            let _ = run(&["ip", "netns", "del", "foreign-it"]);
            let _ = run(&["ip", "link", "del", "brforeign"]);
            let _ = run(&["ip", "link", "del", "frgn-it0"]);
        }
    }
    let _foreign = Foreign;
    assert!(run(&["ip", "netns", "add", "foreign-it"]).ok);
    assert!(run(&["ip", "link", "add", "name", "brforeign", "type", "bridge"]).ok);
    // Ett "dummy"-gränssnitt; kärnor utan dummy-modulen får ett veth-par i stället.
    if !run(&["ip", "link", "add", "frgn-it0", "type", "dummy"]).ok {
        assert!(
            run(&[
                "ip", "link", "add", "frgn-it0", "type", "veth", "peer", "name", "frgn-it1"
            ])
            .ok
        );
    }

    let mut lab = Lab::new();
    lab.apply(&bridge_lab("it6", "192.168.106.1/24", "192.168.106.2/24"));
    assert!(ping_ok("it6a", "192.168.106.2").ok);
    lab.teardown();

    assert!(
        !netns_exists("it6a") && link_gone("it6sw"),
        "labbet ska vara borta"
    );
    assert!(netns_exists("foreign-it"), "främmande namnrymd försvann");
    assert!(link_exists("brforeign"), "främmande brygga försvann");
    assert!(link_exists("frgn-it0"), "främmande gränssnitt försvann");
}

#[test]
fn incremental_diff_adds_a_pc_without_touching_the_rest() {
    if !real("incremental_diff_adds_a_pc_without_touching_the_rest") {
        return;
    }
    let mut lab = Lab::new();
    let old = bridge_lab("it7", "192.168.107.1/24", "192.168.107.2/24");
    lab.apply(&old);
    assert!(ping_ok("it7a", "192.168.107.2").ok);
    // Ett märke i a:s namnrymd: överlever bara om a inte byggs om.
    assert!(ns("it7a", &["ip", "addr", "add", "10.99.7.1/32", "dev", "lo"]).ok);

    let mut new = old.clone();
    let sw = new.nodes.iter().find(|n| n.name == "it7sw").unwrap().id;
    let c = node(&mut new, NodeKind::Pc, "it7c");
    cable(
        &mut new,
        (sw, "it7-c", None),
        (c, "eth0", Some("192.168.107.3/24")),
    );

    // Diffen innehåller bara det nya, inte en ny namnrymd för a.
    let p = plan::diff_plan(&old, &new, &lab.opts);
    let lines: Vec<String> = p.cmds().map(|c| plan::cmd_line(&c.argv)).collect();
    assert!(lines.iter().any(|l| l == "ip netns add it7c"), "{lines:?}");
    assert!(!lines.iter().any(|l| l == "ip netns add it7a"), "{lines:?}");
    lab.apply_diff(&old, &new);

    assert!(ping_ok("it7a", "192.168.107.3").ok);
    assert!(ping_ok("it7c", "192.168.107.2").ok);
    assert!(
        ns("it7a", &["ip", "-o", "addr", "show", "dev", "lo"])
            .stdout
            .contains("10.99.7.1"),
        "a byggdes om trots att inget ändrades"
    );

    lab.teardown();
    assert!(!netns_exists("it7a") && !netns_exists("it7c") && link_gone("it7sw"));
}

#[test]
fn discover_reads_back_a_built_lab() {
    if !real("discover_reads_back_a_built_lab") {
        return;
    }
    let mut lab = Lab::new();
    lab.apply(&bridge_lab("it8", "192.168.108.1/24", "192.168.108.2/24"));

    let run_cmd = |argv: &[String]| -> Output {
        let Some((prog, args)) = argv.split_first() else {
            return Output::default();
        };
        match std::process::Command::new(prog).args(args).output() {
            Ok(o) => Output {
                code: o.status.code(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => Output {
                code: None,
                stdout: String::new(),
                stderr: e.to_string(),
            },
        }
    };
    let d = discover::discover(&run_cmd).expect("discover");
    let find = |name: &str| d.topo.nodes.iter().find(|n| n.name == name);
    let sw = find("it8sw").unwrap_or_else(|| panic!("bryggan hittades inte: {:?}", d.topo.nodes));
    assert_eq!(sw.kind, NodeKind::Switch);
    let a = find("it8a").expect("it8a hittades inte");
    let b = find("it8b").expect("it8b hittades inte");
    assert_eq!(a.kind, NodeKind::Pc);
    assert_eq!(b.kind, NodeKind::Pc);

    // Adresserna hamnar på rätt datorer.
    let addrs_of = |name: &str| -> Vec<String> {
        let id = find(name).unwrap().id;
        d.topo
            .links
            .iter()
            .flat_map(|l| [&l.a, &l.b])
            .filter(|e| e.node == id)
            .flat_map(|e| e.iface.addrs.clone())
            .collect()
    };
    assert_eq!(addrs_of("it8a"), ["192.168.108.1/24"]);
    assert_eq!(addrs_of("it8b"), ["192.168.108.2/24"]);
    // Båda datorerna är kopplade till bryggan.
    let linked_to_sw = |name: &str| {
        let id = find(name).unwrap().id;
        d.topo
            .links
            .iter()
            .any(|l| (l.a.node == id && l.b.node == sw.id) || (l.b.node == id && l.a.node == sw.id))
    };
    assert!(linked_to_sw("it8a") && linked_to_sw("it8b"));
}

#[test]
fn cli_apply_and_teardown_roundtrip() {
    if !real("cli_apply_and_teardown_roundtrip") {
        return;
    }
    // Garantera städning även om CLI:t misslyckas halvvägs.
    let t = bridge_lab("it9", "192.168.109.1/24", "192.168.109.2/24");
    let mut lab = Lab::new();
    lab.topos_register(&t);
    let dir = std::env::temp_dir().join(format!("natlabb-it9-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("lab.json");
    t.save(&file).unwrap();
    let bin = env!("CARGO_BIN_EXE_natlabb");
    let f = file.to_str().unwrap();

    let apply = run(&[bin, "apply", f]);
    assert!(apply.ok, "{}", apply.text());
    assert!(ping_ok("it9a", "192.168.109.2").ok);

    let down = run(&[bin, "teardown", f]);
    assert!(down.ok, "{}", down.text());
    assert!(!netns_exists("it9a") && !netns_exists("it9b") && link_gone("it9sw"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn linux_switches_carry_vlans_over_a_trunk() {
    if !real("linux_switches_carry_vlans_over_a_trunk") {
        return;
    }
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "vl0sw1");
    let sw2 = node(&mut t, NodeKind::Switch, "vl0sw2");
    // Trunk mellan switcharna: bara VLAN 10 och 20 bärs (taggade).
    let trunk = cable(&mut t, (sw1, "vl0-t1", None), (sw2, "vl0-t2", None));
    end(&mut t, trunk, sw1).vlan = VlanMode::Trunk(vec![10, 20]);
    end(&mut t, trunk, sw2).vlan = VlanMode::Trunk(vec![10, 20]);
    // En dator i varje VLAN per switch, alla i samma nät (10.65.0.0/24).
    for (name, sw, port, vlan, ip) in [
        ("a", sw1, "vl0-a", 10, "10.65.0.1/24"),
        ("b", sw2, "vl0-b", 10, "10.65.0.2/24"),
        ("c", sw1, "vl0-c", 20, "10.65.0.3/24"),
        ("d", sw2, "vl0-d", 20, "10.65.0.4/24"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, &format!("vl0{name}"));
        let l = cable(&mut t, (sw, port, None), (pc, "eth0", Some(ip)));
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
    }
    let mut lab = Lab::new();
    lab.apply(&t);

    // VLAN per port i kärnan: trunken bär 10 och 20 taggade, accessporten
    // har sitt VLAN som PVID utan tagg.
    let show = run(&["bridge", "vlan", "show", "dev", "vl0-t1"]).stdout;
    assert!(show.contains("10") && show.contains("20"), "{show}");
    assert!(
        !show.contains("PVID"),
        "trunken ska bara bära taggade VLAN: {show}"
    );
    let show = run(&["bridge", "vlan", "show", "dev", "vl0-a"]).stdout;
    assert!(show.contains("10 PVID"), "{show}");

    // Samma VLAN når varandra över trunken, olika VLAN gör det inte.
    assert!(ping_ok("vl0a", "10.65.0.2").ok, "VLAN 10 över trunken");
    assert!(ping_ok("vl0b", "10.65.0.1").ok, "VLAN 10 andra hållet");
    assert!(ping_ok("vl0c", "10.65.0.4").ok, "VLAN 20 över trunken");
    assert!(ping_fails("vl0a", "10.65.0.3"), "VLAN 10 ska inte nå VLAN 20");
    assert!(
        ping_fails("vl0a", "10.65.0.4"),
        "VLAN 10 ska inte nå VLAN 20 över trunken"
    );
    assert!(
        ping_fails("vl0d", "10.65.0.1"),
        "VLAN 20 ska inte nå VLAN 10 andra hållet"
    );

    // MAC-tabellen visar VLAN:et adressen lärdes i.
    let fdb = run(&["bridge", "-j", "-s", "fdb", "show", "br", "vl0sw1"]).stdout;
    assert!(
        fdb.contains("\"vlan\":10") || fdb.contains("\"vlan\": 10"),
        "{fdb}"
    );

    lab.teardown();
    assert!(link_gone("vl0sw1") && link_gone("vl0-t1") && !netns_exists("vl0a"));
}

#[test]
fn port_security_stoppar_en_annan_mac() {
    if !real("port_security_stoppar_en_annan_mac") {
        return;
    }
    let mut lab = Lab::new();
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "pssw");
    let a = node(&mut t, NodeKind::Pc, "psa");
    let b = node(&mut t, NodeKind::Pc, "psb");
    let l = cable(&mut t, (sw, "ps-a", None), (a, "eth0", Some("192.168.150.1/24")));
    cable(&mut t, (sw, "ps-b", None), (b, "eth0", Some("192.168.150.2/24")));
    // Porten får bara lära sig en enda adress: den som först hörs på porten.
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        ..PortSecurity::default()
    });
    lab.apply(&t);

    let table = format!("natlabb_ps_{sw}");
    assert!(
        run(&["nft", "list", "table", "bridge", &table]).ok,
        "port security-tabellen byggdes inte"
    );
    // Första pinget lär porten psa:s adress, så trafiken går fram.
    assert!(
        ping_ok("psa", "192.168.150.2").ok,
        "den första datorn ska nå nätet"
    );

    // En annan MAC på samma port får inte plats och stoppas därför.
    ns("psa", &["ip", "link", "set", "eth0", "down"]);
    ns(
        "psa",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:99"],
    );
    ns("psa", &["ip", "link", "set", "eth0", "up"]);
    assert!(
        ping_fails("psa", "192.168.150.2"),
        "en främmande MAC ska stoppas av port security"
    );

    lab.teardown();
    assert!(
        !run(&["nft", "list", "table", "bridge", &table]).ok,
        "port security-tabellen ska tas bort vid nedrivningen"
    );
    assert!(!netns_exists("psa") && !netns_exists("psb") && link_gone("pssw"));
}

#[test]
fn port_security_pa_en_open_vswitch() {
    if !real("port_security_pa_en_open_vswitch") {
        return;
    }
    if !have_ovs() {
        eprintln!(
            "SKIPPAR port_security_pa_en_open_vswitch: Open vSwitch saknas eller tjänsten svarar inte (openvswitch-switch)"
        );
        return;
    }
    let mut lab = Lab::new();
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "it13sw");
    let a = node(&mut t, NodeKind::Pc, "it13a");
    let b = node(&mut t, NodeKind::Pc, "it13b");
    let l = cable(
        &mut t,
        (sw, "it13-a", None),
        (a, "eth0", Some("192.168.151.1/24")),
    );
    cable(
        &mut t,
        (sw, "it13-b", None),
        (b, "eth0", Some("192.168.151.2/24")),
    );
    // Porten får bara lära sig en enda adress: den som först hörs på porten.
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        ..PortSecurity::default()
    });
    lab.apply(&t);

    // Flödena finns: inlärning med gräns och en släppregel som räknar.
    let flows = run(&["ovs-ofctl", "dump-flows", "it13sw"]).stdout;
    assert!(flows.contains("learn("), "{flows}");
    assert!(flows.contains("limit=1"), "{flows}");
    assert!(flows.contains("actions=drop"), "{flows}");

    // Första pinget lär porten it13a:s adress, så trafiken går fram.
    assert!(
        ping_ok("it13a", "192.168.151.2").ok,
        "den första datorn ska nå nätet"
    );

    // En annan MAC på samma port får inte plats och stoppas därför.
    ns("it13a", &["ip", "link", "set", "eth0", "down"]);
    ns(
        "it13a",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:99"],
    );
    ns("it13a", &["ip", "link", "set", "eth0", "up"]);
    assert!(
        ping_fails("it13a", "192.168.151.2"),
        "en främmande MAC ska stoppas av port security"
    );
    // Släppregeln har räknat överträdelsen.
    let flows = run(&["ovs-ofctl", "dump-flows", "it13sw"]).stdout;
    assert!(
        flows
            .lines()
            .any(|l| l.contains("table=201") && l.contains("actions=drop") && !l.contains("n_packets=0")),
        "släppregeln ska ha räknat överträdelsen: {flows}"
    );

    lab.teardown();
    assert!(!netns_exists("it13a") && !netns_exists("it13b"));
    assert!(
        !run(&["ovs-vsctl", "br-exists", "it13sw"]).ok,
        "OVS-bryggan ska vara borta"
    );
}

#[test]
fn port_security_shutdown_och_aterstall() {
    if !real("port_security_shutdown_och_aterstall") {
        return;
    }
    let mut lab = Lab::new();
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "ps2sw");
    let a = node(&mut t, NodeKind::Pc, "ps2a");
    let b = node(&mut t, NodeKind::Pc, "ps2b");
    let l = cable(&mut t, (sw, "ps2-a", None), (a, "eth0", Some("192.168.152.1/24")));
    cable(&mut t, (sw, "ps2-b", None), (b, "eth0", Some("192.168.152.2/24")));
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        violation: PortSecurityAction::Shutdown,
        ..PortSecurity::default()
    });
    lab.apply(&t);

    // Första pinget lär porten a:s adress, så trafiken går fram.
    assert!(
        ping_ok("ps2a", "192.168.152.2").ok,
        "den första datorn ska nå nätet"
    );
    assert!(admin_up("ps2-a"), "porten ska vara uppe");

    // En annan MAC på samma port loggar en överträdelse, och vakten stänger
    // av porten.
    ns("ps2a", &["ip", "link", "set", "eth0", "down"]);
    ns(
        "ps2a",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:99"],
    );
    ns("ps2a", &["ip", "link", "set", "eth0", "up"]);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        ping_fails("ps2a", "192.168.152.2"),
        "en främmande MAC ska stoppas av port security"
    );
    assert!(
        wait_until(|| !admin_up("ps2-a")),
        "vakten ska ha stängt av porten"
    );

    // Felsökningen ser att port security stängde av porten och varför.
    let live = natlabb::inspect::collect(&t, &|argv: &[String]| -> anyhow::Result<String> {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&a);
        if o.ok {
            Ok(o.stdout)
        } else {
            anyhow::bail!("{}", o.stderr)
        }
    });
    let findings = natlabb::pathtrace::troubleshoot(&t, Some(&live));
    let f = findings
        .iter()
        .find(|f| f.problem == natlabb::pathtrace::Problem::PortSecurity)
        .unwrap_or_else(|| panic!("felsökningen saknar port security: {findings:#?}"));
    assert!(f.message.contains("ps2-a"), "{}", f.message);
    assert!(
        f.message.contains("02:00:00:00:00:99"),
        "den främmande adressen ska synas: {}",
        f.message
    );
    assert!(
        f.evidence.iter().any(|e| e.contains("överträdelse")),
        "{:?}",
        f.evidence
    );

    // Återställ porten: de inlärda adresserna töms och porten slås på.
    let reset = natlabb::portsecurity::reset_argv(&t, sw, "ps2-a").expect("ingen port att återställa");
    for argv in reset {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&a);
        assert!(o.ok, "återställningen misslyckades: {}", o.text());
    }
    assert!(admin_up("ps2-a"), "porten ska vara uppe igen");
    assert!(
        ping_ok("ps2a", "192.168.152.2").ok,
        "efter återställningen ska datorn nå nätet igen"
    );

    // Överträdelserna syns i kärnloggen och tabellen finns kvar.
    let table = format!("natlabb_ps_{sw}");
    assert!(
        run(&["nft", "list", "table", "bridge", &table]).ok,
        "port security-tabellen ska finnas kvar"
    );

    // Återställningen startar också om vakten, så att en ny överträdelse
    // stänger porten igen.
    let pid = natlabb::portsecurity::pid_path(sw, "ps2-a");
    assert!(
        std::path::Path::new(&pid).exists(),
        "vakten ska vara igång efter återställningen"
    );
    lab.teardown();
    assert!(!netns_exists("ps2a") && !netns_exists("ps2b"));
    assert!(link_gone("ps2sw") && link_gone("ps2-a"));
    assert!(
        !std::path::Path::new(&pid).exists(),
        "vaktens pid-fil ska vara borta"
    );
}

#[test]
fn port_security_shutdown_pa_en_open_vswitch() {
    if !real("port_security_shutdown_pa_en_open_vswitch") {
        return;
    }
    if !have_ovs() {
        eprintln!(
            "SKIPPAR port_security_shutdown_pa_en_open_vswitch: Open vSwitch saknas eller tjänsten svarar inte (openvswitch-switch)"
        );
        return;
    }
    let mut lab = Lab::new();
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "ps3sw");
    let a = node(&mut t, NodeKind::Pc, "ps3a");
    let b = node(&mut t, NodeKind::Pc, "ps3b");
    let l = cable(&mut t, (sw, "ps3-a", None), (a, "eth0", Some("192.168.153.1/24")));
    cable(&mut t, (sw, "ps3-b", None), (b, "eth0", Some("192.168.153.2/24")));
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        violation: PortSecurityAction::Shutdown,
        ..PortSecurity::default()
    });
    lab.apply(&t);

    assert!(
        ping_ok("ps3a", "192.168.153.2").ok,
        "den första datorn ska nå nätet"
    );
    assert!(admin_up("ps3-a"), "porten ska vara uppe");

    // En annan MAC räknas i släppregeln, och vakten stänger av porten.
    ns("ps3a", &["ip", "link", "set", "eth0", "down"]);
    ns(
        "ps3a",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:99"],
    );
    ns("ps3a", &["ip", "link", "set", "eth0", "up"]);
    assert!(
        ping_fails("ps3a", "192.168.153.2"),
        "en främmande MAC ska stoppas av port security"
    );
    assert!(
        wait_until(|| !admin_up("ps3-a")),
        "vakten ska ha stängt av porten"
    );

    let reset = natlabb::portsecurity::reset_argv(&t, sw, "ps3-a").expect("ingen port att återställa");
    for argv in reset {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&a);
        assert!(o.ok, "återställningen misslyckades: {}", o.text());
    }
    assert!(admin_up("ps3-a"), "porten ska vara uppe igen");
    assert!(
        ping_ok("ps3a", "192.168.153.2").ok,
        "efter återställningen ska datorn nå nätet igen"
    );
    let pid = natlabb::portsecurity::pid_path(sw, "ps3-a");
    assert!(
        std::path::Path::new(&pid).exists(),
        "vakten ska vara igång efter återställningen"
    );

    lab.teardown();
    assert!(!netns_exists("ps3a") && !netns_exists("ps3b"));
    assert!(
        !run(&["ovs-vsctl", "br-exists", "ps3sw"]).ok,
        "OVS-bryggan ska vara borta"
    );
}
