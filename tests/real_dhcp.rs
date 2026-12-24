//! Riktigt test av DHCP-klienten: adress och standardrutt av labbets server,
//! även när AppArmor spärrar in `dhclient`. Körs bara med `NATLABB_REAL=1` som
//! root (se `common::real`).

mod common;
#[path = "common/procs.rs"]
mod procs;

use std::io::Write as _;
use std::time::Duration;

use common::*;
use natlabb::model::{DhcpServer, NodeKind, Topology};
use natlabb::{deps, dhclient, dhcp};

/// Väntar tills `f` är sant.
fn wait(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..240 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("väntade förgäves på {what}");
}

#[test]
fn client_gets_address_and_default_route() {
    let test = "client_gets_address_and_default_route";
    if !real(test) {
        return;
    }
    if let Some(p) = ["dnsmasq", "dhclient"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return;
    }
    let p = "dh1";
    let (pc_ns, r_ns) = (format!("{p}c"), format!("{p}r"));
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &pc_ns);
    let r = node(&mut t, NodeKind::Router, &r_ns);
    let out = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    let l = cable(&mut t, (pc, "eth0", None), (r, "eth0", Some("10.63.1.1/24")));
    end(&mut t, l, pc).dhcp = true;
    cable(
        &mut t,
        (r, "eth1", Some("10.63.2.1/24")),
        (out, "eth0", Some("10.63.2.10/24")),
    );
    t.node_mut(out).unwrap().ns.gateway = "10.63.2.1".into();
    let rn = &mut t.node_mut(r).unwrap().ns;
    rn.forwarding = true;
    rn.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "10.63.1.100".into(),
        pool_end: "10.63.1.110".into(),
        gateway: "10.63.1.1".into(),
        ..Default::default()
    }];
    let (pid, leases) = dhclient::paths(&pc_ns, "eth0", false);
    let helper = dhclient::apply_pid(&pc_ns, "eth0", false);

    let mut lab = Lab::new();
    lab.apply(&t);
    let addr = || ns(&pc_ns, &["ip", "-4", "-o", "addr", "show", "dev", "eth0"]).stdout;
    let route = || ns(&pc_ns, &["ip", "-4", "route", "show", "default"]).stdout;
    wait("en adress ur poolen", || addr().contains("inet 10.63.1.1"));
    wait("standardrutten", || {
        route().contains("via 10.63.1.1") && route().contains("proto dhcp")
    });
    procs::check_dhclient_profile(&pid);
    let o = ping_ok(&pc_ns, "10.63.2.10");
    assert!(o.ok, "datorn nådde inte det andra nätet: {}", o.text());

    // Ett förnyat lån med en annan adress, och därefter ett som går ut.
    let append = |address: &str, expire: &str| {
        let mut f = std::fs::OpenOptions::new().append(true).open(&leases).unwrap();
        write!(
            f,
            "lease {{\n  interface \"eth0\";\n  fixed-address {address};\n  option subnet-mask 255.255.255.0;\n  option routers 10.63.1.1;\n  expire {expire};\n}}\n"
        )
        .unwrap();
    };
    append("10.63.1.200", "never");
    wait("den nya adressen", || {
        addr().contains("10.63.1.200/24") && addr().matches("inet ").count() == 1
    });
    assert!(route().contains("via 10.63.1.1"), "{}", route());
    let soon = run(&["date", "+%s"]).stdout.trim().parse::<u64>().unwrap() + 8;
    append("10.63.1.201", &format!("epoch {soon}"));
    wait("den korta adressen", || addr().contains("10.63.1.201/24"));
    wait("att lånet går ut", || {
        !addr().contains("inet ") && route().is_empty()
    });

    // Byggs kabeln om startas klienten om, en av varje.
    let mut new = t.clone();
    end(&mut new, l, pc).mtu = Some(1400);
    lab.apply_diff(&t, &new);
    wait("en adress efter ombygget", || addr().contains("inet 10.63.1.1"));
    // dhclient delar på sig en kort stund när den får ett lån, så vänta in den.
    wait("en enda dhclient", || procs::with_arg(&pid).len() == 1);
    wait("en enda hjälpslinga", || procs::with_arg(&helper).len() == 1);

    // Rivningen hittar processerna även utan pid-filerna.
    std::fs::remove_file(&pid).unwrap();
    std::fs::remove_file(&helper).unwrap();
    lab.teardown();
    assert!(!netns_exists(&pc_ns) && !netns_exists(&r_ns));
    assert!(procs::with_arg(&pid).is_empty(), "dhclient lever kvar");
    wait("att hjälpslingan slutar", || procs::with_arg(&helper).is_empty());
    for f in [&pid, &leases, &helper] {
        assert!(!std::path::Path::new(f).exists(), "{f} finns kvar");
    }
    assert!(!std::path::Path::new(dhcp::RUN_DIR).exists());
}

/// `dnsmasq` pingar en adress i tre sekunder innan den erbjuds. Rivs nätet just
/// då och byggs igen ska den nya serverns pid-fil vara kvar, så att servern går
/// att stoppa.
#[test]
fn dhcp_server_is_stopped_after_a_quick_rebuild() {
    let test = "dhcp_server_is_stopped_after_a_quick_rebuild";
    if !real(test) {
        return;
    }
    if let Some(p) = ["dnsmasq", "dhclient"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return;
    }
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "dh2c");
    let r = node(&mut t, NodeKind::Router, "dh2r");
    let l = cable(&mut t, (pc, "eth0", None), (r, "eth0", Some("10.64.1.1/24")));
    end(&mut t, l, pc).dhcp = true;
    t.node_mut(r).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "10.64.1.100".into(),
        pool_end: "10.64.1.110".into(),
        ..Default::default()
    }];
    let (pid, _, log) = dhcp::server_paths("dh2r");
    let servers = || run(&["pgrep", "-f", &format!("pid-file={pid}")]).stdout;

    let mut lab = Lab::new();
    lab.apply(&t);
    // Klienten har frågat, och servern pingar adressen.
    wait("klientens fråga", || {
        std::fs::read_to_string(&log).is_ok_and(|s| s.contains("available DHCP range"))
    });
    lab.teardown();
    lab.apply(&t);
    std::thread::sleep(Duration::from_secs(5));
    let running = servers();
    assert_eq!(running.lines().count(), 1, "{running}");
    assert_eq!(
        std::fs::read_to_string(&pid).unwrap_or_default().trim(),
        running.trim()
    );
    lab.teardown();
    wait("att servern slutar", || servers().is_empty());
}
