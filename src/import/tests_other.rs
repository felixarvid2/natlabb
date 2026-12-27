//! Junos och RouterOS, och blandningar med Cisco.

use std::path::PathBuf;

use super::*;
use crate::model::{Link, Node, NodeKind, Topology, VlanMode};
use crate::validate;

fn path(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(p)
}

fn fixture(files: &[&str]) -> Import {
    load(&files.iter().map(|f| path(f)).collect::<Vec<_>>()).unwrap()
}

fn node<'a>(t: &'a Topology, name: &str) -> &'a Node {
    t.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| {
        panic!(
            "ingen {name} i {:?}",
            t.nodes.iter().map(|n| &n.name).collect::<Vec<_>>()
        )
    })
}

fn cables<'a>(t: &'a Topology, a: &str, b: &str) -> Vec<&'a Link> {
    let (a, b) = (node(t, a).id, node(t, b).id);
    t.links
        .iter()
        .filter(|l| (l.a.node == a && l.b.node == b) || (l.a.node == b && l.b.node == a))
        .collect()
}

fn end<'a>(t: &'a Topology, name: &str, iface: &str) -> &'a crate::model::Iface {
    let id = node(t, name).id;
    t.links_of(id)
        .find_map(|l| l.ends_for(id).filter(|(e, _)| e.iface.name == iface))
        .map(|(e, _)| &e.iface)
        .unwrap_or_else(|| panic!("ingen {iface} på {name}"))
}

fn no_errors(t: &Topology) {
    let errors: Vec<String> = validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == validate::Severity::Error)
        .map(|p| p.message)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

/// Inget hemligt i ritningen eller rapporten.
fn no_secrets(i: &Import) {
    let all = format!("{}\n{}", i.topo.to_json().unwrap(), i.report.lines().join("\n"));
    for word in [
        "PAHITT",
        "pahitt",
        "hemligcommunity",
        "$1$",
        "$6$",
        "$9$",
        "HEMLIG",
    ] {
        assert!(!all.contains(word), "{word} finns kvar:\n{all}");
    }
}

fn text(i: &Import) -> String {
    i.report.lines().join("\n")
}

#[test]
fn formatet_kanns_igen() {
    for (f, v) in [
        ("blandat/imcisco.cfg", Vendor::Cisco),
        ("blandat/imjunos.conf", Vendor::Junos),
        ("blandat/immikro.rsc", Vendor::RouterOs),
        ("junos/EX1.set", Vendor::Junos),
        ("routeros/V6.rsc", Vendor::RouterOs),
        ("cisco/stick/R1.cfg", Vendor::Cisco),
        ("cisco/edge/EDGE.cfg", Vendor::Cisco),
    ] {
        assert_eq!(detect(&std::fs::read_to_string(path(f)).unwrap()), v, "{f}");
    }
    assert_eq!(Vendor::from_name("routeros"), Some(Vendor::RouterOs));
    assert_eq!(Vendor::from_name("auto"), None);
}

#[test]
fn junos_router() {
    let i = fixture(&["junos/R1.conf"]);
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    assert_eq!(t.name, "Import från Junos");
    let r = &node(t, "r1").ns;
    assert_eq!(r.gateway, "10.1.0.254");
    assert_eq!(r.routes[0].dest, "192.0.2.0/24");
    assert_eq!(end(t, "r1", "eth0").addrs, ["10.0.12.1/30"]);
    assert_eq!(end(t, "r1", "eth0").mtu, Some(1500), "ärvt ur gruppen");
    assert_eq!(end(t, "r1", "eth1").addrs, ["10.1.0.2/24", "2001:db8:1::2/64"]);
    assert!(!r.disable_ipv6);
    let v = &r.vrrp[0];
    assert_eq!((v.vrid, v.priority, v.address.as_str()), (7, 200, "10.1.0.1/24"));
    let o = r.routing.ospf.as_ref().unwrap();
    assert_eq!(o.router_id, "10.255.0.1");
    // Lösenordet på den första porten tar inte bort porten ur OSPF.
    let ifaces: Vec<(&str, bool)> = o.ifaces.iter().map(|x| (x.iface.as_str(), x.passive)).collect();
    assert_eq!(ifaces, [("eth0", false), ("eth1", true)], "{}", text(&i));
    let b = r.routing.bgp.as_ref().unwrap();
    assert_eq!((b.asn, b.neighbors[0].remote_as), (65001, 65002));
    assert!(b.redistribute_connected && b.neighbors[0].password.is_empty());
    assert_eq!(r.ntp_servers, ["192.0.2.123"]);
    assert_eq!(r.syslog_server, "192.0.2.99");
    assert!(node(t, "r1").lldp);
    assert_eq!(r.acls[0].name, "SKYDD");
    assert_eq!(r.acls[0].entries.len(), 3);
    assert_eq!(r.acl_bind[0].iface, "eth0");
    let report = text(&i);
    for want in [
        "r1: lösenord eller hash",
        "SNMP-community",
        "svarta hål-rutter",
        "loopback",
        "autentiseringen togs inte med",
    ] {
        assert!(report.contains(want), "{want} saknas:\n{report}");
    }
}

#[test]
fn junos_switchar_med_ae_och_irb() {
    let i = fixture(&["junos/EX1.set", "junos/EX2.set"]);
    let t = &i.topo;
    no_errors(t);
    assert_eq!(node(t, "ex1").kind, NodeKind::Switch);
    assert!(node(t, "ex1").switch.rstp);
    assert_eq!(node(t, "ex1").switch.priority, Some(4096));
    assert_eq!(node(t, "ex1").switch.vlan_names[&20], "gast");
    let trunk = cables(t, "ex1", "ex2");
    assert_eq!(trunk.len(), 2);
    assert!(trunk.iter().all(|l| l.bond.is_some()));
    assert_eq!(cables(t, "ex1", "ex1-l3").len(), 1);
    let subs: Vec<(u16, &str)> = end(t, "ex1-l3", "eth0")
        .vlans
        .iter()
        .map(|v| (v.vid, v.addrs[0].as_str()))
        .collect();
    assert_eq!(subs, [(10, "10.10.10.1/24"), (20, "10.10.20.1/24")]);
    let r = &node(t, "ex1-l3").ns;
    assert_eq!(r.dhcp_servers[0].iface, "eth0.10");
    assert_eq!(r.dhcp_servers[0].pool_start, "10.10.10.100");
    assert_eq!(r.routing.ospf.as_ref().unwrap().ifaces.len(), 3);
    assert!(text(&i).contains("fxp0"));
}

#[test]
fn junos_zoner_och_nat() {
    let i = fixture(&["junos/SRX.set"]);
    no_errors(&i.topo);
    let r = &node(&i.topo, "srx").ns;
    assert_eq!(r.nat_iface, "eth0");
    assert_eq!(r.firewall_zones.len(), 2);
    assert_eq!(r.firewall_rules.len(), 2);
    let f = &r.forwards[0];
    assert_eq!((f.external, f.to.as_str(), f.internal), (8080, "10.50.0.10", 80));
}

#[test]
fn junos_brandvagg_som_inte_gar_att_uttrycka_tas_inte_med() {
    let base = std::fs::read_to_string(path("junos/SRX.set")).unwrap();
    let extra = "set security policies from-zone inne to-zone ute policy x match source-address any\nset security policies from-zone inne to-zone ute policy x match destination-address any\nset security policies from-zone inne to-zone ute policy x match application junos-ftp\nset security policies from-zone inne to-zone ute policy x then deny\n";
    let i = import(&[("srx".into(), format!("{base}{extra}"))]).unwrap();
    let r = &node(&i.topo, "srx").ns;
    assert!(r.firewall_rules.is_empty() && r.firewall_zones.is_empty());
    assert!(text(&i).contains("brandväggen importerades inte"), "{}", text(&i));
}

#[test]
fn routeros_router_med_brygga() {
    let i = fixture(&["routeros/GW.rsc"]);
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    assert_eq!(t.name, "Import från RouterOS");
    let sw = node(t, "gw");
    assert!(sw.switch.stp && sw.switch.rstp);
    assert_eq!(sw.switch.priority, Some(4096));
    let r = &node(t, "gw-l3").ns;
    assert_eq!(r.gateway, "203.0.113.1");
    assert_eq!(r.nat_iface, "eth1");
    assert!(r.firewall);
    assert_eq!(r.forwards[0].to, "10.20.10.5");
    assert_eq!(r.dhcp_servers[0].iface, "eth0.10");
    assert_eq!(r.dhcp_servers[0].lease_secs, 600);
    assert_eq!(r.dhcp_servers[0].dns, ["10.20.10.1"]);
    assert_eq!(r.nameservers, ["192.0.2.53", "192.0.2.54"]);
    let vlans: Vec<VlanMode> = t
        .links_of(sw.id)
        .map(|l| l.ends_for(sw.id).unwrap().0.iface.vlan.clone())
        .collect();
    for want in [
        VlanMode::Access(10),
        VlanMode::Access(20),
        VlanMode::Trunk(vec![10, 20]),
    ] {
        assert!(vlans.contains(&want), "{vlans:?}");
    }
    let report = text(&i);
    for want in [
        "WireGuard",
        "fasta adresser",
        "bara kedjan forward",
        "SNMP sätts upp",
        "nyckel",
    ] {
        assert!(report.contains(want), "{want} saknas:\n{report}");
    }
}

#[test]
fn routeros_6() {
    let i = fixture(&["routeros/V6.rsc"]);
    no_secrets(&i);
    no_errors(&i.topo);
    let r = &node(&i.topo, "v6gw").ns;
    let o = r.routing.ospf.as_ref().unwrap();
    assert!(o.default_originate);
    assert_eq!(o.router_id, "10.255.1.1");
    assert_eq!(
        o.ifaces.iter().map(|x| (x.cost, x.passive)).collect::<Vec<_>>(),
        [(20, false), (0, true)]
    );
    let b = r.routing.bgp.as_ref().unwrap();
    assert_eq!((b.asn, b.networks.len()), (65010, 1));
    assert!(b.redistribute_connected);
}

#[test]
fn blandat_nat_far_kablar_och_vlan() {
    let i = fixture(&[
        "blandat/imcisco.cfg",
        "blandat/imjunos.conf",
        "blandat/immikro.rsc",
    ]);
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    assert_eq!(t.name, "Import av konfiguration");
    assert_eq!(cables(t, "imcisco", "imjunos").len(), 1, "{}", text(&i));
    let trunk = cables(t, "imjunos", "immikro");
    assert_eq!(trunk.len(), 1, "{}", text(&i));
    let port = trunk[0].ends_for(node(t, "immikro").id).unwrap().0;
    assert_eq!(port.iface.vlan, VlanMode::Trunk(vec![10, 20]));
    assert_eq!(port.iface.native_vlan, None);
    let subs: Vec<u16> = trunk[0]
        .ends_for(node(t, "imjunos").id)
        .unwrap()
        .0
        .iface
        .vlans
        .iter()
        .map(|v| v.vid)
        .collect();
    assert_eq!(subs, [10, 20]);
    for (name, ifaces) in [("imcisco", 2), ("imjunos", 3), ("immikro-l3", 3)] {
        let o = node(t, name).ns.routing.ospf.as_ref().unwrap();
        assert_eq!(o.ifaces.len(), ifaces, "{name}: {}", text(&i));
    }
    assert!(text(&i).contains("Format: imcisco: Cisco, imjunos: Junos, immikro: RouterOS."));
}

#[test]
fn hemligheter_fran_junos_och_routeros_tas_aldrig_med() {
    let junos = "set system host-name j\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\nset interfaces ge-0/0/0 description \"password HEMLIG0\"\nset system root-authentication encrypted-password \"$6$HEMLIG1\"\nset system login user a authentication plain-text-password-value HEMLIG2\nset snmp community HEMLIG3 authorization read-only\nset protocols bgp group g authentication-key \"$9$HEMLIG4\"\nset protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key HEMLIG5\nset protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key HEMLIG6\nset security ike policy p pre-shared-key ascii-text HEMLIG7\nset access profile p client c chap-secret HEMLIG8\nset system radius-server 10.0.0.2 secret HEMLIG9\nset system scripts op file HEMLIG10 source ftp://u:HEMLIG11@10.0.0.2/x\nset system ntp authentication-key 1 value HEMLIG12\nset groups g interfaces <*> unit 0 family inet filter input HEMLIGx secret HEMLIG13\nset apply-groups g\n";
    let routeros = "/system identity set name=m\n/ip address add address=10.0.1.1/24 interface=ether1 comment=\"password HEMLIG20\"\n/snmp community add name=HEMLIG21\n/snmp set trap-community=HEMLIG22\n/ppp secret add name=a password=HEMLIG23\n/ip ipsec identity add secret=HEMLIG24\n/interface wireguard add name=wg private-key=HEMLIG25 preshared-key=HEMLIG26\n/interface wireguard peers add public-key=HEMLIG27\n/interface wifi security add passphrase=HEMLIG28 wpa2-pre-shared-key=HEMLIG29\n/interface vrrp add name=v1 interface=ether1 password=HEMLIG30 authentication=simple\n/routing bgp connection add as=65000 remote.address=10.0.1.2 remote.as=65001 tcp-md5-key=HEMLIG31\n/routing ospf interface-template add area=backbone interfaces=ether1 auth=md5 auth-key=HEMLIG32\n/system script add name=s source=\"HEMLIG33\"\n/system scheduler add name=s on-event=\"HEMLIG34\"\n/tool e-mail set password=HEMLIG35 user=x\n/certificate add key-passphrase=HEMLIG36\n/user add name=u password=\"$1$HEMLIG37\"\n/ip hotspot user add password=HEMLIG38\n/foo bar HEMLIG39=1 secret-thing=HEMLIG40\n";
    let i = import(&[("j".into(), junos.into()), ("m".into(), routeros.into())]).unwrap();
    no_secrets(&i);
    assert!(i.report.secrets.len() >= 4, "{:?}", i.report.secrets);
    for json in [format!("{:?}", i.report), i.topo.to_json().unwrap()] {
        assert!(!json.contains("HEMLIG"), "{json}");
    }
}

/// Avhuggen och slumpad indata får inte ge panik.
#[test]
fn avhuggen_och_slumpad_indata_fran_junos_och_routeros() {
    let files = [
        "junos/R1.conf",
        "junos/EX1.set",
        "junos/SRX.set",
        "routeros/GW.rsc",
        "routeros/V6.rsc",
        "blandat/immikro.rsc",
        "blandat/imjunos.conf",
    ];
    let all: Vec<String> = files
        .iter()
        .map(|f| std::fs::read_to_string(path(f)).unwrap())
        .collect();
    let run = |v: Vendor, text: String| {
        let _ = import_as(&[("x".into(), text)], Some(v));
    };
    let vendor = |f: &str| {
        if f.contains("rsc") {
            Vendor::RouterOs
        } else {
            Vendor::Junos
        }
    };
    for (f, whole) in files.iter().zip(&all) {
        for at in (0..whole.len())
            .step_by(61)
            .filter(|&a| whole.is_char_boundary(a))
        {
            run(vendor(f), whole[..at].to_string());
            run(vendor(f), whole[at..].to_string());
        }
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    let lines: Vec<&str> = all.iter().flat_map(|a| a.lines()).collect();
    let junk = [
        "set ",
        "{",
        "}",
        ";",
        "[",
        "]",
        "\"",
        "\\",
        " ",
        "=",
        "/",
        ".",
        "<*>",
        "<",
        "#",
        "inactive:",
        "0",
        "4294967295",
        "99999999999",
        "address",
        "unit",
        "vlan",
        "1-4094",
        "all",
        "ae999",
        "irb",
        "vlan0",
        "255.255.255.255/32",
        "0.0.0.0/0",
        "::/129",
        "add ",
        "find",
        "interface=",
        "vlan-ids=1-4094",
        "å",
        "groups",
        "apply-groups",
        "deactivate ",
    ];
    for round in 0..300 {
        let v = if round % 2 == 0 {
            Vendor::Junos
        } else {
            Vendor::RouterOs
        };
        let mut out = String::from(if v == Vendor::Junos {
            "set system host-name z\n"
        } else {
            "/system identity set name=z\n"
        });
        for _ in 0..next(60) + 1 {
            let mut line = lines[next(lines.len())].to_string();
            for _ in 0..next(4) {
                let cut = next(line.len() + 1);
                if line.is_char_boundary(cut) {
                    line.insert_str(cut, junk[next(junk.len())]);
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
        run(v, out);
    }
}

#[test]
fn stora_indata_halls_inom_granserna() {
    let many: String = (0..3000)
        .map(|i| {
            format!(
                "set interfaces ge-0/0/{i} unit 0 family inet address 10.{}.{}.1/24\n",
                i / 250,
                i % 250
            )
        })
        .collect();
    let i = import(&[("x".into(), format!("set system host-name a\n{many}"))]).unwrap();
    assert!(i.topo.links.len() <= 500);
    let ros: String = (0..3000)
        .map(|i| {
            format!(
                "/ip address add address=10.{}.{}.1/24 interface=ether{i}\n",
                i / 250,
                i % 250
            )
        })
        .collect();
    assert!(import(&[("x".into(), ros)]).unwrap().topo.links.len() <= 500);
    // Grupper som försöker växa: varje port ärver varje rad.
    let groups: String = (0..500)
        .map(|i| {
            format!(
                "set groups g interfaces <*> unit 0 family inet address 10.1.{}.{}/24\n",
                i / 250,
                i % 250
            )
        })
        .collect();
    let _ = import(&[(
        "x".into(),
        format!("set system host-name a\n{groups}{many}set apply-groups g\n"),
    )]);
}

fn junos_text(text: &str) -> Import {
    super::import_as(&[("R9".into(), text.into())], Some(Vendor::Junos)).unwrap()
}

#[test]
fn junos_filter_med_flera_icmp_typer() {
    let i = junos_text(
        "set system host-name r9\n\
         set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n\
         set interfaces ge-0/0/0 unit 0 family inet filter input F\n\
         set firewall family inet filter F term a from protocol icmp\n\
         set firewall family inet filter F term a from icmp-type [ echo-request echo-reply ]\n\
         set firewall family inet filter F term a then accept\n",
    );
    let a = &node(&i.topo, "r9").ns.acls[0];
    let kinds: Vec<u8> = a.entries.iter().map(|e| e.icmp.unwrap().kind).collect();
    assert_eq!(kinds, [8, 0]);
}

#[test]
fn junos_forvald_policy() {
    let base = "set system host-name r9\n\
         set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n\
         set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24\n\
         set security zones security-zone a interfaces ge-0/0/0.0\n\
         set security zones security-zone b interfaces ge-0/0/1.0\n";
    let zones = |extra: &str| {
        let i = junos_text(&format!("{base}{extra}\n"));
        let z = &node(&i.topo, "r9").ns.firewall_zones;
        (z.iter().map(|z| z.policy).collect::<Vec<_>>(), text(&i))
    };
    use crate::model::FirewallAction::{Allow, Deny};
    assert_eq!(zones("").0, [Deny, Deny]);
    assert_eq!(
        zones("set security policies default-policy permit-all").0,
        [Allow, Allow]
    );
    // En global policy går inte att uttrycka: hellre ingen brandvägg än fel.
    let (z, report) = zones("set security policies global policy g match application any");
    assert!(z.is_empty());
    assert!(report.contains("importerades inte alls"), "{report}");
}
