//! Riktigt test av labbtesterna: ett nät med en brandvägg byggs, testerna körs med `natlabb
//! test`, och sedan ändras det byggda nätet utanför ritningen så att rätt test underkänns.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::process::Command;

use common::*;
use natlabb::deps;
use natlabb::frr::{Ospf, OspfIface};
use natlabb::labbtest;
use natlabb::model::{
    Appliance, FirewallAction, FirewallProto, FirewallRule, FirewallZone, NodeKind, Service, ServiceEngine,
    ServiceKind, Topology, VlanMode,
};
use natlabb::uppdrag::{Check, Proto};

const P: &str = "lbt";

fn reach(from: &str, to: &str, port: Option<u16>, ska: bool) -> Check {
    Check::Nar {
        fran: format!("{P}{from}"),
        till: format!("{P}{to}"),
        port,
        proto: Default::default(),
        byte: None,
        ska,
    }
}

/// En dator inifrån, en brandvägg som bara släpper in TCP 80 till webbservern.
fn firewall_lab() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &format!("{P}pc"));
    let web = t.add_appliance(Appliance::Webbserver, [400.0, 0.0]);
    t.node_mut(web).unwrap().name = format!("{P}web");
    let fw = node(&mut t, NodeKind::Router, &format!("{P}fw"));
    cable(
        &mut t,
        (pc, "eth0", Some("10.96.1.10/24")),
        (fw, "eth0", Some("10.96.1.1/24")),
    );
    cable(
        &mut t,
        (fw, "eth1", Some("10.96.2.1/24")),
        (web, "eth0", Some("10.96.2.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.96.1.1".into();
    t.node_mut(web).unwrap().ns.gateway = "10.96.2.1".into();
    let n = t.node_mut(fw).unwrap();
    n.ns.forwarding = true;
    n.ns.firewall_zones = vec![
        FirewallZone {
            name: "inside".into(),
            ifaces: vec!["eth0".into()],
            policy: FirewallAction::Deny,
        },
        FirewallZone {
            name: "dmz".into(),
            ifaces: vec!["eth1".into()],
            policy: FirewallAction::Deny,
        },
    ];
    n.ns.firewall_rules = vec![FirewallRule {
        in_zone: "inside".into(),
        out_zone: "dmz".into(),
        proto: FirewallProto::Tcp,
        port: 80,
        action: FirewallAction::Allow,
        ..FirewallRule::default()
    }];
    for (name, check) in [
        ("webben", reach("pc", "web", Some(80), true)),
        ("ingen ping in", reach("pc", "web", None, false)),
        ("webben pingar inte", reach("web", "pc", None, false)),
        (
            "webbservern kör",
            Check::Tjanst {
                enhet: format!("{P}web"),
                tjanst: ServiceKind::Web,
            },
        ),
    ] {
        labbtest::add(&mut t, name, check).unwrap();
    }
    t
}

/// `natlabb test` med en egen tillståndskatalog: (utgångskod, utdata).
fn cli(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .arg("test")
        .arg(dir.join("lab.json"))
        .args(args)
        .env("NATLABB_STATE_DIR", dir.join("state"))
        .env("LANG", "sv_SE.UTF-8")
        .env("LANGUAGE", "sv")
        .env("HOME", dir)
        .output()
        .expect("kunde inte starta natlabb");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    println!("$ natlabb test {args:?} -> {:?}\n{text}", o.status.code());
    (o.status.code().unwrap_or(-1), text)
}

fn has(text: &str, line: &str) -> bool {
    text.lines().any(|l| l == line)
}

#[test]
fn a_change_outside_the_drawing_fails_the_right_test() {
    if !real("a_change_outside_the_drawing_fails_the_right_test") {
        return;
    }
    for prog in ["nft", "ping", "nc", "ss", "nginx"] {
        if deps::find_in_path(prog).is_none() {
            panic!("{prog} saknas, men testet behöver det");
        }
    }
    let dir = std::env::temp_dir().join(format!("natlabb-labbtest-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let t = firewall_lab();
    t.save(&dir.join("lab.json")).unwrap();
    let fw = format!("{P}fw");
    let web = format!("{P}web");

    // Innan bygget går inget att prova i nätet, men ritningen går att prova.
    let (code, text) = cli(&dir, &[]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("Nätet är inte byggt."), "{text}");
    assert!(!text.contains("] godkänt: ingen ping in"), "{text}");
    assert_eq!(cli(&dir, &["--ritning"]).0, 0);

    let mut lab = Lab::new();
    lab.apply(&t);
    // Vänta tills webbservern lyssnar.
    let mut up = false;
    for _ in 0..120 {
        if ns(&format!("{P}pc"), &["nc", "-z", "-w", "1", "10.96.2.10", "80"]).ok {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(up, "webbservern startade aldrig");

    // 1. Allt godkänt.
    let (code, text) = cli(&dir, &[]);
    assert_eq!(code, 0, "{text}");
    assert!(has(&text, "[1] godkänt: webben"), "{text}");
    assert!(has(&text, "[2] godkänt: ingen ping in"), "{text}");
    assert!(
        text.contains("Godkända: 4, underkända: 0, gick inte att prova: 0."),
        "{text}"
    );

    // 2. En regel läggs till i brandväggen utanför ritningen: webben slutar svara.
    let o = ns(
        &fw,
        &[
            "nft",
            "insert",
            "rule",
            "ip",
            "natlabb_fw",
            "forward",
            "tcp",
            "dport",
            "80",
            "drop",
        ],
    );
    assert!(o.ok, "{}", o.text());
    let junit = dir.join("ut.xml");
    let (code, text) = cli(&dir, &["--junit", junit.to_str().unwrap()]);
    assert_eq!(code, 1, "{text}");
    assert!(has(&text, "[1] underkänt: webben"), "{text}");
    assert!(has(&text, "    Ritningen: godkänt"), "{text}");
    assert!(text.contains("Nätet: underkänt"), "{text}");
    assert!(has(&text, "[2] godkänt: ingen ping in"), "{text}");
    assert!(has(&text, "Gick sönder sedan sist: webben"), "{text}");
    let xml = std::fs::read_to_string(&junit).unwrap();
    assert!(
        xml.contains("failures=\"1\"") && xml.contains("<failure"),
        "{xml}"
    );

    // 3. Hela brandväggen tas bort: webben fungerar igen, men det som inte fick nå når.
    let o = ns(&fw, &["nft", "delete", "table", "ip", "natlabb_fw"]);
    assert!(o.ok, "{}", o.text());
    let (code, text) = cli(&dir, &[]);
    assert_eq!(code, 1, "{text}");
    assert!(has(&text, "[1] godkänt: webben"), "{text}");
    assert!(has(&text, "[2] underkänt: ingen ping in"), "{text}");
    assert!(has(&text, "[3] underkänt: webben pingar inte"), "{text}");
    assert!(has(&text, "Fungerar igen: webben"), "{text}");
    assert!(has(&text, "Gick sönder sedan sist: ingen ping in"), "{text}");

    // 4. Webbserverns länk tas ner: "når" underkänns, och "når inte" blir aldrig godkänt av det.
    let o = ns(&web, &["ip", "link", "set", "eth0", "down"]);
    assert!(o.ok, "{}", o.text());
    let (code, text) = cli(&dir, &["--bara", "webben"]);
    assert_eq!(code, 1, "{text}");
    assert!(has(&text, "[1] underkänt: webben"), "{text}");
    let (code, text) = cli(&dir, &["--bara", "ingen ping in"]);
    assert_eq!(code, 2, "{text}");
    assert!(has(&text, "[2] gick inte att prova: ingen ping in"), "{text}");
    assert!(text.contains("är inte ansluten"), "{text}");

    // Ett okänt namn är ett fel, inte ett underkänt test.
    assert_eq!(cli(&dir, &["--bara", "finns-inte"]).0, 2);
    drop(lab);
    assert!(!netns_exists(&fw));
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------- adresser, VLAN, rutter och UDP-portar i nätet

const M: &str = "lbm";

fn name(n: &str) -> String {
    format!("{M}{n}")
}

/// pc, srv och r1 i VLAN 10 på en Linuxbrygga, r1 -- r2 med OSPF, och bakom r2 en värd i
/// VLAN 20 på en Open vSwitch. srv har DNS, NTP, loggserver och SNMP.
fn measured_lab(ovs: bool) -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &name("pc"));
    let srv = node(&mut t, NodeKind::Pc, &name("srv"));
    let r1 = node(&mut t, NodeKind::Router, &name("r1"));
    let r2 = node(&mut t, NodeKind::Router, &name("r2"));
    let far = node(&mut t, NodeKind::Pc, &name("far"));
    let sw = node(&mut t, NodeKind::Switch, &name("sw"));
    let kind = if ovs {
        NodeKind::OvsSwitch
    } else {
        NodeKind::Switch
    };
    let sw2 = node(&mut t, kind, &name("sw2"));
    for (n, dev, port, addr, vlan, s) in [
        (pc, "eth0", "pc", "10.97.1.10/24", 10, sw),
        (srv, "eth0", "srv", "10.97.1.20/24", 10, sw),
        (r1, "eth0", "r1", "10.97.1.1/24", 10, sw),
        (r2, "eth1", "r2", "10.97.3.1/24", 20, sw2),
        (far, "eth0", "far", "10.97.3.10/24", 20, sw2),
    ] {
        let port = name(&format!("p{port}"));
        let l = cable(&mut t, (n, dev, Some(addr)), (s, &port, None));
        end(&mut t, l, s).vlan = VlanMode::Access(vlan);
    }
    cable(
        &mut t,
        (r1, "eth1", Some("10.97.12.1/24")),
        (r2, "eth0", Some("10.97.12.2/24")),
    );
    for (n, gw) in [(pc, "10.97.1.1"), (srv, "10.97.1.1"), (far, "10.97.3.1")] {
        t.node_mut(n).unwrap().ns.gateway = gw.into();
    }
    for r in [r1, r2] {
        let n = t.node_mut(r).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(Ospf {
            ifaces: ["eth0", "eth1"]
                .map(|i| OspfIface {
                    iface: i.into(),
                    ..OspfIface::default()
                })
                .to_vec(),
            hello: 1,
            ..Ospf::default()
        });
    }
    t.node_mut(srv).unwrap().ns.services = [
        (ServiceKind::Dns, ServiceEngine::Dnsmasq),
        (ServiceKind::Ntp, ServiceEngine::Chrony),
        (ServiceKind::Syslog, ServiceEngine::Rsyslog),
        (ServiceKind::Snmp, ServiceEngine::Snmpd),
    ]
    .into_iter()
    .map(|(kind, engine)| Service {
        kind,
        engine,
        ..Service::default()
    })
    .collect();

    let udp = |port: u16, ska: bool| Check::Nar {
        fran: name("pc"),
        till: name("srv"),
        port: Some(port),
        proto: Proto::Udp,
        byte: None,
        ska,
    };
    for (title, check) in [
        (
            "adress",
            Check::Adress {
                enhet: name("pc"),
                granssnitt: "eth0".into(),
                nat: "10.97.1.0/24".into(),
            },
        ),
        (
            "vlan",
            Check::Vlan {
                enhet: name("sw"),
                port: name("ppc"),
                vlan: 10,
            },
        ),
        (
            "vlan2",
            Check::Vlan {
                enhet: name("sw2"),
                port: name("pfar"),
                vlan: 20,
            },
        ),
        (
            "rutt",
            Check::Rutt {
                enhet: name("r1"),
                mal: "10.97.3.0/24".into(),
                via: "10.97.12.2".into(),
            },
        ),
        ("dns", udp(53, true)),
        ("ntp", udp(123, true)),
        ("syslog", udp(514, true)),
        ("snmp", udp(161, true)),
        ("snmp spärrad", udp(161, false)),
        ("tom port spärrad", udp(999, false)),
    ] {
        labbtest::add(&mut t, title, check).unwrap();
    }
    t
}

/// Väntar tills `ready` gäller, högst en minut.
fn wait(what: &str, ready: impl Fn() -> bool) {
    for _ in 0..120 {
        if ready() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("{what} blev aldrig klart");
}

/// Det sammanställda utfallet för ett test i utdatan: raden och det som hör till den.
fn block_of<'a>(text: &'a str, title: &str) -> (&'a str, String) {
    let mut lines = text.lines().skip_while(|l| !l.ends_with(&format!(": {title}")));
    let head = lines.next().unwrap_or_else(|| panic!("{title} saknas: {text}"));
    let rest: Vec<&str> = lines.take_while(|l| l.starts_with(' ')).collect();
    (head, rest.join("\n"))
}

/// Alla tester i en körning: (namn, utfall, vad som ska stå under).
#[track_caller]
fn outcomes(dir: &Path, want: &[(&str, &str, &str)]) {
    // En körning för alla: varje start av programmet tar tid i en emulerad maskin.
    let (_, text) = cli(dir, &[]);
    for (title, status, part) in want {
        let (head, rest) = block_of(&text, title);
        assert!(head.contains(&format!("] {status}: ")), "{title}: {head}\n{rest}");
        assert!(rest.contains(part), "{title} saknar {part:?}: {rest}");
    }
}

const OK: &str = "godkänt";
const FAIL: &str = "underkänt";
const UNKNOWN: &str = "gick inte att prova";

fn measured(ovs: bool) {
    for prog in ["nft", "ss", "vtysh", "dnsmasq", "chronyd", "rsyslogd", "snmpd"] {
        if prog != "vtysh" && deps::find_in_path(prog).is_none() {
            panic!("{prog} saknas, men testet behöver det");
        }
    }
    let dir = std::env::temp_dir().join(format!("natlabb-labbmat-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let t = measured_lab(ovs);
    t.save(&dir.join("lab.json")).unwrap();
    let (pc, srv, r1) = (name("pc"), name("srv"), name("r1"));

    let mut lab = Lab::new();
    lab.apply(&t);
    wait("tjänsterna", || {
        let udp = ns(&srv, &["ss", "-Hlnu"]).stdout;
        [":53 ", ":123 ", ":514 ", ":161 "]
            .iter()
            .all(|p| udp.contains(p))
    });
    wait("OSPF", || {
        ns(&r1, &["ip", "route", "show", "10.97.3.0/24"])
            .stdout
            .contains("via 10.97.12.2")
    });
    // Spärra SNMP i servern för det ena fallet.
    let block = || {
        let o = ns(
            &srv,
            &[
                "nft",
                "table inet sparr { chain in { type filter hook input priority 0; udp dport 161 drop; }; }",
            ],
        );
        assert!(o.ok, "{}", o.text());
    };

    // Allt stämmer.
    outcomes(
        &dir,
        &[
            ("adress", OK, "eth0 har 10.97.1.10/24"),
            ("vlan", OK, "VLAN 10 otaggat"),
            ("vlan2", OK, "VLAN 20 otaggat"),
            ("rutt", OK, "protokoll OSPF"),
            ("dns", OK, "DNS-frågan"),
            ("ntp", OK, "fick svar"),
            ("syslog", OK, "står i loggen"),
            ("snmp", OK, "förbi brandväggen"),
            // Porten är öppen: "når inte" underkänns.
            ("snmp spärrad", FAIL, "kom fram till"),
            // Inget lyssnar: aldrig godkänt.
            ("tom port spärrad", UNKNOWN, "tjänsten kör inte"),
        ],
    );

    // Fel som görs för hand: spärr i servern, ändrad adress, ändrade VLAN och en bättre rutt
    // åt fel håll.
    block();
    let port = name("ppc");
    let far = name("pfar");
    assert!(run(&["bridge", "vlan", "del", "dev", &port, "vid", "10"]).ok);
    assert!(
        run(&[
            "bridge", "vlan", "add", "dev", &port, "vid", "30", "pvid", "untagged"
        ])
        .ok
    );
    if ovs {
        assert!(run(&["ovs-vsctl", "set", "port", &far, "tag=21"]).ok);
    } else {
        assert!(run(&["bridge", "vlan", "del", "dev", &far, "vid", "20"]).ok);
        assert!(
            run(&[
                "bridge", "vlan", "add", "dev", &far, "vid", "21", "pvid", "untagged"
            ])
            .ok
        );
    }
    let o = ns(
        &r1,
        &[
            "ip",
            "route",
            "add",
            "10.97.3.0/24",
            "via",
            "10.97.12.9",
            "dev",
            "eth1",
        ],
    );
    assert!(o.ok, "{}", o.text());
    outcomes(
        &dir,
        &[
            ("vlan", FAIL, "VLAN 30"),
            ("vlan2", FAIL, "VLAN 21"),
            ("rutt", FAIL, "inte via 10.97.12.2"),
        ],
    );

    // VLAN tillbaka: spärren stoppar SNMP, och "når inte" blir godkänt för att paketet inte
    // kom fram. Sedan ändras datorns adress.
    assert!(run(&["bridge", "vlan", "del", "dev", &port, "vid", "30"]).ok);
    assert!(
        run(&[
            "bridge", "vlan", "add", "dev", &port, "vid", "10", "pvid", "untagged"
        ])
        .ok
    );
    outcomes(
        &dir,
        &[
            ("snmp", FAIL, "kom aldrig fram"),
            // Ritningen vet inget om spärren, så testet är underkänt trots att nätet stoppar.
            ("snmp spärrad", FAIL, "Nätet: godkänt (Mätt: blockerad."),
        ],
    );
    let o = ns(&srv, &["nft", "delete", "table", "inet", "sparr"]);
    assert!(o.ok, "{}", o.text());
    for args in [
        &["ip", "addr", "flush", "dev", "eth0"][..],
        &["ip", "addr", "add", "10.97.9.9/24", "dev", "eth0"],
    ] {
        assert!(ns(&pc, args).ok);
    }
    let (code, text) = cli(&dir, &["--bara", "adress"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("10.97.9.9/24"), "{text}");

    // Adressen tillbaka, och SNMP-agenten stoppas.
    for args in [
        &["ip", "addr", "flush", "dev", "eth0"][..],
        &["ip", "addr", "add", "10.97.1.10/24", "dev", "eth0"],
        &["ip", "route", "add", "default", "via", "10.97.1.1"],
    ] {
        assert!(ns(&pc, args).ok);
    }
    let node_id = t.nodes.iter().find(|n| n.name == srv).unwrap();
    let snmp = node_id
        .ns
        .services
        .iter()
        .position(|s| s.kind == ServiceKind::Snmp)
        .unwrap();
    let file = format!("{}/service.pid", natlabb::services::paths(&srv, snmp).dir);
    let pid = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{file}: {e}"));
    assert!(run(&["kill", pid.trim()]).ok);
    wait("att SNMP slutar lyssna", || {
        !ns(&srv, &["ss", "-Hlnu"]).stdout.contains(":161 ")
    });
    outcomes(
        &dir,
        &[
            ("snmp", FAIL, "inget lyssnar"),
            ("snmp spärrad", FAIL, "tjänsten kör inte"),
        ],
    );

    // Inga tillfälliga räknare ligger kvar.
    let tables = ns(&srv, &["nft", "list", "tables"]);
    assert!(
        tables.ok && !tables.stdout.contains("natlabb_prov_"),
        "{}",
        tables.text()
    );

    drop(lab);
    assert!(!netns_exists(&srv));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn addresses_vlans_routes_and_udp_are_measured_in_the_built_net() {
    if !real("addresses_vlans_routes_and_udp_are_measured_in_the_built_net") {
        return;
    }
    measured(have_ovs());
}
