//! Riktigt test av labbtesterna: ett nät med en brandvägg byggs, testerna körs med `natlabb
//! test`, och sedan ändras det byggda nätet utanför ritningen så att rätt test underkänns.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::process::Command;

use common::*;
use natlabb::deps;
use natlabb::labbtest;
use natlabb::model::{
    Appliance, FirewallAction, FirewallProto, FirewallRule, FirewallZone, NodeKind, Topology,
};
use natlabb::uppdrag::Check;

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
                tjanst: natlabb::model::ServiceKind::Web,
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
