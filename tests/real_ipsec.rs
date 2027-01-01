//! Riktiga tester av IPsec (strongSwan, IKEv2) mellan två gateways. Körs bara
//! med `NATLABB_REAL=1` som root (se `common::real`), och bara när `charon`,
//! `swanctl` och `tcpdump` finns på datorn. Namnen har prefixet `ipsec`.
//!
//! Det andra testet kräver också att kärnan har ESP (`CONFIG_INET_ESP`, modulen
//! `esp4`): finns den inte hoppar testet över ESP-delen med en notis.

mod common;

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use natlabb::deps;
use natlabb::ipsec;
use natlabb::model::{NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::services;

/// Två gateways med en dator bakom var sin och en kabel mellan sig. Kabeln
/// mellan gatewayerna är tunneln; `vpn_networks` är näten bakom varje gateway.
/// Ger topologin, den första datorn och den andra gatewayn.
fn ipsec_lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "ipsecsw1");
    let sw2 = node(&mut t, NodeKind::Switch, "ipsecsw2");
    let gw1 = node(&mut t, NodeKind::Router, "ipsecgw1");
    let gw2 = node(&mut t, NodeKind::Router, "ipsecgw2");
    let pc1 = node(&mut t, NodeKind::Pc, "ipsecpc1");
    let pc2 = node(&mut t, NodeKind::Pc, "ipsecpc2");

    cable(
        &mut t,
        (sw1, "ipsec-s1a", None),
        (gw1, "eth0", Some("10.87.1.1/24")),
    );
    cable(
        &mut t,
        (sw1, "ipsec-s1b", None),
        (pc1, "eth0", Some("10.87.1.10/24")),
    );
    cable(
        &mut t,
        (sw2, "ipsec-s2a", None),
        (gw2, "eth0", Some("10.87.2.1/24")),
    );
    cable(
        &mut t,
        (sw2, "ipsec-s2b", None),
        (pc2, "eth0", Some("10.87.2.10/24")),
    );
    // Kabeln mellan gatewayerna: ändpunkterna för tunneln.
    cable(
        &mut t,
        (gw1, "eth1", Some("10.87.0.1/24")),
        (gw2, "eth1", Some("10.87.0.2/24")),
    );

    for (id, net) in [(gw1, "10.87.1.0/24"), (gw2, "10.87.2.0/24")] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            vpn_networks: vec![net.into()],
            ..Service::default()
        }];
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.87.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.87.2.1".into();
    (t, pc1, gw2)
}

/// Tjänstekatalogen för gatewayn.
fn dir(gw: &str) -> String {
    format!("{}/{gw}/s0", services::RUN_DIR)
}

/// Innehållet i gatewayns loggfiler i tjänstekatalogen, för felmeddelanden.
fn logs(gw: &str) -> String {
    let mut out = String::new();
    for f in ["error.log", "run/charon.log"] {
        let body = std::fs::read_to_string(format!("{}/{f}", dir(gw))).unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("--- {gw}: {f} ---\n{body}\n"));
    }
    out
}

/// Diagnos för båda gatewayerna: XFRM-tillstånd och -policyer, rutter, SA:er
/// och loggar.
fn diag(t: &Topology) -> String {
    let mut out = String::new();
    for gw in ["ipsecgw1", "ipsecgw2"] {
        for argv in [
            vec!["ip", "-s", "xfrm", "state"],
            vec!["ip", "-s", "xfrm", "policy"],
            vec!["ip", "route"],
            vec!["nft", "list", "ruleset"],
        ] {
            out.push_str(&format!(
                "--- {gw}: {} ---\n{}\n",
                argv.join(" "),
                ns(gw, &argv).text()
            ));
        }
        out.push_str(&format!(
            "--- {gw}: swanctl --list-sas ---\n{}\n",
            list_sas(t, gw).text()
        ));
        out.push_str(&logs(gw));
    }
    out
}

/// Bygger labbet. Misslyckas bygget skrivs gatewayernas loggar ut innan
/// nedrivningen tar bort dem.
fn build(lab: &mut Lab, t: &Topology) {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lab.apply(t)));
    if let Err(e) = r {
        for gw in ["ipsecgw1", "ipsecgw2"] {
            eprintln!("{}", logs(gw));
        }
        std::panic::resume_unwind(e);
    }
}

/// `swanctl --list-sas` mot gatewayns egen vici-socket, som liveinfon kör det.
fn list_sas(t: &Topology, gw: &str) -> Out {
    let n = t.nodes.iter().find(|n| n.name == gw).unwrap();
    let argv = ipsec::list_sas_argv(gw, &n.ns.services[0], 0);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    ns(gw, &argv)
}

/// Väntar tills IKE-SA:n är uppe (`ESTABLISHED`) på gatewayn.
fn wait_ike_sa(t: &Topology, gw: &str) -> Out {
    let mut last = list_sas(t, gw);
    for _ in 0..30 {
        if last.stdout.contains("ESTABLISHED") {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
        last = list_sas(t, gw);
    }
    last
}

/// Pid:en i gatewayns `service.pid`.
fn charon_pid(gw: &str) -> Option<u32> {
    std::fs::read_to_string(format!("{}/service.pid", dir(gw)))
        .ok()
        .and_then(|s| services::parse_pid(&s))
}

fn alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Finns allt som testet behöver på datorn?
fn have_tools(test: &str) -> bool {
    for prog in ["swanctl", "tcpdump"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if ipsec::charon_path().is_none() {
        eprintln!("SKIPPAR {test}: charon saknas (strongswan-charon)");
        return false;
    }
    true
}

/// Kan kärnan lägga in en ESP-SA? Utan `esp4` (`CONFIG_INET_ESP`) går ingen
/// IPsec-trafik, hur charon än är konfigurerat.
fn kernel_has_esp() -> bool {
    let probe = "ipsecprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(
        probe,
        &[
            "ip",
            "xfrm",
            "state",
            "add",
            "src",
            "10.0.0.1",
            "dst",
            "10.0.0.2",
            "proto",
            "esp",
            "spi",
            "0x100",
            "reqid",
            "1",
            "mode",
            "tunnel",
            "auth",
            "hmac(sha256)",
            "0x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "enc",
            "cbc(aes)",
            "0x00112233445566778899aabbccddeeff",
        ],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// Fångar första ESP- eller ICMP-paketet på gränssnittet. `timeout` gör att
/// tcpdump inte väntar för evigt om inget paket kommer.
fn capture(nsp: &str, iface: &str) -> Child {
    // Tiden räknas från start, och `-c 1` avslutar så fort paketet syns.
    Command::new("timeout")
        .args([
            "60", "ip", "netns", "exec", nsp, "tcpdump", "-n", "-c", "1", "-i", iface, "esp", "or", "icmp",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kunde inte starta tcpdump")
}

#[test]
fn each_namespace_gets_its_own_charon_and_ike_sa() {
    if !real("each_namespace_gets_its_own_charon_and_ike_sa") {
        return;
    }
    if !have_tools("each_namespace_gets_its_own_charon_and_ike_sa") {
        return;
    }
    let (t, _, _) = ipsec_lab();
    let mut lab = Lab::new();
    build(&mut lab, &t);

    // Varje gateway har en egen charon med egna filer, utan krock.
    let (p1, p2) = (charon_pid("ipsecgw1"), charon_pid("ipsecgw2"));
    let (Some(p1), Some(p2)) = (p1, p2) else {
        panic!(
            "charon startade inte i båda gatewayerna: {p1:?} {p2:?}\n{}{}",
            logs("ipsecgw1"),
            logs("ipsecgw2")
        );
    };
    assert_ne!(p1, p2, "båda gatewayerna delar en charon");
    assert!(alive(p1) && alive(p2), "charon kör inte: {p1} {p2}");
    for gw in ["ipsecgw1", "ipsecgw2"] {
        let d = dir(gw);
        assert!(
            std::path::Path::new(&format!("{d}/run/charon.vici")).exists(),
            "{gw} saknar vici-socket\n{}",
            logs(gw)
        );
        // pid-filen som charon skriver ligger i tjänstekatalogen, och
        // stroke-socketen (charon.ctl) skapas inte.
        let own = std::fs::read_to_string(format!("{d}/run/charon.pid")).unwrap_or_default();
        assert_eq!(
            own.trim().parse::<u32>().ok(),
            charon_pid(gw),
            "{gw}: charon.pid och service.pid skiljer sig"
        );
        assert!(!std::path::Path::new(&format!("{d}/run/charon.ctl")).exists());
        // Datorns egen /run rörs inte.
        assert!(!std::path::Path::new("/run/charon.vici").exists());
    }
    assert!(!std::path::Path::new("/var/run/charon.ctl").exists());

    // IKE-SA:n kommer upp i båda ändarna, och liveinfon kan sammanfatta den.
    for gw in ["ipsecgw1", "ipsecgw2"] {
        let sas = wait_ike_sa(&t, gw);
        assert!(
            sas.stdout.contains("ESTABLISHED"),
            "ingen IKE-SA i {gw}: {}\n{}",
            sas.text(),
            logs(gw)
        );
        assert!(sas.stdout.contains("10.87.0.1") && sas.stdout.contains("10.87.0.2"));
        assert!(ipsec::sa_summary(&sas.stdout).starts_with("1 IKE-SA"));
    }

    // Nedrivningen stoppar båda charon-processerna och tar bort filerna.
    lab.teardown();
    for _ in 0..40 {
        if !alive(p1) && !alive(p2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(!alive(p1) && !alive(p2), "charon lever kvar efter nedrivningen");
    assert!(!std::path::Path::new(&dir("ipsecgw1")).exists());
}

/// Stoppar och startar gatewayns charon, som knappen i inspektorn gör.
fn restart(t: &Topology, gw: &str) {
    let n = t.nodes.iter().find(|n| n.name == gw).unwrap();
    let (stop, start) = services::restart_argv(n, 0);
    for argv in [stop, services::in_ns(n, start)] {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = run(&argv);
        assert!(out.ok, "{gw}: {}\n{}", out.text(), logs(gw));
    }
}

/// `swanctl` i gatewayns mountnamnrymd.
fn swanctl(gw: &str, args: &[&str]) -> Out {
    let pid = charon_pid(gw).expect("ingen charon").to_string();
    let mut argv = vec!["nsenter", "-t", &pid, "-m", "-n", "swanctl"];
    argv.extend(args);
    run(&argv)
}

/// Pingar från `from` tills det går (trafiken tar upp tunneln igen).
fn ping_until_up(t: &Topology, from: &str, to: &str) {
    for _ in 0..30 {
        if ping_ok(from, to).ok {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    panic!("tunneln kom aldrig upp igen ({from} till {to})\n{}", diag(t));
}

#[test]
fn ipsec_tunnel_recovers_from_refusal_and_peer_restart() {
    let name = "ipsec_tunnel_recovers_from_refusal_and_peer_restart";
    if !real(name) || !have_tools(name) {
        return;
    }
    if !kernel_has_esp() {
        eprintln!("SKIPPAR {name}: kärnan saknar ESP (esp4)");
        return;
    }
    let (t, _, _) = ipsec_lab();
    let mut lab = Lab::new();
    build(&mut lab, &t);
    wait_ike_sa(&t, "ipsecgw1");

    // gw2 kör men har ingen anslutning inläst, som under en långsam start:
    // gw1 nekas när den kopplar upp sig.
    let out = swanctl("ipsecgw2", &["--load-conns", "--file", "/dev/null"]);
    assert!(out.ok, "{}", out.text());
    restart(&t, "ipsecgw1");
    let refused = || {
        std::fs::read_to_string(format!("{}/run/charon.log", dir("ipsecgw1")))
            .is_ok_and(|l| l.contains("NO_PROPOSAL_CHOSEN"))
    };
    for _ in 0..60 {
        if refused() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(refused(), "gw1 nekades inte\n{}", logs("ipsecgw1"));
    assert!(!list_sas(&t, "ipsecgw1").stdout.contains("ESTABLISHED"));
    let out = swanctl("ipsecgw2", &["--load-all"]);
    assert!(out.ok, "{}", out.text());
    // Bara trafik från den sida som kopplar upp sig: tunneln kommer upp.
    ping_until_up(&t, "ipsecpc1", "10.87.2.10");

    // Den svarande gatewayn startas om och säger upp SA:n. Trafik från andra
    // sidan tar upp den igen.
    restart(&t, "ipsecgw2");
    ping_until_up(&t, "ipsecpc1", "10.87.2.10");
    let sas = wait_ike_sa(&t, "ipsecgw1");
    assert!(sas.stdout.contains("ESTABLISHED"), "{}", diag(&t));
}

#[test]
fn ipsec_tunnel_carries_esp_between_two_gateways() {
    if !real("ipsec_tunnel_carries_esp_between_two_gateways") {
        return;
    }
    if !have_tools("ipsec_tunnel_carries_esp_between_two_gateways") {
        return;
    }
    if !kernel_has_esp() {
        eprintln!(
            "SKIPPAR ipsec_tunnel_carries_esp_between_two_gateways: kärnan saknar ESP \
             (CONFIG_INET_ESP / esp4), så ingen IPsec-trafik kan gå"
        );
        return;
    }
    let (t, _, _) = ipsec_lab();
    let mut lab = Lab::new();
    build(&mut lab, &t);
    for gw in ["ipsecgw1", "ipsecgw2"] {
        let sas = wait_ike_sa(&t, gw);
        assert!(
            sas.stdout.contains("ESTABLISHED"),
            "ingen IKE-SA i {gw}: {}\n{}",
            sas.text(),
            logs(gw)
        );
    }

    // Datorerna bakom var sin gateway når varandra genom tunneln.
    let p = ping_ok("ipsecpc1", "10.87.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}\n{}", p.text(), diag(&t));
    let p = ping_ok("ipsecpc2", "10.87.1.10");
    assert!(p.ok, "pc2 når inte pc1 genom tunneln: {}\n{}", p.text(), diag(&t));

    // En CHILD-SA är uppe och räknarna visar trafiken.
    let sas = list_sas(&t, "ipsecgw1");
    assert!(
        sas.stdout.contains("INSTALLED"),
        "ingen CHILD-SA: {}\n{}",
        sas.text(),
        diag(&t)
    );
    assert!(
        sas.stdout.contains("10.87.1.0/24") && sas.stdout.contains("10.87.2.0/24"),
        "{}",
        diag(&t)
    );
    let summary = ipsec::sa_summary(&sas.stdout);
    assert!(summary.contains("1 CHILD-SA"), "{summary}\n{}", diag(&t));
    assert!(
        !summary.contains("in 0 byte"),
        "räknarna står still: {summary}\n{}",
        diag(&t)
    );

    // Trafiken gick genom tunneln, inte förbi den: på kabeln syns ESP, inte
    // ICMP-paketet.
    let dump = listening(capture("ipsecgw1", "eth1"));
    let p = ping_ok("ipsecpc1", "10.87.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}\n{}", p.text(), diag(&t));
    let text = dump.text();
    assert!(
        text.contains("ESP"),
        "kabeln visade inget ESP-paket: {text}\n{}",
        diag(&t)
    );
    assert!(
        !text.contains("ICMP"),
        "ICMP gick okapslat på kabeln: {text}\n{}",
        diag(&t)
    );
}
