//! Riktiga tester av IPsec med certifikat: rätt certifikat ger en krypterad
//! tunnel, utgångna, spärrade, felsignerade och feladresserade certifikat ger
//! ingen. Körs bara med `NATLABB_REAL=1` som root (se `common::real`). Namnen
//! har prefixet `ipsecc`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;
use natlabb::deps;
use natlabb::ipsec;
use natlabb::ipsec_cert;
use natlabb::model::{IpsecAuth, IpsecCert, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::{plan, services};

/// pc1 - gw1 = gw2 - pc2 utan switchar. Ger topologin och gatewayernas id.
fn cert_lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let gw1 = node(&mut t, NodeKind::Router, "ipseccgw1");
    let gw2 = node(&mut t, NodeKind::Router, "ipseccgw2");
    let pc1 = node(&mut t, NodeKind::Pc, "ipseccpc1");
    let pc2 = node(&mut t, NodeKind::Pc, "ipseccpc2");
    cable(
        &mut t,
        (pc1, "eth0", Some("10.86.1.10/24")),
        (gw1, "eth0", Some("10.86.1.1/24")),
    );
    cable(
        &mut t,
        (pc2, "eth0", Some("10.86.2.10/24")),
        (gw2, "eth0", Some("10.86.2.1/24")),
    );
    cable(
        &mut t,
        (gw1, "eth1", Some("10.86.0.1/24")),
        (gw2, "eth1", Some("10.86.0.2/24")),
    );
    for (id, net) in [(gw1, "10.86.1.0/24"), (gw2, "10.86.2.0/24")] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            vpn_networks: vec![net.into()],
            ipsec_auth: IpsecAuth::Certificate,
            ..Service::default()
        }];
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.86.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.86.2.1".into();
    (t, gw1, gw2)
}

fn dir(gw: &str) -> String {
    format!("{}/{gw}/s0", services::RUN_DIR)
}

fn read(gw: &str, f: &str) -> String {
    std::fs::read_to_string(format!("{}/{f}", dir(gw))).unwrap_or_else(|e| format!("({e})"))
}

fn logs() -> String {
    let mut out = String::new();
    for gw in ["ipseccgw1", "ipseccgw2"] {
        for f in ["error.log", "run/charon.log"] {
            out.push_str(&format!("--- {gw}: {f} ---\n{}\n", read(gw, f)));
        }
    }
    out
}

/// Listskriptets utskrift, som inspektorn och felsökningen läser den.
fn status(t: &Topology, gw: &str) -> String {
    let n = t.nodes.iter().find(|n| n.name == gw).unwrap();
    let argv = ipsec::list_sas_argv(gw, &n.ns.services[0], 0);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    ns(gw, &argv).text()
}

/// Väntar tills `done` är sant för listskriptets utskrift.
fn wait_status(t: &Topology, gw: &str, done: &dyn Fn(&str) -> bool) -> String {
    let mut last = status(t, gw);
    for _ in 0..80 {
        if done(&last) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        last = status(t, gw);
    }
    last
}

fn have_tools(test: &str) -> bool {
    for prog in ["swanctl", "tcpdump", "openssl"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if ipsec::charon_path().is_none() {
        eprintln!("SKIPPAR {test}: charon saknas (strongswan-charon)");
        return false;
    }
    // Utan ESP går ingen trafik.
    let probe = "ipseccprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    run(&["ip", "netns", "add", probe]);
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
    if !ok {
        eprintln!("SKIPPAR {test}: kärnan saknar ESP (esp4)");
    }
    ok
}

fn pki_leftovers() -> Vec<String> {
    std::fs::read_dir("/run/natlabb")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ipsec-pki"))
        .collect()
}

fn mode(path: &str) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .permissions()
        .mode()
        & 0o777
}

/// Nycklarnas rättigheter, och att inget hemligt finns i loggar eller utskrifter.
fn check_secrets(t: &Topology) {
    for gw in ["ipseccgw1", "ipseccgw2"] {
        let d = dir(gw);
        for sub in ["", "/swanctl", "/swanctl/private"] {
            assert_eq!(mode(&format!("{d}{sub}")), 0o700, "{gw}{sub}");
        }
        assert_eq!(mode(&format!("{d}/swanctl/private/gw.key")), 0o600);
        let key = read(gw, "swanctl/private/gw.key");
        let body = key.lines().nth(1).expect("ingen nyckel").to_string();
        assert!(key.contains("PRIVATE KEY"));
        // Varken loggar, listutskrift eller plan innehåller nyckeln.
        let planned = plan::build_plan(t, &Default::default());
        let text = format!(
            "{}{}{}{}",
            logs(),
            status(t, gw),
            plan::to_shell_script(&planned, false),
            planned
                .cmds()
                .map(|c| c.argv.join(" "))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(!text.contains(&body), "nyckeln läckte från {gw}");
        assert!(!text.contains("PRIVATE KEY"), "privat nyckel i utskriften");
        // CA-nyckeln sparas inte alls.
        for f in ["x509ca", "private"] {
            assert!(!std::path::Path::new(&format!("{d}/swanctl/{f}/ca.key")).exists());
        }
    }
    assert!(pki_leftovers().is_empty(), "{:?}", pki_leftovers());
}

/// Tunneln är uppe, pingen går och kabeln mellan gatewayerna visar ESP.
fn assert_tunnel(t: &Topology) {
    for gw in ["ipseccgw1", "ipseccgw2"] {
        let s = wait_status(t, gw, &|s| s.contains("INSTALLED"));
        assert!(
            s.contains("ESTABLISHED") && s.contains("INSTALLED"),
            "ingen tunnel i {gw}: {s}\n{}",
            logs()
        );
    }
    let p = ping_ok("ipseccpc1", "10.86.2.10");
    assert!(p.ok, "pc1 når inte pc2: {}\n{}", p.text(), logs());
    let dump = listening(
        Command::new("timeout")
            .args([
                "20",
                "ip",
                "netns",
                "exec",
                "ipseccgw1",
                "tcpdump",
                "-n",
                "-c",
                "1",
                "-i",
                "eth1",
                "esp",
                "or",
                "icmp",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("tcpdump"),
    );
    let p = ping_ok("ipseccpc1", "10.86.2.10");
    assert!(p.ok, "{}", p.text());
    let text = dump.text();
    assert!(text.contains("ESP") && !text.contains("ICMP"), "{text}");
}

/// Ingen tunnel kommer upp, pingen går inte fram och listutskriften ger en
/// läsbar orsak i minst en av gatewayerna, enligt `want`.
fn assert_no_tunnel(t: &Topology, want: (&str, &str)) {
    let (gw, reason) = want;
    let s = wait_status(t, gw, &|s| {
        ipsec_cert::failure_reason(s).is_some_and(|r| r.contains(reason))
    });
    let got = ipsec_cert::failure_reason(&s);
    assert!(
        got.as_deref().is_some_and(|r| r.contains(reason)),
        "väntade \"{reason}\" i {gw}, fick {got:?}\n{s}\n{}",
        logs()
    );
    for gw in ["ipseccgw1", "ipseccgw2"] {
        let s = status(t, gw);
        assert!(!s.contains("ESTABLISHED"), "{gw} fick en tunnel: {s}\n{}", logs());
    }
    assert!(ping_fails("ipseccpc1", "10.86.2.10"), "pingen gick fram");
}

#[test]
fn certificates_give_an_encrypted_tunnel_that_survives_a_rebuild() {
    let name = "certificates_give_an_encrypted_tunnel_that_survives_a_rebuild";
    if !real(name) || !have_tools(name) {
        return;
    }
    let (t, gw1, gw2) = cert_lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    assert_tunnel(&t);
    check_secrets(&t);
    let s = status(&t, "ipseccgw1");
    let info = ipsec_cert::cert_info(&s).unwrap_or_else(|| panic!("inget certifikat: {s}"));
    assert!(info.subject.contains("ipseccgw1.natlabb"), "{info:?}");
    assert!(info.issuer.contains("Natlabb labb-CA"), "{info:?}");
    assert!(!info.fingerprint.is_empty() && info.ca_pem.contains("BEGIN CERTIFICATE"));

    // Bara gw1 ändras i ritningen; diffen ska ge en fungerande tunnel igen.
    let old_cert = read("ipseccgw2", "swanctl/x509/gw.pem");
    let mut new = t.clone();
    new.node_mut(gw1).unwrap().ns.services[0].ipsec_proposal = "aes128-sha256-modp2048".into();
    new.node_mut(gw2).unwrap().ns.services[0].ipsec_proposal = "aes128-sha256-modp2048".into();
    lab.apply_diff(&t, &new);
    assert_tunnel(&new);
    assert_ne!(
        old_cert,
        read("ipseccgw2", "swanctl/x509/gw.pem"),
        "inte utfärdat på nytt"
    );
    check_secrets(&new);

    lab.teardown();
    for gw in ["ipseccgw1", "ipseccgw2"] {
        assert!(!std::path::Path::new(&dir(gw)).exists(), "{gw} ligger kvar");
    }
    assert!(pki_leftovers().is_empty());
}

/// Ger gw2 ett visst certifikat och bygger om genom diffen.
fn change(lab: &mut Lab, old: &Topology, gw: NodeId, cert: IpsecCert) -> Topology {
    let mut new = old.clone();
    new.node_mut(gw).unwrap().ns.services[0].ipsec_cert = cert;
    lab.apply_diff(old, &new);
    new
}

#[test]
fn expired_and_foreign_ca_certificates_give_no_tunnel() {
    let name = "expired_and_foreign_ca_certificates_give_no_tunnel";
    if !real(name) || !have_tools(name) {
        return;
    }
    let (mut t, _, gw2) = cert_lab();
    t.node_mut(gw2).unwrap().ns.services[0].ipsec_cert = IpsecCert::Expired;
    let mut lab = Lab::new();
    lab.apply(&t);
    assert_no_tunnel(&t, ("ipseccgw1", "gått ut"));
    let t2 = change(&mut lab, &t, gw2, IpsecCert::WrongCa);
    assert_no_tunnel(&t2, ("ipseccgw1", "CA som inte finns"));
    // Tillbaka till ett giltigt certifikat: tunneln kommer upp.
    let t3 = change(&mut lab, &t2, gw2, IpsecCert::Normal);
    assert_tunnel(&t3);
    lab.teardown();
}

#[test]
fn revoked_and_wrong_identity_certificates_give_no_tunnel() {
    let name = "revoked_and_wrong_identity_certificates_give_no_tunnel";
    if !real(name) || !have_tools(name) {
        return;
    }
    let (mut t, _, gw2) = cert_lab();
    t.node_mut(gw2).unwrap().ns.services[0].ipsec_cert = IpsecCert::Revoked;
    let mut lab = Lab::new();
    lab.apply(&t);
    assert_no_tunnel(&t, ("ipseccgw1", "spärrat"));
    // Med fel identitet hittar den som svarar (gw2) ingen anslutning som passar,
    // och gw1 får bara veta att inloggningen nekades.
    let t2 = change(&mut lab, &t, gw2, IpsecCert::WrongIdentity);
    assert_no_tunnel(&t2, ("ipseccgw2", "annan identitet"));
    let s = status(&t2, "ipseccgw1");
    assert!(
        ipsec_cert::failure_reason(&s).is_some_and(|r| r.contains("nekade")),
        "{s}"
    );
    lab.teardown();
}

#[test]
fn an_expired_certificate_on_the_initiator_gives_no_tunnel() {
    let name = "an_expired_certificate_on_the_initiator_gives_no_tunnel";
    if !real(name) || !have_tools(name) {
        return;
    }
    let (mut t, gw1, _) = cert_lab();
    t.node_mut(gw1).unwrap().ns.services[0].ipsec_cert = IpsecCert::Expired;
    let mut lab = Lab::new();
    lab.apply(&t);
    assert_no_tunnel(&t, ("ipseccgw2", "gått ut"));
    lab.teardown();
}
