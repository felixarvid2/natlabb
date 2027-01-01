//! Riktigt test av krypterad DNS, byggt ur mallen `doh`: företagsdatorn,
//! routern med reglerna, företagets DNS-server och en extern. `dig +tls` och
//! `dig +https` svarar, datorns vanliga uppslag går krypterat (inget på port
//! 53), ett certifikat från fel CA nekas, spärren stoppar den externa servern
//! och visar vem som försökte, och kanariedomänen finns inte. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `kd`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::kryptdns::{self, DnsVia};
use natlabb::model::{Topology, WebCert};
use natlabb::{speedtest, templates};

fn lab() -> Topology {
    let mut t = (templates::all()
        .into_iter()
        .find(|t| t.id == "doh")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = match n.name.as_str() {
            "pc1" => "kdpc".into(),
            "r1" => "kdr".into(),
            "dns1" => "kddns".into(),
            _ => "kdext".into(),
        };
    }
    t
}

fn set_via(t: &Topology, via: DnsVia) -> Topology {
    let mut new = t.clone();
    new.nodes
        .iter_mut()
        .find(|n| n.name == "kdpc")
        .unwrap()
        .ns
        .dns_via = via;
    new
}

fn dig(args: &[&str]) -> Out {
    let mut v = vec!["dig", "+time=5", "+tries=1"];
    v.extend_from_slice(args);
    ns("kdpc", &v)
}

/// Frågar tills svaret är `want`.
fn wait_answer(args: &[&str], want: &str) {
    let mut a = vec!["+short"];
    a.extend_from_slice(args);
    let start = Instant::now();
    loop {
        let o = dig(&a);
        if o.stdout.trim() == want {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "dig {args:?} gav inte {want}: {}\n{}",
            o.text(),
            logs()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn logs() -> String {
    [
        "/run/natlabb/dnsfwd/kdpc/dnsdist.log",
        "/var/cache/bind/natlabb/kddns/s0/error.log",
    ]
    .iter()
    .filter_map(|f| {
        let s = std::fs::read_to_string(f).ok()?;
        let s: String = s.chars().take(4000).collect();
        Some(format!("--- {f} ---\n{s}\n"))
    })
    .collect()
}

/// Vad som syns på datorns kabel medan ett namn slås upp.
fn capture(name: &str) -> String {
    let child = Command::new("ip")
        .args([
            "netns", "exec", "kdpc", "timeout", "12", "tcpdump", "-l", "-nn", "-i", "eth0",
        ])
        .arg("port 53 or port 853 or port 443")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("tcpdump");
    std::thread::sleep(Duration::from_secs(4));
    let o = dig(&["+short", name]);
    assert!(!o.stdout.trim().is_empty(), "{}", o.text());
    let out = child.wait_with_output().expect("tcpdump");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn krypterad_dns_sparras_styrs_om_och_rivs() {
    if !real("krypterad_dns_sparras_styrs_om_och_rivs") {
        return;
    }
    if !kryptdns::installed()
        || ["named", "dig", "tcpdump"]
            .iter()
            .any(|p| natlabb::deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR kryptdns: dnsdist, named, dig eller tcpdump saknas");
        return;
    }
    let before = (pids("dnsdist"), pids("named"));
    let t = lab();
    let mut built = Lab::new();
    built.apply(&t);

    // Datorns vanliga uppslag går över DoT, och namnet syns inte på kabeln.
    wait_answer(&["www.foretag.test"], "10.90.2.53");
    let seen = capture("www.foretag.test");
    assert!(seen.contains("10.90.2.53.853"), "{seen}");
    assert!(!seen.contains(".53: ") && !seen.contains("foretag"), "{seen}");

    // Servern svarar själv på DoT och DoH.
    wait_answer(&["+tls", "@10.90.2.53", "www.foretag.test"], "10.90.2.53");
    wait_answer(&["+https", "@10.90.2.53", "www.foretag.test"], "10.90.2.53");

    // Kanariedomänen finns inte.
    let o = dig(&["use-application-dns.net"]);
    assert!(o.stdout.contains("status: NXDOMAIN"), "{}", o.text());

    // Den externa servern spärras, och vanlig DNS dit styrs om.
    for how in ["+tls", "+https"] {
        let o = dig(&["+short", how, "@203.0.113.53", "www.exempel.test"]);
        assert!(o.stdout.trim() != "203.0.113.53", "{}", o.text());
    }
    wait_answer(&["@203.0.113.53", "www.foretag.test"], "10.90.2.53");
    let found = kryptdns::read_attempts(&t, &speedtest::run_local).unwrap();
    for kind in ["dot", "doh", "vanlig"] {
        assert!(
            found
                .iter()
                .any(|(r, a)| r == "kdr" && a.kind == kind && a.client == "10.90.1.10" && a.packets > 0),
            "{kind}: {found:?}"
        );
    }

    // DoH från datorn: samma svar, nu över port 443.
    let doh = set_via(&t, DnsVia::Doh);
    built.apply_diff(&t, &doh);
    wait_answer(&["www.foretag.test"], "10.90.2.53");
    let seen = capture("www.foretag.test");
    assert!(seen.contains("10.90.2.53.443"), "{seen}");
    assert!(!seen.contains(".53: ") && !seen.contains("foretag"), "{seen}");

    // Ett certifikat från en annan CA nekas: inget svar, och ingen vanlig DNS.
    let mut bad = doh.clone();
    bad.nodes
        .iter_mut()
        .find(|n| n.name == "kddns")
        .unwrap()
        .ns
        .services[0]
        .web_cert = WebCert::UnknownCa;
    built.apply_diff(&doh, &bad);
    // Servern är uppe igen ...
    wait_answer(&["+tls", "@10.90.2.53", "www.foretag.test"], "10.90.2.53");
    // ... men datorns vidarebefordrare godtar den inte.
    let o = dig(&["+short", "www.foretag.test"]);
    assert!(!o.stdout.contains("10.90.2.53\n"), "{}", o.text());

    // Nedrivningen lämnar inget.
    built.teardown();
    for n in ["kdpc", "kdr", "kddns", "kdext"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!std::path::Path::new("/run/natlabb/dnsfwd/kdpc").exists());
    let start = Instant::now();
    while pids("dnsdist").difference(&before.0).count() > 0 || pids("named").difference(&before.1).count() > 0
    {
        assert!(start.elapsed() < Duration::from_secs(30), "processer kvar");
        std::thread::sleep(Duration::from_millis(500));
    }
}
