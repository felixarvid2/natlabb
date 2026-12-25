//! Riktigt test av DNSSEC med Bind9: en signerad zon, en validerande resolver
//! som ger flaggan `ad`, och en trasig signatur som ger SERVFAIL medan `+cd`
//! fortfarande svarar. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `dsec`.

mod common;

use common::*;
use natlabb::model::{
    DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology, Zone,
};
use natlabb::{deps, services};

const NODES: [&str; 3] = ["dsecpc", "dsecauth", "dsecres"];
const AUTH: &str = "/var/cache/bind/natlabb/dsecauth/s0";
const RES: &str = "/var/cache/bind/natlabb/dsecres/s0";

/// En dator, en auktoritativ server och en validerande resolver på en switch.
fn lab() -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "dsecsw");
    let ids: Vec<NodeId> = NODES.iter().map(|n| node(&mut t, NodeKind::Pc, n)).collect();
    for (i, id) in ids.iter().enumerate() {
        let port = format!("v-{}", NODES[i]);
        let addr = format!("10.88.0.{}/24", i + 1);
        cable(&mut t, (sw, &port, None), (*id, "eth0", Some(&addr)));
    }
    let bind = |f: &dyn Fn(&mut Service)| {
        let mut s = Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            ..Service::default()
        };
        f(&mut s);
        vec![s]
    };
    t.node_mut(ids[1]).unwrap().ns.services = bind(&|s| {
        s.dnssec_sign = true;
        s.zones = vec![Zone {
            name: "dsec.test".into(),
            records: vec![DnsRecord {
                kind: DnsRecordKind::A,
                name: "www".into(),
                value: "10.88.0.99".into(),
                priority: 0,
            }],
            ..Zone::default()
        }];
    });
    t.node_mut(ids[2]).unwrap().ns.services = bind(&|s| s.dnssec_validate = true);
    t.node_mut(ids[0]).unwrap().ns.nameservers = vec!["10.88.0.3".into()];
    (t, ids[1])
}

fn dig(args: &[&str]) -> String {
    let mut v = vec!["dig", "+tries=1", "+time=5", "www.dsec.test"];
    v.extend_from_slice(args);
    ns("dsecpc", &v).text()
}

fn wait_dig(args: &[&str], done: &dyn Fn(&str) -> bool) -> String {
    let mut last = dig(args);
    for _ in 0..40 {
        if done(&last) {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        last = dig(args);
    }
    panic!("dig {args:?}: {last}\n{}", logs());
}

fn logs() -> String {
    let mut out = String::new();
    for f in [
        format!("{AUTH}/error.log"),
        format!("{RES}/error.log"),
        format!("{RES}/dnssec.conf"),
    ] {
        if let Ok(s) = std::fs::read_to_string(&f) {
            out.push_str(&format!("--- {f} ---\n{s}\n"));
        }
    }
    out
}

/// Flaggorna i svarets huvud, t.ex. `qr aa rd ra ad`.
fn flags(out: &str) -> Vec<&str> {
    out.lines()
        .find_map(|l| l.strip_prefix(";; flags: "))
        .map(|l| l.split(';').next().unwrap_or("").split_whitespace().collect())
        .unwrap_or_default()
}

/// Får någon privat nyckel finnas kvar någonstans i tjänstekatalogen?
fn private_keys(dir: &std::path::Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
    {
        let p = e.path();
        if p.is_dir() {
            private_keys(&p, out);
        } else if p.to_string_lossy().ends_with(".private") {
            out.push(p.to_string_lossy().into_owned());
        }
    }
}

#[test]
fn signed_zone_validating_resolver_and_broken_signature() {
    let name = "signed_zone_validating_resolver_and_broken_signature";
    if !real(name) {
        return;
    }
    for prog in ["dig", "dnssec-keygen", "dnssec-signzone", "/usr/sbin/named"] {
        if deps::find_in_path(prog).is_none() && !std::path::Path::new(prog).exists() {
            eprintln!("SKIPPAR {name}: `{prog}` saknas");
            return;
        }
    }
    let (t, auth) = lab();
    let mut lab_ = Lab::new();
    lab_.apply(&t);

    let ok = wait_dig(&["+dnssec"], &|o| o.contains("10.88.0.99"));
    assert!(
        ok.contains("status: NOERROR") && ok.contains("RRSIG"),
        "{ok}\n{}",
        logs()
    );
    assert!(flags(&ok).contains(&"ad"), "inte validerat: {ok}\n{}", logs());
    let mut keys = Vec::new();
    private_keys(std::path::Path::new(services::BIND_DIR), &mut keys);
    assert!(keys.is_empty(), "{keys:?}");

    // Trasig signatur: SERVFAIL, men utan validering finns svaret.
    let mut broken = t.clone();
    broken.node_mut(auth).unwrap().ns.services[0].dnssec_broken = true;
    lab_.apply_diff(&t, &broken);
    let bad = wait_dig(&[], &|o| o.contains("status: SERVFAIL"));
    assert!(!bad.contains("10.88.0.99"), "{bad}");
    let cd = wait_dig(&["+cd"], &|o| o.contains("10.88.0.99"));
    assert!(
        cd.contains("status: NOERROR") && !flags(&cd).contains(&"ad"),
        "{cd}"
    );

    // Och tillbaka, med en ny nyckel som resolvern får.
    lab_.apply_diff(&broken, &t);
    let again = wait_dig(&["+dnssec"], &|o| o.contains("10.88.0.99"));
    assert!(flags(&again).contains(&"ad"), "{again}\n{}", logs());

    lab_.teardown();
    for n in NODES {
        assert!(!netns_exists(n));
    }
}
