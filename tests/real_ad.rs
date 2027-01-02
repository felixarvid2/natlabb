//! Riktigt test av Active Directory: domänkontrollanten (Samba AD), en filserver
//! i domänen och två datorer, byggda ur mallen `ad`. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Att skapa domänen tar en
//! stund, särskilt i en emulerad maskin.

mod common;

use common::*;
use natlabb::model::{Account, Topology};
use natlabb::{ad, services, speedtest, svcdata, templates};
use std::os::unix::fs::MetadataExt;

const REALM: &str = "labb.test";
const PASSWORD: &str = "Natlabb123!";

/// Loggarna från domänkontrollanten och filservern, för felmeddelanden.
fn logs() -> String {
    [
        "dc1/s0/error.log",
        "dc1/s0/log/samba.log",
        "fil1/s0/error.log",
        "fil1/s0/log/smbd.log",
    ]
    .iter()
    .map(|f| {
        let body = std::fs::read_to_string(format!("{}/{f}", services::RUN_DIR))
            .unwrap_or_else(|e| format!("({e})"));
        let tail: Vec<&str> = body.lines().rev().take(40).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        format!("--- {f} ---\n{}\n", tail.join("\n"))
    })
    .collect()
}

/// `smbclient` med Kerberos-biljetten i `cache`, från datorn `pc`.
fn smb(pc: &str, cache: &str, share: &str) -> Out {
    let conf = format!("KRB5_CONFIG={}/krb5.conf", ad::client_dir(pc));
    let cc = format!("KRB5CCNAME=FILE:{cache}");
    ns(
        pc,
        &[
            "env",
            &conf,
            &cc,
            "smbclient",
            "-t",
            "60",
            &format!("//fil1.{REALM}/{share}"),
            "--use-kerberos=required",
            "-c",
            "ls",
        ],
    )
}

/// En biljett för `user` i filen `cache`, från datorn `pc`.
fn kinit(pc: &str, user: &str, password: &str, cache: &str) -> Out {
    let script = format!(
        "printf '%s' '{password}' | KRB5_CONFIG={}/krb5.conf kinit -c FILE:{cache} {user}@LABB.TEST",
        ad::client_dir(pc)
    );
    ns(pc, &["sh", "-c", &script])
}

fn login(t: &Topology, user: &str, password: &str) -> ad::Login {
    ad::login(t, "pc1", user, password, &speedtest::run_local).unwrap()
}

#[test]
fn a_domain_with_a_member_file_server() {
    let test = "a_domain_with_a_member_file_server";
    if !real(test) {
        return;
    }
    let missing = ["kinit", "smbclient", "dig"]
        .into_iter()
        .find(|p| natlabb::deps::find_in_path(p).is_none());
    if !ad::installed() || !ad::member_installed() || missing.is_some() {
        eprintln!("SKIPPAR {test}: samba-ad-dc, winbind, libnss-winbind, krb5-user eller dig saknas");
        return;
    }
    let host = || {
        [
            "/etc/samba/smb.conf",
            "/etc/krb5.conf",
            "/etc/nsswitch.conf",
            "/etc/resolv.conf",
            "/etc/passwd",
        ]
        .map(|f| std::fs::read_to_string(f).unwrap_or_default())
    };
    let samba_state = || {
        let mut v: Vec<String> = std::fs::read_dir("/var/lib/samba/private")
            .map(|d| {
                d.flatten()
                    .map(|e| {
                        let len = e.metadata().map_or(0, |m| m.len());
                        format!("{} {len}", e.file_name().to_string_lossy())
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    };
    let before = (host(), samba_state());
    let daemons = ["samba", "smbd", "winbindd", "samba-dcerpcd", "rpcd_.*"];
    let running = daemons.map(pids);

    let t = (templates::all()
        .iter()
        .find(|t| t.id == "ad")
        .expect("mallen ad")
        .build)();
    let mut lab = Lab::new();
    lab.opts.data_lab = "adprov".into();
    let dc = t.nodes.iter().find(|n| n.name == "dc1").unwrap();
    let data = svcdata::dir(&dc.ns.services[0], "adprov", "dc1").unwrap();
    let start = std::time::Instant::now();
    lab.apply(&t);
    eprintln!("bygget tog {} s", start.elapsed().as_secs());

    // Domänens poster går att slå upp från en dator.
    let srv = ns("pc1", &["dig", "+short", "SRV", &format!("_ldap._tcp.{REALM}")]);
    assert!(srv.stdout.contains("dc1.labb.test"), "{}\n{}", srv.text(), logs());
    let a = ns("pc1", &["dig", "+short", &format!("fil1.{REALM}")]);
    assert!(a.stdout.contains("10.70.0.2"), "{}", a.text());

    // Inloggningsprovet ger biljett och grupper, men inte med fel lösenord.
    let anna = login(&t, "anna", "");
    assert!(anna.ok, "{anna:?}\n{}", logs());
    assert!(anna.groups.iter().any(|g| g == "larare"), "{anna:?}");
    let bo = login(&t, "bo", PASSWORD);
    assert!(bo.ok && bo.groups.iter().any(|g| g == "elever"), "{bo:?}");
    assert!(!bo.groups.iter().any(|g| g == "larare"), "{bo:?}");
    let wrong = login(&t, "anna", "Felaktigt999!");
    assert!(!wrong.ok && !wrong.error.is_empty(), "{wrong:?}");

    // Grupprättigheterna styr utdelningen på filservern i domänen.
    let dir = format!("/tmp/natlabb-ad-{}", std::process::id());
    std::fs::create_dir_all(&dir).unwrap();
    let (cc_anna, cc_bo) = (format!("{dir}/anna"), format!("{dir}/bo"));
    for (pc, user, cache) in [("pc1", "anna", &cc_anna), ("pc2", "bo", &cc_bo)] {
        let r = kinit(pc, user, PASSWORD, cache);
        assert!(r.ok, "{user}: {}\n{}", r.text(), logs());
    }
    let r = smb("pc1", &cc_anna, "prov");
    assert!(
        r.ok && r.stdout.contains("LASMIG.txt"),
        "{}\n{}",
        r.text(),
        logs()
    );
    let r = smb("pc2", &cc_bo, "prov");
    assert!(
        !r.ok && r.text().contains("NT_STATUS_ACCESS_DENIED"),
        "{}",
        r.text()
    );
    let r = smb("pc2", &cc_bo, "public");
    assert!(
        r.ok && r.stdout.contains("LASMIG.txt"),
        "{}\n{}",
        r.text(),
        logs()
    );

    // Senaste inloggningarna går att läsa ur domänkontrollantens logg.
    let log = std::fs::read_to_string(format!("{}/dc1/s0/log/samba.log", services::RUN_DIR)).unwrap();
    let auth = ad::recent_logins(&log, 100);
    assert!(auth.iter().any(|a| a.user == "anna" && a.ok), "{auth:?}");
    assert!(auth.iter().any(|a| a.user == "anna" && !a.ok), "{auth:?}");
    assert!(!log.contains(PASSWORD), "lösenordet står i loggen");

    // En ny användare läggs in utan att domänen skapas om.
    let db = format!("{data}/private/sam.ldb");
    let inode = std::fs::metadata(&db).unwrap().ino();
    let mut new = t.clone();
    let id = new.nodes.iter().find(|n| n.name == "dc1").unwrap().id;
    let s = &mut new.node_mut(id).unwrap().ns.services[0];
    s.accounts.push(Account {
        name: "cia".into(),
        password: "Hemlig-nyckel7".into(),
        ..Account::default()
    });
    s.groups[0].members.push("cia".into());
    let start = std::time::Instant::now();
    lab.apply_diff(&t, &new);
    eprintln!("ändringen tog {} s", start.elapsed().as_secs());
    assert_eq!(
        std::fs::metadata(&db).unwrap().ino(),
        inode,
        "domänen skapades om"
    );
    let cia = login(&new, "cia", "");
    assert!(
        cia.ok && cia.groups.iter().any(|g| g == "larare"),
        "{cia:?}\n{}",
        logs()
    );
    let cc_cia = format!("{dir}/cia");
    let r = kinit("pc1", "cia", "Hemlig-nyckel7", &cc_cia);
    assert!(r.ok, "{}", r.text());
    let r = smb("pc1", &cc_cia, "prov");
    assert!(r.ok, "{}\n{}", r.text(), logs());

    // Rivning: inga processer, namnrymder eller mappar kvar, och datorns egen
    // Samba och Kerberos är orörda.
    let _ = std::fs::remove_dir_all(&dir);
    lab.teardown();
    let left = run(&["pgrep", "-af", "natlabb/svc/(dc1|fil1)"]);
    assert!(!left.ok, "kvar: {}", left.text());
    for (name, before) in daemons.iter().zip(&running) {
        let left: Vec<_> = pids(name).difference(before).cloned().collect();
        assert!(left.is_empty(), "{name} finns kvar: {left:?}");
    }
    for name in ["dc1", "fil1", "pc1", "pc2"] {
        assert!(!netns_exists(name), "{name}");
        assert!(
            !std::path::Path::new(&services::node_dir(name)).exists(),
            "{name}"
        );
        assert!(!std::path::Path::new(&ad::client_dir(name)).exists(), "{name}");
    }
    // Domänen ligger kvar tills användaren tömmer den.
    assert!(std::path::Path::new(&db).exists());
    assert!(
        before == (host(), samba_state()),
        "datorns Samba eller Kerberos ändrades"
    );
}
