//! Riktigt test av katalogservern (OpenLDAP): en annan dator loggar in och
//! söker. Körs bara med `NATLABB_REAL=1` som root (se `common::real`). Namnen
//! har prefixet `lda`.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{Account, Appliance, LdapGroup, NodeKind, Topology};
use natlabb::services;

const BASE: &str = "dc=skolan,dc=lab";

fn ldap_lab() -> Topology {
    let mut t = Topology::default();
    let srv = t.add_appliance(Appliance::Katalogserver, [0.0, 0.0]);
    t.node_mut(srv).unwrap().name = "ldasrv".into();
    let pc = node(&mut t, NodeKind::Pc, "ldapc");
    cable(
        &mut t,
        (srv, "eth0", Some("10.46.0.1/24")),
        (pc, "eth0", Some("10.46.0.2/24")),
    );
    let s = &mut t.node_mut(srv).unwrap().ns.services[0];
    s.base_dn = BASE.into();
    s.accounts = ["anna", "bo"]
        .map(|u| Account {
            level: None,
            name: u.into(),
            full_name: if u == "anna" {
                "Anna Öberg".into()
            } else {
                String::new()
            },
            password: format!("{u}s hemliga ord"),
            vlan: None,
        })
        .to_vec();
    s.groups = vec![LdapGroup {
        name: "larare".into(),
        members: vec!["anna".into()],
    }];
    t
}

/// `ldapsearch` från klienten. `login` = (uid, lösenord).
fn search(login: Option<(&str, &str)>, filter: &str) -> Out {
    let dn;
    let mut argv = vec![
        "ldapsearch",
        "-x",
        "-LLL",
        "-o",
        "nettimeout=20",
        "-H",
        "ldap://10.46.0.1",
        "-b",
        BASE,
    ];
    if let Some((uid, password)) = login {
        dn = format!("uid={uid},ou=users,{BASE}");
        argv.extend_from_slice(&["-D", &dn, "-w", password]);
    }
    argv.push(filter);
    ns("ldapc", &argv)
}

fn logs() -> String {
    let dir = format!("{}/ldasrv/s0", services::RUN_DIR);
    natlabb::ldap::log_paths(&dir)
        .iter()
        .map(|(name, path)| {
            let body = std::fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"));
            format!("--- {name} ---\n{body}\n")
        })
        .collect()
}

#[test]
fn another_computer_logs_in_and_searches() {
    let test = "another_computer_logs_in_and_searches";
    if !real(test) {
        return;
    }
    if !natlabb::ldap::installed() || deps::find_in_path("ldapsearch").is_none() {
        eprintln!("SKIPPAR {test}: slapd eller ldapsearch saknas");
        return;
    }
    let t = ldap_lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    let pid = std::fs::read_to_string(format!("{}/ldasrv/s0/service.pid", services::RUN_DIR))
        .expect("ingen pid-fil");
    let pid = pid.trim();
    // På en dator med AppArmor ska slapd vara inspärrad av sin profil.
    let profile = std::fs::read_to_string(format!("/proc/{pid}/attr/current")).unwrap_or_default();
    eprintln!("slapd körs med profilen: {}", profile.trim());

    let anna = Some(("anna", "annas hemliga ord"));
    let r = search(anna, "(uid=*)");
    assert!(r.ok, "sökningen misslyckades: {}\n{}", r.text(), logs());
    assert!(
        r.stdout.contains("uid: anna") && r.stdout.contains("uid: bo"),
        "{}",
        r.text()
    );
    // Inget lösenord kommer med, varken andras eller det egna.
    assert!(!r.stdout.contains("userPassword"), "{}", r.text());
    let r = search(anna, "(cn=larare)");
    assert!(
        r.stdout.contains(&format!("member: uid=anna,ou=users,{BASE}")),
        "{}",
        r.text()
    );

    // Fel lösenord nekas (49 = invalidCredentials).
    let r = search(Some(("anna", "fel")), "(uid=*)");
    assert!(!r.ok, "fel lösenord godtogs: {}", r.text());
    assert!(r.stderr.contains("Invalid credentials"), "{}", r.text());
    // Utan inloggning syns ingenting.
    let r = search(None, "(uid=*)");
    assert!(
        !r.stdout.contains("uid:") && !r.stdout.contains("userPassword"),
        "{}",
        r.text()
    );

    // En ändrad användare gäller efter en delvis ombyggnad.
    let mut new = t.clone();
    let id = new.nodes.iter().find(|n| n.name == "ldasrv").unwrap().id;
    new.node_mut(id).unwrap().ns.services[0].accounts[0].password = "nytt".into();
    lab.apply_diff(&t, &new);
    let r = search(Some(("anna", "nytt")), "(uid=bo)");
    assert!(r.ok, "{}\n{}", r.text(), logs());
    assert!(!search(anna, "(uid=bo)").ok, "det gamla lösenordet gäller kvar");

    lab.teardown();
    let left = run(&["pgrep", "-af", "slapd -f /var/lib/ldap/slapd.conf"]);
    assert!(!left.ok, "slapd körs kvar: {}", left.text());
    assert!(!netns_exists("ldasrv"));
    assert!(!std::path::Path::new(&services::node_dir("ldasrv")).exists());
}
