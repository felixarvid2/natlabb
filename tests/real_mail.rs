//! Riktigt test av e-postservern (Postfix och Dovecot): mallen `epost` byggs
//! med två domäner och en DNS-server, ett brev skickas från den ena domänen
//! till den andra och läses med IMAP. Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `epo`.

mod common;

use std::time::Duration;

use common::*;
use natlabb::deps;
use natlabb::model::{Account, Topology};
use natlabb::{services, svcdata};

const SERVER1: &str = "10.45.0.25";
const SERVER2: &str = "10.45.0.26";

/// Mallen `epost` med egna namn, så att testet inte krockar med andra.
fn mail_lab() -> Topology {
    let tpl = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "epost")
        .expect("mallen epost saknas");
    let mut t = (tpl.build)();
    for n in &mut t.nodes {
        n.name = format!("epo{}", n.name);
    }
    for l in &mut t.links {
        for end in [&mut l.a, &mut l.b] {
            if let Some(rest) = end.iface.name.strip_prefix("v-") {
                end.iface.name = format!("v-epo{rest}");
            }
        }
    }
    t
}

fn have_tools(test: &str) -> bool {
    for prog in ["curl", "named"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if !natlabb::mail::installed() {
        eprintln!("SKIPPAR {test}: Postfix eller Dovecot saknas");
        return false;
    }
    true
}

fn logs(node: &str) -> String {
    let dir = format!("{}/{node}/s0", services::RUN_DIR);
    let mut out = String::new();
    for (name, path) in natlabb::mail::log_paths(&dir) {
        let body = std::fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("--- {node}: {name} ---\n{body}\n"));
    }
    out
}

fn diag() -> String {
    format!("{}{}", logs("epomail1"), logs("epomail2"))
}

/// Skickar ett brev från klienten via `server`. `login` = `adress:lösenord`.
fn send(server: &str, login: Option<&str>, from: &str, to: &str, body: &str) -> Out {
    let file = std::env::temp_dir().join(format!("natlabb-epo-{}.txt", std::process::id()));
    std::fs::write(
        &file,
        format!("From: {from}\nTo: {to}\nSubject: test\n\n{body}\n"),
    )
    .unwrap();
    let url = format!("smtp://{server}");
    let path = file.to_string_lossy().into_owned();
    let mut argv = vec![
        "curl",
        "-sS",
        "--max-time",
        "60",
        "--crlf",
        &url,
        "--mail-from",
        from,
        "--mail-rcpt",
        to,
        "--upload-file",
        &path,
    ];
    if let Some(l) = login {
        argv.extend_from_slice(&["--user", l]);
    }
    let out = ns("epopc1", &argv);
    let _ = std::fs::remove_file(&file);
    out
}

/// Läser brev nummer `uid` med IMAP.
fn fetch(server: &str, login: &str, uid: u32) -> Out {
    let url = format!("imap://{server}/INBOX;UID={uid}");
    ns(
        "epopc1",
        &["curl", "-sS", "--max-time", "60", &url, "--user", login],
    )
}

/// Väntar tills brevet har kommit fram.
fn wait_for(server: &str, login: &str, uid: u32, body: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..90 {
        last = fetch(server, login, uid);
        if last.stdout.contains(body) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    last
}

fn running(node: &str) -> bool {
    run(&[
        "pgrep",
        "-f",
        &format!("natlabb-mail-ns /run/natlabb/svc/{node}/"),
    ])
    .ok
}

/// Breven finns kvar när servrarna byggs om och när nätet rivs, och töms bara
/// för den server användaren väljer.
fn survives_rebuilds(lab: &mut Lab, t: &Topology) {
    let anna = "anna@norr.lab:natlabb";
    let bo = "bo@syd.lab:nytt ord";
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let (mail1, mail2) = (id("epomail1"), id("epomail2"));
    let data = |node: &str, opts_lab: &str| {
        let n = t.nodes.iter().find(|n| n.name == node).unwrap();
        svcdata::dir(&n.ns.services[0], opts_lab, node).unwrap()
    };
    let check = |when: &str| {
        let r = wait_for(SERVER2, bo, 1, "hej fran norr");
        assert!(
            r.stdout.contains("hej fran norr"),
            "{when}: {}\n{}",
            r.text(),
            diag()
        );
    };

    // En användare till bygger om tjänsten.
    let mut more = t.clone();
    more.node_mut(mail2).unwrap().ns.services[0]
        .accounts
        .push(Account {
            name: "cilla".into(),
            password: "cillas ord".into(),
            ..Account::default()
        });
    lab.apply_diff(t, &more);
    check("efter en ny brevlåda");
    // En borttagen brevlåda kan inte läsas, men breven kommer tillbaka med den.
    let mut less = more.clone();
    less.node_mut(mail2).unwrap().ns.services[0].accounts.remove(0);
    lab.apply_diff(&more, &less);
    assert!(!fetch(SERVER2, bo, 1).ok);
    lab.apply_diff(&less, &more);
    check("efter att brevlådan lagts tillbaka");

    lab.teardown();
    lab.apply(&more);
    check("efter rivning");

    // Ett brev som väntar i kön följer med när avsändarens server byggs om.
    let syd = more.node(mail2).unwrap();
    let (stop, start) = services::restart_argv(syd, 0);
    let exec = |argv: Vec<String>| {
        let argv = services::in_ns(syd, argv);
        run(&argv.iter().map(String::as_str).collect::<Vec<_>>())
    };
    assert!(exec(stop).ok);
    let r = send(SERVER1, Some(anna), "anna@norr.lab", "bo@syd.lab", "i kon");
    assert!(r.ok, "{}\n{}", r.text(), diag());
    std::thread::sleep(Duration::from_secs(3));
    let mut queued = more.clone();
    queued.node_mut(mail1).unwrap().ns.services[0]
        .accounts
        .push(Account {
            name: "dan".into(),
            password: "dans ord".into(),
            ..Account::default()
        });
    lab.apply_diff(&more, &queued);
    let o = exec(start);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    // Brev två för bo: det första kom före rivningen, det andra efter ombyggnaden.
    let got = wait_for(SERVER2, bo, 3, "i kon");
    assert!(
        got.stdout.contains("i kon"),
        "brevet i kön försvann: {}\n{}",
        got.text(),
        diag()
    );

    // Tömningen tar bara den ena serverns brev.
    let dir = data("epomail2", &lab.opts.data_lab);
    let argv = svcdata::clear_argv(&[&dir]);
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.ok, "{}", o.text());
    assert!(!fetch(SERVER2, bo, 1).stdout.contains("hej fran norr"));
    let r = wait_for(SERVER1, anna, 1, "svar fran syd");
    assert!(
        r.stdout.contains("svar fran syd"),
        "grannens brev: {}\n{}",
        r.text(),
        diag()
    );
    // Servern tar emot nya brev efter tömningen.
    let r = send(
        SERVER1,
        Some(anna),
        "anna@norr.lab",
        "bo@syd.lab",
        "efter tomning",
    );
    assert!(r.ok, "{}\n{}", r.text(), diag());
    let mut found = false;
    for uid in 1..=3 {
        found |= wait_for(SERVER2, bo, uid, "efter tomning")
            .stdout
            .contains("efter tomning");
        if found {
            break;
        }
    }
    assert!(found, "{}", diag());
}

#[test]
fn mail_travels_between_two_domains_and_stays_in_the_lab() {
    let test = "mail_travels_between_two_domains_and_stays_in_the_lab";
    if !real(test) || !have_tools(test) {
        return;
    }
    let host_conf = std::fs::read_to_string("/etc/postfix/main.cf").ok();
    let t = mail_lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(running("epomail1") && running("epomail2"), "{}", diag());

    let anna = "anna@norr.lab:natlabb";
    let bo = "bo@syd.lab:natlabb";
    // Norr till syd, via MX-posten i labbets DNS.
    let r = send(
        SERVER1,
        Some(anna),
        "anna@norr.lab",
        "bo@syd.lab",
        "hej fran norr",
    );
    assert!(r.ok, "brevet togs inte emot: {}\n{}", r.text(), diag());
    let got = wait_for(SERVER2, bo, 1, "hej fran norr");
    assert!(
        got.stdout.contains("hej fran norr"),
        "brevet kom inte fram: {}\n{}",
        got.text(),
        diag()
    );
    // Och svaret tillbaka.
    let r = send(SERVER2, Some(bo), "bo@syd.lab", "anna@norr.lab", "svar fran syd");
    assert!(r.ok, "{}\n{}", r.text(), diag());
    let got = wait_for(SERVER1, anna, 1, "svar fran syd");
    assert!(got.stdout.contains("svar fran syd"), "{}\n{}", got.text(), diag());

    // Fel lösenord nekas, både för IMAP och för SMTP.
    let r = fetch(SERVER2, "bo@syd.lab:fel", 1);
    assert!(!r.ok, "fel lösenord godtogs av IMAP: {}", r.text());
    let r = send(
        SERVER1,
        Some("anna@norr.lab:fel"),
        "anna@norr.lab",
        "bo@syd.lab",
        "x",
    );
    assert!(!r.ok, "fel lösenord godtogs av SMTP: {}", r.text());
    // Utan inloggning skickas inget vidare till en annan domän.
    let r = send(SERVER1, None, "x@example.com", "bo@syd.lab", "relay");
    assert!(!r.ok, "servern vidarebefordrade åt en okänd: {}", r.text());
    assert!(logs("epomail1").contains("Relay access denied"), "{}", diag());
    // En okänd brevlåda nekas.
    let r = send(SERVER2, None, "x@example.com", "ingen@syd.lab", "x");
    assert!(!r.ok, "okänd mottagare godtogs: {}", r.text());

    // Även en inloggad användare kan inte skicka ut ur labbet: mottagaren
    // nekas direkt.
    let r = send(SERVER1, Some(anna), "anna@norr.lab", "nagon@example.com", "ut");
    assert!(!r.ok, "brev ut ur labbet togs emot: {}", r.text());
    assert!(
        logs("epomail1").contains("brevet far inte lamna labbet"),
        "{}",
        diag()
    );

    // Datorns egen Postfix-konfiguration är orörd.
    assert_eq!(host_conf, std::fs::read_to_string("/etc/postfix/main.cf").ok());

    // Ett ändrat lösenord gäller efter en delvis ombyggnad.
    let mut new = t.clone();
    let id = new.nodes.iter().find(|n| n.name == "epomail2").unwrap().id;
    new.node_mut(id).unwrap().ns.services[0].accounts[0].password = "nytt ord".into();
    lab.apply_diff(&t, &new);
    let r = send(
        SERVER1,
        Some(anna),
        "anna@norr.lab",
        "bo@syd.lab",
        "efter ombyggnad",
    );
    assert!(r.ok, "{}\n{}", r.text(), diag());
    // Det förra brevet ligger kvar, så det nya är nummer 2.
    let got = wait_for(SERVER2, "bo@syd.lab:nytt ord", 2, "efter ombyggnad");
    assert!(
        got.stdout.contains("efter ombyggnad"),
        "{}\n{}",
        got.text(),
        diag()
    );

    survives_rebuilds(&mut lab, &new);

    // Nedrivningen stoppar båda programmen och tar bort filerna.
    lab.teardown();
    for node in ["epomail1", "epomail2"] {
        assert!(!running(node), "processen körs kvar i {node}");
        assert!(!netns_exists(node));
        assert!(!std::path::Path::new(&services::node_dir(node)).exists());
    }
    let left = run(&["pgrep", "-af", "master -c /etc/postfix -d|dovecot -F -c"]);
    assert!(!left.ok, "processer kvar: {}", left.text());
}
