//! CLI:t på riktigt: `apply` med återställning, `--keep-on-error` + `--resume`, `journal`,
//! och `teardown` som bara river det som är märkt. Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::process::Command;

use common::*;
use natlabb::model::{NodeKind, PortSecurity, PortSecurityAction, Topology};

fn natlabb(args: &[&str], state: &std::path::Path) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(args)
        .env("NATLABB_STATE_DIR", state)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn lab() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "itcsw");
    let a = node(&mut t, NodeKind::Pc, "itca");
    let b = node(&mut t, NodeKind::Pc, "itcb");
    cable(
        &mut t,
        (sw, "itc-pa", None),
        (a, "eth0", Some("192.168.131.1/24")),
    );
    cable(
        &mut t,
        (sw, "itc-pb", None),
        (b, "eth0", Some("192.168.131.2/24")),
    );
    t
}

#[test]
fn it_cli_failed_apply_rolls_back_and_journal_shows_it() {
    if !real("it_cli_failed_apply_rolls_back_and_journal_shows_it") {
        return;
    }
    let t = lab();
    let state = StateDir::new("itcli");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut foreign = Foreign::new();
    foreign.link("itc-pb", "bridge");

    let o = natlabb(&["apply", f, "--yes"], &state.0);
    assert!(!o.ok, "{}", o.text());
    let text = o.text();
    assert!(text.contains("misslyckades") && text.contains("Kablar"), "{text}");
    assert!(text.contains("Ångrat"), "{text}");
    assert!(!netns_exists("itca") && link_gone("itcsw") && link_gone("itc-pa"));
    assert!(link_exists("itc-pb"));

    let j = natlabb(&["journal", f], &state.0);
    assert!(j.ok && j.stdout.contains("misslyckades vid steg"), "{}", j.text());
    let j = natlabb(&["journal", f, "--details", "-n", "1"], &state.0);
    assert!(
        j.stdout.contains("Undo") && j.stdout.contains("ångrad"),
        "{}",
        j.stdout
    );

    // --keep-on-error lämnar det byggda; --resume efter åtgärd bygger klart.
    let o = natlabb(&["apply", f, "--yes", "--keep-on-error"], &state.0);
    assert!(!o.ok);
    assert!(
        netns_exists("itca") && link_exists("itcsw"),
        "det byggda ska ligga kvar"
    );
    let o = natlabb(&["apply", f, "--yes", "--resume"], &state.0);
    assert!(
        !o.ok,
        "orsaken är kvar, så nytt försök misslyckas igen (och ångrar): {}",
        o.text()
    );
    assert!(!netns_exists("itca"), "misslyckat nytt försök ångrar hela bygget");
    // Efter ångrandet går det inte att fortsätta.
    let o = natlabb(&["apply", f, "--yes", "--resume"], &state.0);
    assert!(!o.ok && o.text().contains("utan --resume"), "{}", o.text());

    let o = natlabb(&["apply", f, "--yes", "--keep-on-error"], &state.0);
    assert!(!o.ok);
    foreign.remove_link("itc-pb");
    let o = natlabb(&["apply", f, "--yes", "--resume"], &state.0);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itca", "192.168.131.2").ok);

    // Nedrivning rör bara det märkta: en främmande brygga med ett annat namn påverkas inte.
    foreign.link("itc-other", "bridge");
    let o = natlabb(&["teardown", f], &state.0);
    assert!(o.ok, "{}", o.text());
    assert!(!netns_exists("itca") && link_gone("itcsw"));
    assert!(link_exists("itc-other"));
}

#[test]
fn it_cli_teardown_skips_foreign_bridge_and_force_removes_it() {
    if !real("it_cli_teardown_skips_foreign_bridge_and_force_removes_it") {
        return;
    }
    let t = lab();
    let state = StateDir::new("itcli2");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut foreign = Foreign::new();
    foreign.link("itcsw", "bridge");

    let o = natlabb(&["teardown", f], &state.0);
    assert!(o.ok, "{}", o.text());
    assert!(
        o.stdout
            .contains("itcsw finns men skapades inte av Nätlabb – lämnas kvar"),
        "{}",
        o.stdout
    );
    assert!(link_exists("itcsw"));
    let o = natlabb(&["teardown", f, "--dry-run", "--force"], &state.0);
    assert!(
        o.stdout.contains("ip link del itcsw") && link_exists("itcsw"),
        "{}",
        o.stdout
    );
    let o = natlabb(&["teardown", f, "--force"], &state.0);
    assert!(o.ok);
    assert!(link_gone("itcsw"));
}

/// Är gränssnittet i värdens namnrymd administrativt uppe?
fn admin_up(name: &str) -> bool {
    let o = run(&["ip", "-j", "link", "show", name]);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&o.stdout) else {
        return false;
    };
    v.get(0)
        .and_then(|e| e.get("flags"))
        .and_then(|f| f.as_array())
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")))
}

#[test]
fn it_cli_port_reset_brings_the_port_up() {
    if !real("it_cli_port_reset_brings_the_port_up") {
        return;
    }
    let state = StateDir::new("itps");
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "itpssw");
    let a = node(&mut t, NodeKind::Pc, "itpsa");
    let b = node(&mut t, NodeKind::Pc, "itpsb");
    let l = cable(
        &mut t,
        (sw, "itps-a", None),
        (a, "eth0", Some("192.168.161.1/24")),
    );
    cable(
        &mut t,
        (sw, "itps-b", None),
        (b, "eth0", Some("192.168.161.2/24")),
    );
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        violation: PortSecurityAction::Shutdown,
        ..PortSecurity::default()
    });
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut lab = Lab::new();
    lab.topos_register(&t);
    lab.apply(&t);

    // Första pinget lär porten a:s adress, så trafiken går fram.
    assert!(ping_ok("itpsa", "192.168.161.2").ok);
    // En främmande MAC stänger av porten.
    ns("itpsa", &["ip", "link", "set", "eth0", "down"]);
    ns(
        "itpsa",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:99"],
    );
    ns("itpsa", &["ip", "link", "set", "eth0", "up"]);
    assert!(ping_fails("itpsa", "192.168.161.2"));
    let mut closed = false;
    for _ in 0..40 {
        if !admin_up("itps-a") {
            closed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(closed, "vakten ska ha stängt av porten");

    // Kommandoraden återställer porten: den slås på och trafiken går igen.
    let o = natlabb(&["port-reset", f, "itpssw", "itps-a"], &state.0);
    assert!(o.ok, "{}", o.text());
    assert!(admin_up("itps-a"), "porten ska vara uppe igen");
    assert!(ping_ok("itpsa", "192.168.161.2").ok);

    // En port utan port security nekas.
    let o = natlabb(&["port-reset", f, "itpssw", "itps-b"], &state.0);
    assert!(
        !o.ok && o.text().contains("ingen port security-port"),
        "{}",
        o.text()
    );

    lab.teardown();
    assert!(!netns_exists("itpsa") && !netns_exists("itpsb") && link_gone("itpssw"));
}
