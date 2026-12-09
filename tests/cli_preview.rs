//! CLI:ts `plan` och `apply --dry-run` (bygger och kör ingenting, så de körs alltid).

mod common;

use std::process::Command;

use natlabb::model::{NodeKind, Topology};

fn natlabb(args: &[&str], state: &std::path::Path) -> common::Out {
    let o = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(args)
        .env("NATLABB_STATE_DIR", state)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    common::Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn lab(dir: &std::path::Path, name: &str, with_c: bool) -> std::path::PathBuf {
    let mut t = Topology::default();
    let sw = common::node(&mut t, NodeKind::Switch, "cpsw");
    let a = common::node(&mut t, NodeKind::Pc, "cpa");
    let b = common::node(&mut t, NodeKind::Pc, "cpb");
    common::cable(&mut t, (sw, "cp-pa", None), (a, "eth0", Some("10.55.0.1/24")));
    common::cable(&mut t, (sw, "cp-pb", None), (b, "eth0", Some("10.55.0.2/24")));
    if with_c {
        let c = common::node(&mut t, NodeKind::Pc, "cpc");
        common::cable(&mut t, (sw, "cp-pc", None), (c, "eth0", Some("10.55.0.3/24")));
    }
    let f = dir.join(name);
    t.save(&f).unwrap();
    f
}

#[test]
fn cli_plan_shows_creates_commands_and_diff() {
    let dir = std::env::temp_dir().join(format!("natlabb-cliplan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let new = lab(&dir, "new.json", true);
    let old = lab(&dir, "old.json", false);

    let o = natlabb(&["plan", new.to_str().unwrap()], &dir);
    assert!(o.ok, "{}", o.text());
    assert!(o.stdout.contains("Skapas ("), "{}", o.stdout);
    assert!(o.stdout.contains("namnrymd cpa") && o.stdout.contains("brygga cpsw"));
    assert!(
        o.stdout.contains("$ ip netns add cpa"),
        "kommandon visas som standard"
    );
    assert!(
        o.stdout.contains("alias natlabb:new"),
        "märkningen syns i planen: {}",
        o.stdout
    );

    let o = natlabb(&["plan", new.to_str().unwrap(), "--no-commands"], &dir);
    assert!(!o.stdout.contains("$ ip netns add"));

    // Uppdatering: bara den nya datorn skapas, inget tas bort.
    let o = natlabb(
        &[
            "plan",
            new.to_str().unwrap(),
            "--from",
            old.to_str().unwrap(),
            "--no-commands",
        ],
        &dir,
    );
    assert!(o.ok, "{}", o.text());
    assert!(o.stdout.contains("namnrymd cpc"), "{}", o.stdout);
    assert!(!o.stdout.contains("namnrymd cpa"), "{}", o.stdout);
    assert!(!o.stdout.contains("Tas bort"), "{}", o.stdout);

    // Åt andra hållet tas den bort, och det kräver bekräftelse.
    let o = natlabb(
        &[
            "plan",
            old.to_str().unwrap(),
            "--from",
            new.to_str().unwrap(),
            "--no-commands",
        ],
        &dir,
    );
    assert!(o.stdout.contains("Tas bort ("), "{}", o.stdout);
    assert!(o.stdout.contains("kräver bekräftelse"), "{}", o.stdout);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_apply_dry_run_runs_nothing_and_needs_no_root() {
    let dir = std::env::temp_dir().join(format!("natlabb-clidry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = lab(&dir, "dry.json", false);
    let o = natlabb(&["apply", f.to_str().unwrap(), "--dry-run"], &dir);
    assert!(o.ok, "{}", o.text());
    assert!(
        o.stdout.contains("Torrkörning:") && o.stdout.contains("inget kördes"),
        "{}",
        o.stdout
    );
    assert!(!common::netns_exists("cpa"));
    // Ingen journal skrivs vid torrkörning.
    assert!(
        std::fs::read_dir(&dir)
            .unwrap()
            .all(|e| e.unwrap().path().extension().is_none_or(|x| x != "jsonl"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
