//! Skyddade labbfiler från kommandoraden. Inget byggs, så testerna körs alltid.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use natlabb::model::{NodeKind, Topology};

const SECRET: &str = "TOPPHEMLIGT1";

fn run(args: &[&str], dir: &Path, stdin: &str) -> common::Out {
    let mut child = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(args)
        .current_dir(dir)
        .env("NATLABB_STATE_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Ett kommando som inte läser stdin kan ha slutat redan.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = child.wait_with_output().unwrap();
    common::Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// En katalog med ett labb (router med enable secret) och två lösenordsfiler.
fn setup(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("natlabb-cliskydd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut t = Topology::default();
    let r = common::node(&mut t, NodeKind::Router, "sk-r1");
    let pc = common::node(&mut t, NodeKind::Pc, "sk-pc");
    common::cable(
        &mut t,
        (r, "eth0", Some("10.56.0.1/24")),
        (pc, "eth0", Some("10.56.0.2/24")),
    );
    t.node_mut(r).unwrap().ssh.enable_secret = SECRET.into();
    t.save(&dir.join("labb.json")).unwrap();
    std::fs::write(dir.join("pw"), "ett lösenord\n").unwrap();
    std::fs::write(dir.join("ny"), "ett annat\n").unwrap();
    std::fs::write(dir.join("fel"), "gissning\n").unwrap();
    dir
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap()
}

#[test]
fn cli_skydda_anvand_och_oppna_skyddet() {
    let d = setup("runda");
    let plain = read(&d, "labb.json");

    let o = run(&["skydda", "labb.json", "--losenordsfil", "pw"], &d, "");
    assert!(o.ok, "{}", o.text());
    assert!(!read(&d, "labb.json").contains(SECRET));

    // Läsande kommandon: fil, stdin, fel lösenord och inget alls.
    for args in [
        &["check", "labb.json", "--losenordsfil", "pw"][..],
        &["script", "labb.json", "--losenordsfil", "pw"],
        &["plan", "labb.json", "--losenordsfil", "pw"],
        &["apply", "labb.json", "--dry-run", "--losenordsfil", "pw"],
        &["routes", "labb.json", "sk-r1", "--losenordsfil", "pw"],
        &["test", "labb.json", "--losenordsfil", "pw"],
    ] {
        let o = run(args, &d, "");
        // `test` utan tester slutar med ett eget fel, efter att filen är läst.
        assert!(
            o.ok || o.stderr.contains("inga påslagna tester"),
            "{args:?}: {}",
            o.text()
        );
    }
    let o = run(
        &["check", "labb.json", "--losenordsfil", "-"],
        &d,
        "ett lösenord\n",
    );
    assert!(o.ok, "{}", o.text());
    let o = run(&["check", "labb.json", "--losenordsfil", "fel"], &d, "");
    assert!(
        !o.ok && o.stderr.contains("Fel lösenord eller skadad fil"),
        "{}",
        o.text()
    );
    // Utan terminal frågas inget: felet säger vad som saknas.
    let o = run(&["check", "labb.json"], &d, "ett lösenord\n");
    assert!(!o.ok && o.stderr.contains("--losenordsfil"), "{}", o.text());

    // Resten av stdin går till kommandoraden, och write memory förblir krypterad.
    let o = run(
        &["kommandorad", "labb.json", "sk-r1", "--losenordsfil", "-"],
        &d,
        "ett lösenord\nenable\nconfigure terminal\nhostname sk-r2\nend\nwrite memory\n",
    );
    assert!(o.ok, "{}", o.text());
    assert!(!read(&d, "labb.json").contains(SECRET));
    assert!(!read(&d, "labb.json").contains("sk-r2"));
    let o = run(&["check", "labb.json", "--losenordsfil", "pw"], &d, "");
    assert!(o.ok, "{}", o.text());

    // Ögonblicksbilden bredvid är också krypterad.
    let o = run(
        &["snapshot", "save", "labb.json", "fore", "--losenordsfil", "pw"],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());
    let pictures = |d: &Path| -> Vec<String> {
        let sub = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.is_dir())
            .unwrap();
        std::fs::read_dir(sub)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect()
    };
    assert!(pictures(&d).iter().all(|p| !p.contains(SECRET)));

    // Byt lösenord.
    let o = run(
        &[
            "skydda",
            "labb.json",
            "--losenordsfil",
            "pw",
            "--nytt-losenordsfil",
            "ny",
        ],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());
    assert!(!run(&["check", "labb.json", "--losenordsfil", "pw"], &d, "").ok);
    let o = run(
        &["snapshot", "diff", "labb.json", "fore", "--losenordsfil", "ny"],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());

    // Ta bort skyddet.
    let o = run(&["oppna-skydd", "labb.json", "--losenordsfil", "ny"], &d, "");
    assert!(o.ok, "{}", o.text());
    let after = read(&d, "labb.json");
    assert!(after.contains(SECRET) && after.contains("sk-r2"));
    assert!(pictures(&d).iter().any(|p| p.contains(SECRET)));
    assert_ne!(after, plain);
    assert!(!run(&["oppna-skydd", "labb.json"], &d, "").ok);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn cli_kopior_rattigheter_och_utan_hemligheter() {
    let d = setup("kopior");
    let mode = |n: &str| std::fs::metadata(d.join(n)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("labb.json"), 0o600, "ett nytt labb med lösenord");
    let plain = read(&d, "labb.json");

    let o = run(
        &["skydda", "labb.json", "-o", "kopia.json", "--losenordsfil", "pw"],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());
    assert_eq!(read(&d, "labb.json"), plain);
    assert_eq!(mode("kopia.json"), 0o600);
    // Skriver inte över.
    assert!(
        !run(
            &["skydda", "labb.json", "-o", "kopia.json", "--losenordsfil", "pw"],
            &d,
            ""
        )
        .ok
    );

    let o = run(
        &[
            "oppna-skydd",
            "kopia.json",
            "-o",
            "ater.json",
            "--losenordsfil",
            "pw",
        ],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());
    assert_eq!(read(&d, "ater.json"), plain);
    assert_eq!(mode("ater.json"), 0o600);

    let o = run(
        &[
            "utan-hemligheter",
            "kopia.json",
            "-o",
            "ren.json",
            "--losenordsfil",
            "pw",
        ],
        &d,
        "",
    );
    assert!(o.ok, "{}", o.text());
    assert!(o.stdout.contains("sk-r1"), "{}", o.stdout);
    assert!(!read(&d, "ren.json").contains(SECRET));
    assert!(run(&["check", "ren.json"], &d, "").ok);
    std::fs::remove_dir_all(&d).unwrap();
}
