//! Håller tjänsternas konfiguration borta från processlistan.
//!
//! Planens uppsättningsskript får sina filer som base64 i argumenten. Alla på
//! datorn kan läsa en annan process argument (`/proc/PID/cmdline`), och filerna
//! har labbets lösenord. Rotprocessen lägger därför argumenten i en minnesfil
//! som bara skriptet ärver, och skriver `-` i stället på kommandoraden.
//!
//! Kommandot har då redan godkänts av `allow`, med de riktiga argumenten.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Mutex;

/// Så långa värden är alltid en konfigurationsfil, aldrig ett ord.
const LONG_BLOB: usize = 16;

/// Numret som skriptet läser minnesfilen på, ledigt i den här processen så länge
/// den lever. Ett ensiffrigt nummer, för `dash` tar inga andra.
fn slot() -> Option<i32> {
    static SLOT: Mutex<Option<(i32, OwnedFd)>> = Mutex::new(None);
    let mut held = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    if held.is_none() {
        let null = File::open("/dev/null").ok()?;
        *held = (3..=9).rev().find_map(|want| {
            // SAFETY: `null` är öppen, och ett nytt nummer ägs bara av oss.
            let got = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, want) };
            if got < 0 {
                return None;
            }
            // SAFETY: `got` kommer direkt från fcntl.
            let fd = unsafe { OwnedFd::from_raw_fd(got) };
            (got == want).then_some((got, fd))
        });
    }
    held.as_ref().map(|(n, _)| *n)
}

/// Reserverar numret tidigt, medan det säkert är ledigt.
pub fn prepare() {
    let _ = slot();
}

/// Ser argumentet ut som en fil i base64? Ett kort värde kan vara ett vanligt
/// ord, så det räknas bara om det går att avkoda till läsbar text.
fn is_blob(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    let shaped = !s.is_empty()
        && s.len().is_multiple_of(4)
        && !s.starts_with("/run/")
        && body.len() + 2 >= s.len()
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
    shaped
        && (s.len() >= LONG_BLOB
            || crate::services::unbase64(s).is_some_and(|t| !t.chars().any(|c| c.is_control() && c != '\n')))
}

/// Platsen för `sh` i `sh -c SKRIPT natlabb-NAMN ...`, direkt eller i en
/// namnrymd. Andra omslag (`podman exec`) kan stänga minnesfilen.
fn script_at(argv: &[String]) -> Option<usize> {
    let at = match argv {
        [ip, netns, exec, _, ..] if ip == "ip" && netns == "netns" && exec == "exec" => 4,
        _ => 0,
    };
    let rest = argv.get(at..)?;
    (rest.len() > 4 && rest[0] == "sh" && rest[1] == "-c" && rest[3].starts_with("natlabb-")).then_some(at)
}

/// Nya argument och innehållet i minnesfilen, om något behöver döljas.
fn rewrite(argv: &[String], fd: i32) -> Option<(Vec<String>, String)> {
    let at = script_at(argv)?;
    let first = at + 4;
    if !argv[first..].iter().any(|a| is_blob(a)) {
        return None;
    }
    let mut text = String::from("set --");
    for a in &argv[first..] {
        text.push_str(" '");
        text.push_str(&a.replace('\'', r"'\''"));
        text.push('\'');
    }
    text.push('\n');
    let mut out = argv.to_vec();
    out[at + 2] = format!(". /proc/self/fd/{fd};exec {fd}<&-;{}", argv[at + 2]);
    for a in &mut out[first..] {
        if is_blob(a) {
            *a = "-".into();
        }
    }
    Some((out, text))
}

/// Argumenten som de får stå i en logg: filernas innehåll är utbytt.
pub fn for_log(argv: &[String]) -> Vec<String> {
    let mut out = argv.to_vec();
    if let Some(at) = script_at(argv) {
        for a in out[at + 4..].iter_mut().filter(|a| is_blob(a)) {
            *a = "<dolt>".into();
        }
    }
    out
}

fn memory_file(text: &str) -> std::io::Result<File> {
    // SAFETY: namnet är en nollavslutad konstant.
    let fd = unsafe { libc::memfd_create(c"natlabb".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` är ny och ägs bara av oss.
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(text.as_bytes())?;
    Ok(f)
}

/// Kommandot för `argv`, med konfigurationen i en minnesfil när den har någon.
/// Går det inte att skapa den körs kommandot inte: då skulle hemligheterna synas.
pub fn command(argv: &[String]) -> std::io::Result<Command> {
    let Some((prog, args)) = argv.split_first() else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    if rewrite(argv, 0).is_none() {
        let mut c = Command::new(prog);
        c.args(args);
        return Ok(c);
    }
    let Some((fd, (hidden, text))) = slot().and_then(|fd| Some((fd, rewrite(argv, fd)?))) else {
        return Err(std::io::Error::other(crate::i18n::tr(
            "Inget ledigt filnummer för konfigurationen.",
        )));
    };
    let file = memory_file(&text)?;
    let mut c = Command::new(&hidden[0]);
    c.args(&hidden[1..]);
    // SAFETY: dup2 är tillåten mellan fork och exec. Numret är reserverat i
    // `slot`, så inget annat i barnet använder det.
    unsafe {
        c.pre_exec(move || {
            if libc::dup2(file.as_raw_fd(), fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// Skriptet får exakt samma argument, men de syns inte på kommandoraden.
    #[test]
    fn skriptet_far_allt_men_kommandoraden_ar_tom_pa_hemligheter() {
        // I en egen process, som rotprocessen: de andra testen håller de låga numren.
        const ALONE: &str = "NATLABB_TEST_DOLDA";
        if std::env::var_os(ALONE).is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "dolda::tests::skriptet_far_allt_men_kommandoraden_ar_tom_pa_hemligheter",
                ])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        let blob = crate::services::base64("password = hemligt-och-langt\n");
        let script =
            r#"d="$1"; printf '%s|' "$0" "$@"; tr '\0' '\n' </proc/$$/cmdline; ls /proc/$$/fd | tr '\n' ' '"#;
        let argv = v(&[
            "sh",
            "-c",
            script,
            "natlabb-prov",
            "/run/natlabb/a b",
            "it's",
            &blob,
            "",
        ]);
        let fd = slot().expect("inget ledigt nummer");
        let out = command(&argv).unwrap().output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let (args, rest) = s.split_once("sh\n").unwrap();
        assert_eq!(
            args,
            format!("natlabb-prov|/run/natlabb/a b|it's|{blob}||"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!rest.contains(&blob), "{rest}");
        assert!(rest.contains("/run/natlabb/a b"), "katalogen ska synas: {rest}");
        let fds = rest.lines().last().unwrap();
        assert!(
            !fds.split(' ').any(|x| x == fd.to_string()),
            "minnesfilen är öppen: {fds}"
        );
    }

    #[test]
    fn korta_filer_kanns_igen_men_inte_vanliga_ord() {
        for s in ["hemlig", "x1", "kort\n", "HEMLIG09x"] {
            assert!(is_blob(&crate::services::base64(s)), "{s}");
        }
        for s in [
            "postgres",
            "eth0",
            "pc12",
            "5432",
            "true",
            "/run/natlabb/abcd",
            "r1-l",
            "",
            "wlan0123",
        ] {
            assert!(!is_blob(s), "{s}");
        }
    }

    #[test]
    fn bara_skript_med_filer_skrivs_om() {
        let blob = crate::services::base64("password = hemligt\n");
        for a in [
            v(&["sh", "-c", "true", "natlabb-x-start", "/run/natlabb/x"]),
            v(&["sh", "-c", "true", "annat", &blob]),
            v(&["podman", "exec", "c", "sh", "-c", "true", "natlabb-x", &blob]),
            v(&["ip", "link", "show"]),
            v(&["ip", "netns", "exec"]),
        ] {
            assert!(rewrite(&a, 9).is_none(), "{a:?}");
        }
        let a = v(&[
            "ip",
            "netns",
            "exec",
            "r1",
            "sh",
            "-c",
            "true",
            "natlabb-x",
            "/run/n",
            &blob,
        ]);
        let (b, text) = rewrite(&a, 9).unwrap();
        assert_eq!(b[..6], a[..6]);
        assert_eq!(b[7..], v(&["natlabb-x", "/run/n", "-"]));
        assert!(text.contains(&blob));
    }

    /// Inget av planens uppsättningsskript lämnar ett lösenord på kommandoraden.
    #[test]
    fn labbets_losenord_syns_inte_i_nagot_skript() {
        let (t, secrets) = crate::assistant::mask::tests::lab_with_secrets();
        let mut hidden = 0;
        for c in crate::plan::build_plan(&t, &crate::plan::PlanOptions::default()).cmds() {
            let Some(at) = script_at(&c.argv) else { continue };
            let Some((argv, _)) = rewrite(&c.argv, 9) else {
                continue;
            };
            hidden += 1;
            for a in &argv[at + 3..] {
                let plain = crate::services::unbase64(a).unwrap_or_default();
                assert!(
                    !secrets
                        .iter()
                        .any(|s| a.contains(s.as_str()) || plain.contains(s.as_str())),
                    "{}: {a}",
                    argv[at + 3]
                );
            }
        }
        assert!(hidden > 3, "bara {hidden} skript hade filer");
    }
}
