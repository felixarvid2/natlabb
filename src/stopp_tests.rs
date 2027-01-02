//! Stoppskripten väntar tills processen har gått, inte bara tills pid-filen är
//! borta. dnsmasq, nginx och flera andra tar bort sin pid-fil först och
//! avslutas sedan. Startas nästa process däremellan är porten upptagen.

use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// En process som heter `name`, tar bort sin pid-fil när den ska sluta och
/// lever en stund till.
const SLOW: &str = r#"trap 'rm -f "$1"; sleep 0.7; exit 0' TERM INT
echo $$ > "$1.ny"; mv "$1.ny" "$1"
while :; do sleep 0.05; done"#;

fn stops_fully(name: &str, script: &str, pid_file: &str, args: impl Fn(&Path) -> Vec<String>) {
    let dir = std::env::temp_dir().join(format!("natlabb-stopp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    let exe = dir.join("bin").join(name);
    symlink("/bin/sh", &exe).unwrap();
    let pid = dir.join(pid_file);
    let mut cmd = Command::new(&exe);
    cmd.args(["-c", SLOW, name]).arg(&pid).stdin(Stdio::null());
    // Körs testerna med `&` från ett skript är SIGINT ignorerad, och ett skal
    // kan inte fånga en signal som var ignorerad när det startade.
    // SAFETY: `signal` är tillåten mellan fork och exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while !pid.exists() {
        assert!(Instant::now() < end, "{name} startade inte");
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = Command::new("sh")
        .args(["-c", script, "natlabb-stop"])
        .args(args(&dir))
        .output()
        .unwrap();
    let gone = child.try_wait().unwrap().is_some();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "{name}: {out:?}");
    assert!(gone, "{name} levde kvar när stoppskriptet var klart");
}

fn text(p: impl AsRef<Path>) -> String {
    p.as_ref().to_str().unwrap().to_string()
}

#[test]
fn tjansten_har_gatt_nar_stoppet_ar_klart() {
    stops_fully("tjanst", crate::services::stop_script(), "service.pid", |d| {
        vec![text(d.join("service.pid"))]
    });
}

#[test]
fn postgres_har_gatt_nar_stoppet_ar_klart() {
    stops_fully("postgres", crate::postgres::stop_script(), "service.pid", |d| {
        vec![text(d.join("service.pid"))]
    });
}

#[test]
fn keepalived_har_gatt_nar_stoppet_ar_klart() {
    stops_fully("keepalived", crate::vrrp::stop_script(), "keepalived.pid", |d| {
        vec![text(d)]
    });
}

#[test]
fn frr_har_gatt_nar_stoppet_ar_klart() {
    stops_fully("bgpd", crate::frr::stop_script(), "bgpd.pid", |d| vec![text(d)]);
}

#[test]
fn inloggningen_har_gatt_nar_stoppet_ar_klart() {
    stops_fully("hostapd", crate::dot1x::stop_script(), "hostapd.pid", |d| {
        vec![text(d)]
    });
    stops_fully(
        "wpa_supplicant",
        crate::dot1x::client_stop_script(),
        "eth0.pid",
        |d| vec![text(d), "eth0".into()],
    );
}
