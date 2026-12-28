//! Riktigt test av en VM med ett nätverkssystem: mallen `mikrotik` byggs, CHR
//! startas, får grundinställningen genom serieporten och routar ping mellan
//! två datorer. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//! Namnen har prefixet `ms`. VM:en körs alltid utan KVM här.
//!
//! Avbilden hämtas från MikroTik (41 MB). `NATLABB_CHR_IMG` pekar i stället ut
//! en redan uppackad `chr-7.16.img`, för en testdator utan internet.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NetSystem, NodeId, NodeKind, Topology};
use natlabb::vmsys::agent::{CONTROL, DONE, INFO, Info};
use natlabb::{deps, rstpd, templates, vm, vmsys};

/// Mallen med egna namn, så att den inte krockar med något annat.
fn lab() -> (Topology, NodeId) {
    let tpl = templates::all().into_iter().find(|t| t.id == "mikrotik").unwrap();
    let mut t = (tpl.build)();
    for n in &mut t.nodes {
        n.name = format!("ms{}", n.name);
    }
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if let Some(rest) = e.iface.name.strip_prefix("v-") {
                e.iface.name = format!("v-ms{rest}");
            } else if e.iface.name.starts_with("tap") {
                e.iface.name = format!("ms{}", e.iface.name);
            }
        }
    }
    let ros = t.nodes.iter().find(|n| n.kind == NodeKind::Vm).unwrap().id;
    (t, ros)
}

/// Övervakaren med VM:en. Stoppas i `Drop`.
struct Guest {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Guest {
    fn start(argv: &[String]) -> Guest {
        let mut child = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("natlabb vmsys-kor");
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Guest {
            child,
            stdin,
            lines,
            seen: Vec::new(),
        }
    }

    fn send(&mut self, line: &str) {
        writeln!(self.stdin, "{}", line.trim_end_matches('\n')).unwrap();
    }

    /// Nästa styrrad av sorten `what`; svarar med resten av raden.
    fn wait(&mut self, what: &str, secs: u64) -> String {
        let start = Instant::now();
        let prefix = format!("{CONTROL}{what}");
        loop {
            let left = Duration::from_secs(secs).saturating_sub(start.elapsed());
            let line = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|e| panic!("{what} kom inte ({e}):\n{}", self.seen.join("\n")));
            if let Some(rest) = line.strip_prefix(&prefix) {
                eprintln!("{what} efter {:?}", start.elapsed());
                return rest.trim().to_string();
            }
            assert!(
                !(line.starts_with("natlabb: ") && line.contains("inte ")),
                "{line}\n{}",
                self.seen.join("\n")
            );
            self.seen.push(line);
        }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Lägger avbilden där programmet väntar sig den. Falskt = den går inte att få.
fn image(test: &str) -> bool {
    let img = NetSystem::Mikrotik.image().unwrap();
    if let Ok(own) = std::env::var("NATLABB_CHR_IMG") {
        std::fs::create_dir_all(vm::images_dir()).unwrap();
        std::fs::copy(&own, vm::image_path(img)).expect("NATLABB_CHR_IMG");
    }
    if vm::is_downloaded(img) {
        return true;
    }
    match vm::download_image(img, &|_, _| {}) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("SKIPPAR {test}: CHR-avbilden gick inte att hämta ({e:#})");
            false
        }
    }
}

#[test]
fn mikrotik_routar_mellan_tva_datorer() {
    let name = "mikrotik_routar_mellan_tva_datorer";
    if !real(name) {
        return;
    }
    for prog in ["qemu-system-x86_64", "qemu-img", "unzip", "curl"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {name}: `{prog}` saknas");
            return;
        }
    }
    // VM:ens filer i en egen tillfällig mapp, inte i testkörarens hemkatalog.
    let data = StateDir::new("ms");
    // SAFETY: de riktiga testerna körs med en tråd (`--test-threads=1`).
    unsafe { std::env::set_var("XDG_DATA_HOME", &data.0) };
    if !image(name) {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));

    let (mut t, ros) = lab();
    assert!(vmsys::ensure_password(&mut t, ros));
    let ros_name = t.node(ros).unwrap().name.clone();
    let mut lab_ = Lab::new();
    lab_.apply(&t);

    let prepared = vm::prepare(&t, ros).unwrap();
    let password = t.node(ros).unwrap().vm.password.clone();
    assert!(!prepared.argv.join(" ").contains(&password));
    // Utan KVM: det finns inte överallt där testet körs, och en emulerad KVM
    // (i en virtuell maskin utan hårdvarustöd) kan hänga.
    let mut argv = prepared.argv.clone();
    if let Some(i) = argv.windows(2).position(|w| w == ["-accel", "kvm"]) {
        argv.drain(i..i + 2);
    }
    let mut guest = Guest::start(&argv);
    for line in &prepared.input {
        guest.send(line);
    }
    guest.wait(DONE, 1500);

    let pc1 = "mspc1";
    let ping = ping_ok(pc1, "10.3.0.10");
    assert!(ping.ok, "{}", ping.text());

    guest.send(&vmsys::status_line(&t, ros));
    let info: Info = serde_json::from_str(&guest.wait(INFO, 300)).unwrap();
    assert!(info.logged_in && info.version.starts_with("7.16"), "{info:?}");
    assert!(
        info.addresses
            .iter()
            .any(|(a, i)| a == "10.2.0.1/24" && i == "ether2")
    );
    assert!(!info.ping.is_empty() && info.ping.iter().all(|p| p.2), "{info:?}");

    // Skriv igen: samma adresser en gång, och det går fortfarande.
    guest.send(&vmsys::write_line(&t, ros).unwrap());
    guest.wait(DONE, 300);
    guest.send(&vmsys::status_line(&t, ros));
    let again: Info = serde_json::from_str(&guest.wait(INFO, 300)).unwrap();
    assert_eq!(again.addresses, info.addresses);
    assert!(ping_ok(pc1, "10.3.0.10").ok);
    assert!(!guest.seen.join("\n").contains(&password), "lösenordet syns");

    drop(guest);
    vm::reset_disk(&ros_name).unwrap();
    lab_.teardown();
    assert!(!netns_exists(pc1));
    assert!(!link_exists("mstap-ros1"));
}
