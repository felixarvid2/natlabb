//! Riktiga tester av nätverksstart (PXE): en VM får adress och startfil av
//! DHCP-servern, hämtar den över TFTP och kör den. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `pxe`.
//! VM:en körs alltid utan KVM här.

mod common;

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{DhcpServer, NodeId, NodeKind, PxeBoot, Topology};
use natlabb::{deps, pxe, vm};

/// server - switch - VM. Servern delar ut adresser med nätverksstart.
fn lab(prefix: &str, boot: PxeBoot, net: u8) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{prefix}sw"));
    let srv = node(&mut t, NodeKind::Pc, &format!("{prefix}srv"));
    let guest = node(&mut t, NodeKind::Vm, &format!("{prefix}vm"));
    cable(
        &mut t,
        (sw, &format!("v-{prefix}srv"), None),
        (srv, "eth0", Some(&format!("10.89.{net}.1/24"))),
    );
    cable(
        &mut t,
        (sw, &format!("v-{prefix}vm"), None),
        (guest, &format!("tap-{prefix}"), None),
    );
    t.node_mut(srv).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: format!("10.89.{net}.100"),
        pool_end: format!("10.89.{net}.120"),
        pxe: Some(boot),
        ..DhcpServer::default()
    }];
    let v = &mut t.node_mut(guest).unwrap().vm;
    v.netboot = true;
    v.memory_mb = 256;
    (t, guest)
}

/// En körande VM vars serieport samlas upp. Stoppas i `Drop`.
struct Guest {
    child: Child,
    out: Arc<Mutex<Vec<u8>>>,
}

impl Guest {
    fn start(argv: &[String]) -> Guest {
        let mut child = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("qemu");
        let out = Arc::new(Mutex::new(Vec::new()));
        for mut pipe in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let out = out.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok(n @ 1..) = pipe.read(&mut buf) {
                    out.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
        Guest { child, out }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }

    fn wait_for(&self, needle: &str, secs: u64, log: &str) {
        let start = Instant::now();
        while !self.text().contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(secs),
                "\"{needle}\" kom inte:\n{}\n--- dnsmasq ---\n{}",
                self.text(),
                std::fs::read_to_string(log).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        eprintln!("\"{needle}\" efter {:?}", start.elapsed());
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn have_tools(test: &str) -> bool {
    for prog in ["dnsmasq", "qemu-system-x86_64"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if !std::path::Path::new("/usr/lib/ipxe/qemu").exists() {
        eprintln!("SKIPPAR {test}: iPXE för QEMU saknas (ipxe-qemu)");
        return false;
    }
    true
}

/// Bygger labbet, startar VM:en och väntar på `needle` på serieporten.
fn boot(prefix: &str, p: PxeBoot, net: u8, needle: &str, secs: u64) {
    let (t, guest) = lab(prefix, p, net);
    let mut lab_ = Lab::new();
    lab_.apply(&t);
    let server = format!("{prefix}srv");
    // VM:ens filer i en egen tillfällig mapp, inte i testkörarens hemkatalog.
    let data = StateDir::new(prefix);
    // SAFETY: de riktiga testerna körs med en tråd (`--test-threads=1`).
    unsafe { std::env::set_var("XDG_DATA_HOME", &data.0) };
    let prepared = vm::prepare(&t, guest).unwrap();
    // Utan KVM: det finns inte överallt där testet körs, och en emulerad KVM
    // (i en virtuell maskin utan hårdvarustöd) kan hänga.
    let mut argv = prepared.argv.clone();
    if let Some(i) = argv.windows(2).position(|w| w == ["-accel", "kvm"]) {
        argv.drain(i..i + 2);
    }
    let running = Guest::start(&argv);
    running.wait_for(needle, secs, &natlabb::dhcp::server_paths(&server).2);
    drop(running);
    vm::reset_disk(&format!("{prefix}vm")).unwrap();
    lab_.teardown();
    assert!(!netns_exists(&server));
    assert!(!std::path::Path::new(&pxe::node_dir(&server)).exists());
}

#[test]
fn vm_boots_the_built_in_test_image() {
    let name = "vm_boots_the_built_in_test_image";
    if !real(name) || !have_tools(name) {
        return;
    }
    boot("pxet", PxeBoot::default(), 1, pxe::TEST_LINE, 240);
}

#[test]
fn vm_boots_a_kernel_from_the_host() {
    let name = "vm_boots_a_kernel_from_the_host";
    if !real(name) || !have_tools(name) {
        return;
    }
    // Datorns egen kärna, den första i /boot.
    let mut kernels: Vec<String> = std::fs::read_dir("/boot")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path().display().to_string())
        .filter(|p| p.starts_with("/boot/vmlinuz-"))
        .collect();
    kernels.sort();
    let Some(kernel) = kernels.first() else {
        eprintln!("{name}: ingen kärna i /boot, testet görs inte");
        return;
    };
    let p = PxeBoot {
        kernel: kernel.clone(),
        initrd: String::new(),
        cmdline: "console=ttyS0 earlyprintk=serial,ttyS0 panic=-1".into(),
    };
    boot("pxek", p, 2, "Linux version", 420);
}
