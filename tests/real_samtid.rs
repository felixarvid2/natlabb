//! Delad ritning med riktiga processer: värden i testet, gästen genom `ssh` (utbytt mot ett
//! skript, och mot en riktig `sshd` med en nyckel låst till bron) och `natlabb samtid-bro`.
//! Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};
use natlabb::samtid::Role;
use natlabb::samtid::guest::{Guest, State};
use natlabb::samtid::host::Host;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("natlabb-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        Dir(d)
    }

    fn file(&self, name: &str, text: &str, mode: u32) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Side {
    host: Host,
    t: Topology,
    guest: Guest,
    g: Topology,
}

impl Side {
    fn until(&mut self, what: &str, done: impl Fn(&Side) -> bool) {
        let end = Instant::now() + Duration::from_secs(90);
        while !done(self) {
            assert!(
                Instant::now() < end,
                "väntade förgäves på {what}: {:?} {:?}",
                self.guest.state,
                self.host.people()
            );
            self.host.tick(&mut self.t);
            self.guest.tick(&mut self.g);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Gästen ansluter, släpps in, ritar; värden ritar; anslutningen bryts och kommer igen.
    fn session(&mut self) {
        self.until("att gästen väntar", |s| !s.host.waiting().is_empty());
        let (id, name, ssh) = self.host.waiting()[0].clone();
        assert_eq!(name, "Gunnar");
        assert!(ssh.contains(' '), "ssh-uppgiften: {ssh:?}");
        self.host.approve(id, Role::Edit, &mut self.t);
        self.until("första bilden", |s| {
            s.guest.state == State::Active && s.g.nodes.len() == s.t.nodes.len()
        });
        self.g.add_node(NodeKind::Pc, [50.0, 50.0]);
        self.until("gästens dator hos värden", |s| s.t.nodes.len() == 2);
        self.t.nodes[0].ns.gateway = "10.0.0.1".into();
        self.until("värdens gateway hos gästen", |s| {
            s.g.nodes.iter().any(|n| n.ns.gateway == "10.0.0.1")
        });
        // Gästen försöker sätta upp en privilegierad container.
        self.g
            .add_appliance(natlabb::model::Appliance::Kubernetes, [9.0, 9.0]);
        self.until("att containern backas", |s| s.g.nodes.len() == 2);
        assert_eq!(self.t.nodes.len(), 2);
        // Avbrott: det gästen ritar under tiden kommer med efteråt, en gång.
        self.guest.drop_link();
        assert_eq!(self.guest.state, State::Retrying);
        self.g.add_node(NodeKind::Switch, [80.0, 80.0]);
        self.until("återanslutningen", |s| {
            s.guest.state == State::Active && s.t.nodes.len() == 3 && s.guest.doc.pending() == 0
        });
        assert!(self.host.waiting().is_empty());
        let mut a: Vec<_> = self.t.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
        let mut b: Vec<_> = self.g.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }
}

fn start(sock: &Path, target: &str) -> Side {
    let mut t = Topology::default();
    t.add_node(NodeKind::Router, [0.0, 0.0]);
    let host = Host::start_at(sock, "Vera", &t).unwrap();
    Side {
        host,
        t,
        guest: Guest::new(target, "Gunnar").unwrap(),
        g: Topology::default(),
    }
}

/// `natlabb samtid lista` på värddatorn, medan värden går sina varv.
fn list(side: &mut Side, sock: &Path) -> String {
    let child = Command::new(BIN)
        .args(["samtid", "lista"])
        .env("NATLABB_SAMTID_SOCKET", sock)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Kill(child);
    let end = Instant::now() + Duration::from_secs(60);
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < end, "listan svarar inte");
        side.host.tick(&mut side.t);
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut out = String::new();
    std::io::Read::read_to_string(child.0.stdout.as_mut().unwrap(), &mut out).unwrap();
    out
}

#[test]
fn it_samtid_genom_bron() {
    if !real("it_samtid_genom_bron") {
        return;
    }
    let d = Dir::new("samtid1");
    let sock = d.0.join("run/samtid.sock");
    let args = d.0.join("args");
    let ssh = d.file(
        "ssh",
        &format!(
            "#!/bin/sh\necho \"$@\" >> {args}\nexport SSH_CONNECTION='10.9.9.9 1 10.9.9.8 22'\n\
             export NATLABB_SAMTID_SOCKET={sock}\nexec {BIN} samtid-bro\n",
            args = args.display(),
            sock = sock.display()
        ),
        0o755,
    );
    // SAFETY: testen körs med --test-threads=1.
    unsafe {
        std::env::set_var("NATLABB_SSH", &ssh);
        std::env::remove_var("SUDO_UID");
    }
    let mut side = start(&sock, "vera@vardator");
    side.session();
    let said = std::fs::read_to_string(&args).unwrap();
    assert!(
        said.contains("BatchMode=yes") && said.trim_end().ends_with("-- vera@vardator natlabb samtid-bro"),
        "{said}"
    );
    let shown = list(&mut side, &sock);
    assert!(shown.contains("Vera") && shown.contains("Gunnar"), "{shown}");
    // En annan användare når inte uttaget, även om hen vet var det ligger. Programmet kopieras
    // hit, för byggmappen kan ligga i en hemkatalog som andra inte får läsa.
    let exe = d.0.join("natlabb");
    std::fs::copy(BIN, &exe).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = run(&[
        "setpriv",
        "--reuid=65534",
        "--regid=65534",
        "--clear-groups",
        "env",
        &format!("NATLABB_SAMTID_SOCKET={}", sock.display()),
        &exe.display().to_string(),
        "samtid",
        "lista",
    ]);
    assert!(!o.ok && o.text().contains("Ingen ritning delas"), "{}", o.text());
    side.host.stop();
    side.until("att gästen kopplas bort", |s| {
        matches!(s.guest.state, State::Ended(_))
    });
    unsafe { std::env::remove_var("NATLABB_SSH") };
}

#[test]
fn it_samtid_genom_riktig_sshd_med_last_nyckel() {
    if !real("it_samtid_genom_riktig_sshd_med_last_nyckel") {
        return;
    }
    if !Path::new("/usr/sbin/sshd").exists() || !run(&["ssh", "-V"]).ok {
        eprintln!("SKIPPAR it_samtid_genom_riktig_sshd_med_last_nyckel: sshd eller ssh saknas");
        return;
    }
    let d = Dir::new("samtid2");
    let dir = d.0.display();
    let sock = d.0.join("run/samtid.sock");
    for key in ["host", "id"] {
        let o = run(&[
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            d.0.join(key).to_str().unwrap(),
        ]);
        assert!(o.ok, "{}", o.text());
    }
    let public = std::fs::read_to_string(d.0.join("id.pub")).unwrap();
    // Nyckeln får bara köra bron, vad klienten än ber om.
    d.file(
        "authorized_keys",
        &format!(
            "command=\"env NATLABB_SAMTID_SOCKET={} {BIN} samtid-bro\",restrict {public}",
            sock.display()
        ),
        0o600,
    );
    std::fs::create_dir_all("/run/sshd").unwrap();
    let config = d.file(
        "sshd_config",
        &format!(
            "ListenAddress 127.0.0.1\nPort 2233\nHostKey {dir}/host\nPidFile {dir}/sshd.pid\n\
             AuthorizedKeysFile {dir}/authorized_keys\nPermitRootLogin yes\nStrictModes no\n\
             UsePAM yes\nPasswordAuthentication no\n"
        ),
        0o644,
    );
    let log = d.0.join("sshd.log");
    let _sshd = Kill(
        Command::new("/usr/sbin/sshd")
            .args(["-D", "-f", config.to_str().unwrap(), "-E", log.to_str().unwrap()])
            .spawn()
            .unwrap(),
    );
    let host_key = std::fs::read_to_string(d.0.join("host.pub")).unwrap();
    d.file("known_hosts", &format!("[127.0.0.1]:2233 {host_key}"), 0o600);
    d.file(
        "ssh_config",
        &format!(
            "Host vardator\n HostName 127.0.0.1\n Port 2233\n User root\n IdentityFile {dir}/id\n \
             IdentitiesOnly yes\n UserKnownHostsFile {dir}/known_hosts\n GlobalKnownHostsFile /dev/null\n"
        ),
        0o600,
    );
    let real_ssh = run(&["sh", "-c", "command -v ssh"]).stdout.trim().to_string();
    let ssh = d.file(
        "ssh",
        &format!("#!/bin/sh\nexec {real_ssh} -F {dir}/ssh_config \"$@\"\n"),
        0o755,
    );
    let end = Instant::now() + Duration::from_secs(60);
    while !run(&[
        "sh",
        "-c",
        "ssh-keyscan -p 2233 127.0.0.1 2>/dev/null | grep -q ed25519",
    ])
    .ok
    {
        let why = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(Instant::now() < end, "sshd svarar inte: {why}");
        std::thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: testen körs med --test-threads=1.
    unsafe {
        std::env::set_var("NATLABB_SSH", &ssh);
        std::env::remove_var("SUDO_UID");
    }
    // Ett annat kommando än bron går inte att få med nyckeln.
    let config = format!("{dir}/ssh_config");
    let o = run(&[&real_ssh, "-F", &config, "-o", "BatchMode=yes", "vardator", "id"]);
    assert!(!o.text().contains("uid=0"), "{}", o.text());
    let mut side = start(&sock, "vardator");
    side.session();
    side.guest.leave();
    side.until("att gästen försvinner", |s| s.host.people().len() == 1);
    unsafe { std::env::remove_var("NATLABB_SSH") };
}
