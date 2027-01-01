//! Riktigt test av administratörsinloggningen: riktig OpenSSH (`ssh` och
//! `scp`) från en dator i labbet, TACACS+ och RADIUS över labbets nät och
//! loggen över vem som körde vad. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `aaa`.
//!
//! ```text
//!   aaar1 (TACACS+), aaar2 (RADIUS), aaaadm, aaatac, aaarad -- aaasw
//! ```

mod common;

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use common::*;
use natlabb::aaa::{ALL_RADIUS, Aaa, LOCAL, Server};
use natlabb::model::{Account, Appliance, SshUser, Topology};
use natlabb::rstpd;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const UID: u32 = 1000;
const R1: &str = "10.70.0.1";
const R2: &str = "10.70.0.2";

/// Mallen `aaa` med testets namn, en nyckel åt `anna` och en andra router som
/// frågar RADIUS.
fn lab(public_key: &str) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "aaa")
        .unwrap()
        .build)();
    let names = [
        ("r1", "aaar1"),
        ("r2", "aaar2"),
        ("br0", "aaasw"),
        ("admin1", "aaaadm"),
        ("tacacs1", "aaatac"),
    ];
    let id = |t: &Topology, name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let (r1, r2, sw) = (id(&t, "r1"), id(&t, "r2"), id(&t, "br0"));
    for (old, new) in names {
        let node = id(&t, old);
        t.node_mut(node).unwrap().name = new.into();
    }
    for link in &mut t.links {
        for e in [&mut link.a, &mut link.b] {
            for (old, new) in names {
                if e.iface.name == format!("v-{old}") {
                    e.iface.name = format!("v-{new}");
                }
            }
        }
    }
    let radius = t.add_appliance(Appliance::Radiusserver, [400.0, 420.0]);
    t.node_mut(radius).unwrap().name = "aaarad".into();
    let l = t.add_link(sw, radius);
    set(&mut t, l, sw, "v-aaarad", None);
    set(&mut t, l, radius, "eth0", Some("10.70.0.11/24"));
    let service = &mut t.node_mut(radius).unwrap().ns.services[0];
    service.radius_secret = "radius-nyckel-1".into();
    service.accounts = vec![Account {
        level: Some(15),
        name: "rut".into(),
        full_name: String::new(),
        password: "rut-losen-1".into(),
        vlan: None,
    }];
    let ssh = &mut t.node_mut(r1).unwrap().ssh;
    ssh.users.push(SshUser {
        name: "anna".into(),
        password: String::new(),
        privilege: 15,
        keys: vec![public_key.into()],
    });
    let ssh = &mut t.node_mut(r2).unwrap().ssh;
    ssh.aaa = Aaa {
        new_model: true,
        radius: vec![Server {
            name: "aaarad".into(),
            address: "10.70.0.11".into(),
            key: "radius-nyckel-1".into(),
            port: 0,
        }],
        login: vec![ALL_RADIUS.into(), LOCAL.into()],
        exec_authorization: vec![ALL_RADIUS.into(), LOCAL.into()],
        ..Aaa::default()
    };
    t
}

/// Servern, stoppad även när testet panikar.
struct Served {
    child: Child,
    lines: Receiver<String>,
}

impl Served {
    fn start(file: &Path, state: &Path) -> Served {
        let mut child = Command::new(BIN)
            .arg("ssh-server")
            .arg(file)
            .env("SUDO_UID", UID.to_string())
            .env("SUDO_GID", UID.to_string())
            .env("XDG_STATE_HOME", state)
            .env("NATLABB_STATE_DIR", state)
            .env("LANG", "sv_SE.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        Served { child, lines }
    }

    fn ready(&self) {
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(200))
                && line.starts_with("Ctrl+C")
            {
                return;
            }
        }
        panic!("servern blev inte klar");
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// OpenSSH från datorn i labbet.
struct Admin {
    dir: PathBuf,
}

impl Admin {
    fn new(dir: &Path) -> Admin {
        for (name, comment) in [("ratt", "anna@aaaadm"), ("fel", "fel@aaaadm")] {
            let path = dir.join(name);
            let out = run(&[
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                comment,
                "-f",
                path.to_str().unwrap(),
            ]);
            assert!(out.ok, "{}", out.text());
        }
        let ask = dir.join("ask.sh");
        std::fs::write(&ask, "#!/bin/sh\nprintf '%s\\n' \"$LOSEN\"\n").unwrap();
        std::fs::set_permissions(&ask, std::fs::Permissions::from_mode(0o755)).unwrap();
        Admin { dir: dir.into() }
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }

    /// `program` (ssh eller scp) med en nyckel, eller med ett lösenord.
    fn run(&self, program: &str, key: Option<&str>, password: &str, args: &[&str]) -> Out {
        let ask = format!("SSH_ASKPASS={}", self.file("ask.sh"));
        let secret = format!("LOSEN={password}");
        let identity = key.map(|k| self.file(k));
        let mut argv = vec![
            "timeout",
            "90",
            "ip",
            "netns",
            "exec",
            "aaaadm",
            "env",
            &ask,
            "SSH_ASKPASS_REQUIRE=force",
            &secret,
            program,
            "-F",
            "/dev/null",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "NumberOfPasswordPrompts=1",
        ];
        match &identity {
            Some(k) => argv.extend([
                "-i",
                k,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
            ]),
            None => argv.extend(["-o", "PreferredAuthentications=password"]),
        }
        argv.extend_from_slice(args);
        run(&argv)
    }

    fn ssh(&self, key: Option<&str>, password: &str, user: &str, host: &str, command: &str) -> Out {
        let to = format!("{user}@{host}");
        self.run("ssh", key, password, &[&to, command])
    }
}

#[test]
fn inloggning_scp_och_logg() {
    if !real("inloggning_scp_och_logg") {
        return;
    }
    for program in ["ssh", "scp", "ssh-keygen", "freeradius"] {
        if !run(&["sh", "-c", &format!("command -v {program}")]).ok {
            eprintln!("SKIPPAR aaa: {program} är inte installerat");
            return;
        }
    }
    rstpd::set_exe(Path::new(BIN));
    let dir = StateDir::new("aaa");
    let admin = Admin::new(&dir.0);
    let public = std::fs::read_to_string(dir.0.join("ratt.pub")).unwrap();
    let public = natlabb::ssh::pubkey::parse(public.trim()).unwrap();
    let t = lab(&public);
    let file = dir.0.join("aaa.json");
    t.save(&file).unwrap();
    for p in [&dir.0, &file] {
        std::os::unix::fs::chown(p, Some(UID), Some(UID)).unwrap();
    }

    let mut lab = Lab::new();
    lab.opts.tap_owner_uid = Some(UID);
    lab.apply(&t);
    let server = Served::start(&file, &dir.0);
    server.ready();

    // Nyckeln: rätt släpps in, fel nekas, ett tomt lösenord öppnar inget.
    let out = admin.ssh(Some("ratt"), "", "anna", R1, "show ip ssh");
    assert!(out.ok && out.stdout.contains("SSH Enabled"), "{}", out.text());
    assert!(!admin.ssh(Some("fel"), "", "anna", R1, "show clock").ok);

    // TACACS+: admin får konfigurera, drift får bara titta.
    let out = admin.ssh(
        None,
        "anna-natlabb",
        "anna",
        R1,
        "configure terminal\nip route 10.98.0.0 255.255.255.0 10.70.0.20\nend",
    );
    assert!(out.ok, "{}", out.text());
    assert!(ns("aaar1", &["ip", "route"]).stdout.contains("10.98.0.0/24"));
    let out = admin.ssh(None, "dan-natlabb", "dan", R1, "show ip route");
    assert!(out.ok && out.stdout.contains("10.98.0.0"), "{}", out.text());
    let out = admin.ssh(
        None,
        "dan-natlabb",
        "dan",
        R1,
        "configure terminal\nip route 10.97.0.0 255.255.255.0 10.70.0.20\nend",
    );
    assert!(!out.ok, "{}", out.text());
    assert!(!ns("aaar1", &["ip", "route"]).stdout.contains("10.97.0.0"));

    // scp: hämta (SFTP och den äldre vägen) och skicka tillbaka.
    let from = format!("anna@{R1}:running-config");
    for (old, name) in [(false, "sftp.cfg"), (true, "gammal.cfg")] {
        let to = admin.file(name);
        let mut args = vec![from.as_str(), to.as_str()];
        if old {
            args.insert(0, "-O");
        }
        let out = admin.run("scp", Some("ratt"), "", &args);
        assert!(out.ok, "{name}: {}", out.text());
        let text = std::fs::read_to_string(&to).unwrap();
        assert!(text.contains("hostname aaar1"), "{text}");
        for secret in ["natlabb-nyckel", "reserv-natlabb"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    for (old, route) in [(false, "10.96.0.0"), (true, "10.95.0.0")] {
        let upload = admin.file("in.cfg");
        let mut text = std::fs::read_to_string(admin.file("sftp.cfg")).unwrap();
        text = text.replace("\nend", "");
        text.push_str(&format!("\nip route {route} 255.255.255.0 10.70.0.20\nend\n"));
        std::fs::write(&upload, text).unwrap();
        let mut args = vec![upload.as_str(), from.as_str()];
        if old {
            args.insert(0, "-O");
        }
        let out = admin.run("scp", Some("ratt"), "", &args);
        assert!(out.ok, "{route}: {}", out.text());
        let routes = ns("aaar1", &["ip", "route"]).stdout;
        assert!(routes.contains(route), "{routes}");
    }
    // Andra namn finns inte.
    for (name, old) in [("/etc/passwd", false), ("../running-config", true)] {
        let from = format!("anna@{R1}:{name}");
        let to = admin.file("nekad");
        {
            let mut args = vec![from.as_str(), to.as_str()];
            if old {
                args.insert(0, "-O");
            }
            assert!(!admin.run("scp", Some("ratt"), "", &args).ok, "{name}");
            assert!(std::fs::read(&to).map_or(true, |d| d.is_empty()), "{name}");
        }
    }

    // RADIUS på den andra routern.
    let out = admin.ssh(None, "rut-losen-1", "rut", R2, "show running-config");
    assert!(out.ok && out.stdout.contains("hostname aaar2"), "{}", out.text());
    assert!(!admin.ssh(None, "fel", "rut", R2, "show clock").ok);
    // Servern nekar det lokala kontot: den finns och svarar.
    assert!(!admin.ssh(None, "reserv-natlabb", "reserv", R2, "show clock").ok);
    assert!(!admin.ssh(None, "reserv-natlabb", "reserv", R1, "show clock").ok);

    // Servern slutar svara: då, och bara då, gäller det lokala kontot.
    let pid = format!("{}/service.pid", natlabb::services::paths("aaatac", 0).dir);
    let account = std::fs::read_to_string(format!(
        "{}/accounting.log",
        natlabb::services::paths("aaatac", 0).dir
    ))
    .unwrap();
    assert!(
        account.contains("dan") && account.contains("cmd=show ip route"),
        "{account}"
    );
    assert!(run(&["pkill", "-F", &pid]).ok);
    let out = admin.ssh(None, "reserv-natlabb", "reserv", R1, "show clock");
    assert!(out.ok, "{}", out.text());
    assert!(!admin.ssh(None, "anna-natlabb", "anna", R1, "show clock").ok);

    // Loggen visar vem som gjorde vad, utan lösenord.
    let out = admin.ssh(
        None,
        "reserv-natlabb",
        "reserv",
        R1,
        "configure terminal\nusername eva secret hemlis-2029\nend",
    );
    assert!(out.ok, "{}", out.text());
    let out = admin.ssh(None, "reserv-natlabb", "reserv", R1, "show accounting");
    for needle in ["dan@10.70.0.20", "configure terminal", "username eva secret ***"] {
        assert!(out.stdout.contains(needle), "{needle}: {}", out.stdout);
    }
    drop(server);
    let logs: String = std::fs::read_dir(dir.0.join("natlabb/ssh/kommandon"))
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(logs.contains("\"dan\"") && logs.contains("Denied"), "{logs}");
    for secret in ["hemlis-2029", "anna-natlabb", "dan-natlabb", "reserv-natlabb"] {
        assert!(!logs.contains(secret) && !account.contains(secret), "{secret}");
    }

    lab.teardown();
    for name in ["aaar1", "aaar2", "aaaadm", "aaatac", "aaarad"] {
        assert!(!netns_exists(name), "{name}");
    }
}
