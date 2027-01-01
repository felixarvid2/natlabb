//! Riktigt test av SSH till enheterna: planen startar reläet i enhetens
//! namnrymd, `natlabb ssh-server` tar emot och en klient i labbets datorer
//! loggar in, läser och ändrar. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `ssh`.
//!
//! ```text
//!   sshpc1 -- eth0 sshr1
//!   sshpc2 -- sshsw (vlan 10, SVI i sshsw-l3)
//! ```

mod common;

use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Ssh, SshUser, Topology, VlanMode};
use natlabb::rstpd;
use russh::ChannelMsg;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const UID: u32 = 1000;
const PASSWORD: &str = "labb-hemligt-1";

fn ssh() -> Ssh {
    Ssh {
        enabled: true,
        users: vec![SshUser {
            name: "admin".into(),
            password: PASSWORD.into(),
            privilege: 15,
            ..SshUser::default()
        }],
        enable_secret: String::new(),
        ..Ssh::default()
    }
}

fn lab() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "sshr1");
    let pc1 = node(&mut t, NodeKind::Pc, "sshpc1");
    cable(
        &mut t,
        (r1, "eth0", Some("10.66.0.1/24")),
        (pc1, "eth0", Some("10.66.0.2/24")),
    );
    t.node_mut(r1).unwrap().ns.forwarding = true;
    t.node_mut(r1).unwrap().ssh = ssh();
    let sw = node(&mut t, NodeKind::Switch, "sshsw");
    let pc2 = node(&mut t, NodeKind::Pc, "sshpc2");
    let l = cable(&mut t, (pc2, "eth0", Some("10.66.10.2/24")), (sw, "sshp2", None));
    end(&mut t, l, sw).vlan = VlanMode::Access(10);
    t.node_mut(sw).unwrap().ssh = ssh();
    // SVI:et, som kommandoraden gör det.
    let mut s = natlabb::ios::Session::new(sw);
    for line in [
        "enable",
        "configure terminal",
        "interface vlan 10",
        "ip address 10.66.10.1 255.255.255.0",
        "end",
    ] {
        let ctx = natlabb::ios::Context {
            topo: &t,
            built: None,
        };
        if let natlabb::ios::Reply::Edits { edits, note } = s.execute(ctx, line).unwrap() {
            t = natlabb::ios::apply(&t, &edits, &note).unwrap().0;
        }
    }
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

    /// Raderna till och med "Ctrl+C".
    fn ready(&self) -> Vec<String> {
        let mut seen = Vec::new();
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(200)) {
                let done = line.starts_with("Ctrl+C");
                seen.push(line);
                if done {
                    return seen;
                }
            }
        }
        panic!("servern blev inte klar: {seen:?}");
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Accept;

impl russh::client::Handler for Accept {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

type Client = russh::client::Handle<Accept>;

/// Kör `f` i en tråd som står i namnrymden `netns`.
fn from<T: Send + 'static>(netns: &str, f: impl FnOnce(tokio::runtime::Runtime) -> T + Send + 'static) -> T {
    let ns = std::fs::File::open(format!("/run/netns/{netns}")).unwrap();
    std::thread::spawn(move || {
        // SAFETY: fd:n är öppen; bara den här tråden byter namnrymd.
        let ok = unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(ok, 0, "setns: {}", std::io::Error::last_os_error());
        f(tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap())
    })
    .join()
    .unwrap()
}

async fn connect(host: &str) -> Result<Client, russh::Error> {
    let config = Arc::new(russh::client::Config::default());
    tokio::time::timeout(
        Duration::from_secs(20),
        russh::client::connect(config, (host, 22), Accept),
    )
    .await
    .expect("anslutningen hängde")
}

async fn login(host: &str) -> Client {
    let mut c = connect(host).await.unwrap_or_else(|e| panic!("{host}: {e}"));
    assert!(
        c.authenticate_password("admin", PASSWORD)
            .await
            .unwrap()
            .success(),
        "{host}: inloggningen nekades"
    );
    c
}

/// Kör raderna med `exec` och ger utskriften och utgångsstatusen.
async fn exec(host: &str, commands: &str) -> (String, Option<u32>) {
    let c = login(host).await;
    let mut channel = c.channel_open_session().await.unwrap();
    channel.exec(true, commands).await.unwrap();
    let mut out = Vec::new();
    let mut status = None;
    let read = async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), read)
        .await
        .expect("kommandot svarade inte");
    (String::from_utf8_lossy(&out).into_owned(), status)
}

/// Fälten i `/proc/PID/status`.
fn status(pid: &str, field: &str) -> String {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn ssh_till_router_och_switch() {
    if !real("ssh_till_router_och_switch") {
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR ssh: kärnan saknar VLAN-undergränssnitt (modulen 8021q)");
        return;
    }
    rstpd::set_exe(Path::new(BIN));
    let t = lab();
    let dir = StateDir::new("ssh");
    let file = dir.0.join("ssh.json");
    t.save(&file).unwrap();
    for p in [&dir.0, &file] {
        std::os::unix::fs::chown(p, Some(UID), Some(UID)).unwrap();
    }

    let mut lab = Lab::new();
    lab.opts.tap_owner_uid = Some(UID);
    lab.apply(&t);

    // Utan server kopplar reläet ner direkt.
    from("sshpc1", |rt| {
        rt.block_on(async { assert!(connect("10.66.0.1").await.is_err()) })
    });

    let server = Served::start(&file, &dir.0);
    let said = server.ready().join("\n");
    assert!(
        said.contains("sshr1 127.0.0.1:") && said.contains("10.66.0.1:22"),
        "{said}"
    );
    assert!(
        said.contains("sshsw 127.0.0.1:") && said.contains("10.66.10.1:22"),
        "{said}"
    );

    // Varken reläet eller servern är root.
    let pid = std::fs::read_to_string(format!("{}/service.pid", natlabb::ssh::relay_dir("sshr1"))).unwrap();
    let pid = pid.trim();
    assert_eq!(status(pid, "Uid"), format!("{UID} {UID} {UID} {UID}"));
    assert_eq!(status(pid, "CapEff"), "0000000000000000");
    assert_eq!(status(pid, "CapPrm"), "0000000000000000");
    assert_eq!(status(pid, "NoNewPrivs"), "1");
    let own = server.child.id().to_string();
    assert_eq!(status(&own, "Uid"), format!("{UID} {UID} {UID} {UID}"));

    from("sshpc1", |rt| {
        rt.block_on(async {
            let mut wrong = connect("10.66.0.1").await.unwrap();
            assert!(
                !wrong
                    .authenticate_password("admin", "fel")
                    .await
                    .unwrap()
                    .success()
            );

            let (out, code) = exec("10.66.0.1", "show ip route").await;
            assert!(out.contains("10.66.0.0/24") && code == Some(0), "{out} {code:?}");

            let c = login("10.66.0.1").await;
            assert!(
                c.channel_open_direct_tcpip("10.66.0.2", 80, "127.0.0.1", 1)
                    .await
                    .is_err(),
                "vidarebefordran släpptes igenom"
            );
            assert!(c.tcpip_forward("0.0.0.0", 8022).await.is_err());

            let (out, code) = exec(
                "10.66.0.1",
                "configure terminal\nip route 10.99.0.0 255.255.255.0 10.66.0.2\nend\nwrite memory",
            )
            .await;
            assert_eq!(code, Some(0), "{out}");
        })
    });
    let routes = ns("sshr1", &["ip", "route"]);
    assert!(
        routes.stdout.contains("10.99.0.0/24 via 10.66.0.2"),
        "{}",
        routes.text()
    );
    let saved = Topology::load(&file).unwrap();
    assert!(saved.to_json().unwrap().contains("10.99.0.0/24"), "inte sparad");
    lab.topos_register(&saved);

    // Switchens SVI leder till switchens kommandorad, inte routerns.
    from("sshpc2", |rt| {
        rt.block_on(async {
            let (out, code) = exec("10.66.10.1", "show running-config\nshow vlan brief").await;
            assert!(
                out.contains("hostname sshsw") && out.contains("VLAN0010"),
                "{out}"
            );
            assert_eq!(code, Some(0), "{out}");
        })
    });

    // Servern stängs: en öppen session bryts och porten svarar inte längre.
    let (opened, is_open) = channel();
    let (closed, is_closed) = channel();
    let session = std::thread::spawn(move || {
        from("sshpc1", move |rt| {
            rt.block_on(async {
                let c = login("10.66.0.1").await;
                let mut channel = c.channel_open_session().await.unwrap();
                channel.request_shell(true).await.unwrap();
                opened.send(()).unwrap();
                let end = async { while channel.wait().await.is_some() {} };
                let ok = tokio::time::timeout(Duration::from_secs(30), end).await.is_ok();
                closed.send(ok).unwrap();
            })
        })
    });
    is_open.recv_timeout(Duration::from_secs(30)).unwrap();
    drop(server);
    assert!(
        is_closed.recv_timeout(Duration::from_secs(40)).unwrap(),
        "sessionen levde kvar"
    );
    session.join().unwrap();
    from("sshpc1", |rt| {
        rt.block_on(async { assert!(connect("10.66.0.1").await.is_err()) })
    });

    lab.teardown();
    assert!(!Path::new(&format!("/proc/{pid}/status")).exists() || status(pid, "State").starts_with('Z'));
}
