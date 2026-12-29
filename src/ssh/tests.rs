use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::approve::Approvals;
use super::cli::{By, Cli, Host};
use super::server::{self, Broker, Config, DeviceCfg, Lockout, Server};
use super::*;
use crate::control::Edit;
use crate::ios;
use crate::model::{NodeKind, Ssh, SshUser, Topology};
use crate::plan::{self, PlanOptions};

fn user(name: &str, password: &str, privilege: u8) -> SshUser {
    SshUser {
        name: name.into(),
        password: password.into(),
        privilege,
    }
}

fn on(users: Vec<SshUser>) -> Ssh {
    Ssh {
        enabled: true,
        users,
        enable_secret: String::new(),
    }
}

/// pc1 (10.0.0.2) kopplad till r1 (10.0.0.1) med SSH på.
fn lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let r1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    t.node_mut(r1).unwrap().name = "r1".into();
    t.node_mut(pc).unwrap().name = "pc1".into();
    let l = t.add_link(r1, pc);
    let link = t.link_mut(l).unwrap();
    link.a.iface.name = "eth0".into();
    link.a.iface.addrs = vec!["10.0.0.1/24".into()];
    link.b.iface.name = "eth0".into();
    link.b.iface.addrs = vec!["10.0.0.2/24".into()];
    t.node_mut(r1).unwrap().ssh = on(vec![user("admin", "hemligt123", 15)]);
    (t, r1, pc)
}

fn opts() -> PlanOptions {
    PlanOptions {
        tap_owner_uid: Some(1000),
        ..PlanOptions::default()
    }
}

fn lines(p: &plan::Plan) -> Vec<String> {
    p.cmds().map(|c| plan::cmd_line(&c.argv)).collect()
}

#[test]
fn av_fran_borjan_och_utan_spar_i_filen() {
    let (mut t, r1, _) = lab();
    t.node_mut(r1).unwrap().ssh = Ssh::default();
    assert!(!t.to_json().unwrap().contains("ssh"));
    assert!(setups(&t, Some(1000)).is_empty());
    assert!(
        !lines(&plan::diff_plan(&Topology::default(), &t, &opts()))
            .iter()
            .any(|l| l.contains("ssh-rela"))
    );
}

#[test]
fn validering_kraver_losenord() {
    let (mut t, r1, _) = lab();
    assert!(problems(&t).iter().all(|p| p.1 != Severity::Error));
    t.node_mut(r1).unwrap().ssh.users = vec![user("admin", "", 15)];
    assert!(problems(&t).iter().any(|p| p.1 == Severity::Error));
    assert!(crate::validate::has_errors(&crate::validate::validate(&t)));
    t.node_mut(r1).unwrap().ssh.users = vec![user("-x", "a", 1), user("b", "p", 16)];
    assert_eq!(problems(&t).iter().filter(|p| p.1 == Severity::Error).count(), 2);
    t.node_mut(r1).unwrap().ssh.users.clear();
    assert!(problems(&t).iter().any(|p| p.1 == Severity::Warning));
}

#[test]
fn planen_startar_stoppar_och_far_koras() {
    let (t, r1, _) = lab();
    let mut off = t.clone();
    off.node_mut(r1).unwrap().ssh.enabled = false;

    let up = plan::diff_plan(&off, &t, &opts());
    let v = lines(&up);
    assert!(
        v.iter()
            .any(|l| l.contains("ip netns exec r1") && l.contains("ssh-rela") && l.ends_with("r1 1000")),
        "{v:?}"
    );
    for c in up.cmds() {
        crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
    }
    let mut marked = up.clone();
    crate::annotate::annotate(&mut marked, &[&t], None);
    let relay = marked
        .cmds()
        .find(|c| c.argv.iter().any(|a| a == RELAY_COMMAND))
        .unwrap();
    assert!(relay.undo.is_some());

    let down = lines(&plan::diff_plan(&t, &off, &opts()));
    assert!(down.iter().any(|l| l.contains("service.pid")), "{down:?}");
    assert!(
        !down
            .iter()
            .any(|l| l.contains("ssh-rela r") || l.contains("netns add")),
        "{down:?}"
    );

    // Användare och lösenord bygger ingenting om.
    let mut other = t.clone();
    other.node_mut(r1).unwrap().ssh = on(vec![user("bob", "annat-losen", 1)]);
    assert_eq!(lines(&plan::diff_plan(&t, &other, &opts())), Vec::<String>::new());
    assert!(
        !lines(&plan::diff_plan(&Topology::default(), &t, &opts()))
            .iter()
            .any(|l| l.contains("hemligt123"))
    );
}

#[test]
fn sakerhetsreglerna_nekar_annat() {
    let exe = crate::rstpd::exe();
    let ok = |v: &[&str]| {
        let argv: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        crate::allow::check(&argv).is_ok()
    };
    let dir = relay_dir("r1");
    assert!(ok(&[
        "ip",
        "netns",
        "exec",
        "r1",
        &exe,
        RELAY_COMMAND,
        &dir,
        "r1",
        "1000"
    ]));
    assert!(!ok(&[&exe, RELAY_COMMAND, &dir, "r1", "1000"]));
    assert!(!ok(&[
        "ip",
        "netns",
        "exec",
        "r1",
        &exe,
        RELAY_COMMAND,
        &dir,
        "r1",
        "0"
    ]));
    assert!(!ok(&[
        "ip",
        "netns",
        "exec",
        "r1",
        &exe,
        RELAY_COMMAND,
        "/etc",
        "r1",
        "1000"
    ]));
    assert!(!ok(&[
        "ip",
        "netns",
        "exec",
        "r1",
        &exe,
        RELAY_COMMAND,
        &dir,
        "../r1",
        "1000"
    ]));
    let server = Ipv4Addr::new(10, 0, 0, 9);
    let log = |text: &str| {
        let mut v: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
        v.extend(logger_argv(server, text));
        crate::allow::check(&v).is_ok()
    };
    assert!(log("login ok: user admin from 10.0.0.2 on r1"));
    assert!(!log("a\nb"));
    let mut v = logger_argv(server, "x");
    assert!(crate::allow::check(&v).is_err());
    v = ["ip", "netns", "exec", "r1", "logger", "-f", "/etc/shadow"]
        .map(String::from)
        .to_vec();
    assert!(crate::allow::check(&v).is_err());
}

#[test]
fn en_session_ror_bara_sin_enhet() {
    let (t, r1, pc) = lab();
    let mut new = t.clone();
    new.node_mut(r1).unwrap().ns.forwarding = !new.node(r1).unwrap().ns.forwarding;
    assert!(scope::check(&t, &new, r1).is_ok());
    let mut other = t.clone();
    other.node_mut(pc).unwrap().ns.gateway = "10.0.0.1".into();
    assert!(scope::check(&t, &other, r1).is_err());
    let mut cable = t.clone();
    cable.links.clear();
    assert!(scope::check(&t, &cable, r1).is_err());
    let mut peer = t.clone();
    peer.links[0].b.iface.addrs = vec!["10.0.0.3/24".into()];
    assert!(scope::check(&t, &peer, r1).is_err());
}

#[test]
fn inloggningen_jamfor_och_stanger_ute() {
    let users = vec![user("admin", "hemligt", 15), user("tom", "", 1)];
    assert!(server::check_login(&users, "admin", "hemligt").is_some());
    assert!(server::check_login(&users, "admin", "hemligtx").is_none());
    assert!(server::check_login(&users, "Admin", "hemligt").is_none());
    assert!(server::check_login(&users, "tom", "").is_none());

    let (t, r1, pc) = lab();
    drop(t);
    let mut l = Lockout::default();
    let a = "10.0.0.2".parse().unwrap();
    let b = "10.0.0.3".parse().unwrap();
    let now = Instant::now();
    for _ in 0..Lockout::PER_ADDRESS {
        assert!(!l.locked(r1, a, now));
        l.fail(r1, a, now);
    }
    assert!(l.locked(r1, a, now));
    assert!(!l.locked(r1, b, now));
    assert!(!l.locked(pc, a, now));
    assert!(!l.locked(r1, a, now + Lockout::WINDOW + Duration::from_secs(1)));
}

#[test]
fn en_oppnad_fil_ar_inte_godkand() {
    let (t, r1, _) = lab();
    let mut a = Approvals::default();
    assert!(!a.has("lab", t.node(r1).unwrap()));
    // En ändring som inte rör SSH godkänner ingenting.
    let mut moved = t.clone();
    moved.node_mut(r1).unwrap().pos = [1.0, 1.0];
    a.changes("lab", &t, &moved);
    assert!(!a.has("lab", moved.node(r1).unwrap()));
    a.all("lab", &t);
    assert!(a.has("lab", t.node(r1).unwrap()));
    assert!(!a.has("annat", t.node(r1).unwrap()));
    // Samma labb med andra användare (en ny fil över den gamla) gäller inte.
    let mut changed = t.clone();
    changed
        .node_mut(r1)
        .unwrap()
        .ssh
        .users
        .push(user("mallory", "x", 15));
    assert!(!a.has("lab", changed.node(r1).unwrap()));
    a.renamed("lab", "ny", &t);
    assert!(a.has("ny", t.node(r1).unwrap()));
}

#[test]
fn exemplen_saknar_losenord() {
    let s = examples("r1", "admin", Some(Ipv4Addr::new(10, 0, 0, 1)), Some(2201));
    assert!(s.contains("ssh -p 2201 admin@127.0.0.1"), "{s}");
    assert!(s.contains("ssh admin@10.0.0.1"), "{s}");
    assert!(
        s.contains("NATLABB_SSH_PASSWORD") && !s.contains("hemligt"),
        "{s}"
    );
    // Namn ur en fientlig fil hamnar aldrig i en text som klistras in.
    let bad = examples("r1\ntouch x", "a\ntouch y", None, Some(2201));
    assert!(!bad.contains("touch"), "{bad}");
}

// ---------------------------------------------------------------- kommandoraden

/// Programmet bakom sessionen i testerna.
struct Fake {
    topo: Mutex<Topology>,
    device: NodeId,
}

impl Host for Fake {
    fn view(&self) -> (Arc<Topology>, Option<Arc<Topology>>) {
        let t = Arc::new(self.topo.lock().unwrap().clone());
        (t.clone(), Some(t))
    }

    fn read(&self, _: &[String]) -> ios::Output {
        Ok("[]".into())
    }

    fn apply(&self, by: &By, edits: Vec<Edit>, note: String) -> Result<String, String> {
        let mut t = self.topo.lock().unwrap();
        let (new, out) = ios::apply(&t, &edits, &note)?;
        scope::check(&t, &new, by.device)?;
        *t = new;
        Ok(out)
    }

    fn save(&self, _: &By) -> Result<String, String> {
        Ok("Sparade.".into())
    }

    fn vty(&self, _: &By) -> ios::Vty {
        ios::Vty {
            line: 0,
            sessions: vec![ios::VtyRow {
                line: 0,
                user: "admin".into(),
                peer: "10.0.0.2".into(),
                idle: 0,
            }],
            uptime: 3720,
        }
    }

    fn enable_failed(&self, _: &By) -> bool {
        false
    }
}

fn session(privilege: u8, secret: &str) -> (Arc<Fake>, Cli) {
    let (t, r1, _) = lab();
    let host = Arc::new(Fake {
        topo: Mutex::new(t),
        device: r1,
    });
    let by = By {
        session: 1,
        block: 0,
        device: host.device,
        user: "admin".into(),
        peer: "10.0.0.2".into(),
        line: String::new(),
    };
    let cli = Cli::new(host.clone(), by, privilege, secret.into());
    (host, cli)
}

/// Skickar `input` och ger det klienten får.
fn send(cli: &mut Cli, input: &str) -> String {
    let mut out = Vec::new();
    cli.feed(input.as_bytes(), &mut |b| out.extend(b));
    String::from_utf8(out).unwrap()
}

/// Netmikos (cisco_ios) dialog vid anslutning, `send_command`,
/// `send_config_set` och `save_config`.
#[test]
fn netmikos_dialog() {
    let (host, mut cli) = session(15, "");
    assert_eq!(send(&mut cli, "\n"), "\r\nr1#");
    assert_eq!(
        send(&mut cli, "terminal width 511\n"),
        "terminal width 511\r\nr1#"
    );
    assert_eq!(send(&mut cli, "terminal length 0\n"), "terminal length 0\r\nr1#");
    let out = send(&mut cli, "show ip interface brief\n");
    assert!(out.starts_with("show ip interface brief\r\n"), "{out:?}");
    assert!(out.contains("IP-Address") && out.ends_with("\r\nr1#"), "{out:?}");
    assert!(!out.contains("--More--"));
    let out = send(&mut cli, "configure terminal\n");
    assert!(
        out.contains("End with CNTL/Z.\r\n") && out.ends_with("r1(config)#"),
        "{out:?}"
    );
    assert!(send(&mut cli, "interface eth0\n").ends_with("r1(config-if)#"));
    assert!(send(&mut cli, "ip address 10.0.0.9 255.255.255.0\n").ends_with("r1(config-if)#"));
    assert!(send(&mut cli, "end\n").ends_with("\r\nr1#"));
    assert!(send(&mut cli, "write mem\n").ends_with("\r\nr1#"));
    assert!(send(&mut cli, "show running-config\n").contains("10.0.0.9"));
    assert!(!cli.failed());
    drop(host);
}

#[test]
fn fel_far_den_form_verktygen_kanner_igen() {
    let (_, mut cli) = session(15, "");
    let out = send(&mut cli, "show nonsens\r\n");
    assert!(out.contains("% Invalid input detected at '^' marker."), "{out:?}");
    // Markören står under det felaktiga ordet: prompten "r1#" är tre tecken.
    assert!(out.contains("\r\n        ^\r\n"), "{out:?}");
    assert!(send(&mut cli, "show\n").contains("% Incomplete command."));
    assert!(cli.failed());
}

#[test]
fn enable_fragar_om_losenord() {
    let (_, mut cli) = session(1, "oppna");
    assert_eq!(send(&mut cli, "\n"), "\r\nr1>");
    assert!(send(&mut cli, "configure terminal\n").contains("% "));
    assert_eq!(send(&mut cli, "enable\n"), "enable\r\nPassword: ");
    // Lösenordet ekas inte.
    assert_eq!(send(&mut cli, "oppna\n"), "\r\nr1#");
    let (_, mut cli) = session(1, "");
    assert!(send(&mut cli, "enable\n").contains("% No password set"));
    let (_, mut cli) = session(1, "oppna");
    send(&mut cli, "enable\n");
    send(&mut cli, "fel\n");
    send(&mut cli, "fel\n");
    let out = send(&mut cli, "fel\n");
    assert!(out.contains("% Bad secrets") && out.ends_with("r1>"), "{out:?}");
}

#[test]
fn anvandare_och_enable_satts_utan_att_visas() {
    let (host, mut cli) = session(15, "");
    send(&mut cli, "conf t\n");
    send(&mut cli, "username bob privilege 15 secret 0 bobs-losen\n");
    send(&mut cli, "enable secret lilla-hemlis\n");
    send(&mut cli, "line vty 0 4\n");
    send(&mut cli, "login local\n");
    send(&mut cli, "transport input ssh\n");
    send(&mut cli, "end\n");
    {
        let t = host.topo.lock().unwrap();
        let ssh = &t.node(host.device).unwrap().ssh;
        assert_eq!(ssh.users.len(), 2);
        assert_eq!(ssh.users[1].password, "bobs-losen");
        assert_eq!(ssh.enable_secret, "lilla-hemlis");
        assert!(ssh.enabled);
    }
    for cmd in ["show running-config\n", "show history\n"] {
        let out = send(&mut cli, cmd);
        assert!(
            !out.contains("bobs-losen") && !out.contains("lilla-hemlis"),
            "{out}"
        );
    }
}

#[test]
fn show_version_och_sessionerna() {
    let (_, mut cli) = session(15, "");
    send(&mut cli, "terminal length 0\n");
    let v = send(&mut cli, "show version\n");
    assert!(v.contains("Nätlabb") && v.contains("inte Cisco"), "{v}");
    assert!(v.contains("r1 uptime is 1 hours, 2 minutes"), "{v}");
    assert!(send(&mut cli, "show users\n").contains("10.0.0.2"));
    assert!(send(&mut cli, "show ip ssh\n").contains("version 2.0"));
    // ios_facts hoppar över grannarna bara om det står så här.
    assert!(send(&mut cli, "show lldp\n").contains("LLDP is not enabled"));
    assert!(send(&mut cli, "show cdp\n").contains("CDP is not enabled"));
}

#[test]
fn sidindelning_och_skrap() {
    let (_, mut cli) = session(15, "");
    cli.set_rows(5);
    let out = send(&mut cli, "show running-config\n");
    assert!(out.ends_with(" --More-- "), "{out:?}");
    assert!(send(&mut cli, "q").ends_with("r1#"));
    // Styrtecken och trasig UTF-8 tas utan panik.
    send(&mut cli, "\x01\x02\u{1b}[31mxx\x7f\x7f");
    let mut out = Vec::new();
    cli.feed(&[0xff, 0xfe, 0xc3, 0x28, b'\n'], &mut |b| out.extend(b));
    assert!(!cli.feed(&vec![b'a'; 100_000], &mut |_| {}));
}

#[test]
fn exec_ger_utskrift_utan_prompt() {
    let (_, mut cli) = session(15, "");
    let (out, close) = cli.exec("show ip ssh");
    assert!(
        out.starts_with("SSH ") && out.ends_with("\r\n") && !close,
        "{out:?}"
    );
    assert!(!out.contains("r1#"));
    assert!(cli.exec("exit").1);
}

// ---------------------------------------------------------------- servern

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect(port: u16) -> russh::client::Handle<Client> {
    let config = Arc::new(russh::client::Config::default());
    russh::client::connect(config, ("127.0.0.1", port), Client)
        .await
        .unwrap()
}

/// Hela vägen mot servern på 127.0.0.1, med russh som klient.
#[test]
fn servern_tar_emot_losenord_och_nekar_resten() {
    let state = std::env::temp_dir().join(format!("natlabb-sshtest-{}", std::process::id()));
    let name = format!("enhet{}", std::process::id());
    let (mut t, r1, _) = lab();
    t.node_mut(r1).unwrap().name = name.clone();
    let (broker, asks) = Broker::new(Box::new(|| {}));
    broker.set_view(&t, None, None);
    let server = Server::start(broker.clone(), state.clone()).unwrap();
    // SAFETY: getuid har inga förutsättningar.
    let uid = unsafe { libc::getuid() };
    let device = DeviceCfg {
        node: r1,
        name,
        users: vec![user("admin", "hemligt123", 15)],
        enable_secret: String::new(),
    };
    let config = Config {
        lab: "test".into(),
        uid,
        devices: vec![device.clone()],
    };
    let served = server.set(config.clone());
    assert_eq!(served.errors, Vec::<String>::new());
    let port = served.ports[&r1];

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut wrong = connect(port).await;
        assert!(
            !wrong
                .authenticate_password("admin", "fel")
                .await
                .unwrap()
                .success()
        );
        let mut none = connect(port).await;
        assert!(!none.authenticate_none("admin").await.is_ok_and(|r| r.success()));

        let mut c = connect(port).await;
        assert!(
            c.authenticate_password("admin", "hemligt123")
                .await
                .unwrap()
                .success()
        );
        assert!(
            c.channel_open_direct_tcpip("127.0.0.1", 22, "127.0.0.1", 1)
                .await
                .is_err()
        );
        assert!(c.tcpip_forward("127.0.0.1", 0).await.is_err());
        let mut channel = c.channel_open_session().await.unwrap();
        // Bara en kanal per förbindelse.
        assert!(c.channel_open_session().await.is_err());
        channel.exec(true, "show ip ssh").await.unwrap();
        let mut out = Vec::new();
        let mut status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
                russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("SSH Enabled"), "{out}");
        assert_eq!(status, Some(0));

        // Ett fel ger alltid utgångsstatus 1 (det var en kapplöpning).
        for _ in 0..40 {
            let mut c = connect(port).await;
            c.authenticate_password("admin", "hemligt123").await.unwrap();
            let mut channel = c.channel_open_session().await.unwrap();
            channel.exec(true, "show finns-inte").await.unwrap();
            let mut status = None;
            while let Some(msg) = channel.wait().await {
                if let russh::ChannelMsg::ExitStatus { exit_status } = msg {
                    status = Some(exit_status);
                }
            }
            assert_eq!(status, Some(1));
        }

        // Användaren tas bort: den öppna sessionen kopplas ner.
        let mut c = connect(port).await;
        assert!(
            c.authenticate_password("admin", "hemligt123")
                .await
                .unwrap()
                .success()
        );
        let mut channel = c.channel_open_session().await.unwrap();
        channel.request_shell(true).await.unwrap();
        let mut other = config.clone();
        other.devices[0].users = vec![user("bob", "annat", 1)];
        assert!(broker.session_count() > 0);
        server.set(other);
        // Redan när svaret kommit gäller sessionen inte längre: det som låg i
        // kön görs inte.
        assert_eq!(broker.session_count(), 0);
        let late = By {
            session: 1,
            block: 1,
            device: r1,
            user: "admin".into(),
            peer: "127.0.0.1".into(),
            line: String::new(),
        };
        assert_eq!(
            broker.apply(&late, Vec::new(), String::new()),
            Err(server::ENDED.into())
        );
        assert_eq!(broker.save(&late), Err(server::ENDED.into()));
        let gone = tokio::time::timeout(Duration::from_secs(10), async {
            while channel.wait().await.is_some() {}
        });
        gone.await.expect("sessionen levde kvar");

        // Lägre nivå, eller en ny enable secret för den som behöver den.
        for (old, new) in [
            (("bob", 15, ""), ("bob", 1, "")),
            (("bob", 1, "gammal"), ("bob", 1, "ny")),
        ] {
            let with = |(name, level, secret): (&str, u8, &str)| {
                let mut c = config.clone();
                c.devices[0].users = vec![user(name, "annat", level)];
                c.devices[0].enable_secret = secret.into();
                c
            };
            server.set(with(old));
            let mut c = connect(port).await;
            assert!(c.authenticate_password("bob", "annat").await.unwrap().success());
            server.set(with(old));
            assert_eq!(broker.session_count(), 1);
            server.set(with(new));
            assert_eq!(broker.session_count(), 0);
        }
    });
    let socket = socket_path(uid, &device.name);
    assert!(std::path::Path::new(&socket).exists());
    drop(server);
    assert!(!std::path::Path::new(&socket).exists());
    let logged: Vec<String> = asks
        .try_iter()
        .filter_map(|a| match a {
            server::Ask::Log(e) => Some(e.text("r1")),
            _ => None,
        })
        .collect();
    assert!(logged.iter().any(|l| l.contains("nekad")), "{logged:?}");
    assert!(
        !logged
            .iter()
            .any(|l| l.contains("hemligt123") || l.contains("fel")),
        "{logged:?}"
    );
    let _ = std::fs::remove_dir_all(state);
}

/// En SSH-session överlever att den själv lägger en rutt: enheten byggs inte om.
#[test]
fn statiska_rutter_bygger_inte_om_routern() {
    let (t, r1, _) = lab();
    let mut new = t.clone();
    new.node_mut(r1).unwrap().ns.routes.push(crate::model::Route {
        dest: "10.99.0.0/24".into(),
        via: "10.0.0.2".into(),
        ..Default::default()
    });
    let add = lines(&plan::diff_plan(&t, &new, &opts()));
    assert_eq!(
        add,
        ["ip netns exec r1 ip route replace 10.99.0.0/24 via 10.0.0.2 proto static"]
    );
    let remove = plan::diff_plan(&new, &t, &opts());
    assert_eq!(
        lines(&remove),
        ["ip netns exec r1 ip route del 10.99.0.0/24 via 10.0.0.2 proto static"]
    );
    for c in remove.cmds() {
        crate::allow::check(&c.argv).unwrap();
    }
}

/// Två rutter med samma mål skriver över varandra i kärnan. Tas den som vann
/// bort ska den andra, eller standardgatewayen, komma tillbaka.
#[test]
fn en_borttagen_rutt_lamnar_plats_at_den_den_skymde() {
    let (mut old, r1, _) = lab();
    let route = |dest: &str, via: &str| crate::model::Route {
        dest: dest.into(),
        via: via.into(),
        ..Default::default()
    };
    let ns = &mut old.node_mut(r1).unwrap().ns;
    ns.gateway = "10.0.0.5".into();
    ns.routes = vec![
        route("10.9.0.0/16", "10.0.0.2"),
        route("10.9.0.0/16", "10.0.0.3"),
        route("0.0.0.0/0", "10.0.0.4"),
        route("10.8.0.0/16", "10.0.0.2"),
    ];
    let mut new = old.clone();
    new.node_mut(r1).unwrap().ns.routes =
        vec![route("10.9.0.0/16", "10.0.0.2"), route("10.8.0.0/16", "10.0.0.2")];
    assert_eq!(
        lines(&plan::diff_plan(&old, &new, &opts())),
        [
            "ip netns exec r1 ip route del 10.9.0.0/16 via 10.0.0.3 proto static",
            "ip netns exec r1 ip route del 0.0.0.0/0 via 10.0.0.4 proto static",
            "ip netns exec r1 ip route replace default via 10.0.0.5 proto static",
            "ip netns exec r1 ip route replace 10.9.0.0/16 via 10.0.0.2 proto static",
        ]
    );
}

/// Ett namnbyte bygger om hela routern. Det är mycket, men rör bara labbet:
/// inget godkännande krävs.
#[test]
fn ett_namnbyte_i_ett_slutet_labb_kraver_inget_godkannande() {
    let (mut t, r1, _) = lab();
    for i in 0..4 {
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let l = t.add_link(r1, pc);
        t.link_mut(l).unwrap().a.iface.addrs = vec![format!("10.0.{}.1/24", i + 1)];
    }
    let mut new = t.clone();
    new.node_mut(r1).unwrap().name = "kant".into();
    let p = crate::preview::preview(Some(&t), &new, &opts(), None, None);
    assert_eq!(p.max_risk(), Some(crate::preview::RiskLevel::Warning));
    assert_eq!(scope::needs_approval(&t, &new, Some(&t), r1, &opts()), None);

    // Når labbet datorns nät krävs det.
    let host = new.add_node(NodeKind::External, [0.0, 0.0]);
    new.add_link(r1, host);
    assert!(scope::needs_approval(&t, &new, Some(&t), r1, &opts()).is_some());
}

/// Klienterna larmar om en ny värdnyckel: ett namnbyte på enheten eller en ny
/// labbfil får inte ge en.
#[test]
fn vardnyckeln_overlever_ett_nytt_namn_pa_labbet() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("natlabb-sshkey-{}", std::process::id()));
    let print = |lab: &str, id| {
        keys::host_key(&dir, lab, id)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap()
    };
    let first = print("osparat", 1);
    assert_eq!(first, print("osparat", 1));
    assert_ne!(first, print("osparat", 2));
    keys::renamed(&dir, "osparat", "kontor");
    assert_eq!(first, print("kontor", 1));
    let mode = std::fs::metadata(dir.join("kontor/1.ed25519"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // Ett labb som redan har nycklar behåller sina.
    let own = print("eget", 1);
    keys::renamed(&dir, "osparat", "eget");
    assert_eq!(own, print("eget", 1));
    let _ = std::fs::remove_dir_all(dir);
}
