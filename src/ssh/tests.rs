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
        ..SshUser::default()
    }
}

fn on(users: Vec<SshUser>) -> Ssh {
    Ssh {
        enabled: true,
        users,
        enable_secret: String::new(),
        ..Ssh::default()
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
        scp: true,
        aaa: Default::default(),
        ssh: true,
        netconf: false,
        restconf: false,
        gnmi: false,
        addresses: Vec::new(),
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

fn keypair(seed: u8) -> russh::keys::ssh_key::PrivateKey {
    russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]).into()
}

fn public(seed: u8, comment: &str) -> String {
    let line = keypair(seed).public_key().to_openssh().unwrap();
    super::pubkey::parse(&format!("{line} {comment}")).unwrap()
}

#[test]
fn publika_nycklar_tolkas_strikt() {
    let line = public(1, "anna@dator");
    assert!(line.starts_with("ssh-ed25519 "));
    assert!(line.ends_with(" anna@dator"));
    assert!(super::pubkey::ok(&line));
    assert!(super::pubkey::fingerprint(&line).starts_with("SHA256:"));
    // Kommentaren kan inte bära styrtecken eller citattecken.
    let dirty = super::pubkey::parse(&format!("{line} \x1b[2J\"`$x")).unwrap();
    assert!(!dirty.contains(['\x1b', '"', '`', '$']), "{dirty}");
    for bad in [
        "",
        "ssh-ed25519",
        "ssh-ed25519 inte-base64",
        "ssh-dss AAAAB3NzaC1kc3M=",
        "command=\"/bin/sh\" ssh-ed25519 AAAA",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        assert!(super::pubkey::parse(bad).is_err(), "{bad}");
    }
    // Typen i raden måste vara nyckelns.
    let data = line.split_whitespace().nth(1).unwrap();
    assert!(super::pubkey::parse(&format!("ssh-rsa {data}")).is_err());
}

#[test]
fn loggen_maskerar_hemligheter() {
    let mask = |l: &str| super::audit::mask(Some(l), l);
    for (line, secret) in [
        ("username x secret abc123", "abc123"),
        ("username x privilege 15 password abc123", "abc123"),
        ("enable secret abc123", "abc123"),
        ("snmp-server community abc123 ro", "abc123"),
        ("neighbor 10.0.0.1 password abc123", "abc123"),
        ("ip ospf message-digest-key 1 md5 abc123", "abc123"),
        ("key abc123", "abc123"),
        ("crypto isakmp key abc123 address 10.0.0.2", "abc123"),
        ("wpa-psk ascii abc123", "abc123"),
    ] {
        assert!(!mask(line).contains(secret), "{}", mask(line));
        // Även felstavat, då bara ett känt första ord behålls.
        assert!(!super::audit::mask(None, line).contains(secret));
    }
    assert_eq!(
        mask("aaa authentication login default group tacacs+ local"),
        "aaa authentication login default group tacacs+ local"
    );
    assert_eq!(mask("show running-config"), "show running-config");
    assert_eq!(super::audit::mask(None, "hemligt123"), "***");
    assert_eq!(super::audit::time_text(1_798_761_599), "2026-12-31 23:59:59");
}

#[test]
fn loggfilen_lases_tillbaka() {
    use super::audit::{Log, Outcome, Record};
    let dir = std::env::temp_dir().join(format!("natlabb-audit-{}", std::process::id()));
    let file = super::audit::file(&dir, "lab-1");
    let record = Record {
        time: 1,
        device: "r1".into(),
        user: "anna".into(),
        peer: "10.0.0.2".into(),
        command: "show clock".into(),
        outcome: Outcome::Denied,
        detail: String::new(),
    };
    Log::open(Some(file.clone())).add(record.clone());
    let again = Log::open(Some(file.clone()));
    assert_eq!(again.entries().back(), Some(&record));
    assert!(record.matches("ANNA") && !record.matches("bob"));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = std::fs::remove_dir_all(dir);
}

struct Virtual {
    written: Vec<u8>,
}

impl super::scp::Files for Virtual {
    fn read(&mut self, name: super::scp::Name) -> Result<Vec<u8>, String> {
        Ok(format!("! {}\n", name.text()).into_bytes())
    }
    fn write(&mut self, _: super::scp::Name, data: &[u8]) -> Result<(), String> {
        self.written = data.to_vec();
        Ok(())
    }
}

#[test]
fn bara_de_tva_filnamnen() {
    use super::scp::{Name, command, name};
    assert_eq!(name("running-config"), Some(Name::Running));
    assert_eq!(name("/startup-config"), Some(Name::Startup));
    for bad in [
        "/etc/passwd",
        "../running-config",
        "//running-config",
        "running-config/",
        "./../startup-config",
        "",
    ] {
        assert_eq!(name(bad), None, "{bad}");
    }
    assert_eq!(command("scp -f running-config"), Some(Ok((false, Name::Running))));
    assert_eq!(
        command("scp -t -- /running-config"),
        Some(Ok((true, Name::Running)))
    );
    for bad in [
        "scp -r -f running-config",
        "scp -f /etc/shadow",
        "scp -f running-config x",
        "scp running-config",
    ] {
        assert!(command(bad).unwrap().is_err(), "{bad}");
    }
    assert_eq!(command("show clock"), None);
}

#[test]
fn sftp_ger_bara_virtuella_filer_och_haller_taken() {
    use super::scp::{FILE_MAX, Sftp};
    let packet = |kind: u8, body: &[u8]| {
        let mut p = ((body.len() + 1) as u32).to_be_bytes().to_vec();
        p.push(kind);
        p.extend(body);
        p
    };
    let string = |s: &[u8]| {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend(s);
        v
    };
    let mut files = Virtual { written: Vec::new() };
    let mut sftp = Sftp::default();
    let mut replies: Vec<Vec<u8>> = Vec::new();
    let mut send = |sftp: &mut Sftp, files: &mut Virtual, p: Vec<u8>| {
        replies.clear();
        let open = sftp.feed(&p, files, &mut |r| replies.push(r));
        (
            open,
            replies.first().map_or(0, |r| r[4]),
            replies.first().cloned(),
        )
    };
    assert_eq!(send(&mut sftp, &mut files, packet(1, &[0, 0, 0, 3])).1, 2);
    let open = |path: &str, flags: u32| {
        let mut b = 9u32.to_be_bytes().to_vec();
        b.extend(string(path.as_bytes()));
        b.extend(flags.to_be_bytes());
        b.extend(0u32.to_be_bytes());
        packet(3, &b)
    };
    // Okänt namn och skrivning av startup-config nekas.
    assert_eq!(send(&mut sftp, &mut files, open("/etc/passwd", 1)).1, 101);
    assert_eq!(send(&mut sftp, &mut files, open("startup-config", 2)).1, 101);
    let handle = send(&mut sftp, &mut files, open("running-config", 2)).2.unwrap();
    assert_eq!(handle[4], 102);
    let handle = handle[9..].to_vec();
    let write = |offset: u64, data: &[u8]| {
        let mut b = 9u32.to_be_bytes().to_vec();
        b.extend(&handle);
        b.extend(offset.to_be_bytes());
        b.extend(string(data));
        packet(6, &b)
    };
    assert_eq!(send(&mut sftp, &mut files, write(0, b"hostname a\n")).1, 101);
    let mut close = 9u32.to_be_bytes().to_vec();
    close.extend(&handle);
    send(&mut sftp, &mut files, packet(4, &close));
    assert_eq!(files.written, b"hostname a\n");
    // Förbi taket: inget slås ihop.
    files.written.clear();
    let second = send(&mut sftp, &mut files, open("running-config", 2)).2.unwrap();
    let mut b = 9u32.to_be_bytes().to_vec();
    b.extend(&second[9..]);
    b.extend((FILE_MAX as u64).to_be_bytes());
    b.extend(string(b"x"));
    send(&mut sftp, &mut files, packet(6, &b));
    let mut close = 9u32.to_be_bytes().to_vec();
    close.extend(&second[9..]);
    send(&mut sftp, &mut files, packet(4, &close));
    assert!(files.written.is_empty());
    // Ett för långt paket stänger.
    assert!(!send(&mut sftp, &mut files, u32::MAX.to_be_bytes().to_vec()).0);
    // Skräp ger ingen panik.
    let mut seed = 99u64;
    for _ in 0..3000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let len = (seed % 60) as usize;
        let body: Vec<u8> = (0..len).map(|i| (seed >> (i % 56)) as u8).collect();
        let mut s = Sftp::default();
        let _ = s.feed(&packet((seed % 22) as u8, &body), &mut files, &mut |_| {});
    }
}

/// Kör `command` och ger utskriften och utgångsstatusen. `input` skickas först.
async fn exec(c: russh::client::Handle<Client>, command: &str, input: &[u8]) -> (Vec<u8>, Option<u32>) {
    let mut channel = c.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    if !input.is_empty() {
        channel.data(input).await.unwrap();
    }
    let (mut out, mut status) = (Vec::new(), None);
    let all = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
                russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    });
    all.await.expect("kanalen stängdes inte");
    // Lämna platsen till nästa session.
    let _ = c.disconnect(russh::Disconnect::ByApplication, "", "").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    (out, status)
}

async fn key_login(port: u16, user: &str, seed: u8) -> Option<russh::client::Handle<Client>> {
    let mut c = connect(port).await;
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(keypair(seed)), None);
    let ok = c
        .authenticate_publickey(user, key)
        .await
        .is_ok_and(|r| r.success());
    ok.then_some(c)
}

#[test]
fn nyckel_scp_och_logg_mot_servern() {
    let state = std::env::temp_dir().join(format!("natlabb-sshkey-{}", std::process::id()));
    let name = format!("nyckel{}", std::process::id());
    let (mut t, r1, _) = lab();
    t.node_mut(r1).unwrap().name = name.clone();
    let mut admin = user("admin", "", 15);
    admin.keys = vec![public(1, "a")];
    let mut low = user("lag", "", 1);
    low.keys = vec![public(3, "")];
    t.node_mut(r1).unwrap().ssh = on(vec![admin.clone(), low.clone()]);
    let (broker, asks) = Broker::new(Box::new(|| {}));
    broker.set_view(&t, None, None);
    let edits = Arc::new(Mutex::new(Vec::<Edit>::new()));
    let seen = edits.clone();
    std::thread::spawn(move || {
        for ask in asks {
            if let server::Ask::Apply { edits, reply, .. } = ask {
                seen.lock().unwrap().extend(edits);
                let _ = reply.send(Ok(String::new()));
            }
        }
    });
    let server = Server::start(broker.clone(), state.clone()).unwrap();
    // SAFETY: getuid har inga förutsättningar.
    let uid = unsafe { libc::getuid() };
    let device = DeviceCfg {
        node: r1,
        name,
        users: vec![admin, low],
        enable_secret: String::new(),
        scp: true,
        aaa: Default::default(),
        ssh: true,
        netconf: false,
        restconf: false,
        gnmi: false,
        addresses: Vec::new(),
    };
    let config = Config {
        lab: "test".into(),
        uid,
        devices: vec![device],
    };
    let served = server.set(config.clone());
    let port = served.ports[&r1];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        assert!(key_login(port, "admin", 2).await.is_none(), "fel nyckel");
        assert!(key_login(port, "annan", 1).await.is_none(), "fel namn");
        // Ett tomt lösenord öppnar aldrig en användare med bara nyckel.
        let mut empty = connect(port).await;
        assert!(!empty.authenticate_password("admin", "").await.unwrap().success());

        // scp -f: hämta running-config.
        let c = key_login(port, "admin", 1).await.expect("rätt nyckel");
        let (out, status) = exec(c, "scp -f running-config", &[0, 0, 0]).await;
        let out = String::from_utf8_lossy(&out);
        assert!(out.starts_with("C0600 "), "{out}");
        assert!(
            out.contains("hostname ") && out.contains("ip ssh pubkey-chain"),
            "{out}"
        );
        assert_eq!(status, Some(0));
        // Andra filer finns inte.
        let c = key_login(port, "admin", 1).await.unwrap();
        let (out, status) = exec(c, "scp -f /etc/passwd", &[]).await;
        assert!(!String::from_utf8_lossy(&out).contains("root:"));
        assert_eq!(status, Some(1));
        // scp -t: slå ihop, samma väg som kommandoraden.
        let file = b"hostname kant\n";
        let mut input = format!("C0600 {} running-config\n", file.len()).into_bytes();
        input.extend(file);
        input.push(0);
        let c = key_login(port, "admin", 1).await.unwrap();
        let (out, status) = exec(c, "scp -t running-config", &input).await;
        assert_eq!(status, Some(0), "{}", String::from_utf8_lossy(&out));
        assert_eq!(edits.lock().unwrap().len(), 1);
        // Utan nivå 15 finns ingen scp.
        let c = key_login(port, "lag", 3).await.unwrap();
        assert_eq!(exec(c, "scp -f running-config", &[0, 0, 0]).await.1, Some(1));

        // SFTP-delsystemet svarar.
        let c = key_login(port, "admin", 1).await.unwrap();
        let mut channel = c.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        channel.data(&[0, 0, 0, 5, 1, 0, 0, 0, 3][..]).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match channel.wait().await {
                    Some(russh::ChannelMsg::Data { data }) => break data.to_vec(),
                    Some(_) => {}
                    None => break Vec::new(),
                }
            }
        });
        assert_eq!(reply.await.unwrap(), [0, 0, 0, 5, 2, 0, 0, 0, 3]);

        // En hemlighet som skrivs står inte i loggen.
        let c = key_login(port, "admin", 1).await.unwrap();
        exec(c, "conf t\nusername eva secret jattehemligt", &[]).await;
    });
    let log = broker.audit();
    let log = log.lock().unwrap();
    let text: Vec<String> = log.entries().iter().map(|r| r.line()).collect();
    let text = text.join("\n");
    assert!(!text.contains("jattehemligt"), "{text}");
    assert!(text.contains("username eva secret ***"), "{text}");
    assert!(text.contains("admin@127.0.0.1"), "{text}");
    assert!(text.contains("copy scp running-config"), "{text}");
    // Loggen får inte vara låst när servern stängs: sessionerna skriver i den.
    drop(log);
    drop(server);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn aaa_relaet_och_tacacs_planeras_och_far_koras() {
    let t = (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "aaa")
        .unwrap()
        .build)();
    let up = plan::diff_plan(&Topology::default(), &t, &opts());
    for c in up.cmds() {
        crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
    }
    let v = lines(&up);
    for r in ["r1", "r2"] {
        assert!(
            v.iter()
                .any(|l| l.contains(AAA_COMMAND) && l.ends_with(&format!("{r} 1000 tcp:10.70.0.10:49"))),
            "{v:?}"
        );
    }
    assert!(v.iter().any(|l| l.contains("tacacs-server")), "{v:?}");
    // Nyckeln och lösenorden syns inte i förhandsgranskningen.
    assert!(
        v.iter()
            .all(|l| !l.contains("natlabb-nyckel") && !l.contains("anna-natlabb"))
    );
    let mut marked = up.clone();
    crate::annotate::annotate(&mut marked, &[&t], None);
    for c in marked
        .cmds()
        .filter(|c| c.argv.iter().any(|a| a == AAA_COMMAND || a == "tacacs-server"))
    {
        assert!(c.undo.is_some(), "{:?}", c.argv);
    }

    // En annan server byter bara AAA-reläet: port 22 lever kvar.
    let mut moved = t.clone();
    let r1 = moved.nodes.iter().find(|n| n.name == "r1").unwrap().id;
    moved.node_mut(r1).unwrap().ssh.aaa.tacacs[0].address = "10.70.0.11".into();
    let diff = lines(&plan::diff_plan(&t, &moved, &opts()));
    assert!(diff.iter().any(|l| l.contains("tcp:10.70.0.11:49")), "{diff:?}");
    assert!(
        !diff
            .iter()
            .any(|l| l.contains("ssh-rela") || l.contains("netns add")),
        "{diff:?}"
    );
    // Utan server stoppas reläet.
    moved.node_mut(r1).unwrap().ssh.aaa = Default::default();
    let diff = lines(&plan::diff_plan(&t, &moved, &opts()));
    assert!(diff.iter().any(|l| l.contains("/r1/aaa/service.pid")), "{diff:?}");
    assert!(!diff.iter().any(|l| l.contains(AAA_COMMAND)), "{diff:?}");

    let exe = crate::rstpd::exe();
    let ok = |v: &[&str]| {
        let argv: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        crate::allow::check(&argv).is_ok()
    };
    let dir = aaa_relay_dir("r1");
    let relay = |dir: &str, device: &str, uid: &str, to: &str| {
        ok(&[
            "ip",
            "netns",
            "exec",
            "r1",
            &exe,
            AAA_COMMAND,
            dir,
            device,
            uid,
            to,
        ])
    };
    assert!(relay(&dir, "r1", "1000", "tcp:10.0.0.9:49"));
    assert!(relay(&dir, "r1", "1000", "udp:10.0.0.9:1812"));
    assert!(!relay(&dir, "r1", "0", "tcp:10.0.0.9:49"));
    assert!(!relay("/etc", "r1", "1000", "tcp:10.0.0.9:49"));
    assert!(!relay(&dir, "../r1", "1000", "tcp:10.0.0.9:49"));
    assert!(!relay(&dir, "r1", "1000", "tcp:127.0.0.1:49"));
    assert!(!relay(&dir, "r1", "1000", "unix:/etc/x"));
    // Utan namnrymd aldrig.
    assert!(!ok(&[&exe, AAA_COMMAND, &dir, "r1", "1000", "tcp:10.0.0.9:49"]));
    let svc = crate::services::paths("tacacs1", 0).dir;
    assert!(ok(&[
        "ip",
        "netns",
        "exec",
        "tacacs1",
        &exe,
        "tacacs-server",
        &svc
    ]));
    assert!(!ok(&[
        "ip",
        "netns",
        "exec",
        "tacacs1",
        &exe,
        "tacacs-server",
        "/etc"
    ]));
    assert!(!ok(&[&exe, "tacacs-server", &svc]));
    let script = crate::aaa::service::setup_script();
    let setup =
        |dir: &str, content: &str| ok(&["sh", "-c", script, crate::aaa::service::SETUP_NAME, dir, content]);
    assert!(setup(&svc, &crate::services::base64("{\"key\":\"k\"}")));
    assert!(!setup(&svc, &crate::services::base64("inte json")));
    assert!(!setup("/etc", &crate::services::base64("{}")));
}

#[test]
fn aaa_och_nycklar_pa_kommandoraden_och_runt_running_config() {
    let (mut t, r1, _) = lab();
    let key = public(5, "eva@dator");
    let lines = [
        "enable",
        "configure terminal",
        "aaa new-model",
        "tacacs server t1",
        "address ipv4 10.0.0.9",
        "port 4949",
        "key delad-nyckel",
        "radius server r1",
        "address ipv4 10.0.0.8 auth-port 1645 acct-port 1646",
        "key annan-nyckel",
        "aaa group server tacacs+ g1",
        "server name t1",
        "aaa authentication login default group g1 group radius local",
        "aaa authorization exec default group tacacs+ local",
        "aaa authorization commands 15 default group g1 local",
        "aaa accounting exec default start-stop group tacacs+",
        "aaa accounting commands 15 default start-stop group g1",
        "ip scp server enable",
        "ip ssh pubkey-chain",
        "username eva",
        "key-string",
        &key,
        "exit",
        "end",
    ];
    let run = |t: &mut Topology, lines: &[&str]| {
        let mut s = ios::Session::new(r1);
        for line in lines {
            let ctx = ios::Context { topo: t, built: None };
            match s.execute(ctx, line) {
                Ok(ios::Reply::Edits { edits, note }) => *t = ios::apply(t, &edits, &note).unwrap().0,
                Ok(_) => {}
                Err(e) => panic!("{line}: {}", e.render(0)),
            }
        }
    };
    run(&mut t, &lines);
    let ssh = t.node(r1).unwrap().ssh.clone();
    assert!(ssh.scp && ssh.aaa.new_model);
    assert_eq!(ssh.aaa.tacacs[0].port, 4949);
    assert_eq!(ssh.aaa.radius[0].port, 1645);
    assert_eq!(
        ssh.users.iter().find(|u| u.name == "eva").unwrap().keys,
        vec![key]
    );
    assert!(
        ssh.aaa.problems().is_empty() && ssh.aaa.login == ["g1", "radius", "local"],
        "{:?}",
        ssh.aaa
    );

    // Running-config visar inga nycklar, och går att klistra tillbaka.
    let config = ios::running_config(&t, r1);
    assert!(
        !config.contains("delad-nyckel") && !config.contains("annan-nyckel"),
        "{config}"
    );
    let mut again = t.clone();
    let mut back = vec!["enable", "configure terminal"];
    back.extend(
        config
            .lines()
            .filter(|l| !l.contains(crate::assistant::mask::HIDDEN) && l.trim() != "end"),
    );
    run(&mut again, &back);
    assert_eq!(again.node(r1).unwrap().ssh, ssh);

    // Byts lösenordet finns nyckeln kvar; en privat nyckel nekas.
    run(&mut t, &["enable", "conf t", "username eva secret nytt-losen"]);
    assert_eq!(
        t.node(r1)
            .unwrap()
            .ssh
            .users
            .iter()
            .find(|u| u.name == "eva")
            .unwrap()
            .keys
            .len(),
        1
    );
    let mut s = ios::Session::new(r1);
    for line in [
        "enable",
        "conf t",
        "ip ssh pubkey-chain",
        "username eva",
        "key-string",
    ] {
        let ctx = ios::Context {
            topo: &t,
            built: None,
        };
        assert!(s.execute(ctx, line).is_ok(), "{line}");
    }
    let ctx = ios::Context {
        topo: &t,
        built: None,
    };
    assert!(s.execute(ctx, "-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
}

#[test]
fn relaet_for_netconf_restconf_och_gnmi() {
    let mut t = (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "automation")
        .unwrap()
        .build)();
    let up = plan::diff_plan(&Topology::default(), &t, &opts());
    for c in up.cmds() {
        crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
    }
    let v = lines(&up);
    assert!(
        v.iter()
            .any(|l| l.contains(RELAY_COMMAND) && l.ends_with("r1 1000 22,443,830,9339")),
        "{v:?}"
    );

    // Bara SSH: samma argument som förut, så att gamla filer planeras likadant.
    for n in &mut t.nodes {
        (n.ssh.netconf, n.ssh.restconf, n.ssh.gnmi) = (false, false, false);
    }
    let old = lines(&plan::diff_plan(&Topology::default(), &t, &opts()));
    assert!(
        old.iter()
            .any(|l| l.contains(RELAY_COMMAND) && l.ends_with("r1 1000")),
        "{old:?}"
    );

    let dir = relay_dir("r1");
    let relay = |ports: &str| {
        let argv: Vec<String> = [
            "ip",
            "netns",
            "exec",
            "r1",
            &crate::rstpd::exe(),
            RELAY_COMMAND,
            &dir,
            "r1",
            "1000",
            ports,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        crate::allow::check(&argv).is_ok()
    };
    for good in ["443", "22,830", "22,443,830,9339"] {
        assert!(relay(good), "{good}");
    }
    for bad in ["", "22", "80", "443,443", "443,", "443 830", "0443", "1-65535"] {
        assert!(!relay(bad), "{bad}");
    }
}
