//! Ett labb över två datorer, på riktigt. Den andra "datorn" är en egen mount- och
//! nätverksnamnrymd (med eget `/run` och egna namnrymder) på samma maskin, hopkopplad
//! med ett veth-par. Det ena testet byter ut `ssh` mot `nsenter`, det andra går genom
//! en riktig `sshd` med nyckel och värdnyckelkontroll. Körs bara med `NATLABB_REAL=1`
//! som root.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::exec::{Backend, Event, Executor};
use natlabb::machines::Machine;
use natlabb::model::{NodeKind, Topology, VlanMode};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const HERE: &str = "10.231.0.1";
const THERE: &str = "10.231.0.2";

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(90);
    while !ok() {
        assert!(Instant::now() < end, "väntade förgäves på {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Den andra datorn. Allt tas bort när den släpps.
struct Far {
    dir: PathBuf,
    holder: Child,
    sshd: Option<Child>,
    veth: &'static str,
}

impl Far {
    fn new(tag: &str, veth: &'static str) -> Far {
        let dir = std::env::temp_dir().join(format!("natlabb-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("klar");
        let script = format!(
            "mount -t tmpfs tmpfs /run && mkdir -p /run/netns /run/lock /run/sshd && \
             ip link set lo up && touch {} && exec sleep 900",
            ready.display()
        );
        let holder = Command::new("unshare")
            .args([
                "--mount",
                "--net",
                "--propagation",
                "private",
                "sh",
                "-c",
                &script,
            ])
            .spawn()
            .expect("unshare");
        let far = Far {
            dir,
            holder,
            sshd: None,
            veth,
        };
        wait("den andra datorn", || ready.exists());
        let pid = far.holder.id().to_string();
        let _ = run(&["ip", "link", "del", veth]);
        let peer = format!("{veth}f");
        assert!(run(&["ip", "link", "add", veth, "type", "veth", "peer", "name", &peer]).ok);
        assert!(run(&["ip", "link", "set", &peer, "netns", &pid]).ok);
        assert!(run(&["ip", "addr", "add", &format!("{HERE}/24"), "dev", veth]).ok);
        assert!(run(&["ip", "link", "set", veth, "up"]).ok);
        assert!(
            far.on(&["ip", "addr", "add", &format!("{THERE}/24"), "dev", &peer])
                .ok
        );
        assert!(far.on(&["ip", "link", "set", &peer, "up"]).ok);
        wait("nätet mellan datorerna", || {
            run(&["ping", "-c", "1", "-W", "1", THERE]).ok
        });
        far
    }

    fn argv<'a>(pid: &'a str, argv: &[&'a str]) -> Vec<&'a str> {
        let mut v = vec!["nsenter", "-t", pid, "--mount", "--net", "--"];
        v.extend_from_slice(argv);
        v
    }

    /// Kör ett kommando på den andra datorn.
    fn on(&self, argv: &[&str]) -> Out {
        let pid = self.holder.id().to_string();
        run(&Far::argv(&pid, argv))
    }

    fn netns(&self, name: &str) -> bool {
        self.on(&["ip", "netns", "list"])
            .stdout
            .lines()
            .any(|l| l.split_whitespace().next() == Some(name))
    }

    fn script(&self, name: &str, text: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = self.dir.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }
}

impl Drop for Far {
    fn drop(&mut self) {
        if let Some(mut c) = self.sshd.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.holder.kill();
        let _ = self.holder.wait();
        let _ = run(&["ip", "link", "del", self.veth]);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `natlabb ...` med givna miljövariabler.
fn natlabb(env: &[(&str, &Path)], args: &[&str]) -> Out {
    let mut c = Command::new(BIN);
    c.args(args).stdin(Stdio::null());
    // Under `sudo` kör programmet ssh som den vanliga användaren, som inte når testets filer.
    c.env_remove("SUDO_UID").env_remove("SUDO_USER");
    for (k, v) in env {
        if *k == "PATH" {
            let path = std::env::var("PATH").unwrap_or_default();
            c.env(k, format!("{}:{path}", v.display()));
        } else {
            c.env(k, v);
        }
    }
    let start = Instant::now();
    let o = c.output().unwrap();
    eprintln!("natlabb {} ({} s)", args.join(" "), start.elapsed().as_secs());
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Två switchar med en trunk (VLAN 10 och 20, 20 ms fördröjning) mellan datorerna,
/// och en dator i varje VLAN på båda sidor.
fn lab(p: &str, ssh: &str) -> Topology {
    let mut t = Topology {
        local_address: HERE.into(),
        ..Default::default()
    };
    t.machines.push(Machine {
        id: 1,
        name: "andra".into(),
        address: THERE.into(),
        ssh: ssh.into(),
    });
    let n = |s: &str| format!("{p}{s}");
    let sw = node(&mut t, NodeKind::Switch, &n("sw"));
    let sw2 = node(&mut t, NodeKind::Switch, &n("sx"));
    let a = node(&mut t, NodeKind::Pc, &n("a"));
    let b = node(&mut t, NodeKind::Pc, &n("b"));
    let c = node(&mut t, NodeKind::Pc, &n("c"));
    let d = node(&mut t, NodeKind::Pc, &n("d"));
    for id in [sw2, b, d] {
        t.node_mut(id).unwrap().machine = Some(1);
    }
    for (host, switch, addr, vid) in [
        (a, sw, "10.5.10.1/24", 10),
        (b, sw2, "10.5.10.2/24", 10),
        (c, sw, "10.5.20.1/24", 20),
        (d, sw2, "10.5.20.2/24", 20),
    ] {
        let port = format!("{p}p{}", host);
        let l = cable(&mut t, (switch, &port, None), (host, "eth0", Some(addr)));
        end(&mut t, l, switch).vlan = VlanMode::Access(vid);
    }
    let trunk = cable(
        &mut t,
        (sw, &format!("{p}t1"), None),
        (sw2, &format!("{p}t2"), None),
    );
    end(&mut t, trunk, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    end(&mut t, trunk, sw2).vlan = VlanMode::Trunk(vec![10, 20]);
    t.link_mut(trunk).unwrap().netem = Some(natlabb::netem::Netem {
        delay_ms: 20,
        ..Default::default()
    });
    t
}

fn far_ping(far: &Far, ns: &str, to: &str) -> bool {
    far.on(&["ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", to])
        .ok
}

#[test]
fn it_tva_datorer_bygger_fragar_och_river() {
    if !real("it_tva_datorer_bygger_fragar_och_river") {
        return;
    }
    let far = Far::new("fd1", "itfd1v");
    // I stället för ssh: samma argument, men nsenter in i den andra datorn.
    let down = far.dir.join("nere");
    let ssh = far.script(
        "ssh",
        &format!(
            "#!/bin/sh\n\
             [ -e {down} ] && {{ echo 'ssh: connect to host: Connection timed out' >&2; exit 255; }}\n\
             while [ \"$1\" != -- ]; do shift; done\n\
             [ \"$3 $4 $5 $6\" = 'sudo -n natlabb helper' ] || exit 2\n\
             exec nsenter -t {pid} --mount --net -- {BIN} helper\n",
            down = down.display(),
            pid = far.holder.id(),
        ),
    );
    let state = StateDir::new("itfd1");
    let env: &[(&str, &Path)] = &[("NATLABB_STATE_DIR", &state.0), ("NATLABB_SSH", &ssh)];
    let mut t = lab("itfa", "tekniker@andra");
    // Switcharna hittar varandra genom tunneln, om lldpd finns.
    let lldp = run(&["lldpd", "-v"]).ok;
    for name in ["itfasw", "itfasx"] {
        t.nodes.iter_mut().find(|n| n.name == name).unwrap().lldp = lldp;
    }
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut guard = Lab::new();
    guard.topos_register(&t);

    let o = natlabb(env, &["machines", "check", f]);
    assert!(o.ok && o.stdout.contains("samma version"), "{}", o.text());

    let o = natlabb(env, &["apply", f, "--yes"]);
    assert!(o.ok, "{}", o.text());
    assert!(netns_exists("itfaa") && netns_exists("itfac") && !netns_exists("itfab"));
    assert!(far.netns("itfab") && far.netns("itfad") && !far.netns("itfaa"));
    wait("ping i VLAN 10", || ping_ok("itfaa", "10.5.10.2").ok);
    wait("ping i VLAN 20 från den andra datorn", || {
        far_ping(&far, "itfad", "10.5.20.1")
    });
    assert!(ping_fails("itfaa", "10.5.20.2"), "VLAN ska hållas isär");
    // Kabeln mellan datorerna: VXLAN med eget VNI i båda ändar, MTU 1450 och fördröjning.
    for text in [
        run(&["ip", "-d", "link", "show", "itfat1"]).stdout,
        far.on(&["ip", "-d", "link", "show", "itfat2"]).stdout,
    ] {
        assert!(
            text.contains("vxlan id 160000") && text.contains("dstport 14789") && text.contains("mtu 1450"),
            "{text}"
        );
    }
    for text in [
        run(&["tc", "qdisc", "show", "dev", "itfat1"]).stdout,
        far.on(&["tc", "qdisc", "show", "dev", "itfat2"]).stdout,
    ] {
        assert!(text.contains("netem") && text.contains("delay 20"), "{text}");
    }
    let rtt = ns("itfaa", &["ping", "-c", "3", "-i", "0.3", "10.5.10.2"]).stdout;
    assert!(rtt.contains("0% packet loss"), "{rtt}");

    // Frågor från programmet går till nodens dator genom hjälpprocessen.
    // SAFETY: testen körs med --test-threads=1.
    unsafe {
        std::env::set_var("NATLABB_SSH", &ssh);
        std::env::set_var("NATLABB_HELPER", BIN);
        std::env::remove_var("SUDO_UID");
    }
    let ex = Executor::start(Backend::Direct).unwrap();
    ex.set_topologies(&[&t]);
    let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let o = ex.run_blocking(
        argv(&["ip", "netns", "exec", "itfab", "ip", "-j", "addr", "show"]),
        Duration::from_secs(30),
    );
    assert!(o.ok() && o.stdout.contains("10.5.10.2"), "{o:?}");
    let live = natlabb::inspect::collect(&t, &|a: &[String]| {
        let o = ex.run_blocking(a.to_vec(), Duration::from_secs(30));
        anyhow::ensure!(o.ok(), "{}", o.stderr);
        Ok(o.stdout)
    });
    for n in ["itfaa", "itfab", "itfad"] {
        assert!(
            live.ns.contains_key(n),
            "{n}: {:?} {:?}",
            live.ns.keys(),
            live.missing_ns
        );
    }
    assert!(live.fdb.contains_key("itfasx"), "{:?}", live.fdb.keys());
    // Frågor till Nätlabbs egna tjänster går på nodens nummer, också dit.
    natlabb::rstpd::set_exe(Path::new(BIN));
    for name in ["itfasw", "itfasx"] {
        let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
        if !lldp {
            break;
        }
        let want = natlabb::lldp::expected(&t, id);
        assert_eq!(want.len(), 1, "{want:?}");
        wait("LLDP-grannen på den andra datorn", || {
            let o = ex.run_blocking(natlabb::lldp::show_argv(id), Duration::from_secs(30));
            natlabb::lldp::parse_neighbors(&o.stdout).is_some_and(|n| n == want)
        });
    }
    // Ett strömmande kommando på den andra datorn, som en konsol.
    let job = ex.spawn(argv(&[
        "ip",
        "netns",
        "exec",
        "itfab",
        "ping",
        "-i",
        "0.2",
        "10.5.10.1",
    ]));
    let (mut lines, mut exited) = (0, false);
    wait("rader från den andra datorn", || {
        for e in ex.poll() {
            if matches!(&e, Event::Line { job: j, text, .. } if *j == job && text.contains("bytes from")) {
                lines += 1;
            }
        }
        lines >= 2
    });
    ex.kill(job);
    wait("att kommandot avslutas", || {
        exited |= ex
            .poll()
            .iter()
            .any(|e| matches!(e, Event::Exit { job: j, .. } if *j == job));
        exited
    });
    drop(ex);
    unsafe {
        std::env::remove_var("NATLABB_SSH");
        std::env::remove_var("NATLABB_HELPER");
    }

    // En flyttad dator rivs på den ena datorn och byggs på den andra.
    let mut moved = t.clone();
    moved
        .nodes
        .iter_mut()
        .find(|n| n.name == "itfad")
        .unwrap()
        .machine = None;
    let next = state.0.join("flyttad.json");
    moved.save(&next).unwrap();
    let o = natlabb(env, &["apply", next.to_str().unwrap(), "--from", f, "--yes"]);
    assert!(o.ok, "{}", o.text());
    assert!(netns_exists("itfad") && !far.netns("itfad"), "{}", o.text());
    wait("ping efter flytten", || ping_ok("itfac", "10.5.20.2").ok);
    std::fs::copy(&next, &file).unwrap();

    // Den andra datorn går inte att nå: inget byggs, och resten går att riva.
    std::fs::write(&down, "").unwrap();
    let o = natlabb(env, &["apply", f, "--yes", "--from", next.to_str().unwrap()]);
    assert!(
        o.ok,
        "en oändrad ritning ska inte behöva den andra datorn: {}",
        o.text()
    );
    let o = natlabb(env, &["teardown", f]);
    let text = o.text();
    assert!(
        text.contains("andra går inte att nå") || text.contains("andra: dess delar"),
        "{text}"
    );
    assert!(
        !netns_exists("itfaa") && link_gone("itfasw") && link_gone("itfat1"),
        "{text}"
    );
    assert!(far.netns("itfab"), "den andra datorns del ligger kvar");
    let o = natlabb(env, &["apply", f, "--yes"]);
    assert!(!o.ok && o.text().contains("Connection timed out"), "{}", o.text());
    assert!(!netns_exists("itfaa"), "inget får byggas när en dator saknas");

    std::fs::remove_file(&down).unwrap();
    let o = natlabb(env, &["teardown", f]);
    assert!(o.ok, "{}", o.text());
    wait("att den andra datorn töms", || {
        !far.netns("itfab") && !far.on(&["ip", "link", "show", "itfat2"]).ok
    });
}

#[test]
fn it_tva_datorer_genom_riktig_sshd() {
    if !real("it_tva_datorer_genom_riktig_sshd") {
        return;
    }
    if !Path::new("/usr/sbin/sshd").exists() || !run(&["ssh", "-V"]).ok || !run(&["sudo", "-V"]).ok {
        eprintln!("SKIPPAR it_tva_datorer_genom_riktig_sshd: sshd, ssh eller sudo saknas");
        return;
    }
    let mut far = Far::new("fd2", "itfd2v");
    let d = far.dir.clone();
    for key in ["host", "id"] {
        let path = d.join(key);
        let o = run(&[
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            path.to_str().unwrap(),
        ]);
        assert!(o.ok, "{}", o.text());
    }
    // `natlabb` på den andra datorn är programmet som testas. Monteringarna syns
    // bara i den datorns mount-namnrymd, så inget på den här datorn rörs.
    assert!(far.on(&["mount", "-t", "tmpfs", "tmpfs", "/usr/local/bin"]).ok);
    assert!(far.on(&["ln", "-s", BIN, "/usr/local/bin/natlabb"]).ok);
    if Path::new("/usr/bin/natlabb").exists() {
        assert!(far.on(&["mount", "--bind", BIN, "/usr/bin/natlabb"]).ok);
    }
    let config = d.join("sshd_config");
    std::fs::write(
        &config,
        format!(
            "ListenAddress {THERE}\nPort 2222\nHostKey {d}/host\nPidFile {d}/sshd.pid\n\
             AuthorizedKeysFile {d}/id.pub\nPermitRootLogin yes\nStrictModes no\nUsePAM yes\n\
             PasswordAuthentication no\n",
            d = d.display()
        ),
    )
    .unwrap();
    let pid = far.holder.id().to_string();
    let log = d.join("sshd.log");
    let argv = Far::argv(
        &pid,
        &[
            "/usr/sbin/sshd",
            "-D",
            "-f",
            config.to_str().unwrap(),
            "-E",
            log.to_str().unwrap(),
        ],
    );
    far.sshd = Some(Command::new(argv[0]).args(&argv[1..]).spawn().unwrap());
    // `ssh` är den riktiga, bara med en egen konfiguration.
    let known = d.join("known_hosts");
    std::fs::write(&known, "").unwrap();
    std::fs::write(
        d.join("ssh_config"),
        format!(
            "Host andra\n HostName {THERE}\n Port 2222\n User root\n IdentityFile {d}/id\n \
             IdentitiesOnly yes\n UserKnownHostsFile {d}/known_hosts\n GlobalKnownHostsFile /dev/null\n",
            d = d.display()
        ),
    )
    .unwrap();
    let real_ssh = run(&["sh", "-c", "command -v ssh"]).stdout.trim().to_string();
    let wrapper = d.join("bin");
    std::fs::create_dir_all(&wrapper).unwrap();
    far.script(
        "bin/ssh",
        &format!(
            "#!/bin/sh\nexec {real_ssh} -F {}/ssh_config \"$@\"\n",
            d.display()
        ),
    );
    let state = StateDir::new("itfd2");
    let env: &[(&str, &Path)] = &[("NATLABB_STATE_DIR", &state.0), ("PATH", &wrapper)];
    let t = lab("itfb", "andra");
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut guard = Lab::new();
    guard.topos_register(&t);

    // Utan godkänd värdnyckel ansluts det inte.
    let end = Instant::now() + Duration::from_secs(60);
    let scan = format!("ssh-keyscan -p 2222 {THERE} 2>/dev/null | grep -q ed25519");
    while !run(&["sh", "-c", &scan]).ok {
        let why = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(Instant::now() < end, "sshd svarar inte: {why}");
        std::thread::sleep(Duration::from_millis(200));
    }
    let o = natlabb(env, &["machines", "check", f]);
    assert!(
        !o.ok && o.text().contains("Anslut en gång för hand"),
        "{}",
        o.text()
    );
    let public = std::fs::read_to_string(d.join("host.pub")).unwrap();
    std::fs::write(&known, format!("[{THERE}]:2222 {public}")).unwrap();
    let o = natlabb(env, &["machines", "check", f]);
    assert!(
        o.ok,
        "{}\n{}",
        o.text(),
        std::fs::read_to_string(&log).unwrap_or_default()
    );

    let o = natlabb(env, &["apply", f, "--yes"]);
    assert!(o.ok, "{}", o.text());
    assert!(far.netns("itfbb") && !netns_exists("itfbb"));
    wait("ping genom tunneln", || ping_ok("itfba", "10.5.10.2").ok);

    // Nätet till den andra datorn bryts: det syns, och den här datorns del går att riva.
    assert!(run(&["ip", "link", "set", "itfd2v", "down"]).ok);
    let o = natlabb(env, &["teardown", f]);
    let text = o.text();
    assert!(text.contains("andra: dess delar"), "{text}");
    assert!(!netns_exists("itfba") && link_gone("itfbsw"), "{text}");
    assert!(far.netns("itfbb"));
    assert!(run(&["ip", "link", "set", "itfd2v", "up"]).ok);
    wait("nätet igen", || run(&["ping", "-c", "1", "-W", "1", THERE]).ok);
    let o = natlabb(env, &["teardown", f]);
    assert!(o.ok, "{}", o.text());
    wait("att den andra datorn töms", || !far.netns("itfbb"));
}
