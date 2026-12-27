//! Riktigt test av SD-WAN (mallen "sdwan": huvudkontor och två filialer med
//! Internet och MPLS): tunnlarna, krypteringen på kabeln, vägen per klass,
//! förlust som flyttar samtalen, återgången, en ändring och nedrivningen.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`). Namnen har
//! prefixet `sw`.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::sdwan::{self, show::Live};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const OFFICES: [&str; 3] = ["swhk", "swk1", "swk2"];

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "sdwan")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("sw{}", n.name);
    }
    // En emulerad eller lastad maskin ger tiotals millisekunders jitter som
    // inte kommer från länkarna. Testet prövar förlusten; gränsen för jitter
    // prövas i modultesterna.
    let sdwan = t.sdwan.as_mut().unwrap();
    let mut classes = sdwan.classes();
    for c in &mut classes {
        c.jitter = 500;
        c.latency = 1000;
    }
    sdwan.classes = classes;
    t
}

/// Lägger förlust (hundradels procent) på kabeln mellan `a` och `b`.
fn with_loss(t: &Topology, a: &str, b: &str, loss: u32) -> Topology {
    let mut t = t.clone();
    let id = |n: &str| t.nodes.iter().find(|x| x.name == n).unwrap().id;
    let (a, b) = (id(a), id(b));
    let l = t
        .links
        .iter_mut()
        .find(|l| [l.a.node, l.b.node].contains(&a) && [l.a.node, l.b.node].contains(&b))
        .unwrap();
    let mut n = l.netem.unwrap_or_default();
    n.loss_hundredths = loss;
    l.netem = Some(n);
    t
}

fn live(node: &str) -> Option<Live> {
    let argv: Vec<String> = ["ip", "netns", "exec", node]
        .map(String::from)
        .into_iter()
        .chain(sdwan::show_argv(node))
        .collect();
    natlabb::allow::check(&argv).unwrap();
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    sdwan::show::parse(&o.stdout)
}

fn diag() -> String {
    let mut out = String::new();
    for n in OFFICES {
        out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-br", "addr"]).stdout));
        out.push_str(&ns(n, &["ip", "rule"]).stdout);
        for t in ["main", "5000", "5001", "5003"] {
            out.push_str(&format!("-- tabell {t}\n"));
            out.push_str(&ns(n, &["ip", "route", "show", "table", t]).stdout);
        }
        out.push_str(&ns(n, &["wg", "show"]).stdout);
        out.push_str(&ns(n, &["nft", "list", "table", "inet", "natlabb_sdwan"]).stdout);
        let dir = sdwan::node_dir(n);
        out.push_str(&std::fs::read_to_string(format!("{dir}/log")).unwrap_or_default());
        if let Some(l) = live(n) {
            out.push_str(&sdwan::show::text(&l));
        }
    }
    out
}

fn wait_for(what: &str, limit: u64, mut ok: impl FnMut() -> bool) -> f32 {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(limit), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    let s = start.elapsed().as_secs_f32();
    println!("{what}: {s:.1} s");
    s
}

/// Gränssnittet klassens tabell använder för nätet `net`.
fn dev(node: &str, class: usize, net: &str) -> String {
    let table = (sdwan::BASE + class as u32).to_string();
    let o = ns(node, &["ip", "route", "show", "table", &table, net]).stdout;
    let mut words = o.split_whitespace();
    words.find(|w| *w == "dev");
    words.next().unwrap_or_default().to_string()
}

/// Tunneln (`internet` är färg 0, `mpls` färg 1) från `swk1` till navet.
const K1_INTERNET: &str = "sdw100";
const K1_MPLS: &str = "sdw101";
/// Samma mpls-tunnel från `swk2`: tunnelnamnen börjar med det egna kontoret.
const K2_MPLS: &str = "sdw201";
const HK_LAN: &str = "10.10.0.0/24";
const SAMTAL: usize = 0;
const VIDEO: usize = 1;
const AFFAR: usize = 2;
const OVRIGT: usize = 3;

/// Fångar på `iface` i `node` medan `send` körs; ger det fångade.
fn capture(node: &str, iface: &str, filter: &str, send: impl FnOnce()) -> String {
    let dump = listening(
        Command::new("ip")
            .args([
                "netns", "exec", node, "timeout", "20", "tcpdump", "-l", "-n", "-i", iface, "-c", "4", filter,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    send();
    dump.text()
}

fn packets(dump: &str) -> usize {
    dump.lines().filter(|l| l.contains(" IP ")).count()
}

/// Agentprocesserna för testets routrar.
fn agents() -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|p| {
            let line = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
            let line = String::from_utf8_lossy(&line).replace('\0', " ");
            OFFICES
                .iter()
                .any(|n| line.contains(&format!("sdwan-agent {} ", sdwan::node_dir(n))))
        })
        .count()
}

#[test]
fn sdwan_valjer_vag_efter_matningarna() {
    if !real("sdwan") {
        return;
    }
    for p in ["wg", "tcpdump"] {
        if !run(&["sh", "-c", &format!("command -v {p}")]).ok {
            eprintln!("SKIPPAR: programmet {p} saknas");
            return;
        }
    }
    natlabb::rstpd::set_exe(Path::new(BIN));
    let t = lab();
    let mut l = Lab::new();
    l.apply(&t);

    // Tunnlarna är uppe och mätta, och samtalen går på MPLS.
    wait_for("alla tunnlar svarar", 90, || {
        OFFICES.iter().all(|n| {
            live(n).is_some_and(|l| {
                l.state
                    .peers
                    .iter()
                    .flat_map(|p| &p.tunnels)
                    .all(|t| t.metrics.samples >= 10 && t.metrics.loss == 0.0 && !t.metrics.dead)
            })
        })
    });
    let ping = ping_ok("swpc1", "10.30.0.10");
    assert!(ping.ok, "{}\n{}", ping.text(), diag());
    let ping = ping_ok("swpc0", "10.20.0.10");
    assert!(ping.ok, "{}\n{}", ping.text(), diag());
    assert_eq!(dev("swk1", SAMTAL, HK_LAN), K1_MPLS, "{}", diag());
    assert_eq!(dev("swk1", VIDEO, HK_LAN), K1_INTERNET, "{}", diag());
    assert_eq!(dev("swk1", AFFAR, HK_LAN), K1_MPLS, "{}", diag());
    assert_eq!(dev("swk1", OVRIGT, HK_LAN), K1_INTERNET, "{}", diag());

    // Kommandot och ögonblicksbilden ser samma val.
    let file = std::env::temp_dir().join(format!("natlabb-sdwan-{}.json", std::process::id()));
    std::fs::write(&file, serde_json::to_string(&t).unwrap()).unwrap();
    let o = run(&[BIN, "sdwan", file.to_str().unwrap(), "--json"]);
    std::fs::remove_file(&file).unwrap();
    assert!(o.ok, "{}", o.text());
    let all: Vec<serde_json::Value> = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(all.len(), OFFICES.len(), "{}", o.stdout);
    let snap = natlabb::snapshot::collect_live(&t, &|argv: &[String]| {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        if o.ok {
            Ok(o.stdout)
        } else {
            Err(anyhow::anyhow!("{}", o.stderr))
        }
    })
    .unwrap();
    assert!(
        snap.nodes["swk1"].sdwan.contains("Samtal mot swhk: mpls"),
        "{:?}",
        snap.nodes["swk1"].sdwan
    );

    // Samtalsmärkt trafik (EF) går faktiskt i MPLS-tunneln, annan i internettunneln.
    let call = |tos: &str| {
        let o = ns(
            "swpc1",
            &["ping", "-c", "4", "-i", "0.3", "-W", "2", "-Q", tos, "10.10.0.10"],
        );
        assert!(o.ok, "{}\n{}", o.text(), diag());
    };
    let d = capture("swk1", K1_MPLS, "icmp", || call("0xb8"));
    assert!(packets(&d) > 0, "inga samtal på MPLS: {d}\n{}", diag());
    let d = capture("swk1", K1_INTERNET, "icmp", || call("0"));
    assert!(packets(&d) > 0, "ingen trafik på Internet: {d}\n{}", diag());

    // På kabeln syns bara WireGuard.
    for cloud in ["swinternet", "swmpls"] {
        // eth1 är kabeln mot k1.
        let d = capture(cloud, "eth1", "udp portrange 51900-51931", || call("0"));
        assert!(packets(&d) > 0, "{cloud}: inget WireGuard: {d}");
        let d = capture(cloud, "eth1", "ip and not udp portrange 51900-51931", || {
            call("0xb8");
            call("0");
        });
        assert_eq!(packets(&d), 0, "{cloud}: okrypterat på kabeln: {d}");
    }

    // Förlust på k1:s MPLS: samtalen och affärssystemet flyttar, resten står kvar.
    let lossy = with_loss(&t, "swk1", "swmpls", 2000);
    l.apply_diff(&t, &lossy);
    let moved = wait_for("samtalen flyttar till Internet", 90, || {
        dev("swk1", SAMTAL, HK_LAN) == K1_INTERNET
    });
    println!("bytet tog {moved:.1} s");
    wait_for("affärssystemet flyttar", 60, || {
        dev("swk1", AFFAR, HK_LAN) == K1_INTERNET
    });
    assert_eq!(dev("swk1", VIDEO, HK_LAN), K1_INTERNET);
    assert_eq!(dev("swk1", OVRIGT, HK_LAN), K1_INTERNET);
    let log = live("swk1").unwrap().log.join("\n");
    assert!(
        log.contains("Samtal mot swhk bytte från mpls till internet: förlust"),
        "{log}"
    );
    // k2 har inget fel och rör sig inte.
    assert_eq!(dev("swk2", SAMTAL, HK_LAN), K2_MPLS, "{}", diag());

    // Förlusten borta: tillbaka först när MPLS varit bra en stund.
    l.apply_diff(&lossy, &t);
    let back = wait_for("samtalen går tillbaka till MPLS", 150, || {
        dev("swk1", SAMTAL, HK_LAN) == K1_MPLS
    });
    assert!(back > 25.0, "gick tillbaka för fort: {back:.1} s");

    // En ändring i ritningen: video föredrar MPLS. Allt byggs om, utan dubbla agenter.
    assert_eq!(agents(), 2 * OFFICES.len(), "{}", diag());
    let mut changed = t.clone();
    changed.sdwan.as_mut().unwrap().classes[VIDEO].prefer = "mpls".into();
    l.apply_diff(&t, &changed);
    wait_for("video på MPLS efter ändringen", 60, || {
        dev("swk1", VIDEO, HK_LAN) == K1_MPLS
            && live("swk1").is_some_and(|l| {
                l.state
                    .paths
                    .iter()
                    .any(|p| p.class == "Video" && p.colours == ["mpls"])
            })
    });
    assert_eq!(agents(), 2 * OFFICES.len(), "{}", diag());
    let ping = ping_ok("swpc1", "10.30.0.10");
    assert!(ping.ok, "{}\n{}", ping.text(), diag());

    // Dör agenten ligger rutterna kvar och nätet fungerar.
    let pid = std::fs::read_to_string(format!("{}/agent.pid", sdwan::node_dir("swk1"))).unwrap();
    assert!(run(&["kill", pid.trim()]).ok);
    wait_for("agenten i swk1 är borta", 20, || {
        agents() == 2 * OFFICES.len() - 2
    });
    assert_eq!(dev("swk1", SAMTAL, HK_LAN), K1_MPLS);
    let ping = ping_ok("swpc1", "10.10.0.10");
    assert!(ping.ok, "{}\n{}", ping.text(), diag());

    l.teardown();
    wait_for("inga agenter kvar", 20, || agents() == 0);
    assert!(!Path::new(sdwan::RUN_DIR).exists());
    for n in OFFICES {
        assert!(!netns_exists(n));
    }
}
