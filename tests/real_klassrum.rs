//! Klassrumsläget på riktigt: målen om det byggda nätet (väg, OSPF-granne, DHCP-lån, namn,
//! HTTPS-certifikat och spärrad trafik) prövas för en rätt och två fel lösningar, genom
//! inlämningen och lärarens rättning. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `kl`.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use natlabb::deps;
use natlabb::klassrum::{self, Assignment, Submission, TaskAnswer};
use natlabb::model::{
    DhcpServer, DnsRecord, DnsRecordKind, NodeKind, Service, ServiceEngine, ServiceKind, Topology, WebCert,
    Zone,
};
use natlabb::uppdrag::{self, Check, Exercise, Proto, Protokoll, Task};

const NODES: [&str; 4] = ["klpc", "klr1", "klr2", "klweb"];

/// klpc (DHCP) - klr1 - klr2 - klweb (webb med HTTPS och DNS); OSPF mellan routrarna och en
/// brandvägg på klr2 som spärrar vanlig HTTP.
fn facit() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "klpc");
    let r1 = node(&mut t, NodeKind::Router, "klr1");
    let r2 = node(&mut t, NodeKind::Router, "klr2");
    let web = node(&mut t, NodeKind::Pc, "klweb");
    let l = cable(&mut t, (pc, "eth0", None), (r1, "eth0", Some("10.89.1.1/24")));
    end(&mut t, l, pc).dhcp = true;
    cable(
        &mut t,
        (r1, "eth1", Some("10.89.12.1/24")),
        (r2, "eth0", Some("10.89.12.2/24")),
    );
    cable(
        &mut t,
        (r2, "eth1", Some("10.89.2.1/24")),
        (web, "eth0", Some("10.89.2.10/24")),
    );
    for (id, passive) in [(r1, "eth0"), (r2, "eth1")] {
        let ifaces = ["eth0", "eth1"]
            .iter()
            .map(|i| natlabb::frr::OspfIface {
                iface: (*i).into(),
                passive: *i == passive,
                ..Default::default()
            })
            .collect();
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(natlabb::frr::Ospf {
            ifaces,
            hello: 1,
            ..Default::default()
        });
    }
    t.node_mut(r1).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "10.89.1.100".into(),
        pool_end: "10.89.1.150".into(),
        gateway: "10.89.1.1".into(),
        ..Default::default()
    }];
    t.node_mut(r2).unwrap().ns.nft =
        "table inet filter {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n    \
         tcp dport 80 drop\n  }\n}\n"
            .into();
    t.node_mut(pc).unwrap().ns.nameservers = vec!["10.89.2.10".into()];
    let w = t.node_mut(web).unwrap();
    w.ns.gateway = "10.89.2.1".into();
    w.ns.services = vec![
        Service {
            engine: ServiceEngine::Nginx,
            https: true,
            ..Service::default()
        },
        Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            zones: vec![Zone {
                name: "kl.test".into(),
                records: vec![DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "www".into(),
                    value: "10.89.2.10".into(),
                    priority: 0,
                }],
                ..Zone::default()
            }],
            ..Service::default()
        },
    ];
    t
}

/// Utan brandvägg, med utgånget certifikat och DHCP-pool på fel ställe.
fn wrong_server(mut t: Topology) -> Topology {
    for n in &mut t.nodes {
        if n.name == "klr2" {
            n.ns.nft.clear();
        }
        if n.name == "klweb" {
            n.ns.services[0].web_cert = WebCert::Expired;
        }
        for d in &mut n.ns.dhcp_servers {
            d.pool_start = "10.89.1.200".into();
            d.pool_end = "10.89.1.220".into();
        }
    }
    t
}

/// OSPF söker ingen granne mot klr2.
fn wrong_routing(mut t: Topology) -> Topology {
    for n in t.nodes.iter_mut().filter(|n| n.name == "klr1") {
        for i in &mut n.ns.routing.ospf.as_mut().unwrap().ifaces {
            i.passive = true;
        }
    }
    t
}

fn goals() -> Vec<Check> {
    let s = String::from;
    vec![
        Check::reach("klpc", "klweb"),
        Check::Vag {
            fran: s("klpc"),
            till: s("klweb"),
            genom: s("klr2"),
        },
        Check::Granne {
            enhet: s("klr1"),
            protokoll: Protokoll::Ospf,
            granne: s("klr2"),
        },
        Check::Lan {
            enhet: s("klpc"),
            granssnitt: s("eth0"),
            forsta: s("10.89.1.100"),
            sista: s("10.89.1.150"),
        },
        Check::Namn {
            fran: s("klpc"),
            namn: s("www.kl.test"),
            ip: s("10.89.2.10"),
        },
        Check::Https {
            fran: s("klpc"),
            namn: s("www.kl.test"),
        },
        Check::Nar {
            fran: s("klpc"),
            till: s("klweb"),
            port: Some(80),
            proto: Proto::Tcp,
            byte: None,
            ska: false,
        },
    ]
}

fn teacher() -> Exercise {
    let mut e = Exercise::new("Klassrumsprov");
    e.id = "kltest".into();
    e.exam = true;
    e.tasks.push(Task {
        title: "Nätet".into(),
        start: Topology::default(),
        facit: Some(facit()),
        goal_points: vec![1; goals().len()],
        goals: goals(),
        ..Task::default()
    });
    e
}

fn local(argv: &[String]) -> Option<String> {
    natlabb::allow::check(argv).unwrap_or_else(|e| panic!("{e}: {argv:?}"));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    o.ok.then_some(o.stdout)
}

fn grade(t: &Topology, probes: &[uppdrag::Probe]) -> (Vec<bool>, TaskAnswer) {
    let answer = TaskAnswer {
        drawing: t.clone(),
        evidence: klassrum::collect(probes, &local),
        ..TaskAnswer::default()
    };
    let g = klassrum::grade_task(&teacher().tasks[0], &answer);
    assert_eq!(g.unchecked, 0, "alla mål ska finnas bland proven");
    (g.graded.iter().map(|x| x.ok).collect(), answer)
}

/// Väntar tills målen blir `want` (OSPF, DHCP och DNS tar en stund), med bara målens egna prov,
/// och rättar sedan med det allmänna urvalet som en inlämning har.
fn wait_for(t: &Topology, want: &[bool]) -> TaskAnswer {
    let task = &teacher().tasks[0];
    let own: Vec<_> = uppdrag::probes(t, task).into_iter().map(|p| p.1).collect();
    let start = Instant::now();
    loop {
        let (got, _) = grade(t, &own);
        if got == want {
            eprintln!("  stämmer efter {:?}", start.elapsed());
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(180),
            "väntade {want:?}, fick {got:?}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    let set = klassrum::probe_set(t);
    let (got, answer) = grade(t, &set);
    eprintln!(
        "  {} prov i det allmänna urvalet efter {:?}",
        set.len(),
        start.elapsed()
    );
    assert_eq!(got, want);
    answer
}

fn natlabb(args: &[&str], state: &std::path::Path) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(args)
        .env("NATLABB_STATE_DIR", state)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn have_tools(test: &str) -> bool {
    for prog in [
        "openssl",
        "curl",
        "nginx",
        "traceroute",
        "dig",
        "nc",
        "nft",
        "vtysh",
        "dnsmasq",
    ] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if !std::path::Path::new("/usr/sbin/named").exists() {
        eprintln!("SKIPPAR {test}: bind9 saknas");
        return false;
    }
    true
}

#[test]
fn it_klassrum_byggda_mal() {
    let name = "it_klassrum_byggda_mal";
    if !real(name) || !have_tools(name) {
        return;
    }
    let right = facit();
    // Rätt lösning uppfyller ritningen också, fel lösningar gör det inte.
    let drawing = uppdrag::grade(&teacher().tasks[0], &right, &Default::default());
    assert!(uppdrag::passed(&drawing), "{drawing:?}");

    let state = StateDir::new("klassrum");
    let mut lab = Lab::new();
    lab.apply(&right);
    let all = vec![true; goals().len()];
    wait_for(&right, &all);

    // Elevens väg: elevfilen, inlämningen med --live, och lärarens rättning.
    let teacher_file = state.0.join("larare.natuppdrag");
    let student_file = state.0.join("elev.natuppdrag");
    let lab_file = state.0.join("lab.json");
    let dir = state.0.join("svar");
    std::fs::create_dir_all(&dir).unwrap();
    let answer_file = dir.join("kim.natsvar");
    teacher().save(&teacher_file).unwrap();
    right.save(&lab_file).unwrap();
    let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
    let o = natlabb(
        &["klassrum", "elevfil", &path(&teacher_file), &path(&student_file)],
        &state.0,
    );
    assert!(o.ok, "{}", o.text());
    assert!(
        !std::fs::read_to_string(&student_file)
            .unwrap()
            .contains("www.kl.test\"")
    );
    let o = natlabb(
        &[
            "uppdrag",
            "lamna-in",
            &path(&student_file),
            &path(&lab_file),
            "--ut",
            &path(&answer_file),
            "--namn",
            "Kim",
            "--live",
        ],
        &state.0,
    );
    assert!(o.ok, "{}", o.text());
    let o = natlabb(
        &["klassrum", "ratta", &path(&teacher_file), &path(&dir), "--json"],
        &state.0,
    );
    assert!(o.ok, "{}", o.text());
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["students"][0]["points"], goals().len(), "{}", o.stdout);
    assert_eq!(
        v["students"][0]["warnings"],
        serde_json::json!([]),
        "{}",
        o.stdout
    );

    // Fel 1: ingen brandvägg, utgånget certifikat, DHCP-poolen på fel ställe.
    let wrong = wrong_server(right.clone());
    lab.apply_diff(&right, &wrong);
    let answer = wait_for(&wrong, &[true, true, true, false, true, false, false]);
    // Det byggda nätet säger emot även om ritningen vore rätt.
    let claimed = TaskAnswer {
        drawing: right.clone(),
        ..answer
    };
    let g = klassrum::grade_task(&teacher().tasks[0], &claimed);
    assert!(!g.graded[5].ok && !g.graded[6].ok, "{:?}", g.graded);

    // Fel 2: ingen OSPF-granne, så vägen, namnet och HTTPS faller.
    let routing = wrong_routing(right.clone());
    lab.apply_diff(&wrong, &routing);
    let answer = wait_for(&routing, &[false, false, false, true, false, false, true]);

    let s = Submission {
        version: klassrum::VERSION,
        assignment: Assignment::default(),
        student: String::new(),
        started: 0,
        finished: 0,
        attempt: 1,
        tasks: vec![answer],
        sha256: String::new(),
    };
    assert!(Submission::parse(&s.to_json().unwrap()).unwrap().intact);
    lab.teardown();
    for n in NODES {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
}
