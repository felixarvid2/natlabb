use super::*;
use crate::allow::check;

fn template(id: &str) -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|x| x.id == id)
        .unwrap()
        .build)()
}

fn opts() -> PlanOptions {
    PlanOptions::default()
}

/// Ett läge där allt i ritningen är uppe.
fn all_up(t: &Topology) -> Live {
    let mut live = Live::default();
    for n in &t.nodes {
        if n.kind.is_switch() {
            live.up.insert((None, n.name.clone()));
        }
        for l in t.links_of(n.id) {
            if let Some(end) = end_at(t, l.id, n.id) {
                live.up.insert(end);
            }
        }
    }
    live
}

fn v(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

#[test]
fn felen_gar_att_skriva_och_lasa() {
    for id in [
        "vrrp",
        "hsrp",
        "eigrp",
        "stp",
        "ospf",
        "mlag",
        "lastbalanserare",
        "bond",
        "bgp",
    ] {
        let t = template(id);
        let all = choices(&t);
        assert!(!all.is_empty(), "{id}");
        for f in &all {
            let s = spec(&t, f);
            assert_eq!(parse_fault(&t, &s).unwrap(), *f, "{id}: {s}");
        }
    }
    let t = template("vrrp");
    assert_eq!(
        parse_fault(&t, "kabel br0:v-r1").unwrap(),
        parse_fault(&t, "kabel br0-r1").unwrap()
    );
    assert!(matches!(
        parse_fault(&t, "tjänst r1:keepalived").unwrap(),
        Fault::Vrrp(_, true)
    ));
    assert!(matches!(
        parse_fault(&t, "stoppa r1:vrrp").unwrap(),
        Fault::Vrrp(_, false)
    ));
    for bad in [
        "kabel",
        "kabel br0:nej",
        "switch r1",
        "router br0",
        "dator pc1",
        "tjanst r1:ospfd",
        "kabel r1-pc1",
    ] {
        assert!(parse_fault(&t, bad).is_err(), "{bad}");
    }
    assert!(parse_pair("pc1,srv").is_ok());
    assert!(parse_pair("pc1").is_err() && parse_pair("pc1,pc1").is_err());
}

#[test]
fn alla_fel_i_mallarna_klarar_sakerhetsreglerna() {
    for tpl in crate::templates::all() {
        let t = (tpl.build)();
        let live = all_up(&t);
        for f in choices(&t) {
            // Kablar till datorns egna kort går inte att dra ur.
            let physical = matches!(&f, Fault::Cable(l) if t.link(*l).is_some_and(|l| {
                [l.a.node, l.b.node].iter().any(|n| t.node(*n).is_some_and(|n| n.kind == NodeKind::External))
            }));
            let Ok(c) = commands(&t, &opts(), std::slice::from_ref(&f), &live) else {
                continue;
            };
            if physical {
                continue;
            }
            for cmd in c.fault.iter().chain(&c.restore) {
                check(cmd).unwrap_or_else(|e| panic!("{}: {cmd:?}: {e}", tpl.id));
            }
            let guard = guard_argv(10, &c);
            check(&guard).unwrap_or_else(|e| panic!("{} {}: {e}", tpl.id, spec(&t, &f)));
            assert!(serde_json::to_string(&guard).unwrap().len() < crate::helper::MAX_LINE);
        }
    }
}

#[test]
fn kommandona_for_varje_slags_fel() {
    let t = template("stp");
    let br = t.nodes.iter().find(|n| n.kind.is_switch()).unwrap();
    let c = commands(&t, &opts(), &[Fault::Switch(br.id)], &all_up(&t)).unwrap();
    // Bryggan tas ner sist och slås på först.
    assert_eq!(
        c.fault.last().unwrap(),
        &v(&format!("ip link set {} down", br.name))
    );
    assert_eq!(c.restore[0], v(&format!("ip link set {} up", br.name)));
    assert_eq!(c.fault.len(), c.restore.len());
    // Det som redan är nere slås inte på.
    assert!(commands(&t, &opts(), &[Fault::Switch(br.id)], &Live::default()).is_err());

    let t = template("vrrp");
    let f = parse_fault(&t, "stoppa r1:vrrp").unwrap();
    let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
    assert_eq!(c.restore, [in_ns("r1", vrrp::start_argv("r1"))]);
    let f = parse_fault(&t, "tjanst r1:vrrp").unwrap();
    let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
    assert_eq!(c.fault, [probe::crash_argv("r1")]);
    assert_eq!(c.restore.len(), 2);
    // Den virtuella adressen tas bort innan keepalived startas igen.
    assert_eq!(c.restore[0].last().unwrap(), "eth0");
    assert!(c.restore[0].contains(&"10.50.0.254/24".to_string()));
    assert_eq!(c.restore[1], in_ns("r1", vrrp::start_argv("r1")));

    let t = template("eigrp");
    for (spec, action) in [("stoppa r1:eigrp", "stop"), ("krascha r1:eigrp", "crash")] {
        let f = parse_fault(&t, spec).unwrap();
        let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
        assert!(
            c.fault[0].join(" ").contains(&format!("eigrp-vakt {action} ")),
            "{:?}",
            c.fault
        );
        assert_eq!(c.restore, [in_ns("r1", crate::eigrp::start_argv("r1"))]);
    }

    let t = template("hsrp");
    for (spec, action) in [("stoppa r1:hsrp", "stop"), ("krascha r1:hsrp", "crash")] {
        let f = parse_fault(&t, spec).unwrap();
        let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
        assert_eq!(c.fault[0][6], action, "{:?}", c.fault);
        assert_eq!(c.restore, [in_ns("r1", crate::hsrp::start_argv("r1"))]);
        assert!(guard_cmd_ok(false, &c.fault[0]) && guard_cmd_ok(true, &c.restore[0]));
        assert!(!guard_cmd_ok(true, &c.fault[0]));
    }

    let t = template("ospf");
    let f = parse_fault(&t, "tjanst r1:ospfd").unwrap();
    let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
    assert_eq!(
        c.fault,
        [v("ip netns exec r1 pkill -F /run/natlabb/frr/r1/ospfd.pid")]
    );
    assert_eq!(c.restore[0].last().unwrap(), "ospfd");
    assert!(!c.restore[0].contains(&"zebra".to_string()));

    let t = template("lastbalanserare");
    let f = choices(&t)
        .into_iter()
        .find(|f| matches!(f, Fault::Service(..)))
        .unwrap();
    let c = commands(&t, &opts(), &[f], &all_up(&t)).unwrap();
    assert_eq!(c.fault[0][4..6], v("pkill -F"));
    assert_eq!(c.restore.len(), 1);
}

#[test]
fn rutterna_aterstalls_efter_en_router() {
    let t = template("vrrp");
    let r1 = t.nodes.iter().find(|n| n.name == "r1").unwrap().id;
    let mut live = all_up(&t);
    live.routes.insert(
        "r1".into(),
        (
            r#"[{"dst":"default","gateway":"100.64.1.1","dev":"eth1","flags":[]},
                {"dst":"10.9.0.0/24","dev":"eth0","protocol":"static","metric":5,"flags":["onlink"]},
                {"dst":"10.50.0.0/24","dev":"eth0","protocol":"kernel","flags":[]},
                {"dst":"10.8.0.0/24","gateway":"1.2.3.4","dev":"eth0","protocol":"ospf","flags":[]}]"#
                .into(),
            r#"[{"dst":"fd00::/64","nexthops":[{"gateway":"fe80::1","dev":"eth0"},{"gateway":"fe80::2","dev":"eth1"}],"protocol":"static"}]"#
                .into(),
        ),
    );
    live.addrs.insert(
        "r1".into(),
        r#"[{"ifname":"eth0","addr_info":[{"family":"inet6","local":"fd00:1::1","prefixlen":64,"scope":"global"},
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]"#
            .into(),
    );
    let c = commands(&t, &opts(), &[Fault::Router(r1)], &live).unwrap();
    let lines: Vec<String> = c.restore.iter().map(|c| c.join(" ")).collect();
    assert_eq!(
        lines,
        [
            "ip -n r1 link set eth0 up",
            "ip -n r1 link set eth1 up",
            "ip -n r1 addr replace fd00:1::1/64 dev eth0 nodad",
            "ip -n r1 route replace 10.9.0.0/24 metric 5 dev eth0 onlink",
            "ip -n r1 route replace default via 100.64.1.1 dev eth1",
            "ip -n r1 -6 route replace fd00::/64 nexthop via fe80::1 dev eth0 nexthop via fe80::2 dev eth1",
        ]
    );
    for cmd in &c.restore {
        check(cmd).unwrap();
    }
}

#[test]
fn vakten_far_bara_planens_former() {
    let ok = |restore: bool, s: &str| Commands {
        fault: if restore { vec![] } else { vec![v(s)] },
        restore: if restore { vec![v(s)] } else { vec![] },
    };
    for (r, s) in [
        (false, "ip link set v-pc1 down"),
        (true, "ip link set v-pc1 up"),
        (false, "ip -n r1 link set eth0 down"),
        (true, "ip -n r1 route replace default via 10.0.0.1 dev eth0"),
        (false, "ip netns exec r1 pkill -F /run/natlabb/frr/r1/ospfd.pid"),
        (
            false,
            "ip netns exec pc1 pkill -F /run/natlabb/svc/pc1/s0/service.pid",
        ),
    ] {
        check(&guard_argv(5, &ok(r, s))).unwrap_or_else(|e| panic!("{s}: {e}"));
    }
    for (r, s) in [
        (false, "rm -rf /"),
        (false, "ip link del v-pc1"),
        (false, "ip link set v-pc1 up"),
        (true, "ip link set v-pc1 down"),
        (false, "ip link set lo down"),
        (false, "ip netns del pc1"),
        (false, "ip netns exec r1 pkill -F /etc/passwd"),
        (false, "ip netns exec r1 pkill -F /run/natlabb/frr/r1/zebra.pid"),
        (false, "ip netns exec r1 pkill -F /run/natlabb/frr/../x.pid"),
        (true, "ip route replace default via 10.0.0.1"),
        (true, "ip netns exec r1 bash"),
        (true, "ip netns exec r1 ping 10.0.0.1"),
    ] {
        assert!(check(&guard_argv(5, &ok(r, s))).is_err(), "{s}");
    }
    let good = guard_argv(5, &ok(false, "ip link set v-pc1 down"));
    check(&good).unwrap();
    // Tiden, katalogen, namnet, antalet och slaget kontrolleras.
    for (i, bad) in [
        (3, "annat"),
        (4, "/tmp/x"),
        (5, "0"),
        (5, "601"),
        (5, "1; rm"),
        (6, "x"),
        (7, "4"),
        (7, "99"),
    ] {
        let mut a = good.clone();
        a[i] = bad.into();
        assert!(check(&a).is_err(), "{i} {bad}");
    }
    let mut extra = good.clone();
    extra.push("f".into());
    assert!(check(&extra).is_err());
    // En vakt får inte starta en vakt, och skripten körs inte i en namnrymd.
    let nested = Commands {
        fault: vec![],
        restore: vec![in_ns("pc1", good.clone())],
    };
    assert!(check(&guard_argv(5, &nested)).is_err());
    for a in [status_argv(), stop_argv()] {
        check(&a).unwrap();
        assert!(check(&in_ns("pc1", a.clone())).is_err());
        let mut b = a.clone();
        b[4] = "/run/natlabb".into();
        assert!(check(&b).is_err());
    }
    assert!(check(&v("pkill -F /run/natlabb/frr/r1/ospfd.pid")).is_err());
}

/// Svar från ping -D -O: ett paket var 0,05 s från `start`, utom de i `lost`.
/// `lost` är halvöppna intervall (från, till).
fn output(start: f64, count: u64, lost: &[(u64, u64)]) -> String {
    let mut s = String::from("PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n");
    for seq in 1..=count {
        let at = start + 0.05 * (seq - 1) as f64;
        if lost.iter().any(|r| (r.0..r.1).contains(&seq)) {
            s += &format!("[{:.6}] no answer yet for icmp_seq={seq}\n", at + 0.05);
        } else {
            s += &format!(
                "[{:.6}] 64 bytes from 10.0.0.2: icmp_seq={seq} ttl=64 time=1.00 ms\n",
                at + 0.001
            );
        }
    }
    s
}

fn near(a: f64, b: f64) {
    assert!((a - b).abs() < 0.06, "{a} != {b}");
}

#[test]
fn avbrott_raknas() {
    // Fel vid 1003 (seq 61), borta i 2 s, tillbaka medan felet är kvar (10 s); nytt avbrott 0,5 s.
    let text = output(1000.0, 500, &[(61, 101), (261, 271)]);
    let d = analyze(&parse_probe(&text), 1003.0, 1013.0);
    assert_eq!((d.sent, d.lost, d.duplicates), (500, 50, 0));
    near(d.first_loss.unwrap(), 0.0);
    near(d.outage, 2.0);
    near(d.second_outage, 0.5);
    assert!(d.returned && d.gaps.len() == 2);

    // Ingen redundans: tillbaka först efter återställningen.
    let text = output(1000.0, 400, &[(61, 205)]);
    let d = analyze(&parse_probe(&text), 1003.0, 1010.0);
    near(d.outage, 7.2);
    assert!(!d.returned && d.second_outage == 0.0);

    // Aldrig tillbaka.
    let d = analyze(&parse_probe(&output(1000.0, 400, &[(61, 401)])), 1003.0, 1010.0);
    assert!(d.still_down());
    assert!(!d.returned && d.gaps[0].open);

    // Förluster före första svaret och de sista paketen på väg räknas inte.
    let d = analyze(
        &parse_probe(&output(1000.0, 200, &[(1, 5), (199, 201)])),
        1003.0,
        1006.0,
    );
    assert_eq!(d.lost, 0);
    assert!(d.first_loss.is_none() && d.returned);

    // Går paketet inte att skicka ökar inte numret: uppehållet i tid räknas.
    let mut text = output(1000.0, 60, &[]);
    for line in output(1005.0, 100, &[]).lines().skip(1) {
        let (head, tail) = line.split_once("icmp_seq=").unwrap();
        let (seq, tail) = tail.split_once(' ').unwrap();
        text += &format!("{head}icmp_seq={} {tail}\n", seq.parse::<u64>().unwrap() + 60);
    }
    let d = analyze(&parse_probe(&text), 1003.0, 1010.0);
    assert_eq!((d.gaps.len(), d.lost, d.sent), (1, 40, 200));
    near(d.outage, 2.0);
    assert!(d.returned);

    // Fladder medan trafiken kommer igång igen hör till samma avbrott.
    let text = output(1000.0, 400, &[(61, 204), (215, 260)]);
    let d = analyze(&parse_probe(&text), 1003.0, 1010.0);
    assert_eq!(d.gaps.len(), 1);
    assert!(!d.returned && d.second_outage == 0.0);

    let mut text = output(1000.0, 10, &[]);
    text += "[1000.5] 64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=1.00 ms (DUP!)\n";
    text += "[1000.6] From 10.0.0.1 icmp_seq=11 Destination Host Unreachable\n";
    let p = parse_probe(&text);
    assert_eq!((p.duplicates, p.max_seq, p.replies.len()), (1, 11, 10));
    assert_eq!(parse_probe("skräp\n[x] icmp_seq=1\n"), Probe::default());
}

fn run_of(pairs: &[(&str, &str, f64, bool)]) -> Run {
    Run {
        seconds: 10,
        restore_at: 10.0,
        directions: pairs
            .iter()
            .map(|(a, b, outage, returned)| Direction {
                from: (*a).into(),
                to: (*b).into(),
                outage: *outage,
                returned: *returned,
                ..Direction::default()
            })
            .collect(),
        ..Run::default()
    }
}

#[test]
fn forklaringen_namnger_mekanismen() {
    let t = template("vrrp");
    let f = [parse_fault(&t, "router r1").unwrap()];
    assert_eq!(mechanisms(&t, &f), ["VRRP"]);
    let s = verdict(
        &t,
        &f,
        &run_of(&[("pc1", "srv", 3.2, true), ("srv", "pc1", 3.0, true)]),
    );
    assert_eq!(s.len(), 1);
    assert!(s[0].contains("3,2 s") && s[0].contains("VRRP"), "{s:?}");

    // Utan avbrott nämns reserven ändå.
    let s = verdict(&t, &f, &run_of(&[("pc1", "srv", 0.0, true)]));
    assert!(
        s[0].contains("märkte inte felet") && s[0].contains("VRRP"),
        "{s:?}"
    );

    // En dator har ingen annan väg.
    let f = [parse_fault(&t, "kabel br0:v-pc1").unwrap()];
    let s = verdict(&t, &f, &run_of(&[("pc1", "pc2", 10.0, false)]));
    assert!(s[0].contains("ingen annan väg"), "{s:?}");

    let t = template("stp");
    let l = t
        .links
        .iter()
        .find(|l| {
            [l.a.node, l.b.node]
                .iter()
                .all(|n| t.node(*n).unwrap().kind.is_switch())
        })
        .unwrap();
    let m = mechanisms(&t, &[Fault::Cable(l.id)]);
    assert!(m == ["STP"] || m == ["RSTP"], "{m:?}");
    // Porten som tog över nämns också när inget paket hann försvinna.
    let mut run = run_of(&[("pc1", "pc2", 0.0, true)]);
    run.takeover = vec!["porten s3-s2 på sw3".into()];
    let s = verdict(&t, &[Fault::Cable(l.id)], &run);
    assert!(
        s[0].contains("märkte inte felet") && s[0].contains("porten s3-s2 på sw3"),
        "{s:?}"
    );

    let t = template("ospf");
    let f = [parse_fault(&t, "tjanst r1:ospfd").unwrap()];
    assert_eq!(mechanisms(&t, &f), ["OSPF"]);

    let t = template("mlag");
    let sw = t.nodes.iter().find(|n| n.kind.is_switch()).unwrap();
    assert!(mechanisms(&t, &[Fault::Switch(sw.id)]).contains(&"MLAG".to_string()));
    let t = template("bond");
    let g = &bond::groups(&t)[0];
    assert_eq!(g.second, None);
    assert!(mechanisms(&t, &[Fault::Cable(g.links[0])])[0].starts_with("bondet"));
}

#[test]
fn sparade_korningar() {
    let dir = std::env::temp_dir().join(format!("natlabb-feltest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lab = dir.join("lab.json");
    assert!(load_saved(&lab).unwrap().is_empty());
    let before = run_of(&[("pc1", "srv", 10.0, false)]);
    let after = run_of(&[("pc1", "srv", 3.0, true)]);
    save(&lab, "före", &before, false).unwrap();
    save(&lab, "efter", &before, false).unwrap();
    save(&lab, "efter", &after, true).unwrap();
    let list = load_saved(&lab).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        (&*list[1].name, list[1].in_report, &list[1].run),
        ("efter", true, &after)
    );
    assert_eq!(
        compare(&before, &after),
        ["pc1 till srv: avbrott 10,0 s före, 3,0 s efter"]
    );
    assert_eq!(saved_path(&lab), dir.join("lab.feltest.json"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rapporten_far_bara_de_valda_korningarna() {
    let dir = std::env::temp_dir().join(format!("natlabb-feltestrapport-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (lab, out) = (dir.join("lab.json"), dir.join("rapport.html"));
    let t = template("vrrp");
    let write = || {
        crate::report::write(&t, &out, Some(&lab)).unwrap();
        std::fs::read_to_string(&out).unwrap()
    };
    assert!(!write().contains("Feltest"));
    let mut run = run_of(&[("pc1", "srv", 3.0, true)]);
    run.verdict = vec!["pc1 & srv <klart>".into()];
    save(&lab, "hemlig före", &run, false).unwrap();
    assert!(!write().contains("Feltest"));
    save(&lab, "efter", &run, true).unwrap();
    let html = write();
    assert!(html.contains("<h2>Feltest</h2>") && html.contains("<h3>efter</h3>"));
    assert!(html.contains("pc1 &amp; srv &lt;klart&gt;") && !html.contains("hemlig före"));
    assert!(html.trim_end().ends_with("</html>"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn tjansteproben() {
    let t = template("lastbalanserare");
    let (n, i) = t
        .nodes
        .iter()
        .find_map(|n| {
            n.ns.services
                .iter()
                .position(|s| s.kind == crate::model::ServiceKind::Balancer)
                .map(|i| (n, i))
        })
        .unwrap();
    let what = format!("{}:{}", n.name, engine_key(&n.ns.services[i]));
    assert_eq!(parse_service(&t, &what).unwrap(), (n.id, i));
    assert!(parse_service(&t, "pc1:nginx").is_err() && parse_service(&t, "nginx").is_err());
    assert_eq!(probe::method(&n.ns.services[i]), Some(("tcp", 80)));
    let f = parse_fault(&t, &format!("tjanst {what}")).unwrap();
    assert!(parse_fault(&t, &format!("krascha {what}")).is_err());
    assert!(matches!(f, Fault::Service(..)));

    let good = probe::probe_argv("pc1", "tcp", "10.0.0.1", 80, 20);
    check(&good).unwrap();
    check(&probe::probe_argv("pc1", "udp", "fd00::1", 53, 0)).unwrap();
    // Utanför en namnrymd, eller med annat än adress, port och tid.
    assert!(check(&good[4..]).is_err());
    for (i, bad) in [
        (8, "icmp"),
        (9, "evil.example"),
        (9, "10.0.0.1;x"),
        (10, "0"),
        (10, "70000"),
        (11, "9999"),
        (11, "1 2"),
    ] {
        let mut a = good.clone();
        a[i] = bad.into();
        assert!(check(&a).is_err(), "{i} {bad}");
    }

    // Kraschen och städningen.
    let t = template("vrrp");
    let r1 = t.nodes.iter().find(|n| n.name == "r1").unwrap();
    for a in [probe::crash_argv("r1"), probe::clean_argv(&t, r1)] {
        check(&a).unwrap();
        assert!(check(&a[4..]).is_err());
        let mut b = a.clone();
        b[8] = "/etc".into();
        assert!(check(&b).is_err());
    }
    let mut a = probe::clean_argv(&t, r1);
    a.extend(v("10.0.0.1 eth0"));
    assert!(check(&a).is_err());
    check(&v("ip netns exec r1 pkill -9 -F /run/natlabb/frr/r1/ospfd.pid")).unwrap();
    assert!(check(&v("ip netns exec r1 pkill -9 -F /run/natlabb/frr/r1/zebra.pid")).is_err());
    assert!(check(&v("pkill -9 -F /run/natlabb/frr/r1/ospfd.pid")).is_err());

    // Raderna: lyckade, misslyckade och skräp.
    let p = probe::parse("1 10.0 10.001 0\n2 10.1 11.0 124\nfel\n3 10.2 10.201 0\n");
    assert_eq!((p.max_seq, p.replies.len()), (3, 2));
    let d = analyze_every(&p, 10.05, 20.0, probe::INTERVAL, f64::INFINITY);
    assert_eq!(d.lost, 1);
}

#[test]
fn tjanstens_egen_rad_i_forklaringen() {
    let t = template("lastbalanserare");
    let f = [choices(&t)
        .into_iter()
        .find(|f| matches!(f, Fault::Service(..)))
        .unwrap()];
    let mut run = run_of(&[("pc1", "lb1", 0.0, true), ("pc1", "lb1", 8.0, false)]);
    run.directions[1].service = "Nginx, TCP 80".into();
    let s = verdict(&t, &f, &run);
    assert_eq!(s.len(), 2);
    assert!(!s[0].contains("Ping mäter bara"), "{s:?}");
    assert!(
        s[1].contains("Nginx, TCP 80") && s[1].contains("Ping märkte inget"),
        "{s:?}"
    );
    assert!(run.text().contains("pc1 till lb1 (Nginx, TCP 80): "));
}

#[test]
fn spanning_tree_porten_namnges() {
    let tree = |state: &str| {
        BTreeMap::from([(
            "sw2".to_string(),
            crate::stp::Bridge {
                ports: vec![crate::stp::Port {
                    name: "s2-s3".into(),
                    state: state.into(),
                }],
                ..Default::default()
            },
        )])
    };
    let took = probe::took_over(&tree("discarding"), &tree("forwarding"));
    assert_eq!(took, ["porten s2-s3 på sw2"]);
    assert!(probe::took_over(&tree("forwarding"), &tree("forwarding")).is_empty());
    let t = template("stp");
    let f = [parse_fault(&t, "kabel sw1-sw2").unwrap()];
    let mut run = run_of(&[("pc1", "pc2", 2.0, true)]);
    run.takeover = took;
    assert!(verdict(&t, &f, &run)[0].contains("porten s2-s3 på sw2"));
}
