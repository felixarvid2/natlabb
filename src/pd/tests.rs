use super::*;
use crate::model::Topology;
use crate::{templates, validate};

fn lab() -> Topology {
    (templates::all()
        .into_iter()
        .find(|t| t.id == "prefixdelegering")
        .unwrap()
        .build)()
}

fn node<'a>(t: &'a mut Topology, name: &str) -> &'a mut Node {
    let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
    t.node_mut(id).unwrap()
}

fn texts(t: &Topology) -> Vec<String> {
    problems(t).into_iter().map(|p| p.2).collect()
}

#[test]
fn pool_forms() {
    assert!(pool_of("fd00:100::/48").is_some());
    assert!(pool_of("2001:db8:100::/40").is_some());
    for bad in [
        "fd00:100::1/48",
        "fd00:100::/64",
        "fe80::/48",
        "ff00::/32",
        "::/48",
        "10.0.0.0/8",
        "x",
    ] {
        assert!(pool_of(bad).is_none(), "{bad}");
    }
    assert_eq!((nets_in(56), nets_in(64), nets_in(63)), (256, 1, 2));
}

#[test]
fn kea_config() {
    let s = PdServer {
        iface: "eth0".into(),
        pool: "fd00:100::/48".into(),
        len: 0,
        lease_secs: 0,
    };
    let c = server_config(&s, ("2001:db8:1::1".parse().unwrap(), 64)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&c).unwrap();
    let sub = &v["Dhcp6"]["subnet6"][0];
    assert_eq!(sub["subnet"], "2001:db8:1::/64");
    assert_eq!(sub["pd-pools"][0]["delegated-len"], 56);
    assert_eq!(v["Dhcp6"]["valid-lifetime"], 3600);
}

fn run_parser(lease: &str, now: u64, lans: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let f = std::env::temp_dir().join(format!(
        "natlabb-pd-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&f, lease).unwrap();
    let o = std::process::Command::new("sh")
        .args(["-c", &format!("{LEASE_PARSER}pd_plan \"$1\" \"$2\" \"$3\""), "t"])
        .arg(&f)
        .args([now.to_string(), lans.to_string()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&f);
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

fn lease(entries: &[(&str, u32)]) -> String {
    let mut s = String::from("lease6 {\n  interface \"wan\";\n  ia-pd 11:22:33:44 {\n    starts 1000;\n");
    for (p, life) in entries {
        s.push_str(&format!(
            "    iaprefix {p} {{\n      starts 1000;\n      preferred-life {};\n      max-life {life};\n    }}\n",
            life / 2
        ));
    }
    s + "  }\n}\n"
}

#[test]
fn lease_is_split_into_lans() {
    let one = lease(&[("fd00:100:0:100::/56", 600)]);
    assert_eq!(
        run_parser(&one, 1100, "lan1 lan2"),
        "prefix fd00:100:0:100::/56 1600\nlan lan1 fd00:100:0:100::1/64\nlan lan2 fd00:100:0:101::1/64"
    );
    // Det gamla prefixet har fått livstiden 0 och ett nytt har kommit.
    let two = one.clone() + &lease(&[("fd00:100:0:100::/56", 0), ("fd00:200::/56", 600)]);
    assert!(run_parser(&two, 1100, "lan1").ends_with("lan lan1 fd00:200:0:0::1/64"));
    // Ett /64 räcker bara till en port.
    let small = lease(&[("fd00:100:0:7::/64", 600)]);
    assert_eq!(
        run_parser(&small, 1100, "lan1 lan2"),
        "prefix fd00:100:0:7::/64 1600\nlan lan1 fd00:100:0:7::1/64"
    );
    // Utgånget eller inget lån.
    assert_eq!(run_parser(&one, 2000, "lan1"), "");
    assert_eq!(run_parser("", 1, "lan1"), "");
    for bad in [
        "fe80::/56",
        "ff00::/56",
        "fd00::/40",
        "fd00::/72",
        "fd00:1:2:3:4:5:6:7:8:9/56",
        "fd00::/56;reboot",
        "$(id)/56",
    ] {
        assert_eq!(run_parser(&lease(&[(bad, 600)]), 1100, "lan1"), "", "{bad}");
    }
}

#[test]
fn show_is_parsed() {
    let out = "--- leases ---\n\
        address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state\n\
        fd00:100::,00:01,600,2000,1,300,2,1,56,0,0,,02:00:00:00:00:01,0\n\
        fd00:100:0:100::,00:02,600,900,1,300,2,1,56,0,0,,02:00:00:00:00:02,0\n\
        --- routes ---\nfd00:100::/56 fe80::1 02:00:00:00:00:01\n\
        --- lan ---\nprefix fd00:100::/56 2000\nlan lan1 fd00:100:0:0::1/64\n";
    let l = parse_show(out, 1000);
    assert_eq!(l.leases.len(), 1);
    assert_eq!(
        (l.leases[0].prefix.as_str(), l.leases[0].left),
        ("fd00:100::/56", 1000)
    );
    assert_eq!(l.routes[0].1, "fe80::1");
    assert_eq!(l.prefix.as_deref(), Some("fd00:100::/56"));
    assert_eq!(l.lans, [("lan1".to_string(), "fd00:100:0:0::1/64".to_string())]);
}

#[test]
fn template_is_clean() {
    let t = lab();
    assert!(problems(&t).is_empty(), "{:?}", texts(&t));
    let found: Vec<_> = validate::validate(&t)
        .into_iter()
        .filter(|p| !p.message.starts_with("Kärnan ") && !p.message.contains("är inte installerat"))
        .collect();
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn problems_found() {
    let mut t = lab();
    node(&mut t, "isp").ns.pd_server.as_mut().unwrap().len = 64;
    assert!(texts(&t)[0].contains("räcker till 1 av 2"), "{:?}", texts(&t));
    node(&mut t, "isp").ns.pd_server.as_mut().unwrap().pool = "x".into();
    let c = node(&mut t, "cpe").ns.pd_client.as_mut().unwrap();
    c.lans = vec!["wan".into(), "lan1".into(), "lan1".into(), "saknas".into()];
    let all = texts(&t).join("\n");
    for x in [
        "poolen ska vara",
        "`wan` är redan",
        "`lan1` är redan",
        "`saknas` finns inte",
    ] {
        assert!(all.contains(x), "{x}: {all}");
    }
}

#[test]
fn plan_is_allowed_and_undone() {
    let t = lab();
    let plan = crate::plan::build_plan(&t, &Default::default());
    let ours: Vec<_> = plan
        .steps
        .iter()
        .filter(|s| s.title == "Prefixdelegering")
        .flat_map(|s| &s.cmds)
        .collect();
    assert_eq!(ours.len(), 5, "{ours:#?}");
    for c in &ours {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        if c.argv
            .iter()
            .any(|a| a == SERVER_NAME || a == CLIENT_NAME || a == "dhclient" || a == "dnsmasq")
        {
            let undo = c
                .undo
                .as_ref()
                .unwrap_or_else(|| panic!("ingen ångring: {:?}", c.argv));
            assert_eq!(crate::allow::check(undo), Ok(()), "{undo:?}");
        }
    }
    for c in crate::plan::teardown_plan(&t).cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
}

#[test]
fn changes_restart_only_what_is_needed() {
    let t = lab();
    assert!(
        crate::plan::diff_plan(&t, &t, &Default::default())
            .steps
            .is_empty()
    );
    let cmds = |u: &Topology| -> Vec<String> {
        crate::plan::diff_plan(&t, u, &Default::default())
            .cmds()
            .map(|c| c.argv.join(" "))
            .collect()
    };
    let mut u = t.clone();
    node(&mut u, "isp").ns.pd_server.as_mut().unwrap().pool = "fd00:200::/48".into();
    let c = cmds(&u);
    assert!(!c.iter().any(|c| c.contains("netns add")), "{c:#?}");
    assert!(c.iter().any(|c| c.contains("dhclient -6 -P")), "{c:#?}");
    // Kundens slinga och annonser får gå kvar, så att det gamla prefixet fasas ut.
    assert!(
        !c.iter()
            .any(|c| c.contains(CLIENT_NAME) || c.contains("constructor:")),
        "{c:#?}"
    );
}

#[test]
fn deny() {
    let no = |a: &[&str]| {
        let a: Vec<String> = a.iter().map(|x| x.to_string()).collect();
        assert!(crate::allow::check(&a).is_err(), "{a:?}");
    };
    let ns = ["ip", "netns", "exec", "r"];
    let with = |rest: &[&str]| -> Vec<String> { ns.iter().chain(rest).map(|x| x.to_string()).collect() };
    let stop = stop_script();
    for files in [
        "/etc/passwd",
        "/run/natlabb/pd/r/../x.pid",
        "/run/natlabb/pd/annan/kea.pid",
    ] {
        no(&["sh", "-c", stop, STOP_NAME, "/run/natlabb/pd/r", files]);
    }
    no(&["sh", "-c", stop, STOP_NAME, "/etc", "/etc/kea.pid"]);
    let server = server_script();
    no(&[
        "sh",
        "-c",
        server,
        SERVER_NAME,
        "/run/natlabb/pd/r",
        "eth0",
        "e30=",
    ]);
    assert!(
        crate::allow::check(&with(&[
            "sh",
            "-c",
            server,
            SERVER_NAME,
            "/run/natlabb/pd/r",
            "eth0",
            "$(id)"
        ]))
        .is_err()
    );
    let client = client_script();
    assert!(
        crate::allow::check(&with(&[
            "sh",
            "-c",
            &client,
            CLIENT_NAME,
            "/run/natlabb/pd/r",
            "/etc/x",
            "lan"
        ]))
        .is_err()
    );
    assert!(crate::allow::check(&with(&["sh", "-c", &format!("{client}\nreboot"), CLIENT_NAME])).is_err());
    no(&["rm", "-rf", "/run/natlabb/pd/../x"]);
}
