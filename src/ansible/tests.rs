use super::*;
use crate::model::{Appliance, Route};
use crate::templates;
use yaml_rust2::{Yaml, YamlLoader};

fn parse(text: &str) -> Yaml {
    YamlLoader::load_from_str(text)
        .unwrap_or_else(|e| panic!("{e}\n{text}"))
        .remove(0)
}

/// Grunderna i en playbook: värdar, tasks med namn och handlers som finns.
fn check(b: &Bundle) {
    let inv = parse(&b.inventory);
    let hosts = inv["all"]["children"]["natlabb"]["hosts"].as_hash();
    let _ = parse(&b.secrets);
    let plays = parse(&b.playbook);
    let Some(plays) = plays.as_vec() else {
        panic!("{}", b.playbook)
    };
    assert_eq!(plays.len(), hosts.map_or(0, |h| h.len()));
    for play in plays {
        let host = play["hosts"].as_str().unwrap();
        assert!(
            inv["all"]["children"]["natlabb"]["hosts"][host]["ansible_host"]
                .as_str()
                .is_some()
        );
        let handlers: Vec<&str> = play["handlers"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|h| h["name"].as_str().unwrap())
            .collect();
        for task in play["tasks"].as_vec().unwrap() {
            assert!(task["name"].as_str().is_some(), "{task:?}");
            let modules = task
                .as_hash()
                .unwrap()
                .keys()
                .filter(|k| k.as_str().is_some_and(|k| k.starts_with("ansible.builtin.")))
                .count();
            assert_eq!(modules, 1, "{task:?}");
            if let Some(n) = task["notify"].as_str() {
                assert!(handlers.contains(&n), "{n} saknas");
            }
        }
    }
}

fn syntax_check(b: &Bundle) {
    if crate::deps::find_in_path("ansible-playbook").is_none() {
        return;
    }
    // Testerna går parallellt i samma process: varje anrop får en egen katalog.
    static NR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let nr = NR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("natlabb-ansible-{}-{nr}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    write(b, &dir).unwrap();
    std::fs::write(dir.join("hemligheter.yml"), &b.secrets).unwrap();
    let o = std::process::Command::new("ansible-playbook")
        .args(["-i", INVENTORY, "--syntax-check", PLAYBOOK])
        .current_dir(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn mallarna_ger_giltig_yaml() {
    for tpl in templates::all() {
        let b = export(&(tpl.build)());
        check(&b);
        syntax_check(&b);
    }
}

#[test]
fn losenord_blir_variabler() {
    let (mut t, planted) = crate::assistant::mask::tests::lab_with_secrets();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let snmp = t.add_appliance(Appliance::Webbserver, [0.0, 100.0]);
    {
        let s = &mut t.node_mut(snmp).unwrap().ns.services[0];
        s.kind = ServiceKind::Snmp;
        s.engine = ServiceEngine::Snmpd;
        s.community = "HEMLIGsnmp".into();
    }
    t.node_mut(r).unwrap().ns.routing.bgp = Some(crate::frr::Bgp {
        asn: 65001,
        neighbors: vec![crate::frr::BgpNeighbor {
            address: "10.0.0.2".into(),
            remote_as: 65002,
            password: "HEMLIGbgp".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let l = t.add_link(r, snmp);
    t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
    let b = export(&t);
    check(&b);
    syntax_check(&b);
    let all = format!("{}{}{}{:?}", b.inventory, b.playbook, b.secrets, b.skipped);
    for s in planted
        .iter()
        .map(String::as_str)
        .chain(["HEMLIGsnmp", "HEMLIGbgp", "NLSECRET"])
    {
        assert!(!all.contains(s), "{s} läckte");
    }
    for var in [
        "natlabb_snmp_community_",
        "natlabb_bgp_losenord_",
        "natlabb_databaslosenord_",
    ] {
        assert!(b.secrets.contains(var), "{var}: {}", b.secrets);
        assert!(b.playbook.contains(&format!("{{{{ {var}")), "{var}");
    }
}

#[test]
fn adresser_rutter_nft_och_fri_text() {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let web = t.add_appliance(Appliance::Webbserver, [100.0, 0.0]);
    let l = t.add_link(r, web);
    {
        let l = t.link_mut(l).unwrap();
        l.a.iface.addrs = vec!["10.0.0.1/24".into()];
        l.b.iface.addrs = vec!["10.0.0.2/24".into()];
    }
    let n = t.node_mut(r).unwrap();
    n.ns.nft = "table inet f {\n chain c {\n  iifname \"eth0\" accept\n }\n}".into();
    n.ns.routes.push(Route {
        dest: "10.5.0.0/16".into(),
        via: "10.0.0.2".into(),
        dev: String::new(),
        vrf: String::new(),
    });
    t.node_mut(web).unwrap().ns.gateway = "10.0.0.1".into();
    t.node_mut(web).unwrap().ns.services[0].page = "<p>{{ lookup('pipe', 'id') }}</p>".into();
    let b = export(&t);
    check(&b);
    syntax_check(&b);
    assert!(
        b.playbook
            .contains("ip addr replace 10.0.0.1/24 dev \"{{ natlabb_ifaces['eth0'] }}\"")
    );
    assert!(b.playbook.contains("ip route replace 10.5.0.0/16 via 10.0.0.2"));
    assert!(
        b.playbook
            .contains("iifname \"{{ natlabb_ifaces['eth0'] }}\" accept")
    );
    assert!(b.playbook.contains("add table inet f\n"), "{}", b.playbook);
    assert!(b.playbook.contains("{% if natlabb_default_route"));
    // Text ur ritningen mallas aldrig.
    assert!(b.playbook.contains("content: !unsafe "), "{}", b.playbook);
    let at = b.playbook.find("lookup(").unwrap();
    let before = &b.playbook[..at];
    assert!(before.rfind("!unsafe").unwrap() > before.rfind("- name:").unwrap());
}

#[test]
fn andras_filer_skrivs_inte_over() {
    let dir = std::env::temp_dir().join(format!("natlabb-ansible-w-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let b = export(&Topology::default());
    write(&b, &dir).unwrap();
    write(&b, &dir).unwrap();
    std::fs::write(dir.join(PLAYBOOK), "- hosts: all\n").unwrap();
    assert!(write(&b, &dir).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
