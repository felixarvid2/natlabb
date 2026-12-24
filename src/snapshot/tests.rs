use super::*;
use crate::assistant::mask::tests::lab_with_secrets;
use crate::model::Route;
use std::os::unix::fs::PermissionsExt;

/// Två datorer på en router, med adresser.
fn lab() -> Topology {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let a = t.add_node(NodeKind::Pc, [100.0, 0.0]);
    t.node_mut(r).unwrap().name = "r1".into();
    t.node_mut(a).unwrap().name = "pc1".into();
    let l = t.add_link(r, a);
    let l = t.link_mut(l).unwrap();
    l.a.iface.addrs = vec!["10.0.1.1/24".into()];
    l.b.iface.addrs = vec!["10.0.1.2/24".into()];
    t.node_mut(r).unwrap().ns.routes.push(Route {
        dest: "10.0.2.0/24".into(),
        via: "10.0.1.2".into(),
        dev: String::new(),
        vrf: String::new(),
    });
    t
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("natlabb-snap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn spara_lista_och_ta_bort_med_privata_filer() {
    let d = Dir::new("lagra");
    let file = d.0.join("lab.json");
    assert_eq!(dir_for(&file), d.0.join("lab.json.ogonblick"));
    let t = lab();
    let first = save(&file, &new(" Före ", &t, None).unwrap()).unwrap();
    assert_eq!(
        std::fs::metadata(&first).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let dm = std::fs::metadata(dir_for(&file)).unwrap().permissions().mode();
    assert_eq!(dm & 0o777, 0o700);
    // Ett namn kan inte peka ut ur katalogen.
    let p = save(&file, &new("../../ut", &t, None).unwrap()).unwrap();
    assert_eq!(p.parent().unwrap(), dir_for(&file));
    assert!(save(&file, &new("Före", &t, None).unwrap()).is_err());
    assert!(new("  ", &t, None).is_err());
    assert!(new("a\nb", &t, None).is_err());
    assert_eq!(list(&file).unwrap().0.len(), 2);
    assert_eq!(load(&file, "Före").unwrap().topology, t);
    delete(&file, "Före").unwrap();
    assert!(load(&file, "Före").is_err());
    // En trasig eller nyare fil nämns men stoppar inte listan.
    std::fs::write(dir_for(&file).join("x.json"), "{\"version\": 99}").unwrap();
    let (ok, bad) = list(&file).unwrap();
    assert_eq!((ok.len(), bad.len()), (1, 1));
    assert!(bad[0].contains("nyare version"), "{bad:?}");
}

#[test]
fn katalogen_far_inte_vara_en_lank() {
    let d = Dir::new("lank");
    let file = d.0.join("lab.json");
    std::os::unix::fs::symlink(&d.0, dir_for(&file)).unwrap();
    assert!(save(&file, &new("a", &lab(), None).unwrap()).is_err());
}

fn snap(t: &Topology, live: Option<NetState>) -> Snapshot {
    new("x", t, live).unwrap()
}

#[test]
fn ritningens_andringar_pa_svenska() {
    let a = lab();
    let mut b = a.clone();
    b.nodes[0].ns.routes[0].via = "10.0.1.3".into();
    b.links[0].b.iface.up = false;
    b.nodes[1].pos = [500.0, 500.0];
    let d = compare(&snap(&a, None), &snap(&b, None));
    assert_eq!(
        d.lines(),
        vec![
            "pc1: ritningen: eth0 är nu avstängd",
            "r1: ritningen: rutten 10.0.2.0/24 går nu via 10.0.1.3 i stället för via 10.0.1.2",
        ]
    );
    assert!(compare(&snap(&a, None), &snap(&a, None)).is_empty());
}

#[test]
fn hemligheter_visas_aldrig() {
    let (a, old) = lab_with_secrets();
    let (mut b, _) = lab_with_secrets();
    let mut json = serde_json::to_string(&b).unwrap();
    for (i, s) in old.iter().enumerate() {
        json = json.replace(s.as_str(), &format!("NYTT{i:02}x"));
    }
    b = serde_json::from_str(&json).unwrap();
    let text = compare(&snap(&a, None), &snap(&b, None)).text();
    for s in &old {
        assert!(!text.contains(s.as_str()), "{s} i {text}");
    }
    assert!(!text.contains("NYTT"), "{text}");
    for want in [
        "lösenordet ändrat",
        "den delade nyckeln ändrad",
        "SNMP-communityn ändrad",
    ] {
        assert!(text.contains(want), "{want} saknas i {text}");
    }
}

fn iface(mac: &str, addr: &str) -> IfaceState {
    IfaceState {
        admin_up: true,
        carrier: true,
        addrs: [addr.to_string()].into(),
        mtu: 1500,
        mac: mac.into(),
        master: String::new(),
    }
}

fn route(dst: &str, via: &str, dev: &str) -> RouteState {
    RouteState {
        dst: dst.into(),
        via: via.into(),
        dev: dev.into(),
        source: "statisk".into(),
        metric: None,
        table: String::new(),
    }
}

fn state(mac_r: &str, mac_pc: &str) -> NetState {
    let mut r = NodeState::default();
    r.ifaces.insert("eth0".into(), iface(mac_r, "10.0.1.1/24"));
    r.routes.insert(route("10.0.2.0/24", "10.0.1.2", "eth0"));
    r.neigh.insert("10.0.1.2 eth0".into(), mac_pc.into());
    r.nft = clean_nft("table ip x {\n chain c {\n  counter packets 5 bytes 300 accept\n }\n}");
    let mut pc = NodeState::default();
    pc.ifaces.insert("eth0".into(), iface(mac_pc, "10.0.1.2/24"));
    pc.services.insert("Nginx".into(), true);
    NetState {
        nodes: [("r1".to_string(), r), ("pc1".to_string(), pc)].into(),
    }
}

#[test]
fn ombyggt_nat_med_nya_mac_adresser_ar_lika() {
    let t = lab();
    let mut after = state("02:00:00:00:00:0a", "02:00:00:00:00:0b");
    after.nodes.get_mut("r1").unwrap().nft =
        clean_nft("table ip x {\n chain c {\n  counter packets 9999 bytes 1 accept\n }\n}");
    // Grannar som inte finns just nu räknas inte.
    after.nodes.get_mut("r1").unwrap().neigh.clear();
    let d = compare(
        &snap(&t, Some(state("02:00:00:00:00:01", "02:00:00:00:00:02"))),
        &snap(&t, Some(after)),
    );
    assert!(d.is_empty(), "{}", d.text());
}

#[test]
fn andrad_rutt_och_urdragen_kabel() {
    let t = lab();
    let a = state("02:00:00:00:00:01", "02:00:00:00:00:02");
    let mut b = a.clone();
    let r = b.nodes.get_mut("r1").unwrap();
    r.routes = [route("10.0.2.0/24", "10.0.1.9", "eth0")].into();
    let pc = b.nodes.get_mut("pc1").unwrap();
    let e = pc.ifaces.get_mut("eth0").unwrap();
    e.admin_up = false;
    e.carrier = false;
    pc.services.insert("Nginx".into(), false);
    let r = b.nodes.get_mut("r1").unwrap();
    r.ifaces.get_mut("eth0").unwrap().carrier = false;
    let d = compare(&snap(&t, Some(a)), &snap(&t, Some(b)));
    assert_eq!(
        d.lines(),
        vec![
            "pc1: eth0 har stängts av (länken är nere)",
            "pc1: Nginx kör inte längre",
            "r1: rutten 10.0.2.0/24 går nu via 10.0.1.9 i stället för via 10.0.1.2",
        ]
    );
}

#[test]
fn flyttad_mac_adress_och_utan_lage() {
    let t = lab();
    let mut a = state("02:00:00:00:00:01", "02:00:00:00:00:02");
    let mut sw = NodeState::default();
    sw.macs.insert(MacState {
        mac: "02:00:00:00:00:02".into(),
        vlan: None,
        port: "v-a".into(),
        fixed: false,
    });
    a.nodes.insert("sw".into(), sw.clone());
    let mut b = a.clone();
    let m = sw.macs.pop_first().unwrap();
    b.nodes.get_mut("sw").unwrap().macs = [MacState {
        port: "v-b".into(),
        ..m
    }]
    .into();
    let d = compare(&snap(&t, Some(a)), &snap(&t, Some(b.clone())));
    assert_eq!(
        d.lines(),
        vec!["sw: MAC-adressen pc1 eth0 har flyttat från v-a till v-b"]
    );
    let d = compare(&snap(&t, None), &snap(&t, Some(b)));
    assert!(d.is_empty() && d.notes[0].contains("inget sparat läge"));
}

#[test]
fn flodens_raknare_och_portnummer_forsvinner() {
    let names = [("3".to_string(), "v-a".to_string())].into();
    let f = clean_flows(
        "NXST_FLOW reply (xid=0x4):\n cookie=0x0, duration=12.3s, table=0, n_packets=4, n_bytes=300, idle_age=1, priority=10,in_port=3 actions=output:3\n",
        &names,
    );
    assert_eq!(
        f.into_iter().collect::<Vec<_>>(),
        vec!["table=0 priority=10,in_port=v-a actions=output:v-a"]
    );
    assert_eq!(
        stable_addr("fd00::200:ff:fe00:1/64", "00:00:00:00:00:01").as_str(),
        "fd00:: (av MAC-adressen)/64"
    );
}
