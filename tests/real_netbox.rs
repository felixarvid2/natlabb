//! Mot ett riktigt NetBox (3.7 eller 4.x). Körs när `NATLABB_REAL=1` och
//! `NATLABB_NETBOX_URL` och `NATLABB_NETBOX_TOKEN_FILE` är satta, annars
//! skrivs `SKIPPAR`. Testet skapar sin egen site, roll och typ och egna nät
//! i 10.x, så att det kan köras flera gånger mot samma NetBox. Det tar inte
//! bort något: kör det mot ett NetBox som får bli skräpigt.

use natlabb::model::{NodeKind, SubIface, Topology, VlanMode};
use natlabb::netbox::client::{Base, Client, Method};
use natlabb::netbox::lamna::{self, Options, Status};
use natlabb::netbox::read::{self, Scope};
use natlabb::netbox::{hamta, token_file};
use serde_json::{Value, json};

fn netbox() -> Option<Client> {
    if std::env::var("NATLABB_REAL").as_deref() != Ok("1") {
        eprintln!("SKIPPAR: NATLABB_REAL är inte 1");
        return None;
    }
    let (Ok(url), Ok(file)) = (
        std::env::var("NATLABB_NETBOX_URL"),
        std::env::var("NATLABB_NETBOX_TOKEN_FILE"),
    ) else {
        eprintln!("SKIPPAR: inget NetBox (NATLABB_NETBOX_URL och NATLABB_NETBOX_TOKEN_FILE)");
        return None;
    };
    let token = token_file(std::path::Path::new(&file)).unwrap();
    Some(Client::connect(Base::parse(&url).unwrap(), &token, true).unwrap())
}

fn post(c: &Client, path: &str, body: Value) -> u64 {
    c.send(Method::Post, path, &body).unwrap()["id"].as_u64().unwrap()
}

/// pc1 (VLAN 10) och pc2 (VLAN 20) på en switch, och en router på en pinne.
fn lab(tag: &str, net: u8, vid: u16) -> Topology {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let pc1 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let pc2 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    for (id, name) in [(sw, "sw"), (pc1, "pca"), (pc2, "pcb"), (r, "rt")] {
        t.node_mut(id).unwrap().name = format!("{name}{tag}");
    }
    t.node_mut(sw)
        .unwrap()
        .switch
        .vlan_names
        .insert(vid, format!("Kontor{tag}"));
    for (node, port, v, host) in [(pc1, "s1", vid, 10), (pc2, "s2", vid + 1, 20)] {
        let l = t.add_link(sw, node);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = port.into();
        l.a.iface.vlan = VlanMode::Access(v);
        l.b.iface.name = "eth0".into();
        l.b.iface.addrs = vec![
            format!("10.{net}.{}.{host}/24", v - vid + 1),
            format!("fd{net:02x}:{}::{host}/64", v - vid + 1),
        ];
    }
    let l = t.add_link(sw, r);
    let l = t.link_mut(l).unwrap();
    l.a.iface.name = "s3".into();
    l.a.iface.vlan = VlanMode::Trunk(vec![vid, vid + 1]);
    l.b.iface.name = "eth0".into();
    l.b.iface.vlans = [(vid, 1), (vid + 1, 2)]
        .map(|(v, n)| SubIface {
            vid: v,
            addrs: vec![format!("10.{net}.{n}.1/24")],
            ..Default::default()
        })
        .to_vec();
    t
}

fn count(p: &lamna::Plan) -> [usize; 4] {
    Status::ALL.map(|s| p.count(s))
}

#[test]
fn lamna_hamta_och_jamfor_mot_ett_riktigt_netbox() {
    let Some(c) = netbox() else { return };
    eprintln!("NetBox {}", c.version());
    let id = std::process::id();
    let seed = (id % 200) as u8 + 20;
    let tag = format!("{:04}", id % 10000);
    let vid = 100 + (id % 1000) as u16 * 2;
    let site = post(
        &c,
        "/api/dcim/sites/",
        json!({"name": format!("Prov{id}"), "slug": format!("prov{id}")}),
    );
    let maker = post(
        &c,
        "/api/dcim/manufacturers/",
        json!({"name": format!("Tillv{id}"), "slug": format!("tillv{id}")}),
    );
    post(
        &c,
        "/api/dcim/device-types/",
        json!({"manufacturer": maker, "model": format!("Typ{id}"), "slug": format!("typ{id}")}),
    );
    post(
        &c,
        "/api/dcim/device-roles/",
        json!({"name": format!("Roll{id}"), "slug": format!("roll{id}"), "color": "00ff00"}),
    );
    let options = Options {
        site: format!("prov{id}"),
        role: format!("roll{id}"),
        device_type: format!("Typ{id}"),
    };

    // Ett nät och en VLAN som någon annan har gjort.
    let foreign = format!("10.{seed}.9.0/24");
    post(
        &c,
        "/api/ipam/prefixes/",
        json!({"prefix": foreign, "status": "active"}),
    );
    let mut t = lab(&tag, seed, vid);
    let sw = t.nodes[0].id;
    let extra = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    t.node_mut(extra).unwrap().name = format!("px{tag}");
    let l = t.add_link(sw, extra);
    let l = t.link_mut(l).unwrap();
    l.b.iface.name = "eth0".into();
    l.b.iface.addrs = vec![format!("10.{seed}.9.5/24")];

    let plan = lamna::plan(&c, &t, &options).unwrap();
    eprintln!("{}", plan.lines().join("\n"));
    assert_eq!(plan.count(Status::Conflict), 1, "prefixet utan taggen");
    let done = lamna::execute(&c, &plan).unwrap();
    assert!(done.len() > 10, "{done:?}");
    let again = lamna::plan(&c, &t, &options).unwrap();
    assert_eq!(
        (
            again.count(Status::Create),
            again.count(Status::Change),
            again.count(Status::Conflict)
        ),
        (0, 0, 1),
        "en andra körning får inte ändra något:\n{}",
        again.lines().join("\n")
    );
    assert!(lamna::execute(&c, &again).unwrap().is_empty());

    // Det egna ändras, det andras inte.
    let mut changed = t.clone();
    changed.nodes[0]
        .switch
        .vlan_names
        .insert(vid, format!("Lager{tag}"));
    changed.links[0].b.iface.addrs[0] = format!("10.{seed}.1.10/25");
    let plan = lamna::plan(&c, &changed, &options).unwrap();
    assert_eq!(plan.count(Status::Change), 2, "{}", plan.lines().join("\n"));
    lamna::execute(&c, &plan).unwrap();
    let after = lamna::plan(&c, &changed, &options).unwrap();
    assert_eq!(count(&after)[..2], [0, 0], "{}", after.lines().join("\n"));

    // En kabel, så att ritningen får den.
    let ends = |device: &str, iface: &str| -> u64 {
        let d = c
            .list(&format!("/api/dcim/devices/?site_id={site}&name={device}"))
            .unwrap()[0]["id"]
            .as_u64()
            .unwrap();
        c.list(&format!("/api/dcim/interfaces/?device_id={d}&name={iface}"))
            .unwrap()[0]["id"]
            .as_u64()
            .unwrap()
    };
    let a = ends(&format!("sw{tag}"), "s1");
    let b = ends(&format!("pca{tag}"), "eth0");
    post(
        &c,
        "/api/dcim/cables/",
        json!({
            "a_terminations": [{"object_type": "dcim.interface", "object_id": a}],
            "b_terminations": [{"object_type": "dcim.interface", "object_id": b}],
        }),
    );

    let f = read::fetch(&c, &Scope::Site(format!("prov{id}"))).unwrap();
    eprintln!("{}", f.summary());
    assert_eq!((f.devices.len(), f.cables.len()), (5, 1), "{}", f.summary());
    assert!(f.addresses.len() >= 7, "{}", f.summary());
    assert_eq!(f.prefixes.len(), 5, "{:?}", f.prefixes);
    let (changes, notes) = hamta::changes(&changed, &f);
    assert!(changes.is_empty(), "{changes:?} {notes:?}");
    let (changes, _) = hamta::changes(&t, &f);
    assert_eq!(changes.len(), 1, "{changes:?}");
    let mut old = t.clone();
    assert_eq!(hamta::apply(&mut old, &changes), 1);

    let made = hamta::drawing(&f).unwrap();
    eprintln!("{}", made.report.lines().join("\n"));
    assert!(made.topo.nodes.len() >= 5);
    assert!(!made.topo.links.is_empty());
    let text = made.topo.to_json().unwrap();
    for want in [
        format!("10.{seed}.1.10/25"),
        format!("10.{seed}.2.1/24"),
        format!("fd{seed:02x}:2::20/64"),
    ] {
        assert!(text.contains(&want), "{want} saknas");
    }
    assert!(made.topo.links.iter().any(|l| {
        let names = [l.a.node, l.b.node].map(|n| made.topo.node(n).unwrap().name.clone());
        names.contains(&format!("sw{tag}")) && names.contains(&format!("pca{tag}"))
    }));

    // Efter prefix.
    let f = read::fetch(&c, &Scope::new(None, Some(&format!("10.{seed}.0.0/16"))).unwrap()).unwrap();
    assert!(f.devices.len() >= 4 && !f.vlans.is_empty(), "{}", f.summary());
    // Fel token.
    let e = Client::connect(c.base().clone(), "0123456789012345678901234567890123456789", true).unwrap_err();
    assert!(e.text.contains("Token godtogs inte"), "{e}");
}
