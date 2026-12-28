//! En låtsasserver i NetBox format på 127.0.0.1, och tester mot den.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::client::{Base, Client};
use super::lamna::{self, Options, Status};
use super::read::{self, Scope, split};
use super::{Store, hamta};
use crate::model::{NodeKind, Topology, VlanMode};

const TOKEN: &str = "0123456789abcdef0123456789abcdef01234567";

#[derive(Default)]
struct State {
    tables: BTreeMap<String, Vec<Value>>,
    next_id: u64,
    version: String,
    /// Rader per sida.
    page: usize,
    /// (metod, sökväg, Authorization).
    log: Vec<(String, String, String)>,
    /// `next` pekar dit i stället.
    next_host: Option<String>,
    redirect_to: Option<String>,
    forbid_tags: bool,
}

struct Fake {
    state: Arc<Mutex<State>>,
    url: String,
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn host_of(a: &str) -> String {
    a.split('/').next().unwrap_or("").to_string()
}

fn inside(address: &str, net: &str) -> bool {
    let (Some((ip, _)), Some((n, len))) = (split(address), split(net)) else {
        return false;
    };
    read::network(ip, len) == read::network(n, len)
}

/// Raderna som stämmer med alla filter: flera värden för en nyckel är ELLER.
fn matches(table: &str, row: &Value, query: &[(String, String)]) -> bool {
    let mut keys: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (k, v) in query {
        if !matches!(k.as_str(), "limit" | "offset") {
            keys.entry(k).or_default().push(v);
        }
    }
    keys.iter().all(|(&k, values)| {
        values.iter().any(|&v| {
            let same = |x: &Value| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(v));
            let num = |x: &Value| x.as_u64().is_some_and(|x| x.to_string() == v);
            match k {
                "id" => num(&row["id"]),
                "name__ie" => same(&row["name"]),
                "model__ie" => same(&row["model"]),
                "slug" => same(&row["slug"]),
                "vid" => num(&row["vid"]),
                "prefix" => same(&row["prefix"]),
                "within_include" => inside(row["prefix"].as_str().unwrap_or(""), v),
                "address" => host_of(row["address"].as_str().unwrap_or("")) == v,
                "parent" => inside(row["address"].as_str().unwrap_or(""), v),
                "site_id" => match table {
                    "ipam/prefixes" => {
                        num(&row["site"]["id"]) || (row["scope_type"] == "dcim.site" && num(&row["scope_id"]))
                    }
                    _ => num(&row["site"]["id"]) || num(&row["site_id"]),
                },
                "device_id" => match table {
                    "dcim/interfaces" => num(&row["device"]["id"]),
                    "ipam/ip-addresses" => num(&row["assigned_object"]["device"]["id"]),
                    _ => {
                        num(&row["a_terminations"][0]["object"]["device"]["id"])
                            || num(&row["b_terminations"][0]["object"]["device"]["id"])
                    }
                },
                other => panic!("okänt filter {other} på {table}"),
            }
        })
    })
}

impl State {
    fn row(&self, table: &str, id: u64) -> Option<&Value> {
        self.tables.get(table)?.iter().find(|r| r["id"] == id)
    }

    fn add(&mut self, table: &str, mut row: Value) -> u64 {
        self.next_id += 1;
        row["id"] = json!(self.next_id);
        self.tables.entry(table.into()).or_default().push(row);
        self.next_id
    }

    /// Det som skickats in, i den form NetBox svarar med.
    fn store(&self, table: &str, row: &mut Value, body: &Value) {
        for (k, v) in body.as_object().unwrap() {
            row[k] = match k.as_str() {
                "status" | "mode" | "type" => json!({"value": v}),
                "site" | "device" | "role" | "device_type" => json!({"id": v}),
                "vlan" | "untagged_vlan" => self.vlan(v),
                "tagged_vlans" => Value::Array(v.as_array().unwrap().iter().map(|v| self.vlan(v)).collect()),
                _ => v.clone(),
            };
        }
        if table == "ipam/ip-addresses"
            && row["assigned_object_type"] == "dcim.interface"
            && let Some(iface) = row["assigned_object_id"]
                .as_u64()
                .and_then(|i| self.row("dcim/interfaces", i))
        {
            row["assigned_object"] =
                json!({"id": iface["id"], "name": iface["name"], "device": iface["device"]});
        }
    }

    fn vlan(&self, id: &Value) -> Value {
        match id.as_u64().and_then(|i| self.row("ipam/vlans", i)) {
            Some(v) => json!({"id": v["id"], "vid": v["vid"], "name": v["name"]}),
            None => Value::Null,
        }
    }
}

fn handle(state: &mut State, method: &str, target: &str, body: &str, base: &str) -> (u16, String, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect();
    if let Some(to) = &state.redirect_to {
        return (302, to.clone(), json!({}));
    }
    let path = path.trim_start_matches("/api/").trim_end_matches('/').to_string();
    if path == "status" {
        return (200, String::new(), json!({"netbox-version": state.version}));
    }
    let parts: Vec<&str> = path.split('/').collect();
    let table = parts[..2].join("/");
    match (method, parts.get(2)) {
        ("GET", None) => {
            let rows: Vec<Value> = state
                .tables
                .get(&table)
                .into_iter()
                .flatten()
                .filter(|r| matches(&table, r, &query))
                .cloned()
                .collect();
            let offset: usize = query
                .iter()
                .find(|q| q.0 == "offset")
                .and_then(|q| q.1.parse().ok())
                .unwrap_or(0);
            let limit: usize = query
                .iter()
                .find(|q| q.0 == "limit")
                .and_then(|q| q.1.parse().ok())
                .unwrap_or(50)
                .min(state.page);
            let next = (offset + limit < rows.len()).then(|| {
                let host = state.next_host.clone().unwrap_or_else(|| base.to_string());
                let mut q: Vec<String> = query
                    .iter()
                    .filter(|q| q.0 != "offset")
                    .map(|(k, v)| format!("{k}={}", super::client::encode(v)))
                    .collect();
                q.push(format!("offset={}", offset + limit));
                format!("{host}/api/{table}/?{}", q.join("&"))
            });
            let page: Vec<Value> = rows.iter().skip(offset).take(limit).cloned().collect();
            (
                200,
                String::new(),
                json!({"count": rows.len(), "next": next, "previous": null, "results": page}),
            )
        }
        ("POST", None) => {
            if table == "extras/tags" && state.forbid_tags {
                return (
                    403,
                    String::new(),
                    json!({"detail": "You do not have permission to perform this action."}),
                );
            }
            let body: Value = serde_json::from_str(body).unwrap();
            if table != "extras/tags" {
                for t in body["tags"].as_array().expect("allt som skapas har taggen") {
                    let known = state
                        .tables
                        .get("extras/tags")
                        .into_iter()
                        .flatten()
                        .any(|x| x["slug"] == t["slug"]);
                    if !known {
                        return (400, String::new(), json!({"tags": ["Related object not found"]}));
                    }
                }
            }
            let mut row = json!({});
            state.store(&table, &mut row, &body);
            let id = state.add(&table, row);
            (201, String::new(), state.row(&table, id).unwrap().clone())
        }
        ("PATCH", Some(id)) => {
            let id: u64 = id.parse().unwrap();
            let body: Value = serde_json::from_str(body).unwrap();
            let mut row = state.row(&table, id).unwrap().clone();
            state.store(&table, &mut row, &body);
            for r in state.tables.get_mut(&table).unwrap() {
                if r["id"] == id {
                    *r = row.clone();
                }
            }
            (200, String::new(), row)
        }
        other => panic!("{other:?} {path}"),
    }
}

impl Fake {
    fn start(version: &str) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            version: version.into(),
            page: 2,
            ..Default::default()
        }));
        let (shared, base) = (state.clone(), url.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let (shared, base) = (shared.clone(), base.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut words = line.split_whitespace();
                    let (method, target) = (
                        words.next().unwrap().to_string(),
                        words.next().unwrap().to_string(),
                    );
                    let (mut auth, mut len) = (String::new(), 0);
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        let Some((k, v)) = h.trim_end().split_once(": ") else {
                            break;
                        };
                        match k.to_ascii_lowercase().as_str() {
                            "authorization" => auth = v.to_string(),
                            "content-length" => len = v.parse().unwrap(),
                            _ => {}
                        }
                    }
                    let mut body = vec![0; len];
                    reader.read_exact(&mut body).unwrap();
                    let mut st = shared.lock().unwrap();
                    st.log.push((method.clone(), target.clone(), auth.clone()));
                    let (status, location, value) = if auth == format!("Token {TOKEN}") {
                        handle(&mut st, &method, &target, &String::from_utf8_lossy(&body), &base)
                    } else {
                        (403, String::new(), json!({"detail": "Invalid token"}))
                    };
                    let text = value.to_string();
                    let location = if location.is_empty() {
                        String::new()
                    } else {
                        format!("Location: {location}\r\n")
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                });
            }
        });
        Fake { state, url }
    }

    fn client(&self) -> Client {
        Client::connect(Base::parse(&self.url).unwrap(), TOKEN, true).unwrap()
    }

    fn add(&self, table: &str, row: Value) -> u64 {
        self.state.lock().unwrap().add(table, row)
    }

    fn rows(&self, table: &str) -> Vec<Value> {
        self.state
            .lock()
            .unwrap()
            .tables
            .get(table)
            .cloned()
            .unwrap_or_default()
    }

    fn writes(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| l.0 != "GET")
            .count()
    }

    fn site(&self) -> u64 {
        self.add("dcim/sites", json!({"name": "Labbet", "slug": "labbet"}))
    }

    fn role_and_type(&self) {
        self.add("dcim/device-roles", json!({"name": "Nät", "slug": "nat"}));
        self.add(
            "dcim/device-types",
            json!({"model": "Virtuell", "slug": "virtuell"}),
        );
    }
}

/// pc1 (VLAN 10) och pc2 (VLAN 20) på en switch, och en router på en pinne.
fn lab() -> Topology {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let pc1 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let pc2 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    t.node_mut(sw).unwrap().name = "sw1".into();
    t.node_mut(sw)
        .unwrap()
        .switch
        .vlan_names
        .insert(10, "Kontor".into());
    for (id, name) in [(pc1, "pc1"), (pc2, "pc2"), (r, "r1")] {
        t.node_mut(id).unwrap().name = name.into();
    }
    for (node, port, vid, addr) in [
        (pc1, "s1", 10, "10.77.10.10/24"),
        (pc2, "s2", 20, "10.77.20.10/24"),
    ] {
        let l = t.add_link(sw, node);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = port.into();
        l.a.iface.vlan = VlanMode::Access(vid);
        l.b.iface.name = "eth0".into();
        l.b.iface.addrs = vec![addr.into()];
    }
    let l = t.add_link(sw, r);
    let l = t.link_mut(l).unwrap();
    l.a.iface.name = "s3".into();
    l.a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
    l.b.iface.name = "eth0".into();
    l.b.iface.addrs = vec![];
    l.b.iface.vlans = [(10, "10.77.10.1/24"), (20, "10.77.20.1/24")]
        .map(|(vid, a)| crate::model::SubIface {
            vid,
            addrs: vec![a.into()],
            ..Default::default()
        })
        .to_vec();
    t
}

fn only_ips() -> Options {
    Options {
        site: "labbet".into(),
        ..Default::default()
    }
}

fn with_devices() -> Options {
    Options {
        site: "Labbet".into(),
        role: "nat".into(),
        device_type: "Virtuell".into(),
    }
}

fn lines(p: &lamna::Plan, s: Status) -> Vec<String> {
    p.items
        .iter()
        .filter(|i| i.status == s)
        .map(|i| i.line())
        .collect()
}

/// Lämnar och kontrollerar att en andra körning inte ändrar något.
fn export_twice(fake: &Fake, t: &Topology, o: &Options) -> lamna::Plan {
    let client = fake.client();
    let plan = lamna::plan(&client, t, o).unwrap();
    assert_eq!(fake.writes(), 0, "torrkörningen får inte skriva");
    let done = lamna::execute(&client, &plan).unwrap();
    assert!(!done.is_empty());
    let writes = fake.writes();
    let again = lamna::plan(&client, t, o).unwrap();
    assert_eq!(again.count(Status::Create), 0, "{:?}", again.lines());
    assert_eq!(again.count(Status::Change), 0, "{:?}", again.lines());
    assert!(!again.writes());
    assert!(lamna::execute(&client, &again).unwrap().is_empty());
    assert_eq!(fake.writes(), writes);
    plan
}

#[test]
fn lamna_och_en_andra_korning_andrar_inget() {
    let fake = Fake::start("4.2.9");
    let site = fake.site();
    let plan = export_twice(&fake, &lab(), &only_ips());
    assert_eq!(
        lines(&plan, Status::Create)[0],
        "Tagg natlabb: märker det Nätlabb skapar"
    );
    assert_eq!(fake.rows("ipam/vlans").len(), 2);
    assert!(
        fake.rows("ipam/vlans")
            .iter()
            .any(|v| v["name"] == "Kontor" && v["site"]["id"] == site)
    );
    let prefixes = fake.rows("ipam/prefixes");
    assert_eq!(prefixes.len(), 2);
    // Från 4.2: platsen i scope_type och scope_id, inte i site.
    assert!(
        prefixes
            .iter()
            .all(|p| p["scope_type"] == "dcim.site" && p["scope_id"] == site)
    );
    assert!(
        prefixes
            .iter()
            .all(|p| p.get("site").is_none() && p["vlan"]["vid"].is_u64())
    );
    assert_eq!(fake.rows("ipam/ip-addresses").len(), 4);
    assert!(fake.rows("dcim/devices").is_empty());
    assert!(
        fake.rows("ipam/ip-addresses")
            .iter()
            .all(|a| a["tags"][0]["slug"] == "natlabb")
    );
}

#[test]
fn netbox_37_har_site_och_enheter_far_granssnitt() {
    let fake = Fake::start("3.7.8");
    let site = fake.site();
    fake.role_and_type();
    export_twice(&fake, &lab(), &with_devices());
    assert!(
        fake.rows("ipam/prefixes")
            .iter()
            .all(|p| p["site"]["id"] == site && p.get("scope_type").is_none())
    );
    assert_eq!(fake.rows("dcim/devices").len(), 4);
    let ifaces = fake.rows("dcim/interfaces");
    let sub = ifaces.iter().find(|i| i["name"] == "eth0.10").unwrap();
    assert_eq!(sub["type"]["value"], "virtual");
    assert_eq!(sub["tagged_vlans"][0]["vid"], 10);
    let access = ifaces.iter().find(|i| i["name"] == "s1").unwrap();
    assert_eq!(
        (
            access["mode"]["value"].as_str(),
            access["untagged_vlan"]["vid"].as_u64()
        ),
        (Some("access"), Some(10))
    );
    let ips = fake.rows("ipam/ip-addresses");
    assert!(
        ips.iter().all(|a| a["assigned_object_type"] == "dcim.interface"),
        "{ips:?}"
    );
}

#[test]
fn det_som_inte_ar_natlabbs_krockar_och_rors_inte() {
    let fake = Fake::start("4.2.0");
    fake.site();
    let other = fake.add("ipam/vlans", json!({"vid": 10, "name": "Annat", "tags": []}));
    fake.add(
        "ipam/prefixes",
        json!({"prefix": "10.77.10.0/24", "scope_type": null, "tags": []}),
    );
    fake.add(
        "ipam/ip-addresses",
        json!({"address": "10.77.10.10/16", "tags": []}),
    );
    fake.add(
        "ipam/ip-addresses",
        json!({"address": "10.77.20.10/24", "tags": []}),
    );
    let client = fake.client();
    let plan = lamna::plan(&client, &lab(), &only_ips()).unwrap();
    let conflicts = lines(&plan, Status::Conflict);
    assert_eq!(conflicts.len(), 3, "{:?}", plan.lines());
    assert!(
        lines(&plan, Status::Same)
            .iter()
            .any(|l| l.contains("10.77.20.10/24"))
    );
    lamna::execute(&client, &plan).unwrap();
    let vlans = fake.rows("ipam/vlans");
    assert!(vlans.iter().any(|v| v["id"] == other && v["name"] == "Annat"));
    assert!(
        fake.rows("ipam/ip-addresses")
            .iter()
            .any(|a| a["address"] == "10.77.10.10/16")
    );
    assert!(
        fake.state
            .lock()
            .unwrap()
            .log
            .iter()
            .all(|l| l.0 != "PATCH" && l.0 != "DELETE")
    );
}

#[test]
fn det_egna_andras_nar_labbet_andras() {
    let fake = Fake::start("4.2.9");
    fake.site();
    export_twice(&fake, &lab(), &only_ips());
    let mut t = lab();
    let sw = t.nodes.iter().position(|n| n.name == "sw1").unwrap();
    t.nodes[sw].switch.vlan_names.insert(10, "Lager".into());
    t.links[0].b.iface.addrs = vec!["10.77.10.10/25".into()];
    let client = fake.client();
    let plan = lamna::plan(&client, &t, &only_ips()).unwrap();
    let changes = lines(&plan, Status::Change);
    assert_eq!(changes.len(), 2, "{:?}", plan.lines());
    lamna::execute(&client, &plan).unwrap();
    assert!(fake.rows("ipam/vlans").iter().any(|v| v["name"] == "Lager"));
    assert!(
        fake.rows("ipam/ip-addresses")
            .iter()
            .any(|a| a["address"] == "10.77.10.10/25")
    );
    assert!(
        lamna::plan(&client, &t, &only_ips())
            .unwrap()
            .count(Status::Change)
            == 0
    );
}

#[test]
fn utan_ratt_att_skapa_taggen_skrivs_ingenting() {
    let fake = Fake::start("4.1.0");
    fake.site();
    fake.state.lock().unwrap().forbid_tags = true;
    let client = fake.client();
    let plan = lamna::plan(&client, &lab(), &only_ips()).unwrap();
    let e = lamna::execute(&client, &plan).unwrap_err();
    assert!(e.contains("Taggen natlabb") && e.contains("ingenting"), "{e}");
    assert_eq!(fake.writes(), 1);
    assert!(fake.rows("ipam/vlans").is_empty());
}

#[test]
fn hamta_ger_en_ritning_och_foreslar_andringar() {
    let fake = Fake::start("4.2.9");
    fake.site();
    fake.role_and_type();
    export_twice(&fake, &lab(), &with_devices());
    let client = fake.client();
    let f = read::fetch(&client, &Scope::new(Some("labbet"), None).unwrap()).unwrap();
    assert_eq!((f.devices.len(), f.addresses.len(), f.vlans.len()), (4, 4, 2));
    // Sidindelningen: två rader per sida.
    assert!(
        fake.state
            .lock()
            .unwrap()
            .log
            .iter()
            .any(|l| l.1.contains("offset=2"))
    );

    let made = hamta::drawing(&f).unwrap();
    let t = &made.topo;
    assert_eq!(t.nodes.len(), 4, "{:?}", made.report);
    let addrs: Vec<&String> = t
        .links
        .iter()
        .flat_map(|l| [&l.a.iface, &l.b.iface])
        .flat_map(|i| i.addrs.iter().chain(i.vlans.iter().flat_map(|s| s.addrs.iter())))
        .collect();
    for want in [
        "10.77.10.10/24",
        "10.77.20.10/24",
        "10.77.10.1/24",
        "10.77.20.1/24",
    ] {
        assert!(
            addrs.iter().any(|a| *a == want),
            "{want}: {addrs:?} {:?}",
            made.report
        );
    }

    let mut mine = lab();
    let (changes, _) = hamta::changes(&mine, &f);
    assert!(changes.is_empty(), "{changes:?}");
    mine.links[0].b.iface.addrs = vec!["192.168.1.5/24".into(), "fd00::5/64".into()];
    let (changes, _) = hamta::changes(&mine, &f);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].new, ["10.77.10.10/24", "fd00::5/64"]);
    assert_eq!(hamta::apply(&mut mine, &changes), 1);
    assert!(hamta::changes(&mine, &f).0.is_empty());
    // En gammal ändring görs inte en gång till.
    assert_eq!(hamta::apply(&mut mine, &changes), 0);

    // Efter ett prefix: samma enheter.
    let f = read::fetch(&client, &Scope::new(None, Some("10.77.0.0/16")).unwrap()).unwrap();
    // Switchen har inga adresser och kommer inte med.
    assert_eq!((f.prefixes.len(), f.devices.len()), (2, 3));
}

#[test]
fn kablar_fran_netbox_dras_i_ritningen() {
    let fake = Fake::start("3.7.8");
    let site = fake.site();
    let mut ifaces = Vec::new();
    for name in ["kant-a", "kant-b"] {
        let d = fake.add("dcim/devices", json!({"name": name, "site": {"id": site}, "role": {"id": 1, "name": "Router", "slug": "router"}}));
        let i = fake.add(
            "dcim/interfaces",
            json!({"name": "GigabitEthernet0/1", "device": {"id": d}, "enabled": true}),
        );
        ifaces.push(json!([{"object_type": "dcim.interface", "object_id": i,
            "object": {"id": i, "name": "GigabitEthernet0/1", "device": {"id": d, "name": name}}}]));
    }
    fake.add(
        "dcim/cables",
        json!({"site_id": site, "a_terminations": ifaces[0], "b_terminations": ifaces[1]}),
    );
    let f = read::fetch(&fake.client(), &Scope::Site("Labbet".into())).unwrap();
    assert_eq!(f.cables.len(), 1);
    let made = hamta::drawing(&f).unwrap();
    assert_eq!(made.topo.links.len(), 1, "{:?}", made.report);
    assert!(
        !made.report.assumed.iter().any(|a| a.contains("antagen")),
        "{:?}",
        made.report.assumed
    );
}

#[test]
fn next_till_en_annan_vard_foljs_inte() {
    let fake = Fake::start("4.2.9");
    let other = Fake::start("4.2.9");
    for n in 0..5 {
        fake.add(
            "dcim/sites",
            json!({"name": format!("s{n}"), "slug": format!("s{n}")}),
        );
    }
    // Samma dator under ett annat namn räknas som en annan värd.
    fake.state.lock().unwrap().next_host = Some(other.url.replace("127.0.0.1", "localhost"));
    let e = fake.client().list("/api/dcim/sites/").unwrap_err();
    assert!(e.text.contains("annan värd"), "{e}");
    assert!(
        other.state.lock().unwrap().log.is_empty(),
        "token skickades till en annan värd"
    );
}

#[test]
fn omdirigering_foljs_inte_och_token_foljer_inte_med() {
    let fake = Fake::start("4.2.9");
    let other = Fake::start("4.2.9");
    fake.state.lock().unwrap().redirect_to = Some(format!(
        "{}/api/status/",
        other.url.replace("127.0.0.1", "localhost")
    ));
    let e = Client::connect(Base::parse(&fake.url).unwrap(), TOKEN, true).unwrap_err();
    assert_eq!(e.status, 302);
    assert!(
        e.text.contains("skickar vidare") && !e.text.contains(TOKEN),
        "{e}"
    );
    assert!(other.state.lock().unwrap().log.is_empty());
}

#[test]
fn fel_token_version_och_adress_ger_begripliga_fel() {
    let fake = Fake::start("4.2.9");
    let e = Client::connect(Base::parse(&fake.url).unwrap(), "felfelfel", true).unwrap_err();
    assert_eq!(e.status, 403);
    assert!(
        e.text.contains("Token godtogs inte")
            && e.text.contains("Invalid token")
            && !e.text.contains("felfelfel")
    );
    for old in ["2.11.0", "3.6.9", "5.0.0"] {
        let fake = Fake::start(old);
        let e = Client::connect(Base::parse(&fake.url).unwrap(), TOKEN, true).unwrap_err();
        assert!(e.text.contains("Okänd version"), "{e}");
    }
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let e = Client::connect(Base::parse(&closed).unwrap(), TOKEN, true).unwrap_err();
    assert!(e.text.contains("Kunde inte nå"), "{e}");
}

#[test]
fn token_sparas_privat_och_hor_till_adressen() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("natlabb-netbox-{}", std::process::id()));
    let store = Store {
        settings: dir.join("netbox.json"),
        keys: dir.join("keys.json"),
    };
    let fake = Fake::start("4.2.9");
    let base = Base::parse(&fake.url).unwrap();
    store.save_token(&base, TOKEN).unwrap();
    assert_eq!(
        std::fs::metadata(&store.keys).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(store.connect(&fake.url, None, true).is_ok());
    // En annan adress får inte den sparade token.
    let other = Fake::start("4.2.9");
    let e = store.connect(&other.url, None, true).unwrap_err();
    assert!(e.contains("ingen sparad token"), "{e}");
    assert!(other.state.lock().unwrap().log.is_empty());
    store.remove_token(&base).unwrap();
    assert!(store.token(&base).unwrap().is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Valet av `http://` sparas med adressen och behöver inte göras om.
#[test]
fn kommandoraden_minns_http_valet() {
    use super::cli::{Login, NetboxCmd, run_with};
    let dir = std::env::temp_dir().join(format!("natlabb-netbox-cli-{}", std::process::id()));
    let store = Store {
        settings: dir.join("netbox.json"),
        keys: dir.join("keys.json"),
    };
    let fake = Fake::start("4.2.9");
    let base = Base::parse(&fake.url).unwrap();
    store.save_token(&base, TOKEN).unwrap();
    let test = |url: Option<&str>, plain, save| {
        let login = Login {
            url: url.map(String::from),
            plain,
            ..Default::default()
        };
        run_with(NetboxCmd::Testa { login, save }, &store)
    };
    let e = test(Some(&fake.url), false, false).unwrap_err().to_string();
    assert!(e.contains("klartext"), "{e}");
    test(Some(&fake.url), true, true).unwrap();
    test(None, false, true).unwrap();
    test(Some(&fake.url), false, false).unwrap();
    // En annan adress ärver inte valet.
    let other = Fake::start("4.2.9");
    store
        .save_token(&Base::parse(&other.url).unwrap(), TOKEN)
        .unwrap();
    assert!(test(Some(&other.url), false, false).is_err());
    assert!(other.state.lock().unwrap().log.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
