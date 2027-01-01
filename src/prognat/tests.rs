//! Enhetstester för tolkarna, trädet och skrivvägen, mot en låtsaserver som
//! ändrar en ritning i minnet.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::gnmi_msg;
use super::netconf::{self, Framer};
use super::proto::Writer;
use super::restconf::{self, Request, Response};
use super::service::{Client, Datastore};
use super::{Tag, data, schema, tree, xml};
use crate::control::Edit;
use crate::ios;
use crate::model::{NodeId, NodeKind, Topology, VlanMode};
use crate::ssh::audit::Outcome;
use crate::ssh::cli::{By, Host};

/// `r1` med två gränssnitt och `sw1` med två portar.
fn lab() -> Topology {
    let mut t = Topology::default();
    let ids: Vec<NodeId> = [
        (NodeKind::Router, "r1"),
        (NodeKind::Switch, "sw1"),
        (NodeKind::Pc, "pc1"),
        (NodeKind::Pc, "pc2"),
    ]
    .iter()
    .map(|(k, name)| {
        let id = t.add_node(*k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.to_string();
        id
    })
    .collect();
    for (a, ai, aa, b, bi, ba) in [
        (0, "eth0", Some("10.0.0.1/24"), 1, "v-r1", None),
        (2, "eth0", Some("10.0.1.10/24"), 0, "eth1", Some("10.0.1.1/24")),
        (3, "eth0", Some("10.0.0.12/24"), 1, "v-pc2", None),
    ] {
        let l = t.add_link(ids[a], ids[b]);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = ai.into();
        link.b.iface.name = bi.into();
        link.a.iface.addrs.extend(aa.map(String::from));
        link.b.iface.addrs.extend(Option::<&str>::map(ba, String::from));
    }
    t
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

#[derive(Default)]
struct State {
    t: Topology,
    log: Vec<(String, Outcome)>,
    lock: Option<u64>,
    killed: Vec<u64>,
    refuse: Option<String>,
}

#[derive(Default)]
struct Fake(Mutex<State>);

impl Fake {
    fn new() -> Fake {
        let f = Fake::default();
        f.0.lock().unwrap().t = lab();
        f
    }

    fn topo(&self) -> Topology {
        self.0.lock().unwrap().t.clone()
    }

    fn client(&self, device: &str, privilege: u8) -> Client<'_> {
        Client {
            host: self,
            by: By {
                session: 7,
                block: 0,
                // r1 kan ha döpts om under testet.
                device: if device == "r1" {
                    lab().nodes[0].id
                } else {
                    id(&self.topo(), device)
                },
                user: "anna".into(),
                peer: "10.0.0.9".into(),
                line: String::new(),
            },
            privilege,
            protocol: "netconf",
        }
    }
}

impl Host for Fake {
    fn view(&self) -> (Arc<Topology>, Option<Arc<Topology>>) {
        let t = Arc::new(self.topo());
        (t.clone(), Some(t))
    }
    fn read(&self, argv: &[String]) -> ios::Output {
        assert_eq!(argv[0], "ip");
        Ok(
            r#"[{"ifname":"eth0","operstate":"UP","address":"02:00:00:00:00:01",
                "stats64":{"rx":{"bytes":100,"packets":2,"errors":0,"dropped":1},
                           "tx":{"bytes":200,"packets":3,"errors":0,"dropped":0}}}]"#
                .into(),
        )
    }
    fn apply(&self, _: &By, edits: Vec<Edit>, note: String) -> Result<String, String> {
        let mut s = self.0.lock().unwrap();
        if let Some(e) = &s.refuse {
            return Err(e.clone());
        }
        let (new, out) = ios::apply(&s.t, &edits, &note)?;
        s.t = new;
        Ok(out)
    }
    fn save(&self, _: &By) -> Result<String, String> {
        Ok(String::new())
    }
    fn vty(&self, _: &By) -> ios::Vty {
        ios::Vty {
            line: 0,
            sessions: Vec::new(),
            uptime: 0,
        }
    }
    fn enable_failed(&self, _: &By) -> bool {
        false
    }
    fn authorize(&self, _: &By, command: &str) -> Result<(), String> {
        match command {
            c if c.starts_with("description forbjudet") => Err("% nekad".into()),
            _ => Ok(()),
        }
    }
    fn audit_command(&self, _: &By, command: &str, outcome: Outcome, _: &str) {
        self.0.lock().unwrap().log.push((command.into(), outcome));
    }
}

impl Datastore for Fake {
    fn lock_running(&self, by: &By) -> Result<(), u64> {
        let mut s = self.0.lock().unwrap();
        match s.lock {
            Some(h) => Err(h),
            None => {
                s.lock = Some(by.session);
                Ok(())
            }
        }
    }
    fn unlock_running(&self, by: &By) -> bool {
        let mut s = self.0.lock().unwrap();
        let own = s.lock == Some(by.session);
        if own {
            s.lock = None;
        }
        own
    }
    fn lock_holder(&self, _: NodeId) -> Option<u64> {
        self.0.lock().unwrap().lock
    }
    fn kill_session(&self, _: &By, id: u64) -> bool {
        self.0.lock().unwrap().killed.push(id);
        id == 9
    }
}

const BASE: &str = netconf::BASE_NS;

/// En session efter hello; svarar på ett anrop i taget.
struct Nc<'a> {
    s: netconf::Session<'a>,
    frame: Framer,
}

impl<'a> Nc<'a> {
    fn new(client: Client<'a>) -> Nc<'a> {
        let mut s = netconf::Session::new(client);
        let mut out = Vec::new();
        let hello = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>urn:ietf:params:netconf:base:1.1\
             </capability></capabilities></hello>]]>]]>"
        );
        assert!(s.feed(hello.as_bytes(), &mut |b| out.push(b)));
        assert!(out.is_empty());
        let mut frame = Framer::default();
        frame.chunked = true;
        Nc { s, frame }
    }

    fn rpc(&mut self, body: &str) -> String {
        let rpc = format!("<rpc message-id=\"1\" xmlns=\"{BASE}\">{body}</rpc>");
        let mut out = Vec::new();
        self.s.feed(&self.frame.frame(&rpc), &mut |b| out.extend(b));
        self.frame.push(&out).unwrap();
        String::from_utf8(self.frame.next_message().unwrap().unwrap()).unwrap()
    }

    fn edit(&mut self, config: &str) -> String {
        self.rpc(&format!(
            "<edit-config><target><running/></target><config>{config}</config></edit-config>"
        ))
    }
}

const IFS: &str = "xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"";
const IPS: &str = "xmlns=\"urn:ietf:params:xml:ns:yang:ietf-ip\"";

#[test]
fn xml_avvisar_dtd_entiteter_och_skrap() {
    let bomb = "<!DOCTYPE a [<!ENTITY x \"yyyy\">]><a>&x;</a>";
    for bad in [
        bomb,
        "<a><!ENTITY x></a>",
        "<a>&x;</a>",
        "<a>&#0;</a>",
        "<a></b>",
        "<a>",
        "<a x=1/>",
        "<p:a/>",
        "<a/><b/>",
        "",
        "<",
        "&",
    ] {
        assert!(xml::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    let deep = "<a>".repeat(100) + &"</a>".repeat(100);
    assert!(xml::parse(deep.as_bytes()).is_err());
    let many = format!("<a>{}</a>", "<b/>".repeat(20_000));
    assert!(xml::parse(many.as_bytes()).is_err());
    assert_eq!(
        xml::parse(b"<?xml version='1.0'?><!-- c --><a>x&lt;&#65;<![CDATA[<]]></a>")
            .unwrap()
            .text,
        "x<A<"
    );
}

/// Slumpade byte och stympade meddelanden får aldrig ge panik.
#[test]
fn tolkarna_tal_skrap() {
    let good = format!(
        "<rpc message-id=\"1\" xmlns=\"{BASE}\"><get><filter type=\"subtree\"><interfaces {IFS}/></filter></get></rpc>"
    );
    let bytes = good.as_bytes();
    for i in 0..bytes.len() {
        let _ = xml::parse(&bytes[..i]);
        let mut other = bytes.to_vec();
        for c in [b'<', b'>', b'&', b'"', 0xff, b'/'] {
            other[i] = c;
            let _ = xml::parse(&other);
        }
    }
    let mut seed = 1u32;
    for _ in 0..3000 {
        let junk: Vec<u8> = (0..40)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let soup = b"<>/!?=\"'&;#ax \n\x00\xc3[]-";
                soup[(seed >> 16) as usize % soup.len()]
            })
            .collect();
        let _ = xml::parse(&junk);
        let _ = serde_json::from_slice::<Value>(&junk);
        for chunked in [false, true] {
            let mut f = Framer::default();
            f.chunked = chunked;
            f.push(&junk).unwrap();
            while let Ok(Some(_)) = f.next_message() {}
        }
        let text = String::from_utf8_lossy(&junk);
        let _ = restconf::data_path(&text);
        let _ = restconf::percent_decode(&text);
        let _ = restconf::base64_decode(&text);
        let _ = super::serve::parse_head(&junk);
    }
}

#[test]
fn inramningen() {
    let mut f = Framer::default();
    f.push(b"<a/>]]>]").unwrap();
    assert_eq!(f.next_message().unwrap(), None);
    f.push(b"]><b/>]]>]]>").unwrap();
    assert_eq!(f.next_message().unwrap().unwrap(), b"<a/>");
    assert_eq!(f.next_message().unwrap().unwrap(), b"<b/>");
    f.chunked = true;
    for b in b"\n#3\n<a/\n#1\n>\n##\n" {
        f.push(&[*b]).unwrap();
    }
    assert_eq!(f.next_message().unwrap().unwrap(), b"<a/>");
    for bad in [
        "x",
        "\n#0\n",
        "\n#a\n",
        "\n##\n",
        "\n#99999999999\n",
        "\n#999999999\n",
    ] {
        let mut f = Framer::default();
        f.chunked = true;
        f.push(bad.as_bytes()).unwrap();
        assert!(f.next_message().is_err(), "{bad:?}");
    }
    // Utan slutmärke får bufferten inte växa hur som helst.
    let mut f = Framer::default();
    let big = vec![b'x'; xml::MESSAGE_MAX + 100];
    f.push(&big).unwrap();
    assert!(f.next_message().is_err());
    assert!(f.push(&big).is_err());
}

#[test]
fn get_och_filter() {
    let fake = Fake::new();
    let mut nc = Nc::new(fake.client("r1", 1));
    let all = nc.rpc("<get/>");
    for want in [
        "<hostname>r1</hostname>",
        "<oper-status>up</oper-status>",
        "<in-octets>100</in-octets>",
        "<prefix-length>24</prefix-length>",
        "ianaift:ethernetCsmacd",
        "message-id=\"1\"",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
    let config = nc.rpc("<get-config><source><running/></source></get-config>");
    assert!(!config.contains("oper-status"), "{config}");
    // Ett innehållsvillkor väljer en post, ett tomt element ett löv.
    let one = nc.rpc(&format!(
        "<get><filter type=\"subtree\"><interfaces {IFS}><interface><name>eth1</name><enabled/></interface></interfaces></filter></get>"
    ));
    assert!(
        one.contains("<name>eth1</name><enabled>true</enabled></interface>"),
        "{one}"
    );
    assert!(!one.contains("eth0") && !one.contains("hostname"), "{one}");
    let none = nc.rpc("<get><filter type=\"subtree\"/></get>");
    assert!(none.contains("<data></data>"), "{none}");
    let xpath = nc.rpc("<get><filter type=\"xpath\" select=\"/\"/></get>");
    assert!(xpath.contains("operation-not-supported"), "{xpath}");
    let candidate = nc.rpc("<get-config><source><candidate/></source></get-config>");
    assert!(candidate.contains("invalid-value"), "{candidate}");
}

#[test]
fn edit_config_merge_replace_delete() {
    let fake = Fake::new();
    let r1 = id(&fake.topo(), "r1");
    let iface = |fake: &Fake, name: &str| {
        let t = fake.topo();
        t.links_of(r1)
            .filter_map(|l| l.ends_for(r1))
            .find(|(mine, _)| mine.iface.name == name)
            .unwrap()
            .0
            .iface
            .clone()
    };
    let mut nc = Nc::new(fake.client("r1", 15));
    let ok = nc.edit(&format!(
        "<interfaces {IFS}><interface><name>eth0</name><description>Mot &amp; LAN</description>\
         <ipv4 {IPS}><address><ip>10.0.5.1</ip><prefix-length>24</prefix-length></address></ipv4>\
         </interface></interfaces>"
    ));
    assert!(ok.contains("<ok/>"), "{ok}");
    assert_eq!(iface(&fake, "eth0").description, "Mot & LAN");
    // merge lägger till, och den första adressen behålls först.
    assert_eq!(iface(&fake, "eth0").addrs, ["10.0.0.1/24", "10.0.5.1/24"]);
    let log = fake.0.lock().unwrap().log.clone();
    assert!(
        log.iter()
            .any(|(c, o)| c == "ip address 10.0.5.1 255.255.255.0" && *o == Outcome::Ok)
    );

    let ok = nc.edit(&format!(
        "<interfaces {IFS}><interface><name>eth0</name><ipv4 {IPS}><address operation=\"delete\">\
         <ip>10.0.5.1</ip></address></ipv4><description operation=\"remove\"/></interface></interfaces>"
    ));
    assert!(ok.contains("<ok/>"), "{ok}");
    assert_eq!(iface(&fake, "eth0").addrs, ["10.0.0.1/24"]);
    assert_eq!(iface(&fake, "eth0").description, "");
    let missing = nc.edit(&format!(
        "<interfaces {IFS}><interface><name>eth0</name><description operation=\"delete\"/></interface></interfaces>"
    ));
    assert!(missing.contains("data-missing"), "{missing}");

    let ok = nc.edit(&format!(
        "<interfaces {IFS}><interface operation=\"replace\"><name>eth1</name><enabled>false</enabled></interface></interfaces>"
    ));
    assert!(ok.contains("<ok/>"), "{ok}");
    assert!(!iface(&fake, "eth1").up);
    assert!(iface(&fake, "eth1").addrs.is_empty());

    // Nya gränssnitt, okända noder, tillstånd och dåliga värden nekas.
    for (bad, tag) in [
        ("<interface><name>eth9</name></interface>", "invalid-value"),
        (
            "<interface><name>eth0</name><speed>1</speed></interface>",
            "unknown-element",
        ),
        (
            "<interface><name>eth0</name><oper-status>up</oper-status></interface>",
            "operation-not-supported",
        ),
        (
            "<interface><name>eth0</name><enabled>kanske</enabled></interface>",
            "invalid-value",
        ),
        (
            "<interface><name>eth0</name><description>a&#10;shutdown</description></interface>",
            "invalid-value",
        ),
        (
            "<interface><description>x</description></interface>",
            "missing-element",
        ),
    ] {
        let before = fake.topo();
        let answer = nc.edit(&format!("<interfaces {IFS}>{bad}</interfaces>"));
        assert!(answer.contains(tag), "{bad}: {answer}");
        assert_eq!(fake.topo(), before);
    }
}

#[test]
fn rutter_vlan_och_vardnamn() {
    let fake = Fake::new();
    let mut nc = Nc::new(fake.client("r1", 15));
    let ok = nc.edit(
        "<static-routes xmlns=\"urn:natlabb:yang:routing\">\
         <route><prefix>192.168.9.0/24</prefix><next-hop>10.0.0.2</next-hop></route>\
         <route><prefix>0.0.0.0/0</prefix><next-hop>10.0.0.254</next-hop></route></static-routes>\
         <system xmlns=\"urn:ietf:params:xml:ns:yang:ietf-system\"><hostname>kant</hostname></system>",
    );
    assert!(ok.contains("<ok/>"), "{ok}");
    let t = fake.topo();
    let n = t.nodes.iter().find(|n| n.name == "kant").unwrap();
    assert_eq!(n.ns.gateway, "10.0.0.254");
    assert_eq!(n.ns.routes.len(), 1);
    let log = fake.0.lock().unwrap().log.clone();
    assert!(
        log.iter()
            .any(|(c, _)| c == "ip route 192.168.9.0 255.255.255.0 10.0.0.2"),
        "{log:?}"
    );
    assert!(log.iter().any(|(c, _)| c == "hostname kant"));

    let fake = Fake::new();
    let mut nc = Nc::new(fake.client("sw1", 15));
    let ok = nc.edit(&format!(
        "<vlans xmlns=\"urn:natlabb:yang:vlans\"><vlan><id>20</id><name>Kontor</name></vlan></vlans>\
         <interfaces {IFS}><interface><name>v-pc2</name><switchport xmlns=\"urn:natlabb:yang:vlans\">\
         <mode>access</mode><access-vlan>20</access-vlan></switchport></interface></interfaces>"
    ));
    assert!(ok.contains("<ok/>"), "{ok}");
    let t = fake.topo();
    let sw = t.node(id(&t, "sw1")).unwrap();
    assert_eq!(sw.switch.vlan_names.get(&20).map(String::as_str), Some("Kontor"));
    let port = t
        .links_of(sw.id)
        .filter_map(|l| l.ends_for(sw.id))
        .find(|(m, _)| m.iface.name == "v-pc2")
        .unwrap();
    assert_eq!(port.0.iface.vlan, VlanMode::Access(20));
}

#[test]
fn skrivning_kraver_niva_15_lås_och_auktorisation() {
    let fake = Fake::new();
    let change = format!(
        "<interfaces {IFS}><interface><name>eth0</name><description>x</description></interface></interfaces>"
    );
    let before = fake.topo();
    let mut low = Nc::new(fake.client("r1", 14));
    assert!(low.edit(&change).contains("access-denied"));
    assert!(
        low.rpc("<lock><target><running/></target></lock>")
            .contains("access-denied")
    );
    assert!(
        low.rpc("<kill-session><session-id>9</session-id></kill-session>")
            .contains("access-denied")
    );
    assert_eq!(fake.topo(), before);

    let mut nc = Nc::new(fake.client("r1", 15));
    assert!(
        nc.edit(&change.replace(">x<", ">forbjudet<"))
            .contains("access-denied")
    );
    assert_eq!(fake.topo(), before);
    // En annan sessions lås.
    fake.0.lock().unwrap().lock = Some(3);
    assert!(nc.edit(&change).contains("in-use"));
    let denied = nc.rpc("<lock><target><running/></target></lock>");
    assert!(
        denied.contains("lock-denied") && denied.contains("<session-id>3</session-id>"),
        "{denied}"
    );
    assert!(
        nc.rpc("<unlock><target><running/></target></unlock>")
            .contains("rpc-error")
    );
    fake.0.lock().unwrap().lock = None;
    assert!(
        nc.rpc("<lock><target><running/></target></lock>")
            .contains("<ok/>")
    );
    assert!(nc.edit(&change).contains("<ok/>"));
    assert!(
        nc.rpc("<unlock><target><running/></target></unlock>")
            .contains("<ok/>")
    );
    assert!(
        nc.rpc("<kill-session><session-id>9</session-id></kill-session>")
            .contains("<ok/>")
    );
    assert!(
        nc.rpc("<kill-session><session-id>7</session-id></kill-session>")
            .contains("invalid-value")
    );
    assert!(nc.rpc("<copy-config/>").contains("operation-not-supported"));

    // Ägaren av ritningen säger nej.
    fake.0.lock().unwrap().refuse = Some("% Kräver godkännande.".into());
    assert!(
        nc.edit(&change.replace(">x<", ">y<"))
            .contains("operation-failed")
    );
    let validate = nc.rpc("<validate><source><running/></source></validate>");
    assert!(validate.contains("<ok/>"), "{validate}");
    assert!(nc.rpc("<close-session/>").contains("<ok/>"));
}

fn rest(fake: &Fake, privilege: u8, method: &str, target: &str, body: &str) -> (u16, Value) {
    let client = fake.client("r1", privilege);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let request = Request {
        method: method.into(),
        target: target.into(),
        body: body.as_bytes().to_vec(),
        ..Request::default()
    };
    let r: Response = restconf::route(&client, method, path, query, &request);
    (r.status, serde_json::from_slice(&r.body).unwrap_or(Value::Null))
}

#[test]
fn restconf_get_och_skriv() {
    let fake = Fake::new();
    let at = "/restconf/data/ietf-interfaces:interfaces/interface=eth0";
    let (status, v) = rest(&fake, 1, "GET", at, "");
    assert_eq!(status, 200);
    assert_eq!(v["ietf-interfaces:interface"][0]["name"], "eth0");
    assert_eq!(v["ietf-interfaces:interface"][0]["oper-status"], "up");
    let (_, v) = rest(&fake, 1, "GET", &format!("{at}?content=config"), "");
    assert!(v["ietf-interfaces:interface"][0].get("oper-status").is_none());
    let (status, v) = rest(&fake, 1, "GET", "/restconf/data/ietf-system:system/hostname", "");
    assert_eq!((status, v), (200, json!({"ietf-system:hostname": "r1"})));
    assert_eq!(rest(&fake, 1, "GET", "/restconf/data", "").0, 200);
    assert_eq!(rest(&fake, 1, "GET", "/restconf", "").0, 200);
    assert_eq!(
        rest(
            &fake,
            1,
            "GET",
            "/restconf/data/ietf-interfaces:interfaces/interface=nej",
            ""
        )
        .0,
        404
    );
    assert_eq!(rest(&fake, 1, "GET", "/restconf/data/x:y", "").0, 404);
    assert_eq!(rest(&fake, 1, "GET", "/restconf/data?depth=1", "").0, 400);
    assert_eq!(rest(&fake, 1, "PATCH", at, "{}").0, 400);

    let put = json!({"ietf-interfaces:interface": [{
        "name": "eth0", "description": "Mot LAN", "enabled": true,
        "ietf-ip:ipv4": {"address": [{"ip": "10.0.7.1", "prefix-length": 24}]}}]});
    let (status, v) = rest(&fake, 14, "PUT", at, &put.to_string());
    assert_eq!(status, 403, "{v}");
    assert_eq!(
        v["ietf-restconf:errors"]["error"][0]["error-tag"],
        "access-denied"
    );
    assert_eq!(rest(&fake, 15, "PUT", at, &put.to_string()).0, 204);
    let (_, v) = rest(&fake, 15, "GET", at, "");
    let got = &v["ietf-interfaces:interface"][0];
    assert_eq!(got["description"], "Mot LAN");
    assert_eq!(
        got["ietf-ip:ipv4"]["address"],
        json!([{"ip": "10.0.7.1", "prefix-length": 24}])
    );
    // PUT med en annan nyckel än sökvägens.
    let wrong = put.to_string().replace("\"eth0\"", "\"eth1\"");
    assert_eq!(rest(&fake, 15, "PUT", at, &wrong).0, 400);

    let patch = r#"{"ietf-interfaces:description":"Ny"}"#;
    assert_eq!(
        rest(&fake, 15, "PATCH", &format!("{at}/description"), patch).0,
        204
    );
    assert_eq!(rest(&fake, 15, "DELETE", &format!("{at}/description"), "").0, 204);
    assert_eq!(rest(&fake, 15, "DELETE", &format!("{at}/description"), "").0, 404);

    let routes = "/restconf/data/natlabb-routing:static-routes";
    let new = r#"{"natlabb-routing:route":[{"prefix":"192.168.5.0/24","next-hop":"10.0.1.10"}]}"#;
    assert_eq!(rest(&fake, 15, "POST", routes, new).0, 201);
    assert_eq!(rest(&fake, 15, "POST", routes, new).0, 409);
    let one = format!("{routes}/route=192.168.5.0%2F24,10.0.1.10");
    assert_eq!(rest(&fake, 15, "GET", &one, "").0, 200);
    assert_eq!(rest(&fake, 15, "DELETE", &one, "").0, 204);

    let data = r#"{"ietf-restconf:data":{"ietf-system:system":{"hostname":"kant"}}}"#;
    assert_eq!(rest(&fake, 15, "PATCH", "/restconf/data", data).0, 204);
    assert!(fake.topo().nodes.iter().any(|n| n.name == "kant"));
    for bad in ["", "{", "[]", "{\"a\":1}", &"[".repeat(5000)] {
        for method in ["PUT", "PATCH", "POST"] {
            let status = rest(&fake, 15, method, "/restconf/data/ietf-system:system", bad).0;
            assert!((400..500).contains(&status), "{method} {bad:?}: {status}");
        }
    }
}

/// Det läsning ger går att skriva tillbaka utan att något ändras.
#[test]
fn las_och_skriv_tillbaka_ger_ingen_andring() {
    let mut t = lab();
    let r1 = id(&t, "r1");
    let n = t.node_mut(r1).unwrap();
    n.ns.gateway = "10.0.0.254".into();
    n.ns.disable_ipv6 = false;
    for name in ["r1", "sw1"] {
        let device = id(&t, name);
        let tree = data::config(&t, device).unwrap();
        assert!(data::changes(&t, device, &tree).unwrap().is_empty(), "{name}");
        let mut left = tree::NODES_MAX;
        let normalized = tree::normalize_entry(&schema::ROOT, &tree, &mut left).unwrap();
        assert_eq!(normalized, tree);
        let xml = format!("<config>{}</config>", xml::write(&tree));
        let ops = netconf::edit_ops(&xml::parse(xml.as_bytes()).unwrap(), "replace").unwrap();
        let mut again = tree.clone();
        for op in &ops {
            tree::apply(&mut again, op).unwrap();
        }
        assert!(
            data::changes(&t, device, &again).unwrap().is_empty(),
            "{name}: {again}"
        );
    }
    assert_eq!(Tag::DataMissing.name(), "data-missing");
}

// ------------------------------------------------------------------- gNMI

/// En `gnmi.Path` av delar `namn` eller `namn[nyckel=värde]`, med origin.
fn gpath(origin: &str, parts: &[&str]) -> Vec<u8> {
    let elements: Vec<gnmi_msg::Element> = parts
        .iter()
        .map(|p| {
            let (name, key) = p.split_once('[').unwrap_or((p, ""));
            gnmi_msg::Element {
                name: name.into(),
                keys: key
                    .trim_end_matches(']')
                    .split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into_iter()
                    .collect(),
            }
        })
        .collect();
    let mut w = Writer::default();
    if !origin.is_empty() {
        w.bytes(2, origin.as_bytes());
    }
    w.0.extend(gnmi_msg::write_path(&elements));
    w.0
}

fn set(field: u64, path: Vec<u8>, json_ietf: &str) -> Vec<u8> {
    let mut value = Writer::default();
    value.bytes(11, json_ietf.as_bytes());
    let mut update = Writer::default();
    update.bytes(1, &path).bytes(3, &value.0);
    let mut request = Writer::default();
    request.bytes(field, &update.0);
    request.0
}

#[test]
fn gnmi_set_och_get() {
    let fake = Fake::new();
    let description = || {
        gpath(
            "ietf-interfaces",
            &["interfaces", "interface[name=eth1]", "description"],
        )
    };
    // pygnmi skickar en ensam sträng utan citattecken, gnmic med.
    for (text, want) in [("mot pc2", "mot pc2"), ("\"mot pc1\"", "mot pc1")] {
        let (ops, results) = gnmi_msg::set_request(&set(4, description(), text)).unwrap();
        assert_eq!(results.len(), 1);
        fake.client("r1", 15).write(&ops).unwrap();
        let d = data::config(&fake.topo(), id(&fake.topo(), "r1")).unwrap();
        assert!(d.to_string().contains(want), "{d}");
    }
    let mut request = Writer::default();
    request.bytes(2, &gpath("", &["ietf-system:system", "hostname"]));
    request.number(5, 4);
    let get = gnmi_msg::get_request(&request.0).unwrap();
    let d = data::config(&fake.topo(), id(&fake.topo(), "r1")).unwrap();
    let n = gnmi_msg::notification(&d, &get.paths[0], get.encoding, 1)
        .unwrap()
        .unwrap();
    assert!(n.windows(4).any(|w| w == b"\"r1\""));
    // Okänt origin och okänd nod.
    for p in [gpath("cisco", &["x"]), gpath("", &["ietf-system:x"])] {
        assert!(gnmi_msg::set_request(&set(4, p, "1")).is_err());
    }
}

#[test]
fn gnmi_prenumerationer_har_tak() {
    let one = |mode: u64| {
        let mut s = Writer::default();
        s.bytes(1, &gpath("", &["ietf-system:system"])).number(2, mode);
        s.0
    };
    let request = |count: usize, mode: u64| {
        let mut list = Writer::default();
        for _ in 0..count {
            list.bytes(2, &one(mode));
        }
        let mut out = Writer::default();
        out.bytes(1, &list.0);
        out.0
    };
    assert!(gnmi_msg::subscribe_request(&request(1, 2)).is_ok());
    // ON_CHANGE stöds inte.
    assert!(gnmi_msg::subscribe_request(&request(1, 1)).is_err());
    assert!(gnmi_msg::subscribe_request(&request(gnmi_msg::SUBSCRIPTIONS_MAX + 1, 2)).is_err());
}

#[test]
fn protobuf_tal_skrap() {
    let good = set(4, gpath("", &["ietf-system:system", "hostname"]), "\"r9\"");
    let mut inputs: Vec<Vec<u8>> = vec![
        vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f],
        vec![0xff; 32],
        vec![0x00],
        vec![0x08; 20_000],
        [0x22, 0x00].repeat(10_000),
    ];
    // Avhuggna och förvanskade versioner av ett riktigt meddelande.
    for i in 0..good.len() {
        inputs.push(good[..i].to_vec());
        for x in [0x01, 0x07, 0x80, 0xff] {
            let mut bad = good.clone();
            bad[i] ^= x;
            inputs.push(bad);
        }
    }
    for input in &inputs {
        let _ = gnmi_msg::set_request(input);
        let _ = gnmi_msg::get_request(input);
        let _ = gnmi_msg::subscribe_request(input);
    }
    assert!(gnmi_msg::set_request(&inputs[3]).is_err());
}
