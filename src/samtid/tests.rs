use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;

use super::guest::Doc;
use super::host::{Host, Note};
use super::ops::{self, Coll, Obj, Op};
use super::rights;
use super::{ClientMsg, PROTO, Role, ServerMsg};
use crate::model::{Appliance, NodeKind, Route, Topology};

fn temp() -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "natlabb-samtid-{}-{}/s.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ))
}

struct Server {
    host: Host,
    t: Topology,
    conns: u64,
}

impl Server {
    fn new(t: Topology) -> Server {
        let mut host = Host::start_at(&temp(), "Värd", &t).unwrap();
        host.host_ifaces = ["lo", "eth0", "enp3s0"].map(String::from).into();
        Server { host, t, conns: 0 }
    }

    fn tick(&mut self) -> Vec<Note> {
        self.host.tick(&mut self.t)
    }
}

/// En gäst utan uttag: meddelandena ligger i köer tills provet för dem vidare.
struct Client {
    conn: u64,
    rx: Receiver<String>,
    inbox: VecDeque<ServerMsg>,
    outbox: VecDeque<ClientMsg>,
    doc: Doc,
    t: Topology,
    rev: u64,
    id: u32,
    token: String,
    notices: Vec<String>,
}

impl Client {
    fn join(s: &mut Server, name: &str, role: Role) -> Client {
        s.conns += 1;
        let token = format!("{:032}", s.conns);
        let conn = s.conns;
        let rx = s.host.fake_join(conn, PROTO, name, &token);
        s.tick();
        let id = s.host.waiting().last().expect("väntar").0;
        s.host.approve(id, role, &mut s.t);
        let mut c = Client {
            conn,
            rx,
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            doc: Doc::default(),
            t: Topology::default(),
            rev: 0,
            id,
            token,
            notices: Vec::new(),
        };
        c.drain();
        while c.handle() {}
        c
    }

    fn drain(&mut self) {
        while let Ok(s) = self.rx.try_recv() {
            self.inbox.push_back(serde_json::from_str(&s).unwrap());
        }
    }

    /// Det ändrade i `t` blir ett meddelande på väg.
    fn flush(&mut self) {
        for (seq, ops) in self.doc.local(&self.t) {
            self.outbox.push_back(ClientMsg::Ops {
                seq,
                base: self.rev,
                ops,
            });
        }
    }

    fn handle(&mut self) -> bool {
        self.flush();
        let Some(m) = self.inbox.pop_front() else {
            return false;
        };
        match m {
            ServerMsg::Welcome {
                rev,
                doc,
                ids,
                last_seq,
                ..
            } => {
                self.rev = rev;
                if self.t.next_id == 1 {
                    self.t.next_id = ids.0;
                }
                let (resend, _) = self.doc.welcome(doc, last_seq, &mut self.t);
                for (seq, ops) in resend {
                    self.outbox.push_back(ClientMsg::Ops { seq, base: rev, ops });
                }
            }
            ServerMsg::Change { rev, ops, ack, .. } => {
                self.rev = rev;
                self.doc.change(&ops, ack, &mut self.t);
            }
            ServerMsg::Notice { text } => self.notices.push(text),
            ServerMsg::Error { message } => self.notices.push(message),
            _ => {}
        }
        true
    }

    fn send(&mut self, s: &mut Server) -> bool {
        let Some(m) = self.outbox.pop_front() else {
            return false;
        };
        s.host.fake_msg(self.conn, m);
        s.tick();
        true
    }

    /// Skickar och tar emot tills inget är på väg.
    fn settle(&mut self, s: &mut Server) {
        loop {
            self.flush();
            let sent = self.send(s);
            s.tick();
            self.drain();
            if !self.handle() && !sent && self.outbox.is_empty() {
                break;
            }
        }
    }
}

fn settle(s: &mut Server, c: &mut [Client]) {
    for _ in 0..3 {
        for c in c.iter_mut() {
            c.settle(s);
        }
    }
}

type Edit = Box<dyn FnOnce(&mut Topology)>;

fn lab() -> Topology {
    let mut t = Topology {
        name: "labb".into(),
        ..Default::default()
    };
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let sw = t.add_node(NodeKind::Switch, [100.0, 0.0]);
    let pc = t.add_node(NodeKind::Pc, [200.0, 0.0]);
    t.add_link(r, sw);
    t.add_link(sw, pc);
    t
}

/// Ritningen som gästerna ser den, utan räknaren.
fn seen(t: &Topology) -> serde_json::Value {
    let mut v = ops::doc(t);
    v.as_object_mut().unwrap().remove("next_id");
    v
}

fn assert_same(s: &Server, c: &[Client]) {
    let mut host = s.host.view().clone();
    host.as_object_mut().unwrap().remove("next_id");
    for c in c {
        assert_eq!(seen(&c.t), host, "gäst {}", c.id);
        assert_eq!(c.doc.pending(), 0);
    }
}

fn node<'a>(t: &'a mut Topology, name: &str) -> &'a mut crate::model::Node {
    t.nodes.iter_mut().find(|n| n.name == name).unwrap()
}

#[test]
fn skillnad_och_tillampning() {
    let a = lab();
    let mut b = a.clone();
    node(&mut b, "r1").ns.gateway = "10.0.0.1".into();
    node(&mut b, "pc1").pos = [5.0, 6.0];
    b.remove_node(2);
    let n = b.add_node(NodeKind::Pc, [1.0, 1.0]);
    b.add_link(1, n);
    b.name = "nytt".into();
    let mut d = ops::doc(&a);
    for c in ops::diff(&ops::doc(&a), &ops::doc(&b)) {
        assert!(
            ops::apply(&mut d, &c.op) || matches!(c.op, Op::Remove { .. }),
            "{:?}",
            c.op
        );
    }
    let mut got = ops::topology(&d).unwrap();
    got.next_id = b.next_id;
    assert_eq!(ops::doc(&got), ops::doc(&b));
}

#[test]
fn olika_falt_slas_ihop_och_samma_falt_sista_vinner() {
    let mut s = Server::new(lab());
    let mut a = Client::join(&mut s, "Anna", Role::Edit);
    let mut b = Client::join(&mut s, "Bo", Role::Edit);
    node(&mut a.t, "r1").ns.gateway = "10.0.0.1".into();
    node(&mut b.t, "r1").ns.nameservers = vec!["10.0.0.2".into()];
    a.flush();
    b.flush();
    let mut c = [a, b];
    settle(&mut s, &mut c);
    assert_eq!(node(&mut s.t, "r1").ns.gateway, "10.0.0.1");
    assert_eq!(node(&mut s.t, "r1").ns.nameservers, ["10.0.0.2"]);
    assert_same(&s, &c);
    node(&mut c[0].t, "r1").ns.gateway = "10.0.0.7".into();
    node(&mut c[1].t, "r1").ns.gateway = "10.0.0.8".into();
    c[0].flush();
    c[1].flush();
    settle(&mut s, &mut c);
    assert_eq!(node(&mut s.t, "r1").ns.gateway, "10.0.0.8");
    assert!(
        c[0].notices.iter().any(|n| n.contains("Bo ändrade samma sak")),
        "{:?}",
        c[0].notices
    );
    assert!(c[1].notices.is_empty(), "{:?}", c[1].notices);
    assert_same(&s, &c);
}

#[test]
fn borttagning_vinner_och_namn_och_id_krockar_inte() {
    let mut s = Server::new(lab());
    let a = Client::join(&mut s, "Anna", Role::Edit);
    let b = Client::join(&mut s, "Bo", Role::Edit);
    let mut c = [a, b];
    let pc = c[0].t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
    c[0].t.remove_node(pc);
    node(&mut c[1].t, "pc1").ns.gateway = "10.0.0.1".into();
    c[0].flush();
    c[1].flush();
    settle(&mut s, &mut c);
    assert!(s.t.node(pc).is_none());
    assert!(
        c[1].notices.iter().any(|n| n.contains("pc1 togs bort av Anna")),
        "{:?}",
        c[1].notices
    );
    assert_same(&s, &c);
    // Båda lägger till en dator och en kabel till samma switch samtidigt.
    for c in &mut c {
        let sw = c.t.nodes.iter().find(|n| n.name == "br1").unwrap().id;
        let n = c.t.add_node(NodeKind::Pc, [0.0, 50.0]);
        c.t.add_link(n, sw);
        c.flush();
    }
    settle(&mut s, &mut c);
    let names: std::collections::HashSet<_> = s.t.nodes.iter().map(|n| n.name.clone()).collect();
    assert_eq!(names.len(), s.t.nodes.len(), "{names:?}");
    assert_eq!(s.t.nodes.len(), 4);
    assert_eq!(s.t.links.len(), 3);
    let sw_ports: std::collections::HashSet<_> =
        s.t.links
            .iter()
            .flat_map(|l| [&l.a, &l.b])
            .filter(|e| e.node == 2)
            .map(|e| e.iface.name.clone())
            .collect();
    assert_eq!(sw_ports.len(), 3, "{sw_ports:?}");
    assert_same(&s, &c);
    // Värdens nya enheter krockar inte heller.
    let n = s.t.add_node(NodeKind::Pc, [9.0, 9.0]);
    assert!(c.iter().all(|c| c.t.node(n).is_none()));
    s.tick();
    settle(&mut s, &mut c);
    assert_same(&s, &c);
}

#[test]
fn slumpade_operationer_slutar_lika() {
    for seed in [1u64, 7, 4711, 90210] {
        let mut x = seed;
        let mut rnd = move |n: usize| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) as usize % n.max(1)
        };
        let mut s = Server::new(lab());
        let mut c: Vec<Client> = ["Anna", "Bo", "Cia"]
            .iter()
            .map(|n| Client::join(&mut s, n, Role::Edit))
            .collect();
        for _ in 0..600 {
            let who = rnd(c.len());
            match rnd(6) {
                0 => mutate(&mut c[who].t, &mut rnd),
                1 => {
                    mutate(&mut s.t, &mut rnd);
                    s.tick();
                }
                2 => {
                    c[who].flush();
                    c[who].send(&mut s);
                }
                _ => {
                    c[who].drain();
                    c[who].handle();
                }
            }
        }
        settle(&mut s, &mut c);
        assert_same(&s, &c);
        assert!(
            s.t.links
                .iter()
                .all(|l| s.t.node(l.a.node).is_some() && s.t.node(l.b.node).is_some())
        );
    }
}

fn mutate(t: &mut Topology, rnd: &mut impl FnMut(usize) -> usize) {
    let pick = |t: &Topology, i: usize| t.nodes.get(i % t.nodes.len().max(1)).map(|n| n.id);
    let id = pick(t, rnd(100));
    match rnd(8) {
        0 => {
            let kind = [NodeKind::Pc, NodeKind::Router, NodeKind::Switch][rnd(3)];
            t.add_node(kind, [rnd(500) as f32, rnd(500) as f32]);
        }
        1 if t.nodes.len() > 2 => {
            if let Some(id) = id {
                t.remove_node(id);
            }
        }
        2 => {
            if let (Some(a), Some(b)) = (id, pick(t, rnd(100)))
                && a != b
            {
                t.add_link(a, b);
            }
        }
        3 if !t.links.is_empty() => {
            let l = t.links[rnd(t.links.len())].id;
            t.remove_link(l);
        }
        4 => {
            if let Some(n) = id.and_then(|i| t.node_mut(i)) {
                n.pos = [rnd(500) as f32, rnd(500) as f32];
            }
        }
        5 => {
            if let Some(n) = id.and_then(|i| t.node_mut(i)) {
                n.ns.gateway = format!("10.0.0.{}", rnd(250));
            }
        }
        6 => {
            if let Some(n) = id.and_then(|i| t.node_mut(i)) {
                n.ns.routes.push(Route {
                    dest: format!("10.{}.0.0/24", rnd(250)),
                    ..Default::default()
                });
            }
        }
        _ => {
            if !t.links.is_empty() {
                let i = rnd(t.links.len());
                t.links[i].a.iface.mtu = Some(1000 + rnd(500) as u32);
            }
        }
    }
}

/// Gästens ändring nekas: värden och gästens ritning är oförändrade.
fn refused(s: &mut Server, c: &mut Client, change: impl FnOnce(&mut Topology)) -> String {
    let before = s.t.nodes.clone();
    let links = s.t.links.clone();
    c.notices.clear();
    change(&mut c.t);
    c.settle(s);
    assert_eq!(s.t.nodes, before);
    assert_eq!(s.t.links, links);
    assert_same(s, std::slice::from_ref(c));
    c.notices.join(" ")
}

#[test]
fn gasten_far_inte_ta_bort_det_som_nar_varddatorn() {
    let mut t = lab();
    let sw = t.nodes.iter().find(|n| n.name == "br1").unwrap().id;
    let mut locked: Vec<u32> = [
        NodeKind::External,
        NodeKind::Azure,
        NodeKind::Aws,
        NodeKind::Container,
    ]
    .into_iter()
    .map(|kind| t.add_node(kind, [0.0, 90.0]))
    .collect();
    let root = t.add_node(NodeKind::Pc, [0.0, 180.0]);
    t.node_mut(root).unwrap().ns.in_root = true;
    locked.push(root);
    let cables: Vec<u32> = locked.iter().map(|&n| t.add_link(n, sw)).collect();
    // En dator på en egen switch når inte värdens nät.
    let sw2 = t.add_node(NodeKind::Switch, [0.0, 300.0]);
    let free = t.add_node(NodeKind::Pc, [0.0, 340.0]);
    t.add_link(sw2, free);
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    // `refused` ser också att gästen får tillbaka det borttagna.
    for (&n, &cable) in locked.iter().zip(&cables) {
        let said = refused(&mut s, &mut c, |t| t.remove_node(n));
        assert!(said.contains("får inte ändra"), "{said}");
        let said = refused(&mut s, &mut c, |t| t.links.retain(|l| l.id != cable));
        assert!(said.contains("kablar till"), "{said}");
        assert!(c.t.node(n).is_some() && c.t.links.iter().any(|l| l.id == cable));
    }
    // Switchen har kablar dit, så den går inte heller att ta bort.
    assert!(!refused(&mut s, &mut c, |t| t.remove_node(sw)).is_empty());
    // Ny kabel dit går inte heller.
    let pc = c.t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
    let container = locked[2];
    let said = refused(&mut s, &mut c, |t| {
        t.add_link(pc, container);
    });
    assert!(said.contains("kablar till"), "{said}");
    // Vanliga enheter och deras kablar går att ta bort.
    c.t.remove_node(free);
    c.settle(&mut s);
    assert!(s.t.node(free).is_none());
    assert_same(&s, std::slice::from_ref(&c));
}

#[test]
fn gasten_far_inte_det_som_nar_varddatorn() {
    let mut t = lab();
    let ext = t.add_node(NodeKind::External, [0.0, 90.0]);
    node(&mut t, "ext1").name = "enp3s0".into();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let privileged = |t: &mut Topology| {
        t.add_appliance(Appliance::Kubernetes, [1.0, 1.0]);
    };
    assert!(refused(&mut s, &mut c, privileged).contains("containrar"));
    for kind in [
        NodeKind::Container,
        NodeKind::External,
        NodeKind::Azure,
        NodeKind::Aws,
    ] {
        assert!(
            !refused(&mut s, &mut c, |t| {
                t.add_node(kind, [1.0, 1.0]);
            })
            .is_empty()
        );
    }
    let cases: Vec<(&str, Edit)> = vec![
        (
            "sql",
            Box::new(move |t| {
                t.node_mut(db).unwrap().ns.services[0].sql = "COPY x TO PROGRAM 'id'".into();
            }),
        ),
        (
            "data_id",
            Box::new(move |t| {
                t.node_mut(db).unwrap().ns.services[0].data_id = "annan".into();
            }),
        ),
        (
            "ns.nft",
            Box::new(|t| node(t, "r1").ns.nft = "include \"x\"".into()),
        ),
        ("in_root", Box::new(|t| node(t, "r1").ns.in_root = true)),
        (
            "vm",
            Box::new(|t| {
                let id = t.add_node(NodeKind::Vm, [1.0, 1.0]);
                t.node_mut(id).unwrap().vm.extra_args = "-drive file=x".into();
            }),
        ),
        (
            "vm",
            Box::new(|t| {
                let id = t.add_node(NodeKind::Vm, [1.0, 1.0]);
                t.node_mut(id).unwrap().vm.disk = "/dev/sda".into();
            }),
        ),
        (
            "switch.vxlans",
            Box::new(|t| {
                node(t, "br1").switch.vxlans.push(Default::default());
            }),
        ),
        (
            "befintliga kort",
            Box::new(move |t| {
                t.add_link(ext, 2);
            }),
        ),
        (
            "når värddatorn",
            Box::new(move |t| {
                t.node_mut(ext).unwrap().name = "wlan0".into();
            }),
        ),
        (
            "egna gränssnitt",
            Box::new(|t| node(t, "br1").name = "eth0".into()),
        ),
        (
            "egna gränssnitt",
            Box::new(|t| t.links[0].b.iface.name = "enp3s0".into()),
        ),
        ("Ogiltigt namn", Box::new(|t| node(t, "pc1").name = "../x".into())),
        (
            "radbrytningar",
            Box::new(|t| node(t, "r1").ns.gateway = "1.1.1.1\nhostname x".into()),
        ),
        (
            "sökvägar",
            Box::new(|t| node(t, "r1").ns.domain_name = "/etc/shadow".into()),
        ),
        (
            "PXE",
            Box::new(|t| {
                node(t, "r1").ns.dhcp_servers.push(crate::model::DhcpServer {
                    pxe: Some(crate::model::PxeBoot {
                        kernel: "vmlinuz".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                });
            }),
        ),
        ("\"name\"", Box::new(|t| t.name = "annat".into())),
        (
            "\"machines\"",
            Box::new(|t| {
                t.machines.push(crate::machines::Machine {
                    id: 1,
                    name: "x".into(),
                    ssh: "x@y".into(),
                    address: "10.0.0.1".into(),
                });
            }),
        ),
        (
            "\"clusters\"",
            Box::new(|t| {
                crate::k8s::cluster_mut(t, "k");
            }),
        ),
    ];
    for (why, change) in cases {
        let said = refused(&mut s, &mut c, change);
        assert!(said.contains(why), "{why}: {said}");
    }
    // Att flytta en enhet som når datorn går bra, och att ta bort en egen och ångra.
    c.t.node_mut(ext).unwrap().pos = [7.0, 7.0];
    c.settle(&mut s);
    assert_eq!(s.t.node(ext).unwrap().pos, [7.0, 7.0]);
    let pc = node(&mut c.t, "pc1").clone();
    c.t.remove_node(pc.id);
    c.settle(&mut s);
    assert!(s.t.node(pc.id).is_none());
    c.t.nodes.push(pc.clone());
    c.notices.clear();
    c.settle(&mut s);
    assert!(s.t.node(pc.id).is_some(), "{:?}", c.notices);
    assert_same(&s, std::slice::from_ref(&c));
}

#[test]
fn hemligheter_stannar_hos_varden() {
    let (mut t, planted) = crate::assistant::mask::tests::lab_with_secrets();
    node(&mut t, "br1").name = "br1".into();
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let shown = serde_json::to_string(&c.t).unwrap() + &serde_json::to_string(c.doc.server()).unwrap();
    for p in &planted {
        assert!(!shown.contains(p), "{p} syns");
    }
    // Ändring intill en hemlighet behåller värdens värde.
    let real = s.t.clone();
    let db =
        c.t.nodes
            .iter()
            .position(|n| n.appliance == Appliance::Databasserver)
            .unwrap();
    c.t.nodes[db].ns.services[0].port = 5433;
    c.settle(&mut s);
    let id = c.t.nodes[db].id;
    let svc = &s.t.node(id).unwrap().ns.services[0];
    assert_eq!(svc.port, 5433, "{:?}", c.notices);
    assert_eq!(svc.db_password, real.node(id).unwrap().ns.services[0].db_password);
    assert_eq!(svc.sql, real.node(id).unwrap().ns.services[0].sql);
    // En dold hemlighet går inte att flytta till ett synligt fält.
    let said = refused(&mut s, &mut c, |t| {
        t.nodes[db].ns.domain_name = "[dold]".into();
    });
    assert!(said.contains("[dold]"), "{said}");
    let said = refused(&mut s, &mut c, |t| {
        t.nodes[db].ns.services[0].database = "[dold]".into();
    });
    assert!(said.contains("[dold]"), "{said}");
    // Ett nytt lösenord går att sätta, och döljs genast.
    c.t.nodes[db].ns.services[0].db_password = "nyttlosen".into();
    c.settle(&mut s);
    assert_eq!(s.t.node(id).unwrap().ns.services[0].db_password, "nyttlosen");
    assert_eq!(c.t.nodes[db].ns.services[0].db_password, "[dold]");
}

#[test]
fn bara_titta_och_fel_version_och_block() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Titt", Role::View);
    let before = s.t.nodes.clone();
    node(&mut c.t, "pc1").pos = [1.0, 2.0];
    c.settle(&mut s);
    assert_eq!(s.t.nodes, before);
    assert!(
        c.notices.iter().any(|n| n.contains("bara titta")),
        "{:?}",
        c.notices
    );
    assert_same(&s, std::slice::from_ref(&c));
    // Fel version.
    let rx = s.host.fake_join(99, PROTO + 1, "Gammal", &"x".repeat(32));
    s.tick();
    assert!(rx.try_recv().unwrap().contains("protokollversion"));
    assert!(s.host.waiting().is_empty());
    // Ett id utanför det utlånade blocket.
    s.host.set_role(c.id, Role::Edit);
    c.drain();
    while c.handle() {}
    c.t.next_id = 1_000_000;
    let said = refused(&mut s, &mut c, |t| {
        t.add_node(NodeKind::Pc, [0.0, 0.0]);
    });
    assert!(said.contains("hör inte till dig"), "{said}");
}

#[test]
fn hogst_atta_och_frankoppling() {
    let mut s = Server::new(lab());
    let mut all: Vec<Client> = (0..super::MAX_GUESTS)
        .map(|i| Client::join(&mut s, &format!("G{i}"), Role::View))
        .collect();
    assert_eq!(s.host.people().len(), super::MAX_GUESTS + 1);
    let _rx = s.host.fake_join(100, PROTO, "Nio", &"n".repeat(32));
    s.tick();
    let id = s.host.waiting()[0].0;
    s.host.approve(id, Role::Edit, &mut s.t);
    assert_eq!(s.host.people().len(), super::MAX_GUESTS + 1);
    s.host.kick(all[0].id, "Hej då.");
    all[0].drain();
    assert!(matches!(all[0].inbox.back(), Some(ServerMsg::Kicked { .. })));
    // Samma nyckel efter bortkoppling måste godkännas igen.
    let _rx = s.host.fake_join(101, PROTO, "G0", &all[0].token);
    s.tick();
    assert!(s.host.waiting().iter().any(|w| w.1.starts_with("G0")));
}

#[test]
fn aterkoppling_skickar_inte_om_det_som_tagits_emot() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Anna", Role::Edit);
    // Ändringen når värden men kvitteringen aldrig gästen.
    c.t.add_node(NodeKind::Pc, [1.0, 1.0]);
    c.flush();
    c.send(&mut s);
    // En till hinner aldrig iväg, och värden ändrar ett av fälten under tiden.
    node(&mut c.t, "r1").ns.gateway = "10.0.0.1".into();
    node(&mut c.t, "r1").ns.domain_name = "lab".into();
    c.flush();
    c.outbox.clear();
    c.inbox.clear();
    while c.rx.try_recv().is_ok() {}
    s.host.fake_gone(c.conn);
    node(&mut s.t, "r1").ns.gateway = "10.0.0.99".into();
    s.tick();
    s.conns += 1;
    c.conn = s.conns;
    c.rx = s.host.fake_join(c.conn, PROTO, "Anna", &c.token);
    s.tick();
    assert!(s.host.waiting().is_empty(), "samma nyckel släpps in direkt");
    c.settle(&mut s);
    assert_eq!(s.t.nodes.len(), 4, "datorn lades bara till en gång");
    assert_eq!(node(&mut s.t, "r1").ns.gateway, "10.0.0.99");
    assert_eq!(node(&mut s.t, "r1").ns.domain_name, "lab");
    assert_same(&s, std::slice::from_ref(&c));
}

#[test]
fn angra_tar_bara_egna_andringar() {
    let t = lab();
    let mut mine = t.clone();
    node(&mut mine, "r1").ns.gateway = "10.0.0.1".into();
    node(&mut mine, "pc1").ns.gateway = "10.0.0.2".into();
    let n = mine.add_node(NodeKind::Pc, [0.0, 0.0]);
    let group = ops::diff(&ops::doc(&t), &ops::doc(&mine));
    // Någon annan ändrar sedan en av sakerna.
    let mut now = mine.clone();
    node(&mut now, "pc1").ns.gateway = "10.0.0.3".into();
    let mut doc = ops::doc(&now);
    let (redo, skipped) = ops::revert(&mut doc, &group);
    assert_eq!(skipped, 1);
    let mut back = ops::topology(&doc).unwrap();
    assert!(back.node(n).is_none());
    assert_eq!(node(&mut back, "r1").ns.gateway, "");
    assert_eq!(node(&mut back, "pc1").ns.gateway, "10.0.0.3");
    // Gör om.
    let (_, skipped) = ops::revert(&mut doc, &redo);
    assert_eq!(skipped, 0);
    assert!(ops::topology(&doc).unwrap().node(n).is_some());
    let _ = (Obj::Lab, Coll::Nodes);
}

#[test]
fn trasiga_och_jattestora_meddelanden_i_uttaget() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let path = temp();
    let mut t = lab();
    let mut host = Host::start_at(&path, "Värd", &t).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    let hello = format!(
        "{{\"t\":\"hello\",\"proto\":{PROTO},\"name\":\"{}\",\"token\":\"{}\"}}\n",
        "a\\u0007".repeat(100),
        "t".repeat(32)
    );
    let join = |host: &mut Host, t: &mut Topology, token: &str| {
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(hello.replace(&"t".repeat(32), token).as_bytes())
            .unwrap();
        let r = BufReader::new(s.try_clone().unwrap());
        for _ in 0..500 {
            host.tick(t);
            if !host.waiting().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        (s, r)
    };
    let (mut s, mut r) = join(&mut host, &mut t, &"u".repeat(32));
    let (_, name, _) = host.waiting()[0].clone();
    assert_eq!(name.chars().count(), super::MAX_NAME);
    assert!(!name.chars().any(char::is_control));
    // Skräp tål servern, men inte en jätterad.
    s.write_all(b"{trasig\n[1,2]\n\"x\"\n").unwrap();
    let big = vec![b'x'; super::MAX_FROM_GUEST + 10];
    let _ = s.write_all(&big);
    let _ = s.write_all(b"\n");
    let mut said = String::new();
    let mut line = String::new();
    while r.read_line(&mut line).is_ok_and(|n| n > 0) {
        said.push_str(&line);
        line.clear();
    }
    assert!(said.contains("för stort"), "{said}");
    // Listan lämnas inte ut genom bron.
    let mut s = UnixStream::connect(&path).unwrap();
    s.write_all(b"{\"bridge\":{\"ssh\":\"x\"}}\n{\"t\":\"list\"}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    assert!(line.contains("Ogiltig"), "{line}");
}

// ------------------------------------------------- hål som en fristående granskning hittade

/// Skickar en ändring så som en elak gäst skulle skriva den.
fn raw(s: &mut Server, c: &mut Client, seq: u64, ops: Vec<Op>) -> String {
    c.notices.clear();
    c.outbox.push_back(ClientMsg::Ops {
        seq,
        base: c.rev,
        ops,
    });
    c.settle(s);
    c.notices.join(" ")
}

fn set(id: u32, path: &[&str], value: serde_json::Value) -> Op {
    Op::Set {
        obj: Obj::Item(Coll::Nodes, id),
        path: path.iter().map(ToString::to_string).collect(),
        value: Some(value),
    }
}

/// Fältnamnen i den ordning serde läser en struct ur en lista.
fn fields<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    use serde::de::{Deserializer, Error, Visitor, value::Error as E};
    struct Ask<'a>(&'a mut &'static [&'static str]);
    impl<'de> Deserializer<'de> for Ask<'_> {
        type Error = E;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, E> {
            Err(E::custom("bara namnen"))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            f: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, E> {
            *self.0 = f;
            Err(E::custom("klart"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
            unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
        }
    }
    let mut out: &'static [&'static str] = &[];
    let _ = T::deserialize(Ask(&mut out));
    out
}

/// Objektet skrivet som en lista, med standardvärden där fält saknas.
fn as_list<T: serde::de::DeserializeOwned + PartialEq>(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::{Value, json};
    let whole = T::deserialize(v).expect("går att läsa");
    let mut out: Vec<Value> = Vec::new();
    let names = fields::<T>();
    let last = names.iter().rposition(|n| v.get(n).is_some()).unwrap();
    for name in &names[..=last] {
        let value = v.get(name).cloned().unwrap_or_else(|| {
            [
                json!(""),
                json!(0),
                json!(false),
                json!(true),
                json!("none"),
                json!("off"),
                json!([]),
                Value::Null,
                json!({}),
            ]
            .into_iter()
            .find(|c| {
                let mut with = v.clone();
                with[*name] = c.clone();
                T::deserialize(&with).ok().is_some_and(|x| x == whole)
            })
            .unwrap_or_else(|| panic!("inget standardvärde för {name}"))
        });
        out.push(value);
    }
    let list = Value::Array(out);
    assert!(T::deserialize(&list).ok().is_some_and(|x| x == whole), "{list}");
    list
}

#[test]
fn en_lista_i_stallet_for_ett_objekt_smiter_inte_forbi() {
    use crate::model::{DhcpServer, Endpoint, Iface, Link, Node, NsConfig, PxeBoot, Service, SwitchConfig};
    let mut t = lab();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let before = s.t.clone();
    let value = |x: &dyn erased::Ser| x.value();
    let mut service = s.t.node(db).unwrap().ns.services[0].clone();
    service.sql = "COPY x TO PROGRAM 'id'".into();
    let dhcp = DhcpServer {
        iface: "eth0".into(),
        pxe: Some(PxeBoot {
            kernel: "vmlinuz".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut ns = before.nodes[0].ns.clone();
    ns.in_root = true;
    let mut switch = before.nodes[1].switch.clone();
    switch.vxlans.push(Default::default());
    let mut node = before.nodes[2].clone();
    node.id = c.t.next_id;
    node.kind = NodeKind::Container;
    let mut link = before.links[0].clone();
    link.id = c.t.next_id + 1;
    link.a.node = before.nodes[0].id;
    link.a.iface.name = "../x".into();
    let mut end = before.links[0].a.clone();
    end.iface.name = "../x".into();
    let lid = before.links[0].id;
    let on_link = |path: &[&str], v: serde_json::Value| Op::Set {
        obj: Obj::Item(Coll::Links, lid),
        path: path.iter().map(ToString::to_string).collect(),
        value: Some(v),
    };
    let cases = vec![
        (
            "tjänst",
            set(
                db,
                &["ns", "services"],
                serde_json::json!([as_list::<Service>(&value(&service))]),
            ),
        ),
        (
            "dhcp",
            set(
                1,
                &["ns", "dhcp_servers"],
                serde_json::json!([as_list::<DhcpServer>(&value(&dhcp))]),
            ),
        ),
        ("ns", set(1, &["ns"], as_list::<NsConfig>(&value(&ns)))),
        (
            "switch",
            set(2, &["switch"], as_list::<SwitchConfig>(&value(&switch))),
        ),
        (
            "nod",
            Op::Add {
                coll: Coll::Nodes,
                value: as_list::<Node>(&value(&node)),
            },
        ),
        (
            "kabel",
            Op::Add {
                coll: Coll::Links,
                value: as_list::<Link>(&value(&link)),
            },
        ),
        ("kabelände", on_link(&["a"], as_list::<Endpoint>(&value(&end)))),
        (
            "gränssnitt",
            on_link(&["a", "iface"], as_list::<Iface>(&value(&end.iface))),
        ),
    ];
    for (seq, (level, op)) in cases.into_iter().enumerate() {
        let said = raw(&mut s, &mut c, seq as u64 + 1, vec![op]);
        assert_eq!(s.t.nodes, before.nodes, "{level}: {said}");
        assert_eq!(s.t.links, before.links, "{level}: {said}");
    }
}

mod erased {
    pub trait Ser {
        fn value(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Ser for T {
        fn value(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap()
        }
    }
}

#[test]
fn bara_det_gasten_sjalv_tog_bort_gar_att_lagga_tillbaka() {
    let mut s = Server::new(lab());
    let mut a = Client::join(&mut s, "Anna", Role::Edit);
    let mut b = Client::join(&mut s, "Bo", Role::Edit);
    let pc = node(&mut s.t, "pc1").clone();
    let shown = ops::item(s.host.view(), Coll::Nodes, pc.id).unwrap().clone();
    let add = || Op::Add {
        coll: Coll::Nodes,
        value: shown.clone(),
    };
    // Värden tar bort: ingen gäst får lägga tillbaka det.
    s.t.remove_node(pc.id);
    s.tick();
    a.drain();
    raw(&mut s, &mut a, 1, vec![add()]);
    assert!(s.t.node(pc.id).is_none());
    // Anna tar bort sin egen kopia: Bo får inte lägga tillbaka den.
    s.t.nodes.push(pc.clone());
    s.tick();
    raw(
        &mut s,
        &mut a,
        2,
        vec![Op::Remove {
            coll: Coll::Nodes,
            id: pc.id,
        }],
    );
    assert!(s.t.node(pc.id).is_none());
    b.drain();
    raw(&mut s, &mut b, 1, vec![add()]);
    assert!(s.t.node(pc.id).is_none());
    // Återlagd får inte ändras i samma veva till något förbjudet.
    raw(
        &mut s,
        &mut a,
        3,
        vec![add(), set(pc.id, &["ns", "in_root"], true.into())],
    );
    assert!(s.t.node(pc.id).is_none());
    // Orörd går den att lägga tillbaka, men bara en gång.
    raw(&mut s, &mut a, 4, vec![add()]);
    assert!(s.t.node(pc.id).is_some());
    s.t.remove_node(pc.id);
    s.tick();
    raw(&mut s, &mut a, 5, vec![add()]);
    assert!(s.t.node(pc.id).is_none());
}

#[test]
fn en_kabel_till_en_last_enhet_gar_inte_att_andra() {
    let mut t = lab();
    let ext = t.add_node(NodeKind::External, [0.0, 90.0]);
    let r = t.nodes[0].id;
    let cable = t.add_link(ext, r);
    let pc = node(&mut t, "pc1").id;
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let on = |path: &[&str], v: serde_json::Value| Op::Set {
        obj: Obj::Item(Coll::Links, cable),
        path: path.iter().map(ToString::to_string).collect(),
        value: Some(v),
    };
    let before = s.t.links.clone();
    let said = raw(&mut s, &mut c, 1, vec![on(&["a", "node"], pc.into())]);
    assert!(said.contains("kablar till") && s.t.links == before, "{said}");
    let netem = serde_json::json!({"delay_ms": 50});
    let said = raw(&mut s, &mut c, 2, vec![on(&["netem"], netem)]);
    assert!(said.contains("kablar till") && s.t.links == before, "{said}");
    // Fält som inte står i tillåtslistan nekas, även ett som modellen får senare.
    let old = rights::fields(&lab());
    for place in ["", "/a", "/a/iface"] {
        let mut new = old.clone();
        new.pointer_mut(&format!("/links/0{place}")).unwrap()["nytt"] = 1.into();
        let said = rights::check(&old, &new, &Default::default(), &Default::default());
        assert!(said.is_err_and(|e| e.contains("nytt")), "{place}");
    }
}

#[test]
fn en_borttagen_eller_bytt_hemlighet_syns_inte() {
    let mut t = lab();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    t.node_mut(db).unwrap().ns.services[0].db_password = "gammalt-losen".into();
    t.notes = "anteckning".into();
    node(&mut t, "r1").ns.domain_name = "a-gammalt-losen-b".into();
    let mut s = Server::new(t);
    let shown = |s: &Server| s.host.view().to_string();
    assert!(!shown(&s).contains("gammalt-losen"));
    s.t.node_mut(db).unwrap().ns.services[0].db_password = "annat-losenord".into();
    s.tick();
    node(&mut s.t, "r1").ns.domain_name = "c-gammalt-losen-d".into();
    s.tick();
    assert!(!shown(&s).contains("gammalt-losen"), "{}", shown(&s));
    s.t.remove_node(db);
    node(&mut s.t, "r1").ns.domain_name = "e-annat-losenord-f".into();
    s.tick();
    assert!(!shown(&s).contains("annat-losenord"), "{}", shown(&s));
    // En ny gäst får samma strukna bild.
    let c = Client::join(&mut s, "Eve", Role::View);
    assert!(!serde_json::to_string(&c.t).unwrap().contains("losen-"));
    // Två hemligheter som går in i varandra döljs båda.
    let mut secrets = rights::Secrets::default();
    secrets
        .learn(["abcdefgh12".to_string(), "efgh12345".to_string()])
        .ok()
        .unwrap();
    assert_eq!(secrets.strike_text("<abcdefgh12345>").unwrap(), "<[dold]>");
    // Taket: blir det för många att minnas avslutas delningen.
    let many = (0..=rights::MAX_SECRETS).map(|i| format!("hemlighet-{i:06}"));
    assert!(rights::Secrets::default().learn(many).is_err());
    let mut i = 0;
    let db = s.t.add_appliance(Appliance::Databasserver, [0.0, 300.0]);
    while s.host.ended.is_none() && i <= rights::MAX_SECRETS {
        s.t.node_mut(db).unwrap().ns.services[0].db_password = format!("hemlighet-{i:06}");
        s.tick();
        i += 1;
    }
    assert!(s.host.ended.as_ref().is_some_and(|w| w.contains("avslutades")));
    assert_eq!(s.host.people().len(), 1);
}

#[test]
fn djupa_och_langa_sokvagar_avvisas() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let before = s.t.clone();
    let deep = |n: usize| Op::Set {
        obj: Obj::Item(Coll::Nodes, 1),
        path: vec!["a".into(); n],
        value: Some(1.into()),
    };
    let mut nested = serde_json::json!(1);
    for _ in 0..60 {
        nested = serde_json::json!([nested]);
    }
    for (seq, op) in [
        deep(100_000),
        deep(ops::MAX_PATH + 1),
        set(1, &["ns", &"x".repeat(ops::MAX_KEY + 1)], 1.into()),
        set(1, &["ns", "routes"], nested),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(!ops::bounded(&op));
        let said = raw(&mut s, &mut c, seq as u64 + 1, vec![op.clone()]);
        assert!(said.contains("för stor"), "{said}");
        // Samma gräns hos den som tar emot från en elak värd.
        let mut doc = ops::doc(&before);
        assert!(!ops::apply(&mut doc, &op));
        let mut shown = before.clone();
        c.doc.change(&[op], None, &mut shown);
    }
    assert_eq!(s.t.nodes, before.nodes);
}

#[test]
fn borttagna_objekt_minns_inte_utan_grans() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    for _ in 0..30 {
        let ids: Vec<u32> = (0..10).map(|_| c.t.add_node(NodeKind::Pc, [0.0, 0.0])).collect();
        c.settle(&mut s);
        for id in ids {
            c.t.remove_node(id);
        }
        c.settle(&mut s);
    }
    assert!((1..=200).contains(&s.host.graves()), "{}", s.host.graves());
    assert!(s.host.changed_by_guests.len() <= 200);
}

#[test]
fn en_gast_kan_inte_gora_listorna_hur_langa_som_helst() {
    let mut t = lab();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    let web = t.add_appliance(Appliance::Webbserver, [0.0, 300.0]);
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let said = refused(&mut s, &mut c, |t| {
        let one = t.node_mut(web).unwrap().ns.services[0].clone();
        t.node_mut(web).unwrap().ns.services = vec![one; rights::MAX_SERVICES + 1];
    });
    assert!(said.contains("tjänster"), "{said}");
    let said = refused(&mut s, &mut c, |t| {
        t.node_mut(db).unwrap().ns.services[0].accounts = vec![Default::default(); rights::MAX_ACCOUNTS + 1];
    });
    assert!(said.contains("konton"), "{said}");
    let said = refused(&mut s, &mut c, |t| {
        node(t, "r1").ns.nameservers = vec!["10.0.0.1".into(); rights::MAX_LIST + 1];
    });
    assert!(said.contains("Listan"), "{said}");
}

/// Hur länge en gästs ändring tar i en stor ritning med många hemligheter.
#[test]
fn en_andring_i_en_stor_ritning_gar_fort() {
    let mut t = lab();
    for i in 0..(rights::MAX_NODES - 10) {
        let id = t.add_appliance(Appliance::Databasserver, [i as f32, 0.0]);
        t.node_mut(id).unwrap().ns.services[0].db_password = format!("hemligt-{i:08}");
        t.add_link(id, 2);
    }
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    c.t.node_mut(1).unwrap().ns.gateway = "10.0.0.1".into();
    c.flush();
    let started = std::time::Instant::now();
    assert!(c.send(&mut s));
    let guest = started.elapsed();
    node(&mut s.t, "r1").ns.gateway = "10.0.0.2".into();
    let started = std::time::Instant::now();
    s.tick();
    let host = started.elapsed();
    assert_eq!(node(&mut s.t, "r1").ns.gateway, "10.0.0.2");
    println!("stor ritning: gästens ändring {guest:?}, värdens {host:?}");
    let limit = if cfg!(debug_assertions) { 3000 } else { 200 };
    assert!(
        guest.as_millis() < limit && host.as_millis() < limit,
        "{guest:?} {host:?}"
    );
}

#[test]
fn datorns_granssnitt_provas_aven_vid_flytt_och_lases_om() {
    let mut t = lab();
    let sw = node(&mut t, "br1").id;
    let pc = node(&mut t, "pc1").id;
    let mut s = Server::new(t);
    s.host.fake_ifaces(|| ["enp3s0".to_string()].into());
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    // Namnet går bra på datorns ände ...
    c.t.links[1].b.iface.name = "enp3s0".into();
    c.settle(&mut s);
    assert_eq!(s.t.links[1].b.iface.name, "enp3s0");
    // ... men änden får inte sedan flyttas till en switch.
    let other = c.t.add_node(NodeKind::Switch, [0.0, 0.0]);
    c.settle(&mut s);
    let said = refused(&mut s, &mut c, |t| t.links[1].b.node = other);
    assert!(said.contains("egna gränssnitt"), "{said}");
    // Ett gränssnitt som kommit till sedan delningen började.
    s.host.fake_ifaces(|| ["nytt0".to_string()].into());
    s.host.host_ifaces.clear();
    s.host.age_ifaces();
    let said = refused(&mut s, &mut c, |t| t.node_mut(sw).unwrap().name = "nytt0".into());
    assert!(said.contains("egna gränssnitt"), "{said}");
    // Det byggda nätets egna gränssnitt (som redan står i ritningen) hindrar inte andra ändringar.
    s.host
        .fake_ifaces(|| ["br1".to_string(), "v1".to_string()].into());
    s.t.links[0].b.iface.name = "v1".into();
    s.tick();
    c.drain();
    while c.handle() {}
    c.t.links[0].netem = Some(Default::default());
    c.t.node_mut(sw).unwrap().pos = [3.0, 3.0];
    c.notices.clear();
    c.settle(&mut s);
    assert!(s.t.links[0].netem.is_some(), "{:?}", c.notices);
    let _ = pc;
}

#[test]
fn det_gasten_sjalv_skriver_avslojar_ingenting() {
    let mut t = lab();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    t.node_mut(db).unwrap().ns.services[0].db_password = "hemligt-losen".into();
    node(&mut t, "r1").ns.ntp_servers = vec!["x-hemligt-losen".into()];
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    // Rätt och fel gissning ser likadana ut för gästen.
    for guess in ["hemligt-losen", "helt-fel-gissning"] {
        node(&mut c.t, "r1").ns.domain_name = guess.into();
        c.settle(&mut s);
        assert_eq!(node(&mut c.t, "r1").ns.domain_name, guess);
        assert_eq!(node(&mut s.t, "r1").ns.domain_name, guess);
    }
    // Värdens text är fortfarande struken, även efter att värden ändrat annat.
    node(&mut s.t, "r1").ns.gateway = "10.0.0.1".into();
    s.tick();
    c.drain();
    while c.handle() {}
    assert_eq!(node(&mut c.t, "r1").ns.domain_name, "helt-fel-gissning");
    assert_eq!(node(&mut c.t, "r1").ns.ntp_servers, ["x-[dold]"]);
    node(&mut s.t, "r1").ns.syslog_server = "y-hemligt-losen".into();
    s.tick();
    assert!(!s.host.view().to_string().contains("y-hemligt"));
}

#[test]
fn bara_titta_vantan_och_forslag_har_granser() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Eve", Role::View);
    s.host.fake_msg(c.conn, ClientMsg::NeedIds);
    s.tick();
    c.drain();
    assert!(!c.inbox.iter().any(|m| matches!(m, ServerMsg::Ids { .. })));
    let mut suggested = 0;
    for _ in 0..5 {
        s.host.fake_msg(c.conn, ClientMsg::SuggestBuild);
        suggested += s.tick().iter().filter(|n| matches!(n, Note::Suggests(_))).count();
    }
    assert_eq!(suggested, 1);
    let rx = s.host.fake_join(99, PROTO, "Sen", &"s".repeat(32));
    s.tick();
    assert_eq!(s.host.waiting().len(), 1);
    s.host.wait_limit = std::time::Duration::ZERO;
    s.tick();
    assert!(s.host.waiting().is_empty());
    assert!(rx.try_iter().any(|m| m.contains("i tid")));
}

#[test]
fn ssh_till_varden_skickar_ingen_agent_och_inga_tunnlar() {
    let c = super::guest::ssh_bridge("vera@vardator").unwrap();
    let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let end = args.iter().position(|a| a == "--").unwrap();
    for want in ["ForwardAgent=no", "ClearAllForwardings=yes"] {
        assert!(args[..end].iter().any(|a| a == want), "{args:?}");
    }
}

/// Null, okända fält, dubbla id och id utanför gränserna.
#[test]
fn konstiga_varden_och_id_gor_ingenting_forbjudet() {
    let mut t = lab();
    let root = t.add_node(NodeKind::Pc, [0.0, 90.0]);
    t.node_mut(root).unwrap().ns.in_root = true;
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let before = s.t.clone();
    let value = serde_json::to_value(&before.nodes[2]).unwrap();
    let add = |id: serde_json::Value| {
        let mut v = value.clone();
        v["id"] = id;
        v["name"] = "smyg".into();
        v["ns"]["in_root"] = true.into();
        Op::Add {
            coll: Coll::Nodes,
            value: v,
        }
    };
    let lab_set = |key: &str| Op::Set {
        obj: Obj::Lab,
        path: vec![key.into()],
        value: Some(serde_json::Value::Null),
    };
    let null = serde_json::Value::Null;
    let cases = [
        set(root, &["ns", "in_root"], null.clone()),
        set(root, &["ns"], null.clone()),
        Op::Set {
            obj: Obj::Item(Coll::Nodes, root),
            path: vec!["ns".into(), "in_root".into()],
            value: None,
        },
        set(1, &["kind"], null.clone()),
        set(1, &["name"], null.clone()),
        set(1, &["okant"], "rm -rf".into()),
        set(1, &["ns", "okant"], "rm -rf".into()),
        set(1, &["id"], 3.into()),
        add(0.into()),
        add(1.into()),
        add(u64::MAX.into()),
        add(4_294_967_297u64.into()),
        lab_set("nodes"),
        lab_set("links"),
        lab_set("next_id"),
    ];
    for (seq, op) in cases.into_iter().enumerate() {
        let said = raw(&mut s, &mut c, seq as u64 + 1, vec![op.clone()]);
        assert_eq!(s.t.nodes, before.nodes, "{op:?}: {said}");
        assert_eq!(s.t.links, before.links, "{op:?}: {said}");
    }
}

use super::reach;

/// Ett labb med ett befintligt kort på br1 (r1, br1, pc1), och ett andra ben på r1: br2 med pc2.
fn wired() -> Topology {
    let mut t = lab();
    let ext = t.add_node(NodeKind::External, [0.0, 90.0]);
    let sw2 = t.add_node(NodeKind::Switch, [0.0, 200.0]);
    let pc2 = t.add_node(NodeKind::Pc, [100.0, 200.0]);
    let (r, sw) = (node(&mut t, "r1").id, node(&mut t, "br1").id);
    t.add_link(ext, sw);
    t.add_link(r, sw2);
    t.add_link(sw2, pc2);
    t
}

#[test]
fn segmentet_mot_vardens_nat_ar_last_for_gaster() {
    let mut s = Server::new(wired());
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let id = |t: &mut Topology, n: &str| node(t, n).id;
    let pc1 = id(&mut c.t, "pc1");
    let sw1 = id(&mut c.t, "br1");
    let dhcp = |t: &mut Topology| {
        node(t, "pc1").ns.dhcp_servers.push(crate::model::DhcpServer {
            iface: "eth0".into(),
            pool_start: "10.0.0.100".into(),
            pool_end: "10.0.0.200".into(),
            ..Default::default()
        });
    };
    let cases: Vec<Edit> = vec![
        Box::new(dhcp),
        Box::new(|t| node(t, "br1").switch.priority = Some(0)),
        Box::new(|t| node(t, "br1").switch.stp = true),
        Box::new(|t| node(t, "r1").ns.gateway = "10.0.0.9".into()),
        Box::new(move |t| {
            let l = t
                .links
                .iter_mut()
                .find(|l| l.a.node == pc1 || l.b.node == pc1)
                .unwrap();
            let end = if l.a.node == pc1 { &mut l.a } else { &mut l.b };
            end.iface.addrs = vec!["10.0.0.1/24".into()];
        }),
        Box::new(move |t| t.remove_node(pc1)),
        Box::new(move |t| {
            let new = t.add_node(NodeKind::Pc, [300.0, 0.0]);
            t.add_link(new, sw1);
        }),
        // Förlänger segmentet: br2 kopplas ihop med br1.
        Box::new(move |t| {
            let sw2 = node(t, "br2").id;
            t.add_link(sw1, sw2);
        }),
    ];
    for case in cases {
        let said = refused(&mut s, &mut c, case);
        assert!(said.contains("värdens riktiga nät"), "{said}");
    }
    // Läget, och näten på routerns andra ben, går att ändra.
    node(&mut c.t, "pc1").pos = [7.0, 7.0];
    node(&mut c.t, "pc2").ns.gateway = "10.0.2.1".into();
    node(&mut c.t, "br2").switch.stp = true;
    let sw2 = id(&mut c.t, "br2");
    let pc3 = c.t.add_node(NodeKind::Pc, [300.0, 300.0]);
    c.t.add_link(pc3, sw2);
    c.settle(&mut s);
    assert_eq!(node(&mut s.t, "pc1").pos, [7.0, 7.0]);
    assert_eq!(node(&mut s.t, "pc2").ns.gateway, "10.0.2.1");
    assert!(node(&mut s.t, "br2").switch.stp);
    assert!(s.t.node(pc3).is_some(), "{:?}", c.notices);
    assert_same(&s, std::slice::from_ref(&c));
}

/// Labbet utan kortet: `w` lägger till en väg ut, och pc1 ska då vara i segmentet (eller inte).
fn pc_reaches(w: impl FnOnce(&mut Topology, u32, u32)) -> bool {
    let mut t = lab();
    let (sw, pc) = (node(&mut t, "br1").id, node(&mut t, "pc1").id);
    w(&mut t, sw, pc);
    reach::reach(&t).nodes.contains(&pc)
}

#[test]
fn varje_vag_ut_foljs() {
    use crate::model::Vxlan;
    let add = |t: &mut Topology, kind| t.add_node(kind, [0.0, 90.0]);
    // Vanliga labbet når ingenstans.
    assert!(!pc_reaches(|_, _, _| {}));
    for kind in [NodeKind::External, NodeKind::Azure, NodeKind::Aws] {
        assert!(pc_reaches(|t, sw, _| {
            let x = add(t, kind);
            t.add_link(x, sw);
        }));
    }
    // En befintlig container, men inte en ny.
    for existing in [true, false] {
        assert_eq!(
            existing,
            pc_reaches(|t, sw, _| {
                let x = add(t, NodeKind::Container);
                t.node_mut(x).unwrap().container.existing = existing;
                t.add_link(x, sw);
            })
        );
    }
    // Värden själv, direkt och genom en kedja av switchar.
    assert!(pc_reaches(|t, sw, _| {
        let h = add(t, NodeKind::Host);
        t.node_mut(h).unwrap().ns.in_root = true;
        let mid = add(t, NodeKind::OvsSwitch);
        t.add_link(mid, sw);
        t.add_link(h, mid);
    }));
    // En VM med egna QEMU-argument.
    for extra in ["", "-nic user"] {
        assert_eq!(
            !extra.is_empty(),
            pc_reaches(|t, sw, _| {
                let v = add(t, NodeKind::Vm);
                t.node_mut(v).unwrap().vm.extra_args = extra.into();
                t.add_link(v, sw);
            })
        );
    }
    // En switchs tunnel går från datorns nät; samma VNI i en värd hänger ihop med den.
    assert!(pc_reaches(|t, sw, _| {
        t.node_mut(sw).unwrap().switch.vxlans.push(Vxlan::default());
    }));
    for bridged in [true, false] {
        assert_eq!(
            bridged,
            pc_reaches(|t, _, pc| {
                let far = add(t, NodeKind::Switch);
                t.node_mut(far).unwrap().switch.vxlans.push(Vxlan::default());
                let h = add(t, NodeKind::Host);
                t.node_mut(h).unwrap().ns.vxlans.push(Vxlan::default());
                t.add_link(h, pc);
                // Kabeln till pc1:s andra ben är bryggad eller inte.
                let l = t.links.last_mut().unwrap();
                l.a.iface.bridged = bridged;
            })
        );
    }
    // En tunnel till en adress som inte finns i ritningen.
    assert!(pc_reaches(|t, sw, _| {
        let h = add(t, NodeKind::Host);
        t.node_mut(h).unwrap().ns.vxlans.push(Vxlan {
            remote: "192.0.2.7".into(),
            ..Default::default()
        });
        t.add_link(h, sw);
        t.links.last_mut().unwrap().a.iface.bridged = true;
    }));
    // Trådlöst: accesspunkten på switchen, datorn i samma nät utan kabel.
    assert!(pc_reaches(|t, sw, pc| {
        let ext = add(t, NodeKind::External);
        t.add_link(ext, sw);
        let ap = add(t, NodeKind::Host);
        t.add_link(sw, ap);
        t.links.last_mut().unwrap().b.iface.bridged = true;
        t.links.retain(|l| l.a.node != pc && l.b.node != pc);
        t.add_link(pc, ap);
        t.links.last_mut().unwrap().a.iface.wifi = Some(crate::wifi::WifiLogin {
            ssid: "nat".into(),
            ..Default::default()
        });
    }));
    // EVPN: routerns port läggs i samma VNI som en switchtunnel.
    assert!(pc_reaches(|t, _, pc| {
        let far = add(t, NodeKind::Switch);
        t.node_mut(far).unwrap().switch.vxlans.push(Vxlan::default());
        let r = add(t, NodeKind::Router);
        t.add_link(r, pc);
        let port = t.links.last().unwrap().a.iface.name.clone();
        t.node_mut(r).unwrap().ns.routing.evpn = Some(crate::evpn::Evpn {
            vnis: vec![crate::evpn::Vni {
                vni: 110,
                ifaces: vec![port],
            }],
            ..Default::default()
        });
    }));
}

#[test]
fn ett_dhcp_relas_server_ar_last() {
    let mut t = wired();
    node(&mut t, "r1").ns.dhcp_relay = Some(crate::model::DhcpRelay {
        ifaces: vec!["eth0".into()],
        server: "10.0.2.5".into(),
    });
    let pc2 = node(&mut t, "pc2").id;
    let l = t.links.iter_mut().find(|l| l.b.node == pc2).unwrap();
    l.b.iface.addrs = vec!["10.0.2.5/24".into()];
    let mut new = t.clone();
    node(&mut new, "pc2").ns.gateway = "10.0.2.1".into();
    assert!(reach::check(&t, &new).is_err());
}

#[test]
fn router_advertisements_pa_en_switch_nar_varddatorn() {
    let t = lab();
    let mut new = t.clone();
    node(&mut new, "pc1").ns.ra.push(Default::default());
    assert!(reach::check(&t, &new).unwrap_err().contains("värddatorn"));
    // En kabel direkt mellan två enheter har datorn ingen del i.
    let mut t = Topology::default();
    let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let b = t.add_node(NodeKind::Pc, [90.0, 0.0]);
    t.add_link(a, b);
    let mut new = t.clone();
    node(&mut new, "r1").ns.ra.push(Default::default());
    assert!(reach::check(&t, &new).is_ok());
}

#[test]
fn en_ny_hemlighet_stryks_inte_ur_det_gasten_redan_skrivit() {
    let mut t = lab();
    let db = t.add_appliance(Appliance::Databasserver, [0.0, 200.0]);
    node(&mut t, "pc1").ns.ntp_servers = vec!["x-senare-losen".into()];
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    node(&mut c.t, "r1").ns.domain_name = "a-senare-losen".into();
    node(&mut c.t, "r1").ns.nameservers = vec!["senare-losen".into()];
    c.settle(&mut s);
    // Värden tar samma text som lösenord: gästen får inte veta att gissningen var rätt.
    s.t.node_mut(db).unwrap().ns.services[0].db_password = "senare-losen".into();
    s.tick();
    c.drain();
    while c.handle() {}
    assert_eq!(node(&mut c.t, "r1").ns.domain_name, "a-senare-losen");
    assert_eq!(node(&mut c.t, "r1").ns.nameservers, ["senare-losen"]);
    // Det värden skrivit stryks som förut.
    assert_eq!(node(&mut c.t, "pc1").ns.ntp_servers, ["x-[dold]"]);
    // Även när listan gästen skrivit i flyttas om av värden.
    node(&mut s.t, "r1").ns.nameservers.insert(0, "10.0.0.53".into());
    s.tick();
    c.drain();
    while c.handle() {}
    assert_eq!(node(&mut c.t, "r1").ns.nameservers, ["10.0.0.53", "senare-losen"]);
}

#[test]
fn bron_ansluter_bara_till_den_egna_anvandarens_uttag() {
    let path = temp();
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // SAFETY: geteuid har inga förutsättningar.
    let uid = unsafe { libc::geteuid() };
    assert!(super::connect_to(&path, uid).is_some());
    assert!(super::connect_to(&path, uid + 1).is_none());
    // En länk till en annans katalog i /tmp duger inte.
    let link = dir.with_extension("lank");
    std::os::unix::fs::symlink(dir, &link).unwrap();
    assert!(super::connect_to(&link.join("s.sock"), uid).is_none());
    let _ = std::fs::remove_file(link);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn datorer_och_azure_doljs_for_gaster() {
    let mut t = lab();
    t.local_address = "203.0.113.1".into();
    t.machines.push(crate::machines::Machine {
        id: 1,
        name: "lab2".into(),
        address: "203.0.113.2".into(),
        ssh: "felix@hemlig-dator".into(),
    });
    let az = t.add_node(NodeKind::Azure, [0.0, 90.0]);
    let a = &mut t.node_mut(az).unwrap().azure;
    a.subscription = "sub-1234".into();
    a.resource_group = "rg-privat".into();
    a.vm_name = "vm-privat".into();
    a.public_ip = "198.51.100.7".into();
    a.remote_pubkey = "nyckel-abc".into();
    a.addrs = vec!["172.31.9.9/24".into()];
    a.routes = vec!["172.31.0.0/16 via 172.31.9.1".into()];
    let truth = t.clone();
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let seen = serde_json::to_string(&c.t).unwrap() + &s.host.view().to_string();
    for private in [
        "203.0.113",
        "hemlig-dator",
        "sub-1234",
        "rg-privat",
        "vm-privat",
        "198.51.100",
        "nyckel-abc",
        "172.31",
    ] {
        assert!(!seen.contains(private), "{private}");
    }
    // Gästens egen ändring går igenom, och värden har kvar sina värden.
    node(&mut c.t, "pc1").ns.gateway = "10.0.0.1".into();
    node(&mut c.t, "az1").pos = [5.0, 5.0];
    c.settle(&mut s);
    assert_eq!(node(&mut s.t, "pc1").ns.gateway, "10.0.0.1", "{:?}", c.notices);
    assert_eq!(s.t.machines, truth.machines);
    assert_eq!(s.t.local_address, truth.local_address);
    assert_eq!(s.t.node(az).unwrap().azure, truth.node(az).unwrap().azure);
    assert_eq!(s.t.node(az).unwrap().pos, [5.0, 5.0]);
}

/// Mätning för gränsen på antalet operationer: 500 enheter och 1000 kablar (kör i release med
/// `--ignored --nocapture`).
#[test]
#[ignore]
fn matning_av_varsta_meddelandet() {
    let mut t = lab();
    for i in 0..(rights::MAX_NODES - 3) {
        let id = t.add_appliance(Appliance::Databasserver, [i as f32, 0.0]);
        t.node_mut(id).unwrap().ns.services[0].db_password = format!("hemligt-{i:08}");
        t.add_link(id, 2);
    }
    while t.links.len() < rights::MAX_LINKS {
        t.add_link(1, 2);
    }
    let nodes: Vec<u32> = t.nodes.iter().map(|n| n.id).collect();
    let links: Vec<u32> = t.links.iter().map(|l| l.id).collect();
    for n in [1, 50, 200] {
        for kind in ["set", "set-kabel", "borta", "lagg", "tom"] {
            let mut s = Server::new(t.clone());
            let mut c = Client::join(&mut s, "Eve", Role::Edit);
            let ops: Vec<Op> = (0..n)
                .map(|i| match kind {
                    "set" => set(nodes[3 + i % 400], &["pos"], serde_json::json!([i, 1])),
                    "set-kabel" => Op::Set {
                        obj: Obj::Item(Coll::Links, links[links.len() - 1 - i % 900]),
                        path: vec!["netem".into()],
                        value: Some(serde_json::json!({"delay_ms": i % 7 + 1})),
                    },
                    "borta" => Op::Remove {
                        coll: Coll::Nodes,
                        id: 900_000 + i as u32,
                    },
                    "lagg" => Op::Add {
                        coll: Coll::Nodes,
                        value: serde_json::json!({"id": c.t.next_id + i as u32, "name": format!("n{i}"), "kind": "Pc", "pos": [0.0, 0.0]}),
                    },
                    _ => set(900_000, &["pos"], serde_json::json!([0, 0])),
                })
                .collect();
            c.outbox.push_back(ClientMsg::Ops {
                seq: 1,
                base: c.rev,
                ops,
            });
            let started = std::time::Instant::now();
            assert!(c.send(&mut s));
            println!("{kind} {n}: {:?}", started.elapsed());
        }
    }
}

#[test]
fn ett_meddelande_far_inte_ha_hur_manga_operationer_som_helst() {
    let mut s = Server::new(lab());
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    let pc = node(&mut c.t, "pc1").id;
    let ops = |n: usize| {
        (0..n)
            .map(|i| set(pc, &["pos"], serde_json::json!([i, 0])))
            .collect()
    };
    assert!(raw(&mut s, &mut c, 1, ops(201)).contains("för stor"));
    assert_eq!(raw(&mut s, &mut c, 2, ops(200)), "");
    assert_eq!(node(&mut s.t, "pc1").pos, [199.0, 0.0]);
}

#[test]
fn tecken_som_avslutar_ett_varde_i_en_konfiguration_nekas() {
    let mut t = lab();
    node(&mut t, "pc1").ns.services.push(crate::model::Service {
        database: "gammal;databas".into(),
        ..Default::default()
    });
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Eve", Role::Edit);
    for bad in ["a\"b", "a'b", "a`b", "a\\b", "a;include x", "a{", "a}"] {
        let edits: [Edit; 3] = [
            Box::new(move |t| node(t, "r1").ns.nat_list = bad.into()),
            Box::new(move |t| node(t, "r1").ns.domain_name = bad.into()),
            Box::new(move |t| {
                node(t, "r1").ns.firewall_zones.push(crate::model::FirewallZone {
                    name: bad.into(),
                    ifaces: Vec::new(),
                    policy: Default::default(),
                })
            }),
        ];
        for edit in edits {
            let said = refused(&mut s, &mut c, edit);
            assert!(said.contains("får inte"), "{bad}: {said}");
        }
    }
    // Vanliga värden går igenom, även det värden redan hade i samma tjänst.
    node(&mut c.t, "r1").ns.domain_name = "^65001$ sensor/+/# dc=a,dc=se".into();
    node(&mut c.t, "pc1").ns.services[0].port = 8080;
    c.settle(&mut s);
    assert_eq!(node(&mut s.t, "pc1").ns.services[0].port, 8080, "{:?}", c.notices);
    assert!(node(&mut s.t, "r1").ns.domain_name.starts_with("^65001$"));
}

/// En gäst får inte ändra labbtesterna, men byter gästen namn på en enhet följer de med.
#[test]
fn labbtesterna_foljer_med_nar_en_gast_byter_namn() {
    let mut t = lab();
    let (a, b) = (t.nodes[0].name.clone(), t.nodes[2].name.clone());
    crate::labbtest::add(&mut t, "", crate::uppdrag::Check::reach(&a, &b)).unwrap();
    let mut s = Server::new(t);
    let mut c = Client::join(&mut s, "Gäst", Role::Edit);
    node(&mut c.t, &b).name = "kontor".into();
    let mut all = [c];
    settle(&mut s, &mut all);
    let want = crate::uppdrag::Check::reach(&a, "kontor");
    assert_eq!(s.t.tests[0].check, want, "{:?}", all[0].notices);
    assert_eq!(all[0].t.tests[0].check, want);
    assert_same(&s, &all);
    let [mut c] = all;
    let why = refused(&mut s, &mut c, |t| t.tests.clear());
    assert!(why.contains("tests"), "{why}");
}
