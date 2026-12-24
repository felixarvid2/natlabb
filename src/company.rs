//! Steg-för-steg-scenariot "Bygg företagsnätet" i Academy.
//!
//! Kursens lektioner är stegen: nästa öppnas när det förra är klart, och ritningen följer med
//! (fönstret kräver ingen omladdning mellan stegen). Varje steg har en lösning som går att
//! göra på det man redan har: enheter och kablar skapas bara om de saknas. Ett stegs
//! startritning är lösningarna på stegen före.

use crate::academy::{Course, Goal, Lesson, Start, Task};
use crate::model::{
    Appliance, Backend, DnsRecord, DnsRecordKind, FirewallAction, FirewallProto, FirewallRule, FirewallZone,
    ForwardPort, NodeId, NodeKind, Route, ServiceKind, Topology, Zone,
};

/// Kursens id. Lektionerna heter `bygg-1`, `bygg-2` ...
pub const ID: &str = "bygg";

/// Är lektionen ett steg i scenariot?
pub fn is_step(lesson_id: &str) -> bool {
    lesson_id.starts_with("bygg-")
}

// ---------------------------------------------------------------- lösningar

/// Enheten med namnet, skapad om den saknas.
fn device(t: &mut Topology, name: &str, kind: NodeKind, a: Appliance, pos: [f32; 2]) -> NodeId {
    if let Some(n) = t.nodes.iter().find(|n| n.name == name) {
        return n.id;
    }
    let id = if a == Appliance::None {
        t.add_node(kind, pos)
    } else {
        t.add_appliance(a, pos)
    };
    if let Some(n) = t.node_mut(id) {
        n.name = name.into();
    }
    id
}

/// Kabeln mellan två enheter (skapad om den saknas) med de gränssnittsnamnen och adresserna.
fn cable(t: &mut Topology, a: (&str, &str, Option<&str>), b: (&str, &str, Option<&str>)) {
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).map(|n| n.id);
    let (Some(x), Some(y)) = (id(a.0), id(b.0)) else {
        return;
    };
    let found = t
        .links
        .iter()
        .find(|l| (l.a.node == x && l.b.node == y) || (l.a.node == y && l.b.node == x))
        .map(|l| l.id);
    let l = found.unwrap_or_else(|| t.add_link(x, y));
    let Some(link) = t.link_mut(l) else { return };
    for ep in [&mut link.a, &mut link.b] {
        let (_, ifname, addr) = if ep.node == x { a } else { b };
        ep.iface.name = ifname.into();
        ep.iface.addrs = addr.map(|s| vec![s.to_string()]).unwrap_or_default();
    }
}

fn gateway(t: &mut Topology, name: &str, gw: &str) {
    if let Some(n) = t.nodes.iter_mut().find(|n| n.name == name) {
        n.ns.gateway = gw.into();
    }
}

fn node<'a>(t: &'a mut Topology, name: &str) -> Option<&'a mut crate::model::Node> {
    t.nodes.iter_mut().find(|n| n.name == name)
}

/// Startritningen: huvudkontorets switch och två datorer utan adresser.
fn start() -> Topology {
    let mut t = Topology {
        name: "Företagsnätet".into(),
        ..Topology::default()
    };
    device(&mut t, "br0", NodeKind::Switch, Appliance::None, [300.0, 300.0]);
    for (name, port, x) in [("pc1", "v-pc1", 220.0), ("pc2", "v-pc2", 340.0)] {
        device(&mut t, name, NodeKind::Pc, Appliance::None, [x, 450.0]);
        cable(&mut t, ("br0", port, None), (name, "eth0", None));
    }
    t
}

fn solve_addresses(t: &mut Topology) {
    for (name, port, addr) in [
        ("pc1", "v-pc1", "10.80.1.100/24"),
        ("pc2", "v-pc2", "10.80.1.101/24"),
    ] {
        cable(t, ("br0", port, None), (name, "eth0", Some(addr)));
        gateway(t, name, "10.80.1.1");
    }
}

fn solve_router(t: &mut Topology) {
    device(t, "rt1", NodeKind::Router, Appliance::Brandvagg, [220.0, 150.0]);
    device(t, "br2", NodeKind::Switch, Appliance::None, [60.0, 150.0]);
    device(t, "inet1", NodeKind::Pc, Appliance::None, [60.0, 40.0]);
    cable(t, ("br0", "v-rt1", None), ("rt1", "eth0", Some("10.80.1.1/24")));
    cable(t, ("br2", "v-rt1w", None), ("rt1", "eth1", Some("192.0.2.10/24")));
    cable(
        t,
        ("br2", "v-inet1", None),
        ("inet1", "eth0", Some("192.0.2.100/24")),
    );
    if let Some(n) = node(t, "rt1") {
        n.ns.nat_iface = "eth1".into();
    }
}

fn solve_dmz(t: &mut Topology) {
    device(t, "br1", NodeKind::Switch, Appliance::None, [560.0, 150.0]);
    cable(
        t,
        ("br1", "v-rt1dmz", None),
        ("rt1", "eth2", Some("10.80.2.1/24")),
    );
    for (name, port, addr, x) in [
        ("web1", "v-web1", "10.80.2.11/24", 600.0),
        ("web2", "v-web2", "10.80.2.12/24", 720.0),
    ] {
        device(t, name, NodeKind::Pc, Appliance::Webbserver, [x, 40.0]);
        cable(t, ("br1", port, None), (name, "eth0", Some(addr)));
        gateway(t, name, "10.80.2.1");
    }
    let Some(n) = node(t, "rt1") else { return };
    if !n.ns.firewall_zones.iter().any(|z| z.name == "dmz") {
        n.ns.firewall_zones.push(FirewallZone {
            name: "dmz".into(),
            ifaces: vec!["eth2".into()],
            policy: FirewallAction::Deny,
        });
    }
    // Förinställningen låter allt inifrån gå vart som helst; nu gäller bara reglerna.
    if let Some(z) = n.ns.firewall_zones.iter_mut().find(|z| z.name == "inside") {
        z.policy = FirewallAction::Deny;
    }
    for from in ["inside", "outside"] {
        let rule = FirewallRule {
            in_zone: from.into(),
            out_zone: "dmz".into(),
            proto: FirewallProto::Tcp,
            port: 80,
            action: FirewallAction::Allow,
            ..FirewallRule::default()
        };
        if !n.ns.firewall_rules.contains(&rule) {
            n.ns.firewall_rules.push(rule);
        }
    }
}

fn solve_services(t: &mut Topology) {
    device(t, "lb1", NodeKind::Pc, Appliance::Lastbalanserare, [480.0, 40.0]);
    cable(t, ("br1", "v-lb1", None), ("lb1", "eth0", Some("10.80.2.10/24")));
    gateway(t, "lb1", "10.80.2.1");
    device(t, "dns1", NodeKind::Pc, Appliance::Dns, [460.0, 450.0]);
    cable(
        t,
        ("br0", "v-dns1", None),
        ("dns1", "eth0", Some("10.80.1.53/24")),
    );
    gateway(t, "dns1", "10.80.1.1");
    if let Some(s) = node(t, "lb1").and_then(|n| n.ns.services.first_mut()) {
        s.backends = ["10.80.2.11", "10.80.2.12"]
            .map(|a| Backend {
                address: a.into(),
                port: 0,
            })
            .to_vec();
    }
    if let Some(s) = node(t, "dns1").and_then(|n| n.ns.services.first_mut()) {
        s.zones = vec![Zone {
            name: "foretag.se".into(),
            records: [("ns1", "10.80.1.53"), ("www", "10.80.2.10")]
                .map(|(name, value)| DnsRecord {
                    kind: DnsRecordKind::A,
                    name: name.into(),
                    value: value.into(),
                    priority: 0,
                })
                .to_vec(),
            ..Zone::default()
        }];
    }
    for name in ["pc1", "pc2"] {
        if let Some(n) = node(t, name) {
            n.ns.nameservers = vec!["10.80.1.53".into()];
        }
    }
    if let Some(n) = node(t, "rt1") {
        n.ns.forwards = vec![ForwardPort {
            external: 80,
            to: "10.80.2.10".into(),
            ..ForwardPort::default()
        }];
    }
}

fn solve_vpn(t: &mut Topology) {
    device(t, "vpn1", NodeKind::Router, Appliance::Vpn, [460.0, 300.0]);
    device(t, "gw2", NodeKind::Router, Appliance::Vpn, [600.0, 300.0]);
    device(t, "br3", NodeKind::Switch, Appliance::None, [730.0, 300.0]);
    device(t, "pc3", NodeKind::Pc, Appliance::None, [730.0, 450.0]);
    cable(t, ("br0", "v-vpn1", None), ("vpn1", "eth0", Some("10.80.1.5/24")));
    cable(
        t,
        ("vpn1", "eth1", Some("198.51.100.1/24")),
        ("gw2", "eth1", Some("198.51.100.2/24")),
    );
    cable(t, ("br3", "v-gw2", None), ("gw2", "eth0", Some("10.90.0.1/24")));
    cable(t, ("br3", "v-pc3", None), ("pc3", "eth0", Some("10.90.0.10/24")));
    gateway(t, "pc3", "10.90.0.1");
    for (name, addr, net) in [
        ("vpn1", "10.99.0.1/24", "10.80.1.0/24"),
        ("gw2", "10.99.0.2/24", "10.90.0.0/24"),
    ] {
        if let Some(s) = node(t, name).and_then(|n| n.ns.services.first_mut()) {
            s.vpn_address = addr.into();
            s.vpn_networks = vec![net.into()];
        }
    }
    for name in ["pc1", "pc2"] {
        if let Some(n) = node(t, name) {
            let route = Route {
                dest: "10.90.0.0/24".into(),
                via: "10.80.1.5".into(),
                dev: String::new(),
                vrf: String::new(),
            };
            if !n.ns.routes.contains(&route) {
                n.ns.routes.push(route);
            }
        }
    }
}

const SOLUTIONS: [fn(&mut Topology); 5] = [
    solve_addresses,
    solve_router,
    solve_dmz,
    solve_services,
    solve_vpn,
];

/// Ritningen efter de `n` första stegen.
fn after(n: usize) -> Topology {
    let mut t = start();
    for f in &SOLUTIONS[..n] {
        f(&mut t);
    }
    t
}

fn start_1() -> Topology {
    after(0)
}
fn start_2() -> Topology {
    after(1)
}
fn start_3() -> Topology {
    after(2)
}
fn start_4() -> Topology {
    after(3)
}
fn start_5() -> Topology {
    after(4)
}

// ---------------------------------------------------------------- stegen

fn all(goals: Vec<Goal>) -> Goal {
    Goal::AllOf(goals)
}

fn address(node: &str, net: &str) -> Goal {
    Goal::HasAddress {
        node: node.into(),
        iface: "*".into(),
        in_subnet: net.into(),
    }
}

fn gw_goal(node: &str, gateway: &str) -> Goal {
    Goal::HasGateway {
        node: node.into(),
        gateway: gateway.into(),
    }
}

fn reach(from: &str, to: &str) -> Goal {
    Goal::Reach {
        from: from.into(),
        to: to.into(),
    }
}

fn service(node: &str, kind: ServiceKind) -> Goal {
    Goal::HasService {
        node: node.into(),
        kind,
    }
}

fn fw(src: &str, dst: &str, port: u16, allow: bool) -> Goal {
    Goal::Firewall {
        node: "rt1".into(),
        src: src.into(),
        dst: dst.into(),
        proto: FirewallProto::Tcp,
        port,
        allow,
    }
}

/// Ett stegs uppgifter: (text, ledtråd, lösning i ord, mål). Alla delar stegets lösning.
type Part = (&'static str, &'static str, &'static str, Goal);

fn step(nr: usize, title: &str, intro: &str, start: fn() -> Topology, parts: Vec<Part>) -> Lesson {
    let tasks = parts
        .into_iter()
        .enumerate()
        .map(|(i, (text, hint, solution, goal))| Task {
            id: format!("bygg-{nr}.t{}", i + 1),
            text: text.into(),
            hint: hint.into(),
            goal,
            solution_text: solution.into(),
            solution: Some(SOLUTIONS[nr - 1]),
        })
        .collect();
    Lesson {
        id: format!("bygg-{nr}"),
        title: format!("Steg {nr}: {title}"),
        intro: intro.into(),
        start: Start::Build(start),
        tasks,
    }
}

pub fn course() -> Course {
    Course {
        id: ID.into(),
        title: "Projekt: Bygg företagsnätet".into(),
        summary: "Ett helt företagsnät i fem steg, på samma ritning.".into(),
        coming_soon: false,
        lessons: vec![
            step(
                1,
                "Adressplan",
                "Företaget börjar med två datorer på en switch. Innernätet ska vara 10.80.1.0/24: \
                 routern, som kommer i nästa steg, får adressen 10.80.1.1. Du bygger vidare på samma \
                 ritning genom alla stegen, så spara den gärna (Ctrl+S). Namnen i uppgifterna måste \
                 stämma, för det är så programmet hittar enheterna.",
                start_1,
                vec![
                    (
                        "Ge pc1 och pc2 varsin adress i 10.80.1.0/24.",
                        "Markera datorn och skriv adressen med /24 på eth0.",
                        "pc1 10.80.1.100/24, pc2 10.80.1.101/24.",
                        all(vec![
                            address("pc1", "10.80.1.0/24"),
                            address("pc2", "10.80.1.0/24"),
                        ]),
                    ),
                    (
                        "Sätt standardgatewayen 10.80.1.1 på båda datorerna.",
                        "Fältet Standardgateway under Namnrymd.",
                        "Gateway 10.80.1.1 på pc1 och pc2.",
                        all(vec![gw_goal("pc1", "10.80.1.1"), gw_goal("pc2", "10.80.1.1")]),
                    ),
                    (
                        "pc1 ska nå pc2.",
                        "Två adresser i samma nät räcker, switchen behöver ingen inställning.",
                        "Med adresserna ovan når datorerna varandra genom br0.",
                        all(vec![reach("pc1", "pc2"), reach("pc2", "pc1")]),
                    ),
                ],
            ),
            step(
                2,
                "Router med NAT mot internet",
                "Lägg till förinställningen Brandvägg och döp den till rt1. Koppla den först till br0 \
                 (eth0, 10.80.1.1/24) och sedan till en ny switch br2 (eth1, 192.0.2.10/24). På br2 \
                 sitter datorn inet1 (192.0.2.100/24), som får föreställa internet och inte har någon \
                 väg tillbaka till innernätet: därför behövs NAT.",
                start_2,
                vec![
                    (
                        "pc1 och pc2 ska nå routerns adress 10.80.1.1.",
                        "Kabeln mot br0 ska vara rt1:s eth0, med adressen 10.80.1.1/24.",
                        "rt1 eth0 = 10.80.1.1/24, kopplad till br0.",
                        all(vec![reach("pc1", "10.80.1.1"), reach("pc2", "10.80.1.1")]),
                    ),
                    (
                        "rt1 ska nå inet1 på 192.0.2.100.",
                        "inet1 och rt1:s eth1 ska ligga i 192.0.2.0/24 på samma switch.",
                        "rt1 eth1 = 192.0.2.10/24 och inet1 = 192.0.2.100/24 på br2.",
                        reach("rt1", "192.0.2.100"),
                    ),
                    (
                        "Slå på NAT ut mot internet, så att pc1 når inet1.",
                        "NAT och brandvägg på rt1: välj WAN-gränssnittet mot internet.",
                        "WAN-gränssnitt eth1 på rt1.",
                        all(vec![
                            Goal::NatOnNet {
                                node: "rt1".into(),
                                net: "192.0.2.0/24".into(),
                            },
                            reach("pc1", "192.0.2.100"),
                        ]),
                    ),
                ],
            ),
            step(
                3,
                "Brandvägg med DMZ",
                "Webbservrarna ska stå i en egen zon, DMZ (10.80.2.0/24), så att ett intrång där inte \
                 når innernätet. Lägg till switchen br1 på rt1:s eth2 (10.80.2.1/24) och två \
                 webbservrar, web1 (10.80.2.11) och web2 (10.80.2.12). Skapa zonen dmz i rt1:s \
                 brandvägg. Lastbalanseraren får senare 10.80.2.10.",
                start_3,
                vec![
                    (
                        "Ställ upp web1 och web2 i DMZ, med rt1 (10.80.2.1) som gateway.",
                        "Förinställningen Webbserver ger tjänsten. rt1 behöver en adress på eth2.",
                        "br1 på rt1 eth2 (10.80.2.1/24), web1 10.80.2.11/24, web2 10.80.2.12/24.",
                        all(vec![
                            address("rt1", "10.80.2.0/24"),
                            service("web1", ServiceKind::Web),
                            service("web2", ServiceKind::Web),
                            address("web1", "10.80.2.0/24"),
                            address("web2", "10.80.2.0/24"),
                            gw_goal("web1", "10.80.2.1"),
                            gw_goal("web2", "10.80.2.1"),
                        ]),
                    ),
                    (
                        "Innernätet och internet ska få nå DMZ på TCP port 80.",
                        "Zonen dmz med gränssnittet eth2, och en regel per källzon.",
                        "Zonen dmz (eth2, neka). Regler: inside till dmz TCP 80 tillåt, \
                         outside till dmz TCP 80 tillåt.",
                        all(vec![
                            fw("10.80.1.100", "10.80.2.10", 80, true),
                            fw("192.0.2.100", "10.80.2.10", 80, true),
                        ]),
                    ),
                    (
                        "Allt annat in i och ut ur DMZ ska nekas.",
                        "Zonens standardåtgärd gäller det ingen regel matchar. Vad står zonen inside på? \
                         Regeln från inside till outside släpper ändå ut trafiken mot internet.",
                        "Sätt standardåtgärden neka på zonerna dmz och inside, och tillåt inget annat in i \
                         eller ut ur DMZ.",
                        all(vec![
                            fw("10.80.2.11", "10.80.1.100", 22, false),
                            fw("10.80.1.100", "10.80.2.11", 22, false),
                            fw("192.0.2.100", "10.80.2.11", 22, false),
                            Goal::NotReach {
                                from: "web1".into(),
                                to: "pc1".into(),
                            },
                        ]),
                    ),
                ],
            ),
            step(
                4,
                "DNS och webb bakom lastbalanserare",
                "Lägg till lastbalanseraren lb1 (10.80.2.10) i DMZ och namnservern dns1 (10.80.1.53) i \
                 innernätet, med zonen foretag.se. Datorerna ska fråga dns1, och besök utifrån på \
                 port 80 ska skickas till lb1.",
                start_4,
                vec![
                    (
                        "lb1 ska dela trafiken mellan web1 och web2.",
                        "Lägg in båda servrarnas adresser bland lastbalanserarens backends.",
                        "lb1 10.80.2.10/24, gateway 10.80.2.1, backends 10.80.2.11 och 10.80.2.12.",
                        all(vec![
                            address("lb1", "10.80.2.0/24"),
                            Goal::Balances {
                                node: "lb1".into(),
                                backends: vec!["10.80.2.11".into(), "10.80.2.12".into()],
                            },
                        ]),
                    ),
                    (
                        "www.foretag.se ska ge 10.80.2.10 på pc1 och pc2.",
                        "En zon foretag.se med en A-post www, och namnservern på datorerna.",
                        "dns1 10.80.1.53/24 med posten www = 10.80.2.10; namnserver 10.80.1.53 på pc1 och pc2.",
                        all(["pc1", "pc2"]
                            .map(|p| Goal::Resolves {
                                from: p.into(),
                                name: "www.foretag.se".into(),
                                ip: "10.80.2.10".into(),
                            })
                            .to_vec()),
                    ),
                    (
                        "Vidarebefordra port 80 från internet till lb1.",
                        "Portvidarebefordran under NAT och brandvägg på rt1.",
                        "rt1: TCP 80 till 10.80.2.10.",
                        Goal::PortForward {
                            node: "rt1".into(),
                            port: 80,
                            to: "10.80.2.10".into(),
                        },
                    ),
                ],
            ),
            step(
                5,
                "VPN till filialen",
                "Filialen (10.90.0.0/24) har datorn pc3. Lägg till två VPN-gateways: vpn1 i innernätet \
                 (eth0 10.80.1.5) och gw2 vid filialens switch br3 (eth0 10.90.0.1). En kabel mellan \
                 deras eth1 (198.51.100.1 och .2) får föreställa det publika nätet. Datorerna i \
                 innernätet behöver en rutt till filialen genom vpn1.",
                start_5,
                vec![
                    (
                        "pc3 i filialen ska ha en adress i 10.90.0.0/24 och nå sin gateway 10.90.0.1.",
                        "pc3 och gw2:s eth0 på switchen br3.",
                        "br3 med gw2 eth0 10.90.0.1/24 och pc3 10.90.0.10/24, gateway 10.90.0.1.",
                        all(vec![address("pc3", "10.90.0.0/24"), reach("pc3", "10.90.0.1")]),
                    ),
                    (
                        "Koppla ihop kontoren med en VPN-tunnel: pc1 och pc3 ska nå varandra.",
                        "Varje gateway behöver tunneladress och sitt eget nät. Glöm inte rutten på pc1.",
                        "WireGuard: vpn1 10.99.0.1/24 med nätet 10.80.1.0/24, gw2 10.99.0.2/24 med \
                         10.90.0.0/24; rutt 10.90.0.0/24 via 10.80.1.5 på pc1 och pc2.",
                        all(vec![
                            service("vpn1", ServiceKind::Vpn),
                            service("gw2", ServiceKind::Vpn),
                            reach("pc1", "pc3"),
                            reach("pc3", "pc1"),
                        ]),
                    ),
                ],
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::academy::{GoalStatus, apply_solution, evaluate};
    use crate::validate::{self, Severity};

    fn errors(t: &Topology) -> Vec<String> {
        validate::validate(t)
            .into_iter()
            .filter(|p| p.severity == Severity::Error)
            .map(|p| p.message)
            .collect()
    }

    #[test]
    fn each_step_builds_on_the_previous() {
        let c = course();
        let mut t = c.lessons[0].start_topology();
        for (i, l) in c.lessons.iter().enumerate() {
            assert_eq!(t, l.start_topology(), "{}", l.id);
            assert_eq!(errors(&t), Vec::<String>::new(), "före {}", l.id);
            for task in &l.tasks {
                assert_ne!(
                    evaluate(&task.goal, &t, None),
                    GoalStatus::Done,
                    "{} är löst i förväg",
                    task.id
                );
            }
            assert!(apply_solution(&mut t, &l.tasks[0]));
            assert_eq!(errors(&t), Vec::<String>::new(), "{}", l.id);
            // Stegets mål och alla tidigare gäller fortfarande.
            for task in c.lessons[..=i].iter().flat_map(|l| &l.tasks) {
                assert_eq!(evaluate(&task.goal, &t, None), GoalStatus::Done, "{}", task.id);
            }
            // Lösningen en gång till ändrar ingenting.
            let again = {
                let mut x = t.clone();
                apply_solution(&mut x, &l.tasks[0]);
                x
            };
            assert_eq!(again, t, "{}", l.id);
        }
    }

    #[test]
    fn positions_fit_and_names_are_unique() {
        let t = after(SOLUTIONS.len());
        let mut names = std::collections::BTreeSet::new();
        for n in &t.nodes {
            assert!(names.insert(&n.name));
            assert!((0.0..=800.0).contains(&n.pos[0]) && (0.0..=500.0).contains(&n.pos[1]));
        }
    }
}
