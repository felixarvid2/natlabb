//! Academy-kursen "Säkerhet": försvar mot en felkopplad eller felinställd enhet i nätet.
//!
//! Den obehöriga enheten är en vanlig enhet i ritningen med programmets vanliga inställningar
//! (en DHCP-server för mycket, en adress som redan är tagen, en dator på fel port). Ingenting
//! skickar förfalskade paket. Uppgifterna rättas mot ritningen (skyddet på porten) och mot det
//! byggda nätet (`live_check`). Att ta bort den obehöriga enheten räknas aldrig: porten ska
//! skyddas.

use crate::academy::{Course, Goal, Lesson, Start, Task, cable, gw, named, node};
use crate::model::{DhcpServer, LinkId, NodeKind, PortSecurity, Snooping, Topology};
use crate::netem::Netem;

pub const ID: &str = "sakerhet";

/// MAC-adressen som porten i tredje lektionen är reserverad för.
pub const PRINTER_MAC: &str = "02:00:00:00:00:10";

/// Lång kabel: svaren den vägen kommer alltid sist, så att felet syns varje gång.
const SLOW_MS: u32 = 300;

fn slow(t: &mut Topology, link: LinkId) {
    if let Some(l) = t.link_mut(link) {
        l.netem = Some(Netem {
            delay_ms: SLOW_MS,
            ..Netem::default()
        });
    }
}

fn link_of(t: &Topology, name: &str) -> Option<LinkId> {
    let id = t.nodes.iter().find(|n| n.name == name)?.id;
    t.links_of(id).next().map(|l| l.id)
}

fn dhcp_server(last: u8, first_lease: u8) -> Vec<DhcpServer> {
    vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: format!("10.84.0.{first_lease}"),
        pool_end: format!("10.84.0.{}", first_lease + 20),
        gateway: format!("10.84.0.{last}"),
        ..Default::default()
    }]
}

fn dhcp_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [400.0, 220.0]);
    // Servrarna före datorerna, så att de svarar när datorerna frågar.
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 60.0]);
    let extra = node(&mut t, NodeKind::Pc, "extra", [700.0, 220.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [200.0, 400.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [600.0, 400.0]);
    cable(&mut t, (sw, "v-r", None), (r, "eth0", Some("10.84.0.1/24")));
    cable(
        &mut t,
        (sw, "v-extra", None),
        (extra, "eth0", Some("10.84.0.66/24")),
    );
    for (pc, port) in [(a, "v-pc1"), (b, "v-pc2")] {
        cable(&mut t, (sw, port, None), (pc, "eth0", None));
        if let Some(l) = t.links.last_mut() {
            for e in [&mut l.a, &mut l.b] {
                e.iface.dhcp = e.node == pc;
            }
        }
    }
    if let Some(n) = t.node_mut(r) {
        n.ns.dhcp_servers = dhcp_server(1, 100);
    }
    if let Some(n) = t.node_mut(extra) {
        n.ns.dhcp_servers = dhcp_server(66, 200);
    }
    if let Some(l) = link_of(&t, "r") {
        slow(&mut t, l);
    }
    named(
        t,
        "Säkerhet: falsk DHCP-server",
        "Datorerna får fel gateway. Vem delar ut den?",
    )
}

fn arp_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [400.0, 220.0]);
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 60.0]);
    let printer = node(&mut t, NodeKind::Pc, "skrivare", [700.0, 220.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [200.0, 400.0]);
    cable(&mut t, (sw, "v-r", None), (r, "eth0", Some("10.85.0.1/24")));
    cable(
        &mut t,
        (sw, "v-skrivare", None),
        (printer, "eth0", Some("10.85.0.1/24")),
    );
    cable(&mut t, (sw, "v-pc1", None), (a, "eth0", Some("10.85.0.10/24")));
    gw(&mut t, "pc1", "10.85.0.1");
    if let Some(l) = link_of(&t, "r") {
        slow(&mut t, l);
    }
    named(
        t,
        "Säkerhet: två enheter med samma adress",
        "pc1 pratar med fel enhet när den ska till gatewayen.",
    )
}

fn port_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [150.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "server", [400.0, 340.0]);
    let g = node(&mut t, NodeKind::Pc, "gast", [650.0, 340.0]);
    for (pc, port, addr) in [
        (a, "v-pc1", "10.86.0.10/24"),
        (b, "v-server", "10.86.0.20/24"),
        (g, "v-skrivare", "10.86.0.66/24"),
    ] {
        cable(&mut t, (sw, port, None), (pc, "eth0", Some(addr)));
    }
    named(
        t,
        "Säkerhet: obehörig dator",
        "gast sitter i porten som är till för skrivaren.",
    )
}

fn trust_router(t: &mut Topology) {
    if let Some(n) = t.nodes.iter_mut().find(|n| n.name == "sw1") {
        n.switch.snooping = Some(Snooping {
            trusted: vec!["v-r".into()],
            rate_limit: None,
            ..Snooping::default()
        });
    }
}

fn lock_port(t: &mut Topology) {
    let Some(sw) = t.nodes.iter().find(|n| n.name == "sw1").map(|n| n.id) else {
        return;
    };
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if e.node == sw && e.iface.name == "v-skrivare" {
                e.iface.port_security = Some(PortSecurity {
                    max_macs: 1,
                    allowed: vec![PRINTER_MAC.into()],
                    ..Default::default()
                });
            }
        }
    }
}

fn task(
    id: &str,
    text: &str,
    hint: &str,
    goal: Goal,
    solution_text: &str,
    solution: Option<fn(&mut Topology)>,
) -> Task {
    Task {
        id: id.into(),
        text: text.into(),
        hint: hint.into(),
        goal,
        solution_text: solution_text.into(),
        solution,
    }
}

fn lesson(id: &str, title: &str, intro: &str, start: fn() -> Topology, tasks: Vec<Task>) -> Lesson {
    Lesson {
        id: id.into(),
        title: title.into(),
        intro: intro.into(),
        start: Start::Build(start),
        tasks,
    }
}

fn snooping(untrusted: &str) -> Goal {
    Goal::SnoopingOn {
        switch: "sw1".into(),
        trusted: "v-r".into(),
        untrusted: untrusted.into(),
    }
}

fn locked() -> Goal {
    Goal::PortLocked {
        switch: "sw1".into(),
        port: "v-skrivare".into(),
        mac: PRINTER_MAC.into(),
    }
}

/// De levande målen kräver också skyddet: utan det kan rätt enhet råka svara först.
fn allow_ticket(t: &mut Topology) {
    crate::waf::set_rule(t, 930_120, true);
}

pub fn course() -> Course {
    Course {
        id: ID.into(),
        title: "7. Säkerhet".into(),
        summary: "Skydda nätet mot en felinställd eller obehörig enhet.".into(),
        coming_soon: false,
        lessons: vec![
            lesson(
                "sak-1",
                "Falsk DHCP-server",
                "Någon har kopplat in enheten extra, som också delar ut adresser med sig själv som gateway. \
                 Datorerna tar det svar som kommer först. Bygg nätet och se i inspektorn (eller med \
                 ip route) vilken gateway pc1 fick och från vilken server lånet kom. Riktiga switchar \
                 skyddar med DHCP snooping: bara betrodda portar får skicka DHCP-svar. Att ta bort extra \
                 räknas inte, porten ska skyddas.",
                dhcp_start,
                vec![
                    task(
                        "sak-1.t1",
                        "Slå på DHCP snooping på sw1 så att bara porten mot routern är betrodd.",
                        "Markera sw1. Vilken port går till den riktiga DHCP-servern?",
                        snooping("v-extra"),
                        "Slå på DHCP snooping och ARP-inspektion på sw1 och kryssa bara i porten v-r.",
                        Some(trust_router),
                    ),
                    task(
                        "sak-1.t2",
                        "pc1 ska få gatewayen 10.84.0.1 av DHCP i det byggda nätet.",
                        "Bygg nätet (eller ändringen) och tryck på kontrollera igen.",
                        Goal::AllOf(vec![
                            snooping("v-extra"),
                            Goal::LiveGateway {
                                client: "pc1".into(),
                                gateway: "10.84.0.1".into(),
                            },
                        ]),
                        "Med snooping påslaget kastas svaren från extra, och pc1 begär en ny adress.",
                        None,
                    ),
                ],
            ),
            lesson(
                "sak-2",
                "Två enheter med gatewayens adress",
                "Skrivaren har fått samma adress som routern. Båda svarar när pc1 frågar vem som har \
                 10.85.0.1, och det svar som kommer först gäller. Jämför ARP-tabellen i pc1 med \
                 MAC-adresserna på routern och skrivaren, och switchens MAC-tabell för att se vilken \
                 port det är. Riktiga switchar skyddar med ARP-inspektion: ARP från en obetrodd port \
                 måste stämma med vad som är känt. Att ta bort skrivaren eller bara byta dess adress \
                 räcker inte, porten ska skyddas.",
                arp_start,
                vec![
                    task(
                        "sak-2.t1",
                        "Slå på ARP-inspektion på sw1 så att bara porten mot routern är betrodd.",
                        "ARP-inspektionen slås på tillsammans med DHCP snooping.",
                        snooping("v-skrivare"),
                        "Slå på DHCP snooping och ARP-inspektion på sw1 och kryssa bara i porten v-r.",
                        Some(trust_router),
                    ),
                    task(
                        "sak-2.t2",
                        "pc1 ska ha routerns MAC-adress för 10.85.0.1 i det byggda nätet.",
                        "Bygg ändringen och kontrollera igen.",
                        Goal::AllOf(vec![
                            snooping("v-skrivare"),
                            Goal::LiveArp {
                                client: "pc1".into(),
                                ip: "10.85.0.1".into(),
                                owner: "r".into(),
                            },
                        ]),
                        "Skrivarens ARP om routerns adress kastas på den obetrodda porten.",
                        None,
                    ),
                ],
            ),
            lesson(
                "sak-3",
                "Obehörig dator på en port",
                &format!(
                    "Porten v-skrivare på sw1 är till för skrivaren med MAC-adressen {PRINTER_MAC}, men \
                     datorn gast sitter i den och når allt. Switchens MAC-tabell visar vilken adress \
                     porten har lärt sig. Riktiga switchar skyddar med port security (bara kända \
                     MAC-adresser) eller 802.1X (inloggning). Att koppla ur gast räknas inte, porten ska \
                     skyddas."
                ),
                port_start,
                vec![
                    task(
                        "sak-3.t1",
                        "Begränsa porten v-skrivare till skrivarens MAC-adress, högst en adress.",
                        "Markera kabeln till gast och öppna port security på switchens sida.",
                        locked(),
                        &format!(
                            "Slå på port security på v-skrivare med högst 1 adress och tillåt {PRINTER_MAC}."
                        ),
                        Some(lock_port),
                    ),
                    task(
                        "sak-3.t2",
                        "gast ska inte nå pc1 i det byggda nätet.",
                        "Bygg ändringen och kontrollera igen.",
                        Goal::AllOf(vec![
                            locked(),
                            Goal::LivePing {
                                from: "gast".into(),
                                to: "pc1".into(),
                                expect: false,
                            },
                        ]),
                        "Med port security släpps ingen annan MAC-adress in på porten.",
                        None,
                    ),
                    task(
                        "sak-3.t3",
                        "pc1 ska fortfarande nå servern i det byggda nätet.",
                        "Skyddet ska bara gälla porten till gast.",
                        Goal::AllOf(vec![
                            locked(),
                            Goal::LivePing {
                                from: "pc1".into(),
                                to: "server".into(),
                                expect: true,
                            },
                        ]),
                        "Vanlig trafik påverkas inte.",
                        None,
                    ),
                ],
            ),
            lesson(
                "sak-4",
                "Webbrandvägg: ett falsklarm",
                "En webbrandvägg stoppar begäranden som ser farliga ut, men ibland stoppar den en vanlig \
                 användare. Här får teknikern svaret 403 när ärendetexten nämner en fil. Bygg nätet och kör \
                 på pc1: curl -k \"https://10.80.0.2/arende?text=/etc/hosts\". Öppna \
                 Webbrandvägg och se i händelserna vilken regel som stoppade. Stäng bara av den regeln.",
                crate::templates::waf,
                vec![task(
                    "sak-4.t1",
                    "Släpp igenom ärendet utan att sluta blockera.",
                    "Händelsen visar regelns nummer. Knappen Stäng av regeln här finns på raden.",
                    Goal::WafRule {
                        node: "waf1".into(),
                        rule: 930_120,
                    },
                    "Stäng av regel 930120 och tryck på Tillämpa.",
                    Some(allow_ticket),
                )],
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::academy::{self, GoalStatus, apply_solution, evaluate};
    use crate::validate;

    #[test]
    fn ett_bra_svar_utan_skydd_racker_inte() {
        for l in &course().lessons {
            let t = l.start_topology();
            for task in &l.tasks {
                // Alla prov i det byggda nätet går som uppgiften vill.
                let mut answers = std::collections::BTreeMap::new();
                let (mut pings, mut live) = (Vec::new(), Vec::new());
                academy::pings_needed(&task.goal, &mut pings);
                academy::live_needed(&task.goal, &mut live);
                answers.extend(live.iter().map(|g| (academy::live_key(g), true)));
                answers.extend(pings.iter().map(|(a, b)| (academy::ping_key(a, b), a != "gast")));
                let env = academy::Env {
                    topo: &t,
                    live: None,
                    pings: &answers,
                };
                let st = academy::evaluate_env(&task.goal, &env);
                assert!(matches!(st, GoalStatus::NotYet(_)), "{}: {st:?}", task.id);
            }
        }
    }

    #[test]
    fn olosta_fran_borjan_och_losta_med_skyddet() {
        let c = course();
        for l in &c.lessons {
            let start = l.start_topology();
            assert!(!validate::has_errors(&validate::validate(&start)), "{}", l.id);
            let first = &l.tasks[0];
            assert!(matches!(
                evaluate(&first.goal, &start, None),
                GoalStatus::NotYet(_)
            ));
            let mut fixed = start.clone();
            assert!(apply_solution(&mut fixed, first));
            assert_eq!(evaluate(&first.goal, &fixed, None), GoalStatus::Done, "{}", l.id);
            assert!(!validate::has_errors(&validate::validate(&fixed)), "{}", l.id);
        }
    }

    #[test]
    fn att_ta_bort_enheten_raknas_inte() {
        let c = course();
        for (l, device) in c.lessons.iter().zip(["extra", "skrivare", "gast"]) {
            let mut t = l.start_topology();
            let id = t.nodes.iter().find(|n| n.name == device).unwrap().id;
            t.remove_node(id);
            assert_ne!(evaluate(&l.tasks[0].goal, &t, None), GoalStatus::Done, "{}", l.id);
            assert!(apply_solution(&mut t, &l.tasks[0]));
            if l.id != "sak-3" {
                assert_ne!(evaluate(&l.tasks[0].goal, &t, None), GoalStatus::Done, "{}", l.id);
            }
        }
    }

    #[test]
    fn upptagen_adress_slapps_inte_fran_obetrodd_port() {
        let mut t = arp_start();
        trust_router(&mut t);
        let sw = t.nodes.iter().find(|n| n.name == "sw1").unwrap().clone();
        let statics = crate::snoop::statics(&t, &sw);
        let ports: Vec<&str> = statics.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(ports, ["v-pc1"], "{statics:?}");
        let warned = validate::validate(&t)
            .iter()
            .any(|p| p.message.contains("redan finns bakom en betrodd port"));
        assert!(warned);
    }

    #[test]
    fn levande_mal_tolkar_utdata() {
        // Målet i nätet, utan kravet på skyddet i ritningen.
        let live = |l: &Lesson| {
            let mut out = Vec::new();
            academy::live_needed(&l.tasks[1].goal, &mut out);
            out.remove(0)
        };
        let c = course();
        let dhcp = c.lessons[0].start_topology();
        let goal = &live(&c.lessons[0]);
        let route = |out: &'static str| move |_: Vec<String>| Some(out.to_string());
        assert!(academy::live_check(
            goal,
            &dhcp,
            &route("default via 10.84.0.1 dev eth0 proto dhcp\n")
        ));
        assert!(!academy::live_check(
            goal,
            &dhcp,
            &route("default via 10.84.0.66 dev eth0\n")
        ));
        assert!(!academy::live_check(goal, &dhcp, &route("")));

        let arp = c.lessons[1].start_topology();
        let goal = &live(&c.lessons[1]);
        let answer = |seen: &'static str| {
            move |argv: Vec<String>| {
                assert_eq!(crate::allow::check(&argv), Ok(()), "{argv:?}");
                Some(if argv.contains(&"link".to_string()) {
                    "2: eth0@if5: <UP> mtu 1500\\    link/ether aa:bb:cc:00:00:01 brd ff:ff:ff:ff:ff:ff"
                        .into()
                } else {
                    format!("10.85.0.1 dev eth0 lladdr {seen} REACHABLE\n")
                })
            }
        };
        assert!(academy::live_check(goal, &arp, &answer("aa:bb:cc:00:00:01")));
        assert!(!academy::live_check(goal, &arp, &answer("aa:bb:cc:00:00:02")));
    }
}
