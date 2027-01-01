//! Academy-kursen "Industrinät": kontoret når från början styrenheterna, och
//! eleven ska stänga det utan att driften tappar kontakten. Inget angrips:
//! kontorsdatorn använder samma vanliga Modbus-klient som panelen.

use crate::academy::{Course, Goal, Lesson, Start, Task};
use crate::model::{FirewallAction, FirewallProto, FirewallRule, Topology};
use crate::templates;

pub const ID: &str = "industri";

/// Mallen `industri` med en regel för mycket: kontoret får ansluta till port
/// 502 i styrnätet.
pub fn open_start() -> Topology {
    let mut t = templates::all()
        .into_iter()
        .find(|t| t.id == "industri")
        .map(|t| (t.build)())
        .unwrap_or_default();
    if let Some(r) = t.nodes.iter_mut().find(|n| n.name == "r1") {
        r.ns.firewall_rules.push(FirewallRule {
            in_zone: "kontor".into(),
            out_zone: "ot".into(),
            proto: FirewallProto::Tcp,
            port: crate::modbus::PORT,
            action: FirewallAction::Allow,
            ..FirewallRule::default()
        });
    }
    t.name = "Industrinät: kontoret når styrningen".into();
    t.notes = "Kontorsdatorn pc1 når styrenheterna direkt. Stäng det, men låt panelen och \
               historikservern fortsätta läsa."
        .into();
    t
}

fn solve(t: &mut Topology) {
    if let Some(r) = t.nodes.iter_mut().find(|n| n.name == "r1") {
        r.ns.firewall_rules
            .retain(|x| x.in_zone != "kontor" || x.out_zone != "ot");
    }
}

/// Mallen med en för vid regel: hela DMZ får ansluta till styrnätet, så
/// historikservern kan gå förbi filtret.
pub fn bypass_start() -> Topology {
    let mut t = open_start();
    solve(&mut t);
    if let Some(r) = t.nodes.iter_mut().find(|n| n.name == "r1") {
        for x in r.ns.firewall_rules.iter_mut().filter(|x| x.in_zone == "dmz") {
            x.source.clear();
        }
    }
    t.name = "Industrinät: förbi filtret".into();
    t.notes = "Historikservern kan gå förbi Modbusfiltret och skriva direkt till styrenheterna. Bara \
               filtret i DMZ ska få ansluta."
        .into();
    t
}

fn narrow(t: &mut Topology) {
    if let Some(r) = t.nodes.iter_mut().find(|n| n.name == "r1") {
        for x in r.ns.firewall_rules.iter_mut().filter(|x| x.in_zone == "dmz") {
            x.source = "10.20.20.5".into();
        }
    }
}

fn port(from: &str, to: &str, port: u16, open: bool) -> Goal {
    Goal::Port {
        from: from.into(),
        to: to.into(),
        port,
        open,
    }
}

fn task(
    id: &str,
    text: &str,
    hint: &str,
    goal: Goal,
    solution_text: &str,
    solution: fn(&mut Topology),
) -> Task {
    Task {
        id: id.into(),
        text: text.into(),
        hint: hint.into(),
        goal,
        solution_text: solution_text.into(),
        solution: Some(solution),
    }
}

pub fn course() -> Course {
    Course {
        id: ID.into(),
        title: "8. Industrinät".into(),
        summary: "Håll styrsystemet åtskilt från kontoret.".into(),
        coming_soon: false,
        lessons: vec![
            Lesson {
                id: "industri-1".into(),
                title: "Kontoret når styrenheten".into(),
                intro: "En styrenhet (PLC) pratar Modbus, som varken har inloggning eller kryptering: den \
                    som når TCP-port 502 kan läsa och skriva. Öppna Industrinät och fliken Zoner för \
                    att se vilka flöden som släpps. Bygg nätet och prova natlabb modbus skriv från \
                    pc1 till plc-tank."
                    .into(),
                start: Start::Build(open_start),
                tasks: vec![
                    task(
                        "industri-1.t1",
                        "pc1 ska inte nå styrenheterna på TCP 502, men panelen hmi ska göra det.",
                        "Titta på brandväggsreglerna i r1.",
                        Goal::AllOf(vec![
                            port("pc1", "plc-tank", 502, false),
                            port("pc1", "plc-band", 502, false),
                            port("hmi", "plc-tank", 502, true),
                            port("hmi", "plc-band", 502, true),
                        ]),
                        "Ta bort regeln i r1 som släpper kontor till ot på port 502.",
                        solve,
                    ),
                    task(
                        "industri-1.t2",
                        "Historikservern ska fortfarande läsa genom filtret, och kontoret ska inte nå det.",
                        "Filtret mfilter står i DMZ. Kontoret får bara pinga dit.",
                        Goal::AllOf(vec![
                            port("pc1", "plc-tank", 502, false),
                            port("pc1", "mfilter", 502, false),
                            port("historik", "mfilter", 502, true),
                            port("mfilter", "plc-tank", 502, true),
                        ]),
                        "Bara regeln för kontoret tas bort. DMZ och drift behåller sina.",
                        solve,
                    ),
                ],
            },
            Lesson {
                id: "industri-2".into(),
                title: "Förbi filtret".into(),
                intro: "Modbusfiltret hjälper bara om all trafik från DMZ går genom det. Här släpper \
                    brandväggen hela DMZ till styrnätet, så historikservern kan skriva direkt."
                    .into(),
                start: Start::Build(bypass_start),
                tasks: vec![task(
                    "industri-2.t1",
                    "historik ska inte nå styrenheterna direkt, men läsa genom filtret.",
                    "Regeln för DMZ i r1 saknar källa.",
                    Goal::AllOf(vec![
                        port("historik", "plc-tank", 502, false),
                        port("historik", "plc-band", 502, false),
                        port("historik", "mfilter", 502, true),
                        port("mfilter", "plc-tank", 502, true),
                        port("mfilter", "plc-band", 502, true),
                    ]),
                    "Sätt källan 10.20.20.5 (mfilter) på DMZ-regeln i r1.",
                    narrow,
                )],
            },
        ],
    }
}
