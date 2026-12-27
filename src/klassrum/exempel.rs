//! Två färdiga uppdrag att utgå från: en övning och ett prov, med facit.

use crate::academy::{cable, gw, node};
use crate::model::{NodeKind, Topology, VlanMode};
use crate::uppdrag::{Check, Exercise, Question, Task};

/// pc1 och pc2 på var sin sida om en router. I `facit` har datorerna adresser och gateway.
fn router(facit: bool) -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [100.0, 200.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [300.0, 200.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [500.0, 200.0]);
    let a = facit.then_some("10.0.1.10/24");
    let b = facit.then_some("10.0.2.10/24");
    cable(&mut t, (pc1, "eth0", a), (r1, "eth0", Some("10.0.1.1/24")));
    cable(&mut t, (r1, "eth1", Some("10.0.2.1/24")), (pc2, "eth0", b));
    if facit {
        gw(&mut t, "pc1", "10.0.1.1");
        gw(&mut t, "pc2", "10.0.2.1");
    }
    t
}

/// Fyra datorer på en switch. I `facit` ligger pc1 och pc2 i VLAN 10, pc3 och pc4 i VLAN 20.
fn vlans(facit: bool) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [300.0, 200.0]);
    for i in 1..=4u8 {
        let x = if i < 3 { 100.0 } else { 500.0 };
        let y = if i % 2 == 1 { 100.0 } else { 300.0 };
        let pc = node(&mut t, NodeKind::Pc, &format!("pc{i}"), [x, y]);
        let addr = format!("192.168.1.{i}/24");
        cable(&mut t, (pc, "eth0", Some(&addr)), (sw, &format!("p{i}"), None));
    }
    if facit {
        for l in &mut t.links {
            let vlan = if l.b.iface.name.as_str() <= "p2" { 10 } else { 20 };
            l.b.iface.vlan = VlanMode::Access(vlan);
        }
    }
    t
}

fn address(enhet: &str, nat: &str) -> Check {
    Check::Adress {
        enhet: enhet.into(),
        granssnitt: "eth0".into(),
        nat: nat.into(),
    }
}

fn exercise(id: &str, title: &str, description: &str, task: Task) -> Exercise {
    let mut e = Exercise::new(title);
    e.id = id.into();
    e.description = description.into();
    e.tasks.push(task);
    e
}

/// Exemplen: (id, lärarfilen).
pub fn all() -> Vec<(&'static str, Exercise)> {
    let first = exercise(
        "exempeladresser",
        "Adresser och gateway",
        "Ge datorerna adresser så att de når varandra genom routern.",
        Task {
            title: "Koppla ihop näten".into(),
            instructions: "Routern har 10.0.1.1 och 10.0.2.1. Ge pc1 adressen 10.0.1.10/24 och pc2 \
                           10.0.2.10/24, och rätt gateway."
                .into(),
            start: router(false),
            facit: Some(router(true)),
            goals: vec![
                address("pc1", "10.0.1.0/24"),
                address("pc2", "10.0.2.0/24"),
                Check::reach("pc1", "pc2"),
            ],
            goal_points: vec![3, 3, 4],
            hints: vec![
                "En dator skickar allt utanför sitt eget nät till sin gateway.".into(),
                "Gatewayen är routerns adress i datorns eget nät.".into(),
            ],
            hint_costs: vec![1, 2],
            questions: vec![Question {
                text: "Hur många datorer kan få en adress i ett /24-nät?".into(),
                options: Vec::new(),
                answer: Some("254".into()),
                points: 2,
            }],
            points: 10,
        },
    );
    let mut second = exercise(
        "exempelvlan",
        "Två avdelningar i VLAN",
        "Dela switchen så att avdelningarna inte når varandra.",
        Task {
            title: "Skilj avdelningarna åt".into(),
            instructions: "pc1 och pc2 (portarna p1 och p2) ska ligga i VLAN 10, pc3 och pc4 (p3 och p4) \
                           i VLAN 20."
                .into(),
            start: vlans(false),
            facit: Some(vlans(true)),
            goals: vec![
                Check::Vlan {
                    enhet: "sw1".into(),
                    port: "p1".into(),
                    vlan: 10,
                },
                Check::Vlan {
                    enhet: "sw1".into(),
                    port: "p3".into(),
                    vlan: 20,
                },
                Check::reach("pc1", "pc2"),
                Check::reach("pc3", "pc4"),
                Check::Nar {
                    fran: "pc1".into(),
                    till: "pc3".into(),
                    port: None,
                    proto: Default::default(),
                    byte: None,
                    ska: false,
                },
            ],
            goal_points: vec![2, 2, 2, 2, 4],
            questions: vec![Question {
                text: "Vad behövs för att datorer i olika VLAN ska nå varandra?".into(),
                options: vec![
                    "En router".into(),
                    "En längre kabel".into(),
                    "En switch till".into(),
                ],
                answer: Some("En router".into()),
                points: 3,
            }],
            points: 10,
            ..Task::default()
        },
    );
    second.exam = true;
    second.minutes = Some(20);
    second.attempts = Some(1);
    second.hide_result = true;
    vec![("exempeladresser", first), ("exempelvlan", second)]
}
