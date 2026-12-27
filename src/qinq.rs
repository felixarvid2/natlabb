//! QinQ (IEEE 802.1ad): en operatörs switchar lägger en yttre VLAN-tagg
//! (S-VLAN) på kundens ramar och släpper igenom kundens egna VLAN.
//!
//! En switch med `qinq` är en operatörsswitch. Varje accessport där är en
//! kundport: allt som kommer in, taggat eller inte, får den yttre taggen med
//! portens VLAN, och taggen tas bort när ramen går ut på en kundport igen.
//! Mellan operatörens switchar går trunkar med den yttre taggen (typ 0x88a8).
//!
//! - Linuxbrygga: `vlan_protocol 802.1ad`. Kundens 0x8100-tagg räknas då som
//!   vanlig last, så en accessport (`pvid untagged`) behöver inget mer.
//! - Open vSwitch: porten får `vlan_mode=dot1q-tunnel` med
//!   `other_config:qinq-ethtype=802.1ad`.

use crate::model::{Node, Topology, VlanMode};
use crate::validate::{Problem, Severity};

/// Den minsta MTU en operatörstrunk bör ha: kundens 1500 byte och den yttre taggen.
pub const TRUNK_MTU: u32 = 1504;

/// Är switchen en operatörsswitch?
pub fn applies(n: &Node) -> bool {
    n.kind.is_switch() && n.switch.qinq
}

/// Kolumnerna till `ovs-vsctl add-port` för en kundport med yttre VLAN `vid`.
pub fn ovs_port_args(vid: u16) -> Vec<String> {
    vec![
        "vlan_mode=dot1q-tunnel".into(),
        format!("tag={vid}"),
        "other_config:qinq-ethtype=802.1ad".into(),
    ]
}

/// Det som inte går att kombinera med QinQ, och varningen om MTU.
pub fn check(t: &Topology, out: &mut Vec<Problem>) {
    let mut push = |severity, node, link, message: String| {
        out.push(Problem {
            severity,
            node,
            link,
            message,
        });
    };
    for n in t.nodes.iter().filter(|n| applies(n)) {
        let name = &n.name;
        let sw = &n.switch;
        if sw.stp && sw.rstp {
            push(
                Severity::Error,
                Some(n.id),
                None,
                format!("Operatörsswitchen `{name}` (QinQ) stöder inte RSTP. Använd STP eller stäng av det."),
            );
        }
        if sw.snooping.as_ref().is_some_and(|s| s.ipv4) {
            push(
                Severity::Error,
                Some(n.id),
                None,
                format!(
                    "DHCP snooping på `{name}` går inte ihop med QinQ: den ser inte in i kundens taggade ramar."
                ),
            );
        }
        if sw.snooping.as_ref().is_some_and(|s| s.ra_guard || s.dhcp6_guard) {
            push(
                Severity::Error,
                Some(n.id),
                None,
                format!(
                    "RA Guard och DHCPv6 Guard på `{name}` går inte ihop med QinQ: de ser inte in i kundens taggade ramar."
                ),
            );
        }
        for l in t.links_of(n.id) {
            let Some((ep, peer)) = l.ends_for(n.id) else {
                continue;
            };
            let port = &ep.iface.name;
            if l.mlag.is_some() {
                push(
                    Severity::Error,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "Porten `{port}` på `{name}` ingår i en MLAG-grupp, vilket inte går ihop med QinQ."
                    ),
                );
            }
            let other = t.node(peer.node);
            match &ep.iface.vlan {
                VlanMode::None => push(
                    Severity::Warning,
                    Some(n.id),
                    Some(l.id),
                    format!(
                        "Porten `{port}` på operatörsswitchen `{name}` har inget VLAN. Gör den till accessport \
                         (kundport) eller trunk (mot en annan operatörsswitch)."
                    ),
                ),
                VlanMode::Access(_) => {}
                VlanMode::Trunk(_) => {
                    if let Some(o) = other.filter(|o| o.kind.is_switch() && !applies(o)) {
                        push(
                            Severity::Error,
                            Some(n.id),
                            Some(l.id),
                            format!(
                                "Trunken `{port}` går från operatörsswitchen `{name}` till `{}`, som inte har QinQ. \
                                 Slå på QinQ där också, eller gör porten till accessport (kundport).",
                                o.name
                            ),
                        );
                    } else if other.is_some_and(|o| o.kind.is_switch())
                        && ep.iface.mtu.unwrap_or(1500) < TRUNK_MTU
                    {
                        push(
                            Severity::Warning,
                            Some(n.id),
                            Some(l.id),
                            format!(
                                "Sätt MTU {TRUNK_MTU} eller mer på trunken `{port}`: den yttre taggen tar 4 byte, \
                                 och i ett riktigt nät kastas annars kundens fulla ramar."
                            ),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;
    use crate::validate::validate;

    fn lab() -> Topology {
        (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "qinq")
            .unwrap()
            .build)()
    }

    fn has(t: &Topology, severity: Severity, text: &str) -> bool {
        validate(t)
            .iter()
            .any(|p| p.severity == severity && p.message.contains(text))
    }

    #[test]
    fn mallen_ger_dubbla_taggar_i_planen() {
        let t = lab();
        assert!(validate(&t).is_empty(), "{:?}", validate(&t));
        let lines: Vec<String> = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default())
            .cmds()
            .map(|c| c.argv.join(" "))
            .collect();
        assert!(
            lines
                .iter()
                .any(|l| l == "ip link add name p1 type bridge vlan_protocol 802.1ad"),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "bridge vlan add dev p1-a vid 100 pvid untagged")
        );
    }

    #[test]
    fn open_vswitch_far_tunnelportar() {
        let mut t = lab();
        for n in t.nodes.iter_mut().filter(|n| n.kind == NodeKind::Switch) {
            n.kind = NodeKind::OvsSwitch;
        }
        let lines: Vec<String> = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default())
            .cmds()
            .map(|c| c.argv.join(" "))
            .collect();
        let port = lines.iter().find(|l| l.contains("add-port p1 p1-a ")).unwrap();
        assert!(
            port.contains("vlan_mode=dot1q-tunnel tag=100 other_config:qinq-ethtype=802.1ad"),
            "{port}"
        );
        for c in crate::plan::build_plan(&t, &crate::plan::PlanOptions::default()).cmds() {
            crate::allow::check(&c.argv).unwrap();
        }
    }

    #[test]
    fn det_som_inte_gar_ihop() {
        let mut t = lab();
        let p1 = t.nodes.iter().find(|n| n.name == "p1").unwrap().id;
        let s = &mut t.node_mut(p1).unwrap().switch;
        (s.stp, s.rstp) = (true, true);
        s.snooping = Some(Default::default());
        assert!(has(&t, Severity::Error, "stöder inte RSTP"));
        assert!(has(&t, Severity::Error, "DHCP snooping"));
        let p2 = t.nodes.iter().find(|n| n.name == "p2").unwrap().id;
        t.node_mut(p2).unwrap().switch.qinq = false;
        assert!(has(&t, Severity::Error, "som inte har QinQ"));
    }

    #[test]
    fn varning_om_mtu() {
        let mut t = lab();
        for l in &mut t.links {
            (l.a.iface.mtu, l.b.iface.mtu) = (None, None);
        }
        assert!(has(&t, Severity::Warning, "Sätt MTU 1504"));
    }

    #[test]
    fn paketflodet_visar_bada_taggarna() {
        let t = lab();
        let a1 = t.nodes.iter().find(|n| n.name == "a1").unwrap().id;
        let flow = crate::packetflow::simulate_ping(&t, a1, "10.1.10.2", None).unwrap();
        assert!(flow.delivered, "{}", flow.summary);
        let tags: Vec<(Option<u16>, Option<u16>)> = flow
            .steps
            .iter()
            .filter_map(|s| s.headers.eth.as_ref().map(|e| (e.vlan, e.cvlan)))
            .collect();
        assert!(tags.contains(&(Some(100), Some(10))), "{tags:?}");
        assert!(tags.contains(&(Some(10), None)), "{tags:?}");
        assert!(!tags.iter().any(|t| t.0 == Some(200)), "{tags:?}");
        assert!(
            flow.steps
                .iter()
                .any(|s| s.text.contains("yttre 802.1ad-taggen VLAN 100"))
        );
        // Kund B i samma nät och VLAN nås inte.
        let other = crate::packetflow::simulate_ping(&t, a1, "10.1.10.3", None).unwrap();
        assert!(!other.delivered, "{}", other.summary);
    }
}
