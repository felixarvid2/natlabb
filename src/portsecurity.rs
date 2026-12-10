//! Port security på switchportar i en Linuxbrygga.
//!
//! En port med port security får bara använda de MAC-adresser som står i
//! `PortSecurity::allowed` och de som porten lär sig, högst
//! `PortSecurity::max_macs` stycken. Reglerna ligger i en egen nftables-tabell
//! i familjen `bridge`, en per switch (`natlabb_ps_<nodens id>`) i värdens
//! namnrymd, där switchen ligger:
//!
//! - Kända adresser släpps igenom av en egen regel per statisk adress.
//! - En dynamisk mängd (`set lN`) lär sig nya adresser. Mängden har `size`
//!   lika med det som är kvar av `max_macs` efter de statiska adresserna, så
//!   att en ny adress inte får plats när porten redan är full. Då går
//!   `update`-regeln inte igenom och paketet faller vidare till släppregeln.
//!   Samma regel uppdaterar en känd adress, så att timeouten börjar om.
//! - `sticky` lärda adresser ligger kvar (ingen timeout). Annars glöms de
//!   efter `LEARN_SECS` sekunder utan trafik.
//! - Vid en överträdelse släpps paketet. `restrict` och `shutdown` räknar och
//!   loggar det också med prefixet `natlabb ps <port> `, så att liveinfon
//!   kan visa överträdelserna.
//!
//! Open vSwitch byggs i ett senare steg; `secured_ports` tar bara portar i en
//! Linuxbrygga, och `validate` varnar för port security i Open vSwitch.

use crate::model::{Node, NodeId, NodeKind, PortSecurity, PortSecurityAction, Topology, mac_normalized};

/// Prefixet för Nätlabbs port security-tabeller.
pub const TABLE_PREFIX: &str = "natlabb_ps_";
/// Hur länge en icke-sticky adress ligger kvar utan trafik.
pub const LEARN_SECS: u32 = 300;

/// nftables-tabellen för switchen med nod-id `id`.
pub fn table_name(id: NodeId) -> String {
    format!("{TABLE_PREFIX}{id}")
}

/// En port i switchen med port security.
pub struct SecuredPort<'a> {
    /// Gränssnittets namn på switchen, t.ex. `v-pc1`.
    pub ifname: String,
    pub cfg: &'a PortSecurity,
}

/// Portarna i `n` som har port security. Bara Linuxbryggor byggs ännu.
pub fn secured_ports<'a>(t: &'a Topology, n: &Node) -> Vec<SecuredPort<'a>> {
    let mut out = Vec::new();
    if n.kind != NodeKind::Switch {
        return out;
    }
    for l in t.links_of(n.id) {
        let Some((ep, peer)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(cfg) = &ep.iface.port_security else {
            continue;
        };
        let Some(p) = t.placement(ep, peer) else {
            continue;
        };
        if p.ifname.is_empty() {
            continue;
        }
        out.push(SecuredPort {
            ifname: p.ifname,
            cfg,
        });
    }
    out
}

/// De statiska adresserna i små bokstäver, utan dubbletter. Ogiltiga
/// adresser lämnas bort (validate rapporterar dem).
fn static_macs(cfg: &PortSecurity) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in &cfg.allowed {
        if let Some(m) = mac_normalized(a)
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    out
}

/// nftables-regelverket för switchen, eller tomt när ingen port har port
/// security. Skriptet skapar tabellen om den saknas och tömmer den först, så
/// att en omstart inte dubblerar reglerna.
pub fn script(id: NodeId, ports: &[SecuredPort]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let table = table_name(id);
    let mut s = String::new();
    s.push_str(&format!("add table bridge {table}\n"));
    s.push_str(&format!("flush table bridge {table}\n"));
    s.push_str(&format!("table bridge {table} {{\n"));
    s.push_str("  chain prerouting {\n");
    s.push_str("    type filter hook prerouting priority -300; policy accept;\n");
    for (i, p) in ports.iter().enumerate() {
        s.push_str(&format!("    iifname \"{}\" jump c{i}\n", p.ifname));
    }
    s.push_str("  }\n");
    for (i, p) in ports.iter().enumerate() {
        let statics = static_macs(p.cfg);
        // Bara plats för de adresser som porten får lära sig utöver de statiska.
        let room = (p.cfg.max_macs as usize).saturating_sub(statics.len());
        if room > 0 {
            s.push_str(&format!("  set l{i} {{\n"));
            s.push_str("    type ether_addr\n");
            s.push_str(&format!("    size {room}\n"));
            if p.cfg.sticky {
                s.push_str("    flags dynamic\n");
            } else {
                s.push_str("    flags dynamic,timeout\n");
                s.push_str(&format!("    timeout {LEARN_SECS}s\n"));
            }
            s.push_str("  }\n");
        }
        s.push_str(&format!("  chain c{i} {{\n"));
        for m in &statics {
            s.push_str(&format!("    ether saddr {m} counter accept\n"));
        }
        if room > 0 {
            // Känd adress: uppdatera den (timeouten börjar om) och släpp igenom.
            // Ny adress: lär den om det finns plats, annars faller paketet vidare.
            s.push_str(&format!("    counter update @l{i} {{ ether saddr }} accept\n"));
        }
        if p.cfg.violation == PortSecurityAction::Protect {
            s.push_str("    counter drop\n");
        } else {
            s.push_str(&format!(
                "    counter log prefix \"natlabb ps {} \" drop\n",
                p.ifname
            ));
        }
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab(kind: NodeKind) -> (Topology, NodeId, NodeId, crate::model::LinkId) {
        let mut t = Topology::default();
        let sw = t.add_node(kind, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [100.0, 0.0]);
        let l = t.add_link(sw, pc);
        t.node_mut(pc).unwrap().name = "pc1".into();
        t.link_mut(l).unwrap().b.iface.name = "eth0".into();
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        (t, sw, pc, l)
    }

    #[test]
    fn tomt_utan_port_security() {
        let (t, sw, ..) = lab(NodeKind::Switch);
        let n = t.node(sw).unwrap();
        assert!(secured_ports(&t, n).is_empty());
        assert_eq!(script(sw, &secured_ports(&t, n)), "");
    }

    #[test]
    fn bara_linuxbryggor() {
        let (mut t, sw, _, l) = lab(NodeKind::OvsSwitch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
        let n = t.node(sw).unwrap();
        assert!(secured_ports(&t, n).is_empty());
    }

    #[test]
    fn statiska_och_inlarda_adresser() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 3,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: false,
            violation: PortSecurityAction::Restrict,
        });
        let n = t.node(sw).unwrap();
        let ports = secured_ports(&t, n);
        assert_eq!(ports.len(), 1);
        let s = script(sw, &ports);
        assert!(s.starts_with(&format!("add table bridge natlabb_ps_{sw}\n")));
        assert!(s.contains(&format!("flush table bridge natlabb_ps_{sw}")));
        // Bara plats för två inlärda adresser när en är statisk.
        assert!(s.contains("size 2"), "{s}");
        assert!(s.contains("flags dynamic,timeout"));
        assert!(s.contains("timeout 300s"));
        assert!(s.contains("ether saddr 02:00:00:00:00:aa counter accept"));
        assert!(s.contains("counter update @l0 { ether saddr } accept"));
        assert_eq!(s.matches("update @l0").count(), 1, "{s}");
        assert!(s.contains("log prefix \"natlabb ps v-pc1 \""));
    }

    #[test]
    fn sticky_ligger_kvar() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            sticky: true,
            violation: PortSecurityAction::Protect,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let s = script(sw, &secured_ports(&t, n));
        assert!(s.contains("flags dynamic\n"), "{s}");
        assert!(!s.contains("timeout"));
        // Standardvärdet är en adress, så mängden rymmer en inlärd adress.
        assert!(s.contains("size 1"));
        // Protect varken räknar eller loggar överträdelsen särskilt.
        assert!(s.contains("    counter drop\n"));
        assert!(!s.contains("log prefix"));
    }

    #[test]
    fn full_port_lear_inte() {
        let (mut t, sw, _, l) = lab(NodeKind::Switch);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into()],
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let s = script(sw, &secured_ports(&t, n));
        assert!(!s.contains("set l0"));
        assert!(!s.contains("update @l0"));
        assert!(s.contains("ether saddr 02:00:00:00:00:aa counter accept"));
        assert!(s.contains("counter drop"));
    }
}
