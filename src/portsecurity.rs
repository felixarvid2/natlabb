//! Port security på switchportar.
//!
//! En port med port security får bara använda de MAC-adresser som står i
//! `PortSecurity::allowed` och de som porten lär sig, högst
//! `PortSecurity::max_macs` stycken. Två switchtyper byggs:
//!
//! - I en Linuxbrygga ligger reglerna i en egen nftables-tabell i familjen
//!   `bridge`, en per switch (`natlabb_ps_<nodens id>`) i värdens namnrymd,
//!   där switchen ligger:
//!   - Kända adresser släpps igenom av en egen regel per statisk adress.
//!   - En dynamisk mängd (`set lN`) lär sig nya adresser. Mängden har `size`
//!     lika med det som är kvar av `max_macs` efter de statiska adresserna, så
//!     att en ny adress inte får plats när porten redan är full. Då går
//!     `update`-regeln inte igenom och paketet faller vidare till släppregeln.
//!     Samma regel uppdaterar en känd adress, så att timeouten börjar om.
//!   - `sticky` lärda adresser ligger kvar (ingen timeout). Annars glöms de
//!     efter `LEARN_SECS` sekunder utan trafik.
//!   - Vid en överträdelse släpps paketet. `restrict` och `shutdown` räknar och
//!     loggar det också med prefixet `natlabb ps <port> `, så att liveinfon
//!     kan visa överträdelserna.
//! - I en Open vSwitch ligger reglerna som OpenFlow-flöden (`ovs-ofctl`), i
//!   tabellerna [`OVS_PORT_TABLE`] och [`OVS_VERDICT_TABLE`]:
//!   - Ett ingressflöde per port skickar paketen till port security-tabellen
//!     och vidare till avgörandet i tabell 201.
//!   - Statiska adresser och inlärda adresser sätter en bit i `reg0`.
//!   - En inlärningsregel med `learn`/`limit` lär sig nya adresser, högst
//!     lika många som det finns plats för efter de statiska. En adress som
//!     inte får plats lämnar biten noll och paketet släpps. Icke-sticky
//!     adresser får `idle_timeout`, sticky får ingen timeout.
//!   - Släppregeln räknar överträdelserna i sin paketräknare.
//!   - Alla flöden har Nätlabbs kaka ([`OVS_COOKIE`]), så att bara Nätlabbs
//!     egna flöden tas bort vid ombygge och nedrivning.

use crate::model::{Node, NodeId, PortSecurity, PortSecurityAction, Topology, mac_normalized};

/// Prefixet för Nätlabbs port security-tabeller i nftables.
pub const TABLE_PREFIX: &str = "natlabb_ps_";
/// Hur länge en icke-sticky adress ligger kvar utan trafik.
pub const LEARN_SECS: u32 = 300;

/// Kakan (cookie) på Nätlabbs OpenFlow-flöden. Alla flöden har de här
/// bitarna, så att ett ombygge och nedrivningen bara rör Nätlabbs egna flöden.
pub const OVS_COOKIE: u64 = 0x4e41_544c_0000_0000;
/// Masken som matchar [`OVS_COOKIE`] i `ovs-ofctl del-flows`.
pub const OVS_COOKIE_MASK: u64 = 0xffff_ffff_0000_0000;
/// OpenFlow-tabellen där port security avgör en port.
pub const OVS_PORT_TABLE: u16 = 200;
/// OpenFlow-tabellen som släpper igenom eller släpper paketet.
pub const OVS_VERDICT_TABLE: u16 = 201;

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

/// Portarna i `n` som har port security.
pub fn secured_ports<'a>(t: &'a Topology, n: &Node) -> Vec<SecuredPort<'a>> {
    let mut out = Vec::new();
    if !n.kind.is_switch() {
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

/// Kakvärdet med `tag` satt i de lägre bitarna.
fn cookie(tag: u64) -> String {
    format!("{:#x}", OVS_COOKIE | tag)
}

/// Kommandot som tar bort Nätlabbs flöden i bryggan `br` och inga andra.
///
/// Alla Nätlabbs flöden har [`OVS_COOKIE`], så en kaka med mask räcker. Det
/// tar också bort de adresser som `learn` har lagt till.
pub fn ovs_clear_argv(br: &str) -> Vec<String> {
    vec![
        "ovs-ofctl".into(),
        "del-flows".into(),
        br.to_string(),
        format!("cookie={:#x}/{:#x}", OVS_COOKIE, OVS_COOKIE_MASK),
    ]
}

fn add_flow(br: &str, flow: &str) -> Vec<String> {
    vec![
        "ovs-ofctl".into(),
        "add-flow".into(),
        br.to_string(),
        flow.to_string(),
    ]
}

/// `ovs-ofctl`-kommandona för port security i Open vSwitch-switchen `n`.
///
/// Det första kommandot tar bort Nätlabbs gamla flöden, så att ett ombygge
/// inte dubblerar dem. Sedan kommer ett ingressflöde per port, de statiska
/// adresserna, en inlärningsregel per port med plats kvar och sist
/// släpp- och normalreglerna i [`OVS_VERDICT_TABLE`].
pub fn ovs_argv(n: &Node, ports: &[SecuredPort]) -> Vec<Vec<String>> {
    if ports.is_empty() {
        return Vec::new();
    }
    let br = &n.name;
    let mut out = vec![ovs_clear_argv(br)];
    for (i, p) in ports.iter().enumerate() {
        let statics = static_macs(p.cfg);
        // Bara plats för de adresser som porten får lära sig utöver de statiska.
        let room = (p.cfg.max_macs as usize).saturating_sub(statics.len());
        // Paket från porten går till port security-tabellen och sedan vidare
        // till avgörandet, där reg0 avgör om paketet släpps igenom.
        out.push(add_flow(
            br,
            &format!(
                "cookie={},table=0,priority=200,in_port={} actions=resubmit(,{}),goto_table:{}",
                cookie(0x0100),
                p.ifname,
                OVS_PORT_TABLE,
                OVS_VERDICT_TABLE
            ),
        ));
        for m in &statics {
            out.push(add_flow(
                br,
                &format!(
                    "cookie={},table={},priority=110,in_port={},dl_src={} actions=load:1->NXM_NX_REG0[0]",
                    cookie(0x0101),
                    OVS_PORT_TABLE,
                    p.ifname,
                    m
                ),
            ));
        }
        if room > 0 {
            // sticky: ingen timeout. Annars glöms adressen efter LEARN_SECS
            // sekunder utan trafik. `limit` räknar de inlärda adresserna per
            // port (egen kaka), och `result_dst` sätter reg0[0] till 1 bara
            // när adressen fick plats.
            let timeout = if p.cfg.sticky {
                String::new()
            } else {
                format!(",idle_timeout={LEARN_SECS}")
            };
            out.push(add_flow(
                br,
                &format!(
                    "cookie={},table={},priority=50,in_port={} actions=learn(table={},priority=100,cookie={}{},limit={},in_port={},dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0])",
                    cookie(0x0102),
                    OVS_PORT_TABLE,
                    p.ifname,
                    OVS_PORT_TABLE,
                    cookie(0x1000 + i as u64),
                    timeout,
                    room,
                    p.ifname
                ),
            ));
        }
        // Överträdelsen: paketet släpps och räknas i den här portens regel.
        out.push(add_flow(
            br,
            &format!(
                "cookie={},table={},priority=100,in_port={},reg0=0 actions=drop",
                cookie(0x0103),
                OVS_VERDICT_TABLE,
                p.ifname
            ),
        ));
    }
    out.push(add_flow(
        br,
        &format!(
            "cookie={},table={},priority=0 actions=NORMAL",
            cookie(0x0103),
            OVS_VERDICT_TABLE
        ),
    ));
    out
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
    fn bada_switchtyperna() {
        for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
            let (mut t, sw, _, l) = lab(kind);
            t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity::default());
            let n = t.node(sw).unwrap();
            assert_eq!(secured_ports(&t, n).len(), 1, "{kind:?}");
        }
        // Port security utanför en switch hör inte hit (validate varnar).
        let (mut t, sw, pc, l) = lab(NodeKind::OvsSwitch);
        t.link_mut(l).unwrap().b.iface.port_security = Some(PortSecurity::default());
        assert!(secured_ports(&t, t.node(pc).unwrap()).is_empty());
        assert!(secured_ports(&t, t.node(sw).unwrap()).is_empty());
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

    fn ovs_lab() -> (Topology, NodeId, crate::model::LinkId) {
        let (mut t, sw, _, l) = lab(NodeKind::OvsSwitch);
        t.node_mut(sw).unwrap().name = "sw0".into();
        (t, sw, l)
    }

    #[test]
    fn ovs_tomt_utan_port_security() {
        let (t, sw, _) = ovs_lab();
        let n = t.node(sw).unwrap();
        assert!(ovs_argv(n, &secured_ports(&t, n)).is_empty());
    }

    #[test]
    fn ovs_floden_med_statisk_och_inlard_adress() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 3,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: false,
            violation: PortSecurityAction::Restrict,
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let lines: Vec<String> = argv.iter().map(|a| a.join(" ")).collect();
        // Först rensas Nätlabbs gamla flöden, bara de med Nätlabbs kaka.
        assert_eq!(argv[0][0..3], ["ovs-ofctl", "del-flows", "sw0"]);
        assert!(argv[0][3].starts_with("cookie=0x4e41544c"), "{}", argv[0][3]);
        assert!(argv[0][3].ends_with("/0xffffffff00000000"), "{}", argv[0][3]);
        // Ett ingressflöde per port skickar paketen till port security-tabellen.
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=0,priority=200,in_port=v-pc1 ")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("actions=resubmit(,200),goto_table:201")),
            "{lines:?}"
        );
        // Den statiska adressen släpps igenom och sätter reg0.
        assert!(
            lines.iter().any(|l| l.contains(
                ",table=200,priority=110,in_port=v-pc1,dl_src=02:00:00:00:00:aa actions=load:1->NXM_NX_REG0[0]"
            )),
            "{lines:?}"
        );
        // Inlärning med plats för två adresser (tre minus den statiska).
        let learn = lines
            .iter()
            .find(|l| l.contains("learn("))
            .expect("ingen inlärningsregel");
        assert!(learn.contains("limit=2"), "{learn}");
        assert!(learn.contains("idle_timeout=300"), "{learn}");
        assert!(
            learn.contains("in_port=v-pc1,dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0]"),
            "{learn}"
        );
        // Överträdelsen släpps och räknas i portens egen regel.
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=201,priority=100,in_port=v-pc1,reg0=0 actions=drop")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",table=201,priority=0 actions=NORMAL")),
            "{lines:?}"
        );
        // Alla kommandon är Nätlabbs och släpps igenom säkerhetsreglerna.
        for a in &argv {
            assert!(crate::allow::check(a).is_ok(), "{a:?}");
        }
    }

    #[test]
    fn ovs_sticky_har_ingen_timeout() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            sticky: true,
            violation: PortSecurityAction::Protect,
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let learn = argv
            .iter()
            .map(|a| a.join(" "))
            .find(|l| l.contains("learn("))
            .expect("ingen inlärningsregel");
        assert!(!learn.contains("idle_timeout"), "{learn}");
        // Standardvärdet är en adress, så det finns plats för en inlärd adress.
        assert!(learn.contains("limit=1"), "{learn}");
    }

    #[test]
    fn ovs_full_port_lear_inte() {
        let (mut t, sw, l) = ovs_lab();
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 1,
            allowed: vec!["02:00:00:00:00:aa".into()],
            ..PortSecurity::default()
        });
        let n = t.node(sw).unwrap();
        let argv = ovs_argv(n, &secured_ports(&t, n));
        let lines: Vec<String> = argv.iter().map(|a| a.join(" ")).collect();
        assert!(!lines.iter().any(|l| l.contains("learn(")), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("dl_src=02:00:00:00:00:aa")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("actions=drop")), "{lines:?}");
    }
}
