//! Virtuell brandvägg med zoner och regler i nftables.
//!
//! En brandvägg är en vanlig `Router` (med vidarebefordran) vars `NsConfig` har
//! `firewall_zones` och `firewall_rules` i stället för den fria `nft`-texten.
//! Modulen skriver tabellen `natlabb_fw`, som `plan` läser in med `nft` i
//! routerns namnrymd:
//!
//! - `forward` släpper igenom etablerade och relaterade förbindelser, så att
//!   svaren på trafik som börjat inifrån går fram (tillståndsbaserad).
//! - Reglerna gäller i den ordning de står. En regel matchar trafiken inifrån
//!   en zon (eller ett gränssnitt), ut genom en zon (eller ett gränssnitt),
//!   käll- och måladress, protokoll och port. Varje regel har en räknare, och
//!   loggar när `log` är på.
//! - Zonens standardpolicy är sista regeln för trafiken inifrån zonen. Trafik
//!   från ett gränssnitt som inte hör till någon zon nekas av tabellens policy.
//!
//! Zoner, gränssnitt, adresser och portar kontrolleras innan de skrivs. Det som
//! inte är välformat lämnas bort, så en labbfil kan inte smyga in egna rader i
//! skriptet. Tabellen töms före den skrivs, så att en omstart eller ett ombygge
//! inte dubblerar reglerna.

use std::net::Ipv4Addr;

use crate::model::{FirewallProto, FirewallRule, FirewallZone, Node};
use crate::nat::iface_ok;

/// Tabellen som Nätlabb äger i brandväggens namnrymd.
pub const TABLE: &str = "natlabb_fw";

/// Skriptet som `plan` kör med `nft` i nodens namnrymd. Tomt = inget att göra.
pub fn script(n: &Node) -> String {
    let t = table(n);
    if t.is_empty() {
        return String::new();
    }
    // `add` skapar tabellen om den saknas och `flush` tömmer den, så att
    // skriptet kan köras igen utan att reglerna dubbleras.
    format!("add table ip {TABLE}\nflush table ip {TABLE}\n{t}")
}

/// Tabellen med brandväggens regler. Tom = noden har varken zoner eller regler.
pub fn table(n: &Node) -> String {
    if n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty() {
        return String::new();
    }
    let mut s = String::new();
    s.push_str(&format!("table ip {TABLE} {{\n"));
    s.push_str("  chain forward {\n");
    s.push_str("    type filter hook forward priority 0; policy drop;\n");
    // Svaren på trafik som har börjat inifrån (eller på en tillåten regel).
    s.push_str("    ct state established,related accept\n");
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        if let Some(line) = rule_line(r, i + 1, &n.ns.firewall_zones) {
            s.push_str("    ");
            s.push_str(&line);
            s.push('\n');
        }
    }
    // Zonens standardpolicy gäller trafik inifrån zonen som ingen regel matchar.
    for z in &n.ns.firewall_zones {
        if z.name.trim().is_empty() {
            continue;
        }
        if let Some(set) = iface_set(&z.ifaces) {
            s.push_str(&format!("    iifname {set} {}\n", z.policy.program()));
        }
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

/// Zonen eller gränssnittet en regel anger.
enum Target<'a> {
    /// Tomt: matchar alla zoner och gränssnitt.
    Any,
    /// Ett gränssnitt, t.ex. `eth2`.
    Iface(&'a str),
    /// En zon med sina gränssnitt.
    Zone(&'a FirewallZone),
    /// Varken en zon eller ett välformat gränssnitt.
    Invalid,
}

/// Tolkar `s` som en zon (först) eller ett gränssnitt.
fn target<'a>(zones: &'a [FirewallZone], s: &'a str) -> Target<'a> {
    let t = s.trim();
    if t.is_empty() {
        return Target::Any;
    }
    if let Some(z) = zones.iter().find(|z| {
        let name = z.name.trim();
        !name.is_empty() && name == t
    }) {
        return Target::Zone(z);
    }
    if iface_ok(t) {
        Target::Iface(t)
    } else {
        Target::Invalid
    }
}

/// En rad för en regel, eller `None` när regeln inte kan matcha (okänd zon
/// eller ett gränssnitt utan giltiga gränssnitt).
fn rule_line(r: &FirewallRule, nr: usize, zones: &[FirewallZone]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(m) = target_match("iifname", &target(zones, &r.in_zone))? {
        parts.push(m);
    }
    if let Some(m) = target_match("oifname", &target(zones, &r.out_zone))? {
        parts.push(m);
    }
    if let Some(m) = addr_match("ip saddr", &r.source)? {
        parts.push(m);
    }
    if let Some(m) = addr_match("ip daddr", &r.destination)? {
        parts.push(m);
    }
    match r.proto {
        FirewallProto::Any => {}
        FirewallProto::Tcp | FirewallProto::Udp => {
            if r.port != 0 {
                parts.push(format!("{} dport {}", r.proto.program(), r.port));
            }
        }
        FirewallProto::Icmp => parts.push("ip protocol icmp".into()),
    }
    if r.log {
        parts.push(format!("log prefix \"natlabb regel {nr} \""));
    }
    // Räknaren låter liveinfon visa hur många paket regeln har matchat.
    parts.push("counter".into());
    parts.push(r.action.program().into());
    parts.push(format!("comment \"regel {nr}\""));
    Some(parts.join(" "))
}

/// Matchningen för `keyword` (`iifname` eller `oifname`). `None` = regeln kan
/// inte matcha och lämnas bort.
fn target_match(keyword: &str, t: &Target) -> Option<Option<String>> {
    match t {
        Target::Any => Some(None),
        Target::Iface(i) => Some(Some(format!("{keyword} \"{i}\""))),
        Target::Zone(z) => {
            let set = iface_set(&z.ifaces)?;
            Some(Some(format!("{keyword} {set}")))
        }
        Target::Invalid => None,
    }
}

/// Gränssnitten i zonen som en mängd för nftables, t.ex. `{ "eth0", "eth1" }`.
/// `None` = inget giltigt gränssnitt.
fn iface_set(ifaces: &[String]) -> Option<String> {
    let names: Vec<&str> = ifaces.iter().map(|s| s.trim()).filter(|s| iface_ok(s)).collect();
    if names.is_empty() {
        return None;
    }
    let list: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    Some(format!("{{ {} }}", list.join(", ")))
}

/// Adressmatchningen, eller `None` när adressen inte är välformad.
fn addr_match(keyword: &str, s: &str) -> Option<Option<String>> {
    if s.trim().is_empty() {
        return Some(None);
    }
    Some(Some(format!("{keyword} {}", normalize_addr(s)?)))
}

/// En IPv4-adress eller ett nät som nftables kan skriva, annars `None`. Den
/// skrivs om från det tolkade värdet, så att inget annat än siffror, punkter
/// och snedstreck hamnar i skriptet.
fn normalize_addr(s: &str) -> Option<String> {
    let t = s.trim();
    if let Some((a, p)) = t.split_once('/') {
        let ip: Ipv4Addr = a.trim().parse().ok()?;
        let prefix: u8 = p.trim().parse().ok()?;
        (prefix <= 32).then(|| format!("{ip}/{prefix}"))
    } else {
        t.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
    }
}

/// Problem som `validate` varnar för. Tomt = inget att anmärka.
pub fn problems(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let zones = &n.ns.firewall_zones;
    for (i, z) in zones.iter().enumerate() {
        let name = z.name.trim();
        if name.is_empty() {
            out.push("En zon saknar namn, så den lämnas bort.".into());
            continue;
        }
        if zones[..i].iter().any(|o| o.name.trim() == name) {
            out.push(format!(
                "Zonen \"{name}\" finns mer än en gång; bara den första används."
            ));
        }
        let mut valid = false;
        for iface in &z.ifaces {
            let i = iface.trim();
            if i.is_empty() {
                continue;
            }
            if iface_ok(i) {
                valid = true;
            } else {
                out.push(format!(
                    "\"{i}\" i zonen \"{name}\" är inte ett giltigt gränssnittsnamn, så det lämnas bort."
                ));
            }
        }
        if !valid {
            out.push(format!(
                "Zonen \"{name}\" har inga giltiga gränssnitt, så ingen trafik kan komma inifrån den."
            ));
        }
    }
    // Samma gränssnitt i två zoner: den första zonen gäller för trafiken inifrån det.
    let mut seen: Vec<&str> = Vec::new();
    for z in zones {
        for iface in z.ifaces.iter().map(|s| s.trim()).filter(|s| iface_ok(s)) {
            if seen.contains(&iface) {
                out.push(format!(
                    "\"{iface}\" finns i mer än en zon; bara den första zonen gäller för trafiken inifrån det."
                ));
            } else {
                seen.push(iface);
            }
        }
    }
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        let nr = i + 1;
        for s in [&r.in_zone, &r.out_zone] {
            if matches!(target(zones, s), Target::Invalid) {
                out.push(format!(
                    "\"{}\" i regel {nr} är varken en zon eller ett giltigt gränssnitt, så regeln lämnas bort.",
                    s.trim()
                ));
            }
        }
        for (what, s) in [("källa", &r.source), ("mål", &r.destination)] {
            if !s.trim().is_empty() && normalize_addr(s).is_none() {
                out.push(format!(
                    "\"{}\" som {what} i regel {nr} är inte en giltig IPv4-adress eller ett nät, så regeln lämnas bort.",
                    s.trim()
                ));
            }
        }
        if r.port != 0 && !r.proto.has_ports() {
            out.push(format!(
                "Regel {nr} har en port men protokollet {} använder inga portar, så porten lämnas bort.",
                r.proto.label()
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FirewallAction, NodeKind, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node(id).unwrap().clone()
    }

    fn zone(name: &str, ifaces: &[&str], policy: FirewallAction) -> FirewallZone {
        FirewallZone {
            name: name.into(),
            ifaces: ifaces.iter().map(|s| s.to_string()).collect(),
            policy,
        }
    }

    #[test]
    fn utan_zoner_och_regler_ar_skriptet_tomt() {
        let n = node();
        assert_eq!(script(&n), "");
        assert_eq!(table(&n), "");
        assert!(problems(&n).is_empty());
    }

    #[test]
    fn zoner_och_regler_skrivs_i_ordning() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Allow),
            zone("outside", &["eth1"], FirewallAction::Deny),
        ];
        n.ns.firewall_rules = vec![
            FirewallRule {
                in_zone: "inside".into(),
                out_zone: "outside".into(),
                proto: FirewallProto::Tcp,
                port: 443,
                action: FirewallAction::Allow,
                log: true,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "outside".into(),
                source: "203.0.113.5".into(),
                proto: FirewallProto::Udp,
                port: 53,
                action: FirewallAction::Reject,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "outside".into(),
                proto: FirewallProto::Icmp,
                action: FirewallAction::Deny,
                ..FirewallRule::default()
            },
        ];
        let t = table(&n);
        assert!(t.starts_with("table ip natlabb_fw {\n"));
        assert!(t.contains("type filter hook forward priority 0; policy drop;"));
        assert!(t.contains("ct state established,related accept"));
        assert!(t.contains(
            "iifname { \"eth0\" } oifname { \"eth1\" } tcp dport 443 \
             log prefix \"natlabb regel 1 \" counter accept comment \"regel 1\""
        ));
        assert!(t.contains(
            "iifname { \"eth1\" } ip saddr 203.0.113.5 udp dport 53 \
             counter reject comment \"regel 2\""
        ));
        assert!(t.contains("iifname { \"eth1\" } ip protocol icmp counter drop comment \"regel 3\""));
        // Zonernas standardpolicy står efter reglerna.
        assert!(t.contains("iifname { \"eth0\" } accept"));
        assert!(t.contains("iifname { \"eth1\" } drop"));
        let r1 = t.find("comment \"regel 1\"").unwrap();
        let z1 = t.find("iifname { \"eth0\" } accept").unwrap();
        assert!(r1 < z1);
        // Skriptet tömmer tabellen före den skrivs, så ombygget inte dubblerar.
        assert_eq!(
            script(&n),
            format!("add table ip natlabb_fw\nflush table ip natlabb_fw\n{t}")
        );
        assert!(problems(&n).is_empty());
    }

    #[test]
    fn granssnitt_adresser_och_felformade_falt() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Deny),
            zone("tom", &["eth 9"], FirewallAction::Allow),
        ];
        n.ns.firewall_rules = vec![
            // Ett gränssnitt i stället för en zon.
            FirewallRule {
                in_zone: "eth2".into(),
                destination: "10.0.0.0/24".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Zonen "tom" har inget giltigt gränssnitt: regeln kan inte matcha.
            FirewallRule {
                in_zone: "tom".into(),
                action: FirewallAction::Reject,
                ..FirewallRule::default()
            },
            // Varken zon eller gränssnitt.
            FirewallRule {
                in_zone: "dmark 1".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Felformad adress.
            FirewallRule {
                source: "10.0.0.300".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Port utan protokoll som har portar: porten lämnas bort.
            FirewallRule {
                out_zone: "eth1".into(),
                proto: FirewallProto::Any,
                port: 80,
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
        ];
        let t = table(&n);
        assert!(t.contains("iifname \"eth2\" ip daddr 10.0.0.0/24 counter accept comment \"regel 1\""));
        assert!(!t.contains("comment \"regel 2\""));
        assert!(!t.contains("comment \"regel 3\""));
        assert!(!t.contains("comment \"regel 4\""));
        // En port utan portprotokoll skrivs inte, men regeln gäller alla portar.
        assert!(t.contains("oifname \"eth1\" counter accept comment \"regel 5\""));
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("varken en zon")));
        assert!(p.iter().any(|s| s.contains("inte en giltig IPv4-adress")));
        assert!(p.iter().any(|s| s.contains("använder inga portar")));
        assert!(p.iter().any(|s| s.contains("giltigt gränssnittsnamn")));
        assert!(p.iter().any(|s| s.contains("inga giltiga gränssnitt")));
    }

    #[test]
    fn zoner_och_upprepade_granssnitt_varnas() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("", &["eth0"], FirewallAction::Deny),
            zone("inside", &["eth0"], FirewallAction::Deny),
            zone("inside", &["eth0"], FirewallAction::Allow),
        ];
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("saknar namn")));
        assert!(p.iter().any(|s| s.contains("finns mer än en gång")));
        assert!(p.iter().any(|s| s.contains("finns i mer än en zon")));
    }
}
