//! KällNAT, portvidarebefordran och standardbrandvägg med nftables.
//!
//! En Linux-router (`Appliance::Linuxrouter`) är en vanlig `Router` med
//! `NsConfig::nat_iface`, `NsConfig::forwards` och `NsConfig::firewall` satta.
//! Modulen skriver reglerna som `plan` läser in med `nft` i routerns
//! namnrymd:
//!
//! - `postrouting` maskerar (källNAT) trafik som går ut genom WAN-gränssnittet,
//!   så att datorerna bakom routern ser ut som routern utåt.
//! - `prerouting` vidarebefordrar (DNAT) en port på WAN-sidan till en intern
//!   adress och port.
//! - `forward` är standardbrandväggen: etablerade förbindelser och trafik
//!   inifrån släpps igenom, och in från WAN släpps bara de vidarebefordrade
//!   portarna. Allt annat nekas.
//!
//! Adresser och gränssnittsnamn kontrolleras innan de skrivs. Det som inte är
//! välformat lämnas bort, så en labbfil kan inte smyga in egna rader i
//! skriptet. Nätlabb äger tabellen `natlabb`; nodens egen `nft`-text ligger i
//! egna tabeller och rörs inte. Tabellen töms före den skrivs, så att en
//! omstart eller ett ombygge inte dubblerar reglerna.

use crate::model::{ForwardPort, Node};

/// Tabellen som Nätlabb äger i routerns namnrymd.
pub const TABLE: &str = "natlabb";

/// Skriptet som `plan` kör med `nft` i nodens namnrymd. Tomt = inget att göra.
///
/// Nodens egen `nft`-text ligger först, så att användarens regler behålls.
pub fn script(n: &Node) -> String {
    let mut s = String::new();
    let own = n.ns.nft.trim();
    if !own.is_empty() {
        s.push_str(own);
        s.push('\n');
    }
    let t = table(n);
    if !t.is_empty() {
        // `add` skapar tabellen om den saknas och `flush` tömmer den, så att
        // skriptet kan köras igen utan att reglerna dubbleras.
        s.push_str(&format!("add table ip {TABLE}\nflush table ip {TABLE}\n"));
        s.push_str(&t);
    }
    s
}

/// Reglerna i tabellen, utan nodens egen `nft`-text. Tomt = ingen NAT och
/// ingen brandvägg (t.ex. när WAN-gränssnittet inte är valt).
pub fn table(n: &Node) -> String {
    let Some(wan) = wan_iface(n) else {
        return String::new();
    };
    let forwards = forwards(n);
    let mut s = String::new();
    s.push_str(&format!("table ip {TABLE} {{\n"));

    if n.ns.firewall {
        s.push_str("  chain forward {\n");
        s.push_str("    type filter hook forward priority 0; policy drop;\n");
        // Svaren på trafik som börjat inifrån (eller på en vidarebefordrad port).
        s.push_str("    ct state established,related accept\n");
        // Allt som kommer in på ett annat gränssnitt än WAN är inifrån.
        s.push_str(&format!("    iifname != \"{wan}\" accept\n"));
        // Bara den trafik som portvidarebefordran har skrivit om (DNAT) släpps
        // in från WAN, inte en direkt anslutning till den interna adressen.
        s.push_str(&format!("    iifname \"{wan}\" ct status dnat accept\n"));
        s.push_str("  }\n");
    }

    if !forwards.is_empty() {
        s.push_str("  chain prerouting {\n");
        s.push_str("    type nat hook prerouting priority -100; policy accept;\n");
        for f in &forwards {
            if let Some(a) = f.addr() {
                s.push_str(&format!(
                    "    iifname \"{wan}\" {} dport {} dnat to {a}:{}\n",
                    f.proto.program(),
                    f.external,
                    f.port()
                ));
            }
        }
        s.push_str("  }\n");
    }

    s.push_str("  chain postrouting {\n");
    s.push_str("    type nat hook postrouting priority 100; policy accept;\n");
    s.push_str(&format!("    oifname \"{wan}\" masquerade\n"));
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

/// WAN-gränssnittet, om det är ett välformat namn.
pub fn wan_iface(n: &Node) -> Option<&str> {
    let w = n.ns.nat_iface.trim();
    if iface_ok(w) { Some(w) } else { None }
}

/// Portarna som skrivs i reglerna: en port, en välformad IPv4-adress och ett
/// WAN-gränssnitt.
fn forwards(n: &Node) -> Vec<&ForwardPort> {
    if wan_iface(n).is_none() {
        return Vec::new();
    }
    n.ns.forwards
        .iter()
        .filter(|f| f.external != 0 && f.addr().is_some())
        .collect()
}

/// Går namnet att skriva inom citattecken i ett nft-skript?
fn iface_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= crate::model::MAX_IFNAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Problem som `validate` varnar för. Tomt = inget att anmärka.
pub fn problems(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let wan = n.ns.nat_iface.trim();
    if !wan.is_empty() && !iface_ok(wan) {
        out.push(format!(
            "\"{wan}\" är inte ett giltigt gränssnittsnamn för WAN, så NAT lämnas bort."
        ));
    }
    if n.ns.firewall && wan.is_empty() {
        out.push(
            "Standardbrandväggen kräver ett WAN-gränssnitt. Välj vilket gränssnitt som är WAN, \
             annars kan den inte skilja inifrån från utifrån."
                .into(),
        );
    }
    if wan.is_empty() && !n.ns.forwards.is_empty() {
        out.push(
            "Portvidarebefordran kräver ett WAN-gränssnitt. Välj vilket gränssnitt som är WAN, \
             annars skickas ingen port vidare."
                .into(),
        );
    }
    if !wan.is_empty() && !n.ns.forwarding {
        out.push(
            "NAT kräver att routern vidarebefordrar IP-trafik. Slå på vidarebefordran, \
             annars går inget paket genom den."
                .into(),
        );
    }
    for (i, f) in n.ns.forwards.iter().enumerate() {
        let nr = i + 1;
        if f.external == 0 {
            out.push(format!("Portvidarebefordran {nr} saknar porten på WAN-sidan."));
        }
        if f.addr().is_none() {
            out.push(format!(
                "\"{}\" i portvidarebefordran {nr} är inte en giltig IPv4-adress, så regeln lämnas bort.",
                f.to.trim()
            ));
        }
    }
    // Samma port och protokoll två gånger: bara den första regeln kan gälla.
    for (i, a) in n.ns.forwards.iter().enumerate() {
        if a.external == 0 {
            continue;
        }
        if n.ns.forwards[..i]
            .iter()
            .any(|b| b.external == a.external && b.proto == a.proto)
        {
            out.push(format!(
                "Port {} {} vidarebefordras mer än en gång; bara den första regeln kan gälla.",
                a.external,
                a.proto.program()
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ForwardProto, NodeKind, NsConfig, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node(id).unwrap().clone()
    }

    fn forward(external: u16, to: &str, internal: u16) -> ForwardPort {
        ForwardPort {
            proto: ForwardProto::Tcp,
            external,
            to: to.into(),
            internal,
        }
    }

    #[test]
    fn utan_nat_och_brandvagg_ar_skriptet_tomt() {
        let n = node();
        assert_eq!(script(&n), "");
        assert_eq!(table(&n), "");
        assert!(problems(&n).is_empty());
    }

    #[test]
    fn maskerar_ut_genom_wan() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        let t = table(&n);
        assert!(t.starts_with("table ip natlabb {\n"));
        assert!(t.contains("chain postrouting {"));
        assert!(t.contains("type nat hook postrouting priority 100; policy accept;"));
        assert!(t.contains("oifname \"eth1\" masquerade"));
        // Utan brandvägg finns ingen forward-kedja och ingen DNAT.
        assert!(!t.contains("policy drop") && !t.contains("dnat to"));
        // Skriptet töms före det skrivs, så ombygget inte dubblerar reglerna.
        let s = script(&n);
        assert!(s.starts_with("add table ip natlabb\nflush table ip natlabb\ntable ip natlabb {\n"));
    }

    #[test]
    fn vidarebefordrar_port_med_dnat() {
        let mut n = node();
        n.ns.nat_iface = "wan0".into();
        n.ns.forwards = vec![forward(8080, "10.0.0.10", 80), forward(5353, " 10.0.0.11 ", 0)];
        n.ns.forwards.push(ForwardPort {
            proto: ForwardProto::Udp,
            ..forward(8080, "10.0.0.12", 8080)
        });
        let t = table(&n);
        assert!(t.contains("chain prerouting {"));
        assert!(t.contains("type nat hook prerouting priority -100; policy accept;"));
        assert!(t.contains("iifname \"wan0\" tcp dport 8080 dnat to 10.0.0.10:80"));
        // Port 0 internt betyder samma port som på WAN-sidan.
        assert!(t.contains("iifname \"wan0\" tcp dport 5353 dnat to 10.0.0.11:5353"));
        assert!(t.contains("iifname \"wan0\" udp dport 8080 dnat to 10.0.0.12:8080"));
        // Utan brandvägg finns ingen forward-kedja, men NAT:et finns kvar.
        assert!(!t.contains("policy drop"));
    }

    #[test]
    fn standardbrandvaggen_slapper_igenom_ratt() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        n.ns.firewall = true;
        n.ns.forwards = vec![forward(8080, "10.0.0.10", 80)];
        let t = table(&n);
        // Neka allt som inte släpps igenom, och släpp etablerade förbindelser.
        assert!(t.contains("type filter hook forward priority 0; policy drop;"));
        assert!(t.contains("ct state established,related accept"));
        // Trafik inifrån kommer på ett annat gränssnitt än WAN.
        assert!(t.contains("iifname != \"eth1\" accept"));
        // Bara den trafik som portvidarebefordran skrivit om släpps in från WAN.
        assert!(t.contains("iifname \"eth1\" ct status dnat accept"));
        assert!(!t.contains("ip daddr 10.0.0.10 tcp dport 80 accept"));
        // Etablerade förbindelser står före regeln som släpper in allt inifrån.
        let et = t.find("ct state established,related accept").unwrap();
        let inside = t.find("iifname != \"eth1\" accept").unwrap();
        assert!(et < inside);
    }

    #[test]
    fn brandvagg_utan_wan_ger_inga_regler() {
        let mut n = node();
        n.ns.firewall = true;
        n.ns.forwards = vec![forward(8080, "10.0.0.10", 80)];
        assert_eq!(table(&n), "");
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("Standardbrandväggen kräver")));
        assert!(p.iter().any(|s| s.contains("Portvidarebefordran kräver")));
    }

    #[test]
    fn felformade_granssnitt_och_adresser_lamnas_bort() {
        let mut n = node();
        n.ns.nat_iface = "eth 1\"".into();
        n.ns.firewall = true;
        n.ns.forwards = vec![forward(8080, "10.0.0.300", 80), forward(0, "10.0.0.10", 80)];
        assert_eq!(table(&n), "");
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("giltigt gränssnittsnamn")));
        assert!(p.iter().any(|s| s.contains("inte en giltig IPv4-adress")));
        assert!(p.iter().any(|s| s.contains("saknar porten")));
    }

    #[test]
    fn egen_nft_text_behalls_fore_reglerna() {
        let mut n = node();
        n.ns.nft = "table inet filter {\n  chain forward { }\n}\n".into();
        n.ns.nat_iface = "eth1".into();
        let s = script(&n);
        assert!(s.starts_with("table inet filter {"));
        assert!(s.contains("add table ip natlabb\nflush table ip natlabb\n"));
        // Bara NAT-reglerna, inte den egna texten, ligger i `table`.
        assert!(!table(&n).contains("inet filter"));
    }

    #[test]
    fn nat_kraver_vidarebefordran_och_upprepade_portar_varnas() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        n.ns.forwarding = false;
        n.ns.forwards = vec![forward(8080, "10.0.0.10", 80), forward(8080, "10.0.0.11", 80)];
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("vidarebefordrar IP-trafik")));
        assert!(p.iter().any(|s| s.contains("mer än en gång")));
    }

    #[test]
    fn forinstallningen_ger_router_med_nat_och_brandvagg() {
        let mut t = Topology::default();
        let id = t.add_appliance(crate::model::Appliance::Linuxrouter, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Router);
        assert_eq!(n.appliance, crate::model::Appliance::Linuxrouter);
        assert!(n.ns.forwarding && n.ns.firewall);
        assert_eq!(n.ns.nat_iface, "eth1");
        assert_eq!(
            n.ns,
            NsConfig {
                forwarding: true,
                nat_iface: "eth1".into(),
                firewall: true,
                ..NsConfig::default()
            }
        );
        assert!(script(n).contains("oifname \"eth1\" masquerade"));
        assert!(script(n).contains("policy drop"));
        // Standardvärdena skrivs ut i labbfilen och läses tillbaka likadant.
        let s = t.to_json().unwrap();
        assert!(s.contains("\"nat_iface\": \"eth1\"") && s.contains("\"firewall\": true"));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }
}
