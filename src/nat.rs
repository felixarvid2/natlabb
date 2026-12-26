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
//! IPv6 har en egen tabell (`table ip6 natlabb`) med samma brandvägg, med
//! maskering (NAT66, `NsConfig::nat66`, avstängt från början) och med de
//! portvidarebefordringar som pekar på en IPv6-adress. IPv6 behöver normalt
//! ingen NAT.
//!
//! Adresser och gränssnittsnamn kontrolleras innan de skrivs. Det som inte är
//! välformat lämnas bort, så en labbfil kan inte smyga in egna rader i
//! skriptet. Nätlabb äger tabellen `natlabb`; nodens egen `nft`-text ligger i
//! egna tabeller och rörs inte. Tabellen töms före den skrivs, så att en
//! omstart eller ett ombygge inte dubblerar reglerna.
//!
//! Liveinfon läser av samma tabeller med `nft list table ip natlabb` (och
//! `ip6`) och de aktiva förbindelserna med `conntrack -L` (och `-f ipv6`). [`parse_table`] delar in
//! reglerna per kedja och [`parse_conntrack`] tar fram den privata adressen
//! bakom routern och den maskerade adressen som andra sidan ser.

use crate::model::{ForwardPort, ForwardProto, Node};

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

/// IPv6-tabellen (`table ip6 natlabb`) med `add` och `flush` före. Tomt = inget.
pub fn script6(n: &Node) -> String {
    let t = table6(n);
    if t.is_empty() {
        return String::new();
    }
    format!("add table ip6 {TABLE}\nflush table ip6 {TABLE}\n{t}")
}

/// Reglerna för IPv6: standardbrandväggen, portvidarebefordran till
/// IPv6-adresser och NAT66. Tomt = inget av dem, eller inget WAN.
pub fn table6(n: &Node) -> String {
    let Some(wan) = wan_iface(n) else {
        return String::new();
    };
    let forwards = forwards6(n);
    if !n.ns.firewall && forwards.is_empty() && !n.ns.nat66 {
        return String::new();
    }
    let mut s = format!("table ip6 {TABLE} {{\n");

    if n.ns.firewall {
        s.push_str("  chain forward {\n");
        s.push_str("    type filter hook forward priority 0; policy drop;\n");
        // `related` släpper in ICMPv6 om för stora paket (path MTU). Grann-
        // upptäckten (ND) går inte genom `forward`.
        s.push_str("    ct state established,related accept\n");
        s.push_str(&format!("    iifname != \"{wan}\" accept\n"));
        if !forwards.is_empty() {
            s.push_str(&format!("    iifname \"{wan}\" ct status dnat accept\n"));
        }
        s.push_str("  }\n");
    }

    if !forwards.is_empty() {
        s.push_str("  chain prerouting {\n");
        s.push_str("    type nat hook prerouting priority -100; policy accept;\n");
        for f in &forwards {
            if let Some(a) = f.addr6() {
                // Bara paket till routerns egen adress: utan NAT har datorerna
                // bakom routern egna adresser som nås utifrån.
                s.push_str(&format!(
                    "    iifname \"{wan}\" fib daddr type local {} dport {} dnat to [{a}]:{}\n",
                    f.proto.program(),
                    f.external,
                    f.port()
                ));
            }
        }
        s.push_str("  }\n");
    }

    if n.ns.nat66 {
        s.push_str("  chain postrouting {\n");
        s.push_str("    type nat hook postrouting priority 100; policy accept;\n");
        s.push_str(&format!("    oifname \"{wan}\" masquerade\n"));
        s.push_str("  }\n");
    }
    s.push_str("}\n");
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

    // `ip nat inside source list`: bara det listan tillåter översätts.
    let list = crate::acl::nat_list(n);
    if let Some(a) = list {
        s.push_str("  chain natlist {\n");
        for e in a
            .entries
            .iter()
            .filter(|e| e.action != crate::acl::Action::Remark)
        {
            let mut parts = crate::acl::matches_nft(e, a.extended, true);
            let permit = e.action == crate::acl::Action::Permit;
            parts.push(if permit { "masquerade" } else { "return" }.into());
            s.push_str(&format!("    {}\n", parts.join(" ")));
        }
        s.push_str("  }\n");
    }
    s.push_str("  chain postrouting {\n");
    s.push_str("    type nat hook postrouting priority 100; policy accept;\n");
    let then = if list.is_some() {
        "jump natlist"
    } else {
        "masquerade"
    };
    s.push_str(&format!("    oifname \"{wan}\" {then}\n"));
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

/// Nätlabbs egen IPv4-tabell, att läsa in igen när bara NAT-listan ändrats.
/// Nodens egen `nft`-text körs inte om (den kan dubblera sina regler).
pub fn table_script(n: &Node) -> String {
    let t = table(n);
    if t.is_empty() {
        return String::new();
    }
    format!("add table ip {TABLE}\nflush table ip {TABLE}\n{t}")
}

/// WAN-gränssnittet, om det är ett välformat namn.
pub fn wan_iface(n: &Node) -> Option<&str> {
    let w = n.ns.nat_iface.trim();
    if iface_ok(w) { Some(w) } else { None }
}

/// Portarna som skrivs i IPv4-reglerna: en port, en välformad IPv4-adress och
/// ett WAN-gränssnitt.
fn forwards(n: &Node) -> Vec<&ForwardPort> {
    active(n).filter(|f| f.addr().is_some()).collect()
}

/// Detsamma för IPv6.
fn forwards6(n: &Node) -> Vec<&ForwardPort> {
    active(n).filter(|f| f.addr6().is_some()).collect()
}

fn active(n: &Node) -> impl Iterator<Item = &ForwardPort> {
    let wan = wan_iface(n).is_some();
    n.ns.forwards.iter().filter(move |f| wan && f.external != 0)
}

/// Tolkar en portvidarebefordran på formen
/// `"WAN-port:protokoll:intern adress:intern port"`, t.ex.
/// `"8080:tcp:10.0.0.10:80"` eller `"8080:tcp:[fd00:10::10]:80"`. `None` = fel
/// form.
///
/// En IPv6-adress skrivs inom hakparenteser, och portarna är 1-65535 (0
/// betyder ingen regel).
pub fn parse_forward(s: &str) -> Option<ForwardPort> {
    let mut head = s.trim().splitn(3, ':');
    let (external, proto, rest) = (head.next()?, head.next()?, head.next()?);
    let (to, internal) = rest.rsplit_once(':')?;
    let parts = [external, proto, to, internal];
    let external = parse_port(parts[0])?;
    let proto = match parts[1].trim().to_ascii_lowercase().as_str() {
        "tcp" => ForwardProto::Tcp,
        "udp" => ForwardProto::Udp,
        _ => return None,
    };
    let to = parts[2].trim();
    let internal = parse_port(parts[3])?;
    let mut f = ForwardPort {
        proto,
        external,
        to: to.to_string(),
        internal,
    };
    if to.starts_with('[') {
        f.to = f.addr6()?.to_string();
    } else {
        f.addr()?;
    }
    Some(f)
}

/// En port 1-65535. 0 är ingen port.
fn parse_port(s: &str) -> Option<u16> {
    let p: u16 = s.trim().parse().ok()?;
    (p != 0).then_some(p)
}

/// Går namnet att skriva inom citattecken i ett nft-skript?
pub fn iface_ok(s: &str) -> bool {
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
    if n.ns.nat66 && wan.is_empty() {
        out.push(
            "IPv6-maskering (NAT66) kräver ett WAN-gränssnitt. Välj vilket gränssnitt som är WAN, \
             annars maskeras ingenting."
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
        if f.addr().is_none() && f.addr6().is_none() {
            out.push(format!(
                "\"{}\" i portvidarebefordran {nr} är inte en giltig IPv4-adress eller IPv6-adress \
                 (länklokala går inte), så regeln lämnas bort.",
                f.to.trim()
            ));
        }
    }
    // Samma port och protokoll två gånger: bara den första regeln kan gälla.
    for (i, a) in n.ns.forwards.iter().enumerate() {
        if a.external == 0 {
            continue;
        }
        if n.ns.forwards[..i].iter().any(|b| {
            b.external == a.external && b.proto == a.proto && b.addr6().is_some() == a.addr6().is_some()
        }) {
            out.push(format!(
                "Port {} {} vidarebefordras mer än en gång; bara den första regeln kan gälla.",
                a.external,
                a.proto.program()
            ));
        }
    }
    out
}

// ---------------------------------------------------------------- avläsning

/// En kedja i tabellen `natlabb`, så som liveinfon visar den.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NatChain {
    /// Kedjans namn, t.ex. `postrouting`.
    pub name: String,
    /// Typ- och hookraden, t.ex. `type nat hook postrouting priority srcnat; policy accept;`.
    pub kind: String,
    /// Reglerna i kedjan, utan typ- och hookraden.
    pub rules: Vec<String>,
}

/// En aktiv förbindelse, så som liveinfon visar den.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NatConn {
    /// Protokollet, t.ex. `tcp` eller `icmp`.
    pub proto: String,
    /// Tillståndet (`ESTABLISHED`, `TIME_WAIT` ...), tomt om conntrack inte visar något.
    pub state: String,
    /// Första riktningen, `källa:port -> mål:port`.
    pub original: String,
    /// Den privata adressen bakom routern, med port när det finns en.
    pub private: String,
    /// Den maskerade adressen som andra sidan ser, tom när förbindelsen inte är NAT:ad.
    pub masked: String,
}

impl NatConn {
    /// Är det en IPv6-förbindelse? `conntrack -L` visar båda familjerna.
    pub fn is_v6(&self) -> bool {
        let src = self.original.split(" -> ").next().unwrap_or("");
        src.starts_with('[') || src.parse::<std::net::Ipv6Addr>().is_ok()
    }
}

/// argv för hela tabellen i `ns`: `nft list table ip natlabb`.
pub fn rules_argv(ns: &str) -> Vec<String> {
    inside(ns, &["nft", "list", "table", "ip", TABLE])
}

/// argv för IPv6-tabellen i `ns`: `nft list table ip6 natlabb`.
pub fn rules6_argv(ns: &str) -> Vec<String> {
    inside(ns, &["nft", "list", "table", "ip6", TABLE])
}

/// argv för de aktiva IPv6-förbindelserna i `ns`: `conntrack -L -f ipv6`.
pub fn conntrack6_argv(ns: &str) -> Vec<String> {
    inside(ns, &["conntrack", "-L", "-f", "ipv6"])
}

/// argv för de aktiva förbindelserna i `ns`: `conntrack -L` (som med nyare
/// conntrack visar även IPv6).
pub fn conntrack_argv(ns: &str) -> Vec<String> {
    inside(ns, &["conntrack", "-L"])
}

/// `ip netns exec NS KOMMANDO...`.
fn inside(ns: &str, cmd: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(cmd.iter().map(|s| s.to_string()));
    v
}

/// Tolkar `nft list table ip natlabb`. Okända rader utanför en kedja lämnas
/// bort, så en tom eller saknad tabell ger en tom lista.
pub fn parse_table(text: &str) -> Vec<NatChain> {
    let mut chains = Vec::new();
    let mut cur: Option<NatChain> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if cur.is_none() {
            if let Some(rest) = t.strip_prefix("chain ") {
                let name = rest.trim_end_matches('{').trim().trim_matches('"').to_string();
                if !name.is_empty() {
                    cur = Some(NatChain {
                        name,
                        ..NatChain::default()
                    });
                }
            }
            continue;
        }
        if t == "}" {
            if let Some(c) = cur.take() {
                chains.push(c);
            }
        } else if t.starts_with("type ") {
            if let Some(c) = cur.as_mut()
                && c.kind.is_empty()
            {
                c.kind = t.to_string();
            }
        } else if let Some(c) = cur.as_mut() {
            c.rules.push(t.to_string());
        }
    }
    if let Some(c) = cur.take() {
        chains.push(c);
    }
    chains
}

/// Tolkar `conntrack -L`. Sammanfattningsraden och rader utan adresser
/// lämnas bort.
pub fn parse_conntrack(text: &str) -> Vec<NatConn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || !t.contains("src=") {
            continue;
        }
        let tok: Vec<&str> = t.split_whitespace().collect();
        let srcs = values(&tok, "src=");
        let dsts = values(&tok, "dst=");
        let sports = values(&tok, "sport=");
        let dports = values(&tok, "dport=");
        let (Some(&orig_src), Some(&orig_dst)) = (srcs.first(), dsts.first()) else {
            continue;
        };
        let state = tok
            .iter()
            .skip(3)
            .take_while(|x| !x.contains('='))
            .find(|x| !x.starts_with('['))
            .map(|x| x.to_string())
            .unwrap_or_default();
        let reply_src = srcs.get(1).copied();
        let reply_dst = dsts.get(1).copied();
        let (private, masked) = match (reply_src, reply_dst) {
            // KällNAT: den privata källan blir routerns WAN-adress i returen.
            (Some(_), Some(rd)) if orig_src != rd => (
                addr_port(orig_src, sports.first().copied()),
                addr_port(rd, dports.get(1).copied().or(sports.first().copied())),
            ),
            // DNAT: den vidarebefordrade adressen syns som returens källa.
            (Some(rs), _) if orig_dst != rs => (
                addr_port(rs, sports.get(1).copied()),
                addr_port(orig_dst, dports.first().copied()),
            ),
            _ => (addr_port(orig_src, sports.first().copied()), String::new()),
        };
        out.push(NatConn {
            proto: tok.first().map(|s| s.to_string()).unwrap_or_default(),
            state,
            original: format!(
                "{} -> {}",
                addr_port(orig_src, sports.first().copied()),
                addr_port(orig_dst, dports.first().copied())
            ),
            private,
            masked,
        });
    }
    out
}

/// Värdena efter `key` i conntrackraden, i den ordning de står.
fn values<'a>(tok: &[&'a str], key: &str) -> Vec<&'a str> {
    tok.iter().filter_map(|t| t.strip_prefix(key)).collect()
}

/// `adress:port` (`[adress]:port` för IPv6), eller bara adressen när porten
/// saknas (t.ex. för ICMP).
fn addr_port(a: &str, p: Option<&str>) -> String {
    match p {
        Some(p) if !p.is_empty() && a.contains(':') => format!("[{a}]:{p}"),
        Some(p) if !p.is_empty() => format!("{a}:{p}"),
        _ => a.to_string(),
    }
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
    fn tolkar_portvidarebefordran() {
        // WAN-port, protokoll, intern adress och intern port.
        let f = parse_forward(" 8080:TCP:10.0.0.10:80 ").unwrap();
        assert_eq!(f, forward(8080, "10.0.0.10", 80));
        let f = parse_forward("5353:udp:10.0.0.11:53").unwrap();
        assert_eq!(f.proto, ForwardProto::Udp);
        assert_eq!((f.external, f.to.as_str(), f.internal), (5353, "10.0.0.11", 53));
        // Fel former lämnas bort: för få eller för många delar, okänt protokoll,
        // ingen IPv4-adress och port 0 eller utanför 1-65535.
        for bad in [
            "",
            "8080",
            "8080:tcp:10.0.0.10",
            "8080:tcp:10.0.0.10:80:extra",
            "8080:icmp:10.0.0.10:80",
            "8080:tcp:10.0.0.300:80",
            "8080:tcp:fd00::1:80",
            "0:tcp:10.0.0.10:80",
            "8080:tcp:10.0.0.10:0",
            "70000:tcp:10.0.0.10:80",
            "-1:tcp:10.0.0.10:80",
        ] {
            assert!(parse_forward(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn nat66_maskerar_ipv6_ut_genom_wan() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        assert_eq!(script6(&n), "", "avstängt från början");
        n.ns.nat66 = true;
        let s = script6(&n);
        assert!(s.starts_with("add table ip6 natlabb\nflush table ip6 natlabb\ntable ip6 natlabb {\n"));
        assert!(s.contains("type nat hook postrouting priority 100; policy accept;"));
        assert!(s.contains("oifname \"eth1\" masquerade"));
        assert!(!s.contains("policy drop") && !s.contains("dnat"));
        // Utan WAN blir det inga regler, och det varnas för.
        n.ns.nat_iface.clear();
        assert_eq!(script6(&n), "");
        assert!(problems(&n).iter().any(|p| p.contains("NAT66")));
    }

    #[test]
    fn vidarebefordrar_port_till_ipv6_utan_maskering() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        n.ns.firewall = true;
        n.ns.forwards = vec![forward(8080, "10.0.0.10", 80), forward(8080, "fd00:10::10", 80)];
        let t = table6(&n);
        assert!(t.contains("iifname \"eth1\" fib daddr type local tcp dport 8080 dnat to [fd00:10::10]:80"));
        assert!(t.contains("iifname \"eth1\" ct status dnat accept"));
        assert!(!t.contains("10.0.0.10") && !t.contains("masquerade"));
        assert!(!table(&n).contains("fd00"));
        // Samma port för IPv4 och IPv6 är två olika regler.
        assert!(problems(&n).is_empty(), "{:?}", problems(&n));
        // Länklokala adresser går inte att vidarebefordra till.
        n.ns.forwards = vec![forward(8080, "fe80::1", 80)];
        assert!(!table6(&n).contains("dnat"));
        assert!(problems(&n).iter().any(|p| p.contains("länklokala")));
    }

    #[test]
    fn ipv6_brandvaggen_ar_oforandrad_utan_nat66() {
        let mut n = node();
        n.ns.nat_iface = "eth1".into();
        n.ns.firewall = true;
        assert_eq!(
            table6(&n),
            "table ip6 natlabb {\n  chain forward {\n    type filter hook forward priority 0; policy drop;\n    \
             ct state established,related accept\n    iifname != \"eth1\" accept\n  }\n}\n"
        );
    }

    #[test]
    fn tolkar_ipv6_portvidarebefordran() {
        let f = parse_forward("8080:tcp:[fd00:10::10]:80").unwrap();
        assert_eq!(f, forward(8080, "fd00:10::10", 80));
        for bad in [
            "8080:tcp:[10.0.0.1]:80",
            "8080:tcp:[fe80::1]:80",
            "8080:tcp:[::1]:80",
            "8080:tcp:[fd00::1%eth0]:80",
            "8080:tcp:[fd00::1]",
            "8080:tcp:[fd00::1]:0",
        ] {
            assert!(parse_forward(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ipv6_forbindelser_har_hakparenteser() {
        let line = "tcp      6 119 TIME_WAIT src=fd00:1::10 dst=fd00:2::10 sport=40132 dport=8000 \
            src=fd00:2::10 dst=fd00:2::1 sport=8000 dport=40132 [ASSURED] mark=0 use=1\n";
        let c = parse_conntrack(line);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].private, "[fd00:1::10]:40132");
        assert_eq!(c[0].masked, "[fd00:2::1]:40132");
        assert!(c[0].is_v6());
        // ICMPv6 har ingen port, men räknas ändå som IPv6.
        let c = parse_conntrack("icmpv6 58 29 src=fd00::2 dst=fd00::3 type=128 code=0 id=1\n");
        assert!(c[0].is_v6());
        assert!(!parse_conntrack(CONN_SNAT)[0].is_v6());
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

    // Verklig utdata från `nft list table ip natlabb` i en byggd labb.
    const TABLE_FIL: &str = "table ip natlabb {\n\
        \tchain postrouting {\n\
        \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
        \t\toifname \"eth1\" masquerade\n\
        \t}\n\
        \n\
        \tchain forward {\n\
        \t\ttype filter hook forward priority filter; policy drop;\n\
        \t\tct state established,related accept\n\
        \t\tiifname != \"eth1\" accept\n\
        \t\tiifname \"eth1\" ct status dnat accept\n\
        \t}\n\
        \n\
        \tchain prerouting {\n\
        \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
        \t\tiifname \"eth1\" tcp dport 8080 dnat to 10.91.1.10:80\n\
        \t}\n\
        }\n";

    #[test]
    fn tabellen_delas_per_kedja() {
        let c = parse_table(TABLE_FIL);
        assert_eq!(c.len(), 3, "{c:?}");
        let names: Vec<&str> = c.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["postrouting", "forward", "prerouting"]);
        assert_eq!(c[0].rules, vec!["oifname \"eth1\" masquerade".to_string()]);
        assert!(c[0].kind.contains("hook postrouting"));
        // Forward-kedjan har brandväggens regler, men ingen typrad bland reglerna.
        assert_eq!(c[1].rules.len(), 3);
        assert!(!c[1].rules.iter().any(|r| r.starts_with("type ")));
        assert!(c[1].kind.contains("policy drop"));
        assert!(c[2].rules.iter().any(|r| r.contains("dnat to 10.91.1.10:80")));
        // En tom eller saknad tabell ger inga kedjor.
        assert_eq!(parse_table(""), Vec::new());
        assert_eq!(parse_table("table ip natlabb {\n}\n"), Vec::new());
    }

    // Verklig utdata från `conntrack -L` för källNAT.
    const CONN_SNAT: &str = "tcp      6 119 TIME_WAIT src=10.0.0.2 dst=203.0.113.10 \
        sport=40132 dport=8000 src=203.0.113.10 dst=203.0.113.1 sport=8000 dport=40132 \
        [ASSURED] mark=0 use=1\n\
        icmp     1 17 src=10.0.0.2 dst=203.0.113.10 type=8 code=0 id=7251 \
        src=203.0.113.10 dst=203.0.113.1 type=0 code=0 id=7251 mark=0 use=1\n";

    #[test]
    fn forbindelser_visar_privat_och_maskerad_adress() {
        let c = parse_conntrack(CONN_SNAT);
        assert_eq!(c.len(), 2, "{c:?}");
        let tcp = &c[0];
        assert_eq!(tcp.proto, "tcp");
        assert_eq!(tcp.state, "TIME_WAIT");
        assert_eq!(tcp.original, "10.0.0.2:40132 -> 203.0.113.10:8000");
        assert_eq!(tcp.private, "10.0.0.2:40132");
        assert_eq!(tcp.masked, "203.0.113.1:40132");
        let icmp = &c[1];
        assert_eq!(icmp.proto, "icmp");
        assert_eq!(icmp.state, "");
        assert_eq!(icmp.private, "10.0.0.2");
        assert_eq!(icmp.masked, "203.0.113.1");
        // Sammanfattningsraden från conntrack tolkas inte som en förbindelse.
        let c = parse_conntrack("conntrack v1.4.8 (conntrack-tools): 1 flow entries have been shown.\n");
        assert!(c.is_empty());
    }

    #[test]
    fn dnat_och_ickesatt_forbindelse() {
        // DNAT: utifrån mot WAN-porten 8080 blir webbserverns 10.91.1.10:80.
        let dnat = "tcp 6 300 ESTABLISHED src=203.0.113.10 dst=203.0.113.1 sport=50123 \
            dport=8080 src=10.91.1.10 dst=203.0.113.10 sport=80 dport=50123 \
            [ASSURED] mark=0 use=1\n";
        let c = parse_conntrack(dnat);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].private, "10.91.1.10:80");
        assert_eq!(c[0].masked, "203.0.113.1:8080");
        assert_eq!(c[0].original, "203.0.113.10:50123 -> 203.0.113.1:8080");

        // Utan NAT (samma adresser i båda riktningarna) finns ingen maskerad adress.
        let plain = "icmp 1 29 src=203.0.113.1 dst=203.0.113.10 type=8 code=0 id=1 \
            src=203.0.113.10 dst=203.0.113.1 type=0 code=0 id=1 mark=0 use=1\n";
        let c = parse_conntrack(plain);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].private, "203.0.113.1");
        assert_eq!(c[0].masked, "");

        // Ett svar som ännu inte kommit visar bara den privata adressen.
        let un = "udp 17 29 src=10.0.0.2 dst=1.1.1.1 sport=1000 dport=53 \
            [UNREPLIED] mark=0 use=1\n";
        let c = parse_conntrack(un);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].state, "");
        assert_eq!(c[0].private, "10.0.0.2:1000");
        assert_eq!(c[0].masked, "");
    }

    #[test]
    fn avlasningens_argv() {
        assert_eq!(
            rules_argv("r1"),
            [
                "ip", "netns", "exec", "r1", "nft", "list", "table", "ip", "natlabb"
            ]
        );
        assert_eq!(
            conntrack_argv("r1"),
            ["ip", "netns", "exec", "r1", "conntrack", "-L"]
        );
        assert_eq!(rules6_argv("r1")[6..], ["table", "ip6", "natlabb"]);
        assert_eq!(conntrack6_argv("r1")[4..], ["conntrack", "-L", "-f", "ipv6"]);
    }
}
