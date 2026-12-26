//! Det runt reglerna i [`super`]: villkoren för `ip rule`, nft-tabellen med
//! räknare, DSCP-märkning och kastregler, spårade nästa hopp, avgörandet för
//! vägspårningen och kontrollen.
//!
//! ```text
//! table inet natlabb_policy
//!     chain marken  (prerouting) DSCP blir ett märke som `ip rule` kan läsa
//!     chain regler  (forward)    en rad per regel: räknar, och kastar
//! ```
//!
//! `ip rule` kan inte välja på DSCP i IPv4 (kärnan tar bara de gamla
//! TOS-bitarna), så paketen märks med `DSCP_MARK` + värdet.

use std::net::IpAddr;

use super::*;

pub const TABLE: &str = "natlabb_policy";
/// Märket för DSCP 0; DSCP n får märket `DSCP_MARK + n`. Länkarnas märken
/// börjar på 3000.
pub const DSCP_MARK: u32 = 4000;

fn range(first: u16, last: u16) -> String {
    if last == 0 || last == first {
        first.to_string()
    } else {
        format!("{first}-{last}")
    }
}

fn proto_name(proto: &str, six: bool) -> &str {
    if six && proto == "icmp" {
        "ipv6-icmp"
    } else {
        proto
    }
}

/// Villkoren i `ip rule`, utan prioritet och tabell.
pub(super) fn selector(r: &PolicyRule, six: bool) -> Vec<String> {
    let mut a = Vec::new();
    for (key, value) in [
        ("from", r.src.trim()),
        ("to", r.dst.trim()),
        ("iif", r.iif.trim()),
    ] {
        if !value.is_empty() {
            a.extend(words(&[key, value]));
        }
    }
    if let Some(d) = r.dscp {
        a.extend(words(&["fwmark", &(DSCP_MARK + u32::from(d)).to_string()]));
    }
    if !r.proto.is_empty() {
        a.extend(words(&["ipproto", proto_name(&r.proto, six)]));
    }
    for (key, first, last) in [("sport", r.sport, r.sport_to), ("dport", r.port, r.port_to)] {
        if first != 0 {
            a.extend(words(&[key, &range(first, last)]));
        }
    }
    a
}

/// Samma villkor som ett nft-uttryck.
fn matches(r: &PolicyRule, six: bool) -> String {
    let (ip, family) = if six { ("ip6", "ipv6") } else { ("ip", "ipv4") };
    let mut m = format!("meta nfproto {family}");
    if !r.src.trim().is_empty() {
        m.push_str(&format!(" {ip} saddr {}", r.src.trim()));
    }
    if !r.dst.trim().is_empty() {
        m.push_str(&format!(" {ip} daddr {}", r.dst.trim()));
    }
    if !r.iif.trim().is_empty() {
        m.push_str(&format!(" iifname \"{}\"", r.iif.trim()));
    }
    if !r.proto.is_empty() {
        let proto = if six && r.proto == "icmp" {
            "icmpv6"
        } else {
            &r.proto
        };
        m.push_str(&format!(" meta l4proto {proto}"));
    }
    for (key, first, last) in [("sport", r.sport, r.sport_to), ("dport", r.port, r.port_to)] {
        if first != 0 {
            m.push_str(&format!(" th {key} {}", range(first, last)));
        }
    }
    if let Some(d) = r.dscp {
        m.push_str(&format!(" {ip} dscp {d}"));
    }
    m
}

/// nft-skriptet för noden. Tomt utan regler som går att bygga.
pub fn nft_script(n: &Node) -> String {
    let six_on = !n.ns.disable_ipv6;
    let rules: Vec<Built<'_>> = built_rules(n).into_iter().filter(|b| six_on || !b.v6).collect();
    if rules.is_empty() {
        return String::new();
    }
    let mut s = format!("add table inet {TABLE}\nflush table inet {TABLE}\ntable inet {TABLE} {{\n");
    let marked: Vec<&Built<'_>> = rules
        .iter()
        .filter(|b| b.rule.dscp.is_some() && b.rule.action != RuleAction::Drop)
        .collect();
    if !marked.is_empty() {
        // Efter länkarnas märkning, så att regelns märke går före.
        s.push_str("  chain marken {\n    type filter hook prerouting priority -140; policy accept;\n");
        for b in marked {
            let mark = DSCP_MARK + u32::from(b.rule.dscp.unwrap_or(0));
            s.push_str(&format!(
                "    {} meta mark set {mark} accept\n",
                matches(&b.rule, b.v6)
            ));
        }
        s.push_str("  }\n");
    }
    // En router räknar det den skickar vidare, en dator det den själv skickar.
    let hook = if n.ns.forwarding { "forward" } else { "output" };
    let line = |b: &Built<'_>| {
        if b.skip_to().is_some() {
            return format!("    {} return\n", matches(&b.rule, b.v6));
        }
        let verdict = match b.rule.action {
            RuleAction::Drop => "drop",
            _ => "accept",
        };
        let comment = match &b.map {
            Some(e) => format!("rm {} {}", e.map, e.seq),
            None => format!("regel {}", b.label()),
        };
        format!(
            "    {} counter {verdict} comment \"{comment}\"\n",
            matches(&b.rule, b.v6)
        )
    };
    // En kedja per klausul, så att en `deny` i en lista går vidare till nästa.
    let mut chains: Vec<String> = Vec::new();
    for b in rules.iter() {
        if let Some(e) = &b.map {
            if chains.len() <= e.chain {
                chains.resize(e.chain + 1, String::new());
            }
            chains[e.chain].push_str(&line(b));
        }
    }
    for (i, body) in chains.iter().enumerate() {
        s.push_str(&format!("  chain klausul{i} {{\n{body}  }}\n"));
    }
    s.push_str(&format!(
        "  chain regler {{\n    type filter hook {hook} priority -5; policy accept;\n"
    ));
    for i in 0..chains.len() {
        s.push_str(&format!("    jump klausul{i}\n"));
    }
    for b in rules.iter().filter(|b| b.map.is_none()) {
        s.push_str(&line(b));
    }
    s.push_str("  }\n}\n");
    s
}

/// `nft SKRIPT` för noden, och om den måste lyckas (DSCP eller kastregler).
pub fn nft_argv(n: &Node) -> Option<(Vec<String>, bool)> {
    if !enabled(n) {
        return None;
    }
    let script = nft_script(n);
    let needed = built_rules(n)
        .iter()
        .any(|b| b.rule.action == RuleAction::Drop || b.rule.dscp.is_some());
    (!script.is_empty()).then(|| (words(&["nft", &script]), needed))
}

/// argv som läser räknarna.
pub fn counters_argv(node: &str) -> Vec<String> {
    words(&["ip", "netns", "exec", node, "nft", "list", "table", "inet", TABLE])
}

/// Träffar per klausul: (route-map, sekvensnummer, paket, byte).
pub fn parse_map_counters(out: &str) -> Vec<(String, u16, u64, u64)> {
    let mut rows: Vec<(String, u16, u64, u64)> = Vec::new();
    for line in out.lines() {
        let Some((map, seq)) = line
            .split("comment \"rm ")
            .nth(1)
            .and_then(|r| r.split('"').next()?.split_once(' '))
            .and_then(|(m, s)| Some((m.to_string(), s.parse().ok()?)))
        else {
            continue;
        };
        let word = |key: &str| {
            line.split(key)
                .nth(1)
                .and_then(|r| r.split_whitespace().next()?.parse::<u64>().ok())
        };
        let (Some(packets), Some(bytes)) = (word("packets "), word("bytes ")) else {
            continue;
        };
        match rows.iter_mut().find(|r| r.0 == map && r.1 == seq) {
            Some(r) => {
                r.2 += packets;
                r.3 += bytes;
            }
            None => rows.push((map, seq, packets, bytes)),
        }
    }
    rows
}

/// Träffar per regel: (regelns nummer från 1, paket, byte).
pub fn parse_counters(out: &str) -> Vec<(usize, u64, u64)> {
    let mut rows: Vec<(usize, u64, u64)> = Vec::new();
    for line in out.lines() {
        let Some(nr) = line
            .split("comment \"regel ")
            .nth(1)
            .and_then(|r| r.split('"').next()?.parse().ok())
        else {
            continue;
        };
        let word = |key: &str| {
            line.split(key)
                .nth(1)
                .and_then(|r| r.split_whitespace().next()?.parse::<u64>().ok())
        };
        let (Some(packets), Some(bytes)) = (word("packets "), word("bytes ")) else {
            continue;
        };
        match rows.iter_mut().find(|r| r.0 == nr) {
            Some(r) => {
                r.1 += packets;
                r.2 += bytes;
            }
            None => rows.push((nr, packets, bytes)),
        }
    }
    rows
}

/// Nästa hopp som ska spåras, med tabellerna som följer var och ett.
pub fn tracked(n: &Node) -> Vec<(String, Vec<u32>)> {
    let six_on = !n.ns.disable_ipv6;
    let mut out: Vec<(String, Vec<u32>)> = Vec::new();
    for b in built_rules(n) {
        // En länklokal adress går inte att prova utan gränssnitt.
        if !b.rule.track || b.via.is_empty() || b.uplink.is_some() || (b.v6 && !six_on) || link_local(&b.via)
        {
            continue;
        }
        match out.iter_mut().find(|h| h.0 == b.via) {
            Some(h) => h.1.push(b.table),
            None => out.push((b.via, vec![b.table])),
        }
    }
    out
}

fn link_local(a: &str) -> bool {
    v6(a).is_some_and(|a| a.segments()[0] & 0xffc0 == 0xfe80)
}

/// Protokoll och målport för en spårning, t.ex. `tcp/80`. På svarsvägen är
/// porten källporten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub udp: bool,
    pub port: u16,
}

impl std::fmt::Display for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", if self.udp { "udp" } else { "tcp" }, self.port)
    }
}

/// Delar `"mål tcp/80"` i målet och trafiken.
pub fn split_flow(to: &str) -> (&str, Option<Flow>) {
    let to = to.trim();
    if let Some((target, last)) = to.rsplit_once(char::is_whitespace)
        && let Some((proto, port)) = last.split_once('/')
        && let Some(udp) = match proto.to_ascii_lowercase().as_str() {
            "tcp" => Some(false),
            "udp" => Some(true),
            _ => None,
        }
        && let Ok(port @ 1..) = port.parse()
    {
        return (target.trim(), Some(Flow { udp, port }));
    }
    (to, None)
}

/// Paketet som vägspårningen följer. Utan `flow` är det en ping.
pub struct Packet<'a> {
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
    pub iif: &'a str,
    pub flow: Option<Flow>,
    /// Svaret på en förbindelse: porten i `flow` är källporten.
    pub reply: bool,
}

/// Regeln som gäller för ett paket.
#[derive(Debug, PartialEq)]
pub struct Hit {
    /// Numret, eller `route-map NAMN 10`.
    pub label: String,
    pub action: RuleAction,
    pub via: Option<IpAddr>,
    pub table: u32,
    /// Går före en mer specifik rutt (`set ip next-hop`).
    pub overrides: bool,
}

/// Vad reglerna säger om ett paket.
#[derive(Debug, Default, PartialEq)]
pub struct Decision {
    pub rule: Option<Hit>,
    /// Regler före den som gäller, om paketet har en viss port eller DSCP.
    pub could: Vec<String>,
}

/// Träffar värdet intervallet? `None` = paketets värde är okänt.
fn port_fits(first: u16, last: u16, value: Option<u16>) -> Option<bool> {
    if first == 0 {
        return Some(true);
    }
    value.map(|v| (first..=last.max(first)).contains(&v))
}

/// Den första regeln som träffar paketet.
pub fn decide(n: &Node, p: &Packet<'_>) -> Decision {
    let mut out = Decision::default();
    let mut skip_to = 0;
    for b in built_rules(n) {
        let r = &b.rule;
        if b.prio < skip_to || b.v6 != p.dst.is_ipv6() || (!r.iif.trim().is_empty() && r.iif.trim() != p.iif)
        {
            continue;
        }
        let inside = |s: &str, ip: Option<IpAddr>| match prefix(s) {
            Some(Some(net)) => ip.is_some_and(|ip| within(net, ip)),
            _ => true,
        };
        if !inside(&r.src, p.src) || !inside(&r.dst, Some(p.dst)) {
            continue;
        }
        let proto = p.flow.map_or("icmp", |f| if f.udp { "udp" } else { "tcp" });
        // Utan angiven trafik kan paketet vara vad som helst.
        let same = r.proto.is_empty() || r.proto == proto;
        if !same && p.flow.is_some() {
            continue;
        }
        let (sport, dport) = match p.flow {
            Some(f) if p.reply => (Some(f.port), None),
            Some(f) => (None, Some(f.port)),
            None => (None, None),
        };
        let fits = [
            port_fits(r.port, r.port_to, dport),
            port_fits(r.sport, r.sport_to, sport),
        ];
        if fits.contains(&Some(false)) {
            continue;
        }
        if !same || fits.contains(&None) || r.dscp.is_some() {
            if !out.could.contains(&b.label()) {
                out.could.push(b.label());
            }
            continue;
        }
        if let Some(to) = b.skip_to() {
            skip_to = to;
            continue;
        }
        out.rule = Some(Hit {
            label: b.label(),
            action: r.action,
            via: b.via.parse().ok(),
            table: b.table,
            overrides: b.overrides(),
        });
        break;
    }
    out
}

/// Täcker allt som `b` träffar av `a`?
fn covers(a: &PolicyRule, b: &PolicyRule) -> bool {
    let net = |x: &str, y: &str| match (prefix(x), prefix(y)) {
        (Some(None), _) => true,
        (Some(Some(x)), Some(Some(y))) => x.1 <= y.1 && within(x, y.0),
        _ => false,
    };
    let ports =
        |af: u16, al: u16, bf: u16, bl: u16| af == 0 || (bf != 0 && af <= bf && al.max(af) >= bl.max(bf));
    net(&a.src, &b.src)
        && net(&a.dst, &b.dst)
        && (a.proto.is_empty() || a.proto == b.proto)
        && ports(a.port, a.port_to, b.port, b.port_to)
        && ports(a.sport, a.sport_to, b.sport, b.sport_to)
        && (a.dscp.is_none() || a.dscp == b.dscp)
        && (a.iif.trim().is_empty() || a.iif.trim() == b.iif.trim())
}

/// Skuggade regler och nästa hopp som inte går att använda.
pub(super) fn problems(
    n: &Node,
    ifaces: &[(String, String, Vec<String>)],
    push: &mut dyn FnMut(bool, String),
) {
    let name = &n.name;
    let built = built_rules(n);
    let own: Vec<IpAddr> = ifaces
        .iter()
        .flat_map(|i| &i.2)
        .filter_map(|a| prefix(a).flatten().map(|p| p.0))
        .collect();
    let nets: Vec<(IpAddr, u8)> = ifaces
        .iter()
        .flat_map(|i| &i.2)
        .filter_map(|a| prefix(a).flatten())
        .collect();
    for (i, r) in n.ns.policy.iter().take(MAX_RULES).enumerate() {
        let nr = i + 1;
        let families: Vec<bool> = built.iter().filter(|b| b.nr == Some(i)).map(|b| b.v6).collect();
        if families.is_empty() {
            continue;
        }
        // En regel som kan vila (spårad eller mot en länk) får ha en reserv.
        let shadow = n.ns.policy[..i].iter().enumerate().find(|(j, a)| {
            let rests = a.action == RuleAction::Nexthop && (a.track || !a.uplink.trim().is_empty());
            (!rests || r.action != RuleAction::Nexthop)
                && covers(a, r)
                && families
                    .iter()
                    .all(|f| built.iter().any(|b| b.nr == Some(*j) && b.v6 == *f))
        });
        if let Some((j, _)) = shadow {
            push(
                false,
                format!(
                    "Regel {nr} i `{name}` används aldrig: regel {} träffar samma trafik först.",
                    j + 1
                ),
            );
        }
        if r.action != RuleAction::Nexthop || !r.uplink.trim().is_empty() {
            continue;
        }
        let Ok(via) = r.via.trim().parse::<IpAddr>() else {
            continue;
        };
        if own.contains(&via) {
            push(
                true,
                format!("Regel {nr} i `{name}`: nästa hopp {via} är routerns egen adress."),
            );
        } else if r.track && link_local(r.via.trim()) {
            push(
                true,
                format!("Regel {nr} i `{name}`: en länklokal adress går inte att spåra."),
            );
        } else if !nets.is_empty() && !nets.iter().any(|net| within(*net, via)) {
            push(
                false,
                format!("Regel {nr} i `{name}`: nästa hopp {via} ligger inte på något anslutet nät."),
            );
        }
    }
}
