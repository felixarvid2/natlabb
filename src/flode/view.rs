//! Sammanställningen ur insamlarens tidsserie: topplistor, flödestabell,
//! tidslinje och vilka exportörer som saknas. Samma för fönstret,
//! `natlabb flode`, `show flow` och MCP.
//!
//! Ett paket genom två exportörer rapporteras två gånger. Varje flöde räknas
//! därför efter den exportör som sett mest av det (se `once`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::Serialize;

use super::{BUCKET_SECS, KeyRow, Snapshot, export::Status};
use crate::model::{NodeId, Topology};

/// Serier i tidslinjen, utöver "övrigt".
pub const SERIES: usize = 6;
const TOP: usize = 10;
const FLOWS: usize = 100;
/// Så många tomma hinkar åt båda hållen betyder att exportören inte längre ser flödet.
const QUIET: u64 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Filter {
    /// Senaste minuterna.
    pub minutes: u32,
    /// Bara flöden till eller från enheten.
    pub node: Option<NodeId>,
    /// Bara det den här exportören har sett.
    pub exporter: Option<NodeId>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Top {
    pub name: String,
    pub bytes: u64,
    pub percent: f64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct FlowRow {
    pub src: String,
    pub dst: String,
    pub src_addr: IpAddr,
    pub dst_addr: IpAddr,
    pub protocol: String,
    pub sport: u16,
    pub dport: u16,
    pub dscp: u8,
    pub bytes: u64,
    pub packets: u64,
    pub kbit: f64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Series {
    pub name: String,
    /// kbit/s per hink, äldst först.
    pub kbit: Vec<f64>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct ExporterRow {
    pub name: String,
    pub kind: String,
    pub datagrams: u64,
    pub records: u64,
    pub bytes: u64,
    /// Sekunder sedan senaste datagrammet.
    pub seen_secs: u64,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Summary {
    /// Fönstrets längd i sekunder (högst så länge insamlaren har kört).
    pub seconds: u64,
    pub bytes: u64,
    pub kbit: f64,
    pub series: Vec<Series>,
    pub sources: Vec<Top>,
    pub destinations: Vec<Top>,
    pub ports: Vec<Top>,
    pub dscp: Vec<Top>,
    pub flows: Vec<FlowRow>,
    pub exporters: Vec<ExporterRow>,
}

pub fn protocol_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        58 => "icmpv6".into(),
        89 => "ospf".into(),
        132 => "sctp".into(),
        n => format!("ip {n}"),
    }
}

/// Tjänstens port: den lägsta av de två, som en server oftast har.
fn app(k: &KeyRow) -> String {
    let (_, _, proto, sport, dport, _) = *k;
    let name = protocol_name(proto);
    if !matches!(proto, 6 | 17 | 132) {
        return name;
    }
    let port = match (sport, dport) {
        (0, p) | (p, 0) => p,
        (a, b) => a.min(b),
    };
    format!("{port}/{name}")
}

pub fn dscp_name(d: u8) -> String {
    match d {
        0 => "0 (vanlig)".into(),
        46 => "46 (EF)".into(),
        d if d % 8 == 0 => format!("{d} (CS{})", d / 8),
        d if (10..=38).contains(&d) && d % 2 == 0 => {
            format!("{d} (AF{}{})", d / 8, (d % 8) / 2)
        }
        d => d.to_string(),
    }
}

/// Noden en avsändare är: switchar använder en loopbackadress med sitt id,
/// routrarnas domän är nodens id.
fn exporter_node(t: &Topology, e: &super::Exporter, names: &HashMap<IpAddr, String>) -> Option<NodeId> {
    let by = |id: u32| t.node(id).filter(|n| n.flow_export.is_some()).map(|n| n.id);
    if let IpAddr::V4(a) = e.addr
        && let [127, 1, hi, lo] = a.octets()
    {
        return by(u32::from(u16::from_be_bytes([hi, lo])));
    }
    (!e.sflow).then(|| by(e.domain)).flatten().or_else(|| {
        let n = names.get(&e.addr)?;
        t.nodes.iter().find(|x| &x.name == n).map(|x| x.id)
    })
}

fn top(map: BTreeMap<String, u64>, total: u64) -> Vec<Top> {
    let mut v: Vec<Top> = map
        .into_iter()
        .map(|(name, bytes)| Top {
            name,
            bytes,
            percent: if total == 0 {
                0.0
            } else {
                bytes as f64 * 100.0 / total as f64
            },
        })
        .collect();
    v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    v.truncate(TOP);
    v
}

/// Räknar ett flöde som flera enheter såg en gång: hink till (byte, paket).
///
/// Enheterna delar upp samma paket olika mellan hinkarna, så det största värdet i varje hink
/// skulle ge för mycket. Den som såg mest får gälla. Bara där den inte såg något alls på
/// [`QUIET`] hinkar åt båda hållen (vägen har bytts) gäller den näst största, och så vidare.
fn once(exporters: &BTreeMap<u16, BTreeMap<u64, (u64, u64)>>) -> BTreeMap<u64, (u64, u64)> {
    let mut order: Vec<&BTreeMap<u64, (u64, u64)>> = exporters.values().collect();
    // Stabil sortering: vid lika gäller den som hördes av först.
    order.sort_by_key(|b| std::cmp::Reverse(b.values().map(|v| v.0).sum::<u64>()));
    let mut out: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for buckets in order {
        let new: Vec<_> = buckets
            .iter()
            .filter(|(i, _)| out.range(i.saturating_sub(QUIET)..=**i + QUIET).next().is_none())
            .map(|(i, v)| (*i, *v))
            .collect();
        out.extend(new);
    }
    out
}

pub fn summarize(t: &Topology, s: &Snapshot, filter: Filter) -> Summary {
    let names = super::names(t);
    let name = |a: IpAddr| names.get(&a).cloned().unwrap_or_else(|| a.to_string());
    let nodes: Vec<Option<NodeId>> = s.exporters.iter().map(|e| exporter_node(t, e, &names)).collect();
    let wanted: Vec<bool> = s
        .keys
        .iter()
        .map(|k| {
            filter.node.is_none_or(|id| {
                let n = t.node(id).map(|n| n.name.as_str());
                [k.0, k.1].iter().any(|a| names.get(a).map(String::as_str) == n)
            })
        })
        .collect();

    let now = s.time_ms / 1000;
    let window = u64::from(filter.minutes.clamp(1, 30)) * 60;
    let count = window / BUCKET_SECS;
    // Den pågående hinken visas inte, den är inte färdig.
    let end = now / BUCKET_SECS;
    let first = end.saturating_sub(count);
    let started = (s.started_ms / 1000).max(now.saturating_sub(window));
    let seconds = now.saturating_sub(started).clamp(BUCKET_SECS, window);

    // Flöde till avsändare till hink till (byte, paket).
    type Seen = BTreeMap<u16, BTreeMap<u64, (u64, u64)>>;
    let mut seen: HashMap<u32, Seen> = HashMap::new();
    for (time, rows) in &s.buckets {
        let index = time / BUCKET_SECS;
        if index < first || index > end {
            continue;
        }
        for &(e, k, bytes, packets) in rows {
            if !wanted[k as usize] || filter.exporter.is_some_and(|x| nodes[usize::from(e)] != Some(x)) {
                continue;
            }
            let v = seen.entry(k).or_default().entry(e).or_default().entry(index);
            let v = v.or_default();
            v.0 += bytes;
            v.1 += packets;
        }
    }
    let mut per_key: HashMap<u32, (u64, u64)> = HashMap::new();
    let mut per_bucket: Vec<HashMap<u32, u64>> = vec![HashMap::new(); count as usize];
    for (k, exporters) in &seen {
        for (index, (bytes, packets)) in once(exporters) {
            let v = per_key.entry(*k).or_default();
            v.0 += bytes;
            v.1 += packets;
            if index < end {
                *per_bucket[(index - first) as usize].entry(*k).or_default() += bytes;
            }
        }
    }

    let total: u64 = per_key.values().map(|v| v.0).sum();
    let kbit = |bytes: u64, secs: u64| bytes as f64 * 8.0 / 1000.0 / secs.max(1) as f64;
    let (mut sources, mut destinations, mut ports, mut dscp, mut pairs) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let pair = |k: &KeyRow| format!("{} till {}", name(k.0), name(k.1));
    let mut flows = Vec::new();
    for (&k, &(bytes, packets)) in &per_key {
        let key = &s.keys[k as usize];
        *sources.entry(name(key.0)).or_insert(0) += bytes;
        *destinations.entry(name(key.1)).or_insert(0) += bytes;
        *ports.entry(app(key)).or_insert(0) += bytes;
        *dscp.entry(dscp_name(key.5)).or_insert(0) += bytes;
        *pairs.entry(pair(key)).or_insert(0) += bytes;
        flows.push(FlowRow {
            src: name(key.0),
            dst: name(key.1),
            src_addr: key.0,
            dst_addr: key.1,
            protocol: protocol_name(key.2),
            sport: key.3,
            dport: key.4,
            dscp: key.5,
            bytes,
            packets,
            kbit: kbit(bytes, seconds),
        });
    }
    flows.sort_by(|a, b| {
        b.bytes.cmp(&a.bytes).then_with(|| {
            (a.src_addr, a.dst_addr, a.sport, a.dport).cmp(&(b.src_addr, b.dst_addr, b.sport, b.dport))
        })
    });
    flows.truncate(FLOWS);

    let leading: Vec<String> = top(pairs, total)
        .into_iter()
        .take(SERIES)
        .map(|x| x.name)
        .collect();
    let mut series: Vec<Series> = leading
        .iter()
        .map(|n| Series {
            name: n.clone(),
            kbit: vec![0.0; count as usize],
        })
        .collect();
    let mut rest = vec![0.0; count as usize];
    for (i, bucket) in per_bucket.iter().enumerate() {
        for (&k, &bytes) in bucket {
            let p = pair(&s.keys[k as usize]);
            let rate = kbit(bytes, BUCKET_SECS);
            match leading.iter().position(|n| *n == p) {
                Some(j) => series[j].kbit[i] += rate,
                None => rest[i] += rate,
            }
        }
    }
    if rest.iter().any(|&v| v > 0.0) {
        series.push(Series {
            name: "övrigt".into(),
            kbit: rest,
        });
    }

    let exporters = s
        .exporters
        .iter()
        .zip(&nodes)
        .map(|(e, n)| ExporterRow {
            name: n
                .and_then(|id| t.node(id))
                .map(|n| n.name.clone())
                .unwrap_or_else(|| name(e.addr)),
            kind: if e.sflow { "sFlow" } else { "NetFlow/IPFIX" }.into(),
            datagrams: e.datagrams,
            records: e.records,
            bytes: e.bytes,
            seen_secs: s.time_ms.saturating_sub(e.last_ms) / 1000,
        })
        .collect();

    Summary {
        seconds,
        bytes: total,
        kbit: kbit(total, seconds),
        series,
        sources: top(sources, total),
        destinations: top(destinations, total),
        ports: top(ports, total),
        dscp: top(dscp, total),
        flows,
        exporters,
    }
}

/// Byte i klartext.
pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{} GB", crate::speedtest::num(b / 1e9))
    } else if b >= 1e6 {
        format!("{} MB", crate::speedtest::num(b / 1e6))
    } else if b >= 1e3 {
        format!("{} kB", crate::speedtest::num(b / 1e3))
    } else {
        format!("{bytes} B")
    }
}

fn port(name: &str, port: u16, protocol: &str) -> String {
    if matches!(protocol, "tcp" | "udp" | "sctp") {
        format!("{name}:{port}")
    } else {
        name.to_string()
    }
}

/// Topplistan och flödena som text (`natlabb flode`, `show flow top`).
pub fn lines(s: &Summary) -> Vec<String> {
    let mut v = vec![format!(
        "Totalt {} ({}) de senaste {} sekunderna",
        size(s.bytes),
        crate::trafik::run::rate(s.kbit),
        s.seconds
    )];
    for (title, list) in [
        ("Källor", &s.sources),
        ("Mål", &s.destinations),
        ("Portar", &s.ports),
        ("DSCP", &s.dscp),
    ] {
        v.push(format!("{title}:"));
        v.extend(
            list.iter()
                .take(5)
                .map(|t| format!("  {:<24} {:>10} {:>3.0} %", t.name, size(t.bytes), t.percent)),
        );
    }
    v.push("Flöden:".into());
    v.extend(flow_lines(s, 15));
    v
}

pub fn flow_lines(s: &Summary, max: usize) -> Vec<String> {
    s.flows
        .iter()
        .take(max)
        .map(|f| {
            format!(
                "  {} till {}  {}  DSCP {}  {} paket  {}",
                port(&f.src, f.sport, &f.protocol),
                port(&f.dst, f.dport, &f.protocol),
                f.protocol,
                f.dscp,
                f.packets,
                size(f.bytes)
            )
        })
        .collect()
}

/// Varför en exportör saknas hos insamlaren eller vad den har för sig.
pub fn exporter_state(t: &Topology, id: NodeId, status: Option<&Status>, now_ms: u64) -> String {
    let Some(setup) = t.node(id).and_then(|n| super::setup(t, n)) else {
        return super::problems(t)
            .into_iter()
            .find(|p| p.0 == id)
            .map(|p| p.2)
            .unwrap_or_else(|| "ingen export".into());
    };
    if setup.ovs.is_some() {
        return "Open vSwitch skickar sFlow".into();
    }
    let Some(s) = status else {
        return "exportören kör inte, bygg nätet".into();
    };
    if now_ms.saturating_sub(s.time_ms) > 10_000 {
        return "exportören har stannat".into();
    }
    if !s.last_error.is_empty() {
        return s.last_error.clone();
    }
    if !s.missing.is_empty() {
        return format!("gränssnitt saknas: {}", s.missing.join(", "));
    }
    if s.packets == 0 {
        return "inga paket än på gränssnitten".into();
    }
    if s.datagrams == 0 {
        return "väntar på att första flödet ska bli klart".into();
    }
    format!("{} paket räknade, {} datagram skickade", s.packets, s.datagrams)
}
