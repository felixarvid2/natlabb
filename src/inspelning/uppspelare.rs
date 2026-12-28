//! Uppspelaren: läser en inspelning, räknar ut händelserna och ger läget vid
//! vilken tidpunkt som helst.
//!
//! Filen kan vara trasig eller elak, så allt har en gräns: filens och radernas
//! storlek, antalet poster, nycklarna i läget och ritningens storlek. Minnet
//! för kontrollpunkterna växer bara i takt med det som står i filen: en ny tas
//! först när skillnaderna sedan förra är lika många som nycklarna i läget.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::*;
use crate::model::LinkId;
use crate::snapshot::{self, Diff, Snapshot};

/// Större filer läses inte längre än så här.
const MAX_FILE: u64 = MAX_BYTES + 4 * 1024 * 1024;
/// Längsta raden.
const MAX_LINE: u64 = 8 * 1024 * 1024;
/// Flest poster.
const MAX_STEPS: usize = 100_000;
/// Flest nycklar i ett läge.
const MAX_KEYS: usize = 200_000;
/// Flest enheter eller kablar i en ritning, och flest ritningar.
const MAX_ITEMS: usize = 5_000;
/// Flest händelser.
const MAX_EVENTS: usize = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum EventKind {
    LinkDown,
    LinkUp,
    NeighborLost,
    NeighborBack,
    Route,
    DeviceDown,
    DeviceUp,
    Service,
    Build,
    Drawing,
    Alarm,
    Mark,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            EventKind::LinkDown => "länk ner",
            EventKind::LinkUp => "länk upp",
            EventKind::NeighborLost => "granne tappad",
            EventKind::NeighborBack => "granne tillbaka",
            EventKind::Route => "rutt ändrad",
            EventKind::DeviceDown => "enhet nere",
            EventKind::DeviceUp => "enhet uppe",
            EventKind::Service => "tjänst",
            EventKind::Build => "bygge",
            EventKind::Drawing => "ritningen",
            EventKind::Alarm => "larm",
            EventKind::Mark => "bokmärke",
        }
    }
}

/// Något som hände. `text` är på svenska.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    /// Millisekunder från början.
    pub t: u64,
    pub kind: EventKind,
    /// Enheten det gäller, tom för sådant som gäller hela labbet.
    pub device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkId>,
    pub text: String,
}

struct Step {
    t: u64,
    set: State,
    del: Vec<String>,
}

/// En inläst inspelning.
pub struct Recording {
    pub header: Header,
    steps: Vec<Step>,
    /// (antal tillämpade poster, läget då).
    checkpoints: Vec<(usize, State)>,
    topologies: Vec<(u64, Arc<Topology>)>,
    pub events: Vec<Event>,
    /// Längden i millisekunder.
    pub duration: u64,
    /// Varför den slutade, om den avslutades ordentligt.
    pub stop_reason: Option<String>,
    /// Varför inte hela filen gick att läsa.
    pub problem: Option<String>,
    /// Trafiken per nyckel `rate NAMN GRÄNSSNITT`: (tid, mottaget, skickat).
    rates: HashMap<String, Vec<(u64, u64, u64)>>,
}

/// Läget vid en tidpunkt, som flyttas framåt utan att börja om.
#[derive(Default)]
pub struct Cursor {
    /// Antal tillämpade poster.
    at: usize,
    pub state: State,
    fresh: bool,
}

fn open(path: &Path) -> Result<(BufReader<std::io::Take<File>>, u64)> {
    let m = std::fs::symlink_metadata(path).with_context(|| format!("kunde inte läsa {}", path.display()))?;
    if !m.is_file() {
        bail!("{} är inte en vanlig fil.", path.display());
    }
    let f = File::open(path).with_context(|| format!("kunde inte läsa {}", path.display()))?;
    Ok((BufReader::new(f.take(MAX_FILE)), m.len()))
}

/// Nästa rad, högst `MAX_LINE` lång. `None` vid filens slut.
fn next_line(r: &mut impl BufRead, buf: &mut Vec<u8>) -> Result<bool> {
    buf.clear();
    let n = r.take(MAX_LINE + 1).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(false);
    }
    if n as u64 > MAX_LINE {
        bail!("en rad är för lång");
    }
    Ok(true)
}

fn header(line: &[u8]) -> Result<Header> {
    let h: Header = serde_json::from_slice(line).context("filen är ingen inspelning")?;
    if h.format != FORMAT {
        bail!("filen är ingen inspelning");
    }
    if h.version > VERSION {
        bail!("skapad av en nyare version av Nätlabb (format {})", h.version);
    }
    Ok(h)
}

/// Rubriken, ungefärlig längd i millisekunder och storleken, utan att läsa hela
/// filen.
pub(crate) fn peek(path: &Path) -> Result<(Header, u64, u64)> {
    let (mut r, size) = open(path)?;
    let mut buf = Vec::new();
    if !next_line(&mut r, &mut buf)? {
        bail!("filen är tom");
    }
    let h = header(&buf)?;
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(size.saturating_sub(64 * 1024)))?;
    let mut tail = Vec::new();
    f.take(64 * 1024).read_to_end(&mut tail)?;
    // Sista raden som börjar med en tid; en lång rad i slutet hoppas över.
    let ms = String::from_utf8_lossy(&tail)
        .lines()
        .rev()
        .find_map(|l| {
            let t = l.strip_prefix("{\"t\":")?;
            t.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
        })
        .unwrap_or(0);
    Ok((h, ms, size))
}

/// Kablarnas ändar i en ritning.
struct Ends {
    /// (enhet, gränssnitt) till kabeln.
    by_iface: HashMap<(String, String), Vec<LinkId>>,
    /// Kabeln till dess ändar och namn.
    links: HashMap<LinkId, (Vec<(String, String)>, String)>,
}

impl Ends {
    fn new(t: &Topology) -> Ends {
        let mut e = Ends {
            by_iface: HashMap::new(),
            links: HashMap::new(),
        };
        let names: HashMap<_, _> = t.nodes.iter().map(|n| (n.id, n.name.as_str())).collect();
        for l in &t.links {
            let mut ends = Vec::new();
            let mut text = Vec::new();
            for ep in [&l.a, &l.b] {
                let Some(name) = names.get(&ep.node) else { continue };
                let id = (name.to_string(), ep.iface.name.clone());
                e.by_iface.entry(id.clone()).or_default().push(l.id);
                text.push(if id.1.is_empty() {
                    id.0.clone()
                } else {
                    format!("{} {}", id.0, id.1)
                });
                ends.push(id);
            }
            e.links.insert(l.id, (ends, text.join(" - ")));
        }
        e
    }

    /// Uppe om alla ändar som syns i läget är uppe. `None` om ingen syns.
    fn up(&self, link: LinkId, s: &State) -> Option<bool> {
        let (ends, _) = self.links.get(&link)?;
        let seen: Vec<bool> = ends.iter().filter_map(|(n, i)| iface_up(s, n, i)).collect();
        (!seen.is_empty()).then(|| seen.iter().all(|u| *u))
    }
}

/// Tillämpar en skillnad på `state` och ger händelserna den innebär. Bara det
/// som skillnaden rör jämförs, så att tiden inte beror på lägets storlek.
fn events_step(t: u64, state: &mut State, set: &State, del: &[String], ends: &Ends) -> Vec<Event> {
    let parts = |k: &str| -> Vec<String> { k.splitn(4, '\t').map(String::from).collect() };
    let mut links = BTreeSet::new();
    let mut devices = BTreeSet::new();
    let mut peers = Vec::new();
    let mut routes: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    let mut plain = Vec::new();
    for k in set.keys().chain(del.iter()) {
        let p = parts(k);
        // Enheten fanns med redan förut: annars är allt nytt, inte en händelse.
        if p.len() < 2 || !state.contains_key(&key(&["dev", &p[1]])) {
            continue;
        }
        let (kind, dev) = (p[0].as_str(), p[1].as_str());
        match kind {
            "dev" => {
                devices.insert(dev.to_string());
            }
            "if" if p.len() > 2 => {
                devices.insert(dev.to_string());
                links.extend(
                    ends.by_iface
                        .get(&(dev.to_string(), p[2].clone()))
                        .into_iter()
                        .flatten(),
                );
            }
            "rt" => {
                let json = &k[kind.len() + dev.len() + 2..];
                if let Ok(r) = serde_json::from_str::<RouteState>(json) {
                    let dst = if r.table.is_empty() {
                        r.dst
                    } else {
                        format!("{} (tabell {})", r.dst, r.table)
                    };
                    let e = routes.entry(dev.to_string()).or_default();
                    if set.contains_key(k) {
                        e.1.insert(dst);
                    } else {
                        e.0.insert(dst);
                    }
                }
            }
            "peer" if p.len() > 3 => {
                let up = state.get(k).is_some_and(|v| v.starts_with('1'));
                peers.push((k.clone(), p, up));
            }
            "svc" if p.len() > 2 && state.contains_key(k) => {
                if let Some(v) = set.get(k) {
                    let word = if v == "1" { "startade" } else { "stoppade" };
                    plain.push((
                        EventKind::Service,
                        p[1].clone(),
                        format!("{dev}: {} {word}", p[2]),
                    ));
                }
            }
            "x" if p.len() > 3 && p[2] == "siem" && set.contains_key(k) => {
                plain.push((EventKind::Alarm, p[1].clone(), format!("{dev}: larm {}", p[3])));
            }
            _ => {}
        }
    }
    let links: Vec<(LinkId, Option<bool>)> = links.into_iter().map(|id| (id, ends.up(id, state))).collect();
    let devices: Vec<(String, bool)> = devices
        .into_iter()
        .map(|d| {
            let down = device_down(state, &d);
            (d, down)
        })
        .collect();
    apply(state, set, del);

    let mut out = Vec::new();
    let mut event = |kind, device: &str, link, text: String| {
        out.push(Event {
            t,
            kind,
            device: device.to_string(),
            link,
            text,
        });
    };
    for (kind, dev, text) in plain {
        event(kind, &dev, None, text);
    }
    for (k, p, before) in peers {
        let after = state.get(&k).is_some_and(|v| v.starts_with('1'));
        if before == after {
            continue;
        }
        let detail = state
            .get(&k)
            .and_then(|v| v.split_once(' '))
            .map(|(_, s)| s)
            .filter(|s| !s.is_empty());
        let (kind, word) = if after {
            (EventKind::NeighborBack, "uppe")
        } else {
            (EventKind::NeighborLost, "tappad")
        };
        let text = match detail {
            Some(x) => format!("{}: {}-grannen {} {word} ({x})", p[1], p[2], p[3]),
            None => format!("{}: {}-grannen {} {word}", p[1], p[2], p[3]),
        };
        event(kind, &p[1], None, text);
    }
    for (id, before) in links {
        let Some((_, name)) = ends.links.get(&id) else {
            continue;
        };
        match (before, ends.up(id, state)) {
            (Some(true), Some(false) | None) => {
                event(EventKind::LinkDown, "", Some(id), format!("Länk ner: {name}"));
            }
            (Some(false), Some(true)) => {
                event(EventKind::LinkUp, "", Some(id), format!("Länk upp: {name}"));
            }
            _ => {}
        }
    }
    for (d, before) in devices {
        let after = device_down(state, &d);
        if before != after {
            let (kind, word) = if after {
                (EventKind::DeviceDown, "nere")
            } else {
                (EventKind::DeviceUp, "uppe igen")
            };
            event(kind, &d, None, format!("{d} är {word}"));
        }
    }
    for (d, (gone, came)) in routes {
        let mut lines = Vec::new();
        for dst in came.intersection(&gone) {
            lines.push(format!("{d}: rutten till {dst} ändrad"));
        }
        for dst in came.difference(&gone) {
            lines.push(format!("{d}: ny rutt till {dst}"));
        }
        for dst in gone.difference(&came) {
            lines.push(format!("{d}: rutten till {dst} borta"));
        }
        if lines.len() > 4 {
            lines = vec![format!("{d}: {} rutter ändrade", lines.len())];
        }
        for l in lines {
            event(EventKind::Route, &d, None, l);
        }
    }
    out
}

impl Recording {
    /// Läser filen. En trasig rad avslutar inläsningen; det före finns kvar
    /// och `problem` säger var det tog stopp.
    pub fn load(path: &Path) -> Result<Recording> {
        let (mut r, size) = open(path)?;
        let mut buf = Vec::new();
        if !next_line(&mut r, &mut buf)? {
            bail!("filen är tom");
        }
        let mut rec = Recording {
            header: header(&buf)?,
            steps: Vec::new(),
            checkpoints: vec![(0, State::new())],
            topologies: Vec::new(),
            events: Vec::new(),
            duration: 0,
            stop_reason: None,
            problem: None,
            rates: HashMap::new(),
        };
        let mut state = State::new();
        let mut since = 0usize;
        let mut ends = Ends::new(&Topology::default());
        let mut line_no = 1;
        loop {
            line_no += 1;
            let line = match next_line(&mut r, &mut buf) {
                Ok(true) => serde_json::from_slice::<Line>(&buf).map_err(|e| e.to_string()),
                Ok(false) => break,
                Err(e) => Err(e.to_string()),
            };
            let line = line.and_then(|l| {
                if l.t < rec.duration {
                    Err("tiden går bakåt".into())
                } else if l.t > MAX_MS {
                    Err("tiden är längre än den längsta inspelningen".into())
                } else {
                    Ok(l)
                }
            });
            let line = match line {
                Ok(l) => l,
                Err(e) => {
                    rec.problem = Some(format!("Filen är skadad på rad {line_no}: {e}"));
                    break;
                }
            };
            let t = line.t;
            let change = match line.body {
                Body::Topo { topology } => {
                    if topology.nodes.len() > MAX_ITEMS
                        || topology.links.len() > MAX_ITEMS
                        || rec.topologies.len() >= MAX_ITEMS
                    {
                        rec.problem = Some(format!("Ritningen på rad {line_no} är för stor."));
                        break;
                    }
                    // Bara förändrad uppbyggnad är en händelse, inte att något flyttats.
                    let changed = rec.topologies.last().is_some_and(|(_, old)| {
                        old.links.len() != topology.links.len()
                            || old.nodes.len() != topology.nodes.len()
                            || old
                                .nodes
                                .iter()
                                .zip(&topology.nodes)
                                .any(|(a, b)| a.name != b.name)
                    });
                    if changed && rec.events.len() < MAX_EVENTS {
                        rec.events.push(Event {
                            t,
                            kind: EventKind::Drawing,
                            device: String::new(),
                            link: None,
                            text: "Ritningen ändrades".into(),
                        });
                    }
                    ends = Ends::new(&topology);
                    rec.topologies.push((t, Arc::new(*topology)));
                    None
                }
                Body::Note { note, text } => {
                    if rec.events.len() < MAX_EVENTS {
                        rec.events.push(Event {
                            t,
                            kind: match note {
                                NoteKind::Build => EventKind::Build,
                                NoteKind::Mark => EventKind::Mark,
                            },
                            device: String::new(),
                            link: None,
                            text,
                        });
                    }
                    None
                }
                Body::Stop { reason } => {
                    rec.stop_reason = Some(reason);
                    None
                }
                Body::Full { state: full } => Some(delta(&state, &full)),
                Body::Delta { set, del } => Some((set, del)),
            };
            rec.duration = t;
            let Some((set, del)) = change else { continue };
            if rec.steps.len() >= MAX_STEPS || state.len() + set.len() > MAX_KEYS {
                rec.problem = Some(format!("Filen har för mycket innehåll (rad {line_no})."));
                break;
            }
            if rec.events.len() < MAX_EVENTS {
                rec.events.extend(events_step(t, &mut state, &set, &del, &ends));
            } else {
                apply(&mut state, &set, &del);
            }
            for k in set.keys().chain(&del) {
                if k.starts_with("rate\t") {
                    let v = set.get(k).and_then(|v| v.split_once(' '));
                    let (rx, tx) = v
                        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
                        .unwrap_or((0, 0));
                    rec.rates.entry(k.clone()).or_default().push((t, rx, tx));
                }
            }
            since += set.len() + del.len();
            rec.steps.push(Step { t, set, del });
            if since >= state.len().max(500) {
                rec.checkpoints.push((rec.steps.len(), state.clone()));
                since = 0;
            }
        }
        if rec.problem.is_none() && size > MAX_FILE {
            rec.problem = Some("Filen är för stor; bara början lästes.".into());
        }
        rec.events.sort_by_key(|e| e.t);
        Ok(rec)
    }

    /// Antal poster till och med tiden `t`.
    fn count(&self, t: u64) -> usize {
        self.steps.partition_point(|s| s.t <= t)
    }

    /// Läget vid tiden `t` (millisekunder).
    pub fn state_at(&self, t: u64) -> State {
        let mut c = Cursor::default();
        self.seek(&mut c, t);
        c.state
    }

    /// Flyttar `c` till tiden `t`. Ger sant om läget ändrades.
    pub fn seek(&self, c: &mut Cursor, t: u64) -> bool {
        let want = self.count(t);
        if c.fresh && c.at == want {
            return false;
        }
        let i = self.checkpoints.partition_point(|(n, _)| *n <= want) - 1;
        let (from, state) = &self.checkpoints[i];
        if !c.fresh || c.at > want || c.at < *from {
            c.state = state.clone();
            c.at = *from;
        }
        for s in &self.steps[c.at..want] {
            apply(&mut c.state, &s.set, &s.del);
        }
        c.at = want;
        c.fresh = true;
        true
    }

    /// Ritningen som gällde vid tiden `t`, och dess nummer.
    pub fn topology_at(&self, t: u64) -> (usize, Arc<Topology>) {
        let i = self
            .topologies
            .partition_point(|(at, _)| *at <= t)
            .saturating_sub(1);
        match self.topologies.get(i) {
            Some((_, topo)) => (i, topo.clone()),
            None => (0, Arc::new(Topology::default())),
        }
    }

    /// Trafiken på ett gränssnitt mellan `from` och `to`, en punkt per steg om
    /// `step` millisekunder: (mottaget, skickat) i byte/s.
    pub fn traffic(&self, node: &str, iface: &str, from: u64, to: u64, step: u64) -> (Vec<f32>, Vec<f32>) {
        let v = self.rates.get(&key(&["rate", node, iface]));
        let mut out = (Vec::new(), Vec::new());
        let mut t = from;
        while t <= to {
            let (rx, tx) = v
                .and_then(|v| v.get(v.partition_point(|x| x.0 <= t).checked_sub(1)?))
                .map_or((0, 0), |x| (x.1, x.2));
            out.0.push(rx as f32);
            out.1.push(tx as f32);
            t += step.max(1);
        }
        out
    }

    /// Nästa händelse efter `t`.
    pub fn next_event(&self, t: u64) -> Option<u64> {
        self.events.iter().map(|e| e.t).find(|x| *x > t)
    }

    /// Händelsen närmast före `t`.
    pub fn previous_event(&self, t: u64) -> Option<u64> {
        self.events.iter().rev().map(|e| e.t).find(|x| *x < t)
    }

    /// Den senaste tidpunkten till och med `t` då något hände, med det som
    /// hände då.
    pub fn latest_events(&self, t: u64) -> (u64, &[Event]) {
        let end = self.events.partition_point(|e| e.t <= t);
        let Some(last) = end.checked_sub(1).map(|i| self.events[i].t) else {
            return (0, &[]);
        };
        let start = self.events.partition_point(|e| e.t < last);
        (last, &self.events[start..end])
    }

    /// Skillnaden i nätets läge mellan två tidpunkter, som ögonblicksbilderna
    /// jämför, plus grannskapen.
    pub fn diff(&self, a: u64, b: u64) -> Diff {
        let (x, y) = (self.state_at(a), self.state_at(b));
        let snap = |s: &State, t: u64| Snapshot {
            version: snapshot::VERSION,
            name: clock(t),
            time: self.header.start + t / 1000,
            topology: (*self.topology_at(t).1).clone(),
            live: Some(net_state(s)),
        };
        let mut d = snapshot::compare(&snap(&x, a), &snap(&y, b));
        let names: BTreeSet<String> = devices(&x).into_iter().chain(devices(&y)).collect();
        for n in names {
            let map = |s: &State| -> BTreeMap<(String, String), (bool, String)> {
                peers_of(s, &n)
                    .into_iter()
                    .map(|(p, w, up, st)| ((p, w), (up, st)))
                    .collect()
            };
            let (old, new) = (map(&x), map(&y));
            let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
            for k in keys {
                let (p, w) = k;
                let line = match (old.get(k), new.get(k)) {
                    (Some(_), None) => format!("{p}-grannen {w} borta"),
                    (None, Some((_, s))) => format!("{p}-grannen {w} ny ({s})"),
                    (Some((u1, s1)), Some((u2, s2))) if u1 != u2 => {
                        format!("{p}-grannen {w}: {s1} blev {s2}")
                    }
                    _ => continue,
                };
                d.devices.entry(n.clone()).or_default().push(line);
            }
        }
        d
    }
}

/// Det som `natlabb inspelning visa` och AI:n får om en inspelning.
#[derive(Serialize)]
pub struct View {
    pub start: String,
    /// Längden i sekunder.
    pub seconds: f64,
    pub events: Vec<Event>,
    /// Vid den valda tiden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<At>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Serialize)]
pub struct At {
    pub seconds: f64,
    /// Tidpunkten som skillnaden räknas från: strax före den senaste händelsen.
    pub since: f64,
    pub changes: Vec<String>,
    /// Enhetens namn till dess läge.
    pub devices: BTreeMap<String, Device>,
}

#[derive(Serialize)]
pub struct Device {
    pub down: bool,
    pub interfaces: BTreeMap<String, String>,
    pub routes: Vec<String>,
    pub neighbors: Vec<String>,
}

impl View {
    pub fn text(&self) -> String {
        let mut out = format!(
            "Inspelningen från {} är {} lång, {} händelser.\n",
            self.start,
            clock((self.seconds * 1000.0) as u64),
            self.events.len()
        );
        if let Some(p) = &self.problem {
            out.push_str(&format!("{p}\n"));
        }
        for e in &self.events {
            out.push_str(&format!("{}  {}\n", clock(e.t), e.text));
        }
        if let Some(at) = &self.at {
            out.push_str(&format!(
                "Skillnaden vid {} mot {}:\n",
                clock((at.seconds * 1000.0) as u64),
                clock((at.since * 1000.0) as u64)
            ));
            if at.changes.is_empty() {
                out.push_str("Inga skillnader.\n");
            }
            for c in &at.changes {
                out.push_str(&format!("  {c}\n"));
            }
        }
        out
    }
}

pub fn view(rec: &Recording, time: Option<u64>) -> View {
    let at = time.map(|t| {
        let t = t.min(rec.duration);
        let since = rec.latest_events(t).0.saturating_sub(1);
        let s = rec.state_at(t);
        let devices = devices(&s)
            .into_iter()
            .map(|n| {
                let interfaces = with_prefix(&s, &format!("if\t{n}\t"))
                    .map(|(k, v)| {
                        let i = k.rsplit('\t').next().unwrap_or_default().to_string();
                        (i, if v == "11" { "uppe" } else { "nere" }.to_string())
                    })
                    .collect();
                let device = Device {
                    down: device_down(&s, &n),
                    interfaces,
                    routes: super::routes(&s, &n)
                        .into_iter()
                        .map(|r| {
                            let via = if r.via.is_empty() {
                                String::new()
                            } else {
                                format!(" via {}", r.via)
                            };
                            format!("{}{via} dev {} ({})", r.dst, r.dev, r.source)
                        })
                        .collect(),
                    neighbors: peers_of(&s, &n)
                        .into_iter()
                        .map(|(p, w, _, st)| format!("{p} {w} {st}").trim_end().to_string())
                        .collect(),
                };
                (n, device)
            })
            .collect();
        At {
            seconds: t as f64 / 1000.0,
            since: since as f64 / 1000.0,
            changes: rec.diff(since, t).lines(),
            devices,
        }
    });
    View {
        start: crate::journal::fmt_time(rec.header.start),
        seconds: rec.duration as f64 / 1000.0,
        events: rec.events.clone(),
        at,
        problem: rec.problem.clone(),
    }
}

#[cfg(test)]
pub(super) fn size_of_checkpoints(r: &Recording) -> (usize, usize) {
    (
        r.checkpoints.iter().map(|c| c.1.len()).sum(),
        r.steps.iter().map(|s| s.set.len() + s.del.len()).sum(),
    )
}
