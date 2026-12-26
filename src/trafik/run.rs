//! Delar ut strömmarna till enheternas namnrymder, startar mottagarna och
//! generatorerna och räknar ihop deras svar till en [`Report`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::agent::{ClientConfig, Flow, Sample, ServerConfig, Tick};
use super::metrics::{mos_word, percentile};
use super::{
    CLIENT_COMMAND, Intensity, Kind, Profile, SECONDS_MAX, SECONDS_MIN, SERVER_COMMAND, Stream, Traffic,
    dns_port, stream_problem, web_port,
};
use crate::exec::Output;
use crate::model::{Node, NodeId, Topology};
use crate::speedtest::{Runner, addr_argv, num, parse_addrs, pick_addr};

/// Kör ett program med en rad på stdin och ger varje utrad till `line`, med
/// tidsgräns; `cancel` stoppar det. Hjälpprocessen i programmet,
/// [`run_lines_local`] på kommandoraden.
pub type LineRunner<'a> =
    dyn Fn(&[String], &str, Duration, &AtomicBool, &mut dyn FnMut(&str)) -> Output + Sync + 'a;

/// En [`LineRunner`] för kommandoraden och testerna (kräver root).
pub fn run_lines_local(
    argv: &[String],
    input: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    line: &mut dyn FnMut(&str),
) -> Output {
    use std::os::unix::process::CommandExt;
    let mut out = Output::default();
    let Some((prog, args)) = argv.split_first() else {
        return out;
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: prctl får anropas mellan fork och exec och rör inget minne.
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            out.stderr = format!("{prog}: {e}");
            return out;
        }
    };
    // Stdin hålls öppen så länge programmet ska köra.
    let mut stdin = child.stdin.take();
    if let Some(s) = &mut stdin {
        let _ = s.write_all(input.as_bytes()).and_then(|()| s.flush());
    }
    let (tx, rx) = channel();
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        for l in stdout
            .into_iter()
            .flat_map(|r| BufReader::new(r).lines().map_while(Result::ok))
        {
            let _ = tx.send(l);
        }
    });
    let stderr = child.stderr.take();
    let errors = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = stderr {
            let _ = std::io::Read::read_to_string(&mut r, &mut s);
        }
        s
    });
    let end = Instant::now() + timeout;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(l) => line(&l),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if cancel.load(Ordering::SeqCst) || Instant::now() > end {
            let _ = child.kill();
            break;
        }
    }
    out.code = child.wait().ok().and_then(|s| s.code());
    let _ = reader.join();
    out.stderr = errors.join().unwrap_or_default();
    out
}

/// En ströms resultat.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct StreamResult {
    pub name: String,
    pub kind: Kind,
    pub from: String,
    pub to: String,
    /// Önskad takt, eller taket för nedladdning och säkerhetskopia (kbit/s).
    pub wanted_kbit: u32,
    /// Uppmätt i snitt.
    pub kbit: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos: Option<f64>,
    /// Besvarade hämtningar, frågor eller paket.
    pub answered: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Senaste sekundens takt (kbit/s).
    pub now_kbit: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_kbit: Vec<f32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_rtt: Vec<f32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub profile: Profile,
    pub intensity: Intensity,
    /// Sekunder som har mätts.
    pub seconds: u32,
    pub streams: Vec<StreamResult>,
}

/// Kilobit per sekund i klartext.
pub fn rate(kbit: f64) -> String {
    if kbit >= 1000.0 {
        format!("{} Mbit/s", num(kbit / 1000.0))
    } else {
        format!("{kbit:.0} kbit/s")
    }
}

impl StreamResult {
    /// Sammanfattningen i klartext.
    pub fn line(&self) -> String {
        let mut s = format!(
            "{} ({} till {}): {}",
            self.name,
            self.from,
            self.to,
            rate(self.kbit)
        );
        if let Some(e) = &self.error
            && self.answered == 0
            && self.kbit == 0.0
        {
            s.push_str(&format!(", fel: {e}"));
            return s;
        }
        if let (Some(m), Some(p)) = (self.rtt_ms, self.rtt_p95_ms) {
            s.push_str(&format!(", svarstid {} ms (95 %: {} ms)", num(m), num(p)));
        }
        if let Some(l) = self.loss_percent {
            s.push_str(&format!(", {} % förlust", num(l)));
        }
        if let Some(j) = self.jitter_ms {
            s.push_str(&format!(", jitter {} ms", num(j)));
        }
        if let (Some(m), Some(r)) = (self.mos, self.r) {
            s.push_str(&format!(", MOS {} ({}), R {}", num(m), mos_word(m), num(r)));
        }
        s
    }
}

impl Report {
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![format!(
            "Trafik, profil {}, {} intensitet, {} s",
            self.profile.label(),
            self.intensity.label(),
            self.seconds
        )];
        v.extend(self.streams.iter().map(StreamResult::line));
        if self.streams.iter().any(|s| s.mos.is_some()) {
            v.push("MOS och R är en uppskattning med en förenklad E-modell.".into());
        }
        v
    }

    pub fn stream(&self, name: &str) -> Option<&StreamResult> {
        self.streams.iter().find(|s| s.name == name)
    }
}

/// Lägger ihop sekunderna. De första två räknas inte med när det finns fler än fyra.
fn summarise(r: &mut StreamResult, samples: &[Sample]) {
    let used = &samples[if samples.len() > 4 { 2 } else { 0 }..];
    let mean = |v: Vec<f64>| (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64);
    let all = |f: fn(&Sample) -> Option<f64>| used.iter().filter_map(f).collect::<Vec<_>>();
    r.kbit = mean(used.iter().map(|s| s.bytes as f64 * 8.0 / 1000.0).collect()).unwrap_or(0.0);
    r.rtt_ms = percentile(&all(|s| s.rtt_ms), 0.5);
    r.rtt_p95_ms = percentile(&all(|s| s.rtt_p95_ms), 0.95);
    let sent: u64 = used.iter().map(|s| u64::from(s.sent)).sum();
    let lost: u64 = used.iter().map(|s| u64::from(s.lost)).sum();
    r.loss_percent = (sent > 0).then_some(lost as f64 * 100.0 / sent as f64);
    r.answered = sent - lost;
    r.jitter_ms = mean(all(|s| s.jitter_ms));
    r.r = mean(all(|s| s.r));
    r.mos = mean(all(|s| s.mos));
    r.error = samples.last().and_then(|s| s.error.clone());
    r.now_kbit = samples.last().map_or(0.0, |s| s.bytes as f64 * 8.0 / 1000.0);
    r.history_kbit = samples
        .iter()
        .map(|s| (s.bytes as f64 * 8.0 / 1000.0) as f32)
        .collect();
    r.history_rtt = samples.iter().map(|s| s.rtt_ms.unwrap_or(0.0) as f32).collect();
}

/// Adresserna ur ritningen, för en enhet utan egen namnrymd (VM).
fn drawn_addrs(t: &Topology, n: &Node) -> Vec<(IpAddr, u8)> {
    t.links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .flat_map(|(ep, _)| &ep.iface.addrs)
        .filter_map(|a| {
            let (ip, len) = a.split_once('/')?;
            Some((ip.trim().parse().ok()?, len.trim().parse().ok()?))
        })
        .collect()
}

/// Namnet som frågas: den första posten i DNS-serverns första zon.
fn query_name(to: &Node) -> String {
    let zone = to.ns.services.iter().find_map(|s| s.zones.first());
    let name = match zone {
        Some(z) => match z.records.first() {
            Some(r) if r.name != "@" => format!("{}.{}", r.name, z.name),
            _ => z.name.clone(),
        },
        None => to.name.clone(),
    };
    name.chars().filter(char::is_ascii_graphic).collect()
}

fn flow(id: usize, t: &Topology, s: &Stream, addr: IpAddr, intensity: Intensity) -> Flow {
    let to = t.node(s.to);
    let service = to.and_then(web_port);
    let real = s.kind == Kind::Webb && (service.is_some() || to.is_some_and(|n| n.netns().is_none()));
    let port = match s.kind {
        Kind::Dns => to.and_then(dns_port).unwrap_or(53),
        Kind::Webb if real => service.unwrap_or(80),
        _ => s.listen_port(),
    };
    let (think_ms, per_second) = match intensity {
        Intensity::Lag => (2000, 2),
        Intensity::Normal => (800, 5),
        Intensity::Hog => (300, 10),
    };
    Flow {
        id: id as u32,
        kind: s.kind,
        addr,
        port,
        proto: s.protocol(),
        kbit: s.wanted_kbit(),
        dscp: s.marking(),
        size: if s.kind == Kind::Eget { s.size } else { 0 },
        think_ms: if s.kind == Kind::Webb { think_ms } else { 0 },
        per_second: if s.kind == Kind::Dns { per_second } else { 0 },
        query: match (s.kind, to) {
            (Kind::Dns, Some(n)) => query_name(n),
            _ => String::new(),
        },
        real,
    }
}

fn agent_argv(ns: &str, command: &str) -> Vec<String> {
    let mut a: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    a.push(crate::rstpd::exe());
    a.push(command.into());
    a
}

pub fn server_argv(ns: &str) -> Vec<String> {
    agent_argv(ns, SERVER_COMMAND)
}

pub fn client_argv(ns: &str) -> Vec<String> {
    agent_argv(ns, CLIENT_COMMAND)
}

/// Vem som ska köra vad.
struct Deal {
    /// Per källa: namnrymden och strömmarna.
    clients: BTreeMap<NodeId, (String, Vec<Flow>)>,
    /// Per mål: namnrymden och portarna.
    servers: BTreeMap<NodeId, (String, BTreeSet<(IpAddr, u16)>)>,
}

fn deal(
    run: &Runner,
    t: &Topology,
    traffic: &Traffic,
    results: &mut [StreamResult],
    cancel: &AtomicBool,
) -> Deal {
    let mut cache: BTreeMap<String, Option<Vec<(IpAddr, u8)>>> = BTreeMap::new();
    let mut read = |ns: &str| {
        cache
            .entry(ns.to_string())
            .or_insert_with(|| {
                let out = run(&addr_argv(ns), Duration::from_secs(20), cancel);
                out.ok().then(|| parse_addrs(&out.stdout))
            })
            .clone()
    };
    let mut d = Deal {
        clients: BTreeMap::new(),
        servers: BTreeMap::new(),
    };
    let enabled = traffic.streams.iter().filter(|s| s.enabled);
    for (i, (s, r)) in enabled.zip(results.iter_mut()).enumerate() {
        if let Some(p) = stream_problem(t, s) {
            r.error = Some(p);
            continue;
        }
        let (Some(from), Some(to)) = (t.node(s.from), t.node(s.to)) else {
            continue;
        };
        let Some(from_ns) = from.netns() else { continue };
        let Some(from_addrs) = read(from_ns) else {
            r.error = Some(format!(
                "kunde inte läsa adresserna i {}. Är nätet byggt?",
                from.name
            ));
            continue;
        };
        let to_addrs = match to.netns() {
            Some(ns) => match read(ns) {
                Some(a) => a,
                None => {
                    r.error = Some(format!(
                        "kunde inte läsa adresserna i {}. Är nätet byggt?",
                        to.name
                    ));
                    continue;
                }
            },
            None => drawn_addrs(t, to),
        };
        let Some(addr) = pick_addr(&from_addrs, &to_addrs) else {
            r.error = Some(format!("{} har ingen adress som {} kan nå", to.name, from.name));
            continue;
        };
        let f = flow(i, t, s, addr, traffic.intensity);
        let own_server = !(f.kind == Kind::Dns || (f.kind == Kind::Webb && f.real));
        if own_server && let Some(ns) = to.netns() {
            d.servers
                .entry(to.id)
                .or_insert_with(|| (ns.to_string(), BTreeSet::new()))
                .1
                .insert((addr, f.port));
        }
        d.clients
            .entry(from.id)
            .or_insert_with(|| (from_ns.to_string(), Vec::new()))
            .1
            .push(f);
    }
    d
}

enum Event {
    Tick(Tick),
    /// En process är slut: vilka strömmar den hade och vad den sa på stderr.
    Ended(Vec<usize>, Option<String>),
}

/// Sätter flaggan när den släpps, så att allt stoppas vad som än händer.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn short(s: &str) -> String {
    let t: String = s.trim().chars().take(300).collect();
    if t.is_empty() {
        "processen slutade utan besked".into()
    } else {
        t
    }
}

/// Kör de påslagna strömmarna i `seconds` sekunder i det byggda nätet `t`.
/// `update` får läget efter varje sekund. Avbryts den returneras det som hunnit
/// mätas.
#[allow(clippy::too_many_arguments)]
pub fn run(
    run_cmd: &Runner,
    run_lines: &LineRunner,
    t: &Topology,
    traffic: &Traffic,
    seconds: u32,
    cancel: &AtomicBool,
    update: &mut dyn FnMut(&Report),
) -> Result<Report, String> {
    if !(SECONDS_MIN..=SECONDS_MAX).contains(&seconds) {
        return Err(format!(
            "Tiden ska vara {SECONDS_MIN} till {SECONDS_MAX} sekunder."
        ));
    }
    let mut checked = t.clone();
    checked.traffic = traffic.clone();
    let streams: Vec<&Stream> = traffic.streams.iter().filter(|s| s.enabled).collect();
    if streams.is_empty() {
        return Err("Det finns inga påslagna strömmar. Välj en profil eller lägg till en ström.".into());
    }
    // Gränserna gäller hela uppsättningen och bryts aldrig.
    if let Some(p) = super::problems(&checked).into_iter().find(|p| {
        !streams
            .iter()
            .any(|s| p.starts_with(&format!("Trafik, {}:", s.name)))
    }) {
        return Err(p);
    }
    let name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
    let mut report = Report {
        profile: traffic.profile,
        intensity: traffic.intensity,
        seconds: 0,
        streams: streams
            .iter()
            .map(|s| StreamResult {
                name: s.name.clone(),
                kind: s.kind,
                from: name(s.from),
                to: name(s.to),
                wanted_kbit: s.wanted_kbit(),
                ..StreamResult::default()
            })
            .collect(),
    };
    let d = deal(run_cmd, t, traffic, &mut report.streams, cancel);
    if d.clients.is_empty() {
        return Err(report
            .streams
            .iter()
            .filter_map(|s| Some(format!("{}: {}", s.name, s.error.as_ref()?)))
            .collect::<Vec<_>>()
            .join("\n"));
    }

    let mut samples: Vec<Vec<Sample>> = vec![Vec::new(); report.streams.len()];
    let stop_servers = AtomicBool::new(false);
    let stop_clients = AtomicBool::new(false);
    let limit = Duration::from_secs(u64::from(seconds) + 40);
    std::thread::scope(|scope| {
        let _a = StopOnDrop(&stop_servers);
        let _b = StopOnDrop(&stop_clients);
        // Mottagarna först, och vänta tills de lyssnar.
        let mut waiting = Vec::new();
        for (node, (ns, listen)) in &d.servers {
            let c = ServerConfig {
                seconds: seconds + 30,
                listen: listen.iter().copied().collect(),
            };
            let input = format!("{}\n", serde_json::to_string(&c).unwrap_or_default());
            let (tx, rx) = channel();
            let (argv, stop) = (server_argv(ns), &stop_servers);
            scope.spawn(move || {
                let out = run_lines(&argv, &input, limit + Duration::from_secs(20), stop, &mut |l| {
                    if l.contains("\"ready\"") {
                        let _ = tx.send(Ok(()));
                    }
                });
                let _ = tx.send(Err(short(&out.stderr)));
            });
            waiting.push((*node, rx));
        }
        let mut failed: BTreeMap<NodeId, String> = BTreeMap::new();
        for (node, rx) in &waiting {
            let end = Instant::now() + Duration::from_secs(20);
            let ready = loop {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(r) => break r,
                    Err(_) if cancel.load(Ordering::SeqCst) => break Err("avbrutet".into()),
                    Err(RecvTimeoutError::Timeout) if Instant::now() < end => {}
                    Err(_) => break Err("mottagaren startade inte".into()),
                }
            };
            if let Err(e) = ready {
                failed.insert(*node, e);
            }
        }

        let (tx, rx) = channel();
        let mut running = 0;
        for (ns, flows) in d.clients.values() {
            let mut keep = Vec::new();
            for f in flows {
                let i = f.id as usize;
                let own = !(f.kind == Kind::Dns || (f.kind == Kind::Webb && f.real));
                match failed.get(&streams[i].to).filter(|_| own) {
                    Some(e) => report.streams[i].error = Some(format!("mottagaren: {e}")),
                    None => keep.push(f.clone()),
                }
            }
            if keep.is_empty() || cancel.load(Ordering::SeqCst) {
                continue;
            }
            let ids: Vec<usize> = keep.iter().map(|f| f.id as usize).collect();
            let c = ClientConfig { seconds, flows: keep };
            let input = format!("{}\n", serde_json::to_string(&c).unwrap_or_default());
            let (argv, stop, tx) = (client_argv(ns), &stop_clients, tx.clone());
            running += 1;
            scope.spawn(move || {
                let mut got = false;
                let out = run_lines(&argv, &input, limit, stop, &mut |l| {
                    if let Ok(tick) = serde_json::from_str::<Tick>(l) {
                        got = true;
                        let _ = tx.send(Event::Tick(tick));
                    }
                });
                let error = (!got && !stop.load(Ordering::SeqCst)).then(|| short(&out.stderr));
                let _ = tx.send(Event::Ended(ids, error));
            });
        }
        drop(tx);
        while running > 0 {
            if cancel.load(Ordering::SeqCst) {
                stop_clients.store(true, Ordering::SeqCst);
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Tick(tick)) => {
                    for s in tick.samples {
                        let i = s.id as usize;
                        if let (Some(all), Some(r)) = (samples.get_mut(i), report.streams.get_mut(i)) {
                            all.push(s);
                            summarise(r, all);
                            report.seconds = report.seconds.max(all.len() as u32);
                        }
                    }
                    update(&report);
                }
                Ok(Event::Ended(ids, error)) => {
                    running -= 1;
                    if let Some(e) = error {
                        for i in ids {
                            report.streams[i].error = Some(e.clone());
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    Ok(report)
}
