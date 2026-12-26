//! Hastighetstest mellan två enheter med `iperf3`.
//!
//! Målets namnrymd får en engångsserver (`iperf3 -s -1`) på en fast hög port,
//! bunden till målets labbadress. Källans namnrymd kör klienten och samtidigt
//! en ping åt samma håll, så att fördröjningen med och utan last går att
//! jämföra. Servern stoppas alltid, också när testet avbryts.
//!
//! Kommandona byggs bara här av kontrollerade delar (nodens namnrymd och en
//! tolkad adress). Körningen sker genom en [`Runner`]: hjälpprocessen i
//! programmet, [`run_local`] på kommandoraden.

use std::io::Read;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::exec::Output;
use crate::model::{LinkId, NodeId, Topology};

/// Serverns port. Hög och ovanlig, så att labbets egna tjänster inte har den.
pub const PORT: u16 = 47011;
pub const STREAMS_MAX: u32 = 16;
pub const SECONDS_MIN: u32 = 3;
pub const SECONDS_MAX: u32 = 60;
/// Högsta målhastighet för UDP (kbit/s).
pub const UDP_KBIT_MAX: u32 = 10_000_000;
/// Serverns egen gräns: den avslutar sig om ingen ansluter.
const IDLE_SECONDS: u32 = 30;

/// Vilket håll datat skickas.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Från källan till målet.
    #[default]
    Forward,
    /// Från målet till källan.
    Reverse,
    /// Båda, en i taget.
    Both,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Forward => "framåt",
            Direction::Reverse => "bakåt",
            Direction::Both => "båda hållen",
        }
    }
}

fn default_streams() -> u32 {
    1
}
fn default_seconds() -> u32 {
    10
}
fn default_udp() -> u32 {
    10_000
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub direction: Direction,
    #[serde(default = "default_streams")]
    pub streams: u32,
    #[serde(default = "default_seconds")]
    pub seconds: u32,
    /// Målhastighet för UDP, sammanlagt för alla strömmar.
    #[serde(default = "default_udp")]
    pub udp_kbit: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            udp: false,
            direction: Direction::Forward,
            streams: default_streams(),
            seconds: default_seconds(),
            udp_kbit: default_udp(),
        }
    }
}

impl Options {
    pub fn check(&self) -> Result<(), String> {
        if !(1..=STREAMS_MAX).contains(&self.streams) {
            return Err(format!("Antalet strömmar ska vara 1 till {STREAMS_MAX}."));
        }
        if !(SECONDS_MIN..=SECONDS_MAX).contains(&self.seconds) {
            return Err(format!(
                "Tiden ska vara {SECONDS_MIN} till {SECONDS_MAX} sekunder."
            ));
        }
        if self.udp && !(self.streams..=UDP_KBIT_MAX).contains(&self.udp_kbit) {
            return Err("Målhastigheten för UDP ska vara mellan 0,001 och 10000 Mbit/s.".into());
        }
        Ok(())
    }
}

fn in_ns(ns: &str, rest: &[&str]) -> Vec<String> {
    ["ip", "netns", "exec", ns]
        .iter()
        .chain(rest)
        .map(|s| s.to_string())
        .collect()
}

/// Engångsservern i målets namnrymd.
pub fn server_argv(ns: &str, addr: IpAddr) -> Vec<String> {
    let (port, idle, addr) = (PORT.to_string(), IDLE_SECONDS.to_string(), addr.to_string());
    in_ns(
        ns,
        &[
            "iperf3",
            "-s",
            "-1",
            "-B",
            &addr,
            "-p",
            &port,
            "--idle-timeout",
            &idle,
        ],
    )
}

/// Klienten i källans namnrymd. `reverse`: målet skickar.
pub fn client_argv(ns: &str, addr: IpAddr, o: &Options, reverse: bool) -> Vec<String> {
    let (port, addr) = (PORT.to_string(), addr.to_string());
    let (secs, streams) = (o.seconds.to_string(), o.streams.to_string());
    let mut a = in_ns(
        ns,
        &[
            "iperf3",
            "-c",
            &addr,
            "-p",
            &port,
            "-J",
            "--get-server-output",
            "--connect-timeout",
            "5000",
            "-i",
            "1",
            "-t",
            &secs,
            "-P",
            &streams,
        ],
    );
    if o.udp {
        // `-b` gäller varje ström.
        a.extend(["-u".into(), "-b".into(), format!("{}K", o.udp_kbit / o.streams)]);
    }
    if reverse {
        a.push("-R".into());
    }
    a
}

/// Ping utan last: fem svar.
pub fn idle_ping_argv(ns: &str, addr: IpAddr) -> Vec<String> {
    in_ns(
        ns,
        &["ping", "-n", "-c", "5", "-i", "0.2", "-W", "2", &addr.to_string()],
    )
}

/// Ping under hela testet.
pub fn load_ping_argv(ns: &str, addr: IpAddr, seconds: u32) -> Vec<String> {
    let secs = seconds.to_string();
    in_ns(ns, &["ping", "-n", "-i", "0.2", "-w", &secs, &addr.to_string()])
}

/// Lyssnar något på porten i namnrymden?
pub fn listen_argv(ns: &str) -> Vec<String> {
    in_ns(ns, &["ss", "-Hltn", "sport", "=", &format!(":{PORT}")])
}

pub(crate) fn addr_argv(ns: &str) -> Vec<String> {
    in_ns(ns, &["ip", "-j", "addr", "show"])
}

/// Fördröjningen enligt ping.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Ping {
    pub avg_ms: f64,
    pub max_ms: f64,
    pub loss_percent: f64,
}

/// Sammanfattningen ur pings utdata. `None` om inget svar kom.
pub fn parse_ping(text: &str) -> Option<Ping> {
    let loss = text
        .lines()
        .find(|l| l.contains("packet loss"))?
        .split(',')
        .find(|p| p.contains("packet loss"))?
        .trim()
        .split('%')
        .next()?
        .trim()
        .parse()
        .ok()?;
    let rtt = text.lines().find(|l| l.contains("min/avg/max"))?;
    let mut v = rtt.split('=').nth(1)?.trim().split('/');
    let _min = v.next()?;
    Some(Ping {
        avg_ms: v.next()?.trim().parse().ok()?,
        max_ms: v.next()?.trim().parse().ok()?,
        loss_percent: loss,
    })
}

/// En körning åt ett håll.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Run {
    pub reverse: bool,
    /// Mottagen bandbredd per sekund, Mbit/s.
    pub intervals: Vec<f64>,
    /// Mottagen bandbredd i snitt, Mbit/s.
    pub mbit: f64,
    /// Omsändningar (TCP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retransmits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded: Option<Ping>,
}

fn intervals(v: &Value) -> Vec<f64> {
    v.get("intervals")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                // En kort sista rest räknas inte: den ger ett missvisande värde.
                .filter(|i| i["sum"]["seconds"].as_f64().is_none_or(|s| s >= 0.5))
                .filter_map(|i| i["sum"]["bits_per_second"].as_f64())
                .map(|b| b / 1e6)
                .collect()
        })
        .unwrap_or_default()
}

/// Läser klientens `-J`-utdata. Serverns mått (`--get-server-output`) används
/// framåt, så att grafen visar det som kom fram och inte det som skickades.
pub fn parse_client(json: &str, udp: bool, reverse: bool) -> Result<Run, String> {
    let v: Value = serde_json::from_str(json.trim())
        .map_err(|_| format!("iperf3 gav inget begripligt svar: {}", short(json)))?;
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(e.to_string());
    }
    let end = &v["end"];
    let server = &v["server_output_json"];
    let mut iv = if reverse { Vec::new() } else { intervals(server) };
    if iv.is_empty() {
        iv = intervals(&v);
    }
    let bps = |x: &Value| x["bits_per_second"].as_f64().filter(|b| *b > 0.0);
    let mut run = Run {
        reverse,
        intervals: iv,
        ..Run::default()
    };
    let mbit = if udp {
        let sum = &end["sum"];
        run.jitter_ms = sum["jitter_ms"].as_f64();
        run.loss_percent = sum["lost_percent"].as_f64();
        bps(&end["sum_received"]).or_else(|| {
            let lost = run.loss_percent.unwrap_or(0.0).clamp(0.0, 100.0);
            sum["bits_per_second"]
                .as_f64()
                .map(|b| b * (100.0 - lost) / 100.0)
        })
    } else {
        run.retransmits = end["sum_sent"]["retransmits"].as_u64();
        bps(&end["sum_received"])
    };
    run.mbit = mbit.ok_or("iperf3 mätte ingenting")? / 1e6;
    Ok(run)
}

fn short(s: &str) -> String {
    let t: String = s.trim().chars().take(300).collect();
    if t.is_empty() { "(tomt)".into() } else { t }
}

/// Resultatet av ett test.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Report {
    pub from: String,
    pub to: String,
    pub address: String,
    pub options: Options,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle: Option<Ping>,
    pub runs: Vec<Run>,
    /// Smalaste kabelgränsen på vägen enligt ritningen (kbit/s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_kbit: Option<u32>,
    /// Kabeln med gränsen, t.ex. `r1 - sw1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_cable: Option<String>,
}

/// Svensk talform: `12,3`.
pub fn num(v: f64) -> String {
    let s = if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else if v.abs() >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    };
    s.replace('.', ",")
}

impl Report {
    /// Sammanfattningen i klartext.
    pub fn lines(&self) -> Vec<String> {
        let o = &self.options;
        let mut v = vec![format!(
            "{} till {} ({}), {}, {} {}, {} s",
            self.from,
            self.to,
            self.address,
            if o.udp {
                format!("UDP {} Mbit/s", num(f64::from(o.udp_kbit) / 1000.0))
            } else {
                "TCP".into()
            },
            o.streams,
            if o.streams == 1 { "ström" } else { "strömmar" },
            o.seconds
        )];
        for r in &self.runs {
            let mut s = format!(
                "{}: {} Mbit/s i snitt",
                if r.reverse { "Bakåt" } else { "Framåt" },
                num(r.mbit)
            );
            if let Some(x) = r.retransmits {
                s.push_str(&format!(", {x} omsändningar"));
            }
            if let Some(x) = r.jitter_ms {
                s.push_str(&format!(", jitter {} ms", num(x)));
            }
            if let Some(x) = r.loss_percent {
                s.push_str(&format!(", {} % förlust", num(x)));
            }
            v.push(s);
        }
        match &self.idle {
            Some(p) => v.push(format!("Fördröjning utan last: {} ms", num(p.avg_ms))),
            None => v.push("Fördröjning utan last: inget svar på ping".into()),
        }
        for r in &self.runs {
            let side = if r.reverse { "bakåt" } else { "framåt" };
            match &r.loaded {
                Some(p) => v.push(format!(
                    "Fördröjning under last ({side}): {} ms (högst {} ms, {} % tappade ping)",
                    num(p.avg_ms),
                    num(p.max_ms),
                    num(p.loss_percent)
                )),
                None => v.push(format!("Fördröjning under last ({side}): inget svar på ping")),
            }
        }
        match (self.limit_kbit, &self.limit_cable) {
            (Some(k), Some(c)) => v.push(format!(
                "Smalaste kabeln enligt ritningen: {c}, {} Mbit/s",
                num(f64::from(k) / 1000.0)
            )),
            _ => v.push("Ritningen har ingen bandbreddsgräns på vägen.".into()),
        }
        v
    }
}

/// Smalaste bandbreddsgränsen bland kablarna `links`.
fn narrowest(t: &Topology, links: &[LinkId]) -> Option<(u32, String)> {
    let loops = crate::stp::unprotected_loops(t);
    let name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str());
    links
        .iter()
        .filter_map(|&id| {
            let rate = crate::stp::effective_netem(t, &loops, id)?.rate_kbit;
            let l = t.link(id)?;
            (rate > 0).then(|| (rate, format!("{} - {}", name(l.a.node), name(l.b.node))))
        })
        .min_by_key(|(r, _)| *r)
}

/// Kablarna mellan två enheter: vägen som spårningen hittar, annars den
/// kortaste vägen i ritningen.
fn path_links(t: &Topology, from: NodeId, to: NodeId, addr: IpAddr) -> Vec<LinkId> {
    if let Ok(tr) = crate::pathtrace::trace(t, from, &addr.to_string(), None)
        && tr.outcome == crate::pathtrace::Outcome::Reached
    {
        let v: Vec<LinkId> = tr.hops.iter().flat_map(|h| h.links.clone()).collect();
        if !v.is_empty() {
            return v;
        }
    }
    let mut prev = std::collections::HashMap::new();
    let mut queue = std::collections::VecDeque::from([from]);
    while let Some(n) = queue.pop_front() {
        if n == to {
            break;
        }
        for l in t.links_of(n) {
            let o = l.other(n);
            if o != from && !prev.contains_key(&o) {
                prev.insert(o, (n, l.id));
                queue.push_back(o);
            }
        }
    }
    let mut out = Vec::new();
    let mut at = to;
    while let Some(&(p, l)) = prev.get(&at) {
        out.push(l);
        at = p;
    }
    out
}

/// Adresserna (med prefixlängd) på gränssnitten utom loopback, IPv4 först.
pub(crate) fn parse_addrs(json: &str) -> Vec<(IpAddr, u8)> {
    let v: Value = serde_json::from_str(json).unwrap_or_default();
    let mut out: Vec<(IpAddr, u8)> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["ifname"] != "lo")
        .flat_map(|l| l["addr_info"].as_array().cloned().unwrap_or_default())
        .filter(|a| a["scope"] == "global" && a["tentative"] != true)
        .filter_map(|a| {
            Some((
                a["local"].as_str()?.parse().ok()?,
                u8::try_from(a["prefixlen"].as_u64()?).ok()?,
            ))
        })
        .collect();
    out.sort_by_key(|(ip, _)| !ip.is_ipv4());
    out
}

fn same_net(a: IpAddr, b: IpAddr, len: u8) -> bool {
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(x) => u128::from(u32::from(x)) << 96,
        IpAddr::V6(x) => u128::from(x),
    };
    a.is_ipv4() == b.is_ipv4() && (len == 0 || (bits(a) ^ bits(b)) >> (128 - u32::from(len.min(128))) == 0)
}

/// Målets adress: helst i samma nät som någon av källans, annars den första.
pub(crate) fn pick_addr(from: &[(IpAddr, u8)], to: &[(IpAddr, u8)]) -> Option<IpAddr> {
    to.iter()
        .find(|(ip, len)| from.iter().any(|(f, _)| same_net(*ip, *f, *len)))
        .or_else(|| {
            to.iter()
                .find(|(ip, _)| from.iter().any(|(f, _)| f.is_ipv4() == ip.is_ipv4()))
        })
        .map(|(ip, _)| *ip)
}

/// Kör ett kommando med tidsgräns; `cancel` stoppar det i förtid.
pub type Runner<'a> = dyn Fn(&[String], Duration, &AtomicBool) -> Output + Sync + 'a;

/// En [`Runner`] för kommandoraden och testerna (kräver root). Barnet dödas
/// också om den här processen försvinner.
pub fn run_local(argv: &[String], timeout: Duration, cancel: &AtomicBool) -> Output {
    use std::os::unix::process::CommandExt;
    let mut out = Output::default();
    let Some((prog, args)) = argv.split_first() else {
        return out;
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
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
    let read = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut r) = r {
                let _ = r.read_to_string(&mut s);
            }
            s
        })
    };
    let o = read(child.stdout.take().map(|r| Box::new(r) as _));
    let e = read(child.stderr.take().map(|r| Box::new(r) as _));
    let end = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                out.code = s.code();
                break;
            }
            Ok(None) if !cancel.load(Ordering::SeqCst) && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(30));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    out.stdout = o.join().unwrap_or_default();
    out.stderr = e.join().unwrap_or_default();
    out
}

/// Sätter flaggan när den släpps, så att servern stoppas vad som än händer.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

const CANCELLED: &str = "Testet avbröts.";

/// Gör hela testet mellan enheterna `from` och `to` i det byggda nätet `t`.
/// `progress` får en rad om vad som händer just nu.
pub fn test(
    run: &Runner,
    t: &Topology,
    from: &str,
    to: &str,
    o: &Options,
    cancel: &AtomicBool,
    progress: &dyn Fn(&str),
) -> Result<Report, String> {
    o.check()?;
    let node = |name: &str| {
        let n = t
            .nodes
            .iter()
            .find(|n| n.name == name)
            .ok_or_else(|| format!("Det finns ingen enhet som heter {name}."))?;
        match n.netns() {
            Some(ns) => Ok((n.id, ns.to_string())),
            None => Err(format!(
                "Det går inte att mäta från eller till {name} ({}): välj en dator, router, värd eller tjänst.",
                n.kind.label()
            )),
        }
    };
    let (from_id, from_ns) = node(from)?;
    let (to_id, to_ns) = node(to)?;
    if from_id == to_id {
        return Err("Välj två olika enheter.".into());
    }
    let short_time = Duration::from_secs(20);
    let addrs = |ns: &str, name: &str| {
        let out = run(&addr_argv(ns), short_time, cancel);
        if !out.ok() {
            return Err(format!(
                "Kunde inte läsa adresserna i {name}. Är nätet byggt? {}",
                short(&out.stderr)
            ));
        }
        Ok(parse_addrs(&out.stdout))
    };
    let from_addrs = addrs(&from_ns, from)?;
    let to_addrs = addrs(&to_ns, to)?;
    let addr = pick_addr(&from_addrs, &to_addrs)
        .ok_or_else(|| format!("{to} har ingen adress som {from} kan nå. Ge båda en adress."))?;

    progress("Mäter fördröjningen utan last");
    let idle = parse_ping(&run(&idle_ping_argv(&from_ns, addr), short_time, cancel).stdout);

    let directions: &[bool] = match o.direction {
        Direction::Forward => &[false],
        Direction::Reverse => &[true],
        Direction::Both => &[false, true],
    };
    let mut runs = Vec::new();
    for &reverse in directions {
        if cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED.into());
        }
        progress(&format!(
            "Mäter {} i {} s",
            if reverse { "bakåt" } else { "framåt" },
            o.seconds
        ));
        let one = Pair {
            from,
            to,
            from_ns: &from_ns,
            to_ns: &to_ns,
            addr,
        };
        let mut r = one.run(run, o, reverse, cancel, idle.is_some())?;
        if o.udp && r.mbit <= 0.0005 {
            return Err(format!(
                "Inga UDP-paket kom fram. {}",
                blocked_hint(&one, true, idle.is_some())
            ));
        }
        r.reverse = reverse;
        runs.push(r);
    }
    let limit = narrowest(t, &path_links(t, from_id, to_id, addr));
    Ok(Report {
        from: from.into(),
        to: to.into(),
        address: addr.to_string(),
        options: *o,
        idle,
        runs,
        limit_kbit: limit.as_ref().map(|l| l.0),
        limit_cable: limit.map(|l| l.1),
    })
}

struct Pair<'a> {
    from: &'a str,
    to: &'a str,
    from_ns: &'a str,
    to_ns: &'a str,
    addr: IpAddr,
}

fn blocked_hint(p: &Pair, udp: bool, pingable: bool) -> String {
    format!(
        "iperf3 lyssnar på {} i {}. {} Kontrollera att en brandvägg i ritningen inte stoppar TCP-port {PORT}{}. Nätlabb öppnar inte brandväggen.",
        p.addr,
        p.to,
        if pingable {
            format!("{} kan pinga dit, så porten stoppas troligen på vägen.", p.from)
        } else {
            format!(
                "{} kan inte pinga dit heller: kontrollera adresser och rutter.",
                p.from
            )
        },
        if udp {
            format!(" eller UDP-port {PORT}")
        } else {
            String::new()
        }
    )
}

impl Pair<'_> {
    fn run(
        &self,
        run: &Runner,
        o: &Options,
        reverse: bool,
        cancel: &AtomicBool,
        pingable: bool,
    ) -> Result<Run, String> {
        let short_time = Duration::from_secs(20);
        let listening = || {
            !run(&listen_argv(self.to_ns), short_time, cancel)
                .stdout
                .trim()
                .is_empty()
        };
        if listening() {
            return Err(format!(
                "Något lyssnar redan på port {PORT} i {}. Pågår ett annat hastighetstest?",
                self.to
            ));
        }
        let stop = AtomicBool::new(false);
        let server_time = Duration::from_secs(u64::from(o.seconds) + 90);
        std::thread::scope(|s| {
            let _stop = StopOnDrop(&stop);
            let server = s.spawn(|| run(&server_argv(self.to_ns, self.addr), server_time, &stop));
            let end = Instant::now() + Duration::from_secs(15);
            while !listening() {
                if cancel.load(Ordering::SeqCst) {
                    return Err(CANCELLED.to_string());
                }
                if server.is_finished() || Instant::now() > end {
                    stop.store(true, Ordering::SeqCst);
                    let text = server
                        .join()
                        .map(|o| format!("{}{}", o.stdout, o.stderr))
                        .unwrap_or_default();
                    return Err(format!(
                        "iperf3-servern startade inte i {}: {}",
                        self.to,
                        short(&text)
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let ping = s.spawn(|| {
                run(
                    &load_ping_argv(self.from_ns, self.addr, o.seconds),
                    Duration::from_secs(u64::from(o.seconds) + 20),
                    cancel,
                )
            });
            let client = run(
                &client_argv(self.from_ns, self.addr, o, reverse),
                Duration::from_secs(u64::from(o.seconds) + 45),
                cancel,
            );
            let loaded = ping.join().ok().and_then(|o| parse_ping(&o.stdout));
            if cancel.load(Ordering::SeqCst) {
                return Err(CANCELLED.to_string());
            }
            if client.stdout.trim().is_empty() {
                return Err(format!(
                    "iperf3 blev inte klar. {} {}",
                    short(&client.stderr),
                    blocked_hint(self, o.udp, pingable)
                ));
            }
            match parse_client(&client.stdout, o.udp, reverse) {
                Ok(mut r) => {
                    r.loaded = loaded;
                    Ok(r)
                }
                Err(e) => Err(format!(
                    "iperf3 från {} misslyckades: {e}. {}",
                    self.from,
                    blocked_hint(self, o.udp, pingable)
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(v: &[String]) -> String {
        v.join(" ")
    }

    #[test]
    fn argv_passes_allow() {
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(
            words(&server_argv("b", ip)),
            "ip netns exec b iperf3 -s -1 -B 10.0.0.2 -p 47011 --idle-timeout 30"
        );
        let mut o = Options {
            udp: true,
            streams: 4,
            udp_kbit: 20_000,
            seconds: 5,
            ..Options::default()
        };
        assert_eq!(
            words(&client_argv("a", ip, &o, true)),
            "ip netns exec a iperf3 -c 10.0.0.2 -p 47011 -J --get-server-output --connect-timeout 5000 -i 1 -t 5 -P 4 -u -b 5000K -R"
        );
        for udp in [false, true] {
            for reverse in [false, true] {
                o.udp = udp;
                crate::allow::check(&client_argv("a", ip, &o, reverse)).unwrap();
            }
        }
        for argv in [
            server_argv("b", ip),
            idle_ping_argv("a", ip),
            load_ping_argv("a", ip, 5),
            listen_argv("b"),
            addr_argv("a"),
        ] {
            crate::allow::check(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        }
    }

    #[test]
    fn options_limits() {
        let mut o = Options::default();
        o.check().unwrap();
        o.streams = 17;
        assert!(o.check().is_err());
        o.streams = 1;
        o.seconds = 2;
        assert!(o.check().is_err());
    }

    #[test]
    fn parses_ping() {
        let t = "PING x\n\n--- x ping statistics ---\n25 packets transmitted, 24 received, 4% packet loss, time 4900ms\nrtt min/avg/max/mdev = 0.040/1.500/3.250/0.010 ms, pipe 2\n";
        assert_eq!(
            parse_ping(t),
            Some(Ping {
                avg_ms: 1.5,
                max_ms: 3.25,
                loss_percent: 4.0
            })
        );
        assert_eq!(
            parse_ping("5 packets transmitted, 0 received, 100% packet loss"),
            None
        );
    }

    #[test]
    fn parses_iperf_json() {
        let tcp = r#"{"intervals":[{"sum":{"seconds":1,"bits_per_second":3e7}}],
            "end":{"sum_sent":{"bits_per_second":2.2e7,"retransmits":7},"sum_received":{"bits_per_second":1.9e7}},
            "server_output_json":{"intervals":[{"sum":{"seconds":1,"bits_per_second":1.8e7}},{"sum":{"seconds":0.02,"bits_per_second":1e9}}]}}"#;
        let r = parse_client(tcp, false, false).unwrap();
        assert_eq!((r.mbit, r.retransmits, r.intervals), (19.0, Some(7), vec![18.0]));
        assert_eq!(parse_client(tcp, false, true).unwrap().intervals, vec![30.0]);
        let udp =
            r#"{"intervals":[],"end":{"sum":{"bits_per_second":4e7,"jitter_ms":0.5,"lost_percent":50.0}}}"#;
        let r = parse_client(udp, true, false).unwrap();
        assert_eq!(
            (r.mbit, r.jitter_ms, r.loss_percent),
            (20.0, Some(0.5), Some(50.0))
        );
        let e = parse_client(r#"{"error":"unable to connect"}"#, false, false);
        assert_eq!(e.unwrap_err(), "unable to connect");
        assert!(parse_client("skräp", false, false).is_err());
    }

    #[test]
    fn picks_address_and_narrowest_cable() {
        let a = |s: &str| (s.parse::<IpAddr>().unwrap(), 24);
        assert_eq!(
            pick_addr(&[a("10.0.1.1")], &[a("10.0.2.2"), a("10.0.1.2")]),
            Some(a("10.0.1.2").0)
        );
        assert_eq!(
            pick_addr(&[a("10.0.1.1")], &[a("10.0.2.2")]),
            Some(a("10.0.2.2").0)
        );
        assert_eq!(pick_addr(&[a("10.0.1.1")], &[]), None);
        assert_eq!(
            parse_addrs(
                r#"[{"ifname":"lo","addr_info":[{"local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
                {"ifname":"eth0","addr_info":[{"local":"fd00::1","prefixlen":64,"scope":"global"},{"local":"10.0.0.1","prefixlen":24,"scope":"global"}]}]"#
            ),
            vec![a("10.0.0.1"), ("fd00::1".parse().unwrap(), 64)]
        );
    }
}
