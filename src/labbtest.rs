//! Labbtester: det användaren säger ska gälla i labbet, prövat mot ritningen och mot det
//! byggda nätet. Målen och rättningen är uppdragens ([`crate::uppdrag::Check`]); här finns
//! listan i labbfilen, körningen och vad som har gått sönder sedan förra körningen.
//!
//! **Labbfilen är opålitlig.** Varje test prövas med samma gränser som ett mål i en
//! uppdragsfil innan något körs, och högst [`MAX_TESTS`] körs. I det byggda nätet körs bara
//! uppdragens läsande kommandon, och var och en går genom `allow`.
//!
//! **Ett "når inte"-test blir aldrig godkänt av att något saknas.** Ett kommando som inte gick
//! att köra ger "gick inte att prova", och innan "når inte" räknas som godkänt kontrolleras att
//! båda ändarna finns, har sina adresser och har nätverkskorten uppe.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::exec::Output;
use crate::model::{NodeKind, ServiceKind, Topology};
use crate::uppdrag::{self, Check, Proto};

pub mod output;
pub mod state;
mod suggest;
pub use suggest::suggest;

/// Flest tester i en labbfil.
pub const MAX_TESTS: usize = 200;
/// Längsta namnet på ett test.
pub const MAX_NAME: usize = 80;
/// Flest tester som provas samtidigt.
const PARALLEL: usize = 8;

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// Ett test i labbet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LabTest {
    pub id: u32,
    /// Användarens eget namn. Tomt: målets text visas.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub check: Check,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl LabTest {
    /// Namnet, eller målets text.
    pub fn title(&self) -> String {
        if self.name.trim().is_empty() {
            self.check.text()
        } else {
            self.name.trim().to_string()
        }
    }
}

/// Går testet att lita på: rimliga namn och värden?
pub fn valid(test: &LabTest) -> Result<(), String> {
    uppdrag::text_ok("Testets namn", &test.name, MAX_NAME).map_err(|e| e.to_string())?;
    if test.name.contains(['\n', '\t']) {
        return Err("Testets namn innehåller styrtecken.".into());
    }
    uppdrag::check_ok(&test.check).map_err(|e| e.to_string())
}

/// Nästa lediga id.
pub fn next_id(t: &Topology) -> u32 {
    t.tests.iter().map(|x| x.id).max().unwrap_or(0).saturating_add(1)
}

/// Lägger till ett test och ger dess id.
pub fn add(t: &mut Topology, name: &str, check: Check) -> Result<u32, String> {
    if t.tests.len() >= MAX_TESTS {
        return Err(format!("Ett labb har högst {MAX_TESTS} tester."));
    }
    let test = LabTest {
        id: next_id(t),
        name: name.trim().to_string(),
        check,
        enabled: true,
    };
    valid(&test)?;
    let id = test.id;
    t.tests.push(test);
    Ok(id)
}

/// Enheten `old` heter nu `new`: testerna följer med. En borttagen enhet står kvar i testerna,
/// som då säger att de inte går att prova.
pub fn rename(t: &mut Topology, old: &str, new: &str) {
    if old == new || old.is_empty() || new.is_empty() {
        return;
    }
    let change = |s: &mut String| {
        if s == old {
            *s = new.to_string();
        }
    };
    for test in &mut t.tests {
        match &mut test.check {
            Check::Nar { fran, till, .. } => {
                change(fran);
                change(till);
            }
            Check::Vag { fran, till, genom } => {
                change(fran);
                change(till);
                change(genom);
            }
            Check::Granne { enhet, granne, .. } => {
                change(enhet);
                change(granne);
            }
            Check::Namn { fran, .. } | Check::Https { fran, .. } => change(fran),
            Check::Adress { enhet, .. }
            | Check::Rutt { enhet, .. }
            | Check::Tjanst { enhet, .. }
            | Check::Lan { enhet, .. } => change(enhet),
            Check::Vlan { enhet, .. } | Check::Trunk { enhet, .. } => change(enhet),
            Check::Enhet { .. } | Check::UtanFel => {}
        }
    }
}

/// Utfallet av ett test, eller av en av dess två prövningar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Godkant,
    Underkant,
    /// Gick inte att prova.
    Oprovat,
}

impl Status {
    /// Ordet som visas. Utfallet syns alltid som text, inte bara som färg.
    pub fn label(self) -> &'static str {
        match self {
            Status::Godkant => "godkänt",
            Status::Underkant => "underkänt",
            Status::Oprovat => "gick inte att prova",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Part {
    pub status: Status,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
}

impl Part {
    fn ok() -> Part {
        Part {
            status: Status::Godkant,
            why: String::new(),
        }
    }

    fn fail(why: impl Into<String>) -> Part {
        Part {
            status: Status::Underkant,
            why: why.into(),
        }
    }

    fn unknown(why: impl Into<String>) -> Part {
        Part {
            status: Status::Oprovat,
            why: why.into(),
        }
    }
}

/// Ett provat test.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Outcome {
    pub id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Målet i klartext.
    pub text: String,
    pub drawing: Part,
    /// `None`: inte provat i nätet (bara ritningen begärdes, eller testet gäller ritningen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<Part>,
    /// Det samlade utfallet.
    pub status: Status,
}

impl Outcome {
    pub fn title(&self) -> &str {
        if self.name.is_empty() {
            &self.text
        } else {
            &self.name
        }
    }

    /// Varför testet inte är godkänt, med ritningen och nätet var för sig. För ett godkänt test
    /// bara det som är värt att veta ändå.
    pub fn details(&self) -> Vec<(&'static str, &Part)> {
        let mut out = Vec::new();
        if self.status == Status::Godkant {
            out.extend(
                self.net
                    .iter()
                    .filter(|p| !p.why.is_empty())
                    .map(|p| ("Nätet", p)),
            );
            return out;
        }
        out.push(("Ritningen", &self.drawing));
        if let Some(n) = &self.net {
            out.push(("Nätet", n));
        }
        out
    }
}

/// Ett nytt utfall ur de två prövningarna: ett underkänt räcker, annars gäller "gick inte".
fn combine(drawing: &Part, net: Option<&Part>) -> Status {
    let all = [Some(drawing), net];
    let has = |s| all.iter().flatten().any(|p| p.status == s);
    if has(Status::Underkant) {
        Status::Underkant
    } else if has(Status::Oprovat) {
        Status::Oprovat
    } else {
        Status::Godkant
    }
}

/// Kör ett kommando med tidsgräns. Får anropas från flera trådar.
pub type Runner<'a> = dyn Fn(&[String], Duration) -> Output + Sync + 'a;

/// Vad testerna får prova mot.
pub enum Net<'a> {
    /// Bara ritningen.
    Off,
    /// Nätet ska provas men går inte att nå (skälet). Tester som gäller nätet blir oprovade.
    Unavailable(String),
    Built {
        /// Det byggda nätets ritning.
        applied: &'a Topology,
        run: &'a Runner<'a>,
    },
}

/// Går testet att prova i ett byggt nät? Övriga gäller bara ritningen.
pub fn tests_the_net(t: &Topology, c: &Check) -> bool {
    match c {
        Check::Nar { port, proto, .. } => !(port.is_some() && *proto == Proto::Udp),
        Check::Namn { .. }
        | Check::Vag { .. }
        | Check::Granne { .. }
        | Check::Lan { .. }
        | Check::Https { .. } => true,
        Check::Tjanst { enhet, tjanst } => {
            *tjanst != ServiceKind::Vpn
                && (tjanst.port() != 0
                    || t.nodes.iter().any(|n| {
                        n.name == *enhet && n.ns.services.iter().any(|s| s.kind == *tjanst && s.port != 0)
                    }))
        }
        _ => false,
    }
}

/// Inställningar för en körning.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Väntan innan ett underkänt test provas om (nya grannskap, ARP).
    pub retry: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            retry: Duration::from_secs(3),
        }
    }
}

/// Testerna som ska köras: de påslagna, eller bara `only` (även om det är avstängt).
pub fn selected<'t>(t: &'t Topology, only: Option<&[u32]>) -> Vec<&'t LabTest> {
    t.tests
        .iter()
        .take(MAX_TESTS)
        .filter(|x| match only {
            Some(ids) => ids.contains(&x.id),
            None => x.enabled,
        })
        .collect()
}

/// Testerna vars nummer, namn eller text stämmer med `what` (`--bara`).
pub fn matching(t: &Topology, what: &str) -> Vec<u32> {
    let w = what.trim().to_lowercase();
    let exact: Vec<u32> = t
        .tests
        .iter()
        .filter(|x| x.name.to_lowercase() == w || x.id.to_string() == w)
        .map(|x| x.id)
        .collect();
    if !exact.is_empty() || w.is_empty() {
        return exact;
    }
    t.tests
        .iter()
        .filter(|x| x.title().to_lowercase().contains(&w))
        .map(|x| x.id)
        .collect()
}

/// Kör testerna, högst [`PARALLEL`] åt gången. Utfallen kommer i testernas ordning.
pub fn run(t: &Topology, only: Option<&[u32]>, net: &Net, opts: Options) -> Vec<Outcome> {
    let tests = selected(t, only);
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, Outcome)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..tests.len().min(PARALLEL) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(test) = tests.get(i) else { break };
                    let out = run_one(t, test, net, opts);
                    done.lock().unwrap_or_else(|e| e.into_inner()).push((i, out));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap_or_else(|e| e.into_inner());
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, o)| o).collect()
}

fn run_one(t: &Topology, test: &LabTest, net: &Net, opts: Options) -> Outcome {
    let (drawing, net) = match valid(test) {
        Err(e) => (Part::unknown(e), None),
        Ok(()) => (drawing_part(t, &test.check), net_part(t, &test.check, net, opts)),
    };
    let status = combine(&drawing, net.as_ref());
    Outcome {
        id: test.id,
        name: test.name.trim().to_string(),
        text: test.check.text(),
        drawing,
        net,
        status,
    }
}

/// Enheten som testet nämner men som inte finns.
fn missing(t: &Topology, c: &Check) -> Option<String> {
    let has = |n: &str| t.nodes.iter().any(|x| x.name == n);
    let address = |n: &str| n.parse::<std::net::IpAddr>().is_ok();
    let names: Vec<&String> = match c {
        Check::Nar { fran, till, .. } => {
            if !has(fran) {
                return Some(fran.clone());
            }
            return (!has(till) && !address(till)).then(|| till.clone());
        }
        Check::Vag { fran, till, genom } => {
            if !has(till) && !address(till) {
                return Some(till.clone());
            }
            vec![fran, genom]
        }
        Check::Granne { enhet, granne, .. } => vec![enhet, granne],
        Check::Namn { fran, .. } | Check::Https { fran, .. } => vec![fran],
        Check::Adress { enhet, .. }
        | Check::Vlan { enhet, .. }
        | Check::Trunk { enhet, .. }
        | Check::Rutt { enhet, .. }
        | Check::Tjanst { enhet, .. }
        | Check::Lan { enhet, .. } => vec![enhet],
        Check::Enhet { .. } | Check::UtanFel => vec![],
    };
    names.into_iter().find(|n| !has(n)).cloned()
}

fn drawing_part(t: &Topology, c: &Check) -> Part {
    if let Some(n) = missing(t, c) {
        return Part::unknown(format!("Enheten {n} finns inte i ritningen."));
    }
    match uppdrag::check_drawing(t, c) {
        Ok(()) => Part::ok(),
        Err(why) => Part::fail(why),
    }
}

fn net_part(t: &Topology, c: &Check, net: &Net, opts: Options) -> Option<Part> {
    match net {
        Net::Off => None,
        Net::Unavailable(why) => tests_the_net(t, c).then(|| Part::unknown(why.clone())),
        Net::Built { applied, run } => {
            if !tests_the_net(applied, c) {
                return None;
            }
            let mut part = probe_once(applied, c, run);
            if part.status == Status::Underkant {
                std::thread::sleep(opts.retry);
                part = probe_once(applied, c, run);
            }
            Some(part)
        }
    }
}

fn timeout(argv: &[String]) -> Duration {
    let slow = argv.iter().any(|a| a == "traceroute");
    Duration::from_secs(if slow { 60 } else { 20 })
}

/// Programmet som körs i ett argv från [`uppdrag::probe`].
fn program(argv: &[String]) -> &str {
    let at = if argv.get(1).is_some_and(|a| a == "netns") {
        4
    } else {
        0
    };
    argv.get(at).map_or("", String::as_str)
}

/// Gick kommandot inte att köra? Då säger det ingenting om nätet.
fn could_not_run(argv: &[String], o: &Output) -> Option<String> {
    let prog = program(argv);
    let err = o.stderr.as_str();
    let Some(code) = o.code else {
        return Some(format!(
            "Kommandot {prog} gick inte att köra eller hann inte bli klart."
        ));
    };
    if err.contains(&format!("exec of \"{prog}\" failed")) || code == 126 || code == 127 {
        return Some(format!("Programmet {prog} saknas."));
    }
    if err.contains("Cannot open network namespace") || err.contains("setting the network namespace") {
        return Some("Enheten är inte byggd.".into());
    }
    let ran = match prog {
        // 1: inget svar. 2: fel, men utan väg till nätet når den ändå inte fram.
        "ping" => code <= 1 || err.contains("unreachable") || err.contains("No route"),
        "nc" => code <= 1 && !err.contains("usage:") && !err.contains("invalid option"),
        // 9: servern svarade inte.
        "dig" => code == 0 || code == 9,
        "traceroute" => code == 0,
        // 2: curl kunde inte starta.
        "curl" => code != 2,
        _ => true,
    };
    (!ran).then(|| format!("Kommandot {prog} misslyckades (kod {code})."))
}

/// Gränssnitten i namnrymden som `ip -o addr` och `ip -o link` visar dem.
struct Built {
    /// (gränssnitt, adress utan prefix)
    addrs: Vec<(String, String)>,
    up: Vec<String>,
}

fn read_ns(ns: &str, run: &Runner) -> Result<Built, String> {
    let ask = |args: &[&str]| -> Result<String, String> {
        let argv: Vec<String> = ["ip", "netns", "exec", ns, "ip", "-o"]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect();
        let o = run(&argv, timeout(&argv));
        if o.code == Some(0) {
            Ok(o.stdout)
        } else {
            Err("Enheten är inte byggd.".into())
        }
    };
    let name = |w: &str| {
        w.trim_end_matches(':')
            .split('@')
            .next()
            .unwrap_or("")
            .to_string()
    };
    let addrs = ask(&["addr", "show", "scope", "global"])?
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace().skip(1);
            let dev = name(w.next()?);
            let _family = w.next()?;
            Some((dev, w.next()?.split('/').next()?.to_string()))
        })
        .collect();
    let up = ask(&["link", "show"])?
        .lines()
        .filter(|l| l.contains("LOWER_UP"))
        .filter_map(|l| l.split_whitespace().nth(1).map(name))
        .filter(|n| n != "lo")
        .collect();
    Ok(Built { addrs, up })
}

/// "Når inte" på en port där inget lyssnar stämmer, men säger inget om brandväggar och listor.
fn silent_port(applied: &Topology, c: &Check, ip: &str, run: &Runner) -> Option<String> {
    let Check::Nar {
        port: Some(port),
        ska: false,
        ..
    } = c
    else {
        return None;
    };
    let (_, owner) = crate::pathtrace::resolve_target(applied, ip).ok()?;
    let n = applied.node(owner?)?;
    let ns = applied.node_ns(n.id)?;
    let argv = ["ip", "netns", "exec", &ns, "ss", "-Hlnt"].map(String::from);
    let o = run(&argv, timeout(&argv));
    let end = format!(":{port}");
    let listens = o
        .stdout
        .lines()
        .any(|l| l.split_whitespace().nth(3).is_some_and(|a| a.ends_with(&end)));
    (o.code == Some(0) && !listens).then(|| {
        let name = &n.name;
        format!("Inget lyssnar på port {port} på {name}, så testet säger inget om vad som spärras på vägen.")
    })
}

/// Innan "når inte" räknas: finns båda ändarna på riktigt? Annars bevisar tystnaden ingenting.
fn ends_are_up(applied: &Topology, from: &str, to: &str, ip: &str, run: &Runner) -> Result<(), String> {
    let Some(f) = applied.nodes.iter().find(|n| n.name == from) else {
        return Err(format!("Enheten {from} finns inte i det byggda nätet."));
    };
    let Some(ns) = applied.node_ns(f.id) else {
        return Err(format!("{from} har ingen egen namnrymd att prova från."));
    };
    let built = read_ns(&ns, run)?;
    if built.up.is_empty() {
        return Err(format!("{from} har inget nätverkskort uppe."));
    }
    if built.addrs.is_empty() {
        return Err(format!("{from} har ingen adress i det byggda nätet."));
    }
    let owner = applied.nodes.iter().find(|n| n.name == to).or_else(|| {
        crate::pathtrace::resolve_target(applied, ip)
            .ok()
            .and_then(|r| r.1)
            .and_then(|id| applied.node(id))
    });
    let Some(n) = owner else {
        // En adress utanför labbet: det räcker att avsändaren är ansluten.
        return Ok(());
    };
    let name = &n.name;
    if matches!(n.kind, NodeKind::Vm | NodeKind::Azure | NodeKind::External) {
        return Err(format!("Det går inte att kontrollera att {name} är igång."));
    }
    let Some(ns) = applied.node_ns(n.id) else {
        return Err(format!("Det går inte att kontrollera att {name} är igång."));
    };
    let built = read_ns(&ns, run)?;
    let Some((dev, _)) = built.addrs.iter().find(|a| a.1 == ip) else {
        return Err(format!("{name} har inte adressen {ip} i det byggda nätet."));
    };
    if !built.up.iter().any(|u| u == dev) {
        return Err(format!("{name} är inte ansluten ({dev} är nere)."));
    }
    Ok(())
}

/// Målet med adressen utskriven, när mottagaren får den av DHCP.
fn with_lease(applied: &Topology, c: &Check, run: &Runner) -> Result<Check, String> {
    let (Check::Nar { till, .. } | Check::Vag { till, .. }) = c else {
        return Ok(c.clone());
    };
    let Some(n) = applied.nodes.iter().find(|n| n.name == *till) else {
        return Ok(c.clone());
    };
    if uppdrag::fixed_address(applied, till) {
        return Ok(c.clone());
    }
    let ip = applied
        .node_ns(n.id)
        .and_then(|ns| read_ns(&ns, run).ok())
        .and_then(|b| {
            b.addrs
                .iter()
                .map(|a| a.1.clone())
                .find(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
        })
        .ok_or_else(|| format!("{till} har ingen adress i det byggda nätet."))?;
    let mut c = c.clone();
    if let Check::Nar { till, .. } | Check::Vag { till, .. } = &mut c {
        *till = ip;
    }
    Ok(c)
}

fn probe_once(applied: &Topology, c: &Check, run: &Runner) -> Part {
    if let Some(n) = missing(applied, c) {
        return Part::unknown(format!("Enheten {n} finns inte i det byggda nätet."));
    }
    // Kommandona körs i enhetens namnrymd. En VM har ingen: dess kort sitter hos grannen.
    let source = match c {
        Check::Nar { fran, .. }
        | Check::Vag { fran, .. }
        | Check::Namn { fran, .. }
        | Check::Https { fran, .. } => Some(fran),
        Check::Tjanst { enhet, .. } | Check::Lan { enhet, .. } | Check::Granne { enhet, .. } => Some(enhet),
        _ => None,
    };
    if let Some(s) = source
        && applied
            .nodes
            .iter()
            .any(|n| n.name == *s && matches!(n.kind, NodeKind::Vm | NodeKind::Azure | NodeKind::External))
    {
        return Part::unknown(format!("Det går inte att köra kommandon inne i {s}."));
    }
    let asked = c;
    let c = match with_lease(applied, c, run) {
        Ok(c) => c,
        Err(e) => return Part::unknown(e),
    };
    let Some(probe) = uppdrag::probe(applied, &c) else {
        return Part::unknown("Det går inte att prova i det byggda nätet.");
    };
    // "Når inte" bevisar något bara när båda ändarna finns på riktigt.
    if let (
        Check::Nar { ska: false, till, .. },
        Check::Nar {
            fran, till: target, ..
        },
    ) = (&c, asked)
    {
        let ready = crate::pathtrace::resolve_target(applied, till)
            .map_err(|e| e.to_string())
            .and_then(|r| ends_are_up(applied, fran, target, &r.0, run));
        if let Err(e) = ready {
            return Part::unknown(e);
        }
    }
    let o = run(&probe.argv, timeout(&probe.argv));
    if let Some(why) = could_not_run(&probe.argv, &o) {
        return Part::unknown(why);
    }
    if probe.passed((o.code == Some(0)).then_some(o.stdout.as_str())) {
        let note = match &c {
            Check::Nar { till, .. } => silent_port(applied, &c, till, run),
            _ => None,
        };
        Part {
            why: note.unwrap_or_default(),
            ..Part::ok()
        }
    } else {
        Part::fail(failed_why(asked))
    }
}

/// Varför det byggda nätet inte uppfyller målet, på enkel svenska.
fn failed_why(c: &Check) -> String {
    match c {
        Check::Nar {
            fran,
            till,
            port,
            ska,
            ..
        } => match (ska, port) {
            (true, None) => format!("{fran} får inget svar på ping från {till}."),
            (true, Some(p)) => format!("{fran} kan inte ansluta till port {p} på {till}."),
            (false, None) => format!("{fran} får svar på ping från {till}."),
            (false, Some(p)) => format!("{fran} kan ansluta till port {p} på {till}."),
        },
        Check::Namn { fran, namn, ip } => format!("{fran} får inte {ip} för namnet {namn}."),
        Check::Tjanst { enhet, tjanst } => {
            format!("{} lyssnar inte på {enhet}.", tjanst.label())
        }
        Check::Vag { fran, till, genom } => {
            format!("Trafiken från {fran} till {till} går inte genom {genom}.")
        }
        Check::Granne {
            enhet,
            protokoll,
            granne,
        } => format!("{enhet} och {granne} är inte {}-grannar.", protokoll.label()),
        Check::Lan {
            enhet, granssnitt, ..
        } => format!("{enhet}:{granssnitt} har ingen adress i intervallet."),
        Check::Https { fran, namn } => format!("{fran} når inte {namn} med HTTPS."),
        _ => "Det byggda nätet visar något annat.".into(),
    }
}

/// Har nätet byggts, så att det finns något att prova? Läser bara listan över namnrymder.
pub fn is_built(t: &Topology, run: &Runner) -> bool {
    let argv: Vec<String> = ["ip", "netns", "list"].map(String::from).to_vec();
    let o = run(&argv, Duration::from_secs(10));
    let have: Vec<&str> = o
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    t.nodes
        .iter()
        .filter_map(|n| n.netns())
        .any(|ns| have.contains(&ns))
}

#[cfg(test)]
#[path = "labbtest/tests.rs"]
mod tests;
