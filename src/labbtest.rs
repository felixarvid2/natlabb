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
mod real;
pub mod state;
mod suggest;
pub mod udp;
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

    /// Godkänt, med vad som faktiskt mättes.
    fn note(why: impl Into<String>) -> Part {
        Part {
            why: why.into(),
            ..Part::ok()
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
        Check::Nar { .. }
        | Check::Namn { .. }
        | Check::Vag { .. }
        | Check::Granne { .. }
        | Check::Lan { .. }
        | Check::Https { .. }
        | Check::Adress { .. }
        | Check::Vlan { .. }
        | Check::Trunk { .. }
        | Check::Rutt { .. } => true,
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
    // Vet ritningen inte svaret (DHCP, inloggning, routingprotokoll) avgör nätet ensamt.
    let status = match &net {
        Some(n) if valid(test).is_ok() && drawing_cannot_tell(t, &test.check).is_some() => n.status,
        _ => combine(&drawing, net.as_ref()),
    };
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
        Err(why) => match drawing_cannot_tell(t, c) {
            Some(unknown) => Part::unknown(unknown),
            None if learned_route(t, c) => Part::ok(),
            None => Part::fail(why),
        },
    }
}

/// Rutten finns i den tabell som ritningen räknar fram (t.ex. lärd med OSPF).
fn learned_route(t: &Topology, c: &Check) -> bool {
    let Check::Rutt { enhet, mal, via } = c else {
        return false;
    };
    let Some(n) = t.nodes.iter().find(|n| n.name == *enhet) else {
        return false;
    };
    let vrf = real::vrf_of(t, n, mal, via);
    let table = if vrf.is_empty() { "main" } else { vrf.as_str() };
    crate::pathtrace::model_routes(t, n.id)
        .iter()
        .any(|r| r.table == table && r.dst == *mal && r.via == *via)
}

/// Det som bara det byggda nätet vet, när ritningen inte själv uppfyller målet.
fn drawing_cannot_tell(t: &Topology, c: &Check) -> Option<&'static str> {
    if uppdrag::check_drawing(t, c).is_ok() || learned_route(t, c) {
        return None;
    }
    let node = |name: &str| t.nodes.iter().find(|n| n.name == name);
    match c {
        Check::Adress {
            enhet, granssnitt, ..
        } => {
            let n = node(enhet)?;
            t.links_of(n.id)
                .filter_map(|l| l.ends_for(n.id))
                .any(|(e, _)| e.iface.dhcp && (granssnitt == "*" || e.iface.name == *granssnitt))
                .then_some("Adressen kommer av DHCP och syns bara i det byggda nätet.")
        }
        Check::Vlan { enhet, port, vlan } => {
            let n = node(enhet)?;
            let assigned = crate::nac::applies(t, n)
                && crate::nac::known_vlans(t, n).contains(vlan)
                && t.links_of(n.id)
                    .filter_map(|l| l.ends_for(n.id))
                    .any(|(e, _)| e.iface.name == *port);
            assigned.then_some("VLAN:et delas ut vid inloggningen och syns bara i det byggda nätet.")
        }
        Check::Rutt { enhet, .. } => {
            let n = node(enhet)?;
            crate::frr::enabled(n)
                .then_some("Rutten kan komma från ett routingprotokoll och syns då bara i det byggda nätet.")
        }
        _ => None,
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

/// "Når inte" på en TCP-port bevisar något bara när tjänsten kör: annars är tystnaden
/// väntad också utan spärr.
fn service_runs(applied: &Topology, to: &str, ip: &str, port: u16, run: &Runner) -> Result<String, String> {
    let owner = applied.nodes.iter().find(|n| n.name == to).or_else(|| {
        crate::pathtrace::resolve_target(applied, ip)
            .ok()
            .and_then(|r| r.1)
            .and_then(|id| applied.node(id))
    });
    let Some(mut n) = owner else {
        return Err(format!(
            "{ip} är ingen enhet i labbet, så det går inte att se om något lyssnar på port {port}."
        ));
    };
    let mut port = port;
    // En vidarebefordrad port: tjänsten ska köra hos den som får trafiken.
    for _ in 0..3 {
        let Some(f) =
            n.ns.forwards
                .iter()
                .find(|f| f.proto == crate::model::ForwardProto::Tcp && f.external == port)
        else {
            break;
        };
        let next = crate::pathtrace::resolve_target(applied, f.to.trim())
            .ok()
            .and_then(|r| r.1)
            .and_then(|id| applied.node(id));
        let Some(next) = next else { break };
        port = f.port();
        n = next;
    }
    let name = &n.name;
    match udp::listens(n, false, port, run) {
        Some(true) => Ok(name.clone()),
        Some(false) => Err(format!(
            "Inget lyssnar på port {port} på {name}: tjänsten kör inte, så testet säger inget om vad som spärras på vägen."
        )),
        None => Err(format!(
            "Det går inte att se om något lyssnar på port {port} på {name}."
        )),
    }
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
    if matches!(
        n.kind,
        NodeKind::Vm | NodeKind::Azure | NodeKind::Aws | NodeKind::External
    ) {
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
        Check::Tjanst { enhet, .. }
        | Check::Lan { enhet, .. }
        | Check::Granne { enhet, .. }
        | Check::Adress { enhet, .. }
        | Check::Rutt { enhet, .. } => Some(enhet),
        _ => None,
    };
    if let Some(s) = source
        && applied.nodes.iter().any(|n| {
            n.name == *s
                && matches!(
                    n.kind,
                    NodeKind::Vm | NodeKind::Azure | NodeKind::Aws | NodeKind::External
                )
        })
    {
        return Part::unknown(format!(
            "Det går inte att köra kommandon inne i {s} (virtuella maskiner, Azure-VM och befintliga gränssnitt). Testet provas bara mot ritningen."
        ));
    }
    match c {
        Check::Adress {
            enhet,
            granssnitt,
            nat,
        } => return real::address(applied, enhet, granssnitt, nat, run),
        Check::Vlan { enhet, port, vlan } => {
            return real::vlan(applied, enhet, port, real::Want::Access(*vlan), run);
        }
        Check::Trunk { enhet, port, vlan } => {
            return real::vlan(applied, enhet, port, real::Want::Trunk(vlan), run);
        }
        Check::Rutt { enhet, mal, via } => return real::route(applied, enhet, mal, via, run),
        _ => {}
    }
    let asked = c;
    let c = match with_lease(applied, c, run) {
        Ok(c) => c,
        Err(e) => return Part::unknown(e),
    };
    let udp_port = match (&c, asked) {
        (
            Check::Nar {
                port: Some(port),
                proto: Proto::Udp,
                till: ip,
                ska,
                ..
            },
            Check::Nar { fran, till, .. },
        ) => Some((fran, till, ip, *port, *ska)),
        _ => None,
    };
    let probe = uppdrag::probe(applied, &c);
    if probe.is_none() && udp_port.is_none() {
        return Part::unknown("Det går inte att prova i det byggda nätet.");
    }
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
    if let Some((fran, till, ip, port, ska)) = udp_port {
        return match crate::pathtrace::resolve_target(applied, ip) {
            Ok((ip, _)) => udp::probe(applied, fran, till, &ip, port, ska, run),
            Err(_) => Part::unknown(format!("Det går inte att hitta adressen till {till}.")),
        };
    }
    let Some(probe) = probe else {
        return Part::unknown("Det går inte att prova i det byggda nätet.");
    };
    // "Når inte" på en port räknas bara när tjänsten kör.
    let mut listener = None;
    if let (
        Check::Nar {
            ska: false,
            port: Some(port),
            till: ip,
            ..
        },
        Check::Nar { till, .. },
    ) = (&c, asked)
    {
        let ip = crate::pathtrace::resolve_target(applied, ip).map_or_else(|_| ip.clone(), |r| r.0);
        match service_runs(applied, till, &ip, *port, run) {
            Ok(name) => listener = Some((name, *port)),
            Err(e) => return Part::unknown(e),
        }
    }
    let o = run(&probe.argv, timeout(&probe.argv));
    if let Some(why) = could_not_run(&probe.argv, &o) {
        return Part::unknown(why);
    }
    if probe.passed((o.code == Some(0)).then_some(o.stdout.as_str())) {
        match listener {
            Some((name, port)) => Part::note(format!(
                "Mätt: blockerad. En tjänst lyssnar på port {port} på {name}, men anslutningen kom inte fram."
            )),
            None => Part::ok(),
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
#[cfg(test)]
#[path = "labbtest/tests_net.rs"]
mod tests_net;
