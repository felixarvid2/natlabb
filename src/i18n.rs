//! Språket i det som visas. Svenska är källspråket: all text i koden skrivs på
//! svenska, och allt internt (jämförelser, stegnamn, tester) använder den.
//! Översättningen till engelska sker där texten visas:
//!
//! - [`tr`] för en fast text: `ui.button(tr("Bygg"))`.
//! - [`trf`] för en ifylld text: `trf(format!("{name}: saknas"))`.
//! - [`trl`] för text som kommer från resten av programmet (fel, problem, steg).
//!
//! Katalogen ligger i `lang/en/*.json` och har den svenska mallen som nyckel,
//! precis som den står i koden: `"{name}: saknas": "{name}: missing"`. En ifylld
//! text känns igen genom att den passar mallen; det ifyllda översätts på samma
//! sätt. Därför behöver inget anrop i logiken ändras för att ett fel ska gå att
//! läsa på engelska. Text som inte finns i katalogen visas som den är.
//!
//! Testet `allt_ar_oversatt` läser källkoden och säger vilka texter som saknas.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};

/// Valet i inställningarna.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Language {
    /// Som systemet: engelska om det är inställt på ett annat språk än svenska.
    System,
    #[default]
    Svenska,
    English,
}

impl Language {
    pub const ALL: [Language; 3] = [Language::System, Language::Svenska, Language::English];

    /// Namnet i menyn. Språken heter vad de heter på sitt eget språk.
    pub fn label(self) -> &'static str {
        match self {
            Language::System => tr("Som systemet"),
            Language::Svenska => "Svenska",
            Language::English => "English",
        }
    }

    pub fn is_english(self) -> bool {
        match self {
            Language::System => system_is_english(|k| std::env::var(k).ok()),
            Language::Svenska => false,
            Language::English => true,
        }
    }
}

/// Miljön säger ett språk, och det är inte svenska. Utan språk (`C`) gäller svenska.
fn system_is_english(var: impl Fn(&str) -> Option<String>) -> bool {
    let set = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(&var)
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let code = set.split(['.', '@']).next().unwrap_or_default();
    if matches!(code, "" | "C" | "POSIX") {
        return false;
    }
    // LANGUAGE går före när något annat än `C` är valt (som i gettext).
    let first = var("LANGUAGE")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| code.into());
    !first.starts_with("sv")
}

static ENGLISH: AtomicBool = AtomicBool::new(false);

pub fn set(l: Language) {
    ENGLISH.store(l.is_english(), Ordering::Relaxed);
}

pub fn english() -> bool {
    ENGLISH.load(Ordering::Relaxed)
}

/// Språket för kommandoraden: `NATLABB_LANG` (`sv`, `en` eller `system`), annars
/// det som valts i programmet.
pub fn from_env(saved: Option<Language>) -> Language {
    match std::env::var("NATLABB_LANG").as_deref() {
        Ok("en") => Language::English,
        Ok("sv") => Language::Svenska,
        Ok("system") => Language::System,
        _ => saved.unwrap_or_default(),
    }
}

/// Filen med valet, så att kommandoraden talar samma språk som fönstret.
fn choice_file() -> Option<std::path::PathBuf> {
    Some(dirs::config_dir()?.join("natlabb").join("language.json"))
}

pub fn saved() -> Option<Language> {
    serde_json::from_str(&std::fs::read_to_string(choice_file()?).ok()?).ok()
}

pub fn save(l: Language) -> std::io::Result<()> {
    let Some(f) = choice_file() else { return Ok(()) };
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(f, serde_json::to_string(&l)?)
}

// ---------------------------------------------------------------- katalogen

macro_rules! catalog {
    ($($file:literal),* $(,)?) => {
        /// Katalogens delar: (filnamn, innehåll).
        const FILES: &[(&str, &str)] = &[
            $(($file, include_str!(concat!("../lang/en/", $file, ".json")))),*
        ];
    };
}

catalog![
    "hemlig",
    "fonster",
    "ad",
    "eigrp",
    "hsrp",
    "aws",
    "klassrum",
    "telefoni",
    "iot",
    "nac",
    "macsec",
    "wifi_enterprise",
    "larande",
    "natet",
    "adressplan",
    "vadhanderom",
    "tjanster",
    "rpki",
    "netbox",
    "raguard",
    "vmsys",
    "styrning",
    "aaa",
    "netconf",
    "hjalp",
    "gui",
    "ord-a",
    "ord-b",
    "ord-c",
    "acl",
    "policy",
    "trafik",
    "flode",
    "ipv6",
    "gre",
    "kubernetes",
    "k8smer",
    "sr",
    "srv6",
    "pd",
    "import",
    "sdwan",
    "wifi_roam",
    "zerotrust",
    "gastportal",
    "siem",
    "matvarden",
    "samtid",
    "spela",
    "ssh",
    "labbtest",
    "labbtest2",
    "gns3",
    "waf",
    "kryptdns",
    "modbus"
];

fn files() -> Vec<(String, String)> {
    // Så att en ändrad katalog går att prova utan att bygga om.
    #[cfg(test)]
    if let Some(root) = std::env::var_os("I18N_ROOT") {
        return tests::catalog_files(std::path::Path::new(&root));
    }
    FILES
        .iter()
        .map(|(n, j)| (n.to_string(), j.to_string()))
        .collect()
}

#[derive(Debug, PartialEq, Clone)]
enum Part {
    Text(String),
    /// Ett ifyllt värde: dess namn, eller numret för `{}`.
    Arg(String),
}

/// Delar upp en formatmall i text och platser. `{{` blir `{`, och
/// formateringen efter `:` räknas inte.
fn parts(template: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut n = 0;
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                text.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                text.push('}');
            }
            '{' => {
                let inner: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let name = inner.split(':').next().unwrap_or_default().trim();
                let name = if name.is_empty() {
                    n += 1;
                    (n - 1).to_string()
                } else {
                    name.to_string()
                };
                if !text.is_empty() {
                    out.push(Part::Text(std::mem::take(&mut text)));
                }
                out.push(Part::Arg(name));
            }
            c => text.push(c),
        }
    }
    if !text.is_empty() {
        out.push(Part::Text(text));
    }
    out
}

struct Pattern {
    from: Vec<Part>,
    to: Vec<Part>,
    /// Har mallen flera rader?
    lines: bool,
    /// Bokstäver i mallens fasta text: den mest bestämda mallen vinner.
    weight: usize,
}

fn weight(p: &[Part]) -> usize {
    p.iter()
        .map(|p| match p {
            Part::Text(t) => t.chars().filter(|c| c.is_alphabetic()).count(),
            Part::Arg(_) => 0,
        })
        .sum()
}

/// Passar texten mallen? Ger det ifyllda i ordning.
fn fits<'a>(from: &[Part], s: &'a str) -> Option<Vec<(String, &'a str)>> {
    match from {
        [] => s.is_empty().then(Vec::new),
        [Part::Text(t), rest @ ..] => fits(rest, s.strip_prefix(t.as_str())?),
        [Part::Arg(name)] => Some(vec![(name.clone(), s)]),
        [Part::Arg(name), rest @ ..] => {
            let Part::Text(next) = &rest[0] else {
                // Två platser intill varandra går inte att skilja åt: den första får allt
                // fram till nästa text, och resten blir tomma.
                let n = rest.iter().take_while(|p| matches!(p, Part::Arg(_))).count();
                let joined: Vec<Part> = std::iter::once(Part::Arg(name.clone()))
                    .chain(rest[n..].iter().cloned())
                    .collect();
                return fits(&joined, s);
            };
            let mut at = 0;
            while let Some(i) = s[at..].find(next.as_str()) {
                if let Some(mut v) = fits(rest, &s[at + i..]) {
                    v.insert(0, (name.clone(), &s[..at + i]));
                    return Some(v);
                }
                at += i + s[at + i..].chars().next().map_or(1, char::len_utf8);
            }
            None
        }
    }
}

struct Catalog {
    fixed: HashMap<String, &'static str>,
    patterns: Vec<Pattern>,
}

/// Minsta antal bokstäver i en mall, så att den inte passar vad som helst.
const MIN_WEIGHT: usize = 3;

/// Under den här gränsen passar en mall (`{} och {}`, `{} har {}`) det mesta. Den
/// prövas sist, när hela meningen och dess delar inte finns.
const STRONG_WEIGHT: usize = 8;

fn unescape(parts: Vec<Part>) -> String {
    parts
        .into_iter()
        .map(|p| match p {
            Part::Text(t) => t,
            Part::Arg(a) => format!("{{{a}}}"),
        })
        .collect()
}

/// En hel rad i en rapport har radbyte i koden men inte när den visas rad för rad.
fn with_and_without_newline(e: (String, String)) -> Vec<(String, String)> {
    match (e.0.strip_suffix('\n'), e.1.strip_suffix('\n')) {
        (Some(sv), Some(en)) => vec![(sv.to_string(), en.to_string()), e],
        _ => vec![e],
    }
}

static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    let mut c = Catalog {
        fixed: HashMap::new(),
        patterns: Vec::new(),
    };
    for (name, json) in files() {
        let map: HashMap<String, String> =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("lang/en/{name}.json: {e}"));
        for (sv, en) in map.into_iter().flat_map(with_and_without_newline) {
            let from = parts(&sv);
            let args = from.iter().any(|p| matches!(p, Part::Arg(_)));
            if args {
                c.patterns.push(Pattern {
                    lines: sv.contains('\n'),
                    weight: weight(&from),
                    from,
                    to: parts(&en),
                });
            }
            // Även en text med klamrar kan vara fast (`table inet filter { … }`).
            c.fixed.insert(sv.clone(), Box::leak(en.clone().into_boxed_str()));
            if !args && sv.contains(['{', '}']) {
                let en: &'static str = Box::leak(unescape(parts(&en)).into_boxed_str());
                c.fixed.insert(unescape(parts(&sv)), en);
            }
        }
    }
    c.patterns.retain(|p| p.weight >= MIN_WEIGHT);
    c.patterns.sort_by_key(|p| std::cmp::Reverse(p.weight));
    c
});

/// Översättningen av `s`, om katalogen har någon.
fn look_up(s: &str, depth: u8) -> Option<String> {
    let c = &*CATALOG;
    if let Some(en) = c.fixed.get(s) {
        return Some((*en).to_string());
    }
    if depth > 8 || !s.contains(char::is_alphabetic) {
        return None;
    }
    let part = |s: &str| look_up(s, depth + 1);
    let lines = s.contains('\n');
    let fill = |p: &Pattern| {
        // En mall för en rad gäller inte ett helt stycke.
        if lines && !p.lines {
            return None;
        }
        let args = fits(&p.from, s)?;
        // Mallen gäller en mening längre fram i texten: då finns den första för sig.
        // Bara indrag eller en etikett ("[Varning] pc1") är inget värde: mallen passar då
        // raden utan den.
        let first = args.first().map_or("", |a| a.1);
        let blank = !first.is_empty() && first.trim().is_empty() || first.trim_start().starts_with('[');
        if matches!(p.from[0], Part::Arg(_)) && (first.contains(". ") || blank) {
            return None;
        }
        let to = p.to.iter().map(|x| match x {
            Part::Text(t) => t.clone(),
            Part::Arg(a) => {
                let v = args.iter().find(|(n, _)| n == a).map_or("", |x| x.1);
                part(v).unwrap_or_else(|| v.to_string())
            }
        });
        Some(to.collect::<String>())
    };
    let (strong, weak) = c
        .patterns
        .split_at(c.patterns.partition_point(|p| p.weight >= STRONG_WEIGHT));
    if let Some(en) = strong.iter().find_map(fill) {
        return Some(en);
    }
    // En kort rubrik: "Mall: {}".
    let titled = |p: &&Pattern| matches!(&p.from[0], Part::Text(t) if t.ends_with(": "));
    if let Some(en) = weak.iter().filter(titled).find_map(fill) {
        return Some(en);
    }
    // En hel parentes: " (ansluten 10.0.0.0/24 (eth0))".
    if let Some(inner) = s.trim_start().strip_prefix('(').and_then(|x| x.strip_suffix(')'))
        && inner.matches('(').count() == inner.matches(')').count()
        && let Some(en) = part(inner)
    {
        return Some(format!("{}({en})", &s[..s.len() - s.trim_start().len()]));
    }
    // En rad i en lista: "  1. [Varning] texten (enheten)".
    if !lines {
        let bullet = |c: char| c.is_whitespace() || matches!(c, '.' | '•' | '-');
        let body = s.trim_start_matches(bullet);
        // "1. ", men inte antalet i "3 kommandon; …".
        let digits = body.trim_start_matches(|c: char| c.is_ascii_digit());
        let body = digits
            .strip_prefix(". ")
            .map_or(body, |t| t.trim_start_matches(bullet));
        let (head, body) = match body.strip_prefix('[').and_then(|b| b.split_once("] ")) {
            Some((tag, rest)) => {
                let tag = part(tag).unwrap_or_else(|| tag.to_string());
                (format!("{}[{tag}] ", &s[..s.len() - body.len()]), rest)
            }
            None => (s[..s.len() - body.len()].to_string(), body),
        };
        if body.len() < s.len()
            && let Some(en) = part(body)
        {
            return Some(head + &en);
        }
        let (sentence, end) = s.strip_suffix('.').map_or((s, ""), |t| (t, "."));
        if let Some((text, note)) = sentence.strip_suffix(')').and_then(|t| t.rsplit_once(" ("))
            && let Some(en) = part(text)
        {
            // "gränssnitt eth0 (i pc1)": för kort för en mall.
            let note = match note.strip_prefix("i ") {
                Some(place) if !place.contains(' ') => format!("in {place}"),
                _ => part(note).unwrap_or_else(|| note.to_string()),
            };
            return Some(format!("{en} ({note}){end}"));
        }
    }
    // Sammansatt text: rad för rad, sedan "namn: resten" och mening för mening.
    for sep in ["\n", " | ", ": ", ". ", "; ", ", "] {
        if s.contains(sep) {
            let done: Vec<Option<String>> = if sep == ": " {
                let (a, b) = s.split_once(sep)?;
                vec![part(a), part(b)]
            } else {
                s.split(sep).map(part).collect()
            };
            if done.iter().any(Option::is_some) {
                let old: Vec<&str> = if sep == ": " {
                    s.splitn(2, sep).collect()
                } else {
                    s.split(sep).collect()
                };
                let v: Vec<String> = old
                    .iter()
                    .zip(done)
                    .map(|(o, d)| d.unwrap_or_else(|| (*o).to_string()))
                    .collect();
                return Some(v.join(sep));
            }
        }
    }
    // Skiljetecken och blanksteg i ändarna.
    let core =
        s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '.' | ':' | '…' | '(' | ')' | '•' | '-'));
    if core.len() < s.len() && !core.is_empty() {
        let at = s.find(core)?;
        if let Some(en) = part(core) {
            return Some(format!("{}{en}{}", &s[..at], &s[at + core.len()..]));
        }
    }
    weak.iter().find_map(fill)
}

/// Så många ifyllda texter sparas innan minnet töms.
const MEMO: usize = 4000;
static SEEN: LazyLock<Mutex<HashMap<String, Option<String>>>> = LazyLock::new(Default::default);

fn cached(s: &str) -> Option<String> {
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = seen.get(s) {
        return v.clone();
    }
    let v = look_up(s, 0);
    if seen.len() >= MEMO {
        seen.clear();
    }
    seen.insert(s.to_string(), v.clone());
    v
}

/// En fast text på det valda språket.
pub fn tr(s: &'static str) -> &'static str {
    if !english() {
        return s;
    }
    CATALOG.fixed.get(s).copied().unwrap_or(s)
}

/// En ifylld text på det valda språket.
pub fn trf(s: String) -> String {
    if !english() {
        return s;
    }
    cached(&s).unwrap_or(s)
}

/// Text från resten av programmet på det valda språket.
pub fn trl(s: &str) -> Cow<'_, str> {
    if !english() {
        return Cow::Borrowed(s);
    }
    cached(s).map_or(Cow::Borrowed(s), Cow::Owned)
}

/// Översätter alltid, oberoende av valet (för tester och för export).
pub fn to_english(s: &str) -> String {
    look_up(s, 0).unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
#[path = "i18n_tests.rs"]
mod tests;
