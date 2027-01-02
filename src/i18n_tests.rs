use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    std::env::var_os("I18N_ROOT").map_or_else(|| env!("CARGO_MANIFEST_DIR").into(), PathBuf::from)
}

/// En text i källkoden.
#[derive(Debug)]
struct Literal {
    line: usize,
    text: String,
    /// Står den i `tr("…")`, `trf(format!("…"))` eller `say!("…")`?
    marked: bool,
}

/// Texterna i en källfil, utan kommentarer och utan testmodulen sist.
fn literals(src: &str) -> Vec<Literal> {
    // `mod tests;` högt upp är bara en rad; `mod tests {` är resten av filen.
    let end = src
        .match_indices("#[cfg(test)]\nmod ")
        .find(|(i, m)| {
            src[i + m.len()..]
                .lines()
                .next()
                .is_some_and(|l| l.ends_with('{'))
        })
        .map_or(src.len(), |(i, _)| i);
    let c: Vec<char> = src[..end].chars().collect();
    let (mut i, mut line, mut out) = (0, 1, Vec::new());
    let mut code = String::new();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    while i < c.len() {
        match at(i) {
            '\n' => {
                line += 1;
                i += 1;
            }
            '/' if at(i + 1) == '/' => {
                while i < c.len() && at(i) != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == '*' => {
                while i < c.len() && !(at(i) == '*' && at(i + 1) == '/') {
                    line += usize::from(at(i) == '\n');
                    i += 1;
                }
                i += 2;
            }
            '\'' => {
                // Tecken eller livstid.
                if at(i + 1) == '\\' {
                    i += 2;
                    while at(i) != '\'' || at(i - 1) == '\\' && at(i - 2) != '\\' {
                        i += 1;
                    }
                    i += 1;
                } else if at(i + 2) == '\'' {
                    i += 3;
                } else {
                    i += 1;
                }
                code.push('\'');
            }
            'r' if (at(i + 1) == '"' || at(i + 1) == '#' && matches!(at(i + 2), '"' | '#'))
                && !code.ends_with(|c: char| c.is_alphanumeric() || c == '_') =>
            {
                let start = line;
                let mut hashes = 0;
                i += 1;
                while at(i) == '#' {
                    hashes += 1;
                    i += 1;
                }
                i += 1;
                let mut text = String::new();
                while i < c.len() && !(at(i) == '"' && (1..=hashes).all(|k| at(i + k) == '#')) {
                    line += usize::from(at(i) == '\n');
                    text.push(at(i));
                    i += 1;
                }
                i += 1 + hashes;
                out.push(literal(start, text, &code));
                code.push('"');
            }
            '"' => {
                let start = line;
                let mut text = String::new();
                i += 1;
                while i < c.len() && at(i) != '"' {
                    if at(i) == '\\' {
                        i += 1;
                        match at(i) {
                            'n' => text.push('\n'),
                            't' => text.push('\t'),
                            'r' => text.push('\r'),
                            '0' => text.push('\0'),
                            'u' => {
                                let hex: String = c[i + 2..].iter().take_while(|c| **c != '}').collect();
                                i += hex.len() + 2;
                                text.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                            }
                            'x' => {
                                let hex: String = c[i + 1..i + 3].iter().collect();
                                i += 2;
                                text.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                            }
                            '\n' => {
                                while at(i).is_whitespace() {
                                    line += usize::from(at(i) == '\n');
                                    i += 1;
                                }
                                continue;
                            }
                            x => text.push(x),
                        }
                        i += 1;
                    } else {
                        line += usize::from(at(i) == '\n');
                        text.push(at(i));
                        i += 1;
                    }
                }
                i += 1;
                out.push(literal(start, text, &code));
                code.push('"');
            }
            x => {
                if !x.is_whitespace() {
                    code.push(x);
                }
                i += 1;
            }
        }
    }
    out
}

fn literal(line: usize, text: String, before: &str) -> Literal {
    let marked = ["tr(", "trf(format!(", "say!(", "say_err!("].iter().any(|m| {
        before
            .strip_suffix(m)
            .is_some_and(|b| !b.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.'))
    });
    Literal { line, text, marked }
}

const WORDS: &[&str] = &[
    "och", "inte", "kan", "ett", "som", "till", "med", "av", "den", "det", "finns", "inga", "ingen", "inget",
    "saknas", "utan", "bara", "redan", "eller", "alla", "vid", "mellan", "datorn", "noden", "enheten",
    "svarar", "kabeln", "vill",
];

/// Ser texten ut att vara svenska som någon läser?
fn swedish(s: &str) -> bool {
    let words: Vec<String> = s
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let odd = words
        .iter()
        .any(|w| w.contains(['å', 'ä', 'ö']) && w != "nätlabb");
    odd || words.len() > 1 && words.iter().any(|w| WORDS.contains(&w.as_str()))
}

/// Som [`swedish`], men för engelsk text: utan platserna och orden som finns i båda språken.
fn swedish_left(s: &str) -> bool {
    let mut text = String::new();
    for p in parts(s) {
        if let Part::Text(t) = p {
            text.push_str(&t);
        }
        text.push(' ');
    }
    let words = text.split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'));
    let rest: Vec<&str> = words
        .filter(|w| {
            // Värden, flaggor och egennamn som är likadana på båda språken.
            let same = [
                "tillåt", "neka", "avvisa", "VÄRDE", "Borås", "vid", "med", "till", "fil",
            ];
            !same.iter().any(|x| x.eq_ignore_ascii_case(w)) && !w.starts_with("--")
        })
        .collect();
    swedish(&rest.join(" "))
}

/// Meddelandena i ett skalskript: citerade texter efter `fail` och `echo`, med
/// variablerna som `{}`.
fn script_texts(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in s.lines().filter(|l| !l.trim_start().starts_with('#')) {
        for cmd in ["fail \"", "echo \"", "echo '", "die \"", "say \""] {
            for (i, _) in l.match_indices(cmd) {
                let quote = cmd.chars().last().unwrap();
                let rest = &l[i + cmd.len()..];
                let Some(end) = rest.find(quote) else { continue };
                let mut text = String::new();
                let mut c = rest[..end].chars().peekable();
                while let Some(x) = c.next() {
                    if x == '$' {
                        if c.peek() == Some(&'{') {
                            for y in c.by_ref() {
                                if y == '}' {
                                    break;
                                }
                            }
                        } else {
                            while c.peek().is_some_and(|y| y.is_alphanumeric() || *y == '_') {
                                c.next();
                            }
                        }
                        text.push_str("{}");
                    } else {
                        text.push(x);
                    }
                }
                let text = text.strip_prefix("Nätlabb: ").unwrap_or(&text).to_string();
                out.push(text);
            }
        }
    }
    out
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    for p in v {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.is_dir() {
            sources(&p, out);
        } else if name.ends_with(".rs") && !name.contains("tests") && !name.starts_with("i18n") {
            out.push(p);
        }
    }
}

pub(super) fn catalog_files(root: &Path) -> Vec<(String, String)> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(root.join("lang/en"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v.iter()
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(p).unwrap())
        })
        .collect()
}

/// Katalogen från disk: nyckel, översättning och fil.
fn catalog() -> BTreeMap<String, (String, String)> {
    let mut all: BTreeMap<String, (String, String)> = BTreeMap::new();
    for e in std::fs::read_dir(root().join("lang/en")).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let m: BTreeMap<String, String> = serde_json::from_str(&std::fs::read_to_string(&p).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        for (k, v) in m {
            if let Some((other, file)) = all.get(&k) {
                assert_eq!(*other, v, "{k:?} översätts olika i {file} och {name}");
            }
            all.insert(k, (v, name.clone()));
        }
    }
    all
}

/// Texterna som medvetet inte översätts: `lang/ignore.txt`, en per rad (`\n` för radbyte).
fn ignored() -> BTreeSet<String> {
    std::fs::read_to_string(root().join("lang/ignore.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with("##"))
        .map(String::from)
        .collect()
}

/// (fil:rad, text) för allt som saknar översättning. `only` = bara de filerna.
fn missing(only: &[String]) -> Vec<(String, String)> {
    let (have, skip) = (catalog(), ignored());
    let mut files = Vec::new();
    sources(&root().join("src"), &mut files);
    let mut out = Vec::new();
    for f in files {
        let name = f.strip_prefix(root()).unwrap().to_string_lossy().into_owned();
        if !only.is_empty() && !only.contains(&name) {
            continue;
        }
        for l in literals(&std::fs::read_to_string(&f).unwrap()) {
            let script = l.text.starts_with("#!") || l.text.contains("\nfail()") || l.text.contains("set -e");
            let texts = if script {
                script_texts(&l.text)
            } else {
                vec![l.text.clone()]
            };
            for text in texts {
                let wanted = l.marked && text.contains(char::is_alphabetic) || swedish(&text) || {
                    // Flera ord, varav ett bara finns på svenska: "Ramen {a} -> {b}: Ethernet".
                    let w: Vec<&str> = text
                        .split_whitespace()
                        .filter(|w| !w.contains(['/', '_', '=']))
                        .collect();
                    let core = |w: &str| w.trim_matches(|c: char| !c.is_alphanumeric()).to_lowercase();
                    w.len() > 1 && w.iter().any(|w| only_swedish().contains(&core(w)))
                };
                if wanted && !have.contains_key(&text) && !skip.contains(&text.replace('\n', "\\n")) {
                    out.push((format!("{name}:{}", l.line), text));
                }
            }
        }
    }
    out
}

/// All svensk text har en engelsk översättning. Kör testet med
/// `I18N_FILES="src/a.rs src/b.rs"` för att bara se några filer.
#[test]
fn allt_ar_oversatt() {
    let only: Vec<String> = std::env::var("I18N_FILES")
        .unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect();
    let m = missing(&only);
    let list: String = m
        .iter()
        .map(|(at, s)| format!("{at}\t{}\n", serde_json::to_string(s).unwrap()))
        .collect();
    if let Some(f) = std::env::var_os("I18N_OUT") {
        std::fs::write(f, &list).unwrap();
        return;
    }
    assert!(
        m.is_empty(),
        "{} texter saknar översättning i lang/en:\n{list}",
        m.len()
    );
}

/// Samma ifyllda värden i båda språken, och ingen svenska kvar i det engelska.
#[test]
fn oversattningarna_ar_rimliga() {
    let args = |s: &str| -> BTreeSet<String> {
        parts(s)
            .into_iter()
            .filter_map(|p| match p {
                Part::Arg(a) => Some(a),
                Part::Text(_) => None,
            })
            .collect()
    };
    let mut bad = Vec::new();
    for (sv, (en, file)) in catalog() {
        if en.trim().is_empty() {
            bad.push(format!("{file}: {sv:?} är tom"));
        }
        if !args(&en).is_subset(&args(&sv)) {
            bad.push(format!("{file}: {sv:?} har andra värden i översättningen {en:?}"));
        }
        if sv.starts_with(' ') != en.starts_with(' ') || sv.ends_with(' ') != en.ends_with(' ') {
            bad.push(format!("{file}: {sv:?} har andra blanksteg i ändarna än {en:?}"));
        }
        let quoted = |s: &str| s.contains('"') || s.contains('`') || s.contains('\'');
        if en != sv && !quoted(&en) && swedish_left(&en) {
            bad.push(format!("{file}: {en:?} ser ut att vara svenska"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// `catalog!` i i18n.rs tar med alla filer i lang/en.
#[test]
fn katalogen_har_alla_filer() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(root().join("lang/en"))
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            (p.extension()? == "json").then(|| p.file_stem().unwrap().to_string_lossy().into_owned())
        })
        .collect();
    let included: BTreeSet<String> = FILES.iter().map(|(name, _)| (*name).to_string()).collect();
    assert_eq!(included, on_disk, "lägg till filen i catalog! i src/i18n.rs");
}

#[test]
fn mallar_kanns_igen_ifyllda() {
    let p = |a: &str, b: &str| Pattern {
        from: parts(a),
        to: parts(b),
        lines: false,
        weight: weight(&parts(a)),
    };
    let x = p(
        "{}: datorn {namn} finns inte i {:>3}.",
        "{}: the computer {namn} is not in {1}.",
    );
    let args = fits(&x.from, "pc1: datorn labb: två finns inte i listan.").unwrap();
    assert_eq!(
        args.iter().map(|a| (a.0.as_str(), a.1)).collect::<Vec<_>>(),
        [("0", "pc1"), ("namn", "labb: två"), ("1", "listan")]
    );
    assert!(fits(&x.from, "pc1: datorn finns").is_none());
    assert_eq!(
        parts("{{a}} {b:?}"),
        [Part::Text("{a} ".into()), Part::Arg("b".into())]
    );
    // Två platser intill varandra: den första får allt.
    assert_eq!(fits(&parts("{a}{b} x"), "12 x"), Some(vec![("a".into(), "12")]));
}

#[test]
fn spraket_foljer_systemet() {
    let env = |v: &'static [(&str, &str)]| {
        system_is_english(|k| v.iter().find(|x| x.0 == k).map(|x| x.1.to_string()))
    };
    assert!(!env(&[]) && !env(&[("LANG", "C.UTF-8")]) && !env(&[("LANG", "sv_SE.UTF-8")]));
    assert!(env(&[("LANG", "en_US.UTF-8")]) && env(&[("LANG", "de_DE")]));
    assert!(!env(&[("LANG", "en_US.UTF-8"), ("LC_ALL", "sv_SE.UTF-8")]));
    assert!(!env(&[("LANG", "en_US.UTF-8"), ("LANGUAGE", "sv:en")]));
}

/// Ord som bara finns i katalogens svenska: de hör inte hemma i en engelsk mening.
fn only_swedish() -> &'static BTreeSet<String> {
    static WORDS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        let words = |s: &str| -> BTreeSet<String> {
            let text: String = parts(s)
                .into_iter()
                .map(|p| if let Part::Text(t) = p { t } else { " ".into() })
                .collect();
            text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
                .filter(|w| w.len() > 2 && w.chars().all(char::is_alphabetic))
                .map(str::to_lowercase)
                .collect()
        };
        let (mut sv, mut en) = (BTreeSet::new(), BTreeSet::new());
        for (k, (v, _)) in catalog() {
            sv.extend(words(&k));
            en.extend(words(&v));
        }
        sv.difference(&en).cloned().collect()
    });
    &WORDS
}

/// Svenska som finns kvar i det översatta. Namnen i ritningen räknas inte.
fn left(s: &str, names: &BTreeSet<String>) -> Option<String> {
    let en = to_english(s);
    let bad: Vec<&str> = en
        .lines()
        .filter(|l| {
            let words: String = l
                .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'))
                .filter(|w| !names.contains(*w))
                .collect::<Vec<_>>()
                .join(" ");
            // Småorden i förhandsgranskningen: "rutt … (i pc1)" och "fil …".
            let one = l
                .split_whitespace()
                .filter(|w| !w.contains(['/', '@', '.']) || w.ends_with('.'))
                .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
                .filter(|w| !names.contains(*w))
                .any(|w| only_swedish().contains(&w.to_lowercase()));
            one || swedish_left(&words) || l.contains(" (i ") || l.trim_start().starts_with("fil /")
        })
        .collect();
    (!bad.is_empty()).then(|| bad.join("\n"))
}

/// Programmets riktiga text för alla mallar, kurser och fel blir engelska, även där
/// en mening är hopsatt av flera delar.
#[test]
fn riktig_text_blir_engelsk() {
    use crate::backend::{ApplyResult, Failure, Skipped, TeardownResult};
    use crate::model::{ServiceEngine, ServiceKind};
    use crate::{academy, faulttest, packetflow, pathtrace, plan, report, templates, validate};
    let mut texts: Vec<(String, String)> = Vec::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut add = |from: &str, s: &str| texts.push((from.to_string(), s.to_string()));
    // Varningarna om program som saknas syns bara på en dator utan dem.
    for kind in ServiceKind::ALL {
        for e in ServiceEngine::ALL.into_iter().filter(|e| e.suits(kind)) {
            let (k, e, package) = (kind.label(), e.label(), e.package());
            let who = format!("{k} ({e}) i r1");
            add(
                "program saknas",
                &format!("{e} är inte installerat, så {who} kan inte startas. Installera paketet {package}."),
            );
            add("start", &format!("startar {k} ({e}) på r1"));
        }
    }
    add(
        "program saknas",
        "FRR är inte installerat, så OSPF och BGP i r1 startas inte. Installera paketet frr.",
    );
    for (ignored, unreachable) in [(0, vec![]), (4, vec!["r1".to_string()])] {
        let cmd = Failure {
            pos: Default::default(),
            step_title: "Gränssnitt".into(),
            argv: vec!["ip".into(), "link".into()],
            res: None,
            stderr: "File exists".into(),
        };
        let down = TeardownResult {
            executed: 14,
            ignored,
            skipped: vec![Skipped {
                res: None,
                argv: vec![],
                reason: "br0 finns men skapades inte av Nätlabb – lämnas kvar".into(),
            }],
            failures: vec![cmd.clone()],
            unreachable,
            ..Default::default()
        };
        add("rivning", &down.report());
        let mut up = ApplyResult::default();
        up.failures.push(cmd.clone());
        up.rollback_failed.push(cmd);
        up.restored = ignored > 0;
        up.ok = ignored == 0;
        add("bygge", &up.report());
    }
    for t in templates::all() {
        let topo = (t.build)();
        let at = |x: &str| format!("mall {} {x}", t.id);
        for n in &topo.nodes {
            names.insert(n.name.clone());
        }
        add(&at("titel"), t.title);
        add(&at("text"), t.description);
        add(&at("anteckning"), &topo.notes);
        for p in validate::validate(&topo) {
            add(&at("kontroll"), &p.message);
        }
        let opts = plan::PlanOptions::default();
        for s in &plan::build_plan(&topo, &opts).steps {
            add(&at("steg"), &s.title);
        }
        add(
            &at("förhandsgranskning"),
            &crate::preview::preview(None, &topo, &opts, None, None).to_text(false),
        );
        for f in faulttest::choices(&topo) {
            add(&at("feltest"), &faulttest::label(&topo, &f));
        }
        for f in pathtrace::troubleshoot(&topo, None) {
            add(&at("felsökning"), &pathtrace::report_findings(&topo, &[f]));
        }
        let hosts: Vec<_> = topo
            .nodes
            .iter()
            .filter(|n| n.kind == crate::model::NodeKind::Host)
            .collect();
        for (a, b) in hosts
            .iter()
            .zip(hosts.iter().rev())
            .filter(|(a, b)| a.id != b.id)
            .take(3)
        {
            if let Ok(tr) = pathtrace::trace(&topo, a.id, &b.name, None) {
                add(&at("vägspårning"), &pathtrace::report(&topo, &tr));
            }
            if let Ok(f) = packetflow::simulate_ping(&topo, a.id, &b.name, None) {
                add(&at("paketflöde"), &f.summary);
                for s in &f.steps {
                    add(&at("paketflöde"), &s.text);
                }
            }
        }
        // Rapporten: hela raden är en mall, eller texten mellan taggarna. Stilen är inte text.
        let pieces = |l: &str| -> Vec<String> {
            l.split('>')
                .map(|p| p.split('<').next().unwrap_or_default().trim().to_string())
                .filter(|s| !s.is_empty() && !s.contains(['{', ';']))
                .collect()
        };
        for line in report::html(&topo, "2026-01-01").lines() {
            if pieces(&to_english(line))
                .iter()
                .any(|s| left(s, &names).is_some())
            {
                for s in pieces(line) {
                    add(&at("rapport"), &s);
                }
            }
        }
    }
    for c in academy::courses() {
        add(&format!("kurs {}", c.id), &c.title);
        for l in &c.lessons {
            let t = l.start_topology();
            names.extend(t.nodes.iter().map(|n| n.name.clone()));
            for s in [&l.title, &l.intro] {
                add(&format!("övning {}", l.id), s);
            }
            for task in &l.tasks {
                for s in [&task.text, &task.hint, &task.solution_text] {
                    add(&format!("övning {}", l.id), s);
                }
                if let academy::GoalStatus::NotYet(why) = academy::evaluate(&task.goal, &t, None) {
                    add(&format!("övning {} läge", l.id), &why);
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    let bad: Vec<String> = texts
        .iter()
        .filter(|(_, s)| seen.insert(s.clone()))
        .filter_map(|(at, s)| left(s, &names).map(|l| format!("{at}: {l}")))
        .collect();
    if let Some(f) = std::env::var_os("I18N_LEFT") {
        std::fs::write(f, bad.join("\n") + "\n").unwrap();
    }
    assert!(
        bad.is_empty(),
        "{} texter har svenska kvar:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// `I18N_TEXT="…" cargo test prova_en_text -- --ignored --nocapture` visar en översättning.
#[test]
#[ignore = "verktyg för den som översätter"]
fn prova_en_text() {
    println!("{}", to_english(&std::env::var("I18N_TEXT").unwrap_or_default()));
}

/// Mallen för en senare mening får inte svälja de tidigare.
#[test]
fn varje_mening_far_sin_mall() {
    assert_eq!(
        to_english("pc1 når inte pc2 än. `pc2` har ingen adress att pinga. Ge den en adress först."),
        "pc1 cannot reach pc2 yet. `pc2` has no address to ping. Give it an address first."
    );
    assert_eq!(
        to_english("Mall: Brandvägg med DMZ"),
        "Template: Firewall with DMZ"
    );
    assert_eq!(
        to_english("  1. [Varning] pc1 har ingen adress. (pc1)"),
        "  1. [Warning] pc1 has no address. (pc1)"
    );
}

/// Menyerna och etiketterna ligger i tabeller med korta ord som `allt_ar_oversatt`
/// inte känner igen som svenska.
#[test]
fn menyer_och_etiketter_har_engelska() {
    use crate::{actions, model, scenario};
    let mut all: Vec<&str> = Vec::new();
    for d in actions::DEFS {
        all.push(d.text);
        all.extend(d.hover);
    }
    for m in actions::MENUS {
        all.push(m.title);
        all.extend(m.items.iter().filter_map(|i| match i {
            actions::Item::Label(l) => Some(*l),
            _ => None,
        }));
    }
    all.extend(model::NodeKind::ALL.iter().map(|k| k.label()));
    all.extend(model::Appliance::ALL.iter().map(|k| k.label()));
    all.extend(model::ServiceKind::ALL.iter().map(|k| k.label()));
    all.extend(model::FirewallAction::ALL.iter().map(|k| k.label()));
    all.extend(scenario::FaultKind::ALL.iter().map(|k| k.label()));
    let same = [
        "Azure…",
        "AWS…",
        "Svenska",
        "English",
        "Router",
        "Switch (Open vSwitch)",
        "Språk / Language",
    ];
    let missing: Vec<&str> = all
        .into_iter()
        .filter(|s| !same.contains(s) && !CATALOG.fixed.contains_key(*s))
        .collect();
    assert!(missing.is_empty(), "saknar engelska: {missing:?}");
}
