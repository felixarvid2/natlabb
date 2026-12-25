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
    /// Står den i `tr("…")` eller `trf(format!("…"))`?
    marked: bool,
}

/// Texterna i en källfil, utan kommentarer och utan testmodulen sist.
fn literals(src: &str) -> Vec<Literal> {
    let end = src.find("#[cfg(test)]\nmod ").unwrap_or(src.len());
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
    let marked = ["tr(", "trf(format!("].iter().any(|m| {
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
        } else if name.ends_with(".rs") && !name.contains("test") && !name.starts_with("i18n") {
            out.push(p);
        }
    }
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
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.replace("\\n", "\n"))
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
                let wanted = l.marked && text.contains(char::is_alphabetic) || swedish(&text);
                if wanted && !have.contains_key(&text) && !skip.contains(&text) {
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
        if en != sv && !quoted(&en) && swedish(&en) {
            bad.push(format!("{file}: {en:?} ser ut att vara svenska"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn mallar_kanns_igen_ifyllda() {
    let p = |a: &str, b: &str| Pattern {
        from: parts(a),
        to: parts(b),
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
    assert_eq!(
        fits(&parts("{a}{b} x"), "12 x"),
        None,
        "två platser intill varandra går inte att skilja"
    );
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
