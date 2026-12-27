//! Tolkar Junos (`show configuration`, både med klamrar och som
//! `display set`). Allt görs först om till rader i set-form, sedan används
//! `inactive:`/`deactivate` och `apply-groups`. Indata är opålitlig: rader med
//! hemligheter kastas direkt (bara sorten räknas) och allt är begränsat.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::device::{secret_value, secret_word};

const MAX_LINES: usize = 20_000;
const MAX_STMTS: usize = 20_000;
const MAX_DEPTH: usize = 24;
const MAX_WORDS: usize = 40;
const MAX_WORD: usize = 200;

/// En inställning i set-form, utan `set`.
#[derive(Clone, Debug, PartialEq)]
pub struct Stmt {
    pub p: Vec<String>,
    pub no: usize,
}

impl Stmt {
    pub fn text(&self) -> String {
        let w: Vec<String> = self
            .p
            .iter()
            .map(|w| {
                if w.contains(char::is_whitespace) {
                    format!("\"{w}\"")
                } else {
                    w.clone()
                }
            })
            .collect();
        format!("set {}", w.join(" "))
    }
}

/// Vad läsningen gav.
#[derive(Debug, Default)]
pub struct Read {
    pub stmts: Vec<Stmt>,
    /// Antal rader med hemligheter.
    pub secrets: BTreeMap<&'static str, usize>,
    /// Rad, text och varför.
    pub notes: Vec<(usize, String, String)>,
    /// Rader i avstängda avsnitt.
    pub ignored: usize,
}

/// Sorten av hemlighet i raden, om någon.
fn secret(p: &[String]) -> Option<&'static str> {
    let has = |w: &str| p.iter().any(|x| x == w);
    if p.first().is_some_and(|w| w == "snmp")
        && (has("community") || has("usm") || has("v3") || has("trap-group"))
    {
        return Some("SNMP-community eller SNMP-användare");
    }
    if p.first().is_some_and(|w| w == "policy-options") {
        return None;
    }
    // Fritext: bara tydliga ord, så att en beskrivning inte försvinner i onödan.
    if let Some(at) = p.iter().position(|w| w == "description") {
        let text = p[at + 1..].join(" ").to_ascii_lowercase();
        let found = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '$'))
            .any(|w| ["password", "passwd", "secret", "passphrase", "psk"].contains(&w))
            || p[at + 1..].iter().any(|w| secret_value(w));
        return found.then_some("lösenord eller hash");
    }
    let named = p
        .iter()
        .any(|w| w.split_whitespace().any(secret_word) || secret_value(w));
    let md5 = has("md5") || has("simple-password") || has("auth-data");
    if named || md5 {
        return Some(
            if p.iter()
                .any(|w| w.contains("password") || w.contains("secret") || secret_value(w))
            {
                "lösenord eller hash"
            } else {
                "nyckel"
            },
        );
    }
    None
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Open,
    Close,
    Semi,
    ListOpen,
    ListClose,
}

/// Delar texten i ord och skiljetecken med radnummer.
fn tokens(text: &str) -> Vec<(Tok, usize)> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    let mut line = 1usize;
    while let Some(c) = chars.next() {
        if line > MAX_LINES || out.len() > MAX_STMTS * 8 {
            break;
        }
        match c {
            '\n' => line += 1,
            c if c.is_whitespace() || c.is_control() => {}
            '#' => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if c == '\n' {
                        line += 1;
                    }
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            '{' => out.push((Tok::Open, line)),
            '}' => out.push((Tok::Close, line)),
            ';' => out.push((Tok::Semi, line)),
            '[' => out.push((Tok::ListOpen, line)),
            ']' => out.push((Tok::ListClose, line)),
            '"' => {
                let mut w = String::new();
                let start = line;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        // En sträng slutar på samma rad.
                        '\n' => {
                            line += 1;
                            break;
                        }
                        '\\' => {
                            if let Some(n) = chars.next()
                                && w.len() < MAX_WORD
                            {
                                w.push(n);
                            }
                        }
                        c if !c.is_control() && w.len() < MAX_WORD => w.push(c),
                        _ => {}
                    }
                }
                out.push((Tok::Word(w), start));
            }
            c => {
                let mut w = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n.is_whitespace() || n.is_control() || matches!(n, '{' | '}' | ';' | '"') {
                        break;
                    }
                    // `[` och `]` skiljer bara när de står för sig, så att
                    // IPv6-adresser och namn inte delas.
                    if matches!(n, '[' | ']') && w.len() < 2 {
                        break;
                    }
                    if n == ']' {
                        break;
                    }
                    chars.next();
                    if w.len() < MAX_WORD {
                        w.push(n);
                    }
                }
                out.push((Tok::Word(w), line));
            }
        }
    }
    out
}

impl Read {
    fn note(&mut self, no: usize, text: &str, why: &str) {
        if self.notes.len() < 200 {
            self.notes
                .push((no, text.chars().take(100).collect(), why.into()));
        }
    }

    fn emit(&mut self, p: Vec<String>, no: usize) {
        if p.is_empty() {
            return;
        }
        if let Some(kind) = secret(&p) {
            *self.secrets.entry(kind).or_default() += 1;
            // Gränssnittet eller grannen finns ändå: behåll det före
            // autentiseringen, så att det inte tappas tyst.
            let auth = p.iter().position(|w| {
                matches!(
                    w.as_str(),
                    "authentication" | "authentication-key" | "hello-authentication-key"
                )
            });
            if let Some(at) = auth.filter(|&at| at > 2 && p[0] != "system") {
                let head = Stmt {
                    p: p[..at].to_vec(),
                    no,
                };
                if secret(&head.p).is_none() && !self.stmts.iter().any(|s| s.p == head.p) {
                    self.note(no, &head.text(), "autentiseringen togs inte med: sätt den själv");
                    self.stmts.push(head);
                }
            }
            return;
        }
        if self.stmts.len() >= MAX_STMTS {
            return;
        }
        self.stmts.push(Stmt { p, no });
    }
}

/// Klammerformen.
fn braces(text: &str, out: &mut Read) {
    // Avsnittens ord och om de är avstängda.
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut list: Option<Vec<String>> = None;
    // Avsnitt som är för djupa hoppas över.
    let mut too_deep = 0usize;
    for (t, no) in tokens(text) {
        match t {
            Tok::Word(w) => match &mut list {
                Some(l) => {
                    if l.len() < MAX_WORDS {
                        l.push(w);
                    }
                }
                None => {
                    if words.len() < MAX_WORDS {
                        words.push(w);
                    }
                }
            },
            Tok::ListOpen => list = Some(Vec::new()),
            Tok::ListClose => {
                if let Some(l) = list.take() {
                    // Listan hör till raden; `;` avslutar den.
                    let mut off = stack.iter().any(|s| s.1);
                    let mut head = std::mem::take(&mut words);
                    off |= strip_marks(&mut head);
                    if off || too_deep > 0 {
                        out.ignored += 1;
                        continue;
                    }
                    for item in l {
                        let mut p = path.clone();
                        p.extend(head.iter().cloned());
                        p.push(item);
                        out.emit(p, no);
                    }
                }
            }
            Tok::Semi => {
                let mut w = std::mem::take(&mut words);
                if w.is_empty() {
                    continue;
                }
                let inactive = strip_marks(&mut w);
                if too_deep > 0 {
                    continue;
                }
                if inactive || stack.iter().any(|s| s.1) {
                    out.ignored += 1;
                    if inactive {
                        let mut p = path.clone();
                        p.extend(w);
                        if secret(&p).is_none() {
                            out.note(no, &Stmt { p, no }.text(), "avstängd med inactive");
                        }
                    }
                    continue;
                }
                let mut p = path.clone();
                p.extend(w);
                out.emit(p, no);
            }
            Tok::Open => {
                let mut w = std::mem::take(&mut words);
                let inactive = strip_marks(&mut w);
                if stack.len() >= MAX_DEPTH || path.len() + w.len() > MAX_WORDS {
                    if too_deep == 0 {
                        out.note(no, "{", "för djupt avsnitt");
                    }
                    too_deep += 1;
                    continue;
                }
                if inactive {
                    let mut p = path.clone();
                    p.extend(w.iter().cloned());
                    if secret(&p).is_none() {
                        out.note(no, &Stmt { p, no }.text(), "avstängd med inactive");
                    }
                }
                stack.push((w.len(), inactive));
                path.extend(w);
            }
            Tok::Close => {
                words.clear();
                list = None;
                if too_deep > 0 {
                    too_deep -= 1;
                } else if let Some((n, _)) = stack.pop() {
                    path.truncate(path.len().saturating_sub(n));
                }
            }
        }
    }
    if !stack.is_empty() || !words.is_empty() {
        out.note(0, "", "texten slutar mitt i ett avsnitt");
    }
}

/// Tar bort `inactive:` och `protect:` först i raden; sant om den är avstängd.
fn strip_marks(w: &mut Vec<String>) -> bool {
    let mut off = false;
    while let Some(first) = w.first() {
        match first.as_str() {
            "inactive:" => off = true,
            "protect:" | "replace:" => {}
            _ => break,
        }
        w.remove(0);
    }
    off
}

/// `display set`-formen.
fn sets(text: &str, out: &mut Read) {
    let mut off: Vec<(Vec<String>, usize)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        if i >= MAX_LINES {
            out.note(i, "", "bara de första raderna lästes");
            break;
        }
        let no = i + 1;
        let line = raw.trim();
        let (cmd, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if !matches!(cmd, "set" | "deactivate" | "activate") {
            continue;
        }
        let mut p = Vec::new();
        let mut list: Option<Vec<String>> = None;
        for (t, _) in tokens(rest) {
            match t {
                Tok::Word(w) => match &mut list {
                    Some(l) if l.len() < MAX_WORDS => l.push(w),
                    Some(_) => {}
                    None if p.len() < MAX_WORDS => p.push(w),
                    None => {}
                },
                Tok::ListOpen => list = Some(Vec::new()),
                _ => {}
            }
        }
        match cmd {
            "set" => match list {
                Some(l) => {
                    for item in l {
                        let mut q = p.clone();
                        q.push(item);
                        out.emit(q, no);
                    }
                }
                None => out.emit(p, no),
            },
            "deactivate" if !p.is_empty() => off.push((p, no)),
            _ => {}
        }
    }
    for (p, no) in off {
        let before = out.stmts.len();
        out.stmts.retain(|s| !s.p.starts_with(&p));
        out.ignored += before - out.stmts.len();
        if secret(&p).is_none() {
            out.note(no, &Stmt { p, no }.text(), "avstängd med deactivate");
        }
    }
}

/// `<ge-*>` mot ett namn: `*` och `?` som i Junos.
fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < n.len() {
        if i < p.len() && (p[i] == '?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

fn wildcard(w: &str) -> Option<&str> {
    w.strip_prefix('<').and_then(|w| w.strip_suffix('>'))
}

/// Ord utan värde: två sådana inställningar krockar inte med varandra.
const FLAGS: [&str; 6] = [
    "passive",
    "disable",
    "no-preempt",
    "preempt",
    "primary",
    "preferred",
];

/// Det en inställning "handlar om": allt utom värdet sist.
fn key(p: &[String]) -> &[String] {
    match p.last() {
        Some(l) if FLAGS.contains(&l.as_str()) => p,
        Some(_) => &p[..p.len() - 1],
        None => p,
    }
}

/// Ärver in `groups` enligt `apply-groups`. Egna inställningar går före, och
/// en grupp på en djupare nivå går före en på en grundare.
fn apply_groups(out: &mut Read) {
    let mut groups: BTreeMap<String, Vec<Stmt>> = BTreeMap::new();
    let mut applies: Vec<(Vec<String>, String, usize)> = Vec::new();
    let mut main = Vec::new();
    for s in std::mem::take(&mut out.stmts) {
        if s.p.first().is_some_and(|w| w == "groups") && s.p.len() > 2 {
            groups.entry(s.p[1].clone()).or_default().push(Stmt {
                p: s.p[2..].to_vec(),
                no: s.no,
            });
            continue;
        }
        if s.p.len() >= 2 && s.p[s.p.len() - 2] == "apply-groups" {
            applies.push((s.p[..s.p.len() - 2].to_vec(), s.p[s.p.len() - 1].clone(), s.no));
            continue;
        }
        if s.p
            .iter()
            .any(|w| w == "apply-groups-except" || w == "apply-macro")
        {
            out.note(s.no, &s.text(), "stöds inte");
            continue;
        }
        main.push(s);
    }
    // Djupast först; samma nivå i den ordning de står.
    applies.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let mut seen: HashSet<Vec<String>> = main.iter().map(|s| s.p.clone()).collect();
    let mut budget = MAX_STMTS;
    for (at, name, no) in applies {
        let Some(group) = groups.get(&name) else {
            out.note(no, &format!("apply-groups {name}"), "gruppen finns inte");
            continue;
        };
        let keys: HashSet<Vec<String>> = main.iter().map(|s| key(&s.p).to_vec()).collect();
        let mut add = Vec::new();
        for g in group {
            if g.p.len() < at.len()
                || !at
                    .iter()
                    .zip(&g.p)
                    .all(|(a, w)| a == w || wildcard(w).is_some_and(|x| glob(x, a)))
            {
                continue;
            }
            let mut tails = vec![at.clone()];
            for w in &g.p[at.len()..] {
                let mut next = Vec::new();
                for t in tails {
                    match wildcard(w) {
                        Some(pattern) => {
                            let found: BTreeSet<&String> = main
                                .iter()
                                .filter(|s| s.p.len() > t.len() && s.p.starts_with(&t))
                                .map(|s| &s.p[t.len()])
                                .filter(|n| glob(pattern, n))
                                .collect();
                            for f in found {
                                let mut q = t.clone();
                                q.push(f.clone());
                                next.push(q);
                            }
                        }
                        None => {
                            let mut q = t;
                            q.push(w.clone());
                            next.push(q);
                        }
                    }
                }
                next.truncate(1000);
                tails = next;
            }
            for p in tails {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                if !keys.contains(key(&p)) && seen.insert(p.clone()) {
                    add.push(Stmt { p, no: g.no });
                }
            }
        }
        main.extend(add);
    }
    if budget == 0 {
        out.note(
            0,
            "apply-groups",
            "för många ärvda inställningar; resten hoppades över",
        );
    }
    main.truncate(MAX_STMTS);
    out.stmts = main;
}

/// Ser texten ut som `display set`?
fn is_set_form(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            if l.starts_with("set ") || l.starts_with("deactivate ") {
                Some(true)
            } else if l.ends_with('{') || l.ends_with(';') {
                Some(false)
            } else {
                None
            }
        })
        .unwrap_or(false)
}

/// Läser en inställning till set-form med grupperna ärvda.
pub fn read(text: &str) -> Read {
    let mut out = Read::default();
    // Raderna runt utskriften: prompt, `{master}` och `[edit]`.
    let text: String = text
        .lines()
        .map(|l| {
            let t = l.trim();
            let noise = (t.contains("> show ") || t.contains("# show "))
                || (t.starts_with('{') && t.ends_with('}') && t.len() > 2 && !t.contains(' '))
                || t.starts_with("[edit");
            if noise { "" } else { l }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if is_set_form(&text) {
        sets(&text, &mut out);
    } else {
        braces(&text, &mut out);
    }
    apply_groups(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(text: &str) -> Vec<String> {
        read(text).stmts.iter().map(|s| s.p.join(" ")).collect()
    }

    #[test]
    fn klamrar_och_set_ger_samma_rader() {
        let curly = "system {\n    host-name r1; /* kommentar */\n}\ninterfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 10.0.0.1/24;\n            }\n            family ethernet-switching {\n                vlan {\n                    members [ v10 v20 ];\n                }\n            }\n        }\n        inactive: unit 1 {\n            vlan-id 1;\n        }\n    }\n}\n";
        let set = "set system host-name r1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\nset interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]\nset interfaces ge-0/0/0 unit 1 vlan-id 1\ndeactivate interfaces ge-0/0/0 unit 1\n";
        assert_eq!(paths(curly), paths(set));
        assert_eq!(
            paths(set),
            [
                "system host-name r1",
                "interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
                "interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members v10",
                "interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members v20",
            ]
        );
    }

    #[test]
    fn grupper_arvs_med_jokertecken() {
        let got = paths(
            "set groups std interfaces <ge-*> mtu 9000\nset groups std system name-server 192.0.2.53\nset groups std interfaces <ge-*> unit 0 family inet mtu 1400\nset apply-groups std\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\nset interfaces ge-0/0/1 mtu 1500\nset interfaces xe-0/0/0 disable\n",
        );
        assert!(
            got.contains(&"interfaces ge-0/0/0 mtu 9000".to_string()),
            "{got:?}"
        );
        assert!(
            got.contains(&"system name-server 192.0.2.53".to_string()),
            "{got:?}"
        );
        assert!(!got.contains(&"interfaces ge-0/0/1 mtu 9000".to_string()));
        assert!(got.contains(&"interfaces ge-0/0/1 unit 0 family inet mtu 1400".to_string()));
        assert!(!got.iter().any(|p| p.starts_with("interfaces xe-0/0/0 mtu")));
    }

    #[test]
    fn hemligheter_kastas() {
        let r = read(
            "system {\n  root-authentication {\n    encrypted-password \"$6$abcHEMLIG\"; ## SECRET-DATA\n  }\n}\nsnmp {\n  community HEMLIGCOMM { authorization read-only; }\n}\nprotocols {\n  ospf { area 0 { interface ge-0/0/0.0 { authentication { md5 1 key \"$9$HEMLIG\"; } } } }\n}\nsecurity { ike { policy p { pre-shared-key ascii-text \"$9$HEMLIG2\"; } } }\n",
        );
        let all = format!("{:?}", r);
        assert!(!all.contains("HEMLIG"), "{all}");
        assert!(r.secrets.values().sum::<usize>() >= 4, "{:?}", r.secrets);
    }

    #[test]
    fn avhuggen_text_ger_inte_panik() {
        for t in [
            "{",
            "}",
            "a {",
            "\"",
            "[",
            "]",
            "x [ y",
            "/*",
            "inactive:",
            "<",
            "set",
            "set \"",
        ] {
            let _ = read(t);
            let _ = read(&format!("interfaces {{ {t}"));
        }
        let deep = "a { ".repeat(5000);
        let _ = read(&deep);
    }
}
