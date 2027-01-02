//! Kommandorad (IOS-lik) för routrar och switchar, utan gränssnitt: lägen,
//! tolkning, hjälp och komplettering ur en enda kommandotabell
//! ([`table::COMMANDS`]).
//!
//! Motorn rör ingenting själv. [`Session::execute`] svarar med en [`Reply`]:
//! text, ändringar i ritningen (samma [`Edit`] som styrningen använder, se
//! [`apply`]), avläsningar av det byggda nätet ([`Show`]) eller att spara.
//! `show` läser det byggda nätet, `configure` ändrar ritningen.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use crate::control::{self, Edit};
use crate::i18n::{tr, trf, trl};
use crate::model::{Node, NodeId, NodeKind, Topology};

mod aaa;
mod acl;
mod config;
pub mod ifname;
mod macsec;
mod routemap;
mod running;
mod show;
mod ssh;
mod switching;
pub mod table;
#[cfg(test)]
mod tests;
mod tunnel;

pub(crate) use config::vlan_list;
pub use running::running_config;
use table::{COMMANDS, Cmd, Dev, mode};

/// Kör ett läsande kommando som root och ger stdout eller felet.
pub type Output = Result<String, String>;

/// Vad raden gav.
pub enum Reply {
    /// Text att visa (kan vara tom).
    Text(String),
    /// Ändringar att göra i ritningen med [`apply`], och en upplysning.
    Edits { edits: Vec<Edit>, note: String },
    /// Avläsningar att köra, och hur utskriften byggs av svaren.
    Show(Show),
    /// Spara labbfilen (`write memory`).
    Save,
    /// Stäng kommandoraden (`exit` utanför konfigurationen).
    Close,
    /// `enable` i en SSH-session: fråga om lösenordet (se [`Vty`]).
    Enable,
    /// `show accounting` i en SSH-session: de senaste posterna i loggen.
    Accounting,
}

type Render = Box<dyn FnOnce(&[Output]) -> String + Send>;

/// Kommandon som ska köras i det byggda nätet, och hur svaren visas.
pub struct Show {
    pub reads: Vec<Vec<String>>,
    pub render: Render,
}

impl Show {
    pub(crate) fn new(
        reads: Vec<Vec<String>>,
        render: impl FnOnce(&[Output]) -> String + Send + 'static,
    ) -> Show {
        Show {
            reads,
            render: Box::new(render),
        }
    }

    /// Kör avläsningarna i ordning och bygger utskriften.
    pub fn run(self, run: &mut dyn FnMut(&[String]) -> Output) -> String {
        let out: Vec<Output> = self.reads.iter().map(|a| run(a)).collect();
        (self.render)(&out)
    }
}

/// Ett fel på en rad. `col` är tecknet markören ska stå under.
#[derive(Debug, PartialEq)]
pub struct Fail {
    pub col: Option<usize>,
    pub msg: String,
}

impl Fail {
    pub fn plain(msg: impl Into<String>) -> Fail {
        Fail {
            col: None,
            msg: msg.into(),
        }
    }

    /// Felet med markören, där raden skrevs efter `indent` tecken prompt.
    pub fn render(&self, indent: usize) -> String {
        // Översätts här, där felet visas: `msg` är alltid svenska.
        let msg = trl(&self.msg);
        match self.col {
            Some(c) => format!("{}^\n{msg}", " ".repeat(indent + c)),
            None => msg.into_owned(),
        }
    }
}

/// Det kommandoraden ser: ritningen och det som är byggt av den.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub topo: &'a Topology,
    /// Ritningen som nätet byggdes efter, `None` om inget är byggt.
    pub built: Option<&'a Topology>,
}

/// Läget i kommandoraden.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Mode {
    #[default]
    User,
    Priv,
    Config,
    /// Ett gränssnitt, med Nätlabbs namn (`eth0`, `eth0.10`, `bond3`).
    If(String),
    Vlan(u16),
    /// `interface vlan N` på en switch.
    Svi(u16),
    /// En rad i en route-map: (namn, sekvensnummer).
    RouteMap(String, u16),
    Ospf,
    Bgp(u32),
    Rip,
    Eigrp,
    /// DHCP-poolens namn.
    Dhcp(String),
    Vrf(String),
    Line,
    /// En access-listas namn, och om den är extended.
    Acl(String, bool),
    /// `ipv6 access-list NAMN`.
    Acl6(String),
    /// `ip ssh pubkey-chain`.
    PubkeyChain,
    /// `username NAMN` i pubkey-chain.
    PubkeyUser(String),
    /// Nyckeln klistras in (se `aaa::key_line`).
    KeyString(String),
    TacacsServer(String),
    RadiusServer(String),
    /// `aaa group server ...`.
    AaaGroup(String),
    /// `key chain NAMN macsec`.
    KeyChain(String),
    /// `key CKN` i en nyckelkedja (kedjans namn).
    Key(String),
    /// `mka policy NAMN`.
    MkaPolicy(String),
}

impl Mode {
    pub(crate) fn bit(&self) -> u32 {
        match self {
            Mode::User => mode::USER,
            Mode::Priv => mode::PRIV,
            Mode::Config => mode::CONFIG,
            Mode::If(_) => mode::IF,
            Mode::Vlan(_) => mode::VLAN,
            Mode::Svi(_) => mode::SVI,
            Mode::RouteMap(..) => mode::RMAP,
            Mode::Ospf => mode::OSPF,
            Mode::Bgp(_) => mode::BGP,
            Mode::Rip => mode::RIP,
            Mode::Eigrp => mode::EIGRP,
            Mode::Dhcp(_) => mode::DHCP,
            Mode::Vrf(_) => mode::VRF,
            Mode::Line => mode::LINE,
            Mode::Acl(..) | Mode::Acl6(..) => mode::ACL,
            Mode::PubkeyChain => mode::CHAIN,
            Mode::PubkeyUser(_) | Mode::KeyString(_) => mode::CHAINUSER,
            Mode::TacacsServer(_) | Mode::RadiusServer(_) => mode::SERVER,
            Mode::AaaGroup(_) => mode::GROUP,
            Mode::KeyChain(_) | Mode::Key(_) => mode::KEYCHAIN,
            Mode::MkaPolicy(_) => mode::MKA,
        }
    }

    pub fn is_config(&self) -> bool {
        !matches!(self, Mode::User | Mode::Priv)
    }

    /// Det som står mellan namnet och sista tecknet i prompten.
    fn suffix(&self) -> &'static str {
        match self {
            Mode::User => ">",
            Mode::Priv => "#",
            Mode::Config => "(config)#",
            Mode::If(n) if n.contains('.') => "(config-subif)#",
            Mode::If(_) => "(config-if)#",
            Mode::Vlan(_) => "(config-vlan)#",
            Mode::Svi(_) => "(config-if)#",
            Mode::RouteMap(..) => "(config-route-map)#",
            Mode::Ospf | Mode::Bgp(_) | Mode::Rip | Mode::Eigrp => "(config-router)#",
            Mode::Dhcp(_) => "(dhcp-config)#",
            Mode::Vrf(_) => "(config-vrf)#",
            Mode::Line => "(config-line)#",
            Mode::Acl(_, false) => "(config-std-nacl)#",
            Mode::Acl(_, true) => "(config-ext-nacl)#",
            Mode::Acl6(_) => "(config-ipv6-acl)#",
            Mode::PubkeyChain => "(conf-ssh-pubkey-chain)#",
            Mode::PubkeyUser(_) => "(conf-ssh-pubkey-user)#",
            Mode::KeyString(_) => "(conf-ssh-pubkey-data)#",
            Mode::TacacsServer(_) => "(config-server-tacacs)#",
            Mode::RadiusServer(_) => "(config-radius-server)#",
            Mode::AaaGroup(_) => "(config-sg)#",
            Mode::KeyChain(_) => "(config-keychain)#",
            Mode::Key(_) => "(config-keychain-key)#",
            Mode::MkaPolicy(_) => "(config-mka-policy)#",
        }
    }
}

/// En DHCP-pool som håller på att fyllas i (den sparas när nätet är angivet).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct PoolDraft {
    pub router: String,
    pub dns: Vec<String>,
    pub lease_secs: u32,
}

/// Det en SSH-session vet om sig själv och de andra. I fönstret saknas det.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Vty {
    /// Linjen (0-4).
    pub line: usize,
    /// Sessionerna på enheten.
    pub sessions: Vec<VtyRow>,
    /// Sekunder sedan servern startade.
    pub uptime: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VtyRow {
    pub line: usize,
    pub user: String,
    pub peer: String,
    pub idle: u64,
}

/// En kommandorad mot en enhet.
#[derive(Clone, Debug)]
pub struct Session {
    pub node: NodeId,
    pub mode: Mode,
    /// Bara läsning: `configure` och `write` nekas.
    pub read_only: bool,
    pub history: Vec<String>,
    /// Satt i en SSH-session.
    pub vty: Option<Vty>,
    /// `terminal length` (styr `--More--` över SSH).
    pub length: Option<u16>,
    /// Inne i `line vty`.
    pub(crate) vty_line: bool,
    /// Nyckeln som klistras in i `key-string`.
    pub(crate) key_text: String,
    /// DHCP-poolernas namn och gränssnitt, så länge kommandoraden är öppen.
    pub(crate) pools: BTreeMap<String, String>,
    pub(crate) drafts: BTreeMap<String, PoolDraft>,
    pub(crate) excluded: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    /// Portspeglingar som saknar källa eller mål.
    pub(crate) mirrors: BTreeMap<u32, crate::model::Mirror>,
    /// VRRP-grupper (nod, gränssnitt, nummer) som saknar adress än.
    pub(crate) vrrp: BTreeMap<(String, String, u8), crate::vrrp::VrrpInstance>,
    /// Samma för HSRP, och gränssnitten med `standby version 2`.
    pub(crate) hsrp: BTreeMap<(String, String, u16), crate::hsrp::HsrpGroup>,
    pub(crate) hsrp_v2: BTreeSet<(String, String)>,
}

/// Det en kommandofunktion arbetar med.
pub(crate) struct Env<'a, 'b> {
    pub s: &'a mut Session,
    pub ctx: Context<'b>,
}

impl Env<'_, '_> {
    pub fn node(&self) -> &Node {
        // `execute` har redan kontrollerat att enheten finns.
        self.ctx.topo.node(self.s.node).expect("enheten finns")
    }
}

// ---------------------------------------------------------------- tolkning

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Elem {
    Lit(&'static str),
    Param(&'static str),
}

pub(crate) struct Variant {
    pub cmd: &'static Cmd,
    pub elems: Vec<Elem>,
}

/// Tabellens syntax utskriven: `[..]` och `{a|b}` blir en rad per alternativ.
fn expand(syntax: &'static str) -> Vec<Vec<Elem>> {
    let mut out: Vec<Vec<Elem>> = vec![Vec::new()];
    let mut optional: Option<Vec<Vec<Elem>>> = None;
    for raw in syntax.split_whitespace() {
        let mut word = raw;
        if let Some(w) = word.strip_prefix('[') {
            word = w;
            optional = Some(out.clone());
        }
        let close = word.ends_with(']');
        if close {
            word = &word[..word.len() - 1];
        }
        let choices: Vec<Elem> = if word.starts_with('{') {
            word.trim_matches(['{', '}']).split('|').map(elem).collect()
        } else {
            vec![elem(word)]
        };
        out = out
            .iter()
            .flat_map(|seq| {
                choices.iter().map(move |c| {
                    let mut s = seq.clone();
                    s.push(c.clone());
                    s
                })
            })
            .collect();
        if close && let Some(without) = optional.take() {
            out.extend(without);
        }
    }
    out
}

fn elem(w: &'static str) -> Elem {
    if w.starts_with('<') {
        Elem::Param(w)
    } else {
        Elem::Lit(w)
    }
}

fn variants() -> &'static [Variant] {
    static V: OnceLock<Vec<Variant>> = OnceLock::new();
    V.get_or_init(|| {
        COMMANDS
            .iter()
            .flat_map(|cmd| {
                expand(cmd.syntax)
                    .into_iter()
                    .map(move |elems| Variant { cmd, elems })
            })
            .collect()
    })
}

fn accepts(kind: &str, tok: &str) -> bool {
    match kind {
        "<num>" => !tok.is_empty() && tok.chars().all(|c| c.is_ascii_digit()),
        "<ip>" => tok.parse::<Ipv4Addr>().is_ok(),
        "<ip6>" => tok.parse::<Ipv6Addr>().is_ok(),
        "<prefix6>" => tok
            .split_once('/')
            .is_some_and(|(a, l)| a.parse::<Ipv6Addr>().is_ok() && l.parse::<u8>().is_ok_and(|l| l <= 128)),
        "<if>" => tok.starts_with(|c: char| c.is_ascii_alphabetic()),
        "<vlans>" => {
            tok.starts_with(|c: char| c.is_ascii_digit())
                && tok.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '-')
        }
        "<mac>" => {
            tok.contains([':', '.']) && tok.chars().all(|c| c.is_ascii_hexdigit() || ":.-".contains(c))
        }
        "<host>" => {
            !tok.starts_with('-')
                && tok
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".:-_".contains(c))
        }
        // `<name>` och `<line>`.
        _ => true,
    }
}

#[derive(Debug, PartialEq)]
enum ParseError {
    Invalid(usize),
    Ambiguous(usize),
}

#[derive(Clone, Debug)]
struct Token {
    text: String,
    col: usize,
}

/// Orden i raden. `gi 0/0` skrivs ihop.
fn tokenize(line: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut current: Option<Token> = None;
    for (col, c) in line.chars().enumerate() {
        if c.is_whitespace() {
            out.extend(current.take());
        } else {
            current
                .get_or_insert_with(|| Token {
                    text: String::new(),
                    col,
                })
                .text
                .push(c);
        }
    }
    out.extend(current);
    let mut i = 0;
    while i + 1 < out.len() {
        // `port 49` på en TACACS+-server är ett kommando, inte Port-channel 49.
        if ifname::is_type_word(&out[i].text)
            && !(i == 0 && out[i].text.eq_ignore_ascii_case("port"))
            && out[i + 1].text.starts_with(|c: char| c.is_ascii_digit())
        {
            let next = out.remove(i + 1);
            out[i].text.push_str(&next.text);
        }
        i += 1;
    }
    out
}

/// Sållar fram varianterna som passar orden, och orden utskrivna.
fn narrow<'a>(
    mut cands: Vec<&'a Variant>,
    tokens: &[Token],
) -> Result<(Vec<&'a Variant>, Vec<String>), ParseError> {
    let mut words = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let lower = tok.text.to_ascii_lowercase();
        let lits: BTreeSet<&str> = cands
            .iter()
            .filter_map(|v| match v.elems.get(i) {
                Some(Elem::Lit(w)) if w.starts_with(&lower) => Some(*w),
                _ => None,
            })
            .collect();
        let exact = lits.get(lower.as_str()).copied();
        let lit = exact.or_else(|| (lits.len() == 1).then(|| lits.first().copied()).flatten());
        if let Some(word) = lit {
            cands.retain(|v| v.elems.get(i) == Some(&Elem::Lit(word)));
            words.push(word.to_string());
            continue;
        }
        let rest_of_line = cands
            .iter()
            .any(|v| v.elems.get(i) == Some(&Elem::Param("<line>")));
        let params: Vec<&Variant> = cands
            .iter()
            .filter(|v| matches!(v.elems.get(i), Some(Elem::Param(k)) if accepts(k, &tok.text)))
            .copied()
            .collect();
        if params.is_empty() {
            return Err(if lits.len() > 1 {
                ParseError::Ambiguous(i)
            } else {
                ParseError::Invalid(i)
            });
        }
        cands = params;
        if rest_of_line {
            words.push(
                tokens[i..]
                    .iter()
                    .map(|t| t.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            break;
        }
        words.push(tok.text.clone());
    }
    Ok((cands, words))
}

/// Varianterna som finns i läget för den här sortens enhet.
fn available(bit: u32, kind: NodeKind) -> Vec<&'static Variant> {
    variants()
        .iter()
        .filter(|v| v.cmd.modes & bit != 0 && v.cmd.dev.allows(kind))
        .collect()
}

fn finished<'a>(cands: &[&'a Variant], n: usize) -> Option<&'a Variant> {
    cands
        .iter()
        .find(|v| v.elems.len() == n || (v.elems.len() < n && v.elems.last() == Some(&Elem::Param("<line>"))))
        .copied()
}

/// `do` i ett konfigurationsläge: resten tolkas som i `#`.
fn split_do<'a>(mode: &Mode, tokens: &'a [Token]) -> (u32, &'a [Token]) {
    match tokens.first() {
        Some(t) if mode.is_config() && t.text.eq_ignore_ascii_case("do") && tokens.len() > 1 => {
            (mode::PRIV, &tokens[1..])
        }
        _ => (mode.bit(), tokens),
    }
}

/// Delar av ` | include X`.
fn split_pipe(line: &str) -> (&str, Option<&str>) {
    match line.split_once('|') {
        Some((a, b)) => (a, Some(b.trim())),
        None => (line, None),
    }
}

#[derive(Clone)]
enum Filter {
    Include(String),
    Exclude(String),
    Begin(String),
    Section(String),
}

impl Filter {
    fn parse(s: &str) -> Result<Filter, Fail> {
        let (word, text) = s.split_once(char::is_whitespace).unwrap_or((s, ""));
        let text = text.trim().to_string();
        let is = |full: &str| !word.is_empty() && full.starts_with(word);
        let make: fn(String) -> Filter = if is("include") {
            Filter::Include
        } else if is("exclude") {
            Filter::Exclude
        } else if is("begin") {
            Filter::Begin
        } else if is("section") {
            Filter::Section
        } else {
            return Err(Fail::plain(
                "% Efter | går include, exclude, begin eller section.",
            ));
        };
        if text.is_empty() {
            return Err(Fail::plain("% Ofullständigt kommando."));
        }
        Ok(make(text))
    }

    fn apply(&self, text: &str) -> String {
        let lines = text.lines();
        let out: Vec<&str> = match self {
            Filter::Include(x) => lines.filter(|l| l.contains(x.as_str())).collect(),
            Filter::Exclude(x) => lines.filter(|l| !l.contains(x.as_str())).collect(),
            Filter::Begin(x) => lines.skip_while(|l| !l.contains(x.as_str())).collect(),
            Filter::Section(x) => {
                let mut inside = false;
                lines
                    .filter(|l| {
                        if !l.starts_with(' ') {
                            inside = l.contains(x.as_str());
                        }
                        inside
                    })
                    .collect()
            }
        };
        out.join("\n")
    }
}

impl Session {
    pub fn new(node: NodeId) -> Session {
        Session {
            node,
            mode: Mode::User,
            read_only: false,
            history: Vec::new(),
            vty: None,
            length: None,
            vty_line: false,
            key_text: String::new(),
            pools: BTreeMap::new(),
            drafts: BTreeMap::new(),
            excluded: BTreeSet::new(),
            mirrors: BTreeMap::new(),
            vrrp: BTreeMap::new(),
            hsrp: BTreeMap::new(),
            hsrp_v2: BTreeSet::new(),
        }
    }

    pub fn prompt(&self, t: &Topology) -> String {
        let name = t.node(self.node).map_or("?", |n| n.name.as_str());
        format!("{name}{}", self.mode.suffix())
    }

    /// Kör en rad. Tomma rader och kommentarer (`!`) ger tom text.
    pub fn execute(&mut self, ctx: Context<'_>, line: &str) -> Result<Reply, Fail> {
        let line = line.trim_end();
        let text = line.trim_start();
        if text.is_empty() || text.starts_with('!') {
            return Ok(Reply::Text(String::new()));
        }
        let Some(kind) = ctx.topo.node(self.node).map(|n| n.kind) else {
            return Err(Fail::plain("% Enheten finns inte längre i ritningen."));
        };
        // Nyckelrader tolkas inte som kommandon och sparas inte i historiken.
        if let Mode::KeyString(user) = self.mode.clone() {
            let mut env = Env { s: self, ctx };
            return aaa::key_line(&mut env, &user, text).map_err(Fail::plain);
        }
        if let Some(asked) = line.strip_suffix('?') {
            return Ok(Reply::Text(self.help(ctx, asked)));
        }
        if self.history.last().map(String::as_str) != Some(text) {
            self.history.push(text.to_string());
        }
        let (command, pipe) = split_pipe(line);
        let filter = pipe.map(Filter::parse).transpose()?;
        let reply = self.dispatch(ctx, kind, command)?;
        let Some(filter) = filter else {
            return Ok(reply);
        };
        Ok(match reply {
            Reply::Text(s) => Reply::Text(filter.apply(&s)),
            Reply::Show(show) => {
                let inner = show.render;
                Reply::Show(Show {
                    reads: show.reads,
                    render: Box::new(move |out| filter.apply(&inner(out))),
                })
            }
            _ => return Err(Fail::plain("% Det går bara att filtrera utskrifter.")),
        })
    }

    /// Kommandot med orden utskrivna (utan `do` och `| filter`), som loggen
    /// och behörighetsprövningen ser det. `None` om raden inte går att tolka.
    pub fn canonical(&self, ctx: Context<'_>, line: &str) -> Option<String> {
        let kind = ctx.topo.node(self.node)?.kind;
        let tokens = tokenize(split_pipe(line.trim()).0);
        if tokens.is_empty() || matches!(self.mode, Mode::KeyString(_)) {
            return None;
        }
        let (_, rest) = split_do(&self.mode, &tokens);
        let (parsed, _, rest_len) = self.parse(kind, &tokens);
        debug_assert_eq!(rest_len, rest.len());
        match parsed {
            Ok(Some((_, words))) => Some(words.join(" ")),
            _ => None,
        }
    }

    /// Vilket kommando orden är: varianten och orden, om det blev global
    /// tolkning och hur många ord som tolkades.
    #[allow(clippy::type_complexity)]
    fn parse(
        &self,
        kind: NodeKind,
        tokens: &[Token],
    ) -> (
        Result<Option<(&'static Variant, Vec<String>)>, ParseError>,
        bool,
        usize,
    ) {
        let (bit, rest) = split_do(&self.mode, tokens);
        let cands = available(bit, kind);
        let mut result = narrow(cands, rest);
        // I ett underläge går också de globala kommandona, som byter läge.
        let mut global = false;
        if self.mode.is_config() && self.mode != Mode::Config && bit != mode::PRIV {
            let complete = |r: &Result<(Vec<&Variant>, Vec<String>), ParseError>| {
                r.as_ref().is_ok_and(|(c, _)| finished(c, rest.len()).is_some())
            };
            if !complete(&result) {
                let other = narrow(available(mode::CONFIG, kind), rest);
                if complete(&other) {
                    result = other;
                    global = true;
                }
            }
        }
        let parsed = result.map(|(c, w)| finished(&c, rest.len()).map(|v| (v, w)));
        (parsed, global, rest.len())
    }

    fn dispatch(&mut self, ctx: Context<'_>, kind: NodeKind, line: &str) -> Result<Reply, Fail> {
        let tokens = tokenize(line);
        if tokens.is_empty() {
            return Ok(Reply::Text(String::new()));
        }
        let (bit, rest) = split_do(&self.mode, &tokens);
        let (parsed, global, _) = self.parse(kind, &tokens);
        match parsed {
            Ok(Some((variant, words))) => {
                if variant.cmd.writes && self.read_only {
                    return Err(Fail::plain("% Kommandoraden är öppnad för bara läsning."));
                }
                let saved = self.mode.clone();
                if global {
                    self.mode = Mode::Config;
                }
                let mut env = Env { s: self, ctx };
                (variant.cmd.run)(&mut env, &words).map_err(|msg| {
                    self.mode = saved;
                    Fail::plain(msg)
                })
            }
            other => {
                if let Some(reason) = table::unsupported(&self.mode, rest_words(rest)) {
                    return Err(Fail::plain(
                        format!("% Stöds inte i Nätlabb. {reason}").trim().to_string(),
                    ));
                }
                Err(match other {
                    Ok(_) => Fail::plain("% Ofullständigt kommando."),
                    Err(ParseError::Ambiguous(i)) => Fail {
                        col: Some(rest[i].col),
                        msg: format!("% Tvetydigt kommando: \"{}\".", rest[i].text),
                    },
                    Err(ParseError::Invalid(i)) => {
                        // Finns det på en annan sorts enhet eller i ett annat läge?
                        let why = wrong_place(kind, bit, rest);
                        Fail {
                            col: Some(rest[i].col),
                            msg: why.unwrap_or_else(|| "% Ogiltig inmatning vid markören.".into()),
                        }
                    }
                })
            }
        }
    }

    /// Hjälpen för raden före ett `?`.
    pub fn help(&self, ctx: Context<'_>, line: &str) -> String {
        let Some(kind) = ctx.topo.node(self.node).map(|n| n.kind) else {
            return tr("% Enheten finns inte längre i ritningen.").into();
        };
        let mut tokens = tokenize(line);
        let partial = if line.is_empty() || line.ends_with(char::is_whitespace) {
            String::new()
        } else {
            tokens
                .pop()
                .map(|t| t.text.to_ascii_lowercase())
                .unwrap_or_default()
        };
        let (bit, rest) = if tokens
            .first()
            .is_some_and(|t| self.mode.is_config() && t.text.eq_ignore_ascii_case("do"))
        {
            (mode::PRIV, &tokens[1..])
        } else {
            (self.mode.bit(), &tokens[..])
        };
        let Ok((cands, _)) = narrow(available(bit, kind), rest) else {
            return tr("% Ogiltig inmatning.").into();
        };
        let n = rest.len();
        let mut next: BTreeMap<&str, Vec<&Cmd>> = BTreeMap::new();
        for v in &cands {
            match v.elems.get(n) {
                Some(Elem::Lit(w)) if w.starts_with(&partial) => next.entry(w).or_default().push(v.cmd),
                Some(Elem::Param(k)) if partial.is_empty() => next.entry(k).or_default().push(v.cmd),
                _ => {}
            }
        }
        let done = partial.is_empty() && finished(&cands, n).is_some();
        if next.is_empty() && !done {
            return tr("% Inget passar här.").into();
        }
        // En rad utan mellanslag före `?` räknar upp orden som börjar så.
        if !partial.is_empty() {
            return next.keys().copied().collect::<Vec<_>>().join("  ");
        }
        let mut out: Vec<String> = next
            .iter()
            .map(|(word, cmds)| {
                let same = cmds.windows(2).all(|w| w[0].syntax == w[1].syntax);
                let help = table::param_help(word)
                    .or_else(|| table::word_help(word))
                    .filter(|_| word.starts_with('<') || !same)
                    .unwrap_or_else(|| if same { cmds[0].help } else { "" });
                format!("  {word:<18} {}", tr(help)).trim_end().to_string()
            })
            .collect();
        if done {
            out.push("  <cr>".into());
        }
        out.join("\n")
    }

    /// Tab: raden med sista ordet utskrivet, om det bara kan vara ett.
    pub fn complete(&self, ctx: Context<'_>, line: &str) -> Option<String> {
        let kind = ctx.topo.node(self.node)?.kind;
        if line.is_empty() || line.ends_with(char::is_whitespace) {
            return None;
        }
        let tokens = tokenize(line);
        // Det sista ordet som det står (inte hopskrivet med ett typord).
        let last = line.split_whitespace().last()?;
        let before = &line[..line.len() - last.len()];
        let head = tokenize(before);
        if head.len() + 1 != tokens.len() {
            return None;
        }
        let (bit, rest) = split_do(&self.mode, &head);
        let (bit, rest) = if head.len() == 1 && self.mode.is_config() && head[0].text == "do" {
            (mode::PRIV, &head[1..])
        } else {
            (bit, rest)
        };
        let (cands, _) = narrow(available(bit, kind), rest).ok()?;
        let lower = last.to_ascii_lowercase();
        let words: BTreeSet<&str> = cands
            .iter()
            .filter_map(|v| match v.elems.get(rest.len()) {
                Some(Elem::Lit(w)) if w.starts_with(&lower) => Some(*w),
                _ => None,
            })
            .collect();
        (words.len() == 1).then(|| format!("{before}{} ", words.first().copied().unwrap_or_default()))
    }
}

fn rest_words(tokens: &[Token]) -> Vec<String> {
    tokens.iter().map(|t| t.text.to_ascii_lowercase()).collect()
}

/// Förklaringen när raden finns, men inte här.
fn wrong_place(kind: NodeKind, bit: u32, tokens: &[Token]) -> Option<String> {
    let fits = |v: &&Variant| v.cmd.modes & bit != 0 && !v.cmd.dev.allows(kind);
    let (c, _) = narrow(variants().iter().filter(fits).collect(), tokens).ok()?;
    let v = finished(&c, tokens.len())?;
    Some(match v.cmd.dev {
        Dev::Switch => "% Kommandot finns bara på en switch.".into(),
        _ => "% Kommandot finns bara på en router.".into(),
    })
}

/// Gör ändringarna i en kopia av ritningen, alla eller ingen. Ger den nya
/// ritningen och det som ska skrivas ut: upplysningen och varje nytt problem
/// som kontrollen hittar.
pub fn apply(t: &Topology, edits: &[Edit], note: &str) -> Result<(Topology, String), String> {
    let mut new = t.clone();
    for e in edits {
        control::apply_edit(&mut new, e).map_err(|e| trl(&format!("% {e:#}")).into_owned())?;
    }
    let before: BTreeSet<String> = crate::validate::validate(t)
        .into_iter()
        .map(|p| p.message)
        .collect();
    let mut out: Vec<String> = Vec::new();
    if !note.is_empty() {
        out.push(trl(note).into_owned());
    }
    for p in crate::validate::validate(&new) {
        if !before.contains(&p.message) {
            out.push(trf(format!("%Obs: {}", p.message)));
        }
    }
    Ok((new, out.join("\n")))
}

/// Raden som den får visas: lösenord döljs.
pub fn masked(line: &str) -> String {
    let mut words: Vec<&str> = line.split(' ').collect();
    // `username x secret y` och `enable secret y`, även förkortade.
    let first = words.iter().find(|w| !w.is_empty()).copied().unwrap_or_default();
    let account = first.len() >= 2
        && ("username".starts_with(&first.to_ascii_lowercase())
            || "enable".starts_with(&first.to_ascii_lowercase()));
    if let Some(i) = words.iter().position(|w| {
        (w.len() >= 4 && "password".starts_with(w))
            || (account && w.len() >= 2 && ("secret".starts_with(w) || "password".starts_with(w)))
            || *w == "shared-key"
            || *w == "authentication"
    }) && i + 1 < words.len()
    {
        words.truncate(i + 1);
        words.push(tr("[dold]"));
    }
    words.join(" ")
}

/// Enheterna som har en kommandorad.
pub fn has_cli(kind: NodeKind) -> bool {
    matches!(kind, NodeKind::Router | NodeKind::Switch | NodeKind::OvsSwitch)
}
