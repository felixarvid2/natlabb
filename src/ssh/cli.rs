//! En SSH-sessions kommandorad: radredigering, eko, `--More--`, `enable` med
//! lösenord och utskrifter i den form Netmiko och Ansible väntar sig. Rör
//! inget nät: kommandona går genom [`crate::ios`] precis som i fönstret, och
//! det som ändrar eller läser går genom [`Host`].

use std::collections::VecDeque;
use std::sync::Arc;

use super::audit::{self, Outcome};

use crate::control::Edit;
use crate::i18n::{tr, trl};
use crate::ios::{self, Context, Fail, Mode, Reply, Session};
use crate::model::{NodeId, Topology};

/// Längsta rad som tas emot.
const LINE_MAX: usize = 1024;
/// Mest oläst inmatning innan sessionen stängs.
const INPUT_MAX: usize = 64 * 1024;
/// Mest utskrift för ett kommando.
const OUTPUT_MAX: usize = 512 * 1024;
/// Försök på `enable`.
const ENABLE_TRIES: u8 = 3;
const MORE: &str = " --More-- ";

/// Vem som gör något.
#[derive(Clone, Debug, PartialEq)]
pub struct By {
    pub session: u64,
    /// Numret på konfigurationsblocket: ett ångra-steg per block.
    pub block: u32,
    pub device: NodeId,
    pub user: String,
    pub peer: String,
    /// Kommandot, med lösenorden dolda (visas vid godkännandet).
    pub line: String,
}

/// Det sessionen behöver av programmet.
pub trait Host: Send + Sync {
    /// Ritningen och det byggda.
    fn view(&self) -> (Arc<Topology>, Option<Arc<Topology>>);
    /// Kör ett läsande kommando ur [`ios::Show`].
    fn read(&self, argv: &[String]) -> ios::Output;
    /// Gör ändringarna (eller neka). Ger det som ska skrivas ut.
    fn apply(&self, by: &By, edits: Vec<Edit>, note: String) -> Result<String, String>;
    fn save(&self, by: &By) -> Result<String, String>;
    /// Sessionerna på enheten, för `show users` och `show ssh`.
    fn vty(&self, by: &By) -> ios::Vty;
    /// Fel enable-lösenord. Ger `true` när sessionen ska stängas.
    fn enable_failed(&self, by: &By) -> bool;
    /// `aaa authorization commands`: får kommandot (med orden utskrivna) köras?
    fn authorize(&self, _by: &By, _command: &str) -> Result<(), String> {
        Ok(())
    }
    /// Till loggen över vem som körde vad; `command` är redan maskerat.
    fn audit_command(&self, _by: &By, _command: &str, _outcome: Outcome, _detail: &str) {}
    /// `show accounting`.
    fn accounting(&self, _by: &By) -> Vec<String> {
        Vec::new()
    }
    /// Inställningarna i den sparade labbfilen.
    fn startup(&self, _by: &By) -> Result<String, String> {
        Err(tr("% Det finns ingen sparad labbfil.").into())
    }
}

/// Kommandon som alltid får köras: att lämna ett läge och terminalens mått.
fn free(command: &str) -> bool {
    [
        "exit",
        "end",
        "logout",
        "disable",
        "terminal length",
        "terminal width",
    ]
    .iter()
    .any(|f| command == *f || command.starts_with(&format!("{f} ")))
}

/// Raden som automationen känner igen på engelska, och förklaringen efter.
fn error_text(msg: &str) -> String {
    let msg = trl(msg);
    let body = msg.strip_prefix("% ").unwrap_or(&msg);
    format!("% Error: {body}")
}

/// Ett tolkningsfel, med markören under rätt tecken efter `indent` tecken.
fn fail_text(f: &Fail, indent: usize) -> String {
    let explain = trl(&f.msg);
    let explain = explain.strip_prefix("% ").unwrap_or(&explain);
    let english = if f.msg.starts_with("% Ofullständigt") {
        "% Incomplete command.".to_string()
    } else if f.msg.starts_with("% Tvetydigt") {
        "% Ambiguous command.".to_string()
    } else if f.col.is_some() || f.msg.starts_with("% Stöds inte") {
        "% Invalid input detected at '^' marker.".to_string()
    } else {
        return error_text(&f.msg);
    };
    let marker = f
        .col
        .map_or_else(String::new, |c| format!("{}^\n", " ".repeat(indent + c)));
    format!("{marker}{english}\n({explain})")
}

/// En utskrift som är ett fel får den form verktygen känner igen.
fn mark_errors(text: String) -> (String, bool) {
    if text.starts_with("% ") {
        (error_text(&text), true)
    } else {
        (text, false)
    }
}

/// Utan styrtecken: beskrivningar och namn kommer ur labbfilen och får inte
/// styra klientens terminal.
fn clean(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect();
    if out.len() > OUTPUT_MAX {
        let mut end = OUTPUT_MAX;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

fn crlf(text: &str) -> String {
    text.replace('\n', "\r\n")
}

enum Ask {
    /// Vanliga kommandon.
    Line,
    /// Lösenordet efter `enable`, med antal felaktiga försök.
    Password(u8),
}

pub struct Cli {
    host: Arc<dyn Host>,
    by: By,
    session: Session,
    privilege: u8,
    /// Får göra det som `#` får.
    elevated: bool,
    enable_secret: String,
    ask: Ask,
    line: String,
    /// Ofullständigt UTF-8-tecken.
    partial: Vec<u8>,
    input: VecDeque<u8>,
    escape: u8,
    after_cr: bool,
    history_at: Option<usize>,
    /// Rader som väntar bakom `--More--`.
    more: VecDeque<String>,
    /// Rader per sida; 0 = ingen sidindelning.
    rows: u16,
    failed: bool,
}

impl Cli {
    pub fn new(host: Arc<dyn Host>, by: By, privilege: u8, enable_secret: String) -> Cli {
        let mut session = Session::new(by.device);
        let elevated = privilege >= 15;
        if elevated {
            session.mode = Mode::Priv;
        }
        Cli {
            host,
            by,
            session,
            privilege,
            elevated,
            enable_secret,
            ask: Ask::Line,
            line: String::new(),
            partial: Vec::new(),
            input: VecDeque::new(),
            escape: 0,
            after_cr: false,
            history_at: None,
            more: VecDeque::new(),
            rows: 24,
            failed: false,
        }
    }

    /// Terminalens höjd från `pty-req`.
    pub fn set_rows(&mut self, rows: u32) {
        if rows > 0 {
            self.rows = rows.min(u32::from(u16::MAX)) as u16;
        }
    }

    /// Något kommando har gett fel (utgångsstatus för `exec`).
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn prompt(&self) -> String {
        self.session.prompt(&self.host.view().0)
    }

    /// Kör ett kommando ur en `exec`-förfrågan. Ger utskriften och om
    /// sessionen ska stängas.
    pub fn exec(&mut self, line: &str) -> (String, bool) {
        let line: String = line.chars().filter(|c| !c.is_control()).take(LINE_MAX).collect();
        self.rows = 0;
        let (text, close) = self.run(&line);
        (
            if text.is_empty() {
                text
            } else {
                crlf(&text) + "\r\n"
            },
            close,
        )
    }

    /// Inmatning från en interaktiv session. `out` får det som ska till
    /// klienten. Ger `false` när sessionen ska stängas.
    pub fn feed(&mut self, data: &[u8], out: &mut dyn FnMut(Vec<u8>)) -> bool {
        if self.input.len() + data.len() > INPUT_MAX {
            return false;
        }
        self.input.extend(data);
        while let Some(b) = self.input.pop_front() {
            if !self.byte(b, out) {
                return false;
            }
        }
        true
    }

    fn write_prompt(&self, out: &mut dyn FnMut(Vec<u8>)) {
        match self.ask {
            Ask::Line => out(format!("{}{}", self.prompt(), self.line).into_bytes()),
            Ask::Password(_) => out(b"Password: ".to_vec()),
        }
    }

    /// Byt raden som syns mot `new`.
    fn replace_line(&mut self, new: String, out: &mut dyn FnMut(Vec<u8>)) {
        let back = "\x08 \x08".repeat(self.line.chars().count());
        out(format!("{back}{new}").into_bytes());
        self.line = new;
    }

    fn pager(&mut self, b: u8, out: &mut dyn FnMut(Vec<u8>)) {
        let count = match b {
            b' ' => usize::from(self.rows.saturating_sub(1)).max(1),
            b'\r' | b'\n' => 1,
            b'q' | b'Q' | 3 | 26 => {
                self.more.clear();
                0
            }
            _ => return,
        };
        let wipe = format!("\r{}\r", " ".repeat(MORE.len()));
        let mut text = wipe;
        for _ in 0..count {
            let Some(l) = self.more.pop_front() else { break };
            text.push_str(&l);
            text.push_str("\r\n");
        }
        if !self.more.is_empty() {
            text.push_str(MORE);
        }
        out(text.into_bytes());
        if self.more.is_empty() {
            self.write_prompt(out);
        }
    }

    fn print(&mut self, text: &str, out: &mut dyn FnMut(Vec<u8>)) {
        if text.is_empty() {
            return;
        }
        let lines: Vec<String> = text.split('\n').map(String::from).collect();
        let page = usize::from(self.rows.saturating_sub(1)).max(1);
        if self.rows > 0 && lines.len() > page {
            out((lines[..page].join("\r\n") + "\r\n" + MORE).into_bytes());
            self.more = lines[page..].iter().cloned().collect();
        } else {
            out((lines.join("\r\n") + "\r\n").into_bytes());
        }
    }

    fn byte(&mut self, b: u8, out: &mut dyn FnMut(Vec<u8>)) -> bool {
        let after_cr = std::mem::replace(&mut self.after_cr, b == b'\r');
        // `\r\n` och `\r\0` är en enda radbrytning.
        if after_cr && matches!(b, b'\n' | 0) {
            return true;
        }
        if !self.more.is_empty() {
            self.pager(b, out);
            return true;
        }
        match self.escape {
            1 => {
                self.escape = if matches!(b, b'[' | b'O') { 2 } else { 0 };
                return true;
            }
            2 => {
                if (0x40..=0x7e).contains(&b) {
                    self.escape = 0;
                    if matches!(self.ask, Ask::Line) {
                        self.arrow(b, out);
                    }
                }
                return true;
            }
            _ => {}
        }
        let password = matches!(self.ask, Ask::Password(_));
        match b {
            b'\r' | b'\n' => return self.enter(out),
            27 => self.escape = 1,
            8 | 127 => {
                if self.line.pop().is_some() && !password {
                    out(b"\x08 \x08".to_vec());
                }
            }
            3 => {
                self.line.clear();
                self.ask = Ask::Line;
                out(b"^C\r\n".to_vec());
                self.write_prompt(out);
            }
            4 if self.line.is_empty() => return false,
            21 => {
                let shown = if password {
                    String::new()
                } else {
                    "\x08 \x08".repeat(self.line.chars().count())
                };
                self.line.clear();
                out(shown.into_bytes());
            }
            26 if !password => {
                self.line.clear();
                out(b"^Z\r\n".to_vec());
                if self.session.mode.is_config() {
                    let (text, _) = self.run("end");
                    self.print(&text, out);
                }
                self.write_prompt(out);
            }
            b'\t' if !password => {
                let (topo, built) = self.host.view();
                let ctx = Context {
                    topo: &topo,
                    built: built.as_deref(),
                };
                if let Some(full) = self.session.complete(ctx, &self.line)
                    && full.len() <= LINE_MAX
                {
                    self.replace_line(full, out);
                }
            }
            b'?' if !password => {
                let (topo, built) = self.host.view();
                let ctx = Context {
                    topo: &topo,
                    built: built.as_deref(),
                };
                let help = clean(&self.session.help(ctx, &self.line));
                out(b"?\r\n".to_vec());
                out((crlf(&help) + "\r\n").into_bytes());
                self.write_prompt(out);
            }
            0..=31 => {}
            _ => {
                self.partial.push(b);
                let c = match std::str::from_utf8(&self.partial) {
                    Ok(s) => s.chars().next(),
                    Err(e) if e.error_len().is_none() && self.partial.len() < 4 => return true,
                    Err(_) => None,
                };
                self.partial.clear();
                if let Some(c) = c.filter(|c| !c.is_control())
                    && self.line.len() < LINE_MAX
                {
                    self.line.push(c);
                    if !password {
                        out(c.to_string().into_bytes());
                    }
                }
            }
        }
        true
    }

    fn arrow(&mut self, key: u8, out: &mut dyn FnMut(Vec<u8>)) {
        let n = self.session.history.len();
        if n == 0 {
            return;
        }
        let at = match key {
            b'A' => Some(self.history_at.map_or(n - 1, |i| i.saturating_sub(1))),
            b'B' => self.history_at.map(|i| i + 1).filter(|i| *i < n),
            _ => return,
        };
        self.history_at = at;
        let new = at.map_or_else(String::new, |i| self.session.history[i].clone());
        self.replace_line(new, out);
    }

    fn enter(&mut self, out: &mut dyn FnMut(Vec<u8>)) -> bool {
        let line = std::mem::take(&mut self.line);
        self.history_at = None;
        out(b"\r\n".to_vec());
        match self.ask {
            Ask::Password(tries) => return self.password(&line, tries, out),
            Ask::Line => {
                let (text, close) = self.run(&line);
                self.print(&text, out);
                if close {
                    return false;
                }
                if self.more.is_empty() {
                    self.write_prompt(out);
                }
            }
        }
        true
    }

    /// Ger `false` när sessionen ska stängas efter för många fel.
    fn password(&mut self, line: &str, tries: u8, out: &mut dyn FnMut(Vec<u8>)) -> bool {
        if super::server::same_secret(line, &self.enable_secret) {
            self.ask = Ask::Line;
            self.session.mode = Mode::Priv;
            self.elevated = true;
        } else {
            std::thread::sleep(super::server::REJECT_WAIT);
            if self.host.enable_failed(&self.by) {
                out(b"% Bad secrets\r\n".to_vec());
                return false;
            }
            if tries + 1 < ENABLE_TRIES {
                self.ask = Ask::Password(tries + 1);
            } else {
                self.ask = Ask::Line;
                self.failed = true;
                out(b"% Bad secrets\r\n".to_vec());
            }
        }
        self.write_prompt(out);
        true
    }

    /// Kör en rad. Ger utskriften och om sessionen ska stängas.
    fn run(&mut self, line: &str) -> (String, bool) {
        let (topo, built) = self.host.view();
        let prompt_len = self.session.prompt(&topo).chars().count();
        self.session.vty = Some(self.host.vty(&self.by));
        let was_config = self.session.mode.is_config();
        let ctx = Context {
            topo: &topo,
            built: built.as_deref(),
        };
        // Nyckelrader, kommentarer och `?` är inga kommandon.
        let text = line.trim();
        let command =
            !(text.is_empty() || text.starts_with('!') || line.ends_with('?') || self.in_key_string());
        let canonical = command.then(|| self.session.canonical(ctx, line)).flatten();
        let shown = if command {
            audit::mask(canonical.as_deref(), text)
        } else {
            String::new()
        };
        self.by.line = shown.clone();
        let record = |host: &dyn Host, by: &By, outcome, detail: &str| {
            if command {
                host.audit_command(by, &shown, outcome, detail);
            }
        };
        if let Some(c) = &canonical
            && !free(c)
            && let Err(e) = self.host.authorize(&self.by, c)
        {
            record(&*self.host, &self.by, Outcome::Denied, "AAA");
            self.failed = true;
            return (clean(&error_text(&e)), false);
        }
        let reply = self.session.execute(ctx, line);
        if let Some(n) = self.session.length.take() {
            self.rows = n;
        }
        let entered = !was_config && self.session.mode.is_config();
        if entered {
            self.by.block += 1;
        }
        let reply = match reply {
            // Som på en riktig enhet, utan "% Error".
            Ok(Reply::Enable) if self.enable_secret.is_empty() && self.privilege < 15 => {
                self.failed = true;
                record(&*self.host, &self.by, Outcome::Denied, "");
                return ("% No password set".to_string(), false);
            }
            Ok(r) => r,
            Err(f) => {
                self.failed = true;
                // Felet kan citera det som skrevs: loggen får det inte.
                record(&*self.host, &self.by, Outcome::Failed, "");
                return (clean(&fail_text(&f, prompt_len)), false);
            }
        };
        let denied = matches!(reply, Reply::Edits { .. } | Reply::Save | Reply::Accounting) && !self.elevated;
        let applied = matches!(reply, Reply::Edits { .. } | Reply::Save);
        let result = match reply {
            _ if denied => Err(tr("% Du saknar behörighet.").to_string()),
            Reply::Text(s) => {
                let s = if entered {
                    format!("Enter configuration commands, one per line.  End with CNTL/Z.\n{s}")
                } else {
                    s
                };
                Ok(s)
            }
            Reply::Show(show) => {
                let host = self.host.clone();
                Ok(show.run(&mut |argv| host.read(argv)))
            }
            Reply::Edits { edits, note } => self.host.apply(&self.by, edits, note),
            Reply::Save => self.host.save(&self.by),
            Reply::Accounting => Ok(self.host.accounting(&self.by).join("\n")),
            Reply::Enable => {
                if !self.enable_secret.is_empty() {
                    self.ask = Ask::Password(0);
                    Ok(String::new())
                } else {
                    self.session.mode = Mode::Priv;
                    self.elevated = true;
                    Ok(String::new())
                }
            }
            Reply::Close => {
                record(&*self.host, &self.by, Outcome::Ok, "");
                return (String::new(), true);
            }
        };
        match &result {
            _ if denied => record(&*self.host, &self.by, Outcome::Denied, ""),
            Err(e) => record(
                &*self.host,
                &self.by,
                Outcome::Failed,
                if applied { e } else { "" },
            ),
            Ok(_) => record(&*self.host, &self.by, Outcome::Ok, ""),
        }
        if self.session.mode == Mode::User {
            self.elevated = self.privilege >= 15;
        }
        let (text, failed) = match result {
            Ok(s) => mark_errors(s),
            Err(e) => (error_text(&e), true),
        };
        self.failed |= failed;
        (clean(&text), false)
    }

    /// Kör en rad i ett skript (`scp`): utskriften och om den gav fel.
    pub fn line(&mut self, line: &str) -> (String, bool) {
        let before = std::mem::take(&mut self.failed);
        let (text, _) = self.exec(line);
        let failed = std::mem::replace(&mut self.failed, before);
        (text.trim_end().to_string(), failed)
    }

    /// Klistras en nyckel in just nu?
    pub fn in_key_string(&self) -> bool {
        matches!(self.session.mode, Mode::KeyString(_))
    }

    /// Första raden till en ny interaktiv session.
    pub fn start(&self, out: &mut dyn FnMut(Vec<u8>)) {
        out(b"\r\n".to_vec());
        self.write_prompt(out);
    }
}
