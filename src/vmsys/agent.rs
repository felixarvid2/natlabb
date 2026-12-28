//! Övervakaren `natlabb vmsys-kor SYSTEM -- qemu-system-x86_64 ...`: startar
//! QEMU och äger serieporten. Texten går till stdout (konsolen i programmet)
//! och det användaren skriver kommer på stdin. Rader som börjar med
//! [`CONTROL`] är till övervakaren själv:
//!
//! - `skriv SPEC` skriver grundinställningen igen,
//! - `status PING` läser liveinfo (RouterOS) och pingar adresserna.
//!
//! Första raden på stdin är [`Start`] med grundinställningen. Den innehåller
//! lösenordet och kommer därför aldrig på kommandoraden. Medan övervakaren
//! själv skriver i systemet visas ingenting av dialogen.

use std::collections::VecDeque;
use std::io::{BufRead, Read, Write};
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::serial::Term;
use super::{Spec, Start, check_spec, mikrotik_commands, opnsense_script, vyos_commands};
use crate::model::NetSystem;

/// Inleder rader som inte är konsoltext.
pub const CONTROL: char = '\u{1}';
pub const WRITE: &str = "skriv";
pub const STATUS: &str = "status";
/// Grundinställningen är skriven.
pub const DONE: &str = "klart";
/// Liveinfo, som JSON.
pub const INFO: &str = "info";

/// Så länge får systemet ta på sig att starta (emulering är långsam).
const BOOT: Duration = Duration::from_secs(1800);
/// Ett steg i en inloggad dialog.
const STEP: Duration = Duration::from_secs(300);
/// Så många gånger provas lösenorden i RouterOS vid första inloggningen.
const ROS_ROUNDS: u32 = 8;
/// Vilan mellan omgångarna.
const ROS_PAUSE: Duration = Duration::from_secs(20);

/// Det liveinfon säger.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Info {
    /// Gick det att logga in med lösenordet i ritningen?
    pub logged_in: bool,
    pub version: String,
    /// (namn, igång)
    pub interfaces: Vec<(String, bool)>,
    /// (adress, gränssnitt)
    pub addresses: Vec<(String, String)>,
    /// (mål, gateway eller gränssnitt)
    pub routes: Vec<(String, String)>,
    /// (från namnrymd, adress, svarade)
    pub ping: Vec<(String, String, bool)>,
}

pub enum Event {
    Serial(Vec<u8>),
    Input(String),
    /// QEMU stängde serieporten.
    Closed,
}

/// Dialogen med gästen.
pub struct Session<W: Write, O: Write> {
    sys: NetSystem,
    events: Receiver<Event>,
    guest: W,
    out: O,
    term: Term,
    /// Text att söka i, sedan förra träffen.
    seen: String,
    /// Visas inte, för övervakaren skriver själv.
    quiet: bool,
    /// Det användaren skrivit medan övervakaren arbetade.
    queue: VecDeque<String>,
    secret: String,
    last_data: Instant,
    closed: bool,
    /// Har inloggningsfrågan setts? Före det skickas ingenting, för en tangent
    /// kan avbryta en start (OPNsense frågar om gränssnitten då).
    booted: bool,
    marker: u32,
}

impl<W: Write, O: Write> Session<W, O> {
    pub fn new(sys: NetSystem, events: Receiver<Event>, guest: W, out: O) -> Self {
        Session {
            sys,
            events,
            guest,
            out,
            term: Term::default(),
            seen: String::new(),
            quiet: false,
            queue: VecDeque::new(),
            secret: String::new(),
            last_data: Instant::now(),
            closed: false,
            booted: false,
            marker: 0,
        }
    }

    fn print(&mut self, line: &str) {
        let line = if self.secret.is_empty() {
            line.to_string()
        } else {
            line.replace(&self.secret, "********")
        };
        // Bara övervakaren får skriva rader som börjar med styrtecknet.
        let line = line.trim_start_matches(CONTROL);
        let _ = writeln!(self.out, "{line}");
        let _ = self.out.flush();
    }

    fn say(&mut self, msg: &str) {
        self.print(msg);
    }

    fn control(&mut self, what: &str, rest: &str) {
        let _ = writeln!(self.out, "{CONTROL}{what} {rest}");
        let _ = self.out.flush();
    }

    fn send(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.guest
            .write_all(data)
            .and_then(|_| self.guest.flush())
            .context("natlabb: Systemet har stängts av.")
    }

    /// Hanterar en händelse, eller väntar högst `wait`. Styrrader läggs i kön.
    fn pump(&mut self, wait: Duration) -> anyhow::Result<()> {
        if self.closed {
            bail!("natlabb: Systemet har stängts av.");
        }
        match self.events.recv_timeout(wait) {
            Ok(Event::Serial(b)) => {
                self.last_data = Instant::now();
                let c = self.term.push(&b);
                if !c.reply.is_empty() {
                    self.send(&c.reply)?;
                }
                self.seen.push_str(&c.text);
                self.booted |= self.seen.contains("ogin: ");
                if self.seen.len() > 64 * 1024 {
                    let mut cut = self.seen.len() - 32 * 1024;
                    while !self.seen.is_char_boundary(cut) {
                        cut += 1;
                    }
                    self.seen.drain(..cut);
                }
                if !self.quiet {
                    for l in c.lines {
                        self.print(&l);
                    }
                }
            }
            Ok(Event::Input(line)) => self.queue.push_back(line),
            Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => {
                self.closed = true;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if !self.quiet
            && self.last_data.elapsed() > Duration::from_millis(400)
            && let Some(p) = self.term.partial()
        {
            self.print(&p);
        }
        Ok(())
    }

    /// Väntar på någon av texterna och svarar med dess nummer. Allt före och
    /// med träffen tas bort; texten före svaras med.
    fn expect(&mut self, what: &[&str], limit: Duration) -> anyhow::Result<(usize, String)> {
        let end = Instant::now() + limit;
        loop {
            let hit = what
                .iter()
                .enumerate()
                .filter_map(|(i, w)| self.seen.find(w).map(|at| (at, i, w.len())))
                .min();
            if let Some((at, i, len)) = hit {
                let before = self.seen[..at].to_string();
                self.seen.drain(..at + len);
                return Ok((i, before));
            }
            if Instant::now() > end {
                bail!("natlabb: Systemet svarade inte i tid.");
            }
            self.pump(Duration::from_millis(100))?;
        }
    }

    /// Skriver en rad och väntar på svaret.
    fn ask(&mut self, line: &str, what: &[&str], limit: Duration) -> anyhow::Result<(usize, String)> {
        self.seen.clear();
        self.send(format!("{line}\r").as_bytes())?;
        self.expect(what, limit)
    }

    // ------------------------------------------------------------ RouterOS

    /// Ber systemet visa sin fråga igen, om det redan har startat.
    fn nudge(&mut self) -> anyhow::Result<()> {
        if self.booted {
            self.seen.clear();
            self.send(b"\r")?;
        }
        Ok(())
    }

    /// Tar emot från gästen en stund.
    fn rest(&mut self, time: Duration) -> anyhow::Result<()> {
        let end = Instant::now() + time;
        while Instant::now() < end {
            self.pump(Duration::from_millis(100))?;
        }
        Ok(())
    }

    /// Loggar in (med terminalinställningar utan färger), och sätter lösenordet
    /// första gången.
    fn ros_login(&mut self, password: &str, set_new: bool) -> anyhow::Result<()> {
        // Antingen kom inloggningsfrågan, eller så ber vi om den.
        if !self.seen.contains("Login: ") {
            self.nudge()?;
        }
        let mut tries = vec![password.to_string()];
        if set_new {
            tries.push(String::new());
        }
        let mut tried = 0;
        let prompts = ["Login: ", "] > ", "[Y/n]: ", "new password> "];
        let mut limit = BOOT;
        let mut ours = false;
        // Vid första starten visas inloggningsfrågan innan RouterOS har skapat
        // användaren, och då nekas även det tomma lösenordet ett tag.
        let mut rounds = if set_new { ROS_ROUNDS } else { 1 };
        loop {
            let (i, _) = self.expect(&prompts, limit)?;
            limit = STEP;
            match i {
                0 => {
                    if tried >= tries.len() {
                        rounds -= 1;
                        if rounds == 0 {
                            bail!("natlabb: Lösenordet i ritningen stämmer inte. Återställ disken.");
                        }
                        self.rest(ROS_PAUSE)?;
                        tried = 0;
                    }
                    self.ask("admin+cte4096w", &["Password: "], STEP)?;
                    let pw = tries[tried].clone();
                    tried += 1;
                    ours = true;
                    self.seen.clear();
                    self.send(format!("{pw}\r").as_bytes())?;
                }
                1 if ours => return Ok(()),
                // Användarens egen inloggning har andra terminalinställningar:
                // logga ut och in igen.
                1 => {
                    self.seen.clear();
                    self.send(b"/quit\r")?;
                }
                2 => self.send(b"n")?,
                _ => {
                    if !set_new {
                        bail!("natlabb: Systemet har inget lösenord än. Skriv grundinställningen.");
                    }
                    // Frågan ritas om flera gånger: vänta på nästa i tur.
                    self.ask(password, &["repeat new password> "], STEP)?;
                    self.ask(password, &["] > "], STEP)?;
                    return Ok(());
                }
            }
        }
    }

    /// Ett kommando i RouterOS; svarar med utdatan.
    fn ros_run(&mut self, cmd: &str) -> anyhow::Result<String> {
        self.marker += 1;
        let m = self.marker;
        self.seen.clear();
        self.send(format!("{cmd}\r:put (\"NL\" . \"K{m}\")\r").as_bytes())?;
        let (_, out) = self.expect(&[&format!("NLK{m}\n")], STEP)?;
        Ok(out)
    }

    fn ros_write(&mut self, spec: &Spec) -> anyhow::Result<()> {
        self.ros_login(&spec.password, true)?;
        for c in mikrotik_commands(spec) {
            let out = self.ros_run(&c)?;
            if let Some(err) = ros_error(&out) {
                // Raden kan innehålla lösenordet och visas inte.
                bail!("natlabb: RouterOS tog inte emot en rad: {err}");
            }
        }
        self.ask("/quit", &["Login: "], STEP)?;
        Ok(())
    }

    fn ros_status(&mut self, password: &str) -> anyhow::Result<Info> {
        self.ros_login(password, false)?;
        let mut out = String::new();
        for c in [
            r#":put ("NL" . "V|" . [/system resource get version])"#,
            r#":foreach i in=[/interface find] do={ :put ("NL" . "I|" . [/interface get $i name] . "|" . [/interface get $i running]) }"#,
            r#":foreach i in=[/ip address find] do={ :put ("NL" . "A|" . [/ip address get $i address] . "|" . [/ip address get $i interface]) }"#,
            r#":foreach i in=[/ip route find where active] do={ :put ("NL" . "R|" . [/ip route get $i dst-address] . "|" . [/ip route get $i gateway]) }"#,
        ] {
            out.push_str(&self.ros_run(c)?);
        }
        self.ask("/quit", &["Login: "], STEP)?;
        Ok(parse_status(&out))
    }

    // ------------------------------------------------------------ OPNsense

    fn opn_login(&mut self, password: &str, set_new: bool) -> anyhow::Result<()> {
        if !self.seen.contains("login: ") {
            self.nudge()?;
        }
        let mut tries = vec![password.to_string()];
        if set_new {
            tries.push("opnsense".into());
        }
        let mut tried = 0;
        let mut limit = BOOT;
        loop {
            let (i, _) = self.expect(&["login: ", "Enter an option: ", "Password:", "# "], limit)?;
            limit = STEP;
            match i {
                0 => {
                    if tried >= tries.len() {
                        bail!("natlabb: Lösenordet i ritningen stämmer inte. Återställ disken.");
                    }
                    self.ask("root", &["Password:"], STEP)?;
                    let pw = tries[tried].clone();
                    tried += 1;
                    self.seen.clear();
                    self.send(format!("{pw}\r").as_bytes())?;
                }
                1 => return Ok(()),
                2 => self.send(b"\r")?,
                // Ett skal: tillbaka till menyn.
                _ => self.send(b"exit\r")?,
            }
        }
    }

    fn opn_write(&mut self, spec: &Spec) -> anyhow::Result<()> {
        self.opn_login(&spec.password, true)?;
        self.ask("8", &["# "], STEP)?;
        self.ask("/bin/sh", &["# "], STEP)?;
        self.ask("cat > /tmp/natlabb.php <<'NATLABB_SLUT'", &["\n> "], STEP)?;
        for line in opnsense_script(spec).lines() {
            self.ask(line, &["\n> "], STEP)?;
        }
        self.ask("NATLABB_SLUT", &["# "], STEP)?;
        // Ekot av kommandot innehåller inte "NLSLUT".
        let (_, out) = self.ask(r#"php /tmp/natlabb.php; echo "NL""SLUT""#, &["NLSLUT\n"], STEP)?;
        if !out.contains("NATLABB-OK") {
            bail!("natlabb: OPNsense tog inte emot grundinställningen.");
        }
        self.ask(
            r#"rm -f /tmp/natlabb.php; /usr/local/etc/rc.reload_all >/dev/null 2>&1; echo "NL""OM""#,
            &["NLOM\n"],
            BOOT,
        )?;
        self.ask("exit", &["# "], STEP)?;
        self.ask("exit", &["Enter an option: "], STEP)?;
        self.ask("0", &["login: "], STEP)?;
        Ok(())
    }

    // ------------------------------------------------------------ VyOS

    /// Inte provad mot en riktig VyOS.
    fn vyos_write(&mut self, spec: &Spec) -> anyhow::Result<()> {
        if !self.seen.contains("login: ") {
            self.nudge()?;
        }
        let mut tries = vec![spec.password.clone(), "vyos".into()].into_iter();
        let mut limit = BOOT;
        loop {
            let (i, _) = self.expect(&["login: ", "$ "], limit)?;
            limit = STEP;
            if i == 1 {
                break;
            }
            let Some(pw) = tries.next() else {
                bail!("natlabb: Lösenordet i ritningen stämmer inte. Återställ disken.");
            };
            self.ask("vyos", &["Password:"], STEP)?;
            self.seen.clear();
            self.send(format!("{pw}\r").as_bytes())?;
        }
        self.ask("configure", &["# "], STEP)?;
        for c in vyos_commands(spec) {
            let (_, out) = self.ask(&c, &["# "], STEP)?;
            if out.contains("Invalid") || out.contains("not valid") {
                bail!("natlabb: VyOS tog inte emot en rad.");
            }
        }
        let (_, out) = self.ask("commit", &["# "], STEP)?;
        if out.contains("Commit failed") {
            bail!("natlabb: VyOS kunde inte aktivera grundinställningen.");
        }
        self.ask("save", &["# "], STEP)?;
        self.ask("exit", &["$ "], STEP)?;
        self.ask("exit", &["login: "], STEP)?;
        Ok(())
    }

    // ------------------------------------------------------------ Styrningen

    /// Skriver grundinställningen och berättar hur det gick.
    pub fn write(&mut self, spec: &Spec) {
        self.say("natlabb: Skriver grundinställningen. Konsolen visas igen när det är klart.");
        self.secret = spec.password.clone();
        self.quiet = true;
        let r = match self.sys {
            NetSystem::Mikrotik => self.ros_write(spec),
            NetSystem::Opnsense => self.opn_write(spec),
            NetSystem::Vyos => self.vyos_write(spec),
        };
        self.quiet = false;
        match r {
            Ok(()) => {
                self.say("natlabb: Grundinställningen är skriven. Tryck Enter för inloggningsfrågan.");
                self.control(DONE, "");
            }
            Err(e) => self.say(&format!("{e:#}")),
        }
    }

    fn status(&mut self, ping: &[(String, String)]) {
        let mut info = Info::default();
        // Före inloggningsfrågan finns inget att läsa, och att vänta på den
        // skulle hålla konsolen upptagen.
        if self.sys == NetSystem::Mikrotik && self.booted && !self.secret.is_empty() {
            let pw = self.secret.clone();
            self.quiet = true;
            match self.ros_status(&pw) {
                Ok(i) => info = i,
                Err(e) => {
                    self.quiet = false;
                    self.say(&format!("{e:#}"));
                }
            }
            self.quiet = false;
        }
        info.ping = ping
            .iter()
            .take(16)
            .filter(|(ns, ip)| name_ok(ns) && ip.parse::<IpAddr>().is_ok())
            .map(|(ns, ip)| (ns.clone(), ip.clone(), ping_once(ns, ip)))
            .collect();
        let json = serde_json::to_string(&info).unwrap_or_default();
        self.control(INFO, &json);
    }

    fn command(&mut self, line: &str) {
        let (what, rest) = line.split_once(' ').unwrap_or((line, ""));
        match what {
            WRITE => match serde_json::from_str::<Spec>(rest) {
                Ok(s) if check_spec(&s).is_ok() => self.write(&s),
                _ => self.say("natlabb: Grundinställningen gick inte att tolka."),
            },
            STATUS => {
                let ping: Vec<(String, String)> = serde_json::from_str(rest).unwrap_or_default();
                self.status(&ping);
            }
            _ => {}
        }
    }

    /// En rad från användaren: ett styrkommando eller text till serieporten.
    fn input(&mut self, line: String) -> anyhow::Result<()> {
        match line.strip_prefix(CONTROL) {
            Some(c) => self.command(c),
            None => {
                // Radbrytningen blir vagnretur; inga andra styrtecken än Ctrl+C.
                let text: String = line
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\u{3}')
                    .collect();
                self.send(text.as_bytes())?;
                if !text.ends_with('\u{3}') {
                    self.send(b"\r")?;
                }
            }
        }
        Ok(())
    }

    /// Huvudloopen: skriver grundinställningen om det begärs och vidarebefordrar
    /// sedan tills systemet stängs av.
    pub fn run(&mut self, start: &Start) {
        self.secret = start.spec.password.clone();
        if start.auto {
            self.write(&start.spec);
        }
        while !self.closed {
            if let Some(line) = self.queue.pop_front() {
                if self.input(line).is_err() {
                    break;
                }
            } else if self.pump(Duration::from_millis(100)).is_err() {
                break;
            }
        }
    }
}

/// Raden som säger varför RouterOS nekade, om den gjorde det.
pub fn ros_error(out: &str) -> Option<String> {
    out.lines()
        .filter(|l| !l.contains("] > "))
        .find(|l| {
            [
                "failure:",
                "bad command",
                "syntax error",
                "expected ",
                "does not match",
                "invalid ",
                "no such item",
            ]
            .iter()
            .any(|w| l.contains(w))
        })
        .map(|l| l.trim().chars().take(120).collect())
}

/// Raderna `NLx|...` från RouterOS, med begränsat antal och längd.
pub fn parse_status(out: &str) -> Info {
    let mut info = Info {
        logged_in: true,
        ..Default::default()
    };
    let clean = |s: &str| -> String { s.trim().chars().take(60).collect() };
    for line in out.lines().filter(|l| l.starts_with("NL")).take(200) {
        let f: Vec<&str> = line.split('|').collect();
        match f.as_slice() {
            ["NLV", v] => info.version = clean(v),
            ["NLI", n, run] => info.interfaces.push((clean(n), run.trim() == "true")),
            ["NLA", a, i] => info.addresses.push((clean(a), clean(i))),
            ["NLR", d, g] => info.routes.push((clean(d), clean(g))),
            _ => {}
        }
    }
    info
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.starts_with('-')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn ping_once(ns: &str, ip: &str) -> bool {
    Command::new("ip")
        .args(["netns", "exec", ns, "ping", "-c", "1", "-W", "2", ip])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Argumenten efter `vmsys-kor`: systemet, `--` och QEMU-kommandot.
pub fn parse_args(args: &[String]) -> Option<(NetSystem, &[String])> {
    match args {
        [sys, dashes, rest @ ..]
            if dashes == "--" && rest.first().is_some_and(|q| q == "qemu-system-x86_64") =>
        {
            NetSystem::parse(sys).map(|s| (s, rest))
        }
        _ => None,
    }
}

fn read_serial(mut r: impl Read, tx: Sender<Event>) {
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = r.read(&mut buf) {
        if tx.send(Event::Serial(buf[..n].to_vec())).is_err() {
            return;
        }
    }
    let _ = tx.send(Event::Closed);
}

/// `natlabb vmsys-kor`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let (sys, qemu) =
        parse_args(args).ok_or_else(|| anyhow!("Använd: vmsys-kor SYSTEM -- qemu-system-x86_64 ..."))?;
    let mut first = String::new();
    std::io::stdin().lock().read_line(&mut first)?;
    let start: Start = serde_json::from_str(first.trim()).context("Grundinställningen saknas")?;
    check_spec(&start.spec).map_err(anyhow::Error::msg)?;

    let mut cmd = Command::new(&qemu[0]);
    cmd.args(&qemu[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // SAFETY: prctl är säker att anropa mellan fork och exec och tar inga pekare.
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("Kunde inte starta QEMU")?;
    let guest = child.stdin.take().context("QEMU saknar stdin")?;
    let serial = child.stdout.take().context("QEMU saknar stdout")?;
    let (tx, rx) = channel();
    let tx2 = tx.clone();
    std::thread::spawn(move || read_serial(serial, tx2));
    let pid = child.id();
    std::thread::spawn(move || {
        let mut line = String::new();
        let stdin = std::io::stdin();
        loop {
            line.clear();
            match stdin.lock().read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx
                        .send(Event::Input(line.trim_end_matches(['\n', '\r']).to_string()))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        // Programmet stängde: stäng av maskinen.
        // SAFETY: kill tar bara ett pid och en signal.
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    });
    Session::new(sys, rx, guest, std::io::stdout()).run(&start);
    let status = child.wait()?;
    std::process::exit(status.code().unwrap_or(0));
}
