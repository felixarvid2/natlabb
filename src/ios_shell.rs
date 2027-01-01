//! `natlabb kommandorad FIL ENHET`: [kommandoraden](crate::ios) i ett skal.
//! På en terminal med radredigering (Tab, `?`, pil upp); annars läses
//! kommandona rad för rad från stdin, och fel får radnummer.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, bail};

use crate::i18n::{tr, trf, trl};
use crate::ios::{self, Context, Reply, Session};
use crate::model::{NodeKind, Topology};

pub struct Options {
    /// Neka `configure` och `write`.
    pub read_only: bool,
}

/// Bygger skillnaden mellan det byggda och filen (vid `write` med `--bygg`).
pub type Build<'a> = dyn FnMut(&Topology) -> anyhow::Result<()> + 'a;

/// Kör ett läsande kommando som den här processen.
fn run_local(argv: &[String]) -> ios::Output {
    let Some((prog, args)) = argv.split_first() else {
        return Err("tomt kommando".into());
    };
    match Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            if o.status.success() {
                Ok(out)
            } else {
                Err(out + &String::from_utf8_lossy(&o.stderr))
            }
        }
        Err(e) => Err(format!("{prog}: {e}")),
    }
}

/// Finns enheten i det byggda nätet?
fn is_built(t: &Topology, device: crate::model::NodeId) -> bool {
    let Some(n) = t.node(device) else { return false };
    match n.netns() {
        Some(ns) => run_local(&["ip".into(), "netns".into(), "list".into()])
            .is_ok_and(|o| o.lines().any(|l| l.split_whitespace().next() == Some(ns))),
        None => Path::new("/sys/class/net").join(&n.name).exists(),
    }
}

struct Shell<'a> {
    file: &'a Path,
    topo: Topology,
    built: Option<Topology>,
    session: Session,
    unsaved: bool,
    warned: bool,
    build: Option<&'a mut Build<'a>>,
}

impl Shell<'_> {
    fn prompt(&self) -> String {
        self.session.prompt(&self.topo)
    }

    fn context(&self) -> Context<'_> {
        Context {
            topo: &self.topo,
            built: self.built.as_ref(),
        }
    }

    /// Kör en rad. Ger utskriften, om det var ett fel och om det är slut.
    fn line(&mut self, line: &str) -> (String, bool, bool) {
        let indent = self.prompt().chars().count() + 1;
        let ctx = Context {
            topo: &self.topo,
            built: self.built.as_ref(),
        };
        let reply = match self.session.execute(ctx, line) {
            Ok(r) => r,
            Err(f) => return (f.render(indent), true, false),
        };
        match reply {
            Reply::Text(s) => (s, false, false),
            // Bara SSH-sessioner får frågan om lösenord.
            Reply::Enable => (String::new(), false, false),
            // Bara SSH-sessioner har någon logg att visa.
            Reply::Accounting => (String::new(), false, false),
            Reply::Edits { edits, note } => match ios::apply(&self.topo, &edits, &note) {
                Ok((t, out)) => {
                    self.unsaved |= t != self.topo;
                    self.topo = t;
                    (out, false, false)
                }
                Err(e) => (e, true, false),
            },
            Reply::Show(show) => (show.run(&mut run_local), false, false),
            Reply::Save => match self.save() {
                Ok(s) => (s, false, false),
                Err(e) => (trl(&format!("% {e:#}")).into_owned(), true, false),
            },
            Reply::Close => {
                if self.unsaved && !self.warned && std::io::stdin().is_terminal() {
                    self.warned = true;
                    let warning =
                        tr("% Ändringarna är inte sparade. Skriv write, eller exit igen för att kasta dem.");
                    (warning.into(), false, false)
                } else {
                    (String::new(), false, true)
                }
            }
        }
    }

    fn save(&mut self) -> anyhow::Result<String> {
        self.topo
            .save(self.file)
            .with_context(|| format!("kunde inte skriva {}", self.file.display()))?;
        self.unsaved = false;
        let mut out = trf(format!("Sparade {}.", self.file.display()));
        if self.built.as_ref().is_some_and(|b| *b != self.topo) {
            match self.build.as_mut() {
                Some(build) => {
                    let old = self.built.clone().unwrap_or_default();
                    build(&old)?;
                    self.built = Some(self.topo.clone());
                    out.push_str(tr(" Ändringen är byggd."));
                }
                None => out.push_str(tr(" Det byggda nätet är oförändrat (--bygg bygger ändringen).")),
            }
        }
        Ok(out)
    }
}

/// Kommandoraden mot enheten `device` i filen.
pub fn run<'a>(
    file: &'a Path,
    device: &str,
    options: Options,
    build: Option<&'a mut Build<'a>>,
) -> anyhow::Result<()> {
    let topo = Topology::load(file)?;
    let Some(node) = topo.nodes.iter().find(|n| n.name == device) else {
        bail!("det finns ingen enhet som heter {device}");
    };
    if !ios::has_cli(node.kind) {
        bail!(
            "{device} är {}; kommandoraden finns på {} och {}",
            node.kind.label(),
            NodeKind::Router.label(),
            NodeKind::Switch.label()
        );
    }
    let mut session = Session::new(node.id);
    session.read_only = options.read_only;
    // SAFETY: geteuid har inga förutsättningar.
    let root = unsafe { libc::geteuid() } == 0;
    let built = (root && is_built(&topo, node.id)).then(|| topo.clone());
    if !root {
        eprintln!(
            "{}",
            tr("Obs: utan sudo går det byggda nätet inte att läsa (show running-config fungerar).")
        );
    }
    let mut shell = Shell {
        file,
        topo,
        built,
        session,
        unsaved: false,
        warned: false,
        build,
    };
    let errors = if std::io::stdin().is_terminal() {
        interactive(&mut shell)?;
        0
    } else {
        piped(&mut shell, std::io::stdin().lock())?
    };
    if shell.unsaved {
        eprintln!("{}", tr("Obs: ändringarna sparades inte (write memory saknas)."));
    }
    if errors > 0 {
        bail!("{errors} rader gav fel");
    }
    Ok(())
}

fn piped(shell: &mut Shell, input: impl BufRead) -> anyhow::Result<usize> {
    let mut errors = 0;
    let mut out = std::io::stdout().lock();
    for (i, line) in input.lines().enumerate() {
        let line = line?;
        writeln!(out, "{} {}", shell.prompt(), ios::masked(&line))?;
        let (text, failed, close) = shell.line(&line);
        if failed {
            errors += 1;
            writeln!(out, "{text}\n{}", trf(format!("(rad {})", i + 1)))?;
        } else if !text.is_empty() {
            writeln!(out, "{text}")?;
        }
        out.flush()?;
        if close {
            break;
        }
    }
    Ok(errors)
}

/// Terminalen i rått läge tills värdet släpps.
struct Raw(libc::termios);

impl Raw {
    fn new() -> anyhow::Result<Raw> {
        // SAFETY: termios är en ren C-struktur som tcgetattr fyller i.
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd 0 är stdin och `old` är giltig.
        if unsafe { libc::tcgetattr(0, &mut old) } != 0 {
            bail!("kunde inte läsa terminalens inställningar");
        }
        let mut raw = old;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: som ovan.
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
            bail!("kunde inte ställa in terminalen");
        }
        Ok(Raw(old))
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: återställer det tcgetattr gav.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}

enum Key {
    Char(char),
    Enter,
    Tab,
    Back,
    Up,
    Down,
    /// Ctrl+C.
    Cancel,
    /// Ctrl+D.
    End,
    /// Ctrl+Z: som `end`.
    Exec,
    Other,
}

fn key(input: &mut impl Read) -> std::io::Result<Key> {
    let mut b = [0u8; 1];
    let mut next = |b: &mut [u8; 1]| input.read_exact(b);
    if next(&mut b).is_err() {
        return Ok(Key::End);
    }
    Ok(match b[0] {
        b'\r' | b'\n' => Key::Enter,
        b'\t' => Key::Tab,
        8 | 127 => Key::Back,
        3 => Key::Cancel,
        4 => Key::End,
        26 => Key::Exec,
        27 => {
            next(&mut b)?;
            if b[0] != b'[' {
                return Ok(Key::Other);
            }
            next(&mut b)?;
            match b[0] {
                b'A' => Key::Up,
                b'B' => Key::Down,
                _ => Key::Other,
            }
        }
        c if c < 32 => Key::Other,
        c if c < 128 => Key::Char(c as char),
        c => {
            // Resten av ett UTF-8-tecken.
            let mut bytes = vec![c];
            for _ in 1..c.leading_ones().clamp(2, 4) {
                next(&mut b)?;
                bytes.push(b[0]);
            }
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.chars().next())
                .map_or(Key::Other, Key::Char)
        }
    })
}

fn interactive(shell: &mut Shell) -> anyhow::Result<()> {
    println!(
        "{}",
        tr("Kommandorad (IOS-lik). Skriv ? för hjälp, enable för att börja, exit för att sluta.")
    );
    let mut raw = Some(Raw::new()?);
    // Inte låst: ett bygge vid `write` kan behöva fråga användaren.
    let mut input = std::io::stdin();
    let mut line = String::new();
    // Var i historiken pil upp står.
    let mut at: Option<usize> = None;
    loop {
        print!("\r\x1b[K{} {line}", shell.prompt());
        std::io::stdout().flush()?;
        match key(&mut input)? {
            Key::Char('?') => {
                println!("?\n{}", shell.session.help(shell.context(), &line));
            }
            Key::Char(c) => line.push(c),
            Key::Back => {
                line.pop();
            }
            Key::Tab => {
                if let Some(full) = shell.session.complete(shell.context(), &line) {
                    line = full;
                }
            }
            Key::Up | Key::Down if shell.session.history.is_empty() => {}
            Key::Up => {
                let n = shell.session.history.len();
                let i = at.map_or(n - 1, |i| i.saturating_sub(1));
                at = Some(i);
                line = shell.session.history[i].clone();
            }
            Key::Down => {
                let next = at.map(|i| i + 1).filter(|i| *i < shell.session.history.len());
                at = next;
                line = next.map_or_else(String::new, |i| shell.session.history[i].clone());
            }
            Key::Cancel => {
                println!("^C");
                line.clear();
                at = None;
            }
            Key::End if line.is_empty() => {
                println!();
                return Ok(());
            }
            Key::Exec => {
                println!("^Z");
                line.clear();
                if shell.session.mode.is_config() {
                    println!("{}", shell.line("end").0);
                }
            }
            Key::Enter => {
                println!("\r\x1b[K{} {}", shell.prompt(), ios::masked(&line));
                // Vanligt läge medan kommandot körs (Ctrl+C och frågor).
                drop(raw.take());
                let (text, _, close) = shell.line(&line);
                raw = Some(Raw::new()?);
                if !text.is_empty() {
                    println!("{text}");
                }
                if close {
                    return Ok(());
                }
                line.clear();
                at = None;
            }
            Key::End | Key::Other => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tangenter() {
        let mut input: &[u8] = "a\x1b[A\t\u{e5}".as_bytes();
        assert!(matches!(key(&mut input).unwrap(), Key::Char('a')));
        assert!(matches!(key(&mut input).unwrap(), Key::Up));
        assert!(matches!(key(&mut input).unwrap(), Key::Tab));
        assert!(matches!(key(&mut input).unwrap(), Key::Char('\u{e5}')));
        assert!(matches!(key(&mut input).unwrap(), Key::End));
    }
}
