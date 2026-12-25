//! `natlabb ai`: prova anslutningen, låt AI:n arbeta på en labbfil, och spara
//! nycklar.

use crate::i18n::{tr, trf};
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use anyhow::{Context, bail};

use super::file_host::{self, Lab};
use super::keys::{self, Keys};
use super::settings::{EngineKind, Settings};
use super::tools::Tools;
use super::tutor::{self, Exercise};
use super::{Command, Engine, EngineSpec, Event, endpoint, mask, providers};
use crate::model::Topology;

/// Flaggorna som väljer något annat än inställningarna.
pub fn settings(provider: Option<&str>, model: Option<&str>) -> anyhow::Result<Settings> {
    let mut s = Settings::load();
    if let Some(p) = provider {
        match p {
            "system" => s.engine = Some(EngineKind::System),
            "lokal" | providers::LOCAL => s.engine = Some(EngineKind::Local),
            _ => {
                if providers::find(p, &s.base, None).is_none() {
                    let ids: Vec<_> = providers::known().into_iter().map(|p| p.id).collect();
                    bail!(
                        "okänd tjänst {p}. Välj system, lokal, egen eller: {}",
                        ids.join(", ")
                    );
                }
                s.engine = Some(EngineKind::Api);
                if s.provider != p {
                    s.model.clear();
                }
                s.provider = p.into();
            }
        }
    }
    if let Some(m) = model {
        s.model = m.into();
    }
    Ok(s)
}

fn start(s: &Settings, lab: Arc<Mutex<Lab>>, tutor: bool) -> anyhow::Result<(Engine, mpsc::Receiver<Event>)> {
    let keys = Keys::load().map_err(anyhow::Error::msg)?;
    let spec = EngineSpec::from_settings(s, &keys).map_err(anyhow::Error::msg)?;
    let tools = Arc::new(Tools::new(file_host::host(lab)).tutor(tutor));
    let (tx, rx) = mpsc::channel();
    let engine = Engine::start(spec, tools, move |e| {
        let _ = tx.send(e);
    });
    Ok((engine, rx))
}

/// Skickar `question` och skriver ut svaret. Frågor om verktyg nekas alltid.
/// `after_tool` körs efter varje verktyg som lyckades.
fn converse(
    engine: &Engine,
    events: &mpsc::Receiver<Event>,
    question: Option<&str>,
    mut after_tool: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for event in events {
        match event {
            Event::SessionStarted { .. } => {
                println!("{}", tr("ansluten"));
                match question {
                    Some(q) => engine.send(Command::Prompt(q.to_string())),
                    None => return Ok(()),
                }
            }
            Event::Text(t) => {
                print!("{t}");
                std::io::stdout().flush().ok();
            }
            Event::ToolCall { title, .. } => println!("\n  [{title}]"),
            Event::ToolDone { ok: false, .. } => println!("{}", tr("  (misslyckades)")),
            Event::ToolDone { .. } => after_tool()?,
            Event::Permission(p) => {
                println!(
                    "{}",
                    trf(format!(
                        "\n  Agenten bad att få köra {} {}: nekat.",
                        p.title, p.arguments
                    ))
                );
                engine.send(Command::Answer {
                    request_id: p.request_id,
                    option_id: p.reject_once,
                });
            }
            Event::Note(n) => println!("\n{n}"),
            Event::TurnEnded => {
                println!();
                return Ok(());
            }
            Event::PromptFailed(e) => bail!("frågan misslyckades: {e}"),
            Event::Disconnected(e) => bail!("{e}"),
        }
    }
    bail!("motorn slutade svara")
}

/// Frågan som skickas: rensad från hemligheter.
fn clean(question: &str, t: &Topology) -> anyhow::Result<String> {
    let redactor = endpoint::redactor().map_err(anyhow::Error::msg)?;
    Ok(mask::text(question, &mask::secrets(t), &redactor))
}

/// `natlabb ai --check ["FRÅGA"]`: prova den valda motorn. Inget får ändras.
pub fn check(s: &Settings, question: Option<&str>) -> anyhow::Result<()> {
    println!("{}", s.summary());
    let lab = Arc::new(Mutex::new(Lab {
        read_only: true,
        ..Lab::default()
    }));
    let question = question.map(|q| clean(q, &Topology::default())).transpose()?;
    let (engine, events) = start(s, lab, false)?;
    converse(&engine, &events, question.as_deref(), || Ok(()))
}

/// `natlabb ai FIL "FRÅGA"`: arbeta på ritningen i filen och spara om
/// användaren säger ja.
pub fn file(s: &Settings, path: &Path, question: &str, yes: bool) -> anyhow::Result<()> {
    let topo = if path.exists() {
        Topology::load(path).with_context(|| format!("kunde inte läsa {}", path.display()))?
    } else {
        Topology::default()
    };
    let question = clean(question, &topo)?;
    let lab = Arc::new(Mutex::new(Lab {
        topo,
        ..Lab::default()
    }));
    let (engine, events) = start(s, lab.clone(), false)?;
    // Med --yes sparas varje steg, så att ett avbrott inte kastar bort arbetet.
    let mut saved = 0;
    let result = converse(&engine, &events, Some(&question), || {
        let lab = lab.lock().unwrap_or_else(|e| e.into_inner());
        if yes && lab.changes.len() > saved {
            lab.topo.save(path)?;
            saved = lab.changes.len();
        }
        Ok(())
    });
    drop(engine);
    let lab = lab.lock().unwrap_or_else(|e| e.into_inner());
    if !lab.changes.is_empty() {
        println!("{}", tr("\nÄndringar:"));
        for c in &lab.changes {
            println!("  - {c}");
        }
        let save = yes || {
            print!("{}", trf(format!("Spara i {}? [j/N] ", path.display())));
            std::io::stdout().flush()?;
            let mut a = String::new();
            std::io::stdin().read_line(&mut a)?;
            matches!(a.trim().to_lowercase().as_str(), "j" | "ja" | "y" | "yes")
        };
        if save {
            lab.topo.save(path)?;
            println!(
                "{}",
                trf(format!("Sparat. Bygg med: sudo natlabb apply {}", path.display()))
            );
        } else {
            println!("{}", tr("Inget sparades."));
        }
    }
    result
}

/// `natlabb ai --handledare FIL ["FRÅGA"]`: ledtrådar och rättning av
/// ritningen i filen, som aldrig ändras. Samtalet fortsätter rad för rad.
pub fn tutor(s: &Settings, path: &Path, question: Option<&str>, lesson: Option<&str>) -> anyhow::Result<()> {
    let exercise = match lesson {
        Some(id) => Exercise::lesson(id).with_context(|| format!("okänd lektion {id}"))?,
        None => Exercise::Free,
    };
    let load = || Topology::load(path).with_context(|| format!("kunde inte läsa {}", path.display()));
    let lab = Arc::new(Mutex::new(Lab {
        topo: load()?,
        exercise,
        read_only: true,
        ..Lab::default()
    }));
    let (engine, events) = start(s, lab.clone(), true)?;
    converse(&engine, &events, None, || Ok(()))?;
    let mut level = 0;
    let ask = |q: &str| -> anyhow::Result<()> {
        // Eleven kan ha ändrat och sparat filen sedan sist.
        let topo = load()?;
        let q = clean(q, &topo)?;
        lab.lock().unwrap_or_else(|e| e.into_inner()).topo = topo;
        engine.send(Command::Prompt(q));
        converse(&engine, &events, None, || Ok(()))
    };
    if let Some(q) = question {
        ask(q)?;
        if !std::io::stdin().is_terminal() {
            return Ok(());
        }
    }
    eprintln!(
        "{}",
        tr("Skriv en fråga, \"ledtråd\" eller \"rätta\". Tom rad avslutar.")
    );
    loop {
        eprint!("> ");
        std::io::stderr().flush()?;
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 || line.trim().is_empty() {
            return Ok(());
        }
        match line.trim().to_lowercase().as_str() {
            "ledtråd" | "hint" => {
                level = (level + 1).min(3);
                ask(&tutor::hint_prompt(level))?;
            }
            "rätta" | "grade" => ask(tutor::GRADE_PROMPT)?,
            _ => ask(line.trim())?,
        }
    }
}

/// Läser en rad utan att visa den på skärmen.
fn read_hidden() -> std::io::Result<String> {
    let tty = std::io::stdin().is_terminal();
    let mut old = None;
    if tty {
        // SAFETY: termios fylls i av tcgetattr innan den används.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) == 0 {
                old = Some(t);
                let mut quiet = t;
                quiet.c_lflag &= !libc::ECHO;
                libc::tcsetattr(0, libc::TCSANOW, &quiet);
            }
        }
    }
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    if let Some(t) = old {
        // SAFETY: t kommer från tcgetattr ovan.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        eprintln!();
    }
    r.map(|_| line.trim().to_string())
}

/// `natlabb ai key TJÄNST`: spara (eller ta bort) en API-nyckel.
pub fn key(provider: &str, remove: bool) -> anyhow::Result<()> {
    let s = Settings::load();
    let p = providers::find(provider, &s.base, None).with_context(|| format!("okänd tjänst {provider}"))?;
    let path = keys::path();
    let mut keys = Keys::load_from(&path).map_err(anyhow::Error::msg)?;
    if remove {
        keys.remove(&p.id);
        keys.save_to(&path).map_err(anyhow::Error::msg)?;
        println!("{}", trf(format!("Nyckeln för {} är borttagen.", p.name)));
        return Ok(());
    }
    if let Some(page) = &p.key_page {
        eprintln!("{}", trf(format!("Skapa en nyckel på {page}")));
    }
    eprint!("{}", trf(format!("Nyckel för {} (visas inte): ", p.name)));
    std::io::stderr().flush()?;
    let key = read_hidden()?;
    keys.insert(&p.id, &key).map_err(anyhow::Error::msg)?;
    keys.save_to(&path).map_err(anyhow::Error::msg)?;
    println!(
        "{}",
        trf(format!("Sparad i {} (bara läsbar för dig).", path.display()))
    );
    Ok(())
}
