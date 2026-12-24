//! Kör kommandon via hjälpprocessen, från det grafiska programmet och
//! kommandoraden.

use crate::helper::{JobId, Request, Response, Stream};
use crate::plan::{Cmd, Plan};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Hur hjälpprocessen startas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Backend {
    /// Programmet är redan root: starta hjälpprocessen direkt.
    Direct,
    /// `sudo <exe> helper` (lösenord via `SUDO_ASKPASS` om det finns, annars `sudo -n`).
    Sudo,
    /// `pkexec <exe> helper`: ett grafiskt lösenordsfönster.
    Pkexec,
    /// Kör ingenting; låtsas att allt lyckas. För att öva och för tester.
    DryRun,
}

impl Backend {
    /// Bästa valet för den här processen: `Direct` om euid är 0, annars
    /// `Pkexec` om `pkexec` finns, annars `Sudo`.
    pub fn detect() -> Backend {
        // SAFETY: geteuid har inga förutsättningar.
        if unsafe { libc::geteuid() } == 0 {
            Backend::Direct
        } else if in_path("pkexec") {
            Backend::Pkexec
        } else {
            Backend::Sudo
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Backend::Direct => "root",
            Backend::Sudo => "sudo",
            Backend::Pkexec => "pkexec",
            Backend::DryRun => "torrkörning",
        }
    }
}

fn in_path(prog: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file()))
}

/// Händelser från körningen, hämtas med `Executor::poll`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Line {
        job: JobId,
        stream: Stream,
        text: String,
    },
    Exit {
        job: JobId,
        code: Option<i32>,
    },
    Error {
        job: JobId,
        message: String,
    },
    /// En plan har börjat köra kommando nummer `index` av `total`.
    PlanCmd {
        plan: JobId,
        index: usize,
        total: usize,
        line: String,
    },
    /// Ett kommando i en plan är klart.
    PlanCmdDone {
        plan: JobId,
        index: usize,
        code: Option<i32>,
        output: String,
        ignored: bool,
    },
    /// Hela planen är klar. `ok` är falskt om ett kommando utan
    /// `ignore_error` misslyckades (planen stannar då där).
    PlanDone {
        plan: JobId,
        ok: bool,
    },
    /// Hjälpprocessen har dött eller gick inte att starta.
    HelperDown {
        message: String,
    },
}

/// Resultatet av `run_blocking`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

/// Delas med läsartråden (som inte får hålla `Inner` vid liv).
struct Shared {
    events: Mutex<Vec<Event>>,
    /// Jobb som `run_blocking` väntar på.
    blocking: Mutex<HashMap<JobId, Sender<Response>>>,
    alive: AtomicBool,
    /// Uid från `Hello`.
    uid: Mutex<Option<u32>>,
    /// Hjälpprocessens stderr hittills.
    stderr: Mutex<String>,
}

struct Inner {
    backend: Backend,
    shared: Arc<Shared>,
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Option<Child>>,
    next_id: AtomicU64,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Stänger stdin: hjälpprocessen dödar sina jobb och avslutar.
        drop(lock(&self.stdin).take());
        if let Some(mut c) = lock(&self.child).take() {
            let _ = c.wait();
        }
    }
}

/// En anslutning till hjälpprocessen. Billig att klona (delar anslutning).
#[derive(Clone)]
pub struct Executor {
    inner: Arc<Inner>,
}

/// Tidsgränsen för ett plankommando: 30 s, men att hämta en avbild eller
/// starta en container får ta längre.
fn cmd_timeout(argv: &[String]) -> Duration {
    Duration::from_secs(crate::container::timeout_secs(argv).unwrap_or(30))
}

impl Executor {
    /// Startar hjälpprocessen och väntar på `Hello` (högst 60 s, så att
    /// användaren hinner skriva lösenordet).
    pub fn start(backend: Backend) -> anyhow::Result<Executor> {
        let shared = Arc::new(Shared {
            events: Mutex::new(Vec::new()),
            blocking: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
            uid: Mutex::new(None),
            stderr: Mutex::new(String::new()),
        });
        let mk = |stdin, child| Executor {
            inner: Arc::new(Inner {
                backend,
                shared: shared.clone(),
                stdin: Mutex::new(stdin),
                child: Mutex::new(child),
                next_id: AtomicU64::new(1),
            }),
        };
        if backend == Backend::DryRun {
            return Ok(mk(None, None));
        }
        let exe = std::env::current_exe()?;
        let mut cmd = match backend {
            Backend::Direct => Command::new(&exe),
            Backend::Pkexec => {
                let mut c = Command::new("pkexec");
                c.arg(&exe);
                c
            }
            _ => {
                let mut c = Command::new("sudo");
                c.arg(if std::env::var_os("SUDO_ASKPASS").is_some() {
                    "-A"
                } else {
                    "-n"
                });
                c.arg(&exe);
                c
            }
        };
        cmd.arg("helper")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("kunde inte starta hjälpprocessen: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout är piped");
        let stderr = child.stderr.take().expect("stderr är piped");

        let sh = shared.clone();
        let err_thread = std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut b = lock(&sh.stderr);
                b.push_str(&l);
                b.push('\n');
            }
        });
        let (hello_tx, hello_rx) = mpsc::channel::<()>();
        let sh = shared.clone();
        std::thread::spawn(move || reader_loop(stdout, sh, err_thread, hello_tx));

        let ex = mk(stdin, Some(child));
        match hello_rx.recv_timeout(Duration::from_secs(60)) {
            Ok(()) => Ok(ex),
            Err(e) => {
                let why = if e == RecvTimeoutError::Timeout {
                    "tidsgränsen för lösenordet nåddes".to_string()
                } else {
                    let err = lock(&shared.stderr).trim().to_string();
                    if err.is_empty() {
                        "hjälpprocessen avslutades direkt".to_string()
                    } else {
                        err
                    }
                };
                Err(anyhow::anyhow!("hjälpprocessen startade inte: {why}"))
            }
        }
    }

    pub fn backend(&self) -> Backend {
        self.inner.backend
    }

    /// Användaren hjälpprocessen kör som (från `Hello`), `None` vid torrkörning.
    pub fn helper_uid(&self) -> Option<u32> {
        *lock(&self.inner.shared.uid)
    }

    /// Lever hjälpprocessen?
    pub fn alive(&self) -> bool {
        self.inner.shared.alive.load(Ordering::SeqCst)
    }

    fn next_id(&self) -> JobId {
        self.inner.next_id.fetch_add(1, Ordering::SeqCst)
    }

    fn push(&self, e: Event) {
        lock(&self.inner.shared.events).push(e);
    }

    fn send(&self, req: &Request) -> bool {
        let Ok(mut line) = serde_json::to_string(req) else {
            return false;
        };
        line.push('\n');
        let mut g = lock(&self.inner.stdin);
        match g.as_mut() {
            Some(w) => w.write_all(line.as_bytes()).and_then(|_| w.flush()).is_ok(),
            None => false,
        }
    }

    /// Startar ett kommando som strömmar utdata (ping, tcpdump ...).
    pub fn spawn(&self, argv: Vec<String>) -> JobId {
        let id = self.next_id();
        self.spawn_with_id(id, argv);
        id
    }

    fn spawn_with_id(&self, id: JobId, argv: Vec<String>) {
        if self.backend() == Backend::DryRun {
            self.push(Event::Line {
                job: id,
                stream: Stream::Stdout,
                text: format!("(torrkörning) {}", crate::plan::cmd_line(&argv)),
            });
            self.push(Event::Exit {
                job: id,
                code: Some(0),
            });
        } else if !self.send(&Request::Run { id, argv }) {
            self.push(Event::Error {
                job: id,
                message: "hjälpprocessen svarar inte".into(),
            });
        }
    }

    pub fn write_stdin(&self, job: JobId, data: &str) {
        if self.backend() != Backend::DryRun {
            self.send(&Request::Stdin {
                id: job,
                data: data.to_string(),
            });
        }
    }

    pub fn kill(&self, job: JobId) {
        if self.backend() != Backend::DryRun {
            self.send(&Request::Kill { id: job });
        }
    }

    /// Kör ett kommando och väntar på att det blir klart. Händelserna för
    /// jobbet hamnar inte i `poll`.
    pub fn run_blocking(&self, argv: Vec<String>, timeout: Duration) -> Output {
        self.run_cancellable(argv, timeout, &AtomicBool::new(false))
    }

    /// Som [`Executor::run_blocking`], men jobbet dödas när `cancel` sätts (eller
    /// tiden går ut), och anropet väntar tills det verkligen har avslutats.
    pub fn run_cancellable(&self, argv: Vec<String>, timeout: Duration, cancel: &AtomicBool) -> Output {
        let mut out = Output::default();
        if self.backend() == Backend::DryRun {
            out.code = Some(0);
            return out;
        }
        let id = self.next_id();
        let (tx, rx) = mpsc::channel();
        lock(&self.inner.shared.blocking).insert(id, tx);
        let timeout_secs = timeout.as_secs().max(1);
        if !self.send(&Request::RunTimeout {
            id,
            argv,
            timeout_secs,
        }) {
            lock(&self.inner.shared.blocking).remove(&id);
            out.stderr = "hjälpprocessen svarar inte".into();
            return out;
        }
        let mut deadline = Instant::now() + timeout;
        let mut killed = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(Response::Line { stream, text, .. }) => {
                    let buf = if stream == Stream::Stdout {
                        &mut out.stdout
                    } else {
                        &mut out.stderr
                    };
                    buf.push_str(&text);
                    buf.push('\n');
                }
                Ok(Response::Exit { code, .. }) => {
                    if !killed {
                        out.code = code;
                    }
                    break;
                }
                Ok(Response::Error { message, .. }) => {
                    out.stderr.push_str(&message);
                    out.stderr.push('\n');
                    break;
                }
                Ok(Response::Hello { .. }) => {}
                Err(RecvTimeoutError::Timeout) => {
                    let late = Instant::now() >= deadline;
                    if !killed && (late || cancel.load(Ordering::SeqCst)) {
                        self.send(&Request::Kill { id });
                        killed = true;
                        deadline = Instant::now() + Duration::from_secs(5);
                        out.stderr = if late {
                            "tidsgränsen nåddes".into()
                        } else {
                            "avbrutet".into()
                        };
                    } else if killed && late {
                        lock(&self.inner.shared.blocking).remove(&id);
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    out.stderr.push_str("hjälpprocessen dog\n");
                    break;
                }
            }
        }
        out
    }

    /// Kör ett plankommando och väntar (högst 30 s; en container får längre, se `cmd_timeout`). Samma tillåtelsekontroll som alla andra
    /// kommandon (hjälpprocessen), så det är säkert att skicka vidare från en bakgrundstråd.
    pub fn run_cmd_blocking(&self, cmd: &Cmd) -> Output {
        self.run_blocking(cmd.argv.clone(), cmd_timeout(&cmd.argv))
    }

    /// En körare för `backend::LinuxBackend` som skickar varje kommando till hjälpprocessen.
    /// Äger en klon av anslutningen, så den kan flyttas till en bakgrundstråd.
    pub fn runner(&self) -> crate::backend::Runner {
        let ex = self.clone();
        Arc::new(move |c: &Cmd| Ok(ex.run_cmd_blocking(c)))
    }

    /// En `LinuxBackend` som kör via den här anslutningen (vid torrkörning lyckas allt utan att något körs).
    pub fn linux_backend(&self, journal: Option<crate::journal::Journal>) -> crate::backend::LinuxBackend {
        crate::backend::LinuxBackend::new(self.runner(), journal)
    }

    /// Kör en plan kommando för kommando i en egen tråd. Framstegen kommer
    /// som `PlanCmd`/`PlanCmdDone`/`PlanDone` i `poll`.
    /// `index` räknas från 0.
    pub fn run_plan(&self, plan: Plan) -> JobId {
        let id = self.next_id();
        let ex = self.clone();
        std::thread::spawn(move || {
            let total = plan.cmds().count();
            let mut ok_all = true;
            for (index, cmd) in plan.cmds().enumerate() {
                ex.push(Event::PlanCmd {
                    plan: id,
                    index,
                    total,
                    line: crate::plan::cmd_line(&cmd.argv),
                });
                let o = ex.run_blocking(cmd.argv.clone(), cmd_timeout(&cmd.argv));
                let ok = o.ok();
                let output = format!("{}{}", o.stdout, o.stderr).trim().to_string();
                ex.push(Event::PlanCmdDone {
                    plan: id,
                    index,
                    code: o.code,
                    output,
                    ignored: cmd.ignore_error && !ok,
                });
                if !ok && !cmd.ignore_error {
                    ok_all = false;
                    break;
                }
            }
            ex.push(Event::PlanDone { plan: id, ok: ok_all });
        });
        id
    }

    /// Alla händelser sedan förra anropet. Blockerar inte.
    pub fn poll(&self) -> Vec<Event> {
        std::mem::take(&mut *lock(&self.inner.shared.events))
    }
}

/// Läser hjälpprocessens svar tills den stänger stdout.
fn reader_loop(
    stdout: impl Read,
    sh: Arc<Shared>,
    err_thread: std::thread::JoinHandle<()>,
    hello_tx: Sender<()>,
) {
    let mut hello_tx = Some(hello_tx);
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        let Ok(resp) = serde_json::from_str::<Response>(&line) else {
            continue;
        };
        let id = match &resp {
            Response::Hello { uid, .. } => {
                *lock(&sh.uid) = Some(*uid);
                if let Some(tx) = hello_tx.take() {
                    let _ = tx.send(());
                }
                continue;
            }
            Response::Line { id, .. } | Response::Exit { id, .. } | Response::Error { id, .. } => *id,
        };
        let done = !matches!(resp, Response::Line { .. });
        let mut map = lock(&sh.blocking);
        if let Some(tx) = map.get(&id) {
            let _ = tx.send(resp);
            if done {
                map.remove(&id);
            }
            continue;
        }
        drop(map);
        lock(&sh.events).push(match resp {
            Response::Line { id, stream, text } => Event::Line {
                job: id,
                stream,
                text,
            },
            Response::Exit { id, code } => Event::Exit { job: id, code },
            Response::Error { id, message } => Event::Error { job: id, message },
            Response::Hello { .. } => unreachable!(),
        });
    }
    // Hjälpprocessen är borta: släpp alla som väntar.
    sh.alive.store(false, Ordering::SeqCst);
    let _ = err_thread.join();
    lock(&sh.blocking).clear();
    let err = lock(&sh.stderr).trim().to_string();
    let message = if err.is_empty() {
        "hjälpprocessen avslutades".to_string()
    } else {
        format!("hjälpprocessen avslutades: {err}")
    };
    lock(&sh.events).push(Event::HelperDown { message });
    drop(hello_tx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Cmd, Step};

    fn plan(cmds: &[(&[&str], bool)]) -> Plan {
        Plan {
            steps: vec![Step {
                title: "t".into(),
                cmds: cmds
                    .iter()
                    .map(|(a, i)| Cmd {
                        ignore_error: *i,
                        ..Cmd::new(a.iter().map(|s| s.to_string()).collect())
                    })
                    .collect(),
            }],
            ..Default::default()
        }
    }

    fn wait_done(ex: &Executor) -> Vec<Event> {
        let mut all = Vec::new();
        for _ in 0..200 {
            all.extend(ex.poll());
            if all.iter().any(|e| matches!(e, Event::PlanDone { .. })) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        all
    }

    #[test]
    fn dry_run_plan() {
        let ex = Executor::start(Backend::DryRun).unwrap();
        ex.run_plan(plan(&[(&["ip", "netns", "add", "a"], false), (&["ls"], true)]));
        let ev = wait_done(&ex);
        assert_eq!(ev.len(), 5, "{ev:?}");
        assert!(matches!(
            &ev[0],
            Event::PlanCmd {
                index: 0,
                total: 2,
                ..
            }
        ));
        assert!(matches!(
            &ev[1],
            Event::PlanCmdDone {
                index: 0,
                code: Some(0),
                ignored: false,
                ..
            }
        ));
        assert!(matches!(&ev[4], Event::PlanDone { ok: true, .. }));
    }

    #[test]
    fn dry_run_spawn_and_blocking() {
        let ex = Executor::start(Backend::DryRun).unwrap();
        let id = ex.spawn(vec!["ping".into(), "x".into()]);
        let ev = ex.poll();
        assert!(
            matches!(&ev[0], Event::Line { job, text, .. } if *job == id && text.starts_with("(torrkörning) ping"))
        );
        assert_eq!(
            ev[1],
            Event::Exit {
                job: id,
                code: Some(0)
            }
        );
        let o = ex.run_blocking(vec!["x".into()], Duration::from_secs(1));
        assert!(o.ok() && o.stdout.is_empty());
    }

    #[test]
    fn detect_is_direct_as_root() {
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(Backend::detect(), Backend::Direct);
        }
    }
}
