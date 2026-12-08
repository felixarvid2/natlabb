//! Hjälpprocessen som kör kommandon som root.
//!
//! Det grafiska programmet körs som vanlig användare och startar
//! `natlabb helper` en gång via `pkexec` (eller `sudo`, eller direkt om
//! programmet redan är root). Hjälpprocessen läser förfrågningar som JSON,
//! en per rad, på stdin och skriver svar, en per rad, på stdout.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type JobId = u64;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "t")]
pub enum Request {
    /// Starta ett kommando. Utdatan strömmas rad för rad.
    Run { id: JobId, argv: Vec<String> },
    /// Skicka stdin till ett körande jobb (t.ex. ett skal i konsolen).
    Stdin { id: JobId, data: String },
    /// Avbryt ett körande jobb (SIGTERM till processgruppen, SIGKILL efter en sekund).
    Kill { id: JobId },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "t")]
pub enum Response {
    /// Första raden: hjälpprocessen är redo och kör som `uid`.
    Hello {
        uid: u32,
        version: String,
    },
    Line {
        id: JobId,
        stream: Stream,
        text: String,
    },
    /// Jobbet är klart. `code` är `None` om det dödades av en signal.
    Exit {
        id: JobId,
        code: Option<i32>,
    },
    /// Jobbet kunde inte startas (t.ex. programmet saknas).
    Error {
        id: JobId,
        message: String,
    },
}

/// Huvudloopen för `natlabb helper`. Återvänder när stdin stängs; dödar då
/// alla jobb som fortfarande körs.
pub fn run_helper() -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    serve(stdin.lock(), std::io::stdout())
}

/// Ett körande jobb.
struct Job {
    pgid: i32,
    stdin: Option<std::process::ChildStdin>,
    /// Sätts till falskt när processen är avsluterad och hämtad.
    alive: Arc<AtomicBool>,
}

type Out<W> = Arc<Mutex<W>>;

fn send<W: Write>(out: &Out<W>, r: &Response) {
    let Ok(mut line) = serde_json::to_string(r) else {
        return;
    };
    line.push('\n');
    if let Ok(mut w) = out.lock() {
        let _ = w.write_all(line.as_bytes());
        let _ = w.flush();
    }
}

fn signal_group(pgid: i32, sig: i32) {
    // SAFETY: kill med negativt pid skickar till processgruppen; inga pekare inblandade.
    unsafe {
        libc::kill(-pgid, sig);
    }
}

/// SIGTERM nu, SIGKILL efter en sekund om jobbet fortfarande lever.
fn kill_job(job: &Job) {
    signal_group(job.pgid, libc::SIGTERM);
    let (pgid, alive) = (job.pgid, job.alive.clone());
    std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < end {
            if !alive.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if alive.load(Ordering::SeqCst) {
            signal_group(pgid, libc::SIGKILL);
        }
    });
}

fn pump<W: Write + Send + 'static>(out: Out<W>, id: JobId, stream: Stream, mut r: impl Read) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let emit = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        let text = text.trim_end_matches(['\r', '\n']).to_string();
        send(&out, &Response::Line { id, stream, text });
    };
    loop {
        match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    emit(&line);
                }
            }
        }
    }
    if !buf.is_empty() {
        emit(&buf);
    }
}

fn start_job<W: Write + Send + 'static>(out: &Out<W>, id: JobId, argv: &[String]) -> Result<Job, String> {
    let Some((prog, args)) = argv.split_first() else {
        return Err("tomt kommando".into());
    };
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let pgid = child.id() as i32;
    let alive = Arc::new(AtomicBool::new(true));
    let stdin = child.stdin.take();
    let mut readers = Vec::new();
    if let Some(o) = child.stdout.take() {
        let out = out.clone();
        readers.push(std::thread::spawn(move || pump(out, id, Stream::Stdout, o)));
    }
    if let Some(e) = child.stderr.take() {
        let out = out.clone();
        readers.push(std::thread::spawn(move || pump(out, id, Stream::Stderr, e)));
    }
    let (out2, alive2) = (out.clone(), alive.clone());
    std::thread::spawn(move || {
        for r in readers {
            let _ = r.join();
        }
        let code = child.wait().ok().and_then(|s| s.code());
        alive2.store(false, Ordering::SeqCst);
        send(&out2, &Response::Exit { id, code });
    });
    Ok(Job { pgid, stdin, alive })
}

/// Själva protokollet, över godtyckliga läs- och skrivändar så att det går att testa.
pub fn serve<R: BufRead, W: Write + Send + 'static>(input: R, output: W) -> anyhow::Result<()> {
    let out: Out<W> = Arc::new(Mutex::new(output));
    send(
        &out,
        &Response::Hello {
            uid: unsafe { libc::geteuid() },
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
    );
    let mut jobs: HashMap<JobId, Job> = HashMap::new();
    for line in input.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("helper: ogiltig rad ({e}): {line}");
                continue;
            }
        };
        match req {
            Request::Run { id, argv } => match start_job(&out, id, &argv) {
                Ok(job) => {
                    jobs.insert(id, job);
                }
                Err(message) => send(&out, &Response::Error { id, message }),
            },
            Request::Stdin { id, data } => {
                if let Some(job) = jobs.get_mut(&id)
                    && let Some(w) = job.stdin.as_mut()
                    && w.write_all(data.as_bytes()).and_then(|_| w.flush()).is_err()
                {
                    job.stdin = None;
                }
            }
            Request::Kill { id } => {
                if let Some(job) = jobs.get(&id) {
                    kill_job(job);
                }
            }
        }
    }
    // Stdin stängd: avsluta alla jobb som ännu lever.
    for job in jobs.values() {
        if job.alive.load(Ordering::SeqCst) {
            kill_job(job);
        }
    }
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end && jobs.values().any(|j| j.alive.load(Ordering::SeqCst)) {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn responses(buf: &Buf) -> Vec<Response> {
        let data = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        data.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// Matar in `input`, väntar tills `done` jobb har slutat (Exit/Error) och stänger sedan stdin.
    fn run_until(input: &str, done: usize) -> Vec<Response> {
        let buf = Buf::default();
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        tx.write_all(input.as_bytes()).unwrap();
        let b2 = buf.clone();
        let closer = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end {
                let n = responses(&b2)
                    .iter()
                    .filter(|r| matches!(r, Response::Exit { .. } | Response::Error { .. }))
                    .count();
                if n >= done {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(tx);
        });
        serve(std::io::BufReader::new(rx), buf.clone()).unwrap();
        closer.join().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        responses(&buf)
    }

    fn run(input: &str) -> Vec<Response> {
        run_until(input, 0)
    }

    #[test]
    fn hello_first() {
        let r = run("");
        assert!(matches!(&r[0], Response::Hello { version, .. } if version == env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn run_echo_gives_line_then_exit() {
        let r = run_until("{\"t\":\"Run\",\"id\":1,\"argv\":[\"echo\",\"hej\"]}\n", 1);
        assert_eq!(r.len(), 3, "{r:?}");
        assert_eq!(
            r[1],
            Response::Line {
                id: 1,
                stream: Stream::Stdout,
                text: "hej".into()
            }
        );
        assert_eq!(r[2], Response::Exit { id: 1, code: Some(0) });
    }

    #[test]
    fn stderr_and_exit_code() {
        let r = run_until(
            "{\"t\":\"Run\",\"id\":2,\"argv\":[\"sh\",\"-c\",\"echo fel >&2; exit 3\"]}\n",
            1,
        );
        assert!(r.contains(&Response::Line {
            id: 2,
            stream: Stream::Stderr,
            text: "fel".into()
        }));
        assert_eq!(r.last(), Some(&Response::Exit { id: 2, code: Some(3) }));
    }

    #[test]
    fn missing_program_is_error() {
        let r = run_until(
            "{\"t\":\"Run\",\"id\":3,\"argv\":[\"finns-inte-xyz\"]}\nskräp\n",
            1,
        );
        assert!(matches!(&r[1], Response::Error { id: 3, .. }), "{r:?}");
    }

    #[test]
    fn stdin_is_forwarded() {
        let r = run_until(
            "{\"t\":\"Run\",\"id\":4,\"argv\":[\"head\",\"-n1\"]}\n{\"t\":\"Stdin\",\"id\":4,\"data\":\"abc\\n\"}\n",
            1,
        );
        assert!(
            r.contains(&Response::Line {
                id: 4,
                stream: Stream::Stdout,
                text: "abc".into()
            }),
            "{r:?}"
        );
    }

    #[test]
    fn eof_kills_running_jobs() {
        let t = Instant::now();
        let r = run("{\"t\":\"Run\",\"id\":5,\"argv\":[\"sleep\",\"30\"]}\n");
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(r.last(), Some(&Response::Exit { id: 5, code: None }));
    }
}
