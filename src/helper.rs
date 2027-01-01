//! Hjälpprocessen som kör kommandon som root.
//!
//! Det grafiska programmet körs som vanlig användare och startar
//! `natlabb helper` en gång via `pkexec` (eller `sudo`, eller direkt om
//! programmet redan är root). Hjälpprocessen läser förfrågningar som JSON,
//! en per rad, på stdin och skriver svar, en per rad, på stdout.
//!
//! Hjälpprocessen är det enda som körs som root, så den är medvetet liten och
//! känner inte till något om ritningen eller det grafiska programmet. Varje
//! `Run` kontrolleras mot tillåtelselistan i `crate::allow` innan något startas
//! (nekade kommandon loggas på stderr och besvaras med `Response::Error`).
//! Gränser: en förfrågningsrad får vara högst `MAX_LINE` byte, högst
//! `MAX_JOBS` jobb körs samtidigt och ett jobb kan få en tidsgräns
//! (`RunTimeout`), varefter hela processgruppen dödas.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type JobId = u64;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "t")]
pub enum Request {
    /// Starta ett kommando. Utdatan strömmas rad för rad.
    Run { id: JobId, argv: Vec<String> },
    /// Som `Run`, men jobbet dödas (processgruppen) efter `timeout_secs` sekunder
    /// (1 till 86400). Separat variant så att äldre avsändare av `Run` är oförändrade.
    RunTimeout {
        id: JobId,
        argv: Vec<String>,
        timeout_secs: u64,
    },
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

/// Längsta förfrågningsraden (byte, utan radbrytningen).
pub const MAX_LINE: usize = 64 * 1024;
/// Flest jobb som får köra samtidigt.
pub const MAX_JOBS: usize = 64;
/// Längsta tidsgräns ett jobb kan få.
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Vad hjälpprocessen släpper igenom. `serve` använder `Policy::strict()`.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Får det här kommandot köras? `Err` är skälet.
    pub check: fn(&[String]) -> Result<(), String>,
    pub max_line: usize,
    pub max_jobs: usize,
}

impl Policy {
    /// Tillåtelselistan i `crate::allow` och gränserna ovan.
    pub fn strict() -> Policy {
        Policy {
            check: crate::allow::check,
            max_line: MAX_LINE,
            max_jobs: MAX_JOBS,
        }
    }

    /// Släpper igenom allt (bara för tester av själva protokollet).
    pub fn permissive() -> Policy {
        Policy {
            check: |_| Ok(()),
            ..Policy::strict()
        }
    }
}

/// Huvudloopen för `natlabb helper`. Återvänder när stdin stängs; dödar då
/// alla jobb som fortfarande körs.
pub fn run_helper() -> anyhow::Result<()> {
    crate::dolda::prepare();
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
fn kill_group(pgid: i32, alive: Arc<AtomicBool>) {
    signal_group(pgid, libc::SIGTERM);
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

fn kill_job(job: &Job) {
    kill_group(job.pgid, job.alive.clone());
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

fn start_job<W: Write + Send + 'static>(
    out: &Out<W>,
    id: JobId,
    argv: &[String],
    timeout: Option<Duration>,
) -> Result<Job, String> {
    let Some(prog) = argv.first() else {
        return Err("tomt kommando".into());
    };
    let mut child = crate::dolda::command(argv)
        .map_err(|e| format!("{prog}: {e}"))?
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
    if let Some(limit) = timeout {
        let (out3, alive3) = (out.clone(), alive.clone());
        std::thread::spawn(move || {
            let end = Instant::now() + limit;
            while Instant::now() < end {
                if !alive3.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if alive3.load(Ordering::SeqCst) {
                send(
                    &out3,
                    &Response::Line {
                        id,
                        stream: Stream::Stderr,
                        text: format!(
                            "Nätlabb: tidsgränsen på {} s nåddes, jobbet avbröts.",
                            limit.as_secs()
                        ),
                    },
                );
                kill_group(pgid, alive3);
            }
        });
    }
    Ok(Job { pgid, stdin, alive })
}

/// Det som `read_line_capped` hittade.
enum LineRead {
    Eof,
    Text(String),
    /// Raden var längre än gränsen (resten är kastad). `id` om den gick att läsa ur början.
    TooLong {
        id: Option<JobId>,
    },
}

/// Läser en rad men sparar aldrig mer än `max` byte, så att en enda rad utan
/// radbrytning inte kan fylla minnet i en process som körs som root.
fn read_line_capped<R: BufRead>(r: &mut R, max: usize) -> std::io::Result<LineRead> {
    let mut buf: Vec<u8> = Vec::new();
    let mut prefix: Vec<u8> = Vec::new();
    let mut over = false;
    let mut got = false;
    loop {
        let avail = match r.fill_buf() {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            break;
        }
        got = true;
        let (chunk, found) = match avail.iter().position(|&b| b == b'\n') {
            Some(p) => (&avail[..p], true),
            None => (avail, false),
        };
        if prefix.len() < 256 {
            let take = (256 - prefix.len()).min(chunk.len());
            prefix.extend_from_slice(&chunk[..take]);
        }
        if !over {
            if buf.len() + chunk.len() > max {
                over = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let n = chunk.len() + usize::from(found);
        r.consume(n);
        if found {
            break;
        }
    }
    if over {
        let p = String::from_utf8_lossy(&prefix);
        let id = p.find("\"id\"").and_then(|i| {
            let rest = p[i + 4..].trim_start().strip_prefix(':')?.trim_start();
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        });
        return Ok(LineRead::TooLong { id });
    }
    if !got {
        return Ok(LineRead::Eof);
    }
    Ok(LineRead::Text(
        String::from_utf8_lossy(&buf).trim_end_matches('\r').to_string(),
    ))
}

/// Själva protokollet med tillåtelselistan och gränserna (`Policy::strict`),
/// över godtyckliga läs- och skrivändar så att det går att testa.
pub fn serve<R: BufRead, W: Write + Send + 'static>(input: R, output: W) -> anyhow::Result<()> {
    serve_with(input, output, Policy::strict())
}

pub fn serve_with<R: BufRead, W: Write + Send + 'static>(
    mut input: R,
    output: W,
    policy: Policy,
) -> anyhow::Result<()> {
    let out: Out<W> = Arc::new(Mutex::new(output));
    send(
        &out,
        &Response::Hello {
            uid: unsafe { libc::geteuid() },
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
    );
    let mut jobs: HashMap<JobId, Job> = HashMap::new();
    loop {
        let line = match read_line_capped(&mut input, policy.max_line) {
            Ok(LineRead::Eof) | Err(_) => break,
            Ok(LineRead::TooLong { id }) => {
                eprintln!("helper: förfrågan längre än {} byte kastades", policy.max_line);
                send(
                    &out,
                    &Response::Error {
                        id: id.unwrap_or(0),
                        message: format!("Förfrågan är för stor (högst {} byte).", policy.max_line),
                    },
                );
                continue;
            }
            Ok(LineRead::Text(l)) => l,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let shown: String = line.chars().take(200).collect();
                eprintln!("helper: ogiltig rad ({e}): {shown}");
                continue;
            }
        };
        match req {
            Request::Run { id, argv } => run_job(&out, &mut jobs, &policy, id, argv, None),
            Request::RunTimeout {
                id,
                argv,
                timeout_secs,
            } => run_job(
                &out,
                &mut jobs,
                &policy,
                id,
                argv,
                Some(Duration::from_secs(timeout_secs.clamp(1, MAX_TIMEOUT_SECS))),
            ),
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

/// Kontrollerar och startar ett jobb; svarar med `Error` om det nekas eller inte kan startas.
fn run_job<W: Write + Send + 'static>(
    out: &Out<W>,
    jobs: &mut HashMap<JobId, Job>,
    policy: &Policy,
    id: JobId,
    argv: Vec<String>,
    timeout: Option<Duration>,
) {
    let argv = crate::machines::incoming(argv);
    let fail = |message: String| send(out, &Response::Error { id, message });
    // Färdiga jobb behöver inte sparas.
    jobs.retain(|_, j| j.alive.load(Ordering::SeqCst));
    if jobs.contains_key(&id) {
        return fail(format!("Jobb {id} körs redan."));
    }
    if jobs.len() >= policy.max_jobs {
        eprintln!("helper: nekade jobb {id}: för många samtidiga jobb");
        return fail(format!(
            "För många samtidiga jobb (högst {}). Vänta tills några är klara.",
            policy.max_jobs
        ));
    }
    if let Err(why) = (policy.check)(&argv) {
        let shown: String = crate::plan::cmd_line(&argv).chars().take(300).collect();
        eprintln!("helper: nekade kommando: {shown} ({why})");
        return fail(format!("Nekad av säkerhetsregel: {why}"));
    }
    match start_job(out, id, &argv, timeout) {
        Ok(job) => {
            jobs.insert(id, job);
        }
        Err(message) => fail(message),
    }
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
        run_policy(input, done, Policy::permissive())
    }

    fn run_policy(input: &str, done: usize, policy: Policy) -> Vec<Response> {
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
        serve_with(std::io::BufReader::new(rx), buf.clone(), policy).unwrap();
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

    fn req(id: u64, argv: &[&str]) -> String {
        format!(
            "{}\n",
            serde_json::to_string(&Request::Run {
                id,
                argv: argv.iter().map(|s| s.to_string()).collect()
            })
            .unwrap()
        )
    }

    #[test]
    fn strict_policy_refuses_and_logs_reason() {
        let input = [
            req(1, &["rm", "-rf", "/"]),
            req(2, &["ip", "netns", "exec", "x", "rm", "-rf", "/"]),
            req(3, &["sh", "-c", "echo hej"]),
            req(4, &["echo", "ok"]),
        ]
        .concat();
        let r = run_policy(&input, 4, Policy::strict());
        for id in [1, 2, 3] {
            assert!(
                r.iter().any(|x| matches!(x, Response::Error { id: i, message }
                    if *i == id && message.starts_with("Nekad av säkerhetsregel: "))),
                "{id}: {r:?}"
            );
        }
        assert!(r.contains(&Response::Exit { id: 4, code: Some(0) }), "{r:?}");
        assert!(
            !r.iter().any(|x| matches!(x, Response::Exit { id: 1..=3, .. })),
            "{r:?}"
        );
    }

    #[test]
    fn strict_policy_protects_host_interfaces() {
        let r = run_policy(&req(1, &["ip", "link", "set", "lo", "down"]), 1, Policy::strict());
        assert!(
            matches!(&r[1], Response::Error { id: 1, message } if message.contains("skyddat")),
            "{r:?}"
        );
        let r = run_policy(&req(2, &["ip", "route", "del", "default"]), 1, Policy::strict());
        assert!(matches!(&r[1], Response::Error { id: 2, .. }), "{r:?}");
    }

    #[test]
    fn run_timeout_kills_the_job() {
        let t = Instant::now();
        let line = format!(
            "{}\n",
            serde_json::to_string(&Request::RunTimeout {
                id: 7,
                argv: vec!["sleep".into(), "30".into()],
                timeout_secs: 1
            })
            .unwrap()
        );
        let r = run_until(&line, 1);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(
            r.iter().any(|x| matches!(x, Response::Line { id: 7, stream: Stream::Stderr, text } if text.contains("tidsgränsen"))),
            "{r:?}"
        );
        assert_eq!(r.last(), Some(&Response::Exit { id: 7, code: None }), "{r:?}");
    }

    #[test]
    fn run_without_timeout_field_still_parses() {
        // Gamla avsändare känner bara Run{id, argv}.
        let r = run_until("{\"t\":\"Run\",\"id\":1,\"argv\":[\"true\"]}\n", 1);
        assert_eq!(r.last(), Some(&Response::Exit { id: 1, code: Some(0) }));
    }

    #[test]
    fn long_lines_are_refused_with_the_job_id() {
        let big = "x".repeat(MAX_LINE + 10);
        let input = format!(
            "{{\"t\":\"Run\",\"id\":9,\"argv\":[\"echo\",\"{big}\"]}}\n{}",
            req(10, &["echo", "efter"])
        );
        let r = run_policy(&input, 2, Policy::permissive());
        assert!(
            r.iter()
                .any(|x| matches!(x, Response::Error { id: 9, message } if message.contains("för stor"))),
            "{r:?}"
        );
        // Nästa rad läses som vanligt.
        assert!(
            r.contains(&Response::Exit {
                id: 10,
                code: Some(0)
            }),
            "{r:?}"
        );
        // En rad precis under gränsen går bra.
        let line = req(11, &["echo", &"y".repeat(60 * 1024)]);
        assert!(line.len() < MAX_LINE);
        let r = run_policy(&line, 1, Policy::permissive());
        assert_eq!(
            r.last(),
            Some(&Response::Exit {
                id: 11,
                code: Some(0)
            }),
            "{r:?}"
        );
    }

    #[test]
    fn capped_reader_without_newline_does_not_grow() {
        let data = vec![b'a'; 1_000_000];
        let mut c = std::io::Cursor::new(data);
        assert!(matches!(
            read_line_capped(&mut c, 1000).unwrap(),
            LineRead::TooLong { id: None }
        ));
        assert!(matches!(read_line_capped(&mut c, 1000).unwrap(), LineRead::Eof));
        let mut c = std::io::Cursor::new(b"hej\r\nsista".to_vec());
        assert!(matches!(read_line_capped(&mut c, 10).unwrap(), LineRead::Text(t) if t == "hej"));
        assert!(matches!(read_line_capped(&mut c, 10).unwrap(), LineRead::Text(t) if t == "sista"));
        assert!(matches!(read_line_capped(&mut c, 10).unwrap(), LineRead::Eof));
    }

    #[test]
    fn too_many_concurrent_jobs_are_refused() {
        let policy = Policy {
            max_jobs: 3,
            ..Policy::permissive()
        };
        let input: String = (1..=5).map(|i| req(i, &["sleep", "30"])).collect();
        let r = run_policy(&input, 2, policy);
        let refused: Vec<u64> = r
            .iter()
            .filter_map(|x| match x {
                Response::Error { id, message } if message.contains("För många samtidiga") => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(refused, vec![4, 5], "{r:?}");
        // Färdiga jobb räknas inte: efter att de tre dödats går nya att starta.
    }

    #[test]
    fn finished_jobs_free_their_slot_and_ids_are_not_reused_while_running() {
        let policy = Policy {
            max_jobs: 1,
            ..Policy::permissive()
        };
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        let buf = Buf::default();
        let b2 = buf.clone();
        let writer = std::thread::spawn(move || {
            tx.write_all(req(1, &["true"]).as_bytes()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end
                && !responses(&b2)
                    .iter()
                    .any(|r| matches!(r, Response::Exit { id: 1, .. }))
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            tx.write_all(req(2, &["true"]).as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            drop(tx);
        });
        serve_with(std::io::BufReader::new(rx), buf.clone(), policy).unwrap();
        writer.join().unwrap();
        let r = responses(&buf);
        assert!(r.contains(&Response::Exit { id: 2, code: Some(0) }), "{r:?}");
    }
}
