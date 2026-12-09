//! Avläsningar i bakgrunden för egenskapspanelen: routingtabeller, MAC-tabeller, DHCP-lån.
//! Panelen ber om en avläsning varje bild så länge den visas; här körs den som root
//! på en tråd och svaret sparas tills panelen slutar fråga.

use super::inspector::ReadOut;
use super::*;

struct Want {
    argv: Vec<String>,
    every: Duration,
    asked: Instant,
    last_start: Option<Instant>,
    last_done: Option<Instant>,
    rx: Option<Receiver<ReadOut>>,
}

#[derive(Default)]
pub(super) struct Live {
    wants: HashMap<String, Want>,
    pub out: HashMap<String, ReadOut>,
}

impl App {
    /// Panelen vill ha en avläsning (anropas varje bild).
    pub(super) fn live_want(&mut self, key: String, argv: Vec<String>, every_ms: u64) {
        let w = self.live.wants.entry(key).or_insert(Want {
            argv: argv.clone(),
            every: Duration::from_millis(every_ms),
            asked: Instant::now(),
            last_start: None,
            last_done: None,
            rx: None,
        });
        if w.argv != argv {
            w.argv = argv;
            w.last_start = None;
        }
        w.asked = Instant::now();
    }

    pub(super) fn live_tick(&mut self, ctx: &egui::Context) {
        let exec = self.live_exec();
        // Glöm det som ingen frågat efter på ett tag.
        let stale: Vec<String> = self
            .live
            .wants
            .iter()
            .filter(|(_, w)| w.asked.elapsed() > Duration::from_secs(2))
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale {
            self.live.wants.remove(&k);
            self.live.out.remove(&k);
        }
        if !self.live.wants.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        let keys: Vec<String> = self.live.wants.keys().cloned().collect();
        for k in keys {
            let Some(w) = self.live.wants.get_mut(&k) else {
                continue;
            };
            if let Some(rx) = &w.rx {
                match rx.try_recv() {
                    Ok(o) => {
                        w.rx = None;
                        w.last_done = Some(Instant::now());
                        self.live.out.insert(k.clone(), o);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(_) => w.rx = None,
                }
            }
            if let Some(o) = self.live.out.get_mut(&k)
                && let Some(t) = w.last_done
            {
                o.age_secs = t.elapsed().as_secs();
            }
            let due = w.last_start.is_none_or(|t| t.elapsed() >= w.every);
            if w.rx.is_none()
                && due
                && let Some(exec) = exec.clone()
            {
                w.last_start = Some(Instant::now());
                let argv = w.argv.clone();
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    // DHCP-filerna under /run/natlabb/dhcp går att läsa utan root om rättigheterna
                    // tillåter det; annars frågar vi hjälpprogrammet.
                    if let Some(text) = read_dhcp_file(&argv) {
                        let _ = tx.send(ReadOut {
                            text,
                            error: None,
                            age_secs: 0,
                        });
                        return;
                    }
                    let o = exec.run_blocking(argv, Duration::from_secs(8));
                    let r = if o.ok() {
                        ReadOut {
                            text: o.stdout,
                            error: None,
                            age_secs: 0,
                        }
                    } else {
                        let e = if o.stderr.trim().is_empty() {
                            "kommandot misslyckades".to_string()
                        } else {
                            o.stderr.trim().to_string()
                        };
                        ReadOut {
                            text: o.stdout,
                            error: Some(e),
                            age_secs: 0,
                        }
                    };
                    let _ = tx.send(r);
                });
                w.rx = Some(rx);
            }
        }
    }
}

/// `cat FIL` eller `tail -n N FIL` på en fil under DHCP:s körkatalog, läst direkt.
fn read_dhcp_file(argv: &[String]) -> Option<String> {
    let (path, tail) = match argv {
        [c, p] if c == "cat" => (p, None),
        [t, n, k, p] if t == "tail" && n == "-n" => (p, k.parse::<usize>().ok()),
        _ => return None,
    };
    if !path.starts_with(crate::dhcp::RUN_DIR) || path.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    Some(match tail {
        Some(k) => {
            let lines: Vec<&str> = text.lines().collect();
            lines[lines.len().saturating_sub(k)..].join("\n")
        }
        None => text,
    })
}
