//! Inspelaren. Den läser inte av något själv: den får ritningen, fönstrets (eller
//! kommandoradens) avläsning av gränssnitten varje sekund och den fulla
//! avläsningen ([`crate::snapshot::collect_both`]) när det finns en ny, och
//! skriver det som har ändrats.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::*;
use crate::assistant::mask;
use crate::assistant::redact::Redactor;
use crate::status::StatusMap;

/// Så många skillnader innan nästa fulla bild.
const FULL_EVERY: u32 = 120;
/// Plats för slutraden när storleksgränsen nås.
const STOP_ROOM: u64 = 1024;

pub struct Recorder {
    file: File,
    path: PathBuf,
    /// Läget som det ser ut nu (inte maskat än).
    cur: State,
    /// Det som senast skrevs (maskat).
    written: State,
    /// Ritningen som senast skrevs.
    topo: Option<Topology>,
    secrets: BTreeSet<String>,
    redactor: Redactor,
    /// Gränssnitt som statusavläsningen sköter.
    by_status: HashSet<(String, String)>,
    counters: HashMap<(String, String), (u64, u64)>,
    have_full: bool,
    since_full: u32,
    bytes: u64,
    last_t: u64,
    stopped: Option<String>,
    max_ms: u64,
    max_bytes: u64,
}

impl Drop for Recorder {
    fn drop(&mut self) {
        let _ = self.stop(self.last_t, "Inspelningen avbröts");
    }
}

/// Avrundat till två värdesiffror, så att jämn trafik inte skrivs om och om.
fn round_rate(v: u64) -> u64 {
    let mut unit = 1;
    while v / unit >= 100 {
        unit *= 10;
    }
    (v + unit / 2) / unit * unit
}

impl Recorder {
    /// Börjar en ny inspelning bredvid labbfilen.
    pub fn create(lab: &Path, t: &Topology, start: u64) -> Result<Recorder> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = match existing_dir(lab)? {
            Some(d) => d,
            None => {
                let d = dir_for(lab);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&d)
                    .with_context(|| format!("kunde inte skapa {}", d.display()))?;
                crate::snapshot::hand_over(&d, lab);
                d
            }
        };
        let stamp: String = crate::journal::fmt_time(start)
            .chars()
            .filter_map(|c| match c {
                '0'..='9' | '-' => Some(c),
                ' ' => Some('_'),
                _ => None,
            })
            .collect();
        let mut n = 1;
        let (file, path) = loop {
            let name = match n {
                1 => format!("{stamp}.{EXT}"),
                _ => format!("{stamp}-{n}.{EXT}"),
            };
            let path = dir.join(name);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(f) => break (f, path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
                Err(e) => return Err(e).with_context(|| format!("kunde inte skapa {}", path.display())),
            }
        };
        crate::snapshot::hand_over(&path, lab);
        let mut r = Recorder {
            file,
            path,
            cur: State::new(),
            written: State::new(),
            topo: None,
            secrets: BTreeSet::new(),
            redactor: Redactor::new(&[], &[]).map_err(anyhow::Error::msg)?,
            by_status: HashSet::new(),
            counters: HashMap::new(),
            have_full: false,
            since_full: 0,
            bytes: 0,
            last_t: 0,
            stopped: None,
            max_ms: MAX_MS,
            max_bytes: MAX_BYTES,
        };
        r.secrets.extend(mask::secrets(t));
        let lab_name = mask::text(&t.name, &r.known(), &r.redactor);
        r.put_line(&serde_json::to_string(&Header {
            format: FORMAT.into(),
            version: VERSION,
            start,
            lab: lab_name,
        })?)?;
        r.drawing(0, t)?;
        Ok(r)
    }

    /// Andra gränser än de vanliga (för testerna).
    pub fn limits(&mut self, max_ms: u64, max_bytes: u64) {
        self.max_ms = max_ms;
        self.max_bytes = max_bytes;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn name(&self) -> String {
        self.path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Varför inspelningen har slutat, om den har det.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    fn known(&self) -> Vec<String> {
        self.secrets.iter().cloned().collect()
    }

    fn put_line(&mut self, json: &str) -> Result<()> {
        let line = format!("{json}\n");
        self.file
            .write_all(line.as_bytes())
            .with_context(|| format!("kunde inte skriva {}", self.path.display()))?;
        self.bytes += line.len() as u64;
        Ok(())
    }

    /// Skriver en post, eller slutar om en gräns skulle passeras.
    fn record(&mut self, t: u64, body: Body) -> Result<()> {
        if self.stopped.is_some() {
            return Ok(());
        }
        let t = t.max(self.last_t);
        if t > self.max_ms {
            return self.stop(
                self.max_ms,
                &format!("Inspelningen nådde den längsta tiden ({}).", clock(self.max_ms)),
            );
        }
        let json = serde_json::to_string(&Line { t, body })?;
        if self.bytes + json.len() as u64 + STOP_ROOM > self.max_bytes {
            return self.stop(
                t,
                &format!(
                    "Inspelningen nådde den största storleken ({} MB).",
                    self.max_bytes / (1024 * 1024)
                ),
            );
        }
        self.last_t = t;
        self.put_line(&json)
    }

    /// Ritningen har kanske ändrats; skriv den i så fall.
    pub fn drawing(&mut self, t: u64, topo: &Topology) -> Result<()> {
        if self.stopped.is_some() || self.topo.as_ref() == Some(topo) {
            return Ok(());
        }
        self.secrets.extend(mask::secrets(topo));
        let mut masked = topo.clone();
        mask::topology(&mut masked);
        // Hemligheter kan stå i andra fält, t.ex. ett enhetsnamn eller en etikett.
        let known = self.known();
        let mut v = serde_json::to_value(&masked)?;
        mask::json(&mut v, &known, &self.redactor);
        let masked = serde_json::from_value(v).unwrap_or(masked);
        self.topo = Some(topo.clone());
        self.record(
            t,
            Body::Topo {
                topology: Box::new(masked),
            },
        )
    }

    /// Den fulla avläsningen: allt utom trafiken och de gränssnitt som
    /// statusavläsningen följer.
    pub fn full_reading(&mut self, mut new: State) {
        new.retain(|k, _| {
            let mut p = k.split('\t');
            !(p.next() == Some("if")
                && matches!((p.next(), p.next()), (Some(n), Some(i)) if self.by_status.contains(&(n.into(), i.into()))))
        });
        let present: HashSet<String> = new
            .iter()
            .filter(|(k, v)| k.starts_with("dev\t") && *v == "upp")
            .map(|(k, _)| k[4..].to_string())
            .collect();
        let by_status = &self.by_status;
        self.cur.retain(|k, _| {
            let mut p = k.split('\t');
            match (p.next(), p.next(), p.next()) {
                (Some("rate"), Some(n), _) => present.contains(n),
                // En borttagen enhet har inga gränssnitt kvar.
                (Some("if"), Some(n), Some(i)) => {
                    present.contains(n) && by_status.contains(&(n.into(), i.into()))
                }
                _ => false,
            }
        });
        self.cur.extend(new);
        self.have_full = true;
    }

    /// Gränssnittens läge och räknare från avläsningen varje sekund, `secs`
    /// sedan förra. Bara kablarnas ändar i ritningen `t` följs.
    pub fn status(&mut self, t: &Topology, status: &StatusMap, secs: f32) {
        for l in &t.links {
            for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                let (Some(node), Some(p)) = (t.node(ep.node), t.placement(ep, peer)) else {
                    continue;
                };
                let id = (node.name.clone(), ep.iface.name.clone());
                let if_key = key(&["if", &id.0, &id.1]);
                let rate_key = key(&["rate", &id.0, &id.1]);
                let Some(st) = status.get(&(p.ns, p.ifname)) else {
                    // Fanns förut: enheten eller kabeln är borta.
                    if self.by_status.contains(&id) {
                        self.cur.remove(&if_key);
                        self.cur.remove(&rate_key);
                        self.counters.remove(&id);
                    }
                    continue;
                };
                let carrier = st.admin_up && matches!(st.operstate.as_str(), "UP" | "UNKNOWN");
                self.cur.insert(if_key, flags(st.admin_up, carrier));
                let now = (st.rx_bytes, st.tx_bytes);
                if let Some(old) = self.counters.insert(id.clone(), now)
                    && secs > 0.2
                {
                    let per = |a: u64, b: u64| round_rate((a.saturating_sub(b) as f32 / secs) as u64);
                    let (rx, tx) = (per(now.0, old.0), per(now.1, old.1));
                    if rx + tx > 0 {
                        self.cur.insert(rate_key, format!("{rx} {tx}"));
                    } else {
                        self.cur.remove(&rate_key);
                    }
                }
                self.by_status.insert(id);
            }
        }
    }

    /// Skriver det som har ändrats sedan förra gången. Inget skrivs förrän den
    /// första fulla avläsningen har kommit.
    pub fn commit(&mut self, t: u64) -> Result<()> {
        if self.stopped.is_some() {
            return Ok(());
        }
        if t > self.max_ms {
            return self.record(
                t,
                Body::Stop {
                    reason: String::new(),
                },
            );
        }
        if !self.have_full {
            return Ok(());
        }
        let known = self.known();
        let masked: State = if known.is_empty() {
            self.cur.clone()
        } else {
            self.cur
                .iter()
                .map(|(k, v)| {
                    let hide = |s: &str| {
                        let mut s = s.to_string();
                        for x in &known {
                            if s.contains(x.as_str()) {
                                s = s.replace(x.as_str(), mask::HIDDEN);
                            }
                        }
                        s
                    };
                    (hide(k), hide(v))
                })
                .collect()
        };
        // Fri text kan bära sådant som inte står i ritningen.
        let masked: State = masked
            .into_iter()
            .map(|(k, v)| {
                if k.starts_with("nft\t") {
                    let v = self.redactor.redact(&v);
                    (k, v)
                } else {
                    (k, v)
                }
            })
            .collect();
        let first = self.written.is_empty() && self.since_full == 0;
        let (set, del) = delta(&self.written, &masked);
        if !first && set.is_empty() && del.is_empty() {
            return Ok(());
        }
        let body = if first || self.since_full >= FULL_EVERY {
            self.since_full = 0;
            Body::Full {
                state: masked.clone(),
            }
        } else {
            Body::Delta { set, del }
        };
        self.since_full += 1;
        self.written = masked;
        self.record(t, body)
    }

    /// En anteckning: bygge eller bokmärke.
    pub fn note(&mut self, t: u64, note: NoteKind, text: &str) -> Result<()> {
        let text: String = text
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_MARK)
            .collect();
        let text = mask::text(&text, &self.known(), &self.redactor);
        self.record(t, Body::Note { note, text })
    }

    /// Avslutar inspelningen. Senare anrop gör ingenting.
    pub fn stop(&mut self, t: u64, reason: &str) -> Result<()> {
        if self.stopped.is_some() {
            return Ok(());
        }
        self.stopped = Some(reason.to_string());
        let json = serde_json::to_string(&Line {
            t: t.max(self.last_t),
            body: Body::Stop {
                reason: reason.to_string(),
            },
        })?;
        self.put_line(&json)
    }
}
