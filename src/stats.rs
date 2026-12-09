//! Räknare för gränssnitt (`ip -s -j link`) och last på virtuella maskiner
//! (CPU och minne ur `/proc`), samt hastigheter över tid för grafer.
//!
//! Inget här kör något själv: appen kör `link_stats_argv` som root, matar
//! utdatan till `parse_link_stats` och sedan `RateTracker::feed`.
//!
//! VM:ens process: QEMU startas av hjälpprogrammet som root och programmet
//! sparar varken pidfil eller pid. `find_qemu_pid` letar därför upp processen
//! i `/proc` på namnet (`-name <nodnamn>`, som både `plan::qemu_argv` och
//! `vm::build_argv` sätter). Appen kan också skicka en pid den redan känner.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Instant;

use anyhow::{Context, Result};

use crate::status::IfKey;

// ---------- Gränssnittsräknare ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// `ip -s -j link` eller `ip -n <ns> -s -j link`.
pub fn link_stats_argv(ns: Option<&str>) -> Vec<String> {
    let mut v = vec!["ip".to_string()];
    if let Some(ns) = ns {
        v.push("-n".into());
        v.push(ns.into());
    }
    v.extend(["-s", "-j", "link"].map(String::from));
    v
}

fn get(v: &serde_json::Value, dir: &str, field: &str) -> u64 {
    v.get(dir)
        .and_then(|d| d.get(field))
        .and_then(|x| x.as_u64())
        .unwrap_or(0)
}

/// Tolkar utdatan från `link_stats_argv`. Gränssnitt utan namn hoppas över.
pub fn parse_link_stats(json: &str) -> Result<Vec<IfCounters>> {
    let v: serde_json::Value = serde_json::from_str(json).context("ogiltig JSON från ip -s -j link")?;
    let arr = v.as_array().context("förväntade en lista med gränssnitt")?;
    let mut out = Vec::new();
    for e in arr {
        let Some(name) = e.get("ifname").and_then(|x| x.as_str()) else {
            continue;
        };
        let st = e
            .get("stats64")
            .or_else(|| e.get("stats"))
            .cloned()
            .unwrap_or_default();
        out.push(IfCounters {
            name: name.to_string(),
            rx_bytes: get(&st, "rx", "bytes"),
            tx_bytes: get(&st, "tx", "bytes"),
            rx_packets: get(&st, "rx", "packets"),
            tx_packets: get(&st, "tx", "packets"),
            rx_dropped: get(&st, "rx", "dropped"),
            tx_dropped: get(&st, "tx", "dropped"),
            rx_errors: get(&st, "rx", "errors"),
            tx_errors: get(&st, "tx", "errors"),
        });
    }
    Ok(out)
}

/// Hastighet mellan två avläsningar.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rate {
    pub rx_bytes_s: f64,
    pub tx_bytes_s: f64,
    pub rx_packets_s: f64,
    pub tx_packets_s: f64,
}

/// Hastigheter per gränssnitt, med de senaste `capacity` värdena sparade till grafer.
/// Nyckeln är (namnrymd eller `None` för värdens, gränssnittsnamn), som i `status`.
#[derive(Clone, Debug)]
pub struct RateTracker {
    capacity: usize,
    last: HashMap<IfKey, (Instant, IfCounters)>,
    history: HashMap<IfKey, VecDeque<Rate>>,
}

impl RateTracker {
    pub fn new(capacity: usize) -> RateTracker {
        RateTracker {
            capacity: capacity.max(1),
            last: HashMap::new(),
            history: HashMap::new(),
        }
    }

    /// Matar in en avläsning av en hel namnrymd (`ns`, `None` = värdens). Första
    /// avläsningen av ett gränssnitt ger ingen hastighet. Räknare som minskat
    /// (gränssnittet byggdes om) startar om utan värde; samma tidpunkt ignoreras.
    pub fn feed(&mut self, ns: Option<&str>, at: Instant, counters: &[IfCounters]) {
        for c in counters {
            let key: IfKey = (ns.map(String::from), c.name.clone());
            if let Some((t0, old)) = self.last.get(&key) {
                let dt = at.saturating_duration_since(*t0).as_secs_f64();
                if dt <= 0.0 {
                    continue;
                }
                if c.rx_bytes >= old.rx_bytes
                    && c.tx_bytes >= old.tx_bytes
                    && c.rx_packets >= old.rx_packets
                    && c.tx_packets >= old.tx_packets
                {
                    let rate = Rate {
                        rx_bytes_s: (c.rx_bytes - old.rx_bytes) as f64 / dt,
                        tx_bytes_s: (c.tx_bytes - old.tx_bytes) as f64 / dt,
                        rx_packets_s: (c.rx_packets - old.rx_packets) as f64 / dt,
                        tx_packets_s: (c.tx_packets - old.tx_packets) as f64 / dt,
                    };
                    let h = self.history.entry(key.clone()).or_default();
                    h.push_back(rate);
                    while h.len() > self.capacity {
                        h.pop_front();
                    }
                } else {
                    self.history.remove(&key);
                }
            }
            self.last.insert(key, (at, c.clone()));
        }
    }

    /// Senaste hastigheten.
    pub fn rate(&self, ns: Option<&str>, iface: &str) -> Option<Rate> {
        self.history
            .get(&(ns.map(String::from), iface.to_string()))?
            .back()
            .copied()
    }

    /// Senaste räknarna (för fel och tappade paket).
    pub fn counters(&self, ns: Option<&str>, iface: &str) -> Option<&IfCounters> {
        self.last
            .get(&(ns.map(String::from), iface.to_string()))
            .map(|(_, c)| c)
    }

    /// Hastigheterna äldst först.
    pub fn history(&self, ns: Option<&str>, iface: &str) -> Vec<Rate> {
        self.history
            .get(&(ns.map(String::from), iface.to_string()))
            .map(|h| h.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Mottagna byte/s, äldst först (till `sparkline`).
    pub fn rx_series(&self, ns: Option<&str>, iface: &str) -> Vec<f32> {
        self.history(ns, iface)
            .iter()
            .map(|r| r.rx_bytes_s as f32)
            .collect()
    }

    /// Skickade byte/s, äldst först.
    pub fn tx_series(&self, ns: Option<&str>, iface: &str) -> Vec<f32> {
        self.history(ns, iface)
            .iter()
            .map(|r| r.tx_bytes_s as f32)
            .collect()
    }

    /// Glöm allt (t.ex. när nätet rivs).
    pub fn clear(&mut self) {
        self.last.clear();
        self.history.clear();
    }
}

// ---------- Virtuella maskiner ----------

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VmStats {
    /// Procent av en processorkärna (flera kärnor kan ge över 100). Första
    /// avläsningen av en process ger 0.
    pub cpu_percent: f32,
    /// Resident minne (VmRSS) i MiB.
    pub rss_mb: f32,
}

/// Processorticks (utime + stime) ur innehållet i `/proc/<pid>/stat`.
/// Namnet står inom parenteser och kan innehålla blanksteg och parenteser,
/// så fälten räknas efter den sista `)`.
pub fn parse_proc_stat(text: &str) -> Option<u64> {
    let rest = &text[text.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // Efter namnet: state(0) ppid(1) ... utime(11) stime(12).
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// `VmRSS` i kB ur innehållet i `/proc/<pid>/status`.
pub fn parse_status_rss_kb(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

fn clock_ticks() -> f64 {
    // SAFETY: sysconf med en giltig konstant har inga förutsättningar.
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if t > 0 { t as f64 } else { 100.0 }
}

/// Mäter CPU-användning för processer mellan avläsningar.
#[derive(Clone, Debug, Default)]
pub struct CpuTracker {
    last: HashMap<u32, (Instant, u64)>,
}

impl CpuTracker {
    pub fn new() -> CpuTracker {
        CpuTracker::default()
    }

    /// Läser `/proc/<pid>` nu. `None` om processen inte finns.
    pub fn sample(&mut self, pid: u32) -> Option<VmStats> {
        self.sample_at(pid, Instant::now())
    }

    /// Som `sample`, med given tidpunkt (för tester).
    pub fn sample_at(&mut self, pid: u32, at: Instant) -> Option<VmStats> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let ticks = parse_proc_stat(&stat)?;
        let rss_kb = parse_status_rss_kb(&status).unwrap_or(0);
        Some(self.feed_ticks(pid, at, ticks, rss_kb))
    }

    /// Räknar fram `VmStats` ur redan lästa värden (`ticks` = utime + stime).
    pub fn feed_ticks(&mut self, pid: u32, at: Instant, ticks: u64, rss_kb: u64) -> VmStats {
        let mut cpu = 0.0;
        if let Some((t0, old)) = self.last.get(&pid) {
            let dt = at.saturating_duration_since(*t0).as_secs_f64();
            if dt > 0.0 && ticks >= *old {
                cpu = ((ticks - old) as f64 / clock_ticks() / dt * 100.0) as f32;
            }
        }
        self.last.insert(pid, (at, ticks));
        VmStats {
            cpu_percent: cpu,
            rss_mb: rss_kb as f32 / 1024.0,
        }
    }

    /// Glöm processer som inte längre körs.
    pub fn retain(&mut self, pids: &[u32]) {
        self.last.retain(|p, _| pids.contains(p));
    }
}

/// Är kommandoraden en QEMU med `-name <vm>`? (`-name vm1` eller `-name vm1,process=...`.)
pub fn cmdline_is_qemu_for(args: &[&str], vm: &str) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    let prog = first.rsplit('/').next().unwrap_or(first);
    if !prog.starts_with("qemu-system") && prog != "qemu-kvm" {
        return false;
    }
    args.windows(2)
        .any(|w| w[0] == "-name" && w[1].split(',').next() == Some(vm))
}

/// Pid för varje körande QEMU, per VM-namn (`-name`). Läser `/proc/*/cmdline`.
pub fn find_qemu_pids() -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let args: Vec<&str> = text.split('\0').filter(|a| !a.is_empty()).collect();
        let Some(first) = args.first() else { continue };
        let prog = first.rsplit('/').next().unwrap_or(first);
        if !prog.starts_with("qemu-system") && prog != "qemu-kvm" {
            continue;
        }
        if let Some(w) = args.windows(2).find(|w| w[0] == "-name") {
            let name = w[1].split(',').next().unwrap_or("");
            if !name.is_empty() {
                out.entry(name.to_string()).or_insert(pid);
            }
        }
    }
    out
}

/// Pid för QEMU som kör VM:en `vm`, om den körs.
pub fn find_qemu_pid(vm: &str) -> Option<u32> {
    find_qemu_pids().remove(vm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Riktig utdata från `ip -s -j link`.
    const REAL: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue","operstate":"UNKNOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"loopback","address":"00:00:00:00:00:00","broadcast":"00:00:00:00:00:00","stats64":{"rx":{"bytes":3357023,"packets":2549,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":3357023,"packets":2549,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},{"ifindex":2,"ifname":"ifb0","flags":["BROADCAST","NOARP"],"mtu":1500,"qdisc":"noop","operstate":"DOWN","linkmode":"DEFAULT","group":"default","txqlen":32,"link_type":"ether","address":"36:d3:39:64:69:8f","broadcast":"ff:ff:ff:ff:ff:ff","stats64":{"rx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},{"ifindex":3,"ifname":"ifb1","flags":["BROADCAST","NOARP"],"mtu":1500,"qdisc":"noop","operstate":"DOWN","linkmode":"DEFAULT","group":"default","txqlen":32,"link_type":"ether","address":"3e:07:c1:4b:a0:33","broadcast":"ff:ff:ff:ff:ff:ff","stats64":{"rx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},{"ifindex":4,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1400,"qdisc":"pfifo_fast","operstate":"UP","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"ether","address":"02:fc:00:00:00:01","broadcast":"ff:ff:ff:ff:ff:ff","stats64":{"rx":{"bytes":27460404,"packets":113015,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":94248412,"packets":112110,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}}]"#;

    #[test]
    fn argv() {
        assert_eq!(link_stats_argv(None), ["ip", "-s", "-j", "link"]);
        assert_eq!(
            link_stats_argv(Some("pc1")),
            ["ip", "-n", "pc1", "-s", "-j", "link"]
        );
    }

    #[test]
    fn parsar_riktig_utdata() {
        let v = parse_link_stats(REAL).unwrap();
        assert!(v.len() >= 2);
        let lo = v.iter().find(|c| c.name == "lo").unwrap();
        assert!(lo.rx_bytes > 0 && lo.rx_bytes == lo.tx_bytes);
        assert_eq!(lo.rx_packets, lo.tx_packets);
        let eth = v.iter().find(|c| c.name == "eth0").unwrap();
        assert!(eth.rx_bytes > 0 && eth.tx_bytes > 0);
        assert_eq!((eth.rx_errors, eth.tx_dropped), (0, 0));
        let ifb = v.iter().find(|c| c.name == "ifb0").unwrap();
        assert_eq!(ifb.rx_bytes, 0);
    }

    #[test]
    fn parsar_aven_den_levande_utdatan_om_ip_finns() {
        let Ok(out) = std::process::Command::new("ip")
            .args(&link_stats_argv(None)[1..])
            .output()
        else {
            return;
        };
        if out.status.success() {
            let v = parse_link_stats(&String::from_utf8_lossy(&out.stdout)).unwrap();
            assert!(v.iter().any(|c| c.name == "lo"));
        }
    }

    #[test]
    fn ogiltig_json() {
        assert!(parse_link_stats("inte json").is_err());
        assert!(parse_link_stats("{}").is_err());
        assert!(parse_link_stats("[{\"foo\":1}]").unwrap().is_empty());
    }

    fn c(name: &str, rx: u64, tx: u64, rxp: u64, txp: u64) -> IfCounters {
        IfCounters {
            name: name.into(),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: rxp,
            tx_packets: txp,
            ..Default::default()
        }
    }

    #[test]
    fn hastighet_och_ringbuffert() {
        let t0 = Instant::now();
        let mut r = RateTracker::new(3);
        r.feed(Some("pc1"), t0, &[c("eth0", 1000, 0, 10, 0)]);
        assert!(r.rate(Some("pc1"), "eth0").is_none());
        r.feed(
            Some("pc1"),
            t0 + Duration::from_secs(2),
            &[c("eth0", 5000, 400, 30, 4)],
        );
        let x = r.rate(Some("pc1"), "eth0").unwrap();
        assert_eq!(x.rx_bytes_s, 2000.0);
        assert_eq!(x.tx_bytes_s, 200.0);
        assert_eq!(x.rx_packets_s, 10.0);
        assert_eq!(x.tx_packets_s, 2.0);
        // Samma namn i en annan namnrymd är något annat.
        assert!(r.rate(None, "eth0").is_none());
        for i in 2..7u64 {
            r.feed(
                Some("pc1"),
                t0 + Duration::from_secs(2 * i),
                &[c("eth0", 1000 * i, 0, 10 * i, 0)],
            );
        }
        assert_eq!(r.history(Some("pc1"), "eth0").len(), 3);
        assert_eq!(r.rx_series(Some("pc1"), "eth0").len(), 3);
        assert_eq!(r.tx_series(Some("pc1"), "eth0").len(), 3);
    }

    #[test]
    fn raknare_som_minskar_startar_om() {
        let t0 = Instant::now();
        let mut r = RateTracker::new(5);
        r.feed(None, t0, &[c("v", 100, 100, 1, 1)]);
        r.feed(None, t0 + Duration::from_secs(1), &[c("v", 200, 100, 2, 1)]);
        assert!(r.rate(None, "v").is_some());
        r.feed(None, t0 + Duration::from_secs(2), &[c("v", 5, 5, 0, 0)]);
        assert!(r.rate(None, "v").is_none());
        r.feed(None, t0 + Duration::from_secs(3), &[c("v", 105, 5, 1, 0)]);
        assert_eq!(r.rate(None, "v").unwrap().rx_bytes_s, 100.0);
        // Samma tidpunkt två gånger ger ingen division med noll.
        r.feed(None, t0 + Duration::from_secs(3), &[c("v", 999, 5, 1, 0)]);
        assert_eq!(r.rate(None, "v").unwrap().rx_bytes_s, 100.0);
        r.clear();
        assert!(r.history(None, "v").is_empty());
    }

    #[test]
    fn proc_stat_med_konstigt_namn() {
        let s = "1234 (qemu (x) sys) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 100 1000 200 18446744073709551615";
        assert_eq!(parse_proc_stat(s), Some(300));
        assert_eq!(parse_proc_stat("trasig"), None);
        assert_eq!(parse_status_rss_kb("Name:\tx\nVmRSS:\t  20480 kB\n"), Some(20480));
        assert_eq!(parse_status_rss_kb("Name:\tx\n"), None);
    }

    #[test]
    fn cpu_procent_av_ticks() {
        let t0 = Instant::now();
        let mut c = CpuTracker::new();
        let first = c.feed_ticks(7, t0, 1000, 2048);
        assert_eq!(first.cpu_percent, 0.0);
        assert_eq!(first.rss_mb, 2.0);
        // En kärna fullt utnyttjad i 2 s = clock_ticks * 2 ticks.
        let ticks = (clock_ticks() * 2.0) as u64;
        let s = c.feed_ticks(7, t0 + Duration::from_secs(2), 1000 + ticks, 2048);
        assert!((s.cpu_percent - 100.0).abs() < 0.1, "{}", s.cpu_percent);
        c.retain(&[]);
        assert_eq!(
            c.feed_ticks(7, t0 + Duration::from_secs(3), 5000, 0).cpu_percent,
            0.0
        );
    }

    #[test]
    fn proc_self_som_vm() {
        let pid = std::process::id();
        let mut c = CpuTracker::new();
        let a = c.sample(pid).expect("/proc/self finns");
        assert!(a.rss_mb > 0.5);
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(120) {
            std::hint::black_box((0..1000u64).sum::<u64>());
        }
        let b = c.sample(pid).unwrap();
        assert!(b.cpu_percent > 0.0, "{}", b.cpu_percent);
        assert!(c.sample(u32::MAX - 1).is_none());
    }

    #[test]
    fn qemu_kommandorad() {
        let a = [
            "/usr/bin/qemu-system-x86_64",
            "-m",
            "512",
            "-name",
            "vm1",
            "-netdev",
            "x",
        ];
        assert!(cmdline_is_qemu_for(&a, "vm1"));
        assert!(!cmdline_is_qemu_for(&a, "vm2"));
        assert!(cmdline_is_qemu_for(
            &["qemu-system-x86_64", "-name", "vm1,process=vm1"],
            "vm1"
        ));
        assert!(!cmdline_is_qemu_for(
            &["ip", "netns", "exec", "x", "-name", "vm1"],
            "vm1"
        ));
        assert!(!cmdline_is_qemu_for(&[], "vm1"));
        // Ingen QEMU körs i testmiljön med det här namnet.
        assert_eq!(find_qemu_pid("natlabb-test-finns-inte"), None);
    }
}
