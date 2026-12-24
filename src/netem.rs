//! Kabelegenskaper med netem: fördröjning, jitter, paketförlust och bandbredd.
//!
//! Värdena sitter på kabeln (`Link::netem`) och sätts med samma
//! `tc qdisc ... netem` på båda ändarna, så de gäller i båda riktningarna:
//! 20 ms fördröjning ger 40 ms tur och retur. netem formar bara det som
//! skickas ut ur ett gränssnitt, så en kabel till en VM eller Azure-VM (som
//! bara har ett gränssnitt på den här datorn) får dem bara i riktning mot VM:en.
//! Befintliga gränssnitt på datorn får aldrig någon kö.

use serde::{Deserialize, Serialize};

/// Längsta fördröjning och jitter (ms).
pub const DELAY_MAX: u32 = 60_000;
/// 100 % förlust i hundradels procent.
pub const LOSS_MAX: u32 = 10_000;
/// Högsta bandbredd (kbit/s, 10 Gbit/s).
pub const RATE_MAX: u32 = 10_000_000;

fn zero(v: &u32) -> bool {
    *v == 0
}

/// En kabels egenskaper. 0 betyder att värdet inte sätts. Heltal, så att
/// jämförelser och uppdateringar är exakta.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Netem {
    /// Fördröjning i ms.
    #[serde(default, skip_serializing_if = "zero")]
    pub delay_ms: u32,
    /// Variation av fördröjningen (plus/minus ms).
    #[serde(default, skip_serializing_if = "zero")]
    pub jitter_ms: u32,
    /// Paketförlust i hundradels procent (150 = 1,5 %).
    #[serde(default, skip_serializing_if = "zero")]
    pub loss_hundredths: u32,
    /// Bandbreddsgräns i kbit/s.
    #[serde(default, skip_serializing_if = "zero")]
    pub rate_kbit: u32,
}

impl Netem {
    pub fn is_empty(&self) -> bool {
        *self == Netem::default()
    }

    /// Ligger alla värden inom gränserna?
    pub fn in_range(&self) -> bool {
        self.delay_ms <= DELAY_MAX
            && self.jitter_ms <= DELAY_MAX
            && self.loss_hundredths <= LOSS_MAX
            && self.rate_kbit <= RATE_MAX
    }

    /// Argumenten efter `netem`, i den ordning `allow` tillåter.
    pub fn args(&self) -> Vec<String> {
        let mut a = Vec::new();
        if self.delay_ms > 0 || self.jitter_ms > 0 {
            a.extend(["delay".to_string(), format!("{}ms", self.delay_ms)]);
            if self.jitter_ms > 0 {
                a.push(format!("{}ms", self.jitter_ms));
            }
        }
        if self.loss_hundredths > 0 {
            a.extend(["loss".to_string(), format!("{}%", percent(self.loss_hundredths))]);
        }
        if self.rate_kbit > 0 {
            a.extend(["rate".to_string(), format!("{}kbit", self.rate_kbit)]);
        }
        a
    }

    /// Kort text för ritytan och listor: `20 ms ±5, 1,5 % förlust, 2 Mbit/s`.
    pub fn label(&self) -> String {
        let mut v = Vec::new();
        if self.delay_ms > 0 || self.jitter_ms > 0 {
            let mut s = format!("{} ms", self.delay_ms);
            if self.jitter_ms > 0 {
                s.push_str(&format!(" ±{}", self.jitter_ms));
            }
            v.push(s);
        }
        if self.loss_hundredths > 0 {
            v.push(format!(
                "{} % förlust",
                percent(self.loss_hundredths).replace('.', ",")
            ));
        }
        if self.rate_kbit >= 1000 && self.rate_kbit.is_multiple_of(100) {
            let m = format!("{}", f64::from(self.rate_kbit) / 1000.0);
            v.push(format!("{} Mbit/s", m.replace('.', ",")));
        } else if self.rate_kbit > 0 {
            v.push(format!("{} kbit/s", self.rate_kbit));
        }
        v.join(", ")
    }
}

/// Hundradels procent som decimaltal med punkt: 150 blir `1.5`.
pub fn percent(hundredths: u32) -> String {
    let (w, f) = (hundredths / 100, hundredths % 100);
    if f == 0 {
        w.to_string()
    } else {
        format!("{w}.{f:02}").trim_end_matches('0').to_string()
    }
}

/// Procent (punkt eller komma, högst två decimaler) till hundradels procent.
pub fn parse_percent(s: &str) -> Option<u32> {
    let s = s.trim().trim_end_matches('%').trim().replace(',', ".");
    if s.is_empty() {
        return Some(0);
    }
    let (w, f) = s.split_once('.').unwrap_or((&s, ""));
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    if w.is_empty() || w.len() > 3 || f.len() > 2 || !digits(w) || !digits(f) {
        return None;
    }
    let v = w.parse::<u32>().ok()? * 100 + format!("{f:0<2}").parse::<u32>().ok()?;
    (v <= LOSS_MAX).then_some(v)
}

/// `tc qdisc replace dev DEV root netem ...` (utan `ip netns exec`).
pub fn replace_argv(dev: &str, n: &Netem) -> Vec<String> {
    let mut a: Vec<String> = ["tc", "qdisc", "replace", "dev", dev, "root", "netem"]
        .map(String::from)
        .to_vec();
    a.extend(n.args());
    a
}

/// `tc qdisc del dev DEV root`.
pub fn del_argv(dev: &str) -> Vec<String> {
    ["tc", "qdisc", "del", "dev", dev, "root"]
        .map(String::from)
        .to_vec()
}

/// Läser köerna på ett gränssnitt (i namnrymden `ns` om den är satt).
pub fn show_argv(ns: Option<&str>, dev: &str) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if let Some(ns) = ns {
        a.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    a.extend(["tc", "qdisc", "show", "dev", dev].map(String::from));
    a
}

/// Raden om netem i utdatan från `tc qdisc show`, utan handtag och räknare.
pub fn parse_show(out: &str) -> Option<String> {
    let l = out.lines().find(|l| l.starts_with("qdisc netem "))?;
    let rest = l.split_once(" limit ")?.1;
    Some(rest.split_once(' ')?.1.trim().to_string())
}

/// Har kärnan modulen (inbyggd, laddad eller som går att ladda)?
/// Svaret sparas: frågan ställs vid varje kontroll av ritningen.
pub fn kernel_has(module: &'static str) -> bool {
    static SEEN: std::sync::Mutex<std::collections::BTreeMap<&str, bool>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    // Debian har `modprobe` i /usr/sbin, som saknas i en vanlig användares PATH.
    *seen.entry(module).or_insert_with(|| {
        std::path::Path::new("/sys/module").join(module).exists()
            || ["modprobe", "/usr/sbin/modprobe", "/sbin/modprobe"]
                .iter()
                .any(|m| {
                    std::process::Command::new(m)
                        .args(["-n", module])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success())
                })
    })
}

pub fn kernel_has_netem() -> bool {
    kernel_has("sch_netem")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_och_text() {
        let n = Netem {
            delay_ms: 20,
            jitter_ms: 5,
            loss_hundredths: 150,
            rate_kbit: 2000,
        };
        assert_eq!(n.args().join(" "), "delay 20ms 5ms loss 1.5% rate 2000kbit");
        assert_eq!(n.label(), "20 ms ±5, 1,5 % förlust, 2 Mbit/s");
        let j = Netem {
            jitter_ms: 3,
            ..Netem::default()
        };
        assert_eq!(j.args().join(" "), "delay 0ms 3ms");
        assert!(Netem::default().args().is_empty() && Netem::default().is_empty());
    }

    #[test]
    fn procent() {
        for (h, s) in [
            (5, "0.05"),
            (50, "0.5"),
            (150, "1.5"),
            (10_000, "100"),
            (1000, "10"),
        ] {
            assert_eq!(percent(h), s);
            assert_eq!(parse_percent(s), Some(h));
        }
        assert_eq!(parse_percent("1,5 %"), Some(150));
        assert_eq!(parse_percent(""), Some(0));
        for bad in ["101", "1.234", "-1", "a", ".", "1e3"] {
            assert_eq!(parse_percent(bad), None, "{bad}");
        }
    }

    #[test]
    fn laser_tc_utdata() {
        assert_eq!(
            parse_show("qdisc netem 8001: root refcnt 3 limit 1000 delay 20ms loss 1.5%\n").as_deref(),
            Some("delay 20ms loss 1.5%")
        );
        assert_eq!(parse_show("qdisc noqueue 0: root refcnt 2\n"), None);
    }

    #[test]
    fn gamla_filer_och_tomma_falt() {
        let n: Netem = serde_json::from_str("{}").unwrap();
        assert!(n.is_empty());
        assert_eq!(serde_json::to_string(&n).unwrap(), "{}");
    }
}
