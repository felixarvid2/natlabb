//! Mätvärdena: percentiler, jitter enligt RFC 3550 och en förenklad E-modell
//! (ITU-T G.107) som ger ett samtals R-värde och MOS.

/// Värdet vid andelen `p` (0-1) i en lista, `None` om den är tom.
pub fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let i = ((v.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    Some(v[i])
}

/// Jitter som i RFC 3550: ett glidande medel av hur mycket överföringstiden
/// ändras från paket till paket. Klockorna får ha olika startpunkt.
#[derive(Clone, Copy, Debug, Default)]
pub struct Jitter {
    last: Option<f64>,
    value: f64,
}

impl Jitter {
    /// `transit`: mottagningstid minus sändningstid i millisekunder.
    pub fn add(&mut self, transit: f64) {
        if let Some(l) = self.last {
            self.value += ((transit - l).abs() - self.value) / 16.0;
        }
        self.last = Some(transit);
    }

    pub fn value(&self) -> Option<f64> {
        self.last.map(|_| self.value)
    }
}

/// R-värdet för ett G.711-samtal. `rtt_ms` är tur och retur, `loss_percent`
/// förlusten. Fördröjningen i ett håll antas vara halva tiden tur och retur
/// plus 20 ms paketering och en jitterbuffert på 2 gånger jittret (minst 20 ms).
/// Förenklingar: Ie = 0 och Bpl = 25,1 (G.711 med förlustdöljning), jämnt
/// spridd förlust och inget eko.
pub fn r_factor(rtt_ms: f64, jitter_ms: f64, loss_percent: f64) -> f64 {
    let d = rtt_ms / 2.0 + 20.0 + (2.0 * jitter_ms).max(20.0);
    let id = 0.024 * d + if d > 177.3 { 0.11 * (d - 177.3) } else { 0.0 };
    let ie = 95.0 * loss_percent / (loss_percent + 25.1);
    (93.2 - id - ie).clamp(0.0, 100.0)
}

/// MOS (1 till 4,5) ur R-värdet.
pub fn mos(r: f64) -> f64 {
    if r <= 0.0 {
        return 1.0;
    }
    if r >= 100.0 {
        return 4.5;
    }
    (1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7e-6).clamp(1.0, 4.5)
}

/// Betyget i ord.
pub fn mos_word(mos: f64) -> &'static str {
    match mos {
        m if m >= 4.0 => "bra",
        m if m >= 3.6 => "godtagbart",
        m if m >= 3.1 => "dåligt",
        _ => "oanvändbart",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 0.5), Some(51.0));
        assert_eq!(percentile(&v, 0.95), Some(95.0));
        assert_eq!(percentile(&[], 0.5), None);
    }

    #[test]
    fn jitter_follows_rfc_3550() {
        let mut j = Jitter::default();
        assert_eq!(j.value(), None);
        for t in [100.0, 100.0, 100.0] {
            j.add(t);
        }
        assert_eq!(j.value(), Some(0.0));
        j.add(116.0);
        assert_eq!(j.value(), Some(1.0));
    }

    #[test]
    fn e_model() {
        let good = mos(r_factor(20.0, 1.0, 0.0));
        assert!(good > 4.3, "{good}");
        let lossy = mos(r_factor(20.0, 1.0, 5.0));
        let slow = mos(r_factor(800.0, 30.0, 0.0));
        assert!(lossy < good - 0.3 && slow < 3.0, "{lossy} {slow}");
        assert!(mos(r_factor(20.0, 1.0, 100.0)) < 1.5);
        assert_eq!(mos_word(4.2), "bra");
        assert_eq!(mos_word(1.0), "oanvändbart");
    }
}
