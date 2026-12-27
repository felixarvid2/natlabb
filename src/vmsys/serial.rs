//! Serieportens text: tar bort terminalkoderna, svarar på frågorna om
//! terminalen och delar upp i rader. Det är data från gästen och tolkas bara
//! som text.

/// Längsta raden som sparas.
const MAX_LINE: usize = 2048;

/// Vad en bit text från serieporten gav.
#[derive(Debug, Default)]
pub struct Chunk {
    /// Svaret på terminalfrågor, att skriva tillbaka till gästen.
    pub reply: Vec<u8>,
    /// Hela rader, att visa.
    pub lines: Vec<String>,
    /// All skrivbar text (utan vagnretur), att söka i.
    pub text: String,
}

#[derive(Default)]
pub struct Term {
    /// En påbörjad styrkod.
    esc: Vec<u8>,
    line: Vec<u8>,
    cursor: usize,
    /// Den del av raden som redan visats som påbörjad.
    shown: usize,
}

fn printable(line: &[u8]) -> String {
    String::from_utf8_lossy(line).trim_end().to_string()
}

impl Term {
    pub fn push(&mut self, bytes: &[u8]) -> Chunk {
        let mut out = Chunk::default();
        let mut text = Vec::new();
        for &b in bytes {
            if !self.esc.is_empty() {
                self.escape(b, &mut out);
                continue;
            }
            match b {
                0x1b => self.esc.push(b),
                b'\r' => self.cursor = 0,
                b'\n' => {
                    text.push(b);
                    let full = printable(&self.line);
                    let rest = full.get(self.shown.min(full.len())..).unwrap_or(&full);
                    if !(self.shown > 0 && rest.is_empty()) {
                        out.lines.push(rest.to_string());
                    }
                    self.line.clear();
                    self.cursor = 0;
                    self.shown = 0;
                }
                0x08 => self.cursor = self.cursor.saturating_sub(1),
                b'\t' | 0x20..=0x7e | 0x80.. => {
                    let b = if b == b'\t' { b' ' } else { b };
                    text.push(b);
                    if self.cursor < self.line.len() {
                        self.line[self.cursor] = b;
                        self.cursor += 1;
                    } else if self.line.len() < MAX_LINE {
                        self.line.push(b);
                        self.cursor += 1;
                    }
                }
                _ => {}
            }
        }
        out.text = String::from_utf8_lossy(&text).into_owned();
        out
    }

    /// En byte i en styrkod (`ESC [ ... X`, `ESC ] ... BEL` eller `ESC X`).
    fn escape(&mut self, b: u8, out: &mut Chunk) {
        self.esc.push(b);
        let done = match self.esc[1] {
            b'[' => self.esc.len() > 2 && (0x40..=0x7e).contains(&b),
            b']' => b == 7 || self.esc.len() > 64,
            // `ESC / Z` är svaret på identifiering; hoppa över hela.
            b'/' | b'(' | b')' => self.esc.len() > 2,
            _ => true,
        };
        if !done && self.esc.len() <= 64 {
            return;
        }
        match self.esc.as_slice() {
            // Vem är du? Vad står markören?
            b"\x1bZ" | b"\x1b[c" => out.reply.extend_from_slice(b"\x1b/Z"),
            b"\x1b[6n" => out.reply.extend_from_slice(b"\x1b[24;80R"),
            _ => {}
        }
        self.esc.clear();
    }

    /// Den påbörjade raden (t.ex. en inloggningsfråga) som inte visats än.
    pub fn partial(&mut self) -> Option<String> {
        let full = printable(&self.line);
        if full.len() <= self.shown {
            return None;
        }
        let rest = full.get(self.shown..).unwrap_or(&full).to_string();
        self.shown = full.len();
        Some(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rader_och_styrkoder() {
        let mut t = Term::default();
        let a = t.push(b"\x1b[1;1H\x1bcMikro\x1b[0mTik 7.16\r\r\nLogin: ");
        assert_eq!(a.lines, ["MikroTik 7.16"]);
        assert_eq!(t.partial().as_deref(), Some("Login:"));
        assert_eq!(t.partial(), None);
        assert!(a.text.ends_with("Login: "));
        // Ekot fortsätter samma rad: bara resten visas.
        let b = t.push(b"admin\r\n");
        assert_eq!(b.lines, [" admin"]);
    }

    #[test]
    fn fragor_far_svar_aven_delade() {
        let mut t = Term::default();
        assert!(t.push(b"a\x1b").reply.is_empty());
        assert_eq!(t.push(b"Z b \x1b[").reply, b"\x1b/Z");
        assert_eq!(t.push(b"6n\n").reply, b"\x1b[24;80R");
    }

    #[test]
    fn omritad_rad() {
        let mut t = Term::default();
        let a = t.push(b"\r[a@r] >      \r[a@r] > ls\r\n");
        assert_eq!(a.lines, ["[a@r] > ls"]);
    }

    #[test]
    fn lang_rad_begransas() {
        let mut t = Term::default();
        t.push(&vec![b'x'; 10_000]);
        assert_eq!(t.partial().unwrap().len(), MAX_LINE);
    }
}
