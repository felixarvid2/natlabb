//! Kommandoradens sida: varifrån lösenorden kommer (frågan i terminalen,
//! `--losenordsfil`) och `natlabb skydda`, `oppna-skydd` och `utan-hemligheter`.
//! Lösenord tas aldrig som argument eller ur miljön.

use std::io::{IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use super::{Password, create_new, file_is_protected, has_secrets, save, without_secrets};
use crate::i18n::{trf, trl};
use crate::model::Topology;

/// Längsta raden med ett lösenord.
const MAX_LINE: usize = 4096;

/// Första raden, utan radslut. Läser en byte i taget, så att resten av stdin
/// finns kvar till den som kommer efter.
fn first_line(mut input: impl Read) -> Result<Password> {
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    while input.read(&mut byte)? == 1 && byte[0] != b'\n' {
        if line.len() >= MAX_LINE {
            bail!("Lösenordet är för långt.");
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let s = std::str::from_utf8(&line).context("lösenordet är inte UTF-8")?;
    Password::new(s)
}

/// Lösenordet ur en fil, eller ur stdin för `-`.
fn from_file(file: &Path) -> Result<Password> {
    if file == Path::new("-") {
        // Förbi std:s buffert, så att bara den första raden tas.
        // SAFETY: fd 0 ägs av processen; `ManuallyDrop` stänger den inte.
        let stdin =
            std::mem::ManuallyDrop::new(unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(0) });
        return first_line(&*stdin);
    }
    let f = std::fs::File::open(file)
        .with_context(|| format!("kunde inte läsa lösenordsfilen {}", file.display()))?;
    first_line(f).with_context(|| format!("kunde inte läsa lösenordsfilen {}", file.display()))
}

/// Slår på ekot igen även om läsningen misslyckas.
struct Echo(i32, libc::termios);

impl Drop for Echo {
    fn drop(&mut self) {
        // SAFETY: termios kommer från tcgetattr på samma fd.
        unsafe { libc::tcsetattr(self.0, libc::TCSAFLUSH, &self.1) };
    }
}

/// Frågar i terminalen utan eko. `None` utan terminal.
fn prompt(question: &str) -> Option<Result<Password>> {
    // Bara när någon sitter vid terminalen: ett skript ska få ett fel, inte vänta.
    if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
        return None;
    }
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    let fd = tty.as_raw_fd();
    // SAFETY: termios fylls i av tcgetattr innan den används.
    let echo = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return None;
        }
        let mut quiet = t;
        quiet.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) != 0 {
            return None;
        }
        Echo(fd, t)
    };
    let _ = write!(tty, "{question} ");
    let _ = tty.flush();
    let r = first_line(&tty);
    drop(echo);
    let _ = writeln!(tty);
    Some(r)
}

/// Gör `Topology::load` i kommandoraden kapabel att öppna skyddade labb.
pub fn install_source(file: Option<PathBuf>) {
    let mut cached: Option<Password> = None;
    super::set_source(move |lab| match &file {
        Some(f) => {
            if cached.is_none() {
                cached = Some(from_file(f)?);
            }
            Ok(cached.clone().context("inget lösenord")?)
        }
        None => {
            let question = trf(format!("Lösenord för {} (visas inte):", lab.display()));
            prompt(&question).unwrap_or_else(|| Err(super::Error::Locked.into()))
        }
    });
}

/// Ett nytt lösenord: ur filen, eller skrivet två gånger i terminalen.
fn new_password(file: Option<&Path>) -> Result<Password> {
    if let Some(f) = file {
        return from_file(f);
    }
    let missing = "Ange det nya lösenordet med --nytt-losenordsfil FIL (eller - för stdin).";
    let first = prompt(&trl("Nytt lösenord (visas inte):")).context(missing)??;
    let again = prompt(&trl("Skriv det nya lösenordet igen:")).context(missing)??;
    if !first.same(&again.0) {
        bail!("Lösenorden är inte lika. Inget ändrades.");
    }
    Ok(first)
}

/// Skriver `t` till `out` (en ny fil), eller på plats i `file`.
fn write(t: &Topology, file: &Path, out: Option<&Path>, pw: Option<&Password>) -> Result<()> {
    match out {
        Some(out) => {
            let text = match pw {
                Some(pw) => super::seal(t.to_json()?.as_bytes(), pw)?,
                None => t.to_json()?,
            };
            create_new(out, text.as_bytes(), pw.is_some() || has_secrets(t))
                .with_context(|| format!("kunde inte skapa {}", out.display()))
        }
        None => save(file, t, pw),
    }
}

/// Bilderna bredvid labbet får samma skydd som labbet.
fn reprotect(file: &Path, old: Option<&Password>, new: Option<&Password>) -> Result<()> {
    for f in crate::snapshot::reprotect(file, old, new)? {
        eprintln!("{}", trf(format!("Obs: en ögonblicksbild ändrades inte: {f}")));
    }
    Ok(())
}

/// `natlabb skydda FIL`: kryptera, eller byt lösenord på en skyddad fil.
/// `password_file` är `--losenordsfil`, `new_file` är `--nytt-losenordsfil`.
pub fn protect(
    file: &Path,
    out: Option<&Path>,
    password_file: Option<&Path>,
    new_file: Option<&Path>,
) -> Result<()> {
    let protected = file_is_protected(file);
    // För en fil utan skydd är --losenordsfil det nya lösenordet.
    let new_file = new_file.or(password_file.filter(|_| !protected));
    let t = Topology::load(file)?;
    let old = super::key_for(file);
    let pw = new_password(new_file)?;
    write(&t, file, out, Some(&pw))?;
    if out.is_none() {
        reprotect(file, old.as_ref(), Some(&pw))?;
    }
    println!(
        "{}",
        trf(format!(
            "{} är skyddad med lösenord. Glömmer du det går filen inte att öppna.",
            out.unwrap_or(file).display()
        ))
    );
    Ok(())
}

/// `natlabb oppna-skydd FIL`: ta bort skyddet.
pub fn unprotect(file: &Path, out: Option<&Path>) -> Result<()> {
    if !file_is_protected(file) {
        bail!("{} är inte skyddad.", file.display());
    }
    let t = Topology::load(file)?;
    let old = super::key_for(file);
    write(&t, file, out, None)?;
    if out.is_none() {
        reprotect(file, old.as_ref(), None)?;
    }
    println!(
        "{}",
        trf(format!(
            "Skyddet är borttaget: {} är nu klartext.",
            out.unwrap_or(file).display()
        ))
    );
    Ok(())
}

/// `natlabb utan-hemligheter FIL -o UT`.
pub fn strip(file: &Path, out: &Path) -> Result<()> {
    let (t, need) = without_secrets(&Topology::load(file)?)?;
    create_new(out, t.to_json()?.as_bytes(), false)
        .with_context(|| format!("kunde inte skapa {}", out.display()))?;
    println!("{}", trf(format!("Sparade {} utan hemligheter.", out.display())));
    if !need.is_empty() {
        println!("{}", trf(format!("Behöver nya lösenord: {}", need.join(", "))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_line_only() {
        let mut input: &[u8] = b"hemligt ord\r\nresten\n";
        assert!(first_line(&mut input).unwrap().same("hemligt ord"));
        assert_eq!(input, b"resten\n");
        assert!(first_line(&b"\n"[..]).is_err());
        assert!(first_line(&vec![b'a'; MAX_LINE + 1][..]).is_err());
    }
}
