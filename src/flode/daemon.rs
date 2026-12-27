//! Det bakgrundsprocesserna i `crate::flode` delar: de öppnar sina uttag och
//! filer som root, går i bakgrunden och blir sedan nobody.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};

/// Sekunder sedan 1970, i millisekunder.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Skapar katalogen.
pub fn create_dir(dir: &str) -> anyhow::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)
        .with_context(|| format!("kunde inte skapa {dir}"))
}

/// En fil som skrivs om på plats av processen. Öppnas före bytet av användare
/// och följer aldrig en länk.
pub fn open(dir: &str, name: &str) -> anyhow::Result<File> {
    let path = Path::new(dir).join(name);
    File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("kunde inte öppna {}", path.display()))
}

pub fn rewrite(f: &File, text: &str) {
    let _ = f.set_len(0).and_then(|()| f.write_all_at(text.as_bytes(), 0));
}

/// Går i bakgrunden: föräldern skriver pid-filen och avslutar, och barnet
/// lämnar root. Utskrifter hamnar i `error.log`.
pub fn background(dir: &str) -> anyhow::Result<()> {
    background_as(dir, &[])
}

/// Som [`background`], men behåller de angivna grupperna efter bytet.
pub fn background_as(dir: &str, groups: &[libc::gid_t]) -> anyhow::Result<()> {
    let log = open(dir, "error.log")?;
    let pid_file = open(dir, "service.pid")?;
    let null = File::options().read(true).write(true).open("/dev/null")?;
    // SAFETY: processen har bara en tråd här, så barnet får fortsätta.
    match unsafe { libc::fork() } {
        -1 => bail!(
            "kunde inte starta i bakgrunden: {}",
            std::io::Error::last_os_error()
        ),
        0 => {}
        child => {
            rewrite(&pid_file, &format!("{child}\n"));
            std::process::exit(0);
        }
    }
    drop(pid_file);
    // SAFETY: bara filbeskrivare och processens egna egenskaper ändras.
    unsafe {
        libc::setsid();
        libc::dup2(null.as_raw_fd(), 0);
        libc::dup2(null.as_raw_fd(), 1);
        libc::dup2(log.as_raw_fd(), 2);
    }
    crate::trafik::agent::drop_privileges_keeping(groups)?;
    // Processen ska leva vidare efter den som startade den.
    // SAFETY: anropet rör inget minne.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, 0) };
    Ok(())
}

/// Byter trådens nätnamnrymd till `/run/netns/<ns>`.
pub fn enter(ns: &str) -> anyhow::Result<()> {
    let f = File::open(format!("/run/netns/{ns}")).with_context(|| format!("namnrymden {ns} saknas"))?;
    // SAFETY: filbeskrivaren är öppen under anropet.
    if unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        bail!("kunde inte gå in i {ns}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Väntar tills något av uttagen har något att läsa.
pub fn wait(fds: &[i32], ms: i32) {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: vektorn lever under anropet och längden stämmer.
    unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
}

/// Ett heltalsval på ett uttag. Fel struntas i.
pub fn socket_option(fd: i32, level: i32, name: i32, value: i32) {
    // SAFETY: `value` lever under anropet och längden stämmer.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
}
