//! `natlabb gastportal`: programmet i routerns namnrymd.
//!
//! `server` startar som root, läser inställningarna, öppnar en lyssnande
//! uttag per gästgränssnitt (bundet till gränssnittet) och delar sig i två:
//!
//! - **Barnet** lämnar root (nobody, inga capabilities, `no_new_privs`) och
//!   läser HTTP, se `super::web`.
//! - **Föräldern** har kvar root men gör bara en sak: lägger till och tar bort
//!   (IP, MAC) med livstid i portalens mängd. MAC-adressen läser den ur kärnans
//!   granntabell, aldrig från barnet, och livstiden ur inställningarna.
//!
//! De pratar med rader genom ett socketpar:
//!
//! ```text
//! in NR ADRESS    ok SEKUNDER MAC | fullt | okand | fel
//! ut NR ADRESS    ok MAC          | fel
//! who NR ADRESS   ja SEKUNDER MAC | nej
//! ```
//!
//! `NR` är portalens plats i inställningarna.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{Config, PORT, TABLE, set_name};

/// Längsta rad mellan processerna.
const LINE_MAX: u64 = 128;
const NOBODY: libc::uid_t = 65534;

/// Ett element i mängden med de inloggade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    pub ip: Ipv4Addr,
    pub mac: String,
    /// Sekunder kvar.
    pub left: u64,
}

/// En inloggad gäst, så som listan visar den.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Guest {
    pub iface: String,
    pub ip: String,
    pub mac: String,
    pub method: String,
    #[serde(default)]
    pub user: String,
    /// Sekunder kvar.
    pub left: u64,
}

pub fn main(args: &[String]) -> anyhow::Result<()> {
    ensure!(super::args_ok(args), "ogiltiga argument till gastportal");
    match args {
        [op, dir] if op == "server" => serve(dir),
        [op, dir] if op == "visa" => {
            println!("{}", serde_json::to_string(&guests(dir)?)?);
            Ok(())
        }
        [op, dir, iface, ip] if op == "koppla" => disconnect(dir, iface, ip.parse()?),
        _ => bail!("ogiltiga argument till gastportal"),
    }
}

fn read_config(dir: &str) -> anyhow::Result<Config> {
    let text = std::fs::read_to_string(format!("{dir}/config.json")).context("config.json")?;
    serde_json::from_str(&text).context("ogiltiga inställningar")
}

/// Datum och klockslag enligt datorns tidszon.
pub fn local_time(epoch: u64) -> (String, String) {
    let t = epoch as libc::time_t;
    // SAFETY: `tm` fylls i av `localtime_r`; nollor är ett giltigt värde.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    };
    (
        format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday),
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec),
    )
}

pub fn now() -> u64 {
    std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .map_or(0, |d| d.as_secs())
}

/// En rad i portalens logg (stderr hamnar i `portal.log`).
pub fn note(text: &str) {
    let (d, t) = local_time(now());
    eprintln!("{d} {t} {text}");
}

/// Ett lyssnande uttag som bara tar emot från gränssnittet `iface`.
fn listener(iface: &str) -> anyhow::Result<TcpListener> {
    // SAFETY: uttaget skapas här och ägs sedan av `TcpListener`; pekarna till
    // `setsockopt` och `bind` pekar på lokala värden med rätt längd.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        ensure!(fd >= 0, "uttaget: {}", std::io::Error::last_os_error());
        let l = TcpListener::from_raw_fd(fd);
        let one: libc::c_int = 1;
        let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        ensure!(
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const one).cast(),
                size
            ) == 0
                && libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    iface.as_ptr().cast(),
                    iface.len() as libc::socklen_t
                ) == 0,
            "{iface}: {}",
            std::io::Error::last_os_error()
        );
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = PORT.to_be();
        ensure!(
            libc::bind(
                fd,
                (&raw const a).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            ) == 0
                && libc::listen(fd, 64) == 0,
            "port {PORT} på {iface}: {}",
            std::io::Error::last_os_error()
        );
        Ok(l)
    }
}

/// Lämnar root för gott: inga grupper, inga capabilities, `no_new_privs`, och
/// processen dör med sin förälder.
fn drop_privileges() -> anyhow::Result<()> {
    // SAFETY: anropen rör inget minne utöver den tomma grupplistan.
    unsafe {
        for cap in 0..64 {
            libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
            || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
            || libc::geteuid() == 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            // Sätts efter bytet av användare, som annars nollställer den.
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
        {
            bail!("kunde inte lämna root: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Webbprocessens pid, för [`stop_both`].
static WEB: AtomicI32 = AtomicI32::new(0);

/// SIGTERM till föräldern: stoppa webbprocessen och vänta in den. Den som
/// stoppar portalen väntar bara på föräldern, och porten ska vara ledig då.
extern "C" fn stop_both(_: libc::c_int) {
    // SAFETY: bara anrop som är tillåtna i en signalhanterare.
    unsafe {
        let web = WEB.load(Ordering::SeqCst);
        if web > 0 {
            libc::kill(web, libc::SIGKILL);
            libc::waitpid(web, std::ptr::null_mut(), 0);
        }
        libc::_exit(0);
    }
}

fn serve(dir: &str) -> anyhow::Result<()> {
    let cfg = read_config(dir)?;
    let listeners = cfg
        .portals
        .iter()
        .map(|p| listener(&p.iface))
        .collect::<anyhow::Result<Vec<_>>>()?;
    // Öppnas medan vi är root; barnet lägger bara till rader.
    let state = OpenOptions::new()
        .read(true)
        .append(true)
        .open(format!("{dir}/state"))
        .context("state")?;
    let (parent, child) = UnixStream::pair()?;
    // SAFETY: processen har bara en tråd här, så barnet får ett helt läge.
    match unsafe { libc::fork() } {
        -1 => bail!("fork: {}", std::io::Error::last_os_error()),
        0 => {
            drop(parent);
            drop_privileges()?;
            super::web::serve(cfg, listeners, state, child)
        }
        web => {
            WEB.store(web, Ordering::SeqCst);
            // SAFETY: hanteraren har rätt form och gör bara tillåtna anrop.
            unsafe {
                libc::signal(
                    libc::SIGTERM,
                    stop_both as extern "C" fn(libc::c_int) as libc::sighandler_t,
                )
            };
            drop(child);
            drop(listeners);
            drop(state);
            helper(&cfg, parent)
        }
    }
}

/// Förälderns slinga. Slutar när barnet är borta.
fn helper(cfg: &Config, sock: UnixStream) -> anyhow::Result<()> {
    let mut out = sock.try_clone()?;
    let mut input = BufReader::new(sock);
    loop {
        let mut line = String::new();
        let n = (&mut input).take(LINE_MAX).read_line(&mut line)?;
        ensure!(n > 0 && line.ends_with('\n'), "webbprocessen har slutat");
        let line = line.trim_end();
        if line == "redo" {
            println!("redo {}", std::process::id());
            continue;
        }
        let reply = answer(cfg, line);
        writeln!(out, "{reply}")?;
    }
}

/// Tolkar en rad från barnet: ordet, portalens nummer och adressen.
pub fn parse_request(cfg: &Config, line: &str) -> Option<(&'static str, usize, Ipv4Addr)> {
    let mut w = line.split(' ');
    let op = match w.next()? {
        "in" => "in",
        "ut" => "ut",
        "who" => "who",
        _ => return None,
    };
    let idx: usize = w.next()?.parse().ok().filter(|i| *i < cfg.portals.len())?;
    let ip: Ipv4Addr = w.next()?.parse().ok()?;
    w.next().is_none().then_some((op, idx, ip))
}

fn answer(cfg: &Config, line: &str) -> String {
    let Some((op, idx, ip)) = parse_request(cfg, line) else {
        return "fel".into();
    };
    let p = &cfg.portals[idx];
    let run = || -> anyhow::Result<String> {
        let elements = list(&p.iface)?;
        let mac = std::fs::read_to_string("/proc/net/arp")
            .ok()
            .and_then(|a| mac_of(&a, &p.iface, ip));
        Ok(match op {
            "who" => elements
                .iter()
                .find(|e| e.ip == ip && Some(&e.mac) == mac.as_ref())
                .map_or("nej".into(), |e| format!("ja {} {}", e.left, e.mac)),
            "ut" => {
                let gone: Vec<&Element> = elements.iter().filter(|e| e.ip == ip).collect();
                remove(&p.iface, &gone)?;
                format!("ok {}", mac.unwrap_or_default())
            }
            _ => {
                let Some(mac) = mac else {
                    return Ok("okand".into());
                };
                let max = p.max_guests as usize;
                if max > 0 && !elements.iter().any(|e| e.ip == ip) && elements.len() >= max {
                    return Ok("fullt".into());
                }
                // En adress hör till en dator i taget, annars räknas samma gäst
                // flera gånger i mängden men en gång mot taket.
                let old: Vec<&Element> = elements.iter().filter(|e| e.ip == ip && e.mac != mac).collect();
                remove(&p.iface, &old)?;
                let secs = u64::from(p.minutes()) * 60;
                nft(&add_script(&p.iface, ip, &mac, secs))?;
                format!("ok {secs} {mac}")
            }
        })
    };
    run().unwrap_or_else(|e| {
        note(&format!("fel i portalen: {e:#}"));
        "fel".into()
    })
}

/// MAC-adressen till `ip` på `iface`, ur `/proc/net/arp`.
pub fn mac_of(arp: &str, iface: &str, ip: Ipv4Addr) -> Option<String> {
    arp.lines().skip(1).find_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let [a, _, flags, mac, _, dev] = w[..] else {
            return None;
        };
        let complete = u32::from_str_radix(flags.trim_start_matches("0x"), 16).is_ok_and(|f| f & 2 != 0);
        (complete && dev == iface && a.parse() == Ok(ip) && mac_ok(mac)).then(|| mac.to_ascii_lowercase())
    })
}

pub fn mac_ok(m: &str) -> bool {
    m.len() == 17
        && m.split(':').count() == 6
        && m.split(':')
            .all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Skriptet som släpper in (ip, mac) i `secs` sekunder. Ett element som redan
/// finns får annars inte ny livstid, så det tas bort först.
pub fn add_script(iface: &str, ip: Ipv4Addr, mac: &str, secs: u64) -> String {
    let set = format!("inet {TABLE} {}", set_name(iface));
    let key = format!("{ip} . {mac}");
    format!(
        "add element {set} {{ {key} }}\ndelete element {set} {{ {key} }}\nadd element {set} {{ {key} timeout {secs}s }}\n"
    )
}

fn remove(iface: &str, gone: &[&Element]) -> anyhow::Result<()> {
    if gone.is_empty() {
        return Ok(());
    }
    let script: String = gone
        .iter()
        .map(|e| {
            format!(
                "delete element inet {TABLE} {} {{ {} . {} }}\n",
                set_name(iface),
                e.ip,
                e.mac
            )
        })
        .collect();
    nft(&script)
}

fn nft(script: &str) -> anyhow::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("nft")?;
    child
        .stdin
        .take()
        .context("nft stdin")?
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "nft: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

fn list(iface: &str) -> anyhow::Result<Vec<Element>> {
    let out = Command::new("nft")
        .args(["-j", "list", "set", "inet", TABLE, &set_name(iface)])
        .output()
        .context("nft")?;
    ensure!(
        out.status.success(),
        "nft: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(parse_set(&String::from_utf8_lossy(&out.stdout)))
}

/// Elementen i `nft -j list set`.
pub fn parse_set(json: &str) -> Vec<Element> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let elements = v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["set"]["elem"].as_array())
        .flatten();
    elements
        .filter_map(|e| {
            let e = &e["elem"];
            let c = e["val"]["concat"].as_array()?;
            Some(Element {
                ip: c.first()?.as_str()?.parse().ok()?,
                mac: c.get(1)?.as_str().filter(|m| mac_ok(m))?.to_ascii_lowercase(),
                left: e["expires"].as_u64().or_else(|| e["timeout"].as_u64())?,
            })
        })
        .collect()
}

/// Sätt och användare per (gränssnitt, adress, MAC), ur `state`.
pub fn sessions(state: &str) -> HashMap<(String, String, String), (String, String)> {
    state
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split('\t').collect();
            match w[..] {
                ["s", iface, ip, mac, method, user] => Some((
                    (iface.to_string(), ip.to_string(), mac.to_string()),
                    (method.to_string(), user.to_string()),
                )),
                _ => None,
            }
        })
        .collect()
}

/// De inloggade på alla portaler.
fn guests(dir: &str) -> anyhow::Result<Vec<Guest>> {
    let cfg = read_config(dir)?;
    let known = sessions(&std::fs::read_to_string(format!("{dir}/state")).unwrap_or_default());
    let mut out = Vec::new();
    for p in &cfg.portals {
        for e in list(&p.iface)? {
            let key = (p.iface.clone(), e.ip.to_string(), e.mac.clone());
            let (method, user) = known.get(&key).cloned().unwrap_or_default();
            out.push(Guest {
                iface: key.0,
                ip: key.1,
                mac: key.2,
                method,
                user,
                left: e.left,
            });
        }
    }
    Ok(out)
}

fn disconnect(dir: &str, iface: &str, ip: Ipv4Addr) -> anyhow::Result<()> {
    let elements = list(iface)?;
    let gone: Vec<&Element> = elements.iter().filter(|e| e.ip == ip).collect();
    ensure!(!gone.is_empty(), "{ip} är inte inloggad på {iface}");
    remove(iface, &gone)?;
    let mut log = OpenOptions::new()
        .append(true)
        .open(format!("{dir}/portal.log"))?;
    let (d, t) = local_time(now());
    for e in gone {
        writeln!(
            log,
            "{d} {t} frånkopplad ip={ip} mac={} port={iface} av=administratör",
            e.mac
        )?;
    }
    Ok(())
}
