//! UDP-portar i det byggda nätet. UDP ger inget svar av sig självt, så det här mäts:
//!
//! - DNS och NTP får tjänstens egen fråga, och svaret räknas.
//! - Till alla portar skickas ett märkt datagram. En tillfällig nftables-räknare i målets
//!   namnrymd, efter brandväggens kedjor, säger om det kom fram. Räknaren tas alltid bort.
//! - En loggservers fil läses efter märket.
//! - `ss` säger om något lyssnar, och ICMP "port unreachable" att porten är stängd.
//!
//! Går det inte att avgöra blir det "gick inte att prova", aldrig godkänt. Programmet
//! `natlabb udp-prov` skickar högst två datagram till en enda adress och port.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::{Part, Runner};
use crate::model::{ForwardProto, Node, NodeId, ServiceKind, Topology};

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "udp-prov";
/// Början på namnet på den tillfälliga nftables-tabellen.
pub const TABLE_PREFIX: &str = "natlabb_prov_";
const WAIT: Duration = Duration::from_millis(1200);

/// Vad som skickas.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dns,
    Ntp,
    Syslog,
    Data,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Dns => "dns",
            Kind::Ntp => "ntp",
            Kind::Syslog => "syslog",
            Kind::Data => "data",
        }
    }

    fn parse(s: &str) -> Option<Kind> {
        [Kind::Dns, Kind::Ntp, Kind::Syslog, Kind::Data]
            .into_iter()
            .find(|k| k.word() == s)
    }

    /// Var i datagrammet märket står.
    fn mark_at(self) -> usize {
        match self {
            Kind::Dns => 13,
            Kind::Ntp => 40,
            Kind::Syslog => 4,
            Kind::Data => 0,
        }
    }
}

/// Åtta små bokstäver och siffror.
fn mark_ok(m: &str) -> bool {
    m.len() == 8 && m.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Ett märke som ingen annan körning använder samtidigt.
fn new_mark() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let x = t ^ std::process::id().rotate_left(16);
    format!("{:08x}", x.wrapping_add(n.wrapping_mul(0x9e37_79b9)))
}

fn payload(kind: Kind, mark: &str) -> Vec<u8> {
    let m = mark.as_bytes();
    match kind {
        // En fråga om A för MÄRKE.natlabb.invalid. Frågans id är märkets två första tecken.
        Kind::Dns => {
            let mut v = vec![m[0], m[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 8];
            v.extend_from_slice(m);
            v.extend_from_slice(b"\x07natlabb\x07invalid\0\x00\x01\x00\x01");
            v
        }
        // NTP version 4, klient. Svaret upprepar vår sändtid (märket).
        Kind::Ntp => {
            let mut v = vec![0u8; 48];
            v[0] = 0x23;
            v[40..48].copy_from_slice(m);
            v
        }
        Kind::Syslog => format!("<14>{mark} natlabb labbtest").into_bytes(),
        Kind::Data => format!("{mark} natlabb labbtest").into_bytes(),
    }
}

/// Är `reply` svaret på just vår fråga?
fn answers(kind: Kind, mark: &str, reply: &[u8]) -> bool {
    let m = mark.as_bytes();
    match kind {
        Kind::Dns => reply.len() >= 12 && reply[..2] == m[..2] && reply[2] & 0x80 != 0,
        Kind::Ntp => reply.len() >= 48 && &reply[24..32] == m,
        Kind::Syslog | Kind::Data => true,
    }
}

fn target(ip: &str, port: &str) -> Option<SocketAddr> {
    let ip: IpAddr = ip.parse().ok()?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let many = ip.is_multicast() || ip.is_unspecified() || matches!(ip, IpAddr::V4(a) if a.is_broadcast());
    (!many).then(|| SocketAddr::new(ip, port))
}

/// `udp-prov ADRESS PORT dns|ntp|syslog|data MÄRKE`
pub fn args_ok(args: &[String]) -> bool {
    matches!(args, [ip, port, kind, mark]
        if target(ip, port).is_some() && Kind::parse(kind).is_some() && mark_ok(mark))
}

fn network_word(e: &std::io::Error) -> &'static str {
    match e.kind() {
        ErrorKind::ConnectionRefused => "stangd",
        ErrorKind::HostUnreachable | ErrorKind::PermissionDenied => "nekad",
        ErrorKind::NetworkUnreachable => "natet",
        _ => "fel",
    }
}

fn exchange(to: SocketAddr, kind: Kind, mark: &str) -> &'static str {
    let from = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = UdpSocket::bind(from) else {
        return "fel";
    };
    if let Err(e) = socket.connect(to) {
        return network_word(&e);
    }
    let _ = socket.set_read_timeout(Some(WAIT));
    let data = payload(kind, mark);
    let mut buf = [0u8; 1500];
    // Två försök: det första kan försvinna medan grannen slås upp.
    for _ in 0..2 {
        if let Err(e) = socket.send(&data) {
            return network_word(&e);
        }
        match socket.recv(&mut buf) {
            Ok(n) if answers(kind, mark, &buf[..n]) => return "svar",
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return network_word(&e),
        }
    }
    "tyst"
}

/// `natlabb udp-prov`: skriver ett ord om vad som hände.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    if !args_ok(args) {
        anyhow::bail!("udp-prov tar adress, port, slag och märke");
    }
    if let (Some(to), Some(kind)) = (target(&args[0], &args[1]), Kind::parse(&args[2])) {
        println!("{}", exchange(to, kind, &args[3]));
    }
    Ok(())
}

// ---------------------------------------------------------------- mätningen

/// Tjänsten på enheten som ska svara på porten.
fn service(n: &Node, port: u16) -> Option<(usize, ServiceKind)> {
    n.ns.services.iter().enumerate().find_map(|(i, s)| {
        let own = if s.port == 0 { s.kind.port() } else { s.port };
        (own == port).then_some((i, s.kind))
    })
}

/// Vart datagrammet till `to`:`port` hamnar: följer enhetens vidarebefordrade UDP-portar.
fn destination<'a>(t: &'a Topology, to: &str, port: u16) -> Option<(&'a Node, u16)> {
    let find = |to: &str| -> Option<&'a Node> {
        t.nodes.iter().find(|n| n.name == to).or_else(|| {
            let id: Option<NodeId> = crate::pathtrace::resolve_target(t, to).ok().and_then(|r| r.1);
            id.and_then(|id| t.node(id))
        })
    };
    let (mut n, mut port) = (find(to)?, port);
    for _ in 0..3 {
        let Some(f) =
            n.ns.forwards
                .iter()
                .find(|f| f.proto == ForwardProto::Udp && f.external == port)
        else {
            break;
        };
        n = find(f.to.trim())?;
        port = f.port();
    }
    Some((n, port))
}

/// Lyssnar något på UDP-porten på annat än loopback? `None` när det inte går att se.
pub(super) fn listens(n: &Node, udp: bool, port: u16, run: &Runner) -> Option<bool> {
    let ns = n.netns()?;
    let flags = if udp { "-Hlnu" } else { "-Hlnt" };
    let argv = ["ip", "netns", "exec", ns, "ss", flags].map(String::from);
    let o = run(&argv, Duration::from_secs(20));
    let end = format!(":{port}");
    (o.code == Some(0)).then(|| {
        o.stdout.lines().any(|l| {
            l.split_whitespace()
                .nth(3)
                .is_some_and(|a| a.ends_with(&end) && !a.starts_with("127.") && !a.starts_with("[::1]"))
        })
    })
}

/// Räknaren på målets sida. Tas bort när den släpps, även om något går fel på vägen.
struct Counter<'a, 'b> {
    ns: String,
    table: String,
    run: &'a Runner<'b>,
}

impl<'a, 'b> Counter<'a, 'b> {
    fn add(n: &Node, port: u16, kind: Kind, mark: &str, run: &'a Runner<'b>) -> Option<Self> {
        let ns = n.netns()?.to_string();
        let c = Counter {
            ns,
            table: format!("{TABLE_PREFIX}{mark}"),
            run,
        };
        // Efter kärnans UDP-huvud (64 bitar) står datagrammets innehåll.
        let at = 64 + 8 * kind.mark_at();
        let hex: String = mark.bytes().map(|b| format!("{b:02x}")).collect();
        let table = &c.table;
        let script = format!(
            "table inet {table} {{ chain in {{ type filter hook input priority 300; policy accept; \
             udp dport {port} @th,{at},64 0x{hex} counter; }}; }}"
        );
        let o = c.nft(&[&script]);
        (o.code == Some(0)).then_some(c)
    }

    fn nft(&self, words: &[&str]) -> crate::exec::Output {
        let mut argv: Vec<String> = ["ip", "netns", "exec", &self.ns, "nft"]
            .map(String::from)
            .to_vec();
        argv.extend(words.iter().map(|s| s.to_string()));
        (self.run)(&argv, Duration::from_secs(20))
    }

    fn packets(&self) -> Option<u64> {
        let o = self.nft(&["-j", "list", "table", "inet", &self.table]);
        (o.code == Some(0)).then(|| counted(&o.stdout)).flatten()
    }
}

impl Drop for Counter<'_, '_> {
    fn drop(&mut self) {
        self.nft(&[&format!("delete table inet {}", self.table)]);
    }
}

/// Antalet paket i `nft -j list table`.
fn counted(json: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v["nftables"]
        .as_array()?
        .iter()
        .flat_map(|x| x["rule"]["expr"].as_array().into_iter().flatten())
        .find_map(|e| e["counter"]["packets"].as_u64())
}

/// Raden med märket i loggserverns fil.
fn logged(n: &Node, index: usize, mark: &str, run: &Runner) -> bool {
    let file = crate::syslog::log_file(&n.name, index);
    let argv = ["tail", "-n", "200", &file].map(String::from);
    for _ in 0..4 {
        let o = run(&argv, Duration::from_secs(10));
        if o.stdout.contains(mark) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// Provar UDP-porten `port` från `fran` (en enhet med namnrymd) mot `ip`.
pub(super) fn probe(
    t: &Topology,
    fran: &str,
    till: &str,
    ip: &str,
    port: u16,
    ska: bool,
    run: &Runner,
) -> Part {
    let Some(ns) = t.nodes.iter().find(|n| n.name == fran).and_then(Node::netns) else {
        return Part::unknown(format!("{fran} har ingen egen namnrymd att prova från."));
    };
    let dest = destination(t, till, port);
    let (name, listening, found) = match dest {
        Some((n, p)) => (n.name.as_str(), listens(n, true, p, run), service(n, p)),
        None => (till, None, None),
    };
    let dport = dest.map_or(port, |d| d.1);
    if !ska && listening != Some(true) {
        return Part::unknown(if listening == Some(false) {
            format!(
                "Inget lyssnar på UDP-port {dport} på {name}: tjänsten kör inte, så tystnaden säger inget om vad som spärras."
            )
        } else {
            format!("Det går inte att se om något lyssnar på UDP-port {dport} på {name}.")
        });
    }
    let kind = match found.map(|f| f.1) {
        Some(ServiceKind::Dns) => Kind::Dns,
        Some(ServiceKind::Ntp) => Kind::Ntp,
        Some(ServiceKind::Syslog | ServiceKind::Siem) => Kind::Syslog,
        _ => Kind::Data,
    };
    let mark = new_mark();
    let counter = dest.and_then(|(n, p)| Counter::add(n, p, kind, &mark, run));
    let argv = [
        "ip",
        "netns",
        "exec",
        ns,
        &crate::rstpd::exe(),
        COMMAND,
        ip,
        &port.to_string(),
        kind.word(),
        &mark,
    ]
    .map(String::from);
    let o = run(&argv, Duration::from_secs(20));
    let word = o.stdout.trim();
    if o.code != Some(0) || !matches!(word, "svar" | "tyst" | "stangd" | "nekad" | "natet") {
        return Part::unknown(format!("Det gick inte att skicka från {fran}."));
    }
    let packets = counter.as_ref().and_then(Counter::packets);
    drop(counter);
    let line = match (dest, found) {
        (Some((n, _)), Some((i, ServiceKind::Syslog))) if packets.is_some_and(|p| p > 0) => {
            logged(n, i, &mark, run)
        }
        _ => false,
    };
    let what = match kind {
        Kind::Dns => "DNS-frågan",
        Kind::Ntp => "NTP-frågan",
        Kind::Syslog => "syslograden",
        Kind::Data => "ett märkt datagram",
    };
    let arrived = word == "svar" || line || packets.is_some_and(|p| p > 0);
    let spot = format!("{ip} UDP-port {port}");
    if !ska {
        return if arrived {
            Part::fail(format!(
                "Mätt: {what} från {fran} kom fram till {spot} på {name}."
            ))
        } else if packets == Some(0) {
            Part::note(format!(
                "Mätt: blockerad. En tjänst lyssnar på {name}, men {what} från {fran} kom aldrig fram till {spot}."
            ))
        } else {
            Part::unknown(format!("Det gick inte att se om {what} kom fram till {name}."))
        };
    }
    if word == "svar" {
        return Part::note(format!("Mätt: {what} från {fran} fick svar från {spot}."));
    }
    if listening == Some(false) {
        return Part::fail(format!("Mätt: inget lyssnar på UDP-port {dport} på {name}."));
    }
    let asks = matches!(kind, Kind::Dns | Kind::Ntp);
    match packets {
        Some(0) if word == "stangd" => Part::fail(format!(
            "Mätt: {spot} avvisade {what} (ICMP port unreachable) innan det kom fram."
        )),
        Some(0) => Part::fail(format!(
            "Mätt: {what} från {fran} kom aldrig fram till {spot} på {name}."
        )),
        Some(_) if asks => Part::fail(format!(
            "Mätt: {what} kom fram till {name}, men inget svar kom tillbaka till {fran}."
        )),
        Some(_) if listening == Some(true) && line => Part::note(format!(
            "Mätt: syslograden från {fran} kom fram och står i loggen på {name}."
        )),
        Some(_) if listening == Some(true) => Part::note(format!(
            "Mätt: {what} från {fran} kom fram till {name}, förbi brandväggen, och en tjänst lyssnar på porten. Något svar från tjänsten mäts inte."
        )),
        _ if word == "stangd" => {
            Part::fail(format!("Mätt: porten {spot} är stängd (ICMP port unreachable)."))
        }
        _ => Part::unknown(format!(
            "Inget svar kom från {spot}, och det går inte att se om datagrammet kom fram."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Vec<String> {
        s.split(' ').map(String::from).collect()
    }

    #[test]
    fn bara_en_adress_en_port_och_kanda_ord() {
        assert!(args_ok(&a("10.0.0.1 53 dns 0123abcd")));
        assert!(args_ok(&a("2001:db8::1 123 ntp 0123abcd")));
        for bad in [
            "10.0.0.1 0 dns 0123abcd",
            "10.0.0.1 53 tcp 0123abcd",
            "255.255.255.255 53 data 0123abcd",
            "224.0.0.1 53 data 0123abcd",
            "0.0.0.0 53 data 0123abcd",
            "namn 53 data 0123abcd",
            "10.0.0.1 53 data 0123ABCD",
            "10.0.0.1 53 data 0123",
            "10.0.0.1 53 data 0123abcd extra",
            "10.0.0.1 53-60 data 0123abcd",
        ] {
            assert!(!args_ok(&a(bad)), "{bad}");
        }
    }

    #[test]
    fn market_star_dar_raknaren_letar() {
        for k in [Kind::Dns, Kind::Ntp, Kind::Syslog, Kind::Data] {
            let p = payload(k, "0123abcd");
            assert_eq!(&p[k.mark_at()..k.mark_at() + 8], b"0123abcd", "{k:?}");
        }
        let mut reply = vec![b'0', b'1', 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(answers(Kind::Dns, "0123abcd", &reply));
        reply[0] = b'9';
        assert!(!answers(Kind::Dns, "0123abcd", &reply));
        let mut ntp = vec![0u8; 48];
        assert!(!answers(Kind::Ntp, "0123abcd", &ntp));
        ntp[24..32].copy_from_slice(b"0123abcd");
        assert!(answers(Kind::Ntp, "0123abcd", &ntp));
        assert_ne!(new_mark(), new_mark());
        assert!(mark_ok(&new_mark()));
    }

    #[test]
    fn raknaren_lases_ur_nft() {
        let json = r#"{"nftables":[{"table":{}},{"rule":{"expr":[{"match":{}},{"counter":{"packets":2,"bytes":60}}]}}]}"#;
        assert_eq!(counted(json), Some(2));
        assert_eq!(counted("{}"), None);
    }
}
