//! DHCP i labben: server, relä och klient.
//!
//! - **Server:** `NsConfig::dhcp_servers` byggs som en `dnsmasq` per nod i
//!   nodens namnrymd (alla pooler i samma process, en `--dhcp-range` per
//!   gränssnitt), med `--port=0` (ingen DNS), egen lånefil, pid-fil och logg
//!   (`--log-dhcp`) under `RUN_DIR`. Den startas i bakgrunden när nätet byggs och
//!   stoppas när det rivs (`pkill -F <pidfil>`).
//! - **IPv6:** `NsConfig::ra` byggs som en egen `dnsmasq` som skickar router
//!   advertisements (SLAAC) och vid behov delar ut adresser med DHCPv6.
//!   Gränssnitt med `Iface::auto6` tar emot dem: SLAAC i kärnan, DHCPv6 med
//!   `dhclient -6`.
//! - **Relä:** `NsConfig::dhcp_relay` byggs som en egen `dnsmasq --dhcp-relay`.
//! - **Klient:** ett gränssnitt med `Iface::dhcp` får en DHCP-klient i
//!   namnrymden (`dhclient`, annars `udhcpc` eller `dhcpcd`, se `client_argv`).
//!
//! Lånen och DORA-stegen (Discover, Offer, Request, Ack) läses ur dnsmasqs
//! lånefil och logg med `parse_leases` och `parse_log`, så att GUI:t kan visa
//! aktiva lån och processen steg för steg.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};

use crate::deps;
use crate::model::{DhcpServer, Node, RaServer};

/// Lånetid om `DhcpServer::lease_secs` är 0.
pub const DEFAULT_LEASE: u32 = 3600;
/// Mapp (som root) för pid-filer, lånefiler och loggar.
pub const RUN_DIR: &str = "/run/natlabb/dhcp";
/// Mappen ovanför `RUN_DIR`, som tas bort när den blir tom.
pub const RUN_PARENT: &str = "/run/natlabb";

/// Vilken DHCP-klient som finns på datorn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    Dhclient,
    Udhcpc,
    Dhcpcd,
}

/// Den DHCP-klient som finns installerad, i den ordningen, eller `None`.
pub fn installed_client() -> Option<Client> {
    [
        (Client::Dhclient, "dhclient"),
        (Client::Udhcpc, "udhcpc"),
        (Client::Dhcpcd, "dhcpcd"),
    ]
    .into_iter()
    .find(|(_, cmd)| deps::find_in_path(cmd).is_some())
    .map(|(c, _)| c)
}

/// Skriptet klienterna kör när de fått (eller tappat) ett lån. Det sätter
/// bara adress och standardrutt i klientens egen namnrymd och rör aldrig
/// `/etc/resolv.conf` (som är gemensam för hela datorn, till skillnad från
/// nätverksnamnrymderna).
pub const CLIENT_SCRIPT: &str = r#"#!/bin/sh
# Nätlabb: DHCP-klientens skript (dhclient, udhcpc och dhcpcd). Sätter adress
# och rutt i namnrymden, men skriver aldrig /etc/resolv.conf.
ifc="${interface:-$IFACE}"
reason="${reason:-$1}"
addr="${new_ip_address:-$ip}"
mask="${new_subnet_cidr:-${new_subnet_mask:-${subnet:-255.255.255.0}}}"
routers="${new_routers:-$router}"
case "$reason" in
  BOUND|REBOOT|bound)
    ip -4 addr flush dev "$ifc" 2>/dev/null
    ip addr add "$addr/$mask" dev "$ifc"
    ip link set "$ifc" up
    for r in $routers; do
      ip route replace default via "$r" dev "$ifc" proto dhcp
      break
    done
    ;;
  RENEW|REBIND|renew)
    ip addr replace "$addr/$mask" dev "$ifc"
    ;;
  EXPIRE|FAIL|RELEASE|STOP|deconfig)
    ip -4 addr flush dev "$ifc" 2>/dev/null
    ;;
esac
exit 0
"#;

/// Där `CLIENT_SCRIPT` läggs av planen.
pub fn client_script_path() -> String {
    format!("{RUN_DIR}/client-script.sh")
}

/// argv som skapar katalogen och skriver klientskriptet (körs en gång, som root).
pub fn setup_argv() -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        format!(
            "mkdir -p {RUN_DIR} && cat > {path} <<'NATLABB_EOF'\n{CLIENT_SCRIPT}NATLABB_EOF\nchmod 755 {path}",
            path = client_script_path()
        ),
    ]
}

/// Sökvägar för nodens dnsmasq: (pid-fil, lånefil, logg).
pub fn server_paths(node: &str) -> (String, String, String) {
    (
        format!("{RUN_DIR}/{node}.pid"),
        format!("{RUN_DIR}/{node}.leases"),
        format!("{RUN_DIR}/{node}.log"),
    )
}

/// Sökvägar för nodens DHCP-relä: (pid-fil, logg).
pub fn relay_paths(node: &str) -> (String, String) {
    (
        format!("{RUN_DIR}/{node}.relay.pid"),
        format!("{RUN_DIR}/{node}.relay.log"),
    )
}

/// Sökvägar för en DHCP-klient på `iface` i `node`: (pid-fil, lånefil/logg).
pub fn client_paths(node: &str, iface: &str) -> (String, String) {
    (
        format!("{RUN_DIR}/{node}.{iface}.client.pid"),
        format!("{RUN_DIR}/{node}.{iface}.client.leases"),
    )
}

/// Nätmask (`255.255.255.0`) för ett prefix.
pub fn netmask(prefix: u8) -> String {
    let p = prefix.min(32) as u32;
    let m = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    Ipv4Addr::from(m).to_string()
}

/// Delar `192.168.10.1/24` i adress och prefix.
pub fn split_cidr(a: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, p) = a.trim().split_once('/')?;
    let p: u8 = p.parse().ok()?;
    (p <= 32).then_some(())?;
    Some((ip.trim().parse().ok()?, p))
}

/// Ligger `ip` i nätet som `cidr` (t.ex. `192.168.10.1/24`) anger?
pub fn ip_in_subnet(ip: &str, cidr: &str) -> bool {
    let (Ok(ip), Some((net, p))) = (ip.trim().parse::<Ipv4Addr>(), split_cidr(cidr)) else {
        return false;
    };
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
    u32::from(ip) & mask == u32::from(net) & mask
}

fn lease_of(s: &DhcpServer) -> u32 {
    if s.lease_secs == 0 {
        DEFAULT_LEASE
    } else {
        s.lease_secs
    }
}

/// argv (körs som root, utan `ip netns exec`, som läggs till av planen) som
/// startar nodens DHCP-servrar i bakgrunden. `None` om noden inte har några.
/// Nätmasken lämnas åt dnsmasq, som läser den från gränssnittets adress.
pub fn server_argv(node: &Node) -> Option<Vec<String>> {
    server_argv_with(node, &|_| None, None)
}

/// Som `server_argv`, men `mask_of(server)` ger nätmasken för poolen och
/// `fallback_dns` är labbets DNS-server. Den behövs för en pool som ligger i
/// ett annat nät än gränssnittet (DHCP via relä), där dnsmasq inte kan läsa
/// nätmasken från gränssnittet. `fallback_dns` används när serverns egen
/// DNS-lista är tom, så att klienterna ändå får labbets DNS-server (option 6).
pub fn server_argv_with(
    node: &Node,
    mask_of: &dyn Fn(&DhcpServer) -> Option<String>,
    fallback_dns: Option<&str>,
) -> Option<Vec<String>> {
    let servers = &node.ns.dhcp_servers;
    if servers.is_empty() {
        return None;
    }
    let (pid, leases, log) = server_paths(&node.name);
    let mut a: Vec<String> = [
        "dnsmasq",
        "--port=0",
        "--bind-interfaces",
        "--except-interface=lo",
        "--conf-file=/dev/null",
        "--no-hosts",
        "--no-resolv",
        "--dhcp-authoritative",
        "--log-dhcp",
        "--user=root",
        "--group=root",
    ]
    .map(String::from)
    .to_vec();
    a.push(format!("--pid-file={pid}"));
    a.push(format!("--dhcp-leasefile={leases}"));
    a.push(format!("--log-facility={log}"));
    let mut seen: Vec<&str> = Vec::new();
    for s in servers {
        if !seen.contains(&s.iface.as_str()) {
            seen.push(&s.iface);
            a.push(format!("--interface={}", s.iface));
        }
    }
    for (i, s) in servers.iter().enumerate() {
        let tag = format!("n{i}");
        let mut range = format!(
            "--dhcp-range=set:{tag},{},{}",
            s.pool_start.trim(),
            s.pool_end.trim()
        );
        if let Some(m) = mask_of(s) {
            range.push(',');
            range.push_str(&m);
        }
        range.push_str(&format!(",{}s", lease_of(s)));
        a.push(range);
        // Alternativ utan värde tar bort dnsmasqs egna förval (den själv som gateway och DNS).
        let gw = s.gateway.trim();
        a.push(if gw.is_empty() {
            format!("--dhcp-option=tag:{tag},3")
        } else {
            format!("--dhcp-option=tag:{tag},3,{gw}")
        });
        let mut dns: Vec<&str> = s.dns.iter().map(|d| d.trim()).filter(|d| !d.is_empty()).collect();
        if dns.is_empty()
            && let Some(d) = fallback_dns.map(str::trim).filter(|d| !d.is_empty())
        {
            dns.push(d);
        }
        a.push(if dns.is_empty() {
            format!("--dhcp-option=tag:{tag},6")
        } else {
            format!("--dhcp-option=tag:{tag},6,{}", dns.join(","))
        });
    }
    Some(a)
}

/// argv för nodens DHCP-relä, eller `None`. Utan veta gränssnittens adresser
/// används `0.0.0.0` som lokal adress; planen använder `relay_argv_with`.
pub fn relay_argv(node: &Node) -> Option<Vec<String>> {
    relay_argv_with(node, &|_| None)
}

/// Som `relay_argv`, men `addr_of(gränssnitt)` ger gränssnittets IPv4-adress
/// (utan prefix), som reläet skriver som `giaddr` i det vidarebefordrade paketet.
pub fn relay_argv_with(node: &Node, addr_of: &dyn Fn(&str) -> Option<String>) -> Option<Vec<String>> {
    let r = node.ns.dhcp_relay.as_ref()?;
    if r.ifaces.is_empty() || r.server.trim().is_empty() {
        return None;
    }
    let (pid, log) = relay_paths(&node.name);
    let mut a: Vec<String> = [
        "dnsmasq",
        "--port=0",
        // Reläet måste höra svaren från servern på det gränssnitt de kommer in på,
        // så det lyssnar överallt utom där en DHCP-server i samma namnrymd redan
        // ligger på port 67.
        "--bind-interfaces",
        "--except-interface=lo",
        "--conf-file=/dev/null",
        "--no-hosts",
        "--no-resolv",
        "--log-dhcp",
        "--user=root",
        "--group=root",
    ]
    .map(String::from)
    .to_vec();
    a.push(format!("--pid-file={pid}"));
    a.push(format!("--log-facility={log}"));
    for srv in &node.ns.dhcp_servers {
        a.push(format!("--except-interface={}", srv.iface));
    }
    for i in &r.ifaces {
        let local = addr_of(i).unwrap_or_else(|| "0.0.0.0".into());
        // Utan gränssnittsnamn sist: med det ignorerar dnsmasq serverns svar.
        a.push(format!("--dhcp-relay={local},{}", r.server.trim()));
    }
    Some(a)
}

/// argv som startar en DHCP-klient på `iface` (i bakgrunden, med pid-fil).
pub fn client_argv(client: Client, node: &str, iface: &str) -> Vec<String> {
    let (pid, leases) = client_paths(node, iface);
    let script = client_script_path();
    let v: Vec<&str> = match client {
        Client::Dhclient => vec![
            "dhclient",
            "-4",
            "-nw",
            "-pf",
            &pid,
            "-lf",
            &leases,
            "-cf",
            "/dev/null",
            "-sf",
            &script,
            iface,
        ],
        Client::Udhcpc => vec!["udhcpc", "-b", "-p", &pid, "-i", iface, "-s", &script],
        // dhcpcd saknar flagga för pid-fil (en enda `/run/dhcpcd/pid`), så pid:en kopieras.
        Client::Dhcpcd => {
            return vec![
                "sh".into(),
                "-c".into(),
                format!("dhcpcd -4 -b -c {script} -f /dev/null {iface} && cp /run/dhcpcd/pid {pid}"),
            ];
        }
    };
    v.into_iter().map(String::from).collect()
}

// ------------------------------------------------------------------ IPv6

/// Sökvägar för nodens dnsmasq för IPv6: (pid-fil, lånefil, logg).
pub fn ra_paths(node: &str) -> (String, String, String) {
    (
        format!("{RUN_DIR}/{node}.ra.pid"),
        format!("{RUN_DIR}/{node}.ra.leases"),
        format!("{RUN_DIR}/{node}.ra.log"),
    )
}

/// Sökvägar för en DHCPv6-klient på `iface` i `node`: (pid-fil, lånefil).
pub fn client6_paths(node: &str, iface: &str) -> (String, String) {
    (
        format!("{RUN_DIR}/{node}.{iface}.client6.pid"),
        format!("{RUN_DIR}/{node}.{iface}.client6.leases"),
    )
}

/// `fd00:10::1/64` i adress och prefix, bara IPv6.
pub fn split_cidr6(a: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, p) = a.trim().split_once('/')?;
    let p: u8 = p.parse().ok()?;
    (p <= 128).then_some(())?;
    Some((ip.trim().parse().ok()?, p))
}

/// Nätadressen för `ip` med prefixlängden `p`.
pub fn prefix6(ip: Ipv6Addr, p: u8) -> Ipv6Addr {
    let p = u32::from(p.min(128));
    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// argv för nodens router advertisements och DHCPv6, eller `None`.
/// `addr_of(gränssnitt)` ger gränssnittets globala IPv6-adress med prefix;
/// gränssnitt utan ett /64 hoppas över.
pub fn ra_argv_with(node: &Node, addr_of: &dyn Fn(&str) -> Option<String>) -> Option<Vec<String>> {
    let (pid, leases, log) = ra_paths(&node.name);
    let mut a: Vec<String> = [
        "dnsmasq",
        "--port=0",
        "--bind-interfaces",
        "--except-interface=lo",
        "--conf-file=/dev/null",
        "--no-hosts",
        "--no-resolv",
        "--dhcp-authoritative",
        "--log-dhcp",
        "--enable-ra",
        "--user=root",
        "--group=root",
    ]
    .map(String::from)
    .to_vec();
    a.push(format!("--pid-file={pid}"));
    a.push(format!("--dhcp-leasefile={leases}"));
    a.push(format!("--log-facility={log}"));
    let mut ranges = 0;
    for (i, s) in node.ns.ra.iter().enumerate() {
        let Some((ip, p)) = addr_of(&s.iface).and_then(|c| split_cidr6(&c)) else {
            continue;
        };
        if p != 64 {
            continue;
        }
        let tag = format!("r{i}");
        let span = if s.dhcp6 {
            let (Ok(a), Ok(b)) = (
                s.pool_start.trim().parse::<Ipv6Addr>(),
                s.pool_end.trim().parse::<Ipv6Addr>(),
            ) else {
                continue;
            };
            format!("{a},{b}")
        } else {
            format!("{},ra-only", prefix6(ip, p))
        };
        a.push(format!("--interface={}", s.iface));
        a.push(format!("--dhcp-range=set:{tag},{span},64,{}s", ra_lease(s)));
        let dns: Vec<String> = s
            .dns
            .iter()
            .filter_map(|d| d.trim().parse::<Ipv6Addr>().ok())
            .map(|d| format!("[{d}]"))
            .collect();
        // Utan värde annonserar dnsmasq inte sig själv som DNS-server.
        a.push(if dns.is_empty() {
            format!("--dhcp-option=tag:{tag},option6:dns-server")
        } else {
            format!("--dhcp-option=tag:{tag},option6:dns-server,{}", dns.join(","))
        });
        ranges += 1;
    }
    (ranges > 0).then_some(a)
}

fn ra_lease(s: &RaServer) -> u32 {
    if s.lease_secs == 0 {
        DEFAULT_LEASE
    } else {
        s.lease_secs
    }
}

/// Skriptet `dhclient -6` kör. Rutten kommer från routerns router
/// advertisements, så bara adressen sätts här.
pub const CLIENT6_SCRIPT: &str = r#"#!/bin/sh
# Nätlabb: DHCPv6-klientens skript (dhclient -6). Sätter adressen i
# namnrymden, men skriver aldrig /etc/resolv.conf.
ifc="$interface"
case "$reason" in
  PREINIT6)
    ip link set "$ifc" up
    ;;
  BOUND6|REBOOT6|RENEW6|REBIND6)
    if [ -n "$new_ip6_address" ]; then
      ip -6 addr replace "$new_ip6_address/${new_ip6_prefixlen:-128}" dev "$ifc" nodad
    fi
    ;;
  EXPIRE6|RELEASE6|STOP6)
    if [ -n "$old_ip6_address" ]; then
      ip -6 addr del "$old_ip6_address/${old_ip6_prefixlen:-128}" dev "$ifc" 2>/dev/null
    fi
    ;;
esac
exit 0
"#;

/// Där `CLIENT6_SCRIPT` läggs av planen.
pub fn client6_script_path() -> String {
    format!("{RUN_DIR}/client6-script.sh")
}

/// argv som skapar katalogen och skriver DHCPv6-klientens skript.
pub fn setup6_argv() -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        format!(
            "mkdir -p {RUN_DIR} && cat > {path} <<'NATLABB_EOF'\n{CLIENT6_SCRIPT}NATLABB_EOF\nchmod 755 {path}",
            path = client6_script_path()
        ),
    ]
}

/// argv som startar en DHCPv6-klient på `iface` (i bakgrunden, med pid-fil).
/// Bara `dhclient` stöds.
pub fn client6_argv(node: &str, iface: &str) -> Vec<String> {
    let (pid, leases) = client6_paths(node, iface);
    [
        "dhclient",
        "-6",
        "-nw",
        "-pf",
        &pid,
        "-lf",
        &leases,
        "-cf",
        "/dev/null",
        "-sf",
        &client6_script_path(),
        iface,
    ]
    .map(String::from)
    .to_vec()
}

/// sysctl som får `iface` att ta emot router advertisements. `autoconf` är
/// falskt för DHCPv6, som bara ska få rutterna därifrån. En router som
/// vidarebefordrar lyssnar bara med `accept_ra=2`.
pub fn accept_ra_argv(iface: &str, autoconf: bool, forwarding: bool) -> Vec<String> {
    // Snedstreck i nyckeln, så att punkten i `eth0.10` inte tolkas.
    vec![
        "sysctl".into(),
        "-w".into(),
        format!(
            "net/ipv6/conf/{iface}/accept_ra={}",
            if forwarding { 2 } else { 1 }
        ),
        format!("net/ipv6/conf/{iface}/autoconf={}", u8::from(autoconf)),
    ]
}

/// Antal adresser i DHCPv6-poolen, eller ett fel på svenska.
pub fn pool6_size(s: &RaServer) -> Result<u128> {
    let parse = |a: &str, what: &str| match a.trim().parse::<Ipv6Addr>() {
        Ok(a) => Ok(u128::from(a)),
        Err(_) => bail!("{what} \"{}\" är ingen giltig IPv6-adress", a.trim()),
    };
    let a = parse(&s.pool_start, "Poolens första adress")?;
    let b = parse(&s.pool_end, "Poolens sista adress")?;
    if a > b {
        bail!(
            "Poolen är bakvänd: första adressen {} ligger efter den sista {}",
            s.pool_start.trim(),
            s.pool_end.trim()
        );
    }
    Ok((b - a).saturating_add(1))
}

/// Lånen i DHCPv6-servrarnas lånefil. Fältet `mac` är klientens DUID, för
/// lånefilen har ingen MAC-adress för IPv6.
pub fn parse_leases6(text: &str) -> Vec<Lease> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 5 || f[2].parse::<Ipv6Addr>().is_err() {
                return None;
            }
            Some(Lease {
                expires: f[0].parse().ok()?,
                mac: f[4].to_string(),
                ip: f[2].to_string(),
                hostname: if f[3] == "*" {
                    String::new()
                } else {
                    f[3].to_string()
                },
            })
        })
        .collect()
}

/// argv som stoppar det `pidfile` pekar på (ignorera fel).
pub fn stop_argv(pidfile: &str) -> Vec<String> {
    ["pkill", "-F", pidfile].map(String::from).to_vec()
}

fn parse_v4(s: &str, what: &str) -> Result<u32> {
    match s.trim().parse::<Ipv4Addr>() {
        Ok(a) => Ok(u32::from(a)),
        Err(_) => bail!("{what} \"{}\" är ingen giltig IPv4-adress", s.trim()),
    }
}

/// Antal adresser i poolen, eller ett fel på svenska om den är ogiltig.
pub fn pool_size(s: &DhcpServer) -> Result<u32> {
    let a = parse_v4(&s.pool_start, "Poolens första adress")?;
    let b = parse_v4(&s.pool_end, "Poolens sista adress")?;
    if a > b {
        bail!(
            "Poolen är bakvänd: första adressen {} ligger efter den sista {}",
            s.pool_start.trim(),
            s.pool_end.trim()
        );
    }
    Ok(b - a + 1)
}

/// Ett aktivt lån (rad i dnsmasqs lånefil).
#[derive(Clone, Debug, PartialEq)]
pub struct Lease {
    /// Unix-tid då lånet går ut (0 = aldrig).
    pub expires: u64,
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

pub fn parse_leases(text: &str) -> Vec<Lease> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // "duid ..." och andra rader utan tid/MAC/IP hoppas över.
            if f.len() < 3 || f[2].parse::<Ipv4Addr>().is_err() {
                return None;
            }
            Some(Lease {
                expires: f[0].parse().ok()?,
                mac: f[1].to_string(),
                ip: f[2].to_string(),
                hostname: f
                    .get(3)
                    .filter(|h| **h != "*")
                    .map(|h| h.to_string())
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Ett steg i DHCP-processen, ur dnsmasqs logg (`--log-dhcp`).
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Tiden som den står i loggen (t.ex. `Dec  9 10:12:01`), eller tom.
    pub time: String,
    pub kind: EventKind,
    pub iface: String,
    pub mac: String,
    /// Adressen som erbjuds/begärs/bekräftas, om den finns.
    pub ip: String,
    /// Raden som den stod i loggen.
    pub raw: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Discover,
    Offer,
    Request,
    Ack,
    Nak,
    Release,
    Inform,
    /// "no address available": poolen är slut.
    NoAddress,
    /// Annat (t.ex. relä).
    Other,
}

impl EventKind {
    /// Kort svensk förklaring av steget ("Klienten frågar efter en adress").
    pub fn explain(self) -> &'static str {
        match self {
            EventKind::Discover => "Discover: klienten ropar ut att den behöver en adress",
            EventKind::Offer => "Offer: servern erbjuder en adress",
            EventKind::Request => "Request: klienten ber att få just den erbjudna adressen",
            EventKind::Ack => "Ack: servern bekräftar, och klienten får använda adressen",
            EventKind::Nak => "Nak: servern nekar, och klienten måste börja om",
            EventKind::Release => "Release: klienten lämnar tillbaka sin adress",
            EventKind::Inform => "Inform: klienten har egen adress och frågar bara efter inställningar",
            EventKind::NoAddress => "Poolen är slut: det finns ingen ledig adress att erbjuda",
            EventKind::Other => "Annan DHCP-händelse",
        }
    }
}

fn kind_of(word: &str) -> Option<EventKind> {
    Some(match word {
        "DHCPDISCOVER" => EventKind::Discover,
        "DHCPOFFER" => EventKind::Offer,
        "DHCPREQUEST" => EventKind::Request,
        "DHCPACK" => EventKind::Ack,
        "DHCPNAK" => EventKind::Nak,
        "DHCPRELEASE" => EventKind::Release,
        "DHCPINFORM" => EventKind::Inform,
        _ => return None,
    })
}

fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn parse_log(text: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Bara dnsmasq-dhcp-rader; resten (start, alternativ, "sent size") hoppas över.
        let Some(pos) = line.find("dnsmasq-dhcp") else {
            continue;
        };
        let time = line[..pos].trim().to_string();
        let rest = line[pos..].split_once(": ").map(|x| x.1).unwrap_or("");
        let mut toks: Vec<&str> = rest.split_whitespace().collect();
        // Transaktionsnumret före meddelandet (`3231485784 DHCPDISCOVER(...)`).
        if toks
            .first()
            .is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()))
        {
            toks.remove(0);
        }
        let Some(first) = toks.first() else { continue };
        let (word, iface) = match first.split_once('(') {
            Some((w, i)) => (w, i.trim_end_matches(')')),
            None => (*first, ""),
        };
        let mac = toks.iter().find(|t| is_mac(t)).copied().unwrap_or("").to_string();
        let ip = toks[1..]
            .iter()
            .find(|t| t.parse::<Ipv4Addr>().is_ok())
            .copied()
            .unwrap_or("")
            .to_string();
        let ev = |kind| Event {
            time: time.clone(),
            kind,
            iface: iface.to_string(),
            mac: mac.clone(),
            ip: ip.clone(),
            raw: line.to_string(),
        };
        if rest.contains("no address available") {
            out.push(ev(EventKind::NoAddress));
        } else if let Some(k) = kind_of(word) {
            out.push(ev(k));
        } else if rest.contains("relay") || rest.contains("forwarded") {
            out.push(ev(EventKind::Other));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DhcpRelay, NodeKind, Topology};

    fn router() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = "r1".into();
        let mut n = t.node(id).unwrap().clone();
        n.ns.dhcp_servers = vec![
            DhcpServer {
                iface: "eth0.10".into(),
                pool_start: "192.168.10.100".into(),
                pool_end: "192.168.10.150".into(),
                gateway: "192.168.10.1".into(),
                dns: vec!["9.9.9.9".into(), "1.1.1.1".into()],
                lease_secs: 600,
            },
            DhcpServer {
                iface: "eth0.20".into(),
                pool_start: "192.168.20.100".into(),
                pool_end: "192.168.20.110".into(),
                ..Default::default()
            },
        ];
        n
    }

    #[test]
    fn servern() {
        let n = router();
        let a = server_argv(&n).unwrap();
        assert_eq!(a[0], "dnsmasq");
        for f in [
            "--port=0",
            "--bind-interfaces",
            "--except-interface=lo",
            "--conf-file=/dev/null",
            "--dhcp-authoritative",
            "--log-dhcp",
            "--user=root",
            "--pid-file=/run/natlabb/dhcp/r1.pid",
            "--dhcp-leasefile=/run/natlabb/dhcp/r1.leases",
            "--log-facility=/run/natlabb/dhcp/r1.log",
            "--interface=eth0.10",
            "--interface=eth0.20",
            "--dhcp-range=set:n0,192.168.10.100,192.168.10.150,600s",
            "--dhcp-option=tag:n0,3,192.168.10.1",
            "--dhcp-option=tag:n0,6,9.9.9.9,1.1.1.1",
            // Utan gateway och DNS tas dnsmasqs egna förval bort.
            "--dhcp-range=set:n1,192.168.20.100,192.168.20.110,3600s",
            "--dhcp-option=tag:n1,3",
            "--dhcp-option=tag:n1,6",
        ] {
            assert!(a.contains(&f.to_string()), "saknar {f}: {a:?}");
        }
        let m = server_argv_with(
            &n,
            &|s| (s.iface == "eth0.10").then(|| "255.255.255.0".into()),
            None,
        )
        .unwrap();
        assert!(
            m.contains(&"--dhcp-range=set:n0,192.168.10.100,192.168.10.150,255.255.255.0,600s".to_string())
        );
        // Labbets DNS-server föreslås när serverns egen lista är tom; en egen
        // lista används före den.
        let f = server_argv_with(&n, &|_| None, Some("10.0.0.53")).unwrap();
        assert!(f.contains(&"--dhcp-option=tag:n1,6,10.0.0.53".to_string()));
        assert!(f.contains(&"--dhcp-option=tag:n0,6,9.9.9.9,1.1.1.1".to_string()));
        let mut own = n.clone();
        own.ns.dhcp_servers[1].dns = vec!["8.8.8.8".into()];
        let f = server_argv_with(&own, &|_| None, Some("10.0.0.53")).unwrap();
        assert!(f.contains(&"--dhcp-option=tag:n1,6,8.8.8.8".to_string()));
        let mut none = n.clone();
        none.ns.dhcp_servers.clear();
        assert!(server_argv(&none).is_none());
    }

    #[test]
    fn relaet() {
        let mut n = router();
        n.ns.dhcp_servers.clear();
        assert!(relay_argv(&n).is_none());
        n.ns.dhcp_relay = Some(DhcpRelay {
            ifaces: vec!["eth0.20".into()],
            server: "10.0.0.2".into(),
        });
        let a = relay_argv_with(&n, &|i| (i == "eth0.20").then(|| "192.168.20.1".into())).unwrap();
        assert!(a.contains(&"--dhcp-relay=192.168.20.1,10.0.0.2".to_string()));
        assert!(a.contains(&"--pid-file=/run/natlabb/dhcp/r1.relay.pid".to_string()));
        assert!(!a.iter().any(|x| x.starts_with("--interface=")));
        n.ns.dhcp_servers = router().ns.dhcp_servers;
        let b = relay_argv(&n).unwrap();
        assert!(
            b.contains(&"--except-interface=eth0.10".to_string())
                && b.contains(&"--except-interface=eth0.20".to_string())
        );
        assert!(
            relay_argv(&n)
                .unwrap()
                .contains(&"--dhcp-relay=0.0.0.0,10.0.0.2".to_string())
        );
    }

    #[test]
    fn klienter() {
        let d = client_argv(Client::Dhclient, "pc1", "eth0");
        assert_eq!(&d[..2], ["dhclient", "-4"]);
        assert!(
            d.windows(2)
                .any(|w| w == ["-pf", "/run/natlabb/dhcp/pc1.eth0.client.pid"])
        );
        assert!(d.contains(&"-nw".to_string()) && d.last().unwrap() == "eth0");
        assert!(
            d.windows(2)
                .any(|w| w == ["-sf", "/run/natlabb/dhcp/client-script.sh"])
        );
        let u = client_argv(Client::Udhcpc, "pc1", "eth0");
        assert_eq!(u[0], "udhcpc");
        assert!(u.windows(2).any(|w| w == ["-i", "eth0"]) && u.contains(&"-b".to_string()));
        assert!(client_argv(Client::Dhcpcd, "pc1", "eth0")[2].contains("dhcpcd -4 -b"));
        assert_eq!(stop_argv("/x.pid"), ["pkill", "-F", "/x.pid"]);
        // Skriptet rör aldrig resolv.conf.
        assert!(
            !CLIENT_SCRIPT
                .lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains("resolv.conf"))
        );
        let s = setup_argv();
        assert_eq!(&s[..2], ["sh", "-c"]);
        assert!(s[2].contains("NATLABB_EOF") && s[2].contains("chmod 755"));
    }

    #[test]
    fn poolens_storlek() {
        let mk = |a: &str, b: &str| DhcpServer {
            pool_start: a.into(),
            pool_end: b.into(),
            ..Default::default()
        };
        assert_eq!(pool_size(&mk("192.168.10.100", "192.168.10.150")).unwrap(), 51);
        assert_eq!(pool_size(&mk("10.0.0.5", "10.0.0.5")).unwrap(), 1);
        assert!(
            pool_size(&mk("10.0.0.9", "10.0.0.5"))
                .unwrap_err()
                .to_string()
                .contains("bakvänd")
        );
        assert!(
            pool_size(&mk("10.0.0.x", "10.0.0.5"))
                .unwrap_err()
                .to_string()
                .contains("ingen giltig")
        );
    }

    #[test]
    fn natmask_och_natt() {
        assert_eq!(netmask(24), "255.255.255.0");
        assert_eq!(netmask(26), "255.255.255.192");
        assert_eq!(netmask(0), "0.0.0.0");
        assert_eq!(split_cidr("10.0.0.1/30").unwrap().1, 30);
        assert!(split_cidr("10.0.0.1").is_none());
        assert!(ip_in_subnet("192.168.10.150", "192.168.10.1/24"));
        assert!(!ip_in_subnet("192.168.11.1", "192.168.10.1/24"));
        assert!(!ip_in_subnet("nonsens", "192.168.10.1/24"));
    }

    #[test]
    fn lanefilen() {
        let t = "1796810779 02:ba:f6:7c:36:5c 192.168.77.100 * *\n\
                 0 02:00:00:00:00:02 192.168.77.101 pc2 01:02:00:00:00:00:02\n\
                 duid 00:01:00:01:2e:aa\n\n";
        let l = parse_leases(t);
        assert_eq!(l.len(), 2);
        assert_eq!(
            l[0],
            Lease {
                expires: 1796810779,
                mac: "02:ba:f6:7c:36:5c".into(),
                ip: "192.168.77.100".into(),
                hostname: String::new()
            }
        );
        assert_eq!((l[1].expires, l[1].hostname.as_str()), (0, "pc2"));
    }

    #[test]
    fn loggen() {
        let log = "\
Dec  9 09:06:14 dnsmasq[3921]: started, version 2.91 DNS disabled
Dec  9 09:06:14 dnsmasq-dhcp[3921]: DHCP, IP range 192.168.77.100 -- 192.168.77.101, lease time 1h
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 DHCPDISCOVER(dts) 02:ba:f6:7c:36:5c 
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 tags: n0, dts
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 DHCPOFFER(dts) 192.168.77.100 02:ba:f6:7c:36:5c 
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 sent size:  4 option: 54 server-identifier  192.168.77.1
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 DHCPREQUEST(dts) 192.168.77.100 02:ba:f6:7c:36:5c 
Dec  9 09:06:19 dnsmasq-dhcp[3921]: 3231485784 DHCPACK(dts) 192.168.77.100 02:ba:f6:7c:36:5c pc1
Dec  9 09:07:00 dnsmasq-dhcp[3921]: 11 DHCPDISCOVER(dts) 02:00:00:00:00:09 
Dec  9 09:07:00 dnsmasq-dhcp[3921]: 11 no address available
Dec  9 09:07:30 dnsmasq-dhcp[3921]: 705431075 DHCPDISCOVER(dts) 62:b4:5d:63:d4:f9 no address available
Dec  9 09:08:00 dnsmasq-dhcp[3921]: 12 DHCPNAK(dts) 192.168.77.100 02:00:00:00:00:0a wrong network
Dec  9 09:09:00 dnsmasq-dhcp[3921]: DHCPRELEASE(dts) 192.168.77.100 02:ba:f6:7c:36:5c
";
        let e = parse_log(log);
        let kinds: Vec<_> = e.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            [
                EventKind::Discover,
                EventKind::Offer,
                EventKind::Request,
                EventKind::Ack,
                EventKind::Discover,
                EventKind::NoAddress,
                EventKind::NoAddress,
                EventKind::Nak,
                EventKind::Release
            ]
        );
        assert_eq!(e[0].time, "Dec  9 09:06:19");
        assert_eq!(
            (e[0].iface.as_str(), e[0].mac.as_str(), e[0].ip.as_str()),
            ("dts", "02:ba:f6:7c:36:5c", "")
        );
        assert_eq!(e[1].ip, "192.168.77.100");
        assert_eq!(e[3].ip, "192.168.77.100");
        assert_eq!(
            (e[6].kind, e[6].mac.as_str()),
            (EventKind::NoAddress, "62:b4:5d:63:d4:f9")
        );
        assert_eq!(
            e[5].kind.explain(),
            "Poolen är slut: det finns ingen ledig adress att erbjuda"
        );
        assert!(EventKind::Discover.explain().starts_with("Discover"));
    }
}
