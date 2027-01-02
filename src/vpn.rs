//! VPN-gateway i labben: WireGuard och OpenVPN.
//!
//! En VPN-gateway är en router med vidarebefordran och `ns.services`, som
//! brandväggen i `crate::firewall`. Nätlabb skriver en egen konfiguration i
//! tjänstens katalog och startar motorn inuti nodens namnrymd:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     wg0.conf       WireGuard:s gränssnitt och peers
//!     service.conf   OpenVPN:s konfiguration
//!     secret.key     OpenVPN:s delade nyckel (skapas av planen)
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     error.log      motorns logg
//! ```
//!
//! Nycklarna skapas av planen (`wg genkey`/`wg pubkey` och `openvpn
//! --genkey`) och sparas i tjänstekatalogen, så att de aldrig hamnar i
//! labbfilen eller i datorns `/etc`. Den här modulen skriver bara filerna och
//! kontrollerar det som skrivs.
//!
//! `vpn_address` är gatewayns adress i tunneln, `vpn_networks` är näten som
//! routas genom tunneln och `vpn_gateway` är adressen till gatewayn för en
//! dator med fjärråtkomst. Ett fält som inte är välformat lämnas bort, så en
//! labbfil kan inte smyga in egna rader i konfigurationen.
//!
//! # Tunneln mellan två gateways
//!
//! En kabel mellan två VPN-gateways blir en tunnel. Planen skapar ett
//! WireGuard-nyckelpar per gateway (`wg genkey` och `wg pubkey`), skriver
//! `wg0.conf` i tjänstekatalogen med den andra sidans publika nyckel,
//! tunneladress och nät, och startar `wg-quick` i nodens namnrymd. Sedan lägger
//! `wg-quick` till tunneladressen och en rutt för varje nät som den andra
//! sidan routar genom tunneln. `wg-quick down` stoppar tunneln igen.
//!
//! Med OpenVPN delas i stället en nyckel mellan båda sidorna. Planen skapar
//! den en gång per bygge (`new_static_key`) och skriver `secret.key` och
//! `service.conf` i båda ändarnas tjänstekataloger. Den sida som har lägst
//! nod-id kopplar upp sig (`remote`), den andra lyssnar (`local`), och
//! OpenVPN lägger till tunneladresserna och en rutt för varje nät som den
//! andra sidan routar genom tunneln. Stoppet är tjänsternas vanliga
//! stoppskript, som läser `service.pid`.

use std::net::Ipv4Addr;

use crate::model::{Link, Node, NodeId, Service, ServiceEngine, ServiceKind, Topology};

/// WireGuard:s gränssnittsnamn inuti nodens namnrymd.
pub const WIREGUARD_IFACE: &str = "wg0";
/// OpenVPN:s gränssnittsnamn inuti nodens namnrymd.
pub const OPENVPN_IFACE: &str = "tun0";
/// WireGuard:s standardport.
pub const WIREGUARD_PORT: u16 = 51820;
/// OpenVPN:s standardport.
pub const OPENVPN_PORT: u16 = 1194;
/// En OpenVPN-nyckel är 2048 bitar (256 byte).
pub const STATIC_KEY_BYTES: usize = 256;
/// Persistent keepalive för en peer som själv kopplar upp sig.
pub const KEEPALIVE: u16 = 25;
/// Filen med den delade OpenVPN-nyckeln.
pub const SECRET_FILE: &str = "secret.key";
/// Filen med WireGuard-konfigurationen.
pub const WIREGUARD_CONF: &str = "wg0.conf";
/// `$0` i skriptet som skriver VPN-gatewayns filer, så att `allow` känner
/// igen det.
pub const SETUP_NAME: &str = "natlabb-vpn";
/// `$0` i skriptet som skriver OpenVPN:s nyckel och konfiguration.
pub const OPENVPN_SETUP_NAME: &str = "natlabb-openvpn";
/// `$0` i OpenVPN:s startskript, så att `allow` känner igen det.
pub const OPENVPN_START_NAME: &str = "natlabb-openvpn-start";

/// Ett WireGuard-nyckelpar, som `wg genkey` och `wg pubkey` skriver det.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keypair {
    pub private: String,
    pub public: String,
}

/// En VPN-gateway som planen bygger en tunnel för, med sitt nyckelpar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub node: NodeId,
    /// Tjänstens nummer på noden (`s<nummer>` i katalogen).
    pub index: usize,
    pub keys: Keypair,
}

/// En annan gateway eller dator som tunneln kopplas till. Planen fyller i
/// nycklarna när den har skapat dem.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Peer {
    /// Namnet på den andra sidan (bara en kommentar i filen).
    pub name: String,
    /// Den andra sidans publika WireGuard-nyckel.
    pub public_key: String,
    /// Adressen till den andra sidan, t.ex. `10.98.0.2:51820`. Tom = den
    /// andra sidan kopplar upp sig (den här sidan lyssnar bara).
    pub endpoint: String,
    /// Den andra sidans adress i tunneln, t.ex. `10.99.0.2`.
    pub address: String,
    /// Nät (CIDR) som routas genom tunneln till den andra sidan.
    pub networks: Vec<String>,
}

/// Adressen och nätmasken för OpenVPN:s `ifconfig`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct OpenvpnOptions {
    /// Sökvägen till den delade nyckeln i tjänstekatalogen.
    pub secret: String,
    /// Gatewayns egen adress i tunneln, t.ex. `10.99.0.1`.
    pub local_address: String,
    /// Den andra sidans adress i tunneln, t.ex. `10.99.0.2`.
    pub peer_address: String,
    /// Adressen den här sidan kopplar upp sig mot. Tom = den lyssnar.
    pub remote: String,
    /// Adressen den här sidan lyssnar på. Tom = alla nodens adresser.
    pub listen: String,
    /// Nät (CIDR) bakom den andra sidan, som routas genom tunneln.
    pub peer_networks: Vec<String>,
}

/// Är `s` en VPN-gateway med WireGuard eller OpenVPN?
pub fn is_vpn(s: &Service) -> bool {
    s.kind == ServiceKind::Vpn && matches!(s.engine, ServiceEngine::Wireguard | ServiceEngine::Openvpn)
}

/// Är `s` en VPN-gateway som bygger en tunnel: WireGuard, OpenVPN eller IPsec?
pub fn is_gateway(s: &Service) -> bool {
    is_vpn(s) || crate::ipsec::is_ipsec(s)
}

/// Är `s` en VPN-gateway som planen bygger en WireGuard-tunnel för?
pub fn is_wireguard(s: &Service) -> bool {
    s.kind == ServiceKind::Vpn && s.engine == ServiceEngine::Wireguard
}

/// Är `s` en VPN-gateway som planen bygger en OpenVPN-tunnel för?
pub fn is_openvpn(s: &Service) -> bool {
    s.kind == ServiceKind::Vpn && s.engine == ServiceEngine::Openvpn
}

/// Gränssnittets namn inuti namnrymden (`wg0` eller `tun0`).
pub fn iface(s: &Service) -> &'static str {
    match s.engine {
        ServiceEngine::Openvpn => OPENVPN_IFACE,
        _ => WIREGUARD_IFACE,
    }
}

/// Porten gatewayn lyssnar på: `Service::port`, annars motorns standardport.
pub fn port(s: &Service) -> u16 {
    if s.port == 0 { s.engine.port() } else { s.port }
}

/// Är `p` ett av programmen en VPN-gateway startas med?
pub fn program_ok(p: &str) -> bool {
    p == ServiceEngine::Wireguard.program() || p == ServiceEngine::Openvpn.program()
}

/// Tjänstens tunneladress med prefix, eller `None` om den inte är välformad.
/// Värdbitarna nollas, så att `10.99.0.5/24` blir `10.99.0.0/24`.
pub fn tunnel(s: &Service) -> Option<(Ipv4Addr, u8)> {
    parse_cidr(&s.vpn_address)
}

/// Gatewayns adress i tunneln utan prefix (`10.99.0.1`).
pub fn local_address(s: &Service) -> Option<Ipv4Addr> {
    split_cidr(&s.vpn_address).map(|(ip, _)| ip)
}

/// De välformade näten, utan dubbletter och med värdbitarna nollade.
pub fn networks(list: &[String]) -> Vec<String> {
    clean_cidrs(list)
}

/// Är kabeln `l` en tunnel mellan två VPN-gateways för plats-till-plats?
/// Båda ändarna måste ha en VPN-tjänst med plats-till-plats och samma motor,
/// som `peers` och `openvpn_options` kopplar ihop dem. Ritytan ritar då
/// kabeln som en tunnel.
pub fn link_is_tunnel(t: &Topology, l: &Link) -> bool {
    let (Some(a), Some(b)) = (t.node(l.a.node), t.node(l.b.node)) else {
        return false;
    };
    let engines = |n: &Node| -> Vec<ServiceEngine> {
        n.ns.services
            .iter()
            .filter(|s| (is_vpn(s) || crate::ipsec::is_ipsec(s)) && s.vpn_mode.is_site_to_site())
            .map(|s| s.engine)
            .collect()
    };
    let (ea, eb) = (engines(a), engines(b));
    ea.iter().any(|e| eb.contains(e))
}

/// argv (utan `ip netns exec`) som läser WireGuard-handskakningen med
/// `wg show wg0 latest-handshakes`. Tom när tjänsten inte är WireGuard.
pub fn handshake_argv(node: &str, s: &Service) -> Vec<String> {
    if !is_wireguard(s) {
        return Vec::new();
    }
    [
        "ip",
        "netns",
        "exec",
        node,
        "wg",
        "show",
        WIREGUARD_IFACE,
        "latest-handshakes",
    ]
    .map(String::from)
    .to_vec()
}

/// En rad om den senaste handskakningen ur `wg show wg0 latest-handshakes`,
/// där `now` är tiden i sekunder sedan Unix-epoken. Tomt eller noll betyder
/// att ingen peer har handskakat än.
pub fn handshake_text(output: &str, now: u64) -> String {
    let latest = output
        .lines()
        .filter_map(|l| l.rsplit_once('\t')?.1.trim().parse::<u64>().ok())
        .filter(|t| *t > 0)
        .max();
    let Some(t) = latest else {
        return "ingen handskakning än".into();
    };
    if t >= now {
        return "nyss".into();
    }
    let age = now - t;
    match age {
        0..60 => format!("senast för {age} s sedan"),
        60..3600 => format!("senast för {} min sedan", age / 60),
        3600..86400 => format!("senast för {} tim sedan", age / 3600),
        _ => format!("senast för {} dygn sedan", age / 86400),
    }
}

/// De välformade näten i `list`, utan dubbletter. Ett nät som inte är
/// välformat lämnas bort.
pub fn clean_cidrs(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in list {
        if let Some((net, prefix)) = parse_cidr(s) {
            let text = format!("{net}/{prefix}");
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

/// Ett nytt WireGuard-nyckelpar: `wg genkey` och `wg pubkey`. `None` när
/// wireguard-tools saknas, så att `validate` kan varna i stället.
pub fn keypair() -> Option<Keypair> {
    let wg = crate::deps::find_in_path("wg")?;
    let private = run(&wg, &["genkey"], "")?;
    if !key_ok(&private) {
        return None;
    }
    let public = run(&wg, &["pubkey"], &format!("{private}\n"))?;
    key_ok(&public).then_some(Keypair { private, public })
}

/// En ny delad OpenVPN-nyckel från `/dev/urandom` (256 byte). Båda sidorna av
/// en tunnel får samma nyckel, så planen skapar den en gång per bygge.
/// `None` när `/dev/urandom` inte går att läsa.
pub fn new_static_key() -> Option<Vec<u8>> {
    use std::io::Read;
    let mut key = vec![0u8; STATIC_KEY_BYTES];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut key)
        .ok()?;
    Some(key)
}

/// Kör `wg ARG` med `input` på stdin och ger stdout utan radbrytningar.
fn run(wg: &std::path::Path, args: &[&str], input: &str) -> Option<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(wg)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(input.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Nyckelparet för varje WireGuard-gateway i `t`. Nycklarna skapas en gång
/// per plan, så att båda sidorna av en tunnel får varandras publika nycklar.
/// Utan wireguard-tools blir listan tom (validate varnar).
pub fn gateways(t: &Topology) -> Vec<Gateway> {
    let mut out = Vec::new();
    for n in &t.nodes {
        for (index, s) in n.ns.services.iter().enumerate() {
            if !is_wireguard(s) {
                continue;
            }
            let Some(keys) = keypair() else {
                return out;
            };
            out.push(Gateway {
                node: n.id,
                index,
                keys,
            });
        }
    }
    out
}

/// Den andra sidan av tunneln för tjänst `index` på `n`: en peer för varje
/// kabel till en annan VPN-gateway med WireGuard. Kabeln mellan dem är
/// tunneln, och den andra sidans adress på kabeln är tunnelns ändpunkt.
pub fn peers(t: &Topology, n: &Node, index: usize, gws: &[Gateway]) -> Vec<Peer> {
    let s = &n.ns.services[index];
    if !is_wireguard(s) || !s.vpn_mode.is_site_to_site() {
        return Vec::new();
    }
    let mut out: Vec<Peer> = Vec::new();
    let mut seen: Vec<NodeId> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((_, other)) = l.ends_for(n.id) else {
            continue;
        };
        if seen.contains(&other.node) {
            continue;
        }
        let Some(pn) = t.node(other.node) else { continue };
        let Some(g) = gws.iter().find(|g| g.node == pn.id) else {
            continue;
        };
        let ps = &pn.ns.services[g.index];
        // Tunnelns ändpunkt är den andra sidans adress på kabeln.
        let Some(ip) = first_ipv4(&other.iface.addrs) else {
            continue;
        };
        seen.push(pn.id);
        out.push(Peer {
            name: pn.name.clone(),
            public_key: g.keys.public.clone(),
            endpoint: format!("{ip}:{}", port(ps)),
            address: local_address(ps).map(|a| a.to_string()).unwrap_or_default(),
            networks: networks(&ps.vpn_networks),
        });
    }
    out
}

/// Den första IPv4-adressen i `addrs` (utan prefix).
pub(crate) fn first_ipv4(addrs: &[String]) -> Option<Ipv4Addr> {
    addrs.iter().find_map(|a| {
        let (ip, _) = a.trim().split_once('/')?;
        ip.parse::<Ipv4Addr>().ok()
    })
}

/// Adresserna för OpenVPN:s `service.conf` för tjänst `index` på `n`, eller
/// `None` när noden inte har en OpenVPN-tunnel för plats-till-plats.
///
/// En delad nyckel ger en tunnel per gateway, så den första kabeln till en
/// annan OpenVPN-gateway blir tunneln. Den sida som har lägst nod-id kopplar
/// upp sig mot den andra sidans adress på kabeln; den andra lyssnar på sin egen
/// adress på kabeln.
pub fn openvpn_options(t: &Topology, n: &Node, index: usize, secret: &str) -> Option<OpenvpnOptions> {
    let s = n.ns.services.get(index)?;
    if !is_openvpn(s) || !s.vpn_mode.is_site_to_site() {
        return None;
    }
    let local = local_address(s)?;
    for l in t.links_of(n.id) {
        let Some((own, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(other_node) = t.node(other.node) else {
            continue;
        };
        let Some(ps) = other_node.ns.services.iter().find(|x| is_openvpn(x)) else {
            continue;
        };
        if !ps.vpn_mode.is_site_to_site() {
            continue;
        }
        let Some(peer) = local_address(ps) else {
            continue;
        };
        // Den sida som kopplar upp sig behöver den andra sidans adress på
        // kabeln; den som lyssnar behöver sin egen.
        let (remote, listen) = if n.id < other.node {
            let Some(cable) = first_ipv4(&other.iface.addrs) else {
                continue;
            };
            (cable.to_string(), String::new())
        } else {
            let Some(own_cable) = first_ipv4(&own.iface.addrs) else {
                continue;
            };
            (String::new(), own_cable.to_string())
        };
        return Some(OpenvpnOptions {
            secret: secret.to_string(),
            local_address: local.to_string(),
            peer_address: peer.to_string(),
            remote,
            listen,
            peer_networks: networks(&ps.vpn_networks),
        });
    }
    None
}

/// Skriptet som skriver VPN-gatewayns konfiguration. `wg-quick` kräver att
/// filen heter `<gränssnitt>.conf` och att bara root kan läsa den.
pub fn setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver VPN-gatewayns konfiguration.\n\
     set -e\n\
     d=\"$1\"\n\
     mkdir -p \"$d\"\n\
     printf '%s' \"$2\" | base64 -d > \"$d/wg0.conf\"\n\
     chmod 700 \"$d\"\n\
     chmod 600 \"$d/wg0.conf\"\n"
}

/// argv (utan `ip netns exec`) som skriver konfigurationen. Den andra sidans
/// nycklar finns i `gws`, eftersom planen har skapat dem.
pub fn setup_argv(t: &Topology, n: &Node, index: usize, gws: &[Gateway]) -> Vec<String> {
    let Some(g) = gws.iter().find(|g| g.node == n.id && g.index == index) else {
        return Vec::new();
    };
    let conf = wireguard_config(n, index, &g.keys.private, &peers(t, n, index, gws));
    if conf.is_empty() {
        return Vec::new();
    }
    let dir = crate::services::paths_of(&n.name, &n.ns.services[index], index).dir;
    vec![
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        dir,
        crate::services::base64(&conf),
    ]
}

/// argv (utan `ip netns exec`) som startar tunneln. `wg-quick` tar
/// konfigurationen, sätter adressen och lägger till en rutt för varje nät som
/// den andra sidan routar genom tunneln.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(&n.name, &n.ns.services[index], index);
    vec![
        "wg-quick".to_string(),
        "up".to_string(),
        format!("{}/{WIREGUARD_CONF}", p.dir),
    ]
}

/// argv (utan `ip netns exec`) som stoppar tunneln. Gränssnittet finns i
/// nodens namnrymd, så den som kör kommandot lägger till `ip netns exec`.
pub fn stop_argv(node: &str, s: &Service, index: usize) -> Vec<String> {
    let p = crate::services::paths_of(node, s, index);
    vec![
        "wg-quick".to_string(),
        "down".to_string(),
        format!("{}/{WIREGUARD_CONF}", p.dir),
    ]
}

/// Skriptet som skriver OpenVPN:s delade nyckel och konfiguration. Båda
/// filerna är base64-kodade argument, och bara root får läsa dem.
pub fn openvpn_setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver VPN-gatewayns OpenVPN-nyckel och konfiguration.\n\
     set -e\n\
     d=\"$1\"\n\
     mkdir -p \"$d\"\n\
     printf '%s' \"$2\" | base64 -d > \"$d/secret.key\"\n\
     printf '%s' \"$3\" | base64 -d > \"$d/service.conf\"\n\
     chmod 700 \"$d\"\n\
     chmod 600 \"$d/secret.key\" \"$d/service.conf\"\n"
}

/// argv (utan `ip netns exec`) som skriver OpenVPN:s nyckel och konfiguration
/// i tjänstekatalogen. `key` är den delade nyckeln, som planen har skapat.
pub fn openvpn_setup_argv(t: &Topology, n: &Node, index: usize, key: &[u8]) -> Vec<String> {
    let dir = crate::services::paths_of(&n.name, &n.ns.services[index], index).dir;
    let Some(o) = openvpn_options(t, n, index, &format!("{dir}/{SECRET_FILE}")) else {
        return Vec::new();
    };
    let conf = openvpn_config(n, index, &o);
    let secret = static_key(key);
    if conf.is_empty() || secret.is_empty() {
        return Vec::new();
    }
    vec![
        "sh".to_string(),
        "-c".to_string(),
        openvpn_setup_script().to_string(),
        OPENVPN_SETUP_NAME.to_string(),
        dir,
        crate::services::base64(&secret),
        crate::services::base64(&conf),
    ]
}

/// Startskriptet som startar OpenVPN i bakgrunden i nodens namnrymd och väntar
/// tills pid-filen finns. OpenVPN skriver själv pid-filen (`--writepid`).
pub fn openvpn_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar VPN-gatewayn (OpenVPN) i tjänstekatalogen.
set -e
d="$1"
rm -f "$d/service.pid"
openvpn --config "$d/service.conf" --writepid "$d/service.pid" --log-append "$d/error.log" --daemon
i=0
while [ ! -s "$d/service.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: VPN-gatewayn startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar OpenVPN i tjänstekatalogen.
pub fn openvpn_start_argv(n: &Node, index: usize) -> Vec<String> {
    if !n.ns.services.get(index).is_some_and(is_openvpn) {
        return Vec::new();
    }
    let dir = crate::services::paths_of(&n.name, &n.ns.services[index], index).dir;
    vec![
        "sh".to_string(),
        "-c".to_string(),
        openvpn_start_script().to_string(),
        OPENVPN_START_NAME.to_string(),
        dir,
    ]
}

/// Problem med en VPN-gateway som `validate` visar som varningar: det som inte
/// är välformat lämnas bort när konfigurationen skrivs. Bara motorer som
/// bygger en tunnel kontrolleras (WireGuard och OpenVPN).
pub fn problems(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let mut out = Vec::new();
    if !is_vpn(s) {
        return out;
    }
    // Bara en gateway med samma motor blir tunnelns andra ände.
    let same = |o: &Service| o.kind == ServiceKind::Vpn && o.engine == s.engine;
    if split_cidr(&s.vpn_address).is_none() {
        out.push(format!(
            "Tunneladressen \"{}\" i {} är inte en adress med prefix (t.ex. 10.99.0.1/24), så \
             tunneln kan inte byggas. Ge gatewayn en tunneladress.",
            s.vpn_address, n.name
        ));
    }
    for net in &s.vpn_networks {
        if !net.trim().is_empty() && parse_cidr(net).is_none() {
            out.push(format!(
                "\"{net}\" i {} är inte ett giltigt nät (t.ex. 10.20.0.0/24), så det routas inte \
                 genom tunneln.",
                n.name
            ));
        }
    }
    if !s.vpn_mode.is_site_to_site() {
        return out;
    }
    let mut tunnels = 0;
    for l in t.links_of(n.id) {
        let Some((_, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(pn) = t.node(other.node) else { continue };
        if !pn.ns.services.iter().any(same) {
            continue;
        }
        tunnels += 1;
        if first_ipv4(&other.iface.addrs).is_none() {
            out.push(format!(
                "Kabeln mellan {} och {} har ingen IPv4-adress på {}, så tunnelns ändpunkt \
                 saknas. Ge gränssnittet en adress.",
                n.name, pn.name, pn.name
            ));
        }
    }
    if tunnels == 0 {
        out.push(format!(
            "{} är en VPN-gateway för plats-till-plats men har ingen kabel till en annan \
             VPN-gateway, så det blir ingen tunnel. Koppla en kabel till en annan VPN-gateway.",
            n.name
        ));
    }
    // Två gateways med samma tunneladress kan inte nå varandra. Bara en av dem
    // rapporterar det, så att varningen inte kommer två gånger.
    if let Some(ip) = local_address(s) {
        for other in t.nodes.iter().filter(|o| o.id > n.id) {
            if other
                .ns
                .services
                .iter()
                .any(|os| same(os) && local_address(os) == Some(ip))
            {
                out.push(format!(
                    "{} och {} har samma tunneladress {}, så tunneln mellan dem fungerar inte. \
                     Ge dem olika adresser.",
                    n.name, other.name, ip
                ));
            }
        }
    }
    out
}

/// Den delade OpenVPN-nyckeln som fil (`--genkey`-format). `secret` måste
/// vara `STATIC_KEY_BYTES` byte; annars blir texten tom.
pub fn static_key(secret: &[u8]) -> String {
    if secret.len() != STATIC_KEY_BYTES {
        return String::new();
    }
    let mut out =
        String::from("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n");
    for line in secret.chunks(16) {
        for b in line {
            out.push_str(&format!("{b:02x}"));
        }
        out.push('\n');
    }
    out.push_str("-----END OpenVPN Static key V1-----\n");
    out
}

/// Är `text` en välformad OpenVPN-nyckel (2048 bitar, 16 rader)?
pub fn static_key_ok(text: &str) -> bool {
    let mut lines = text.lines();
    let head = lines
        .by_ref()
        .find(|l| l.starts_with("-----BEGIN OpenVPN Static key V1-----"));
    if head.is_none() {
        return false;
    }
    let mut rows = 0;
    let mut end = false;
    for line in lines {
        let line = line.trim();
        if line == "-----END OpenVPN Static key V1-----" {
            end = true;
            break;
        }
        if line.len() != 32 || !line.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        rows += 1;
    }
    end && rows == STATIC_KEY_BYTES / 16
}

/// WireGuard:s konfiguration (`wg0.conf`) för tjänst `index` på `n`.
/// `peers` är den andra sidans nycklar och adresser, som planen har skapat.
/// En peer utan välformad nyckel eller utan `AllowedIPs` lämnas bort.
pub fn wireguard_config(n: &Node, index: usize, private_key: &str, peers: &[Peer]) -> String {
    let s = &n.ns.services[index];
    if !is_vpn(s) || s.engine != ServiceEngine::Wireguard {
        return String::new();
    }
    let Some((addr, prefix)) = split_cidr(&s.vpn_address) else {
        return String::new();
    };
    if !key_ok(private_key) {
        return String::new();
    }
    let mut out = format!(
        "# Nätlabb: VPN-gateway (WireGuard) på {node}.\n\
         [Interface]\n\
         Address = {addr}/{prefix}\n\
         ListenPort = {port}\n\
         PrivateKey = {private_key}\n",
        node = n.name,
        port = port(s)
    );
    for p in peers {
        if !key_ok(&p.public_key) {
            continue;
        }
        let mut allowed: Vec<String> = Vec::new();
        if let Some((a, prefix)) = parse_ip(&p.address) {
            allowed.push(format!("{a}/{prefix}"));
        }
        allowed.extend(networks(&p.networks));
        if allowed.is_empty() {
            continue;
        }
        out.push_str("\n[Peer]\n");
        let name = comment(&p.name);
        if !name.is_empty() {
            out.push_str(&format!("# {name}\n"));
        }
        out.push_str(&format!("PublicKey = {}\n", p.public_key));
        let endpoint = endpoint(&p.endpoint, port(s));
        if !endpoint.is_empty() {
            out.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        out.push_str(&format!("AllowedIPs = {}\n", allowed.join(", ")));
        if !endpoint.is_empty() {
            out.push_str(&format!("PersistentKeepalive = {KEEPALIVE}\n"));
        }
    }
    out
}

/// OpenVPN:s konfiguration (`service.conf`) i delad nyckel-läge för tjänst
/// `index` på `n`. `o` anger adresserna och om sidan lyssnar eller kopplar
/// upp sig. En gateway som kopplar upp sig mot en annan anger `remote`; den
/// som tar emot anger `listen` (eller ingen adress alls).
pub fn openvpn_config(n: &Node, index: usize, o: &OpenvpnOptions) -> String {
    let s = &n.ns.services[index];
    if !is_vpn(s) || s.engine != ServiceEngine::Openvpn {
        return String::new();
    }
    if o.secret.is_empty() || o.local_address.parse::<Ipv4Addr>().is_err() {
        return String::new();
    }
    if o.peer_address.parse::<Ipv4Addr>().is_err() {
        return String::new();
    }
    let mut out = format!(
        "# Nätlabb: VPN-gateway (OpenVPN) på {node}.\n\
         dev {iface}\n\
         dev-type tun\n\
         proto udp\n\
         port {port}\n\
         secret {secret}\n",
        node = n.name,
        iface = OPENVPN_IFACE,
        port = port(s),
        secret = o.secret
    );
    // OpenVPN tar adress och port som två argument (`remote 10.0.0.1 1194`),
    // inte som `10.0.0.1:1194`.
    let remote = o.remote.trim();
    if !remote.is_empty() {
        if remote.parse::<Ipv4Addr>().is_err() {
            return String::new();
        }
        out.push_str(&format!("remote {remote} {}\n", port(s)));
        out.push_str("nobind\n");
    } else if o.listen.parse::<Ipv4Addr>().is_ok() {
        out.push_str(&format!("local {}\n", o.listen));
    }
    out.push_str(&format!("ifconfig {} {}\n", o.local_address, o.peer_address));
    for net in networks(&o.peer_networks) {
        if let Some((a, prefix)) = parse_cidr(&net) {
            let mask = mask(prefix);
            out.push_str(&format!("route {a} {mask}\n"));
        }
    }
    // OpenSSL 3 har inte BF-CBC, som är OpenVPN:s gamla standard, så välj en
    // chiffer som båda sidorna har.
    out.push_str("cipher AES-256-CBC\n");
    out.push_str("keepalive 10 60\npersist-key\npersist-tun\nverb 3\n");
    out
}

/// Är `key` en välformad WireGuard-nyckel (base64 för 32 byte)?
pub fn key_ok(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

/// Kommentaren för ett peer-namn: bara en rad och inga kontrolltecken.
fn comment(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// `host` med `default_port` om porten saknas. En adress som inte är
/// välformad ger en tom sträng.
fn endpoint(host: &str, default_port: u16) -> String {
    let host = host.trim();
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return String::new();
    }
    let (ip, port) = match host.rsplit_once(':') {
        Some((ip, p)) if p.parse::<u16>().is_ok() && !ip.is_empty() => (ip, p.parse::<u16>().unwrap()),
        _ => (host, default_port),
    };
    if ip.parse::<Ipv4Addr>().is_err() || port == 0 {
        return String::new();
    }
    format!("{ip}:{port}")
}

/// Är `s` en IPv4-adress med prefix (t.ex. `10.99.0.1/24`)? Värdbitarna får
/// vara satta, så att det passar både tunneladresser och nät.
pub fn cidr_ok(s: &str) -> bool {
    split_cidr(s).is_some()
}

/// En adress med prefix, t.ex. `10.99.0.1/24` (prefix 0-32).
pub(crate) fn split_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let s = s.trim();
    let (ip, prefix) = s.split_once('/')?;
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    (prefix <= 32).then_some((ip, prefix))
}

/// Nätverksadressen för ett CIDR, med värdbitarna nollade.
pub(crate) fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = split_cidr(s)?;
    Some((Ipv4Addr::from(u32::from(ip) & u32::from(mask(prefix))), prefix))
}

/// En adress utan prefix, eller en enskild värd som `/32`.
fn parse_ip(s: &str) -> Option<(Ipv4Addr, u8)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    match split_cidr(s) {
        Some((ip, prefix)) => Some((ip, prefix)),
        None => s.parse::<Ipv4Addr>().ok().map(|ip| (ip, 32)),
    }
}

/// Nätmasken som en adress för `prefix` bitar.
fn mask(prefix: u8) -> Ipv4Addr {
    let m = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    Ipv4Addr::from(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Appliance, NodeKind, Topology, VpnMode};

    fn key(c: char) -> String {
        let mut s = String::new();
        for _ in 0..43 {
            s.push(c);
        }
        s.push('=');
        s
    }

    fn node(kind: NodeKind, name: &str) -> Node {
        Node {
            machine: None,
            mka: Default::default(),
            id: 1,
            name: name.into(),
            kind,
            pos: [0.0, 0.0],
            appliance: Appliance::None,
            lldp: false,
            flow_export: None,
            ssh: Default::default(),
            metrics: None,
            ns: crate::model::NsConfig::default(),
            switch: crate::model::SwitchConfig::default(),
            vm: crate::model::VmConfig::default(),
            azure: crate::model::AzureConfig::default(),
            aws: Default::default(),
            container: crate::model::ContainerConfig::default(),
        }
    }

    fn gateway(address: &str, networks: &[&str]) -> Node {
        let mut n = node(NodeKind::Router, "gw1");
        let mut s = Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            vpn_address: address.into(),
            ..Service::default()
        };
        s.vpn_networks = networks.iter().map(|x| x.to_string()).collect();
        n.ns.forwarding = true;
        n.ns.services.push(s);
        n
    }

    #[test]
    fn motorerna_och_portarna() {
        let mut s = Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            ..Service::default()
        };
        assert!(is_vpn(&s));
        assert_eq!(port(&s), WIREGUARD_PORT);
        assert_eq!(iface(&s), WIREGUARD_IFACE);
        s.engine = ServiceEngine::Openvpn;
        assert_eq!(port(&s), OPENVPN_PORT);
        assert_eq!(crate::services::port(&s), OPENVPN_PORT);
        assert_eq!(iface(&s), OPENVPN_IFACE);
        assert_eq!(
            crate::services::describe(&s),
            "VPN-gatewayn (OpenVPN) på port 1194"
        );
        s.port = 443;
        assert_eq!(port(&s), 443);
        assert!(program_ok("wg"));
        assert!(program_ok("openvpn"));
        assert!(!program_ok("nginx"));
        assert!(!is_vpn(&Service {
            kind: ServiceKind::Web,
            engine: ServiceEngine::Wireguard,
            ..Service::default()
        }));
        assert_eq!(ServiceEngine::Wireguard.kind(), ServiceKind::Vpn);
        assert_eq!(ServiceEngine::Openvpn.kind(), ServiceKind::Vpn);
        assert!(ServiceEngine::Wireguard.suits(ServiceKind::Vpn));
        assert!(!ServiceEngine::Wireguard.suits(ServiceKind::Web));
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Vpn),
            vec![
                ServiceEngine::Wireguard,
                ServiceEngine::Openvpn,
                ServiceEngine::Strongswan
            ]
        );
        assert_eq!(ServiceKind::Vpn.port(), WIREGUARD_PORT);
        assert_eq!(ServiceKind::Vpn.label(), "VPN-gatewayn");
        assert_eq!(VpnMode::RemoteAccess.label(), "fjärråtkomst");
        assert_eq!(
            serde_json::to_string(&VpnMode::RemoteAccess).unwrap(),
            "\"remote-access\""
        );
        assert!(VpnMode::SiteToSite.is_site_to_site());
    }

    #[test]
    fn tunneladressen_och_naten() {
        let n = gateway("10.99.0.1/24", &["10.20.0.1/24", "10.21.0.0/16", "fel"]);
        let s = &n.ns.services[0];
        assert_eq!(tunnel(s), Some((Ipv4Addr::new(10, 99, 0, 0), 24)));
        assert_eq!(local_address(s), Some(Ipv4Addr::new(10, 99, 0, 1)));
        assert_eq!(
            networks(&s.vpn_networks),
            vec!["10.20.0.0/24".to_string(), "10.21.0.0/16".to_string()]
        );
        let mut bad = s.clone();
        bad.vpn_address = "10.99.0.1/33".into();
        assert_eq!(tunnel(&bad), None);
        bad.vpn_address = "inte en adress".into();
        assert_eq!(tunnel(&bad), None);
        let mut host = s.clone();
        host.vpn_address = "10.99.0.7/32".into();
        assert_eq!(tunnel(&host), Some((Ipv4Addr::new(10, 99, 0, 7), 32)));
        assert_eq!(local_address(&host), Some(Ipv4Addr::new(10, 99, 0, 7)));
    }

    #[test]
    fn openvpn_nyckeln() {
        let secret: Vec<u8> = (0..STATIC_KEY_BYTES).map(|i| i as u8).collect();
        let text = static_key(&secret);
        assert!(text.starts_with("#\n# 2048 bit OpenVPN static key\n#\n"));
        assert!(static_key_ok(&text));
        assert_eq!(text.lines().filter(|l| l.len() == 32).count(), 16);
        assert_eq!(static_key(&secret[..10]), "");
        assert!(!static_key_ok("ingen nyckel"));
        assert!(!static_key_ok(&text.replace('0', "z")));
        assert!(static_key_ok(&format!("{text}mer\n")));
    }

    #[test]
    fn wireguard_konfigurationen() {
        let n = gateway("10.99.0.1/24", &["10.20.0.0/24"]);
        let private = key('a');
        let peers = vec![Peer {
            name: "gw2".into(),
            public_key: key('b'),
            endpoint: "10.98.0.2".into(),
            address: "10.99.0.2".into(),
            networks: vec!["10.21.0.1/24".into(), "fel".into()],
        }];
        let conf = wireguard_config(&n, 0, &private, &peers);
        assert!(conf.contains("# Nätlabb: VPN-gateway (WireGuard) på gw1."));
        assert!(conf.contains("Address = 10.99.0.1/24"));
        assert!(conf.contains("ListenPort = 51820"));
        assert!(conf.contains(&format!("PrivateKey = {private}")));
        assert!(conf.contains("[Peer]"));
        assert!(conf.contains("# gw2"));
        assert!(conf.contains(&format!("PublicKey = {}", key('b'))));
        assert!(conf.contains("Endpoint = 10.98.0.2:51820"));
        assert!(conf.contains("AllowedIPs = 10.99.0.2/32, 10.21.0.0/24"));
        assert!(conf.contains("PersistentKeepalive = 25"));
        assert_eq!(wireguard_config(&n, 0, "kort", &peers), "");
        assert_eq!(
            wireguard_config(&n, 0, &private, &[]).matches("[Peer]").count(),
            0
        );
    }

    #[test]
    fn dåliga_peers_lämnas_bort() {
        let n = gateway("10.99.0.1/24", &[]);
        let private = key('a');
        let peers = vec![
            Peer {
                public_key: "inte en nyckel".into(),
                address: "10.99.0.2".into(),
                ..Peer::default()
            },
            Peer {
                public_key: key('b'),
                address: "fel".into(),
                networks: vec![],
                ..Peer::default()
            },
            Peer {
                public_key: key('c'),
                name: "fd\r\ngo".into(),
                endpoint: "inte en adress".into(),
                address: "10.99.0.3".into(),
                ..Peer::default()
            },
        ];
        let conf = wireguard_config(&n, 0, &private, &peers);
        assert_eq!(conf.matches("[Peer]").count(), 1);
        assert!(conf.contains(&format!("PublicKey = {}", key('c'))));
        assert!(conf.contains("AllowedIPs = 10.99.0.3/32"));
        assert!(!conf.contains("Endpoint ="), "{conf}");
        assert!(!conf.contains('\r'));
    }

    #[test]
    fn openvpn_konfigurationen() {
        let mut n = gateway("10.99.0.1/24", &["10.20.0.0/24"]);
        n.ns.services[0].engine = ServiceEngine::Openvpn;
        let o = OpenvpnOptions {
            secret: "/run/natlabb/svc/gw1/s0/secret.key".into(),
            local_address: "10.99.0.1".into(),
            peer_address: "10.99.0.2".into(),
            remote: String::new(),
            listen: "10.10.0.1".into(),
            peer_networks: vec!["10.20.0.0/24".into(), "fel".into()],
        };
        let conf = openvpn_config(&n, 0, &o);
        assert!(conf.contains("dev tun0"));
        assert!(conf.contains("proto udp"));
        assert!(conf.contains("port 1194"));
        assert!(conf.contains("secret /run/natlabb/svc/gw1/s0/secret.key"));
        assert!(conf.contains("local 10.10.0.1"));
        assert!(conf.contains("ifconfig 10.99.0.1 10.99.0.2"));
        assert!(conf.contains("route 10.20.0.0 255.255.255.0"));
        assert!(conf.contains("cipher AES-256-CBC"));
        assert!(!conf.contains("remote "));
        let mut client = o.clone();
        client.remote = "10.10.0.1".into();
        client.listen = String::new();
        let conf = openvpn_config(&n, 0, &client);
        assert!(conf.contains("remote 10.10.0.1 1194"));
        assert!(conf.contains("nobind"));
        assert!(!conf.contains("local "));
        let mut bad = o.clone();
        bad.local_address = "fel".into();
        assert_eq!(openvpn_config(&n, 0, &bad), "");
        bad = o.clone();
        bad.secret = String::new();
        assert_eq!(openvpn_config(&n, 0, &bad), "");
        bad = client.clone();
        bad.remote = "fel".into();
        assert_eq!(openvpn_config(&n, 0, &bad), "");
    }

    #[test]
    fn openvpn_tunneln_och_kommandona() {
        let (mut t, gw1, gw2, _) = tunnel_lab();
        for id in [gw1, gw2] {
            t.node_mut(id).unwrap().ns.services[0].engine = ServiceEngine::Openvpn;
        }
        let n = t.node(gw1).unwrap();
        let dir = "/run/natlabb/svc/gw1/s0";
        let o = openvpn_options(&t, n, 0, &format!("{dir}/secret.key")).unwrap();
        // gw1 har lägst id och kopplar upp sig mot gw2:s adress på kabeln.
        assert_eq!(o.remote, "10.98.0.2");
        assert_eq!(o.listen, "");
        assert_eq!(o.local_address, "10.99.0.1");
        assert_eq!(o.peer_address, "10.99.0.2");
        assert_eq!(o.peer_networks, ["10.21.0.0/24"]);
        assert_eq!(o.secret, format!("{dir}/secret.key"));
        // Den andra sidan lyssnar på sin egen adress på kabeln.
        let n2 = t.node(gw2).unwrap();
        let dir2 = "/run/natlabb/svc/gw2/s0";
        let o2 = openvpn_options(&t, n2, 0, &format!("{dir2}/secret.key")).unwrap();
        assert_eq!(o2.remote, "");
        assert_eq!(o2.listen, "10.98.0.2");
        assert_eq!(o2.local_address, "10.99.0.2");
        assert_eq!(o2.peer_address, "10.99.0.1");
        assert_eq!(o2.peer_networks, ["10.20.0.0/24"]);

        let key = vec![7u8; STATIC_KEY_BYTES];
        let a = openvpn_setup_argv(&t, n, 0, &key);
        assert_eq!(&a[..4], ["sh", "-c", openvpn_setup_script(), OPENVPN_SETUP_NAME]);
        assert_eq!(a[4], dir);
        assert_eq!(a[5], crate::services::base64(&static_key(&key)));
        assert_eq!(a[6], crate::services::base64(&openvpn_config(n, 0, &o)));
        assert!(openvpn_setup_script().contains("chmod 600"));
        let start = openvpn_start_argv(n, 0);
        assert_eq!(
            &start[..4],
            ["sh", "-c", openvpn_start_script(), OPENVPN_START_NAME]
        );
        assert_eq!(start[4], dir);
        assert!(openvpn_start_script().contains("--writepid \"$d/service.pid\""));
        assert!(openvpn_start_script().contains("--daemon"));
        // Utan den andra sidan blir det ingen tunnel.
        let alone = Topology::default();
        assert!(openvpn_options(&alone, n, 0, "x").is_none());
        assert!(openvpn_setup_argv(&alone, n, 0, &key).is_empty());
        assert_eq!(start.len(), 5);
        // En WireGuard-gateway får inget OpenVPN-kommando.
        let mut wg = n.clone();
        wg.ns.services[0].engine = ServiceEngine::Wireguard;
        assert!(openvpn_start_argv(&wg, 0).is_empty());
        assert!(openvpn_setup_argv(&t, &wg, 0, &key).is_empty());
        match new_static_key() {
            Some(k) => assert_eq!(k.len(), STATIC_KEY_BYTES),
            None => assert!(std::fs::File::open("/dev/urandom").is_err()),
        }
    }

    #[test]
    fn wireguard_nycklar() {
        assert!(key_ok(&key('a')));
        assert!(key_ok(&key('/')));
        assert!(!key_ok(""));
        assert!(!key_ok("kort"));
        assert!(!key_ok(&format!("{} ", key('a'))));
    }

    #[test]
    fn forinstallningen_och_json_rundan() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Vpn, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Router);
        assert!(n.ns.forwarding);
        assert_eq!(n.ns.services.len(), 1);
        let s = &n.ns.services[0];
        assert_eq!(s.kind, ServiceKind::Vpn);
        assert_eq!(s.engine, ServiceEngine::Wireguard);
        assert_eq!(s.vpn_mode, VpnMode::SiteToSite);
        assert_eq!(Appliance::Vpn.label(), "VPN-gateway");
        assert_eq!(Appliance::Vpn.node_kind(), NodeKind::Router);
        assert!(Appliance::ALL.contains(&Appliance::Vpn));

        let json = serde_json::to_string(&t).unwrap();
        let back: Topology = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }

    /// Två VPN-gateways med en kabel mellan sig (tunneln). Bara `vpn_address`
    /// och `vpn_networks` skiljer dem.
    fn tunnel_lab() -> (Topology, NodeId, NodeId, crate::model::LinkId) {
        let mut t = Topology::default();
        let gw1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(gw1).unwrap().name = "gw1".into();
        let gw2 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(gw2).unwrap().name = "gw2".into();
        for (id, addr, net) in [
            (gw1, "10.99.0.1/24", "10.20.0.0/24"),
            (gw2, "10.99.0.2/24", "10.21.0.0/24"),
        ] {
            t.node_mut(id).unwrap().ns.forwarding = true;
            t.node_mut(id).unwrap().ns.services = vec![Service {
                kind: ServiceKind::Vpn,
                engine: ServiceEngine::Wireguard,
                vpn_address: addr.into(),
                vpn_networks: vec![net.into()],
                ..Service::default()
            }];
        }
        let l = t.add_link(gw1, gw2);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth1".into();
        link.a.iface.addrs = vec!["10.98.0.1/24".into()];
        link.b.iface.name = "eth1".into();
        link.b.iface.addrs = vec!["10.98.0.2/24".into()];
        (t, gw1, gw2, l)
    }

    fn tunnel_keys(a: NodeId, b: NodeId) -> Vec<Gateway> {
        vec![
            Gateway {
                node: a,
                index: 0,
                keys: Keypair {
                    private: key('a'),
                    public: key('b'),
                },
            },
            Gateway {
                node: b,
                index: 0,
                keys: Keypair {
                    private: key('c'),
                    public: key('d'),
                },
            },
        ]
    }

    #[test]
    fn kabeln_mellan_tva_gateways_ar_en_tunnel() {
        let (t, gw1, gw2, _) = tunnel_lab();
        let gws = tunnel_keys(gw1, gw2);
        let n = t.node(gw1).unwrap();
        let list = peers(&t, n, 0, &gws);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "gw2");
        assert_eq!(list[0].public_key, key('d'));
        assert_eq!(list[0].endpoint, "10.98.0.2:51820");
        assert_eq!(list[0].address, "10.99.0.2");
        assert_eq!(list[0].networks, vec!["10.21.0.0/24".to_string()]);
        // Konfigurationen och de fasta kommandona.
        let conf = wireguard_config(n, 0, &key('a'), &list);
        assert!(conf.contains("Address = 10.99.0.1/24"));
        assert!(conf.contains(&format!("PublicKey = {}", key('d'))));
        assert!(conf.contains("Endpoint = 10.98.0.2:51820"));
        assert!(conf.contains("AllowedIPs = 10.99.0.2/32, 10.21.0.0/24"));
        let a = setup_argv(&t, n, 0, &gws);
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), SETUP_NAME]);
        assert_eq!(a[4], "/run/natlabb/svc/gw1/s0");
        assert_eq!(a[5], crate::services::base64(&conf));
        assert!(setup_script().contains("chmod 600 \"$d/wg0.conf\""));
        assert_eq!(
            start_argv(n, 0),
            ["wg-quick", "up", "/run/natlabb/svc/gw1/s0/wg0.conf"]
                .map(String::from)
                .to_vec()
        );
        assert_eq!(
            stop_argv("gw1", &n.ns.services[0], 0),
            ["wg-quick", "down", "/run/natlabb/svc/gw1/s0/wg0.conf"]
                .map(String::from)
                .to_vec()
        );
        // Utan den andra sidans nycklar blir det ingen tunnel.
        assert!(peers(&t, n, 0, &[]).is_empty());
        assert!(setup_argv(&t, n, 0, &[]).is_empty());
    }

    #[test]
    fn motorn_och_nycklarna() {
        assert!(is_wireguard(&Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            ..Service::default()
        }));
        assert!(!is_wireguard(&Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Openvpn,
            ..Service::default()
        }));
        assert!(!is_wireguard(&Service {
            kind: ServiceKind::Web,
            engine: ServiceEngine::Wireguard,
            ..Service::default()
        }));
        // Nyckelparet skapas bara när wireguard-tools finns.
        match keypair() {
            Some(k) => {
                assert!(key_ok(&k.private) && key_ok(&k.public));
                assert_ne!(k.private, k.public);
            }
            None => assert!(crate::deps::find_in_path("wg").is_none()),
        }
        // Listan är tom när `wg` saknas.
        let (t, ..) = tunnel_lab();
        let gws = gateways(&t);
        if crate::deps::find_in_path("wg").is_some() {
            assert_eq!(gws.len(), 2);
            assert!(gws.iter().all(|g| key_ok(&g.keys.public)));
        } else {
            assert!(gws.is_empty());
        }
    }

    #[test]
    fn problemen_vid_tunneln() {
        let (mut t, gw1, _, link) = tunnel_lab();
        let n = t.node(gw1).unwrap().clone();
        assert!(problems(&t, &n, 0).is_empty());
        // Felformad tunneladress och felformat nät.
        let mut bad = n.clone();
        bad.ns.services[0].vpn_address = "fel".into();
        bad.ns.services[0].vpn_networks = vec!["också fel".into()];
        let p = problems(&t, &bad, 0);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("Tunneladressen") && p[1].contains("giltigt nät"));
        // En gateway utan kabel till en annan gateway blir ingen tunnel.
        let mut lone = node(NodeKind::Router, "lonely");
        lone.id = 9;
        lone.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            vpn_address: "10.99.0.9/24".into(),
            ..Service::default()
        }];
        let mut t2 = Topology::default();
        t2.nodes.push(lone.clone());
        let p = problems(&t2, &lone, 0);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("ingen kabel"));
        // Kabeln till den andra gatewayn har ingen adress där.
        t.link_mut(link).unwrap().b.iface.addrs.clear();
        let p = problems(&t, &n, 0);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("ingen IPv4-adress"));
        // Två gateways med samma tunneladress varnas en gång.
        let (mut t3, gw, gw2, _) = tunnel_lab();
        t3.node_mut(gw2).unwrap().ns.services[0].vpn_address = "10.99.0.1/24".into();
        let n = t3.node(gw).unwrap().clone();
        let p = problems(&t3, &n, 0);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("samma tunneladress"));
        // Fjärråtkomst bygger ingen tunnel mellan två gateways.
        let mut ra = n.clone();
        ra.ns.services[0].vpn_mode = VpnMode::RemoteAccess;
        assert!(problems(&t3, &ra, 0).is_empty());
        // OpenVPN-gatewayn kontrolleras på samma sätt.
        let (mut t4, a, b, link4) = tunnel_lab();
        for id in [a, b] {
            t4.node_mut(id).unwrap().ns.services[0].engine = ServiceEngine::Openvpn;
        }
        let n = t4.node(a).unwrap().clone();
        assert!(problems(&t4, &n, 0).is_empty());
        t4.link_mut(link4).unwrap().b.iface.addrs.clear();
        let p = problems(&t4, &n, 0);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("ingen IPv4-adress"));
    }

    #[test]
    fn kabeln_som_ritas_som_en_tunnel() {
        let (mut t, gw1, gw2, link) = tunnel_lab();
        assert!(link_is_tunnel(&t, t.link(link).unwrap()));
        // En dator utan VPN-tjänst gör ingen tunnel.
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let l = t.add_link(gw1, pc);
        assert!(!link_is_tunnel(&t, t.link(l).unwrap()));
        // Fjärråtkomst kopplar ihop en dator, inte två gateways.
        t.node_mut(gw2).unwrap().ns.services[0].vpn_mode = VpnMode::RemoteAccess;
        assert!(!link_is_tunnel(&t, t.link(link).unwrap()));
        // Olika motorer blir inte en tunnel.
        t.node_mut(gw2).unwrap().ns.services[0].vpn_mode = VpnMode::SiteToSite;
        t.node_mut(gw2).unwrap().ns.services[0].engine = ServiceEngine::Openvpn;
        assert!(!link_is_tunnel(&t, t.link(link).unwrap()));
        // En kabel till en nod som inte finns ritas som en vanlig kabel.
        let mut gone = t.link(link).unwrap().clone();
        gone.b.node = 99;
        assert!(!link_is_tunnel(&t, &gone));
    }

    #[test]
    fn handskakningen_i_liveinfon() {
        let g = gateway("10.99.0.1/24", &[]);
        assert_eq!(
            handshake_argv(&g.name, &g.ns.services[0]),
            [
                "ip",
                "netns",
                "exec",
                "gw1",
                "wg",
                "show",
                "wg0",
                "latest-handshakes"
            ]
            .map(String::from)
            .to_vec()
        );
        let mut o = g.clone();
        o.ns.services[0].engine = ServiceEngine::Openvpn;
        assert!(handshake_argv(&o.name, &o.ns.services[0]).is_empty());

        // Ingen peer har handskakat, eller tiden är noll.
        assert_eq!(handshake_text("", 100), "ingen handskakning än");
        assert_eq!(handshake_text("abc=\t0\n", 100), "ingen handskakning än");
        assert_eq!(handshake_text("abc=\n", 100), "ingen handskakning än");
        // Den senaste tiden bland peerarna.
        assert_eq!(handshake_text("abc=\t90\n", 100), "senast för 10 s sedan");
        assert_eq!(
            handshake_text("abc=\t40\ndef=\t30\n", 100),
            "senast för 1 min sedan"
        );
        assert_eq!(handshake_text("abc=\t100\n", 4600), "senast för 1 tim sedan");
        assert_eq!(handshake_text("abc=\t100\n", 86_500), "senast för 1 dygn sedan");
        // En klocka som går före säger nyss i stället för negativ tid.
        assert_eq!(handshake_text("abc=\t200\n", 100), "nyss");
    }

    #[test]
    fn gamla_labbfiler_laddas() {
        let json = r#"{"nodes":[{"id":1,"name":"pc1","kind":"Pc","pos":[0.0,0.0],
            "ns":{"services":[{"kind":"vpn","engine":"openvpn"}]}}]}"#;
        let t: Topology = serde_json::from_str(json).unwrap();
        let s = &t.node(1).unwrap().ns.services[0];
        assert_eq!(s.kind, ServiceKind::Vpn);
        assert_eq!(s.vpn_mode, VpnMode::SiteToSite);
        assert!(s.vpn_address.is_empty());
        assert!(s.vpn_networks.is_empty());
        assert!(s.vpn_gateway.is_empty());
    }
}
