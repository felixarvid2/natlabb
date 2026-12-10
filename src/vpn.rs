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

use crate::model::{Node, Service, ServiceEngine, ServiceKind};
use std::net::Ipv4Addr;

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
}

/// Är `s` en VPN-gateway med WireGuard eller OpenVPN?
pub fn is_vpn(s: &Service) -> bool {
    s.kind == ServiceKind::Vpn && matches!(s.engine, ServiceEngine::Wireguard | ServiceEngine::Openvpn)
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
    let remote = endpoint(&o.remote, port(s));
    if !remote.is_empty() {
        out.push_str(&format!("remote {remote}\n"));
        out.push_str("nobind\n");
    } else if o.listen.parse::<Ipv4Addr>().is_ok() {
        out.push_str(&format!("local {}\n", o.listen));
    }
    out.push_str(&format!("ifconfig {} {}\n", o.local_address, o.peer_address));
    for net in networks(&s.vpn_networks) {
        if let Some((a, prefix)) = parse_cidr(&net) {
            let mask = mask(prefix);
            out.push_str(&format!("route {a} {mask}\n"));
        }
    }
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

/// En adress med prefix, t.ex. `10.99.0.1/24` (prefix 0-32).
fn split_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let s = s.trim();
    let (ip, prefix) = s.split_once('/')?;
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    (prefix <= 32).then_some((ip, prefix))
}

/// Nätverksadressen för ett CIDR, med värdbitarna nollade.
fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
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
            id: 1,
            name: name.into(),
            kind,
            pos: [0.0, 0.0],
            appliance: Appliance::None,
            ns: crate::model::NsConfig::default(),
            switch: crate::model::SwitchConfig::default(),
            vm: crate::model::VmConfig::default(),
            azure: crate::model::AzureConfig::default(),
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
            vec![ServiceEngine::Wireguard, ServiceEngine::Openvpn]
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
        };
        let conf = openvpn_config(&n, 0, &o);
        assert!(conf.contains("dev tun0"));
        assert!(conf.contains("proto udp"));
        assert!(conf.contains("port 1194"));
        assert!(conf.contains("secret /run/natlabb/svc/gw1/s0/secret.key"));
        assert!(conf.contains("local 10.10.0.1"));
        assert!(conf.contains("ifconfig 10.99.0.1 10.99.0.2"));
        assert!(conf.contains("route 10.20.0.0 255.255.255.0"));
        assert!(!conf.contains("remote "));
        let mut client = o.clone();
        client.remote = "10.10.0.1".into();
        client.listen = String::new();
        let conf = openvpn_config(&n, 0, &client);
        assert!(conf.contains("remote 10.10.0.1:1194"));
        assert!(conf.contains("nobind"));
        assert!(!conf.contains("local "));
        let mut bad = o.clone();
        bad.local_address = "fel".into();
        assert_eq!(openvpn_config(&n, 0, &bad), "");
        bad = o.clone();
        bad.secret = String::new();
        assert_eq!(openvpn_config(&n, 0, &bad), "");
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
