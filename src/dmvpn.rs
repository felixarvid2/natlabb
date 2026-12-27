//! DMVPN (fas 3): ett nav och flera kontor som hittar varandra direkt.
//!
//! Varje nod har ett multipunktsgränssnitt (mGRE, `ns.dmvpn`) och kör FRR:s
//! `nhrpd`. Kontoren registrerar sin underlagsadress hos navet (NHRP). Trafik
//! mellan två kontor går först genom navet, som säger till avsändaren att det
//! finns en kortare väg (`ip nhrp redirect`, via NFLOG-regeln i navet);
//! kontoret frågar då efter den andra sidans adress och skickar därefter direkt
//! (`ip nhrp shortcut`). Multicast (OSPF) har ingen adress i mGRE och plockas
//! därför upp av en NFLOG-regel, som `nhrpd` skickar vidare till grannarna.
//!
//! Med `ipsec` krypteras GRE-paketen av samma `charon` som för GRE-tunnlarna,
//! med en fälla mot vilken adress som helst, så att kontoren kan förhandla
//! direkt med varandra.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::gre::{self, parse_cidr};
use crate::model::{Node, NodeId, Topology};

/// NFLOG-gruppen för navets uppmaningar om genvägar.
pub const REDIRECT_GROUP: u16 = 1;
/// NFLOG-gruppen för multicast som ska skickas till grannarna.
pub const MULTICAST_GROUP: u16 = 224;
/// Hur länge en registrering gäller när inget annat sagts.
pub const HOLDTIME: u32 = 600;
/// Längsta lösenordet i NHRP.
pub const PASSWORD_MAX: usize = 8;
/// Namnet på nftables-tabellen.
pub const TABLE: &str = "natlabb_dmvpn";

/// Nodens roll.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Role {
    /// Navet (NHRP-servern).
    #[serde(rename = "nav")]
    Hub,
    /// Ett kontor, som registrerar sig hos navet.
    #[default]
    #[serde(rename = "kontor")]
    Spoke,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Hub => "Nav",
            Role::Spoke => "Kontor",
        }
    }
}

/// DMVPN i en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Dmvpn {
    #[serde(default)]
    pub role: Role,
    /// Gränssnittets namn, t.ex. `dmvpn0`.
    pub tunnel: String,
    /// Den inre adressen med nätets prefix, t.ex. `10.255.0.2/24`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// Inre IPv6-adress med nätets prefix, t.ex. `fd00:ff::2/64`. Tom = bara
    /// IPv4. IPv6 går genom tunneln över samma IPv4-underlag.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address6: String,
    /// Gränssnittet mot underlaget, med en fast adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local: String,
    /// Navets adress i underlaget (kontor).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_underlay: String,
    /// Navets inre adress (kontor). Tom = lärs vid registreringen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_address: String,
    /// NHRP:s nät-id, samma i hela nätet. 0 = 1.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_id: u32,
    /// GRE-nyckel, samma i hela nätet. 0 = ingen.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key: u32,
    /// NHRP-lösenord, högst 8 tecken. Tomt = inget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Sekunder en registrering gäller. 0 = 600.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub holdtime: u32,
    /// Kryptera med IPsec (transportläge).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipsec: bool,
    /// Förhandsdelad nyckel till IPsec, samma i hela nätet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub psk: String,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

impl Dmvpn {
    pub fn network_id(&self) -> u32 {
        self.network_id.max(1)
    }

    pub fn holdtime(&self) -> u32 {
        match self.holdtime {
            0 => HOLDTIME,
            x => x,
        }
    }

    pub fn mtu(&self) -> u16 {
        match (self.ipsec, self.key) {
            (true, _) => gre::MTU_IPSEC,
            (false, 0) => gre::MTU,
            (false, _) => gre::MTU - 4,
        }
    }
}

/// Går lösenordet att skriva i nhrpd:s fil?
pub fn password_ok(p: &str) -> bool {
    p.len() <= PASSWORD_MAX
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// DMVPN så som det byggs, med adresserna tolkade.
#[derive(Clone, Debug)]
pub struct Built {
    pub role: Role,
    pub tunnel: String,
    /// Den inre adressen och nätets prefixlängd.
    pub address: (Ipv4Addr, u8),
    pub address6: Option<(Ipv6Addr, u8)>,
    /// Navets inre IPv6-adress (kontor), ur navet i ritningen.
    pub hub_address6: Option<Ipv6Addr>,
    /// Gränssnittet och adressen i underlaget.
    pub iface: String,
    pub local: Ipv4Addr,
    pub hub_underlay: Option<Ipv4Addr>,
    pub hub_address: Option<Ipv4Addr>,
    pub network_id: u32,
    pub key: u32,
    pub mtu: u16,
    pub ipsec: bool,
    pub psk: String,
}

/// Det som går att bygga. `None` när inställningen saknas eller inte går att
/// tolka (då säger `problems` varför).
pub fn built(t: &Topology, n: &Node) -> Option<Built> {
    let d = n.ns.dmvpn.as_ref().filter(|_| gre::capable(n))?;
    let tunnel = d.tunnel.trim();
    if !gre::name_ok(tunnel) || n.ns.gre.iter().any(|g| g.name.trim() == tunnel) {
        return None;
    }
    let address = parse_cidr(&d.address)?;
    let (iface, local) = gre::underlay(t, n, &d.local)?;
    let hub_underlay = d.hub_underlay.trim().parse().ok();
    if d.role == Role::Spoke && hub_underlay.is_none() {
        return None;
    }
    let address6 = gre::inner6(n, &d.address6);
    let hub_address6 = hub_underlay
        .filter(|_| d.role == Role::Spoke && address6.is_some())
        .and_then(|ip| gre::owner_of(t, ip))
        .and_then(|id| t.node(id))
        .and_then(|h| gre::inner6(h, &h.ns.dmvpn.as_ref()?.address6))
        .map(|a| a.0);
    Some(Built {
        role: d.role,
        tunnel: tunnel.to_string(),
        address,
        address6,
        hub_address6,
        iface,
        local,
        hub_underlay: hub_underlay.filter(|_| d.role == Role::Spoke),
        hub_address: d
            .hub_address
            .trim()
            .parse()
            .ok()
            .filter(|_| d.role == Role::Spoke),
        network_id: d.network_id(),
        key: d.key,
        mtu: d.mtu(),
        ipsec: d.ipsec && crate::ipsec::psk_ok(&d.psk),
        psk: d.psk.clone(),
    })
}

/// Tunnelns gränssnitt, som routingen ser det.
pub fn tunnel_iface(n: &Node) -> Option<(String, Vec<String>)> {
    let d = n.ns.dmvpn.as_ref().filter(|_| gre::capable(n))?;
    let tunnel = d.tunnel.trim();
    (gre::name_ok(tunnel) && parse_cidr(&d.address).is_some()).then(|| {
        let mut addrs = vec![d.address.trim().to_string()];
        if gre::inner6(n, &d.address6).is_some() {
            addrs.push(d.address6.trim().to_string());
        }
        (tunnel.to_string(), addrs)
    })
}

/// nftables i nodens namnrymd: MSS genom tunneln, multicast till `nhrpd` och
/// navets uppmaningar om genvägar.
fn nft_script(b: &Built) -> String {
    let t = &b.tunnel;
    let redirect = if b.role == Role::Hub {
        format!(
            "    iifname \"{t}\" oifname \"{t}\" meter nl_redirect {{ ip saddr . ip daddr limit rate 4/minute burst 1 packets }} log group {REDIRECT_GROUP} snaplen 128\n"
        )
    } else {
        String::new()
    };
    let mut script = format!(
        "table ip {TABLE} {{\n  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n    oifname \"{t}\" tcp flags syn tcp option maxseg size set rt mtu\n{redirect}  }}\n  chain output {{\n    type filter hook output priority filter; policy accept;\n    oifname \"{t}\" ip daddr 224.0.0.0/24 log group {MULTICAST_GROUP} drop\n  }}\n}}\n"
    );
    if b.address6.is_some() {
        script += &format!(
            "table ip6 {TABLE} {{\n  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n    oifname \"{t}\" tcp flags syn tcp option maxseg size set rt mtu\n  }}\n}}\n"
        );
    }
    script
}

/// Kommandona i nodens namnrymd, efter adresserna på kablarna och före rutterna.
/// Tunneln skapas med `dev` och utan `local`: `nhrpd` ändrar annars bort den.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let Some(b) = built(t, n) else {
        return Vec::new();
    };
    let strs = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let ttl = gre::TTL.to_string();
    let mut add = strs(&[
        "ip", "link", "add", "name", &b.tunnel, "type", "gre", "dev", &b.iface, "ttl", &ttl,
    ]);
    if b.key > 0 {
        add.push("key".into());
        add.push(b.key.to_string());
    }
    // Navets nät går rakt ut genom tunneln; grannarnas adresser löser NHRP upp.
    let (a, len) = b.address;
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    let net = format!("{}/{len}", Ipv4Addr::from(u32::from(a) & mask));
    let mut out = vec![add];
    if b.address6.is_some() {
        // Ingen länklokal adress: med en egen sådan registrerar nhrpd i FRR 8
        // inte den globala adressen (mätt).
        let gen_off = format!("net.ipv6.conf.{}.addr_gen_mode=1", b.tunnel);
        out.push(strs(&["sysctl", "-qw", &gen_off]));
    }
    out.push(strs(&["ip", "addr", "add", &format!("{a}/32"), "dev", &b.tunnel]));
    out.push(strs(&[
        "ip",
        "link",
        "set",
        &b.tunnel,
        "mtu",
        &b.mtu.to_string(),
        "up",
    ]));
    if let Some((a6, len6)) = b.address6 {
        out.push(strs(&[
            "ip",
            "-6",
            "addr",
            "add",
            &format!("{a6}/128"),
            "dev",
            &b.tunnel,
            "nodad",
        ]));
        if len6 < 128 {
            let mask = u128::MAX.checked_shl(128 - u32::from(len6)).unwrap_or(0);
            let net = format!("{}/{len6}", Ipv6Addr::from(u128::from(a6) & mask));
            out.push(strs(&["ip", "-6", "route", "add", &net, "dev", &b.tunnel]));
        }
    }
    if len < 32 {
        out.push(strs(&["ip", "route", "add", &net, "dev", &b.tunnel]));
    }
    out.push(strs(&["nft", &nft_script(&b)]));
    out
}

/// Konfigurationen för nodens `nhrpd`.
pub fn nhrpd_conf(t: &Topology, n: &Node) -> Option<String> {
    let b = built(t, n)?;
    let d = n.ns.dmvpn.as_ref()?;
    let mut top = format!(
        "! Nätlabb: nhrpd på {name}.\nhostname {name}\nnhrp multicast-nflog-group {MULTICAST_GROUP}\n",
        name = crate::frr::host_name(&n.name)
    );
    let mut lines = vec![
        format!("ip nhrp network-id {}", b.network_id),
        format!("ip nhrp holdtime {}", d.holdtime()),
        "ip nhrp registration no-unique".to_string(),
    ];
    if !d.password.is_empty() && password_ok(&d.password) {
        lines.push(format!("ip nhrp authentication {}", d.password));
    }
    match b.role {
        Role::Hub => {
            top.push_str(&format!("nhrp nflog-group {REDIRECT_GROUP}\n"));
            lines.push("ip nhrp redirect".into());
            lines.push("ip nhrp map multicast dynamic".into());
        }
        Role::Spoke => {
            let hub = b.hub_underlay?;
            let inner = b.hub_address.map_or_else(|| "dynamic".into(), |a| a.to_string());
            lines.push("ip nhrp shortcut".into());
            lines.push(format!("ip nhrp nhs {inner} nbma {hub}"));
            lines.push(format!("ip nhrp map multicast {hub}"));
        }
    }
    // Samma inställningar för IPv6, med navets IPv6-adress. Utan redirect och
    // shortcut: genvägar för IPv6 bildas inte i FRR 8.4 eller 10.7 (svaret på
    // frågan når aldrig kontoret som frågade), så IPv6 går via navet.
    if b.address6.is_some() {
        let six: Vec<String> = lines
            .iter()
            .filter(|l| !l.ends_with("nhrp redirect") && !l.ends_with("nhrp shortcut"))
            .filter_map(|l| {
                let l = l.replacen("ip nhrp ", "ipv6 nhrp ", 1);
                if !l.contains(" nhs ") {
                    return Some(l);
                }
                let hub = b.hub_underlay?;
                let inner = b.hub_address6.map_or_else(|| "dynamic".into(), |a| a.to_string());
                Some(format!("ipv6 nhrp nhs {inner} nbma {hub}"))
            })
            .collect();
        lines.extend(six);
    }
    lines.push(format!("tunnel source {}", b.iface));
    let body: String = lines.iter().map(|l| format!(" {l}\n")).collect();
    Some(format!("{top}!\ninterface {}\n{body}exit\n", b.tunnel))
}

/// Navet för kontoret: noden med adressen `hub_underlay`.
pub fn hub_of(t: &Topology, b: &Built) -> Option<NodeId> {
    gre::owner_of(t, b.hub_underlay?)
}

/// Noderna i samma DMVPN-nät som `b` (navet och dess kontor).
pub fn members(t: &Topology, hub: NodeId) -> Vec<(NodeId, Built)> {
    let Some(center) = t.node(hub).and_then(|n| built(t, n)) else {
        return Vec::new();
    };
    t.nodes
        .iter()
        .filter_map(|n| built(t, n).map(|b| (n.id, b)))
        .filter(|(id, b)| *id == hub || (b.role == Role::Spoke && b.hub_underlay == Some(center.local)))
        .collect()
}

/// Kopplingarna att rita: navet till varje kontor.
pub fn overlays(t: &Topology) -> Vec<(NodeId, NodeId, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let Some(b) = built(t, n) else { continue };
        let Some(hub) = hub_of(t, &b) else { continue };
        let label = if b.ipsec { "DMVPN + IPsec" } else { "DMVPN" };
        out.push((n.id, hub, label.to_string()));
    }
    out
}

/// Skriptet som läser NHRP-cachen och genvägarna: `$1` är nodens FRR-katalog.
pub fn nhrp_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser NHRP-cachen från nodens nhrpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip nhrp cache" -c "show ip nhrp shortcut"
"#
}

/// Skriptet som läser `show dmvpn` (grannarna med underlag och IPsec).
pub fn dmvpn_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser DMVPN-grannarna från nodens nhrpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show dmvpn"
"#
}

/// Samma för IPv6.
pub fn nhrp6_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser NHRP-cachen för IPv6 från nodens nhrpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ipv6 nhrp cache" -c "show ipv6 nhrp shortcut"
"#
}

fn show(script: &str, node: &str) -> Vec<String> {
    [
        "sh",
        "-c",
        script,
        crate::frr::SHOW_NAME,
        &crate::frr::node_dir(node),
    ]
    .map(String::from)
    .to_vec()
}

/// argv som visar NHRP-cachen och genvägarna.
pub fn nhrp_argv(node: &str) -> Vec<String> {
    show(nhrp_script(), node)
}

/// argv som visar NHRP-cachen och genvägarna för IPv6.
pub fn nhrp6_argv(node: &str) -> Vec<String> {
    show(nhrp6_script(), node)
}

/// argv som visar DMVPN-grannarna.
pub fn dmvpn_argv(node: &str) -> Vec<String> {
    show(dmvpn_script(), node)
}

/// Problemen i DMVPN-inställningarna: (nod, text, fel eller varning).
pub fn problems(t: &Topology) -> Vec<(NodeId, String, bool)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let Some(d) = &n.ns.dmvpn else { continue };
        let name = &n.name;
        let mut err = |m: String| out.push((n.id, m, true));
        if !gre::capable(n) {
            err(format!(
                "DMVPN kan bara byggas på en router, värd eller dator med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        let tun = d.tunnel.trim();
        if !gre::name_ok(tun) {
            err(format!(
                "DMVPN i {name}: tunnelnamnet \"{tun}\" går inte att använda."
            ));
        } else if n.ns.gre.iter().any(|g| g.name.trim() == tun)
            || gre::cable_ifaces(t, n).iter().any(|c| c.0 == tun)
        {
            err(format!(
                "DMVPN i {name}: det finns redan ett gränssnitt som heter {tun}."
            ));
        }
        if parse_cidr(&d.address).is_none() {
            err(format!(
                "DMVPN i {name}: den inre adressen ska skrivas med nätets prefix, t.ex. 10.255.0.2/24."
            ));
        }
        if gre::underlay(t, n, &d.local).is_none() {
            err(format!(
                "DMVPN i {name}: källan \"{}\" är inget gränssnitt med en fast adress.",
                d.local.trim()
            ));
        }
        if !password_ok(&d.password) {
            err(format!(
                "DMVPN i {name}: NHRP-lösenordet får ha högst 8 tecken (a-z, 0-9, . _ -)."
            ));
        }
        if d.ipsec && !crate::ipsec::psk_ok(&d.psk) {
            err(format!(
                "DMVPN i {name}: IPsec kräver en förhandsdelad nyckel med 8-64 tecken (a-z, 0-9, . _ -)."
            ));
        }
        if d.ipsec && (gre::uses_gre(n) || crate::ipsec::service_index(n).is_some()) {
            err(format!(
                "{name} kan inte ha DMVPN med IPsec tillsammans med GRE-tunnlar eller en IPsec-gateway."
            ));
        }
        if d.role == Role::Spoke && d.hub_underlay.trim().parse::<Ipv4Addr>().is_err() {
            err(format!("DMVPN i {name}: ange navets IPv4-adress i underlaget."));
        }
        if !d.address6.trim().is_empty() {
            if gre::parse_cidr6(&d.address6).is_none() {
                err(format!(
                    "DMVPN i {name}: den inre IPv6-adressen ska skrivas med nätets prefix, t.ex. fd00:ff::2/64."
                ));
            } else if n.ns.disable_ipv6 {
                err(format!(
                    "DMVPN i {name} har en IPv6-adress men IPv6 är avstängt i enheten."
                ));
            }
            if n.ns
                .routing
                .ospf
                .as_ref()
                .is_some_and(|o| o.ifaces.iter().any(|i| i.iface.trim() == tun))
            {
                out.push((
                    n.id,
                    format!("DMVPN i {name}: OSPFv3 får inga grannar genom tunneln. Använd statiska rutter eller BGP för IPv6."),
                    false,
                ));
            }
        }
        let Some(b) = built(t, n) else { continue };
        if !d.password.is_empty() {
            out.push((
                n.id,
                format!("DMVPN i {name}: FRR före 10 kan inte kontrollera NHRP-lösenordet. Det används bara med FRR 10."),
                false,
            ));
        }
        if d.ipsec && !crate::ipsec::installed() {
            out.push((
                n.id,
                format!("strongSwan är inte installerat, så DMVPN i {name} krypteras inte. Installera strongswan-charon och strongswan-swanctl."),
                false,
            ));
        }
        if b.role == Role::Hub {
            continue;
        }
        let hub = hub_of(t, &b).and_then(|id| t.node(id));
        let other = hub.and_then(|h| built(t, h).map(|x| (h, x, h.ns.dmvpn.as_ref())));
        let Some((hub, h, Some(hd))) = other.filter(|(_, h, _)| h.role == Role::Hub) else {
            out.push((
                n.id,
                format!(
                    "DMVPN i {name}: {} hör inte till något nav i ritningen.",
                    d.hub_underlay.trim()
                ),
                false,
            ));
            continue;
        };
        let hn = &hub.name;
        let mut bad = |m: String| out.push((n.id, m, true));
        if h.network_id != b.network_id || h.key != b.key {
            bad(format!(
                "DMVPN i {name}: nät-id och GRE-nyckel ska vara samma som i navet {hn}."
            ));
        }
        if h.ipsec != b.ipsec || (b.ipsec && h.psk != b.psk) {
            bad(format!(
                "DMVPN i {name}: IPsec-inställningarna är inte samma som i navet {hn}."
            ));
        }
        if hd.password != d.password {
            bad(format!(
                "DMVPN i {name}: NHRP-lösenordet är inte samma som i navet {hn}."
            ));
        }
        if h.address.1 != b.address.1 || !gre::in_net(h.address.0, h.address.1, b.address.0) {
            bad(format!(
                "DMVPN i {name}: den inre adressen ligger inte i navets nät."
            ));
        }
        if let Some((a6, len6)) = b.address6 {
            let mask = u128::MAX.checked_shl(128 - u32::from(len6)).unwrap_or(0);
            if !h
                .address6
                .is_some_and(|(x, l)| l == len6 && u128::from(x) & mask == u128::from(a6) & mask)
            {
                bad(format!(
                    "DMVPN i {name}: navet {hn} ska ha en IPv6-adress i samma nät i tunneln."
                ));
            }
        }
        if b.hub_address.is_some_and(|a| a != h.address.0) {
            bad(format!("DMVPN i {name}: navets inre adress är {}.", h.address.0));
        }
    }
    // Två kontor får inte ha samma inre IPv6-adress.
    let six: Vec<(NodeId, Ipv6Addr)> = t
        .nodes
        .iter()
        .filter_map(|n| built(t, n).and_then(|b| Some((n.id, b.address6?.0))))
        .collect();
    for (i, (id, a)) in six.iter().enumerate() {
        if six[..i].iter().any(|(_, o)| o == a) {
            let name = t.node(*id).map_or("?", |n| n.name.as_str());
            out.push((
                *id,
                format!("DMVPN i {name}: den inre adressen {a} används redan."),
                true,
            ));
        }
    }
    // Två kontor får inte ha samma inre adress.
    let all: Vec<(NodeId, Built)> = t
        .nodes
        .iter()
        .filter_map(|n| built(t, n).map(|b| (n.id, b)))
        .collect();
    for (i, (id, b)) in all.iter().enumerate() {
        if all[..i]
            .iter()
            .any(|(_, o)| o.address.0 == b.address.0 && o.network_id == b.network_id)
        {
            let name = t.node(*id).map_or("?", |n| n.name.as_str());
            out.push((
                *id,
                format!("DMVPN i {name}: den inre adressen {} används redan.", b.address.0),
                true,
            ));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::NodeKind;

    /// Ett nav och två kontor runt en router, utan routing.
    pub(crate) fn lab() -> (Topology, [NodeId; 3]) {
        let mut t = Topology::default();
        let core = t.add_node(NodeKind::Router, [200.0, 0.0]);
        let ids: [NodeId; 3] = std::array::from_fn(|i| {
            let r = t.add_node(NodeKind::Router, [i as f32 * 100.0, 100.0]);
            t.add_link(r, core);
            let l = t.links_of(r).next().map(|l| l.id).unwrap();
            let l = t.link_mut(l).unwrap();
            l.a.iface.addrs = vec![format!("192.0.2.{}/30", i * 4 + 1)];
            l.b.iface.addrs = vec![format!("192.0.2.{}/30", i * 4 + 2)];
            r
        });
        for (i, id) in ids.iter().enumerate() {
            let n = t.node_mut(*id).unwrap();
            n.ns.gateway = format!("192.0.2.{}", i * 4 + 2);
            n.ns.dmvpn = Some(Dmvpn {
                role: if i == 0 { Role::Hub } else { Role::Spoke },
                tunnel: "dmvpn0".into(),
                address: format!("10.255.0.{}/24", i + 1),
                local: "eth0".into(),
                hub_underlay: if i == 0 { String::new() } else { "192.0.2.1".into() },
                hub_address: if i == 0 {
                    String::new()
                } else {
                    "10.255.0.1".into()
                },
                key: 7,
                password: "hemlig".into(),
                ..Dmvpn::default()
            });
        }
        (t, ids)
    }

    #[test]
    fn navet_och_kontoren_byggs_olika() {
        let (t, [hub, a, _]) = lab();
        let argv = plan_argv(&t, t.node(hub).unwrap());
        assert_eq!(
            argv[0].join(" "),
            "ip link add name dmvpn0 type gre dev eth0 ttl 64 key 7"
        );
        assert_eq!(argv[1].join(" "), "ip addr add 10.255.0.1/32 dev dmvpn0");
        assert_eq!(argv[3].join(" "), "ip route add 10.255.0.0/24 dev dmvpn0");
        assert!(argv[4][1].contains("log group 1") && argv[4][1].contains("log group 224 drop"));
        let spoke = plan_argv(&t, t.node(a).unwrap());
        assert!(!spoke[4][1].contains("log group 1 "), "{}", spoke[4][1]);
        let conf = nhrpd_conf(&t, t.node(hub).unwrap()).unwrap();
        assert!(
            conf.contains(" ip nhrp redirect\n") && conf.contains("nhrp nflog-group 1\n"),
            "{conf}"
        );
        let conf = nhrpd_conf(&t, t.node(a).unwrap()).unwrap();
        assert!(
            conf.contains(" ip nhrp nhs 10.255.0.1 nbma 192.0.2.1\n"),
            "{conf}"
        );
        assert!(
            conf.contains(" ip nhrp shortcut\n") && conf.contains(" tunnel source eth0\n"),
            "{conf}"
        );
        assert_eq!(members(&t, hub).len(), 3);
        assert_eq!(overlays(&t).len(), 2);
    }

    #[test]
    fn fel_hittas() {
        let (mut t, [_, a, b]) = lab();
        let errors =
            |t: &Topology| -> Vec<String> { problems(t).into_iter().filter(|p| p.2).map(|p| p.1).collect() };
        assert!(errors(&t).is_empty(), "{:?}", errors(&t));
        t.node_mut(a).unwrap().ns.dmvpn.as_mut().unwrap().password = "allt-for-langt".into();
        t.node_mut(b).unwrap().ns.dmvpn.as_mut().unwrap().address = "10.255.0.2/24".into();
        let e = errors(&t).join("\n");
        assert!(e.contains("högst 8 tecken") && e.contains("används redan"), "{e}");
    }

    /// Samma labb med IPv6 i tunneln.
    fn lab6() -> (Topology, [NodeId; 3]) {
        let (mut t, ids) = lab();
        for (i, id) in ids.iter().enumerate() {
            let n = t.node_mut(*id).unwrap();
            n.ns.disable_ipv6 = false;
            n.ns.dmvpn.as_mut().unwrap().address6 = format!("fd00:ff::{}/64", i + 1);
        }
        (t, ids)
    }

    #[test]
    fn ipv6_i_tunneln_far_nhrp_adress_och_egna_regler() {
        let (t, [hub, spoke, _]) = lab6();
        assert!(problems(&t).iter().all(|p| !p.2), "{:?}", problems(&t));
        let conf = |id| nhrpd_conf(&t, t.node(id).unwrap()).unwrap();
        assert!(!conf(hub).contains("ipv6 nhrp redirect"), "{}", conf(hub));
        assert!(!conf(spoke).contains("ipv6 nhrp shortcut"), "{}", conf(spoke));
        for line in [" ipv6 nhrp network-id ", " ipv6 nhrp map multicast dynamic\n"] {
            assert!(conf(hub).contains(line), "{line}\n{}", conf(hub));
        }
        for line in [
            " ip nhrp nhs 10.255.0.1 nbma 192.0.2.1\n",
            " ipv6 nhrp nhs fd00:ff::1 nbma 192.0.2.1\n",
            " ipv6 nhrp map multicast 192.0.2.1\n",
        ] {
            assert!(conf(spoke).contains(line), "{line}\n{}", conf(spoke));
        }
        let plan: Vec<String> = plan_argv(&t, t.node(hub).unwrap())
            .iter()
            .map(|a| a.join(" "))
            .collect();
        for line in [
            "sysctl -qw net.ipv6.conf.dmvpn0.addr_gen_mode=1",
            "ip -6 addr add fd00:ff::1/128 dev dmvpn0 nodad",
            "ip -6 route add fd00:ff::/64 dev dmvpn0",
        ] {
            assert!(plan.iter().any(|x| x == line), "{line}\n{plan:#?}");
        }
        assert!(plan.last().unwrap().contains("table ip6 natlabb_dmvpn"));
        assert_eq!(tunnel_iface(t.node(hub).unwrap()).unwrap().1.len(), 2);
        // Utan IPv6-adress: ingenting nytt.
        let (t, [hub, ..]) = lab();
        assert!(!nhrpd_conf(&t, t.node(hub).unwrap()).unwrap().contains("ipv6"));
        assert!(
            plan_argv(&t, t.node(hub).unwrap())
                .iter()
                .all(|a| !a.join(" ").contains("ip6"))
        );
    }

    #[test]
    fn ipv6_fel_sags() {
        let (mut t, [hub, spoke, _]) = lab6();
        t.node_mut(hub)
            .unwrap()
            .ns
            .dmvpn
            .as_mut()
            .unwrap()
            .address6
            .clear();
        assert!(
            problems(&t)
                .iter()
                .any(|p| p.0 == spoke && p.2 && p.1.contains("IPv6"))
        );
        t.node_mut(spoke).unwrap().ns.dmvpn.as_mut().unwrap().address6 = "fe80::1/64".into();
        assert!(
            problems(&t)
                .iter()
                .any(|p| p.0 == spoke && p.1.contains("fd00:ff::2/64"))
        );
    }
}
