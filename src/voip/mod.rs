//! IP-telefoni: en telefonväxel (Asterisk) och IP-telefoner (baresip) som
//! registrerar sig och ringer varandra på riktigt.
//!
//! - Växeln är en tjänst av slaget `Pbx` på en dator (`crate::voip::pbx`).
//! - Telefonen är en dator med `ns.phone` (`crate::voip::phone`). Numret,
//!   namnet och lösenordet står där; växeln får sina anknytningar ur
//!   ritningens telefoner.
//! - Röst-VLAN: en accessport med `voice_vlan` bär telefonens trafik taggad och
//!   datorn bakom telefonen otaggad. Telefonen lär sig VLAN:et ur ritningen
//!   (som annars LLDP-MED eller CDP gör), se [`effective`].
//! - Samtal och mätvärden: [`calls`] och programmet `natlabb telefon-agent`
//!   ([`agent`]).

pub mod agent;
pub mod calls;
pub mod pbx;
pub mod phone;

use std::borrow::Cow;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Endpoint, LinkId, Node, NodeId, ServiceKind, SubIface, Topology, VlanMode};

/// Lösenordet när fältet är tomt.
pub const DEFAULT_PASSWORD: &str = "natlabb";
/// Ekotestet: växeln skickar tillbaka det telefonen säger.
pub const ECHO_NUMBER: &str = "*43";
/// Taltestet: växeln spelar upp tal.
pub const TALK_NUMBER: &str = "*44";
/// Portarna för signalering (SIP) och för ljudet (RTP) i växeln och telefonerna.
pub const SIP_PORT: u16 = 5060;
pub const PBX_RTP: (u16, u16) = (10000, 10099);
pub const PHONE_RTP: (u16, u16) = (16384, 16483);
/// DSCP för ljudet (EF) och signaleringen (CS3).
pub const DSCP_VOICE: u8 = 46;
pub const DSCP_SIGNAL: u8 = 24;

/// En IP-telefons inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct PhoneConfig {
    /// Anknytningen, 2 till 8 siffror.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub number: String,
    /// Namnet som visas hos den som blir uppringd.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// SIP-lösenordet. Tomt = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Växeln: enhetens namn eller dess IPv4-adress. Tom = ritningens växel.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pbx: String,
}

/// Ett nummer: 2 till 8 siffror.
pub fn number_ok(s: &str) -> bool {
    (2..=8).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit())
}

/// Ett SIP-lösenord som går att skriva i båda programmens filer.
pub fn password_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn password_or_default(s: &str) -> &str {
    if password_ok(s) { s } else { DEFAULT_PASSWORD }
}

/// Namnet utan tecken som skulle störa i filerna.
pub fn display_name(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
        .take(32)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn phone_of(n: &Node) -> Option<&PhoneConfig> {
    n.ns.phone.as_ref()
}

pub fn is_pbx(n: &Node) -> bool {
    n.ns.services.iter().any(|s| s.kind == ServiceKind::Pbx)
}

/// Finns det någon telefon eller växel i ritningen?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| n.ns.phone.is_some() || is_pbx(n))
}

/// Ger en ny telefon nästa lediga nummer, från 101.
pub fn number_new_phone(t: &mut Topology, id: NodeId) {
    let taken: Vec<String> = t
        .nodes
        .iter()
        .filter_map(phone_of)
        .map(|p| p.number.clone())
        .collect();
    let Some(number) = (101u32..).map(|n| n.to_string()).find(|n| !taken.contains(n)) else {
        return;
    };
    let name = (1..)
        .map(|i| format!("tel{i}"))
        .find(|n| !t.nodes.iter().any(|x| &x.name == n));
    if let Some(n) = t.node_mut(id) {
        if let Some(name) = name {
            n.name = name;
        }
        if let Some(p) = &mut n.ns.phone {
            p.number = number;
        }
    }
}

/// Växeln telefonen `n` registrerar sig hos, och dess adress.
pub fn pbx_of<'a>(t: &'a Topology, n: &Node) -> Option<(Option<&'a Node>, Ipv4Addr)> {
    let p = phone_of(n)?;
    let wanted = p.pbx.trim();
    if let Ok(ip) = wanted.parse::<Ipv4Addr>() {
        let owner = t
            .nodes
            .iter()
            .find(|x| is_pbx(x) && crate::radius::addresses(t, x).contains(&ip));
        return Some((owner, ip));
    }
    let node = t
        .nodes
        .iter()
        .find(|x| is_pbx(x) && (wanted.is_empty() || x.name == wanted))?;
    Some((Some(node), *crate::radius::addresses(t, node).first()?))
}

/// Telefonerna som hör till växeln `pbx`, i nummerordning. Ett nummer som
/// redan är taget hoppas över.
pub fn phones_of<'a>(t: &'a Topology, pbx: &Node) -> Vec<(&'a Node, &'a PhoneConfig)> {
    let mut out: Vec<(&Node, &PhoneConfig)> = Vec::new();
    for n in &t.nodes {
        let Some(p) = phone_of(n) else { continue };
        if !number_ok(&p.number)
            || out.iter().any(|x| x.1.number == p.number)
            || pbx_of(t, n).and_then(|x| x.0).map(|x| x.id) != Some(pbx.id)
        {
            continue;
        }
        out.push((n, p));
    }
    out.sort_by(|a, b| a.1.number.cmp(&b.1.number));
    out
}

/// Telefonens kabel mot en switch och portens röst-VLAN, om det finns.
pub fn voice_port(t: &Topology, phone: NodeId) -> Option<(LinkId, u16, u16)> {
    t.links_of(phone).find_map(|l| {
        let (_, peer) = l.ends_for(phone)?;
        if !t.node(peer.node)?.kind.is_switch() {
            return None;
        }
        let voice = peer.iface.voice_vlan?;
        let data = match &peer.iface.vlan {
            VlanMode::Access(v) => *v,
            VlanMode::None => 1,
            // Så som `effective` skriver porten; en annan trunk går inte.
            VlanMode::Trunk(v) => peer.iface.native_vlan.filter(|n| v[..] == [*n, voice])?,
        };
        Some((l.id, data, voice))
    })
}

/// Gränssnitten på telefonen som ska bryggas med uppkopplingen: kablarna till
/// en dator bakom telefonen. Ger uppkopplingen först; tom när det inte finns
/// någon dator eller inget röst-VLAN.
pub fn passthrough(t: &Topology, phone: NodeId) -> Vec<String> {
    let Some((uplink, _, _)) = voice_port(t, phone) else {
        return Vec::new();
    };
    let name = |l: LinkId| {
        t.link(l)
            .and_then(|l| l.ends_for(phone))
            .map(|(me, _)| me.iface.name.clone())
    };
    let others: Vec<String> = t
        .links_of(phone)
        .filter(|l| l.id != uplink && !l.is_radio())
        .filter_map(|l| name(l.id))
        .collect();
    if others.is_empty() {
        return Vec::new();
    }
    name(uplink).into_iter().chain(others).collect()
}

/// Ritningen som den byggs: en port med röst-VLAN blir en trunk med portens
/// VLAN otaggat, och telefonens adresser flyttas till ett VLAN-gränssnitt
/// (`eth0.20`). Ritningen lämnas oförändrad när ingen port har röst-VLAN.
pub fn effective(t: &Topology) -> Cow<'_, Topology> {
    let ports: Vec<(NodeId, LinkId, u16, u16)> = t
        .nodes
        .iter()
        .filter(|n| n.ns.phone.is_some())
        .filter_map(|n| voice_port(t, n.id).map(|(l, d, v)| (n.id, l, d, v)))
        .filter(|(_, _, d, v)| d != v)
        .collect();
    if ports.is_empty() {
        return Cow::Borrowed(t);
    }
    let mut out = t.clone();
    for (phone, link, data, voice) in ports {
        let Some(l) = out.link_mut(link) else { continue };
        let (me, peer): (&mut Endpoint, &mut Endpoint) = if l.a.node == phone {
            (&mut l.a, &mut l.b)
        } else {
            (&mut l.b, &mut l.a)
        };
        peer.iface.vlan = VlanMode::Trunk(vec![data, voice]);
        peer.iface.native_vlan = Some(data);
        let addrs = std::mem::take(&mut me.iface.addrs);
        me.iface.dhcp = false;
        match me.iface.vlans.iter_mut().find(|s| s.vid == voice) {
            Some(s) => s.addrs.extend(addrs),
            None => me.iface.vlans.push(SubIface {
                vid: voice,
                down: false,
                addrs,
                mtu: None,
                vrf: String::new(),
            }),
        }
    }
    Cow::Owned(out)
}

/// Ritningen för vägspårning, paketflöde och kontrollen: som [`effective`], och
/// en dator bakom en telefon räknas som kopplad till switchen i portens VLAN
/// (telefonen bara förmedlar dess ramar).
pub fn analysis(t: &Topology) -> Cow<'_, Topology> {
    let eff = effective(t);
    let mut moves: Vec<(LinkId, NodeId, Endpoint)> = Vec::new();
    for n in t.nodes.iter().filter(|n| n.ns.phone.is_some()) {
        let Some((uplink, data, _)) = voice_port(t, n.id) else {
            continue;
        };
        let Some(sw) = t.link(uplink).and_then(|l| l.ends_for(n.id)).map(|x| x.1.clone()) else {
            continue;
        };
        for l in t.links_of(n.id).filter(|l| l.id != uplink && !l.is_radio()) {
            let mut end = sw.clone();
            end.iface.name = format!("bak{}", l.id);
            end.iface.vlan = VlanMode::Access(data);
            end.iface.native_vlan = None;
            end.iface.voice_vlan = None;
            moves.push((l.id, n.id, end));
        }
    }
    if moves.is_empty() {
        return eff;
    }
    let mut out = eff.into_owned();
    for (link, phone, end) in moves {
        if let Some(l) = out.link_mut(link) {
            if l.a.node == phone {
                l.a = end;
            } else {
                l.b = end;
            }
        }
    }
    Cow::Owned(out)
}

/// Brandväggar och access-listor som stoppar SIP eller ljudet mellan en
/// telefon och dess växel: (enhet, text).
pub fn blocked(t: &Topology) -> Vec<(NodeId, String)> {
    use crate::model::FirewallProto;
    let mut out: Vec<(NodeId, String)> = Vec::new();
    if !used(t)
        || !t.nodes.iter().any(|n| {
            !n.ns.firewall_rules.is_empty() || !n.ns.firewall_zones.is_empty() || !n.ns.acls.is_empty()
        })
    {
        return out;
    }
    let view = analysis(t);
    // Vägen letas utan regler (annars slutar den vid den som stoppar).
    let mut open = view.clone().into_owned();
    for n in &mut open.nodes {
        n.ns.firewall_rules.clear();
        n.ns.firewall_zones.clear();
        n.ns.acls.clear();
        n.ns.acl_bind.clear();
    }
    for n in view.nodes.iter().filter(|n| n.ns.phone.is_some()) {
        let Some((Some(pbx), pbx_ip)) = pbx_of(&view, n) else {
            continue;
        };
        let Some(ip) = crate::radius::addresses(&view, n).first().copied() else {
            continue;
        };
        let pbx_name = pbx.name.clone();
        let flows = [
            (
                n.id,
                pbx_ip.to_string(),
                ip,
                pbx_ip,
                SIP_PORT,
                "signaleringen (SIP, UDP 5060)",
            ),
            (
                n.id,
                pbx_ip.to_string(),
                ip,
                pbx_ip,
                PBX_RTP.0,
                "ljudet (RTP) till växeln",
            ),
            (
                pbx.id,
                ip.to_string(),
                pbx_ip,
                ip,
                PHONE_RTP.0,
                "ljudet (RTP) till telefonen",
            ),
        ];
        for (from, to, src, dst, port, what) in flows {
            let Ok(trace) = crate::pathtrace::trace(&open, from, &to, None) else {
                continue;
            };
            for (i, hop) in trace.hops.iter().enumerate() {
                let Some(r) = view.node(hop.node) else { continue };
                // Gränssnittet in (kabeln till hoppet före) och ut.
                let iface = |link: Option<&LinkId>| {
                    link.and_then(|l| view.link(*l))
                        .and_then(|l| l.ends_for(r.id))
                        .map(|(me, _)| me.iface.name.clone())
                };
                let into = i.checked_sub(1).and_then(|j| iface(trace.hops[j].links.last()));
                let outof = iface(hop.links.first());
                let (Some(into), Some(outof)) = (into, outof) else {
                    continue;
                };
                let fw = !r.ns.firewall_rules.is_empty() || !r.ns.firewall_zones.is_empty();
                let denied = fw
                    && crate::firewall::decide(
                        r,
                        &into,
                        &outof,
                        src.into(),
                        dst.into(),
                        FirewallProto::Udp,
                        port,
                    )
                    .is_some_and(|v| v.action != crate::model::FirewallAction::Allow);
                let listed = [(&into, false), (&outof, true)].into_iter().any(|(name, out)| {
                    crate::acl::bound(r, name, out).is_some_and(|a| {
                        !a.check(&crate::acl::Packet::ports(17, src, 40000, dst, port))
                            .permit
                    })
                });
                if denied || listed {
                    let text = format!(
                        "{}: {} stoppar {what} mellan {} och {pbx_name}.",
                        r.name,
                        if denied { "brandväggen" } else { "access-listan" },
                        n.name
                    );
                    if !out.iter().any(|x| x.1 == text) {
                        out.push((r.id, text));
                    }
                }
            }
        }
    }
    out
}

/// Problem med telefonerna och växlarna, för `validate`: (enhet, fel, text).
pub fn problems(t: &Topology) -> Vec<(NodeId, bool, String)> {
    let mut out = Vec::new();
    let mut numbers: Vec<&str> = Vec::new();
    for n in &t.nodes {
        for l in t.links_of(n.id) {
            let Some((me, _)) = l.ends_for(n.id) else { continue };
            let Some(v) = me.iface.voice_vlan else { continue };
            let port = &me.iface.name;
            if !n.kind.is_switch() {
                out.push((
                    n.id,
                    true,
                    format!("{}: röst-VLAN går bara att sätta på en switchport.", n.name),
                ));
            } else if !(1..=4094).contains(&v) {
                out.push((
                    n.id,
                    true,
                    format!("{} {port}: röst-VLAN ska vara 1 till 4094.", n.name),
                ));
            } else if matches!(me.iface.vlan, VlanMode::Trunk(_)) {
                out.push((
                    n.id,
                    true,
                    format!(
                        "{} {port}: röst-VLAN kräver en accessport, inte en trunk.",
                        n.name
                    ),
                ));
            } else if me.iface.vlan == VlanMode::Access(v) {
                out.push((
                    n.id,
                    true,
                    format!("{} {port}: röst-VLAN och portens VLAN ska vara olika.", n.name),
                ));
            }
        }
        let Some(p) = phone_of(n) else { continue };
        if !number_ok(&p.number) {
            out.push((
                n.id,
                true,
                format!("{}: numret ska vara 2 till 8 siffror.", n.name),
            ));
        } else if numbers.contains(&p.number.as_str()) {
            out.push((
                n.id,
                true,
                format!("{}: numret {} används av en annan telefon.", n.name, p.number),
            ));
        }
        numbers.push(&p.number);
        if !p.password.is_empty() && !password_ok(&p.password) {
            out.push((
                n.id,
                false,
                format!(
                    "{}: SIP-lösenordet får bara ha bokstäver, siffror och . _ - (högst 32), så \
                     \"{DEFAULT_PASSWORD}\" används.",
                    n.name
                ),
            ));
        }
        if pbx_of(t, n).is_none() {
            out.push((
                n.id,
                false,
                format!("{}: det finns ingen telefonväxel med en fast adress.", n.name),
            ));
        }
        let links: Vec<_> = t.links_of(n.id).filter(|l| !l.is_radio()).collect();
        if links.len() > 1 && voice_port(t, n.id).is_none() {
            out.push((
                n.id,
                true,
                format!(
                    "{}: en dator bakom telefonen kräver röst-VLAN på switchporten.",
                    n.name
                ),
            ));
        }
        if voice_port(t, n.id).is_some()
            && links
                .iter()
                .any(|l| l.ends_for(n.id).is_some_and(|x| x.0.iface.dhcp))
        {
            out.push((
                n.id,
                false,
                format!(
                    "{}: DHCP stöds inte på röst-VLAN. Ge telefonen en fast adress.",
                    n.name
                ),
            ));
        }
        if !phone::installed() {
            out.push((
                n.id,
                false,
                format!(
                    "{}: baresip är inte installerat, så telefonen startar inte.",
                    n.name
                ),
            ));
        }
    }
    for n in t.nodes.iter().filter(|n| is_pbx(n)) {
        for s in n.ns.services.iter().filter(|s| s.kind == ServiceKind::Pbx) {
            let g = s.ring_group.trim();
            if !g.is_empty() && !number_ok(g) {
                out.push((
                    n.id,
                    false,
                    format!("{}: ringgruppens nummer ska vara 2 till 8 siffror.", n.name),
                ));
            } else if numbers.contains(&g) {
                out.push((
                    n.id,
                    true,
                    format!("{}: ringgruppens nummer {g} används av en telefon.", n.name),
                ));
            }
        }
        if crate::radius::addresses(t, n).is_empty() {
            out.push((
                n.id,
                false,
                format!("{}: telefonväxeln behöver en fast adress.", n.name),
            ));
        }
        if !pbx::installed() {
            out.push((
                n.id,
                false,
                format!(
                    "{}: asterisk är inte installerat, så växeln startar inte.",
                    n.name
                ),
            ));
        }
    }
    for (node, text) in blocked(t) {
        out.push((node, false, text));
    }
    out
}

#[cfg(test)]
mod tests;
