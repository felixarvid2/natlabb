//! Skriver in inställningarna ur Junos och RouterOS i ritningen. Det som inte
//! går att uttrycka säger `skip` till om, med raden det kom från.

use std::net::{IpAddr, Ipv4Addr};

use super::super::device::{self, Device, Item, Rule, Set, Side};
use super::Builder;
use crate::acl::{Acl, AclBind, AclEntry, Action, Addr};
use crate::frr::{Bgp, BgpNeighbor, Ospf, OspfIface};
use crate::isis::{Isis, IsisIface};
use crate::model::{
    DhcpRelay, DhcpServer, FirewallRule, FirewallZone, ForwardPort, Iface, NodeId, Route, SubIface, VlanMode,
};
use crate::vrf::{Vrf, VrfRouting};
use crate::vrrp::VrrpInstance;

/// Var en adress ligger: på en port eller på ett av dess VLAN.
enum Spot<'a> {
    Port(&'a mut Iface),
    Sub(&'a mut SubIface),
}

/// Varför en inställning för en port inte går att göra.
const NO_PORT: &str = "gränssnittet finns inte i ritningen";
const NO_ROUTER: &str = "enheten är en switch utan adresser";

impl Builder<'_> {
    /// Noden och namnet för en port på routern, i gemensam form.
    fn resolve(&self, dev: usize, canon: &str) -> Option<(NodeId, String)> {
        let d = &self.devs[dev];
        let router = d.router?;
        if canon.starts_with("tunnel") {
            let there = self.t.node(router)?.ns.gre.iter().any(|g| g.name == canon);
            return there.then(|| (router, canon.to_string()));
        }
        let (base, sub) = match canon.split_once('.') {
            Some((b, s)) => (b, Some(s)),
            None => (canon, None),
        };
        if let Some(group) = base.strip_prefix("port-channel") {
            let group: u32 = group.parse().ok()?;
            let (node, name) = d
                .ifs
                .iter()
                .filter(|i| i.group.is_some_and(|g| g.0 == group))
                .find_map(|i| i.at.clone().filter(|a| a.0 == router))?;
            let name = match sub {
                Some(_) => {
                    let vid = d.ifs.iter().find(|i| i.canon == canon)?.encap?.0;
                    format!("{name}.{vid}")
                }
                None => name,
            };
            return Some((node, name));
        }
        self.name_on(dev, router, canon).map(|n| (router, n))
    }

    /// Porten (eller dess VLAN) i ritningen, om det går en kabel dit.
    fn spot(&mut self, node: NodeId, name: &str) -> Option<Spot<'_>> {
        let (base, vid) = match name.split_once('.') {
            Some((b, v)) => (b, v.parse::<u16>().ok()),
            None => (name, None),
        };
        let id = self.end(node, base)?;
        let l = self.t.link_mut(id)?;
        let e = if l.a.node == node { &mut l.a } else { &mut l.b };
        match vid {
            None => Some(Spot::Port(&mut e.iface)),
            Some(vid) => {
                if !e.iface.vlans.iter().any(|v| v.vid == vid) {
                    e.iface.vlans.push(SubIface {
                        vid,
                        down: false,
                        addrs: Vec::new(),
                        mtu: None,
                        vrf: String::new(),
                    });
                }
                e.iface.vlans.iter_mut().find(|v| v.vid == vid).map(Spot::Sub)
            }
        }
    }

    /// Adresser, VRF, MTU och av/på per gränssnitt.
    fn ports(&mut self, dev: usize) {
        let mut v6 = false;
        for at in 0..self.devs[dev].ifs.len() {
            let d = &self.devs[dev];
            let i = &d.ifs[at];
            // VLAN på switchportarna.
            if let (Some((node, name)), Some(sw)) = (i.at.clone(), d.switch)
                && node == sw
            {
                let (trunk, access, native, shutdown) = (i.trunk, i.access, i.native, i.shutdown);
                let allowed = i.allowed.clone().unwrap_or_else(|| {
                    // `members all`: alla VLAN enheten känner till.
                    let mut all: Vec<u16> = d.ifs.iter().filter_map(|x| x.access).collect();
                    all.extend(d.ifs.iter().filter_map(super::CIf::svi));
                    all.extend(
                        d.neutral
                            .iter()
                            .flat_map(|n| &n.items)
                            .filter_map(|x| match x.set {
                                Set::VlanName(v, _) => Some(v),
                                _ => None,
                            }),
                    );
                    all.extend(native);
                    all.sort_unstable();
                    all.dedup();
                    all
                });
                if let Some(Spot::Port(p)) = self.spot(node, &name) {
                    if trunk {
                        p.vlan = VlanMode::Trunk(allowed);
                        p.native_vlan = native;
                    } else if let Some(v) = access {
                        p.vlan = VlanMode::Access(v);
                    }
                    p.up = !shutdown;
                }
                continue;
            }
            let (canon, shown, no) = (i.canon.clone(), i.shown.clone(), i.no);
            let mut addrs: Vec<String> = i.ips.iter().map(|(a, l)| format!("{a}/{l}")).collect();
            addrs.extend(i.v6.iter().cloned());
            let (mtu, vrf, shutdown, dhcp) = (i.mtu, i.vrf.clone(), i.shutdown, i.dhcp);
            if addrs.is_empty() && mtu.is_none() && vrf.is_empty() && !shutdown && !dhcp {
                continue;
            }
            let Some((node, name)) = self.resolve(dev, &canon) else {
                continue;
            };
            v6 |= addrs.iter().any(|a| a.contains(':'));
            let Some(spot) = self.spot(node, &name) else {
                if !addrs.is_empty() && !shutdown {
                    self.skip(
                        dev,
                        no,
                        &format!("interface {shown}"),
                        "porten har ingen kabel i ritningen",
                    );
                }
                continue;
            };
            match spot {
                Spot::Port(p) => {
                    for a in addrs {
                        if !p.addrs.contains(&a) {
                            p.addrs.push(a);
                        }
                    }
                    p.mtu = mtu.or(p.mtu);
                    if !vrf.is_empty() {
                        p.vrf = vrf;
                    }
                    p.up = !shutdown;
                    p.dhcp |= dhcp;
                }
                Spot::Sub(s) => {
                    for a in addrs {
                        if !s.addrs.contains(&a) {
                            s.addrs.push(a);
                        }
                    }
                    s.mtu = mtu.or(s.mtu);
                    if !vrf.is_empty() {
                        s.vrf = vrf;
                    }
                    s.down = shutdown;
                    if dhcp {
                        self.skip(
                            dev,
                            no,
                            &format!("interface {shown}"),
                            "DHCP-klient på ett VLAN stöds inte",
                        );
                    }
                }
            }
        }
        if v6 && let Some(n) = self.devs[dev].router.and_then(|r| self.t.node_mut(r)) {
            n.ns.disable_ipv6 = false;
        }
    }

    pub(super) fn apply_neutral(&mut self, dev: usize, device: &Device) {
        if let Some(r) = self.devs[dev].router
            && let Some(n) = self.t.node_mut(r)
        {
            n.ns.forwarding = true;
        }
        // VRF:er och tunnlar först: resten hänvisar till dem.
        for item in &device.items {
            if matches!(item.set, Set::Vrf(_) | Set::Gre(_)) {
                self.item(dev, item);
            }
        }
        self.ports(dev);
        // NAT före vidarebefordran, zoner före regler.
        let order = |s: &Set| match s {
            Set::Vrf(_) | Set::Gre(_) => None,
            Set::RouterId(_) => Some(3),
            Set::NatOut { .. } => Some(0),
            Set::Zone { .. } => Some(1),
            _ => Some(2),
        };
        let mut items: Vec<(u8, &Item)> = device
            .items
            .iter()
            .filter_map(|i| Some((order(&i.set)?, i)))
            .collect();
        items.sort_by_key(|i| i.0);
        let mut firewall_failed = false;
        for (_, item) in items {
            if matches!(item.set, Set::Rule(_)) && firewall_failed {
                continue;
            }
            if !self.item(dev, item) && matches!(item.set, Set::Rule(_)) {
                firewall_failed = true;
            }
        }
        if firewall_failed && let Some(n) = self.devs[dev].router.and_then(|r| self.t.node_mut(r)) {
            // Halva regeluppsättningar ändrar vad som släpps fram.
            n.ns.firewall_rules.clear();
            n.ns.firewall_zones.clear();
            self.skip(
                dev,
                0,
                "brandväggen",
                "en regel gick inte att göra, så ingen brandvägg importerades",
            );
        }
    }

    /// Gör en inställning. Falskt om den inte gick.
    fn item(&mut self, dev: usize, item: &Item) -> bool {
        match self.set(dev, &item.set) {
            Ok(()) => true,
            Err(why) => {
                self.skip(dev, item.no, &item.text, &why);
                false
            }
        }
    }

    fn set(&mut self, dev: usize, set: &Set) -> Result<(), String> {
        let (sw, router) = (self.devs[dev].switch, self.devs[dev].router);
        // Sådant som gäller switchen.
        match set {
            Set::VlanName(vid, name) => {
                if let Some(n) = sw.and_then(|id| self.t.node_mut(id)) {
                    let name: String = name.chars().filter(|c| !c.is_control()).take(32).collect();
                    n.switch.vlan_names.insert(*vid, name);
                }
                return Ok(());
            }
            Set::Stp { on, rstp, priority } => {
                if let Some(n) = sw.and_then(|id| self.t.node_mut(id)) {
                    n.switch.stp = *on;
                    n.switch.rstp = *on && *rstp;
                    n.switch.priority = *priority;
                }
                return Ok(());
            }
            Set::Mstp(m) => {
                let errors = m.errors();
                if !errors.is_empty() {
                    return Err(errors.join("; "));
                }
                if let Some(n) = sw.and_then(|id| self.t.node_mut(id)) {
                    n.switch.mstp = Some(m.clone());
                }
                return Ok(());
            }
            Set::Lldp => {
                for id in [sw, router].into_iter().flatten() {
                    if let Some(n) = self.t.node_mut(id) {
                        n.lldp = true;
                    }
                }
                return Ok(());
            }
            _ => {}
        }
        let router = router.ok_or(NO_ROUTER)?;
        let port = |b: &Builder, c: &str| b.resolve(dev, c).map(|x| x.1).ok_or(NO_PORT);
        match set {
            Set::VlanName(..) | Set::Stp { .. } | Set::Mstp(_) | Set::Lldp => {}
            Set::Vrf(name) => {
                crate::vrf::check_name(name)?;
                let ns = &mut self.node(router)?.ns;
                if !ns.vrfs.iter().any(|v| &v.name == name) {
                    ns.vrfs.push(Vrf {
                        name: name.clone(),
                        table: 0,
                    });
                }
            }
            Set::Gre(g) => {
                if g.local.is_empty() || g.remote.is_empty() || g.address.is_empty() {
                    return Err("tunneln saknar egen adress, mål eller inre adress".into());
                }
                self.node(router)?.ns.gre.push(g.clone());
            }
            Set::Route {
                dest,
                via,
                port: out,
                vrf,
            } => {
                let out = match out {
                    Some(c) => port(self, c)?,
                    None => String::new(),
                };
                let via = via.map(|a| a.to_string()).unwrap_or_default();
                let ns = &mut self.node(router)?.ns;
                let plain = vrf.is_empty() && out.is_empty() && !via.is_empty();
                if plain && dest == "0.0.0.0/0" && ns.gateway.is_empty() {
                    ns.gateway = via;
                } else if plain && dest == "::/0" && ns.gateway6.is_empty() {
                    ns.gateway6 = via;
                } else {
                    ns.routes.push(Route {
                        dest: dest.clone(),
                        via,
                        dev: out,
                        vrf: vrf.clone(),
                    });
                }
            }
            Set::RouterId(id) => {
                let r = &mut self.node(router)?.ns.routing;
                let id = id.to_string();
                for o in r
                    .ospf
                    .iter_mut()
                    .chain(r.vrfs.iter_mut().filter_map(|v| v.ospf.as_mut()))
                {
                    if o.router_id.is_empty() {
                        o.router_id.clone_from(&id);
                    }
                }
                for b in r
                    .bgp
                    .iter_mut()
                    .chain(r.vrfs.iter_mut().filter_map(|v| v.bgp.as_mut()))
                {
                    if b.router_id.is_empty() {
                        b.router_id.clone_from(&id);
                    }
                }
            }
            Set::Ospf {
                vrf,
                default_originate,
            } => {
                self.ospf(router, vrf)?.default_originate |= *default_originate;
            }
            Set::OspfIface {
                vrf,
                port: c,
                area,
                cost,
                passive,
                hello,
            } => {
                let iface = port(self, c)?;
                let o = self.ospf(router, vrf)?;
                if let Some(old) = o.ifaces.iter().find(|x| x.iface == iface) {
                    if &old.area != area {
                        return Err("gränssnittet är redan med i en annan area".into());
                    }
                } else {
                    o.ifaces.push(OspfIface {
                        iface,
                        area: area.clone(),
                        cost: *cost,
                        passive: *passive,
                        bfd: false,
                    });
                }
                if let Some(h) = hello {
                    if o.hello != 0 && o.hello != *h {
                        return Err("hello-tiden gäller hela routern; bara den första används".into());
                    }
                    o.hello = *h;
                }
            }
            Set::Isis {
                area,
                system_id,
                level,
            } => {
                let i = self
                    .node(router)?
                    .ns
                    .routing
                    .isis
                    .get_or_insert_with(Isis::default);
                if crate::isis::area_of(area).is_some() {
                    i.area.clone_from(area);
                }
                i.system_id.clone_from(system_id);
                i.level.clone_from(level);
            }
            Set::IsisIface {
                port: c,
                level,
                metric,
                passive,
            } => {
                let iface = port(self, c)?;
                let i = self
                    .node(router)?
                    .ns
                    .routing
                    .isis
                    .get_or_insert_with(Isis::default);
                match i.ifaces.iter_mut().find(|x| x.iface == iface) {
                    Some(x) => {
                        if x.metric == 0 {
                            x.metric = *metric;
                        }
                        x.passive |= passive;
                    }
                    None => i.ifaces.push(IsisIface {
                        iface,
                        level: level.clone(),
                        metric: *metric,
                        passive: *passive,
                        bfd: false,
                    }),
                }
            }
            Set::Bgp { vrf, asn } => {
                self.bgp(router, vrf)?.asn = *asn;
            }
            Set::BgpNeighbor {
                vrf,
                address,
                remote_as,
                next_hop_self,
            } => {
                let b = self.bgp(router, vrf)?;
                let address = address.to_string();
                if !b.neighbors.iter().any(|n| n.address == address) {
                    b.neighbors.push(BgpNeighbor {
                        address,
                        remote_as: *remote_as,
                        next_hop_self: *next_hop_self,
                        ..Default::default()
                    });
                }
            }
            Set::BgpNetwork { vrf, net } => self.bgp(router, vrf)?.networks.push(net.clone()),
            Set::BgpRedistribute { vrf, connected, ospf } => {
                let b = self.bgp(router, vrf)?;
                b.redistribute_connected |= connected;
                b.redistribute_ospf |= ospf;
            }
            Set::Vrrp {
                port: c,
                vrid,
                priority,
                vip,
                preempt,
                advert,
                track,
            } => {
                let iface = port(self, c)?;
                let i = self.devs[dev].ifs.iter().find(|x| &x.canon == c).ok_or(NO_PORT)?;
                let len = match vip {
                    IpAddr::V4(v) => i.ips.iter().find(|a| device::contains(**a, *v)).map(|a| a.1),
                    IpAddr::V6(v) => i.v6.iter().find_map(|a| {
                        let (net, len) = crate::frr::prefix6_of(a)?;
                        let (other, _) = crate::frr::prefix6_of(&format!("{v}/{len}"))?;
                        (net == other).then_some(len)
                    }),
                }
                .ok_or("den virtuella adressen ligger inte i gränssnittets nät")?;
                if *vrid == 0 {
                    return Err("VRRP-id 0 är inte tillåtet".into());
                }
                let track = match track {
                    Some(c) => port(self, c)?,
                    None => String::new(),
                };
                let v = VrrpInstance {
                    iface,
                    vrid: *vrid,
                    priority: (*priority).clamp(1, 254),
                    address: format!("{vip}/{len}"),
                    nopreempt: !preempt,
                    advert: *advert,
                    track,
                };
                self.node(router)?.ns.vrrp.push(v);
            }
            Set::DhcpServer {
                port: c,
                start,
                end,
                gateway,
                dns,
                lease_secs,
            } => {
                let iface = port(self, c)?;
                self.dhcp(router, iface, (*start, *end), *gateway, dns, *lease_secs)?;
            }
            Set::DhcpPool {
                net,
                start,
                end,
                gateway,
                dns,
                lease_secs,
                ports,
            } => {
                let found: Vec<String> = self.devs[dev]
                    .ifs
                    .iter()
                    .filter(|i| ports.contains(&i.canon) && i.ips.iter().any(|a| device::contains(*net, a.0)))
                    .map(|i| i.canon.clone())
                    .collect();
                if found.is_empty() {
                    return Err("ingen port med DHCP-server har en adress i poolens nät".into());
                }
                for c in found {
                    let iface = port(self, &c)?;
                    self.dhcp(router, iface, (*start, *end), *gateway, dns, *lease_secs)?;
                }
            }
            Set::Relay { port: c, server } => {
                let iface = port(self, c)?;
                let ns = &mut self.node(router)?.ns;
                let server = server.to_string();
                match &mut ns.dhcp_relay {
                    Some(r) if r.server == server => r.ifaces.push(iface),
                    Some(_) => return Err("bara en DHCP-server går att vidarebefordra till".into()),
                    None => {
                        ns.dhcp_relay = Some(DhcpRelay {
                            ifaces: vec![iface],
                            server,
                        })
                    }
                }
            }
            Set::Acl(acl) => self.node(router)?.ns.acls.push(acl.clone()),
            Set::AclBind { port: c, out, acl } => {
                let iface = port(self, c)?;
                let ns = &mut self.node(router)?.ns;
                if ns.acl_bind.iter().any(|b| b.iface == iface && b.out == *out) {
                    return Err("det finns redan en lista åt det hållet".into());
                }
                ns.acl_bind.push(AclBind {
                    iface,
                    out: *out,
                    acl: acl.clone(),
                });
            }
            Set::NatOut { port: c, sources } => {
                let iface = port(self, c)?;
                let ns = &mut self.node(router)?.ns;
                if !ns.nat_iface.is_empty() && ns.nat_iface != iface {
                    return Err("NAT går bara ut genom ett gränssnitt".into());
                }
                ns.nat_iface = iface;
                if !sources.is_empty() {
                    ns.acls.push(sources_acl(sources));
                    ns.nat_list = NAT_LIST.into();
                }
            }
            Set::Forward {
                port: c,
                proto,
                external,
                to,
                internal,
            } => {
                let iface = port(self, c)?;
                let ns = &mut self.node(router)?.ns;
                if ns.nat_iface != iface {
                    return Err("vidarebefordran kräver maskering ut genom samma port".into());
                }
                ns.forwards.push(ForwardPort {
                    proto: *proto,
                    external: *external,
                    to: to.clone(),
                    internal: *internal,
                });
            }
            Set::Zone { name, ports, policy } => {
                let ifaces = ports
                    .iter()
                    .map(|c| port(self, c))
                    .collect::<Result<Vec<_>, _>>()?;
                let ns = &mut self.node(router)?.ns;
                if !ns.firewall_zones.iter().any(|z| &z.name == name) {
                    ns.firewall_zones.push(FirewallZone {
                        name: name.clone(),
                        ifaces,
                        policy: *policy,
                    });
                }
            }
            Set::Rule(r) => {
                let rule = self.rule(dev, r)?;
                self.node(router)?.ns.firewall_rules.push(rule);
            }
            Set::StdFirewall => {
                let ns = &mut self.node(router)?.ns;
                if ns.nat_iface.is_empty() {
                    return Err("brandväggen kräver maskering ut genom WAN".into());
                }
                ns.firewall = true;
            }
            Set::Nameserver(a) => {
                let ns = &mut self.node(router)?.ns;
                let a = a.to_string();
                if !ns.nameservers.contains(&a) {
                    ns.nameservers.push(a);
                }
            }
            Set::Ntp(a) => {
                let ns = &mut self.node(router)?.ns;
                let a = a.to_string();
                if !ns.ntp_servers.contains(&a) {
                    ns.ntp_servers.push(a);
                }
            }
            Set::Syslog(a) => {
                let ns = &mut self.node(router)?.ns;
                if !ns.syslog_server.is_empty() && ns.syslog_server != a.to_string() {
                    return Err("bara en loggserver går att ange".into());
                }
                ns.syslog_server = a.to_string();
            }
            Set::DomainName(n) => {
                let ok = n.len() <= 253
                    && n.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
                if !ok {
                    return Err("domännamnet går inte att använda".into());
                }
                self.node(router)?.ns.domain_name.clone_from(n);
            }
        }
        Ok(())
    }

    fn rule(&self, dev: usize, r: &Rule) -> Result<FirewallRule, String> {
        let side = |s: &Side| -> Result<String, String> {
            Ok(match s {
                Side::Any => String::new(),
                Side::Zone(z) => z.clone(),
                Side::Port(c) => self.resolve(dev, c).ok_or(NO_PORT)?.1,
            })
        };
        Ok(FirewallRule {
            in_zone: side(&r.in_side)?,
            out_zone: side(&r.out_side)?,
            source: r.source.clone(),
            destination: r.destination.clone(),
            proto: r.proto,
            port: r.port,
            action: r.action,
            log: r.log,
        })
    }

    fn node(&mut self, id: NodeId) -> Result<&mut crate::model::Node, String> {
        self.t.node_mut(id).ok_or_else(|| NO_ROUTER.into())
    }

    fn ospf(&mut self, id: NodeId, vrf: &str) -> Result<&mut Ospf, String> {
        let r = &mut self.node(id)?.ns.routing;
        if vrf.is_empty() {
            return Ok(r.ospf.get_or_insert_with(Ospf::default));
        }
        Ok(vrf_routing(&mut r.vrfs, vrf)
            .ospf
            .get_or_insert_with(Ospf::default))
    }

    fn bgp(&mut self, id: NodeId, vrf: &str) -> Result<&mut Bgp, String> {
        let r = &mut self.node(id)?.ns.routing;
        if vrf.is_empty() {
            return Ok(r.bgp.get_or_insert_with(Bgp::default));
        }
        Ok(vrf_routing(&mut r.vrfs, vrf).bgp.get_or_insert_with(Bgp::default))
    }

    fn dhcp(
        &mut self,
        id: NodeId,
        iface: String,
        pool: (Ipv4Addr, Ipv4Addr),
        gateway: Option<Ipv4Addr>,
        dns: &[Ipv4Addr],
        lease_secs: u32,
    ) -> Result<(), String> {
        let ns = &mut self.node(id)?.ns;
        if ns.dhcp_servers.iter().any(|s| s.iface == iface) {
            return Err("porten har redan en DHCP-server".into());
        }
        ns.dhcp_servers.push(DhcpServer {
            iface,
            pool_start: pool.0.to_string(),
            pool_end: pool.1.to_string(),
            gateway: gateway.map(|a| a.to_string()).unwrap_or_default(),
            dns: dns.iter().map(Ipv4Addr::to_string).collect(),
            lease_secs,
            pxe: None,
        });
        Ok(())
    }
}

fn vrf_routing<'a>(vrfs: &'a mut Vec<VrfRouting>, vrf: &str) -> &'a mut VrfRouting {
    let at = match vrfs.iter().position(|v| v.vrf == vrf) {
        Some(at) => at,
        None => {
            vrfs.push(VrfRouting {
                vrf: vrf.to_string(),
                ..Default::default()
            });
            vrfs.len() - 1
        }
    };
    &mut vrfs[at]
}

const NAT_LIST: &str = "NAT";

/// Källorna som NAT översätter, som en standardlista.
fn sources_acl(nets: &[(Ipv4Addr, u8)]) -> Acl {
    Acl {
        name: NAT_LIST.into(),
        extended: false,
        entries: nets
            .iter()
            .enumerate()
            .map(|(i, &(a, len))| {
                let wild = u32::MAX.checked_shr(u32::from(len)).unwrap_or(0);
                AclEntry {
                    seq: (i as u32 + 1) * 10,
                    action: Action::Permit,
                    src: Addr {
                        ip: Ipv4Addr::from(u32::from(a) & !wild),
                        wild: Ipv4Addr::from(wild),
                    },
                    ..Default::default()
                }
            })
            .collect(),
    }
}
