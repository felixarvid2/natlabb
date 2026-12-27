//! SD-WAN i vägspårningen: tunnlarna är WireGuard-gränssnitt som GRE-tunnlarna i
//! [`super::tunnel`], och klassen paketet hör till väljer vilken det går i. I ett
//! byggt nät följs agentens val (tabellerna 5000-5007), annars den föredragna
//! färgen. Spårningen känner inte paketets DSCP, så klasser som bara matchar på
//! DSCP väljs inte.

use super::*;
use crate::addressing::L2Segment;
use crate::sdwan::{self, Built};

/// Som GRE-tunnlarnas, men skilda från dem.
const VID: u16 = 0xE800;

impl Ctx<'_> {
    /// Lägger in tunnlarnas gränssnitt och deras nät.
    pub(super) fn assume_sdwan(&mut self) {
        let Some(b) = sdwan::build(self.t) else { return };
        for t in &b.tunnels {
            let mut ends = Vec::new();
            for (end, other) in [(&t.a, &t.b), (&t.b, &t.a)] {
                let office = &b.offices[end.office];
                let Some(under) = office.unders.iter().find(|u| u.local == end.underlay) else {
                    continue;
                };
                let Some(u) = (0..self.ifs.len()).find(|&i| {
                    self.ifs[i].node == office.node
                        && self.ifs[i].name == under.iface
                        && self.ifs[i].gw.is_none()
                }) else {
                    continue;
                };
                let under = &self.ifs[u];
                let (link, up) = (under.link, under.up && under.live_down.is_none());
                let live_down = self
                    .live_ns(office.node)
                    .filter(|ns| !ns.links.iter().any(|l| l.name == end.iface && l.admin_up))
                    .map(|_| format!("{}: finns inte eller är nere i kärnan", end.iface));
                let i = self.ifs.len();
                self.ifs.push(If3 {
                    node: office.node,
                    link,
                    vid: Some(VID + i as u16),
                    name: end.iface.clone(),
                    vrf: String::new(),
                    parent: end.iface.clone(),
                    addrs: vec![(IpAddr::V4(end.inner), 31)],
                    up,
                    live_down,
                    dhcp: false,
                    auto6: Auto6::Off,
                    assumed: false,
                    gw: None,
                });
                self.tunnels.insert(
                    i,
                    tunnel::TunIf::wireguard(end.underlay, other.underlay, other.port),
                );
                ends.push(self.ifs[i].key());
            }
            let seg = self.segs.len();
            for e in &ends {
                self.seg_of.insert(*e, seg);
            }
            self.segs.push(L2Segment {
                vni: None,
                ends,
                subnet: None,
                subnet6: None,
            });
        }
    }

    fn sdwan_if(&self, node: NodeId, name: &str) -> Option<usize> {
        (0..self.ifs.len()).find(|&i| self.ifs[i].node == node && self.ifs[i].name == name)
    }

    /// Rutten till `net` i tunneln `dev`, med motpartens inre adress som nästa
    /// hopp.
    fn sdwan_route(&self, b: &Built, office: usize, dev: &str, net: (IpAddr, u8)) -> Option<Rt> {
        let side = b.sides(office).into_iter().find(|s| s.own.iface == dev)?;
        let egress = self.sdwan_if(b.offices[office].node, dev)?;
        let via = IpAddr::V4(side.other.inner);
        Some(Rt {
            net: net.0,
            len: net.1,
            via: Some(via),
            egress,
            label: format!(
                "rutt {} via {via} (SD-WAN, {})",
                net_str(net.0, net.1),
                b.colours[side.colour]
            ),
            connected: false,
            tunnel: None,
            learned: None,
            vrf: String::new(),
        })
    }

    /// Kärnans gränssnitt för `net` i klassens tabell.
    fn sdwan_live(&self, n: NodeId, class: usize, net: (IpAddr, u8)) -> Option<&str> {
        let table = (sdwan::BASE + class as u32).to_string();
        self.live_ns(n)?
            .routes
            .iter()
            .find(|r| {
                r.table == table && parse_cidr(&r.dst).is_some_and(|(ip, len)| (net_of(ip, len), len) == net)
            })
            .map(|r| r.dev.as_str())
    }

    /// Lägger till rutterna till näten bakom de andra kontoren och, i en
    /// ritning, till deras underlagsadresser.
    pub(super) fn sdwan_routes(&self, n: NodeId, rts: &mut Vec<Rt>) {
        let Some(b) = sdwan::build(self.t) else { return };
        let Some(office) = b.office_of(n) else { return };
        // Övrigt (den sista klassen) står i tabellen.
        let class = b.classes.len().saturating_sub(1);
        for peer in b.peers(office) {
            for (ip, len) in b.behind(office, peer) {
                let net = (IpAddr::V4(ip), len);
                if rts.iter().any(|r| r.vrf.is_empty() && (r.net, r.len) == net) {
                    continue;
                }
                let dev = self
                    .sdwan_live(n, class, net)
                    .map(String::from)
                    .or_else(|| b.default_side(office, peer, class).map(|s| s.own.iface.clone()));
                if let Some(rt) = dev.and_then(|d| self.sdwan_route(&b, office, &d, net)) {
                    rts.push(rt);
                }
            }
        }
        if self.live_ns(n).is_some() {
            return;
        }
        for side in b.sides(office) {
            let Some(under) = b.offices[office]
                .unders
                .iter()
                .find(|u| u.local == side.own.underlay)
            else {
                continue;
            };
            let net = IpAddr::V4(side.other.underlay);
            let (Some(gw), Some(egress)) = (under.gateway, self.sdwan_if(n, &under.iface)) else {
                continue;
            };
            if rts.iter().any(|r| (r.net, r.len) == (net, 32)) {
                continue;
            }
            rts.push(Rt {
                net,
                len: 32,
                via: Some(gw.into()),
                egress,
                label: format!("rutt {net}/32 via {gw} (SD-WAN:s underlag)"),
                connected: false,
                tunnel: None,
                learned: None,
                vrf: String::new(),
            });
        }
    }

    /// Byter en SD-WAN-rutt till den väg paketets klass tar.
    pub(super) fn sdwan_pick(&self, n: NodeId, rt: &Rt, src: Option<IpAddr>, dst: IpAddr) -> Option<Rt> {
        if !self.tunnels.get(&rt.egress)?.is_sdwan() {
            return None;
        }
        let (IpAddr::V4(to), b) = (dst, sdwan::build(self.t)?) else {
            return None;
        };
        let office = b.office_of(n)?;
        let dev = &self.ifs[rt.egress].name;
        let peer = b.sides(office).into_iter().find(|s| s.own.iface == *dev)?.peer;
        let (proto, ports) = match self.flow {
            Some(f) => (if f.udp { "udp" } else { "tcp" }, (None, Some(f.port))),
            None => ("icmp", (None, None)),
        };
        let from = src.and_then(|s| match s {
            IpAddr::V4(s) => Some(s),
            IpAddr::V6(_) => None,
        });
        let class = sdwan::classify(&b.classes, proto, ports, None, from, to);
        let net = (rt.net, rt.len);
        let dev = self
            .sdwan_live(n, class, net)
            .map(String::from)
            .or_else(|| b.default_side(office, peer, class).map(|s| s.own.iface.clone()))?;
        let mut out = self.sdwan_route(&b, office, &dev, net)?;
        out.label = format!("{}, klass {}", out.label, b.classes.get(class)?.name);
        Some(out)
    }
}
