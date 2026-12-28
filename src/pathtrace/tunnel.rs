//! GRE i vägspårningen: varje tunnel är ett eget gränssnitt i ett nät med den
//! andra änden, så att routingen går genom den. Paketet kapslas in i tunneln
//! och följer sedan underlagets vanliga rutter, hopp för hopp, tills det når
//! den andra änden och packas upp.

use super::*;
use crate::addressing::L2Segment;
use crate::{dmvpn, gre};

/// Sätts i `vid` på tunnlarnas gränssnitt, så att deras nycklar inte krockar
/// med kablarnas (och ligger under PPPoE:s).
const TUNNEL_VID: u16 = 0xE000;

/// En tunnel som vägspårningen känner till.
#[derive(Clone, Debug)]
pub(super) struct TunIf {
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub key: u32,
    pub ipsec: bool,
    /// Varför tunneln inte når fram, när den andra änden inte passar.
    broken: Option<String>,
    /// DMVPN: navet. Den andra änden väljs då av nästa hopp.
    hub: Option<NodeId>,
    /// SD-WAN: WireGuard i stället för GRE, med motpartens lyssnarport.
    wg: Option<u16>,
}

impl TunIf {
    /// En SD-WAN-tunnel.
    pub(super) fn wireguard(local: Ipv4Addr, remote: Ipv4Addr, port: u16) -> TunIf {
        TunIf {
            local,
            remote,
            key: 0,
            ipsec: false,
            broken: None,
            hub: None,
            wg: Some(port),
        }
    }

    pub(super) fn is_sdwan(&self) -> bool {
        self.wg.is_some()
    }
}

/// Vart paketet går efter en tunnel.
pub(super) enum Through {
    /// Framme i den andra änden: fortsätt där med avkapslingen.
    Go {
        node: NodeId,
        in_iface: String,
        vrf: String,
        prev: NodeId,
        decap: Tunnel,
    },
    /// Paketet stannade (fynden är ifyllda).
    Stop,
}

impl Ctx<'_> {
    /// Lägger in tunnlarnas gränssnitt och deras nät.
    pub(super) fn assume_tunnels(&mut self) {
        let t = self.t;
        let all: Vec<(NodeId, gre::Built)> = t
            .nodes
            .iter()
            .flat_map(|n| gre::built(t, n).into_iter().map(move |b| (n.id, b)))
            .collect();
        let mut idx = Vec::new();
        for (node, b) in &all {
            let Some((link, under)) = self.underlay_if(*node, &b.iface) else {
                continue;
            };
            let under = &self.ifs[under];
            let (up, mut live_down) = (under.up && under.live_down.is_none(), None);
            if let Some(ns) = self.live_ns(*node)
                && !ns.links.iter().any(|l| l.name == b.name && l.admin_up)
            {
                live_down = Some(format!("{}: finns inte eller är nere i kärnan", b.name));
            }
            let i = self.ifs.len();
            self.ifs.push(If3 {
                node: *node,
                link,
                vid: Some(TUNNEL_VID + i as u16),
                name: b.name.clone(),
                vrf: String::new(),
                parent: b.name.clone(),
                addrs: std::iter::once((IpAddr::V4(b.address.0), b.address.1))
                    .chain(b.address6.map(|(a, l)| (IpAddr::V6(a), l)))
                    .collect(),
                up,
                live_down,
                dhcp: false,
                auto6: Auto6::Off,
                assumed: false,
                gw: None,
            });
            self.tunnels.insert(
                i,
                TunIf {
                    local: b.local,
                    remote: b.remote,
                    key: b.key,
                    ipsec: b.ipsec,
                    broken: None,
                    hub: None,
                    wg: None,
                },
            );
            idx.push((i, *node, b.clone()));
        }
        // Två ändar som pekar på varandra hamnar i samma nät.
        let mut done = BTreeSet::new();
        for (i, node, b) in &idx {
            if done.contains(i) {
                continue;
            }
            let peer = idx
                .iter()
                .find(|(j, other, p)| j != i && other != node && p.local == b.remote && p.remote == b.local);
            let mut ends = vec![self.ifs[*i].key()];
            done.insert(*i);
            let broken = match peer {
                None => Some(format!(
                    "ingen tunnel tillbaka till {} finns på {}",
                    b.local, b.remote
                )),
                Some((_, _, p)) if p.key != b.key => Some("GRE-nycklarna är olika".to_string()),
                Some((_, _, p)) if p.ipsec != b.ipsec || (b.ipsec && p.psk != b.psk) => {
                    Some("IPsec-inställningarna är olika".to_string())
                }
                Some((j, _, _)) => {
                    ends.push(self.ifs[*j].key());
                    done.insert(*j);
                    None
                }
            };
            if let (Some(why), Some(x)) = (&broken, self.tunnels.get_mut(i)) {
                x.broken = Some(why.clone());
            }
            self.add_segment(ends);
        }
        self.assume_dmvpn();
    }

    /// Lägger in DMVPN-nätens gränssnitt: navet och dess kontor i samma nät.
    fn assume_dmvpn(&mut self) {
        let t = self.t;
        let all: Vec<(NodeId, dmvpn::Built)> = t
            .nodes
            .iter()
            .filter_map(|n| dmvpn::built(t, n).map(|b| (n.id, b)))
            .collect();
        let mut idx: Vec<(usize, NodeId, dmvpn::Built)> = Vec::new();
        for (node, b) in all {
            let Some((link, under)) = self.underlay_if(node, &b.iface) else {
                continue;
            };
            let under = &self.ifs[under];
            let (up, mut live_down) = (under.up && under.live_down.is_none(), None);
            if let Some(ns) = self.live_ns(node)
                && !ns.links.iter().any(|l| l.name == b.tunnel && l.admin_up)
            {
                live_down = Some(format!("{}: finns inte eller är nere i kärnan", b.tunnel));
            }
            let i = self.ifs.len();
            self.ifs.push(If3 {
                node,
                link,
                vid: Some(TUNNEL_VID + i as u16),
                name: b.tunnel.clone(),
                vrf: String::new(),
                parent: b.tunnel.clone(),
                addrs: std::iter::once((IpAddr::V4(b.address.0), b.address.1))
                    .chain(b.address6.map(|(a, l)| (IpAddr::V6(a), l)))
                    .collect(),
                up,
                live_down,
                dhcp: false,
                auto6: Auto6::Off,
                assumed: false,
                gw: None,
            });
            idx.push((i, node, b));
        }
        let hubs: Vec<(usize, NodeId, dmvpn::Built)> = idx
            .iter()
            .filter(|x| x.2.role == dmvpn::Role::Hub)
            .cloned()
            .collect();
        let mut placed = BTreeSet::new();
        for (h, hub, center) in &hubs {
            let mut ends = vec![self.ifs[*h].key()];
            placed.insert(*h);
            self.tunnels.insert(*h, multi(center, *hub, None));
            for (i, _, b) in &idx {
                if b.role != dmvpn::Role::Spoke || b.hub_underlay != Some(center.local) {
                    continue;
                }
                let broken = if b.key != center.key || b.network_id != center.network_id {
                    Some("nät-id eller GRE-nyckel är inte samma som i navet".to_string())
                } else if b.ipsec != center.ipsec || (b.ipsec && b.psk != center.psk) {
                    Some("IPsec-inställningarna är olika".to_string())
                } else {
                    None
                };
                if broken.is_none() {
                    ends.push(self.ifs[*i].key());
                }
                placed.insert(*i);
                self.tunnels.insert(*i, multi(b, *hub, broken));
            }
            self.add_segment(ends);
        }
        for (i, _, b) in &idx {
            if placed.contains(i) {
                continue;
            }
            let hub = self.ifs[*i].node;
            let why = "inget nav med den adressen finns i ritningen".to_string();
            self.tunnels.insert(*i, multi(b, hub, Some(why)));
            let key = self.ifs[*i].key();
            self.add_segment(vec![key]);
        }
    }

    fn add_segment(&mut self, ends: Vec<(NodeId, LinkId, Option<u16>)>) {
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

    /// Underlagets gränssnitt (index och kabel) i noden.
    fn underlay_if(&self, node: NodeId, name: &str) -> Option<(LinkId, usize)> {
        (0..self.ifs.len())
            .find(|&i| self.ifs[i].node == node && self.ifs[i].name == name && self.ifs[i].gw.is_none())
            .map(|i| (self.ifs[i].link, i))
    }

    /// Paketet går ut genom tunneln `e` mot `nexthop`: följ underlaget till den
    /// andra änden.
    pub(super) fn tunnel_hop(
        &self,
        w: &mut Walk,
        cur: NodeId,
        (e, nexthop): (usize, IpAddr),
        hop: Hop,
        label: &str,
        decap: Option<Tunnel>,
    ) -> Through {
        let mut tun = self.tunnels[&e].clone();
        let name = self.ifs[e].name.clone();
        let nm = self.name(cur);
        let stop = |w: &mut Walk, mut hop: Hop, note: String, f: Finding| {
            hop.note = note;
            hop.tunnel = decap.clone();
            w.hops.push(hop);
            w.findings.push(f);
            w.stopped = Some(cur);
            Through::Stop
        };
        // Redan i underlaget: vägen till tunnelns ände går genom en tunnel.
        if self.depth.get() > 0 {
            let f = verified(
                Problem::Other,
                Some(cur),
                format!(
                    "Rekursiv routing: {nm} skickar vägen till tunnelns ände genom tunneln {name} igen. \
                     Tunneln går då upp och ner (GRE:s klassiska fel). Vägen till den andra änden ska gå \
                     i underlaget."
                ),
            )
            .with(
                vec![format!("{nm}: {label}, ut genom {name}")],
                &format!("Ta bort rutten (eller OSPF-annonsen) som leder till tunnelns ände genom {name}."),
                vec![],
            );
            return stop(w, hop, format!("{label}, rekursion i {name}"), f);
        }
        if let Some(why) = &tun.broken {
            let f = verified(
                Problem::VpnDown,
                Some(cur),
                format!("Tunneln {name} i {nm} når inte fram: {why}."),
            )
            .with(
                vec![format!("{nm} {name}: {} -> {}", tun.local, tun.remote)],
                "Ställ in båda ändarna lika: adresserna speglade, samma nyckel och IPsec.",
                vec![],
            );
            return stop(w, hop, format!("{label}, tunneln {name} är nere"), f);
        }
        // DMVPN: nästa hopp avgör vilken medlem paketet går till.
        let mut via_hub = String::new();
        if let Some(hub) = tun.hub {
            let member = self.tunnels.iter().find(|(i, x)| {
                x.hub == Some(hub)
                    && x.broken.is_none()
                    && self.ifs[**i].node != cur
                    && self.ifs[**i].addrs.iter().any(|a| a.0 == nexthop)
            });
            let Some((&there, x)) = member else {
                let f = verified(
                    Problem::VpnDown,
                    Some(cur),
                    format!("Tunneln {name} i {nm}: ingen i DMVPN-nätet har adressen {nexthop}."),
                );
                return stop(w, hop, format!("{label}, ingen har {nexthop}"), f);
            };
            tun.remote = x.local;
            // Mellan två kontor behövs navet för att hitta den andra.
            if cur != hub && self.ifs[there].node != hub {
                let center = self
                    .tunnels
                    .iter()
                    .find(|(i, x)| x.hub == Some(hub) && self.ifs[**i].node == hub);
                let hn = self.name(hub);
                let down = center.is_none_or(|(&c, x)| {
                    self.down_finding(c).is_some() || {
                        self.depth.set(1);
                        let r = self.walk(cur, x.local.into(), Some(hub), true, Some(String::new()));
                        self.depth.set(0);
                        r.reached != Some(hub)
                    }
                });
                if down {
                    let f = verified(
                        Problem::VpnDown,
                        Some(cur),
                        format!(
                            "Tunneln {name} i {nm}: navet {hn} nås inte, så en ny genväg kan inte bildas. \
                             En genväg som redan finns lever tills giltigheten gått ut."
                        ),
                    );
                    return stop(w, hop, format!("{label}, navet {hn} nås inte"), f);
                }
                via_hub = format!("; första paketet går via navet {hn}, sedan direkt");
            }
        }
        let peer = gre::owner_of(self.t, tun.remote);
        self.depth.set(1);
        let under = self.walk(cur, tun.remote.into(), peer, true, Some(String::new()));
        self.depth.set(0);
        let Some(peer) = peer.filter(|p| under.reached == Some(*p)) else {
            let recursion = under.findings.iter().any(|f| f.message.starts_with("Rekursiv"));
            let message = if recursion {
                under
                    .findings
                    .iter()
                    .find(|f| f.message.starts_with("Rekursiv"))
                    .map(|f| f.message.clone())
                    .unwrap_or_default()
            } else {
                format!(
                    "Tunneln {name} i {nm} kommer inte fram: underlaget når inte {}.",
                    tun.remote
                )
            };
            let mut f = verified(Problem::VpnDown, Some(cur), message);
            f.evidence = under.findings.iter().map(|f| f.message.clone()).collect();
            f.fix_text = "Rätta underlaget så att den andra änden går att pinga utanför tunneln.".into();
            return stop(w, hop, format!("{label}, underlaget når inte {}", tun.remote), f);
        };
        // Tunnelns svarsgränssnitt i den andra änden.
        let there = self
            .tunnels
            .iter()
            .find(|(i, x)| {
                self.ifs[**i].node == peer
                    && x.local == tun.remote
                    && (x.hub.is_some() || x.remote == tun.local)
            })
            .map(|(i, _)| *i);
        let Some(there) = there else {
            let f = verified(
                Problem::VpnDown,
                Some(cur),
                format!("Tunneln {name} i {nm} saknar en andra ände."),
            );
            return stop(w, hop, format!("{label}, tunneln {name} är nere"), f);
        };
        if let Some(f) = self.down_finding(there) {
            return stop(w, hop, format!("{label}, den andra änden är nere"), f);
        }
        let engine = if tun.ipsec {
            ServiceEngine::Strongswan
        } else {
            ServiceEngine::Wireguard
        };
        let header = |action, local, remote| Tunnel {
            engine,
            iface: name.clone(),
            local,
            remote,
            port: tun.wg.unwrap_or(0),
            action,
            gre: tun.wg.is_none().then_some(GreInfo {
                key: tun.key,
                ipsec: tun.ipsec,
            }),
        };
        // Underlagets hopp, utom ändstationen.
        let inner: Vec<&Hop> = under.hops.iter().filter(|h| !h.links.is_empty()).collect();
        let mut prev = cur;
        for (i, h) in inner.iter().enumerate() {
            let note = if i == 0 {
                format!(
                    "{label}, in i {name} ({} till {}: {} -> {}; underlaget: {}){via_hub}",
                    match (tun.wg, tun.ipsec) {
                        (Some(_), _) => "WireGuard",
                        (None, true) => "GRE med IPsec",
                        (None, false) => "GRE",
                    },
                    self.name(peer),
                    tun.local,
                    tun.remote,
                    h.note
                )
            } else {
                format!("underlaget, inne i tunneln: {}", h.note)
            };
            let action = if i == 0 {
                TunnelAction::Encap
            } else {
                TunnelAction::Transit
            };
            w.hops.push(Hop {
                node: h.node,
                in_iface: if i == 0 {
                    hop.in_iface.clone()
                } else {
                    h.in_iface.clone()
                },
                out_iface: h.out_iface.clone(),
                links: h.links.clone(),
                note,
                nat: if i == 0 { hop.nat.clone() } else { h.nat.clone() },
                firewall: if i == 0 {
                    hop.firewall.clone()
                } else {
                    h.firewall.clone()
                },
                tunnel: if i == 0 && decap.is_some() {
                    decap.clone()
                } else {
                    Some(header(action, tun.local, tun.remote))
                },
            });
            prev = h.node;
        }
        let in_iface = under.hops.last().map(|h| h.in_iface.clone()).unwrap_or_default();
        Through::Go {
            node: peer,
            in_iface,
            vrf: self.ifs[there].vrf.clone(),
            prev,
            decap: header(TunnelAction::Decap, tun.remote, tun.local),
        }
    }
}

fn multi(b: &dmvpn::Built, hub: NodeId, broken: Option<String>) -> TunIf {
    TunIf {
        local: b.local,
        remote: Ipv4Addr::UNSPECIFIED,
        key: b.key,
        ipsec: b.ipsec,
        broken,
        hub: Some(hub),
        wg: None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::gre::tests::lab;
    use crate::model::Route;

    pub(crate) fn lab_with_routes() -> (Topology, NodeId, NodeId) {
        let (mut t, r1, r2) = lab();
        // Nät bakom varje router, och rutter till dem genom tunneln.
        for (r, net, peer_net, peer) in [
            (r1, "10.1.0.1/24", "10.2.0.0/24", "10.255.0.2"),
            (r2, "10.2.0.1/24", "10.1.0.0/24", "10.255.0.1"),
        ] {
            let pc = t.add_node(crate::model::NodeKind::Pc, [0.0, 0.0]);
            t.add_link(r, pc);
            let l = t.links_of(pc).next().map(|l| l.id).unwrap();
            let l = t.link_mut(l).unwrap();
            l.a.iface.addrs = vec![net.into()];
            l.b.iface.addrs = vec![net.replace(".1/24", ".10/24")];
            let gw = net.replace("/24", "");
            t.node_mut(pc).unwrap().ns.gateway = gw;
            t.node_mut(r).unwrap().ns.routes.push(Route {
                dest: peer_net.into(),
                via: peer.into(),
                ..Route::default()
            });
        }
        (t, r1, r2)
    }

    #[test]
    fn paketet_gar_genom_tunneln_och_underlaget() {
        let (t, ..) = lab_with_routes();
        let from = t.nodes.iter().find(|n| n.name.starts_with("pc")).unwrap().id;
        let tr = trace(&t, from, "10.2.0.10", None).unwrap();
        assert!(matches!(tr.outcome, Outcome::Reached), "{tr:?}");
        let actions: Vec<_> = tr
            .hops
            .iter()
            .filter_map(|h| h.tunnel.as_ref().map(|t| t.action))
            .collect();
        assert_eq!(
            actions,
            [TunnelAction::Encap, TunnelAction::Transit, TunnelAction::Decap],
            "{tr:#?}"
        );
        assert!(tr.hops.iter().any(|h| h.note.contains("GRE till")));
    }

    #[test]
    fn rekursion_och_trasig_tunnel() {
        let (mut t, r1, r2) = lab_with_routes();
        let from = t.nodes.iter().find(|n| n.name.starts_with("pc")).unwrap().id;
        // Rutten till den andra änden går genom tunneln.
        t.node_mut(r1).unwrap().ns.routes.push(Route {
            dest: "10.0.1.0/24".into(),
            via: "10.255.0.2".into(),
            ..Route::default()
        });
        let tr = trace(&t, from, "10.2.0.10", None).unwrap();
        assert!(
            tr.findings.iter().any(|f| f.message.contains("Rekursiv")),
            "{:?}",
            tr.findings
        );
        t.node_mut(r1).unwrap().ns.routes.pop();
        t.node_mut(r2).unwrap().ns.gre[0].key = 7;
        let tr = trace(&t, from, "10.2.0.10", None).unwrap();
        assert!(
            tr.findings.iter().any(|f| f.message.contains("nycklarna")),
            "{:?}",
            tr.findings
        );
    }

    #[test]
    fn kontor_till_kontor_gar_direkt_och_navet_behovs() {
        let (mut t, [hub, a, b]) = crate::dmvpn::tests::lab();
        // Ett nät bakom varje kontor och rutter till dem genom tunneln.
        for (r, n, other, via) in [(a, 1, 2, "10.255.0.3"), (b, 2, 1, "10.255.0.2")] {
            let pc = t.add_node(crate::model::NodeKind::Pc, [0.0, 0.0]);
            t.add_link(r, pc);
            let l = t.links_of(pc).next().map(|l| l.id).unwrap();
            let l = t.link_mut(l).unwrap();
            l.a.iface.addrs = vec![format!("10.{n}.0.1/24")];
            l.b.iface.addrs = vec![format!("10.{n}.0.10/24")];
            t.node_mut(pc).unwrap().ns.gateway = format!("10.{n}.0.1");
            t.node_mut(r).unwrap().ns.routes.push(Route {
                dest: format!("10.{other}.0.0/24"),
                via: via.into(),
                ..Route::default()
            });
        }
        let from = t.nodes.iter().find(|n| n.name.starts_with("pc")).unwrap().id;
        let tr = trace(&t, from, "10.2.0.10", None).unwrap();
        assert!(matches!(tr.outcome, Outcome::Reached), "{tr:#?}");
        assert!(
            tr.hops
                .iter()
                .any(|h| h.note.contains("första paketet går via navet")),
            "{tr:#?}"
        );
        // Utan navet kan ingen ny genväg bildas.
        t.node_mut(hub).unwrap().ns.dmvpn = None;
        let tr = trace(&t, from, "10.2.0.10", None).unwrap();
        assert!(
            tr.findings.iter().any(|f| f.message.contains("nav")),
            "{:?}",
            tr.findings
        );
    }
}
