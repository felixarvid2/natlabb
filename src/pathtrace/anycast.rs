//! EVPN:s distribuerade gateway i vägspårningen: varje leaf får ett virtuellt
//! gränssnitt (`brVNI`) i VNI:ts nät med gatewayadressen, i VRF:en. Alla leafs
//! har samma adress, så den som frågar får sin närmaste.

use super::*;

impl Ctx<'_> {
    pub(super) fn assume_anycast(&mut self) {
        let t = self.t;
        // Varje leaf får även näten den bara routar till. I verkligheten routar
        // också utgångsleafen; här visas bara ingångsleafens hopp.
        for n in &t.nodes {
            let ports = crate::evpn::vnis(t, n);
            for g in crate::evpn_gw::routed(t, n) {
                let (vni, vrf, addrs) = (g.vni, g.vrf, g.addrs);
                let Some(seg) = self.segs.iter().position(|s| s.vni == Some(vni)) else {
                    continue;
                };
                let local = ports.iter().find(|p| p.0 == vni);
                let link = local
                    .and_then(|p| {
                        t.links_of(n.id).find(|l| {
                            let port = l.ends_for(n.id).and_then(|(me, peer)| t.placement(me, peer));
                            port.is_some_and(|x| p.1.contains(&x.ifname))
                        })
                    })
                    .or_else(|| t.links_of(n.id).next());
                let Some(link) = link.map(|l| l.id) else { continue };
                let name = crate::evpn::bridge_name(vni);
                self.ifs.push(If3 {
                    node: n.id,
                    link,
                    vid: None,
                    name: name.clone(),
                    vrf,
                    parent: name,
                    addrs,
                    up: true,
                    live_down: None,
                    dhcp: false,
                    auto6: Auto6::Off,
                    assumed: false,
                    gw: Some(vni),
                });
                let key = self.ifs[self.ifs.len() - 1].key();
                self.seg_of.insert(key, seg);
                self.segs[seg].ends.push(key);
            }
        }
    }

    /// Når `from` (genom switchar) leafen `gw` direkt på någon av dess kablar?
    pub(super) fn reaches_leaf(&self, from: NodeId, e_link: LinkId, gw: NodeId) -> bool {
        self.t
            .links_of(gw)
            .any(|l| self.l2_path_over(from, e_link, gw, l.id, false).is_some())
    }

    /// Kablarna för ett hopp till eller från en gateway.
    pub(super) fn anycast_path(&self, from: NodeId, e: usize, to: &If3) -> Vec<LinkId> {
        let from_links: Vec<LinkId> = if self.ifs[e].gw.is_some() {
            self.t.links_of(from).map(|l| l.id).collect()
        } else {
            vec![self.ifs[e].link]
        };
        let to_links: Vec<LinkId> = if to.gw.is_some() {
            self.t.links_of(to.node).map(|l| l.id).collect()
        } else {
            vec![to.link]
        };
        for &a in &from_links {
            for &b in &to_links {
                if let Some(path) = self.l2_path_over(from, a, to.node, b, false) {
                    return path;
                }
            }
        }
        // Över VXLAN: bara kabeln på den bortre sidan (eller den egna).
        vec![if to.gw.is_some() {
            self.ifs[e].link
        } else {
            to.link
        }]
    }
}
