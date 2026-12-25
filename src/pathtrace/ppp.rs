//! PPPoE i vägspårningen: sessionen blir ett eget punkt-till-punkt-nät mellan
//! kundroutern och leverantören, när inloggningen går igenom. Annars sparas
//! varför, så att spårningen kan förklara det. Lösenord nämns aldrig.

use super::*;
use crate::addressing::L2Segment;
use crate::pppoe;

/// Sätts i `vid` på sessionernas gränssnitt, så att deras nycklar inte krockar
/// med kablarnas.
const SESSION_VID: u16 = 0xF000;

/// Är segmentet en PPPoE-session och inget kabelnät?
pub(super) fn is_session(s: &L2Segment) -> bool {
    s.ends.iter().any(|k| k.2.is_some_and(|vid| vid >= SESSION_VID))
}

impl Ctx<'_> {
    /// Sessionerna som inte kommer upp, i kundernas ordning. Avstängda
    /// gränssnitt rapporteras redan för sig.
    pub(super) fn ppp_findings(&self) -> Vec<Finding> {
        self.t
            .nodes
            .iter()
            .filter_map(|n| self.ppp_fail.get(&n.id))
            .filter(|f| f.problem != Problem::IfaceDown)
            .cloned()
            .collect()
    }

    /// Gränssnittet `name` i noden.
    fn named_if(&self, node: NodeId, name: &str) -> Option<usize> {
        (0..self.ifs.len()).find(|&i| self.ifs[i].node == node && self.ifs[i].name == name)
    }

    /// Kopplar upp de sessioner ritningen ger.
    pub(super) fn assume_pppoe(&mut self) {
        let t = self.t;
        let servers: Vec<_> = t
            .nodes
            .iter()
            .filter_map(|n| Some((n, pppoe::server(n)?)))
            .collect();
        // Antal sessioner och utdelade pooladresser per leverantör.
        let mut sessions: HashMap<NodeId, u16> = HashMap::new();
        let mut leased: HashMap<NodeId, u16> = HashMap::new();
        for n in &t.nodes {
            let Some(c) = pppoe::client(n) else { continue };
            let nm = n.name.clone();
            let user = c.username.trim();
            let Some(wan) = self.named_if(n.id, c.iface.trim()) else {
                let f = verified(
                    Problem::NoPath,
                    Some(n.id),
                    format!(
                        "{nm} ringer upp med PPPoE på {}, men det gränssnittet har ingen kabel.",
                        c.iface.trim()
                    ),
                );
                self.ppp_fail.insert(n.id, f);
                continue;
            };
            if let Some(f) = self.down_finding(wan) {
                self.ppp_fail.insert(n.id, f);
                continue;
            }
            let seg = self.seg_of.get(&self.ifs[wan].key()).copied();
            // Leverantörerna vars gränssnitt ligger i samma segment.
            let reached: Vec<_> = servers
                .iter()
                .filter_map(|(sn, s)| {
                    let i = self.named_if(sn.id, s.iface.trim())?;
                    (sn.id != n.id && seg.is_some() && self.seg_of.get(&self.ifs[i].key()).copied() == seg)
                        .then_some((*sn, *s, i))
                })
                .collect();
            if reached.is_empty() {
                let f = verified(
                    Problem::MissingRoute,
                    Some(n.id),
                    format!(
                        "{nm} ringer upp med PPPoE på {}, men ingen leverantör (pppoe-server) nås därifrån, så \
                         det finns ingen session och ingen standardrutt.",
                        c.iface.trim()
                    ),
                )
                .with(
                    vec![format!("{nm}: PPPoE på {}", c.iface.trim())],
                    "Slå på PPPoE-leverantör (Tar emot) på routern i andra änden, på gränssnittet mot kunden.",
                    vec![],
                );
                self.ppp_fail.insert(n.id, f);
                continue;
            }
            let account = |s: &pppoe::PppoeServer| {
                s.accounts
                    .iter()
                    .find(|a| a.name.trim() == user && pppoe::account_ok(a))
                    .cloned()
            };
            let found = reached
                .iter()
                .find(|(_, s, _)| account(s).is_some_and(|a| pppoe::same_password(&a.password, &c.password)));
            let Some(&(server, s, si)) = found else {
                let (server, s, _) = reached[0];
                let sn = &server.name;
                let (message, fix) = if reached.iter().any(|(_, s, _)| account(s).is_some()) {
                    (
                        format!(
                            "Leverantören {sn} nekar inloggningen: lösenordet för användaren {user} på {nm} \
                             stämmer inte med kontot, så det finns ingen session och ingen standardrutt."
                        ),
                        format!("Skriv samma lösenord i {nm} och i kontot {user} på {sn}."),
                    )
                } else {
                    let names: Vec<&str> = s.accounts.iter().map(|a| a.name.trim()).collect();
                    (
                        format!(
                            "Leverantören {sn} har inget konto för användaren {user}, så {nm} nekas och får \
                             ingen session och ingen standardrutt."
                        ),
                        format!(
                            "Lägg till kontot {user} på {sn} (nu finns: {}).",
                            if names.is_empty() {
                                "inga".to_string()
                            } else {
                                names.join(", ")
                            }
                        ),
                    )
                };
                let f = verified(Problem::MissingRoute, Some(n.id), message).with(vec![], &fix, vec![]);
                self.ppp_fail.insert(n.id, f.clone());
                self.ppp_refused.entry(server.id).or_insert(f);
                continue;
            };
            if let Some(f) = self.down_finding(si) {
                self.ppp_fail.insert(n.id, f);
                continue;
            }
            let (Ok(local), Some(pool)) = (s.local.trim().parse::<Ipv4Addr>(), pppoe::pool(s)) else {
                continue;
            };
            let fixed = account(s).and_then(|a| a.address.trim().parse::<Ipv4Addr>().ok());
            let mut address = fixed.unwrap_or_else(|| {
                let used = leased.entry(server.id).or_default();
                let a = Ipv4Addr::from(u32::from(pool.0) + u32::from(*used));
                *used += 1;
                a
            });
            let nr = *sessions.get(&server.id).unwrap_or(&0);
            if nr >= pool.1 {
                let f = verified(
                    Problem::NoAddress,
                    Some(n.id),
                    format!(
                        "Leverantören {} har inga lediga sessioner kvar (poolen rymmer {}), så {nm} får ingen.",
                        server.name, pool.1
                    ),
                );
                self.ppp_fail.insert(n.id, f);
                continue;
            }
            let mut server_name = format!("ppp{nr}");
            // Det byggda nätet: finns sessionen i kärnan, och med vilken adress?
            if let Some(ns) = self.live_ns(n.id) {
                let link = ns.links.iter().find(|l| l.name == pppoe::PPP_IFACE && l.oper_up);
                let Some(link) = link else {
                    let f = verified(
                        Problem::NotBuilt,
                        Some(n.id),
                        format!(
                            "Enligt ritningen ska {nm} vara inloggad hos {}, men kärnan har ingen \
                             PPPoE-session ({} saknas).",
                            server.name,
                            pppoe::PPP_IFACE
                        ),
                    )
                    .with(
                        vec![format!("{nm}: `ip link` har inget {}", pppoe::PPP_IFACE)],
                        "Titta på PPPoE-status för noden, och bygg om nätet (Bygg) om sessionen inte kommer upp.",
                        vec![],
                    );
                    self.ppp_fail.insert(n.id, f);
                    continue;
                };
                if let Some(IpAddr::V4(a)) =
                    parse_addrs(&link.addrs).iter().map(|a| a.0).find(IpAddr::is_ipv4)
                {
                    address = a;
                }
            }
            if let Some(ns) = self.live_ns(server.id) {
                let route = ns.routes.iter().find(|r| {
                    r.dst.split('/').next() == Some(address.to_string().as_str()) && r.dev.starts_with("ppp")
                });
                if let Some(r) = route {
                    server_name = r.dev.clone();
                }
            }
            sessions.insert(server.id, nr + 1);
            let client = self.add_session(wan, pppoe::PPP_IFACE, 0, address, local);
            let provider = self.add_session(si, &server_name, nr, local, address);
            let key = [self.ifs[client].key(), self.ifs[provider].key()];
            for k in key {
                self.seg_of.insert(k, self.segs.len());
            }
            self.segs.push(L2Segment {
                vni: None,
                ends: key.to_vec(),
                subnet: None,
                subnet6: None,
            });
        }
    }

    /// Sessionens gränssnitt, ovanpå WAN-gränssnittet `under`.
    fn add_session(&mut self, under: usize, name: &str, nr: u16, own: Ipv4Addr, peer: Ipv4Addr) -> usize {
        let base = self.ifs[under].clone();
        self.ifs.push(If3 {
            vid: Some(SESSION_VID + nr),
            name: name.to_string(),
            parent: base.name.clone(),
            addrs: vec![(own.into(), 32)],
            dhcp: false,
            auto6: Auto6::Off,
            assumed: false,
            ..base
        });
        let i = self.ifs.len() - 1;
        self.ppp_peer.insert(i, peer);
        i
    }

    /// Maskerar kundroutern ut genom sessionen `e`?
    pub(super) fn ppp_masquerade(&self, n: NodeId, e: usize) -> bool {
        self.ppp_peer.contains_key(&e)
            && self.ifs[e].name == pppoe::PPP_IFACE
            && self.t.node(n).and_then(pppoe::client).is_some_and(|c| !c.no_nat)
    }

    /// Förklaringen när `cur` saknar rutt för att en session inte kom upp.
    pub(super) fn ppp_no_route(&self, cur: NodeId, dst: IpAddr) -> Option<Finding> {
        if let Some(f) = self.ppp_fail.get(&cur) {
            return Some(f.clone());
        }
        // Leverantören: målet är en adress ur poolen eller ett kontos fasta.
        let s = self.t.node(cur).and_then(pppoe::server)?;
        let IpAddr::V4(dst) = dst else { return None };
        let pool = pppoe::pool(s)?;
        let first = u32::from(pool.0);
        let mine = (first..first + u32::from(pool.1)).contains(&u32::from(dst))
            || s.accounts.iter().any(|a| a.address.trim().parse() == Ok(dst));
        mine.then(|| self.ppp_refused.get(&cur).cloned())?
    }
}

/// Adresserna på PPPoE-sessionernas gränssnitt, per (nod, gränssnitt).
pub fn session_addresses(t: &Topology, live: Option<&LiveState>) -> HashMap<(NodeId, String), IpAddr> {
    if t.nodes.iter().all(|n| n.ns.pppoe.is_none()) {
        return HashMap::new();
    }
    let logical = crate::bond::logical(t);
    let ctx = Ctx::new(&logical, live);
    ctx.ppp_peer
        .keys()
        .filter_map(|&i| {
            let f = &ctx.ifs[i];
            Some(((f.node, f.name.clone()), f.addrs.first()?.0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packetflow::{StepKind, simulate_ping};

    fn lab() -> Topology {
        (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "pppoe")
            .unwrap()
            .build)()
    }

    fn node<'a>(t: &'a mut Topology, name: &str) -> &'a mut crate::model::Node {
        let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
        t.node_mut(id).unwrap()
    }

    fn id(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    fn ping(t: &Topology, from: &str, to: &str) -> Trace {
        trace(t, id(t, from), to, None).unwrap()
    }

    fn stopped(t: &Topology, text: &str) {
        let r = ping(t, "pc1", "203.0.113.10");
        assert_eq!(
            r.outcome,
            Outcome::Stopped { at: id(t, "kund") },
            "{:?}",
            r.findings
        );
        let f = &r.findings[0];
        assert!(f.message.contains(text), "{}", f.message);
        assert_eq!(f.certainty, Certainty::Verified);
    }

    #[test]
    fn lan_nar_servern_bakom_leverantoren_och_svaret_hittar_tillbaka() {
        let t = lab();
        let r = ping(&t, "pc1", "203.0.113.10");
        assert_eq!(r.outcome, Outcome::Reached, "{:?}", r.findings);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        let kund = &r.hops[1];
        assert_eq!(kund.out_iface, "ppp0");
        assert!(kund.note.contains("PPPoE"), "{}", kund.note);
        assert_eq!(
            kund.nat.as_ref().and_then(|n| n.src),
            Some("10.64.0.100".parse().unwrap())
        );
        let found = troubleshoot(&t, None);
        assert!(found.is_empty(), "{found:?}");
        // Kundroutern själv och vägen in till den.
        assert_eq!(ping(&t, "kund", "203.0.113.10").outcome, Outcome::Reached);
        assert_eq!(ping(&t, "server", "10.64.0.100").outcome, Outcome::Reached);
        // Paketflödet går hela vägen utan ARP i sessionen.
        let flow = simulate_ping(&t, id(&t, "pc1"), "203.0.113.10", None).unwrap();
        assert!(
            flow.count(|k| matches!(k, StepKind::Drop { .. })) == 0,
            "{:?}",
            flow.steps
        );
        assert!(flow.count(|k| matches!(k, StepKind::IcmpEchoReply)) > 0);
        assert!(flow.steps.iter().any(|s| s.text.contains("PPPoE-sessionen")));
    }

    #[test]
    fn utan_nat_saknas_svarsvagen() {
        let mut t = lab();
        node(&mut t, "kund").ns.pppoe.as_mut().unwrap().no_nat = true;
        let r = ping(&t, "pc1", "203.0.113.10");
        assert!(matches!(r.outcome, Outcome::Stopped { .. }));
        assert!(
            r.findings.iter().any(|f| f.problem == Problem::NoReturnRoute),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn fel_losenord_okant_konto_och_ingen_leverantor_forklaras() {
        let mut t = lab();
        node(&mut t, "kund").ns.pppoe.as_mut().unwrap().password = "Fel-hemlighet".into();
        stopped(&t, "lösenordet för användaren anna");
        let found = troubleshoot(&t, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.contains("lösenordet"), "{found:?}");
        assert!(!format!("{:?}", ping(&t, "pc1", "203.0.113.10").findings).contains("Fel-hemlighet"));
        // Från servern mot en adress ur poolen förklaras det vid leverantören.
        let r = ping(&t, "server", "10.64.0.100");
        assert!(
            r.findings.iter().any(|f| f.message.contains("nekar")),
            "{:?}",
            r.findings
        );

        let mut t = lab();
        node(&mut t, "kund").ns.pppoe.as_mut().unwrap().username = "cecilia".into();
        stopped(&t, "inget konto för användaren cecilia");

        let mut t = lab();
        node(&mut t, "isp").ns.pppoe_server = None;
        stopped(&t, "ingen leverantör");

        let mut t = lab();
        node(&mut t, "isp").ns.pppoe_server.as_mut().unwrap().iface = "eth1".into();
        stopped(&t, "ingen leverantör");
    }

    #[test]
    fn avstangt_wan_och_fast_adress() {
        let mut t = lab();
        let wan = t.links[1].id;
        t.link_mut(wan).unwrap().a.iface.up = false;
        stopped(&t, "avstängt");

        let mut t = lab();
        node(&mut t, "isp").ns.pppoe_server.as_mut().unwrap().accounts[0].address = "10.64.0.5".into();
        let addresses = session_addresses(&t, None);
        assert_eq!(
            addresses.get(&(id(&t, "kund"), "ppp0".into())),
            Some(&"10.64.0.5".parse().unwrap())
        );
    }

    #[test]
    fn egna_nft_tabellen_ar_ingen_brandvagg_men_anvandarens_ar_det() {
        let own = "table ip natlabb_pppoe {\n\tchain forward {\n\t\ttype filter hook forward priority mangle; policy accept;\n\t}\n}\n";
        assert!(nft_lines(own).is_empty());
        let other = format!("{own}table ip filter {{\n\tchain forward {{\n\t\ttcp dport 80 drop\n\t}}\n}}\n");
        assert_eq!(nft_lines(&other), ["tcp dport 80 drop"]);
    }
}
