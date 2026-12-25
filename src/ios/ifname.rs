//! Gränssnittsnamn i kommandoraden: Nätlabbs egna (`eth0`, `v-pc1`) och de
//! bekanta aliasen (`Gi0/0`, `Fa0/1`, `Po1`).
//!
//! Numren är bestämda av ritningen: `ethN` får `Gi0/N`, och övriga portar får
//! de lägsta lediga numren i namnordning (tal jämförs som tal). `Fa0/N` och
//! `Ethernet0/N` är samma port. Ett bond heter `PoN`, numrerade i bondens
//! ordning på enheten.

use crate::bond;
use crate::model::{LinkId, NodeId, Topology};

/// En kabelport på enheten.
#[derive(Clone, Debug, PartialEq)]
pub struct Port {
    /// Nätlabbs namn, t.ex. `eth0`.
    pub name: String,
    /// Numret i `Gi0/N`.
    pub index: u32,
    pub link: LinkId,
}

impl Port {
    pub fn alias(&self) -> String {
        format!("Gi0/{}", self.index)
    }
}

/// Text före talet och talet, så att `eth10` kommer efter `eth2`.
fn natural_key(s: &str) -> (String, u64, String) {
    let start = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    let (head, tail) = s.split_at(start);
    let end = tail.find(|c: char| !c.is_ascii_digit()).unwrap_or(tail.len());
    let n = tail[..end].parse().unwrap_or(0);
    (head.to_string(), n, tail[end..].to_string())
}

fn eth_number(s: &str) -> Option<u32> {
    let n = s.strip_prefix("eth")?;
    (!n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .then(|| n.parse().ok())
        .flatten()
}

/// Enhetens kabelportar, i nummerordning.
pub fn ports(t: &Topology, node: NodeId) -> Vec<Port> {
    let mut names: Vec<(String, LinkId)> = t
        .links_of(node)
        .filter_map(|l| l.ends_for(node).map(|(mine, _)| (mine.iface.name.clone(), l.id)))
        .collect();
    names.sort_by_key(|(n, l)| (natural_key(n), *l));
    let mut used: Vec<u32> = names.iter().filter_map(|(n, _)| eth_number(n)).collect();
    let mut next = 0;
    let mut out: Vec<Port> = names
        .into_iter()
        .map(|(name, link)| {
            let index = eth_number(&name).unwrap_or_else(|| {
                while used.contains(&next) {
                    next += 1;
                }
                used.push(next);
                next
            });
            Port { name, index, link }
        })
        .collect();
    out.sort_by_key(|p| p.index);
    out
}

/// Enhetens bond: (nummer i `PoN`, bondets namn, dess kablar).
pub fn bonds(t: &Topology, node: NodeId) -> Vec<(u32, String, Vec<LinkId>)> {
    bond::all_parts(t)
        .into_iter()
        .filter(|(_, p)| p.node == node)
        .enumerate()
        .map(|(i, (_, p))| {
            (
                i as u32 + 1,
                bond::iface_name(t, node, p.primary()),
                p.links.clone(),
            )
        })
        .collect()
}

/// Hur ett gränssnitt visas: `Gi0/0 (eth0)`, `Gi0/0.10 (eth0.10)`,
/// `Po1 (bond3)`, eller bara namnet för det som saknar alias.
pub fn display(t: &Topology, node: NodeId, name: &str) -> String {
    match alias(t, node, name) {
        Some(a) => format!("{a} ({name})"),
        None => name.to_string(),
    }
}

/// Aliaset för ett Nätlabb-namn.
pub fn alias(t: &Topology, node: NodeId, name: &str) -> Option<String> {
    let (base, sub) = match name.split_once('.') {
        Some((b, s)) => (b, Some(s)),
        None => (name, None),
    };
    let base = ports(t, node)
        .iter()
        .find(|p| p.name == base)
        .map(Port::alias)
        .or_else(|| {
            bonds(t, node)
                .iter()
                .find(|b| b.1 == base)
                .map(|b| format!("Po{}", b.0))
        })?;
    Some(match sub {
        Some(s) => format!("{base}.{s}"),
        None => base,
    })
}

/// Typordet i ett alias, t.ex. `gi` eller `fastethernet`.
pub fn is_type_word(word: &str) -> bool {
    let w = word.to_ascii_lowercase();
    w.len() >= 2
        && [
            "gigabitethernet",
            "fastethernet",
            "tengigabitethernet",
            "ethernet",
            "port-channel",
        ]
        .iter()
        .any(|full| full.starts_with(&w))
}

/// Det användaren skrev som ett Nätlabb-namn (med `.VLAN` för ett
/// undergränssnitt), eller ett fel som säger vilka som finns.
pub fn resolve(t: &Topology, node: NodeId, input: &str) -> Result<String, String> {
    let all = ports(t, node);
    let groups = bonds(t, node);
    let (base, sub) = match input.split_once('.') {
        Some((b, s)) => (b, Some(s)),
        None => (input, None),
    };
    let sub = match sub {
        None => None,
        Some(s) => Some(
            s.parse::<u16>()
                .ok()
                .filter(|v| (1..=4094).contains(v))
                .ok_or_else(|| format!("% Undergränssnittets VLAN måste vara 1-4094, inte \"{s}\"."))?,
        ),
    };
    let found = all
        .iter()
        .find(|p| p.name == base)
        .map(|p| p.name.clone())
        .or_else(|| groups.iter().find(|b| b.1 == base).map(|b| b.1.clone()))
        .or_else(|| {
            let lower = base.to_ascii_lowercase();
            let digits = lower.find(|c: char| c.is_ascii_digit())?;
            let (word, number) = lower.split_at(digits);
            // `e0/1` får skrivas, fast `e` ensamt kunde vara flera saker.
            if "port-channel".starts_with(word) && word.len() >= 2 {
                let n: u32 = number.parse().ok()?;
                return groups.iter().find(|b| b.0 == n).map(|b| b.1.clone());
            }
            if !(word == "e" || is_type_word(word)) {
                return None;
            }
            let n: u32 = number.strip_prefix("0/")?.parse().ok()?;
            all.iter().find(|p| p.index == n).map(|p| p.name.clone())
        });
    match found {
        Some(name) => Ok(match sub {
            Some(v) => format!("{name}.{v}"),
            None => name,
        }),
        None => {
            let have: Vec<String> = all.iter().map(|p| display(t, node, &p.name)).collect();
            Err(format!(
                "% Gränssnittet \"{input}\" finns inte. {}",
                if have.is_empty() {
                    "Enheten har inga kablar och därmed inga gränssnitt.".to_string()
                } else {
                    format!("Finns: {}.", have.join(", "))
                }
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    #[test]
    fn eth_nummer_och_ovriga_portar_far_bestamda_alias() {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        for name in ["eth1", "wan", "eth0", "lan"] {
            let other = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            let l = t.add_link(r, other);
            t.link_mut(l).unwrap().a.iface.name = name.into();
        }
        let got: Vec<(String, u32)> = ports(&t, r).into_iter().map(|p| (p.name, p.index)).collect();
        assert_eq!(
            got,
            [("eth0", 0), ("eth1", 1), ("lan", 2), ("wan", 3)]
                .map(|(n, i)| (n.to_string(), i))
                .to_vec()
        );
        for input in ["gi0/1", "Fa0/1", "GigabitEthernet0/1", "e0/1", "eth1"] {
            assert_eq!(resolve(&t, r, input).unwrap(), "eth1", "{input}");
        }
        assert_eq!(resolve(&t, r, "gi0/0.10").unwrap(), "eth0.10");
        assert_eq!(display(&t, r, "eth0.10"), "Gi0/0.10 (eth0.10)");
        assert!(resolve(&t, r, "gi0/9").unwrap_err().contains("Gi0/0 (eth0)"));
        assert!(resolve(&t, r, "gi1/0").is_err());
        assert!(resolve(&t, r, "eth0.5000").is_err());
    }
}
