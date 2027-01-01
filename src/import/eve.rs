//! EVE-NG:s labbfiler (`.unl`, XML) och exporterade zip-arkiv med flera. XML-läsaren godtar
//! ingen DTD, så inga entiteter expanderas och inget hämtas utifrån.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail};
use base64::Engine;
use roxmltree::{Document, Node as Xml, ParsingOptions};

use super::project::{self, Kind, Node, Project, clean};

const MAX_XML: usize = 4 << 20;
const MAX_XML_NODES: u32 = 100_000;

fn attr(n: &Xml, name: &str) -> String {
    clean(n.attribute(name).unwrap_or(""), 200)
}

fn children<'a, 'i>(n: Xml<'a, 'i>, tag: &'static str) -> impl Iterator<Item = Xml<'a, 'i>> {
    n.children().filter(move |c| c.has_tag_name(tag))
}

fn child<'a, 'i>(n: Xml<'a, 'i>, tag: &'static str) -> Option<Xml<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(tag))
}

/// `left`/`top` i punkter, eller i procent av en tänkt ritning.
fn coordinate(s: &str, whole: f64) -> f64 {
    match s.strip_suffix('%') {
        Some(p) => p.trim().parse::<f64>().map_or(0.0, |p| p / 100.0 * whole),
        None => s.trim().parse().unwrap_or(0.0),
    }
}

fn kind_of(kind: &str, words: &str) -> Kind {
    let w = words.to_ascii_lowercase();
    let any = |list: &[&str]| list.iter().any(|s| w.contains(s));
    match kind {
        "vpcs" => Kind::Pc,
        "dynamips" => Kind::Router,
        "iol" if any(&["l2", "switch"]) => Kind::Switch,
        "iol" => Kind::Router,
        _ if any(&["viosl2", "vios_l2", "l2-", "switch", "nxos", "veos"]) => Kind::Switch,
        _ if any(&[
            "vios", "csr", "xrv", "vyos", "mikrotik", "vsrx", "vmx", "asa", "firewall", "paloalto",
            "fortinet", "router",
        ]) =>
        {
            Kind::Router
        }
        _ => Kind::Pc,
    }
}

/// Inställningarna i `<objects><configs>`, per enhetsnummer.
fn configs(lab: Xml) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(list) = child(lab, "objects").and_then(|o| child(o, "configs")) else {
        return out;
    };
    for c in children(list, "config").take(project::MAX_NODES) {
        let packed: String = c
            .text()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(packed) {
            out.insert(attr(&c, "id"), String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    out
}

/// Läser en `.unl`-fil.
pub(super) fn read(bytes: &[u8]) -> Result<Project> {
    if bytes.len() > MAX_XML {
        bail!("Labbfilen är för stor (högst 4 MiB).");
    }
    let text = std::str::from_utf8(bytes).context("Labbfilen är inte UTF-8.")?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(text, options)
        .map_err(|_| anyhow::anyhow!("Det är ingen läsbar EVE-NG-fil (XML utan DTD)."))?;
    let lab = doc.root_element();
    let Some(topology) = lab.has_tag_name("lab").then(|| child(lab, "topology")).flatten() else {
        bail!("Det är ingen EVE-NG-fil: lab och topology saknas.");
    };
    let configs = configs(lab);
    let mut p = Project::default();
    // Nätverken: id till (typ, namn, synligt, plats).
    struct Net {
        kind: String,
        name: String,
        visible: bool,
        pos: (f64, f64),
        members: Vec<(usize, String)>,
    }
    let mut nets: BTreeMap<String, Net> = BTreeMap::new();
    if let Some(list) = child(topology, "networks") {
        for n in children(list, "network").take(project::MAX_NODES) {
            nets.insert(
                attr(&n, "id"),
                Net {
                    kind: attr(&n, "type"),
                    name: attr(&n, "name"),
                    visible: attr(&n, "visibility") != "0",
                    pos: (
                        coordinate(&attr(&n, "left"), 1000.0),
                        coordinate(&attr(&n, "top"), 800.0),
                    ),
                    members: Vec::new(),
                },
            );
        }
    }
    let mut ids: HashMap<String, usize> = HashMap::new();
    // Seriella länkar: (enhet, gränssnittets id) till port, och vem de pekar på.
    let mut serial: HashMap<(String, String), (usize, String)> = HashMap::new();
    let mut wanted: Vec<((String, String), (String, String))> = Vec::new();
    let list = child(topology, "nodes").context("Det är ingen EVE-NG-fil: nodes saknas.")?;
    for n in children(list, "node").take(project::MAX_NODES * 2) {
        let (id, name, kind) = (attr(&n, "id"), attr(&n, "name"), attr(&n, "type"));
        let template = attr(&n, "template");
        let image = attr(&n, "image");
        let mut node = Node {
            name: name.clone(),
            pos: (
                coordinate(&attr(&n, "left"), 1000.0),
                coordinate(&attr(&n, "top"), 800.0),
            ),
            ..Default::default()
        };
        node.kind = kind_of(&kind, &format!("{template} {image}"));
        match kind.as_str() {
            "vpcs" | "dynamips" | "iol" => {}
            "qemu" => p.assume(format!(
                "{name}: den virtuella maskinen blev {}. Avbilden följer inte med.",
                match node.kind {
                    Kind::Router => "en router",
                    Kind::Switch => "en switch",
                    _ => "en dator",
                }
            )),
            "docker" => {
                if crate::container::valid_image(&image) {
                    p.assume(format!(
                        "{name}: container med avbilden {image}. Inget hämtas eller startas av importen, men ett bygge gör det: kontrollera avbilden först."
                    ));
                    node.kind = Kind::Container;
                    node.image = image.clone();
                } else {
                    p.skip(format!(
                        "{name}: avbildens namn är ogiltigt. Enheten blev en dator."
                    ));
                    node.kind = Kind::Pc;
                }
            }
            other => {
                p.skip(format!("{name}: enhetstypen {} stöds inte.", clean(other, 40)));
                continue;
            }
        }
        if let Some(c) = configs.get(&id) {
            if kind == "vpcs" {
                node.vpcs = Some(c.clone());
            } else {
                node.config = Some(c.clone());
            }
        }
        let interfaces: Vec<Xml> = children(n, "interface").take(256).collect();
        let Some(at) = p.add(node) else { continue };
        ids.insert(id.clone(), at);
        for i in interfaces {
            let mut port = attr(&i, "name");
            let iface = attr(&i, "id");
            if port.is_empty() {
                port = format!("e{}", iface.parse::<u32>().unwrap_or(0));
            }
            if attr(&i, "type") == "serial" {
                serial.insert((id.clone(), iface.clone()), (at, port));
                wanted.push((
                    (id.clone(), iface),
                    (attr(&i, "remote_id"), attr(&i, "remote_if")),
                ));
            } else if let Some(net) = nets.get_mut(&attr(&i, "network_id")) {
                net.members.push((at, port));
            }
        }
    }
    for (number, (id, net)) in nets.into_iter().enumerate() {
        let cloud = net.kind.starts_with("pnet") || net.kind.starts_with("nat");
        if net.members.is_empty() {
            continue;
        }
        // En osynlig eller enkel brygga mellan två portar är en kabel.
        if !cloud && net.members.len() == 2 {
            p.cable(net.members[0].clone(), net.members[1].clone());
            continue;
        }
        if !cloud && net.members.len() < 2 && !net.visible {
            continue;
        }
        let name = if net.name.is_empty() {
            format!("net{}", number + 1)
        } else {
            net.name.clone()
        };
        if cloud {
            p.skip(format!(
                "{name} ({}): moln och management kopplas aldrig till datorns nät. En fristående switch står i dess ställe.",
                clean(&net.kind, 20)
            ));
        } else {
            p.assume(format!("{name}: nätet med flera portar blev en switch."));
        }
        let node = Node {
            name,
            kind: if cloud { Kind::Cloud } else { Kind::Switch },
            pos: net.pos,
            ..Default::default()
        };
        let Some(switch) = p.add(node) else {
            p.skip(format!("Nätet {} togs inte med.", clean(&id, 10)));
            continue;
        };
        for (k, member) in net.members.into_iter().enumerate() {
            p.cable(member, (switch, format!("e{k}")));
        }
    }
    let mut done: HashSet<(String, String)> = HashSet::new();
    for (from, to) in wanted {
        if done.contains(&from) {
            continue;
        }
        if let (Some(a), Some(b)) = (serial.get(&from), serial.get(&to)) {
            p.cable(a.clone(), b.clone());
            p.assume("En seriell länk blev en vanlig kabel.");
            done.insert(to);
        }
    }
    Ok(p)
}
