//! GNS3-projekt (`.gns3`, format 2.x och 3.x, och portabla `.gns3project`). Projektfilen är
//! JSON. Avbilder, startskript och allt annat i projektet lämnas orört.

use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use super::archive::Files;
use super::project::{self, Kind, Node, PortVlan, Project, clean};

fn text(v: &Value, key: &str) -> String {
    clean(v[key].as_str().unwrap_or(""), 200)
}

/// Enhetens id används i en sökväg: bara hexsiffror och bindestreck godtas.
fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Är det en router, en switch eller något annat, efter avbildens och symbolens namn?
fn guess(words: &str) -> Kind {
    let w = words.to_ascii_lowercase();
    let any = |list: &[&str]| list.iter().any(|s| w.contains(s));
    if any(&[
        "vios_l2", "viosl2", "iosvl2", "l2-", "_l2", "switch", "nxos", "veos",
    ]) {
        Kind::Switch
    } else if any(&[
        "vios",
        "iosv",
        "csr",
        "xrv",
        "router",
        "vyos",
        "mikrotik",
        "routeros",
        "chr-",
        "vsrx",
        "vmx",
        "asa",
        "firewall",
        "firepower",
    ]) {
        Kind::Router
    } else {
        Kind::Pc
    }
}

/// Dynamips portnamn efter modulen i facket.
fn dynamips_port(props: &Value, adapter: u64, port: u64) -> String {
    let module = text(props, &format!("slot{adapter}")).to_ascii_uppercase();
    let kind = if module.contains("GE") {
        "gi"
    } else if module.contains("FE") || module.contains("TX") || module.contains("16ESW") {
        "fa"
    } else if module.contains("4T") || module.contains("8T") {
        "se"
    } else {
        "e"
    };
    format!("{kind}{adapter}/{port}")
}

fn config_of(
    files: &mut dyn Files,
    base: &str,
    kind: &str,
    id: &str,
    props: &Value,
) -> Result<Option<String>> {
    if !id_ok(id) {
        return Ok(None);
    }
    let folder = match kind {
        "vpcs" | "dynamips" | "iou" | "qemu" => format!("{base}project-files/{kind}/{id}/"),
        _ => return Ok(None),
    };
    let wanted = |name: &str| match kind {
        "vpcs" => name == format!("{folder}startup.vpc"),
        "dynamips" => {
            let mine = props["dynamips_id"]
                .as_u64()
                .map(|n| format!("i{n}_startup-config.cfg"));
            name.strip_prefix(&folder)
                .and_then(|n| n.strip_prefix("configs/"))
                .is_some_and(|n| match &mine {
                    Some(m) => n == m,
                    None => n.ends_with("startup-config.cfg"),
                })
        }
        _ => name == format!("{folder}startup-config.cfg"),
    };
    let Some(name) = files.names().iter().find(|n| wanted(n)).cloned() else {
        return Ok(None);
    };
    Ok(files
        .read(&name)?
        .map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Läser projektfilen `json`. Inställningsfilerna hämtas ur `files` under `base` (tom eller
/// slutar med `/`).
pub(super) fn read(json: &[u8], files: &mut dyn Files, base: &str) -> Result<Project> {
    let root: Value = serde_json::from_slice(json).context("Det är inget läsbart GNS3-projekt.")?;
    let (Some(nodes), Some(links)) = (
        root["topology"]["nodes"].as_array(),
        root["topology"]["links"].as_array(),
    ) else {
        bail!("Det är inget GNS3-projekt: topology.nodes och topology.links saknas.");
    };
    let mut p = Project::default();
    // node_id till (nummer i projektet, slag, egenskaper).
    let mut ids: HashMap<&str, (usize, &str, &Value)> = HashMap::new();
    for n in nodes.iter().take(project::MAX_NODES * 2) {
        let (Some(id), Some(kind)) = (n["node_id"].as_str(), n["node_type"].as_str()) else {
            p.skip("En enhet utan id eller typ togs inte med.");
            continue;
        };
        let name = text(n, "name");
        let props = &n["properties"];
        let mut node = Node {
            name: name.clone(),
            pos: (n["x"].as_f64().unwrap_or(0.0), n["y"].as_f64().unwrap_or(0.0)),
            ..Default::default()
        };
        let image = ["image", "hda_disk_image", "path"]
            .iter()
            .map(|k| text(props, k))
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        let words = format!("{name} {image} {}", text(n, "symbol"));
        node.kind = match kind {
            "dynamips" => Kind::Router,
            "vpcs" | "traceng" => Kind::Pc,
            "ethernet_switch" => Kind::Switch,
            "ethernet_hub" => {
                p.assume(format!("{name}: hubben blev en switch."));
                Kind::Switch
            }
            "cloud" | "nat" => {
                p.skip(format!(
                    "{name}: moln och NAT kopplas aldrig till datorns nät. En fristående switch står i dess ställe."
                ));
                Kind::Cloud
            }
            "iou" => {
                if image.to_ascii_lowercase().contains("l2") {
                    Kind::Switch
                } else {
                    Kind::Router
                }
            }
            "qemu" => {
                let k = guess(&words);
                let what = match k {
                    Kind::Router => "en router",
                    Kind::Switch => "en switch",
                    _ => "en dator",
                };
                p.assume(format!(
                    "{name}: den virtuella maskinen blev {what}. Avbilden följer inte med."
                ));
                k
            }
            "docker" => {
                let image = text(props, "image");
                if crate::container::valid_image(&image) {
                    p.assume(format!(
                        "{name}: container med avbilden {image}. Inget hämtas eller startas av importen, men ett bygge gör det: kontrollera avbilden först."
                    ));
                    node.image = image;
                    Kind::Container
                } else {
                    p.skip(format!(
                        "{name}: avbildens namn är ogiltigt. Enheten blev en dator."
                    ));
                    Kind::Pc
                }
            }
            "virtualbox" | "vmware" => {
                p.assume(format!("{name}: den virtuella maskinen blev en dator."));
                Kind::Pc
            }
            other => {
                p.skip(format!("{name}: enhetstypen {} stöds inte.", clean(other, 40)));
                continue;
            }
        };
        if !text(props, "start_command").is_empty() || !text(props, "startup_script").is_empty() {
            p.skip(format!("{name}: startkommandon och startskript tas aldrig med."));
        }
        match config_of(files, base, kind, id, props)? {
            Some(c) if kind == "vpcs" => node.vpcs = Some(c),
            c => node.config = c,
        }
        if node.config.is_none() && matches!(kind, "dynamips" | "iou") {
            p.skip(format!("{name}: ingen startinställning följde med projektet."));
        }
        if let Some(ports) = props["ports_mapping"].as_array() {
            for port in ports.iter().take(256) {
                let Some(number) = port["port_number"].as_u64() else {
                    continue;
                };
                let vlan = port["vlan"]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|v| (1..=4094).contains(v))
                    .unwrap_or(1);
                let mode = port["type"].as_str().unwrap_or("access");
                if mode == "qinq" {
                    p.skip(format!("{name}: QinQ på port {number} blev en vanlig trunk."));
                }
                // Portarnas VLAN efter portnummer, tills kablarna ger dem namn.
                node.vlans.insert(
                    format!("#{number}"),
                    PortVlan {
                        vlan,
                        trunk: mode != "access",
                    },
                );
            }
        }
        if let Some(i) = p.add(node) {
            ids.insert(id, (i, kind, props));
        }
    }
    for l in links.iter().take(project::MAX_LINKS * 2) {
        let ends: Vec<(usize, String)> = l["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let (i, kind, props) = *ids.get(e["node_id"].as_str()?)?;
                let adapter = e["adapter_number"].as_u64().unwrap_or(0);
                let port = e["port_number"].as_u64().unwrap_or(0);
                // Etiketten är GNS3:s eget portnamn; annars räknas namnet fram.
                let label = clean(e["label"]["text"].as_str().unwrap_or(""), 40);
                let name = if project::port_name(&label).is_some() {
                    label
                } else {
                    match kind {
                        "dynamips" => dynamips_port(props, adapter, port),
                        "iou" => format!("e{adapter}/{port}"),
                        "ethernet_switch" | "ethernet_hub" => format!("e{port}"),
                        "cloud" | "nat" => format!("e{port}"),
                        _ => format!("e{adapter}"),
                    }
                };
                if let Some(v) = p.nodes[i].vlans.get(&format!("#{port}")).copied() {
                    p.nodes[i].vlans.insert(name.clone(), v);
                }
                Some((i, name))
            })
            .collect();
        match <[_; 2]>::try_from(ends) {
            Ok([a, b]) => p.cable(a, b),
            Err(_) => p.skip("En länk till en enhet som inte togs med ritades inte."),
        }
    }
    Ok(p)
}
