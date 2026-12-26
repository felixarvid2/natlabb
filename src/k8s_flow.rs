//! Paketflödet i ett Kubernetes-kluster, simulerat: en förfrågan till en
//! NodePort (tjänsten väljer en podd) och trafiken mellan poddar på olika
//! noder (VXLAN, flannel).
//!
//! Vägen på kablarna är labbets vanliga simulering. Poddarnas adresser delas ut
//! först i det byggda klustret, så här används exempeladresser: nodernas
//! poddnät i tur och ordning.

use super::*;
use crate::inspect::LiveState;
use crate::model::NodeId;
use crate::packetflow::{
    EthHdr, Flow, Headers, IpHdr, Layer, Location, Step, StepKind, VxlanHdr, fake_mac, simulate_ping,
};
use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddrV4};

const TCP: u8 = 6;

/// Dit en förfrågan i klustret ska.
#[derive(Debug, PartialEq)]
pub struct Target {
    pub cluster: String,
    /// Noden paketet kommer till (NodePort) eller utgår från (mellan poddar).
    pub entry: NodeId,
    /// Appens plats i listan och NodePort-porten.
    pub app: Option<(usize, u16)>,
    /// Poddens adress när målet var en poddadress.
    pub pod: Option<Ipv4Addr>,
}

/// `adress:port` där adressen är en nod och porten en apps NodePort.
pub fn nodeport(t: &Topology, to: &str) -> Option<Target> {
    let sock: SocketAddrV4 = to.trim().parse().ok()?;
    cluster_names(t).into_iter().find_map(|name| {
        let c = cluster(t, &name);
        let entry = members(t, &name)
            .find(|n| node_addr(t, n).is_some_and(|a| a.1 == *sock.ip()))?
            .id;
        let app = (0..c.apps.len()).find(|&i| node_port(&c, i) == Some(sock.port()))?;
        Some(Target {
            cluster: name,
            entry,
            app: Some((app, sock.port())),
            pod: None,
        })
    })
}

/// En poddadress, frågad från en nod i klustret.
fn pod_target(t: &Topology, from: NodeId, to: &str) -> Option<Target> {
    let ip: Ipv4Addr = to.trim().parse().ok()?;
    let cluster_name = of(t.node(from)?)?.cluster_name().to_string();
    let (base, len) = parse_cidr(cluster(t, &cluster_name).pod_cidr())?;
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    (u32::from(ip) & mask == u32::from(base) & mask).then_some(Target {
        cluster: cluster_name,
        entry: from,
        app: None,
        pod: Some(ip),
    })
}

/// Målet om `to` hör till ett kluster.
pub fn target(t: &Topology, from: NodeId, to: &str) -> Option<Target> {
    nodeport(t, to).or_else(|| pod_target(t, from, to))
}

/// Nodens exempelpoddnät: det `i`:te /24-nätet i klustrets poddnät.
fn pod_net(c: &Cluster, i: usize) -> u32 {
    let base = parse_cidr(c.pod_cidr()).map_or(0x0a2a_0000, |(b, _)| u32::from(b));
    base + (i as u32) * 256
}

fn inner(src: Ipv4Addr, dst: Ipv4Addr, macs: (String, String)) -> Headers {
    Headers {
        eth: Some(EthHdr {
            src_mac: macs.0,
            dst_mac: macs.1,
            vlan: None,
            cvlan: None,
            ethertype: 0x0800,
        }),
        ip: Some(IpHdr {
            src: src.into(),
            dst: dst.into(),
            ttl: 63,
            proto: TCP,
        }),
        ..Headers::default()
    }
}

/// Gör ett ICMP-steg i den vanliga simuleringen till ett TCP-steg.
fn as_tcp(s: &mut Step) {
    if s.headers.icmp.take().is_some()
        && let Some(ip) = &mut s.headers.ip
    {
        ip.proto = TCP;
    }
}

/// Stegen fram till att förfrågan är framme (utan svaret), eller alla om den stoppas.
fn request(flow: &Flow) -> (Vec<Step>, bool) {
    match flow.steps.iter().position(|s| s.kind == StepKind::Deliver) {
        Some(i) => (flow.steps[..i].to_vec(), true),
        None => (flow.steps.clone(), false),
    }
}

pub fn simulate(t: &Topology, from: NodeId, to: &Target, live: Option<&LiveState>) -> Result<Flow> {
    let c = cluster(t, &to.cluster);
    let nodes: Vec<&Node> = members(t, &to.cluster).collect();
    let name = |id: NodeId| t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    let addr = |id: NodeId| t.node(id).and_then(|n| node_addr(t, n)).map(|a| a.1);
    let at = nodes.iter().position(|n| n.id == to.entry).unwrap_or(0);
    let Some(entry_ip) = addr(to.entry) else {
        bail!("{} har ingen IPv4-adress.", name(to.entry));
    };

    // Vilken nod och adress podden har.
    let (pod_node, pod_ip, port, app_name) = match (to.app, to.pod) {
        (Some((i, _)), _) => {
            let app = &c.apps[i];
            // Den andra noden när det finns flera repliker, så att VXLAN syns.
            let other = if app.replicas > 1 {
                (at + 1) % nodes.len()
            } else {
                at
            };
            let ip = Ipv4Addr::from(pod_net(&c, other) + 2);
            (other, ip, app.port, app.name.clone())
        }
        (None, Some(ip)) => {
            let i = (u32::from(ip).wrapping_sub(pod_net(&c, 0)) / 256) as usize;
            if i >= nodes.len() {
                bail!("Ingen nod i klustret har poddnätet för {ip}.");
            }
            (i, ip, 0, String::new())
        }
        (None, None) => bail!("Inget mål i klustret."),
    };

    let mut flow = if let Some((_, node_port)) = to.app {
        let base = simulate_ping(t, from, &entry_ip.to_string(), live)?;
        let (mut steps, arrived) = request(&base);
        steps.iter_mut().for_each(as_tcp);
        for s in &mut steps {
            if s.kind == StepKind::IcmpEchoRequest {
                s.text = format!(
                    "{} skickar en förfrågan (TCP) till {entry_ip}:{node_port}, NodePort för appen {app_name}.",
                    name(from)
                );
            }
        }
        let mut flow = Flow {
            steps,
            to_ip: format!("{entry_ip}:{node_port}"),
            ..base
        };
        if !arrived {
            flow.delivered = false;
            return Ok(flow);
        }
        flow
    } else {
        Flow {
            steps: Vec::new(),
            source: crate::packetflow::Source::Simulation,
            summary: String::new(),
            findings: Vec::new(),
            observed_macs: false,
            from,
            to_ip: pod_ip.to_string(),
            delivered: false,
        }
    };

    let entry = to.entry;
    let here = Location::Node(entry);
    // Trafik utifrån får nodens flannel-adress som avsändare (kube-proxy).
    let src_ip = Ipv4Addr::from(pod_net(&c, at) + u32::from(to.app.is_none()) * 2);
    let mac = |id: NodeId, dev: &str| fake_mac(id, dev);
    let ip_headers = |src: Ipv4Addr, dst: Ipv4Addr| Headers {
        ip: Some(IpHdr {
            src: IpAddr::V4(src),
            dst: IpAddr::V4(dst),
            ttl: 63,
            proto: TCP,
        }),
        ..Headers::default()
    };
    if let Some((i, _)) = to.app {
        let replicas = c.apps[i].replicas;
        if replicas == 0 {
            flow.steps.push(Step::new(
                StepKind::Drop {
                    reason: "appen har inga poddar".into(),
                },
                here,
                Layer::L3,
                ip_headers(src_ip, entry_ip),
                format!("Tjänsten {app_name} har inga poddar (0 repliker), så förbindelsen nekas."),
            ));
            flow.delivered = false;
            flow.summary = "Ingen podd svarar.".into();
            return Ok(flow);
        }
        flow.steps.push(Step::new(
            StepKind::Nat,
            here,
            Layer::L3,
            ip_headers(src_ip, pod_ip),
            format!(
                "kube-proxy i {}: tjänsten {app_name} väljer en av {replicas} poddar. Målet skrivs om till {pod_ip}:{port} och avsändaren till nodens adress i poddnätet, {src_ip}.",
                name(entry)
            ),
        ));
    } else {
        flow.steps.push(Step::new(
            StepKind::IcmpEchoRequest,
            here,
            Layer::L3,
            ip_headers(src_ip, pod_ip),
            format!("En podd på {} ({src_ip}) skickar till {pod_ip}.", name(entry)),
        ));
    }

    let target_node = nodes[pod_node].id;
    if target_node != entry {
        let Some(other_ip) = addr(target_node) else {
            bail!("{} har ingen IPv4-adress.", name(target_node));
        };
        let inside = inner(
            src_ip,
            pod_ip,
            (mac(entry, "flannel.1"), mac(target_node, "flannel.1")),
        );
        let outer = |eth: Option<EthHdr>| Headers {
            eth,
            ip: Some(IpHdr {
                src: entry_ip.into(),
                dst: other_ip.into(),
                ttl: 64,
                proto: 17,
            }),
            vxlan: Some(VxlanHdr {
                vni: 1,
                udp_src: 49152,
                udp_dst: VXLAN_PORT,
            }),
            inner: Some(Box::new(inside.clone())),
            ..Headers::default()
        };
        flow.steps.push(Step::new(
            StepKind::VxlanEncap,
            here,
            Layer::L3,
            outer(None),
            format!(
                "Podden {pod_ip} finns på {}. {} kapslar in ramen i VXLAN (flannel, VNI 1, UDP {VXLAN_PORT}): yttre IP {entry_ip} -> {other_ip}, inre {src_ip} -> {pod_ip}.",
                name(target_node),
                name(entry)
            ),
        ));
        let underlay = simulate_ping(t, entry, &other_ip.to_string(), live)?;
        let (path, arrived) = request(&underlay);
        for mut s in path {
            if s.kind == StepKind::IcmpEchoRequest {
                continue;
            }
            if s.headers.arp.is_none() {
                s.headers = outer(s.headers.eth.take());
                if s.kind == StepKind::Frame {
                    s.text = format!(
                        "VXLAN-paketet går på kabeln: utåt {entry_ip} -> {other_ip}, inuti {src_ip} -> {pod_ip}."
                    );
                }
            }
            flow.steps.push(s);
        }
        flow.findings.extend(underlay.findings);
        if !arrived {
            flow.delivered = false;
            flow.summary = format!("VXLAN-paketet når inte {}.", name(target_node));
            return Ok(flow);
        }
        flow.steps.push(Step::new(
            StepKind::VxlanDecap,
            Location::Node(target_node),
            Layer::L3,
            inside,
            format!(
                "{} packar upp VXLAN: kvar är paketet till podden {pod_ip}.",
                name(target_node)
            ),
        ));
    }
    flow.steps.push(Step::new(
        StepKind::Deliver,
        Location::Node(target_node),
        Layer::L3,
        ip_headers(src_ip, pod_ip),
        format!(
            "Podden {pod_ip} på {} tar emot förfrågan. Svaret går samma väg tillbaka, och adresserna skrivs tillbaka (conntrack).",
            name(target_node)
        ),
    ));
    flow.delivered = true;
    flow.summary = if target_node == entry {
        format!("Förfrågan nådde en podd på {}.", name(target_node))
    } else {
        format!(
            "Förfrågan gick via {} och VXLAN till en podd på {}.",
            name(entry),
            name(target_node)
        )
    };
    Ok(flow)
}
