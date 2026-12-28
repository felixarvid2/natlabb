//! Läser av nätet som finns på datorn just nu (namnrymder, veth-par,
//! bryggor, Open vSwitch, VXLAN, VLAN-subgränssnitt, adresser, vägar,
//! nftables) och gör en topologi av det. Så kan ett nät som byggts av ett
//! eget skript (t.ex. Nordviks `bygg.sh`) visas och hanteras i programmet.
//!
//! Avläsningen delas i två: `gather` kör kommandona och `build` gör om
//! utdatan till en topologi. All tolkning är rena funktioner över strängar,
//! så den går att testa med sparade exempel.

use crate::annotate::is_marked;
use crate::exec::Output;
use crate::model::{Iface, LinkId, NodeId, NodeKind, Route, SubIface, Topology, VlanMode, Vxlan};
use crate::plan::{ResKind, Resource};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Resultatet av en avläsning.
#[derive(Clone, Debug, Default)]
pub struct Discovered {
    pub topo: Topology,
    /// Saker som inte gick att tolka eller hoppades över, på svenska.
    pub notes: Vec<String>,
    /// Namnrymder och gränssnitt (bryggor, veth, VXLAN ...) i datorns namnrymd som Nätlabb
    /// själv skapat (märket `natlabb`, se `crate::annotate`).
    pub ours: Vec<Resource>,
    /// Samma slags saker utan märke: skapade av annat, eller av Nätlabb 0.4.0 som inte märkte.
    pub foreign: Vec<Resource>,
}

// ---------------------------------------------------------------- råa data

#[derive(Clone, Debug, Default)]
struct RawVxlan {
    vni: u32,
    local: String,
    remote: String,
    port: u16,
    dev: String,
}

#[derive(Clone, Debug, Default)]
struct RawIf {
    name: String,
    index: u32,
    link_index: Option<u32>,
    link_netnsid: Option<i64>,
    mtu: u32,
    up: bool,
    master: Option<String>,
    /// `ip/prefix`, bara IPv4.
    addrs: Vec<String>,
    kind: Option<String>,
    /// Föräldern för ett VLAN-gränssnitt.
    parent: Option<String>,
    vlan_id: Option<u16>,
    vxlan: Option<RawVxlan>,
    /// `ifalias`: märket Nätlabb sätter på det den skapar.
    alias: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RawRoute {
    dst: String,
    gateway: String,
    dev: String,
    protocol: String,
}

#[derive(Clone, Debug, Default)]
struct NsData {
    /// `None` = värdens egen namnrymd.
    name: Option<String>,
    ifs: Vec<RawIf>,
    routes: Vec<RawRoute>,
    /// Namnrymdens egna nsid-nummer: nsid -> namn (om det går att namnge).
    nsids: HashMap<i64, Option<String>>,
    forwarding: bool,
    ipv6_disabled: bool,
    nft: String,
}

#[derive(Clone, Debug, Default)]
struct OvsIface {
    typ: String,
    options: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
struct OvsPort {
    name: String,
    tag: Option<u16>,
    trunks: Vec<u16>,
    ifaces: Vec<OvsIface>,
}

#[derive(Clone, Debug, Default)]
struct OvsBridge {
    name: String,
    ports: Vec<OvsPort>,
}

#[derive(Clone, Debug, Default)]
struct Raw {
    root: NsData,
    spaces: Vec<NsData>,
    ovs: Vec<OvsBridge>,
    notes: Vec<String>,
    /// Containrar som Nätlabb skapat (etiketten `natlabb`). En namnrymd med
    /// samma namn är en containers, inte en vanlig dator.
    containers: Vec<crate::container::ContainerInfo>,
}

// ------------------------------------------------------------ tolkning

fn jstr(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

/// Namnen från `ip netns list` (utan ` (id: N)`).
fn parse_netns_list(s: &str) -> Vec<String> {
    s.lines()
        .filter_map(|l| l.split_whitespace().next())
        // Nätlabbs egna namnrymder för 802.1X är inga enheter.
        .filter(|n| !n.starts_with(crate::dot1x::NS_PREFIX))
        .map(String::from)
        .collect()
}

/// `ip netns list-id`: rader som `nsid 0 (iproute2 netns name: vm-a)` eller `nsid 3`.
fn parse_nsids(s: &str) -> HashMap<i64, Option<String>> {
    let mut m = HashMap::new();
    for l in s.lines() {
        let mut w = l.split_whitespace();
        if w.next() != Some("nsid") {
            continue;
        }
        let Some(id) = w.next().and_then(|x| x.parse::<i64>().ok()) else {
            continue;
        };
        let name = l
            .split("name:")
            .nth(1)
            .map(|n| n.trim().trim_end_matches(')').trim().to_string());
        m.insert(id, name.filter(|n| !n.is_empty()));
    }
    m
}

/// `ip -d -j` för vxlan blandar in `fan-map ` (och en `info:`-rad) i JSON-utdatan, vilket gör den ogiltig.
fn clean_ip_json(s: &str) -> String {
    s.lines()
        .filter(|l| !l.starts_with("info:"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("fan-map ", "")
}

/// `ip -d -j addr show`.
fn parse_ifs(json: &str) -> Vec<RawIf> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&clean_ip_json(json)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for it in items {
        let name = jstr(&it, "ifname");
        if name.is_empty() {
            continue;
        }
        let info = it.get("linkinfo");
        let kind = info.map(|i| jstr(i, "info_kind")).filter(|k| !k.is_empty());
        let data = info.and_then(|i| i.get("info_data"));
        let num = |v: Option<&Value>, k: &str| v.and_then(|d| d.get(k)).and_then(|x| x.as_u64());
        let vxlan = (kind.as_deref() == Some("vxlan")).then(|| {
            let d = data;
            RawVxlan {
                vni: num(d, "id").unwrap_or(0) as u32,
                local: d.map(|d| jstr(d, "local")).unwrap_or_default(),
                remote: d.map(|d| jstr(d, "remote")).unwrap_or_default(),
                port: num(d, "port").unwrap_or(4789) as u16,
                dev: d.map(|d| jstr(d, "link")).unwrap_or_default(),
            }
        });
        let vlan_id = (kind.as_deref() == Some("vlan")).then(|| num(data, "id").unwrap_or(0) as u16);
        let parent = (kind.as_deref() == Some("vlan"))
            .then(|| jstr(&it, "link"))
            .filter(|p| !p.is_empty());
        let addrs = it
            .get("addr_info")
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter(|x| x.get("family").and_then(|f| f.as_str()) == Some("inet"))
                    .filter_map(|x| {
                        Some(format!(
                            "{}/{}",
                            x.get("local")?.as_str()?,
                            x.get("prefixlen")?.as_u64()?
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(RawIf {
            name,
            index: it.get("ifindex").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            link_index: it.get("link_index").and_then(|x| x.as_u64()).map(|x| x as u32),
            link_netnsid: it.get("link_netnsid").and_then(|x| x.as_i64()),
            mtu: it.get("mtu").and_then(|x| x.as_u64()).unwrap_or(1500) as u32,
            up: it
                .get("flags")
                .and_then(|f| f.as_array())
                .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP"))),
            master: Some(jstr(&it, "master")).filter(|m| !m.is_empty()),
            addrs,
            kind,
            parent,
            vlan_id,
            vxlan,
            alias: jstr(&it, "ifalias"),
        });
    }
    out
}

/// `ip -j route show`.
fn parse_routes(json: &str) -> Vec<RawRoute> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|r| RawRoute {
            dst: jstr(r, "dst"),
            gateway: jstr(r, "gateway"),
            dev: jstr(r, "dev"),
            protocol: jstr(r, "protocol"),
        })
        .filter(|r| !r.dst.is_empty())
        .collect()
}

/// OVS JSON: `["set", [..]]` blir elementen, ett ensamt värde blir en lista med ett element.
fn ovs_flatten(v: &Value) -> Vec<Value> {
    match v.as_array().map(|a| a.as_slice()) {
        Some([Value::String(t), Value::Array(items)]) if t == "set" => items.clone(),
        _ => vec![v.clone()],
    }
}

fn ovs_uuid(v: &Value) -> Option<String> {
    match v.as_array()?.as_slice() {
        [Value::String(t), Value::String(u)] if t == "uuid" => Some(u.clone()),
        _ => None,
    }
}

fn ovs_map(v: &Value) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some([Value::String(t), Value::Array(pairs)]) = v.as_array().map(|a| a.as_slice())
        && t == "map"
    {
        for p in pairs {
            if let Some([k, val]) = p.as_array().map(|a| a.as_slice()) {
                let s = match val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                m.insert(k.as_str().unwrap_or("").to_string(), s);
            }
        }
    }
    m
}

fn ovs_nums(v: &Value) -> Vec<u16> {
    ovs_flatten(v)
        .iter()
        .filter_map(|x| x.as_u64())
        .map(|x| x as u16)
        .collect()
}

/// Rader som kolumnnamn -> värde, efter `headings`.
fn ovs_rows(json: &str) -> Vec<HashMap<String, Value>> {
    let Ok(v) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    let heads: Vec<String> = v
        .get("headings")
        .and_then(|h| h.as_array())
        .map(|h| h.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    v.get("data")
        .and_then(|d| d.as_array())
        .map(|rows| {
            rows.iter()
                .filter_map(|r| r.as_array())
                .map(|r| heads.iter().cloned().zip(r.iter().cloned()).collect())
                .collect()
        })
        .unwrap_or_default()
}

/// Sätter ihop de tre tabellerna (`bridge`, `port`, `interface`) till bryggor med portar.
fn parse_ovs(bridges: &str, ports: &str, ifaces: &str) -> Vec<OvsBridge> {
    let mut iface_by_uuid = HashMap::new();
    for r in ovs_rows(ifaces) {
        let Some(u) = r.get("_uuid").and_then(ovs_uuid) else {
            continue;
        };
        iface_by_uuid.insert(
            u,
            OvsIface {
                typ: r.get("type").and_then(|x| x.as_str()).unwrap_or("").into(),
                options: r.get("options").map(ovs_map).unwrap_or_default(),
            },
        );
    }
    let mut port_by_uuid = HashMap::new();
    for r in ovs_rows(ports) {
        let Some(u) = r.get("_uuid").and_then(ovs_uuid) else {
            continue;
        };
        let ifaces = r
            .get("interfaces")
            .map(ovs_flatten)
            .unwrap_or_default()
            .iter()
            .filter_map(ovs_uuid)
            .filter_map(|i| iface_by_uuid.get(&i).cloned())
            .collect();
        port_by_uuid.insert(
            u,
            OvsPort {
                name: r.get("name").and_then(|x| x.as_str()).unwrap_or("").into(),
                tag: r.get("tag").map(ovs_nums).and_then(|t| t.first().copied()),
                trunks: r.get("trunks").map(ovs_nums).unwrap_or_default(),
                ifaces,
            },
        );
    }
    let mut out = Vec::new();
    for r in ovs_rows(bridges) {
        let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut ports: Vec<OvsPort> = r
            .get("ports")
            .map(ovs_flatten)
            .unwrap_or_default()
            .iter()
            .filter_map(ovs_uuid)
            .filter_map(|p| port_by_uuid.get(&p).cloned())
            .collect();
        ports.sort_by(|a, b| a.name.cmp(&b.name));
        out.push(OvsBridge { name, ports });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

// ---------------------------------------------------------- avläsning

/// Läser av nätet. `run` kör ett kommando som root och returnerar utdatan
/// (i GUI:t `Executor::run_blocking`, på kommandoraden `std::process`).
pub fn discover(run: &dyn Fn(&[String]) -> Output) -> anyhow::Result<Discovered> {
    let raw = gather(run)?;
    Ok(build(raw))
}

fn sh(run: &dyn Fn(&[String]) -> Output, args: &[&str]) -> Output {
    run(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

fn gather_ns(run: &dyn Fn(&[String]) -> Output, name: Option<&str>) -> Result<NsData, String> {
    let ip = |rest: &[&str]| {
        let mut v = vec!["ip"];
        if let Some(n) = name {
            v.extend(["-n", n]);
        }
        v.extend(rest);
        sh(run, &v)
    };
    let inside = |rest: &[&str]| {
        let mut v = vec![];
        if let Some(n) = name {
            v.extend(["ip", "netns", "exec", n]);
        }
        v.extend(rest);
        sh(run, &v)
    };
    let links = ip(&["-d", "-j", "addr", "show"]);
    if !links.ok() {
        return Err(links.stderr.trim().to_string());
    }
    let routes = ip(&["-j", "route", "show"]);
    let nsids = ip(&["netns", "list-id"]);
    let fwd = inside(&["sysctl", "-n", "net.ipv4.ip_forward"]);
    let v6 = inside(&["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"]);
    let nft = inside(&["nft", "list", "ruleset"]);
    Ok(NsData {
        name: name.map(String::from),
        // 802.1X:s veth-ändar hör till en switchport och är inga kablar.
        ifs: parse_ifs(&links.stdout)
            .into_iter()
            .filter(|i| !i.name.starts_with(crate::dot1x::LINK_PREFIX))
            .collect(),
        routes: if routes.ok() {
            parse_routes(&routes.stdout)
        } else {
            Vec::new()
        },
        nsids: if nsids.ok() {
            parse_nsids(&nsids.stdout)
        } else {
            HashMap::new()
        },
        forwarding: fwd.ok() && fwd.stdout.trim() == "1",
        // Okänt (kärnan saknar IPv6 eller sysctl) räknas som avstängt.
        ipv6_disabled: !(v6.ok() && v6.stdout.trim() == "0"),
        nft: if nft.ok() {
            nft.stdout.trim().to_string()
        } else {
            String::new()
        },
    })
}

fn gather(run: &dyn Fn(&[String]) -> Output) -> anyhow::Result<Raw> {
    let list = sh(run, &["ip", "netns", "list"]);
    if !list.ok() {
        anyhow::bail!("kunde inte läsa namnrymderna: {}", list.stderr.trim());
    }
    let root = gather_ns(run, None).map_err(|e| anyhow::anyhow!("kunde inte läsa gränssnitten: {e}"))?;
    let mut raw = Raw {
        root,
        ..Default::default()
    };
    for n in parse_netns_list(&list.stdout) {
        match gather_ns(run, Some(&n)) {
            Ok(d) => raw.spaces.push(d),
            Err(e) => raw.notes.push(format!(
                "Namnrymden {n} gick inte att läsa ({e}) och hoppades över."
            )),
        }
    }
    // Docker och Podman saknas ofta: tyst hopp över.
    for e in crate::model::Engine::ALL {
        let o = sh(
            run,
            &crate::container::ps_argv(e)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        );
        if o.ok() {
            raw.containers.extend(
                crate::container::parse_ps(e, &o.stdout)
                    .into_iter()
                    .filter(|c| c.natlabb.is_some()),
            );
        }
    }
    let ovs = |table: &str, cols: &str| {
        sh(
            run,
            &[
                "ovs-vsctl",
                "--timeout=5",
                "--format=json",
                &format!("--columns={cols}"),
                "list",
                table,
            ],
        )
    };
    let b = ovs("bridge", "name,ports");
    if b.ok() {
        let p = ovs("port", "_uuid,name,tag,trunks,interfaces");
        let i = ovs("interface", "_uuid,name,type,options");
        raw.ovs = parse_ovs(&b.stdout, &p.stdout, &i.stdout);
        // 802.1X:s managementben är ingen kabel.
        for br in &mut raw.ovs {
            br.ports
                .retain(|p| !p.name.starts_with(crate::dot1x::LINK_PREFIX));
        }
    }
    Ok(raw)
}

// ---------------------------------------------------- bygg av topologin

struct Builder<'a> {
    raw: &'a Raw,
    t: Topology,
    notes: Vec<String>,
    /// Namnrymd -> nod.
    ns_node: HashMap<String, NodeId>,
    /// Värdens hemmanod ("datorn"), skapas vid behov.
    datorn: Option<NodeId>,
    /// Port i värdens namnrymd -> (switch, VLAN).
    port_switch: HashMap<String, (NodeId, VlanMode)>,
    /// Gränssnitt (namnrymd, namn) som redan är kopplade i en länk -> (länk, är a-sidan).
    ends: HashMap<(Option<String>, String), (LinkId, bool)>,
    /// Värdens gränssnitt som inte ska bli noder (OVS interna, ovs-system ...).
    ignored: HashSet<String>,
}

fn kind_is(i: &RawIf, k: &str) -> bool {
    i.kind.as_deref() == Some(k)
}

fn mk_iface(i: &RawIf, bridged: bool, vlan: VlanMode, addrs: bool) -> Iface {
    Iface {
        wifi: None,
        name: i.name.clone(),
        addrs: if addrs { i.addrs.clone() } else { Vec::new() },
        mtu: (i.mtu != 1500).then_some(i.mtu),
        bridged,
        vlan,
        native_vlan: None,
        voice_vlan: None,
        up: i.up,
        vlans: Vec::new(),
        dhcp: false,
        auto6: Default::default(),
        port_security: None,
        dot1x: false,
        eap: None,
        nac: None,
        mac: String::new(),
        stp_cost: None,
        stp_priority: None,
        qos: None,
        vrf: String::new(),
        description: String::new(),
    }
}

fn vlan_mode(p: &OvsPort) -> VlanMode {
    if let Some(t) = p.tag {
        VlanMode::Access(t)
    } else if !p.trunks.is_empty() {
        VlanMode::Trunk(p.trunks.clone())
    } else {
        VlanMode::None
    }
}

impl<'a> Builder<'a> {
    fn ns(&self, name: Option<&str>) -> Option<&'a NsData> {
        match name {
            None => Some(&self.raw.root),
            Some(n) => self.raw.spaces.iter().find(|s| s.name.as_deref() == Some(n)),
        }
    }

    fn new_node(&mut self, kind: NodeKind, name: &str) -> NodeId {
        let id = self.t.add_node(kind, [0.0, 0.0]);
        let mut name = name.to_string();
        let mut n = 1;
        while self.t.nodes.iter().any(|x| x.name == name) {
            n += 1;
            name = format!("{}-{n}", name);
        }
        self.t.node_mut(id).unwrap().name = name;
        id
    }

    /// Motsatta änden av ett veth-par: (namnrymd, gränssnitt).
    fn peer(&self, ns: &NsData, i: &RawIf) -> Option<(Option<String>, &'a RawIf)> {
        let idx = i.link_index?;
        let target: Option<String> = match i.link_netnsid {
            None => ns.name.clone(),
            Some(n) => match ns.nsids.get(&n) {
                Some(Some(name)) => Some(name.clone()),
                // Okänt nsid inifrån en namnrymd: värden. Från värden: en okänd namnrymd (t.ex. Docker).
                _ if ns.name.is_some() => None,
                _ => return None,
            },
        };
        let other = self.ns(target.as_deref())?;
        let p = other.ifs.iter().find(|x| x.index == idx)?;
        // Ett veth-par pekar tillbaka på varandra; annars är det inte rätt par.
        if p.link_index.is_some_and(|b| b != i.index) {
            return None;
        }
        Some((target, p))
    }

    fn datorn(&mut self) -> NodeId {
        if let Some(d) = self.datorn {
            return d;
        }
        let id = self.new_node(NodeKind::Host, "datorn");
        self.t.node_mut(id).unwrap().ns.in_root = true;
        self.datorn = Some(id);
        id
    }

    fn link(&mut self, a: (NodeId, Iface, Option<String>), b: (NodeId, Iface, Option<String>)) {
        let id = self.t.add_link(a.0, b.0);
        self.ends.insert((a.2, a.1.name.clone()), (id, true));
        self.ends.insert((b.2, b.1.name.clone()), (id, false));
        let l = self.t.link_mut(id).unwrap();
        l.a.iface = a.1;
        l.b.iface = b.1;
    }

    /// Vxlan-tunnel från ett Linux-gränssnitt.
    fn vxlan_from_if(&self, i: &RawIf, bridged: bool, vlan: VlanMode) -> Vxlan {
        let v = i.vxlan.clone().unwrap_or_default();
        Vxlan {
            name: i.name.clone(),
            vni: v.vni,
            dstport: v.port,
            local: v.local,
            remote: v.remote,
            dev: v.dev,
            bridged,
            vlan,
        }
    }

    /// Vxlan-port i OVS (`type=vxlan`).
    fn vxlan_from_ovs(&mut self, p: &OvsPort, i: &OvsIface) -> Vxlan {
        let opt = |k: &str| i.options.get(k).cloned().unwrap_or_default();
        let local = opt("local_ip");
        let vni = opt("key").parse().unwrap_or_else(|_| {
            self.notes.push(format!(
                "Tunnelporten {} har VNI \"{}\" som inte är ett tal.",
                p.name,
                opt("key")
            ));
            0
        });
        let dev = self
            .raw
            .root
            .ifs
            .iter()
            .find(|x| {
                x.addrs
                    .iter()
                    .any(|a| a.split('/').next() == Some(local.as_str()))
            })
            .map(|x| x.name.clone())
            .unwrap_or_default();
        Vxlan {
            name: p.name.clone(),
            vni,
            dstport: opt("dst_port").parse().unwrap_or(4789),
            local,
            remote: opt("remote_ip"),
            dev,
            bridged: true,
            vlan: vlan_mode(p),
        }
    }

    fn add_single(&mut self, sw: NodeId, i: &RawIf, kind: NodeKind, vlan: VlanMode) {
        let name = match kind {
            NodeKind::Vm => i
                .name
                .strip_prefix("tap-")
                .filter(|s| !s.is_empty())
                .unwrap_or(&i.name)
                .to_string(),
            _ => i.name.clone(),
        };
        let n = self.new_node(kind, &name);
        let sw_if = mk_iface(i, false, vlan, false);
        let dev_if = Iface {
            name: i.name.clone(),
            up: i.up,
            ..Default::default()
        };
        self.link((sw, sw_if, None), (n, dev_if, None));
    }

    fn run(mut self) -> (Topology, Vec<String>) {
        let raw = self.raw;
        // OVS-bryggor och deras interna gränssnitt.
        for b in &raw.ovs {
            self.ignored.insert(b.name.clone());
        }
        for n in ["ovs-system", "ovs-netdev"] {
            self.ignored.insert(n.into());
        }

        // Switchar.
        let mut ovs_nodes = Vec::new();
        for b in &raw.ovs {
            let id = self.new_node(NodeKind::OvsSwitch, &b.name);
            ovs_nodes.push(id);
        }
        let mut lin_nodes = Vec::new();
        for br in raw.root.ifs.iter().filter(|i| kind_is(i, "bridge")) {
            if self.ignored.contains(&br.name) {
                continue;
            }
            let ports: Vec<&RawIf> = raw
                .root
                .ifs
                .iter()
                .filter(|p| p.master.as_deref() == Some(&br.name))
                .collect();
            let keep = ports.iter().any(|p| {
                kind_is(p, "tun")
                    || (kind_is(p, "veth") && self.peer(&raw.root, p).is_some_and(|(ns, _)| ns.is_some()))
            });
            if keep {
                let id = self.new_node(NodeKind::Switch, &br.name);
                lin_nodes.push((id, ports));
            } else {
                self.notes.push(format!(
                    "Bryggan {} hoppades över (ingen port går till en namnrymd eller VM).",
                    br.name
                ));
            }
        }

        // Namnrymder.
        for s in &raw.spaces {
            let name = s.name.clone().unwrap();
            let has_bridge = s.ifs.iter().any(|i| kind_is(i, "bridge"));
            let has_vxlan = s.ifs.iter().any(|i| kind_is(i, "vxlan"));
            let container = raw.containers.iter().find(|c| c.name == name);
            let kind = if container.is_some() {
                NodeKind::Container
            } else if has_bridge || has_vxlan {
                NodeKind::Host
            } else if s.forwarding {
                NodeKind::Router
            } else {
                NodeKind::Pc
            };
            let id = self.new_node(kind, &name);
            if let Some(c) = container {
                let n = self.t.node_mut(id).unwrap();
                n.container.engine = c.engine;
                n.container.image = c.image.clone();
            }
            self.ns_node.insert(name.clone(), id);
            let mut cfg = crate::model::NsConfig {
                forwarding: s.forwarding,
                disable_ipv6: s.ipv6_disabled,
                nft: s.nft.clone(),
                ..Default::default()
            };
            let bridge = s
                .ifs
                .iter()
                .find(|i| kind_is(i, "bridge"))
                .map(|b| b.name.clone());
            if let Some(b) = &bridge {
                cfg.bridge = b.clone();
            }
            for v in s.ifs.iter().filter(|i| kind_is(i, "vxlan")) {
                let bridged = bridge.is_some() && v.master == bridge;
                cfg.vxlans.push(self.vxlan_from_if(v, bridged, VlanMode::None));
            }
            for r in &s.routes {
                if r.protocol == "kernel" || r.dst.contains(':') {
                    continue;
                }
                if r.dst == "default" {
                    cfg.gateway = r.gateway.clone();
                } else {
                    let dev = if r.gateway.is_empty() {
                        r.dev.clone()
                    } else {
                        String::new()
                    };
                    cfg.routes.push(Route {
                        dest: r.dst.clone(),
                        via: r.gateway.clone(),
                        dev,
                        vrf: String::new(),
                    });
                }
            }
            for i in &s.ifs {
                let known =
                    i.name == "lo" || matches!(i.kind.as_deref(), Some("veth" | "bridge" | "vxlan" | "vlan"));
                if !known {
                    self.notes.push(format!(
                        "Gränssnittet {} i {name} hoppades över (typ {}).",
                        i.name,
                        i.kind.as_deref().unwrap_or("okänd")
                    ));
                }
            }
            self.t.node_mut(id).unwrap().ns = cfg;
        }

        // Portar på switchar. `veth` hanteras av parningen nedan.
        let mut veth_ports: Vec<(NodeId, String)> = Vec::new();
        for (sw, ports) in &lin_nodes {
            for p in ports {
                self.classify_port(*sw, p, VlanMode::None, &mut veth_ports);
            }
        }
        for (b, sw) in raw.ovs.iter().zip(&ovs_nodes) {
            for p in &b.ports {
                let Some(oi) = p.ifaces.first() else { continue };
                match oi.typ.as_str() {
                    "internal" => {}
                    "vxlan" => {
                        let v = self.vxlan_from_ovs(p, oi);
                        self.t.node_mut(*sw).unwrap().switch.vxlans.push(v);
                    }
                    "" | "system" | "tap" => {
                        let Some(i) = raw.root.ifs.iter().find(|i| i.name == p.name) else {
                            self.notes.push(format!(
                                "Porten {} i {} saknar gränssnitt på datorn.",
                                p.name, b.name
                            ));
                            continue;
                        };
                        self.classify_port(*sw, i, vlan_mode(p), &mut veth_ports);
                    }
                    other => self.notes.push(format!(
                        "Porten {} i {} har typen {other} och hoppades över.",
                        p.name, b.name
                    )),
                }
            }
        }

        // Veth-par.
        let mut seen: HashSet<(Option<String>, String)> = HashSet::new();
        let mut skipped = 0;
        let spaces: Vec<&NsData> = std::iter::once(&raw.root).chain(raw.spaces.iter()).collect();
        for ns in spaces {
            for i in ns.ifs.iter().filter(|i| kind_is(i, "veth")) {
                let key_a = (ns.name.clone(), i.name.clone());
                if seen.contains(&key_a) {
                    continue;
                }
                let Some((pns, p)) = self.peer(ns, i) else {
                    if ns.name.is_some() || !veth_ports.iter().any(|(_, n)| n == &i.name) {
                        skipped += 1;
                    }
                    continue;
                };
                seen.insert(key_a);
                seen.insert((pns.clone(), p.name.clone()));
                let a = self.side(ns.name.as_deref(), i, pns.as_deref());
                let b = self.side(pns.as_deref(), p, ns.name.as_deref());
                match (a, b) {
                    (Some(a), Some(b)) => {
                        // Switchen först, annars i den ordning de hittades.
                        if matches!(
                            self.t.node(b.0).map(|n| n.kind),
                            Some(NodeKind::Switch | NodeKind::OvsSwitch)
                        ) && !matches!(
                            self.t.node(a.0).map(|n| n.kind),
                            Some(NodeKind::Switch | NodeKind::OvsSwitch)
                        ) {
                            self.link(b, a);
                        } else {
                            self.link(a, b);
                        }
                    }
                    _ => skipped += 1,
                }
            }
        }
        if skipped > 0 {
            self.notes.push(format!("{skipped} veth-ände(ar) hoppades över (okänd motsida, t.ex. Docker, eller ingen koppling till en namnrymd)."));
        }
        // Veth-portar vars motsida inte gick att hitta: ett befintligt gränssnitt.
        for (sw, name) in veth_ports {
            if self.ends.contains_key(&(None, name.clone())) {
                continue;
            }
            if let Some(i) = raw.root.ifs.iter().find(|i| i.name == name) {
                let vlan = self
                    .port_switch
                    .get(&name)
                    .map(|p| p.1.clone())
                    .unwrap_or_default();
                self.add_single(sw, i, NodeKind::External, vlan);
            }
        }

        // Värdens egna VXLAN-enheter som inte är portar.
        for i in raw
            .root
            .ifs
            .iter()
            .filter(|i| kind_is(i, "vxlan") && i.master.is_none())
        {
            if self.ignored.contains(&i.name)
                || i.name.starts_with("vxlan_sys_")
                || self.port_switch.contains_key(&i.name)
            {
                continue;
            }
            let d = self.datorn();
            let v = self.vxlan_from_if(i, false, VlanMode::None);
            self.t.node_mut(d).unwrap().ns.vxlans.push(v);
        }

        self.subifaces();
        let mut t = std::mem::take(&mut self.t);
        layout(&mut t);
        (t, self.notes)
    }

    /// Sorterar en port på en switch: veth sparas till parningen, TAP blir VM,
    /// VXLAN en tunnelport och allt annat ett befintligt gränssnitt.
    fn classify_port(
        &mut self,
        sw: NodeId,
        i: &RawIf,
        vlan: VlanMode,
        veth_ports: &mut Vec<(NodeId, String)>,
    ) {
        match i.kind.as_deref() {
            Some("veth") => {
                self.port_switch.insert(i.name.clone(), (sw, vlan));
                veth_ports.push((sw, i.name.clone()));
            }
            Some("tun") => self.add_single(sw, i, NodeKind::Vm, vlan),
            Some("vxlan") => {
                let v = self.vxlan_from_if(i, true, vlan);
                self.t.node_mut(sw).unwrap().switch.vxlans.push(v);
                self.port_switch.insert(i.name.clone(), (sw, VlanMode::None));
            }
            _ => self.add_single(sw, i, NodeKind::External, vlan),
        }
    }

    /// Ena sidan av en länk: noden och dess gränssnitt.
    fn side(
        &mut self,
        ns: Option<&str>,
        i: &RawIf,
        other_ns: Option<&str>,
    ) -> Option<(NodeId, Iface, Option<String>)> {
        match ns {
            Some(n) => {
                let id = *self.ns_node.get(n)?;
                let s = self.ns(ns)?;
                let bridge = s
                    .ifs
                    .iter()
                    .find(|x| kind_is(x, "bridge"))
                    .map(|b| b.name.clone());
                let bridged = bridge.is_some() && i.master == bridge;
                Some((
                    id,
                    mk_iface(i, bridged, VlanMode::None, true),
                    Some(n.to_string()),
                ))
            }
            None => {
                if let Some((sw, vlan)) = self.port_switch.get(&i.name).cloned() {
                    Some((sw, mk_iface(i, false, vlan, false), None))
                } else if other_ns.is_some() {
                    let d = self.datorn();
                    Some((d, mk_iface(i, false, VlanMode::None, true), None))
                } else {
                    None
                }
            }
        }
    }

    /// VLAN-gränssnitt blir `SubIface` på sitt föräldragränssnitt.
    fn subifaces(&mut self) {
        let raw = self.raw;
        let spaces: Vec<&NsData> = std::iter::once(&raw.root).chain(raw.spaces.iter()).collect();
        for ns in spaces {
            for v in ns.ifs.iter().filter(|i| kind_is(i, "vlan")) {
                let sub = SubIface {
                    down: false,
                    vid: v.vlan_id.unwrap_or(0),
                    addrs: v.addrs.clone(),
                    mtu: (v.mtu != 1500).then_some(v.mtu),
                    vrf: String::new(),
                };
                let parent = v.parent.clone().unwrap_or_default();
                let Some((lid, is_a)) = self.ends.get(&(ns.name.clone(), parent.clone())).copied() else {
                    self.notes.push(format!("VLAN-gränssnittet {} hoppades över (föräldern {parent} är inte en kabel i ritningen).", v.name));
                    continue;
                };
                if let Some(l) = self.t.link_mut(lid) {
                    let ep = if is_a { &mut l.a } else { &mut l.b };
                    ep.iface.vlans.push(sub);
                    ep.iface.vlans.sort_by_key(|s| s.vid);
                }
            }
        }
    }
}

/// Tunnelenheter som Nätlabb skapar mot Azure-VM:ar (WireGuard och VXLAN med
/// adresser i 10.254.0.0/16). De hör till en Azure-nod, inte till labbet.
fn is_azure_if(i: &RawIf) -> bool {
    kind_is(i, "wireguard")
        || (kind_is(i, "tun") && i.name.starts_with("wg-"))
        || i.vxlan.as_ref().is_some_and(|v| v.local.starts_with("10.254."))
}

/// Tar bort Azure-tunnlarna ur rådata och ger deras namn.
fn strip_azure(raw: &mut Raw) -> Vec<String> {
    let mut names = Vec::new();
    for ns in std::iter::once(&mut raw.root).chain(raw.spaces.iter_mut()) {
        ns.ifs.retain(|i| {
            let az = is_azure_if(i);
            if az {
                names.push(i.name.clone());
            }
            !az
        });
    }
    for b in &mut raw.ovs {
        b.ports.retain(|p| !names.contains(&p.name));
    }
    names
}

fn build(mut raw: Raw) -> Discovered {
    let azure = strip_azure(&mut raw);
    if !azure.is_empty() {
        raw.notes.push(format!(
            "Tunnlar till Azure ({}) hoppades över. Lägg till en Azure-nod för dem.",
            azure.join(", ")
        ));
    }
    let b = Builder {
        raw: &raw,
        t: Topology::default(),
        notes: raw.notes.clone(),
        ns_node: HashMap::new(),
        datorn: None,
        port_switch: HashMap::new(),
        ends: HashMap::new(),
        ignored: HashSet::new(),
    };
    let (topo, mut notes) = b.run();
    let (ours, foreign) = classify_owners(&raw);
    if !ours.is_empty() {
        notes.push(format!(
            "{} av resurserna är märkta som Nätlabbs; resten ({}) skapades av annat och rörs inte vid nedrivning.",
            ours.len(),
            foreign.len()
        ));
    }
    Discovered {
        topo,
        notes,
        ours,
        foreign,
    }
}

/// Sorterar namnrymder och värdens gränssnitt efter om Nätlabb märkt dem.
fn classify_owners(raw: &Raw) -> (Vec<Resource>, Vec<Resource>) {
    let (mut ours, mut foreign) = (Vec::new(), Vec::new());
    let mut put = |marked: bool, r: Resource| {
        if marked { ours.push(r) } else { foreign.push(r) }
    };
    for ns in &raw.spaces {
        let Some(name) = &ns.name else { continue };
        let marked = ns.ifs.iter().any(|i| i.name == "lo" && is_marked(&i.alias));
        put(marked, Resource::new(ResKind::Namespace, name, None));
    }
    for i in &raw.root.ifs {
        let kind = match i.kind.as_deref() {
            Some("bridge") => ResKind::Bridge,
            Some("veth" | "vxlan" | "wireguard" | "tun") => ResKind::Link,
            _ => continue,
        };
        put(is_marked(&i.alias), Resource::new(kind, &i.name, None));
    }
    (ours, foreign)
}

// ------------------------------------------------------------- layout

const SPACING: f32 = 160.0;

/// Switchar i en rad i mitten med grannarna ovanför och under, resten
/// (värdar och namnrymder utan switch) i kolumner till höger.
fn layout(t: &mut Topology) {
    let mut pos: HashMap<NodeId, [f32; 2]> = HashMap::new();
    let switches: Vec<NodeId> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .map(|n| n.id)
        .collect();
    let neighbours = |t: &Topology, id: NodeId| -> Vec<NodeId> {
        let mut v: Vec<NodeId> = t.links_of(id).map(|l| l.other(id)).collect();
        v.dedup();
        v
    };
    // Vilka grannar som hör till vilken switch.
    let mut assigned: HashSet<NodeId> = switches.iter().copied().collect();
    let mut groups: Vec<(NodeId, Vec<NodeId>)> = Vec::new();
    for &sw in &switches {
        let mut g = Vec::new();
        for n in neighbours(t, sw) {
            if assigned.insert(n) {
                g.push(n);
            }
        }
        groups.push((sw, g));
    }
    let widths: Vec<f32> = groups
        .iter()
        .map(|(_, g)| {
            let above = g.len().div_ceil(2);
            (above.max(1) as f32 * SPACING).max(SPACING)
        })
        .collect();
    let mut cx = 100.0 + widths.first().copied().unwrap_or(0.0) / 2.0;
    let mut max_x: f32 = 0.0;
    for (k, (sw, g)) in groups.iter().enumerate() {
        pos.insert(*sw, [cx, 300.0]);
        let above = g.len().div_ceil(2);
        for (j, n) in g.iter().enumerate() {
            let (row, count, idx) = if j < above {
                (140.0, above, j)
            } else {
                (460.0, g.len() - above, j - above)
            };
            let x = cx + (idx as f32 - (count as f32 - 1.0) / 2.0) * SPACING;
            pos.insert(*n, [x, row]);
            max_x = max_x.max(x);
        }
        max_x = max_x.max(cx);
        if let Some(w) = widths.get(k + 1) {
            cx += widths[k] / 2.0 + w / 2.0 + 100.0;
        }
    }
    // Resten i kolumner.
    let mut x = if pos.is_empty() { 100.0 } else { max_x + 260.0 };
    loop {
        let unplaced: Vec<NodeId> = t
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !pos.contains_key(id))
            .collect();
        if unplaced.is_empty() {
            break;
        }
        let mut frontier: Vec<NodeId> = unplaced
            .iter()
            .copied()
            .filter(|&id| neighbours(t, id).iter().any(|n| pos.contains_key(n)))
            .collect();
        if frontier.is_empty() {
            frontier.push(unplaced[0]);
        }
        for (row, id) in frontier.iter().enumerate() {
            pos.insert(*id, [x, 140.0 + row as f32 * SPACING]);
        }
        x += 220.0;
    }
    for n in &mut t.nodes {
        if let Some(p) = pos.get(&n.id) {
            n.pos = *p;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Ett gränssnitt som `ip -d -j addr show` skriver det.
    fn ifj(index: u32, name: &str, kind: Option<&str>, extra: Value) -> Value {
        let mut v = json!({"ifindex": index, "ifname": name, "flags": ["BROADCAST", "UP", "LOWER_UP"], "mtu": 1500, "addr_info": []});
        if let Some(k) = kind {
            v["linkinfo"] = json!({"info_kind": k});
        }
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    fn addr(a: &str, p: u32) -> Value {
        json!({"family": "inet", "local": a, "prefixlen": p})
    }

    fn ns(name: Option<&str>, ifs: Vec<Value>, nsids: &[(i64, Option<&str>)]) -> NsData {
        NsData {
            name: name.map(String::from),
            ifs: parse_ifs(&Value::Array(ifs).to_string()),
            nsids: nsids.iter().map(|(i, n)| (*i, n.map(String::from))).collect(),
            ipv6_disabled: true,
            ..Default::default()
        }
    }

    const OVS_BRIDGES: &str = r#"{"data":[["nv",["set",[["uuid","p1"],["uuid","p2"],["uuid","p3"],["uuid","p4"]]]]],"headings":["name","ports"]}"#;
    const OVS_PORTS: &str = r#"{"data":[
      [["uuid","p1"],"v-a",110,["set",[]],["uuid","i1"]],
      [["uuid","p2"],"v-r",["set",[]],["set",[10,110]],["uuid","i2"]],
      [["uuid","p3"],"vx",110,["set",[]],["uuid","i3"]],
      [["uuid","p4"],"nv",["set",[]],["set",[]],["uuid","i4"]]],
      "headings":["_uuid","name","tag","trunks","interfaces"]}"#;
    const OVS_IFACES: &str = r#"{"data":[
      [["uuid","i1"],"v-a","",["map",[]]],
      [["uuid","i2"],"v-r","",["map",[]]],
      [["uuid","i3"],"vx","vxlan",["map",[["dst_port","4789"],["key","110"],["local_ip","172.16.0.1"],["remote_ip","172.16.0.2"]]]],
      [["uuid","i4"],"nv","internal",["map",[]]]],
      "headings":["_uuid","name","type","options"]}"#;

    #[test]
    fn small_parsers() {
        assert_eq!(parse_netns_list("vm-a (id: 0)\nr\n\n"), ["vm-a", "r"]);
        let m = parse_nsids("nsid 0 (iproute2 netns name: vm-a)\nnsid 1\n");
        assert_eq!(m[&0].as_deref(), Some("vm-a"));
        assert_eq!(m[&1], None);
        let r = parse_routes(
            r#"[{"dst":"default","gateway":"10.0.0.1","dev":"eth0","flags":[]},{"dst":"10.0.0.0/24","dev":"eth0","protocol":"kernel","scope":"link"}]"#,
        );
        assert_eq!(r[0].gateway, "10.0.0.1");
        assert_eq!(r[1].protocol, "kernel");
        assert!(parse_routes("skräp").is_empty());
        assert!(parse_ifs("").is_empty());
    }

    #[test]
    fn real_vxlan_output_with_fan_map_noise() {
        // Så här ser utdatan från iproute2 ut för en vxlan-enhet (verkligt exempel, förkortat).
        let s = r#"[{"ifindex":5,"ifname":"vxlan0","flags":["BROADCAST","UP"],"mtu":1450,"master":"br0","linkinfo":{"info_kind":"vxlan","info_data":{"id":110,"remote":"10.0.0.2"fan-map ,"local":"10.0.0.1","link":"ul-a","port":4789}},"addr_info":[]}]
info: Using default fan map value (33)"#;
        let v = parse_ifs(s);
        assert_eq!(v.len(), 1);
        let x = v[0].vxlan.as_ref().unwrap();
        assert_eq!(
            (x.vni, x.port, x.dev.as_str(), x.remote.as_str()),
            (110, 4789, "ul-a", "10.0.0.2")
        );
        assert_eq!(v[0].master.as_deref(), Some("br0"));
    }

    #[test]
    fn ovs_tables() {
        let b = parse_ovs(OVS_BRIDGES, OVS_PORTS, OVS_IFACES);
        assert_eq!(b.len(), 1);
        let p: HashMap<_, _> = b[0].ports.iter().map(|p| (p.name.as_str(), p)).collect();
        assert_eq!(p["v-a"].tag, Some(110));
        assert_eq!(p["v-r"].trunks, [10, 110]);
        assert_eq!(p["v-r"].tag, None);
        assert_eq!(p["vx"].ifaces[0].typ, "vxlan");
        assert_eq!(p["vx"].ifaces[0].options["key"], "110");
        assert_eq!(p["nv"].ifaces[0].typ, "internal");
    }

    fn sample() -> Raw {
        let veth = |peer: u32, nsid: i64, extra: Value| {
            let mut v = json!({"link_index": peer, "link_netnsid": nsid});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let root = ns(
            None,
            vec![
                ifj(1, "lo", None, json!({})),
                ifj(2, "nv", Some("tun"), json!({})),
                ifj(10, "v-a", Some("veth"), veth(2, 0, json!({}))),
                ifj(11, "v-r", Some("veth"), veth(2, 1, json!({}))),
                ifj(20, "br9", Some("bridge"), json!({})),
                ifj(21, "tapx", Some("tun"), json!({"master": "br9"})),
                ifj(22, "v-b", Some("veth"), veth(2, 2, json!({"master": "br9"}))),
                ifj(23, "eth9", None, json!({"master": "br9", "mtu": 9000})),
                ifj(
                    30,
                    "ul-g",
                    Some("veth"),
                    veth(2, 3, json!({"addr_info": [addr("172.16.0.1", 30)]})),
                ),
                ifj(40, "docker0", Some("bridge"), json!({})),
                ifj(
                    41,
                    "vethd",
                    Some("veth"),
                    veth(40, 7, json!({"master": "docker0"})),
                ),
                ifj(
                    50,
                    "vxr",
                    Some("vxlan"),
                    json!({"linkinfo": {"info_kind": "vxlan", "info_data": {"id": 5, "local": "172.16.0.1", "remote": "172.16.0.2", "port": 4789, "link": "ul-g"}}}),
                ),
            ],
            &[(0, Some("a")), (1, Some("r")), (2, Some("b")), (3, Some("h"))],
        );
        let a = ns(
            Some("a"),
            vec![
                ifj(1, "lo", None, json!({})),
                ifj(
                    2,
                    "eth0",
                    Some("veth"),
                    veth(
                        10,
                        0,
                        json!({"mtu": 1450, "addr_info": [addr("10.0.0.2", 24), {"family":"inet6","local":"fe80::1","prefixlen":64}]}),
                    ),
                ),
            ],
            &[(0, None)],
        );
        let mut a = a;
        a.routes = parse_routes(
            r#"[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"},{"dst":"10.0.0.0/24","dev":"eth0","protocol":"kernel"},{"dst":"10.9.0.0/16","gateway":"10.0.0.254","dev":"eth0"}]"#,
        );
        let mut r = ns(
            Some("r"),
            vec![
                ifj(2, "trunk", Some("veth"), veth(11, 0, json!({}))),
                ifj(
                    3,
                    "trunk.10",
                    Some("vlan"),
                    json!({"link": "trunk", "link_index": 2, "mtu": 1450, "linkinfo": {"info_kind": "vlan", "info_data": {"id": 10}}, "addr_info": [addr("192.168.1.1", 26)]}),
                ),
                ifj(
                    4,
                    "trunk.20",
                    Some("vlan"),
                    json!({"link": "trunk", "linkinfo": {"info_kind": "vlan", "info_data": {"id": 20}}}),
                ),
            ],
            &[(0, None)],
        );
        r.forwarding = true;
        r.nft = "table inet nordvik {\n}".into();
        let b = ns(
            Some("b"),
            vec![ifj(2, "eth0", Some("veth"), veth(22, 0, json!({})))],
            &[(0, None)],
        );
        let h = ns(
            Some("h"),
            vec![
                ifj(
                    2,
                    "ul-h",
                    Some("veth"),
                    veth(30, 0, json!({"addr_info": [addr("172.16.0.2", 30)]})),
                ),
                ifj(3, "br0", Some("bridge"), json!({})),
                ifj(
                    4,
                    "vxlan0",
                    Some("vxlan"),
                    json!({"master": "br0", "linkinfo": {"info_kind": "vxlan", "info_data": {"id": 110, "local": "172.16.0.2", "remote": "172.16.0.1", "port": 4789, "link": "ul-h"}}}),
                ),
            ],
            &[(0, None)],
        );
        Raw {
            root,
            spaces: vec![a, r, b, h],
            ovs: parse_ovs(OVS_BRIDGES, OVS_PORTS, OVS_IFACES),
            notes: vec![],
            containers: vec![],
        }
    }

    fn kind_of(t: &Topology, name: &str) -> NodeKind {
        t.nodes
            .iter()
            .find(|n| n.name == name)
            .unwrap_or_else(|| panic!("saknar {name}"))
            .kind
    }

    /// Länken mellan två noder (i valfri ordning): (iface på `x`, iface på `y`).
    fn link_between<'a>(t: &'a Topology, x: &str, y: &str) -> (&'a Iface, &'a Iface) {
        let id = |n: &str| t.nodes.iter().find(|m| m.name == n).unwrap().id;
        let (xi, yi) = (id(x), id(y));
        let l = t
            .links
            .iter()
            .find(|l| l.a.node == xi && l.b.node == yi || l.a.node == yi && l.b.node == xi)
            .unwrap_or_else(|| panic!("ingen länk {x}-{y}"));
        if l.a.node == xi {
            (&l.a.iface, &l.b.iface)
        } else {
            (&l.b.iface, &l.a.iface)
        }
    }

    #[test]
    fn namespace_of_a_labelled_container_becomes_a_container_node() {
        use crate::container::ContainerInfo;
        use crate::model::Engine;
        let mut raw = sample();
        let info = |name: &str, natlabb: Option<&str>| ContainerInfo {
            engine: Engine::Podman,
            name: name.into(),
            image: "alpine:latest".into(),
            state: "running".into(),
            natlabb: natlabb.map(String::from),
            ..Default::default()
        };
        // `gather` släpper redan containrar utan etikett; här provas bara matchningen på namn.
        raw.containers = vec![info("a", Some("natlabb")), info("r1", Some("natlabb"))];
        let t = build(raw).topo;
        assert_eq!(kind_of(&t, "a"), NodeKind::Container);
        let a = t.nodes.iter().find(|n| n.name == "a").unwrap();
        assert_eq!(a.container.engine, Engine::Podman);
        assert_eq!(a.container.image, "alpine:latest");
        assert!(!a.container.existing);
        // De andra är som förut.
        assert_eq!(kind_of(&t, "r"), NodeKind::Router);
    }

    #[test]
    fn gather_asks_for_containers_and_ignores_missing_engines() {
        use crate::exec::Output;
        let run = |argv: &[String]| -> Output {
            let (code, out) = match argv.first().map(String::as_str) {
                Some("docker") => (None, String::new()),
                Some("podman") => (
                    Some(0),
                    r#"[{"Id":"1068b832429b5eff","Names":["pc1"],"Image":"alpine","State":"running","Labels":{"natlabb":"x"}},{"Id":"22","Names":["andras"],"Image":"nginx","State":"running","Labels":{}}]"#.to_string(),
                ),
                _ if argv.starts_with(&["ip".into(), "netns".into(), "list".into()]) => (Some(0), "pc1\n".into()),
                _ => (Some(0), String::new()),
            };
            Output {
                code,
                stdout: out,
                stderr: String::new(),
            }
        };
        let d = discover(&run).unwrap();
        assert_eq!(kind_of(&d.topo, "pc1"), NodeKind::Container);
    }

    #[test]
    fn builds_topology() {
        let d = build(sample());
        let t = &d.topo;
        assert_eq!(kind_of(t, "nv"), NodeKind::OvsSwitch);
        assert_eq!(kind_of(t, "br9"), NodeKind::Switch);
        assert_eq!(kind_of(t, "a"), NodeKind::Pc);
        assert_eq!(kind_of(t, "r"), NodeKind::Router);
        assert_eq!(kind_of(t, "h"), NodeKind::Host);
        assert_eq!(kind_of(t, "datorn"), NodeKind::Host);
        assert!(t.nodes.iter().find(|n| n.name == "datorn").unwrap().ns.in_root);
        assert!(
            t.nodes.iter().all(|n| n.name != "docker0"),
            "docker0 ska inte bli en switch"
        );
        assert_eq!(kind_of(t, "tapx"), NodeKind::Vm);
        assert_eq!(kind_of(t, "eth9"), NodeKind::External);

        // Access, trunk och adresser (bara IPv4), MTU bara om den avviker.
        let (sw, a) = link_between(t, "nv", "a");
        assert_eq!(
            (sw.name.as_str(), sw.vlan.clone()),
            ("v-a", VlanMode::Access(110))
        );
        assert_eq!(
            (a.name.as_str(), a.addrs.clone(), a.mtu),
            ("eth0", vec!["10.0.0.2/24".to_string()], Some(1450))
        );
        let (sw, r) = link_between(t, "nv", "r");
        assert_eq!(sw.vlan, VlanMode::Trunk(vec![10, 110]));
        // VLAN-subgränssnitt på trunken.
        assert_eq!(r.vlans.len(), 2);
        assert_eq!(
            r.vlans[0],
            SubIface {
                down: false,
                vid: 10,
                addrs: vec!["192.168.1.1/26".into()],
                mtu: Some(1450),
                vrf: String::new()
            }
        );
        assert_eq!(r.vlans[1].vid, 20);

        // Linuxbrygga: VM och befintligt kort.
        let (p, _) = link_between(t, "br9", "tapx");
        assert_eq!(p.name, "tapx");
        let (p, _) = link_between(t, "br9", "eth9");
        assert_eq!((p.name.as_str(), p.mtu), ("eth9", Some(9000)));
        assert!(link_between(t, "br9", "b").0.name == "v-b");

        // Underlay mellan datorn och värden, tunnlar.
        let (d_if, h_if) = link_between(t, "datorn", "h");
        assert_eq!(d_if.addrs, ["172.16.0.1/30"]);
        assert_eq!(h_if.name, "ul-h");
        let nv = t.nodes.iter().find(|n| n.name == "nv").unwrap();
        assert_eq!(nv.switch.vxlans.len(), 1);
        let vx = &nv.switch.vxlans[0];
        assert_eq!(
            (vx.vni, vx.dstport, vx.dev.as_str(), vx.vlan.clone()),
            (110, 4789, "ul-g", VlanMode::Access(110))
        );
        let h = t.nodes.iter().find(|n| n.name == "h").unwrap();
        assert_eq!(h.ns.bridge, "br0");
        assert!(h.ns.vxlans[0].bridged);
        let datorn = t.nodes.iter().find(|n| n.name == "datorn").unwrap();
        assert_eq!(datorn.ns.vxlans[0].name, "vxr");

        // Namnrymdernas inställningar.
        let an = t.nodes.iter().find(|n| n.name == "a").unwrap();
        assert_eq!(an.ns.gateway, "10.0.0.1");
        assert_eq!(
            an.ns.routes,
            [Route {
                dest: "10.9.0.0/16".into(),
                via: "10.0.0.254".into(),
                dev: String::new(),
                vrf: String::new()
            }]
        );
        let rn = t.nodes.iter().find(|n| n.name == "r").unwrap();
        assert!(rn.ns.forwarding && rn.ns.nft.starts_with("table inet nordvik"));

        // Docker-parets ände hoppades över och sa till.
        assert!(
            d.notes.iter().any(|n| n.contains("hoppades över")),
            "{:?}",
            d.notes
        );
    }

    #[test]
    fn marks_tell_ours_from_foreign() {
        let json = r#"[{"ifname":"br0","ifindex":5,"flags":["UP"],"linkinfo":{"info_kind":"bridge"}},
            {"ifname":"nl-sw","ifindex":6,"flags":["UP"],"ifalias":"natlabb:lab","linkinfo":{"info_kind":"bridge"}}]"#;
        let mut raw = Raw::default();
        raw.root.ifs = parse_ifs(json);
        let lo = |alias: &str| NsData {
            name: Some("pc1".into()),
            ifs: vec![RawIf {
                name: "lo".into(),
                alias: alias.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        raw.spaces.push(lo("natlabb:lab"));
        let mut other = lo("");
        other.name = Some("docker1".into());
        raw.spaces.push(other);
        let (ours, foreign) = classify_owners(&raw);
        assert!(ours.contains(&Resource::new(ResKind::Bridge, "nl-sw", None)));
        assert!(ours.contains(&Resource::new(ResKind::Namespace, "pc1", None)));
        assert!(foreign.contains(&Resource::new(ResKind::Bridge, "br0", None)));
        assert!(foreign.contains(&Resource::new(ResKind::Namespace, "docker1", None)));
        assert_eq!(ours.len() + foreign.len(), 4);
    }

    #[test]
    fn azure_tunnels_are_ignored() {
        let mut raw = sample();
        let before = build(raw.clone()).topo;
        raw.root.ifs.push(RawIf {
            name: "wg-az1".into(),
            index: 900,
            kind: Some("wireguard".into()),
            ..Default::default()
        });
        raw.root.ifs.push(RawIf {
            name: "vx-az1".into(),
            index: 901,
            kind: Some("vxlan".into()),
            master: Some("br9".into()),
            vxlan: Some(RawVxlan {
                vni: 4203,
                local: "10.254.3.1".into(),
                remote: "10.254.3.2".into(),
                port: 4789,
                dev: "wg-az1".into(),
            }),
            ..Default::default()
        });
        let d = build(raw);
        assert_eq!(d.topo, before);
        assert!(d.notes.iter().any(|n| n.contains("Azure")));
    }

    #[test]
    fn layout_is_spread_out() {
        let t = build(sample()).topo;
        for (i, a) in t.nodes.iter().enumerate() {
            for b in &t.nodes[i + 1..] {
                let d = ((a.pos[0] - b.pos[0]).powi(2) + (a.pos[1] - b.pos[1]).powi(2)).sqrt();
                assert!(d >= 150.0, "{} och {} ligger för nära ({d})", a.name, b.name);
            }
        }
    }

    #[test]
    fn empty_system_gives_empty_topology() {
        let d = build(Raw::default());
        assert!(d.topo.nodes.is_empty() && d.topo.links.is_empty());
    }
}
