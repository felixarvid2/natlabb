//! Ögonblicksbilder: ritningen och (om nätet är byggt) nätets läge med ett namn,
//! och jämförelsen mellan två bilder som en lista på svenska.
//!
//! Bilderna ligger bredvid labbfilen, i `<labbfilen>.ogonblick/` (t.ex.
//! `lab.json.ogonblick/`). Inga sökvägar sparas i dem, så de följer med om
//! labbfilen och katalogen flyttas eller kopieras tillsammans. Ritningen kan
//! innehålla lösenord: katalogen får läget 0700 och filerna 0600, och när
//! Nätlabb körs med sudo får de labbfilens ägare.
//!
//! Läget innehåller bara det som går att jämföra. Räknare, åldrar, ordning och
//! MAC-adresser (som byts när nätet byggs om) jämförs inte som tal: en
//! MAC-adress översätts till enheten och gränssnittet den hör till.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::assistant::mask;
use crate::inspect::{self, FdbKind, LiveState, Runner};
use crate::model::{Iface, Node, NodeId, NodeKind, Topology, VlanMode};
use crate::{portsecurity, services};

/// Filformatets version.
pub const VERSION: u32 = 1;
/// Katalogens namn är labbfilens namn plus det här.
pub const DIR_SUFFIX: &str = ".ogonblick";
/// Längsta namnet på en bild (tecken).
pub const MAX_NAME: usize = 60;
/// Större filer läses inte.
const MAX_FILE: u64 = 32 * 1024 * 1024;

/// En ögonblicksbild.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub name: String,
    /// Sekunder sedan 1970.
    pub time: u64,
    pub topology: Topology,
    /// Saknas om nätet inte var byggt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<NetState>,
}

/// Nätets läge, bara det som går att jämföra.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct NetState {
    /// Nyckel: enhetens namn.
    pub nodes: BTreeMap<String, NodeState>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct NodeState {
    /// Enheten fanns i ritningen men inte i datorn.
    #[serde(default)]
    pub missing: bool,
    #[serde(default)]
    pub ifaces: BTreeMap<String, IfaceState>,
    #[serde(default)]
    pub routes: BTreeSet<RouteState>,
    /// Nyckel: `"adress gränssnitt"`, värde: MAC-adressen.
    #[serde(default)]
    pub neigh: BTreeMap<String, String>,
    #[serde(default)]
    pub forwarding: Option<bool>,
    #[serde(default)]
    pub forwarding6: Option<bool>,
    #[serde(default)]
    pub nft: Vec<String>,
    /// Open vSwitch-flöden utan räknare.
    #[serde(default)]
    pub flows: BTreeSet<String>,
    #[serde(default)]
    pub macs: BTreeSet<MacState>,
    /// Tjänstens namn och om den kör.
    #[serde(default)]
    pub services: BTreeMap<String, bool>,
    /// EVPN: `"VNI 110: aa:bb:.. via 10.255.0.12"` (eller gränssnittet) och
    /// `"VNI 110: VTEP 10.255.0.12"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evpn: BTreeSet<String>,
    /// RPKI: kontakten med servern, antalet ROA:er och rutternas läge.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rpki: BTreeSet<String>,
    /// NAT64: om översättaren kör och vilka IPv6-datorer som har en adress.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub nat64: BTreeSet<String>,
    /// SD-WAN: `"klass mot motpart: underlag"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sdwan: BTreeSet<String>,
    /// Gästportal: de inloggade som `"gränssnitt adress (MAC)"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub portal: BTreeSet<String>,
    /// SIEM: larmen som `"regel: källa"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub siem: BTreeSet<String>,
    /// Multicast: snoopade grupper på switchar, och PIM-grannar, RP och
    /// IGMP-grupper på routrar.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub multicast: BTreeSet<String>,
    /// MSTP: `"instans port roll läge"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub mst: BTreeSet<String>,
    /// LLDP-grannarna: `"port: namn port"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub lldp: BTreeSet<String>,
    /// Trådlösa datorers anslutning: `"ansluten till ap1 (Kontor)"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub wifi: BTreeSet<String>,
    /// Inloggningarna på 802.1X-portar: `"port: användare (mac) metod VLAN"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub auth: BTreeSet<String>,
    /// IS-IS-grannarna: `"namn på gränssnitt, nivå N: tillstånd"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub isis: BTreeSet<String>,
    /// EIGRP: `"granne ADRESS på gränssnitt"` och `"nät via ADRESS"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub eigrp: BTreeSet<String>,
    /// HSRP: `"gränssnitt grupp N adress: Active"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub hsrp: BTreeSet<String>,
    /// MPLS: LDP-grannar, etikettabellen och VPN-rutterna.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub mpls: BTreeSet<String>,
    /// DHCPv6-PD: delegerade prefix och LAN-adresser.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pd: BTreeSet<String>,
    /// SRv6: SID och inkapslingar, `"väg 10.1.2.0/24: fc00:.."`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub srv6: BTreeSet<String>,
    /// BFD-sessionerna: `"granne på gränssnitt: uppe"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub bfd: BTreeSet<String>,
    /// Internetlänkarna enligt vakten: gränssnittet och om det svarar.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub uplinks: BTreeMap<String, bool>,
    /// Policyreglernas träffar i paket, `"regel 1"`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub policy: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct IfaceState {
    pub admin_up: bool,
    pub carrier: bool,
    #[serde(default)]
    pub addrs: BTreeSet<String>,
    #[serde(default)]
    pub mtu: u32,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub master: String,
}

impl IfaceState {
    fn working(&self) -> bool {
        self.admin_up && self.carrier
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteState {
    pub dst: String,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub dev: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub metric: Option<u32>,
    /// VRF:en, tom för den vanliga tabellen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MacState {
    pub mac: String,
    pub vlan: Option<u16>,
    pub port: String,
    pub fixed: bool,
}

/// Det som skiljer två bilder åt, per enhet.
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct Diff {
    /// Nyckel: enhetens namn (`Ritningen` för sådant som inte hör till en).
    pub devices: BTreeMap<String, Vec<String>>,
    /// Upplysningar om jämförelsen.
    pub notes: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    fn add(&mut self, device: &str, line: String) {
        let v = self.devices.entry(device.to_string()).or_default();
        if !v.contains(&line) {
            v.push(line);
        }
    }

    /// Alla rader som `enhet: text`.
    pub fn lines(&self) -> Vec<String> {
        self.devices
            .iter()
            .flat_map(|(d, l)| l.iter().map(move |l| format!("{d}: {l}")))
            .collect()
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        if self.is_empty() {
            out.push_str("Inga skillnader.\n");
        }
        for (d, lines) in &self.devices {
            out.push_str(&format!("{d}\n"));
            for l in lines {
                out.push_str(&format!("  {l}\n"));
            }
        }
        for n in &self.notes {
            out.push_str(&format!("Obs: {n}\n"));
        }
        out
    }
}

/// Lab-nivåns rubrik i en [`Diff`].
pub const DRAWING: &str = "Ritningen";

// ---------------------------------------------------------------- lagring

/// Katalogen för labbfilens bilder.
pub fn dir_for(lab: &Path) -> PathBuf {
    let mut name = lab.file_name().unwrap_or_default().to_os_string();
    name.push(DIR_SUFFIX);
    lab.with_file_name(name)
}

/// Namnet som det får sparas, utan omgivande blanksteg.
pub fn check_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        bail!("Ge ögonblicksbilden ett namn.");
    }
    if n.chars().count() > MAX_NAME {
        bail!("Namnet är för långt (högst {MAX_NAME} tecken).");
    }
    if n.chars().any(char::is_control) {
        bail!("Namnet får inte innehålla styrtecken.");
    }
    Ok(n.to_string())
}

/// Filnamnet byggs bara av säkra tecken, så ett namn kan inte peka ut ur katalogen.
fn file_name(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let mut h: u64 = 0xcbf29ce484222325;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{slug}-{:08x}.json", h as u32)
}

/// Katalogen, om den finns och är en vanlig katalog (ingen symbolisk länk).
fn existing_dir(lab: &Path) -> Result<Option<PathBuf>> {
    let dir = dir_for(lab);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => Ok(Some(dir)),
        Ok(_) => bail!("{} är inte en katalog.", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("kunde inte läsa {}", dir.display())),
    }
}

/// Med sudo får filen labbfilens ägare, så att användaren kan läsa den.
pub(crate) fn hand_over(path: &Path, lab: &Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid har inga förutsättningar.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(m) = std::fs::metadata(lab) {
        let _ = std::os::unix::fs::lchown(path, Some(m.uid()), Some(m.gid()));
    }
}

/// Sparar en ny bild bredvid labbfilen. Ett namn som redan finns nekas.
pub fn save(lab: &Path, snap: &Snapshot) -> Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let name = check_name(&snap.name)?;
    if list(lab)?.0.iter().any(|s| s.name == name) {
        bail!("Det finns redan en ögonblicksbild som heter \"{name}\".");
    }
    let dir = match existing_dir(lab)? {
        Some(d) => d,
        None => {
            let d = dir_for(lab);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&d)
                .with_context(|| format!("kunde inte skapa {}", d.display()))?;
            hand_over(&d, lab);
            d
        }
    };
    let path = dir.join(file_name(&name));
    let mut json = zeroize::Zeroizing::new(serde_json::to_string_pretty(snap)?);
    // En bild av ett skyddat labb skyddas med samma lösenord.
    match crate::skydd::key_for(lab) {
        Some(pw) => *json = crate::skydd::seal(json.as_bytes(), &pw)?,
        None if crate::skydd::file_is_protected(lab) => {
            bail!("Labbfilen är skyddad med lösenord: öppna den först.")
        }
        None => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("kunde inte skapa {}", path.display()))?;
    f.write_all(json.as_bytes())?;
    hand_over(&path, lab);
    Ok(path)
}

fn read(lab: &Path, path: &Path) -> Result<Snapshot> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.len() > MAX_FILE {
        bail!("inte en vanlig fil, eller för stor");
    }
    let bytes = std::fs::read(path)?;
    let v: Value = if crate::skydd::is_envelope(&bytes) {
        serde_json::from_slice(&crate::skydd::open_for(lab, &bytes)?)?
    } else {
        serde_json::from_slice(&bytes)?
    };
    let version = v.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version > VERSION as u64 {
        bail!("skapad av en nyare version av Nätlabb (format {version})");
    }
    Ok(serde_json::from_value(v)?)
}

/// Bilderna, äldst först, och de filer som inte gick att läsa.
pub fn list(lab: &Path) -> Result<(Vec<Snapshot>, Vec<String>)> {
    let (mut found, mut bad) = (Vec::new(), Vec::new());
    let Some(dir) = existing_dir(lab)? else {
        return Ok((found, bad));
    };
    for e in std::fs::read_dir(&dir)?.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        match read(lab, &p) {
            Ok(s) => found.push(s),
            Err(err) => bad.push(format!("{}: {err}", p.display())),
        }
    }
    found.sort_by(|a, b| (a.time, &a.name).cmp(&(b.time, &b.name)));
    Ok((found, bad))
}

/// Skriver om bilderna bredvid labbet när dess lösenord sätts, byts eller tas
/// bort, så att det inte blir kvar kopior i klartext. Ger filerna som inte gick.
pub fn reprotect(
    lab: &Path,
    old: Option<&crate::skydd::Password>,
    new: Option<&crate::skydd::Password>,
) -> Result<Vec<String>> {
    let mut failed = Vec::new();
    let Some(dir) = existing_dir(lab)? else {
        return Ok(failed);
    };
    for e in std::fs::read_dir(&dir)?.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json")
            || !std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
        {
            continue;
        }
        let redo = || -> Result<()> {
            let bytes = crate::skydd::read_limited(&p)?;
            let plain = match old {
                _ if !crate::skydd::is_envelope(&bytes) => zeroize::Zeroizing::new(bytes),
                Some(pw) => crate::skydd::open(&bytes, pw)?,
                None => bail!("redan skyddad med ett annat lösenord"),
            };
            let out = match new {
                Some(pw) => crate::skydd::seal(&plain, pw)?.into_bytes(),
                None => plain.to_vec(),
            };
            crate::skydd::write_file(&p, &out, true)?;
            Ok(())
        };
        if let Err(err) = redo() {
            failed.push(format!("{}: {err}", p.display()));
        }
    }
    Ok(failed)
}

pub fn load(lab: &Path, name: &str) -> Result<Snapshot> {
    let (all, bad) = list(lab)?;
    let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
    match all.iter().find(|s| s.name == name.trim()) {
        Some(s) => Ok(s.clone()),
        None => bail!(
            "Det finns ingen ögonblicksbild som heter \"{}\" (finns: {}).{}",
            name.trim(),
            if names.is_empty() {
                "inga".to_string()
            } else {
                names.join(", ")
            },
            if bad.is_empty() {
                String::new()
            } else {
                format!(" Oläsliga filer: {}.", bad.join("; "))
            }
        ),
    }
}

pub fn delete(lab: &Path, name: &str) -> Result<()> {
    let s = load(lab, name)?;
    let Some(dir) = existing_dir(lab)? else {
        bail!("Det finns inga ögonblicksbilder.");
    };
    for e in std::fs::read_dir(dir)?.flatten() {
        if read(lab, &e.path()).is_ok_and(|x| x.name == s.name) {
            std::fs::remove_file(e.path())?;
        }
    }
    Ok(())
}

/// En ny bild av ritningen, med läget om det finns.
pub fn new(name: &str, t: &Topology, live: Option<NetState>) -> Result<Snapshot> {
    Ok(Snapshot {
        version: VERSION,
        name: check_name(name)?,
        time: crate::journal::now(),
        topology: t.clone(),
        live,
    })
}

// ---------------------------------------------------------------- avläsning

/// Läser av nätet för ritningen `t`. `None` om inget av det finns i datorn.
pub fn collect_live(t: &Topology, run: &Runner) -> Option<NetState> {
    collect_both(t, run).1
}

/// Som [`collect_live`], men ger också den råa avläsningen (med grannskapen),
/// så att inspelningen klarar sig med en enda avläsning.
pub fn collect_both(t: &Topology, run: &Runner) -> (LiveState, Option<NetState>) {
    let live = inspect::collect(t, run);
    let host_links = run(&inspect::links_argv(None))
        .ok()
        .and_then(|o| inspect::parse_links(&o).ok())
        .unwrap_or_default();
    let ovs_ports = t
        .nodes
        .iter()
        .any(|n| n.kind == NodeKind::OvsSwitch)
        .then(|| {
            run(&portsecurity::ovs_ports_argv())
                .ok()
                .map(|o| portsecurity::parse_ovs_ports(&o))
        })
        .flatten()
        .unwrap_or_default();
    let ovs_names: BTreeMap<String, String> = ovs_ports
        .iter()
        .map(|(name, port)| (port.to_string(), name.to_string()))
        .collect();
    let mut st = NetState::default();
    let mut found = false;
    for n in &t.nodes {
        let mut s = NodeState::default();
        if n.kind.is_switch() {
            if !switch_state(t, n, &live, &host_links, &ovs_names, run, &mut s) {
                s.missing = true;
            }
        } else if let Some(ns) = n.netns() {
            if live.missing_ns.iter().any(|m| m == ns) {
                s.missing = true;
            } else if let Some(x) = live.ns.get(ns) {
                ns_state(x, None, &mut s);
            }
        } else if n.kind == NodeKind::Host {
            // Datorn själv: bara labbets egna gränssnitt, inte hela datorns nät.
            let own = own_ifaces(t, n.id);
            if let Some(x) = live.ns.get("") {
                ns_state(x, Some(&own), &mut s);
            }
        } else {
            continue;
        }
        found |= !s.missing && (n.netns().is_some() || n.kind.is_switch() || !s.ifaces.is_empty());
        if !s.missing {
            s.wifi = crate::wifi_roam::snapshot_lines(t, n.id, run);
            for (port, path) in crate::dot1x::status_paths(t, n) {
                let argv = ["tail", "-n", "8", &path].map(String::from);
                if let Ok(out) = run(&argv) {
                    s.auth.extend(crate::nac::sessions(&out).iter().map(|x| {
                        let vlan = x.vlan.map_or_else(String::new, |v| format!(" VLAN {v}"));
                        format!("{port}: {} ({}) {}{vlan}", x.user, x.mac, x.method.label())
                    }));
                }
            }
        }
        if !s.missing
            && crate::nat64::of(n).is_some()
            && let Ok(out) = run(&crate::nat64::show_argv(&n.name))
        {
            let live = crate::nat64::parse_show(&out);
            let state = if live.running { "kör" } else { "stoppad" };
            s.nat64.insert(format!("NAT64 {state}"));
            for (v6, v4) in live.mappings {
                s.nat64.insert(format!("{v6} är {v4}"));
            }
        }
        if !s.missing
            && t.sdwan.as_ref().is_some_and(|x| x.member(n.id).is_some())
            && let Ok(out) = run(&crate::sdwan::show_argv(&n.name))
            && let Some(live) = crate::sdwan::show::parse(&out)
        {
            for p in &live.state.paths {
                s.sdwan
                    .insert(format!("{} mot {}: {}", p.class, p.peer, p.colours.join(" + ")));
            }
        }
        if !s.missing
            && crate::gastportal::enabled(n)
            && let Ok(out) = run(&crate::gastportal::show_argv(&n.name))
            && let Ok(guests) = serde_json::from_str::<Vec<crate::gastportal::server::Guest>>(out.trim())
        {
            s.portal
                .extend(guests.iter().map(|g| format!("{} {} ({})", g.iface, g.ip, g.mac)));
        }
        if !s.missing
            && n.ns.routing.bgp.as_ref().is_some_and(|b| b.rpki.on())
            && let Ok(out) = run(&crate::rpki::show_argv(&n.name))
        {
            let x = crate::rpki::parse_status(&out);
            s.rpki.insert(format!(
                "server {}",
                if x.connected { "nådd" } else { "inte nådd" }
            ));
            s.rpki.insert(format!("{} ROA:er", x.roas));
            s.rpki
                .extend(x.routes.iter().map(|(st, net)| format!("{net}: {}", st.label())));
        }
        if !s.missing
            && let Some(index) = n.ns.services.iter().position(crate::siem::is_siem)
            && let Ok(out) = run(&["cat".to_string(), crate::siem::data_file(&n.name, index)])
            && let Ok(state) = serde_json::from_str::<crate::siem::State>(&out)
        {
            for a in &state.alarms {
                s.siem.insert(format!("{}: {}", a.rule, a.who));
            }
        }
        if !s.missing
            && crate::evpn::of(n).is_some()
            && let Ok(out) = run(&crate::evpn::show_argv(&n.name))
        {
            for x in crate::evpn::parse_show(&out) {
                for v in x.vteps {
                    s.evpn.insert(format!("VNI {}: VTEP {v}", x.vni));
                }
                for m in x.macs {
                    let at = if m.vtep.is_empty() {
                        format!("på {}", m.iface)
                    } else {
                        format!("via {}", m.vtep)
                    };
                    s.evpn.insert(format!("VNI {}: {} {at}", x.vni, m.mac));
                }
            }
        }
        if !s.missing
            && crate::frr::runs(t, n, "pimd")
            && let Ok(out) = run(&crate::pim::show_argv(&n.name))
        {
            let p = crate::pim::parse_show(&out);
            s.multicast
                .extend(p.neighbors.iter().map(|x| format!("PIM-granne {x}")));
            s.multicast.extend(p.rp.iter().map(|x| format!("RP {x}")));
            s.multicast
                .extend(p.groups.iter().map(|x| format!("IGMP-grupp {x}")));
        }
        if !s.missing
            && n.switch.mstp.is_some()
            && crate::rstpd::applies(n)
            && let Ok(out) = run(&crate::rstpd::show_argv(n.id))
        {
            for i in crate::rstpd::parse_instances(&out) {
                s.mst.extend(
                    i.ports
                        .iter()
                        .map(|(port, role, state)| format!("{} {port} {role} {state}", i.id)),
                );
            }
        }
        if !s.missing
            && crate::lldp::applies(n)
            && let Ok(out) = run(&crate::lldp::show_argv(n.id))
            && let Some(seen) = crate::lldp::parse_neighbors(&out)
        {
            s.lldp
                .extend(seen.iter().map(|x| format!("{}: {} {}", x.local, x.name, x.port)));
        }
        if !s.missing && n.switch.multicast.is_some() && n.kind.is_switch() {
            let read = |a: &[String]| run(a).ok();
            if let Some(x) = crate::mcast::read(n, &read) {
                s.multicast.extend(
                    x.groups
                        .iter()
                        .map(|g| format!("grupp {} på {}", g.group, g.port)),
                );
            }
        }
        if !s.missing
            && (crate::pd::server_of(n).is_some() || crate::pd::client_of(n).is_some())
            && let Ok(out) = run(&crate::pd::show_argv(&n.name))
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let live = crate::pd::parse_show(&out, now);
            s.pd.extend(live.leases.iter().map(|l| format!("{} till {}", l.prefix, l.mac)));
            s.pd.extend(live.lans.iter().map(|(port, addr)| format!("{port}: {addr}")));
        }
        if !s.missing
            && crate::srv6::of(n).is_some()
            && let Ok(out) = run(&crate::srv6::show_argv(&n.name))
        {
            s.srv6
                .extend(crate::srv6::parse_show(&out).routes.iter().map(|r| {
                    let table = if r.table.is_empty() {
                        String::new()
                    } else {
                        format!(" tabell {}", r.table)
                    };
                    format!("{}{table}: {} {}", r.dst, r.kind, r.what)
                }));
        }
        if !s.missing
            && let Some(argv) = if crate::frr::runs(t, n, "ldpd") {
                Some(crate::mpls::show_argv(&n.name))
            } else {
                crate::sr::of(n).map(|_| crate::sr::show_argv(&n.name))
            }
            && let Ok(out) = run(&argv)
        {
            let m = crate::mpls::parse_show(&out);
            s.mpls.extend(m.policies.iter().map(|p| {
                let state = if p.active { "uppe" } else { "nere" };
                format!(
                    "SR-policy {} mot {} färg {}: {state}",
                    p.name, p.endpoint, p.color
                )
            }));
            s.mpls.extend(
                m.neighbors
                    .iter()
                    .map(|x| format!("LDP-granne {}: {}", x.router_id, x.state)),
            );
            s.mpls.extend(m.lfib.iter().map(|x| {
                format!(
                    "etikett {} -> {} via {}",
                    x.in_label,
                    if x.out_labels.is_empty() {
                        "bort"
                    } else {
                        &x.out_labels
                    },
                    x.next
                )
            }));
            s.mpls.extend(
                m.routes
                    .iter()
                    .map(|x| format!("VPN-rutt {} {} {}", x.rd, x.prefix, x.next_hop)),
            );
        }
        if !s.missing
            && crate::frr::runs(t, n, "bfdd")
            && let Ok(out) = run(&crate::bfd::show_argv(&n.name))
        {
            for x in crate::bfd::parse_show(&out) {
                let state = if x.up { "uppe" } else { "nere" };
                s.bfd.insert(format!("{} på {}: {state}", x.peer, x.iface));
            }
        }
        if !s.missing
            && crate::frr::runs(t, n, "isisd")
            && let Ok(out) = run(&crate::isis::neighbors_argv(&n.name))
        {
            for x in crate::isis::parse_neighbors(&out) {
                s.isis.insert(format!(
                    "{} på {}, nivå {}: {}",
                    x.system, x.iface, x.level, x.state
                ));
            }
        }
        if !s.missing
            && crate::eigrp::enabled(n)
            && let Ok(out) = run(&crate::eigrp::show_argv(&n.name))
            && let Some(st) = crate::eigrp::parse_status(&out)
        {
            for x in st.neighbors.iter().filter(|x| x.up) {
                s.eigrp.insert(format!("granne {} på {}", x.address, x.iface));
            }
            for r in &st.routes {
                for p in r.paths.iter().filter(|p| p.successor) {
                    s.eigrp.insert(format!("{} via {}", r.prefix, p.via));
                }
            }
        }
        if !s.missing
            && crate::hsrp::enabled(n)
            && let Ok(out) = run(&crate::hsrp::show_argv(&n.name))
        {
            for g in crate::hsrp::parse_status(&out) {
                s.hsrp.insert(format!(
                    "{} grupp {} {}: {}",
                    g.iface,
                    g.group,
                    g.vip,
                    g.state.label()
                ));
            }
        }
        if !s.missing
            && !crate::wan::watch_argv(n).is_empty()
            && let Ok(out) = run(&crate::wan::show_argv(&n.name))
        {
            for u in crate::wan::parse_status(&out).uplinks {
                if let Some(up6) = u.up6 {
                    s.uplinks.insert(format!("{} (IPv6)", u.iface), up6);
                }
                s.uplinks.insert(u.iface, u.up);
            }
            for (table, up) in crate::wan::parse_status(&out).rules {
                let nr = table - crate::wan::POLICY_TABLE + 1;
                s.uplinks.insert(format!("regel {nr}"), up);
            }
        }
        if !s.missing
            && crate::wan::policy::nft_argv(n).is_some()
            && let Ok(out) = run(&crate::wan::policy::counters_argv(&n.name))
        {
            for (nr, packets, _) in crate::wan::policy::parse_counters(&out) {
                s.policy.insert(format!("regel {nr}"), packets);
            }
        }
        if !s.missing {
            for (i, svc) in n.ns.services.iter().enumerate() {
                let up = run(&services::check_argv(n, i)).is_ok();
                s.services.insert(svc.engine.label().to_string(), up);
            }
            if n.ns.phone.is_some() {
                let pid = format!("{}/service.pid", crate::voip::phone::dir(&n.name));
                let up = run(&["pkill", "-0", "-F", pid.as_str()].map(String::from)).is_ok();
                s.services.insert("IP-telefon".into(), up);
            }
            for role in crate::modbus::device::roles(n) {
                let pid = crate::modbus::device::pid_path(&n.name, role);
                let up = run(&["pkill", "-0", "-F", pid.as_str()].map(String::from)).is_ok();
                s.services.insert(role.label().into(), up);
            }
            if n.ns.iot.is_some() {
                let pid = crate::iot::device::pid_path(&n.name);
                let up = run(&["pkill", "-0", "-F", pid.as_str()].map(String::from)).is_ok();
                s.services.insert("IoT-enhet".into(), up);
            }
        }
        st.nodes.insert(n.name.clone(), s);
    }
    k8s_state(t, run, &mut st);
    (live, found.then_some(st))
}

/// Kubernetes-noderna: om de är redo och hur många poddar av varje app som kör
/// på dem. Poddarnas namn och adresser byts vid varje omstart och tas inte med.
fn k8s_state(t: &Topology, run: &Runner, st: &mut NetState) {
    let as_output = |argv: Vec<String>| match run(&argv) {
        Ok(stdout) => crate::exec::Output {
            code: Some(0),
            stdout,
            stderr: String::new(),
        },
        Err(e) => crate::exec::Output {
            code: None,
            stdout: String::new(),
            stderr: e.to_string(),
        },
    };
    for cluster in crate::k8s::cluster_names(t) {
        let Ok(status) = crate::k8s::read_status(t, &cluster, &as_output) else {
            continue;
        };
        for n in crate::k8s::members(t, &cluster) {
            let name = crate::k8s::node_name(&n.name);
            let Some(s) = st.nodes.get_mut(&n.name) else {
                continue;
            };
            let ready = status.nodes.iter().any(|x| x.name == name && x.ready);
            s.services.insert("Kubernetes-nod redo".into(), ready);
            let mut apps: BTreeMap<&str, usize> = BTreeMap::new();
            for p in status
                .pods
                .iter()
                .filter(|p| p.node == name && p.namespace == "default" && p.status == "Running")
                .filter(|p| p.app != crate::k8s::INGRESS_NAME)
            {
                *apps.entry(&p.app).or_default() += 1;
            }
            for (app, count) in apps {
                s.services
                    .insert(format!("Kubernetes-appen {app}: {count} poddar"), true);
            }
        }
    }
}

/// Gränssnitten (och VLAN-undergränssnitten) som ritningen ger en enhet.
fn own_ifaces(t: &Topology, id: NodeId) -> BTreeSet<String> {
    let mut v = BTreeSet::new();
    for l in t.links_of(id) {
        if let Some((e, _)) = l.ends_for(id) {
            v.insert(e.iface.name.clone());
            v.extend(
                e.iface
                    .vlans
                    .iter()
                    .map(|s| format!("{}.{}", e.iface.name, s.vid)),
            );
        }
    }
    v
}

fn iface_state(l: &inspect::LinkInfo) -> IfaceState {
    IfaceState {
        admin_up: l.admin_up,
        carrier: l.oper_up,
        addrs: l.addrs.iter().map(|a| stable_addr(a, &l.mac)).collect(),
        mtu: l.mtu,
        mac: l.mac.clone(),
        master: l.master.clone(),
    }
}

/// En IPv6-adress räknad ur MAC-adressen (SLAAC) skrivs utan MAC-delen, som
/// byts när nätet byggs om.
fn stable_addr(a: &str, mac: &str) -> String {
    let Some((ip, len)) = a.split_once('/') else {
        return a.to_string();
    };
    let (Ok(ip), Some(m)) = (ip.parse::<std::net::Ipv6Addr>(), mac_bytes(mac)) else {
        return a.to_string();
    };
    let want = [m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]];
    if ip.octets()[8..] != want {
        return a.to_string();
    }
    let mut o = ip.octets();
    o[8..].fill(0);
    format!("{} (av MAC-adressen)/{len}", std::net::Ipv6Addr::from(o))
}

fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut n = 0;
    for p in mac.split(':') {
        *out.get_mut(n)? = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6).then_some(out)
}

fn ns_state(x: &inspect::NsState, only: Option<&BTreeSet<String>>, s: &mut NodeState) {
    let wanted = |d: &str| only.is_none_or(|o| o.contains(d));
    for l in x.links.iter().filter(|l| l.name != "lo" && wanted(&l.name)) {
        s.ifaces.insert(l.name.clone(), iface_state(l));
    }
    for r in x.routes.iter().filter(|r| r.dev != "lo" && wanted(&r.dev)) {
        s.routes.insert(RouteState {
            table: match r.table.as_str() {
                "main" => String::new(),
                t => t.to_string(),
            },
            dst: r.dst.clone(),
            via: r.via.clone(),
            dev: r.dev.clone(),
            source: r.source().to_string(),
            metric: r.metric,
        });
    }
    for e in x.neigh.iter().filter(|e| wanted(&e.dev)) {
        if !e.mac.is_empty() && !e.state.contains("FAILED") && !e.state.contains("INCOMPLETE") {
            s.neigh.insert(format!("{} {}", e.ip, e.dev), e.mac.clone());
        }
    }
    // Datorns egna regler och vidarebefordran hör inte till labbet.
    if only.is_none() {
        s.forwarding = x.forwarding;
        s.forwarding6 = x.forwarding6;
        s.nft = clean_nft(&x.nft);
    }
}

fn switch_state(
    t: &Topology,
    n: &Node,
    live: &LiveState,
    host_links: &[inspect::LinkInfo],
    ovs_names: &BTreeMap<String, String>,
    run: &Runner,
    s: &mut NodeState,
) -> bool {
    let bridge = host_links.iter().any(|l| l.name == n.name);
    for port in own_ifaces(t, n.id) {
        if let Some(l) = host_links.iter().find(|l| l.name == port) {
            s.ifaces.insert(port, iface_state(l));
        }
    }
    for e in live.fdb.get(&n.name).into_iter().flatten() {
        if e.kind != FdbKind::Local {
            s.macs.insert(MacState {
                mac: e.mac.clone(),
                vlan: e.vlan,
                port: e.port.clone(),
                fixed: e.kind == FdbKind::Static,
            });
        }
    }
    if n.kind == NodeKind::OvsSwitch {
        let dump: Vec<String> = ["ovs-ofctl", "dump-flows", n.name.as_str()]
            .map(String::from)
            .to_vec();
        if let Ok(o) = run(&dump) {
            s.flows = clean_flows(&o, ovs_names);
            return true;
        }
        return bridge;
    }
    if !portsecurity::secured_ports(t, n).is_empty() {
        let list: Vec<String> = ["nft", "list", "table", "bridge", &portsecurity::table_name(n.id)]
            .map(String::from)
            .to_vec();
        if let Ok(o) = run(&list) {
            s.nft = clean_nft(&o);
        }
    }
    bridge
}

/// nft-regelverket utan räknare och återstående tider.
pub fn clean_nft(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| {
            let mut out: Vec<&str> = Vec::new();
            let mut words = l.split_whitespace();
            while let Some(w) = words.next() {
                match w {
                    "packets" | "bytes" => {
                        words.next();
                    }
                    "expires" => {
                        words.next();
                    }
                    _ => out.push(w),
                }
            }
            out.join(" ")
        })
        .filter(|l| !l.is_empty())
        .collect()
}

/// `ovs-ofctl dump-flows` utan räknare och åldrar, med portarnas namn.
pub fn clean_flows(text: &str, names: &BTreeMap<String, String>) -> BTreeSet<String> {
    const NOISE: [&str; 6] = [
        "cookie=",
        "duration=",
        "n_packets=",
        "n_bytes=",
        "idle_age=",
        "hard_age=",
    ];
    let port = |w: &str| {
        for p in ["in_port=", "output:"] {
            if let Some(i) = w.find(p) {
                let start = i + p.len();
                let num: String = w[start..].chars().take_while(char::is_ascii_digit).collect();
                if let Some(name) = names.get(&num) {
                    return format!("{}{name}{}", &w[..start], &w[start + num.len()..]);
                }
            }
        }
        w.to_string()
    };
    text.lines()
        .filter(|l| l.contains("actions="))
        .map(|l| {
            l.split_whitespace()
                .map(|w| w.trim_end_matches(','))
                .filter(|w| !NOISE.iter().any(|n| w.starts_with(n)))
                .map(port)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

// ---------------------------------------------------------------- jämförelse

/// Skillnaden från `a` till `b`.
pub fn compare(a: &Snapshot, b: &Snapshot) -> Diff {
    let mut d = Diff::default();
    drawing_diff(&a.topology, &b.topology, &mut d);
    match (&a.live, &b.live) {
        (Some(x), Some(y)) => live_diff(&b.topology, x, y, &mut d),
        (None, None) => d
            .notes
            .push("Nätets läge jämfördes inte: inget av dem hade ett byggt nät.".into()),
        (None, _) => d.notes.push(format!(
            "Nätets läge jämfördes inte: \"{}\" har inget sparat läge.",
            a.name
        )),
        (_, None) => d.notes.push(format!(
            "Nätets läge jämfördes inte: \"{}\" har inget läge.",
            b.name
        )),
    }
    d
}

fn list_of<'a>(v: impl Iterator<Item = &'a String>) -> String {
    let v: Vec<&str> = v.map(String::as_str).collect();
    v.join(", ")
}

/// Adresser som tillkommit och försvunnit, som en eller två meningar.
fn addr_lines(iface: &str, a: &BTreeSet<String>, b: &BTreeSet<String>) -> Vec<String> {
    let gone: Vec<&String> = a.difference(b).collect();
    let new: Vec<&String> = b.difference(a).collect();
    match (gone.as_slice(), new.as_slice()) {
        ([], []) => Vec::new(),
        ([x], [y]) => vec![format!("{iface} har nu adressen {y} i stället för {x}")],
        _ => new
            .iter()
            .map(|y| format!("{iface} har fått adressen {y}"))
            .chain(
                gone.iter()
                    .map(|x| format!("{iface} har inte längre adressen {x}")),
            )
            .collect(),
    }
}

/// Rutterna per mål, på svenska.
fn route_lines(a: &BTreeSet<RouteState>, b: &BTreeSet<RouteState>) -> Vec<String> {
    let group = |s: &BTreeSet<RouteState>| {
        let mut m: BTreeMap<(String, String), Vec<RouteState>> = BTreeMap::new();
        for r in s {
            m.entry((r.table.clone(), r.dst.clone()))
                .or_default()
                .push(r.clone());
        }
        m
    };
    let (a, b) = (group(a), group(b));
    let hop = |v: &[RouteState]| {
        let hops: BTreeSet<String> = v
            .iter()
            .map(|r| {
                if r.via.is_empty() {
                    format!("direkt på {}", r.dev)
                } else {
                    format!("via {}", r.via)
                }
            })
            .collect();
        list_of(hops.iter())
    };
    let field = |v: &[RouteState], f: fn(&RouteState) -> String| {
        let s: BTreeSet<String> = v.iter().map(f).collect();
        list_of(s.iter())
    };
    let name = |d: &str| {
        if d == "default" {
            "standardrutten".to_string()
        } else {
            format!("rutten {d}")
        }
    };
    let mut out = Vec::new();
    for (key, new) in &b {
        let (table, dst) = key;
        let in_vrf = if table.is_empty() {
            String::new()
        } else {
            format!(" i VRF {table}")
        };
        let n = format!("{}{in_vrf}", name(dst));
        let Some(old) = a.get(key) else {
            out.push(format!(
                "ny {} {}{in_vrf} ({})",
                if dst == "default" { "standardrutt" } else { "rutt" },
                if dst == "default" {
                    hop(new)
                } else {
                    format!("{dst} {}", hop(new))
                },
                field(new, |r| r.source.clone())
            ));
            continue;
        };
        if hop(old) != hop(new) {
            out.push(format!("{n} går nu {} i stället för {}", hop(new), hop(old)));
            continue;
        }
        let dev = |r: &RouteState| r.dev.clone();
        let source = |r: &RouteState| r.source.clone();
        let metric = |r: &RouteState| r.metric.map_or("ingen".into(), |m| m.to_string());
        if field(old, dev) != field(new, dev) {
            out.push(format!(
                "{n} går nu ut på {} i stället för {}",
                field(new, dev),
                field(old, dev)
            ));
        } else if field(old, source) != field(new, source) {
            out.push(format!(
                "{n} kommer nu från {} i stället för {}",
                field(new, source),
                field(old, source)
            ));
        } else if field(old, metric) != field(new, metric) {
            out.push(format!(
                "{n} har nu metriken {} i stället för {}",
                field(new, metric),
                field(old, metric)
            ));
        }
    }
    for (key, old) in &a {
        if !b.contains_key(key) {
            let (table, dst) = key;
            let in_vrf = if table.is_empty() {
                String::new()
            } else {
                format!(" i VRF {table}")
            };
            out.push(format!("{}{in_vrf} {} finns inte längre", name(dst), hop(old)));
        }
    }
    out
}

/// MAC-adress till "enhet gränssnitt" i en bild.
fn owners(s: &NetState) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (node, n) in &s.nodes {
        for (i, f) in &n.ifaces {
            if !f.mac.is_empty() {
                // Ett VLAN-undergränssnitt har samma adress som kortet under.
                m.entry(f.mac.clone()).or_insert_with(|| format!("{node} {i}"));
            }
        }
    }
    m
}

fn named(text: &str, owners: &BTreeMap<String, String>) -> String {
    let mut s = text.to_string();
    for (mac, who) in owners {
        if s.contains(mac.as_str()) {
            s = s.replace(mac.as_str(), who);
        }
    }
    s
}

/// Gränssnitt `(enhet, namn)` i andra änden av kabeln.
fn peer(t: &Topology, node: &str, iface: &str) -> Option<(String, String)> {
    let n = t.nodes.iter().find(|n| n.name == node)?;
    let (_, other) = t
        .links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .find(|(e, _)| e.iface.name == iface)?;
    Some((t.node(other.node)?.name.clone(), other.iface.name.clone()))
}

/// Rader som bara finns i den ena listan, i ordning och med dubbletter räknade.
fn line_changes(a: &[String], b: &[String]) -> (Vec<String>, Vec<String>) {
    let minus = |x: &[String], y: &[String]| {
        let mut left: Vec<&String> = y.iter().collect();
        x.iter()
            .filter(|l| match left.iter().position(|r| r == l) {
                Some(i) => {
                    left.remove(i);
                    false
                }
                None => true,
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    (minus(b, a), minus(a, b))
}

fn rules_lines<'a>(
    what: &str,
    a: impl Iterator<Item = &'a String>,
    b: impl Iterator<Item = &'a String>,
    oa: &BTreeMap<String, String>,
    ob: &BTreeMap<String, String>,
) -> Vec<String> {
    let a: Vec<String> = a.map(|l| named(l, oa)).collect();
    let b: Vec<String> = b.map(|l| named(l, ob)).collect();
    let (new, gone) = line_changes(&a, &b);
    let short = |l: &str| l.chars().take(100).collect::<String>();
    let mut out: Vec<String> = new
        .iter()
        .take(5)
        .map(|l| format!("{what}: ny rad \"{}\"", short(l)))
        .chain(
            gone.iter()
                .take(5)
                .map(|l| format!("{what}: borttagen rad \"{}\"", short(l))),
        )
        .collect();
    let more = new.len().saturating_sub(5) + gone.len().saturating_sub(5);
    if more > 0 {
        out.push(format!("{what}: {more} ändrade rader till"));
    }
    out
}

fn live_diff(t: &Topology, a: &NetState, b: &NetState, d: &mut Diff) {
    let (oa, ob) = (owners(a), owners(b));
    let iface = |s: &NetState, n: &str, i: &str| s.nodes.get(n).and_then(|x| x.ifaces.get(i)).cloned();
    let names: BTreeSet<&String> = a.nodes.keys().chain(b.nodes.keys()).collect();
    for name in names {
        let (Some(x), Some(y)) = (a.nodes.get(name), b.nodes.get(name)) else {
            // Enheten lades till eller togs bort: det står redan under ritningen.
            continue;
        };
        if x.missing || y.missing {
            if x.missing != y.missing {
                d.add(
                    name,
                    if y.missing {
                        "finns inte längre i datorn (inte byggd)".into()
                    } else {
                        "är nu byggd".into()
                    },
                );
            }
            continue;
        }
        // Gränssnitt vars förbindelse försvunnit eller kommit tillbaka: det som
        // följer av det (rutter, grannar, MAC-poster) redovisas inte för sig.
        let mut flapped: BTreeSet<&String> = BTreeSet::new();
        let ifs: BTreeSet<&String> = x.ifaces.keys().chain(y.ifaces.keys()).collect();
        for i in ifs {
            match (x.ifaces.get(i), y.ifaces.get(i)) {
                (Some(p), Some(q)) => {
                    if p.working() != q.working() {
                        flapped.insert(i);
                    }
                    if p.admin_up != q.admin_up {
                        d.add(
                            name,
                            format!(
                                "{i} har {}",
                                if q.admin_up {
                                    "slagits på"
                                } else {
                                    "stängts av (länken är nere)"
                                }
                            ),
                        );
                    } else if p.admin_up && p.carrier != q.carrier {
                        // Är andra änden avstängd eller påslagen står det där.
                        let other = peer(t, name, i).is_some_and(|(n, f)| {
                            matches!((iface(a, &n, &f), iface(b, &n, &f)),
                                (Some(p), Some(q)) if p.admin_up != q.admin_up)
                        });
                        if !other {
                            d.add(
                                name,
                                format!(
                                    "länken på {i} har {}",
                                    if q.carrier { "kommit upp" } else { "gått ner" }
                                ),
                            );
                        }
                    }
                    if p.working() == q.working() {
                        for l in addr_lines(i, &p.addrs, &q.addrs) {
                            d.add(name, l);
                        }
                    } else {
                        // Länklokala och SLAAC-adresser följer länken; fasta adresser gör det inte.
                        let fixed = |s: &BTreeSet<String>| {
                            s.iter()
                                .filter(|a| !a.contains("MAC-adressen"))
                                .cloned()
                                .collect()
                        };
                        for l in addr_lines(i, &fixed(&p.addrs), &fixed(&q.addrs)) {
                            d.add(name, l);
                        }
                    }
                    if p.mtu != q.mtu {
                        d.add(name, format!("{i} har nu MTU {} i stället för {}", q.mtu, p.mtu));
                    }
                    if p.master != q.master {
                        d.add(
                            name,
                            if q.master.is_empty() {
                                format!("{i} sitter inte längre i {}", p.master)
                            } else {
                                format!("{i} sitter nu i {}", q.master)
                            },
                        );
                    }
                }
                (None, Some(_)) => d.add(name, format!("nytt gränssnitt {i}")),
                (Some(_), None) => d.add(name, format!("gränssnittet {i} finns inte längre")),
                (None, None) => {}
            }
        }
        let routes = |s: &BTreeSet<RouteState>, other: &BTreeSet<RouteState>| {
            s.iter()
                .filter(|r| !flapped.contains(&r.dev) || other.iter().any(|o| o.dst == r.dst))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        for l in route_lines(&routes(&x.routes, &y.routes), &routes(&y.routes, &x.routes)) {
            d.add(name, l);
        }
        // Grannar och MAC-adresser lärs och åldras med trafiken. Bara det som
        // bytt värde räknas, inte vad som råkar finnas just nu.
        for (key, mac) in &x.neigh {
            if let Some(new) = y.neigh.get(key)
                && named(mac, &oa) != named(new, &ob)
            {
                let (ip, dev) = key.split_once(' ').unwrap_or((key, ""));
                d.add(
                    name,
                    format!(
                        "grannen {ip} på {dev} är nu {} i stället för {}",
                        named(new, &ob),
                        named(mac, &oa)
                    ),
                );
            }
        }
        let table = |s: &NodeState, o: &BTreeMap<String, String>| {
            s.macs
                .iter()
                .map(|m| ((named(&m.mac, o), m.vlan), (m.port.clone(), m.fixed)))
                .collect::<BTreeMap<_, _>>()
        };
        let (ma, mb) = (table(x, &oa), table(y, &ob));
        for (key, (port, fixed)) in &ma {
            let (who, vlan) = key;
            let vlan = vlan.map(|v| format!(" i VLAN {v}")).unwrap_or_default();
            match mb.get(key) {
                Some((new, _)) if new != port => d.add(
                    name,
                    format!("MAC-adressen {who}{vlan} har flyttat från {port} till {new}"),
                ),
                None if *fixed && !flapped.contains(port) => d.add(
                    name,
                    format!("den fasta MAC-adressen {who}{vlan} på {port} finns inte längre"),
                ),
                _ => {}
            }
        }
        for (key, (port, fixed)) in &mb {
            if *fixed && !ma.contains_key(key) && !flapped.contains(port) {
                d.add(name, format!("ny fast MAC-adress {} på {port}", key.0));
            }
        }
        for (label, f, g) in [
            ("IPv4", x.forwarding, y.forwarding),
            ("IPv6", x.forwarding6, y.forwarding6),
        ] {
            if let (Some(f), Some(g)) = (f, g)
                && f != g
            {
                d.add(
                    name,
                    format!(
                        "vidarebefordran för {label} är nu {}",
                        if g { "på" } else { "av" }
                    ),
                );
            }
        }
        for l in rules_lines("nftables", x.nft.iter(), y.nft.iter(), &oa, &ob) {
            d.add(name, l);
        }
        for l in rules_lines("Open vSwitch-flöden", x.flows.iter(), y.flows.iter(), &oa, &ob) {
            d.add(name, l);
        }
        for gone in x.nat64.difference(&y.nat64) {
            d.add(name, format!("NAT64 borta: {gone}"));
        }
        for new in y.nat64.difference(&x.nat64) {
            d.add(name, format!("NAT64 ny: {new}"));
        }
        for gone in x.sdwan.difference(&y.sdwan) {
            d.add(name, format!("SD-WAN borta: {gone}"));
        }
        for new in y.sdwan.difference(&x.sdwan) {
            d.add(name, format!("SD-WAN ny: {new}"));
        }
        for gone in x.portal.difference(&y.portal) {
            d.add(name, format!("Gäst borta: {gone}"));
        }
        for new in y.portal.difference(&x.portal) {
            d.add(name, format!("Ny gäst: {new}"));
        }
        for gone in x.rpki.difference(&y.rpki) {
            d.add(name, format!("RPKI förut: {gone}"));
        }
        for new in y.rpki.difference(&x.rpki) {
            d.add(name, format!("RPKI nu: {new}"));
        }
        for gone in x.evpn.difference(&y.evpn) {
            d.add(name, format!("EVPN borta: {gone}"));
        }
        for new in y.evpn.difference(&x.evpn) {
            d.add(name, format!("EVPN ny: {new}"));
        }
        for gone in x.siem.difference(&y.siem) {
            d.add(name, format!("SIEM-larm borta: {gone}"));
        }
        for new in y.siem.difference(&x.siem) {
            d.add(name, format!("SIEM-larm nytt: {new}"));
        }
        for gone in x.multicast.difference(&y.multicast) {
            d.add(name, format!("Multicast borta: {gone}"));
        }
        for new in y.multicast.difference(&x.multicast) {
            d.add(name, format!("Multicast ny: {new}"));
        }
        for gone in x.mst.difference(&y.mst) {
            d.add(name, format!("MSTP förut: instans {gone}"));
        }
        for new in y.mst.difference(&x.mst) {
            d.add(name, format!("MSTP nu: instans {new}"));
        }
        for gone in x.lldp.difference(&y.lldp) {
            d.add(name, format!("LLDP-granne borta: {gone}"));
        }
        for new in y.lldp.difference(&x.lldp) {
            d.add(name, format!("LLDP-granne ny: {new}"));
        }
        for gone in x.wifi.difference(&y.wifi) {
            d.add(name, format!("Trådlöst inte längre {gone}"));
        }
        for new in y.wifi.difference(&x.wifi) {
            d.add(name, format!("Trådlöst nu {new}"));
        }
        for gone in x.auth.difference(&y.auth) {
            d.add(name, format!("Inloggning borta: {gone}"));
        }
        for new in y.auth.difference(&x.auth) {
            d.add(name, format!("Ny inloggning: {new}"));
        }
        for gone in x.isis.difference(&y.isis) {
            d.add(name, format!("IS-IS-granne borta: {gone}"));
        }
        for new in y.isis.difference(&x.isis) {
            d.add(name, format!("IS-IS-granne ny: {new}"));
        }
        for gone in x.eigrp.difference(&y.eigrp) {
            d.add(name, format!("EIGRP borta: {gone}"));
        }
        for new in y.eigrp.difference(&x.eigrp) {
            d.add(name, format!("EIGRP ny: {new}"));
        }
        for gone in x.hsrp.difference(&y.hsrp) {
            d.add(name, format!("HSRP borta: {gone}"));
        }
        for new in y.hsrp.difference(&x.hsrp) {
            d.add(name, format!("HSRP nu: {new}"));
        }
        for gone in x.mpls.difference(&y.mpls) {
            d.add(name, format!("MPLS borta: {gone}"));
        }
        for new in y.mpls.difference(&x.mpls) {
            d.add(name, format!("MPLS ny: {new}"));
        }
        for gone in x.pd.difference(&y.pd) {
            d.add(name, format!("Delegerat prefix borta: {gone}"));
        }
        for new in y.pd.difference(&x.pd) {
            d.add(name, format!("Delegerat prefix nytt: {new}"));
        }
        for gone in x.srv6.difference(&y.srv6) {
            d.add(name, format!("SRv6 borta: {gone}"));
        }
        for new in y.srv6.difference(&x.srv6) {
            d.add(name, format!("SRv6 ny: {new}"));
        }
        for gone in x.bfd.difference(&y.bfd) {
            d.add(name, format!("BFD-session borta: {gone}"));
        }
        for new in y.bfd.difference(&x.bfd) {
            d.add(name, format!("BFD-session ny: {new}"));
        }
        for (iface, up) in &x.uplinks {
            match y.uplinks.get(iface) {
                Some(new) if new != up && iface.starts_with("regel ") => d.add(
                    name,
                    format!(
                        "nästa hopp för {iface} {}",
                        if *new {
                            "svarar igen"
                        } else {
                            "svarar inte längre"
                        }
                    ),
                ),
                Some(new) if new != up => d.add(
                    name,
                    format!(
                        "internetlänken på {iface} {}",
                        if *new {
                            "svarar igen"
                        } else {
                            "svarar inte längre"
                        }
                    ),
                ),
                _ => {}
            }
        }
        // Räknarna växer jämt; det som säger något är en regel som börjat
        // eller slutat träffa.
        for (rule, packets) in &x.policy {
            match y.policy.get(rule) {
                Some(new) if (*new == 0) != (*packets == 0) => {
                    d.add(name, format!("policyns {rule}: {packets} träffar blev {new}"))
                }
                _ => {}
            }
        }
        for (s, up) in &x.services {
            match y.services.get(s) {
                Some(new) if new != up => d.add(
                    name,
                    format!("{s} {}", if *new { "kör nu" } else { "kör inte längre" }),
                ),
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------- ritningen

fn drawing_diff(a: &Topology, b: &Topology, d: &mut Diff) {
    // Samma id och namn först; annars samma namn.
    let pair = |n: &Node| {
        b.nodes
            .iter()
            .find(|m| m.id == n.id && m.kind == n.kind)
            .or_else(|| b.nodes.iter().find(|m| m.name == n.name && m.kind == n.kind))
    };
    let mut matched: BTreeSet<NodeId> = BTreeSet::new();
    let (mut ma, mut mb) = (a.clone(), b.clone());
    mask::topology(&mut ma);
    mask::topology(&mut mb);
    for n in &a.nodes {
        let Some(m) = pair(n) else {
            d.add(&n.name, format!("ritningen: {} är borttagen", n.kind.label()));
            continue;
        };
        matched.insert(m.id);
        node_diff(a, b, &ma, &mb, n, m, d);
    }
    for m in b.nodes.iter().filter(|m| !matched.contains(&m.id)) {
        d.add(&m.name, format!("ritningen: {} är tillagd", m.kind.label()));
    }
    link_diff(a, b, &ma, &mb, d);
    if a.notes != b.notes {
        d.add(DRAWING, "anteckningarna har ändrats".into());
    }
}

/// Vad som sägs om ett ändrat hemligt fält (aldrig värdet).
fn secret_name(key: &str) -> &'static str {
    match key {
        "password" | "db_password" => "lösenordet ändrat",
        "ipsec_psk" => "den delade nyckeln ändrad",
        "ipsec_auth" => "IPsec-inloggningen ändrad",
        "ipsec_cert" => "IPsec-certifikatet ändrat",
        "community" => "SNMP-communityn ändrad",
        "secret" | "radius_secret" => "RADIUS-hemligheten ändrad",
        "sql" => "SQL-texten ändrad",
        "extra_args" => "QEMU-argumenten ändrade",
        "command" => "containerns kommando ändrat",
        _ => "en hemlighet ändrad",
    }
}

/// Går igenom två värden och deras maskerade former. `secrets` får de hemliga
/// fält som skiljer, `fields` de övriga fältens namn (aldrig deras värden).
fn walk(
    path: &str,
    key: &str,
    v: [Option<&Value>; 4],
    secrets: &mut BTreeSet<&'static str>,
    fields: &mut BTreeSet<String>,
) {
    let [a, b, ma, mb] = v;
    if a == b {
        return;
    }
    let hidden = |v: Option<&Value>| v.and_then(Value::as_str) == Some(mask::HIDDEN);
    if hidden(ma) || hidden(mb) {
        secrets.insert(secret_name(key));
        return;
    }
    let step = |v: Option<&Value>, k: &str| -> Option<Value> { v.and_then(|v| v.get(k)).cloned() };
    let both_objects = [a, b].iter().all(|v| v.is_none_or(Value::is_object));
    let both_arrays = [a, b].iter().all(|v| v.is_none_or(Value::is_array));
    if both_objects {
        let keys: BTreeSet<&String> = [a, b]
            .iter()
            .filter_map(|v| v.and_then(Value::as_object))
            .flat_map(|o| o.keys())
            .collect();
        for k in keys {
            let p = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            let c = [step(a, k), step(b, k), step(ma, k), step(mb, k)];
            walk(
                &p,
                k,
                [c[0].as_ref(), c[1].as_ref(), c[2].as_ref(), c[3].as_ref()],
                secrets,
                fields,
            );
        }
    } else if both_arrays {
        let len = |v: Option<&Value>| v.and_then(Value::as_array).map_or(0, Vec::len);
        if len(a) != len(b) {
            fields.insert(path.to_string());
        }
        for i in 0..len(a).max(len(b)) {
            let at = |v: Option<&Value>| v.and_then(|v| v.get(i)).cloned();
            let c = [at(a), at(b), at(ma), at(mb)];
            walk(
                path,
                key,
                [c[0].as_ref(), c[1].as_ref(), c[2].as_ref(), c[3].as_ref()],
                secrets,
                fields,
            );
        }
    } else {
        fields.insert(path.to_string());
    }
}

fn to_value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_default()
}

/// Skillnaderna i övriga fält, med `skip` (redan redovisade) borttagna.
fn other_changes(device: &str, what: &str, v: [Value; 4], skip: &[&str], d: &mut Diff) {
    let (mut secrets, mut fields) = (BTreeSet::new(), BTreeSet::new());
    let [a, b, ma, mb] = v;
    walk(
        "",
        "",
        [Some(&a), Some(&b), Some(&ma), Some(&mb)],
        &mut secrets,
        &mut fields,
    );
    for s in secrets {
        d.add(device, format!("ritningen: {what}{s}"));
    }
    fields.retain(|f| !skip.iter().any(|s| f == s || f.starts_with(&format!("{s}."))));
    if !fields.is_empty() {
        d.add(
            device,
            format!(
                "ritningen: {what}andra inställningar ändrade ({})",
                list_of(fields.iter())
            ),
        );
    }
}

fn node_diff(a: &Topology, b: &Topology, ma: &Topology, mb: &Topology, n: &Node, m: &Node, d: &mut Diff) {
    let dev = m.name.as_str();
    if n.name != m.name {
        d.add(dev, format!("ritningen: bytte namn från {}", n.name));
    }
    let routes = |x: &Node| {
        x.ns.routes
            .iter()
            .map(|r| RouteState {
                dst: r.dest.clone(),
                via: r.via.clone(),
                dev: r.dev.clone(),
                source: "statisk".into(),
                metric: None,
                table: r.vrf.clone(),
            })
            .chain(
                [&x.ns.gateway, &x.ns.gateway6]
                    .into_iter()
                    .enumerate()
                    .filter(|(_, g)| !g.is_empty())
                    .map(|(i, g)| RouteState {
                        dst: if i == 0 { "default" } else { "default (IPv6)" }.into(),
                        via: g.clone(),
                        dev: String::new(),
                        source: "statisk".into(),
                        metric: None,
                        table: String::new(),
                    }),
            )
            .collect::<BTreeSet<_>>()
    };
    for l in route_lines(&routes(n), &routes(m)) {
        d.add(dev, format!("ritningen: {l}"));
    }
    if n.ns.forwarding != m.ns.forwarding {
        d.add(
            dev,
            format!(
                "ritningen: vidarebefordran är nu {}",
                if m.ns.forwarding { "på" } else { "av" }
            ),
        );
    }
    if n.ns.nft != m.ns.nft {
        let lines = |s: &str| s.lines().map(|l| l.trim().to_string()).collect::<Vec<_>>();
        let none = BTreeMap::new();
        for l in rules_lines(
            "ritningen: nftables-texten",
            lines(&n.ns.nft).iter(),
            lines(&m.ns.nft).iter(),
            &none,
            &none,
        ) {
            d.add(dev, l);
        }
    }
    let kinds = |x: &Node| {
        x.ns.services
            .iter()
            .map(|s| s.engine.label().to_string())
            .collect::<BTreeSet<_>>()
    };
    let (ka, kb) = (kinds(n), kinds(m));
    for s in kb.difference(&ka) {
        d.add(dev, format!("ritningen: tjänsten {s} är tillagd"));
    }
    for s in ka.difference(&kb) {
        d.add(dev, format!("ritningen: tjänsten {s} är borttagen"));
    }
    for s in &m.ns.services {
        let Some(old) = n.ns.services.iter().position(|o| o.engine == s.engine) else {
            continue;
        };
        let new = m.ns.services.iter().position(|o| o.engine == s.engine);
        let masked = |t: &Topology, id: NodeId, i: Option<usize>| {
            i.and_then(|i| t.node(id).and_then(|n| n.ns.services.get(i)))
                .map(to_value)
                .unwrap_or_default()
        };
        other_changes(
            dev,
            &format!("{}: ", s.engine.label()),
            [
                to_value(&n.ns.services[old]),
                to_value(s),
                masked(ma, n.id, Some(old)),
                masked(mb, m.id, new),
            ],
            // Datakatalogens id är ingen inställning.
            &["data_id"],
            d,
        );
    }
    // Resten av enheten.
    let value = |t: &Topology, id: NodeId| t.node(id).map(to_value).unwrap_or_default();
    other_changes(
        dev,
        "",
        [value(a, n.id), value(b, m.id), value(ma, n.id), value(mb, m.id)],
        &[
            "name",
            "pos",
            "id",
            "appliance",
            "ns.routes",
            "ns.gateway",
            "ns.gateway6",
            "ns.forwarding",
            "ns.nft",
            "ns.services",
        ],
        d,
    );
}

fn vlan_text(v: &VlanMode) -> String {
    match v {
        VlanMode::None => "ingen VLAN-inställning".into(),
        VlanMode::Access(v) => format!("accessport i VLAN {v}"),
        VlanMode::Trunk(v) => format!(
            "trunk för VLAN {}",
            v.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
        ),
    }
}

fn link_diff(a: &Topology, b: &Topology, ma: &Topology, mb: &Topology, d: &mut Diff) {
    let name = |t: &Topology, id: NodeId| t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    // En kabel känns igen på sitt id, så länge ändarna är desamma.
    let same = |x: &crate::model::Link, y: &crate::model::Link| {
        x.id == y.id && x.a.node == y.a.node && x.b.node == y.b.node
    };
    for l in &a.links {
        if !b.links.iter().any(|m| same(l, m)) {
            d.add(
                &name(a, l.a.node),
                format!(
                    "ritningen: kabeln {} till {} {} är borttagen",
                    l.a.iface.name,
                    name(a, l.b.node),
                    l.b.iface.name
                ),
            );
        }
    }
    for m in &b.links {
        let Some(l) = a.links.iter().find(|l| same(l, m)) else {
            d.add(
                &name(b, m.a.node),
                format!(
                    "ritningen: ny kabel från {} till {} {}",
                    m.a.iface.name,
                    name(b, m.b.node),
                    m.b.iface.name
                ),
            );
            continue;
        };
        if (&l.netem, &l.bond, l.mlag) != (&m.netem, &m.bond, m.mlag) {
            d.add(
                &name(b, m.a.node),
                format!(
                    "ritningen: egenskaperna för kabeln {} till {} är ändrade",
                    m.a.iface.name,
                    name(b, m.b.node)
                ),
            );
        }
        for (old, new, side) in [(&l.a, &m.a, 0), (&l.b, &m.b, 1)] {
            let dev = name(b, new.node);
            let (i, j): (&Iface, &Iface) = (&old.iface, &new.iface);
            if i.name != j.name {
                d.add(&dev, format!("ritningen: {} heter nu {}", i.name, j.name));
            }
            let set = |x: &Iface| x.addrs.iter().cloned().collect::<BTreeSet<_>>();
            for t in addr_lines(&j.name, &set(i), &set(j)) {
                d.add(&dev, format!("ritningen: {t}"));
            }
            if i.up != j.up {
                d.add(
                    &dev,
                    format!(
                        "ritningen: {} är nu {}",
                        j.name,
                        if j.up { "påslagen" } else { "avstängd" }
                    ),
                );
            }
            if i.vlan != j.vlan {
                d.add(
                    &dev,
                    format!(
                        "ritningen: {} är nu {} i stället för {}",
                        j.name,
                        vlan_text(&j.vlan),
                        vlan_text(&i.vlan)
                    ),
                );
            }
            let end = |t: &Topology| {
                t.link(m.id)
                    .map(|l| to_value(if side == 0 { &l.a.iface } else { &l.b.iface }))
                    .unwrap_or_default()
            };
            other_changes(
                &dev,
                &format!("{}: ", j.name),
                [to_value(i), to_value(j), end(ma), end(mb)],
                &["name", "addrs", "up", "vlan"],
                d,
            );
        }
    }
}

#[cfg(test)]
mod tests;
