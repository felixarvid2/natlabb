//! Riktiga nätverkssystem i virtuella maskiner: MikroTik RouterOS (CHR),
//! OPNsense och VyOS. En VM-enhet med ett system får en port per kabel, med
//! adresserna på kabeländen. QEMU startas av övervakaren `natlabb vmsys-kor`
//! (se [`agent`]), som äger serieporten: den visar konsolen och skriver
//! grundinställningen (värdnamn, adresser, standardrutt, lösenord).
//!
//! Bara de värdena skickas till systemet, och de tolkas strikt först, se
//! [`check_spec`]. Ingen fri text går in i systemet. VM:en har bara de
//! nätverkskort som kablarna i ritningen ger, så den har ingen väg ut ur
//! labbet som användaren inte ritat.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::model::{Endpoint, LinkId, NetSystem, Node, NodeId, NodeKind, Topology};
use crate::validate::{Problem, Severity};
use crate::vm::{self, ImageInfo, Prepared, Unpack, UnpackKind};

pub mod agent;
pub mod serial;
#[cfg(test)]
mod tests;

/// Underkommandot som kör en system-VM.
pub const COMMAND: &str = "vmsys-kor";
/// Högst så många portar.
pub const MAX_PORTS: usize = 8;

/// Färdiga avbilder för systemen. Hämtas från tillverkarens egen adress och
/// kontrolleras mot summan här; Nätlabb sprider aldrig avbilden själv.
static IMAGES: [ImageInfo; 2] = [
    ImageInfo {
        id: "mikrotik-chr",
        title: "MikroTik RouterOS CHR 7.16",
        description: "RouterOS i virtuell maskin. Utan licens är varje port begränsad till 1 Mbit/s.",
        url: "https://download.mikrotik.com/routeros/7.16/chr-7.16.img.zip",
        size_mb: 41,
        cloud_init: false,
        login_hint: "admin",
        min_memory_mb: 128,
        sha256: "b1701c1da14015908e0bb36deae022905e085fc59e0670be83261bdb660030ed",
        unpack: Some(Unpack {
            kind: UnpackKind::Zip("chr-7.16.img"),
            size: 134_217_728,
        }),
    },
    ImageInfo {
        id: "opnsense-nano",
        title: "OPNsense 26.7 (nano)",
        description: "OPNsense färdiginstallerad med seriekonsol. Tar cirka 3 GB på disken.",
        url: "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-nano-amd64.img.bz2",
        size_mb: 491,
        cloud_init: false,
        login_hint: "root",
        min_memory_mb: 2048,
        sha256: "28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d",
        unpack: Some(Unpack {
            kind: UnpackKind::Bz2,
            size: 3_221_225_472,
        }),
    },
];

/// Avbilderna för systemen.
pub fn images() -> &'static [ImageInfo] {
    &IMAGES
}

impl NetSystem {
    pub const ALL: [NetSystem; 3] = [NetSystem::Mikrotik, NetSystem::Opnsense, NetSystem::Vyos];

    pub fn key(self) -> &'static str {
        match self {
            NetSystem::Mikrotik => "mikrotik",
            NetSystem::Opnsense => "opnsense",
            NetSystem::Vyos => "vyos",
        }
    }

    pub fn parse(s: &str) -> Option<NetSystem> {
        NetSystem::ALL.into_iter().find(|x| x.key() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            NetSystem::Mikrotik => "MikroTik",
            NetSystem::Opnsense => "OPNsense",
            NetSystem::Vyos => "VyOS",
        }
    }

    /// Administratörens namn.
    pub fn user(self) -> &'static str {
        match self {
            NetSystem::Mikrotik => "admin",
            NetSystem::Opnsense => "root",
            NetSystem::Vyos => "vyos",
        }
    }

    /// Namnet på port `i` i systemet.
    pub fn port_name(self, i: usize) -> String {
        match self {
            NetSystem::Mikrotik => format!("ether{}", i + 1),
            NetSystem::Opnsense => match i {
                0 => "LAN (vtnet0)".into(),
                1 => "WAN (vtnet1)".into(),
                _ => format!("vtnet{i}"),
            },
            NetSystem::Vyos => format!("eth{i}"),
        }
    }

    pub fn min_ports(self) -> usize {
        match self {
            NetSystem::Opnsense => 2,
            _ => 1,
        }
    }

    pub fn min_memory_mb(self) -> u32 {
        match self {
            NetSystem::Mikrotik => 128,
            NetSystem::Opnsense => 2048,
            NetSystem::Vyos => 1024,
        }
    }

    pub fn default_memory_mb(self) -> u32 {
        match self {
            NetSystem::Mikrotik => 256,
            NetSystem::Opnsense => 2048,
            NetSystem::Vyos => 1024,
        }
    }

    /// Den färdiga avbilden, om Nätlabb kan hämta en.
    pub fn image(self) -> Option<&'static ImageInfo> {
        match self {
            NetSystem::Mikrotik => Some(&IMAGES[0]),
            NetSystem::Opnsense => Some(&IMAGES[1]),
            NetSystem::Vyos => None,
        }
    }

    /// Licensvillkoret i korthet.
    pub fn license(self) -> &'static str {
        match self {
            NetSystem::Mikrotik => {
                "Utan licens är RouterOS CHR begränsad till 1 Mbit/s per port. MikroTiks licensvillkor gäller; avbilden hämtas från MikroTik."
            }
            NetSystem::Opnsense => {
                "OPNsense är fri programvara (BSD 2-klausul). Avbilden hämtas från OPNsense-projektet."
            }
            NetSystem::Vyos => {
                "VyOS färdiga avbilder har VyOS egna villkor. Peka ut en egen fil. Inte provat av Nätlabb."
            }
        }
    }
}

/// Byter system på en VM-nod och ger den rimligt minne. `None` = vanlig VM.
pub fn set_system(n: &mut Node, system: Option<NetSystem>) {
    if n.kind != NodeKind::Vm || n.vm.system == system {
        return;
    }
    n.vm.system = system;
    n.appliance = match system {
        Some(NetSystem::Mikrotik) => crate::model::Appliance::Mikrotik,
        Some(NetSystem::Opnsense) => crate::model::Appliance::Opnsense,
        Some(NetSystem::Vyos) => crate::model::Appliance::Vyos,
        None => crate::model::Appliance::None,
    };
    if let Some(s) = system {
        n.vm.image.clear();
        n.vm.netboot = false;
        n.vm.graphical = false;
        n.vm.memory_mb = s.default_memory_mb();
    }
}

/// VM:ens portar i kablarnas ordning: (kabel, VM:ens ände, andra enheten).
pub fn ports(t: &Topology, id: NodeId) -> Vec<(LinkId, &Endpoint, NodeId)> {
    t.links_of(id)
        .filter(|l| l.a.node != l.b.node)
        .filter_map(|l| l.ends_for(id).map(|(me, peer)| (l.id, me, peer.node)))
        .collect()
}

/// Gästens adresser: portarnas för ett nätverkssystem, annars VM:ens.
pub fn guest_addrs(t: &Topology, n: &Node) -> Vec<String> {
    if n.system().is_none() {
        return n.vm.addrs.clone();
    }
    ports(t, n.id)
        .into_iter()
        .flat_map(|(_, me, _)| me.iface.addrs.clone())
        .collect()
}

/// Adresserna per port, som de står i ritningen.
pub fn spec_ports(t: &Topology, id: NodeId) -> Vec<Vec<String>> {
    ports(t, id)
        .into_iter()
        .map(|(_, me, _)| me.iface.addrs.clone())
        .collect()
}

/// Ett slumpat lösenord (16 tecken) ur `/dev/urandom`.
pub fn random_password() -> Option<String> {
    // Utan tecken som är lätta att blanda ihop (0 O, 1 l I).
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .ok()?;
    Some(
        raw.iter()
            .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
            .collect(),
    )
}

/// Ger system-VM:en `id` ett lösenord om den saknar ett. Labbets system delar
/// lösenordet. Falskt om inget lösenord kunde slumpas.
pub fn ensure_password(t: &mut Topology, id: NodeId) -> bool {
    let Some(n) = t.node(id) else { return false };
    if n.system().is_none() || !n.vm.password.is_empty() {
        return true;
    }
    let shared = t
        .nodes
        .iter()
        .find(|x| x.system().is_some() && password_ok(&x.vm.password))
        .map(|x| x.vm.password.clone());
    match shared.or_else(random_password) {
        Some(p) => {
            if let Some(n) = t.node_mut(id) {
                n.vm.password = p;
            }
            true
        }
        None => false,
    }
}

/// Bara bokstäver och siffror, så att lösenordet går att skriva in oförändrat
/// i alla systemens konsoler.
pub fn password_ok(p: &str) -> bool {
    (8..=64).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Grundinställningen som skrivs till systemet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub hostname: String,
    /// Adresserna med prefix per port, i portarnas ordning.
    pub ports: Vec<Vec<String>>,
    pub gateway: Option<String>,
    pub password: String,
}

/// Nodens namn som värdnamn: bokstäver, siffror och bindestreck.
pub fn hostname(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(32)
        .collect();
    let s = s.trim_matches('-');
    if s.is_empty() { "natlabb".into() } else { s.into() }
}

/// `10.0.0.1/24` tolkad och skriven om, så att inget annat följer med.
fn cidr(s: &str) -> Option<String> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if ip.is_ipv4() { 32 } else { 128 }).then(|| format!("{ip}/{len}"))
}

/// Grundinställningen för VM:en `id` ur ritningen. Fel om en adress, gatewayen
/// eller lösenordet inte går att tolka.
pub fn spec(t: &Topology, id: NodeId) -> anyhow::Result<Spec> {
    let n = t.node(id).context("Noden finns inte")?;
    let sys = n.system().context("VM:en har inget nätverkssystem")?;
    let mut all = Vec::new();
    for (i, (_, me, _)) in ports(t, id).into_iter().enumerate() {
        let mut addrs = Vec::new();
        for a in me.iface.addrs.iter().filter(|a| !a.trim().is_empty()) {
            let Some(c) = cidr(a) else {
                bail!("Adressen på {} {} är ogiltig", n.name, sys.port_name(i));
            };
            addrs.push(c);
        }
        all.push(addrs);
    }
    let gw = n.vm.gateway.trim();
    let gateway = if gw.is_empty() {
        None
    } else {
        Some(
            gw.parse::<IpAddr>()
                .ok()
                .with_context(|| format!("Gatewayen till {} är ingen giltig IP-adress", n.name))?
                .to_string(),
        )
    };
    let s = Spec {
        hostname: hostname(&n.name),
        ports: all,
        gateway,
        password: n.vm.password.clone(),
    };
    check_spec(&s).map_err(anyhow::Error::msg)?;
    Ok(s)
}

/// Den strikta kontrollen: allt måste vara i sin tolkade form. Körs både här
/// och av övervakaren (som root) innan något skrivs till systemet.
pub fn check_spec(s: &Spec) -> Result<(), String> {
    if s.hostname.is_empty() || s.hostname != hostname(&s.hostname) {
        return Err("Ogiltigt värdnamn".into());
    }
    if s.ports.len() > MAX_PORTS {
        return Err("För många portar".into());
    }
    if s.ports.iter().flatten().any(|a| cidr(a).as_deref() != Some(a)) {
        return Err("Ogiltig adress".into());
    }
    if let Some(g) = &s.gateway
        && g.parse::<IpAddr>().map(|ip| ip.to_string()).as_ref() != Ok(g)
    {
        return Err("Ogiltig gateway".into());
    }
    if !password_ok(&s.password) {
        return Err("Lösenordet måste vara 8-64 bokstäver och siffror".into());
    }
    Ok(())
}

/// Raderna i RouterOS. Det Nätlabb lagt till har kommentaren `natlabb`, så att
/// en ny körning ersätter det.
pub fn mikrotik_commands(s: &Spec) -> Vec<String> {
    let mut c = vec![
        format!("/system identity set name=\"{}\"", s.hostname),
        format!("/user set [find name=admin] password=\"{}\"", s.password),
        "/ip address remove [find comment=\"natlabb\"]".into(),
        "/ip route remove [find comment=\"natlabb\"]".into(),
        "/ipv6 address remove [find comment=\"natlabb\"]".into(),
        "/ipv6 route remove [find comment=\"natlabb\"]".into(),
    ];
    for (i, addrs) in s.ports.iter().enumerate() {
        if addrs.is_empty() {
            continue;
        }
        let port = NetSystem::Mikrotik.port_name(i);
        // Porten får bara adresserna ur ritningen.
        c.push(format!("/ip dhcp-client remove [find interface={port}]"));
        for a in addrs {
            c.push(if a.contains(':') {
                format!("/ipv6 address add address={a} interface={port} advertise=no comment=natlabb")
            } else {
                format!("/ip address add address={a} interface={port} comment=natlabb")
            });
        }
    }
    if let Some(g) = &s.gateway {
        c.push(if g.contains(':') {
            format!("/ipv6 route add dst-address=::/0 gateway={g} comment=natlabb")
        } else {
            format!("/ip route add dst-address=0.0.0.0/0 gateway={g} comment=natlabb")
        });
    }
    c
}

fn split(a: &str) -> (&str, &str) {
    a.split_once('/').unwrap_or((a, "32"))
}

/// Ligger `gw` i nätet `a` (IPv4)?
fn in_net4(a: &str, gw: &str) -> bool {
    let (ip, len) = split(a);
    let (Ok(ip), Ok(gw), Ok(len)) = (
        ip.parse::<std::net::Ipv4Addr>(),
        gw.parse::<std::net::Ipv4Addr>(),
        len.parse::<u32>(),
    ) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - len.min(32)).unwrap_or(0);
    u32::from(ip) & mask == u32::from(gw) & mask
}

/// PHP-skriptet som ställer in OPNsense. Bara IPv4; första porten är LAN och
/// den andra WAN. Gatewayen används om den ligger på WAN-portens nät.
pub fn opnsense_script(s: &Spec) -> String {
    let v4 = |i: usize| s.ports.get(i).and_then(|p| p.iter().find(|a| !a.contains(':')));
    let mut l: Vec<String> = [
        "<?php",
        "require_once(\"config.inc\");",
        "require_once(\"auth.inc\");",
        "require_once(\"util.inc\");",
        "require_once(\"interfaces.inc\");",
        "global $config;",
        // Gatewayen ligger i en egen modell och måste sparas först.
        "$m = new \\OPNsense\\Routing\\Gateways();",
        "foreach ($m->gateway_item->iterateItems() as $id => $g) {",
        "if ((string)$g->name == \"NATLABB\") $m->gateway_item->del($id);",
        "}",
    ]
    .map(String::from)
    .to_vec();
    let gateway = s
        .gateway
        .as_deref()
        .filter(|g| v4(1).is_some_and(|a| in_net4(a, g)));
    if let Some(g) = gateway {
        l.push("$g = $m->gateway_item->Add();".into());
        l.push("$g->setNodes([\"name\"=>\"NATLABB\",\"interface\"=>\"wan\",".into());
        l.push(format!("\"ipprotocol\"=>\"inet\",\"gateway\"=>\"{g}\","));
        l.push("\"defaultgw\"=>\"1\",\"monitor_disable\"=>\"1\"]);".into());
    }
    l.extend(
        [
            "$m->serializeToConfig(false, true);",
            "\\OPNsense\\Core\\Config::getInstance()->save();",
            "$config = parse_config();",
        ]
        .map(String::from),
    );
    l.push(format!("$config[\"system\"][\"hostname\"] = \"{}\";", s.hostname));
    for (i, key) in [(0, "lan"), (1, "wan")] {
        let Some(a) = v4(i) else { continue };
        let (ip, len) = split(a);
        l.push(format!("if (isset($config[\"interfaces\"][\"{key}\"])) {{"));
        l.push(format!("$i = &$config[\"interfaces\"][\"{key}\"];"));
        l.push(format!("$i[\"ipaddr\"] = \"{ip}\"; $i[\"subnet\"] = \"{len}\";"));
        l.push("unset($i[\"ipaddrv6\"], $i[\"subnetv6\"], $i[\"track6-interface\"]);".into());
        l.push("unset($i[\"track6-prefix-id\"], $i[\"blockpriv\"], $i[\"blockbogons\"]);".into());
        l.push("unset($i[\"gateway\"]);".into());
        if key == "wan" && gateway.is_some() {
            l.push("$i[\"gateway\"] = \"NATLABB\";".into());
        }
        l.push("unset($i);".into());
        l.push("}".into());
    }
    l.extend(
        [
            // Den förvalda DHCP-servern på LAN finns inte i ritningen.
            "$config[\"dnsmasq\"][\"enable\"] = \"0\";",
            "$u = &getUserEntryByUID(0);",
        ]
        .map(String::from),
    );
    l.push(format!("local_user_set_password($u, \"{}\");", s.password));
    l.extend(
        [
            "local_user_set($u);",
            "write_config(\"Natlabb\");",
            "echo \"NATLABB-\" . \"OK\\n\";",
        ]
        .map(String::from),
    );
    l.join("\n")
}

/// `set`-raderna i VyOS (mellan `configure` och `commit`). Inte provade.
pub fn vyos_commands(s: &Spec) -> Vec<String> {
    let mut c = vec![
        format!("set system host-name '{}'", s.hostname),
        format!(
            "set system login user vyos authentication plaintext-password '{}'",
            s.password
        ),
    ];
    for (i, addrs) in s.ports.iter().enumerate() {
        if addrs.is_empty() {
            continue;
        }
        let port = NetSystem::Vyos.port_name(i);
        c.push(format!("delete interfaces ethernet {port} address"));
        for a in addrs {
            c.push(format!("set interfaces ethernet {port} address '{a}'"));
        }
    }
    if let Some(g) = &s.gateway {
        c.push(if g.contains(':') {
            format!("set protocols static route6 ::/0 next-hop '{g}'")
        } else {
            format!("set protocols static route 0.0.0.0/0 next-hop '{g}'")
        });
    }
    c
}

/// Extra argument som skulle ge VM:en ett nätverk utanför ritningen.
fn extra_net_args(extra: &str) -> bool {
    shell_words::split(extra).unwrap_or_default().iter().any(|a| {
        let a = a.trim_start_matches('-');
        matches!(a, "net" | "netdev" | "nic")
    })
}

/// Diskfilen för systemet: en egen per system, så att ett byte inte startar
/// det gamla systemets disk.
fn disk_path(dir: &Path, sys: NetSystem) -> PathBuf {
    dir.join(format!("disk-{}.qcow2", sys.key()))
}

/// Finns när grundinställningen har skrivits till disken.
pub fn marker(vm_name: &str, sys: NetSystem) -> PathBuf {
    vm::vm_dir(vm_name).join(format!("configured-{}", sys.key()))
}

/// QEMU-kommandot, inklusive övervakaren och `ip netns exec`.
fn build_argv(t: &Topology, id: NodeId, disk: &Path, exe: &str) -> anyhow::Result<Vec<String>> {
    let n = t.node(id).context("Noden finns inte")?;
    let sys = n.system().context("VM:en har inget nätverkssystem")?;
    let ports = ports(t, id);
    if ports.is_empty() {
        bail!("Koppla VM:en till en switch eller dator med en kabel först");
    }
    if ports.len() > MAX_PORTS {
        bail!("{} har för många kablar (högst {MAX_PORTS})", n.name);
    }
    // QEMU körs i en namnrymd, så alla portarnas TAP måste ligga i samma.
    let spaces: BTreeSet<Option<String>> = ports
        .iter()
        .map(|(_, _, peer)| t.node(*peer).and_then(|p| p.netns().map(String::from)))
        .collect();
    if spaces.len() > 1 {
        bail!(
            "Portarna på {} hamnar i olika enheter. Koppla dem till switchar i stället.",
            n.name
        );
    }
    if extra_net_args(&n.vm.extra_args) {
        bail!("Extra QEMU-argument får inte lägga till nätverk på ett nätverkssystem");
    }
    let mut argv: Vec<String> = Vec::new();
    if let Some(Some(ns)) = spaces.first() {
        argv.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    argv.extend([exe.to_string(), COMMAND.into(), sys.key().into(), "--".into()]);
    argv.push("qemu-system-x86_64".into());
    argv.extend(["-name".to_string(), n.name.clone()]);
    argv.extend([
        "-m".to_string(),
        n.vm.memory_mb.max(sys.min_memory_mb()).to_string(),
    ]);
    argv.extend(["-smp".to_string(), n.vm.cpus.max(1).to_string()]);
    argv.extend(["-accel", "kvm", "-accel", "tcg", "-cpu", "max"].map(String::from));
    argv.extend(
        [
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-monitor",
            "none",
        ]
        .map(String::from),
    );
    argv.extend([
        "-drive".to_string(),
        format!("file={},if=virtio,format=qcow2", disk.display()),
    ]);
    for (i, (_, me, _)) in ports.iter().enumerate() {
        // TAP-enheten heter det VM-änden heter (samma som planen skapar).
        argv.extend([
            "-netdev".to_string(),
            format!("tap,id=n{i},ifname={},script=no,downscript=no", me.iface.name),
        ]);
        argv.extend([
            "-device".to_string(),
            format!("virtio-net-pci,netdev=n{i},mac={}", n.vm.mac_for_port(id, i)),
        ]);
    }
    if let Ok(extra) = shell_words::split(&n.vm.extra_args) {
        argv.extend(extra);
    }
    Ok(argv)
}

/// Första raden till övervakaren.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Start {
    pub spec: Spec,
    /// Skriv grundinställningen så fort systemet har startat.
    pub auto: bool,
}

/// Förbereder system-VM:en som användaren: egen disk ovanpå avbilden, kommandot
/// och raden med grundinställningen till övervakaren.
pub fn prepare(t: &Topology, id: NodeId) -> anyhow::Result<Prepared> {
    let n = t.node(id).context("Noden finns inte")?;
    let sys = n.system().context("VM:en har inget nätverkssystem")?;
    let base: PathBuf = if !n.vm.disk.trim().is_empty() {
        let p = PathBuf::from(n.vm.disk.trim());
        if !p.is_file() {
            bail!("Diskfilen {} finns inte", p.display());
        }
        std::fs::canonicalize(&p)?
    } else if let Some(img) = sys.image() {
        if !vm::is_downloaded(img) {
            bail!(
                "Avbilden är inte nedladdad ännu ({}). Ladda ner den först.",
                img.title
            );
        }
        std::fs::canonicalize(vm::image_path(img))?
    } else {
        bail!(
            "Peka ut en egen VyOS-avbild (qcow2 eller iso) för {} först",
            n.name
        );
    };
    let spec = spec(t, id)?;
    let dir = vm::vm_dir(&n.name);
    std::fs::create_dir_all(&dir).with_context(|| format!("Kunde inte skapa {}", dir.display()))?;
    let disk = disk_path(&dir, sys);
    let fresh = !disk.exists();
    if fresh {
        let _ = std::fs::remove_file(marker(&n.name, sys));
        vm::create_overlay(&base, &disk)?;
    }
    let argv = build_argv(t, id, &disk, &crate::rstpd::exe())?;
    let start = Start {
        spec,
        auto: !marker(&n.name, sys).exists(),
    };
    Ok(Prepared {
        argv,
        console: true,
        login_hint: match sys {
            NetSystem::Mikrotik => {
                "MikroTik: logga in som admin+ct (enklare konsol). Lösenordet visas i panelen till höger."
                    .into()
            }
            _ => format!(
                "{}: inloggning {}, lösenordet visas i panelen till höger.",
                sys.label(),
                sys.user()
            ),
        },
        input: vec![serde_json::to_string(&start)?],
    })
}

/// Raden som ber övervakaren skriva grundinställningen igen.
pub fn write_line(t: &Topology, id: NodeId) -> anyhow::Result<String> {
    Ok(format!(
        "{}{} {}\n",
        agent::CONTROL,
        agent::WRITE,
        serde_json::to_string(&spec(t, id)?)?
    ))
}

/// Raden som ber om liveinfo. `ping` är (namnrymd, adress) att pinga från.
pub fn status_line(t: &Topology, id: NodeId) -> String {
    format!(
        "{}{} {}\n",
        agent::CONTROL,
        agent::STATUS,
        serde_json::to_string(&ping_targets(t, id)).unwrap_or_else(|_| "[]".into())
    )
}

/// En dator eller router i portens nät att pinga adressen från.
pub fn ping_targets(t: &Topology, id: NodeId) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let segments = crate::addressing::segments(t);
    for (link, me, _) in ports(t, id) {
        let Some(seg) = segments.iter().find(|s| s.ends.contains(&(link, id))) else {
            continue;
        };
        let from = seg
            .ends
            .iter()
            .filter(|(_, n)| *n != id)
            .find_map(|(_, n)| t.node(*n).filter(|x| x.system().is_none())?.netns());
        if let Some(from) = from {
            for a in &me.iface.addrs {
                if let Some(c) = cidr(a) {
                    out.push((from.to_string(), split(&c).0.to_string()));
                }
            }
        }
    }
    out
}

/// Vad datorn har, för kontrollerna.
#[derive(Clone, Copy, Debug)]
pub struct Env {
    pub qemu: bool,
    pub kvm: bool,
    pub downloaded: bool,
}

impl Env {
    pub fn of(sys: NetSystem) -> Env {
        Env {
            qemu: crate::deps::find_in_path("qemu-system-x86_64").is_some(),
            kvm: crate::deps::has_kvm(),
            downloaded: sys.image().is_some_and(vm::is_downloaded),
        }
    }
}

/// Problemen med system-VM:en `n`.
pub fn problems(t: &Topology, n: &Node, env: Env) -> Vec<Problem> {
    let Some(sys) = n.system() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |severity, message: String| {
        out.push(Problem {
            severity,
            node: Some(n.id),
            link: None,
            message,
        })
    };
    let ports = ports(t, n.id);
    let k = ports.len();
    if k > MAX_PORTS {
        add(
            Severity::Error,
            format!(
                "`{}` har {k} kablar, men {} får högst {MAX_PORTS} portar.",
                n.name,
                sys.label()
            ),
        );
    } else if k > 0 && k < sys.min_ports() {
        add(
            Severity::Warning,
            format!(
                "`{}` har bara {k} kabel, men {} behöver två portar (LAN och WAN).",
                n.name,
                sys.label()
            ),
        );
    }
    if k == 0 {
        add(
            Severity::Warning,
            format!(
                "Den virtuella maskinen `{}` är inte kopplad till något. Dra en kabel från den till en switch.",
                n.name
            ),
        );
    }
    let spaces: BTreeSet<Option<&str>> = ports
        .iter()
        .map(|(_, _, p)| t.node(*p).and_then(|p| p.netns()))
        .collect();
    if spaces.len() > 1 {
        add(
            Severity::Warning,
            format!(
                "`{}` kan inte startas: portarna hamnar i olika enheter. Koppla dem till switchar i stället.",
                n.name
            ),
        );
    }
    if n.vm.memory_mb < sys.min_memory_mb() {
        add(
            Severity::Warning,
            format!(
                "`{}` har {} MB minne, men {} behöver minst {} MB. Höj minnet under VM i panelen till höger.",
                n.name,
                n.vm.memory_mb,
                sys.label(),
                sys.min_memory_mb()
            ),
        );
    }
    if !n.vm.password.is_empty() && !password_ok(&n.vm.password) {
        add(
            Severity::Error,
            format!(
                "Lösenordet till `{}` måste vara 8-64 bokstäver och siffror.",
                n.name
            ),
        );
    }
    if extra_net_args(&n.vm.extra_args) {
        add(
            Severity::Error,
            format!(
                "Extra QEMU-argument på `{}` får inte lägga till nätverk på ett nätverkssystem.",
                n.name
            ),
        );
    }
    if sys == NetSystem::Opnsense {
        if ports.iter().skip(2).any(|(_, me, _)| !me.iface.addrs.is_empty()) {
            add(
                Severity::Warning,
                format!(
                    "Nätlabb ställer bara in LAN och WAN på `{}`. Ställ in övriga portar i OPNsense.",
                    n.name
                ),
            );
        }
        if ports
            .iter()
            .any(|(_, me, _)| me.iface.addrs.iter().any(|a| a.contains(':')))
        {
            add(
                Severity::Warning,
                format!(
                    "Nätlabb ställer inte in IPv6-adresser i OPNsense på `{}`.",
                    n.name
                ),
            );
        }
        let gw = n.vm.gateway.trim();
        let wan_has_it = ports
            .get(1)
            .is_some_and(|(_, me, _)| me.iface.addrs.iter().any(|a| in_net4(a.trim(), gw)));
        if !gw.is_empty() && !wan_has_it {
            add(
                Severity::Warning,
                format!(
                    "Gatewayen till `{}` måste ligga i nätet på WAN (andra kabeln).",
                    n.name
                ),
            );
        }
    }
    if !env.qemu {
        add(
            Severity::Warning,
            format!(
                "QEMU är inte installerat, så `{}` kan inte startas. Installera paketet qemu-system-x86.",
                n.name
            ),
        );
    } else if !env.kvm {
        add(
            Severity::Warning,
            format!("KVM saknas, så `{}` startar och går mycket långsamt.", n.name),
        );
    }
    if n.vm.disk.trim().is_empty() {
        if sys.image().is_none() {
            add(
                Severity::Warning,
                format!("Peka ut en egen VyOS-avbild (qcow2 eller iso) för `{}`.", n.name),
            );
        } else if !env.downloaded {
            add(
                Severity::Warning,
                format!(
                    "Avbilden till `{}` är inte nedladdad. Tryck på Ladda ner i panelen till höger.",
                    n.name
                ),
            );
        }
    }
    out
}
