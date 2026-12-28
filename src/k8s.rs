//! Kubernetes-kluster (k3s) av containernoder.
//!
//! En Kubernetes-nod är en `Container` med [`K8sNode`]: en Docker- eller
//! Podman-container med avbilden `rancher/k3s`, inkopplad i ritningens nät
//! som andra containrar. Klustrets inställningar och appar ligger på
//! [`Topology::clusters`](crate::model::Topology). Labbet behöver inget
//! internet: avbilderna hämtas på datorn vid bygget, sparas till en tar-fil
//! och monteras skrivskyddat i varje nod.
//!
//! **Säkerhet.** k3s kräver `--privileged`, alltså full tillgång till datorn.
//! Det tillåts bara för den fasta k3s-avbilden i [`VERSIONS`] och bara i den
//! argumentform [`RunSpec::argv`] skriver; [`allow`](crate::allow) tolkar
//! tillbaka argumenten och kräver att de blir byte för byte desamma.
//!
//! Ett kluster har en server, eller tre eller fem med k3s inbyggda etcd: den
//! första startar med `--cluster-init` och de andra ansluter till den.
//!
//! En app kan få ett värdnamn (Ingress), en begränsning av vem i klustret som
//! får nå den (NetworkPolicy) och en volym (local-path). Ingressen är traefik,
//! samma avbild som k3s har med sig, men startad av Nätlabbs eget manifest:
//! den inbyggda startas med Helm och behöver två avbilder till, och här räcker
//! en DaemonSet som lyssnar på port 80 på varje nod.
//!
//! Appar skrivs som ett Kubernetes-manifest som Nätlabb själv genererar.
//! Det läggs i servernodens datakatalog, och en bakgrundsprocess i servern
//! väntar in noderna och kör `kubectl apply --prune`, så att bygget inte
//! hänger.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::i18n::{tr, trf};
use crate::model::{Engine, Node, NodeId, NodeKind, Topology};

/// Roten för nodernas data och de sparade avbilderna.
pub const ROOT: &str = "/var/lib/natlabb/k8s";

/// En version av k3s med de avbilder den behöver.
pub struct Version {
    pub name: &'static str,
    pub k3s: &'static str,
    pub pause: &'static str,
    pub coredns: &'static str,
    /// Ingressen.
    pub traefik: &'static str,
    /// Lagringen (local-path) och dess hjälpcontainer.
    pub local_path: &'static str,
    pub busybox: &'static str,
}

/// Versionerna att välja bland. Bara de här avbilderna får köras `--privileged`.
pub const VERSIONS: &[Version] = &[Version {
    name: "v1.33.6+k3s1",
    k3s: "docker.io/rancher/k3s:v1.33.6-k3s1",
    pause: "docker.io/rancher/mirrored-pause:3.6",
    coredns: "docker.io/rancher/mirrored-coredns-coredns:1.13.1",
    traefik: "docker.io/rancher/mirrored-library-traefik:3.5.1",
    local_path: "docker.io/rancher/local-path-provisioner:v0.0.32",
    busybox: "docker.io/rancher/mirrored-library-busybox:1.36.1",
}];

pub const DEFAULT_CLUSTER: &str = "k3s";
pub const DEFAULT_POD_CIDR: &str = "10.42.0.0/16";
pub const DEFAULT_SERVICE_CIDR: &str = "10.43.0.0/16";
/// Så länge väntar Kubernetes innan poddar flyttas från en nod som slutat svara.
pub const DEFAULT_FAILOVER: u32 = 300;
/// VXLAN-porten för flannel (poddnätet mellan noderna).
pub const VXLAN_PORT: u16 = 8472;
/// API-serverns port.
pub const API_PORT: u16 = 6443;
/// Första NodePort som delas ut när ingen är vald.
pub const AUTO_NODE_PORT: u16 = 30080;
pub const NODE_PORTS: std::ops::RangeInclusive<u16> = 30000..=32767;
pub const MAX_REPLICAS: u32 = 10;
pub const MAX_APPS: usize = 20;
/// Största volymen, i MB.
pub const MAX_VOLUME_MB: u32 = 10240;
/// Namnet på Nätlabbs ingress (traefik); ingen app får heta så.
pub const INGRESS_NAME: &str = "natlabb-ingress";
/// Ungefärligt behov per server respektive agent (minne och disk, MB).
pub const SERVER_MB: u64 = 1024;
pub const AGENT_MB: u64 = 512;

/// Appar att välja bland i gränssnittet: (namn, avbild, port).
pub const APP_CATALOG: &[(&str, &str, u16)] = &[
    ("web", "docker.io/library/nginx:alpine", 80),
    ("apache", "docker.io/library/httpd:alpine", 80),
    ("whoami", "docker.io/traefik/whoami:latest", 80),
];

/// Nodens roll i klustret.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Server,
    Agent,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Server => "server",
            Role::Agent => "agent",
        }
    }
}

/// Att en container är en Kubernetes-nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct K8sNode {
    /// Klustrets namn (tomt = `kluster`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cluster: String,
    #[serde(default)]
    pub role: Role,
}

impl K8sNode {
    pub fn cluster_name(&self) -> &str {
        if self.cluster.is_empty() {
            DEFAULT_CLUSTER
        } else {
            &self.cluster
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Expose {
    /// Bara inom klustret (ClusterIP).
    #[default]
    None,
    /// Nåbar på alla noders adress på en port 30000-32767.
    NodePort,
}

/// Vem i klustret som får nå en app (NetworkPolicy).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    #[default]
    All,
    /// Bara apparna i [`App::allowed_from`].
    Apps,
    None,
}

/// En volym som finns kvar när appen startas om.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub size_mb: u32,
    /// Sökvägen i containern.
    pub path: String,
}

/// En app: en Deployment och en Service.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub name: String,
    pub image: String,
    #[serde(default = "one")]
    pub replicas: u32,
    #[serde(default = "eighty")]
    pub port: u16,
    #[serde(default)]
    pub expose: Expose,
    /// NodePort; 0 = väljs av Nätlabb ([`node_port`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub node_port: u16,
    /// Värdnamnet i Ingress; tomt = ingen Ingress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Sökvägen i Ingress (tom = `/`). Skickas vidare oförändrad till appen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "is_all")]
    pub access: Access,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<Volume>,
}

fn one() -> u32 {
    1
}
fn eighty() -> u16 {
    80
}
fn is_zero(v: &u16) -> bool {
    *v == 0
}
fn is_all(v: &Access) -> bool {
    *v == Access::All
}
fn is_zero32(v: &u32) -> bool {
    *v == 0
}

/// Ett klusters inställningar. Saknas det för ett kluster gäller standardvärdena.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Cluster {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod_cidr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_cidr: String,
    /// Hemligheten noderna ansluter med. Tom = egen för datorn och klustret.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<App>,
    /// Sekunder innan poddar flyttas från en nod som slutat svara (0 = 300).
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub failover_seconds: u32,
}

impl Cluster {
    pub fn named(name: &str) -> Cluster {
        Cluster {
            name: name.to_string(),
            ..Cluster::default()
        }
    }

    pub fn version(&self) -> Option<&'static Version> {
        if self.version.is_empty() {
            return VERSIONS.first();
        }
        VERSIONS.iter().find(|v| v.name == self.version)
    }

    pub fn pod_cidr(&self) -> &str {
        nonempty(&self.pod_cidr, DEFAULT_POD_CIDR)
    }

    pub fn service_cidr(&self) -> &str {
        nonempty(&self.service_cidr, DEFAULT_SERVICE_CIDR)
    }

    /// Token till k3s. Utan eget värde härleds den ur datorns id och namnet:
    /// samma varje gång på datorn, men inget någon på nätet kan gissa. Den som
    /// har token kan ansluta en nod, och noderna har full tillgång till datorn.
    pub fn token(&self) -> String {
        if self.token.is_empty() {
            let id = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
            derived_token(id.trim(), &self.name)
        } else {
            self.token.clone()
        }
    }

    /// Klustrets DNS: den tionde adressen i tjänstenätet.
    pub fn dns_ip(&self) -> Option<Ipv4Addr> {
        let (ip, _) = parse_cidr(self.service_cidr())?;
        Some(Ipv4Addr::from(u32::from(ip).checked_add(10)?))
    }

    pub fn has_ingress(&self) -> bool {
        self.apps.iter().any(|a| !a.host.is_empty())
    }

    pub fn has_policy(&self) -> bool {
        self.apps.iter().any(|a| a.access != Access::All)
    }

    pub fn has_volume(&self) -> bool {
        self.apps.iter().any(|a| a.volume.is_some())
    }

    /// Används något som behöver mer än Deployments och Services?
    pub fn has_extras(&self) -> bool {
        self.has_ingress() || self.has_policy() || self.has_volume()
    }

    pub fn failover(&self) -> u32 {
        if self.failover_seconds == 0 {
            DEFAULT_FAILOVER
        } else {
            self.failover_seconds
        }
    }
}

/// `machine-id` får inte skickas ut på nätet; därför bara som nyckel.
fn derived_token(machine: &str, cluster: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, machine.as_bytes());
    let tag = ring::hmac::sign(&key, format!("natlabb-k8s:{cluster}").as_bytes());
    let hex: String = tag.as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("natlabb-{hex}")
}

fn nonempty<'a>(s: &'a str, d: &'a str) -> &'a str {
    if s.trim().is_empty() { d } else { s.trim() }
}

/// `a.b.c.d/p`.
pub fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = s.trim().split_once('/')?;
    let p: u8 = p.parse().ok().filter(|p| *p <= 32)?;
    Some((a.parse().ok()?, p))
}

/// Ett nodnamn eller appnamn i Kubernetes: små bokstäver, siffror och -.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Nodens namn i Kubernetes.
pub fn node_name(node: &str) -> String {
    let mut s: String = node
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    if !s.starts_with(|c: char| c.is_ascii_lowercase()) {
        s.insert(0, 'n');
    }
    s.trim_end_matches('-').to_string()
}

/// Avbildsnamnet i sin fulla form (`docker.io/library/nginx:alpine`), så att
/// motorn, tar-filen och manifestet menar samma sak. `None` om ogiltigt.
pub fn full_image(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > 200 || s.contains('@') || !crate::container::valid_image(s) {
        return None;
    }
    let (first, rest) = s.split_once('/').unwrap_or(("", s));
    let registry = first.contains('.') || first.contains(':') || first == "localhost";
    let mut out = if registry {
        s.to_string()
    } else if rest == s {
        format!("docker.io/library/{s}")
    } else {
        format!("docker.io/{s}")
    };
    let last = out.rsplit('/').next().unwrap_or_default();
    if !last.contains(':') {
        out.push_str(":latest");
    }
    Some(out)
}

/// NodePort för app `i`: den valda, annars `30080 + i`.
pub fn node_port(c: &Cluster, i: usize) -> Option<u16> {
    let a = c.apps.get(i)?;
    if a.expose != Expose::NodePort {
        return None;
    }
    Some(if a.node_port == 0 {
        AUTO_NODE_PORT.saturating_add(i as u16)
    } else {
        a.node_port
    })
}

/// Klustret `name` i ritningen (med standardvärden om det saknar inställningar).
pub fn cluster(t: &Topology, name: &str) -> Cluster {
    t.clusters
        .iter()
        .find(|c| c.name == name)
        .cloned()
        .unwrap_or_else(|| Cluster::named(name))
}

/// Klustrets inställningar, skapade om de saknas.
pub fn cluster_mut<'a>(t: &'a mut Topology, name: &str) -> &'a mut Cluster {
    let i = match t.clusters.iter().position(|c| c.name == name) {
        Some(i) => i,
        None => {
            t.clusters.push(Cluster::named(name));
            t.clusters.len() - 1
        }
    };
    &mut t.clusters[i]
}

/// Nodens Kubernetes-inställning.
pub fn of(n: &Node) -> Option<&K8sNode> {
    (n.kind == NodeKind::Container && !n.container.existing)
        .then_some(n.container.k8s.as_ref())
        .flatten()
}

/// Namnen på klustren som har noder, i ritningens ordning.
pub fn cluster_names(t: &Topology) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in &t.nodes {
        if let Some(k) = of(n)
            && !out.iter().any(|x| x == k.cluster_name())
        {
            out.push(k.cluster_name().to_string());
        }
    }
    out
}

/// Klustrets noder.
pub fn members<'a>(t: &'a Topology, cluster: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
    t.nodes
        .iter()
        .filter(move |n| of(n).is_some_and(|k| k.cluster_name() == cluster))
}

/// Fler noder än så ritas bara med tunnlarna till servern, annars täcker
/// linjerna ritningen.
const MESH_MAX: usize = 5;

/// Tunnlarna att rita: flannel skickar poddtrafiken i VXLAN direkt mellan
/// varje par av noder.
pub fn overlays(t: &Topology) -> Vec<(NodeId, NodeId, String)> {
    let mut out = Vec::new();
    for name in cluster_names(t) {
        let ids: Vec<NodeId> = members(t, &name).map(|n| n.id).collect();
        let hub = server(t, &name).map(|n| n.id);
        for (i, a) in ids.iter().enumerate() {
            for b in &ids[i + 1..] {
                if ids.len() <= MESH_MAX || hub == Some(*a) || hub == Some(*b) {
                    out.push((*a, *b, "VXLAN (flannel)".to_string()));
                }
            }
        }
    }
    out
}

/// Klustrets servernoder, i ritningens ordning. Den första startar klustret.
pub fn servers<'a>(t: &'a Topology, cluster: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
    members(t, cluster).filter(|n| of(n).is_some_and(|k| k.role == Role::Server))
}

/// Så många av `n` servrar måste svara för att klustret ska gå att ändra.
pub fn quorum(n: usize) -> usize {
    n / 2 + 1
}

/// Klustrets (första) servernod.
pub fn server<'a>(t: &'a Topology, cluster: &str) -> Option<&'a Node> {
    t.nodes
        .iter()
        .find(|n| of(n).is_some_and(|k| k.cluster_name() == cluster && k.role == Role::Server))
}

/// Nodens första gränssnitt med en IPv4-adress: (namn, adress, prefix).
pub fn node_addr(t: &Topology, n: &Node) -> Option<(String, Ipv4Addr, u8)> {
    t.links_of(n.id).find_map(|l| {
        let (me, other) = l.ends_for(n.id)?;
        let p = t.placement(me, other)?;
        let (ip, len) = me.iface.addrs.iter().find_map(|a| parse_cidr(a))?;
        Some((p.ifname, ip, len))
    })
}

/// Namnservern noden och klustrets DNS frågar: nodens egen, annars gatewayen.
pub fn nameserver(n: &Node) -> Option<Ipv4Addr> {
    n.ns.nameservers
        .iter()
        .find_map(|s| s.trim().parse().ok())
        .or_else(|| n.ns.gateway.trim().parse().ok())
}

/// Nodens datakatalog på datorn.
pub fn data_dir(container: &str) -> String {
    format!("{ROOT}/noder/{container}")
}

/// Katalogen med klustrets sparade avbilder.
pub fn image_dir(cluster: &str) -> String {
    format!("{ROOT}/avbilder/{cluster}")
}

/// Är `d` en nods datakatalog?
pub fn data_dir_ok(d: &str) -> bool {
    d.strip_prefix(ROOT)
        .and_then(|r| r.strip_prefix("/noder/"))
        .is_some_and(crate::container::valid_name)
}

/// Är `d` ett klusters avbildskatalog?
pub fn image_dir_ok(d: &str) -> bool {
    d.strip_prefix(ROOT)
        .and_then(|r| r.strip_prefix("/avbilder/"))
        .is_some_and(valid_name)
}

/// Lagringsdrivrutinen för poddarnas filsystem. overlayfs fungerar inte ovanpå
/// ett overlayfs; då används `native`, som kopierar lagren.
pub fn snapshotter(mounts: &str) -> &'static str {
    let fs = mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_, at, fs) = (f.next()?, f.next()?, f.next()?);
            let under = at == "/" || ROOT == at || ROOT.strip_prefix(at).is_some_and(|r| r.starts_with('/'));
            under.then_some((at.len(), fs))
        })
        .max_by_key(|(n, _)| *n)
        .map(|(_, fs)| fs);
    match fs {
        Some("overlay" | "nfs" | "nfs4" | "ecryptfs" | "zfs") => "native",
        _ => "overlayfs",
    }
}

fn host_snapshotter() -> &'static str {
    snapshotter(&std::fs::read_to_string("/proc/self/mounts").unwrap_or_default())
}

/// Varningen användaren godkänner innan en Kubernetes-nod startas.
pub const PRIVILEGED_WARNING: &str = "Kubernetes-noder kör med full tillgång till datorn (--privileged): det som körs i en nod kan ändra vad som helst på datorn. Bara den fasta k3s-avbilden körs så, men appavbilderna i klustret litar du på själv.";

/// Raden förhandsgranskningen visar när en nod startas.
pub fn start_line(argv: &[String]) -> Option<String> {
    let s = RunSpec::parse(argv)?;
    let role = if s.join.is_some() { "agent" } else { "server" };
    Some(format!("startar Kubernetes ({role}) på {}", s.name))
}

// ---------------------------------------------------------------- docker run

/// Början av nodens startskript.
macro_rules! boot_head {
    () => {
        r#"# Inte `set -e`: felen hanteras där de uppstår.
iface=$1; dns=$2; shift 2
i=0
until ip -4 addr show dev "$iface" 2>/dev/null | grep -q inet && ip route show default | grep -q .; do
i=$((i+1)); if [ "$i" -ge 900 ]; then echo "natlabb: ingen adress eller gateway på $iface" >&2; exit 1; fi; sleep 1
done
for d in /proc/sys/kernel /proc/sys/vm; do mount --bind "$d" "$d" && mount -o remount,bind,ro "$d" || exit 1; done
mkdir -p /run/natlabb-sysctl
for kv in vm/overcommit_memory=1 vm/panic_on_oom=0 kernel/panic=10 kernel/panic_on_oops=1 kernel/keys/root_maxkeys=1000000 kernel/keys/root_maxbytes=25000000; do
p=${kv%=*}; f=/run/natlabb-sysctl/${p##*/}; echo "${kv#*=}" > "$f"; mount --bind "$f" "/proc/sys/$p" || exit 1
done
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
mkdir -p /sys/fs/cgroup/init
xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null
sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
fi
printf 'nameserver %s\n' "$dns" > /var/lib/rancher/k3s/natlabb-resolv.conf
"#
    };
}

/// Skriptet noden startar med, i stället för k3s direkt: det väntar på att
/// Nätlabb kopplat in kabeln och ordnar cgroups. Det skyddar också datorns
/// kärninställningar: `/proc/sys/kernel` och `vm` blir skrivskyddade, och de
/// värden kubelet vill ha läggs som filer ovanpå, så att den inte skriver. `$0` = [`BOOT_NAME`], sedan gränssnitt, namnserver och k3s argument.
pub const BOOT_SCRIPT: &str = concat!(boot_head!(), "exec /bin/k3s \"$@\"\n");
/// Samma, för servrar i ett kluster med flera: k3s avslutas om den första inte
/// är redo, om en annan just går med i etcd eller om den tappar ledarskapet när
/// datorn är långsam, och startas då om.
pub const BOOT_HA_SCRIPT: &str = concat!(boot_head!(), "while :; do /bin/k3s \"$@\"; sleep 10; done\n");
pub const BOOT_NAME: &str = "natlabb-k3s";

/// Allt som avgör hur en nod startas.
#[derive(Clone, Debug, PartialEq)]
pub struct RunSpec {
    pub engine: Engine,
    pub name: String,
    pub hostname: String,
    pub label: String,
    pub cluster: String,
    pub image: &'static str,
    pub iface: String,
    pub nameserver: Ipv4Addr,
    pub ip: Ipv4Addr,
    pub node: String,
    pub token: String,
    pub snapshotter: &'static str,
    /// `None` = server; annars serverns adress.
    pub join: Option<Ipv4Addr>,
    /// Första servern av flera: startar etcd (`--cluster-init`).
    pub init: bool,
    /// En av de andra servrarna: den första serverns adress.
    pub peer: Option<Ipv4Addr>,
    /// Bara för servrar: k3s policykontroll (NetworkPolicy).
    pub policy: bool,
    /// Bara för servrar: local-path (volymer).
    pub storage: bool,
    /// Bara för servern.
    pub pod_cidr: String,
    pub service_cidr: String,
    pub dns: Ipv4Addr,
}

const DISABLED: &str = "--disable=traefik,servicelb,metrics-server,local-storage";
const DISABLED_STORAGE: &str = "--disable=traefik,servicelb,metrics-server";

impl RunSpec {
    pub fn argv(&self) -> Vec<String> {
        let data = data_dir(&self.name);
        let images = image_dir(&self.cluster);
        let mut a: Vec<String> = [
            self.engine.program(),
            "run",
            "-d",
            "--name",
            &self.name,
            "--hostname",
            &self.hostname,
            "--label",
            &format!("{}={}", crate::container::LABEL, self.label),
            "--network",
            "none",
            "--privileged",
            "--cgroupns",
            "private",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/run",
            "-v",
            &format!("{data}:/var/lib/rancher/k3s"),
            "-v",
            &format!("{images}:/var/lib/rancher/k3s/agent/images:ro"),
            "--entrypoint",
            "/bin/sh",
            self.image,
            "-c",
            if self.init || self.peer.is_some() {
                BOOT_HA_SCRIPT
            } else {
                BOOT_SCRIPT
            },
            BOOT_NAME,
            &self.iface,
            &self.nameserver.to_string(),
        ]
        .map(String::from)
        .to_vec();
        let mut k = |s: &str| a.push(s.to_string());
        match self.join {
            None => {
                k("server");
                k(&format!("--cluster-cidr={}", self.pod_cidr));
                k(&format!("--service-cidr={}", self.service_cidr));
                k(&format!("--cluster-dns={}", self.dns));
                k(if self.storage { DISABLED_STORAGE } else { DISABLED });
                k("--disable-helm-controller");
                if !self.policy {
                    k("--disable-network-policy");
                }
                k("--write-kubeconfig-mode=600");
                if self.init {
                    k("--cluster-init");
                }
                if let Some(p) = self.peer {
                    k(&format!("--server=https://{p}:{API_PORT}"));
                }
            }
            Some(s) => {
                k("agent");
                k(&format!("--server=https://{s}:{API_PORT}"));
            }
        }
        k(&format!("--token={}", self.token));
        k(&format!("--node-name={}", self.node));
        k(&format!("--node-ip={}", self.ip));
        k(&format!("--flannel-iface={}", self.iface));
        k(&format!("--snapshotter={}", self.snapshotter));
        k("--resolv-conf=/var/lib/rancher/k3s/natlabb-resolv.conf");
        // Ändra inte datorns conntrack-gräns (den gäller hela datorn).
        k("--kube-proxy-arg=conntrack-max-per-core=0");
        k("--kube-proxy-arg=conntrack-min=0");
        a
    }

    /// Tolkar tillbaka `argv`. Bara en form som [`RunSpec::argv`] själv skriver
    /// med giltiga värden ger `Some`.
    pub fn parse(argv: &[String]) -> Option<RunSpec> {
        let s = |i: usize| argv.get(i).map(String::as_str);
        let engine = Engine::from_program(s(0)?)?;
        let name = s(4)?.to_string();
        let label = s(8)?.strip_prefix("natlabb=")?.to_string();
        let images = s(21)?.strip_suffix(":/var/lib/rancher/k3s/agent/images:ro")?;
        let cluster = images.strip_prefix(&format!("{ROOT}/avbilder/"))?.to_string();
        let image = VERSIONS.iter().map(|v| v.k3s).find(|i| Some(*i) == s(24))?;
        let iface = s(28)?.to_string();
        let value = |p: &str| argv.iter().skip(30).find_map(|a| a.strip_prefix(p));
        let has = |f: &str| argv.iter().skip(30).any(|a| a == f);
        let target = |v: &str| -> Option<Ipv4Addr> { v.strip_suffix(&format!(":{API_PORT}"))?.parse().ok() };
        let server = match s(30)? {
            "server" => true,
            "agent" => false,
            _ => return None,
        };
        let to = match value("--server=https://") {
            Some(v) => Some(target(v)?),
            None => None,
        };
        let join = if server { None } else { Some(to?) };
        let peer = if server { to } else { None };
        let pod_cidr = if server {
            value("--cluster-cidr=")?.to_string()
        } else {
            String::new()
        };
        let service_cidr = if server {
            value("--service-cidr=")?.to_string()
        } else {
            String::new()
        };
        let spec = RunSpec {
            engine,
            hostname: s(6)?.to_string(),
            label,
            cluster,
            image,
            nameserver: s(29)?.parse().ok()?,
            ip: value("--node-ip=")?.parse().ok()?,
            node: value("--node-name=")?.to_string(),
            token: value("--token=")?.to_string(),
            snapshotter: match value("--snapshotter=")? {
                "native" => "native",
                "overlayfs" => "overlayfs",
                _ => return None,
            },
            join,
            init: server && has("--cluster-init"),
            peer,
            policy: server && !has("--disable-network-policy"),
            storage: server && has(DISABLED_STORAGE),
            dns: if server {
                value("--cluster-dns=")?.parse().ok()?
            } else {
                Ipv4Addr::UNSPECIFIED
            },
            pod_cidr,
            service_cidr,
            name,
            iface,
        };
        let cidr_ok = |c: &str| parse_cidr(c).is_some_and(|(ip, p)| format!("{ip}/{p}") == c);
        let ok = crate::container::valid_name(&spec.name)
            && spec.name.len() <= 128
            && spec.hostname == crate::container::hostname(&spec.hostname)
            && !spec.label.is_empty()
            && spec.label.len() <= 64
            && spec
                .label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
            && valid_name(&spec.cluster)
            && valid_name(&spec.node)
            && token_ok(&spec.token)
            && crate::dot1x::iface_ok(&spec.iface)
            && !(spec.init && spec.peer.is_some())
            && (!server || (cidr_ok(&spec.pod_cidr) && cidr_ok(&spec.service_cidr)));
        (ok && spec.argv() == argv).then_some(spec)
    }
}

/// En token: bokstäver, siffror och _ . : -, högst 128 tecken.
pub fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

/// Körs kommandot `--privileged` (en Kubernetes-nod)?
pub fn is_privileged_run(argv: &[String]) -> bool {
    argv.get(1).is_some_and(|a| a == "run") && argv.iter().any(|a| a == BOOT_NAME)
}

/// Hur noden startas, eller `None` om något saknas (`validate` säger vad).
pub fn run_spec(t: &Topology, n: &Node, mark: Option<&str>) -> Option<RunSpec> {
    let k = of(n)?;
    let c = cluster(t, k.cluster_name());
    let v = c.version()?;
    let (iface, ip, _) = node_addr(t, n)?;
    let first = self::server(t, k.cluster_name());
    let join = match k.role {
        Role::Server => None,
        Role::Agent => Some(node_addr(t, first?)?.1),
    };
    let server = join.is_none();
    let several = servers(t, k.cluster_name()).count() > 1;
    let init = server && several && first.is_some_and(|f| f.id == n.id);
    let peer = if server && several && !init {
        Some(node_addr(t, first?)?.1)
    } else {
        None
    };
    Some(RunSpec {
        engine: n.container.engine,
        name: n.container_name().to_string(),
        hostname: crate::container::hostname(&n.name),
        label: crate::container::label_value(mark),
        cluster: k.cluster_name().to_string(),
        image: v.k3s,
        iface,
        nameserver: nameserver(n)?,
        ip,
        node: node_name(&n.name),
        token: c.token(),
        snapshotter: host_snapshotter(),
        join,
        init,
        peer,
        policy: server && c.has_policy(),
        storage: server && c.has_volume(),
        pod_cidr: if server {
            c.pod_cidr().to_string()
        } else {
            String::new()
        },
        service_cidr: if server {
            c.service_cidr().to_string()
        } else {
            String::new()
        },
        dns: if server {
            c.dns_ip()?
        } else {
            Ipv4Addr::UNSPECIFIED
        },
    })
}

// ---------------------------------------------------------------- Skript

/// Sparar avbilderna som en tar-fil i klustrets katalog. Kontrollerar kärnmoduler
/// och ledigt utrymme först. Argument: motor, katalog, behövt MB, avbilder...
pub const IMAGES_SCRIPT: &str = r#"# Inte `set -e`: felen hanteras där de uppstår.
e=$1; d=$2; need=$3; shift 3
had=""; [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ] && had=1
for m in overlay br_netfilter vxlan nf_conntrack xt_comment xt_multiport xt_mark xt_conntrack xt_MASQUERADE xt_addrtype xt_statistic xt_nfacct iptable_nat iptable_filter nft_compat; do modprobe -q "$m" 2>/dev/null; done
# Nyladdad br_netfilter skulle låta datorns brandvägg filtrera labbets egna
# bryggor: datorn får behålla sitt läge. Nodernas egna namnrymder påverkas inte.
if [ -z "$had" ]; then for f in iptables ip6tables arptables; do if [ -e "/proc/sys/net/bridge/bridge-nf-call-$f" ]; then echo 0 > "/proc/sys/net/bridge/bridge-nf-call-$f"; fi; done; fi
for m in br_netfilter vxlan; do
if [ ! -d "/sys/module/$m" ]; then echo "Kubernetes behöver kärnmodulen $m, som inte går att ladda." >&2; exit 1; fi
done
mkdir -p "$d" || exit 1
free=$(df -Pm "$d" | awk 'NR==2{print $4}')
if [ "${free:-0}" -lt "$need" ]; then echo "För lite ledigt på disken för Kubernetes: ${free} MB fritt, ${need} MB behövs." >&2; exit 1; fi
want=""
for i in "$@"; do id=$("$e" image inspect -f '{{.Id}}' "$i") || { echo "Avbilden $i saknas på datorn." >&2; exit 1; }; want="$want$i $id;"; done
[ -f "$d/lab.tar" ] && [ "$(cat "$d/stamp" 2>/dev/null)" = "$want" ] && exit 0
rm -f "$d/lab.tar.new" "$d/stamp"
case "$e" in podman) "$e" save -m -o "$d/lab.tar.new" "$@";; *) "$e" save -o "$d/lab.tar.new" "$@";; esac || exit 1
mv "$d/lab.tar.new" "$d/lab.tar" && printf '%s' "$want" > "$d/stamp"
"#;
pub const IMAGES_NAME: &str = "natlabb-k8s-avbilder";

/// Körs i servernoden (inbäddat i [`APPLY_SCRIPT`]).
/// Skriver manifestet och startar en process i servern som väntar in noderna
/// och kör `kubectl apply`. Argument: motor, containernamn, datakatalog,
/// antal noder, manifest.
pub const APPLY_SCRIPT: &str = r#"e=$1; c=$2; d=$3; want=$4
mkdir -p "$d" || exit 1
printf '%s' "$5" > "$d/natlabb-apps.json" || exit 1
"$e" exec -d "$c" sh -c 'K="kubectl --request-timeout=20s"
i=0; while [ $i -lt 200 ]; do n=$($K get nodes --no-headers 2>/dev/null | grep -cw Ready); [ "$n" -ge "$1" ] && break; sleep 3; i=$((i+1)); done
i=0; until $K apply --prune -l natlabb=kluster -f /var/lib/rancher/k3s/natlabb-apps.json > /var/lib/rancher/k3s/natlabb-apply.log 2>&1; do i=$((i+1)); [ $i -ge 400 ] && exit 1; sleep 3; done' natlabb-apply "$want"
"#;
pub const APPLY_NAME: &str = "natlabb-k8s-appar";

/// Som [`APPLY_SCRIPT`], när klustret har (eller har haft) Ingress, regler eller
/// volymer: `apply --prune` får då också ta bort de slagen. Volymernas
/// PersistentVolumeClaim tas aldrig bort här, så data försvinner inte.
pub const APPLY_MORE_SCRIPT: &str = r#"e=$1; c=$2; d=$3; want=$4
mkdir -p "$d" || exit 1
printf '%s' "$5" > "$d/natlabb-apps.json" || exit 1
"$e" exec -d "$c" sh -c 'K="kubectl --request-timeout=20s"
P=""; for k in core/v1/ConfigMap core/v1/Service core/v1/ServiceAccount apps/v1/Deployment apps/v1/DaemonSet networking.k8s.io/v1/Ingress networking.k8s.io/v1/NetworkPolicy rbac.authorization.k8s.io/v1/ClusterRole rbac.authorization.k8s.io/v1/ClusterRoleBinding; do P="$P --prune-allowlist=$k"; done
i=0; while [ $i -lt 200 ]; do n=$($K get nodes --no-headers 2>/dev/null | grep -cw Ready); [ "$n" -ge "$1" ] && break; sleep 3; i=$((i+1)); done
i=0; until $K apply --prune $P -l natlabb=kluster -f /var/lib/rancher/k3s/natlabb-apps.json > /var/lib/rancher/k3s/natlabb-apply.log 2>&1; do i=$((i+1)); [ $i -ge 400 ] && exit 1; sleep 3; done' natlabb-apply "$want"
"#;
pub const APPLY_MORE_NAME: &str = "natlabb-k8s-appar-mer";

/// Läser in tar-filen i en nod som redan kör (nya avbilder vid en ändring).
/// Argument: motor, containernamn.
pub const IMPORT_SCRIPT: &str = r#"i=0
until "$1" exec "$2" ctr -n k8s.io images import /var/lib/rancher/k3s/agent/images/lab.tar >/dev/null; do i=$((i+1)); [ $i -ge 10 ] && exit 1; sleep 3; done
"#;
pub const IMPORT_NAME: &str = "natlabb-k8s-las-in";

/// Glömmer borttagna eller ombyggda agenter, så att de får ansluta på nytt.
/// Argument: motor, serverns containernamn, nodnamn...
pub const FORGET_SCRIPT: &str = r#"e=$1; c=$2; shift 2
for n in "$@"; do "$e" exec "$c" kubectl --request-timeout=15s delete node "$n" --ignore-not-found --wait=false; done
true
"#;
pub const FORGET_NAME: &str = "natlabb-k8s-glom";

/// Tar bort en nods datakatalog. Argument: katalogen.
/// Med `ny` görs katalogen om tom: Podman skapar inte monteringens källa själv.
pub const CLEAN_SCRIPT: &str = r#"case "$1" in /var/lib/natlabb/k8s/noder/?*) rm -rf -- "$1"; [ "$2" != ny ] || mkdir -p -- "$1";; esac
"#;
pub const CLEAN_NAME: &str = "natlabb-k8s-stada";

fn script(body: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut a: Vec<String> = ["sh", "-c", body, name].map(String::from).to_vec();
    a.extend(args.iter().map(|s| s.to_string()));
    a
}

/// Avbilderna klustret behöver, utom k3s själv: pause, coredns och apparnas.
pub fn cluster_images(c: &Cluster) -> Vec<String> {
    let Some(v) = c.version() else {
        return Vec::new();
    };
    let mut out = vec![v.pause.to_string(), v.coredns.to_string()];
    if c.has_ingress() {
        out.push(v.traefik.to_string());
    }
    if c.has_volume() {
        out.push(v.local_path.to_string());
        out.push(v.busybox.to_string());
    }
    for a in &c.apps {
        if let Some(i) = full_image(&a.image)
            && !out.contains(&i)
        {
            out.push(i);
        }
    }
    out
}

/// Ungefärligt behov i MB för klustrets noder.
pub fn need_mb(t: &Topology, cluster: &str) -> u64 {
    members(t, cluster)
        .map(|n| match of(n).map(|k| k.role) {
            Some(Role::Server) => SERVER_MB,
            _ => AGENT_MB,
        })
        .sum()
}

pub fn images_argv(engine: Engine, cluster: &str, need: u64, images: &[String]) -> Vec<String> {
    let dir = image_dir(cluster);
    let need = need.to_string();
    let mut args = vec![engine.program(), dir.as_str(), need.as_str()];
    args.extend(images.iter().map(String::as_str));
    script(IMAGES_SCRIPT, IMAGES_NAME, &args)
}

pub fn apply_argv(engine: Engine, server: &str, nodes: usize, manifest: &str, more: bool) -> Vec<String> {
    let (body, name) = if more {
        (APPLY_MORE_SCRIPT, APPLY_MORE_NAME)
    } else {
        (APPLY_SCRIPT, APPLY_NAME)
    };
    script(
        body,
        name,
        &[
            engine.program(),
            server,
            &data_dir(server),
            &nodes.to_string(),
            manifest,
        ],
    )
}

pub fn import_argv(engine: Engine, name: &str) -> Vec<String> {
    script(IMPORT_SCRIPT, IMPORT_NAME, &[engine.program(), name])
}

pub fn forget_argv(engine: Engine, server: &str, nodes: &[String]) -> Vec<String> {
    let mut args = vec![engine.program(), server];
    args.extend(nodes.iter().map(String::as_str));
    script(FORGET_SCRIPT, FORGET_NAME, &args)
}

pub fn clean_argv(container: &str) -> Vec<String> {
    script(CLEAN_SCRIPT, CLEAN_NAME, &[&data_dir(container)])
}

/// Tom datakatalog för en ny nod.
pub fn fresh_argv(container: &str) -> Vec<String> {
    script(CLEAN_SCRIPT, CLEAN_NAME, &[&data_dir(container), "ny"])
}

/// Tidsgräns för de långsamma skripten.
pub fn timeout_secs(name: &str) -> Option<u64> {
    match name {
        IMAGES_NAME => Some(600),
        IMPORT_NAME => Some(300),
        FORGET_NAME => Some(90),
        _ => None,
    }
}

// ---------------------------------------------------------------- Manifest

/// Det Nätlabb bygger manifestet av. Sparas i en ConfigMap i manifestet, så att
/// [`manifest_ok`] kan bygga det på nytt och jämföra.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    failover: u32,
    apps: Vec<App>,
    /// Ingressens avbild; tom = ingen ingress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ingress: String,
}

/// Apparna med fulla avbildsnamn och valda portar, ogiltiga utelämnade.
fn resolved(c: &Cluster) -> Vec<App> {
    c.apps
        .iter()
        .enumerate()
        .filter(|(_, a)| app_ok(a))
        .filter_map(|(i, a)| {
            Some(App {
                image: full_image(&a.image)?,
                node_port: node_port(c, i).unwrap_or(0),
                path: match (a.host.is_empty(), a.path.is_empty()) {
                    (true, _) => String::new(),
                    (false, true) => "/".into(),
                    (false, false) => a.path.clone(),
                },
                allowed_from: match a.access {
                    Access::Apps => a
                        .allowed_from
                        .iter()
                        .filter(|f| c.apps.iter().any(|x| &x.name == *f))
                        .cloned()
                        .collect(),
                    _ => Vec::new(),
                },
                ..a.clone()
            })
        })
        .take(MAX_APPS)
        .collect()
}

pub fn app_ok(a: &App) -> bool {
    valid_name(&a.name)
        && a.name != INGRESS_NAME
        && a.name != "natlabb-apps"
        && a.name != "kubernetes"
        && full_image(&a.image).is_some()
        && a.replicas <= MAX_REPLICAS
        && a.port > 0
        && (a.node_port == 0 || NODE_PORTS.contains(&a.node_port))
        && (a.host.is_empty() || host_ok(&a.host))
        && (a.path.is_empty() || url_path_ok(&a.path))
        && a.allowed_from.len() <= MAX_APPS
        && a.allowed_from.iter().all(|f| valid_name(f))
        && a.volume
            .as_ref()
            .is_none_or(|v| (1..=MAX_VOLUME_MB).contains(&v.size_mb) && mount_path_ok(&v.path))
}

/// Ett värdnamn i Ingress: delar av små bokstäver, siffror och -, skilda med punkt.
pub fn host_ok(s: &str) -> bool {
    s.len() <= 100
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        // Bara siffror och punkter är en adress, och den tar Kubernetes inte.
        && s.chars().any(|c| c.is_ascii_lowercase())
}

/// En sökväg i en webbadress.
pub fn url_path_ok(s: &str) -> bool {
    s.len() <= 100
        && s.starts_with('/')
        && !s.contains("//")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        && !s.split('/').any(|p| p == "." || p == "..")
}

/// Sökvägen en volym monteras på: en egen katalog, inte containerns system.
pub fn mount_path_ok(s: &str) -> bool {
    url_path_ok(s)
        && s.len() > 1
        && !s.ends_with('/')
        && !["proc", "sys", "dev", "bin", "sbin", "lib", "lib64", "usr", "etc"].contains(&&s[1..])
        && !["/proc/", "/sys/", "/dev/"].iter().any(|p| s.starts_with(p))
}

/// Namnet på appens PersistentVolumeClaim. Storleken är med: den går inte att
/// ändra, så en ny storlek ger en ny volym.
pub fn claim_name(app: &str, v: &Volume) -> String {
    format!("data-{app}-{}m", v.size_mb)
}

fn render(spec: &Spec) -> String {
    let meta = |name: &str| json!({"name": name, "namespace": "default", "labels": {"natlabb": "kluster"}});
    // En ConfigMap finns alltid, så att `apply --prune` kan ta bort den sista appen.
    let mut items = vec![json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": meta("natlabb-apps"),
        "data": {"spec": serde_json::to_string(spec).unwrap_or_default()},
    })];
    let gone: Vec<Value> = ["node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"]
        .iter()
        .map(|k| {
            json!({"key": k, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": spec.failover})
        })
        .collect();
    for a in &spec.apps {
        let select = json!({"app": a.name});
        let at = items.len();
        items.push(json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": meta(&a.name),
            "spec": {
                "replicas": a.replicas,
                "selector": {"matchLabels": select},
                "template": {
                    "metadata": {"labels": select},
                    "spec": {
                        "automountServiceAccountToken": false,
                        "tolerations": gone,
                        "topologySpreadConstraints": [{
                            "maxSkew": 1,
                            "topologyKey": "kubernetes.io/hostname",
                            "whenUnsatisfiable": "ScheduleAnyway",
                            "labelSelector": {"matchLabels": select},
                        }],
                        "containers": [{
                            "name": a.name,
                            "image": a.image,
                            "imagePullPolicy": "Never",
                            "ports": [{"containerPort": a.port}],
                        }],
                    },
                },
            },
        }));
        if let Some(v) = &a.volume {
            let claim = claim_name(&a.name, v);
            let pod = &mut items[at]["spec"]["template"]["spec"];
            pod["containers"][0]["volumeMounts"] = json!([{"name": "data", "mountPath": v.path}]);
            pod["volumes"] = json!([{"name": "data", "persistentVolumeClaim": {"claimName": claim}}]);
            items.push(json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": meta(&claim),
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "local-path",
                    "resources": {"requests": {"storage": format!("{}Mi", v.size_mb)}},
                },
            }));
        }
        if a.access != Access::All {
            let mut from: Vec<Value> = a
                .allowed_from
                .iter()
                .map(|f| json!({"podSelector": {"matchLabels": {"app": f}}}))
                .collect();
            if !a.host.is_empty() {
                from.push(json!({"podSelector": {"matchLabels": {"app": INGRESS_NAME}}}));
            }
            // En tom `from` betyder alla: utan någon avsändare skrivs ingen regel.
            let rules = if from.is_empty() {
                json!([])
            } else {
                json!([{"from": from}])
            };
            items.push(json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": meta(&a.name),
                "spec": {"podSelector": {"matchLabels": select}, "policyTypes": ["Ingress"], "ingress": rules},
            }));
        }
        if !a.host.is_empty() {
            items.push(json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "Ingress",
                "metadata": meta(&a.name),
                "spec": {"rules": [{"host": a.host, "http": {"paths": [{
                    "path": a.path,
                    "pathType": "Prefix",
                    "backend": {"service": {"name": a.name, "port": {"number": a.port}}},
                }]}}]},
            }));
        }
        let mut port = json!({"port": a.port, "targetPort": a.port, "protocol": "TCP"});
        if a.expose == Expose::NodePort {
            port["nodePort"] = json!(a.node_port);
        }
        items.push(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(&a.name),
            "spec": {
                "type": if a.expose == Expose::NodePort { "NodePort" } else { "ClusterIP" },
                "selector": select,
                "ports": [port],
            },
        }));
    }
    if !spec.ingress.is_empty() {
        items.extend(ingress_items(&spec.ingress));
    }
    json!({"apiVersion": "v1", "kind": "List", "items": items}).to_string()
}

/// Traefik som tar emot port 80 på varje nod och följer Ingress-objekten i
/// `default`. Den ringer inte hem.
fn ingress_items(image: &str) -> Vec<Value> {
    let labels = json!({"natlabb": "kluster"});
    let meta = json!({"name": INGRESS_NAME, "namespace": "default", "labels": labels});
    let cluster_meta = json!({"name": INGRESS_NAME, "labels": labels});
    let read = |group: &str, resources: &[&str]| json!({"apiGroups": [group], "resources": resources, "verbs": ["get", "list", "watch"]});
    let select = json!({"app": INGRESS_NAME});
    vec![
        json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": cluster_meta,
            "rules": [
                read("", &["services", "secrets", "nodes"]),
                read("discovery.k8s.io", &["endpointslices"]),
                read("networking.k8s.io", &["ingresses", "ingressclasses"]),
            ],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": cluster_meta,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": INGRESS_NAME},
            "subjects": [{"kind": "ServiceAccount", "name": INGRESS_NAME, "namespace": "default"}],
        }),
        json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": meta,
            "spec": {
                "selector": {"matchLabels": select},
                "template": {
                    "metadata": {"labels": select},
                    "spec": {
                        "serviceAccountName": INGRESS_NAME,
                        "containers": [{
                            "name": "traefik",
                            "image": image,
                            "imagePullPolicy": "Never",
                            "args": [
                                "--entrypoints.web.address=:8000",
                                "--providers.kubernetesingress=true",
                                "--providers.kubernetesingress.namespaces=default",
                                "--global.checknewversion=false",
                                "--global.sendanonymoususage=false",
                            ],
                            "ports": [{"containerPort": 8000, "hostPort": 80}],
                        }],
                    },
                },
            },
        }),
    ]
}

/// Klustrets manifest.
pub fn manifest(c: &Cluster) -> String {
    render(&Spec {
        failover: c.failover(),
        apps: resolved(c),
        ingress: match c.version() {
            Some(v) if resolved(c).iter().any(|a| !a.host.is_empty()) => v.traefik.to_string(),
            _ => String::new(),
        },
    })
}

/// Är `m` ett manifest precis som [`manifest`] skriver det?
pub fn manifest_ok(m: &str) -> bool {
    let spec = (|| {
        let v: Value = serde_json::from_str(m).ok()?;
        let s = v.get("items")?.get(0)?.get("data")?.get("spec")?.as_str()?;
        serde_json::from_str::<Spec>(s).ok()
    })();
    spec.is_some_and(|s| {
        s.apps.len() <= MAX_APPS
            && s.apps.iter().all(|a| {
                app_ok(a)
                    && full_image(&a.image).as_deref() == Some(a.image.as_str())
                    && (a.expose == Expose::NodePort) == (a.node_port != 0)
                    && a.host.is_empty() == a.path.is_empty()
                    && (a.access == Access::Apps || a.allowed_from.is_empty())
            })
            && (s.ingress.is_empty() != s.apps.iter().any(|a| !a.host.is_empty()))
            && (s.ingress.is_empty() || VERSIONS.iter().any(|v| v.traefik == s.ingress))
            && render(&s) == m
    })
}

// ---------------------------------------------------------------- Läsning

/// Läsande `kubectl`-ord som får gå genom hjälpprocessen.
pub const READ_VERBS: &[&str] = &[
    "get",
    "describe",
    "logs",
    "version",
    "cluster-info",
    "top",
    "explain",
    "api-resources",
];

/// Ett argument till läsande `kubectl`: inga flaggor som byter server,
/// identitet eller läser filer.
pub fn read_arg_ok(a: &str) -> bool {
    const FLAGS: &[&str] = &[
        "-A",
        "--all-namespaces",
        "-n",
        "--namespace",
        "-o",
        "--output",
        "-l",
        "--selector",
        "--field-selector",
        "--sort-by",
        "--tail",
        "--show-labels",
        "--previous",
    ];
    if a.is_empty() || a.len() > 200 {
        return false;
    }
    if a.starts_with('-') {
        let name = a.split('=').next().unwrap_or(a);
        return FLAGS.contains(&name) && !a.contains("file") && a != "-ofile";
    }
    a.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_.,/=:-{}[]".contains(c))
}

/// `engine exec SERVER kubectl --request-timeout=20s VERB ARGS...`
pub fn kubectl_argv(engine: Engine, server: &str, args: &[String]) -> Vec<String> {
    let mut a: Vec<String> = [
        engine.program(),
        "exec",
        server,
        "kubectl",
        "--request-timeout=20s",
    ]
    .map(String::from)
    .to_vec();
    a.extend(args.iter().cloned());
    a
}

/// Argumenten efter `engine`: är det ett läsande `kubectl`?
pub fn read_kubectl_ok(args: &[&str]) -> bool {
    match args {
        ["exec", name, "kubectl", "--request-timeout=20s", verb, rest @ ..] => {
            crate::container::valid_name(name)
                && READ_VERBS.contains(verb)
                && rest.iter().all(|a| read_arg_ok(a))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- Prov

/// Ett riktigt försök från en apps podd till en annan apps tjänst.
pub fn probe_argv(engine: Engine, server: &str, from: &str, to: &str, port: u16) -> Vec<String> {
    kubectl_argv(
        engine,
        server,
        &[
            "exec",
            &format!("deploy/{from}"),
            "--",
            "wget",
            "-q",
            "-O",
            "/dev/null",
            "-T",
            "5",
            &format!("http://{to}:{port}/"),
        ]
        .map(String::from),
    )
}

/// Argumenten efter `engine`: är det precis [`probe_argv`]?
pub fn probe_ok(args: &[&str]) -> bool {
    match args {
        [
            "exec",
            name,
            "kubectl",
            "--request-timeout=20s",
            "exec",
            from,
            "--",
            "wget",
            "-q",
            "-O",
            "/dev/null",
            "-T",
            "5",
            url,
        ] => {
            crate::container::valid_name(name)
                && from.strip_prefix("deploy/").is_some_and(valid_name)
                && url
                    .strip_prefix("http://")
                    .and_then(|u| u.strip_suffix('/'))
                    .and_then(|u| u.split_once(':'))
                    .is_some_and(|(to, port)| {
                        valid_name(to) && port.parse::<u16>().is_ok_and(|p| p > 0 && p.to_string() == port)
                    })
        }
        _ => false,
    }
}

/// Får `from` nå `to` enligt ritningen?
pub fn allowed_by_design(c: &Cluster, from: &str, to: &str) -> Option<bool> {
    c.apps.iter().find(|a| a.name == from)?;
    let to = c.apps.iter().find(|a| a.name == to)?;
    Some(match to.access {
        Access::All => true,
        Access::Apps => to.allowed_from.iter().any(|f| f == from),
        Access::None => false,
    })
}

/// Vem som får nå appen, i klartext.
pub fn access_text(a: &App) -> String {
    let mut who = match a.access {
        Access::All => tr("Alla i klustret").to_string(),
        Access::Apps if !a.allowed_from.is_empty() => a.allowed_from.join(", "),
        _ => tr("Ingen app").to_string(),
    };
    if !a.host.is_empty() && a.access != Access::All {
        who = trf(format!("{who} och Ingressen"));
    }
    who
}

/// Resultatet av ett prov.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Probe {
    /// Gick försöket fram?
    pub reached: bool,
    /// Vad ritningen säger.
    pub allowed: bool,
    pub message: String,
}

/// Provar från appen `from` till appen `to`. Fel = provet gick inte att göra.
pub fn probe(
    t: &Topology,
    name: &str,
    from: &str,
    to: &str,
    run: &dyn Fn(Vec<String>) -> crate::exec::Output,
) -> Result<Probe, String> {
    let c = cluster(t, name);
    let allowed = allowed_by_design(&c, from, to).ok_or_else(|| {
        trf(format!(
            "Klustret `{name}` har inte både appen {from} och appen {to}."
        ))
    })?;
    let port = c.apps.iter().find(|a| a.name == to).map_or(80, |a| a.port);
    let mut last = String::new();
    for server in servers(t, name) {
        let o = run(probe_argv(
            server.container.engine,
            server.container_name(),
            from,
            to,
            port,
        ));
        let err = o.stderr.trim().to_string();
        // Ett HTTP-fel är också ett svar: trafiken kom fram.
        let reached = o.ok() || err.contains("server returned error");
        if !reached && err.contains("executable file not found") {
            return Err(trf(format!(
                "Avbilden för appen {from} har inget wget, så den kan inte prova."
            )));
        }
        if reached || err.contains("wget:") {
            let went = if reached {
                trf(format!("{from} nådde {to} på port {port}."))
            } else {
                trf(format!("{from} nådde inte {to} på port {port}."))
            };
            let rule = if allowed {
                tr("Ritningen tillåter det.")
            } else {
                tr("Ritningen nekar det.")
            };
            return Ok(Probe {
                reached,
                allowed,
                message: format!("{went} {rule}"),
            });
        }
        last = err.lines().last().unwrap_or_default().to_string();
    }
    Err(trf(format!("Provet gick inte att göra: {last}")))
}

// ---------------------------------------------------------------- Läsning av status

/// Läser klustrets noder, poddar, tjänster och varningar genom servern.
/// `run` kör ett kommando (genom hjälpprocessen eller direkt).
pub fn read_status(
    t: &Topology,
    name: &str,
    run: &dyn Fn(Vec<String>) -> crate::exec::Output,
) -> Result<Status, String> {
    let mut error = format!("Klustret `{name}` har ingen server.");
    // Svarar inte den första servern frågas nästa.
    'server: for server in servers(t, name) {
        let mut out = Vec::new();
        for args in status_args() {
            let o = run(kubectl_argv(
                server.container.engine,
                server.container_name(),
                &args,
            ));
            if !o.ok() {
                error = format!(
                    "Klustret `{name}` svarar inte än: {}",
                    o.stderr.trim().lines().last().unwrap_or_default()
                );
                continue 'server;
            }
            out.push(o.stdout);
        }
        let mut status = parse_status(&out[0], &out[1]);
        status.quorum = Quorum::of(t, name, &status);
        return Ok(status);
    }
    Err(error)
}

/// Status för ett eller alla kluster: (lyckades, meddelande, data).
pub fn report(
    t: &Topology,
    only: Option<&str>,
    run: &dyn Fn(Vec<String>) -> crate::exec::Output,
) -> (bool, String, Value) {
    let names: Vec<String> = cluster_names(t)
        .into_iter()
        .filter(|n| only.is_none_or(|o| o == n))
        .collect();
    if names.is_empty() {
        return (
            false,
            "Det finns inget sådant Kubernetes-kluster.".into(),
            Value::Null,
        );
    }
    let mut data = serde_json::Map::new();
    let mut errors = Vec::new();
    for n in names {
        match read_status(t, &n, run) {
            Ok(s) => {
                data.insert(n, serde_json::to_value(s).unwrap_or_default());
            }
            Err(e) => errors.push(e),
        }
    }
    if data.is_empty() {
        return (false, errors.join(" "), Value::Null);
    }
    (true, errors.join(" "), Value::Object(data))
}

/// [`probe`] som svar till CLI och AI. Utan klusternamn används standardklustret.
pub fn probe_report(
    t: &Topology,
    name: Option<&str>,
    from: &str,
    to: &str,
    run: &dyn Fn(Vec<String>) -> crate::exec::Output,
) -> (bool, String, Value) {
    match probe(t, name.unwrap_or(DEFAULT_CLUSTER), from, to, run) {
        Ok(p) => (
            true,
            p.message.clone(),
            serde_json::to_value(p).unwrap_or_default(),
        ),
        Err(e) => (false, e, Value::Null),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct NodeInfo {
    pub name: String,
    pub ready: bool,
    pub role: String,
    pub ip: String,
    /// Nodens del av poddnätet.
    pub pod_cidr: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PodInfo {
    pub namespace: String,
    pub name: String,
    pub app: String,
    pub node: String,
    pub ip: String,
    /// `Running`, `Pending` eller orsaken till att den inte kör.
    pub status: String,
    pub ready: bool,
    pub restarts: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ServiceInfo {
    pub namespace: String,
    pub name: String,
    pub cluster_ip: String,
    pub port: u64,
    pub node_port: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Status {
    pub nodes: Vec<NodeInfo>,
    pub pods: Vec<PodInfo>,
    pub services: Vec<ServiceInfo>,
    /// Varningar ur klustrets händelser, i klartext.
    pub problems: Vec<String>,
    pub quorum: Quorum,
}

/// Servrarna i etcd: hur många som är redo, och om de räcker.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Quorum {
    pub ready: usize,
    pub servers: usize,
    pub ok: bool,
}

impl Quorum {
    fn of(t: &Topology, name: &str, s: &Status) -> Quorum {
        let names: Vec<String> = servers(t, name).map(|n| node_name(&n.name)).collect();
        let ready = s
            .nodes
            .iter()
            .filter(|n| n.ready && names.contains(&n.name))
            .count();
        Quorum {
            ready,
            servers: names.len(),
            ok: !names.is_empty() && ready >= quorum(names.len()),
        }
    }

    pub fn text(&self) -> String {
        let line = trf(format!("Servrar redo: {} av {}.", self.ready, self.servers));
        let q = if self.ok {
            tr("Kvorum finns.")
        } else {
            tr("Kvorum saknas: klustret kan inte ändras.")
        };
        format!("{line} {q}")
    }
}

impl Status {
    /// Poddar som kör på en nod (`node_name`).
    pub fn pods_on(&self, node: &str) -> usize {
        self.pods
            .iter()
            .filter(|p| p.node == node && p.status == "Running")
            .count()
    }
}

/// Argumenten för de två läsningarna statusen byggs av.
pub fn status_args() -> [Vec<String>; 2] {
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
    [
        a(&["get", "nodes,pods,services", "-A", "-o", "json"]),
        a(&["get", "events", "-A", "-o", "json"]),
    ]
}

fn text<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(Value::as_str).unwrap_or_default()
}

/// En orsak från Kubernetes i klartext.
pub fn explain(reason: &str) -> &str {
    match reason {
        "ErrImageNeverPull" | "ImagePullBackOff" | "ErrImagePull" => "Avbilden finns inte i labbet",
        "CrashLoopBackOff" => "Programmet i podden avslutas gång på gång",
        "ContainerCreating" => "Podden skapas",
        "CreateContainerError" | "RunContainerError" => "Containern i podden kan inte startas",
        "FailedScheduling" => "Ingen nod kan ta emot podden",
        "NodeNotReady" => "Noden svarar inte",
        "FailedCreatePodSandBox" => "Poddens nätverk kan inte skapas",
        other => other,
    }
}

/// Tolkar `kubectl get nodes,pods,services -A -o json` och händelserna.
pub fn parse_status(objects: &str, events: &str) -> Status {
    let mut s = Status::default();
    let items = |t: &str| -> Vec<Value> {
        serde_json::from_str::<Value>(t)
            .ok()
            .and_then(|v| v.get("items")?.as_array().cloned())
            .unwrap_or_default()
    };
    for v in items(objects) {
        match text(&v, "/kind") {
            "Node" => {
                let conds = v.pointer("/status/conditions").and_then(Value::as_array);
                let ready = conds.is_some_and(|c| {
                    c.iter()
                        .any(|c| text(c, "/type") == "Ready" && text(c, "/status") == "True")
                });
                let server = v
                    .pointer("/metadata/labels/node-role.kubernetes.io~1control-plane")
                    .is_some();
                let ip = v
                    .pointer("/status/addresses")
                    .and_then(Value::as_array)
                    .and_then(|a| a.iter().find(|x| text(x, "/type") == "InternalIP"))
                    .map(|x| text(x, "/address").to_string())
                    .unwrap_or_default();
                s.nodes.push(NodeInfo {
                    name: text(&v, "/metadata/name").into(),
                    ready,
                    role: if server { "server" } else { "agent" }.into(),
                    ip,
                    pod_cidr: text(&v, "/spec/podCIDR").into(),
                });
            }
            "Pod" => {
                let cs = v
                    .pointer("/status/containerStatuses")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let waiting = cs
                    .iter()
                    .map(|c| text(c, "/state/waiting/reason"))
                    .find(|r| !r.is_empty())
                    .unwrap_or_default();
                let status = if v.pointer("/metadata/deletionTimestamp").is_some() {
                    "Tas bort".to_string()
                } else if !waiting.is_empty() {
                    explain(waiting).to_string()
                } else {
                    text(&v, "/status/phase").to_string()
                };
                s.pods.push(PodInfo {
                    namespace: text(&v, "/metadata/namespace").into(),
                    name: text(&v, "/metadata/name").into(),
                    app: text(&v, "/metadata/labels/app").into(),
                    node: text(&v, "/spec/nodeName").into(),
                    ip: text(&v, "/status/podIP").into(),
                    ready: !cs.is_empty()
                        && cs
                            .iter()
                            .all(|c| c.get("ready").and_then(Value::as_bool) == Some(true)),
                    restarts: cs
                        .iter()
                        .filter_map(|c| c.get("restartCount").and_then(Value::as_u64))
                        .sum(),
                    status,
                });
            }
            "Service" => s.services.push(ServiceInfo {
                namespace: text(&v, "/metadata/namespace").into(),
                name: text(&v, "/metadata/name").into(),
                cluster_ip: text(&v, "/spec/clusterIP").into(),
                port: v
                    .pointer("/spec/ports/0/port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                node_port: v
                    .pointer("/spec/ports/0/nodePort")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            }),
            _ => {}
        }
    }
    for e in items(events) {
        if text(&e, "/type") != "Warning" {
            continue;
        }
        let msg: String = text(&e, "/message").chars().take(160).collect();
        let line = format!(
            "{}: {} ({msg})",
            text(&e, "/involvedObject/name"),
            explain(text(&e, "/reason"))
        );
        if !s.problems.contains(&line) {
            s.problems.push(line);
        }
    }
    s.problems.reverse();
    s.problems.truncate(10);
    s
}

// ---------------------------------------------------------------- Kontroll

/// Ett problem: (fel eller varning, nod, text).
pub type Issue = (bool, Option<u32>, String);

fn overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let p = a.1.min(b.1);
    let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
    u32::from(a.0) & mask == u32::from(b.0) & mask
}

/// Går det en väg av kablar från `a` till `b`?
fn wired(t: &Topology, a: u32, b: u32) -> bool {
    let mut seen = vec![a];
    let mut queue = vec![a];
    while let Some(x) = queue.pop() {
        for l in t.links_of(x) {
            let y = l.other(x);
            if y == b {
                return true;
            }
            // Trafik går genom switchar, routrar och värdar, inte genom datorer.
            let forwards = t
                .node(y)
                .is_some_and(|n| !matches!(n.kind, NodeKind::Pc | NodeKind::Container | NodeKind::Vm));
            if forwards && !seen.contains(&y) {
                seen.push(y);
                queue.push(y);
            }
        }
    }
    false
}

/// Minnet som går att använda, i MB.
fn available_mb(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|kb| kb / 1024)
}

/// Allt som är fel med Kubernetes-klustren. `meminfo` är `/proc/meminfo`.
pub fn problems(t: &Topology, meminfo: &str) -> Vec<Issue> {
    let mut out: Vec<Issue> = Vec::new();
    let names = cluster_names(t);
    if names.is_empty() {
        return out;
    }
    let mut total = 0;
    let mut node_names: Vec<String> = Vec::new();
    for name in &names {
        let c = cluster(t, name);
        let nodes: Vec<&Node> = members(t, name).collect();
        total += need_mb(t, name);
        let first = nodes.first().map(|n| n.id);
        let mut error = |node: Option<u32>, m: String| out.push((true, node, m));
        if !valid_name(name) {
            error(
                first,
                format!(
                    "Klusternamnet `{name}` får bara ha små bokstäver, siffror och -, och börja med en bokstav."
                ),
            );
        }
        if c.version().is_none() {
            error(
                first,
                format!("Klustret `{name}` har en okänd version. Välj en ur listan."),
            );
        }
        if !token_ok(&c.token()) {
            error(
                first,
                format!("Klustret `{name}` har en token med otillåtna tecken."),
            );
        }
        let servers: Vec<&&Node> = nodes
            .iter()
            .filter(|n| of(n).is_some_and(|k| k.role == Role::Server))
            .collect();
        if servers.is_empty() {
            error(
                first,
                format!("Klustret `{name}` har ingen server. Sätt rollen server på en av noderna."),
            );
        }

        let lab: Vec<(Ipv4Addr, u8)> = t
            .links
            .iter()
            .flat_map(|l| [&l.a, &l.b])
            .flat_map(|e| e.iface.addrs.iter().filter_map(|a| parse_cidr(a)))
            .collect();
        let pod = parse_cidr(c.pod_cidr()).filter(|(_, p)| (8..=22).contains(p));
        let svc = parse_cidr(c.service_cidr()).filter(|(_, p)| (8..=24).contains(p));
        if pod.is_none() {
            error(
                first,
                format!(
                    "Poddnätet `{}` i klustret `{name}` ska vara ett nät som {DEFAULT_POD_CIDR} (prefix 8 till 22).",
                    c.pod_cidr()
                ),
            );
        }
        if svc.is_none() {
            error(
                first,
                format!(
                    "Tjänstenätet `{}` i klustret `{name}` ska vara ett nät som {DEFAULT_SERVICE_CIDR} (prefix 8 till 24).",
                    c.service_cidr()
                ),
            );
        }
        for (label, net) in [("Poddnätet", pod), ("Tjänstenätet", svc)] {
            if let Some(net) = net
                && lab.iter().any(|l| overlap(*l, net))
            {
                error(
                    first,
                    format!(
                        "{label} {}/{} krockar med ett nät i ritningen. Välj ett annat i klustrets inställningar.",
                        net.0, net.1
                    ),
                );
            }
        }
        if let (Some(p), Some(s)) = (pod, svc)
            && overlap(p, s)
        {
            error(
                first,
                format!("Poddnätet och tjänstenätet i klustret `{name}` överlappar."),
            );
        }
        let engine = nodes.first().map(|n| n.container.engine);
        let server = servers.first().map(|n| n.id);
        for n in &nodes {
            let id = Some(n.id);
            if Some(n.container.engine) != engine {
                error(
                    id,
                    format!("Noderna i klustret `{name}` måste använda samma motor (Docker eller Podman)."),
                );
            }
            let k = node_name(&n.name);
            if !valid_name(&k) || node_names.contains(&k) {
                error(
                    id,
                    format!(
                        "Enhetsnamnet `{}` ger inget eget nodnamn i Kubernetes. Byt namn.",
                        n.name
                    ),
                );
            }
            node_names.push(k);
            if node_addr(t, n).is_none() {
                error(
                    id,
                    format!(
                        "`{}` behöver en kabel och en fast IPv4-adress för att vara en Kubernetes-nod.",
                        n.name
                    ),
                );
            }
            if n.ns.gateway.trim().parse::<Ipv4Addr>().is_err() {
                error(
                    id,
                    format!("`{}` behöver en gateway: k3s kräver en standardrutt.", n.name),
                );
            }
            if let Some(s) = server
                && s != n.id
                && !wired(t, n.id, s)
            {
                error(
                    id,
                    format!(
                        "`{}` når inte servern i klustret `{name}`: det går ingen väg av kablar mellan dem.",
                        n.name
                    ),
                );
            }
            // Avbilderna och datan ligger på den här datorn.
            if crate::machines::used(t) && crate::machines::machine_of(t, n.id) != crate::machines::LOCAL {
                error(
                    id,
                    format!(
                        "Kubernetes-noder måste ligga på den här datorn, inte `{}` på en annan.",
                        n.name
                    ),
                );
            }
        }
        let server_count = servers.len();
        let server_id = servers.first().map(|n| n.id);
        let mut app_names: Vec<&str> = Vec::new();
        let mut ports: Vec<u16> = Vec::new();
        if c.apps.len() > MAX_APPS {
            error(first, format!("Högst {MAX_APPS} appar per kluster."));
        }
        for (i, a) in c.apps.iter().enumerate() {
            if !app_ok(a) || app_names.contains(&a.name.as_str()) {
                error(
                    first,
                    format!(
                        "Appen `{}` i klustret `{name}` är ogiltig: namnet (små bokstäver, siffror och -) ska vara unikt, avbilden giltig, repliker högst {MAX_REPLICAS}, porten 1 till 65535 och NodePort 30000 till 32767. Värdnamnet ska vara som web.lab, sökvägarna börja med / och volymen vara 1 till {MAX_VOLUME_MB} MB.",
                        a.name
                    ),
                );
            }
            app_names.push(&a.name);
            if let Some(p) = node_port(&c, i) {
                if ports.contains(&p) {
                    error(first, format!("Två appar i klustret `{name}` har NodePort {p}."));
                }
                ports.push(p);
            }
        }
        let mut routes: Vec<(&str, &str)> = Vec::new();
        for a in &c.apps {
            if !a.host.is_empty() {
                let path = if a.path.is_empty() { "/" } else { &a.path };
                if routes.contains(&(a.host.as_str(), path)) {
                    error(
                        first,
                        format!(
                            "Två appar i klustret `{name}` har värdnamnet {} och sökvägen {path}.",
                            a.host
                        ),
                    );
                }
                routes.push((&a.host, path));
            }
            if a.access == Access::Apps
                && let Some(bad) = a
                    .allowed_from
                    .iter()
                    .find(|f| !c.apps.iter().any(|x| &x.name == *f))
            {
                error(
                    first,
                    format!(
                        "Appen `{}` i klustret `{name}` släpper in appen `{bad}`, som inte finns.",
                        a.name
                    ),
                );
            }
        }
        for a in &c.apps {
            if a.access != Access::All && a.expose == Expose::NodePort {
                out.push((
                    false,
                    first,
                    format!(
                        "Appen `{}` begränsar vem som får nå den. Då går den inte säkert att nå på NodePort.",
                        a.name
                    ),
                ));
            }
            if a.volume.is_some() && a.replicas > 1 {
                out.push((
                    false,
                    first,
                    format!(
                        "Appen `{}` har en volym och flera repliker: alla hamnar på samma nod och delar filerna.",
                        a.name
                    ),
                ));
            }
        }
        if server_count == 2 || server_count == 4 || server_count > 5 {
            out.push((
                false,
                server_id,
                format!(
                    "Klustret `{name}` har {server_count} servrar. Använd 1, 3 eller 5: etcd behöver att mer än hälften svarar, här {} stycken, så ett udda antal tål lika många fel med en server mindre.",
                    quorum(server_count)
                ),
            ));
        }
        let mut error = |node: Option<u32>, m: String| out.push((true, node, m));
        if c.failover_seconds != 0 && !(10..=3600).contains(&c.failover_seconds) {
            error(
                first,
                format!("Tiden innan poddar flyttas i klustret `{name}` ska vara 10 till 3600 sekunder."),
            );
        }
        for n in &nodes {
            if n.ns.firewall || !n.ns.services.is_empty() {
                out.push((
                    false,
                    Some(n.id),
                    format!(
                        "Brandvägg och tjänster på `{}` kan krocka med Kubernetes egna regler.",
                        n.name
                    ),
                ));
            }
        }
    }
    if let Some(free) = available_mb(meminfo)
        && free < total
    {
        out.push((false, None, format!("Kubernetes-klustren behöver ungefär {total} MB minne, men bara {free} MB är ledigt. Bygget kan bli mycket långsamt.")));
    }
    out
}

#[path = "k8s_flow.rs"]
pub mod flow;

#[cfg(test)]
#[path = "k8s_tests.rs"]
mod tests;
