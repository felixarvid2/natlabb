//! Paketfångst: Wireshark direkt från ritningen och fångst till PCAP-fil.
//!
//! Wireshark körs som den vanliga användaren och läser från en namngiven
//! pipe (FIFO) i användarens runtime-mapp. `tcpdump` körs som root i rätt
//! namnrymd och skriver till pipen (`-U -w <fifo>`). Stängs Wireshark får
//! tcpdump SIGPIPE och avslutas; stoppas fångsten i Nätlabb dödas tcpdump.
//! Så behöver Wireshark inga extra rättigheter.
//!
//! Fångst till fil: tcpdump skriver PCAP och visar samtidigt paketen som
//! text i Fångst-fliken (`tcpdump -U -w - | tee FIL | tcpdump -r - -nl`).
//! Filen får användaren som ägare efteråt.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::Result;

use crate::model::{Endpoint, LinkId, MAX_IFNAME, NodeId, Topology};

/// Paketet som innehåller Wireshark.
pub const WIRESHARK_PACKAGE: &str = "wireshark";

/// Finns Wireshark (`wireshark` i PATH)?
pub fn wireshark_installed() -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("wireshark").is_file()))
}

/// Var på en kabel det fångas: namnrymd (`None` = värdens) och gränssnitt.
#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub ns: Option<String>,
    pub iface: String,
    /// Läsbar beskrivning, t.ex. "pc1 eth0 (mot br1)".
    pub label: String,
}

/// Fångstpunkten för änden på `node` av kabeln `link`, eller för kabeln som
/// helhet om `node` är `None` (då väljs en ände som säkert finns: en
/// L3-nods sida, annars switchporten).
pub fn point(t: &Topology, link: LinkId, node: Option<NodeId>) -> Option<Point> {
    let l = t.link(link)?;
    let end_point = |ep: &Endpoint, peer: &Endpoint| -> Option<Point> {
        let n = t.node(ep.node)?;
        let other = t.node(peer.node)?;
        // VM-, kort- och Azure-sidan har inget eget gränssnitt: enheten ligger hos motparten.
        let (pl, host) = match t.placement(ep, peer) {
            Some(p) => (p, n),
            None => (t.placement(peer, ep)?, other),
        };
        let label = if host.id == n.id {
            format!("{} {} (mot {})", n.name, pl.ifname, other.name)
        } else {
            format!("{} {} (hos {})", n.name, pl.ifname, other.name)
        };
        Some(Point {
            ns: pl.ns,
            iface: pl.ifname,
            label,
        })
    };
    match node {
        Some(id) => {
            let (ep, peer) = l.ends_for(id)?;
            end_point(ep, peer)
        }
        None => {
            let ends = [(&l.a, &l.b), (&l.b, &l.a)];
            let l3 = ends.iter().find(|(ep, peer)| {
                t.node(ep.node)
                    .is_some_and(|n| n.netns().is_some() && !n.kind.is_single_iface())
                    && t.placement(ep, peer).is_some()
            });
            l3.or_else(|| ends.iter().find(|(ep, peer)| t.placement(ep, peer).is_some()))
                .and_then(|(ep, peer)| end_point(ep, peer))
        }
    }
}

/// Veth-änden under `node`s MACsec-port: "kabeln", där allt är krypterat.
pub fn cable_point(t: &Topology, link: LinkId, node: NodeId) -> Option<Point> {
    let l = t.link(link)?;
    let end = crate::macsec::ends(t, l).into_iter().find(|e| e.node == node)?;
    let name = &t.node(node)?.name;
    Some(Point {
        label: format!("kabeln vid {name} {} (krypterad)", end.dev),
        ns: end.ns,
        iface: end.under,
    })
}

/// Fångstpunkt för ett gränssnitt på en nod (t.ex. ett VLAN-subgränssnitt `eth0.10`).
pub fn iface_point(t: &Topology, node: NodeId, iface: &str) -> Option<Point> {
    let n = t.node(node)?;
    if iface.is_empty() || iface.len() > MAX_IFNAME || iface.contains(['/', ' ']) {
        return None;
    }
    let ns = if n.kind.is_single_iface() {
        t.node_ns(node)
    } else {
        n.netns().map(String::from)
    };
    Some(Point {
        ns,
        iface: iface.to_string(),
        label: format!("{} {}", n.name, iface),
    })
}

/// Ord som får förekomma i ett fångstfilter (BPF).
const FILTER_WORDS: &[&str] = &[
    "and",
    "or",
    "not",
    "host",
    "net",
    "port",
    "portrange",
    "src",
    "dst",
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "arp",
    "rarp",
    "ip",
    "ip6",
    "ether",
    "vlan",
    "proto",
    "broadcast",
    "multicast",
    "gateway",
    "mask",
    "less",
    "greater",
    "len",
    "igmp",
    "stp",
    "sctp",
    "mpls",
    "tcp-syn",
    "tcp-ack",
    "tcp-fin",
    "tcp-rst",
    "tcp-push",
    "tcp-urg",
    "type",
    "subtype",
    "mgt",
    "ctl",
    "data",
    "ndp",
];

/// Kontrollerar ett fångstfilter (BPF, t.ex. `icmp or arp`, `port 67 or port 68`)
/// utan root: bara tillåtna tecken och ord. Tomt = allt.
pub fn check_capture_filter(filter: &str) -> Result<(), String> {
    let f = filter.trim();
    if f.len() > 200 {
        return Err("Filtret är för långt (högst 200 tecken).".into());
    }
    if let Some(c) = f
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || " .:/()!&|<>=-".contains(*c)))
    {
        return Err(format!(
            "Tecknet \"{c}\" får inte vara med i ett fångstfilter. Använd t.ex. \"icmp or arp\"."
        ));
    }
    for tok in f
        .split(|c: char| c.is_whitespace() || "()!&|<>=".contains(c))
        .filter(|t| !t.is_empty())
    {
        let word = tok.to_ascii_lowercase();
        // Ord av bara bokstäver måste vara kända; adresser och siffror får vara vad som helst tillåtet.
        let only_letters = word.chars().all(|c| c.is_ascii_alphabetic() || c == '-');
        if only_letters && !FILTER_WORDS.contains(&word.as_str()) {
            return Err(format!(
                "Okänt ord i filtret: \"{tok}\". Exempel som fungerar: icmp, arp, tcp port 80, host 10.0.0.1."
            ));
        }
    }
    Ok(())
}

static FIFO_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Mappen för fångstpipar: `$XDG_RUNTIME_DIR/natlabb`, annars `/tmp/natlabb-<uid>`.
fn fifo_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d).join("natlabb"),
        // SAFETY: getuid har inga förutsättningar.
        None => PathBuf::from(format!("/tmp/natlabb-{}", unsafe { libc::getuid() })),
    }
}

/// Sökväg till en ny FIFO för en fångst (i `$XDG_RUNTIME_DIR/natlabb`, 0700).
pub fn fifo_path(tag: &str) -> PathBuf {
    let dir = fifo_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let tag: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let n = FIFO_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{tag}-{}-{n}.pcap", std::process::id()))
}

/// Skapar FIFO:n (tar bort en gammal först).
pub fn make_fifo(path: &Path) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `c` är en giltig NUL-terminerad sökväg.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
        return Err(anyhow::anyhow!(
            "Kunde inte skapa pipen {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// argv (som användaren) som startar Wireshark mot FIFO:n och börjar läsa
/// direkt, med fönstertitel och ett visningsfilter (tomt = inget).
pub fn wireshark_argv(fifo: &Path, title: &str, display_filter: &str) -> Vec<String> {
    let mut v = vec![
        "wireshark".to_string(),
        "-k".into(),
        "-i".into(),
        fifo.display().to_string(),
        "-o".into(),
        format!("gui.window_title:{title}"),
    ];
    if !display_filter.trim().is_empty() {
        v.push("-Y".into());
        v.push(display_filter.trim().to_string());
    }
    v
}

fn filter_words(filter: &str) -> Vec<String> {
    shell_words::split(filter).unwrap_or_else(|_| filter.split_whitespace().map(String::from).collect())
}

/// argv (som root) som fångar på `p` med `filter` och skriver till FIFO:n.
pub fn tcpdump_fifo_argv(p: &Point, filter: &str, fifo: &Path) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Some(ns) = &p.ns {
        v.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    v.extend(["tcpdump", "-U", "-n", "-i"].map(String::from));
    v.push(p.iface.clone());
    v.push("-w".into());
    v.push(fifo.display().to_string());
    v.extend(filter_words(filter));
    v
}

/// Skriptet för fångst till fil. Allt som användaren skrivit kommer in som
/// positionsparametrar, aldrig som en del av skripttexten:
/// `$1` namnrymd (tom = värdens), `$2` gränssnitt, `$3` fil, `$4` ägare (tom = ingen),
/// resten är filterord.
const PCAP_SCRIPT: &str = r#"ns=$1; ifc=$2; out=$3; own=$4; shift 4
: > "$out"
if [ -n "$own" ]; then trap 'chown "$own" "$out"' EXIT; chown "$own" "$out"; fi
trap 'exit 0' TERM INT HUP
if [ -n "$ns" ]; then ip netns exec "$ns" tcpdump -U -n -i "$ifc" -w - "$@"; else tcpdump -U -n -i "$ifc" -w - "$@"; fi | tee "$out" | tcpdump -n -l -r -"#;

/// argv (som root) som fångar på `p` till PCAP-filen `file` och samtidigt
/// skriver paketen som text på stdout. `owner` får filen efteråt.
pub fn tcpdump_pcap_argv(p: &Point, filter: &str, file: &Path, owner: Option<u32>) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", PCAP_SCRIPT, "natlabb-capture"]
        .map(String::from)
        .to_vec();
    v.push(p.ns.clone().unwrap_or_default());
    v.push(p.iface.clone());
    v.push(file.display().to_string());
    v.push(owner.map(|u| u.to_string()).unwrap_or_default());
    v.extend(filter_words(filter));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab() -> (Topology, LinkId, LinkId, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let sw = t.add_node(NodeKind::Switch, [1.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [2.0, 0.0]);
        let l1 = t.add_link(pc, sw);
        let l2 = t.add_link(sw, vm);
        (t, l1, l2, pc, sw, vm)
    }

    #[test]
    fn points_on_cables() {
        let (t, l1, l2, pc, sw, vm) = lab();
        let p = point(&t, l1, Some(pc)).unwrap();
        assert_eq!((p.ns.as_deref(), p.iface.as_str()), (Some("pc1"), "eth0"));
        assert!(p.label.contains("pc1") && p.label.contains("mot br1"));
        let p = point(&t, l1, Some(sw)).unwrap();
        assert_eq!(p.ns, None);
        assert_eq!(p.iface, "v-pc1");
        // Hela kabeln: L3-sidan väljs.
        assert_eq!(point(&t, l1, None).unwrap().ns.as_deref(), Some("pc1"));
        // VM-änden finns hos switchen: TAP-enheten i värdens namnrymd.
        let p = point(&t, l2, Some(vm)).unwrap();
        assert_eq!((p.ns, p.iface.as_str()), (None, "tap-vm1"));
        assert!(p.label.contains("hos br1"));
        assert!(point(&t, l2, Some(pc)).is_none());
    }

    #[test]
    fn iface_points() {
        let (t, _, _, pc, sw, _) = lab();
        let p = iface_point(&t, pc, "eth0.10").unwrap();
        assert_eq!((p.ns.as_deref(), p.iface.as_str()), (Some("pc1"), "eth0.10"));
        assert_eq!(iface_point(&t, sw, "br1").unwrap().ns, None);
        assert!(iface_point(&t, pc, "a b").is_none());
        assert!(iface_point(&t, pc, "").is_none());
    }

    #[test]
    fn filters() {
        for ok in [
            "",
            "icmp",
            "icmp or arp",
            "port 67 or port 68",
            "tcp port 80 and host 10.0.0.1",
            "not (arp or ip6)",
            "ether host aa:bb:cc:dd:ee:ff",
            "vlan 10",
            "net 10.0.0.0/24",
        ] {
            assert!(check_capture_filter(ok).is_ok(), "{ok}");
        }
        for bad in [
            "icmp; rm -rf /",
            "$(id)",
            "`id`",
            "host \"x\"",
            "'a'",
            "hej",
            "icmp or fisk",
        ] {
            assert!(check_capture_filter(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn argv_shapes() {
        let p = Point {
            ns: Some("pc1".into()),
            iface: "eth0".into(),
            label: String::new(),
        };
        let f = Path::new("/run/user/1/natlabb/x.pcap");
        assert_eq!(
            tcpdump_fifo_argv(&p, "icmp or arp", f),
            [
                "ip",
                "netns",
                "exec",
                "pc1",
                "tcpdump",
                "-U",
                "-n",
                "-i",
                "eth0",
                "-w",
                "/run/user/1/natlabb/x.pcap",
                "icmp",
                "or",
                "arp"
            ]
        );
        let root = Point {
            ns: None,
            iface: "v-pc1".into(),
            label: String::new(),
        };
        assert_eq!(tcpdump_fifo_argv(&root, "", f)[0], "tcpdump");
        let w = wireshark_argv(f, "pc1 eth0", "dhcp");
        assert_eq!(w[..3], ["wireshark", "-k", "-i"]);
        assert_eq!(w[w.len() - 2..], ["-Y", "dhcp"]);
        assert!(!wireshark_argv(f, "t", "").contains(&"-Y".to_string()));
        // Användartext hamnar bara som positionsparametrar.
        let a = tcpdump_pcap_argv(&p, "icmp", Path::new("/tmp/a b.pcap"), Some(1000));
        assert_eq!(&a[..2], ["sh", "-c"]);
        assert_eq!(a[3], "natlabb-capture");
        assert_eq!(a[4..], ["pc1", "eth0", "/tmp/a b.pcap", "1000", "icmp"]);
        assert!(!a[2].contains("pc1") && !a[2].contains("a b"));
    }

    #[test]
    fn fifo_lifecycle() {
        let p = fifo_path("pc1 eth0");
        assert!(p.to_string_lossy().contains("pc1_eth0"));
        make_fifo(&p).unwrap();
        make_fifo(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dm = std::fs::metadata(p.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dm & 0o777, 0o700);
        let _ = std::fs::remove_file(&p);
    }
}
