//! Kontroll av programmen Nätlabb använder, med paketnamn så att det som
//! saknas kan installeras med en knapp.

use std::path::PathBuf;

/// Ett program som Nätlabb anropar.
#[derive(Clone, Debug)]
pub struct Tool {
    /// Kommandot, t.ex. `ovs-vsctl`.
    pub cmd: &'static str,
    /// Debian-/Ubuntupaketet som innehåller det.
    pub package: &'static str,
    /// Vad det behövs till, på svenska.
    pub why: &'static str,
    /// Behövs det för grundfunktionerna (namnrymder, kablar, bryggor)?
    pub required: bool,
}

const fn tool(cmd: &'static str, package: &'static str, why: &'static str, required: bool) -> Tool {
    Tool { cmd, package, why, required }
}

static TOOLS: [Tool; 11] = [
    tool("ip", "iproute2", "skapar namnrymder, kablar (veth), bryggor och VXLAN", true),
    tool("sysctl", "procps", "slår på och av vidarebefordran och IPv6 i namnrymderna", true),
    tool("curl", "curl", "laddar ner färdiga VM-avbilder och kontrollerar uppdateringar", true),
    tool("ovs-vsctl", "openvswitch-switch", "behövs för switchar av typen Open vSwitch (VLAN-portar och tunnlar)", false),
    tool("tcpdump", "tcpdump", "fångar trafik på en kabel", false),
    tool("nft", "nftables", "brandväggsregler i routrar och datorer", false),
    tool("pkexec", "pkexec", "ber om lösenord när programmet behöver root-rättigheter", false),
    tool("qemu-system-x86_64", "qemu-system-x86", "startar virtuella maskiner", false),
    tool("qemu-img", "qemu-utils", "skapar varje VM:s egen disk ovanpå den nedladdade avbilden", false),
    tool("cloud-localds", "cloud-image-utils", "skriver inloggning och adresser till VM:en (cloud-init)", false),
    tool("traceroute", "traceroute", "visar vägen paket tar genom nätet", false),
];

/// Alla program, de nödvändiga först.
pub fn tools() -> &'static [Tool] {
    &TOOLS
}

/// Katalogerna där administrationsprogram ligger även om användarens `PATH` saknar dem.
const EXTRA_DIRS: [&str; 2] = ["/usr/sbin", "/sbin"];

/// Var kommandot ligger: i `PATH`, annars i `/usr/sbin` eller `/sbin`.
pub fn find_in_path(cmd: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::env::split_paths(&path).chain(EXTRA_DIRS.iter().map(PathBuf::from));
    for d in dirs {
        let p = d.join(cmd);
        if p.is_file() && is_executable(&p) {
            return Some(p);
        }
    }
    None
}

fn is_executable(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

/// Program som inte finns i `PATH` (eller i `/usr/sbin`, `/sbin`).
pub fn missing() -> Vec<&'static Tool> {
    tools().iter().filter(|t| find_in_path(t.cmd).is_none()).collect()
}

/// Kommandot (som root) som installerar paketen: `apt-get install -y ...`.
pub fn install_argv(packages: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y"]
        .map(String::from)
        .to_vec();
    v.extend(packages.iter().map(|p| p.to_string()));
    v
}

/// Finns `/dev/kvm`, så att VM:ar går snabbt?
pub fn has_kvm() -> bool {
    std::path::Path::new("/dev/kvm").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodvandiga_forst() {
        let t = tools();
        let n = t.iter().take_while(|x| x.required).count();
        assert_eq!(n, 3);
        assert!(t[n..].iter().all(|x| !x.required));
        assert!(t.iter().any(|x| x.cmd == "qemu-img" && x.package == "qemu-utils"));
    }

    #[test]
    fn hittar_sh_men_inte_trams() {
        assert!(find_in_path("sh").is_some());
        assert!(find_in_path("finns-inte-alls-xyz").is_none());
        assert!(!missing().iter().any(|t| t.cmd == "sh"));
    }

    #[test]
    fn installationskommando() {
        let v = install_argv(&["curl", "nftables"]);
        assert_eq!(&v[v.len() - 5..], ["apt-get", "install", "-y", "curl", "nftables"]);
        assert_eq!(v[0], "env");
    }
}
