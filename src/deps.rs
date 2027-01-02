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
    /// Finns inte som vanligt paket i Debian/Ubuntu (`package` är tomt): visa
    /// en egen installationsknapp i stället, t.ex. `azure::install_argv`.
    pub manual: bool,
}

const fn tool(cmd: &'static str, package: &'static str, why: &'static str, required: bool) -> Tool {
    Tool {
        cmd,
        package,
        why,
        required,
        manual: false,
    }
}

static TOOLS: [Tool; 79] = [
    tool(
        "ip",
        "iproute2",
        "skapar namnrymder, kablar (veth), bryggor och VXLAN",
        true,
    ),
    tool(
        "sysctl",
        "procps",
        "slår på och av vidarebefordran och IPv6 i namnrymderna",
        true,
    ),
    tool(
        "curl",
        "curl",
        "laddar ner färdiga VM-avbilder och kontrollerar uppdateringar",
        true,
    ),
    tool(
        "ovs-vsctl",
        "openvswitch-switch",
        "behövs för switchar av typen Open vSwitch (VLAN-portar och tunnlar)",
        false,
    ),
    tool(
        "ovs-ofctl",
        "openvswitch-switch",
        "skriver port security-regler som flöden i Open vSwitch",
        false,
    ),
    tool("tcpdump", "tcpdump", "fångar trafik på en kabel", false),
    tool(
        "nc",
        "netcat-openbsd",
        "prövar ett uppdrags portmål i det byggda nätet",
        false,
    ),
    tool(
        "dig",
        "bind9-dnsutils",
        "prövar ett uppdrags namnmål i det byggda nätet",
        false,
    ),
    tool(
        "iperf3",
        "iperf3",
        "hastighetstestet mellan två enheter (version 3.12 eller nyare)",
        false,
    ),
    tool(
        "nft",
        "nftables",
        "brandväggsregler i routrar och datorer, och spärrar på switchar (RSTP, DHCP snooping m.m.)",
        false,
    ),
    tool(
        "conntrack",
        "conntrack",
        "läser de aktiva förbindelserna i Linux-routerns liveinfo",
        false,
    ),
    tool(
        "dmesg",
        "util-linux",
        "läser de loggade brandväggspaketen i liveinfon",
        false,
    ),
    tool(
        "setsid",
        "util-linux",
        "kopplar loss port security-vakten från bygget",
        false,
    ),
    tool(
        "pkexec",
        "pkexec",
        "ber om lösenord när programmet behöver root-rättigheter",
        false,
    ),
    tool(
        "qemu-system-x86_64",
        "qemu-system-x86",
        "startar virtuella maskiner",
        false,
    ),
    tool(
        "qemu-img",
        "qemu-utils",
        "skapar varje VM:s egen disk ovanpå den nedladdade avbilden",
        false,
    ),
    tool(
        "unzip",
        "unzip",
        "packar upp den nedladdade MikroTik-avbilden",
        false,
    ),
    tool(
        "bzip2",
        "bzip2",
        "packar upp den nedladdade OPNsense-avbilden",
        false,
    ),
    tool(
        "cloud-localds",
        "cloud-image-utils",
        "skriver inloggning och adresser till VM:en (cloud-init)",
        false,
    ),
    tool(
        "traceroute",
        "traceroute",
        "visar vägen paket tar genom nätet",
        false,
    ),
    tool(
        "dnsmasq",
        "dnsmasq-base",
        "behövs för DHCP-servrar, DHCP-relä och DNS-servern med dnsmasq i labben",
        false,
    ),
    tool(
        "named",
        "bind9",
        "kör DNS-server-tjänster med Bind9 i labben",
        false,
    ),
    tool(
        "dhclient",
        "isc-dhcp-client",
        "DHCP-klient i datorerna (krävs för DHCPv6 och där /run är noexec)",
        false,
    ),
    tool(
        "kea-dhcp6",
        "kea-dhcp6-server",
        "delar ut IPv6-prefix (DHCPv6-PD) på leverantörsroutern",
        false,
    ),
    tool("wireshark", "wireshark", "Wireshark för paketfångst", false),
    tool(
        "ethtool",
        "ethtool",
        "behövs för DHCP med Open vSwitch utan kärnmodul",
        false,
    ),
    tool(
        "wg",
        "wireguard-tools",
        "behövs för VPN-gatewayns WireGuard-tunnel (nycklar och tunnel) och Azure-tunnlar",
        false,
    ),
    tool(
        "openvpn",
        "openvpn",
        "kör VPN-gatewayns OpenVPN-tunnel med delad nyckel",
        false,
    ),
    tool(
        "swanctl",
        "strongswan-swanctl",
        "läser in och visar VPN-gatewayns IPsec-tunnlar (strongSwan, IKEv2)",
        false,
    ),
    tool(
        "charon",
        "strongswan-charon",
        "kör VPN-gatewayns IPsec-tunnlar (strongSwan, IKEv2)",
        false,
    ),
    tool("snmpd", "snmpd", "kör SNMP-agenterna i labben", false),
    tool(
        "prometheus",
        "prometheus",
        "samlar labbets mätvärden (Prometheus)",
        false,
    ),
    tool(
        "snmpget",
        "snmp",
        "frågar SNMP-agenterna för övervakningen",
        false,
    ),
    tool(
        "rsyslogd",
        "rsyslog",
        "kör loggservern och loggsändarna (syslog) i labben",
        false,
    ),
    tool(
        "chronyd",
        "chrony",
        "kör tidsservern och tidssynken (NTP) i labben",
        false,
    ),
    tool(
        "zebra",
        "frr",
        "dynamisk routing (OSPF, BGP, RIP, PIM) på labbets routrar, med FRR",
        false,
    ),
    tool(
        "stayrtr",
        "stayrtr",
        "kör RPKI-server-tjänsten (StayRTR) i labben",
        false,
    ),
    tool(
        "bgpd_rpki.so",
        "frr-rpki-rtrlib",
        "ursprungskontroll av BGP-rutter med RPKI i FRR",
        false,
    ),
    tool(
        "pathd",
        "frr",
        "egna vägar (SR-policyer) med Segment Routing, i FRR",
        false,
    ),
    tool(
        "pppd",
        "ppp",
        "PPPoE-uppringningen (och sessionerna hos leverantören)",
        false,
    ),
    tool("pppoe-server", "pppoe", "PPPoE-leverantören i labbet", false),
    tool("tayga", "tayga", "NAT64 på labbets routrar", false),
    tool("iw", "iw", "det trådlösa nätet (accesspunkter)", false),
    tool(
        "lldpd",
        "lldpd",
        "grannupptäckt med LLDP på labbets enheter",
        false,
    ),
    tool(
        "keepalived",
        "keepalived",
        "redundant gateway (VRRP) på labbets routrar",
        false,
    ),
    tool(
        "nginx",
        "nginx",
        "kör webbserver-tjänster med Nginx i labben",
        false,
    ),
    tool(
        "ngx_http_modsecurity_module.so",
        "libnginx-mod-http-modsecurity",
        "webbrandväggen (ModSecurity i Nginx)",
        false,
    ),
    tool(
        "REQUEST-901-INITIALIZATION.conf",
        "modsecurity-crs",
        "webbrandväggens regler",
        false,
    ),
    tool(
        "dnsdist",
        "dnsdist",
        "krypterad DNS (DoT och DoH) från labbets datorer",
        false,
    ),
    tool(
        "apache2",
        "apache2",
        "kör webbserver-tjänster med Apache i labben",
        false,
    ),
    tool(
        "haproxy",
        "haproxy",
        "kör lastbalanserar-tjänster med HAProxy i labben",
        false,
    ),
    tool(
        "psql",
        "postgresql",
        "frågar databasserver-tjänster med PostgreSQL och kontrollerar dem",
        false,
    ),
    tool(
        "postconf",
        "postfix",
        "kör e-postserver-tjänsten (Postfix, SMTP) i labben",
        false,
    ),
    tool(
        "dovecot",
        "dovecot-imapd",
        "kör e-postserverns IMAP (Dovecot) i labben",
        false,
    ),
    tool(
        "slapd",
        "slapd",
        "kör katalogserver-tjänsten (OpenLDAP) i labben",
        false,
    ),
    tool(
        "ldapsearch",
        "ldap-utils",
        "loggar in och söker i katalogservern",
        false,
    ),
    tool(
        "smbd",
        "samba",
        "kör filserver-tjänsten med Samba (SMB) i labben",
        false,
    ),
    tool(
        "samba-tool",
        "samba-ad-dc",
        "kör domänkontrollanten (Active Directory) i labben",
        false,
    ),
    tool(
        "winbindd",
        "winbind libnss-winbind",
        "låter en Samba-filserver gå med i domänen",
        false,
    ),
    tool(
        "kinit",
        "krb5-user",
        "loggar in i domänen från labbets datorer",
        false,
    ),
    tool(
        "smbclient",
        "smbclient",
        "hämtar och lämnar filer på en Samba-server",
        false,
    ),
    tool(
        "ganesha.nfsd",
        "nfs-ganesha nfs-ganesha-vfs",
        "kör filserver-tjänsten med NFS i labben",
        false,
    ),
    tool(
        "freeradius",
        "freeradius",
        "kör RADIUS-server-tjänsten (FreeRADIUS) i labben",
        false,
    ),
    tool(
        "asterisk",
        "asterisk asterisk-core-sounds-en-gsm",
        "kör telefonväxeln i labben",
        false,
    ),
    tool("baresip", "baresip", "kör IP-telefonerna i labben", false),
    tool(
        "mosquitto",
        "mosquitto",
        "kör MQTT-mäklaren för IoT-labbar",
        false,
    ),
    tool(
        "openssl",
        "openssl",
        "gör certifikat för RADIUS, IPsec, RESTCONF och gNMI",
        false,
    ),
    tool(
        "hostapd",
        "hostapd",
        "kontrollerar 802.1X-inloggningen på switchportar",
        false,
    ),
    tool(
        "wpa_supplicant",
        "wpasupplicant",
        "loggar in datorer med 802.1X och förhandlar MACsec-nycklar",
        false,
    ),
    tool(
        "squid",
        "squid",
        "kör proxyserver-tjänster med Squid i labben",
        false,
    ),
    tool(
        "tinyproxy",
        "tinyproxy",
        "kör proxyserver-tjänster med Tinyproxy i labben",
        false,
    ),
    tool(
        "suricata",
        "suricata",
        "kör IDS/IPS-tjänster med Suricata i labben",
        false,
    ),
    tool("snort", "snort", "kör IDS/IPS-tjänster med Snort i labben", false),
    tool(
        "docker",
        "docker.io",
        "kör containrar (Docker) som enheter i labbet",
        false,
    ),
    tool(
        "podman",
        "podman",
        "kör containrar (Podman) som enheter i labbet",
        false,
    ),
    tool(
        "ssh",
        "openssh-client",
        "når de andra datorerna i ett labb som ligger på flera (de behöver openssh-server)",
        false,
    ),
    // Listas bara som saknad när kärnan saknar WireGuard; se `missing`.
    tool(
        "wireguard-go",
        "wireguard-go",
        "WireGuard i användarläge för Azure-tunnlar när kärnan saknar WireGuard",
        false,
    ),
    Tool {
        cmd: "aws",
        package: "",
        why: "kopplar EC2-instanser i AWS till nätet (AWS CLI, installeras enligt Amazons anvisning)",
        required: false,
        manual: true,
    },
    Tool {
        cmd: "az",
        package: "",
        why: "loggar in i Azure och kopplar Azure-VM:ar till nätet (installeras med Microsofts eget skript)",
        required: false,
        manual: true,
    },
];

/// Har kärnan WireGuard (inbyggt, laddat eller som modul som går att ladda)?
pub fn kernel_has_wireguard() -> bool {
    std::path::Path::new("/sys/module/wireguard").exists()
        || std::process::Command::new("modinfo")
            .arg("wireguard")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// Alla program, de nödvändiga först.
pub fn tools() -> &'static [Tool] {
    &TOOLS
}

/// Katalogerna där administrationsprogram ligger även om användarens `PATH` saknar dem.
const EXTRA_DIRS: [&str; 7] = [
    "/usr/sbin",
    "/sbin",
    // strongSwans `charon` ligger utanför PATH (se `crate::ipsec::CHARON_PATHS`).
    "/usr/lib/ipsec",
    "/usr/libexec/ipsec",
    "/usr/lib/strongswan",
    // FRR:s demoner (se `crate::frr::PROGRAM_DIRS`).
    "/usr/lib/frr",
    "/usr/libexec/frr",
];

/// Var kommandot ligger: i `PATH`, annars i `/usr/sbin`, `/sbin` eller strongSwans
/// eller FRR:s programkatalog.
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
    let kernel_wg = kernel_has_wireguard();
    // Ett av containerprogrammen räcker: erbjud inte att installera båda.
    let engine = crate::model::Engine::ALL
        .iter()
        .any(|e| find_in_path(e.program()).is_some());
    tools()
        .iter()
        .filter(|t| find_in_path(t.cmd).is_none())
        // FRR:s RPKI-modul är en fil i FRR:s modulkatalog, inget program.
        .filter(|t| t.cmd != crate::rpki::MODULE || !crate::rpki::module_installed())
        // Webbrandväggens modul och regler är filer, inga program.
        .filter(|t| !(t.cmd.starts_with("ngx_http_") && std::path::Path::new(crate::waf::MODULE).is_file()))
        .filter(|t| {
            !(t.cmd.starts_with("REQUEST-901") && std::path::Path::new(crate::waf::RULES_DIR).is_dir())
        })
        // wireguard-go behövs bara om kärnan saknar WireGuard.
        .filter(|t| t.cmd != "wireguard-go" || !kernel_wg)
        .filter(|t| !engine || crate::model::Engine::from_program(t.cmd).is_none())
        .collect()
}

/// Hur program installeras på datorn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packages {
    /// `apt-get`: Nätlabb kan installera det som saknas och uppdatera sig självt.
    Apt,
    /// `lpkg`, pakethanteraren i <https://github.com/felixarvid2/LFS>. Den bygger
    /// ur recept, så användaren kör den själv.
    Lpkg,
    /// Något annat: användaren installerar själv.
    Other,
}

impl Packages {
    /// Söker en gång: gränssnittet frågar varje bildruta.
    pub fn detect() -> Self {
        static FOUND: std::sync::OnceLock<Packages> = std::sync::OnceLock::new();
        *FOUND.get_or_init(|| Self::pick(|p| find_in_path(p).is_some()))
    }

    fn pick(has: impl Fn(&str) -> bool) -> Self {
        // lpkg först: apt kan finnas i ett LFS-system, men äger inte programmen där.
        if has("lpkg") {
            Packages::Lpkg
        } else if has("apt-get") {
            Packages::Apt
        } else {
            Packages::Other
        }
    }

    /// Så installerar användaren `names` själv, när Nätlabb inte kan göra det.
    pub fn install_help(self, names: &[String]) -> String {
        let names = names.join(", ");
        match self {
            Packages::Apt => format!("Installera med apt: {names}."),
            Packages::Lpkg => format!(
                "Det här behövs: {names} (namnen är Debians). Finns det ett recept installerar du det \
                 med `sudo lpkg install NAMN`. Bygg annars programmet efter BLFS eller ur källkoden."
            ),
            Packages::Other => format!(
                "Nätlabb kan bara installera program med apt, som inte finns här. Installera det här med \
                 datorns egen pakethanterare: {names} (namnen är Debians)."
            ),
        }
    }

    /// Så uppdaterar användaren Nätlabb själv. `None` när Nätlabb kan göra det.
    pub fn update_help(self) -> Option<&'static str> {
        match self {
            Packages::Apt => None,
            Packages::Lpkg => Some(
                "Nätlabb är installerat med lpkg. Hämta nya recept med `git pull` i \
                 /usr/src/ai-native-lfs och kör `sudo lpkg upgrade natlabb`.",
            ),
            Packages::Other => Some("Uppdatera Nätlabb på samma sätt som du installerade det."),
        }
    }
}

/// Kommandot (som root) som installerar paketen: `apt-get install -y ...`.
pub fn install_argv(packages: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = [
        "env",
        "DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "install",
        "-y",
    ]
    .map(String::from)
    .to_vec();
    // stayrtr rekommenderar rpki-client, som med en tidtagare hämtar data från
    // internet. RPKI-servern i labbet använder bara ritningens ROA:er.
    if packages.contains(&"stayrtr") {
        v.push("--no-install-recommends".into());
    }
    // Program utan vanligt paket (az) har tomt paketnamn och hoppas över.
    v.extend(packages.iter().filter(|p| !p.is_empty()).map(|p| p.to_string()));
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
    fn packages_without_apt() {
        let pick = |have: &[&str]| Packages::pick(|p| have.contains(&p));
        assert_eq!(pick(&["apt-get"]), Packages::Apt);
        assert_eq!(pick(&["apt-get", "lpkg"]), Packages::Lpkg);
        assert_eq!(pick(&["dnf"]), Packages::Other);
        assert!(Packages::Apt.update_help().is_none());
        let names = ["qemu-utils".to_string(), "frr".to_string()];
        for p in [Packages::Lpkg, Packages::Other] {
            assert!(p.install_help(&names).contains("qemu-utils, frr"));
            assert!(p.update_help().is_some());
        }
        assert!(Packages::Lpkg.install_help(&names).contains("sudo lpkg install"));
    }

    #[test]
    fn nodvandiga_forst() {
        let t = tools();
        let n = t.iter().take_while(|x| x.required).count();
        assert_eq!(n, 3);
        assert!(t[n..].iter().all(|x| !x.required));
        assert!(t.iter().any(|x| x.cmd == "qemu-img" && x.package == "qemu-utils"));
        assert!(
            t.iter()
                .any(|x| x.cmd == "wg" && x.package == "wireguard-tools" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "openvpn" && x.package == "openvpn" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "swanctl" && x.package == "strongswan-swanctl" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "charon" && x.package == "strongswan-charon" && !x.manual)
        );
        let az = t.iter().find(|x| x.cmd == "az").unwrap();
        assert!(az.manual && az.package.is_empty() && !az.required);
        assert!(
            t.iter()
                .any(|x| x.cmd == "nginx" && x.package == "nginx" && !x.manual)
        );
        assert!(t.iter().any(|x| x.cmd == "apache2" && x.package == "apache2"));
        assert!(
            t.iter()
                .any(|x| x.cmd == "haproxy" && x.package == "haproxy" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "psql" && x.package == "postgresql" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "squid" && x.package == "squid" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "tinyproxy" && x.package == "tinyproxy" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "suricata" && x.package == "suricata" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "snort" && x.package == "snort" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "conntrack" && x.package == "conntrack" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "nft" && x.package == "nftables" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "ovs-ofctl" && x.package == "openvswitch-switch" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "dmesg" && x.package == "util-linux" && !x.manual)
        );
        assert!(
            t.iter()
                .any(|x| x.cmd == "setsid" && x.package == "util-linux" && !x.manual)
        );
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
        assert_eq!(
            &v[v.len() - 5..],
            ["apt-get", "install", "-y", "curl", "nftables"]
        );
        assert_eq!(v[0], "env");
        assert_eq!(install_argv(&["curl", ""]).last().unwrap(), "curl");
        assert!(!v.contains(&"--no-install-recommends".to_string()));
        let v = install_argv(&["stayrtr"]);
        assert!(v.contains(&"--no-install-recommends".to_string()));
        assert_eq!(crate::allow::check(&v), Ok(()));
    }
}
