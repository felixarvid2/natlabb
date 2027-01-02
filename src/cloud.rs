//! Det som är gemensamt för molnmaskiner (Azure-VM:ar och AWS EC2-instanser):
//! tunneln (WireGuard med VXLAN inuti), skriptet som sätter upp den i
//! maskinen och den här datorns nycklar. Se `crate::azure` och `crate::aws`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::deps;
use crate::model::{NodeId, Topology};

/// WireGuard-port i molnmaskinen om inställningen `port` är 0.
pub const DEFAULT_PORT: u16 = 51820;
/// Gränssnittens namn inuti molnmaskinen.
pub const REMOTE_WG: &str = "wg-natlabb";
pub const REMOTE_VX: &str = "vx-natlabb";
/// MTU för VXLAN i tunneln: WireGuard (1420) minus VXLAN-huvudet (50).
pub const VX_MTU: u32 = 1370;

/// Adresserna inuti WireGuard-tunneln för en molnnod: `local`/`remote` i
/// ett eget /30-nät under 10.254.0.0/16, räknat från nodens id, plus VNI och port.
#[derive(Clone, Debug, PartialEq)]
pub struct Overlay {
    /// Den här datorns adress i tunneln, t.ex. `10.254.3.1`.
    pub local: String,
    /// Molnmaskinens adress i tunneln, t.ex. `10.254.3.2`.
    pub remote: String,
    /// Alltid 30.
    pub prefix: u8,
    /// VXLAN-id (VNI), 4200 + nodens id.
    pub vni: u32,
    /// UDP-port i molnmaskinen.
    pub port: u16,
    /// WireGuard-gränssnittets namn på den här datorn (`wg-<nodnamn>`, högst 15 tecken).
    pub local_wg: String,
}

/// Tredje talet i 10.254.k.x för noden.
pub(crate) fn overlay_k(node: NodeId) -> u32 {
    1 + node % 250
}

/// Overlay-adresser och namn för molnnoden `node` (Azure eller AWS).
pub fn overlay(t: &Topology, node: NodeId) -> Option<Overlay> {
    let n = t.node(node)?;
    let port = n.cloud()?.port;
    let k = overlay_k(node);
    let mut wg = String::from("wg-");
    for c in n.name.chars() {
        if wg.len() + c.len_utf8() > crate::model::MAX_IFNAME {
            break;
        }
        wg.push(c);
    }
    Some(Overlay {
        local: format!("10.254.{k}.1"),
        remote: format!("10.254.{k}.2"),
        prefix: 30,
        vni: 4200 + node,
        port: if port == 0 { DEFAULT_PORT } else { port },
        local_wg: wg,
    })
}

/// De sista raderna av en utskrift, för felmeddelanden.
pub(crate) fn tail_text(s: &str) -> String {
    let lines: Vec<&str> = s
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let from = lines.len().saturating_sub(8);
    let mut t = lines[from..].join("\n");
    if t.len() > 1200 {
        let mut cut = t.len() - 1200;
        while !t.is_char_boundary(cut) {
            cut += 1;
        }
        t = format!("…{}", &t[cut..]);
    }
    t
}

pub(crate) fn json_str(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        match cur.get(p) {
            Some(x) => cur = x,
            None => return String::new(),
        }
    }
    cur.as_str().unwrap_or("").to_string()
}

pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn wg_tool() -> Result<PathBuf> {
    deps::find_in_path("wg").context("Programmet wg saknas. Installera paketet wireguard-tools.")
}

/// Kör `wg <arg>` med `input` på stdin och returnerar stdout utan radbrytning.
fn wg_run(arg: &str, input: &str) -> Result<String> {
    let mut child = Command::new(wg_tool()?)
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Kunde inte starta wg")?;
    child.stdin.take().unwrap().write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "`wg {arg}` misslyckades: {}",
            tail_text(&String::from_utf8_lossy(&out.stderr))
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Mappen med den här datorns WireGuard-nycklar för ett moln
/// (`~/.local/share/natlabb/<moln>`, 0700).
pub(crate) fn cloud_key_dir(cloud: &str) -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("natlabb")
        .join(cloud)
}

/// Skapar nyckelparet i `path` om det inte finns (`wg genkey`/`wg pubkey`,
/// fil 0600, mappen 0700) och returnerar den publika nyckeln.
pub(crate) fn ensure_key(path: &Path) -> Result<String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .context("Kunde inte skapa nyckelmappen")?;
    }
    if !path.exists() {
        let key = wg_run("genkey", "")?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("Kunde inte skriva {}", path.display()))?;
        writeln!(f, "{key}")?;
    }
    let key = std::fs::read_to_string(path)?;
    wg_run("pubkey", key.trim())
}

/// Bara tecken som kan vara en adress (`192.168.1.50/24`, `fd00::1/64`).
fn safe_addr(a: &str) -> bool {
    !a.is_empty()
        && a.chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '/')
}

/// Bara tecken som kan vara en rutt (`192.168.2.0/24 via 192.168.1.1 dev x`).
fn safe_route(r: &str) -> bool {
    !r.is_empty()
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ./:_-".contains(c))
}

fn is_default_route(r: &str) -> bool {
    matches!(
        r.split_whitespace().next(),
        Some("default" | "0.0.0.0/0" | "::/0" | "0/0")
    )
}

/// Skriptet som körs som root i molnmaskinen (`az vm run-command` eller SSM). Det ska gå
/// att köra flera gånger (ersätter en äldre uppsättning) och fungera på
/// Ubuntu, Debian, RHEL/Alma/Rocky, Azure Linux och Amazon Linux 2023. Det skriver ut
/// `NATLABB_PUBKEY=<nyckel>` och `NATLABB_OK` när allt är klart.
pub fn remote_script(addrs: &[String], lab_routes: &[String], ov: &Overlay, local_pubkey: &str) -> String {
    let mut lab = String::new();
    for a in addrs.iter().map(|a| a.trim()).filter(|a| safe_addr(a)) {
        lab.push_str(&format!("ip addr add {a} dev {REMOTE_VX}\n"));
    }
    let mut routes = String::new();
    for r in lab_routes
        .iter()
        .map(|r| r.trim())
        .filter(|r| safe_route(r) && !is_default_route(r))
    {
        routes.push_str(&format!("ip route replace {r}\n"));
    }
    let pubkey: String = local_pubkey
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+/=".contains(*c))
        .collect();
    let tpl = r##"#!/bin/bash
# Nätlabb: sätter upp tunneln (WireGuard och VXLAN) i den här VM:en. Går att köra om.
set -e
export DEBIAN_FRONTEND=noninteractive
PORT=@PORT@

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get -y install "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y install "$@"
  elif command -v yum >/dev/null 2>&1; then
    yum -y install "$@"
  elif command -v tdnf >/dev/null 2>&1; then
    tdnf -y install "$@"
  else
    echo "NATLABB_ERROR=Hittade ingen pakethanterare (apt-get, dnf, yum eller tdnf)"
    exit 1
  fi
}

# 1. WireGuard-verktyg
if ! command -v wg >/dev/null 2>&1; then
  pkg_install wireguard-tools
fi

# 2. WireGuard i kärnan, annars wireguard-go i användarläge
if ! ip link add name natlabb-probe type wireguard 2>/dev/null; then
  modprobe wireguard 2>/dev/null || true
fi
# Provet ovan kan ha lyckats och lämnat kvar länken.
ip link del natlabb-probe 2>/dev/null || true
if ip link add name natlabb-probe type wireguard 2>/dev/null; then
  ip link del natlabb-probe
elif ! command -v wireguard-go >/dev/null 2>&1; then
  pkg_install wireguard-go || true
  if ! command -v wireguard-go >/dev/null 2>&1; then
    echo "NATLABB_ERROR=Kärnan saknar WireGuard och wireguard-go gick inte att installera"
    exit 1
  fi
fi

# 3. Egen nyckel (skapas bara en gång)
mkdir -p /etc/natlabb
chmod 700 /etc/natlabb
if [ ! -s /etc/natlabb/wg.key ]; then
  (umask 077; wg genkey > /etc/natlabb/wg.key)
fi
chmod 600 /etc/natlabb/wg.key

# 4. Skriptet som bygger tunneln, så att det kan köras igen efter omstart
cat > /etc/natlabb/tunnel.sh <<'NATLABB_TUNNEL'
#!/bin/bash
set -e
ip link del @VX@ 2>/dev/null || true
ip link del @WG@ 2>/dev/null || true
if ! ip link add name @WG@ type wireguard 2>/dev/null; then
  wireguard-go @WG@
fi
wg set @WG@ private-key /etc/natlabb/wg.key listen-port @PORT@ peer @PUBKEY@ allowed-ips @LOCAL@/32 persistent-keepalive 25
ip addr add @REMOTE@/@PREFIX@ dev @WG@
ip link set @WG@ mtu 1420 up
ip link add name @VX@ type vxlan id @VNI@ local @REMOTE@ remote @LOCAL@ dstport 4789 dev @WG@
ip link set @VX@ mtu @MTU@
@LAB@ip link set @VX@ up
@ROUTES@NATLABB_TUNNEL
chmod 755 /etc/natlabb/tunnel.sh

# 5. Brandväggen i VM:en, om den är på
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PORT"/udp || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$PORT"/udp || true
  firewall-cmd --reload || true
fi

# 6. Starta nu och vid varje omstart
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/natlabb-tunnel.service <<'NATLABB_UNIT'
[Unit]
Description=Natlabb-tunnel (WireGuard och VXLAN)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/etc/natlabb/tunnel.sh

[Install]
WantedBy=multi-user.target
NATLABB_UNIT
  systemctl daemon-reload
  systemctl enable natlabb-tunnel.service
  systemctl restart natlabb-tunnel.service
else
  /etc/natlabb/tunnel.sh
fi

echo "NATLABB_PUBKEY=$(wg pubkey < /etc/natlabb/wg.key)"
echo NATLABB_OK
"##;
    // Raderna i `@LAB@`/`@ROUTES@` ligger före sluttexten, så de får egen rad.
    tpl.replace("@LAB@", &lab)
        .replace("@ROUTES@", &routes)
        .replace("@PORT@", &ov.port.to_string())
        .replace("@WG@", REMOTE_WG)
        .replace("@VX@", REMOTE_VX)
        .replace("@PUBKEY@", &pubkey)
        .replace("@LOCAL@", &ov.local)
        .replace("@REMOTE@", &ov.remote)
        .replace("@PREFIX@", &ov.prefix.to_string())
        .replace("@VNI@", &ov.vni.to_string())
        .replace("@MTU@", &VX_MTU.to_string())
}

/// Skriptet som tar bort allt `remote_script` satte upp.
pub fn remove_script() -> String {
    format!(
        r##"#!/bin/bash
# Nätlabb: tar bort tunneln från den här VM:en.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now natlabb-tunnel.service 2>/dev/null || true
  rm -f /etc/systemd/system/natlabb-tunnel.service
  systemctl daemon-reload 2>/dev/null || true
fi
ip link del {REMOTE_VX} 2>/dev/null || true
ip link del {REMOTE_WG} 2>/dev/null || true
rm -rf /etc/natlabb
echo NATLABB_REMOVED
"##
    )
}

/// Det `connect` kom fram till.
#[derive(Clone, Debug, PartialEq)]
pub struct Connected {
    pub remote_pubkey: String,
    pub public_ip: String,
}

/// Tolkar skriptets utskrift: klart och vilken publik nyckel maskinen fick.
/// Nyckeln kommer utifrån och måste se ut som en WireGuard-nyckel.
pub(crate) fn remote_pubkey(out: &str) -> Result<String> {
    if !out.lines().any(|l| l.trim() == "NATLABB_OK") {
        bail!("Tunneln i VM:en blev inte klar: {}", tail_text(out));
    }
    out.lines()
        .find_map(|l| l.trim().strip_prefix("NATLABB_PUBKEY="))
        .map(|k| k.trim().to_string())
        .filter(|k| {
            (1..=64).contains(&k.len()) && k.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
        })
        .context("VM:en svarade utan någon publik nyckel")
}
