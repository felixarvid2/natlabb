//! Azure via kommandoraden `az`.
//!
//! Användaren loggar in med `az login --use-device-code`, ser sina VM:ar
//! (`az vm list -d`) och kopplar en av dem till nätet i ritningen. Kopplingen
//! är en WireGuard-tunnel mellan den här datorn och Azure-VM:ens publika
//! adress, med en VXLAN-tunnel inuti. VXLAN-enheten på den här sidan hamnar
//! där en VM:s TAP skulle ha hamnat (i switchens brygga eller i en dators
//! namnrymd), så Azure-VM:en sitter i samma lager 2-nät som resten av labben
//! och kan pinga, ARP:a och få en labbadress (`AzureConfig::addrs`).
//!
//! Azure-sidan sätts upp utan SSH med `az vm run-command invoke`, som kör
//! `remote_script` som root inuti VM:en. Skriptet installerar WireGuard om det
//! behövs, skapar en egen nyckel, sätter upp `wg-natlabb` och `vx-natlabb`
//! med en systemd-tjänst (så att tunneln kommer tillbaka efter omstart) och
//! skriver ut sin publika nyckel som en rad `NATLABB_PUBKEY=<nyckel>`.
//! UDP-porten öppnas i VM:ens nätverkssäkerhetsgrupp med `az vm open-port`.
//! Ingenting av detta kostar pengar i Azure.
//!
//! Den här datorn är alltid den som ringer upp (WireGuard med
//! `persistent-keepalive`), så det fungerar bakom NAT, på ett hemnät och när
//! Nätlabb själv kör i en VM.
//!
//! Allt här körs som den vanliga användaren, aldrig som root: az sparar
//! inloggningen i `~/.azure`. Det som kräver root (WireGuard- och
//! VXLAN-enheterna på den här datorn) byggs av `plan.rs` som vanligt.
//!
//! För tester: miljövariabeln `NATLABB_AZ` pekar ut ett annat program än `az`
//! (se `tests/fake-az`), så hela flödet går att köra utan Azure-konto.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::deps;
use crate::model::{AzureConfig, NodeId, NodeKind, Topology};

/// WireGuard-port i Azure-VM:en om `AzureConfig::port` är 0.
pub const DEFAULT_PORT: u16 = 51820;
/// Gränssnittens namn inuti Azure-VM:en.
pub const REMOTE_WG: &str = "wg-natlabb";
pub const REMOTE_VX: &str = "vx-natlabb";
/// Miljövariabel som ersätter `az` (tester).
pub const AZ_ENV: &str = "NATLABB_AZ";
/// MTU för VXLAN i tunneln: WireGuard (1420) minus VXLAN-huvudet (50).
pub const VX_MTU: u32 = 1370;

/// Inloggat konto och vald prenumeration (`az account show`).
#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub user: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub tenant_id: String,
}

/// En prenumeration (`az account list`).
#[derive(Clone, Debug, PartialEq)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

/// En VM i Azure (`az vm list -d`).
#[derive(Clone, Debug, PartialEq)]
pub struct AzVm {
    pub name: String,
    pub resource_group: String,
    pub location: String,
    pub size: String,
    /// `Linux` eller `Windows`. Bara Linux kan kopplas in.
    pub os_type: String,
    /// T.ex. `VM running`, `VM deallocated`.
    pub power_state: String,
    /// Tom om VM:en saknar publik adress.
    pub public_ip: String,
    pub private_ip: String,
}

impl AzVm {
    pub fn running(&self) -> bool {
        self.power_state.ends_with("running")
    }

    pub fn is_linux(&self) -> bool {
        self.os_type.eq_ignore_ascii_case("linux")
    }

    /// Varför VM:en inte kan kopplas in just nu, i klartext, eller `None`.
    pub fn problem(&self) -> Option<String> {
        if !self.is_linux() {
            return Some("Bara Linux-VM:ar kan kopplas in.".into());
        }
        if !self.running() {
            return Some("VM:en är avstängd. Starta den först.".into());
        }
        if self.public_ip.trim().is_empty() {
            return Some(format!(
                "VM:en saknar publik IP-adress. Ge den en i Azure-portalen (Nätverk → Publik IP) eller med \
                 `az network public-ip create -g {rg} -n {vm}-ip --sku Standard --allocation-method Static` \
                 och sedan `az network nic ip-config update -g {rg} --nic-name <nätverkskortet> -n ipconfig1 --public-ip-address {vm}-ip`.",
                rg = self.resource_group,
                vm = self.name
            ));
        }
        None
    }
}

/// Adresserna inuti WireGuard-tunneln för en Azure-nod: `local`/`remote` i
/// ett eget /30-nät under 10.254.0.0/16, räknat från nodens id, plus VNI och port.
#[derive(Clone, Debug, PartialEq)]
pub struct Overlay {
    /// Den här datorns adress i tunneln, t.ex. `10.254.3.1`.
    pub local: String,
    /// Azure-VM:ens adress i tunneln, t.ex. `10.254.3.2`.
    pub remote: String,
    /// Alltid 30.
    pub prefix: u8,
    /// VXLAN-id (VNI), 4200 + nodens id.
    pub vni: u32,
    /// UDP-port i Azure-VM:en.
    pub port: u16,
    /// WireGuard-gränssnittets namn på den här datorn (`wg-<nodnamn>`, högst 15 tecken).
    pub local_wg: String,
}

/// Tredje talet i 10.254.k.x för noden.
fn overlay_k(node: NodeId) -> u32 {
    1 + node % 250
}

/// Overlay-adresser och namn för Azure-noden `node`.
pub fn overlay(t: &Topology, node: NodeId) -> Option<Overlay> {
    let n = t.node(node)?;
    if n.kind != NodeKind::Azure {
        return None;
    }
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
        port: if n.azure.port == 0 {
            DEFAULT_PORT
        } else {
            n.azure.port
        },
        local_wg: wg,
    })
}

/// Programmet som körs som az (`$NATLABB_AZ` eller `az`).
pub fn az_cmd() -> PathBuf {
    match std::env::var_os(AZ_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("az"),
    }
}

/// Finns az?
pub fn installed() -> bool {
    let c = az_cmd();
    if c.components().count() > 1 {
        c.is_file()
    } else {
        deps::find_in_path(&c.to_string_lossy()).is_some()
    }
}

/// Kommando (körs som root) som installerar az från Microsofts paketförråd.
pub fn install_argv() -> Vec<String> {
    ["sh", "-c", "curl -sL https://aka.ms/InstallAzureCLIDeb | bash"]
        .map(String::from)
        .to_vec()
}

/// Kort förklaring, på svenska, av hur man installerar az för hand.
pub fn install_help() -> &'static str {
    "Azure CLI (az) finns inte i Debians och Ubuntus egna paketförråd. Installera det med Microsofts \
     eget kommando: `curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash` (Debian och Ubuntu). \
     Andra system: https://learn.microsoft.com/cli/azure/install-azure-cli-linux"
}

/// De sista raderna av en utskrift, för felmeddelanden.
fn tail_text(s: &str) -> String {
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

/// Kör az och returnerar stdout. Fel på svenska med slutet av az:s felutskrift.
fn run_az(args: &[&str]) -> Result<String> {
    let out = Command::new(az_cmd())
        .args(args)
        .env("AZURE_CORE_NO_COLOR", "true")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!("Programmet az hittades inte. {}", install_help())
            } else {
                anyhow::anyhow!("Kunde inte starta az: {e}")
            }
        })?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let what = args
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        let detail = if err.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout).to_string()
        } else {
            err.to_string()
        };
        bail!("`az {what}` misslyckades: {}", tail_text(&detail));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn json_str(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        match cur.get(p) {
            Some(x) => cur = x,
            None => return String::new(),
        }
    }
    cur.as_str().unwrap_or("").to_string()
}

fn parse_account(json: &str) -> Result<Account> {
    let v: Value = serde_json::from_str(json).context("Kunde inte tolka svaret från az")?;
    Ok(Account {
        user: json_str(&v, &["user", "name"]),
        subscription_id: json_str(&v, &["id"]),
        subscription_name: json_str(&v, &["name"]),
        tenant_id: json_str(&v, &["tenantId"]),
    })
}

fn parse_subscriptions(json: &str) -> Result<Vec<Subscription>> {
    let v: Value = serde_json::from_str(json).context("Kunde inte tolka svaret från az")?;
    Ok(v.as_array()
        .map(|a| {
            a.iter()
                .map(|s| Subscription {
                    id: json_str(s, &["id"]),
                    name: json_str(s, &["name"]),
                    is_default: s.get("isDefault").and_then(Value::as_bool).unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Första adressen i en kommaseparerad lista (`az vm list -d` ger t.ex. `"1.2.3.4,5.6.7.8"`).
fn first_ip(s: &str) -> String {
    s.split(',')
        .map(str::trim)
        .find(|x| !x.is_empty())
        .unwrap_or("")
        .to_string()
}

fn parse_vm(v: &Value) -> AzVm {
    AzVm {
        name: json_str(v, &["name"]),
        resource_group: json_str(v, &["resourceGroup"]),
        location: json_str(v, &["location"]),
        size: json_str(v, &["hardwareProfile", "vmSize"]),
        os_type: json_str(v, &["storageProfile", "osDisk", "osType"]),
        power_state: json_str(v, &["powerState"]),
        public_ip: first_ip(&json_str(v, &["publicIps"])),
        private_ip: first_ip(&json_str(v, &["privateIps"])),
    }
}

fn parse_vms(json: &str) -> Result<Vec<AzVm>> {
    let v: Value = serde_json::from_str(json).context("Kunde inte tolka VM-listan från az")?;
    Ok(v.as_array()
        .map(|a| a.iter().map(parse_vm).collect())
        .unwrap_or_default())
}

/// Inloggat konto, eller `None` om ingen är inloggad.
pub fn account() -> Result<Option<Account>> {
    let out = match Command::new(az_cmd())
        .args(["account", "show", "-o", "json", "--only-show-errors"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("Programmet az hittades inte. {}", install_help())
        }
        Err(e) => bail!("Kunde inte starta az: {e}"),
    };
    // "Please run 'az login' to setup account." och andra fel: ingen är inloggad.
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(parse_account(&String::from_utf8_lossy(&out.stdout))?))
}

/// Vad en pågående inloggning visar just nu.
#[derive(Clone, Debug, PartialEq)]
pub enum LoginState {
    /// az har startat men inte visat koden än.
    Starting,
    /// Användaren ska öppna `url` och skriva `code`.
    Code {
        url: String,
        code: String,
    },
    /// Klart.
    Done(Account),
    Failed(String),
}

/// Plockar adress och kod ur raden som `az login --use-device-code` skriver:
/// "To sign in, use a web browser to open the page https://microsoft.com/devicelogin
/// and enter the code ABCD1234 to authenticate."
fn parse_device_code(line: &str) -> Option<(String, String)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let url = toks.iter().find(|t| t.starts_with("https://"))?;
    let url = url.trim_end_matches(['.', ',', ')']).to_string();
    let i = toks.iter().position(|t| t.eq_ignore_ascii_case("code"))?;
    let code = toks
        .get(i + 1)?
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_string();
    if code.is_empty() { None } else { Some((url, code)) }
}

/// En pågående `az login --use-device-code` (i en egen tråd).
pub struct LoginJob {
    state: Arc<Mutex<LoginState>>,
    pid: Arc<AtomicI32>,
    cancelled: Arc<AtomicBool>,
}

impl LoginJob {
    /// Startar inloggningen.
    pub fn start() -> Result<LoginJob> {
        let mut child = Command::new(az_cmd())
            .args(["login", "--use-device-code", "-o", "json"])
            .env("AZURE_CORE_NO_COLOR", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    anyhow::anyhow!("Programmet az hittades inte. {}", install_help())
                } else {
                    anyhow::anyhow!("Kunde inte starta az: {e}")
                }
            })?;
        let state = Arc::new(Mutex::new(LoginState::Starting));
        let pid = Arc::new(AtomicI32::new(child.id() as i32));
        let cancelled = Arc::new(AtomicBool::new(false));
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (st, canc) = (state.clone(), cancelled.clone());
        std::thread::spawn(move || {
            let out_h = std::thread::spawn(move || {
                let mut s = String::new();
                if let Some(mut o) = stdout {
                    let _ = o.read_to_string(&mut s);
                }
                s
            });
            let mut err_lines: Vec<String> = Vec::new();
            if let Some(e) = stderr {
                for line in BufReader::new(e).lines().map_while(|l| l.ok()) {
                    if let Some((url, code)) = parse_device_code(&line) {
                        *st.lock().unwrap() = LoginState::Code { url, code };
                    }
                    err_lines.push(line);
                }
            }
            let _ = out_h.join();
            let status = child.wait();
            let fin = if canc.load(Ordering::SeqCst) {
                LoginState::Failed("Inloggningen avbröts.".into())
            } else if status.is_ok_and(|s| s.success()) {
                match account() {
                    Ok(Some(a)) => LoginState::Done(a),
                    Ok(None) => {
                        LoginState::Failed("Inloggningen gick igenom men inget konto hittades.".into())
                    }
                    Err(e) => LoginState::Failed(e.to_string()),
                }
            } else {
                LoginState::Failed(format!(
                    "Inloggningen misslyckades: {}",
                    tail_text(&err_lines.join("\n"))
                ))
            };
            *st.lock().unwrap() = fin;
        });
        Ok(LoginJob {
            state,
            pid,
            cancelled,
        })
    }

    /// Läget just nu (blockerar inte).
    pub fn state(&self) -> LoginState {
        self.state.lock().unwrap().clone()
    }

    /// Avbryter (dödar az).
    pub fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let pid = self.pid.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: skickar bara en signal till az-processen vi startade.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }
}

pub fn logout() -> Result<()> {
    run_az(&["logout", "--only-show-errors"]).map(|_| ())
}

pub fn subscriptions() -> Result<Vec<Subscription>> {
    parse_subscriptions(&run_az(&["account", "list", "-o", "json", "--only-show-errors"])?)
}

pub fn set_subscription(id: &str) -> Result<()> {
    run_az(&["account", "set", "--subscription", id, "--only-show-errors"]).map(|_| ())
}

/// `--subscription X` om en prenumeration är vald.
fn sub_args(sub: &str) -> Vec<&str> {
    if sub.trim().is_empty() {
        vec![]
    } else {
        vec!["--subscription", sub.trim()]
    }
}

/// Alla VM:ar i prenumerationen (tom = den valda).
pub fn list_vms(subscription: &str) -> Result<Vec<AzVm>> {
    let mut a = vec!["vm", "list", "-d", "-o", "json", "--only-show-errors"];
    a.extend(sub_args(subscription));
    parse_vms(&run_az(&a)?)
}

fn vm_action(verb: &str, cfg: &AzureConfig) -> Result<()> {
    let mut a = vec![
        "vm",
        verb,
        "-g",
        &cfg.resource_group,
        "-n",
        &cfg.vm_name,
        "--only-show-errors",
    ];
    a.extend(sub_args(&cfg.subscription));
    run_az(&a).map(|_| ())
}

/// Startar VM:en i Azure (`az vm start`). Tar en stund.
pub fn start_vm(cfg: &AzureConfig) -> Result<()> {
    vm_action("start", cfg)
}

/// Stänger av och avallokerar VM:en (`az vm deallocate`), så att den inte kostar.
pub fn stop_vm(cfg: &AzureConfig) -> Result<()> {
    vm_action("deallocate", cfg)
}

/// Mappen med den här datorns WireGuard-nycklar (`~/.local/share/natlabb/azure`, 0700).
pub fn key_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("natlabb")
        .join("azure")
}

fn sanitize(s: &str) -> String {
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

/// Filen med den privata nyckeln för en Azure-VM (en per prenumeration,
/// resursgrupp och VM). Läses av root när tunneln byggs.
pub fn local_key_path(cfg: &AzureConfig) -> PathBuf {
    let sub = if cfg.subscription.trim().is_empty() {
        "standard"
    } else {
        cfg.subscription.trim()
    };
    key_dir().join(format!(
        "{}-{}-{}.key",
        sanitize(sub),
        sanitize(&cfg.resource_group),
        sanitize(&cfg.vm_name)
    ))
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

/// Skapar nyckelparet om det inte finns (`wg genkey`/`wg pubkey`, fil 0600)
/// och returnerar den publika nyckeln.
pub fn ensure_local_key(cfg: &AzureConfig) -> Result<String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = key_dir();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .context("Kunde inte skapa nyckelmappen")?;
    let path = local_key_path(cfg);
    if !path.exists() {
        let key = wg_run("genkey", "")?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("Kunde inte skriva {}", path.display()))?;
        writeln!(f, "{key}")?;
    }
    let key = std::fs::read_to_string(&path)?;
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

/// Skriptet som `az vm run-command` kör som root i Azure-VM:en. Det ska gå
/// att köra flera gånger (ersätter en äldre uppsättning) och fungera på
/// Ubuntu, Debian, RHEL/Alma/Rocky och Azure Linux. Det skriver ut
/// `NATLABB_PUBKEY=<nyckel>` och `NATLABB_OK` när allt är klart.
pub fn remote_script(cfg: &AzureConfig, ov: &Overlay, local_pubkey: &str) -> String {
    let mut lab = String::new();
    for a in cfg.addrs.iter().map(|a| a.trim()).filter(|a| safe_addr(a)) {
        lab.push_str(&format!("ip addr add {a} dev {REMOTE_VX}\n"));
    }
    let mut routes = String::new();
    for r in cfg
        .routes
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

/// Plockar ut stdout ur JSON-svaret från `az vm run-command invoke`.
pub fn parse_run_command(json: &str) -> Result<String> {
    let v: Value = serde_json::from_str(json).context("Kunde inte tolka svaret från az vm run-command")?;
    let items = v
        .get("value")
        .and_then(Value::as_array)
        .context("Svaret från az saknar resultat")?;
    if items.is_empty() {
        bail!("Svaret från az vm run-command var tomt");
    }
    let mut stdout = String::new();
    let mut failed: Option<String> = None;
    for it in items {
        let code = it.get("code").and_then(Value::as_str).unwrap_or("");
        let msg = it.get("message").and_then(Value::as_str).unwrap_or("");
        let (out, err) = split_streams(msg);
        stdout.push_str(&out);
        if code.to_lowercase().ends_with("failed") || msg.starts_with("Enable failed") {
            failed = Some(tail_text(&format!("{err}\n{out}")));
        }
    }
    if let Some(f) = failed {
        bail!("Skriptet i VM:en misslyckades: {f}");
    }
    Ok(stdout)
}

/// Delar ett meddelande från run-command i (stdout, stderr).
fn split_streams(msg: &str) -> (String, String) {
    let Some(i) = msg.find("[stdout]") else {
        return (msg.to_string(), String::new());
    };
    let rest = &msg[i + "[stdout]".len()..];
    let rest = rest.strip_prefix('\n').unwrap_or(rest);
    match rest.find("[stderr]") {
        Some(j) => (
            rest[..j].trim_end_matches('\n').to_string() + "\n",
            rest[j + "[stderr]".len()..].trim().to_string(),
        ),
        None => (rest.to_string(), String::new()),
    }
}

/// Det `connect` kom fram till.
#[derive(Clone, Debug, PartialEq)]
pub struct Connected {
    pub remote_pubkey: String,
    pub public_ip: String,
}

fn show_vm(cfg: &AzureConfig) -> Result<(AzVm, Value)> {
    let mut a = vec![
        "vm",
        "show",
        "-d",
        "-o",
        "json",
        "-g",
        &cfg.resource_group,
        "-n",
        &cfg.vm_name,
        "--only-show-errors",
    ];
    a.extend(sub_args(&cfg.subscription));
    let v: Value = serde_json::from_str(&run_az(&a)?).context("Kunde inte tolka VM-uppgifterna från az")?;
    Ok((parse_vm(&v), v))
}

fn run_script(cfg: &AzureConfig, script: &str) -> Result<String> {
    let mut a = vec![
        "vm",
        "run-command",
        "invoke",
        "-o",
        "json",
        "-g",
        &cfg.resource_group,
        "-n",
        &cfg.vm_name,
        "--command-id",
        "RunShellScript",
        "--only-show-errors",
        "--scripts",
        script,
    ];
    a.extend(sub_args(&cfg.subscription));
    parse_run_command(&run_az(&a)?)
}

/// Förbereder Azure-sidan för noden `node`: skapar den lokala nyckeln,
/// hämtar VM:ens publika adress, öppnar UDP-porten och kör `remote_script`.
/// `progress` får korta svenska lägesrader ("Öppnar port 51820 …").
/// Anroparen sparar resultatet i nodens `AzureConfig` och bygger sedan nätet.
pub fn connect(t: &Topology, node: NodeId, progress: &dyn Fn(&str)) -> Result<Connected> {
    let n = t.node(node).context("Noden finns inte")?;
    if n.kind != NodeKind::Azure {
        bail!("{} är ingen Azure-VM", n.name);
    }
    let cfg = &n.azure;
    if !cfg.chosen() {
        bail!("Välj en VM i Azure först");
    }
    if t.links_of(node).next().is_none() {
        bail!("Koppla Azure-noden till en switch eller dator med en kabel först");
    }
    let ov = overlay(t, node).context("Kunde inte räkna ut tunneladresserna")?;

    progress(&format!("Hämtar status för {} i Azure …", cfg.vm_name));
    let (vm, _) = show_vm(cfg)?;
    if let Some(p) = vm.problem() {
        bail!("{p}");
    }
    progress("Skapar nyckel på den här datorn …");
    let pubkey = ensure_local_key(cfg)?;

    progress(&format!("Öppnar UDP-port {} i Azures brandvägg …", ov.port));
    let prio = (900 + overlay_k(node)).to_string();
    let port = ov.port.to_string();
    let mut a = vec![
        "vm",
        "open-port",
        "-g",
        &cfg.resource_group,
        "-n",
        &cfg.vm_name,
        "--port",
        &port,
        "--priority",
        &prio,
        "-o",
        "json",
        "--only-show-errors",
    ];
    a.extend(sub_args(&cfg.subscription));
    if let Err(e) = run_az(&a) {
        let m = e.to_string().to_lowercase();
        if m.contains("already exist") || m.contains("conflicting") || m.contains("same priority") {
            progress("Porten verkar redan vara öppen, går vidare.");
        } else {
            return Err(e);
        }
    }

    progress("Installerar och startar tunneln i VM:en (kan ta någon minut) …");
    let out = run_script(cfg, &remote_script(cfg, &ov, &pubkey))?;
    if !out.lines().any(|l| l.trim() == "NATLABB_OK") {
        bail!("Tunneln i VM:en blev inte klar: {}", tail_text(&out));
    }
    let remote_pubkey = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("NATLABB_PUBKEY="))
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .context("VM:en svarade utan någon publik nyckel")?;
    progress("Klart: Azure-sidan är förberedd.");
    Ok(Connected {
        remote_pubkey,
        public_ip: vm.public_ip,
    })
}

/// NSG-namn och resursgrupp för VM:ens nätverkskort (best effort).
fn find_nsg(cfg: &AzureConfig, show: &Value) -> Option<(String, String)> {
    let nic = show.pointer("/networkProfile/networkInterfaces/0/id")?.as_str()?;
    let mut a = vec![
        "network",
        "nic",
        "show",
        "--ids",
        nic,
        "-o",
        "json",
        "--only-show-errors",
    ];
    a.extend(sub_args(&cfg.subscription));
    let v: Value = serde_json::from_str(&run_az(&a).ok()?).ok()?;
    let id = v.pointer("/networkSecurityGroup/id")?.as_str()?;
    let name = id.rsplit('/').next()?.to_string();
    let lower = id.to_lowercase();
    let i = lower.find("/resourcegroups/")? + "/resourcegroups/".len();
    let rg = id[i..].split('/').next()?.to_string();
    Some((name, rg))
}

/// Tar bort tunneln i Azure-VM:en och stänger porten igen.
pub fn disconnect(cfg: &AzureConfig, progress: &dyn Fn(&str)) -> Result<()> {
    if !cfg.chosen() {
        bail!("Ingen VM i Azure är vald");
    }
    let mut first_err: Option<anyhow::Error> = None;
    let port = if cfg.port == 0 { DEFAULT_PORT } else { cfg.port };
    let shown = show_vm(cfg);
    match &shown {
        Ok((vm, _)) if vm.running() => {
            progress("Tar bort tunneln i VM:en …");
            if let Err(e) = run_script(cfg, &remove_script()) {
                first_err = Some(e);
            }
        }
        Ok(_) => progress("VM:en är avstängd, så det finns ingen tunnel att ta bort i den."),
        Err(e) => first_err = Some(anyhow::anyhow!("{e}")),
    }
    if let Ok((_, v)) = &shown {
        progress(&format!("Stänger UDP-port {port} i Azure …"));
        match find_nsg(cfg, v) {
            Some((nsg, rg)) => {
                let rule = format!("open-port-{port}");
                let mut a = vec![
                    "network",
                    "nsg",
                    "rule",
                    "delete",
                    "-g",
                    &rg,
                    "--nsg-name",
                    &nsg,
                    "-n",
                    &rule,
                    "--only-show-errors",
                ];
                a.extend(sub_args(&cfg.subscription));
                if let Err(e) = run_az(&a) {
                    progress(&format!("Kunde inte ta bort brandväggsregeln: {e}"));
                }
            }
            None => progress("Hittade ingen brandväggsregel att ta bort."),
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = r#"{"environmentName":"AzureCloud","homeTenantId":"t-1","id":"sub-1","isDefault":true,
        "name":"Azure for Students","state":"Enabled","tenantId":"t-1","user":{"name":"anna@skola.se","type":"user"}}"#;

    const VMS: &str = r#"[
      {"name":"labb-vm","resourceGroup":"NATLABB-RG","location":"swedencentral",
       "hardwareProfile":{"vmSize":"Standard_B1s"},
       "storageProfile":{"osDisk":{"osType":"Linux","name":"d1"}},
       "powerState":"VM running","publicIps":"20.1.2.3,20.1.2.4","privateIps":"10.0.0.4",
       "networkProfile":{"networkInterfaces":[{"id":"/subscriptions/s/resourceGroups/NATLABB-RG/providers/Microsoft.Network/networkInterfaces/nic1"}]}},
      {"name":"win","resourceGroup":"rg2","location":"westeurope","hardwareProfile":{"vmSize":"Standard_D2s_v3"},
       "storageProfile":{"osDisk":{"osType":"Windows"}},"powerState":"VM deallocated","publicIps":"","privateIps":"10.1.0.4"}
    ]"#;

    fn topo() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let az = t.add_node(NodeKind::Azure, [0.0, 0.0]);
        t.node_mut(az).unwrap().name = "azure-1".into();
        t.add_link(sw, az);
        (t, az)
    }

    #[test]
    fn tolkar_konto_och_prenumerationer() {
        let a = parse_account(ACCOUNT).unwrap();
        assert_eq!(
            a,
            Account {
                user: "anna@skola.se".into(),
                subscription_id: "sub-1".into(),
                subscription_name: "Azure for Students".into(),
                tenant_id: "t-1".into()
            }
        );
        let s = parse_subscriptions(&format!("[{ACCOUNT}]")).unwrap();
        assert_eq!(s.len(), 1);
        assert!(s[0].is_default && s[0].id == "sub-1");
    }

    #[test]
    fn tolkar_vmlistan() {
        let v = parse_vms(VMS).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name, "labb-vm");
        assert_eq!(v[0].resource_group, "NATLABB-RG");
        assert_eq!(v[0].size, "Standard_B1s");
        assert_eq!(v[0].public_ip, "20.1.2.3");
        assert_eq!(v[0].private_ip, "10.0.0.4");
        assert!(v[0].running() && v[0].is_linux() && v[0].problem().is_none());
        assert_eq!(v[1].public_ip, "");
    }

    #[test]
    fn problem_i_klartext() {
        let v = parse_vms(VMS).unwrap();
        assert_eq!(v[1].problem().unwrap(), "Bara Linux-VM:ar kan kopplas in.");
        let mut off = v[0].clone();
        off.power_state = "VM deallocated".into();
        assert_eq!(off.problem().unwrap(), "VM:en är avstängd. Starta den först.");
        let mut noip = v[0].clone();
        noip.public_ip.clear();
        let p = noip.problem().unwrap();
        assert!(
            p.starts_with("VM:en saknar publik IP-adress.")
                && p.contains("az network public-ip create -g NATLABB-RG -n labb-vm-ip")
        );
        assert!(p.contains("az network nic ip-config update"));
    }

    #[test]
    fn enhetskod() {
        let l = "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD1234 to authenticate.";
        assert_eq!(
            parse_device_code(l),
            Some(("https://microsoft.com/devicelogin".into(), "ABCD1234".into()))
        );
        let l2 = "WARNING: To sign in, use a web browser to open the page https://login.microsoft.com/device and enter the code XY-12. to authenticate";
        assert_eq!(
            parse_device_code(l2).unwrap().0,
            "https://login.microsoft.com/device"
        );
        assert_eq!(parse_device_code("Opening browser…"), None);
    }

    #[test]
    fn tolkar_run_command() {
        let ok = r#"{"value":[{"code":"ProvisioningState/succeeded","level":"Info","displayStatus":"Provisioning succeeded",
            "message":"Enable succeeded: \n[stdout]\nNATLABB_PUBKEY=abc=\nNATLABB_OK\n\n[stderr]\nwarning x\n"}]}"#;
        let out = parse_run_command(ok).unwrap();
        assert_eq!(out, "NATLABB_PUBKEY=abc=\nNATLABB_OK\n");
        let bad = r#"{"value":[{"code":"ProvisioningState/failed/1","message":"Enable failed: \n[stdout]\n\n[stderr]\nboom\n"}]}"#;
        assert!(parse_run_command(bad).unwrap_err().to_string().contains("boom"));
        assert!(parse_run_command("{}").is_err());
        assert!(parse_run_command("inte json").is_err());
    }

    #[test]
    fn overlay_adresser() {
        let (mut t, az) = topo();
        t.node_mut(az).unwrap().name = "azure-med-ganska-langt-namn".into();
        let o = overlay(&t, az).unwrap();
        let k = 1 + az % 250;
        assert_eq!(
            (o.local.as_str(), o.remote.as_str()),
            (format!("10.254.{k}.1").as_str(), format!("10.254.{k}.2").as_str())
        );
        assert_eq!((o.prefix, o.vni, o.port), (30, 4200 + az, DEFAULT_PORT));
        assert_eq!(o.local_wg, "wg-azure-med-ga");
        assert!(o.local_wg.len() <= 15);
        t.node_mut(az).unwrap().azure.port = 4000;
        assert_eq!(overlay(&t, az).unwrap().port, 4000);
        assert!(overlay(&t, 1).is_none());
        let mut big = Topology {
            next_id: 1002,
            ..Default::default()
        };
        let id = big.add_node(NodeKind::Azure, [0.0, 0.0]);
        assert_eq!(overlay(&big, id).unwrap().local, "10.254.3.1");
    }

    #[test]
    fn fjarrskript() {
        let (mut t, az) = topo();
        {
            let c = &mut t.node_mut(az).unwrap().azure;
            c.addrs = vec!["192.168.1.50/24".into(), "x; rm -rf /".into()];
            c.routes = vec![
                "192.168.2.0/24 via 192.168.1.1".into(),
                "default via 192.168.1.1".into(),
                "0.0.0.0/0 via 1.1.1.1".into(),
                "1.2.3.0/24 via 1.1.1.1; reboot".into(),
            ];
        }
        let cfg = t.node(az).unwrap().azure.clone();
        let ov = overlay(&t, az).unwrap();
        let s = remote_script(&cfg, &ov, "PUBKEY+local/abc=");
        assert!(s.starts_with("#!/bin/bash\n") && s.contains("set -e"));
        assert!(s.contains("peer PUBKEY+local/abc= allowed-ips "));
        assert!(s.contains(&format!("ip addr add {}/30 dev wg-natlabb", ov.remote)));
        assert!(s.contains(&format!(
            "ip link add name vx-natlabb type vxlan id {} local {} remote {} dstport 4789 dev wg-natlabb",
            ov.vni, ov.remote, ov.local
        )));
        assert!(s.contains("ip link set vx-natlabb mtu 1370"));
        assert!(s.contains("ip addr add 192.168.1.50/24 dev vx-natlabb"));
        assert!(s.contains("ip route replace 192.168.2.0/24 via 192.168.1.1"));
        assert!(
            !s.contains("default via")
                && !s.contains("0.0.0.0/0")
                && !s.contains("rm -rf")
                && !s.contains("reboot")
        );
        assert!(
            s.contains("listen-port 51820")
                && s.contains("natlabb-tunnel.service")
                && s.contains("NATLABB_OK")
        );
        assert!(
            s.contains("wireguard-go")
                && s.contains("tdnf -y install")
                && s.contains("ufw allow")
                && s.contains("firewall-cmd")
        );
        for ph in [
            "@PORT@", "@WG@", "@VX@", "@PUBKEY@", "@LOCAL@", "@REMOTE@", "@PREFIX@", "@VNI@", "@MTU@",
            "@LAB@", "@ROUTES@",
        ] {
            assert!(!s.contains(ph), "oersatt plats {ph}");
        }
        for sc in [s, remove_script()] {
            let mut p = Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            p.stdin.take().unwrap().write_all(sc.as_bytes()).unwrap();
            let o = p.wait_with_output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    }

    #[test]
    fn nyckelfil() {
        let cfg = AzureConfig {
            subscription: "a/b".into(),
            resource_group: "rg 1".into(),
            vm_name: "vm".into(),
            ..Default::default()
        };
        let p = local_key_path(&cfg);
        assert!(p.starts_with(key_dir()));
        assert_eq!(p.file_name().unwrap(), "a_b-rg_1-vm.key");
        let c2 = AzureConfig {
            resource_group: "rg".into(),
            vm_name: "vm".into(),
            ..Default::default()
        };
        assert_eq!(local_key_path(&c2).file_name().unwrap(), "standard-rg-vm.key");
    }

    #[test]
    fn az_kommando_och_installation() {
        assert_eq!(
            install_argv(),
            ["sh", "-c", "curl -sL https://aka.ms/InstallAzureCLIDeb | bash"]
        );
        assert!(
            install_help().contains("https://aka.ms/InstallAzureCLIDeb")
                && install_help().contains("learn.microsoft.com")
        );
    }

    #[test]
    fn connect_kraver_kabel_och_val() {
        let (mut t, az) = topo();
        let e = connect(&t, az, &|_| {}).unwrap_err().to_string();
        assert!(e.contains("Välj en VM"), "{e}");
        t.node_mut(az).unwrap().azure = AzureConfig {
            resource_group: "rg".into(),
            vm_name: "vm".into(),
            ..Default::default()
        };
        t.remove_link(t.links[0].id);
        assert!(
            connect(&t, az, &|_| {})
                .unwrap_err()
                .to_string()
                .contains("kabel")
        );
        assert!(connect(&t, 1, &|_| {}).is_err());
    }

    /// Verklig körning mot `tests/fake-az` (kräver root, wg, wireguard-go och namnrymden
    /// `fakeaz-vm1` med 203.0.113.10): `NATLABB_REAL=1 cargo test --lib azure:: -- --ignored`.
    #[test]
    #[ignore]
    fn verklig_mot_fake_az() {
        if std::env::var("NATLABB_REAL").is_err() {
            return;
        }
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake-az");
        // SAFETY: ignorerat test som körs ensamt (--test-threads=1).
        unsafe {
            std::env::set_var(AZ_ENV, &dir);
            std::env::set_var("FAKE_AZ_STATE", std::env::temp_dir().join("natlabb-fakeaz-test"));
            std::env::set_var("FAKE_AZ_LOGIN_DELAY", "1");
        }
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("natlabb-fakeaz-test"));
        assert!(installed());
        assert_eq!(account().unwrap(), None);
        let mut job = LoginJob::start().unwrap();
        let mut seen_code = false;
        let fin = loop {
            match job.state() {
                LoginState::Code { url, code } => {
                    assert_eq!(
                        (url.as_str(), code.as_str()),
                        ("https://microsoft.com/devicelogin", "FAKE1234")
                    );
                    seen_code = true;
                }
                LoginState::Done(a) => break a,
                LoginState::Failed(e) => panic!("{e}"),
                LoginState::Starting => {}
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        job.cancel();
        assert!(seen_code && fin.user == "anna@example.com");
        assert_eq!(account().unwrap().unwrap().subscription_name, "Fake Subscription");
        assert_eq!(subscriptions().unwrap().len(), 1);
        let vms = list_vms("").unwrap();
        assert_eq!(vms[0].name, "labb-vm");
        assert_eq!(vms[0].public_ip, "203.0.113.10");

        let (mut t, az) = topo();
        t.node_mut(az).unwrap().azure = AzureConfig {
            resource_group: "natlabb-rg".into(),
            vm_name: "labb-vm".into(),
            addrs: vec!["192.168.1.50/24".into()],
            routes: vec!["192.168.2.0/24 via 192.168.1.1".into()],
            ..Default::default()
        };
        // Stoppa och starta (tillståndet i fake-az).
        let cfg = t.node(az).unwrap().azure.clone();
        stop_vm(&cfg).unwrap();
        let e = connect(&t, az, &|_| {}).unwrap_err().to_string();
        assert!(e.contains("avstängd"), "{e}");
        start_vm(&cfg).unwrap();
        let lines = std::cell::RefCell::new(Vec::new());
        let c = connect(&t, az, &|l| lines.borrow_mut().push(l.to_string())).unwrap();
        eprintln!("{}\n{c:?}", lines.borrow().join("\n"));
        assert_eq!(c.public_ip, "203.0.113.10");
        assert_eq!(c.remote_pubkey.len(), 44);
        let ns = |args: &[&str]| {
            let o = Command::new("ip")
                .args(["netns", "exec", "fakeaz-vm1"])
                .args(args)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)
        };
        let link = ns(&["ip", "-br", "addr"]);
        eprintln!("{link}");
        assert!(
            link.contains("wg-natlabb")
                && link.contains("10.254.")
                && link.contains("vx-natlabb")
                && link.contains("192.168.1.50/24"),
            "{link}"
        );
        let wg = ns(&["wg", "show", REMOTE_WG]);
        assert!(
            wg.contains("listening port: 51820") && wg.contains("allowed ips: 10.254."),
            "{wg}"
        );
        assert!(ns(&["ip", "route"]).contains("192.168.2.0/24 via 192.168.1.1"));
        // Körs om utan fel (idempotent) och ger samma nyckel.
        let again = connect(&t, az, &|_| {}).unwrap();
        assert_eq!(again.remote_pubkey, c.remote_pubkey);

        let mut cfg2 = cfg.clone();
        cfg2.remote_pubkey = c.remote_pubkey;
        disconnect(&cfg2, &|l| eprintln!("{l}")).unwrap();
        let after = ns(&["ip", "-br", "link"]);
        assert!(!after.contains("natlabb"), "{after}");
    }
}
