//! AWS via kommandoraden `aws` (AWS CLI v2, även v1 går).
//!
//! Användaren loggar in själv med `aws configure` eller `aws sso login`.
//! Nätlabb läser, sparar och visar aldrig några nycklar: allt går genom
//! programmet `aws`. En EC2-instans kopplas in i ritningen på samma sätt som
//! en Azure-VM (se `crate::azure` och `crate::cloud`): en WireGuard-tunnel till
//! instansens publika IPv4-adress med VXLAN inuti.
//!
//! Instansens sida sätts upp utan SSH med SSM (`aws ssm send-command` och
//! `AWS-RunShellScript`), så instansen måste ha SSM-agenten och en roll med
//! `AmazonSSMManagedInstanceCore`. UDP-porten öppnas i instansens första
//! säkerhetsgrupp: bara den porten, från alla adresser (som `az vm open-port`
//! gör för Azure). Regeln märks med `natlabb-tunnel <instans-id>` i
//! beskrivningen och bara sådana regler tas bort igen.
//!
//! Det `aws` svarar är opålitlig data: längder begränsas, och instans-id,
//! region, profil och grupp-id prövas mot en strikt form innan de blir
//! argument. Allt körs som den vanliga användaren, aldrig som root.
//!
//! För tester: miljövariabeln `NATLABB_AWS` pekar ut ett annat program än
//! `aws` (se `tests/fake-aws`).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::cloud::{
    Connected, DEFAULT_PORT, Overlay, cloud_key_dir, ensure_key, json_str, overlay, remote_pubkey,
    remote_script, remove_script, sanitize, tail_text,
};
use crate::deps;
use crate::model::{AwsConfig, NodeId, NodeKind, Topology};

/// Miljövariabel som ersätter `aws` (tester).
pub const AWS_ENV: &str = "NATLABB_AWS";
/// Så mycket utskrift läses som mest från `aws`.
const MAX_OUTPUT: u64 = 8 * 1024 * 1024;
/// Så många instanser visas som mest.
const MAX_INSTANCES: usize = 500;
/// Längsta namn som visas (EC2 tillåter 255 tecken i en tagg).
const MAX_TEXT: usize = 128;
/// Regelns beskrivning i säkerhetsgruppen, följd av instans-id.
const RULE_PREFIX: &str = "natlabb-tunnel ";
/// Alla adresser, som `az vm open-port`.
pub const OPEN_CIDR: &str = "0.0.0.0/0";

/// Inloggad identitet (`aws sts get-caller-identity`).
#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pub account: String,
    pub arn: String,
    pub user_id: String,
}

/// En instans (`aws ec2 describe-instances`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Instance {
    pub id: String,
    /// Name-taggen, kan vara tom.
    pub name: String,
    /// `pending`, `running`, `stopping`, `stopped`.
    pub state: String,
    pub instance_type: String,
    /// Tom om instansen saknar publik IPv4-adress.
    pub public_ip: String,
    pub private_ip: String,
    pub vpc_id: String,
    pub zone: String,
    /// `PlatformDetails`, t.ex. `Linux/UNIX` eller `Windows`.
    pub system: String,
    pub security_groups: Vec<String>,
}

impl Instance {
    pub fn running(&self) -> bool {
        self.state == "running"
    }

    pub fn is_linux(&self) -> bool {
        !self.system.to_ascii_lowercase().contains("windows")
    }

    /// Namnet, eller instans-id om instansen saknar namn.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Varför instansen inte kan kopplas in just nu, i klartext, eller `None`.
    pub fn problem(&self) -> Option<String> {
        if !self.is_linux() {
            return Some("Bara Linux-instanser kan kopplas in.".into());
        }
        if !self.running() {
            return Some("Instansen är avstängd. Starta den först.".into());
        }
        if self.public_ip.is_empty() {
            return Some(
                "Instansen saknar publik IP-adress. Koppla en Elastic IP till den i AWS-konsolen (EC2, Elastic IPs), \
                 eller slå på automatisk publik adress i subnätet."
                    .into(),
            );
        }
        if self.security_groups.is_empty() {
            return Some("Instansen har ingen säkerhetsgrupp att öppna porten i.".into());
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Former

fn hex_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|h| (8..=17).contains(&h.len()) && h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
}

/// `i-` följt av 8 till 17 hexsiffror.
pub fn valid_instance_id(s: &str) -> bool {
    hex_id(s, "i-")
}

fn valid_group_id(s: &str) -> bool {
    hex_id(s, "sg-")
}

fn valid_rule_id(s: &str) -> bool {
    hex_id(s, "sgr-")
}

/// T.ex. `eu-north-1` eller `us-gov-west-1`.
pub fn valid_region(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let Some((number, words)) = parts.split_last() else {
        return false;
    };
    s.len() <= 32
        && words.len() >= 2
        && words[0].len() == 2
        && words
            .iter()
            .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()))
        && (1..=2).contains(&number.len())
        && number.chars().all(|c| c.is_ascii_digit())
}

/// Profilnamn: bokstäver, siffror och `_.@+-`, och aldrig ett inledande `-`.
pub fn valid_profile(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.@+-".contains(c))
}

fn valid_command_id(s: &str) -> bool {
    s.len() == 36 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-') && !s.starts_with('-')
}

/// Text utifrån som ska visas: inga styrtecken eller riktningstecken, högst 128 tecken.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(MAX_TEXT)
        .collect()
}

fn ipv4(s: &str) -> String {
    s.parse::<std::net::Ipv4Addr>()
        .map(|a| a.to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Hemligheter i utskrifter

/// Orden vars värde aldrig får visas.
const SECRET_WORDS: [&str; 6] = [
    "secretaccesskey",
    "secret_access_key",
    "sessiontoken",
    "session_token",
    "security-token",
    "signature",
];

/// Ser ordet ut som ett nyckel-id, en hemlig nyckel eller ett sessionstoken?
fn looks_secret(word: &str) -> bool {
    let key_id = word.split(['-', '_', '/', '=', '%']).any(|p| {
        (p.starts_with("AKIA") || p.starts_with("ASIA"))
            && p.len() >= 16
            && p.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    });
    // Hemliga nycklar och token är lång base64, utan `-` och `_`.
    let long = word.split(['-', '_']).any(|p| {
        p.len() >= 40
            && p.chars().any(|c| c.is_ascii_uppercase())
            && p.chars().any(|c| c.is_ascii_lowercase())
            && p.chars().any(|c| c.is_ascii_digit())
    });
    key_id || long
}

/// Byter ut åtkomstnycklar (AKIA och ASIA), hemliga nycklar och
/// sessionstoken mot `[dold]`, innan en utskrift från `aws` visas.
pub fn mask_secrets(s: &str) -> String {
    let is_word = |c: char| c.is_ascii_alphanumeric() || "+/=%_-".contains(c);
    let mut out = String::new();
    // Förra ordet var ett av `SECRET_WORDS`: det här är dess värde.
    let mut after_secret = false;
    let mut rest = s;
    while !rest.is_empty() {
        let start = rest.find(is_word).unwrap_or(rest.len());
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(|c| !is_word(c)).unwrap_or(rest.len());
        let word = &rest[..end];
        rest = &rest[end..];
        if word.is_empty() {
            continue;
        }
        // `Namn=värde` i samma ord.
        let (name, value) = match word.split_once('=') {
            Some((n, v)) if !v.trim_matches('=').is_empty() => (&word[..=n.len()], v),
            _ => ("", word),
        };
        let secret_word = |t: &str| {
            let t = t.to_ascii_lowercase();
            SECRET_WORDS.iter().any(|w| t.contains(w))
        };
        let label = name.is_empty() && secret_word(value.trim_end_matches('='));
        out.push_str(name);
        if secret_word(name) || looks_secret(value) || (after_secret && !label && value.len() >= 8) {
            out.push_str("[dold]");
        } else {
            out.push_str(value);
        }
        after_secret = label;
    }
    out
}

// ---------------------------------------------------------------------------
// Programmet

/// Programmet som körs som aws (`$NATLABB_AWS` eller `aws`).
pub fn aws_cmd() -> PathBuf {
    match std::env::var_os(AWS_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("aws"),
    }
}

/// Finns aws?
pub fn installed() -> bool {
    let c = aws_cmd();
    if c.components().count() > 1 {
        c.is_file()
    } else {
        deps::find_in_path(&c.to_string_lossy()).is_some()
    }
}

/// Hur man installerar aws.
pub fn install_help() -> &'static str {
    "AWS CLI (aws) finns inte. Installera version 2 enligt \
     https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html, \
     eller paketet awscli där din distribution har det."
}

/// Hur man loggar in. Nätlabb gör det aldrig åt användaren.
pub fn login_help() -> &'static str {
    "Logga in själv i en terminal som din vanliga användare: `aws configure` (åtkomstnyckel) eller \
     `aws configure sso` en gång och sedan `aws sso login`. Nätlabb läser och sparar inga nycklar."
}

/// `--profile=X` och `--region=Y`, prövade. Tomt värde utelämnas.
fn common(profile: &str, region: &str) -> Result<Vec<String>> {
    let mut a = vec!["--output=json".to_string()];
    if !profile.is_empty() {
        if !valid_profile(profile) {
            bail!("Profilnamnet `{}` är inte tillåtet.", clean(profile));
        }
        a.push(format!("--profile={profile}"));
    }
    if !region.is_empty() {
        if !valid_region(region) {
            bail!("`{}` är ingen region (t.ex. eu-north-1).", clean(region));
        }
        a.push(format!("--region={region}"));
    }
    Ok(a)
}

fn read_capped(r: Option<impl Read>) -> String {
    let mut buf = Vec::new();
    if let Some(mut r) = r {
        let _ = (&mut r).take(MAX_OUTPUT).read_to_end(&mut buf);
        // Resten slängs, så att aws inte fastnar på ett fullt rör.
        let _ = std::io::copy(&mut r, &mut std::io::sink());
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Kör aws och returnerar stdout. Fel på svenska med slutet av utskriften,
/// utan nycklar.
fn run_aws(args: &[&str], profile: &str, region: &str) -> Result<String> {
    // SAFETY: geteuid har inga förutsättningar.
    if unsafe { libc::geteuid() } == 0 && std::env::var_os(AWS_ENV).is_none() {
        bail!("Nätlabb kör aldrig aws som root. Kör det som din vanliga användare.");
    }
    let what = args
        .iter()
        .take_while(|a| !a.starts_with('-'))
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    let mut child = Command::new(aws_cmd())
        .args(args)
        .args(common(profile, region)?)
        .env("AWS_PAGER", "")
        .env("AWS_CLI_AUTO_PROMPT", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!("Programmet aws hittades inte. {}", install_help())
            } else {
                anyhow::anyhow!("Kunde inte starta aws: {e}")
            }
        })?;
    let stderr = child.stderr.take();
    let err = std::thread::spawn(move || read_capped(stderr));
    let out = read_capped(child.stdout.take());
    let status = child.wait().context("Kunde inte vänta på aws")?;
    let err = err.join().unwrap_or_default();
    if !status.success() {
        let detail = if err.trim().is_empty() { &out } else { &err };
        bail!("`aws {what}` misslyckades: {}", mask_secrets(&tail_text(detail)));
    }
    Ok(out)
}

fn run_json(args: &[&str], profile: &str, region: &str) -> Result<Value> {
    serde_json::from_str(&run_aws(args, profile, region)?).context("Kunde inte tolka svaret från aws")
}

fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

// ---------------------------------------------------------------------------
// Konto, profiler och regioner

fn parse_identity(v: &Value) -> Result<Identity> {
    let id = Identity {
        account: clean(&json_str(v, &["Account"])),
        arn: clean(&json_str(v, &["Arn"])),
        user_id: clean(&json_str(v, &["UserId"])),
    };
    if id.account.is_empty() {
        bail!("Svaret från aws saknar kontot");
    }
    Ok(id)
}

/// Vem som är inloggad. Felet säger varför ingen är det.
pub fn identity(profile: &str, region: &str) -> Result<Identity> {
    parse_identity(&run_json(&["sts", "get-caller-identity"], profile, region)?)
}

/// Profilerna i aws egna inställningsfiler (`aws configure list-profiles`).
pub fn profiles() -> Result<Vec<String>> {
    Ok(run_aws(&["configure", "list-profiles"], "", "")?
        .lines()
        .map(str::trim)
        .filter(|p| valid_profile(p))
        .take(100)
        .map(String::from)
        .collect())
}

/// Profilens region (`aws configure get region`), om den har någon.
pub fn configured_region(profile: &str) -> Option<String> {
    let r = run_aws(&["configure", "get", "region"], profile, "").ok()?;
    let r = r.trim().trim_matches('"');
    valid_region(r).then(|| r.to_string())
}

fn parse_regions(v: &Value) -> Vec<String> {
    let mut r: Vec<String> = items(v, "Regions")
        .iter()
        .map(|x| json_str(x, &["RegionName"]))
        .filter(|x| valid_region(x))
        .take(100)
        .collect();
    r.sort();
    r
}

/// Regionerna kontot har tillgång till.
pub fn regions(profile: &str, region: &str) -> Result<Vec<String>> {
    let region = if region.is_empty() { "us-east-1" } else { region };
    Ok(parse_regions(&run_json(
        &["ec2", "describe-regions"],
        profile,
        region,
    )?))
}

// ---------------------------------------------------------------------------
// Instanser

fn parse_instance(v: &Value) -> Option<Instance> {
    let id = json_str(v, &["InstanceId"]);
    if !valid_instance_id(&id) {
        return None;
    }
    let name = items(v, "Tags")
        .iter()
        .find(|t| json_str(t, &["Key"]) == "Name")
        .map(|t| clean(&json_str(t, &["Value"])))
        .unwrap_or_default();
    let vpc = json_str(v, &["VpcId"]);
    let mut system = clean(&json_str(v, &["PlatformDetails"]));
    // `Platform` finns bara för Windows.
    if json_str(v, &["Platform"]).eq_ignore_ascii_case("windows") && !system.contains("Windows") {
        system = "Windows".into();
    }
    Some(Instance {
        name,
        state: clean(&json_str(v, &["State", "Name"])),
        instance_type: clean(&json_str(v, &["InstanceType"])),
        public_ip: ipv4(&json_str(v, &["PublicIpAddress"])),
        private_ip: ipv4(&json_str(v, &["PrivateIpAddress"])),
        vpc_id: if hex_id(&vpc, "vpc-") { vpc } else { String::new() },
        zone: clean(&json_str(v, &["Placement", "AvailabilityZone"])),
        system,
        security_groups: items(v, "SecurityGroups")
            .iter()
            .map(|g| json_str(g, &["GroupId"]))
            .filter(|g| valid_group_id(g))
            .take(16)
            .collect(),
        id,
    })
}

/// Alla instanser i svaret, utom de som håller på att tas bort.
fn parse_instances(v: &Value) -> Vec<Instance> {
    items(v, "Reservations")
        .iter()
        .flat_map(|r| items(r, "Instances"))
        .filter_map(parse_instance)
        .filter(|i| !matches!(i.state.as_str(), "terminated" | "shutting-down"))
        .take(MAX_INSTANCES)
        .collect()
}

/// Instanserna i regionen (tom = profilens).
pub fn list_instances(profile: &str, region: &str) -> Result<Vec<Instance>> {
    Ok(parse_instances(&run_json(
        &["ec2", "describe-instances"],
        profile,
        region,
    )?))
}

fn instance_arg(cfg: &AwsConfig) -> Result<String> {
    if !valid_instance_id(&cfg.instance_id) {
        bail!("`{}` är inget instans-id (i-...).", clean(&cfg.instance_id));
    }
    Ok(format!("--instance-ids={}", cfg.instance_id))
}

fn describe(cfg: &AwsConfig) -> Result<Instance> {
    let v = run_json(
        &["ec2", "describe-instances", &instance_arg(cfg)?],
        &cfg.profile,
        &cfg.region,
    )?;
    parse_instances(&v)
        .into_iter()
        .find(|i| i.id == cfg.instance_id)
        .context("Instansen finns inte längre i den regionen.")
}

fn power(cfg: &AwsConfig, action: &str, state: &str) -> Result<()> {
    let id = instance_arg(cfg)?;
    run_aws(&["ec2", action, &id], &cfg.profile, &cfg.region)?;
    run_aws(&["ec2", "wait", state, &id], &cfg.profile, &cfg.region).map(|_| ())
}

/// Startar instansen och väntar tills den kör.
pub fn start_instance(cfg: &AwsConfig) -> Result<()> {
    power(cfg, "start-instances", "instance-running")
}

/// Stänger av instansen (`ec2 stop-instances`). Diskarna kostar fortfarande.
pub fn stop_instance(cfg: &AwsConfig) -> Result<()> {
    power(cfg, "stop-instances", "instance-stopped")
}

// ---------------------------------------------------------------------------
// Nyckel och säkerhetsgrupp

/// Mappen med den här datorns WireGuard-nycklar (`~/.local/share/natlabb/aws`, 0700).
pub fn key_dir() -> PathBuf {
    cloud_key_dir("aws")
}

/// Filen med den privata nyckeln för en instans.
pub fn local_key_path(cfg: &AwsConfig) -> PathBuf {
    let or = |s: &str| {
        if s.is_empty() {
            "standard".to_string()
        } else {
            sanitize(s)
        }
    };
    key_dir().join(format!(
        "{}-{}-{}.key",
        or(&cfg.profile),
        or(&cfg.region),
        sanitize(&cfg.instance_id)
    ))
}

/// Porten för noden, med standardvärdet ifyllt.
pub fn port_of(cfg: &AwsConfig) -> u16 {
    if cfg.port == 0 { DEFAULT_PORT } else { cfg.port }
}

/// Frågan som ställs innan porten öppnas.
pub fn port_question(cfg: &AwsConfig) -> String {
    let (port, id) = (port_of(cfg), clean(&cfg.instance_id));
    format!(
        "Öppna UDP-port {port} från alla adresser (0.0.0.0/0) i säkerhetsgruppen för {id}? \
         Regeln tas bort när du kopplar från. Andra instanser med samma grupp får porten öppen de också."
    )
}

fn permissions(cfg: &AwsConfig, port: u16) -> String {
    json!([{
        "IpProtocol": "udp",
        "FromPort": port,
        "ToPort": port,
        "IpRanges": [{"CidrIp": OPEN_CIDR, "Description": format!("{RULE_PREFIX}{}", cfg.instance_id)}],
    }])
    .to_string()
}

/// Öppnar porten. `false` = den var redan öppen (av någon annan regel).
fn open_port(cfg: &AwsConfig, group: &str, port: u16) -> Result<bool> {
    let r = run_aws(
        &[
            "ec2",
            "authorize-security-group-ingress",
            &format!("--group-id={group}"),
            &format!("--ip-permissions={}", permissions(cfg, port)),
        ],
        &cfg.profile,
        &cfg.region,
    );
    match r {
        Ok(_) => Ok(true),
        Err(e) if e.to_string().contains("InvalidPermission.Duplicate") => Ok(false),
        Err(e) => Err(e),
    }
}

/// Reglerna som Nätlabb lagt till för instansen: (grupp, regel).
fn own_rules(v: &Value, instance: &str) -> Vec<(String, String)> {
    let ours = format!("{RULE_PREFIX}{instance}");
    items(v, "SecurityGroupRules")
        .iter()
        .filter(|r| {
            r.get("IsEgress").and_then(Value::as_bool) == Some(false)
                && json_str(r, &["IpProtocol"]) == "udp"
                && json_str(r, &["CidrIpv4"]) == OPEN_CIDR
                && r.get("FromPort").and_then(Value::as_u64) == r.get("ToPort").and_then(Value::as_u64)
                && json_str(r, &["Description"]) == ours
        })
        .map(|r| (json_str(r, &["GroupId"]), json_str(r, &["SecurityGroupRuleId"])))
        .filter(|(g, id)| valid_group_id(g) && valid_rule_id(id))
        .collect()
}

/// Tar bort de regler Nätlabb lagt till för instansen. Ger antalet.
fn close_ports(cfg: &AwsConfig, groups: &[String]) -> Result<usize> {
    if groups.is_empty() {
        return Ok(0);
    }
    let v = run_json(
        &[
            "ec2",
            "describe-security-group-rules",
            &format!("--filters=Name=group-id,Values={}", groups.join(",")),
        ],
        &cfg.profile,
        &cfg.region,
    )?;
    let rules = own_rules(&v, &cfg.instance_id);
    for (group, rule) in &rules {
        run_aws(
            &[
                "ec2",
                "revoke-security-group-ingress",
                &format!("--group-id={group}"),
                &format!("--security-group-rule-ids={rule}"),
            ],
            &cfg.profile,
            &cfg.region,
        )?;
    }
    Ok(rules.len())
}

// ---------------------------------------------------------------------------
// SSM

/// SSM kör kommandon med `sh`, och skriver högst 24 000 tecken. Skriptet körs
/// därför med bash ur en fil, och bara slutet av utskriften skickas tillbaka.
fn wrap(script: &str) -> String {
    format!(
        "s=$(mktemp) || exit 1\nf=$(mktemp) || exit 1\ncat > \"$s\" <<'NATLABB_SKRIPT'\n{script}\nNATLABB_SKRIPT\n\
         bash \"$s\" > \"$f\" 2>&1 < /dev/null\nrc=$?\ntail -c 20000 \"$f\"\nrm -f \"$s\" \"$f\"\nexit $rc\n"
    )
}

/// Vad ett anrop till `ssm get-command-invocation` säger: `None` = pågår.
fn parse_invocation(v: &Value) -> Result<Option<String>> {
    let status = json_str(v, &["Status"]);
    let out = json_str(v, &["StandardOutputContent"]);
    match status.as_str() {
        "Pending" | "InProgress" | "Delayed" | "Cancelling" => Ok(None),
        "Success" => Ok(Some(out)),
        _ => bail!(
            "Skriptet i instansen misslyckades ({}): {}",
            clean(&status),
            mask_secrets(&tail_text(&format!(
                "{}\n{out}",
                json_str(v, &["StandardErrorContent"])
            )))
        ),
    }
}

/// Har SSM instansen? `Err` om frågan inte gick att ställa.
fn ssm_managed(cfg: &AwsConfig) -> Result<bool> {
    instance_arg(cfg)?;
    let v = run_json(
        &[
            "ssm",
            "describe-instance-information",
            &format!("--filters=Key=InstanceIds,Values={}", cfg.instance_id),
        ],
        &cfg.profile,
        &cfg.region,
    )?;
    Ok(items(&v, "InstanceInformationList")
        .iter()
        .any(|i| json_str(i, &["InstanceId"]) == cfg.instance_id && json_str(i, &["PingStatus"]) == "Online"))
}

const SSM_HELP: &str = "Instansen svarar inte i SSM (Systems Manager). Den behöver SSM-agenten (finns i Amazon Linux och Ubuntu) \
     och en instansroll med policyn AmazonSSMManagedInstanceCore. Vänta någon minut efter att rollen lagts till.";

fn run_script(cfg: &AwsConfig, script: &str) -> Result<String> {
    let parameters = json!({"commands": [wrap(script)]}).to_string();
    let v = run_json(
        &[
            "ssm",
            "send-command",
            &instance_arg(cfg)?,
            "--document-name=AWS-RunShellScript",
            "--comment=Natlabb",
            &format!("--parameters={parameters}"),
        ],
        &cfg.profile,
        &cfg.region,
    )
    .map_err(|e| {
        if e.to_string().contains("InvalidInstanceId") {
            anyhow::anyhow!("{SSM_HELP}")
        } else {
            e
        }
    })?;
    let command = json_str(&v, &["Command", "CommandId"]);
    if !valid_command_id(&command) {
        bail!("Svaret från aws ssm send-command saknar ett kommando-id");
    }
    let started = Instant::now();
    loop {
        let r = run_json(
            &[
                "ssm",
                "get-command-invocation",
                &format!("--command-id={command}"),
                &format!("--instance-id={}", cfg.instance_id),
            ],
            &cfg.profile,
            &cfg.region,
        );
        match r {
            Ok(v) => {
                if let Some(out) = parse_invocation(&v)? {
                    return Ok(out);
                }
            }
            // Direkt efter send-command finns anropet inte än.
            Err(e)
                if e.to_string().contains("InvocationDoesNotExist")
                    && started.elapsed() < Duration::from_secs(60) => {}
            Err(e) => return Err(e),
        }
        if started.elapsed() > Duration::from_secs(600) {
            bail!("Skriptet i instansen blev inte klart inom tio minuter.");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

// ---------------------------------------------------------------------------
// Anslut och koppla från

fn connect_script(cfg: &AwsConfig, ov: &Overlay, pubkey: &str) -> String {
    remote_script(&cfg.addrs, &cfg.routes, ov, pubkey)
}

/// Förbereder instansen för noden `node`: skapar den lokala nyckeln, hämtar
/// den publika adressen, öppnar UDP-porten och kör skriptet med SSM.
/// Anroparen har redan frågat användaren (`port_question`) och sparar
/// resultatet i nodens `AwsConfig`.
pub fn connect(t: &Topology, node: NodeId, progress: &dyn Fn(&str)) -> Result<Connected> {
    let n = t.node(node).context("Noden finns inte")?;
    if n.kind != NodeKind::Aws {
        bail!("{} är ingen EC2-instans", n.name);
    }
    let cfg = &n.aws;
    if !cfg.chosen() {
        bail!("Välj en instans i AWS först");
    }
    if t.links_of(node).next().is_none() {
        bail!("Koppla AWS-noden till en switch eller dator med en kabel först");
    }
    let ov = overlay(t, node).context("Kunde inte räkna ut tunneladresserna")?;

    let id = clean(&cfg.instance_id);
    progress(&format!("Hämtar status för {id} i AWS …"));
    let vm = describe(cfg)?;
    if let Some(p) = vm.problem() {
        bail!("{p}");
    }
    // Hellre ett tydligt besked innan något ändras i kontot. Får användaren
    // inte fråga (rättigheter) säger send-command till senare.
    if let Ok(false) = ssm_managed(cfg) {
        bail!("{SSM_HELP}");
    }
    progress("Skapar nyckel på den här datorn …");
    let pubkey = ensure_key(&local_key_path(cfg))?;

    let group = &vm.security_groups[0];
    progress(&format!(
        "Öppnar UDP-port {} i säkerhetsgruppen {group} …",
        ov.port
    ));
    let added = open_port(cfg, group, ov.port)?;
    if !added {
        progress("Porten verkar redan vara öppen, går vidare.");
    }

    progress("Installerar och startar tunneln i instansen (kan ta någon minut) …");
    let done = run_script(cfg, &connect_script(cfg, &ov, &pubkey)).and_then(|out| remote_pubkey(&out));
    let remote_pubkey = match done {
        Ok(k) => k,
        Err(e) => {
            // En port vi just öppnat lämnas inte öppen efter ett misslyckande.
            if added {
                progress("Stänger porten igen …");
                if let Err(c) = close_ports(cfg, std::slice::from_ref(group)) {
                    progress(&format!("Kunde inte ta bort brandväggsregeln: {c}"));
                }
            }
            return Err(e);
        }
    };
    progress("Klart: AWS-sidan är förberedd.");
    Ok(Connected {
        remote_pubkey,
        public_ip: vm.public_ip,
    })
}

/// Tar bort tunneln i instansen och regeln i säkerhetsgruppen.
pub fn disconnect(cfg: &AwsConfig, progress: &dyn Fn(&str)) -> Result<()> {
    if !cfg.chosen() {
        bail!("Ingen instans i AWS är vald");
    }
    let vm = describe(cfg)?;
    let mut first_err: Option<anyhow::Error> = None;
    if vm.running() {
        progress("Tar bort tunneln i instansen …");
        if let Err(e) = run_script(cfg, &remove_script()) {
            first_err = Some(e);
        }
    } else {
        progress("Instansen är avstängd, så det finns ingen tunnel att ta bort i den.");
    }
    progress("Stänger porten i säkerhetsgruppen …");
    match close_ports(cfg, &vm.security_groups) {
        Ok(0) => progress("Hittade ingen brandväggsregel att ta bort."),
        Ok(_) => {}
        Err(e) => first_err = Some(e),
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Länken till instansen i AWS-konsolen, om id och region har rätt form.
pub fn console_url(cfg: &AwsConfig) -> Option<String> {
    (valid_instance_id(&cfg.instance_id) && valid_region(&cfg.region)).then(|| {
        format!(
            "https://{r}.console.aws.amazon.com/ec2/home?region={r}#InstanceDetails:instanceId={i}",
            r = cfg.region,
            i = cfg.instance_id
        )
    })
}

#[cfg(test)]
#[path = "aws_tests.rs"]
mod tests;
