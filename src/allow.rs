//! Tillåtelselistan för hjälpprocessen som körs som root.
//!
//! `helper::serve` anropar [`check`] för varje `Run` innan något startas. Ett
//! kommando körs bara om programmet finns i listan och argumenten klarar
//! programmets egen kontroll. Allt annat nekas med en svensk förklaring
//! ("Nekad av säkerhetsregel: ..."). Listan är byggd efter vad Nätlabb själv
//! skickar (planer, DHCP, fångst, avläsning, VM, uppdatering) plus det som
//! konsolen i en enhet behöver; testerna kör varje mall genom den.
//!
//! # Regler
//!
//! - **Program.** Ett blankt namn (`ip`) hittas via `PATH`; en sökväg måste
//!   ligga i `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`, `/usr/local/sbin`
//!   eller `/usr/local/bin`. Okända program nekas.
//! - **Ingen skalsyntax.** Argument med NUL, radbrytning (utom regeltexten
//!   till `nft` och de registrerade skripten) eller över 4 KiB nekas.
//!   `sh -c SKRIPT namn arg...` tillåts bara när SKRIPT är byte för byte ett
//!   av de skript Nätlabb själv skickar (se `scripts`); argumenten efter
//!   skriptet kontrolleras för sig. `bash FIL.sh` (Skript-fliken) tillåts för
//!   en `.sh`-fil under hemkatalog, `/tmp` med flera. Ett interaktivt skal
//!   (`bash`, `sh`) tillåts bara inuti en namnrymd.
//! - **Namn.** Gränssnitt, namnrymder och bryggor ska matcha
//!   `[A-Za-z0-9_.@:-]{1,15}` och får inte börja med `-`.
//! - **`ip netns exec NS KOMMANDO...`** kontrollerar NS och sedan KOMMANDO
//!   för sig, som inne i en namnrymd. `ip -n NS ...` likaså.
//! - **Skyddade resurser** (bara datorns egen namnrymd, alltså utan
//!   `ip netns exec`/`ip -n`): `ip link del/set/add`, `ip addr add/del/flush`,
//!   `ip route`, `ip neigh`, `ip tuntap`, `sysctl -w` och `ovs-vsctl
//!   add-port/del-port/del-br` nekas för `lo`, fysiska nätverkskort (de som
//!   har `/sys/class/net/X/device`) och gränssnittet som bär datorns
//!   standardrutt (`/proc/net/route`, `/proc/net/ipv6_route`). `ip route`
//!   får aldrig ändra standardrutten (`default`, `0.0.0.0/0`, `::/0`) eller
//!   tömma tabellen i datorns namnrymd. `ip link del lo` nekas överallt.
//!   Namn som inte är skyddade tillåts: användaren får döpa sina enheter fritt,
//!   så Nätlabbs egna går inte att skilja ut. Att koppla in ett fysiskt kort
//!   i en switch (`External`) nekas alltså; virtuella kort (`virbr0`,
//!   `vnet3`) går bra.
//! - **Paket.** Bara `apt-get update`, `apt-get install -y PAKET...` (eller
//!   en `.deb` under `/tmp`, `/var/tmp` eller en katalog som heter `natlabb`
//!   under en hemkatalog) och `dpkg -i FIL.deb`. Inga `-o`-flaggor.
//! - **Containrar.** `docker` och `podman` bara som `ps -a --format json`,
//!   `inspect`, `image inspect`, `logs --tail N`, `start`, `stop`, `exec -it NAMN sh`
//!   och `run` i Nätlabbs form: `-d -i -t`, `--name`, `--network none`, en etikett
//!   `natlabb=...`, högst `--cap-add NET_ADMIN|NET_RAW` och sedan avbilden (kommandot
//!   efter den körs inuti containern). Volymer, `--privileged`, portar, andra
//!   nätverk och andra rättigheter nekas, och `rm` finns inte: en container tas
//!   bort av ett registrerat skript som först kontrollerar etiketten.
//! - **Filer.** `rm` bara på `/run/natlabb/dhcp` och `/run/natlabb/svc` med
//!   filerna där, samt nodernas egen `/etc/netns/<nod>/resolv.conf`; `rmdir`
//!   bara `/run/natlabb` och de två mapparna; `cat` och `tail -n N` läser bara
//!   filer där; `pkill -F` och `pkill -0 -F` bara mot pid-filer där; skrivning
//!   (`tcpdump -w`, fångstfil) bara under hemkatalog, `/tmp`, `/var/tmp`,
//!   `/run/user`, `/run/natlabb`, `/mnt` och `/media`.
//! - **Conntrack.** `conntrack -L` bara inuti en namnrymd; den läser
//!   förbindelserna (liveinfon visar dem) och ändrar inget.
//! - **Kabelegenskaper.** `tc qdisc show dev X`, `tc qdisc del dev X root` och
//!   `tc qdisc replace dev X root netem [delay Nms [Nms]] [loss P%]
//!   [rate Nkbit]`; inget annat av `tc`, och inte på datorns skyddade
//!   gränssnitt.
//! - **Brandvägg.** `nft` får läsa (`nft [-a -n -s -j] list ...`) var som
//!   helst, och i en namnrymd bara läsa in ett helt regelverk som en enda
//!   text (`nft REGELVERK`) eller på stdin (`nft -f -`). Inga lösa kommandon
//!   eller filer, och reglerna får inte använda `include`. I datorns egen
//!   namnrymd får `nft` bara röra port security-tabellerna `bridge
//!   natlabb_ps_N` och bara med de rader planen skriver (en rad i taget
//!   kontrolleras). `dmesg` får bara läsa kärnloggen utan argument
//!   (liveinfon visar de loggade paketen).
//! - **Tjänster.** `nginx` bara som `-c KATALOG/service.conf -p KATALOG/
//!   -e KATALOG/error.log`, `apache2` bara som `-d KATALOG -f
//!   KATALOG/service.conf` och `haproxy` bara som `-f KATALOG/service.conf
//!   -p KATALOG/service.pid -D`, alltid i en tjänstekatalog under
//!   `/run/natlabb/svc`. Deras skript, som skriver konfigurationen och
//!   startsidan, är fast och får bara base64-kodat innehåll och en sådan
//!   katalog. Stoppskriptet är fast och får bara en pid-fil där; det väntar
//!   tills processen har gått innan det återvänder.
//! - **DNS.** Bind9 körs direkt som `/usr/sbin/named -c
//!   KATALOG/service.conf -u root` (AppArmors profil för `named` tillåter
//!   bara filer under `/var/cache/bind`), och dnsmasq som DNS-server bara
//!   med `-C KATALOG/service.conf -x KATALOG/service.pid`. Deras skript,
//!   som skriver konfigurationen och zonfilerna, är fast och får bara en
//!   sådan katalog och base64-kodat innehåll till `service.conf` eller
//!   `zones/NAMN.zone`. Skriptet som skriver nodens `resolv.conf` är fast
//!   och får bara ett giltigt namnrymdsnamn och giltiga adresser; det
//!   skriver bara under `/etc/netns`.
//! - **Databas.** PostgreSQL:s tre skript är fasta. Skriptet som skapar
//!   klustret får en tjänstekatalog, en programkatalog under
//!   `/usr/lib/postgresql/<version>/bin` och base64-kodat innehåll till
//!   `service.conf`, `pg_hba.conf`, `init.sql` och `start.sql`. Startskriptet
//!   får dessutom porten och giltiga databas- och användarnamn, och
//!   stoppskriptet bara en pid-fil i tjänstekatalogen.
//! - **Proxyserver.** Squid och Tinyproxy startas bara av ett fast skript
//!   som får en tjänstekatalog och programmet (`squid` eller `tinyproxy`),
//!   och skriptet som skriver filerna får dessutom bara användaren `proxy`
//!   eller `tinyproxy` och base64-kodat innehåll till `service.conf` eller
//!   `blocked.txt`. Båda har samma stoppskript som de andra tjänsterna.
//! - **VPN-gateway.** WireGuard-tunneln startas och stoppas bara med
//!   `wg-quick up|down KATALOG/wg0.conf` inuti en namnrymd, där katalogen är
//!   en tjänstekatalog under `/run/natlabb/svc`. Skriptet som skriver
//!   konfigurationen är fast och får bara en sådan katalog och base64-kodat
//!   innehåll till `wg0.conf`.
//! - **IPsec.** strongSwan startas bara av ett fast skript som får en
//!   tjänstekatalog under `/run/natlabb/svc` och en av de kända sökvägarna
//!   till `charon` (programmet körs direkt från `/usr/...`). Skriptet som
//!   skriver konfigurationen är fast och får bara en sådan katalog och
//!   base64-kodat innehåll till `strongswan.conf` och `swanctl/swanctl.conf`.
//!   Ett tredje fast skript listar SA:erna och får bara en tjänstekatalog.
//!   Skriptet för certifikaten får för varje gateway en tjänstekatalog, en
//!   identitet (`<namn>.natlabb`) och ett av fyra tillstånd; `openssl` får
//!   inte köras direkt.
//!   Skripten kör `mount --bind` och `nsenter` i charons egen mountnamnrymd,
//!   så `swanctl`, `nsenter` och `mount` får aldrig köras direkt.
//! - **IDS/IPS.** Suricata och Snort startas bara av ett fast skript som får
//!   en tjänstekatalog, programmet (`suricata` eller `snort`), läget (`ids`
//!   eller `ips`) och ett gränssnitt eller en kö. Skriptet som skriver filerna
//!   får bara base64-kodat innehåll till `service.conf` eller `local.rules`, och
//!   kö-skriptet bara handlingen `up` eller `down`, ett könummer och
//!   kopplingen (`forward` eller `local`). De har samma stoppskript som de
//!   andra tjänsterna.
//! - **QEMU.** Bara kända flaggor; diskar, `-cdrom` och `-kernel` måste ligga
//!   under kända kataloger, `-netdev` är `tap` (med `script=no`) eller `user`,
//!   `-serial`/`-monitor` får inte skriva till filer eller nätverk.
//!   Användarens `extra_args` som inte följer det här nekas.

use std::path::Path;
use std::sync::OnceLock;

type R = Result<(), String>;

/// Vad som är skyddat på den här datorn. Egen trait så att testerna slipper
/// beroende av datorns riktiga gränssnitt.
pub trait Host {
    /// `Some(förklaring)` om gränssnittet `name` i datorns namnrymd inte får röras.
    fn protected(&self, name: &str) -> Option<String>;
}

/// Skälet för ett fysiskt nätverkskort som inte bär standardrutten. Ett
/// sådant får kopplas till och från en brygga i labben (noden "Befintligt
/// gränssnitt"), men inte tas bort, stängas av eller få nya adresser.
pub const PHYSICAL: &str = "ett fysiskt nätverkskort";

/// Läser `/sys/class/net` och `/proc/net/route` på riktigt.
pub struct RealHost;

impl Host for RealHost {
    fn protected(&self, name: &str) -> Option<String> {
        if name == "lo" {
            return Some("loopback".into());
        }
        if default_route_devs().iter().any(|d| d == name) {
            return Some("bär datorns standardrutt".into());
        }
        if Path::new("/sys/class/net").join(name).join("device").exists() {
            return Some(PHYSICAL.into());
        }
        None
    }
}

/// Gränssnitten som har en standardrutt (IPv4 och IPv6) i datorns namnrymd.
fn default_route_devs() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(s) = std::fs::read_to_string("/proc/net/route") {
        for l in s.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
                v.push(f[0].to_string());
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for l in s.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 10 && f[0] == "0".repeat(32) && f[1] == "00" {
                v.push(f[9].to_string());
            }
        }
    }
    v
}

/// Får det här kommandot köras som root? `Err` är skälet, på svenska.
pub fn check(argv: &[String]) -> Result<(), String> {
    check_with(argv, &RealHost)
}

/// Som `check` men med en egen uppfattning om vad som är skyddat.
pub fn check_with(argv: &[String], host: &dyn Host) -> Result<(), String> {
    if argv.is_empty() {
        return Err("tomt kommando".into());
    }
    if argv.len() > 512 {
        return Err("för många argument (högst 512)".into());
    }
    for a in argv {
        if a.contains('\0') {
            return Err("argument får inte innehålla NUL-tecken".into());
        }
        if a.len() > 256 * 1024 {
            return Err("ett argument är för långt".into());
        }
    }
    run(Ctx { in_ns: false, host }, argv)
}

#[derive(Clone, Copy)]
struct Ctx<'a> {
    /// Körs kommandot inuti en namnrymd (`ip netns exec`, `ip -n`)?
    in_ns: bool,
    host: &'a dyn Host,
}

// ---------------------------------------------------------------- småkontroller

fn plain(a: &str) -> R {
    if a.len() > 4096 {
        return Err("ett argument är längre än 4096 tecken".into());
    }
    if a.chars().any(|c| matches!(c, '\0' | '\n' | '\r')) {
        return Err("argument får inte innehålla radbrytning".into());
    }
    Ok(())
}

fn plain_all(args: &[String]) -> R {
    args.iter().try_for_each(|a| plain(a))
}

/// `[A-Za-z0-9_.@:-]{1,15}`, utan inledande bindestreck.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '-'))
}

fn need_name(what: &str, s: &str) -> R {
    if name_ok(s) {
        Ok(())
    } else {
        Err(format!(
            "{what} \"{}\" är inget giltigt namn (bokstäver, siffror och _ . @ : -, högst 15 tecken)",
            short(s)
        ))
    }
}

fn short(s: &str) -> String {
    s.chars().take(40).collect()
}

/// Ett ord utan tecken som skalet eller en flagga skulle tolka: för adresser,
/// tal och nyckelord i `ip`, `wg`, `ovs-vsctl` ...
fn tok_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '_' | '.' | ':' | '/' | ',' | '@' | '%' | '=' | '+' | '~' | '-' | '[' | ']'
                )
        })
}

fn need_tok(s: &str) -> R {
    if tok_ok(s) {
        Ok(())
    } else {
        Err(format!(
            "\"{}\" innehåller tecken som inte är tillåtna här",
            short(s)
        ))
    }
}

fn is_num(s: &str) -> bool {
    !s.is_empty() && s.len() <= 10 && s.chars().all(|c| c.is_ascii_digit())
}

fn need_num(what: &str, s: &str) -> R {
    if is_num(s) {
        Ok(())
    } else {
        Err(format!("{what} måste vara ett tal (fick \"{}\")", short(s)))
    }
}

/// Base64-kodat innehåll (tjänsternas konfiguration och startsida).
/// Ett kommando till ett IoT-styrdon.
fn iot_command_ok(s: &str) -> bool {
    matches!(s, "on" | "off" | "lock" | "unlock" | "open" | "close")
}

fn base64_ok(s: &str) -> R {
    if s.is_empty() {
        return Err("innehållet får inte vara tomt".into());
    }
    if s.len() > 200_000 {
        return Err("innehållet är för långt (högst 200 000 tecken)".into());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return Err("innehållet är inte base64-kodat".into());
    }
    Ok(())
}

/// En fil DNS-skriptet får skriva: konfigurationen eller en zonfil.
fn dns_file_ok(name: &str) -> bool {
    name == "service.conf"
        || name == crate::kryptdns::CANARY_FILE
        || name
            .strip_prefix("zones/")
            .and_then(|r| r.strip_suffix(".zone"))
            .is_some_and(crate::dns::domain_ok)
}

fn path_clean(p: &str) -> bool {
    p.starts_with('/')
        && !p.ends_with('/')
        && p.len() <= 1024
        && !p.chars().any(|c| c.is_control())
        && !p
            .split('/')
            .skip(1)
            .any(|c| c.is_empty() || c == ".." || c == ".")
        && !p.contains("/.ssh/")
        && !p.contains("/.gnupg/")
}

const WRITE_DIRS: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/home/",
    "/root/",
    "/run/user/",
    "/run/natlabb/",
    "/mnt/",
    "/media/",
];

/// Här får Nätlabb skriva (fångstfiler, FIFO:r) och köra egna skript.
fn write_path_ok(p: &str) -> bool {
    path_clean(p) && WRITE_DIRS.iter().any(|d| p.starts_with(d))
}

/// Här får diskavbilder, ISO-filer och startfiler ligga.
fn image_path_ok(p: &str) -> bool {
    path_clean(p)
        && (WRITE_DIRS.iter().any(|d| p.starts_with(d))
            || [
                "/var/lib/libvirt/",
                "/var/lib/natlabb/",
                "/usr/share/",
                "/srv/",
                "/opt/",
            ]
            .iter()
            .any(|d| p.starts_with(d)))
}

fn run_path_ok(p: &str) -> bool {
    p.strip_prefix(crate::dhcp::RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|r| !r.is_empty() && path_clean(p) && !p.contains(' '))
}

/// Pid-filen för DHCP-hjälpslingan.
fn apply_pid_ok(p: &str) -> bool {
    run_path_ok(p) && p.ends_with(".apply.pid")
}

/// En fil direkt i en tjänstekatalog för prefixdelegering.
fn pd_file_ok(p: &str) -> bool {
    p.rsplit_once('/').is_some_and(|(dir, name)| {
        crate::pd::dir_ok(dir) && matches!(name, "ra.pid" | "ra.leases" | "ra.log")
    })
}

/// Pid-filerna som prefixdelegeringens stopp får läsa.
fn pd_pid_ok(dir: &str, f: &str) -> bool {
    f.strip_prefix(dir)
        .is_some_and(|r| matches!(r, "/kea.pid" | "/routes.pid" | "/helper.pid" | "/ra.pid"))
        || (crate::dhclient::path_ok(f, ".pid") && f.ends_with(".pd.pid"))
}

/// En pid-fil som `pkill -F` och tjänsterna får röra.
fn pid_path_ok(p: &str) -> bool {
    (run_path_ok(p)
        || crate::dhclient::path_ok(p, ".pid")
        || crate::services::path_ok(p)
        || crate::services::bind_path_ok(p)
        || p.strip_suffix("/service.pid")
            .is_some_and(crate::kryptdns::dir_ok)
        || pd_file_ok(p))
        && p.ends_with(".pid")
}

/// `.deb` som får installeras: under `/tmp`, `/var/tmp` eller i en katalog som
/// heter `natlabb` under en hemkatalog (programmets cachekatalog).
fn deb_path_ok(p: &str) -> bool {
    if !path_clean(p) || !p.ends_with(".deb") || p.contains(' ') {
        return false;
    }
    let name = p.rsplit('/').next().unwrap_or("");
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '~' | ':' | '-'))
    {
        return false;
    }
    p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || ((p.starts_with("/home/") || p.starts_with("/root/"))
            && p.split('/').rev().skip(1).any(|c| c == "natlabb"))
}

fn protect(ctx: Ctx, name: &str, what: &str) -> R {
    if ctx.in_ns {
        return Ok(());
    }
    match ctx.host.protected(name) {
        Some(why) => Err(format!(
            "{name} är skyddat ({why}); {what} på datorns egna gränssnitt, loopback och standardrutten är inte tillåtet"
        )),
        None => Ok(()),
    }
}

/// Som `protect`, men ett fysiskt nätverkskort (som inte bär standardrutten)
/// får kopplas in i en brygga: det är vad noden "Befintligt gränssnitt" gör.
fn protect_attach(ctx: Ctx, name: &str, what: &str) -> R {
    if !ctx.in_ns && ctx.host.protected(name).as_deref() == Some(PHYSICAL) {
        return Ok(());
    }
    protect(ctx, name, what)
}

fn prog_name(p: &str) -> Result<&str, String> {
    const DIRS: [&str; 6] = [
        "/usr/sbin/",
        "/sbin/",
        "/usr/bin/",
        "/bin/",
        "/usr/local/sbin/",
        "/usr/local/bin/",
    ];
    if let Some(rest) = DIRS.iter().find_map(|d| p.strip_prefix(d)) {
        if rest.is_empty() || rest.contains('/') {
            return Err(format!("sökvägen {} är inte ett program", short(p)));
        }
        return Ok(rest);
    }
    if p.contains('/') {
        return Err(format!(
            "programmet {} ligger inte i en tillåten programkatalog",
            short(p)
        ));
    }
    Ok(p)
}

// ---------------------------------------------------------------- huvudväxel

fn run(ctx: Ctx, argv: &[String]) -> R {
    let Some(first) = argv.first() else {
        return Err("tomt kommando efter ip netns exec".into());
    };
    // Det här programmet självt: som RSTP- eller snoopingtjänsten på datorn,
    // eller för att skapa och ta bort simulerade radiokort i en nods namnrymd.
    if *first == crate::rstpd::exe() {
        if argv.get(1).is_some_and(|c| c == crate::wifi::COMMAND) {
            need_ns(ctx, "radiokort")?;
            return if crate::wifi::args_ok(&argv[2..]) {
                Ok(())
            } else {
                Err("wifi-radio tar add eller del och ett radiokort som heter nl-NOD".into())
            };
        }
        if argv.get(1).is_some_and(|c| c == crate::stream::COMMAND) {
            need_ns(ctx, "multicasttestet")?;
            return if crate::stream::args_ok(&argv[2..]) {
                Ok(())
            } else {
                Err("mcast tar recv eller send med grupp, adress, takt och tid inom gränserna".into())
            };
        }
        // Labbtesternas UDP-prov: högst två datagram till en adress och port.
        if let [_, c, rest @ ..] = argv
            && c == crate::labbtest::udp::COMMAND
        {
            need_ns(ctx, "UDP-provet")?;
            return if crate::labbtest::udp::args_ok(rest) {
                Ok(())
            } else {
                Err("udp-prov tar en adress, en port, dns, ntp, syslog eller data och ett märke".into())
            };
        }
        // Gästportalen (se `crate::gastportal`): servern, listan över de
        // inloggade och frånkoppling. Allt i routerns namnrymd.
        if let [_, c, rest @ ..] = argv
            && c == crate::gastportal::COMMAND
        {
            need_ns(ctx, "gästportalen")?;
            return if crate::gastportal::args_ok(rest) {
                Ok(())
            } else {
                Err("gastportal tar server eller visa med en portalkatalog, eller koppla med gränssnitt och adress".into())
            };
        }
        // IoT-agenten: sensorer, styrdon, regelmotorn och kommandon. Allt i
        // en nods namnrymd, och inställningarna läses ur stdin.
        if let [_, c, rest @ ..] = argv
            && c == crate::iot::agent::COMMAND
        {
            need_ns(ctx, "IoT-agenten")?;
            return match rest {
                [op] if op == "device" || op == "motor" => Ok(()),
                [op, topic, payload]
                    if op == "send" && crate::iot::topic_ok(topic, false) && iot_command_ok(payload) =>
                {
                    Ok(())
                }
                _ => Err("iot-agent tar device, motor eller send med ett ämne och ett kommando".into()),
            };
        }
        // Modbus: ett enda anrop från en nods namnrymd (panelens skrivningar
        // och kommandoraden). Servrarna startas bara av det fasta skriptet.
        if let [_, c, op, rest @ ..] = argv
            && c == crate::modbus::agent::COMMAND
        {
            need_ns(ctx, "Modbus-anropet")?;
            let args: Vec<&str> = rest.iter().map(String::as_str).collect();
            return if op == "request" && crate::modbus::agent::parse_request(&args).is_some() {
                Ok(())
            } else {
                Err("modbus-agent tar bara request med adress, port, unit id, tabell, register, las eller skriv och värde".into())
            };
        }
        // IP-telefonen: agenten i telefonens namnrymd tar inga argument, och
        // talet skrivs bara i en telefonkatalog.
        if let [_, c, rest @ ..] = argv
            && c == crate::voip::agent::COMMAND
        {
            need_ns(ctx, "telefonen")?;
            return if rest.is_empty() {
                Ok(())
            } else {
                Err("telefon-agent tar inga argument".into())
            };
        }
        if let [_, c, rest @ ..] = argv
            && c == crate::voip::phone::SOUND_COMMAND
        {
            return match rest {
                [dir, number]
                    if !ctx.in_ns && crate::voip::phone::dir_ok(dir) && crate::voip::number_ok(number) =>
                {
                    Ok(())
                }
                _ => Err("telefon-ljud tar en telefonkatalog och ett nummer".into()),
            };
        }
        // Trafikgeneratorn i en nods namnrymd: inga argument, inställningarna
        // tolkas strikt ur stdin av programmet, som lämnar root.
        if let [_, c, rest @ ..] = argv
            && (c == crate::trafik::SERVER_COMMAND || c == crate::trafik::CLIENT_COMMAND)
        {
            need_ns(ctx, "trafikgeneratorn")?;
            return if rest.is_empty() {
                Ok(())
            } else {
                Err("trafikgeneratorn tar inga argument".into())
            };
        }
        // En VM med ett nätverkssystem (se `crate::vmsys`): QEMU med samma
        // kontroll som annars, och dessutom bara TAP-nätverk och serieporten
        // till övervakaren.
        if argv.get(1).is_some_and(|c| c == crate::vmsys::COMMAND) {
            return vmsys(&argv[2..]);
        }
        // Webbrandväggens logg-program (se `crate::waf`).
        if argv.get(1).is_some_and(|c| c == crate::waf::LOG_COMMAND) {
            return if ctx.in_ns && crate::waf::log_args_ok(&argv[2..]) {
                Ok(())
            } else {
                Err("logg-programmet tar webbrandväggens katalog".into())
            };
        }
        // SIEM:ets insamlare och loggkällor (se `crate::siem`).
        if let Some(c) = argv.get(1).filter(|c| {
            [
                crate::siem::COLLECTOR_COMMAND,
                crate::siem::SOURCE_COMMAND,
                crate::siem::SWITCH_COMMAND,
            ]
            .contains(&c.as_str())
        }) {
            return if crate::siem::args_ok(c, &argv[2..], ctx.in_ns) {
                Ok(())
            } else {
                Err("SIEM-programmen tar bara planens argument".into())
            };
        }
        // Mätvärdena (se `crate::matvarden`).
        if let [_, c, rest @ ..] = argv {
            let checked = match c.as_str() {
                crate::matvarden::EXPORTER_COMMAND => {
                    Some(ctx.in_ns && matches!(rest, [d] if crate::matvarden::exporter_dir_ok(d)))
                }
                crate::matvarden::api::COMMAND => Some(ctx.in_ns && crate::matvarden::api::args_ok(rest)),
                crate::matvarden::grafana::PREPARE_COMMAND => {
                    Some(!ctx.in_ns && crate::matvarden::grafana::prepare_args_ok(rest))
                }
                crate::matvarden::grafana::FORWARD_COMMAND => {
                    Some(!ctx.in_ns && crate::matvarden::grafana::forward_args_ok(rest))
                }
                _ => None,
            };
            if let Some(ok) = checked {
                return if ok {
                    Ok(())
                } else {
                    Err("mätvärdesprogrammen tar bara planens argument".into())
                };
            }
        }
        // SSH-reläet i en enhets namnrymd (se `crate::ssh`).
        if argv.get(1).is_some_and(|c| c == crate::ssh::RELAY_COMMAND) {
            return if ctx.in_ns && crate::ssh::relay_args(&argv[2..]).is_some() {
                Ok(())
            } else {
                Err("ssh-rela körs i en namnrymd med planens argument".into())
            };
        }
        // Reläet som frågar AAA-servrarna åt SSH (se `crate::ssh::relay`).
        if argv.get(1).is_some_and(|c| c == crate::ssh::AAA_COMMAND) {
            return if ctx.in_ns && crate::ssh::aaa_relay_args(&argv[2..]).is_some() {
                Ok(())
            } else {
                Err("ssh-aaa körs i en namnrymd med planens argument".into())
            };
        }
        // TACACS+-servern (se `crate::aaa`).
        if argv.get(1).is_some_and(|c| c == crate::aaa::service::COMMAND) {
            return match &argv[2..] {
                [dir] if ctx.in_ns && crate::services::dir_ok(dir) => Ok(()),
                _ => Err("tacacs-server körs i en namnrymd med en tjänstekatalog".into()),
            };
        }
        // Flödesinsamlaren, exportören och sFlow-reläet (se `crate::flode`).
        if let Some(c) = argv.get(1).filter(|c| {
            [
                crate::flode::COLLECTOR_COMMAND,
                crate::flode::EXPORT_COMMAND,
                crate::flode::RELAY_COMMAND,
            ]
            .contains(&c.as_str())
        }) {
            return if crate::flode::args_ok(c, &argv[2..], ctx.in_ns) {
                Ok(())
            } else {
                Err("flödesprogrammen tar bara planens argument".into())
            };
        }
        if argv.get(1).is_some_and(|c| c == crate::eigrp::COMMAND) {
            // Tjänsten körs alltid i en nods namnrymd: den tar bort rutter
            // med `proto eigrp` där.
            return if crate::eigrp::args_ok(&argv[2..]) && ctx.in_ns {
                Ok(())
            } else {
                Err("EIGRP-tjänsten tar bara planens argument".into())
            };
        }
        if argv.get(1).is_some_and(|c| c == crate::hsrp::COMMAND) {
            // Tjänsten startas i en nods namnrymd, aldrig på datorn själv.
            let ok = crate::hsrp::args_ok(&argv[2..]) && (ctx.in_ns || argv[2] == "stop");
            return if ok {
                Ok(())
            } else {
                Err("HSRP-tjänsten tar bara planens argument".into())
            };
        }
        let ok = !ctx.in_ns
            && match argv.get(1) {
                Some(c) if c == crate::rstpd::COMMAND => crate::rstpd::args_ok(&argv[2..]),
                Some(c) if c == crate::nac::COMMAND => match crate::nac::start_args(&argv[2..]) {
                    Some(a) => {
                        // Vakten byter VLAN på portarna: bara labbets egna.
                        protect(ctx, &a.bridge, "nätåtkomst")?;
                        for d in a.ports.iter().flat_map(|p| p.devs.iter().chain([&p.name])) {
                            protect_attach(ctx, d, "nätåtkomst")?;
                        }
                        true
                    }
                    None => false,
                },
                Some(c) if c == crate::snoop::COMMAND => crate::snoop::args_ok(&argv[2..]),
                Some(c) if c == crate::lldp::COMMAND => crate::lldp::args_ok(&argv[2..]),
                _ => false,
            };
        return if ok {
            Ok(())
        } else {
            Err(
                "natlabb får bara köras som RSTP-, nätåtkomst-, snooping- eller LLDP-tjänsten med planens \
                 argument"
                    .into(),
            )
        };
    }
    let prog = prog_name(first)?;
    let args = &argv[1..];
    match prog {
        // SSH-inloggningar till enhetens loggserver.
        "logger" => {
            need_ns(ctx, "logger")?;
            if crate::ssh::logger_args_ok(args) {
                Ok(())
            } else {
                Err("logger får bara skicka SSH-loggar till en loggserver".into())
            }
        }
        "ip" => ip(ctx, args),
        "bridge" => bridge(ctx, args),
        "ovs-vsctl" => ovs_vsctl(ctx, args),
        "ovs-ofctl" => ovs_ofctl(ctx, args),
        "ovs-appctl" => match args {
            [c, br] if c == "fdb/show" || c == "mdb/show" => need_name("Bryggan", br),
            [c, port] if c == "bond/show" => need_name("Porten", port),
            [c, br] if c == "stp/show" || c == "rstp/show" => need_name("Bryggan", br),
            _ => Err("ovs-appctl får bara visa fdb, bond, stp eller rstp".into()),
        },
        "wireguard-go" => match args {
            [n] => need_name("Gränssnittet", n),
            _ => Err("wireguard-go tar exakt ett gränssnittsnamn".into()),
        },
        "wg" => wg(args),
        "wg-quick" => wg_quick(ctx, args),
        "sysctl" => sysctl(ctx, args),
        // Bara MPLS-modulerna, som inte laddas av sig själva.
        "modprobe" => match args {
            [m] if crate::mpls::MODULES.contains(&m.as_str())
                || ["ip_gre", "nfnetlink_log", "nft_log"].contains(&m.as_str()) =>
            {
                Ok(())
            }
            _ => Err("modprobe får bara ladda MPLS-modulerna, GRE och NFLOG".into()),
        },
        "nft" => nft(ctx, args),
        "conntrack" => conntrack(ctx, args),
        // `dmesg` läser kärnloggen (brandväggens loggade paket). Inga argument,
        // så den kan inte tömma bufferten (`-c`, `-C`) eller ändra nivån (`-n`).
        "dmesg" => match args {
            [] => Ok(()),
            _ => Err(
                "dmesg får bara läsa kärnloggen utan argument (den ändrar inget)".into(),
            ),
        },
        "iptables" | "ip6tables" | "iptables-save" | "ip6tables-save" => {
            need_ns(ctx, prog)?;
            plain_all(args)?;
            if let Some(a) = args.iter().find(|a| matches!(a.as_str(), "-M" | "--modprobe")) {
                return Err(format!("{prog} får inte köras med {a}"));
            }
            Ok(())
        }
        "tcpdump" => tcpdump(args),
        "named" => named(ctx, first, args),
        "dnsmasq" => dnsmasq(ctx, args),
        "dhclient" => dhclient(args),
        "udhcpc" => udhcpc(args),
        "nginx" => nginx(ctx, args),
        "apache2" => apache2(ctx, args),
        "haproxy" => haproxy(ctx, args),
        "pkill" => match args {
            // `-0` frågar bara om processen finns (liveinfon visar om tjänsten kör).
            [z, f, p] if z == "-0" && f == "-F" && pid_path_ok(p) => Ok(()),
            [f, p] if f == "-F" && pid_path_ok(p) => Ok(()),
            // Åtkomstgatewayen läser om sin policy (se `crate::zerotrust`).
            [h, f, p] if h == "-HUP" && f == "-F" && crate::services::path_ok(p) && p.ends_with("/service.pid") => {
                Ok(())
            }
            // dnsmasq avslutas genast vid rivning (se `dhcp::kill_argv`).
            [k, f, p] if k == "-9" && f == "-F" && run_path_ok(p) && p.ends_with(".pid") => Ok(()),
            // Feltestet stoppar en routingdemon i en nods namnrymd.
            [f, p] if f == "-F" && ctx.in_ns && crate::frr::pid_file_ok(p) => Ok(()),
            [z, f, p] if z == "-0" && f == "-F" && ctx.in_ns && crate::frr::pid_file_ok(p) => Ok(()),
            // ... eller kraschar den.
            [k, f, p] if k == "-9" && f == "-F" && ctx.in_ns && crate::frr::pid_file_ok(p) => Ok(()),
            _ => Err(
                "pkill får bara köras som `pkill -F PID-FIL` eller `pkill -0 -F PID-FIL` mot en pid-fil under /run/natlabb/dhcp eller /run/natlabb/svc"
                    .into(),
            ),
        },
        "rm" => rm(args),
        "rmdir" => match args {
            [d]
                if d == crate::dhcp::RUN_PARENT
                    || d == crate::dhcp::RUN_DIR
                    || d == crate::services::RUN_DIR
                    || d == crate::services::RUN_PARENT
                    || d == crate::services::BIND_DIR
                    || d == crate::frr::RUN_DIR
                    || d == crate::vrrp::RUN_DIR
                    || d == crate::wan::RUN_DIR
                    || d == crate::portsecurity::RUN_DIR
                    || d == crate::portsecurity::RUN_PARENT
                    || d == crate::dot1x::RUN_DIR
                    || d == crate::pppoe::RUN_DIR
                    || d == crate::nat64::RUN_DIR
                    || d == crate::wifi::RUN_DIR
                    || d == crate::ad::CLIENT_DIR
                    || crate::portsecurity::path_ok(d)
                    || resolv_dir_ok(d) =>
            {
                Ok(())
            }
            _ => Err(
                "rmdir får bara ta bort Nätlabbs egna tomma mappar och nodens tomma /etc/netns-mapp"
                    .into(),
            ),
        },
        "ping" | "ping6" => ping(args),
        "apt-get" => apt_get(args),
        "dpkg" => match args {
            [f, p] if matches!(f.as_str(), "-i" | "--install") && deb_path_ok(p) => Ok(()),
            _ => Err(
                "dpkg får bara köras som `dpkg -i FIL.deb` (under /tmp eller programmets cachekatalog)"
                    .into(),
            ),
        },
        "env" => env(ctx, args),
        "docker" | "podman" => engine(ctx, prog, args),
        "sh" | "bash" | "dash" => shell(ctx, prog, args),
        p if p.starts_with("qemu-system-")
            && p[12..].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            qemu(args)
        }
        "cat" => match args {
            // DHCP-serverns lånefil och logg samt tjänsternas pid-fil och loggar.
            // Bind9:s logg ligger under /var/cache/bind/natlabb.
            [p] if run_path_ok(p)
                || crate::services::path_ok(p)
                || crate::services::bind_path_ok(p)
                || p.strip_suffix("/state.json").is_some_and(crate::hsrp::dir_ok)
                || p.strip_suffix("/state.json").is_some_and(crate::eigrp::dir_ok) =>
            {
                Ok(())
            }
            [p] if ["/proc/sys/net/", "/proc/net/", "/sys/class/net/"]
                .iter()
                .any(|d| p.starts_with(d))
                && !p.contains("..") =>
            {
                plain(p)
            }
            _ => Err(
                "cat får bara läsa under /run/natlabb/dhcp, /run/natlabb/svc, /proc/sys/net/, /proc/net/ och /sys/class/net/"
                    .into(),
            ),
        },
        "tail" => match args {
            [n, k, p]
                if n == "-n"
                    && k.len() <= 6
                    && k.chars().all(|c| c.is_ascii_digit())
                    && (run_path_ok(p)
                        || crate::services::path_ok(p)
                        || crate::services::bind_path_ok(p)
                        || dot1x_log_ok(p)) =>
            {
                Ok(())
            }
            _ => Err(format!(
                "tail får bara köras som `tail -n N FIL` under {} eller {}",
                crate::dhcp::RUN_DIR,
                crate::services::RUN_DIR
            )),
        },
        "echo" | "true" | "false" => plain_all(args),
        "sleep" => match args {
            [n] if n.len() <= 7 && n.chars().all(|c| c.is_ascii_digit() || c == '.') && !n.is_empty() => {
                Ok(())
            }
            _ => Err("sleep tar ett tal".into()),
        },
        "hostname" if args.is_empty() => Ok(()),
        "hostname" => Err("hostname får inte ändra datorns namn".into()),
        "ifconfig" | "route" | "arp" => {
            need_ns(ctx, prog)?;
            plain_all(args)
        }
        "ethtool" => ethtool(ctx, args),
        "tc" => tc(ctx, args),
        "curl" => curl(args),
        "wget" => wget(args),
        "nc" | "ncat" | "netcat" => {
            plain_all(args)?;
            deny_flags(
                prog,
                args,
                &["-e", "-c", "--exec", "--sh-exec", "--lua-exec", "-X"],
            )
        }
        "traceroute" | "traceroute6" | "tracepath" | "tracepath6" | "arping" | "ss" | "netstat"
        | "nslookup" | "host" | "mtr" | "iperf" | "iperf3" | "telnet" => {
            plain_all(args)?;
            deny_flags(
                prog,
                args,
                &["-F", "--file", "--logfile", "--pidfile", "-K", "--kill"],
            )
        }
        "dig" => {
            plain_all(args)?;
            deny_flags(prog, args, &["-f", "-k"])
        }
        other => Err(format!(
            "programmet \"{}\" är inte i listan över tillåtna program",
            short(other)
        )),
    }
}

fn need_ns(ctx: Ctx, prog: &str) -> R {
    if ctx.in_ns {
        Ok(())
    } else {
        Err(format!(
            "{prog} får bara köras inuti en namnrymd (ip netns exec NS {prog} ...)"
        ))
    }
}

fn deny_flags(prog: &str, args: &[String], deny: &[&str]) -> R {
    for a in args {
        if deny.contains(&a.as_str())
            || deny
                .iter()
                .any(|d| d.starts_with("--") && a.starts_with(&format!("{d}=")))
        {
            return Err(format!("flaggan {a} är inte tillåten för {prog}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- ip

const LINK_TYPES: &[&str] = &[
    "vrf",
    "veth",
    "bridge",
    "vxlan",
    "vlan",
    "wireguard",
    "dummy",
    "macvlan",
    "macvtap",
    "ipvlan",
    "bond",
    "vrf",
    "bridge_slave",
    "bond_slave",
    "gre",
    "macsec",
];

fn ip(ctx: Ctx, args: &[String]) -> R {
    let mut ctx = ctx;
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        match args[i].as_str() {
            "-j" | "-json" | "-s" | "-stats" | "-d" | "-details" | "-4" | "-6" | "-o" | "-oneline"
            | "-br" | "-brief" | "-p" | "-pretty" | "-c" | "-color" | "-a" | "-all" | "-h" | "-human"
            | "-t" | "-ts" => {}
            "-n" | "-netns" => {
                let Some(ns) = args.get(i + 1) else {
                    return Err("ip -n saknar namnrymd".into());
                };
                need_name("Namnrymden", ns)?;
                ctx.in_ns = true;
                i += 1;
            }
            other => return Err(format!("ip-flaggan {} är inte tillåten", short(other))),
        }
        i += 1;
    }
    let Some(obj) = args.get(i) else {
        return Err("ip behöver ett objekt (link, addr, route, neigh, netns, tuntap)".into());
    };
    let rest = &args[i + 1..];
    match obj.as_str() {
        "netns" | "ne" | "netn" => ip_netns(ctx, rest),
        "link" | "l" | "li" | "lin" => ip_link(ctx, rest),
        "addr" | "address" | "a" | "ad" | "add" | "addre" => ip_addr(ctx, rest),
        "route" | "r" | "ro" | "rou" | "rout" => ip_route(ctx, rest),
        "neigh" | "neighbor" | "neighbour" | "n" | "nei" | "neig" => ip_neigh(ctx, rest),
        "tuntap" | "tap" => ip_tuntap(ctx, rest),
        "rule" => ip_rule(ctx, rest),
        // Avsändaren på SRv6:s yttre huvud.
        "sr" => match rest {
            [t, s, a]
                if ctx.in_ns && t == "tunsrc" && s == "set" && a.parse::<std::net::Ipv6Addr>().is_ok() =>
            {
                Ok(())
            }
            _ => Err("ip sr får bara sätta tunsrc till en IPv6-adress i en namnrymd".into()),
        },
        other => Err(format!("ip {} är inte tillåtet", short(other))),
    }
}

fn ip_netns(ctx: Ctx, args: &[String]) -> R {
    let Some(verb) = args.first() else {
        return Ok(());
    };
    let rest = &args[1..];
    match verb.as_str() {
        "list" | "ls" | "show" | "list-id" | "monitor" if rest.is_empty() => Ok(()),
        "add" | "del" | "delete" => match rest {
            [ns] => need_name("Namnrymden", ns),
            _ => Err(format!("ip netns {verb} tar exakt ett namn")),
        },
        "identify" | "pids" => plain_all(rest).and_then(|_| rest.iter().try_for_each(|a| need_tok(a))),
        "exec" => {
            let Some(ns) = rest.first() else {
                return Err("ip netns exec saknar namnrymd".into());
            };
            need_name("Namnrymden", ns)?;
            let inner = &rest[1..];
            if inner.is_empty() {
                return Err("ip netns exec saknar kommando".into());
            }
            run(Ctx { in_ns: true, ..ctx }, inner)
        }
        other => Err(format!("ip netns {} är inte tillåtet", short(other))),
    }
}

/// Verifierar nyckelord och namn i en lista med `ip link add/set`-argument.
fn link_opts(args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        need_tok(a)?;
        match a {
            "name" | "dev" | "link" | "master" => {
                let v = args.get(i + 1).ok_or_else(|| format!("{a} saknar värde"))?;
                need_name("Gränssnittet", v)?;
                i += 1;
            }
            "netns" => {
                let v = args.get(i + 1).ok_or("netns saknar värde")?;
                if !is_num(v) {
                    need_name("Namnrymden", v)?;
                }
                i += 1;
            }
            "type" => {
                let v = args.get(i + 1).ok_or("type saknar värde")?;
                if !LINK_TYPES.contains(&v.as_str()) {
                    return Err(format!("länktypen \"{}\" är inte tillåten", short(v)));
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Gränssnittet ett `ip`-kommando gäller: `dev NAMN` eller första ordet.
fn target_dev(args: &[String]) -> Result<&str, String> {
    let name = match args.first().map(String::as_str) {
        Some("dev") => args.get(1),
        _ => args.first(),
    };
    let Some(n) = name else {
        return Err("kommandot saknar gränssnitt".into());
    };
    need_name("Gränssnittet", n)?;
    Ok(n)
}

/// Värdet efter `dev` i en lista, om det finns.
fn dev_of(args: &[String]) -> Option<&str> {
    args.iter()
        .position(|a| a == "dev")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn ip_link(ctx: Ctx, args: &[String]) -> R {
    let verb = args.first().map(String::as_str).unwrap_or("show");
    let rest = if args.is_empty() { args } else { &args[1..] };
    match verb {
        "show" | "list" | "ls" => link_opts(rest),
        "add" => {
            link_opts(rest)?;
            if !rest.iter().any(|a| a == "type") {
                return Err("ip link add saknar type".into());
            }
            if rest.iter().any(|a| a == "vrf") {
                return ip_vrf_add(ctx, rest);
            }
            if rest.iter().any(|a| a == "gre") {
                return ip_gre_add(ctx, rest);
            }
            Ok(())
        }
        "del" | "delete" => {
            let n = target_dev(rest)?;
            link_opts(rest)?;
            if n == "lo" {
                return Err("lo får aldrig tas bort".into());
            }
            protect(ctx, n, "ip link del")
        }
        "set" => {
            let n = target_dev(rest)?;
            link_opts(if rest.first().map(String::as_str) == Some("dev") {
                &rest[2..]
            } else {
                &rest[1..]
            })?;
            let tail: Vec<&str> = if rest.first().map(String::as_str) == Some("dev") {
                rest[2..].iter().map(String::as_str).collect()
            } else {
                rest[1..].iter().map(String::as_str).collect()
            };
            // Koppla in eller ur en brygga och slå på: tillåtet för ett
            // fysiskt kort som användaren lagt in som "Befintligt gränssnitt".
            let attach = matches!(
                tail.as_slice(),
                ["master", _] | ["nomaster"] | ["up"] | ["master", _, "up"]
            );
            if attach {
                protect_attach(ctx, n, "ip link set")
            } else {
                protect(ctx, n, "ip link set")
            }
        }
        other => Err(format!("ip link {} är inte tillåtet", short(other))),
    }
}

/// En GRE-tunnel skapas bara i en namnrymd, i de former planen skriver:
/// punkt till punkt (GRE) eller flera motparter på ett gränssnitt (DMVPN).
fn ip_gre_add(ctx: Ctx, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    need_ns(ctx, "en GRE-tunnel")?;
    let (name, rest) = match a.as_slice() {
        [
            "name",
            name,
            "type",
            "gre",
            "local",
            local,
            "remote",
            remote,
            "ttl",
            ttl,
            rest @ ..,
        ] => {
            for ip in [local, remote] {
                if ip.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err("GRE-tunnelns ändar ska vara IPv4-adresser".into());
                }
            }
            (name, (*ttl, rest))
        }
        ["name", name, "type", "gre", "dev", dev, "ttl", ttl, rest @ ..] => {
            need_name("Gränssnittet", dev)?;
            (name, (*ttl, rest))
        }
        _ => {
            return Err(
                "en GRE-tunnel skapas som `ip link add name NAMN type gre local A remote B ttl T [key N]`"
                    .into(),
            );
        }
    };
    if !crate::gre::name_ok(name) {
        return Err(format!("GRE-tunneln får inte heta {}", short(name)));
    }
    let (ttl, rest) = rest;
    if ttl.parse::<u8>().is_err() {
        return Err("GRE-tunnelns TTL ska vara 0 till 255".into());
    }
    match rest {
        [] => Ok(()),
        ["key", key] if key.parse::<u32>().is_ok() => Ok(()),
        _ => Err("GRE-tunneln tar bara en nyckel efter TTL".into()),
    }
}

/// En VRF skapas bara i en namnrymd, i den form planen skriver och med ett
/// tabellnummer ur VRF:ernas område.
fn ip_vrf_add(ctx: Ctx, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let ["name", name, "type", "vrf", "table", table] = a.as_slice() else {
        return Err("en VRF skapas som `ip link add name NAMN type vrf table NUMMER`".into());
    };
    need_ns(ctx, "en VRF")?;
    crate::vrf::check_name(name)?;
    let range = crate::vrf::FIRST_TABLE..=crate::vrf::LAST_TABLE;
    if !table.parse::<u32>().is_ok_and(|t| range.contains(&t)) {
        return Err(format!("VRF-tabellen {} är inte tillåten", short(table)));
    }
    Ok(())
}

fn ip_addr(ctx: Ctx, args: &[String]) -> R {
    let verb = args.first().map(String::as_str).unwrap_or("show");
    let rest = if args.is_empty() { args } else { &args[1..] };
    let toks = |a: &[String]| -> R {
        for (i, t) in a.iter().enumerate() {
            need_tok(t)?;
            if t == "dev" || t == "master" {
                need_name("Gränssnittet", a.get(i + 1).ok_or("dev saknar värde")?)?;
            }
        }
        Ok(())
    };
    match verb {
        "show" | "list" | "ls" => toks(rest),
        "dev" | "up" | "scope" | "to" | "label" | "type" | "master" | "vrf" => toks(args),
        "add" | "del" | "delete" | "replace" | "change" => {
            toks(rest)?;
            let d = dev_of(rest).ok_or("ip addr kräver dev NAMN")?;
            protect(ctx, d, &format!("ip addr {verb}"))
        }
        "flush" => {
            toks(rest)?;
            let d = dev_of(rest).ok_or("ip addr flush kräver dev NAMN (annars töms alla gränssnitt)")?;
            protect(ctx, d, "ip addr flush")
        }
        other => Err(format!("ip addr {} är inte tillåtet", short(other))),
    }
}

/// `ip rule`: läsa var som helst, men lägga till och ta bort bara i en
/// namnrymd och bara i de former planen skriver (egna tabeller och
/// prioriteter).
fn ip_rule(ctx: Ctx, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let rest = match a.as_slice() {
        [] => return Ok(()),
        ["show" | "list" | "ls", rest @ ..] => {
            return rest.iter().try_for_each(|t| need_tok(t));
        }
        ["add" | "del", rest @ ..] => rest,
        _ => return Err("ip rule tar show, add eller del".into()),
    };
    need_ns(ctx, "ip rule")?;
    let bad = || "den här formen av ip rule är inte tillåten".to_string();
    let number = |v: &str, range: std::ops::Range<u32>| v.parse::<u32>().is_ok_and(|n| range.contains(&n));
    let policy = crate::wan::POLICY_TABLE..crate::wan::POLICY_TABLE + crate::wan::MAX_TABLES;
    let routemap =
        crate::wan::routemap::PRIO_ROUTEMAP..crate::wan::routemap::PRIO_ROUTEMAP + crate::wan::MAX_TABLES;
    let marks = crate::wan::policy::DSCP_MARK..crate::wan::policy::DSCP_MARK + 64;
    let ports = |v: &str| {
        let (a, b) = v.split_once('-').unwrap_or((v, v));
        number(a, 1..65536) && number(b, 1..65536) && a.parse::<u32>().ok() <= b.parse::<u32>().ok()
    };
    let uplink = crate::wan::UPLINK_TABLE..crate::wan::UPLINK_TABLE + crate::wan::MAX_UPLINKS as u32;
    let classes = crate::sdwan::BASE..crate::sdwan::BASE + crate::sdwan::MAX_CLASSES as u32;
    let class_prio = crate::sdwan::PRIO..crate::sdwan::PRIO + crate::sdwan::MAX_CLASSES as u32;
    // `nop` är ankaret efter route-mapens hopp.
    let (rest, nop) = match rest.split_last() {
        Some((&"nop", head)) => (head, true),
        _ => (rest, false),
    };
    if rest.len() % 2 != 0 {
        return Err(bad());
    }
    let (mut prio, mut table) = (false, nop);
    for pair in rest.chunks(2) {
        let (key, value) = (pair[0], pair[1]);
        let ok = match key {
            "priority" => {
                prio = number(value, routemap.clone())
                    || number(value, class_prio.clone())
                    || number(value, crate::wan::PRIO_MAIN..crate::wan::PRIO_SOURCE + 100);
                prio
            }
            "goto" => {
                table = number(value, routemap.clone());
                table
            }
            "from" | "to" => {
                let (ip, len) = value.split_once('/').map_or((value, None), |(i, l)| (i, Some(l)));
                ip.parse::<std::net::IpAddr>().is_ok() && len.is_none_or(|l| number(l, 0..129))
            }
            "iif" => crate::frr::iface_name_ok(value),
            "fwmark" => {
                number(value, uplink.clone())
                    || number(value, marks.clone())
                    || number(value, classes.clone())
            }
            "ipproto" => matches!(value, "tcp" | "udp" | "icmp" | "ipv6-icmp"),
            "sport" | "dport" => ports(value),
            "table" => {
                table = value == "main"
                    || number(value, policy.clone())
                    || number(value, uplink.clone())
                    || number(value, classes.clone());
                table
            }
            "suppress_prefixlength" => value == "0",
            _ => false,
        };
        if !ok {
            return Err(bad());
        }
    }
    // Utan egen prioritet och tabell träffar `del` andra regler.
    if prio && table { Ok(()) } else { Err(bad()) }
}

fn is_default_dest(t: &str) -> bool {
    matches!(
        t,
        "default"
            | "0.0.0.0/0"
            | "0/0"
            | "::/0"
            | "0.0.0.0"
            | "::"
            | "0.0.0.0/1"
            | "128.0.0.0/1"
            | "::/1"
            | "8000::/1"
    )
}

fn ip_route(ctx: Ctx, args: &[String]) -> R {
    let verb = args.first().map(String::as_str).unwrap_or("show");
    let known = matches!(
        verb,
        "show" | "list" | "ls" | "get" | "flush" | "add" | "del" | "delete" | "replace" | "change" | "append"
    );
    // Utan verb (`ip route`, `ip route 10.0.0.0/24`) är det `show`.
    let (verb, rest) = if known && !args.is_empty() {
        (verb, &args[1..])
    } else {
        ("show", args)
    };
    for (i, t) in rest.iter().enumerate() {
        need_tok(t)?;
        if matches!(t.as_str(), "dev" | "oif" | "iif") {
            need_name("Gränssnittet", rest.get(i + 1).ok_or("dev saknar värde")?)?;
        }
    }
    if matches!(verb, "show" | "list" | "ls" | "get") {
        return Ok(());
    }
    if ctx.in_ns {
        return Ok(());
    }
    // Datorns egen namnrymd.
    if rest.iter().any(|t| t == "seg6" || t == "seg6local") {
        return Err("SRv6-rutter får bara läggas i en namnrymd".into());
    }
    if let Some(t) = rest.iter().find(|t| is_default_dest(t)) {
        return Err(format!(
            "ip route {verb} {t} i datorns namnrymd skulle ändra standardrutten; kör det inuti en namnrymd"
        ));
    }
    if verb == "flush" {
        let d = dev_of(rest).ok_or("ip route flush i datorns namnrymd kräver dev NAMN")?;
        return protect(ctx, d, "ip route flush");
    }
    if let Some(d) = dev_of(rest) {
        protect(ctx, d, &format!("ip route {verb}"))?;
    }
    Ok(())
}

fn ip_neigh(ctx: Ctx, args: &[String]) -> R {
    let verb = args.first().map(String::as_str).unwrap_or("show");
    let rest = if args.is_empty() { args } else { &args[1..] };
    for (i, t) in rest.iter().enumerate() {
        need_tok(t)?;
        if t == "dev" {
            need_name("Gränssnittet", rest.get(i + 1).ok_or("dev saknar värde")?)?;
        }
    }
    match verb {
        "show" | "list" | "ls" | "get" => Ok(()),
        "add" | "del" | "delete" | "replace" | "change" | "append" | "flush" => {
            let d = dev_of(rest);
            if verb == "flush" && d.is_none() && !ctx.in_ns {
                return Err("ip neigh flush i datorns namnrymd kräver dev NAMN".into());
            }
            match d {
                Some(d) => protect(ctx, d, &format!("ip neigh {verb}")),
                None => Ok(()),
            }
        }
        other if rest.is_empty() && tok_ok(other) => Ok(()),
        other => Err(format!("ip neigh {} är inte tillåtet", short(other))),
    }
}

fn ip_tuntap(ctx: Ctx, args: &[String]) -> R {
    let verb = args.first().map(String::as_str).unwrap_or("show");
    let rest = if args.is_empty() { args } else { &args[1..] };
    for (i, t) in rest.iter().enumerate() {
        need_tok(t)?;
        if t == "dev" {
            need_name("Gränssnittet", rest.get(i + 1).ok_or("dev saknar värde")?)?;
        }
    }
    match verb {
        "show" | "list" | "ls" => Ok(()),
        "add" | "del" | "delete" => {
            let d = dev_of(rest).ok_or("ip tuntap kräver dev NAMN")?;
            if !rest.iter().any(|a| a == "mode") {
                return Err("ip tuntap kräver mode tap eller tun".into());
            }
            protect(ctx, d, &format!("ip tuntap {verb}"))
        }
        other => Err(format!("ip tuntap {} är inte tillåtet", short(other))),
    }
}

fn bridge(ctx: Ctx, args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        if !matches!(args[i].as_str(), "-s" | "-d" | "-j" | "-p" | "-o" | "-n") {
            return Err(format!("bridge-flaggan {} är inte tillåten", short(&args[i])));
        }
        i += 1;
    }
    let obj = match args.get(i).map(String::as_str) {
        Some(o @ ("fdb" | "link" | "vlan" | "mdb")) => o,
        _ => return Err("bridge får bara visa fdb, link, vlan eller mdb".into()),
    };
    i += 1;
    if obj == "link" && args.get(i).map(String::as_str) == Some("set") {
        return bridge_link_set(ctx, &args[i + 1..]);
    }
    if matches!(args.get(i).map(String::as_str), Some("show" | "list")) {
        i += 1;
    } else if obj == "vlan" {
        return bridge_vlan(ctx, &args[i..]);
    }
    // `bridge mdb add dev BR port PORT grp GRUPP permanent`: en fast grupp.
    if obj == "mdb" && args.get(i - 1).map(String::as_str) != Some("show") && i < args.len() {
        let a: Vec<&str> = args[i..].iter().map(String::as_str).collect();
        if let ["add", "dev", br, "port", port, "grp", group, "permanent"] = a.as_slice() {
            need_name("Bryggan", br)?;
            need_name("Porten", port)?;
            crate::mcast::group_ok(group).ok_or("bridge mdb: ogiltig multicastgrupp")?;
            return protect(ctx, br, "bridge mdb add");
        }
        if matches!(a.first(), Some(&("add" | "del" | "replace" | "flush"))) {
            return Err("bridge mdb får bara lägga in en fast grupp".into());
        }
    }
    let rest = &args[i..];
    for (k, t) in rest.iter().enumerate() {
        need_tok(t)?;
        if matches!(t.as_str(), "dev" | "br") {
            need_name("Gränssnittet", rest.get(k + 1).ok_or("saknar värde")?)?;
        }
    }
    Ok(())
}

/// `bridge link set dev PORT cost|priority N`: spanning tree på en port.
fn bridge_link_set(ctx: Ctx, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        // En VXLAN-port med EVPN ska inte lära sig adresser själv.
        ["dev", dev, "learning", "off"] => {
            need_name("Gränssnittet", dev)?;
            need_ns(ctx, "bridge link set learning")?;
            protect(ctx, dev, "bridge link set")
        }
        ["dev", dev, "neigh_suppress", "on"] => {
            need_name("Gränssnittet", dev)?;
            need_ns(ctx, "bridge link set neigh_suppress")?;
            protect(ctx, dev, "bridge link set")
        }
        ["dev", dev, "fastleave", "on"] => {
            need_name("Gränssnittet", dev)?;
            protect(ctx, dev, "bridge link set")
        }
        ["dev", dev, "cost" | "priority", n] => {
            need_name("Gränssnittet", dev)?;
            need_num("Värdet", n)?;
            protect(ctx, dev, "bridge link set")
        }
        _ => Err("bridge link set får bara sätta cost eller priority på en port".into()),
    }
}

/// `bridge vlan add|del dev PORT vid N [pvid] [untagged]`: VLAN på en port i
/// en labbrygga. Datorns egna kort skyddas, som för `ip link set`.
fn bridge_vlan(ctx: Ctx, args: &[String]) -> R {
    let Some(verb) = args.first() else {
        // `bridge vlan` utan verb visar tabellen.
        return Ok(());
    };
    if !matches!(verb.as_str(), "add" | "del" | "delete") {
        return Err(format!("bridge vlan {} är inte tillåtet", short(verb)));
    }
    let (mut dev, mut vid) = (None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "dev" => {
                let v = args.get(i + 1).ok_or("dev saknar värde")?;
                need_name("Gränssnittet", v)?;
                dev = Some(v.as_str());
                i += 1;
            }
            "vid" => {
                let v = args.get(i + 1).ok_or("vid saknar värde")?;
                let id: u16 = v
                    .parse()
                    .map_err(|_| format!("VLAN-id {} är ogiltigt", short(v)))?;
                if !(1..=4094).contains(&id) {
                    return Err(format!("VLAN-id {id} måste vara mellan 1 och 4094"));
                }
                vid = Some(id);
                i += 1;
            }
            "pvid" | "untagged" | "self" | "master" => {}
            other => {
                return Err(format!("bridge vlan {verb}: {} är inte tillåtet", short(other)));
            }
        }
        i += 1;
    }
    let Some(dev) = dev else {
        return Err(format!("bridge vlan {verb} kräver dev NAMN"));
    };
    if vid.is_none() {
        return Err(format!("bridge vlan {verb} kräver vid N"));
    }
    protect(ctx, dev, &format!("bridge vlan {verb}"))
}

// ---------------------------------------------------------------- Open vSwitch och WireGuard

fn ovs_vsctl(ctx: Ctx, args: &[String]) -> R {
    // Portspeglingens `Mirror`-poster: exakt planens form.
    if let Some((br, ports)) = crate::span::parse_ovs(args) {
        protect(ctx, &br, "ovs-vsctl")?;
        return ports
            .iter()
            .try_for_each(|p| protect_attach(ctx, p, "portspeglingen"));
    }
    // sFlow till flödesinsamlaren: exakt planens form.
    if let Some(br) = crate::flode::parse_sflow(args) {
        return protect(ctx, &br, "ovs-vsctl");
    }
    for seg in args.split(|a| a == "--") {
        let mut s = seg;
        while let Some(f) = s.first() {
            if !f.starts_with("--") {
                break;
            }
            let ok = matches!(
                f.as_str(),
                "--may-exist" | "--if-exists" | "--no-wait" | "--bare" | "--no-headings"
            ) || (["--format=", "--columns=", "--timeout="]
                .iter()
                .any(|p| f.starts_with(p))
                && tok_ok(&f[2..]));
            if !ok {
                return Err(format!("ovs-vsctl-flaggan {} är inte tillåten", short(f)));
            }
            s = &s[1..];
        }
        let Some(verb) = s.first() else { continue };
        let rest = &s[1..];
        let table_ok = |t: &str| {
            matches!(
                t.to_ascii_lowercase().as_str(),
                "bridge" | "port" | "interface" | "open_vswitch"
            )
        };
        match verb.as_str() {
            "show" | "list-br" if rest.is_empty() => {}
            "list-ports" | "list-ifaces" | "br-exists" | "port-to-br" | "iface-to-br" => match rest {
                [n] => need_name("Namnet", n)?,
                _ => return Err(format!("ovs-vsctl {verb} tar ett namn")),
            },
            "add-br" => {
                let n = rest.first().ok_or("add-br saknar namn")?;
                need_name("Bryggan", n)?;
                protect(ctx, n, "ovs-vsctl add-br")?;
                rest[1..].iter().try_for_each(|a| need_tok(a))?;
            }
            "del-br" => match rest {
                [n] => {
                    need_name("Bryggan", n)?;
                    protect(ctx, n, "ovs-vsctl del-br")?;
                }
                _ => return Err("del-br tar exakt ett namn".into()),
            },
            "add-port" => {
                let [br, port, opts @ ..] = rest else {
                    return Err("add-port tar brygga och port".into());
                };
                need_name("Bryggan", br)?;
                need_name("Porten", port)?;
                protect_attach(ctx, port, "ovs-vsctl add-port")?;
                opts.iter().try_for_each(|a| need_tok(a))?;
            }
            "add-bond" => {
                let [br, bond, opts @ ..] = rest else {
                    return Err("add-bond tar brygga, port och gränssnitt".into());
                };
                need_name("Bryggan", br)?;
                need_name("Porten", bond)?;
                let members: Vec<&String> = opts.iter().take_while(|a| !a.contains('=')).collect();
                if members.len() < 2 {
                    return Err("add-bond behöver minst två gränssnitt".into());
                }
                for m in &members {
                    need_name("Gränssnittet", m)?;
                    protect_attach(ctx, m, "ovs-vsctl add-bond")?;
                }
                opts[members.len()..].iter().try_for_each(|a| need_tok(a))?;
            }
            "del-port" => {
                let (br, port) = match rest {
                    [p] => (None, p),
                    [b, p] => (Some(b), p),
                    _ => return Err("del-port tar [brygga] port".into()),
                };
                if let Some(b) = br {
                    need_name("Bryggan", b)?;
                }
                need_name("Porten", port)?;
                protect_attach(ctx, port, "ovs-vsctl del-port")?;
            }
            "list" | "find" | "get" => {
                let t = rest.first().ok_or("saknar tabell")?;
                if !table_ok(t) {
                    return Err(format!("ovs-vsctl-tabellen \"{}\" är inte tillåten", short(t)));
                }
                rest[1..].iter().try_for_each(|a| need_tok(a))?;
            }
            "set" => {
                let [t, rec, cols @ ..] = rest else {
                    return Err("set tar tabell, post och kolumner".into());
                };
                if !table_ok(t) || t.eq_ignore_ascii_case("open_vswitch") {
                    return Err(format!(
                        "ovs-vsctl set på tabellen \"{}\" är inte tillåtet",
                        short(t)
                    ));
                }
                need_name("Posten", rec)?;
                if cols.is_empty() {
                    return Err("set saknar kolumner".into());
                }
                cols.iter().try_for_each(|a| need_tok(a))?;
            }
            other => return Err(format!("ovs-vsctl {} är inte tillåtet", short(other))),
        }
    }
    Ok(())
}

/// `ovs-ofctl` får lägga till och ta bort Nätlabbs egna flöden i en brygga
/// som inte är skyddad, och läsa flöden. Flödena känns igen på Nätlabbs kaka
/// ([`crate::portsecurity::OVS_COOKIE`]), så att ett flöde som någon annan
/// lagt in inte kan ändras eller tas bort av misstag.
fn ovs_ofctl(ctx: Ctx, args: &[String]) -> R {
    let (verb, rest) = args
        .split_first()
        .ok_or("ovs-ofctl saknar kommando (add-flow, del-flows eller dump-flows)")?;
    match verb.as_str() {
        "add-flow" => {
            let [br, flow] = rest else {
                return Err("ovs-ofctl add-flow tar en brygga och ett flöde".into());
            };
            need_name("Bryggan", br)?;
            protect(ctx, br, "ovs-ofctl add-flow")?;
            if crate::dot1x::flow_ok(flow) || crate::snoop::flow_ok(flow) {
                return Ok(());
            }
            ovs_flow(flow)
        }
        "del-flows" => {
            let (br, flow) = match rest {
                [b] => (b, None),
                [b, f] => (b, Some(f)),
                _ => return Err("ovs-ofctl del-flows tar en brygga och Nätlabbs kaka".into()),
            };
            need_name("Bryggan", br)?;
            protect(ctx, br, "ovs-ofctl del-flows")?;
            match flow {
                Some(f)
                    if ovs_clear_flow(f)
                        || crate::dot1x::flow_filter_ok(f)
                        || *f == crate::snoop::clear_filter() =>
                {
                    Ok(())
                }
                Some(_) => Err("ovs-ofctl del-flows får bara ta bort Nätlabbs flöden (kaka \
                     `cookie=0x4e41544c00000000/0xffffffff00000000`)"
                    .into()),
                None => {
                    Err("ovs-ofctl del-flows måste ange Nätlabbs kaka, annars tas andras flöden bort".into())
                }
            }
        }
        // Fragmentläget som RA Guard och DHCPv6 Guard behöver.
        "set-frags" => match rest {
            [br, mode] if mode == "nx-match" => {
                need_name("Bryggan", br)?;
                protect(ctx, br, "ovs-ofctl set-frags")
            }
            _ => Err("ovs-ofctl set-frags tar en brygga och nx-match".into()),
        },
        "show" => match rest {
            [br] => need_name("Bryggan", br),
            _ => Err("ovs-ofctl show tar en brygga".into()),
        },
        // Läsa flöden ändrar inget (liveinfon använder det).
        "--names" => match rest {
            [d, br] if d == "dump-flows" => need_name("Bryggan", br),
            _ => Err("ovs-ofctl --names får bara visa en bryggas flöden".into()),
        },
        "dump-flows" => match rest {
            [br] => need_name("Bryggan", br),
            _ => Err("ovs-ofctl dump-flows tar en brygga".into()),
        },
        other => Err(format!("ovs-ofctl {} är inte tillåtet", short(other))),
    }
}

/// Kakan i `cookie=0x.../0x...` är Nätlabbs (de övre bitarna).
fn ovs_cookie(s: &str) -> bool {
    let Some(h) = s.strip_prefix("0x") else {
        return false;
    };
    !h.is_empty()
        && h.len() <= 16
        && h.chars().all(|c| c.is_ascii_hexdigit())
        && u64::from_str_radix(h, 16)
            .is_ok_and(|v| v & crate::portsecurity::OVS_COOKIE_MASK == crate::portsecurity::OVS_COOKIE)
}

/// Städkommandot tar bort exakt Nätlabbs flöden, alltså kakan med mask.
fn ovs_clear_flow(flow: &str) -> bool {
    flow == format!(
        "cookie={:#x}/{:#x}",
        crate::portsecurity::OVS_COOKIE,
        crate::portsecurity::OVS_COOKIE_MASK
    )
}

/// Delar en åtgärdslista vid kommatecken utanför parenteser.
fn ovs_split(s: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    out.push(&s[start..]);
    Some(out)
}

/// Ett helt flöde som Nätlabbs port security skriver.
fn ovs_flow(flow: &str) -> R {
    if flow.len() > 4096 {
        return Err("flödet är för långt".into());
    }
    if flow.chars().any(char::is_control) {
        return Err("flödet får inte innehålla styrtecken".into());
    }
    let Some((matches, actions)) = flow.split_once(' ') else {
        return Err("flödet saknar åtgärder (` actions=...`)".into());
    };
    let Some(actions) = actions.strip_prefix("actions=") else {
        return Err("flödet måste ha `actions=` efter matchningen".into());
    };
    let items: Vec<&str> = matches.split(',').collect();
    let Some(c) = items.first().and_then(|s| s.strip_prefix("cookie=")) else {
        return Err("flödet måste börja med Nätlabbs kaka".into());
    };
    if !ovs_cookie(c) {
        return Err(format!("flödet \"{}\" har inte Nätlabbs kaka", short(flow)));
    }
    for it in &items[1..] {
        if !ovs_match(it) {
            return Err(format!(
                "flödesfältet \"{}\" är inte tillåtet i ett Nätlabbs-flöde",
                short(it)
            ));
        }
    }
    let Some(actions) = ovs_split(actions) else {
        return Err("flödets åtgärder har obalanserade parenteser".into());
    };
    if actions.iter().any(|a| a.is_empty()) {
        return Err("flödets åtgärder får inte vara tomma".into());
    }
    for a in actions {
        if !ovs_action(a) {
            return Err(format!(
                "åtgärden \"{}\" är inte tillåten i ett Nätlabbs-flöde",
                short(a)
            ));
        }
    }
    Ok(())
}

/// Ett matchningsfält som port security använder.
fn ovs_match(it: &str) -> bool {
    if let Some(n) = it.strip_prefix("table=") {
        return n.parse::<u16>().is_ok_and(|t| {
            t == 0 || t == crate::portsecurity::OVS_PORT_TABLE || t == crate::portsecurity::OVS_VERDICT_TABLE
        });
    }
    if let Some(n) = it.strip_prefix("priority=") {
        return n.parse::<u16>().is_ok();
    }
    if let Some(n) = it.strip_prefix("in_port=") {
        return name_ok(n);
    }
    if let Some(m) = it.strip_prefix("dl_src=") {
        return crate::model::mac_ok(m);
    }
    it == "reg0=0"
}

/// En åtgärd som port security använder, även `learn(...)`.
fn ovs_action(a: &str) -> bool {
    if matches!(a, "drop" | "NORMAL" | "load:1->NXM_NX_REG0[0]") {
        return true;
    }
    if a == format!("goto_table:{}", crate::portsecurity::OVS_VERDICT_TABLE)
        || a == format!("resubmit(,{})", crate::portsecurity::OVS_PORT_TABLE)
        || a == format!("resubmit(,{})", crate::portsecurity::OVS_VERDICT_TABLE)
    {
        return true;
    }
    a.strip_prefix("learn(")
        .and_then(|r| r.strip_suffix(')'))
        .is_some_and(ovs_learn)
}

/// Argumenten i Nätlabbs `learn(...)`.
fn ovs_learn(s: &str) -> bool {
    let Some(items) = ovs_split(s) else {
        return false;
    };
    let (mut table, mut cookie, mut port, mut src) = (false, false, false, false);
    for it in items {
        if it == format!("table={}", crate::portsecurity::OVS_PORT_TABLE) {
            table = true;
        } else if let Some(c) = it.strip_prefix("cookie=") {
            if !ovs_cookie(c) {
                return false;
            }
            cookie = true;
        } else if let Some(n) = it.strip_prefix("in_port=") {
            if !name_ok(n) {
                return false;
            }
            port = true;
        } else if it == "dl_src" {
            src = true;
        } else if it == "priority=100" || it == "load:1->NXM_NX_REG0[0]" || it == "result_dst=NXM_NX_REG0[0]"
        {
        } else if let Some(n) = it.strip_prefix("idle_timeout=") {
            if n.parse::<u32>().ok() != Some(crate::portsecurity::LEARN_SECS) {
                return false;
            }
        } else if let Some(n) = it.strip_prefix("limit=") {
            if !n.parse::<u32>().is_ok_and(|n| (1..=4096).contains(&n)) {
                return false;
            }
        } else {
            return false;
        }
    }
    table && cookie && port && src
}

fn b64_ok(s: &str) -> bool {
    (43..=44).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

fn wg(args: &[String]) -> R {
    match args.first().map(String::as_str) {
        Some("show") => {
            let rest = &args[1..];
            match rest {
                [] => Ok(()),
                [i] => need_name("Gränssnittet", i),
                [i, what] => {
                    need_name("Gränssnittet", i)?;
                    if matches!(
                        what.as_str(),
                        "latest-handshakes"
                            | "endpoints"
                            | "transfer"
                            | "allowed-ips"
                            | "peers"
                            | "persistent-keepalive"
                            | "listen-port"
                            | "public-key"
                            | "dump"
                    ) {
                        Ok(())
                    } else {
                        Err(format!("wg show {} är inte tillåtet", short(what)))
                    }
                }
                _ => Err("wg show tar högst gränssnitt och ett fält".into()),
            }
        }
        Some("set") => {
            let rest = &args[1..];
            let (ifc, mut kv) = rest.split_first().ok_or("wg set saknar gränssnitt")?;
            need_name("Gränssnittet", ifc)?;
            while let Some((k, tail)) = kv.split_first() {
                let (v, tail) = tail.split_first().ok_or_else(|| format!("{k} saknar värde"))?;
                match k.as_str() {
                    "private-key" | "preshared-key" if !write_path_ok(v) && !image_path_ok(v) => {
                        return Err(format!(
                            "nyckelfilen {} ligger inte på en tillåten plats",
                            short(v)
                        ));
                    }
                    "private-key" | "preshared-key" => {}
                    "peer" if b64_ok(v) => {}
                    "peer" => return Err("peer-nyckeln är ingen giltig WireGuard-nyckel".into()),
                    "endpoint" | "allowed-ips" => need_tok(v)?,
                    "listen-port" | "persistent-keepalive" | "fwmark" => need_num(k, v)?,
                    other => return Err(format!("wg set {} är inte tillåtet", short(other))),
                }
                kv = tail;
            }
            Ok(())
        }
        _ => Err("wg får bara köras som `wg show ...` eller `wg set ...`".into()),
    }
}

/// `wg-quick` startar och stoppar VPN-gatewayns tunnel (`wg0`). Bara
/// konfigurationen i tjänstens egen katalog, och bara inuti nodens namnrymd.
fn wg_quick(ctx: Ctx, args: &[String]) -> R {
    need_ns(ctx, "wg-quick")?;
    match args {
        [verb, path] if matches!(verb.as_str(), "up" | "down") => {
            let Some((dir, name)) = path.rsplit_once('/') else {
                return Err("wg-quick får bara ta KATALOG/wg0.conf".into());
            };
            if name != crate::vpn::WIREGUARD_CONF {
                return Err(format!(
                    "wg-quick får bara ta {}, inte {}",
                    crate::vpn::WIREGUARD_CONF,
                    short(name)
                ));
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "wg-quick:s katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            Ok(())
        }
        _ => Err(
            "wg-quick får bara köras som `up KATALOG/wg0.conf` eller `down KATALOG/wg0.conf` \
             i en tjänstekatalog under /run/natlabb/svc"
                .into(),
        ),
    }
}

// ---------------------------------------------------------------- sysctl och nft

fn sysctl(ctx: Ctx, args: &[String]) -> R {
    let mut writes = Vec::new();
    for a in args {
        match a.as_str() {
            "-w" | "--write" | "-n" | "--values" | "-q" | "--quiet" | "-e" | "--ignore" => {}
            s if s.starts_with('-') => return Err(format!("sysctl-flaggan {} är inte tillåten", short(s))),
            s if s.contains('=') => writes.push(s),
            s => {
                if !(s.starts_with("net.")
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
                {
                    return Err("sysctl får bara läsa nycklar under net.".into());
                }
            }
        }
    }
    for w in writes {
        let (k, v) = w.split_once('=').unwrap_or((w, ""));
        need_num("Värdet", v)?;
        // Router advertisements per gränssnitt, bara i en namnrymd och bara
        // de två nycklarna.
        if let Some(rest) = k.strip_prefix("net/ipv6/conf/") {
            match rest.split_once('/') {
                Some((ifc, "accept_ra" | "autoconf")) if ctx.in_ns && name_ok(ifc) => continue,
                // SRv6: ta emot segmentlistor, av eller på.
                Some((ifc, "seg6_enabled")) if ctx.in_ns && name_ok(ifc) && matches!(v, "0" | "1") => {
                    continue;
                }
                _ => return Err(format!("sysctl-nyckeln {} är inte tillåten", short(k))),
            }
        }
        // ARP och avsändarkontroll per gränssnitt (HSRP:s virtuella adress),
        // bara i en namnrymd.
        if let Some(rest) = k.strip_prefix("net/ipv4/conf/") {
            match rest.split_once('/') {
                Some((ifc, "arp_ignore" | "arp_announce" | "arp_notify" | "rp_filter"))
                    if ctx.in_ns && name_ok(ifc) && !matches!(ifc, "." | "..") =>
                {
                    continue;
                }
                _ => return Err(format!("sysctl-nyckeln {} är inte tillåten", short(k))),
            }
        }
        // SRv6:s End.DT46 kräver strikt VRF-läge, bara i en namnrymd.
        if ctx.in_ns && k == "net.vrf.strict_mode" && v == "1" {
            continue;
        }
        // MPLS: bara antalet etiketter och indata på ett kort, i en namnrymd.
        if k.starts_with("net/mpls/") || k.starts_with("net.mpls.") {
            let input = k
                .strip_prefix("net/mpls/conf/")
                .and_then(|r| r.strip_suffix("/input"))
                .is_some_and(|i| name_ok(i) && i != "." && i != "..");
            if ctx.in_ns && (input || k == "net.mpls.platform_labels") {
                continue;
            }
            return Err(format!("sysctl-nyckeln {} är inte tillåten", short(k)));
        }
        if !k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err(format!("sysctl-nyckeln {} har ogiltiga tecken", short(k)));
        }
        if ctx.in_ns {
            if !["net.ipv4.", "net.ipv6.", "net.netfilter.", "net.bridge."]
                .iter()
                .any(|p| k.starts_with(p))
            {
                return Err(format!("sysctl får inte ändra {}", short(k)));
            }
        } else {
            // Datorns egen namnrymd: bara ett enskilt kort, aldrig `all` eller `default`.
            let dev = k
                .strip_prefix("net.ipv6.conf.")
                .and_then(|r| r.strip_suffix(".disable_ipv6"))
                .ok_or_else(|| {
                    format!(
                        "sysctl -w {} i datorns namnrymd är inte tillåtet (bara net.ipv6.conf.GRÄNSSNITT.disable_ipv6)",
                        short(k)
                    )
                })?;
            if matches!(dev, "all" | "default") || !name_ok(dev) {
                return Err("sysctl får inte ändra all/default i datorns namnrymd".into());
            }
            protect(ctx, dev, "sysctl -w")?;
        }
    }
    Ok(())
}

fn nft(ctx: Ctx, args: &[String]) -> R {
    // Läsa: `nft [-a -n -s -j] list ...` ändrar inget och får köras var som helst.
    let mut i = 0;
    while i < args.len() && matches!(args[i].as_str(), "-a" | "-n" | "-s" | "-j") {
        i += 1;
    }
    if args
        .get(i)
        .is_some_and(|a| a.split_whitespace().next() == Some("list") && !a.contains('\n'))
    {
        return args.iter().try_for_each(|a| plain(a));
    }
    // Ändra: bara det fasta anropet, alltså ett helt regelverk i en namnrymd
    // (eller Nätlabbs egen port security-tabell i värdens namnrymd).
    // Skriptet är en enda text (planen skickar den så), eller kommer på stdin
    // med `-f -`. En fil eller lösa kommandon skulle kunna skriva något annat.
    let script =
        match args {
            [s] if s != "-f" => s.as_str(),
            [f, dash] if f == "-f" && dash == "-" => "",
            _ => return Err(
                "nft får bara läsa in ett helt regelverk i en namnrymd (`nft REGELVERK` eller `nft -f -`)"
                    .into(),
            ),
        };
    if script.len() > 128 * 1024 {
        return Err("nft-reglerna är för långa".into());
    }
    if script
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|w| w == "include")
    {
        return Err("nft-regler får inte använda include".into());
    }
    if !ctx.in_ns {
        // 802.1X i Open vSwitch hakar på portarnas gränssnitt, så de får inte
        // vara datorns egna.
        if let Some((_, ports)) = crate::dot1x::parse_script(script) {
            return ports.iter().try_for_each(|p| protect(ctx, p, "802.1X-spärren"));
        }
        if let Some(devs) = crate::mlag::parse_ovs_script(script) {
            return devs.iter().try_for_each(|d| protect(ctx, d, "MLAG-filtret"));
        }
        // MLAG-filtret: exakt det regelverk planen skriver.
        if crate::mlag::parse_script(script).is_some()
            || script
                .strip_prefix("delete table netdev ")
                .and_then(|t| t.strip_prefix(crate::mlag::TABLE_PREFIX))
                .is_some_and(is_num)
            || script
                .strip_prefix("delete table bridge ")
                .and_then(|t| t.strip_prefix(crate::mlag::TABLE_PREFIX))
                .is_some_and(is_num)
        {
            return Ok(());
        }
        // Portspeglingens spärr av målportarna.
        if let Some(ports) = crate::span::parse_script(script) {
            return ports.iter().try_for_each(|p| protect(ctx, p, "portspeglingen"));
        }
        if crate::span::delete_ok(script) {
            return Ok(());
        }
        // DHCP snooping och ARP-inspektion.
        if let Some(ports) = crate::snoop::parse_script(script) {
            return ports.iter().try_for_each(|p| protect(ctx, p, "DHCP snooping"));
        }
        if crate::snoop::delete_ok(script) {
            return Ok(());
        }
        return host_bridge_table(script);
    }
    Ok(())
}

/// `nft` i värdens namnrymd får bara röra Nätlabbs port security-tabeller
/// (`bridge natlabb_ps_N`). Raderna kontrolleras en för en, så att skriptet
/// inte kan ändra datorns egen brandvägg eller någon annan tabell.
fn host_bridge_table(script: &str) -> R {
    // RSTP: antingen exakt det regelverk planen skriver, eller att det tas bort.
    if crate::rstpd::script_ok(script)
        || script
            .strip_prefix("delete table bridge ")
            .and_then(|t| t.strip_prefix(crate::rstpd::TABLE_PREFIX))
            .is_some_and(is_num)
    {
        return Ok(());
    }
    // 802.1X: antingen exakt det regelverk planen skriver, eller att det tas bort.
    if ["delete table bridge ", "delete table netdev "]
        .iter()
        .find_map(|p| script.strip_prefix(p))
        .and_then(|t| t.strip_prefix(crate::dot1x::TABLE_PREFIX))
        .is_some_and(is_num)
    {
        return Ok(());
    }
    if script.trim().is_empty() || !script.contains(crate::portsecurity::TABLE_PREFIX) {
        return Err(format!(
            "nft i datorns namnrymd får bara ändra Nätlabbs port security-tabeller (`bridge {}N`)",
            crate::portsecurity::TABLE_PREFIX
        ));
    }
    for line in script.lines() {
        if !host_bridge_line(line) {
            return Err(format!(
                "nft i datorns namnrymd får bara ändra port security-tabellerna `bridge {}N`; raden \"{}\" är inte tillåten",
                crate::portsecurity::TABLE_PREFIX,
                short(line.trim())
            ));
        }
    }
    Ok(())
}

/// Tabellen `natlabb_ps_N`, med enbart siffror efter prefixet.
fn ps_table(name: &str) -> bool {
    name.strip_prefix(crate::portsecurity::TABLE_PREFIX)
        .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
}

/// En kedja `cN` eller `prerouting`.
fn ps_chain(name: &str) -> bool {
    name == "prerouting"
        || name
            .strip_prefix('c')
            .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
}

/// En mängd `lN`.
fn ps_set(name: &str) -> bool {
    name.strip_prefix('l')
        .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
}

/// En rad i ett port security-regelverk.
fn host_bridge_line(line: &str) -> bool {
    let l = line.trim();
    if l.is_empty() || l == "}" {
        return true;
    }
    for kw in ["add", "flush", "delete"] {
        if let Some(rest) = l
            .strip_prefix(kw)
            .and_then(|r| r.trim().strip_prefix("table bridge "))
        {
            return ps_table(rest.trim());
        }
    }
    if let Some(rest) = l.strip_prefix("reset rules bridge ") {
        return ps_table(rest.trim());
    }
    if let Some(rest) = l.strip_prefix("flush set bridge ")
        && let Some((table, set)) = rest.split_once(' ')
    {
        return ps_table(table) && ps_set(set);
    }
    if let Some(rest) = l.strip_prefix("table bridge ") {
        return rest.strip_suffix('{').map(str::trim).is_some_and(ps_table);
    }
    if let Some(rest) = l.strip_prefix("chain ") {
        return rest.strip_suffix('{').map(str::trim).is_some_and(ps_chain);
    }
    if let Some(rest) = l.strip_prefix("set ") {
        return rest.strip_suffix('{').map(str::trim).is_some_and(ps_set);
    }
    if l == "type filter hook prerouting priority -300; policy accept;" || l == "type ether_addr" {
        return true;
    }
    if let Some(n) = l.strip_prefix("size ") {
        return n.parse::<u32>().is_ok_and(|n| (1..=4096).contains(&n));
    }
    if l == "flags dynamic" || l == "flags dynamic,timeout" {
        return true;
    }
    if let Some(t) = l.strip_prefix("timeout ") {
        return t == format!("{}s", crate::portsecurity::LEARN_SECS);
    }
    if let Some(rest) = l.strip_prefix("iifname \"")
        && let Some((name, tail)) = rest.split_once('"')
        && name_ok(name)
        && let Some(chain) = tail.trim().strip_prefix("jump ")
    {
        return ps_chain(chain);
    }
    if let Some(rest) = l.strip_prefix("ether saddr ")
        && let Some((mac, tail)) = rest.split_once(' ')
    {
        return tail.trim() == "counter accept" && crate::model::mac_ok(mac);
    }
    if let Some(rest) = l.strip_prefix("counter update @")
        && let Some((set, tail)) = rest.split_once(' ')
    {
        return ps_set(set) && tail.trim() == "{ ether saddr } accept";
    }
    if let Some(rest) = l.strip_prefix("counter log prefix \"")
        && let Some((prefix, tail)) = rest.split_once('"')
        && let Some(name) = prefix.strip_prefix("natlabb ps ")
    {
        return name_ok(name.trim_end()) && tail.trim() == "drop";
    }
    l == "counter drop"
}

/// `conntrack -L` (och `-L -f ipv6`) läser de aktiva förbindelserna i en namnrymd.
fn conntrack(ctx: Ctx, args: &[String]) -> R {
    need_ns(ctx, "conntrack (läsa förbindelserna)")?;
    match args {
        [a] if a == "-L" || a == "--dump" => Ok(()),
        [a, f, v] if a == "-L" && f == "-f" && v == "ipv6" => Ok(()),
        _ => Err("conntrack får bara läsa förbindelserna med `conntrack -L` (den ändrar inget)".into()),
    }
}

// ---------------------------------------------------------------- fångst, DHCP, filer

fn tcpdump(args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        plain(a)?;
        if a.starts_with('-') && a.len() > 1 {
            match a {
                "-U" | "-n" | "-nn" | "-l" | "-q" | "-v" | "-vv" | "-vvv" | "-e" | "-p" | "-t" | "-tt"
                | "-ttt" | "-tttt" | "-N" | "-x" | "-xx" | "-X" | "-XX" | "-A" | "-S" => {}
                "-i" => {
                    let v = args.get(i + 1).ok_or("-i saknar gränssnitt")?;
                    if v != "any" {
                        need_name("Gränssnittet", v)?;
                    }
                    i += 1;
                }
                "-c" | "-s" | "-B" => {
                    need_num(a, args.get(i + 1).ok_or("saknar värde")?)?;
                    i += 1;
                }
                "-Q" => {
                    let v = args.get(i + 1).map(String::as_str);
                    if !matches!(v, Some("in" | "out" | "inout")) {
                        return Err("-Q tar in, out eller inout".into());
                    }
                    i += 1;
                }
                "-w" | "-r" => {
                    let v = args.get(i + 1).ok_or("saknar fil")?;
                    if v != "-" && !write_path_ok(v) {
                        return Err(format!(
                            "tcpdump {a} {} ligger utanför de tillåtna katalogerna",
                            short(v)
                        ));
                    }
                    i += 1;
                }
                other => return Err(format!("tcpdump-flaggan {} är inte tillåten", short(other))),
            }
        }
        i += 1;
    }
    Ok(())
}

const DNSMASQ_FLAGS: &[&str] = &[
    "port",
    "bind-interfaces",
    "except-interface",
    "conf-file",
    "no-hosts",
    "no-resolv",
    "dhcp-authoritative",
    "log-dhcp",
    "enable-ra",
    "user",
    "group",
    "pid-file",
    "dhcp-leasefile",
    "log-facility",
    "interface",
    "dhcp-range",
    "dhcp-option",
    "dhcp-relay",
    "keep-in-foreground",
    "no-daemon",
    "enable-tftp",
    "tftp-root",
    "dhcp-boot",
];

fn dnsmasq(ctx: Ctx, args: &[String]) -> R {
    // DNS-tjänsten startar dnsmasq med `-C` och `-x`; DHCP-servrarna
    // använder långa flaggor. Bara den fasta DNS-formen tillåts här.
    if let [c, conf, x, pid] = args
        && (c == "-C" || x == "-x")
    {
        let bad = "dnsmasq som DNS-server får bara köras som `dnsmasq -C KATALOG/service.conf -x KATALOG/service.pid` i en tjänstekatalog under /run/natlabb/svc";
        if c != "-C" || x != "-x" {
            return Err(bad.into());
        }
        let Some(dir) = conf.strip_suffix("/service.conf") else {
            return Err(bad.into());
        };
        if !crate::services::dir_ok(dir) || pid != &format!("{dir}/service.pid") {
            return Err(bad.into());
        }
        need_ns(ctx, "dnsmasq")?;
        return Ok(());
    }
    for a in args {
        let Some(body) = a.strip_prefix("--") else {
            return Err(format!("dnsmasq-argumentet {} är inte en --flagga", short(a)));
        };
        let (k, v) = body.split_once('=').map_or((body, None), |(k, v)| (k, Some(v)));
        if !DNSMASQ_FLAGS.contains(&k) {
            return Err(format!("dnsmasq-flaggan --{k} är inte tillåten"));
        }
        let v = v.unwrap_or("");
        match k {
            "conf-file" if v != "/dev/null" => {
                return Err("dnsmasq --conf-file får bara vara /dev/null".into());
            }
            "user" | "group" if v != "root" => return Err(format!("dnsmasq --{k} får bara vara root")),
            "pid-file" | "dhcp-leasefile" | "log-facility" if !run_path_ok(v) && !pd_file_ok(v) => {
                return Err(format!("dnsmasq --{k} måste peka under /run/natlabb/dhcp"));
            }
            "port" => need_num("Porten", v)?,
            // TFTP bara ur Nätlabbs egen mapp för poolen, på ett gränssnitt.
            "enable-tftp" => need_name("Gränssnittet", v)?,
            "tftp-root" => {
                let ok = v
                    .split_once(',')
                    .is_some_and(|(d, i)| crate::pxe::pool_dir_ok(d) && need_name("Gränssnittet", i).is_ok());
                if !ok {
                    return Err(
                        "dnsmasq --tftp-root får bara peka på en TFTP-mapp under /run/natlabb/dhcp/tftp"
                            .into(),
                    );
                }
            }
            "dhcp-boot" => {
                let ok = v
                    .strip_prefix("tag:n")
                    .and_then(|r| r.strip_suffix(",boot.ipxe"))
                    .is_some_and(is_num);
                if !ok {
                    return Err("dnsmasq --dhcp-boot får bara ange boot.ipxe för en pool".into());
                }
            }
            _ => {}
        }
        if v.chars().any(|c| {
            // Hakparenteser skriver IPv6-adresser i ett DHCP-alternativ.
            !(c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | ':' | ',' | '/' | '=' | '@' | '+' | '-')
                || (k == "dhcp-option" && matches!(c, '[' | ']')))
        }) {
            return Err(format!("dnsmasq --{k} innehåller ogiltiga tecken"));
        }
    }
    Ok(())
}

/// `dhclient` får bara köras inom sin AppArmor-profil: utan eget skript och
/// med filer som profilen tillåter (se `crate::dhclient`).
fn dhclient(args: &[String]) -> R {
    let mut i = 0;
    let mut ifaces = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-4" | "-6" | "-P" | "-nw" | "-1" | "-d" | "-v" | "-q" => {}
            flag @ ("-pf" | "-lf") => {
                let v = args.get(i + 1).ok_or("saknar fil")?;
                let ext = if flag == "-pf" { ".pid" } else { ".leases" };
                if !crate::dhclient::path_ok(v, ext) {
                    return Err("dhclient-filer måste heta /run/dhclient-natlabb-...".into());
                }
                i += 1;
            }
            "-cf" if args.get(i + 1).map(String::as_str) == Some("/dev/null") => i += 1,
            "-sf" if args.get(i + 1).map(String::as_str) == Some(crate::dhclient::NO_SCRIPT) => i += 1,
            "-cf" | "-sf" => return Err("dhclient -cf/-sf har ett värde som inte är tillåtet".into()),
            a if a.starts_with('-') => return Err(format!("dhclient-flaggan {} är inte tillåten", short(a))),
            a => {
                need_name("Gränssnittet", a)?;
                ifaces += 1;
            }
        }
        i += 1;
    }
    if ifaces != 1 {
        return Err("dhclient tar exakt ett gränssnitt".into());
    }
    Ok(())
}

fn udhcpc(args: &[String]) -> R {
    let script = crate::dhcp::client_script_path();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-b" | "-f" | "-n" | "-q" => {}
            "-p" if args.get(i + 1).is_some_and(|v| run_path_ok(v)) => i += 1,
            "-i" => {
                need_name("Gränssnittet", args.get(i + 1).ok_or("-i saknar värde")?)?;
                i += 1;
            }
            "-s" if args.get(i + 1) == Some(&script) => i += 1,
            other => return Err(format!("udhcpc-argumentet {} är inte tillåtet", short(other))),
        }
        i += 1;
    }
    Ok(())
}

/// Bind9 startas bara som `/usr/sbin/named` med tjänstens egen konfiguration
/// under `/var/cache/bind/natlabb`, i en namnrymd och som root. AppArmors profil
/// för `named` gäller just den sökvägen, så ingen kopia får köras.
fn named(ctx: Ctx, prog: &str, args: &[String]) -> R {
    need_ns(ctx, "named")?;
    let bad = || {
        "named får bara köras som `/usr/sbin/named -c KATALOG/service.conf -u root` i en \
         tjänstekatalog under /var/cache/bind/natlabb"
            .to_string()
    };
    if prog != crate::dns::BIND9_PROGRAM {
        return Err(bad());
    }
    let [c, conf, u, user] = args else {
        return Err(bad());
    };
    if c != "-c" || u != "-u" || user != "root" {
        return Err(bad());
    }
    let Some(dir) = conf.strip_suffix("/service.conf") else {
        return Err(bad());
    };
    if !crate::services::bind_dir_ok(dir) {
        return Err(bad());
    }
    Ok(())
}

/// Nginx startas bara med tjänstens egen konfiguration, prefix och fellogg,
/// alla i tjänstens katalog. `-c`, `-p` och `-e` är de enda flaggorna.
fn nginx(ctx: Ctx, args: &[String]) -> R {
    need_ns(ctx, "nginx")?;
    let bad = || {
        "nginx får bara köras som `nginx -c KATALOG/service.conf -p KATALOG/ -e KATALOG/error.log` i en tjänstekatalog under /run/natlabb/svc"
            .to_string()
    };
    let [c, conf, p, prefix, e, error] = args else {
        return Err(bad());
    };
    if c != "-c" || p != "-p" || e != "-e" {
        return Err(bad());
    }
    let Some(dir) = conf.strip_suffix("/service.conf") else {
        return Err(bad());
    };
    if !crate::services::dir_ok(dir) || prefix != &format!("{dir}/") || error != &format!("{dir}/error.log") {
        return Err(bad());
    }
    Ok(())
}

/// Apache startas bara med tjänstens egen katalog och konfiguration.
fn apache2(ctx: Ctx, args: &[String]) -> R {
    need_ns(ctx, "apache2")?;
    let bad = || {
        "apache2 får bara köras som `apache2 -d KATALOG -f KATALOG/service.conf` i en tjänstekatalog under /run/natlabb/svc"
            .to_string()
    };
    let [d, dir, f, conf] = args else {
        return Err(bad());
    };
    if d != "-d" || f != "-f" || !crate::services::dir_ok(dir) || conf != &format!("{dir}/service.conf") {
        return Err(bad());
    }
    Ok(())
}

/// HAProxy startas bara med tjänstens egen konfiguration och pid-fil, i
/// bakgrunden (`-D`). `-f` och `-p` är de enda flaggorna.
fn haproxy(ctx: Ctx, args: &[String]) -> R {
    need_ns(ctx, "haproxy")?;
    let bad = || {
        "haproxy får bara köras som `haproxy -f KATALOG/service.conf -p KATALOG/service.pid -D` i en tjänstekatalog under /run/natlabb/svc"
            .to_string()
    };
    let [f, conf, p, pid, d] = args else {
        return Err(bad());
    };
    if f != "-f" || p != "-p" || d != "-D" {
        return Err(bad());
    }
    let Some(dir) = conf.strip_suffix("/service.conf") else {
        return Err(bad());
    };
    if !crate::services::dir_ok(dir) || pid != &format!("{dir}/service.pid") {
        return Err(bad());
    }
    Ok(())
}

/// Labbets certifikatskript: antalet IPsec-gatewayer, deras tre argument och
/// sedan tre för varje HTTPS-tjänst.
fn lab_pki(rest: &[String]) -> R {
    let bad = || "certifikatskriptet fick ogiltiga argument".to_string();
    let [n, count, args @ ..] = rest else {
        return Err(bad());
    };
    let gws: usize = count.parse().ok().filter(|c| *c <= 1000).ok_or_else(bad)?;
    if n != crate::webcert::PKI_NAME || args.len() <= gws * 3 || !(args.len() - gws * 3).is_multiple_of(3) {
        return Err(bad());
    }
    let (gw, web) = args.split_at(gws * 3);
    for g in gw.chunks(3) {
        if !crate::services::dir_ok(&g[0])
            || !crate::ipsec_cert::identity_ok(&g[1])
            || !crate::ipsec_cert::state_ok(&g[2])
        {
            return Err(bad());
        }
    }
    for w in web.chunks(3) {
        let client = crate::webcert::client_state_ok(&w[1])
            && crate::zerotrust::store_ok(&w[0])
            && crate::zerotrust::ident_ok(&w[2]);
        if !client
            // Bind9 med DoT eller DoH har sin katalog under `BIND_DIR`.
            && (!(crate::services::dir_ok(&w[0]) || crate::services::bind_dir_ok(&w[0]))
                || !crate::webcert::state_ok(&w[1])
                || !crate::webcert::sans_ok(&w[2]))
        {
            return Err(bad());
        }
    }
    Ok(())
}

/// Nodens egen `/etc/ssl` under `/etc/netns` (se `crate::webcert`).
fn netns_ssl_ok(d: &str) -> bool {
    d.strip_suffix("/ssl").is_some_and(resolv_dir_ok)
}

/// Ett namnrymdsnamn i `/etc/netns`, utan `.` och `..`.
fn resolv_name_ok(n: &str) -> bool {
    name_ok(n) && n != "." && n != ".."
}

/// En nods egen `resolv.conf` (`/etc/netns/<nod>/resolv.conf`), som planen
/// skriver och tar bort.
fn resolv_path_ok(p: &str) -> bool {
    p.strip_prefix("/etc/netns/")
        .and_then(|r| r.strip_suffix("/resolv.conf"))
        .is_some_and(resolv_name_ok)
}

/// En nods mapp under `/etc/netns`, som bara får tas bort när den är tom.
fn resolv_dir_ok(d: &str) -> bool {
    d.strip_prefix("/etc/netns/").is_some_and(resolv_name_ok)
}

/// Lägesfilerna och loggarna för 802.1X som liveinfon läser.
fn dot1x_log_ok(p: &str) -> bool {
    let Some((dir, file)) = p.rsplit_once('/') else {
        return false;
    };
    let status = file
        .strip_prefix("eap")
        .and_then(|f| f.strip_suffix(".status"))
        .is_some_and(is_num);
    (crate::dot1x::dir_ok(dir, 's') && (status || file == "auth.log" || file == "error.log"))
        || (crate::dot1x::dir_ok(dir, 'c') && file.strip_suffix(".log").is_some_and(crate::dot1x::iface_ok))
}

/// En dators mapp för Kerberos-filer: ett enda ofarligt namn under
/// `crate::ad::CLIENT_DIR`.
fn ad_client_dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::ad::CLIENT_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|n| {
            !n.is_empty()
                && !n.starts_with(['-', '.'])
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

fn rm(args: &[String]) -> R {
    let dir = crate::dhcp::RUN_DIR;
    let svc = crate::services::RUN_DIR;
    let bind = crate::services::BIND_DIR;
    match args {
        // Tjänstens egen katalog (och nodens mapp) får tas bort helt. `path_ok`
        // och `bind_path_ok` nekar `..`, så inget utanför Nätlabbs mappar träffas.
        [f, d]
            if f == "-rf"
                && (crate::pd::dir_ok(d)
                    || d == dir
                    || d == svc
                    || d == crate::portsecurity::RUN_DIR
                    || d == crate::frr::RUN_DIR
                    || crate::frr::dir_ok(d)
                    || d == crate::vrrp::RUN_DIR
                    || crate::vrrp::dir_ok(d)
                    || d == crate::eigrp::RUN_DIR
                    || crate::eigrp::dir_ok(d)
                    || d == crate::hsrp::RUN_DIR
                    || crate::hsrp::dir_ok(d)
                    || d == crate::wan::RUN_DIR
                    || crate::wan::dir_ok(d)
                    || d == crate::pppoe::RUN_DIR
                    || crate::pppoe::node_dir_ok(d)
                    || crate::pppoe::dir_ok(d)
                    || d == crate::nat64::RUN_DIR
                    || crate::nat64::dir_ok(d)
                    || d == crate::wifi::RUN_DIR
                    || crate::wifi::dir_ok(d)
                    || d == crate::macsec::RUN_DIR
                    || crate::macsec::dir_ok(d)
                    || crate::services::path_ok(d)
                    || crate::services::bind_path_ok(d)
                    || crate::kryptdns::dir_ok(d)
                    || d == crate::webcert::CA_DIR
                    || d == crate::zerotrust::CLIENT_DIR
                    || crate::pxe::node_dir_ok(d)
                    || netns_ssl_ok(d)
                    || ad_client_dir_ok(d)
                    || crate::portsecurity::path_ok(d)
                    || crate::dot1x::dir_ok(d, 's')
                    || crate::dot1x::dir_ok(d, 'c')) =>
        {
            Ok(())
        }
        [f, files @ ..] if f == "-f" && !files.is_empty() => {
            if files.iter().all(|p| {
                run_path_ok(p)
                    || crate::services::path_ok(p)
                    || crate::services::bind_path_ok(p)
                    || resolv_path_ok(p)
            }) {
                Ok(())
            } else {
                Err(format!(
                    "rm får bara ta bort filer under {dir}, {svc} och {bind} samt nodernas \
                     resolv.conf"
                ))
            }
        }
        _ => Err(format!(
            "rm får bara köras som `rm -rf KATALOG` eller `rm -f FIL...` under {dir}, {svc} och \
             {bind} samt nodernas resolv.conf"
        )),
    }
}

// ---------------------------------------------------------------- nätverksverktyg

fn ping(args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        plain(a)?;
        if a.starts_with('-') && a.len() > 1 {
            match a {
                "-n" | "-q" | "-4" | "-6" | "-D" | "-U" | "-v" | "-a" | "-A" | "-d" | "-r" | "-O" | "-B" => {}
                "-c" | "-W" | "-w" | "-i" | "-s" | "-t" | "-I" | "-M" | "-Q" | "-S" | "-p" | "-F" | "-m" => {
                    need_tok(args.get(i + 1).ok_or("flaggan saknar värde")?)?;
                    i += 1;
                }
                other => return Err(format!("ping-flaggan {} är inte tillåten", short(other))),
            }
        }
        i += 1;
    }
    Ok(())
}

/// Kabelegenskaperna: exakt planens former av `tc`, och aldrig på datorns
/// egna kort.
fn tc(ctx: Ctx, args: &[String]) -> R {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["qdisc", "show", "dev", dev] => need_name("Gränssnittet", dev),
        ["qdisc", "del", "dev", dev, "root"] => {
            need_name("Gränssnittet", dev)?;
            protect(ctx, dev, "tc qdisc del")
        }
        // 802.1X: flytta portens EAPOL-ramar till och från ett eget veth-par.
        ["qdisc", action @ ("add" | "del"), "dev", dev, "clsact"] => {
            need_name("Gränssnittet", dev)?;
            protect(ctx, dev, &format!("tc qdisc {action}"))
        }
        [
            "filter",
            "add",
            "dev",
            from,
            "ingress",
            "protocol",
            "0x888e",
            "matchall",
            actions @ ..,
        ] => {
            // Till ett eget par, eller från paret till ett bonds kablar:
            // kopior (`mirror`) och sist en `redirect`.
            let mut to = Vec::new();
            let mut rest = actions;
            loop {
                match rest {
                    ["action", "mirred", "egress", "redirect", "dev", dev] => {
                        to.push(*dev);
                        break;
                    }
                    ["action", "mirred", "egress", "mirror", "dev", dev, more @ ..] => {
                        to.push(*dev);
                        rest = more;
                    }
                    _ => return Err("tc filter får bara skicka vidare EAPOL med mirred".into()),
                }
            }
            need_name("Gränssnittet", from)?;
            let ours = |d: &str| d.starts_with(crate::dot1x::LINK_PREFIX);
            if !ours(from) && !(to.len() == 1 && ours(to[0])) {
                return Err("tc får bara skicka ramar till eller från Nätlabbs 802.1X-par".into());
            }
            protect(ctx, from, "tc filter add")?;
            for dev in to {
                need_name("Gränssnittet", dev)?;
                protect(ctx, dev, "tc filter add")?;
            }
            Ok(())
        }
        // HSRP: trafiken till den virtuella MAC-adressen in på det riktiga kortet.
        ["filter", "add", "dev", from, middle @ .., to]
            if middle == crate::hsrp::REDIRECT
                && from.strip_prefix("hsrp").is_some_and(|n| n.parse::<u8>().is_ok()) =>
        {
            need_ns(ctx, "tc")?;
            need_name("Gränssnittet", to)
        }
        // Portspeglingen: kopior från en ports ingång eller utgång.
        [
            "filter",
            "add",
            "dev",
            from,
            "ingress" | "egress",
            "pref",
            crate::span::PREF,
            "matchall",
            actions @ ..,
        ] if !actions.is_empty() => {
            need_name("Gränssnittet", from)?;
            protect(ctx, from, "tc filter add")?;
            let mut rest = actions;
            while !rest.is_empty() {
                let ["action", "mirred", "egress", "mirror", "dev", to, more @ ..] = rest else {
                    return Err("tc filter får bara spegla med mirred".into());
                };
                need_name("Gränssnittet", to)?;
                protect(ctx, to, "tc filter add")?;
                rest = more;
            }
            Ok(())
        }
        [
            "filter",
            "del",
            "dev",
            dev,
            "ingress" | "egress",
            "pref",
            crate::span::PREF,
        ] => {
            need_name("Gränssnittet", dev)?;
            protect(ctx, dev, "tc filter del")
        }
        ["qdisc", "replace", "dev", dev, "root", "netem", rest @ ..] => {
            need_name("Gränssnittet", dev)?;
            netem_args(rest)?;
            protect(ctx, dev, "tc qdisc replace")
        }
        // QoS (`crate::qos`): bara på gränssnitt i labbets namnrymder.
        ["-s", "class", "show", "dev", dev] => need_name("Gränssnittet", dev),
        [
            "qdisc",
            "add",
            "dev",
            dev,
            "parent",
            id,
            "handle",
            h,
            "netem",
            rest @ ..,
        ] if crate::qos::leaf_ok(id, h) => {
            need_ns(ctx, "tc")?;
            need_name("Gränssnittet", dev)?;
            netem_args(rest)
        }
        ["qdisc" | "class" | "filter", "add", "dev", dev, ..] if crate::qos::allowed(&a) => {
            need_ns(ctx, "tc")?;
            need_name("Gränssnittet", dev)
        }
        _ => Err("tc får bara visa, sätta (netem, QoS) eller ta bort kön på ett gränssnitt".into()),
    }
}

/// `[delay Nms [Nms]] [loss P%] [rate Nkbit]`, minst ett av dem. Argumenten
/// måste vara precis de som `netem::Netem::args` skriver.
fn netem_args(mut a: &[&str]) -> R {
    use crate::netem::{Netem, parse_percent};
    let bad = || "tc netem får bara delay, loss och rate inom gränserna".to_string();
    let num = |s: &str, unit: &str| s.strip_suffix(unit).and_then(|v| v.parse::<u32>().ok());
    let given: Vec<String> = a.iter().map(|s| s.to_string()).collect();
    let mut n = Netem::default();
    if let ["delay", d, rest @ ..] = a {
        n.delay_ms = num(d, "ms").ok_or_else(bad)?;
        a = rest;
        if let Some(j) = a.first().and_then(|j| num(j, "ms")) {
            n.jitter_ms = j;
            a = &a[1..];
        }
    }
    if let ["loss", p, rest @ ..] = a {
        n.loss_hundredths = p.strip_suffix('%').and_then(parse_percent).ok_or_else(bad)?;
        a = rest;
    }
    if let ["rate", r, rest @ ..] = a {
        n.rate_kbit = num(r, "kbit").ok_or_else(bad)?;
        a = rest;
    }
    if !a.is_empty() || n.is_empty() || !n.in_range() || n.args() != given {
        return Err(bad());
    }
    Ok(())
}

fn ethtool(ctx: Ctx, args: &[String]) -> R {
    // Stäng av checksumme-avlastning i en labbnamnrymd (Open vSwitch i
    // användarläge räknar annars inte om UDP-checksumman och DHCP-svar kastas).
    if let [k, dev, rest @ ..] = args
        && k == "-K"
        && ctx.in_ns
        && !rest.is_empty()
        && rest.len() % 2 == 0
    {
        need_name("Gränssnittet", dev)?;
        for pair in rest.chunks(2) {
            if !matches!(pair[0].as_str(), "tx" | "rx") || !matches!(pair[1].as_str(), "on" | "off") {
                return Err("ethtool -K får bara ändra tx/rx".into());
            }
        }
        return Ok(());
    }
    for a in args {
        plain(a)?;
        if a.starts_with('-') {
            if !matches!(
                a.as_str(),
                "-S" | "-i"
                    | "-k"
                    | "-g"
                    | "-a"
                    | "-c"
                    | "-P"
                    | "-T"
                    | "-l"
                    | "-m"
                    | "--driver"
                    | "--statistics"
                    | "--show-features"
                    | "--show-ring"
                    | "--show-pause"
            ) {
                return Err(format!(
                    "ethtool-flaggan {} är inte tillåten (bara läsning)",
                    short(a)
                ));
            }
        } else {
            need_name("Gränssnittet", a)?;
        }
    }
    Ok(())
}

fn curl(args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        plain(a)?;
        match a {
            "-o" | "--output" | "-D" | "--dump-header" => {
                let v = args.get(i + 1).map(String::as_str);
                if !matches!(v, Some("/dev/null" | "-")) {
                    return Err(format!("curl {a} får bara skriva till /dev/null eller stdout"));
                }
                i += 1;
            }
            "-O" | "--remote-name" | "--remote-name-all" | "-K" | "--config" | "-T" | "--upload-file"
            | "-c" | "--cookie-jar" | "--trace" | "--trace-ascii" | "-J" | "--output-dir"
            | "--create-dirs" | "--libcurl" => {
                return Err(format!(
                    "curl-flaggan {a} är inte tillåten (skulle skriva eller läsa filer)"
                ));
            }
            _ => {
                let cluster = a.len() > 2
                    && a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].chars().all(|c| c.is_ascii_alphabetic());
                if cluster && a[1..].chars().any(|c| "oODKTcJ".contains(c)) {
                    return Err(format!(
                        "curl-flaggan {a} är inte tillåten (skulle skriva eller läsa filer)"
                    ));
                }
            }
        }
        i += 1;
    }
    Ok(())
}

fn wget(args: &[String]) -> R {
    let mut to_stdout = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        plain(a)?;
        match a {
            "-O" | "--output-document" => {
                match args.get(i + 1).map(String::as_str) {
                    Some("-" | "/dev/null") => to_stdout = true,
                    _ => return Err("wget -O får bara skriva till - eller /dev/null".into()),
                }
                i += 1;
            }
            "-O-" | "-qO-" | "-O/dev/null" | "-qO/dev/null" | "--spider" => to_stdout = true,
            "-i" | "--input-file" | "-P" | "--directory-prefix" | "-r" | "-m" | "-b" | "-a" | "-o"
            | "--append-output" | "--output-file" | "--post-file" | "-e" | "--execute" | "-x" | "-N"
            | "-c" => {
                return Err(format!("wget-flaggan {a} är inte tillåten"));
            }
            _ => {}
        }
        i += 1;
    }
    if to_stdout {
        Ok(())
    } else {
        Err("wget måste skriva till stdout (wget -qO- URL) eller köras med --spider".into())
    }
}

// ---------------------------------------------------------------- paket

fn pkg_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 100
        && p.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !p.ends_with(['-', '+'])
        && p.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
}

fn apt_get(args: &[String]) -> R {
    let mut yes = false;
    let mut words = Vec::new();
    for a in args {
        match a.as_str() {
            "-y" | "--yes" | "-qq" | "-q" => yes = yes || a.contains('y'),
            "--no-install-recommends" | "--allow-downgrades" => {}
            s if s.starts_with('-') => return Err(format!("apt-get-flaggan {} är inte tillåten", short(s))),
            _ => words.push(a.as_str()),
        }
    }
    match words.split_first() {
        Some((&"update", [])) => Ok(()),
        Some((&"install", pkgs)) if !pkgs.is_empty() => {
            if !yes {
                return Err("apt-get install kräver -y".into());
            }
            for p in pkgs {
                if p.ends_with(".deb") || p.contains('/') {
                    if !deb_path_ok(p) {
                        return Err(format!(
                            "paketfilen {} ligger inte på en tillåten plats",
                            short(p)
                        ));
                    }
                } else if !pkg_ok(p) {
                    return Err(format!("\"{}\" är inget giltigt paketnamn", short(p)));
                }
            }
            Ok(())
        }
        _ => Err("apt-get får bara köras som `update` eller `install -y PAKET...`".into()),
    }
}

fn env(ctx: Ctx, args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() && args[i].contains('=') {
        if !matches!(
            args[i].as_str(),
            "DEBIAN_FRONTEND=noninteractive" | "LC_ALL=C" | "LANG=C"
        ) {
            return Err(format!("env får inte sätta {}", short(&args[i])));
        }
        i += 1;
    }
    if i == args.len() {
        return Err("env saknar kommando".into());
    }
    run(ctx, &args[i..])
}

// ---------------------------------------------------------------- skal och skript

#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    RpkiSetup,
    RpkiStart,
    DhcpSetup,
    DhcpApply,
    DhcpStop,
    ServiceSetup,
    ServiceStop,
    DnsSetup,
    DnsResolv,
    DnsSearch,
    PromSetup,
    PromFiles,
    PromStart,
    ExporterSetup,
    PostgresSetup,
    PostgresStart,
    PostgresStop,
    ProxySetup,
    ProxyStart,
    IdsSetup,
    IdsStart,
    IdsQueue,
    VpnSetup,
    OpenvpnSetup,
    OpenvpnStart,
    IpsecSetup,
    IpsecStart,
    IpsecSas,
    IpsecPki,
    LabPki,
    Dnssec,
    Pxe,
    LabTrust,
    NtpSetup,
    NtpStart,
    NtpShow,
    ZtSetup,
    ZtStart,
    WafSetup,
    WafStart,
    DnsForward,
    ZtProtect,
    SyslogSetup,
    SyslogStart,
    SnmpSetup,
    SnmpStart,
    MonitorSetup,
    MonitorStart,
    MailSetup,
    MailStart,
    LdapSetup,
    LdapStart,
    AdSetup,
    AdStart,
    AdClient,
    AdMemberSetup,
    AdMemberStart,
    AdLogin,
    RadiusSetup,
    TacacsSetup,
    RadiusStart,
    PbxSetup,
    PbxStart,
    PhoneSetup,
    PhoneStart,
    PhoneBridge,
    MqttSetup,
    MqttStart,
    IotSetup,
    PortalSetup,
    PortalStart,
    IotStart,
    IotSend,
    ModbusSetup,
    ModbusStart,
    Dot1xSwitchSetup,
    Dot1xDir(&'static str),
    Dot1xClientSetup,
    Dot1xClient(&'static str),
    FilesSetup,
    FilesStart(&'static str),
    FrrSetup,
    FrrStart,
    FrrStop,
    FrrShow,
    VrrpSetup,
    EigrpSetup,
    HsrpSetup,
    VrrpStart,
    VrrpStop,
    VrrpShow,
    PppoeSetup,
    PppoeServer,
    PppoeClient,
    PppoeStop,
    PppoeShow,
    Srv6Show,
    PdServer,
    PdClient,
    PdStop,
    PdShow,
    Nat64Start,
    Nat64Stop,
    Nat64Show,
    WifiCheck,
    WifiSetup,
    WifiMove,
    WifiIface,
    WifiAp,
    WifiSta,
    WifiStop,
    WifiShow,
    MacsecSetup,
    MacsecStart,
    MacsecApply,
    MacsecWait,
    MacsecStop,
    MacsecShow,
    WifiStaRoam,
    WifiRoam,
    Pcap,
    Fdb,
    AzInstall,
    CtPull,
    CtAttach,
    CtRm,
    K8sImages,
    K8sApply,
    K8sApplyMore,
    K8sImport,
    K8sForget,
    K8sClean,
    PsGuard,
    PsStop,
    MlagWatch,
    MlagStop,
    BondWatch,
    BondStop,
    Data,
    FaultGuard,
    FaultStatus,
    FaultStop,
    WanWatch,
    WanStop,
    WanShow,
    SdwanWg,
    SdwanStart,
    SdwanDown,
    SdwanShow,
    FaultProbe,
    VrrpCrash,
    VrrpClean,
}

/// Skripten Nätlabb skickar med `sh -c`. Texten hämtas från producenterna så
/// att den alltid är byte för byte densamma som de skickar.
fn scripts() -> &'static [(String, Script)] {
    static S: OnceLock<Vec<(String, Script)>> = OnceLock::new();
    S.get_or_init(|| {
        let mut v = Vec::new();
        let mut add = |argv: Vec<String>, kind: Script| {
            if argv.len() >= 3 && argv[0] == "sh" && argv[1] == "-c" {
                v.push((argv[2].clone(), kind));
            }
        };
        add(crate::dhcp::setup_argv(), Script::DhcpSetup);
        add(crate::dhclient::apply_argv("n", "eth0", false), Script::DhcpApply);
        add(crate::dhclient::stop_argv("n", "eth0", false), Script::DhcpStop);
        add(crate::pd::client_argv("n", &Default::default()), Script::PdClient);
        add(
            ["sh", "-c", crate::services::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::ServiceSetup,
        );
        add(
            crate::k8s::images_argv(crate::model::Engine::Docker, "k", 0, &[]),
            Script::K8sImages,
        );
        add(
            crate::k8s::apply_argv(crate::model::Engine::Docker, "c", 1, "{}", false),
            Script::K8sApply,
        );
        add(
            crate::k8s::apply_argv(crate::model::Engine::Docker, "c", 1, "{}", true),
            Script::K8sApplyMore,
        );
        add(
            crate::k8s::import_argv(crate::model::Engine::Docker, "c"),
            Script::K8sImport,
        );
        add(
            crate::k8s::forget_argv(crate::model::Engine::Docker, "c", &[]),
            Script::K8sForget,
        );
        add(crate::k8s::clean_argv("c"), Script::K8sClean);
        add(
            ["sh", "-c", crate::services::stop_script()]
                .map(String::from)
                .to_vec(),
            Script::ServiceStop,
        );
        add(
            ["sh", "-c", crate::dns::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::DnsSetup,
        );
        add(
            ["sh", "-c", crate::dns::resolv_script()]
                .map(String::from)
                .to_vec(),
            Script::DnsResolv,
        );
        add(
            ["sh", "-c", crate::dns::search_script()]
                .map(String::from)
                .to_vec(),
            Script::DnsSearch,
        );
        for (script, kind) in [
            (crate::matvarden::setup_script(), Script::PromSetup),
            (crate::matvarden::files_script(), Script::PromFiles),
            (crate::matvarden::start_script(), Script::PromStart),
            (crate::matvarden::exporter_setup_script(), Script::ExporterSetup),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        add(
            ["sh", "-c", crate::postgres::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::PostgresSetup,
        );
        add(
            ["sh", "-c", crate::postgres::start_script()]
                .map(String::from)
                .to_vec(),
            Script::PostgresStart,
        );
        add(
            ["sh", "-c", crate::postgres::stop_script()]
                .map(String::from)
                .to_vec(),
            Script::PostgresStop,
        );
        add(
            ["sh", "-c", crate::proxy::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::ProxySetup,
        );
        add(
            ["sh", "-c", crate::proxy::start_script()]
                .map(String::from)
                .to_vec(),
            Script::ProxyStart,
        );
        add(
            ["sh", "-c", crate::ids::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::IdsSetup,
        );
        add(
            ["sh", "-c", crate::ids::start_script()]
                .map(String::from)
                .to_vec(),
            Script::IdsStart,
        );
        add(
            ["sh", "-c", crate::ids::queue_script()]
                .map(String::from)
                .to_vec(),
            Script::IdsQueue,
        );
        add(
            ["sh", "-c", crate::vpn::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::VpnSetup,
        );
        add(
            ["sh", "-c", crate::vpn::openvpn_setup_script()]
                .map(String::from)
                .to_vec(),
            Script::OpenvpnSetup,
        );
        add(
            ["sh", "-c", crate::vpn::openvpn_start_script()]
                .map(String::from)
                .to_vec(),
            Script::OpenvpnStart,
        );
        add(
            ["sh", "-c", crate::ipsec::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::IpsecSetup,
        );
        add(
            ["sh", "-c", crate::ipsec::start_script()]
                .map(String::from)
                .to_vec(),
            Script::IpsecStart,
        );
        add(
            ["sh", "-c", crate::ipsec::sas_script()]
                .map(String::from)
                .to_vec(),
            Script::IpsecSas,
        );
        add(
            ["sh", "-c", crate::ipsec_cert::pki_script()]
                .map(String::from)
                .to_vec(),
            Script::IpsecPki,
        );
        add(
            ["sh", "-c", crate::webcert::pki_script()]
                .map(String::from)
                .to_vec(),
            Script::LabPki,
        );
        add(
            ["sh", "-c", crate::dnssec::script()].map(String::from).to_vec(),
            Script::Dnssec,
        );
        add(
            ["sh", "-c", crate::pxe::script()].map(String::from).to_vec(),
            Script::Pxe,
        );
        add(
            ["sh", "-c", crate::webcert::trust_script()]
                .map(String::from)
                .to_vec(),
            Script::LabTrust,
        );
        add(
            ["sh", "-c", crate::ntp::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::NtpSetup,
        );
        add(
            ["sh", "-c", crate::ntp::start_script()]
                .map(String::from)
                .to_vec(),
            Script::NtpStart,
        );
        add(
            ["sh", "-c", crate::ntp::show_script()].map(String::from).to_vec(),
            Script::NtpShow,
        );
        for (script, kind) in [
            (crate::rpki::setup_script(), Script::RpkiSetup),
            (crate::rpki::start_script(), Script::RpkiStart),
            (crate::rpki::show_script(), Script::FrrShow),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        add(
            ["sh", "-c", crate::zerotrust::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::ZtSetup,
        );
        add(
            ["sh", "-c", crate::zerotrust::start_script()]
                .map(String::from)
                .to_vec(),
            Script::ZtStart,
        );
        add(
            ["sh", "-c", crate::kryptdns::start_script()]
                .map(String::from)
                .to_vec(),
            Script::DnsForward,
        );
        add(
            ["sh", "-c", crate::waf::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::WafSetup,
        );
        add(
            ["sh", "-c", crate::waf::start_script()]
                .map(String::from)
                .to_vec(),
            Script::WafStart,
        );
        add(
            ["sh", "-c", crate::zerotrust::protect_script()]
                .map(String::from)
                .to_vec(),
            Script::ZtProtect,
        );
        add(
            ["sh", "-c", crate::syslog::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::SyslogSetup,
        );
        add(
            ["sh", "-c", crate::syslog::start_script()]
                .map(String::from)
                .to_vec(),
            Script::SyslogStart,
        );
        add(
            ["sh", "-c", crate::monitor::agent_setup_script()]
                .map(String::from)
                .to_vec(),
            Script::SnmpSetup,
        );
        add(
            ["sh", "-c", crate::monitor::agent_start_script()]
                .map(String::from)
                .to_vec(),
            Script::SnmpStart,
        );
        add(
            ["sh", "-c", crate::monitor::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::MonitorSetup,
        );
        add(
            ["sh", "-c", crate::monitor::start_script()]
                .map(String::from)
                .to_vec(),
            Script::MonitorStart,
        );
        add(
            ["sh", "-c", crate::mail::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::MailSetup,
        );
        add(
            ["sh", "-c", crate::mail::start_script()]
                .map(String::from)
                .to_vec(),
            Script::MailStart,
        );
        add(
            ["sh", "-c", crate::ldap::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::LdapSetup,
        );
        add(
            ["sh", "-c", crate::ldap::start_script()]
                .map(String::from)
                .to_vec(),
            Script::LdapStart,
        );
        add(crate::svcdata::list_argv(), Script::Data);
        for (script, kind) in [
            (crate::ad::setup_script(), Script::AdSetup),
            (crate::ad::start_script(), Script::AdStart),
            (crate::ad::client_script(), Script::AdClient),
            (crate::ad::member_setup_script(), Script::AdMemberSetup),
            (crate::ad::member_start_script(), Script::AdMemberStart),
            (crate::ad::login_script(), Script::AdLogin),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        add(
            ["sh", "-c", crate::fileserver::setup_script()]
                .map(String::from)
                .to_vec(),
            Script::FilesSetup,
        );
        for (script, kind) in [
            (crate::radius::setup_script(), Script::RadiusSetup),
            (crate::aaa::service::setup_script(), Script::TacacsSetup),
            (crate::voip::pbx::setup_script(), Script::PbxSetup),
            (crate::voip::pbx::start_script(), Script::PbxStart),
            (crate::voip::phone::setup_script(), Script::PhoneSetup),
            (crate::voip::phone::start_script(), Script::PhoneStart),
            (crate::voip::phone::bridge_script(), Script::PhoneBridge),
            (crate::iot::broker::setup_script(), Script::MqttSetup),
            (crate::iot::broker::start_script(), Script::MqttStart),
            (crate::iot::broker::send_script(), Script::IotSend),
            (crate::iot::device::setup_script(), Script::IotSetup),
            (crate::iot::device::start_script(), Script::IotStart),
            (crate::modbus::device::setup_script(), Script::ModbusSetup),
            (crate::modbus::device::start_script(), Script::ModbusStart),
            (crate::gastportal::setup_script(), Script::PortalSetup),
            (crate::gastportal::start_script(), Script::PortalStart),
            (crate::radius::start_script(), Script::RadiusStart),
            (crate::dot1x::switch_setup_script(), Script::Dot1xSwitchSetup),
            (
                crate::dot1x::hostapd_script(),
                Script::Dot1xDir(crate::dot1x::HOSTAPD_NAME),
            ),
            (
                crate::dot1x::watch_script(),
                Script::Dot1xDir(crate::dot1x::WATCH_NAME),
            ),
            (
                crate::dot1x::stop_script(),
                Script::Dot1xDir(crate::dot1x::STOP_NAME),
            ),
            (crate::dot1x::client_setup_script(), Script::Dot1xClientSetup),
            (
                crate::dot1x::client_start_script(),
                Script::Dot1xClient(crate::dot1x::CLIENT_START_NAME),
            ),
            (
                crate::dot1x::client_stop_script(),
                Script::Dot1xClient(crate::dot1x::CLIENT_STOP_NAME),
            ),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        for (script, name) in [
            (
                crate::fileserver::samba_start_script(),
                crate::fileserver::SAMBA_START_NAME,
            ),
            (
                crate::fileserver::nfs_start_script(),
                crate::fileserver::NFS_START_NAME,
            ),
        ] {
            add(
                ["sh", "-c", script].map(String::from).to_vec(),
                Script::FilesStart(name),
            );
        }
        for (script, kind) in [
            (crate::frr::setup_script(), Script::FrrSetup),
            (crate::frr::start_script(), Script::FrrStart),
            (crate::frr::stop_script(), Script::FrrStop),
            (crate::frr::neighbors_script(), Script::FrrShow),
            (crate::isis::neighbors_script(), Script::FrrShow),
            (crate::bfd::show_script(), Script::FrrShow),
            (crate::mpls::show_script(), Script::FrrShow),
            (crate::sr::show_script(), Script::FrrShow),
            (crate::srv6::show_script(), Script::Srv6Show),
            (crate::pd::server_script(), Script::PdServer),
            (crate::pd::stop_script(), Script::PdStop),
            (crate::pd::show_script(), Script::PdShow),
            (crate::evpn::show_script(), Script::FrrShow),
            (crate::pim::show_script(), Script::FrrShow),
            (crate::dmvpn::nhrp_script(), Script::FrrShow),
            (crate::dmvpn::dmvpn_script(), Script::FrrShow),
            (crate::dmvpn::nhrp6_script(), Script::FrrShow),
            (crate::vrrp::setup_script(), Script::VrrpSetup),
            (crate::eigrp::setup_script(), Script::EigrpSetup),
            (crate::hsrp::setup_script(), Script::HsrpSetup),
            (crate::vrrp::start_script(), Script::VrrpStart),
            (crate::vrrp::stop_script(), Script::VrrpStop),
            (crate::vrrp::show_script(), Script::VrrpShow),
            (crate::pppoe::setup_script(), Script::PppoeSetup),
            (crate::pppoe::server_script(), Script::PppoeServer),
            (crate::pppoe::client_script(), Script::PppoeClient),
            (crate::pppoe::stop_script(), Script::PppoeStop),
            (crate::pppoe::show_script(), Script::PppoeShow),
            (crate::nat64::start_script(), Script::Nat64Start),
            (crate::nat64::stop_script(), Script::Nat64Stop),
            (crate::nat64::show_script(), Script::Nat64Show),
            (crate::wifi::preflight_script(), Script::WifiCheck),
            (crate::wifi::setup_script(), Script::WifiSetup),
            (crate::wifi::move_script(), Script::WifiMove),
            (crate::wifi::iface_script(), Script::WifiIface),
            (crate::wifi::ap_script(), Script::WifiAp),
            (crate::wifi::sta_script(), Script::WifiSta),
            (crate::wifi::stop_script(), Script::WifiStop),
            (crate::wifi::show_script(), Script::WifiShow),
            (crate::macsec::setup_script(), Script::MacsecSetup),
            (crate::macsec::start_script(), Script::MacsecStart),
            (crate::macsec::apply_script(), Script::MacsecApply),
            (crate::macsec::wait_script(), Script::MacsecWait),
            (crate::macsec::stop_script(), Script::MacsecStop),
            (crate::macsec::show_script(), Script::MacsecShow),
            (crate::wifi_roam::start_script(), Script::WifiStaRoam),
            (crate::wifi_roam::roam_script(), Script::WifiRoam),
            (crate::frr::bgp_summary_script(), Script::FrrShow),
            (crate::frr::rip_status_script(), Script::FrrShow),
            (crate::frr::neighbors6_script(), Script::FrrShow),
            (crate::frr::neighbors_vrf_script(), Script::FrrShow),
            (crate::frr::neighbors6_vrf_script(), Script::FrrShow),
            (crate::frr::bgp_summary_vrf_script(), Script::FrrShow),
            (crate::frr::ripng_status_script(), Script::FrrShow),
            (crate::wan::watch_script(), Script::WanWatch),
            (crate::wan::stop_script(), Script::WanStop),
            (crate::wan::show_script(), Script::WanShow),
            (crate::sdwan::wg_setup_script(), Script::SdwanWg),
            (crate::sdwan::start_script(), Script::SdwanStart),
            (crate::sdwan::down_script(), Script::SdwanDown),
            (crate::sdwan::show_script(), Script::SdwanShow),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        add(crate::azure::install_argv(), Script::AzInstall);
        for (script, kind) in [
            (crate::faulttest::guard_script(), Script::FaultGuard),
            (crate::faulttest::status_script(), Script::FaultStatus),
            (crate::faulttest::stop_script(), Script::FaultStop),
            (crate::faulttest::probe::probe_script(), Script::FaultProbe),
            (crate::faulttest::probe::crash_script(), Script::VrrpCrash),
            (crate::faulttest::probe::clean_script(), Script::VrrpClean),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        for (script, kind) in [
            (crate::mlag::watch_script(), Script::MlagWatch),
            (crate::mlag::stop_script(), Script::MlagStop),
            (crate::bondwatch::watch_script(), Script::BondWatch),
            (crate::bondwatch::stop_script(), Script::BondStop),
        ] {
            add(["sh", "-c", script].map(String::from).to_vec(), kind);
        }
        add(
            ["sh", "-c", crate::portsecurity::guard_script()]
                .map(String::from)
                .to_vec(),
            Script::PsGuard,
        );
        add(
            ["sh", "-c", crate::portsecurity::stop_script()]
                .map(String::from)
                .to_vec(),
            Script::PsStop,
        );
        let p = crate::capture::Point {
            ns: None,
            iface: "x".into(),
            label: String::new(),
        };
        add(
            crate::capture::tcpdump_pcap_argv(&p, "", Path::new("/tmp/x"), None),
            Script::Pcap,
        );
        for (argv, kind) in [
            (
                crate::container::pull_argv(crate::model::Engine::Docker, "x"),
                Script::CtPull,
            ),
            (
                crate::container::rm_argv(crate::model::Engine::Docker, "x"),
                Script::CtRm,
            ),
        ] {
            add(argv, kind);
        }
        let mut t = crate::model::Topology::default();
        let id = t.add_node(crate::model::NodeKind::Container, [0.0, 0.0]);
        if let Some(n) = t.node(id) {
            add(crate::container::attach_argv(n), Script::CtAttach);
        }
        let id = t.add_node(crate::model::NodeKind::OvsSwitch, [0.0, 0.0]);
        if let Some(n) = t.node(id) {
            add(crate::inspect::fdb_argv(n), Script::Fdb);
        }
        v
    })
}

/// dhcpcd startas med ett skal eftersom pid-filen kopieras efteråt. Texten
/// har en fast form där bara gränssnitt och pid-fil varierar.
fn dhcpcd_script_ok(script: &str) -> bool {
    let w: Vec<&str> = script.split(' ').collect();
    w.len() == 12
        && w[..4] == ["dhcpcd", "-4", "-b", "-c"]
        && w[4] == crate::dhcp::client_script_path()
        && w[5..7] == ["-f", "/dev/null"]
        && name_ok(w[7])
        && w[8..11] == ["&&", "cp", "/run/dhcpcd/pid"]
        && run_path_ok(w[11])
        && !script.contains('\n')
}

fn shell(ctx: Ctx, prog: &str, args: &[String]) -> R {
    match args {
        [] => need_ns(ctx, &format!("ett interaktivt skal ({prog})")),
        [f] if matches!(f.as_str(), "-i" | "-l" | "--login" | "--norc" | "--noprofile") => {
            need_ns(ctx, &format!("ett interaktivt skal ({prog})"))
        }
        [f, script, rest @ ..] if f == "-c" => {
            if dhcpcd_script_ok(script) {
                return if rest.is_empty() {
                    Ok(())
                } else {
                    Err("dhcpcd-skriptet tar inga argument".into())
                };
            }
            let Some((_, kind)) = scripts().iter().find(|(s, _)| s == script) else {
                return Err("sh -c får bara köra skript som Nätlabb själv skickar; det här är okänt".into());
            };
            // Vaktens argument är hela kommandon (skripten har radbrytningar); de
            // kontrolleras ett och ett.
            // Manifestet är ett långt argument; `k8s::manifest_ok` kontrollerar det.
            if !matches!(
                *kind,
                Script::FaultGuard | Script::K8sApply | Script::K8sApplyMore
            ) {
                plain_all(rest)?;
            }
            script_args(ctx, *kind, rest)
        }
        [file, rest @ ..] if file.ends_with(".sh") && write_path_ok(file) => plain_all(rest),
        _ => Err(format!(
            "{prog} får bara köras som interaktivt skal i en namnrymd, som `-c` med ett känt skript eller med en .sh-fil under hemkatalog eller /tmp"
        )),
    }
}

fn frr_dir(d: &str) -> R {
    if crate::frr::dir_ok(d) {
        Ok(())
    } else {
        Err(format!(
            "FRR-katalogen {} ligger inte under {}",
            short(d),
            crate::frr::RUN_DIR
        ))
    }
}

fn vrrp_dir(d: &str) -> R {
    if crate::vrrp::dir_ok(d) {
        Ok(())
    } else {
        Err(format!(
            "keepalived-katalogen {} ligger inte under {}",
            short(d),
            crate::vrrp::RUN_DIR
        ))
    }
}

fn sdwan_dir(d: &str) -> R {
    if crate::sdwan::dir_ok(d) {
        Ok(())
    } else {
        Err(format!(
            "katalogen {} ligger inte under {}",
            short(d),
            crate::sdwan::RUN_DIR
        ))
    }
}

fn wan_dir(d: &str) -> R {
    if crate::wan::dir_ok(d) {
        Ok(())
    } else {
        Err(format!(
            "katalogen {} ligger inte under {}",
            short(d),
            crate::wan::RUN_DIR
        ))
    }
}

fn frr_daemon(d: &str) -> R {
    if crate::frr::DAEMONS.contains(&d) {
        Ok(())
    } else {
        Err(format!("\"{}\" är ingen FRR-demon som Nätlabb startar", short(d)))
    }
}

/// Feltestets vakt: katalogen, feltiden och grupper `f|u ANTAL ARG...`. Varje kommando ska vara en
/// av feltestets former och klara samma kontroll som om det kördes direkt.
fn fault_guard(ctx: Ctx, rest: &[String]) -> R {
    let [n, dir, secs, groups @ ..] = rest else {
        return Err("feltestets vakt tar katalog, tid och kommandon".into());
    };
    if ctx.in_ns || n != crate::faulttest::GUARD_NAME || dir != crate::faulttest::RUN_DIR {
        return Err("feltestets vakt har fel namn eller katalog".into());
    }
    plain(secs)?;
    if !is_num(secs) || !(1..=u64::from(crate::faulttest::MAX_SECS)).contains(&secs.parse().unwrap_or(0)) {
        return Err("feltiden ska vara 1 till 600 sekunder".into());
    }
    let mut left = groups;
    while let [kind, count, tail @ ..] = left {
        let restore = match kind.as_str() {
            "f" => false,
            "u" => true,
            _ => return Err("feltestets vakt får bara införa (f) eller återställa (u)".into()),
        };
        let count: usize = count
            .parse()
            .ok()
            .filter(|c| (1..=tail.len()).contains(c) && is_num(count))
            .ok_or("feltestets vakt har fel antal argument")?;
        let (cmd, more) = tail.split_at(count);
        if !crate::faulttest::guard_cmd_ok(restore, cmd) {
            return Err(format!(
                "feltestets vakt får inte köra: {}",
                short(&cmd.join(" "))
            ));
        }
        run(ctx, cmd)?;
        left = more;
    }
    if left.is_empty() {
        Ok(())
    } else {
        Err("feltestets vakt har överblivna argument".into())
    }
}

fn script_args(ctx: Ctx, kind: Script, rest: &[String]) -> R {
    match kind {
        Script::FaultGuard => fault_guard(ctx, rest),
        Script::FaultProbe => match rest {
            [n, kind, addr, port, secs]
                if ctx.in_ns
                    && n == crate::faulttest::probe::PROBE_NAME
                    && (kind == "tcp" || kind == "udp")
                    && addr.parse::<std::net::IpAddr>().is_ok()
                    && is_num(port)
                    && port.parse::<u16>().is_ok_and(|p| p > 0)
                    && is_num(secs)
                    && secs
                        .parse::<u64>()
                        .is_ok_and(|s| s <= u64::from(crate::faulttest::MAX_SECS) + 60) =>
            {
                Ok(())
            }
            _ => Err("tjänsteproben tar slag, adress, port och tid i en namnrymd".into()),
        },
        Script::VrrpCrash => match rest {
            [n, dir] if ctx.in_ns && n == crate::faulttest::probe::CRASH_NAME && crate::vrrp::dir_ok(dir) => {
                Ok(())
            }
            _ => Err("kraschen tar bara keepaliveds katalog".into()),
        },
        Script::VrrpClean => match rest {
            [n, dir, pairs @ ..]
                if ctx.in_ns
                    && n == crate::faulttest::probe::CLEAN_NAME
                    && crate::vrrp::dir_ok(dir)
                    && pairs.len() % 2 == 0
                    && pairs.chunks(2).all(|p| {
                        p[0].split_once('/')
                            .is_some_and(|(a, len)| a.parse::<std::net::IpAddr>().is_ok() && is_num(len))
                            && crate::frr::iface_name_ok(&p[1])
                    }) =>
            {
                Ok(())
            }
            _ => Err("städningen tar katalogen och par av adress och gränssnitt".into()),
        },
        Script::FaultStatus | Script::FaultStop => {
            let name = if kind == Script::FaultStatus {
                crate::faulttest::STATUS_NAME
            } else {
                crate::faulttest::STOP_NAME
            };
            match rest {
                [n, dir] if !ctx.in_ns && n == name && dir == crate::faulttest::RUN_DIR => Ok(()),
                _ => Err("feltestets skript tar bara sin egen katalog".into()),
            }
        }
        Script::DhcpSetup | Script::AzInstall => {
            if rest.is_empty() {
                Ok(())
            } else {
                Err("skriptet tar inga argument".into())
            }
        }
        // Hjälpslingan ändrar adresser, så den får bara köras i en namnrymd.
        Script::DhcpApply => match rest {
            [n, fam, iface, leases, pid] if n == crate::dhclient::APPLY_NAME => {
                need_ns(ctx, "DHCP-hjälpen")?;
                need_name("Gränssnittet", iface)?;
                if matches!(fam.as_str(), "4" | "6")
                    && crate::dhclient::path_ok(leases, ".leases")
                    && apply_pid_ok(pid)
                {
                    Ok(())
                } else {
                    Err("DHCP-hjälpen har fel familj eller filnamn".into())
                }
            }
            _ => Err("DHCP-hjälpen tar familj, gränssnitt, lånefil och pid-fil".into()),
        },
        Script::DhcpStop => match rest {
            [n, apply, pid, leases]
                if n == crate::dhclient::STOP_NAME
                    && apply_pid_ok(apply)
                    && crate::dhclient::path_ok(pid, ".pid")
                    && crate::dhclient::path_ok(leases, ".leases") =>
            {
                Ok(())
            }
            _ => Err("DHCP-stoppet tar bara Nätlabbs egna klientfiler".into()),
        },
        Script::ServiceSetup => {
            let [n, dir, conf, page] = rest else {
                return Err("tjänsteskriptet tar katalog, konfiguration och startsida".into());
            };
            // Skriptet får bara skriva i tjänstens egen katalog, med det
            // fasta namnet på skriptet och base64-kodat innehåll.
            if n != crate::services::SETUP_NAME {
                return Err("tjänsteskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "tjänstens katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            base64_ok(conf)?;
            base64_ok(page)
        }
        Script::ServiceStop => match rest {
            [n, pid] if n == crate::services::STOP_NAME => {
                // Bara pid-filer i en tjänstekatalog; `path_ok` nekar `..`.
                if !(crate::services::path_ok(pid) || crate::services::bind_path_ok(pid))
                    || !pid.ends_with(".pid")
                {
                    return Err(format!(
                        "stoppskriptets pid-fil {} ligger inte i en tjänstekatalog",
                        short(pid)
                    ));
                }
                Ok(())
            }
            _ => Err("stoppskriptet tar en pid-fil".into()),
        },
        Script::DnsSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("DNS-skriptet tar katalog och filer".into());
            };
            // Samma fasta form som tjänsteskriptet, men med zonfilerna
            // `zones/NAMN.zone`. Bind9 skriver under /var/cache/bind, de
            // andra motorerna under /run/natlabb/svc.
            if n != crate::dns::SETUP_NAME {
                return Err("DNS-skriptet har fel skriptnamn".into());
            }
            if !crate::dns::dir_ok(dir) {
                return Err(format!(
                    "DNS-serverns katalog {} ligger varken under {} eller {}",
                    short(dir),
                    crate::services::RUN_DIR,
                    crate::services::BIND_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("DNS-skriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !dns_file_ok(&pair[0]) {
                    return Err(format!("DNS-skriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::DnsResolv => {
            let [n, rest @ ..] = rest else {
                return Err("resolv-skriptet tar ett skriptnamn och en nod".into());
            };
            if n != crate::dns::RESOLV_NAME {
                return Err("resolv-skriptet har fel skriptnamn".into());
            }
            let Some(node) = rest.first() else {
                return Err("resolv-skriptet tar en nod".into());
            };
            need_name("Namnrymden", node)?;
            // Skriptet bygger sökvägen /etc/netns/$n, så . och .. får inte
            // peka ut en annan fil.
            if node == "." || node == ".." {
                return Err(format!("Namnrymden \"{node}\" är inte tillåten"));
            }
            for a in &rest[1..] {
                if a.parse::<std::net::IpAddr>().is_err() {
                    return Err(format!("\"{}\" är ingen namnserveradress", short(a)));
                }
            }
            Ok(())
        }
        Script::DnsSearch => {
            let [n, node, domain] = rest else {
                return Err("sökdomänsskriptet tar ett skriptnamn, en nod och en domän".into());
            };
            if n != crate::dns::SEARCH_NAME || node == "." || node == ".." {
                return Err("sökdomänsskriptet har fel argument".into());
            }
            need_name("Namnrymden", node)?;
            if !crate::dns::domain_ok(domain) {
                return Err(format!("\"{}\" är inget domännamn", short(domain)));
            }
            Ok(())
        }
        Script::PromSetup => match rest {
            [n, dir, conf] if n == crate::matvarden::SETUP_NAME && crate::services::dir_ok(dir) => {
                base64_ok(conf)
            }
            _ => Err("Prometheus skript tar tjänstekatalogen och inställningarna".into()),
        },
        Script::PromFiles => match rest {
            [n, dir, targets, rules] if n == crate::matvarden::FILES_NAME && crate::services::dir_ok(dir) => {
                base64_ok(targets)?;
                base64_ok(rules)
            }
            _ => Err("skriptet för mål och regler tar tjänstekatalogen och två filer".into()),
        },
        Script::PromStart => match rest {
            [n, dir, port, hours, mb]
                if n == crate::matvarden::START_NAME && crate::services::dir_ok(dir) =>
            {
                need_num("Porten", port)?;
                need_num("Tiden", hours)?;
                need_num("Storleken", mb)
            }
            _ => Err("Prometheus startskript tar katalog, port, timmar och storlek".into()),
        },
        Script::ExporterSetup => match rest {
            [n, dir, conf]
                if n == crate::matvarden::EXPORTER_SETUP_NAME && crate::matvarden::exporter_dir_ok(dir) =>
            {
                base64_ok(conf)
            }
            _ => Err("exportörens skript tar katalogen och inställningarna".into()),
        },
        Script::PostgresSetup => {
            let [n, dir, bin, pairs @ ..] = rest else {
                return Err(
                    "databasskriptet tar katalog, programkatalog och par av filnamn och innehåll".into(),
                );
            };
            if n != crate::postgres::SETUP_NAME {
                return Err("databasskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "databasskriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if !crate::postgres::bin_dir_ok(bin) {
                return Err(format!(
                    "PostgreSQL:s programkatalog {} ligger inte under {}",
                    short(bin),
                    crate::postgres::VERSION_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("databasskriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::postgres::file_ok(&pair[0]) {
                    return Err(format!("databasskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::PostgresStart => {
            let [n, dir, bin, port, user, db] = rest else {
                return Err(
                    "databasens startskript tar katalog, programkatalog, port, användare och databas".into(),
                );
            };
            if n != crate::postgres::START_NAME {
                return Err("databasens startskript har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "databasens katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if !crate::postgres::bin_dir_ok(bin) {
                return Err(format!(
                    "PostgreSQL:s programkatalog {} ligger inte under {}",
                    short(bin),
                    crate::postgres::VERSION_DIR
                ));
            }
            need_num("Porten", port)?;
            if !crate::postgres::name_ok(user) {
                return Err(format!(
                    "Databasanvändaren \"{}\" är inte giltig (bara gemener, siffror och _)",
                    short(user)
                ));
            }
            if !crate::postgres::name_ok(db) {
                return Err(format!(
                    "Databasnamnet \"{}\" är inte giltigt (bara gemener, siffror och _)",
                    short(db)
                ));
            }
            Ok(())
        }
        Script::PostgresStop => match rest {
            [n, pid] if n == crate::postgres::STOP_NAME => {
                if !crate::services::path_ok(pid) || !pid.ends_with("/service.pid") {
                    return Err(format!(
                        "databasens pid-fil {} ligger inte i en tjänstekatalog",
                        short(pid)
                    ));
                }
                Ok(())
            }
            _ => Err("databasens stoppskript tar en pid-fil".into()),
        },
        Script::ProxySetup => {
            let [n, dir, owner, pairs @ ..] = rest else {
                return Err("proxyskriptet tar katalog, användare och par av filnamn och innehåll".into());
            };
            if n != crate::proxy::SETUP_NAME {
                return Err("proxyskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "proxyskriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            // Bara användarna som Squid och Tinyproxy kör som.
            if !crate::proxy::user_ok(owner) {
                return Err(format!(
                    "proxyskriptet får inte ge katalogen till \"{}\"",
                    short(owner)
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("proxyskriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::proxy::file_ok(&pair[0]) {
                    return Err(format!("proxyskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::ProxyStart => {
            let [n, dir, prog] = rest else {
                return Err("proxyns startskript tar katalog och program".into());
            };
            if n != crate::proxy::START_NAME {
                return Err("proxyns startskript har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "proxyns katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if !crate::proxy::program_ok(prog) {
                return Err(format!("proxyns startskript får inte starta \"{}\"", short(prog)));
            }
            Ok(())
        }
        Script::IdsSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("IDS/IPS-skriptet tar katalog och par av filnamn och innehåll".into());
            };
            if n != crate::ids::SETUP_NAME {
                return Err("IDS/IPS-skriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "IDS/IPS-skriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("IDS/IPS-skriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::ids::file_ok(&pair[0]) {
                    return Err(format!("IDS/IPS-skriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::IdsStart => {
            let [n, dir, prog, mode, target] = rest else {
                return Err("IDS/IPS-startskriptet tar katalog, program, läge och mål".into());
            };
            if n != crate::ids::START_NAME {
                return Err("IDS/IPS-startskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "IDS/IPS-katalogen {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if !crate::ids::program_ok(prog) {
                return Err(format!(
                    "IDS/IPS-startskriptet får inte starta \"{}\"",
                    short(prog)
                ));
            }
            if !crate::ids::mode_ok(mode) {
                return Err(format!(
                    "IDS/IPS-läget \"{}\" är varken ids eller ips",
                    short(mode)
                ));
            }
            // Läget avgör målet: ett gränssnitt (IDS) eller ett könummer (IPS).
            if mode == "ips" {
                if target.parse::<u16>().is_err() {
                    return Err(format!("kön \"{}\" är inget tal", short(target)));
                }
            } else if !crate::ids::iface_ok(target) {
                return Err(format!(
                    "gränssnittet \"{}\" är inget giltigt namn",
                    short(target)
                ));
            }
            Ok(())
        }
        Script::IdsQueue => {
            let [n, action, queue, hook] = rest else {
                return Err("IDS/IPS-kö-skriptet tar handling, kö och koppling".into());
            };
            if n != crate::ids::QUEUE_NAME {
                return Err("IDS/IPS-kö-skriptet har fel skriptnamn".into());
            }
            if !crate::ids::queue_action_ok(action) {
                return Err(format!(
                    "kö-handlingen \"{}\" är varken up eller down",
                    short(action)
                ));
            }
            if queue.parse::<u16>().is_err() {
                return Err(format!("kön \"{}\" är inget tal", short(queue)));
            }
            if !crate::ids::hook_ok(hook) {
                return Err(format!(
                    "kopplingen \"{}\" är varken forward eller local",
                    short(hook)
                ));
            }
            Ok(())
        }
        Script::VpnSetup => {
            let [n, dir, conf] = rest else {
                return Err("VPN-skriptet tar katalog och konfiguration".into());
            };
            if n != crate::vpn::SETUP_NAME {
                return Err("VPN-skriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "VPN-gatewayns katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            base64_ok(conf)
        }
        Script::OpenvpnSetup => {
            let [n, dir, secret, conf] = rest else {
                return Err("OpenVPN-skriptet tar katalog, nyckel och konfiguration".into());
            };
            if n != crate::vpn::OPENVPN_SETUP_NAME {
                return Err("OpenVPN-skriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "VPN-gatewayns katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            base64_ok(secret)?;
            base64_ok(conf)
        }
        Script::OpenvpnStart => match rest {
            [n, dir] if n == crate::vpn::OPENVPN_START_NAME => {
                if !crate::services::dir_ok(dir) {
                    return Err(format!(
                        "VPN-gatewayns katalog {} ligger inte under {}",
                        short(dir),
                        crate::services::RUN_DIR
                    ));
                }
                Ok(())
            }
            _ => Err("OpenVPN:s startskript tar en tjänstekatalog".into()),
        },
        Script::MailSetup => {
            let [n, dir, data, _name, pairs @ ..] = rest else {
                return Err(
                    "e-postskriptet tar katalog, datamapp, namn och par av filnamn och innehåll".into(),
                );
            };
            if !crate::svcdata::dir_ok(data) || !data.ends_with("/brev") {
                return Err(format!(
                    "e-postskriptets datamapp {} är inte tillåten",
                    short(data)
                ));
            }
            if n != crate::mail::SETUP_NAME {
                return Err("e-postskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "e-postskriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("e-postskriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::mail::file_ok(&pair[0]) {
                    return Err(format!("e-postskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::MailStart => match rest {
            [n, dir] if n == crate::mail::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("e-postserverns startskript tar en tjänstekatalog".into()),
        },
        Script::LdapSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("katalogskriptet tar katalog och par av filnamn och innehåll".into());
            };
            if n != crate::ldap::SETUP_NAME {
                return Err("katalogskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "katalogskriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("katalogskriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::ldap::file_ok(&pair[0]) {
                    return Err(format!("katalogskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::LdapStart => match rest {
            [n, dir, port] if n == crate::ldap::START_NAME && crate::services::dir_ok(dir) => {
                need_num("Porten", port)
            }
            _ => Err("katalogserverns startskript tar en tjänstekatalog och en port".into()),
        },
        Script::AdSetup => {
            let [n, dir, data, _name, pairs @ ..] = rest else {
                return Err(
                    "domänskriptet tar katalog, datamapp, namn och par av filnamn och innehåll".into(),
                );
            };
            if n != crate::ad::SETUP_NAME
                || !crate::services::dir_ok(dir)
                || !crate::svcdata::dir_ok(data)
                || !data.ends_with("/ad")
                || pairs.len() % 2 != 0
            {
                return Err("domänskriptet tar en tjänstekatalog, en domänmapp och par".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::ad::file_ok(&pair[0]) {
                    return Err(format!("domänskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::AdStart => match rest {
            [n, dir] if n == crate::ad::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("domänkontrollantens startskript tar en tjänstekatalog".into()),
        },
        Script::AdClient => match rest {
            [n, dir, conf] if n == crate::ad::CLIENT_NAME && ad_client_dir_ok(dir) => base64_ok(conf),
            _ => Err("domänklientens skript tar datorns mapp och en fil".into()),
        },
        Script::AdMemberSetup => match rest {
            [n, dir, krb5, resolv, join]
                if n == crate::ad::MEMBER_SETUP_NAME && crate::services::dir_ok(dir) =>
            {
                base64_ok(krb5)?;
                base64_ok(resolv)?;
                base64_ok(join)
            }
            _ => Err("domänfilserverns skript tar en tjänstekatalog och tre filer".into()),
        },
        Script::AdMemberStart => match rest {
            [n, dir] if n == crate::ad::MEMBER_START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("domänfilserverns startskript tar en tjänstekatalog".into()),
        },
        Script::AdLogin => match rest {
            [n, dir, user, realm, server, password]
                if n == crate::ad::LOGIN_NAME
                    && ad_client_dir_ok(dir)
                    && (crate::ad::name_ok(user) || user == "administrator")
                    && crate::ad::realm_ok(&realm.to_ascii_lowercase())
                    && server
                        .strip_suffix(&format!(".{}", realm.to_ascii_lowercase()))
                        .is_some_and(|h| h == crate::ad::host_name(h)) =>
            {
                base64_ok(password)
            }
            _ => Err("inloggningsprovet tar datorns mapp, användare, domän, server och lösenord".into()),
        },
        Script::PbxSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("växelns skript tar katalog och par av filnamn och innehåll".into());
            };
            if n != crate::voip::pbx::SETUP_NAME || !crate::services::dir_ok(dir) || pairs.len() % 2 != 0 {
                return Err("växelns skript tar en tjänstekatalog och par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::voip::pbx::file_ok(&pair[0]) {
                    return Err(format!("växelns skript får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::PbxStart => match rest {
            [n, dir] if n == crate::voip::pbx::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("växelns startskript tar en tjänstekatalog".into()),
        },
        Script::PhoneSetup => match rest {
            [n, dir, config, accounts]
                if n == crate::voip::phone::SETUP_NAME && crate::voip::phone::dir_ok(dir) =>
            {
                base64_ok(config)?;
                // Utan växel är filen tom, och då skrivs ingen telefon.
                base64_ok(accounts)
            }
            _ => Err("telefonens skript tar en telefonkatalog och två filer".into()),
        },
        Script::PhoneStart => match rest {
            [n, dir] if n == crate::voip::phone::START_NAME && crate::voip::phone::dir_ok(dir) => Ok(()),
            _ => Err("telefonens startskript tar en telefonkatalog".into()),
        },
        Script::PhoneBridge => match rest {
            [n, ports @ ..] if n == crate::voip::phone::BRIDGE_NAME && ports.len() >= 2 => {
                need_ns(ctx, "telefonens brygga")?;
                ports.iter().try_for_each(|p| need_name("Porten", p))
            }
            _ => Err("telefonens bryggskript tar minst två portar".into()),
        },
        Script::MqttSetup => match rest {
            [n, dir, conf, acl, passwd, engine]
                if n == crate::iot::broker::SETUP_NAME && crate::services::dir_ok(dir) =>
            {
                [conf, acl, passwd, engine]
                    .into_iter()
                    .try_for_each(|f| base64_ok(f))
            }
            _ => Err("MQTT-skriptet tar en tjänstekatalog och fyra filer".into()),
        },
        Script::MqttStart => match rest {
            [n, dir, exe, port]
                if n == crate::iot::broker::START_NAME
                    && crate::services::dir_ok(dir)
                    && *exe == crate::rstpd::exe() =>
            {
                need_num("Porten", port)
            }
            _ => Err("MQTT-startskriptet tar en tjänstekatalog, programmet och en port".into()),
        },
        Script::IotSetup => match rest {
            [n, dir, config] if n == crate::iot::device::SETUP_NAME && crate::iot::device::dir_ok(dir) => {
                base64_ok(config)
            }
            _ => Err("IoT-skriptet tar en enhetskatalog och en fil".into()),
        },
        Script::IotStart => match rest {
            [n, dir, exe]
                if n == crate::iot::device::START_NAME
                    && crate::iot::device::dir_ok(dir)
                    && *exe == crate::rstpd::exe() =>
            {
                Ok(())
            }
            _ => Err("IoT-startskriptet tar en enhetskatalog och programmet".into()),
        },
        Script::ModbusSetup => match rest {
            [n, dir, config]
                if n == crate::modbus::device::SETUP_NAME && crate::modbus::device::dir_ok(dir) =>
            {
                base64_ok(config)
            }
            _ => Err("Modbus-skriptet tar en rollkatalog och en fil".into()),
        },
        Script::ModbusStart => match rest {
            [n, dir, exe, role]
                if n == crate::modbus::device::START_NAME
                    && crate::modbus::device::dir_ok(dir)
                    && *exe == crate::rstpd::exe()
                    && crate::modbus::device::Role::ALL.iter().any(|r| {
                        r.word() == role.as_str() && dir.ends_with(&format!("/modbus-{}", r.word()))
                    }) =>
            {
                need_ns(ctx, "Modbus")
            }
            _ => Err("Modbus-startskriptet tar en rollkatalog, programmet och rollen".into()),
        },
        Script::PortalSetup => match rest {
            [n, dir, config] if n == crate::gastportal::SETUP_NAME && crate::gastportal::dir_ok(dir) => {
                base64_ok(config)
            }
            _ => Err("portalskriptet tar en portalkatalog och en fil".into()),
        },
        Script::PortalStart => match rest {
            [n, dir, exe]
                if n == crate::gastportal::START_NAME
                    && crate::gastportal::dir_ok(dir)
                    && *exe == crate::rstpd::exe() =>
            {
                Ok(())
            }
            _ => Err("portalens startskript tar en portalkatalog och programmet".into()),
        },
        Script::IotSend => match rest {
            [n, dir, exe, topic, payload]
                if n == crate::iot::broker::SEND_NAME
                    && crate::services::dir_ok(dir)
                    && *exe == crate::rstpd::exe()
                    && crate::iot::topic_ok(topic, false)
                    && iot_command_ok(payload) =>
            {
                need_ns(ctx, "IoT-kommandot")
            }
            _ => Err("kommandoskriptet tar en tjänstekatalog, programmet, ett ämne och ett kommando".into()),
        },
        Script::RadiusSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("RADIUS-skriptet tar katalog och par av filnamn och innehåll".into());
            };
            if n != crate::radius::SETUP_NAME || !crate::services::dir_ok(dir) || pairs.len() % 2 != 0 {
                return Err("RADIUS-skriptet tar en tjänstekatalog och par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::radius::file_ok(&pair[0]) {
                    return Err(format!("RADIUS-skriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
                if !crate::radius::content_ok(dir, &pair[0], &pair[1]) {
                    return Err(format!("{} är inte den som planen skriver", short(&pair[0])));
                }
            }
            Ok(())
        }
        Script::TacacsSetup => match rest {
            [n, dir, config] if n == crate::aaa::service::SETUP_NAME && crate::services::dir_ok(dir) => {
                base64_ok(config)?;
                let parsed = crate::services::unbase64(config)
                    .and_then(|j| serde_json::from_str::<crate::aaa::TacacsConfig>(&j).ok());
                if parsed.is_some() {
                    Ok(())
                } else {
                    Err("TACACS+-filen är inte den som planen skriver".into())
                }
            }
            _ => Err("TACACS+-skriptet tar en tjänstekatalog och en fil".into()),
        },
        Script::RadiusStart => match rest {
            [n, dir] if n == crate::radius::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("RADIUS-serverns startskript tar en tjänstekatalog".into()),
        },
        Script::Dot1xSwitchSetup => {
            let [n, dir, table, pairs @ ..] = rest else {
                return Err("802.1X-skriptet tar katalog, tabell och portar".into());
            };
            let table_ok = ["bridge ", "netdev "]
                .iter()
                .find_map(|f| table.strip_prefix(f))
                .and_then(|t| t.strip_prefix(crate::dot1x::TABLE_PREFIX))
                .is_some_and(|r| dir.ends_with(&format!("/s{r}")));
            if n != crate::dot1x::SWITCH_SETUP_NAME
                || !crate::dot1x::dir_ok(dir, 's')
                || !table_ok
                || pairs.len() % 3 != 0
            {
                return Err("802.1X-skriptet tar en switchkatalog, dess tabell och portar".into());
            }
            for port in pairs.chunks(3) {
                if !port[0].split(',').all(crate::dot1x::iface_ok) {
                    return Err(format!("\"{}\" är inget giltigt portnamn", short(&port[0])));
                }
                for d in port[0].split(',') {
                    protect_attach(ctx, d, "802.1X")?;
                }
                if !crate::dot1x::ovs_port_field_ok(&port[1]) {
                    return Err("802.1X-portens Open vSwitch-fält är fel".into());
                }
                base64_ok(&port[2])?;
            }
            Ok(())
        }
        Script::Dot1xDir(name) => match rest {
            [n, dir] if n == name && crate::dot1x::dir_ok(dir, 's') => Ok(()),
            _ => Err("802.1X-skriptet tar en switchkatalog".into()),
        },
        Script::Dot1xClientSetup => match rest {
            [n, dir, iface, conf]
                if n == crate::dot1x::CLIENT_SETUP_NAME
                    && crate::dot1x::dir_ok(dir, 'c')
                    && crate::dot1x::iface_ok(iface) =>
            {
                base64_ok(conf)
            }
            _ => Err("802.1X-inloggningen tar en datorkatalog, ett gränssnitt och innehåll".into()),
        },
        Script::Dot1xClient(name) => match rest {
            [n, dir, iface]
                if n == name && crate::dot1x::dir_ok(dir, 'c') && crate::dot1x::iface_ok(iface) =>
            {
                Ok(())
            }
            _ => Err("802.1X-skriptet tar en datorkatalog och ett gränssnitt".into()),
        },
        Script::FilesSetup => {
            let [n, dir, data, _name, pairs @ ..] = rest else {
                return Err(
                    "filserverskriptet tar katalog, datamapp, namn och par av filnamn och innehåll".into(),
                );
            };
            if !crate::svcdata::dir_ok(data) || !data.ends_with("/filer") {
                return Err(format!(
                    "filserverskriptets datamapp {} är inte tillåten",
                    short(data)
                ));
            }
            if n != crate::fileserver::SETUP_NAME {
                return Err("filserverskriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "filserverskriptets katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            if pairs.len() % 2 != 0 {
                return Err("filserverskriptet tar par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::fileserver::file_ok(&pair[0]) {
                    return Err(format!("filserverskriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::Data => match rest {
            [n, cmd] if n == crate::svcdata::SCRIPT_NAME && cmd == "list" => Ok(()),
            [n, cmd, dir]
                if n == crate::svcdata::SCRIPT_NAME && cmd == "info" && crate::svcdata::dir_ok(dir) =>
            {
                Ok(())
            }
            [n, cmd, dirs @ ..]
                if n == crate::svcdata::SCRIPT_NAME
                    && cmd == "clear"
                    && !dirs.is_empty()
                    && dirs.iter().all(|d| crate::svcdata::dir_ok(d)) =>
            {
                Ok(())
            }
            _ => {
                Err("dataskriptet tar list, info MAPP eller clear MAPP... under /var/lib/natlabb/data".into())
            }
        },
        Script::FilesStart(start) => match rest {
            [n, dir] if n == start && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("filserverns startskript tar en tjänstekatalog".into()),
        },
        Script::IpsecSetup => {
            let [n, dir, strongswan, swanctl] = rest else {
                return Err("IPsec-skriptet tar katalog och två konfigurationer".into());
            };
            if n != crate::ipsec::SETUP_NAME {
                return Err("IPsec-skriptet har fel skriptnamn".into());
            }
            if !crate::services::dir_ok(dir) {
                return Err(format!(
                    "IPsec-gatewayns katalog {} ligger inte under {}",
                    short(dir),
                    crate::services::RUN_DIR
                ));
            }
            base64_ok(strongswan)?;
            base64_ok(swanctl)
        }
        Script::IpsecStart => match rest {
            [n, dir, charon] if n == crate::ipsec::START_NAME => {
                if !crate::services::dir_ok(dir) {
                    return Err(format!(
                        "IPsec-gatewayns katalog {} ligger inte under {}",
                        short(dir),
                        crate::services::RUN_DIR
                    ));
                }
                if !crate::ipsec::charon_ok(charon) {
                    return Err(format!(
                        "charon får bara startas från {} (inte {})",
                        crate::ipsec::CHARON_PATHS.join(" eller "),
                        short(charon)
                    ));
                }
                Ok(())
            }
            _ => Err("IPsec-startskriptet tar en tjänstekatalog och sökvägen till charon".into()),
        },
        Script::IpsecSas => match rest {
            [n, dir] if n == crate::ipsec::SAS_NAME => {
                if !crate::services::dir_ok(dir) {
                    return Err(format!(
                        "IPsec-gatewayns katalog {} ligger inte under {}",
                        short(dir),
                        crate::services::RUN_DIR
                    ));
                }
                Ok(())
            }
            _ => Err("IPsec-skriptet för SA:er tar en tjänstekatalog".into()),
        },
        Script::IpsecPki => match rest {
            [n, gws @ ..] if n == crate::ipsec_cert::PKI_NAME && !gws.is_empty() && gws.len() % 3 == 0 => {
                for g in gws.chunks(3) {
                    if !crate::services::dir_ok(&g[0]) {
                        return Err(format!(
                            "IPsec-gatewayns katalog {} ligger inte under {}",
                            short(&g[0]),
                            crate::services::RUN_DIR
                        ));
                    }
                    if !crate::ipsec_cert::identity_ok(&g[1]) || !crate::ipsec_cert::state_ok(&g[2]) {
                        return Err(
                            "IPsec-certifikatskriptet fick en ogiltig identitet eller tillstånd".into(),
                        );
                    }
                }
                Ok(())
            }
            _ => {
                Err("IPsec-certifikatskriptet tar katalog, identitet och tillstånd för varje gateway".into())
            }
        },
        Script::LabPki => lab_pki(rest),
        Script::Pxe => match rest {
            [n, dir, boot, image, kernel, initrd]
                if n == crate::pxe::SCRIPT_NAME && crate::pxe::pool_dir_ok(dir) =>
            {
                base64_ok(boot)?;
                if !image.is_empty() {
                    base64_ok(image)?;
                }
                for p in [kernel, initrd] {
                    if !p.is_empty() && !crate::pxe::path_ok(p) {
                        return Err(format!("\"{}\" får inte läggas i TFTP-roten", short(p)));
                    }
                }
                Ok(())
            }
            _ => Err("nätstartsskriptet tar en TFTP-mapp, startskriptet och filerna".into()),
        },
        Script::Dnssec => match rest {
            [n, args @ ..] if n == crate::dnssec::SCRIPT_NAME && crate::dnssec::args_ok(args) => Ok(()),
            _ => Err("DNSSEC-skriptet fick ogiltiga argument".into()),
        },
        Script::LabTrust => match rest {
            [n, nodes @ ..] if n == crate::webcert::TRUST_NAME && !nodes.is_empty() => {
                if let Some(bad) = nodes.iter().find(|n| !resolv_name_ok(n)) {
                    return Err(format!("Namnrymden \"{}\" är inte tillåten", short(bad)));
                }
                Ok(())
            }
            _ => Err("tillitsskriptet tar en eller flera noder".into()),
        },
        Script::RpkiSetup => match rest {
            [n, dir, roas] if n == crate::rpki::SETUP_NAME && crate::services::dir_ok(dir) => base64_ok(roas),
            _ => Err("RPKI-skriptet tar en tjänstekatalog och ROA-filen".into()),
        },
        Script::RpkiStart => match rest {
            [n, dir, port]
                if n == crate::rpki::START_NAME
                    && crate::services::dir_ok(dir)
                    && port.parse::<u16>().is_ok_and(|p| p > 0 && p.to_string() == *port) =>
            {
                Ok(())
            }
            _ => Err("RPKI-serverns startskript tar en tjänstekatalog och en port".into()),
        },
        Script::NtpSetup => match rest {
            [n, dir, conf] if n == crate::ntp::SETUP_NAME && crate::ntp::dir_ok(dir) => base64_ok(conf),
            _ => Err("chrony-skriptet tar en tjänstekatalog och konfigurationen".into()),
        },
        Script::NtpStart => match rest {
            [n, dir] if n == crate::ntp::START_NAME && crate::ntp::dir_ok(dir) => Ok(()),
            _ => Err("chronys startskript tar en tjänstekatalog".into()),
        },
        Script::NtpShow => match rest {
            [n, dir, q]
                if n == crate::ntp::SHOW_NAME
                    && crate::ntp::dir_ok(dir)
                    && crate::ntp::QUERIES.contains(&q.as_str()) =>
            {
                Ok(())
            }
            _ => Err("chrony-skriptet tar en tjänstekatalog och sources eller tracking".into()),
        },
        Script::ZtSetup => match rest {
            [n, args @ ..] if n == crate::zerotrust::SETUP_NAME && crate::zerotrust::setup_args_ok(args) => {
                Ok(())
            }
            _ => {
                Err("åtkomstgatewayens skript tar tjänstekatalogen, konfigurationen och certifikaten".into())
            }
        },
        Script::ZtStart => match rest {
            [n, dir] if n == crate::zerotrust::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("åtkomstgatewayens startskript tar tjänstekatalogen".into()),
        },
        Script::WafSetup => match rest {
            [n, args @ ..] if n == crate::waf::SETUP_NAME && crate::waf::setup_args_ok(args) => Ok(()),
            _ => Err("webbrandväggens skript tar tjänstekatalogen och två filer".into()),
        },
        Script::DnsForward => match rest {
            [n, args @ ..] if n == crate::kryptdns::FWD_NAME && crate::kryptdns::start_args_ok(args) => {
                Ok(())
            }
            _ => Err("vidarebefordrarens skript tar sin katalog och en konfiguration".into()),
        },
        Script::WafStart => match rest {
            [n, dir] if n == crate::waf::START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("webbrandväggens startskript tar tjänstekatalogen".into()),
        },
        Script::ZtProtect => match rest {
            [n, args @ ..]
                if n == crate::zerotrust::PROTECT_NAME && crate::zerotrust::protect_args_ok(args) =>
            {
                Ok(())
            }
            _ => Err("skyddsskriptet tar portar och adresser".into()),
        },
        Script::SyslogSetup => match rest {
            [n, dir, conf] if n == crate::syslog::SETUP_NAME && crate::syslog::node_of(dir).is_some() => {
                base64_ok(conf)
            }
            _ => Err("rsyslog-skriptet tar en tjänstekatalog och konfigurationen".into()),
        },
        Script::SyslogStart => match rest {
            [n, dir, node_dir, role]
                if n == crate::syslog::START_NAME
                    && crate::syslog::node_of(dir) == Some(node_dir.as_str())
                    && (role == "server" || role == "sender") =>
            {
                Ok(())
            }
            _ => Err(
                "rsyslogs startskript tar tjänstekatalogen, nodens katalog och server eller sender".into(),
            ),
        },
        Script::SnmpSetup | Script::MonitorSetup => {
            let name = if matches!(kind, Script::SnmpSetup) {
                crate::monitor::AGENT_SETUP_NAME
            } else {
                crate::monitor::SETUP_NAME
            };
            match rest {
                [n, dir, conf] if n == name && crate::services::dir_ok(dir) => base64_ok(conf),
                _ => Err("SNMP-skriptet tar en tjänstekatalog och konfigurationen".into()),
            }
        }
        Script::SnmpStart => match rest {
            [n, dir] if n == crate::monitor::AGENT_START_NAME && crate::services::dir_ok(dir) => Ok(()),
            _ => Err("snmpd:s startskript tar en tjänstekatalog".into()),
        },
        Script::MonitorStart => match rest {
            [n, dir, targets @ ..]
                if n == crate::monitor::START_NAME
                    && crate::services::dir_ok(dir)
                    && !targets.is_empty()
                    && targets.iter().all(|t| t.parse::<std::net::Ipv4Addr>().is_ok()) =>
            {
                Ok(())
            }
            _ => Err("övervakningens startskript tar en tjänstekatalog och IPv4-adresser".into()),
        },
        Script::FrrSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("FRR-skriptet tar katalog och par av demon och konfiguration".into());
            };
            if n != crate::frr::SETUP_NAME && n != crate::frr::SECRET_SETUP_NAME {
                return Err("FRR-skriptet har fel skriptnamn".into());
            }
            frr_dir(dir)?;
            if pairs.is_empty() || pairs.len() % 2 != 0 {
                return Err("FRR-skriptet tar par av demon och konfiguration".into());
            }
            for pair in pairs.chunks(2) {
                frr_daemon(&pair[0])?;
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::FrrStart => {
            // Startar demoner i en namnrymd, aldrig på datorn själv.
            need_ns(ctx, "FRR:s startskript")?;
            let [n, dir, daemons @ ..] = rest else {
                return Err("FRR:s startskript tar katalog och demoner".into());
            };
            if n != crate::frr::START_NAME && n != crate::frr::RESTART_NAME {
                return Err("FRR:s startskript har fel skriptnamn".into());
            }
            frr_dir(dir)?;
            // Feltestet startar en stoppad demon igen, bredvid en zebra som kör.
            if n == crate::frr::RESTART_NAME {
                frr_dir(dir)?;
                return match daemons {
                    [d] if d != "zebra" => frr_daemon(d),
                    _ => Err("FRR:s omstart tar en demon, inte zebra".into()),
                };
            }
            if daemons.first().map(String::as_str) != Some("zebra") {
                return Err("FRR:s startskript måste starta zebra först".into());
            }
            daemons.iter().try_for_each(|d| frr_daemon(d))
        }
        Script::FrrStop => match rest {
            [n, dir] if n == crate::frr::STOP_NAME => frr_dir(dir),
            _ => Err("FRR:s stoppskript tar nodens katalog".into()),
        },
        Script::FrrShow => match rest {
            [n, dir] if n == crate::frr::SHOW_NAME => frr_dir(dir),
            _ => Err("FRR:s skript för grannar och sessioner tar nodens katalog".into()),
        },
        Script::VrrpSetup => match rest {
            [n, dir, conf] if n == crate::vrrp::SETUP_NAME => {
                vrrp_dir(dir)?;
                base64_ok(conf)
            }
            _ => Err("keepalived-skriptet tar nodens katalog och konfigurationen".into()),
        },
        Script::EigrpSetup => match rest {
            [n, dir, conf] if n == crate::eigrp::SETUP_NAME && crate::eigrp::dir_ok(dir) => base64_ok(conf),
            _ => Err("EIGRP-skriptet tar nodens katalog och konfigurationen".into()),
        },
        Script::HsrpSetup => match rest {
            [n, dir, conf] if n == crate::hsrp::SETUP_NAME && crate::hsrp::dir_ok(dir) => base64_ok(conf),
            _ => Err("HSRP-skriptet tar nodens katalog och konfigurationen".into()),
        },
        Script::VrrpStart => {
            // Startar en demon i en namnrymd, aldrig på datorn själv.
            need_ns(ctx, "keepaliveds startskript")?;
            match rest {
                [n, dir] if n == crate::vrrp::START_NAME => vrrp_dir(dir),
                _ => Err("keepaliveds startskript tar nodens katalog".into()),
            }
        }
        Script::WanWatch => {
            need_ns(ctx, "vakten för internetlänkarna")?;
            match rest {
                [n, dir, every, fail, ok, mode, links @ ..]
                    if n == crate::wan::WATCH_NAME
                        && !links.is_empty()
                        && links.len() <= crate::wan::MAX_UPLINKS =>
                {
                    wan_dir(dir)?;
                    for (v, max) in [(every, 60u32), (fail, 20), (ok, 20)] {
                        if !v.parse::<u32>().is_ok_and(|x| (1..=max).contains(&x)) {
                            return Err("vaktens tider och antal ligger utanför gränserna".into());
                        }
                    }
                    if !matches!(mode.as_str(), "failover" | "balance") {
                        return Err("vaktens läge är varken failover eller balance".into());
                    }
                    if !links.iter().all(|l| crate::wan::link_arg_ok(l)) {
                        return Err("en länk till vakten går inte att tolka".into());
                    }
                    Ok(())
                }
                _ => Err("vakten för internetlänkarna har fel argument".into()),
            }
        }
        Script::WanStop => match rest {
            [n, dir] if n == crate::wan::STOP_NAME => wan_dir(dir),
            _ => Err("stoppskriptet för internetlänkarna tar nodens katalog".into()),
        },
        Script::WanShow => {
            need_ns(ctx, "skriptet för internetlänkarnas tillstånd")?;
            match rest {
                [n, dir] if n == crate::wan::SHOW_NAME => wan_dir(dir),
                _ => Err("skriptet för internetlänkarna tar nodens katalog".into()),
            }
        }
        Script::VrrpStop => match rest {
            [n, dir] if n == crate::vrrp::STOP_NAME => vrrp_dir(dir),
            _ => Err("keepaliveds stoppskript tar nodens katalog".into()),
        },
        Script::SdwanWg => {
            need_ns(ctx, "SD-WAN:s tunnlar")?;
            match rest {
                [n, dir, conf, iface, addr] if n == crate::sdwan::WG_SETUP_NAME => {
                    sdwan_dir(dir)?;
                    base64_ok(conf)?;
                    let inner = addr
                        .strip_suffix("/31")
                        .and_then(|a| a.parse::<std::net::Ipv4Addr>().ok())
                        .is_some_and(|a| a.octets()[..2] == [100, 100]);
                    if crate::sdwan::iface_ok(iface) && inner {
                        Ok(())
                    } else {
                        Err("SD-WAN-tunneln har fel gränssnitt eller adress".into())
                    }
                }
                _ => Err("skriptet för SD-WAN-tunneln har fel argument".into()),
            }
        }
        Script::SdwanStart => {
            need_ns(ctx, "SD-WAN-agenten")?;
            match rest {
                [n, dir, exe, config] if n == crate::sdwan::START_NAME && *exe == crate::rstpd::exe() => {
                    sdwan_dir(dir)?;
                    base64_ok(config)
                }
                _ => Err("SD-WAN-agenten får bara startas med nodens katalog och det här programmet".into()),
            }
        }
        Script::SdwanDown => {
            need_ns(ctx, "SD-WAN:s nedrivning")?;
            match rest {
                [n, dir] if n == crate::sdwan::DOWN_NAME => sdwan_dir(dir),
                _ => Err("SD-WAN:s nedrivning tar nodens katalog".into()),
            }
        }
        Script::SdwanShow => {
            need_ns(ctx, "SD-WAN:s läge")?;
            match rest {
                [n, dir] if n == crate::sdwan::SHOW_NAME => sdwan_dir(dir),
                _ => Err("skriptet för SD-WAN:s läge tar nodens katalog".into()),
            }
        }
        Script::VrrpShow => {
            need_ns(ctx, "keepaliveds skript för tillståndet")?;
            match rest {
                [n, dir] if n == crate::vrrp::SHOW_NAME => vrrp_dir(dir),
                _ => Err("keepaliveds skript för tillståndet tar nodens katalog".into()),
            }
        }
        Script::PppoeSetup => {
            let [n, dir, pairs @ ..] = rest else {
                return Err("PPPoE-skriptet tar katalog och par av filnamn och innehåll".into());
            };
            if n != crate::pppoe::SETUP_NAME || !crate::pppoe::dir_ok(dir) || pairs.len() % 2 != 0 {
                return Err("PPPoE-skriptet tar en sidas katalog och par av filnamn och innehåll".into());
            }
            for pair in pairs.chunks(2) {
                if !crate::pppoe::file_ok(&pair[0]) {
                    return Err(format!("PPPoE-skriptet får inte skriva {}", short(&pair[0])));
                }
                base64_ok(&pair[1])?;
            }
            Ok(())
        }
        Script::PdServer => {
            need_ns(ctx, "Prefixdelegeringen")?;
            match rest {
                [n, dir, iface, config]
                    if n == crate::pd::SERVER_NAME
                        && crate::pd::dir_ok(dir)
                        && config
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)) =>
                {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("prefixservern tar katalog, gränssnitt och konfiguration".into()),
            }
        }
        Script::PdClient => {
            need_ns(ctx, "Prefixdelegeringen")?;
            match rest {
                [n, dir, lease, lans @ ..]
                    if n == crate::pd::CLIENT_NAME
                        && crate::pd::dir_ok(dir)
                        && crate::dhclient::path_ok(lease, ".leases")
                        && !lans.is_empty() =>
                {
                    lans.iter().try_for_each(|l| need_name("Gränssnittet", l))
                }
                _ => Err("prefixklienten tar katalog, lånefil och LAN-portar".into()),
            }
        }
        Script::PdStop => match rest {
            [n, dir, files @ ..]
                if n == crate::pd::STOP_NAME
                    && crate::pd::dir_ok(dir)
                    && !files.is_empty()
                    && files.iter().all(|f| pd_pid_ok(dir, f)) =>
            {
                Ok(())
            }
            _ => Err("prefixstoppet tar bara Nätlabbs egna pid-filer".into()),
        },
        Script::PdShow => {
            need_ns(ctx, "Läsningen av prefixdelegeringen")?;
            match rest {
                [n, dir] if n == crate::pd::SHOW_NAME && crate::pd::dir_ok(dir) => Ok(()),
                _ => Err("läsningen tar bara tjänstekatalogen".into()),
            }
        }
        Script::Srv6Show => {
            need_ns(ctx, "SRv6-läsningen")?;
            match rest {
                [n] if n == crate::srv6::SHOW_NAME => Ok(()),
                _ => Err("SRv6-läsningen tar inga argument".into()),
            }
        }
        Script::PppoeServer => {
            need_ns(ctx, "PPPoE-serverns startskript")?;
            match rest {
                [n, dir, iface, local, first, count]
                    if n == crate::pppoe::SERVER_NAME
                        && crate::pppoe::dir_ok(dir)
                        && dir.ends_with("/server")
                        && local.parse::<std::net::Ipv4Addr>().is_ok()
                        && first.parse::<std::net::Ipv4Addr>().is_ok()
                        && count
                            .parse::<u16>()
                            .is_ok_and(|c| (1..=crate::pppoe::MAX_POOL).contains(&c)) =>
                {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("PPPoE-serverns startskript tar katalog, gränssnitt, adresser och antal".into()),
            }
        }
        Script::PppoeClient => {
            need_ns(ctx, "PPPoE-klientens startskript")?;
            match rest {
                [n, dir]
                    if n == crate::pppoe::CLIENT_NAME
                        && crate::pppoe::dir_ok(dir)
                        && dir.ends_with("/client") =>
                {
                    Ok(())
                }
                _ => Err("PPPoE-klientens startskript tar nodens katalog".into()),
            }
        }
        Script::PppoeStop => match rest {
            [n, dir] if n == crate::pppoe::STOP_NAME && crate::pppoe::dir_ok(dir) => Ok(()),
            _ => Err("PPPoE-stoppskriptet tar en sidas katalog".into()),
        },
        Script::PppoeShow => {
            need_ns(ctx, "PPPoE-skriptet för tillståndet")?;
            match rest {
                [n, dir, log]
                    if n == crate::pppoe::SHOW_NAME
                        && crate::pppoe::dir_ok(dir)
                        && matches!(log.as_str(), "client.log" | "session.log") =>
                {
                    Ok(())
                }
                _ => Err("PPPoE-skriptet för tillståndet tar en sidas katalog och loggen".into()),
            }
        }
        Script::Nat64Start => {
            need_ns(ctx, "NAT64-startskriptet")?;
            match rest {
                [n, dir, conf, pool, prefix]
                    if n == crate::nat64::START_NAME && crate::nat64::dir_ok(dir) =>
                {
                    let node = dir.rsplit('/').next().unwrap_or_default();
                    let (Some(p), Some(a)) =
                        (crate::nat64::parse_prefix(prefix), crate::nat64::parse_pool(pool))
                    else {
                        return Err("NAT64 kräver ett giltigt prefix och en giltig pool".into());
                    };
                    let want = crate::services::base64(&crate::nat64::tayga_conf(node, p, a));
                    if *conf != want
                        || *prefix != crate::nat64::prefix_text(p)
                        || *pool != format!("{}/{}", a.0, a.1)
                    {
                        return Err("NAT64-konfigurationen är inte den som Nätlabb skriver".into());
                    }
                    Ok(())
                }
                _ => {
                    Err("NAT64-startskriptet tar nodens katalog, konfigurationen, poolen och prefixet".into())
                }
            }
        }
        Script::Nat64Stop => match rest {
            [n, dir] if n == crate::nat64::STOP_NAME && crate::nat64::dir_ok(dir) => Ok(()),
            _ => Err("NAT64-stoppskriptet tar en nods katalog".into()),
        },
        Script::Nat64Show => {
            need_ns(ctx, "NAT64-skriptet för tillståndet")?;
            match rest {
                [n, dir] if n == crate::nat64::SHOW_NAME && crate::nat64::dir_ok(dir) => Ok(()),
                _ => Err("NAT64-skriptet för tillståndet tar en nods katalog".into()),
            }
        }
        Script::WifiCheck => match rest {
            [n] if n == crate::wifi::PREFLIGHT_NAME && !ctx.in_ns => Ok(()),
            _ => Err("kontrollen av trådlöst tar inga argument och körs på datorn".into()),
        },
        Script::WifiSetup => match rest {
            [n, dir, file, data]
                if n == crate::wifi::SETUP_NAME
                    && crate::wifi::dir_ok(dir)
                    && matches!(file.as_str(), "hostapd.conf" | "wpa.conf") =>
            {
                base64_ok(data)
            }
            [n, dir, file, data]
                if n == crate::wifi::SETUP_NAME
                    && crate::wifi::dir_ok(dir)
                    && matches!(file.as_str(), "vlan0" | "vlan1" | "vlan2" | "vlan3")
                    && crate::services::unbase64(data)
                        .is_some_and(|t| crate::wifi_enterprise::vlan_file_ok(&t)) =>
            {
                base64_ok(data)
            }
            _ => Err("det trådlösa skriptet tar nodens katalog, filnamn och innehåll".into()),
        },
        // Radiokorten flyttas och får gränssnitt bara inne i en namnrymd;
        // skripten kontrollerar att kortet är simulerat.
        Script::WifiMove => {
            need_ns(ctx, "skriptet som flyttar radiokort")?;
            match rest {
                [n, phy, ns] if n == crate::wifi::MOVE_NAME && crate::wifi::phy_ok(phy) => {
                    need_name("Namnrymden", ns)
                }
                _ => Err("flytten tar radiokortet nl-NOD och namnrymden".into()),
            }
        }
        Script::WifiIface => match rest {
            [n, phy, iface] if n == crate::wifi::IFACE_NAME && crate::wifi::phy_ok(phy) => {
                need_ns(ctx, "trådlösa gränssnitt")?;
                need_name("Gränssnittet", iface)
            }
            _ => Err("skriptet tar radiokortet nl-NOD och gränssnittet".into()),
        },
        Script::WifiAp => {
            need_ns(ctx, "accesspunktens startskript")?;
            match rest {
                [n, dir] if n == crate::wifi::AP_NAME && crate::wifi::dir_ok(dir) => Ok(()),
                _ => Err("accesspunktens startskript tar nodens katalog".into()),
            }
        }
        Script::WifiSta => {
            need_ns(ctx, "den trådlösa datorns startskript")?;
            match rest {
                [n, dir, iface] if n == crate::wifi::STA_NAME && crate::wifi::dir_ok(dir) => {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("startskriptet tar nodens katalog och gränssnittet".into()),
            }
        }
        Script::MacsecSetup => match rest {
            [n, dir, file, content]
                if n == crate::macsec::SETUP_NAME
                    && crate::macsec::dir_ok(dir)
                    && matches!(file.as_str(), "wpa.conf" | "sa.batch") =>
            {
                base64_ok(content)?;
                if crate::macsec::content_ok(dir, file, content) {
                    Ok(())
                } else {
                    Err(format!("{file} är inte den som planen skriver"))
                }
            }
            _ => Err("MACsec-skriptet tar ändens katalog, filen och innehållet".into()),
        },
        Script::MacsecStart => match rest {
            [n, dir, under]
                if n == crate::macsec::START_NAME
                    && crate::macsec::dir_ok(dir)
                    && crate::macsec::underlay_ok(under) =>
            {
                Ok(())
            }
            _ => Err("MACsec-startskriptet tar ändens katalog och veth-änden".into()),
        },
        Script::MacsecApply => match rest {
            [n, dir] if n == crate::macsec::APPLY_NAME && crate::macsec::dir_ok(dir) => Ok(()),
            _ => Err("MACsec-nycklarna tar ändens katalog".into()),
        },
        Script::MacsecWait => match rest {
            [n, dir, under, dev, secs, watch]
                if n == crate::macsec::WAIT_NAME
                    && crate::macsec::dir_ok(dir)
                    && crate::macsec::underlay_ok(under)
                    && is_num(secs)
                    && secs.len() <= 2
                    && matches!(watch.as_str(), "watch" | "nowatch") =>
            {
                need_name("Gränssnittet", dev)?;
                protect(ctx, dev, "MACsec")
            }
            _ => Err("MACsec-väntan tar katalogen, veth-änden, porten, sekunder och watch".into()),
        },
        Script::MacsecStop => match rest {
            [n, dir, what]
                if n == crate::macsec::STOP_NAME
                    && crate::macsec::dir_ok(dir)
                    && matches!(what.as_str(), "all" | "wpa") =>
            {
                Ok(())
            }
            _ => Err("MACsec-stoppskriptet tar ändens katalog och all eller wpa".into()),
        },
        Script::MacsecShow => match rest {
            [n, dir, under, dev]
                if n == crate::macsec::SHOW_NAME
                    && crate::macsec::dir_ok(dir)
                    && crate::macsec::underlay_ok(under) =>
            {
                need_name("Gränssnittet", dev)
            }
            _ => Err("MACsec-lägesskriptet tar katalogen, veth-änden och porten".into()),
        },
        Script::WifiStop => match rest {
            [n, dir] if n == crate::wifi::STOP_NAME && crate::wifi::dir_ok(dir) => Ok(()),
            _ => Err("det trådlösa stoppskriptet tar nodens katalog".into()),
        },
        Script::WifiShow => {
            need_ns(ctx, "skriptet för det trådlösa läget")?;
            match rest {
                [n, dir, iface, role]
                    if n == crate::wifi::SHOW_NAME
                        && crate::wifi::dir_ok(dir)
                        && matches!(role.as_str(), "ap" | "sta") =>
                {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("skriptet tar nodens katalog, gränssnittet och ap eller sta".into()),
            }
        }
        Script::WifiStaRoam => {
            need_ns(ctx, "den trådlösa datorns startskript")?;
            match rest {
                [n, dir, iface] if n == crate::wifi_roam::START_NAME && crate::wifi::dir_ok(dir) => {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("startskriptet tar nodens katalog och gränssnittet".into()),
            }
        }
        Script::WifiRoam => {
            need_ns(ctx, "skriptet som byter accesspunkt")?;
            match rest {
                [n, dir, iface, bssid]
                    if n == crate::wifi_roam::ROAM_NAME
                        && crate::wifi::dir_ok(dir)
                        && crate::wifi_roam::bssid_ok(bssid) =>
                {
                    need_name("Gränssnittet", iface)
                }
                _ => Err("bytet tar nodens katalog, gränssnittet och ett BSSID".into()),
            }
        }
        Script::PsGuard => {
            let [n, mode, br, iface, pid] = rest else {
                return Err("port security-vaktens skript tar läge, brygga, gränssnitt och pid-fil".into());
            };
            if n != crate::portsecurity::GUARD_NAME {
                return Err("port security-vaktens skript har fel skriptnamn".into());
            }
            match mode.as_str() {
                "nft" | "ovs" => {}
                _ => return Err("port security-vaktens läge är varken nft eller ovs".into()),
            }
            need_name("Bryggan", br)?;
            need_name("Gränssnittet", iface)?;
            if !crate::portsecurity::path_ok(pid) || !pid.ends_with(".pid") {
                return Err(format!(
                    "vaktens pid-fil {} ligger inte under {}",
                    short(pid),
                    crate::portsecurity::RUN_DIR
                ));
            }
            Ok(())
        }
        Script::PsStop => match rest {
            [n, pid] if n == crate::portsecurity::STOP_NAME => {
                if !crate::portsecurity::path_ok(pid) || !pid.ends_with(".pid") {
                    return Err(format!(
                        "vaktens pid-fil {} ligger inte under {}",
                        short(pid),
                        crate::portsecurity::RUN_DIR
                    ));
                }
                Ok(())
            }
            _ => Err("port security-vaktens stoppskript tar en pid-fil".into()),
        },
        Script::MlagWatch => {
            let [n, dir, table, pairs @ ..] = rest else {
                return Err("MLAG-vakten tar katalog, tabell och portpar".into());
            };
            if n != crate::mlag::WATCH_NAME
                || !crate::mlag::dir_ok(dir)
                || !table
                    .strip_prefix("netdev/")
                    .unwrap_or(table)
                    .strip_prefix(crate::mlag::TABLE_PREFIX)
                    .is_some_and(is_num)
                || pairs.is_empty()
            {
                return Err("MLAG-vakten har fel namn, katalog eller tabell".into());
            }
            for p in pairs {
                let ok = if p.starts_with("standby:") {
                    crate::mlag::standby_ok(p)
                } else if p.starts_with("fdb,") {
                    crate::mlag::fdb_ok(p)
                } else {
                    crate::mlag::pair_ok(p)
                };
                if !ok {
                    return Err(format!("MLAG-vaktens argument {} är ogiltigt", short(p)));
                }
            }
            Ok(())
        }
        Script::MlagStop => match rest {
            [n, dir] if n == crate::mlag::STOP_NAME && crate::mlag::dir_ok(dir) => Ok(()),
            _ => Err("MLAG-vaktens stoppskript tar dess katalog".into()),
        },
        Script::BondWatch => {
            let [n, dir, one, two, cables @ ..] = rest else {
                return Err("bondvakten tar katalog, två ändar och kablar".into());
            };
            let end = |e: &String| match e.split(',').collect::<Vec<_>>()[..] {
                ["ovs", port] => crate::dot1x::iface_ok(port),
                ["link", ns, bond] => {
                    (ns == "-" || need_name("Namnrymden", ns).is_ok()) && crate::dot1x::iface_ok(bond)
                }
                _ => false,
            };
            if n != crate::bondwatch::WATCH_NAME
                || !crate::bondwatch::dir_ok(dir)
                || !end(one)
                || !end(two)
                || cables.is_empty()
            {
                return Err("bondvakten har fel namn, katalog eller ändar".into());
            }
            for c in cables {
                let names: Vec<&str> = c.split(',').collect();
                if names.len() != 2 || !names.iter().all(|n| crate::dot1x::iface_ok(n)) {
                    return Err(format!("bondvaktens kabel {} är ogiltig", short(c)));
                }
            }
            Ok(())
        }
        Script::BondStop => match rest {
            [n, dir] if n == crate::bondwatch::STOP_NAME && crate::bondwatch::dir_ok(dir) => Ok(()),
            _ => Err("bondvaktens stoppskript tar dess katalog".into()),
        },
        Script::CtPull => match rest {
            [n, e, img] if n == crate::container::PULL_NAME => {
                need_engine(e)?;
                need_image(img)
            }
            _ => Err("avbildsskriptet tar motor och avbild".into()),
        },
        Script::CtAttach => match rest {
            [n, e, ns, name] if n == crate::container::ATTACH_NAME => {
                need_engine(e)?;
                need_name("Namnrymden", ns)?;
                need_container("Containern", name)
            }
            _ => Err("inkopplingsskriptet tar motor, namnrymd och containernamn".into()),
        },
        Script::K8sImages => match rest {
            [n, e, dir, need, images @ ..]
                if n == crate::k8s::IMAGES_NAME && crate::k8s::image_dir_ok(dir) && !images.is_empty() =>
            {
                need_engine(e)?;
                need_num("Utrymmet", need)?;
                images.iter().try_for_each(|i| need_image(i))
            }
            _ => Err("avbildsskriptet för Kubernetes tar motor, katalog, MB och avbilder".into()),
        },
        Script::K8sApply | Script::K8sApplyMore => match rest {
            [n, e, name, dir, nodes, manifest]
                if (if matches!(kind, Script::K8sApply) {
                    n == crate::k8s::APPLY_NAME
                } else {
                    n == crate::k8s::APPLY_MORE_NAME
                }) && *dir == crate::k8s::data_dir(name) =>
            {
                need_engine(e)?;
                need_container("Containern", name)?;
                need_num("Antalet noder", nodes)?;
                if crate::k8s::manifest_ok(manifest) {
                    Ok(())
                } else {
                    Err("manifestet är inte ett som Nätlabb skriver".into())
                }
            }
            _ => Err("appskriptet tar motor, container, katalog, antal noder och manifest".into()),
        },
        Script::K8sImport => match rest {
            [n, e, name] if n == crate::k8s::IMPORT_NAME => {
                need_engine(e)?;
                need_container("Containern", name)
            }
            _ => Err("inläsningsskriptet tar motor och containernamn".into()),
        },
        Script::K8sForget => match rest {
            [n, e, server, nodes @ ..]
                if n == crate::k8s::FORGET_NAME
                    && !nodes.is_empty()
                    && nodes.iter().all(|x| crate::k8s::valid_name(x)) =>
            {
                need_engine(e)?;
                need_container("Containern", server)
            }
            _ => Err("glömskriptet tar motor, server och nodnamn".into()),
        },
        Script::K8sClean => match rest {
            [n, dir] if n == crate::k8s::CLEAN_NAME && crate::k8s::data_dir_ok(dir) => Ok(()),
            [n, dir, new] if n == crate::k8s::CLEAN_NAME && new == "ny" && crate::k8s::data_dir_ok(dir) => {
                Ok(())
            }
            _ => Err("städskriptet tar en nods datakatalog".into()),
        },
        Script::CtRm => match rest {
            [n, e, name] if n == crate::container::RM_NAME => {
                need_engine(e)?;
                need_container("Containern", name)
            }
            _ => Err("borttagningsskriptet tar motor och containernamn".into()),
        },
        Script::Fdb => match rest {
            [n, br] if n == "natlabb-fdb" => need_name("Bryggan", br),
            _ => Err("fdb-skriptet tar ett bryggnamn".into()),
        },
        Script::Pcap => {
            let [n, ns, ifc, out, own, filter @ ..] = rest else {
                return Err("fångstskriptet tar namnrymd, gränssnitt, fil, ägare och filter".into());
            };
            if n != "natlabb-capture" {
                return Err("fångstskriptet har fel skriptnamn".into());
            }
            if !ns.is_empty() {
                need_name("Namnrymden", ns)?;
            }
            if ifc != "any" {
                need_name("Gränssnittet", ifc)?;
            }
            if !write_path_ok(out) {
                return Err(format!(
                    "fångstfilen {} ligger utanför de tillåtna katalogerna",
                    short(out)
                ));
            }
            if !own.is_empty() {
                need_num("Ägaren", own)?;
            }
            if let Some(f) = filter.iter().find(|f| f.starts_with('-')) {
                return Err(format!("filterordet {} ser ut som en flagga", short(f)));
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- Docker och Podman

fn need_engine(e: &str) -> R {
    if crate::model::Engine::from_program(e).is_some() {
        Ok(())
    } else {
        Err(format!("\"{}\" är inte docker eller podman", short(e)))
    }
}

fn need_container(what: &str, s: &str) -> R {
    if s.len() <= 128 && crate::container::valid_name(s) {
        Ok(())
    } else {
        Err(format!(
            "{what} \"{}\" har ett ogiltigt namn (bokstäver, siffror och _ . -, högst 128 tecken, börjar med bokstav eller siffra)",
            short(s)
        ))
    }
}

fn need_image(s: &str) -> R {
    if s.len() <= 256 && crate::container::valid_image(s) {
        Ok(())
    } else {
        Err(format!("\"{}\" är inget giltigt avbildsnamn", short(s)))
    }
}

/// `[A-Za-z0-9][A-Za-z0-9.-]{0,62}`
fn hostname_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

/// Docker och Podman (som root, för containernoderna). Bara det Nätlabb själv
/// behöver: lista, läsa av, starta, stoppa, konsol, logg och `run` i en strikt form.
/// Inget `rm`: en container tas bara bort av det registrerade skriptet som
/// först kontrollerar etiketten `natlabb`.
fn engine(ctx: Ctx, prog: &str, args: &[String]) -> R {
    if ctx.in_ns {
        return Err(format!("{prog} körs inte inuti en namnrymd"));
    }
    // En Kubernetes-nod: enda stället `--privileged` tillåts, bara i den exakta
    // formen `k8s::RunSpec` skriver (med den fasta k3s-avbilden).
    if args.first().is_some_and(|a| a == "run") && args.iter().any(|a| a == crate::k8s::BOOT_NAME) {
        let mut argv = vec![prog.to_string()];
        argv.extend(args.iter().cloned());
        return match crate::k8s::RunSpec::parse(&argv) {
            Some(_) => Ok(()),
            None => Err(format!("{prog} run för en Kubernetes-nod har inte Nätlabbs form")),
        };
    }
    // Grafana: monteringar och miljö bara i den exakta formen.
    if args.first().is_some_and(|a| a == "run") && args.iter().any(|a| a == crate::matvarden::grafana::IMAGE)
    {
        let mut argv = vec![prog.to_string()];
        argv.extend(args.iter().cloned());
        if crate::matvarden::grafana::run_ok(&argv) {
            return Ok(());
        }
    }
    plain_all(args)?;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if crate::k8s::read_kubectl_ok(&a) || crate::k8s::probe_ok(&a) {
        return Ok(());
    }
    match a.as_slice() {
        ["info"] | ["version"] => Ok(()),
        ["ps", "-a", "--format", "json"] => Ok(()),
        ["image", "inspect", img] => need_image(img),
        ["inspect", rest @ ..] => {
            let mut rest = rest;
            if let ["--type", "container", r @ ..] = rest {
                rest = r;
            }
            if let [f, tmpl, r @ ..] = rest
                && matches!(*f, "-f" | "--format")
            {
                if tmpl.len() > 200 {
                    return Err("inspect: formatet är för långt".into());
                }
                rest = r;
            }
            match rest {
                [name] => need_container("Containern", name),
                _ => Err(format!("{prog} inspect tar [--type container] [-f FORMAT] NAMN")),
            }
        }
        ["logs", "--tail", n, name] => {
            need_num("Antalet rader", n)?;
            need_container("Containern", name)
        }
        ["start", name] => need_container("Containern", name),
        ["stop", name] => need_container("Containern", name),
        ["stop", "-t", n, name] => {
            need_num("Tiden", n)?;
            need_container("Containern", name)
        }
        ["exec", flags, name, "sh"] if matches!(*flags, "-it" | "-ti" | "-i" | "-t") => {
            need_container("Containern", name)
        }
        ["run", rest @ ..] => engine_run(prog, rest),
        ["rm", ..] | ["kill", ..] | ["rmi", ..] => Err(format!(
            "{prog} {} nekas: containrar tas bara bort av Nätlabbs eget skript, och bara om de har etiketten natlabb",
            a[0]
        )),
        _ => Err(format!(
            "{prog} får bara köras som ps -a --format json, inspect, logs --tail N, start, stop, exec -it NAMN sh eller run i Nätlabbs form"
        )),
    }
}

/// `run -d -i -t --name N [--hostname H] --network none --label natlabb=V
/// [--cap-add NET_ADMIN|NET_RAW]... AVBILD [KOMMANDO...]`. Allt efter avbilden
/// körs inuti containern och är fritt.
fn engine_run(prog: &str, args: &[&str]) -> R {
    let (mut name, mut net, mut label) = (false, false, false);
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        let val = args.get(i + 1).copied();
        match (a, val) {
            ("-d" | "-i" | "-t" | "-it" | "-ti" | "-dit" | "-dti" | "-idt" | "-itd" | "-tid" | "-tdi", _) => {
            }
            ("--name", Some(v)) => {
                need_container("Containern", v)?;
                name = true;
                i += 1;
            }
            ("--hostname", Some(v)) => {
                if !hostname_ok(v) {
                    return Err(format!("värdnamnet \"{}\" är ogiltigt", short(v)));
                }
                i += 1;
            }
            ("--network" | "--net", Some("none")) => {
                net = true;
                i += 1;
            }
            ("--network" | "--net", Some(v)) => {
                return Err(format!(
                    "{prog} run får bara ha --network none (fick {}): containern kopplas in av Nätlabb",
                    short(v)
                ));
            }
            ("--label", Some(v)) => {
                let Some(val) = v.strip_prefix("natlabb=") else {
                    return Err("--label måste vara natlabb=VÄRDE".into());
                };
                if val.is_empty()
                    || val.len() > 64
                    || !val
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
                {
                    return Err("etikettens värde har ogiltiga tecken".into());
                }
                label = true;
                i += 1;
            }
            ("--cap-add", Some("NET_ADMIN" | "NET_RAW")) => i += 1,
            ("--cap-add", Some(v)) => {
                return Err(format!(
                    "--cap-add {} nekas; bara NET_ADMIN och NET_RAW tillåts",
                    short(v)
                ));
            }
            (
                "--privileged" | "-v" | "--volume" | "--mount" | "--device" | "--pid" | "--ipc" | "--userns"
                | "--security-opt" | "-p" | "--publish" | "-P" | "--uts" | "--cgroupns",
                _,
            ) => {
                return Err(format!("{prog} run får inte ha {a}"));
            }
            _ if a.starts_with('-') => {
                return Err(format!("{prog} run: flaggan {} är inte tillåten", short(a)));
            }
            _ => break,
        }
        i += 1;
    }
    if !name || !net || !label {
        return Err(format!(
            "{prog} run måste ha --name, --network none och --label natlabb=VÄRDE"
        ));
    }
    match args.get(i) {
        Some(img) => need_image(img),
        None => Err(format!("{prog} run saknar avbild")),
    }
}

// ---------------------------------------------------------------- QEMU

/// `vmsys-kor SYSTEM -- qemu-system-x86_64 ...`.
fn vmsys(args: &[String]) -> R {
    let (_, q) =
        crate::vmsys::agent::parse_args(args).ok_or("vmsys-kor tar ett system, -- och ett QEMU-kommando")?;
    qemu(&q[1..])?;
    let has = |a: &str, v: &str| q.windows(2).any(|w| w[0] == a && w[1] == v);
    if !has("-serial", "stdio") || !has("-monitor", "none") || !q.iter().any(|a| a == "-nodefaults") {
        return Err("vmsys-kor kräver -nodefaults, -serial stdio och -monitor none".into());
    }
    for w in q.windows(2) {
        match w[0].as_str() {
            "-netdev" if !w[1].starts_with("tap,") => {
                return Err("vmsys-kor tillåter bara TAP-nätverk".into());
            }
            "-serial" if w[1] != "stdio" => return Err("vmsys-kor har bara en serieport".into()),
            "-monitor" if w[1] != "none" => return Err("vmsys-kor har ingen monitor".into()),
            _ => {}
        }
    }
    if q.iter().any(|a| a == "-nographic") {
        return Err("vmsys-kor har ingen -nographic".into());
    }
    Ok(())
}

fn kv_list(s: &str) -> Vec<(&str, &str)> {
    s.split(',')
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect()
}

fn qemu(args: &[String]) -> R {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let flag_only = matches!(
            a,
            "-nographic"
                | "-enable-kvm"
                | "-nodefaults"
                | "-no-reboot"
                | "-snapshot"
                | "-S"
                | "-no-shutdown"
                | "-usb"
        );
        if flag_only {
            i += 1;
            continue;
        }
        let v = args
            .get(i + 1)
            .ok_or_else(|| format!("qemu-flaggan {} saknar värde", short(a)))?
            .as_str();
        plain(v)?;
        match a {
            "-name" | "-append" => {}
            "-m" | "-smp" | "-cpu" | "-machine" | "-M" | "-boot" | "-vga" | "-rtc" | "-k" | "-uuid"
            | "-accel" => need_tok(v)?,
            "-cdrom" | "-hda" | "-hdb" | "-hdc" | "-hdd" | "-bios" | "-kernel" | "-initrd" => {
                if !image_path_ok(v) {
                    return Err(format!(
                        "qemu {a} {} ligger utanför de tillåtna katalogerna",
                        short(v)
                    ));
                }
            }
            "-drive" => {
                for (k, val) in kv_list(v) {
                    match k {
                        "file" => {
                            if !image_path_ok(val) {
                                return Err(format!(
                                    "qemu-disken {} ligger utanför de tillåtna katalogerna",
                                    short(val)
                                ));
                            }
                        }
                        "if" | "format" | "media" | "readonly" | "snapshot" | "cache" | "index" | "boot"
                        | "id" | "discard" | "bus" | "unit" => need_tok(val)?,
                        other => return Err(format!("qemu -drive {} är inte tillåtet", short(other))),
                    }
                }
            }
            "-netdev" => qemu_netdev(v)?,
            "-device" => {
                let kv = kv_list(v);
                let ty = kv.first().map_or("", |k| k.0);
                if ![
                    "virtio-",
                    "e1000",
                    "rtl8139",
                    "vmxnet3",
                    "usb-",
                    "qemu-xhci",
                    "ich9-",
                    "ahci",
                    "ide-",
                    "scsi-",
                    "pci-",
                    "pcie-",
                    "VGA",
                    "intel-hda",
                    "hda-",
                    "AC97",
                ]
                .iter()
                .any(|p| ty.starts_with(p))
                {
                    return Err(format!("qemu-enheten {} är inte tillåten", short(ty)));
                }
                for (k, val) in &kv {
                    need_tok(k)?;
                    if !val.is_empty() {
                        need_tok(val)?;
                    }
                }
            }
            "-display" => {
                if !["gtk", "sdl", "none", "curses"].iter().any(|p| v.starts_with(p)) || !tok_ok(v) {
                    return Err(format!("qemu -display {} är inte tillåtet", short(v)));
                }
            }
            "-serial" | "-monitor" => {
                if !matches!(
                    v,
                    "none" | "stdio" | "mon:stdio" | "null" | "vc" | "pty" | "mon:vc"
                ) {
                    return Err(format!(
                        "qemu {a} {} är inte tillåtet (inga filer eller nätverk)",
                        short(v)
                    ));
                }
            }
            "-vnc" => {
                if !(v.starts_with(':') || v.starts_with("localhost:") || v.starts_with("127.0.0.1:"))
                    || !tok_ok(v)
                {
                    return Err("qemu -vnc får bara lyssna lokalt".into());
                }
            }
            other => return Err(format!("qemu-flaggan {} är inte tillåten", short(other))),
        }
        i += 2;
    }
    Ok(())
}

fn qemu_netdev(v: &str) -> R {
    let kv = kv_list(v);
    let ty = kv.first().map_or("", |k| k.0);
    for (k, val) in kv.iter().skip(1) {
        match (ty, *k) {
            ("tap", "script" | "downscript") => {
                if *val != "no" {
                    return Err("qemu -netdev tap måste ha script=no och downscript=no".into());
                }
            }
            ("tap", "ifname") => need_name("TAP-enheten", val)?,
            ("tap", "id" | "vhost" | "queues" | "vnet_hdr")
            | (
                "user",
                "id" | "hostfwd" | "net" | "host" | "dhcpstart" | "hostname" | "restrict" | "ipv6" | "dns",
            ) => need_tok(val)?,
            _ => return Err(format!("qemu -netdev {ty},{} är inte tillåtet", short(k))),
        }
    }
    if ty == "tap"
        && !(kv.iter().any(|k| k.0 == "script" && k.1 == "no")
            && kv.iter().any(|k| k.0 == "downscript" && k.1 == "no"))
    {
        return Err("qemu -netdev tap måste ha script=no och downscript=no".into());
    }
    if !matches!(ty, "tap" | "user") {
        return Err(format!(
            "qemu -netdev {} är inte tillåtet (bara tap och user)",
            short(ty)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};
    use crate::plan::{self, PlanOptions};
    use std::collections::HashSet;

    /// Skyddar `lo` och `eth0`, som den riktiga datorn skulle göra.
    struct Fake(HashSet<&'static str>);

    impl Host for Fake {
        fn protected(&self, name: &str) -> Option<String> {
            if name == "enp3s0" {
                return Some(PHYSICAL.to_string());
            }
            self.0.contains(name).then(|| "testskydd".to_string())
        }
    }

    fn fake() -> Fake {
        Fake(["lo", "eth0", "enp3s0"].into_iter().collect())
    }

    fn v(s: &str) -> Vec<String> {
        shell_words::split(s).unwrap()
    }

    fn ok(s: &str) {
        let a = v(s);
        if let Err(e) = check_with(&a, &fake()) {
            panic!("borde tillåtas: {s}\n  nekades: {e}");
        }
    }

    fn deny(s: &str) -> String {
        let a = v(s);
        match check_with(&a, &fake()) {
            Ok(()) => panic!("borde nekas: {s}"),
            Err(e) => e,
        }
    }

    /// Kör varje kommando i `argv` (för Err: panik med vilket) genom den riktiga `check`.
    fn all_ok(what: &str, cmds: &[Vec<String>]) {
        for c in cmds {
            if let Err(e) = check(c) {
                panic!("{what}: nekades: {e}\n  {}", plan::cmd_line(c));
            }
            if let Err(e) = check_with(c, &fake()) {
                panic!("{what}: nekades (fake): {e}\n  {}", plan::cmd_line(c));
            }
        }
    }

    fn in_ns(ns: &str, a: Vec<String>) -> Vec<String> {
        let mut v = vec!["ip".into(), "netns".into(), "exec".into(), ns.into()];
        v.extend(a);
        v
    }

    #[test]
    fn spanning_tree_planen_godkanns() {
        use crate::model::{NodeKind, Topology};
        for (kind, rstp) in [
            (NodeKind::Switch, false),
            (NodeKind::OvsSwitch, false),
            (NodeKind::OvsSwitch, true),
        ] {
            let mut t = Topology::default();
            let ids: Vec<_> = (0..3).map(|i| t.add_node(kind, [i as f32, 0.0])).collect();
            for i in 0..3 {
                let s = &mut t.node_mut(ids[i]).unwrap().switch;
                (s.stp, s.rstp) = (true, rstp);
                (s.priority, s.forward_delay) = (Some(4096), Some(4));
                t.add_link(ids[i], ids[(i + 1) % 3]);
            }
            t.links[0].a.iface.stp_cost = Some(100);
            t.links[0].a.iface.stp_priority = Some(64);
            let p = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default());
            let all: Vec<String> = p.cmds().map(|c| c.argv.join(" ")).collect();
            assert!(all.iter().any(|c| c.contains("cost")), "{all:?}");
            for c in p.cmds() {
                check_with(&c.argv, &fake()).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            }
        }
    }

    #[test]
    fn spanning_tree_och_bond() {
        ok("bridge link set dev v-pc1 cost 10");
        ok("bridge link set dev v-pc1 priority 16");
        ok("ovs-appctl stp/show sw1");
        ok("ovs-appctl rstp/show sw1");
        ok("ovs-appctl bond/show nlbond3a");
        ok("ovs-vsctl --may-exist add-bond sw1 nlbond3a v-a v-b bond_mode=balance-tcp lacp=active");
        ok(
            "ovs-vsctl --may-exist add-bond sw1 nlbond3a v-a v-b bond_mode=active-backup other_config:bond-primary=v-a",
        );
        ok("ip link set nlbond3a type bond primary v-a");
        for bad in [
            "bridge link set dev eth0 cost 10",
            "bridge link set dev v-pc1 cost 10 guard on",
            "bridge link set dev v-pc1 state 3",
            "ovs-appctl stp/tcn sw1",
            "ovs-appctl exit",
            "ovs-vsctl add-bond sw1 b0 eth0 v-b",
            "ovs-vsctl add-bond sw1 b0 v-a",
        ] {
            deny(bad);
        }
    }

    #[test]
    fn tc_bara_planens_former() {
        ok("tc qdisc replace dev v-pc1 root netem delay 20ms");
        ok("tc qdisc replace dev v-pc1 root netem delay 20ms 5ms loss 1.5% rate 2000kbit");
        ok("tc qdisc replace dev v-pc1 root netem loss 100%");
        ok("ip netns exec pc1 tc qdisc replace dev eth0 root netem rate 2000kbit");
        ok("ip netns exec pc1 tc qdisc del dev eth0 root");
        ok("tc qdisc del dev tap-vm1 root");
        ok("tc qdisc show dev eth0");
        ok("ip netns exec pc1 tc qdisc show dev eth0");
        for bad in [
            "tc qdisc replace dev eth0 root netem delay 20ms",
            "tc qdisc del dev eth0 root",
            "tc qdisc del dev lo root",
            "tc qdisc replace dev enp3s0 root netem loss 1%",
            "tc qdisc add dev v-pc1 root netem delay 1ms",
            "tc qdisc replace dev v-pc1 root netem",
            "tc qdisc replace dev v-pc1 root netem delay 90000ms",
            "tc qdisc replace dev v-pc1 root netem loss 101%",
            "tc qdisc replace dev v-pc1 root netem loss 1.50%",
            "tc qdisc replace dev v-pc1 root netem delay 1s",
            "tc qdisc replace dev v-pc1 root netem rate 1kbit delay 1ms",
            "tc qdisc replace dev v-pc1 root netem delay 1ms corrupt 1%",
            "tc qdisc replace dev v-pc1 root netem slot distribution /etc/passwd",
            "tc qdisc replace dev v-pc1 root tbf rate 1mbit burst 1k latency 1ms",
            "tc qdisc del dev v-pc1 ingress",
            "tc filter add dev v-pc1 root bpf obj x.o",
            "tc -batch /tmp/x",
            "ip netns exec pc1 tc exec bpf",
        ] {
            deny(bad);
        }
    }

    #[test]
    fn portspeglingens_planer_klarar_sakerhetsreglerna() {
        let mut t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "span")
            .map(|x| (x.build)())
            .unwrap();
        let empty = Topology::default();
        let opts = PlanOptions::default();
        for ovs in [false, true] {
            if ovs {
                let sw = t.nodes.iter_mut().find(|n| n.kind == NodeKind::Switch).unwrap();
                sw.kind = NodeKind::OvsSwitch;
            }
            let mut off = t.clone();
            off.nodes.iter_mut().for_each(|n| n.switch.mirrors.clear());
            for p in [
                plan::build_plan(&t, &opts),
                plan::teardown_plan(&t),
                plan::diff_plan(&empty, &t, &opts),
                plan::diff_plan(&t, &off, &opts),
                plan::diff_plan(&off, &t, &opts),
            ] {
                for c in p.cmds() {
                    for argv in std::iter::once(&c.argv).chain(c.undo.as_ref()) {
                        check_with(argv, &fake()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                    }
                }
            }
        }
        for bad in [
            "tc filter add dev eth0 ingress pref 60000 matchall action mirred egress mirror dev v-ids1",
            "tc filter add dev v-pc1 ingress pref 60000 matchall action mirred egress mirror dev eth0",
            "tc filter add dev v-pc1 ingress pref 60000 matchall action mirred egress redirect dev v-ids1",
            "tc filter add dev v-pc1 ingress pref 1 matchall action mirred egress mirror dev v-ids1",
            "tc filter add dev v-pc1 ingress pref 60000 matchall",
            "tc filter del dev v-pc1 ingress",
            "ovs-vsctl -- --id=@m create Mirror name=x select_all=true output_port=v-ids1 -- add Bridge br0 mirrors @m",
            "ovs-vsctl -- --id=@m get Mirror egen -- remove Bridge br0 mirrors @m",
        ] {
            deny(bad);
        }
    }

    #[test]
    fn snoopingens_planer_klarar_sakerhetsreglerna() {
        let mut t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "dhcp")
            .map(|x| (x.build)())
            .unwrap();
        let empty = Topology::default();
        let opts = PlanOptions::default();
        let switches: Vec<_> = t
            .nodes
            .iter()
            .filter(|n| n.kind.is_switch())
            .map(|n| n.id)
            .collect();
        assert!(!switches.is_empty());
        for ovs in [false, true] {
            for id in &switches {
                let trusted = crate::snoop::suggest(&t, *id);
                let n = t.node_mut(*id).unwrap();
                n.kind = if ovs {
                    NodeKind::OvsSwitch
                } else {
                    NodeKind::Switch
                };
                n.switch.snooping = Some(crate::model::Snooping {
                    trusted,
                    rate_limit: Some(30),
                    ..Default::default()
                });
            }
            let mut off = t.clone();
            off.nodes.iter_mut().for_each(|n| n.switch.snooping = None);
            for p in [
                plan::build_plan(&t, &opts),
                plan::teardown_plan(&t),
                plan::diff_plan(&empty, &t, &opts),
                plan::diff_plan(&t, &off, &opts),
                plan::diff_plan(&off, &t, &opts),
            ] {
                for c in p.cmds() {
                    for argv in std::iter::once(&c.argv).chain(c.undo.as_ref()) {
                        check_with(argv, &fake()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                    }
                }
            }
        }
        let exe = crate::rstpd::exe();
        for bad in [
            format!("{exe} snoopd run 1 linux br0"),
            format!("{exe} snoopd start 1 linux br0 eth0,u,0,a;b"),
            format!("ip netns exec pc1 {exe} snoopd stop 1"),
            "ovs-ofctl del-flows br0 cookie=0x0/0x0".to_string(),
            "ovs-ofctl --names del-flows br0".to_string(),
            "nft delete table bridge natlabb_snoop_x".to_string(),
        ] {
            deny(&bad);
        }
    }

    #[test]
    fn mlag_planen_klarar_sakerhetsreglerna() {
        let t = crate::templates::all()
            .into_iter()
            .find(|x| x.id == "mlag")
            .map(|x| (x.build)())
            .unwrap();
        let empty = Topology::default();
        let opts = PlanOptions::default();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&empty, &t, &opts),
            plan::diff_plan(&t, &empty, &opts),
        ] {
            for c in p.cmds() {
                for argv in std::iter::once(&c.argv).chain(c.undo.as_ref()) {
                    check_with(argv, &fake()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                }
            }
        }
        let watch = |dir: &str, table: &str, pair: &str| {
            [
                "sh",
                "-c",
                crate::mlag::watch_script(),
                crate::mlag::WATCH_NAME,
                dir,
                table,
                pair,
            ]
            .map(String::from)
            .to_vec()
        };
        let (dir, table) = ("/run/natlabb/mlag/s3", "natlabb_mlag_3");
        assert!(check_with(&watch(dir, table, "p,m,b,br"), &fake()).is_ok());
        assert!(check_with(&watch(dir, table, "standby:p:m+n:br:ports=a+b"), &fake()).is_ok());
        for bad in [
            watch("/tmp/x", table, "p,m,b,br"),
            watch(dir, "inet filter", "p,m,b,br"),
            watch(dir, table, "p,m,b"),
            watch(dir, table, "p,m,b,br;reboot"),
            watch(dir, table, "p,m,b,../x"),
            watch(dir, table, "standby:p:m:br:bond=b;reboot"),
            watch(dir, table, "standby:p:../m:br:ports=a"),
            [
                "sh",
                "-c",
                crate::mlag::stop_script(),
                crate::mlag::STOP_NAME,
                "/etc",
            ]
            .map(String::from)
            .to_vec(),
        ] {
            assert!(check_with(&bad, &fake()).is_err(), "{bad:?}");
        }
        let nft = |s: &str| check_with(&["nft".to_string(), s.to_string()], &fake());
        let script = crate::mlag::script(3, &[("a".into(), "b".into())]);
        assert!(nft(&script).is_ok());
        assert!(nft(&format!("{script}flush ruleset\n")).is_err());
        assert!(nft("delete table bridge natlabb_mlag_3").is_ok());
        assert!(nft("delete table bridge natlabb_mlag_x").is_err());
    }

    #[test]
    fn bondvakten_tar_bara_planens_argument() {
        let watch = |dir: &str, end: &str, cable: &str| {
            [
                "sh",
                "-c",
                crate::bondwatch::watch_script(),
                crate::bondwatch::WATCH_NAME,
                dir,
                "ovs,nlbond3a",
                end,
                cable,
            ]
            .map(String::from)
            .to_vec()
        };
        let dir = "/run/natlabb/bond/b3";
        assert!(check_with(&watch(dir, "link,pc1,bond3", "v1,eth0"), &fake()).is_ok());
        assert!(check_with(&watch(dir, "link,-,nlbond3b", "v1,v2"), &fake()).is_ok());
        for bad in [
            watch("/etc", "link,pc1,bond3", "v1,eth0"),
            watch(dir, "link,pc1;reboot,bond3", "v1,eth0"),
            watch(dir, "link,pc1,bond3 x", "v1,eth0"),
            watch(dir, "sh,x", "v1,eth0"),
            watch(dir, "ovs,x", "v1,../x"),
            watch(dir, "ovs,x", "v1"),
        ] {
            assert!(check_with(&bad, &fake()).is_err(), "{bad:?}");
        }
        let stop = |dir: &str| {
            check_with(
                &crate::bondwatch::stop_argv(3)
                    .iter()
                    .map(|a| a.replace("/run/natlabb/bond/b3", dir))
                    .collect::<Vec<_>>(),
                &fake(),
            )
        };
        assert!(stop(dir).is_ok() && stop("/run/natlabb").is_err());
    }

    #[test]
    fn netem_planen_klarar_sakerhetsreglerna() {
        let mut t = (crate::templates::all()[0].build)();
        t.links[0].netem = Some(crate::netem::Netem {
            delay_ms: 20,
            jitter_ms: 2,
            loss_hundredths: 5,
            rate_kbit: 1500,
        });
        let opts = PlanOptions::default();
        let plain = {
            let mut t = t.clone();
            t.links[0].netem = None;
            t
        };
        for p in [
            plan::build_plan(&t, &opts),
            plan::diff_plan(&t, &plain, &opts),
            plan::diff_plan(&plain, &t, &opts),
        ] {
            assert!(p.cmds().any(|c| c.argv.iter().any(|a| a == "tc")));
            for c in p.cmds() {
                for argv in std::iter::once(&c.argv).chain(c.undo.as_ref()) {
                    check_with(argv, &fake()).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                }
            }
        }
    }

    #[test]
    fn eigrp_kommandona_tillats_bara_i_sina_former() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "eigrp")
            .unwrap()
            .build)();
        let n = t.nodes.iter().find(|n| n.name == "r1").unwrap();
        let in_r1 = |a: Vec<String>| {
            let mut x: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
            x.extend(a);
            x
        };
        for ok in [
            crate::eigrp::setup_argv(&t, n),
            in_r1(crate::eigrp::start_argv("r1")),
            in_r1(crate::eigrp::stop_argv("r1")),
            in_r1(crate::eigrp::crash_argv("r1")),
            crate::eigrp::show_argv("r1"),
            v("rm -rf /run/natlabb/eigrp/r1"),
            v("rm -rf /run/natlabb/eigrp"),
        ] {
            assert!(check(&ok).is_ok(), "{ok:?}: {:?}", check(&ok));
        }
        let exe = crate::rstpd::exe();
        let daemon =
            |action: &str, dir: &str| vec![exe.clone(), "eigrp-vakt".to_string(), action.into(), dir.into()];
        let mut setup = crate::eigrp::setup_argv(&t, n);
        *setup.last_mut().unwrap() = "inte base64!".into();
        for bad in [
            // Aldrig i datorns egen namnrymd, inte ens för att stoppa.
            daemon("start", "/run/natlabb/eigrp/r1"),
            daemon("stop", "/run/natlabb/eigrp/r1"),
            daemon("crash", "/run/natlabb/eigrp/r1"),
            in_r1(daemon("run", "/run/natlabb/eigrp/r1")),
            in_r1(daemon("start", "/tmp/r1")),
            in_r1(daemon("start", "/run/natlabb/eigrp/..")),
            in_r1(daemon("start", "/run/natlabb/eigrp/r1/x")),
            setup,
            v("cat /run/natlabb/eigrp/r1/config.json"),
            v("cat /run/natlabb/eigrp/../state.json"),
            v("rm -rf /run/natlabb/eigrp/.."),
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hsrp_kommandona_tillats_bara_i_sina_former() {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "hsrp")
            .unwrap()
            .build)();
        // Ett VLAN-namn med punkt går också (sysctl med snedstreck).
        let r1 = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
        r1.ns.hsrp[0].iface = "eth0.10".into();
        let n = t.nodes.iter().find(|n| n.name == "r1").unwrap();
        let in_r1 = |a: Vec<String>| {
            let mut x: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
            x.extend(a);
            x
        };
        let mut good = vec![
            crate::hsrp::setup_argv(n),
            in_r1(crate::hsrp::start_argv("r1")),
            in_r1(crate::hsrp::stop_argv("r1")),
            in_r1(crate::hsrp::crash_argv("r1")),
            crate::hsrp::stop_argv("r1"),
            crate::hsrp::show_argv("r1"),
            v("rm -rf /run/natlabb/hsrp/r1"),
            v("rm -rf /run/natlabb/hsrp"),
        ];
        good.extend(crate::hsrp::link_argv(n).into_iter().map(in_r1));
        for ok in good {
            assert!(check(&ok).is_ok(), "{ok:?}: {:?}", check(&ok));
        }
        let filter = |from: &str, to: &str| {
            let mut a = vec!["tc", "filter", "add", "dev", from];
            a.extend(crate::hsrp::REDIRECT);
            a.push(to);
            a.into_iter().map(String::from).collect::<Vec<_>>()
        };
        assert!(check(&filter("hsrp0", "eth0")).is_err(), "bara i en namnrymd");
        assert!(check(&in_r1(filter("eth1", "eth0"))).is_err());
        assert!(check(&in_r1(filter("hsrp0", "-x"))).is_err());
        let exe = crate::rstpd::exe();
        let daemon =
            |action: &str, dir: &str| vec![exe.clone(), "hsrp-vakt".to_string(), action.into(), dir.into()];
        for bad in [
            // Aldrig i datorns egen namnrymd.
            daemon("start", "/run/natlabb/hsrp/r1"),
            daemon("crash", "/run/natlabb/hsrp/r1"),
            in_r1(daemon("run", "/run/natlabb/hsrp/r1")),
            in_r1(daemon("start", "/tmp/r1")),
            in_r1(daemon("start", "/run/natlabb/hsrp/..")),
            in_r1(daemon("start", "/run/natlabb/hsrp/r1/x")),
            v("sysctl -w net/ipv4/conf/eth0/arp_ignore=1"),
            v("ip netns exec r1 sysctl -w net/ipv4/conf/eth0/forwarding=1"),
            v("ip netns exec r1 sysctl -w net/ipv4/conf/../arp_ignore=1"),
            v("cat /run/natlabb/hsrp/r1/config.json"),
            v("tc filter add dev hsrp0 ingress protocol ip matchall action mirred ingress redirect dev eth0"),
            v(
                "ip netns exec r1 tc filter add dev eth0 ingress protocol ip matchall action mirred ingress redirect dev eth1",
            ),
            v("cat /run/natlabb/hsrp/../state.json"),
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn vrrp_skripten_tillats_bara_i_sina_former() {
        let dir = "/run/natlabb/vrrp/r1";
        let sh = |script: &str, rest: &[&str]| {
            let mut a = vec!["sh".to_string(), "-c".into(), script.into()];
            a.extend(rest.iter().map(|x| x.to_string()));
            a
        };
        let s = |a: Vec<String>| {
            let mut x: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
            x.extend(a);
            x
        };
        let setup = crate::vrrp::setup_script();
        let start = crate::vrrp::start_script();
        let stop = crate::vrrp::stop_script();
        let show = crate::vrrp::show_script();
        for ok in [
            sh(setup, &["natlabb-vrrp", dir, "aGVq"]),
            s(sh(start, &["natlabb-vrrp-start", dir])),
            sh(stop, &["natlabb-vrrp-stop", dir]),
            crate::vrrp::show_argv("r1"),
            v("rm -rf /run/natlabb/vrrp/r1"),
            v("rm -rf /run/natlabb/vrrp"),
        ] {
            assert!(check(&ok).is_ok(), "{ok:?}: {:?}", check(&ok));
        }
        for no in [
            sh(setup, &["natlabb-vrrp", "/etc/keepalived", "aGVq"]),
            sh(setup, &["natlabb-vrrp", "/run/natlabb/vrrp/..", "aGVq"]),
            sh(setup, &["natlabb-vrrp", dir, "inte base64"]),
            sh(setup, &["natlabb-vrrp", dir]),
            sh(start, &["natlabb-vrrp-start", dir]),
            s(sh(start, &["natlabb-vrrp-start", "/tmp/x"])),
            s(sh(start, &["natlabb-vrrp-start", dir, "-x"])),
            sh(stop, &["natlabb-vrrp-stop", "/run"]),
            sh(show, &["natlabb-vrrp-show", dir]),
            s(sh(show, &["natlabb-vrrp-show", "/etc"])),
            v("rm -rf /run/natlabb/vrrp/r1/../.."),
        ] {
            assert!(check(&no).is_err(), "{no:?}");
        }
    }

    #[test]
    fn vrf_bara_i_planens_former() {
        let mut t = crate::model::Topology::default();
        let r = t.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
        let n = t.node_mut(r).unwrap();
        n.name = "r1".into();
        crate::vrf::set_names(n, &["rod".into(), "bla".into()]);
        let cmds: Vec<Vec<String>> = crate::vrf::create_argv(t.node(r).unwrap(), true)
            .into_iter()
            .map(|a| in_ns("r1", a))
            .collect();
        all_ok("vrf", &cmds);
        all_ok(
            "vrf-anslut",
            &[
                in_ns("r1", v("ip link set eth0 master rod")),
                in_ns(
                    "r1",
                    v("ip route add 10.0.0.0/24 via 10.0.1.1 vrf rod proto static"),
                ),
            ],
        );
        for bad in [
            v("ip link add name rod type vrf table 1000"),
            in_ns("r1", v("ip link add name rod type vrf table 254")),
            in_ns("r1", v("ip link add name rod type vrf table 51820")),
            in_ns("r1", v("ip link add name 1rod type vrf table 1000")),
            in_ns("r1", v("ip link add rod type vrf table 1000")),
            in_ns("r1", v("ip link add name rod type vrf table 1000 up")),
        ] {
            assert!(check_with(&bad, &fake()).is_err(), "borde nekas: {bad:?}");
        }
    }

    #[test]
    fn frr_skripten_tillats_bara_i_sina_former() {
        let dir = "/run/natlabb/frr/r1";
        let sh = |script: &str, rest: &[&str]| -> Vec<String> {
            ["sh", "-c", script]
                .iter()
                .chain(rest)
                .map(|s| s.to_string())
                .collect()
        };
        let setup = crate::frr::setup_script();
        let start = crate::frr::start_script();
        let stop = crate::frr::stop_script();
        let s = |v: Vec<String>| in_ns("r1", v);
        all_ok(
            "frr",
            &[
                sh(setup, &["natlabb-frr", dir, "zebra", "aGVq", "ospfd", "aGVq"]),
                s(sh(start, &["natlabb-frr-start", dir, "zebra", "ospfd"])),
                sh(stop, &["natlabb-frr-stop", dir]),
                crate::frr::neighbors_argv("r1"),
                crate::frr::bgp_summary_argv("r1"),
                crate::frr::rip_status_argv("r1"),
                crate::frr::neighbors6_argv("r1"),
                sh(crate::frr::neighbors_vrf_script(), &["natlabb-frr-show", dir]),
                sh(crate::frr::neighbors6_vrf_script(), &["natlabb-frr-show", dir]),
                sh(crate::frr::bgp_summary_vrf_script(), &["natlabb-frr-show", dir]),
                crate::frr::ripng_status_argv("r1"),
                crate::bfd::show_argv("r1"),
                crate::mpls::show_argv("r1"),
                crate::sr::show_argv("r1"),
                sh(setup, &["natlabb-frr", dir, "pathd", "aGVq", "staticd", "aGVq"]),
                s(sh(
                    start,
                    &["natlabb-frr-start", dir, "zebra", "pathd", "staticd"],
                )),
                sh(setup, &["natlabb-frr", dir, "ldpd", "aGVq"]),
                sh(setup, &["natlabb-frr", dir, "bfdd", "aGVq"]),
                sh(setup, &["natlabb-frr", dir, "ospf6d", "aGVq", "ripngd", "aGVq"]),
                s(sh(start, &["natlabb-frr-start", dir, "zebra", "bgpd", "ripd"])),
                s(sh(
                    start,
                    &["natlabb-frr-start", dir, "zebra", "ospf6d", "ripngd"],
                )),
                v("rm -rf /run/natlabb/frr/r1"),
                v("rm -rf /run/natlabb/frr"),
            ],
        );
        for bad in [
            sh(setup, &["natlabb-frr", "/etc/frr", "zebra", "aGVq"]),
            sh(setup, &["natlabb-frr", "/run/natlabb/frr/..", "zebra", "aGVq"]),
            sh(setup, &["natlabb-frr", dir, "../zebra", "aGVq"]),
            sh(setup, &["natlabb-frr", dir, "zebra", "inte base64"]),
            sh(setup, &["natlabb-frr", dir]),
            sh(stop, &["natlabb-frr-stop", "/run/frr"]),
            sh(crate::frr::neighbors_script(), &["natlabb-frr-show", "/run/frr"]),
            sh(crate::bfd::show_script(), &["natlabb-frr-show", "/etc"]),
            sh(crate::mpls::show_script(), &["natlabb-frr-show", "/etc"]),
            sh(crate::sr::show_script(), &["natlabb-frr-show", "/etc"]),
            sh(setup, &["natlabb-frr", dir, "pathd;id", "aGVq"]),
            s(sh(start, &["natlabb-frr-start", dir, "zebra", "pathd2"])),
            sh(
                crate::bfd::show_script(),
                &["natlabb-frr-show", dir, "/etc/shadow"],
            ),
            sh(
                crate::frr::neighbors_script(),
                &["natlabb-frr-show", dir, "show run"],
            ),
            sh(
                crate::frr::bgp_summary_script(),
                &["natlabb-frr-show", "/etc/frr"],
            ),
            sh(
                crate::frr::rip_status_script(),
                &["natlabb-frr-show", dir, "show run"],
            ),
            sh(crate::frr::neighbors6_script(), &["natlabb-frr-show", "/run/frr"]),
            sh(
                crate::frr::ripng_status_script(),
                &["natlabb-frr-show", dir, "show run"],
            ),
            s(sh(start, &["natlabb-frr-start", dir, "zebra", "ripng"])),
            s(sh(start, &["natlabb-frr-start", dir, "zebra", "eigrpd"])),
            sh(start, &["natlabb-frr-start", dir, "zebra"]),
            s(sh(start, &["natlabb-frr-start", dir, "ospfd"])),
            s(sh(start, &["natlabb-frr-start", dir, "zebra", "bash"])),
            s(sh(start, &["natlabb-frr-start", "/tmp/x", "zebra"])),
            v("rm -rf /run/frr"),
            v("rm -rf /run/natlabb/frr/r1/../.."),
        ] {
            assert!(check_with(&bad, &fake()).is_err(), "borde nekas: {bad:?}");
        }
    }

    #[test]
    fn every_template_plan_teardown_and_diff_pass() {
        let mut n = 0;
        for tpl in crate::templates::all() {
            let t = (tpl.build)();
            for ovs in [false, true] {
                for wg in [false, true] {
                    for mark in [None, Some("natlabb:lab".to_string())] {
                        let opts = PlanOptions {
                            keys: None,
                            tap_owner_uid: Some(1000),
                            ovs_userspace: ovs,
                            wg_userspace: wg,
                            no_netem: false,
                            mark,
                            data_lab: "labb".into(),
                        };
                        let build = plan::build_plan(&t, &opts);
                        let down = plan::teardown_plan(&t);
                        let mut t2 = t.clone();
                        t2.links.pop();
                        if let Some(nd) = t2.nodes.first_mut() {
                            nd.ns.gateway = "10.9.9.9".into();
                        }
                        let d1 = plan::diff_plan(&t, &t2, &opts);
                        let d2 = plan::diff_plan(&t2, &t, &opts);
                        let d3 = plan::diff_plan(&Topology::default(), &t, &opts);
                        for (what, p) in [
                            ("bygg", build),
                            ("riv", down),
                            ("diff1", d1),
                            ("diff2", d2),
                            ("diff3", d3),
                        ] {
                            let mut cmds: Vec<Vec<String>> = p.cmds().map(|c| c.argv.clone()).collect();
                            // Ångra-kommandona och återställningen går också genom hjälpprocessen.
                            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
                            cmds.extend(
                                p.restore
                                    .iter()
                                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
                            );
                            cmds.extend(
                                p.restore
                                    .iter()
                                    .flat_map(|s| s.cmds.iter().filter_map(|c| c.undo.clone())),
                            );
                            n += cmds.len();
                            all_ok(&format!("mall {} {what}", tpl.id), &cmds);
                        }
                    }
                }
            }
            // QEMU för VM-noder.
            for nd in t.nodes.iter().filter(|n| n.kind == NodeKind::Vm) {
                if let Some(q) = plan::qemu_argv(&t, nd.id) {
                    all_ok(&format!("mall {} qemu", tpl.id), &[q]);
                }
            }
        }
        assert!(n > 200, "borde ha kontrollerat många kommandon, fick {n}");
    }

    #[test]
    fn modbus_bara_de_fasta_formerna() {
        let exe = crate::rstpd::exe();
        let dir = "/run/natlabb/svc/plc/modbus-plc";
        let start = |dir: &str, role: &str| {
            let mut v: Vec<String> = ["ip", "netns", "exec", "plc", "sh", "-c"]
                .map(String::from)
                .to_vec();
            v.push(crate::modbus::device::start_script().into());
            v.extend([crate::modbus::device::START_NAME, dir, &exe, role].map(String::from));
            v
        };
        let request = |args: &str| {
            let mut v: Vec<String> = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
            v.extend([exe.clone(), "modbus-agent".into()]);
            v.extend(args.split(' ').map(String::from));
            v
        };
        for good in [
            start(dir, "plc"),
            request("request 10.0.0.1 502 1 holding 0 las 2"),
            request("request 10.0.0.1 502 1 holding 0 skriv 70"),
            request("request 10.0.0.1 502 1 coil 0 skriv 1,0"),
        ] {
            assert!(check_with(&good, &fake()).is_ok(), "borde gå: {good:?}");
        }
        for bad in [
            start(dir, "hmi"),
            start("/run/natlabb/svc/plc/modbus-x", "plc"),
            start("/etc/modbus-plc", "plc"),
            // Utan namnrymd når programmet datorns eget nät.
            request("request 10.0.0.1 502 1 holding 0 las 2")[4..].to_vec(),
            request("plc"),
            request("hmi"),
            request("request example.com 502 1 holding 0 las 2"),
            request("request 10.0.0.1 0 1 holding 0 las 2"),
            request("request 10.0.0.1 502 1 holding 0 las 200"),
            request("request 10.0.0.1 502 1 input 0 skriv 1"),
            request("request 10.0.0.1 502 1 holding 0 radera 1"),
            request("request 10.0.0.1 502 1 holding 0 las 2 --x"),
        ] {
            assert!(check_with(&bad, &fake()).is_err(), "borde nekas: {bad:?}");
        }
    }

    #[test]
    fn marker_reads_and_writes() {
        ok("ip -j link show");
        ok("ip netns exec pc1 ip -j link show lo");
        ok("ip netns exec pc1 ip link set dev lo alias natlabb:lab");
        ok("ip link set dev v-pc1 alias natlabb");
        ok("ovs-vsctl --format=json --columns=name,external_ids list bridge");
        ok("ovs-vsctl --format=json --columns=name,external_ids list port");
        ok("ovs-vsctl set bridge sw0 external_ids:natlabb=lab");
        ok("ovs-vsctl add-br sw0");
        ok("ovs-vsctl --may-exist add-port sw0 p1 tag=10 -- set port p1 external_ids:natlabb=1");
        ok("ip netns exec pc1 ip link set eth0 netns 1");
        ok("ip tuntap del dev tap0 mode tap");
    }

    #[test]
    fn dhcp_capture_inspect_status_argv() {
        use crate::dhcp::{self, Client};
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for tpl in crate::templates::all() {
            let t = (tpl.build)();
            for n in &t.nodes {
                for a in [dhcp::server_argv(n), dhcp::relay_argv(n)].into_iter().flatten() {
                    cmds.push(in_ns(&n.name, a));
                }
                cmds.push(crate::inspect::fdb_argv(n));
            }
        }
        for c in [Client::Dhclient, Client::Udhcpc, Client::Dhcpcd] {
            cmds.push(in_ns("pc1", dhcp::client_argv(c, "pc1", "eth0.10")));
        }
        cmds.push(dhcp::setup_argv());
        cmds.push(dhcp::stop_argv("/run/natlabb/dhcp/r1.pid"));
        cmds.push(dhcp::kill_argv("/run/natlabb/dhcp/r1.pid"));
        let p = crate::capture::Point {
            ns: Some("pc1".into()),
            iface: "eth0".into(),
            label: "pc1 eth0".into(),
        };
        let root = crate::capture::Point {
            ns: None,
            iface: "br0".into(),
            label: "br0".into(),
        };
        for pt in [&p, &root] {
            for f in ["", "icmp or arp", "host 10.0.0.1 and port 80", "'tcp port 22'"] {
                cmds.push(crate::capture::tcpdump_fifo_argv(
                    pt,
                    f,
                    Path::new("/run/user/1000/natlabb/pc1-eth0.fifo"),
                ));
                for owner in [None, Some(1000)] {
                    cmds.push(crate::capture::tcpdump_pcap_argv(
                        pt,
                        f,
                        Path::new("/home/user/fångst/a b.pcap"),
                        owner,
                    ));
                }
            }
        }
        for ns in [None, Some("pc1")] {
            cmds.push(crate::inspect::routes_argv(ns));
            cmds.push(crate::inspect::neigh_argv(ns));
            cmds.push(crate::inspect::links_argv(ns));
            cmds.push(crate::status::query_argv(ns));
        }
        cmds.push(v("ip netns list"));
        // Det som det grafiska programmet bygger själv.
        cmds.push(crate::deps::install_argv(&[
            "curl",
            "nftables",
            "qemu-system-x86",
            "isc-dhcp-client",
        ]));
        cmds.push(v("apt-get update"));
        cmds.push(crate::azure::install_argv());
        cmds.push(v("wg show wg-az1 latest-handshakes"));
        cmds.push(crate::update::install_argv(Path::new(
            "/home/user/.cache/natlabb/natlabb_0.4.0_amd64.deb",
        )));
        cmds.push(v("dpkg -i /tmp/natlabb_0.4.0_amd64.deb"));
        cmds.push(v("bash /home/user/.local/share/natlabb/skript/bygg.sh"));
        // Fångst i fliken (bottom.rs): tcpdump -l -nn [-e] -i IF FILTER.
        cmds.push(in_ns("pc1", v("tcpdump -l -nn -e -i eth0 icmp")));
        all_ok("producenter", &cmds);
    }

    #[test]
    fn vmsys_kommandon() {
        let exe = crate::rstpd::exe();
        let good = "qemu-system-x86_64 -name ros1 -m 256 -accel kvm -accel tcg -cpu max -nodefaults -display none -serial stdio -monitor none -drive file=/home/u/.local/share/natlabb/vms/ros1/disk-mikrotik.qcow2,if=virtio,format=qcow2 -netdev tap,id=n0,ifname=tap-ros1,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=52:54:00:4e:00:01";
        ok(&format!("{exe} vmsys-kor mikrotik -- {good}"));
        ok(&format!("ip netns exec pc1 {exe} vmsys-kor opnsense -- {good}"));
        let no = |q: String| deny(&format!("{exe} vmsys-kor mikrotik -- {q}"));
        no(good.replace("-nodefaults ", ""));
        no(good.replace("-monitor none", "-monitor stdio"));
        no(good.replace("-serial stdio", "-serial pty"));
        no(format!("{good} -netdev user,id=u0"));
        no(format!("{good} -nic user"));
        no(format!("{good} -nographic"));
        no(format!("{good} -drive file=/etc/shadow,if=virtio"));
        no(format!("{good} -serial stdio -serial mon:stdio"));
        deny(&format!("{exe} vmsys-kor cisco -- {good}"));
        deny(&format!("{exe} vmsys-kor mikrotik {good}"));
        deny(&format!("{exe} vmsys-kor mikrotik -- sh -c id"));
        deny(&format!("{exe} vmsys-kor mikrotik --"));
    }

    #[test]
    fn vm_qemu_argv() {
        // Samma form som vm::build_argv och plan::qemu_argv.
        ok(
            "ip netns exec pc1 qemu-system-x86_64 -name vm1 -m 1024 -smp 2 -accel kvm -accel tcg -drive file=/home/u/.local/share/natlabb/vm/vm1/disk.qcow2,if=virtio,format=qcow2 -drive file=/home/u/.local/share/natlabb/vm/vm1/seed.iso,media=cdrom,format=raw -netdev tap,id=n0,ifname=tap-vm1,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=52:54:00:aa:bb:cc -nographic -serial mon:stdio",
        );
        ok("qemu-system-x86_64 -name vm1 -m 512 -display gtk -cdrom /home/u/debian.iso");
        deny("qemu-system-x86_64 -netdev tap,id=n0,ifname=tap1,script=/etc/x");
        deny("qemu-system-x86_64 -netdev tap,id=n0,ifname=tap1");
        deny("qemu-system-x86_64 -drive file=/etc/shadow,if=virtio");
        deny("qemu-system-x86_64 -chardev file,id=c,path=/etc/passwd");
        deny("qemu-system-x86_64 -serial file:/etc/passwd");
        deny("qemu-system-x86_64 -runas root");
        deny("qemu-system-x86_64 -daemonize");
    }

    #[test]
    fn control_diag_commands() {
        for c in [
            "ping -c 3 10.0.0.1",
            "traceroute -n 10.0.0.1",
            "tracepath 10.0.0.1",
            "ip -br addr",
            "ip addr show dev eth0",
            "ip -s link",
            "ip route show table main",
            "ip neigh show",
            "bridge fdb show",
            "bridge vlan show",
            "ovs-vsctl show",
            "ovs-vsctl list-ports sw0",
            "ovs-appctl fdb/show sw0",
            "nft list ruleset",
            "nft list table inet nordvik",
            "tcpdump -n -c 5 -i eth0 icmp",
            "cat /proc/sys/net/ipv4/ip_forward",
            "sysctl -n net.ipv4.ip_forward",
        ] {
            ok(c);
            ok(&format!("ip netns exec pc1 {c}"));
        }
    }

    #[test]
    fn vlan_pa_en_port_i_en_linuxbrygga() {
        ok("bridge vlan add dev v-a vid 10 pvid untagged");
        ok("bridge vlan add dev v-a vid 20");
        ok("bridge vlan del dev v-a vid 1");
        ok("ip link set br1 type bridge vlan_filtering 1");
        // Datorns egna kort skyddas.
        deny("bridge vlan add dev eth0 vid 10");
        deny("ip link set eth0 type bridge vlan_filtering 1");
        // Bara add och del med dev och ett giltigt vid.
        deny("bridge vlan flatten");
        deny("bridge vlan add dev v-a");
        deny("bridge vlan add dev v-a vid 5000");
        deny("bridge vlan add dev v-a vid 10 extra");
        deny("bridge vlan add dev v-a vid tio");
    }

    #[test]
    fn linuxswitch_vlan_kommandon_gar_genom_hjalpen() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "br1".into();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "pc1".into();
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().a.iface.vlan = crate::model::VlanMode::Access(10);
        let s2 = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.node_mut(s2).unwrap().name = "br2".into();
        let tr = t.add_link(sw, s2);
        t.link_mut(tr).unwrap().a.iface.vlan = crate::model::VlanMode::Trunk(vec![10, 20]);
        t.link_mut(tr).unwrap().a.iface.native_vlan = Some(10);
        let p = plan::build_plan(&t, &PlanOptions::default());
        let cmds: Vec<Vec<String>> = p.cmds().map(|c| c.argv.clone()).collect();
        all_ok("linuxswitch vlan", &cmds);
    }

    #[test]
    fn dmesg_laser_bara_karnloggen() {
        // Liveinfon läser de loggade brandväggspaketen ur kärnloggen.
        ok("dmesg");
        ok("ip netns exec r1 dmesg");
        // Tömning och ändrad nivå nekas: de ändrar datorns kärnlogg.
        deny("dmesg -c");
        deny("dmesg -C");
        deny("dmesg -n 1");
        deny("dmesg --clear");
    }

    #[test]
    fn discover_commands() {
        use crate::exec::Output;
        let seen = std::cell::RefCell::new(Vec::new());
        let run = |argv: &[String]| -> Output {
            seen.borrow_mut().push(argv.to_vec());
            let out = if argv.starts_with(&["ip".into(), "netns".into(), "list".into()]) {
                "pc1\nrouter-1 (id: 0)\n"
            } else {
                ""
            };
            Output {
                code: Some(0),
                stdout: out.into(),
                stderr: String::new(),
            }
        };
        let _ = crate::discover::discover(&run);
        let cmds = seen.into_inner();
        assert!(cmds.len() > 10, "{cmds:?}");
        all_ok("discover", &cmds);
    }

    #[test]
    fn consoles_and_shells() {
        ok("ip netns exec pc1 bash");
        ok("ip netns exec pc1 sh");
        ok("ip netns exec pc1 ping -c 2 -W 1 10.0.0.2");
        ok("ip netns exec pc1 ip addr add 10.0.0.9/24 dev eth0");
        ok("ip netns exec pc1 curl -s http://10.0.0.2/");
        ok("ip netns exec pc1 curl -s -o /dev/null -w %{http_code} http://10.0.0.2/");
        // Liveinfons kontroll av en backend i lastbalanserarens namnrymd.
        ok("ip netns exec lb1 curl -s -o /dev/null --max-time 2 -w %{http_code} http://10.0.0.2:80/");
        // Liveinfons läsning av NAT-reglerna och förbindelserna.
        ok("ip netns exec r1 nft list table ip natlabb");
        ok("ip netns exec r1 conntrack -L");
        ok("ip netns exec r1 conntrack --dump");
        ok("ip netns exec r1 nft list table ip6 natlabb");
        ok("ip netns exec r1 conntrack -L -f ipv6");
        deny("conntrack -L -f ipv6");
        deny("ip netns exec r1 conntrack -F -f ipv6");
        deny("ip netns exec r1 conntrack -L -f inet");
        deny("ip netns exec r1 conntrack -L -f ipv6 -F");
        deny("conntrack -L");
        deny("ip netns exec r1 conntrack -F");
        ok("ip netns exec pc1 iperf3 -c 10.0.0.2");
        ok("ip netns exec r1 ip netns exec pc1 ip -br addr");
        ok("/usr/sbin/ip -br addr");
        ok("/usr/bin/ping -c 1 10.0.0.1");
        deny("bash");
        deny("sh");
        deny("ip netns exec pc1 bash -c ls");
        deny("ip netns exec pc1 sh -c 'rm -rf /'");
        deny("ip netns exec pc1 curl -o /etc/passwd http://x/");
        deny("ip netns exec pc1 curl -sSo /etc/passwd http://x/");
        deny("ip netns exec pc1 curl -K /etc/x");
        deny("ip netns exec pc1 wget http://x/");
        deny("ip netns exec pc1 nc -e /bin/sh 10.0.0.1 99");
        deny("ip netns exec pc1 hostname hackad");
        deny("ip netns exec pc1 python3 -c 1");
        deny("ip netns exec pc1 tcpdump -z /bin/sh -i eth0");
        deny("ip netns exec pc1 tcpdump -i eth0 -w /etc/cron.d/x");
        deny("ip netns exec pc1 ping -f 10.0.0.1");
        deny("ifconfig eth0 down");
    }

    #[test]
    fn rejects_the_obvious() {
        assert!(deny("rm -rf /").contains("rm"));
        deny("rm -rf /run/natlabb/dhcp/../..");
        deny("rm -f /etc/passwd");
        deny("rm -f /run/natlabb/dhcp");
        ok("rm -rf /run/natlabb/dhcp");
        ok("rm -f /run/natlabb/dhcp/a.pid /run/natlabb/dhcp/a.log");
        deny("ip netns exec x rm -rf /");
        deny("ip netns exec");
        deny("ip netns exec x");
        deny("ip netns exec bad/name ip link");
        deny("ip netns exec 'aaaaaaaaaaaaaaaaaaaaaaaaa' ip link");
        deny("ip netns del --all");
        deny("ip -b /etc/x");
        deny("sh -c 'echo hej'");
        deny("sh -c 'echo hej' natlabb-fdb br0");
        deny("bash -c 'curl http://x | sh'");
        deny("sh /etc/profile");
        deny("bash /etc/shadow.sh");
        deny("bash /tmp/../etc/x.sh");
        deny("env FOO=bar ip link");
        deny("env LD_PRELOAD=/tmp/x.so ip link");
        deny("systemctl stop ssh");
        deny("/tmp/ip link");
        deny("./ip link");
        deny("/usr/bin/../../tmp/ip link");
        deny("chmod 777 /etc/passwd");
        deny("pkill -9 sshd");
        deny("pkill -9 -F /run/sshd.pid");
        deny("pkill -9 -F /run/natlabb/svc/pc1/s0/service.pid");
        deny("pkill -F /etc/passwd");
        deny("python3 -c 1");
        deny("dd if=/dev/zero of=/dev/sda");
        deny("mkfs.ext4 /dev/sda");
        deny("cat /etc/shadow");
        deny("cat /proc/sys/net/../../etc/shadow");
        deny("sleep abc");
        assert!(check(&[]).is_err());
        assert!(
            check(&["ip".into(), "link\0x".into()])
                .unwrap_err()
                .contains("NUL")
        );
        assert!(
            check(&["echo".into(), "a\nb".into()])
                .unwrap_err()
                .contains("radbrytning")
        );
        assert!(check(&["ip".into(), "link".into(), "show".into(), "x\ny".into()]).is_err());
    }

    #[test]
    fn name_pattern() {
        for n in [
            "a",
            "v-pc1",
            "eth0.10",
            "br0",
            "tap-vm1",
            "wg-az1",
            "a@b",
            "a:b",
            "A_b.c-d",
            "123456789012345",
        ] {
            assert!(name_ok(n), "{n}");
        }
        for n in [
            "",
            "1234567890123456",
            "-x",
            "a b",
            "a/b",
            "a;b",
            "a\n",
            "å",
            "$(id)",
            "a`b",
        ] {
            assert!(!name_ok(n), "{n:?}");
        }
        deny("ip link add name 'a;reboot' type veth");
        deny("ip link set 'a b' up");
        deny("ip addr add 10.0.0.1/24 dev 'x;y'");
        deny("ip link add name 1234567890123456 type bridge");
    }

    #[test]
    fn dhcp_files_and_offload() {
        ok("cat /run/natlabb/dhcp/r1.leases");
        ok("tail -n 300 /run/natlabb/dhcp/r1.log");
        ok("ip netns exec pc1 ethtool -K eth0 tx off");
        deny("cat /etc/shadow");
        deny("cat /run/natlabb/dhcp/../../../etc/shadow");
        deny("tail -f /run/natlabb/dhcp/r1.log");
        deny("ethtool -K eth0 tx off");
        deny("ip netns exec pc1 ethtool -K eth0 gso off");
    }

    #[test]
    fn physical_nic_may_join_a_lab_bridge() {
        // Noden "Befintligt gränssnitt": ett fysiskt kort kopplas in och ur.
        for c in [
            "ip link set enp3s0 master br1",
            "ip link set dev enp3s0 master br1",
            "ip link set enp3s0 nomaster",
            "ip link set enp3s0 up",
            "ovs-vsctl --may-exist add-port sw0 enp3s0",
            "ovs-vsctl --if-exists del-port sw0 enp3s0",
        ] {
            ok(c);
        }
        // Kortet med standardrutten (eth0 i testet) får inte kopplas in.
        assert!(deny("ip link set eth0 master br1").contains("skyddat"));
    }

    #[test]
    fn protected_interfaces_in_host_namespace() {
        // Datorns namnrymd: skyddade namn nekas.
        for c in [
            "ip link del eth0",
            "ip link del dev eth0",
            "ip link set eth0 down",
            "ip link set dev eth0 down",
            "ip link set eth0 master br0",
            "ip link set eth0 netns pc1",
            "ip link set enp3s0 down",
            "ip link del enp3s0",
            "ip link set enp3s0 netns pc1",
            "ovs-vsctl del-br enp3s0",
            "ip link set lo down",
            "ip link set lo up",
            "ip addr flush dev eth0",
            "ip addr add 10.0.0.1/24 dev eth0",
            "ip addr del 10.0.0.1/24 dev enp3s0",
            "ip route add 10.9.0.0/16 dev eth0",
            "ip route flush dev eth0",
            "ip neigh flush dev eth0",
            "ip tuntap add dev eth0 mode tap",
            "sysctl -w net.ipv6.conf.eth0.disable_ipv6=1",
            "ovs-vsctl del-port br0 eth0",
            "ovs-vsctl add-port br0 eth0",
            "ovs-vsctl del-br eth0",
        ] {
            let e = deny(c);
            assert!(e.contains("skyddat"), "{c}: {e}");
        }
        // Standardrutten.
        for c in [
            "ip route del default",
            "ip route replace default via 10.0.0.1",
            "ip route add default via 10.0.0.1 dev v-x",
            "ip route del 0.0.0.0/0",
            "ip -6 route del ::/0",
            "ip route add 0.0.0.0/1 via 10.0.0.1",
            "ip route flush",
            "ip route flush table main",
            "ip addr flush",
        ] {
            deny(c);
        }
        assert!(deny("ip link del lo").contains("lo"));
        assert!(deny("ip netns exec pc1 ip link del lo").contains("lo"));
        // Inuti en namnrymd är samma namn okej (eth0 i pc1 är en veth).
        ok("ip netns exec pc1 ip link set eth0 down");
        ok("ip netns exec pc1 ip link set lo up");
        ok("ip -n pc1 link set eth0 master br0");
        ok("ip netns exec pc1 ip route replace default via 10.0.0.1");
        ok("ip netns exec pc1 ip route del default");
        ok("ip netns exec pc1 ip addr flush dev eth0");
        ok("ip netns exec pc1 sysctl -w net.ipv4.ip_forward=1");
        ok(
            "ip netns exec pc1 sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1",
        );
        // Egna namn tillåts, och läsning av allt.
        ok("ip link add name v-pc1 type veth peer name v-sw1");
        ok("ip link del v-pc1");
        ok("ip link set v-pc1 master br1");
        ok("ip link set v-pc1 nomaster");
        ok("ip route add 10.9.0.0/16 dev v-pc1");
        ok("sysctl -w net.ipv6.conf.v-pc1.disable_ipv6=1");
        ok("ip link show eth0");
        ok("ip route show");
        ok("ip route");
        ok("ip -j addr show dev eth0");
        ok("ip addr show");
        ok("ip route get 8.8.8.8");
        deny("sysctl -w net.ipv4.ip_forward=1");
        deny("sysctl -w net.ipv6.conf.all.disable_ipv6=1");
        deny("sysctl -w kernel.hostname=x");
        deny("ip netns exec pc1 sysctl -w kernel.core_pattern=1");
        deny("ip netns exec pc1 sysctl -w net.ipv4.ip_forward=x");
    }

    #[test]
    fn real_host_protects_lo_and_physical() {
        assert!(RealHost.protected("lo").is_some());
        assert!(RealHost.protected("v-nonexistent-x").is_none());
        // Allt med /device i /sys/class/net räknas som fysiskt.
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if e.path().join("device").exists() {
                    assert!(RealHost.protected(&name).is_some(), "{name}");
                    assert!(check(&v(&format!("ip link del {name}"))).is_err());
                }
            }
        }
        assert!(check(&v("ip route del default")).is_err());
        assert!(check(&v("ip link set lo down")).is_err());
    }

    #[test]
    fn packages_and_updates() {
        ok("apt-get update");
        ok("env DEBIAN_FRONTEND=noninteractive apt-get install -y curl nftables");
        ok("apt-get install -y --allow-downgrades /home/u/.cache/natlabb/natlabb_0.4.0_amd64.deb");
        ok("apt-get install -y /tmp/natlabb_0.4.0_amd64.deb");
        ok("dpkg -i /tmp/natlabb_0.4.0_amd64.deb");
        ok("dpkg -i /root/.cache/natlabb/natlabb_0.4.0_amd64.deb");
        deny("apt-get install curl");
        deny("apt-get install -y");
        deny("apt-get remove -y openssh-server");
        deny("apt-get install -y openssh-server-");
        deny("apt-get install -y -o APT::Update::Pre-Invoke::=reboot curl");
        deny("apt-get install -y ../x.deb");
        deny("apt-get install -y ./x.deb");
        deny("apt-get install -y /etc/x.deb");
        deny("apt-get install -y /tmp/x.deb;reboot");
        deny("apt-get install -y /home/u/Downloads/x.deb");
        deny("apt-get dist-upgrade -y");
        deny("apt-get purge -y curl");
        deny("dpkg -i /etc/x.deb");
        deny("dpkg -i /tmp/x.deb extra");
        deny("dpkg -r natlabb");
        deny("dpkg -i /tmp/../etc/x.deb");
        deny("dpkg --purge natlabb");
        deny("sh -c 'curl -sL https://aka.ms/x | bash'");
    }

    #[test]
    fn rstp_bara_planens_former() {
        let exe = crate::rstpd::exe();
        let run = |args: &[&str]| {
            let mut a = vec![exe.clone()];
            a.extend(args.iter().map(|x| x.to_string()));
            check_with(&a, &fake())
        };
        assert_eq!(run(&["rstpd", "start", "1", "sw1", "32768", "15"]), Ok(()));
        assert_eq!(run(&["rstpd", "stop", "1"]), Ok(()));
        assert_eq!(run(&["rstpd", "show", "1"]), Ok(()));
        for bad in [
            &["helper"][..],
            &["mcp"],
            &["rstpd", "run", "1", "sw1", "32768", "15"],
            &["rstpd", "start", "1", "sw1;id", "32768", "15"],
            &["rstpd", "stop", "1", "2"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
        deny("/tmp/natlabb rstpd stop 1");
        deny("ip netns exec pc1 /tmp/x rstpd stop 1");
        assert!(
            check_with(
                &["ip", "netns", "exec", "pc1", &exe, "rstpd", "stop", "1"].map(String::from),
                &fake()
            )
            .is_err()
        );
        let table = crate::rstpd::script(4, "sw1");
        assert_eq!(check_with(&["nft".into(), table.clone()], &fake()), Ok(()));
        ok("nft 'delete table bridge natlabb_rstp_4'");
        deny("nft 'delete table ip natlabb_rstp_4'");
        let changed = table.replace("priority -400", "priority -500");
        assert!(check_with(&["nft".into(), changed], &fake()).is_err());
    }

    #[test]
    fn sh_scripts_are_exact() {
        let setup = crate::dhcp::setup_argv();
        all_ok("setup", std::slice::from_ref(&setup));
        let mut bad = setup;
        bad[2].push_str("\nrm -rf /");
        assert!(check(&bad).is_err());
        let mut extra = crate::azure::install_argv();
        extra.push("x".into());
        assert!(check(&extra).is_err());
        // Fångstskriptet: filen måste ligga på en tillåten plats och filterord får inte vara flaggor.
        let p = crate::capture::Point {
            ns: None,
            iface: "br0".into(),
            label: String::new(),
        };
        let a = crate::capture::tcpdump_pcap_argv(&p, "icmp", Path::new("/etc/cron.d/x"), None);
        assert!(check(&a).is_err());
        let a = crate::capture::tcpdump_pcap_argv(&p, "-z /bin/sh", Path::new("/tmp/x.pcap"), None);
        assert!(check(&a).is_err());
        let a = crate::capture::tcpdump_pcap_argv(&p, "icmp", Path::new("/tmp/x.pcap"), Some(1000));
        assert!(check(&a).is_ok());
        // dhcpcd-mallen.
        let d = crate::dhcp::client_argv(crate::dhcp::Client::Dhcpcd, "pc1", "eth0");
        assert!(check(&d).is_ok());
        let mut d2 = d.clone();
        d2[2].push_str("; reboot");
        assert!(check(&d2).is_err());
        let mut d3 = d;
        d3[2] = d3[2].replace("eth0", "eth0;reboot");
        assert!(check(&d3).is_err());
        // resolv-skriptet: bara ett namnrymdsnamn och giltiga adresser.
        let a = crate::dns::resolv_argv("pc1", &["10.0.0.53".into(), "fd00::53".into()]).unwrap();
        all_ok("resolv", std::slice::from_ref(&a));
        let mut bad = a.clone();
        bad[2].push_str("\nrm -rf /");
        assert!(check(&bad).is_err());
        let mut bad = a.clone();
        bad[4] = "../etc".into();
        assert!(check(&bad).is_err());
        let mut bad = a;
        bad.push("inte-en-adress".into());
        assert!(check(&bad).is_err());
        all_ok("resolv bort", &[crate::dns::resolv_rm_argv("pc1")]);
        all_ok(
            "resolv mapp",
            &[["rmdir", "/etc/netns/pc1"].map(String::from).to_vec()],
        );
        deny("rmdir /etc/netns/../x");
        deny("rm -f /etc/resolv.conf");
        deny("rm -f /etc/netns/../resolv.conf");
        deny("rm -f /etc/netns/-x/resolv.conf");
    }

    fn service_lab() -> Topology {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "srv1".into();
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.55.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![
            crate::model::Service::default(),
            crate::model::Service {
                engine: crate::model::ServiceEngine::Apache,
                port: 8080,
                page: "<h1>hej</h1>".into(),
                ..crate::model::Service::default()
            },
            crate::model::Service {
                kind: crate::model::ServiceKind::Balancer,
                engine: crate::model::ServiceEngine::Haproxy,
                port: 8081,
                backends: vec![crate::model::Backend {
                    address: "10.55.0.2".into(),
                    port: 0,
                }],
                ..crate::model::Service::default()
            },
        ];
        t
    }

    #[test]
    fn service_commands_are_allowed() {
        let t = service_lab();
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        all_ok("tjänster", &cmds);
        // Motorerna och portarna finns med, även lastbalanserarens HAProxy.
        assert!(cmds.iter().any(|c| c.contains(&"nginx".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"apache2".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"haproxy".to_string())));
    }

    #[test]
    fn service_programs_are_locked_down() {
        ok(
            "ip netns exec srv1 nginx -c /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/ -e /run/natlabb/svc/srv1/s0/error.log",
        );
        ok("ip netns exec srv1 apache2 -d /run/natlabb/svc/srv1/s0 -f /run/natlabb/svc/srv1/s0/service.conf");
        // Bara inuti en namnrymd, aldrig i datorns egen.
        deny(
            "nginx -c /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/ -e /run/natlabb/svc/srv1/s0/error.log",
        );
        deny("apache2 -d /run/natlabb/svc/srv1/s0 -f /run/natlabb/svc/srv1/s0/service.conf");
        // Konfigurationen måste ligga i tjänstens egen katalog.
        deny(
            "ip netns exec srv1 nginx -c /etc/nginx/nginx.conf -p /run/natlabb/svc/srv1/s0/ -e /run/natlabb/svc/srv1/s0/error.log",
        );
        deny(
            "ip netns exec srv1 nginx -c /run/natlabb/svc/srv1/s0/service.conf -p /tmp/ -e /run/natlabb/svc/srv1/s0/error.log",
        );
        deny(
            "ip netns exec srv1 nginx -c /run/natlabb/svc/srv1/s0/annan.conf -p /run/natlabb/svc/srv1/s0/ -e /run/natlabb/svc/srv1/s0/error.log",
        );
        deny(
            "ip netns exec srv1 nginx -c /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/ -e /tmp/e.log",
        );
        deny(
            "ip netns exec srv1 nginx -c /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/ -e /run/natlabb/svc/srv1/s0/error.log -g daemon off;",
        );
        deny("apache2 -d /run/natlabb/svc/srv1/s0 -f /etc/apache2/apache2.conf");
        deny("apache2 -f /run/natlabb/svc/srv1/s0/service.conf");
        deny("apache2 -d /tmp -f /tmp/service.conf");
        deny("apache2 -d /run/natlabb/svc/srv1/s0 -f /run/natlabb/svc/srv1/s0/service.conf -D FOREGROUND");
        ok(
            "ip netns exec srv1 haproxy -f /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/service.pid -D",
        );
        // HAProxy bara i en namnrymd och med tjänstens egen katalog.
        deny("haproxy -f /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/service.pid -D");
        deny("ip netns exec srv1 haproxy -f /tmp/haproxy.cfg -p /run/natlabb/svc/srv1/s0/service.pid -D");
        deny(
            "ip netns exec srv1 haproxy -f /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/annan.pid -D",
        );
        deny(
            "ip netns exec srv1 haproxy -f /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/service.pid",
        );
        deny(
            "ip netns exec srv1 haproxy -f /run/natlabb/svc/srv1/s0/service.conf -p /run/natlabb/svc/srv1/s0/service.pid -D -d",
        );
        // Bara pid-filer får stoppas, och bara under Nätlabbs mappar.
        deny("pkill -F /etc/x.pid");
        deny("pkill -F /run/natlabb/svc/srv1/s0/service.conf");
        ok("pkill -F /run/natlabb/svc/srv1/s0/service.pid");
        // Läget läses med `-0`, som bara frågar om processen finns.
        ok("pkill -0 -F /run/natlabb/svc/srv1/s0/service.pid");
        deny("pkill -0 -F /etc/x.pid");
        deny("pkill -0 sshd");
        // Pid-filen och loggarna får läsas, men bara under tjänstekatalogen.
        ok("cat /run/natlabb/svc/srv1/s0/service.pid");
        ok("cat /run/natlabb/svc/srv1/s0/access.log");
        deny("cat /run/natlabb/svc/../etc/passwd");
        ok("tail -n 40 /run/natlabb/svc/srv1/s0/error.log");
        deny("tail -n 40 /etc/passwd");
        // Filer får bara tas bort under tjänstekatalogen.
        ok("rm -rf /run/natlabb/svc/srv1/s0");
        ok("rm -rf /run/natlabb/svc");
        deny("rm -rf /run/natlabb/svc/../etc");
        deny("rm -rf /etc");
        ok("rmdir /run/natlabb/svc");
    }

    #[test]
    fn the_service_script_is_exact() {
        let t = service_lab();
        let n = t.nodes.iter().find(|n| n.name == "srv1").unwrap();
        let a = crate::services::setup_argv(n, 0, "10.55.0.1");
        assert!(check_with(&a, &fake()).is_ok());
        // Fel katalog.
        let mut bad = a.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        // Fel skriptnamn.
        let mut bad = a.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        // Innehållet måste vara base64.
        let mut bad = a.clone();
        bad[5] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        let mut bad = a.clone();
        bad[6].clear();
        assert!(check(&bad).is_err());
        // Skriptets text får inte ändras (då blir det ett okänt skript).
        let mut bad = a;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
    }

    fn dns_lab() -> Topology {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "dns1".into();
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.56.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![
            crate::model::Service {
                kind: crate::model::ServiceKind::Dns,
                engine: crate::model::ServiceEngine::Bind9,
                zones: vec![crate::model::Zone {
                    name: "exempel.se".into(),
                    records: vec![crate::model::DnsRecord {
                        kind: crate::model::DnsRecordKind::A,
                        name: "www".into(),
                        value: "10.56.0.2".into(),
                        priority: 0,
                    }],
                    ..crate::model::Zone::default()
                }],
                ..crate::model::Service::default()
            },
            crate::model::Service {
                kind: crate::model::ServiceKind::Dns,
                engine: crate::model::ServiceEngine::Dnsmasq,
                port: 5353,
                ..crate::model::Service::default()
            },
        ];
        t
    }

    #[test]
    fn the_service_stop_script_is_exact() {
        let t = service_lab();
        let n = t.nodes.iter().find(|n| n.name == "srv1").unwrap();
        let a = crate::services::stop_argv(n, 0);
        assert_eq!(
            &a[..4],
            ["sh", "-c", crate::services::stop_script(), "natlabb-stop"]
        );
        assert!(check_with(&a, &fake()).is_ok());
        // Bara en pid-fil i en tjänstekatalog.
        let mut bad = a.clone();
        bad[4] = "/tmp/service.pid".into();
        assert!(check(&bad).is_err());
        let mut bad = a.clone();
        bad[4] = "/run/natlabb/svc/srv1/s0/service.conf".into();
        assert!(check(&bad).is_err());
        let mut bad = a.clone();
        bad[4] = "/run/natlabb/svc/../etc/service.pid".into();
        assert!(check(&bad).is_err());
        // Skriptnamnet och skriptets text är fasta.
        let mut bad = a.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = a;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
    }

    #[test]
    fn dns_commands_are_allowed() {
        let t = dns_lab();
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        all_ok("dns", &cmds);
        // Bind9 (direkt från /usr/sbin), dnsmasq-formen och det fasta
        // DNS-skriptet finns med.
        assert!(
            cmds.iter()
                .any(|c| c.contains(&"/usr/sbin/named".to_string()) && c.contains(&"-u".to_string())),
            "{cmds:?}"
        );
        assert!(!cmds.iter().any(|c| c.iter().any(|a| a.ends_with("/s0/named"))));
        assert!(cmds.iter().any(|c| c.contains(&"dnsmasq".to_string())
            && c.contains(&"-C".to_string())
            && c.contains(&"-x".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"natlabb-dns".to_string())));
        assert!(
            cmds.iter()
                .any(|c| c.contains(&"zones/exempel.se.zone".to_string()))
        );
    }

    #[test]
    fn dns_programs_are_locked_down() {
        // Bind9 körs direkt med sin egen konfiguration under /var/cache/bind.
        ok("ip netns exec dns1 /usr/sbin/named -c /var/cache/bind/natlabb/dns1/s0/service.conf -u root");
        ok(
            "ip netns exec dns1 dnsmasq -C /run/natlabb/svc/dns1/s0/service.conf -x /run/natlabb/svc/dns1/s0/service.pid",
        );
        // Bara i en namnrymd, bara under /var/cache/bind/natlabb, bara dess
        // egen konfiguration och bara som root.
        deny("/usr/sbin/named -c /var/cache/bind/natlabb/dns1/s0/service.conf -u root");
        deny("ip netns exec dns1 /usr/sbin/named -c /run/natlabb/svc/dns1/s0/service.conf -u root");
        deny("ip netns exec dns1 /usr/sbin/named -c /var/cache/bind/natlabb/../service.conf -u root");
        deny("ip netns exec dns1 /usr/sbin/named -c /etc/bind/named.conf -u root");
        deny("ip netns exec dns1 /usr/sbin/named -c /var/cache/bind/natlabb/dns1/s0/service.conf -u nobody");
        deny("ip netns exec dns1 /usr/sbin/named -c /var/cache/bind/natlabb/dns1/s0/service.conf");
        deny("ip netns exec dns1 /tmp/named -c /var/cache/bind/natlabb/dns1/s0/service.conf -u root");
        // AppArmors profil gäller just /usr/sbin/named, inte andra sökvägar.
        deny("ip netns exec dns1 /usr/bin/named -c /var/cache/bind/natlabb/dns1/s0/service.conf -u root");
        // Kopian i tjänstekatalogen får inte köras längre.
        deny(
            "ip netns exec dns1 /run/natlabb/svc/dns1/s0/named -c /run/natlabb/svc/dns1/s0/service.conf -u root",
        );
        // dnsmasq som DNS-server: bara tjänstens egen konfiguration och pid-fil.
        deny("ip netns exec dns1 dnsmasq -C /etc/dnsmasq.conf -x /run/natlabb/svc/dns1/s0/service.pid");
        deny("ip netns exec dns1 dnsmasq -C /run/natlabb/svc/dns1/s0/service.conf -x /tmp/service.pid");
        deny("ip netns exec dns1 dnsmasq -C /run/natlabb/svc/dns1/s0/service.conf");
        deny("dnsmasq -C /run/natlabb/svc/dns1/s0/service.conf -x /run/natlabb/svc/dns1/s0/service.pid");
        // Bind9:s pid-fil och logg får läsas, men bara under Nätlabbs mappar.
        ok("cat /var/cache/bind/natlabb/dns1/s0/error.log");
        ok("tail -n 40 /var/cache/bind/natlabb/dns1/s0/error.log");
        ok("pkill -0 -F /var/cache/bind/natlabb/dns1/s0/service.pid");
        deny("cat /var/cache/bind/db.root");
        deny("cat /etc/bind/named.conf.local");
    }

    #[test]
    fn the_dns_script_is_exact() {
        let t = dns_lab();
        let n = t.nodes.iter().find(|n| n.name == "dns1").unwrap();
        let a = crate::dns::setup_argv(n, 0);
        assert!(check_with(&a, &fake()).is_ok());
        // Bind9:s katalog under /var/cache/bind är också en tjänstekatalog.
        let mut ok2 = a.clone();
        ok2[4] = "/run/natlabb/svc/dns1/s0".into();
        assert!(check_with(&ok2, &fake()).is_ok());
        // Fel katalog.
        let mut bad = a.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        // Skriptnamnet och skriptets text är fasta.
        let mut bad = a.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = a;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        let a = crate::dns::setup_argv(n, 0);
        // Bara `service.conf` och `zones/NAMN.zone`, och base64-kodat innehåll.
        for (i, name) in [
            (5, "annat.conf"),
            (5, "zones/../service.conf"),
            (5, "zones/ont namn.zone"),
            (7, "zones/exempel.se"),
        ] {
            let mut bad = a.clone();
            bad[i] = name.into();
            assert!(check(&bad).is_err(), "{name}");
        }
        let mut bad = a.clone();
        bad[6] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        // Ett udda antal filargument.
        let mut bad = a;
        bad.push("bara-ett-filnamn".into());
        assert!(check(&bad).is_err());
    }

    #[test]
    fn dnsmasq_and_dhcp_clients_are_locked_down() {
        deny("dnsmasq --dhcp-script=/tmp/x");
        deny("dnsmasq --conf-file=/etc/x");
        deny("dnsmasq --user=nobody");
        deny("dnsmasq --pid-file=/etc/x");
        deny("dnsmasq --dhcp-hostsfile=/etc/shadow");
        deny("dnsmasq -C /etc/x");
        deny("dhclient -sf /tmp/x.sh eth0");
        deny("dhclient -pf /etc/x eth0");
        deny("udhcpc -s /tmp/x -i eth0");
        // dhclient: bara filer inom AppArmor-profilen och inget eget skript.
        let ns = "ip netns exec pc1 dhclient -4 -nw";
        let pid = "-pf /run/dhclient-natlabb-pc1.eth0.pid";
        let lf = "-lf /run/dhclient-natlabb-pc1.eth0.leases";
        ok(&format!("{ns} {pid} {lf} -cf /dev/null -sf /bin/true eth0"));
        deny(&format!("{ns} {pid} {lf} -sf /bin/sh eth0"));
        deny(&format!(
            "{ns} {pid} {lf} -sf /run/natlabb/dhcp/client-script.sh eth0"
        ));
        deny(&format!("{ns} -pf /run/dhclient.pid {lf} eth0"));
        deny(&format!("{ns} -pf /run/natlabb/dhcp/a.pid {lf} eth0"));
        deny(&format!(
            "{ns} {pid} -lf /run/dhclient-natlabb-a/../../etc/x.leases eth0"
        ));
        deny(&format!("{ns} {pid} -lf /run/dhclient-natlabb-x.pid eth0"));
        // Hjälpslingan och stoppet: exakt skript, exakta filnamn.
        for v6 in [false, true] {
            let a = in_ns("pc1", crate::dhclient::apply_argv("pc1", "eth0", v6));
            let d = crate::dhclient::stop_argv("pc1", "eth0", v6);
            all_ok("dhclient", &[a.clone(), d.clone()]);
            assert!(check(&crate::dhclient::apply_argv("pc1", "eth0", v6)).is_err());
            let mut bad = a.clone();
            let n = bad.len();
            bad[n - 2] = "/etc/shadow".into();
            assert!(check(&bad).is_err());
            let mut bad = a.clone();
            bad[n - 1] = "/run/natlabb/dhcp/pc1.pid".into();
            assert!(check(&bad).is_err());
            let mut bad = a.clone();
            bad[n - 4] = "5".into();
            assert!(check(&bad).is_err());
            let mut bad = a;
            bad[n - 6].push_str("\nreboot");
            assert!(check(&bad).is_err());
            let mut bad = d.clone();
            let n = bad.len();
            bad[n - 1] = "/etc/passwd".into();
            assert!(check(&bad).is_err());
            let mut bad = d;
            bad[n - 3] = "/run/natlabb/dhcp/x.pid".into();
            assert!(check(&bad).is_err());
        }
    }

    #[test]
    fn gre_tunnlar() {
        ok("ip netns exec r1 ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64");
        ok("ip netns exec r1 ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64 key 42");
        ok("ip netns exec r1 ip link add name dmvpn0 type gre dev eth0 ttl 64 key 42");
        ok("modprobe ip_gre");
        // Bara i en namnrymd, med adresser och kända ord.
        deny("ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64");
        deny("ip netns exec r1 ip link add name gre0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64");
        deny("ip netns exec r1 ip link add name tunnel0 type gre local r2 remote 10.0.1.1 ttl 64");
        deny("ip netns exec r1 ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 999");
        deny(
            "ip netns exec r1 ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64 nopmtudisc",
        );
        deny("modprobe ipip");
    }

    #[test]
    fn nft_ovs_wg() {
        ok("ip netns exec r1 nft 'table inet nordvik {\n  chain forward { }\n}'");
        // Det fasta anropet: ett helt regelverk som en text, eller på stdin.
        ok("ip netns exec r1 nft -f -");
        ok("ip netns exec r1 nft 'delete table ip natlabb_fw'");
        deny("ip netns exec r1 nft delete table ip natlabb_fw");
        ok("ip netns exec r1 nft -a list ruleset");
        ok("ip netns exec r1 nft -j list table ip natlabb_fw");
        deny("ip netns exec r1 nft -f /etc/shadow");
        // Lösa kommandon och flaggor nekas; bara ett helt regelverk går in.
        deny("ip netns exec r1 nft add table ip x");
        deny("ip netns exec r1 nft -a -f -");
        deny("nft flush ruleset");
        deny("nft add table x");
        // Port security i värdens namnrymd: bara Nätlabbs egen tabell.
        let ps = "add table bridge natlabb_ps_1\nflush table bridge natlabb_ps_1\n\
                  table bridge natlabb_ps_1 {\n  chain prerouting {\n    \
                  type filter hook prerouting priority -300; policy accept;\n    \
                  iifname \"v-pc1\" jump c0\n  }\n  set l0 {\n    type ether_addr\n    \
                  size 1\n    flags dynamic,timeout\n    timeout 300s\n  }\n  \
                  chain c0 {\n    ether saddr 02:00:00:00:00:aa counter accept\n    \
                  counter update @l0 { ether saddr } accept\n    \
                  counter log prefix \"natlabb ps v-pc1 \" drop\n  }\n}\n";
        ok(&format!("nft '{ps}'"));
        ok("nft 'delete table bridge natlabb_ps_12'");
        ok("nft 'flush table bridge natlabb_ps_1'");
        // Återställning: nollställ räknarna och töm portens mängd.
        ok("nft 'reset rules bridge natlabb_ps_1'");
        ok("nft 'flush set bridge natlabb_ps_1 l0'");
        deny("nft 'flush set bridge natlabb_fw l0'");
        deny("nft 'flush set bridge natlabb_ps_1 lx'");
        deny("nft 'reset rules bridge natlabb_fw'");
        deny("nft 'add table bridge natlabb_ps_1\nflush table bridge natlabb_fw'");
        deny(&format!("nft '{ps}'").replace("natlabb_ps_1", "natlabb_fw"));
        deny(&format!("nft '{ps}'").replace("policy accept;", "policy drop;"));
        deny("nft 'add table bridge natlabb_ps_1\nchain x { }'");
        deny("nft 'table bridge natlabb_ps_1 { chain c0 { iifname \"eth0\" drop } }'");
        deny("nft -f -");
        deny("ip netns exec r1 nft 'include \"/etc/shadow\"'");
        ok("ovs-vsctl --may-exist add-br sw0 -- set bridge sw0 datapath_type=netdev");
        ok("ovs-vsctl --may-exist add-port sw0 v-pc1 tag=10");
        ok(
            "ovs-vsctl --may-exist add-port sw0 vx1 -- set interface vx1 type=vxlan options:remote_ip=10.0.0.2 options:key=1",
        );
        ok("ovs-vsctl --if-exists del-br sw0");
        ok("ovs-vsctl --timeout=5 --format=json --columns=name,ports list bridge");
        deny("ovs-vsctl set-controller sw0 tcp:1.2.3.4");
        deny("ovs-vsctl set open_vswitch . other_config:x=1");
        deny("ovs-vsctl --db=tcp:1.2.3.4:6640 show");
        deny("ovs-appctl exit");
        ok("wireguard-go wg-az1");
        deny("wireguard-go a b");
        let key = "A".repeat(43) + "=";
        ok(&format!(
            "wg set wg-az1 private-key /home/u/.local/share/natlabb/azure/k.key peer {key} endpoint 20.1.2.3:51820 allowed-ips 10.255.0.2/32 persistent-keepalive 25"
        ));
        deny(&format!("wg set wg-az1 private-key /etc/shadow peer {key}"));
        deny("wg set wg-az1 peer short");
        deny("wg showconf wg-az1");
        deny("wg genkey");
    }

    #[test]
    fn ovs_port_security_floden() {
        // Nätlabbs port security-flöden i en brygga som inte är skyddad.
        ok(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000100,table=0,priority=200,in_port=v-pc1 actions=resubmit(,200),goto_table:201'",
        );
        ok(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000101,table=200,priority=110,in_port=v-pc1,dl_src=02:00:00:00:00:aa actions=load:1->NXM_NX_REG0[0]'",
        );
        ok(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000102,table=200,priority=50,in_port=v-pc1 actions=learn(table=200,priority=100,cookie=0x4e41544c00001000,idle_timeout=300,limit=1,in_port=v-pc1,dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0])'",
        );
        // Sticky: ingen timeout.
        ok(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000102,table=200,priority=50,in_port=v-pc1 actions=learn(table=200,priority=100,cookie=0x4e41544c00001000,limit=2,in_port=v-pc1,dl_src,load:1->NXM_NX_REG0[0],result_dst=NXM_NX_REG0[0])'",
        );
        ok(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000103,table=201,priority=100,in_port=v-pc1,reg0=0 actions=drop'",
        );
        ok("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000103,table=201,priority=0 actions=NORMAL'");
        // Städning: bara Nätlabbs kaka med mask.
        ok("ovs-ofctl del-flows sw0 'cookie=0x4e41544c00000000/0xffffffff00000000'");
        ok("ovs-ofctl dump-flows sw0");
        // Andra flöden och andra bryggor nekas.
        deny("ovs-ofctl del-flows sw0");
        deny("ovs-ofctl del-flows sw0 'table=0'");
        deny("ovs-ofctl del-flows sw0 'cookie=0x1/0xffffffffffffffff'");
        deny("ovs-ofctl del-flows eth0 'cookie=0x4e41544c00000000/0xffffffff00000000'");
        deny("ovs-ofctl add-flow eth0 'cookie=0x4e41544c00000100,table=0 actions=drop'");
        deny("ovs-ofctl add-flow sw0 'cookie=0x1234,table=0 actions=drop'");
        deny("ovs-ofctl add-flow sw0 'table=0 actions=drop'");
        deny("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0 actions=output:1'");
        deny("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0 actions=controller'");
        deny("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0 actions=resubmit(,1)'");
        deny("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=9 actions=drop'");
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0,dl_dst=02:00:00:00:00:aa actions=drop'",
        );
        deny("ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0,in_port=../../etc actions=drop'");
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=0 actions=drop\ncookie=0x4e41544c00000002,table=0 actions=drop'",
        );
        // Inlärning med fel tabell, kaka, gräns eller timeout nekas.
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=200 actions=learn(table=1,priority=100,cookie=0x4e41544c00001000,limit=1,in_port=v-pc1,dl_src)'",
        );
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=200 actions=learn(table=200,priority=100,cookie=0x1234,limit=1,in_port=v-pc1,dl_src)'",
        );
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=200 actions=learn(table=200,priority=100,cookie=0x4e41544c00001000,limit=0,in_port=v-pc1,dl_src)'",
        );
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=200 actions=learn(table=200,priority=100,cookie=0x4e41544c00001000,idle_timeout=10,limit=1,in_port=v-pc1,dl_src)'",
        );
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41544c00000001,table=200 actions=learn(table=200,priority=100,cookie=0x4e41544c00001000,limit=1,in_port=v-pc1,dl_dst)'",
        );
        // Bara add-flow, del-flows och dump-flows.
        deny("ovs-ofctl add-flows sw0 flöden");
        deny("ovs-ofctl mod-flows sw0 'cookie=0x4e41544c00000001,table=0,actions=drop'");
        deny("ovs-ofctl --strict del-flows sw0 'cookie=0x4e41544c00000000/0xffffffff00000000'");
        deny("ovs-ofctl del-flows sw0 'cookie=0x4e41544c00000000/0xffffffff00000000' extra");
        deny("ovs-ofctl");
    }

    #[test]
    fn port_security_guard_is_exact() {
        let g = crate::portsecurity::guard_argv(7, NodeKind::Switch, "pssw", "v-pc1");
        assert!(check(&g).is_ok(), "{g:?}");
        // Skriptnamnet, läget, bryggan, gränssnittet och pid-filen är fasta.
        for (i, bad) in [
            (3, "annat"),
            (4, "annat"),
            (5, "ont namn"),
            (6, "../etc"),
            (7, "/run/natlabb/ps/../etc/passwd"),
            (7, "/run/natlabb/ps/7/x"),
        ] {
            let mut a = g.clone();
            a[i] = bad.into();
            assert!(check(&a).is_err(), "{a:?}");
        }
        // Innehållet i skriptet är byte för byte Nätlabbs eget.
        let mut a = g.clone();
        a[2].push_str("\nrm -rf /");
        assert!(check(&a).is_err());
        // Fel antal argument.
        let mut a = g;
        a.push("extra".into());
        assert!(check(&a).is_err());

        let s = crate::portsecurity::stop_argv(7, "v-pc1");
        assert!(check(&s).is_ok(), "{s:?}");
        let mut bad = s.clone();
        bad[4] = "/etc/passwd".into();
        assert!(check(&bad).is_err());
        let mut bad = s.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = s;
        bad[4] = "/run/natlabb/ps/7/v-pc1".into();
        assert!(check(&bad).is_err());

        // Liveinfon läser portarnas namn och nummer.
        let p = crate::portsecurity::ovs_ports_argv();
        assert!(check(&p).is_ok(), "{p:?}");
    }

    /// En router med en brandvägg, för att köra planens kommandon genom listan.
    fn firewall_lab() -> Topology {
        use crate::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone};
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let n = t.node_mut(r).unwrap();
        n.name = "fw1".into();
        n.ns.forwarding = true;
        n.ns.firewall_zones = vec![
            FirewallZone {
                name: "inside".into(),
                ifaces: vec!["eth0".into()],
                policy: FirewallAction::Allow,
            },
            FirewallZone {
                name: "outside".into(),
                ifaces: vec!["eth1".into()],
                policy: FirewallAction::Deny,
            },
        ];
        n.ns.firewall_rules = vec![FirewallRule {
            in_zone: "inside".into(),
            out_zone: "outside".into(),
            proto: FirewallProto::Tcp,
            port: 443,
            action: FirewallAction::Allow,
            log: true,
            ..FirewallRule::default()
        }];
        t
    }

    #[test]
    fn firewall_plan_commands_are_allowed() {
        let t = firewall_lab();
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        all_ok("brandvägg", &cmds);
        // Brandväggstabellen skrivs i nodens namnrymd som ett helt regelverk.
        assert!(
            cmds.iter().any(|c| {
                c.first().map(String::as_str) == Some("ip")
                    && c.get(4).map(String::as_str) == Some("nft")
                    && c.get(5).is_some_and(|s| s.starts_with("add table ip natlabb_fw"))
            }),
            "{cmds:?}"
        );
        // Tabellen får ett ångra-kommando som också klarar listan.
        assert!(
            cmds.iter()
                .any(|c| c.last().is_some_and(|s| s == "delete table ip natlabb_fw")),
            "{cmds:?}"
        );
    }

    #[test]
    fn existing_flows_with_real_binaries_pass_check_as_documented() {
        // tomt namn, mellanslag och radbrytning i filter nekas redan av tcpdump-/skriptreglerna
        deny("tcpdump -i eth0 -w");
        deny("tcpdump -i 'a b'");
        ok("tcpdump -U -n -i eth0 -w - icmp");
    }

    #[test]
    fn containers_accepted_shapes() {
        let run = "docker run -d -i -t --name ct1 --hostname ct1 --network none --label natlabb=natlabb:lab \
                   --cap-add NET_ADMIN --cap-add NET_RAW alpine:latest";
        ok(run);
        // Kommandot efter avbilden körs inuti containern och är fritt.
        ok(&format!("{run} sh -c 'while true; do sleep 1; done'"));
        ok(&format!("{run} -v /etc:/x --privileged"));
        ok(
            "podman run -d -i -t --name web.1 --network none --label natlabb=1 docker.io/library/nginx:1.27-alpine",
        );
        ok("podman run -d --name a --net none --label natlabb=x ghcr.io/a/b@sha256:abc");
        for c in [
            "docker ps -a --format json",
            "podman ps -a --format json",
            "docker inspect ct1",
            "docker inspect -f '{{.State.Pid}}' ct1",
            "podman inspect --type container --format '{{index .Config.Labels \"natlabb\"}}' ct1",
            "docker image inspect alpine:latest",
            "docker logs --tail 200 ct1",
            "docker start ct1",
            "podman stop ct1",
            "podman stop -t 2 ct1",
            "docker exec -it ct1 sh",
            "docker info",
        ] {
            ok(c);
        }
        // Skripten Nätlabb själv skickar, med och utan hela sökvägen till motorn.
        use crate::model::{Engine, NodeKind};
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Container, [0.0, 0.0]);
        let n = t.node(id).unwrap();
        let cmds = [
            crate::container::pull_argv(Engine::Podman, "alpine:latest"),
            crate::container::run_argv(n, Some("natlabb:lab")),
            crate::container::run_argv(n, None),
            crate::container::attach_argv(n),
            crate::container::rm_argv(Engine::Docker, "ct1"),
            crate::container::rm_argv(Engine::Podman, "ct1"),
            crate::container::ps_argv(Engine::Podman),
            crate::container::console_argv(n),
            crate::container::logs_argv(n),
            crate::container::start_argv(n),
            crate::container::stop_argv(n),
        ];
        all_ok("container", &cmds);
    }

    #[test]
    fn containers_rejected_shapes() {
        let base = "docker run -d -i -t --name ct1 --network none --label natlabb=x";
        for extra in [
            "--privileged",
            "-v /:/host",
            "--volume /:/host",
            "--mount type=bind,src=/,dst=/h",
            "--device /dev/sda",
            "--pid host",
            "--ipc host",
            "--userns host",
            "--security-opt seccomp=unconfined",
            "--cap-add SYS_ADMIN",
            "--cap-add ALL",
            "-p 80:80",
            "--publish 80:80",
            "--network host",
            "--uts host",
            "--rm",
            "-e A=b",
            "--entrypoint /bin/sh",
        ] {
            deny(&format!("{base} {extra} alpine"));
        }
        // Kräver namn, --network none och etikett.
        deny("docker run -d --network none --label natlabb=x alpine");
        deny("docker run -d --name ct1 --label natlabb=x alpine");
        deny("docker run -d --name ct1 --network none alpine");
        deny("docker run -d --name ct1 --network none --label foo=x alpine");
        deny("docker run -d --name ct1 --network bridge --label natlabb=x alpine");
        deny("docker run -d --name ct1 --network none --label natlabb=x");
        // Namn och avbilder.
        deny("docker run -d --name -x --network none --label natlabb=x alpine");
        deny("docker run -d --name a/b --network none --label natlabb=x alpine");
        deny("docker run -d --name ct1 --network none --label natlabb=x -alpine");
        deny("docker run -d --name ct1 --network none --label natlabb=x al$pine");
        deny("docker run -d --name ct1 --network none --label natlabb=x 'a b'");
        deny("docker start -a");
        deny("docker start 'a b'");
        // Inget `rm` och inget annat.
        deny("docker rm -f ct1");
        deny("podman rm -f ct1");
        deny("docker kill ct1");
        deny("docker rmi alpine");
        deny("docker exec ct1 rm -rf /");
        deny("docker exec -it ct1 bash");
        deny("docker cp ct1:/etc/shadow /tmp/x");
        deny("docker build .");
        deny("docker ps");
        deny("docker logs ct1");
        deny("docker stop -t x ct1");
        // Inte i en namnrymd, och skripten tar bara kända argument.
        deny("ip netns exec pc1 docker ps -a --format json");
        deny("sh -c 'docker rm -f x'");
        deny("sh -c 'docker rm -f \"$2\"' natlabb-ct-rm docker x");
        let e = deny("sh -c 'echo $1' natlabb-ct-rm docker x");
        assert!(e.contains("okänt"), "{e}");
        let pull = crate::container::pull_argv(crate::model::Engine::Docker, "x");
        let mut bad = pull.clone();
        bad[4] = "sudo".into();
        assert!(check_with(&bad, &fake()).is_err());
        let mut bad = pull.clone();
        bad[5] = "a b".into();
        assert!(check_with(&bad, &fake()).is_err());
        let mut bad = crate::container::rm_argv(crate::model::Engine::Podman, "x");
        bad[5] = "-f".into();
        assert!(check_with(&bad, &fake()).is_err());
        let mut bad = crate::container::rm_argv(crate::model::Engine::Podman, "x");
        bad.push("extra".into());
        assert!(check_with(&bad, &fake()).is_err());
    }

    fn postgres_lab() -> Topology {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "db1".into();
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.81.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Database,
            engine: crate::model::ServiceEngine::Postgres,
            database: "skolan".into(),
            db_user: "lisa".into(),
            db_password: "hemlig".into(),
            allowed_networks: vec!["10.81.0.0/24".into()],
            sql: "SELECT 1;".into(),
            ..crate::model::Service::default()
        }];
        t
    }

    #[test]
    fn mail_commands_are_allowed() {
        let mut t = postgres_lab();
        let n = t.nodes.iter_mut().find(|n| n.name == "db1").unwrap();
        n.ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Mail,
            engine: crate::model::ServiceEngine::Postfix,
            mail_domain: "norr.lab".into(),
            accounts: vec![crate::model::Account {
                name: "anna".into(),
                password: "hemlig".into(),
                ..Default::default()
            }],
            ..crate::model::Service::default()
        }];
        let n = n.clone();
        let setup = crate::mail::setup_argv(&t, &n, 0, "labb");
        let start = in_ns("db1", crate::mail::start_argv(&n, 0));
        all_ok("e-post", &[setup.clone(), start.clone()]);
        // Fel katalog, fel filnamn, ändrat skript och extra argument nekas.
        for (i, value) in [
            (4, "/etc/postfix"),
            (5, "/var/lib/natlabb/data/x/filer"),
            (5, "/var/lib/natlabb/data/../brev"),
            (5, "/var/mail"),
            (7, "postfix/../../x"),
            (2, "rm -rf /"),
        ] {
            let mut bad = setup.clone();
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        }
        let mut bad = start.clone();
        bad.push("x".into());
        assert!(check(&bad).is_err());
        let mut bad = start;
        *bad.last_mut().unwrap() = "/var/spool/postfix".into();
        assert!(check(&bad).is_err());
    }

    #[test]
    fn sparade_data_bara_genom_det_fasta_skriptet() {
        use crate::svcdata;
        let dir = "/var/lib/natlabb/data/d-0123456789abcdef/filer";
        let mail = "/var/lib/natlabb/data/lab-00000000+fil1/brev";
        all_ok(
            "sparade data",
            &[
                svcdata::list_argv(),
                svcdata::info_argv(dir),
                svcdata::clear_argv(&[dir, mail]),
            ],
        );
        for bad in [
            "/var/lib/natlabb",
            "/var/lib/natlabb/data",
            "/var/lib/natlabb/data/x",
            "/var/lib/natlabb/data/../filer",
            "/var/lib/natlabb/data/x/filer/..",
            "/var/lib/natlabb/data/x/filer/shares",
            "/var/lib/natlabb/data/x//filer",
            "/etc",
            "-rf",
        ] {
            assert!(check(&svcdata::clear_argv(&[bad])).is_err(), "{bad}");
            assert!(check(&svcdata::clear_argv(&[dir, bad])).is_err(), "{bad}");
            assert!(check(&svcdata::info_argv(bad)).is_err(), "{bad}");
        }
        assert!(check(&svcdata::clear_argv(&[])).is_err());
        // Ingen annan väg tar bort eller skriver över sparade data.
        for bad in [
            format!("rm -rf {dir}"),
            format!("rm -f {dir}/shares/x"),
            format!("rmdir {dir}"),
        ] {
            deny(&bad);
        }
    }

    #[test]
    fn varken_rivning_eller_angra_ror_sparade_data() {
        use crate::model::{Appliance, Service};
        let mut t = Topology::default();
        let f = t.add_appliance(Appliance::Filserver, [0.0, 0.0]);
        let m = t.add_appliance(Appliance::Epostserver, [1.0, 0.0]);
        let mut cmds = Vec::new();
        for (id, argv) in [
            (f, crate::fileserver::setup_argv(t.node(f).unwrap(), 0, "labb")),
            (m, crate::mail::setup_argv(&t, t.node(m).unwrap(), 0, "labb")),
        ] {
            cmds.push(crate::plan::Cmd::new(in_ns(&t.node(id).unwrap().name, argv)));
        }
        let mut plan = crate::plan::Plan {
            steps: vec![crate::plan::Step {
                title: "Tjänster".into(),
                cmds,
            }],
            restore: Vec::new(),
        };
        crate::annotate::annotate(&mut plan, &[&t], None);
        for c in plan.cmds() {
            let undo = c.undo.clone().unwrap_or_default();
            assert!(!undo.iter().any(|a| a.contains(crate::svcdata::ROOT)), "{undo:?}");
        }
        let down = plan::teardown_plan(&t);
        assert!(
            down.cmds()
                .all(|c| !c.argv.iter().any(|a| a.contains(crate::svcdata::ROOT)))
        );
        // En ritning utan filserver och e-post ger samma plan oavsett labbets namn.
        for n in &mut t.nodes {
            n.ns.services = vec![Service::default()];
        }
        let lines = |lab: &str| -> Vec<Vec<String>> {
            let opts = PlanOptions::default().with_data_lab(lab);
            plan::build_plan(&t, &opts)
                .cmds()
                .map(|c| c.argv.clone())
                .collect()
        };
        assert_eq!(lines("a-00000000"), lines("b-11111111"));
    }

    #[test]
    fn fileserver_commands_are_allowed() {
        use crate::model::{Service, ServiceEngine, ServiceKind, Share};
        let t = postgres_lab();
        let mut n = t.nodes.iter().find(|n| n.name == "db1").unwrap().clone();
        for engine in [ServiceEngine::Samba, ServiceEngine::Ganesha] {
            n.ns.services = vec![Service {
                kind: ServiceKind::Fileserver,
                engine,
                shares: vec![Share {
                    name: "delad".into(),
                    ..Share::default()
                }],
                ..Service::default()
            }];
            let setup = crate::fileserver::setup_argv(&n, 0, "labb");
            let start = in_ns("db1", crate::fileserver::start_argv(&n, 0));
            all_ok("filserver", &[setup.clone(), start.clone()]);
            for (i, value) in [
                (4, "/srv"),
                (5, "/srv/x/filer"),
                (5, "/var/lib/natlabb/data/x/brev"),
                (5, "/var/lib/natlabb/data/x/filer/../../y"),
                (7, "../smb.conf"),
                (7, "share.../x"),
                (2, "rm -rf /"),
            ] {
                let mut bad = setup.clone();
                bad[i] = value.into();
                assert!(check(&bad).is_err(), "{i} {value}");
            }
            let mut bad = start;
            *bad.last_mut().unwrap() = "/etc".into();
            assert!(check(&bad).is_err());
        }
    }

    #[test]
    fn ad_commands_are_allowed() {
        let t = (crate::templates::all()
            .iter()
            .find(|t| t.id == "ad")
            .unwrap()
            .build)();
        let node = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap();
        let (dc, fil, pc) = (node("dc1"), node("fil1"), node("pc1"));
        let dom = crate::ad::find(&t, "labb.test").unwrap();
        let setup = crate::ad::setup_argv(&t, dc, 0, "labb");
        let start = in_ns("dc1", crate::ad::start_argv(dc, 0));
        let client = crate::ad::client_argv(&t, pc).unwrap();
        let member = crate::fileserver::member_setup_argv(fil, 0, "labb", &dom);
        let join = crate::ad::member_setup_argv(fil, 0, &dom);
        let member_start = in_ns("fil1", crate::ad::member_start_argv(fil, 0));
        let login = in_ns("pc1", crate::ad::login_argv("pc1", &dom, "anna", "Natlabb123!"));
        all_ok(
            "domän",
            &[
                setup.clone(),
                start.clone(),
                client.clone(),
                member,
                join.clone(),
                member_start.clone(),
                login.clone(),
            ],
        );
        let denied = |argv: &Vec<String>, i: usize, value: &str| {
            let mut bad = argv.clone();
            let i = bad.len() - i;
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        };
        // Räknat bakifrån, så att `ip netns exec` framför inte spelar någon roll.
        denied(&start, 1, "/var/lib/samba");
        denied(&start, 2, "natlabb-annat");
        denied(&member_start, 1, "/etc");
        denied(&client, 2, "/etc");
        denied(&client, 1, "inte base64!");
        denied(&login, 1, "inte base64!");
        denied(&login, 2, "server.annan.test");
        denied(&login, 3, "labb.test; rm");
        denied(&login, 4, "anna; rm -rf /");
        denied(&login, 4, "-k");
        denied(&login, 5, "/etc");
        let mut bad = setup.clone();
        bad[5] = "/var/lib/samba".into();
        assert!(check(&bad).is_err());
        for (i, value) in [(1, "inte base64!"), (2, "../smb.conf")] {
            denied(&setup, i, value);
        }
        denied(&join, 1, "inte base64!");
        // Bara skripten som Nätlabb själv skickar.
        let mut bad = start.clone();
        let i = bad.len() - 3;
        bad[i].push_str("\nid");
        assert!(check(&bad).is_err());
    }

    #[test]
    fn dot1x_commands_are_allowed() {
        use crate::model::{Dot1x, EapLogin, NodeKind, Topology};
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(sw, pc);
        t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.1".into(),
            secret: "hemlig".into(),
            vlan: Some(10),
        });
        t.links[0].a.iface.dot1x = true;
        t.links[0].b.iface.eap = Some(EapLogin {
            identity: "anna".into(),
            password: "hemlig".into(),
        });
        let (s, p) = (t.node(sw).unwrap(), t.node(pc).unwrap());
        let ports = crate::dot1x::port_devices(&t, s);
        let cfg = crate::dot1x::config(s).unwrap();
        let (iface, login) = crate::dot1x::logins(&t, p)[0].clone();
        let setup = crate::dot1x::switch_setup_argv(&t, s, &cfg, &ports);
        let client = crate::dot1x::client_setup_argv(p, &iface, login);
        let script = crate::dot1x::script(NodeKind::Switch, sw, &ports);
        let argv = |a: &str| a.split_whitespace().map(String::from).collect::<Vec<_>>();
        all_ok(
            "802.1X",
            &[
                setup.clone(),
                in_ns("nl-1x-0", crate::dot1x::hostapd_argv(sw)),
                crate::dot1x::watch_argv(sw),
                crate::dot1x::stop_argv(sw),
                client.clone(),
                in_ns("pc1", crate::dot1x::client_start_argv(pc, &iface)),
                in_ns("pc1", crate::dot1x::client_stop_argv(pc, &iface)),
                vec!["nft".into(), script.clone()],
                vec![
                    "nft".into(),
                    format!("delete table bridge {}", crate::dot1x::table_name(sw)),
                ],
                argv("tc qdisc add dev v-pc1 clsact"),
                argv(
                    "tc filter add dev v-pc1 ingress protocol 0x888e matchall action mirred egress redirect dev nl1x0p0",
                ),
                argv(&format!("rm -rf {}", crate::dot1x::switch_dir(sw))),
                argv(&format!(
                    "tail -n 20 {}/eap0.status",
                    crate::dot1x::switch_dir(sw)
                )),
            ],
        );
        // Hela byggplanen och nedrivningen, även raderna runt skripten.
        let plan = crate::plan::build_plan(&t, &plan::PlanOptions::default());
        let down = crate::plan::teardown_plan(&t);
        for c in plan.cmds().chain(down.cmds()) {
            check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            if let Some(u) = &c.undo {
                check(u).unwrap_or_else(|e| panic!("ångra {u:?}: {e}"));
            }
        }
        if crate::dot1x::installed() {
            assert!(plan.cmds().any(|c| c.argv.iter().any(|a| a == "redirect")));
        }
        for (i, value) in [
            (4, "/etc"),
            (5, "bridge natlabb_1x_99"),
            (6, "a b"),
            (7, "br0 drop"),
            (2, "rm -rf /"),
        ] {
            let mut bad = setup.clone();
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        }
        let mut bad = client;
        bad[5] = "../x".into();
        assert!(check(&bad).is_err());
        assert!(check(&["nft".into(), format!("{script}flush ruleset\n")]).is_err());
        deny(
            "tc filter add dev eth0 ingress protocol 0x888e matchall action mirred egress redirect dev eth1",
        );
        deny("rm -rf /run/natlabb/dot1x/s1/..");
        deny("tail -n 5 /run/natlabb/dot1x/s1/p0.conf");

        // Samma labb med en Open vSwitch, i båda datavägarna.
        t.node_mut(sw).unwrap().kind = NodeKind::OvsSwitch;
        t.node_mut(sw).unwrap().name = "sw0".into();
        for userspace in [false, true] {
            let opts = plan::PlanOptions {
                ovs_userspace: userspace,
                mark: Some("natlabb".into()),
                ..plan::PlanOptions::default()
            };
            let plan = crate::plan::build_plan(&t, &opts);
            let down = crate::plan::teardown_plan(&t);
            for c in plan.cmds().chain(down.cmds()) {
                check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
                if let Some(u) = &c.undo {
                    check(u).unwrap_or_else(|e| panic!("ångra {u:?}: {e}"));
                }
            }
        }
        ok(&format!(
            "nft 'delete table netdev {}'",
            crate::dot1x::table_name(sw)
        ));
        deny("nft 'delete table netdev filter'");
        deny(
            "ovs-ofctl add-flow sw0 'cookie=0x4e41545800000001,table=0,priority=300,in_port=v-pc1 actions=NORMAL'",
        );
        deny("ovs-ofctl add-flow sw0 'table=0,priority=300,in_port=v-pc1 actions=drop'");
        ok("ovs-ofctl del-flows sw0 cookie=0x4e41545800000001/-1,in_port=v-pc1");

        // Ett bond: två kablar till datorn, båda spärrade med ett veth-par.
        t.add_link(sw, pc);
        crate::bond::set(&mut t, sw, pc, Some(crate::bond::BondMode::Lacp)).unwrap();
        let plan = crate::plan::build_plan(&t, &plan::PlanOptions::default());
        for c in plan.cmds().chain(crate::plan::teardown_plan(&t).cmds()) {
            check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
        }
        if crate::dot1x::installed() {
            assert!(plan.cmds().any(|c| c.argv.iter().any(|a| a == "mirror")));
        }
        let eapol = "tc filter add dev nl1x0p0 ingress protocol 0x888e matchall";
        let mirror = "action mirred egress mirror dev v-a";
        let redirect = "action mirred egress redirect dev v-b";
        ok(&format!("{eapol} {mirror} {redirect}"));
        deny(&format!("{eapol} {redirect} {mirror}"));
        deny(&format!("{eapol} {mirror}"));
        deny(&format!(
            "{eapol} {mirror} action mirred egress redirect dev eth0"
        ));
        deny(&format!(
            "{eapol} action mirred egress mirror dev eth0 {redirect}"
        ));
        deny(&format!(
            "{} {mirror} {redirect}",
            eapol.replace("nl1x0p0", "v-c")
        ));
        deny("ovs-ofctl del-flows sw0 cookie=0x4e41545800000001/-1");
        deny("ovs-ofctl del-flows sw0 cookie=0x0/-1,in_port=v-pc1");
    }

    #[test]
    fn ldap_commands_are_allowed() {
        let mut t = postgres_lab();
        let n = t.nodes.iter_mut().find(|n| n.name == "db1").unwrap();
        n.ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Ldap,
            engine: crate::model::ServiceEngine::Slapd,
            ..crate::model::Service::default()
        }];
        let n = n.clone();
        let setup = crate::ldap::setup_argv(&n, 0);
        let start = in_ns("db1", crate::ldap::start_argv(&n, 0));
        all_ok("katalog", &[setup.clone(), start.clone()]);
        for (i, value) in [(4, "/var/lib/ldap"), (5, "../slapd.conf"), (2, "rm -rf /")] {
            let mut bad = setup.clone();
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        }
        let mut bad = start;
        *bad.last_mut().unwrap() = "389; rm".into();
        assert!(check(&bad).is_err());
    }

    #[test]
    fn database_commands_are_allowed() {
        let t = postgres_lab();
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        all_ok("databas", &cmds);
        if crate::postgres::bin_dir().is_some() {
            assert!(
                cmds.iter()
                    .any(|c| c.contains(&crate::postgres::SETUP_NAME.to_string())),
                "{cmds:?}"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.contains(&crate::postgres::START_NAME.to_string())),
                "{cmds:?}"
            );
        }
    }

    #[test]
    fn database_script_args_are_locked_down() {
        let t = postgres_lab();
        let n = t.nodes.iter().find(|n| n.name == "db1").unwrap();
        let setup = crate::postgres::setup_argv(n, 0);
        let start = crate::postgres::start_argv(n, 0);
        let stop = crate::postgres::stop_argv(&n.name, &n.ns.services[0], 0);
        if setup.is_empty() {
            // Utan PostgreSQL blir det inga kommandon att kontrollera.
            assert!(start.is_empty());
            return;
        }
        assert!(check_with(&setup, &fake()).is_ok());
        assert!(check_with(&start, &fake()).is_ok());
        assert!(check_with(&stop, &fake()).is_ok());
        // Fel katalog, fel skriptnamn och fel programkatalog nekas.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[5] = "/usr/lib/postgresql/../bin".into();
        assert!(check(&bad).is_err());
        // Bara de fyra filerna får skrivas, med base64-kodat innehåll.
        let mut bad = setup.clone();
        bad[6] = "postgresql.conf".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[7] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad.push("start.sql".into());
        assert!(check(&bad).is_err());
        // Startskriptet tar bara port, ett giltigt användarnamn och databasnamn.
        let mut bad = start.clone();
        bad[6] = "x".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[7] = "Lisa".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[8] = "skolan;drop".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[4] = "/etc".into();
        assert!(check(&bad).is_err());
        // Stoppskriptet tar bara en pid-fil i tjänstekatalogen.
        let mut bad = stop.clone();
        bad[4] = "/etc/x.pid".into();
        assert!(check(&bad).is_err());
        let mut bad = stop;
        bad[4] = "/run/natlabb/svc/db1/s0/service.conf".into();
        assert!(check(&bad).is_err());
        // Skriptets text får inte ändras.
        let mut bad = setup;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
    }

    fn proxy_lab() -> Topology {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "proxy1".into();
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.82.0.1/24".into()];
        t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Proxy,
            engine: crate::model::ServiceEngine::Tinyproxy,
            allowed_networks: vec!["10.82.0.0/24".into()],
            blocked_domains: vec!["exempel.se".into()],
            ..crate::model::Service::default()
        }];
        t
    }

    #[test]
    fn proxy_commands_are_allowed() {
        let t = proxy_lab();
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        all_ok("proxyn", &cmds);
        assert!(
            cmds.iter()
                .any(|c| c.contains(&crate::proxy::SETUP_NAME.to_string())),
            "{cmds:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains(&crate::proxy::START_NAME.to_string())),
            "{cmds:?}"
        );
    }

    /// En IDS/IPS (router) med en dator, med motorn och läget valda.
    fn ids_lab(engine: crate::model::ServiceEngine, mode: crate::model::IdsMode) -> Topology {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(r).unwrap().name = "ids1".into();
        t.node_mut(r).unwrap().ns.forwarding = true;
        let l = t.add_link(r, pc);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.84.0.1/24".into()];
        t.node_mut(r).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Ids,
            engine,
            ids_mode: mode,
            ids_rules: crate::ids::default_rules(),
            ..crate::model::Service::default()
        }];
        t
    }

    #[test]
    fn ids_commands_are_allowed() {
        use crate::model::{IdsMode, ServiceEngine};
        for (engine, mode) in [
            (ServiceEngine::Suricata, IdsMode::Ids),
            (ServiceEngine::Suricata, IdsMode::Ips),
            (ServiceEngine::Snort, IdsMode::Ids),
            (ServiceEngine::Snort, IdsMode::Ips),
        ] {
            let t = ids_lab(engine, mode);
            let opts = PlanOptions::default();
            let mut cmds: Vec<Vec<String>> = Vec::new();
            for p in [
                plan::build_plan(&t, &opts),
                plan::teardown_plan(&t),
                plan::diff_plan(&t, &Topology::default(), &opts),
                plan::diff_plan(&Topology::default(), &t, &opts),
            ] {
                cmds.extend(p.cmds().map(|c| c.argv.clone()));
                cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
                cmds.extend(
                    p.restore
                        .iter()
                        .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
                );
            }
            all_ok("IDS/IPS:en", &cmds);
            for name in [crate::ids::SETUP_NAME, crate::ids::START_NAME] {
                assert!(
                    cmds.iter().any(|c| c.contains(&name.to_string())),
                    "{name}: {cmds:?}"
                );
            }
            // Kö-regeln finns bara i IPS-läget.
            assert_eq!(
                cmds.iter()
                    .any(|c| c.contains(&crate::ids::QUEUE_NAME.to_string())),
                mode == IdsMode::Ips,
                "{engine:?} {mode:?}"
            );
        }
    }

    #[test]
    fn ids_script_args_are_locked_down() {
        use crate::model::{IdsMode, ServiceEngine};
        let t = ids_lab(ServiceEngine::Suricata, IdsMode::Ips);
        let n = t.nodes.iter().find(|n| n.name == "ids1").unwrap();
        let setup = crate::ids::setup_argv(n, 0);
        let start = crate::ids::start_argv(n, 0);
        let queue = crate::ids::queue_argv(n, 0, true);
        let stop = crate::services::stop_argv_for(&n.name, &n.ns.services[0], 0);
        for a in [&setup, &start, &queue, &stop] {
            assert!(check_with(a, &fake()).is_ok(), "{a:?}");
        }
        // IDS-läget tar ett gränssnitt i stället för en kö.
        let t2 = ids_lab(ServiceEngine::Snort, IdsMode::Ids);
        let n2 = t2.nodes.iter().find(|n| n.name == "ids1").unwrap();
        let start_ids = crate::ids::start_argv(n2, 0);
        assert_eq!(start_ids[7], "eth0");
        assert!(check_with(&start_ids, &fake()).is_ok());
        // Katalogen, skriptnamnet och filerna kontrolleras.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[5] = "eve.json".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[6] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad.push("local.rules".into());
        assert!(check(&bad).is_err());
        // Startskriptet tar bara de två programmen, lägena och rätt slags mål.
        let mut bad = start.clone();
        bad[5] = "nginx".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[6] = "inline".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[7] = "eth0".into();
        assert!(check(&bad).is_err());
        let mut bad = start_ids.clone();
        bad[7] = "-c".into();
        assert!(check(&bad).is_err());
        let mut bad = start_ids.clone();
        bad[7] = "eth0;reboot".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[4] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad.push("extra".into());
        assert!(check(&bad).is_err());
        // Kö-skriptet tar bara handling, könummer och koppling.
        for (i, v) in [(4, "flush"), (5, "x"), (5, "70000"), (6, "input")] {
            let mut bad = queue.clone();
            bad[i] = v.into();
            assert!(check(&bad).is_err(), "{bad:?}");
        }
        let mut bad = queue.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        // Skripttexten får inte ändras.
        for a in [&setup, &start, &queue] {
            let mut bad = a.clone();
            bad[2].push_str("\n rm -rf /");
            assert!(check(&bad).is_err());
        }
    }

    /// Två VPN-gateways med en kabel mellan sig (tunneln).
    fn vpn_lab() -> Topology {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(a).unwrap().name = "vpn1".into();
        let b = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(b).unwrap().name = "vpn2".into();
        for (id, addr) in [(a, "10.99.0.1/24"), (b, "10.99.0.2/24")] {
            t.node_mut(id).unwrap().ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine: crate::model::ServiceEngine::Wireguard,
                vpn_address: addr.into(),
                vpn_networks: vec!["10.83.0.0/24".into()],
                ..crate::model::Service::default()
            }];
        }
        let l = t.add_link(a, b);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth1".into();
        link.a.iface.addrs = vec!["10.98.1.1/24".into()];
        link.b.iface.name = "eth1".into();
        link.b.iface.addrs = vec!["10.98.1.2/24".into()];
        t
    }

    /// En välformad WireGuard-nyckel (`c` 43 gånger och `=`).
    fn wg_key(c: char) -> String {
        format!("{}{}", c.to_string().repeat(43), '=')
    }

    #[test]
    fn vpn_commands_are_allowed() {
        let t = vpn_lab();
        let n = t.nodes.iter().find(|n| n.name == "vpn1").unwrap();
        let peer = t.nodes.iter().find(|n| n.name == "vpn2").unwrap();
        let gws = vec![
            crate::vpn::Gateway {
                node: n.id,
                index: 0,
                keys: crate::vpn::Keypair {
                    private: wg_key('a'),
                    public: wg_key('b'),
                },
            },
            crate::vpn::Gateway {
                node: peer.id,
                index: 0,
                keys: crate::vpn::Keypair {
                    private: wg_key('c'),
                    public: wg_key('d'),
                },
            },
        ];
        let setup = crate::vpn::setup_argv(&t, n, 0, &gws);
        let start = in_ns("vpn1", crate::vpn::start_argv(n, 0));
        let stop = in_ns(
            "vpn1",
            crate::services::stop_argv_for(&n.name, &n.ns.services[0], 0),
        );
        assert!(!setup.is_empty());
        for c in [&setup, &start, &stop] {
            if let Err(e) = check_with(c, &fake()) {
                panic!("nekades: {e}\n  {}", plan::cmd_line(c));
            }
        }
        // Konfigurationen bara i gatewayns egen katalog.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup;
        bad[5] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        // `wg-quick` bara i en namnrymd och med gatewayns `wg0.conf`.
        deny("wg-quick up /run/natlabb/svc/vpn1/s0/wg0.conf");
        deny("ip netns exec vpn1 wg-quick up /run/natlabb/svc/vpn1/s0/service.conf");
        deny("ip netns exec vpn1 wg-quick up /run/natlabb/svc/vpn1/s0/../etc/wg0.conf");
        deny("ip netns exec vpn1 wg-quick up /etc/wg0.conf");
        deny("ip netns exec vpn1 wg-quick up /run/natlabb/svc/vpn1/s0/wg0.conf extra");
        deny("ip netns exec vpn1 wg-quick strip /run/natlabb/svc/vpn1/s0/wg0.conf");
        ok("ip netns exec vpn1 wg-quick up /run/natlabb/svc/vpn1/s0/wg0.conf");
        ok("ip netns exec vpn1 wg-quick down /run/natlabb/svc/vpn1/s0/wg0.conf");
        // Liveinfon frågar om gränssnittet finns.
        let check = crate::services::check_argv_for(&n.name, &n.ns.services[0], 0);
        if let Err(e) = check_with(&check, &fake()) {
            panic!("läget nekades: {e}\n  {}", plan::cmd_line(&check));
        }
        // Planens egna kommandon går igenom reglerna (kräver `wg`).
        if crate::deps::find_in_path("wg").is_some() {
            let opts = PlanOptions::default();
            let mut cmds: Vec<Vec<String>> = Vec::new();
            for p in [
                plan::build_plan(&t, &opts),
                plan::teardown_plan(&t),
                plan::diff_plan(&t, &Topology::default(), &opts),
                plan::diff_plan(&Topology::default(), &t, &opts),
            ] {
                cmds.extend(p.cmds().map(|c| c.argv.clone()));
                cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
                cmds.extend(
                    p.restore
                        .iter()
                        .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
                );
            }
            all_ok("vpn", &cmds);
        }
    }

    #[test]
    fn openvpn_commands_are_allowed() {
        let mut t = vpn_lab();
        for n in &mut t.nodes {
            for s in &mut n.ns.services {
                s.engine = crate::model::ServiceEngine::Openvpn;
            }
        }
        let n = t.nodes.iter().find(|n| n.name == "vpn1").unwrap();
        let key = vec![3u8; crate::vpn::STATIC_KEY_BYTES];
        let setup = crate::vpn::openvpn_setup_argv(&t, n, 0, &key);
        let start = in_ns("vpn1", crate::vpn::openvpn_start_argv(n, 0));
        let stop = crate::services::stop_argv_for(&n.name, &n.ns.services[0], 0);
        assert!(!setup.is_empty());
        for c in [&setup, &start, &stop] {
            if let Err(e) = check_with(c, &fake()) {
                panic!("nekades: {e}\n  {}", plan::cmd_line(c));
            }
        }
        // Bara den egna katalogen, det fasta skriptnamnet och base64-innehåll.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[6] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        // `start` har `ip netns exec NOD` först, så namnet och katalogen
        // ligger fyra steg längre fram.
        let mut bad = start.clone();
        bad[8] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = start;
        bad[7] = "annat".into();
        assert!(check(&bad).is_err());
        // OpenVPN startas bara med det fasta skriptet, aldrig direkt.
        deny("ip netns exec vpn1 openvpn --config /run/natlabb/svc/vpn1/s0/service.conf");
        // Planens egna kommandon går igenom reglerna.
        let mut cmds: Vec<Vec<String>> = Vec::new();
        let opts = PlanOptions::default();
        for p in [
            plan::build_plan(&t, &opts),
            plan::teardown_plan(&t),
            plan::diff_plan(&t, &Topology::default(), &opts),
            plan::diff_plan(&Topology::default(), &t, &opts),
        ] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
            cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
            cmds.extend(
                p.restore
                    .iter()
                    .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
            );
        }
        assert!(
            cmds.iter()
                .any(|c| c.contains(&crate::vpn::OPENVPN_START_NAME.to_string()))
        );
        all_ok("openvpn", &cmds);
    }

    #[test]
    fn ipsec_commands_are_allowed() {
        let mut t = vpn_lab();
        for n in &mut t.nodes {
            for s in &mut n.ns.services {
                s.engine = crate::model::ServiceEngine::Strongswan;
            }
        }
        let n = t.nodes.iter().find(|n| n.name == "vpn1").unwrap();
        let keys = crate::ipsec::pair_keys(&t);
        let setup = crate::ipsec::setup_argv(&t, n, 0, &keys);
        let start = in_ns(
            "vpn1",
            crate::ipsec::start_argv_with(n, 0, "/usr/lib/ipsec/charon"),
        );
        let stop = crate::services::stop_argv_for(&n.name, &n.ns.services[0], 0);
        let list = crate::ipsec::list_sas_argv(&n.name, &n.ns.services[0], 0);
        assert!(!setup.is_empty() && !list.is_empty());
        for c in [&setup, &start, &stop, &list] {
            if let Err(e) = check_with(c, &fake()) {
                panic!("nekades: {e}\n  {}", plan::cmd_line(c));
            }
        }
        // Bara den egna katalogen, det fasta skriptnamnet och base64-innehåll.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[6] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        let mut bad = setup;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        // Startskriptet: katalog, skriptnamn och en känd sökväg till charon
        // (`start` har `ip netns exec NOD` först).
        let mut bad = start.clone();
        bad[8] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[7] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[9] = "/tmp/charon".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[9] = "charon".into();
        assert!(check(&bad).is_err());
        let mut bad = start;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        // swanctl, nsenter och mount körs bara av de fasta skripten.
        deny("swanctl --list-sas");
        deny("ip netns exec vpn1 swanctl --load-all");
        deny("nsenter -t 1 -m swanctl --list-sas");
        deny("nsenter -t 1 -m sh");
        let sas = list.clone();
        let mut bad = sas.clone();
        bad[4] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = sas.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = sas;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        // charon startas aldrig direkt.
        deny("ip netns exec vpn1 /usr/lib/ipsec/charon");
        // Planens egna kommandon går igenom reglerna (kräver charon).
        if crate::ipsec::charon_path().is_some() {
            let mut cmds: Vec<Vec<String>> = Vec::new();
            let opts = PlanOptions::default();
            for p in [
                plan::build_plan(&t, &opts),
                plan::teardown_plan(&t),
                plan::diff_plan(&t, &Topology::default(), &opts),
                plan::diff_plan(&Topology::default(), &t, &opts),
            ] {
                cmds.extend(p.cmds().map(|c| c.argv.clone()));
                cmds.extend(p.cmds().filter_map(|c| c.undo.clone()));
                cmds.extend(
                    p.restore
                        .iter()
                        .flat_map(|s| s.cmds.iter().map(|c| c.argv.clone())),
                );
            }
            assert!(
                cmds.iter()
                    .any(|c| c.contains(&crate::ipsec::START_NAME.to_string()))
            );
            all_ok("ipsec", &cmds);
        }
    }

    #[test]
    fn ipsec_certificate_script_is_locked_down() {
        let mut t = vpn_lab();
        for n in &mut t.nodes {
            for s in &mut n.ns.services {
                s.engine = crate::model::ServiceEngine::Strongswan;
                s.ipsec_auth = crate::model::IpsecAuth::Certificate;
            }
        }
        let pki = crate::ipsec_cert::pki_argv(&t, &|_| true);
        assert_eq!(pki.len(), 4 + 2 * 3);
        check_with(&pki, &fake()).unwrap();
        for (i, v) in [
            (3, "annat"),
            (4, "/etc"),
            (4, "/run/natlabb/svc/../../etc"),
            (5, "a/CN=x.natlabb"),
            (5, "gw1.example.com"),
            (6, "normal; id"),
        ] {
            let mut bad = pki.clone();
            bad[i] = v.into();
            assert!(check(&bad).is_err(), "{i} {v}");
        }
        assert!(check(&pki[..6]).is_err(), "ofullständig gateway");
        assert!(check(&pki[..4]).is_err(), "ingen gateway");
        let mut bad = pki.clone();
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        deny("openssl genpkey -algorithm EC -out /etc/nyckel");
        deny("openssl x509 -in /etc/ssl/private/x.key -noout -text");
    }

    #[test]
    fn proxy_script_args_are_locked_down() {
        let t = proxy_lab();
        let n = t.nodes.iter().find(|n| n.name == "proxy1").unwrap();
        let setup = crate::proxy::setup_argv(n, 0);
        let start = crate::proxy::start_argv(n, 0);
        let stop = crate::services::stop_argv_for(&n.name, &n.ns.services[0], 0);
        assert!(check_with(&setup, &fake()).is_ok());
        assert!(check_with(&start, &fake()).is_ok());
        assert!(check_with(&stop, &fake()).is_ok());
        // Fel katalog, fel skriptnamn och en annan användare nekas.
        let mut bad = setup.clone();
        bad[4] = "/tmp/s0".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[5] = "root".into();
        assert!(check(&bad).is_err());
        // Bara de två filerna får skrivas, med base64-kodat innehåll.
        let mut bad = setup.clone();
        bad[6] = "squid.conf".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad[7] = "#!/bin/sh".into();
        assert!(check(&bad).is_err());
        let mut bad = setup.clone();
        bad.push("blocked.txt".into());
        assert!(check(&bad).is_err());
        // Startskriptet tar bara en katalog och ett av programmen.
        let mut bad = start.clone();
        bad[4] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[5] = "nginx".into();
        assert!(check(&bad).is_err());
        let mut bad = start.clone();
        bad[3] = "annat".into();
        assert!(check(&bad).is_err());
        // Stoppskriptet tar bara en pid-fil i tjänstekatalogen.
        let mut bad = stop.clone();
        bad[4] = "/etc/x.pid".into();
        assert!(check(&bad).is_err());
        // Skriptets text får inte ändras.
        let mut bad = setup;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        let mut bad = start;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
    }

    #[test]
    fn https_commands_are_allowed_and_locked_down() {
        let mut t = service_lab();
        for n in &mut t.nodes {
            for s in &mut n.ns.services {
                s.https = true;
            }
        }
        assert!(crate::webcert::used(&t));
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [plan::build_plan(&t, &opts), plan::teardown_plan(&t)] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
        }
        all_ok("https", &cmds);
        let find = |name: &str| {
            cmds.iter()
                .find(|c| c.get(3).map(String::as_str) == Some(name))
                .unwrap_or_else(|| panic!("{name} saknas i planen"))
                .clone()
        };
        let pki = find(crate::webcert::PKI_NAME);
        for (i, value) in [(4, "1"), (4, "x"), (5, "/etc"), (6, "annat"), (7, "DNS:a b")] {
            let mut bad = pki.clone();
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        }
        let mut bad = pki.clone();
        bad.truncate(bad.len() - 1);
        assert!(check(&bad).is_err());
        let trust = find(crate::webcert::TRUST_NAME);
        for value in ["..", ".", "a/b", "a b"] {
            let mut bad = trust.clone();
            bad[4] = value.into();
            assert!(check(&bad).is_err(), "{value}");
        }
        let mut bad = trust;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        all_ok(
            "tillit bort",
            &[v("rm -rf /etc/netns/pc1/ssl"), v("rm -rf /run/natlabb/ca")],
        );
        deny("rm -rf /etc/netns/pc1");
        deny("rm -rf /etc/ssl");
        deny("rm -rf /etc/netns/../ssl");
        deny("rm -rf /etc/netns/pc1/ssl/certs");
    }

    #[test]
    fn network_boot_commands_are_allowed_and_locked_down() {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        t.node_mut(r).unwrap().name = "r1".into();
        let l = t.add_link(r, vm);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        let iface = t.link_mut(l).unwrap().a.iface.name.clone();
        t.node_mut(r).unwrap().ns.dhcp_servers = vec![crate::model::DhcpServer {
            iface,
            pool_start: "10.0.0.10".into(),
            pool_end: "10.0.0.20".into(),
            pxe: Some(crate::model::PxeBoot {
                kernel: "/boot/vmlinuz-6.8".into(),
                initrd: "/boot/initrd.img-6.8".into(),
                cmdline: String::new(),
            }),
            ..Default::default()
        }];
        let opts = PlanOptions::default();
        let mut cmds: Vec<Vec<String>> = Vec::new();
        for p in [plan::build_plan(&t, &opts), plan::teardown_plan(&t)] {
            cmds.extend(p.cmds().map(|c| c.argv.clone()));
        }
        all_ok("nätstart", &cmds);
        let setup = cmds
            .iter()
            .find(|c| c.get(3).map(String::as_str) == Some(crate::pxe::SCRIPT_NAME))
            .expect("nätstartsskriptet saknas")
            .clone();
        for (i, value) in [
            (4, "/etc"),
            (4, "/run/natlabb/dhcp/tftp/../n0"),
            (5, "inte base64"),
            (7, "/etc/shadow"),
            (8, "/home/x/.ssh/id_rsa"),
        ] {
            let mut bad = setup.clone();
            bad[i] = value.into();
            assert!(check(&bad).is_err(), "{i} {value}");
        }
        let mut bad = setup;
        bad[2].push_str("\n rm -rf /");
        assert!(check(&bad).is_err());
        deny("ip netns exec r1 dnsmasq --tftp-root=/,eth0");
        deny("ip netns exec r1 dnsmasq --tftp-root=/run/natlabb/dhcp/tftp/r1/n0");
        deny("ip netns exec r1 dnsmasq --dhcp-boot=tag:n0,/etc/passwd");
        deny("rm -rf /run/natlabb/dhcp/tftp/..");
    }

    #[test]
    fn labbtesternas_udp_prov_bara_i_en_namnrymd_och_i_sin_form() {
        let exe = crate::rstpd::exe();
        let prov = |args: &str| {
            let mut v = vec![exe.clone(), "udp-prov".to_string()];
            v.extend(args.split(' ').map(String::from));
            v
        };
        let good = "10.0.0.1 53 dns 0123abcd";
        assert_eq!(check_with(&in_ns("pc1", prov(good)), &fake()), Ok(()));
        // Aldrig i datorns egen namnrymd.
        assert!(check_with(&prov(good), &fake()).is_err());
        for bad in [
            "10.0.0.1 53 dns",
            "10.0.0.1 1-1024 data 0123abcd",
            "10.0.0.0/24 53 data 0123abcd",
            "255.255.255.255 67 data 0123abcd",
            "10.0.0.1 53 data ;reboot;",
            "10.0.0.1 53 data 0123abcd --fil",
        ] {
            assert!(check_with(&in_ns("pc1", prov(bad)), &fake()).is_err(), "{bad}");
        }
    }

    #[test]
    fn gastportalen_planen_och_argument() {
        let t = (crate::templates::all()
            .iter()
            .find(|t| t.id == "gastnat")
            .unwrap()
            .build)();
        let opts = plan::PlanOptions::default();
        let mut new = t.clone();
        let r = new.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
        r.ns.portals[0].title = "Ny".into();
        let mut off = t.clone();
        off.nodes
            .iter_mut()
            .find(|n| n.name == "r1")
            .unwrap()
            .ns
            .portals
            .clear();
        let plan = crate::plan::build_plan(&t, &opts);
        let down = crate::plan::teardown_plan(&t);
        let diffs = [
            crate::plan::diff_plan(&t, &new, &opts),
            crate::plan::diff_plan(&t, &off, &opts),
        ];
        let cmds = || {
            plan.cmds()
                .chain(down.cmds())
                .chain(diffs.iter().flat_map(|d| d.cmds()))
        };
        for c in cmds() {
            check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            if let Some(u) = &c.undo {
                check(u).unwrap_or_else(|e| panic!("ångra {u:?}: {e}"));
            }
        }
        let names = [crate::gastportal::SETUP_NAME, crate::gastportal::START_NAME];
        let mut scripts = 0;
        for c in cmds() {
            let Some(at) = c.argv.iter().position(|a| names.contains(&a.as_str())) else {
                continue;
            };
            scripts += 1;
            for bad in ["/etc", "/run/natlabb/svc/r1/portal/../../../etc", "a b; reboot"] {
                let mut argv = c.argv.clone();
                argv[at + 1] = bad.into();
                assert!(check(&argv).is_err(), "{argv:?}");
            }
            let mut argv = c.argv.clone();
            argv.push("extra".into());
            assert!(check(&argv).is_err(), "{argv:?}");
        }
        assert!(scripts >= 2, "{scripts}");
        let exe = crate::rstpd::exe();
        let dir = crate::gastportal::dir("r1");
        ok(&format!("ip netns exec r1 {exe} gastportal visa {dir}"));
        ok(&format!(
            "ip netns exec r1 {exe} gastportal koppla {dir} eth2 192.168.20.5"
        ));
        deny(&format!("{exe} gastportal server {dir}"));
        deny(&format!("ip netns exec r1 {exe} gastportal server /etc"));
        deny(&format!(
            "ip netns exec r1 {exe} gastportal koppla {dir} -x 192.168.20.5"
        ));
        deny(&format!(
            "ip netns exec r1 {exe} gastportal koppla {dir} eth2 'a;reboot'"
        ));
        deny(&format!("ip netns exec r1 {exe} gastportal lista /etc/shadow"));
    }

    #[test]
    fn matvarden_planen_och_argument() {
        let t = (crate::templates::all()
            .iter()
            .find(|t| t.id == "matvarden")
            .unwrap()
            .build)();
        let plan = crate::plan::build_plan(&t, &plan::PlanOptions::default());
        let down = crate::plan::teardown_plan(&t);
        let mut new = t.clone();
        new.nodes.iter_mut().find(|n| n.name == "dator2").unwrap().metrics = None;
        let diff = crate::plan::diff_plan(&t, &new, &plan::PlanOptions::default());
        for c in plan.cmds().chain(down.cmds()).chain(diff.cmds()) {
            check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
            if let Some(u) = &c.undo {
                check(u).unwrap_or_else(|e| panic!("ångra {u:?}: {e}"));
            }
        }
        // Skripten tar bara nätlabbets egna kataloger och kodade innehåll.
        let mut scripts = 0;
        let names = [
            crate::matvarden::SETUP_NAME,
            crate::matvarden::FILES_NAME,
            crate::matvarden::START_NAME,
            crate::matvarden::EXPORTER_SETUP_NAME,
        ];
        for c in plan.cmds().chain(diff.cmds()) {
            let Some(at) = c.argv.iter().position(|a| names.contains(&a.as_str())) else {
                continue;
            };
            scripts += 1;
            for bad in ["/etc", "/run/natlabb/svc/../../etc", "a b; reboot"] {
                let mut argv = c.argv.clone();
                argv[at + 1] = bad.into();
                assert!(check(&argv).is_err(), "{argv:?}");
            }
            let mut argv = c.argv.clone();
            argv.push("extra".into());
            assert!(check(&argv).is_err(), "{argv:?}");
        }
        assert!(scripts >= 4, "{scripts}");
        // Programmen: bara i en namnrymd respektive bara utanför.
        let exe = crate::rstpd::exe();
        let dir = crate::matvarden::exporter_dir("r1");
        ok(&format!("ip netns exec r1 {exe} matvarden {dir}"));
        deny(&format!("{exe} matvarden {dir}"));
        deny(&format!("ip netns exec r1 {exe} matvarden /etc"));
        ok(&format!(
            "ip netns exec p {exe} matvarden-api 9090 /api/v1/alerts"
        ));
        deny(&format!(
            "ip netns exec p {exe} matvarden-api 9090 /api/v1/admin/tsdb/snapshot"
        ));
        deny(&format!("{exe} matvarden-api 9090 /api/v1/alerts"));
        ok(&format!("{exe} grafana-vidare grafana 10.1.0.6"));
        deny(&format!("{exe} grafana-vidare grafana 0.0.0.0"));
        deny(&format!("{exe} grafana-vidare 'a;b' 10.1.0.6"));
        deny(&format!("ip netns exec r1 {exe} grafana-vidare grafana 10.1.0.6"));
        deny(&format!("{exe} grafana-forbered /etc http://10.1.0.5:9090"));
        // Containern startas bara på det sätt planen gör.
        for engine in [crate::model::Engine::Docker, crate::model::Engine::Podman] {
            let mut node = t.nodes.iter().find(|n| n.container.grafana).unwrap().clone();
            node.container.engine = engine;
            let run = crate::matvarden::grafana::run_for(&node, Some("natlabb"));
            check(&run).unwrap_or_else(|e| panic!("{run:?}: {e}"));
            for extra in ["--privileged", "-v=/:/host"] {
                let mut bad = run.clone();
                bad.insert(bad.len() - 1, extra.into());
                assert!(check(&bad).is_err(), "{bad:?}");
            }
        }
    }
}
