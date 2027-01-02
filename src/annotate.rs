//! Fyller i vad varje kommando i en plan gör: vilken resurs det rör
//! (`Cmd::res`), om den skapas, ändras eller tas bort (`Cmd::effect`) och
//! kommandot som ångrar det (`Cmd::undo`). Märker också det som skapas i
//! datorns egen namnrymd så att nedrivningen bara rör Nätlabbs egna saker.
//!
//! Allt härleds ur kommandots argv, så byggarna i `plan` behöver inte känna
//! till det. Regler:
//!
//! - Det som skapas i en namnrymd som samma plan skapar får ingen egen
//!   ångra-rad: att ta bort namnrymden tar bort det (en veth-ände i en sådan
//!   namnrymd tar med sig sin motsats i datorns namnrymd).
//! - Det som läggs på något som fanns innan (en ny veth-ände i en gammal
//!   namnrymd vid en diff, en adress på ett befintligt kort) får ett ångra-kommando.
//! - `sysctl` och `ethtool` får aldrig något: det gamla värdet är okänt.
//!   De flaggas som risk i förhandsgranskningen när de rör datorns namnrymd.
//!
//! # Märken
//!
//! Med `PlanOptions::mark` sätts efter varje skapad länk eller brygga i datorns
//! namnrymd `ip link set dev X alias natlabb[:labb]`, Open vSwitch-bryggor och
//! -portar får `external_ids:natlabb=...` och varje ny namnrymd får märket på
//! sin `lo`. `--may-exist` tas bort från `add-br` så att en främmande brygga
//! med samma namn ger fel i stället för att tas över.

use std::collections::HashSet;

use crate::container;
use crate::dhcp;
use crate::model::{Engine, NodeKind, Topology};
use crate::plan::{Cmd, Effect, Plan, ResKind, Resource};

/// Märket som Nätlabb sätter (`ip link set dev X alias natlabb`).
pub const MARK: &str = "natlabb";

/// Är `alias` (ifalias från `ip -j link`) ett märke från Nätlabb?
pub fn is_marked(alias: &str) -> bool {
    alias == MARK || alias.starts_with("natlabb:")
}

/// Värdet i `external_ids:natlabb=VÄRDE` för märket `mark`.
pub fn ovs_value(mark: &str) -> String {
    match mark.split_once(':') {
        Some((_, lab)) if !lab.is_empty() => lab.to_string(),
        _ => "1".to_string(),
    }
}

/// Fyller i `res`, `effect` och `undo` för alla kommandon i `plan` (även
/// `restore`) och lägger till märkeskommandon om `mark` är satt.
pub fn annotate(plan: &mut Plan, topos: &[&Topology], mark: Option<&str>) {
    let bridges: HashSet<String> = topos
        .iter()
        .flat_map(|t| t.nodes.iter())
        .filter_map(|n| match n.kind {
            NodeKind::Switch => Some(n.name.clone()),
            NodeKind::Host => Some(n.ns.bridge_name().to_string()),
            _ => None,
        })
        .collect();
    for steps in [&mut plan.steps, &mut plan.restore] {
        let mut st = St {
            ns: HashSet::new(),
            links: HashSet::new(),
            bridges: bridges.clone(),
        };
        for step in steps.iter_mut() {
            let old = std::mem::take(&mut step.cmds);
            for mut c in old {
                let info = classify(&mut c, &mut st, mark);
                c.res = info.res;
                c.also = info.also;
                c.effect = info.effect;
                c.undo = info.undo;
                let res = c.res.clone();
                let ign = c.ignore_error;
                step.cmds.push(c);
                let Some(mark) = mark else { continue };
                let mut push = |argv: Vec<String>, res: Option<Resource>| {
                    let mut m = Cmd::new(argv);
                    m.res = res;
                    m.ignore_error = ign;
                    step.cmds.push(m);
                };
                if let Some(ns) = info.mark_ns {
                    push(
                        in_ns(Some(&ns), &["ip", "link", "set", "dev", "lo", "alias", mark]),
                        Some(Resource::new(ResKind::Namespace, &ns, None)),
                    );
                }
                for (name, kind) in info.mark_links {
                    push(
                        s(&["ip", "link", "set", "dev", &name, "alias", mark]),
                        Some(Resource::new(kind, &name, None)),
                    );
                }
                if let Some(b) = info.mark_ovs {
                    push(
                        s(&[
                            "ovs-vsctl",
                            "set",
                            "bridge",
                            &b,
                            &format!("external_ids:natlabb={}", ovs_value(mark)),
                        ]),
                        res.filter(|r| r.kind == ResKind::OvsBridge),
                    );
                }
            }
        }
    }
}

struct St {
    /// Namnrymder som planen har skapat hittills.
    ns: HashSet<String>,
    /// Gränssnitt (namnrymd, namn) som planen har skapat hittills.
    links: HashSet<(Option<String>, String)>,
    /// Namn på Linuxbryggor i topologin (för att skilja bryggor från andra länkar vid borttagning).
    bridges: HashSet<String>,
}

impl St {
    /// Går `name` i `ns` bort av sig själv när planen ångras?
    fn covered(&self, ns: Option<&str>, name: &str) -> bool {
        ns.is_some_and(|n| self.ns.contains(n))
            || self.links.contains(&(ns.map(String::from), name.to_string()))
    }
}

#[derive(Default)]
struct Info {
    res: Option<Resource>,
    effect: Effect,
    undo: Option<Vec<String>>,
    also: Vec<Resource>,
    mark_ns: Option<String>,
    mark_links: Vec<(String, ResKind)>,
    mark_ovs: Option<String>,
}

fn s(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| x.to_string()).collect()
}

fn in_ns(ns: Option<&str>, a: &[&str]) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(ns) = ns {
        v.extend(s(&["ip", "netns", "exec", ns]));
    }
    v.extend(s(a));
    v
}

/// `ip netns exec NS KOMMANDO...` delas upp i (NS, KOMMANDO...).
fn split_ns(argv: &[String]) -> (Option<&str>, &[String]) {
    if argv.len() > 4 && argv[0] == "ip" && argv[1] == "netns" && argv[2] == "exec" {
        (Some(argv[3].as_str()), &argv[4..])
    } else {
        (None, argv)
    }
}

/// Pid-filen ett DHCP-kommando skriver, om någon.
fn pidfile(a: &[&str]) -> Option<String> {
    if let Some(p) = crate::services::pid_in_argv(a) {
        return Some(p);
    }
    let tokens: Vec<&str> = a
        .iter()
        .flat_map(|x| x.split_whitespace().collect::<Vec<_>>())
        .collect();
    for t in tokens {
        if let Some(p) = t.strip_prefix("--pid-file=") {
            return Some(p.to_string());
        }
        if (t.starts_with(dhcp::RUN_DIR) || t.starts_with(crate::dhclient::PREFIX)) && t.ends_with(".pid") {
            return Some(t.to_string());
        }
    }
    None
}

/// Namnet på processen bakom en pid-fil. Tjänsternas filer heter alla
/// `service.pid`, så där får enheten och tjänstens nummer (`web1/s0`) vara med.
fn base(p: &str) -> String {
    let mut parts = p.rsplit('/');
    let file = parts.next().unwrap_or(p);
    match (file, parts.next(), parts.next()) {
        ("service.pid", Some(service), Some(node)) => format!("{node}/{service}"),
        _ => file.to_string(),
    }
}

fn classify(c: &mut Cmd, st: &mut St, mark: Option<&str>) -> Info {
    let argv = c.argv.clone();
    let (ns, inner) = split_ns(&argv);
    let a: Vec<&str> = inner.iter().map(String::as_str).collect();
    let in_created = ns.is_some_and(|n| st.ns.contains(n));
    let mut i = Info::default();
    let res = |kind, name: &str| Some(Resource::new(kind, name, ns));
    match a.as_slice() {
        ["ip", "netns", "add", x] => {
            i.res = Some(Resource::new(ResKind::Namespace, x, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["ip", "netns", "del", x]));
            st.ns.insert(x.to_string());
            if mark.is_some() {
                i.mark_ns = Some(x.to_string());
            }
        }
        // En containers namnrymd kopplas in, inte skapas. Den lever kvar när den
        // kopplas ur och tar inte med sig sina veth-ändar, så den räknas inte
        // som en namnrymd planen själv skapat (`st.ns`): det som läggs i den
        // får egna ångra-kommandon.
        ["sh", "-c", _, container::ATTACH_NAME, _, x, _] => {
            i.res = Some(Resource::new(ResKind::Namespace, x, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["ip", "netns", "del", x]));
            if mark.is_some() {
                i.mark_ns = Some(x.to_string());
            }
        }
        ["sh", "-c", _, container::RM_NAME, _, x] => {
            i.res = Some(Resource::new(ResKind::Container, x, None));
            i.effect = Effect::Delete;
        }
        [engine, "run", rest @ ..] if Engine::from_program(engine).is_some() => {
            if let Some(name) = rest
                .iter()
                .position(|x| *x == "--name")
                .and_then(|p| rest.get(p + 1))
            {
                i.res = Some(Resource::new(ResKind::Container, name, None));
                i.effect = Effect::Create;
                if let Some(e) = Engine::from_program(engine) {
                    i.undo = Some(container::rm_argv(e, name));
                }
            }
        }
        ["ip", "netns", "del", x] => {
            i.res = Some(Resource::new(ResKind::Namespace, x, None));
            i.effect = Effect::Delete;
            st.ns.remove(*x);
            st.links.retain(|(n, _)| n.as_deref() != Some(*x));
        }
        ["ip", "link", "add", rest @ ..] => link_add(&mut i, st, ns, rest, mark.is_some()),
        ["ip", "tuntap", "add", "dev", n, ..] => {
            let covered = in_created;
            i.res = res(ResKind::Tap, n);
            i.effect = Effect::Create;
            if !covered {
                i.undo = Some(in_ns(ns, &["ip", "tuntap", "del", "dev", n, "mode", "tap"]));
            }
            st.links.insert((ns.map(String::from), n.to_string()));
            if ns.is_none() && mark.is_some() {
                i.mark_links.push((n.to_string(), ResKind::Tap));
            }
        }
        ["ip", "tuntap", "del", "dev", n, ..] => {
            i.res = res(ResKind::Tap, n);
            i.effect = Effect::Delete;
        }
        ["ip", "link", "del", "dev", n, ..] | ["ip", "link", "del", n, ..] => {
            let kind = if st.bridges.contains(*n) {
                ResKind::Bridge
            } else {
                ResKind::Link
            };
            i.res = res(kind, n);
            i.effect = Effect::Delete;
            st.links.remove(&(ns.map(String::from), n.to_string()));
        }
        ["ip", "link", "set", rest @ ..] => link_set(&mut i, st, ns, rest),
        [
            "ip",
            "addr",
            verb @ ("add" | "del" | "replace"),
            addr,
            "dev",
            n,
            ..,
        ] => {
            let name = format!("{addr} på {n}");
            i.res = res(ResKind::Address, &name);
            match *verb {
                "add" => {
                    i.effect = Effect::Create;
                    if !in_created && !st.covered(ns, n) {
                        i.undo = Some(in_ns(ns, &["ip", "addr", "del", addr, "dev", n]));
                    }
                }
                "del" => i.effect = Effect::Delete,
                _ => i.effect = Effect::Change,
            }
        }
        [
            "ip",
            "route",
            verb @ ("add" | "replace" | "del" | "delete"),
            rest @ ..,
        ] if !rest.is_empty() => {
            // `proto static` är bara en etikett och hör inte till rutten.
            let mut r: Vec<&str> = Vec::new();
            let mut k = 0;
            while k < rest.len() {
                if rest[k] == "proto" {
                    k += 2;
                    continue;
                }
                r.push(rest[k]);
                k += 1;
            }
            i.res = res(ResKind::Route, &r.join(" "));
            match *verb {
                "add" => {
                    i.effect = Effect::Create;
                    if !in_created {
                        let mut u = vec!["ip", "route", "del"];
                        u.extend(&r);
                        i.undo = Some(in_ns(ns, &u));
                    }
                }
                "replace" => i.effect = Effect::Change,
                _ => i.effect = Effect::Delete,
            }
        }
        ["ip", "rule", "add", rest @ ..] | ["ip", "-6", "rule", "add", rest @ ..] => {
            let six = argv.get(1).is_some_and(|a| *a == "-6");
            i.res = res(ResKind::Route, &format!("regel {}", rest.join(" ")));
            i.effect = Effect::Create;
            if !in_created {
                let mut u = if six {
                    vec!["ip", "-6", "rule", "del"]
                } else {
                    vec!["ip", "rule", "del"]
                };
                u.extend(rest);
                i.undo = Some(in_ns(ns, &u));
            }
        }
        ["sysctl", "-w", first, ..] => {
            let key = first.split('=').next().unwrap_or(first);
            i.res = res(ResKind::Sysctl, key);
        }
        ["ethtool", "-K", n, ..] => i.res = res(ResKind::Link, n),
        ["tc", "qdisc", _, "dev", n, ..] => {
            i.res = res(ResKind::Link, n);
            i.effect = Effect::Change;
        }
        [
            "tc",
            "filter",
            action @ ("add" | "del"),
            "dev",
            n,
            dir,
            "pref",
            pref,
            ..,
        ] => {
            i.res = res(ResKind::Link, n);
            if *action == "add" {
                i.effect = Effect::Create;
                i.undo = Some(in_ns(ns, &["tc", "filter", "del", "dev", n, dir, "pref", pref]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["nft", script, ..] => {
            i.res = res(ResKind::Nft, "regelverk");
            i.effect = if script.starts_with("delete table ") {
                Effect::Delete
            } else {
                Effect::Create
            };
            // Brandväggens tabell går att ta bort för sig, så att en
            // återställning kan städa den utan att röra nodens andra tabeller.
            for family in ["ip", "ip6"] {
                if script.starts_with(&format!("add table {family} {}", crate::firewall::TABLE)) {
                    let undo = format!("delete table {family} {}", crate::firewall::TABLE);
                    i.undo = Some(in_ns(ns, &["nft", undo.as_str()]));
                }
            }
            // Port security-tabellen ligger i värdens namnrymd och går att ta
            // bort för sig när en uppbyggnad misslyckas.
            if let Some((family, rest)) = ["bridge", "netdev"]
                .iter()
                .find_map(|f| Some((f, script.strip_prefix(&format!("add table {f} "))?)))
                && let Some(name) = rest.lines().next().map(str::trim)
                && let Some(digits) = name
                    .strip_prefix(crate::portsecurity::TABLE_PREFIX)
                    .or_else(|| name.strip_prefix(crate::dot1x::TABLE_PREFIX))
                    .or_else(|| name.strip_prefix(crate::rstpd::TABLE_PREFIX))
                    .or_else(|| name.strip_prefix(crate::mlag::TABLE_PREFIX))
                    .or_else(|| name.strip_prefix(crate::span::PREFIX))
                    .or_else(|| name.strip_prefix(crate::snoop::TABLE_PREFIX))
                && !digits.is_empty()
                && digits.chars().all(|c| c.is_ascii_digit())
            {
                i.undo = Some(s(&["nft", &format!("delete table {family} {name}")]));
            }
        }
        ["wireguard-go", n] => {
            i.res = res(ResKind::Link, n);
            i.effect = Effect::Create;
            i.undo = Some(in_ns(ns, &["ip", "link", "del", n]));
            st.links.insert((ns.map(String::from), n.to_string()));
            if ns.is_none() && mark.is_some() {
                i.mark_links.push((n.to_string(), ResKind::Link));
            }
        }
        // `wg-quick up` skapar VPN-gatewayns gränssnitt (`wg0`) och
        // `wg-quick down` tar bort det. Namnet står i konfigurationsfilens namn.
        ["wg-quick", verb @ ("up" | "down"), path, ..] => {
            let name = path.rsplit('/').next().unwrap_or(path).trim_end_matches(".conf");
            i.res = res(ResKind::Link, name);
            if *verb == "up" {
                i.effect = Effect::Create;
                if !st.covered(ns, name) {
                    i.undo = Some(in_ns(ns, &["wg-quick", "down", path]));
                }
                st.links.insert((ns.map(String::from), name.to_string()));
                if ns.is_none() && mark.is_some() {
                    i.mark_links.push((name.to_string(), ResKind::Link));
                }
            } else {
                i.effect = Effect::Delete;
                st.links.remove(&(ns.map(String::from), name.to_string()));
            }
        }
        ["wg", "set", n, ..] => i.res = res(ResKind::Link, n),
        ["dnsmasq" | "dhclient" | "udhcpc", ..] => process(&mut i, ns, &a),
        ["sh", "-c", script, name, dir, ..]
            if (*script == crate::pd::server_script() && *name == crate::pd::SERVER_NAME)
                || (*name == crate::pd::CLIENT_NAME && *script == crate::pd::client_script()) =>
        {
            i.res = Some(Resource::new(ResKind::Process, dir, ns));
            i.effect = Effect::Create;
            let files: &[&str] = if *name == crate::pd::SERVER_NAME {
                &["routes.pid", "kea.pid"]
            } else {
                &["helper.pid"]
            };
            let mut undo: Vec<String> = ["sh", "-c", crate::pd::stop_script(), crate::pd::STOP_NAME, dir]
                .map(String::from)
                .to_vec();
            undo.extend(files.iter().map(|f| format!("{dir}/{f}")));
            i.undo = Some(undo);
        }
        ["sh", "-c", _, crate::dhclient::APPLY_NAME, fam, iface, _, pid] => {
            // Hjälpslingan stoppas, tillsammans med klienten, utanför namnrymden.
            i.res = Some(Resource::new(ResKind::Process, &base(pid), ns));
            i.effect = Effect::Create;
            let node = ns.unwrap_or_default();
            i.undo = Some(crate::dhclient::stop_argv(node, iface, *fam == "6"));
        }
        [prog, ..] if crate::services::is_start(prog) => process(&mut i, ns, &a),
        ["sh", "-c", script, ..] if *script == crate::frr::setup_script() => {
            // Skriptet skriver nodens FRR-konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::frr::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::frr::start_script() => {
            // Startskriptet startar zebra och de andra demonerna.
            let dir = a.get(4).copied().unwrap_or(crate::frr::RUN_DIR);
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("FRR {}", base(dir)),
                None,
            ));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::frr::stop_script(),
                crate::frr::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, ..] if *script == crate::frr::stop_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::frr::RUN_DIR);
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("FRR {}", base(dir)),
                None,
            ));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, ..] if *script == crate::pppoe::setup_script() => {
            // Skriptet skriver nodens PPPoE-filer.
            let dir = a.get(4).copied().unwrap_or(crate::pppoe::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, _, dir, ..]
            if *script == crate::pppoe::server_script() || *script == crate::pppoe::client_script() =>
        {
            i.res = Some(Resource::new(ResKind::Process, &format!("pppoe {dir}"), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::pppoe::stop_script(),
                crate::pppoe::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, _, dir] if *script == crate::pppoe::stop_script() => {
            i.res = Some(Resource::new(ResKind::Process, &format!("pppoe {dir}"), None));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, _, dir, file, ..] if *script == crate::wifi::setup_script() => {
            i.res = Some(Resource::new(ResKind::File, &format!("{dir}/{file}"), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, _, dir, ..]
            if *script == crate::wifi::ap_script()
                || *script == crate::wifi::sta_script()
                || *script == crate::wifi_roam::start_script() =>
        {
            i.res = Some(Resource::new(ResKind::Process, &format!("wifi {dir}"), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::wifi::stop_script(),
                crate::wifi::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, _, dir] if *script == crate::wifi::stop_script() => {
            i.res = Some(Resource::new(ResKind::Process, &format!("wifi {dir}"), None));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, _, dir, file, _] if *script == crate::macsec::setup_script() => {
            i.res = Some(Resource::new(ResKind::File, &format!("{dir}/{file}"), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, _, dir, ..]
            if *script == crate::macsec::start_script() || *script == crate::macsec::wait_script() =>
        {
            i.res = Some(Resource::new(ResKind::Process, &format!("macsec {dir}"), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::macsec::stop_script(),
                crate::macsec::STOP_NAME,
                dir,
                "all",
            ]));
        }
        ["sh", "-c", script, _, dir, _] if *script == crate::macsec::stop_script() => {
            i.res = Some(Resource::new(ResKind::Process, &format!("macsec {dir}"), None));
            i.effect = Effect::Delete;
        }
        [exe, crate::wifi::COMMAND, action @ ("add" | "del"), phy] => {
            i.res = Some(Resource::new(ResKind::Process, &format!("radiokort {phy}"), None));
            if *action == "add" {
                i.effect = Effect::Create;
                i.undo = Some(in_ns(ns, &[exe, crate::wifi::COMMAND, "del", phy]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["sh", "-c", script, ..] if *script == crate::vrrp::setup_script() => {
            // Skriptet skriver nodens keepalived-konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::vrrp::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::vrrp::start_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::vrrp::RUN_DIR);
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("keepalived {}", base(dir)),
                None,
            ));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::vrrp::stop_script(),
                crate::vrrp::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, ..] if *script == crate::vrrp::stop_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::vrrp::RUN_DIR);
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("keepalived {}", base(dir)),
                None,
            ));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, _, dir, _] if *script == crate::eigrp::setup_script() => {
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        [
            exe,
            crate::eigrp::COMMAND,
            action @ ("start" | "stop" | "crash"),
            dir,
        ] => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("eigrp {}", base(dir)),
                None,
            ));
            if *action == "start" {
                i.effect = Effect::Create;
                // I nodens namnrymd: `stop` tar bort rutterna där den körs.
                i.undo = Some(in_ns(ns, &[exe, crate::eigrp::COMMAND, "stop", dir]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["sh", "-c", script, _, dir, _] if *script == crate::hsrp::setup_script() => {
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        [
            exe,
            crate::hsrp::COMMAND,
            action @ ("start" | "stop" | "crash"),
            dir,
        ] => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("hsrp {}", base(dir)),
                None,
            ));
            if *action == "start" {
                i.effect = Effect::Create;
                i.undo = Some(s(&[exe, crate::hsrp::COMMAND, "stop", dir]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        [_, crate::nac::COMMAND, "start", dir, ..] => {
            i.res = Some(Resource::new(ResKind::Process, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::dot1x::stop_script(),
                crate::dot1x::STOP_NAME,
                dir,
            ]));
        }
        [_, crate::rstpd::COMMAND, action @ ("start" | "stop"), id, ..] => {
            i.res = Some(Resource::new(ResKind::Process, &format!("rstpd {id}"), None));
            if *action == "start" {
                i.effect = Effect::Create;
                if let Ok(id) = id.parse() {
                    i.undo = Some(crate::rstpd::stop_argv(id));
                }
            } else {
                i.effect = Effect::Delete;
            }
        }
        [
            _,
            crate::flode::COLLECTOR_COMMAND
            | crate::flode::EXPORT_COMMAND
            | crate::flode::RELAY_COMMAND
            | crate::siem::COLLECTOR_COMMAND
            | crate::siem::SOURCE_COMMAND
            | crate::siem::SWITCH_COMMAND
            | crate::matvarden::EXPORTER_COMMAND
            | crate::aaa::service::COMMAND
            | crate::ssh::AAA_COMMAND
            | crate::waf::LOG_COMMAND,
            dir,
            ..,
        ] => {
            let pid = format!("{dir}/service.pid");
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), ns));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", &pid]));
        }
        [_, crate::ssh::RELAY_COMMAND, dir, ..] => {
            let pid = format!("{dir}/service.pid");
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), ns));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", &pid]));
        }
        [_, crate::lldp::COMMAND, action @ ("start" | "stop"), id, ..] => {
            i.res = Some(Resource::new(ResKind::Process, &format!("lldpd {id}"), None));
            if *action == "start" {
                i.effect = Effect::Create;
                if let Ok(id) = id.parse() {
                    i.undo = Some(crate::lldp::stop_argv(id));
                }
            } else {
                i.effect = Effect::Delete;
            }
        }
        [_, crate::snoop::COMMAND, action @ ("start" | "stop"), id, ..] => {
            i.res = Some(Resource::new(ResKind::Process, &format!("snoopd {id}"), None));
            if *action == "start" {
                i.effect = Effect::Create;
                if let Ok(id) = id.parse() {
                    i.undo = Some(crate::snoop::stop_argv(id));
                }
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["sh", "-c", script, _, _, _, iface, _] if *script == crate::sdwan::wg_setup_script() => {
            i.res = Some(Resource::new(ResKind::Link, iface, ns));
            i.effect = Effect::Create;
            if !in_created {
                i.undo = Some(in_ns(ns, &["ip", "link", "del", "dev", iface]));
            }
        }
        ["sh", "-c", script, _, dir, ..] if *script == crate::sdwan::start_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("sdwan-agent {}", base(dir)),
                None,
            ));
            i.effect = Effect::Create;
            i.undo = Some(in_ns(
                ns,
                &[
                    "sh",
                    "-c",
                    crate::sdwan::down_script(),
                    crate::sdwan::DOWN_NAME,
                    dir,
                ],
            ));
        }
        ["sh", "-c", script, _, dir] if *script == crate::sdwan::down_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("sdwan-agent {}", base(dir)),
                None,
            ));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, ..] if *script == crate::portsecurity::guard_script() => {
            // Vakten skriver pid-filen och stängs av med stoppskriptet.
            let pid = a.get(7).copied().unwrap_or(crate::portsecurity::RUN_DIR);
            i.res = Some(Resource::new(ResKind::Process, &base(pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::portsecurity::stop_script(),
                crate::portsecurity::STOP_NAME,
                pid,
            ]));
        }
        ["sh", "-c", script, ..] if *script == crate::portsecurity::stop_script() => {
            // Stoppskriptet tar bort pid-filen och avslutar vakten.
            let pid = a.get(4).copied().unwrap_or(crate::portsecurity::RUN_DIR);
            i.res = Some(Resource::new(ResKind::Process, &base(pid), None));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, _, dir, ..] if *script == crate::bondwatch::watch_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("bondvakt {}", base(dir)),
                None,
            ));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::bondwatch::stop_script(),
                crate::bondwatch::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, _, dir] if *script == crate::bondwatch::stop_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("bondvakt {}", base(dir)),
                None,
            ));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, _, dir, ..] if *script == crate::mlag::watch_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("MLAG-vakt {}", base(dir)),
                None,
            ));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::mlag::stop_script(),
                crate::mlag::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, _, dir] if *script == crate::mlag::stop_script() => {
            i.res = Some(Resource::new(
                ResKind::Process,
                &format!("MLAG-vakt {}", base(dir)),
                None,
            ));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, ..] if *script == crate::services::setup_script() => {
            // Skriptet skriver tjänstens konfiguration och startsida.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::dns::setup_script() => {
            // Skriptet skriver DNS-serverns konfiguration och zonfiler.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::dns::search_script() => {
            // Filen tas bort tillsammans med resten av resolv.conf.
            let path = crate::dns::resolv_path(a.get(4).copied().unwrap_or(""));
            i.res = Some(Resource::new(ResKind::File, &path, None));
            i.effect = Effect::Create;
        }
        ["sh", "-c", script, ..] if *script == crate::dns::resolv_script() => {
            // Skriptet skriver nodens egen resolv.conf under /etc/netns.
            let node = a.get(4).copied().unwrap_or("");
            let path = crate::dns::resolv_path(node);
            i.res = Some(Resource::new(ResKind::File, &path, None));
            i.effect = Effect::Create;
            i.undo = Some(crate::dns::resolv_rm_argv(node));
        }
        ["sh", "-c", script, ..] if *script == crate::postgres::setup_script() => {
            // Skriptet skriver databasserverns filer och skapar dataklustern.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::postgres::start_script() => {
            // Startskriptet skriver pid-filen i tjänstekatalogen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::postgres::stop_script() => {
            // Stoppskriptet stoppar serverprocessen; pid-filen är sista argumentet.
            let name = a.get(4).map(|p| base(p)).unwrap_or_else(|| "service.pid".into());
            i.res = Some(Resource::new(ResKind::Process, &name, None));
            i.effect = Effect::Delete;
        }
        ["sh", "-c", script, ..] if *script == crate::proxy::setup_script() => {
            // Skriptet skriver proxyserverns filer.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::vpn::setup_script() => {
            // Skriptet skriver VPN-gatewayns konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::radius::setup_script() || *script == crate::dot1x::switch_setup_script() =>
        {
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::radius::start_script() => {
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        // hostapd och hostapd_cli stoppas tillsammans.
        ["sh", "-c", script, ..]
            if *script == crate::dot1x::hostapd_script() || *script == crate::dot1x::watch_script() =>
        {
            let dir = a.get(4).copied().unwrap_or(crate::dot1x::RUN_DIR);
            i.res = Some(Resource::new(ResKind::Process, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&[
                "sh",
                "-c",
                crate::dot1x::stop_script(),
                crate::dot1x::STOP_NAME,
                dir,
            ]));
        }
        ["sh", "-c", script, _, dir, iface] if *script == crate::dot1x::client_start_script() => {
            i.res = Some(Resource::new(ResKind::Process, dir, ns));
            i.effect = Effect::Create;
            i.undo = Some(in_ns(
                ns,
                &[
                    "sh",
                    "-c",
                    crate::dot1x::client_stop_script(),
                    crate::dot1x::CLIENT_STOP_NAME,
                    dir,
                    iface,
                ],
            ));
        }
        ["sh", "-c", script, ..] if *script == crate::fileserver::setup_script() => {
            // Skriptet skriver filserverns konfiguration och utdelningar.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, name, ..] if crate::fileserver::start_engine(script, name).is_some() => {
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::ad::setup_script() => {
            // Domänens databas ligger bland de sparade filerna och rörs inte.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::ad::start_script() || *script == crate::ad::member_start_script() =>
        {
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::ad::member_setup_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            let join = format!("{dir}/join");
            i.res = Some(Resource::new(ResKind::File, &join, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-f", join.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::ad::client_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::ad::CLIENT_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::ldap::setup_script() => {
            // Skriptet skriver katalogserverns filer.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::ldap::start_script() => {
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::mail::setup_script() => {
            // Skriptet skriver e-postserverns filer och kataloger.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::mail::start_script() => {
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, _, dir, ..] if *script == crate::pxe::script() => {
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(vec!["rm".into(), "-rf".into(), (*dir).to_string()]);
        }
        ["sh", "-c", script, ..] if *script == crate::dnssec::script() => {
            // Filerna ligger i tjänsternas kataloger, som tas bort av deras
            // egna ångra-kommandon.
            let dir = a.get(5).copied().unwrap_or(crate::services::BIND_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
        }
        ["sh", "-c", script, ..] if *script == crate::webcert::pki_script() => {
            // Certifikaten hamnar i tjänsternas kataloger, som tas bort av
            // deras egna ångra-kommandon. CA-mappen tas bort här.
            i.res = Some(Resource::new(ResKind::File, crate::webcert::CA_FILE, None));
            i.effect = Effect::Create;
            i.undo = Some(["rm", "-rf", crate::webcert::CA_DIR].map(String::from).to_vec());
        }
        ["sh", "-c", script, _, first, ..] if *script == crate::webcert::trust_script() => {
            // Ångra tar bort den första nodens egna `/etc/ssl`; resten tas
            // bort av nedrivningen.
            let path = crate::webcert::node_ssl_dir(first);
            i.res = Some(Resource::new(ResKind::File, &path, None));
            i.effect = Effect::Create;
            i.undo = Some(vec!["rm".into(), "-rf".into(), path]);
        }
        ["sh", "-c", script, ..] if *script == crate::ipsec_cert::pki_script() => {
            // Certifikaten hamnar i gatewayernas kataloger, som tas bort av
            // deras egna ångra-kommandon.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
        }
        ["sh", "-c", script, ..] if *script == crate::ipsec::setup_script() => {
            // Skriptet skriver IPsec-gatewayns konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::ipsec::start_script() => {
            // Startskriptet startar charon och skriver pid-filen i katalogen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::ntp::setup_script()
                || *script == crate::syslog::setup_script()
                || *script == crate::monitor::setup_script()
                || *script == crate::monitor::agent_setup_script()
                || *script == crate::zerotrust::setup_script()
                || *script == crate::waf::setup_script() =>
        {
            // Skriptet skriver chronyds eller rsyslogs konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::ntp::start_script()
                || *script == crate::syslog::start_script()
                || *script == crate::monitor::start_script()
                || *script == crate::monitor::agent_start_script()
                || *script == crate::zerotrust::start_script()
                || *script == crate::waf::start_script()
                || *script == crate::kryptdns::start_script() =>
        {
            // Startskriptet startar chronyd eller rsyslogd och skriver pid-filen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::zerotrust::protect_script() => {
            // Skyddet bakom en åtkomstgateway. Utan portar tas det bort.
            i.res = Some(Resource::new(ResKind::Nft, crate::zerotrust::TABLE, ns));
            if a.len() > 4 {
                i.effect = Effect::Create;
                i.undo = Some(in_ns(ns, &a[..4]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["sh", "-c", script, ..] if *script == crate::vpn::openvpn_setup_script() => {
            // Skriptet skriver VPN-gatewayns OpenVPN-nyckel och konfiguration.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::vpn::openvpn_start_script() => {
            // Startskriptet startar OpenVPN och skriver pid-filen i katalogen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::modbus::device::setup_script() => {
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::iot::broker::setup_script()
                || *script == crate::gastportal::setup_script() =>
        {
            // Skriptet skriver mäklarens konfiguration, användare och ACL.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..]
            if *script == crate::iot::broker::start_script()
                || *script == crate::iot::device::start_script()
                || *script == crate::modbus::device::start_script()
                || *script == crate::gastportal::start_script() =>
        {
            // Startskripten skriver pid-filen i katalogen. Regelmotorn hos
            // mäklaren slutar själv när mäklarens process är borta.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::proxy::start_script() => {
            // Startskriptet skriver pid-filen i tjänstekatalogen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, ..] if *script == crate::ids::setup_script() => {
            // Skriptet skriver IDS/IPS-tjänstens konfiguration och regler.
            let dir = a.get(4).copied().unwrap_or(crate::services::RUN_DIR);
            i.res = Some(Resource::new(ResKind::File, dir, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["rm", "-rf", dir]));
        }
        ["sh", "-c", script, ..] if *script == crate::ids::start_script() => {
            // Startskriptet skriver pid-filen i tjänstekatalogen.
            let pid = a
                .get(4)
                .map(|d| format!("{d}/service.pid"))
                .unwrap_or_else(|| format!("{}/service.pid", crate::services::RUN_DIR));
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        ["sh", "-c", script, name, action, queue, hook] if *script == crate::ids::queue_script() => {
            // Kö-skriptet lägger NFQUEUE-regeln i nodens egen tabell. Ångra
            // är samma skript med `down`, som tar bort tabellen.
            i.res = res(ResKind::Nft, crate::ids::TABLE);
            if *action == "up" {
                i.effect = Effect::Create;
                i.undo = Some(in_ns(ns, &["sh", "-c", script, name, "down", queue, hook]));
            } else {
                i.effect = Effect::Delete;
            }
        }
        ["sh", "-c", script, ..] if script.starts_with("mkdir -p ") => {
            i.res = Some(Resource::new(ResKind::File, dhcp::RUN_DIR, None));
            i.effect = Effect::Create;
        }
        ["sh", "-c", script, ..] if script.contains("dhcpcd") => process(&mut i, ns, &a),
        ["sh", "-c", script, ..] if *script == crate::services::stop_script() => {
            // Stoppskriptet stoppar tjänsten; pid-filen är sista argumentet.
            let name = a.get(4).map(|p| base(p)).unwrap_or_else(|| "service.pid".into());
            i.res = Some(Resource::new(ResKind::Process, &name, None));
            i.effect = Effect::Delete;
        }
        ["pkill", "-F", f] | ["pkill", "-9", "-F", f] => {
            i.res = Some(Resource::new(ResKind::Process, &base(f), None));
            i.effect = Effect::Delete;
        }
        ["rm", .., last] | ["rmdir", last] => {
            i.res = Some(Resource::new(ResKind::File, last, None));
            i.effect = Effect::Delete;
        }
        ["ovs-vsctl", ..] if crate::flode::parse_sflow(&inner[1..]).is_some() => {
            let br = crate::flode::parse_sflow(&inner[1..]).unwrap_or_default();
            i.res = Some(Resource::new(ResKind::Process, &format!("sflow {br}"), None));
            if a.contains(&"clear") {
                i.effect = Effect::Delete;
            } else {
                i.effect = Effect::Create;
                i.undo = Some(crate::flode::sflow_clear_argv(&br));
            }
        }
        ["ovs-vsctl", ..] if crate::span::parse_ovs(&inner[1..]).is_some() => {
            let (br, ports) = crate::span::parse_ovs(&inner[1..]).unwrap_or_default();
            i.res = Some(Resource::new(ResKind::OvsBridge, &br, None));
            i.effect = if ports.is_empty() {
                Effect::Delete
            } else {
                Effect::Create
            };
        }
        ["ovs-vsctl", rest @ ..] => ovs(&mut i, st, c, rest, mark),
        ["ovs-ofctl", rest @ ..] => ovs_ofctl(&mut i, rest),
        _ if crate::services::pid_in_argv(&a).is_some() => {
            // En tjänst som startas med ett eget skript: ett bygge som ångras
            // ska inte lämna processen kvar (den håller namnrymden vid liv).
            let pid = crate::services::pid_in_argv(&a).unwrap_or_default();
            i.res = Some(Resource::new(ResKind::Process, &base(&pid), None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["pkill", "-F", pid.as_str()]));
        }
        _ => {
            let reads = a.first() == Some(&"ip")
                && a.iter().any(|x| matches!(*x, "show" | "list" | "ls"))
                && !a.iter().any(|x| matches!(*x, "add" | "del" | "set" | "delete"));
            if reads || matches!(a.first(), Some(&"cat" | &"ping")) {
                i.effect = Effect::Read;
            }
        }
    }
    i
}

fn process(i: &mut Info, ns: Option<&str>, a: &[&str]) {
    let pid = pidfile(a);
    let name = pid.as_deref().map(base).unwrap_or_else(|| a[0].to_string());
    i.res = Some(Resource::new(ResKind::Process, &name, ns));
    i.effect = Effect::Create;
    if let Some(p) = pid {
        i.undo = Some(s(&["pkill", "-F", &p]));
    }
}

struct End<'a> {
    name: Option<&'a str>,
    ns: Option<&'a str>,
}

fn link_add(i: &mut Info, st: &mut St, ns: Option<&str>, rest: &[&str], mark: bool) {
    let mut ends = vec![End { name: None, ns }];
    let (mut typ, mut parent) = (None, None);
    let mut k = 0;
    while k < rest.len() {
        let next = rest.get(k + 1).copied();
        match (rest[k], next) {
            ("name", Some(v)) => {
                ends.last_mut().unwrap().name = Some(v);
                k += 1;
            }
            ("netns", Some(v)) if v.parse::<u32>().is_err() => {
                ends.last_mut().unwrap().ns = Some(v);
                k += 1;
            }
            ("type", Some(v)) => {
                typ = Some(v);
                k += 1;
            }
            ("link", Some(v)) => {
                parent = Some(v);
                k += 1;
            }
            ("peer", _) => ends.push(End { name: None, ns }),
            _ => {}
        }
        k += 1;
    }
    let Some(first) = ends[0].name else {
        return;
    };
    let kind = if typ == Some("bridge") {
        ResKind::Bridge
    } else {
        ResKind::Link
    };
    i.res = Some(Resource::new(kind, first, ends[0].ns));
    i.effect = Effect::Create;
    let covered = ends.iter().any(|e| e.ns.is_some_and(|n| st.ns.contains(n)))
        || parent.is_some_and(|p| st.covered(ns, p));
    if !covered {
        i.undo = Some(in_ns(ends[0].ns, &["ip", "link", "del", first]));
    }
    for e in &ends {
        let Some(n) = e.name else { continue };
        if e.name != Some(first) {
            i.also.push(Resource::new(ResKind::Link, n, e.ns));
        }
        st.links.insert((e.ns.map(String::from), n.to_string()));
        if e.ns.is_none() && mark {
            let k = if e.name == Some(first) {
                kind
            } else {
                ResKind::Link
            };
            i.mark_links.push((n.to_string(), k));
        }
    }
}

fn link_set(i: &mut Info, st: &mut St, ns: Option<&str>, rest: &[&str]) {
    let (name, tail) = match rest {
        ["dev", n, t @ ..] => (*n, t),
        [n, t @ ..] => (*n, t),
        _ => return,
    };
    let kind = if st.bridges.contains(name) {
        ResKind::Bridge
    } else {
        ResKind::Link
    };
    i.res = Some(Resource::new(kind, name, ns));
    i.effect = Effect::Change;
    let covered = st.covered(ns, name);
    match tail {
        // Flyttas tillbaka till datorns namnrymd (pid 1) när det ångras.
        ["netns", target, ..] if target.parse::<u32>().is_err() => {
            i.undo = Some(in_ns(Some(target), &["ip", "link", "set", name, "netns", "1"]));
            if st.links.remove(&(ns.map(String::from), name.to_string())) {
                st.links.insert((Some(target.to_string()), name.to_string()));
            }
        }
        ["master", _, ..] if !covered => {
            i.undo = Some(in_ns(ns, &["ip", "link", "set", name, "nomaster"]));
        }
        _ => {}
    }
}

fn ovs(i: &mut Info, st: &mut St, c: &mut Cmd, r: &[&str], mark: Option<&str>) {
    let Some(vi) = r.iter().position(|x| !x.starts_with("--")) else {
        return;
    };
    let args = &r[vi + 1..];
    match (r[vi], args) {
        ("add-br", [b, ..]) => {
            i.res = Some(Resource::new(ResKind::OvsBridge, b, None));
            i.effect = Effect::Create;
            i.undo = Some(s(&["ovs-vsctl", "--if-exists", "del-br", b]));
            st.links.insert((None, b.to_string()));
            if mark.is_some() {
                // En främmande brygga med samma namn ska ge fel, inte tas över.
                c.argv.retain(|a| a != "--may-exist");
                i.mark_ovs = Some(b.to_string());
            }
        }
        ("add-port", [br, p, ..]) => {
            i.res = Some(Resource::new(ResKind::OvsPort, p, None));
            i.effect = Effect::Create;
            if !st.covered(None, br) {
                i.undo = Some(s(&["ovs-vsctl", "--if-exists", "del-port", br, p]));
            }
            if let Some(m) = mark {
                c.argv.extend(s(&[
                    "--",
                    "set",
                    "port",
                    p,
                    &format!("external_ids:natlabb={}", ovs_value(m)),
                ]));
            }
        }
        ("add-bond", [br, p, ..]) => {
            i.res = Some(Resource::new(ResKind::OvsPort, p, None));
            i.effect = Effect::Create;
            if !st.covered(None, br) {
                i.undo = Some(s(&["ovs-vsctl", "--if-exists", "del-port", br, p]));
            }
            if let Some(m) = mark {
                c.argv.extend(s(&[
                    "--",
                    "set",
                    "port",
                    p,
                    &format!("external_ids:natlabb={}", ovs_value(m)),
                ]));
            }
        }
        ("del-br", [b]) => {
            i.res = Some(Resource::new(ResKind::OvsBridge, b, None));
            i.effect = Effect::Delete;
            st.links.remove(&(None, b.to_string()));
        }
        ("del-port", [.., p]) => {
            i.res = Some(Resource::new(ResKind::OvsPort, p, None));
            i.effect = Effect::Delete;
        }
        ("set", ["bridge", b, ..]) => {
            i.res = Some(Resource::new(ResKind::OvsBridge, b, None));
        }
        ("get" | "list" | "find" | "show" | "list-br" | "list-ports" | "br-exists", _) => {
            i.effect = Effect::Read;
        }
        _ => {}
    }
}

/// `ovs-ofctl` ändrar bara flöden, inte bryggan. Flödena hör till bryggans
/// resurs, så att förhandsgranskningen visar dem tillsammans med den.
fn ovs_ofctl(i: &mut Info, r: &[&str]) {
    match r {
        ["dump-flows", ..] | ["--names", "dump-flows", ..] => i.effect = Effect::Read,
        ["add-flow", br, ..] | ["del-flows", br, ..] => {
            i.res = Some(Resource::new(ResKind::OvsBridge, br, None));
            // 802.1X:s spärrflöde tas bort för sig när ett bygge misslyckas.
            if let ["add-flow", _, flow] = r
                && crate::dot1x::flow_ok(flow)
                && let Some((_, port)) = flow.split_once(",in_port=")
                && let Some(port) = port.strip_suffix(" actions=drop")
            {
                let filter = crate::dot1x::drop_flow_filter(port);
                i.undo = Some(s(&["ovs-ofctl", "del-flows", br, &filter]));
            }
            if let ["add-flow", _, flow] = r
                && crate::snoop::flow_ok(flow)
            {
                let filter = crate::snoop::clear_filter();
                i.undo = Some(s(&["ovs-ofctl", "del-flows", br, &filter]));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ett skript som lämnar en process i bakgrunden ska ha ett ångra-kommando,
    /// annars håller processen namnrymden vid liv när bygget misslyckas.
    #[test]
    fn startade_processer_gar_att_angra() {
        let mut bad = std::collections::BTreeSet::new();
        for tpl in crate::templates::all() {
            let plan = crate::plan::build_plan(&(tpl.build)(), &crate::plan::PlanOptions::default());
            for c in plan.steps.iter().flat_map(|s| &s.cmds) {
                let (_, inner) = split_ns(&c.argv);
                if let [sh, _, script, name, ..] = inner
                    && sh == "sh"
                    && script.contains("$!")
                    && c.undo.is_none()
                {
                    bad.insert(format!("{}: {name}", tpl.id));
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
