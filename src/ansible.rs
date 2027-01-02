//! Export till Ansible: en inventory och en playbook som ger riktiga
//! Linuxmaskiner samma adresser, VLAN, rutter, nftables-regler och tjänster
//! som enheterna i ritningen.
//!
//! Lösenord skrivs aldrig: de blir Ansible-variabler, och
//! `hemligheter.example.yml` listar dem utan värden. Fri text ur ritningen
//! (nft, webbsidor, konfiguration) märks `!unsafe` när den innehåller
//! Jinja-tecken, så att Ansible aldrig tolkar den som en mall.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::assistant::mask;
use crate::clab::cidr;
use crate::model::{Node, NodeKind, ServiceEngine, ServiceKind, Topology};
use crate::{dns, firewall, frr, nat, services, vrrp};

pub const INVENTORY: &str = "inventory.yml";
pub const PLAYBOOK: &str = "playbook.yml";
pub const SECRETS: &str = "hemligheter.example.yml";
/// Första raden i filerna; bara sådana filer skrivs över.
const MARK: &str = "# Skapad av Nätlabb";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bundle {
    pub inventory: String,
    pub playbook: String,
    pub secrets: String,
    /// Det som inte följde med.
    pub skipped: Vec<String>,
}

impl Bundle {
    pub fn files(&self) -> [(&'static str, &str); 3] {
        [
            (INVENTORY, &self.inventory),
            (PLAYBOOK, &self.playbook),
            (SECRETS, &self.secrets),
        ]
    }
}

/// Ett YAML-värde. Nycklarna behåller ordningen.
#[derive(Clone, Debug, PartialEq)]
enum Y {
    S(String),
    /// Text som Ansible inte får tolka som en mall.
    Unsafe(String),
    B(bool),
    L(Vec<Y>),
    M(Vec<(String, Y)>),
}

fn s(v: impl Into<String>) -> Y {
    Y::S(v.into())
}

fn map<const N: usize>(v: [(&str, Y); N]) -> Y {
    Y::M(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn quote(v: &str) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// Kan texten skrivas som ett block (`|`) utan att ändras?
fn block_ok(v: &str) -> bool {
    v.ends_with('\n')
        && !v.ends_with("\n\n")
        && !v.starts_with([' ', '\n'])
        && v.chars().all(|c| c == '\n' || !c.is_control())
}

fn scalar(v: &str, indent: usize, out: &mut String) {
    if !block_ok(v) {
        out.push_str(&quote(v));
        out.push('\n');
        return;
    }
    out.push_str("|\n");
    for l in v.lines() {
        if !l.is_empty() {
            out.push_str(&" ".repeat(indent));
            out.push_str(l);
        }
        out.push('\n');
    }
}

/// Skriver `v` efter `nyckel:` eller `-`.
fn value(v: &Y, indent: usize, out: &mut String) {
    match v {
        Y::S(t) => {
            out.push(' ');
            scalar(t, indent, out);
        }
        Y::Unsafe(t) => {
            out.push_str(" !unsafe ");
            scalar(t, indent, out);
        }
        Y::B(b) => out.push_str(&format!(" {b}\n")),
        Y::L(l) if l.is_empty() => out.push_str(" []\n"),
        Y::M(m) if m.is_empty() => out.push_str(" {}\n"),
        _ => {
            out.push('\n');
            block(v, indent, out);
        }
    }
}

fn block(v: &Y, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Y::L(l) => {
            for item in l {
                if matches!(item, Y::M(m) if !m.is_empty()) {
                    let mut inner = String::new();
                    block(item, indent + 2, &mut inner);
                    out.push_str(&pad);
                    out.push_str("- ");
                    out.push_str(&inner[indent + 2..]);
                } else {
                    out.push_str(&pad);
                    out.push('-');
                    value(item, indent + 2, out);
                }
            }
        }
        Y::M(m) => {
            for (k, v) in m {
                let plain = k
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'));
                out.push_str(&pad);
                out.push_str(&if plain { k.clone() } else { quote(k) });
                out.push(':');
                value(v, indent + 2, out);
            }
        }
        _ => value(v, indent, out),
    }
}

fn document(head: &str, v: &Y) -> String {
    let mut out = format!("{MARK}.\n{head}---\n");
    block(v, 0, &mut out);
    out
}

fn jinja(t: &str) -> bool {
    t.contains("{{") || t.contains("{%") || t.contains("{#")
}

/// Uttrycket för ett gränssnitts riktiga namn (`eth0` eller `eth0.10`).
fn ifvar(name: &str) -> String {
    match name.split_once('.') {
        Some((base, vid)) => format!("{{{{ natlabb_ifaces['{base}'] }}}}.{vid}"),
        None => format!("{{{{ natlabb_ifaces['{name}'] }}}}"),
    }
}

fn ifname_ok(n: &str) -> bool {
    nat::iface_ok(n) && !n.contains(['\'', '"', '{', '}', '%'])
}

/// Byter gränssnittsnamnen mot variablerna på de ställen där de står för
/// gränssnitt (`iifname "eth0"`, `interface eth0`).
fn map_ifaces(text: &str, ifaces: &BTreeSet<String>) -> String {
    let mut names: Vec<String> = ifaces.iter().cloned().collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let mut out = String::new();
    for line in text.lines() {
        let mut l = line.to_string();
        for n in &names {
            l = l.replace(&format!("\"{n}\""), &format!("\"{}\"", ifvar(n)));
            for key in ["interface ", "interface="] {
                if let Some(rest) = l.strip_suffix(n.as_str())
                    && rest.ends_with(key)
                {
                    l = format!("{rest}{}", ifvar(n));
                }
            }
        }
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// Text ur ritningen som fil: mallas bara om den saknar Jinja-tecken.
fn content(text: &str, ifaces: &BTreeSet<String>, secrets: &[(String, String)]) -> Y {
    let mut text = text.trim_end().to_string();
    text.push('\n');
    if jinja(&text) {
        for (token, _) in secrets {
            text = text.replace(token.as_str(), mask::HIDDEN);
        }
        return Y::Unsafe(text);
    }
    let mut text = map_ifaces(&text, ifaces);
    for (token, var) in secrets {
        text = text.replace(token.as_str(), &format!("{{{{ {var} }}}}"));
    }
    Y::S(text)
}

/// Rader med Nätlabbs egna sökvägar (pid- och loggfiler) hör inte hemma på en
/// riktig maskin.
fn portable(conf: &str) -> String {
    conf.lines()
        .filter(|l| !l.contains("/run/natlabb") && !l.contains("/var/cache/bind/natlabb"))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// Alla tasks för en värd, och vad som startas om när något ändras.
#[derive(Default)]
struct Play {
    packages: BTreeSet<String>,
    network: Vec<Y>,
    service: Vec<Y>,
    handlers: Vec<(String, Y)>,
    vars: BTreeSet<String>,
}

impl Play {
    fn handler(&mut self, unit: &str) -> Y {
        let name = format!("starta om {unit}");
        if !self.handlers.iter().any(|h| h.0 == name) {
            self.handlers.push((
                name.clone(),
                map([
                    ("name", s(&name)),
                    (
                        "ansible.builtin.systemd_service",
                        map([
                            ("name", s(unit)),
                            ("state", s("restarted")),
                            ("enabled", Y::B(true)),
                            ("daemon_reload", Y::B(true)),
                        ]),
                    ),
                ]),
            ));
        }
        s(name)
    }

    fn copy(&mut self, dest: &str, body: Y, mode: &str, unit: &str, secret: bool) -> Y {
        let notify = self.handler(unit);
        let mut task = vec![
            ("name".to_string(), s(format!("skriv {dest}"))),
            (
                "ansible.builtin.copy".to_string(),
                map([("dest", s(dest)), ("content", body), ("mode", s(mode))]),
            ),
            ("notify".to_string(), notify),
        ];
        if secret {
            task.push(("no_log".to_string(), Y::B(true)));
        }
        Y::M(task)
    }

    fn config(&mut self, dest: &str, body: Y, unit: &str) {
        let t = self.copy(dest, body, "0644", unit, false);
        self.service.push(t);
    }

    fn enable(&mut self, unit: &str) {
        self.service.push(map([
            ("name", s(format!("{unit} körs"))),
            (
                "ansible.builtin.systemd_service",
                map([
                    ("name", s(unit)),
                    ("state", s("started")),
                    ("enabled", Y::B(true)),
                ]),
            ),
        ]));
    }
}

fn mkdir(path: &str, mode: &str) -> Y {
    map([
        ("name", s(format!("katalogen {path}"))),
        (
            "ansible.builtin.file",
            map([("path", s(path)), ("state", s("directory")), ("mode", s(mode))]),
        ),
    ])
}

/// Variabelnamnet för en hemlighet.
fn var_name(what: &str, node: &str, nr: usize) -> String {
    let node: String = node
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("natlabb_{what}_{node}_{nr}")
}

fn node_ifaces(t: &Topology, n: &Node) -> BTreeSet<String> {
    let mut v = BTreeSet::new();
    for l in t.links_of(n.id).filter(|l| !l.is_radio()) {
        let Some((e, _)) = l.ends_for(n.id) else { continue };
        if !ifname_ok(&e.iface.name) {
            continue;
        }
        v.insert(e.iface.name.clone());
        for sub in &e.iface.vlans {
            v.insert(format!("{}.{}", e.iface.name, sub.vid));
        }
    }
    v
}

/// Skriptet som ger maskinen adresser, VLAN, rutter och regler. Alla värden är
/// tolkade och skrivs om, så ingen fri text når skalet.
fn net_script(t: &Topology, n: &Node, nft: bool) -> String {
    let mut x = format!("#!/bin/sh\n# Nätlabb: nätet på {}.\nset -e\n", n.name);
    for l in t.links_of(n.id).filter(|l| !l.is_radio()) {
        let Some((e, _)) = l.ends_for(n.id) else { continue };
        let i = &e.iface;
        if !ifname_ok(&i.name) {
            continue;
        }
        let dev = format!("\"{}\"", ifvar(&i.name));
        if let Some(mtu) = i.mtu {
            x.push_str(&format!("ip link set {dev} mtu {mtu}\n"));
        }
        for a in i.addrs.iter().filter(|_| !i.dhcp) {
            if let Some((ip, len)) = cidr(a) {
                x.push_str(&format!("ip addr replace {ip}/{len} dev {dev}\n"));
            }
        }
        x.push_str(&format!(
            "ip link set {dev} {}\n",
            if i.up { "up" } else { "down" }
        ));
        for v in &i.vlans {
            let sub = format!("\"{}.{}\"", ifvar(&i.name), v.vid);
            x.push_str(&format!(
                "ip link show {sub} >/dev/null 2>&1 || ip link add link {dev} name {sub} type vlan id {}\n",
                v.vid
            ));
            for a in &v.addrs {
                if let Some((ip, len)) = cidr(a) {
                    x.push_str(&format!("ip addr replace {ip}/{len} dev {sub}\n"));
                }
            }
            if let Some(mtu) = v.mtu {
                x.push_str(&format!("ip link set {sub} mtu {mtu}\n"));
            }
            x.push_str(&format!("ip link set {sub} up\n"));
        }
    }
    for r in &n.ns.routes {
        let dest = r.dest.trim();
        if dest != "default" && cidr(dest).is_none() && dest.parse::<IpAddr>().is_err() {
            continue;
        }
        let six = if dest.contains(':') || r.via.contains(':') {
            "-6 "
        } else {
            ""
        };
        let mut line = format!("ip {six}route replace {dest}");
        if let Ok(via) = r.via.trim().parse::<IpAddr>() {
            line.push_str(&format!(" via {via}"));
        }
        if ifname_ok(r.dev.trim()) {
            line.push_str(&format!(" dev \"{}\"", ifvar(r.dev.trim())));
        }
        x.push_str(&line);
        x.push('\n');
    }
    // En ny standardrutt kan stänga av åtkomsten till maskinen: valfritt.
    for (g, six) in [(&n.ns.gateway, ""), (&n.ns.gateway6, "-6 ")] {
        if let Ok(g) = g.trim().parse::<IpAddr>() {
            x.push_str(&format!(
                "{{% if natlabb_default_route | default(false) %}}\nip {six}route replace default via {g}\n{{% endif %}}\n"
            ));
        }
    }
    if nft {
        x.push_str("nft -f /etc/natlabb/nftables.nft\n");
    }
    x
}

/// nft-filen. Varje tabell töms först, så att filen kan läsas in igen.
fn nft_file(t: &Topology, n: &Node) -> String {
    let mut body = nat::script(n);
    for part in [nat::script6(n), firewall::script(n), firewall::script6(n)] {
        body.push_str(&part);
    }
    body.push_str(&crate::acl::script(t, n));
    if body.trim().is_empty() {
        return String::new();
    }
    let mut reset = BTreeSet::new();
    for l in body.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let name = |w: &str| {
            w.trim_end_matches('{')
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                .then(|| w.trim_end_matches('{').to_string())
        };
        if let [
            "table",
            family @ ("ip" | "ip6" | "inet" | "bridge" | "arp" | "netdev"),
            table,
            ..,
        ] = w.as_slice()
            && let Some(table) = name(table)
        {
            reset.insert(format!("{family} {table}"));
        }
    }
    let head: String = reset
        .iter()
        .map(|t| format!("add table {t}\ndelete table {t}\n"))
        .collect();
    format!("{head}{body}")
}

fn network(t: &Topology, n: &Node, secrets: &[(String, String)], p: &mut Play, skipped: &mut Vec<String>) {
    let ifaces = node_ifaces(t, n);
    let nft = nft_file(t, n);
    let script = net_script(t, n, !nft.is_empty());
    p.packages.insert("iproute2".into());
    if !nft.is_empty() {
        p.packages.insert("nftables".into());
        p.network.push(mkdir("/etc/natlabb", "0755"));
        if jinja(&nft) {
            skipped.push(format!(
                "{}: gränssnittsnamnen i nft-reglerna byts inte ut",
                n.name
            ));
        }
        let c = content(&nft, &ifaces, secrets);
        let task = p.copy("/etc/natlabb/nftables.nft", c, "0600", "natlabb-net", false);
        p.network.push(task);
    }
    let task = p.copy(
        "/usr/local/sbin/natlabb-net",
        s(script),
        "0755",
        "natlabb-net",
        false,
    );
    p.network.push(task);
    let unit = "[Unit]\nDescription=Nätlabbs nät\nAfter=network.target\n\n[Service]\nType=oneshot\n\
                RemainAfterExit=yes\nExecStart=/usr/local/sbin/natlabb-net\n\n[Install]\nWantedBy=multi-user.target\n";
    let task = p.copy(
        "/etc/systemd/system/natlabb-net.service",
        s(unit),
        "0644",
        "natlabb-net",
        false,
    );
    p.network.push(task);
    if n.ns.forwarding {
        let mut conf = "net.ipv4.ip_forward=1\n".to_string();
        if n.ns.routes.iter().any(|r| r.dest.contains(':')) || !n.ns.gateway6.is_empty() || t.ipv6_on(n.id) {
            conf.push_str("net.ipv6.conf.all.forwarding=1\n");
        }
        p.network.push(map([
            ("name", s("vidarebefordran")),
            (
                "ansible.builtin.copy",
                map([
                    ("dest", s("/etc/sysctl.d/90-natlabb.conf")),
                    ("content", s(conf)),
                    ("mode", s("0644")),
                ]),
            ),
        ]));
        p.network.push(map([
            ("name", s("läs in sysctl")),
            ("ansible.builtin.command", s("sysctl --system")),
            ("changed_when", Y::B(false)),
        ]));
    }
}

fn dhcp_server(n: &Node, with_dns: bool) -> Option<String> {
    let mut c = format!("# Nätlabb: DHCP på {}.\n", n.name);
    if !with_dns {
        c.push_str("port=0\n");
    }
    let mut any = false;
    for (i, d) in n.ns.dhcp_servers.iter().enumerate() {
        let iface = d.iface.trim();
        let (Ok(a), Ok(b)) = (
            d.pool_start.trim().parse::<IpAddr>(),
            d.pool_end.trim().parse::<IpAddr>(),
        ) else {
            continue;
        };
        if !ifname_ok(iface) {
            continue;
        }
        any = true;
        let lease = if d.lease_secs == 0 { 3600 } else { d.lease_secs };
        c.push_str(&format!(
            "interface={iface}\ndhcp-range=set:n{i},{a},{b},{lease}\n"
        ));
        if let Ok(g) = d.gateway.trim().parse::<IpAddr>() {
            c.push_str(&format!("dhcp-option=tag:n{i},3,{g}\n"));
        }
        let dns: Vec<String> = d
            .dns
            .iter()
            .filter_map(|x| x.trim().parse::<IpAddr>().ok())
            .map(|x| x.to_string())
            .collect();
        if !dns.is_empty() {
            c.push_str(&format!("dhcp-option=tag:n{i},6,{}\n", dns.join(",")));
        }
    }
    any.then_some(c)
}

fn add_services(
    t: &Topology,
    n: &Node,
    secrets: &[(String, String)],
    p: &mut Play,
    skipped: &mut Vec<String>,
) {
    let ifaces = node_ifaces(t, n);
    let text = |c: &str| content(c, &ifaces, secrets);
    let has_dns_dnsmasq =
        n.ns.services
            .iter()
            .any(|x| x.kind == ServiceKind::Dns && x.engine == ServiceEngine::Dnsmasq);
    for (i, svc) in n.ns.services.iter().enumerate() {
        let e = svc.engine;
        if svc.kind == ServiceKind::Mqtt {
            skipped.push(format!("{}: MQTT-mäklaren (mosquitto) sätts inte upp", n.name));
            continue;
        }
        if svc.kind == ServiceKind::Pbx {
            skipped.push(format!("{}: telefonväxeln (Asterisk) sätts inte upp", n.name));
            continue;
        }
        if svc.kind == ServiceKind::DomainController || crate::ad::is_member(svc) {
            skipped.push(format!("{}: Active Directory sätts inte upp", n.name));
            continue;
        }
        p.packages
            .extend(e.package().split_whitespace().map(String::from));
        let port = services::port(svc);
        match (svc.kind, e) {
            (ServiceKind::Web, ServiceEngine::Nginx | ServiceEngine::Apache) => {
                let page =
                    services::page_html(&n.name, &services::node_addr(t, n).unwrap_or_default(), &svc.page);
                p.service.push(mkdir("/var/www/natlabb", "0755"));
                let apache = e == ServiceEngine::Apache;
                let unit = if apache { "apache2" } else { "nginx" };
                p.config("/var/www/natlabb/index.html", Y::Unsafe(page), unit);
                if apache {
                    p.config("/etc/apache2/ports.conf", s(format!("Listen {port}\n")), unit);
                    p.config(
                        "/etc/apache2/sites-enabled/000-default.conf",
                        s(format!(
                            "<VirtualHost *:{port}>\n    DocumentRoot /var/www/natlabb\n</VirtualHost>\n"
                        )),
                        unit,
                    );
                } else {
                    p.service.push(map([
                        ("name", s("ta bort standardsajten")),
                        (
                            "ansible.builtin.file",
                            map([
                                ("path", s("/etc/nginx/sites-enabled/default")),
                                ("state", s("absent")),
                            ]),
                        ),
                    ]));
                    p.config(
                        "/etc/nginx/conf.d/natlabb.conf",
                        s(format!(
                            "server {{\n    listen {port};\n    listen [::]:{port};\n    root /var/www/natlabb;\n    \
                             index index.html;\n}}\n"
                        )),
                        unit,
                    );
                }
                p.enable(unit);
            }
            (ServiceKind::Dns, ServiceEngine::Dnsmasq) => {
                let c = text(&portable(&dns::config(n, i)));
                p.config("/etc/dnsmasq.d/natlabb-dns.conf", c, "dnsmasq");
                p.enable("dnsmasq");
            }
            (ServiceKind::Balancer, ServiceEngine::Haproxy) => {
                let c = text(&portable(&crate::balance::config(n, i)));
                p.config("/etc/haproxy/haproxy.cfg", c, "haproxy");
                p.enable("haproxy");
            }
            (ServiceKind::Balancer, ServiceEngine::Nginx) => {
                let c = text(&portable(&crate::balance::config(n, i)));
                p.config("/etc/nginx/nginx.conf", c, "nginx");
                p.enable("nginx");
            }
            (ServiceKind::Proxy, ServiceEngine::Squid | ServiceEngine::Tinyproxy) => {
                let (unit, dest) = if e == ServiceEngine::Squid {
                    ("squid", "/etc/squid/squid.conf")
                } else {
                    ("tinyproxy", "/etc/tinyproxy/tinyproxy.conf")
                };
                let c = text(&portable(&crate::proxy::config(n, i)));
                p.config(dest, c, unit);
                p.enable(unit);
            }
            _ if crate::ntp::is_ntp(svc) => {
                let c = text(&portable(&crate::ntp::server_config(n, i)));
                p.config("/etc/chrony/chrony.conf", c, "chrony");
                p.enable("chrony");
            }
            _ if crate::syslog::is_syslog(svc) => {
                p.config(
                    "/etc/rsyslog.d/90-natlabb.conf",
                    s(
                        "module(load=\"imudp\")\nmodule(load=\"imtcp\")\ninput(type=\"imudp\" port=\"514\")\n\
                       input(type=\"imtcp\" port=\"514\")\n",
                    ),
                    "rsyslog",
                );
                p.enable("rsyslog");
            }
            _ if crate::monitor::is_agent(svc) => {
                let c = text(&portable(&crate::monitor::agent_config(n, i)));
                let task = p.copy("/etc/snmp/snmpd.conf", c, "0600", "snmpd", true);
                p.service.push(task);
                p.enable("snmpd");
            }
            _ if crate::postgres::is_database(svc) => {
                let db = crate::postgres::database(svc);
                let user = svc.db_user.trim();
                let user = if user.is_empty() { db.as_str() } else { user };
                let ok = |v: &str| v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !ok(&db) || !ok(user) {
                    skipped.push(format!(
                        "{}: databasens eller användarens namn går inte att använda",
                        n.name
                    ));
                    continue;
                }
                let var = var_name("databaslosenord", &n.name, i);
                p.vars.insert(var.clone());
                p.enable("postgresql");
                let sql = format!(
                    "SELECT 'CREATE ROLE \"{user}\" LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{user}')\\gexec\n\
                     ALTER ROLE \"{user}\" PASSWORD '{{{{ {var} | replace(\"'\", \"''\") }}}}';\n\
                     SELECT 'CREATE DATABASE \"{db}\" OWNER \"{user}\"' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{db}')\\gexec\n"
                );
                p.service.push(map([
                    ("name", s(format!("databasen {db} och användaren {user}"))),
                    (
                        "ansible.builtin.command",
                        map([("cmd", s("psql -v ON_ERROR_STOP=1")), ("stdin", s(sql))]),
                    ),
                    ("become_user", s("postgres")),
                    ("changed_when", Y::B(false)),
                    ("no_log", Y::B(true)),
                ]));
                if !svc.sql.trim().is_empty() {
                    skipped.push(format!(
                        "{}: databasens egen SQL (kan innehålla lösenord)",
                        n.name
                    ));
                }
            }
            _ => skipped.push(format!(
                "{}: {} installeras men konfigureras inte",
                n.name,
                e.label()
            )),
        }
    }
    if let Some(c) = dhcp_server(n, has_dns_dnsmasq) {
        p.packages.insert("dnsmasq".into());
        let c = text(&c);
        p.config("/etc/dnsmasq.d/natlabb-dhcp.conf", c, "dnsmasq");
        p.enable("dnsmasq");
    }
    let ntp_server = n.ns.services.iter().any(crate::ntp::is_ntp);
    if !n.ns.ntp_servers.is_empty() && !ntp_server {
        p.packages.insert("chrony".into());
        let c = text(&portable(&crate::ntp::client_config(n)));
        p.config("/etc/chrony/chrony.conf", c, "chrony");
        p.enable("chrony");
    }
    if let Ok(server) = n.ns.syslog_server.trim().parse::<IpAddr>() {
        p.packages.insert("rsyslog".into());
        let at = if n.ns.syslog_tcp { "@@" } else { "@" };
        p.config(
            "/etc/rsyslog.d/91-natlabb-client.conf",
            s(format!("*.* {at}{server}:514\n")),
            "rsyslog",
        );
        p.enable("rsyslog");
    }
    if vrrp::enabled(n) {
        p.packages.insert("keepalived".into());
        let c = text(&vrrp::conf(n));
        p.config("/etc/keepalived/keepalived.conf", c, "keepalived");
        p.enable("keepalived");
    }
    let daemons = frr::configs(t, n);
    if !daemons.is_empty() {
        p.packages.insert("frr".into());
        let secret = crate::vrf::bgp_instances(n).any(|b| b.neighbors.iter().any(|x| !x.password.is_empty()));
        let isis_secret = n.ns.routing.isis.as_ref().is_some_and(|i| !i.password.is_empty());
        for (daemon, conf) in daemons {
            if daemon != "zebra" {
                let restart = p.handler("frr");
                p.service.push(map([
                    ("name", s(format!("slå på {daemon}"))),
                    (
                        "ansible.builtin.lineinfile",
                        map([
                            ("path", s("/etc/frr/daemons")),
                            ("regexp", s(format!("^{daemon}="))),
                            ("line", s(format!("{daemon}=yes"))),
                        ]),
                    ),
                    ("notify", restart),
                ]));
            }
            // Modulen för RPKI sätts inte upp, så de raderna tas bort.
            let c = text(&crate::rpki::strip(&conf));
            let task = p.copy(
                &format!("/etc/frr/{daemon}.conf"),
                c,
                "0640",
                "frr",
                (secret && daemon == "bgpd") || (isis_secret && daemon == "isisd"),
            );
            p.service.push(task);
        }
        p.enable("frr");
    }
}

/// Det hos en enhet som playbooken inte sätter upp.
fn left_behind(t: &Topology, n: &Node) -> Vec<&'static str> {
    let ifaces = || {
        t.links_of(n.id)
            .filter_map(|l| l.ends_for(n.id))
            .map(|(e, _)| &e.iface)
    };
    [
        (
            "DHCP-klient och SLAAC",
            ifaces().any(|i| i.dhcp || !i.auto6.is_off()),
        ),
        ("802.1X", ifaces().any(|i| i.eap.is_some())),
        (
            "RPKI-kontrollen",
            n.ns.routing.bgp.as_ref().is_some_and(|b| b.rpki.on()),
        ),
        ("PPPoE", n.ns.pppoe.is_some() || n.ns.pppoe_server.is_some()),
        (
            "prefixdelegering",
            n.ns.pd_server.is_some() || n.ns.pd_client.is_some(),
        ),
        ("trådlös accesspunkt", n.ns.ap.is_some()),
        ("DHCP-relä", n.ns.dhcp_relay.is_some()),
        ("router advertisements", !n.ns.ra.is_empty()),
        (
            "internetlänkar och regler",
            n.ns.wan.is_some() || !n.ns.policy.is_empty() || !n.ns.ip_policy.is_empty(),
        ),
        (
            "namnservrar",
            !n.ns.nameservers.is_empty() || !n.ns.domain_name.is_empty(),
        ),
        (
            "krypterad DNS",
            !n.ns.dns_via.is_plain()
                || n.ns.dns_policy.is_some()
                || n.ns.services.iter().any(|s| s.dns_tls.is_some()),
        ),
        ("VXLAN", !n.ns.vxlans.is_empty()),
        ("GRE-tunnlar", !n.ns.gre.is_empty()),
        ("DMVPN", n.ns.dmvpn.is_some()),
        ("IP-telefon (baresip) och röst-VLAN", n.ns.phone.is_some()),
        ("IoT-enheter (MQTT)", n.ns.iot.is_some()),
        (
            "styrenheter, operatörspaneler och Modbusfilter",
            crate::modbus::on_node(n),
        ),
        ("gästportal", !n.ns.portals.is_empty()),
    ]
    .into_iter()
    .filter_map(|(what, has)| has.then_some(what))
    .collect()
}

/// Ritningen som inventory, playbook och exempelfil för hemligheterna.
pub fn export(t: &Topology) -> Bundle {
    let mut skipped = Vec::new();
    if t.links.iter().any(|l| l.macsec.is_some()) {
        skipped.push("MACsec (kablarna sätts upp utan kryptering)".into());
    }
    let hidden = mask::secrets(t);
    // Hemliga fält som hamnar i konfigurationen byts mot märken först.
    let mut work = t.clone();
    let mut secrets: Vec<(String, String)> = Vec::new();
    if !t.traffic.is_empty() {
        skipped.push("trafikgeneratorns strömmar (körs bara i Nätlabb)".into());
    }
    if t.sdwan.is_some() {
        skipped.push("SD-WAN (tunnlarna och agenten körs bara i Nätlabb)".into());
    }
    // Playbooken sätter inte upp EVPN (bryggorna och VXLAN): det tas bort och
    // sägs.
    for n in &mut work.nodes {
        if n.ns.routing.evpn.take().is_some() {
            skipped.push(format!(
                "{}: EVPN (bryggor, VXLAN och BGP EVPN följde inte med)",
                n.name
            ));
        }
    }
    for n in work.nodes.iter().filter(|n| crate::k8s::of(n).is_some()) {
        skipped.push(format!("{}: Kubernetes-klustret (k3s) sätts inte upp", n.name));
    }
    for n in &mut work.nodes {
        if n.ns.routing.mpls.take().is_some() {
            skipped.push(format!(
                "{}: MPLS (etiketterna och L3VPN följde inte med)",
                n.name
            ));
        }
        if n.ns.routing.srv6.take().is_some() {
            skipped.push(format!(
                "{}: SRv6 (SID, rutter och L3VPN följde inte med)",
                n.name
            ));
        }
        if n.ns.services.iter().any(crate::siem::is_siem) {
            n.ns.services.retain(|s| !crate::siem::is_siem(s));
            skipped.push(format!("{}: SIEM:et (körs bara i Nätlabb)", n.name));
        }
        if n.metrics.take().is_some() {
            skipped.push(format!("{}: mätvärdesexportören (körs bara i Nätlabb)", n.name));
        }
        if n.container.grafana {
            skipped.push(format!(
                "{}: Grafanas datakälla och paneler (körs bara i Nätlabb)",
                n.name
            ));
        }
        if crate::ssh::wanted(&std::mem::take(&mut n.ssh)) {
            skipped.push(format!(
                "{}: SSH, NETCONF, RESTCONF och gNMI (körs bara i Nätlabb)",
                n.name
            ));
        }
        if n.flow_export.take().is_some() {
            skipped.push(format!("{}: flödesexporten (körs bara i Nätlabb)", n.name));
        }
        if n.switch.multicast.take().is_some() {
            skipped.push(format!(
                "{}: IGMP snooping (inställningarna följde inte med)",
                n.name
            ));
        }
        if n.switch
            .snooping
            .as_ref()
            .is_some_and(|s| s.ra_guard || s.dhcp6_guard)
        {
            skipped.push(format!(
                "{}: RA Guard och DHCPv6 Guard (spärrarna följde inte med)",
                n.name
            ));
        }
        if n.ns.eigrp.take().is_some() {
            skipped.push(format!(
                "{}: EIGRP (Nätlabbs egen tjänst följde inte med)",
                n.name
            ));
        }
        if !std::mem::take(&mut n.ns.hsrp).is_empty() {
            skipped.push(format!("{}: HSRP (Nätlabbs egen tjänst följde inte med)", n.name));
        }
        if n.ns.routing.pim.take().is_some() {
            skipped.push(format!("{}: PIM (pimd följde inte med)", n.name));
        }
    }
    // Playbooken sätter inte upp VRF: det tas bort och sägs.
    let ids: Vec<_> = work.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
    for (id, name) in ids {
        if crate::vrf::strip(&mut work, id) {
            skipped.push(format!(
                "{name}: VRF (gränssnitten i VRF:er får ingen adress, VRF-rutter och routing per VRF följde inte med)"
            ));
        }
    }
    for n in &mut work.nodes {
        let name = n.name.clone();
        let mut mark = |v: &mut String, what: &str, nr: usize| {
            let token = format!("NLSECRET{}Z", secrets.len());
            secrets.push((token.clone(), var_name(what, &name, nr)));
            *v = token;
        };
        for (i, svc) in n.ns.services.iter_mut().enumerate() {
            if crate::monitor::is_agent(svc) {
                mark(&mut svc.community, "snmp_community", i);
            }
        }
        if let Some(i) = &mut n.ns.routing.isis
            && !i.password.is_empty()
        {
            mark(&mut i.password, "isis_losenord", 0);
        }
        for (i, x) in
            n.ns.routing
                .bgp
                .iter_mut()
                .flat_map(|b| &mut b.neighbors)
                .enumerate()
        {
            if !x.password.is_empty() {
                mark(&mut x.password, "bgp_losenord", i);
            }
        }
    }
    let mut hosts = Vec::new();
    let mut plays = Vec::new();
    let mut all_vars = BTreeSet::new();
    for n in &work.nodes {
        if !matches!(n.kind, NodeKind::Pc | NodeKind::Router | NodeKind::Host) {
            let why = if n.kind.is_switch() {
                "switchen och dess portar (VLAN, port security) ställs inte in"
            } else {
                "enheten är ingen Linuxmaskin som playbooken kan ställa in"
            };
            skipped.push(format!("{}: {why}", n.name));
            continue;
        }
        let host_ok = !n.name.is_empty()
            && n.name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && n.name != "all";
        if !host_ok {
            skipped.push(format!(
                "en enhet vars namn inte går att använda ({})",
                n.kind.label()
            ));
            continue;
        }
        for what in left_behind(&work, n) {
            skipped.push(format!("{}: {what}", n.name));
        }
        let mut p = Play::default();
        network(&work, n, &secrets, &mut p, &mut skipped);
        add_services(&work, n, &secrets, &mut p, &mut skipped);
        // Variablerna som den här värdens filer använder.
        let body = format!("{:?}{:?}", p.network, p.service);
        for (_, var) in &secrets {
            if body.contains(&format!("{{{{ {var} }}}}")) {
                p.vars.insert(var.clone());
            }
        }
        all_vars.extend(p.vars.iter().cloned());

        let bases: BTreeSet<String> = node_ifaces(&work, n)
            .into_iter()
            .filter(|i| !i.contains('.'))
            .collect();
        hosts.push((
            n.name.clone(),
            map([
                ("ansible_host", s(&n.name)),
                ("natlabb_default_route", Y::B(false)),
                (
                    "natlabb_ifaces",
                    Y::M(bases.into_iter().map(|i| (i.clone(), s(i))).collect()),
                ),
            ]),
        ));

        let mut tasks = vec![map([
            ("name", s("installera paket")),
            (
                "ansible.builtin.apt",
                map([
                    ("name", Y::L(p.packages.iter().map(s).collect())),
                    ("state", s("present")),
                    ("update_cache", Y::B(true)),
                ]),
            ),
        ])];
        for var in &p.vars {
            tasks.push(map([
                ("name", s(format!("{var} är satt"))),
                (
                    "ansible.builtin.assert",
                    map([("that", Y::L(vec![s(format!("{var} | length > 0"))]))]),
                ),
                ("no_log", Y::B(true)),
            ]));
        }
        tasks.append(&mut p.network);
        tasks.push(map([
            ("name", s("nätet startar med maskinen")),
            (
                "ansible.builtin.systemd_service",
                map([
                    ("name", s("natlabb-net")),
                    ("state", s("started")),
                    ("enabled", Y::B(true)),
                    ("daemon_reload", Y::B(true)),
                ]),
            ),
        ]));
        // Adresserna måste finnas innan tjänsterna startar.
        tasks.push(map([
            ("name", s("starta om det som ändrats")),
            ("ansible.builtin.meta", s("flush_handlers")),
        ]));
        tasks.append(&mut p.service);
        let mut play = vec![
            ("name".to_string(), s(format!("Nätlabb: {}", n.name))),
            ("hosts".to_string(), s(&n.name)),
            ("become".to_string(), Y::B(true)),
        ];
        if !p.vars.is_empty() {
            play.push(("vars_files".to_string(), Y::L(vec![s("hemligheter.yml")])));
        }
        play.push(("tasks".to_string(), Y::L(tasks)));
        play.push((
            "handlers".to_string(),
            Y::L(p.handlers.into_iter().map(|h| h.1).collect()),
        ));
        plays.push(Y::M(play));
    }
    let inventory = document(
        "# Byt ansible_host till maskinens adress och natlabb_ifaces till dess riktiga\n\
         # gränssnitt. Kortet du når maskinen genom ska inte vara med. Sätt\n\
         # natlabb_default_route till true om standardrutten ska bytas.\n",
        &map([(
            "all",
            map([("children", map([("natlabb", map([("hosts", Y::M(hosts))]))]))]),
        )]),
    );
    let playbook = document("# ansible-playbook -i inventory.yml playbook.yml\n", &Y::L(plays));
    let mut secrets_file = format!(
        "{MARK}.\n# Kopiera till hemligheter.yml, fyll i värdena och kryptera med ansible-vault.\n---\n"
    );
    if all_vars.is_empty() {
        secrets_file.push_str("{}\n");
    }
    for v in &all_vars {
        secrets_file.push_str(&format!("{v}: \"\"\n"));
    }
    let mut out = Bundle {
        inventory,
        playbook,
        secrets: secrets_file,
        skipped,
    };
    // Sista skyddet: en hemlighet som ändå stod i någon fri text stryks.
    for h in &hidden {
        for text in [&mut out.inventory, &mut out.playbook] {
            if text.contains(h.as_str()) {
                *text = text.replace(h.as_str(), mask::HIDDEN);
                out.skipped.push(format!(
                    "en hemlighet stod i fri text och ströks ({})",
                    mask::HIDDEN
                ));
            }
        }
    }
    out.skipped.dedup();
    out
}

/// Skriver filerna i `dir`. Andras filer skrivs inte över.
pub fn write(b: &Bundle, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("kunde inte skapa {}", dir.display()))?;
    for (name, _) in b.files() {
        let p = dir.join(name);
        if let Ok(m) = std::fs::symlink_metadata(&p)
            && (!m.is_file() || !std::fs::read_to_string(&p).is_ok_and(|t| t.starts_with(MARK)))
        {
            bail!("{} finns redan och är inte skapad av Nätlabb.", p.display());
        }
    }
    for (name, text) in b.files() {
        let p = dir.join(name);
        std::fs::write(&p, text).with_context(|| format!("kunde inte skriva {}", p.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
