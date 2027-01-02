//! HTTPS i labbet: certifikat för webbservrar och lastbalanserare från samma
//! CA som IPsec-gatewayerna (`crate::ipsec_cert`).
//!
//! Har ritningen minst en HTTPS-tjänst skapar ett enda fast skript
//! (`pki_script`) labbets CA och alla certifikat i ett svep, även IPsec-
//! gatewayernas. CA:ns privata nyckel sparas aldrig; därför utfärdas alla
//! certifikat om när något av dem ska bytas (se `crate::plan`). Varje tjänst
//! får sina filer i `tls/` i tjänstekatalogen (0700, bara root):
//!
//! ```text
//! tls/web.key     privat nyckel (aldrig i labbfil, logg eller förhandsgranskning)
//! tls/web.pem     certifikatet
//! tls/bundle.pem  båda, för HAProxy
//! tls/info.txt    ämne, utfärdare, giltighetstid och namn (liveinfon)
//! ```
//!
//! CA-certifikatet (offentligt) ligger i `CA_FILE`. **Labbets datorer** litar
//! på det genom `/etc/netns/<nod>/ssl`, som `ip netns exec` monterar över
//! `/etc/ssl` i nodens egen mountnamnrymd. Det gäller allt Nätlabb startar i
//! noden och även konsolen (`ip netns exec NOD bash`). Datorns egen
//! `/etc/ssl` och dess certifikatlager rörs aldrig.

use std::net::IpAddr;

use crate::ipsec_cert::{ca_setup, issue_gateway, write_crl};
use crate::model::{Node, NodeId, Service, ServiceEngine, ServiceKind, Topology, WebCert};

/// Porten HTTPS svarar på.
pub const HTTPS_PORT: u16 = 443;
/// `$0` i skriptet som skapar CA:n och certifikaten.
pub const PKI_NAME: &str = "natlabb-lab-pki";
/// `$0` i skriptet som låter labbets datorer lita på CA:n.
pub const TRUST_NAME: &str = "natlabb-trust";
/// Mappen för det offentliga CA-certifikatet.
pub const CA_DIR: &str = "/run/natlabb/ca";
/// Labbets CA-certifikat.
pub const CA_FILE: &str = "/run/natlabb/ca/ca.pem";
/// Domänen för nodens eget namn i certifikatet.
const DOMAIN: &str = "natlabb";
/// Flest namn och adresser i ett certifikat.
const MAX_SANS: usize = 40;

/// Kan tjänsten svara på HTTPS?
pub fn supported(s: &Service) -> bool {
    matches!(
        (s.kind, s.engine),
        (ServiceKind::Web, ServiceEngine::Nginx | ServiceEngine::Apache)
            | (ServiceKind::AccessGateway, ServiceEngine::Nginx)
            | (ServiceKind::Waf, ServiceEngine::Nginx)
            | (
                ServiceKind::Balancer,
                ServiceEngine::Nginx | ServiceEngine::Haproxy
            )
            | (ServiceKind::Mqtt, ServiceEngine::Mosquitto)
    )
}

/// Svarar tjänsten på HTTPS? En åtkomstgateway gör det alltid.
pub fn enabled(s: &Service) -> bool {
    ((s.https || crate::zerotrust::is_gateway(s)) && supported(s)) || crate::kryptdns::serves_tls(s)
}

/// Har ritningen någon HTTPS-tjänst?
pub fn used(t: &Topology) -> bool {
    t.nodes
        .iter()
        .any(|n| n.creates_netns() && n.ns.services.iter().any(enabled))
        || crate::wifi_enterprise::involved(t)
}

/// Ska noden lita på labbets CA? Datorer, servrar och routrar vars tjänster
/// (om de har några) är webb, lastbalanserare eller DNS. Andra tjänster kan
/// behöva datorns egna filer under `/etc/ssl`.
pub fn trusts(n: &Node) -> bool {
    n.creates_netns()
        && n.ns.services.iter().all(|s| {
            matches!(
                s.kind,
                ServiceKind::Web
                    | ServiceKind::Balancer
                    | ServiceKind::Dns
                    | ServiceKind::AccessGateway
                    | ServiceKind::Waf
            )
        })
}

/// Nodens adresser (utan prefix), utom länklokala.
fn node_addrs(t: &Topology, n: &Node) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, peer)) = l.ends_for(n.id) else {
            continue;
        };
        if t.placement(me, peer).is_none() {
            continue;
        }
        let addrs = me
            .iface
            .addrs
            .iter()
            .chain(me.iface.vlans.iter().flat_map(|s| s.addrs.iter()));
        for a in addrs {
            let ip = a.split('/').next().unwrap_or("").trim();
            let Ok(ip) = ip.parse::<IpAddr>() else {
                continue;
            };
            let local = matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80);
            if !local && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Namnen i labbets DNS-zoner som pekar på någon av adresserna (A och AAAA,
/// och CNAME till sådana namn).
fn dns_names(t: &Topology, addrs: &[IpAddr]) -> Vec<String> {
    use crate::model::DnsRecordKind as K;
    let records: Vec<_> = t
        .nodes
        .iter()
        .flat_map(|n| n.ns.services.iter())
        .filter(|s| s.kind == ServiceKind::Dns)
        .flat_map(|s| s.zones.iter())
        .flat_map(|z| {
            let zone = z.name.trim_end_matches('.').to_ascii_lowercase();
            z.records.iter().filter_map(move |r| {
                let name = crate::dns::fqdn(&r.name, &zone)?;
                Some((name.trim_end_matches('.').to_ascii_lowercase(), r, zone.clone()))
            })
        })
        .filter(|(name, _, _)| crate::dns::domain_ok(name))
        .collect();
    let mut out: Vec<String> = Vec::new();
    for (name, r, _) in &records {
        let hit =
            matches!(r.kind, K::A | K::Aaaa) && r.value.parse::<IpAddr>().is_ok_and(|a| addrs.contains(&a));
        if hit && !out.contains(name) {
            out.push(name.clone());
        }
    }
    // CNAME:n som pekar på ett av namnen ovan (ett led).
    let direct = out.clone();
    for (name, r, zone) in &records {
        if r.kind == K::Cname
            && let Some(to) = crate::dns::fqdn(&r.value, zone)
            && direct.contains(&to.trim_end_matches('.').to_ascii_lowercase())
            && !out.contains(name)
        {
            out.push(name.clone());
        }
    }
    out.sort();
    out
}

/// Certifikatets namn (`subjectAltName`), t.ex.
/// `DNS:web.natlabb,DNS:www.labb.test,IP:10.0.0.2`. Med valet "fel namn"
/// står bara ett namn som ingen använder.
pub fn sans(t: &Topology, n: &Node, s: &Service) -> String {
    let label = crate::ipsec_cert::label(&n.name);
    if s.web_cert == WebCert::WrongName {
        return format!("DNS:fel-{label}.{DOMAIN}");
    }
    let addrs = node_addrs(t, n);
    let mut out = vec![format!("DNS:{label}.{DOMAIN}")];
    out.extend(dns_names(t, &addrs).into_iter().map(|d| format!("DNS:{d}")));
    // Gatewayen ska ha programmens namn även innan DNS-posterna finns.
    if crate::zerotrust::is_gateway(s) {
        let c = crate::zerotrust::config_of(s);
        for d in crate::zerotrust::apps(&c)
            .iter()
            .filter_map(|a| crate::zerotrust::dns_of(a))
        {
            out.push(format!("DNS:{d}"));
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|x| seen.insert(x.clone()));
    }
    out.extend(addrs.iter().map(|a| format!("IP:{a}")));
    out.dedup();
    out.truncate(MAX_SANS);
    out.join(",")
}

/// Är `s` en lista som skriptet får: `DNS:namn` och `IP:adress`?
pub fn sans_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4000
        && s.split(',').all(|e| {
            if let Some(d) = e.strip_prefix("DNS:") {
                !d.ends_with('.') && crate::dns::domain_ok(&d.replace('_', "-"))
            } else {
                e.strip_prefix("IP:").is_some_and(|a| a.parse::<IpAddr>().is_ok())
            }
        })
}

/// Ordet som skriptet får för certifikatets tillstånd.
fn state_word(c: WebCert) -> &'static str {
    match c {
        WebCert::Normal | WebCert::WrongName => "normal",
        WebCert::Expired => "expired",
        WebCert::UnknownCa => "unknownca",
    }
}

/// Är `s` ett av orden som skriptet förstår?
pub fn state_ok(s: &str) -> bool {
    matches!(s, "normal" | "expired" | "unknownca")
}

/// Är `s` ordet för en åtkomstgateways klientcertifikat (se `crate::zerotrust`)?
pub fn client_state_ok(s: &str) -> bool {
    matches!(s, "klient" | "klient-kort")
}

/// En HTTPS-tjänst: nodens id, tjänstekatalogen, tillståndet och namnen.
pub type Consumer = (NodeId, String, &'static str, String);

/// HTTPS-tjänsterna i de noder `wanted` väljer.
pub fn consumers(t: &Topology, wanted: &dyn Fn(NodeId) -> bool) -> Vec<Consumer> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && wanted(n.id)) {
        for (i, s) in n.ns.services.iter().enumerate() {
            // RADIUS-servern för ett Enterprise-nät får ett certifikat som
            // datorerna kontrollerar.
            if crate::wifi_enterprise::is_server(t, n.id, i) {
                let dir = crate::services::paths_of(&n.name, s, i).dir;
                let san = format!("DNS:{}", crate::wifi_enterprise::SERVER_NAME);
                out.push((n.id, dir, state_word(s.web_cert), san));
            }
            if enabled(s) {
                let dir = crate::services::paths_of(&n.name, s, i).dir;
                out.push((n.id, dir, state_word(s.web_cert), sans(t, n, s)));
                // Och klientcertifikaten för gatewayns användare.
                if crate::zerotrust::is_gateway(s) {
                    for (dir, word, ident) in crate::zerotrust::clients(t, s) {
                        if !out.iter().any(|o: &Consumer| o.1 == dir) {
                            out.push((n.id, dir, word, ident));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Skriptet: `$1` är antalet IPsec-gatewayer, sedan tre argument för var och en
/// (som i `ipsec_cert::pki_script`) och tre för varje HTTPS-tjänst
/// (tjänstekatalog, tillstånd, namn).
pub fn pki_script() -> &'static str {
    concat!(
        r#"#!/bin/sh
# Nätlabb: skapar labbets certifikatutfärdare och alla certifikat.
set -e
(umask 022; mkdir -p /run/natlabb)
umask 077
"#,
        ca_setup!(),
        r#"dirs=""
g="$1"
shift
while [ "$g" -gt 0 ]; do
    g=$((g - 1))
"#,
        issue_gateway!(),
        "done\n",
        write_crl!(),
        r#"export NL_CA="$t/ca"
while [ "$#" -ge 3 ]; do
    d="$1"
    state="$2"
    san="$3"
    shift 3
"#,
        crate::zerotrust::issue_client!(),
        r#"    (umask 022; mkdir -p "$d")
    mkdir -p "$d/tls"
    chmod 700 "$d/tls"
    genkey "$d/tls/web.key"
    openssl req -new -key "$d/tls/web.key" -subj "/O=Natlabb/CN=webb" -out "$t/web.csr"
    ca="$t/ca"
    start="-1 day"
    end="+2 years"
    if [ "$state" = expired ]; then
        start="-2 years"
        end="-1 day"
    fi
    if [ "$state" = unknownca ]; then
        ca="$t/other"
    fi
    printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' "$san" >"$t/ext"
    export NL_CA="$ca"
    openssl ca -batch -notext -cert "$ca/ca.pem" -keyfile "$ca/ca.key" -in "$t/web.csr" -extfile "$t/ext" \
        -startdate "$(stamp "$start")" -enddate "$(stamp "$end")" -out "$d/tls/web.pem"
    cat "$d/tls/web.pem" "$d/tls/web.key" >"$d/tls/bundle.pem"
    openssl x509 -in "$d/tls/web.pem" -noout -subject -issuer -enddate -ext subjectAltName >"$d/tls/info.txt"
done
"#,
        crate::zerotrust::root_crl!(),
        r#"(umask 022; mkdir -p /run/natlabb/ca; cp "$t/ca/ca.pem" /run/natlabb/ca/ca.pem; chmod 644 /run/natlabb/ca/ca.pem)
"#
    )
}

/// argv som skapar CA:n och alla certifikat. Utan HTTPS-tjänster är det
/// samma kommando som förut (`ipsec_cert::pki_argv`), eller inget.
pub fn pki_argv(
    t: &Topology,
    wanted: &dyn Fn(NodeId) -> bool,
    wanted_gw: &dyn Fn(NodeId) -> bool,
) -> Vec<String> {
    let web = consumers(t, wanted);
    if web.is_empty() {
        return crate::ipsec_cert::pki_argv(t, wanted_gw);
    }
    let gws = crate::ipsec_cert::pki_argv(t, wanted_gw);
    let gws = gws.get(4..).unwrap_or(&[]);
    let mut argv: Vec<String> = ["sh", "-c", pki_script(), PKI_NAME].map(String::from).to_vec();
    argv.push((gws.len() / 3).to_string());
    argv.extend_from_slice(gws);
    for (_, dir, state, san) in web {
        argv.extend([dir, state.to_string(), san]);
    }
    argv
}

/// Skriptet som låter noderna (`$@`) lita på labbets CA, i sina egna
/// mountnamnrymder. Datorns certifikat kopieras, så att de gäller kvar där.
pub fn trust_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: låter labbets datorer lita på labbets CA i sin egen namnrymd.
set -e
umask 022
ca=/run/natlabb/ca/ca.pem
[ -s "$ca" ] || { echo "Nätlabb: labbets CA saknas" >&2; exit 1; }
h=$(openssl x509 -in "$ca" -noout -hash)
for n in "$@"; do
    case "$n" in
      ""|.|..|*[!A-Za-z0-9_.@:-]*) echo "ogiltigt namn" >&2; exit 1 ;;
    esac
    d="/etc/netns/$n/ssl"
    rm -rf "$d"
    mkdir -p "$d/certs"
    if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
        cp /etc/ssl/certs/ca-certificates.crt "$d/certs/ca-certificates.crt"
    fi
    cat "$ca" >>"$d/certs/ca-certificates.crt"
    cp "$ca" "$d/certs/natlabb-ca.pem"
    ln -s natlabb-ca.pem "$d/certs/$h.0"
    if [ -f /etc/ssl/openssl.cnf ]; then
        cp /etc/ssl/openssl.cnf "$d/openssl.cnf"
    fi
done
"#
}

/// argv som låter de valda noderna lita på CA:n. Tom utan HTTPS i ritningen.
pub fn trust_argv(t: &Topology, wanted: &dyn Fn(NodeId) -> bool) -> Vec<String> {
    // CA:n finns bara på datorn där webbservrarna ligger (se `machines`).
    if !t
        .nodes
        .iter()
        .any(|n| t.is_here(n.id) && n.creates_netns() && n.ns.services.iter().any(enabled))
    {
        return Vec::new();
    }
    let names: Vec<String> = t
        .nodes
        .iter()
        .filter(|n| trusts(n) && wanted(n.id))
        .filter_map(|n| n.netns().map(String::from))
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    let mut argv: Vec<String> = ["sh", "-c", trust_script(), TRUST_NAME]
        .map(String::from)
        .to_vec();
    argv.extend(names);
    argv
}

/// Mappen med nodens egna `/etc/ssl`.
pub fn node_ssl_dir(ns: &str) -> String {
    format!("{}/ssl", crate::dns::resolv_dir(ns))
}

/// Allt som avgör certifikaten: ändras det utfärdas alla om.
pub fn signature(t: &Topology) -> Vec<Consumer> {
    consumers(t, &|_| true)
}

/// Varningar om HTTPS för tjänsten `s`.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if !s.https || crate::zerotrust::is_gateway(s) {
        return out;
    }
    if !supported(s) {
        out.push(
            "HTTPS stöds för webbservrar (Nginx och Apache) och lastbalanserare (HAProxy och Nginx).".into(),
        );
        return out;
    }
    if crate::services::port(s) == HTTPS_PORT {
        out.push("Porten 443 används av HTTPS. Välj en annan port för vanlig HTTP (0 ger port 80).".into());
    }
    if !s.web_cert.is_normal() {
        out.push(format!(
            "Certifikatet är valt till \"{}\", så klienterna ska neka HTTPS-anslutningen.",
            s.web_cert.label()
        ));
    }
    out
}

/// En mening till inspektorn.
pub fn hint() -> &'static str {
    "Svarar också på port 443 med ett certifikat från labbets CA. Labbets datorer litar på CA:n \
     i sin egen namnrymd (/etc/netns), aldrig värddatorn. Konsolen: curl https://namn/"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsRecord, DnsRecordKind, NodeKind, Zone};

    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let web = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(web).unwrap().name = "Web1".into();
        t.node_mut(pc).unwrap().name = "pc1".into();
        let l = t.add_link(web, pc);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.2/24".into(), "fd00::2/64".into()];
        let rec = |kind, name: &str, value: &str| DnsRecord {
            kind,
            name: name.into(),
            value: value.into(),
            priority: 0,
        };
        t.node_mut(pc).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            zones: vec![Zone {
                name: "labb.test".into(),
                records: vec![
                    rec(DnsRecordKind::A, "www", "10.0.0.2"),
                    rec(DnsRecordKind::Cname, "intra", "www"),
                    rec(DnsRecordKind::A, "annan", "10.0.0.9"),
                ],
                ..Zone::default()
            }],
            ..Service::default()
        }];
        t.node_mut(web).unwrap().ns.services = vec![Service {
            https: true,
            ..Service::default()
        }];
        (t, web, pc)
    }

    #[test]
    fn namnen_i_certifikatet() {
        let (mut t, web, _) = lab();
        let n = t.node(web).unwrap();
        let s = sans(&t, n, &n.ns.services[0]);
        assert_eq!(
            s,
            "DNS:web1.natlabb,DNS:intra.labb.test,DNS:www.labb.test,IP:10.0.0.2,IP:fd00::2"
        );
        assert!(sans_ok(&s));
        t.node_mut(web).unwrap().ns.services[0].web_cert = WebCert::WrongName;
        let n = t.node(web).unwrap();
        assert_eq!(sans(&t, n, &n.ns.services[0]), "DNS:fel-web1.natlabb");
        for bad in [
            "",
            "DNS:a b",
            "IP:x",
            "DNS:a.,IP:10.0.0.1",
            "email:a@b",
            "DNS:a\nIP:1",
        ] {
            assert!(!sans_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn ett_skript_for_hela_labbet() {
        let (t, web, _) = lab();
        let a = pki_argv(&t, &|_| true, &|_| true);
        assert_eq!(&a[..5], ["sh", "-c", pki_script(), PKI_NAME, "0"]);
        assert_eq!(a.len(), 8);
        assert_eq!(a[6], "normal");
        // Skriptet har samma CA-del som IPsec-skriptet och skriver aldrig nycklar till utdata.
        let ca =
            &crate::ipsec_cert::pki_script()[crate::ipsec_cert::pki_script().find("t=$(mktemp").unwrap()..];
        let ca = &ca[..ca.find("dirs=\"\"").unwrap()];
        assert!(pki_script().contains(ca));
        let trust = trust_argv(&t, &|_| true);
        assert_eq!(&trust[3..], [TRUST_NAME, "Web1", "pc1"]);
        assert!(trust_script().contains("/etc/netns/$n/ssl"));
        // Utan HTTPS: inga kommandon.
        let mut plain = t.clone();
        plain.node_mut(web).unwrap().ns.services[0].https = false;
        assert!(pki_argv(&plain, &|_| true, &|_| true).is_empty());
        assert!(trust_argv(&plain, &|_| true).is_empty());
    }

    #[test]
    fn vilka_som_litar_och_varningar() {
        let (mut t, web, pc) = lab();
        assert!(trusts(t.node(web).unwrap()) && trusts(t.node(pc).unwrap()));
        t.node_mut(pc).unwrap().ns.services[0].kind = ServiceKind::Mail;
        assert!(!trusts(t.node(pc).unwrap()));
        let mut s = Service {
            https: true,
            port: 443,
            web_cert: WebCert::Expired,
            ..Service::default()
        };
        assert_eq!(problems(&s).len(), 2);
        s.engine = ServiceEngine::Dnsmasq;
        assert_eq!(problems(&s).len(), 1);
        assert!(!enabled(&s));
    }

    #[test]
    fn gamla_filer_andras_inte() {
        let json = serde_json::to_string(&Service::default()).unwrap();
        assert!(!json.contains("https") && !json.contains("web_cert"), "{json}");
        let s: Service = serde_json::from_str(r#"{"https":true,"web_cert":"unknown-ca"}"#).unwrap();
        assert_eq!(s.web_cert, WebCert::UnknownCa);
    }
}
