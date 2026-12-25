//! DNSSEC i Bind9: en signerad zon och en resolver som validerar den.
//!
//! Zonerna signeras vid varje bygge med `dnssec-signzone` av ett enda fast
//! skript (`script`): en ny nyckel per zon (ECDSA P-256), signaturer i tio år
//! och `zones/<zon>.zone.signed`, som servern laddar. Den privata nyckeln tas
//! bort direkt efter signeringen. Den sparas alltså aldrig och finns varken i
//! labbfilen, loggen, förhandsgranskningen eller något kommandoargument.
//!
//! Varje validerande server får `dnssec.conf` med en tillitsankare
//! (`trust-anchors`) för varje signerad zon i labbet, och en `forward`-zon till
//! servern som svarar för den. Det finns ingen kedja från förälder till barn
//! (inga DS-poster): varje signerad zon har sitt eget ankare. Allt annat är
//! osignerat för resolvern.
//!
//! "Trasig signatur" signerar zonen med signaturer som redan har gått ut. Den
//! validerande servern svarar då SERVFAIL, men `dig +cd` ger ändå svaret.
//!
//! Eftersom nycklarna inte sparas byggs alla signerande och validerande
//! servrar om när en av dem ändras (se `crate::plan`).

use std::net::IpAddr;

use crate::model::{Node, NodeId, Service, ServiceEngine, ServiceKind, Topology};

/// `$0` i skriptet, så att `allow` känner igen det.
pub const SCRIPT_NAME: &str = "natlabb-dnssec";
/// Filen en validerande server inkluderar.
pub const CONF_FILE: &str = "dnssec.conf";

fn bind(s: &Service) -> bool {
    s.kind == ServiceKind::Dns && s.engine == ServiceEngine::Bind9
}

/// Signerar tjänsten sina zoner?
pub fn signs(s: &Service) -> bool {
    bind(s) && s.dnssec_sign && !crate::dns::zone_names(s).is_empty()
}

/// Validerar tjänsten svar från signerade zoner?
pub fn validates(s: &Service) -> bool {
    bind(s) && s.dnssec_validate
}

/// Finns DNSSEC någonstans i noden?
pub fn involved(n: &Node) -> bool {
    n.ns.services.iter().any(|s| signs(s) || validates(s))
}

/// En signerad zon: namnet och adressen och porten till servern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedZone {
    pub name: String,
    pub node: NodeId,
    pub index: usize,
    pub address: Option<IpAddr>,
    pub port: u16,
}

/// Alla signerade zoner i labbet (den första servern för varje zonnamn).
pub fn signed_zones(t: &Topology) -> Vec<SignedZone> {
    let mut out: Vec<SignedZone> = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        for (i, s) in n.ns.services.iter().enumerate().filter(|(_, s)| signs(s)) {
            let address = s
                .listen
                .parse::<IpAddr>()
                .ok()
                .filter(|a| !a.is_unspecified())
                .or_else(|| crate::services::node_addr(t, n).and_then(|a| a.parse().ok()));
            for name in crate::dns::zone_names(s) {
                if !out.iter().any(|z| z.name == name) {
                    out.push(SignedZone {
                        name,
                        node: n.id,
                        index: i,
                        address,
                        port: crate::services::port(s),
                    });
                }
            }
        }
    }
    out
}

/// Skriptet. `$1` är antalet signerande servrar; för var och en kommer
/// katalogen, `ok` eller `broken`, antalet zoner och zonerna. Sedan för varje
/// validerande server: katalogen, antalet zoner att skicka vidare och för var
/// och en zonen, adressen och porten.
pub fn script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: signerar labbets zoner och ger resolvrarna deras tillitsankare.
set -e
umask 022
mkdir -p /run/natlabb
t=$(mktemp -d /run/natlabb/dnssec.XXXXXX)
trap 'rm -rf "$t"' EXIT
: >"$t/anchors"
s="$1"
shift
while [ "$s" -gt 0 ]; do
    s=$((s - 1))
    d="$1"
    state="$2"
    n="$3"
    shift 3
    if [ "$state" = broken ]; then
        start=$(date -u -d '-30 days' +%Y%m%d%H%M%S)
        end=$(date -u -d '-1 day' +%Y%m%d%H%M%S)
    else
        start=$(date -u -d '-1 day' +%Y%m%d%H%M%S)
        end=$(date -u -d '+10 years' +%Y%m%d%H%M%S)
    fi
    while [ "$n" -gt 0 ]; do
        n=$((n - 1))
        z="$1"
        shift
        rm -rf "$t/keys"
        (umask 077; mkdir "$t/keys")
        k=$(dnssec-keygen -q -K "$t/keys" -a ECDSAP256SHA256 -f KSK -n ZONE "$z")
        dnssec-signzone -P -z -S -K "$t/keys" -d "$t" -o "$z" -s "$start" -e "$end" \
            -f "$d/zones/$z.zone.signed" "$d/zones/$z.zone" >/dev/null
        awk '$3 == "DNSKEY" { key = ""; for (i = 7; i <= NF; i++) key = key $i
            printf "    \"%s\" static-key %s %s %s \"%s\";\n", $1, $4, $5, $6, key }' \
            "$t/keys/$k.key" >>"$t/anchors"
        rm -rf "$t/keys"
    done
done
while [ "$#" -ge 2 ]; do
    d="$1"
    n="$2"
    shift 2
    c="$d/dnssec.conf"
    { echo 'trust-anchors {'; cat "$t/anchors"; echo '};'; } >"$c"
    while [ "$n" -gt 0 ]; do
        n=$((n - 1))
        printf 'zone "%s" { type forward; forward only; forwarders port %s { %s; }; };\n' "$1" "$3" "$2" >>"$c"
        shift 3
    done
done
"#
}

/// argv som signerar zonerna och skriver resolvrarnas filer. Körs efter att
/// DNS-filerna har skrivits och före att servrarna startar. Tom utan DNSSEC
/// i de valda noderna.
pub fn argv(t: &Topology, wanted: &dyn Fn(NodeId) -> bool) -> Vec<String> {
    let zones = signed_zones(t);
    let mut signers: Vec<String> = Vec::new();
    let mut count = 0;
    let mut validators: Vec<String> = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns() && wanted(n.id)) {
        for (i, s) in n.ns.services.iter().enumerate() {
            let dir = || crate::services::paths_of(&n.name, s, i).dir;
            if signs(s) {
                let names = crate::dns::zone_names(s);
                let state = if s.dnssec_broken { "broken" } else { "ok" };
                signers.extend([dir(), state.to_string(), names.len().to_string()]);
                signers.extend(names);
                count += 1;
            }
            if validates(s) {
                let own = crate::dns::zone_names(s);
                let forward: Vec<&SignedZone> = zones
                    .iter()
                    .filter(|z| !own.contains(&z.name) && z.address.is_some())
                    .collect();
                validators.extend([dir(), forward.len().to_string()]);
                for z in forward {
                    validators.extend([
                        z.name.clone(),
                        z.address.map(|a| a.to_string()).unwrap_or_default(),
                        z.port.to_string(),
                    ]);
                }
            }
        }
    }
    if count == 0 && validators.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = ["sh", "-c", script(), SCRIPT_NAME].map(String::from).to_vec();
    out.push(count.to_string());
    out.append(&mut signers);
    out.append(&mut validators);
    out
}

/// Kontrollerar skriptets argument (efter `$0`), för `crate::allow`.
pub fn args_ok(args: &[String]) -> bool {
    let mut a = args.iter().map(String::as_str);
    let Some(signers) = a.next().and_then(|v| v.parse::<usize>().ok()) else {
        return false;
    };
    let zone = |z: &str| !z.ends_with('.') && crate::dns::domain_ok(z);
    for _ in 0..signers.min(1000) {
        let (Some(dir), Some(state), Some(n)) = (a.next(), a.next(), a.next()) else {
            return false;
        };
        let Ok(n) = n.parse::<usize>() else {
            return false;
        };
        if !crate::services::bind_dir_ok(dir) || !matches!(state, "ok" | "broken") || n > 1000 {
            return false;
        }
        for _ in 0..n {
            if !a.next().is_some_and(zone) {
                return false;
            }
        }
    }
    while let Some(dir) = a.next() {
        let Some(n) = a.next().and_then(|v| v.parse::<usize>().ok()) else {
            return false;
        };
        if !crate::services::bind_dir_ok(dir) || n > 1000 {
            return false;
        }
        for _ in 0..n {
            let ok = a.next().is_some_and(zone)
                && a.next().is_some_and(|x| x.parse::<IpAddr>().is_ok())
                && a.next().is_some_and(|p| p.parse::<u16>().is_ok_and(|p| p > 0));
            if !ok {
                return false;
            }
        }
    }
    signers <= 1000
}

/// Allt som avgör signaturerna och ankarna: ändras det byggs servrarna om.
pub fn signature(t: &Topology) -> Vec<String> {
    let a = argv(t, &|_| true);
    a.get(4..).map(<[String]>::to_vec).unwrap_or_default()
}

/// Varningar om DNSSEC för tjänsten `s` på `n`.
pub fn problems(t: &Topology, n: &Node, s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if (s.dnssec_sign || s.dnssec_validate || s.dnssec_broken) && !bind(s) {
        out.push("DNSSEC stöds bara för en DNS-server med Bind9.".into());
        return out;
    }
    if s.dnssec_sign && crate::dns::zone_names(s).is_empty() {
        out.push("Servern har ingen zon att signera.".into());
    }
    if s.dnssec_broken && !signs(s) {
        out.push("Trasig signatur gäller bara en server som signerar en zon.".into());
    } else if s.dnssec_broken {
        out.push(
            "Zonen signeras med utgångna signaturer, så en validerande resolver ska svara SERVFAIL.".into(),
        );
    }
    if validates(s) {
        let zones = signed_zones(t);
        if zones.is_empty() {
            out.push("Ingen zon i labbet är signerad, så det finns inget att validera.".into());
        }
        let own = crate::dns::zone_names(s);
        if zones.iter().any(|z| z.node == n.id && own.contains(&z.name)) {
            out.push(
                "Servern svarar själv för en signerad zon och validerar inte sina egna svar. Fråga en annan resolver."
                    .into(),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Zone};

    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let auth = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let res = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(auth).unwrap().name = "auth".into();
        t.node_mut(res).unwrap().name = "res".into();
        let l = t.add_link(auth, res);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        let dns = |f: &dyn Fn(&mut Service)| {
            let mut s = Service {
                kind: ServiceKind::Dns,
                engine: ServiceEngine::Bind9,
                ..Service::default()
            };
            f(&mut s);
            vec![s]
        };
        t.node_mut(auth).unwrap().ns.services = dns(&|s| {
            s.dnssec_sign = true;
            s.zones = vec![Zone {
                name: "labb.test".into(),
                ..Zone::default()
            }];
        });
        t.node_mut(res).unwrap().ns.services = dns(&|s| s.dnssec_validate = true);
        (t, auth, res)
    }

    #[test]
    fn argumenten() {
        let (mut t, auth, _) = lab();
        let a = argv(&t, &|_| true);
        assert_eq!(&a[..5], ["sh", "-c", script(), SCRIPT_NAME, "1"]);
        assert_eq!(
            &a[5..],
            [
                "/var/cache/bind/natlabb/auth/s0",
                "ok",
                "1",
                "labb.test",
                "/var/cache/bind/natlabb/res/s0",
                "1",
                "labb.test",
                "10.0.0.1",
                "53"
            ]
        );
        assert!(args_ok(&a[4..]));
        t.node_mut(auth).unwrap().ns.services[0].dnssec_broken = true;
        assert_eq!(argv(&t, &|_| true)[6], "broken");
        for (i, bad) in [
            (1, "/tmp/x"),
            (2, "kanske"),
            (4, "a b"),
            (7, "labb.test\"; };"),
            (8, "inte-en-adress"),
            (9, "0"),
        ] {
            let mut x = a[4..].to_vec();
            x[i] = bad.into();
            assert!(!args_ok(&x), "{i} {bad}");
        }
        assert!(!args_ok(&a[4..a.len() - 1]));
        t.node_mut(auth).unwrap().ns.services[0].dnssec_sign = false;
        t.node_mut(auth).unwrap().ns.services[0].dnssec_broken = false;
        assert!(signed_zones(&t).is_empty());
    }

    #[test]
    fn varningar_och_gamla_filer() {
        let (t, auth, res) = lab();
        let n = t.node(res).unwrap();
        assert!(problems(&t, n, &n.ns.services[0]).is_empty());
        let n = t.node(auth).unwrap();
        let mut s = n.ns.services[0].clone();
        s.dnssec_validate = true;
        assert!(problems(&t, n, &s)[0].contains("själv"));
        s.engine = ServiceEngine::Dnsmasq;
        assert!(problems(&t, n, &s)[0].contains("Bind9"));
        let json = serde_json::to_string(&Service::default()).unwrap();
        assert!(!json.contains("dnssec"), "{json}");
    }
}
