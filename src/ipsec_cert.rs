//! Certifikat för IPsec-gatewayer: en egen certifikatutfärdare (CA) per labb
//! och en nyckel och ett certifikat per gateway.
//!
//! Ett enda fast skript (`pki_script`) körs som root vid varje bygge, före
//! gatewayerna startas. Det skapar CA:n i en tillfällig katalog under
//! `/run/natlabb` (tmpfs, bara root), utfärdar certifikaten rakt in i varje
//! gatewaytjänsts `swanctl/`-katalog och tar bort den tillfälliga katalogen.
//! CA:ns privata nyckel sparas alltså aldrig. Nycklarna (ECDSA P-256) ligger
//! bara i tjänstekatalogen (0700, filerna 0600), aldrig i labbfilen, loggen,
//! förhandsgranskningen eller något verktygssvar.
//!
//! Eftersom en ändring av en IPsec-gateway bygger om alla IPsec-gatewayer
//! (se `crate::plan`) får båda sidorna av en tunnel alltid certifikat från
//! samma CA.
//!
//! Identiteten (IKE-ID och certifikatets SAN) är `<enhet>.natlabb`.

use crate::model::{IpsecAuth, IpsecCert, Node, NodeId, Service, Topology};

/// `$0` i skriptet som skapar CA:n och certifikaten, så att `allow` känner igen det.
pub const PKI_NAME: &str = "natlabb-ipsec-pki";
/// Gatewayens certifikat under `swanctl/x509/`.
pub const CERT_FILE: &str = "gw.pem";
/// CA-certifikatet under `swanctl/x509ca/`.
pub const CA_FILE: &str = "ca.pem";
/// Domänen i identiteterna.
const DOMAIN: &str = "natlabb";

/// Ordet som skriptet får för tillståndet. Fel identitet syns i själva
/// identiteten, så den utfärdas som ett vanligt certifikat.
pub(crate) fn state_word(c: IpsecCert) -> &'static str {
    match c {
        IpsecCert::Normal | IpsecCert::WrongIdentity => "normal",
        IpsecCert::Expired => "expired",
        IpsecCert::WrongCa => "wrongca",
        IpsecCert::Revoked => "revoked",
    }
}

/// Är `s` ett av orden som skriptet förstår?
pub fn state_ok(s: &str) -> bool {
    matches!(s, "normal" | "expired" | "wrongca" | "revoked")
}

/// Enhetens namn som en del av ett domännamn.
pub(crate) fn label(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(50)
        .collect();
    if clean.is_empty() { "gateway".into() } else { clean }
}

/// Identiteten som den andra sidan väntar sig av enheten `name`.
pub fn expected_identity(name: &str) -> String {
    format!("{}.{DOMAIN}", label(name))
}

/// Identiteten som enheten `name` faktiskt får i sitt certifikat.
pub fn identity(name: &str, s: &Service) -> String {
    if s.ipsec_cert == IpsecCert::WrongIdentity {
        format!("fel-{}.{DOMAIN}", label(name))
    } else {
        expected_identity(name)
    }
}

/// Är `i` en identitet som skriptet får? Går in i certifikatets SAN och ämne.
pub fn identity_ok(i: &str) -> bool {
    i.strip_suffix(".natlabb").is_some_and(|l| {
        !l.is_empty()
            && l.len() <= 60
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    })
}

/// Den gemensamma början för labbets certifikatskript: en tillfällig katalog,
/// labbets CA och en annan CA (för felaktiga certifikat). Delas med
/// `crate::webcert`, så att hela labbet har en CA.
macro_rules! ca_setup {
    () => {
        r#"t=$(mktemp -d /run/natlabb/ipsec-pki.XXXXXX)
trap 'rm -rf "$t"' EXIT
export OPENSSL_CONF="$t/openssl.cnf"
export NL_CA="$t/ca"
cat >"$OPENSSL_CONF" <<'EOF'
[ca]
default_ca = natlabb
[natlabb]
database = $ENV::NL_CA/index
new_certs_dir = $ENV::NL_CA/new
serial = $ENV::NL_CA/serial
crlnumber = $ENV::NL_CA/crlnumber
default_md = sha256
default_crl_days = 3650
unique_subject = no
policy = policy
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
[policy]
organizationName = optional
commonName = supplied
[req]
distinguished_name = dn
[dn]
[ca_ext]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
stamp() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
genkey() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }
mkca() {
    export NL_CA="$1"
    mkdir -p "$1/new"
    : >"$1/index"
    echo 01 >"$1/serial"
    echo 01 >"$1/crlnumber"
    genkey "$1/ca.key"
    openssl req -new -key "$1/ca.key" -subj "/O=Natlabb/CN=$2" -out "$1/ca.csr"
    openssl ca -batch -notext -selfsign -keyfile "$1/ca.key" -in "$1/ca.csr" -extensions ca_ext \
        -startdate "$(stamp '-3 years')" -enddate "$(stamp '+10 years')" -out "$1/ca.pem"
}
mkca "$t/ca" "Natlabb labb-CA"
mkca "$t/other" "Natlabb annan CA"
"#
    };
}

/// Kroppen i slingan som utfärdar en gateways certifikat (`$1`-`$3`).
macro_rules! issue_gateway {
    () => {
        r#"    d="$1"
    id="$2"
    state="$3"
    shift 3
    mkdir -p "$d/swanctl/private" "$d/swanctl/x509" "$d/swanctl/x509ca" "$d/swanctl/x509crl"
    chmod 700 "$d" "$d/swanctl" "$d/swanctl/private"
    genkey "$d/swanctl/private/gw.key"
    openssl req -new -key "$d/swanctl/private/gw.key" -subj "/O=Natlabb/CN=$id" -out "$t/gw.csr"
    ca="$t/ca"
    start="-1 day"
    end="+2 years"
    if [ "$state" = expired ]; then
        start="-2 years"
        end="-1 day"
    fi
    if [ "$state" = wrongca ]; then
        ca="$t/other"
    fi
    printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nauthorityKeyIdentifier=keyid\n' "$id" >"$t/ext"
    export NL_CA="$ca"
    openssl ca -batch -notext -cert "$ca/ca.pem" -keyfile "$ca/ca.key" -in "$t/gw.csr" -extfile "$t/ext" \
        -startdate "$(stamp "$start")" -enddate "$(stamp "$end")" -out "$d/swanctl/x509/gw.pem"
    if [ "$state" = revoked ]; then
        openssl ca -cert "$ca/ca.pem" -keyfile "$ca/ca.key" -revoke "$d/swanctl/x509/gw.pem"
    fi
    cp "$t/ca/ca.pem" "$d/swanctl/x509ca/ca.pem"
    dirs="$dirs $d"
"#
    };
}

/// Spärrlistan, som skrivs när alla certifikat är utfärdade.
macro_rules! write_crl {
    () => {
        r#"export NL_CA="$t/ca"
openssl ca -gencrl -cert "$t/ca/ca.pem" -keyfile "$t/ca/ca.key" -out "$t/ca.crl"
for d in $dirs; do
    cp "$t/ca.crl" "$d/swanctl/x509crl/ca.crl"
done
"#
    };
}

pub(crate) use {ca_setup, issue_gateway, write_crl};

/// Skriptet: för varje gateway tre argument (tjänstekatalog, identitet,
/// tillstånd). Privata nycklar skrivs bara till filer, aldrig till utdata.
pub fn pki_script() -> &'static str {
    concat!(
        r#"#!/bin/sh
# Nätlabb: skapar labbets certifikatutfärdare och gatewayernas nycklar och certifikat.
set -e
umask 077
mkdir -p /run/natlabb
"#,
        ca_setup!(),
        r#"dirs=""
while [ "$#" -ge 3 ]; do
"#,
        issue_gateway!(),
        "done\n",
        write_crl!()
    )
}

/// Gatewayerna i `t` som loggar in med certifikat och har en tunnel.
pub fn gateways<'a>(t: &'a Topology, wanted: &dyn Fn(NodeId) -> bool) -> Vec<(&'a Node, usize)> {
    t.nodes
        .iter()
        .filter(|n| wanted(n.id))
        .filter_map(|n| crate::ipsec::service_index(n).map(|i| (n, i)))
        .filter(|(n, i)| {
            n.ns.services[*i].ipsec_auth == IpsecAuth::Certificate
                && !crate::ipsec::peers(t, n, *i, &[]).is_empty()
        })
        .collect()
}

/// argv som skapar CA:n och certifikaten för gatewayerna. Tom när ingen
/// gateway använder certifikat.
pub fn pki_argv(t: &Topology, wanted: &dyn Fn(NodeId) -> bool) -> Vec<String> {
    let gws = gateways(t, wanted);
    if gws.is_empty() {
        return Vec::new();
    }
    let mut argv: Vec<String> = ["sh", "-c", pki_script(), PKI_NAME].map(String::from).to_vec();
    for (n, i) in gws {
        let s = &n.ns.services[i];
        argv.push(crate::services::paths_of(&n.name, s, i).dir);
        argv.push(identity(&n.name, s));
        argv.push(state_word(s.ipsec_cert).to_string());
    }
    argv
}

/// Varför tunneln mellan `a` och `b` inte går att förhandla, enligt
/// inställningarna. `None` när inget i autentiseringen hindrar den.
pub fn auth_problem(a: (&str, &Service), b: (&str, &Service)) -> Option<String> {
    let cert = |s: &Service| s.ipsec_auth == IpsecAuth::Certificate;
    if cert(a.1) != cert(b.1) {
        let (with, without) = if cert(a.1) { (a.0, b.0) } else { (b.0, a.0) };
        return Some(format!(
            "{with} loggar in med certifikat men {without} med delad nyckel, så IKE-förhandlingen \
             avvisas"
        ));
    }
    if !cert(a.1) {
        return None;
    }
    let out: Vec<String> = [a, b]
        .iter()
        .filter_map(|(name, s)| {
            let what = match s.ipsec_cert {
                IpsecCert::Normal => return None,
                IpsecCert::Expired => "har gått ut".to_string(),
                IpsecCert::WrongCa => "är signerat av en annan CA än labbets".to_string(),
                IpsecCert::Revoked => "är spärrat i CA:ns spärrlista (CRL)".to_string(),
                IpsecCert::WrongIdentity => format!(
                    "är utfärdat för fel identitet ({} i stället för {})",
                    identity(name, s),
                    expected_identity(name)
                ),
            };
            Some(format!("certifikatet på {name} {what}"))
        })
        .collect();
    (!out.is_empty()).then(|| format!("{}, så den andra sidan nekar inloggningen", out.join(" och ")))
}

/// Vad listskriptet visar om certifikaten och charons logg.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub fingerprint: String,
    /// CA-certifikatet (offentligt) i PEM.
    pub ca_pem: String,
}

/// Läser raderna `NATLABB-CERT` och `NATLABB-CA` ur listskriptets utskrift.
pub fn cert_info(output: &str) -> Option<CertInfo> {
    let mut out = CertInfo::default();
    for l in output.lines() {
        if let Some(v) = l.strip_prefix("NATLABB-CA ") {
            out.ca_pem.push_str(v);
            out.ca_pem.push('\n');
        } else if let Some(v) = l.strip_prefix("NATLABB-CERT ") {
            let Some((key, value)) = v.split_once('=') else {
                continue;
            };
            let value = value.trim().to_string();
            match key.trim() {
                "subject" => out.subject = value,
                "issuer" => out.issuer = value,
                "notAfter" => out.not_after = value,
                k if k.to_ascii_lowercase().contains("fingerprint") => out.fingerprint = value,
                _ => {}
            }
        }
    }
    (!out.subject.is_empty()).then_some(out)
}

/// Den senaste orsaken i charons logg till att inloggningen misslyckades, på
/// svenska. `output` är listskriptets utskrift (raderna `NATLABB-LOG`).
pub fn failure_reason(output: &str) -> Option<String> {
    let lines: Vec<&str> = output
        .lines()
        .filter_map(|l| l.strip_prefix("NATLABB-LOG "))
        .collect();
    // Den egna kontrollen av den andra sidan säger mer än den andra sidans nekande.
    let has = |needle: &str| lines.iter().any(|l| l.contains(needle));
    let reason = if has("certificate was revoked") {
        "den andra sidans certifikat är spärrat (CRL)"
    } else if has("subject certificate invalid") || has("certificate is not valid") {
        "den andra sidans certifikat har gått ut eller gäller inte än"
    } else if has("no issuer certificate found") {
        "den andra sidans certifikat är signerat av en CA som inte finns här"
    } else if has("constraint check failed") || has("no matching peer config found") {
        "den andra sidan har en annan identitet eller inloggningsmetod än väntat"
    } else if has("signature verification failed") || has("MAC mismatched") {
        "den delade nyckeln eller signaturen stämmer inte"
    } else if has("received NO_PROPOSAL_CHOSEN") {
        "den andra sidan godtog inget krypteringsförslag"
    } else if has("received AUTHENTICATION_FAILED") {
        "den andra sidan nekade inloggningen (se dess logg för orsaken)"
    } else {
        return None;
    };
    Some(reason.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServiceEngine, ServiceKind};

    fn svc(auth: IpsecAuth, cert: IpsecCert) -> Service {
        Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            ipsec_auth: auth,
            ipsec_cert: cert,
            ..Service::default()
        }
    }

    #[test]
    fn identiteter() {
        let s = svc(IpsecAuth::Certificate, IpsecCert::Normal);
        assert_eq!(identity("Gw Ett", &s), "gw-ett.natlabb");
        assert_eq!(identity("åke", &s), "-ke.natlabb");
        let wrong = svc(IpsecAuth::Certificate, IpsecCert::WrongIdentity);
        assert_eq!(identity("gw1", &wrong), "fel-gw1.natlabb");
        for i in ["gw1.natlabb", "fel-gw_1.natlabb"] {
            assert!(identity_ok(i), "{i}");
        }
        for i in [
            "",
            ".natlabb",
            "gw1",
            "a b.natlabb",
            "a/CN=x.natlabb",
            "A.natlabb",
        ] {
            assert!(!identity_ok(i), "{i:?}");
        }
        assert!(state_ok("revoked") && !state_ok("wrong-identity"));
    }

    #[test]
    fn forvantade_fel() {
        let ok = svc(IpsecAuth::Certificate, IpsecCert::Normal);
        let psk = svc(IpsecAuth::Psk, IpsecCert::Normal);
        assert_eq!(auth_problem(("a", &ok), ("b", &ok)), None);
        assert_eq!(auth_problem(("a", &psk), ("b", &psk)), None);
        assert!(
            auth_problem(("a", &ok), ("b", &psk))
                .unwrap()
                .contains("delad nyckel")
        );
        for (c, text) in [
            (IpsecCert::Expired, "gått ut"),
            (IpsecCert::WrongCa, "annan CA"),
            (IpsecCert::Revoked, "spärrat"),
            (IpsecCert::WrongIdentity, "fel-b.natlabb"),
        ] {
            let bad = svc(IpsecAuth::Certificate, c);
            let p = auth_problem(("a", &ok), ("b", &bad)).unwrap();
            assert!(p.contains(text) && p.contains("på b"), "{p}");
        }
    }

    #[test]
    fn listskriptets_utskrift() {
        let out = "NATLABB-CERT subject=O = Natlabb, CN = gw1.natlabb\n\
                   NATLABB-CERT issuer=O = Natlabb, CN = Natlabb labb-CA\n\
                   NATLABB-CERT notAfter=Dec 24 10:00:00 2028 GMT\n\
                   NATLABB-CERT sha256 Fingerprint=AB:CD\n\
                   NATLABB-CA -----BEGIN CERTIFICATE-----\n\
                   NATLABB-CA -----END CERTIFICATE-----\n\
                   NATLABB-LOG 09[IKE] received AUTHENTICATION_FAILED notify error\n";
        let i = cert_info(out).unwrap();
        assert!(i.subject.contains("gw1.natlabb") && i.issuer.contains("labb-CA"));
        assert_eq!(i.fingerprint, "AB:CD");
        assert!(i.not_after.contains("2028"));
        assert!(i.ca_pem.starts_with("-----BEGIN") && i.ca_pem.ends_with("-----\n"));
        assert!(failure_reason(out).unwrap().contains("nekade"));
        assert_eq!(cert_info("inget"), None);
        assert_eq!(failure_reason("NATLABB-LOG allt bra"), None);
    }
}
