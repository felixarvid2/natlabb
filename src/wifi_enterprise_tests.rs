use super::*;
use crate::plan::{self, Plan, PlanOptions};
use crate::validate::{Severity, validate};
use crate::wifi::Security;

fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|t| t.id == "wifi-foretag")
        .unwrap()
        .build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn config_of(t: &Topology, name: &str) -> ApConfig {
    t.node(id(t, name)).unwrap().ns.ap.clone().unwrap()
}

fn lines(p: &Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn messages(t: &Topology) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    problems(t, &mut out);
    out.into_iter()
        .filter(|(_, _, m)| !m.contains("är inte installerat"))
        .map(|(e, _, m)| (e, m))
        .collect()
}

#[test]
fn mallen_ar_giltig_och_allt_godkanns() {
    let t = lab();
    assert!(messages(&t).is_empty(), "{:?}", messages(&t));
    assert!(!validate(&t).iter().any(|p| p.severity == Severity::Error));
    for c in plan::build_plan(&t, &PlanOptions::default()).cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
    for c in plan::teardown_plan(&t).cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
}

#[test]
fn konfigurationerna_kontrollerar_servern_och_ger_vlan() {
    let t = lab();
    let ap = t.node(id(&t, "ap1")).unwrap();
    let c = config_of(&t, "ap1");
    assert_eq!(user_vlans(&t, &c), vec![10, 20]);
    let conf = wifi::hostapd_conf(ap, &c, true);
    for line in [
        "wpa_key_mgmt=WPA-EAP-SHA256\n",
        "ieee80211w=2\n",
        "ieee8021x=1\n",
        "auth_server_addr=10.30.0.10\n",
        "own_ip_addr=10.30.0.251\n",
        "dynamic_vlan=1\n",
        "bridge=wlanbr\n",
    ] {
        assert!(conf.contains(line), "{line}: {conf}");
    }
    assert!(!conf.contains("wpa_passphrase") && !conf.contains("sae_password"));
    assert_eq!(
        vlan_file(&c, 0, &[10, 20]),
        "10 wlan0.10 wlanbr10\n20 wlan0.20 wlanbr\n"
    );
    assert!(vlan_file_ok(&vlan_file(&c, 1, &[10])));
    assert!(!vlan_file_ok("10 eth0 br0\n"));

    let login = t
        .links
        .iter()
        .find_map(|l| l.a.iface.wifi.clone().or_else(|| l.b.iface.wifi.clone()))
        .unwrap();
    let sta = wifi::supplicant_conf("anna-dator", &c, &login, None);
    assert!(sta.contains("ca_cert=\"/run/natlabb/ca/ca.pem\""), "{sta}");
    assert!(sta.contains("domain_match=\"radius.natlabb\""), "{sta}");
    assert!(sta.contains("identity=\"anna\""), "{sta}");
    assert!(
        !sta.contains("anna-hemligt-1") && sta.contains("password=hash:"),
        "{sta}"
    );
}

#[test]
fn radius_far_accesspunkterna_och_certifikat_fran_labbets_ca() {
    let t = lab();
    let radius = t.node(id(&t, "radius1")).unwrap();
    let names: Vec<String> = crate::radius::clients(&t, radius)
        .into_iter()
        .map(|c| c.0)
        .collect();
    assert_eq!(
        names,
        vec![format!("ap{}", id(&t, "ap1")), format!("ap{}", id(&t, "ap2"))]
    );
    let files = crate::radius::files(&t, radius, 0);
    assert!(files[0].1.contains("/tls/web.pem"), "{}", files[0].1);
    let certs = crate::webcert::consumers(&t, &|_| true);
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].3, "DNS:radius.natlabb");
    assert!(crate::webcert::used(&t));

    // Certifikatet finns innan datorerna loggar in.
    let all = lines(&plan::build_plan(&t, &PlanOptions::default()));
    let pos = |what: &str| all.iter().position(|l| l.contains(what)).unwrap();
    assert!(pos(crate::webcert::PKI_NAME) < pos("natlabb-wifi-sta"));
    // Serverns kommandon finns bara i planen när FreeRADIUS finns på datorn.
    if crate::radius::installed() {
        assert!(pos(crate::radius::START_NAME) < pos("natlabb-wifi-sta"));
    }
    assert!(
        all.iter()
            .any(|l| l.contains("ip addr add 10.30.0.251/24 dev br0")),
        "{all:?}"
    );
    for vid in ["wlanbr10", "wlanbr "] {
        assert!(all.iter().any(|l| l.contains(&format!("name {vid}"))), "{vid}");
    }
}

#[test]
fn utan_enterprise_andras_inget() {
    let mut t = lab();
    for name in ["ap1", "ap2"] {
        let n = id(&t, name);
        let c = t.node_mut(n).unwrap().ns.ap.as_mut().unwrap();
        c.security = Security::Wpa3;
    }
    assert!(!involved(&t));
    assert!(!crate::webcert::used(&t));
    let all = lines(&plan::build_plan(&t, &PlanOptions::default()));
    assert!(!all.iter().any(|l| l.contains("ip addr add 10.30.0.251")));
}

#[test]
fn fel_i_uppgifterna_sags_till() {
    let mut t = lab();
    let ap1 = id(&t, "ap1");
    let set = |t: &mut Topology, address: &str, server: &str| {
        let c = t.node_mut(ap1).unwrap().ns.ap.as_mut().unwrap();
        c.radius = Some(Radius {
            address: address.into(),
            server: server.into(),
            secret: String::new(),
        });
    };
    set(&mut t, "", "10.30.0.10");
    assert!(messages(&t).iter().any(|m| m.0 && m.1.contains("behöver")));
    assert!(wifi::ap(t.node(ap1).unwrap()).is_none());
    set(&mut t, "10.30.0.251/24", "10.30.0.99");
    assert!(
        messages(&t)
            .iter()
            .any(|m| m.1.contains("ingen RADIUS-server har"))
    );
    set(&mut t, "10.30.0.251/24", "10.30.0.10");
    let radius = id(&t, "radius1");
    t.node_mut(radius).unwrap().ns.services[0].accounts.remove(0);
    assert!(messages(&t).iter().any(|m| m.1.contains("kontot finns inte")));
}

#[test]
fn andrade_konton_och_accesspunkter_skriver_om_servern() {
    let old = lab();
    let mut new = old.clone();
    let ap2 = id(&new, "ap2");
    new.node_mut(ap2).unwrap().ns.ap.as_mut().unwrap().security = Security::Wpa3;
    let diff = lines(&plan::diff_plan(&old, &new, &PlanOptions::default()));
    assert!(
        !crate::radius::installed() || diff.iter().any(|l| l.contains(crate::radius::SETUP_NAME)),
        "{diff:?}"
    );
    assert!(
        diff.iter().any(|l| l.contains(crate::webcert::PKI_NAME)),
        "{diff:?}"
    );
    let same = lines(&plan::diff_plan(&old, &old, &PlanOptions::default()));
    assert!(
        !same
            .iter()
            .any(|l| l.contains("wifi") || l.contains(crate::radius::SETUP_NAME)),
        "{same:?}"
    );
}

#[test]
fn utskriften_ger_anvandare_och_vlan() {
    let out = "kör\nStation 02:00:00:00:01:00 (on wlan0.10)\n\tauthorized:\tyes\n\
               sta 02:00:00:00:01:00\nuser anna\nvlan 10\n--- logg ---\n";
    let s = wifi::parse_status(out);
    assert_eq!(s.clients.len(), 1);
    assert_eq!(s.clients[0].user.as_deref(), Some("anna"));
    assert_eq!(s.clients[0].vlan, Some(10));
    // Namnet datorn uppger gäller först när servern har godkänt den.
    let s = wifi::parse_status(&out.replace("yes", "no"));
    assert_eq!((s.clients[0].user.as_deref(), s.clients[0].vlan), (None, None));
}

#[test]
fn trunk_utan_otaggat_vlan_sags_till() {
    let mut t = lab();
    for l in &mut t.links {
        l.a.iface.native_vlan = None;
        l.b.iface.native_vlan = None;
    }
    assert!(messages(&t).iter().any(|m| m.1.contains("inget native-VLAN")));
}
