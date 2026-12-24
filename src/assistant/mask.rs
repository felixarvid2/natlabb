//! Hemligheter i ritningen får aldrig lämna datorn via den inbyggda
//! AI-assistenten. Fälten töms i ritningen (`[dold]`), värdena stryks ur all
//! annan text, och `[dold]` får inte skrivas tillbaka.

use serde_json::Value;

use super::redact::Redactor;
use crate::control::Edit;
use crate::model::Topology;

/// Det som står i stället för en hemlighet.
pub const HIDDEN: &str = "[dold]";

/// Kortare värden än så stryks inte ur löpande text (de träffar vanliga ord);
/// fälten töms ändå. `natlabb` är standardlösenordet och ingen hemlighet.
const MIN_LEN: usize = 4;

/// Varje fält som kan bära ett lösenord, en nyckel eller fri text med
/// sådana. Nya sådana fält läggs till här, i `report::secrets` och i testet
/// `secrets_never_leave` nedan.
fn each_secret(t: &mut Topology, f: &mut dyn FnMut(&mut String)) {
    for n in &mut t.nodes {
        for s in &mut n.ns.services {
            for v in [
                &mut s.db_password,
                &mut s.ipsec_psk,
                &mut s.radius_secret,
                &mut s.community,
                &mut s.sql,
            ] {
                f(v);
            }
            for a in &mut s.accounts {
                f(&mut a.password);
            }
        }
        for x in n.ns.routing.bgp.iter_mut().flat_map(|b| &mut b.neighbors) {
            f(&mut x.password);
        }
        if let Some(d) = &mut n.switch.dot1x {
            f(&mut d.secret);
        }
        if let Some(c) = &mut n.ns.pppoe {
            f(&mut c.password);
        }
        for a in n.ns.pppoe_server.iter_mut().flat_map(|s| &mut s.accounts) {
            f(&mut a.password);
        }
        if let Some(a) = &mut n.ns.ap {
            f(&mut a.password);
        }
        f(&mut n.vm.password);
        f(&mut n.vm.extra_args);
        for c in &mut n.container.command {
            f(c);
        }
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(e) = &mut ep.iface.eap {
                f(&mut e.password);
            }
            if let Some(w) = &mut ep.iface.wifi {
                f(&mut w.password);
            }
        }
    }
    f(&mut t.notes);
}

/// Tömmer de hemliga fälten.
pub fn topology(t: &mut Topology) {
    each_secret(t, &mut |v| {
        if !v.is_empty() {
            *v = HIDDEN.into();
        }
    });
}

/// De hemliga värdena, att stryka ur text.
pub fn secrets(t: &Topology) -> Vec<String> {
    let mut t = t.clone();
    let mut out = Vec::new();
    each_secret(&mut t, &mut |v| {
        let v = v.trim();
        if v.chars().count() >= MIN_LEN && v != "natlabb" && v != HIDDEN {
            out.push(v.to_string());
        }
    });
    out
}

/// Stryker kända hemliga värden (längst först) och kör sekretessreglerna.
pub fn text(s: &str, secrets: &[String], redactor: &Redactor) -> String {
    let mut known: Vec<&String> = secrets.iter().collect();
    known.sort_by_key(|k| std::cmp::Reverse(k.len()));
    let mut out = s.to_string();
    for k in known {
        out = out.replace(k.as_str(), HIDDEN);
        // Som värdet ser ut inne i en JSON-sträng.
        let escaped = serde_json::to_string(k).unwrap_or_default();
        let escaped = escaped.trim_matches('"');
        if escaped != k {
            out = out.replace(escaped, HIDDEN);
        }
    }
    redactor.redact(&out)
}

/// Rensar varje sträng i ett JSON-värde.
pub fn json(v: &mut Value, secrets: &[String], redactor: &Redactor) {
    match v {
        Value::String(s) => *s = text(s, secrets, redactor),
        Value::Array(a) => a.iter_mut().for_each(|x| json(x, secrets, redactor)),
        Value::Object(o) => o.values_mut().for_each(|x| json(x, secrets, redactor)),
        _ => {}
    }
}

/// Fel om en ändring försöker skriva tillbaka en maskering som värde.
pub fn refuse_hidden(edits: &[Edit]) -> Result<(), String> {
    let s = serde_json::to_string(edits).unwrap_or_default();
    if s.contains(HIDDEN) || s.contains("[REDACTED") {
        return Err(format!(
            "{HIDDEN} och [REDACTED] är maskeringar av hemligheter, inte värden. Utelämna fältet för att \
             behålla det som redan står där, eller be användaren skriva det nya värdet."
        ));
    }
    Ok(())
}

/// AI:n ser aldrig lösenorden, så när den byter ut en kontolista behåller
/// konton som redan finns sitt lösenord om inget nytt anges.
pub fn keep_passwords(t: &Topology, edits: &mut [Edit]) {
    for e in edits {
        let Edit::SetDevice {
            name,
            service_accounts,
            bgp_neighbors,
            pppoe,
            pppoe_server,
            ap,
            ..
        } = e
        else {
            continue;
        };
        let Some(n) = t.nodes.iter().find(|n| &n.name == name) else {
            continue;
        };
        if let Some(c) = pppoe.as_mut().filter(|c| c.password.is_empty())
            && let Some(o) = &n.ns.pppoe
            && o.username == c.username.trim()
        {
            c.password = o.password.clone();
        }
        let old_accounts = n.ns.pppoe_server.iter().flat_map(|s| &s.accounts);
        for a in pppoe_server
            .iter_mut()
            .flat_map(|s| &mut s.accounts)
            .filter(|a| a.password.is_empty())
        {
            if let Some(o) = old_accounts.clone().find(|o| o.name == a.name.trim()) {
                a.password = o.password.clone();
            }
        }
        if let Some(c) = ap.as_mut().filter(|c| c.password.is_empty())
            && let Some(o) = &n.ns.ap
        {
            c.password = o.password.clone();
        }
        // Grannar känns igen på adressen.
        let old = n.ns.routing.bgp.iter().flat_map(|b| &b.neighbors);
        for x in bgp_neighbors
            .iter_mut()
            .flatten()
            .filter(|x| x.password.is_empty())
        {
            if let Some(o) = old.clone().find(|o| o.address == x.address.trim()) {
                x.password = o.password.clone();
            }
        }
        for a in service_accounts.iter_mut().flatten() {
            if !a.password.is_empty() {
                continue;
            }
            if let Some(old) =
                n.ns.services
                    .iter()
                    .flat_map(|s| &s.accounts)
                    .find(|o| o.name == a.name)
            {
                a.password = old.password.clone();
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{Appliance, Dot1x, EapLogin, NodeKind};

    /// Ett labb med alla sorters hemligheter, och listan över dem.
    pub(crate) fn lab_with_secrets() -> (Topology, Vec<String>) {
        let mut t = Topology::default();
        let mut planted = Vec::new();
        let mut plant = |s: &mut String| {
            let v = format!("HEMLIG{:02}x", planted.len());
            *s = v.clone();
            planted.push(v);
        };
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        plant(&mut t.notes);
        let db = t.add_appliance(Appliance::Databasserver, [100.0, 0.0]);
        let web = t.add_appliance(Appliance::Webbserver, [200.0, 0.0]);
        let gw = t.add_appliance(Appliance::Vpn, [300.0, 0.0]);
        let mail = t.add_appliance(Appliance::Epostserver, [400.0, 100.0]);
        let ldap = t.add_appliance(Appliance::Katalogserver, [400.0, 200.0]);
        let radius = t.add_appliance(Appliance::Radiusserver, [400.0, 300.0]);
        for id in [mail, ldap, radius] {
            plant(&mut t.node_mut(id).unwrap().ns.services[0].accounts[0].password);
        }
        plant(&mut t.node_mut(radius).unwrap().ns.services[0].radius_secret);
        plant(&mut t.node_mut(db).unwrap().ns.services[0].db_password);
        plant(&mut t.node_mut(db).unwrap().ns.services[0].sql);
        plant(&mut t.node_mut(gw).unwrap().ns.services[0].ipsec_psk);
        plant(&mut t.node_mut(web).unwrap().ns.services[0].community);
        let mut neighbor = crate::frr::BgpNeighbor::default();
        plant(&mut neighbor.password);
        t.node_mut(gw).unwrap().ns.routing.bgp = Some(crate::frr::Bgp {
            neighbors: vec![neighbor],
            ..Default::default()
        });
        let mut dot1x = Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.99".into(),
            ..Default::default()
        };
        plant(&mut dot1x.secret);
        t.node_mut(sw).unwrap().switch.dot1x = Some(dot1x);
        let mut dial = crate::pppoe::PppoeClient::default();
        plant(&mut dial.password);
        let mut account = crate::pppoe::PppoeAccount::default();
        plant(&mut account.password);
        t.node_mut(gw).unwrap().ns.pppoe = Some(dial);
        t.node_mut(gw).unwrap().ns.pppoe_server = Some(crate::pppoe::PppoeServer {
            accounts: vec![account],
            ..Default::default()
        });
        let l = t.add_link(sw, radius);
        let mut login = EapLogin {
            identity: "anna".into(),
            ..Default::default()
        };
        plant(&mut login.password);
        t.link_mut(l).unwrap().b.iface.eap = Some(login);
        let vm = t.add_node(NodeKind::Vm, [500.0, 0.0]);
        plant(&mut t.node_mut(vm).unwrap().vm.password);
        plant(&mut t.node_mut(vm).unwrap().vm.extra_args);
        let ct = t.add_node(NodeKind::Container, [600.0, 0.0]);
        let mut arg = String::new();
        plant(&mut arg);
        t.node_mut(ct).unwrap().container.command = vec![arg];
        (t, planted)
    }

    #[test]
    fn secrets_never_leave() {
        let (t, planted) = lab_with_secrets();
        let mut masked = t.clone();
        topology(&mut masked);
        let json_text = serde_json::to_string(&masked).unwrap();
        for s in &planted {
            assert!(!json_text.contains(s.as_str()), "{s} i ritningen");
        }
        let r = Redactor::new(&[], &[]).unwrap();
        let found = secrets(&t);
        let message = planted.join(" ");
        let clean = text(&message, &found, &r);
        for s in &planted {
            assert!(!clean.contains(s.as_str()), "{s} i text");
        }
        // Fälten utan hemligheter finns kvar.
        assert!(json_text.contains("10.0.0.99") && json_text.contains("anna"));
    }

    #[test]
    fn dolt_far_inte_skrivas_tillbaka() {
        let e: Edit = serde_json::from_value(serde_json::json!(
            {"op": "set_device", "name": "db", "service_db_password": "[dold]"}
        ))
        .unwrap();
        assert!(refuse_hidden(&[e]).is_err());
        let e: Edit = serde_json::from_value(serde_json::json!(
            {"op": "set_device", "name": "db", "gateway": "10.0.0.1"}
        ))
        .unwrap();
        assert!(refuse_hidden(&[e]).is_ok());
    }

    #[test]
    fn konton_behaller_losenordet() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Epostserver, [0.0, 0.0]);
        let name = t.node(id).unwrap().name.clone();
        t.node_mut(id).unwrap().ns.services[0].accounts[0].password = "gammalt".into();
        let old = t.node(id).unwrap().ns.services[0].accounts[0].name.clone();
        let mut edits = vec![
            serde_json::from_value::<Edit>(serde_json::json!({"op": "set_device", "name": name,
                "service_accounts": [{"name": old}, {"name": "ny"}]}))
            .unwrap(),
        ];
        keep_passwords(&t, &mut edits);
        let Edit::SetDevice {
            service_accounts: Some(a),
            ..
        } = &edits[0]
        else {
            panic!()
        };
        assert_eq!(a[0].password, "gammalt");
        assert!(a[1].password.is_empty());
    }

    #[test]
    fn bgp_grannar_behaller_losenordet() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let name = t.node(id).unwrap().name.clone();
        t.node_mut(id).unwrap().ns.routing.bgp = Some(crate::frr::Bgp {
            neighbors: vec![crate::frr::BgpNeighbor {
                address: "10.0.0.2".into(),
                password: "gammalt".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut edits = vec![
            serde_json::from_value::<Edit>(serde_json::json!({"op": "set_device", "name": name,
                "bgp_neighbors": [{"address": "10.0.0.2", "remote_as": 2},
                                  {"address": "10.0.0.3", "remote_as": 3}]}))
            .unwrap(),
        ];
        keep_passwords(&t, &mut edits);
        let Edit::SetDevice {
            bgp_neighbors: Some(n),
            ..
        } = &edits[0]
        else {
            panic!()
        };
        assert_eq!((n[0].password.as_str(), n[1].password.as_str()), ("gammalt", ""));
    }
}
