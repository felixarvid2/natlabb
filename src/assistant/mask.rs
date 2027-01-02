//! Hemligheter i ritningen får aldrig lämna datorn till en AI, varken till den
//! inbyggda assistenten eller till en extern klient (`natlabb mcp`). Fälten
//! töms i ritningen (`[dold]`), värdena stryks ur all annan text, och `[dold]`
//! i en ändring blir det riktiga värdet igen (externa klienter) eller nekas
//! (assistenten).

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde_json::Value;

use super::redact::Redactor;
use crate::control::{self, Edit, Response};
use crate::model::Topology;

/// Det som står i stället för en hemlighet.
pub const HIDDEN: &str = "[dold]";

/// Kortare värden än så stryks inte ur löpande text (de träffar vanliga ord);
/// fälten töms ändå. `natlabb` är standardlösenordet och ingen hemlighet.
const MIN_LEN: usize = 4;

/// Varje fält som kan bära ett lösenord, en nyckel eller fri text med
/// sådana. Rapporten använder samma lista och lägger till egen text som en AI
/// ska kunna se och ändra (webbsida, IDS-mönster, IPsec-förslag). Nya sådana
/// fält läggs till här och i labbet `lab_with_secrets`; testet `inga_nya_falt_glomda` säger till.
fn each_secret(t: &mut Topology, f: &mut dyn FnMut(&mut String)) {
    each_password(t, f);
    for n in &mut t.nodes {
        for s in &mut n.ns.services {
            f(&mut s.sql);
        }
        f(&mut n.vm.extra_args);
        for c in &mut n.container.command {
            f(c);
        }
    }
    f(&mut t.notes);
}

/// Fälten som är lösenord och nycklar (inte fri text).
fn each_password(t: &mut Topology, f: &mut dyn FnMut(&mut String)) {
    for c in t.nodes.iter_mut().flat_map(|n| &mut n.mka.chains) {
        f(&mut c.cak);
    }
    for m in t.links.iter_mut().filter_map(|l| l.macsec.as_mut()) {
        f(&mut m.cak);
        f(&mut m.cak_b);
    }
    for c in &mut t.clusters {
        f(&mut c.token);
    }
    for n in &mut t.nodes {
        for p in &mut n.ns.portals {
            for c in &mut p.codes {
                f(&mut c.code);
            }
            for a in &mut p.accounts {
                f(&mut a.password);
            }
        }
        if let Some(p) = &mut n.ns.phone {
            f(&mut p.password);
        }
        if let Some(c) = &mut n.ns.iot {
            f(&mut c.password);
        }
        for u in &mut n.ssh.users {
            f(&mut u.password);
        }
        f(&mut n.ssh.enable_secret);
        for s in n.ssh.aaa.tacacs.iter_mut().chain(&mut n.ssh.aaa.radius) {
            f(&mut s.key);
        }
        for s in &mut n.ns.services {
            if let Some(a) = &mut s.ad {
                f(&mut a.admin_password);
            }
            f(&mut s.tacacs.key);
            for u in &mut s.tacacs.users {
                f(&mut u.password);
            }
            for v in [
                &mut s.db_password,
                &mut s.ipsec_psk,
                &mut s.radius_secret,
                &mut s.community,
            ] {
                f(v);
            }
            for a in &mut s.accounts {
                f(&mut a.password);
            }
        }
        for x in crate::vrf::bgp_instances_mut(n).flat_map(|b| &mut b.neighbors) {
            f(&mut x.password);
        }
        if let Some(d) = &mut n.switch.dot1x {
            f(&mut d.secret);
        }
        if let Some(i) = &mut n.ns.routing.isis {
            f(&mut i.password);
        }
        for g in &mut n.ns.hsrp {
            f(&mut g.password);
        }
        if let Some(m) = &mut n.ns.routing.mpls {
            f(&mut m.password);
        }
        if let Some(c) = &mut n.ns.pppoe {
            f(&mut c.password);
        }
        for a in n.ns.pppoe_server.iter_mut().flat_map(|s| &mut s.accounts) {
            f(&mut a.password);
        }
        if let Some(a) = &mut n.ns.ap {
            f(&mut a.password);
            for s in &mut a.extra {
                f(&mut s.password);
            }
            if let Some(r) = &mut a.radius {
                f(&mut r.secret);
            }
        }
        for g in &mut n.ns.gre {
            f(&mut g.psk);
        }
        if let Some(d) = &mut n.ns.dmvpn {
            f(&mut d.password);
            f(&mut d.psk);
        }
        f(&mut n.vm.password);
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
}

/// Hur många lösenord och nycklar i ritningen som är egna (inte standardvärdet `natlabb`).
pub fn own_passwords(t: &Topology) -> usize {
    let mut t = t.clone();
    let mut n = 0;
    each_password(&mut t, &mut |v| n += usize::from(!v.is_empty() && v != "natlabb"));
    n
}

/// Tömmer alla hemliga fält helt (se `crate::skydd::without_secrets`).
pub fn clear(t: &mut Topology) {
    each_secret(t, &mut |v| v.clear());
}

/// Namnen på det i ritningen som har ett lösenord eller en nyckel: enheter
/// (även för inloggningen i en kabelände) och kluster.
pub fn with_passwords(t: &Topology) -> Vec<String> {
    let any = |mut one: Topology| {
        let mut found = false;
        each_password(&mut one, &mut |v| found |= !v.is_empty());
        found
    };
    let mut out = Vec::new();
    for n in &t.nodes {
        let node = any(Topology {
            nodes: vec![n.clone()],
            ..Default::default()
        });
        let end = t.links.iter().flat_map(|l| [&l.a, &l.b]).any(|e| {
            let login = |p: Option<&String>| p.is_some_and(|p| !p.is_empty());
            e.node == n.id
                && (login(e.iface.eap.as_ref().map(|x| &x.password))
                    || login(e.iface.wifi.as_ref().map(|x| &x.password)))
        });
        if node || end {
            out.push(n.name.clone());
        }
    }
    for c in t.clusters.iter().filter(|c| !c.token.is_empty()) {
        out.push(c.name.clone());
    }
    out
}

/// Byter alla egna lösenord och nycklar mot `natlabb`, lika i båda ändar.
pub fn replace_passwords(t: &mut Topology) {
    each_password(t, &mut |v| {
        if !v.is_empty() {
            *v = "natlabb".into();
        }
    });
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

/// Rensar svar till en AI. Minns alla hemligheter som setts, så att även de
/// som tagits bort ur ritningen stryks.
#[derive(Default)]
pub struct Masker {
    seen: Mutex<BTreeSet<String>>,
}

impl Masker {
    /// `found` är hemligheterna i ritningen (och i det byggda nätet) nu.
    pub fn response(
        &self,
        r: &mut Response,
        found: Vec<String>,
        redactor: &Redactor,
    ) -> serde_json::Result<()> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.extend(found);
        // Ritningen: töm fälten innan något annat.
        if let Some(t) = r.data.get_mut("topology") {
            match serde_json::from_value::<Topology>(t.clone()) {
                Ok(mut topo) => {
                    seen.extend(secrets(&topo));
                    topology(&mut topo);
                    *t = serde_json::to_value(topo)?;
                }
                // Hellre ingen ritning än en orensad.
                Err(_) => *t = Value::Null,
            }
        }
        let known: Vec<String> = seen.iter().cloned().collect();
        drop(seen);
        r.message = text(&r.message, &known, redactor);
        json(&mut r.data, &known, redactor);
        Ok(())
    }
}

fn is_masked(s: &str) -> bool {
    s.contains(HIDDEN) || s.contains("[REDACTED")
}

/// Sätter tillbaka det sparade värdet i `field` om det är den maskering som
/// klienten fick av just det värdet.
fn put_back(field: &mut String, stored: Option<&str>, known: &[String], redactor: &Redactor) {
    if let Some(s) = stored.filter(|s| !s.is_empty())
        && is_masked(field)
        && (field == HIDDEN || *field == text(s, known, redactor))
    {
        *field = s.to_string();
    }
}

fn restore_one(t: &Topology, e: &mut Edit, known: &[String], redactor: &Redactor) {
    let back = |f: &mut String, s: Option<&str>| put_back(f, s, known, redactor);
    match e {
        Edit::SetCluster {
            cluster,
            token: Some(token),
            ..
        } => back(
            token,
            t.clusters
                .iter()
                .find(|c| &c.name == cluster)
                .map(|c| c.token.as_str()),
        ),
        Edit::SetPortals { device, portals } => {
            let Some(n) = t.nodes.iter().find(|n| &n.name == device) else {
                return;
            };
            for p in portals {
                let Some(old) = n.ns.portals.iter().find(|o| o.iface == p.iface) else {
                    continue;
                };
                // Koderna har inget namn: platsen i listan avgör vilken det var.
                for (i, c) in p.codes.iter_mut().enumerate() {
                    back(&mut c.code, old.codes.get(i).map(|o| o.code.as_str()));
                }
                for a in &mut p.accounts {
                    let old = old.accounts.iter().find(|o| o.user == a.user);
                    back(&mut a.password, old.map(|o| o.password.as_str()));
                }
            }
        }
        Edit::SetDevice {
            name,
            nft,
            command,
            service_db_password,
            ipsec_psk,
            ipsec_proposal,
            service_radius_secret,
            service_community,
            service_sql,
            service_page,
            service_accounts,
            service_ids_rules,
            bgp_neighbors,
            vrf_routing,
            isis,
            mpls,
            hsrp,
            dot1x_secret,
            pppoe,
            pppoe_server,
            gre,
            dmvpn,
            ap,
            phone_password,
            iot_password,
            service_admin_password,
            ..
        } => {
            let Some(n) = t.nodes.iter().find(|n| &n.name == name) else {
                return;
            };
            let services = &n.ns.services;
            // Den första tjänsten som har något i fältet.
            let first = |get: fn(&crate::model::Service) -> &String| {
                services
                    .iter()
                    .map(get)
                    .find(|v| !v.is_empty())
                    .map(String::as_str)
            };
            for (field, stored) in [
                (service_db_password, first(|s| &s.db_password)),
                (ipsec_psk, first(|s| &s.ipsec_psk)),
                (ipsec_proposal, first(|s| &s.ipsec_proposal)),
                (service_radius_secret, first(|s| &s.radius_secret)),
                (service_community, first(|s| &s.community)),
                (service_sql, first(|s| &s.sql)),
                (service_page, first(|s| &s.page)),
                (dot1x_secret, n.switch.dot1x.as_ref().map(|d| d.secret.as_str())),
                (nft, Some(n.ns.nft.as_str())),
                (phone_password, n.ns.phone.as_ref().map(|p| p.password.as_str())),
                (iot_password, n.ns.iot.as_ref().map(|c| c.password.as_str())),
                (
                    service_admin_password,
                    n.ns.services
                        .iter()
                        .find_map(|s| s.ad.as_ref())
                        .map(|c| c.admin_password.as_str()),
                ),
            ] {
                if let Some(f) = field {
                    back(f, stored);
                }
            }
            for (i, c) in command.iter_mut().flatten().enumerate() {
                back(c, n.container.command.get(i).map(String::as_str));
            }
            for a in service_accounts.iter_mut().flatten() {
                let old = services
                    .iter()
                    .flat_map(|s| &s.accounts)
                    .find(|o| o.name == a.name);
                back(&mut a.password, old.map(|o| o.password.as_str()));
            }
            if let (Some(c), Some(o)) = (pppoe, &n.ns.pppoe) {
                back(&mut c.password, Some(&o.password));
            }
            for a in pppoe_server.iter_mut().flat_map(|s| &mut s.accounts) {
                let mut old = n.ns.pppoe_server.iter().flat_map(|s| &s.accounts);
                let old = old.find(|o| o.name == a.name);
                back(&mut a.password, old.map(|o| o.password.as_str()));
            }
            if let (Some(a), Some(o)) = (ap, &n.ns.ap) {
                back(&mut a.password, Some(&o.password));
                if let Some(r) = &mut a.radius {
                    back(&mut r.secret, o.radius.as_ref().map(|r| r.secret.as_str()));
                }
                for s in &mut a.extra {
                    let old = o.extra.iter().find(|x| x.ssid == s.ssid);
                    back(&mut s.password, old.map(|x| x.password.as_str()));
                }
            }
            if let Some(d) = dmvpn {
                let old = n.ns.dmvpn.as_ref();
                back(&mut d.password, old.map(|o| o.password.as_str()));
                back(&mut d.psk, old.map(|o| o.psk.as_str()));
            }
            for g in gre.iter_mut().flatten() {
                let old = n.ns.gre.iter().find(|o| o.name == g.name);
                back(&mut g.psk, old.map(|o| o.psk.as_str()));
            }
            for r in service_ids_rules.iter_mut().flatten() {
                let old = services
                    .iter()
                    .flat_map(|s| &s.ids_rules)
                    .find(|o| o.name == r.name);
                back(&mut r.pattern, old.map(|o| o.pattern.as_str()));
            }
            for x in bgp_neighbors.iter_mut().flatten() {
                let old = n.ns.routing.bgp.iter().flat_map(|b| &b.neighbors);
                let old = old.clone().find(|o| o.address == x.address.trim());
                back(&mut x.password, old.map(|o| o.password.as_str()));
            }
            if let Some(m) = mpls {
                let old = n.ns.routing.mpls.as_ref().map(|m| m.password.as_str());
                back(&mut m.password, old);
            }
            for g in hsrp.iter_mut().flatten() {
                let old =
                    n.ns.hsrp
                        .iter()
                        .find(|o| o.iface == g.iface.trim() && o.group == g.group);
                back(&mut g.password, old.map(|o| o.password.as_str()));
            }
            if let Some(control::IsisSet::Config(c)) = isis {
                let old = n.ns.routing.isis.as_ref().map(|i| i.password.as_str());
                back(&mut c.password, old);
            }
            for v in vrf_routing.iter_mut().flatten() {
                let old = n.ns.routing.vrfs.iter().filter(|o| o.vrf == v.vrf);
                let old = old.filter_map(|o| o.bgp.as_ref()).flat_map(|b| &b.neighbors);
                for x in v.bgp.iter_mut().flat_map(|b| &mut b.neighbors) {
                    let old = old.clone().find(|o| o.address == x.address.trim());
                    back(&mut x.password, old.map(|o| o.password.as_str()));
                }
            }
        }
        Edit::SetMacsec {
            device,
            iface,
            cak,
            local_cak,
            ..
        } => {
            let Some(n) = t.nodes.iter().find(|n| &n.name == device) else {
                return;
            };
            if let Ok((link, _)) = control::find_end(t, n.id, iface)
                && let Some(l) = t.link(link)
                && let Some(m) = &l.macsec
            {
                let own = if l.a.node == n.id || m.cak_b.is_empty() {
                    &m.cak
                } else {
                    &m.cak_b
                };
                if let Some(k) = cak {
                    back(k, Some(m.cak.as_str()));
                }
                if let Some(k) = local_cak {
                    back(k, Some(own.as_str()));
                }
            }
        }
        Edit::SetKeyChain {
            device, name, cak, ..
        } => {
            let old = t.nodes.iter().find(|n| &n.name == device);
            if let Some(k) = cak {
                let old = old.and_then(|n| n.mka.chains.iter().find(|c| &c.name == name));
                back(k, old.map(|c| c.cak.as_str()));
            }
        }
        Edit::SetInterface {
            device,
            iface,
            dot1x_password,
            wifi_password,
            ..
        } => {
            let Some(n) = t.nodes.iter().find(|n| &n.name == device) else {
                return;
            };
            if let Ok((link, is_a)) = control::find_end(t, n.id, iface)
                && let Some(l) = t.link(link)
            {
                let end = if is_a { &l.a } else { &l.b };
                if let Some(p) = dot1x_password {
                    back(p, end.iface.eap.as_ref().map(|e| e.password.as_str()));
                }
                if let Some(p) = wifi_password {
                    back(p, end.iface.wifi.as_ref().map(|w| w.password.as_str()));
                }
            }
        }
        _ => {}
    }
}

/// Byter maskeringarna i en extern klients ändringar mot de riktiga värdena,
/// ändring för ändring (en senare ändring kan gälla en omdöpt enhet). En
/// maskering som inte hör till något sparat värde är ett fel.
pub fn restore(t: &Topology, edits: &mut [Edit], redactor: &Redactor) -> Result<(), String> {
    let mut work = t.clone();
    for (i, e) in edits.iter_mut().enumerate() {
        let known = secrets(&work);
        restore_one(&work, e, &known, redactor);
        keep_passwords(&work, std::slice::from_mut(e));
        if is_masked(&serde_json::to_string(e).unwrap_or_default()) {
            return Err(format!(
                "Ändring {} innehåller {HIDDEN} eller [REDACTED] som inte hör till något sparat värde. Det är \
                 maskeringar, inte värden: utelämna fältet eller skriv det nya värdet. Inget ändrades.",
                i + 1
            ));
        }
        // Går ändringen inte att göra säger programmet det sedan.
        let _ = control::apply_edit(&mut work, e);
    }
    Ok(())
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
        // Ett konto utan lösenord i en ny portallista behåller sitt.
        if let Edit::SetPortals { device, portals } = e
            && let Some(n) = t.nodes.iter().find(|n| &n.name == device)
        {
            for p in portals.iter_mut() {
                let old = n.ns.portals.iter().find(|o| o.iface == p.iface);
                for a in p.accounts.iter_mut().filter(|a| a.password.is_empty()) {
                    if let Some(o) = old.and_then(|o| o.accounts.iter().find(|o| o.user == a.user)) {
                        a.password = o.password.clone();
                    }
                }
            }
        }
        let Edit::SetDevice {
            name,
            service_accounts,
            bgp_neighbors,
            vrf_routing,
            pppoe,
            pppoe_server,
            gre,
            dmvpn,
            ap,
            isis,
            mpls,
            hsrp,
            ssh,
            service_tacacs,
            ..
        } = e
        else {
            continue;
        };
        let Some(n) = t.nodes.iter().find(|n| &n.name == name) else {
            continue;
        };
        let keep = |v: &mut String, old: &str| {
            if v.is_empty() || v == HIDDEN {
                *v = old.to_string();
            }
        };
        if let Some(new) = service_tacacs {
            let old = n.ns.services.iter().find(|s| crate::aaa::service::is_tacacs(s));
            if let Some(old) = old.map(|s| &s.tacacs) {
                keep(&mut new.key, &old.key);
                for u in &mut new.users {
                    if let Some(o) = old.users.iter().find(|o| o.name == u.name) {
                        keep(&mut u.password, &o.password);
                    }
                }
            }
        }
        if let Some(s) = ssh {
            if let Some(aaa) = &mut s.aaa {
                for (new, old) in [
                    (&mut aaa.tacacs, &n.ssh.aaa.tacacs),
                    (&mut aaa.radius, &n.ssh.aaa.radius),
                ] {
                    for server in new {
                        if let Some(o) = old.iter().find(|o| o.name == server.name) {
                            keep(&mut server.key, &o.key);
                        }
                    }
                }
            }
            for u in s.users.iter_mut().flatten() {
                if let Some(o) = n.ssh.users.iter().find(|o| o.name == u.name) {
                    // Den som bara har en nyckel har inget lösenord att behålla.
                    if u.keys.is_empty() {
                        u.keys = o.keys.clone();
                    }
                    keep(&mut u.password, &o.password);
                }
            }
            if let Some(v) = s.enable_secret.as_mut().filter(|v| *v == HIDDEN) {
                keep(v, &n.ssh.enable_secret);
            }
        }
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
        if let (Some(d), Some(o)) = (dmvpn.as_mut(), &n.ns.dmvpn) {
            if d.ipsec && d.psk.is_empty() {
                d.psk = o.psk.clone();
            }
            if d.password.is_empty() {
                d.password = o.password.clone();
            }
        }
        for g in gre.iter_mut().flatten().filter(|g| g.ipsec && g.psk.is_empty()) {
            if let Some(o) = n.ns.gre.iter().find(|o| o.name == g.name.trim()) {
                g.psk = o.psk.clone();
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
        for g in hsrp.iter_mut().flatten().filter(|g| g.password.is_empty()) {
            let old =
                n.ns.hsrp
                    .iter()
                    .find(|o| o.iface == g.iface.trim() && o.group == g.group);
            if let Some(o) = old {
                g.password = o.password.clone();
            }
        }
        if let Some(control::IsisSet::Config(c)) = isis
            && c.password.is_empty()
            && let Some(old) = &n.ns.routing.isis
        {
            c.password = old.password.clone();
        }
        if let Some(m) = mpls.as_mut().filter(|m| m.password.is_empty())
            && let Some(old) = &n.ns.routing.mpls
        {
            m.password = old.password.clone();
        }
        // Grannar i VRF:er, per VRF.
        for v in vrf_routing.iter_mut().flatten() {
            let old = n.ns.routing.vrfs.iter().filter(|o| o.vrf == v.vrf);
            let old = old.filter_map(|o| o.bgp.as_ref()).flat_map(|b| &b.neighbors);
            for x in v
                .bgp
                .iter_mut()
                .flat_map(|b| &mut b.neighbors)
                .filter(|x| x.password.is_empty())
            {
                if let Some(o) = old.clone().find(|o| o.address == x.address.trim()) {
                    x.password = o.password.clone();
                }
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
        let ssh = &mut t.node_mut(sw).unwrap().ssh;
        ssh.users = vec![crate::model::SshUser {
            name: "ada".into(),
            ..Default::default()
        }];
        plant(&mut ssh.users[0].password);
        plant(&mut ssh.enable_secret);
        ssh.aaa.new_model = true;
        for list in [&mut ssh.aaa.tacacs, &mut ssh.aaa.radius] {
            list.push(crate::aaa::Server {
                name: "s".into(),
                address: "10.0.0.5".into(),
                ..Default::default()
            });
            plant(&mut list[0].key);
        }
        let tacacs = t.add_appliance(Appliance::Tacacsserver, [400.0, 500.0]);
        let config = &mut t.node_mut(tacacs).unwrap().ns.services[0].tacacs;
        plant(&mut config.key);
        plant(&mut config.users[0].password);
        plant(&mut crate::k8s::cluster_mut(&mut t, "kluster").token);
        let db = t.add_appliance(Appliance::Databasserver, [100.0, 0.0]);
        let web = t.add_appliance(Appliance::Webbserver, [200.0, 0.0]);
        let gw = t.add_appliance(Appliance::Vpn, [300.0, 0.0]);
        let mail = t.add_appliance(Appliance::Epostserver, [400.0, 100.0]);
        let ldap = t.add_appliance(Appliance::Katalogserver, [400.0, 200.0]);
        let radius = t.add_appliance(Appliance::Radiusserver, [400.0, 300.0]);
        let dc = t.add_appliance(Appliance::Domankontrollant, [400.0, 400.0]);
        let mut ad = crate::ad::AdConfig::default();
        plant(&mut ad.admin_password);
        t.node_mut(dc).unwrap().ns.services[0].ad = Some(Box::new(ad));
        plant(&mut t.node_mut(dc).unwrap().ns.services[0].accounts[0].password);
        for id in [mail, ldap, radius] {
            plant(&mut t.node_mut(id).unwrap().ns.services[0].accounts[0].password);
        }
        plant(&mut t.node_mut(radius).unwrap().ns.services[0].radius_secret);
        plant(&mut t.node_mut(db).unwrap().ns.services[0].db_password);
        plant(&mut t.node_mut(db).unwrap().ns.services[0].sql);
        plant(&mut t.node_mut(gw).unwrap().ns.services[0].ipsec_psk);
        plant(&mut t.node_mut(web).unwrap().ns.services[0].community);
        let mut portal = crate::gastportal::Portal {
            iface: "eth0".into(),
            codes: vec![Default::default()],
            accounts: vec![Default::default()],
            ..Default::default()
        };
        plant(&mut portal.codes[0].code);
        plant(&mut portal.accounts[0].password);
        t.node_mut(gw).unwrap().ns.portals = vec![portal];
        let mut neighbor = crate::frr::BgpNeighbor::default();
        plant(&mut neighbor.password);
        t.node_mut(gw).unwrap().ns.routing.bgp = Some(crate::frr::Bgp {
            neighbors: vec![neighbor],
            ..Default::default()
        });
        let mut neighbor = crate::frr::BgpNeighbor::default();
        plant(&mut neighbor.password);
        let mut isis = crate::isis::Isis::default();
        plant(&mut isis.password);
        t.node_mut(gw).unwrap().ns.routing.isis = Some(isis);
        let mut hsrp = crate::hsrp::HsrpGroup::default();
        plant(&mut hsrp.password);
        t.node_mut(gw).unwrap().ns.hsrp = vec![hsrp];
        let mut mpls = crate::mpls::Mpls::default();
        plant(&mut mpls.password);
        t.node_mut(gw).unwrap().ns.routing.mpls = Some(mpls);
        t.node_mut(gw).unwrap().ns.routing.vrfs = vec![crate::vrf::VrfRouting {
            vrf: "kund".into(),
            bgp: Some(crate::frr::Bgp {
                neighbors: vec![neighbor],
                ..Default::default()
            }),
            ..Default::default()
        }];
        let mut dot1x = Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.99".into(),
            ..Default::default()
        };
        plant(&mut dot1x.secret);
        t.node_mut(sw).unwrap().switch.dot1x = Some(dot1x);
        let mut ap = crate::wifi::ApConfig::default();
        plant(&mut ap.password);
        let mut extra = crate::wifi::Ssid::default();
        plant(&mut extra.password);
        ap.extra.push(extra);
        let mut radius_client = crate::wifi_enterprise::Radius::default();
        plant(&mut radius_client.secret);
        ap.radius = Some(radius_client);
        t.node_mut(web).unwrap().ns.ap = Some(ap);
        let mut tunnel = crate::gre::Gre::default();
        plant(&mut tunnel.psk);
        t.node_mut(gw).unwrap().ns.gre = vec![tunnel];
        let mut dmvpn = crate::dmvpn::Dmvpn::default();
        plant(&mut dmvpn.password);
        plant(&mut dmvpn.psk);
        t.node_mut(gw).unwrap().ns.dmvpn = Some(dmvpn);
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
        let mut chain = crate::macsec::KeyChain::default();
        plant(&mut chain.cak);
        t.node_mut(gw).unwrap().mka.chains = vec![chain];
        let mut macsec = crate::macsec::Macsec::default();
        plant(&mut macsec.cak);
        plant(&mut macsec.cak_b);
        t.link_mut(l).unwrap().macsec = Some(macsec);
        let l = t.add_link(sw, web);
        let mut login = crate::wifi::WifiLogin::default();
        plant(&mut login.password);
        t.link_mut(l).unwrap().b.iface.wifi = Some(login);
        let phone = t.add_appliance(Appliance::Iptelefon, [500.0, 100.0]);
        plant(&mut t.node_mut(phone).unwrap().ns.phone.as_mut().unwrap().password);
        let sensor = t.add_appliance(Appliance::Sensor, [700.0, 100.0]);
        plant(&mut t.node_mut(sensor).unwrap().ns.iot.as_mut().unwrap().password);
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

    /// Fält i modellens strukturer som heter som en hemlighet. Ett nytt
    /// sådant fält får testet att misslyckas tills det antingen maskeras i
    /// `each_secret` (och får en hemlighet i `lab_with_secrets`) eller står
    /// här som öppet.
    #[test]
    fn inga_nya_falt_glomda() {
        const MASKED: [(&str, &str); 30] = [
            ("AdConfig", "admin_password"),
            ("Ssh", "enable_secret"),
            ("SshUser", "password"),
            ("Server", "key"),
            ("TacacsConfig", "key"),
            ("TacacsUser", "password"),
            ("IotConfig", "password"),
            ("PhoneConfig", "password"),
            ("Ssid", "password"),
            ("Cluster", "token"),
            ("ApConfig", "password"),
            ("Dmvpn", "password"),
            ("Dmvpn", "psk"),
            ("Gre", "psk"),
            ("PppoeAccount", "password"),
            ("PppoeClient", "password"),
            ("WifiLogin", "password"),
            ("Radius", "secret"),
            ("Account", "password"),
            ("BgpNeighbor", "password"),
            ("Dot1x", "secret"),
            ("EapLogin", "password"),
            ("HsrpGroup", "password"),
            ("Isis", "password"),
            ("Mpls", "password"),
            ("Service", "community"),
            ("Service", "db_password"),
            ("Service", "ipsec_psk"),
            ("Service", "radius_secret"),
            ("VmConfig", "password"),
        ];
        // Publika nycklar och BGP:s communities är inga hemligheter.
        // IoT-agentens inställningar byggs ur ritningen och sparas inte i den.
        // `Spec` är VM-lösenordets väg till övervakaren över stdin och sparas aldrig.
        const OPEN: [(&str, &str); 9] = [
            // En klients ändring, som `Edit`: maskeras där ändringar maskeras.
            ("SshSettings", "enable_secret"),
            // Publika nycklar.
            ("SshUser", "keys"),
            ("Spec", "password"),
            ("DeviceConfig", "password"),
            ("EngineConfig", "password"),
            ("AzureConfig", "remote_pubkey"),
            ("AwsConfig", "remote_pubkey"),
            ("Rule", "community"),
            ("VpnLive", "public_key"),
        ];
        let name = regex::Regex::new(
            r"^\s*(?:pub )?([a-z0-9_]*(?:password|passwd|secret|psk|community|passphrase|token|key)[a-z0-9_]*)\s*:\s*(?:Option<|Vec<)?String",
        )
        .unwrap();
        let item = regex::Regex::new(r"^pub (?:struct|enum) (\w+)").unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        let voip = std::fs::read_dir(src.join("voip")).unwrap();
        let iot = std::fs::read_dir(src.join("iot")).unwrap();
        let aaa = std::fs::read_dir(src.join("aaa")).unwrap();
        for file in std::fs::read_dir(&src).unwrap().chain(voip).chain(iot).chain(aaa) {
            let file = file.unwrap().path();
            if file.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let (mut serialize, mut current) = (false, None);
            for line in std::fs::read_to_string(&file).unwrap().lines() {
                if line.starts_with("#[derive(") {
                    serialize = line.contains("Serialize");
                } else if let Some(c) = item.captures(line) {
                    // `Edit` är klientens egna ändringar, inte sparade värden.
                    current = (serialize && &c[1] != "Edit").then(|| c[1].to_string());
                    serialize = false;
                } else if line.starts_with('}') {
                    current = None;
                } else if let (Some(s), Some(c)) = (&current, name.captures(line)) {
                    found.insert((s.clone(), c[1].to_string()));
                }
            }
        }
        let expected: BTreeSet<(String, String)> = MASKED
            .iter()
            .chain(&OPEN)
            .map(|(s, f)| (s.to_string(), f.to_string()))
            .collect();
        let new: Vec<_> = found.difference(&expected).collect();
        assert!(new.is_empty(), "nya fält, maskera eller förklara: {new:?}");
        assert!(expected.is_subset(&found), "{found:?}");
        // Varje maskerat fält har en hemlighet i labbet, och töms.
        let (t, _) = lab_with_secrets();
        let plain = serde_json::to_string(&t).unwrap();
        let mut masked = t.clone();
        topology(&mut masked);
        let masked = serde_json::to_string(&masked).unwrap();
        for (_, field) in MASKED {
            assert!(plain.contains(&format!("\"{field}\":\"HEMLIG")), "{field}");
            assert!(masked.contains(&format!("\"{field}\":\"{HIDDEN}\"")), "{field}");
            assert!(!masked.contains(&format!("\"{field}\":\"HEMLIG")), "{field}");
        }
    }

    /// En AI ska kunna läsa och ändra en webbsida, ett IDS-mönster och ett IPsec-förslag.
    #[test]
    fn egen_text_syns() {
        let mut t = Topology::default();
        let web = t.add_appliance(Appliance::Webbserver, [0.0, 0.0]);
        let s = &mut t.node_mut(web).unwrap().ns.services[0];
        s.page = "<h1>Välkommen</h1>".into();
        s.ipsec_proposal = "aes256-sha256-modp2048".into();
        s.ids_rules.push(crate::model::IdsRule {
            name: "regel".into(),
            pattern: "/etc/passwd".into(),
            ..Default::default()
        });
        assert!(secrets(&t).is_empty());
        let mut masked = t.clone();
        topology(&mut masked);
        assert_eq!(masked, t);
        // Ett tömt mönster är en ändring, inte en maskering.
        let mut e: Vec<Edit> = serde_json::from_value(serde_json::json!([
            {"op": "set_device", "name": t.node(web).unwrap().name,
             "service_ids_rules": [{"name": "regel", "pattern": ""}]}
        ]))
        .unwrap();
        keep_passwords(&t, &mut e);
        let Edit::SetDevice {
            service_ids_rules, ..
        } = &e[0]
        else {
            panic!()
        };
        assert_eq!(service_ids_rules.as_ref().unwrap()[0].pattern, "");
    }

    #[test]
    fn maskeringen_blir_det_riktiga_vardet() {
        let (t, _) = lab_with_secrets();
        let r = Redactor::new(&[], &[]).unwrap();
        let mut masked = t.clone();
        topology(&mut masked);
        // Allt som en klient kan skicka tillbaka av det den fick.
        let mut edits = Vec::new();
        for (n, m) in t.nodes.iter().zip(&masked.nodes) {
            let mut e = serde_json::json!({"op": "set_device", "name": n.name});
            if let Some(s) = m.ns.services.first() {
                for (key, v) in [
                    ("service_db_password", &s.db_password),
                    ("ipsec_psk", &s.ipsec_psk),
                    ("ipsec_proposal", &s.ipsec_proposal),
                    ("service_radius_secret", &s.radius_secret),
                    ("service_community", &s.community),
                    ("service_sql", &s.sql),
                    ("service_page", &s.page),
                ] {
                    if !v.is_empty() {
                        e[key] = v.clone().into();
                    }
                }
                if let Some(c) = &s.ad {
                    e["service_admin_password"] = c.admin_password.clone().into();
                }
                if !s.accounts.is_empty() {
                    e["service_accounts"] = serde_json::to_value(&s.accounts).unwrap();
                }
                if !s.ids_rules.is_empty() {
                    e["service_ids_rules"] = serde_json::to_value(&s.ids_rules).unwrap();
                }
            }
            if let Some(p) = &m.ns.phone {
                e["phone_password"] = p.password.clone().into();
            }
            if let Some(c) = &m.ns.iot {
                e["iot_password"] = c.password.clone().into();
            }
            if let Some(b) = &m.ns.routing.bgp {
                e["bgp_neighbors"] = serde_json::to_value(&b.neighbors).unwrap();
            }
            if !m.ns.hsrp.is_empty() {
                e["hsrp"] = serde_json::to_value(&m.ns.hsrp).unwrap();
            }
            if let Some(i) = &m.ns.routing.isis {
                e["isis"] = serde_json::to_value(i).unwrap();
            }
            if let Some(x) = &m.ns.routing.mpls {
                e["mpls"] = serde_json::to_value(x).unwrap();
            }
            if !m.ns.routing.vrfs.is_empty() {
                e["vrf_routing"] = serde_json::to_value(&m.ns.routing.vrfs).unwrap();
            }
            if let Some(c) = &m.ns.pppoe {
                e["pppoe"] = serde_json::to_value(c).unwrap();
            }
            if let Some(c) = &m.ns.pppoe_server {
                e["pppoe_server"] = serde_json::to_value(c).unwrap();
            }
            if let Some(c) = &m.ns.ap {
                e["ap"] = serde_json::to_value(c).unwrap();
            }
            if let Some(d) = &m.ns.dmvpn {
                e["dmvpn"] = serde_json::to_value(d).unwrap();
            }
            if !m.ns.gre.is_empty() {
                e["gre"] = serde_json::to_value(&m.ns.gre).unwrap();
            }
            if let Some(d) = &m.switch.dot1x {
                e["dot1x_secret"] = d.secret.clone().into();
            }
            if !m.container.command.is_empty() {
                e["command"] = m.container.command.clone().into();
            }
            edits.push(serde_json::from_value::<Edit>(e).unwrap());
            if !m.ns.portals.is_empty() {
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_portals", "device": m.name,
                        "portals": m.ns.portals}))
                    .unwrap(),
                );
            }
        }
        for l in &masked.links {
            if let Some(login) = &l.b.iface.wifi {
                let device = &t.node(l.b.node).unwrap().name;
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_interface", "device": device,
                        "iface": l.b.iface.name, "wifi_password": login.password}))
                    .unwrap(),
                );
            }
            if let Some(eap) = &l.b.iface.eap {
                let device = &t.node(l.b.node).unwrap().name;
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_interface", "device": device,
                        "iface": l.b.iface.name, "dot1x_password": eap.password}))
                    .unwrap(),
                );
            }
        }
        let hide_keys = |aaa: &crate::aaa::Aaa| {
            let mut aaa = aaa.clone();
            for s in aaa.tacacs.iter_mut().chain(&mut aaa.radius) {
                s.key = HIDDEN.into();
            }
            serde_json::to_value(aaa).unwrap()
        };
        for n in &t.nodes {
            for s in n.ns.services.iter().filter(|s| crate::aaa::service::is_tacacs(s)) {
                let mut c = s.tacacs.clone();
                c.key = HIDDEN.into();
                for u in &mut c.users {
                    u.password = HIDDEN.into();
                }
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_device", "name": n.name,
                        "service_tacacs": c}))
                    .unwrap(),
                );
            }
        }
        for n in &masked.nodes {
            for c in &n.mka.chains {
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_key_chain", "device": n.name,
                        "name": c.name, "cak": c.cak}))
                    .unwrap(),
                );
            }
        }
        for l in &masked.links {
            if let Some(m) = &l.macsec {
                let device = &t.node(l.b.node).unwrap().name;
                edits.push(
                    serde_json::from_value(serde_json::json!({"op": "set_macsec", "device": device,
                        "iface": l.b.iface.name, "cak": m.cak, "local_cak": m.cak_b}))
                    .unwrap(),
                );
            }
        }
        for n in t.nodes.iter().filter(|n| !n.ssh.is_empty()) {
            let users: Vec<_> = n
                .ssh
                .users
                .iter()
                .map(|u| serde_json::json!({"name": u.name, "password": HIDDEN}))
                .collect();
            edits.push(
                serde_json::from_value(serde_json::json!({"op": "set_device", "name": n.name,
                    "ssh": {"users": users, "enable_secret": HIDDEN, "aaa": hide_keys(&n.ssh.aaa)}}))
                .unwrap(),
            );
        }
        edits.push(
            serde_json::from_value(
                serde_json::json!({"op": "set_cluster", "cluster": "kluster", "token": HIDDEN}),
            )
            .unwrap(),
        );
        assert!(serde_json::to_string(&edits).unwrap().contains(HIDDEN));
        restore(&t, &mut edits, &r).unwrap();
        let out = serde_json::to_string(&edits).unwrap();
        assert!(!out.contains(HIDDEN), "{out}");
        for s in secrets(&t) {
            // Anteckningarna, VM:ens fält och omöjliga fält ändras inte här.
            let skipped = [&t.notes]
                .into_iter()
                .chain(t.nodes.iter().flat_map(|n| [&n.vm.password, &n.vm.extra_args]))
                .any(|v| v == &s);
            assert!(skipped || out.contains(&s), "{s}");
        }
    }

    #[test]
    fn maskering_utan_sparat_varde_nekas() {
        let r = Redactor::new(&[], &[]).unwrap();
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Databasserver, [0.0, 0.0]);
        t.node_mut(id).unwrap().ns.services[0].db_password.clear();
        let name = t.node(id).unwrap().name.clone();
        for bad in [
            serde_json::json!({"op": "set_device", "name": name, "service_db_password": "[dold]"}),
            serde_json::json!({"op": "set_device", "name": name, "gateway": "[dold]"}),
            serde_json::json!({"op": "set_device", "name": name, "nft": "# password=[REDACTED]"}),
            serde_json::json!({"op": "set_device", "name": "finns-inte", "service_sql": "[dold]"}),
            serde_json::json!({"op": "add_device", "kind": "pc", "name": "[dold]"}),
        ] {
            let mut e = vec![serde_json::from_value::<Edit>(bad.clone()).unwrap()];
            assert!(restore(&t, &mut e, &r).is_err(), "{bad}");
        }
        // Även efter ett namnbyte i samma anrop.
        t.node_mut(id).unwrap().ns.services[0].db_password = "gammalt".into();
        let mut edits: Vec<Edit> = serde_json::from_value(serde_json::json!([
            {"op": "rename_device", "name": name, "new_name": "db9"},
            {"op": "set_device", "name": "db9", "service_db_password": "[dold]"}
        ]))
        .unwrap();
        restore(&t, &mut edits, &r).unwrap();
        assert!(matches!(&edits[1], Edit::SetDevice { service_db_password: Some(p), .. } if p == "gammalt"));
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
