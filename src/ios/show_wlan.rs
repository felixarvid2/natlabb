//! `show wlan summary` och `show wireless client summary`: hela labbets
//! trådlösa nät, som från en trådlös kontroller.

use super::*;
use crate::wifi::{self, Security};
use crate::wifi_roam;

fn aps(t: &Topology) -> impl Iterator<Item = (&Node, &wifi::ApConfig)> {
    t.nodes.iter().filter_map(|n| Some((n, wifi::ap(n)?)))
}

fn security(s: Security) -> &'static str {
    match s {
        Security::Wpa2 => "[WPA2][PSK]",
        Security::Wpa3 => "[WPA3][SAE]",
        Security::Open => "[Open]",
        Security::Wpa2Enterprise => "[WPA2][802.1X]",
        Security::Wpa3Enterprise => "[WPA3][802.1X]",
    }
}

pub(in crate::ios) fn summary(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.built.unwrap_or(e.ctx.topo);
    let mut rows = Vec::new();
    for (n, c) in aps(t) {
        for net in c.nets() {
            rows.push(format!(
                "{:<4} {:<24} {:<14} {:<5} {:<12} {:<3} {}{}",
                rows.len() + 1,
                net.ssid,
                security(net.security),
                net.vlan.map_or_else(|| "-".into(), |v| v.to_string()),
                n.name,
                c.channel,
                if c.group().is_empty() { "-" } else { c.group() },
                if c.fast && !c.group().is_empty() {
                    " FT"
                } else {
                    ""
                },
            ));
        }
    }
    text(or_none(
        rows,
        &format!(
            "{:<4} {:<24} {:<14} {:<5} {:<12} {:<3} {}",
            "ID", "SSID", "Security", "VLAN", "AP Name", "Ch", "Mobility Group"
        ),
        "% Det finns ingen accesspunkt.",
    ))
}

pub(in crate::ios) fn clients(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.built.ok_or(NOT_BUILT)?.clone();
    let mut list = Vec::new();
    for (n, _) in aps(&t) {
        for s in wifi::stations(&t, n.id) {
            list.push((n.id, s.node.name.clone(), s.iface.to_string()));
        }
    }
    // Vem som är inloggad vet bara accesspunkterna.
    let enterprise: Vec<(String, String)> = crate::wifi_enterprise::aps(&t)
        .flat_map(|(n, c)| {
            c.nets()
                .iter()
                .filter(|x| x.security.enterprise())
                .map(|x| (n.name.clone(), wifi_roam::bss_iface(x.index)))
                .collect::<Vec<_>>()
        })
        .collect();
    let reads = list
        .iter()
        .map(|(_, name, iface)| wifi::show_argv(name, iface, false))
        .chain(
            enterprise
                .iter()
                .map(|(ap, iface)| wifi::show_argv(ap, iface, true)),
        )
        .collect();
    show(reads, move |out| {
        let mut rows = Vec::new();
        for (i, (linked, name, _)) in list.iter().enumerate() {
            let s = wifi::parse_status(get(out, i)?);
            let (ap, ssid) = match (&s.ssid, &s.bssid) {
                (Some(ssid), bssid) => {
                    // Utan egna BSSID går det bara att vara på accesspunkten i ritningen.
                    let ap = bssid
                        .as_deref()
                        .and_then(|b| wifi_roam::owner(&t, b))
                        .map(|o| o.0)
                        .or_else(|| t.node(*linked).map(|n| n.name.clone()))
                        .unwrap_or_default();
                    (ap, ssid.clone())
                }
                (None, _) => ("-".into(), "-".into()),
            };
            let channel = t
                .nodes
                .iter()
                .find(|n| n.name == ap)
                .and_then(wifi::ap)
                .map_or_else(|| "-".into(), |c| c.channel.to_string());
            rows.push(format!(
                "{name:<12} {ap:<12} {ssid:<24} {channel:<3} {:<5} {}",
                s.signal.map_or_else(|| "-".into(), |v| v.to_string()),
                if s.ssid.is_some() { "Run" } else { "Idle" }
            ));
        }
        let mut table = or_none(
            rows,
            &format!(
                "{:<12} {:<12} {:<24} {:<3} {:<5} {}",
                "Client", "AP Name", "SSID", "Ch", "RSSI", "State"
            ),
            "% Det finns ingen trådlös dator.",
        );
        if !enterprise.is_empty() {
            let mut users = Vec::new();
            for (i, (ap, _)) in enterprise.iter().enumerate() {
                for c in wifi::parse_status(get(out, list.len() + i)?).clients {
                    if let Some(user) = c.user {
                        let vlan = c.vlan.map_or_else(|| "-".into(), |v| v.to_string());
                        users.push(format!("{:<12} {:<18} {user:<20} {vlan}", ap, c.mac));
                    }
                }
            }
            table.push_str("\n\n");
            table.push_str(&or_none(
                users,
                &format!(
                    "{:<12} {:<18} {:<20} {}",
                    "AP Name", "MAC Address", "User Name", "VLAN"
                ),
                "% Ingen är inloggad.",
            ));
        }
        Ok(table)
    })
}
