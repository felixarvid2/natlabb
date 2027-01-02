//! Labbrapporten: en fristående HTML-fil om ett nät, som går att skriva ut till PDF.
//!
//! Filen har bilden som inbäddad SVG och sin stil i `<style>`; inga skript och inga hämtningar.
//!
//! Lösenord och nycklar får aldrig med. Rapporten bygger därför bara på uttryckligen valda fält
//! (en tillåtlista): ett nytt fält i modellen syns inte förrän det läggs till här. Fritext som
//! kan innehålla vad som helst (anteckningar, webbsidor, SQL, QEMU-argument, containerkommandon,
//! IDS-mönster) tas aldrig med, nft-reglerna rensas på kommentarer och texter, och felsökningens
//! meddelanden rensas från modellens hemligheter. Alla värden HTML-kodas.

use std::fmt::Write;
use std::net::IpAddr;
use std::path::Path;

use anyhow::Context;

use crate::export::{self, SvgOpts, SvgTheme, xml_escape as esc};
use crate::i18n::{english, tr, trf, trl};
use crate::model::{Link, Node, NodeKind, Service, ServiceKind, Topology, VlanMode};
use crate::{firewall, pathtrace, validate};

pub(crate) const STYLE: &str = "\
body{font-family:sans-serif;color:#1c2430;background:#fff;max-width:960px;margin:24px auto;padding:0 16px;line-height:1.4}
h1{margin-bottom:4px}h2{border-bottom:2px solid #d8dde5;padding-bottom:3px;margin-top:28px}h3{margin-bottom:4px}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:13px}
th,td{border:1px solid #c8ced8;padding:3px 7px;text-align:left;vertical-align:top;overflow-wrap:break-word}
th{background:#eef1f5}.muted{color:#667085}svg{max-width:100%;height:auto;border:1px solid #c8ced8}
pre{background:#f4f6f8;border:1px solid #c8ced8;padding:8px;font-size:12px;white-space:pre-wrap}
@page{size:A4;margin:14mm}
@media print{body{margin:0;max-width:none;padding:0}h2,h3{break-after:avoid}tr,figure{break-inside:avoid}
th{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
";

/// Hela rapporten. `created` är datumet som skrivs under rubriken.
pub fn html(t: &Topology, created: &str) -> String {
    let title = if t.name.trim().is_empty() {
        "Nätlabb"
    } else {
        t.name.trim()
    };
    let mut o = String::new();
    let head = trf(format!(
        "<!DOCTYPE html>\n<html lang=\"sv\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Labbrapport: {title}</title>\n<style>\n{STYLE}</style>\n</head>\n<body>\n\
         <h1>{title}</h1>\n<p class=\"muted\">Labbrapport från Nätlabb, skapad {created}. \
         Lösenord och nycklar tas inte med.</p>\n",
        title = esc(title),
        created = esc(created),
    ));
    if english() {
        o.push_str(&head.replacen("lang=\"sv\"", "lang=\"en\"", 1));
    } else {
        o.push_str(&head);
    }
    figure(&mut o, t);
    devices(&mut o, t);
    addresses(&mut o, t);
    vlans(&mut o, t);
    routing(&mut o, t);
    dhcp(&mut o, t);
    firewalls(&mut o, t);
    access_lists(&mut o, t);
    services(&mut o, t);
    telephony(&mut o, t);
    iot_devices(&mut o, t);
    industry(&mut o, t);
    kubernetes(&mut o, t);
    diagnosis(&mut o, t);
    o.push_str("</body>\n</html>\n");
    o
}

/// Skriver rapporten till `out`. Labbfilen `lab` skrivs aldrig över.
pub fn write(t: &Topology, out: &Path, lab: Option<&Path>) -> anyhow::Result<()> {
    write_with_recording(t, out, lab, None)
}

/// Avsnitt som bara tas med när man ber om dem.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Extra {
    /// Näten med gateway och DHCP-område (adressplanen).
    pub nets: bool,
    /// De enda felpunkterna (se [`crate::vadhanderom`]).
    pub weak_points: bool,
}

fn extra_sections(t: &Topology, extra: Extra) -> String {
    let mut o = String::new();
    if extra.nets {
        let rows: Vec<Vec<String>> = crate::adressplan::current(t)
            .iter()
            .map(|r| {
                let c = crate::adressplan::cells(r);
                vec![
                    c[0].clone(),
                    c[1].clone(),
                    c[3].clone(),
                    c[5].clone(),
                    c[6].clone(),
                    c[7].clone(),
                ]
            })
            .collect();
        let mut b = String::new();
        table(
            &mut b,
            &[
                tr("Nät"),
                tr("Adresser"),
                tr("Gateway"),
                tr("Enheter"),
                tr("Användbara"),
                tr("DHCP-område"),
            ],
            &rows,
        );
        section(&mut o, tr("Adressplan"), b);
    }
    if extra.weak_points {
        let never = std::sync::atomic::AtomicBool::new(false);
        let w = crate::vadhanderom::weak_points(t, &|_, _| {}, &never).unwrap_or_default();
        let rows: Vec<Vec<String>> = w
            .points
            .iter()
            .map(|p| {
                vec![
                    trl(&p.part).into_owned(),
                    p.pairs.to_string(),
                    p.services.to_string(),
                ]
            })
            .collect();
        let mut b = String::new();
        table(&mut b, &[tr("Del"), tr("Par"), tr("Tjänster")], &rows);
        for n in &w.notes {
            let _ = writeln!(b, "<p class=\"muted\">{}</p>", esc(&trl(n)));
        }
        section(&mut o, tr("Enda felpunkter"), b);
    }
    o
}

/// Som [`write`], med händelserna ur inspelningen `recording` sist.
pub fn write_with_recording(
    t: &Topology,
    out: &Path,
    lab: Option<&Path>,
    recording: Option<&str>,
) -> anyhow::Result<()> {
    write_with(t, out, lab, recording, Extra::default())
}

/// Som [`write_with_recording`], med de valbara avsnitten `extra`.
pub fn write_with(
    t: &Topology,
    out: &Path,
    lab: Option<&Path>,
    recording: Option<&str>,
    extra: Extra,
) -> anyhow::Result<()> {
    let same = |a: &Path, b: &Path| {
        a == b
            || matches!(
                (std::fs::canonicalize(a), std::fs::canonicalize(b)),
                (Ok(a), Ok(b)) if a == b
            )
    };
    if lab.is_some_and(|l| same(l, out)) {
        anyhow::bail!("Rapporten får inte skriva över labbfilen.");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut text = html(t, &crate::exam::local_time(now));
    let more = extra_sections(t, extra);
    if !more.is_empty()
        && let Some(at) = text.rfind("</body>")
    {
        text.insert_str(at, &more);
    }
    // Labbtesterna med det senast sparade utfallet.
    let saved = lab.map(|l| crate::labbtest::state::load(&crate::labbtest::state::path_of(l)));
    if let Some(part) = lab_tests(t, saved.as_ref())
        && let Some(at) = text.rfind("</body>")
    {
        text.insert_str(at, &part);
    }
    // Sparade feltest som användaren har valt att ta med.
    if let Some(lab) = lab {
        let saved = crate::faulttest::load_saved(lab)?;
        if let Some(part) = fault_tests(&saved)
            && let Some(at) = text.rfind("</body>")
        {
            text.insert_str(at, &part);
        }
    }
    if let Some(name) = recording {
        let lab = lab.context("Spara ritningen först, inspelningarna ligger bredvid den.")?;
        let rec = crate::inspelning::Recording::load(&crate::inspelning::path_of(lab, name)?)?;
        if let Some(at) = text.rfind("</body>") {
            let part = recorded_events(&rec, t);
            text.insert_str(at, &part);
        }
    }
    std::fs::write(out, text).with_context(|| format!("kunde inte skriva {}", out.display()))
}

/// Avsnittet med händelserna i en inspelning. Filen kan ha ändrats för hand,
/// så hemligheterna i ritningen stryks en gång till.
fn recorded_events(rec: &crate::inspelning::Recording, t: &Topology) -> String {
    let secrets = crate::assistant::mask::secrets(t);
    let mut o = format!("<h2>{}</h2>\n", tr("Händelser i inspelningen"));
    let _ = writeln!(
        o,
        "<p>{}, {}</p>",
        esc(&crate::journal::fmt_time(rec.header.start)),
        esc(&crate::inspelning::clock(rec.duration))
    );
    o.push_str("<table>\n");
    for e in &rec.events {
        let mut text = trl(&e.text).into_owned();
        for s in &secrets {
            text = text.replace(s.as_str(), crate::assistant::mask::HIDDEN);
        }
        let _ = writeln!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&crate::inspelning::clock(e.t)),
            esc(tr(e.kind.label())),
            esc(&text)
        );
    }
    o.push_str("</table>\n");
    o
}

/// Avsnittet om labbtesterna: vad som ska gälla och hur det gick senast.
fn lab_tests(t: &Topology, saved: Option<&crate::labbtest::state::Saved>) -> Option<String> {
    if t.tests.is_empty() {
        return None;
    }
    let rows: Vec<Vec<String>> = t
        .tests
        .iter()
        .take(crate::labbtest::MAX_TESTS)
        .map(|x| {
            let last = saved.and_then(|s| {
                s.results
                    .iter()
                    .find(|r| r.id == x.id && r.text == x.check.text())
            });
            let outcome = match last {
                _ if !x.enabled => tr("avstängt").to_string(),
                Some(r) => tr(r.status.label()).to_string(),
                None => tr("inte kört").to_string(),
            };
            let why = last
                .map(|r| {
                    r.details()
                        .iter()
                        .map(|(w, p)| format!("{}: {} {}", tr(w), tr(p.status.label()), trl(&p.why)))
                        .collect::<Vec<_>>()
                        .join(". ")
                })
                .unwrap_or_default();
            vec![trl(&x.title()).into_owned(), outcome, why]
        })
        .collect();
    let mut o = format!("<h2>{}</h2>\n", tr("Labbtester"));
    if let Some(when) = saved.map(|s| s.time).filter(|w| *w > 0) {
        let when = esc(&crate::exam::local_time(when));
        let _ = writeln!(o, "<p>{}</p>", trf(format!("Senast körda {when}.")));
    }
    table(&mut o, &[tr("Test"), tr("Utfall"), tr("Detaljer")], &rows);
    Some(o)
}

/// Avsnittet om feltest, om någon sparad körning ska med.
fn fault_tests(saved: &[crate::faulttest::Saved]) -> Option<String> {
    let chosen: Vec<_> = saved.iter().filter(|s| s.in_report).collect();
    if chosen.is_empty() {
        return None;
    }
    let mut o = format!("<h2>{}</h2>\n", tr("Feltest"));
    for s in chosen {
        let run = &s.run;
        let _ = writeln!(o, "<h3>{}</h3>", esc(&s.name));
        let faults: Vec<_> = run.faults.iter().map(|f| trl(f)).collect();
        let line = trf(format!(
            "<p>{} i {} s, {}.</p>",
            esc(&faults.join(tr(" och "))),
            run.seconds,
            esc(&crate::exam::local_time(s.when))
        ));
        let _ = writeln!(o, "{line}");
        let rows: Vec<Vec<String>> = run
            .directions
            .iter()
            .map(|d| {
                vec![
                    trl(&d.title()).into_owned(),
                    trf(format!("{} av {}", d.lost, d.sent)),
                    d.duplicates.to_string(),
                    seconds(d.outage),
                    tr(if d.returned { "ja" } else { "nej" }).to_string(),
                ]
            })
            .collect();
        table(
            &mut o,
            &[
                tr("Riktning"),
                tr("Förlorade paket"),
                tr("Dubbletter"),
                tr("Avbrott"),
                tr("Tillbaka trots felet"),
            ],
            &rows,
        );
        for v in &run.verdict {
            let _ = writeln!(o, "<p>{}</p>", esc(&trl(v)));
        }
    }
    Some(o)
}

/// Sekunder med en decimal, med decimalkomma på svenska.
fn seconds(s: f64) -> String {
    let s = format!("{s:.1} s");
    if english() { s } else { s.replace('.', ",") }
}

// ---------------------------------------------------------------- tillåtna värden

/// En IPv4- eller IPv6-adress, med eller utan prefix, eller `default`. Allt annat lämnas bort.
fn addr(s: &str) -> Option<String> {
    let s = s.trim();
    if s == "default" {
        return Some(s.to_string());
    }
    let ip = match s.split_once('/') {
        Some((ip, len)) => {
            len.parse::<u8>().ok().filter(|l| *l <= 128)?;
            ip
        }
        None => s,
    };
    ip.parse::<IpAddr>().ok()?;
    Some(s.to_string())
}

/// Ett värd-, domän- eller gränssnittsnamn, eller en adress.
fn name(s: &str) -> Option<String> {
    let s = s.trim();
    let ok =
        !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_alphanumeric() || "._-@*:/".contains(c));
    ok.then(|| s.to_string())
}

fn addrs(list: &[String]) -> String {
    list.iter().filter_map(|a| addr(a)).collect::<Vec<_>>().join(", ")
}

fn names(list: &[String]) -> String {
    list.iter().filter_map(|a| name(a)).collect::<Vec<_>>().join(", ")
}

// ---------------------------------------------------------------- tabeller

/// En tabell; inget skrivs om den saknar rader. Cellerna är ren text och kodas här.
pub(crate) fn table(o: &mut String, head: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        return;
    }
    o.push_str("<table>\n<thead><tr>");
    for h in head {
        let _ = write!(o, "<th>{}</th>", esc(h));
    }
    o.push_str("</tr></thead>\n<tbody>\n");
    for r in rows {
        o.push_str("<tr>");
        for c in r {
            let _ = write!(o, "<td>{}</td>", esc(c));
        }
        o.push_str("</tr>\n");
    }
    o.push_str("</tbody>\n</table>\n");
}

fn section(o: &mut String, title: &str, body: String) {
    let _ = writeln!(o, "<h2>{}</h2>", esc(title));
    if body.is_empty() {
        o.push_str(tr("<p class=\"muted\">Inget att visa.</p>\n"));
    } else {
        o.push_str(&body);
    }
}

fn kind_label(n: &Node) -> &'static str {
    if n.appliance.is_none() {
        tr(n.kind.label())
    } else {
        tr(n.appliance.label())
    }
}

fn node_name(t: &Topology, id: u32) -> String {
    t.node(id).map(|n| n.name.clone()).unwrap_or_default()
}

// ---------------------------------------------------------------- avsnitten

fn figure(o: &mut String, t: &Topology) {
    let svg = export::to_svg(
        t,
        &SvgOpts {
            theme: SvgTheme::Light,
            ..SvgOpts::default()
        },
    );
    // Inbäddad SVG behöver varken XML-deklaration eller namnrymd.
    let svg =
        svg.find("<svg")
            .map_or("", |i| &svg[i..])
            .replacen(" xmlns=\"http://www.w3.org/2000/svg\"", "", 1);
    let _ = write!(
        o,
        "<h2>{}</h2>\n<figure style=\"margin:0\">\n{svg}\n</figure>\n",
        tr("Ritning")
    );
}

fn devices(o: &mut String, t: &Topology) {
    let rows: Vec<Vec<String>> = t
        .nodes
        .iter()
        .map(|n| {
            let cables = t.links_of(n.id).count();
            vec![n.name.clone(), kind_label(n).to_string(), cables.to_string()]
        })
        .collect();
    let mut b = String::new();
    table(&mut b, &[tr("Enhet"), tr("Typ"), tr("Kablar")], &rows);
    section(o, tr("Enheter"), b);
}

fn vlan_text(m: &VlanMode, native: Option<u16>) -> String {
    match m {
        VlanMode::None => String::new(),
        VlanMode::Access(v) => format!("access {v}"),
        VlanMode::Trunk(ids) => {
            let ids: Vec<String> = ids.iter().map(u16::to_string).collect();
            let native = native.map(|v| trf(format!(", otaggat {v}"))).unwrap_or_default();
            format!("trunk {}{native}", ids.join(","))
        }
    }
}

/// Kabelns två ändar, var och en med sin motpart.
fn ends(l: &Link) -> [(&crate::model::Endpoint, &crate::model::Endpoint); 2] {
    [(&l.a, &l.b), (&l.b, &l.a)]
}

fn ifname(t: &Topology, ep: &crate::model::Endpoint, peer: &crate::model::Endpoint) -> String {
    t.placement(ep, peer)
        .map(|p| p.ifname)
        .unwrap_or_else(|| ep.iface.name.clone())
}

fn addresses(o: &mut String, t: &Topology) {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for n in &t.nodes {
        for l in &t.links {
            for (ep, peer) in ends(l) {
                // VM-, kort- och Azure-sidan har inget eget gränssnitt.
                if ep.node != n.id || n.kind.is_single_iface() {
                    continue;
                }
                let port = ifname(t, ep, peer);
                let to = format!("{} ({})", node_name(t, peer.node), ifname(t, peer, ep));
                let mut address = addrs(&ep.iface.addrs);
                if ep.iface.dhcp {
                    address = tr("hämtas med DHCP").into();
                }
                if !ep.iface.auto6.is_off() {
                    let auto = trf(format!("IPv6 med {}", ep.iface.auto6.label()));
                    if !address.is_empty() {
                        address.push_str(", ");
                    }
                    address.push_str(&auto);
                }
                let state = if ep.iface.up { "" } else { tr("avstängt") };
                let vlan = vlan_text(&ep.iface.vlan, ep.iface.native_vlan);
                // En switchport utan VLAN syns redan från den andra änden.
                if n.kind.is_switch() && vlan.is_empty() && address.is_empty() && state.is_empty() {
                    continue;
                }
                rows.push(vec![
                    n.name.clone(),
                    port.clone(),
                    address,
                    vlan,
                    to.clone(),
                    state.into(),
                ]);
                for s in &ep.iface.vlans {
                    rows.push(vec![
                        n.name.clone(),
                        s.name(&port),
                        addrs(&s.addrs),
                        format!("VLAN {}", s.vid),
                        to.clone(),
                        state.into(),
                    ]);
                }
            }
        }
        let guest = match n.kind {
            NodeKind::Vm => addrs(&crate::vmsys::guest_addrs(t, n)),
            NodeKind::Azure => addrs(&n.azure.addrs),
            NodeKind::Aws => addrs(&n.aws.addrs),
            _ => String::new(),
        };
        if !guest.is_empty() {
            rows.push(vec![
                n.name.clone(),
                tr("gästen").into(),
                guest,
                String::new(),
                String::new(),
                String::new(),
            ]);
        }
    }
    let mut b = String::new();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Gränssnitt"),
            tr("Adresser"),
            tr("VLAN"),
            tr("Ansluten till"),
            tr("Läge"),
        ],
        &rows,
    );
    let cables: Vec<Vec<String>> = t
        .links
        .iter()
        .filter_map(|l| {
            let n = l.netem_active()?;
            let end = |a, b: &crate::model::Endpoint| format!("{} {}", node_name(t, b.node), ifname(t, b, a));
            Some(vec![
                end(&l.b, &l.a),
                end(&l.a, &l.b),
                trl(&n.label()).into_owned(),
            ])
        })
        .collect();
    table(
        &mut b,
        &[tr("Kabel från"), tr("Till"), tr("Egenskaper åt varje håll")],
        &cables,
    );
    let encrypted: Vec<Vec<String>> = t
        .links
        .iter()
        .filter_map(|l| {
            let m = crate::macsec::of(t, l)?;
            let end = |a, b: &crate::model::Endpoint| format!("{} {}", node_name(t, b.node), ifname(t, b, a));
            Some(vec![
                end(&l.b, &l.a),
                end(&l.a, &l.b),
                format!(
                    "{}, {}",
                    m.cipher.label(),
                    if m.encrypt {
                        tr("krypterad")
                    } else {
                        tr("bara signerad")
                    }
                ),
            ])
        })
        .collect();
    table(&mut b, &[tr("Kabel från"), tr("Till"), tr("MACsec")], &encrypted);
    let speed = |k: u32, zero: &'static str| {
        if k == 0 {
            tr(zero).to_string()
        } else {
            format!("{k} kbit/s")
        }
    };
    let mut queues: Vec<Vec<String>> = Vec::new();
    for l in &t.links {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let Some(q) = &ep.iface.qos else { continue };
            for c in &q.classes {
                let matches: Vec<String> = c.matches.iter().map(|m| trl(&m.label()).into_owned()).collect();
                queues.push(vec![
                    format!("{} {}", node_name(t, ep.node), ifname(t, ep, peer)),
                    c.name.clone(),
                    speed(c.min_kbit, "ingen"),
                    speed(c.max_kbit, "hela länken"),
                    c.priority.to_string(),
                    if matches.is_empty() {
                        tr("övrig trafik").into()
                    } else {
                        matches.join("; ")
                    },
                ]);
            }
        }
    }
    table(
        &mut b,
        &[
            tr("QoS på"),
            tr("Klass"),
            tr("Garanterat"),
            tr("Högst"),
            tr("Prioritet"),
            tr("Trafik"),
        ],
        &queues,
    );
    let bonds: Vec<Vec<String>> = crate::bond::groups(t)
        .iter()
        .filter_map(|g| {
            let l = t.link(g.primary())?;
            let ends = match g.second {
                Some(s2) => trf(format!(
                    "{} - {} och {}",
                    node_name(t, g.a),
                    node_name(t, g.b),
                    node_name(t, s2)
                )),
                None => format!("{} - {}", node_name(t, l.a.node), node_name(t, l.b.node)),
            };
            Some(vec![ends, g.links.len().to_string(), tr(g.mode.label()).into()])
        })
        .collect();
    table(
        &mut b,
        &[tr("Länkaggregering"), tr("Antal kablar"), tr("Läge")],
        &bonds,
    );
    let trees: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch() && (n.switch.stp || n.switch.rstp))
        .map(|n| {
            vec![
                n.name.clone(),
                match (&n.switch.mstp, n.switch.rstp) {
                    (Some(m), _) => trf(format!("MSTP, region {}", m.region)),
                    (None, true) => "RSTP".into(),
                    (None, false) => "STP".into(),
                },
                n.switch
                    .priority
                    .map_or_else(|| tr("standard").into(), |p| p.to_string()),
            ]
        })
        .collect();
    table(
        &mut b,
        &[tr("Switch"), tr("Spanning tree"), tr("Bryggprioritet")],
        &trees,
    );
    let names: Vec<Vec<String>> = t
        .nodes
        .iter()
        .flat_map(|n| {
            n.switch
                .vlan_names
                .iter()
                .map(|(id, name)| vec![n.name.clone(), id.to_string(), name.clone()])
        })
        .collect();
    table(&mut b, &[tr("Switch"), "VLAN", tr("Namn")], &names);
    let maps: Vec<Vec<String>> = t
        .nodes
        .iter()
        .flat_map(|n| {
            n.ns.ip_policy
                .iter()
                .map(|p| vec![n.name.clone(), p.iface.clone(), p.map.clone()])
        })
        .collect();
    table(&mut b, &[tr("Enhet"), tr("In på"), "route-map"], &maps);
    let lldp: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| crate::lldp::applies(n))
        .map(|n| vec![n.name.clone(), crate::lldp::interfaces(t, n).join(", ")])
        .collect();
    table(&mut b, &[tr("LLDP på"), tr("Portar")], &lldp);
    let providers: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| crate::qinq::applies(n))
        .map(|n| vec![n.name.clone(), "802.1ad".into()])
        .collect();
    table(&mut b, &[tr("Operatörsswitch"), tr("QinQ")], &providers);
    let mirrors: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .flat_map(|n| {
            n.switch.mirrors.iter().map(move |m| {
                let sources: Vec<String> = m
                    .sources
                    .iter()
                    .map(|s| format!("{} ({})", s.port, tr(s.direction.label())))
                    .collect();
                vec![n.name.clone(), sources.join(", "), m.target.clone()]
            })
        })
        .collect();
    table(
        &mut b,
        &[tr("Portspegling på"), tr("Källportar"), tr("Målport")],
        &mirrors,
    );
    let snooping: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .filter_map(|n| {
            let s = n.switch.snooping.as_ref().filter(|s| !s.is_off())?;
            let on: Vec<&str> = [
                (s.ipv4, "DHCP snooping"),
                (s.ra_guard, "RA Guard"),
                (s.dhcp6_guard, "DHCPv6 Guard"),
            ]
            .iter()
            .filter(|x| x.0)
            .map(|x| x.1)
            .collect();
            Some(vec![
                n.name.clone(),
                on.join(", "),
                s.trusted.join(", "),
                s.rate_limit
                    .map_or_else(|| tr("ingen").into(), |r| trf(format!("{r} per sekund"))),
            ])
        })
        .collect();
    table(
        &mut b,
        &[
            tr("Portskydd"),
            tr("Skydd"),
            tr("Betrodda portar"),
            tr("Takbegränsning"),
        ],
        &snooping,
    );
    let access: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .flat_map(|n| {
            crate::nac::port_specs(t, n)
                .into_iter()
                .filter(|p| p.mab || p.guest.is_some() || p.fail.is_some())
                .map(|p| {
                    let vlan = |v: Option<u16>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
                    vec![
                        n.name.clone(),
                        name(&p.name).unwrap_or_default(),
                        if p.mab { tr("ja") } else { tr("nej") }.to_string(),
                        vlan(p.guest),
                        vlan(p.fail),
                    ]
                })
        })
        .collect();
    table(
        &mut b,
        &[
            tr("Switch"),
            tr("Port"),
            tr("MAC-inloggning"),
            tr("Gäst-VLAN"),
            tr("Nekad-VLAN"),
        ],
        &access,
    );
    section(o, tr("Adressplan"), b);
}

fn vlans(o: &mut String, t: &Topology) {
    let mut by_vid: std::collections::BTreeMap<u16, Vec<String>> = Default::default();
    for l in &t.links {
        for (ep, peer) in ends(l) {
            let port = format!("{} {}", node_name(t, ep.node), ifname(t, ep, peer));
            match &ep.iface.vlan {
                VlanMode::Access(v) => by_vid.entry(*v).or_default().push(format!("{port} (access)")),
                VlanMode::Trunk(ids) => {
                    for v in ids {
                        by_vid.entry(*v).or_default().push(format!("{port} (trunk)"));
                    }
                }
                VlanMode::None => {}
            }
            for s in &ep.iface.vlans {
                by_vid
                    .entry(s.vid)
                    .or_default()
                    .push(trf(format!("{port} (taggat)")));
            }
        }
    }
    let rows: Vec<Vec<String>> = by_vid
        .into_iter()
        .map(|(v, ports)| vec![v.to_string(), ports.join(", ")])
        .collect();
    let mut b = String::new();
    table(&mut b, &[tr("VLAN"), tr("Portar")], &rows);
    section(o, tr("VLAN"), b);
}

/// En rad per gränssnitt som deltar i OSPF.
fn ospf(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        let instances = crate::vrf::instances(n);
        for (vrf, ospf, i) in instances
            .into_iter()
            .filter_map(|(vrf, o, _)| Some((vrf, o?)))
            .flat_map(|(vrf, o)| o.ifaces.iter().map(move |i| (vrf, o, i)))
        {
            rows.push(vec![
                with_vrf(&n.name, vrf),
                addr(&ospf.router_id).unwrap_or_else(|| {
                    // Utan IPv4 härleds id:t, så det visas.
                    crate::frr::router_id_in(t, n, "", vrf)
                        .filter(|id| *id == crate::frr::derived_router_id(n))
                        .map_or_else(|| tr("automatiskt").into(), |id| trf(format!("{id} (härlett)")))
                }),
                name(&i.iface).unwrap_or_default(),
                crate::frr::area_of(&i.area)
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                if i.cost == 0 {
                    tr("automatisk").into()
                } else {
                    i.cost.to_string()
                },
                tr(if i.passive { "passivt" } else { "aktivt" }).into(),
            ]);
        }
    }
    rows
}

/// En rad per virtuell gatewayadress (VRRP).
fn vrrp(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter(|n| n.is_l3())
        .flat_map(|n| {
            n.ns.vrrp.iter().map(|v| {
                vec![
                    n.name.clone(),
                    name(&v.iface).unwrap_or_default(),
                    v.vrid.to_string(),
                    v.priority.to_string(),
                    // I en IPv6-grupp visas även den länklokala som läggs till.
                    addr(&v.address)
                        .map(|a| match crate::vrrp::addresses(v)[..] {
                            [(ll, _), _] => trf(format!("{a} och {ll}")),
                            _ => a,
                        })
                        .unwrap_or_default(),
                    name(&v.track).unwrap_or_default(),
                ]
            })
        })
        .collect()
}

/// En rad per router med EIGRP.
fn eigrp(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter(|n| n.is_l3())
        .filter_map(|n| n.ns.eigrp.as_ref().map(|e| (n, e)))
        .map(|(n, e)| {
            let nets: Vec<String> = e
                .networks
                .iter()
                .filter_map(|x| crate::eigrp::parse_network(x))
                .map(|(a, w)| format!("{a} {w}"))
                .collect();
            let passive: Vec<String> = e.passive.iter().filter_map(|x| name(x)).collect();
            let mut redistribute = Vec::new();
            if e.redistribute_connected {
                redistribute.push("connected");
            }
            if e.redistribute_static {
                redistribute.push("static");
            }
            vec![
                n.name.clone(),
                e.asn.to_string(),
                addr(&e.router_id).unwrap_or_default(),
                nets.join(", "),
                passive.join(", "),
                redistribute.join(", "),
            ]
        })
        .collect()
}

/// En rad per HSRP-grupp, utan lösenord.
fn hsrp(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter(|n| n.is_l3())
        .flat_map(|n| {
            n.ns.hsrp.iter().map(|g| {
                let track: Vec<String> = g.track.iter().filter_map(|t| name(&t.iface)).collect();
                vec![
                    n.name.clone(),
                    name(&g.iface).unwrap_or_default(),
                    format!("{} (v{})", g.group, if g.v2 { 2 } else { 1 }),
                    g.priority.to_string(),
                    addr(&g.address).unwrap_or_default(),
                    if g.preempt { tr("ja") } else { tr("nej") }.into(),
                    track.join(", "),
                ]
            })
        })
        .collect()
}

/// PPPoE: kunder och leverantörer, utan lösenord.
fn pppoe(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        if let Some(c) = &n.ns.pppoe {
            rows.push(vec![
                n.name.clone(),
                tr("kund").into(),
                name(&c.iface).unwrap_or_default(),
                name(&c.username).unwrap_or_default(),
                if c.no_nat {
                    tr("ingen NAT").into()
                } else {
                    tr("NAT ut genom ppp0").into()
                },
            ]);
        }
        if let Some(s) = &n.ns.pppoe_server {
            let users: Vec<String> = s.accounts.iter().filter_map(|a| name(&a.name)).collect();
            rows.push(vec![
                n.name.clone(),
                tr("leverantör").into(),
                name(&s.iface).unwrap_or_default(),
                users.join(", "),
                trf(format!(
                    "adress {}, pool från {} ({} st)",
                    addr(&s.local).unwrap_or_default(),
                    addr(&s.pool_start).unwrap_or_default(),
                    s.pool_size
                )),
            ]);
        }
    }
    rows
}

/// Tunnlarna: ändar, inre adress och kryptering (nyckeln visas aldrig).
fn tunnel_rows(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in &t.nodes {
        if let Some(d) = &n.ns.dmvpn {
            rows.push(vec![
                n.name.clone(),
                name(&d.tunnel).unwrap_or_default(),
                name(&d.local).unwrap_or_default(),
                addr(&d.hub_underlay).unwrap_or_default(),
                [addr(&d.address), addr(&d.address6)]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", "),
                format!(
                    "DMVPN {}{}",
                    tr(d.role.label()),
                    if d.ipsec { " + IPsec" } else { "" }
                ),
            ]);
        }
        for g in &n.ns.gre {
            rows.push(vec![
                n.name.clone(),
                name(&g.name).unwrap_or_default(),
                name(&g.local).unwrap_or_default(),
                addr(&g.remote).unwrap_or_default(),
                [addr(&g.address), addr(&g.address6)]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", "),
                if g.ipsec { "GRE + IPsec" } else { "GRE" }.into(),
            ]);
        }
    }
    rows
}

/// NAT64: prefixet och poolen per router.
fn nat64(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter_map(|n| {
            let (prefix, (pool, len)) = crate::nat64::config_of(n)?;
            Some(vec![
                n.name.clone(),
                crate::nat64::prefix_text(prefix),
                format!("{pool}/{len}"),
            ])
        })
        .collect()
}

/// Accesspunkter och deras trådlösa datorer, utan lösenord.
fn wifi(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in &t.nodes {
        let Some(c) = &n.ns.ap else { continue };
        let stations = crate::wifi::stations(t, n.id);
        for net in c.nets() {
            let clients: Vec<String> = stations
                .iter()
                .filter(|s| c.net(&s.login.ssid).is_some_and(|x| x.index == net.index))
                .filter_map(|s| name(&s.node.name))
                .collect();
            let mut security = tr(net.security.label()).to_string();
            for (on, what) in [
                (net.hidden, tr("dolt")),
                (net.isolate, tr("klientisolering")),
                (c.fast && !c.group().is_empty(), "802.11r"),
            ] {
                if on {
                    security.push_str(&format!(", {what}"));
                }
            }
            rows.push(vec![
                n.name.clone(),
                name(net.ssid).unwrap_or_default(),
                security,
                c.channel.to_string(),
                net.vlan.map(|v| v.to_string()).unwrap_or_default(),
                name(c.group()).unwrap_or_default(),
                clients.join(", "),
            ]);
        }
    }
    rows
}

/// BGP-grannarna per router.
fn bgp(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        for (vrf, bgp, p) in crate::vrf::instances(n)
            .into_iter()
            .filter_map(|(vrf, _, b)| Some((vrf, b?)))
            .flat_map(|(vrf, b)| b.neighbors.iter().map(move |p| (vrf, b, p)))
        {
            rows.push(vec![
                with_vrf(&n.name, vrf),
                bgp.asn.to_string(),
                addr(&p.address).unwrap_or_default(),
                p.remote_as.to_string(),
                addrs(&bgp.networks),
                tr(if p.password.is_empty() { "nej" } else { "ja" }).into(),
                trf(format!("in {}, ut {}", p.rules_in.len(), p.rules_out.len())),
            ]);
        }
    }
    rows
}

/// Routrarna som kontrollerar ursprunget med RPKI.
fn rpki(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter(|n| n.is_l3())
        .filter_map(|n| {
            let c = &n.ns.routing.bgp.as_ref().filter(|b| b.rpki.on())?.rpki;
            let servers: Vec<String> = c
                .servers
                .iter()
                .filter_map(|s| name(s).or_else(|| addr(s)))
                .collect();
            Some(vec![
                n.name.clone(),
                tr(c.mode.label()).into(),
                servers.join(", "),
            ])
        })
        .collect()
}

/// Gränssnitten som deltar i RIP.
fn rip(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        for i in n.ns.routing.rip.iter().flat_map(|r| &r.ifaces) {
            rows.push(vec![
                n.name.clone(),
                name(&i.iface).unwrap_or_default(),
                tr(if i.passive { "passivt" } else { "aktivt" }).into(),
            ]);
        }
    }
    rows
}

/// Enhetens namn, med VRF:en efter när det inte är den vanliga tabellen.
fn with_vrf(node: &str, vrf: &str) -> String {
    if vrf.is_empty() {
        node.to_string()
    } else {
        format!("{node} (VRF {vrf})")
    }
}

/// En rad per VRF: tabellen och gränssnitten i den.
fn vrfs(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        for (vrf, table) in crate::vrf::tables(n) {
            let ifaces: Vec<String> = crate::vrf::ifaces(t, n)
                .into_iter()
                .filter(|x| x.1 == vrf)
                .filter_map(|x| name(&x.0))
                .collect();
            rows.push(vec![
                n.name.clone(),
                name(vrf).unwrap_or_default(),
                table.to_string(),
                ifaces.join(", "),
            ]);
        }
    }
    rows
}

/// En rad per router med PIM och per switch med multicastinställningar.
fn multicast(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter_map(|n| {
            let text = if let Some(p) = &n.ns.routing.pim {
                let ifaces: Vec<String> = p.ifaces.iter().filter_map(|i| name(&i.iface)).collect();
                let ifaces = if ifaces.is_empty() {
                    tr("alla gränssnitt").into()
                } else {
                    ifaces.join(", ")
                };
                let rp = addr(&p.rp).unwrap_or_else(|| tr("saknas").into());
                format!("PIM-SM, RP {rp}, {ifaces}")
            } else {
                let m = n.switch.multicast.as_ref()?;
                let on = |v: bool| tr(if v { "på" } else { "av" });
                trf(format!(
                    "snooping {}, querier {}, fast leave {}, {} fasta grupper",
                    on(m.snooping),
                    on(m.querier),
                    on(m.fast_leave),
                    m.groups.len()
                ))
            };
            Some(vec![n.name.clone(), text])
        })
        .collect()
}

/// En rad per ström i trafikgeneratorn.
fn traffic(t: &Topology) -> Vec<Vec<String>> {
    let name = |id| t.node(id).map_or_else(|| "?".to_string(), |n| n.name.clone());
    t.traffic
        .streams
        .iter()
        .map(|s| {
            let mut text = tr(s.kind.label()).to_string();
            if !s.enabled {
                text = trf(format!("{text} (avstängd)"));
            }
            vec![
                s.name.clone(),
                text,
                name(s.from),
                name(s.to),
                crate::trafik::run::rate(f64::from(s.wanted_kbit())),
            ]
        })
        .collect()
}

/// En rad per kontor och underlag i SD-WAN.
fn sdwan_rows(t: &Topology) -> Vec<Vec<String>> {
    let Some(s) = &t.sdwan else { return Vec::new() };
    let mut rows = Vec::new();
    for m in &s.members {
        let Some(n) = t.node(m.node) else { continue };
        for u in &m.underlays {
            rows.push(vec![
                n.name.clone(),
                name(&u.colour).unwrap_or_default(),
                name(&u.iface).unwrap_or_default(),
                addr(&u.gateway).unwrap_or_default(),
                if s.hub == Some(m.node) {
                    tr("nav").to_string()
                } else {
                    tr("kontor").to_string()
                },
            ]);
        }
    }
    rows
}

/// En rad per programklass i SD-WAN.
fn sdwan_classes(t: &Topology) -> Vec<Vec<String>> {
    let Some(s) = &t.sdwan else { return Vec::new() };
    s.classes()
        .iter()
        .map(|c| {
            vec![
                name(&c.name).unwrap_or_default(),
                format!("{} %", c.loss),
                format!("{} ms", c.latency),
                format!("{} ms", c.jitter),
                name(&c.prefer).unwrap_or_default(),
            ]
        })
        .collect()
}

/// En rad per gästportal. Koder och lösenord visas aldrig, bara antalet.
fn portal_rows(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| crate::gastportal::enabled(n)) {
        for p in crate::gastportal::active(n) {
            let count = match p.method {
                crate::gastportal::Method::Terms => String::new(),
                crate::gastportal::Method::Code => trf(format!("{} koder", p.codes.len())),
                crate::gastportal::Method::Account => trf(format!("{} konton", p.accounts.len())),
            };
            rows.push(vec![
                n.name.clone(),
                name(&p.iface).unwrap_or_default(),
                tr(p.method.label()).to_string(),
                format!("{} min", p.minutes()),
                count,
                name(&p.open.join(", ")).unwrap_or_default(),
            ]);
        }
    }
    rows
}

/// En rad per router med EVPN.
fn evpn(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter_map(|n| {
            let e = n.ns.routing.evpn.as_ref()?;
            let vnis: Vec<String> = e
                .vnis
                .iter()
                .map(|v| {
                    let ports: Vec<String> = v.ifaces.iter().filter_map(|i| name(i)).collect();
                    let gw: Vec<String> = e
                        .gateways
                        .iter()
                        .filter(|g| g.vni == v.vni)
                        .flat_map(|g| &g.addresses)
                        .filter_map(|a| crate::evpn_gw::parse_address(a))
                        .map(|(a, len)| format!("{a}/{len}"))
                        .collect();
                    let gw = if gw.is_empty() {
                        String::new()
                    } else {
                        format!(", gateway {}", gw.join(", "))
                    };
                    format!("{} ({}{gw})", v.vni, ports.join(", "))
                })
                .collect();
            let peers: Vec<String> = e.peers.iter().filter_map(|p| addr(p)).collect();
            Some(vec![
                n.name.clone(),
                addr(&e.loopback).unwrap_or_default(),
                tr(if e.reflector { "reflector" } else { "klient" }).into(),
                peers.join(", "),
                vnis.join("; "),
            ])
        })
        .collect()
}

/// En rad per router med IS-IS.
fn isis(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter_map(|n| {
            let i = n.ns.routing.isis.as_ref()?;
            let level = match crate::isis::levels(&i.level) {
                Some((true, false)) => "1",
                Some((false, true)) => "2",
                _ => tr("1 och 2"),
            };
            let ifaces: Vec<String> = i
                .ifaces
                .iter()
                .filter_map(|x| {
                    let name = name(&x.iface)?;
                    Some(if x.passive {
                        trf(format!("{name} (passivt)"))
                    } else {
                        name
                    })
                })
                .collect();
            Some(vec![
                n.name.clone(),
                crate::isis::area_of(&i.area).unwrap_or_default(),
                crate::isis::system_id(n, i).unwrap_or_default(),
                level.into(),
                ifaces.join(", "),
            ])
        })
        .collect()
}

/// En rad per MPLS-router.
fn mpls(t: &Topology) -> Vec<Vec<String>> {
    let indices = crate::sr::indices(t);
    t.nodes
        .iter()
        .filter_map(|n| {
            let m = n.ns.routing.mpls.as_ref()?;
            let ifaces: Vec<String> = m.ifaces.iter().filter_map(|i| name(i)).collect();
            let vrfs: Vec<String> = m
                .vrfs
                .iter()
                .filter_map(|v| {
                    let rd = Some(v.rd.trim()).filter(|x| crate::mpls::rd_ok(x));
                    Some(format!("{} ({})", name(&v.vrf)?, rd.unwrap_or("-")))
                })
                .collect();
            Some(vec![
                n.name.clone(),
                [addr(&m.loopback), addr(&m.loopback6)]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", "),
                ifaces.join(", "),
                m.peers
                    .iter()
                    .filter_map(|p| addr(p))
                    .collect::<Vec<_>>()
                    .join(", "),
                vrfs.join(", "),
                tr(if m.password.is_empty() { "nej" } else { "ja" }).into(),
                match &m.sr {
                    None => "LDP".to_string(),
                    Some(s) => {
                        let (a, b) = s.srgb();
                        let index = indices.get(&n.id).copied().unwrap_or_default();
                        format!("SR {index} ({a}-{b})")
                    }
                },
            ])
        })
        .collect()
}

/// En rad per router med prefixdelegering.
fn pd_rows(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in &t.nodes {
        if let Some(s) = crate::pd::server_of(n) {
            rows.push(vec![
                n.name.clone(),
                tr("leverantör").into(),
                name(&s.iface).unwrap_or_default(),
                format!("{} (/{})", name(&s.pool).unwrap_or_default(), s.delegated()),
            ]);
        }
        if let Some(c) = crate::pd::client_of(n) {
            let lans: Vec<String> = c.lans.iter().filter_map(|x| name(x)).collect();
            rows.push(vec![
                n.name.clone(),
                tr("kund").into(),
                name(&c.iface).unwrap_or_default(),
                lans.join(", "),
            ]);
        }
    }
    rows
}

/// En rad per SID i SRv6-routrarna.
fn srv6_sids(t: &Topology) -> Vec<Vec<String>> {
    crate::srv6::table(t)
        .into_iter()
        .flat_map(|r| {
            r.sids
                .into_iter()
                .map(move |s| vec![r.node.clone(), r.locator.clone(), s.sid, s.action])
        })
        .collect()
}

/// En rad per väg som kapslas in.
fn srv6_routes(t: &Topology) -> Vec<Vec<String>> {
    crate::srv6::table(t)
        .into_iter()
        .flat_map(|r| {
            r.routes.into_iter().map(move |x| {
                vec![
                    r.node.clone(),
                    x.vrf,
                    x.prefix,
                    x.path,
                    x.segments.join(", "),
                    x.policy,
                ]
            })
        })
        .collect()
}

/// En rad per kandidatväg i en SR-policy.
fn sr_policies(t: &Topology) -> Vec<Vec<String>> {
    t.nodes
        .iter()
        .filter_map(|n| Some((n, crate::sr::of(n)?)))
        .flat_map(|(n, sr)| {
            sr.policies.iter().filter_map(move |p| {
                let segments: Vec<String> = p.segments.iter().filter_map(|x| name(x)).collect();
                let used: Vec<String> = p.vrfs.iter().chain(&p.prefixes).filter_map(|x| name(x)).collect();
                Some(vec![
                    n.name.clone(),
                    name(&p.name)?,
                    name(&p.endpoint).unwrap_or_default(),
                    p.color.to_string(),
                    segments.join(", "),
                    used.join(", "),
                ])
            })
        })
        .collect()
}

/// En rad per router med BFD.
fn bfd(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3() && crate::bfd::used(n)) {
        let (interval, multiplier) = crate::bfd::profile(n).timers();
        let mut on = Vec::new();
        for (_, o, b) in crate::vrf::instances(n) {
            let ifaces = o.into_iter().flat_map(|o| &o.ifaces).filter(|i| i.bfd);
            on.extend(ifaces.filter_map(|i| name(&i.iface)));
            let peers = b.into_iter().flat_map(|b| &b.neighbors).filter(|x| x.bfd);
            on.extend(peers.filter_map(|x| addr(&x.address)));
        }
        let isis = crate::isis::of(n)
            .into_iter()
            .flat_map(|i| &i.ifaces)
            .filter(|i| i.bfd);
        on.extend(isis.filter_map(|i| name(&i.iface)));
        rows.push(vec![
            n.name.clone(),
            interval.to_string(),
            multiplier.to_string(),
            on.join(", "),
        ]);
    }
    rows
}

/// En rad per internetlänk, den föredragna först.
fn uplinks(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        let Some(w) = &n.ns.wan else { continue };
        for (i, u) in w.uplinks.iter().enumerate() {
            rows.push(vec![
                n.name.clone(),
                name(&u.iface).unwrap_or_default(),
                addr(&u.gateway).unwrap_or_default(),
                [addr(&u.check), addr(&u.check6)]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", "),
                if w.balance {
                    trf(format!("delar lasten, vikt {}", u.weight.max(1)))
                } else {
                    trf(format!("nummer {}", i + 1))
                },
            ]);
        }
    }
    rows
}

/// En rad per regel för policybaserad routing.
fn policy(t: &Topology) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for n in t.nodes.iter().filter(|n| n.is_l3()) {
        for (i, r) in n.ns.policy.iter().enumerate() {
            let any = |v: Option<String>| v.unwrap_or_else(|| tr("alla").into());
            let range = |first: u16, last: u16| match (first, last) {
                (0, _) => None,
                (f, l) if l == 0 || l == f => Some(f.to_string()),
                (f, l) => Some(format!("{f}-{l}")),
            };
            let mut traffic = match name(&r.proto) {
                None => tr("alla").to_string(),
                Some(p) => range(r.port, r.port_to).map_or_else(|| p.clone(), |x| format!("{p}/{x}")),
            };
            if let Some(x) = range(r.sport, r.sport_to) {
                traffic.push_str(&trf(format!(", källport {x}")));
            }
            if let Some(d) = r.dscp {
                traffic.push_str(&format!(", DSCP {d}"));
            }
            let mut action = match r.action {
                crate::wan::RuleAction::Nexthop => {
                    name(&r.uplink).or_else(|| addr(&r.via)).unwrap_or_default()
                }
                a => tr(a.label()).to_string(),
            };
            if r.track {
                action.push_str(&trf(", spårad".to_string()));
            }
            if !r.enabled {
                action.push_str(&trf(", avstängd".to_string()));
            }
            let title: String = r
                .name
                .chars()
                .filter(|c| c.is_alphanumeric() || " ._-".contains(*c))
                .take(60)
                .collect();
            rows.push(vec![
                n.name.clone(),
                format!("{} {title}", i + 1).trim().to_string(),
                any(addr(&r.src)),
                any(addr(&r.dst)),
                traffic,
                any(name(&r.iif)),
                action,
            ]);
        }
    }
    rows
}

fn routing(o: &mut String, t: &Topology) {
    let (mut routes, mut nat, mut tunnels) = (Vec::new(), Vec::new(), Vec::new());
    for n in &t.nodes {
        let mut add = |dest: String, via: String, dev: String| {
            routes.push(vec![n.name.clone(), dest, via, dev]);
        };
        if n.is_l3() {
            for g in [&n.ns.gateway, &n.ns.gateway6] {
                if let Some(g) = addr(g) {
                    add("default".into(), g, String::new());
                }
            }
            for r in &n.ns.routes {
                let dest = addr(&r.dest).unwrap_or_default();
                add(
                    with_vrf(&dest, crate::vrf::effective(n, &r.vrf)),
                    addr(&r.via).unwrap_or_default(),
                    name(&r.dev).unwrap_or_default(),
                );
            }
            if !n.ns.nat_iface.trim().is_empty() {
                let six = if n.ns.nat66 { tr(" och IPv6-maskering") } else { "" };
                let std = if n.ns.firewall {
                    tr(" med standardbrandvägg")
                } else {
                    ""
                };
                nat.push(vec![
                    n.name.clone(),
                    trf(format!(
                        "källNAT ut genom {}{six}{std}",
                        name(&n.ns.nat_iface).unwrap_or_default()
                    )),
                ]);
            }
            for f in &n.ns.forwards {
                nat.push(vec![
                    n.name.clone(),
                    trf(format!(
                        "port {}/{} vidarebefordras till {} port {}",
                        f.external,
                        f.proto.program(),
                        addr(&f.to).unwrap_or_default(),
                        f.port()
                    )),
                ]);
            }
        }
        let vx = if n.kind.is_switch() {
            &n.switch.vxlans
        } else {
            &n.ns.vxlans
        };
        for v in vx {
            tunnels.push(vec![
                n.name.clone(),
                name(&v.name).unwrap_or_default(),
                v.vni.to_string(),
                addr(&v.local).unwrap_or_default(),
                addr(&v.remote).unwrap_or_default(),
            ]);
        }
    }
    let mut b = String::new();
    table(
        &mut b,
        &[tr("Enhet"), tr("Mål"), tr("Nästa hopp"), tr("Gränssnitt")],
        &routes,
    );
    let routers: Vec<&str> = t
        .nodes
        .iter()
        .filter(|n| n.is_l3() && n.ns.forwarding)
        .map(|n| n.name.as_str())
        .collect();
    if !routers.is_empty() {
        let text = trf(format!(
            "<p>Vidarebefordrar paket: {}.</p>",
            esc(&routers.join(", "))
        ));
        let _ = writeln!(b, "{text}");
    }
    let resolvers: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| !n.ns.nameservers.is_empty())
        .map(|n| vec![n.name.clone(), addrs(&n.ns.nameservers)])
        .collect();
    table(&mut b, &[tr("Enhet"), tr("Namnservrar")], &resolvers);
    let dns: Vec<Vec<String>> = t
        .nodes
        .iter()
        .flat_map(|n| {
            crate::kryptdns::describe(n)
                .into_iter()
                .map(|d| vec![n.name.clone(), esc(&trl(&d))])
        })
        .collect();
    table(&mut b, &[tr("Enhet"), tr("Krypterad DNS")], &dns);
    let clocks: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| !n.ns.ntp_servers.is_empty())
        .map(|n| vec![n.name.clone(), addrs(&n.ns.ntp_servers)])
        .collect();
    table(&mut b, &[tr("Enhet"), tr("Tidsservrar")], &clocks);
    let logs: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| !n.ns.syslog_server.is_empty())
        .map(|n| {
            let protocol = if n.ns.syslog_tcp { "TCP" } else { "UDP" };
            vec![
                n.name.clone(),
                addrs(std::slice::from_ref(&n.ns.syslog_server)),
                protocol.to_string(),
            ]
        })
        .collect();
    table(&mut b, &[tr("Enhet"), tr("Loggserver"), tr("Protokoll")], &logs);
    let rules: Vec<Vec<String>> = t
        .nodes
        .iter()
        .flat_map(|n| {
            n.ns.services
                .iter()
                .filter(|s| crate::siem::is_siem(s))
                .flat_map(|s| {
                    crate::siem::rules_of(s).into_iter().filter(|r| !r.off).map(|r| {
                        vec![
                            n.name.clone(),
                            crate::i18n::trl(&r.name).to_string(),
                            tr(r.rule.label()).to_string(),
                        ]
                    })
                })
        })
        .collect();
    table(&mut b, &[tr("Enhet"), tr("SIEM-regel"), tr("Sort")], &rules);
    let measured: Vec<Vec<String>> = crate::matvarden::measured(t)
        .map(|n| {
            let probes: Vec<String> = n
                .metrics
                .iter()
                .flat_map(|m| &m.probes)
                .map(|p| format!("{} {}", p.kind.name(), p.target))
                .collect();
            vec![n.name.clone(), probes.join(", ")]
        })
        .collect();
    table(&mut b, &[tr("Mätt enhet"), tr("Prober")], &measured);
    let ssh: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter(|n| crate::ssh::active(n))
        .map(|n| {
            let mut users: Vec<String> = n
                .ssh
                .users
                .iter()
                .map(|u| {
                    if u.keys.is_empty() {
                        u.name.clone()
                    } else {
                        format!("{} ({})", u.name, tr("publik nyckel"))
                    }
                })
                .collect();
            if n.ssh.aaa.remote_login() {
                users.push(format!("AAA: {}", n.ssh.aaa.login.join(" ")));
            }
            for (on, name) in [
                (n.ssh.scp, "scp"),
                (n.ssh.netconf, "NETCONF"),
                (n.ssh.restconf, "RESTCONF"),
                (n.ssh.gnmi, "gNMI"),
            ] {
                if on {
                    users.push(name.into());
                }
            }
            vec![n.name.clone(), users.join(", ")]
        })
        .collect();
    table(&mut b, &[tr("SSH på"), tr("Användare")], &ssh);
    let flows: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter_map(|n| {
            let f = n.flow_export.as_ref()?;
            let collector = t.node(f.collector).map(|c| c.name.clone()).unwrap_or_default();
            let protocol = if n.kind == crate::model::NodeKind::OvsSwitch {
                "sFlow"
            } else {
                f.version.label()
            };
            Some(vec![
                n.name.clone(),
                collector,
                protocol.to_string(),
                crate::flode::interfaces(t, n, f).join(", "),
            ])
        })
        .collect();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Flödesinsamlare"),
            tr("Protokoll"),
            tr("Gränssnitt"),
        ],
        &flows,
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("OSPF router-id"),
            tr("Gränssnitt"),
            tr("Area"),
            tr("Kostnad"),
            tr("Läge"),
        ],
        &ospf(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Gränssnitt"),
            tr("VRRP-id"),
            tr("Prioritet"),
            tr("Virtuell adress"),
            tr("Bevakar"),
        ],
        &vrrp(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("EIGRP-AS"),
            tr("Router-id"),
            tr("Nät"),
            tr("Passiva"),
            tr("Omfördelar"),
        ],
        &eigrp(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Gränssnitt"),
            tr("HSRP-grupp"),
            tr("Prioritet"),
            tr("Virtuell adress"),
            tr("Preempt"),
            tr("Bevakar"),
        ],
        &hsrp(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("PPPoE"),
            tr("Gränssnitt"),
            tr("Användare"),
            tr("Adresser"),
        ],
        &pppoe(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Tunnel"),
            tr("Källa"),
            tr("Till (underlag)"),
            tr("Inre adress"),
            tr("Inkapsling"),
        ],
        &tunnel_rows(t),
    );
    table(
        &mut b,
        &[tr("Enhet"), tr("NAT64-prefix"), tr("IPv4-pool")],
        &nat64(t),
    );
    table(
        &mut b,
        &[
            tr("Accesspunkt"),
            tr("SSID"),
            tr("Skydd"),
            tr("Kanal"),
            tr("VLAN"),
            tr("Roaminggrupp"),
            tr("Datorer"),
        ],
        &wifi(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("AS"),
            tr("BGP-granne"),
            tr("Grannens AS"),
            tr("Annonserade nät"),
            tr("Lösenord"),
            tr("Regler"),
        ],
        &bgp(t),
    );
    table(&mut b, &[tr("Enhet"), tr("RPKI"), tr("RPKI-servrar")], &rpki(t));
    table(&mut b, &[tr("Enhet"), tr("RIP-gränssnitt"), tr("Läge")], &rip(t));
    table(
        &mut b,
        &[tr("Enhet"), tr("VRF"), tr("Tabell"), tr("Gränssnitt")],
        &vrfs(t),
    );
    table(&mut b, &[tr("Enhet"), tr("Multicast")], &multicast(t));
    table(
        &mut b,
        &[tr("Ström"), tr("Slag"), tr("Från"), tr("Till"), tr("Takt")],
        &traffic(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Underlag"),
            tr("Gränssnitt"),
            "Gateway",
            tr("SD-WAN"),
        ],
        &sdwan_rows(t),
    );
    table(
        &mut b,
        &[
            tr("Klass"),
            tr("Förlust"),
            tr("Fördr."),
            tr("Jitter"),
            tr("Föredrar"),
        ],
        &sdwan_classes(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Gästportal på"),
            tr("Sätt"),
            tr("Tid"),
            tr("Inloggningar"),
            tr("Nås utan inloggning"),
        ],
        &portal_rows(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Loopback"),
            tr("Roll"),
            tr("EVPN-grannar"),
            tr("VNI (portar)"),
        ],
        &evpn(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("IS-IS-area"),
            tr("System-id"),
            tr("Nivå"),
            tr("Gränssnitt"),
        ],
        &isis(t),
    );
    table(
        &mut b,
        &[tr("Enhet"), tr("BFD-tid (ms)"), tr("Missade"), tr("BFD på")],
        &bfd(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Loopback"),
            tr("LDP-gränssnitt"),
            tr("PE-grannar"),
            tr("VRF (RD)"),
            tr("Lösenord"),
            tr("Etiketter"),
        ],
        &mpls(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("SR-policy"),
            tr("Mål"),
            tr("Färg"),
            tr("Segment"),
            tr("Används av"),
        ],
        &sr_policies(t),
    );
    table(
        &mut b,
        &[tr("Enhet"), tr("Locator"), "SID", tr("Gör")],
        &srv6_sids(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            "VRF",
            tr("Nät"),
            tr("Väg"),
            tr("Segment"),
            tr("Styrd väg"),
        ],
        &srv6_routes(t),
    );
    table(
        &mut b,
        &[tr("Enhet"), tr("Roll"), tr("Gränssnitt"), tr("Pool eller LAN")],
        &pd_rows(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Internetlänk"),
            tr("Gateway"),
            tr("Provmål"),
            tr("Ordning"),
        ],
        &uplinks(t),
    );
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Regel"),
            tr("Källa"),
            tr("Mål"),
            tr("Protokoll"),
            tr("In på"),
            tr("Ut genom"),
        ],
        &policy(t),
    );
    table(&mut b, &[tr("Enhet"), tr("NAT")], &nat);
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("VXLAN"),
            tr("VNI"),
            tr("Lokal adress"),
            tr("Fjärradress"),
        ],
        &tunnels,
    );
    section(o, tr("Rutter, NAT och tunnlar"), b);
}

fn dhcp(o: &mut String, t: &Topology) {
    let mut rows = Vec::new();
    for n in &t.nodes {
        for d in &n.ns.dhcp_servers {
            rows.push(vec![
                n.name.clone(),
                name(&d.iface).unwrap_or_default(),
                trf(format!(
                    "{} till {}",
                    addr(&d.pool_start).unwrap_or_default(),
                    addr(&d.pool_end).unwrap_or_default()
                )),
                addr(&d.gateway).unwrap_or_default(),
                addrs(&d.dns),
                d.pxe.as_ref().map_or(String::new(), |p| {
                    if p.kernel.is_empty() {
                        tr("testavbild").into()
                    } else {
                        tr("kärna från datorn").into()
                    }
                }),
            ]);
        }
        if let Some(r) = &n.ns.dhcp_relay {
            rows.push(vec![
                n.name.clone(),
                names(&r.ifaces),
                trf(format!("relä till {}", addr(&r.server).unwrap_or_default())),
                String::new(),
                String::new(),
                String::new(),
            ]);
        }
    }
    let mut adverts = Vec::new();
    for n in &t.nodes {
        for r in &n.ns.ra {
            adverts.push(vec![
                n.name.clone(),
                name(&r.iface).unwrap_or_default(),
                if r.dhcp6 {
                    trf(format!(
                        "DHCPv6 {} till {}",
                        addr(&r.pool_start).unwrap_or_default(),
                        addr(&r.pool_end).unwrap_or_default()
                    ))
                } else {
                    "SLAAC".into()
                },
                addrs(&r.dns),
            ]);
        }
    }
    if rows.is_empty() && adverts.is_empty() {
        return;
    }
    let mut b = String::new();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Gränssnitt"),
            tr("Pool"),
            tr("Gateway"),
            tr("DNS"),
            tr("Nätstart"),
        ],
        &rows,
    );
    table(
        &mut b,
        &[tr("Enhet"), tr("Gränssnitt"), tr("IPv6-annonser"), tr("DNS")],
        &adverts,
    );
    section(o, tr("DHCP"), b);
}

/// nft-text utan kommentarer och utan texter i citattecken, utom namnen på nätets gränssnitt.
fn clean_nft(text: &str, ifaces: &[String]) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let mut kept = String::new();
        let mut rest = line;
        while let Some(i) = rest.find(['"', '#']) {
            kept.push_str(&rest[..i]);
            if rest.as_bytes()[i] == b'#' {
                rest = "";
                break;
            }
            let Some(len) = rest[i + 1..].find('"') else {
                rest = "";
                break;
            };
            let word = &rest[i + 1..i + 1 + len];
            if kept.trim_end().ends_with("comment") {
                kept.truncate(kept.trim_end().len() - "comment".len());
            } else if ifaces.iter().any(|x| x == word) {
                let _ = write!(kept, "\"{word}\"");
            } else {
                kept.push_str("\"…\"");
            }
            rest = &rest[i + len + 2..];
        }
        kept.push_str(rest);
        if !kept.trim().is_empty() {
            out.push_str(kept.trim_end());
            out.push('\n');
        }
    }
    out
}

fn firewalls(o: &mut String, t: &Topology) {
    let ifaces: Vec<String> = t
        .links
        .iter()
        .flat_map(ends)
        .flat_map(|(ep, peer)| {
            let port = ifname(t, ep, peer);
            let subs: Vec<String> = ep.iface.vlans.iter().map(|s| s.name(&port)).collect();
            std::iter::once(port).chain(subs)
        })
        .collect();
    let mut b = String::new();
    for n in &t.nodes {
        let nft = clean_nft(&n.ns.nft, &ifaces);
        if n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty() && nft.is_empty() {
            continue;
        }
        let _ = writeln!(b, "<h3>{}</h3>", esc(&n.name));
        let zones: Vec<Vec<String>> =
            n.ns.firewall_zones
                .iter()
                .map(|z| {
                    vec![
                        name(&z.name).unwrap_or_default(),
                        names(&z.ifaces),
                        tr(z.policy.label()).to_string(),
                    ]
                })
                .collect();
        table(
            &mut b,
            &[tr("Zon"), tr("Gränssnitt"), tr("Standardåtgärd")],
            &zones,
        );
        let rules: Vec<Vec<String>> =
            n.ns.firewall_rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    // Beskrivningen byggs av kontrollerade värden.
                    let mut safe = r.clone();
                    safe.in_zone = name(&r.in_zone).unwrap_or_default();
                    safe.out_zone = name(&r.out_zone).unwrap_or_default();
                    vec![
                        trl(&firewall::describe(&safe, i + 1)).into_owned(),
                        addr(&r.source).unwrap_or_default(),
                        addr(&r.destination).unwrap_or_default(),
                    ]
                })
                .collect();
        table(&mut b, &[tr("Regel"), tr("Källa"), tr("Mål")], &rules);
        if !nft.is_empty() {
            let _ = writeln!(b, "<pre>{}</pre>", esc(&nft));
        }
    }
    section(o, tr("Brandväggsregler"), b);
}

/// Access-listorna och var de ligger. Anmärkningarna är fri text och utelämnas.
fn access_lists(o: &mut String, t: &Topology) {
    let mut b = String::new();
    for n in &t.nodes {
        if n.ns.acls.is_empty() {
            continue;
        }
        let _ = writeln!(b, "<h3>{}</h3>", esc(&n.name));
        let mut rows: Vec<Vec<String>> = Vec::new();
        for a in n.ns.acls.iter().filter(|a| crate::acl::name_ok(&a.name)) {
            let mut on: Vec<String> =
                n.ns.acl_bind
                    .iter()
                    .filter(|x| x.acl == a.name)
                    .map(|x| format!("{} {}", name(&x.iface).unwrap_or_default(), x.direction()))
                    .collect();
            if n.ns.nat_list == a.name {
                on.push("NAT".into());
            }
            for e in a
                .entries
                .iter()
                .filter(|e| e.action != crate::acl::Action::Remark)
            {
                rows.push(vec![a.name.clone(), e.line(a.extended), on.join(", ")]);
            }
        }
        table(&mut b, &[tr("Lista"), tr("Rad"), tr("Ligger på")], &rows);
    }
    for n in &t.nodes {
        if n.ns.acls6.is_empty() {
            continue;
        }
        let _ = writeln!(b, "<h3>{} (IPv6)</h3>", esc(&n.name));
        let mut rows: Vec<Vec<String>> = Vec::new();
        for a in n.ns.acls6.iter().filter(|a| crate::acl::name_ok(&a.name)) {
            let on: Vec<String> =
                n.ns.acl6_bind
                    .iter()
                    .filter(|x| x.acl == a.name)
                    .map(|x| format!("{} {}", name(&x.iface).unwrap_or_default(), x.direction()))
                    .collect();
            for e in a
                .entries
                .iter()
                .filter(|e| e.action != crate::acl::Action::Remark)
            {
                rows.push(vec![a.name.clone(), e.line(), on.join(", ")]);
            }
        }
        table(&mut b, &[tr("Lista"), tr("Rad"), tr("Ligger på")], &rows);
    }
    section(o, tr("Access-listor"), b);
}

/// Uppgifterna om en tjänst som får visas, per slag.
fn accounts(s: &Service) -> String {
    let v: Vec<String> = s.accounts.iter().filter_map(|a| name(&a.name)).collect();
    v.join(", ")
}

fn service_details(s: &Service) -> Vec<String> {
    let mut d = Vec::new();
    let mut push = |label: &str, value: String| {
        if !value.is_empty() {
            d.push(format!("{label}: {value}"));
        }
    };
    if crate::webcert::enabled(s) && !crate::kryptdns::serves_tls(s) {
        push("HTTPS", trf(format!("certifikat {}", s.web_cert.label())));
    }
    if crate::dnssec::signs(s) {
        let broken = if s.dnssec_broken {
            tr(" med trasig signatur")
        } else {
            ""
        };
        push("DNSSEC", trf(format!("signerar zonerna{broken}")));
    }
    if crate::dnssec::validates(s) {
        push("DNSSEC", tr("validerar").into());
    }
    match s.kind {
        ServiceKind::Dns => {
            push(tr("lyssnar på"), addr(&s.listen).unwrap_or_default());
            push(
                tr("DNS64"),
                crate::nat64::parse_prefix(&s.dns64)
                    .filter(|_| !s.dns64.is_empty())
                    .map(crate::nat64::prefix_text)
                    .unwrap_or_default(),
            );
            push(tr("vidarebefordrar till"), addrs(&s.forwarders));
            for z in &s.zones {
                let records: Vec<String> = z
                    .records
                    .iter()
                    .filter_map(|r| {
                        Some(format!(
                            "{} {} {}",
                            name(&r.name)?,
                            r.kind.label(),
                            name(&r.value)?
                        ))
                    })
                    .collect();
                if let Some(zone) = name(&z.name) {
                    push(&trf(format!("zon {zone}")), records.join("; "));
                }
            }
        }
        ServiceKind::Balancer => {
            let backends: Vec<String> = s
                .backends
                .iter()
                .filter_map(|b| Some(format!("{} port {}", addr(&b.address)?, b.port())))
                .collect();
            push(tr("backends"), backends.join(", "));
            push(tr("metod"), tr(s.algorithm.label()).to_string());
        }
        ServiceKind::Waf => {
            let c = crate::waf::config_of(s);
            let backends: Vec<String> = s
                .backends
                .iter()
                .filter_map(|b| Some(format!("{} port {}", addr(&b.address)?, b.port())))
                .collect();
            push(tr("servrar"), backends.join(", "));
            push(tr("läge"), tr(c.mode.label()).to_string());
            push(tr("paranoia"), c.paranoia().to_string());
            push(tr("tröskel"), c.threshold().to_string());
            let off: Vec<String> = c.disabled.iter().map(|i| i.to_string()).collect();
            push(tr("avstängda regler"), off.join(", "));
        }
        ServiceKind::AccessGateway => {
            let c = crate::zerotrust::config_of(s);
            let users: Vec<String> = c
                .users
                .iter()
                .map(|u| format!("{} ({}, {})", u.name, u.groups.join(", "), tr(u.cert.label())))
                .collect();
            push(tr("användare"), users.join("; "));
            let apps: Vec<String> = c
                .apps
                .iter()
                .map(|a| format!("{} {} ({})", a.name, a.dns, a.groups.join(", ")))
                .collect();
            push(tr("program"), apps.join("; "));
        }
        ServiceKind::Database => {
            push(tr("databas"), name(&s.database).unwrap_or_default());
            push(tr("tillåtna nät"), addrs(&s.allowed_networks));
        }
        ServiceKind::Proxy => {
            push(tr("tillåtna nät"), addrs(&s.allowed_networks));
            push(tr("blockerade domäner"), names(&s.blocked_domains));
        }
        ServiceKind::Vpn => {
            push(tr("läge"), tr(s.vpn_mode.label()).to_string());
            push(tr("tunneladress"), addr(&s.vpn_address).unwrap_or_default());
            push(tr("nät"), addrs(&s.vpn_networks));
            push(tr("gateway"), name(&s.vpn_gateway).unwrap_or_default());
            if crate::ipsec::is_ipsec(s) && !s.ipsec_auth.is_psk() {
                push(tr("inloggning"), tr(s.ipsec_auth.label()).to_string());
                push(tr("certifikat"), tr(s.ipsec_cert.label()).to_string());
            }
        }
        ServiceKind::Ids => {
            push(tr("läge"), tr(s.ids_mode.label()).to_string());
            push(tr("gränssnitt"), name(&s.ids_iface).unwrap_or_default());
            let rules: Vec<String> = s
                .ids_rules
                .iter()
                .filter(|r| r.enabled)
                .filter_map(|r| {
                    let port = if r.port == 0 {
                        String::new()
                    } else {
                        format!(" {}", r.port)
                    };
                    Some(format!(
                        "{} ({} {}{port})",
                        name(&r.name)?,
                        tr(r.action.label()),
                        tr(r.proto.label())
                    ))
                })
                .collect();
            push(tr("regler"), rules.join(", "));
        }
        ServiceKind::Ntp => push(tr("tillåtna nät"), addrs(&s.allowed_networks)),
        // Communitysträngen är hemlig och visas inte.
        ServiceKind::Monitor => push(tr("mål"), addrs(&s.targets)),
        ServiceKind::Prometheus => {
            let p = &s.prometheus;
            push(tr("sparar"), trf(format!("{} timmar", p.retention())));
            let a = &p.alerts;
            let mut rules = Vec::new();
            for (on, name) in [
                (a.device_down, tr("enhet nere")),
                (a.link_down, tr("länk nere")),
                (a.neighbour_down, tr("routinggranne nere")),
            ] {
                if on {
                    rules.push(name.to_string());
                }
            }
            if a.loss_percent > 0 {
                rules.push(trf(format!("förlust över {} %", a.loss_percent)));
            }
            if a.latency_ms > 0 {
                rules.push(trf(format!("svarstid över {} ms", a.latency_ms)));
            }
            push(tr("larm"), rules.join(", "));
        }
        // Lösenorden skrivs aldrig ut, bara namnen.
        ServiceKind::Mail => {
            push(tr("domän"), name(&s.mail_domain).unwrap_or_default());
            push(tr("brevlådor"), accounts(s));
        }
        ServiceKind::Ldap => {
            let base: Vec<String> = s
                .base_dn
                .split(',')
                .filter_map(|p| Some(format!("dc={}", name(p.trim().strip_prefix("dc=")?)?)))
                .collect();
            push(tr("bas-DN"), base.join(","));
            push(tr("användare"), accounts(s));
            let groups: Vec<String> = s
                .groups
                .iter()
                .filter_map(|g| Some(format!("{} ({})", name(&g.name)?, names(&g.members))))
                .collect();
            push(tr("grupper"), groups.join(", "));
        }
        ServiceKind::DomainController => {
            push(tr("domän"), crate::ad::realm(s));
            push(tr("användare"), accounts(s));
            let list = |l: &[crate::model::LdapGroup]| -> String {
                l.iter()
                    .filter_map(|g| Some(format!("{} ({})", name(&g.name)?, names(&g.members))))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            push(tr("grupper"), list(&s.groups));
            push(tr("enheter"), list(&crate::ad::config(s).ous));
            let shares: Vec<String> = s.shares.iter().filter_map(|sh| name(&sh.name)).collect();
            push(tr("utdelningar"), shares.join(", "));
        }
        ServiceKind::Fileserver => {
            if !s.ad_realm.is_empty() {
                push(tr("med i domänen"), name(&s.ad_realm).unwrap_or_default());
            }
            let shares: Vec<String> = s
                .shares
                .iter()
                .filter_map(|sh| {
                    let ro = if sh.read_only { tr(" (bara läsning)") } else { "" };
                    Some(format!("{}{ro}", name(&sh.name)?))
                })
                .collect();
            push(tr("utdelningar"), shares.join(", "));
            push(tr("användare"), accounts(s));
            push(tr("tillåtna nät"), crate::postgres::networks(s).join(", "));
        }
        ServiceKind::Radius => {
            let vlan = |v: Option<u16>| v.map_or_else(String::new, |v| format!(" (VLAN {v})"));
            let users: Vec<String> = s
                .accounts
                .iter()
                .filter_map(|a| Some(format!("{}{}", name(&a.name)?, vlan(a.vlan))))
                .collect();
            push(tr("användare"), users.join(", "));
            let macs: Vec<String> = s
                .mac_accounts
                .iter()
                .filter_map(|m| {
                    let who = name(&m.name).map_or_else(String::new, |n| format!("{n} "));
                    Some(format!(
                        "{who}{}{}",
                        crate::model::mac_normalized(&m.mac)?,
                        vlan(m.vlan)
                    ))
                })
                .collect();
            push(tr("MAC-adresser"), macs.join(", "));
        }
        ServiceKind::Tacacs => {
            let users: Vec<String> = s
                .tacacs
                .users
                .iter()
                .filter_map(|u| Some(format!("{} ({})", name(&u.name)?, name(&u.group)?)))
                .collect();
            push(tr("användare"), users.join(", "));
            let groups: Vec<String> = s
                .tacacs
                .groups
                .iter()
                .filter_map(|g| Some(format!("{} ({})", name(&g.name)?, g.privilege)))
                .collect();
            push(tr("grupper"), groups.join(", "));
        }
        ServiceKind::Pbx => push(tr("ringgrupp"), s.ring_group.trim().to_string()),
        ServiceKind::Rpki => {
            let roas: Vec<String> = crate::rpki::roas_of(s)
                .into_iter()
                .filter_map(|r| {
                    let (net, len, max) = crate::rpki::parsed(r)?;
                    Some(format!("{net}/{len}-{max} AS {}", r.asn))
                })
                .collect();
            push(tr("ROA:er"), roas.join(", "));
        }
        ServiceKind::Mqtt => {
            push(tr("användare"), accounts(s));
            push(
                tr("anonyma"),
                tr(if s.mqtt_anonymous { "tillåtna" } else { "nekas" }).to_string(),
            );
            push(tr("TLS"), tr(if s.https { "ja" } else { "nej" }).to_string());
            push(tr("ACL-rader"), count(s.mqtt_acl.len()));
            push(tr("regler"), count(s.mqtt_rules.len()));
        }
        // Övriga slag visas bara med motor och port.
        _ => {}
    }
    d
}

/// Ett antal, tomt när det är noll.
fn count(n: usize) -> String {
    if n == 0 { String::new() } else { n.to_string() }
}

fn services(o: &mut String, t: &Topology) {
    let mut rows = Vec::new();
    for n in &t.nodes {
        for s in &n.ns.services {
            let port = match s.kind {
                ServiceKind::Mqtt => crate::services::port(s),
                _ if s.port == 0 => s.engine.port(),
                _ => s.port,
            };
            rows.push(vec![
                n.name.clone(),
                tr(s.kind.label()).to_string(),
                tr(s.engine.label()).to_string(),
                if port == 0 {
                    String::new()
                } else {
                    port.to_string()
                },
                service_details(s).join(" | "),
            ]);
        }
    }
    let mut b = String::new();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Tjänst"),
            tr("Program"),
            tr("Port"),
            tr("Inställningar"),
        ],
        &rows,
    );
    section(o, tr("Tjänster"), b);
}

/// Klustren: noderna och apparna. Token tas inte med.
/// IP-telefonerna: nummer, namn och växel (lösenordet visas aldrig).
fn telephony(o: &mut String, t: &Topology) {
    let rows: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter_map(|n| {
            let p = n.ns.phone.as_ref()?;
            Some(vec![
                n.name.clone(),
                name(&p.number).unwrap_or_default(),
                name(&p.name).unwrap_or_default(),
                name(&p.pbx).unwrap_or_default(),
                crate::voip::voice_port(t, n.id).map_or(String::new(), |v| v.2.to_string()),
            ])
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let mut b = String::new();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Nummer"),
            tr("Namn"),
            tr("Växel"),
            tr("Röst-VLAN"),
        ],
        &rows,
    );
    section(o, tr("IP-telefoner"), b);
}

/// IoT-enheterna. Lösenorden visas aldrig.
fn iot_devices(o: &mut String, t: &Topology) {
    let rows: Vec<Vec<String>> = t
        .nodes
        .iter()
        .filter_map(|n| {
            let c = n.ns.iot.as_ref()?;
            Some(vec![
                n.name.clone(),
                tr(c.kind.label()).to_string(),
                name(&c.user).unwrap_or_default(),
                name(&crate::iot::base_topic(n)).unwrap_or_default(),
                crate::iot::broker_of(t, n).map_or(String::new(), |b| b.0.name.clone()),
            ])
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let mut b = String::new();
    table(
        &mut b,
        &[
            tr("Enhet"),
            tr("Slag"),
            tr("Användare"),
            tr("Ämne"),
            tr("Mäklare"),
        ],
        &rows,
    );
    section(o, tr("IoT-enheter"), b);
}

/// Styrnätet: styrenheter, paneler, filter och zoner.
fn industry(o: &mut String, t: &Topology) {
    use crate::modbus;
    let mut rows: Vec<Vec<String>> = Vec::new();
    for n in &t.nodes {
        let zone = modbus::zones::zone_of(t, n).map_or(String::new(), |z| tr(z.label()).to_string());
        let mut row = |what: &'static str, detail: String| {
            rows.push(vec![n.name.clone(), tr(what).to_string(), detail, zone.clone()]);
        };
        if let Some(c) = &n.ns.plc {
            let text = format!("{}, TCP {}, unit {}", tr(c.process.label()), c.port(), c.unit());
            row("Styrenhet", text);
        }
        if n.ns.hmi.is_some() {
            let names: Vec<String> = modbus::hmi_targets(t, n)
                .iter()
                .filter_map(|x| name(&x.name))
                .collect();
            row("Operatörspanel", names.join(", "));
        }
        if let Some(f) = &n.ns.modbus_filter {
            let routes: Vec<String> = f
                .targets
                .iter()
                .filter_map(|x| Some(format!("TCP {} -> {}", x.port, name(&x.plc)?)))
                .collect();
            let rules = trf(format!("{} regler", f.rules.len()));
            row("Modbusfilter", format!("{}; {rules}", routes.join(", ")));
        }
    }
    if rows.is_empty() {
        return;
    }
    let mut b = String::new();
    table(
        &mut b,
        &[tr("Enhet"), tr("Roll"), tr("Inställningar"), tr("Zon")],
        &rows,
    );
    let flows: Vec<Vec<String>> = modbus::zones::flows(t)
        .iter()
        .filter_map(|f| {
            Some(vec![
                name(&f.from)?.to_string(),
                name(&f.to)?.to_string(),
                format!("{}, TCP {}", trl(&f.service), f.port),
            ])
        })
        .collect();
    if !flows.is_empty() {
        table(&mut b, &[tr("Från"), tr("Till"), tr("Släpps")], &flows);
    }
    section(o, tr("Industrinät"), b);
}

fn kubernetes(o: &mut String, t: &Topology) {
    let mut b = String::new();
    for name in crate::k8s::cluster_names(t) {
        let c = crate::k8s::cluster(t, &name);
        let nodes: Vec<Vec<String>> = crate::k8s::members(t, &name)
            .map(|n| {
                vec![
                    name.clone(),
                    n.name.clone(),
                    crate::k8s::of(n).map_or("", |k| k.role.name()).to_string(),
                    crate::k8s::node_addr(t, n).map_or(String::new(), |a| a.1.to_string()),
                    n.container.engine.label().to_string(),
                ]
            })
            .collect();
        table(
            &mut b,
            &[tr("Kluster"), tr("Enhet"), tr("Roll"), tr("Adress"), tr("Motor")],
            &nodes,
        );
        let _ = writeln!(
            b,
            "<p>{}</p>",
            esc(&trf(format!(
                "Poddnät {}, tjänstenät {}. Noderna kör med full tillgång till datorn.",
                c.pod_cidr(),
                c.service_cidr()
            )))
        );
        let apps: Vec<Vec<String>> = c
            .apps
            .iter()
            .enumerate()
            .map(|(i, a)| {
                vec![
                    a.name.clone(),
                    a.image.clone(),
                    a.replicas.to_string(),
                    a.port.to_string(),
                    crate::k8s::node_port(&c, i).map_or(String::new(), |p| p.to_string()),
                    if a.host.is_empty() {
                        String::new()
                    } else {
                        format!("{}{}", a.host, if a.path.is_empty() { "/" } else { &a.path })
                    },
                    crate::k8s::access_text(a),
                    a.volume
                        .as_ref()
                        .map_or(String::new(), |v| format!("{} ({} MB)", v.path, v.size_mb)),
                ]
            })
            .collect();
        table(
            &mut b,
            &[
                tr("App"),
                tr("Avbild"),
                tr("Repliker"),
                tr("Port"),
                "NodePort",
                "Ingress",
                tr("Får nås av"),
                tr("Volym"),
            ],
            &apps,
        );
    }
    if !b.is_empty() {
        section(o, "Kubernetes", b);
    }
}

/// Modellens hemligheter (samma lista som för AI:n) och egen text som inte
/// hör hemma i rapporten, längst först, att stryka ur felsökningens meddelanden.
fn secrets(t: &Topology) -> Vec<String> {
    let mut v = crate::assistant::mask::secrets(t);
    for s in t.nodes.iter().flat_map(|n| &n.ns.services) {
        let own = [&s.ipsec_proposal, &s.page].into_iter();
        for x in own.chain(s.ids_rules.iter().map(|r| &r.pattern)) {
            let x = x.trim();
            if x.chars().count() >= 4 {
                v.push(x.to_string());
            }
        }
    }
    v.sort_by_key(|s| std::cmp::Reverse(s.len()));
    v
}

fn diagnosis(o: &mut String, t: &Topology) {
    let secrets = secrets(t);
    let clean = |s: &str| {
        secrets
            .iter()
            .fold(s.to_string(), |s, x| s.replace(x.as_str(), tr("[dolt]")))
    };
    let checks: Vec<Vec<String>> = validate::validate(t)
        .iter()
        .map(|p| {
            let level = if p.severity == validate::Severity::Error {
                tr("Fel")
            } else {
                tr("Varning")
            };
            let what = p.node.map(|id| node_name(t, id)).unwrap_or_default();
            vec![level.to_string(), what, clean(&trl(&p.message))]
        })
        .collect();
    let findings: Vec<Vec<String>> = pathtrace::troubleshoot(t, None)
        .iter()
        .map(|f| {
            let what = f.node.map(|id| node_name(t, id)).unwrap_or_default();
            vec![what, clean(&trl(&f.message)), clean(&trl(&f.fix_text))]
        })
        .collect();
    let mut b = String::new();
    if checks.is_empty() {
        b.push_str(tr("<p>Kontrollen av ritningen hittade inga problem.</p>\n"));
    }
    table(&mut b, &[tr("Nivå"), tr("Enhet"), tr("Kontroll")], &checks);
    if findings.is_empty() {
        b.push_str(tr("<p>Felsökningen hittade inga fel.</p>\n"));
    }
    table(&mut b, &[tr("Enhet"), tr("Fynd"), tr("Förslag")], &findings);
    b.push_str(tr(
        "<p class=\"muted\">Resultatet bygger på ritningen, inte på ett byggt nät.</p>\n",
    ));
    section(o, tr("Felsökning"), b);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Appliance, DnsRecord, DnsRecordKind, FirewallRule, IdsRule, Route, ServiceEngine, VpnMode, Zone,
    };
    use crate::templates;

    fn no_external(h: &str) {
        for bad in [
            "<script", "src=", "href=", "url(", "@import", "<link", "http://", "https://",
        ] {
            assert!(!h.contains(bad), "{bad}");
        }
    }

    #[test]
    fn labbtesterna_star_i_rapporten_med_senaste_utfallet() {
        assert!(lab_tests(&Topology::default(), None).is_none());
        let mut t = Topology::default();
        let check = crate::uppdrag::Check::Nar {
            fran: "pc1".into(),
            till: "pc2".into(),
            port: None,
            proto: Default::default(),
            byte: None,
            ska: true,
        };
        crate::labbtest::add(&mut t, "<b>ett</b>", check).unwrap();
        let part = lab_tests(&t, None).unwrap();
        assert!(
            part.contains("inte kört") && part.contains("&lt;b&gt;ett"),
            "{part}"
        );
        assert!(!part.contains("<b>"), "{part}");
        no_external(&part);
    }

    #[test]
    fn every_template_gives_a_standalone_report() {
        for tpl in templates::all() {
            let t = (tpl.build)();
            let h = html(&t, "2026-01-02 03:04");
            assert!(
                h.starts_with("<!DOCTYPE html>") && h.ends_with("</html>\n"),
                "{}",
                tpl.id
            );
            for s in [
                "<svg",
                "Adressplan",
                "VLAN",
                "Rutter",
                "Brandväggsregler",
                "Tjänster",
                "Felsökning",
            ] {
                assert!(h.contains(s), "{}: {s}", tpl.id);
            }
            assert!(!h.contains("<?xml"));
            no_external(&h);
            for n in &t.nodes {
                assert!(
                    h.contains(&format!("<td>{}</td>", n.name)),
                    "{}: {}",
                    tpl.id,
                    n.name
                );
            }
        }
    }

    #[test]
    fn content_of_the_company_network() {
        let t = (templates::all()
            .into_iter()
            .find(|x| x.id == "foretagsnat")
            .unwrap()
            .build)();
        let h = html(&t, "idag");
        for s in [
            "10.80.1.100/24",
            "192.0.2.10/24",
            "10.80.1.0/24",
            "port 80/tcp vidarebefordras till 10.80.2.10 port 80",
            "zon foretag.se",
            "www A 10.80.2.10",
            "backends: 10.80.2.11 port 80, 10.80.2.12 port 80",
            "tunneladress: 10.99.0.1/24",
            "outside -&gt; dmz TCP 80",
        ] {
            assert!(h.contains(s), "{s}");
        }
    }

    #[test]
    fn ospf_and_cable_properties_are_listed() {
        let mut t = (templates::all().iter().find(|x| x.id == "ospf").unwrap().build)();
        t.links[0].netem = Some(crate::netem::Netem {
            delay_ms: 20,
            ..Default::default()
        });
        let h = html(&t, "nu");
        assert!(h.contains("OSPF router-id") && h.contains("0.0.0.0"));
        assert!(h.contains("20 ms"));
        // Utan dem finns inga tomma tabeller.
        let h = html(&Topology::default(), "nu");
        assert!(!h.contains("OSPF") && !h.contains("Egenskaper"));
    }

    #[test]
    fn ipv6_settings_are_listed() {
        let mut t = (templates::all()
            .iter()
            .find(|x| x.id == "dualstack")
            .unwrap()
            .build)();
        let page = html(&t, "nu");
        for s in ["IPv6 med SLAAC", "IPv6-annonser", "fd00:12::2"] {
            assert!(page.contains(s), "{s}");
        }
        let r2 = t.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
        r2.ns.ra[0].dhcp6 = true;
        r2.ns.ra[0].pool_start = "fd00:2::100".into();
        r2.ns.ra[0].pool_end = "fd00:2::1ff".into();
        assert!(html(&t, "nu").contains("DHCPv6 fd00:2::100 till fd00:2::1ff"));
        let pc = t.nodes.iter_mut().find(|n| n.name == "pc1").unwrap();
        pc.ns.gateway6 = "fd00:1::99".into();
        assert!(html(&t, "nu").contains("fd00:1::99"));
    }

    #[test]
    fn bonds_and_spanning_tree_are_listed() {
        let of = |id: &str| (templates::all().iter().find(|x| x.id == id).unwrap().build)();
        let h = html(&of("bond"), "nu");
        assert!(h.contains("sw1 - sw2") && h.contains(crate::bond::BondMode::Lacp.label()));
        assert!(html(&of("stp"), "nu").contains("Bryggprioritet"));
        let h = html(&of("ospf"), "nu");
        assert!(!h.contains("Länkaggregering") && !h.contains("Bryggprioritet"));
    }

    #[test]
    fn bgp_and_rip_are_listed() {
        let mut t = (templates::all().iter().find(|x| x.id == "bgp").unwrap().build)();
        let r = t.nodes.iter_mut().find(|n| n.ns.routing.bgp.is_some()).unwrap();
        let asn = r.ns.routing.bgp.as_ref().unwrap().asn.to_string();
        r.ns.routing.rip = Some(crate::frr::Rip {
            ifaces: vec![crate::frr::RipIface {
                iface: "eth7".into(),
                passive: true,
            }],
            update: 0,
        });
        let h = html(&t, "nu");
        assert!(h.contains("BGP-granne") && h.contains(&asn));
        assert!(h.contains("RIP-gränssnitt") && h.contains("eth7") && h.contains("passivt"));
    }

    #[test]
    fn the_lab_file_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("natlabb-rapport-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lab = dir.join("lab.json");
        std::fs::write(&lab, "original").unwrap();
        let t = Topology::default();
        assert!(write(&t, &lab, Some(&lab)).is_err());
        assert_eq!(std::fs::read_to_string(&lab).unwrap(), "original");
        let out = dir.join("lab.html");
        write(&t, &out, Some(&lab)).unwrap();
        assert!(std::fs::read_to_string(&out).unwrap().contains("Labbrapport"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn everything_is_escaped() {
        let mut t = Topology {
            name: "<script>alert(1)</script> & \"x\"".into(),
            ..Topology::default()
        };
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [100.0, 0.0]);
        t.node_mut(a).unwrap().name = "<img onerror=x>".into();
        let l = t.add_link(a, b);
        t.link_mut(l).unwrap().a.iface.name = "<b>".into();
        t.link_mut(l).unwrap().a.iface.addrs = vec!["<i>10.0.0.1".into()];
        t.node_mut(a).unwrap().ns.gateway = "<u>".into();
        t.node_mut(a).unwrap().ns.nft = "add rule <s> drop".into();
        let h = html(&t, "<em>");
        for bad in ["<script", "<img", "<b>", "<i>", "<u>", "<s>", "<em>"] {
            assert!(!h.contains(bad), "{bad}");
        }
        assert!(h.contains("&lt;script&gt;alert(1)"));
    }

    /// Varje fält i modellen som kan bära ett lösenord, en nyckel eller egen text får en
    /// igenkännlig hemlighet. Ingen av dem får finnas i rapporten.
    #[test]
    fn secrets_never_appear() {
        let mut t = Topology::default();
        let mut n = 0;
        let mut secret = || {
            n += 1;
            format!("HEMLIG{n:02}x")
        };
        let mut planted = Vec::new();
        let mut plant = |s: &mut String, v: String| {
            planted.push(v.clone());
            *s = v;
        };
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        plant(&mut t.notes, secret());
        let aaa = &mut t.node_mut(sw).unwrap().ssh.aaa;
        aaa.new_model = true;
        aaa.tacacs.push(crate::aaa::Server::default());
        plant(&mut aaa.tacacs[0].key, secret());
        let tacacs = t.add_appliance(Appliance::Tacacsserver, [800.0, 0.0]);
        let config = &mut t.node_mut(tacacs).unwrap().ns.services[0].tacacs;
        plant(&mut config.key, secret());
        plant(&mut config.users[0].password, secret());
        let db = t.add_appliance(Appliance::Databasserver, [100.0, 0.0]);
        let web = t.add_appliance(Appliance::Webbserver, [200.0, 0.0]);
        let gw = t.add_appliance(Appliance::Vpn, [300.0, 0.0]);
        let dc = t.add_appliance(Appliance::Domankontrollant, [300.0, 100.0]);
        let mut ad = crate::ad::AdConfig::default();
        plant(&mut ad.admin_password, secret());
        t.node_mut(dc).unwrap().ns.services[0].ad = Some(Box::new(ad));
        plant(
            &mut t.node_mut(dc).unwrap().ns.services[0].accounts[0].password,
            secret(),
        );
        let phone = t.add_appliance(Appliance::Iptelefon, [300.0, 200.0]);
        let sensor = t.add_appliance(Appliance::Sensor, [700.0, 200.0]);
        plant(
            &mut t.node_mut(sensor).unwrap().ns.iot.as_mut().unwrap().password,
            secret(),
        );
        plant(
            &mut t.node_mut(phone).unwrap().ns.phone.as_mut().unwrap().password,
            secret(),
        );
        let gw2 = t.add_appliance(Appliance::Vpn, [300.0, 100.0]);
        let ids = t.add_appliance(Appliance::Ids, [400.0, 0.0]);
        let mail = t.add_appliance(Appliance::Epostserver, [400.0, 100.0]);
        let ldap = t.add_appliance(Appliance::Katalogserver, [400.0, 200.0]);
        for id in [mail, ldap] {
            let a = &mut t.node_mut(id).unwrap().ns.services[0].accounts[0];
            plant(&mut a.password, secret());
        }
        // RADIUS-servern, switchens 802.1X och datorns inloggning.
        let radius = t.add_appliance(Appliance::Radiusserver, [400.0, 300.0]);
        {
            let s = &mut t.node_mut(radius).unwrap().ns.services[0];
            plant(&mut s.accounts[0].password, secret());
            plant(&mut s.radius_secret, secret());
        }
        let mut code = crate::gastportal::Code::default();
        plant(&mut code.code, secret());
        let mut account = crate::gastportal::Account {
            user: "eva".into(),
            ..Default::default()
        };
        plant(&mut account.password, secret());
        t.node_mut(gw).unwrap().ns.portals = vec![crate::gastportal::Portal {
            iface: "eth0".into(),
            codes: vec![code],
            accounts: vec![account],
            ..Default::default()
        }];
        let mut hsrp = crate::hsrp::HsrpGroup::default();
        plant(&mut hsrp.password, secret());
        t.node_mut(gw).unwrap().ns.hsrp = vec![hsrp];
        let mut neighbor = crate::frr::BgpNeighbor::default();
        plant(&mut neighbor.password, secret());
        t.node_mut(gw).unwrap().ns.routing.vrfs = vec![crate::vrf::VrfRouting {
            vrf: "kund".into(),
            bgp: Some(crate::frr::Bgp {
                neighbors: vec![neighbor],
                ..Default::default()
            }),
            ..Default::default()
        }];
        let mut dot1x = crate::model::Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.99".into(),
            ..Default::default()
        };
        plant(&mut dot1x.secret, secret());
        t.node_mut(sw).unwrap().switch.dot1x = Some(dot1x);
        {
            let r = t.add_node(NodeKind::Router, [800.0, 0.0]);
            let mut c = crate::pppoe::PppoeClient::default();
            plant(&mut c.password, secret());
            let mut a = crate::pppoe::PppoeAccount {
                name: "anna".into(),
                ..Default::default()
            };
            plant(&mut a.password, secret());
            let mut ap = crate::wifi::ApConfig::default();
            plant(&mut ap.password, secret());
            let mut extra = crate::wifi::Ssid::default();
            plant(&mut extra.password, secret());
            ap.extra.push(extra);
            let mut tunnel = crate::gre::Gre {
                name: "tunnel0".into(),
                ..Default::default()
            };
            plant(&mut tunnel.psk, secret());
            let n = t.node_mut(r).unwrap();
            n.ns.gre = vec![tunnel];
            let mut dmvpn = crate::dmvpn::Dmvpn {
                tunnel: "dmvpn0".into(),
                ..Default::default()
            };
            plant(&mut dmvpn.password, secret());
            plant(&mut dmvpn.psk, secret());
            n.ns.dmvpn = Some(dmvpn);
            n.ns.pppoe = Some(c);
            n.ns.ap = Some(ap);
            n.ns.pppoe_server = Some(crate::pppoe::PppoeServer {
                accounts: vec![a],
                ..Default::default()
            });
        }
        let mut wifi = crate::wifi::WifiLogin::default();
        plant(&mut wifi.password, secret());
        let l = t.add_link(sw, radius);
        t.link_mut(l).unwrap().b.iface.wifi = Some(wifi);
        let mut login = crate::model::EapLogin {
            identity: "anna".into(),
            ..Default::default()
        };
        plant(&mut login.password, secret());
        let l = t.link_mut(l).unwrap();
        l.a.iface.dot1x = true;
        l.b.iface.eap = Some(login);
        let vm = t.add_node(NodeKind::Vm, [500.0, 0.0]);
        let ct = t.add_node(NodeKind::Container, [600.0, 0.0]);
        let az = t.add_node(NodeKind::Azure, [700.0, 0.0]);
        for (i, id) in [db, web, gw, gw2, ids, vm, ct, az].into_iter().enumerate() {
            let l = t.add_link(sw, id);
            t.link_mut(l).unwrap().b.iface.addrs = vec![format!("10.0.0.{}/24", i + 1)];
        }
        {
            let s = &mut t.node_mut(db).unwrap().ns.services[0];
            plant(&mut s.db_password, secret());
            plant(&mut s.sql, format!("CREATE ROLE a PASSWORD '{}';", secret()));
        }
        plant(&mut t.node_mut(web).unwrap().ns.services[0].page, secret());
        // Olika IPsec-nycklar ger ett fynd i felsökningen; en ogiltig ger ett i kontrollen.
        for (id, key) in [(gw, secret()), (gw2, "kort".to_string() + &secret() + " \"")] {
            let s = &mut t.node_mut(id).unwrap().ns.services[0];
            s.engine = ServiceEngine::Strongswan;
            s.vpn_mode = VpnMode::SiteToSite;
            plant(&mut s.ipsec_psk, key);
            plant(&mut s.ipsec_proposal, secret());
        }
        plant(&mut t.node_mut(web).unwrap().ns.services[0].community, secret());
        let mut neighbor = crate::frr::BgpNeighbor {
            address: "10.0.0.2".into(),
            remote_as: 65002,
            ..Default::default()
        };
        plant(&mut neighbor.password, secret());
        t.node_mut(gw).unwrap().ns.routing.bgp = Some(crate::frr::Bgp {
            asn: 65001,
            neighbors: vec![neighbor],
            ..Default::default()
        });
        let mut pattern = String::new();
        plant(&mut pattern, secret());
        t.node_mut(ids).unwrap().ns.services[0].ids_rules.push(IdsRule {
            name: "regel".into(),
            pattern,
            ..IdsRule::default()
        });
        let v = &mut t.node_mut(vm).unwrap().vm;
        plant(&mut v.password, secret());
        plant(&mut v.extra_args, format!("-object secret,data={}", secret()));
        plant(&mut v.disk, format!("/tmp/{}.qcow2", secret()));
        let mut arg = String::new();
        plant(&mut arg, format!("--token={}", secret()));
        t.node_mut(ct).unwrap().container.command = vec![arg];
        let a = &mut t.node_mut(az).unwrap().azure;
        plant(&mut a.subscription, secret());
        plant(&mut a.remote_pubkey, secret());
        let nft = format!(
            "table inet x {{ # {}\n chain c {{ log prefix \"{}\" drop comment \"{}\"\n  iifname \"eth0\" accept\n }}\n}}",
            secret(),
            secret(),
            secret()
        );
        planted.extend(
            nft.split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| w.starts_with("HEMLIG"))
                .map(String::from),
        );
        t.node_mut(gw).unwrap().ns.nft = nft;
        // Vanliga fält finns kvar.
        t.node_mut(web).unwrap().ns.routes.push(Route {
            dest: "10.9.0.0/24".into(),
            via: "10.0.0.3".into(),
            dev: String::new(),
            vrf: String::new(),
        });
        t.node_mut(gw)
            .unwrap()
            .ns
            .firewall_rules
            .push(FirewallRule::default());
        t.node_mut(db).unwrap().ns.services.push(Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Dnsmasq,
            zones: vec![Zone {
                name: "lab.se".into(),
                records: vec![DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "www".into(),
                    value: "10.0.0.2".into(),
                    priority: 0,
                }],
                ..Zone::default()
            }],
            ..Service::default()
        });

        let h = html(&t, "idag");
        assert!(planted.len() >= 18, "{}", planted.len());
        for s in &planted {
            assert!(!h.contains(s.as_str()), "{s} läckte");
        }
        // Inte heller någon del med märket, i någon form.
        assert!(!h.contains("HEMLIG"));
        assert!(h.contains("iifname &quot;eth0&quot; accept"));
        assert!(h.contains("10.9.0.0/24") && h.contains("www A 10.0.0.2"));
    }
}
