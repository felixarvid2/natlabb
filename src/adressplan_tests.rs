//! Tester för adressplaneraren.

use super::*;
use crate::pathtrace::{self, Outcome};
use crate::templates;

fn options(block: &str) -> Options {
    let (nets, v6) = parse_blocks(block).unwrap();
    Options {
        nets,
        v6,
        ..Options::default()
    }
}

fn template(id: &str) -> Topology {
    (templates::all().into_iter().find(|t| t.id == id).unwrap().build)()
}

#[test]
fn kalkylatorn_raknar_och_delar() {
    let c = calc(Net::parse("10.0.1.77/22").unwrap());
    assert_eq!(c.network, "10.0.0.0/22");
    assert_eq!(c.broadcast, "10.0.3.255");
    assert_eq!(c.mask, "255.255.252.0");
    assert_eq!(c.wildcard, "0.0.3.255");
    assert_eq!((c.addresses, c.usable), (1024, 1022));
    let parts = split(Net::parse("10.0.0.0/22").unwrap(), 5).unwrap();
    assert_eq!(parts.len(), 8);
    assert_eq!(parts[1].to_string(), "10.0.0.128/25");
    assert!(split(Net::parse("10.0.0.0/30").unwrap(), 9).is_err());
    assert!(split(Net::parse("10.0.0.0/8").unwrap(), 0).is_err());
    assert_eq!(calc(Net::parse("10.0.0.0/31").unwrap()).usable, 2);
    assert!(parse_blocks("10.0.0.0/16, 10.0.1.0/24").is_err());
    assert!(parse_blocks("fd00::/96 10.0.0.0/16").is_err());
    assert!(parse_blocks("x").is_err());
}

#[test]
fn fritt_utrymme_delas_justerat() {
    let mut f = Free::new(&[Net::parse("10.0.0.0/24").unwrap()]);
    f.remove(Net::parse("10.0.0.0/30").unwrap());
    assert_eq!(f.take(26).unwrap().to_string(), "10.0.0.64/26");
    assert_eq!(f.take(30).unwrap().to_string(), "10.0.0.4/30");
    let total: u64 = f.nets().iter().map(|n| n.size()).sum();
    assert_eq!(total, 256 - 4 - 64 - 4);
}

/// Alla segment får ett eget nät utan överlapp, och det behovet får plats.
fn properties(p: &Plan, o: &Options) {
    let mut seen: Vec<(Option<Net>, Net)> = Vec::new();
    for r in p.rows.iter().filter(|r| !r.locked) {
        let n = r.net.unwrap();
        assert!(o.nets.iter().any(|b| b.covers(n)), "{n} utanför blocket");
        assert_eq!(n.base, n.base & super::mask(n.len), "{n} inte justerat");
        assert!(
            n.usable() >= r.seg.devices.max(r.wanted.min(n.usable())),
            "{}: {} får inte plats i {n}",
            r.seg.name,
            r.seg.devices
        );
        assert!(n.usable() >= r.wanted || r.seg.loopback, "{}: {n}", r.seg.name);
        for (old, other) in &seen {
            // Samma gamla nät ger samma nya.
            if *old == r.seg.old && !r.seg.loopback && r.seg.old.is_some() {
                assert_eq!(*other, n);
            } else {
                assert!(!other.overlaps(n), "{other} överlappar {n}");
            }
        }
        seen.push((r.seg.old, n));
        if let Some((a, b)) = r.pool {
            assert!(n.contains(a.into()) && n.contains(b.into()) && a <= b);
        }
    }
}

/// Vilka par av enheter når varandra enligt vägspårningen?
fn reach(t: &Topology) -> Vec<(String, String, bool)> {
    let ends: Vec<_> = t
        .nodes
        .iter()
        .filter(|n| !n.kind.is_switch())
        .filter(|n| t.links_of(n.id).next().is_some())
        .collect();
    let mut out = Vec::new();
    for a in &ends {
        for b in &ends {
            if a.id == b.id {
                continue;
            }
            let ok = pathtrace::trace(t, a.id, &b.name, None).is_ok_and(|tr| {
                tr.outcome == Outcome::Reached && tr.hops.last().is_some_and(|h| h.node == b.id)
            });
            out.push((a.name.clone(), b.name.clone(), ok));
        }
    }
    out
}

fn errors(t: &Topology) -> Vec<String> {
    crate::validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == crate::validate::Severity::Error)
        .map(|p| p.message)
        .collect()
}

/// Mallar där par får skilja efter omplaneringen, med skälet.
const EXCEPTIONS: [(&str, &str); 0] = [];

#[test]
fn alla_mallar_behaller_nabarheten_efter_omplanering() {
    let mut problems = Vec::new();
    for tpl in templates::all() {
        let t = (tpl.build)();
        if segments(&t).is_empty() {
            continue;
        }
        let mut o = options("10.200.0.0/16");
        // Även de publika näten ska gå att planera om när någon ber om det.
        o.unlocked = segments(&t)
            .into_iter()
            .filter(|s| s.public() && !s.nested)
            .map(|s| s.key)
            .collect();
        let p = match plan(&t, &o) {
            Ok(p) => p,
            Err(e) => {
                problems.push(format!("{}: {e}", tpl.id));
                continue;
            }
        };
        properties(&p, &o);
        let before = errors(&t);
        let after = errors(&p.result);
        let new: Vec<_> = after.iter().filter(|e| !before.contains(e)).collect();
        if !new.is_empty() {
            problems.push(format!("{}: nya fel {new:?}\n{}", tpl.id, text(&p)));
        }
        if EXCEPTIONS.iter().any(|e| e.0 == tpl.id) {
            continue;
        }
        let (a, b) = (reach(&t), reach(&p.result));
        if a != b {
            let diff: Vec<_> = a.iter().zip(&b).filter(|(x, y)| x != y).take(6).collect();
            problems.push(format!("{}: {diff:?}\n{}", tpl.id, text(&p)));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

#[test]
fn omplaneringen_ar_stabil_och_rör_inget_annat() {
    for id in ["ospf", "vrrp", "hsrp", "dhcp"] {
        let t = template(id);
        let o = options("10.200.0.0/16");
        let p = plan(&t, &o).unwrap();
        let again = plan(&p.result, &o).unwrap();
        assert!(
            again
                .changes
                .iter()
                .all(|c| c.old == c.new || c.place.contains("DHCP")),
            "{:?}",
            again.changes
        );
        assert_eq!(p.result.nodes.len(), t.nodes.len());
        assert_eq!(p.result.links.len(), t.links.len());
    }
}

#[test]
fn gateway_sist_och_last_segment() {
    let t = template("01b");
    let mut o = options("192.168.100.0/22");
    o.gateway_last = true;
    o.link31 = true;
    o.group = true;
    let first = segments(&t)[0].clone();
    o.locked.insert(first.key.clone());
    let p = plan(&t, &o).unwrap();
    for r in &p.rows {
        if r.locked {
            assert_eq!(r.net, first.old);
        } else if let (Some(g), Some(n)) = (r.gateway, r.net) {
            assert_eq!(u32::from(g), n.hosts().1);
        }
    }
    assert!(csv(&p).lines().count() == p.rows.len() + 1);
}

#[test]
fn publika_nat_behaller_sina_adresser_fran_borjan() {
    let mut t = template("ospf");
    let seg = segments(&t)
        .into_iter()
        .find(|s| s.old.is_some() && !s.loopback)
        .unwrap();
    let old = seg.old.unwrap().to_string();
    let net = old
        .split('/')
        .next()
        .unwrap()
        .rsplit_once('.')
        .unwrap()
        .0
        .to_string();
    let text = serde_json::to_string(&t)
        .unwrap()
        .replace(&format!("{net}."), "203.0.113.");
    t = serde_json::from_str(&text).unwrap();
    let mut o = options("10.200.0.0/16");
    let row = |o: &Options| {
        plan(&t, o)
            .unwrap()
            .rows
            .into_iter()
            .find(|r| r.seg.key == seg.key)
            .unwrap()
    };
    let r = row(&o);
    assert!(r.seg.public() && r.locked, "{r:?}");
    assert_eq!(r.net, r.seg.old);
    o.unlocked.insert(seg.key.clone());
    assert!(!row(&o).locked);
}

#[test]
fn for_litet_block_ger_ett_begripligt_fel() {
    let t = template("ospf");
    let e = plan(&t, &options("10.0.0.0/30")).unwrap_err();
    assert!(e.contains("plats"), "{e}");
}

#[test]
fn ipv6_ger_ett_64_per_segment() {
    let t = template("ospf");
    let p = plan(&t, &options("10.200.0.0/16 2001:db8:10::/48")).unwrap();
    let mut seen = BTreeSet::new();
    for r in p.rows.iter().filter(|r| !r.seg.loopback) {
        assert!(seen.insert(r.net6.unwrap()));
    }
    assert!(errors(&p.result).is_empty(), "{:?}", errors(&p.result));
    let has = |a: &String| a.contains("2001:db8:10:");
    assert!(
        p.result
            .links
            .iter()
            .any(|l| l.a.iface.addrs.iter().any(has) || l.b.iface.addrs.iter().any(has))
    );
}

#[test]
fn det_osakra_lamnas_och_listas() {
    let mut t = template("ospf");
    let r = t.nodes.iter().position(|n| n.kind == NodeKind::Router).unwrap();
    let seg = segments(&t).into_iter().find(|s| s.old.is_some()).unwrap();
    let old = seg.old.unwrap();
    // Ett halvt nät och en adress som ingen har.
    let half = Net {
        base: old.base,
        len: old.len + 1,
    };
    let nobody = Ipv4Addr::from(old.base + 200);
    t.nodes[r].ns.nft = format!("ip saddr {half} drop\nip saddr {nobody} drop");
    t.notes = format!("Servern finns på {nobody}.");
    let p = plan(&t, &options("10.200.0.0/16")).unwrap();
    let all = p.review.join("\n");
    assert!(all.contains(&half.to_string()), "{all}");
    assert!(all.contains(&nobody.to_string()), "{all}");
    assert_eq!(p.result.nodes[r].ns.nft, t.nodes[r].ns.nft);
    assert_eq!(p.result.notes, t.notes);
}

#[test]
fn acl_och_supernat_skrivs_om() {
    let t = template("acl");
    let p = plan(&t, &options("10.200.0.0/16")).unwrap();
    assert!(p.changes.iter().any(|c| c.old.contains("0.0.0.")), "{}", text(&p));
}
