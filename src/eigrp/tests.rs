//! DUAL och protokollet med flera routrar i minnet, och tolken med skräp.

use std::net::Ipv4Addr;
use std::time::Instant;

use super::proto::{self, Metric, Packet, Prefix, Route, Tlv};
use super::router::{Interface, Router, Settings};
use super::sim::Sim;
use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn net(s: &str) -> Prefix {
    let (a, l) = s.split_once('/').unwrap();
    Prefix::new(ip(a), l.parse().unwrap())
}

/// Ett nät av routrar: länkar (a, b) får 10.0.N.0/24, och varje router i
/// `stubs` ett eget nät 10.1xx.0.0/24.
struct Lab {
    sim: Sim,
    /// (router, gränssnitt) per länk.
    links: Vec<[(usize, usize); 2]>,
    stubs: Vec<(usize, usize)>,
}

fn lab(routers: usize, links: &[(usize, usize)], stubs: &[usize]) -> Lab {
    let mut ifaces: Vec<Vec<(String, Ipv4Addr)>> = vec![Vec::new(); routers];
    let mut segments = Vec::new();
    let mut ends = Vec::new();
    for (n, &(a, b)) in links.iter().enumerate() {
        let x = (a, ifaces[a].len());
        ifaces[a].push((format!("l{n}"), Ipv4Addr::new(10, 0, n as u8, 1)));
        let y = (b, ifaces[b].len());
        ifaces[b].push((format!("l{n}"), Ipv4Addr::new(10, 0, n as u8, 2)));
        segments.push(vec![x, y]);
        ends.push([x, y]);
    }
    let mut stub_ends = Vec::new();
    for &r in stubs {
        stub_ends.push((r, ifaces[r].len()));
        ifaces[r].push(("st".into(), Ipv4Addr::new(10, 100 + r as u8, 0, 1)));
    }
    let now = Instant::now();
    let list = (0..routers)
        .map(|r| {
            let settings = Settings {
                asn: 10,
                router_id: Ipv4Addr::new(1, 1, 1, r as u8 + 1),
                k: DEFAULT_K,
                variance: 1,
                maximum_paths: 4,
                active_time: 20,
                networks: vec![(ip("10.0.0.0"), ip("0.255.255.255"))],
                redistribute_connected: false,
                redistribute_static: false,
                statics: Vec::new(),
                interfaces: ifaces[r]
                    .iter()
                    .map(|(name, _)| Interface {
                        name: name.clone(),
                        bandwidth: 100_000,
                        delay: 10,
                        hello: 5,
                        hold: 15,
                        passive: name == "st",
                    })
                    .collect(),
            };
            let mut router = Router::new(settings, 1000 * r as u32 + 7);
            for (i, (_, a)) in ifaces[r].iter().enumerate() {
                router.set_iface(i, true, vec![(*a, 24)], now);
            }
            router
        })
        .collect();
    let mut sim = Sim::new(list, segments);
    sim.now = now;
    Lab {
        sim,
        links: ends,
        stubs: stub_ends,
    }
}

impl Lab {
    /// Länk `n` upp eller ner i båda ändar.
    fn link(&mut self, n: usize, up: bool) {
        for (r, i) in self.links[n] {
            let a = Ipv4Addr::new(10, 0, n as u8, if self.links[n][0].0 == r { 1 } else { 2 });
            let now = self.sim.now;
            self.sim.routers[r].set_iface(i, up, vec![(a, 24)], now);
        }
        self.sim.deliver();
    }

    fn settle(&mut self) {
        assert!(self.sim.converge(400), "nätet blev aldrig stilla");
        for r in &self.sim.routers {
            assert!(
                r.dual.view().iter().all(|v| !v.active),
                "en rutt är fortfarande aktiv: {:?}",
                r.dual.view()
            );
        }
    }

    /// Nästa hopp (routerns nummer) till stubbnätet hos `to`.
    fn next(&self, from: usize, to: usize) -> Vec<usize> {
        let p = net(&format!("10.{}.0.0/24", 100 + to));
        let Some(route) = self.sim.routers[from]
            .routes()
            .into_iter()
            .find(|r| r.prefix == p)
        else {
            return Vec::new();
        };
        let mut out: Vec<usize> = route
            .hops
            .iter()
            .map(|(_, i)| {
                self.links
                    .iter()
                    .find_map(|l| match (l[0] == (from, *i), l[1] == (from, *i)) {
                        (true, _) => Some(l[1].0),
                        (_, true) => Some(l[0].0),
                        _ => None,
                    })
                    .unwrap()
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// Följer vägen till stubbnätet: ingen slinga, och den kommer fram.
    fn reaches(&self, from: usize, to: usize) -> bool {
        let mut at = from;
        for _ in 0..self.sim.routers.len() {
            if at == to {
                return true;
            }
            match self.next(at, to).first() {
                Some(&n) => at = n,
                None => return false,
            }
        }
        false
    }
}

#[test]
fn triangeln_konvergerar_och_viker_undan() {
    let mut l = lab(3, &[(0, 1), (1, 2), (0, 2)], &[0, 2]);
    l.settle();
    assert_eq!(l.next(0, 2), [2]);
    assert_eq!(l.next(1, 2), [2]);
    assert_eq!(l.next(2, 0), [0]);
    let fd = l.sim.routers[0].routes();
    let stub = fd.iter().find(|r| r.prefix == net("10.102.0.0/24")).unwrap();
    // Som FRR och Cisco: ett hopp över 100 Mbit/s med 100 us.
    assert_eq!(stub.metric, 30720);
    // Två lika dyra vägar till länken mellan de andra.
    let other = fd.iter().find(|r| r.prefix == net("10.0.1.0/24")).unwrap();
    assert_eq!(other.hops.len(), 2);
    l.link(2, false);
    l.settle();
    assert_eq!(l.next(0, 2), [1]);
    assert_eq!(l.next(2, 0), [1]);
    l.link(2, true);
    l.settle();
    assert_eq!(l.next(0, 2), [2]);
}

#[test]
fn feasible_successor_tar_over_utan_fraga() {
    // Router 0 har en dyrare reservväg via 3 som uppfyller villkoret.
    let mut l = lab(4, &[(0, 1), (1, 2), (0, 3), (3, 2)], &[2]);
    // Reservvägen dyrare hos router 0.
    l.sim.routers[0].settings.interfaces[1].delay = 20;
    let link = super::dual::Link {
        bandwidth: 100_000,
        delay: 20,
        mtu: 1500,
    };
    let now = l.sim.now;
    l.sim.routers[0].dual.set_link(1, link, now);
    l.settle();
    assert_eq!(l.next(0, 2), [1]);
    let p = net("10.102.0.0/24");
    let view = l.sim.routers[0]
        .dual
        .view()
        .into_iter()
        .find(|v| v.prefix == p)
        .unwrap();
    assert!(view.paths.iter().any(|x| !x.successor && x.feasible), "{view:?}");
    // Länken bort: reservvägen används genast, utan att något paket går.
    for (r, i) in l.links[0] {
        let now = l.sim.now;
        let a = Ipv4Addr::new(10, 0, 0, if r == 0 { 1 } else { 2 });
        l.sim.routers[r].set_iface(i, false, vec![(a, 24)], now);
    }
    assert_eq!(l.next(0, 2), [3]);
    let active = l.sim.routers[0]
        .dual
        .view()
        .into_iter()
        .any(|v| v.prefix == p && v.active);
    assert!(!active);
    l.settle();
    assert_eq!(l.next(0, 2), [3]);
}

#[test]
fn utan_feasible_successor_fragar_den_grannarna() {
    // Kedjan 0-1-2 och en lång väg 0-3-4-2 som inte uppfyller villkoret.
    let mut l = lab(5, &[(0, 1), (1, 2), (0, 3), (3, 4), (4, 2)], &[2]);
    l.settle();
    assert_eq!(l.next(0, 2), [1]);
    let view = l.sim.routers[0]
        .dual
        .view()
        .into_iter()
        .find(|v| v.prefix == net("10.102.0.0/24"))
        .unwrap();
    assert!(view.paths.iter().all(|x| x.successor || !x.feasible), "{view:?}");
    l.link(0, false);
    l.settle();
    assert_eq!(l.next(0, 2), [3]);
    assert!(l.reaches(1, 2) && l.reaches(3, 2));
}

#[test]
fn router_som_forsvinner_och_natet_som_dor_rakas_inte_till_oandligheten() {
    // Ring om sex med stubbnät på två.
    let links = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 0), (1, 4)];
    let mut l = lab(6, &links, &[0, 3]);
    l.settle();
    for a in 0..6 {
        assert!(l.reaches(a, 0) && l.reaches(a, 3), "router {a}");
    }
    // Router 1 blir tyst: grannarnas hålltid går ut.
    l.sim.loss = Box::new(|from, to, _| from == 1 || to == 1);
    l.settle();
    for a in [0, 2, 3, 4, 5] {
        assert!(l.reaches(a, 0) && l.reaches(a, 3), "router {a}");
    }
    // Stubbnätet hos 3 försvinner: det ska bort överallt utan att räknas upp.
    let (r, i) = l.stubs[1];
    let now = l.sim.now;
    l.sim.routers[r].set_iface(i, false, Vec::new(), now);
    l.sim.deliver();
    l.settle();
    for a in [0, 2, 4, 5] {
        assert!(l.next(a, 3).is_empty(), "router {a} har kvar en rutt");
        assert!(
            !l.sim.routers[a]
                .dual
                .view()
                .iter()
                .any(|v| v.prefix == net("10.103.0.0/24")),
            "router {a}"
        );
    }
}

#[test]
fn paketforlust_repareras_av_rtp() {
    let links = [(0, 1), (1, 2), (0, 2), (2, 3)];
    let mut l = lab(4, &links, &[0, 3]);
    // Vart tredje kvitterade paket och varje femte ACK försvinner.
    let mut count = 0u32;
    l.sim.loss = Box::new(move |_, _, b| {
        count += 1;
        let hello = b.get(1) == Some(&proto::OPC_HELLO);
        if hello { count % 5 == 0 } else { count % 3 == 0 }
    });
    l.settle();
    assert!(l.reaches(0, 3) && l.reaches(3, 0));
    l.link(2, false);
    l.settle();
    assert_eq!(l.next(0, 3), [1]);
    assert!(l.reaches(3, 0));
    l.link(2, true);
    l.settle();
    assert_eq!(l.next(0, 3), [2]);
}

#[test]
fn stuck_in_active_startar_om_grannskapet() {
    let mut l = lab(3, &[(0, 1), (1, 2)], &[0]);
    l.settle();
    // Router 2 hör Hello och kvitterar, men frågorna når den aldrig, och
    // router 1 får aldrig något svar: kvittenserna tar hand om det.
    l.sim.loss = Box::new(|from, to, b| {
        from == 1 && to == 2 && matches!(b.get(1), Some(&proto::OPC_QUERY | &proto::OPC_SIA_QUERY))
    });
    let (r, i) = l.stubs[0];
    let now = l.sim.now;
    l.sim.routers[r].set_iface(i, false, Vec::new(), now);
    l.sim.deliver();
    l.sim.run(200);
    for r in &l.sim.routers {
        assert!(r.dual.view().iter().all(|v| !v.active), "{:?}", r.dual.view());
    }
}

#[test]
fn omstartad_router_far_tabellen_igen() {
    let mut l = lab(3, &[(0, 1), (1, 2)], &[0, 2]);
    l.settle();
    // Router 1 startar om utan avsked.
    let now = l.sim.now;
    let old = &l.sim.routers[1];
    let mut new = Router::new(old.settings.clone(), 99_999);
    for i in 0..2 {
        let a = old.address(i).unwrap();
        new.set_iface(i, true, vec![(a, 24)], now);
    }
    l.sim.routers[1] = new;
    l.settle();
    assert!(l.reaches(0, 2) && l.reaches(2, 0));
    assert_eq!(l.next(1, 0), [0]);
    // Och avskedet gör att grannarna släpper genast.
    l.sim.routers[1].shutdown();
    l.sim.loss = Box::new(|from, _, b| from == 1 && b.len() < 30);
    l.sim.deliver();
    assert!(l.next(0, 2).is_empty(), "{:?}", l.next(0, 2));
}

#[test]
fn variance_ger_olika_dyra_vagar() {
    let mut l = lab(4, &[(0, 1), (1, 2), (0, 3), (3, 2)], &[2]);
    l.sim.routers[0].settings.interfaces[1].delay = 20;
    l.sim.routers[0].dual.variance = 2;
    let link = super::dual::Link {
        bandwidth: 100_000,
        delay: 20,
        mtu: 1500,
    };
    let now = l.sim.now;
    l.sim.routers[0].dual.set_link(1, link, now);
    l.settle();
    assert_eq!(l.next(0, 2), [1, 3]);
}

#[test]
fn fel_as_eller_k_varden_ger_inga_grannar() {
    for change in [
        |s: &mut Settings| s.asn = 11,
        |s: &mut Settings| s.k = [1, 1, 1, 0, 0],
    ] {
        let mut l = lab(2, &[(0, 1)], &[0]);
        change(&mut l.sim.routers[1].settings);
        l.sim.routers[1].dual.k = l.sim.routers[1].settings.k;
        l.sim.run(30);
        assert!(l.sim.routers.iter().all(|r| r.routes().is_empty()));
        let s = l.sim.routers[0].status(l.sim.now);
        assert!(s.neighbors.is_empty(), "{s:?}");
    }
}

#[test]
fn avsandare_utanfor_natet_raknas_inte() {
    let mut l = lab(2, &[(0, 1)], &[]);
    let mut hello = Packet::new(proto::OPC_HELLO, 10);
    hello.tlvs.push(Tlv::Parameters {
        k: [1, 0, 1, 0, 0, 0],
        hold: 15,
    });
    let bytes = proto::encode(&hello);
    let now = l.sim.now;
    for from in ["192.168.1.1", "10.0.0.1"] {
        l.sim.routers[0].receive(0, ip(from), &bytes, now);
    }
    assert!(l.sim.routers[0].status(now).neighbors.is_empty());
    // Högst 32 grannar på ett gränssnitt.
    for x in 2..80 {
        l.sim.routers[0].receive(0, Ipv4Addr::new(10, 0, 0, x), &bytes, now);
    }
    assert_eq!(
        l.sim.routers[0].status(now).neighbors.len(),
        super::router::MAX_NEIGHBORS
    );
}

#[test]
fn antalet_natnat_har_ett_tak() {
    let mut d = super::dual::Dual::new(DEFAULT_K);
    let link = super::dual::Link {
        bandwidth: 100_000,
        delay: 10,
        mtu: 1500,
    };
    d.add_neighbor(1, 0, link);
    let now = Instant::now();
    for i in 0..3000u32 {
        let route = Route {
            next_hop: Ipv4Addr::UNSPECIFIED,
            prefix: Prefix::new(Ipv4Addr::from(0x0a00_0000 + i * 256), 24),
            metric: link.local_metric(),
            external: None,
        };
        d.receive(1, super::dual::Kind::Update, &route, now);
        d.out.clear();
    }
    assert_eq!(d.view().len(), super::dual::MAX_PREFIXES);
}

fn sample() -> Packet {
    let mut p = Packet::new(proto::OPC_UPDATE, 100);
    p.flags = proto::FLAG_INIT;
    p.seq = 7;
    p.ack = 3;
    p.tlvs.push(Tlv::Parameters {
        k: [1, 0, 1, 0, 0, 0],
        hold: 15,
    });
    p.tlvs.push(Tlv::Sequence(vec![ip("10.0.0.1")]));
    p.tlvs.push(Tlv::Termination(vec![ip("10.0.0.2")]));
    for (prefix, external) in [
        ("0.0.0.0/0", false),
        ("10.0.0.0/8", false),
        ("10.1.128.0/17", true),
        ("192.168.5.4/32", false),
    ] {
        p.tlvs.push(Tlv::Route(Route {
            next_hop: Ipv4Addr::UNSPECIFIED,
            prefix: net(prefix),
            metric: Metric {
                delay: 25600,
                bandwidth: 25600,
                mtu: 1500,
                hops: 2,
                reliability: 255,
                load: 1,
                tag: 0,
                flags: 0,
            },
            external: external.then_some(proto::External {
                router_id: ip("1.2.3.4"),
                asn: 0,
                tag: 5,
                metric: 6,
                protocol: proto::EXT_STATIC,
                flags: 0,
            }),
        }));
    }
    p
}

#[test]
fn paketen_gar_tur_och_retur() {
    let p = sample();
    let b = proto::encode(&p);
    // Klassiska TLV:er: 4 + nästa hopp 4 + metrik 16 + längd och adress.
    assert_eq!(proto::decode(&b), Some(p));
    assert_eq!(b[0], 2);
    assert_eq!(proto::checksum(&b), 0);
}

#[test]
fn skrap_ger_aldrig_panik() {
    let good = proto::encode(&sample());
    for len in 0..good.len() {
        let mut b = good[..len].to_vec();
        proto::decode(&b);
        if b.len() >= 4 {
            b[2..4].copy_from_slice(&[0, 0]);
            let sum = proto::checksum(&b);
            b[2..4].copy_from_slice(&sum.to_be_bytes());
            proto::decode(&b);
        }
    }
    // Pseudoslumpade ändringar med rätt kontrollsumma, även genom routern.
    let mut seed = 12345u64;
    let mut random = move || {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize
    };
    let mut l = lab(2, &[(0, 1)], &[0]);
    l.settle();
    let now = l.sim.now;
    for _ in 0..30_000 {
        let mut b = good.clone();
        b[17] = 10;
        b[18..20].copy_from_slice(&10u16.to_be_bytes());
        for _ in 0..1 + random() % 6 {
            let i = random() % b.len();
            b[i] = random() as u8;
        }
        if random() % 4 == 0 {
            b.truncate(random() % b.len());
        }
        if b.len() >= 20 {
            b[2..4].copy_from_slice(&[0, 0]);
            let sum = proto::checksum(&b);
            b[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        l.sim.routers[0].receive(0, ip("10.0.0.2"), &b, now);
        l.sim.routers[0].take_output();
    }
    assert!(proto::decode(&vec![0; proto::MAX_PACKET + 1]).is_none());
    l.sim.run(60);
}

#[test]
fn natverk_och_kontroll() {
    assert_eq!(
        parse_network("10.1.2.3/24"),
        Some((ip("10.1.2.0"), ip("0.0.0.255")))
    );
    assert_eq!(
        parse_network("192.168.1.0 0.0.0.255"),
        Some((ip("192.168.1.0"), ip("0.0.0.255")))
    );
    assert_eq!(
        parse_network("10.5.5.5"),
        Some((ip("10.0.0.0"), ip("0.255.255.255")))
    );
    for bad in ["", "x", "10.0.0.0/33", "10.0.0.0 1 2", "-a"] {
        assert_eq!(parse_network(bad), None, "{bad}");
    }
    let good = Eigrp {
        asn: 1,
        networks: vec!["10.0.0.0".into()],
        ..Eigrp::default()
    };
    assert!(check(&good).is_ok());
    // Utan nät går det att spara (IOS: router eigrp före network).
    assert!(
        check(&Eigrp {
            networks: vec![],
            ..good.clone()
        })
        .is_ok()
    );
    for bad in [
        Eigrp {
            asn: 0,
            ..good.clone()
        },
        Eigrp {
            router_id: "0.0.0.0".into(),
            ..good.clone()
        },
        Eigrp {
            k: Some([0, 0, 0, 0, 0]),
            ..good.clone()
        },
        Eigrp {
            passive: vec!["-x".into()],
            ..good.clone()
        },
        Eigrp {
            ifaces: vec![EigrpIface {
                iface: "eth0".into(),
                hello: 20,
                ..EigrpIface::default()
            }],
            ..good.clone()
        },
    ] {
        assert!(check(&bad).is_err(), "{bad:?}");
    }
    assert!(!dir_ok("/run/natlabb/eigrp/.."));
    assert!(dir_ok("/run/natlabb/eigrp/r1"));
}

#[test]
fn problemen_namner_det_som_hindrar_grannskap() {
    let t = (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "eigrp")
        .unwrap()
        .build)();
    assert_eq!(crate::eigrp::problems(&t), Vec::new());
    let with = |f: &dyn Fn(&mut Eigrp)| {
        let mut t = t.clone();
        let r2 = t.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
        f(r2.ns.eigrp.as_mut().unwrap());
        crate::eigrp::problems(&t)
            .into_iter()
            .map(|p| p.1)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(with(&|e| e.asn = 20).contains("olika EIGRP-AS"));
    assert!(with(&|e| e.k = Some([1, 1, 1, 0, 0])).contains("olika K-värden"));
    assert!(with(&|e| e.passive = vec!["eth1".into(), "eth2".into()]).contains("inget gemensamt nät"));
    assert!(with(&|e| e.networks.clear()).contains("inget nät"));
    assert!(with(&|e| e.passive = vec!["eth9".into()]).contains("inte finns"));
}

/// FRR:s eigrpd använder samma sekvensnummer för en Update till gruppen och
/// ett Reply till en granne: det andra paketet får inte kastas.
#[test]
fn samma_sekvensnummer_med_annat_innehall_behandlas() {
    let now = std::time::Instant::now();
    let net = |x: &str| (ip(x), ip("0.0.0.255"));
    let settings = Settings {
        asn: 1,
        router_id: ip("1.1.1.1"),
        k: DEFAULT_K,
        variance: 1,
        maximum_paths: 4,
        active_time: 60,
        networks: vec![net("10.0.12.0")],
        redistribute_connected: false,
        redistribute_static: false,
        statics: Vec::new(),
        interfaces: vec![Interface {
            name: "eth0".into(),
            bandwidth: 100_000,
            delay: 10,
            hello: 5,
            hold: 15,
            passive: false,
        }],
    };
    let mut r = Router::new(settings, 1);
    r.set_iface(0, true, vec![(ip("10.0.12.1"), 24)], now);
    let from = ip("10.0.12.2");
    let mut hello = Packet::new(proto::OPC_HELLO, 1);
    hello.tlvs.push(Tlv::Parameters {
        k: [1, 0, 1, 0, 0, 0],
        hold: 15,
    });
    r.receive(0, from, &proto::encode(&hello), now);
    let seq = r
        .take_output()
        .iter()
        .filter_map(|s| proto::decode(&s.bytes))
        .find(|p| p.flags & proto::FLAG_INIT != 0)
        .unwrap()
        .seq;
    let mut init = Packet::new(proto::OPC_UPDATE, 1);
    init.flags = proto::FLAG_INIT;
    init.seq = 7;
    init.ack = seq;
    r.receive(0, from, &proto::encode(&init), now);
    let route = |prefix: &str, opcode: u8| {
        let mut p = Packet::new(opcode, 1);
        p.seq = 11;
        p.tlvs.push(Tlv::Route(proto::Route {
            next_hop: std::net::Ipv4Addr::UNSPECIFIED,
            prefix: Prefix::new(ip(prefix), 24),
            metric: proto::Metric {
                delay: 2560,
                bandwidth: 25600,
                mtu: 1500,
                hops: 0,
                reliability: 255,
                load: 1,
                tag: 0,
                flags: 0,
            },
            external: None,
        }));
        proto::encode(&p)
    };
    r.receive(0, from, &route("10.5.0.0", proto::OPC_UPDATE), now);
    r.receive(0, from, &route("10.6.0.0", proto::OPC_REPLY), now);
    let mut got: Vec<String> = r.routes().iter().map(|x| x.prefix.to_string()).collect();
    got.sort();
    assert_eq!(got, ["10.5.0.0/24", "10.6.0.0/24"]);
}
