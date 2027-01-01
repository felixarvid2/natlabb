use super::process::{self, Plant, Table};
use super::proto::{self, Frame, Request};
use super::*;
use crate::model::Topology;

fn template() -> Topology {
    let t = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "industri")
        .unwrap();
    (t.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    by_name(t, name).unwrap().id
}

fn pdu(plant: &mut Plant, bytes: &[u8]) -> Result<Vec<u8>, u8> {
    Request::parse(bytes).and_then(|r| plant.handle(&r))
}

#[test]
fn felkoder_for_funktion_adress_och_varde() {
    let mut p = Plant::new(ProcessKind::Tank);
    // Okänd funktion.
    assert_eq!(pdu(&mut p, &[8, 0, 0, 0, 0]), Err(1));
    assert_eq!(pdu(&mut p, &[]), Err(1));
    // Adress utanför kartan.
    assert_eq!(pdu(&mut p, &[3, 0, 2, 0, 1]), Err(2));
    assert_eq!(pdu(&mut p, &[4, 0, 0, 0, 4]), Err(2));
    assert_eq!(pdu(&mut p, &[5, 0, 9, 0xFF, 0]), Err(2));
    assert_eq!(pdu(&mut p, &[3, 0xFF, 0xFF, 0, 2]), Err(2));
    // Värde eller antal utanför gränserna.
    assert_eq!(pdu(&mut p, &[3, 0, 0, 0, 0]), Err(3));
    assert_eq!(pdu(&mut p, &[3, 0, 0, 0, 126]), Err(3));
    assert_eq!(pdu(&mut p, &[1, 0, 0, 7, 0xD1]), Err(3));
    assert_eq!(pdu(&mut p, &[5, 0, 1, 0, 1]), Err(3));
    assert_eq!(pdu(&mut p, &[6, 0, 0, 0, 101]), Err(3));
    assert_eq!(pdu(&mut p, &[16, 0, 0, 0, 2, 3, 0, 1, 0]), Err(3));
    assert_eq!(pdu(&mut p, &[3, 0]), Err(3));
    // Flera värden skrivs helt eller inte alls.
    assert_eq!(pdu(&mut p, &[16, 0, 0, 0, 2, 4, 0, 10, 0, 5]), Err(3));
    assert_eq!(p.values(Table::Holding), [60, 90]);
}

#[test]
fn alla_funktionskoder_fungerar() {
    let mut p = Plant::new(ProcessKind::Tank);
    assert_eq!(pdu(&mut p, &[1, 0, 0, 0, 4]).unwrap(), [1, 1, 0b0111]);
    assert_eq!(pdu(&mut p, &[2, 0, 0, 0, 2]).unwrap(), [2, 1, 0b10]);
    assert_eq!(pdu(&mut p, &[3, 0, 0, 0, 2]).unwrap(), [3, 4, 0, 60, 0, 90]);
    assert_eq!(pdu(&mut p, &[4, 0, 0, 0, 1]).unwrap(), [4, 2, 0, 40]);
    assert_eq!(pdu(&mut p, &[5, 0, 0, 0, 0]).unwrap(), [5, 0, 0, 0, 0]);
    assert_eq!(pdu(&mut p, &[6, 0, 0, 0, 70]).unwrap(), [6, 0, 0, 0, 70]);
    assert_eq!(pdu(&mut p, &[15, 0, 1, 0, 2, 1, 0b00]).unwrap(), [15, 0, 1, 0, 2]);
    assert_eq!(p.values(Table::Coil), [0, 0, 0, 0]);
    assert_eq!(
        pdu(&mut p, &[16, 0, 0, 0, 2, 4, 0, 55, 0, 95]).unwrap(),
        [16, 0, 0, 0, 2]
    );
    assert_eq!(p.values(Table::Holding), [55, 95]);
}

fn run(p: &mut Plant, seconds: u32) {
    for _ in 0..seconds * 5 {
        p.step(0.2);
    }
}

#[test]
fn processerna_reagerar_pa_skrivningar() {
    let mut p = Plant::new(ProcessKind::Tank);
    run(&mut p, 30);
    assert!(
        (55..=65).contains(&p.values(Table::Input)[0]),
        "{:?}",
        p.values(Table::Input)
    );
    pdu(&mut p, &[6, 0, 0, 0, 80]).unwrap();
    run(&mut p, 30);
    assert!(p.values(Table::Input)[0] >= 77);
    // Manuellt: pumpen på och utloppet stängt fyller tanken till larm.
    pdu(&mut p, &[15, 0, 0, 0, 3, 1, 0b010]).unwrap();
    run(&mut p, 3);
    assert_eq!(p.values(Table::Discrete), [1, 1]);
    // Nödstopp stoppar pumpen.
    pdu(&mut p, &[5, 0, 3, 0xFF, 0]).unwrap();
    assert_eq!(p.values(Table::Discrete)[1], 0);

    let mut band = Plant::new(ProcessKind::Band);
    pdu(&mut band, &[6, 0, 1, 0, 3]).unwrap();
    run(&mut band, 60);
    assert_eq!(band.values(Table::Input)[1], 3);
    assert_eq!(band.values(Table::Discrete)[1], 0, "serien är klar");
    pdu(&mut band, &[6, 0, 1, 0, 0]).unwrap();
    run(&mut band, 10);
    assert_eq!(band.values(Table::Input)[0], 50);
    pdu(&mut band, &[5, 0, 2, 0xFF, 0]).unwrap();
    assert_eq!(band.values(Table::Input)[0], 0);
    assert_eq!(band.values(Table::Discrete), [1, 0]);

    let mut heat = Plant::new(ProcessKind::Varme);
    run(&mut heat, 30);
    assert!((43..=47).contains(&heat.values(Table::Input)[0]));
}

#[test]
fn registerkartan_ar_tat_och_utan_dubbletter() {
    for kind in ProcessKind::ALL {
        for table in Table::ALL {
            let mut addrs: Vec<u16> = process::registers(kind)
                .iter()
                .filter(|r| r.table == table)
                .map(|r| r.addr)
                .collect();
            addrs.sort_unstable();
            assert_eq!(addrs, (0..process::size(kind, table)).collect::<Vec<_>>());
        }
        let plant = Plant::new(kind);
        for table in Table::ALL {
            assert_eq!(plant.values(table).len(), usize::from(process::size(kind, table)));
        }
    }
}

#[test]
fn skrap_ger_fel_men_aldrig_panik() {
    // Ett enkelt slumptal, samma varje gång.
    let mut x = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut plant = Plant::new(ProcessKind::Band);
    for _ in 0..20_000 {
        let n = (next() % 300) as usize;
        let mut bytes: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        if next() % 2 == 0
            && let Some(first) = bytes.first_mut()
        {
            *first = [1, 2, 3, 4, 5, 6, 15, 16][(next() % 8) as usize];
        }
        let _ = pdu(&mut plant, &bytes);
        let _ = proto::read_frame(&mut bytes.as_slice());
    }
    // En för lång längd eller fel protokoll stänger förbindelsen.
    assert!(proto::read_frame(&mut [0, 1, 0, 0, 0xFF, 0xFF, 1].as_slice()).is_err());
    assert!(proto::read_frame(&mut [0, 1, 0, 9, 0, 6, 1].as_slice()).is_err());
    let f = Frame {
        id: 7,
        unit: 1,
        pdu: vec![3, 0, 0, 0, 1],
    };
    assert_eq!(proto::read_frame(&mut f.encode().as_slice()).unwrap(), Some(f));
}

#[test]
fn filtret_slapper_bara_det_reglerna_sager() {
    let ip: std::net::Ipv4Addr = "10.0.2.10".parse().unwrap();
    let other: std::net::Ipv4Addr = "10.0.3.10".parse().unwrap();
    let read = Request::ReadRegs {
        fc: 3,
        addr: 0,
        count: 2,
    };
    let write = Request::WriteReg { addr: 0, value: 1 };
    // Utan regler: läsning släpps, skrivning nekas.
    assert!(decide(&[], ip, 1, &read));
    assert!(!decide(&[], ip, 1, &write));
    let allow = FilterRule {
        allow: true,
        source: "10.0.2.0/24".into(),
        unit: 1,
        functions: vec![6, 16],
        first: 0,
        last: Some(1),
    };
    let rules = [allow];
    assert!(decide(&rules, ip, 1, &write));
    assert!(!decide(&rules, other, 1, &write), "fel källa");
    assert!(!decide(&rules, ip, 2, &write), "fel unit");
    assert!(
        !decide(&rules, ip, 1, &Request::WriteCoil { addr: 0, on: true }),
        "fel funktion"
    );
    assert!(
        !decide(
            &rules,
            ip,
            1,
            &Request::WriteRegs {
                addr: 1,
                values: vec![1, 2]
            }
        ),
        "går utanför området"
    );
    // En nekande regel stoppar läsning som överlappar.
    let deny = [FilterRule {
        first: 1,
        last: Some(1),
        ..FilterRule::default()
    }];
    assert!(!decide(&deny, ip, 1, &read));
    assert!(decide(
        &deny,
        ip,
        1,
        &Request::ReadRegs {
            fc: 3,
            addr: 5,
            count: 1
        }
    ));
    // En källa som inte går att tolka matchar ingen.
    let bad = [FilterRule {
        allow: true,
        source: "allt".into(),
        ..FilterRule::default()
    }];
    assert!(!decide(&bad, ip, 1, &write));
}

#[test]
fn mallen_har_zonerna_och_kontoret_stoppas() {
    let t = template();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let reaches =
        |from: &str, ip: &str, port: u16| crate::scenario::reaches_port(&t, id(&t, from), ip, false, port);
    assert!(reaches("hmi", "10.20.40.11", 502));
    assert!(reaches("mfilter", "10.20.40.12", 502));
    assert!(reaches("historik", "10.20.20.5", 503));
    for from in ["pc1", "historik"] {
        assert!(!reaches(from, "10.20.40.11", 502), "{from}");
    }
    assert!(!reaches("pc1", "10.20.20.5", 502));
    let flows = zones::flows(&t);
    assert!(
        !flows.iter().any(|f| f.from_zone == zones::Zone::Kontor),
        "{flows:?}"
    );
    assert!(
        flows.iter().any(|f| f.from == "hmi" && f.to == "plc-tank"),
        "{flows:?}"
    );
    assert!(
        zones::lines(&t)
            .iter()
            .any(|l| l.starts_with("Zonen kontorsnät: pc1"))
    );

    // Öppnas brandväggen för kontoret varnar kontrollen.
    let mut open = t.clone();
    let r = id(&open, "r1");
    for z in &mut open.node_mut(r).unwrap().ns.firewall_zones {
        if z.name == "kontor" {
            z.policy = crate::model::FirewallAction::Allow;
        }
    }
    let found = problems(&open);
    assert!(
        found
            .iter()
            .any(|p| p.2.contains("kontoret når styrenheten plc-tank")),
        "{found:?}"
    );
}

#[test]
fn panelen_gar_direkt_eller_genom_filtret() {
    let t = template();
    let direct = hmi_targets(&t, by_name(&t, "hmi").unwrap());
    assert_eq!(direct.len(), 2);
    assert_eq!(
        (direct[0].name.as_str(), direct[0].ip.to_string(), direct[0].port),
        ("plc-band", "10.20.40.12".into(), 502)
    );
    let via = hmi_targets(&t, by_name(&t, "historik").unwrap());
    assert_eq!((via[0].ip.to_string(), via[0].port), ("10.20.20.5".into(), 503));
    let first = hmis_for(&t, "plc-tank")[0];
    assert_eq!(first.name, "hmi", "den direkta panelen skriver");
}

#[test]
fn planen_startar_och_stoppar_rollerna() {
    use crate::plan::{self, PlanOptions};
    let t = template();
    let opts = PlanOptions::default();
    let mut built = plan::build_plan(&t, &opts);
    let started = built
        .cmds()
        .filter(|c| c.argv.iter().any(|a| a == device::START_NAME))
        .count();
    assert_eq!(started, 5, "två styrenheter, filtret och två paneler");
    crate::annotate::annotate(&mut built, &[&t], None);
    for c in built
        .cmds()
        .filter(|c| c.argv.iter().any(|a| a == device::START_NAME))
    {
        assert!(c.undo.is_some(), "{:?}", c.argv);
    }
    // Zonen bygger inget om; en ändrad styrenhet startar bara om den.
    let mut marked = t.clone();
    let pc = id(&marked, "pc1");
    marked.node_mut(pc).unwrap().ns.purdue = None;
    assert_eq!(plan::diff_plan(&t, &marked, &opts).cmds().count(), 0);
    let mut changed = t.clone();
    let plc = id(&changed, "plc-tank");
    changed.node_mut(plc).unwrap().ns.plc.as_mut().unwrap().unit = 3;
    let lines: Vec<String> = plan::diff_plan(&t, &changed, &opts)
        .cmds()
        .map(|c| c.argv.join(" "))
        .collect();
    assert!(lines.iter().any(|l| l.contains("modbus-plc")), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("ip netns add")), "{lines:?}");
}
