use std::path::PathBuf;
use std::time::Instant;

use super::*;
use crate::model::{NodeKind, Topology};
use crate::status::{IfStatus, StatusMap};

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("natlabb-insp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("labb.json"), "{}").unwrap();
        Tmp(d)
    }
    fn lab(&self) -> PathBuf {
        self.0.join("labb.json")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `n` routrar i en kedja: ri eth1 - r(i+1) eth0.
fn chain(n: usize) -> Topology {
    let mut t = Topology::default();
    let ids: Vec<_> = (0..n)
        .map(|i| {
            let id = t.add_node(NodeKind::Router, [i as f32 * 100.0, 0.0]);
            t.node_mut(id).unwrap().name = format!("r{i}");
            id
        })
        .collect();
    for w in ids.windows(2) {
        let l = t.add_link(w[0], w[1]);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth1".into();
        link.b.iface.name = "eth0".into();
    }
    t
}

fn names(t: &Topology) -> Vec<String> {
    t.nodes.iter().map(|n| n.name.clone()).collect()
}

/// En full avläsning av kedjan: rutter och OSPF-grannar. `cut` är kabeln som
/// är bruten (mellan r{cut} och r{cut+1}).
fn reading(t: &Topology, routes: usize, cut: Option<usize>) -> State {
    let n = t.nodes.len();
    let mut net = NetState::default();
    let mut live = LiveState::default();
    for i in 0..n {
        let name = format!("r{i}");
        let mut node = NodeState::default();
        for r in 0..routes {
            let behind = cut.is_some_and(|c| (r % n > c) != (i > c));
            if !behind {
                node.routes.insert(RouteState {
                    dst: format!("10.{r}.0.0/24"),
                    via: "10.200.0.1".into(),
                    dev: "eth0".into(),
                    source: "OSPF".into(),
                    metric: Some(20),
                    table: String::new(),
                });
            }
        }
        node.services.insert("frr".into(), true);
        net.nodes.insert(name.clone(), node);
        let neighbors = [(i.checked_sub(1), "eth0"), ((i + 1 < n).then(|| i + 1), "eth1")];
        let list = neighbors
            .into_iter()
            .filter_map(|(o, dev)| {
                let o = o?;
                (cut != Some(o.min(i))).then(|| crate::frr::Neighbor {
                    router_id: format!("10.255.0.{o}"),
                    state: "Full/-".into(),
                    address: String::new(),
                    iface: dev.into(),
                    vrf: String::new(),
                })
            })
            .collect();
        live.ospf.insert(name, list);
    }
    state_from(Some(&net), &live, &names(t))
}

fn status(t: &Topology, step: u64, cut: Option<usize>) -> StatusMap {
    let mut m = StatusMap::new();
    for (k, l) in t.links.iter().enumerate() {
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let p = t.placement(ep, peer).unwrap();
            let up = cut != Some(k);
            m.insert(
                (p.ns, p.ifname),
                IfStatus {
                    operstate: if up { "UP" } else { "DOWN" }.into(),
                    admin_up: up,
                    rx_bytes: step * 1000 + (step % 7) * step * (k as u64 + 1),
                    tx_bytes: step * 500,
                    ..Default::default()
                },
            );
        }
    }
    m
}

/// Spelar in `secs` sekunder; kabeln r0-r1 är bruten mellan `cut.0` och `cut.1`.
fn record(tmp: &Tmp, t: &Topology, secs: u64, routes: usize, cut: (u64, u64)) -> PathBuf {
    let mut r = Recorder::create(&tmp.lab(), t, 1_800_000_000).unwrap();
    for s in 0..secs {
        let broken = (s >= cut.0 && s < cut.1).then_some(0);
        r.status(t, &status(t, s, broken), 1.0);
        if s % 3 == 0 {
            r.full_reading(reading(t, routes, broken));
        }
        r.commit(s * 1000).unwrap();
    }
    r.note(secs * 1000, NoteKind::Mark, "slutet").unwrap();
    r.stop(secs * 1000, "Stoppad").unwrap();
    r.path().to_path_buf()
}

#[test]
fn format_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = Tmp::new("format");
    let t = chain(3);
    let path = record(&tmp, &t, 30, 3, (10, 20));
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&dir_for(&tmp.lab())), 0o700);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("{\"format\":\"natlabb-inspelning\",\"version\":1,"));
    let rec = Recording::load(&path).unwrap();
    assert_eq!(rec.problem, None);
    assert_eq!(rec.stop_reason.as_deref(), Some("Stoppad"));
    assert_eq!(rec.duration, 30_000);
    let (all, bad) = list(&tmp.lab()).unwrap();
    assert!(bad.is_empty());
    assert_eq!((all.len(), all[0].seconds), (1, 30));
    assert_eq!(path_of(&tmp.lab(), &all[0].name).unwrap(), path);
    delete(&tmp.lab(), &all[0].name).unwrap();
    assert!(list(&tmp.lab()).unwrap().0.is_empty());
}

#[test]
fn events_and_order() {
    let tmp = Tmp::new("events");
    let t = chain(3);
    let rec = Recording::load(&record(&tmp, &t, 30, 3, (10, 20))).unwrap();
    let at = |kind: EventKind| -> Vec<u64> {
        rec.events
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.t)
            .collect()
    };
    // Länken märks i statusavläsningen direkt, grannarna i nästa fulla avläsning.
    assert_eq!(at(EventKind::LinkDown), [10_000], "{:#?}", rec.events);
    assert_eq!(at(EventKind::LinkUp), [20_000]);
    assert_eq!(at(EventKind::NeighborLost), [12_000, 12_000]);
    assert_eq!(at(EventKind::NeighborBack), [21_000, 21_000]);
    assert!(at(EventKind::Route).contains(&12_000) && at(EventKind::Route).contains(&21_000));
    assert_eq!(at(EventKind::Mark), [30_000]);
    // r0 hade bara en kabel.
    assert_eq!(at(EventKind::DeviceDown), [10_000]);
    let link = rec.events.iter().find(|e| e.kind == EventKind::LinkDown).unwrap();
    assert_eq!(link.text, "Länk ner: r0 eth1 - r1 eth0");
    assert_eq!(rec.next_event(0), Some(10_000));
    assert_eq!(rec.previous_event(12_000), Some(10_000));
    assert_eq!(rec.latest_events(15_000).0, 12_000);
    let diff = rec.diff(9_000, 15_000);
    let lines = diff.lines().join("\n");
    assert!(lines.contains("OSPF-grannen 10.255.0.1 på eth1 borta"), "{lines}");
    assert!(lines.contains("10.1.0.0/24"), "{lines}");
}

#[test]
fn seeking_gives_same_state_both_ways() {
    let tmp = Tmp::new("seek");
    let t = chain(4);
    let rec = Recording::load(&record(&tmp, &t, 400, 5, (100, 200))).unwrap();
    let times: Vec<u64> = (0..400).step_by(7).map(|s| s * 1000 + 500).collect();
    let forward: Vec<State> = times.iter().map(|t| rec.state_at(*t)).collect();
    let mut c = Cursor::default();
    for (i, t) in times.iter().enumerate().rev() {
        rec.seek(&mut c, *t);
        assert_eq!(c.state, forward[i], "bakåt vid {t}");
    }
    for (i, t) in times.iter().enumerate() {
        rec.seek(&mut c, *t);
        assert_eq!(c.state, forward[i], "framåt vid {t}");
    }
    // Före, under och efter.
    let up = |s: u64| iface_up(&rec.state_at(s * 1000), "r1", "eth0");
    assert_eq!((up(50), up(150), up(250)), (Some(true), Some(false), Some(true)));
    assert_eq!(peers_of(&rec.state_at(150_000), "r0"), []);
    assert_eq!(routes(&rec.state_at(250_000), "r0").len(), 5);
    assert!(device_down(&rec.state_at(150_000), "r0"));
}

#[test]
fn net_state_roundtrip() {
    let t = chain(2);
    let s = reading(&t, 2, None);
    let net = net_state(&s);
    let back = state_from(Some(&net), &LiveState::default(), &names(&t));
    let without_peers: State = s.into_iter().filter(|(k, _)| !k.starts_with("peer\t")).collect();
    assert_eq!(back, without_peers);
}

#[test]
fn secrets_are_masked() {
    let tmp = Tmp::new("mask");
    let (mut t, secrets) = crate::assistant::mask::tests::lab_with_secrets();
    t.name = "labbet".into();
    let mut r = Recorder::create(&tmp.lab(), &t, 0).unwrap();
    let mut s = State::new();
    s.insert("dev\tx".into(), "upp".into());
    for (i, v) in secrets.iter().enumerate() {
        s.insert(format!("x\tx\tsiem\t{i} {v}"), String::new());
        s.insert(format!("nft\tx\t{i:05}"), format!("comment \"{v}\""));
    }
    r.full_reading(s.clone());
    r.commit(1000).unwrap();
    r.note(2000, NoteKind::Mark, &format!("lösenordet är {}", secrets[0]))
        .unwrap();
    // En ritning som ändras: det borttagna lösenordet minns vi.
    let mut t2 = t.clone();
    t2.notes.clear();
    r.drawing(3000, &t2).unwrap();
    r.stop(4000, "Stoppad").unwrap();
    let text = std::fs::read_to_string(r.path()).unwrap();
    for v in &secrets {
        assert!(!text.contains(v.as_str()), "hemlighet i filen: {v}");
    }
    assert!(Recording::load(r.path()).unwrap().problem.is_none());
}

#[test]
fn limits_stop_the_recording() {
    let tmp = Tmp::new("limits");
    let t = chain(2);
    let mut r = Recorder::create(&tmp.lab(), &t, 0).unwrap();
    r.limits(10_000, MAX_BYTES);
    r.full_reading(reading(&t, 1, None));
    r.commit(1000).unwrap();
    r.commit(11_000).unwrap();
    assert!(
        r.stopped().unwrap().contains("längsta tiden"),
        "{:?}",
        r.stopped()
    );
    let rec = Recording::load(r.path()).unwrap();
    assert!(rec.stop_reason.unwrap().contains("längsta tiden"));

    let mut r = Recorder::create(&tmp.lab(), &t, 0).unwrap();
    r.limits(MAX_MS, r.bytes() + 6000);
    for i in 0..200u64 {
        r.full_reading(reading(&t, 1 + (i % 5) as usize, None));
        r.commit(i * 100).unwrap();
    }
    assert!(r.stopped().unwrap().contains("största storleken"));
    assert!(std::fs::metadata(r.path()).unwrap().len() <= r.bytes());
    assert!(r.bytes() <= 6000 + 4000);
    // Efter stoppet skrivs inget mer.
    let n = r.bytes();
    r.note(999, NoteKind::Mark, "x").unwrap();
    assert_eq!(r.bytes(), n);
}

#[test]
fn truncated_and_broken_files() {
    let tmp = Tmp::new("broken");
    let t = chain(3);
    let path = record(&tmp, &t, 30, 3, (10, 20));
    let text = std::fs::read(&path).unwrap();
    let full = Recording::load(&path).unwrap();
    let cut = tmp.0.join("kort.natrec");
    std::fs::write(&cut, &text[..text.len() * 2 / 3]).unwrap();
    let rec = Recording::load(&cut).unwrap();
    assert!(rec.problem.is_some() && rec.duration > 0 && rec.duration < full.duration);
    assert_eq!(rec.state_at(rec.duration), full.state_at(rec.duration));
    // Skräp mitt i: det före finns kvar.
    let head = String::from_utf8(text.clone()).unwrap();
    let first: Vec<&str> = head.lines().take(4).collect();
    let header = first[0];
    for bad in [
        "{\"t\":1,\"k\":\"okänd\"}",
        "inte json",
        "{\"t\":99999999999,\"k\":\"stop\",\"reason\":\"\"}",
    ] {
        std::fs::write(&cut, format!("{}\n{bad}\n", first.join("\n"))).unwrap();
        let rec = Recording::load(&cut).unwrap();
        assert!(rec.problem.unwrap().contains("rad 5"), "{bad}");
    }
    // En jätterad läses inte in.
    let mut huge = format!("{header}\n{{\"t\":0,\"k\":\"stop\",\"reason\":\"").into_bytes();
    huge.resize(huge.len() + 9 * 1024 * 1024, b'a');
    std::fs::write(&cut, huge).unwrap();
    assert!(
        Recording::load(&cut)
            .unwrap()
            .problem
            .unwrap()
            .contains("för lång")
    );
    // Ingen inspelning, för ny version och symbolisk länk.
    std::fs::write(&cut, "{}\n").unwrap();
    assert!(Recording::load(&cut).is_err());
    std::fs::write(&cut, header.replace("\"version\":1", "\"version\":9")).unwrap();
    assert!(Recording::load(&cut).err().unwrap().to_string().contains("nyare"));
    let link = tmp.0.join("lank.natrec");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Recording::load(&link).is_err());
}

#[test]
fn names_cannot_leave_the_directory() {
    let tmp = Tmp::new("names");
    for bad in ["../labb.json", "a/b", "/etc/passwd", "..", "", "a.b"] {
        assert!(check_name(bad).is_err(), "{bad}");
        assert!(path_of(&tmp.lab(), bad).is_err(), "{bad}");
    }
    assert_eq!(
        check_name("2026-12-27_101010.natrec").unwrap(),
        "2026-12-27_101010"
    );
    // En symbolisk länk i stället för katalogen nekas.
    std::os::unix::fs::symlink("/tmp", dir_for(&tmp.lab())).unwrap();
    assert!(Recorder::create(&tmp.lab(), &chain(2), 0).is_err());
}

#[test]
fn memory_for_checkpoints_follows_the_file() {
    let tmp = Tmp::new("memory");
    let path = tmp.0.join("elak.natrec");
    // Ett stort läge och sedan tiotusen små skillnader.
    let big: State = (0..20_000)
        .map(|i| (format!("x\ta\tlldp\t{i}"), String::new()))
        .collect();
    let mut text = format!("{{\"format\":\"{FORMAT}\",\"version\":1,\"start\":0}}\n");
    let line = |t: u64, body| serde_json::to_string(&Line { t, body }).unwrap() + "\n";
    text += &line(0, Body::Full { state: big });
    for i in 0..10_000u64 {
        let set = State::from([("dev\ta".to_string(), (i % 2).to_string())]);
        text += &line(i, Body::Delta { set, del: vec![] });
    }
    std::fs::write(&path, text).unwrap();
    let rec = Recording::load(&path).unwrap();
    let (kept, ops) = uppspelare::size_of_checkpoints(&rec);
    assert!(kept <= ops + 20_001, "{kept} {ops}");
}

/// En timmes inspelning av 30 enheter: att spela upp och att hoppa ska gå fort.
/// Gränserna är rymliga, så att en långsam testmaskin inte fäller testet.
#[test]
fn one_hour_with_thirty_devices_is_quick() {
    let tmp = Tmp::new("perf");
    let t = chain(30);
    let path = record(&tmp, &t, 3600, 30, (1000, 1100));
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size < 30 * 1024 * 1024, "{size}");
    let start = Instant::now();
    let rec = Recording::load(&path).unwrap();
    let load = start.elapsed();
    assert_eq!(rec.duration, 3_600_000);
    // Uppspelning i 16x med 30 bilder i sekunden.
    let start = Instant::now();
    let mut c = Cursor::default();
    for frame in 0..(3600 * 30 / 16) {
        rec.seek(&mut c, frame * 533);
    }
    let play = start.elapsed();
    let start = Instant::now();
    for i in 0..100u64 {
        rec.seek(&mut c, (i * 2_654_435_761) % 3_600_000);
    }
    let jumps = start.elapsed();
    eprintln!("{size} byte, inläsning {load:?}, uppspelning {play:?}, 100 hopp {jumps:?}");
    assert!(load.as_secs() < 60, "{load:?}");
    assert!(play.as_secs() < 20, "{play:?}");
    assert!(jumps.as_secs() < 15, "{jumps:?}");
}
