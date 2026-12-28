use super::*;
use crate::iot::agent::{DeviceConfig, EngineConfig, Rule};
use crate::iot::mqtt::{Packet, connect_packet, frame, publish_packet, subscribe_packet, take_packet};
use crate::iot::{agent, broker, device, state};
use crate::model::{Appliance, NodeKind, Service, ServiceEngine};
use crate::plan::{self, PlanOptions};
use crate::validate;

/// En mäklare och två enheter (rörelsesensor och lampa) i samma switch.
fn lab() -> (Topology, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let broker = t.add_appliance(Appliance::Mqttmaklare, [1.0, 0.0]);
    let sensor = t.add_appliance(Appliance::Sensor, [2.0, 0.0]);
    let lamp = t.add_appliance(Appliance::Styrdon, [3.0, 0.0]);
    for (id, name, addr) in [
        (broker, "mqtt", "10.0.0.10/24"),
        (sensor, "rorelse", "10.0.0.20/24"),
        (lamp, "lampa", "10.0.0.30/24"),
    ] {
        t.node_mut(id).unwrap().name = name.into();
        let l = t.add_link(id, sw);
        t.link_mut(l).unwrap().a.iface.addrs = vec![addr.into()];
    }
    for id in [sensor, lamp] {
        let c = t.node_mut(id).unwrap().ns.iot.as_mut().unwrap();
        c.user = "enhet".into();
        c.password = "hemligt123".into();
    }
    t.node_mut(sensor).unwrap().ns.iot.as_mut().unwrap().kind = IotKind::Rorelse;
    let s = &mut t.node_mut(broker).unwrap().ns.services[0];
    s.accounts = vec![Account {
        name: "enhet".into(),
        password: "hemligt123".into(),
        ..Account::default()
    }];
    s.mqtt_rules = vec![MqttRule {
        sensor: "rorelse".into(),
        op: RuleOp::Over,
        value: "0".into(),
        device: "lampa".into(),
        command: "on".into(),
    }];
    (t, broker, sensor, lamp)
}

fn messages(t: &Topology) -> Vec<String> {
    validate::validate(t)
        .into_iter()
        .map(|p| p.message)
        .filter(|m| !m.contains("är inte installerat"))
        .collect()
}

#[test]
fn modellen_sparas_och_gamla_filer_saknar_falten() {
    let (t, ..) = lab();
    let json = serde_json::to_string(&t).unwrap();
    let back: Topology = serde_json::from_str(&json).unwrap();
    assert_eq!(back.nodes, t.nodes);
    let mut plain = Topology::default();
    plain.add_appliance(Appliance::Webbserver, [0.0, 0.0]);
    let json = serde_json::to_string(&plain).unwrap();
    assert!(!json.contains("iot") && !json.contains("mqtt"), "{json}");
}

#[test]
fn lab_utan_problem_och_varningar() {
    let (t, ..) = lab();
    assert_eq!(messages(&t), Vec::<String>::new());

    let has = |t: &Topology, text: &str| {
        let m = messages(t);
        assert!(m.iter().any(|x| x.contains(text)), "{text}: {m:?}");
    };
    let (mut x, broker, sensor, lamp) = lab();
    x.node_mut(broker).unwrap().ns.services[0].mqtt_anonymous = true;
    x.node_mut(broker).unwrap().ns.services[0].https = false;
    has(&x, "anonyma");
    has(&x, "utan TLS");
    x.node_mut(sensor).unwrap().ns.iot.as_mut().unwrap().user = "okand".into();
    has(&x, "finns inte hos mäklaren");
    x.node_mut(lamp).unwrap().ns.iot.as_mut().unwrap().password = "fel".into();
    has(&x, "stämmer inte");

    // ACL som stoppar enhetens eget ämne.
    let (mut x, broker, ..) = lab();
    x.node_mut(broker).unwrap().ns.services[0].mqtt_acl = vec![MqttAcl {
        user: "enhet".into(),
        topic: "iot/rorelse/#".into(),
        access: MqttAccess::ReadWrite,
    }];
    has(&x, "ACL stoppar enhetens eget ämne iot/lampa/status");

    // Ingen mäklare.
    let (mut x, broker, ..) = lab();
    x.remove_node(broker);
    has(&x, "ingen MQTT-mäklare");

    // En kontorsdator i samma nät.
    let (mut x, ..) = lab();
    let sw = x.nodes[0].id;
    let pc = x.add_node(NodeKind::Pc, [4.0, 0.0]);
    let l = x.add_link(pc, sw);
    x.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.99/24".into()];
    has(&x, "samma nät som datorn");

    // En regel mot en sensor.
    let (mut x, broker, ..) = lab();
    x.node_mut(broker).unwrap().ns.services[0].mqtt_rules[0].device = "rorelse".into();
    has(&x, "tar inga kommandon");
}

#[test]
fn en_brandvagg_som_stoppar_porten_varnas() {
    use crate::model::{FirewallAction, FirewallProto, FirewallRule};
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let broker = t.add_appliance(Appliance::Mqttmaklare, [1.0, 0.0]);
    let sensor = t.add_appliance(Appliance::Sensor, [2.0, 0.0]);
    for (id, name, own, gw) in [
        (broker, "mqtt", "10.1.0.10/24", "10.1.0.1"),
        (sensor, "temp", "10.2.0.10/24", "10.2.0.1"),
    ] {
        t.node_mut(id).unwrap().name = name.into();
        t.node_mut(id).unwrap().ns.gateway = gw.into();
        let l = t.add_link(id, r);
        t.link_mut(l).unwrap().a.iface.addrs = vec![own.into()];
        t.link_mut(l).unwrap().b.iface.addrs = vec![format!("{gw}/24")];
    }
    let ifaces: Vec<String> = t
        .links_of(r)
        .filter_map(|l| l.ends_for(r))
        .map(|x| x.0.iface.name.clone())
        .collect();
    t.node_mut(r).unwrap().ns.firewall_rules = vec![FirewallRule {
        in_zone: ifaces[1].clone(),
        out_zone: ifaces[0].clone(),
        action: FirewallAction::Deny,
        ..FirewallRule::default()
    }];
    let m = blocked(&t);
    assert!(m.iter().any(|x| x.1.contains("stoppar MQTT (TCP 8883)")), "{m:?}");
    t.node_mut(r).unwrap().ns.firewall_rules.insert(
        0,
        FirewallRule {
            proto: FirewallProto::Tcp,
            port: 8883,
            action: FirewallAction::Allow,
            ..FirewallRule::default()
        },
    );
    assert!(blocked(&t).is_empty(), "{:?}", blocked(&t));
}

#[test]
fn acl_och_filter() {
    assert!(mqtt::matches("iot/+/data", "iot/temp/data"));
    assert!(mqtt::matches("iot/#", "iot/temp/data"));
    assert!(mqtt::matches("#", "a"));
    assert!(!mqtt::matches("#", "$SYS/x"));
    assert!(!mqtt::matches("iot/+", "iot/temp/data"));
    assert!(topic_ok("iot/+/#", true) && !topic_ok("iot/+", false));
    assert!(!topic_ok("iot/#/x", true) && !topic_ok("a//b", false) && !topic_ok("$SYS/a", false));
    let mut s = Service::default();
    assert!(allowed(&s, "a", "x", true));
    s.mqtt_acl = vec![MqttAcl {
        user: "a".into(),
        topic: "x/#".into(),
        access: MqttAccess::Read,
    }];
    assert!(allowed(&s, "a", "x/y", false));
    assert!(!allowed(&s, "a", "x/y", true));
    assert!(!allowed(&s, "b", "x/y", false));
}

#[test]
fn paketen_kodas_och_avkodas() {
    let mut buf = publish_packet("iot/a", b"hej", 1, true, 7);
    buf.extend(frame(0x40, &[0, 9]));
    let Some(Packet::Publish { message, qos, id }) = take_packet(&mut buf).unwrap() else {
        panic!()
    };
    assert_eq!(
        (message.topic.as_str(), &message.payload[..], message.retained),
        ("iot/a", &b"hej"[..], true)
    );
    assert_eq!((qos, id), (1, 7));
    assert_eq!(take_packet(&mut buf).unwrap(), Some(Packet::PubAck(9)));
    assert_eq!(take_packet(&mut buf).unwrap(), None);
    // Ett halvt paket väntar på resten.
    let whole = publish_packet("iot/a", &vec![b'x'; 300], 0, false, 0);
    let mut part = whole[..10].to_vec();
    assert_eq!(take_packet(&mut part).unwrap(), None);
    part.extend_from_slice(&whole[10..]);
    assert!(matches!(
        take_packet(&mut part).unwrap(),
        Some(Packet::Publish { .. })
    ));
    // Ett för stort paket nekas innan det har lästs in.
    let mut big = vec![0x30, 0xff, 0xff, 0xff, 0x7f];
    assert!(take_packet(&mut big).is_err());
    assert_eq!(subscribe_packet(1, &["a"]), vec![0x82, 6, 0, 1, 0, 1, b'a', 1]);
    let c = connect_packet(&mqtt::Options {
        addr: "10.0.0.1".parse().unwrap(),
        tls_name: "10.0.0.1".parse().unwrap(),
        port: 1883,
        ca: None,
        client_id: "x",
        user: "u",
        password: "p",
        keepalive: 10,
        will: Some(mqtt::Will {
            topic: "s",
            payload: "offline",
        }),
    });
    // Flaggorna: användare, lösenord, vilja (retain, QoS 1) och ren session.
    assert_eq!(c[9], 0b1110_1110);
}

#[test]
fn varje_kommando_och_lage_har_ett_ord() {
    for k in IotKind::ACTUATORS {
        for c in k.commands() {
            assert_ne!(IotKind::command_label(c), "Okänt", "{c}");
            assert!(k.value_label(k.state_after(c).unwrap()).is_some(), "{c}");
        }
    }
    assert_eq!(IotKind::Temperatur.value_label("21.5 °C"), None);
}

/// En sensor som skickar oftare än den annars skulle ha pingat ska inte tro
/// att mäklaren är borta: QoS 0 ger inga svar, så den måste pinga ändå.
#[test]
fn en_flitig_sensor_haller_anslutningen() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let (mut buf, mut chunk, mut pings) = (Vec::new(), [0u8; 512], 0);
        while let Ok(n @ 1..) = s.read(&mut chunk) {
            buf.extend_from_slice(&chunk[..n]);
            while buf.len() >= 2 && buf.len() >= 2 + buf[1] as usize {
                let packet: Vec<u8> = buf.drain(..2 + buf[1] as usize).collect();
                match packet[0] >> 4 {
                    1 => s.write_all(&[0x20, 2, 0, 0]).unwrap(),
                    12 => {
                        pings += 1;
                        s.write_all(&[0xD0, 0]).unwrap();
                    }
                    _ => {}
                }
            }
        }
        pings
    });
    let mut c = mqtt::Client::connect(&mqtt::Options {
        addr: "127.0.0.1".parse().unwrap(),
        tls_name: "127.0.0.1".parse().unwrap(),
        port,
        ca: None,
        client_id: "x",
        user: "",
        password: "",
        keepalive: 1,
        will: None,
    })
    .unwrap();
    let start = std::time::Instant::now();
    let mut last = start;
    while start.elapsed().as_millis() < 3500 {
        if last.elapsed().as_millis() >= 200 {
            c.publish("iot/temp/data", b"1", 0, false).unwrap();
            last = std::time::Instant::now();
        }
        c.poll().unwrap();
    }
    c.disconnect();
    assert!(broker.join().unwrap() >= 3);
}

#[test]
fn losenord_hashas_som_mosquitto() {
    // PBKDF2 med SHA-512, 101 varv: samma indata ger samma rad.
    let a = broker::password_hash("mqtt", "u1", "hemligt");
    assert_eq!(a, broker::password_hash("mqtt", "u1", "hemligt"));
    assert_ne!(a, broker::password_hash("mqtt", "u1", "annat"));
    let parts: Vec<&str> = a.split('$').collect();
    assert_eq!(&parts[..3], &["", "7", "101"]);
    assert_eq!((parts[3].len(), parts[4].len()), (16, 88));
}

#[test]
fn inget_losenord_i_klartext_i_planen() {
    let (t, ..) = lab();
    let p = plan::build_plan(&t, &PlanOptions::default());
    let shown: String = p
        .steps
        .iter()
        .flat_map(|s| &s.cmds)
        .map(|c| plan::cmd_line(&c.argv))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!shown.contains("hemligt123"), "{shown}");
    let encoded = crate::services::base64("hemligt123");
    assert!(!shown.contains(&encoded[..10]));
    // Lösenordet finns inte i klartext i något argument (bara hashat eller kodat).
    for c in p.steps.iter().flat_map(|s| &s.cmds) {
        assert!(c.argv.iter().all(|a| !a.contains("hemligt123")), "{:?}", c.argv);
    }
}

#[test]
fn filerna_till_maklaren() {
    let (mut t, broker_id, ..) = lab();
    let n = t.node(broker_id).unwrap().clone();
    let argv = broker::setup_argv(&t, &n, 0);
    let decode = |s: &str| String::from_utf8(unbase64(s)).unwrap();
    let conf = decode(&argv[5]);
    assert!(
        conf.contains("listener 8883\n")
            && conf.contains("certfile ")
            && conf.contains("allow_anonymous false")
    );
    assert!(!conf.contains("acl_file"));
    assert!(decode(&argv[7]).contains("enhet:$7$101$"));
    let engine: EngineConfig = serde_json::from_str(decode(&argv[8]).trim()).unwrap();
    assert_eq!(engine.password, broker::PASSWORD_MARK);
    assert_eq!(engine.name, "10.0.0.10");
    assert_eq!(engine.rules.len(), 1);
    assert_eq!(engine.rules[0].command_topic, "iot/lampa/cmd");

    let s = &mut t.node_mut(broker_id).unwrap().ns.services[0];
    s.https = false;
    s.mqtt_acl = vec![MqttAcl {
        user: "enhet".into(),
        topic: "iot/#".into(),
        access: MqttAccess::ReadWrite,
    }];
    let n = t.node(broker_id).unwrap().clone();
    let argv = broker::setup_argv(&t, &n, 0);
    assert!(decode(&argv[5]).contains("listener 1883\n") && decode(&argv[5]).contains("acl_file "));
    assert!(decode(&argv[6]).contains("user natlabb-motor\ntopic readwrite #"));
    assert!(decode(&argv[6]).contains("user enhet\ntopic readwrite iot/#"));
}

fn unbase64(s: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

#[test]
fn enheternas_installningar() {
    let (t, _, sensor, _) = lab();
    let c: DeviceConfig = device::config(&t, t.node(sensor).unwrap()).unwrap();
    assert_eq!((c.port, c.tls, c.connect.as_str()), (8883, true, "10.0.0.10"));
    assert_eq!(c.data_topic, "iot/rorelse/data");
    assert_eq!(c.interval, 5);
}

#[test]
fn regler_och_matningar() {
    let rule = Rule {
        topic: "t".into(),
        field: "rorelse".into(),
        op: RuleOp::Over,
        value: "0".into(),
        command_topic: "c".into(),
        command: "on".into(),
    };
    assert_eq!(agent::holds(&rule, r#"{"rorelse":1.0}"#), Some(true));
    assert_eq!(agent::holds(&rule, r#"{"rorelse":0}"#), Some(false));
    assert_eq!(agent::holds(&rule, r#"{"fukt":1}"#), None);
    assert_eq!(agent::holds(&rule, "skräp"), None);
    let text = Rule {
        field: "lage".into(),
        op: RuleOp::Lika,
        value: "on".into(),
        ..rule
    };
    assert_eq!(agent::holds(&text, r#"{"lage":"on"}"#), Some(true));
    // Rörelsen slår till och av igen.
    let seen: Vec<String> = (0..10)
        .map(|n| agent::reading(IotKind::Rorelse, n, 0.0))
        .collect();
    assert!(seen.contains(&r#"{"rorelse":1.0}"#.into()) && seen.contains(&r#"{"rorelse":0.0}"#.into()));
}

#[test]
fn laget_ur_motorns_logg() {
    let (t, ..) = lab();
    let log = [
        r#"{"t":1,"topic":"iot/rorelse/status","payload":"online"}"#,
        r#"{"t":2,"topic":"iot/rorelse/data","payload":"{\"rorelse\":1.0}"}"#,
        r#"{"t":3,"topic":"iot/lampa/status","payload":"online"}"#,
        r#"{"t":4,"topic":"iot/lampa/state","payload":"{\"lage\":\"on\"}"}"#,
        "skräp",
        r#"{"t":5,"topic":"iot/rorelse/status","payload":"offline"}"#,
    ]
    .join("\n");
    let mut r = state::Report::default();
    state::fold(&t, "mqtt", &log, true, &mut r);
    let d = |name: &str| r.devices.iter().find(|d| d.name == name).unwrap();
    assert_eq!(
        (d("rorelse").online, d("rorelse").value.as_str()),
        (Some(false), "1.0")
    );
    assert_eq!((d("lampa").online, d("lampa").value.as_str()), (Some(true), "on"));
    assert_eq!(d("lampa").history, [1.0]);
    assert_eq!(r.messages.len(), 5);
    let mut down = state::Report::default();
    state::fold(&t, "mqtt", &log, false, &mut down);
    assert!(down.devices.iter().all(|d| d.online.is_none()));
}

#[test]
fn motorns_argv_ar_tillaten() {
    let (t, broker_id, ..) = lab();
    let n = t.node(broker_id).unwrap();
    let send = broker::send_argv(n, 0, "iot/lampa/cmd", "on");
    let host = crate::allow::RealHost;
    crate::allow::check_with(&send, &host).unwrap();
    let mut bad = send.clone();
    *bad.last_mut().unwrap() = "rm".into();
    assert!(crate::allow::check_with(&bad, &host).is_err());
    let p = plan::build_plan(&t, &PlanOptions::default());
    for c in p.steps.iter().flat_map(|s| &s.cmds) {
        if c.argv.iter().any(|a| a.contains("iot") || a.contains("mqtt")) {
            crate::allow::check_with(&c.argv, &host).unwrap_or_else(|e| panic!("{e}: {:?}", c.argv));
        }
    }
    assert_eq!(ServiceEngine::Mosquitto.package(), "mosquitto");
}

#[test]
fn mallen_iot_ar_hel() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "iot")
        .map(|x| (x.build)())
        .unwrap();
    assert_eq!(messages(&t), Vec::<String>::new());
    let blocked = blocked(&t);
    assert!(blocked.is_empty(), "{blocked:?}");
}

#[test]
fn varje_start_har_ett_angra_och_skripten_ar_fasta() {
    let (t, broker_id, ..) = lab();
    let mut p = plan::build_plan(&t, &PlanOptions::default());
    crate::annotate::annotate(&mut p, &[&t], None);
    let starts: Vec<_> = p
        .steps
        .iter()
        .flat_map(|s| &s.cmds)
        .filter(|c| {
            c.argv
                .iter()
                .any(|a| a == broker::START_NAME || a == device::START_NAME)
        })
        .collect();
    assert_eq!(starts.len(), 3);
    assert!(starts.iter().all(|c| c.undo.is_some()), "{starts:?}");

    // Ett annat skript, en annan katalog eller ett annat program nekas.
    let host = crate::allow::RealHost;
    let n = t.node(broker_id).unwrap();
    let good = broker::setup_argv(&t, n, 0);
    crate::allow::check_with(&good, &host).unwrap();
    for (i, bad) in [(2, "id"), (4, "/etc"), (5, "a b")] {
        let mut argv = good.clone();
        argv[i] = bad.into();
        assert!(crate::allow::check_with(&argv, &host).is_err(), "{i}");
    }
    for c in starts {
        let mut argv = c.argv.clone();
        let exe = argv
            .iter()
            .position(|a| a.ends_with("natlabb") || a.contains("/natlabb-"));
        if let Some(i) = exe {
            argv[i] = "/bin/sh".into();
            assert!(crate::allow::check_with(&argv, &host).is_err(), "{argv:?}");
        }
    }
}

#[test]
fn langa_namn_ger_olika_klientnamn() {
    let (mut t, _, sensor, lamp) = lab();
    t.node_mut(sensor).unwrap().name = "temperatur-i-lagret-vaning-ett".into();
    t.node_mut(lamp).unwrap().name = "temperatur-i-lagret-vaning-tva".into();
    let id = |n| device::config(&t, t.node(n).unwrap()).unwrap().client_id;
    assert_ne!(id(sensor), id(lamp));
}

#[test]
fn motorn_slutar_nar_maklaren_ar_borta() {
    let file = std::env::temp_dir().join(format!("natlabb-iot-pid-{}", std::process::id()));
    assert!(!agent::Watch::new(&file).alive());
    let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    std::fs::write(&file, format!("{}\n", child.id())).unwrap();
    let watch = agent::Watch::new(&file);
    assert!(watch.alive());
    // Ett nytt bygge skriver en annan process i filen.
    std::fs::write(&file, format!("{}\n", std::process::id())).unwrap();
    assert!(!watch.alive());
    std::fs::write(&file, format!("{}\n", child.id())).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!watch.alive());
    std::fs::remove_file(&file).unwrap();
    assert!(!watch.alive());
    // Startskriptet ger motorn mäklarens pid-fil.
    assert!(broker::start_script().contains(r#"iot-agent motor "$d/service.pid""#));
}
