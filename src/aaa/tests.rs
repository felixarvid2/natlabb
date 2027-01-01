use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::client::{Ask, Relay, Who};
use super::server::{Exchange, Log, Server as Tacacs};
use super::tacacs::{self as tac, Header};
use super::*;
use crate::model::SshUser;

const KEY: &str = "delad-nyckel";

fn group(name: &str, privilege: u8, commands: &[&str]) -> TacacsGroup {
    TacacsGroup {
        name: name.into(),
        privilege,
        commands: commands.iter().map(|c| c.to_string()).collect(),
    }
}

fn config() -> TacacsConfig {
    let user = |name: &str, password: &str, group: &str| TacacsUser {
        name: name.into(),
        password: password.into(),
        group: group.into(),
    };
    TacacsConfig {
        key: KEY.into(),
        users: vec![
            user("anna", "anna-losen", "admin"),
            user("dan", "dan-losen", "drift"),
        ],
        groups: vec![group("admin", 15, &[]), group("drift", 15, &["permit show"])],
    }
}

fn server() -> Tacacs {
    Tacacs::new(config(), Log::new(None), Log::new(None))
}

fn from() -> IpAddr {
    Ipv4Addr::new(10, 0, 0, 1).into()
}

/// Skickar ett paket till servern och ger svarets innehåll.
fn send(s: &mut Tacacs, ex: &mut Exchange, version: u8, kind: u8, seq: u8, body: &[u8]) -> Option<Vec<u8>> {
    let packet = tac::packet(version, kind, seq, 7, KEY, body);
    let head: [u8; tac::HEADER] = packet[..tac::HEADER].try_into().unwrap();
    let h = Header::parse(&head).unwrap();
    let (reply, _) = s.handle(ex, from(), h, &packet[tac::HEADER..], Instant::now());
    let reply = reply?;
    let h = Header::parse(reply[..tac::HEADER].try_into().unwrap()).unwrap();
    assert_eq!((h.seq, h.session), (seq + 1, 7));
    let mut body = reply[tac::HEADER..].to_vec();
    tac::obfuscate(&mut body, &h, KEY);
    Some(body)
}

fn pap(s: &mut Tacacs, user: &str, password: &str) -> Option<u8> {
    let start = tac::AuthenStart {
        action: tac::LOGIN,
        authen_type: tac::TYPE_PAP,
        user: user.into(),
        port: "ssh".into(),
        remote: "10.0.0.2".into(),
        data: password.into(),
    };
    let body = send(
        s,
        &mut Exchange::default(),
        tac::VERSION_PAP,
        tac::AUTHEN,
        1,
        &start.encode(1),
    )?;
    tac::parse_authen_reply(&body)
}

#[test]
fn reglerna_for_kommandon() {
    let drift = group("drift", 15, &["deny show running-config", "permit show"]);
    assert!(TacacsConfig::permits(&drift, "show ip route"));
    assert!(!TacacsConfig::permits(&drift, "show running-config"));
    assert!(!TacacsConfig::permits(&drift, "configure terminal"));
    // Hela ord: "show" släpper inte "showa".
    assert!(!TacacsConfig::permits(&drift, "showa"));
    assert!(TacacsConfig::permits(
        &group("admin", 15, &[]),
        "configure terminal"
    ));
    assert!(config().problems().is_empty(), "{:?}", config().problems());
}

#[test]
fn servern_provar_losenord_och_loggar_dem_inte() {
    let mut s = server();
    assert_eq!(pap(&mut s, "anna", "anna-losen"), Some(tac::STATUS_PASS));
    assert_eq!(pap(&mut s, "anna", "dan-losen"), Some(tac::STATUS_FAIL));
    assert_eq!(pap(&mut s, "ingen", "anna-losen"), Some(tac::STATUS_FAIL));

    // ASCII: namn och lösenord frågas efter i tur och ordning.
    let mut ex = Exchange::default();
    let start = tac::AuthenStart {
        action: tac::LOGIN,
        authen_type: tac::TYPE_ASCII,
        user: String::new(),
        port: "ssh".into(),
        remote: String::new(),
        data: Vec::new(),
    };
    let r = send(&mut s, &mut ex, tac::VERSION, tac::AUTHEN, 1, &start.encode(1)).unwrap();
    assert_eq!(tac::parse_authen_reply(&r), Some(tac::STATUS_GETUSER));
    let r = send(
        &mut s,
        &mut ex,
        tac::VERSION,
        tac::AUTHEN,
        3,
        &tac::authen_continue("dan"),
    )
    .unwrap();
    assert_eq!(tac::parse_authen_reply(&r), Some(tac::STATUS_GETPASS));
    let r = send(
        &mut s,
        &mut ex,
        tac::VERSION,
        tac::AUTHEN,
        5,
        &tac::authen_continue("dan-losen"),
    )
    .unwrap();
    assert_eq!(tac::parse_authen_reply(&r), Some(tac::STATUS_PASS));

    // Många fel: även rätt lösenord nekas en stund.
    for _ in 0..12 {
        pap(&mut s, "anna", "fel");
    }
    assert_eq!(pap(&mut s, "anna", "anna-losen"), Some(tac::STATUS_FAIL));
    assert!(!s.log.text().contains("losen"), "{}", s.log.text());
    assert!(s.log.text().contains("utelåst"));
}

#[test]
fn servern_svarar_pa_behorighet_och_bokforing() {
    let mut s = server();
    let mut ask = |user: &str, command: &str| {
        let mut args = vec!["service=shell".to_string()];
        let mut words = command.split_whitespace();
        args.push(format!("cmd={}", words.next().unwrap_or_default()));
        args.extend(words.map(|w| format!("cmd-arg={w}")));
        let r = tac::Request {
            user: user.into(),
            port: "ssh".into(),
            remote: "10.0.0.2".into(),
            args,
        };
        let body = send(
            &mut s,
            &mut Exchange::default(),
            tac::VERSION,
            tac::AUTHOR,
            1,
            &r.authorization(15),
        )
        .unwrap();
        tac::parse_author_reply(&body).unwrap()
    };
    assert_eq!(
        ask("dan", ""),
        (tac::AUTHOR_PASS_ADD, vec!["priv-lvl=15".to_string()])
    );
    assert_eq!(ask("dan", "show ip route").0, tac::AUTHOR_PASS_ADD);
    assert_eq!(ask("dan", "configure terminal").0, tac::AUTHOR_FAIL);
    assert_eq!(ask("anna", "configure terminal").0, tac::AUTHOR_PASS_ADD);
    assert_eq!(ask("ingen", "show clock").0, tac::AUTHOR_FAIL);

    let r = tac::Request {
        user: "anna".into(),
        port: "ssh".into(),
        remote: "10.0.0.2".into(),
        args: vec!["service=shell".into(), "cmd=show".into(), "cmd-arg=clock".into()],
    };
    let body = send(
        &mut s,
        &mut Exchange::default(),
        tac::VERSION,
        tac::ACCT,
        1,
        &r.accounting(tac::ACCT_STOP, 15),
    )
    .unwrap();
    assert_eq!(tac::parse_acct_reply(&body), Some(tac::ACCT_SUCCESS));
    assert!(
        s.accounting.text().contains("cmd=show clock"),
        "{}",
        s.accounting.text()
    );
}

/// En enkel slumpföljd (xorshift) till skräptesterna.
fn noise(seed: &mut u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            (*seed >> 24) as u8
        })
        .collect()
}

#[test]
fn skrap_ger_varken_panik_eller_tilltrade() {
    let mut seed = 0x2545_f491_4f6c_dd1d;
    let mut s = server();
    for i in 0..4000 {
        let len = usize::from(noise(&mut seed, 1)[0]);
        let body = noise(&mut seed, len);
        let _ = tac::AuthenStart::parse(&body);
        let _ = tac::parse_continue(&body);
        let _ = tac::parse_authen_reply(&body);
        let _ = tac::parse_author_reply(&body);
        let _ = tac::parse_acct_reply(&body);
        let _ = tac::Request::parse_authorization(&body);
        let _ = tac::Request::parse_accounting(&body);
        let head: [u8; tac::HEADER] = noise(&mut seed, tac::HEADER).try_into().unwrap();
        let _ = Header::parse(&head);
        let h = Header {
            version: tac::VERSION | (i % 2) as u8,
            kind: 1 + (i % 3) as u8,
            seq: 1,
            flags: 0,
            session: 9,
            length: len as u32,
        };
        let (reply, _) = s.handle(&mut Exchange::default(), from(), h, &body, Instant::now());
        if let Some(r) = reply {
            let h = Header::parse(r[..tac::HEADER].try_into().unwrap()).unwrap();
            let mut b = r[tac::HEADER..].to_vec();
            tac::obfuscate(&mut b, &h, KEY);
            match h.kind {
                tac::AUTHEN => assert_ne!(tac::parse_authen_reply(&b), Some(tac::STATUS_PASS)),
                tac::AUTHOR => assert_ne!(
                    tac::parse_author_reply(&b).map(|x| x.0),
                    Some(tac::AUTHOR_PASS_ADD)
                ),
                _ => {}
            }
        }
        let _ = super::radius::reply(&body, body.get(1).copied().unwrap_or(0), &[0; 16], KEY);
    }
    // Paket utan döljning eller för stora godtas aldrig.
    let mut head = [0u8; tac::HEADER];
    head[..4].copy_from_slice(&[tac::VERSION, tac::AUTHEN, 1, tac::UNENCRYPTED]);
    assert!(Header::parse(&head).is_none());
    head[3] = 0;
    head[8..].copy_from_slice(&100_000u32.to_be_bytes());
    assert!(Header::parse(&head).is_none());
}

#[test]
fn radiussvar_maste_vara_signerade() {
    use super::radius::{self, Reply};
    let authenticator = [3u8; 16];
    // Ett svar som en server bygger det: Message-Authenticator och sedan Response Authenticator.
    let build = |code: u8, extra: &[u8], with_mac: bool| {
        let mut a = Vec::new();
        if with_mac {
            a.extend([80, 18]);
            a.extend([0; 16]);
        }
        a.extend(extra);
        let mut p = vec![code, 5];
        p.extend(((20 + a.len()) as u16).to_be_bytes());
        p.extend(authenticator);
        p.extend(a);
        if with_mac {
            let mac = radius::hmac_md5(KEY.as_bytes(), &p);
            p[22..38].copy_from_slice(&mac);
        }
        let mut signed = p.clone();
        signed.extend(KEY.as_bytes());
        let sum = crate::mstp::md5(&signed);
        p[4..20].copy_from_slice(&sum);
        p
    };
    let avpair = {
        let text = b"shell:priv-lvl=7";
        let mut v = vec![26, (8 + text.len()) as u8, 0, 0, 0, 9, 1, (2 + text.len()) as u8];
        v.extend(text);
        v
    };
    let accept = build(radius::ACCESS_ACCEPT, &avpair, true);
    assert_eq!(
        radius::reply(&accept, 5, &authenticator, KEY),
        Some(Reply {
            code: radius::ACCESS_ACCEPT,
            privilege: Some(7)
        })
    );
    let admin = build(radius::ACCESS_ACCEPT, &[6, 6, 0, 0, 0, 6], true);
    assert_eq!(
        radius::reply(&admin, 5, &authenticator, KEY).unwrap().privilege,
        Some(15)
    );
    assert_eq!(radius::reply(&accept, 6, &authenticator, KEY), None);
    assert_eq!(radius::reply(&accept, 5, &authenticator, "annan"), None);
    let unsigned = build(radius::ACCESS_ACCEPT, &avpair, false);
    assert_eq!(radius::reply(&unsigned, 5, &authenticator, KEY), None);
    let mut changed = accept.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(radius::reply(&changed, 5, &authenticator, KEY), None);
}

/// Ett relä i testet som självt är TACACS+-servern på `10.0.0.5`.
fn fake_relay(name: &str) -> (Relay, Arc<Mutex<Tacacs>>) {
    let path = std::env::temp_dir().join(format!("natlabb-aaa-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = Arc::new(Mutex::new(server()));
    let shared = server.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut stream = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line != "tcp 10.0.0.5:49\n" {
                continue;
            }
            stream.write_all(b"ok\n").unwrap();
            let mut head = [0u8; tac::HEADER];
            if reader.read_exact(&mut head).is_err() {
                continue;
            }
            let h = Header::parse(&head).unwrap();
            let mut body = vec![0; h.length as usize];
            reader.read_exact(&mut body).unwrap();
            let (reply, _) =
                shared
                    .lock()
                    .unwrap()
                    .handle(&mut Exchange::default(), from(), h, &body, Instant::now());
            if let Some(r) = reply {
                stream.write_all(&r).unwrap();
            }
        }
    });
    // SAFETY: getuid har inga förutsättningar.
    let uid = unsafe { libc::getuid() };
    let relay = Relay {
        path: path.to_string_lossy().into_owned(),
        uid,
    };
    (relay, server)
}

fn aaa(key: &str) -> Aaa {
    let methods = vec![ALL_TACACS.to_string(), LOCAL.to_string()];
    Aaa {
        new_model: true,
        tacacs: vec![Server {
            name: "t".into(),
            address: "10.0.0.5".into(),
            key: key.into(),
            port: 0,
        }],
        login: methods.clone(),
        exec_authorization: methods.clone(),
        command_authorization: methods,
        ..Aaa::default()
    }
}

#[test]
fn lokala_kontot_galler_bara_nar_servern_inte_svarar() {
    let users = vec![SshUser {
        name: "reserv".into(),
        password: "reserv-losen".into(),
        privilege: 15,
        ..SshUser::default()
    }];
    let (relay, _server) = fake_relay("fallback");
    let settings = aaa(KEY);
    let ask = |relay: &Relay, settings: &Aaa, user: &str, password: &str| {
        Ask {
            aaa: settings,
            users: &users,
            relay,
            device: "r1",
            remote: "10.0.0.2",
        }
        .password(user, password)
    };
    let anna = ask(&relay, &settings, "anna", "anna-losen").unwrap();
    assert_eq!(anna.privilege, 15);
    assert!(matches!(anna.who, Who::Remote { radius: false, .. }));
    // Servern nekar: det lokala kontot prövas inte.
    assert!(ask(&relay, &settings, "reserv", "reserv-losen").is_none());
    assert!(ask(&relay, &settings, "anna", "fel").is_none());

    // Behörigheten per kommando.
    let allowed = |user: &str, command: &str| {
        Ask {
            aaa: &settings,
            users: &users,
            relay: &relay,
            device: "r1",
            remote: "10.0.0.2",
        }
        .command(user, 15, command)
    };
    assert!(allowed("dan", "show clock"));
    assert!(!allowed("dan", "configure terminal"));
    assert!(allowed("anna", "configure terminal"));

    // Servern svarar inte (reläet finns inte): då gäller det lokala.
    let gone = Relay {
        path: "/nonexistent/natlabb.sock".into(),
        uid: relay.uid,
    };
    let local = ask(&gone, &settings, "reserv", "reserv-losen").unwrap();
    assert!(matches!(local.who, Who::Local(_)));
    assert!(ask(&gone, &settings, "anna", "anna-losen").is_none());
    // Utan local i listan går ingen in.
    let mut only = settings.clone();
    only.login = vec![ALL_TACACS.into()];
    assert!(ask(&gone, &only, "reserv", "reserv-losen").is_none());
}

#[test]
fn nyckeln_galler_bara_den_servern_slapper_in() {
    let (relay, _server) = fake_relay("key");
    let settings = aaa(KEY);
    let key = |name: &str, relay: &Relay| {
        let u = SshUser {
            name: name.into(),
            privilege: 15,
            ..SshUser::default()
        };
        Ask {
            aaa: &settings,
            users: std::slice::from_ref(&u),
            relay,
            device: "r1",
            remote: "10.0.0.2",
        }
        .key(&u)
    };
    assert!(key("anna", &relay).is_some());
    assert!(key("okand", &relay).is_none());
    let gone = Relay {
        path: "/nonexistent/natlabb.sock".into(),
        uid: relay.uid,
    };
    assert!(key("okand", &gone).is_some());
}
