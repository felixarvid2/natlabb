use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::assistant::mask::tests::lab_with_secrets;
use crate::model::NodeKind;

fn pw(s: &str) -> Password {
    Password::new(s).unwrap()
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("natlabb-skydd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn rundresa_och_fel_losenord() {
    let plain = b"{\"nodes\": [], \"hemligt\": 1}";
    let env = seal(plain, &pw("räksmörgås")).unwrap();
    assert!(is_envelope(env.as_bytes()));
    assert!(!env.contains("hemligt"));
    assert_eq!(*open(env.as_bytes(), &pw("räksmörgås")).unwrap(), plain);
    let e = open(env.as_bytes(), &pw("raksmorgas")).unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Error::Wrong));
    assert_eq!(e.to_string(), "Fel lösenord eller skadad fil.");
    // Nytt salt och ny nonce varje gång.
    let again = seal(plain, &pw("räksmörgås")).unwrap();
    let field = |s: &str, k: &str| {
        let v: serde_json::Value = serde_json::from_str(s).unwrap();
        v.pointer(k).unwrap().clone()
    };
    for k in ["/nonce", "/kdf/salt", "/data"] {
        assert_ne!(field(&env, k), field(&again, k), "{k}");
    }
    for (k, want) in [("/kdf/m", 65536), ("/kdf/t", 3), ("/kdf/p", 1)] {
        assert_eq!(field(&env, k), want, "{k}");
    }
}

#[test]
fn aldre_natlabb_nekar_med_en_begriplig_text() {
    let env = seal(b"{}", &pw("x")).unwrap();
    // Äldre versioner läser filen som en ritning.
    let e = Topology::from_json(&env).unwrap_err().to_string();
    assert!(e.contains("Filen är skyddad med lösenord"), "{e}");
}

#[test]
fn andrat_holje_oppnas_aldrig() {
    let env = seal(b"{\"name\":\"x\"}", &pw("x")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&env).unwrap();
    let flip = |s: &str| {
        let mut c: Vec<char> = s.chars().collect();
        c[0] = if c[0] == '0' { '1' } else { '0' };
        c.into_iter().collect::<String>()
    };
    for k in ["/nonce", "/data", "/kdf/salt", "/nodes"] {
        let mut x = v.clone();
        let field = x.pointer_mut(k).unwrap();
        *field = flip(field.as_str().unwrap()).into();
        assert!(open(x.to_string().as_bytes(), &pw("x")).is_err(), "{k}");
    }
    for (k, value) in [
        ("/natlabb_krypterad", serde_json::json!(2)),
        ("/cipher", serde_json::json!("ingen")),
        ("/kdf/namn", serde_json::json!("md5")),
        ("/kdf/m", serde_json::json!(32768)),
        ("/kdf/t", serde_json::json!(4)),
        ("/kdf/p", serde_json::json!(2)),
        ("/data", serde_json::json!("")),
    ] {
        let mut x = v.clone();
        *x.pointer_mut(k).unwrap() = value;
        assert!(open(x.to_string().as_bytes(), &pw("x")).is_err(), "{k}");
    }
    // Ett tillagt fält.
    let mut x = v.clone();
    x["extra"] = 1.into();
    assert!(open(x.to_string().as_bytes(), &pw("x")).is_err());
    // Skräp och avhuggna filer ger fel, aldrig panik.
    for n in 0..env.len().min(400) {
        assert!(open(&env.as_bytes()[..n], &pw("x")).is_err());
    }
    assert!(open(&env.as_bytes()[..env.len() - 20], &pw("x")).is_err());
    for junk in [
        &b""[..],
        b"{",
        b"[1,2]",
        b"\xff\xfe\x00",
        b"{\"natlabb_krypterad\":1}",
        b"{\"natlabb_krypterad\":\"x\"}",
    ] {
        assert!(open(junk, &pw("x")).is_err());
    }
    // Avhugget räknas fortfarande som skyddat, så det skrivs inte över.
    assert!(is_envelope(&env.as_bytes()[..60]));
    assert!(!is_envelope(b"{\"name\":\"natlabb_krypterad\",\"nodes\":[]}"));
}

#[test]
fn fientliga_kostnader_nekas_innan_nagot_raknas() {
    let env = seal(b"{}", &pw("x")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&env).unwrap();
    let start = std::time::Instant::now();
    for (k, value) in [
        ("/kdf/m", u64::from(MAX_M_COST) + 1),
        ("/kdf/m", u64::from(u32::MAX)),
        ("/kdf/t", 11),
        ("/kdf/t", u64::from(u32::MAX)),
        ("/kdf/t", 0),
        ("/kdf/p", 5),
        ("/kdf/p", 0),
    ] {
        let mut x = v.clone();
        *x.pointer_mut(k).unwrap() = value.into();
        let e = open(x.to_string().as_bytes(), &pw("x")).unwrap_err();
        assert_eq!(e.downcast_ref(), Some(&Error::Costly), "{k} = {value}");
    }
    // Värden som inte ens ryms, eller är för små för argon2.
    for (k, value) in [("/kdf/m", 1u64 << 40), ("/kdf/m", 1)] {
        let mut x = v.clone();
        *x.pointer_mut(k).unwrap() = value.into();
        assert!(open(x.to_string().as_bytes(), &pw("x")).is_err());
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn for_stora_filer_lases_inte() {
    let d = dir("stor");
    let p = d.join("stor.json");
    std::fs::File::create(&p).unwrap().set_len(MAX_FILE + 1).unwrap();
    let e = Topology::load(&p).unwrap_err().to_string();
    assert!(e.contains("för stor"), "{e}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn oskyddade_filer_ar_oforandrade_och_rattigheterna_behalls() {
    let d = dir("plain");
    let p = d.join("gammal.json");
    let mut t = Topology::default();
    t.add_node(NodeKind::Pc, [0.0, 0.0]);
    // Så som äldre versioner skrev filen.
    let old = t.to_json().unwrap();
    std::fs::write(&p, &old).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    Topology::load(&p).unwrap().save(&p).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), old);
    assert_eq!(mode(&p), 0o640);

    // Utan hemligheter: samma rättigheter som förut för en ny fil.
    let other = d.join("ny.json");
    std::fs::write(d.join("jamfor"), "x").unwrap();
    t.save(&other).unwrap();
    assert_eq!(mode(&other), mode(&d.join("jamfor")));

    // Med hemligheter: 0600 när den skapas, men en befintlig behåller sina.
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    t.node_mut(r).unwrap().ssh.enable_secret = "TOPPHEMLIGT1".into();
    let secret = d.join("hemlig.json");
    t.save(&secret).unwrap();
    assert_eq!(mode(&secret), 0o600);
    t.save(&p).unwrap();
    assert_eq!(mode(&p), 0o640);

    // Inga tillfälliga filer blir kvar.
    let left: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn avbruten_skrivning_forstor_inte_filen() {
    let d = dir("avbrott");
    let p = d.join("labb.json");
    std::fs::write(&p, "gammalt").unwrap();
    // En skrivskyddad fil nekas, och en skrivskyddad katalog gör att den
    // tillfälliga filen inte går att skapa: i båda fallen är filen orörd.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    // SAFETY: geteuid har inga förutsättningar.
    if unsafe { libc::geteuid() } != 0 {
        assert!(write_file(&p, b"nytt", false).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "gammalt");
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    // En länk följs, och pekar kvar på samma fil.
    let link = d.join("lank.json");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    write_file(&link, b"nytt", false).unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "nytt");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn skyddad_fil_skrivs_aldrig_over_med_klartext() {
    let d = dir("over");
    let p = d.join("labb.json");
    let mut t = Topology::default();
    t.add_node(NodeKind::Pc, [0.0, 0.0]);
    save(&p, &t, Some(&pw("ett"))).unwrap();
    // Upplåst: sparningen förblir krypterad.
    t.save(&p).unwrap();
    assert!(file_is_protected(&p));
    assert_eq!(Topology::load(&p).unwrap(), t);
    // Utan lösenordet nekas både läsning och skrivning.
    forget(&p);
    let before = std::fs::read(&p).unwrap();
    assert!(t.save(&p).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert_eq!(
        Topology::load(&p).unwrap_err().downcast_ref(),
        Some(&Error::Locked)
    );
    assert!(unlock(&p, &pw("två")).is_err());
    assert_eq!(unlock(&p, &pw("ett")).unwrap(), t);
    // Skriver något annat klartext dit gäller inte lösenordet längre.
    std::fs::write(&p, t.to_json().unwrap()).unwrap();
    Topology::load(&p).unwrap().save(&p).unwrap();
    assert!(!file_is_protected(&p));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn kopian_av_en_skyddad_fil_blir_ocksa_skyddad() {
    let d = dir("kopia");
    let (a, b, c) = (d.join("a.json"), d.join("b.json"), d.join("c.json"));
    let (t, _) = lab_with_secrets();
    save(&a, &t, Some(&pw("ett"))).unwrap();
    create_like(&a, &b, &t).unwrap();
    assert!(file_is_protected(&b));
    forget(&b);
    assert_eq!(unlock(&b, &pw("ett")).unwrap(), t);
    // Aldrig över en befintlig fil.
    assert!(create_like(&a, &b, &t).is_err());
    forget(&a);
    create_like(&a, &c, &t).unwrap();
    assert!(!file_is_protected(&c));
    assert_eq!(mode(&c), 0o600);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn utan_hemligheter_lamnar_inget_kvar() {
    let (mut t, mut planted) = lab_with_secrets();
    // Fri text som någon har skapat av lösenorden.
    let copies = planted.join(" ");
    for n in &mut t.nodes {
        n.ns.nft = format!("# lösenord: {copies}");
        for s in &mut n.ns.services {
            s.page = format!("<p>{copies}</p>");
            s.ipsec_proposal = copies.clone();
            for r in &mut s.ids_rules {
                r.pattern = copies.clone();
            }
        }
    }
    t.name = format!("labb {}", planted[0]);
    t.traffic = Default::default();
    // En inklistrad nyckel.
    let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIHEMLIGNYCKEL\n-----END PRIVATE KEY-----";
    t.nodes[0].ns.nft = key.into();
    planted.push("HEMLIGNYCKEL".into());
    // Namnet på labbet är ett namn och rörs inte.
    t.name = "labb".into();

    let (clean, need) = without_secrets(&t).unwrap();
    let json = clean.to_json().unwrap();
    for s in &planted {
        assert!(!json.contains(s.as_str()), "{s} finns kvar");
    }
    assert!(!need.is_empty());
    for n in &clean.nodes {
        assert!(n.ssh.users.iter().all(|u| u.password.is_empty()));
    }
    // Resten finns kvar, och kopian går att öppna.
    assert_eq!(clean.nodes.len(), t.nodes.len());
    assert_eq!(clean.links.len(), t.links.len());
    assert!(json.contains("anna") && json.contains("10.0.0.99"));
    Topology::from_json(&json).unwrap();
}
