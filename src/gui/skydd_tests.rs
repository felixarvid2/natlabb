//! Skyddade labbfiler genom hela programmet.

use super::*;
use crate::model::NodeKind;

fn app() -> App {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx);
    let mut app = App::new(&cc, None);
    app.backend = Backend::DryRun;
    app.connect = None;
    app.applied = None;
    app.skydd = SkyddState::default();
    app.topo = Topology::default();
    app.pending_since = None;
    app.mode = Mode::Manual;
    app.feat.welcome = false;
    app
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("natlabb-skyddgui-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// En ritning med ett eget lösenord.
fn lab() -> Topology {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    t.node_mut(r).unwrap().ssh.enable_secret = "TOPPHEMLIGT1".into();
    t
}

fn pw(s: &str) -> Password {
    Password::new(s).unwrap()
}

#[test]
fn skydda_spara_oppna_byt_och_ta_bort() {
    let d = dir("runda");
    let file = d.join("labb.json");
    let mut a = app();
    a.topo = lab();
    assert!(a.save_to(file.clone()));
    a.set_protection(Some(pw("ett")));
    assert!(skydd::file_is_protected(&file));
    assert!(!std::fs::read_to_string(&file).unwrap().contains("TOPPHEMLIGT1"));

    // En bild bredvid skyddas också, och får det nya lösenordet vid byte.
    let snap = crate::snapshot::new("fore", &a.topo, None).unwrap();
    let path = crate::snapshot::save(&file, &snap).unwrap();
    assert!(skydd::file_is_protected(&path));
    a.set_protection(Some(pw("två")));
    assert_eq!(crate::snapshot::load(&file, "fore").unwrap().topology, a.topo);

    // En annan ritning: lösenordet glöms.
    a.do_replace(Topology::default(), None);
    assert!(a.skydd.pw.is_none() && skydd::key_for(&file).is_none());

    // Öppna: frågan visas och inget ändras förrän lösenordet stämmer.
    a.load_from(file.clone());
    assert!(matches!(a.skydd.dialog, Some(Dialog::Unlock { .. })));
    assert!(a.topo.nodes.is_empty() && a.path.is_none());
    assert_eq!(
        a.unlock_file(file.clone(), "ett").unwrap_err(),
        "Fel lösenord eller skadad fil."
    );
    assert!(a.topo.nodes.is_empty() && a.path.is_none());
    a.unlock_file(file.clone(), "två").unwrap();
    assert_eq!(a.topo.nodes.len(), 1);
    assert!(a.skydd.pw.is_some());

    // Spara igen utan att frågan kommer tillbaka.
    a.do_save();
    assert!(skydd::file_is_protected(&file));

    a.set_protection(None);
    assert!(!skydd::file_is_protected(&file));
    assert!(!skydd::file_is_protected(&path));
    assert!(!a.skydd.hint, "upplysningen kommer inte av att skyddet tas bort");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn upplysningen_kommer_en_gang_per_fil() {
    let d = dir("hint");
    let file = d.join("labb.json");
    let mut a = app();
    a.prefs.plain_noted.clear();
    assert!(a.save_to(d.join("tomt.json")));
    assert!(!a.skydd.hint, "inga lösenord, ingen upplysning");
    a.topo = lab();
    assert!(a.save_to(file.clone()));
    assert!(a.skydd.hint);
    a.skydd.hint = false;
    assert!(a.save_to(file));
    assert!(!a.skydd.hint);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn det_byggda_natet_sparas_krypterat_och_bara_for_agaren() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("state");
    let state = d.join("applied.json");
    let mut a = app();
    a.topo = lab();
    a.applied = Some(a.topo.clone());
    assert!(a.state_password().is_none());
    // En fil från en äldre version får snävare rättigheter.
    std::fs::write(&state, "gammal").unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_state(&state, &a.topo, None).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );

    a.skydd.pw = Some(pw("ett"));
    let key = a.state_password();
    assert!(key.is_some());
    write_state(&state, &a.topo, key.as_ref()).unwrap();
    assert!(skydd::file_is_protected(&state));
    assert!(!std::fs::read_to_string(&state).unwrap().contains("TOPPHEMLIGT1"));
    assert!(persistence::load_state(&state).is_none());

    // Ett annat, oskyddat labb öppnas utan att bygga: det byggda förblir skyddat.
    a.replace_topo(Topology::default());
    assert!(a.state_password().is_some());
    // När det är rivet gäller inget lösenord längre.
    a.applied = None;
    assert!(a.state_password().is_none());

    // Vid nästa start: inget byggs förrän tillståndet är inläst.
    let mut b = app();
    b.mode = Mode::Direct;
    b.skydd = SkyddState::new(locked_state(Some(state.clone())));
    assert!(b.state_is_locked());
    assert!(matches!(b.skydd.dialog, Some(Dialog::UnlockState { .. })));
    assert!(b.unlock_state("fel").is_err() && b.applied.is_none());
    b.unlock_state("ett").unwrap();
    assert_eq!(b.applied.as_ref().unwrap().nodes.len(), 1);
    assert_eq!(b.topo.nodes.len(), 1);
    assert!(b.skydd.pw.is_some(), "ritningen sparas krypterad");
    assert!(!b.state_is_locked());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn spara_utan_hemligheter_ror_inte_det_oppna_labbet() {
    let d = dir("utan");
    let file = d.join("labb.json");
    let mut a = app();
    a.topo = lab();
    assert!(a.save_to(file.clone()));
    a.save_stripped(file.clone());
    assert!(std::fs::read_to_string(&file).unwrap().contains("TOPPHEMLIGT1"));
    let out = d.join("utan");
    a.save_stripped(out.clone());
    let text = std::fs::read_to_string(out.with_extension("json")).unwrap();
    assert!(!text.contains("TOPPHEMLIGT1"));
    let (_, message) = a.messages.back().unwrap();
    assert!(message.contains(&a.topo.nodes[0].name), "{message}");
    assert_eq!(a.topo.nodes[0].ssh.enable_secret, "TOPPHEMLIGT1");
    assert_eq!(a.path, Some(file));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn enter_i_losenordsfaltet_oppnar() {
    let d = dir("enter");
    let file = d.join("labb.json");
    let pw = Password::new("abc123").unwrap();
    skydd::save(&file, &lab(), Some(&pw)).unwrap();
    skydd::forget(&file);

    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut a = App::new(&cc, None);
    a.backend = Backend::DryRun;
    a.connect = None;
    a.applied = None;
    a.skydd = SkyddState::default();
    a.topo = Topology::default();
    a.feat.welcome = false;
    a.ask_unlock(file.clone());

    let frame = |a: &mut App, events: Vec<egui::Event>| {
        let mut f = eframe::Frame::_new_kittest();
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| eframe::App::ui(a, ui, &mut f));
        out.textures_delta.clear();
    };
    let enter = || egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Default::default(),
    };
    for _ in 0..3 {
        frame(&mut a, Vec::new());
    }
    frame(&mut a, vec![egui::Event::Text("fel".into())]);
    frame(&mut a, vec![enter()]);
    assert!(
        matches!(&a.skydd.dialog, Some(Dialog::Unlock { error: Some(_), .. })),
        "fel lösenord ger fel"
    );
    assert!(a.topo.nodes.is_empty());
    for _ in 0..2 {
        frame(&mut a, Vec::new());
    }
    frame(&mut a, vec![egui::Event::Text("abc123".into())]);
    frame(&mut a, vec![enter()]);
    assert!(a.skydd.dialog.is_none(), "rätt lösenord öppnar");
    assert_eq!(a.topo.nodes.len(), lab().nodes.len());
}
