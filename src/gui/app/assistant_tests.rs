//! Assistentens väg genom hela programmet: verktygsförfrågan från en motortråd,
//! en bild i taget, frågorna och Ångra. Torrkörning utan anslutning.

use std::thread::JoinHandle;

use super::*;
use crate::assistant::Entry;
use crate::model::NodeKind;

struct Lab {
    app: App,
    ctx: egui::Context,
}

impl Lab {
    fn new(mode: EditMode) -> Lab {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, None);
        app.backend = Backend::DryRun;
        app.connect = None;
        app.applied = None;
        app.topo = Topology::default();
        app.problems.clear();
        app.pending_since = None;
        app.mode = Mode::Direct;
        app.prefs.assistant_mode = mode;
        app.prefs.ai_panel = true;
        app.prefs.ai_enabled = false;
        app.asst.saved = Some(Settings::default());
        Lab { app, ctx }
    }

    fn frame(&mut self) {
        let mut frame = eframe::Frame::_new_kittest();
        let app = &mut self.app;
        let mut out = self.ctx.run_ui(Default::default(), |ui| {
            eframe::App::ui(app, ui, &mut frame);
        });
        out.textures_delta.clear();
    }

    fn ask(&self, request: Request) -> JoinHandle<Response> {
        let host = host(self.app.asst.tx.clone(), 0, self.ctx.clone());
        std::thread::spawn(move || host(request).response)
    }

    /// Kör bilder tills `done`.
    fn until(&mut self, done: impl Fn(&App) -> bool) {
        for _ in 0..500 {
            self.frame();
            if done(&self.app) {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("hände aldrig");
    }

    fn reply(&mut self, t: JoinHandle<Response>) -> Response {
        for _ in 0..500 {
            if t.is_finished() {
                // En bild till, så att ändringen blir ett ångra-steg.
                self.frame();
                return t.join().unwrap();
            }
            self.frame();
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("inget svar");
    }

    fn question(&self) -> Option<(u64, QuestionKind)> {
        self.app
            .asst
            .panel
            .conv
            .open_question()
            .map(|q| (q.id, q.kind.clone()))
    }

    fn change(&self) -> u64 {
        self.app
            .asst
            .panel
            .conv
            .entries
            .iter()
            .rev()
            .find_map(|e| match e {
                Entry::Changes { id, .. } => Some(*id),
                _ => None,
            })
            .expect("ett kort med ändringar")
    }
}

fn add_pc() -> Request {
    Request::Edit {
        edits: vec![Edit::AddDevice {
            kind: NodeKind::Pc,
            name: Some("pc9".into()),
            pos: None,
        }],
    }
}

#[test]
fn rita_direkt_ett_angrasteg_utan_bygge() {
    let mut lab = Lab::new(EditMode::Direct);
    let t = lab.ask(add_pc());
    let r = lab.reply(t);
    assert!(r.ok, "{}", r.message);
    assert!(r.message.contains("natlabb_build"), "{}", r.message);
    assert_eq!(lab.app.topo.nodes.len(), 1);
    assert_eq!(lab.app.undo.len(), 1);
    // Bygg direkt får inte bygga av sig självt; frågan står i panelen.
    assert!(lab.app.pending_since.is_none());
    assert!(matches!(lab.question(), Some((_, QuestionKind::Offer))));

    let id = lab.change();
    lab.app.asst_undo(id);
    lab.frame();
    assert!(lab.app.topo.nodes.is_empty());
    assert!(lab.app.pending_since.is_none());
    assert_eq!(lab.question(), None);
}

#[test]
fn angra_bara_det_senaste() {
    let mut lab = Lab::new(EditMode::Direct);
    let t = lab.ask(add_pc());
    lab.reply(t);
    lab.app.topo.add_node(NodeKind::Router, [10.0, 10.0]);
    lab.app.last_edit = None;
    lab.frame();
    let id = lab.change();
    lab.app.asst_undo(id);
    assert_eq!(lab.app.topo.nodes.len(), 2, "inget fick ångras");
}

#[test]
fn fraga_forst_nej_ja_och_stopp() {
    let mut lab = Lab::new(EditMode::Ask);
    for yes in [false, true] {
        let t = lab.ask(add_pc());
        lab.until(|a| a.asst.panel.conv.open_question().is_some());
        assert!(!t.is_finished() && lab.app.topo.nodes.is_empty());
        let (id, kind) = lab.question().unwrap();
        assert_eq!(kind, QuestionKind::Edits);
        lab.app.asst_decide(id, yes);
        let r = lab.reply(t);
        assert_eq!(r.ok, yes, "{}", r.message);
        assert_eq!(lab.app.topo.nodes.len(), usize::from(yes));
    }
    let t = lab.ask(Request::Teardown);
    lab.until(|a| {
        a.asst
            .panel
            .conv
            .open_question()
            .is_some_and(|q| q.kind == QuestionKind::Action)
    });
    let ctx = lab.ctx.clone();
    lab.app.asst_action(&ctx, PanelAction::Stop);
    let r = lab.reply(t);
    assert!(!r.ok && r.message.contains("Avbrutet"), "{}", r.message);
}

#[test]
fn bara_lasa_och_oberoende_av_extern_ai() {
    let mut lab = Lab::new(EditMode::Read);
    let t = lab.ask(add_pc());
    let r = lab.reply(t);
    assert!(!r.ok && r.message.contains("Bara läsa"), "{}", r.message);
    assert!(lab.app.topo.nodes.is_empty());
    // Läsning går fastän externa AI-klienter är avstängda.
    let t = lab.ask(Request::GetNetwork);
    let r = lab.reply(t);
    assert!(r.ok, "{}", r.message);
    let t = lab.ask(Request::Build);
    assert!(!lab.reply(t).ok);
}

#[test]
fn nytt_samtal_svarar_den_som_vantar() {
    let mut lab = Lab::new(EditMode::Ask);
    let t = lab.ask(add_pc());
    lab.until(|a| a.asst.panel.conv.open_question().is_some());
    lab.app.asst_reset();
    let r = lab.reply(t);
    assert!(!r.ok && r.message.contains("Avbrutet"), "{}", r.message);
    // En förfrågan från den gamla motorn når inte ritningen.
    let t = lab.ask(add_pc());
    assert!(!lab.reply(t).ok);
    assert!(lab.app.topo.nodes.is_empty());
}

#[test]
fn fraga_ai_fyller_i_utan_att_skicka() {
    let _env = crate::control::test_env_lock();
    let mut lab = Lab::new(EditMode::Direct);
    lab.app.prefs.ai_panel = false;
    lab.app.ask_ai("Förklara enheten pc1. password=hemligt123");
    let panel = &lab.app.asst.panel;
    assert!(lab.app.prefs.ai_panel);
    assert!(
        panel.input.starts_with("Förklara enheten pc1."),
        "{}",
        panel.input
    );
    assert!(!panel.input.contains("hemligt123"), "{}", panel.input);
    assert!(panel.conv.entries.is_empty() && lab.app.asst.engine.is_none());
}

/// En extern klient: programmet lämnar över hemligheterna att stryka och
/// sätter tillbaka det riktiga värdet för `[dold]`.
#[test]
fn extern_klient_dolt_och_tillbaka() {
    let mut lab = Lab::new(EditMode::Direct);
    lab.app.prefs.ai_enabled = true;
    lab.app.prefs.ai_auto_apply = true;
    let (t, planted) = crate::assistant::mask::tests::lab_with_secrets();
    lab.app.topo = t;
    let db = lab
        .app
        .topo
        .nodes
        .iter()
        .find(|n| n.ns.services.iter().any(|s| !s.db_password.is_empty()))
        .unwrap()
        .clone();
    let slot = Arc::new(Mutex::new(Vec::new()));
    let (p, rx) = Pending::new(Request::GetNetwork, Origin::External(slot.clone()));
    lab.app.handle_request(p);
    let mut r = rx.recv().unwrap();
    let redactor = endpoint::redactor().unwrap();
    let found = slot.lock().unwrap().clone();
    mask::Masker::default()
        .response(&mut r, found, &redactor)
        .unwrap();
    let text = format!("{}{}", r.message, r.data);
    for s in &planted {
        assert!(!text.contains(s.as_str()), "{s}");
    }
    let edit = |password: &str, gateway: Option<&str>| {
        let mut e = serde_json::json!({"op": "set_device", "name": db.name,
            "service_db_password": password});
        if let Some(g) = gateway {
            e["gateway"] = g.into();
        }
        Request::Edit {
            edits: vec![serde_json::from_value(e).unwrap()],
        }
    };
    let external = |lab: &mut Lab, request: Request| {
        let (p, rx) = Pending::new(request, Origin::External(Arc::default()));
        lab.app.handle_request(p);
        rx.recv().unwrap()
    };
    let r = external(&mut lab, edit("[dold]", None));
    assert!(r.ok, "{}", r.message);
    let now = lab.app.topo.node(db.id).unwrap();
    assert_eq!(now.ns.services[0].db_password, db.ns.services[0].db_password);
    let r = external(&mut lab, edit("nytt-losen", Some("[dold]")));
    assert!(!r.ok && r.message.contains("[dold]"), "{}", r.message);
    assert_eq!(
        lab.app.topo.node(db.id).unwrap().ns.services[0].db_password,
        db.ns.services[0].db_password
    );
}

#[test]
fn handledaren_far_bara_lasa_och_ratta() {
    let mut lab = Lab::new(EditMode::Direct);
    lab.app.prefs.assistant_tutor = true;
    let t = lab.ask(add_pc());
    let r = lab.reply(t);
    assert!(!r.ok && r.message.contains("handledarläget"), "{}", r.message);
    assert!(lab.app.topo.nodes.is_empty());
    let t = lab.ask(Request::Build);
    assert!(!lab.reply(t).ok);
    assert_eq!(lab.question(), None);

    // Rättningen gäller det pågående uppdraget i Academy.
    lab.app.acad.win.select_lesson("bygg-1");
    let t = lab.ask(Request::Grade);
    let r = lab.reply(t);
    assert!(r.ok && r.data["kriterier"].is_array(), "{}", r.message);
}

#[test]
fn handledaren_borjar_ett_nytt_samtal() {
    let mut lab = Lab::new(EditMode::Direct);
    lab.app.asst.panel.hint_level = 2;
    lab.app.asst.panel.conv.push_changes(vec!["La till pc1.".into()]);
    lab.app.asst_set_tutor(true);
    assert!(lab.app.prefs.assistant_tutor);
    assert!(lab.app.asst.panel.conv.entries.is_empty());
    assert_eq!(lab.app.asst.panel.hint_level, 0);
}
