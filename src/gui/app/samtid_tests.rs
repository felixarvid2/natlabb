//! Delningen genom hela programmet: en bild i taget, torrkörning utan anslutning.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use super::*;
use crate::actions::Cmd;
use crate::control::{Origin, Pending, Request};
use crate::model::NodeKind;
use crate::samtid::guest::Guest;
use crate::samtid::host::Host;
use crate::samtid::ops::{self, Coll, Obj, Op};
use crate::samtid::{ClientMsg, PROTO, Role, ServerMsg};

struct Lab {
    app: App,
    ctx: egui::Context,
}

impl Lab {
    fn new() -> Lab {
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
        app.feat.welcome = false;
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

    fn until(&mut self, done: impl Fn(&App) -> bool) {
        for _ in 0..1000 {
            self.frame();
            if done(&self.app) {
                return;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        panic!("hände aldrig");
    }
}

#[test]
fn varden_delar_och_gasten_ritar_utan_att_nagot_byggs() {
    let mut lab = Lab::new();
    lab.app.topo.add_node(NodeKind::Router, [0.0, 0.0]);
    lab.frame();
    let path = std::env::temp_dir().join(format!("natlabb-app-samtid-{}/s.sock", std::process::id()));
    let host = Host::start_at(&path, "Vera", &lab.app.topo).unwrap();
    lab.app.samtid_shared(host);
    assert!(lab.app.mode == Mode::Manual);
    let mut s = UnixStream::connect(&path).unwrap();
    let send = |s: &mut UnixStream, m: &ClientMsg| {
        writeln!(s, "{}", serde_json::to_string(m).unwrap()).unwrap();
    };
    send(
        &mut s,
        &ClientMsg::Hello {
            proto: PROTO,
            name: "Gunnar".into(),
            token: "g".repeat(32),
        },
    );
    lab.until(|a| a.samtid.host.as_ref().is_some_and(|h| h.waiting().len() == 1));
    let h = lab.app.samtid.host.as_mut().unwrap();
    let id = h.waiting()[0].0;
    h.approve(id, Role::Edit, &mut lab.app.topo);
    lab.frame();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let router = lab.app.topo.nodes[0].id;
    send(
        &mut s,
        &ClientMsg::Ops {
            seq: 1,
            base: 1,
            ops: vec![Op::Set {
                obj: Obj::Item(Coll::Nodes, router),
                path: vec!["ns".into(), "gateway".into()],
                value: Some("10.0.0.1".into()),
            }],
        },
    );
    lab.until(|a| a.topo.nodes[0].ns.gateway == "10.0.0.1");
    // Bygg direkt går inte att slå på, och bygget skulle alltid visa förhandsgranskningen.
    lab.app.mode = Mode::Direct;
    lab.frame();
    assert!(lab.app.mode == Mode::Manual && lab.app.pending_since.is_none());
    assert_eq!(lab.app.samtid_changed(), ["r1"]);
    // Värdens ändring når gästen, och värdens ångra rör bara den.
    // I fönstret görs ändringen mitt i en bild och skrivs in bland de egna.
    let before = lab.app.topo.clone();
    lab.app.topo.add_node(NodeKind::Pc, [100.0, 0.0]);
    lab.app.samtid_record(&before);
    lab.frame();
    let mut saw = false;
    for _ in 0..20 {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        if let Ok(ServerMsg::Change { ops, .. }) = serde_json::from_str(&line)
            && ops.iter().any(|o| {
                matches!(
                    o,
                    Op::Add {
                        coll: Coll::Nodes,
                        ..
                    }
                )
            })
        {
            saw = true;
            break;
        }
    }
    assert!(saw);
    assert!(lab.app.cmd_enabled(Cmd::Angra));
    lab.app.undo();
    lab.frame();
    assert_eq!(lab.app.topo.nodes.len(), 1);
    assert_eq!(lab.app.topo.nodes[0].ns.gateway, "10.0.0.1");
    assert!(!lab.app.cmd_enabled(Cmd::Angra));
    // Listan över gästernas ändringar finns kvar när delningen slutar.
    lab.app.samtid_stop();
    lab.frame();
    assert_eq!(lab.app.samtid_changed(), ["r1"]);
    // Torrkörningen bygger inget: listan ligger kvar.
    lab.app.applied = Some(lab.app.topo.clone());
    lab.frame();
    assert_eq!(lab.app.samtid_changed(), ["r1"]);
    // Byggt på riktigt som ritningen: då är allt sett.
    lab.app.backend = Backend::Sudo;
    lab.frame();
    lab.app.backend = Backend::DryRun;
    assert!(lab.app.samtid_changed().is_empty());
    lab.app.samtid.changed.insert("r1".into());
    let host = Host::start_at(&path, "Vera", &lab.app.topo).unwrap();
    lab.app.samtid_shared(host);
    // En annan ritning avslutar delningen.
    lab.app.replace_topo(Topology::default());
    assert!(!lab.app.samtid_active());
    assert!(!path.exists());
    assert!(lab.app.samtid_changed().is_empty());
}

#[test]
fn gasten_kan_inte_bygga_och_far_sitt_eget_tillbaka() {
    let mut lab = Lab::new();
    lab.app.topo.add_node(NodeKind::Pc, [0.0, 0.0]);
    lab.app.topo.name = "mitt".into();
    lab.app.dirty = true;
    let mine = lab.app.topo.clone();
    // `sleep` svarar aldrig, som en värd som dröjer; gästläget gäller ändå från början.
    let guest = Guest::with_command(
        "test",
        "Gunnar",
        Box::new(|| {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            Ok(c)
        }),
    );
    // En pågående inspelning gäller det egna nätet och slutar innan värdens ritning tar plats.
    let dir = std::env::temp_dir().join(format!("natlabb-samtid-rec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let recording = lab.app.rec_fake(&dir.join("labb.json"));
    lab.app.samtid_join(guest);
    assert!(!lab.app.rec.recording());
    let text = std::fs::read_to_string(&recording).unwrap();
    assert!(text.contains("\"stop\"") && text.contains("mitt"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
    lab.frame();
    for cmd in [
        Cmd::SpelaIn,
        Cmd::Bygg,
        Cmd::Riv,
        Cmd::Spara,
        Cmd::SparaSom,
        Cmd::Oppna,
        Cmd::Ny,
        Cmd::KorSkript,
        Cmd::LasIn,
        Cmd::Datorer,
        Cmd::Containrar,
        Cmd::Azure,
        Cmd::Aws,
        Cmd::KopplaAi,
        Cmd::Assistent,
    ] {
        assert!(!lab.app.cmd_enabled(cmd), "{cmd:?}");
    }
    assert!(lab.app.exec.is_none() && lab.app.applied.is_none());
    assert_eq!(
        lab.app.canvas_hint(),
        "Värden bygger. Föreslå bygge när du är klar."
    );
    // Styruttaget (MCP och `natlabb ctl`) och den inbyggda assistenten nekas, även med AI på.
    lab.app.prefs.ai_enabled = true;
    lab.app.prefs.ai_auto_apply = true;
    let edit = serde_json::json!({"op": "add_device", "kind": "pc", "name": "smyg"});
    let requests = [
        Request::GetNetwork,
        Request::Build,
        Request::Teardown,
        Request::Edit {
            edits: vec![serde_json::from_value(edit).unwrap()],
        },
    ];
    let drawing = ops::doc(&lab.app.topo);
    for request in requests {
        for assistant in [false, true] {
            let origin = if assistant {
                Origin::Assistant(Default::default())
            } else {
                Origin::External(Default::default())
            };
            let (p, rx) = Pending::new(request.clone(), origin);
            if assistant {
                lab.app.serve_request(p);
            } else {
                lab.app.handle_request(p);
            }
            let r = rx.try_recv().expect("svar direkt");
            assert!(!r.ok && r.message.contains("gäst"), "{request:?}: {}", r.message);
        }
    }
    assert_eq!(ops::doc(&lab.app.topo), drawing);
    assert!(lab.app.running.is_none());
    // Körbar text ur värdens ritning går inte att kopiera.
    let ctx = lab.ctx.clone();
    lab.app.inspector_actions(
        &ctx,
        vec![crate::gui::inspector::InspectorAction::Copy {
            text: "qemu-system-x86_64 -värdens".into(),
            what: "QEMU-kommandot",
        }],
    );
    assert!(!ctx.output(|o| format!("{:?}", o.commands).contains("qemu")));
    lab.app.canvas_actions(vec![CanvasAction::OpenTerminal(1)]);
    lab.app.request(After::New);
    assert!(lab.app.samtid_guest());
    lab.app.samtid_stop();
    lab.frame();
    assert!(!lab.app.samtid_active());
    assert_eq!(ops::doc(&lab.app.topo), ops::doc(&mine));
    assert!(lab.app.dirty);
}

#[test]
fn obyggda_gastandringar_nar_inga_rootkommandon() {
    let mut lab = Lab::new();
    let pc = lab.app.topo.add_node(NodeKind::Pc, [0.0, 0.0]);
    lab.app.applied = Some(lab.app.topo.clone());
    let new = lab.app.topo.add_node(NodeKind::Pc, [90.0, 0.0]);
    lab.app.topo.node_mut(pc).unwrap().name = "annan".into();
    // Utan gäster gäller ritningen.
    assert_eq!(
        lab.app.samtid_trusted(pc).unwrap().node(pc).unwrap().name,
        "annan"
    );
    assert!(!lab.app.samtid_unbuilt());
    lab.app.samtid.changed.insert("annan".into());
    assert_eq!(lab.app.samtid_trusted(pc).unwrap().node(pc).unwrap().name, "pc1");
    assert!(lab.app.samtid_trusted(new).is_none());
    assert!(lab.app.samtid_unbuilt());
}

#[test]
fn ai_fragar_om_allt_medan_gastandringar_ar_obyggda() {
    let mut lab = Lab::new();
    lab.app.mode = Mode::Manual;
    lab.app.prefs.ai_enabled = true;
    lab.app.prefs.ai_auto_apply = true;
    lab.app.prefs.assistant_mode = crate::gui::assistant_panel::EditMode::Direct;
    let edit = serde_json::json!({"op": "add_device", "kind": "pc", "name": "smyg"});
    let request = Request::Edit {
        edits: vec![serde_json::from_value(edit).unwrap()],
    };
    lab.app.samtid.changed.insert("r1".into());
    for assistant in [false, true] {
        let origin = if assistant {
            Origin::Assistant(Default::default())
        } else {
            Origin::External(Default::default())
        };
        let (p, rx) = Pending::new(request.clone(), origin);
        if assistant {
            lab.app.asst_request(p);
        } else {
            lab.app.handle_request(p);
        }
        // Ingen ändring förrän värden har svarat.
        assert!(lab.app.topo.nodes.is_empty(), "{assistant}");
        assert!(rx.try_recv().is_err());
    }
    // Utan gäster gäller inställningen.
    lab.app.samtid.changed.clear();
    let (p, _rx) = Pending::new(request, Origin::External(Default::default()));
    lab.app.handle_request(p);
    assert_eq!(lab.app.topo.nodes.len(), 1);
}
