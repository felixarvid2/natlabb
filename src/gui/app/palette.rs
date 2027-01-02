//! Kommandona ur `crate::actions`: när de går att välja, vad de gör, och
//! kommandopaletten (Ctrl+K). Menyn, kortkommandona och paletten går alla genom
//! `run_cmd`, så att bekräftelser och spärrar är desamma vart man än väljer.

use super::*;
use crate::actions::{self, Cmd, Entry, Kind};

#[derive(Default)]
pub(super) struct PaletteState {
    open: bool,
    query: String,
    selected: usize,
}

/// Vad en rad i paletten står för.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Cmd(Cmd),
    Template(usize),
    Node(NodeId),
}

struct Row {
    target: Target,
    /// Till höger på raden: meny eller kortkommando.
    hint: String,
}

fn theme_of(cmd: Cmd) -> Option<Theme> {
    match cmd {
        Cmd::TemaMorkt => Some(Theme::Mörkt),
        Cmd::TemaLjust => Some(Theme::Ljust),
        Cmd::TemaKontrast => Some(Theme::HögKontrast),
        _ => None,
    }
}

fn language_of(cmd: Cmd) -> Option<Language> {
    match cmd {
        Cmd::SprakSystem => Some(Language::System),
        Cmd::SprakSvenska => Some(Language::Svenska),
        Cmd::SprakEnglish => Some(Language::English),
        _ => None,
    }
}

/// En rad i paletten: visas på programmets språk men går att söka på båda.
fn entry(key: String, sv: String) -> Entry {
    Entry {
        key,
        text: trl(&sv).into_owned(),
        also: sv,
    }
}

impl App {
    fn choose_language(&mut self, l: Language) {
        self.language = l;
        // Testerna delar språket och får inte skriva i användarens inställningar.
        if cfg!(test) {
            return;
        }
        i18n::set(l);
        if let Err(e) = i18n::save(l) {
            self.toast(trf(format!("Språkvalet gick inte att spara: {e}")));
        }
    }

    pub(super) fn cmd_enabled(&self, cmd: Cmd) -> bool {
        if !self.samtid_allows(cmd) {
            return false;
        }
        match cmd {
            Cmd::Angra if self.samtid_active() => self.samtid_can_undo(false),
            Cmd::GorOm if self.samtid_active() => self.samtid_can_undo(true),
            Cmd::Angra => !self.undo.is_empty(),
            Cmd::GorOm => !self.redo.is_empty(),
            Cmd::Ordna => !self.topo.nodes.is_empty(),
            Cmd::TaBort => self.canvas.selection != Selection::None,
            Cmd::Bygg => self.running.is_none(),
            Cmd::Riv => self.applied.is_some() && self.running.is_none(),
            Cmd::KorSkript => self.script_job.is_none(),
            Cmd::LasIn => self.discover_rx.is_none(),
            Cmd::VlanGrupper => self.canvas.show_groups,
            Cmd::SpelaIn => !self.rec.recording() && self.applied.is_some() && self.running.is_none(),
            Cmd::StoppaInspelning | Cmd::Bokmarke => self.rec.recording(),
            Cmd::Inspelningar => !self.rec.recording(),
            _ => true,
        }
    }

    /// Läget för kryssrutor och val, `None` för vanliga knappar.
    pub(super) fn cmd_checked(&self, cmd: Cmd) -> Option<bool> {
        Some(match cmd {
            Cmd::BehallVidFel => self.prefs.keep_on_error,
            Cmd::AutoAdress => self.prefs.auto_address,
            Cmd::Oversikt => self.ov.panel.open,
            Cmd::Grupper => self.canvas.show_groups,
            Cmd::VlanGrupper => self.canvas.show_vlans,
            Cmd::Etiketter => self.canvas.show_labels,
            Cmd::AutoUppdatera => self.prefs.check_updates,
            c => {
                return theme_of(c)
                    .map(|t| t == self.theme())
                    .or_else(|| language_of(c).map(|l| l == self.language));
            }
        })
    }

    pub(super) fn run_cmd(&mut self, cmd: Cmd) {
        if !self.cmd_enabled(cmd) {
            return;
        }
        match cmd {
            Cmd::Ny => self.request(After::New),
            Cmd::Oppna => self.request(After::Open),
            Cmd::Spara => self.do_save(),
            Cmd::SparaSom => self.open_file_dialog(true, None),
            Cmd::SkyddaLosenord => self.open_protect_dialog(),
            Cmd::SparaUtanHemligheter => self.open_stripped_dialog(),
            Cmd::ExporteraBild => self.open_export_image(),
            Cmd::ExporteraRapport => self.open_report_export(),
            Cmd::ImporteraClab => self.open_interop(interop::Kind::Import),
            Cmd::ImporteraCisco => self.open_interop(interop::Kind::Config),
            Cmd::ImporteraProjekt => self.open_interop(interop::Kind::Project),
            Cmd::ExporteraClab => self.open_interop(interop::Kind::Clab),
            Cmd::ExporteraAnsible => self.open_interop(interop::Kind::Ansible),
            Cmd::ExporteraTerraform => self.open_interop(interop::Kind::Terraform),
            Cmd::Netbox => self.open_netbox(),
            Cmd::Ogonblicksbilder => self.open_snapshots(),
            Cmd::SpelaIn => self.rec_start_clicked(),
            Cmd::StoppaInspelning => self.rec_stop_clicked(),
            Cmd::Bokmarke => self.rec_mark_dialog(),
            Cmd::Inspelningar => self.open_recordings(),
            Cmd::Avsluta => self.request(After::Quit),
            Cmd::Angra => self.undo(),
            Cmd::GorOm => self.redo(),
            Cmd::Ordna => self.auto_layout(),
            Cmd::TaBort => self.delete_selected(),
            Cmd::Bygg => self.build(),
            Cmd::Riv => self.teardown(),
            Cmd::Felsok => self.tr.win.open = true,
            Cmd::Paketvag => self.pf.win.open = true,
            Cmd::Hastighet => self.speed.win.open_from(None),
            Cmd::Trafik => self.traffic.win.open = true,
            Cmd::Floden => self.flows.win.open = true,
            Cmd::Telefoni => self.voip_open(None),
            Cmd::ZeroTrust => self.zt.win.open = true,
            Cmd::Waf => self.waf.open = true,
            Cmd::Siem => self.siem.win.open = true,
            Cmd::Labbtest => self.lab.win.open = true,
            Cmd::Gaster => self.portal.open = true,
            Cmd::Matvarden => self.matt.win.open = true,
            Cmd::Iot => self.iot_open(),
            Cmd::Modbus => self.modbus_open(),
            Cmd::Feltest => self.ft.open_with(None),
            Cmd::VadHander => self.whatif.open = true,
            Cmd::Adressplan => self.addrplan.open = true,
            Cmd::Multicast => self.mcast.open = true,
            Cmd::Sdwan => self.sdwan.open = true,
            Cmd::Uppdrag => self.acad.win.select_lesson(crate::gui::academy_win::FREE),
            Cmd::EgnaUppdrag => self.acad.win.open_own(),
            Cmd::Klassrum => self.acad.win.open_klassrum(),
            Cmd::Bygglogg => self.open_journal(None),
            Cmd::BehallVidFel => self.prefs.keep_on_error = !self.prefs.keep_on_error,
            Cmd::VisaSkript => self.script = Some(false),
            Cmd::ExporteraSkript => self.open_export_dialog(),
            Cmd::KorSkript => self.open_script_dialog(),
            Cmd::LasIn => self.load_from_computer(),
            Cmd::GeAdresser => self.auto_address_now(),
            Cmd::Azure => self.az.win.open = true,
            Cmd::Aws => self.aw.win.open = true,
            Cmd::Containrar => self.ct_open_window(),
            Cmd::Datorer => self.machines.open = true,
            Cmd::DelaRitningen => self.samtid_share_dialog(),
            Cmd::AnslutDelad => self.samtid_join_dialog(),
            Cmd::AutoAdress => self.prefs.auto_address = !self.prefs.auto_address,
            Cmd::Kontrollera => {
                self.problems = validate::validate(&self.topo);
                self.bottom.tab = Tab::Problems;
                if self.problems.is_empty() {
                    self.toast(tr("Inga problem hittades."));
                }
            }
            Cmd::Oversikt => self.ov.panel.open = !self.ov.panel.open,
            Cmd::Grupper => self.canvas.show_groups = !self.canvas.show_groups,
            Cmd::VlanGrupper => self.canvas.show_vlans = !self.canvas.show_vlans,
            Cmd::Etiketter => self.canvas.show_labels = !self.canvas.show_labels,
            Cmd::Zooma => self.want_fit = true,
            Cmd::TemaMorkt | Cmd::TemaLjust | Cmd::TemaKontrast => self.prefs.theme = theme_of(cmd),
            Cmd::SprakSystem | Cmd::SprakSvenska | Cmd::SprakEnglish => {
                if let Some(l) = language_of(cmd) {
                    self.choose_language(l);
                }
            }
            Cmd::Valkommen => self.feat.welcome = true,
            Cmd::Academy => self.acad.win.open = true,
            Cmd::HjalpAzure => self.az.help = true,
            Cmd::HjalpAws => self.aw.help = true,
            Cmd::HjalpVm => self.feat.help_vm = true,
            Cmd::HjalpDhcp => self.tr.dhcp_help = true,
            Cmd::KopplaAi => self.feat.ai_win = true,
            Cmd::Om => self.help = Some(Help::About),
            Cmd::Kortkommandon => self.help = Some(Help::Keys),
            Cmd::Palett => self.open_palette(),
            Cmd::VmForVana => self.help = Some(Help::Vm),
            Cmd::Uppdatera => self.start_update_check(true),
            Cmd::AutoUppdatera => self.prefs.check_updates = !self.prefs.check_updates,
            Cmd::Assistent => self.asst_toggle(),
        }
    }

    pub(super) fn open_palette(&mut self) {
        self.palette = PaletteState {
            open: true,
            ..Default::default()
        };
    }

    /// Markerar en enhet och flyttar ritytan så att den syns i mitten.
    pub(super) fn jump_to(&mut self, id: NodeId) {
        let Some(pos) = self.topo.node(id).map(|n| n.pos) else {
            return;
        };
        self.canvas.tool = Tool::Select;
        self.canvas.cable_from = None;
        self.canvas.selection = Selection::Node(id);
        if self.canvas_rect.is_positive() {
            self.canvas.zoom = self.canvas.zoom.max(0.8);
            self.canvas.offset = self.canvas_rect.size() / 2.0 - Vec2::new(pos[0], pos[1]) * self.canvas.zoom;
        }
    }

    /// Allt som går att välja: menyernas kommandon, mallarna och enheterna.
    fn palette_rows(&self) -> (Vec<Entry>, Vec<Row>) {
        let mut entries = Vec::new();
        let mut rows = Vec::new();
        for d in actions::DEFS.iter().filter(|d| d.cmd != Cmd::Palett) {
            entries.push(entry(d.id.to_string(), actions::title(d.cmd)));
            let mut hint = tr(actions::menu_of(d.cmd).unwrap_or_default()).to_string();
            if !d.shortcuts.is_empty() {
                hint = format!("{hint}  {}", d.shortcut_text());
            }
            rows.push(Row {
                target: Target::Cmd(d.cmd),
                hint,
            });
        }
        for (i, t) in templates::all().iter().enumerate() {
            entries.push(entry(format!("mall:{}", t.id), format!("Mall: {}", t.title)));
            rows.push(Row {
                target: Target::Template(i),
                hint: String::new(),
            });
        }
        for n in &self.topo.nodes {
            // Enhetens namn översätts inte.
            entries.push(Entry {
                key: format!("nod:{}", n.name),
                text: trf(format!("Gå till: {}", n.name)),
                also: format!("Gå till: {}", n.name),
            });
            rows.push(Row {
                target: Target::Node(n.id),
                hint: tr(n.kind.label()).to_string(),
            });
        }
        (entries, rows)
    }

    fn row_enabled(&self, t: Target) -> bool {
        match t {
            Target::Cmd(c) => self.cmd_enabled(c),
            _ => true,
        }
    }

    fn run_row(&mut self, key: &str, t: Target) {
        actions::remember(&mut self.prefs.recent, key);
        match t {
            Target::Cmd(c) => self.run_cmd(c),
            Target::Template(i) => self.request(After::Template(i)),
            Target::Node(n) => self.jump_to(n),
        }
    }

    pub(super) fn palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette.open {
            return;
        }
        let (up, down, enter, esc) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::NONE, Key::ArrowUp),
                i.consume_key(Modifiers::NONE, Key::ArrowDown),
                i.consume_key(Modifiers::NONE, Key::Enter),
                i.consume_key(Modifiers::NONE, Key::Escape),
            )
        });
        let (entries, rows) = self.palette_rows();
        let mut query = std::mem::take(&mut self.palette.query);
        let mut hits = actions::search(&query, &entries, &self.prefs.recent);
        let mut selected = self.palette.selected;
        if down {
            selected += 1;
        }
        if up {
            selected = selected.saturating_sub(1);
        }
        let mut chosen = None;
        // Fäst upptill, så att rutan inte hoppar när listan blir kortare.
        let id = egui::Id::unique("palett");
        let area = egui::Modal::default_area(id).anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 110.0));
        let modal = egui::Modal::new(id).area(area).show(ctx, |ui| {
            ui.set_width(460.0);
            let r = ui.add(
                egui::TextEdit::singleline(&mut query)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr("Sök kommando, mall eller enhet…")),
            );
            r.request_focus();
            if r.changed() {
                hits = actions::search(&query, &entries, &self.prefs.recent);
                selected = 0;
            }
            selected = selected.min(hits.len().saturating_sub(1));
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .max_height(360.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    if hits.is_empty() {
                        ui.weak(tr("Inget matchar."));
                    }
                    for (n, &i) in hits.iter().enumerate() {
                        let checked = match rows[i].target {
                            Target::Cmd(c) if actions::def(c).kind != Kind::Button => self.cmd_checked(c),
                            _ => None,
                        };
                        let text = match checked {
                            Some(true) => trf(format!("{} (på)", entries[i].text)),
                            _ => entries[i].text.clone(),
                        };
                        let button = egui::Button::selectable(n == selected, text)
                            .shortcut_text(RichText::new(&rows[i].hint).weak())
                            .min_size(Vec2::new(ui.available_width(), 0.0));
                        let r = ui.add_enabled(self.row_enabled(rows[i].target), button);
                        if n == selected && (up || down) {
                            r.scroll_to_me(None);
                        }
                        if r.clicked() {
                            chosen = Some(i);
                        }
                    }
                });
        });
        if enter && let Some(&i) = hits.get(selected) {
            chosen = Some(i);
        }
        // En avslagen rad går inte att köra: paletten ligger kvar.
        chosen = chosen.filter(|&i| self.row_enabled(rows[i].target));
        self.palette.query = query;
        self.palette.selected = selected;
        if esc || modal.should_close() || chosen.is_some() {
            self.palette.open = false;
        }
        if let Some(i) = chosen {
            self.run_row(&entries[i].key, rows[i].target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            app.pending_since = None;
            app.mode = Mode::Direct;
            app.feat.welcome = false;
            app.prefs.ai_panel = false;
            let mut lab = Lab { app, ctx };
            lab.frame(vec![]);
            lab
        }

        fn frame(&mut self, events: Vec<egui::Event>) {
            let mut frame = eframe::Frame::_new_kittest();
            let app = &mut self.app;
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut out = self.ctx.run_ui(input, |ui| {
                eframe::App::ui(app, ui, &mut frame);
            });
            out.textures_delta.clear();
        }

        fn press(&mut self, key: Key, modifiers: Modifiers) {
            self.frame(vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }]);
        }

        fn run_in_palette(&mut self, query: &str) {
            self.press(Key::K, Modifiers::COMMAND);
            assert!(self.app.palette.open);
            self.frame(vec![]);
            self.frame(vec![egui::Event::Text(query.into())]);
            self.press(Key::Enter, Modifiers::NONE);
        }
    }

    #[test]
    fn riva_fragar_aven_fran_paletten() {
        let mut lab = Lab::new();
        lab.app.applied = Some(Topology::default());
        lab.run_in_palette("riv nätet");
        assert!(!lab.app.palette.open);
        assert!(lab.app.confirm_riv);
        assert!(lab.app.applied.is_some());
        assert_eq!(lab.app.prefs.recent, ["riv"]);
    }

    #[test]
    fn avslaget_kommando_kors_inte() {
        let mut lab = Lab::new();
        lab.run_in_palette("riv nätet");
        assert!(lab.app.palette.open);
        assert!(!lab.app.confirm_riv);
        assert!(lab.app.prefs.recent.is_empty());
        lab.press(Key::Escape, Modifiers::NONE);
        assert!(!lab.app.palette.open);
    }

    #[test]
    fn kortkommandon_tiger_medan_man_skriver() {
        let mut lab = Lab::new();
        lab.press(Key::K, Modifiers::COMMAND);
        lab.frame(vec![]);
        lab.press(Key::F5, Modifiers::NONE);
        lab.press(Key::N, Modifiers::COMMAND);
        assert!(lab.app.palette.open);
        assert!(lab.app.ask_save.is_none());
    }

    #[test]
    fn hoppar_till_en_enhet() {
        let mut lab = Lab::new();
        let id = lab
            .app
            .topo
            .add_node(crate::model::NodeKind::Host, [900.0, 700.0]);
        let name = lab.app.topo.node(id).unwrap().name.clone();
        lab.frame(vec![]);
        lab.run_in_palette(&format!("gå till {name}"));
        assert_eq!(lab.app.canvas.selection, Selection::Node(id));
    }

    #[test]
    fn temaval_motsvarar_temana() {
        let labels: Vec<&str> = [Cmd::TemaMorkt, Cmd::TemaLjust, Cmd::TemaKontrast]
            .iter()
            .map(|c| {
                assert_eq!(actions::def(*c).text, theme_of(*c).unwrap().label());
                actions::def(*c).text
            })
            .collect();
        assert_eq!(labels.len(), Theme::ALL.len());
    }

    #[test]
    fn valt_sprak_syns_i_menyn() {
        let mut lab = Lab::new();
        lab.app.run_cmd(Cmd::SprakEnglish);
        assert_eq!(lab.app.cmd_checked(Cmd::SprakEnglish), Some(true));
        assert_eq!(lab.app.cmd_checked(Cmd::SprakSvenska), Some(false));
        assert_eq!(lab.app.cmd_checked(Cmd::SprakSystem), Some(false));
    }

    #[test]
    fn menyn_har_inga_egna_knappar() {
        let src = include_str!("menu.rs");
        for s in ["ui.button(\"", "Button::new(\"", "checkbox(&mut"] {
            assert!(!src.contains(s), "{s} hör hemma i src/actions.rs");
        }
    }
}
