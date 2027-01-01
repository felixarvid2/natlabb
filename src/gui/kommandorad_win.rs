//! Fönstret "Kommandorad (IOS-lik)": en flik per enhet med rullbakåt och en
//! inmatningsrad. Tolkningen görs av [`crate::ios`]; appen
//! (`kommandorad_feat.rs`) gör det som når utanför fönstret.

use crate::i18n::{tr, trf};
use std::collections::VecDeque;

use eframe::egui::{self, Key, Modifiers, RichText, TextStyle};

use crate::ios::{self, Context, Reply, Session, Show};
use crate::model::{NodeId, Topology};

const MAX_LINES: usize = 4000;

/// En rads verkan utanför fliken.
pub enum Effect {
    /// Ritningen ändrades; `before` är den som ska gå att ångra till.
    Edited {
        before: Box<Topology>,
    },
    /// Läs av nätet och visa svaret.
    Read(Show),
    Save,
    Close,
}

pub struct Tab {
    pub node: NodeId,
    pub session: Session,
    lines: Vec<String>,
    input: String,
    hist_pos: Option<usize>,
    /// Rader som väntar, med radnummer för inklistrade.
    queue: VecDeque<(Option<usize>, String)>,
    /// En avläsning pågår; nästa rad väntar.
    pub waiting: bool,
    /// Ritningen efter konfigurationssessionens senaste ändring.
    pub group: Option<Topology>,
    focus: bool,
}

impl Tab {
    pub fn new(node: NodeId) -> Tab {
        Tab {
            node,
            session: Session::new(node),
            lines: vec![tr("Skriv ? för hjälp och enable för att börja.").into()],
            input: String::new(),
            hist_pos: None,
            queue: VecDeque::new(),
            waiting: false,
            group: None,
            focus: true,
        }
    }

    pub fn print(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.lines.extend(text.split('\n').map(String::from));
        let over = self.lines.len().saturating_sub(MAX_LINES);
        self.lines.drain(..over);
    }

    /// Lägg en eller flera rader i kön. Flera får radnummer i felen.
    pub fn enqueue(&mut self, text: &str) {
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() <= 1 {
            let line = lines.first().copied().unwrap_or("");
            self.queue.push_back((None, line.to_string()));
        } else {
            for (i, l) in lines.iter().enumerate() {
                self.queue.push_back((Some(i + 1), l.to_string()));
            }
        }
    }

    /// Kör rader ur kön tills en av dem vill något av appen.
    pub fn step(&mut self, topo: &mut Topology, built: Option<&Topology>) -> Option<Effect> {
        while !self.waiting {
            let (number, line) = self.queue.pop_front()?;
            let prompt = self.session.prompt(topo);
            self.print(&format!("{prompt} {}", ios::masked(&line)));
            let was_config = self.session.mode.is_config();
            let reply = self.session.execute(Context { topo, built }, &line);
            if !was_config && self.session.mode.is_config() {
                self.group = None;
            }
            let failed = |tab: &mut Tab, text: &str| {
                tab.print(text);
                if let Some(n) = number {
                    tab.print(&trf(format!("(rad {n})")));
                }
            };
            match reply {
                Err(f) => failed(self, &f.render(prompt.chars().count() + 1)),
                Ok(Reply::Text(s)) => self.print(&s),
                Ok(Reply::Edits { edits, note }) => match ios::apply(topo, &edits, &note) {
                    Ok((new, out)) => {
                        self.print(&out);
                        if new != *topo {
                            let before = std::mem::replace(topo, new);
                            return Some(Effect::Edited {
                                before: Box::new(before),
                            });
                        }
                    }
                    Err(e) => failed(self, &e),
                },
                Ok(Reply::Show(show)) => {
                    self.waiting = true;
                    return Some(Effect::Read(show));
                }
                Ok(Reply::Save) => return Some(Effect::Save),
                Ok(Reply::Close) => return Some(Effect::Close),
                // Bara SSH-sessioner får frågan om lösenord.
                Ok(Reply::Enable | Reply::Accounting) => {}
            }
        }
        None
    }

    /// Släng det som väntar.
    pub fn cancel(&mut self) {
        self.queue.clear();
    }
}

/// Det fönstret ber appen göra.
pub enum TermAction {
    /// Avbryt avläsningen på enheten.
    Cancel(NodeId),
}

#[derive(Default)]
pub struct TerminalWindow {
    pub tabs: Vec<Tab>,
    pub active: Option<NodeId>,
}

impl TerminalWindow {
    pub fn open(&mut self, node: NodeId) {
        match self.tabs.iter_mut().find(|t| t.node == node) {
            Some(t) => t.focus = true,
            None => self.tabs.push(Tab::new(node)),
        }
        self.active = Some(node);
    }

    pub fn tab(&mut self, node: NodeId) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.node == node)
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        topo: &Topology,
        built: Option<&Topology>,
    ) -> Vec<TermAction> {
        let mut actions = Vec::new();
        // Borttagna enheter har ingen kommandorad.
        self.tabs.retain(|t| topo.node(t.node).is_some());
        if self.tabs.is_empty() {
            return actions;
        }
        if !self.tabs.iter().any(|t| Some(t.node) == self.active) {
            self.active = self.tabs.last().map(|t| t.node);
        }
        let mut open = true;
        egui::Window::new(tr("Kommandorad (IOS-lik)"))
            .default_pos(egui::pos2(240.0, 100.0))
            .open(&mut open)
            .default_size([680.0, 420.0])
            .show(ctx, |ui| {
                let mut close = None;
                ui.horizontal_wrapped(|ui| {
                    for t in &mut self.tabs {
                        let name = topo.node(t.node).map_or("", |n| &n.name);
                        if ui.selectable_label(self.active == Some(t.node), name).clicked() {
                            self.active = Some(t.node);
                            t.focus = true;
                        }
                        if ui.small_button("×").on_hover_text(tr("Stäng")).clicked() {
                            close = Some(t.node);
                        }
                        ui.add_space(6.0);
                    }
                });
                if let Some(n) = close {
                    actions.push(TermAction::Cancel(n));
                    self.tabs.retain(|t| t.node != n);
                    return;
                }
                let active = self.active;
                if let Some(tab) = self.tabs.iter_mut().find(|t| Some(t.node) == active) {
                    tab_ui(ui, tab, Context { topo, built }, &mut actions);
                }
            });
        if !open {
            actions.extend(self.tabs.iter().map(|t| TermAction::Cancel(t.node)));
            self.tabs.clear();
        }
        actions
    }
}

fn move_cursor_to_end(ctx: &egui::Context, id: egui::Id, text: &str) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        let end = egui::text::CCursor::new(text.chars().count());
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::one(end)));
        state.store(ctx, id);
    }
}

fn tab_ui(ui: &mut egui::Ui, tab: &mut Tab, cx: Context<'_>, actions: &mut Vec<TermAction>) {
    let row_h = ui.text_style_height(&TextStyle::Monospace);
    let input_h = ui.spacing().interact_size.y + 8.0;
    let avail = (ui.available_height() - input_h).max(row_h * 4.0);
    egui::ScrollArea::both()
        .id_salt(("ios_scroll", tab.node))
        .auto_shrink([false, false])
        .max_height(avail)
        .stick_to_bottom(true)
        .show_rows(ui, row_h, tab.lines.len(), |ui, range| {
            for i in range {
                if let Some(l) = tab.lines.get(i) {
                    ui.add(
                        egui::Label::new(RichText::new(l).monospace()).wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            }
        });

    let id = egui::Id::unique(("ios_input", tab.node));
    let mut moved = false;
    let mut complete = false;
    if ui.memory(|m| m.has_focus(id)) {
        // Ett inklistrat block körs rad för rad.
        let mut pasted = None;
        ui.input_mut(|i| {
            i.events.retain(|e| match e {
                egui::Event::Paste(s) if s.trim_end().contains('\n') => {
                    pasted = Some(s.clone());
                    false
                }
                _ => true,
            });
        });
        if let Some(s) = pasted {
            let all = format!("{}{s}", std::mem::take(&mut tab.input));
            tab.enqueue(&all);
        }
        let history = &tab.session.history;
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) && !history.is_empty() {
            let pos = tab.hist_pos.map_or(history.len() - 1, |p| p.saturating_sub(1));
            tab.hist_pos = Some(pos);
            tab.input = history[pos].clone();
            moved = true;
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown))
            && let Some(p) = tab.hist_pos
        {
            tab.hist_pos = (p + 1 < history.len()).then_some(p + 1);
            tab.input = tab.hist_pos.map_or_else(String::new, |p| history[p].clone());
            moved = true;
        }
        complete = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Tab));
        if ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::Z)) && tab.session.mode.is_config() {
            tab.input.clear();
            tab.enqueue("end");
        }
    }
    let prompt = tab.session.prompt(cx.topo);
    let mut submit = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(&prompt).monospace().strong());
        if tab.waiting && ui.button(tr("Avbryt")).clicked() {
            tab.cancel();
            actions.push(TermAction::Cancel(tab.node));
        }
        if moved {
            move_cursor_to_end(ui.ctx(), id, &tab.input);
        }
        let resp = ui.add(
            egui::TextEdit::singleline(&mut tab.input)
                .id(id)
                .lock_focus(true)
                .font(TextStyle::Monospace)
                .desired_width(f32::INFINITY),
        );
        // Efter rutan, så att tecken från samma bild är med.
        if complete && let Some(full) = tab.session.complete(cx, &tab.input) {
            tab.input = full;
            move_cursor_to_end(ui.ctx(), id, &tab.input);
            ui.ctx().request_repaint();
        }
        // `?` ger hjälp direkt, utan att skrivas in.
        if resp.changed() && tab.input.ends_with('?') {
            tab.input.pop();
            let help = tab.session.help(cx, &tab.input);
            tab.print(&format!("{prompt} {}?", ios::masked(&tab.input)));
            tab.print(&help);
        }
        if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submit = true;
        }
        // Ett nytt fönsters första bild mäter bara upp det; fokus tar inte då.
        if tab.focus && !ui.is_sizing_pass() {
            resp.request_focus();
            tab.focus = false;
        }
    });
    if submit {
        let line = std::mem::take(&mut tab.input);
        tab.enqueue(&line);
        tab.hist_pos = None;
        tab.focus = true;
        ui.ctx().request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = "r1".into();
        (t, id)
    }

    fn edits(tab: &mut Tab, t: &mut Topology) -> Vec<Topology> {
        let mut befores = Vec::new();
        while let Some(e) = tab.step(t, None) {
            match e {
                Effect::Edited { before } => befores.push(*before),
                Effect::Read(_) => tab.waiting = false,
                _ => {}
            }
        }
        befores
    }

    #[test]
    fn inklistrat_block_far_radnummer_och_en_grupp_per_session() {
        let (mut t, id) = lab();
        let mut tab = Tab::new(id);
        tab.enqueue("en\nconf t\nhostname a\nbla\nhostname b\nend");
        let befores = edits(&mut tab, &mut t);
        assert_eq!(befores.len(), 2);
        assert_eq!(befores[0].node(id).unwrap().name, "r1");
        assert_eq!(t.node(id).unwrap().name, "b");
        let text = tab.lines.join("\n");
        assert!(
            text.contains("% Ogiltig inmatning") && text.contains("(rad 4)"),
            "{text}"
        );
        assert!(text.contains("a(config)# hostname b"), "{text}");
    }

    #[test]
    fn en_avlasning_haller_kvar_kon() {
        let (mut t, id) = lab();
        let mut tab = Tab::new(id);
        tab.enqueue("en\nshow ip route\nshow version");
        let built = t.clone();
        assert!(matches!(tab.step(&mut t, Some(&built)), Some(Effect::Read(_))));
        assert!(tab.step(&mut t, Some(&built)).is_none(), "väntar");
        tab.waiting = false;
        assert!(tab.step(&mut t, Some(&built)).is_none());
        assert!(tab.lines.iter().any(|l| l.contains("Nätlabb")));
    }
}
