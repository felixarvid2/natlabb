//! Tabeller som läses av från det byggda nätet: routing, MAC-adresser (switch) och ARP.
//!
//! Widgetarna kör ingenting själva. `ui` returnerar en `TableOutput` där
//! `refresh` betyder "läs av på nytt" (knappen Uppdatera, eller automatiskt
//! var tredje sekund om rutan är ikryssad). Appen kör kommandona
//! (`inspect::*_argv`) som root och matar tillbaka svaret med `set_data`.

use crate::i18n::{tr, trf, trl};
use eframe::egui::{self, Color32, CornerRadius, RichText};

use crate::inspect::{FdbEntry, FdbKind, NeighEntry, RouteEntry, RouteKind, fdb_moves};

/// Hur ofta automatisk uppdatering läser av (sekunder).
const AUTO_SECS: f64 = 3.0;

/// Det en tabell ber om efter en bildruta.
#[derive(Clone, Debug, PartialEq)]
pub struct TableOutput<T> {
    /// Appen ska läsa av tabellen på nytt och kalla `set_data`.
    pub refresh: bool,
    /// Raden användaren klickade på.
    pub selected: Option<T>,
}

impl<T> Default for TableOutput<T> {
    fn default() -> Self {
        TableOutput {
            refresh: false,
            selected: None,
        }
    }
}

/// Uppdateringsknapp och automatisk uppdatering.
#[derive(Clone, Debug)]
struct Refresher {
    auto: bool,
    /// Tid (egui-tid) då data senast kom, eller en begäran skickades.
    last: f64,
    /// Har data någon gång lästs av?
    loaded: bool,
    /// Nya data har kommit sedan förra bildrutan: starta om väntetiden.
    fresh: bool,
}

impl Default for Refresher {
    fn default() -> Self {
        Refresher {
            auto: true,
            last: 0.0,
            loaded: false,
            fresh: false,
        }
    }
}

impl Refresher {
    /// Ritar knapparna. Sant om en avläsning begärs.
    fn ui(&mut self, ui: &mut egui::Ui, built: bool) -> bool {
        let now = ui.input(|i| i.time);
        let mut want = false;
        if self.fresh {
            self.last = now;
            self.fresh = false;
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(built, egui::Button::new(tr("Uppdatera")))
                .clicked()
            {
                want = true;
            }
            ui.checkbox(&mut self.auto, tr("Uppdatera automatiskt"));
        });
        if built {
            if !self.loaded {
                want = true;
            } else if self.auto {
                if now - self.last >= AUTO_SECS {
                    want = true;
                }
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(500));
            }
        }
        if want {
            self.last = now;
            self.loaded = true;
        }
        want
    }

    /// Anropas när nya data kommit (nollställer väntetiden).
    fn data_arrived(&mut self) {
        self.loaded = true;
        self.fresh = true;
    }
}

/// En liten färgad etikett ("ansluten", "statisk" ...).
fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(7, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(Color32::WHITE));
        });
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    needle.is_empty() || hay.to_lowercase().contains(&needle.to_lowercase())
}

fn kind_text(k: RouteKind) -> &'static str {
    match k {
        RouteKind::Connected => "ansluten",
        RouteKind::Static => "statisk",
        RouteKind::Dynamic => "dynamisk",
        RouteKind::Other => "annan",
    }
}

fn kind_color(k: RouteKind) -> Color32 {
    match k {
        RouteKind::Connected => Color32::from_rgb(40, 140, 150),
        RouteKind::Static => Color32::from_rgb(170, 120, 30),
        RouteKind::Dynamic => Color32::from_rgb(120, 80, 190),
        RouteKind::Other => Color32::from_gray(100),
    }
}

fn route_matches(r: &RouteEntry, filter: &str) -> bool {
    let f = filter.trim();
    f.is_empty()
        || [&r.dst, &r.via, &r.dev, &r.proto, &r.src]
            .iter()
            .any(|s| contains_ci(s, f))
        || contains_ci(kind_text(r.kind), f)
        || contains_ci(tr(kind_text(r.kind)), f)
        || contains_ci(r.source(), f)
}

fn fdb_matches(e: &FdbEntry, vlan: &str, port: &str, mac: &str) -> bool {
    let v = vlan.trim();
    let vlan_ok = v.is_empty() || e.vlan.is_some_and(|x| x.to_string() == v);
    vlan_ok && contains_ci(&e.port, port.trim()) && contains_ci(&e.mac, mac.trim())
}

fn neigh_matches(n: &NeighEntry, filter: &str) -> bool {
    let f = filter.trim();
    [&n.ip, &n.mac, &n.dev, &n.state]
        .iter()
        .any(|s| contains_ci(s, f))
        || f.is_empty()
}

fn filter_box(ui: &mut egui::Ui, label: &str, text: &mut String, width: f32) {
    ui.label(label);
    ui.add(egui::TextEdit::singleline(text).desired_width(width));
}

fn hint(ui: &mut egui::Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).weak());
}

// ---------------------------------------------------------------- rutter

/// Routingtabell för en namnrymd.
#[derive(Clone, Default)]
pub struct RouteTable {
    filter: String,
    show_local: bool,
    routes: Vec<RouteEntry>,
    refresher: Refresher,
    selected: Option<usize>,
}

impl RouteTable {
    /// Nya avlästa rutter.
    pub fn set_data(&mut self, routes: Vec<RouteEntry>) {
        self.routes = routes;
        self.selected = None;
        self.refresher.data_arrived();
    }

    /// `built`: är nätet byggt? Utan det visas bara en förklaring.
    pub fn ui(&mut self, ui: &mut egui::Ui, built: bool) -> TableOutput<RouteEntry> {
        let mut out = TableOutput {
            refresh: self.refresher.ui(ui, built),
            ..TableOutput::default()
        };
        if !built {
            hint(ui, tr("Bygg nätet först så syns tabellen."));
            return out;
        }
        self.body(ui, &mut out);
        out
    }

    /// Visar rutter som ritningen ger (nätet är inte byggt): ingen avläsning, ingen uppdatering.
    pub fn ui_model(&mut self, ui: &mut egui::Ui) {
        self.body(ui, &mut TableOutput::default());
    }

    fn body(&mut self, ui: &mut egui::Ui, out: &mut TableOutput<RouteEntry>) {
        ui.horizontal(|ui| {
            filter_box(ui, tr("Filter:"), &mut self.filter, 160.0);
            ui.checkbox(&mut self.show_local, tr("Visa även lokala rutter"));
        });
        let rows: Vec<usize> = (0..self.routes.len())
            .filter(|&i| {
                let r = &self.routes[i];
                (self.show_local || r.table != "local") && route_matches(r, &self.filter)
            })
            .collect();
        if rows.is_empty() {
            hint(
                ui,
                if self.routes.is_empty() {
                    tr("Inga rutter. Har datorn en adress? Ge den en adress i inspektören.")
                } else {
                    tr("Inga rutter matchar filtret.")
                },
            );
            return;
        }
        // VRF-kolumnen visas bara när någon rutt ligger i en VRF.
        let vrfs = self
            .routes
            .iter()
            .any(|r| !r.table.is_empty() && r.table != "main");
        egui::ScrollArea::both()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("route_table")
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            tr("Destination"),
                            tr("Nästa hopp"),
                            tr("Gränssnitt"),
                            tr("Källa"),
                            tr("Metric"),
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        if vrfs {
                            ui.label(RichText::new(tr("VRF")).strong());
                        }
                        ui.end_row();
                        for i in rows {
                            let r = &self.routes[i];
                            if ui.selectable_label(self.selected == Some(i), &r.dst).clicked() {
                                self.selected = Some(i);
                                out.selected = Some(r.clone());
                            }
                            ui.label(if r.via.is_empty() { "\u{2013}" } else { &r.via });
                            ui.label(&r.dev);
                            chip(ui, &trl(r.source()), kind_color(r.kind));
                            ui.label(r.metric.map(|m| m.to_string()).unwrap_or_default());
                            if vrfs {
                                ui.label(if r.table == "main" { "\u{2013}" } else { &r.table });
                            }
                            ui.end_row();
                        }
                    });
            });
    }
}

// ---------------------------------------------------------- MAC-adresser

/// MAC-adresstabellen i en switch.
#[derive(Clone, Default)]
pub struct MacTable {
    vlan_filter: String,
    port_filter: String,
    mac_filter: String,
    entries: Vec<FdbEntry>,
    /// Adresser som bytte port vid senaste avläsningen: (mac, vlan, från, till).
    moved: Vec<(String, Option<u16>, String, String)>,
    /// Finns en tidigare avläsning att jämföra med?
    has_prev: bool,
    refresher: Refresher,
    selected: Option<usize>,
}

impl MacTable {
    /// Nya avlästa adresser. Jämförs med föregående avläsning för att hitta
    /// adresser som flyttat.
    pub fn set_data(&mut self, entries: Vec<FdbEntry>) {
        self.moved = if self.has_prev {
            fdb_moves(&self.entries, &entries)
        } else {
            Vec::new()
        };
        self.entries = entries;
        self.has_prev = true;
        self.selected = None;
        self.refresher.data_arrived();
    }

    fn move_of(&self, e: &FdbEntry) -> Option<&(String, Option<u16>, String, String)> {
        self.moved
            .iter()
            .find(|m| m.0.eq_ignore_ascii_case(&e.mac) && m.1 == e.vlan)
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, built: bool) -> TableOutput<FdbEntry> {
        let mut out = TableOutput {
            refresh: self.refresher.ui(ui, built),
            ..TableOutput::default()
        };
        if !built {
            hint(ui, tr("Bygg nätet först så syns tabellen."));
            return out;
        }
        ui.horizontal_wrapped(|ui| {
            filter_box(ui, tr("MAC:"), &mut self.mac_filter, 72.0);
            filter_box(ui, tr("VLAN:"), &mut self.vlan_filter, 34.0);
            filter_box(ui, tr("Port:"), &mut self.port_filter, 50.0);
        });
        if self.entries.is_empty() {
            hint(
                ui,
                tr(
                    "Tabellen är tom: switchen har inte sett någon trafik än. Pinga mellan två datorer så fylls den.",
                ),
            );
            return out;
        }
        if !self.moved.is_empty() {
            ui.colored_label(
                Color32::from_rgb(235, 190, 80),
                trf(format!(
                    "{} adress(er) har bytt port sedan förra avläsningen (markerade med gult).",
                    self.moved.len()
                )),
            );
        }
        let rows: Vec<usize> = (0..self.entries.len())
            .filter(|&i| {
                fdb_matches(
                    &self.entries[i],
                    &self.vlan_filter,
                    &self.port_filter,
                    &self.mac_filter,
                )
            })
            .collect();
        if rows.is_empty() {
            hint(ui, tr("Inga adresser matchar filtren."));
            return out;
        }
        let amber = Color32::from_rgb(235, 190, 80);
        egui::ScrollArea::both()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("mac_table")
                    .striped(true)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        for h in [tr("MAC"), tr("VLAN"), tr("Port"), tr("Typ"), tr("Ålder")] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for i in rows {
                            let e = &self.entries[i];
                            let mv = self.move_of(e).cloned();
                            let color = |t: String| {
                                if mv.is_some() {
                                    RichText::new(t).color(amber)
                                } else {
                                    RichText::new(t)
                                }
                            };
                            let mut r = ui.selectable_label(self.selected == Some(i), color(e.mac.clone()));
                            if let Some((_, _, from, to)) = &mv {
                                r = r.on_hover_text(trf(format!("flyttade från {from} till {to}")));
                            }
                            if r.clicked() {
                                self.selected = Some(i);
                                out.selected = Some(e.clone());
                            }
                            ui.label(color(
                                e.vlan.map(|v| v.to_string()).unwrap_or_else(|| "\u{2013}".into()),
                            ));
                            ui.label(color(e.port.clone()));
                            ui.label(match e.kind {
                                FdbKind::Dynamic => tr("inlärd"),
                                FdbKind::Static => tr("statisk"),
                                FdbKind::Local => tr("switchens egen"),
                            });
                            ui.label(e.age_secs.map(|a| a.to_string()).unwrap_or_default());
                            ui.end_row();
                        }
                    });
            });
        out
    }
}

// ------------------------------------------------------------------ ARP

/// ARP-tabellen (grannar) för en namnrymd.
#[derive(Clone, Default)]
pub struct NeighTable {
    filter: String,
    entries: Vec<NeighEntry>,
    refresher: Refresher,
    selected: Option<usize>,
}

impl NeighTable {
    pub fn set_data(&mut self, entries: Vec<NeighEntry>) {
        self.entries = entries;
        self.selected = None;
        self.refresher.data_arrived();
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, built: bool) -> TableOutput<NeighEntry> {
        let mut out = TableOutput {
            refresh: self.refresher.ui(ui, built),
            ..TableOutput::default()
        };
        if !built {
            hint(ui, tr("Bygg nätet först så syns tabellen."));
            return out;
        }
        ui.horizontal(|ui| filter_box(ui, tr("Filter:"), &mut self.filter, 160.0));
        if self.entries.is_empty() {
            hint(
                ui,
                tr(
                    "ARP-tabellen är tom: datorn har inte pratat med någon i nätet än. Pinga en granne så dyker den upp.",
                ),
            );
            return out;
        }
        let rows: Vec<usize> = (0..self.entries.len())
            .filter(|&i| neigh_matches(&self.entries[i], &self.filter))
            .collect();
        if rows.is_empty() {
            hint(ui, tr("Inga grannar matchar filtret."));
            return out;
        }
        egui::ScrollArea::both()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("neigh_table")
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for h in [tr("IP-adress"), tr("MAC"), tr("Gränssnitt"), tr("Läge")] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for i in rows {
                            let n = &self.entries[i];
                            if ui.selectable_label(self.selected == Some(i), &n.ip).clicked() {
                                self.selected = Some(i);
                                out.selected = Some(n.clone());
                            }
                            ui.label(&n.mac);
                            ui.label(&n.dev);
                            let c = match n.state.as_str() {
                                "REACHABLE" => Color32::from_rgb(40, 150, 90),
                                "FAILED" | "INCOMPLETE" => Color32::from_rgb(190, 70, 70),
                                _ => Color32::from_gray(100),
                            };
                            chip(ui, &n.state, c);
                            ui.end_row();
                        }
                    });
            });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(dst: &str, via: &str, dev: &str, kind: RouteKind) -> RouteEntry {
        RouteEntry {
            dst: dst.into(),
            via: via.into(),
            dev: dev.into(),
            proto: "static".into(),
            kind,
            src: String::new(),
            metric: None,
            table: "main".into(),
        }
    }

    fn fdb(mac: &str, vlan: Option<u16>, port: &str) -> FdbEntry {
        FdbEntry {
            mac: mac.into(),
            vlan,
            port: port.into(),
            kind: FdbKind::Dynamic,
            age_secs: Some(3),
        }
    }

    #[test]
    fn route_filter() {
        let r = route("10.0.2.0/24", "10.0.1.2", "eth0", RouteKind::Static);
        assert!(route_matches(&r, ""));
        assert!(route_matches(&r, "10.0.2"));
        assert!(route_matches(&r, "ETH0"));
        assert!(route_matches(&r, "statisk"));
        assert!(!route_matches(&r, "ansluten"));
    }

    #[test]
    fn fdb_filter() {
        let e = fdb("aa:bb:cc:00:00:01", Some(110), "v-pc1");
        assert!(fdb_matches(&e, "", "", ""));
        assert!(fdb_matches(&e, "110", "pc1", "AA:BB"));
        assert!(!fdb_matches(&e, "11", "", ""));
        assert!(!fdb_matches(&fdb("aa", None, "p"), "110", "", ""));
        assert!(!fdb_matches(&e, "", "pc2", ""));
    }

    #[test]
    fn neigh_filter() {
        let n = NeighEntry {
            ip: "10.0.0.2".into(),
            mac: "aa:bb".into(),
            dev: "eth0".into(),
            state: "STALE".into(),
        };
        assert!(neigh_matches(&n, ""));
        assert!(neigh_matches(&n, "stale"));
        assert!(!neigh_matches(&n, "reachable"));
    }

    #[test]
    fn auto_refresh_interval() {
        let ctx = egui::Context::default();
        let mut r = Refresher::default();
        let mut wants = Vec::new();
        for t in [0.0, 1.0, 3.5, 4.0, 7.0] {
            let input = egui::RawInput {
                time: Some(t),
                ..Default::default()
            };
            let mut o = ctx.run_ui(input, |ui| {
                r.auto = true;
                wants.push(r.ui(ui, true));
            });
            o.textures_delta.clear();
        }
        // Första gången läses det av direkt, sedan var tredje sekund.
        assert_eq!(wants, [true, false, true, false, true]);
        // Nätet inte byggt: aldrig.
        let mut r = Refresher::default();
        ctx.run_ui(egui::RawInput::default(), |ui| assert!(!r.ui(ui, false)))
            .textures_delta
            .clear();
    }
}
