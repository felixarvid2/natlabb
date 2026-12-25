//! Den interaktiva guiden: steg för steg från tom ritning till en lyckad
//! ping, ungefär som labb 01A. Varje steg känner själv av när det är klart.

use crate::i18n::{tr, trf};
use eframe::egui;

use crate::model::{NodeId, NodeKind, Topology};

/// Del av fönstret som guiden vill peka ut. Appen ritar en pulserande ram
/// runt den (`Tutorial::highlight`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Highlight {
    None,
    /// Knappen för en enhetstyp i paletten till vänster.
    Palette(NodeKind),
    /// Verktyget Kabel.
    CableTool,
    /// Panelen till höger (egenskaper).
    Inspector,
    /// Ritytan.
    Canvas,
    /// Bygg-knappen / lägesväljaren.
    BuildButton,
    /// Konsolfliken längst ner.
    ConsoleTab,
}

/// Det appen berättar för guiden varje bildruta.
#[derive(Clone, Debug, Default)]
pub struct TutorialInput {
    /// Har topologin byggts (`applied` är satt och i takt med ritningen)?
    pub built: bool,
    /// Har en konsol öppnats sedan guiden startade?
    pub console_opened: bool,
    /// Har en ping fått svar (en rad med "bytes from" i en konsol) sedan guiden startade?
    pub ping_ok: bool,
}

/// Vad användaren gjorde i guidens ruta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TutorialAction {
    None,
    /// Avsluta guiden.
    Close,
    /// Gör det här steget åt mig (appen utför det, t.ex. lägger ut en dator).
    DoStep,
}

/// Antal steg före slutsidan.
const STEPS: usize = 8;
const ADDR_A: &str = "192.168.1.10/24";
const ADDR_B: &str = "192.168.1.11/24";

pub struct Tutorial {
    /// 0-baserat steg; `STEPS` är slutsidan "Klart!".
    step: usize,
    /// Adressen (utan prefix) som pingen ska gå till.
    ping_target: String,
}

/// IPv4-nätet för en adress som `192.168.1.10/24`: (nätadress, prefix).
fn network(addr: &str) -> Option<(u32, u32)> {
    let (ip, len) = addr.trim().split_once('/')?;
    let len: u32 = len.parse().ok().filter(|l| *l <= 32)?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Some((u32::from(ip) & mask, len))
}

fn pcs(topo: &Topology) -> Vec<NodeId> {
    topo.nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Pc)
        .map(|n| n.id)
        .collect()
}

fn first_switch(topo: &Topology) -> Option<NodeId> {
    topo.nodes.iter().find(|n| n.kind.is_switch()).map(|n| n.id)
}

/// Datorer som är kopplade till `sw`, i ritningens ordning.
fn pcs_on(topo: &Topology, sw: NodeId) -> Vec<NodeId> {
    pcs(topo)
        .into_iter()
        .filter(|&p| {
            topo.links
                .iter()
                .any(|l| (l.a.node == p && l.b.node == sw) || (l.b.node == p && l.a.node == sw))
        })
        .collect()
}

/// Första switchen som har minst två datorer, och två av dem.
fn wired_pair(topo: &Topology) -> Option<(NodeId, NodeId, NodeId)> {
    topo.nodes.iter().filter(|n| n.kind.is_switch()).find_map(|s| {
        let p = pcs_on(topo, s.id);
        (p.len() >= 2).then(|| (s.id, p[0], p[1]))
    })
}

fn addrs_of(topo: &Topology, node: NodeId) -> Vec<String> {
    topo.links_of(node)
        .filter_map(|l| l.ends_for(node))
        .flat_map(|(e, _)| e.iface.addrs.iter().cloned())
        .collect()
}

/// Två olika datorer med adresser i samma nät. Returnerar den andras adress.
fn addressed_pair(topo: &Topology) -> Option<String> {
    let ids = pcs(topo);
    for (i, &a) in ids.iter().enumerate() {
        for &b in &ids[i + 1..] {
            for aa in addrs_of(topo, a) {
                for bb in addrs_of(topo, b) {
                    if network(&aa).is_some() && network(&aa) == network(&bb) {
                        return bb.split('/').next().map(str::to_string);
                    }
                }
            }
        }
    }
    None
}

/// Är steg `i` (0-baserat) klart?
fn step_done(i: usize, topo: &Topology, input: &TutorialInput) -> bool {
    match i {
        0 => !pcs(topo).is_empty(),
        1 => pcs(topo).len() >= 2,
        2 => first_switch(topo).is_some(),
        3 => wired_pair(topo).is_some(),
        4 => addressed_pair(topo).is_some(),
        5 => input.built,
        6 => input.console_opened,
        7 => input.ping_ok,
        _ => false,
    }
}

struct StepText {
    title: &'static str,
    body: String,
    why: &'static str,
    highlight: Highlight,
}

impl Tutorial {
    pub fn new() -> Self {
        Tutorial {
            step: 0,
            ping_target: "192.168.1.11".into(),
        }
    }

    /// Uppdaterar vilket steg som är aktuellt utifrån ritningen och `input`.
    /// Steget är det första som inte är klart; slutsidan stannar kvar.
    pub fn update(&mut self, topo: &Topology, input: &TutorialInput) {
        if let Some(t) = addressed_pair(topo) {
            self.ping_target = t;
        }
        if self.finished() {
            return;
        }
        self.step = (0..STEPS).find(|&i| !step_done(i, topo, input)).unwrap_or(STEPS);
    }

    fn text(&self) -> StepText {
        let t = |title, body: &str, why, highlight| StepText {
            title,
            body: body.to_string(),
            why,
            highlight,
        };
        match self.step {
            0 => t(
                tr("Lägg ut en dator"),
                tr("Klicka på Dator i listan till vänster och sedan på ritytan."),
                tr(
                    "Varje dator i Nätlabb är en egen liten värld med egna nätkort (en namnrymd i Linux). Den ser inte de andra förrän du kopplar ihop dem.",
                ),
                Highlight::Palette(NodeKind::Pc),
            ),
            1 => t(
                tr("Lägg ut en dator till"),
                tr(
                    "Du behöver två datorer som kan prata med varandra. Klicka på Dator igen och sedan på ritytan.",
                ),
                tr("Håll ned Skift när du klickar så kan du lägga ut flera i rad."),
                Highlight::Palette(NodeKind::Pc),
            ),
            2 => t(
                tr("Lägg ut en switch"),
                tr(
                    "En switch är en förgreningsdosa: den kopplar ihop flera datorer så att de hamnar i samma nät. Välj Switch (brygga) och klicka på ritytan.",
                ),
                tr(
                    "I Linux är en switch en brygga (bridge), en mjukvaruswitch som skickar vidare ramar mellan sina portar.",
                ),
                Highlight::Palette(NodeKind::Switch),
            ),
            3 => t(
                tr("Dra kablar"),
                tr(
                    "Välj Kabel, klicka på en dator och sedan på switchen. Gör likadant med den andra datorn.",
                ),
                tr("Varje kabel blir ett par nätkort som sitter ihop (ett veth-par), ett i vardera änden."),
                Highlight::CableTool,
            ),
            4 => t(
                tr("Ge datorerna adresser"),
                tr(
                    "Klicka på en dator och skriv till exempel 192.168.1.10/24 under Gränssnitt. Ge den andra 192.168.1.11/24. Eller välj Nät, Ge adresser automatiskt.",
                ),
                tr(
                    "En adress är datorns nummer i nätet. Siffran efter snedstrecket (/24) säger hur stort nätet är: här delar allt som börjar på 192.168.1 nät.",
                ),
                Highlight::Inspector,
            ),
            5 => t(
                tr("Bygg nätet"),
                tr(
                    "Står det Bygg direkt är nätet redan byggt medan du ritar. Annars trycker du på Bygg med knappen i verktygsraden. Då skapas allt på riktigt i Linux.",
                ),
                tr(
                    "Det som byggs försvinner igen när du trycker på Töm eller Riv, och datorns vanliga nät rörs inte.",
                ),
                Highlight::BuildButton,
            ),
            6 => t(
                tr("Öppna en konsol"),
                tr(
                    "Dubbelklicka på en dator i ritningen. Då öppnas en kommandorad längst ner som körs inne i just den datorn.",
                ),
                tr(
                    "Konsolen startar ett skal i datorns namnrymd, så kommandon som ip addr visar bara dess nätkort.",
                ),
                Highlight::Canvas,
            ),
            7 => {
                let body = trf(format!(
                    "Skriv i konsolen och tryck Enter: ping -c 3 {}. Får du svar med bytes from fungerar nätet.",
                    self.ping_target
                ));
                t(
                    tr("Pinga"),
                    &body,
                    tr(
                        "Ping skickar ett litet frågepaket och väntar på svar. Kommer svaret har paketen gått hela vägen via switchen och tillbaka.",
                    ),
                    Highlight::ConsoleTab,
                )
            }
            _ => t(
                tr("Klart!"),
                tr(
                    "Du har byggt och testat ett riktigt nät. Prova nästa: fånga trafik genom att högerklicka på en kabel, öppna labb 01B för att se VLAN, eller lägg ut en Virtuell maskin och välj en avbild.",
                ),
                tr("Allt går att ändra när som helst. Rita om, bygg igen och se vad som händer."),
                Highlight::None,
            ),
        }
    }

    /// Ritar guidens ruta (nere till höger över ritytan) med stegets text,
    /// "Steg 3 av 8", knapparna "Gör det åt mig" och "Avsluta guiden".
    pub fn show(&mut self, ctx: &egui::Context, area: egui::Rect) -> TutorialAction {
        let mut action = TutorialAction::None;
        let txt = self.text();
        let last = self.step >= STEPS;
        egui::Area::new(egui::Id::unique("natlabb_tutorial"))
            .order(egui::Order::Foreground)
            .pivot(egui::Align2::RIGHT_BOTTOM)
            .fixed_pos(area.max - egui::vec2(16.0, 16.0))
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width(340.0);
                    if last {
                        ui.small(tr("Guiden är klar"));
                    } else {
                        ui.small(trf(format!("Steg {} av {STEPS}", self.step + 1)));
                        ui.add(egui::ProgressBar::new(self.step as f32 / STEPS as f32).desired_height(6.0));
                    }
                    ui.add_space(4.0);
                    ui.heading(txt.title);
                    ui.label(&txt.body);
                    egui::CollapsingHeader::new(tr("Varför?"))
                        .id_salt(self.step)
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(txt.why).weak());
                        });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if last {
                            if ui.button(tr("Stäng")).clicked() {
                                action = TutorialAction::Close;
                            }
                        } else {
                            if self.step < 5 && ui.button(tr("Gör det åt mig")).clicked() {
                                action = TutorialAction::DoStep;
                            }
                            // Till höger, så att den aldrig hamnar där "Gör det åt mig"
                            // nyss satt (annars stänger ett dubbelklick guiden).
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(tr("Avsluta guiden")).clicked() {
                                    action = TutorialAction::Close;
                                }
                            });
                        }
                    });
                });
            });
        action
    }

    pub fn highlight(&self) -> Highlight {
        self.text().highlight
    }

    /// Genomför det aktuella steget åt användaren (för "Gör det åt mig").
    /// Returnerar en beskrivning, eller `None` om steget kräver något
    /// användaren måste göra själv (t.ex. att köra ping i konsolen).
    pub fn do_step(&mut self, topo: &mut Topology) -> Option<String> {
        match self.step {
            0 | 1 => {
                let pos = match topo
                    .nodes
                    .iter()
                    .map(|n| n.pos)
                    .reduce(|a, b| [a[0].max(b[0]), (a[1] + b[1]) / 2.0])
                {
                    Some(p) => [p[0] + 200.0, p[1]],
                    None => [220.0, 320.0],
                };
                let id = topo.add_node(NodeKind::Pc, pos);
                let name = topo.node(id)?.name.clone();
                Some(trf(format!("Lade ut datorn {name}.")))
            }
            2 => {
                let ids = pcs(topo);
                let pos = if ids.is_empty() {
                    [320.0, 160.0]
                } else {
                    let ps: Vec<[f32; 2]> = ids.iter().filter_map(|i| topo.node(*i)).map(|n| n.pos).collect();
                    let x = ps.iter().map(|p| p[0]).sum::<f32>() / ps.len() as f32;
                    let y = ps.iter().map(|p| p[1]).fold(f32::MAX, f32::min);
                    [x, y - 170.0]
                };
                let id = topo.add_node(NodeKind::Switch, pos);
                let name = topo.node(id)?.name.clone();
                Some(trf(format!("Lade ut switchen {name}.")))
            }
            3 => {
                let sw = first_switch(topo)?;
                let mut linked = pcs_on(topo, sw).len();
                let mut made = Vec::new();
                for pc in pcs(topo) {
                    if linked >= 2 {
                        break;
                    }
                    if !pcs_on(topo, sw).contains(&pc) {
                        topo.add_link(pc, sw);
                        made.push(topo.node(pc)?.name.clone());
                        linked += 1;
                    }
                }
                let sw_name = topo.node(sw)?.name.clone();
                Some(trf(format!("Kopplade {} till {sw_name}.", made.join(" och "))))
            }
            4 => {
                let (sw, a, b) = wired_pair(topo)?;
                for (pc, addr) in [(a, ADDR_A), (b, ADDR_B)] {
                    let l = topo
                        .links
                        .iter_mut()
                        .find(|l| (l.a.node == pc && l.b.node == sw) || (l.b.node == pc && l.a.node == sw))?;
                    let ep = if l.a.node == pc { &mut l.a } else { &mut l.b };
                    ep.iface.addrs = vec![addr.to_string()];
                }
                let (na, nb) = (topo.node(a)?.name.clone(), topo.node(b)?.name.clone());
                Some(trf(format!(
                    "Gav {na} adressen {ADDR_A} och {nb} adressen {ADDR_B}."
                )))
            }
            _ => None,
        }
    }

    pub fn finished(&self) -> bool {
        self.step >= STEPS
    }
}

impl Default for Tutorial {
    fn default() -> Self {
        Tutorial::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_step(t: &mut Tutorial, topo: &mut Topology, input: &TutorialInput) -> Option<String> {
        t.update(topo, input);
        let r = t.do_step(topo);
        t.update(topo, input);
        r
    }

    #[test]
    fn steps_advance_with_do_step() {
        let mut t = Tutorial::new();
        let mut topo = Topology::default();
        let input = TutorialInput::default();
        t.update(&topo, &input);
        assert_eq!(t.highlight(), Highlight::Palette(NodeKind::Pc));
        for expected in [1, 2, 3, 4, 5] {
            assert!(run_step(&mut t, &mut topo, &input).is_some());
            assert_eq!(t.step, expected);
        }
        assert_eq!(t.highlight(), Highlight::BuildButton);
        assert_eq!(t.ping_target, "192.168.1.11");
        assert!(run_step(&mut t, &mut topo, &input).is_none());
        assert!(!t.finished());

        let input = TutorialInput {
            built: true,
            console_opened: true,
            ping_ok: false,
        };
        t.update(&topo, &input);
        assert_eq!(t.step, 7);
        let input = TutorialInput {
            ping_ok: true,
            ..input
        };
        t.update(&topo, &input);
        assert!(t.finished());
        // Slutsidan ligger kvar även om ritningen ändras.
        t.update(&Topology::default(), &TutorialInput::default());
        assert!(t.finished());
    }

    #[test]
    fn detects_user_made_progress_and_regress() {
        let mut t = Tutorial::new();
        let mut topo = Topology::default();
        let a = topo.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = topo.add_node(NodeKind::Pc, [100.0, 0.0]);
        let sw = topo.add_node(NodeKind::OvsSwitch, [50.0, -100.0]);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 3);
        topo.add_link(a, sw);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 3);
        topo.add_link(b, sw);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 4);
        topo.remove_node(b);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 1);
    }

    #[test]
    fn addresses_in_different_subnets_do_not_count() {
        let mut t = Tutorial::new();
        let mut topo = Topology::default();
        for _ in 0..2 {
            t.update(&topo, &TutorialInput::default());
            t.do_step(&mut topo);
        }
        t.update(&topo, &TutorialInput::default());
        t.do_step(&mut topo);
        t.update(&topo, &TutorialInput::default());
        t.do_step(&mut topo);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 4);
        let (_, a, _) = wired_pair(&topo).unwrap();
        topo.links.iter_mut().for_each(|l| {
            if l.a.node == a {
                l.a.iface.addrs = vec!["10.0.0.1/24".into()];
            }
        });
        topo.links.iter_mut().for_each(|l| {
            if l.a.node != a
                && topo
                    .nodes
                    .iter()
                    .any(|n| n.id == l.a.node && n.kind == NodeKind::Pc)
            {
                l.a.iface.addrs = vec!["10.0.1.1/24".into()];
            }
        });
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 4);
        t.do_step(&mut topo);
        t.update(&topo, &TutorialInput::default());
        assert_eq!(t.step, 5);
    }

    #[test]
    fn network_parsing() {
        assert_eq!(network("192.168.1.10/24"), network("192.168.1.99/24"));
        assert_ne!(network("192.168.1.10/24"), network("192.168.2.10/24"));
        assert_eq!(network("nonsens"), None);
    }
}
