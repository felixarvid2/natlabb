//! AWS i huvudfönstret: lägga till instanser, frågan innan porten öppnas,
//! AI-förfrågningar och hjälpfönstret. Jobben (Anslut, Koppla från, Starta,
//! Stoppa) och tunnelns hälsa är gemensamma med Azure (azure_feat.rs).

use crate::i18n::{tr, trf, trl};

use super::super::aws_win::{AwsAction, AwsWindow};
use super::azure_feat::JobKind;
use super::inspector::AwsUi;
use super::*;
use crate::aws::{self, Instance};
use crate::control::{Pending, Response};

#[derive(Default)]
pub(super) struct AwsState {
    pub win: AwsWindow,
    /// Noden som frågan om porten gäller.
    ask: Option<NodeId>,
    pub help: bool,
}

/// Namn för en AWS-nod: `aws-` + instansens namn, bara a-z, 0-9 och
/// bindestreck, högst 15 tecken.
pub(super) fn node_name(instance: &str) -> String {
    let clean: String = instance
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let clean = clean.trim_matches('-');
    let mut n = format!("aws-{clean}");
    n.truncate(15);
    n.trim_end_matches('-').to_string()
}

impl App {
    /// AWS-fönstret och det det ber om.
    pub(super) fn aws_window(&mut self, ctx: &egui::Context) {
        if let Some(AwsAction::AddToDrawing {
            instance,
            profile,
            region,
        }) = self.aw.win.show(ctx)
        {
            self.aws_add(&instance, &profile, &region);
        }
        self.aws_ask_window(ctx);
    }

    /// Lägger en instans i ritningen som en ny nod och markerar den.
    pub(super) fn aws_add(&mut self, i: &Instance, profile: &str, region: &str) {
        let (mut x, mut y) = (260.0f32, 220.0f32);
        if !self.topo.nodes.is_empty() {
            let n = self.topo.nodes.len() as f32;
            x = self.topo.nodes.iter().map(|n| n.pos[0]).fold(f32::MIN, f32::max) + 170.0;
            y = self.topo.nodes.iter().map(|n| n.pos[1]).sum::<f32>() / n;
        }
        let id = self.topo.add_node(NodeKind::Aws, [x, y]);
        let base = node_name(i.label());
        let mut name = base.clone();
        let mut k = 2;
        while self.topo.nodes.iter().any(|n| n.name == name && n.id != id) {
            let suffix = format!("-{k}");
            let mut b = base.clone();
            b.truncate(15 - suffix.len());
            name = format!("{}{suffix}", b.trim_end_matches('-'));
            k += 1;
        }
        if let Some(n) = self.topo.node_mut(id) {
            n.name = name.clone();
            n.aws.profile = profile.to_string();
            n.aws.region = region.to_string();
            n.aws.instance_id = i.id.clone();
            n.aws.name = i.name.clone();
            n.aws.public_ip = i.public_ip.clone();
        }
        self.canvas.selection = Selection::Node(id);
        self.last_edit = None;
        self.want_fit = true;
        self.event(trf(format!("Dra en kabel från {name} till en switch.")));
        self.toast(trf(format!(
            "La till {name}. Dra en kabel från {name} till en switch."
        )));
    }

    /// Anslut: kontrollerar, och frågar innan porten öppnas.
    pub(super) fn aws_connect(&mut self, id: NodeId) {
        if self.wg_missing() || self.topo.links_of(id).next().is_none() {
            // Samma besked som för Azure.
            self.az_connect(id);
            return;
        }
        self.aw.ask = Some(id);
    }

    fn aws_ask_window(&mut self, ctx: &egui::Context) {
        let Some(id) = self.aw.ask else { return };
        let Some(cfg) = self
            .topo
            .node(id)
            .filter(|n| n.kind == NodeKind::Aws)
            .map(|n| n.aws.clone())
        else {
            self.aw.ask = None;
            return;
        };
        let mut answer = None;
        egui::Window::new(tr("Öppna porten i AWS?"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(trl(&aws::port_question(&cfg)));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Öppna och anslut")).clicked() {
                        answer = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        answer = Some(false);
                    }
                });
            });
        if let Some(yes) = answer {
            self.aw.ask = None;
            if yes {
                self.az_job_start(id, JobKind::Connect, tr("Ansluter… det tar någon minut"));
            }
        }
    }

    pub(super) fn aws_start(&mut self, id: NodeId) {
        self.az_job_start(
            id,
            JobKind::Start,
            tr("Startar instansen i AWS… det tar någon minut"),
        );
    }

    pub(super) fn aws_stop(&mut self, id: NodeId) {
        self.az_job_start(id, JobKind::Stop, tr("Stoppar instansen i AWS…"));
    }

    /// En AI-förfrågan om en AWS-enhet. Frågan till användaren har redan
    /// ställts av assistenten. Svaret skickas när jobbet är klart.
    pub(super) fn aws_request(&mut self, device: &str, what: &str, p: Pending) {
        let reply = |p: Pending, m: String| {
            p.reply(Response {
                ok: false,
                message: m,
                data: serde_json::Value::Null,
            })
        };
        let node = self.topo.nodes.iter().find(|n| n.name == device);
        let Some(node) = node else {
            return reply(p, trf(format!("Enheten {device} finns inte.")));
        };
        if node.kind != NodeKind::Aws {
            return reply(p, trf(format!("{device} är ingen EC2-instans.")));
        }
        let (id, chosen) = (node.id, node.aws.chosen());
        if !chosen {
            return reply(
                p,
                trf(format!(
                    "{device} har ingen instans vald. Sätt aws_instance med natlabb_edit (set_device) först."
                )),
            );
        }
        if self.az.busy.contains_key(&id) {
            return reply(
                p,
                trf(format!(
                    "{device} håller redan på med något. Försök igen om en stund."
                )),
            );
        }
        if what == "connect" {
            if self.wg_missing() {
                return reply(
                    p,
                    tr("WireGuard saknas på datorn. Installera det i panelen och försök igen.").into(),
                );
            }
            if self.topo.links_of(id).next().is_none() {
                return reply(
                    p,
                    trf(format!("Dra en kabel från {device} till en switch först.")),
                );
            }
        }
        let (kind, label) = match what {
            "connect" => (JobKind::Connect, tr("Ansluter (AI)…")),
            "disconnect" => (JobKind::Disconnect, tr("Kopplar från (AI)…")),
            "start" => (JobKind::Start, tr("Startar instansen i AWS (AI)…")),
            _ => (JobKind::Stop, tr("Stoppar instansen i AWS (AI)…")),
        };
        if self.az_job_start(id, kind, label) {
            self.az.replies.push((id, p));
        } else {
            reply(p, tr("Kunde inte starta jobbet.").into());
        }
    }

    /// Frågar `aws` om inloggning och instanser bara när någon behöver det:
    /// fönstret är öppet eller en AWS-nod är markerad.
    pub(super) fn aws_tick(&mut self, ctx: &egui::Context) {
        let selected = matches!(self.canvas.selection, Selection::Node(n) if self.topo.node(n).is_some_and(|x| x.kind == NodeKind::Aws));
        if selected {
            self.aw.win.ensure();
        }
        self.aw.win.poll();
        if self.aw.win.loading() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    pub(super) fn aws_help_window(&mut self, ctx: &egui::Context) {
        if !self.aw.help {
            return;
        }
        let mut open = true;
        egui::Window::new(tr("Så kopplar du in AWS")).default_pos(egui::pos2(240.0, 100.0)).open(&mut open).default_width(500.0).show(ctx, |ui| {
            for (i, t) in [
                tr("Installera AWS CLI (aws), helst version 2."),
                tr("Logga in själv i en terminal: aws configure, eller aws configure sso en gång och sedan aws sso login. Nätlabb läser aldrig nycklarna."),
                tr("Öppna AWS i menyn Nät, välj profil och region, och tryck på Lägg till vid din Linux-instans."),
                tr("Dra en kabel från AWS-enheten till en switch och tryck på Föreslå för en adress i samma nät som resten av labben."),
                tr("Tryck på Anslut i panelen till höger och svara ja på frågan om porten. Därefter kan du pinga instansens adress från en dator."),
            ]
            .iter()
            .enumerate()
            {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).strong());
                    ui.label(*t);
                });
            }
            ui.add_space(6.0);
            ui.label(RichText::new(tr("Bra att veta")).strong());
            ui.label(tr("Instansen måste köra Linux, ha en publik IP-adress och en roll med AmazonSSMManagedInstanceCore."));
            ui.label(tr("Startade instanser kostar pengar hos AWS. Även avstängda kan kosta för diskar och fasta publika adresser."));
        });
        self.aw.help = open;
    }
}

pub(super) fn aws_ui(w: &AwsWindow) -> AwsUi<'_> {
    AwsUi {
        installed: w.installed(),
        logged_in: w.logged_in(),
        identity: w.identity(),
        profile: w.profile(),
        region: w.region(),
        instances: w.instances(),
        loading: w.loading(),
    }
}

#[cfg(test)]
mod tests {
    use super::node_name;

    #[test]
    fn nodnamn_fran_instansnamn() {
        assert_eq!(node_name("labb-ec2"), "aws-labb-ec2");
        assert_eq!(node_name("Web; $(reboot)"), "aws-web----rebo");
        assert_eq!(node_name("i-0abc1234def567890"), "aws-i-0abc1234d");
        assert!(node_name("x".repeat(400).as_str()).len() <= 15);
    }
}
