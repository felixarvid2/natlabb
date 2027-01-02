//! Panelen för en AWS-nod: inloggning, instans, adress och Anslut, på samma
//! sätt som för en Azure-VM (gemensamma delar i inspector.rs).

use super::*;
use crate::aws;

pub(super) fn section(
    ui: &mut egui::Ui,
    n: &mut crate::model::Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    suggest: &mut bool,
) {
    let id = n.id;
    let (a, az) = (&info.aws, &info.az);
    let green = Color32::from_rgb(70, 190, 100);
    heading(ui, tr("AWS EC2"));
    let busy = az.busy.get(&id);

    // 1. Logga in.
    ui.label(RichText::new(tr("1. Logga in")).strong());
    if !a.installed {
        ui.colored_label(yellow(ui), tr("Kommandot aws (AWS CLI) saknas på datorn."));
    } else {
        match (a.logged_in, a.identity) {
            (Some(true), Some(who)) => {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(green, tr("Inloggad"));
                    ui.label(trf(format!("i konto {} ({})", who.account, a.region)));
                });
            }
            (None, _) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Kontrollerar inloggningen…"));
                });
            }
            _ => {
                ui.label(tr("Inte inloggad i AWS."));
            }
        }
    }
    if ui
        .button(tr("Öppna AWS…"))
        .on_hover_text(tr("Välj profil och region, se dina instanser"))
        .clicked()
    {
        actions.push(InspectorAction::AwsOpenWindow);
    }

    // 2. Välj instans.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("2. Välj instans")).strong());
    let cur = if n.aws.chosen() {
        let c = &n.aws;
        let name = if c.name.is_empty() {
            &c.instance_id
        } else {
            &c.name
        };
        aws::clean(name).chars().take(20).collect()
    } else {
        tr("Välj…").to_string()
    };
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt(("aws_vm", id))
            .width(145.0)
            .selected_text(cur)
            .show_ui(ui, |ui| {
                if a.instances.is_empty() {
                    ui.weak(if a.loading {
                        tr("Hämtar listan…")
                    } else {
                        tr("Inga instanser hittades.")
                    });
                }
                for i in a.instances {
                    let problem = i.problem();
                    let sel = n.aws.instance_id == i.id;
                    let label = match &problem {
                        Some(p) => format!("{}  ({})", i.label(), trl(p)),
                        None => format!("{}  ({})", i.label(), i.id),
                    };
                    let r = ui.add_enabled(problem.is_none() || sel, egui::Button::selectable(sel, label));
                    if r.clicked() && !sel {
                        n.aws.instance_id = i.id.clone();
                        n.aws.name = i.name.clone();
                        n.aws.public_ip = i.public_ip.clone();
                        n.aws.profile = a.profile.to_string();
                        n.aws.region = a.region.to_string();
                        n.aws.remote_pubkey.clear();
                    }
                }
            });
        if a.loading {
            ui.spinner();
        } else if ui.small_button(tr("Uppdatera")).clicked() {
            actions.push(InspectorAction::AwsRefresh);
        }
    });
    let found = a.instances.iter().find(|i| i.id == n.aws.instance_id);
    if n.aws.chosen() {
        ui.weak(aws::clean(&n.aws.instance_id));
        match found {
            Some(i) => {
                if let Some(p) = i.problem() {
                    ui.colored_label(yellow(ui), trl(&p));
                } else {
                    ui.weak(trf(format!("Publik adress {}", i.public_ip)));
                }
            }
            None => {
                ui.weak(tr("Finns inte i listan för vald profil och region."));
            }
        }
    } else {
        ui.weak(tr("Bara Linux-instanser med publik adress går att koppla in."));
    }

    // 3. Adress.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("3. Adress i instansen")).strong());
    ui.weak(tr(
        "Adressen på instansens nya nätkort (vx-natlabb), alltså labbnätet. Dess vanliga AWS-adress rörs inte.",
    ));
    cloud_address_fields(
        ui,
        id,
        "aws",
        &mut n.aws.addrs,
        &mut n.aws.routes,
        suggest,
        145.0,
        145.0,
    );
    if n.aws.routes.iter().any(|r| is_default_route(r)) {
        ui.colored_label(
            red(ui),
            tr("En standardrutt är inte tillåten: instansen skulle tappa kontakten med internet och AWS."),
        );
    }

    // 4. Anslut.
    ui.add_space(6.0);
    ui.label(RichText::new(tr("4. Anslut")).strong());
    let ready = n.aws.chosen() && a.logged_in == Some(true);
    wireguard_missing(ui, az.missing_wg, actions);
    if let Some(label) = busy {
        job_progress(ui, label, az.progress.get(&id));
    } else if n.aws.connected() {
        match az.tunnel.get(&id).copied().unwrap_or(Tunnel::Unknown) {
            _ if !info.applied => {
                ui.colored_label(yellow(ui), tr("Ansluten i AWS, men nätet är inte byggt."));
                if az.manual {
                    ui.weak(tr("Tryck på Bygg (F5) för att bygga tunneln."));
                }
            }
            t => tunnel_health(
                ui,
                t,
                tr(
                    "Kontrollera att instansen är igång, att UDP-porten är öppen i säkerhetsgruppen och att datorn når internet.",
                ),
            ),
        }
        if ui
            .button(tr("Koppla från"))
            .on_hover_text(tr("Tar bort tunneln, regeln i säkerhetsgruppen och länken här"))
            .clicked()
        {
            actions.push(InspectorAction::AwsDisconnect(id));
        }
    } else {
        let tip = if !n.aws.chosen() {
            tr("Välj en instans först")
        } else if a.logged_in != Some(true) {
            tr("Logga in först")
        } else {
            tr("Frågar om porten, förbereder instansen och bygger tunneln")
        };
        if ui
            .add_enabled(ready && !az.missing_wg, egui::Button::new(tr("Anslut")))
            .on_hover_text(tip)
            .clicked()
        {
            actions.push(InspectorAction::AwsConnect(id));
        }
        if !ready {
            ui.weak(tip);
        }
    }

    // Instansen i AWS.
    if n.aws.chosen() {
        ui.add_space(6.0);
        let running = found.map(aws::Instance::running);
        let can = busy.is_none() && a.logged_in == Some(true);
        ui.horizontal_wrapped(|ui| {
            if running != Some(true)
                && ui
                    .add_enabled(can, egui::Button::new(tr("Starta instans")))
                    .on_hover_text(tr("aws ec2 start-instances. Startade instanser kostar pengar"))
                    .clicked()
            {
                actions.push(InspectorAction::AwsStart(id));
            }
            if running != Some(false)
                && ui
                    .add_enabled(can, egui::Button::new(tr("Stoppa")))
                    .on_hover_text(tr("Stänger av instansen. Diskarna kostar fortfarande"))
                    .clicked()
            {
                actions.push(InspectorAction::AwsStop(id));
            }
        });
        if let Some(url) = aws::console_url(&n.aws)
            && ui.button(tr("AWS-konsolen")).clicked()
        {
            actions.push(InspectorAction::OpenUrl(url));
        }
        ui.weak(tr("Startade instanser kostar pengar."));
    }
}
