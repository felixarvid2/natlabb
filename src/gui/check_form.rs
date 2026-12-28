//! Fälten för ett mål (`uppdrag::Check`), delade mellan uppdragsredigeraren och Labbtester.

use eframe::egui;

use crate::i18n::{tr, trf};
use crate::model::{NodeKind, ServiceKind};
use crate::uppdrag::{self, Check, Proto, Protokoll};

pub(crate) const KINDS: [&str; 14] = [
    "Når",
    "Når inte",
    "Namn slås upp",
    "Har adress",
    "Accessport i VLAN",
    "Trunk för VLAN",
    "Har rutt",
    "Tjänst körs",
    "Antal enheter",
    "Inga fel i ritningen",
    "Går genom",
    "Routinggrannar",
    "DHCP-lån i intervall",
    "HTTPS med giltigt certifikat",
];

/// Fälten för ett nytt eller ändrat mål.
#[derive(Default)]
pub(crate) struct CheckForm {
    pub kind: usize,
    pub a: String,
    pub b: String,
    pub c: String,
    pub port: String,
    pub udp: bool,
    pub device: usize,
    pub service: usize,
    pub count: u32,
    /// Paketstorleken i ett ping-mål (MTU). Har inget eget fält men behålls vid ändring.
    pub byte: Option<u16>,
}

impl CheckForm {
    pub fn check(&self) -> Result<Check, String> {
        let a = self.a.trim().to_string();
        let b = self.b.trim().to_string();
        let c = self.c.trim().to_string();
        let number = |s: &str, what: &str| {
            s.parse::<u16>()
                .map_err(|_| trf(format!("{what} ska vara ett tal.")))
        };
        Ok(match self.kind {
            0 | 1 => Check::Nar {
                fran: a,
                till: b,
                port: match self.port.trim() {
                    "" => None,
                    p => Some(number(p, tr("Porten"))?),
                },
                proto: if self.udp { Proto::Udp } else { Proto::Tcp },
                byte: self.byte,
                ska: self.kind == 0,
            },
            2 => Check::Namn {
                fran: a,
                namn: b,
                ip: c,
            },
            3 => Check::Adress {
                enhet: a,
                granssnitt: b,
                nat: c,
            },
            4 => Check::Vlan {
                enhet: a,
                port: b,
                vlan: number(&c, tr("VLAN"))?,
            },
            5 => Check::Trunk {
                enhet: a,
                port: b,
                vlan: c
                    .split(',')
                    .map(|v| number(v.trim(), tr("VLAN")))
                    .collect::<Result<_, _>>()?,
            },
            6 => Check::Rutt {
                enhet: a,
                mal: b,
                via: c,
            },
            7 => Check::Tjanst {
                enhet: a,
                tjanst: ServiceKind::ALL[self.service.min(ServiceKind::ALL.len() - 1)],
            },
            8 => Check::Enhet {
                slag: NodeKind::ALL[self.device.min(NodeKind::ALL.len() - 1)],
                antal: self.count.max(1),
            },
            10 => Check::Vag {
                fran: a,
                till: b,
                genom: c,
            },
            11 => Check::Granne {
                enhet: a,
                protokoll: if self.udp { Protokoll::Bgp } else { Protokoll::Ospf },
                granne: b,
            },
            12 => {
                let (forsta, sista) = c
                    .split_once('-')
                    .ok_or_else(|| tr("Ange intervallet som första-sista adressen.").to_string())?;
                Check::Lan {
                    enhet: a,
                    granssnitt: b,
                    forsta: forsta.trim().into(),
                    sista: sista.trim().into(),
                }
            }
            13 => Check::Https { fran: a, namn: b },
            _ => Check::UtanFel,
        })
    }

    /// Ritar fälten. `names` är enheterna att välja bland.
    pub fn ui(&mut self, ui: &mut egui::Ui, names: &[String]) {
        let f = self;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("goal_kind")
                .width(160.0)
                .selected_text(tr(KINDS[f.kind.min(KINDS.len() - 1)]))
                .show_ui(ui, |ui| {
                    for (i, k) in KINDS.iter().enumerate() {
                        if ui.selectable_value(&mut f.kind, i, tr(k)).changed() {
                            f.b.clear();
                            f.c.clear();
                            f.byte = None;
                        }
                    }
                });
            if f.kind <= 7 || f.kind >= 10 {
                egui::ComboBox::from_id_salt("goal_a")
                    .width(120.0)
                    .selected_text(if f.a.is_empty() { tr("enhet") } else { &f.a })
                    .show_ui(ui, |ui| {
                        for n in names {
                            ui.selectable_value(&mut f.a, n.clone(), n);
                        }
                    });
            }
        });
        let labels: &[&str] = match f.kind {
            0 | 1 => &[tr("Till (enhet eller adress)")],
            2 => &[tr("Namn"), tr("Ska ge adressen")],
            3 => &[tr("Gränssnitt"), tr("Nät (10.0.0.0/24)")],
            4 => &[tr("Port"), tr("VLAN")],
            5 => &[tr("Port"), tr("VLAN (10,20)")],
            6 => &[tr("Till nätet"), tr("Via")],
            10 => &[tr("Till (enhet eller adress)"), tr("Genom (enhet)")],
            11 => &[tr("Grannen (enhet)")],
            12 => &[tr("Gränssnitt"), tr("Adresser (första-sista)")],
            13 => &[tr("Serverns namn eller adress")],
            _ => &[],
        };
        for (i, label) in labels.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(*label);
                let field = if i == 0 { &mut f.b } else { &mut f.c };
                ui.add(egui::TextEdit::singleline(field).desired_width(140.0));
            });
        }
        if f.kind <= 1 {
            ui.horizontal(|ui| {
                ui.label(tr("Port (tom = ping)"));
                ui.add(egui::TextEdit::singleline(&mut f.port).desired_width(60.0));
                ui.radio_value(&mut f.udp, false, tr("TCP"));
                ui.radio_value(&mut f.udp, true, tr("UDP"));
            });
        }
        if f.kind == 11 {
            ui.horizontal(|ui| {
                ui.radio_value(&mut f.udp, false, "OSPF");
                ui.radio_value(&mut f.udp, true, "BGP");
            });
        }
        if f.kind == 7 {
            egui::ComboBox::from_id_salt("goal_service")
                .width(160.0)
                .selected_text(tr(ServiceKind::ALL[f.service.min(14)].label()))
                .show_ui(ui, |ui| {
                    for (i, k) in ServiceKind::ALL.iter().enumerate() {
                        ui.selectable_value(&mut f.service, i, tr(k.label()));
                    }
                });
        }
        if f.kind == 8 {
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("goal_device")
                    .width(160.0)
                    .selected_text(tr(NodeKind::ALL[f.device.min(8)].label()))
                    .show_ui(ui, |ui| {
                        for (i, k) in NodeKind::ALL.iter().enumerate() {
                            ui.selectable_value(&mut f.device, i, tr(k.label()));
                        }
                    });
                ui.label(tr("Minst"));
                ui.add(egui::DragValue::new(&mut f.count).range(1..=uppdrag::MAX_NODES as u32));
            });
        }
    }

    /// Fälten ifyllda med målet, för att ändra det.
    pub fn from_check(c: &Check) -> CheckForm {
        let mut f = CheckForm::default();
        let s = |x: &String| x.clone();
        let kind = |k| NodeKind::ALL.iter().position(|x| *x == k).unwrap_or(0);
        match c {
            Check::Nar {
                fran,
                till,
                port,
                proto,
                byte,
                ska,
            } => {
                f.kind = usize::from(!*ska);
                f.a = s(fran);
                f.b = s(till);
                f.port = port.map(|p| p.to_string()).unwrap_or_default();
                f.udp = *proto == Proto::Udp;
                f.byte = *byte;
            }
            Check::Namn { fran, namn, ip } => (f.kind, f.a, f.b, f.c) = (2, s(fran), s(namn), s(ip)),
            Check::Adress {
                enhet,
                granssnitt,
                nat,
            } => (f.kind, f.a, f.b, f.c) = (3, s(enhet), s(granssnitt), s(nat)),
            Check::Vlan { enhet, port, vlan } => {
                (f.kind, f.a, f.b, f.c) = (4, s(enhet), s(port), vlan.to_string());
            }
            Check::Trunk { enhet, port, vlan } => {
                let v: Vec<String> = vlan.iter().map(u16::to_string).collect();
                (f.kind, f.a, f.b, f.c) = (5, s(enhet), s(port), v.join(","));
            }
            Check::Rutt { enhet, mal, via } => (f.kind, f.a, f.b, f.c) = (6, s(enhet), s(mal), s(via)),
            Check::Tjanst { enhet, tjanst } => {
                f.kind = 7;
                f.a = s(enhet);
                f.service = ServiceKind::ALL.iter().position(|x| x == tjanst).unwrap_or(0);
            }
            Check::Enhet { slag, antal } => (f.kind, f.device, f.count) = (8, kind(*slag), *antal),
            Check::UtanFel => f.kind = 9,
            Check::Vag { fran, till, genom } => {
                (f.kind, f.a, f.b, f.c) = (10, s(fran), s(till), s(genom));
            }
            Check::Granne {
                enhet,
                protokoll,
                granne,
            } => {
                (f.kind, f.a, f.b) = (11, s(enhet), s(granne));
                f.udp = *protokoll == Protokoll::Bgp;
            }
            Check::Lan {
                enhet,
                granssnitt,
                forsta,
                sista,
            } => {
                (f.kind, f.a, f.b, f.c) = (12, s(enhet), s(granssnitt), format!("{forsta}-{sista}"));
            }
            Check::Https { fran, namn } => (f.kind, f.a, f.b) = (13, s(fran), s(namn)),
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn andra_ett_mal_ger_tillbaka_samma_mal() {
        for tpl in crate::templates::all() {
            for c in crate::labbtest::suggest(&(tpl.build)()) {
                assert_eq!(CheckForm::from_check(&c).check().unwrap(), c, "{}", tpl.id);
            }
        }
        let c = Check::Trunk {
            enhet: "sw".into(),
            port: "p1".into(),
            vlan: vec![10, 20],
        };
        assert_eq!(CheckForm::from_check(&c).check().unwrap(), c);
    }
}
