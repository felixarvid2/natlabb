//! NetBox i programmet: anropen går på en egen tråd, som vanlig användare.
//! Det som ska skrivas visas först; skrivningen görs bara om en ny torrkörning
//! säger samma sak.

use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::gui::netbox_win::{NetboxAction, NetboxWindow};
use crate::netbox::lamna::{self, Options, Plan};
use crate::netbox::read::{self, Choices, Fetched, Scope};
use crate::netbox::{Store, hamta};

#[derive(Default)]
pub(super) struct NetboxState {
    pub win: NetboxWindow,
    loaded: bool,
    rx: Option<Receiver<Result<Done, String>>>,
}

enum Done {
    Tested(String, Choices),
    Fetched(NetboxAction, Box<Fetched>),
    Planned(Options, Plan),
    Written(Options, Plan, usize),
    /// Något hade ändrats sedan torrkörningen: inget skrevs.
    Changed(Options, Plan),
}

impl App {
    pub(super) fn open_netbox(&mut self) {
        if self.acad.win.exam_active() {
            self.toast(tr("Avsluta eller avbryt provet först."));
            return;
        }
        self.netbox.win.open = true;
    }

    pub(super) fn netbox_window(&mut self, ctx: &egui::Context) {
        if self.netbox.win.open && !self.netbox.loaded {
            self.netbox.loaded = true;
            self.netbox.win.load(&Store::default().load());
        }
        if let Some(rx) = &self.netbox.rx
            && let Ok(answer) = rx.try_recv()
        {
            self.netbox.rx = None;
            self.netbox.win.busy = false;
            self.netbox_done(answer);
        }
        if self.netbox.win.busy {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(action) = self.netbox.win.show(ctx) {
            self.netbox_run(action);
        }
    }

    fn netbox_done(&mut self, answer: Result<Done, String>) {
        let w = &mut self.netbox.win;
        match answer {
            Err(e) => w.message = Some((false, e)),
            Ok(Done::Tested(version, choices)) => {
                w.choices = choices;
                w.token.clear();
                w.message = Some((true, format!("Anslutningen fungerar: NetBox {version}.")));
            }
            Ok(Done::Planned(o, plan)) => {
                w.message = Some((true, "Torrkörningen är klar. Inget är skrivet.".into()));
                w.plan = Some((o, plan));
            }
            Ok(Done::Written(o, plan, n)) => {
                w.message = Some((true, format!("Skrivet till NetBox: {n} ändringar.")));
                w.plan = Some((o, plan));
            }
            Ok(Done::Changed(o, plan)) => {
                w.message = Some((
                    false,
                    "Något har ändrats sedan torrkörningen. Inget skrevs: titta på den nya listan.".into(),
                ));
                w.plan = Some((o, plan));
            }
            Ok(Done::Fetched(NetboxAction::Draw, f)) => match hamta::drawing(&f) {
                Ok(i) => {
                    w.message = Some((true, format!("Hämtat: {}.", f.summary())));
                    self.queue_netbox(i);
                }
                Err(e) => w.message = Some((false, format!("{e:#}"))),
            },
            Ok(Done::Fetched(_, f)) => {
                let (changes, notes) = hamta::changes(&self.topo, &f);
                w.message = Some((
                    true,
                    if changes.is_empty() {
                        "Inga adresser skiljer sig på enheter med samma namn.".into()
                    } else {
                        format!("{} adresser skiljer sig. Inget är ändrat än.", changes.len())
                    },
                ));
                w.changes = changes.into_iter().map(|c| (true, c)).collect();
                w.notes = notes;
            }
        }
    }

    fn netbox_run(&mut self, action: NetboxAction) {
        let store = Store::default();
        let w = &mut self.netbox.win;
        match action {
            NetboxAction::Forget => {
                let done = crate::netbox::Base::parse(&w.url).and_then(|b| store.remove_token(&b));
                w.token.clear();
                w.message = Some(match done {
                    Ok(()) => (true, "Den sparade token är borttagen.".into()),
                    Err(e) => (false, e),
                });
            }
            NetboxAction::ApplyChanges => {
                let chosen: Vec<_> = w.changes.iter().filter(|c| c.0).map(|c| c.1.clone()).collect();
                let n = hamta::apply(&mut self.topo, &chosen);
                w.changes.clear();
                w.message = Some((true, format!("Ändrade {n} adresser i ritningen.")));
            }
            _ => self.netbox_call(action, store),
        }
    }

    fn netbox_call(&mut self, action: NetboxAction, store: Store) {
        let topo = self.topo.clone();
        let w = &mut self.netbox.win;
        let (url, token, allow_http, save) = (w.url.clone(), w.token.clone(), w.allow_http, w.save_token);
        let options = w.options();
        let approved = w.plan.as_ref().map(|p| p.1.clone());
        let scope = if w.prefix.trim().is_empty() {
            Scope::new(Some(&w.site), None)
        } else {
            Scope::new(None, Some(&w.prefix))
        };
        w.changes.clear();
        w.notes.clear();
        w.message = None;
        w.busy = true;
        let (tx, rx) = channel();
        self.netbox.rx = Some(rx);
        std::thread::spawn(move || {
            let run = || -> Result<Done, String> {
                let client = store.connect(&url, Some(&token), allow_http)?;
                Ok(match action {
                    NetboxAction::Test => {
                        store.save(&crate::netbox::Settings {
                            url: client.base().canonical(),
                            allow_http,
                        })?;
                        if save && !token.trim().is_empty() {
                            store.save_token(client.base(), &token)?;
                        }
                        Done::Tested(client.version().to_string(), read::choices(&client)?)
                    }
                    NetboxAction::Draw | NetboxAction::Compare => {
                        Done::Fetched(action, Box::new(read::fetch(&client, &scope?)?))
                    }
                    NetboxAction::DryRun => {
                        let plan = lamna::plan(&client, &topo, &options)?;
                        Done::Planned(options, plan)
                    }
                    NetboxAction::Write => {
                        let now = lamna::plan(&client, &topo, &options)?;
                        if approved.is_none_or(|a| a != now) {
                            Done::Changed(options, now)
                        } else {
                            let done = lamna::execute(&client, &now)?;
                            let after = lamna::plan(&client, &topo, &options)?;
                            Done::Written(options, after, done.len())
                        }
                    }
                    NetboxAction::Forget | NetboxAction::ApplyChanges => {
                        return Err("Det går inte att göra här.".into());
                    }
                })
            };
            let _ = tx.send(run());
        });
    }
}
