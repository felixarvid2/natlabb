//! `natlabb ssh-server FIL`: SSH-servern utan fönster. Körs den med sudo
//! släpper den sina rättigheter innan något läses från nätet; bara hjälparen
//! som bygger ändringar är kvar som root.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail};

use super::approve::Approvals;
use super::server::{self, Ask, Broker, Config, Server};
use crate::backend::{ApplyMode, NetworkBackend};
use crate::exec::{Backend, Executor};
use crate::i18n::{tr, trf, trl};
use crate::model::Topology;
use crate::plan::PlanOptions;
use crate::validate;

fn env_id(name: &str) -> Option<u32> {
    std::env::var(name).ok()?.parse().ok().filter(|v| *v != 0)
}

/// Byt från root till användaren `uid` för gott.
fn drop_to(uid: u32, gid: u32) -> anyhow::Result<()> {
    // SAFETY: anropen får bara giltiga argument; hemkatalogen kopieras innan
    // något annat anropar getpwuid.
    let home = unsafe {
        let p = libc::getpwuid(uid);
        (!p.is_null() && !(*p).pw_dir.is_null()).then(|| {
            std::ffi::CStr::from_ptr((*p).pw_dir)
                .to_string_lossy()
                .into_owned()
        })
    };
    // SAFETY: som ovan.
    let ok = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setresgid(gid, gid, gid) == 0
            && libc::setresuid(uid, uid, uid) == 0
            && libc::geteuid() != 0
    };
    if !ok {
        bail!("kunde inte släppa root-rättigheterna");
    }
    if let Some(home) = home {
        // SAFETY: inga andra trådar läser miljön än (hjälparens läsartrådar
        // rör den inte).
        unsafe { std::env::set_var("HOME", home) };
    }
    Ok(())
}

struct Run<'a> {
    file: &'a Path,
    topo: Topology,
    built: Option<Topology>,
    exec: Executor,
    opts: PlanOptions,
    lab: String,
}

impl Run<'_> {
    fn netns_up(&self) -> bool {
        let o = self.exec.run_blocking(
            ["ip", "netns", "list"].map(String::from).to_vec(),
            Duration::from_secs(10),
        );
        self.topo
            .nodes
            .iter()
            .filter(|n| super::active(n))
            .filter_map(|n| self.topo.node(super::relay_node(&self.topo, n.id)?)?.netns())
            .any(|ns| o.stdout.lines().any(|l| l.split_whitespace().next() == Some(ns)))
    }

    fn apply(
        &mut self,
        device: crate::model::NodeId,
        edits: &[crate::control::Edit],
        note: &str,
    ) -> Result<String, String> {
        let (new, mut out) = crate::ios::apply(&self.topo, edits, note)?;
        if new == self.topo {
            return Ok(out);
        }
        super::scope::check(&self.topo, &new, device).map_err(|e| format!("% {e}"))?;
        if let Some(why) =
            super::scope::needs_approval(&self.topo, &new, self.built.as_ref(), device, &self.opts)
        {
            return Err(trl(&format!(
                "% {why} Ändringen kräver godkännande i Nätlabbs fönster."
            ))
            .into_owned());
        }
        if super::scope::new_errors(&self.topo, &new) {
            return Err(trl("% Ändringen ger fel i ritningen och gjordes inte.").into_owned());
        }
        if let Some(old) = &self.built {
            let mut backend = self
                .exec
                .linux_backend(Some(crate::journal::Journal::open(&self.lab)));
            let owners = backend.owners(&new);
            let p = crate::preview::preview(Some(old), &new, &self.opts, None, Some(&owners));
            let r = backend.apply(&p.plan, ApplyMode::StopAndRollback);
            if !r.ok {
                eprint!("{}", trl(&r.report()));
                return Err(trl("% Bygget misslyckades; ändringen togs tillbaka.").into_owned());
            }
            self.built = Some(new.clone());
        }
        self.topo = new;
        if !out.is_empty() {
            out.push('\n');
        }
        Ok(out.trim_end().to_string())
    }

    fn config(&self, uid: u32) -> Config {
        Config {
            lab: self.lab.clone(),
            uid,
            devices: server::devices(&self.topo, |_| true),
        }
    }
}

fn announce(t: &Topology, served: &server::Served) {
    for (what, ports, inside) in [
        ("SSH", &served.ports, 22),
        ("RESTCONF", &served.rest_ports, super::RESTCONF_PORT),
        ("gNMI", &served.gnmi_ports, super::GNMI_PORT),
    ] {
        for (id, port) in ports {
            let Some(n) = t.node(*id) else { continue };
            // SSH-porten bär också NETCONF (subsystemet `netconf`).
            let inside = match inside {
                22 if !n.ssh.enabled => super::NETCONF_PORT,
                other => other,
            };
            let mut at = vec![format!("127.0.0.1:{port}")];
            at.extend(super::addresses(t, *id).iter().map(|a| format!("{a}:{inside}")));
            println!("{what}: {} {}", n.name, at.join(", "));
        }
    }
    for e in &served.errors {
        eprintln!("{e}");
    }
}

pub fn run(file: &Path) -> anyhow::Result<()> {
    let topo = Topology::load(file)?;
    if validate::has_errors(&validate::validate(&topo)) {
        bail!("topologin har fel; kör natlabb validate");
    }
    // SAFETY: geteuid har inga förutsättningar.
    let root = unsafe { libc::geteuid() } == 0;
    // Reläet körs som användaren bakom sudo, och servern likaså.
    let (exec, uid) = if root {
        let Some(uid) = env_id("SUDO_UID") else {
            bail!("kör ssh-server som vanlig användare eller med sudo, inte som root");
        };
        let exec = Executor::start(Backend::Direct)?;
        drop_to(uid, env_id("SUDO_GID").unwrap_or(uid))?;
        (exec, uid)
    } else {
        // SAFETY: getuid har inga förutsättningar.
        (Executor::start(Backend::detect())?, unsafe { libc::getuid() })
    };
    let lab = crate::journal::lab_key(file);
    let stem = file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut run = Run {
        file,
        opts: PlanOptions::detect(Some(uid)).with_lab(&stem).with_data_lab(&lab),
        topo,
        built: None,
        exec,
        lab,
    };
    if server::devices(&run.topo, |_| true).is_empty() {
        bail!(
            "ingen enhet har SSH, NETCONF, RESTCONF eller gNMI på med en användare (username ... och \
             transport input ssh, netconf-yang, restconf eller gnxi)"
        );
    }
    let state = super::keys::state_dir().context("hittar ingen tillståndskatalog")?;
    // Att starta servern är att godkänna filens inställningar.
    Approvals::load(Some(state.join("godkanda.json"))).all(&run.lab, &run.topo);
    run.built = run.netns_up().then(|| run.topo.clone());
    let (broker, asks) = Broker::new(Box::new(|| {}));
    let audit = super::audit::Log::open(Some(super::audit::file(&state, &run.lab)));
    broker.set_audit(std::sync::Arc::new(std::sync::Mutex::new(audit)));
    broker.set_view(&run.topo, run.built.as_ref(), Some(&run.exec));
    let server = Server::start(broker.clone(), state)?;
    let served = server.set(run.config(uid));
    announce(&run.topo, &served);
    if served.ports.is_empty() && served.rest_ports.is_empty() && served.gnmi_ports.is_empty() {
        bail!("ingen enhet gick att servera");
    }
    if run.built.is_none() {
        println!("{}", tr("Nätet är inte byggt: bara 127.0.0.1 går att nå."));
    }
    println!("{}", tr("Ctrl+C avslutar."));
    let _ = std::io::stdout().flush();
    for ask in asks {
        match ask {
            Ask::Apply {
                by,
                edits,
                note,
                reply,
            } => {
                let before = server::devices(&run.topo, |_| true);
                let result = run.apply(by.device, &edits, &note);
                broker.set_view(&run.topo, run.built.as_ref(), Some(&run.exec));
                let _ = reply.send(result);
                if server::devices(&run.topo, |_| true) != before {
                    // Låt svaret hinna fram innan något kopplas ner.
                    std::thread::sleep(Duration::from_millis(200));
                    let served = server.set(run.config(uid));
                    announce(&run.topo, &served);
                    let _ = std::io::stdout().flush();
                }
            }
            Ask::Save { reply, .. } => {
                let result = match run.topo.save(run.file) {
                    Ok(()) => Ok(trf(format!("Sparade {}.", run.file.display()))),
                    Err(e) => Err(trl(&format!("% kunde inte spara: {e:#}")).into_owned()),
                };
                let _ = reply.send(result);
            }
            Ask::Startup { by, reply } => {
                let result = match Topology::load(run.file) {
                    Ok(t) => Ok(crate::ios::running_config(&t, by.device)),
                    Err(e) => Err(trl(&format!("% kunde inte läsa labbfilen: {e:#}")).into_owned()),
                };
                let _ = reply.send(result);
            }
            Ask::Log(event) => {
                let name = run.topo.node(event.device).map_or("?", |n| n.name.as_str());
                server::print_event(&trl(&event.text(name)));
                if let Some(argv) = run.built.as_ref().and_then(|b| event.syslog_argv(b)) {
                    run.exec.run_blocking(argv, Duration::from_secs(5));
                }
            }
        }
    }
    Ok(())
}
