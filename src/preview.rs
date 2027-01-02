//! Förhandsgranskning: vad skulle hända om användaren byggde (eller uppdaterade) nätet nu?
//!
//! Flödet i programmet är: ändra -> kontrollera (`validate`) -> `preview` ->
//! användaren läser och godkänner -> `NetworkBackend::apply(&preview.plan, ..)`.
//! `preview` ändrar ingenting och kör inga kommandon; den bygger samma plan som
//! bygget skulle köra, sorterar den i det som skapas, ändras och tas bort och
//! markerar det som kan vara riskabelt för datorns övriga nät.

use std::collections::HashSet;

use crate::allow::{self, Host, PHYSICAL};
use crate::backend::{Owners, Ownership};
use crate::inspect::LiveState;
use crate::model::{NodeKind, Topology};
use crate::plan::{self, Cmd, Effect, Plan, PlanOptions, ResKind, Resource};

/// Så många borttagna resurser eller fler räknas som en stor ändring.
pub const LARGE_DELETE: usize = 10;

fn large_text(deletes: usize) -> String {
    format!("Stor ändring: {} resurser tas bort.", deletes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskLevel {
    /// Bara upplysning.
    Info,
    /// Rör något utanför labbet; bör läsas innan man godkänner.
    Warning,
    /// Kan avbryta datorns anslutning eller riva något som inte är Nätlabbs.
    Danger,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Info => "Info",
            RiskLevel::Warning => "Varning",
            RiskLevel::Danger => "FARA",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Risk {
    pub level: RiskLevel,
    /// Text på svenska.
    pub text: String,
    pub resource: Option<Resource>,
}

/// En resurs som skapas, ändras eller tas bort.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceChange {
    pub res: Resource,
    /// Kommandot (eller "byggs om" för det som tas bort och skapas igen).
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct Preview {
    /// Planen som körs om användaren godkänner. Lämna den till `NetworkBackend::apply`.
    pub plan: Plan,
    pub creates: Vec<ResourceChange>,
    pub changes: Vec<ResourceChange>,
    pub deletes: Vec<ResourceChange>,
    /// Alla kommandon i ordning (samma som `plan`, med resurs och ångra-kommando).
    pub commands: Vec<Cmd>,
    /// Tjänster som planen startar, som text ("startar webbservern (Nginx) på pc1").
    pub services: Vec<String>,
    pub risks: Vec<Risk>,
    /// Ska användaren bekräfta uttryckligen innan det körs?
    pub needs_confirmation: bool,
    /// Datorerna i ett labb som ligger på flera, för att märka kommandona.
    pub machine_names: Vec<(u32, String)>,
}

impl Preview {
    /// Kommandona i `cmds` som rader, med en kommentar där datorn byter.
    pub fn command_lines<'a>(&self, cmds: impl Iterator<Item = &'a Cmd>) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = None;
        for c in cmds {
            if !self.machine_names.is_empty() && c.machine != at {
                at = c.machine;
                let name = self
                    .machine_names
                    .iter()
                    .find(|(m, _)| Some(*m) == at)
                    .map_or("den här datorn", |(_, n)| n.as_str());
                out.push(format!("# på {name}"));
            }
            out.push(format!("$ {}", plan::cmd_line(&c.argv)));
        }
        out
    }

    /// Högsta risknivån, `None` utan risker.
    pub fn max_risk(&self) -> Option<RiskLevel> {
        self.risks.iter().map(|r| r.level).max()
    }

    /// Som [`Self::max_risk`], men utan varningen för att mycket byggs om:
    /// den säger inget om datorn utanför labbet.
    pub fn max_host_risk(&self) -> Option<RiskLevel> {
        let large = large_text(self.deletes.len());
        self.risks
            .iter()
            .filter(|r| r.text != large)
            .map(|r| r.level)
            .max()
    }

    /// Finns inget att göra?
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    /// En rad: "Skapas: 12, ändras: 1, tas bort: 0, risker: 2".
    pub fn summary(&self) -> String {
        format!(
            "Skapas: {}, ändras: {}, tas bort: {}, risker: {}",
            self.creates.len(),
            self.changes.len(),
            self.deletes.len(),
            self.risks.iter().filter(|r| r.level > RiskLevel::Info).count()
        )
    }

    /// Hela förhandsgranskningen som text (CLI:t skriver den; det grafiska programmet kan göra som det vill).
    pub fn to_text(&self, with_commands: bool) -> String {
        let mut s = String::new();
        let mut section = |title: &str, v: &[ResourceChange]| {
            if v.is_empty() {
                return;
            }
            s.push_str(&format!("{title} ({}):\n", v.len()));
            for c in v {
                s.push_str(&format!("  {}\n", c.res.label()));
            }
            s.push('\n');
        };
        section("Skapas", &self.creates);
        section("Ändras", &self.changes);
        section("Tas bort", &self.deletes);
        if !self.services.is_empty() {
            s.push_str(&format!("Tjänster ({}):\n", self.services.len()));
            for line in &self.services {
                s.push_str(&format!("  {line}\n"));
            }
            s.push('\n');
        }
        if !self.risks.is_empty() {
            s.push_str("Risker:\n");
            let mut r: Vec<&Risk> = self.risks.iter().collect();
            r.sort_by_key(|r| std::cmp::Reverse(r.level));
            for r in r {
                s.push_str(&format!("  [{}] {}\n", r.level.label(), r.text));
            }
            s.push('\n');
        }
        if with_commands {
            s.push_str("Kommandon:\n");
            for (si, st) in self.plan.steps.iter().enumerate() {
                s.push_str(&format!("  # {}. {}\n", si + 1, st.title));
                for line in self.command_lines(st.cmds.iter()) {
                    s.push_str(&format!("  {line}\n"));
                }
            }
            s.push('\n');
        }
        if self.is_empty() {
            s.push_str("Inget att göra: nätet stämmer redan med ritningen.\n");
        } else if self.needs_confirmation {
            s.push_str("Det här kräver bekräftelse innan det körs.\n");
        }
        s
    }
}

/// Förhandsgranska med datorns riktiga skydd (`allow::RealHost`).
///
/// `current` är det som är byggt (`None` = ingenting); `live` och `owners` (från
/// `NetworkBackend::inspect` och `owners`) är valfria och ger fler risker:
/// namn som redan finns och inte är Nätlabbs, och borttagning av något Nätlabb inte skapat.
pub fn preview(
    current: Option<&Topology>,
    desired: &Topology,
    opts: &PlanOptions,
    live: Option<&LiveState>,
    owners: Option<&Owners>,
) -> Preview {
    preview_with(current, desired, opts, live, owners, &allow::RealHost)
}

pub fn preview_with(
    current: Option<&Topology>,
    desired: &Topology,
    opts: &PlanOptions,
    live: Option<&LiveState>,
    owners: Option<&Owners>,
    host: &dyn Host,
) -> Preview {
    let plan = match current {
        Some(old) => plan::diff_plan(old, desired, opts),
        None => plan::build_plan(desired, opts),
    };
    let commands: Vec<Cmd> = plan.cmds().cloned().collect();
    let services: Vec<String> = commands
        .iter()
        .filter_map(|c| {
            crate::services::start_line(desired, &c.argv)
                .or_else(|| crate::frr::start_line(&c.argv))
                .or_else(|| crate::vrrp::start_line(&c.argv))
                .or_else(|| crate::hsrp::start_line(&c.argv))
                .or_else(|| crate::eigrp::start_line(&c.argv))
                .or_else(|| crate::pppoe::start_line(&c.argv))
                .or_else(|| crate::nat64::start_line(&c.argv))
                .or_else(|| crate::wifi::start_line(&c.argv))
                .or_else(|| crate::k8s::start_line(&c.argv))
                .or_else(|| crate::sdwan::start_line(&c.argv))
                .or_else(|| crate::pd::start_line(&c.argv))
                .or_else(|| crate::gastportal::start_line(&c.argv))
        })
        .collect();

    // Resurser som planen skapar, för att inte räkna deras egna justeringar som ändringar.
    let created: HashSet<(ResKind, String, Option<String>)> = commands
        .iter()
        .filter(|c| c.effect == Effect::Create)
        .flat_map(|c| c.res.iter().chain(c.also.iter()))
        .map(key)
        .collect();
    let created_ns: HashSet<&str> = commands
        .iter()
        .filter(|c| c.effect == Effect::Create)
        .filter_map(|c| c.res.as_ref())
        .filter(|r| r.kind == ResKind::Namespace)
        .map(|r| r.name.as_str())
        .collect();
    let created_names: HashSet<(Option<String>, String)> =
        created.iter().map(|(_, n, ns)| (ns.clone(), n.clone())).collect();

    let mut creates: Vec<ResourceChange> = Vec::new();
    let mut changes: Vec<ResourceChange> = Vec::new();
    let mut deletes: Vec<ResourceChange> = Vec::new();
    for c in &commands {
        let Some(r) = &c.res else { continue };
        let ch = ResourceChange {
            res: r.clone(),
            detail: plan::cmd_line(&c.argv),
        };
        match c.effect {
            Effect::Create => creates.push(ch),
            Effect::Delete => deletes.push(ch),
            Effect::Change => {
                // Justeringar av det som skapas i samma plan (upp, MTU, märke) är inga egna ändringar.
                let own = r.ns.as_deref().is_some_and(|n| created_ns.contains(n))
                    || r.kind == ResKind::Namespace
                    || created_names.contains(&(r.ns.clone(), r.name.clone()));
                if !own && !changes.iter().any(|x: &ResourceChange| x.res == *r) {
                    changes.push(ch);
                }
            }
            Effect::Read => {}
        }
    }
    // Det som tas bort och byggs upp igen är en ändring ("byggs om").
    let mut rebuilt: Vec<Resource> = Vec::new();
    deletes.retain(|d| {
        let again = creates.iter().any(|c| key(&c.res) == key(&d.res));
        if again {
            rebuilt.push(d.res.clone());
        }
        !again
    });
    creates.retain(|c| !rebuilt.iter().any(|r| key(r) == key(&c.res)));
    for r in rebuilt {
        changes.push(ResourceChange {
            res: r,
            detail: "byggs om".into(),
        });
    }

    let mut risks = Vec::new();
    node_risks(desired, host, &mut risks);
    command_risks(&commands, &created, &created_names, &mut risks);
    if commands.iter().any(|c| crate::k8s::is_privileged_run(&c.argv)) {
        risks.push(Risk {
            level: RiskLevel::Danger,
            text: crate::k8s::PRIVILEGED_WARNING.into(),
            resource: None,
        });
    }
    if let Some(old) = current {
        // En server som byggs om får en tom datakatalog, och volymerna ligger där.
        for name in crate::k8s::cluster_names(old) {
            let rebuilt = commands
                .iter()
                .filter_map(|c| crate::k8s::RunSpec::parse(&c.argv))
                .any(|s| {
                    s.cluster == name && crate::k8s::servers(old, &name).any(|n| n.container_name() == s.name)
                });
            if rebuilt && crate::k8s::cluster(old, &name).has_volume() {
                risks.push(Risk {
                    level: RiskLevel::Warning,
                    text: format!("Klustret `{name}` byggs om: filerna i apparnas volymer försvinner."),
                    resource: None,
                });
            }
        }
    }
    ownership_risks(&commands, &creates, &deletes, &changes, owners, live, &mut risks);
    if deletes.len() >= LARGE_DELETE {
        risks.push(Risk {
            level: RiskLevel::Warning,
            text: large_text(deletes.len()),
            resource: None,
        });
    }
    if current.is_some() && !commands.is_empty() {
        risks.push(Risk {
            level: RiskLevel::Info,
            text: format!(
                "Uppdaterar ett byggt nät: {} skapas, {} ändras, {} tas bort. Misslyckas något återställs det gamla.",
                creates.len(),
                changes.len(),
                deletes.len()
            ),
            resource: None,
        });
    }
    dedup(&mut risks);
    // Det som byggs om tas bort en stund, så det räknas som en borttagning här.
    let needs_confirmation = risks.iter().any(|r| r.level >= RiskLevel::Warning)
        || !deletes.is_empty()
        || changes.iter().any(|c| c.detail == "byggs om");
    Preview {
        machine_names: desired
            .machines
            .iter()
            .chain(current.iter().flat_map(|c| &c.machines))
            .map(|m| (m.id, m.name.clone()))
            .collect(),
        plan,
        creates,
        changes,
        deletes,
        commands,
        services,
        risks,
        needs_confirmation,
    }
}

fn key(r: &Resource) -> (ResKind, String, Option<String>) {
    (r.kind, r.name.clone(), r.ns.clone())
}

fn dedup(v: &mut Vec<Risk>) {
    let mut seen = HashSet::new();
    v.retain(|r| seen.insert((r.level, r.text.clone())));
}

/// Risker som följer av vilka noder ritningen har.
fn node_risks(t: &Topology, host: &dyn Host, out: &mut Vec<Risk>) {
    for n in &t.nodes {
        match n.kind {
            NodeKind::Host if n.ns.in_root => out.push(Risk {
                level: RiskLevel::Warning,
                text: format!(
                    "{} ligger i datorns egen namnrymd: dess kablar, adresser och rutter skapas direkt på datorn.",
                    n.name
                ),
                resource: None,
            }),
            NodeKind::Container if n.container.existing => out.push(Risk {
                level: RiskLevel::Info,
                text: format!(
                    "kopplar in befintlig container {} ({}); den lämnas igång vid nedrivning.",
                    n.container_name(),
                    n.container.engine.label()
                ),
                resource: Some(Resource::new(ResKind::Container, n.container_name(), None)),
            }),
            NodeKind::Container if crate::k8s::of(n).is_some() => {}
            // Utan motor byggs Grafana-noden tom (`validate` säger till).
            NodeKind::Container
                if n.container.grafana && !crate::matvarden::grafana::engine_ok(n.container.engine) => {}
            NodeKind::Container => out.push(Risk {
                level: RiskLevel::Info,
                text: format!(
                    "skapar container {} (avbild {}) med {}; den tas bort vid nedrivning. Första gången kan avbilden behöva hämtas.",
                    n.container_name(),
                    n.container.image.trim(),
                    n.container.engine.label()
                ),
                resource: Some(Resource::new(ResKind::Container, n.container_name(), None)),
            }),
            NodeKind::External => {
                // Gränssnittsnamnet står på den andra sidan av kabeln.
                let names: Vec<String> = t
                    .links_of(n.id)
                    .filter_map(|l| {
                        let (me, other) = l.ends_for(n.id)?;
                        let _ = other;
                        (!me.iface.name.trim().is_empty()).then(|| me.iface.name.trim().to_string())
                    })
                    .collect();
                if names.is_empty() {
                    out.push(Risk {
                        level: RiskLevel::Warning,
                        text: format!("{} är ett befintligt gränssnitt på datorn och kopplas in i labbet.", n.name),
                        resource: None,
                    });
                }
                for name in names {
                    let res = Some(Resource::new(ResKind::Link, &name, None));
                    match host.protected(&name) {
                        Some(why) if why == PHYSICAL => out.push(Risk {
                            level: RiskLevel::Danger,
                            text: format!(
                                "{name} är ett fysiskt nätverkskort. Det kopplas in i en labbrygga; datorns anslutning över kortet kan avbrytas."
                            ),
                            resource: res,
                        }),
                        Some(why) => out.push(Risk {
                            level: RiskLevel::Danger,
                            text: format!("{name} är skyddat ({why}) och kommer att nekas av säkerhetsregeln."),
                            resource: res,
                        }),
                        None => out.push(Risk {
                            level: RiskLevel::Warning,
                            text: format!("{name} finns redan på datorn och kopplas in i labbet (det tas inte bort vid nedrivning)."),
                            resource: res,
                        }),
                    }
                }
            }
            _ => {}
        }
    }
}

/// Risker som följer av enskilda kommandon.
fn command_risks(
    cmds: &[Cmd],
    created: &HashSet<(ResKind, String, Option<String>)>,
    created_names: &HashSet<(Option<String>, String)>,
    out: &mut Vec<Risk>,
) {
    let mut created_bridges: HashSet<&str> = HashSet::new();
    for c in cmds {
        if let Some(r) = &c.res
            && r.kind == ResKind::OvsBridge
            && c.effect == Effect::Create
        {
            created_bridges.insert(&r.name);
        }
    }
    for c in cmds {
        let Some(r) = &c.res else { continue };
        if c.effect == Effect::Read {
            continue;
        }
        let res = Some(r.clone());
        let line = || plan::cmd_line(&c.argv);
        match (r.kind, c.effect) {
            (ResKind::Sysctl, _) if r.ns.is_none() => out.push(Risk {
                level: RiskLevel::Warning,
                text: format!(
                    "Ändrar systeminställningen {} på datorn själv (kan inte ångras automatiskt): {}",
                    r.name,
                    line()
                ),
                resource: res,
            }),
            (ResKind::Route, _) if r.ns.is_none() => {
                let default = r.name.starts_with("default") || r.name.starts_with("0.0.0.0/0");
                out.push(Risk {
                    level: if default {
                        RiskLevel::Danger
                    } else {
                        RiskLevel::Warning
                    },
                    text: if default {
                        format!("Ändrar datorns standardrutt: {}", line())
                    } else {
                        format!("Lägger eller ändrar en rutt i datorns routingtabell: {}", line())
                    },
                    resource: res,
                })
            }
            (ResKind::Address, Effect::Create) if r.ns.is_none() && c.undo.is_some() => out.push(Risk {
                level: RiskLevel::Warning,
                text: format!(
                    "Lägger en adress på ett befintligt gränssnitt på datorn: {}",
                    line()
                ),
                resource: res,
            }),
            (ResKind::Link | ResKind::Bridge | ResKind::Tap, Effect::Change)
                // Kabelegenskaperna byter bara kön på labbets egna gränssnitt.
                if r.ns.is_none()
                    && c.argv.first().is_none_or(|a| a != "tc")
                    && !created.contains(&key(r))
                    && !created_names.contains(&(None, r.name.clone())) =>
            {
                out.push(Risk {
                    level: RiskLevel::Warning,
                    text: format!(
                        "Ändrar det befintliga gränssnittet {} på datorn: {}",
                        r.name,
                        line()
                    ),
                    resource: res,
                })
            }
            (ResKind::OvsPort, Effect::Create) if c.undo.is_some() => {
                // En port på en brygga som fanns innan.
                let br = c
                    .argv
                    .iter()
                    .position(|a| a == "add-port")
                    .and_then(|i| c.argv.get(i + 1));
                if br.is_some_and(|b| !created_bridges.contains(b.as_str())) {
                    out.push(Risk {
                        level: RiskLevel::Warning,
                        text: format!("Lägger en port på en befintlig Open vSwitch-brygga: {}", line()),
                        resource: res,
                    });
                }
            }
            _ => {}
        }
    }
}

/// Risker som kräver att man vet vem som äger vad på datorn just nu.
fn ownership_risks(
    cmds: &[Cmd],
    creates: &[ResourceChange],
    deletes: &[ResourceChange],
    changes: &[ResourceChange],
    owners: Option<&Owners>,
    live: Option<&LiveState>,
    out: &mut Vec<Risk>,
) {
    let _ = cmds;
    if let Some(o) = owners {
        // Det som skulle skapas men redan finns.
        let rebuilt: HashSet<&Resource> = changes.iter().map(|c| &c.res).collect();
        for c in creates.iter().filter(|c| !rebuilt.contains(&c.res)) {
            let r = &c.res;
            if r.ns.is_some()
                || !matches!(
                    r.kind,
                    ResKind::Namespace | ResKind::Link | ResKind::Bridge | ResKind::Tap | ResKind::OvsBridge
                )
            {
                continue;
            }
            match o.ownership(r) {
                Ownership::Foreign => out.push(Risk {
                    level: RiskLevel::Danger,
                    text: format!(
                        "{} finns redan och är inte Nätlabbs: bygget skulle stoppas där (och inget av det som finns rörs).",
                        r.name
                    ),
                    resource: Some(r.clone()),
                }),
                Ownership::Ours => out.push(Risk {
                    level: RiskLevel::Warning,
                    text: format!("{} finns redan (är nätet redan byggt?).", r.name),
                    resource: Some(r.clone()),
                }),
                _ => {}
            }
        }
        for d in deletes {
            let r = &d.res;
            if r.ns.is_some() && r.kind != ResKind::Namespace {
                continue;
            }
            if !matches!(
                r.kind,
                ResKind::Namespace
                    | ResKind::Link
                    | ResKind::Bridge
                    | ResKind::Tap
                    | ResKind::OvsBridge
                    | ResKind::OvsPort
            ) {
                continue;
            }
            match o.ownership(r) {
                Ownership::Foreign => out.push(Risk {
                    level: RiskLevel::Danger,
                    text: format!("{} är inte skapad av Nätlabb men planen tar bort den.", r.label()),
                    resource: Some(r.clone()),
                }),
                Ownership::Unknown => out.push(Risk {
                    level: RiskLevel::Warning,
                    text: format!("Kunde inte avgöra om {} skapades av Nätlabb.", r.label()),
                    resource: Some(r.clone()),
                }),
                _ => {}
            }
        }
    } else if let Some(live) = live {
        // Utan märken: bara se om namnrymderna redan finns.
        for c in creates.iter().filter(|c| c.res.kind == ResKind::Namespace) {
            if live.ns.contains_key(&c.res.name) {
                out.push(Risk {
                    level: RiskLevel::Warning,
                    text: format!("Namnrymden {} finns redan (är nätet redan byggt?).", c.res.name),
                    resource: Some(c.res.clone()),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeId;
    use std::collections::BTreeMap;

    struct FakeHost;
    impl Host for FakeHost {
        fn protected(&self, name: &str) -> Option<String> {
            match name {
                "lo" => Some("loopback".into()),
                "eno1" => Some(PHYSICAL.into()),
                _ => None,
            }
        }
    }

    fn opts() -> PlanOptions {
        PlanOptions {
            mark: Some("natlabb".into()),
            ..Default::default()
        }
    }

    fn named(t: &mut Topology, k: NodeKind, name: &str) -> NodeId {
        let id = t.add_node(k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        id
    }

    fn lab() -> Topology {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "sw0");
        let a = named(&mut t, NodeKind::Pc, "pc1");
        let b = named(&mut t, NodeKind::Pc, "pc2");
        let l1 = t.add_link(sw, a);
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        let l2 = t.add_link(sw, b);
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        t
    }

    fn pv(cur: Option<&Topology>, t: &Topology, owners: Option<&Owners>) -> Preview {
        preview_with(cur, t, &opts(), None, owners, &FakeHost)
    }

    #[test]
    fn plain_lab_creates_and_needs_no_confirmation() {
        let p = pv(None, &lab(), None);
        let ns: Vec<&str> = p
            .creates
            .iter()
            .filter(|c| c.res.kind == ResKind::Namespace)
            .map(|c| c.res.name.as_str())
            .collect();
        assert_eq!(ns, ["pc1", "pc2"]);
        assert!(
            p.creates
                .iter()
                .any(|c| c.res.kind == ResKind::Bridge && c.res.name == "sw0")
        );
        assert!(
            p.creates
                .iter()
                .any(|c| c.res.kind == ResKind::Address && c.res.name.starts_with("10.0.0.1/24"))
        );
        // Justeringar av det som skapas (upp, märke, MTU) syns inte som ändringar.
        assert!(p.changes.is_empty(), "{:?}", p.changes);
        assert!(p.deletes.is_empty());
        assert!(p.risks.is_empty(), "{:?}", p.risks);
        assert!(!p.needs_confirmation);
        assert_eq!(p.commands.len(), p.plan.cmds().count());
        let txt = p.to_text(true);
        assert!(
            txt.contains("Skapas (") && txt.contains("$ ip netns add pc1"),
            "{txt}"
        );
        assert!(p.summary().starts_with("Skapas: "));
    }

    #[test]
    fn templates_preview_counts_and_no_unexpected_risks() {
        for tpl in crate::templates::all() {
            let t = (tpl.build)();
            let p = pv(None, &t, None);
            let nsn = t.nodes.iter().filter(|n| n.creates_netns()).count();
            let got = p
                .creates
                .iter()
                .filter(|c| c.res.kind == ResKind::Namespace)
                // 802.1X ger varje switch en egen namnrymd utöver enheterna.
                .filter(|c| !c.res.name.starts_with(crate::dot1x::NS_PREFIX))
                .count();
            assert_eq!(got, nsn, "{}", tpl.id);
            assert!(p.deletes.is_empty(), "{}", tpl.id);
            assert!(p.creates.len() >= nsn);
            // Nästan alla mallar bygger bara egna saker: en risk får bara komma av noder i datorns egen namnrymd.
            let has_root = t
                .nodes
                .iter()
                .any(|n| (n.kind == NodeKind::Host && n.ns.in_root) || n.kind == NodeKind::External);
            // Kubernetes-noderna körs privilegierade, och det är den enda faran där.
            if t.nodes.iter().any(|n| crate::k8s::of(n).is_some()) {
                let serious: Vec<&str> = p
                    .risks
                    .iter()
                    .filter(|r| r.level != RiskLevel::Info)
                    .map(|r| r.text.as_str())
                    .collect();
                assert_eq!(serious, [crate::k8s::PRIVILEGED_WARNING], "{}", tpl.id);
            } else if !has_root {
                assert!(
                    p.risks.iter().all(|r| r.level == RiskLevel::Info),
                    "{}: {:?}",
                    tpl.id,
                    p.risks
                );
            }
        }
    }

    #[test]
    fn containers_are_described_and_an_existing_one_is_never_deleted() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "sw0");
        let a = named(&mut t, NodeKind::Container, "ct1");
        let b = named(&mut t, NodeKind::Container, "ct2");
        t.node_mut(b).unwrap().container.existing = true;
        t.node_mut(b).unwrap().container.name = "webb".into();
        t.add_link(sw, a);
        t.add_link(sw, b);
        let p = pv(None, &t, None);
        let texts: Vec<&str> = p.risks.iter().map(|r| r.text.as_str()).collect();
        assert!(
            texts
                .iter()
                .any(|x| x.contains("skapar container ct1 (avbild alpine:latest)")),
            "{texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|x| x.contains("kopplar in befintlig container webb")),
            "{texts:?}"
        );
        assert!(p.risks.iter().all(|r| r.level == RiskLevel::Info));
        assert!(
            p.creates
                .iter()
                .any(|c| c.res == Resource::new(ResKind::Container, "ct1", None))
        );
        // Rivning: bara den egna tas bort.
        let d = pv(Some(&t), &Topology::default(), None);
        assert!(
            d.deletes
                .iter()
                .any(|c| c.res == Resource::new(ResKind::Container, "ct1", None))
        );
        assert!(!d.deletes.iter().any(|c| c.res.name == "webb"));
    }

    #[test]
    fn host_in_root_is_a_warning_with_root_effects() {
        let mut t = Topology::default();
        let h = named(&mut t, NodeKind::Host, "vard");
        t.node_mut(h).unwrap().ns.in_root = true;
        t.node_mut(h).unwrap().ns.gateway = "10.9.0.1".into();
        let pc = named(&mut t, NodeKind::Pc, "pc1");
        let l = t.add_link(h, pc);
        t.link_mut(l).unwrap().a.iface.name = "vh0".into();
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.9.0.2/24".into()];
        let p = pv(None, &t, None);
        assert!(p.needs_confirmation);
        assert!(
            p.risks
                .iter()
                .any(|r| r.level == RiskLevel::Warning && r.text.contains("egen namnrymd")),
            "{:?}",
            p.risks
        );
        assert!(
            p.risks.iter().any(|r| r.text.contains("systeminställningen")),
            "{:?}",
            p.risks
        );
    }

    #[test]
    fn default_route_in_host_namespace_is_danger() {
        let mut c = Cmd::new(
            ["ip", "route", "replace", "default", "via", "10.0.0.1"]
                .map(String::from)
                .to_vec(),
        );
        c.res = Some(Resource::new(ResKind::Route, "default via 10.0.0.1", None));
        c.effect = Effect::Change;
        let mut out = Vec::new();
        command_risks(&[c], &HashSet::new(), &HashSet::new(), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].level, RiskLevel::Danger);
    }

    #[test]
    fn physical_nic_is_danger() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "sw0");
        let ex = named(&mut t, NodeKind::External, "kort");
        let l = t.add_link(sw, ex);
        let lk = t.link_mut(l).unwrap();
        lk.a.iface.name = "p-eno1".into();
        lk.b.iface.name = "eno1".into();
        let p = pv(None, &t, None);
        assert!(
            p.risks
                .iter()
                .any(|r| r.level == RiskLevel::Danger && r.text.contains("fysiskt")),
            "{:?}",
            p.risks
        );
        assert!(p.needs_confirmation);
        assert_eq!(p.max_risk(), Some(RiskLevel::Danger));
    }

    #[test]
    fn foreign_existing_names_and_foreign_deletes_are_dangers() {
        let t = lab();
        let m = |v: &[(&str, bool)]| {
            Some(
                v.iter()
                    .map(|(n, b)| (n.to_string(), *b))
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        let o = Owners {
            namespaces: m(&[]),
            host_links: m(&[("sw0", false)]),
            ovs_bridges: m(&[]),
            ovs_ports: m(&[]),
            journal: Default::default(),
        };
        let p = pv(None, &t, Some(&o));
        assert!(
            p.risks
                .iter()
                .any(|r| r.level == RiskLevel::Danger
                    && r.text.contains("sw0 finns redan och är inte Nätlabbs")),
            "{:?}",
            p.risks
        );
        // Diff som tar bort en främmande resurs.
        let mut new = t.clone();
        new.remove_node(new.nodes[0].id);
        let p = pv(Some(&t), &new, Some(&o));
        assert!(
            p.risks
                .iter()
                .any(|r| r.level == RiskLevel::Danger && r.text.contains("inte skapad av Nätlabb")),
            "{:?}",
            p.risks
        );
        assert!(p.needs_confirmation);
    }

    #[test]
    fn deletes_need_confirmation_and_rebuilds_are_changes() {
        let old = lab();
        let mut new = old.clone();
        new.remove_node(new.nodes[2].id); // pc2
        let p = pv(Some(&old), &new, None);
        assert!(
            p.deletes
                .iter()
                .any(|d| d.res.kind == ResKind::Namespace && d.res.name == "pc2")
        );
        assert!(p.needs_confirmation);

        // Ny gateway på pc1: pc1 byggs om.
        let mut new = old.clone();
        new.nodes[1].ns.gateway = "10.0.0.254".into();
        let p = pv(Some(&old), &new, None);
        assert!(
            p.changes
                .iter()
                .any(|c| c.res.name == "pc1" && c.detail == "byggs om"),
            "{:?}",
            p.changes
        );
        assert!(!p.deletes.iter().any(|d| d.res.name == "pc1"));
    }

    #[test]
    fn identical_topology_is_empty() {
        let t = lab();
        let p = pv(Some(&t), &t, None);
        assert!(p.is_empty() && !p.needs_confirmation);
        assert!(p.to_text(false).contains("Inget att göra"));
    }

    #[test]
    fn many_deletes_warn() {
        let mut old = Topology::default();
        for i in 0..12 {
            named(&mut old, NodeKind::Pc, &format!("p{i}"));
        }
        let p = pv(Some(&old), &Topology::default(), None);
        assert!(p.deletes.len() >= LARGE_DELETE);
        assert!(p.risks.iter().any(|r| r.text.contains("Stor ändring")));
    }

    #[test]
    fn live_namespaces_warn_without_owners() {
        let t = lab();
        let mut live = LiveState::default();
        live.ns.insert("pc1".into(), Default::default());
        let p = preview_with(None, &t, &opts(), Some(&live), None, &FakeHost);
        assert!(
            p.risks.iter().any(|r| r.text.contains("pc1 finns redan")),
            "{:?}",
            p.risks
        );
    }

    #[test]
    fn services_are_listed_as_starting() {
        let mut t = lab();
        let pc1 = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
        t.node_mut(pc1).unwrap().ns.services = vec![crate::model::Service::default()];
        let p = pv(None, &t, None);
        assert_eq!(p.services, ["startar webbservern (Nginx) på pc1"]);
        assert!(p.to_text(false).contains("startar webbservern (Nginx) på pc1"));
        // En tjänst som redan är byggd och orörd startas inte om.
        let mut old = t.clone();
        old.node_mut(pc1).unwrap().pos = [5.0, 5.0];
        let p = pv(Some(&old), &t, None);
        assert!(p.services.is_empty());
    }

    #[test]
    fn balancer_is_listed_as_starting() {
        let mut t = lab();
        let pc1 = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
        // Nginx passar både webbservern och lastbalanseraren; raden följer
        // tjänsteslaget i noden.
        t.node_mut(pc1).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Balancer,
            engine: crate::model::ServiceEngine::Nginx,
            ..crate::model::Service::default()
        }];
        let p = pv(None, &t, None);
        assert_eq!(p.services, ["startar lastbalanseraren (Nginx) på pc1"]);
    }

    #[test]
    fn openvpn_is_listed_as_starting() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Router, "vpn-gw1");
        let b = named(&mut t, NodeKind::Router, "vpn-gw2");
        for (id, addr) in [(a, "10.99.0.1/24"), (b, "10.99.0.2/24")] {
            t.node_mut(id).unwrap().ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine: crate::model::ServiceEngine::Openvpn,
                vpn_address: addr.into(),
                ..crate::model::Service::default()
            }];
        }
        let l = t.add_link(a, b);
        let link = t.link_mut(l).unwrap();
        link.a.iface.addrs = vec!["10.98.0.1/24".into()];
        link.b.iface.addrs = vec!["10.98.0.2/24".into()];
        let p = pv(None, &t, None);
        assert_eq!(
            p.services,
            [
                "startar VPN-gatewayn (OpenVPN) på vpn-gw1",
                "startar VPN-gatewayn (OpenVPN) på vpn-gw2"
            ]
        );
        assert!(
            p.to_text(false)
                .contains("startar VPN-gatewayn (OpenVPN) på vpn-gw1")
        );
    }

    #[test]
    fn ipsec_is_listed_as_starting() {
        if crate::ipsec::charon_path().is_none() {
            return;
        }
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Router, "vpn-gw1");
        let b = named(&mut t, NodeKind::Router, "vpn-gw2");
        for id in [a, b] {
            t.node_mut(id).unwrap().ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine: crate::model::ServiceEngine::Strongswan,
                ..crate::model::Service::default()
            }];
        }
        let l = t.add_link(a, b);
        let link = t.link_mut(l).unwrap();
        link.a.iface.addrs = vec!["10.98.0.1/24".into()];
        link.b.iface.addrs = vec!["10.98.0.2/24".into()];
        let p = pv(None, &t, None);
        assert_eq!(
            p.services,
            [
                // Den som svarar (gw2) startas före den som kopplar upp sig.
                "startar VPN-gatewayn (IPsec (strongSwan)) på vpn-gw2",
                "startar VPN-gatewayn (IPsec (strongSwan)) på vpn-gw1"
            ]
        );
    }

    #[test]
    fn mail_server_is_listed_as_starting() {
        if !crate::mail::installed() {
            return;
        }
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Pc, "post1");
        t.node_mut(a).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Mail,
            engine: crate::model::ServiceEngine::Postfix,
            ..crate::model::Service::default()
        }];
        let p = pv(None, &t, None);
        assert_eq!(
            p.services,
            ["startar e-postservern (Postfix och Dovecot) på post1"]
        );
    }

    #[test]
    fn ids_is_listed_as_starting() {
        let mut t = Topology::default();
        let a = named(&mut t, NodeKind::Router, "ids1");
        let b = named(&mut t, NodeKind::Pc, "pc1");
        t.node_mut(a).unwrap().ns.forwarding = true;
        t.node_mut(a).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Ids,
            engine: crate::model::ServiceEngine::Snort,
            ids_mode: crate::model::IdsMode::Ips,
            ids_rules: crate::ids::default_rules(),
            ..crate::model::Service::default()
        }];
        let l = t.add_link(a, b);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.99.5.1/24".into()];
        let p = pv(None, &t, None);
        assert_eq!(p.services, ["startar IDS/IPS-tjänsten (Snort) på ids1"]);
        assert!(
            p.to_text(false)
                .contains("startar IDS/IPS-tjänsten (Snort) på ids1")
        );
    }
}
