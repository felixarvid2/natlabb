//! Gemensamma hjälpmedel för de riktiga integrationstesterna.
//!
//! Testerna bygger riktiga nät i kärnan och körs bara när `NATLABB_REAL=1` är satt
//! och processen är root (se `real`). Annars skrivs en notis och testet returnerar
//! direkt, så att vanliga `cargo test` går igenom på en dator utan root.
//!
//! Varje test använder ett eget kort prefix (`it1`, `it2` ...) på alla namn så att
//! testerna inte krockar med varandra eller med nät som redan finns.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::Duration;

use natlabb::model::{Iface, LinkId, NodeId, NodeKind, Topology};
use natlabb::plan::{self, Plan, PlanOptions};
use natlabb::validate;

/// Utdata från ett kommando.
#[derive(Clone, Debug, Default)]
pub struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

pub fn run(argv: &[&str]) -> Out {
    let Some((prog, args)) = argv.split_first() else {
        return Out::default();
    };
    match Command::new(prog).args(args).stdin(Stdio::null()).output() {
        Ok(o) => Out {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Out {
            ok: false,
            stdout: String::new(),
            stderr: format!("{prog}: {e}"),
        },
    }
}

/// Kör ett kommando i en namnrymd.
pub fn ns(name: &str, argv: &[&str]) -> Out {
    let mut v = vec!["ip", "netns", "exec", name];
    v.extend_from_slice(argv);
    run(&v)
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Får testet bygga riktiga nät? Annars skrivs en notis och testet ska returnera direkt.
pub fn real(test: &str) -> bool {
    if std::env::var("NATLABB_REAL").as_deref() != Ok("1") {
        eprintln!("SKIPPAR {test}: sätt NATLABB_REAL=1 (och kör som root) för att bygga riktiga nät");
        return false;
    }
    if !is_root() {
        eprintln!("SKIPPAR {test}: kräver root");
        return false;
    }
    if !run(&["ip", "-V"]).ok {
        eprintln!("SKIPPAR {test}: `ip` (iproute2) saknas");
        return false;
    }
    true
}

/// Går Open vSwitch att använda (ovs-vsctl finns och tjänsten svarar)?
pub fn have_ovs() -> bool {
    run(&["ovs-vsctl", "--timeout=5", "show"]).ok
}

/// Stöder kärnan VLAN-undergränssnitt (8021q)?
pub fn have_8021q() -> bool {
    let _ = run(&["modprobe", "8021q"]);
    let probe = "itprobe8021q";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(
        probe,
        &["ip", "link", "add", "pa", "type", "veth", "peer", "name", "pb"],
    )
    .ok && ns(
        probe,
        &[
            "ip", "link", "add", "link", "pa", "name", "pa.5", "type", "vlan", "id", "5",
        ],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// Pid:erna för alla processer med exakt namnet `name`, även datorns egna. Jämför
/// före och efter ett bygge: labbet ska inte lämna några och inte röra datorns.
pub fn pids(name: &str) -> std::collections::BTreeSet<String> {
    let out = run(&["pgrep", "-x", name]).stdout;
    out.lines().map(String::from).collect()
}

pub fn netns_exists(name: &str) -> bool {
    run(&["ip", "netns", "list"])
        .stdout
        .lines()
        .any(|l| l.split_whitespace().next() == Some(name))
}

pub fn link_exists(name: &str) -> bool {
    run(&["ip", "link", "show", "dev", name]).ok
}

/// Har gränssnittet försvunnit? Väntar en stund, för en veth-ände försvinner först när kärnan
/// har rivit den borttagna namnrymden.
pub fn link_gone(name: &str) -> bool {
    for _ in 0..20 {
        if !link_exists(name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}

/// Några försök med ping tills den lyckas (bryggor och OVS behöver en stund).
pub fn ping_ok(from_ns: &str, ip: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..8 {
        last = ns(from_ns, &["ping", "-c", "1", "-W", "1", ip]);
        if last.ok {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    last
}

/// Ping som ska misslyckas. Ett par försök så att ett enstaka tapp inte räknas som svar.
pub fn ping_fails(from_ns: &str, ip: &str) -> bool {
    // Ge nätet en stund att bli klart först, annars säger ett tomt nät "misslyckades" av fel skäl.
    std::thread::sleep(Duration::from_millis(500));
    !ns(from_ns, &["ping", "-c", "2", "-W", "1", ip]).ok
}

// ------------------------------------------------------------ bygga och riva

/// Kör planens kommandon som den här processen (root). Stoppar vid första fel som inte ska ignoreras.
pub fn run_plan(p: &Plan) -> Result<String, String> {
    let mut log = String::new();
    for c in p.cmds() {
        let argv: Vec<&str> = c.argv.iter().map(String::as_str).collect();
        log.push_str(&format!("$ {}\n", plan::cmd_line(&c.argv)));
        let o = run(&argv);
        log.push_str(&o.text());
        if !o.ok && !c.ignore_error {
            return Err(log);
        }
    }
    Ok(log)
}

/// Håller reda på det som byggts och river det i `Drop`, även när ett test panikar.
pub struct Lab {
    pub opts: PlanOptions,
    topos: Vec<Topology>,
    /// Mappar för sparade filer och brev som labbet har skapat. De tas bort i `Drop`.
    data: std::collections::BTreeSet<String>,
}

impl Lab {
    pub fn new() -> Lab {
        Lab {
            opts: PlanOptions::detect(None),
            topos: Vec::new(),
            data: Default::default(),
        }
    }

    fn remember(&mut self, t: &Topology) {
        for n in &t.nodes {
            for s in &n.ns.services {
                if let Some(d) = natlabb::svcdata::dir(s, &self.opts.data_lab, &n.name) {
                    self.data.insert(d);
                }
            }
        }
        self.topos.push(t.clone());
    }

    /// Kontrollerar att topologin är giltig och bygger den.
    pub fn apply(&mut self, t: &Topology) {
        let problems = validate::validate(t);
        assert!(
            !validate::has_errors(&problems),
            "topologin har fel: {problems:?}"
        );
        // Registrera först, så att en halvbyggd topologi också rivs.
        self.remember(t);
        let p = plan::build_plan(t, &self.opts);
        if let Err(log) = run_plan(&p) {
            panic!("bygget misslyckades:\n{log}");
        }
    }

    /// Registrerar en topologi som något annat än `apply` bygger (t.ex. CLI:t), så att den rivs.
    pub fn topos_register(&mut self, t: &Topology) {
        self.remember(t);
    }

    /// Bygger bara skillnaden mellan `old` (redan byggd) och `new`.
    pub fn apply_diff(&mut self, old: &Topology, new: &Topology) {
        let problems = validate::validate(new);
        assert!(
            !validate::has_errors(&problems),
            "topologin har fel: {problems:?}"
        );
        self.remember(new);
        let p = plan::diff_plan(old, new, &self.opts);
        if let Err(log) = run_plan(&p) {
            panic!("diffen misslyckades:\n{log}");
        }
    }

    /// River allt som byggts (nyast först). Fel ignoreras.
    pub fn teardown(&mut self) {
        while let Some(t) = self.topos.pop() {
            for c in plan::teardown_plan(&t).cmds() {
                let argv: Vec<&str> = c.argv.iter().map(String::as_str).collect();
                let _ = run(&argv);
            }
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.teardown();
        for d in &self.data {
            // Testets egna data: `<id>/filer` eller `<id>/brev`.
            let _ = std::fs::remove_dir_all(d);
            if let Some(id) = std::path::Path::new(d).parent() {
                let _ = std::fs::remove_dir(id);
            }
        }
    }
}

// --------------------------------------------------------------- topologier

pub fn node(t: &mut Topology, kind: NodeKind, name: &str) -> NodeId {
    let id = t.add_node(kind, [0.0, 0.0]);
    t.node_mut(id).unwrap().name = name.into();
    id
}

/// Gränssnittet på `node`s sida av länken.
pub fn end(t: &mut Topology, link: LinkId, node: NodeId) -> &mut Iface {
    let l = t.link_mut(link).unwrap();
    if l.a.node == node {
        &mut l.a.iface
    } else {
        &mut l.b.iface
    }
}

pub fn set(t: &mut Topology, link: LinkId, node: NodeId, name: &str, addr: Option<&str>) {
    let i = end(t, link, node);
    i.name = name.into();
    i.addrs = addr.map(|a| vec![a.to_string()]).unwrap_or_default();
}

/// Kabel mellan två noder med namn och (valfri) adress på varje sida.
pub fn cable(t: &mut Topology, a: (NodeId, &str, Option<&str>), b: (NodeId, &str, Option<&str>)) -> LinkId {
    let l = t.add_link(a.0, b.0);
    set(t, l, a.0, a.1, a.2);
    set(t, l, b.0, b.1, b.2);
    l
}

// ------------------------------------------------- transaktioner och märken

use natlabb::backend::{LinuxBackend, local_runner};
use natlabb::journal::Journal;

/// En tillfällig journalkatalog som tas bort i `Drop`.
pub struct StateDir(pub std::path::PathBuf);

impl StateDir {
    pub fn new(name: &str) -> StateDir {
        let d = std::env::temp_dir().join(format!("natlabb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        StateDir(d)
    }

    pub fn journal(&self, lab: &str) -> Journal {
        Journal::open_in(&self.0, lab)
    }

    /// En riktig baksida (kör som den här processen, root) med journal i katalogen.
    pub fn backend(&self, lab: &str) -> LinuxBackend {
        LinuxBackend::new(local_runner(), Some(self.journal(lab)))
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Saker som någon annan än Nätlabb äger (en brygga eller ett dummy-kort med samma namn som i labbet).
/// De tas bort när värdet släpps.
#[derive(Default)]
pub struct Foreign {
    links: Vec<String>,
    ovs: Vec<String>,
}

impl Foreign {
    pub fn new() -> Foreign {
        Foreign::default()
    }

    /// Skapar ett gränssnitt av typen `kind` (`bridge`) som Nätlabb inte äger.
    pub fn link(&mut self, name: &str, kind: &str) {
        self.links.push(name.to_string());
        let o = run(&["ip", "link", "add", "name", name, "type", kind]);
        assert!(o.ok, "kunde inte skapa främmande {name}: {}", o.text());
    }

    pub fn ovs_bridge(&mut self, name: &str) {
        self.ovs.push(name.to_string());
        let o = run(&["ovs-vsctl", "--timeout=10", "add-br", name]);
        assert!(o.ok, "kunde inte skapa främmande OVS-brygga {name}: {}", o.text());
    }

    /// Finns alla främmande gränssnitt kvar (rördes inte)?
    pub fn links_exist(&self) -> bool {
        self.links.iter().all(|l| link_exists(l))
    }

    /// Tar bort ett av gränssnitten nu (orsaken till felet är åtgärdad).
    pub fn remove_link(&mut self, name: &str) {
        let _ = run(&["ip", "link", "del", name]);
        self.links.retain(|l| l != name);
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        for l in &self.links {
            let _ = run(&["ip", "link", "del", l]);
        }
        for b in &self.ovs {
            let _ = run(&["ovs-vsctl", "--timeout=10", "--if-exists", "del-br", b]);
        }
    }
}

/// `ifalias` på ett gränssnitt (i en namnrymd om `ns` är satt), som `ip -j link show` ger det.
pub fn alias_of(ns_name: Option<&str>, link: &str) -> Option<String> {
    let o = match ns_name {
        Some(n) => ns(n, &["ip", "-j", "link", "show", link]),
        None => run(&["ip", "-j", "link", "show", link]),
    };
    if !o.ok {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&o.stdout).ok()?;
    Some(
        v.get(0)?
            .get("ifalias")
            .and_then(|a| a.as_str())
            .unwrap_or("")
            .to_string(),
    )
}

/// Finns OVS-bryggan?
pub fn ovs_bridge_exists(name: &str) -> bool {
    run(&["ovs-vsctl", "--timeout=10", "br-exists", name]).ok
}

/// En `tcpdump` som har börjat lyssna.
pub struct Dump {
    child: Child,
    err: BufReader<ChildStderr>,
    head: String,
}

/// Väntar tills `tcpdump` har börjat lyssna, så att trafiken efteråt syns även
/// på en långsam dator. Processen måste ha stdout och stderr som rör.
pub fn listening(mut child: Child) -> Dump {
    let mut err = BufReader::new(child.stderr.take().expect("stderr saknas"));
    let mut head = String::new();
    while err.read_line(&mut head).unwrap_or(0) > 0 {
        if head.contains("listening on") {
            return Dump { child, err, head };
        }
    }
    let _ = child.wait();
    panic!("tcpdump startade inte: {head}");
}

impl Dump {
    /// Väntar tills `tcpdump` är klar och ger allt den skrev.
    pub fn text(mut self) -> String {
        let mut out = String::new();
        if let Some(mut o) = self.child.stdout.take() {
            let _ = o.read_to_string(&mut out);
        }
        let _ = self.err.read_to_string(&mut self.head);
        let _ = self.child.wait();
        out + &self.head
    }

    /// Stoppar `tcpdump` när trafiken är skickad och ger det som fångades. De
    /// två sekunderna är för paket som är på väg.
    pub fn captured(mut self) -> String {
        std::thread::sleep(std::time::Duration::from_secs(2));
        let _ = run(&["kill", &self.child.id().to_string()]);
        let mut out = String::new();
        if let Some(mut o) = self.child.stdout.take() {
            let _ = o.read_to_string(&mut out);
        }
        let _ = self.child.wait();
        out
    }
}
