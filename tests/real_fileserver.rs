//! Riktigt test av filservern: en annan dator skriver och läser en fil över
//! SMB (Samba) och NFS (NFS-Ganesha). Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `fil`.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{Account, Appliance, NodeKind, Service, ServiceEngine, ServiceKind, Share, Topology};
use natlabb::{services, svcdata};

const SERVER: &str = "10.47.0.1";
const OUTSIDE: &str = "10.48.0.1";

/// En filserver med två ben: `filpc` ligger i det tillåtna nätet, `filute`
/// utanför.
fn lab_with(engine: ServiceEngine) -> Topology {
    let mut t = Topology::default();
    let srv = t.add_appliance(Appliance::Filserver, [0.0, 0.0]);
    t.node_mut(srv).unwrap().name = "filsrv".into();
    let pc = node(&mut t, NodeKind::Pc, "filpc");
    let out = node(&mut t, NodeKind::Pc, "filute");
    cable(
        &mut t,
        (srv, "eth0", Some("10.47.0.1/24")),
        (pc, "eth0", Some("10.47.0.2/24")),
    );
    cable(
        &mut t,
        (srv, "eth1", Some("10.48.0.1/24")),
        (out, "eth0", Some("10.48.0.2/24")),
    );
    let s = &mut t.node_mut(srv).unwrap().ns.services[0];
    s.accounts[0].password = "annas hemliga ord".into();
    s.allowed_networks = vec!["10.47.0.0/24".into()];
    s.shares.push(Share {
        name: "arkiv".into(),
        read_only: true,
        users: Vec::new(),
    });
    if engine == ServiceEngine::Ganesha {
        *s = Service {
            kind: ServiceKind::Fileserver,
            engine,
            data_id: s.data_id.clone(),
            shares: s.shares.clone(),
            allowed_networks: s.allowed_networks.clone(),
            ..Service::default()
        };
    }
    t
}

/// `smbclient` i namnrymden `from` med kommandona `cmds`.
fn smb(from: &str, server: &str, share: &str, login: &str, cmds: &str) -> Out {
    ns(
        from,
        &[
            "smbclient",
            "-t",
            "60",
            &format!("//{server}/{share}"),
            "-U",
            login,
            "-c",
            cmds,
        ],
    )
}

fn logs(engine: ServiceEngine) -> String {
    let dir = format!("{}/filsrv/s0", services::RUN_DIR);
    natlabb::fileserver::log_paths(engine, &dir)
        .iter()
        .map(|(name, path)| {
            let body = std::fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"));
            format!("--- {name} ---\n{body}\n")
        })
        .collect()
}

/// Mappen för filserverns sparade filer.
fn data_dir(t: &Topology, lab: &Lab) -> String {
    let n = t.nodes.iter().find(|n| n.name == "filsrv").unwrap();
    svcdata::dir(&n.ns.services[0], &lab.opts.data_lab, &n.name).unwrap()
}

/// `true` om `/var/lib` ligger på ett filsystem utan filhandtag (testets VM har
/// ett överlagrat `/var`). NFS-Ganesha behöver dem, så då läggs en `tmpfs`
/// över `/var/lib/natlabb` medan testet körs.
struct Handles(bool);

impl Handles {
    fn new() -> Handles {
        if run(&["stat", "-f", "-c", "%T", "/var/lib"]).stdout.trim() != "overlayfs" {
            return Handles(false);
        }
        std::fs::create_dir_all("/var/lib/natlabb").unwrap();
        let o = run(&["mount", "-t", "tmpfs", "tmpfs", "/var/lib/natlabb"]);
        assert!(o.ok, "{}", o.text());
        Handles(true)
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        if self.0 {
            let _ = run(&["umount", "/var/lib/natlabb"]);
        }
    }
}

/// Sparade data för någon annan, som en tömning aldrig får röra.
struct Neighbour(String);

impl Neighbour {
    fn new() -> Neighbour {
        let dir = format!("{}/filprov-granne-{}", svcdata::ROOT, std::process::id());
        std::fs::create_dir_all(format!("{dir}/filer/shares/delad")).unwrap();
        std::fs::write(format!("{dir}/filer/shares/delad/kvar.txt"), "kvar").unwrap();
        Neighbour(dir)
    }

    fn intact(&self) -> bool {
        std::fs::read_to_string(format!("{}/filer/shares/delad/kvar.txt", self.0)).is_ok_and(|t| t == "kvar")
    }
}

impl Drop for Neighbour {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Kör `natlabb data ...`.
fn data_cli(args: &[&str]) -> Out {
    let mut v = vec![env!("CARGO_BIN_EXE_natlabb"), "data"];
    v.extend_from_slice(args);
    run(&v)
}

fn stopped(lab: &mut Lab, pattern: &str) {
    lab.teardown();
    let left = run(&["pgrep", "-af", pattern]);
    assert!(!left.ok, "servern körs kvar: {}", left.text());
    assert!(!netns_exists("filsrv"));
    assert!(!std::path::Path::new(&services::node_dir("filsrv")).exists());
}

#[test]
fn files_are_written_and_read_over_smb() {
    let test = "files_are_written_and_read_over_smb";
    if !real(test) {
        return;
    }
    if !natlabb::fileserver::installed(ServiceEngine::Samba) || deps::find_in_path("smbclient").is_none() {
        eprintln!("SKIPPAR {test}: smbd eller smbclient saknas");
        return;
    }
    let host = |f: &str| std::fs::read_to_string(f).unwrap_or_default();
    let before = (
        host("/etc/passwd"),
        host("/etc/samba/smb.conf"),
        std::path::Path::new("/var/lib/samba/private/passdb.tdb")
            .metadata()
            .ok()
            .map(|m| m.len()),
    );
    // Datorn kan köra en egen Samba: bara processer som labbet lägger till räknas.
    let samba = ["smbd", "samba-dcerpcd", "rpcd_.*"];
    let running = samba.map(pids);
    let t = lab_with(ServiceEngine::Samba);
    let neighbour = Neighbour::new();
    let mut lab = Lab::new();
    lab.opts.data_lab = "filprov".into();
    lab.apply(&t);
    let data = data_dir(&t, &lab);

    let dir = format!("/tmp/natlabb-fil-{}", std::process::id());
    std::fs::create_dir_all(&dir).unwrap();
    let (up, down) = (format!("{dir}/upp.txt"), format!("{dir}/ner.txt"));
    std::fs::write(&up, "hej från datorn\n").unwrap();
    let anna = "anna%annas hemliga ord";
    let r = smb(
        "filpc",
        SERVER,
        "delad",
        anna,
        &format!("put {up} fil.txt; get fil.txt {down}; ls"),
    );
    assert!(r.ok, "{}\n{}", r.text(), logs(ServiceEngine::Samba));
    assert_eq!(std::fs::read_to_string(&down).unwrap(), "hej från datorn\n");
    assert!(r.stdout.contains("fil.txt"), "{}", r.text());

    // En utdelning för bara läsning går att läsa men inte skriva.
    let r = smb("filpc", SERVER, "arkiv", anna, "ls");
    assert!(r.stdout.contains("LASMIG.txt"), "{}", r.text());
    let r = smb("filpc", SERVER, "arkiv", anna, &format!("put {up} fil.txt"));
    assert!(r.text().contains("NT_STATUS_ACCESS_DENIED"), "{}", r.text());

    let r = smb("filpc", SERVER, "delad", "anna%fel", "ls");
    assert!(
        !r.ok && r.text().contains("NT_STATUS_LOGON_FAILURE"),
        "{}",
        r.text()
    );
    // Ingen gäståtkomst.
    let r = ns(
        "filpc",
        &["smbclient", &format!("//{SERVER}/delad"), "-N", "-c", "ls"],
    );
    assert!(!r.ok, "gäst släpptes in: {}", r.text());
    // En dator utanför de tillåtna näten nekas, även med rätt lösenord.
    assert!(ping_ok("filute", OUTSIDE).ok);
    let r = smb("filute", OUTSIDE, "delad", anna, "ls");
    assert!(!r.ok, "utanför näten släpptes in: {}", r.text());

    // Utdelningslistan startar hjälpprocesser som också ska stoppas.
    let _ = ns("filpc", &["smbclient", "-L", SERVER, "-U", anna]);

    let read_back = |lab_name: &str| {
        let _ = std::fs::remove_file(&down);
        let r = smb("filpc", SERVER, "delad", anna, &format!("get fil.txt {down}"));
        assert!(r.ok, "{lab_name}: {}\n{}", r.text(), logs(ServiceEngine::Samba));
        assert_eq!(std::fs::read_to_string(&down).unwrap(), "hej från datorn\n");
    };
    // Ändrade inställningar (en ny användare, en ny utdelning och en borttagen)
    // bygger om tjänsten. Filerna finns kvar.
    let mut new = t.clone();
    let id = new.nodes.iter().find(|n| n.name == "filsrv").unwrap().id;
    let s = &mut new.node_mut(id).unwrap().ns.services[0];
    s.accounts.push(Account {
        name: "bo".into(),
        password: "bos ord".into(),
        ..Account::default()
    });
    let arkiv = s.shares.remove(1);
    s.shares.push(Share {
        name: "ny".into(),
        ..Share::default()
    });
    lab.apply_diff(&t, &new);
    read_back("efter ändring");
    let r = smb("filpc", SERVER, "ny", "bo%bos ord", "ls");
    assert!(r.ok && r.stdout.contains("LASMIG.txt"), "{}", r.text());
    // Den borttagna utdelningen delas inte ut men ligger kvar.
    assert!(!smb("filpc", SERVER, "arkiv", anna, "ls").ok);
    assert!(std::path::Path::new(&format!("{data}/shares/arkiv/LASMIG.txt")).exists());
    // Läggs den tillbaka är innehållet detsamma.
    std::fs::write(format!("{data}/shares/arkiv/gammal.txt"), "x").unwrap();
    let mut back = new.clone();
    back.node_mut(id).unwrap().ns.services[0].shares.push(arkiv);
    lab.apply_diff(&new, &back);
    let r = smb("filpc", SERVER, "arkiv", anna, "ls");
    assert!(r.stdout.contains("gammal.txt"), "{}", r.text());

    // Riv och bygg igen.
    stopped(&mut lab, "natlabb/svc/filsrv");
    lab.apply(&back);
    read_back("efter rivning");

    // Listan visar mappen, och en tömning medan servern kör tar bara dess filer.
    let r = data_cli(&["list"]);
    assert!(r.ok && r.stdout.contains("filprov/filsrv"), "{}", r.text());
    // Utan terminal och utan --yes händer ingenting.
    assert!(!data_cli(&["clear", "filprov/filsrv"]).ok);
    read_back("efter nekad tömning");
    let r = data_cli(&["clear", "filprov/filsrv", "--yes"]);
    assert!(r.ok, "{}", r.text());
    let r = smb("filpc", SERVER, "delad", anna, "ls");
    assert!(r.ok && !r.stdout.contains("fil.txt"), "{}", r.text());
    let r = smb("filpc", SERVER, "delad", anna, &format!("put {up} ny.txt"));
    assert!(r.ok, "går inte att skriva efter tömningen: {}", r.text());
    assert!(neighbour.intact(), "grannens data rördes");

    let _ = std::fs::remove_dir_all(&dir);
    stopped(&mut lab, "natlabb/svc/filsrv");

    // En länk där en utdelning ska ligga följs inte av rotskriptet.
    let outside = format!("/tmp/natlabb-fil-mal-{}", std::process::id());
    std::fs::create_dir_all(&outside).unwrap();
    let share = format!("{data}/shares/delad");
    std::fs::remove_dir_all(&share).unwrap();
    std::os::unix::fs::symlink(&outside, &share).unwrap();
    let n = back.node(id).unwrap();
    let argv = natlabb::fileserver::setup_argv(n, 0, "filprov");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let r = run(&argv);
    assert!(!r.ok && r.text().contains("symbolisk länk"), "{}", r.text());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    std::fs::remove_dir_all(&outside).unwrap();
    std::fs::remove_file(&share).unwrap();
    let _ = std::fs::remove_dir_all(services::node_dir("filsrv"));
    let _ = std::fs::remove_dir(services::RUN_DIR);
    let _ = std::fs::remove_dir(services::RUN_PARENT);

    // Med stoppad server tar tömningen bort hela mappen.
    let r = data_cli(&["clear", "filprov/filsrv", "--yes"]);
    assert!(r.ok, "{}", r.text());
    assert!(!std::path::Path::new(&data).exists());
    assert!(neighbour.intact(), "grannens data rördes");
    for (name, before) in samba.iter().zip(&running) {
        let left: Vec<_> = pids(name).difference(before).cloned().collect();
        assert!(left.is_empty(), "{name} finns kvar: {left:?}");
    }
    let after = (
        host("/etc/passwd"),
        host("/etc/samba/smb.conf"),
        std::path::Path::new("/var/lib/samba/private/passdb.tdb")
            .metadata()
            .ok()
            .map(|m| m.len()),
    );
    assert!(before == after, "datorns konton eller Samba ändrades");
}

#[test]
fn files_are_written_and_read_over_nfs() {
    let test = "files_are_written_and_read_over_nfs";
    if !real(test) {
        return;
    }
    let _ = run(&["modprobe", "-a", "nfs", "nfsv4"]);
    if !natlabb::fileserver::installed(ServiceEngine::Ganesha) || deps::find_in_path("mount.nfs4").is_none() {
        eprintln!("SKIPPAR {test}: ganesha.nfsd eller mount.nfs4 saknas");
        return;
    }
    let _handles = Handles::new();
    let t = lab_with(ServiceEngine::Ganesha);
    let mut lab = Lab::new();
    lab.apply(&t);
    let data = data_dir(&t, &lab);

    // Monteringen görs i en egen mountnamnrymd i klientens nätnamnrymd och
    // försvinner när skalet avslutas.
    let mount = |from: &str, server: &str, share: &str, then: &str| {
        let script = format!(
            "set -e; m=$(mktemp -d); \
             timeout 90 mount -t nfs4 -o vers=4.2,sec=sys,soft,timeo=100 {server}:/{share} \"$m\"; \
             cd \"$m\"; {then}; cd /; umount \"$m\"; rmdir \"$m\""
        );
        ns(from, &["unshare", "-m", "sh", "-c", &script])
    };
    let r = mount(
        "filpc",
        SERVER,
        "delad",
        "echo 'hej över nfs' > fil.txt; cat fil.txt; cat LASMIG.txt",
    );
    assert!(r.ok, "{}\n{}", r.text(), logs(ServiceEngine::Ganesha));
    assert!(r.stdout.contains("hej över nfs"), "{}", r.text());
    let path = format!("{data}/shares/delad/fil.txt");
    assert_eq!(std::fs::read_to_string(path).unwrap(), "hej över nfs\n");

    let r = mount("filpc", SERVER, "arkiv", "cat LASMIG.txt; echo x > fil.txt");
    assert!(!r.ok && r.stdout.contains("arkiv"), "{}", r.text());

    assert!(ping_ok("filute", OUTSIDE).ok);
    let r = mount("filute", OUTSIDE, "delad", "cat LASMIG.txt");
    assert!(!r.ok, "utanför näten släpptes in: {}", r.text());

    let read_back = |when: &str| {
        let r = mount("filpc", SERVER, "delad", "cat fil.txt");
        assert!(
            r.stdout.contains("hej över nfs"),
            "{when}: {}\n{}",
            r.text(),
            logs(ServiceEngine::Ganesha)
        );
    };
    let mut new = t.clone();
    let id = new.nodes.iter().find(|n| n.name == "filsrv").unwrap().id;
    new.node_mut(id).unwrap().ns.services[0].shares.push(Share {
        name: "ny".into(),
        ..Share::default()
    });
    lab.apply_diff(&t, &new);
    read_back("efter ändring");
    stopped(&mut lab, "natlabb/svc/filsrv");
    lab.apply(&new);
    read_back("efter rivning");

    // Byte till Samba behåller filerna.
    let mut samba = new.clone();
    let s = &mut samba.node_mut(id).unwrap().ns.services[0];
    s.engine = ServiceEngine::Samba;
    s.accounts = vec![Account {
        name: "anna".into(),
        password: "annas ord".into(),
        ..Account::default()
    }];
    lab.apply_diff(&new, &samba);
    if deps::find_in_path("smbclient").is_some() {
        let r = smb("filpc", SERVER, "delad", "anna%annas ord", "ls");
        assert!(r.stdout.contains("fil.txt"), "{}", r.text());
    }

    stopped(&mut lab, "natlabb/svc/filsrv");
    assert!(std::path::Path::new(&format!("{data}/shares/delad/fil.txt")).exists());
}
