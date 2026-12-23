//! Riktigt test av filservern: en annan dator skriver och läser en fil över
//! SMB (Samba) och NFS (NFS-Ganesha). Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `fil`.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{Appliance, NodeKind, Service, ServiceEngine, ServiceKind, Share, Topology};
use natlabb::services;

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
    let mut lab = Lab::new();
    lab.apply(&t);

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
    let _ = std::fs::remove_dir_all(&dir);
    stopped(&mut lab, "natlabb/svc/filsrv");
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
    let t = lab_with(ServiceEngine::Ganesha);
    let mut lab = Lab::new();
    lab.apply(&t);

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
    let path = format!("{}/filsrv/s0/shares/delad/fil.txt", services::RUN_DIR);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "hej över nfs\n");

    let r = mount("filpc", SERVER, "arkiv", "cat LASMIG.txt; echo x > fil.txt");
    assert!(!r.ok && r.stdout.contains("arkiv"), "{}", r.text());

    assert!(ping_ok("filute", OUTSIDE).ok);
    let r = mount("filute", OUTSIDE, "delad", "cat LASMIG.txt");
    assert!(!r.ok, "utanför näten släpptes in: {}", r.text());

    stopped(&mut lab, "natlabb/svc/filsrv");
}
