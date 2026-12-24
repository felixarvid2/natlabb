//! Riktigt test av kommandoraden (IOS-lik): en router på en pinne och en switch
//! med två VLAN. `show` läser det byggda nätet genom motorn, en ändring i
//! konfigurationsläget byggs som skillnad, och `natlabb kommandorad --bygg`
//! kör samma sak från ett skal. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `ios`.
//!
//! ```text
//!   iospc10 -- iosp-a (VLAN 10)  iossw  iosp-r (trunk) -- eth0 iosr1
//!   iospc20 -- iosp-b (VLAN 20)
//! ```

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::*;
use natlabb::ios::{self, Context, Reply, Session};
use natlabb::model::{NodeId, NodeKind, SubIface, Topology, VlanMode};

struct Net {
    t: Topology,
    r1: NodeId,
    sw: NodeId,
}

fn lab() -> Net {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "iosr1");
    let sw = node(&mut t, NodeKind::Switch, "iossw");
    let trunk = cable(&mut t, (r1, "eth0", None), (sw, "iosp-r", None));
    end(&mut t, trunk, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    for vid in [10, 20] {
        end(&mut t, trunk, r1).vlans.push(SubIface {
            vid,
            addrs: vec![format!("10.77.{vid}.1/24")],
            mtu: None,
            vrf: String::new(),
        });
    }
    for (name, port, vid) in [("iospc10", "iosp-a", 10), ("iospc20", "iosp-b", 20)] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let addr = format!("10.77.{vid}.10/24");
        let l = cable(&mut t, (pc, "eth0", Some(&addr)), (sw, port, None));
        end(&mut t, l, sw).vlan = VlanMode::Access(vid);
        t.node_mut(pc).unwrap().ns.gateway = format!("10.77.{vid}.1");
    }
    t.node_mut(r1).unwrap().ns.forwarding = true;
    Net { t, r1, sw }
}

/// Kör raderna på en kommandorad. Läsningarna går genom hjälpprocessens lista,
/// som fönstrets gör. Ger allt som skrevs ut; `t` ändras av konfigurationen.
fn cli(t: &mut Topology, built: &Topology, device: NodeId, lines: &str) -> String {
    let mut s = Session::new(device);
    let mut all = String::new();
    for line in lines.lines().map(str::trim) {
        let ctx = Context {
            topo: t,
            built: Some(built),
        };
        let out = match s.execute(ctx, line) {
            Err(f) => panic!("{line}: {}", f.msg),
            Ok(Reply::Text(out)) => out,
            Ok(Reply::Edits { edits, note }) => {
                let (new, out) = ios::apply(t, &edits, &note).unwrap_or_else(|e| panic!("{line}: {e}"));
                *t = new;
                out
            }
            Ok(Reply::Show(show)) => show.run(&mut |argv| {
                natlabb::allow::check(argv).unwrap_or_else(|e| panic!("nekas: {argv:?}: {e}"));
                let v: Vec<&str> = argv.iter().map(String::as_str).collect();
                let o = run(&v);
                if o.ok { Ok(o.stdout) } else { Err(o.text()) }
            }),
            Ok(_) => String::new(),
        };
        all.push_str(&format!("{line}\n{out}\n"));
    }
    all
}

/// Raden i `out` som innehåller `what`.
fn row<'a>(out: &'a str, what: &str) -> &'a str {
    out.lines()
        .find(|l| l.contains(what))
        .unwrap_or_else(|| panic!("ingen rad med {what} i:\n{out}"))
}

#[test]
fn show_och_konfiguration_mot_ett_byggt_nat() {
    if !real("show_och_konfiguration_mot_ett_byggt_nat") {
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR ios: kärnan saknar VLAN-undergränssnitt (modulen 8021q)");
        return;
    }
    let net = lab();
    let mut lab = Lab::new();
    lab.apply(&net.t);
    for (pc, ip) in [("iospc10", "10.77.20.10"), ("iospc20", "10.77.10.10")] {
        let o = ping_ok(pc, ip);
        assert!(o.ok, "{pc}: {}", o.text());
    }

    // Routern.
    let mut t = net.t.clone();
    let out = cli(
        &mut t,
        &net.t,
        net.r1,
        "enable\nsh ip int br\nshow interfaces gi0/0\nshow ip route\nping 10.77.10.10 repeat 2\nshow arp\nshow running-config",
    );
    assert!(
        row(&out, "Gi0/0.10 ").contains("10.77.10.1") && row(&out, "Gi0/0.20").contains("up"),
        "{out}"
    );
    assert!(out.contains("Gi0/0 (eth0) is up, line protocol is up"), "{out}");
    assert!(out.contains("packets input"), "{out}");
    assert!(row(&out, "10.77.20.0/24").contains("directly connected"), "{out}");
    assert!(out.contains("Success rate is 100 percent (2/2)"), "{out}");
    let arp = out.split("show arp").nth(1).unwrap();
    assert!(row(arp, "10.77.10.10 ").contains("eth0.10"), "{out}");
    assert!(
        out.contains("interface Gi0/0.10\n encapsulation dot1q 10\n ip address 10.77.10.1 255.255.255.0"),
        "{out}"
    );

    // Switchen.
    let out = cli(
        &mut t,
        &net.t,
        net.sw,
        "enable\nshow vlan brief\nshow interfaces trunk\nshow mac address-table\nshow spanning-tree\nshow ip interface brief",
    );
    assert!(
        row(&out, "VLAN0010").contains("iosp-a") && row(&out, "VLAN0020").contains("iosp-b"),
        "{out}"
    );
    let trunk = out.split("show interfaces trunk").nth(1).unwrap();
    assert!(row(trunk, "iosp-r").contains("10,20"), "{out}");
    let macs = out.split("show mac address-table").nth(1).unwrap();
    assert!(macs.contains("DYNAMIC") && macs.contains("iosp-a"), "{out}");

    // Ändra: ny gateway på routern och iosp-b till VLAN 10, byggt som skillnad.
    cli(
        &mut t,
        &net.t,
        net.r1,
        "enable\nconfigure terminal\ninterface gi0/0.10\nno ip address\nip address 10.77.10.254 255.255.255.0\nend",
    );
    cli(
        &mut t,
        &net.t,
        net.sw,
        "enable\nconfigure terminal\ninterface iosp-b\nswitchport access vlan 10\nend",
    );
    assert_ne!(t, net.t);
    lab.apply_diff(&net.t, &t);
    let o = ping_ok("iospc10", "10.77.10.254");
    assert!(o.ok, "{}", o.text());
    assert!(ping_fails("iospc10", "10.77.10.1"));
    assert!(
        ping_fails("iospc20", "10.77.20.1"),
        "porten ligger kvar i VLAN 20"
    );
    let out = cli(&mut t.clone(), &t, net.sw, "enable\nshow vlan brief");
    let ten = row(&out, "VLAN0010");
    assert!(ten.contains("iosp-a") && ten.contains("iosp-b"), "{out}");
    let out = cli(&mut t.clone(), &t, net.r1, "enable\nshow ip interface brief");
    assert!(row(&out, "Gi0/0.10 ").contains("10.77.10.254"), "{out}");

    // Samma sak från ett skal: filen sparas vid write och skillnaden byggs.
    let state = StateDir::new("ios");
    let file = state.0.join("ios.json");
    t.save(&file).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .arg("kommandorad")
        .arg(&file)
        .args(["iossw", "--bygg", "--yes"])
        .env("NATLABB_STATE_DIR", &state.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"en\nconf t\nint iosp-b\nswitchport access vlan 20\nend\nwrite memory\nshow vlan brief\n")
        .unwrap();
    let o = child.wait_with_output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let saved = Topology::load(&file).unwrap();
    lab.topos_register(&saved);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("Ändringen är byggd"), "{out}");
    assert!(row(&out, "VLAN0020").contains("iosp-b"), "{out}");
    let o = ping_ok("iospc20", "10.77.20.1");
    assert!(o.ok, "{}\n{out}", o.text());
}
