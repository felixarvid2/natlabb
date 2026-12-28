use std::path::Path;

use super::*;
use crate::model::Appliance;

/// pc1 - sw1 - (ether1) sys (ether2) - sw2 - pc2
fn lab(sys: NetSystem) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let pc1 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let sw1 = t.add_node(NodeKind::Switch, [1.0, 0.0]);
    let vm = t.add_node(NodeKind::Vm, [2.0, 0.0]);
    let sw2 = t.add_node(NodeKind::Switch, [3.0, 0.0]);
    let pc2 = t.add_node(NodeKind::Pc, [4.0, 0.0]);
    set_system(t.node_mut(vm).unwrap(), Some(sys));
    t.add_link(pc1, sw1);
    let a = t.add_link(sw1, vm);
    let b = t.add_link(vm, sw2);
    t.add_link(sw2, pc2);
    for (l, addr) in [(a, "10.1.0.1/24"), (b, "10.2.0.1/24")] {
        let l = t.link_mut(l).unwrap();
        let ep = if l.a.node == vm { &mut l.a } else { &mut l.b };
        ep.iface.addrs = vec![addr.into()];
    }
    let n = t.node_mut(vm).unwrap();
    n.vm.password = "Abcd1234efgh".into();
    n.vm.gateway = "10.2.0.2".into();
    (t, vm)
}

fn env() -> Env {
    Env {
        qemu: true,
        kvm: true,
        downloaded: true,
    }
}

fn messages(t: &Topology, id: NodeId, env: Env) -> Vec<String> {
    problems(t, t.node(id).unwrap(), env)
        .into_iter()
        .map(|p| p.message)
        .collect()
}

#[test]
fn valet_av_system() {
    let (mut t, vm) = lab(NetSystem::Mikrotik);
    let n = t.node_mut(vm).unwrap();
    assert_eq!((n.appliance, n.vm.memory_mb), (Appliance::Mikrotik, 256));
    set_system(n, Some(NetSystem::Opnsense));
    assert_eq!((n.appliance, n.vm.memory_mb), (Appliance::Opnsense, 2048));
    set_system(n, None);
    assert_eq!((n.appliance, n.vm.system), (Appliance::None, None));
    // Gamla labb: fältet skrivs inte och läses som vanlig VM.
    let text = serde_json::to_string(&n.vm).unwrap();
    assert!(!text.contains("system"), "{text}");
    for a in [Appliance::Mikrotik, Appliance::Opnsense, Appliance::Vyos] {
        let mut t = Topology::default();
        let id = t.add_appliance(a, [0.0, 0.0]);
        assert!(t.node(id).unwrap().system().is_some(), "{a:?}");
    }
}

#[test]
fn portar_adresser_och_skript() {
    let (t, vm) = lab(NetSystem::Mikrotik);
    let s = spec(&t, vm).unwrap();
    assert_eq!(s.ports, [["10.1.0.1/24"], ["10.2.0.1/24"]]);
    assert_eq!(s.gateway.as_deref(), Some("10.2.0.2"));
    let c = mikrotik_commands(&s).join("\n");
    assert!(c.contains("/ip address add address=10.1.0.1/24 interface=ether1 comment=natlabb"));
    assert!(c.contains("/ip route add dst-address=0.0.0.0/0 gateway=10.2.0.2"));
    let o = opnsense_script(&s);
    assert!(o.contains("$i[\"ipaddr\"] = \"10.2.0.1\"; $i[\"subnet\"] = \"24\";"));
    assert!(o.contains("\"gateway\"=>\"10.2.0.2\""));
    assert!(o.contains("local_user_set_password($u, \"Abcd1234efgh\")"));
    let v = vyos_commands(&s).join("\n");
    assert!(
        v.contains("set interfaces ethernet eth1 address '10.2.0.1/24'"),
        "{v}"
    );
}

#[test]
fn inget_fritt_text_nar_systemet() {
    let (mut t, vm) = lab(NetSystem::Mikrotik);
    t.node_mut(vm).unwrap().name = "a\"; /system reset".into();
    let s = spec(&t, vm).unwrap();
    assert_eq!(s.hostname, "a----system-reset");
    for bad in ["10.0.0.1/24; reboot", "10.0.0.1", "10.0.0.1/33", "x/24"] {
        let mut b = s.clone();
        b.ports[0][0] = bad.into();
        assert!(check_spec(&b).is_err(), "{bad}");
    }
    for (f, v) in [
        ("gw", "1.1.1.1 x"),
        ("pw", "abc\"defgh"),
        ("pw", "kort"),
        ("host", "a b"),
    ] {
        let mut b = s.clone();
        match f {
            "gw" => b.gateway = Some(v.into()),
            "pw" => b.password = v.into(),
            _ => b.hostname = v.into(),
        }
        assert!(check_spec(&b).is_err(), "{f} {v}");
    }
}

#[test]
fn lösenord_delas_i_labbet() {
    let (mut t, vm) = lab(NetSystem::Mikrotik);
    let other = t.add_appliance(Appliance::Opnsense, [0.0, 3.0]);
    assert!(ensure_password(&mut t, other));
    assert_eq!(t.node(other).unwrap().vm.password, "Abcd1234efgh");
    t.node_mut(vm).unwrap().vm.password.clear();
    t.node_mut(other).unwrap().vm.password.clear();
    assert!(ensure_password(&mut t, vm));
    let p = t.node(vm).unwrap().vm.password.clone();
    assert!(password_ok(&p) && p.len() == 16);
    assert_ne!(random_password(), random_password());
}

#[test]
fn qemu_kommandot() {
    let (mut t, vm) = lab(NetSystem::Mikrotik);
    let argv = build_argv(&t, vm, Path::new("/d/disk.qcow2"), "/usr/bin/natlabb").unwrap();
    let text = argv.join(" ");
    assert!(
        text.starts_with("/usr/bin/natlabb vmsys-kor mikrotik -- qemu-system-x86_64"),
        "{text}"
    );
    assert_eq!(text.matches("-netdev tap,").count(), 2);
    assert!(text.contains("mac=52:54:00:4f:"), "{text}");
    // Lösenordet står aldrig på kommandoraden, och inget annat nät finns.
    assert!(!text.contains("Abcd1234efgh"));
    assert!(!text.contains("user,"), "{text}");
    t.node_mut(vm).unwrap().vm.extra_args = "-netdev user,id=u".into();
    assert!(build_argv(&t, vm, Path::new("/d/x"), "n").is_err());
}

#[test]
fn varningar() {
    let (mut t, vm) = lab(NetSystem::Mikrotik);
    assert_eq!(messages(&t, vm, env()), Vec::<String>::new());
    let none = Env {
        qemu: false,
        kvm: false,
        downloaded: false,
    };
    let m = messages(&t, vm, none).join("\n");
    assert!(
        m.contains("är inte installerat") && m.contains("är inte nedladdad"),
        "{m}"
    );
    let m = messages(&t, vm, Env { kvm: false, ..env() }).join("\n");
    assert!(m.contains("KVM saknas"), "{m}");
    t.node_mut(vm).unwrap().vm.memory_mb = 64;
    assert!(
        messages(&t, vm, env())
            .join("\n")
            .contains("behöver minst 128 MB")
    );
    set_system(t.node_mut(vm).unwrap(), Some(NetSystem::Vyos));
    assert!(messages(&t, vm, env()).join("\n").contains("VyOS"));
    let mut one = Topology::default();
    let o = one.add_appliance(Appliance::Opnsense, [0.0, 0.0]);
    let pc = one.add_node(NodeKind::Pc, [1.0, 0.0]);
    one.add_link(o, pc);
    assert!(messages(&one, o, env()).join("\n").contains("två portar"));
}

#[test]
fn ping_fran_grannen() {
    let (t, vm) = lab(NetSystem::Mikrotik);
    assert_eq!(
        ping_targets(&t, vm),
        [
            ("pc1".to_string(), "10.1.0.1".to_string()),
            ("pc2".to_string(), "10.2.0.1".to_string())
        ]
    );
    assert!(status_line(&t, vm).starts_with("\u{1}status [["));
}

#[test]
fn overvakarens_argument() {
    let a = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
    assert!(agent::parse_args(&a("mikrotik -- qemu-system-x86_64 -name x")).is_some());
    for bad in [
        "cisco -- qemu-system-x86_64",
        "mikrotik qemu-system-x86_64",
        "mikrotik -- sh",
        "mikrotik --",
    ] {
        assert!(agent::parse_args(&a(bad)).is_none(), "{bad}");
    }
    let i = agent::parse_status(
        "NLV|7.16 (stable)\nNLI|ether1|true\nNLA|10.0.0.1/24|ether1\nNLR|0.0.0.0/0|10.0.0.2\nskräp",
    );
    assert_eq!(i.version, "7.16 (stable)");
    assert_eq!(i.interfaces, [("ether1".to_string(), true)]);
    assert_eq!(i.routes, [("0.0.0.0/0".to_string(), "10.0.0.2".to_string())]);
    assert!(agent::ros_error("[a@r] > x\nfailure: already have such address\n").is_some());
    assert!(agent::ros_error("[a@r] > x\n[a@r] > \n").is_none());
}

/// Kommandona som en ändring av det byggda nätet ger.
fn diff_cmds(old: &Topology, new: &Topology) -> Vec<String> {
    crate::plan::diff_plan(old, new, &Default::default())
        .cmds()
        .map(|c| format!("{c:?}"))
        .collect()
}

#[test]
fn det_som_bara_galler_maskinen_bygger_inte_om_portarna() {
    let (t, id) = lab(NetSystem::Mikrotik);
    let mut b = t.clone();
    let vm = &mut b.node_mut(id).unwrap().vm;
    vm.password = "ettannat12".into();
    vm.memory_mb += 256;
    vm.cpus = 2;
    vm.gateway = "10.9.9.9".into();
    let link = ports(&b, id)[0].0;
    let l = b.link_mut(link).unwrap();
    let end = if l.a.node == id { &mut l.a } else { &mut l.b };
    end.iface.addrs = vec!["10.9.9.1/24".into()];
    assert_eq!(diff_cmds(&t, &b), Vec::<String>::new());
    // En vanlig VM likadant, men en ny MAC-adress eller ett nytt system bygger om.
    let mut p = t.clone();
    set_system(p.node_mut(id).unwrap(), None);
    let mut q = p.clone();
    q.node_mut(id).unwrap().vm.memory_mb += 1;
    q.node_mut(id).unwrap().vm.password = "nytt".into();
    assert_eq!(diff_cmds(&p, &q), Vec::<String>::new());
    q.node_mut(id).unwrap().vm.mac = "52:54:00:00:00:09".into();
    assert!(!diff_cmds(&p, &q).is_empty());
    assert!(!diff_cmds(&t, &p).is_empty());
    // Adressen på andra änden, som Nätlabb själv sätter, bygger förstås om.
    let mut r = t.clone();
    let l = r
        .links
        .iter_mut()
        .find(|l| l.a.node != id && l.b.node != id)
        .unwrap();
    l.a.iface.addrs = vec!["10.8.8.1/24".into()];
    assert!(!diff_cmds(&t, &r).is_empty());
}
