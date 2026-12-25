use super::*;
use crate::model::{Topology, VlanMode, Vxlan};
use crate::plan::cmd_line;
use crate::validate::validate as check;

fn named(t: &mut Topology, k: NodeKind, name: &str) -> NodeId {
    let id = t.add_node(k, [0.0, 0.0]);
    t.node_mut(id).unwrap().name = name.into();
    id
}

fn put(t: &mut Topology, id: NodeId, m: u32) {
    t.node_mut(id).unwrap().machine = Some(m);
}

fn opts() -> PlanOptions {
    PlanOptions {
        mark: Some("natlabb".into()),
        ..Default::default()
    }
}

fn two_machines() -> Topology {
    let mut t = Topology {
        local_address: "10.9.0.1".into(),
        ..Default::default()
    };
    t.machines.push(Machine {
        id: 1,
        name: "labb2".into(),
        address: "10.9.0.2".into(),
        ssh: "tekniker@10.9.0.2".into(),
    });
    t
}

/// pc1 och sw1 här, pc2 på labb2; kabeln sw1 till pc2 går mellan datorerna.
fn lab() -> (Topology, crate::model::LinkId) {
    let mut t = two_machines();
    let pc1 = named(&mut t, NodeKind::Pc, "pc1");
    let sw = named(&mut t, NodeKind::Switch, "sw1");
    let pc2 = named(&mut t, NodeKind::Pc, "pc2");
    put(&mut t, pc2, 1);
    let l1 = t.add_link(pc1, sw);
    let l2 = t.add_link(sw, pc2);
    t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
    t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
    (t, l2)
}

fn on_machine(p: &Plan, m: u32) -> Vec<String> {
    p.cmds()
        .filter(|c| c.machine == Some(m))
        .map(|c| cmd_line(&c.argv))
        .collect()
}

fn allowed(p: &Plan) {
    for c in p.cmds() {
        crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{}: {e}", cmd_line(&c.argv)));
    }
}

#[test]
fn en_kabel_mellan_datorer_blir_en_vxlan_i_vardera_anden() {
    let (t, l) = lab();
    let p = plan::build_plan(&t, &opts());
    let (here, there) = (on_machine(&p, LOCAL), on_machine(&p, 1));
    assert!(p.cmds().all(|c| c.machine.is_some()));
    let vni = VNI_BASE + l;
    let tunnel = format!("mtu 1450 type vxlan id {vni} dstport 14789 local 10.9.0.1 remote 10.9.0.2");
    assert!(here.iter().any(|c| c.ends_with(&tunnel)), "{here:#?}");
    let far = format!(
        "ip link add name eth0 netns pc2 mtu 1450 type vxlan id {vni} dstport 14789 local 10.9.0.2 remote 10.9.0.1"
    );
    assert!(there.contains(&far), "{there:#?}");
    // Vardera datorn får bara sina egna namnrymder och gränssnitt.
    let inne = |c: &String| c.contains("netns pc2") || c.contains("exec pc2");
    assert!(!here.iter().any(inne), "{here:#?}");
    assert!(
        there.iter().all(|c| !c.contains("pc1") && !c.contains("sw1")),
        "{there:#?}"
    );
    assert!(there.iter().any(|c| c.contains("addr add 10.0.0.2/24")));
    assert!(here.iter().any(|c| c.contains("master sw1")));
    allowed(&p);
}

#[test]
fn delningen_ger_datorernas_delar_och_kablarna_mellan_dem() {
    let (t, l) = lab();
    let (parts, cables) = split(&t);
    assert_eq!(parts.len(), 2);
    assert_eq!((parts[0].machine, parts[0].nodes.len()), (LOCAL, 2));
    assert_eq!((parts[1].machine, parts[1].nodes.len()), (1, 1));
    assert_eq!(parts[1].links, vec![l]);
    let want = Cross {
        link: l,
        vni: VNI_BASE + l,
        a: LOCAL,
        b: 1,
    };
    assert_eq!(cables, vec![want]);
}

#[test]
fn en_dator_utan_annat_val_bygger_som_forut() {
    let (mut t, _) = lab();
    for n in &mut t.nodes {
        n.machine = None;
    }
    let mut plain = t.clone();
    plain.machines.clear();
    plain.local_address.clear();
    assert_eq!(plan::build_plan(&t, &opts()), plan::build_plan(&plain, &opts()));
    assert!(
        plan::build_plan(&plain, &opts())
            .cmds()
            .all(|c| c.machine.is_none())
    );
    let json = plain.to_json().unwrap();
    assert!(
        !json.contains("\"machine") && !json.contains("local_address"),
        "{json}"
    );
}

#[test]
fn nedrivningen_tar_bort_varje_ande_pa_sin_dator() {
    let (t, _) = lab();
    let p = plan::teardown_plan(&t);
    let (here, there) = (on_machine(&p, LOCAL), on_machine(&p, 1));
    assert!(there.iter().any(|c| c == "ip netns del pc2"), "{there:#?}");
    assert!(there.iter().all(|c| !c.contains("pc1") && !c.contains("sw1")));
    assert!(
        !here
            .iter()
            .any(|c| c.contains("netns del pc2") || c.contains("exec pc2"))
    );
    assert!(here.iter().any(|c| c.starts_with("ip link del sw1")), "{here:#?}");
    allowed(&p);
}

#[test]
fn en_flyttad_nod_rivs_pa_den_ena_och_byggs_pa_den_andra() {
    let (old, _) = lab();
    let mut new = old.clone();
    let pc1 = new.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
    put(&mut new, pc1, 1);
    let p = plan::diff_plan(&old, &new, &opts());
    let (here, there) = (on_machine(&p, LOCAL), on_machine(&p, 1));
    assert!(here.contains(&"ip netns del pc1".to_string()), "{here:#?}");
    assert!(there.contains(&"ip netns add pc1".to_string()), "{there:#?}");
    assert!(!there.iter().any(|c| c == "ip netns add pc2"));
    allowed(&p);
}

#[test]
fn nya_adresser_bygger_om_bara_kabeln_mellan_datorerna() {
    let (old, _) = lab();
    let mut new = old.clone();
    new.machines[0].address = "10.9.0.3".into();
    let p = plan::diff_plan(&old, &new, &opts());
    let here = on_machine(&p, LOCAL);
    assert!(here.iter().any(|c| c.contains("remote 10.9.0.3")), "{here:#?}");
    assert!(!p.cmds().any(|c| cmd_line(&c.argv).contains("netns add")));
}

#[test]
fn en_mall_har_bygger_ingenting_av_sitt_pa_den_andra_datorn() {
    for template in crate::templates::all() {
        let mut t = (template.build)();
        t.machines = two_machines().machines;
        t.local_address = "10.9.0.1".into();
        let far = named(&mut t, NodeKind::Pc, "fjarran");
        put(&mut t, far, 1);
        let p = plan::build_plan(&t, &opts());
        for c in on_machine(&p, 1) {
            assert!(c.contains("fjarran"), "{}: {c}", template.id);
        }
        for c in on_machine(&p, LOCAL) {
            assert!(!c.contains("fjarran"), "{}: {c}", template.id);
        }
        for c in on_machine(&plan::teardown_plan(&t), 1) {
            assert!(c.contains("fjarran"), "{}: {c}", template.id);
        }
    }
}

#[test]
fn varje_mall_delad_i_tva_halvor_ger_tillatna_kommandon() {
    let mut split_ones = 0;
    for template in crate::templates::all() {
        let mut t = (template.build)();
        t.machines = two_machines().machines;
        t.local_address = "10.9.0.1".into();
        let ids: Vec<NodeId> = t.nodes.iter().map(|n| n.id).collect();
        for id in ids.iter().skip(ids.len() / 2) {
            put(&mut t, *id, 1);
        }
        if check(&t).iter().any(|p| p.severity == Severity::Error) {
            continue;
        }
        split_ones += 1;
        allowed(&plan::build_plan(&t, &opts()));
        allowed(&plan::teardown_plan(&t));
    }
    assert!(split_ones > 0);
}

#[test]
fn ssh_mal_som_kunde_bli_flaggor_eller_skalkod_nekas() {
    for ok in [
        "labb2",
        "tekniker@10.9.0.2",
        "a.b-c_d@host.local",
        "root@[fd00::1]",
    ] {
        assert!(valid_target(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "-oProxyCommand=id",
        "user@-host",
        "-l@host",
        "a b",
        "host;id",
        "host$(id)",
        "host`id`",
        "a@b@c",
        "@host",
        "host\n",
        "a=b",
    ] {
        assert!(valid_target(bad).is_err(), "{bad:?}");
        assert!(ssh_command(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn ssh_fragar_aldrig_och_kor_sudo_utan_losenord() {
    let a = ssh_args("t@h");
    let end = a.iter().position(|x| x == "--").unwrap();
    assert_eq!(a[end + 1..], ["t@h", "sudo", "-n", "natlabb", "helper"]);
    assert!(a[..end].contains(&"BatchMode=yes".to_string()));
    assert!(!a.iter().any(|x| x.contains("StrictHostKeyChecking")));
}

fn errors(t: &Topology) -> String {
    check(t)
        .into_iter()
        .filter(|p| p.severity == Severity::Error)
        .map(|p| p.message)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn det_som_inte_gar_att_dela_nekas() {
    let (t, l) = lab();
    assert_eq!(errors(&t), "");
    assert!(
        check(&t)
            .iter()
            .any(|p| p.link == Some(l) && p.message.contains("MTU 1450"))
    );

    let mut a = t.clone();
    a.local_address.clear();
    assert!(errors(&a).contains("den här datorns adress"), "{}", errors(&a));

    let mut b = t.clone();
    b.machines[0].ssh = "-oProxyCommand=id".into();
    assert!(errors(&b).contains("ssh-målet"));

    // Två kablar i ett bond över datorgränsen.
    let mut c = t.clone();
    let (sw, pc2) = {
        let l = c.link(l).unwrap();
        (l.a.node, l.b.node)
    };
    let second = c.add_link(sw, pc2);
    for id in [l, second] {
        c.link_mut(id).unwrap().bond = Some(crate::bond::BondMode::Lacp);
    }
    assert!(errors(&c).contains("länkaggregering"), "{}", errors(&c));

    let mut d = t.clone();
    let vm = named(&mut d, NodeKind::Vm, "vm1");
    put(&mut d, vm, 1);
    assert!(errors(&d).contains("virtuella maskiner"));

    let mut e = t.clone();
    let sw1 = e.nodes.iter().find(|n| n.name == "sw1").unwrap().id;
    e.node_mut(sw1).unwrap().switch.vxlans = vec![Vxlan {
        vni: VNI_BASE + 1,
        local: "10.0.0.1".into(),
        remote: "10.0.0.2".into(),
        ..Default::default()
    }];
    assert!(errors(&e).contains("reserverat"));
}

#[test]
fn en_trunk_bar_sina_vlan_genom_tunneln() {
    let (mut t, l) = lab();
    t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
    let here = on_machine(&plan::build_plan(&t, &opts()), LOCAL);
    assert!(
        here.iter()
            .any(|c| c.starts_with("bridge vlan add") && c.contains("vid 20"))
    );
}

#[test]
fn fragor_gar_till_nodens_dator() {
    let (mut t, _) = lab();
    let far = named(&mut t, NodeKind::Switch, "bsw");
    put(&mut t, far, 1);
    let r = Routes::of(&[&t]);
    let route = |a: &[&str]| r.route(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(route(&["ip", "netns", "exec", "pc2", "ping", "10.0.0.1"]), 1);
    assert_eq!(route(&["ip", "netns", "exec", "pc1", "ping", "10.0.0.2"]), LOCAL);
    assert_eq!(route(&["ip", "-n", "pc2", "-j", "link", "show"]), 1);
    assert_eq!(route(&["ovs-ofctl", "dump-flows", "bsw"]), 1);
    assert_eq!(route(&["ip", "netns", "list"]), LOCAL);
    // Tjänsternas frågor går på nodens nummer.
    for n in &t.nodes {
        let m = n.machine.unwrap_or(LOCAL);
        for argv in [
            crate::rstpd::show_argv(n.id),
            crate::lldp::show_argv(n.id),
            crate::snoop::show_argv(n.id),
        ] {
            assert_eq!(r.route(&argv), m, "{argv:?}");
            // Programmet kan ligga någon annanstans på den andra datorn.
            let sent = outgoing(argv.clone());
            assert!(!sent.contains(&crate::rstpd::exe()), "{sent:?}");
            assert_eq!(incoming(sent), argv);
        }
    }
    let v = on(1, &["ip".to_string()]);
    assert_eq!(untag(&v), (Some(1), &v[2..]));
    assert!(crate::allow::check(&v).is_err(), "markören får aldrig köras");
}

#[test]
fn vanliga_ssh_fel_forklaras() {
    assert!(explain("Permission denied (publickey).").contains("ssh-copy-id"));
    assert!(explain("sudo: a password is required").contains("sudoers"));
    assert!(explain("bash: natlabb: command not found").contains("samma version"));
    let missing = "kunde inte starta hjälpprocessen: No such file or directory (os error 2)";
    assert!(explain(missing).contains("openssh-client"));
    assert_eq!(explain("annat"), "annat");
}

#[test]
fn en_ai_flyttar_enheter_men_ser_inga_ssh_mal() {
    let (mut t, _) = lab();
    let edit = |name: &str, machine: Option<&str>| crate::control::Edit::AssignMachine {
        name: name.into(),
        machine: machine.map(String::from),
    };
    crate::control::apply_edit(&mut t, &edit("pc1", Some("labb2"))).unwrap();
    assert_eq!(t.nodes[0].machine, Some(1));
    crate::control::apply_edit(&mut t, &edit("pc1", None)).unwrap();
    assert_eq!(t.nodes[0].machine, None);
    let e = crate::control::apply_edit(&mut t, &edit("pc1", Some("nej@dator"))).unwrap_err();
    assert!(e.to_string().contains("labb2"), "{e}");
    let r = crate::control::machines_reply(&t);
    let data = r.data.to_string();
    assert!(data.contains("pc2") && !data.contains("tekniker"), "{data}");
}

#[test]
fn forhandsgranskningen_sager_vilken_dator() {
    let (t, _) = lab();
    let p = crate::preview::preview(None, &t, &opts(), None, None);
    let text = p.to_text(true);
    assert!(
        text.contains("# på labb2") && text.contains("# på den här datorn"),
        "{text}"
    );
}

/// Namnrymden ett kommando arbetar i eller med.
fn space(argv: &[String]) -> Option<&str> {
    let at = |i: usize| argv.get(i).map(String::as_str);
    if at(0) != Some("ip") {
        return None;
    }
    match (at(1), at(2)) {
        (Some("netns"), Some("exec" | "add" | "del")) => at(3),
        (Some("-n" | "-netns"), _) => at(2),
        _ => None,
    }
}

/// Varje mall, delad på två datorer: inget kommando får röra en namnrymd som
/// ligger på den andra datorn, varken vid bygge eller rivning.
#[test]
fn mallarna_delade_haller_sig_till_sin_dator() {
    let mut tried = 0;
    for tpl in crate::templates::all() {
        for odd in [0, 1] {
            let mut t = (tpl.build)();
            t.local_address = "192.0.2.1".into();
            t.machines = vec![Machine {
                id: 1,
                name: "b".into(),
                address: "192.0.2.2".into(),
                ssh: "u@b".into(),
            }];
            let ids: Vec<NodeId> = t.nodes.iter().map(|n| n.id).collect();
            for id in ids.iter().filter(|id| *id % 2 == odd) {
                t.node_mut(*id).unwrap().machine = Some(1);
            }
            let mut out = Vec::new();
            validate(&t, &mut out);
            if !used(&t) || out.iter().any(|p| p.severity == Severity::Error) {
                continue;
            }
            tried += 1;
            let home: HashMap<&str, u32> = t
                .nodes
                .iter()
                .filter(|n| n.creates_netns())
                .map(|n| (n.name.as_str(), n.machine.unwrap_or(LOCAL)))
                .collect();
            for (what, plan) in [
                ("bygge", plan::build_plan(&t, &opts())),
                ("rivning", plan::teardown_plan(&t)),
            ] {
                for c in plan.cmds() {
                    let m = c.machine.expect("märkt");
                    if let Some(at) = space(&c.argv).and_then(|s| home.get(s)) {
                        assert_eq!(*at, m, "{} {what}: {:?}", tpl.id, c.argv);
                    }
                    // Switcharna ligger i datorns egen namnrymd, och tjänsterna går på numret.
                    let id = service_node(&c.argv);
                    for n in t
                        .nodes
                        .iter()
                        .filter(|n| Some(n.id) == id || n.kind.is_switch() && c.argv.contains(&n.name))
                    {
                        assert_eq!(n.machine.unwrap_or(LOCAL), m, "{} {what}: {:?}", tpl.id, c.argv);
                    }
                }
            }
        }
    }
    assert!(tried > 40, "{tried}");
}

/// CA:n finns bara där webbservern ligger, och nycklarna skapas per dator.
#[test]
fn certifikat_och_dnssec_haller_ihop() {
    let mut t = Topology {
        local_address: "192.0.2.1".into(),
        machines: vec![Machine {
            id: 1,
            name: "b".into(),
            address: "192.0.2.2".into(),
            ssh: "u@b".into(),
        }],
        ..Default::default()
    };
    let web = named(&mut t, NodeKind::Pc, "web1");
    let web2 = named(&mut t, NodeKind::Pc, "web2");
    let pc = named(&mut t, NodeKind::Pc, "pc1");
    for id in [web, web2] {
        t.node_mut(id).unwrap().ns.services.push(crate::model::Service {
            https: true,
            ..Default::default()
        });
    }
    put(&mut t, pc, 1);
    let check = |t: &Topology| {
        let mut out = Vec::new();
        validate(t, &mut out);
        out
    };
    let p = check(&t);
    assert!(!p.iter().any(|p| p.severity == Severity::Error), "{p:?}");
    assert!(p.iter().any(|p| p.message.starts_with("pc1: litar inte")));
    let plan = plan::build_plan(&t, &opts());
    let far: Vec<_> = plan.cmds().filter(|c| c.machine == Some(1)).collect();
    assert!(!far.iter().any(|c| c.argv.contains(&"natlabb-trust".to_string())));
    assert!(
        plan.cmds()
            .any(|c| c.machine == Some(LOCAL) && c.argv.contains(&"natlabb-trust".to_string()))
    );
    put(&mut t, web2, 1);
    assert!(errors(&t).contains("HTTPS och IPsec med certifikat"));
    // DNSSEC på samma sätt.
    let (mut t, _) = lab();
    let dns = |t: &mut Topology, name: &str, sign: bool| {
        let id = named(t, NodeKind::Pc, name);
        t.node_mut(id).unwrap().ns.services.push(crate::model::Service {
            kind: crate::model::ServiceKind::Dns,
            engine: crate::model::ServiceEngine::Bind9,
            zones: if sign {
                vec![crate::model::Zone {
                    name: "lab.test".into(),
                    ..Default::default()
                }]
            } else {
                Vec::new()
            },
            dnssec_sign: sign,
            dnssec_validate: !sign,
            ..Default::default()
        });
        id
    };
    dns(&mut t, "ns1", true);
    let r = dns(&mut t, "res1", false);
    assert!(!errors(&t).contains("DNSSEC"));
    put(&mut t, r, 1);
    assert!(errors(&t).contains("DNSSEC"));
}
