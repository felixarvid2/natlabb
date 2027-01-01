use super::*;
use crate::model::{NodeKind, Service, Topology};

/// pc1, dns1 (intern), ext (utanför) och r1 mellan dem.
fn lab() -> (Topology, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let r = t.add_node(NodeKind::Router, [100.0, 0.0]);
    let dns = t.add_node(NodeKind::Pc, [200.0, 0.0]);
    let ext = t.add_node(NodeKind::Pc, [300.0, 0.0]);
    for (id, name) in [(pc, "pc1"), (r, "r1"), (dns, "dns1"), (ext, "ext")] {
        t.node_mut(id).unwrap().name = name.into();
    }
    for (a, b, ia, ib, addr_a, addr_b) in [
        (pc, r, "eth0", "eth0", "10.1.0.10/24", "10.1.0.1/24"),
        (dns, r, "eth0", "eth1", "10.2.0.53/24", "10.2.0.1/24"),
        (ext, r, "eth0", "eth2", "203.0.113.53/24", "203.0.113.1/24"),
    ] {
        let l = t.add_link(a, b);
        let link = t.links.iter_mut().find(|x| x.id == l).unwrap();
        for (end, name, addr) in [(&mut link.a, ia, addr_a), (&mut link.b, ib, addr_b)] {
            end.iface.name = name.into();
            end.iface.addrs = vec![addr.into()];
        }
    }
    for id in [dns, ext] {
        t.node_mut(id).unwrap().ns.services.push(Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            dns_tls: Some(Box::new(DnsTls {
                dot: true,
                doh: true,
                canary: id == dns,
                ..DnsTls::default()
            })),
            ..Service::default()
        });
    }
    let n = t.node_mut(pc).unwrap();
    n.ns.nameservers = vec!["10.2.0.53".into()];
    n.ns.dns_via = DnsVia::Dot;
    let n = t.node_mut(r).unwrap();
    n.ns.forwarding = true;
    n.ns.dns_policy = Some(Box::new(DnsPolicy {
        server: "10.2.0.53".into(),
        block: true,
        redirect: true,
        doh_servers: Vec::new(),
    }));
    (t, pc, r, dns)
}

#[test]
fn vidarebefordraren_provar_certifikatet_mot_labbets_ca() {
    let (mut t, pc, _, _) = lab();
    let c = conf(&t, t.node(pc).unwrap());
    assert!(c.contains("address=\"10.2.0.53:853\""), "{c}");
    assert!(c.contains("subjectName=\"dns1.natlabb\""));
    assert!(c.contains(crate::webcert::CA_FILE) && c.contains("validateCertificates=true"));
    t.node_mut(pc).unwrap().ns.dns_via = DnsVia::Doh;
    let c = conf(&t, t.node(pc).unwrap());
    assert!(
        c.contains("10.2.0.53:443") && c.contains("dohPath=\"/dns-query\""),
        "{c}"
    );
    assert_eq!(resolv_servers(t.node(pc).unwrap()), ["127.0.0.1"]);
    t.node_mut(pc).unwrap().ns.dns_via = DnsVia::Plain;
    assert_eq!(resolv_servers(t.node(pc).unwrap()), ["10.2.0.53"]);
}

#[test]
fn servern_far_tls_http_och_kanariedoman() {
    let (t, _, _, dns) = lab();
    let n = t.node(dns).unwrap();
    let c = crate::dns::config(n, 0);
    for want in [
        "listen-on port 853 tls natlabb { any; };",
        "listen-on port 443 tls natlabb http natlabb-doh { any; };",
        "cert-file",
        "response-policy { zone \"natlabb.canary\"; }",
    ] {
        assert!(c.contains(want), "{want}\n{c}");
    }
    let files = crate::dns::files(n, 0);
    assert!(
        files
            .iter()
            .any(|(n, c)| n == CANARY_FILE && c.contains("use-application-dns.net CNAME ."))
    );
    assert!(crate::webcert::enabled(&n.ns.services[0]));
}

#[test]
fn reglerna_sparrar_och_styr_om() {
    let (t, _, r, _) = lab();
    let s = policy_script(&t, t.node(r).unwrap()).unwrap();
    assert!(s.contains("tcp dport 853"), "{s}");
    assert!(s.contains("ip daddr 10.2.0.53 accept"));
    // Bara den externa DoH-servern spärras, inte den egna.
    assert!(s.contains("ip daddr 203.0.113.53 tcp dport 443"), "{s}");
    assert!(!s.contains("ip daddr 10.2.0.53 tcp dport 443"));
    assert!(s.contains("dport 53") && s.contains("dnat ip to 10.2.0.53"));
}

#[test]
fn planen_tillats_och_andringar_slar_igenom() {
    let (t, _, _, _) = lab();
    let plan = crate::plan::build_plan(&t, &Default::default());
    let text: Vec<String> = plan.cmds().map(|c| c.argv.join(" ")).collect();
    assert!(text.iter().any(|x| x.contains(FWD_NAME)), "{text:#?}");
    assert!(text.iter().any(|x| x.contains("table inet natlabb_dnsp")));
    let mut forwarder = None;
    for c in plan.cmds() {
        let line = c.argv.join(" ");
        if line.contains(FWD_NAME) || line.contains(TABLE) || line.contains("natlabb-dns ") {
            crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{e}: {line}"));
        }
        if line.contains(FWD_NAME) {
            assert!(c.undo.is_some(), "{line}");
            forwarder = Some(c.argv.clone());
        }
    }
    // Annan katalog, annat namn och konfiguration som inte är base64 nekas.
    let good = forwarder.unwrap();
    let last = good.len() - 1;
    for (i, bad) in [
        (last, "$(rm)"),
        (last - 1, "/etc"),
        (last - 1, "/run/natlabb/dnsfwd/-x"),
        (last - 2, "x"),
    ] {
        let mut a = good.clone();
        a[i] = bad.into();
        assert!(crate::allow::check(&a).is_err(), "{a:?}");
    }
    // Reglerna skrivs om utan att routern byggs om.
    let mut new = t.clone();
    let r = new.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.dns_policy = None;
    let d = crate::plan::diff_plan(&t, &new, &Default::default());
    let text: Vec<String> = d.cmds().map(|c| c.argv.join(" ")).collect();
    assert!(
        text.iter().any(|x| x.contains("delete table inet natlabb_dnsp")),
        "{text:#?}"
    );
    assert!(!text.iter().any(|x| x.contains("netns del")), "{text:#?}");
}

#[test]
fn varningar_och_forsok() {
    let (mut t, pc, _, dns) = lab();
    let about_dot = |t: &Topology| problems(t).iter().any(|p| p.1.contains("ingen DNS-server där"));
    assert!(!about_dot(&t));
    t.node_mut(dns).unwrap().ns.services[0].dns_tls = None;
    assert!(about_dot(&t));
    t.node_mut(pc).unwrap().ns.nameservers.clear();
    assert!(problems(&t).iter().any(|p| p.1.contains("ingen namnserver")));

    let out = "table inet natlabb_dnsp {\n\tset dot {\n\t\ttype ipv4_addr\n\t\tflags dynamic\n\
        \t\telements = { 10.1.0.10 counter packets 3 bytes 180,\n\t\t\t     10.1.0.11 counter packets 1 bytes 60 }\n\t}\n\
        \tset vanlig {\n\t\ttype ipv4_addr\n\t\telements = { 10.1.0.10 counter packets 2 bytes 120 }\n\t}\n\
        \tchain forward {\n\t\ttcp dport 853 update @dot { ip saddr counter } reject\n\t}\n}\n";
    let a = parse_attempts(out);
    assert_eq!(a.len(), 3, "{a:?}");
    assert_eq!(
        (a[1].client.as_str(), a[1].kind, a[1].packets),
        ("10.1.0.11", "dot", 1)
    );
    assert_eq!(a[2].kind, "vanlig");
}

#[test]
fn gamla_labbfiler_ar_ofortandrade() {
    let mut t = Topology::default();
    t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("dns_via") && !json.contains("dns_tls") && !json.contains("dns_policy"));
}

/// dnsdist läser sin fil som ett program, så bara Nätlabbs egna rader går.
#[test]
fn bara_planens_konfiguration_nar_dnsdist() {
    let (mut t, pc, ..) = lab();
    let ok = |text: &str| start_args_ok(&[dir("pc1"), crate::services::base64(text)]);
    for via in [DnsVia::Dot, DnsVia::Doh] {
        t.node_mut(pc).unwrap().ns.dns_via = via;
        let good = conf(&t, t.node(pc).unwrap());
        assert!(good.contains("newServer"), "{good}");
        assert!(ok(&good), "{good}");
        for extra in [
            "os.execute(\"id\")\n",
            "setLocal(\"0.0.0.0:53\")\n",
            "newServer({address=\"10.0.0.1:853\", tls=\"openssl\", subjectName=\"a\"..os.execute(\"id\")})\n",
        ] {
            assert!(!ok(&format!("{good}{extra}")), "{extra}");
        }
        assert!(!ok(
            &good.replace("validateCertificates=true", "validateCertificates=false")
        ));
        assert!(!ok(&good.replacen("-- ", "--[[ ", 1)));
        assert!(!ok(&good.replacen('\n', "\nos.execute(\"id\")\n", 1)));
        assert!(!ok(&good.replace(":setUp()", ":setUp() os.execute(\"id\")")));
    }
}
