//! Färdiga topologier som motsvarar labbarna.

use crate::bond::{self, BondMode};
use crate::labbtest::LabTest;
use crate::model::{
    Account, Appliance, Auto6, Backend, DhcpRelay, DhcpServer, DnsRecord, DnsRecordKind, Dot1x, EapLogin,
    FirewallAction, FirewallProto, FirewallRule, FirewallZone, ForwardPort, Iface, IpsecAuth, LinkId,
    MacAccount, Mirror, MirrorDirection, MirrorSource, NodeId, NodeKind, PortNac, PortSecurity,
    PortSecurityAction, RaServer, Route, Service, ServiceEngine, ServiceKind, SubIface, Topology, VlanMode,
    Vxlan, Zone,
};
use crate::qos::{Qos, QosClass, QosMatch, QosProto};
use crate::uppdrag::Check;

pub struct Template {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub build: fn() -> Topology,
}

pub fn all() -> Vec<Template> {
    vec![
        Template {
            id: "01a",
            title: "Labb 01A – Ett första virtuellt nät",
            description: "Två datorer kopplade till en switch i samma nät.",
            build: lab_01a,
        },
        Template {
            id: "01b",
            title: "Labb 01B – VLAN och routing",
            description: "Open vSwitch med två VLAN och en router mellan dem.",
            build: lab_01b,
        },
        Template {
            id: "02a",
            title: "Labb 02A – VXLAN mellan två värdar",
            description: "Två värdar med en VXLAN-tunnel som binder ihop varsin dator.",
            build: lab_02a,
        },
        Template {
            id: "vm",
            title: "Koppla in en riktig VM",
            description: "En switch med en dator och ett TAP-gränssnitt för en riktig VM.",
            build: lab_vm,
        },
        Template {
            id: "mikrotik",
            title: "Labb: MikroTik mellan två nät",
            description: "En riktig RouterOS i en virtuell maskin routar mellan en dator och en vanlig router med en dator bakom. Kräver QEMU och den hämtade CHR-avbilden.",
            build: lab_mikrotik,
        },
        Template {
            id: "dhcp",
            title: "Labb: DHCP och relä",
            description: "Routern delar ut adresser i VLAN 10, och en separat DHCP-server når VLAN 20 genom ett relä.",
            build: lab_dhcp,
        },
        Template {
            id: "nordvik",
            title: "Nordvik – M-1 till M-3",
            description: "Hela Nordviks nät: VLAN i Göteborg, router på en pinne och VXLAN till Borås.",
            build: nordvik,
        },
        Template {
            id: "containrar",
            title: "Containrar på en switch",
            description: "Två Alpine-containrar, en nginx-container och en dator på en Linuxbrygga (Docker eller Podman).",
            build: containrar,
        },
        Template {
            id: "kubernetes",
            title: "Kubernetes-kluster med k3s",
            description: "En server och två agenter på en switch, en router och en klient som når en webbapp i klustret (Docker eller Podman).",
            build: kubernetes,
        },
        Template {
            id: "kubernetes-appar",
            title: "Kubernetes: Ingress, regler och lagring",
            description: "En server med tre appar: en webbapp på ett värdnamn, en databas med volym som bara webbappen får nå, och en app som nekas (Docker eller Podman).",
            build: kubernetes_appar,
        },
        Template {
            id: "kubernetes-ha",
            title: "Kubernetes med tre servrar",
            description: "Tre servrar med etcd och en agent: klustret fungerar även när en server stannar. Behöver ungefär 4 GB minne (Docker eller Podman).",
            build: kubernetes_ha,
        },
        Template {
            id: "webbserver",
            title: "Webbserver på en switch",
            description: "En dator med webbserver och en klient på samma switch, nät 10.30.0.0/24.",
            build: webbserver,
        },
        Template {
            id: "lastbalanserare",
            title: "Lastbalanserade webbservrar",
            description: "Två webbservrar bakom en lastbalanserare och en klient på samma switch, nät 10.40.0.0/24.",
            build: lastbalanserare,
        },
        Template {
            id: "proxyserver",
            title: "Proxyserver på en switch",
            description: "En proxyserver, en webbserver och en klient på samma switch, nät 10.55.0.0/24.",
            build: proxyserver,
        },
        Template {
            id: "epost",
            title: "E-post mellan två domäner",
            description: "Två e-postservrar, en DNS-server med MX-poster och en klient på samma switch, nät 10.45.0.0/24.",
            build: epost,
        },
        Template {
            id: "brandvagg",
            title: "Brandvägg med DMZ",
            description: "En brandvägg med ett innernät och en DMZ, en webbserver i DMZ och en klient.",
            build: brandvagg,
        },
        Template {
            id: "vpn",
            title: "VPN mellan två kontor",
            description: "Två VPN-gateways med en dator bakom var sin och en WireGuard-tunnel mellan gatewayerna.",
            build: vpn,
        },
        Template {
            id: "ipsec-certifikat",
            title: "IPsec med certifikat",
            description: "Två kontor med en IPsec-tunnel där gatewayerna loggar in med certifikat från labbets egen CA.",
            build: ipsec_certifikat,
        },
        Template {
            id: "zerotrust",
            title: "Zero trust med åtkomstgateway",
            description: "En anställd, en gäst och en administratör i samma nät, men bara rätt person på rätt dator kommer in i Intranät och Lön.",
            build: zerotrust,
        },
        Template {
            id: "waf",
            title: "Webbrandvägg framför webbservrar",
            description: "En dator, en webbrandvägg och två webbservrar: provbegäranden stoppas, och falsklarm stängs av en regel i taget.",
            build: waf,
        },
        Template {
            id: "doh",
            title: "Krypterad DNS på företaget",
            description: "Företagets dator frågar över DoT, och routern spärrar krypterad DNS utåt och styr om all annan DNS till den egna servern.",
            build: doh,
        },
        Template {
            id: "gastnat",
            title: "Gästnät med inloggningsportal",
            description: "Kontor och gästnät på samma router: gästen når bara ut efter en besökskod, och aldrig kontoret.",
            build: gastnat,
        },
        Template {
            id: "overvakning",
            title: "Övervakning med SNMP",
            description: "En övervakning som larmar när en router eller dator slutar svara eller en länk går ner.",
            build: overvakning,
        },
        Template {
            id: "portsecurity",
            title: "Port security på en switch",
            description: "Två datorer på en switch där varje port bara får använda en MAC-adress.",
            build: portsecurity,
        },
        Template {
            id: "raguard",
            title: "RA Guard: en router på fel port",
            description: "En felkopplad router delar ut fel IPv6-nät. RA Guard på switchen stoppar den. Kräver paketet dnsmasq.",
            build: raguard,
        },
        Template {
            id: "span",
            title: "Portspegling till en IDS",
            description: "En switch speglar två datorers trafik till en IDS som lyssnar på en egen port.",
            build: span,
        },
        Template {
            id: "dot1x",
            title: "802.1X med RADIUS",
            description: "En switch där portarna kräver inloggning: en RADIUS-server, en dator med rätt lösenord och en med fel.",
            build: dot1x,
        },
        Template {
            id: "natatkomst",
            title: "Nätåtkomst efter användare",
            description: "802.1X lägger datorn i användarens VLAN, en skrivare loggar in på sin MAC-adress och en okänd dator hamnar i gäst-VLAN.",
            build: natatkomst,
        },
        Template {
            id: "aaa",
            title: "Administratörsinloggning med TACACS+",
            description: "Två routrar där inloggning över SSH prövas mot en TACACS+-server: gruppen admin får göra allt, gruppen drift bara titta.",
            build: aaa_login,
        },
        Template {
            id: "macsec",
            title: "MACsec – krypterade kablar",
            description: "Två switchar med en krypterad trunk för två VLAN, och två routrar med en krypterad länk till en server.",
            build: macsec,
        },
        Template {
            id: "automation",
            title: "Automation med NETCONF och RESTCONF",
            description: "Två routrar och en switch som går att läsa och ändra med NETCONF, RESTCONF, gNMI och Terraform.",
            build: automation,
        },
        Template {
            id: "bond",
            title: "Länkaggregering med LACP",
            description: "Två switchar med två kablar i ett LACP-bond och en server med två kablar i aktiv/reserv. Dra ur en kabel och se att trafiken fortsätter.",
            build: lankaggregering,
        },
        Template {
            id: "mlag",
            title: "Länkaggregering mot två switchar",
            description: "En server med LACP till två switchar som uppträder som en, och en dator på varje switch. Dra ur en kabel och se att trafiken fortsätter.",
            build: tva_switchar,
        },
        Template {
            id: "stp",
            title: "Spanning tree i en triangel",
            description: "Tre switchar i en ring med STP: en port spärras, och går en kabel sönder öppnas den igen.",
            build: spanning_tree,
        },
        Template {
            id: "foretagsnat",
            title: "Företagsnät",
            description: "Ett helt företagsnät: Linux-router med NAT mot internet, IDS, brandvägg med DMZ (lastbalanserare och två webbservrar), DNS, databas, proxy och VPN till ett filialkontor.",
            build: foretagsnat,
        },
        Template {
            id: "dualstack",
            title: "Dual stack",
            description: "Två routrar med IPv4 och IPv6, där datorerna får sina IPv6-adresser med SLAAC.",
            build: dualstack,
        },
        Template {
            id: "ospf",
            title: "OSPF med tre routrar",
            description: "Tre routrar i en triangel som lär sig varandras nät med OSPF, och en dator bakom två av dem.",
            build: ospf,
        },
        Template {
            id: "tvaisp",
            title: "Två internetleverantörer",
            description: "En router med två internetlänkar, hälsokontroll och automatisk växling, och en regel som väljer länk efter port.",
            build: two_isps,
        },
        Template {
            id: "policyrouting",
            title: "Policybaserad routing på kontoret",
            description: "Webben går den snabba internetlänken och säkerhetskopiorna den långsamma, telnet kastas.",
            build: policy_office,
        },
        Template {
            id: "isis",
            title: "IS-IS med två areor",
            description: "Tre routrar med IS-IS: nivå 1 och 2, och en router som bara får en standardrutt. Kräver paketet frr.",
            build: isis,
        },
        Template {
            id: "multicast",
            title: "Multicast med PIM",
            description: "Tre routrar med OSPF och PIM-SM, en switch med IGMP snooping, en sändare och tre datorer. Kräver paketet frr.",
            build: multicast_pim,
        },
        Template {
            id: "spineleaf",
            title: "Spine och leaf med EVPN",
            description: "Två spine- och tre leaf-routrar med BGP EVPN och VXLAN, och två L2-nät över olika leafs. Kräver paketet frr.",
            build: spine_leaf,
        },
        Template {
            id: "l3vpn",
            title: "MPLS L3VPN för två kunder",
            description: "Operatörsnät med två PE-routrar och en P-router, LDP och VPNv4. Två kunder använder samma adresser. Kräver paketet frr.",
            build: l3vpn,
        },
        Template {
            id: "segmentrouting",
            title: "Segment Routing med L3VPN",
            description: "Operatörsnät med två vägar och OSPF med Segment Routing i stället för LDP. En SR-policy skickar den ena kunden den längre vägen. Kräver paketet frr.",
            build: segment_routing,
        },
        Template {
            id: "prefixdelegering",
            title: "IPv6-prefix från leverantören (DHCPv6-PD)",
            description: "Leverantören ger kundens router ett /56. Routern ger varje LAN ett eget /64, och datorerna får sina adresser själva.",
            build: prefix_delegation,
        },
        Template {
            id: "srv6",
            title: "SRv6: styrd väg och L3VPN",
            description: "Operatörsnät med IPv6 där vägen skrivs som adresser i paketet. Två kontor i samma VPN, och trafiken mellan dem styrs den längre vägen. Kräver inget FRR.",
            build: srv6,
        },
        Template {
            id: "spineleaf-gateway",
            title: "EVPN med distribuerad gateway",
            description: "Som spine och leaf, men varje leaf är gateway: samma adress och MAC överallt, routing mellan L2-näten utan central router. Kräver paketet frr.",
            build: spine_leaf_gateway,
        },
        Template {
            id: "nat64",
            title: "NAT64 och DNS64",
            description: "En dator med bara IPv6 når en server med bara IPv4 på namn, genom DNS64 och NAT64. Kräver tayga och bind9.",
            build: nat64,
        },
        Template {
            id: "vrrp",
            title: "Redundant gateway",
            description: "Två routrar som delar en virtuell gatewayadress med VRRP, två datorer och ett nät bakom en uppströmsrouter.",
            build: vrrp,
        },
        Template {
            id: "eigrp",
            title: "EIGRP i en triangel",
            description: "Tre routrar i en triangel med EIGRP och en dator på varje sida, så att man ser hur vägen kopplar om.",
            build: eigrp,
        },
        Template {
            id: "hsrp",
            title: "Redundant gateway med HSRP",
            description: "Två routrar som delar en gateway med HSRP som på Cisco, två datorer och ett nät bakom en uppströmsrouter.",
            build: hsrp,
        },
        Template {
            id: "ad",
            title: "Active Directory med Samba",
            description: "En domänkontrollant, en filserver i domänen och två datorer. Bara användaren i gruppen larare kommer åt utdelningen prov. Kräver paketen samba, winbind och krb5-user.",
            build: ad,
        },
        Template {
            id: "gre",
            title: "GRE-tunnel mellan två kontor",
            description: "Två kontorsroutrar och en leverantör mellan dem. En GRE-tunnel bär OSPF mellan kontorens nät. Kräver paketet frr.",
            build: gre,
        },
        Template {
            id: "dmvpn",
            title: "DMVPN med ett nav och tre kontor",
            description: "Ett nav och tre kontor bakom en leverantör. Kontoren registrerar sig hos navet och skickar sedan direkt till varandra. OSPF går i tunneln. Kräver paketet frr.",
            build: dmvpn,
        },
        Template {
            id: "sdwan",
            title: "SD-WAN: huvudkontor och två filialer",
            description: "Tre kontor med Internet och MPLS. Krypterade tunnlar (WireGuard) och vägval efter uppmätt förlust, fördröjning och jitter. Kräver paketet wireguard-tools.",
            build: sdwan,
        },
        Template {
            id: "bgp",
            title: "BGP mellan två AS",
            description: "Två routrar i var sitt autonomt system som utbyter sina nät med eBGP, och en dator bakom varje.",
            build: bgp,
        },
        Template {
            id: "rpki",
            title: "RPKI: en felaktig BGP-annonsering",
            description: "Ett AS annonserar en del av ett annat AS:s nät. Med RPKI nekar operatören den felaktiga rutten, utan RPKI hamnar trafiken fel. Kräver paketen frr, frr-rpki-rtrlib och stayrtr.",
            build: rpki,
        },
        Template {
            id: "qos",
            title: "QoS: telefoni före nedladdning",
            description: "En router med QoS på en kabel på 10 Mbit/s: samtalen går före när en dator laddar ner.",
            build: qos_telefoni,
        },
        Template {
            id: "telefoni",
            title: "IP-telefoni: två kontor",
            description: "Telefonväxel, fyra IP-telefoner med röst-VLAN, datorer bakom telefonerna och QoS över en smal WAN-länk.",
            build: telefoni,
        },
        Template {
            id: "iot",
            title: "IoT-nät med MQTT",
            description: "Sensorer och styrdon i ett eget VLAN bakom en brandvägg. De når bara mäklaren, över TLS. En rörelsesensor tänder en lampa. Kräver paketet mosquitto.",
            build: iot,
        },
        Template {
            id: "industri",
            title: "Industrinät med Modbus",
            description: "Kontor, DMZ med historikserver, driftnät med operatörspanel och ett styrnät med två styrenheter. En brandvägg skiljer dem åt och ett Modbusfilter släpper bara läsning från DMZ.",
            build: industri,
        },
        Template {
            id: "trafik",
            title: "Trafik: kontor över en smal WAN-länk",
            description: "Samtal, webb, nedladdning och säkerhetskopiering samtidigt över 2 Mbit/s, med QoS på routrarna.",
            build: trafik,
        },
        Template {
            id: "flode",
            title: "Flödesanalys med NetFlow",
            description: "Kontoret och huvudkontoret: routern skickar NetFlow till en insamlare, och fönstret Flöden visar vem som pratar med vem.",
            build: flode,
        },
        Template {
            id: "siem",
            title: "SIEM: upptäck och utred",
            description: "Ett litet företag med brandvägg, IDS, webbserver, RADIUS och ett SIEM som samlar loggarna. Uppgiften är att utlösa två larm och utreda dem.",
            build: siem,
        },
        Template {
            id: "matvarden",
            title: "Mätvärden med Prometheus och Grafana",
            description: "Två routrar med OSPF, en switch och tre datorer: Prometheus samlar mätvärden och larmar, Grafana visar dem.",
            build: matvarden,
        },
        Template {
            id: "tradlost",
            title: "Trådlöst nät",
            description: "En accesspunkt med WPA2 och två trådlösa datorer som får adress med DHCP.",
            build: tradlost,
        },
        Template {
            id: "tradlost-kontor",
            title: "Trådlöst kontor: roaming och gästnät",
            description: "Två accesspunkter med ett kontorsnät (VLAN 10) och ett gästnät (VLAN 20, bara internet) och en dator som byter mellan dem.",
            build: tradlost_kontor,
        },
        Template {
            id: "wifi-foretag",
            title: "Trådlöst på företaget: konto och VLAN",
            description: "WPA3-Enterprise mot en RADIUS-server: anställda och gäster hamnar i olika VLAN efter kontot.",
            build: wifi_foretag,
        },
        Template {
            id: "pppoe",
            title: "PPPoE mot en leverantör",
            description: "En kundrouter ringer upp hos en leverantör med PPPoE och når en server bakom den.",
            build: pppoe,
        },
        Template {
            id: "qinq",
            title: "QinQ: två kunder i ett operatörsnät",
            description: "Två kunder använder samma VLAN 10 genom samma operatör, åtskilda av yttre taggar.",
            build: qinq,
        },
        Template {
            id: "mstp",
            title: "MSTP: två VLAN på var sin väg",
            description: "Tre switchar i en ring där VLAN 10 och VLAN 20 går olika vägar.",
            build: mstp,
        },
        Template {
            id: "acl",
            title: "Access-listor: bara webben släpps fram",
            description: "Ett kontor, ett gästnät och en webbserver bakom en router med tillståndslösa access-listor.",
            build: acl,
        },
    ]
}

/// Mallens labbtester, utan egna namn så att texten följer språket.
fn tests(t: &mut Topology, checks: Vec<Check>) {
    t.tests = checks
        .into_iter()
        .zip(1..)
        .map(|(check, id)| LabTest {
            id,
            name: String::new(),
            check,
            enabled: true,
        })
        .collect();
}

fn reaches(fran: &str, till: &str, port: Option<u16>, ska: bool) -> Check {
    Check::Nar {
        fran: fran.into(),
        till: till.into(),
        port,
        proto: Default::default(),
        byte: None,
        ska,
    }
}

/// Två trådlösa datorer och en kabelansluten server bakom en accesspunkt.
fn tradlost() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "r1", [120.0, 80.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [320.0, 180.0]);
    let srv = node(&mut t, NodeKind::Pc, "server", [120.0, 300.0]);
    let ap = t.add_appliance(Appliance::Accesspunkt, [520.0, 180.0]);
    t.node_mut(ap).unwrap().name = "ap1".into();
    let lr = t.add_link(sw1, r1);
    set(&mut t, lr, r1, "eth0", Some("10.80.0.1/24"));
    let ls = t.add_link(sw1, srv);
    set(&mut t, ls, srv, "eth0", Some("10.80.0.10/24"));
    let la = t.add_link(sw1, ap);
    end(&mut t, la, ap).name = "eth0".into();
    for (name, y) in [("pc1", 80.0), ("pc2", 300.0)] {
        let pc = node(&mut t, NodeKind::Pc, name, [720.0, y]);
        let l = t.add_link(pc, ap);
        end(&mut t, l, pc).dhcp = true;
    }
    t.node_mut(r1).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "10.80.0.100".into(),
        pool_end: "10.80.0.150".into(),
        gateway: "10.80.0.1".into(),
        dns: Vec::new(),
        lease_secs: 3600,
        pxe: None,
    }];
    t.name = "Trådlöst nät".into();
    t.notes = "ap1 sänder nätet natlabb (WPA2, lösenord natlabb123) på kanal 6. pc1 och pc2 är \
               trådlösa och får adress av r1. Starta nätet, se de anslutna datorerna i panelen för \
               ap1 och pinga server (10.80.0.10) från pc1. Byt skydd till WPA3, eller ge pc2 fel \
               lösenord på länken, och bygg igen. Radiokorten är simulerade (mac80211_hwsim); datorns \
               egna wifi rörs inte."
        .into();
    t
}

/// Två accesspunkter i en roaminggrupp med två nät i var sitt VLAN, en router
/// på en pinne och en access-lista som håller gästerna borta från kontoret.
fn tradlost_kontor() -> Topology {
    let mut t = Topology::default();
    let net = node(&mut t, NodeKind::Pc, "internet", [120.0, 80.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [320.0, 80.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [320.0, 260.0]);
    let srv = node(&mut t, NodeKind::Pc, "intranat", [120.0, 260.0]);
    let up = t.add_link(r1, net);
    set(&mut t, up, r1, "eth1", Some("203.0.113.1/24"));
    set(&mut t, up, net, "eth0", Some("203.0.113.10/24"));
    t.node_mut(net).unwrap().ns.gateway = "203.0.113.1".into();
    let trunk = VlanMode::Trunk(vec![10, 20]);
    let lr = t.add_link(sw1, r1);
    set(&mut t, lr, r1, "eth0", None);
    end(&mut t, lr, sw1).vlan = trunk.clone();
    end(&mut t, lr, r1).vlans = [10, 20]
        .map(|vid| SubIface {
            vid,
            addrs: vec![format!("10.70.{vid}.1/24")],
            ..Default::default()
        })
        .to_vec();
    let ls = t.add_link(sw1, srv);
    set(&mut t, ls, srv, "eth0", Some("10.70.10.10/24"));
    end(&mut t, ls, sw1).vlan = VlanMode::Access(10);
    t.node_mut(srv).unwrap().ns.gateway = "10.70.10.1".into();
    let mut aps = Vec::new();
    for (name, channel, x) in [("ap1", 1, 540.0), ("ap2", 11, 540.0)] {
        let ap = t.add_appliance(
            Appliance::Accesspunkt,
            [x, if channel == 1 { 140.0 } else { 380.0 }],
        );
        let n = t.node_mut(ap).unwrap();
        n.name = name.into();
        n.ns.ap = Some(crate::wifi::ApConfig {
            ssid: "Kontor".into(),
            channel,
            vlan: Some(10),
            group: "kontor".into(),
            extra: vec![crate::wifi::Ssid {
                ssid: "Gäst".into(),
                password: "gastnatet2024".into(),
                vlan: Some(20),
                isolate: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        let l = t.add_link(sw1, ap);
        end(&mut t, l, ap).name = "eth0".into();
        end(&mut t, l, sw1).vlan = trunk.clone();
        aps.push(ap);
    }
    for (name, ap, ssid, pos) in [
        ("laptop", aps[0], "", [760.0, 140.0]),
        ("gast", aps[1], "Gäst", [760.0, 380.0]),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(pc, ap);
        let i = end(&mut t, l, pc);
        i.dhcp = true;
        if let Some(w) = &mut i.wifi {
            w.ssid = ssid.into();
        }
    }
    let r = &mut t.node_mut(r1).unwrap().ns;
    r.forwarding = true;
    r.dhcp_servers = [10, 20]
        .map(|vid| DhcpServer {
            iface: format!("eth0.{vid}"),
            pool_start: format!("10.70.{vid}.100"),
            pool_end: format!("10.70.{vid}.150"),
            gateway: format!("10.70.{vid}.1"),
            dns: Vec::new(),
            lease_secs: 3600,
            pxe: None,
        })
        .to_vec();
    let mut list = crate::acl::Acl {
        name: "GAST".into(),
        extended: true,
        entries: Vec::new(),
    };
    for line in [
        "deny ip 10.70.20.0 0.0.0.255 10.70.10.0 0.0.0.255",
        "permit ip any any",
    ] {
        if let Ok(e) = crate::acl::parse_entry(line, true) {
            let _ = list.insert(e);
        }
    }
    r.acls = vec![list];
    r.acl_bind = vec![crate::acl::AclBind {
        iface: "eth0.20".into(),
        out: false,
        acl: "GAST".into(),
    }];
    t.name = "Trådlöst kontor: roaming och gästnät".into();
    t.notes = "ap1 (kanal 1) och ap2 (kanal 11) sänder kontorsnätet (VLAN 10) och gästnätet (VLAN 20, \
               isolerat, lösenord gastnatet2024) i roaminggruppen kontor. laptop kommer först till \
               ap1. Starta nätet, markera laptop och tryck Flytta till ap2, eller stäng av ap1 med \
               feltestet: datorn byter av sig själv. gast når internet (203.0.113.10) men inte intranat \
               (10.70.10.10), eftersom r1 har access-listan GAST. Radiokorten är simulerade \
               (mac80211_hwsim); datorns egna wifi rörs inte."
        .into();
    t
}

/// Anställda och gäster på samma trådlösa nät, men i var sitt VLAN efter
/// vilket konto de loggar in med (WPA3-Enterprise).
fn wifi_foretag() -> Topology {
    let mut t = Topology::default();
    let r = node(&mut t, NodeKind::Router, "r1", [320.0, 80.0]);
    let sw = node(&mut t, NodeKind::Switch, "sw1", [320.0, 260.0]);
    let srv = node(&mut t, NodeKind::Pc, "intranat", [120.0, 360.0]);
    let radius = t.add_appliance(Appliance::Radiusserver, [120.0, 200.0]);
    t.node_mut(radius).unwrap().name = "radius1".into();
    let trunk = VlanMode::Trunk(vec![10, 20]);

    let l = t.add_link(sw, r);
    set(&mut t, l, r, "eth0", Some("10.30.0.1/24"));
    let port = end(&mut t, l, sw);
    port.vlan = trunk.clone();
    port.native_vlan = Some(1);
    end(&mut t, l, r).vlans = [10, 20]
        .map(|vid| SubIface {
            vid,
            addrs: vec![format!("10.30.{vid}.1/24")],
            ..Default::default()
        })
        .to_vec();
    let l = t.add_link(sw, radius);
    set(&mut t, l, radius, "eth0", Some("10.30.0.10/24"));
    let l = t.add_link(sw, srv);
    set(&mut t, l, srv, "eth0", Some("10.30.10.10/24"));
    end(&mut t, l, sw).vlan = VlanMode::Access(10);
    t.node_mut(srv).unwrap().ns.gateway = "10.30.10.1".into();

    let mut aps = Vec::new();
    for (name, channel, host, y) in [("ap1", 1, 251, 180.0), ("ap2", 11, 252, 400.0)] {
        let ap = t.add_appliance(Appliance::Accesspunkt, [540.0, y]);
        let n = t.node_mut(ap).unwrap();
        n.name = name.into();
        n.ns.ap = Some(crate::wifi::ApConfig {
            ssid: "foretag".into(),
            security: crate::wifi::Security::Wpa3Enterprise,
            channel,
            // Ett konto utan VLAN hamnar i gästnätet.
            vlan: Some(20),
            group: "foretag".into(),
            radius: Some(crate::wifi_enterprise::Radius {
                address: format!("10.30.0.{host}/24"),
                server: "10.30.0.10".into(),
                secret: String::new(),
            }),
            ..Default::default()
        });
        let l = t.add_link(sw, ap);
        end(&mut t, l, ap).name = "eth0".into();
        // Det otaggade VLAN 1 bär accesspunktens väg till RADIUS-servern.
        let port = end(&mut t, l, sw);
        port.vlan = trunk.clone();
        port.native_vlan = Some(1);
        aps.push(ap);
    }
    for (name, ap, user, y) in [
        ("anna-dator", aps[0], "anna", 180.0),
        ("gast-dator", aps[1], "gast", 400.0),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, [760.0, y]);
        let l = t.add_link(pc, ap);
        let i = end(&mut t, l, pc);
        i.dhcp = true;
        if let Some(w) = &mut i.wifi {
            w.user = user.into();
            w.password = format!("{user}-hemligt-1");
        }
    }
    t.node_mut(radius).unwrap().ns.services[0].accounts = [("anna", 10), ("gast", 20)]
        .map(|(name, vlan)| Account {
            name: name.into(),
            full_name: String::new(),
            password: format!("{name}-hemligt-1"),
            vlan: Some(vlan),
            level: None,
        })
        .to_vec();
    let router = &mut t.node_mut(r).unwrap().ns;
    router.forwarding = true;
    router.dhcp_servers = [10, 20]
        .map(|vid| DhcpServer {
            iface: format!("eth0.{vid}"),
            pool_start: format!("10.30.{vid}.100"),
            pool_end: format!("10.30.{vid}.150"),
            gateway: format!("10.30.{vid}.1"),
            dns: Vec::new(),
            lease_secs: 3600,
            pxe: None,
        })
        .to_vec();
    t.name = "Trådlöst på företaget: konto och VLAN".into();
    t.notes = "ap1 och ap2 sänder nätet foretag med WPA3-Enterprise. Alla loggar in med eget konto \
               mot radius1 (10.30.0.10): anna (lösenord anna-hemligt-1) hamnar i VLAN 10 och når \
               intranat (10.30.10.10), gast (gast-hemligt-1) i VLAN 20. Datorerna kontrollerar att \
               serverns certifikat kommer från labbets CA och har namnet radius.natlabb. Vem som är \
               inloggad på vilken accesspunkt syns i panelen för ap1 och ap2 och med show wireless \
               client summary. Markera anna-dator och tryck Flytta till ap2 för att byta \
               accesspunkt: hon loggar in på nytt."
        .into();
    t
}

/// Kundrouter och leverantör med PPPoE, en dator på LAN:et och en server
/// bakom leverantören.
fn pppoe() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [100.0, 200.0]);
    let kund = node(&mut t, NodeKind::Router, "kund", [300.0, 200.0]);
    let isp = node(&mut t, NodeKind::Router, "isp", [520.0, 200.0]);
    let srv = node(&mut t, NodeKind::Pc, "server", [720.0, 200.0]);
    let lan = t.add_link(pc, kund);
    set(&mut t, lan, pc, "eth0", Some("192.168.1.10/24"));
    set(&mut t, lan, kund, "eth1", Some("192.168.1.1/24"));
    let wan = t.add_link(kund, isp);
    set(&mut t, wan, kund, "eth0", None);
    set(&mut t, wan, isp, "eth0", None);
    let net = t.add_link(isp, srv);
    set(&mut t, net, isp, "eth1", Some("203.0.113.1/24"));
    set(&mut t, net, srv, "eth0", Some("203.0.113.10/24"));
    t.node_mut(pc).unwrap().ns.gateway = "192.168.1.1".into();
    t.node_mut(srv).unwrap().ns.gateway = "203.0.113.1".into();
    let k = &mut t.node_mut(kund).unwrap().ns;
    k.forwarding = true;
    k.pppoe = Some(crate::pppoe::PppoeClient::default());
    let p = &mut t.node_mut(isp).unwrap().ns;
    p.forwarding = true;
    p.pppoe_server = Some(crate::pppoe::PppoeServer {
        accounts: ["anna", "bertil"]
            .map(|name| crate::pppoe::PppoeAccount {
                name: name.into(),
                ..Default::default()
            })
            .to_vec(),
        ..Default::default()
    });
    t.name = "PPPoE mot en leverantör".into();
    t.notes = "kund ringer upp hos isp som anna (lösenord natlabb) och får adress och standardrutt på \
               ppp0. pc1 går ut med NAT. Starta nätet och pinga server (203.0.113.10) från pc1, eller \
               spåra vägen dit. Ändra lösenordet på kund och se vad PPPoE-status och spårningen säger."
        .into();
    t
}

fn node(t: &mut Topology, kind: NodeKind, name: &str, pos: [f32; 2]) -> NodeId {
    let id = t.add_node(kind, pos);
    t.node_mut(id).unwrap().name = name.into();
    id
}

/// Gränssnittet på `node`s sida av länken.
fn end(t: &mut Topology, link: LinkId, node: NodeId) -> &mut Iface {
    let l = t.link_mut(link).unwrap();
    if l.a.node == node {
        &mut l.a.iface
    } else {
        &mut l.b.iface
    }
}

fn set(t: &mut Topology, link: LinkId, node: NodeId, name: &str, addr: Option<&str>) {
    let i = end(t, link, node);
    i.name = name.into();
    i.addrs = addr.map(|a| vec![a.to_string()]).unwrap_or_default();
}

/// En dator, den riktiga routern och en router som kopplats in på fel port.
/// Skydden är avstängda men porten mot den riktiga routern är redan betrodd.
fn raguard() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [400.0, 220.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [180.0, 220.0]);
    let r = node(&mut t, NodeKind::Router, "r1", [620.0, 140.0]);
    let fel = node(&mut t, NodeKind::Router, "fel", [620.0, 320.0]);
    for (n, port, addr) in [
        (pc, "v-pc1", None),
        (r, "v-r1", Some("fd00:10::1/64")),
        (fel, "v-fel", Some("fd00:bad::1/64")),
    ] {
        let l = t.add_link(sw, n);
        set(&mut t, l, sw, port, None);
        set(&mut t, l, n, "eth0", addr);
        if n == pc {
            end(&mut t, l, pc).auto6 = Auto6::Slaac;
            end(&mut t, l, pc).addrs = vec!["192.168.10.10/24".into()];
        }
        if n == r {
            end(&mut t, l, r).addrs.push("192.168.10.1/24".into());
        }
    }
    for id in [pc, r, fel] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    for id in [r, fel] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.ra = vec![RaServer {
            iface: "eth0".into(),
            ..Default::default()
        }];
    }
    t.node_mut(pc).unwrap().ns.gateway = "192.168.10.1".into();
    t.node_mut(sw).unwrap().switch.snooping = Some(crate::model::Snooping {
        ipv4: false,
        trusted: vec!["v-r1".into()],
        ..Default::default()
    });
    t.name = "RA Guard: en router på fel port".into();
    t.notes = "r1 är nätets router (fd00:10::/64). fel har kopplats in på fel port och annonserar \
               fd00:bad::/64. Starta nätet, vänta en halv minut och kör ip -6 addr och ip -6 route i pc1: \
               datorn har adresser ur båda näten och kan skicka trafiken till fel router. Riv nätet, slå \
               på RA Guard och DHCPv6 Guard på sw1 (porten v-r1 är redan betrodd) och bygg igen: nu finns \
               bara fd00:10::/64. Räknarna i panelen för sw1 visar vad som kastats. Kräver paketet dnsmasq."
        .into();
    t
}

/// En telefon och en dator bakom en kabel på 10 Mbit/s, med QoS på routerns
/// sida så att samtalen går före nedladdningen.
fn qos_telefoni() -> Topology {
    let mut t = Topology {
        name: "QoS: telefoni före nedladdning".into(),
        notes: "Kabeln mellan r1 och sw1 klarar 10 Mbit/s. Bygg nätet, välj Mät hastighet från \
                server till dator (nedladdningen) och pinga samtidigt server från telefon: svaren \
                går före i kön. Ta bort QoS under r1:s gränssnitt mot sw1, bygg igen och jämför."
            .into(),
        ..Topology::default()
    };
    let server = node(&mut t, NodeKind::Pc, "server", [600.0, 200.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [440.0, 200.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [280.0, 200.0]);
    let phone = node(&mut t, NodeKind::Pc, "telefon", [120.0, 120.0]);
    let pc = node(&mut t, NodeKind::Pc, "dator", [120.0, 280.0]);
    let up = t.add_link(r1, server);
    set(&mut t, up, r1, "eth0", Some("10.0.2.1/24"));
    set(&mut t, up, server, "eth0", Some("10.0.2.10/24"));
    let lan = t.add_link(r1, sw1);
    set(&mut t, lan, r1, "eth1", Some("10.0.1.1/24"));
    set(&mut t, lan, sw1, "v-r1", None);
    for (n, name, addr) in [
        (phone, "v-telefon", "10.0.1.10/24"),
        (pc, "v-dator", "10.0.1.20/24"),
    ] {
        let l = t.add_link(n, sw1);
        set(&mut t, l, n, "eth0", Some(addr));
        set(&mut t, l, sw1, name, None);
        t.node_mut(n).unwrap().ns.gateway = "10.0.1.1".into();
    }
    t.node_mut(server).unwrap().ns.gateway = "10.0.2.1".into();
    t.link_mut(lan).unwrap().netem = Some(crate::netem::Netem {
        rate_kbit: 10_000,
        ..Default::default()
    });
    let matches = vec![
        QosMatch {
            proto: QosProto::Udp,
            port: 5004,
            ..Default::default()
        },
        QosMatch {
            dscp: Some(46),
            ..Default::default()
        },
        QosMatch {
            proto: QosProto::Icmp,
            ..Default::default()
        },
    ];
    end(&mut t, lan, r1).qos = Some(Qos {
        rate_kbit: 0,
        classes: vec![
            QosClass {
                name: "telefoni".into(),
                min_kbit: 2000,
                priority: 0,
                matches,
                set_dscp: Some(46),
                ..Default::default()
            },
            QosClass {
                name: "nedladdning".into(),
                priority: 6,
                ..Default::default()
            },
        ],
    });
    t
}

/// Ett litet företag: kontorsnät och servernät bakom en brandvägg med IDS, och
/// ett SIEM som samlar loggarna.
fn siem() -> Topology {
    let mut t = Topology::default();
    let fw = t.add_appliance(Appliance::Brandvagg, [400.0, 220.0]);
    t.node_mut(fw).unwrap().name = "brandvagg".into();
    let office = node(&mut t, NodeKind::Switch, "sw-kontor", [200.0, 220.0]);
    let servers = node(&mut t, NodeKind::Switch, "sw-server", [600.0, 220.0]);
    let radius = t.add_appliance(Appliance::Radiusserver, [200.0, 60.0]);
    t.node_mut(radius).unwrap().name = "radius".into();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [60.0, 380.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [240.0, 380.0]);
    let web = node(&mut t, NodeKind::Pc, "webb", [620.0, 380.0]);
    let siem = node(&mut t, NodeKind::Pc, "siem", [760.0, 300.0]);
    for (a, sw, addr) in [(fw, office, "10.10.1.1/24"), (fw, servers, "10.10.2.1/24")] {
        let l = t.add_link(a, sw);
        let (mine, peer) = if sw == office {
            ("eth0", "v-bv-in")
        } else {
            ("eth1", "v-bv-srv")
        };
        set(&mut t, l, a, mine, Some(addr));
        set(&mut t, l, sw, peer, None);
    }
    for (n, sw, port, addr, gateway) in [
        (radius, office, "v-radius", "10.10.1.10/24", "10.10.1.1"),
        (pc1, office, "v-pc1", "10.10.1.21/24", "10.10.1.1"),
        (pc2, office, "v-pc2", "10.10.1.22/24", "10.10.1.1"),
        (web, servers, "v-webb", "10.10.2.10/24", "10.10.2.1"),
        (siem, servers, "v-siem", "10.10.2.20/24", "10.10.2.1"),
    ] {
        let l = t.add_link(sw, n);
        set(&mut t, l, sw, port, None);
        set(&mut t, l, n, "eth0", Some(addr));
        t.node_mut(n).unwrap().ns.gateway = gateway.into();
        if n == pc2 {
            end(&mut t, l, sw).dot1x = true;
            end(&mut t, l, n).eap = Some(EapLogin {
                identity: "anna".into(),
                password: "fel".into(),
            });
        }
    }
    t.node_mut(office).unwrap().switch.dot1x = Some(Dot1x {
        address: "10.10.1.250/24".into(),
        server: "10.10.1.10".into(),
        secret: String::new(),
        vlan: None,
    });
    if let Some(n) = t.node_mut(web) {
        n.ns.services = vec![Service::default()];
    }
    if let Some(n) = t.node_mut(siem) {
        n.ns.services = vec![Service {
            kind: ServiceKind::Siem,
            engine: ServiceEngine::Siem,
            ..Service::default()
        }];
    }
    {
        let rule = |out: &str, proto, port, destination: &str, log| FirewallRule {
            in_zone: "kontor".into(),
            out_zone: out.into(),
            destination: destination.into(),
            proto,
            port,
            action: FirewallAction::Allow,
            log,
            ..FirewallRule::default()
        };
        let zone = |name: &str, iface: &str| FirewallZone {
            name: name.into(),
            ifaces: vec![iface.into()],
            policy: FirewallAction::Deny,
        };
        let n = t.node_mut(fw).unwrap();
        n.ns.firewall_zones = vec![zone("kontor", "eth0"), zone("server", "eth1")];
        n.ns.firewall_rules = vec![
            rule("server", FirewallProto::Tcp, 80, "10.10.2.10", true),
            rule("server", FirewallProto::Udp, 514, "10.10.2.20", false),
            rule("server", FirewallProto::Icmp, 0, "10.10.2.10", true),
        ];
        n.ns.services = vec![Service {
            kind: ServiceKind::Ids,
            engine: ServiceEngine::Suricata,
            ids_iface: "eth0".into(),
            ids_rules: crate::ids::default_rules(),
            ..Service::default()
        }];
    }
    let changes = crate::siem::collect_all(&t, siem);
    crate::siem::apply(&mut t, &changes);
    t.name = "SIEM: upptäck och utred".into();
    t.notes = "Brandväggen, IDS:en på den, RADIUS-servern, webbservern och datorerna skickar sina loggar till \
               SIEM:et på siem (10.10.2.20). Bygg nätet och öppna SIEM.\n\n\
               Uppgift för läraren att ge eleven (bara vanliga anslutningsprov i det egna labbet):\n\
               1. Öppna en terminal på pc1 och prova några portar på webbservern, till exempel med \
               for p in 21 22 23 25 110 143 443 3306 3389 8080; do curl -m 1 telnet://10.10.2.10:$p; done\n\
               2. Hämta sedan sidan som IDS:en bevakar: curl http://10.10.2.10/admin\n\
               Två larm ska komma: Portskanning och IDS-larm och tillåten anslutning. Öppna dem, se \
               händelserna, svara på vem, vad och när, sätt läget och skriv en anteckning.\n\n\
               Extra: pc2 loggar in med 802.1X och fel lösenord. Se efter misslyckade inloggningar i SIEM, rätta \
               lösenordet i inspektorn (välj kabeln till pc2, lösenordet är natlabb) och följ vad som händer."
        .into();
    t
}

/// Kontoret från [`trafik`] med en insamlare vid huvudkontoret, dit filialens
/// router skickar NetFlow.
fn flode() -> Topology {
    let mut t = trafik();
    t.name = "Flödesanalys med NetFlow".into();
    t.notes = "Routern r-filial skickar NetFlow till flödesinsamlaren på insamlare. Bygg nätet, öppna \
               Trafik och starta, och öppna sedan Flöden: där syns vem som pratar med vem, per enhet, \
               port och DSCP."
        .into();
    let find = |t: &Topology, name: &str| t.nodes.iter().find(|n| n.name == name).map(|n| n.id);
    let (Some(sw), Some(r)) = (find(&t, "sw-huvud"), find(&t, "r-filial")) else {
        return t;
    };
    let c = node(&mut t, NodeKind::Pc, "insamlare", [760.0, 390.0]);
    let l = t.add_link(c, sw);
    set(&mut t, l, c, "eth0", Some("10.1.0.30/24"));
    set(&mut t, l, sw, "v-insamlare", None);
    if let Some(n) = t.node_mut(c) {
        n.ns.gateway = "10.1.0.1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::FlowCollector,
            engine: ServiceEngine::Flowcollector,
            ..Service::default()
        }];
    }
    if let Some(n) = t.node_mut(r) {
        n.flow_export = Some(crate::model::FlowExport::new(c));
    }
    t
}

/// Två kontor med 1 Mbit/s emellan: telefonväxel, fyra IP-telefoner på
/// röst-VLAN 20, datorer bakom telefonerna på data-VLAN 10 och QoS på båda
/// routrarnas sida av WAN-länken.
fn iot() -> Topology {
    use crate::iot::{IotKind, MqttAccess, MqttAcl, MqttRule, RuleOp};
    let mut t = Topology {
        name: "IoT-nät med MQTT".into(),
        notes: "Bygg nätet och öppna IoT: sensorernas värden syns och lampan tänds när rörelsesensorn \
                ser något. Kontoret når mäklaren, men IoT-enheterna når bara mäklaren: prova att pinga \
                pc1 från temp. Enheter i samma VLAN når dock varandra."
            .into(),
        ..Topology::default()
    };
    let sw = node(&mut t, NodeKind::Switch, "sw1", [400.0, 240.0]);
    let r = node(&mut t, NodeKind::Router, "r1", [400.0, 100.0]);
    let l = t.add_link(r, sw);
    set(&mut t, l, r, "eth0", None);
    set(&mut t, l, sw, "v-r1", None);
    end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 30, 40]);
    end(&mut t, l, r).vlans = [10u16, 30, 40]
        .map(|vid| SubIface {
            vid,
            down: false,
            addrs: vec![format!("10.0.{vid}.1/24")],
            mtu: None,
            vrf: String::new(),
        })
        .to_vec();
    let internet = node(&mut t, NodeKind::Pc, "internet", [600.0, 100.0]);
    let l = t.add_link(r, internet);
    set(&mut t, l, r, "eth1", Some("203.0.113.1/24"));
    set(&mut t, l, internet, "eth0", Some("203.0.113.10/24"));
    t.node_mut(internet).unwrap().ns.gateway = "203.0.113.1".into();

    let cable = |t: &mut Topology, id: NodeId, name: &str, vlan: u16, host: u8| {
        t.node_mut(id).unwrap().name = name.into();
        let l = t.add_link(id, sw);
        set(t, l, id, "eth0", Some(&format!("10.0.{vlan}.{host}/24")));
        set(t, l, sw, &format!("v-{name}"), None);
        end(t, l, sw).vlan = VlanMode::Access(vlan);
        t.node_mut(id).unwrap().ns.gateway = format!("10.0.{vlan}.1");
    };
    let pc = t.add_node(NodeKind::Pc, [160.0, 100.0]);
    cable(&mut t, pc, "pc1", 10, 10);
    let broker = t.add_appliance(Appliance::Mqttmaklare, [160.0, 240.0]);
    cable(&mut t, broker, "mqtt", 40, 10);
    let mut accounts = Vec::new();
    let mut acl = Vec::new();
    for (name, kind, pos, host) in [
        ("temp", IotKind::Temperatur, [160.0, 390.0], 11),
        ("rorelse", IotKind::Rorelse, [320.0, 390.0], 12),
        ("lampa", IotKind::Lampa, [480.0, 390.0], 21),
        ("las", IotKind::Las, [640.0, 390.0], 22),
    ] {
        let appliance = if kind.is_sensor() {
            Appliance::Sensor
        } else {
            Appliance::Styrdon
        };
        let id = t.add_appliance(appliance, pos);
        cable(&mut t, id, name, 30, host);
        let c = t.node_mut(id).unwrap().ns.iot.get_or_insert_default();
        c.kind = kind;
        c.user = name.into();
        accounts.push(Account {
            name: name.into(),
            ..Account::default()
        });
        acl.push(MqttAcl {
            user: name.into(),
            topic: format!("iot/{name}/#"),
            access: MqttAccess::ReadWrite,
        });
    }
    let s = &mut t.node_mut(broker).unwrap().ns.services[0];
    s.accounts = accounts;
    s.mqtt_acl = acl;
    s.mqtt_rules = [(RuleOp::Over, "0", "on"), (RuleOp::Under, "1", "off")]
        .map(|(op, value, command)| MqttRule {
            sensor: "rorelse".into(),
            op,
            value: value.into(),
            device: "lampa".into(),
            command: command.into(),
        })
        .to_vec();

    let zone = |name: &str, iface: &str, policy| FirewallZone {
        name: name.into(),
        ifaces: vec![iface.into()],
        policy,
    };
    let ns = &mut t.node_mut(r).unwrap().ns;
    ns.firewall_zones = vec![
        zone("kontor", "eth0.10", FirewallAction::Allow),
        zone("iot", "eth0.30", FirewallAction::Deny),
        zone("maklare", "eth0.40", FirewallAction::Deny),
        zone("internet", "eth1", FirewallAction::Deny),
    ];
    ns.firewall_rules = vec![FirewallRule {
        in_zone: "iot".into(),
        out_zone: "maklare".into(),
        proto: FirewallProto::Tcp,
        port: crate::iot::TLS_PORT,
        action: FirewallAction::Allow,
        ..FirewallRule::default()
    }];
    t
}

/// Purdue i liten skala: kontor, DMZ, drift och styrning bakom en brandvägg.
fn industri() -> Topology {
    use crate::modbus::zones::Zone;
    use crate::modbus::{FilterConfig, FilterTarget, HmiConfig, PlcConfig, ProcessKind};
    let mut t = Topology {
        name: "Industrinät med Modbus".into(),
        notes: "Bygg nätet och öppna Industrinät: tanken och bandet styrs från panelen hmi. Historikservern \
                i DMZ läser genom filtret på mfilter, som nekar skrivning. Modbus har ingen inloggning och \
                ingen kryptering: prova natlabb modbus från pc1 och se att brandväggen stoppar det."
            .into(),
        ..Topology::default()
    };
    let r = node(&mut t, NodeKind::Router, "r1", [400.0, 160.0]);
    let dmz = node(&mut t, NodeKind::Switch, "sw-dmz", [600.0, 160.0]);
    let styr = node(&mut t, NodeKind::Switch, "sw-styr", [400.0, 320.0]);
    t.node_mut(dmz).unwrap().ns.purdue = Some(Zone::Dmz);
    t.node_mut(styr).unwrap().ns.purdue = Some(Zone::Styrning);

    for (sw, iface, address, port) in [
        (dmz, "eth1", "10.20.20.1/24", "v-r1d"),
        (styr, "eth3", "10.20.40.1/24", "v-r1s"),
    ] {
        let l = t.add_link(r, sw);
        set(&mut t, l, r, iface, Some(address));
        set(&mut t, l, sw, port, None);
    }
    let direct = |t: &mut Topology, name: &str, pos, iface: &str, net: u8, zone| {
        let id = node(t, NodeKind::Pc, name, pos);
        let l = t.add_link(r, id);
        set(t, l, r, iface, Some(&format!("10.20.{net}.1/24")));
        set(t, l, id, "eth0", Some(&format!("10.20.{net}.10/24")));
        let n = t.node_mut(id).unwrap();
        n.ns.gateway = format!("10.20.{net}.1");
        n.ns.purdue = Some(zone);
        id
    };
    direct(&mut t, "pc1", [200.0, 60.0], "eth0", 10, Zone::Kontor);
    let hmi = direct(&mut t, "hmi", [200.0, 260.0], "eth2", 30, Zone::Drift);
    t.node_mut(hmi).unwrap().ns.hmi = Some(HmiConfig::default());

    let cable = |t: &mut Topology, sw: NodeId, name: &str, pos, net: u8, host: u8| {
        let id = node(t, NodeKind::Pc, name, pos);
        let l = t.add_link(id, sw);
        set(t, l, id, "eth0", Some(&format!("10.20.{net}.{host}/24")));
        set(t, l, sw, &format!("v-{name}"), None);
        t.node_mut(id).unwrap().ns.gateway = format!("10.20.{net}.1");
        id
    };
    let historian = cable(&mut t, dmz, "historik", [760.0, 80.0], 20, 10);
    t.node_mut(historian).unwrap().ns.hmi = Some(HmiConfig {
        via: "mfilter".into(),
        ..HmiConfig::default()
    });
    let filter = cable(&mut t, dmz, "mfilter", [760.0, 240.0], 20, 5);
    t.node_mut(filter).unwrap().ns.modbus_filter = Some(FilterConfig {
        targets: [(502, "plc-tank"), (503, "plc-band")]
            .map(|(port, plc)| FilterTarget {
                port,
                plc: plc.into(),
            })
            .to_vec(),
        rules: Vec::new(),
    });
    for (name, process, x, host) in [
        ("plc-tank", ProcessKind::Tank, 300.0, 11),
        ("plc-band", ProcessKind::Band, 500.0, 12),
    ] {
        let id = cable(&mut t, styr, name, [x, 420.0], 40, host);
        t.node_mut(id).unwrap().ns.plc = Some(PlcConfig {
            process,
            ..PlcConfig::default()
        });
    }

    let zone = |name: &str, iface: &str| FirewallZone {
        name: name.into(),
        ifaces: vec![iface.into()],
        policy: FirewallAction::Deny,
    };
    let modbus = |from: &str, out: &str, source: &str| FirewallRule {
        in_zone: from.into(),
        out_zone: out.into(),
        source: source.into(),
        proto: FirewallProto::Tcp,
        port: crate::modbus::PORT,
        action: FirewallAction::Allow,
        ..FirewallRule::default()
    };
    let ns = &mut t.node_mut(r).unwrap().ns;
    ns.firewall_zones = vec![
        zone("kontor", "eth0"),
        zone("dmz", "eth1"),
        zone("drift", "eth2"),
        zone("ot", "eth3"),
    ];
    ns.firewall_rules = vec![
        // Kontoret får pinga DMZ men inget mer.
        FirewallRule {
            in_zone: "kontor".into(),
            out_zone: "dmz".into(),
            proto: FirewallProto::Icmp,
            action: FirewallAction::Allow,
            ..FirewallRule::default()
        },
        // Bara filtret i DMZ och panelen i driftnätet når styrenheterna.
        modbus("dmz", "ot", "10.20.20.5"),
        modbus("drift", "ot", "10.20.30.10"),
    ];
    t
}

fn telefoni() -> Topology {
    use crate::trafik::{Kind, Profile, Stream, Traffic};
    let mut t = Topology {
        name: "IP-telefoni: två kontor".into(),
        notes: "Bygg nätet, öppna Telefoni och ring från tel1 till tel3: MOS och ljudet visas. \
                Starta sedan Trafik, så att datorerna bakom telefonerna fyller WAN-länken på \
                1 Mbit/s, och ring igen: samtalet går före i kön. Ta bort QoS under båda \
                routrarnas gränssnitt mot varandra, bygg igen och jämför."
            .into(),
        ..Topology::default()
    };
    let sw_a = node(&mut t, NodeKind::Switch, "sw-a", [220.0, 220.0]);
    let sw_b = node(&mut t, NodeKind::Switch, "sw-b", [580.0, 220.0]);
    let r_a = node(&mut t, NodeKind::Router, "r-a", [320.0, 100.0]);
    let r_b = node(&mut t, NodeKind::Router, "r-b", [480.0, 100.0]);

    let pbx = t.add_appliance(Appliance::Telefonvaxel, [320.0, 340.0]);
    t.node_mut(pbx).unwrap().name = "vaxel".into();
    let l = t.add_link(pbx, sw_a);
    set(&mut t, l, pbx, "eth0", Some("10.1.20.10/24"));
    set(&mut t, l, sw_a, "v-vaxel", None);
    end(&mut t, l, sw_a).vlan = VlanMode::Access(20);
    t.node_mut(pbx).unwrap().ns.gateway = "10.1.20.1".into();

    let mut phones = Vec::new();
    for (name, sw, pos, office, host) in [
        ("tel1", sw_a, [60.0, 140.0], 1, 11),
        ("tel2", sw_a, [60.0, 300.0], 1, 12),
        ("tel3", sw_b, [740.0, 140.0], 2, 11),
        ("tel4", sw_b, [740.0, 300.0], 2, 12),
    ] {
        let id = t.add_appliance(Appliance::Iptelefon, pos);
        t.node_mut(id).unwrap().name = name.into();
        let l = t.add_link(id, sw);
        set(&mut t, l, id, "eth0", Some(&format!("10.{office}.20.{host}/24")));
        set(&mut t, l, sw, &format!("v-{name}"), None);
        let port = end(&mut t, l, sw);
        port.vlan = VlanMode::Access(10);
        port.voice_vlan = Some(20);
        t.node_mut(id).unwrap().ns.gateway = format!("10.{office}.20.1");
        phones.push(id);
    }
    let mut pcs = Vec::new();
    for (name, phone, pos, office) in [
        ("pc1", phones[0], [60.0, 40.0], 1),
        ("pc3", phones[2], [740.0, 40.0], 2),
    ] {
        let id = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(id, phone);
        set(&mut t, l, id, "eth0", Some(&format!("10.{office}.10.20/24")));
        set(&mut t, l, phone, "eth1", None);
        t.node_mut(id).unwrap().ns.gateway = format!("10.{office}.10.1");
        pcs.push(id);
    }
    let server = node(&mut t, NodeKind::Pc, "server", [580.0, 340.0]);
    let l = t.add_link(server, sw_b);
    set(&mut t, l, server, "eth0", Some("10.2.10.10/24"));
    set(&mut t, l, sw_b, "v-server", None);
    end(&mut t, l, sw_b).vlan = VlanMode::Access(10);
    t.node_mut(server).unwrap().ns.gateway = "10.2.10.1".into();
    t.node_mut(server).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Web,
        engine: ServiceEngine::Nginx,
        ..Service::default()
    }];

    for (r, sw, office, port) in [(r_a, sw_a, 1, "v-r-a"), (r_b, sw_b, 2, "v-r-b")] {
        let l = t.add_link(r, sw);
        set(&mut t, l, r, "eth0", None);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20]);
        end(&mut t, l, r).vlans = [10u16, 20]
            .map(|vid| SubIface {
                vid,
                down: false,
                addrs: vec![format!("10.{office}.{vid}.1/24")],
                mtu: None,
                vrf: String::new(),
            })
            .to_vec();
    }
    let wan = t.add_link(r_a, r_b);
    set(&mut t, wan, r_a, "eth1", Some("10.0.0.1/30"));
    set(&mut t, wan, r_b, "eth1", Some("10.0.0.2/30"));
    t.link_mut(wan).unwrap().netem = Some(crate::netem::Netem {
        delay_ms: 10,
        rate_kbit: 1_000,
        ..Default::default()
    });
    for (r, dest, via) in [(r_a, "10.2.0.0/16", "10.0.0.2"), (r_b, "10.1.0.0/16", "10.0.0.1")] {
        t.node_mut(r).unwrap().ns.routes = vec![Route {
            dest: dest.into(),
            via: via.into(),
            ..Route::default()
        }];
    }
    let class = |name: &str, dscp: Option<u8>, min_kbit: u32, priority: u8| QosClass {
        name: name.into(),
        min_kbit,
        priority,
        matches: dscp
            .map(|d| QosMatch {
                dscp: Some(d),
                ..Default::default()
            })
            .into_iter()
            .collect(),
        ..Default::default()
    };
    for r in [r_a, r_b] {
        end(&mut t, wan, r).qos = Some(Qos {
            rate_kbit: 0,
            classes: vec![
                class("röst", Some(46), 300, 0),
                class("signalering", Some(24), 64, 1),
                class("övrigt", None, 0, 5),
            ],
        });
    }
    let stream = |name: &str, kind, from, to| Stream::new(name, kind, from, to);
    t.traffic = Traffic {
        profile: Profile::Eget,
        streams: vec![
            stream("nedladdning 1", Kind::Nedladdning, pcs[0], server),
            stream("säkerhetskopia 1", Kind::Sakerhetskopia, pcs[0], server),
            stream("webb 1", Kind::Webb, pcs[1], server),
        ],
        ..Default::default()
    };
    t
}

/// Två routrar med OSPF, mätvärden på allt med namnrymd, Prometheus och Grafana.
fn matvarden() -> Topology {
    use crate::matvarden::{Metrics, Probe, ProbeKind};
    let mut t = Topology {
        name: "Mätvärden med Prometheus och Grafana".into(),
        notes: "Bygg nätet och öppna Mätvärden: välj en färdig fråga. Öppna Grafana visar samma \
                värden i två färdiga paneler (kräver Docker eller Podman; första gången hämtas \
                avbilden). Dra ur kabeln till server (eller stäng av gränssnittet): efter en liten \
                stund kommer ett larm på enheten. Kräver paketen prometheus och frr."
            .into(),
        ..Topology::default()
    };
    let pc1 = node(&mut t, NodeKind::Pc, "dator1", [80.0, 90.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [230.0, 220.0]);
    let prom = t.add_appliance(Appliance::Prometheus, [80.0, 360.0]);
    let grafana = t.add_appliance(Appliance::Grafana, [250.0, 400.0]);
    for (id, name) in [(prom, "prometheus"), (grafana, "grafana")] {
        t.node_mut(id).unwrap().name = name.into();
    }
    let r1 = node(&mut t, NodeKind::Router, "r1", [380.0, 220.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [550.0, 220.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "dator2", [700.0, 100.0]);
    let server = node(&mut t, NodeKind::Pc, "server", [700.0, 340.0]);
    for (n, port, addr) in [
        (pc1, "v-dator1", "10.1.0.11/24"),
        (prom, "v-prom", "10.1.0.5/24"),
        (grafana, "v-grafana", "10.1.0.6/24"),
    ] {
        let l = t.add_link(n, sw1);
        set(&mut t, l, n, "eth0", Some(addr));
        set(&mut t, l, sw1, port, None);
        t.node_mut(n).unwrap().ns.gateway = "10.1.0.1".into();
    }
    let l = t.add_link(r1, sw1);
    set(&mut t, l, r1, "eth0", Some("10.1.0.1/24"));
    set(&mut t, l, sw1, "v-r1", None);
    for (a, ia, addr_a, b, ib, addr_b) in [
        (r1, "eth1", "10.0.0.1/30", r2, "eth1", "10.0.0.2/30"),
        (r2, "eth0", "10.2.0.1/24", pc2, "eth0", "10.2.0.11/24"),
        (r2, "eth2", "10.3.0.1/24", server, "eth0", "10.3.0.10/24"),
    ] {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc2).unwrap().ns.gateway = "10.2.0.1".into();
    t.node_mut(server).unwrap().ns.gateway = "10.3.0.1".into();
    t.node_mut(server).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Web,
        engine: ServiceEngine::Nginx,
        ..Service::default()
    }];
    for (i, id) in [r1, r2].into_iter().enumerate() {
        let mut o = crate::frr::defaults(&t, t.node(id).unwrap());
        o.router_id = format!("{0}.{0}.{0}.{0}", i + 1);
        o.hello = 2;
        for x in o.ifaces.iter_mut() {
            x.passive = x.iface != "eth1";
        }
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(o);
    }
    for id in [pc1, prom, r1, r2, pc2, server] {
        t.node_mut(id).unwrap().metrics = Some(Metrics::default());
    }
    t.node_mut(pc1).unwrap().metrics = Some(Metrics {
        probes: vec![
            Probe {
                kind: ProbeKind::Ping,
                target: "dator2".into(),
            },
            Probe {
                kind: ProbeKind::Http,
                target: "server".into(),
            },
        ],
    });
    t
}

/// Ett filialkontor och huvudkontoret med 2 Mbit/s emellan, trafikgeneratorns
/// strömmar och QoS på båda routrarnas sida av WAN-länken.
fn trafik() -> Topology {
    use crate::trafik::{Kind, Profile, Stream, Traffic};
    let mut t = Topology {
        name: "Trafik: kontor över en smal WAN-länk".into(),
        notes: "WAN-länken mellan r-filial och r-huvud klarar 2 Mbit/s. Bygg nätet, öppna \
                Trafik och starta: nedladdningen och säkerhetskopian fyller länken, men samtalet \
                från telefon går före och får bra MOS. Tryck Jämför, ta bort QoS under båda \
                routrarnas gränssnitt mot varandra, bygg igen och starta igen."
            .into(),
        ..Topology::default()
    };
    let phone = node(&mut t, NodeKind::Pc, "telefon", [60.0, 100.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "dator1", [60.0, 220.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "dator2", [60.0, 340.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "sw-filial", [200.0, 220.0]);
    let r1 = node(&mut t, NodeKind::Router, "r-filial", [330.0, 220.0]);
    let r2 = node(&mut t, NodeKind::Router, "r-huvud", [480.0, 220.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw-huvud", [620.0, 220.0]);
    let server = node(&mut t, NodeKind::Pc, "server", [760.0, 140.0]);
    let pbx = node(&mut t, NodeKind::Pc, "vaxel", [760.0, 300.0]);
    for (n, sw, port, addr, gw) in [
        (phone, sw1, "v-telefon", "10.2.0.10/24", "10.2.0.1"),
        (pc1, sw1, "v-dator1", "10.2.0.11/24", "10.2.0.1"),
        (pc2, sw1, "v-dator2", "10.2.0.12/24", "10.2.0.1"),
        (server, sw2, "v-server", "10.1.0.10/24", "10.1.0.1"),
        (pbx, sw2, "v-vaxel", "10.1.0.20/24", "10.1.0.1"),
    ] {
        let l = t.add_link(n, sw);
        set(&mut t, l, n, "eth0", Some(addr));
        set(&mut t, l, sw, port, None);
        t.node_mut(n).unwrap().ns.gateway = gw.into();
    }
    for (r, sw, port, addr) in [
        (r1, sw1, "v-filial", "10.2.0.1/24"),
        (r2, sw2, "v-huvud", "10.1.0.1/24"),
    ] {
        let l = t.add_link(r, sw);
        set(&mut t, l, r, "eth0", Some(addr));
        set(&mut t, l, sw, port, None);
    }
    let wan = t.add_link(r1, r2);
    set(&mut t, wan, r1, "eth1", Some("10.0.0.1/30"));
    set(&mut t, wan, r2, "eth1", Some("10.0.0.2/30"));
    t.link_mut(wan).unwrap().netem = Some(crate::netem::Netem {
        rate_kbit: 2_000,
        ..Default::default()
    });
    t.node_mut(r1).unwrap().ns.gateway = "10.0.0.2".into();
    t.node_mut(r2).unwrap().ns.routes = vec![Route {
        dest: "10.2.0.0/24".into(),
        via: "10.0.0.1".into(),
        ..Route::default()
    }];
    t.node_mut(server).unwrap().ns.services = vec![
        Service {
            kind: ServiceKind::Web,
            engine: ServiceEngine::Nginx,
            ..Service::default()
        },
        Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Dnsmasq,
            zones: vec![Zone {
                name: "foretag.lab".into(),
                records: vec![DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "intra".into(),
                    value: "10.1.0.10".into(),
                    priority: 0,
                }],
                ..Zone::default()
            }],
            ..Service::default()
        },
    ];
    let class = |name: &str, dscp: Option<u8>, min_kbit: u32, priority: u8| QosClass {
        name: name.into(),
        min_kbit,
        priority,
        matches: dscp
            .map(|d| QosMatch {
                dscp: Some(d),
                ..Default::default()
            })
            .into_iter()
            .collect(),
        ..Default::default()
    };
    for r in [r1, r2] {
        end(&mut t, wan, r).qos = Some(Qos {
            rate_kbit: 0,
            classes: vec![
                class("samtal", Some(46), 500, 0),
                class("video", Some(34), 800, 2),
                class("kopia", Some(8), 0, 7),
                class("övrigt", None, 0, 4),
            ],
        });
    }
    let stream = |name: &str, kind, from, to, kbit| Stream {
        kbit,
        ..Stream::new(name, kind, from, to)
    };
    t.traffic = Traffic {
        profile: Profile::Kontor,
        streams: vec![
            stream("samtal 1", Kind::Samtal, phone, pbx, 0),
            stream("webb 1", Kind::Webb, pc1, server, 0),
            stream("nedladdning 1", Kind::Nedladdning, pc1, server, 0),
            stream("säkerhetskopia 1", Kind::Sakerhetskopia, pc2, server, 0),
            stream("DNS 1", Kind::Dns, pc2, server, 0),
        ],
        ..Default::default()
    };
    t
}

/// Två switchar med LACP emellan, en dator på ena sidan och en server med två
/// kablar (aktiv/reserv) på den andra.
fn lankaggregering() -> Topology {
    let mut t = Topology {
        name: "Länkaggregering med LACP".into(),
        notes: "Kablarna mellan sw1 och sw2 är ett LACP-bond, och servern sitter med två kablar \
                i aktiv/reserv. Bygg nätet, pinga 10.0.0.10 från pc1 och stäng av en av \
                kablarna: trafiken fortsätter."
            .into(),
        ..Topology::default()
    };
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [250.0, 200.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw2", [500.0, 200.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [100.0, 380.0]);
    let srv = node(&mut t, NodeKind::Pc, "srv1", [650.0, 380.0]);
    for (name_a, name_b) in [("s1-s2a", "s2-s1a"), ("s1-s2b", "s2-s1b")] {
        let l = t.add_link(sw1, sw2);
        set(&mut t, l, sw1, name_a, None);
        set(&mut t, l, sw2, name_b, None);
    }
    let l = t.add_link(sw1, pc);
    set(&mut t, l, sw1, "s1-pc1", None);
    set(&mut t, l, pc, "eth0", Some("10.0.0.1/24"));
    for (port, eth, addr) in [
        ("s2-srva", "eth0", Some("10.0.0.10/24")),
        ("s2-srvb", "eth1", None),
    ] {
        let l = t.add_link(sw2, srv);
        set(&mut t, l, sw2, port, None);
        set(&mut t, l, srv, eth, addr);
    }
    let _ = bond::set(&mut t, sw1, sw2, Some(BondMode::Lacp));
    let _ = bond::set(&mut t, sw2, srv, Some(BondMode::ActiveBackup));
    t
}

/// En server med LACP till två switchar med en kabel emellan, och en dator på
/// varje switch.
fn tva_switchar() -> Topology {
    let mut t = Topology {
        name: "Länkaggregering mot två switchar".into(),
        notes: "Servern srv1 har en kabel till vardera switchen i ett LACP-bond. Bygg nätet, \
                pinga 10.0.0.10 från pc1 och pc2 och stäng av en av serverns kablar: trafiken \
                fortsätter. Nät, Feltest drar ur en kabel och mäter avbrottet."
            .into(),
        ..Topology::default()
    };
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [250.0, 220.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw2", [550.0, 220.0]);
    let srv = node(&mut t, NodeKind::Pc, "srv1", [400.0, 60.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [150.0, 400.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [650.0, 400.0]);
    for (sw, port, eth, addr) in [
        (sw1, "s1-srv", "eth0", Some("10.0.0.10/24")),
        (sw2, "s2-srv", "eth1", None),
    ] {
        let l = t.add_link(srv, sw);
        set(&mut t, l, srv, eth, addr);
        set(&mut t, l, sw, port, None);
    }
    let l = t.add_link(sw1, sw2);
    set(&mut t, l, sw1, "s1-s2", None);
    set(&mut t, l, sw2, "s2-s1", None);
    for (sw, pc, port, addr) in [
        (sw1, pc1, "s1-pc1", "10.0.0.1/24"),
        (sw2, pc2, "s2-pc2", "10.0.0.2/24"),
    ] {
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        set(&mut t, l, pc, "eth0", Some(addr));
    }
    let _ = bond::set_dual(&mut t, srv, sw1, sw2, Some(BondMode::Lacp));
    t
}

/// Tre switchar i en ring. `sw1` har lägst prioritet och blir rot, så porten
/// mellan `sw2` och `sw3` spärras.
fn spanning_tree() -> Topology {
    let mut t = Topology {
        name: "Spanning tree i en triangel".into(),
        notes: "Tre switchar i en ring med spanning tree. sw1 blir rot. Bygg nätet, vänta \
                tio sekunder, markera en switch och se vilken port som är spärrad. Pinga \
                10.0.0.2 från pc1 och stäng av kabeln som används. Nät, Feltest mäter hur länge \
                det tar innan trafiken går den andra vägen."
            .into(),
        ..Topology::default()
    };
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [380.0, 80.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw2", [220.0, 260.0]);
    let sw3 = node(&mut t, NodeKind::Switch, "sw3", [540.0, 260.0]);
    for (id, priority) in [(sw1, 4096), (sw2, 32768), (sw3, 32768)] {
        let s = &mut t.node_mut(id).expect("switchen finns").switch;
        s.stp = true;
        s.priority = Some(priority);
        s.forward_delay = Some(4);
    }
    for (a, name_a, b, name_b) in [
        (sw1, "s1-s2", sw2, "s2-s1"),
        (sw1, "s1-s3", sw3, "s3-s1"),
        (sw2, "s2-s3", sw3, "s3-s2"),
    ] {
        let l = t.add_link(a, b);
        set(&mut t, l, a, name_a, None);
        set(&mut t, l, b, name_b, None);
    }
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [100.0, 400.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [660.0, 400.0]);
    for (sw, port, pc, addr) in [
        (sw2, "s2-pc1", pc1, "10.0.0.1/24"),
        (sw3, "s3-pc2", pc2, "10.0.0.2/24"),
    ] {
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        set(&mut t, l, pc, "eth0", Some(addr));
    }
    t
}

/// Kontoret med en snabb och en långsam internetlänk, byggt på
/// [`two_isps`]: reglerna väljer länk efter port och DSCP.
fn policy_office() -> Topology {
    use crate::wan::{PolicyRule, RuleAction};
    let mut t = two_isps();
    for n in &mut t.nodes {
        if n.name == "pc2" {
            n.name = "backup".into();
        }
    }
    let r1 = t.nodes.iter().find(|n| n.name == "r1").map(|n| n.id).unwrap();
    for l in &mut t.links {
        if (l.a.node == r1 && l.a.iface.name == "eth2") || (l.b.node == r1 && l.b.iface.name == "eth2") {
            l.netem = Some(crate::netem::Netem {
                delay_ms: 40,
                rate_kbit: 4000,
                ..Default::default()
            });
        }
    }
    let rule = |name: &str, port: u16, uplink: &str| PolicyRule {
        name: name.into(),
        src: "192.168.10.0/24".into(),
        proto: "tcp".into(),
        port,
        uplink: uplink.into(),
        ..Default::default()
    };
    let n = t.node_mut(r1).unwrap();
    n.ns.policy = vec![
        rule("web", 80, "eth1"),
        rule("https", 443, "eth1"),
        rule("backup", 873, "eth2"),
        PolicyRule {
            name: "bulk".into(),
            src: "192.168.10.0/24".into(),
            dscp: Some(8),
            uplink: "eth2".into(),
            ..Default::default()
        },
        PolicyRule {
            port_to: 0,
            action: RuleAction::Drop,
            uplink: String::new(),
            ..rule("telnet", 23, "")
        },
    ];
    t.name = "Policybaserad routing på kontoret".into();
    t.notes = "r1 har en snabb internetlänk (eth1) och en långsam (eth2). Reglerna skickar webben den \
               snabba vägen och säkerhetskopiorna (rsync, port 873, eller DSCP CS1) den långsamma, och \
               kastar telnet. Starta nätet och markera r1 för att se hur många paket varje regel träffat, \
               eller spåra vägen från backup till \"198.51.100.10 tcp/873\"."
        .into();
    t
}

/// En router med två internetleverantörer: hälsokontroll mot en server på
/// "internet", automatisk växling och en regel som skickar port 8080 genom
/// den andra leverantören.
fn two_isps() -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [70.0, 180.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [70.0, 340.0]);
    let sw = node(&mut t, NodeKind::Switch, "br0", [200.0, 260.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [330.0, 260.0]);
    let isp1 = node(&mut t, NodeKind::Router, "isp1", [480.0, 140.0]);
    let isp2 = node(&mut t, NodeKind::Router, "isp2", [480.0, 380.0]);
    let net = node(&mut t, NodeKind::Switch, "br1", [620.0, 260.0]);
    let srv = node(&mut t, NodeKind::Pc, "server", [740.0, 260.0]);
    let cables = [
        (pc1, "eth0", Some("192.168.10.10/24"), sw, "v-pc1", None),
        (pc2, "eth0", Some("192.168.10.11/24"), sw, "v-pc2", None),
        (r1, "eth0", Some("192.168.10.1/24"), sw, "v-r1", None),
        (
            r1,
            "eth1",
            Some("203.0.113.2/30"),
            isp1,
            "eth0",
            Some("203.0.113.1/30"),
        ),
        (
            r1,
            "eth2",
            Some("203.0.113.6/30"),
            isp2,
            "eth0",
            Some("203.0.113.5/30"),
        ),
        (isp1, "eth1", Some("198.51.100.1/24"), net, "v-isp1", None),
        (isp2, "eth1", Some("198.51.100.2/24"), net, "v-isp2", None),
        (srv, "eth0", Some("198.51.100.10/24"), net, "v-server", None),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, addr_a);
        set(&mut t, l, b, ib, addr_b);
    }
    for pc in [pc1, pc2] {
        t.node_mut(pc).unwrap().ns.gateway = "192.168.10.1".into();
    }
    // Servern svarar de maskerade adresserna genom rätt leverantör.
    t.node_mut(srv).unwrap().ns.routes = [
        ("203.0.113.0/30", "198.51.100.1"),
        ("203.0.113.4/30", "198.51.100.2"),
    ]
    .map(|(dest, via)| Route {
        dest: dest.into(),
        via: via.into(),
        ..Route::default()
    })
    .to_vec();
    let uplink = |iface: &str, gateway: &str| crate::wan::Uplink {
        iface: iface.into(),
        gateway: gateway.into(),
        check: "198.51.100.10".into(),
        ..Default::default()
    };
    let n = t.node_mut(r1).unwrap();
    n.ns.wan = Some(crate::wan::Wan {
        uplinks: vec![uplink("eth1", "203.0.113.1"), uplink("eth2", "203.0.113.5")],
        interval: 1,
        ..Default::default()
    });
    n.ns.policy = vec![crate::wan::PolicyRule {
        src: "192.168.10.0/24".into(),
        proto: "tcp".into(),
        port: 8080,
        uplink: "eth2".into(),
        ..Default::default()
    }];
    t.name = "Två internetleverantörer".into();
    t.notes = "r1 har två internetleverantörer. Vakten pingar servern genom båda länkarna och använder \
               eth1 så länge den svarar. Starta nätet, kör ping 198.51.100.10 från pc1 och stäng av eth1 \
               på isp1: efter några sekunder går trafiken genom isp2, och tillbaka när eth1 slås på. \
               Trafik till port 8080 går alltid genom isp2 enligt regeln."
        .into();
    t
}

/// Tre routrar i en triangel med OSPF och en dator bakom r1 och r2.
fn ospf() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "r1", [220.0, 260.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [580.0, 260.0]);
    let r3 = node(&mut t, NodeKind::Router, "r3", [400.0, 90.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [120.0, 420.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [680.0, 420.0]);
    let cables = [
        (pc1, "eth0", "10.1.0.10/24", r1, "eth0", "10.1.0.1/24"),
        (pc2, "eth0", "10.2.0.10/24", r2, "eth0", "10.2.0.1/24"),
        (r1, "eth1", "10.0.12.1/30", r2, "eth1", "10.0.12.2/30"),
        (r1, "eth2", "10.0.13.1/30", r3, "eth1", "10.0.13.2/30"),
        (r2, "eth2", "10.0.23.1/30", r3, "eth2", "10.0.23.2/30"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.2.0.1".into();
    for (i, id) in [r1, r2, r3].into_iter().enumerate() {
        let mut o = crate::frr::defaults(&t, t.node(id).unwrap());
        o.router_id = format!("{0}.{0}.{0}.{0}", i + 1);
        o.hello = 2;
        // Nätet med datorn annonseras, men där söks inga grannar.
        for x in o.ifaces.iter_mut().filter(|x| x.iface == "eth0") {
            x.passive = true;
        }
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(o);
    }
    t.name = "OSPF med tre routrar".into();
    t.notes = "r1, r2 och r3 kör OSPF och lär sig varandras nät utan statiska rutter. Starta nätet, \
               vänta några sekunder och kör ping 10.2.0.10 från pc1. Stäng sedan av eth1 på r1 \
               (eller ta bort kabeln mellan r1 och r2) och se i r1:s routingtabell och OSPF-grannar \
               att trafiken går via r3. Nät, Feltest mäter avbrottet. Kräver paketet frr."
        .into();
    let neighbor = |a: &str, b: &str| Check::Granne {
        enhet: a.into(),
        protokoll: crate::uppdrag::Protokoll::Ospf,
        granne: b.into(),
    };
    tests(
        &mut t,
        vec![
            reaches("pc1", "pc2", None, true),
            neighbor("r1", "r2"),
            neighbor("r1", "r3"),
        ],
    );
    t
}

/// Tre routrar i en triangel med EIGRP och en dator bakom r1 och r3.
fn eigrp() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "r1", [220.0, 260.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [400.0, 90.0]);
    let r3 = node(&mut t, NodeKind::Router, "r3", [580.0, 260.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [120.0, 420.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [680.0, 420.0]);
    let cables = [
        (pc1, "eth0", "10.1.0.10/24", r1, "eth0", "10.1.0.1/24"),
        (pc2, "eth0", "10.3.0.10/24", r3, "eth0", "10.3.0.1/24"),
        (r1, "eth1", "10.0.12.1/30", r2, "eth1", "10.0.12.2/30"),
        (r1, "eth2", "10.0.13.1/30", r3, "eth1", "10.0.13.2/30"),
        (r2, "eth2", "10.0.23.1/30", r3, "eth2", "10.0.23.2/30"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.3.0.1".into();
    for (i, id) in [r1, r2, r3].into_iter().enumerate() {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        let mut e = crate::eigrp::Eigrp {
            asn: 10,
            router_id: format!("{0}.{0}.{0}.{0}", i + 1),
            networks: vec!["10.0.0.0".into()],
            // Nätet med datorn annonseras, men där söks inga grannar.
            passive: if i == 1 { Vec::new() } else { vec!["eth0".into()] },
            ..crate::eigrp::Eigrp::default()
        };
        for name in ["eth1", "eth2"] {
            let c = e.iface_mut(name);
            c.hello = 2;
            c.hold = 6;
        }
        n.ns.eigrp = Some(e);
    }
    t.name = "EIGRP i en triangel".into();
    t.notes = "r1, r2 och r3 kör EIGRP i AS 10 och lär sig varandras nät utan statiska rutter. Starta \
               nätet, vänta några sekunder och kör ping 10.3.0.10 från pc1. Stäng sedan av eth2 på r1 \
               (eller ta bort kabeln mellan r1 och r3) och se i r1:s EIGRP-topologi och routingtabell \
               att trafiken går via r2. Nät, Feltest mäter avbrottet."
        .into();
    tests(&mut t, vec![reaches("pc1", "pc2", None, true)]);
    t
}

/// Två kontor bakom var sin router, en leverantör mellan dem som inte känner
/// till kontorens nät, och en GRE-tunnel med OSPF inuti.
fn gre() -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [80.0, 320.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [220.0, 200.0]);
    let isp = node(&mut t, NodeKind::Router, "isp", [400.0, 90.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [580.0, 200.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [720.0, 320.0]);
    let cables = [
        (pc1, "eth0", "10.1.0.10/24", r1, "eth1", "10.1.0.1/24"),
        (pc2, "eth0", "10.2.0.10/24", r2, "eth1", "10.2.0.1/24"),
        (r1, "eth0", "198.51.100.2/30", isp, "eth0", "198.51.100.1/30"),
        (r2, "eth0", "203.0.113.2/30", isp, "eth1", "203.0.113.1/30"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.2.0.1".into();
    t.node_mut(isp).unwrap().ns.forwarding = true;
    for (i, (id, via, remote, inner)) in [
        (r1, "198.51.100.1", "203.0.113.2", "10.255.0.1/30"),
        (r2, "203.0.113.1", "198.51.100.2", "10.255.0.2/30"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.gateway = via.into();
        n.ns.gre = vec![crate::gre::Gre {
            name: "tunnel0".into(),
            local: "eth0".into(),
            remote: remote.into(),
            address: inner.into(),
            key: 42,
            ..Default::default()
        }];
        let mut o = crate::frr::defaults(&t, t.node(id).unwrap());
        o.router_id = format!("{0}.{0}.{0}.{0}", i + 1);
        o.hello = 2;
        // OSPF går bara i tunneln: LAN:et annonseras utan grannar, och
        // nätet mot leverantören hålls utanför.
        o.ifaces.retain(|x| x.iface != "eth0");
        for x in o.ifaces.iter_mut().filter(|x| x.iface == "eth1") {
            x.passive = true;
        }
        t.node_mut(id).unwrap().ns.routing.ospf = Some(o);
    }
    t.name = "GRE-tunnel mellan två kontor".into();
    t.notes = "r1 och r2 har en GRE-tunnel (tunnel0) genom isp, som inte känner till kontorens nät. \
               OSPF går i tunneln. Starta nätet, vänta några sekunder, kör ping 10.2.0.10 från pc1 \
               och spåra vägen: isp syns inte, men fånga på isp och se IP-protokoll 47 (GRE). Kryptera \
               tunneln med IPsec i panelen på båda routrarna. Lägg in r2:s underlagsadress i OSPF eller \
               en rutt till den genom tunneln och se varningen om rekursiv routing. Kräver paketet frr."
        .into();
    t
}

/// Ett nav och tre kontor, var och en bakom en leverantör som inte känner till
/// kontorens nät, med mGRE, NHRP och OSPF i tunneln.
fn dmvpn() -> Topology {
    let mut t = Topology::default();
    let isp = node(&mut t, NodeKind::Router, "isp", [400.0, 240.0]);
    let sites = [
        ("nav", [400.0, 80.0], [560.0, 80.0]),
        ("k1", [180.0, 340.0], [80.0, 440.0]),
        ("k2", [400.0, 390.0], [400.0, 490.0]),
        ("k3", [620.0, 340.0], [720.0, 440.0]),
    ];
    for (i, (name, pos, pc_pos)) in sites.into_iter().enumerate() {
        let r = node(&mut t, NodeKind::Router, name, pos);
        let pc = node(&mut t, NodeKind::Pc, &format!("pc{i}"), pc_pos);
        let wan = t.add_link(r, isp);
        set(
            &mut t,
            wan,
            r,
            "eth0",
            Some(&format!("198.51.100.{}/30", i * 4 + 2)),
        );
        set(
            &mut t,
            wan,
            isp,
            &format!("eth{i}"),
            Some(&format!("198.51.100.{}/30", i * 4 + 1)),
        );
        let lan = t.add_link(pc, r);
        set(&mut t, lan, pc, "eth0", Some(&format!("10.{i}.0.10/24")));
        set(&mut t, lan, r, "eth1", Some(&format!("10.{i}.0.1/24")));
        t.node_mut(pc).unwrap().ns.gateway = format!("10.{i}.0.1");
        let n = t.node_mut(r).unwrap();
        n.ns.forwarding = true;
        n.ns.gateway = format!("198.51.100.{}", i * 4 + 1);
        let hub = i == 0;
        n.ns.dmvpn = Some(crate::dmvpn::Dmvpn {
            role: if hub {
                crate::dmvpn::Role::Hub
            } else {
                crate::dmvpn::Role::Spoke
            },
            tunnel: "dmvpn0".into(),
            address: format!("10.255.0.{}/24", i + 1),
            local: "eth0".into(),
            hub_underlay: if hub { String::new() } else { "198.51.100.2".into() },
            hub_address: if hub { String::new() } else { "10.255.0.1".into() },
            key: 1,
            holdtime: 120,
            ..Default::default()
        });
        let mut o = crate::frr::defaults(&t, t.node(r).unwrap());
        o.router_id = format!("{0}.{0}.{0}.{0}", i + 1);
        o.hello = 2;
        // OSPF går bara i tunneln: LAN:et annonseras utan grannar.
        o.ifaces.retain(|x| x.iface != "eth0");
        for x in o.ifaces.iter_mut().filter(|x| x.iface == "eth1") {
            x.passive = true;
        }
        t.node_mut(r).unwrap().ns.routing.ospf = Some(o);
    }
    t.node_mut(isp).unwrap().ns.forwarding = true;
    t.name = "DMVPN med ett nav och tre kontor".into();
    t.notes = "nav, k1, k2 och k3 är med i samma DMVPN-nät (dmvpn0). Starta nätet och vänta tills \
               OSPF hittat grannarna. Spåra vägen från pc1 till 10.2.0.10: första gången går paketet \
               genom nav, andra gången direkt till k2. Titta på show ip nhrp på k1, stäng av navet \
               och se att genvägen lever kvar. Kryptera med IPsec i panelen på alla fyra. Kräver \
               paketet frr."
        .into();
    t
}

/// Huvudkontor och två filialer med varsin internetförbindelse och MPLS.
/// Tunnlarna går till huvudkontoret (nav), och samtalen föredrar MPLS.
fn sdwan() -> Topology {
    let mut t = Topology::default();
    let inet = node(&mut t, NodeKind::Router, "internet", [400.0, 60.0]);
    let mpls = node(&mut t, NodeKind::Router, "mpls", [400.0, 440.0]);
    let sites = [
        ("hk", [200.0, 250.0], [60.0, 250.0]),
        ("k1", [600.0, 160.0], [760.0, 160.0]),
        ("k2", [600.0, 340.0], [760.0, 340.0]),
    ];
    let mut members = Vec::new();
    for (i, (name, pos, pc_pos)) in sites.into_iter().enumerate() {
        let r = node(&mut t, NodeKind::Router, name, pos);
        let pc = node(&mut t, NodeKind::Pc, &format!("pc{i}"), pc_pos);
        let lan = t.add_link(pc, r);
        let net = (i + 1) * 10;
        set(&mut t, lan, pc, "eth0", Some(&format!("10.{net}.0.10/24")));
        set(&mut t, lan, r, "eth2", Some(&format!("10.{net}.0.1/24")));
        t.node_mut(pc).unwrap().ns.gateway = format!("10.{net}.0.1");
        let mut unders = Vec::new();
        for (j, (cloud, base, delay, colour)) in [
            (inet, "198.51.100", 20, "internet"),
            (mpls, "172.16.0", 5, "mpls"),
        ]
        .into_iter()
        .enumerate()
        {
            let wan = t.add_link(r, cloud);
            set(
                &mut t,
                wan,
                r,
                &format!("eth{j}"),
                Some(&format!("{base}.{}/30", i * 4 + 2)),
            );
            set(
                &mut t,
                wan,
                cloud,
                &format!("eth{i}"),
                Some(&format!("{base}.{}/30", i * 4 + 1)),
            );
            t.link_mut(wan).unwrap().netem = Some(crate::netem::Netem {
                delay_ms: delay,
                jitter_ms: if j == 0 { 2 } else { 0 },
                ..Default::default()
            });
            unders.push(crate::sdwan::Underlay {
                colour: colour.into(),
                iface: format!("eth{j}"),
                gateway: format!("{base}.{}", i * 4 + 1),
            });
        }
        t.node_mut(r).unwrap().ns.forwarding = true;
        members.push(crate::sdwan::Member {
            node: r,
            underlays: unders,
            prefixes: vec![format!("10.{net}.0.0/24")],
        });
    }
    for c in [inet, mpls] {
        t.node_mut(c).unwrap().ns.forwarding = true;
    }
    let hub = members[0].node;
    let mut classes = crate::sdwan::default_classes();
    for (class, colour) in classes.iter_mut().zip(["mpls", "internet", "mpls", "internet"]) {
        class.prefer = colour.into();
    }
    t.sdwan = Some(Box::new(crate::sdwan::Sdwan {
        members,
        hub: Some(hub),
        classes,
    }));
    t.name = "SD-WAN: huvudkontor och två filialer".into();
    t.notes = "hk, k1 och k2 har var sin förbindelse till Internet och MPLS. hk är nav. Starta \
               nätet, öppna Fönster och SD-WAN och ring (trafikgeneratorn) eller pinga mellan \
               datorerna. Lägg förlust på kabeln mellan k1 och mpls och se samtalen byta till \
               Internet inom några sekunder, medan resten står kvar. Ta bort förlusten och de går \
               tillbaka efter en halv minut. Kräver paketet wireguard-tools."
        .into();
    t
}

/// IS-IS med två areor: r1 och r2 på båda nivåerna, och r3 bara på nivå 1
/// i r1:s area, som får en standardrutt dit.
fn isis() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "r1", [240.0, 220.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [520.0, 220.0]);
    let r3 = node(&mut t, NodeKind::Router, "r3", [240.0, 80.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [100.0, 380.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [660.0, 380.0]);
    let cables = [
        (pc1, "eth0", "10.1.0.10/24", r1, "eth0", "10.1.0.1/24"),
        (pc2, "eth0", "10.2.0.10/24", r2, "eth0", "10.2.0.1/24"),
        (r1, "eth1", "10.0.12.1/30", r2, "eth1", "10.0.12.2/30"),
        (r1, "eth2", "10.0.13.1/30", r3, "eth1", "10.0.13.2/30"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.2.0.1".into();
    for (id, area, level) in [(r1, "49.0001", ""), (r2, "49.0002", ""), (r3, "49.0001", "1")] {
        let mut i = crate::isis::defaults(&t, t.node(id).unwrap());
        i.area = area.into();
        i.level = level.into();
        i.hello = 1;
        // Nätet med datorn annonseras, men där söks inga grannar.
        for x in i.ifaces.iter_mut().filter(|x| x.iface == "eth0") {
            x.passive = true;
        }
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.isis = Some(i);
    }
    t.name = "IS-IS med två areor".into();
    t.notes = "r1 (area 49.0001) och r2 (area 49.0002) är grannar på nivå 2, och r3 kör bara nivå 1 i \
               r1:s area: den lär sig inga nät utifrån utan får en standardrutt till r1. Starta nätet, vänta \
               tills grannarna syns och kör ping 10.2.0.10 från pc1. Jämför routingtabellerna i r1 och r3. \
               Kräver paketet frr."
        .into();
    t
}

/// Operatörsnätet pe1 - p - pe2 med OSPF, LDP och VPNv4, och två kunder
/// (roda och bla) med en dator på var sida och samma adresser.
fn l3vpn() -> Topology {
    let mut t = Topology::default();
    let pe1 = node(&mut t, NodeKind::Router, "pe1", [220.0, 220.0]);
    let p = node(&mut t, NodeKind::Router, "p", [400.0, 220.0]);
    let pe2 = node(&mut t, NodeKind::Router, "pe2", [580.0, 220.0]);
    for (a, ia, addr_a, b, ib, addr_b) in [
        (pe1, "eth0", "10.0.1.1/30", p, "eth0", "10.0.1.2/30"),
        (p, "eth1", "10.0.2.1/30", pe2, "eth0", "10.0.2.2/30"),
    ] {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
        // Plats för två etiketter utan att kundens paket på 1500 byte delas.
        end(&mut t, l, a).mtu = Some(1508);
        end(&mut t, l, b).mtu = Some(1508);
    }
    let customers = [
        ("roda1", pe1, "eth1", "roda", 1, [60.0, 120.0]),
        ("bla1", pe1, "eth2", "bla", 1, [60.0, 340.0]),
        ("roda2", pe2, "eth1", "roda", 2, [740.0, 120.0]),
        ("bla2", pe2, "eth2", "bla", 2, [740.0, 340.0]),
    ];
    for (name, pe, port, vrf, site, pos) in customers {
        let pc = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(pc, pe);
        set(&mut t, l, pc, "eth0", Some(&format!("10.1.{site}.10/24")));
        set(&mut t, l, pe, port, Some(&format!("10.1.{site}.1/24")));
        end(&mut t, l, pe).vrf = vrf.into();
        t.node_mut(pc).unwrap().ns.gateway = format!("10.1.{site}.1");
    }
    for (id, loopback, ifaces, peer) in [
        (pe1, "10.255.0.1", &["eth0"][..], Some("10.255.0.3")),
        (p, "10.255.0.2", &["eth0", "eth1"], None),
        (pe2, "10.255.0.3", &["eth0"], Some("10.255.0.1")),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        if peer.is_some() {
            crate::vrf::set_names(n, &["roda".into(), "bla".into()]);
        }
        n.ns.routing.ospf = Some(crate::frr::Ospf {
            ifaces: ifaces
                .iter()
                .map(|i| crate::frr::OspfIface {
                    iface: (*i).into(),
                    ..Default::default()
                })
                .collect(),
            hello: 1,
            ..Default::default()
        });
        let vpn = |vrf: &str, nr: u8| crate::mpls::L3Vrf {
            vrf: vrf.into(),
            rd: format!("65000:{nr}"),
            ..Default::default()
        };
        n.ns.routing.mpls = Some(crate::mpls::Mpls {
            loopback: loopback.into(),
            ifaces: ifaces.iter().map(|i| (*i).into()).collect(),
            peers: peer.iter().map(|p| p.to_string()).collect(),
            vrfs: match peer {
                Some(_) => vec![vpn("roda", 1), vpn("bla", 2)],
                None => Vec::new(),
            },
            ..Default::default()
        });
    }
    t.name = "MPLS L3VPN för två kunder".into();
    t.notes = "pe1, p och pe2 är operatörens nät med OSPF och LDP. Kunderna roda och bla har var sin VRF i \
               PE-routrarna och samma adresser (10.1.1.0/24 och 10.1.2.0/24). Starta nätet, vänta tills LDP- \
               och VPN-rutterna syns och kör ping 10.1.2.10 från roda1: paketet når roda2, inte bla2. \
               Paketflödet visar etiketterna. Kräver paketet frr."
        .into();
    t
}

/// Operatörsnät med en kort väg (p1) och en lång (p2 och p3) mellan pe1 och
/// pe2, Segment Routing, L3VPN för roda och bla, och en SR-policy i var
/// riktning som skickar bla den långa vägen.
fn segment_routing() -> Topology {
    let mut t = Topology::default();
    let pe1 = node(&mut t, NodeKind::Router, "pe1", [220.0, 220.0]);
    let p1 = node(&mut t, NodeKind::Router, "p1", [400.0, 140.0]);
    let p2 = node(&mut t, NodeKind::Router, "p2", [320.0, 340.0]);
    let p3 = node(&mut t, NodeKind::Router, "p3", [480.0, 340.0]);
    let pe2 = node(&mut t, NodeKind::Router, "pe2", [580.0, 220.0]);
    for (k, (a, ia, b, ib)) in [
        (pe1, "eth0", p1, "eth0"),
        (p1, "eth1", pe2, "eth0"),
        (pe1, "eth3", p2, "eth0"),
        (p2, "eth1", p3, "eth0"),
        (p3, "eth1", pe2, "eth3"),
    ]
    .into_iter()
    .enumerate()
    {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(&format!("10.0.{}.1/30", k + 1)));
        set(&mut t, l, b, ib, Some(&format!("10.0.{}.2/30", k + 1)));
        // Plats för flera etiketter utan att kundens paket på 1500 byte delas.
        end(&mut t, l, a).mtu = Some(1516);
        end(&mut t, l, b).mtu = Some(1516);
    }
    let customers = [
        ("roda1", pe1, "eth1", "roda", 1, [60.0, 120.0]),
        ("bla1", pe1, "eth2", "bla", 1, [60.0, 340.0]),
        ("roda2", pe2, "eth1", "roda", 2, [740.0, 120.0]),
        ("bla2", pe2, "eth2", "bla", 2, [740.0, 340.0]),
    ];
    for (name, pe, port, vrf, site, pos) in customers {
        let pc = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(pc, pe);
        set(&mut t, l, pc, "eth0", Some(&format!("10.1.{site}.10/24")));
        set(&mut t, l, pe, port, Some(&format!("10.1.{site}.1/24")));
        end(&mut t, l, pe).vrf = vrf.into();
        t.node_mut(pc).unwrap().ns.gateway = format!("10.1.{site}.1");
    }
    let core: [(NodeId, u8, &[&str]); 5] = [
        (pe1, 1, &["eth0", "eth3"]),
        (p1, 2, &["eth0", "eth1"]),
        (p2, 3, &["eth0", "eth1"]),
        (p3, 4, &["eth0", "eth1"]),
        (pe2, 5, &["eth0", "eth3"]),
    ];
    for (id, index, ifaces) in core {
        let peer = match id {
            x if x == pe1 => Some(("10.255.0.5", "pe2", ["p2", "p3", "pe2"])),
            x if x == pe2 => Some(("10.255.0.1", "pe1", ["p3", "p2", "pe1"])),
            _ => None,
        };
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        if peer.is_some() {
            crate::vrf::set_names(n, &["roda".into(), "bla".into()]);
        }
        n.ns.routing.ospf = Some(crate::frr::Ospf {
            ifaces: ifaces
                .iter()
                .map(|i| crate::frr::OspfIface {
                    iface: (*i).into(),
                    ..Default::default()
                })
                .collect(),
            hello: 1,
            ..Default::default()
        });
        let vpn = |vrf: &str, nr: u8| crate::mpls::L3Vrf {
            vrf: vrf.into(),
            rd: format!("65000:{nr}"),
            ..Default::default()
        };
        let policies = peer.map_or_else(Vec::new, |(_, end, path)| {
            vec![crate::sr::SrPolicy {
                name: "bakvagen".into(),
                endpoint: end.into(),
                color: 1,
                segments: path.map(String::from).to_vec(),
                vrfs: vec!["bla".into()],
                bsid: 5000,
                ..Default::default()
            }]
        });
        n.ns.routing.mpls = Some(crate::mpls::Mpls {
            loopback: format!("10.255.0.{index}"),
            ifaces: ifaces.iter().map(|i| (*i).into()).collect(),
            peers: peer.iter().map(|p| p.0.to_string()).collect(),
            vrfs: match peer {
                Some(_) => vec![vpn("roda", 1), vpn("bla", 2)],
                None => Vec::new(),
            },
            sr: Some(crate::sr::Sr {
                index: index.into(),
                policies,
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    t.name = "Segment Routing med L3VPN".into();
    t.notes = "pe1, p1, p2, p3 och pe2 är operatörens nät med OSPF och Segment Routing: etiketterna är 16000 \
               plus routerns index (p3 = 16004, pe2 = 16005). Kunderna roda och bla har var sin VRF. roda går \
               den kortaste vägen genom p1. bla går den längre vägen genom p2 och p3, för SR-policyn bakvagen \
               i pe1 och pe2 gäller bla:s VPN-rutter. Starta nätet, vänta en halv minut och kör traceroute \
               10.1.2.10 från roda1 och bla1, eller titta i Paketflöde på etikettstacken. Se policyn och \
               nod-SID:en i pe1:s inspektor. Kräver paketet frr."
        .into();
    t
}

/// Leverantör med prefixdelegering, en kundrouter med två LAN och en server
/// bortom leverantören.
fn prefix_delegation() -> Topology {
    let mut t = Topology::default();
    let server = node(&mut t, NodeKind::Pc, "server", [700.0, 100.0]);
    let isp = node(&mut t, NodeKind::Router, "isp", [500.0, 100.0]);
    let cpe = node(&mut t, NodeKind::Router, "cpe", [300.0, 220.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [140.0, 380.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [460.0, 380.0]);
    let l = t.add_link(isp, server);
    set(&mut t, l, isp, "eth1", Some("2001:db8:9::1/64"));
    set(&mut t, l, server, "eth0", Some("2001:db8:9::10/64"));
    let l = t.add_link(isp, cpe);
    set(&mut t, l, isp, "eth0", Some("2001:db8:1::1/64"));
    set(&mut t, l, cpe, "wan", None);
    end(&mut t, l, cpe).auto6 = Auto6::Slaac;
    for (pc, port) in [(pc1, "lan1"), (pc2, "lan2")] {
        let l = t.add_link(cpe, pc);
        set(&mut t, l, cpe, port, None);
        set(&mut t, l, pc, "eth0", None);
        end(&mut t, l, pc).auto6 = Auto6::Slaac;
    }
    for id in [server, isp, cpe, pc1, pc2] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    t.node_mut(server).unwrap().ns.gateway6 = "2001:db8:9::1".into();
    let n = t.node_mut(isp).unwrap();
    n.ns.forwarding = true;
    n.ns.ra = vec![RaServer {
        iface: "eth0".into(),
        ..Default::default()
    }];
    n.ns.pd_server = Some(crate::pd::PdServer {
        iface: "eth0".into(),
        pool: "fd00:100::/48".into(),
        len: 56,
        lease_secs: 600,
    });
    let n = t.node_mut(cpe).unwrap();
    n.ns.forwarding = true;
    n.ns.pd_client = Some(crate::pd::PdClient {
        iface: "wan".into(),
        lans: vec!["lan1".into(), "lan2".into()],
    });
    t.name = "IPv6-prefix från leverantören (DHCPv6-PD)".into();
    t.notes = "isp är leverantören och delar ut /56 ur fd00:100::/48 med DHCPv6-PD (IA_PD). cpe är kundens router: \
               den får ett /56 på wan och ger lan1 och lan2 varsitt /64. Starta nätet, vänta några sekunder och pinga \
               2001:db8:9::10 från pc1. Leasen och uppdelningen syns i inspektorn för isp och cpe. Byt poolen i isp \
               så byter LAN:en adresser."
        .into();
    t
}

/// Fem routrar i ett operatörsnät med IPv6 och SRv6: kort väg (p1) och lång
/// (p2, p3) mellan pe1 och pe2, kundens VRF i båda och en styrd väg i var
/// riktning.
fn srv6() -> Topology {
    let mut t = Topology::default();
    let pe1 = node(&mut t, NodeKind::Router, "pe1", [220.0, 220.0]);
    let p1 = node(&mut t, NodeKind::Router, "p1", [400.0, 140.0]);
    let p2 = node(&mut t, NodeKind::Router, "p2", [320.0, 340.0]);
    let p3 = node(&mut t, NodeKind::Router, "p3", [480.0, 340.0]);
    let pe2 = node(&mut t, NodeKind::Router, "pe2", [580.0, 220.0]);
    for (k, (a, ia, b, ib)) in [
        (pe1, "eth0", p1, "eth0"),
        (p1, "eth1", pe2, "eth0"),
        (pe1, "eth2", p2, "eth0"),
        (p2, "eth1", p3, "eth0"),
        (p3, "eth1", pe2, "eth2"),
    ]
    .into_iter()
    .enumerate()
    {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(&format!("2001:db8:{}::1/64", k + 1)));
        set(&mut t, l, b, ib, Some(&format!("2001:db8:{}::2/64", k + 1)));
        // Plats för det yttre huvudet utan att kundens paket på 1500 byte delas.
        end(&mut t, l, a).mtu = Some(1600);
        end(&mut t, l, b).mtu = Some(1600);
    }
    for (name, pe, site, pos) in [
        ("kund1", pe1, 1, [60.0, 220.0]),
        ("kund2", pe2, 2, [740.0, 220.0]),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(pc, pe);
        set(&mut t, l, pc, "eth0", Some(&format!("10.1.{site}.10/24")));
        end(&mut t, l, pc).addrs.push(format!("fd00:{site}::10/64"));
        set(&mut t, l, pe, "eth1", Some(&format!("10.1.{site}.1/24")));
        end(&mut t, l, pe).addrs.push(format!("fd00:{site}::1/64"));
        end(&mut t, l, pe).vrf = "kund".into();
        let n = t.node_mut(pc).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.gateway = format!("10.1.{site}.1");
        n.ns.gateway6 = format!("fd00:{site}::1");
    }
    for (id, index, path) in [
        (pe1, 1, Some(("pe2", ["p2", "p3"]))),
        (p1, 2, None),
        (p2, 3, None),
        (p3, 4, None),
        (pe2, 5, Some(("pe1", ["p3", "p2"]))),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.disable_ipv6 = false;
        if path.is_some() {
            crate::vrf::set_names(n, &["kund".into()]);
        }
        n.ns.routing.srv6 = Some(crate::srv6::Srv6 {
            locator: format!("fc00:0:{index}::/48"),
            vrfs: path.map(|_| "kund".into()).into_iter().collect(),
            policies: path
                .map(|(end, via)| crate::srv6::Policy {
                    name: "bakvagen".into(),
                    endpoint: end.into(),
                    via: via.map(String::from).to_vec(),
                    vrfs: vec!["kund".into()],
                    ..Default::default()
                })
                .into_iter()
                .collect(),
        });
    }
    t.name = "SRv6: styrd väg och L3VPN".into();
    t.notes = "pe1, p1, p2, p3 och pe2 är operatörens nät med bara IPv6 och SRv6. Varje router har en locator \
               (fc00:0:1::/48 för pe1 och så vidare). Kunden har VRF:en kund i pe1 och pe2. Den styrda vägen \
               bakvagen skickar kundens trafik genom p2 och p3 i stället för den kortare genom p1. Starta nätet, \
               pinga 10.1.2.10 från kund1 och titta i Paketflöde på segmentlistan. Tabellen i pe1:s inspektor visar \
               SID och vägar. Länkarna har MTU 1600 för det yttre huvudet."
        .into();
    t
}

/// En sändare och två mottagare på olika nät, tre routrar med OSPF och PIM-SM,
/// och en Linuxswitch med IGMP snooping hos mottagarna.
fn multicast_pim() -> Topology {
    let mut t = Topology::default();
    let r: Vec<NodeId> = (1..=3u8)
        .map(|i| {
            let x = -40.0 + 240.0 * f32::from(i);
            node(&mut t, NodeKind::Router, &format!("r{i}"), [x, 180.0])
        })
        .collect();
    let sender = node(&mut t, NodeKind::Pc, "sandare", [60.0, 180.0]);
    let sw = node(&mut t, NodeKind::Switch, "sw1", [680.0, 300.0]);
    let pc: Vec<NodeId> = ["pc1", "pc2", "pc3"]
        .iter()
        .zip([520.0, 660.0, 790.0])
        .map(|(name, x)| node(&mut t, NodeKind::Pc, name, [x, 420.0]))
        .collect();
    let l = t.add_link(sender, r[0]);
    set(&mut t, l, sender, "eth0", Some("10.1.0.10/24"));
    set(&mut t, l, r[0], "eth0", Some("10.1.0.1/24"));
    let l = t.add_link(r[0], r[1]);
    set(&mut t, l, r[0], "eth1", Some("10.0.12.1/30"));
    set(&mut t, l, r[1], "eth0", Some("10.0.12.2/30"));
    let l = t.add_link(r[1], r[2]);
    set(&mut t, l, r[1], "eth1", Some("10.0.23.1/30"));
    set(&mut t, l, r[2], "eth0", Some("10.0.23.2/30"));
    let l = t.add_link(r[2], sw);
    set(&mut t, l, r[2], "eth1", Some("10.3.0.1/24"));
    set(&mut t, l, sw, "p1", None);
    for (i, &h) in pc.iter().enumerate() {
        let l = t.add_link(h, sw);
        set(&mut t, l, h, "eth0", Some(&format!("10.3.0.{}/24", 11 + i)));
        set(&mut t, l, sw, &format!("p{}", i + 2), None);
    }
    for &h in &pc {
        t.node_mut(h).unwrap().ns.gateway = "10.3.0.1".into();
    }
    t.node_mut(sender).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(sw).unwrap().switch.multicast = Some(crate::mcast::McastSwitch::default());
    let ifaces: [&[&str]; 3] = [&["eth0", "eth1"], &["eth0", "eth1"], &["eth0", "eth1"]];
    for (i, (&id, names)) in r.iter().zip(ifaces).enumerate() {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(crate::frr::Ospf {
            router_id: format!("10.255.0.{}", i + 1),
            hello: 1,
            ifaces: names
                .iter()
                .map(|i| crate::frr::OspfIface {
                    iface: i.to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        // r2 i mitten är RP.
        n.ns.routing.pim = Some(crate::pim::Pim {
            rp: "10.0.12.2".into(),
            ..Default::default()
        });
    }
    t.name = "Multicast med PIM".into();
    t.notes = "OSPF och PIM-SM mellan r1, r2 (RP) och r3, och IGMP snooping på sw1. Starta nätet, vänta en \
               halv minut och välj Nät, Prova multicast: sänd från sandare till pc1 och pc2. pc3 är inte med \
               och får ingenting. Se IGMP-grupper och multicastrutter i r3:s inspektor. Kräver paketet frr."
        .into();
    t
}

/// Två spine-routrar och tre leaf-routrar med BGP EVPN och VXLAN, och två
/// L2-nät som sträcker sig över olika leafs.
fn spine_leaf() -> Topology {
    let mut t = Topology::default();
    let spines: Vec<NodeId> = (1..=2u8)
        .map(|s| {
            let x = -80.0 + 320.0 * f32::from(s);
            node(&mut t, NodeKind::Router, &format!("spine{s}"), [x, 60.0])
        })
        .collect();
    let leafs: Vec<NodeId> = (1..=3u8)
        .map(|l| {
            let x = -160.0 + 280.0 * f32::from(l);
            node(&mut t, NodeKind::Router, &format!("leaf{l}"), [x, 260.0])
        })
        .collect();
    let mut under: std::collections::HashMap<NodeId, Vec<String>> = Default::default();
    for (s, &spine) in spines.iter().enumerate() {
        for (l, &leaf) in leafs.iter().enumerate() {
            let link = t.add_link(spine, leaf);
            let net = format!("10.0.{}{}", s + 1, l + 1);
            let (spine_if, leaf_if) = (format!("eth{l}"), format!("eth{s}"));
            set(&mut t, link, spine, &spine_if, Some(&format!("{net}.1/30")));
            set(&mut t, link, leaf, &leaf_if, Some(&format!("{net}.2/30")));
            // VXLAN lägger till 50 byte, så underlaget får större MTU.
            for n in [spine, leaf] {
                end(&mut t, link, n).mtu = Some(1600);
            }
            under.entry(spine).or_default().push(spine_if);
            under.entry(leaf).or_default().push(leaf_if);
        }
    }
    // Datorerna: (namn, leaf, leafens port, adress, x).
    let hosts = [
        ("h1", 0, "eth2", "192.168.10.1/24", 80.0),
        ("h2", 1, "eth2", "192.168.10.2/24", 320.0),
        ("h3", 1, "eth3", "192.168.20.3/24", 480.0),
        ("h4", 2, "eth2", "192.168.20.4/24", 720.0),
    ];
    for (name, leaf, port, addr, x) in hosts {
        let h = node(&mut t, NodeKind::Pc, name, [x, 420.0]);
        let link = t.add_link(h, leafs[leaf]);
        set(&mut t, link, h, "eth0", Some(addr));
        set(&mut t, link, leafs[leaf], port, None);
    }
    let spine_lo = ["10.255.0.1", "10.255.0.2"];
    let leaf_lo = ["10.255.0.11", "10.255.0.12", "10.255.0.13"];
    let vni = |vni: u32, port: &str| crate::evpn::Vni {
        vni,
        ifaces: vec![port.to_string()],
    };
    let vnis = [
        vec![vni(10010, "eth2")],
        vec![vni(10010, "eth2"), vni(10020, "eth3")],
        vec![vni(10020, "eth2")],
    ];
    let routers = spines
        .iter()
        .zip(spine_lo)
        .map(|(&id, lo)| (id, lo, &leaf_lo[..], true, Vec::new()))
        .chain(
            leafs
                .iter()
                .zip(leaf_lo)
                .zip(vnis)
                .map(|((&id, lo), v)| (id, lo, &spine_lo[..], false, v)),
        );
    for (id, lo, peers, reflector, vnis) in routers {
        let ospf = crate::frr::Ospf {
            router_id: lo.into(),
            hello: 1,
            ifaces: under[&id]
                .iter()
                .map(|i| crate::frr::OspfIface {
                    iface: i.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(ospf);
        n.ns.routing.evpn = Some(crate::evpn::Evpn {
            loopback: lo.into(),
            peers: peers.iter().map(|p| p.to_string()).collect(),
            reflector,
            vnis,
            ..Default::default()
        });
    }
    t.name = "Spine och leaf med EVPN".into();
    t.notes = "leaf1 till leaf3 har två L2-nät över VXLAN (VNI 10010 och 10020). OSPF bär underlaget och \
               BGP EVPN med spine-routrarna som route reflectors lär ut MAC-adresserna. Starta nätet, vänta \
               en halv minut och kör ping 192.168.10.2 från h1. Se VNI, VTEP och MAC-adresser i leaf1:s \
               inspektor, och stäng av en spine: trafiken går genom den andra. Kräver paketet frr."
        .into();
    t
}

/// [`spine_leaf`] där varje leaf också är datorernas gateway.
fn spine_leaf_gateway() -> Topology {
    let mut t = spine_leaf();
    let gateway = |vni: u32, addr: &str| crate::evpn_gw::Gateway {
        vni,
        addresses: vec![addr.into()],
        ..Default::default()
    };
    for n in &mut t.nodes {
        if n.name.starts_with('h') {
            let net = if matches!(n.name.as_str(), "h1" | "h2") {
                10
            } else {
                20
            };
            n.ns.gateway = format!("192.168.{net}.254");
        } else if let Some(e) = &mut n.ns.routing.evpn
            && !e.vnis.is_empty()
        {
            e.gateways = e
                .vnis
                .iter()
                .map(|v| {
                    let net = if v.vni == 10010 { 10 } else { 20 };
                    gateway(v.vni, &format!("192.168.{net}.254/24"))
                })
                .collect();
        }
    }
    t.name = "EVPN med distribuerad gateway".into();
    t.notes =
        "Två L2-nät (VNI 10010 och 10020) över leaf1 till leaf3. Varje leaf är gateway med samma adress \
               och MAC, och routar mellan näten själv i VRF:en tenant med L3VNI 50000. Starta nätet, vänta \
               en halv minut och pinga h4 (192.168.20.4) från h1. Flytta en dator till en annan leaf: den \
               behåller sin gateway. Spine-routrarna är inte gateway för någon. Kräver paketet frr."
            .into();
    t
}

/// En dator och en DNS-server med bara IPv6, en router med NAT64 och en
/// server med bara IPv4.
fn nat64() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [80.0, 140.0]);
    let dns = node(&mut t, NodeKind::Pc, "dns", [80.0, 360.0]);
    let sw = node(&mut t, NodeKind::Switch, "br0", [260.0, 250.0]);
    let r = node(&mut t, NodeKind::Router, "r1", [440.0, 250.0]);
    let srv = node(&mut t, NodeKind::Pc, "server", [640.0, 250.0]);
    for (n, addr) in [(pc, "fd00:10::10/64"), (dns, "fd00:10::53/64")] {
        let l = t.add_link(n, sw);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    let lan = t.add_link(r, sw);
    set(&mut t, lan, r, "eth0", Some("fd00:10::1/64"));
    let net = t.add_link(r, srv);
    set(&mut t, net, r, "eth1", Some("10.0.2.1/24"));
    set(&mut t, net, srv, "eth0", Some("10.0.2.10/24"));
    for n in [pc, dns] {
        let ns = &mut t.node_mut(n).unwrap().ns;
        ns.gateway6 = "fd00:10::1".into();
        ns.disable_ipv6 = false;
    }
    t.node_mut(pc).unwrap().ns.nameservers = vec!["fd00:10::53".into()];
    t.node_mut(dns).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Dns,
        engine: ServiceEngine::Bind9,
        dns64: crate::nat64::DEFAULT_PREFIX.into(),
        zones: vec![Zone {
            name: "lab.test".into(),
            records: vec![DnsRecord {
                kind: DnsRecordKind::A,
                name: "server".into(),
                value: "10.0.2.10".into(),
                priority: 0,
            }],
            ..Zone::default()
        }],
        ..Service::default()
    }];
    let rn = &mut t.node_mut(r).unwrap().ns;
    rn.forwarding = true;
    rn.disable_ipv6 = false;
    rn.nat64 = Some(Default::default());
    t.name = "NAT64 och DNS64".into();
    t.notes = "pc1 har bara IPv6 och server bara IPv4. Starta nätet och kör ping server.lab.test från \
               pc1: DNS-servern (DNS64) svarar med en adress i fd64:ff9b::/96, och r1 (NAT64 med tayga) \
               översätter paketen till IPv4. Spåra vägen från pc1 till server, och se r1:s NAT64-status. \
               Kräver paketen tayga och bind9."
        .into();
    t
}

/// Två Linux-routrar med en gemensam virtuell gatewayadress (VRRP) mot ett
/// nät med två datorer. Båda har en egen upplänk och NAT:ar ut genom den, så
/// svaren går tillbaka genom den router som skickade.
fn vrrp() -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [70.0, 140.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [70.0, 360.0]);
    let sw = node(&mut t, NodeKind::Switch, "br0", [220.0, 250.0]);
    let r1 = t.add_appliance(Appliance::Linuxrouter, [370.0, 120.0]);
    t.node_mut(r1).unwrap().name = "r1".into();
    let r2 = t.add_appliance(Appliance::Linuxrouter, [370.0, 380.0]);
    t.node_mut(r2).unwrap().name = "r2".into();
    let isp = node(&mut t, NodeKind::Router, "isp", [560.0, 250.0]);
    let srv = node(&mut t, NodeKind::Pc, "srv", [720.0, 250.0]);
    for (pc, name, addr) in [(pc1, "v-pc1", "10.50.0.11/24"), (pc2, "v-pc2", "10.50.0.12/24")] {
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, name, None);
        set(&mut t, l, pc, "eth0", Some(addr));
        t.node_mut(pc).unwrap().ns.gateway = "10.50.0.254".into();
    }
    for (r, port, addr) in [(r1, "v-r1", "10.50.0.2/24"), (r2, "v-r2", "10.50.0.3/24")] {
        let l = t.add_link(sw, r);
        set(&mut t, l, sw, port, None);
        set(&mut t, l, r, "eth0", Some(addr));
    }
    for (r, isp_if, mine, theirs) in [
        (r1, "eth0", "100.64.1.2/30", "100.64.1.1/30"),
        (r2, "eth1", "100.64.2.2/30", "100.64.2.1/30"),
    ] {
        let l = t.add_link(r, isp);
        set(&mut t, l, r, "eth1", Some(mine));
        set(&mut t, l, isp, isp_if, Some(theirs));
    }
    let l = t.add_link(isp, srv);
    set(&mut t, l, isp, "eth2", Some("203.0.113.1/24"));
    set(&mut t, l, srv, "eth0", Some("203.0.113.10/24"));
    t.node_mut(srv).unwrap().ns.gateway = "203.0.113.1".into();
    t.node_mut(isp).unwrap().ns.forwarding = true;
    for (r, gw, priority) in [(r1, "100.64.1.1", 150), (r2, "100.64.2.1", 100)] {
        let n = t.node_mut(r).unwrap();
        n.ns.gateway = gw.into();
        n.ns.vrrp = vec![crate::vrrp::VrrpInstance {
            vrid: 10,
            priority,
            address: "10.50.0.254/24".into(),
            track: "eth1".into(),
            ..crate::vrrp::VrrpInstance::default()
        }];
    }
    t.name = "Redundant gateway".into();
    t.notes = "r1 och r2 delar gatewayen 10.50.0.254 med VRRP (keepalived). r1 har högst prioritet och är \
               MASTER. Starta nätet, vänta några sekunder och kör ping 203.0.113.10 från pc1. Stäng sedan av \
               eth0 på r1: r2 tar över och pingen fortsätter. Slå på det igen, så tar r1 tillbaka rollen. Båda \
               bevakar sin upplänk eth1, så r2 tar över även när bara upplänken går ner: prova att stänga av \
               eth0 på isp, som när en kabel dras ur. Liveinfon \
               visar vem som är MASTER. Nät, Feltest kan stänga av r1 och mäta hur länge bytet tar. Kräver \
               paketet keepalived."
        .into();
    t
}

/// Som mallen `vrrp`, men med HSRP som på Cisco: virtuell MAC och preempt.
fn hsrp() -> Topology {
    let mut t = vrrp();
    for (name, priority) in [("r1", 110), ("r2", 100)] {
        let Some(n) = t.nodes.iter_mut().find(|n| n.name == name) else {
            continue;
        };
        n.ns.vrrp.clear();
        n.ns.hsrp = vec![crate::hsrp::HsrpGroup {
            iface: "eth0".into(),
            group: 1,
            v2: true,
            address: "10.50.0.254/24".into(),
            priority,
            preempt: true,
            track: vec![crate::hsrp::Track {
                iface: "eth1".into(),
                decrement: 20,
            }],
            ..crate::hsrp::HsrpGroup::default()
        }];
    }
    t.name = "Redundant gateway med HSRP".into();
    t.notes = "r1 och r2 delar gatewayen 10.50.0.254 med HSRP version 2, som två Cisco-routrar. r1 har \
               högst prioritet och är Active, r2 är Standby. Starta nätet, vänta ungefär en halv minut och \
               kör ping 203.0.113.10 från pc1. Titta sedan på ip neigh i pc1: gatewayen har den virtuella \
               MAC-adressen 00:00:0c:9f:f0:01. Stäng av eth0 på r1: r2 tar över inom holdtiden. Båda bevakar \
               sin upplänk eth1 med avdrag 20 och har preempt: stäng av eth0 på isp, så sänker r1 sin \
               prioritet till 90 och r2 tar över. Liveinfon visar vem som är Active."
        .into();
    t
}

/// En domän `labb.test` med domänkontrollant, en filserver i domänen och två
/// datorer. Anna är lärare och kommer åt utdelningen `prov`, Bo gör det inte.
fn ad() -> Topology {
    use crate::model::{Account, LdapGroup, Share};
    const DC: &str = "10.70.0.1";
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let dc = t.add_appliance(Appliance::Domankontrollant, [160.0, 360.0]);
    t.node_mut(dc).unwrap().name = "dc1".into();
    let fil = t.add_appliance(Appliance::Filserver, [320.0, 360.0]);
    t.node_mut(fil).unwrap().name = "fil1".into();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [480.0, 360.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [640.0, 360.0]);
    for (n, addr) in [
        (dc, "10.70.0.1/24"),
        (fil, "10.70.0.2/24"),
        (pc1, "10.70.0.11/24"),
        (pc2, "10.70.0.12/24"),
    ] {
        let l = t.add_link(n, sw);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    let s = &mut t.node_mut(dc).unwrap().ns.services[0];
    s.accounts = ["anna", "bo"]
        .map(|name| Account {
            name: name.into(),
            ..Account::default()
        })
        .to_vec();
    s.groups = vec![
        LdapGroup {
            name: "larare".into(),
            members: vec!["anna".into()],
        },
        LdapGroup {
            name: "elever".into(),
            members: vec!["bo".into()],
        },
    ];
    let s = &mut t.node_mut(fil).unwrap().ns.services[0];
    s.ad_realm = crate::ad::DEFAULT_REALM.into();
    s.accounts.clear();
    s.shares = vec![
        Share {
            name: "prov".into(),
            users: vec!["larare".into()],
            ..Share::default()
        },
        Share {
            name: "public".into(),
            ..Share::default()
        },
    ];
    for id in [fil, pc1, pc2] {
        t.node_mut(id).unwrap().ns.nameservers = vec![DC.into()];
    }
    for id in [pc1, pc2] {
        t.node_mut(id).unwrap().ns.ad_realm = crate::ad::DEFAULT_REALM.into();
    }
    t.name = "Active Directory med Samba".into();
    t.notes = "dc1 är domänkontrollant för labb.test, fil1 är filserver i domänen och pc1 och pc2 är \
               datorer i den. Alla lösenord är Natlabb123!. Det tar en stund att skapa domänen första \
               gången. Markera pc1 och tryck på Prova inloggning för anna och bo. I pc1:s kommandorad: \
               export KRB5_CONFIG=/run/natlabb/ad/pc1/krb5.conf, kinit anna och smbclient \
               //fil1.labb.test/prov --use-kerberos=required -c ls. Anna är i gruppen larare och kommer \
               åt utdelningen prov, Bo gör det inte. Båda kommer åt public."
        .into();
    t
}

/// Två routrar i AS 65001 och 65002 med en dator bakom varje.
fn bgp() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "r1", [260.0, 200.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [540.0, 200.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [140.0, 380.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [660.0, 380.0]);
    let cables = [
        (pc1, "eth0", "10.1.0.10/24", r1, "eth0", "10.1.0.1/24"),
        (pc2, "eth0", "10.2.0.10/24", r2, "eth0", "10.2.0.1/24"),
        (r1, "eth1", "10.0.12.1/30", r2, "eth1", "10.0.12.2/30"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.2.0.1".into();
    for (id, asn, peer, peer_as, net, rid) in [
        (r1, 65001, "10.0.12.2", 65002, "10.1.0.0/24", "1.1.1.1"),
        (r2, 65002, "10.0.12.1", 65001, "10.2.0.0/24", "2.2.2.2"),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.bgp = Some(crate::frr::Bgp {
            asn,
            router_id: rid.into(),
            neighbors: vec![crate::frr::BgpNeighbor {
                address: peer.into(),
                remote_as: peer_as,
                next_hop_self: false,
                ..crate::frr::BgpNeighbor::default()
            }],
            networks: vec![net.into()],
            ..Default::default()
        });
    }
    t.name = "BGP mellan två AS".into();
    t.notes = "r1 (AS 65001) och r2 (AS 65002) är eBGP-grannar och annonserar var sitt nät. Starta \
               nätet, vänta tills sessionen är Established (se BGP-sessioner för r1) och kör ping \
               10.2.0.10 från pc1. Kräver paketet frr."
        .into();
    t
}

/// Offret (AS 65001), ett AS som av misstag annonserar en del av offrets nät
/// (AS 65002), operatören (AS 65000) som kontrollerar med RPKI och en kund
/// (AS 65003).
fn rpki() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [80.0, 220.0]);
    let kund = node(&mut t, NodeKind::Router, "kund", [220.0, 220.0]);
    let transit = node(&mut t, NodeKind::Router, "transit", [380.0, 220.0]);
    let offer = node(&mut t, NodeKind::Router, "offer", [560.0, 120.0]);
    let fel = node(&mut t, NodeKind::Router, "fel", [560.0, 320.0]);
    let server = node(&mut t, NodeKind::Pc, "server", [720.0, 120.0]);
    let kopia = node(&mut t, NodeKind::Pc, "kopia", [720.0, 320.0]);
    let srv = node(&mut t, NodeKind::Pc, "rpki", [380.0, 380.0]);
    let cables = [
        (pc, "eth0", "10.3.0.10/24", kund, "eth0", "10.3.0.1/24"),
        (kund, "eth1", "10.0.3.2/30", transit, "eth0", "10.0.3.1/30"),
        (transit, "eth1", "10.0.1.1/30", offer, "eth0", "10.0.1.2/30"),
        (transit, "eth2", "10.0.2.1/30", fel, "eth0", "10.0.2.2/30"),
        (transit, "eth3", "10.9.0.1/30", srv, "eth0", "10.9.0.2/30"),
        (offer, "eth1", "203.0.113.1/24", server, "eth0", "203.0.113.10/24"),
        (fel, "eth1", "203.0.113.2/25", kopia, "eth0", "203.0.113.20/25"),
    ];
    for (a, ia, addr_a, b, ib, addr_b) in cables {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    for (id, gw) in [
        (pc, "10.3.0.1"),
        (server, "203.0.113.1"),
        (kopia, "203.0.113.2"),
        (srv, "10.9.0.1"),
    ] {
        t.node_mut(id).unwrap().ns.gateway = gw.into();
    }
    let speaker = |asn: u32, rid: &str, peers: &[(&str, u32)], nets: &[&str]| crate::frr::Bgp {
        asn,
        router_id: rid.into(),
        neighbors: peers
            .iter()
            .map(|(address, remote_as)| crate::frr::BgpNeighbor {
                address: (*address).into(),
                remote_as: *remote_as,
                ..Default::default()
            })
            .collect(),
        networks: nets.iter().map(|x| (*x).to_string()).collect(),
        ..Default::default()
    };
    let mut transit_bgp = speaker(
        65000,
        "1.1.1.1",
        &[("10.0.3.2", 65003), ("10.0.1.2", 65001), ("10.0.2.2", 65002)],
        &[],
    );
    transit_bgp.rpki = crate::rpki::Client {
        mode: crate::rpki::Mode::Reject,
        servers: vec!["rpki".into()],
    };
    let routers = [
        (transit, transit_bgp),
        (
            kund,
            speaker(65003, "3.3.3.3", &[("10.0.3.1", 65000)], &["10.3.0.0/24"]),
        ),
        (
            offer,
            speaker(65001, "4.4.4.4", &[("10.0.1.1", 65000)], &["203.0.113.0/24"]),
        ),
        (
            fel,
            speaker(65002, "5.5.5.5", &[("10.0.2.1", 65000)], &["203.0.113.0/25"]),
        ),
    ];
    for (id, b) in routers {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.bgp = Some(b);
    }
    let roa = |prefix: &str, asn: u32| crate::rpki::Roa {
        prefix: prefix.into(),
        max_length: 0,
        asn,
    };
    t.node_mut(srv).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Rpki,
        engine: ServiceEngine::Stayrtr,
        roas: vec![roa("203.0.113.0/24", 65001), roa("10.3.0.0/24", 65003)],
        ..Service::default()
    }];
    t.name = "RPKI: en felaktig BGP-annonsering".into();
    t.notes = "offer (AS 65001) äger 203.0.113.0/24. fel (AS 65002) annonserar av misstag \
               203.0.113.0/25, som är en del av offrets nät. rpki har ROA:n som säger att bara AS 65001 \
               får annonsera nätet, och transit nekar ogiltiga rutter. Starta nätet, vänta en halv minut \
               och kör traceroute -n 203.0.113.10 från pc1: vägen går till offer. Sätt transit till \
               \"ingen kontroll\", bygg igen och kör om: nu går trafiken till fel, för en längre \
               prefix går före, och server nås inte längre. Titta på BGP och RPKI i panelen för transit. Kräver paketen frr, \
               frr-rpki-rtrlib och stayrtr."
        .into();
    t
}

fn lab_01a() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "a", [200.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "b", [600.0, 340.0]);
    let la = t.add_link(sw, a);
    let lb = t.add_link(sw, b);
    set(&mut t, la, sw, "v-a", None);
    set(&mut t, la, a, "eth0", Some("192.168.10.1/24"));
    set(&mut t, lb, sw, "v-b", None);
    set(&mut t, lb, b, "eth0", Some("192.168.10.2/24"));
    t.name = "Labb 01A – Ett första virtuellt nät".into();
    t.notes = "Två datorer i samma nät, kopplade till en Linuxbrygga. \
               Starta nätet och kör ping 192.168.10.2 från a. Följ gärna paketen med en fångst på v-a."
        .into();
    t
}

fn containrar() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Container, "ct-alpine1", [100.0, 340.0]);
    let b = node(&mut t, NodeKind::Container, "ct-alpine2", [300.0, 340.0]);
    let w = node(&mut t, NodeKind::Container, "ct-web", [500.0, 340.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [700.0, 340.0]);
    for (n, img) in [(a, "alpine:latest"), (b, "alpine:latest"), (w, "nginx:alpine")] {
        t.node_mut(n).unwrap().container.image = img.into();
    }
    for (n, addr) in [
        (a, "10.0.50.11/24"),
        (b, "10.0.50.12/24"),
        (w, "10.0.50.20/24"),
        (pc, "10.0.50.30/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    t.name = "Containrar på en switch".into();
    t.notes = "Tre containrar (två Alpine och en nginx) och en vanlig dator på samma Linuxbrygga, nät 10.0.50.0/24. \
               Kräver Docker eller Podman och en avbild som går att hämta första gången. \
               Starta nätet och kör ping 10.0.50.12 från ct-alpine1, eller hämta http://10.0.50.20/ från pc1."
        .into();
    t
}

fn kubernetes() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [380.0, 220.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [380.0, 80.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [620.0, 80.0]);
    let k1 = t.add_appliance(Appliance::Kubernetes, [180.0, 380.0]);
    let k2 = t.add_appliance(Appliance::Kubernetes, [380.0, 380.0]);
    let k3 = t.add_appliance(Appliance::Kubernetes, [580.0, 380.0]);
    let lr = t.add_link(sw, r1);
    set(&mut t, lr, sw, "v-r1", None);
    set(&mut t, lr, r1, "eth0", Some("10.60.0.1/24"));
    let lp = t.add_link(r1, pc);
    set(&mut t, lp, r1, "eth1", Some("10.60.1.1/24"));
    set(&mut t, lp, pc, "eth0", Some("10.60.1.10/24"));
    t.node_mut(pc).unwrap().ns.gateway = "10.60.1.1".into();
    for (n, addr) in [
        (k1, "10.60.0.11/24"),
        (k2, "10.60.0.12/24"),
        (k3, "10.60.0.13/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
        t.node_mut(n).unwrap().ns.gateway = "10.60.0.1".into();
    }
    crate::k8s::cluster_mut(&mut t, crate::k8s::DEFAULT_CLUSTER).apps = vec![crate::k8s::App {
        name: "web".into(),
        image: "nginx:alpine".into(),
        replicas: 2,
        port: 80,
        expose: crate::k8s::Expose::NodePort,
        node_port: 30080,
        ..Default::default()
    }];
    t.name = "Kubernetes-kluster med k3s".into();
    t.notes = "k8s1 är server, k8s2 och k8s3 är agenter. Webbappen web kör i två repliker och nås från pc1 med \
               curl http://10.60.0.11:30080/ när klustret är redo. Noderna kör med full tillgång till datorn. \
               Kräver Docker eller Podman; avbilderna hämtas första gången."
        .into();
    t
}

/// Ett kluster på en switch, med en router och en dator utanför. Noderna får
/// adresserna 10.60.0.11 och uppåt.
fn k8s_net(nodes: &[crate::k8s::Role]) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [380.0, 220.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [380.0, 80.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [620.0, 80.0]);
    let lr = t.add_link(sw, r1);
    set(&mut t, lr, sw, "v-r1", None);
    set(&mut t, lr, r1, "eth0", Some("10.60.0.1/24"));
    let lp = t.add_link(r1, pc);
    set(&mut t, lp, r1, "eth1", Some("10.60.1.1/24"));
    set(&mut t, lp, pc, "eth0", Some("10.60.1.10/24"));
    t.node_mut(pc).unwrap().ns.gateway = "10.60.1.1".into();
    let left = 380.0 - 100.0 * (nodes.len() as f32 - 1.0);
    for (i, role) in nodes.iter().enumerate() {
        let n = t.add_appliance(Appliance::Kubernetes, [left + 200.0 * i as f32, 380.0]);
        if let Some(k) = &mut t.node_mut(n).unwrap().container.k8s {
            k.role = *role;
        }
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(&format!("10.60.0.{}/24", 11 + i)));
        t.node_mut(n).unwrap().ns.gateway = "10.60.0.1".into();
    }
    t
}

fn kubernetes_appar() -> Topology {
    use crate::k8s::{Access, App, Volume};
    let mut t = k8s_net(&[crate::k8s::Role::Server]);
    let app = |name: &str| App {
        name: name.into(),
        image: "nginx:alpine".into(),
        replicas: 1,
        port: 80,
        ..App::default()
    };
    crate::k8s::cluster_mut(&mut t, crate::k8s::DEFAULT_CLUSTER).apps = vec![
        App {
            host: "web.lab".into(),
            ..app("web")
        },
        App {
            access: Access::Apps,
            allowed_from: vec!["web".into()],
            volume: Some(Volume {
                size_mb: 100,
                path: "/data".into(),
            }),
            ..app("db")
        },
        app("gast"),
    ];
    t.name = "Kubernetes: Ingress, regler och lagring".into();
    t.notes = "En server, k8s1. web nås från pc1 med curl -H 'Host: web.lab' http://10.60.0.11/ . db får bara nås av \
               web: prova i fönstret Kubernetes från web till db (går) och från gast till db (nekas). Filer i /data i \
               db finns kvar när appen startas om, men försvinner när nätet rivs. Noden kör med full tillgång till \
               datorn. Kräver Docker eller Podman; avbilderna hämtas första gången."
        .into();
    t
}

fn kubernetes_ha() -> Topology {
    use crate::k8s::Role;
    let mut t = k8s_net(&[Role::Server, Role::Server, Role::Server, Role::Agent]);
    crate::k8s::cluster_mut(&mut t, crate::k8s::DEFAULT_CLUSTER).apps = vec![crate::k8s::App {
        name: "web".into(),
        image: "nginx:alpine".into(),
        replicas: 2,
        port: 80,
        expose: crate::k8s::Expose::NodePort,
        node_port: 30080,
        ..Default::default()
    }];
    t.name = "Kubernetes med tre servrar".into();
    t.notes = "k8s1, k8s2 och k8s3 är servrar med etcd, k8s4 är agent. Fönstret Kubernetes visar hur många servrar som \
               är redo och om kvorum finns. Stoppa en server: klustret svarar fortfarande. Stoppas två går det inte att \
               ändra. web nås från pc1 med curl http://10.60.0.14:30080/ . Noderna kör med full tillgång till datorn. \
               Räkna med ungefär 4 GB minne. Kräver Docker eller Podman."
        .into();
    t
}

fn webbserver() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let web = t.add_appliance(Appliance::Webbserver, [200.0, 360.0]);
    t.node_mut(web).unwrap().name = "web1".into();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [600.0, 360.0]);
    let lw = t.add_link(sw, web);
    set(&mut t, lw, sw, "v-web1", None);
    set(&mut t, lw, web, "eth0", Some("10.30.0.10/24"));
    let lp = t.add_link(sw, pc);
    set(&mut t, lp, sw, "v-pc1", None);
    set(&mut t, lp, pc, "eth0", Some("10.30.0.20/24"));
    t.name = "Webbserver på en switch".into();
    t.notes = "web1 är en dator med en webbserver (Nginx) på port 80, pc1 är klienten. \
               Starta nätet och hämta sidan från pc1 med curl http://10.30.0.10/. \
               Byt motor, port eller egen HTML i inspektorn för web1, eller med \
               natlabb_edit set_device service_engine, service_port och service_page."
        .into();
    t
}

fn lastbalanserare() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let web1 = t.add_appliance(Appliance::Webbserver, [120.0, 360.0]);
    t.node_mut(web1).unwrap().name = "web1".into();
    let web2 = t.add_appliance(Appliance::Webbserver, [300.0, 360.0]);
    t.node_mut(web2).unwrap().name = "web2".into();
    let lb = t.add_appliance(Appliance::Lastbalanserare, [480.0, 360.0]);
    t.node_mut(lb).unwrap().name = "lb1".into();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [660.0, 360.0]);
    for (n, addr) in [
        (web1, "10.40.0.11/24"),
        (web2, "10.40.0.12/24"),
        (lb, "10.40.0.10/24"),
        (pc, "10.40.0.20/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    t.node_mut(lb).unwrap().ns.services[0].backends = vec![
        Backend {
            address: "10.40.0.11".into(),
            port: 0,
        },
        Backend {
            address: "10.40.0.12".into(),
            port: 0,
        },
    ];
    t.name = "Lastbalanserade webbservrar".into();
    t.notes = "lb1 delar trafiken mellan web1 och web2 med HAProxy. pc1 är klienten. \
               Starta nätet och hämta sidan flera gånger från pc1 med curl http://10.40.0.10/; \
               svaren kommer i tur och ordning från web1 och web2. Byt algoritm, backends och \
               hälsokontroll i inspektorn för lb1, eller med natlabb_edit set_device \
               service_backends, service_algorithm och service_health_check."
        .into();
    t
}

fn epost() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let dns = t.add_appliance(Appliance::Dns, [160.0, 360.0]);
    t.node_mut(dns).unwrap().name = "dns1".into();
    let mail1 = t.add_appliance(Appliance::Epostserver, [320.0, 360.0]);
    t.node_mut(mail1).unwrap().name = "mail1".into();
    let mail2 = t.add_appliance(Appliance::Epostserver, [480.0, 360.0]);
    t.node_mut(mail2).unwrap().name = "mail2".into();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [640.0, 360.0]);
    for (n, addr) in [
        (dns, "10.45.0.53/24"),
        (mail1, "10.45.0.25/24"),
        (mail2, "10.45.0.26/24"),
        (pc, "10.45.0.10/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
        if n != dns {
            t.node_mut(n).unwrap().ns.nameservers = vec!["10.45.0.53".into()];
        }
    }
    let record = |kind, name: &str, value: &str| DnsRecord {
        kind,
        name: name.into(),
        value: value.into(),
        priority: if kind == DnsRecordKind::Mx { 10 } else { 0 },
    };
    let mut zones = Vec::new();
    for (mail, domain, addr, user) in [
        (mail1, "norr.lab", "10.45.0.25", "anna"),
        (mail2, "syd.lab", "10.45.0.26", "bo"),
    ] {
        let s = &mut t.node_mut(mail).unwrap().ns.services[0];
        s.mail_domain = domain.into();
        s.accounts[0].name = user.into();
        zones.push(Zone {
            name: domain.into(),
            records: vec![
                record(DnsRecordKind::Mx, "@", &format!("mail.{domain}")),
                record(DnsRecordKind::A, "mail", addr),
            ],
            ..Zone::default()
        });
    }
    t.node_mut(dns).unwrap().ns.services[0].zones = zones;
    t.name = "E-post mellan två domäner".into();
    t.notes = "mail1 har domänen norr.lab (brevlådan anna) och mail2 syd.lab (brevlådan bo), båda \
               med lösenordet natlabb. dns1 har en MX-post för varje domän. Skicka ett brev från pc1 \
               med curl smtp://10.45.0.25 --mail-from anna@norr.lab --mail-rcpt bo@syd.lab \
               --user anna@norr.lab:natlabb -T brev.txt och läs det med \
               curl 'imap://10.45.0.26/INBOX;UID=1' --user bo@syd.lab:natlabb. Byt domän, brevlådor \
               och lösenord i inspektorn, eller med natlabb_edit set_device service_mail_domain och \
               service_accounts."
        .into();
    t
}

fn proxyserver() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let proxy = t.add_appliance(Appliance::Proxyserver, [180.0, 360.0]);
    t.node_mut(proxy).unwrap().name = "proxy1".into();
    let web = t.add_appliance(Appliance::Webbserver, [400.0, 360.0]);
    t.node_mut(web).unwrap().name = "web1".into();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [620.0, 360.0]);
    for (n, addr) in [
        (proxy, "10.55.0.10/24"),
        (web, "10.55.0.20/24"),
        (pc, "10.55.0.30/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    t.node_mut(proxy).unwrap().ns.services[0].allowed_networks = vec!["10.55.0.0/24".into()];
    t.node_mut(proxy).unwrap().ns.services[0].blocked_domains = vec!["exempel.se".into()];
    t.name = "Proxyserver på en switch".into();
    t.notes = "proxy1 är en dator med en proxyserver (Squid), web1 en webbserver (Nginx) och \
               pc1 klienten. Starta nätet och hämta sidan genom proxyn från pc1 med \
               curl -x http://10.55.0.10:3128 http://10.55.0.20/. En blockerad domän nekas. \
               Byt motor, port, tillåtna nät och blockerade domäner i inspektorn för proxy1, \
               eller med natlabb_edit set_device service_engine, service_port, \
               service_allowed_networks och service_blocked_domains."
        .into();
    t
}

/// En brandvägg mellan ett innernät och en DMZ. Klienterna får hämta
/// webbsidan i DMZ, men DMZ får inte starta trafik inåt.
fn brandvagg() -> Topology {
    let mut t = Topology::default();
    let inside = node(&mut t, NodeKind::Switch, "br0", [180.0, 120.0]);
    let dmz = node(&mut t, NodeKind::Switch, "br1", [620.0, 120.0]);
    let fw = t.add_appliance(Appliance::Brandvagg, [400.0, 260.0]);
    t.node_mut(fw).unwrap().name = "fw1".into();
    let pc = node(&mut t, NodeKind::Pc, "pc1", [120.0, 420.0]);
    let web = t.add_appliance(Appliance::Webbserver, [700.0, 420.0]);
    t.node_mut(web).unwrap().name = "web1".into();
    // Innernätet på eth0 och DMZ på eth1.
    for (sw, n, sw_port, iface, addr) in [
        (inside, fw, "v-fw1in", "eth0", "10.70.0.1/24"),
        (dmz, fw, "v-fw1dmz", "eth1", "10.71.0.1/24"),
        (inside, pc, "v-pc1", "eth0", "10.70.0.20/24"),
        (dmz, web, "v-web1", "eth0", "10.71.0.10/24"),
    ] {
        let l = t.add_link(sw, n);
        set(&mut t, l, sw, sw_port, None);
        set(&mut t, l, n, iface, Some(addr));
    }
    t.node_mut(pc).unwrap().ns.gateway = "10.70.0.1".into();
    t.node_mut(web).unwrap().ns.gateway = "10.71.0.1".into();
    {
        let n = t.node_mut(fw).unwrap();
        n.ns.firewall_zones = vec![
            FirewallZone {
                name: "inside".into(),
                ifaces: vec!["eth0".into()],
                // Bara det reglerna tillåter går ut ur innernätet.
                policy: FirewallAction::Deny,
            },
            FirewallZone {
                name: "dmz".into(),
                ifaces: vec!["eth1".into()],
                policy: FirewallAction::Deny,
            },
        ];
        n.ns.firewall_rules = vec![
            // Klienterna får bara hämta webbsidan i DMZ på HTTP.
            FirewallRule {
                in_zone: "inside".into(),
                out_zone: "dmz".into(),
                proto: FirewallProto::Tcp,
                port: 80,
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // DMZ får inte starta trafik inåt, och försöken loggas.
            FirewallRule {
                in_zone: "dmz".into(),
                out_zone: "inside".into(),
                action: FirewallAction::Deny,
                log: true,
                ..FirewallRule::default()
            },
        ];
    }
    t.name = "Brandvägg med DMZ".into();
    t.notes = "fw1 är en brandvägg med zonen inside (eth0, 10.70.0.0/24) och zonen dmz \
               (eth1, 10.71.0.0/24). web1 är en webbserver i DMZ och pc1 klienten. Starta \
               nätet och hämta sidan från pc1 med curl http://10.71.0.10/. DMZ får bara svara \
               på trafik som klienterna har börjat. Ändra zoner och regler i inspektorn för fw1, \
               eller med natlabb_edit set_device firewall_zones och firewall_rules."
        .into();
    tests(
        &mut t,
        vec![
            reaches("pc1", "web1", Some(80), true),
            reaches("pc1", "web1", None, false),
            reaches("web1", "pc1", None, false),
        ],
    );
    t
}

/// Webbservern nås bara på port 80 och 443 från kontoret. Listan ut mot
/// servern släpper in anropen, och listan in från servern släpper bara svaren
/// (`established`).
fn acl() -> Topology {
    let mut t = Topology::default();
    let r = node(&mut t, NodeKind::Router, "r1", [400.0, 220.0]);
    let office = node(&mut t, NodeKind::Pc, "kontor", [120.0, 120.0]);
    let guest = node(&mut t, NodeKind::Pc, "gast", [120.0, 340.0]);
    let web = t.add_appliance(Appliance::Webbserver, [680.0, 220.0]);
    t.node_mut(web).unwrap().name = "web1".into();
    for (n, iface, net) in [
        (office, "eth0", "10.60.1"),
        (web, "eth1", "10.60.2"),
        (guest, "eth2", "10.60.3"),
    ] {
        let l = t.add_link(r, n);
        set(&mut t, l, r, iface, Some(&format!("{net}.1/24")));
        set(&mut t, l, n, "eth0", Some(&format!("{net}.10/24")));
        t.node_mut(n).unwrap().ns.gateway = format!("{net}.1");
    }
    let list = |name: &str, lines: &[&str]| {
        let mut a = crate::acl::Acl {
            name: name.into(),
            extended: true,
            entries: Vec::new(),
        };
        for line in lines {
            let e = crate::acl::parse_entry(line, true).unwrap();
            a.insert(e).unwrap();
        }
        a
    };
    let n = t.node_mut(r).unwrap();
    n.ns.acls = vec![
        list(
            "TO-WEB",
            &["permit tcp 10.60.1.0 0.0.0.255 host 10.60.2.10 eq 80 443"],
        ),
        list(
            "FROM-WEB",
            &["permit tcp host 10.60.2.10 10.60.1.0 0.0.0.255 established"],
        ),
    ];
    n.ns.acl_bind = vec![
        crate::acl::AclBind {
            iface: "eth1".into(),
            out: true,
            acl: "TO-WEB".into(),
        },
        crate::acl::AclBind {
            iface: "eth1".into(),
            out: false,
            acl: "FROM-WEB".into(),
        },
    ];
    t.name = "Access-listor: bara webben släpps fram".into();
    t.notes = "r1 har två access-listor mot webbservern web1 (10.60.2.10). TO-WEB ut på eth1 \
               släpper bara TCP 80 och 443 från kontoret (10.60.1.0/24). FROM-WEB in på eth1 släpper \
               bara svaren (established): listorna har inget minne, så utan den raden kommer inget \
               tillbaka, och servern kan inte börja en egen anslutning. Prova curl http://10.60.2.10/ \
               från kontor och gast, och ping: den stoppas av det dolda deny any sist. Visa räknarna \
               med show access-lists i kommandoraden för r1."
        .into();
    tests(
        &mut t,
        vec![
            reaches("kontor", "web1", Some(80), true),
            reaches("gast", "web1", Some(80), false),
            reaches("kontor", "web1", None, false),
        ],
    );
    t
}

/// En övervakning som frågar en router och en dator bakom den.
fn overvakning() -> Topology {
    let mut t = Topology::default();
    let mon = t.add_appliance(Appliance::Overvakning, [120.0, 220.0]);
    t.node_mut(mon).unwrap().name = "mon1".into();
    let r1 = node(&mut t, NodeKind::Router, "r1", [400.0, 220.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [680.0, 220.0]);
    let a = t.add_link(mon, r1);
    set(&mut t, a, mon, "eth0", Some("10.90.1.10/24"));
    set(&mut t, a, r1, "eth0", Some("10.90.1.1/24"));
    let b = t.add_link(r1, pc1);
    set(&mut t, b, r1, "eth1", Some("10.90.2.1/24"));
    set(&mut t, b, pc1, "eth0", Some("10.90.2.10/24"));
    t.node_mut(mon).unwrap().ns.gateway = "10.90.1.1".into();
    t.node_mut(pc1).unwrap().ns.gateway = "10.90.2.1".into();
    t.node_mut(r1).unwrap().ns.forwarding = true;
    t.node_mut(mon).unwrap().ns.services[0].targets = vec!["10.90.1.1".into(), "10.90.2.10".into()];
    for id in [r1, pc1] {
        t.node_mut(id).unwrap().ns.services.push(Service {
            kind: ServiceKind::Snmp,
            engine: ServiceEngine::Snmpd,
            ..Service::default()
        });
    }
    t.name = "Övervakning med SNMP".into();
    t.notes = "mon1 frågar SNMP-agenterna på r1 (10.90.1.1) och pc1 (10.90.2.10). Starta nätet, \
               stäng sedan av länken mellan r1 och pc1 (till exempel ip link set eth1 down i r1): \
               efter några sekunder visas larm i Nätverksöversikten och på ritytan. Slå på länken \
               igen så försvinner larmen."
        .into();
    t
}

/// Två kontor med var sin VPN-gateway och en dator bakom. Kabeln mellan
/// gatewayerna är det publika nätet, och WireGuard-tunneln går över den.
fn vpn() -> Topology {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "br0", [120.0, 140.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "br1", [680.0, 140.0]);
    let gw1 = t.add_appliance(Appliance::Vpn, [260.0, 280.0]);
    t.node_mut(gw1).unwrap().name = "gw1".into();
    let gw2 = t.add_appliance(Appliance::Vpn, [540.0, 280.0]);
    t.node_mut(gw2).unwrap().name = "gw2".into();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [120.0, 420.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [680.0, 420.0]);
    // Kontorsnäten på eth0 och det publika nätet mellan gatewayerna på eth1.
    for (sw, n, sw_port, addr) in [
        (sw1, gw1, "v-gw1", "10.60.1.1/24"),
        (sw1, pc1, "v-pc1", "10.60.1.10/24"),
        (sw2, gw2, "v-gw2", "10.60.2.1/24"),
        (sw2, pc2, "v-pc2", "10.60.2.10/24"),
    ] {
        let l = t.add_link(sw, n);
        set(&mut t, l, sw, sw_port, None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    // Kabeln mellan gatewayerna: WireGuard skickar tunneln över den.
    let wan = t.add_link(gw1, gw2);
    set(&mut t, wan, gw1, "eth1", Some("10.60.0.1/24"));
    set(&mut t, wan, gw2, "eth1", Some("10.60.0.2/24"));
    t.node_mut(pc1).unwrap().ns.gateway = "10.60.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.60.2.1".into();
    for (gw, addr, net) in [
        (gw1, "10.99.0.1/24", "10.60.1.0/24"),
        (gw2, "10.99.0.2/24", "10.60.2.0/24"),
    ] {
        let s = &mut t.node_mut(gw).unwrap().ns.services[0];
        s.vpn_address = addr.into();
        s.vpn_networks = vec![net.into()];
    }
    t.name = "VPN mellan två kontor".into();
    t.notes = "gw1 och gw2 är VPN-gateways (WireGuard) för varsitt kontor: pc1 bakom gw1 \
               (10.60.1.0/24) och pc2 bakom gw2 (10.60.2.0/24). Kabeln mellan gatewayerna \
               (10.60.0.0/24) är det publika nätet, och tunneln (10.99.0.0/24) går över den. \
               Starta nätet och pinga pc2 från pc1 med ping 10.60.2.10; trafiken går genom \
               tunneln. Byt motor, tunneladress och nät i inspektorn för gatewayerna, eller \
               med natlabb_edit set_device service_engine, service_vpn_address och \
               service_vpn_networks."
        .into();
    t
}

/// Tre användare i samma kontorsnät, en åtkomstgateway och två program
/// bakom den (se `crate::zerotrust`).
fn zerotrust() -> Topology {
    use crate::zerotrust::{ZtApp, ZtConfig, ZtUser};
    let mut t = Topology {
        name: "Zero trust med åtkomstgateway".into(),
        notes: "Alla datorer sitter i samma nät, men det räcker inte. Gatewayen släpper in efter \
                certifikat och grupp. Bygg nätet, öppna Zero trust och prova: anställd får Intranät \
                men inte Lön, gästen får inget, administratören får båda. Spärra ett certifikat under \
                Användare och tillämpa: datorn byggs inte om, men nekas direkt. I konsolen på en dator: \
                curl --cert /run/natlabb/zt/anstalld-pc/anna.pem --key \
                /run/natlabb/zt/anstalld-pc/anna.key https://intranat.foretag.test/"
            .into(),
        ..Topology::default()
    };
    let sw = node(&mut t, NodeKind::Switch, "kontor", [380.0, 220.0]);
    let hosts = [
        ("anstalld-pc", "10.60.0.11/24", [80.0, 80.0]),
        ("gast-pc", "10.60.0.12/24", [80.0, 220.0]),
        ("admin-pc", "10.60.0.13/24", [80.0, 360.0]),
        ("gateway", "10.60.0.2/24", [640.0, 80.0]),
        ("intranat", "10.60.0.3/24", [640.0, 200.0]),
        ("lon", "10.60.0.4/24", [640.0, 320.0]),
        ("dns", "10.60.0.5/24", [380.0, 420.0]),
    ];
    let ids: Vec<NodeId> = hosts
        .iter()
        .map(|(name, addr, pos)| {
            let id = node(&mut t, NodeKind::Pc, name, *pos);
            let l = t.add_link(id, sw);
            set(&mut t, l, id, "eth0", Some(addr));
            set(&mut t, l, sw, &format!("v-{name}"), None);
            id
        })
        .collect();
    let [staff, guest, admin, gw, intranet, pay, dns] = ids[..] else {
        return t;
    };
    for id in [staff, guest, admin, gw] {
        if let Some(n) = t.node_mut(id) {
            n.ns.nameservers = vec!["10.60.0.5".into()];
        }
    }
    let web = |text: &str| Service {
        page: format!("<h1>{text}</h1>\n"),
        ..Service::default()
    };
    if let Some(n) = t.node_mut(intranet) {
        n.ns.services = vec![web("Intranätet")];
    }
    if let Some(n) = t.node_mut(pay) {
        n.ns.services = vec![web("Lönesystemet")];
    }
    let rec = |name: &str| DnsRecord {
        kind: DnsRecordKind::A,
        name: name.into(),
        value: "10.60.0.2".into(),
        priority: 0,
    };
    if let Some(n) = t.node_mut(dns) {
        n.ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            zones: vec![Zone {
                name: "foretag.test".into(),
                records: vec![rec("intranat"), rec("lon")],
                ..Zone::default()
            }],
            ..Service::default()
        }];
    }
    let user = |name: &str, group: &str, device: NodeId| ZtUser {
        name: name.into(),
        groups: vec![group.into()],
        devices: vec![device],
        ..ZtUser::default()
    };
    let app = |name: &str, dns: &str, backend: NodeId, groups: &[&str]| ZtApp {
        name: name.into(),
        dns: dns.into(),
        backend,
        groups: groups.iter().map(|g| g.to_string()).collect(),
        protect: true,
        ..ZtApp::default()
    };
    let mut pay_app = app("Lön", "lon.foretag.test", pay, &["Admin"]);
    pay_app.managed_only = true;
    if let Some(n) = t.node_mut(gw) {
        n.ns.services = vec![Service {
            kind: ServiceKind::AccessGateway,
            engine: ServiceEngine::Nginx,
            zt: Some(Box::new(ZtConfig {
                users: vec![
                    user("anna", "Personal", staff),
                    user("gustav", "Gäst", guest),
                    user("alma", "Admin", admin),
                ],
                apps: vec![
                    app(
                        "Intranät",
                        "intranat.foretag.test",
                        intranet,
                        &["Personal", "Admin"],
                    ),
                    pay_app,
                ],
                managed: vec![staff, admin],
                short_lived: false,
            })),
            ..Service::default()
        }];
    }
    t
}

/// En klient, en webbrandvägg och två webbservrar (se `crate::waf`).
pub(crate) fn waf() -> Topology {
    let mut t = Topology {
        name: "Webbrandvägg framför webbservrar".into(),
        notes: "waf1 tar emot all webbtrafik och skickar den vidare till web1 och web2. Servrarna går inte \
                att nå direkt. Bygg nätet, öppna Webbrandvägg och tryck Prova: den vanliga sidan släpps, \
                de tre andra begärandena stoppas. Prova läget Upptäck och se skillnaden. I konsolen på \
                pc1: curl https://10.80.0.2/"
            .into(),
        ..Topology::default()
    };
    let sw = node(&mut t, NodeKind::Switch, "sw1", [360.0, 220.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [100.0, 220.0]);
    let gw = t.add_appliance(Appliance::Webbrandvagg, [360.0, 80.0]);
    let web1 = t.add_appliance(Appliance::Webbserver, [620.0, 160.0]);
    let web2 = t.add_appliance(Appliance::Webbserver, [620.0, 320.0]);
    for (id, name) in [(gw, "waf1"), (web1, "web1"), (web2, "web2")] {
        if let Some(n) = t.node_mut(id) {
            n.name = name.into();
        }
    }
    for (id, name, addr) in [
        (pc, "pc1", "10.80.0.10/24"),
        (gw, "waf1", "10.80.0.2/24"),
        (web1, "web1", "10.80.0.3/24"),
        (web2, "web2", "10.80.0.4/24"),
    ] {
        let l = t.add_link(id, sw);
        set(&mut t, l, id, "eth0", Some(addr));
        set(&mut t, l, sw, &format!("v-{name}"), None);
    }
    if let Some(s) = t.node_mut(gw).and_then(|n| n.ns.services.first_mut()) {
        s.https = true;
        s.backends = ["10.80.0.3", "10.80.0.4"]
            .map(|a| crate::model::Backend {
                address: a.into(),
                port: 80,
            })
            .to_vec();
        s.waf.get_or_insert_default().protect = true;
    }
    t
}

/// En företagsdator, företagets DNS-server, en extern DoH-server och routern
/// med reglerna (se `crate::kryptdns`).
pub(crate) fn doh() -> Topology {
    let mut t = Topology {
        name: "Krypterad DNS på företaget".into(),
        notes: "pc1 frågar dns1 över DoT. Routern r1 spärrar DoT och DoH till ext (en DNS-server på \
                \"internet\") och styr om all vanlig DNS till dns1. Bygg nätet och prova på pc1: \
                dig www.foretag.test (krypterat till dns1), dig +https @203.0.113.53 www.exempel.test \
                (spärrat), dig @203.0.113.53 www.foretag.test (omstyrt) och \
                dig use-application-dns.net (finns inte). Markera r1 för att se vem som försökt. \
                Fånga på kabeln mellan pc1 och r1 och jämför med Vanlig DNS på pc1: namnet syns bara då."
            .into(),
        ..Topology::default()
    };
    let pc = node(&mut t, NodeKind::Pc, "pc1", [100.0, 220.0]);
    let r = node(&mut t, NodeKind::Router, "r1", [360.0, 220.0]);
    let dns = node(&mut t, NodeKind::Pc, "dns1", [360.0, 420.0]);
    let ext = node(&mut t, NodeKind::Pc, "ext", [640.0, 220.0]);
    for (a, ia, ib, b, addr_a, addr_b) in [
        (pc, "eth0", "eth0", r, "10.90.1.10/24", "10.90.1.1/24"),
        (dns, "eth0", "eth1", r, "10.90.2.53/24", "10.90.2.1/24"),
        (ext, "eth0", "eth2", r, "203.0.113.53/24", "203.0.113.1/24"),
    ] {
        let l = t.add_link(a, b);
        set(&mut t, l, a, ia, Some(addr_a));
        set(&mut t, l, b, ib, Some(addr_b));
    }
    for (id, gw) in [(pc, "10.90.1.1"), (dns, "10.90.2.1"), (ext, "203.0.113.1")] {
        if let Some(n) = t.node_mut(id) {
            n.ns.gateway = gw.into();
        }
    }
    for (id, zone, address, canary) in [
        (dns, "foretag.test", "10.90.2.53", true),
        (ext, "exempel.test", "203.0.113.53", false),
    ] {
        if let Some(n) = t.node_mut(id) {
            n.ns.services.push(Service {
                kind: ServiceKind::Dns,
                engine: ServiceEngine::Bind9,
                zones: vec![crate::model::Zone {
                    name: zone.into(),
                    records: vec![crate::model::DnsRecord {
                        name: "www".into(),
                        value: address.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                dns_tls: Some(Box::new(crate::kryptdns::DnsTls {
                    dot: true,
                    doh: true,
                    canary,
                    ..Default::default()
                })),
                ..Service::default()
            });
        }
    }
    if let Some(n) = t.node_mut(pc) {
        n.ns.nameservers = vec!["10.90.2.53".into()];
        n.ns.dns_via = crate::kryptdns::DnsVia::Dot;
    }
    if let Some(n) = t.node_mut(r) {
        n.ns.forwarding = true;
        n.ns.dns_policy = Some(Box::new(crate::kryptdns::DnsPolicy {
            server: "10.90.2.53".into(),
            block: true,
            redirect: true,
            doh_servers: Vec::new(),
        }));
    }
    t
}

/// En router med ett kontorsnät och ett gästnät med portal (se
/// `crate::gastportal`), och en server "på internet".
fn gastnat() -> Topology {
    use crate::gastportal::{Code, Method, Portal};
    let mut t = Topology {
        name: "Gästnät med inloggningsportal".into(),
        notes: "Gästerna får adress av routern men kommer ingenstans förrän de har loggat in. Bygg nätet \
                och öppna konsolen på gast-pc: curl http://www.exempel.test ger portalen. Logga in med \
                koden KAFFE2345 i en webbläsare. Därefter når gästen webbservern men aldrig kontor-pc. Välj r1:s \
                gränssnitt eth2 för att se inställningarna och de inloggade."
            .into(),
        ..Topology::default()
    };
    let web = node(&mut t, NodeKind::Pc, "internet", [640.0, 80.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [400.0, 180.0]);
    let office = node(&mut t, NodeKind::Pc, "kontor-pc", [160.0, 80.0]);
    let sw = node(&mut t, NodeKind::Switch, "gast-switch", [400.0, 320.0]);
    let guest = node(&mut t, NodeKind::Pc, "gast-pc", [160.0, 320.0]);
    let l = t.add_link(r1, web);
    set(&mut t, l, r1, "eth0", Some("203.0.113.2/24"));
    set(&mut t, l, web, "eth0", Some("203.0.113.10/24"));
    let l = t.add_link(r1, office);
    set(&mut t, l, r1, "eth1", Some("192.168.10.1/24"));
    set(&mut t, l, office, "eth0", Some("192.168.10.10/24"));
    let l = t.add_link(r1, sw);
    set(&mut t, l, r1, "eth2", Some("192.168.20.1/24"));
    set(&mut t, l, sw, "v-r1", None);
    let l = t.add_link(guest, sw);
    set(&mut t, l, guest, "eth0", None);
    set(&mut t, l, sw, "v-gast", None);
    end(&mut t, l, guest).dhcp = true;
    if let Some(n) = t.node_mut(office) {
        n.ns.gateway = "192.168.10.1".into();
    }
    if let Some(n) = t.node_mut(web) {
        n.ns.services = vec![
            Service {
                page: "<h1>Webbservern på internet</h1>\n".into(),
                ..Service::default()
            },
            Service {
                kind: ServiceKind::Dns,
                engine: ServiceEngine::Dnsmasq,
                zones: vec![Zone {
                    name: "exempel.test".into(),
                    records: vec![DnsRecord {
                        kind: DnsRecordKind::A,
                        name: "www".into(),
                        value: "203.0.113.10".into(),
                        priority: 0,
                    }],
                    ..Zone::default()
                }],
                ..Service::default()
            },
        ];
    }
    let code = |c: &str, single: bool| Code {
        code: c.into(),
        single,
        until: String::new(),
    };
    if let Some(n) = t.node_mut(r1) {
        n.ns.forwarding = true;
        n.ns.nat_iface = "eth0".into();
        n.ns.firewall = true;
        n.ns.dhcp_servers = vec![DhcpServer {
            iface: "eth2".into(),
            pool_start: "192.168.20.100".into(),
            pool_end: "192.168.20.150".into(),
            gateway: "192.168.20.1".into(),
            dns: vec!["203.0.113.10".into()],
            ..DhcpServer::default()
        }];
        n.ns.portals = vec![Portal {
            iface: "eth2".into(),
            method: Method::Code,
            title: "Gästnätet".into(),
            minutes: 240,
            codes: vec![code("KAFFE2345", false), code("ENGANG77", true)],
            ..Portal::default()
        }];
    }
    t
}

/// Som mallen `vpn`, men med IPsec och certifikat.
fn ipsec_certifikat() -> Topology {
    let mut t = vpn();
    for n in &mut t.nodes {
        for s in &mut n.ns.services {
            s.engine = ServiceEngine::Strongswan;
            s.vpn_address.clear();
            s.ipsec_auth = IpsecAuth::Certificate;
        }
    }
    t.name = "IPsec med certifikat".into();
    t.notes = "gw1 och gw2 bygger en IPsec-tunnel (IKEv2) mellan 10.60.1.0/24 och 10.60.2.0/24. \
               De loggar in med certifikat: vid bygget skapar Nätlabb en egen CA för labbet och en \
               nyckel och ett certifikat per gateway (identiteten gw1.natlabb respektive \
               gw2.natlabb). Starta nätet och pinga 10.60.2.10 från pc1. Välj sedan utgånget, \
               annan CA, spärrat eller fel identitet i inspektorn för en gateway, bygg om och kör \
               Felsök nätet: ingen tunnel kommer upp, och orsaken står i fyndet."
        .into();
    t
}

/// Ett helt företagsnät med de nya enhetstyperna tillsammans. Trafiken från
/// innernätet och DMZ går ut genom brandväggen fw1, IDS:en ids1 och
/// Linux-routern rt1 (NAT) till internet. Filialkontoret nås genom en
/// WireGuard-tunnel.
fn foretagsnat() -> Topology {
    let mut t = Topology::default();
    let appliance = |t: &mut Topology, a: Appliance, name: &str, pos: [f32; 2]| {
        let id = t.add_appliance(a, pos);
        t.node_mut(id).unwrap().name = name.into();
        id
    };
    let inet = node(&mut t, NodeKind::Switch, "br2", [60.0, 150.0]);
    let lan = node(&mut t, NodeKind::Switch, "br0", [330.0, 300.0]);
    let dmz = node(&mut t, NodeKind::Switch, "br1", [660.0, 300.0]);
    let fil = node(&mut t, NodeKind::Switch, "br3", [60.0, 400.0]);
    let inet1 = node(&mut t, NodeKind::Pc, "inet1", [60.0, 40.0]);
    let rt1 = appliance(&mut t, Appliance::Linuxrouter, "rt1", [200.0, 150.0]);
    let ids1 = appliance(&mut t, Appliance::Ids, "ids1", [340.0, 150.0]);
    let fw1 = appliance(&mut t, Appliance::Brandvagg, "fw1", [480.0, 150.0]);
    let vpn1 = appliance(&mut t, Appliance::Vpn, "vpn1", [200.0, 300.0]);
    let gw2 = appliance(&mut t, Appliance::Vpn, "gw2", [60.0, 300.0]);
    let dns1 = appliance(&mut t, Appliance::Dns, "dns1", [200.0, 440.0]);
    let db1 = appliance(&mut t, Appliance::Databasserver, "db1", [300.0, 440.0]);
    let proxy1 = appliance(&mut t, Appliance::Proxyserver, "proxy1", [400.0, 440.0]);
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [500.0, 440.0]);
    let lb1 = appliance(&mut t, Appliance::Lastbalanserare, "lb1", [600.0, 440.0]);
    let web1 = appliance(&mut t, Appliance::Webbserver, "web1", [690.0, 440.0]);
    let web2 = appliance(&mut t, Appliance::Webbserver, "web2", [780.0, 440.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [60.0, 470.0]);
    // Internet 192.0.2.0/24 (rt1 med NAT på eth1), innernätet 10.80.1.0/24 på
    // fw1 eth0, DMZ 10.80.2.0/24 på fw1 eth1 och filialen 10.90.0.0/24.
    for (sw, n, sw_port, iface, addr) in [
        (inet, rt1, "v-rt1", "eth1", "192.0.2.10/24"),
        (inet, inet1, "v-inet1", "eth0", "192.0.2.100/24"),
        (lan, fw1, "v-fw1in", "eth0", "10.80.1.1/24"),
        (lan, vpn1, "v-vpn1", "eth0", "10.80.1.5/24"),
        (lan, dns1, "v-dns1", "eth0", "10.80.1.53/24"),
        (lan, db1, "v-db1", "eth0", "10.80.1.60/24"),
        (lan, proxy1, "v-proxy1", "eth0", "10.80.1.70/24"),
        (lan, pc1, "v-pc1", "eth0", "10.80.1.100/24"),
        (dmz, fw1, "v-fw1dmz", "eth1", "10.80.2.1/24"),
        (dmz, lb1, "v-lb1", "eth0", "10.80.2.10/24"),
        (dmz, web1, "v-web1", "eth0", "10.80.2.11/24"),
        (dmz, web2, "v-web2", "eth0", "10.80.2.12/24"),
        (fil, gw2, "v-gw2", "eth0", "10.90.0.1/24"),
        (fil, pc2, "v-pc2", "eth0", "10.90.0.10/24"),
    ] {
        let l = t.add_link(sw, n);
        set(&mut t, l, sw, sw_port, None);
        set(&mut t, l, n, iface, Some(addr));
    }
    // Kedjan ut: fw1 (outside, eth2) - ids1 - rt1.
    let a = t.add_link(rt1, ids1);
    set(&mut t, a, rt1, "eth0", Some("10.80.0.1/24"));
    set(&mut t, a, ids1, "eth0", Some("10.80.0.2/24"));
    let b = t.add_link(ids1, fw1);
    set(&mut t, b, ids1, "eth1", Some("10.80.10.1/24"));
    set(&mut t, b, fw1, "eth2", Some("10.80.10.2/24"));
    // Det publika nätet mellan VPN-gatewayerna.
    let wan = t.add_link(vpn1, gw2);
    set(&mut t, wan, vpn1, "eth1", Some("198.51.100.1/24"));
    set(&mut t, wan, gw2, "eth1", Some("198.51.100.2/24"));
    let route = |dest: &str, via: &str| Route {
        dest: dest.into(),
        via: via.into(),
        dev: String::new(),
        vrf: String::new(),
    };
    // Rutter: rt1 och ids1 når innernätet och DMZ genom brandväggen.
    for (n, via) in [(rt1, "10.80.0.2"), (ids1, "10.80.10.2")] {
        t.node_mut(n).unwrap().ns.routes = vec![route("10.80.1.0/24", via), route("10.80.2.0/24", via)];
    }
    t.node_mut(ids1).unwrap().ns.gateway = "10.80.0.1".into();
    t.node_mut(fw1).unwrap().ns.gateway = "10.80.10.1".into();
    for n in [dns1, db1, proxy1, pc1] {
        let ns = &mut t.node_mut(n).unwrap().ns;
        ns.gateway = "10.80.1.1".into();
        // Filialen nås genom VPN-gatewayn.
        ns.routes = vec![route("10.90.0.0/24", "10.80.1.5")];
        ns.nameservers = vec!["10.80.1.53".into()];
    }
    for n in [lb1, web1, web2] {
        let ns = &mut t.node_mut(n).unwrap().ns;
        ns.gateway = "10.80.2.1".into();
        ns.nameservers = vec!["10.80.1.53".into()];
    }
    t.node_mut(pc2).unwrap().ns.gateway = "10.90.0.1".into();
    t.node_mut(vpn1).unwrap().ns.gateway = String::new();
    // NAT mot internet: rt1 maskerar ut genom eth1 och släpper in port 80 till lb1.
    t.node_mut(rt1).unwrap().ns.forwards = vec![ForwardPort {
        external: 80,
        to: "10.80.2.10".into(),
        ..ForwardPort::default()
    }];
    // Brandväggen: innernät, DMZ och utsidan.
    {
        let n = t.node_mut(fw1).unwrap();
        n.ns.firewall_zones = vec![
            FirewallZone {
                name: "inside".into(),
                ifaces: vec!["eth0".into()],
                policy: FirewallAction::Deny,
            },
            FirewallZone {
                name: "dmz".into(),
                ifaces: vec!["eth1".into()],
                policy: FirewallAction::Deny,
            },
            FirewallZone {
                name: "outside".into(),
                ifaces: vec!["eth2".into()],
                policy: FirewallAction::Deny,
            },
        ];
        let rule = |i: &str, o: &str, proto: FirewallProto, port: u16, action: FirewallAction| FirewallRule {
            in_zone: i.into(),
            out_zone: o.into(),
            proto,
            port,
            action,
            ..FirewallRule::default()
        };
        n.ns.firewall_rules = vec![
            // Innernätet får gå ut och hämta webbsidan i DMZ.
            rule("inside", "outside", FirewallProto::Any, 0, FirewallAction::Allow),
            rule("inside", "dmz", FirewallProto::Tcp, 80, FirewallAction::Allow),
            // Internet får bara nå lastbalanseraren i DMZ på HTTP.
            rule("outside", "dmz", FirewallProto::Tcp, 80, FirewallAction::Allow),
            // Webbservrarna får fråga databasen, men inget annat inåt.
            FirewallRule {
                destination: "10.80.1.60".into(),
                ..rule("dmz", "inside", FirewallProto::Tcp, 5432, FirewallAction::Allow)
            },
            FirewallRule {
                log: true,
                ..rule("dmz", "inside", FirewallProto::Any, 0, FirewallAction::Deny)
            },
        ];
    }
    // Webbservrar bakom lastbalanseraren.
    t.node_mut(lb1).unwrap().ns.services[0].backends = vec![
        Backend {
            address: "10.80.2.11".into(),
            port: 0,
        },
        Backend {
            address: "10.80.2.12".into(),
            port: 0,
        },
    ];
    // DNS: zonen foretag.se.
    let a_rec = |name: &str, value: &str| DnsRecord {
        kind: DnsRecordKind::A,
        name: name.into(),
        value: value.into(),
        priority: 0,
    };
    t.node_mut(dns1).unwrap().ns.services[0].zones = vec![Zone {
        name: "foretag.se".into(),
        records: vec![
            a_rec("ns1", "10.80.1.53"),
            a_rec("www", "10.80.2.10"),
            a_rec("db", "10.80.1.60"),
            a_rec("proxy", "10.80.1.70"),
            a_rec("filial", "10.90.0.10"),
        ],
        ..Zone::default()
    }];
    // Proxyn är till för innernätet.
    t.node_mut(proxy1).unwrap().ns.services[0].allowed_networks = vec!["10.80.1.0/24".into()];
    // VPN: WireGuard mellan huvudkontoret och filialen.
    for (gw, addr, net) in [
        (vpn1, "10.99.0.1/24", "10.80.1.0/24"),
        (gw2, "10.99.0.2/24", "10.90.0.0/24"),
    ] {
        let s = &mut t.node_mut(gw).unwrap().ns.services[0];
        s.vpn_address = addr.into();
        s.vpn_networks = vec![net.into()];
    }
    t.name = "Företagsnät".into();
    t.notes = "Ett helt företagsnät. rt1 är en Linux-router som maskerar (NAT) mot internet 192.0.2.0/24 \
               (inet1) och släpper in port 80 till lastbalanseraren. Bakom den ligger IDS:en ids1 \
               (IDS-läge, den skriver larm) och brandväggen fw1 med zonerna inside (10.80.1.0/24), \
               dmz (10.80.2.0/24) och outside. I DMZ delar lb1 trafiken mellan web1 och web2. I \
               innernätet finns dns1 (zonen foretag.se), db1 (PostgreSQL), proxy1 (Squid) och pc1. \
               vpn1 och gw2 är VPN-gateways (WireGuard) mellan huvudkontoret och filialen \
               (10.90.0.0/24, pc2); kabeln mellan dem är det publika nätet. Starta nätet och prova: \
               från pc1 curl http://www.foretag.se/, ping inet1 (genom NAT och IDS:en) och \
               ping 10.90.0.10 (genom tunneln). Från inet1 går curl http://192.0.2.10/ till lb1. \
               DMZ får bara nå databasen på port 5432 och loggas annars. Ändra zoner, regler, NAT, \
               poster i DNS och IDS-regler i inspektorn."
        .into();
    t
}

/// Två datorer på en switch där varje port har port security: bara en
/// MAC-adress per port, sticky, och porten stängs av vid en överträdelse.
fn dot1x() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let radius = t.add_appliance(Appliance::Radiusserver, [160.0, 360.0]);
    t.node_mut(radius).unwrap().name = "radius1".into();
    let a = node(&mut t, NodeKind::Pc, "pc1", [400.0, 360.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [640.0, 360.0]);
    for (n, addr, password) in [
        (radius, "10.60.0.10/24", None),
        (a, "10.60.0.11/24", Some("")),
        (b, "10.60.0.12/24", Some("fel")),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
        if let Some(password) = password {
            end(&mut t, l, sw).dot1x = true;
            end(&mut t, l, n).eap = Some(EapLogin {
                identity: "anna".into(),
                password: password.into(),
            });
        }
    }
    t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
        address: "10.60.0.250/24".into(),
        server: "10.60.0.10".into(),
        secret: String::new(),
        vlan: None,
    });
    t.name = "802.1X med RADIUS".into();
    t.notes = "Portarna till pc1 och pc2 släpper ingen trafik förrän datorn loggat in. br0 har \
               managementadressen 10.60.0.250 och frågar radius1 (10.60.0.10), som har användaren \
               anna med lösenordet natlabb. pc1 loggar in med rätt lösenord och når radius1; pc2 \
               har fel lösenord och når ingenting. Rätta lösenordet i inspektorn (välj kabeln) \
               eller med natlabb_edit set_interface dot1x_password, så öppnas porten. Portens \
               läge syns när kabeln är vald, och RADIUS-loggen under tjänsten på radius1."
        .into();
    t
}

/// Två routrar och en TACACS+-server: vem som får logga in, vad var och en
/// får köra och en logg över det.
fn aaa_login() -> Topology {
    use crate::aaa::{ALL_TACACS, Aaa, LOCAL, Server, TacacsGroup, TacacsUser};
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 200.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [160.0, 60.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [640.0, 60.0]);
    let admin = node(&mut t, NodeKind::Pc, "admin1", [160.0, 380.0]);
    let tacacs = t.add_appliance(Appliance::Tacacsserver, [640.0, 380.0]);
    t.node_mut(tacacs).unwrap().name = "tacacs1".into();
    for (n, addr) in [
        (r1, "10.70.0.1/24"),
        (r2, "10.70.0.2/24"),
        (admin, "10.70.0.20/24"),
        (tacacs, "10.70.0.10/24"),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    let methods = || vec![ALL_TACACS.to_string(), LOCAL.to_string()];
    for r in [r1, r2] {
        let ssh = &mut t.node_mut(r).unwrap().ssh;
        ssh.enabled = true;
        ssh.scp = true;
        ssh.users = vec![crate::model::SshUser {
            name: "reserv".into(),
            password: "reserv-natlabb".into(),
            privilege: 15,
            keys: Vec::new(),
        }];
        ssh.aaa = Aaa {
            new_model: true,
            tacacs: vec![Server {
                name: "tacacs1".into(),
                address: "10.70.0.10".into(),
                key: "natlabb-nyckel".into(),
                port: 0,
            }],
            login: methods(),
            exec_authorization: methods(),
            command_authorization: methods(),
            exec_accounting: ALL_TACACS.into(),
            command_accounting: ALL_TACACS.into(),
            ..Aaa::default()
        };
    }
    let config = &mut t.node_mut(tacacs).unwrap().ns.services[0].tacacs;
    config.key = "natlabb-nyckel".into();
    config.users = [("anna", "anna-natlabb", "admin"), ("dan", "dan-natlabb", "drift")]
        .map(|(name, password, group)| TacacsUser {
            name: name.into(),
            password: password.into(),
            group: group.into(),
        })
        .to_vec();
    config.groups = vec![
        TacacsGroup {
            name: "admin".into(),
            privilege: 15,
            commands: Vec::new(),
        },
        TacacsGroup {
            name: "drift".into(),
            privilege: 15,
            commands: vec!["permit show".into()],
        },
    ];
    t.name = "Administratörsinloggning med TACACS+".into();
    t.notes = "r1 och r2 frågar tacacs1 (10.70.0.10) vem som får logga in över SSH. Bygg nätet och \
               logga in från admin1: ssh anna@10.70.0.1 (lösenord anna-natlabb) får göra allt; ssh \
               dan@10.70.0.1 (dan-natlabb) får köra show men nekas configure terminal. Det lokala \
               kontot reserv (reserv-natlabb) gäller bara när tacacs1 inte svarar: stäng av tjänsten \
               och prova. Vem som körde vad syns med show accounting i sessionen, i fönstret \
               Kommandologg (knappen i routerns SSH-del) och i accounting.log på tacacs1. \
               TACACS+ döljer innehållet bara med MD5 och hör hemma på ett skyddat ledningsnät."
        .into();
    t
}

/// Enheter som styrs med NETCONF, RESTCONF, gNMI och Terraform.
fn automation() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [360.0, 220.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [360.0, 60.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [640.0, 60.0]);
    let pc = node(&mut t, NodeKind::Pc, "auto1", [360.0, 380.0]);
    for (n, addr) in [(r1, "10.80.0.1/24"), (pc, "10.80.0.20/24")] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
    }
    let l = t.add_link(r1, r2);
    set(&mut t, l, r1, "eth1", Some("10.80.12.1/24"));
    set(&mut t, l, r2, "eth0", Some("10.80.12.2/24"));
    t.node_mut(pc).unwrap().ns.gateway = "10.80.0.1".into();
    t.node_mut(r2).unwrap().ns.gateway = "10.80.12.1".into();
    let users = vec![
        crate::model::SshUser {
            name: "admin".into(),
            password: "natlabb-automation".into(),
            privilege: 15,
            keys: Vec::new(),
        },
        crate::model::SshUser {
            name: "titta".into(),
            password: "natlabb-titta".into(),
            privilege: 1,
            keys: Vec::new(),
        },
    ];
    for device in [r1, r2, sw] {
        let ssh = &mut t.node_mut(device).unwrap().ssh;
        ssh.enabled = true;
        ssh.netconf = true;
        ssh.restconf = true;
        ssh.gnmi = true;
        ssh.users = users.clone();
    }
    t.name = "Automation med NETCONF och RESTCONF".into();
    t.notes = "r1, r2 och sw1 har netconf-yang, restconf och gnxi. Bygg nätet och prova från auto1 mot \
               r1 (10.80.0.1): curl -k -u admin:natlabb-automation \
               https://10.80.0.1/restconf/data/ietf-interfaces:interfaces. NETCONF går på port 830 (ncclient) \
               och gNMI på port 9339 (gnmic). Från den här datorn går samma tjänster att nå på 127.0.0.1; \
               portarna står i inspektorns SSH-del. Arkiv, Exportera, Terraform skriver en main.tf. \
               Kontot titta (natlabb-titta) får läsa men inte ändra."
        .into();
    t
}

/// Nätåtkomst efter användare: samma inställningar på alla datorportar, och
/// RADIUS-svaret bestämmer vilket VLAN var och en hamnar i.
fn natatkomst() -> Topology {
    const VLANS: [(u16, &str); 4] = [
        (10, "anstallda"),
        (20, "elever"),
        (30, "skrivare"),
        (99, "gaster"),
    ];
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "sw1", [500.0, 230.0]);
    let radius = t.add_appliance(Appliance::Radiusserver, [200.0, 60.0]);
    t.node_mut(radius).unwrap().name = "radius1".into();
    let r = node(&mut t, NodeKind::Router, "r1", [780.0, 60.0]);

    let l = t.add_link(sw, radius);
    set(&mut t, l, sw, "v-radius", None);
    set(&mut t, l, radius, "eth0", Some("10.60.0.10/24"));

    let l = t.add_link(sw, r);
    set(&mut t, l, sw, "v-r1", None);
    end(&mut t, l, sw).vlan = VlanMode::Trunk(VLANS.map(|v| v.0).to_vec());
    set(&mut t, l, r, "eth0", None);
    end(&mut t, l, r).vlans = VLANS
        .map(|(vid, _)| SubIface {
            down: false,
            vid,
            addrs: vec![format!("192.168.{vid}.1/24")],
            mtu: None,
            vrf: String::new(),
        })
        .to_vec();
    let router = &mut t.node_mut(r).unwrap().ns;
    router.forwarding = true;
    router.dhcp_servers = VLANS
        .map(|(vid, _)| DhcpServer {
            iface: format!("eth0.{vid}"),
            pool_start: format!("192.168.{vid}.100"),
            pool_end: format!("192.168.{vid}.150"),
            gateway: format!("192.168.{vid}.1"),
            dns: Vec::new(),
            lease_secs: 3600,
            pxe: None,
        })
        .to_vec();

    for (name, x, login, mac) in [
        ("anstalld1", 100.0, Some("anna"), ""),
        ("elev1", 330.0, Some("elev"), ""),
        ("skrivare1", 560.0, None, "02:00:00:00:00:30"),
        ("okand1", 780.0, None, ""),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, [x, 440.0]);
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, &format!("v-{name}"), None);
        set(&mut t, l, pc, "eth0", None);
        let port = end(&mut t, l, sw);
        port.dot1x = true;
        port.nac = Some(PortNac {
            mab: true,
            guest_vlan: Some(99),
            fail_vlan: None,
            wait: None,
        });
        let host = end(&mut t, l, pc);
        host.dhcp = true;
        host.mac = mac.into();
        host.eap = login.map(|user| EapLogin {
            identity: user.into(),
            password: String::new(),
        });
    }

    let server = &mut t.node_mut(radius).unwrap().ns.services[0];
    server.accounts = [("anna", 10), ("elev", 20)]
        .map(|(name, vlan)| Account {
            level: None,
            name: name.into(),
            full_name: String::new(),
            password: String::new(),
            vlan: Some(vlan),
        })
        .to_vec();
    server.mac_accounts = vec![MacAccount {
        mac: "02:00:00:00:00:30".into(),
        name: "skrivare1".into(),
        vlan: Some(30),
    }];

    let switch = &mut t.node_mut(sw).unwrap().switch;
    switch.vlan_names = VLANS.map(|(v, n)| (v, n.to_string())).into();
    switch.dot1x = Some(Dot1x {
        address: "10.60.0.250/24".into(),
        server: "10.60.0.10".into(),
        secret: String::new(),
        vlan: None,
    });
    t.name = "Nätåtkomst efter användare".into();
    t.notes = "Alla datorportar på sw1 har samma inställningar: 802.1X, MAC-inloggning och \
               gäst-VLAN 99. radius1 bestämmer VLAN: anna (anstalld1) får VLAN 10, elev (elev1) \
               VLAN 20 och skrivare1, som saknar 802.1X, loggar in på sin MAC-adress till VLAN 30. \
               okand1 godkänns inte och hamnar i gäst-VLAN 99 efter tio sekunder. r1 har ett ben \
               och en DHCP-server i varje VLAN, så adressen visar vilket nät datorn kom till: \
               192.168.10, .20, .30 eller .99. Vem som är inne syns när kabeln är vald och med \
               show authentication sessions på sw1. MAC-adresser går att härma, så MAC-inloggning \
               är ett svagt skydd."
        .into();
    t
}

/// MACsec på en trunk mellan två switchar (MKA) och på en routad länk mellan
/// två routrar (GCM-AES-256 med fasta nycklar).
fn macsec() -> Topology {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [240.0, 220.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw2", [560.0, 220.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [240.0, 60.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [560.0, 60.0]);
    let srv = node(&mut t, NodeKind::Pc, "srv1", [760.0, 60.0]);

    let l = t.add_link(sw1, sw2);
    for sw in [sw1, sw2] {
        end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    }
    set(&mut t, l, sw1, "sw1-sw2", None);
    set(&mut t, l, sw2, "sw2-sw1", None);
    t.link_mut(l).unwrap().macsec = Some(crate::macsec::Macsec::default());

    for (name, sw, port, x, vlan, addr) in [
        ("pc1", sw1, "v-pc1", 100.0, 10, "192.168.10.11/24"),
        ("pc2", sw1, "v-pc2", 320.0, 20, "192.168.20.12/24"),
        ("pc3", sw2, "v-pc3", 480.0, 10, "192.168.10.13/24"),
        ("pc4", sw2, "v-pc4", 700.0, 20, "192.168.20.14/24"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, [x, 400.0]);
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
        set(&mut t, l, pc, "eth0", Some(addr));
    }
    let pc1 = t.nodes.iter().find(|n| n.name == "pc1").map(|n| n.id);
    if let Some(pc1) = pc1 {
        t.node_mut(pc1).unwrap().ns.gateway = "192.168.10.1".into();
    }

    let l = t.add_link(sw1, r1);
    set(&mut t, l, sw1, "v-r1", None);
    end(&mut t, l, sw1).vlan = VlanMode::Access(10);
    set(&mut t, l, r1, "lan", Some("192.168.10.1/24"));

    let l = t.add_link(r1, r2);
    set(&mut t, l, r1, "wan", Some("10.0.0.1/30"));
    set(&mut t, l, r2, "wan", Some("10.0.0.2/30"));
    t.link_mut(l).unwrap().macsec = Some(crate::macsec::Macsec {
        cipher: crate::macsec::Cipher::Aes256,
        ..Default::default()
    });

    let l = t.add_link(r2, srv);
    set(&mut t, l, r2, "lan", Some("172.16.0.1/24"));
    set(&mut t, l, srv, "eth0", Some("172.16.0.10/24"));

    for (r, dest, via) in [
        (r1, "172.16.0.0/24", "10.0.0.2"),
        (r2, "192.168.10.0/24", "10.0.0.1"),
    ] {
        let n = &mut t.node_mut(r).unwrap().ns;
        n.forwarding = true;
        n.routes = vec![crate::model::Route {
            dest: dest.into(),
            via: via.into(),
            ..Default::default()
        }];
    }
    t.node_mut(srv).unwrap().ns.gateway = "172.16.0.1".into();
    t.name = "MACsec – krypterade kablar".into();
    t.notes = "Kabeln mellan sw1 och sw2 är en trunk för VLAN 10 och 20 med MACsec (GCM-AES-128, \
               nycklarna förhandlas med MKA). Kabeln mellan r1 och r2 har GCM-AES-256 med fasta \
               nycklar. Fånga trafik på kabeln för att se att allt är krypterat, och på porten för \
               att se ramarna i klartext. Byt nyckel i ena änden (Annan nyckel i B-änden) och se att \
               trafiken slutar. Testa med ping från pc1 till pc3 och till 172.16.0.10, och visa \
               läget med show macsec summary och show mka sessions på sw1."
        .into();
    t
}

/// En switch som speglar pc1:s trafik till en IDS som inte har någon adress.
fn span() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [160.0, 360.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [400.0, 360.0]);
    let ids = t.add_appliance(Appliance::Ids, [640.0, 360.0]);
    t.node_mut(ids).unwrap().name = "ids1".into();
    for (n, addr) in [
        (a, Some("10.70.0.10/24")),
        (b, Some("10.70.0.20/24")),
        (ids, None),
    ] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", addr);
    }
    t.node_mut(sw).unwrap().switch.mirrors = vec![Mirror {
        sources: vec![MirrorSource {
            port: "v-pc1".into(),
            direction: MirrorDirection::Both,
        }],
        target: "v-ids1".into(),
        keep_traffic: false,
    }];
    t.name = "Portspegling till en IDS".into();
    t.notes = "br0 kopierar allt pc1 skickar och får till porten mot ids1, som lyssnar där utan \
               adress. Pinga 10.70.0.20 från pc1 och öppna larmen i tjänsten på ids1: pingen går \
               inte genom ids1 men larmar ändå. Målporten bär bara kopiorna."
        .into();
    t
}

fn portsecurity() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 140.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [200.0, 360.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [600.0, 360.0]);
    for (n, addr) in [(a, "10.50.0.10/24"), (b, "10.50.0.20/24")] {
        let l = t.add_link(sw, n);
        let peer = t.node(n).unwrap().name.clone();
        set(&mut t, l, sw, &format!("v-{peer}"), None);
        set(&mut t, l, n, "eth0", Some(addr));
        end(&mut t, l, sw).port_security = Some(PortSecurity {
            max_macs: 1,
            sticky: true,
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
    }
    t.name = "Port security på en switch".into();
    t.notes = "pc1 och pc2 sitter på var sin port i br0. Port security tillåter en MAC-adress \
               per port och stänger av porten vid en överträdelse. Starta nätet och pinga mellan \
               datorerna; båda når varandra. Koppla in en annan dator, eller ändra en port till \
               en främmande MAC-adress, så stängs porten av och felsökningen visar varför. \
               Öppna den igen med Återställ port i inspektorn, eller med natlabb_reset_port."
        .into();
    t
}

fn lab_01b() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "sw0", [400.0, 140.0]);
    let fil = node(&mut t, NodeKind::Pc, "fil", [100.0, 360.0]);
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 380.0]);
    let eko = node(&mut t, NodeKind::Pc, "eko", [700.0, 360.0]);
    let lf = t.add_link(sw, fil);
    let le = t.add_link(sw, eko);
    let l1 = t.add_link(sw, r);
    let l2 = t.add_link(sw, r);

    set(&mut t, lf, sw, "v-fil", None);
    end(&mut t, lf, sw).vlan = VlanMode::Access(110);
    set(&mut t, lf, fil, "eth0", Some("10.10.110.10/24"));
    set(&mut t, le, sw, "v-eko", None);
    end(&mut t, le, sw).vlan = VlanMode::Access(120);
    set(&mut t, le, eko, "eth0", Some("10.10.120.10/24"));

    set(&mut t, l1, sw, "v-r110", None);
    end(&mut t, l1, sw).vlan = VlanMode::Access(110);
    set(&mut t, l1, r, "r110", Some("10.10.110.1/24"));
    set(&mut t, l2, sw, "v-r120", None);
    end(&mut t, l2, sw).vlan = VlanMode::Access(120);
    set(&mut t, l2, r, "r120", Some("10.10.120.1/24"));

    t.node_mut(fil).unwrap().ns.gateway = "10.10.110.1".into();
    t.node_mut(eko).unwrap().ns.gateway = "10.10.120.1".into();
    t.node_mut(r).unwrap().ns.forwarding = true;
    t.name = "Labb 01B – VLAN och routing".into();
    t.notes = "fil och eko sitter i olika VLAN och når varandra bara via routern r. \
               Kör ping 10.10.120.10 från fil. Ta bort routerns vidarebefordran och se vad som händer."
        .into();
    t
}

fn lab_02a() -> Topology {
    let mut t = Topology::default();
    let va = node(&mut t, NodeKind::Host, "vard-a", [200.0, 120.0]);
    let vb = node(&mut t, NodeKind::Host, "vard-b", [600.0, 120.0]);
    let pa = node(&mut t, NodeKind::Pc, "vm-a", [200.0, 380.0]);
    let pb = node(&mut t, NodeKind::Pc, "vm-b", [600.0, 380.0]);

    let ul = t.add_link(va, vb);
    set(&mut t, ul, va, "ul-a", Some("10.0.0.1/24"));
    set(&mut t, ul, vb, "ul-b", Some("10.0.0.2/24"));
    end(&mut t, ul, va).bridged = false;
    end(&mut t, ul, vb).bridged = false;

    let la = t.add_link(va, pa);
    set(&mut t, la, va, "v-vm", None);
    end(&mut t, la, va).bridged = true;
    set(&mut t, la, pa, "eth0", Some("10.10.110.10/24"));
    let lb = t.add_link(vb, pb);
    set(&mut t, lb, vb, "v-vm", None);
    end(&mut t, lb, vb).bridged = true;
    set(&mut t, lb, pb, "eth0", Some("10.10.110.20/24"));

    t.node_mut(va).unwrap().ns.vxlans = vec![Vxlan {
        name: "vxlan0".into(),
        vni: 110,
        dstport: 4789,
        local: "10.0.0.1".into(),
        remote: "10.0.0.2".into(),
        dev: "ul-a".into(),
        bridged: true,
        vlan: Default::default(),
    }];
    t.node_mut(vb).unwrap().ns.vxlans = vec![Vxlan {
        name: "vxlan0".into(),
        vni: 110,
        dstport: 4789,
        local: "10.0.0.2".into(),
        remote: "10.0.0.1".into(),
        dev: "ul-b".into(),
        bridged: true,
        vlan: Default::default(),
    }];
    t.name = "Labb 02A – VXLAN mellan två värdar".into();
    t.notes = "vm-a och vm-b ligger på olika värdar men i samma nät, med en VXLAN-tunnel över underlay-nätet 10.0.0.0/24. \
               Kör ping 10.10.110.20 från vm-a och fånga på ul-a för att se VXLAN-paketen."
        .into();
    t
}

fn lab_vm() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br-lab", [400.0, 120.0]);
    let pc = node(&mut t, NodeKind::Pc, "pc1", [200.0, 340.0]);
    let vm = node(&mut t, NodeKind::Vm, "vm1", [600.0, 340.0]);
    let lp = t.add_link(sw, pc);
    let lv = t.add_link(sw, vm);
    set(&mut t, lp, sw, "v-pc1", None);
    set(&mut t, lp, pc, "eth0", Some("10.20.0.1/24"));
    set(&mut t, lv, sw, "v-vm1", None);
    set(&mut t, lv, vm, "tap-vm1", None);
    let v = t.node_mut(vm).unwrap();
    v.vm.image = "alpine".into();
    v.vm.addrs = vec!["10.20.0.2/24".into()];
    t.name = "Koppla in en riktig VM".into();
    t.notes = "Starta nätet så skapas och startar maskinen vm1 med adressen 10.20.0.2/24. \
               Logga in och kör ping 10.20.0.1. Vill du använda en egen VM kan du välja bort avbilden; \
               då skapas bara TAP-gränssnittet tap-vm1, som QEMU eller libvirt kan använda."
        .into();
    t
}

/// pc1 - sw1 - (ether1) ros1 (ether2) - sw2 - r1 - pc2
fn lab_mikrotik() -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [80.0, 340.0]);
    let sw1 = node(&mut t, NodeKind::Switch, "br-ros1", [220.0, 200.0]);
    let ros = t.add_appliance(Appliance::Mikrotik, [360.0, 200.0]);
    t.node_mut(ros).unwrap().name = "ros1".into();
    let sw2 = node(&mut t, NodeKind::Switch, "br-ros2", [500.0, 200.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [620.0, 200.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [720.0, 340.0]);
    let l1 = t.add_link(sw1, pc1);
    let l2 = t.add_link(sw1, ros);
    let l3 = t.add_link(sw2, ros);
    let l4 = t.add_link(sw2, r1);
    let l5 = t.add_link(r1, pc2);
    set(&mut t, l1, sw1, "v-pc1", None);
    set(&mut t, l1, pc1, "eth0", Some("10.1.0.10/24"));
    set(&mut t, l2, sw1, "v-ros1", None);
    set(&mut t, l2, ros, "tap-ros1", Some("10.1.0.1/24"));
    set(&mut t, l3, sw2, "v-ros2", None);
    set(&mut t, l3, ros, "tap1-ros1", Some("10.2.0.1/24"));
    set(&mut t, l4, sw2, "v-r1", None);
    set(&mut t, l4, r1, "eth0", Some("10.2.0.2/24"));
    set(&mut t, l5, r1, "eth1", Some("10.3.0.1/24"));
    set(&mut t, l5, pc2, "eth0", Some("10.3.0.10/24"));
    t.node_mut(pc1).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(ros).unwrap().vm.gateway = "10.2.0.2".into();
    t.node_mut(r1).unwrap().ns.gateway = "10.2.0.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.3.0.1".into();
    t.name = "Labb: MikroTik mellan två nät".into();
    t.notes = "Hämta CHR-avbilden i panelen för ros1, bygg nätet och tryck på Starta VM. \
               Grundinställningen skrivs av sig själv. När konsolen säger att den är klar: \
               kör ping 10.3.0.10 på pc1."
        .into();
    t
}

const NORDVIK_NFT: &str = r#"table inet nordvik {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ip saddr 192.168.1.0/26  ip daddr 10.10.110.0/24 accept comment "M-2 kontor -> servernat"
    ip saddr 192.168.1.64/26 ip daddr 10.10.120.10   accept comment "T6 ekonomi-VLAN -> ekonomisystemet"
    counter drop comment "allt annat"
  }
}
"#;

/// Nordviks nät från bygg.sh: Göteborg är datorn själv, Borås är namnrymden `vard-bos`.
fn nordvik() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "nv-gbg", [300.0, 250.0]);
    let fil = node(&mut t, NodeKind::Pc, "fil", [100.0, 60.0]);
    let srv2 = node(&mut t, NodeKind::Pc, "srv2", [300.0, 60.0]);
    let eko = node(&mut t, NodeKind::Pc, "eko", [100.0, 250.0]);
    let k10 = node(&mut t, NodeKind::Pc, "k10", [100.0, 440.0]);
    let k20 = node(&mut t, NodeKind::Pc, "k20", [500.0, 440.0]);
    let r = node(&mut t, NodeKind::Router, "r", [300.0, 440.0]);
    let gbg = node(&mut t, NodeKind::Host, "gbg", [500.0, 250.0]);
    let bos_host = node(&mut t, NodeKind::Host, "vard-bos", [700.0, 250.0]);
    let bos = node(&mut t, NodeKind::Pc, "bos", [700.0, 440.0]);

    // (dator, adress, gateway, port, VLAN, MTU)
    let pcs = [
        (fil, "10.10.110.10/24", "10.10.110.1", "v-fil", 110, Some(1450)),
        (srv2, "10.10.110.11/24", "10.10.110.1", "v-srv2", 110, Some(1450)),
        (eko, "10.10.120.10/24", "10.10.120.1", "v-eko", 120, None),
        (k10, "192.168.1.10/26", "192.168.1.1", "v-k10", 10, None),
        (k20, "192.168.1.70/26", "192.168.1.65", "v-k20", 20, None),
    ];
    for (pc, addr, gw, port, vlan, mtu) in pcs {
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
        set(&mut t, l, pc, "eth0", Some(addr));
        end(&mut t, l, pc).mtu = mtu;
        t.node_mut(pc).unwrap().ns.gateway = gw.into();
    }

    // Routern på en pinne: en trunk med ett undergränssnitt per VLAN.
    let l = t.add_link(sw, r);
    set(&mut t, l, sw, "v-r", None);
    end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20, 110, 120]);
    set(&mut t, l, r, "trunk", None);
    let sub = |vid: u16, addr: &str, mtu: Option<u32>| SubIface {
        down: false,
        vid,
        addrs: vec![addr.into()],
        mtu,
        vrf: String::new(),
    };
    end(&mut t, l, r).vlans = vec![
        sub(10, "192.168.1.1/26", None),
        sub(20, "192.168.1.65/26", None),
        sub(110, "10.10.110.1/24", Some(1450)),
        sub(120, "10.10.120.1/24", None),
    ];
    let rn = t.node_mut(r).unwrap();
    rn.ns.forwarding = true;
    rn.ns.nft = NORDVIK_NFT.into();

    // Underlay mellan Göteborg (datorn själv) och Borås.
    t.node_mut(gbg).unwrap().ns.in_root = true;
    let ul = t.add_link(gbg, bos_host);
    set(&mut t, ul, gbg, "ul-gbg", Some("172.16.0.1/30"));
    set(&mut t, ul, bos_host, "ul-bos", Some("172.16.0.2/30"));
    end(&mut t, ul, gbg).bridged = false;
    end(&mut t, ul, bos_host).bridged = false;

    // Borås: brygga med VXLAN och en dator.
    let lb = t.add_link(bos_host, bos);
    set(&mut t, lb, bos_host, "v-bos", None);
    end(&mut t, lb, bos_host).bridged = true;
    set(&mut t, lb, bos, "eth0", Some("10.10.110.20/24"));
    end(&mut t, lb, bos).mtu = Some(1450);
    t.node_mut(bos).unwrap().ns.gateway = "10.10.110.1".into();
    t.node_mut(bos_host).unwrap().ns.vxlans = vec![Vxlan {
        name: "vxlan0".into(),
        vni: 110,
        dstport: 4789,
        local: "172.16.0.2".into(),
        remote: "172.16.0.1".into(),
        dev: "ul-bos".into(),
        bridged: true,
        vlan: VlanMode::None,
    }];

    // Göteborg: tunnelporten i Open vSwitch, accessport i VLAN 110.
    t.node_mut(sw).unwrap().switch.vxlans = vec![Vxlan {
        name: "vx-bos".into(),
        vni: 110,
        dstport: 4789,
        local: "172.16.0.1".into(),
        remote: "172.16.0.2".into(),
        dev: String::new(),
        bridged: true,
        vlan: VlanMode::Access(110),
    }];

    t.name = "Nordvik – M-1 till M-3".into();
    t.notes = "Samma nät som bygg.sh bygger: VLAN i Göteborg, en router på en pinne med brandvägg och en VXLAN-tunnel till Borås. \
               Prova T1: ping 10.10.110.11 från fil. T2: ping 10.10.110.10 från k10, genom routern. \
               T3: ping 10.10.110.10 från bos, genom tunneln, och fånga på ul-gbg."
        .into();
    t
}

fn lab_dhcp() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "sw0", [300.0, 250.0]);
    let r = node(&mut t, NodeKind::Router, "r1", [300.0, 70.0]);
    let srv = node(&mut t, NodeKind::Pc, "dhcp1", [620.0, 70.0]);
    let a = node(&mut t, NodeKind::Pc, "pc10a", [80.0, 440.0]);
    let b = node(&mut t, NodeKind::Pc, "pc10b", [300.0, 440.0]);
    let c = node(&mut t, NodeKind::Pc, "pc20a", [540.0, 440.0]);

    // Routern på en pinne: en trunk mot switchen, ett undergränssnitt per VLAN.
    let lr = t.add_link(sw, r);
    set(&mut t, lr, sw, "v-r1", None);
    end(&mut t, lr, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    set(&mut t, lr, r, "eth0", None);
    let sub = |vid: u16, addr: &str| SubIface {
        down: false,
        vid,
        addrs: vec![addr.into()],
        mtu: None,
        vrf: String::new(),
    };
    end(&mut t, lr, r).vlans = vec![sub(10, "192.168.10.1/24"), sub(20, "192.168.20.1/24")];

    // En egen DHCP-server på ett eget nät bakom routern.
    let ls = t.add_link(r, srv);
    set(&mut t, ls, r, "eth1", Some("10.0.0.1/24"));
    set(&mut t, ls, srv, "eth0", Some("10.0.0.2/24"));

    // Datorerna hämtar sin adress med DHCP, i varsitt VLAN.
    for (pc, port, vlan) in [(a, "v-pc10a", 10), (b, "v-pc10b", 10), (c, "v-pc20a", 20)] {
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
        set(&mut t, l, pc, "eth0", None);
        end(&mut t, l, pc).dhcp = true;
    }

    let rn = t.node_mut(r).unwrap();
    rn.ns.forwarding = true;
    // VLAN 10: routern är själv DHCP-server. Poolen är liten (51 adresser) så att den går att fylla.
    rn.ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0.10".into(),
        pool_start: "192.168.10.100".into(),
        pool_end: "192.168.10.150".into(),
        gateway: "192.168.10.1".into(),
        dns: vec!["9.9.9.9".into()],
        lease_secs: 3600,
        pxe: None,
    }];
    // VLAN 20: routern vidarebefordrar (ip helper-address) till dhcp1.
    rn.ns.dhcp_relay = Some(DhcpRelay {
        ifaces: vec!["eth0.20".into()],
        server: "10.0.0.2".into(),
    });
    let sn = t.node_mut(srv).unwrap();
    sn.ns.gateway = "10.0.0.1".into();
    sn.ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "192.168.20.100".into(),
        pool_end: "192.168.20.150".into(),
        gateway: "192.168.20.1".into(),
        dns: vec!["9.9.9.9".into()],
        lease_secs: 3600,
        pxe: None,
    }];

    t.name = "Labb: DHCP och relä".into();
    t.notes = "pc10a och pc10b hämtar adress från DHCP-servern i routern r1 (pool 192.168.10.100–150 i VLAN 10). \
               pc20a sitter i VLAN 20, där det inte finns någon server: r1 vidarebefordrar förfrågan som ett relä \
               till dhcp1 (10.0.0.2), som har poolen 192.168.20.100–150. \
               Att prova: starta nätet och se vilka adresser datorerna fick (ip addr). \
               Följ DORA-stegen Discover, Offer, Request och Ack i DHCP-loggen. \
               Fånga trafik på UDP-port 67 och 68 på v-pc10a och se paketen. \
               Fyll poolen: krymp den till två adresser och starta en tredje klient, så ser du \"no address available\". \
               Ta bort reläet och se att pc20a blir utan adress."
        .into();
    t
}

fn dualstack() -> Topology {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1", [90.0, 340.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [260.0, 150.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [540.0, 150.0]);
    let pc2 = node(&mut t, NodeKind::Pc, "pc2", [710.0, 340.0]);
    let dual = |t: &mut Topology, l: LinkId, n: NodeId, name: &str, addrs: &[&str]| {
        let i = end(t, l, n);
        i.name = name.into();
        i.addrs = addrs.iter().map(|a| a.to_string()).collect();
    };

    let l1 = t.add_link(r1, pc1);
    dual(&mut t, l1, r1, "eth0", &["192.168.1.1/24", "fd00:1::1/64"]);
    dual(&mut t, l1, pc1, "eth0", &["192.168.1.10/24"]);
    end(&mut t, l1, pc1).auto6 = Auto6::Slaac;
    let l2 = t.add_link(r1, r2);
    dual(&mut t, l2, r1, "eth1", &["10.0.0.1/30", "fd00:12::1/64"]);
    dual(&mut t, l2, r2, "eth0", &["10.0.0.2/30", "fd00:12::2/64"]);
    let l3 = t.add_link(r2, pc2);
    dual(&mut t, l3, r2, "eth1", &["192.168.2.1/24", "fd00:2::1/64"]);
    dual(&mut t, l3, pc2, "eth0", &["192.168.2.10/24"]);
    end(&mut t, l3, pc2).auto6 = Auto6::Slaac;

    for id in [pc1, r1, r2, pc2] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    t.node_mut(pc1).unwrap().ns.gateway = "192.168.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "192.168.2.1".into();
    let route = |dest: &str, via: &str| Route {
        dest: dest.into(),
        via: via.into(),
        dev: String::new(),
        vrf: String::new(),
    };
    let n = t.node_mut(r1).unwrap();
    n.ns.forwarding = true;
    n.ns.routes = vec![
        route("192.168.2.0/24", "10.0.0.2"),
        route("fd00:2::/64", "fd00:12::2"),
    ];
    n.ns.ra = vec![RaServer {
        iface: "eth0".into(),
        ..Default::default()
    }];
    let n = t.node_mut(r2).unwrap();
    n.ns.forwarding = true;
    n.ns.routes = vec![
        route("192.168.1.0/24", "10.0.0.1"),
        route("fd00:1::/64", "fd00:12::1"),
    ];
    n.ns.ra = vec![RaServer {
        iface: "eth1".into(),
        ..Default::default()
    }];

    t.name = "Dual stack".into();
    t.notes = "Varje nät har både IPv4 och IPv6. Datorerna har fasta IPv4-adresser och bildar sina \
               IPv6-adresser själva av routerns router advertisements (SLAAC). \
               Att prova: bygg nätet och läs av adresserna (ip addr). Pinga mellan pc1 och pc2 med båda \
               familjerna och följ vägen. Fånga trafik på kabeln vid pc1 och se router advertisements och \
               grannupptäckten (ICMPv6). Ta bort annonsen i r1 och bygg om, så blir pc1 utan IPv6."
        .into();
    t
}

fn qinq() -> Topology {
    let mut t = Topology::default();
    let p1 = node(&mut t, NodeKind::Switch, "p1", [300.0, 140.0]);
    let p2 = node(&mut t, NodeKind::Switch, "p2", [620.0, 140.0]);
    for p in [p1, p2] {
        t.node_mut(p).unwrap().switch.qinq = true;
    }
    let trunk = t.add_link(p1, p2);
    set(&mut t, trunk, p1, "p1-p2", None);
    set(&mut t, trunk, p2, "p2-p1", None);
    for p in [p1, p2] {
        let e = end(&mut t, trunk, p);
        e.vlan = VlanMode::Trunk(vec![100, 200]);
        e.mtu = Some(crate::qinq::TRUNK_MTU);
    }
    // Kund A och kund B har varsin dator i VLAN 10 på båda sidorna, i samma
    // IP-nät.
    for (name, sw, port, svid, addr, x) in [
        ("a1", p1, "p1-a", 100, "10.1.10.1/24", 120.0),
        ("b1", p1, "p1-b", 200, "10.1.10.3/24", 300.0),
        ("a2", p2, "p2-a", 100, "10.1.10.2/24", 620.0),
        ("b2", p2, "p2-b", 200, "10.1.10.4/24", 800.0),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, [x, 340.0]);
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Access(svid);
        set(&mut t, l, pc, "eth0", None);
        end(&mut t, l, pc).vlans = vec![SubIface {
            vid: 10,
            addrs: vec![addr.into()],
            ..SubIface::default()
        }];
    }
    t.name = "QinQ: två kunder i ett operatörsnät".into();
    t.notes = "p1 och p2 är operatörens switchar med QinQ. Kund A (yttre VLAN 100) och kund B (200) \
               använder båda VLAN 10 och nätet 10.1.10.0/24, men möts aldrig. Kör ping 10.1.10.2 från a1 \
               och titta på dubbeltaggen på trunken mellan p1 och p2 i paketflödet. Ping till 10.1.10.3 \
               (kund B) får inget svar."
        .into();
    t
}

/// MSTP: en ring med tre switchar, en instans per VLAN.
fn mstp() -> Topology {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "sw1", [460.0, 60.0]);
    let sw2 = node(&mut t, NodeKind::Switch, "sw2", [260.0, 220.0]);
    let sw3 = node(&mut t, NodeKind::Switch, "sw3", [660.0, 220.0]);
    for (sw, cist, one, two) in [
        // Näst lägsta prioriteten avgör vem som spärrar, så att det inte
        // beror på MAC-adresserna.
        (sw1, Some(4096), Some(8192), Some(4096)),
        (sw2, None, Some(4096), Some(8192)),
        (sw3, None, None, None),
    ] {
        let s = &mut t.node_mut(sw).unwrap().switch;
        (s.stp, s.rstp) = (true, true);
        s.priority = cist;
        s.mstp = Some(crate::mstp::Mstp {
            region: "natlabb".into(),
            revision: 1,
            instances: [(1, 10, one), (2, 20, two)]
                .into_iter()
                .map(|(id, vlan, priority)| crate::mstp::Instance {
                    id,
                    vlans: vec![vlan],
                    priority,
                })
                .collect(),
        });
    }
    for (a, b, an, bn) in [
        (sw1, sw2, "s1-s2", "s2-s1"),
        (sw1, sw3, "s1-s3", "s3-s1"),
        (sw2, sw3, "s2-s3", "s3-s2"),
    ] {
        let l = t.add_link(a, b);
        set(&mut t, l, a, an, None);
        set(&mut t, l, b, bn, None);
        for n in [a, b] {
            end(&mut t, l, n).vlan = VlanMode::Trunk(vec![10, 20]);
        }
    }
    for (name, sw, port, vlan, addr, pos) in [
        ("a10", sw2, "s2-a", 10, "10.1.10.1/24", [100.0, 360.0]),
        ("a20", sw2, "s2-b", 20, "10.1.20.1/24", [300.0, 420.0]),
        ("b10", sw3, "s3-a", 10, "10.1.10.2/24", [620.0, 420.0]),
        ("b20", sw3, "s3-b", 20, "10.1.20.2/24", [800.0, 360.0]),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name, pos);
        let l = t.add_link(sw, pc);
        set(&mut t, l, sw, port, None);
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
        set(&mut t, l, pc, "eth0", Some(addr));
    }
    t.name = "MSTP: två VLAN på var sin väg".into();
    t.notes = "Tre switchar i en ring, region natlabb. Instans 1 (VLAN 10) har sw2 som rot och går direkt \
               mellan sw2 och sw3. Instans 2 (VLAN 20) har sw1 som rot och går runt genom sw1. Se roll och \
               läge per instans i panelen (eller `show spanning-tree mst`), och titta i paketflödet på ping \
               mellan a10 och b10 respektive a20 och b20. Dra ur en kabel och se båda hitta en ny väg."
        .into();
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::{Severity, validate};

    #[test]
    fn templates_with_ids() {
        let ids: Vec<_> = all().iter().map(|t| t.id).collect();
        assert_eq!(
            ids,
            [
                "01a",
                "01b",
                "02a",
                "vm",
                "mikrotik",
                "dhcp",
                "nordvik",
                "containrar",
                "kubernetes",
                "kubernetes-appar",
                "kubernetes-ha",
                "webbserver",
                "lastbalanserare",
                "proxyserver",
                "epost",
                "brandvagg",
                "vpn",
                "ipsec-certifikat",
                "zerotrust",
                "waf",
                "doh",
                "gastnat",
                "overvakning",
                "portsecurity",
                "raguard",
                "span",
                "dot1x",
                "natatkomst",
                "aaa",
                "macsec",
                "automation",
                "bond",
                "mlag",
                "stp",
                "foretagsnat",
                "dualstack",
                "ospf",
                "tvaisp",
                "policyrouting",
                "isis",
                "multicast",
                "spineleaf",
                "l3vpn",
                "segmentrouting",
                "prefixdelegering",
                "srv6",
                "spineleaf-gateway",
                "nat64",
                "vrrp",
                "eigrp",
                "hsrp",
                "ad",
                "gre",
                "dmvpn",
                "sdwan",
                "bgp",
                "rpki",
                "qos",
                "telefoni",
                "iot",
                "industri",
                "trafik",
                "flode",
                "siem",
                "matvarden",
                "tradlost",
                "tradlost-kontor",
                "wifi-foretag",
                "pppoe",
                "qinq",
                "mstp",
                "acl"
            ]
        );
    }

    #[test]
    fn templates_have_no_errors() {
        for tpl in all() {
            let t = (tpl.build)();
            let ps = validate(&t);
            let errs: Vec<_> = ps.iter().filter(|p| p.severity == Severity::Error).collect();
            assert!(errs.is_empty(), "{}: {errs:?}", tpl.id);
            assert_eq!(t.name, tpl.title);
            assert!(!t.notes.is_empty());
        }
    }

    #[test]
    fn lab_templates_have_no_warnings() {
        for tpl in all().iter() {
            // Att Docker eller Podman saknas på just den här datorn är ingen brist i mallen.
            let ps: Vec<_> = validate(&(tpl.build)())
                .into_iter()
                .filter(|p| !p.message.contains("är inte installerat"))
                // Detsamma för en kärna som saknar modulen eller IPv6.
                .filter(|p| !p.message.contains("Kärnan saknar"))
                // Och för en dator med lite ledigt minne.
                .filter(|p| !p.message.contains("MB minne, men bara"))
                // Och för en dator utan KVM eller utan den hämtade VM-avbilden.
                .filter(|p| !p.message.contains("KVM saknas"))
                .filter(|p| !p.message.contains("är inte nedladdad"))
                .collect();
            assert!(ps.is_empty(), "{}: {ps:?}", tpl.id);
        }
    }

    #[test]
    fn mikrotik_mallen_gar_att_folja() {
        let t = lab_mikrotik();
        let ros = t.nodes.iter().find(|n| n.name == "ros1").unwrap();
        assert!(ros.system().is_some());
        let spec = crate::vmsys::spec_ports(&t, ros.id);
        assert_eq!(spec, [["10.1.0.1/24"], ["10.2.0.1/24"]]);
        let pc1 = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
        let trace = crate::pathtrace::trace(&t, pc1, "10.3.0.10", None).unwrap();
        let pc2 = t.nodes.iter().find(|n| n.name == "pc2").unwrap().id;
        assert_eq!(trace.to_node, Some(pc2));
        assert!(trace.hops.iter().any(|h| h.node == ros.id), "{trace:?}");
        assert!(trace.findings.is_empty(), "{:?}", trace.findings);
    }

    #[test]
    fn templates_fit_canvas_and_roundtrip() {
        for tpl in all() {
            let t = (tpl.build)();
            for n in &t.nodes {
                assert!((0.0..=800.0).contains(&n.pos[0]) && (0.0..=500.0).contains(&n.pos[1]));
            }
            assert_eq!(Topology::from_json(&t.to_json().unwrap()).unwrap(), t);
        }
    }

    #[test]
    fn webbserver_template_has_server_and_client() {
        let t = webbserver();
        assert_eq!(t.nodes.len(), 3);
        assert_eq!(t.links.len(), 2);
        let web = t.nodes.iter().find(|n| n.name == "web1").unwrap();
        assert_eq!(web.appliance, Appliance::Webbserver);
        assert_eq!(web.ns.services.len(), 1);
        assert_eq!(web.ns.services[0].engine, crate::model::ServiceEngine::Nginx);
        let pc = t.nodes.iter().find(|n| n.name == "pc1").unwrap();
        assert_eq!(pc.appliance, Appliance::None);
        assert!(pc.ns.services.is_empty());
        // Båda har en adress i samma nät.
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
    }

    #[test]
    fn lastbalanserare_template_has_backends() {
        let t = lastbalanserare();
        assert_eq!(t.nodes.len(), 5);
        assert_eq!(t.links.len(), 4);
        let lb = t.nodes.iter().find(|n| n.name == "lb1").unwrap();
        assert_eq!(lb.appliance, Appliance::Lastbalanserare);
        assert_eq!(lb.ns.services.len(), 1);
        assert_eq!(lb.ns.services[0].kind, crate::model::ServiceKind::Balancer);
        assert_eq!(lb.ns.services[0].engine, crate::model::ServiceEngine::Haproxy);
        assert_eq!(
            lb.ns.services[0].backends,
            vec![
                Backend {
                    address: "10.40.0.11".into(),
                    port: 0
                },
                Backend {
                    address: "10.40.0.12".into(),
                    port: 0
                }
            ]
        );
        for name in ["web1", "web2"] {
            let web = t.nodes.iter().find(|n| n.name == name).unwrap();
            assert_eq!(web.appliance, Appliance::Webbserver);
            assert_eq!(web.ns.services[0].engine, crate::model::ServiceEngine::Nginx);
        }
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
    }

    #[test]
    fn vpn_template_has_two_gateways_and_a_tunnel() {
        use crate::model::{ServiceEngine, ServiceKind, VpnMode};
        let t = vpn();
        assert_eq!(t.nodes.len(), 6);
        assert_eq!(t.links.len(), 5);
        for (name, addr, net, pc, gateway) in [
            ("gw1", "10.99.0.1/24", "10.60.1.0/24", "pc1", "10.60.1.1"),
            ("gw2", "10.99.0.2/24", "10.60.2.0/24", "pc2", "10.60.2.1"),
        ] {
            let gw = t.nodes.iter().find(|n| n.name == name).unwrap();
            assert_eq!(gw.appliance, Appliance::Vpn);
            assert!(gw.ns.forwarding);
            let s = &gw.ns.services[0];
            assert_eq!((s.kind, s.engine), (ServiceKind::Vpn, ServiceEngine::Wireguard));
            assert_eq!(s.vpn_mode, VpnMode::SiteToSite);
            assert_eq!(s.vpn_address, addr);
            assert_eq!(s.vpn_networks, [net]);
            let host = t.nodes.iter().find(|n| n.name == pc).unwrap();
            assert_eq!(host.ns.gateway, gateway);
        }
        // Kabeln mellan gatewayerna är tunneln, och den ritas som en tunnel.
        let tunnels: Vec<_> = t
            .links
            .iter()
            .filter(|l| crate::vpn::link_is_tunnel(&t, l))
            .collect();
        assert_eq!(tunnels.len(), 1);
        let names = [tunnels[0].a.node, tunnels[0].b.node].map(|id| t.node(id).unwrap().name.clone());
        assert!(names.contains(&"gw1".to_string()) && names.contains(&"gw2".to_string()));
        let ps = validate(&t);
        assert!(ps.iter().all(|p| p.severity != Severity::Error), "{ps:?}");
    }

    #[test]
    fn proxyserver_template_has_proxy_and_client() {
        let t = proxyserver();
        assert_eq!(t.nodes.len(), 4);
        assert_eq!(t.links.len(), 3);
        let proxy = t.nodes.iter().find(|n| n.name == "proxy1").unwrap();
        assert_eq!(proxy.appliance, Appliance::Proxyserver);
        assert_eq!(proxy.ns.services.len(), 1);
        let s = &proxy.ns.services[0];
        assert_eq!(s.kind, crate::model::ServiceKind::Proxy);
        assert_eq!(s.engine, crate::model::ServiceEngine::Squid);
        assert_eq!(s.allowed_networks, ["10.55.0.0/24"]);
        assert_eq!(s.blocked_domains, ["exempel.se"]);
        let web = t.nodes.iter().find(|n| n.name == "web1").unwrap();
        assert_eq!(web.appliance, Appliance::Webbserver);
        assert_eq!(web.ns.services[0].engine, crate::model::ServiceEngine::Nginx);
        let pc = t.nodes.iter().find(|n| n.name == "pc1").unwrap();
        assert_eq!(pc.appliance, Appliance::None);
        assert!(pc.ns.services.is_empty());
        // Alla har en adress i samma nät, och proxyn får en klient.
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
    }

    #[test]
    fn brandvagg_template_has_dmz() {
        let t = brandvagg();
        assert_eq!(t.nodes.len(), 5);
        assert_eq!(t.links.len(), 4);
        let fw = t.nodes.iter().find(|n| n.name == "fw1").unwrap();
        assert_eq!(fw.appliance, Appliance::Brandvagg);
        assert_eq!(fw.kind, NodeKind::Router);
        assert!(fw.ns.forwarding);
        // Zonerna: innernätet på eth0 och DMZ på eth1.
        assert_eq!(fw.ns.firewall_zones.len(), 2);
        assert_eq!(fw.ns.firewall_zones[0].name, "inside");
        assert_eq!(fw.ns.firewall_zones[0].ifaces, ["eth0"]);
        assert_eq!(fw.ns.firewall_zones[0].policy, FirewallAction::Deny);
        assert_eq!(fw.ns.firewall_zones[1].name, "dmz");
        assert_eq!(fw.ns.firewall_zones[1].ifaces, ["eth1"]);
        assert_eq!(fw.ns.firewall_zones[1].policy, FirewallAction::Deny);
        // Reglerna: HTTP in i DMZ, och DMZ får inte starta trafik inåt.
        assert_eq!(fw.ns.firewall_rules.len(), 2);
        assert_eq!(fw.ns.firewall_rules[0].in_zone, "inside");
        assert_eq!(fw.ns.firewall_rules[0].out_zone, "dmz");
        assert_eq!(fw.ns.firewall_rules[0].port, 80);
        assert_eq!(fw.ns.firewall_rules[0].action, FirewallAction::Allow);
        assert!(fw.ns.firewall_rules[1].log);
        let web = t.nodes.iter().find(|n| n.name == "web1").unwrap();
        assert_eq!(web.appliance, Appliance::Webbserver);
        assert_eq!(web.ns.services[0].engine, crate::model::ServiceEngine::Nginx);
        assert_eq!(web.ns.gateway, "10.71.0.1");
        let pc = t.nodes.iter().find(|n| n.name == "pc1").unwrap();
        assert_eq!(pc.appliance, Appliance::None);
        assert!(pc.ns.services.is_empty());
        assert_eq!(pc.ns.gateway, "10.70.0.1");
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
    }

    #[test]
    fn foretagsnat_template_uses_every_new_device() {
        let t = foretagsnat();
        for a in [
            Appliance::Linuxrouter,
            Appliance::Brandvagg,
            Appliance::Lastbalanserare,
            Appliance::Webbserver,
            Appliance::Dns,
            Appliance::Databasserver,
            Appliance::Proxyserver,
            Appliance::Vpn,
            Appliance::Ids,
        ] {
            assert!(t.nodes.iter().any(|n| n.appliance == a), "{a:?} saknas");
        }
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::Switch));
        assert_eq!(
            t.nodes
                .iter()
                .filter(|n| n.appliance == Appliance::Webbserver)
                .count(),
            2
        );
        assert_eq!(
            t.nodes.iter().filter(|n| n.appliance == Appliance::Vpn).count(),
            2
        );
        let get = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap();
        assert_eq!(get("rt1").ns.nat_iface, "eth1");
        assert_eq!(get("lb1").ns.services[0].backends.len(), 2);
        assert_eq!(get("fw1").ns.firewall_zones.len(), 3);
        assert_eq!(get("ids1").ns.services[0].ids_mode, crate::model::IdsMode::Ids);
        assert!(!get("dns1").ns.services[0].zones[0].records.is_empty());
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
        // Trafiken går fram: ut genom IDS och NAT, till filialen genom tunneln.
        let pc1 = get("pc1").id;
        let inet1 = get("inet1").id;
        assert!(crate::scenario::reaches(&t, pc1, "192.0.2.100"));
        // Brandväggen släpper bara in HTTP i DMZ, så en ping dit nekas.
        assert!(!crate::scenario::reaches(&t, pc1, "10.80.2.10"));
        assert!(crate::scenario::reaches(&t, pc1, "10.90.0.10"));
        assert!(crate::scenario::reaches(&t, get("pc2").id, "10.80.1.100"));
        // Standardbrandväggen i rt1 släpper bara in det som port 80 vidarebefordrar.
        assert!(!crate::scenario::reaches(&t, inet1, "192.0.2.10"));
    }

    #[test]
    fn portsecurity_template_has_port_security() {
        let t = portsecurity();
        assert_eq!(t.nodes.len(), 3);
        assert_eq!(t.links.len(), 2);
        let sw = t.nodes.iter().find(|n| n.name == "br0").unwrap();
        assert_eq!(sw.kind, NodeKind::Switch);
        for l in &t.links {
            let ps = l.a.iface.port_security.as_ref().unwrap();
            assert_eq!(ps.max_macs, 1);
            assert!(ps.sticky);
            assert_eq!(ps.violation, PortSecurityAction::Shutdown);
        }
        // Båda datorerna har en adress i samma nät.
        for name in ["pc1", "pc2"] {
            let pc = t.nodes.iter().find(|n| n.name == name).unwrap();
            assert_eq!(pc.kind, NodeKind::Pc);
        }
        assert!(validate(&t).iter().all(|p| p.severity != Severity::Error));
    }

    #[test]
    fn lab_01b_ports() {
        let t = lab_01b();
        let names: Vec<_> = t.links.iter().map(|l| l.a.iface.name.as_str()).collect();
        assert_eq!(names, ["v-fil", "v-eko", "v-r110", "v-r120"]);
    }
}
