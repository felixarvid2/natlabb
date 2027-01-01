//! Prov för importen från GNS3 och EVE-NG. Alla projekt här är påhittade.

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use base64::Engine;

use super::archive::{Files, Zip};
use super::{Import, load_project};
use crate::model::{Node, NodeKind, Topology, VlanMode};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("natlabb-projekt-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(d: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = d.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, data).unwrap();
    p
}

fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in files {
        z.start_file(*name, o).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn load(p: PathBuf) -> anyhow::Result<Import> {
    load_project(&[p])
}

fn node<'a>(t: &'a Topology, name: &str) -> &'a Node {
    t.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| {
        panic!(
            "{name} saknas: {:?}",
            t.nodes.iter().map(|n| &n.name).collect::<Vec<_>>()
        )
    })
}

/// Portarna för kabeln mellan två noder.
fn cable(t: &Topology, a: &str, b: &str) -> Option<(String, String)> {
    let (a, b) = (node(t, a).id, node(t, b).id);
    t.links.iter().find_map(|l| {
        if l.a.node == a && l.b.node == b {
            Some((l.a.iface.name.clone(), l.b.iface.name.clone()))
        } else if l.a.node == b && l.b.node == a {
            Some((l.b.iface.name.clone(), l.a.iface.name.clone()))
        } else {
            None
        }
    })
}

fn iface<'a>(t: &'a Topology, name: &str, port: &str) -> &'a crate::model::Iface {
    let id = node(t, name).id;
    t.links
        .iter()
        .flat_map(|l| [&l.a, &l.b])
        .find(|e| e.node == id && e.iface.name == port)
        .map(|e| &e.iface)
        .unwrap_or_else(|| panic!("{name}:{port}"))
}

const ROUTER: &str = "!\nhostname R1\nenable secret hemligt-exempel\n!\ninterface FastEthernet0/0\n ip address 10.0.1.1 255.255.255.0\n no shutdown\n!\nip route 10.9.0.0 255.255.0.0 10.0.1.254\nend\n";

fn gns3_json() -> String {
    let n = |id: &str, name: &str, kind: &str, x: i32, props: &str| {
        format!(
            r#"{{"node_id":"{id}","name":"{name}","node_type":"{kind}","x":{x},"y":0,"compute_id":"local","properties":{props}}}"#
        )
    };
    let l = |a: &str, aa: u32, ap: u32, al: &str, b: &str, ba: u32, bp: u32, bl: &str| {
        format!(
            r#"{{"nodes":[{{"node_id":"{a}","adapter_number":{aa},"port_number":{ap},"label":{{"text":"{al}"}}}},{{"node_id":"{b}","adapter_number":{ba},"port_number":{bp},"label":{{"text":"{bl}"}}}}]}}"#
        )
    };
    let nodes = [
        n(
            "a1",
            "R1",
            "dynamips",
            0,
            r#"{"dynamips_id":1,"platform":"c3725","slot0":"GT96100-FE"}"#,
        ),
        n(
            "a2",
            "SW1",
            "ethernet_switch",
            100,
            r#"{"ports_mapping":[{"port_number":0,"type":"dot1q","vlan":1},{"port_number":1,"type":"access","vlan":10},{"port_number":2,"type":"access","vlan":20}]}"#,
        ),
        n("a3", "PC1", "vpcs", 200, "{}"),
        n("a4", "PC2", "vpcs", 300, "{}"),
        n(
            "a5",
            "Moln",
            "cloud",
            400,
            r#"{"ports_mapping":[{"name":"eth0","type":"ethernet","port_number":0}]}"#,
        ),
        n(
            "a6",
            "web",
            "docker",
            500,
            r#"{"image":"nginx:latest","start_command":"rm -rf /"}"#,
        ),
        n(
            "a7",
            "vR",
            "qemu",
            600,
            r#"{"hda_disk_image":"vios-adventerprisek9.qcow2"}"#,
        ),
    ];
    let links = [
        l("a1", 0, 0, "f0/0", "a2", 0, 0, "e0"),
        l("a3", 0, 0, "e0", "a2", 0, 1, "e1"),
        l("a4", 0, 0, "e0", "a2", 0, 2, "e2"),
        l("a5", 0, 0, "eth0", "a7", 0, 0, "Gi0/0"),
        l("a6", 0, 0, "eth0", "a7", 1, 0, "Gi0/1"),
    ];
    format!(
        r#"{{"name":"prov","type":"topology","version":"2.2.0","topology":{{"nodes":[{}],"links":[{}]}}}}"#,
        nodes.join(","),
        links.join(",")
    )
}

const PC1: &[u8] = b"set pcname PC1\nip 10.0.10.2/24 10.0.10.1\n";
const PC2: &[u8] = b"ip 10.0.20.2 255.255.255.0 10.0.20.1\n";

fn check_gns3(i: &Import) {
    let t = &i.topo;
    let report = i.report.lines().join("\n");
    assert_eq!(t.nodes.len(), 7, "{report}");
    assert_eq!(t.links.len(), 5, "{report}");
    assert_eq!(node(t, "R1").kind, NodeKind::Router);
    assert_eq!(node(t, "SW1").kind, NodeKind::Switch);
    assert_eq!(node(t, "PC1").kind, NodeKind::Pc);
    assert_eq!(node(t, "Moln").kind, NodeKind::Switch);
    assert_eq!(node(t, "vR").kind, NodeKind::Router);
    let web = node(t, "web");
    assert_eq!(web.kind, NodeKind::Container);
    assert_eq!(web.container.image, "nginx:latest");
    assert!(web.container.command.is_empty() && !web.container.existing);

    let (r, _) = cable(t, "R1", "SW1").expect("R1-SW1");
    assert_eq!(iface(t, "R1", &r).addrs, ["10.0.1.1/24"], "{report}");
    let (pc, sw) = cable(t, "PC1", "SW1").expect("PC1-SW1");
    assert_eq!(iface(t, "PC1", &pc).addrs, ["10.0.10.2/24"]);
    assert_eq!(node(t, "PC1").ns.gateway, "10.0.10.1");
    assert_eq!(iface(t, "SW1", &sw).vlan, VlanMode::Access(10), "{report}");
    let (pc, _) = cable(t, "PC2", "SW1").expect("PC2-SW1");
    assert_eq!(iface(t, "PC2", &pc).addrs, ["10.0.20.2/24"]);
    assert!(cable(t, "Moln", "vR").is_some());

    // Placeringen följer projektet, utan överlapp.
    assert!(node(t, "PC2").pos[0] > node(t, "PC1").pos[0] + 100.0);
    assert!(report.contains("moln och NAT kopplas aldrig"), "{report}");
    assert!(report.contains("startkommandon"), "{report}");
    assert!(report.contains("Inget hämtas eller startas"), "{report}");
    let json = t.to_json().unwrap();
    assert!(!json.contains("hemligt-exempel") && !report.contains("hemligt-exempel"));
    assert!(!json.contains("rm -rf"));
    assert!(report.contains("R1: lösenord"), "{report}");
}

#[test]
fn gns3_projekt_i_en_mapp() {
    let d = dir("gns3");
    let p = write(&d, "prov.gns3", gns3_json().as_bytes());
    write(
        &d,
        "project-files/dynamips/a1/configs/i1_startup-config.cfg",
        ROUTER.as_bytes(),
    );
    write(&d, "project-files/vpcs/a3/startup.vpc", PC1);
    write(&d, "project-files/vpcs/a4/startup.vpc", PC2);
    check_gns3(&load(p).unwrap());
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn gns3_portabelt_projekt() {
    let d = dir("gns3zip");
    let json = gns3_json();
    let data = zipped(&[
        ("project.gns3", json.as_bytes()),
        (
            "project-files/dynamips/a1/configs/i1_startup-config.cfg",
            ROUTER.as_bytes(),
        ),
        ("project-files/vpcs/a3/startup.vpc", PC1),
        ("project-files/vpcs/a4/startup.vpc", PC2),
        // En fientlig sökväg skrivs aldrig någonstans.
        ("../../utanfor.txt", b"x"),
    ]);
    let p = write(&d, "prov.gns3project", &data);
    check_gns3(&load(p).unwrap());
    assert!(!d.join("utanfor.txt").exists() && !d.parent().unwrap().join("utanfor.txt").exists());
    let _ = std::fs::remove_dir_all(d);
}

fn unl() -> String {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let router = ROUTER.replace("FastEthernet0/0", "GigabitEthernet0/0");
    let switch = "hostname SW\ninterface Ethernet0/0\n switchport trunk encapsulation dot1q\n switchport mode trunk\ninterface Ethernet0/1\n switchport mode access\n switchport access vlan 30\n";
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<lab name="prov" version="1">
 <topology>
  <nodes>
   <node id="1" name="R1" type="qemu" template="vios" image="vios-adventerprisek9" left="10%" top="20%" config="1">
    <interface id="0" name="Gi0/0" type="ethernet" network_id="1"/>
    <interface id="1" name="Gi0/1" type="ethernet" network_id="3"/>
   </node>
   <node id="2" name="SW" type="iol" image="i86bi-linux-l2.bin" left="400" top="200" config="1">
    <interface id="0" name="e0/0" type="ethernet" network_id="1"/>
    <interface id="16" name="e0/1" type="ethernet" network_id="2"/>
    <interface id="32" name="e0/2" type="ethernet" network_id="4"/>
   </node>
   <node id="3" name="PC" type="vpcs" left="600" top="300" config="1">
    <interface id="0" name="eth0" type="ethernet" network_id="2"/>
   </node>
   <node id="4" name="R2" type="dynamips" left="100" top="500">
    <interface id="16" name="s1/0" type="serial" remote_id="5" remote_if="16"/>
    <interface id="0" name="fa0/0" type="ethernet" network_id="4"/>
   </node>
   <node id="5" name="R3" type="dynamips" left="300" top="500">
    <interface id="16" name="s1/0" type="serial" remote_id="4" remote_if="16"/>
    <interface id="0" name="fa0/0" type="ethernet" network_id="4"/>
   </node>
  </nodes>
  <networks>
   <network id="1" type="bridge" name="Net-1" left="0" top="0" visibility="0"/>
   <network id="2" type="bridge" name="Net-2" left="0" top="0" visibility="0"/>
   <network id="3" type="pnet0" name="Management" left="700" top="100" visibility="1"/>
   <network id="4" type="bridge" name="LAN" left="200" top="350" visibility="1"/>
  </networks>
 </topology>
 <objects>
  <configs>
   <config id="1">{}</config>
   <config id="2">{}</config>
   <config id="3">{}</config>
  </configs>
 </objects>
</lab>"#,
        b64(&router),
        b64(switch),
        b64("ip 10.0.30.2/24 10.0.30.1\n"),
    )
}

#[test]
fn eve_ng_labb() {
    let d = dir("eve");
    let i = load(write(&d, "prov.unl", unl().as_bytes())).unwrap();
    let t = &i.topo;
    let report = i.report.lines().join("\n");
    assert_eq!(node(t, "R1").kind, NodeKind::Router, "{report}");
    assert_eq!(node(t, "SW").kind, NodeKind::Switch);
    assert_eq!(node(t, "PC").kind, NodeKind::Pc);
    assert_eq!(node(t, "Management").kind, NodeKind::Switch);
    assert_eq!(node(t, "LAN").kind, NodeKind::Switch);
    // Dolda bryggor med två portar är vanliga kablar.
    assert!(!t.nodes.iter().any(|n| n.name.starts_with("Net-")));
    let (r, s) = cable(t, "R1", "SW").expect("R1-SW");
    assert_eq!(iface(t, "R1", &r).addrs, ["10.0.1.1/24"], "{report}");
    assert!(matches!(iface(t, "SW", &s).vlan, VlanMode::Trunk(_)), "{report}");
    let (pc, port) = cable(t, "PC", "SW").expect("PC-SW");
    assert_eq!(iface(t, "PC", &pc).addrs, ["10.0.30.2/24"]);
    assert_eq!(node(t, "PC").ns.gateway, "10.0.30.1");
    assert_eq!(iface(t, "SW", &port).vlan, VlanMode::Access(30));
    assert!(cable(t, "R2", "R3").is_some(), "{report}");
    for n in ["SW", "R2", "R3"] {
        assert!(cable(t, n, "LAN").is_some(), "{n}: {report}");
    }
    assert!(cable(t, "R1", "Management").is_some());
    assert!(report.contains("kopplas aldrig till datorns nät"), "{report}");
    assert!(!t.to_json().unwrap().contains("hemligt-exempel"));

    // En zip med två labbar läggs bredvid varandra med egna namn.
    let lab = unl();
    let data = zipped(&[("ett.unl", lab.as_bytes()), ("mapp/tva.unl", lab.as_bytes())]);
    let two = load(write(&d, "export.zip", &data)).unwrap();
    assert_eq!(two.topo.nodes.len(), t.nodes.len() * 2);
    assert_eq!(two.topo.links.len(), t.links.len() * 2);
    assert!(node(&two.topo, "R1-2").pos[0] > node(&two.topo, "R1").pos[0]);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn fientliga_filer_nekas_utan_panik() {
    let d = dir("fientlig");
    let err = |name: &str, data: &[u8]| {
        load(write(&d, name, data))
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_else(|| panic!("{name} godtogs"))
    };
    // Ingen DTD: varken externa filer eller entiteter som växer.
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE lab [<!ENTITY x SYSTEM "file:///etc/hostname">]><lab><topology><nodes><node id="1" name="&x;" type="vpcs"/></nodes></topology></lab>"#;
    assert!(err("xxe.unl", xxe.as_bytes()).contains("utan DTD"));
    let laughs = r#"<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><lab>&b;</lab>"#;
    assert!(err("laughs.unl", laughs.as_bytes()).contains("utan DTD"));
    let deep = format!("<lab>{}{}</lab>", "<a>".repeat(200_000), "</a>".repeat(200_000));
    err("djup.unl", deep.as_bytes());
    for (name, data) in [
        ("skrap.unl", &b"\x00\xff\xfe skrap"[..]),
        ("tom.unl", b"<lab/>"),
        ("skrap.gns3", b"{\"topology\":1"),
        ("fel.gns3", b"[1,2,3]"),
        ("skrap.zip", b"PK\x03\x04 inte ett arkiv"),
        ("skrap.gns3project", b""),
    ] {
        err(name, data);
    }
    let deep_json = format!("{{\"topology\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
    err("djup.gns3", deep_json.as_bytes());
    err("stor.gns3", &vec![b' '; 5 << 20]);
    err("utan.zip", &zipped(&[("a.txt", b"hej")]));
    // En zip-bomb: mycket nollor i lite plats.
    let zeros = vec![0u8; 3 << 20];
    assert!(err("bomb.zip", &zipped(&[("a.unl", &zeros)])).contains("hårt packad"));
    // För mycket sammanlagt, fast varje fil är liten nog.
    let noise: Vec<u8> = (0u32..3 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut z = Zip::new(Cursor::new(zipped(
        &(0..12)
            .map(|i| {
                (
                    ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"][i],
                    &noise[..],
                )
            })
            .collect::<Vec<_>>(),
    )))
    .unwrap();
    let names = z.names().to_vec();
    assert!(names.iter().any(|n| z.read(n).is_err()));
    let many: Vec<(String, Vec<u8>)> = (0..5001).map(|i| (format!("f{i}"), Vec::new())).collect();
    let many: Vec<(&str, &[u8])> = many.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
    assert!(err("manga.zip", &zipped(&many)).contains("för många filer"));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn granser_och_fientliga_varden_i_ett_projekt() {
    let d = dir("granser");
    let mut nodes: Vec<String> = (0..300)
        .map(|i| format!(r#"{{"node_id":"{i:x}","name":"pc{i}","node_type":"vpcs","x":1e308,"y":-1e308}}"#))
        .collect();
    nodes.insert(
        0,
        r#"{"node_id":"../../../etc","name":"-x; rm\u0000 $(id)","node_type":"vpcs","x":0,"y":0}"#.into(),
    );
    nodes.insert(
        1,
        r#"{"node_id":"d1","name":"d","node_type":"docker","properties":{"image":"-v /:/host alpine"}}"#
            .into(),
    );
    let json = format!(
        r#"{{"topology":{{"nodes":[{}],"links":[{{"nodes":[]}},{{"nodes":[{{"node_id":"saknas"}},{{"node_id":"d1"}}]}}]}}}}"#,
        nodes.join(",")
    );
    let i = load(write(&d, "stor.gns3", json.as_bytes())).unwrap();
    assert_eq!(i.topo.nodes.len(), 200);
    for n in &i.topo.nodes {
        assert!(n.pos.iter().all(|v| v.is_finite()), "{:?}", n.pos);
        assert!(!n.name.starts_with('-'), "{}", n.name);
        assert!(
            n.name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "{}",
            n.name
        );
        assert!(n.kind != NodeKind::Container && n.container.image.is_empty());
    }
    let report = i.report.lines().join("\n");
    assert!(report.contains("högst 200 enheter"), "{report}");
    assert!(report.contains("ogiltigt"), "{report}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn portnamn() {
    use super::project::port_name;
    for (raw, want) in [
        ("e0", "ethernet0"),
        ("f0/0", "fastethernet0/0"),
        ("Gi0/1", "gigabitethernet0/1"),
        ("GigabitEthernet 0/1", "gigabitethernet0/1"),
        ("eth2", "ethernet2"),
        ("s1/0", "serial1/0"),
        ("Adapter1", "ethernet1"),
    ] {
        assert_eq!(port_name(raw).as_deref(), Some(want), "{raw}");
    }
    assert_eq!(port_name("konsol"), None);
}

#[test]
fn vpcs_startfil() {
    use super::project::vpcs;
    let (a, g, d) = vpcs("set pcname x\nip 192.0.2.5/25 192.0.2.1\nsave\n");
    assert_eq!(
        (a.map(|a| (a.0.to_string(), a.1)), g.map(|g| g.to_string()), d),
        (Some(("192.0.2.5".into(), 25)), Some("192.0.2.1".into()), false)
    );
    assert_eq!(vpcs("ip dhcp\n"), (None, None, true));
    assert_eq!(vpcs("ip nonsens\nip\n"), (None, None, false));
}
