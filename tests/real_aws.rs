//! Riktigt test av AWS-kopplingen mot `tests/fake-aws`: en namnrymd
//! (`fakeaws-vm1`, 203.0.113.20) låtsas vara EC2-instansen. Anslut sätter upp
//! tunneln där genom SSM-skriptet, labbet byggs här och en dator i labbet pingar
//! instansen. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::PathBuf;

use common::*;
use natlabb::aws;
use natlabb::model::{AwsConfig, NodeKind, Topology};

const NS: &str = "fakeaws-vm1";
const VETH: &str = "fakeawsh";

/// Namnrymden, dess kabel och katalogen med tillstånd. Tas bort även vid panik.
struct Instance(PathBuf);

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = run(&["ip", "netns", "del", NS]);
        let _ = run(&["ip", "link", "del", VETH]);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ok(argv: &[&str]) {
    let o = run(argv);
    assert!(o.ok, "{argv:?}: {}", o.text());
}

fn instance() -> Instance {
    let dir = std::env::temp_dir().join(format!("natlabb-real-aws-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let guard = Instance(dir);
    let _ = run(&["ip", "netns", "del", NS]);
    ok(&["ip", "netns", "add", NS]);
    ok(&[
        "ip", "link", "add", VETH, "type", "veth", "peer", "name", "eth0", "netns", NS,
    ]);
    ok(&["ip", "addr", "add", "203.0.113.1/24", "dev", VETH]);
    ok(&["ip", "link", "set", VETH, "up"]);
    ok(&["ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"]);
    ok(&[
        "ip",
        "netns",
        "exec",
        NS,
        "ip",
        "addr",
        "add",
        "203.0.113.20/24",
        "dev",
        "eth0",
    ]);
    ok(&["ip", "netns", "exec", NS, "ip", "link", "set", "eth0", "up"]);
    guard
}

/// Läget på båda sidor, för felmeddelandet.
fn diag() -> String {
    let mut out = String::new();
    for argv in [
        &["ip", "-d", "-s", "link"][..],
        &["ip", "-br", "addr"],
        &["bridge", "link"],
        &["wg", "show"],
        &["nft", "list", "ruleset"],
    ] {
        out.push_str(&format!("--- här: {argv:?} ---\n{}", run(argv).text()));
        out.push_str(&format!("--- instansen ---\n{}", ns(NS, argv).text()));
    }
    out.push_str(&ns("awspc", &["ip", "addr"]).text());
    out
}

#[test]
fn aws_tunnel_mot_fake_aws() {
    if !real("aws_tunnel_mot_fake_aws") {
        return;
    }
    for prog in ["wg", "python3"] {
        if !run(&[prog, "--version"]).ok {
            eprintln!("SKIPPAR aws_tunnel_mot_fake_aws: `{prog}` saknas");
            return;
        }
    }
    let inst = instance();
    // SAFETY: det enda testet i filen, och inga andra trådar läser miljön.
    unsafe {
        std::env::set_var(
            aws::AWS_ENV,
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake-aws"),
        );
        std::env::set_var("FAKE_AWS_STATE", inst.0.join("state"));
        // Nycklarna hamnar i testets katalog, inte i användarens.
        std::env::set_var("HOME", &inst.0);
        std::env::remove_var("XDG_DATA_HOME");
    }

    assert!(aws::installed());
    assert_eq!(aws::identity("", "").unwrap().account, "123456789012");
    let list = aws::list_instances("", "eu-north-1").unwrap();
    assert_eq!(list[0].name, "labb-ec2");

    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "awspc");
    let sw = node(&mut t, NodeKind::Switch, "awssw");
    let vm = node(&mut t, NodeKind::Aws, "awsvm");
    cable(&mut t, (pc, "eth0", Some("192.168.1.10/24")), (sw, "awsp1", None));
    t.add_link(sw, vm);
    t.node_mut(vm).unwrap().aws = AwsConfig {
        region: "eu-north-1".into(),
        instance_id: list[0].id.clone(),
        addrs: vec!["192.168.1.50/24".into()],
        routes: vec!["192.168.2.0/24 via 192.168.1.1".into()],
        ..Default::default()
    };

    // Stoppad instans går inte att ansluta.
    let cfg = t.node(vm).unwrap().aws.clone();
    aws::stop_instance(&cfg).unwrap();
    let e = aws::connect(&t, vm, &|_| {}).unwrap_err().to_string();
    assert!(e.contains("avstängd"), "{e}");
    aws::start_instance(&cfg).unwrap();

    let c = aws::connect(&t, vm, &|l| println!("{l}")).unwrap();
    assert_eq!(c.public_ip, "203.0.113.20");
    // Körs om utan fel och ger samma nyckel.
    let again = aws::connect(&t, vm, &|_| {}).unwrap();
    assert_eq!(again.remote_pubkey, c.remote_pubkey);
    let inside = ns(NS, &["ip", "-br", "addr"]).stdout;
    assert!(
        inside.contains("wg-natlabb") && inside.contains("192.168.1.50/24"),
        "{inside}"
    );
    assert!(
        ns(NS, &["ip", "route"])
            .stdout
            .contains("192.168.2.0/24 via 192.168.1.1")
    );

    let n = t.node_mut(vm).unwrap();
    n.aws.remote_pubkey = c.remote_pubkey;
    n.aws.public_ip = c.public_ip;

    let mut lab = Lab::new();
    lab.apply(&t);
    let ping = ping_ok("awspc", "192.168.1.50");
    assert!(ping.ok, "{}\n{}", ping.text(), diag());

    aws::disconnect(&t.node(vm).unwrap().aws, &|l| println!("{l}")).unwrap();
    let after = ns(NS, &["ip", "-br", "link"]).stdout;
    assert!(!after.contains("natlabb"), "{after}");
    let rules = std::fs::read_to_string(inst.0.join("state/rules")).unwrap();
    assert_eq!(rules.trim(), "[]", "säkerhetsgruppens regel ska vara borta");
    lab.teardown();
    assert!(!netns_exists("awspc"));
}
