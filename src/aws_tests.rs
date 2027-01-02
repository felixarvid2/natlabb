use super::*;
use std::io::Write;

/// Fälten har samma namn och form som i AWS CLI:s `describe-instances`.
const INSTANCES: &str = r#"{"Reservations":[
  {"ReservationId":"r-1","OwnerId":"123456789012","Instances":[
    {"InstanceId":"i-0abc1234def567890","InstanceType":"t3.micro","PlatformDetails":"Linux/UNIX",
     "State":{"Code":16,"Name":"running"},"PublicIpAddress":"203.0.113.20","PrivateIpAddress":"172.31.1.10",
     "VpcId":"vpc-0a1b2c3d4e5f60718","Placement":{"AvailabilityZone":"eu-north-1a"},
     "SecurityGroups":[{"GroupId":"sg-0a1b2c3d4e5f60718","GroupName":"launch-wizard-1"},{"GroupId":"x;rm","GroupName":"n"}],
     "Tags":[{"Key":"env","Value":"x"},{"Key":"Name","Value":"web; $(reboot) --force"}]},
    {"InstanceId":"i-0fedcba9876543210","InstanceType":"t3.small","Platform":"windows","PlatformDetails":"Windows",
     "State":{"Code":80,"Name":"stopped"},"PrivateIpAddress":"172.31.1.11","SecurityGroups":[]}]},
  {"ReservationId":"r-2","Instances":[
    {"InstanceId":"i-0123456789abcdef0","State":{"Code":48,"Name":"terminated"}},
    {"InstanceId":"--profile=annan","State":{"Code":16,"Name":"running"}}]}
]}"#;

fn instances() -> Vec<Instance> {
    parse_instances(&serde_json::from_str(INSTANCES).unwrap())
}

fn topo() -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let n = t.add_node(NodeKind::Aws, [0.0, 0.0]);
    t.node_mut(n).unwrap().name = "aws-1".into();
    t.add_link(sw, n);
    (t, n)
}

fn cfg() -> AwsConfig {
    AwsConfig {
        region: "eu-north-1".into(),
        instance_id: "i-0abc1234def567890".into(),
        ..Default::default()
    }
}

#[test]
fn tolkar_instanslistan() {
    let v = instances();
    assert_eq!(v.len(), 2, "borttagna och ogiltiga id ska bort: {v:?}");
    assert_eq!(v[0].name, "web; $(reboot) --force");
    assert_eq!(v[0].public_ip, "203.0.113.20");
    assert_eq!(v[0].vpc_id, "vpc-0a1b2c3d4e5f60718");
    assert_eq!(v[0].security_groups, ["sg-0a1b2c3d4e5f60718"]);
    assert!(v[0].running() && v[0].is_linux() && v[0].problem().is_none());
    assert_eq!(v[1].label(), "i-0fedcba9876543210");
    assert_eq!(v[1].problem().unwrap(), "Bara Linux-instanser kan kopplas in.");
    let mut off = v[0].clone();
    off.state = "stopped".into();
    assert!(off.problem().unwrap().contains("avstängd"));
    let mut noip = v[0].clone();
    noip.public_ip.clear();
    assert!(
        noip.problem()
            .unwrap()
            .starts_with("Instansen saknar publik IP-adress.")
    );
}

#[test]
fn namn_och_adresser_begransas() {
    let long = "a\u{202e}\u{7}".to_string() + &"b".repeat(500);
    let c = clean(&long);
    assert_eq!(c.chars().count(), 128);
    assert!(c.starts_with("ab"));
    assert_eq!(ipv4("1.2.3.4"), "1.2.3.4");
    assert_eq!(ipv4("1.2.3.4:22"), "");
    assert_eq!(ipv4("evil.example.com"), "");
}

#[test]
fn strikta_former() {
    assert!(valid_instance_id("i-0abc1234def567890") && valid_instance_id("i-1a2b3c4d"));
    for bad in [
        "",
        "i-",
        "i-XYZ12345",
        "i-0abc1234 --force",
        "-i-0abc1234",
        "sg-0abc1234",
    ] {
        assert!(!valid_instance_id(bad), "{bad}");
    }
    for ok in ["eu-north-1", "us-gov-west-1", "ap-southeast-7"] {
        assert!(valid_region(ok), "{ok}");
    }
    for bad in [
        "",
        "eu",
        "eu-north",
        "--region",
        "eu-north-1 ",
        "EU-NORTH-1",
        "eu--1",
    ] {
        assert!(!valid_region(bad), "{bad}");
    }
    assert!(valid_profile("default") && valid_profile("skola_1.a@b+c-d"));
    for bad in ["", "-x", "a b", "a;b", "a/b", &"x".repeat(65)] {
        assert!(!valid_profile(bad), "{bad}");
    }
    assert!(valid_command_id("0831e1a8-a1ac-4257-a1fd-c831b48c4107"));
    assert!(!valid_command_id("0831e1a8"));
}

#[test]
fn argument_provas_fore_start() {
    assert_eq!(
        common("skola", "eu-north-1").unwrap(),
        ["--output=json", "--profile=skola", "--region=eu-north-1"]
    );
    assert_eq!(common("", "").unwrap(), ["--output=json"]);
    assert!(common("--debug", "").is_err());
    assert!(common("", "--endpoint-url=http://x").is_err());
    assert!(
        instance_arg(&AwsConfig {
            instance_id: "--debug".into(),
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn nycklar_visas_aldrig() {
    let s = "Error: key AKIAIOSFODNN7EXAMPLE and ASIAIOSFODNN7EXAMPLE secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
             aws_session_token=AQoDYXdzEJr1234567890 \"SecretAccessKey\": \"kortnyckel123\" \
             X-Amz-Security-Token=IQoJb3JpZ2luX2VjEMvz&X-Amz-Signature=deadbeef01 \
             X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20270101/eu-north-1";
    let m = mask_secrets(s);
    for bad in [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "bPxRfiCYEXAMPLEKEY",
        "AQoDYXdzEJr1234567890",
        "kortnyckel123",
        "IQoJb3JpZ2luX2VjEMvz",
        "deadbeef01",
    ] {
        assert!(!m.contains(bad), "{bad} finns kvar: {m}");
    }
    // Vanliga felmeddelanden ändras inte.
    let ok = "An error occurred (UnauthorizedOperation) when calling the DescribeInstances operation: \
              User: arn:aws:iam::123456789012:user/anna is not authorized (sg-0a1b2c3d4e5f60718, i-0abc1234def567890)";
    assert_eq!(mask_secrets(ok), ok);
    assert_eq!(mask_secrets("Skriptet åäö – klart\n"), "Skriptet åäö – klart\n");
}

#[test]
fn tolkar_identitet_och_regioner() {
    let v = serde_json::from_str(
        r#"{"UserId":"AIDASAMPLEUSERID","Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/DevAdmin"}"#,
    )
    .unwrap();
    let i = parse_identity(&v).unwrap();
    assert_eq!(
        (i.account.as_str(), i.user_id.as_str()),
        ("123456789012", "AIDASAMPLEUSERID")
    );
    assert!(parse_identity(&serde_json::json!({})).is_err());
    let r = parse_regions(&serde_json::json!({"Regions": [
        {"RegionName": "us-east-1"}, {"RegionName": "eu-north-1"}, {"RegionName": "--x"}]}));
    assert_eq!(r, ["eu-north-1", "us-east-1"]);
}

#[test]
fn porten_ar_exakt_en() {
    let p: Value = serde_json::from_str(&permissions(&cfg(), 51820)).unwrap();
    assert_eq!(
        p,
        serde_json::json!([{"IpProtocol": "udp", "FromPort": 51820, "ToPort": 51820,
            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "natlabb-tunnel i-0abc1234def567890"}]}])
    );
    let q = port_question(&cfg());
    assert!(
        q.contains("51820") && q.contains("0.0.0.0/0") && q.contains("i-0abc1234def567890"),
        "{q}"
    );
}

#[test]
fn bara_egna_regler_tas_bort() {
    let rule = |id: &str, desc: &str, proto: &str, from: u64, to: u64, cidr: &str, egress: bool| {
        serde_json::json!({"SecurityGroupRuleId": id, "GroupId": "sg-0a1b2c3d4e5f60718", "IsEgress": egress,
            "IpProtocol": proto, "FromPort": from, "ToPort": to, "CidrIpv4": cidr, "Description": desc})
    };
    let ours = "natlabb-tunnel i-0abc1234def567890";
    let v = serde_json::json!({"SecurityGroupRules": [
        rule("sgr-00000000000000001", ours, "udp", 51820, 51820, "0.0.0.0/0", false),
        rule("sgr-00000000000000002", "ssh", "tcp", 22, 22, "0.0.0.0/0", false),
        rule("sgr-00000000000000003", "", "udp", 51820, 51820, "0.0.0.0/0", false),
        rule("sgr-00000000000000004", "natlabb-tunnel i-0fedcba9876543210", "udp", 51820, 51820, "0.0.0.0/0", false),
        rule("sgr-00000000000000005", ours, "udp", 1000, 2000, "0.0.0.0/0", false),
        rule("sgr-00000000000000006", ours, "udp", 51820, 51820, "10.0.0.0/8", false),
        rule("sgr-00000000000000007", ours, "udp", 51820, 51820, "0.0.0.0/0", true),
    ]});
    assert_eq!(
        own_rules(&v, "i-0abc1234def567890"),
        [(
            "sg-0a1b2c3d4e5f60718".to_string(),
            "sgr-00000000000000001".to_string()
        )]
    );
}

#[test]
fn ssm_svar() {
    let v = |status: &str, out: &str, err: &str| serde_json::json!({"CommandId": "c", "Status": status, "StandardOutputContent": out, "StandardErrorContent": err});
    assert_eq!(parse_invocation(&v("Pending", "", "")).unwrap(), None);
    assert_eq!(parse_invocation(&v("InProgress", "", "")).unwrap(), None);
    assert_eq!(
        parse_invocation(&v("Success", "NATLABB_OK\n", "")).unwrap(),
        Some("NATLABB_OK\n".into())
    );
    let e = parse_invocation(&v("Failed", "", "boom AKIAIOSFODNN7EXAMPLE"))
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("boom") && e.contains("Failed") && !e.contains("AKIA"),
        "{e}"
    );
    assert!(parse_invocation(&v("TimedOut", "", "")).is_err());
    assert!(parse_invocation(&serde_json::json!({})).is_err());
}

#[test]
fn skriptet_i_instansen() {
    let (mut t, n) = topo();
    t.node_mut(n).unwrap().aws = AwsConfig {
        addrs: vec!["192.168.1.50/24".into(), "x; rm -rf /".into()],
        routes: vec!["default via 192.168.1.1".into()],
        ..cfg()
    };
    let ov = overlay(&t, n).unwrap();
    assert_eq!(ov.local_wg, "wg-aws-1");
    assert_eq!(ov.port, DEFAULT_PORT);
    let s = connect_script(&t.node(n).unwrap().aws, &ov, "PUBKEY+local/abc=");
    assert!(
        s.contains("ip link del natlabb-probe 2>/dev/null || true\nif ip link add"),
        "provlänken ska bort"
    );
    assert!(s.contains("ip addr add 192.168.1.50/24 dev vx-natlabb"));
    assert!(!s.contains("rm -rf /\n") && !s.contains("default via"));
    let w = wrap(&s);
    assert!(w.contains("<<'NATLABB_SKRIPT'") && w.contains("tail -c 20000"));
    // SSM kör med sh.
    let mut p = Command::new("sh")
        .arg("-n")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(w.as_bytes()).unwrap();
    let o = p.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn nyckelfil_och_konsol() {
    let mut c = cfg();
    let p = local_key_path(&c);
    assert!(p.starts_with(key_dir()));
    assert_eq!(
        p.file_name().unwrap(),
        "standard-eu-north-1-i-0abc1234def567890.key"
    );
    c.profile = "a/../b".into();
    assert_eq!(
        local_key_path(&c).file_name().unwrap(),
        "a_.._b-eu-north-1-i-0abc1234def567890.key"
    );
    assert!(
        console_url(&cfg())
            .unwrap()
            .starts_with("https://eu-north-1.console.aws.amazon.com/")
    );
    c.region = "x\"/#".into();
    assert_eq!(console_url(&c), None);
}

#[test]
fn connect_kraver_kabel_och_val() {
    let (mut t, n) = topo();
    let e = connect(&t, n, &|_| {}).unwrap_err().to_string();
    assert!(e.contains("Välj en instans"), "{e}");
    t.node_mut(n).unwrap().aws = cfg();
    t.remove_link(t.links[0].id);
    assert!(connect(&t, n, &|_| {}).unwrap_err().to_string().contains("kabel"));
    assert!(connect(&t, 1, &|_| {}).is_err());
}

#[test]
fn gammal_fil_utan_aws_ar_ofrandrad() {
    let (t, n) = topo();
    let mut plain = t.clone();
    plain.node_mut(n).unwrap().kind = NodeKind::Azure;
    let s = serde_json::to_string(&plain).unwrap();
    assert!(!s.contains("\"aws\""), "{s}");
    let back: Topology = serde_json::from_str(&s).unwrap();
    assert!(back.node(n).unwrap().aws.is_empty());
}
