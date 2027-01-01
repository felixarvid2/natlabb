//! Riktigt test av NETCONF, RESTCONF och gNMI: `ncclient` och `grpcio` (Python)
//! samt `curl` från en
//! dator i labbet mot routrar som byggts av mallen `automation`, och RESTCONF
//! från den egna datorn mot en switch med certifikatet kontrollerat. Körs bara
//! med `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `nc`.

mod common;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::rstpd;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const UID: u32 = 1000;
const R1: &str = "10.80.0.1";
const PASSWORD: &str = "natlabb-automation";

/// Mallen `automation` med testets namn.
fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "automation")
        .unwrap()
        .build)();
    let names = [
        ("r1", "ncr1"),
        ("r2", "ncr2"),
        ("sw1", "ncsw1"),
        ("auto1", "ncpc"),
    ];
    for (old, new) in names {
        t.nodes.iter_mut().find(|n| n.name == old).unwrap().name = new.into();
    }
    for link in &mut t.links {
        for e in [&mut link.a, &mut link.b] {
            for (old, new) in names {
                if e.iface.name == format!("v-{old}") {
                    e.iface.name = format!("v-{new}");
                }
            }
        }
    }
    t
}

/// Servern, stoppad även när testet panikar.
struct Served {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Served {
    fn start(file: &Path, state: &Path) -> Served {
        let mut child = Command::new(BIN)
            .arg("ssh-server")
            .arg(file)
            .env("SUDO_UID", UID.to_string())
            .env("SUDO_GID", UID.to_string())
            .env("XDG_STATE_HOME", state)
            .env("NATLABB_STATE_DIR", state)
            .env("LANG", "sv_SE.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut served = Served {
            child,
            lines,
            seen: Vec::new(),
        };
        let end = Instant::now() + Duration::from_secs(90);
        while Instant::now() < end {
            if let Ok(line) = served.lines.recv_timeout(Duration::from_millis(200)) {
                let ready = line.starts_with("Ctrl+C");
                served.seen.push(line);
                if ready {
                    return served;
                }
            }
        }
        panic!("servern blev inte klar: {:?}", served.seen);
    }

    /// Porten på 127.0.0.1 för `what` på enheten.
    fn port(&self, what: &str, device: &str) -> u16 {
        let start = format!("{what}: {device} 127.0.0.1:");
        let line = self
            .seen
            .iter()
            .find_map(|l| l.strip_prefix(&start))
            .unwrap_or_else(|| panic!("ingen {what}-port för {device}: {:?}", self.seen));
        line.split([',', ' ']).next().unwrap().parse().unwrap()
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `curl` från datorn i labbet: statuskoden och svaret.
fn curl(user: &str, password: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let auth = format!("{user}:{password}");
    let url = format!("https://{R1}{path}");
    let mut argv = vec![
        "curl",
        "-sk",
        "--max-time",
        "90",
        "-o",
        "-",
        "-w",
        "\n%{http_code}",
        "-u",
        &auth,
        "-X",
        method,
        "-H",
        "Content-Type: application/yang-data+json",
    ];
    if let Some(b) = body {
        argv.extend(["--data-binary", b]);
    }
    argv.push(&url);
    let out = ns("ncpc", &argv);
    let (text, code) = out.stdout.rsplit_once('\n').unwrap_or(("", "0"));
    (code.trim().parse().unwrap_or(0), text.to_string())
}

/// `ncclient` från datorn i labbet.
const NCCLIENT: &str = r#"
import sys
from ncclient import manager
from ncclient.operations import RPCError

def connect(user, password, port=830):
    return manager.connect(host="10.80.0.1", port=port, username=user, password=password,
                           hostkey_verify=False, look_for_keys=False, allow_agent=False, timeout=120)

IF = 'xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"'
IP = 'xmlns="urn:ietf:params:xml:ns:yang:ietf-ip"'
NC = 'xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"'

def config(body):
    return '<nc:config %s><interfaces %s><interface><name>eth1</name>%s</interface></interfaces></nc:config>' % (NC, IF, body)

def address(ip, extra=''):
    return '<ipv4 %s><address%s><ip>%s</ip><prefix-length>24</prefix-length></address></ipv4>' % (IP, extra, ip)

step = sys.argv[1]
if step == "edit":
    with connect("admin", "natlabb-automation") as m:
        caps = list(m.server_capabilities)
        assert "urn:ietf:params:netconf:base:1.1" in caps, caps
        assert ":writable-running" in m.server_capabilities, caps
        with m.locked("running"):
            with connect("admin", "natlabb-automation") as other:
                try:
                    other.edit_config(target="running", config=config("<description>inte</description>"))
                    raise SystemExit("låset höll inte")
                except RPCError as e:
                    assert e.tag == "in-use", e.tag
                other.kill_session  # finns
            m.edit_config(target="running", config=config("<description>Mot r2</description>" + address("10.80.13.1")))
        got = m.get_config(source="running", filter=("subtree", '<interfaces %s><interface><name>eth1</name></interface></interfaces>' % IF)).data_xml
        assert "Mot r2" in got and "10.80.13.1" in got and "eth0" not in got, got
        state = m.get(filter=("subtree", '<interfaces %s/>' % IF)).data_xml
        assert "<oper-status>up</oper-status>" in state and "in-octets" in state, state
        m.validate(source="running")
    print("ok")
elif step == "delete":
    # Subsystemet på port 22 går lika bra.
    with connect("admin", "natlabb-automation", 22) as m:
        m.edit_config(target="running", default_operation="none",
                      config=config(address("10.80.13.1", ' nc:operation="delete"')))
        assert "10.80.13.1" not in m.get_config(source="running").data_xml
    print("ok")
elif step == "reader":
    with connect("titta", "natlabb-titta") as m:
        assert "ncr1" in m.get_config(source="running").data_xml
        try:
            m.edit_config(target="running", config=config("<description>nej</description>"))
            raise SystemExit("nivå 1 fick skriva")
        except RPCError as e:
            assert e.tag == "access-denied", e.tag
    try:
        connect("admin", "fel-losen")
        raise SystemExit("fel lösenord släpptes in")
    except Exception as e:
        assert "Authentication" in type(e).__name__ or "Authentication" in str(e), repr(e)
    print("ok")
"#;

fn netconf(python: &str, script: &Path, step: &str) {
    let script = script.to_str().unwrap();
    let out = ns("ncpc", &["timeout", "300", python, "-I", script, step]);
    assert!(out.ok && out.stdout.contains("ok"), "{step}: {}", out.text());
}

/// En gNMI-klient med `grpcio` och protobuf skrivet för hand, så att bara
/// paketet python3-grpcio behövs.
const GNMI: &str = r#"
import sys, grpc

def varint(v):
    out = b""
    while v >= 128:
        out, v = out + bytes([v & 127 | 128]), v >> 7
    return out + bytes([v])

def data(field, value):
    return varint(field << 3 | 2) + varint(len(value)) + value

def number(field, value):
    return varint(field << 3) + varint(value)

def path(*elements):
    out = b""
    for e in elements:
        name, key, value = (e.split(",") + ["", ""])[:3]
        elem = data(1, name.encode())
        if key:
            elem += data(2, data(1, key.encode()) + data(2, value.encode()))
        out += data(3, elem)
    return out

with open(sys.argv[1], "rb") as f:
    channel = grpc.secure_channel("10.80.0.1:9339", grpc.ssl_channel_credentials(f.read()))
login = [("username", "admin"), ("password", "natlabb-automation")]
same = lambda b: b

def call(method, request, metadata=login):
    return channel.unary_unary("/gnmi.gNMI/" + method, same, same)(request, metadata=metadata, timeout=120)

assert b"ietf-interfaces" in call("Capabilities", b"")
iface = ("ietf-interfaces:interfaces", "interface,name,eth1")
update = data(1, path(*iface, "description")) + data(3, data(11, b'"Satt med gNMI"'))
call("Set", data(4, update))
got = call("Get", data(2, path(*iface)) + number(5, 4))
assert b"Satt med gNMI" in got, got
try:
    call("Set", data(4, update), [("username", "titta"), ("password", "natlabb-titta")])
    raise SystemExit("nivå 1 fick ändra")
except grpc.RpcError as e:
    assert e.code() == grpc.StatusCode.PERMISSION_DENIED, e

sample = data(1, path("ietf-system:system", "hostname")) + number(2, 2) + number(3, 10**9)
request = data(1, data(2, sample) + number(8, 4))
stream = channel.stream_stream("/gnmi.gNMI/Subscribe", same, same)
import threading
done = threading.Event()
def requests():
    yield request
    done.wait(100)
answers = stream(requests(), metadata=login, timeout=120)
seen = 0
for answer in answers:
    seen += b"ncr1" in answer
    if seen == 3:
        break
assert seen == 3, seen
done.set()
answers.cancel()
print("klart")
"#;

/// En Python med både `ncclient` och `grpc` (paketen hör till systemets).
fn python() -> Option<&'static str> {
    ["python3", "/usr/bin/python3", "/usr/bin/python3.12"]
        .into_iter()
        .find(|p| {
            Command::new(p)
                .args(["-I", "-c", "import ncclient, grpc"])
                .output()
                .is_ok_and(|o| o.status.success())
        })
}

#[test]
fn netconf_och_restconf() {
    if !real("netconf_och_restconf") {
        return;
    }
    for (program, argv) in [("curl", "command -v curl"), ("openssl", "command -v openssl")] {
        if !run(&["sh", "-c", argv]).ok {
            eprintln!("SKIPPAR netconf: {program} är inte installerat");
            return;
        }
    }
    let Some(python) = python() else {
        eprintln!("SKIPPAR netconf: python3-ncclient och python3-grpcio är inte installerade");
        return;
    };
    rstpd::set_exe(Path::new(BIN));
    let dir = StateDir::new("netconf");
    let t = lab();
    let file = dir.0.join("automation.json");
    t.save(&file).unwrap();
    let script: PathBuf = dir.0.join("nc.py");
    std::fs::write(&script, NCCLIENT).unwrap();
    for p in [&dir.0, &file] {
        std::os::unix::fs::chown(p, Some(UID), Some(UID)).unwrap();
    }

    let mut lab = Lab::new();
    lab.opts.tap_owner_uid = Some(UID);
    lab.apply(&t);
    let server = Served::start(&file, &dir.0);

    // NETCONF: läsa, låsa, ändra, och det som ändrats finns i det byggda nätet.
    netconf(python, &script, "edit");
    let addresses = || ns("ncr1", &["ip", "-4", "addr", "show", "eth1"]).stdout;
    assert!(addresses().contains("10.80.13.1/24"), "{}", addresses());
    netconf(python, &script, "delete");
    assert!(!addresses().contains("10.80.13.1"), "{}", addresses());
    assert!(addresses().contains("10.80.12.1/24"), "{}", addresses());
    netconf(python, &script, "reader");

    // RESTCONF: upptäckten, läsning, skrivning och nekad skrivning.
    let (code, body) = curl("admin", PASSWORD, "GET", "/.well-known/host-meta", None);
    assert!(code == 200 && body.contains("href='/restconf'"), "{code} {body}");
    let at = "/restconf/data/ietf-interfaces:interfaces/interface=eth1";
    let (code, body) = curl("admin", PASSWORD, "GET", at, None);
    assert!(
        code == 200 && body.contains("\"oper-status\":\"up\""),
        "{code} {body}"
    );
    let route = r#"{"natlabb-routing:route":[{"prefix":"192.168.77.0/24","next-hop":"10.80.12.2"}]}"#;
    let routes = "/restconf/data/natlabb-routing:static-routes";
    let (code, body) = curl("titta", "natlabb-titta", "POST", routes, Some(route));
    assert!(code == 403 && body.contains("access-denied"), "{code} {body}");
    assert_eq!(curl("admin", "fel-losen", "GET", at, None).0, 401);
    let (code, body) = curl("admin", PASSWORD, "POST", routes, Some(route));
    assert_eq!(code, 201, "{body}");
    let table = || ns("ncr1", &["ip", "route"]).stdout;
    assert!(table().contains("192.168.77.0/24 via 10.80.12.2"), "{}", table());
    let one = format!("{routes}/route=192.168.77.0%2F24,10.80.12.2");
    assert_eq!(curl("admin", PASSWORD, "DELETE", &one, None).0, 204);
    assert!(!table().contains("192.168.77.0"), "{}", table());
    let down = r#"{"ietf-interfaces:interface":[{"name":"eth1","enabled":false}]}"#;
    assert_eq!(curl("admin", PASSWORD, "PATCH", at, Some(down)).0, 204);
    let link = || ns("ncr1", &["ip", "-br", "link", "show", "eth1"]).stdout;
    assert!(link().contains("DOWN"), "{}", link());

    // gNMI från datorn i labbet, med routerns certifikat prövat.
    let certificate = |name: &str| -> PathBuf {
        let node = t.nodes.iter().find(|n| n.name == name).unwrap().id;
        let certs = dir.0.join("natlabb/ssh/tls");
        std::fs::read_dir(&certs)
            .unwrap()
            .map(|d| d.unwrap().path().join(format!("{node}.pem")))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("inget certifikat i {}", certs.display()))
    };
    let gnmi = dir.0.join("gnmi.py");
    std::fs::write(&gnmi, GNMI).unwrap();
    let cert = certificate("ncr1");
    let out = ns(
        "ncpc",
        &[
            "timeout",
            "300",
            python,
            "-I",
            gnmi.to_str().unwrap(),
            cert.to_str().unwrap(),
        ],
    );
    assert!(out.ok && out.stdout.contains("klart"), "{}", out.text());

    // Switchen, från den egna datorn, med certifikatet kontrollerat.
    let port = server.port("RESTCONF", "ncsw1");
    let cert = certificate("ncsw1");
    let vlans = r#"{"natlabb-vlans:vlans":{"vlan":[{"id":40,"name":"Lager"}]}}"#;
    let url = format!("https://127.0.0.1:{port}/restconf/data/natlabb-vlans:vlans");
    let out = run(&[
        "curl",
        "-sf",
        "--max-time",
        "90",
        "--cacert",
        cert.to_str().unwrap(),
        "-u",
        "admin:natlabb-automation",
        "-X",
        "PUT",
        "--data-binary",
        vlans,
        &url,
    ]);
    assert!(out.ok, "{}", out.text());
    let out = run(&[
        "curl",
        "-sf",
        "--max-time",
        "90",
        "--cacert",
        cert.to_str().unwrap(),
        "-u",
        "admin:natlabb-automation",
        &url,
    ]);
    assert!(out.stdout.contains("Lager"), "{}", out.text());

    // Kommandologgen har skrivningarna, utan lösenord.
    drop(server);
    let logs: String = std::fs::read_dir(dir.0.join("natlabb/ssh/kommandon"))
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    for needle in [
        "restconf",
        "netconf",
        "gnmi",
        "ip route 192.168.77.0",
        "Denied",
        "description Mot r2",
    ] {
        assert!(logs.contains(needle), "{needle}: {logs}");
    }
    assert!(!logs.contains(PASSWORD), "{logs}");

    lab.teardown();
    for name in ["ncr1", "ncr2", "ncpc"] {
        assert!(!netns_exists(name), "{name}");
    }
}
