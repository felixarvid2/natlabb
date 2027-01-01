//! Export till Terraform eller OpenTofu: en `main.tf` som styr enheterna med
//! RESTCONF genom providern `magodo/restful`. Providern är allmän (inte
//! bunden till en tillverkares datamodell), prövar servern mot ett eget
//! CA-certifikat och jämför bara de fält som står i filen.
//!
//! Inga lösenord skrivs: lösenordet är en `sensitive` variabel.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};

use super::data;
use super::restconf::percent_encode;
use crate::i18n::{tr, trf};
use crate::model::{NodeId, Topology};

const PROVIDER_VERSION: &str = "0.26.0";

#[derive(Debug)]
pub struct Device {
    /// Namnet i Terraform.
    pub ident: String,
    pub node: NodeId,
    pub name: String,
    pub addresses: Vec<std::net::Ipv4Addr>,
}

#[derive(Debug)]
pub struct Export {
    pub main: String,
    pub devices: Vec<Device>,
    pub skipped: Vec<String>,
}

fn identifier(name: &str, taken: &mut BTreeSet<String>) -> String {
    let mut out: String = name
        .chars()
        .take(48)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if !out.starts_with(|c: char| c.is_ascii_alphabetic()) {
        out.insert_str(0, "d_");
    }
    let base = out.clone();
    let mut n = 2;
    while !taken.insert(out.clone()) {
        out = format!("{base}_{n}");
        n += 1;
    }
    out
}

/// En sträng i HCL. Ritningens texter får inte bli uttryck.
fn string(s: &str) -> String {
    let mut out = String::from("\"");
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // `${` och `%{` skrivs dubbelt för att stå som text.
            '$' | '%' if chars.peek() == Some(&'{') => {
                out.push(c);
                out.push(c);
            }
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Ett JSON-värde som HCL-uttryck.
fn hcl(v: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent + 1);
    let end = "  ".repeat(indent);
    match v {
        Value::Object(o) if o.is_empty() => "{}".into(),
        Value::Object(o) => {
            let lines: String = o
                .iter()
                .map(|(k, v)| format!("{pad}{} = {}\n", string(k), hcl(v, indent + 1)))
                .collect();
            format!("{{\n{lines}{end}}}")
        }
        Value::Array(a) if a.is_empty() => "[]".into(),
        Value::Array(a) => {
            let lines: String = a
                .iter()
                .map(|v| format!("{pad}{},\n", hcl(v, indent + 1)))
                .collect();
            format!("[\n{lines}{end}]")
        }
        Value::String(s) => string(s),
        other => other.to_string(),
    }
}

/// En resurs. `keep` skickas när resursen tas bort i Terraform: enhetens
/// adresser ska inte försvinna av en `destroy`.
fn resource(out: &mut String, ident: &str, name: &str, path: &str, body: &Value, keep: &Value) {
    out.push_str(&format!(
        "\nresource \"restful_resource\" \"{ident}_{name}\" {{\n\
         \x20 provider      = restful.{ident}\n\
         \x20 path          = {}\n\
         \x20 read_path     = \"$(path)\"\n\
         \x20 read_query    = {{ content = [\"config\"] }}\n\
         \x20 create_method = \"PUT\"\n\
         \x20 update_method = \"PUT\"\n\
         \x20 delete_method = \"PATCH\"\n\
         \x20 delete_body   = {}\n\
         \x20 body          = {}\n}}\n",
        string(path),
        hcl(keep, 1),
        hcl(body, 1),
    ));
}

/// `main.tf` för enheterna med RESTCONF.
pub fn export(t: &Topology) -> Export {
    let served = crate::ssh::server::devices(t, |_| true);
    let mut skipped = Vec::new();
    for n in t.nodes.iter().filter(|n| n.ssh.restconf) {
        if !served.iter().any(|d| d.node == n.id) {
            skipped.push(trf(format!(
                "{}: RESTCONF kräver en användare, och att enheten finns på den här datorn.",
                n.name
            )));
        }
    }
    let mut taken = BTreeSet::new();
    let mut devices = Vec::new();
    let mut providers = String::new();
    let mut variables = String::new();
    let mut resources = String::new();
    let mut username = String::new();
    // Samma ordning som servern delar ut portarna i.
    let api = served.iter().filter(|d| d.restconf || d.gnmi);
    for (index, d) in api.enumerate().filter(|(_, d)| d.restconf) {
        let ident = identifier(&d.name, &mut taken);
        if username.is_empty()
            && let Some(u) = d.users.iter().find(|u| u.privilege >= 15)
        {
            username = u.name.clone();
        }
        let port = usize::from(crate::ssh::FIRST_REST_PORT) + index;
        variables.push_str(&format!(
            "\n# {}\n\
             variable \"port_{ident}\" {{\n  type    = number\n  default = {port}\n}}\n",
            trf(format!(
                "Porten på den här datorn för {ident} (visas i inspektorn)."
            ))
        ));
        providers.push_str(&format!(
            "\nprovider \"restful\" {{\n\
             \x20 alias    = \"{ident}\"\n\
             \x20 base_url = \"https://127.0.0.1:${{var.port_{ident}}}\"\n\
             \x20 security = {{\n    http = {{\n      basic = {{\n\
             \x20       username = var.username\n        password = var.password\n      }}\n    }}\n  }}\n\
             \x20 client = {{\n    # {}\n    certificates         = []\n    root_ca_certificates = [file(\"${{path.module}}/certs/{ident}.pem\")]\n  }}\n}}\n",
            tr("Providern 0.26.0 kräver att certificates står när en CA anges.")
        ));
        let Some(config) = data::config(t, d.node) else {
            continue;
        };
        let system = json!({"ietf-system:system": config["ietf-system:system"]});
        resource(
            &mut resources,
            &ident,
            "system",
            "/restconf/data/ietf-system:system",
            &system,
            &system,
        );
        let mut names = BTreeSet::new();
        let list = config["ietf-interfaces:interfaces"]["interface"].as_array();
        for entry in list.into_iter().flatten() {
            let iface = entry["name"].as_str().unwrap_or_default();
            let body = json!({"ietf-interfaces:interface": [entry]});
            let keep = json!({"ietf-interfaces:interface": [{"name": iface}]});
            resource(
                &mut resources,
                &ident,
                &format!("if_{}", identifier(iface, &mut names)),
                &format!(
                    "/restconf/data/ietf-interfaces:interfaces/interface={}",
                    percent_encode(iface)
                ),
                &body,
                // PATCH med bara nyckeln ändrar ingenting.
                &keep,
            );
        }
        for (key, name) in [
            ("natlabb-vlans:vlans", "vlans"),
            ("natlabb-routing:static-routes", "routes"),
        ] {
            if let Some(v) = config.get(key) {
                let mut body = serde_json::Map::new();
                // En tom lista utelämnas i svaren (RFC 7951), så även här.
                let mut v = v.clone();
                if let Some(o) = v.as_object_mut() {
                    o.retain(|_, list| list.as_array().is_none_or(|a| !a.is_empty()));
                }
                body.insert(key.into(), v);
                let mut keep = serde_json::Map::new();
                keep.insert(key.into(), json!({}));
                resource(
                    &mut resources,
                    &ident,
                    name,
                    &format!("/restconf/data/{key}"),
                    &Value::Object(body),
                    &Value::Object(keep),
                );
            }
        }
        devices.push(Device {
            ident,
            node: d.node,
            name: d.name.clone(),
            addresses: d.addresses.clone(),
        });
    }
    let header = format!(
        "# {}\n# {}\n#\n#   export TF_VAR_password=...\n#   terraform init && terraform apply     (samma med tofu)\n#\n# {}\n",
        tr("Skriven av Nätlabb. Styr labbets enheter med RESTCONF (provider magodo/restful)."),
        tr("Nätet ska vara byggt och RESTCONF-servern igång (fönstret eller natlabb ssh-server)."),
        tr("destroy tar bara bort resurserna ur Terraform; enheterna behåller sina inställningar."),
    );
    let main = format!(
        "{header}\nterraform {{\n  required_providers {{\n    restful = {{\n\
         \x20     source  = \"magodo/restful\"\n      version = \"{PROVIDER_VERSION}\"\n    }}\n  }}\n}}\n\
         \nvariable \"username\" {{\n  type    = string\n  default = {}\n}}\n\
         \nvariable \"password\" {{\n  type      = string\n  sensitive = true\n}}\n{variables}{providers}{resources}",
        string(&username)
    );
    Export {
        main,
        devices,
        skipped,
    }
}

/// Skriver `main.tf` och enheternas certifikat (offentliga) i `dir`. `state`
/// och `lab` är desamma som servern använder, så att certifikaten stämmer.
pub fn write(e: &Export, dir: &Path, state: &Path, lab: &str) -> Result<(), String> {
    if e.devices.is_empty() {
        return Err(tr("Ingen enhet har restconf på med en användare.").into());
    }
    let certs = dir.join("certs");
    let io = |p: &Path, err: std::io::Error| format!("{}: {err}", p.display());
    std::fs::create_dir_all(&certs).map_err(|err| io(&certs, err))?;
    for d in &e.devices {
        let (cert, _) = super::tls::certificate(state, lab, d.node, &d.name, &d.addresses)?;
        let to = certs.join(format!("{}.pem", d.ident));
        std::fs::copy(&cert, &to).map_err(|err| io(&to, err))?;
    }
    let main = dir.join("main.tf");
    std::fs::write(&main, &e.main).map_err(|err| io(&main, err))
}
