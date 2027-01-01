//! RESTCONF (RFC 8040) i JSON (`application/yang-data+json`): discovery,
//! `GET`, `PUT`, `PATCH`, `POST` och `DELETE` på `/restconf/data`.

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::schema::{self, Kind, Schema};
use super::service::Client;
use super::tree::{self, Op, OpKind, Path, Step};
use super::{Error, Tag};
use crate::model::NodeId;
use crate::ssh::server::{ApiRefusal, Broker};

const MEDIA: &str = "application/yang-data+json";
const YANG_LIBRARY: &str = "2019-01-04";

#[derive(Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    /// Sökväg och fråga, som de stod på begäranraden.
    pub target: String,
    pub authorization: Option<String>,
    pub host: String,
    pub close: bool,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn empty(status: u16) -> Response {
        Response {
            status,
            content_type: "",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn json(status: u16, v: &Value) -> Response {
        Response {
            status,
            content_type: MEDIA,
            headers: Vec::new(),
            body: v.to_string().into_bytes(),
        }
    }

    pub fn bytes(&self, close: bool) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            411 => "Length Required",
            412 => "Precondition Failed",
            413 => "Content Too Large",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let mut head = format!("HTTP/1.1 {} {reason}\r\nCache-Control: no-cache\r\n", self.status);
        if !self.content_type.is_empty() {
            head.push_str(&format!("Content-Type: {}\r\n", self.content_type));
        }
        if self.status != 204 {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if close {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn status_of(tag: Tag) -> u16 {
    match tag {
        Tag::AccessDenied => 403,
        Tag::InUse | Tag::LockDenied | Tag::DataExists => 409,
        Tag::DataMissing => 404,
        Tag::NotSupported => 405,
        Tag::TooBig => 413,
        Tag::OperationFailed => 412,
        _ => 400,
    }
}

pub fn error_response(status: u16, e: &Error) -> Response {
    let tag = match e.tag {
        // RFC 8040 7: en saknad resurs är invalid-value.
        Tag::DataMissing if status == 404 => "invalid-value",
        t => t.name(),
    };
    Response::json(
        status,
        &json!({"ietf-restconf:errors": {"error": [{
            "error-type": if matches!(e.tag, Tag::MalformedMessage) { "protocol" } else { "application" },
            "error-tag": tag,
            "error-message": e.text(),
        }]}}),
    )
}

fn fail(e: &Error) -> Response {
    error_response(status_of(e.tag), e)
}

/// Base64 enligt RFC 4648, för `Authorization: Basic`.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.len() > 1024 || s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn credentials(header: &str) -> Option<(String, String)> {
    let (scheme, value) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let text = String::from_utf8(base64_decode(value.trim())?).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Sökvägen efter `/restconf/data/`. Det första steget har modulnamnet.
pub fn data_path(s: &str) -> Result<Path, Error> {
    let bad = |what: &str| Error::new(Tag::InvalidValue, format!("Ogiltig sökväg: {what}."));
    let mut out: Path = Vec::new();
    let mut at: &'static Schema = &schema::ROOT;
    let segments: Vec<&str> = s.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() > 16 {
        return Err(bad("för lång"));
    }
    for (i, segment) in segments.iter().enumerate() {
        let (name, keys) = match segment.split_once('=') {
            Some((n, k)) => (n, Some(k)),
            None => (*segment, None),
        };
        let name = percent_decode(name).ok_or_else(|| bad("felkodad"))?;
        if i == 0 && !name.contains(':') {
            return Err(bad("första steget behöver modulnamnet"));
        }
        at = at
            .child(&name)
            .ok_or_else(|| Error::new(Tag::DataMissing, format!("{} finns inte.", tree::short(&name))))?;
        let keys = match (at.kind, keys) {
            (Kind::List(names), Some(k)) => {
                let values = k
                    .split(',')
                    .map(percent_decode)
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| bad("felkodad"))?;
                if values.len() != names.len() {
                    return Err(bad("fel antal nycklar"));
                }
                values
            }
            (Kind::List(_), None) if i + 1 == segments.len() => Vec::new(),
            (Kind::List(_), None) => return Err(bad("en lista utan nyckel")),
            (_, Some(_)) => return Err(bad("bara listor har nycklar")),
            (_, None) => Vec::new(),
        };
        out.push(Step { schema: at, keys });
    }
    Ok(out)
}

/// Innehållet som en nods värde: `{"modul:namn": värde}`.
fn body_value(step: &Step, body: &Value) -> Result<Value, Error> {
    let schema = step.schema;
    let full = format!("{}:{}", schema.module, schema.name);
    let object = body.as_object().filter(|o| o.len() == 1);
    let (name, value) = object.and_then(|o| o.iter().next()).ok_or_else(|| {
        Error::new(
            Tag::InvalidValue,
            format!("Innehållet ska vara {{\"{full}\": ...}}."),
        )
    })?;
    if *name != full && name != schema.name {
        return Err(Error::new(
            Tag::InvalidValue,
            format!("Innehållet ska vara {full}."),
        ));
    }
    if let Kind::List(_) = schema.kind {
        // En post får stå ensam eller som enda element i en array.
        let entry = match value.as_array() {
            Some(a) if !step.keys.is_empty() && a.len() == 1 => &a[0],
            Some(_) if !step.keys.is_empty() => {
                return Err(Error::new(Tag::InvalidValue, "En post i taget."));
            }
            Some(_) => return tree::normalize(schema, value),
            None => value,
        };
        let mut left = tree::NODES_MAX;
        if !schema.config {
            return Err(Error::new(
                Tag::NotSupported,
                "Tillståndsdata går inte att ändra.",
            ));
        }
        return tree::normalize_entry(schema, entry, &mut left);
    }
    tree::normalize(schema, value)
}

fn parse_body(body: &[u8]) -> Result<Value, Error> {
    // serde_json har en egen gräns för djupet.
    serde_json::from_slice(body).map_err(|_| Error::new(Tag::MalformedMessage, "Ogiltig JSON."))
}

/// Hela datalagret: `{"ietf-restconf:data": {...}}`.
fn datastore_value(body: &[u8]) -> Result<Value, Error> {
    let v = parse_body(body)?;
    let inner = v
        .get("ietf-restconf:data")
        .ok_or_else(|| Error::new(Tag::InvalidValue, "Innehållet ska vara ietf-restconf:data."))?;
    let mut left = tree::NODES_MAX;
    tree::normalize_entry(&schema::ROOT, inner, &mut left)
}

fn get(client: &Client<'_>, path: &Path, query: &str) -> Result<Response, Error> {
    let mut content = "all";
    for part in query.split('&').filter(|p| !p.is_empty()) {
        match part.split_once('=') {
            Some(("content", v @ ("all" | "config" | "nonconfig"))) => content = v,
            _ => {
                return Err(Error::new(
                    Tag::InvalidValue,
                    "Bara frågan content=config|nonconfig|all stöds.",
                ));
            }
        }
    }
    let mut data = client.read(content != "config")?;
    if content != "all" {
        data = tree::filter_content(&schema::ROOT, &data, content == "config").unwrap_or_else(|| json!({}));
    }
    let Some(last) = path.last() else {
        return Ok(Response::json(200, &json!({"ietf-restconf:data": data})));
    };
    let Some(found) = tree::find(&data, path) else {
        return Ok(error_response(
            404,
            &Error::new(Tag::DataMissing, "Resursen finns inte."),
        ));
    };
    let found = match last.schema.kind {
        Kind::List(_) if !last.keys.is_empty() => Value::Array(vec![found.clone()]),
        _ => found.clone(),
    };
    let mut out = Map::new();
    out.insert(format!("{}:{}", last.schema.module, last.schema.name), found);
    Ok(Response::json(200, &Value::Object(out)))
}

/// Värdet finns redan i ritningen?
fn exists(client: &Client<'_>, path: &Path) -> Result<bool, Error> {
    Ok(tree::find(&client.read(false)?, path).is_some())
}

fn write(client: &Client<'_>, method: &str, path: Path, request: &Request) -> Result<Response, Error> {
    let op = |kind, path, value| Op { kind, path, value };
    match method {
        "DELETE" => {
            if path.is_empty() {
                return Err(Error::new(
                    Tag::NotSupported,
                    "Hela datalagret går inte att ta bort.",
                ));
            }
            client.write(&[op(OpKind::Delete, path, Value::Null)])?;
            Ok(Response::empty(204))
        }
        "PUT" | "PATCH" => {
            let merge = method == "PATCH";
            let value = match path.last() {
                None => datastore_value(&request.body)?,
                Some(last) => body_value(last, &parse_body(&request.body)?)?,
            };
            let existed = exists(client, &path)?;
            if merge && !existed {
                return Ok(error_response(
                    404,
                    &Error::new(Tag::DataMissing, "Resursen finns inte."),
                ));
            }
            let kind = if merge { OpKind::Merge } else { OpKind::Replace };
            client.write(&[op(kind, path, value)])?;
            Ok(Response::empty(if existed { 204 } else { 201 }))
        }
        "POST" => {
            let body = parse_body(&request.body)?;
            let (name, value) = body
                .as_object()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.iter().next())
                .ok_or_else(|| Error::new(Tag::InvalidValue, "POST ska skapa en nod."))?;
            let parent = path.last().map_or(&schema::ROOT, |s| s.schema);
            if path
                .last()
                .is_some_and(|s| matches!(s.schema.kind, Kind::List(_)) && s.keys.is_empty())
            {
                return Err(Error::new(Tag::InvalidValue, "Ange posten med nyckel."));
            }
            let child = parent.child(name).ok_or_else(|| {
                Error::new(Tag::UnknownElement, format!("Okänd nod: {}.", tree::short(name)))
            })?;
            let keys = match child.kind {
                Kind::List(names) => {
                    let entry = value.as_array().and_then(|a| a.first()).unwrap_or(value);
                    names
                        .iter()
                        .map(|k| match entry.get(*k) {
                            Some(Value::String(s)) => s.clone(),
                            Some(other) => other.to_string(),
                            None => String::new(),
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
            let step = Step { schema: child, keys };
            let value = body_value(&step, &body)?;
            let location: Vec<String> = step.keys.clone();
            let mut full = path;
            full.push(step);
            client.write(&[op(OpKind::Create, full, value)])?;
            let mut response = Response::empty(201);
            let base = request
                .target
                .split('?')
                .next()
                .unwrap_or_default()
                .trim_end_matches('/');
            let mut at = format!("{base}/{}:{}", child.module, child.name);
            if !location.is_empty() {
                let keys: Vec<String> = location.iter().map(|k| percent_encode(k)).collect();
                at.push('=');
                at.push_str(&keys.join(","));
            }
            response.headers.push(("Location", at));
            Ok(response)
        }
        _ => Err(Error::new(Tag::NotSupported, "Metoden stöds inte.")),
    }
}

pub fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// En begäran från början till slut.
pub fn handle(broker: &Arc<Broker>, node: NodeId, from: IpAddr, request: &Request) -> Response {
    let (path, query) = request
        .target
        .split_once('?')
        .unwrap_or((request.target.as_str(), ""));
    let method = request.method.as_str();
    // Upptäckten kräver ingen inloggning.
    if path == "/.well-known/host-meta" && method == "GET" {
        return Response {
            status: 200,
            content_type: "application/xrd+xml",
            headers: Vec::new(),
            body: b"<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'>\n  <Link rel='restconf' href='/restconf'/>\n</XRD>\n"
                .to_vec(),
        };
    }
    let unauthorized = || {
        let mut r = error_response(401, &Error::new(Tag::AccessDenied, "Logga in."));
        r.headers
            .push(("WWW-Authenticate", "Basic realm=\"restconf\"".into()));
        r
    };
    let Some((user, password)) = request.authorization.as_deref().and_then(credentials) else {
        return unauthorized();
    };
    let session = match broker.api_login(node, from, &user, &password) {
        Ok(s) => s,
        Err(ApiRefusal::Denied) => return unauthorized(),
        Err(ApiRefusal::Busy) => return Response::empty(503),
    };
    let mut by = session.by.clone();
    by.line = format!("restconf {method}");
    let client = Client {
        host: broker.as_ref(),
        by,
        privilege: session.privilege,
        protocol: "restconf",
    };
    route(&client, method, path, query, request)
}

/// Det som händer efter inloggningen.
pub fn route(client: &Client<'_>, method: &str, path: &str, query: &str, request: &Request) -> Response {
    let reading = matches!(method, "GET" | "HEAD");
    if method == "OPTIONS" {
        let mut r = Response::empty(200);
        r.headers
            .push(("Allow", "GET, HEAD, OPTIONS, PUT, PATCH, POST, DELETE".into()));
        r.headers.push(("Accept-Patch", MEDIA.into()));
        return r;
    }
    let fixed = match path.trim_end_matches('/') {
        "/restconf" => Some(json!({"ietf-restconf:restconf": {
            "data": {}, "operations": {}, "yang-library-version": YANG_LIBRARY}})),
        "/restconf/yang-library-version" => Some(json!({"ietf-restconf:yang-library-version": YANG_LIBRARY})),
        "/restconf/operations" => Some(json!({"ietf-restconf:operations": {}})),
        _ => None,
    };
    let mut response = if let Some(v) = fixed {
        if reading {
            Response::json(200, &v)
        } else {
            fail(&Error::new(Tag::NotSupported, "Metoden stöds inte."))
        }
    } else {
        let data = path
            .strip_prefix("/restconf/data")
            .filter(|r| r.is_empty() || r.starts_with('/'));
        let Some(rest) = data else {
            return error_response(404, &Error::new(Tag::DataMissing, "Resursen finns inte."));
        };
        let result = data_path(rest).and_then(|p| {
            if reading {
                get(client, &p, query)
            } else {
                write(client, method, p, request)
            }
        });
        match result {
            Ok(r) => r,
            // En okänd sökväg är 404, även om felet annars ger något annat.
            Err(e) => fail(&e),
        }
    };
    if method == "HEAD" {
        response.body.clear();
    }
    response
}
