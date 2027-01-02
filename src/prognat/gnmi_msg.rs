//! gNMI-meddelandena (`gnmi.proto` 0.10) till och från det gemensamma trädet.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::proto::{FIELDS_MAX, Writer, bytes, fields, number, text};
use super::schema::{self, Kind, Schema};
use super::tree::{self, Op, OpKind, Path, Step};
use super::{Error, Tag};

pub const VERSION: &str = "0.10.0";
const JSON: u64 = 0;
const JSON_IETF: u64 = 4;

/// Så många sökvägar i en begäran.
pub const PATHS_MAX: usize = 64;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Element {
    pub name: String,
    pub keys: BTreeMap<String, String>,
}

fn too_many() -> Error {
    Error::new(Tag::TooBig, "För många sökvägar.")
}

/// `gnmi.Path`.
pub fn path(b: &[u8], left: &mut usize) -> Result<Vec<Element>, Error> {
    let mut out: Vec<Element> = Vec::new();
    // pygnmi och gnmic gör `modul:namn` först i sökvägen till origin.
    let mut module = None;
    for (n, v) in fields(b, left)? {
        match n {
            2 => {
                let origin = text(&v)?;
                module = schema::MODULES.iter().find(|m| m.0 == origin).map(|m| m.0);
                if module.is_none() && !matches!(origin, "" | "rfc7951" | "ietf" | "openconfig") {
                    return Err(Error::new(Tag::NotSupported, "Okänt origin."));
                }
            }
            3 => {
                let mut e = Element::default();
                for (n, v) in fields(bytes(&v)?, left)? {
                    match n {
                        1 => e.name = text(&v)?.to_string(),
                        2 => {
                            let (mut key, mut value) = (String::new(), String::new());
                            for (n, v) in fields(bytes(&v)?, left)? {
                                match n {
                                    1 => key = text(&v)?.to_string(),
                                    2 => value = text(&v)?.to_string(),
                                    _ => {}
                                }
                            }
                            e.keys.insert(key, value);
                        }
                        _ => {}
                    }
                }
                if out.len() >= 16 {
                    return Err(Error::new(Tag::InvalidValue, "Sökvägen är för lång."));
                }
                out.push(e);
            }
            // Det gamla `element`.
            1 => return Err(Error::new(Tag::NotSupported, "Använd elem i sökvägen.")),
            _ => {}
        }
    }
    if let (Some(module), Some(first)) = (module, out.first_mut())
        && !first.name.contains(':')
    {
        first.name = format!("{module}:{}", first.name);
    }
    Ok(out)
}

pub fn write_path(elements: &[Element]) -> Vec<u8> {
    let mut out = Writer::default();
    for e in elements {
        let mut elem = Writer::default();
        elem.bytes(1, e.name.as_bytes());
        for (k, v) in &e.keys {
            let mut entry = Writer::default();
            entry.bytes(1, k.as_bytes()).bytes(2, v.as_bytes());
            elem.bytes(2, &entry.0);
        }
        out.bytes(3, &elem.0);
    }
    out.0
}

/// Sökvägen i trädet. En lista utan nycklar (eller `*`) är hela listan.
pub fn resolve(elements: &[Element]) -> Result<Path, Error> {
    let mut out: Path = Vec::new();
    let mut at: &'static Schema = &schema::ROOT;
    for (i, e) in elements.iter().enumerate() {
        at = at
            .child(&e.name)
            .ok_or_else(|| Error::new(Tag::DataMissing, format!("{} finns inte.", tree::short(&e.name))))?;
        if e.keys.keys().any(|k| !at.keys().contains(&k.as_str())) {
            return Err(Error::new(Tag::InvalidValue, "Okänd nyckel i sökvägen."));
        }
        let mut keys = Vec::new();
        if !at.keys().is_empty() && e.keys.values().any(|v| v != "*") {
            for name in at.keys() {
                match e.keys.get(*name) {
                    Some(v) => keys.push(v.clone()),
                    // En rutt utan next-hop har bara ett gränssnitt.
                    None if *name == "next-hop" => keys.push(String::new()),
                    None => return Err(Error::new(Tag::InvalidValue, "En nyckel saknas i sökvägen.")),
                }
            }
        }
        if matches!(at.kind, Kind::List(_)) && keys.is_empty() && i + 1 < elements.len() {
            return Err(Error::new(
                Tag::InvalidValue,
                "En lista utan nyckel mitt i sökvägen.",
            ));
        }
        out.push(Step { schema: at, keys });
    }
    Ok(out)
}

/// Värdet i en `TypedValue` som JSON.
fn typed_value(b: &[u8], left: &mut usize) -> Result<Value, Error> {
    let bad = || Error::new(Tag::InvalidValue, "Värdet går inte att tolka.");
    let mut out = None;
    for (n, v) in fields(b, left)? {
        out = Some(match n {
            1 | 12 => json!(text(&v)?),
            2 => json!(number(&v)? as i64),
            3 => json!(number(&v)?),
            4 => json!(number(&v)? != 0),
            8 => {
                let mut list = Vec::new();
                for (n, v) in fields(bytes(&v)?, left)? {
                    if n == 1 {
                        let inner = fields(bytes(&v)?, left)?;
                        list.push(match inner.as_slice() {
                            [(1, v)] => json!(text(v)?),
                            [(2 | 3, v)] => json!(number(v)?),
                            [(4, v)] => json!(number(v)? != 0),
                            _ => return Err(bad()),
                        });
                    }
                }
                Value::Array(list)
            }
            // serde_json har en egen gräns för djupet.
            10 | 11 => json_value(bytes(&v)?).ok_or_else(bad)?,
            _ => return Err(Error::new(Tag::NotSupported, "Värdetypen stöds inte.")),
        });
    }
    out.ok_or_else(bad)
}

/// JSON-värdet. pygnmi skickar en ensam sträng utan citattecken, så text
/// som inte börjar som JSON tas som den är (typen prövas sedan).
fn json_value(b: &[u8]) -> Option<Value> {
    if let Ok(v) = serde_json::from_slice(b) {
        return Some(v);
    }
    let s = std::str::from_utf8(b).ok()?;
    (!s.starts_with(['{', '[', '"'])).then(|| json!(s))
}

struct Update {
    path: Vec<Element>,
    value: Value,
}

fn update(b: &[u8], prefix: &[Element], left: &mut usize) -> Result<Update, Error> {
    let mut full = prefix.to_vec();
    let mut value = None;
    for (n, v) in fields(b, left)? {
        match n {
            1 => full.extend(path(bytes(&v)?, left)?),
            3 => value = Some(typed_value(bytes(&v)?, left)?),
            _ => {}
        }
    }
    Ok(Update {
        path: full,
        value: value.ok_or_else(|| Error::new(Tag::MissingElement, "Update utan värde."))?,
    })
}

fn op(kind: OpKind, elements: &[Element], value: Value) -> Result<Op, Error> {
    let path = resolve(elements)?;
    let value = match path.last() {
        None => {
            let mut left = tree::NODES_MAX;
            tree::normalize_entry(&schema::ROOT, &value, &mut left)?
        }
        Some(last) if !last.keys.is_empty() => {
            if !last.schema.config {
                return Err(Error::new(
                    Tag::NotSupported,
                    "Tillståndsdata går inte att ändra.",
                ));
            }
            let mut left = tree::NODES_MAX;
            tree::normalize_entry(last.schema, &value, &mut left)?
        }
        Some(last) => tree::normalize(last.schema, &value)?,
    };
    Ok(Op { kind, path, value })
}

/// `SetRequest`: ändringarna i den ordning gNMI kräver (delete, replace,
/// update), och sökvägarna till svaret (sökväg, operation).
#[allow(clippy::type_complexity)]
pub fn set_request(b: &[u8]) -> Result<(Vec<Op>, Vec<(Vec<Element>, u64)>), Error> {
    let mut left = FIELDS_MAX;
    let all = fields(b, &mut left)?;
    let mut prefix = Vec::new();
    for (n, v) in &all {
        if *n == 1 {
            prefix = path(bytes(v)?, &mut left)?;
        }
    }
    let (mut ops, mut results) = (Vec::new(), Vec::new());
    for kind in [2u64, 3, 4] {
        for (n, v) in all.iter().filter(|(n, _)| *n == kind) {
            if results.len() >= PATHS_MAX {
                return Err(too_many());
            }
            if *n == 2 {
                let mut full = prefix.clone();
                full.extend(path(bytes(v)?, &mut left)?);
                let path = resolve(&full)?;
                if path.is_empty() {
                    return Err(Error::new(
                        Tag::NotSupported,
                        "Hela datalagret går inte att ta bort.",
                    ));
                }
                results.push((full, 1));
                ops.push(Op {
                    kind: OpKind::Remove,
                    path,
                    value: Value::Null,
                });
            } else {
                let u = update(bytes(v)?, &prefix, &mut left)?;
                let (kind, code) = if *n == 3 {
                    (OpKind::Replace, 2)
                } else {
                    (OpKind::Merge, 3)
                };
                ops.push(op(kind, &u.path, u.value)?);
                results.push((u.path, code));
            }
        }
    }
    Ok((ops, results))
}

pub fn set_response(results: &[(Vec<Element>, u64)], now: u64) -> Vec<u8> {
    let mut out = Writer::default();
    for (p, code) in results {
        let mut result = Writer::default();
        result.bytes(2, &write_path(p)).number(4, *code);
        out.bytes(2, &result.0);
    }
    out.number(4, now);
    out.0
}

#[derive(Debug)]
pub struct Get {
    pub paths: Vec<Vec<Element>>,
    /// 0 allt, 1 konfiguration, 2 tillstånd, 3 drift.
    pub kind: u64,
    pub encoding: u64,
}

fn encoding(v: u64) -> Result<u64, Error> {
    match v {
        JSON | JSON_IETF => Ok(v),
        _ => Err(Error::new(Tag::NotSupported, "Bara JSON och JSON_IETF stöds.")),
    }
}

pub fn get_request(b: &[u8]) -> Result<Get, Error> {
    let mut left = FIELDS_MAX;
    let all = fields(b, &mut left)?;
    let mut prefix = Vec::new();
    let mut get = Get {
        paths: Vec::new(),
        kind: 0,
        encoding: JSON,
    };
    for (n, v) in &all {
        match n {
            1 => prefix = path(bytes(v)?, &mut left)?,
            3 => get.kind = number(v)?,
            5 => get.encoding = encoding(number(v)?)?,
            _ => {}
        }
    }
    for (_, v) in all.iter().filter(|(n, _)| *n == 2) {
        if get.paths.len() >= PATHS_MAX {
            return Err(too_many());
        }
        let mut full = prefix.clone();
        full.extend(path(bytes(v)?, &mut left)?);
        get.paths.push(full);
    }
    if get.paths.is_empty() {
        get.paths.push(prefix);
    }
    Ok(get)
}

fn typed(v: &Value, encoding: u64) -> Vec<u8> {
    let mut out = Writer::default();
    let field = if encoding == JSON_IETF { 11 } else { 10 };
    out.bytes(field, v.to_string().as_bytes());
    out.0
}

/// En `Notification` med det på sökvägen i `data`. En hel lista ger en
/// uppdatering per post. `None` om sökvägen inte har något.
pub fn notification(
    data: &Value,
    elements: &[Element],
    enc: u64,
    now: u64,
) -> Result<Option<Vec<u8>>, Error> {
    let path = resolve(elements)?;
    let Some(found) = tree::find(data, &path) else {
        return Ok(None);
    };
    let mut out = Writer::default();
    out.number(1, now);
    let mut add = |elements: &[Element], v: &Value| {
        let mut u = Writer::default();
        u.bytes(1, &write_path(elements)).bytes(3, &typed(v, enc));
        out.bytes(4, &u.0);
    };
    match path.last() {
        Some(last) if matches!(last.schema.kind, Kind::List(_)) && last.keys.is_empty() => {
            for entry in found.as_array().into_iter().flatten() {
                let mut at = elements.to_vec();
                if let Some(e) = at.last_mut() {
                    e.keys = last
                        .schema
                        .keys()
                        .iter()
                        .map(|k| {
                            let v = match entry.get(*k) {
                                Some(Value::String(s)) => s.clone(),
                                Some(other) => other.to_string(),
                                None => String::new(),
                            };
                            (k.to_string(), v)
                        })
                        .collect();
                }
                add(&at, entry);
            }
        }
        _ => add(elements, found),
    }
    Ok(Some(out.0))
}

pub fn get_response(notifications: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Writer::default();
    for n in notifications {
        out.bytes(1, n);
    }
    out.0
}

pub fn capability_response() -> Vec<u8> {
    let mut out = Writer::default();
    for (module, _, revision) in schema::MODULES {
        let mut model = Writer::default();
        let organization = if module.starts_with("natlabb") {
            "Nätlabb"
        } else {
            "IETF"
        };
        model
            .bytes(1, module.as_bytes())
            .bytes(2, organization.as_bytes())
            .bytes(3, revision.as_bytes());
        out.bytes(1, &model.0);
    }
    out.number(2, JSON).number(2, JSON_IETF);
    out.bytes(3, VERSION.as_bytes());
    out.0
}

#[derive(Debug, Clone)]
pub struct Subscription {
    pub path: Vec<Element>,
    /// Nanosekunder, 0 = minsta.
    pub interval: u64,
}

#[derive(Debug)]
pub struct Subscribe {
    pub subscriptions: Vec<Subscription>,
    pub once: bool,
    pub encoding: u64,
    pub updates_only: bool,
}

/// Flest prenumerationer i en begäran.
pub const SUBSCRIPTIONS_MAX: usize = 16;

pub fn subscribe_request(b: &[u8]) -> Result<Subscribe, Error> {
    let mut left = FIELDS_MAX;
    let list = fields(b, &mut left)?
        .into_iter()
        .find(|(n, _)| *n == 1)
        .ok_or_else(|| Error::new(Tag::NotSupported, "Bara subscribe stöds, inte poll."))?;
    let all = fields(bytes(&list.1)?, &mut left)?;
    let mut prefix = Vec::new();
    let mut out = Subscribe {
        subscriptions: Vec::new(),
        once: false,
        encoding: JSON,
        updates_only: false,
    };
    for (n, v) in &all {
        match n {
            1 => prefix = path(bytes(v)?, &mut left)?,
            5 => match number(v)? {
                0 => out.once = false,
                1 => out.once = true,
                _ => return Err(Error::new(Tag::NotSupported, "POLL stöds inte.")),
            },
            8 => out.encoding = encoding(number(v)?)?,
            9 => out.updates_only = number(v)? != 0,
            _ => {}
        }
    }
    for (_, v) in all.iter().filter(|(n, _)| *n == 2) {
        if out.subscriptions.len() >= SUBSCRIPTIONS_MAX {
            return Err(too_many());
        }
        let mut s = Subscription {
            path: prefix.clone(),
            interval: 0,
        };
        let mut mode = 0;
        for (n, v) in fields(bytes(v)?, &mut left)? {
            match n {
                1 => s.path.extend(path(bytes(&v)?, &mut left)?),
                2 => mode = number(&v)?,
                3 => s.interval = number(&v)?,
                _ => {}
            }
        }
        if mode == 1 && !out.once {
            return Err(Error::new(
                Tag::NotSupported,
                "ON_CHANGE stöds inte; använd SAMPLE.",
            ));
        }
        // TARGET_DEFINED: var tionde sekund.
        if mode == 0 && s.interval == 0 {
            s.interval = 10_000_000_000;
        }
        resolve(&s.path)?;
        out.subscriptions.push(s);
    }
    if out.subscriptions.is_empty() {
        return Err(Error::new(Tag::MissingElement, "Ingen prenumeration."));
    }
    Ok(out)
}

pub fn subscribe_update(notification: &[u8]) -> Vec<u8> {
    let mut out = Writer::default();
    out.bytes(1, notification);
    out.0
}

pub fn sync_response() -> Vec<u8> {
    let mut out = Writer::default();
    out.number(3, 1);
    out.0
}
