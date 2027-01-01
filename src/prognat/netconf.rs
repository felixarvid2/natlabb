//! NETCONF (RFC 6241) över SSH-subsystemet `netconf`, med båda inramningarna
//! ur RFC 6242. Datalagret är `running`.

use serde_json::{Map, Value};

use super::schema::{self, Kind, Schema};
use super::service::Client;
use super::tree::{Op, OpKind, Path, Step};
use super::xml::{self, Element, MESSAGE_MAX, escape};
use super::{Error, Tag};

pub const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const BASE_10: &str = "urn:ietf:params:netconf:base:1.0";
const BASE_11: &str = "urn:ietf:params:netconf:base:1.1";
const END: &[u8] = b"]]>]]>";
/// Flest meddelanden i en session.
const MESSAGES_MAX: usize = 10_000;

pub fn capabilities() -> Vec<String> {
    let mut out: Vec<String> = [
        BASE_10,
        BASE_11,
        "urn:ietf:params:netconf:capability:writable-running:1.0",
        "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
        "urn:ietf:params:netconf:capability:validate:1.1",
    ]
    .map(String::from)
    .to_vec();
    out.extend(
        schema::MODULES
            .iter()
            .map(|(module, ns, revision)| format!("{ns}?module={module}&revision={revision}")),
    );
    out
}

/// Delar upp byteströmmen i meddelanden.
#[derive(Default)]
pub struct Framer {
    buf: Vec<u8>,
    /// Meddelandet som byggs av bitarna (1.1).
    message: Vec<u8>,
    /// Så långt har slutmärket sökts (1.0).
    scanned: usize,
    pub chunked: bool,
}

fn framing(what: &str) -> Error {
    Error::new(Tag::MalformedMessage, format!("Fel inramning: {what}."))
}

impl Framer {
    pub fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.buf.len() + data.len() > 2 * MESSAGE_MAX {
            return Err(Error::new(Tag::TooBig, "Meddelandet är för stort."));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Nästa hela meddelande, om det finns.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if !self.chunked {
            let from = self.scanned.saturating_sub(END.len());
            let found = self.buf[from..].windows(END.len()).position(|w| w == END);
            let Some(i) = found.map(|i| i + from) else {
                self.scanned = self.buf.len();
                if self.buf.len() > MESSAGE_MAX + END.len() {
                    return Err(Error::new(Tag::TooBig, "Meddelandet är för stort."));
                }
                return Ok(None);
            };
            let message = self.buf[..i].to_vec();
            self.buf.drain(..i + END.len());
            self.scanned = 0;
            return Ok(Some(message));
        }
        let mut used = 0;
        let result = loop {
            let rest = &self.buf[used..];
            // "\n#LÄNGD\n" eller "\n##\n".
            if rest.len() < 3 {
                if !b"\n#".starts_with(rest) {
                    return Err(framing("ett stycke ska börja med radbrytning och #"));
                }
                break None;
            }
            if !rest.starts_with(b"\n#") {
                return Err(framing("ett stycke ska börja med radbrytning och #"));
            }
            if rest[2] == b'#' {
                if rest.len() < 4 {
                    break None;
                }
                if rest[3] != b'\n' || self.message.is_empty() {
                    return Err(framing("fel slutmärke"));
                }
                used += 4;
                break Some(std::mem::take(&mut self.message));
            }
            let Some(end) = rest[2..].iter().take(11).position(|b| *b == b'\n') else {
                if rest.len() > 13 {
                    return Err(framing("för lång längd"));
                }
                break None;
            };
            let digits = &rest[2..2 + end];
            if digits.is_empty() || digits[0] == b'0' || !digits.iter().all(u8::is_ascii_digit) {
                return Err(framing("ogiltig längd"));
            }
            let len: usize = std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse().ok())
                .filter(|l| *l <= MESSAGE_MAX && self.message.len() + l <= MESSAGE_MAX)
                .ok_or_else(|| Error::new(Tag::TooBig, "Meddelandet är för stort."))?;
            let start = 2 + end + 1;
            let Some(chunk) = rest.get(start..start + len) else {
                break None;
            };
            self.message.extend_from_slice(chunk);
            used += start + len;
        };
        self.buf.drain(..used);
        Ok(result)
    }

    pub fn frame(&self, message: &str) -> Vec<u8> {
        if self.chunked {
            format!("\n#{}\n{message}\n##\n", message.len()).into_bytes()
        } else {
            format!("{message}]]>]]>").into_bytes()
        }
    }
}

/// `<rpc-reply>` med anropets attribut.
fn reply(rpc: Option<&Element>, body: &str) -> String {
    let mut open = format!("<rpc-reply xmlns=\"{BASE_NS}\"");
    for (i, (ns, name, value)) in rpc.iter().flat_map(|r| &r.attrs).enumerate() {
        let safe =
            |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !safe(name) || name == "xmlns" {
            continue;
        }
        if ns.is_empty() {
            open.push_str(&format!(" {name}=\"{}\"", escape(value)));
        } else {
            open.push_str(&format!(
                " xmlns:a{i}=\"{}\" a{i}:{name}=\"{}\"",
                escape(ns),
                escape(value)
            ));
        }
    }
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{open}>{body}</rpc-reply>")
}

fn error_body(e: &Error, info: &str) -> String {
    let kind = match e.tag {
        Tag::MalformedMessage | Tag::TooBig => "rpc",
        Tag::MissingAttribute | Tag::NotSupported => "protocol",
        Tag::LockDenied => "protocol",
        _ => "application",
    };
    let info = if info.is_empty() {
        String::new()
    } else {
        format!("<error-info>{info}</error-info>")
    };
    format!(
        "<rpc-error><error-type>{kind}</error-type><error-tag>{}</error-tag>\
         <error-severity>error</error-severity>\
         <error-message xml:lang=\"en\">{}</error-message>{info}</rpc-error>",
        e.tag.name(),
        escape(&e.text())
    )
}

// ------------------------------------------------------------ subträdsfilter

/// Barnen i filtret som gäller `schema` (namnrymden stämmer om den anges).
fn matching<'a>(filter: &'a [&'a Element], schema: &'static Schema) -> Vec<&'a Element> {
    filter
        .iter()
        .copied()
        .filter(|f| {
            f.name == schema.name
                && (f.ns.is_empty() || f.ns == BASE_NS || f.ns == schema::namespace(schema.module))
        })
        .collect()
}

fn is_content_match(f: &Element) -> bool {
    f.children.is_empty() && !f.text.trim().is_empty()
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Det av en container eller listpost som ett filterelement väljer ut.
fn filter_node(schema: &'static Schema, v: &Value, filter: &Element) -> Option<Value> {
    if filter.children.is_empty() {
        return Some(v.clone());
    }
    // Innehållsvillkoren måste alla gälla.
    let mut conditions = Vec::new();
    for f in filter.children.iter().filter(|f| is_content_match(f)) {
        let child = xml::schema_of(schema, f).ok()?;
        let value = v.get(child.key(schema.module))?;
        let want = f.text.trim();
        let holds = match value {
            Value::Array(list) => list.iter().any(|x| text_of(x) == want),
            other => {
                text_of(other) == want
                    || (child.kind == Kind::Leaf(schema::Type::Identity)
                        && text_of(other).rsplit(':').next() == want.rsplit(':').next())
            }
        };
        if !holds {
            return None;
        }
        conditions.push(child);
    }
    let selections: Vec<&Element> = filter.children.iter().filter(|f| !is_content_match(f)).collect();
    if selections.is_empty() {
        return Some(v.clone());
    }
    let mut out = Map::new();
    let mut picked = false;
    for child in schema.children {
        let key = child.key(schema.module);
        let Some(value) = v.get(&key) else { continue };
        let wanted = matching(&selections, child);
        if wanted.is_empty() {
            if schema.keys().contains(&child.name) || conditions.iter().any(|c| c.name == child.name) {
                out.insert(key, value.clone());
            }
            continue;
        }
        if let Some(kept) = filter_any(child, value, &wanted) {
            picked = true;
            out.insert(key, kept);
        }
    }
    picked.then_some(Value::Object(out))
}

/// Unionen av det flera filterelement för samma nod väljer.
fn filter_any(schema: &'static Schema, v: &Value, filters: &[&Element]) -> Option<Value> {
    let one = |v: &Value| {
        let mut out: Option<Value> = None;
        for f in filters {
            let Some(kept) = filter_node(schema, v, f) else {
                continue;
            };
            match (&mut out, kept) {
                (Some(Value::Object(a)), Value::Object(b)) => a.extend(b),
                (_, kept) => out = Some(kept),
            }
        }
        out
    };
    match (schema.kind, v) {
        (Kind::List(_), Value::Array(list)) => {
            let kept: Vec<Value> = list.iter().filter_map(one).collect();
            (!kept.is_empty()).then_some(Value::Array(kept))
        }
        _ => one(v),
    }
}

/// `<filter type="subtree">` mot hela trädet.
pub fn subtree(tree: &Value, filter: &Element) -> Value {
    let all: Vec<&Element> = filter.children.iter().collect();
    let mut out = Map::new();
    for child in schema::ROOT.children {
        let key = child.key("");
        let wanted = matching(&all, child);
        if wanted.is_empty() {
            continue;
        }
        if let Some(kept) = tree.get(&key).and_then(|v| filter_any(child, v, &wanted)) {
            out.insert(key, kept);
        }
    }
    Value::Object(out)
}

// ------------------------------------------------------------ edit-config

fn operation(e: &Element) -> Result<Option<OpKind>, Error> {
    let Some((_, _, value)) = e
        .attrs
        .iter()
        .find(|(ns, name, _)| name == "operation" && (ns.is_empty() || ns == BASE_NS))
    else {
        return Ok(None);
    };
    Ok(Some(match value.as_str() {
        "merge" => OpKind::Merge,
        "replace" => OpKind::Replace,
        "create" => OpKind::Create,
        "delete" => OpKind::Delete,
        "remove" => OpKind::Remove,
        _ => return Err(Error::new(Tag::InvalidValue, "Okänd operation.")),
    }))
}

/// Nycklarna ur en listposts element.
fn keys_of(schema: &'static Schema, e: &Element) -> Result<Vec<String>, Error> {
    schema
        .keys()
        .iter()
        .map(|k| match e.child(k) {
            Some(c) => Ok(c.text.trim().to_string()),
            // En rutt utan next-hop har bara ett gränssnitt.
            None if *k == "next-hop" => Ok(String::new()),
            None => Err(Error::new(
                Tag::MissingElement,
                format!("Nyckeln {k} saknas i {}.", schema.name),
            )),
        })
        .collect()
}

/// Har elementet eller något under det ett `operation`-attribut?
fn has_operation(e: &Element) -> bool {
    e.attrs.iter().any(|a| a.1 == "operation") || e.children.iter().any(has_operation)
}

fn walk(
    schema: &'static Schema,
    e: &Element,
    path: &mut Path,
    default: Option<OpKind>,
    ops: &mut Vec<Op>,
) -> Result<(), Error> {
    let own = operation(e)?;
    let op = own.or(default);
    let keys = match schema.kind {
        Kind::List(_) => keys_of(schema, e)?,
        _ => Vec::new(),
    };
    path.push(Step { schema, keys });
    match (schema.kind, op) {
        (_, Some(kind @ (OpKind::Delete | OpKind::Remove))) => {
            if !schema.config {
                return Err(Error::new(
                    Tag::NotSupported,
                    "Tillståndsdata går inte att ändra.",
                ));
            }
            ops.push(Op {
                kind,
                path: path.clone(),
                value: Value::Null,
            });
        }
        (_, Some(kind @ (OpKind::Replace | OpKind::Create))) => {
            if e.children.iter().any(has_operation) {
                return Err(Error::new(
                    Tag::NotSupported,
                    "Nästlade operationer under replace eller create stöds inte.",
                ));
            }
            let value = xml::value(schema, e)?;
            ops.push(Op {
                kind,
                path: path.clone(),
                value,
            });
        }
        (Kind::Leaf(_) | Kind::LeafList(_), op) => {
            let value = xml::value(schema, e)?;
            let value = match schema.kind {
                Kind::LeafList(_) => Value::Array(vec![value]),
                _ => value,
            };
            if op == Some(OpKind::Merge) {
                ops.push(Op {
                    kind: OpKind::Merge,
                    path: path.clone(),
                    value,
                });
            }
        }
        (_, op) => {
            // En tom post med merge ska finnas efteråt.
            if op == Some(OpKind::Merge) && matches!(schema.kind, Kind::List(_)) {
                ops.push(Op {
                    kind: OpKind::Merge,
                    path: path.clone(),
                    value: Value::Object(Map::new()),
                });
            }
            for c in &e.children {
                let child = xml::schema_of(schema, c)?;
                if !schema.keys().contains(&child.name) {
                    walk(child, c, path, op, ops)?;
                }
            }
        }
    }
    path.pop();
    Ok(())
}

/// Innehållet i `<config>` som ändringar.
pub fn edit_ops(config: &Element, default: &str) -> Result<Vec<Op>, Error> {
    let default = match default {
        "merge" => Some(OpKind::Merge),
        "replace" => Some(OpKind::Replace),
        "none" => None,
        _ => return Err(Error::new(Tag::InvalidValue, "Okänd default-operation.")),
    };
    let mut ops = Vec::new();
    for e in &config.children {
        let schema = xml::schema_of(&schema::ROOT, e)?;
        walk(schema, e, &mut Vec::new(), default, &mut ops)?;
    }
    Ok(ops)
}

// ------------------------------------------------------------ sessionen

pub struct Session<'a> {
    client: Client<'a>,
    framer: Framer,
    hello: bool,
    messages: usize,
}

/// `<source>` eller `<target>`: bara running.
fn running(op: &Element, which: &str) -> Result<(), Error> {
    let store = op
        .child(which)
        .ok_or_else(|| Error::new(Tag::MissingElement, format!("<{which}> saknas.")))?;
    if store.child("running").is_some() {
        Ok(())
    } else {
        Err(Error::new(Tag::InvalidValue, "Bara datalagret running finns."))
    }
}

impl<'a> Session<'a> {
    pub fn new(client: Client<'a>) -> Session<'a> {
        Session {
            client,
            framer: Framer::default(),
            hello: false,
            messages: 0,
        }
    }

    /// Serverns hello, som skickas först.
    pub fn greeting(&self) -> Vec<u8> {
        let caps: String = capabilities()
            .iter()
            .map(|c| format!("<capability>{}</capability>", escape(c)))
            .collect();
        self.framer.frame(&format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><hello xmlns=\"{BASE_NS}\">\
             <capabilities>{caps}</capabilities><session-id>{}</session-id></hello>",
            self.client.by.session
        ))
    }

    /// Byte från klienten. Svaren går till `out`; `false` avslutar sessionen.
    pub fn feed(&mut self, data: &[u8], out: &mut dyn FnMut(Vec<u8>)) -> bool {
        if self.framer.push(data).is_err() {
            return false;
        }
        loop {
            let message = match self.framer.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => return true,
                Err(e) => {
                    // Efter fel inramning går strömmen inte att lita på.
                    if self.hello {
                        out(self.framer.frame(&reply(None, &error_body(&e, ""))));
                    }
                    return false;
                }
            };
            self.messages += 1;
            if self.messages > MESSAGES_MAX {
                return false;
            }
            if !self.hello {
                if !self.client_hello(&message) {
                    return false;
                }
                continue;
            }
            let (answer, close) = self.rpc(&message);
            out(self.framer.frame(&answer));
            if close {
                return false;
            }
        }
    }

    fn client_hello(&mut self, message: &[u8]) -> bool {
        let Ok(hello) = xml::parse(message) else {
            return false;
        };
        let Some(caps) = hello.child("capabilities").filter(|_| hello.name == "hello") else {
            return false;
        };
        let has = |want: &str| caps.children.iter().any(|c| c.text.trim() == want);
        self.framer.chunked = has(BASE_11);
        self.hello = self.framer.chunked || has(BASE_10);
        self.hello
    }

    /// Ett `<rpc>`: svaret, och om sessionen ska stängas.
    fn rpc(&mut self, message: &[u8]) -> (String, bool) {
        let rpc = match xml::parse(message) {
            Ok(r) => r,
            Err(e) => return (reply(None, &error_body(&e, "")), false),
        };
        if rpc.name != "rpc" || (!rpc.ns.is_empty() && rpc.ns != BASE_NS) {
            let e = Error::new(Tag::MalformedMessage, "Ett <rpc> väntades.");
            return (reply(None, &error_body(&e, "")), false);
        }
        if rpc.attr("message-id").is_none() {
            let e = Error::new(Tag::MissingAttribute, "message-id saknas.");
            let info = "<bad-attribute>message-id</bad-attribute><bad-element>rpc</bad-element>";
            return (reply(Some(&rpc), &error_body(&e, info)), false);
        }
        let [op] = rpc.children.as_slice() else {
            let e = Error::new(Tag::MalformedMessage, "Ett <rpc> ska ha en operation.");
            return (reply(Some(&rpc), &error_body(&e, "")), false);
        };
        match self.operation(op) {
            Ok((body, close)) => (reply(Some(&rpc), &body), close),
            Err((e, info)) => (reply(Some(&rpc), &error_body(&e, &info)), false),
        }
    }

    fn get(&self, op: &Element, config_only: bool) -> Result<String, Error> {
        let mut tree = self.client.read(!config_only)?;
        if let Some(filter) = op.child("filter") {
            if filter.attr("type").is_some_and(|t| t != "subtree") {
                return Err(Error::new(Tag::NotSupported, "Bara subträdsfilter stöds."));
            }
            tree = subtree(&tree, filter);
        }
        Ok(format!("<data>{}</data>", xml::write(&tree)))
    }

    fn operation(&mut self, op: &Element) -> Result<(String, bool), (Error, String)> {
        let plain = |e: Error| (e, String::new());
        let ok = || Ok(("<ok/>".to_string(), false));
        let by = self.client.by.clone();
        match op.name.as_str() {
            "get" => self.get(op, false).map(|b| (b, false)).map_err(plain),
            "get-config" => {
                running(op, "source").map_err(plain)?;
                self.get(op, true).map(|b| (b, false)).map_err(plain)
            }
            "edit-config" => {
                running(op, "target").map_err(plain)?;
                let default = op.child("default-operation").map_or("merge", |d| d.text.trim());
                let test = op.child("test-option").map_or("test-then-set", |d| d.text.trim());
                let config = op
                    .child("config")
                    .ok_or_else(|| plain(Error::new(Tag::MissingElement, "<config> saknas.")))?;
                let ops = edit_ops(config, default).map_err(plain)?;
                match test {
                    "test-only" => self.client.prepare(&ops).map(drop),
                    "set" | "test-then-set" => self.client.write(&ops),
                    _ => Err(Error::new(Tag::InvalidValue, "Okänt test-option.")),
                }
                .map_err(plain)?;
                ok()
            }
            "validate" => {
                let source = op
                    .child("source")
                    .ok_or_else(|| plain(Error::new(Tag::MissingElement, "<source> saknas.")))?;
                if let Some(config) = source.child("config") {
                    let ops = edit_ops(config, "merge").map_err(plain)?;
                    self.client.prepare(&ops).map_err(plain)?;
                } else {
                    running(op, "source").map_err(plain)?;
                }
                ok()
            }
            "lock" => {
                running(op, "target").map_err(plain)?;
                if self.client.privilege < 15 {
                    return Err(plain(Error::new(
                        Tag::AccessDenied,
                        "Behörighet nekad: skrivning kräver nivå 15.",
                    )));
                }
                match self.client.host.lock_running(&by) {
                    Ok(()) => ok(),
                    Err(holder) => Err((
                        Error::new(Tag::LockDenied, "Datalagret är redan låst."),
                        format!("<session-id>{holder}</session-id>"),
                    )),
                }
            }
            "unlock" => {
                running(op, "target").map_err(plain)?;
                if self.client.host.unlock_running(&by) {
                    ok()
                } else {
                    Err(plain(Error::new(
                        Tag::OperationFailed,
                        "Sessionen har inget lås.",
                    )))
                }
            }
            "close-session" => Ok(("<ok/>".to_string(), true)),
            "kill-session" => {
                if self.client.privilege < 15 {
                    return Err(plain(Error::new(
                        Tag::AccessDenied,
                        "Behörighet nekad: skrivning kräver nivå 15.",
                    )));
                }
                let id = op
                    .child("session-id")
                    .and_then(|s| s.text.trim().parse::<u64>().ok())
                    .ok_or_else(|| plain(Error::new(Tag::MissingElement, "<session-id> saknas.")))?;
                if id == by.session || !self.client.host.kill_session(&by, id) {
                    return Err(plain(Error::new(
                        Tag::InvalidValue,
                        "Sessionen går inte att avsluta.",
                    )));
                }
                ok()
            }
            other => Err(plain(Error::new(
                Tag::NotSupported,
                format!("Operationen {} stöds inte.", super::tree::short(other)),
            ))),
        }
    }
}
