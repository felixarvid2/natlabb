//! En liten XML-tolk för NETCONF. Allt från nätet är opålitligt: ingen DTD,
//! inga egna entiteter (bara de fem inbyggda och teckenreferenser), tak på
//! storlek, djup och antal element, och aldrig panik.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::schema::{self, Kind, Schema};
use super::{Error, Tag};

/// Största meddelande.
pub const MESSAGE_MAX: usize = 256 * 1024;
const DEPTH_MAX: usize = 32;
const ELEMENTS_MAX: usize = 8000;
const ATTRS_MAX: usize = 32;

#[derive(Debug, Default, PartialEq)]
pub struct Element {
    /// Namnrymdens URI (tom = ingen).
    pub ns: String,
    pub name: String,
    /// (namnrymd, namn, värde). `xmlns` ingår inte.
    pub attrs: Vec<(String, String, String)>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.1 == name).map(|a| a.2.as_str())
    }
}

fn bad(what: &str) -> Error {
    Error::new(Tag::MalformedMessage, format!("Ogiltig XML: {what}."))
}

fn entities(s: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        // Referenser är korta: leta inte längre än så.
        let end = rest
            .bytes()
            .take(12)
            .position(|b| b == b';')
            .ok_or_else(|| bad("en entitet utan slut"))?;
        let name = &rest[..end];
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = name
                    .strip_prefix("#x")
                    .map(|h| u32::from_str_radix(h, 16))
                    .or_else(|| name.strip_prefix('#').map(str::parse))
                    .and_then(Result::ok)
                    .and_then(char::from_u32)
                    .filter(|c| *c == '\t' || *c == '\n' || *c == '\r' || !c.is_control());
                code.ok_or_else(|| bad("en okänd entitet"))?
            }
        };
        out.push(c);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct Reader<'a> {
    s: &'a str,
}

impl<'a> Reader<'a> {
    fn skip_space(&mut self) {
        self.s = self.s.trim_start();
    }

    fn eat(&mut self, prefix: &str) -> bool {
        match self.s.strip_prefix(prefix) {
            Some(rest) => {
                self.s = rest;
                true
            }
            None => false,
        }
    }

    /// Texten före `end`, som också äts upp.
    fn until(&mut self, end: &str) -> Result<&'a str, Error> {
        let i = self.s.find(end).ok_or_else(|| bad("något är inte avslutat"))?;
        let out = &self.s[..i];
        self.s = &self.s[i + end.len()..];
        Ok(out)
    }

    fn name(&mut self) -> Result<&'a str, Error> {
        let end = self
            .s
            .find(|c: char| c.is_whitespace() || matches!(c, '>' | '/' | '=' | '<' | '"' | '\'' | '&'))
            .unwrap_or(self.s.len());
        let (name, rest) = self.s.split_at(end);
        if name.is_empty() || name.len() > 200 {
            return Err(bad("ett namn saknas"));
        }
        self.s = rest;
        Ok(name)
    }

    /// Hoppar över kommentarer och `<?...?>`. DTD nekas.
    fn skip_misc(&mut self) -> Result<(), Error> {
        loop {
            self.skip_space();
            if self.eat("<!--") {
                self.until("-->")?;
            } else if self.eat("<?") {
                self.until("?>")?;
            } else if self.s.starts_with("<!") && !self.s.starts_with("<![CDATA[") {
                return Err(bad("DTD och entiteter tas inte emot"));
            } else {
                return Ok(());
            }
        }
    }
}

type Scope = BTreeMap<String, String>;

fn resolve(scope: &Scope, qname: &str, default: bool) -> Result<(String, String), Error> {
    Ok(match qname.split_once(':') {
        Some((prefix, name)) => (
            scope
                .get(prefix)
                .cloned()
                .ok_or_else(|| bad("ett okänt namnrymdsprefix"))?,
            name.to_string(),
        ),
        None => (
            if default {
                scope.get("").cloned().unwrap_or_default()
            } else {
                String::new()
            },
            qname.to_string(),
        ),
    })
}

fn element(r: &mut Reader<'_>, scope: &Scope, depth: usize, left: &mut usize) -> Result<Element, Error> {
    if depth > DEPTH_MAX {
        return Err(bad("för djupt"));
    }
    *left = left.checked_sub(1).ok_or_else(|| bad("för många element"))?;
    if !r.eat("<") {
        return Err(bad("ett element väntades"));
    }
    let qname = r.name()?;
    let mut raw = Vec::new();
    let empty = loop {
        r.skip_space();
        if r.eat("/>") {
            break true;
        }
        if r.eat(">") {
            break false;
        }
        let name = r.name()?;
        r.skip_space();
        if !r.eat("=") {
            return Err(bad("ett attribut utan värde"));
        }
        r.skip_space();
        let quote = if r.eat("\"") {
            "\""
        } else if r.eat("'") {
            "'"
        } else {
            return Err(bad("ett attributvärde utan citattecken"));
        };
        let value = entities(r.until(quote)?)?;
        if raw.len() >= ATTRS_MAX {
            return Err(bad("för många attribut"));
        }
        raw.push((name, value));
    };
    let mut own;
    let scope = if raw.iter().any(|(n, _)| *n == "xmlns" || n.starts_with("xmlns:")) {
        own = scope.clone();
        for (n, v) in &raw {
            if *n == "xmlns" {
                own.insert(String::new(), v.clone());
            } else if let Some(p) = n.strip_prefix("xmlns:") {
                own.insert(p.to_string(), v.clone());
            }
        }
        // Arvet får inte växa utan gräns.
        if own.len() > ATTRS_MAX {
            return Err(bad("för många namnrymder"));
        }
        &own
    } else {
        scope
    };
    let (ns, name) = resolve(scope, qname, true)?;
    let mut out = Element {
        ns,
        name,
        ..Element::default()
    };
    for (n, v) in raw {
        if n != "xmlns" && !n.starts_with("xmlns:") {
            let (ns, name) = resolve(scope, n, false)?;
            out.attrs.push((ns, name, v));
        }
    }
    if empty {
        return Ok(out);
    }
    loop {
        if r.eat("</") {
            let closing = r.name()?;
            r.skip_space();
            if closing != qname || !r.eat(">") {
                return Err(bad("sluttaggen stämmer inte"));
            }
            // Blanktecken mellan barnelement är inte text.
            if !out.children.is_empty() {
                out.text.clear();
            }
            return Ok(out);
        }
        if r.eat("<!--") {
            r.until("-->")?;
        } else if r.eat("<![CDATA[") {
            out.text.push_str(r.until("]]>")?);
        } else if r.eat("<?") {
            r.until("?>")?;
        } else if r.s.starts_with("<!") {
            return Err(bad("DTD och entiteter tas inte emot"));
        } else if r.s.starts_with('<') {
            out.children.push(element(r, scope, depth + 1, left)?);
        } else {
            let i = r.s.find('<').ok_or_else(|| bad("elementet är inte avslutat"))?;
            out.text.push_str(&entities(&r.s[..i])?);
            r.s = &r.s[i..];
        }
    }
}

/// Tolkar ett meddelande med ett rotelement.
pub fn parse(bytes: &[u8]) -> Result<Element, Error> {
    if bytes.len() > MESSAGE_MAX {
        return Err(Error::new(Tag::TooBig, "Meddelandet är för stort."));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| bad("inte UTF-8"))?;
    let mut r = Reader {
        s: s.trim_start_matches('\u{feff}'),
    };
    r.skip_misc()?;
    let mut left = ELEMENTS_MAX;
    let scope = Scope::from([(
        "xml".to_string(),
        "http://www.w3.org/XML/1998/namespace".to_string(),
    )]);
    let root = element(&mut r, &scope, 0, &mut left)?;
    r.skip_misc()?;
    if !r.s.is_empty() {
        return Err(bad("något står efter rotelementet"));
    }
    Ok(root)
}

/// Text som får stå i XML (även i ett attribut).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if c.is_control() || c == '\u{fffe}' || c == '\u{ffff}' => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

fn scalar_xml(v: &Value) -> String {
    match v {
        Value::String(s) => escape(s),
        other => escape(&other.to_string()),
    }
}

fn write_one(out: &mut String, schema: &'static Schema, parent: &str, v: &Value) {
    let mut open = format!("<{}", schema.name);
    if schema.module != parent {
        open.push_str(&format!(" xmlns=\"{}\"", schema::namespace(schema.module)));
    }
    match schema.kind {
        Kind::Leaf(t) | Kind::LeafList(t) => {
            let text = match (t, v.as_str()) {
                (schema::Type::Identity, Some(s)) => {
                    let (module, name) = s.split_once(':').unwrap_or(("iana-if-type", s));
                    open.push_str(&format!(" xmlns:ianaift=\"{}\"", schema::namespace(module)));
                    format!("ianaift:{}", escape(name))
                }
                _ => scalar_xml(v),
            };
            out.push_str(&format!("{open}>{text}</{}>", schema.name));
        }
        _ => {
            out.push_str(&open);
            out.push('>');
            write_children(out, schema, v);
            out.push_str(&format!("</{}>", schema.name));
        }
    }
}

/// Barnen till en container eller listpost, i tabellens ordning (nycklarna
/// först).
fn write_children(out: &mut String, schema: &'static Schema, v: &Value) {
    for child in schema.children {
        let Some(v) = v.get(child.key(schema.module)) else {
            continue;
        };
        match (child.kind, v) {
            (Kind::List(_) | Kind::LeafList(_), Value::Array(list)) => {
                for e in list {
                    write_one(out, child, schema.module, e);
                }
            }
            _ => write_one(out, child, schema.module, v),
        }
    }
}

/// Trädet som XML (innehållet i `<data>`).
pub fn write(tree: &Value) -> String {
    let mut out = String::new();
    write_children(&mut out, &schema::ROOT, tree);
    out
}

/// Barnet i tabellen som elementet är, sedd från `parent`.
pub fn schema_of(parent: &'static Schema, e: &Element) -> Result<&'static Schema, Error> {
    parent
        .children
        .iter()
        .find(|c| c.name == e.name && (e.ns.is_empty() || schema::namespace(c.module) == e.ns))
        .ok_or_else(|| {
            Error::new(
                Tag::UnknownElement,
                format!("Okänt element: {}.", super::tree::short(&e.name)),
            )
        })
}

/// Ett element som JSON-värde (en post för en lista).
pub fn value(schema: &'static Schema, e: &Element) -> Result<Value, Error> {
    if !schema.config {
        return Err(Error::new(
            Tag::NotSupported,
            format!("{} går bara att läsa.", schema.name),
        ));
    }
    match schema.kind {
        Kind::Leaf(t) | Kind::LeafList(t) => {
            if !e.children.is_empty() {
                return Err(Error::new(
                    Tag::InvalidValue,
                    format!("{} är ett värde.", schema.name),
                ));
            }
            let text = match t {
                schema::Type::Str => e.text.as_str(),
                _ => e.text.trim(),
            };
            super::tree::scalar(schema, t, text)
        }
        _ => {
            let mut out = Map::new();
            for c in &e.children {
                let child = schema_of(schema, c)?;
                let v = value(child, c)?;
                let key = child.key(schema.module);
                match child.kind {
                    Kind::List(_) | Kind::LeafList(_) => {
                        if let Value::Array(list) = out.entry(key).or_insert_with(|| Value::Array(Vec::new()))
                        {
                            list.push(v);
                        }
                    }
                    _ => {
                        if out.insert(key, v).is_some() {
                            return Err(Error::new(
                                Tag::InvalidValue,
                                format!("{} står två gånger.", child.name),
                            ));
                        }
                    }
                }
            }
            Ok(Value::Object(out))
        }
    }
}
