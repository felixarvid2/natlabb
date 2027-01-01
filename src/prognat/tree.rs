//! Ändringar i det gemensamma trädet: slå ihop, ersätt, skapa och ta bort på
//! en sökväg. Alla tre protokollen översätter sina skrivningar till de här.

use serde_json::{Map, Value, json};

use super::schema::{Kind, Schema, Type};
use super::{Error, Tag};

/// Flest noder i ett inkommande träd.
pub const NODES_MAX: usize = 4000;

/// Ett steg i en sökväg. `keys` är tomma för annat än en listpost (och för en
/// hel lista).
#[derive(Clone, Debug)]
pub struct Step {
    pub schema: &'static Schema,
    pub keys: Vec<String>,
}

pub type Path = Vec<Step>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    Merge,
    Replace,
    Create,
    /// Fel om noden saknas.
    Delete,
    /// Tyst om noden saknas.
    Remove,
}

#[derive(Clone, Debug)]
pub struct Op {
    pub kind: OpKind,
    pub path: Path,
    /// Nodens värde (listpost: objektet; hel lista: en array). Null för borttagning.
    pub value: Value,
}

/// Skriver en nyckels värde som den står i trädet.
fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn entry_matches(entry: &Value, schema: &Schema, keys: &[String]) -> bool {
    schema
        .keys()
        .iter()
        .zip(keys)
        .all(|(name, want)| scalar_text(entry.get(*name).unwrap_or(&Value::String(String::new()))) == *want)
}

fn keys_of(entry: &Value, schema: &Schema) -> Vec<String> {
    schema
        .keys()
        .iter()
        .map(|k| entry.get(*k).map(scalar_text).unwrap_or_default())
        .collect()
}

/// Ett värde för ett löv, i rätt JSON-typ.
pub fn scalar(schema: &Schema, t: Type, text: &str) -> Result<Value, Error> {
    let bad = || Error::new(Tag::InvalidValue, format!("Fel värde för {}.", schema.name));
    Ok(match t {
        Type::Str => Value::String(text.into()),
        Type::Identity => {
            let name = text.rsplit(':').next().unwrap_or_default();
            Value::String(format!("iana-if-type:{name}"))
        }
        Type::Bool => match text {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return Err(bad()),
        },
        Type::Number => json!(text.parse::<u32>().map_err(|_| bad())?),
        Type::Counter => {
            text.parse::<u64>().map_err(|_| bad())?;
            Value::String(text.into())
        }
    })
}

/// Prövar ett inkommande värde mot tabellen och skriver det på samma form som
/// trädet (modulnamn bara där modulen byter, rätt typer). Tillståndsdata nekas.
pub fn normalize(schema: &'static Schema, v: &Value) -> Result<Value, Error> {
    let mut left = NODES_MAX;
    normalize_in(schema, v, &mut left)
}

fn normalize_in(schema: &'static Schema, v: &Value, left: &mut usize) -> Result<Value, Error> {
    *left = left
        .checked_sub(1)
        .ok_or_else(|| Error::new(Tag::TooBig, "För många noder."))?;
    let bad = || {
        Error::new(
            Tag::InvalidValue,
            format!(
                "Fel form på {}.",
                if schema.name.is_empty() {
                    "data"
                } else {
                    schema.name
                }
            ),
        )
    };
    if !schema.config {
        return Err(Error::new(
            Tag::NotSupported,
            format!("{} går bara att läsa.", schema.name),
        ));
    }
    match schema.kind {
        Kind::Leaf(t) => leaf_value(schema, t, v),
        Kind::LeafList(t) => {
            let list = v.as_array().ok_or_else(bad)?;
            if list.len() > NODES_MAX {
                return Err(Error::new(Tag::TooBig, "För många noder."));
            }
            list.iter()
                .map(|x| leaf_value(schema, t, x))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        Kind::List(_) => {
            let list = v.as_array().ok_or_else(bad)?;
            list.iter()
                .map(|x| normalize_entry(schema, x, left))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        Kind::Container => normalize_entry(schema, v, left),
    }
}

/// En container eller en listpost.
pub fn normalize_entry(schema: &'static Schema, v: &Value, left: &mut usize) -> Result<Value, Error> {
    let object = v
        .as_object()
        .ok_or_else(|| Error::new(Tag::InvalidValue, format!("{} ska vara ett objekt.", schema.name)))?;
    let mut out = Map::new();
    for (name, value) in object {
        let child = schema
            .child(name)
            .ok_or_else(|| Error::new(Tag::UnknownElement, format!("Okänd nod: {}.", short(name))))?;
        out.insert(child.key(schema.module), normalize_in(child, value, left)?);
    }
    Ok(Value::Object(out))
}

/// Text ur nätet, kort nog för ett felmeddelande.
pub fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(60).collect()
}

fn leaf_value(schema: &Schema, t: Type, v: &Value) -> Result<Value, Error> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(Error::new(
                Tag::InvalidValue,
                format!("Fel värde för {}.", schema.name),
            ));
        }
    };
    if text.len() > 1024 {
        return Err(Error::new(Tag::TooBig, "Värdet är för långt."));
    }
    scalar(schema, t, &text)
}

/// Slår ihop `new` in i `old` (objekt, listor efter nyckel och lövlistor).
fn merge(schema: &'static Schema, old: &mut Value, new: Value) {
    match (schema.kind, old, new) {
        (Kind::List(_), Value::Array(old), Value::Array(new)) => {
            for entry in new {
                let keys = keys_of(&entry, schema);
                match old.iter_mut().find(|e| entry_matches(e, schema, &keys)) {
                    Some(e) => merge_object(schema, e, entry),
                    None => old.push(entry),
                }
            }
        }
        (Kind::LeafList(_), Value::Array(old), Value::Array(new)) => {
            for v in new {
                if !old.contains(&v) {
                    old.push(v);
                }
            }
        }
        (Kind::Container | Kind::List(_), old, new) => merge_object(schema, old, new),
        (_, old, new) => *old = new,
    }
}

fn merge_object(schema: &'static Schema, old: &mut Value, new: Value) {
    let (Value::Object(old_map), Value::Object(new_map)) = (&mut *old, &new) else {
        *old = new;
        return;
    };
    for (k, v) in new_map {
        let Some(child) = schema.child(k) else {
            continue;
        };
        match old_map.get_mut(k) {
            Some(existing) => merge(child, existing, v.clone()),
            None => {
                old_map.insert(k.clone(), v.clone());
            }
        }
    }
}

fn missing(step: &Step) -> Error {
    Error::new(Tag::DataMissing, format!("{} finns inte.", step.schema.name))
}

/// Gör `op` i `tree` (roten).
pub fn apply(tree: &mut Value, op: &Op) -> Result<(), Error> {
    let Some((last, parents)) = op.path.split_last() else {
        return apply_root(tree, op);
    };
    let removing = matches!(op.kind, OpKind::Delete | OpKind::Remove);
    let mut at = tree;
    let mut parent_module = "";
    for step in parents {
        let name = step.schema.key(parent_module);
        parent_module = step.schema.module;
        let object = at.as_object_mut().ok_or_else(|| missing(step))?;
        if !object.contains_key(&name) {
            if removing {
                return if op.kind == OpKind::Remove {
                    Ok(())
                } else {
                    Err(missing(step))
                };
            }
            let empty = match step.schema.kind {
                Kind::List(_) => json!([]),
                _ => json!({}),
            };
            object.insert(name.clone(), empty);
        }
        at = object.get_mut(&name).ok_or_else(|| missing(step))?;
        if let Kind::List(_) = step.schema.kind
            && !step.keys.is_empty()
        {
            let list = at.as_array_mut().ok_or_else(|| missing(step))?;
            let i = list
                .iter()
                .position(|e| entry_matches(e, step.schema, &step.keys));
            let i = match i {
                Some(i) => i,
                None if removing && op.kind == OpKind::Remove => return Ok(()),
                None if removing => return Err(missing(step)),
                None => {
                    list.push(entry_with_keys(step)?);
                    list.len() - 1
                }
            };
            at = &mut list[i];
        }
    }
    let name = last.schema.key(parent_module);
    let object = at.as_object_mut().ok_or_else(|| missing(last))?;
    let is_entry = matches!(last.schema.kind, Kind::List(_)) && !last.keys.is_empty();
    if is_entry {
        let list = object.entry(name).or_insert_with(|| json!([]));
        let list = list.as_array_mut().ok_or_else(|| missing(last))?;
        let i = list
            .iter()
            .position(|e| entry_matches(e, last.schema, &last.keys));
        match (op.kind, i) {
            (OpKind::Delete, None) => return Err(missing(last)),
            (OpKind::Remove, None) => {}
            (OpKind::Delete | OpKind::Remove, Some(i)) => {
                list.remove(i);
            }
            (OpKind::Create, Some(_)) => return Err(exists(last)),
            (kind, found) => {
                let mut value = op.value.clone();
                check_keys(last, &mut value)?;
                match found {
                    Some(i) if kind == OpKind::Merge => merge_object(last.schema, &mut list[i], value),
                    Some(i) => list[i] = value,
                    None => list.push(value),
                }
            }
        }
        return Ok(());
    }
    match (op.kind, object.contains_key(&name)) {
        (OpKind::Delete, false) => return Err(missing(last)),
        (OpKind::Remove, false) => {}
        (OpKind::Delete | OpKind::Remove, true) => {
            object.remove(&name);
        }
        (OpKind::Create, true) => return Err(exists(last)),
        (OpKind::Merge, true) => {
            if let Some(old) = object.get_mut(&name) {
                merge(last.schema, old, op.value.clone());
            }
        }
        _ => {
            object.insert(name, op.value.clone());
        }
    }
    Ok(())
}

fn exists(step: &Step) -> Error {
    Error::new(Tag::DataExists, format!("{} finns redan.", step.schema.name))
}

fn apply_root(tree: &mut Value, op: &Op) -> Result<(), Error> {
    let root = &super::schema::ROOT;
    match op.kind {
        OpKind::Merge => merge_object(root, tree, op.value.clone()),
        OpKind::Replace => *tree = op.value.clone(),
        _ => return Err(Error::new(Tag::NotSupported, "Det går inte på hela datalagret.")),
    }
    Ok(())
}

fn entry_with_keys(step: &Step) -> Result<Value, Error> {
    let mut v = json!({});
    check_keys(step, &mut v)?;
    Ok(v)
}

/// Nycklarna i värdet ska vara sökvägens; saknas de fylls de i.
fn check_keys(step: &Step, value: &mut Value) -> Result<(), Error> {
    let object = value
        .as_object_mut()
        .ok_or_else(|| Error::new(Tag::InvalidValue, "Listposten ska vara ett objekt."))?;
    for (name, want) in step.schema.keys().iter().zip(&step.keys) {
        let Some(child) = step.schema.child(name) else {
            continue;
        };
        match object.get(*name) {
            Some(v) if scalar_text(v) != *want => {
                return Err(Error::new(
                    Tag::InvalidValue,
                    format!("Nyckeln {name} stämmer inte med sökvägen."),
                ));
            }
            Some(_) => {}
            None => {
                let Kind::Leaf(t) = child.kind else { continue };
                // Tomt next-hop: rutten har bara ett gränssnitt.
                object.insert((*name).to_string(), scalar(child, t, want)?);
            }
        }
    }
    Ok(())
}

/// Noden på sökvägen, om den finns.
pub fn find<'a>(tree: &'a Value, path: &[Step]) -> Option<&'a Value> {
    let mut at = tree;
    let mut parent = "";
    for step in path {
        at = at.get(step.schema.key(parent))?;
        parent = step.schema.module;
        if let Kind::List(_) = step.schema.kind
            && !step.keys.is_empty()
        {
            at = at
                .as_array()?
                .iter()
                .find(|e| entry_matches(e, step.schema, &step.keys))?;
        }
    }
    Some(at)
}

/// Trädet utan tillståndsdata (`config`) eller bara med den (plus nycklarna).
pub fn filter_content(schema: &'static Schema, v: &Value, config: bool) -> Option<Value> {
    match v {
        Value::Array(list) if matches!(schema.kind, Kind::List(_)) => {
            let out: Vec<Value> = list
                .iter()
                .filter_map(|e| filter_content(schema, e, config))
                .collect();
            (!out.is_empty()).then_some(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            let mut wanted = config;
            for (k, v) in map {
                let Some(child) = schema.child(k) else {
                    continue;
                };
                if schema.keys().contains(&child.name) {
                    out.insert(k.clone(), v.clone());
                    continue;
                }
                let kept = match (config, child.config, child.kind) {
                    (true, false, _) => None,
                    (true, true, Kind::Container | Kind::List(_)) => filter_content(child, v, config),
                    (true, true, _) => Some(v.clone()),
                    (false, false, _) => Some(v.clone()),
                    (false, true, Kind::Container | Kind::List(_)) => filter_content(child, v, config),
                    (false, true, _) => None,
                };
                if let Some(kept) = kept {
                    wanted = true;
                    out.insert(k.clone(), kept);
                }
            }
            (wanted || schema.name.is_empty()).then_some(Value::Object(out))
        }
        other => Some(other.clone()),
    }
}
