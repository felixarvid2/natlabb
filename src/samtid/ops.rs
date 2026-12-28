//! Skillnaden mellan två ritningar som operationer, i JSON-form: noder och kablar känns igen på id,
//! övriga fält med en sökväg. Objekt jämförs djupt, listor är ett värde.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::model::Topology;

/// En lista av objekt med id.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Coll {
    Nodes,
    Links,
}

impl Coll {
    pub const ALL: [Coll; 2] = [Coll::Nodes, Coll::Links];

    pub fn key(self) -> &'static str {
        match self {
            Coll::Nodes => "nodes",
            Coll::Links => "links",
        }
    }
}

/// Vad ett fält hör till: ritningen själv, en enhet eller en kabel.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Obj {
    Lab,
    Item(Coll, u32),
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "lowercase", tag = "o")]
pub enum Op {
    Add {
        coll: Coll,
        value: Value,
    },
    Remove {
        coll: Coll,
        id: u32,
    },
    /// `value: None` tar bort fältet (det får sitt standardvärde).
    Set {
        obj: Obj,
        path: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<Value>,
    },
}

/// En operation med värdet före, så att den kan backas utan att skriva över andras ändringar.
#[derive(Clone, PartialEq, Debug)]
pub struct Change {
    pub op: Op,
    /// `Set`: fältets värde före. `Remove`: objektet. `Add`: inget.
    pub before: Option<Value>,
}

/// Ritningen som dokument: sorterad på id, så att två deltagare får samma form.
pub fn doc(t: &Topology) -> Value {
    let mut v = serde_json::to_value(t).unwrap_or(Value::Null);
    canon(&mut v);
    v
}

fn canon(v: &mut Value) {
    for c in Coll::ALL {
        if let Some(Value::Array(a)) = v.get_mut(c.key()) {
            a.sort_by_key(id_of);
        }
    }
}

/// Tillbaka till en ritning. `next_id` är deltagarens egen och hör inte till dokumentet.
pub fn topology(doc: &Value) -> Result<Topology, String> {
    Topology::deserialize(doc).map_err(|e| e.to_string())
}

pub fn id_of(v: &Value) -> u32 {
    v.get("id").and_then(Value::as_u64).unwrap_or(0) as u32
}

pub fn items(doc: &Value, coll: Coll) -> &[Value] {
    doc.get(coll.key())
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub fn item(doc: &Value, coll: Coll, id: u32) -> Option<&Value> {
    items(doc, coll).iter().find(|v| id_of(v) == id)
}

/// En uppräkning med data (`{"Access": 10}`) är ett enda värde.
fn atomic(o: &Map<String, Value>) -> bool {
    o.len() == 1 && o.keys().all(|k| k.starts_with(|c: char| c.is_ascii_uppercase()))
}

fn walk(obj: Obj, path: &mut Vec<String>, old: Option<&Value>, new: Option<&Value>, out: &mut Vec<Change>) {
    if old == new {
        return;
    }
    if let (Some(Value::Object(a)), Some(Value::Object(b))) = (old, new)
        && !atomic(a)
        && !atomic(b)
    {
        let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for k in keys {
            path.push(k.clone());
            walk(obj, path, a.get(k), b.get(k), out);
            path.pop();
        }
        return;
    }
    out.push(Change {
        op: Op::Set {
            obj,
            path: path.clone(),
            value: new.cloned(),
        },
        before: old.cloned(),
    });
}

/// Vad som ska göras för att `old` ska bli `new`. `next_id` räknas inte.
pub fn diff(old: &Value, new: &Value) -> Vec<Change> {
    let mut out = Vec::new();
    let mut added = Vec::new();
    // Först borttagningar (kablar före enheter), sedan ändringar, sist nya (enheter före kablar).
    for c in [Coll::Links, Coll::Nodes] {
        for o in items(old, c) {
            if item(new, c, id_of(o)).is_none() {
                out.push(Change {
                    op: Op::Remove {
                        coll: c,
                        id: id_of(o),
                    },
                    before: Some(o.clone()),
                });
            }
        }
    }
    let keys: std::collections::BTreeSet<&String> = [old, new]
        .iter()
        .filter_map(|v| v.as_object())
        .flat_map(Map::keys)
        .collect();
    for k in keys {
        if k == "nodes" || k == "links" || k == "next_id" {
            continue;
        }
        walk(Obj::Lab, &mut vec![k.clone()], old.get(k), new.get(k), &mut out);
    }
    for c in Coll::ALL {
        for n in items(new, c) {
            let id = id_of(n);
            match item(old, c, id) {
                Some(o) => walk(Obj::Item(c, id), &mut Vec::new(), Some(o), Some(n), &mut out),
                None => added.push(Change {
                    op: Op::Add {
                        coll: c,
                        value: n.clone(),
                    },
                    before: None,
                }),
            }
        }
    }
    out.extend(added);
    out
}

fn target(doc: &mut Value, obj: Obj) -> Option<&mut Value> {
    match obj {
        Obj::Lab => Some(doc),
        Obj::Item(c, id) => doc
            .get_mut(c.key())?
            .as_array_mut()?
            .iter_mut()
            .find(|v| id_of(v) == id),
    }
}

/// Värdet vid `path`, om det finns.
pub fn get<'a>(doc: &'a Value, obj: Obj, path: &[String]) -> Option<&'a Value> {
    let mut v = match obj {
        Obj::Lab => doc,
        Obj::Item(c, id) => item(doc, c, id)?,
    };
    for k in path {
        v = v.get(k)?;
    }
    Some(v)
}

/// Längsta sökväg, längsta led i den och djupaste värde i en operation. Allt från motparten
/// prövas: ett led blir ett objekt, och ett djupt träd spränger stacken.
pub const MAX_PATH: usize = 12;
pub const MAX_KEY: usize = 200;
pub const MAX_DEPTH: usize = 24;

fn shallow(v: &Value, left: usize) -> bool {
    match v {
        Value::Array(a) => left > 0 && a.iter().all(|x| shallow(x, left - 1)),
        Value::Object(o) => left > 0 && o.iter().all(|(k, x)| k.len() <= MAX_KEY && shallow(x, left - 1)),
        _ => true,
    }
}

/// Håller operationen sig inom gränserna?
pub fn bounded(op: &Op) -> bool {
    match op {
        Op::Add { value, .. } => shallow(value, MAX_DEPTH),
        Op::Remove { .. } => true,
        Op::Set { path, value, .. } => {
            path.len() <= MAX_PATH
                && path.iter().all(|k| k.len() <= MAX_KEY)
                && value.as_ref().is_none_or(|v| shallow(v, MAX_DEPTH))
        }
    }
}

/// En enhet eller kabel så som ritningen själv skriver den. serde läser en struct även ur en
/// lista, så inget från motparten får prövas innan det har fått den här formen.
pub fn canonical_item(coll: Coll, v: &Value) -> Result<Value, String> {
    let out = match coll {
        Coll::Nodes => crate::model::Node::deserialize(v).and_then(serde_json::to_value),
        Coll::Links => crate::model::Link::deserialize(v).and_then(serde_json::to_value),
    };
    out.map_err(|e| e.to_string())
}

/// Tillämpar en operation. `false` = den går inte (objektet är borta, id finns redan, kabeln saknar enhet).
/// En borttagen enhet tar med sig sina kablar.
pub fn apply(doc: &mut Value, op: &Op) -> bool {
    if !bounded(op) {
        return false;
    }
    match op {
        Op::Add { coll, value } => {
            if !value.is_object() || item(doc, *coll, id_of(value)).is_some() {
                return false;
            }
            if *coll == Coll::Links && !link_ends_exist(doc, value) {
                return false;
            }
            let Some(o) = doc.as_object_mut() else {
                return false;
            };
            let Some(a) = o
                .entry(coll.key())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
            else {
                return false;
            };
            let at = a.partition_point(|v| id_of(v) < id_of(value));
            a.insert(at, value.clone());
            true
        }
        Op::Remove { coll, id } => {
            let Some(a) = doc.get_mut(coll.key()).and_then(Value::as_array_mut) else {
                return false;
            };
            let n = a.len();
            a.retain(|v| id_of(v) != *id);
            let gone = a.len() != n;
            if gone && *coll == Coll::Nodes {
                let id = u64::from(*id);
                if let Some(l) = doc.get_mut("links").and_then(Value::as_array_mut) {
                    l.retain(|v| {
                        ["a", "b"]
                            .iter()
                            .all(|e| v.pointer(&format!("/{e}/node")).and_then(Value::as_u64) != Some(id))
                    });
                }
            }
            gone
        }
        Op::Set { obj, path, value } => {
            let Some((last, parents)) = path.split_last() else {
                return false;
            };
            // Id, listorna och räknaren ändras aldrig med `Set`.
            let fixed = |k: &str| k == "nodes" || k == "links" || k == "next_id";
            if (*obj == Obj::Lab && fixed(&path[0])) || (*obj != Obj::Lab && path[0] == "id") {
                return false;
            }
            let Some(mut v) = target(doc, *obj) else {
                return false;
            };
            for k in parents {
                let Some(o) = v.as_object_mut() else {
                    return false;
                };
                v = o.entry(k.clone()).or_insert_with(|| Value::Object(Map::new()));
            }
            let Some(o) = v.as_object_mut() else {
                return false;
            };
            match value {
                Some(x) => {
                    o.insert(last.clone(), x.clone());
                }
                None => {
                    o.remove(last);
                }
            }
            true
        }
    }
}

fn link_ends_exist(doc: &Value, link: &Value) -> bool {
    ["a", "b"].iter().all(|e| {
        link.pointer(&format!("/{e}/node"))
            .and_then(Value::as_u64)
            .is_some_and(|id| item(doc, Coll::Nodes, id as u32).is_some())
    })
}

/// Operationen som backar `c`, bara om ingen annan har ändrat samma sak sedan dess.
/// `None` = det går inte utan att skriva över en senare ändring.
pub fn invert(doc: &Value, c: &Change) -> Option<Change> {
    match &c.op {
        Op::Set { obj, path, value } => {
            if get(doc, *obj, path) != value.as_ref() {
                return None;
            }
            if matches!(obj, Obj::Item(co, id) if item(doc, *co, *id).is_none()) {
                return None;
            }
            Some(Change {
                op: Op::Set {
                    obj: *obj,
                    path: path.clone(),
                    value: c.before.clone(),
                },
                before: value.clone(),
            })
        }
        Op::Add { coll, value } => {
            let id = id_of(value);
            if item(doc, *coll, id) != Some(value) {
                return None;
            }
            // En annans kabel till enheten får inte försvinna.
            if *coll == Coll::Nodes
                && items(doc, Coll::Links).iter().any(|l| {
                    ["a", "b"].iter().any(|e| {
                        l.pointer(&format!("/{e}/node")).and_then(Value::as_u64) == Some(u64::from(id))
                    })
                })
            {
                return None;
            }
            Some(Change {
                op: Op::Remove { coll: *coll, id },
                before: Some(value.clone()),
            })
        }
        Op::Remove { coll, id } => {
            if item(doc, *coll, *id).is_some() {
                return None;
            }
            let v = c.before.clone()?;
            if *coll == Coll::Links && !link_ends_exist(doc, &v) {
                return None;
            }
            Some(Change {
                op: Op::Add {
                    coll: *coll,
                    value: v,
                },
                before: None,
            })
        }
    }
}

/// Backar en grupp ändringar (senaste först). Ger det som backades, för gör om, och antalet som
/// hoppades över för att någon annan hunnit ändra.
pub fn revert(doc: &mut Value, group: &[Change]) -> (Vec<Change>, usize) {
    let mut done = Vec::new();
    let mut skipped = 0;
    for c in group.iter().rev() {
        match invert(doc, c) {
            Some(i) if apply(doc, &i.op) => done.push(i),
            _ => skipped += 1,
        }
    }
    (done, skipped)
}
