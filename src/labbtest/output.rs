//! Utfallet som text, JSON, JUnit-XML och rader till labbrapporten.

use serde_json::json;

use super::state::Changes;
use super::{Outcome, Status};
use crate::export::xml_escape;
use crate::i18n::{tr, trf, trl};

/// Antal godkända, underkända och oprovade.
pub fn counts(results: &[Outcome]) -> (usize, usize, usize) {
    let n = |s| results.iter().filter(|r| r.status == s).count();
    (n(Status::Godkant), n(Status::Underkant), n(Status::Oprovat))
}

/// Utgångskoden: 0 allt godkänt, 1 något underkänt, 2 något gick inte att prova (eller inget
/// test alls).
pub fn exit_code(results: &[Outcome]) -> u8 {
    let (ok, failed, unknown) = counts(results);
    if failed > 0 {
        1
    } else if unknown > 0 || ok == 0 {
        2
    } else {
        0
    }
}

pub fn summary(results: &[Outcome]) -> String {
    let (ok, failed, unknown) = counts(results);
    trf(format!(
        "Godkända: {ok}, underkända: {failed}, gick inte att prova: {unknown}."
    ))
}

/// Raderna som `natlabb test` och AI:n läser.
pub fn lines(results: &[Outcome], changes: &Changes) -> Vec<String> {
    let mut out = Vec::new();
    for r in results {
        out.push(format!("[{}] {}: {}", r.id, tr(r.status.label()), trl(r.title())));
        for (what, part) in r.details() {
            let why = if part.why.is_empty() {
                String::new()
            } else {
                format!(" ({})", trl(&part.why))
            };
            out.push(format!("    {}: {}{why}", tr(what), tr(part.status.label())));
        }
    }
    for (label, list) in [
        ("Gick sönder sedan sist", &changes.broke),
        ("Fungerar igen", &changes.fixed),
    ] {
        for t in list {
            out.push(format!("{}: {}", tr(label), trl(t)));
        }
    }
    out.push(summary(results));
    out
}

pub fn json(results: &[Outcome], changes: &Changes) -> serde_json::Value {
    let (ok, failed, unknown) = counts(results);
    json!({
        "godkanda": ok,
        "underkanda": failed,
        "oprovade": unknown,
        "gick_sonder": changes.broke,
        "fungerar_igen": changes.fixed,
        "tester": translated(results),
    })
}

/// Texterna på programmets språk.
fn translated(results: &[Outcome]) -> Vec<Outcome> {
    let mut out = results.to_vec();
    for r in &mut out {
        r.text = trl(&r.text).into_owned();
        for p in std::iter::once(&mut r.drawing).chain(&mut r.net) {
            p.why = trl(&p.why).into_owned();
        }
    }
    out
}

/// JUnit-XML: underkänt är `failure`, gick inte att prova är `error`.
pub fn junit(suite: &str, results: &[Outcome]) -> String {
    let (_, failed, unknown) = counts(results);
    let esc = |s: &str| xml_escape(s);
    let suite = esc(suite);
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"{suite}\" tests=\"{}\" \
         failures=\"{failed}\" errors=\"{unknown}\">\n",
        results.len()
    );
    for r in results {
        let name = esc(&trl(r.title()));
        let why: Vec<String> = r
            .details()
            .iter()
            .map(|(w, p)| format!("{}: {} {}", tr(w), tr(p.status.label()), trl(&p.why)))
            .collect();
        let why = esc(&why.join("; "));
        match r.status {
            Status::Godkant if why.is_empty() => {
                out.push_str(&format!("  <testcase classname=\"{suite}\" name=\"{name}\"/>\n"));
            }
            // Vad som mättes följer med också för ett godkänt test.
            Status::Godkant => {
                out.push_str(&format!(
                    "  <testcase classname=\"{suite}\" name=\"{name}\">\n    <system-out>{why}</system-out>\n  </testcase>\n"
                ));
            }
            s => {
                let tag = if s == Status::Underkant {
                    "failure"
                } else {
                    "error"
                };
                out.push_str(&format!(
                    "  <testcase classname=\"{suite}\" name=\"{name}\">\n    <{tag} message=\"{why}\"/>\n  </testcase>\n"
                ));
            }
        }
    }
    out.push_str("</testsuite>\n");
    out
}
