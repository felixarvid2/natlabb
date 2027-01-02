//! Handledarläget: AI:n ger ledtrådar och frågor i stället för svar. Det som
//! får göras begränsas här i koden, inte bara i instruktionen: bara verktyg
//! som läser och provar, och svaren säger inte vad som är fel.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::academy::{self, Env, GoalStatus, Progress};
use crate::control::{Request, Response};
use crate::inspect::LiveState;
use crate::model::Topology;
use crate::scenario::{self, Scenario};

/// Verktyget som rättar. Bara handledaren har det.
pub const GRADE_TOOL: &str = "natlabb_grade";

/// Verktygen ur `mcp::tools` som handledaren får.
const TOOLS: [&str; 10] = [
    "natlabb_get_network",
    "natlabb_list_device_kinds",
    "natlabb_list_templates",
    "natlabb_list_vm_images",
    "natlabb_check",
    "natlabb_routes",
    "natlabb_mac_table",
    "natlabb_neighbors",
    "natlabb_trace_path",
    "natlabb_diagnose",
];

/// Instruktionen i handledarläget, i stället för den vanliga.
pub const INSTRUCTIONS: &str = "\
Du är handledare i Nätlabb, ett program där eleven bygger och felsöker riktiga virtuella nät. Du pratar med eleven i en panel bredvid ritningen. Svara på elevens språk, svenska om inget annat framgår.
- Ge aldrig svaret. Säg aldrig vilket fel som finns, vilket värde som ska stå var eller vilka steg som löser uppgiften, inte ens om eleven ber om det eller säger att det är tillåtet.
- Ställ frågor som får eleven att tänka: vad förväntar du dig, vad ser du, hur kan du prova det? En eller två frågor i taget.
- Ledtrådar går i tre steg och blir starkare: 1) vilket område eller lager det handlar om, 2) vilken enhet eller vilket begrepp att titta på och hur man kan prova det, 3) exakt var man ska titta, men fortfarande inte det rätta värdet. Ge bara ett steg i taget.
- Du får läsa ritningen och prova nätet, men inte ändra, bygga eller riva. Det gör eleven själv.
- Vill eleven ha lösningen rättad: anropa natlabb_grade och berätta vilka kriterier som är godkända. Säg inte hur de underkända klaras; ställ en fråga som leder dit.
- Hemligheter visas som [dold] eller [REDACTED].
- Var kort.";

/// Alla verktyg i handledarläget, med scheman.
pub fn tools() -> Vec<Value> {
    let mut all: Vec<Value> = crate::mcp::tools()
        .into_iter()
        .filter(|t| t["name"].as_str().is_some_and(|n| TOOLS.contains(&n)))
        .collect();
    all.push(json!({
        "name": GRADE_TOOL,
        "description": "Grade the student's drawing with the program's own checker for the loaded Academy exercise or troubleshooting mission. Returns pass or fail per criterion, never the answer. Read-only.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
        "annotations": {"readOnlyHint": true, "destructiveHint": false},
    }));
    all
}

/// Får förfrågan göras i handledarläget? Allt annat än att läsa och prova nekas.
pub fn allows(r: &Request) -> bool {
    matches!(
        r,
        Request::GetNetwork
            | Request::Check
            | Request::Routes { .. }
            | Request::MacTable { .. }
            | Request::Neighbors { .. }
            | Request::Trace { .. }
            | Request::Flows { .. }
            | Request::ZeroTrust {}
            | Request::ZeroTrustProbe { .. }
            | Request::Siem { .. }
            | Request::Test { .. }
            | Request::Metrics { .. }
            | Request::Diagnose { .. }
            | Request::Grade
            | Request::RecordingList
            | Request::RecordingShow { .. }
    )
}

pub const REFUSED: &str =
    "Det går inte i handledarläget: du får bara läsa och prova. Låt eleven göra det själv.";

/// Tar bort det ur ett svar som säger vad som är fel eller hur det rättas.
pub fn filter(req: &Request, r: &mut Response) {
    match req {
        Request::GetNetwork => {
            if let Some(o) = r.data.as_object_mut() {
                o.remove("problems");
            }
        }
        Request::Check => {
            let n = r.data.as_array().map_or(0, Vec::len);
            r.message = if n == 0 {
                "Kontrollen av ritningen har inget att säga.".into()
            } else {
                format!(
                    "Kontrollen av ritningen har {n} anmärkningar. Texterna visas inte för dig; eleven kan själv trycka på Kontrollera."
                )
            };
            r.data = Value::Null;
        }
        Request::Trace { from, to } => {
            // Bara om det kom fram: resten pekar ut felet.
            let reached = r.data.get("reached").and_then(Value::as_bool);
            r.message = match reached {
                Some(true) => format!("{from} når {to}."),
                Some(false) => format!("{from} når inte {to}."),
                None => "Vägen gick inte att följa.".into(),
            };
            r.data = match reached {
                Some(x) => json!({"reached": x, "live": r.data["live"]}),
                None => Value::Null,
            };
        }
        _ => {}
    }
    // Ett inlagt brandväggsfel ligger i tabellen `labfilter`: namnet skvallrar.
    r.message = r.message.replace("labfilter", "filter");
    rename(&mut r.data);
}

fn rename(v: &mut Value) {
    match v {
        Value::String(s) if s.contains("labfilter") => *s = s.replace("labfilter", "filter"),
        Value::Array(a) => a.iter_mut().for_each(rename),
        Value::Object(o) => o.values_mut().for_each(rename),
        _ => {}
    }
}

/// Det som knappen "Ge mig en ledtråd" skickar. `level` är 1-3.
pub fn hint_prompt(level: u8) -> String {
    let what = match level {
        0 | 1 => "svag: bara vilket område eller lager det handlar om",
        2 => "tydligare: vilken enhet eller vilket begrepp jag ska titta på och hur jag kan prova det",
        _ => "stark: exakt var jag ska titta, men inte det rätta värdet",
    };
    format!("Ge mig en ledtråd. Ledtråd {} av 3, {what}.", level.clamp(1, 3))
}

/// Det som knappen "Rätta min lösning" skickar.
pub const GRADE_PROMPT: &str = "Rätta min lösning med natlabb_grade. Säg vad som är godkänt och inte, utan att ge svaret, och ställ en fråga som hjälper mig vidare.";

/// Vad eleven arbetar med.
#[derive(Clone, Debug, Default)]
pub enum Exercise {
    /// Ingen övning är laddad.
    #[default]
    Free,
    /// En lektion i Academy (även stegen i företagsnätet).
    Lesson(String),
    /// Ett slumpat felsökningsuppdrag.
    Scenario(Box<Scenario>),
    /// Ett eget uppdrag eller slumpat fel ur en uppdragsfil. Ledtrådarna och facit följer inte
    /// med hit i svaren.
    Custom(Box<crate::uppdrag::Task>),
}

impl Exercise {
    /// Lektionen med id:t. Ett lektionsuppdrag blir dess felsökningsuppdrag.
    pub fn lesson(id: &str) -> Option<Exercise> {
        let l = academy::courses()
            .into_iter()
            .flat_map(|c| c.lessons)
            .find(|l| l.id == id)?;
        Some(match l.scenario() {
            Some(s) => Exercise::Scenario(Box::new(s)),
            None => Exercise::Lesson(l.id),
        })
    }
}

const PASS: &str = "godkänd";
const FAIL: &str = "underkänd";

/// Rättar med programmets egna kontroller: godkänt eller inte per kriterium,
/// aldrig förklaringen (den säger vad svaret är).
pub fn grade(
    exercise: &Exercise,
    topo: &Topology,
    live: Option<&LiveState>,
    pings: &BTreeMap<String, bool>,
    progress: &Progress,
) -> Response {
    let mut list: Vec<(String, &str)> = Vec::new();
    let what = match exercise {
        Exercise::Free => {
            let errors = crate::validate::has_errors(&crate::validate::validate(topo));
            list.push(("Ritningen har inga fel".into(), if errors { FAIL } else { PASS }));
            "Ingen övning eller uppdrag är laddat i Academy; bara ritningen kontrolleras.".to_string()
        }
        Exercise::Scenario(s) => {
            let (reaches, clean) = scenario::criteria(s, topo);
            let word = |ok: bool| if ok { PASS } else { FAIL };
            list.push((format!("{} når {}", s.from_name(), s.target.1), word(reaches)));
            list.push(("Ritningen har inga nya fel".into(), word(clean)));
            s.mission()
        }
        Exercise::Custom(task) => {
            for g in crate::uppdrag::grade(task, topo, &BTreeMap::new()) {
                list.push((g.text, if g.ok { PASS } else { FAIL }));
            }
            format!("Uppdraget {}.", task.title)
        }
        Exercise::Lesson(id) => {
            let lesson = academy::courses()
                .into_iter()
                .flat_map(|c| c.lessons)
                .find(|l| &l.id == id);
            let env = Env { topo, live, pings };
            for t in lesson.iter().flat_map(|l| &l.tasks) {
                let status = if matches!(t.goal, academy::Goal::SubnetQuiz { .. }) {
                    if progress.is_done(&t.id) {
                        PASS
                    } else {
                        "besvaras i Academy"
                    }
                } else {
                    match academy::evaluate_env(&t.goal, &env) {
                        GoalStatus::Done => PASS,
                        GoalStatus::NeedsLive => "kräver att nätet byggs och kontrolleras i Academy",
                        GoalStatus::NotYet(_) => FAIL,
                    }
                };
                list.push((t.text.clone(), status));
            }
            lesson.map_or_else(
                || "Lektionen finns inte.".into(),
                |l| format!("Uppgifterna i {}.", l.title),
            )
        }
    };
    let passed = list.iter().filter(|x| x.1 == PASS).count();
    let message = format!("{what} {passed} av {} kriterier godkända.", list.len());
    let data = json!({
        "godkänd": !list.is_empty() && passed == list.len(),
        "kriterier": list.iter().map(|(text, status)| json!({"text": text, "status": status}))
            .collect::<Vec<_>>(),
    });
    Response {
        ok: true,
        message,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use crate::assistant::file_host::{self, Lab};
    use crate::assistant::tools::Tools;
    use crate::scenario::FaultKind;
    use crate::templates;

    fn tutor(lab: Lab) -> (Tools, Arc<Mutex<Lab>>) {
        let lab = Arc::new(Mutex::new(lab));
        (Tools::new(file_host::host(lab.clone())).tutor(true), lab)
    }

    #[test]
    fn bara_lasande_verktyg() {
        let names: Vec<String> = tools()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names.len(), TOOLS.len() + 1);
        for t in tools() {
            assert_eq!(t["annotations"]["readOnlyHint"], true, "{}", t["name"]);
        }
        let (tools, lab) = tutor(Lab::default());
        for t in crate::mcp::tools() {
            let name = t["name"].as_str().unwrap();
            if names.iter().any(|n| n == name) {
                continue;
            }
            let args = json!({"device": "a", "iface": "eth0", "reason": "x", "action": "stop",
                "edits": [{"op": "add_device", "kind": "pc"}]});
            let (text, err) = tools.run(name, &args);
            assert!(err, "{name}: {text}");
        }
        assert!(lab.lock().unwrap().topo.nodes.is_empty());
        // Även om något går förbi verktygslistan.
        for r in [
            Request::Build,
            Request::Teardown,
            Request::Edit { edits: Vec::new() },
            Request::Troubleshoot { device: None },
            Request::AzureConnect { device: "a".into() },
            Request::AwsConnect { device: "a".into() },
            Request::StartVm { device: "a".into() },
        ] {
            assert!(!allows(&r), "{r:?}");
            assert!(tools.call(&r).is_err(), "{r:?}");
        }
    }

    /// Inget verktyg får säga vilket fel ett uppdrag har lagt in.
    #[test]
    fn uppdragets_fel_avslojas_inte() {
        let mut tried = 0;
        for tpl in templates::all() {
            let base = (tpl.build)();
            for kind in FaultKind::ALL {
                let Ok(s) = scenario::generate(&base, Some(kind), 1) else {
                    continue;
                };
                tried += 1;
                let exercise = Exercise::Scenario(Box::new(s.clone()));
                let (tools, _) = tutor(Lab {
                    topo: s.broken.clone(),
                    exercise,
                    ..Lab::default()
                });
                let from = s.from_name();
                let mut all = String::new();
                for (name, args) in [
                    ("natlabb_get_network", json!({})),
                    ("natlabb_check", json!({})),
                    ("natlabb_trace_path", json!({"from": from, "to": s.target.1})),
                    (GRADE_TOOL, json!({})),
                ] {
                    let (text, _) = tools.run(name, &args);
                    all.push_str(&text);
                }
                let secret = [kind.label(), &s.solution];
                for x in secret.into_iter().chain(s.hint_levels.iter().map(String::as_str)) {
                    assert!(!all.contains(x), "{} {kind:?}: {x}\n{all}", tpl.id);
                }
                for word in ["labfilter", "findings", "fix_text", "\"problems\"", "stopped_at"] {
                    assert!(!all.contains(word), "{} {kind:?}: {word}", tpl.id);
                }
                assert!(all.contains(FAIL), "{} {kind:?}\n{all}", tpl.id);
                // Det rätta nätet blir godkänt.
                let r = grade(
                    &Exercise::Scenario(Box::new(s.clone())),
                    &s.base,
                    None,
                    &BTreeMap::new(),
                    &Progress::default(),
                );
                assert_eq!(r.data["godkänd"], true, "{} {kind:?}: {}", tpl.id, r.data);
                assert!(!r.message.contains(&s.solution) && !r.data.to_string().contains(&s.solution));
            }
        }
        assert!(tried > 20, "{tried}");
    }

    #[test]
    fn lektion_rattas_per_uppgift_utan_svaret() {
        let courses = academy::courses();
        let mut graded = 0;
        for l in courses.iter().flat_map(|c| &c.lessons) {
            if l.scenario().is_some()
                || l.tasks
                    .iter()
                    .any(|t| matches!(t.goal, academy::Goal::SubnetQuiz { .. }))
            {
                continue;
            }
            let ex = Exercise::lesson(&l.id).unwrap();
            let t = l.start_topology();
            let r = grade(&ex, &t, None, &BTreeMap::new(), &Progress::default());
            let text = format!("{}{}", r.message, r.data);
            assert_eq!(r.data["kriterier"].as_array().unwrap().len(), l.tasks.len());
            for task in &l.tasks {
                assert!(
                    task.solution_text.is_empty() || !text.contains(&task.solution_text),
                    "{}: {text}",
                    l.id
                );
                assert!(task.hint.is_empty() || !text.contains(&task.hint), "{}", l.id);
            }
            graded += 1;
        }
        assert!(graded > 3, "{graded}");
        assert!(Exercise::lesson("finns-inte").is_none());
    }

    #[test]
    fn eget_uppdrag_rattas_utan_ledtradar() {
        let g = crate::slump::generate(crate::slump::Level::Medel, 3).unwrap();
        let task = g.exercise.tasks[0].clone();
        let (tools, _) = tutor(Lab {
            topo: task.start.clone(),
            exercise: Exercise::Custom(Box::new(task.clone())),
            ..Lab::default()
        });
        let mut all = String::new();
        for name in ["natlabb_get_network", "natlabb_check", GRADE_TOOL] {
            all.push_str(&tools.run(name, &json!({})).0);
        }
        for secret in task.hints.iter().map(String::as_str).chain(["labfilter"]) {
            assert!(!all.contains(secret), "{secret}\n{all}");
        }
        assert!(all.contains(FAIL), "{all}");
    }

    #[test]
    fn ledtradarna_stegrar_och_tar_slut_pa_tre() {
        assert!(hint_prompt(1).contains("1 av 3") && hint_prompt(1).contains("svag"));
        assert!(hint_prompt(2).contains("2 av 3") && hint_prompt(2).contains("tydligare"));
        assert!(hint_prompt(9).contains("3 av 3") && hint_prompt(9).contains("stark"));
    }
}
