//! Verktygen som motorerna anropar. Det är samma som `natlabb mcp` har
//! (`mcp::tools`), men svaren kommer från programmet självt, och allt som går
//! tillbaka till AI:n rensas från hemligheter.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::endpoint;
use super::mask;
use crate::control::{Request, Response};
use crate::model::Topology;

/// Programmets svar och de hemligheter som fanns i ritningen när det gavs.
pub struct ToolReply {
    pub response: Response,
    pub secrets: Vec<String>,
}

/// Programmets sida: utför en förfrågan och väntar på svaret.
pub type Host = Arc<dyn Fn(Request) -> ToolReply + Send + Sync>;

/// Tillägget till MCP-instruktionerna för assistenten i programmet.
pub const APP_INSTRUCTIONS: &str = "\
Du är den inbyggda assistenten i Nätlabb och pratar med användaren i en panel bredvid ritningen.
- Svara på användarens språk, svenska om inget annat framgår. Var kort och konkret.
- Ge enheter vettiga namn och adresser (t.ex. pc1, sw1, r1; 192.168.1.0/24) och kontrollera med natlabb_check efter ändringar.
- Dina ändringar hamnar bara i ritningen, även i läget Bygg direkt. Vill användaren ha nätet byggt eller provat: anropa natlabb_build först (programmet frågar användaren) och prova sedan. Kontrollera med ping och webbservrar med curl (natlabb_diagnose). Påstå aldrig att något fungerar utan att ha provat det i det byggda nätet.
- När du rättar ett fel, använd natlabb_propose_edits och säg varför.
- Hemligheter visas som [dold] eller [REDACTED]. Skriv aldrig tillbaka dem; utelämna fältet för att behålla det.
- Säger programmet nej (läget Bara läsa eller användaren sa nej), försök inte igen utan förklara vad du hade gjort.";

pub struct Tools {
    host: Host,
    /// Alla hemligheter som setts i samtalet, så att även borttagna stryks.
    seen: Mutex<BTreeSet<String>>,
}

impl Tools {
    pub fn new(host: Host) -> Tools {
        Tools {
            host,
            seen: Mutex::new(BTreeSet::new()),
        }
    }

    /// Bakändan till `mcp::handle`.
    pub fn call(&self, req: &Request) -> anyhow::Result<Response> {
        // Utan sekretessregler skickas ingenting.
        let redactor = endpoint::redactor().map_err(anyhow::Error::msg)?;
        if let Request::Edit { edits } | Request::ProposeEdits { edits, .. } = req {
            mask::refuse_hidden(edits).map_err(anyhow::Error::msg)?;
        }
        let ToolReply {
            mut response,
            secrets,
        } = (self.host)(req.clone());
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.extend(secrets);
        // Ritningen: töm fälten innan något annat.
        if let Some(t) = response.data.get_mut("topology") {
            match serde_json::from_value::<Topology>(t.clone()) {
                Ok(mut topo) => {
                    seen.extend(mask::secrets(&topo));
                    mask::topology(&mut topo);
                    *t = serde_json::to_value(topo)?;
                }
                // Hellre ingen ritning än en orensad.
                Err(_) => *t = Value::Null,
            }
        }
        let known: Vec<String> = seen.iter().cloned().collect();
        drop(seen);
        response.message = mask::text(&response.message, &known, &redactor);
        mask::json(&mut response.data, &known, &redactor);
        Ok(response)
    }

    /// Kör ett verktyg och ger (text, misslyckades).
    pub fn run(&self, name: &str, args: &Value) -> (String, bool) {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        let reply = crate::mcp::handle(&msg, &|r| self.call(r)).unwrap_or_default();
        match reply.get("result") {
            Some(r) => (
                r["content"][0]["text"].as_str().unwrap_or_default().to_string(),
                r["isError"].as_bool().unwrap_or(false),
            ),
            None => (
                reply["error"]["message"].as_str().unwrap_or("fel").to_string(),
                true,
            ),
        }
    }
}

/// Verktygsnamnet utan goose:s tillägg: `natlabb__natlabb_edit` -> `natlabb_edit`.
pub fn short_name(name: &str) -> &str {
    name.strip_prefix("natlabb__").unwrap_or(name)
}

/// En lugn rad om vad AI:n gör, på vanlig svenska.
pub fn label(name: &str, args: &Value) -> String {
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or_default();
    let dev = s("device");
    let at = |base: &str| {
        if dev.is_empty() {
            base.to_string()
        } else {
            format!("{base} i {dev}")
        }
    };
    match short_name(name) {
        "natlabb_get_network" => "Läser ritningen".into(),
        "natlabb_list_device_kinds" => "Läser enhetstyperna".into(),
        "natlabb_list_templates" => "Läser mallarna".into(),
        "natlabb_list_vm_images" => "Läser VM-avbilderna".into(),
        "natlabb_edit" => "Ritar".into(),
        "natlabb_propose_edits" => "Föreslår ändringar".into(),
        "natlabb_routes" => at("Läser routingtabellen"),
        "natlabb_mac_table" => at("Läser MAC-tabellen"),
        "natlabb_neighbors" => at("Läser ARP-tabellen"),
        "natlabb_trace_path" => format!("Följer vägen från {} till {}", s("from"), s("to")),
        "natlabb_troubleshoot" if dev.is_empty() => "Letar efter fel".into(),
        "natlabb_troubleshoot" => format!("Letar efter fel kring {dev}"),
        "natlabb_reset_port" => format!("Återställer porten {} i {dev}", s("iface")),
        "natlabb_check" => "Kontrollerar ritningen".into(),
        "natlabb_build" => "Bygger nätet".into(),
        "natlabb_teardown" => "River nätet".into(),
        "natlabb_diagnose" => format!("Kör {} i {dev}", s("command")),
        "natlabb_start_vm" => format!("Startar {dev}"),
        "natlabb_speedtest" => format!("Mäter hastigheten från {} till {}", s("from"), s("to")),
        "natlabb_azure_status" => "Kontrollerar Azure".into(),
        "natlabb_azure_list_vms" => "Listar VM:ar i Azure".into(),
        "natlabb_azure_connect" => format!("Ansluter {dev} till Azure"),
        "natlabb_azure_disconnect" => format!("Kopplar från {dev} i Azure"),
        "natlabb_azure_power" => format!("Startar eller stänger av VM:en bakom {dev}"),
        "natlabb_list_containers" => "Listar containrar".into(),
        "natlabb_export" => format!("Exporterar ritningen ({})", s("format")),
        "natlabb_snapshot_save" => format!("Sparar ögonblicksbilden {}", s("name")),
        "natlabb_snapshot_list" => "Listar ögonblicksbilderna".into(),
        "natlabb_snapshot_diff" => format!("Jämför med ögonblicksbilden {}", s("a")),
        "natlabb_snapshot_restore" => format!("Återställer ögonblicksbilden {}", s("name")),
        other => format!("Kör {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::mask::tests::lab_with_secrets;

    pub(crate) fn host(t: Topology) -> (Arc<Tools>, Arc<Mutex<Vec<Request>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let host: Host = Arc::new(move |req: Request| {
            log.lock().unwrap().push(req.clone());
            let secrets = mask::secrets(&t);
            let message = match req {
                // En diagnos kan råka skriva ut vad som helst.
                Request::Diagnose { .. } => secrets.join("\n"),
                _ => "ok".into(),
            };
            let data = match req {
                Request::GetNetwork => json!({"topology": &t, "problems": [secrets.join(" ")]}),
                _ => Value::Null,
            };
            ToolReply {
                response: Response {
                    ok: true,
                    message,
                    data,
                },
                secrets,
            }
        });
        (Arc::new(Tools::new(host)), seen)
    }

    #[test]
    fn inga_hemligheter_i_verktygssvaren() {
        let (t, planted) = lab_with_secrets();
        let (tools, _) = host(t);
        let (net, err) = tools.run("natlabb_get_network", &json!({}));
        assert!(!err, "{net}");
        let (diag, _) = tools.run(
            "natlabb_diagnose",
            &json!({"device": "db", "command": "ip -br addr"}),
        );
        for s in &planted {
            assert!(!net.contains(s.as_str()), "{s} i nätet");
            assert!(!diag.contains(s.as_str()), "{s} i diagnosen");
        }
        assert!(net.contains(mask::HIDDEN) && net.contains("10.0.0.99"));
    }

    #[test]
    fn dolt_nekas_och_nar_aldrig_programmet() {
        let (tools, seen) = host(Topology::default());
        let (text, err) = tools.run(
            "natlabb_edit",
            &json!({"edits": [{"op": "set_device", "name": "a", "service_db_password": "[dold]"}]}),
        );
        assert!(err && text.contains("[dold]"), "{text}");
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn etiketter() {
        assert_eq!(label("natlabb__natlabb_edit", &json!({})), "Ritar");
        assert_eq!(
            label("natlabb_routes", &json!({"device": "r1"})),
            "Läser routingtabellen i r1"
        );
        for t in crate::mcp::tools() {
            let name = t["name"].as_str().unwrap();
            assert!(!label(name, &json!({})).starts_with("Kör natlabb"), "{name}");
        }
    }
}
