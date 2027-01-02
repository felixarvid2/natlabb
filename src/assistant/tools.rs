//! Verktygen som motorerna anropar. Det är samma som `natlabb mcp` har
//! (`mcp::tools`), men svaren kommer från programmet självt, och allt som går
//! tillbaka till AI:n rensas från hemligheter.

use std::sync::Arc;

use serde_json::{Value, json};

use super::endpoint;
use super::mask;
use super::tutor;
use crate::control::{Request, Response};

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
    masker: mask::Masker,
    /// Handledarläget: bara läsa och prova, och svaren säger inte vad som är fel.
    tutor: bool,
}

impl Tools {
    pub fn new(host: Host) -> Tools {
        Tools {
            host,
            masker: mask::Masker::default(),
            tutor: false,
        }
    }

    pub fn tutor(mut self, on: bool) -> Tools {
        self.tutor = on;
        self
    }

    pub fn is_tutor(&self) -> bool {
        self.tutor
    }

    /// Verktygen den här motorn får.
    pub fn list(&self) -> Vec<Value> {
        if self.tutor {
            tutor::tools()
        } else {
            crate::mcp::tools()
        }
    }

    /// Ett MCP-meddelande mot de här verktygen.
    pub fn handle(&self, msg: &Value) -> Option<Value> {
        crate::mcp::handle_with(msg, &|r| self.call(r), &|| self.list())
    }

    /// Bakändan till `mcp::handle`.
    pub fn call(&self, req: &Request) -> anyhow::Result<Response> {
        // Utan sekretessregler skickas ingenting.
        let redactor = endpoint::redactor().map_err(anyhow::Error::msg)?;
        if self.tutor && !tutor::allows(req) {
            anyhow::bail!(tutor::REFUSED);
        }
        if let Request::Edit { edits } | Request::ProposeEdits { edits, .. } = req {
            mask::refuse_hidden(edits).map_err(anyhow::Error::msg)?;
        }
        let ToolReply {
            mut response,
            secrets,
        } = (self.host)(req.clone());
        self.masker.response(&mut response, secrets, &redactor)?;
        if self.tutor {
            tutor::filter(req, &mut response);
        }
        Ok(response)
    }

    /// Kör ett verktyg och ger (text, misslyckades).
    pub fn run(&self, name: &str, args: &Value) -> (String, bool) {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        let reply = self.handle(&msg).unwrap_or_default();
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
        "natlabb_address_plan" => "Gör en adressplan".into(),
        "natlabb_what_if" => "Räknar på vad som händer om något försvinner".into(),
        "natlabb_grade" => "Rättar din lösning".into(),
        "natlabb_build" => "Bygger nätet".into(),
        "natlabb_teardown" => "River nätet".into(),
        "natlabb_faulttest" => "Gör ett feltest".into(),
        "natlabb_diagnose" => format!("Kör {} i {dev}", s("command")),
        "natlabb_start_vm" => format!("Startar {dev}"),
        "natlabb_speedtest" => format!("Mäter hastigheten från {} till {}", s("from"), s("to")),
        "natlabb_multicast" => format!("Sänder multicast från {}", s("from")),
        "natlabb_traffic_start" => "Startar trafikgeneratorn".into(),
        "natlabb_traffic_stop" => "Stoppar trafikgeneratorn".into(),
        "natlabb_traffic_status" => "Läser av trafiken".into(),
        "natlabb_flows" => "Läser av flödena".into(),
        "natlabb_call_start" => format!("Ringer från {}", s("from")),
        "natlabb_get_calls" => "Läser av samtalen".into(),
        "natlabb_zero_trust" => "Läser av åtkomstgatewayen".into(),
        "natlabb_zero_trust_probe" => "Provar åtkomst".into(),
        "natlabb_waf" => "Läser av webbrandväggen".into(),
        "natlabb_waf_probe" => "Provar webbrandväggen".into(),
        "natlabb_dns_attempts" => "Läser av DNS-reglerna".into(),
        "natlabb_metrics" => "Läser av mätvärdena".into(),
        "natlabb_modbus" => "Läser av styrnätet".into(),
        "natlabb_modbus_write" => "Skriver till en styrenhet".into(),
        "natlabb_iot" => "Läser av IoT-enheterna".into(),
        "natlabb_iot_command" => "Skickar ett kommando till ett styrdon".into(),
        "natlabb_aws_status" => "Kontrollerar AWS".into(),
        "natlabb_aws_list_instances" => "Listar EC2-instanser".into(),
        "natlabb_aws_connect" => format!("Ansluter {dev} till AWS"),
        "natlabb_aws_disconnect" => format!("Kopplar från {dev} i AWS"),
        "natlabb_aws_power" => format!("Startar eller stänger av instansen bakom {dev}"),
        "natlabb_azure_status" => "Kontrollerar Azure".into(),
        "natlabb_azure_list_vms" => "Listar VM:ar i Azure".into(),
        "natlabb_azure_connect" => format!("Ansluter {dev} till Azure"),
        "natlabb_azure_disconnect" => format!("Kopplar från {dev} i Azure"),
        "natlabb_azure_power" => format!("Startar eller stänger av VM:en bakom {dev}"),
        "natlabb_list_containers" => "Listar containrar".into(),
        "natlabb_kubernetes" => "Läser Kubernetes".into(),
        "natlabb_sdwan" => "Läser SD-WAN".into(),
        "natlabb_test" => "Kör labbtesterna".into(),
        "natlabb_siem" => "Läser SIEM:et".into(),
        "natlabb_netbox" => "Läser NetBox".into(),
        "natlabb_export" => format!("Exporterar ritningen ({})", s("format")),
        "natlabb_import_config" => "Importerar konfiguration".into(),
        "natlabb_snapshot_save" => format!("Sparar ögonblicksbilden {}", s("name")),
        "natlabb_snapshot_list" => "Listar ögonblicksbilderna".into(),
        "natlabb_list_machines" => "Listar datorerna".into(),
        "natlabb_recording_list" => "Listar inspelningarna".into(),
        "natlabb_recording_show" => format!("Läser inspelningen {}", s("name")),
        "natlabb_recording_start" => "Börjar spela in".into(),
        "natlabb_recording_stop" => "Stoppar inspelningen".into(),
        "natlabb_snapshot_diff" => format!("Jämför med ögonblicksbilden {}", s("a")),
        "natlabb_snapshot_restore" => format!("Återställer ögonblicksbilden {}", s("name")),
        other => format!("Kör {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::mask::tests::lab_with_secrets;
    use crate::model::Topology;
    use std::sync::Mutex;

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
