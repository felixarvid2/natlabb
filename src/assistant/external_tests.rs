//! Varje verktyg som en extern klient har, hela vägen genom MCP-servern och
//! styrsocketen, med en hemlighet i varje fält: ingen får komma fram.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use super::mask::{self, tests::lab_with_secrets};
use crate::control::{self, ControlServer, Origin, Response};

/// Argument som passar alla verktyg.
fn args() -> Value {
    json!({"device": "db", "from": "a", "to": "b", "iface": "eth0", "reason": "prov", "user": "a", "app": "bild",
        "edits": [{"op": "auto_address"}], "command": "ip -br addr", "action": "start",
        "format": "containerlab", "name": "bild", "plc": "db", "register": "auto", "value": 1, "a": "bild", "faults": ["switch sw"], "between": ["a,b"],
        "configs": [{"config": "hostname r1\n"}], "nets": "10.10.0.0/16"})
}

#[test]
fn inget_verktyg_lamnar_ut_hemligheter() {
    let _g = control::test_env_lock();
    let dir = std::env::temp_dir().join(format!("natlabb-mask-{}", std::process::id()));
    // SAFETY: testerna som rör variabeln håller samma lås.
    unsafe { std::env::set_var(control::SOCKET_ENV, dir.join("s.sock")) };
    let (t, planted) = lab_with_secrets();
    let server = ControlServer::start().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let all = planted.clone();
    // Programmet i värsta fallet: allt hemligt står i både text och data.
    let app = std::thread::spawn(move || {
        let mut ok = true;
        let mut requests = 0;
        while !s2.load(Ordering::SeqCst) {
            for p in server.poll() {
                requests += 1;
                let Origin::External(slot) = &p.origin else {
                    panic!("inte extern")
                };
                *slot.lock().unwrap() = mask::secrets(&t);
                ok = !ok;
                p.reply(Response {
                    ok,
                    message: all.join("\n"),
                    data: json!({"topology": &t, "problems": &all,
                        "findings": [{"message": all.join(" "), "evidence": [&all]}]}),
                });
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        requests
    });

    let backend = |r: &control::Request| control::call(r, Duration::from_secs(20));
    let tools = crate::mcp::tools();
    let mut texts = 0;
    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        // Två gånger: ett lyckat och ett misslyckat svar.
        for _ in 0..2 {
            let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": args()}});
            let reply = crate::mcp::handle(&msg, &backend).unwrap();
            let text = reply["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: {reply}"))
                .to_string();
            for s in &planted {
                assert!(!text.contains(s.as_str()), "{name}: {s} i {text}");
            }
            texts += usize::from(text.contains(mask::HIDDEN));
        }
    }
    stop.store(true, Ordering::SeqCst);
    let requests = app.join().unwrap();
    // SAFETY: se ovan.
    unsafe { std::env::remove_var(control::SOCKET_ENV) };
    let _ = std::fs::remove_dir_all(dir);
    // Alla utom de tre som svarar utan programmet nådde det, och svaren kom fram.
    assert_eq!(requests, 2 * (tools.len() - 3));
    assert_eq!(texts, requests);
}
