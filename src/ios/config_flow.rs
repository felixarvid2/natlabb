//! `ip flow-export ...` och `ip flow ingress`: flödesexporten, i den klassiska
//! NetFlow-formen.

use super::*;
use crate::model::FlowExport;

/// Portar och versioner: insamlaren lyssnar alltid på 2055.
fn put(e: &Env, settings: Value) -> R {
    set_device(e, "flow_export", settings)
}

fn export<'a>(e: &'a Env<'_, '_>) -> Result<&'a FlowExport, String> {
    e.node()
        .flow_export
        .as_ref()
        .ok_or_else(|| "% Ange insamlaren först: ip flow-export destination <adress>".into())
}

pub(in crate::ios) fn destination(e: &mut Env, w: &[String]) -> R {
    // `destination <ip>` eller `destination <ip> <port>`.
    let mut words = w.iter().skip_while(|x| x.parse::<Ipv4Addr>().is_err());
    let ip = words.next().ok_or("% Ange en IPv4-adress.")?;
    if let Some(port) = words.next()
        && num::<u16>(port)? != crate::flode::NETFLOW_PORT
    {
        return Err("% Insamlaren lyssnar på UDP 2055.".into());
    }
    put(e, json!({"collector": ip}))
}

pub(in crate::ios) fn no_destination(e: &mut Env, _: &[String]) -> R {
    if e.node().flow_export.is_none() {
        return text("");
    }
    put(e, json!({"collector": ""}))
}

pub(in crate::ios) fn version(e: &mut Env, w: &[String]) -> R {
    export(e)?;
    let version = match last(w) {
        "9" => "v9",
        "10" | "ipfix" => "ipfix",
        _ => return Err("% Version 9 eller 10 (ipfix). Version 5 stöds inte.".into()),
    };
    put(e, json!({"version": version}))
}

pub(in crate::ios) fn ingress(e: &mut Env, _: &[String]) -> R {
    let name = current(e)?;
    let mut list = export(e)?.interfaces.clone();
    // En tom lista mäter redan alla: det första kommandot väljer bara den här.
    if !list.contains(&name) {
        list.push(name);
    }
    put(e, json!({"interfaces": list}))
}

pub(in crate::ios) fn no_ingress(e: &mut Env, _: &[String]) -> R {
    let name = current(e)?;
    let f = export(e)?.clone();
    let mut list = crate::flode::interfaces(e.ctx.topo, e.node(), &f);
    list.retain(|i| *i != name);
    if list.is_empty() {
        return Err(
            "% Minst ett gränssnitt måste mätas. Ta bort exporten med no ip flow-export destination.".into(),
        );
    }
    put(e, json!({"interfaces": list}))
}
