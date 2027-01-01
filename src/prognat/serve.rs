//! Förbindelserna till RESTCONF och gNMI: gränser, TLS och HTTP/1.1. Körs i
//! SSH-serverns tråd; själva begäran behandlas i en egen tråd, eftersom
//! ändringar får ta tid.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, rustls};

use super::restconf::{self, Request, Response};
use crate::model::NodeId;
use crate::ssh::server::{Broker, DeviceCfg, Incoming, REJECT_WAIT};

/// Förbindelser på en gång till en tjänst, och från en och samma adress.
const CONNECTIONS_MAX: usize = 32;
const PER_ADDRESS: usize = 16;
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
/// Så länge får en förbindelse vara tyst, och så länge finns den.
const IDLE: Duration = Duration::from_secs(30);
const LIFETIME: Duration = Duration::from_secs(600);
const REQUESTS_MAX: usize = 100;
const HEAD_MAX: usize = 16 * 1024;
pub const BODY_MAX: usize = 256 * 1024;

pub struct Service {
    pub(super) broker: Arc<Broker>,
    pub(super) node: NodeId,
    pub(super) cfg: watch::Receiver<Option<Arc<DeviceCfg>>>,
    tls: Arc<rustls::ServerConfig>,
    gnmi: bool,
    open: Mutex<Vec<IpAddr>>,
}

/// En plats bland förbindelserna.
struct Slot {
    service: Arc<Service>,
    from: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.service.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = open.iter().position(|a| *a == self.from) {
            open.swap_remove(i);
        }
    }
}

impl Service {
    pub fn new(
        broker: Arc<Broker>,
        node: NodeId,
        cfg: watch::Receiver<Option<Arc<DeviceCfg>>>,
        tls: Arc<rustls::ServerConfig>,
        gnmi: bool,
    ) -> Arc<Service> {
        let mut tls = (*tls).clone();
        tls.alpn_protocols = vec![if gnmi {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        Arc::new(Service {
            broker,
            node,
            cfg,
            tls: Arc::new(tls),
            gnmi,
            open: Mutex::default(),
        })
    }

    /// Är tjänsten fortfarande på?
    pub(super) fn enabled(&self) -> bool {
        self.cfg
            .borrow()
            .as_deref()
            .is_some_and(|c| if self.gnmi { c.gnmi } else { c.restconf })
    }

    pub(crate) fn accept(self: &Arc<Self>, stream: Incoming, from: IpAddr) {
        {
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            if open.len() >= CONNECTIONS_MAX || open.iter().filter(|a| **a == from).count() >= PER_ADDRESS {
                return;
            }
            open.push(from);
        }
        let slot = Slot {
            service: self.clone(),
            from,
        };
        match stream {
            Incoming::Relay(s) => drop(tokio::spawn(run(slot, s))),
            Incoming::Local(s) => drop(tokio::spawn(run(slot, s))),
        }
    }
}

async fn run<S>(slot: Slot, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = slot.service.clone();
    let from = slot.from;
    let acceptor = TlsAcceptor::from(service.tls.clone());
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_WAIT, acceptor.accept(stream)).await else {
        return;
    };
    let mut cfg = service.cfg.clone();
    let talk = async {
        if service.gnmi {
            super::gnmi::connection(service.clone(), tls, from).await;
        } else {
            http(&service, tls, from).await;
        }
    };
    // Stängs tjänsten av bryts förbindelsen.
    let off = async {
        loop {
            if !service.enabled() || cfg.changed().await.is_err() {
                break;
            }
        }
    };
    let limit = if service.gnmi {
        super::gnmi::LIFETIME
    } else {
        LIFETIME
    };
    let _ = tokio::time::timeout(limit, async {
        tokio::select! {
            () = talk => {}
            () = off => {}
        }
    })
    .await;
}

/// Läser en begäran. `None` stänger förbindelsen.
async fn request<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> Option<Result<Request, u16>> {
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > HEAD_MAX {
            return Some(Err(431));
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let (request, length) = match parse_head(&buf[..head_end]) {
        Ok(x) => x,
        Err(status) => return Some(Err(status)),
    };
    while buf.len() < head_end + length {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[head_end..head_end + length].to_vec();
    buf.drain(..head_end + length);
    Some(Ok(Request { body, ..request }))
}

/// Begäran utan innehåll, och innehållets längd.
pub fn parse_head(head: &[u8]) -> Result<(Request, usize), u16> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(400),
    }
    let mut out = Request {
        method: parsed.method.ok_or(400u16)?.to_string(),
        target: parsed.path.ok_or(400u16)?.to_string(),
        authorization: None,
        host: String::new(),
        close: parsed.version == Some(0),
        body: Vec::new(),
    };
    let mut length = None;
    for h in parsed.headers.iter() {
        let value = std::str::from_utf8(h.value).map_err(|_| 400u16)?.trim();
        match h.name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let n: usize = value.parse().map_err(|_| 400u16)?;
                if length.replace(n).is_some_and(|old| old != n) {
                    return Err(400);
                }
            }
            "transfer-encoding" => return Err(411),
            "authorization" => out.authorization = Some(value.to_string()),
            "host" => out.host = value.to_string(),
            "connection" => out.close = value.eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    let length = length.unwrap_or(0);
    if length > BODY_MAX {
        return Err(413);
    }
    Ok((out, length))
}

async fn http<S: AsyncRead + AsyncWrite + Unpin>(service: &Arc<Service>, mut stream: S, from: IpAddr) {
    let mut buf = Vec::new();
    for _ in 0..REQUESTS_MAX {
        let Ok(Some(read)) = tokio::time::timeout(IDLE, request(&mut stream, &mut buf)).await else {
            break;
        };
        if !service.enabled() {
            break;
        }
        let (response, close) = match read {
            Err(status) => (Response::empty(status), true),
            Ok(request) => {
                let close = request.close;
                let broker = service.broker.clone();
                let node = service.node;
                let work = move || restconf::handle(&broker, node, from, &request);
                let Ok(response) = tokio::task::spawn_blocking(work).await else {
                    break;
                };
                let failed = response.status == 401;
                if failed {
                    tokio::time::sleep(REJECT_WAIT).await;
                }
                (response, close || failed)
            }
        };
        let bytes = response.bytes(close);
        let sent = tokio::time::timeout(IDLE, async {
            stream.write_all(&bytes).await?;
            stream.flush().await
        })
        .await;
        if !matches!(sent, Ok(Ok(()))) || close {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.shutdown()).await;
}
