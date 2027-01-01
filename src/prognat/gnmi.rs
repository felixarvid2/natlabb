//! gNMI över gRPC (HTTP/2 och TLS): `Capabilities`, `Get`, `Set` och
//! `Subscribe` (`ONCE` och `STREAM` med `SAMPLE`). Inloggningen är metadatan
//! `username` och `password`.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use super::gnmi_msg::{self as msg, Subscribe};
use super::schema;
use super::serve::{BODY_MAX, Service};
use super::service::Client;
use super::tree;
use super::{Error, Tag};
use crate::ssh::server::{ApiRefusal, ApiSession, Broker, REJECT_WAIT};

/// Så länge får en förbindelse finnas, och vara utan pågående anrop.
pub const LIFETIME: Duration = Duration::from_secs(3600);
const IDLE: Duration = Duration::from_secs(60);
const CALL_WAIT: Duration = Duration::from_secs(150);
const SEND_WAIT: Duration = Duration::from_secs(30);
const STREAMS_MAX: u32 = 8;
/// Så ofta får en prenumeration mäta.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

const OK: u32 = 0;
const INVALID_ARGUMENT: u32 = 3;
const DEADLINE_EXCEEDED: u32 = 4;
const NOT_FOUND: u32 = 5;
const ALREADY_EXISTS: u32 = 6;
const PERMISSION_DENIED: u32 = 7;
const RESOURCE_EXHAUSTED: u32 = 8;
const FAILED_PRECONDITION: u32 = 9;
const ABORTED: u32 = 10;
const UNIMPLEMENTED: u32 = 12;
const INTERNAL: u32 = 13;
const UNAUTHENTICATED: u32 = 16;

#[derive(Debug)]
struct Status(u32, String);

impl From<Error> for Status {
    fn from(e: Error) -> Status {
        let code = match e.tag {
            Tag::AccessDenied => PERMISSION_DENIED,
            Tag::InUse | Tag::LockDenied => ABORTED,
            Tag::DataExists => ALREADY_EXISTS,
            Tag::DataMissing => NOT_FOUND,
            Tag::NotSupported => UNIMPLEMENTED,
            Tag::TooBig => RESOURCE_EXHAUSTED,
            Tag::OperationFailed => FAILED_PRECONDITION,
            _ => INVALID_ARGUMENT,
        };
        Status(code, e.text())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// `grpc-message` procentkodas.
fn encode_message(s: &str) -> String {
    s.bytes()
        .take(300)
        .map(|b| {
            if (0x20..0x7f).contains(&b) && b != b'%' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub async fn connection<S>(service: Arc<Service>, stream: S, from: IpAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(STREAMS_MAX)
        .max_header_list_size(16 * 1024)
        .initial_window_size(BODY_MAX as u32);
    let shake = tokio::time::timeout(Duration::from_secs(10), builder.handshake::<_, Bytes>(stream));
    let Ok(Ok(mut h2)) = shake.await else {
        return;
    };
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let next = tokio::time::timeout(IDLE, h2.accept()).await;
        let (request, respond) = match next {
            Ok(Some(Ok(x))) => x,
            Ok(_) => break,
            Err(_) if active.load(Ordering::SeqCst) > 0 => continue,
            Err(_) => break,
        };
        active.fetch_add(1, Ordering::SeqCst);
        let (service, active) = (service.clone(), active.clone());
        tokio::spawn(async move {
            call(&service, from, request, respond).await;
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Nästa gRPC-meddelande i anropet.
async fn message(body: &mut RecvStream, buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Status> {
    loop {
        if let [compressed, a, b, c, d, rest @ ..] = buf.as_slice() {
            if *compressed != 0 {
                return Err(Status(UNIMPLEMENTED, "Komprimering stöds inte.".into()));
            }
            let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            if len > BODY_MAX {
                return Err(Status(RESOURCE_EXHAUSTED, "Meddelandet är för stort.".into()));
            }
            if rest.len() >= len {
                let out = rest[..len].to_vec();
                buf.drain(..5 + len);
                return Ok(Some(out));
            }
        }
        let Some(chunk) = body.data().await else {
            return Ok(None);
        };
        let chunk = chunk.map_err(|_| Status(INTERNAL, "Anropet avbröts.".into()))?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if buf.len() + chunk.len() > BODY_MAX + 5 {
            return Err(Status(RESOURCE_EXHAUSTED, "Meddelandet är för stort.".into()));
        }
        buf.extend_from_slice(chunk.chunk());
    }
}

/// Skickar ett meddelande i takt med att klienten tar emot.
async fn send(out: &mut SendStream<Bytes>, message: &[u8]) -> Result<(), ()> {
    let mut framed = vec![0u8];
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    let mut data = Bytes::from(framed);
    while !data.is_empty() {
        out.reserve_capacity(data.len());
        let ready = std::future::poll_fn(|cx| out.poll_capacity(cx));
        let n = match tokio::time::timeout(SEND_WAIT, ready).await {
            Ok(Some(Ok(n))) => n,
            _ => return Err(()),
        };
        let part = data.split_to(n.min(data.len()));
        out.send_data(part, false).map_err(|_| ())?;
    }
    Ok(())
}

fn headers() -> http::Response<()> {
    let mut r = http::Response::new(());
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    r
}

fn trailers(status: &Status) -> http::HeaderMap {
    let mut out = http::HeaderMap::new();
    out.insert("grpc-status", http::HeaderValue::from(status.0));
    if !status.1.is_empty()
        && let Ok(v) = http::HeaderValue::from_str(&encode_message(&status.1))
    {
        out.insert("grpc-message", v);
    }
    out
}

fn client<'a>(broker: &'a Broker, session: &ApiSession) -> Client<'a> {
    Client {
        host: broker,
        by: session.by.clone(),
        privilege: session.privilege,
        protocol: "gnmi",
    }
}

/// Kör det blockerande arbetet i en egen tråd.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Status> {
    match tokio::time::timeout(CALL_WAIT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(Status(INTERNAL, "Anropet misslyckades.".into())),
        Err(_) => Err(Status(DEADLINE_EXCEEDED, "Nätlabb svarade inte i tid.".into())),
    }
}

async fn call(
    service: &Arc<Service>,
    from: IpAddr,
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let (head, mut body) = request.into_parts();
    let Ok(mut out) = respond.send_response(headers(), false) else {
        return;
    };
    let header = |name: &str| {
        head.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let status = match serve_call(
        service,
        from,
        &head.uri,
        header("username"),
        header("password"),
        &mut body,
        &mut out,
    )
    .await
    {
        Ok(()) => Status(OK, String::new()),
        Err(s) => s,
    };
    let _ = out.send_trailers(trailers(&status));
}

async fn serve_call(
    service: &Arc<Service>,
    from: IpAddr,
    uri: &http::Uri,
    user: Option<String>,
    password: Option<String>,
    body: &mut RecvStream,
    out: &mut SendStream<Bytes>,
) -> Result<(), Status> {
    let method = uri
        .path()
        .strip_prefix("/gnmi.gNMI/")
        .filter(|m| matches!(*m, "Capabilities" | "Get" | "Set" | "Subscribe"))
        .ok_or_else(|| Status(UNIMPLEMENTED, "Okänt anrop.".into()))?
        .to_string();
    let (Some(user), Some(password)) = (user, password) else {
        return Err(Status(UNAUTHENTICATED, "Skicka username och password.".into()));
    };
    let broker = service.broker.clone();
    let node = service.node;
    let login = {
        let broker = broker.clone();
        blocking(move || broker.api_login(node, from, &user, &password)).await?
    };
    let session = match login {
        Ok(s) => Arc::new(s),
        Err(ApiRefusal::Denied) => {
            tokio::time::sleep(REJECT_WAIT).await;
            return Err(Status(UNAUTHENTICATED, "Fel användare eller lösenord.".into()));
        }
        Err(ApiRefusal::Busy) => {
            return Err(Status(RESOURCE_EXHAUSTED, "För många anrop på en gång.".into()));
        }
    };
    let mut buf = Vec::new();
    let first = tokio::time::timeout(Duration::from_secs(20), message(body, &mut buf))
        .await
        .map_err(|_| Status(DEADLINE_EXCEEDED, "Inget meddelande kom.".into()))??
        .ok_or_else(|| Status(INVALID_ARGUMENT, "Meddelandet saknas.".into()))?;
    let broken = || Status(INTERNAL, "Svaret gick inte att skicka.".into());
    match method.as_str() {
        "Capabilities" => send(out, &msg::capability_response())
            .await
            .map_err(|()| broken()),
        "Get" => {
            let get = msg::get_request(&first)?;
            let (b, s) = (broker.clone(), session.clone());
            let reply = blocking(move || get_reply(&client(&b, &s), &get)).await??;
            send(out, &reply).await.map_err(|()| broken())
        }
        "Set" => {
            let (ops, results) = msg::set_request(&first)?;
            let (b, s) = (broker.clone(), session.clone());
            blocking(move || client(&b, &s).write(&ops)).await??;
            send(out, &msg::set_response(&results, now()))
                .await
                .map_err(|()| broken())
        }
        _ => {
            let subscribe = msg::subscribe_request(&first)?;
            stream(service, session, subscribe, out).await
        }
    }
}

fn get_reply(client: &Client<'_>, get: &msg::Get) -> Result<Vec<u8>, Status> {
    let mut data = client.read(get.kind != 1)?;
    if get.kind != 0 {
        data = tree::filter_content(&schema::ROOT, &data, get.kind == 1).unwrap_or_default();
    }
    let at = now();
    let mut out = Vec::new();
    for path in &get.paths {
        match msg::notification(&data, path, get.encoding, at)? {
            Some(n) => out.push(n),
            None => return Err(Status(NOT_FOUND, "Sökvägen finns inte.".into())),
        }
    }
    Ok(msg::get_response(&out))
}

/// `Subscribe`: allt en gång, `sync_response`, och sedan mätningar.
async fn stream(
    service: &Arc<Service>,
    session: Arc<ApiSession>,
    subscribe: Subscribe,
    out: &mut SendStream<Bytes>,
) -> Result<(), Status> {
    let broker = service.broker.clone();
    let broken = || Status(INTERNAL, "Svaret gick inte att skicka.".into());
    // Auktorisation och loggrad en gång; mätningarna efteråt loggas inte.
    let read = |first: bool| {
        let (b, s) = (broker.clone(), session.clone());
        blocking(move || {
            let c = client(&b, &s);
            if first { c.read(true) } else { c.sample() }
        })
    };
    let data = read(true).await??;
    if !subscribe.updates_only {
        for sub in &subscribe.subscriptions {
            if let Some(n) = msg::notification(&data, &sub.path, subscribe.encoding, now())? {
                send(out, &msg::subscribe_update(&n))
                    .await
                    .map_err(|()| broken())?;
            }
        }
    }
    send(out, &msg::sync_response()).await.map_err(|()| broken())?;
    if subscribe.once {
        return Ok(());
    }
    let every: Vec<Duration> = subscribe
        .subscriptions
        .iter()
        .map(|s| Duration::from_nanos(s.interval).clamp(MIN_INTERVAL, LIFETIME))
        .collect();
    let start = Instant::now();
    let mut due: Vec<Instant> = every.iter().map(|d| start + *d).collect();
    loop {
        let Some(next) = due.iter().min().copied() else {
            return Ok(());
        };
        tokio::select! {
            () = tokio::time::sleep_until(next) => {}
            // Klienten har avbrutit.
            _ = std::future::poll_fn(|cx| out.poll_reset(cx)) => return Ok(()),
        }
        // Ändrat lösenord eller borttagen tjänst avslutar prenumerationen.
        if !service.enabled() || !broker.alive(session.by.session) {
            return Err(Status(UNAUTHENTICATED, "Sessionen är avslutad.".into()));
        }
        let data = read(false).await??;
        for (i, sub) in subscribe.subscriptions.iter().enumerate() {
            if due[i] > Instant::now() {
                continue;
            }
            due[i] = Instant::now() + every[i];
            if let Some(n) = msg::notification(&data, &sub.path, subscribe.encoding, now())? {
                send(out, &msg::subscribe_update(&n))
                    .await
                    .map_err(|()| broken())?;
            }
        }
    }
}
