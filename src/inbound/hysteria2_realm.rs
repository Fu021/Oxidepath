mod sessions;

use std::{
    borrow::Cow,
    convert::Infallible,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::{
    body::{Body, to_bytes},
    response::{IntoResponse, Response},
};
use hyper::{
    HeaderMap, Method, Request, StatusCode, body::Incoming, header, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{net::TcpStream, time};
use tokio_rustls::TlsAcceptor;

use self::sessions::Sessions;
use crate::go_regexp::Regex;

use super::tls;

const MAX_REQUEST_BYTES: usize = 4 * 1024;
const SESSION_TTL: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_NAME_PATTERN: &str = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$";

#[derive(Hash)]
pub(super) struct Options {
    pub token: String,
    pub max_realms: Option<i64>,
    pub max_realms_per_ip: Option<i64>,
    pub trusted_proxy_header: String,
    pub realm_name_pattern: Option<String>,
    pub alpn: Option<Vec<String>>,
}

pub(super) struct Server {
    pub revision: u64,
    token: String,
    max_realms: usize,
    max_realms_per_ip: usize,
    trusted_proxy_header: String,
    pattern: Option<Regex>,
    tls: Option<TlsAcceptor>,
    sessions: Arc<Mutex<Sessions>>,
    reaper: OnceLock<()>,
}

impl Server {
    pub fn new(options: Options, directory: &Path, tls: tls::Options<'_>) -> io::Result<Self> {
        let mut revision = DefaultHasher::new();
        options.hash(&mut revision);
        tls.hash(&mut revision);
        let pattern = options
            .realm_name_pattern
            .as_deref()
            .unwrap_or(DEFAULT_NAME_PATTERN);
        let pattern = Regex::new(pattern).ok();
        let tls = if tls.certificate.is_empty() || tls.private_key.is_empty() {
            None
        } else {
            tls.acceptor(directory, Vec::new())?
        };
        Ok(Self {
            revision: revision.finish(),
            token: options.token,
            max_realms: options.max_realms.unwrap_or(65536).max(0) as usize,
            max_realms_per_ip: options.max_realms_per_ip.unwrap_or(4).max(0) as usize,
            trusted_proxy_header: options.trusted_proxy_header,
            pattern,
            tls,
            sessions: Arc::new(Mutex::new(Sessions::default())),
            reaper: OnceLock::new(),
        })
    }

    pub fn enabled(&self) -> bool {
        self.pattern.is_some()
    }

    pub async fn serve(&self, stream: TcpStream, remote: IpAddr) -> io::Result<()> {
        self.reaper.get_or_init(|| {
            let sessions = Arc::downgrade(&self.sessions);
            tokio::spawn(async move {
                let mut timer = time::interval(Duration::from_secs(1));
                loop {
                    timer.tick().await;
                    let Some(sessions) = sessions.upgrade() else {
                        break;
                    };
                    sessions.lock().unwrap().reap();
                }
            });
        });
        if let Some(tls) = &self.tls {
            let stream = time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??;
            self.serve_http(stream, remote).await
        } else {
            self.serve_http(stream, remote).await
        }
    }

    async fn serve_http(
        &self,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        remote: IpAddr,
    ) -> io::Result<()> {
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|request| async {
                    Ok::<_, Infallible>(match self.respond(request, remote).await {
                        Ok(response) => response,
                        Err(error) => error.into_response(),
                    })
                }),
            )
            .await
            .map_err(io::Error::other)
    }

    async fn respond(
        &self,
        request: Request<Incoming>,
        remote: IpAddr,
    ) -> Result<Response, ApiError> {
        let (parts, body) = request.into_parts();
        let segments = parts.uri.path().split('/').collect::<Vec<_>>();
        let (realm, action) = Action::parse(&segments, &parts.method)?;
        if !self
            .pattern
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(realm))
        {
            return Err(ApiError::bad_request("invalid realm name"));
        }
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|header| header.to_str().ok())
            .and_then(|header| header.strip_prefix("Bearer "))
            .unwrap_or_default();
        match action {
            Action::Register => {
                self.authorize(token)?;
                let request: Addresses = read_body(body, false).await?;
                let addresses = validate_addresses(request.addresses.unwrap_or_default())?;
                let remote =
                    client_ip(&parts.headers, &self.trusted_proxy_header).unwrap_or(remote);
                let session = self.sessions.lock().unwrap().register(
                    realm,
                    addresses,
                    remote.to_canonical(),
                    self.max_realms,
                    self.max_realms_per_ip,
                )?;
                Ok(json_response(
                    json!({"session_id": session, "ttl": SESSION_TTL.as_secs()}),
                ))
            }
            Action::Connect => {
                self.authorize(token)?;
                let request: Punch = read_body(body, false).await?;
                self.connect(realm, request).await
            }
            Action::Heartbeat => {
                self.sessions.lock().unwrap().authorized(realm, token)?;
                let request: Addresses = read_body(body, true).await?;
                let addresses = request.addresses.map(validate_addresses).transpose()?;
                let mut sessions = self.sessions.lock().unwrap();
                sessions.authorized(realm, token)?.heartbeat(addresses);
                Ok(json_response(json!({"ttl": SESSION_TTL.as_secs()})))
            }
            Action::Events => {
                let mut sessions = self.sessions.lock().unwrap();
                Ok(sessions.authorized(realm, token)?.events())
            }
            Action::Deregister => {
                let mut sessions = self.sessions.lock().unwrap();
                sessions.authorized(realm, token)?;
                sessions.remove(realm);
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            Action::ConnectResponse(nonce) => {
                validate_hex("nonce", nonce, 32)?;
                self.sessions.lock().unwrap().authorized(realm, token)?;
                let request: Addresses = read_body(body, false).await?;
                let addresses = validate_addresses(request.addresses.unwrap_or_default())?;
                let mut sessions = self.sessions.lock().unwrap();
                sessions
                    .authorized(realm, token)?
                    .respond(nonce, addresses)?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
        }
    }

    fn authorize(&self, token: &str) -> Result<(), ApiError> {
        if self.token.is_empty() || !bool::from(self.token.as_bytes().ct_eq(token.as_bytes())) {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid realm token",
            ));
        }
        Ok(())
    }

    async fn connect(&self, realm: &str, request: Punch) -> Result<Response, ApiError> {
        let addresses = validate_addresses(request.addresses)?;
        validate_hex("nonce", &request.nonce, 32)?;
        validate_hex("obfs", &request.obfs, 64)?;
        let (pending, original_addresses) = sessions::begin(
            &self.sessions,
            realm,
            &request.nonce,
            json!({"addresses": addresses, "nonce": request.nonce, "obfs": request.obfs}),
        )?;
        let addresses = match time::timeout(CONNECT_TIMEOUT, pending.receive()).await {
            Ok(Ok(addresses)) => addresses,
            Ok(Err(_)) => return Err(ApiError::realm_missing()),
            Err(_) => original_addresses,
        };
        Ok(json_response(json!({
            "addresses": addresses, "nonce": request.nonce, "obfs": request.obfs,
        })))
    }
}

enum Action<'a> {
    Register,
    Deregister,
    Events,
    Heartbeat,
    Connect,
    ConnectResponse(&'a str),
}

impl<'a> Action<'a> {
    fn parse(path: &[&'a str], method: &Method) -> Result<(&'a str, Self), ApiError> {
        let (realm, action, expected) = match (path, method) {
            (["", "v1", realm], &Method::DELETE) => (*realm, Self::Deregister, Method::DELETE),
            (["", "v1", realm], _) => (*realm, Self::Register, Method::POST),
            (["", "v1", realm, "events"], _) => (*realm, Self::Events, Method::GET),
            (["", "v1", realm, "heartbeat"], _) => (*realm, Self::Heartbeat, Method::POST),
            (["", "v1", realm, "connect"], _) => (*realm, Self::Connect, Method::POST),
            (["", "v1", realm, "connects", nonce], _) if !nonce.is_empty() => {
                (*realm, Self::ConnectResponse(nonce), Method::POST)
            }
            _ => {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "unknown path",
                ));
            }
        };
        if realm.is_empty() {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "unknown path",
            ));
        }
        if method != expected {
            return Err(ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "bad_request",
                "method not allowed",
            ));
        }
        Ok((realm, action))
    }
}

#[derive(Default, Deserialize)]
struct Addresses {
    addresses: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Punch {
    addresses: Vec<String>,
    nonce: String,
    obfs: String,
}

async fn read_body<T: for<'de> Deserialize<'de> + Default>(
    body: Incoming,
    allow_empty: bool,
) -> Result<T, ApiError> {
    let bytes = to_bytes(Body::new(body), MAX_REQUEST_BYTES)
        .await
        .map_err(|_| ApiError::bad_request("invalid json"))?;
    if allow_empty && bytes.is_empty() {
        return Ok(T::default());
    }
    Option::<T>::deserialize(&mut serde_json::Deserializer::from_slice(&bytes))
        .map(Option::unwrap_or_default)
        .map_err(|_| ApiError::bad_request("invalid json"))
}

fn validate_addresses(addresses: Vec<String>) -> Result<Vec<String>, ApiError> {
    if addresses.is_empty() {
        return Err(ApiError::bad_request("at least one address required"));
    }
    if addresses.len() > 8 {
        return Err(ApiError::bad_request("too many addresses (max 8)"));
    }
    for address in &addresses {
        if address.parse::<SocketAddr>().is_err() {
            return Err(ApiError::bad_request(format!("invalid address: {address}")));
        }
    }
    Ok(addresses)
}

fn validate_hex(field: &str, value: &str, length: usize) -> Result<(), ApiError> {
    if value.len() != length {
        return Err(ApiError::bad_request(format!(
            "{field} must be {length} hex characters"
        )));
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(format!("{field} must be valid hex")));
    }
    Ok(())
}

fn client_ip(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    let value = headers.get(name)?.to_str().ok()?.split(',').next()?.trim();
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|address| address.ip()))
}

fn json_response(value: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        format!("{value}\n"),
    )
        .into_response()
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: Cow<'static, str>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    fn realm_missing() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "realm_not_found",
            "realm not registered",
        )
    }

    fn into_response(self) -> Response {
        let mut response = json_response(json!({"error": self.code, "message": self.message}));
        *response.status_mut() = self.status;
        response
    }
}
