//! Match the secondary VMess control connection to the primary TLS handshake.
use std::{
    collections::HashSet,
    convert::Infallible,
    io,
    sync::{LazyLock, Mutex},
};

use aws_lc_rs::hmac;
use axum::body::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, StatusCode, body::Incoming, client, server, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Deserialize;
use tokio::sync::oneshot;

use super::Options;
use crate::tunnel::{
    ProxyIo, Target,
    protobuf::{Value, fields},
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Config {
    #[serde(rename = "primary-ingress-outbound")]
    _primary_ingress_outbound: String,
    primary_egress_outbound: String,
}

const HOST_SUFFIX: &str = ".tlsmirror-controlconnection.v2fly.arpa";
const MAX_MESSAGE: usize = 65536;
type Identifier = [u8; 16];

fn expand(key: &[u8], label: &[u8]) -> Identifier {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, label).as_ref()[..16].try_into().unwrap()
}

fn server_id(key: &[u8; 32]) -> Identifier {
    expand(key, b"v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary:connection-enrollment-server-identifier-av38NNGF-TJvRw7C3-p8KM8yKd\x01")
}

fn request_id(material: &[u8; 96]) -> Identifier {
    expand(material, b"v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption:connection-enrollment-re78HQNM-CmpRnPbr-PNJVRMhu\x01")
}

fn control_host(id: Identifier) -> String {
    // Lowercase base32hex without padding.
    let mut host = String::with_capacity(26 + HOST_SUFFIX.len());
    let mut bits = 0u16;
    let mut width = 0;
    for byte in id {
        bits = (bits << 8) | u16::from(byte);
        width += 8;
        while width >= 5 {
            width -= 5;
            host.push(char::from_digit(u32::from((bits >> width) & 31), 32).unwrap());
        }
    }
    host.push(char::from_digit(u32::from((bits << (5 - width)) & 31), 32).unwrap());
    host.push_str(HOST_SUFFIX);
    host
}

// Listeners using the same key share the registry. The request identifier
// already incorporates the primary key and both handshake randoms.
static ACTIVE: LazyLock<Mutex<HashSet<Identifier>>> = LazyLock::new(Mutex::default);
pub(super) struct Registration(Identifier);

impl Registration {
    pub(super) fn new(material: &[u8; 96]) -> io::Result<Self> {
        let id = request_id(material);
        if !ACTIVE.lock().unwrap().insert(id) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Self(id))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        ACTIVE.lock().unwrap().remove(&self.0);
    }
}

pub(crate) struct Verification {
    pub target: Target,
    body: Bytes,
}

impl Options {
    pub(crate) async fn verification(
        &self,
        randoms: oneshot::Receiver<[u8; 64]>,
    ) -> io::Result<Option<Verification>> {
        let Some(config) = &self.connection_enrolment else {
            return Ok(None);
        };
        if !config.primary_egress_outbound.is_empty() {
            // Re-entering this node as primary egress trips the loop check.
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        let id = server_id(&self.key()?);
        let randoms = randoms
            .await
            .map_err(|_| io::ErrorKind::ConnectionAborted)?;
        let mut body = Vec::with_capacity(86);
        body.extend([10, 16]);
        body.extend(id);
        body.extend([18, 32]);
        body.extend(&randoms[..32]);
        body.extend([26, 32]);
        body.extend(&randoms[32..]);
        Ok(Some(Verification {
            target: Target {
                host: control_host(id),
                port: 80,
            },
            body: Bytes::from(body),
        }))
    }

    pub(crate) fn control_for(&self, target: &Target) -> Option<Control> {
        if self.connection_enrolment.is_none() || target.port != 80 {
            return None;
        }
        let key = self.key().ok()?;
        target
            .host
            .eq_ignore_ascii_case(&control_host(server_id(&key)))
            .then_some(Control(key))
    }
}

impl Verification {
    pub(crate) async fn confirm(self, stream: impl ProxyIo + 'static) -> io::Result<()> {
        let (mut tx, driver) =
            client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
        tokio::spawn(driver);
        let request = Request::post(format!("http://{}/", self.target.host))
            .body(Full::new(self.body))
            .map_err(io::Error::other)?;
        let response = tx.send_request(request).await.map_err(io::Error::other)?;
        if response.status() != StatusCode::OK {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        let body = read(response.into_body()).await?;
        let mut accepted = false;
        fields(&body, |number, value| {
            if let (1, Value::Varint(n)) = (number, value) {
                accepted = n != 0;
            }
            Some(())
        })
        .ok_or(io::ErrorKind::InvalidData)?;
        if !accepted {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

async fn read(body: Incoming) -> io::Result<Bytes> {
    Limited::new(body, MAX_MESSAGE)
        .collect()
        .await
        .map(|data| data.to_bytes())
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

pub(crate) struct Control([u8; 32]);

impl Control {
    pub(crate) async fn serve(self, stream: impl ProxyIo + 'static) -> io::Result<()> {
        let service = service_fn(move |request: Request<Incoming>| {
            let key = self.0;
            async move {
                let result = match read(request.into_body()).await {
                    Ok(bytes) => verify(key, &bytes),
                    Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
                };
                let (status, body) = match result {
                    Ok(true) => (StatusCode::OK, Bytes::from_static(&[8, 1])),
                    Ok(false) => (StatusCode::OK, Bytes::new()),
                    Err(status) => (status, Bytes::new()),
                };
                let mut response = Response::new(Full::new(body));
                *response.status_mut() = status;
                response.headers_mut().insert(
                    hyper::header::CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static("application/octet-stream"),
                );
                Ok::<_, Infallible>(response)
            }
        });
        server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(io::Error::other)
    }
}

fn verify(key: [u8; 32], input: &[u8]) -> Result<bool, StatusCode> {
    let mut randoms = [&[][..]; 2];
    fields(input, |number, value| {
        if let (2..=3, Value::Bytes(bytes)) = (number, value) {
            randoms[number as usize - 2] = bytes;
        }
        Some(())
    })
    .ok_or(StatusCode::BAD_REQUEST)?;
    if randoms.iter().any(|random| random.len() != 32) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut material = [0; 96];
    material[..32].copy_from_slice(&key);
    material[32..64].copy_from_slice(randoms[0]);
    material[64..].copy_from_slice(randoms[1]);
    Ok(ACTIVE.lock().unwrap().contains(&request_id(&material)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    #[tokio::test]
    async fn registration_is_bound_to_the_live_handshake_and_primary_key() {
        let key = [17; 32];
        let options = Options {
            primary_key: STANDARD.encode(key),
            connection_enrolment: Some(Config::default()),
            ..Default::default()
        };
        let mut material = [0; 96];
        material[..32].copy_from_slice(&key);
        material[32..64].fill(23);
        material[64..].fill(42);
        let (tx, rx) = oneshot::channel();
        tx.send(material[32..].try_into().unwrap()).unwrap();
        let mut request = options.verification(rx).await.unwrap().unwrap();
        request.target.host.make_ascii_uppercase();
        assert!(options.control_for(&request.target).is_some());
        request.target.port = 443;
        assert!(options.control_for(&request.target).is_none());
        assert_eq!(verify(key, &request.body), Ok(false));
        let registration = Registration::new(&material).unwrap();
        assert!(Registration::new(&material).is_err());
        assert_eq!(verify(key, &request.body), Ok(true));
        assert_eq!(verify([18; 32], &request.body), Ok(false));
        let mut changed = request.body.to_vec();
        changed[20] ^= 1;
        assert_eq!(verify(key, &changed), Ok(false));
        drop(registration);
        assert_eq!(verify(key, &request.body), Ok(false));
        assert!(Registration::new(&material).is_ok());
    }

    #[test]
    fn malformed_enrollment_is_distinct_from_a_missing_handshake() {
        assert_eq!(verify([0; 32], &[18, 32, 1]), Err(StatusCode::BAD_REQUEST));
        assert_eq!(
            verify([0; 32], &[18, 1, 1]),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
    }
}
