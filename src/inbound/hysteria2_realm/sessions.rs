use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use futures_util::stream;
use hyper::{StatusCode, header};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{ApiError, SESSION_TTL};

const EVENT_CAPACITY: usize = 16;
const PENDING_CAPACITY: usize = EVENT_CAPACITY;

#[derive(Default)]
pub(super) struct Sessions {
    realms: HashMap<String, Session>,
    peers: HashMap<IpAddr, usize>,
    next_attempt: u64,
}

impl Sessions {
    pub fn register(
        &mut self,
        realm: &str,
        addresses: Vec<String>,
        remote: IpAddr,
        max_realms: usize,
        max_realms_per_ip: usize,
    ) -> Result<String, ApiError> {
        if self.realms.contains_key(realm) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "realm_taken",
                "realm already registered",
            ));
        }
        if max_realms > 0 && self.realms.len() >= max_realms {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "realm_limit_reached",
                "global realm limit reached",
            ));
        }
        let count = self.peers.entry(remote).or_default();
        if max_realms_per_ip > 0 && *count >= max_realms_per_ip {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "ip_limit_reached",
                "per-ip realm limit reached",
            ));
        }
        *count += 1;
        let token = format!("{:032x}", rand::random::<u128>());
        let (send_event, events) = mpsc::channel(EVENT_CAPACITY);
        self.realms.insert(
            realm.to_owned(),
            Session {
                token: token.clone(),
                remote,
                addresses,
                expires: Instant::now() + SESSION_TTL,
                send_event,
                events: Arc::new(AsyncMutex::new(events)),
                closed: CancellationToken::new(),
                pending: HashMap::new(),
            },
        );
        Ok(token)
    }

    pub fn authorized(&mut self, realm: &str, token: &str) -> Result<&mut Session, ApiError> {
        self.realms
            .get_mut(realm)
            .filter(|session| {
                session.expires >= Instant::now()
                    && bool::from(session.token.as_bytes().ct_eq(token.as_bytes()))
            })
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "invalid session token",
                )
            })
    }

    pub fn remove(&mut self, realm: &str) {
        if let Some(session) = self.realms.remove(realm) {
            let count = self
                .peers
                .get_mut(&session.remote)
                .expect("registered peer");
            *count -= 1;
            if *count == 0 {
                self.peers.remove(&session.remote);
            }
        }
    }

    pub fn reap(&mut self) {
        let now = Instant::now();
        let expired = self
            .realms
            .iter()
            .filter(|(_, session)| session.expires < now)
            .map(|(realm, _)| realm.clone())
            .collect::<Vec<_>>();
        for realm in expired {
            self.remove(&realm);
        }
    }
}

struct Event {
    kind: &'static str,
    data: Value,
}

pub(super) struct Session {
    token: String,
    remote: IpAddr,
    addresses: Vec<String>,
    expires: Instant,
    send_event: mpsc::Sender<Event>,
    events: Arc<AsyncMutex<mpsc::Receiver<Event>>>,
    closed: CancellationToken,
    pending: HashMap<String, Attempt>,
}

impl Session {
    pub fn heartbeat(&mut self, addresses: Option<Vec<String>>) {
        self.expires = Instant::now() + SESSION_TTL;
        if let Some(addresses) = addresses {
            self.addresses = addresses;
        }
        let _ = self.send_event.try_send(Event {
            kind: "heartbeat_ack",
            data: json!({"ttl": SESSION_TTL.as_secs()}),
        });
    }

    pub fn events(&self) -> Response {
        let events = stream::unfold(
            (self.events.clone(), self.closed.clone()),
            |(events, closed)| async {
                let event = tokio::select! {
                    _ = closed.cancelled() => return None,
                    event = async { events.lock().await.recv().await } => event?,
                };
                let payload = format!("event: {}\ndata: {}\n\n", event.kind, event.data);
                Some((Ok::<_, Infallible>(payload), (events, closed)))
            },
        );
        (
            [
                (header::CONTENT_TYPE, "text/event-stream"),
                (header::CACHE_CONTROL, "no-cache"),
                (header::CONNECTION, "keep-alive"),
            ],
            Body::from_stream(events),
        )
            .into_response()
    }

    pub fn respond(&mut self, nonce: &str, addresses: Vec<String>) -> Result<(), ApiError> {
        let Some(attempt) = self.pending.remove(nonce) else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "attempt_not_found",
                "no pending attempt for nonce",
            ));
        };
        let _ = attempt.sender.send(addresses);
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

struct Attempt {
    id: u64,
    sender: oneshot::Sender<Vec<String>>,
}

pub(super) struct Pending<'a> {
    sessions: &'a Mutex<Sessions>,
    realm: &'a str,
    nonce: &'a str,
    id: u64,
    receiver: oneshot::Receiver<Vec<String>>,
}

impl Pending<'_> {
    pub async fn receive(mut self) -> Result<Vec<String>, oneshot::error::RecvError> {
        (&mut self.receiver).await
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.realms.get_mut(self.realm)
            && session
                .pending
                .get(self.nonce)
                .is_some_and(|attempt| attempt.id == self.id)
        {
            session.pending.remove(self.nonce);
        }
    }
}

pub(super) fn begin<'a>(
    sessions: &'a Mutex<Sessions>,
    realm: &'a str,
    nonce: &'a str,
    data: Value,
) -> Result<(Pending<'a>, Vec<String>), ApiError> {
    let mut state = sessions.lock().unwrap();
    state.next_attempt = state.next_attempt.wrapping_add(1);
    let id = state.next_attempt;
    let session = state
        .realms
        .get_mut(realm)
        .filter(|session| session.expires >= Instant::now())
        .ok_or_else(ApiError::realm_missing)?;
    if session.pending.len() >= PENDING_CAPACITY || session.pending.contains_key(nonce) {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limited",
            "too many in-flight connect attempts",
        ));
    }
    let (sender, receiver) = oneshot::channel();
    session
        .pending
        .insert(nonce.to_owned(), Attempt { id, sender });
    if session
        .send_event
        .try_send(Event {
            kind: "punch",
            data,
        })
        .is_err()
    {
        session.pending.remove(nonce);
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limited",
            "server event buffer full",
        ));
    }
    let addresses = session.addresses.clone();
    Ok((
        Pending {
            sessions,
            realm,
            nonce,
            id,
            receiver,
        },
        addresses,
    ))
}
