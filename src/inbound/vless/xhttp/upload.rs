use std::{
    collections::{BTreeMap, HashMap},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::body::Bytes;
use futures_util::{StreamExt, stream};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{Mutex as AsyncMutex, Notify},
    time::sleep,
};
use tokio_util::{io::StreamReader, sync::CancellationToken};

pub(super) type Input = Pin<Box<dyn AsyncRead + Send>>;

pub(super) struct Sessions {
    max_packets: usize,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}

impl Sessions {
    pub(super) fn new(max_packets: usize) -> Self {
        Self {
            max_packets,
            sessions: Mutex::default(),
        }
    }

    pub(super) fn get(self: &Arc<Self>, name: &str) -> Arc<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get(name) {
            return Arc::clone(session);
        }
        let session = Arc::new(Session::new(self.max_packets));
        let name = name.to_owned();
        sessions.insert(name.clone(), Arc::clone(&session));
        let registry = Arc::downgrade(self);
        let entry = Arc::clone(&session);
        tokio::spawn(async move {
            tokio::select! {
                _ = entry.connected.cancelled() => {}
                _ = entry.closed.cancelled() => {}
                _ = sleep(Duration::from_secs(30)) => {
                    if let Some(registry) = registry.upgrade() {
                        registry.remove(&name, &entry);
                    }
                }
            }
        });
        session
    }

    pub(super) fn download(self: &Arc<Self>, name: String, session: Arc<Session>) -> Input {
        session.connected.cancel();
        let download = Download {
            registry: Arc::clone(self),
            name,
            session,
        };
        let stream = stream::unfold(download, |download| async move {
            download.session.read().await.map(|chunk| (chunk, download))
        });
        Box::pin(StreamReader::new(stream.boxed()))
    }

    fn remove(&self, name: &str, session: &Arc<Session>) {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(name)
            .is_some_and(|entry| Arc::ptr_eq(entry, session))
        {
            sessions.remove(name);
            session.close();
        }
    }
}

impl Drop for Sessions {
    fn drop(&mut self) {
        for session in self.sessions.get_mut().unwrap().values() {
            session.close();
        }
    }
}

struct Download {
    registry: Arc<Sessions>,
    name: String,
    session: Arc<Session>,
}

impl Drop for Download {
    fn drop(&mut self) {
        self.registry.remove(&self.name, &self.session);
    }
}

#[derive(Default)]
struct State {
    packets: BTreeMap<u64, Bytes>,
    sequence: u64,
    upload: Option<Arc<Upload>>,
}

struct Upload {
    source: AsyncMutex<Input>,
    closed: CancellationToken,
}

pub(super) struct Session {
    max_packets: usize,
    state: Mutex<State>,
    changed: Notify,
    connected: CancellationToken,
    pub(super) closed: CancellationToken,
}

pub(super) enum PushError {
    Closed,
    StreamExists,
}

impl PushError {
    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::Closed => "io: read/write on closed pipe\n",
            Self::StreamExists => "uploadQueue.reader already exists\n",
        }
    }
}

impl Session {
    fn new(max_packets: usize) -> Self {
        Self {
            max_packets,
            state: Mutex::default(),
            changed: Notify::new(),
            connected: CancellationToken::new(),
            closed: CancellationToken::new(),
        }
    }

    fn close(&self) {
        self.closed.cancel();
        let mut state = self.state.lock().unwrap();
        if let Some(upload) = state.upload.take() {
            upload.closed.cancel();
        }
        state.packets.clear();
        self.changed.notify_waiters();
    }

    pub(super) fn set_upload(
        &self,
        input: Input,
        closed: CancellationToken,
    ) -> Result<(), PushError> {
        let mut state = self.state.lock().unwrap();
        if self.closed.is_cancelled() {
            return Err(PushError::Closed);
        }
        if state.upload.is_some() {
            return Err(PushError::StreamExists);
        }
        state.upload = Some(Arc::new(Upload {
            source: AsyncMutex::new(input),
            closed,
        }));
        self.changed.notify_waiters();
        Ok(())
    }

    pub(super) async fn push(&self, sequence: u64, data: Bytes) -> Result<(), PushError> {
        loop {
            let changed = self.changed.notified();
            {
                let mut state = self.state.lock().unwrap();
                if self.closed.is_cancelled() {
                    return Err(PushError::Closed);
                }
                if state.upload.is_some() {
                    return Err(PushError::StreamExists);
                }
                if state.packets.len() <= self.max_packets {
                    state.packets.insert(sequence, data);
                    self.changed.notify_waiters();
                    return Ok(());
                }
            }
            changed.await;
        }
    }

    async fn read(&self) -> Option<io::Result<Bytes>> {
        loop {
            let changed = self.changed.notified();
            let upload = {
                let mut state = self.state.lock().unwrap();
                let sequence = state.sequence;
                if let Some(data) = state.packets.remove(&sequence) {
                    state.sequence = sequence.wrapping_add(1);
                    self.changed.notify_waiters();
                    if data.is_empty() {
                        continue;
                    }
                    return Some(Ok(data));
                }
                if self.closed.is_cancelled() {
                    return None;
                }
                if state.upload.is_none() && state.packets.len() > self.max_packets {
                    return Some(Err(io::Error::other("packet queue is too large")));
                }
                state.upload.clone()
            };
            if let Some(upload) = upload {
                let mut data = vec![0; 16 * 1024];
                let amount = tokio::select! {
                    _ = upload.closed.cancelled() => return None,
                    amount = async { upload.source.lock().await.read(&mut data).await } => amount,
                };
                return match amount {
                    Ok(0) => None,
                    Ok(length) => {
                        data.truncate(length);
                        Some(Ok(Bytes::from(data)))
                    }
                    Err(error) => Some(Err(error)),
                };
            }
            changed.await;
        }
    }
}
