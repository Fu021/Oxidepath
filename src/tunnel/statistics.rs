use std::{
    borrow::Borrow,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

#[derive(Default)]
pub struct Manager {
    connections: Mutex<HashMap<String, Arc<Connection>>>,
    upload: AtomicU64,
    download: AtomicU64,
    upload_temp: AtomicU64,
    download_temp: AtomicU64,
    upload_rate: AtomicU64,
    download_rate: AtomicU64,
}

pub struct Metadata<'a> {
    pub source: SocketAddr,
    pub inbound: SocketAddr,
    pub network: &'static str,
    pub inbound_type: &'static str,
    pub inbound_name: &'a str,
    pub inbound_user: &'a str,
    pub special_proxy: &'a str,
    pub special_rules: &'a str,
    pub host: String,
    pub destination: Option<IpAddr>,
    pub destination_port: u16,
    pub remote: String,
    pub proxy: &'a str,
    pub groups: &'a [String],
    pub provider: &'a str,
    pub dns_mode: &'static str,
    pub rule: Option<(&'static str, String)>,
}

pub struct Connection {
    id: String,
    info: Value,
    upload: AtomicU64,
    download: AtomicU64,
    cancel: watch::Sender<bool>,
}

pub struct Guard {
    manager: Arc<Manager>,
    pub connection: Arc<Connection>,
    pub cancelled: watch::Receiver<bool>,
}

pub fn make_id() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

impl Manager {
    pub fn register(self: &Arc<Self>, metadata: Metadata<'_>) -> Guard {
        let id = make_id();
        let start = chrono::DateTime::<chrono::Utc>::from(SystemTime::now())
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        let (rule, payload) = metadata.rule.unwrap_or_default();
        let (cancel, cancelled) = watch::channel(false);
        let chains = std::iter::once(metadata.proxy)
            .chain(metadata.groups.iter().rev().map(String::as_str))
            .collect::<Vec<_>>();
        let mut provider_chains = vec![""; chains.len()];
        provider_chains[0] = metadata.provider;
        let connection = Arc::new(Connection {
            id: id.clone(),
            info: json!({
                "id": id,
                "metadata": {
                    "network": metadata.network, "type": metadata.inbound_type,
                    "sourceIP": metadata.source.ip().to_canonical().to_string(),
                    "destinationIP": metadata.destination.map(|ip| ip.to_string()).unwrap_or_default(),
                    "sourceGeoIP": null, "destinationGeoIP": null, "sourceIPASN": "", "destinationIPASN": "",
                    "sourcePort": metadata.source.port().to_string(),
                    "destinationPort": metadata.destination_port.to_string(),
                    "inboundIP": metadata.inbound.ip().to_canonical().to_string(),
                    "inboundPort": metadata.inbound.port().to_string(),
                    "inboundName": metadata.inbound_name, "inboundUser": metadata.inbound_user, "rematchName": "",
                    "host": metadata.host, "dnsMode": metadata.dns_mode, "uid": 0, "process": "",
                    "processPath": "", "specialProxy": metadata.special_proxy, "specialRules": metadata.special_rules,
                    "remoteDestination": metadata.remote,
                    "dscp": 0, "sniffHost": ""
                },
                "start": start, "chains": chains, "providerChains": provider_chains,
                "rule": rule, "rulePayload": payload
            }),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            cancel,
        });
        self.connections
            .lock()
            .unwrap()
            .insert(id, Arc::clone(&connection));
        Guard {
            manager: Arc::clone(self),
            connection,
            cancelled,
        }
    }

    pub fn snapshot(&self) -> Value {
        let connections = self.connections.lock().unwrap();
        let entries = connections
            .values()
            .map(|connection| {
                let mut info = connection.info.clone();
                info["upload"] = json!(connection.upload.load(Ordering::Relaxed));
                info["download"] = json!(connection.download.load(Ordering::Relaxed));
                info
            })
            .collect::<Vec<_>>();
        json!({
            "uploadTotal": self.upload.load(Ordering::Relaxed),
            "downloadTotal": self.download.load(Ordering::Relaxed),
            "connections": if entries.is_empty() { None } else { Some(entries) },
            "memory": 0
        })
    }

    pub fn traffic(&self) -> Value {
        json!({
            "up": self.upload_rate.load(Ordering::Relaxed),
            "down": self.download_rate.load(Ordering::Relaxed),
            "upTotal": self.upload.load(Ordering::Relaxed),
            "downTotal": self.download.load(Ordering::Relaxed)
        })
    }

    pub async fn tick(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.tick().await;
        loop {
            interval.tick().await;
            self.upload_rate.store(
                self.upload_temp.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            self.download_rate.store(
                self.download_temp.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
    }

    pub fn close(&self, id: Option<&str>) {
        let mut connections = self.connections.lock().unwrap();
        if let Some(id) = id {
            if let Some(connection) = connections.remove(id) {
                let _ = connection.cancel.send(true);
            }
        } else {
            for (_, connection) in connections.drain() {
                let _ = connection.cancel.send(true);
            }
        }
    }
}

impl Guard {
    pub fn uploaded(&self, amount: usize) {
        self.connection
            .upload
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.manager
            .upload
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.manager
            .upload_temp
            .fetch_add(amount as u64, Ordering::Relaxed);
    }

    pub fn downloaded(&self, amount: usize) {
        self.connection
            .download
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.manager
            .download
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.manager
            .download_temp
            .fetch_add(amount as u64, Ordering::Relaxed);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.manager
            .connections
            .lock()
            .unwrap()
            .remove(&self.connection.id);
    }
}

pub struct Metered<Stream, Meter = Guard> {
    pub stream: Stream,
    pub guard: Meter,
}

impl<Stream: AsyncRead + Unpin, Meter: Borrow<Guard> + Unpin> AsyncRead for Metered<Stream, Meter> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.guard
                .borrow()
                .downloaded(buffer.filled().len() - before);
        }
        result
    }
}

impl<Stream: AsyncWrite + Unpin, Meter: Borrow<Guard> + Unpin> AsyncWrite
    for Metered<Stream, Meter>
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, buffer);
        if let Poll::Ready(Ok(amount)) = result {
            self.guard.borrow().uploaded(amount);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
