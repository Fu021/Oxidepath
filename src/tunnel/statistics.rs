use std::{
    borrow::{Borrow, Cow},
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use serde::{Serialize, Serializer, ser::SerializeStruct};

use crate::process::Owner;
use serde_json::{
    Value, json,
    value::{RawValue, to_raw_value},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

#[derive(Default)]
pub struct Manager {
    connections: Mutex<HashMap<String, Arc<Connection>>>,
    upload: AtomicU64,
    download: AtomicU64,
    upload_rate: AtomicU64,
    download_rate: AtomicU64,
    memory: AtomicU64,
}

pub struct Metadata {
    pub source: SocketAddr,
    pub inbound: SocketAddr,
    pub network: &'static str,
    pub inbound_type: &'static str,
    pub inbound_name: Cow<'static, str>,
    pub inbound_user: String,
    pub special_proxy: String,
    pub special_rules: String,
    pub host: String,
    pub destination: Option<IpAddr>,
    pub source_asn: String,
    pub destination_asn: String,
    pub destination_port: u16,
    pub remote: String,
    pub proxy: String,
    pub groups: Vec<String>,
    pub provider: String,
    pub dns_mode: &'static str,
    pub rule: Option<(&'static str, String)>,
    pub process: Option<Arc<Owner>>,
}

pub struct Connection {
    id: String,
    metadata: Metadata,
    start: SystemTime,
    snapshot_fields: OnceLock<serde_json::Result<SnapshotFields>>,
    upload: AtomicU64,
    download: AtomicU64,
    cancel: watch::Sender<bool>,
}

struct SnapshotFields {
    metadata: Box<RawValue>,
    start: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    upload_total: u64,
    download_total: u64,
    #[serde(serialize_with = "serialize_connections")]
    connections: Vec<Arc<Connection>>,
    memory: u64,
}

fn serialize_connections<S: Serializer>(
    connections: &[Arc<Connection>],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if connections.is_empty() {
        serializer.serialize_none()
    } else {
        serializer.collect_seq(connections.iter().map(Arc::as_ref))
    }
}

impl Serialize for Metadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut object = serializer.serialize_struct("Metadata", 25)?;
        object.serialize_field("network", self.network)?;
        object.serialize_field("type", self.inbound_type)?;
        object.serialize_field("sourceIP", &self.source.ip().to_canonical().to_string())?;
        object.serialize_field(
            "destinationIP",
            &self
                .destination
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
        )?;
        object.serialize_field("sourceGeoIP", &None::<()>)?;
        object.serialize_field("destinationGeoIP", &None::<()>)?;
        object.serialize_field("sourceIPASN", &self.source_asn)?;
        object.serialize_field("destinationIPASN", &self.destination_asn)?;
        object.serialize_field("sourcePort", &self.source.port().to_string())?;
        object.serialize_field("destinationPort", &self.destination_port.to_string())?;
        object.serialize_field("inboundIP", &self.inbound.ip().to_canonical().to_string())?;
        object.serialize_field("inboundPort", &self.inbound.port().to_string())?;
        object.serialize_field("inboundName", &self.inbound_name)?;
        object.serialize_field("inboundUser", &self.inbound_user)?;
        object.serialize_field("rematchName", "")?;
        object.serialize_field("host", &self.host)?;
        object.serialize_field("dnsMode", self.dns_mode)?;
        let process = self.process.as_deref();
        object.serialize_field("uid", &process.map_or(0, |owner| owner.uid))?;
        object.serialize_field("process", process.map_or("", Owner::name))?;
        object.serialize_field("processPath", process.map_or("", |owner| &owner.path))?;
        object.serialize_field("specialProxy", &self.special_proxy)?;
        object.serialize_field("specialRules", &self.special_rules)?;
        object.serialize_field("remoteDestination", &self.remote)?;
        object.serialize_field("dscp", &0)?;
        object.serialize_field("sniffHost", "")?;
        object.end()
    }
}

impl Serialize for Connection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = self
            .snapshot_fields
            .get_or_init(|| {
                Ok(SnapshotFields {
                    metadata: to_raw_value(&self.metadata)?,
                    start: chrono::DateTime::<chrono::Utc>::from(self.start)
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                })
            })
            .as_ref()
            .map_err(serde::ser::Error::custom)?;
        let (rule, payload) = self
            .metadata
            .rule
            .as_ref()
            .map_or(("", ""), |(rule, payload)| (*rule, payload.as_str()));
        let chains = std::iter::once(self.metadata.proxy.as_str())
            .chain(self.metadata.groups.iter().rev().map(String::as_str))
            .collect::<Vec<_>>();
        let mut provider_chains = vec![""; chains.len()];
        provider_chains[0] = &self.metadata.provider;
        let mut object = serializer.serialize_struct("Connection", 9)?;
        object.serialize_field("id", &self.id)?;
        object.serialize_field("metadata", &fields.metadata)?;
        object.serialize_field("start", &fields.start)?;
        object.serialize_field("chains", &chains)?;
        object.serialize_field("providerChains", &provider_chains)?;
        object.serialize_field("rule", rule)?;
        object.serialize_field("rulePayload", payload)?;
        object.serialize_field("upload", &self.upload.load(Ordering::Relaxed))?;
        object.serialize_field("download", &self.download.load(Ordering::Relaxed))?;
        object.end()
    }
}

pub struct Guard {
    manager: Arc<Manager>,
    pub connection: Arc<Connection>,
    pub cancelled: watch::Receiver<bool>,
}

pub fn make_id() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = String::with_capacity(36);
    for (index, byte) in bytes.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    id
}

#[cfg(target_os = "linux")]
fn resident_memory() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = stat.split_ascii_whitespace().nth(1)?.parse().ok()?;
    pages.checked_mul(rustix::param::page_size() as u64)
}

#[cfg(not(target_os = "linux"))]
fn resident_memory() -> Option<u64> {
    None
}

impl Manager {
    pub fn register(self: &Arc<Self>, metadata: Metadata) -> Guard {
        let id = make_id();
        let start = SystemTime::now();
        let (cancel, cancelled) = watch::channel(false);
        let connection = Arc::new(Connection {
            id: id.clone(),
            metadata,
            start,
            snapshot_fields: OnceLock::new(),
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

    pub fn snapshot(&self) -> impl Serialize + use<> {
        let connections = self
            .connections
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        Snapshot {
            upload_total: self.upload.load(Ordering::Relaxed),
            download_total: self.download.load(Ordering::Relaxed),
            connections,
            memory: self.memory.load(Ordering::Relaxed),
        }
    }

    pub fn sample_memory(&self) -> u64 {
        if let Some(bytes) = resident_memory() {
            self.memory.store(bytes, Ordering::Relaxed);
            bytes
        } else {
            self.memory.load(Ordering::Relaxed)
        }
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
        let mut previous_upload = 0;
        let mut previous_download = 0;
        interval.tick().await;
        loop {
            interval.tick().await;
            let upload = self.upload.load(Ordering::Relaxed);
            let download = self.download.load(Ordering::Relaxed);
            self.upload_rate
                .store(upload.wrapping_sub(previous_upload), Ordering::Relaxed);
            self.download_rate
                .store(download.wrapping_sub(previous_download), Ordering::Relaxed);
            previous_upload = upload;
            previous_download = download;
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
    }

    pub fn downloaded(&self, amount: usize) {
        self.connection
            .download
            .fetch_add(amount as u64, Ordering::Relaxed);
        self.manager
            .download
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
