use std::{
    borrow::{Borrow, Cow},
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use portable_atomic::AtomicU64;
use serde::{Serialize, Serializer, ser::SerializeStruct};

use crate::{
    config::{LogLevel, Mode},
    process::Owner,
    tunnel::Route,
};
use serde_json::{
    Value, json,
    value::{RawValue, to_raw_value},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{broadcast, watch},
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

pub use crate::logging::LogEvent;

pub struct Metadata {
    pub source: SocketAddr,
    pub inbound: SocketAddr,
    pub network: &'static str,
    pub inbound_type: &'static str,
    pub dscp: u8,
    pub inbound_name: Cow<'static, str>,
    pub inbound_user: String,
    pub rematch_name: String,
    pub special_proxy: String,
    pub special_rules: String,
    pub host: String,
    pub sniff_host: String,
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
        let address = |socket: SocketAddr| {
            if self.inbound_type == "Inner" && socket.ip().is_unspecified() {
                String::new()
            } else {
                socket.ip().to_canonical().to_string()
            }
        };
        object.serialize_field("network", self.network)?;
        object.serialize_field("type", self.inbound_type)?;
        object.serialize_field("sourceIP", &address(self.source))?;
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
        object.serialize_field("inboundIP", &address(self.inbound))?;
        object.serialize_field("inboundPort", &self.inbound.port().to_string())?;
        object.serialize_field("inboundName", &self.inbound_name)?;
        object.serialize_field("inboundUser", &self.inbound_user)?;
        object.serialize_field("rematchName", &self.rematch_name)?;
        object.serialize_field("host", &self.host)?;
        object.serialize_field("dnsMode", self.dns_mode)?;
        let process = self.process.as_deref();
        object.serialize_field("uid", &process.map_or(0, |owner| owner.uid))?;
        object.serialize_field("process", process.map_or("", Owner::name))?;
        object.serialize_field("processPath", process.map_or("", |owner| &owner.path))?;
        object.serialize_field("specialProxy", &self.special_proxy)?;
        object.serialize_field("specialRules", &self.special_rules)?;
        object.serialize_field("remoteDestination", &self.remote)?;
        object.serialize_field("dscp", &self.dscp)?;
        object.serialize_field("sniffHost", &self.sniff_host)?;
        object.end()
    }
}

// 两条链均从实际出站向外列到最外层组。查询或推送连接列表时直接写入
// 序列化器，不为每条连接额外分配两个临时数组。
enum Chain<'a> {
    Proxies(&'a str, &'a [String]),
    Providers(&'a str, usize),
}

impl Serialize for Chain<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Proxies(proxy, groups) => serializer
                .collect_seq(std::iter::once(proxy).chain(groups.iter().rev().map(String::as_str))),
            Self::Providers(name, depth) => {
                serializer.collect_seq(std::iter::once(name).chain(std::iter::repeat_n("", depth)))
            }
        }
    }
}

impl Serialize for Connection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = self
            .snapshot_fields
            .get_or_init(|| {
                Ok(SnapshotFields {
                    metadata: to_raw_value(&self.metadata)?,
                    start: crate::go_time::rfc3339_nano(self.start),
                })
            })
            .as_ref()
            .map_err(serde::ser::Error::custom)?;
        let (rule, payload) = self
            .metadata
            .rule
            .as_ref()
            .map_or(("", ""), |(rule, payload)| (*rule, payload.as_str()));
        let chains = Chain::Proxies(&self.metadata.proxy, &self.metadata.groups);
        let provider_chains = Chain::Providers(&self.metadata.provider, self.metadata.groups.len());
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
    count_global: bool,
    /// 直连出站的回环登记，随连接记录一起释放。
    pub(crate) loopback: Option<crate::outbound::loopback::Registration>,
    /// Keeps the nodes of a replaced configuration, and the sessions they own, open while the
    /// connection uses them.
    pub(crate) outbounds: Option<Arc<crate::outbound::Outbounds>>,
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

#[cfg(any(target_os = "linux", target_os = "android"))]
fn resident_memory() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = stat.split_ascii_whitespace().nth(1)?.parse().ok()?;
    pages.checked_mul(rustix::param::page_size() as u64)
}

#[cfg(target_os = "macos")]
fn resident_memory() -> Option<u64> {
    // SAFETY: all-zero is a valid value, and the call writes at most `size` bytes.
    unsafe {
        let mut usage: libc::proc_taskinfo = std::mem::zeroed();
        let size = std::mem::size_of_val(&usage) as libc::c_int;
        let written = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut usage).cast(),
            size,
        );
        (written == size).then_some(usage.pti_resident_size)
    }
}

#[cfg(target_os = "freebsd")]
fn resident_memory() -> Option<u64> {
    // SAFETY: all-zero is a valid value, and the call writes at most `size` bytes.
    unsafe {
        let query = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            libc::getpid(),
        ];
        let mut process: libc::kinfo_proc = std::mem::zeroed();
        let mut size = std::mem::size_of_val(&process);
        let result = libc::sysctl(
            query.as_ptr(),
            query.len() as _,
            (&raw mut process).cast(),
            &mut size,
            std::ptr::null(),
            0,
        );
        let page = u64::try_from(libc::sysconf(libc::_SC_PAGESIZE)).ok()?;
        (result == 0).then_some(process.ki_rssize as u64 * page)
    }
}

#[cfg(windows)]
fn resident_memory() -> Option<u64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut usage = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of_val(&usage) as u32;
    // SAFETY: the structure has the size passed along.
    let found = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut usage, size) };
    (found != 0).then_some(usage.WorkingSetSize as u64)
}

fn log_source(source: SocketAddr, owner: Option<&Owner>) -> String {
    let source = SocketAddr::new(source.ip().to_canonical(), source.port());
    match owner {
        Some(owner) if !owner.name().is_empty() && owner.uid != 0 => {
            format!("{source}({}, uid={})", owner.name(), owner.uid)
        }
        Some(owner) if !owner.name().is_empty() => format!("{source}({})", owner.name()),
        Some(owner) if owner.uid != 0 => format!("{source}(uid={})", owner.uid),
        _ => source.to_string(),
    }
}

fn log_destination(route: &Route) -> String {
    if let Ok(ip) = route.target.host.parse::<IpAddr>()
        && route.host.is_empty()
    {
        SocketAddr::new(ip, route.target.port).to_string()
    } else {
        let host = if route.host.is_empty() {
            &route.target.host
        } else {
            &route.host
        };
        format!("{host}:{}", route.target.port)
    }
}

/// 拨号失败日志中的出站、匹配规则与连接两端，格式同 mihomo 的 `logMetadataErr`。
pub fn dial_label(route: &Route, source: SocketAddr) -> String {
    let source = log_source(source, route.process.as_deref());
    let proxy = route
        .selection
        .groups
        .first()
        .map_or_else(|| route.selection.policy.name(), String::as_str);
    let matched = route
        .rule
        .as_ref()
        .map_or_else(String::new, |(kind, value)| {
            format!(" (match {kind}/{value})")
        });
    format!("{proxy}{matched} {source} --> {}", log_destination(route))
}

/// 一次拨号的失败告警。与 mihomo 相同，重试期间每次尝试失败各记一条。
pub struct DialReport {
    network: &'static str,
    label: String,
    destination: String,
    /// 最近一次失败是否已由重试循环记录。
    reported: AtomicBool,
}

impl DialReport {
    pub fn tcp(route: &Route, source: SocketAddr) -> Self {
        Self {
            network: "TCP",
            label: dial_label(route, source),
            destination: log_destination(route),
            reported: AtomicBool::new(false),
        }
    }

    /// `label` 由 [`dial_label`] 在路由后生成。
    pub fn udp(label: &str) -> Self {
        Self {
            network: "UDP",
            label: label.to_owned(),
            destination: String::new(),
            reported: AtomicBool::new(false),
        }
    }

    /// 重试循环开始一次尝试，此后的失败尚未记录。
    pub(super) fn attempt(&self) {
        self.reported.store(false, Ordering::Relaxed);
    }

    /// 重试循环记录一次失败。
    pub(super) fn failed(&self, error: &io::Error) {
        self.log(error);
        self.reported.store(true, Ordering::Relaxed);
    }

    /// 拨号以 `error` 结束，重试循环没有记录过它时补记。
    pub(super) fn finish(&self, error: &io::Error) {
        if !self.reported.load(Ordering::Relaxed) {
            self.log(error);
        }
    }

    fn log(&self, error: &io::Error) {
        crate::logging::log(LogLevel::Warning, || {
            let refused = self.network == "TCP"
                && error.kind() == io::ErrorKind::ConnectionRefused
                && error.get_ref().is_none();
            let detail = if refused {
                format!("dial tcp {}: connect: connection refused", self.destination)
            } else {
                error.to_string()
            };
            format!("[{}] dial {} error: {detail}", self.network, self.label)
        });
    }
}

impl Manager {
    fn unregister(&self, connection: &Connection) {
        self.connections.lock().unwrap().remove(&connection.id);
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEvent> {
        crate::logging::subscribe()
    }

    fn publish_log(&self, level: LogLevel, message: impl FnOnce() -> String) {
        crate::logging::log(level, message);
    }

    pub fn register(self: &Arc<Self>, metadata: Metadata, mode: Mode) -> Guard {
        self.publish_log(LogLevel::Info, || {
            let source = log_source(metadata.source, metadata.process.as_deref());
            let target = match metadata.destination {
                Some(address) if metadata.host.is_empty() => {
                    SocketAddr::new(address, metadata.destination_port).to_string()
                }
                _ => format!("{}:{}", metadata.host, metadata.destination_port),
            };
            let chain = metadata.groups.first().map_or_else(
                || metadata.proxy.clone(),
                |group| format!("{group}[{}]", metadata.proxy),
            );
            let route = match (&metadata.rule, mode) {
                _ if !metadata.special_proxy.is_empty() => format!("using {chain}"),
                (Some((kind, payload)), _) if payload.is_empty() => {
                    format!("match {kind} using {chain}")
                }
                (Some((kind, payload)), _) => format!("match {kind}({payload}) using {chain}"),
                (None, Mode::Global) => "using GLOBAL".to_owned(),
                (None, Mode::Direct) => "using DIRECT".to_owned(),
                (None, Mode::Rule) => format!("doesn't match any rule using {chain}"),
            };
            let network = metadata.network.to_ascii_uppercase();
            format!("[{network}] {source} --> {target} {route}")
        });
        self.track(metadata, true)
    }

    pub(super) fn register_inner(self: &Arc<Self>, metadata: Metadata) -> Guard {
        self.track(metadata, false)
    }

    fn track(self: &Arc<Self>, metadata: Metadata, count_global: bool) -> Guard {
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
            count_global,
            loopback: None,
            outbounds: None,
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

    /// Bytes relayed in both directions since startup.
    pub(crate) fn transferred(&self) -> u64 {
        self.upload.load(Ordering::Relaxed) + self.download.load(Ordering::Relaxed)
    }

    /// The number of tracked connections.
    pub(crate) fn active(&self) -> usize {
        self.connections.lock().unwrap().len()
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

/// Counts the uploads of a connection apart from its [`Guard`].
pub(crate) struct Uploads {
    /// Absent when the connection does not count towards the global traffic.
    manager: Option<Arc<Manager>>,
    connection: Arc<Connection>,
}

impl Uploads {
    pub(crate) fn add(&self, amount: usize) {
        self.connection
            .upload
            .fetch_add(amount as u64, Ordering::Relaxed);
        if let Some(manager) = &self.manager {
            manager.upload.fetch_add(amount as u64, Ordering::Relaxed);
        }
    }
}

impl Guard {
    /// 内层连接的实际使用期可以短于底层套接字的排空期。会话或转发任务
    /// 任一先结束就撤销登记，不向仍在发送关闭帧的转发任务发取消信号。
    pub(crate) fn session_end(&self) -> SessionEnd {
        debug_assert!(!self.count_global);
        SessionEnd {
            manager: Arc::clone(&self.manager),
            connection: Arc::clone(&self.connection),
        }
    }

    pub(crate) fn uploads(&self) -> Uploads {
        Uploads {
            manager: self.count_global.then(|| Arc::clone(&self.manager)),
            connection: Arc::clone(&self.connection),
        }
    }

    pub fn uploaded(&self, amount: usize) {
        self.connection
            .upload
            .fetch_add(amount as u64, Ordering::Relaxed);
        if self.count_global {
            self.manager
                .upload
                .fetch_add(amount as u64, Ordering::Relaxed);
        }
    }

    pub fn downloaded(&self, amount: usize) {
        self.connection
            .download
            .fetch_add(amount as u64, Ordering::Relaxed);
        if self.count_global {
            self.manager
                .download
                .fetch_add(amount as u64, Ordering::Relaxed);
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.manager.unregister(&self.connection);
    }
}

pub(crate) struct SessionEnd {
    manager: Arc<Manager>,
    connection: Arc<Connection>,
}

impl Drop for SessionEnd {
    fn drop(&mut self) {
        self.manager.unregister(&self.connection);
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

#[cfg(test)]
mod tests {
    use super::Chain;

    #[test]
    fn connection_chains_are_aligned_from_leaf_to_outermost_group() {
        use serde_json::{json, to_value};

        let groups = ["Outer".to_owned(), "Inner".to_owned()];
        assert_eq!(
            to_value(Chain::Proxies("Node", &groups)).unwrap(),
            json!(["Node", "Inner", "Outer"])
        );
        assert_eq!(
            to_value(Chain::Providers("Source", groups.len())).unwrap(),
            json!(["Source", "", ""])
        );
        assert_eq!(
            to_value(Chain::Proxies("DIRECT", &[])).unwrap(),
            json!(["DIRECT"])
        );
        assert_eq!(to_value(Chain::Providers("", 0)).unwrap(), json!([""]));
    }
}
