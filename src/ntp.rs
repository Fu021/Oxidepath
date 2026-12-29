//! mihomo's top-level `ntp` section.
//!
//! A background task queries the configured SNTP server and stores the
//! clock offset. Protocol timestamps and TLS certificate validity use
//! [`now`], which adds that offset to the system clock.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use portable_atomic::AtomicI64;
use serde::Deserialize;
use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};
use tokio_rustls::rustls::pki_types::UnixTime;
use tokio_util::sync::CancellationToken;

use crate::{
    config::LogLevel,
    egress,
    outbound::{Policy, SelectionContext},
    runtime::Snapshot,
};

fn log(level: LogLevel, message: &str) {
    crate::logging::print(level, message);
}

/// sing's `ntp.TimeLayout` in local time, `2006-01-02 15:04:05 -0700`.
fn time_layout(unix_nanos: i128) -> String {
    let seconds = unix_nanos.div_euclid(NANOS) as i64;
    let nanos = unix_nanos.rem_euclid(NANOS) as u32;
    chrono::DateTime::from_timestamp(seconds, nanos)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S %z")
                .to_string()
        })
        .unwrap_or_default()
}

static OFFSET_NANOS: AtomicI64 = AtomicI64::new(0);

const PACKET: usize = 48;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPTS: usize = 3;
const NTP_UNIX_OFFSET: i128 = 2_208_988_800;
const NANOS: i128 = 1_000_000_000;

/// The system clock corrected by the last NTP offset.
pub(crate) fn now() -> SystemTime {
    let offset = OFFSET_NANOS.load(Ordering::Relaxed);
    let now = SystemTime::now();
    if offset >= 0 {
        now + Duration::from_nanos(offset as u64)
    } else {
        now - Duration::from_nanos(offset.unsigned_abs())
    }
}

pub(crate) fn unix_seconds() -> u64 {
    now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(crate) fn unix_time() -> UnixTime {
    UnixTime::since_unix_epoch(now().duration_since(UNIX_EPOCH).unwrap_or_default())
}

fn set_offset(nanos: i64) {
    OFFSET_NANOS.store(nanos, Ordering::Relaxed);
    shadowsocks::clock::set_offset_nanos(nanos);
}

/// Supplies the corrected clock to rustls certificate checks.
#[derive(Debug)]
pub(crate) struct TimeProvider;

impl tokio_rustls::rustls::time_provider::TimeProvider for TimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(unix_time())
    }
}

impl rustls_shaped::time_provider::TimeProvider for TimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(unix_time())
    }
}

impl quinn_jls::rustls::time_provider::TimeProvider for TimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(unix_time())
    }
}

pub(crate) fn time_provider() -> Arc<TimeProvider> {
    Arc::new(TimeProvider)
}

#[derive(Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Settings {
    enable: bool,
    server: String,
    port: i64,
    interval: i64,
    dialer_proxy: String,
    write_to_system: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            server: "time.apple.com".into(),
            port: 123,
            interval: 30,
            dialer_proxy: String::new(),
            write_to_system: false,
        }
    }
}

pub(crate) struct Service {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Service {
    /// Starts querying when the section is enabled with a positive interval
    /// in minutes. The first query runs immediately.
    pub(crate) fn start(snapshot: &Arc<Snapshot>) -> Option<Self> {
        let settings = snapshot.config.ntp.clone();
        if !settings.enable || settings.interval <= 0 {
            return None;
        }
        log(
            LogLevel::Info,
            &format!(
                "NTP service start, sync system time is {}",
                settings.write_to_system
            ),
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn({
            let stop = stop.clone();
            let snapshot = Arc::clone(snapshot);
            let interval = Duration::from_secs(settings.interval as u64 * 60);
            async move {
                // 与 mihomo 相同，写入失败一次后本次服务不再尝试写入系统时间。
                let mut write = settings.write_to_system;
                loop {
                    if let Err(error) = synchronize(&settings, &snapshot, &stop, &mut write).await {
                        log(LogLevel::Warning, &format!("Sync time failed: {error}"));
                    }
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(interval) => {}
                    }
                }
            }
        });
        Some(Self { stop, task })
    }

    /// Stops the task and returns to the system clock.
    pub(crate) fn stop(self) {
        log(LogLevel::Info, "NTP service stop");
        self.stop.cancel();
        self.task.abort();
        set_offset(0);
    }
}

async fn synchronize(
    settings: &Settings,
    snapshot: &Snapshot,
    stop: &CancellationToken,
    write: &mut bool,
) -> io::Result<()> {
    let mut last = io::Error::other("no attempt");
    for _ in 0..ATTEMPTS {
        let exchange = exchange(settings, snapshot);
        let result = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            result = exchange => result,
        };
        match result {
            Ok((offset, transmit)) => {
                if !stop.is_cancelled() {
                    // mihomo's wording: a positive offset means the NTP clock is ahead.
                    let magnitude = crate::logging::go_duration(offset.unsigned_abs());
                    match offset.cmp(&0) {
                        std::cmp::Ordering::Greater => log(
                            LogLevel::Info,
                            &format!("System clock is ahead of NTP time by {magnitude}"),
                        ),
                        std::cmp::Ordering::Less => log(
                            LogLevel::Info,
                            &format!("System clock is behind NTP time by {magnitude}"),
                        ),
                        std::cmp::Ordering::Equal => {}
                    }
                    set_offset(offset);
                    if *write {
                        match set_system_time(transmit) {
                            Ok(()) => log(
                                LogLevel::Info,
                                &format!("Sync system time success: {}", time_layout(transmit)),
                            ),
                            Err(error) => {
                                log(
                                    LogLevel::Error,
                                    &format!(
                                        "Write time to system: {}",
                                        crate::logging::go_errno(&error)
                                    ),
                                );
                                *write = false;
                            }
                        }
                    }
                }
                return Ok(());
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// 将系统时间设为服务器的发送时间戳（Unix 纳秒）。
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn set_system_time(nanos: i128) -> io::Result<()> {
    let value = libc::timeval {
        tv_sec: nanos.div_euclid(NANOS) as _,
        tv_usec: (nanos.rem_euclid(NANOS) / 1_000) as _,
    };
    // SAFETY: value 是有效的 timeval，时区参数可以为空。
    if unsafe { libc::settimeofday(&value, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn set_system_time(nanos: i128) -> io::Result<()> {
    use chrono::{Datelike, Timelike};
    use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::SetSystemTime};

    let time = i64::try_from(nanos)
        .map(chrono::DateTime::from_timestamp_nanos)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let value = SYSTEMTIME {
        wYear: time.year() as u16,
        wMonth: time.month() as u16,
        wDayOfWeek: 0,
        wDay: time.day() as u16,
        wHour: time.hour() as u16,
        wMinute: time.minute() as u16,
        wSecond: time.second() as u16,
        wMilliseconds: time.timestamp_subsec_millis() as u16,
    };
    // SAFETY: value 在调用期间有效。
    if unsafe { SetSystemTime(&value) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn set_system_time(_: i128) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::InvalidInput))
}

/// 返回时钟偏差和服务器发送时间，均以纳秒计。
async fn exchange(settings: &Settings, snapshot: &Snapshot) -> io::Result<(i64, i128)> {
    let port = u16::try_from(settings.port)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ntp port"))?;
    let config = &snapshot.config;
    let resolver = snapshot.resolver.as_ref();
    let address = *config
        .lookup(&settings.server, port, resolver.map(Arc::as_ref))
        .await?
        .first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
    let mut request = [0; PACKET];
    // Leap indicator "not in sync", version 4, client mode. The transmit
    // timestamp is random, as in sing's client.
    request[0] = 0xe3;
    rand::fill(&mut request[40..]);
    let sent = SystemTime::now();
    let response = if settings.dialer_proxy.is_empty() {
        exchange_direct(address, &request).await?
    } else if !config.outbounds.contains(&settings.dialer_proxy) {
        return Err(io::Error::other(format!(
            "proxyName[{}] not found",
            settings.dialer_proxy
        )));
    } else {
        let selection = config.outbounds.resolve(
            &settings.dialer_proxy,
            SelectionContext {
                destination: Some(address.ip()),
                ..Default::default()
            },
        );
        match selection.policy {
            Policy::Direct | Policy::Compatible => exchange_direct(address, &request).await?,
            // mihomo's REJECT packet connection reads EOF.
            Policy::Reject => return Err(io::Error::other("EOF")),
            Policy::Proxy(entry) if selection.udp => timeout(
                READ_TIMEOUT,
                crate::dns::proxy_datagram_exchange(config, resolver, &entry, address, &request),
            )
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "ntp dialer-proxy {} cannot carry UDP",
                        settings.dialer_proxy
                    ),
                ));
            }
        }
    };
    let received = SystemTime::now();
    if response.len() < PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short ntp reply",
        ));
    }
    Ok((offset(sent, received, &response), timestamp(&response, 40)))
}

/// NTP 时间戳转换为 Unix 纳秒。
fn timestamp(response: &[u8], index: usize) -> i128 {
    let raw = u64::from_be_bytes(response[index..index + 8].try_into().unwrap());
    let seconds = i128::from(raw >> 32) - NTP_UNIX_OFFSET;
    let fraction = (i128::from(raw & 0xffff_ffff) * NANOS + (1 << 31)) >> 32;
    seconds * NANOS + fraction
}

async fn exchange_direct(address: SocketAddr, request: &[u8]) -> io::Result<Vec<u8>> {
    let socket: UdpSocket = egress::udp(address, None).await?;
    socket.connect(address).await?;
    socket.send(request).await?;
    let mut buffer = vec![0; 512];
    let size = timeout(READ_TIMEOUT, socket.recv(&mut buffer))
        .await
        .map_err(|_| {
            // Go's `*net.OpError` for the read deadline.
            let local = socket
                .local_addr()
                .map_or_else(|_| String::new(), |local| format!("{local}->"));
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("read udp {local}{address}: i/o timeout"),
            )
        })??;
    buffer.truncate(size);
    Ok(buffer)
}

/// `((receive - origin) + (transmit - destination)) / 2`, using the local
/// send and receive times as origin and destination.
fn offset(sent: SystemTime, received: SystemTime, response: &[u8]) -> i64 {
    let stamp = |index: usize| timestamp(response, index);
    let local = |time: SystemTime| {
        time.duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as i128)
    };
    let offset = ((stamp(32) - local(sent)) + (stamp(40) - local(received))) / 2;
    offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ntp(unix_nanos: i128) -> [u8; 8] {
        let seconds = unix_nanos.div_euclid(NANOS) + NTP_UNIX_OFFSET;
        let fraction = (unix_nanos.rem_euclid(NANOS) << 32) / NANOS;
        (((seconds as u64) << 32) | fraction as u64).to_be_bytes()
    }

    #[test]
    fn offset_averages_both_legs() {
        let sent = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let received = sent + Duration::from_millis(20);
        let base = 1_000_000 * NANOS;
        let mut response = [0; PACKET];
        response[32..40].copy_from_slice(&ntp(base + 600 * NANOS + 10_000_000));
        response[40..48].copy_from_slice(&ntp(base + 600 * NANOS + 10_000_000));
        let offset = offset(sent, received, &response);
        assert!((offset - 600 * NANOS as i64).abs() < 1_000, "{offset}");
    }
}
