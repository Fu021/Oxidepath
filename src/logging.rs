//! 与 mihomo 一致的标准输出日志。
//!
//! mihomo 用 logrus 的 `TextFormatter` 写标准输出：时间格式为
//! `2006-01-02T15:04:05.000000000Z07:00`，按配置的 `log-level` 过滤。输出不是终端时
//! 每行形如 `time="…" level=info msg="…"`，值含字母数字和 `-._/@^+` 以外的字符时按
//! Go `%q` 加引号；输出是终端时改用带颜色的 `INFO[时间] 消息`。`CLICOLOR_FORCE`
//! 不为 `0` 时强制着色，`CLICOLOR_FORCE=0` 或 `CLICOLOR=0` 时不着色。

use std::{
    io::{IsTerminal, Write},
    sync::{
        LazyLock,
        atomic::{AtomicU8, Ordering},
    },
};

use crate::config::LogLevel;

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

static COLORED: LazyLock<bool> = LazyLock::new(|| {
    match std::env::var("CLICOLOR_FORCE") {
        Ok(force) if force != "0" => return true,
        Ok(_) => return false,
        Err(_) => {}
    }
    std::env::var("CLICOLOR").as_deref() != Ok("0") && std::io::stdout().is_terminal()
});

/// 设置标准输出的日志级别，对应配置和 `PATCH /configs` 的 `log-level`。
pub(crate) fn set_level(level: LogLevel) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// `level` 的日志是否会写到标准输出。
pub(crate) fn enabled(level: LogLevel) -> bool {
    level != LogLevel::Silent && level as u8 <= LEVEL.load(Ordering::Relaxed)
}

/// 按当前级别把一条日志写到标准输出。
pub(crate) fn print(level: LogLevel, message: &str) {
    if !enabled(level) {
        return;
    }
    let line = format_line(level, message, &timestamp(chrono::Local::now()), *COLORED);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(line.as_bytes());
    let _ = stdout.flush();
}

/// mihomo 的 `log.Fatalln` 直接交给 logrus，不受 `log-level` 过滤，级别为 `fatal`。
pub(crate) fn fatal(message: &str) {
    let line = format_named(
        "fatal",
        31,
        message,
        &timestamp(chrono::Local::now()),
        *COLORED,
    );
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(line.as_bytes());
    let _ = stdout.flush();
}

fn timestamp<Zone: chrono::TimeZone>(time: chrono::DateTime<Zone>) -> String
where
    Zone::Offset: std::fmt::Display,
{
    use chrono::Offset;

    let local = time.format("%Y-%m-%dT%H:%M:%S%.9f");
    let offset = time.offset().fix().local_minus_utc();
    if offset == 0 {
        format!("{local}Z")
    } else {
        format!("{local}{}", time.format("%:z"))
    }
}

fn format_line(level: LogLevel, message: &str, time: &str, colored: bool) -> String {
    let (name, color) = match level {
        LogLevel::Debug => ("debug", 37),
        LogLevel::Warning => ("warning", 33),
        LogLevel::Error => ("error", 31),
        _ => ("info", 36),
    };
    format_named(name, color, message, time, colored)
}

fn format_named(name: &str, color: u8, message: &str, time: &str, colored: bool) -> String {
    if colored {
        let label = name.to_ascii_uppercase();
        let label = &label[..4];
        format!("\x1b[{color}m{label}\x1b[0m[{time}] {message:<44} \n")
    } else {
        format!(
            "time={} level={name} msg={}\n",
            logrus_value(time),
            logrus_value(message)
        )
    }
}

/// logrus 的 `appendValue`：只含安全字符时原样输出，否则按 Go `%q` 引用。
fn logrus_value(value: &str) -> String {
    let plain = value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "-._/@^+".contains(character));
    if plain {
        value.to_owned()
    } else {
        go_quote(value)
    }
}

/// Go's `time.Duration.String` for a non-negative duration, such as
/// `9m59.999996295s` or `1.5ms`.
pub(crate) fn go_duration(nanos: u64) -> String {
    fn fraction(whole: u64, rest: u64, digits: usize) -> String {
        let rest = format!("{rest:0digits$}");
        let rest = rest.trim_end_matches('0');
        if rest.is_empty() {
            whole.to_string()
        } else {
            format!("{whole}.{rest}")
        }
    }
    match nanos {
        0 => "0s".into(),
        1..1_000 => format!("{nanos}ns"),
        1_000..1_000_000 => format!("{}µs", fraction(nanos / 1_000, nanos % 1_000, 3)),
        1_000_000..1_000_000_000 => {
            format!("{}ms", fraction(nanos / 1_000_000, nanos % 1_000_000, 6))
        }
        _ => {
            let total = nanos / 1_000_000_000;
            let seconds = fraction(total % 60, nanos % 1_000_000_000, 9);
            let (minutes, hours) = (total / 60 % 60, total / 3600);
            if hours > 0 {
                format!("{hours}h{minutes}m{seconds}s")
            } else if minutes > 0 {
                format!("{minutes}m{seconds}s")
            } else {
                format!("{seconds}s")
            }
        }
    }
}

/// The text of a Go `syscall.Errno`, such as `address already in use`.
pub(crate) fn go_errno(error: &std::io::Error) -> String {
    let text = error.to_string();
    let text = text
        .split_once(" (os error ")
        .map_or(text.as_str(), |(text, _)| text);
    let mut characters = text.chars();
    characters
        .next()
        .map(|first| first.to_lowercase().chain(characters).collect())
        .unwrap_or_default()
}

/// Go's `*net.OpError` for a failed listen, such as
/// `listen tcp 127.0.0.1:22: bind: permission denied`.
pub(crate) fn go_listen_error(network: &str, address: &str, error: &std::io::Error) -> String {
    if error.raw_os_error().is_some() {
        format!("listen {network} {address}: bind: {}", go_errno(error))
    } else {
        error.to_string()
    }
}

/// Go 的 `strconv.Quote`（输入为有效 UTF-8）。
pub(crate) fn go_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\x07' => quoted.push_str("\\a"),
            '\x08' => quoted.push_str("\\b"),
            '\x0c' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\x0b' => quoted.push_str("\\v"),
            character if (character as u32) < 0x20 || character == '\x7f' => {
                quoted.push_str(&format!("\\x{:02x}", character as u32));
            }
            character if character.is_control() => {
                quoted.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use chrono::{FixedOffset, TimeZone, Utc};

    use super::*;

    #[test]
    fn durations_match_go() {
        for (nanos, text) in [
            (0, "0s"),
            (999, "999ns"),
            (1_500, "1.5µs"),
            (1_000_000, "1ms"),
            (1_234_567, "1.234567ms"),
            (1_000_000_000, "1s"),
            (599_999_996_295, "9m59.999996295s"),
            (600_000_009_446, "10m0.000009446s"),
            (3_600_000_000_000, "1h0m0s"),
            (90_061_500_000_000, "25h1m1.5s"),
        ] {
            assert_eq!(go_duration(nanos), text);
        }
    }

    #[test]
    fn formats_like_logrus() {
        let utc = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(timestamp(utc), "2026-01-02T03:04:05.000000000Z");
        let east = FixedOffset::east_opt(8 * 3600)
            .unwrap()
            .from_utc_datetime(&utc.naive_utc());
        assert_eq!(timestamp(east), "2026-01-02T11:04:05.000000000+08:00");
        assert_eq!(
            format_line(LogLevel::Info, "[TCP] a --> b", "T", false),
            "time=T level=info msg=\"[TCP] a --> b\"\n"
        );
        assert_eq!(
            format_line(LogLevel::Warning, "plain-word", "T", false),
            "time=T level=warning msg=plain-word\n"
        );
        assert_eq!(
            format_line(LogLevel::Error, "x", "T", true),
            format!("\x1b[31mERRO\x1b[0m[T] x{} \n", " ".repeat(43))
        );
    }
}
