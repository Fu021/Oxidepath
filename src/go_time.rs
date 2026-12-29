//! 控制器使用 Go 时间的 JSON 表示。UTC 后缀为 Z，秒的小数部分不保留末尾零。

use std::time::SystemTime;

pub(crate) fn rfc3339_nano(time: SystemTime) -> String {
    format_utc(time.into())
}

fn format_utc(time: chrono::DateTime<chrono::Utc>) -> String {
    let mut stamp = time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    if stamp.ends_with("0Z") {
        let end = stamp[..stamp.len() - 1]
            .trim_end_matches('0')
            .trim_end_matches('.')
            .len();
        stamp.truncate(end);
        stamp.push('Z');
    }
    stamp
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn trim_only_the_fractional_part() {
        for (nanos, suffix) in [
            (0, "Z"),
            (1, ".000000001Z"),
            (10, ".00000001Z"),
            (9_000, ".000009Z"),
            (100_000_000, ".1Z"),
            (123_400_000, ".1234Z"),
            (123_456_789, ".123456789Z"),
        ] {
            // Windows 的 SystemTime 以 100 ns 为单位。直接构造 UTC 时间，仍覆盖完整的 9 位精度。
            let time = chrono::DateTime::from_timestamp(10, nanos).unwrap();
            assert_eq!(format_utc(time), format!("1970-01-01T00:00:10{suffix}"));
        }
        assert_eq!(
            rfc3339_nano(SystemTime::UNIX_EPOCH - Duration::from_millis(100)),
            "1969-12-31T23:59:59.9Z"
        );
    }
}
