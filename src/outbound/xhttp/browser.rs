//! Browser request headers that mihomo's XHTTP client adds, from `transport/xhttp/browser.go`.
//!
//! Without a `User-Agent`, or with one of the names below as its value, requests carry the
//! headers of that browser's `fetch()` call. Versions follow the release cadence from the current
//! date, skewed by a random delay, and stay fixed for the process like the Go package variables.

use std::sync::LazyLock;

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use chrono::{Datelike, NaiveDate, Utc};

const DAY: i64 = 86_400;

fn days(year: i32, month: u32, day: u32) -> i64 {
    NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map_or(0, |time| time.and_utc().timestamp() / DAY)
}

fn today() -> i64 {
    Utc::now().timestamp() / DAY
}

/// `math.Floor(math.Pow(randv2.Float64(), power) * scale)`.
fn skew(power: i32, scale: f64) -> i64 {
    (rand::random::<f64>().powi(power) * scale).floor() as i64
}

fn chrome_version() -> i64 {
    // Chrome 144 was released on 2026-01-13.
    let elapsed = today() - days(2026, 1, 13) - 35 - skew(2, 105.0);
    (144 + elapsed / 35).max(144)
}

fn firefox_version() -> i64 {
    let elapsed = today() - days(2024, 7, 29) - 25 - skew(2, 50.0);
    elapsed / 30 + 128
}

fn curl_version() -> String {
    // curl 8.0.0 was released on 2023-03-20.
    let elapsed = today() - days(2023, 3, 20) - 60 - skew(2, 165.0);
    format!("8.{}.0", elapsed / 57)
}

const SAFARI_MINOR: [i64; 25] = [
    0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
];

fn safari_version() -> String {
    let now = Utc::now().timestamp();
    let delay = skew(3, 75.0) * DAY;
    let mut year = Utc::now().year();
    let mut split = days(year, 9, 23) * DAY + delay;
    if now < split {
        year -= 1;
        split = days(year, 9, 23) * DAY + delay;
    }
    let index = ((now - split) / 1_296_000).clamp(0, SAFARI_MINOR.len() as i64 - 1);
    format!("{}.{}", year - 1999, SAFARI_MINOR[index as usize])
}

const GREASE: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const GREASE_VERSION: [&str; 3] = ["8", "99", "24"];
const SHUFFLE: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// The `Sec-CH-UA` brand list with the GREASE brand and order Chromium derives from the version.
fn client_hints(version: i64, fork: &str) -> String {
    let seed = version as usize;
    let brands = [
        format!(
            "\"Not{}A{}Brand\";v=\"{}\"",
            GREASE[seed % GREASE.len()],
            GREASE[(seed + 1) % GREASE.len()],
            GREASE_VERSION[seed % GREASE_VERSION.len()],
        ),
        format!("\"Chromium\";v=\"{version}\""),
        format!("\"{fork}\";v=\"{version}\""),
    ];
    let mut shuffled = [""; 3];
    for (brand, &position) in brands.iter().zip(&SHUFFLE[seed % SHUFFLE.len()]) {
        shuffled[position] = brand;
    }
    shuffled.join(", ")
}

struct Agents {
    chrome: String,
    chrome_hints: String,
    edge: String,
    edge_hints: String,
    firefox: String,
    safari: String,
    curl: String,
}

static AGENTS: LazyLock<Agents> = LazyLock::new(|| {
    let chrome_version = chrome_version();
    let chrome = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_version}.0.0.0 Safari/537.36"
    );
    let firefox = firefox_version();
    Agents {
        edge: format!("{chrome}Edg/{chrome_version}.0.0.0"),
        chrome_hints: client_hints(chrome_version, "Google Chrome"),
        edge_hints: client_hints(chrome_version, "Microsoft Edge"),
        chrome,
        firefox: format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0"
        ),
        safari: format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Safari/605.1.15",
            safari_version()
        ),
        curl: format!("curl/{}", curl_version()),
    }
});

/// How the request's `User-Agent` is finally sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Agent {
    /// The header map holds the value to send.
    Headers,
    /// `golang`: Go's HTTP client adds its own default for the protocol in use.
    GoDefault,
}

fn set(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

fn set_if_blank(headers: &mut HeaderMap, name: HeaderName, value: &'static str) {
    if headers.get(&name).is_none_or(HeaderValue::is_empty) {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// Adds the headers of `TryDefaultHeadersWith(header, "fetch")`.
pub(super) fn apply(headers: &mut HeaderMap) -> Agent {
    let browser = match headers.get(header::USER_AGENT) {
        None => "chrome",
        Some(value) => match value.as_bytes() {
            b"chrome" => "chrome",
            b"edge" => "edge",
            b"firefox" => "firefox",
            b"safari" => "safari",
            b"curl" => "curl",
            b"golang" => "golang",
            // Go omits an empty `User-Agent` instead of sending its default.
            b"" => {
                headers.remove(header::USER_AGENT);
                return Agent::Headers;
            }
            _ => return Agent::Headers,
        },
    };
    let agents = &*AGENTS;
    let hints = HeaderName::from_static("sec-ch-ua");
    let mobile = HeaderName::from_static("sec-ch-ua-mobile");
    let platform = HeaderName::from_static("sec-ch-ua-platform");
    let dnt = HeaderName::from_static("dnt");
    match browser {
        "chrome" | "edge" => {
            let (agent, client_hints) = if browser == "chrome" {
                (&agents.chrome, &agents.chrome_hints)
            } else {
                (&agents.edge, &agents.edge_hints)
            };
            set(headers, hints, client_hints);
            headers.insert(mobile, HeaderValue::from_static("?0"));
            headers.insert(platform, HeaderValue::from_static("\"Windows\""));
            headers.insert(dnt, HeaderValue::from_static("1"));
            set(headers, header::USER_AGENT, agent);
            headers.insert(
                header::ACCEPT_LANGUAGE,
                HeaderValue::from_static("en-US,en;q=0.9"),
            );
        }
        "firefox" => {
            set(headers, header::USER_AGENT, &agents.firefox);
            headers.insert(dnt, HeaderValue::from_static("1"));
            headers.insert(
                header::ACCEPT_LANGUAGE,
                HeaderValue::from_static("en-US,en;q=0.5"),
            );
        }
        "safari" => {
            set(headers, header::USER_AGENT, &agents.safari);
            headers.insert(
                header::ACCEPT_LANGUAGE,
                HeaderValue::from_static("en-US,en;q=0.9"),
            );
        }
        "golang" => {
            headers.remove(header::USER_AGENT);
            return Agent::GoDefault;
        }
        _ => {
            set(headers, header::USER_AGENT, &agents.curl);
            return Agent::Headers;
        }
    }
    headers.insert(
        HeaderName::from_static("sec-fetch-mode"),
        HeaderValue::from_static("cors"),
    );
    headers.insert(
        HeaderName::from_static("sec-fetch-dest"),
        HeaderValue::from_static("empty"),
    );
    headers.insert(
        HeaderName::from_static("sec-fetch-site"),
        HeaderValue::from_static("same-origin"),
    );
    let priority = match browser {
        "firefox" => "u=4",
        "safari" => "u=3, i",
        _ => "u=1, i",
    };
    set_if_blank(headers, HeaderName::from_static("priority"), priority);
    set_if_blank(headers, header::CACHE_CONTROL, "no-cache");
    set_if_blank(headers, header::PRAGMA, "no-cache");
    set_if_blank(headers, header::ACCEPT, "*/*");
    Agent::Headers
}

/// The `User-Agent` Go's HTTP/1.1, HTTP/2 and quic-go HTTP/3 clients send when none is set.
pub(super) fn go_default(protocol: &str) -> &'static str {
    match protocol {
        "http/1.1" => "Go-http-client/1.1",
        "h3" => "quic-go HTTP/3",
        _ => "Go-http-client/2.0",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hints_follow_chromium_grease() {
        // Seed 150: GREASE[7] = ";", GREASE[8] = "=", version "8", order [0, 1, 2].
        assert_eq!(
            client_hints(150, "Google Chrome"),
            "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\""
        );
        // Seed 151: order [0, 2, 1] puts Chromium last.
        assert_eq!(
            client_hints(151, "Google Chrome"),
            "\"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\""
        );
    }

    #[test]
    fn custom_agent_is_left_alone() {
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, HeaderValue::from_static("custom"));
        assert_eq!(apply(&mut headers), Agent::Headers);
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn default_is_chrome_fetch() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=1"));
        apply(&mut headers);
        assert!(
            headers[header::USER_AGENT]
                .to_str()
                .unwrap()
                .contains("Chrome/")
        );
        assert_eq!(headers["sec-fetch-mode"], "cors");
        assert_eq!(headers["priority"], "u=1, i");
        assert_eq!(headers[header::CACHE_CONTROL], "max-age=1");
        assert_eq!(headers[header::ACCEPT], "*/*");
    }
}
