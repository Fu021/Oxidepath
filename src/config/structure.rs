//! mihomo's `common/structure` decoding rules, applied to a configuration section before typed
//! parsing.
//!
//! mihomo decodes proxies, named listeners, proxy groups and providers from YAML maps by struct
//! tags. A key without an exact match is looked up ignoring letter case, and for proxies and
//! listeners also treating `_` as `-`. Values are converted weakly to the field's type: integers
//! to booleans, numeric strings to integers and numbers to strings. Null values leave a field
//! unset. The field tables come from the pinned mihomo source through
//! `compat/structure_schema.py`.

#[rustfmt::skip]
mod schema;

use serde_json::{Map, Number, Value};

#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Bool,
    Int,
    Uint,
    Float,
    Str,
    Struct(usize),
    List(&'static Kind),
    /// A map whose keys are kept as written and whose values are decoded as the element kind.
    Map(&'static Kind),
    Other,
}

type Table = &'static [&'static [(&'static str, Kind, bool)]];

struct Decoder {
    table: Table,
    underscore: bool,
}

/// Proxy types supported by the runtime, a subset of the generated schema.
const PROXY_TYPES: &[&str] = &[
    "ss",
    "ssr",
    "socks5",
    "http",
    "vmess",
    "vless",
    "snell",
    "trojan",
    "hysteria",
    "hysteria2",
    "wireguard",
    "tuic",
    "shadowquic",
    "gost-relay",
    "direct",
    "dns",
    "reject",
    "rematch",
    "ssh",
    "mieru",
    "anytls",
    "sudoku",
    "masque",
    "naive",
    "trusttunnel",
    "openvpn",
    "tailscale",
    "zerotier",
    "easytier",
];

pub(crate) fn proxy(value: &mut Value) -> Result<(), String> {
    // `ParseProxy` requires a string type before decoding; serde would otherwise read an
    // integer type as a variant index.
    let Some(proxy_type) = kind(value) else {
        return Err("missing type".into());
    };
    if !PROXY_TYPES.contains(&proxy_type) {
        return Err(format!("unsupport proxy type: {proxy_type}"));
    }
    let Some(index) = kind(value).and_then(schema::proxy) else {
        return Ok(());
    };
    let decoder = Decoder {
        table: schema::PROXY,
        underscore: true,
    };
    decoder.decode(value, index, false)
}

/// Normalizes a named listener like mihomo's `listener.ParseListener`, keeping only the fields its
/// type reads when `prune` is set.
pub(crate) fn listener(value: &mut Value, prune: bool) -> Result<(), String> {
    let Some(index) = kind(value).and_then(schema::listener) else {
        return Ok(());
    };
    let decoder = Decoder {
        table: schema::INBOUND,
        underscore: true,
    };
    decoder.decode(value, index, prune)
}

/// Normalizes a proxy group, which mihomo decodes once for the common options, including the
/// type, and once for the options of its type.
pub(crate) fn group(value: &mut Value) -> Result<(), String> {
    let decoder = Decoder {
        table: schema::GROUP,
        underscore: false,
    };
    decoder.decode(value, schema::GROUP_COMMON, false)?;
    match kind(value).and_then(schema::group) {
        Some(index) => decoder.decode(value, index, false),
        None => Ok(()),
    }
}

pub(crate) fn proxy_provider(value: &mut Value) -> Result<(), String> {
    let decoder = Decoder {
        table: schema::PROVIDER,
        underscore: false,
    };
    decoder.decode(value, schema::PROXY_PROVIDER, false)
}

pub(crate) fn rule_provider(value: &mut Value) -> Result<(), String> {
    let decoder = Decoder {
        table: schema::PROVIDER,
        underscore: false,
    };
    decoder.decode(value, schema::RULE_PROVIDER, false)
}

/// mihomo reads the type of nodes and listeners with an exact `type` key before decoding.
fn kind(value: &Value) -> Option<&str> {
    value.get("type").and_then(Value::as_str)
}

impl Decoder {
    fn decode(&self, value: &mut Value, index: usize, prune: bool) -> Result<(), String> {
        let mut errors = Vec::new();
        self.object(value, index, prune, "", &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join(","))
        }
    }

    fn matches(&self, key: &str, field: &str) -> bool {
        // 多数键是 ASCII。逐字节比较，避免每遇到一个省略选项就为所有剩余键创建小写副本。
        if key.is_ascii() && field.is_ascii() {
            if key.len() != field.len() {
                return false;
            }
            return key.bytes().zip(field.bytes()).all(|(a, b)| {
                a.eq_ignore_ascii_case(&b)
                    || self.underscore && matches!((a, b), (b'_', b'-') | (b'-', b'_'))
            });
        }
        let fold = |c: char| if self.underscore && c == '_' { '-' } else { c }.to_lowercase();
        key.chars().flat_map(fold).eq(field.chars().flat_map(fold))
    }

    /// Decodes a map into the struct at `index`. A field whose key is missing and not tagged
    /// `omitempty` is reported as unset, while a null value leaves the field at its zero value.
    fn object(
        &self,
        value: &mut Value,
        index: usize,
        prune: bool,
        path: &str,
        errors: &mut Vec<String>,
    ) {
        let Value::Object(map) = value else {
            return;
        };
        let mut decoded = Map::new();
        let mut unset = Vec::new();
        for &(field, kind, required) in self.table[index] {
            let Some(mut item) = map.remove(field).or_else(|| {
                let key = map.keys().find(|key| self.matches(key, field))?.clone();
                map.remove(&key)
            }) else {
                if required {
                    unset.push(field);
                }
                continue;
            };
            // 没有键名标签的字段以 Go 字段名报告，类型化选项按小写读取。
            let stored = if field.starts_with(|first: char| first.is_ascii_uppercase()) {
                field.to_ascii_lowercase()
            } else {
                field.to_owned()
            };
            if item.is_null() {
                if let Some(zero) = required.then(|| self.zero(kind)).flatten() {
                    decoded.insert(stored, zero);
                }
                continue;
            }
            let nested;
            let name = if path.is_empty() {
                field
            } else {
                nested = format!("{path}.{field}");
                &nested
            };
            self.convert(&mut item, kind, name, errors);
            decoded.insert(stored, item);
        }
        if !unset.is_empty() {
            unset.sort_unstable();
            errors.push(format!("'{path}' has unset fields: {}", unset.join(", ")));
        }
        if prune {
            if let Some(kind) = map.remove("type") {
                decoded.insert("type".into(), kind);
            }
            *map = decoded;
        } else {
            map.extend(decoded);
        }
    }

    /// The Go zero value of a field, where it has a JSON form the typed parsers accept. A zero
    /// struct carries the zero values of its required fields, which the typed parsers expect.
    fn zero(&self, kind: Kind) -> Option<Value> {
        Some(match kind {
            Kind::Bool => Value::Bool(false),
            Kind::Int | Kind::Uint | Kind::Float => Value::from(0),
            Kind::Str => Value::String(String::new()),
            Kind::Struct(index) => Value::Object(
                self.table[index]
                    .iter()
                    .filter(|(_, _, required)| *required)
                    .filter_map(|&(field, kind, _)| Some((field.to_owned(), self.zero(kind)?)))
                    .collect(),
            ),
            Kind::Map(_) => Value::Object(Map::new()),
            Kind::List(_) => Value::Array(Vec::new()),
            Kind::Other => return None,
        })
    }

    fn convert(&self, value: &mut Value, kind: Kind, path: &str, errors: &mut Vec<String>) {
        match (kind, &*value) {
            (Kind::Struct(_) | Kind::Map(_), Value::Object(_))
            | (Kind::List(_), Value::Array(_)) => {}
            (Kind::Struct(_) | Kind::Map(_), _) => {
                errors.push(format!("'{path}' expected a map, got '{}'", go_kind(value)));
                return;
            }
            (Kind::List(_), _) => {
                errors.push(format!("'{path}' is not a slice"));
                return;
            }
            (Kind::Str, Value::Bool(_) | Value::Array(_) | Value::Object(_))
            | (Kind::Bool, Value::String(_) | Value::Array(_) | Value::Object(_))
            | (Kind::Int, Value::Bool(_) | Value::Array(_) | Value::Object(_)) => {
                let target = match kind {
                    Kind::Str => "string",
                    Kind::Bool => "bool",
                    _ => "int",
                };
                errors.push(format!(
                    "'{path}' expected type '{target}', got unconvertible type '{}'",
                    go_type(value)
                ));
                return;
            }
            (Kind::Bool, Value::Number(number)) if number.is_f64() => {
                errors.push(format!(
                    "'{path}' expected type 'bool', got unconvertible type 'float64'"
                ));
                return;
            }
            (Kind::Int | Kind::Uint, Value::String(text)) => {
                let signed = matches!(kind, Kind::Int);
                if let Err(reason) = go_parse_int_checked(text, signed) {
                    let function = if signed { "ParseInt" } else { "ParseUint" };
                    errors.push(format!(
                        "cannot parse '{path}' as int: strconv.{function}: parsing {}: {reason}",
                        crate::logging::go_quote(text)
                    ));
                    return;
                }
            }
            _ => {}
        }
        match kind {
            Kind::Struct(index) => return self.object(value, index, false, path, errors),
            Kind::List(element) => {
                if let Value::Array(items) = value {
                    for (position, item) in items.iter_mut().enumerate() {
                        // A null element becomes the element type's zero value.
                        if item.is_null() {
                            if let Some(zero) = self.zero(*element) {
                                *item = zero;
                            }
                            continue;
                        }
                        self.convert(item, *element, &format!("{path}[{position}]"), errors);
                    }
                }
                return;
            }
            Kind::Map(element) => {
                if let Value::Object(entries) = value {
                    for (key, item) in entries {
                        if item.is_null() {
                            // decodeMapFromMap 也会检查 map[string]any。保留固定版的报错拼写。
                            errors.push(format!("filed {path}[{key}] invalid"));
                        } else if !matches!(element, Kind::Other) {
                            self.convert(item, *element, &format!("{path}[{key}]"), errors);
                        }
                    }
                }
                return;
            }
            _ => {}
        }
        let converted = match (kind, &*value) {
            (Kind::Bool, Value::Number(number)) => number
                .as_i64()
                .map(|number| number != 0)
                .or_else(|| number.as_u64().map(|number| number != 0))
                .map(Value::Bool),
            (Kind::Int, Value::Number(number)) => number
                .as_f64()
                .filter(|_| !number.is_i64() && !number.is_u64())
                .filter(|number| number.is_finite())
                .map(|number| Value::from(number.trunc() as i64)),
            (Kind::Uint, Value::Number(number)) => number
                .as_f64()
                .filter(|_| !number.is_i64() && !number.is_u64())
                .filter(|number| number.is_finite() && *number >= 0.0)
                .map(|number| Value::from(number.trunc() as u64)),
            (Kind::Int, Value::String(text)) => go_parse_int(text, true)
                .and_then(|number| i64::try_from(number).ok())
                .map(Value::from),
            (Kind::Uint, Value::String(text)) => go_parse_int(text, false)
                .and_then(|number| u64::try_from(number).ok())
                .map(Value::from),
            (Kind::Float, Value::Number(number)) if !number.is_f64() => number
                .as_f64()
                .and_then(Number::from_f64)
                .map(Value::Number),
            (Kind::Float, Value::String(text)) => text
                .parse::<f64>()
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number),
            (Kind::Str, Value::Number(number)) => Some(Value::String(
                match (number.as_i64(), number.as_u64(), number.as_f64()) {
                    (Some(number), ..) => number.to_string(),
                    (_, Some(number), _) => number.to_string(),
                    (.., Some(number)) => go_format_e(number),
                    _ => return,
                },
            )),
            _ => None,
        };
        if let Some(converted) = converted {
            *value = converted;
        }
    }
}

/// Parses an integer like Go's `strconv.ParseInt(text, 0, 64)`: an optional sign, a `0x`, `0o`,
/// `0b` or leading-zero octal prefix, and underscores between digits.
fn go_parse_int(text: &str, signed: bool) -> Option<i128> {
    go_parse_int_checked(text, signed).ok()
}

/// Like [`go_parse_int`], with Go's reason for a failure.
fn go_parse_int_checked(text: &str, signed: bool) -> Result<i128, &'static str> {
    const SYNTAX: &str = "invalid syntax";
    let (negative, digits) = match *text.as_bytes().first().ok_or(SYNTAX)? {
        b'+' if signed => (false, &text[1..]),
        b'-' if signed => (true, &text[1..]),
        _ => (false, text),
    };
    let lower = digits.to_ascii_lowercase();
    let (radix, body, prefixed) = if let Some(body) = lower.strip_prefix("0x") {
        (16, body, true)
    } else if let Some(body) = lower.strip_prefix("0o") {
        (8, body, true)
    } else if let Some(body) = lower.strip_prefix("0b") {
        (2, body, true)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..], true)
    } else {
        (10, lower.as_str(), false)
    };
    if !underscores_ok(body, prefixed) {
        return Err(SYNTAX);
    }
    let body = body.replace('_', "");
    // Rust's parser takes a sign of its own, Go's only the one handled above.
    if body.is_empty() || !body.chars().all(|digit| digit.is_digit(radix)) {
        return Err(SYNTAX);
    }
    const RANGE: &str = "value out of range";
    let magnitude = i128::from_str_radix(&body, radix).map_err(|_| RANGE)?;
    let number = if negative { -magnitude } else { magnitude };
    let range = if signed {
        i128::from(i64::MIN)..=i128::from(i64::MAX)
    } else {
        0..=i128::from(u64::MAX)
    };
    range.contains(&number).then_some(number).ok_or(RANGE)
}

/// The Go type name of a value decoded from YAML into `any`.
fn go_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "<nil>",
        Value::Bool(_) => "bool",
        Value::Number(number) if number.is_f64() => "float64",
        Value::Number(number) if number.is_u64() && !number.is_i64() => "uint64",
        Value::Number(_) => "int",
        Value::String(_) => "string",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
    }
}

/// The `reflect.Kind` of a value decoded from YAML into `any`.
fn go_kind(value: &Value) -> &'static str {
    match value {
        Value::Array(_) => "slice",
        Value::Object(_) => "map",
        value => go_type(value),
    }
}

/// Go accepts underscores only between digits, or right after a base prefix.
fn underscores_ok(body: &str, prefixed: bool) -> bool {
    let mut previous_digit = prefixed;
    for byte in body.bytes() {
        if byte == b'_' {
            if !previous_digit {
                return false;
            }
            previous_digit = false;
        } else {
            previous_digit = true;
        }
    }
    previous_digit || body.is_empty()
}

/// Formats a float like Go's `strconv.FormatFloat(number, 'E', -1, 64)`.
fn go_format_e(number: f64) -> String {
    if number.is_nan() {
        return "NaN".into();
    }
    if number.is_infinite() {
        return if number > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    let formatted = format!("{number:e}");
    let (mantissa, exponent) = formatted.split_once('e').unwrap_or((&formatted, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}E{sign}{:02}", exponent.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn provider_payload_checks_the_outer_mapping_before_filtering() {
        let mut value = json!({"type":"inline", "filter":"^kept$", "payload":[
            {"name":"kept", "extra":[null, {"v":null}]},
            {"name":"skipped", "udp":null}
        ]});
        assert_eq!(
            proxy_provider(&mut value).unwrap_err(),
            "filed payload[1][udp] invalid"
        );
        let mut value = json!({"type":"inline", "payload":[
            {"name":"kept", "extra":[null, {"v":null}], "more":{"k":null}}
        ]});
        let before = value.clone();
        proxy_provider(&mut value).unwrap();
        assert_eq!(value, before);
    }

    #[test]
    fn keys_and_values_follow_reference_decoder() {
        let mut node = json!({
            "name": "a", "type": "socks5", "server": "127.0.0.1", "PORT": "0x50",
            "Skip_Cert_Verify": 1, "udp": null, "password": 1.5, "username": 7,
        });
        proxy(&mut node).unwrap();
        assert_eq!(node["port"], 80);
        assert_eq!(node["skip-cert-verify"], true);
        assert_eq!(node["password"], "1.5E+00");
        assert_eq!(node["username"], "7");
        assert!(node.get("udp").is_none());
        let mut exact = json!({"name": "a", "type": "socks5", "server": "a", "port": 1, "PORT": 2});
        proxy(&mut exact).unwrap();
        assert_eq!(exact["port"], 1);
        let mut group_value =
            json!({"name": "g", "type": "url-test", "Interval": "300", "lazy_x": 1});
        group(&mut group_value).unwrap();
        assert_eq!(group_value["interval"], 300);
        assert_eq!(group_value["lazy_x"], 1);
        let mut vmess = json!({"name": "v", "type": "vmess", "server": "a", "port": 1, "uuid": "u",
            "cipher": "auto", "ws-opts": {"Headers": {"Host": 1}}});
        assert_eq!(
            proxy(&mut vmess).unwrap_err(),
            "'' has unset fields: alterId"
        );
        assert_eq!(vmess["ws-opts"]["headers"]["Host"], "1");
        let mut nulls = json!({"name": "s", "type": "socks5", "server": "a", "port": null,
            "tls": null, "alpn": [null]});
        proxy(&mut nulls).unwrap();
        assert_eq!(nulls["port"], 0);
        assert!(nulls.get("tls").is_none());
    }

    #[test]
    fn key_comparison_preserves_case_and_separator_rules() {
        for underscore in [false, true] {
            let decoder = Decoder {
                table: schema::PROXY,
                underscore,
            };
            for (key, field, expected) in [
                ("Port", "port", true),
                ("PORTS", "port", false),
                ("HTTP_PORT", "http-port", underscore),
                ("http-port", "HTTP_port", underscore),
                ("http_port", "http.port", false),
                ("KEY_Foo", "key-foo", underscore),
                ("İ", "i\u{307}", true),
                ("Σ", "ς", false),
                ("ß", "ss", false),
            ] {
                assert_eq!(decoder.matches(key, field), expected, "{key}/{field}");
            }
        }
    }

    #[test]
    fn integers_parse_like_go() {
        assert_eq!(go_parse_int("010", true), Some(8));
        assert_eq!(go_parse_int("08", true), None);
        assert_eq!(go_parse_int("1_000", true), Some(1000));
        assert_eq!(go_parse_int("0x_1F", true), Some(31));
        assert_eq!(go_parse_int("_1", true), None);
        assert_eq!(go_parse_int("-0b11", true), Some(-3));
        assert_eq!(go_parse_int("-1", false), None);
        assert_eq!(go_parse_int("+1", false), None);
        assert_eq!(go_parse_int("+-1", true), None);
        assert_eq!(go_format_e(100.0), "1E+02");
        assert_eq!(go_format_e(0.000_123), "1.23E-04");
    }
}
