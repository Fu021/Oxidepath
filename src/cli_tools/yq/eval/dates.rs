//! yq uses Go's reference date in layout strings. Keep layout changes local
//! to the enclosed expression and leave the process time zone untouched.
use super::{Context, Expr, Node, Result, Row};
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use jiff::{Timestamp, tz::TimeZone};
use std::fmt::Write;

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";
const DAY: &str = "2006-01-02";

pub(super) fn timestamp(time: DateTime<Utc>) -> Node {
    Node::scalar(
        "!!timestamp",
        time.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

pub(super) fn from_unix(value: &Node) -> Result<Node> {
    let seconds = value.number().ok_or_else(|| {
        format!(
            "from_unix only works on numbers, found {} instead",
            value.tag()
        )
    })?;
    let seconds = seconds
        .as_i64()
        .or_else(|| seconds.as_f64().map(|n| n.floor() as i64))
        .ok_or("invalid Unix timestamp")?;
    let time = DateTime::from_timestamp(seconds, 0).ok_or("Unix timestamp is out of range")?;
    Ok(timestamp(time))
}

impl Context<'_> {
    pub(super) fn with_layout(&self, row: Row, layout: &Expr, body: &Expr) -> Result<Vec<Row>> {
        let layout = self.one(layout, &row)?;
        let mut scope = self.clone();
        scope.date_layout = Some(layout.text().unwrap_or_default().into());
        scope.eval(body, vec![row])
    }

    pub(super) fn datetime(&self, name: &str, row: &Row, arg: Option<&Expr>) -> Result<Node> {
        let layout = self.date_layout.as_deref().unwrap_or(RFC3339);
        let parameter = arg.map(|expr| self.one(expr, row)).transpose()?;
        let pattern = parameter.as_ref().and_then(Node::text).unwrap_or_default();
        // Load the requested zone first. An unknown zone takes precedence over
        // an invalid timestamp. Named zones never require reading user files.
        let zone = if name != "tz" || pattern == "Local" {
            None
        } else if pattern.is_empty() {
            Some(TimeZone::UTC)
        } else {
            Some(load_zone(pattern)?)
        };
        let value = row.node.text().unwrap_or_default();
        let time = parse(value, layout).map_err(|reason| {
            let path = row.display_path();
            if name == "format_datetime" {
                format!("could not parse datetime of [{path}]: {reason}")
            } else {
                format!("could not parse datetime of [{path}] using layout [{layout}]: {reason}")
            }
        })?;
        if name == "tz" {
            let local = match zone {
                Some(tz) => {
                    let instant = Timestamp::from_second(time.timestamp())
                        .map_err(|_| "timestamp outside the supported time zone range")?;
                    let offset = FixedOffset::east_opt(tz.to_offset(instant).seconds())
                        .ok_or("invalid time zone offset")?;
                    time.with_timezone(&offset)
                }
                None => time.with_timezone(&chrono::Local).fixed_offset(),
            };
            format_time(local, layout)
        } else if parameter.is_some() {
            format_time(time, pattern)
        } else {
            Ok(Node::int(time.timestamp()))
        }
    }
}

fn load_zone(name: &str) -> Result<TimeZone> {
    // The bundled TZif database is the only source enabled. Enforce IANA
    // spelling since the reference on Linux treats names as case-sensitive.
    TimeZone::get(name)
        .ok()
        .filter(|tz| tz.iana_name() == Some(name))
        .ok_or_else(|| {
            let reason = if name.starts_with(['/', '\\']) || name.contains("..") {
                "time: invalid location name".to_owned()
            } else {
                format!("unknown time zone {name}")
            };
            format!("could not load tz [{name}]: {reason}")
        })
}

fn format_time(time: DateTime<FixedOffset>, layout: &str) -> Result<Node> {
    let fmt = translate(layout, Some(&time))?;
    let mut out = String::new();
    write!(out, "{}", time.format(&fmt)).map_err(|_| "invalid datetime layout")?;
    Ok(Node::plain(out))
}

fn parse(value: &str, layout: &str) -> Result<DateTime<FixedOffset>> {
    if layout == RFC3339 {
        if let Ok(date) = DateTime::parse_from_rfc3339(value) {
            return Ok(date);
        }
    } else if layout != DAY {
        let fmt = translate(layout, None)?;
        if let Ok(time) = DateTime::parse_from_str(value, &fmt) {
            return Ok(time);
        }
        if let Ok(time) = NaiveDateTime::parse_from_str(value, &fmt) {
            return Ok(time.and_utc().fixed_offset());
        }
        if let Ok(day) = NaiveDate::parse_from_str(value, &fmt) {
            return Ok(day
                .and_time(chrono::NaiveTime::MIN)
                .and_utc()
                .fixed_offset());
        }
        if layout != "2006" {
            return Err(format!(
                "parsing time {value:?} as {layout:?}: invalid time"
            ));
        }
    }
    // The default layout also accepts a calendar date at midnight UTC.
    let layout = if layout == "2006" { layout } else { DAY };
    let mut rest = value;
    let mut number = |token: &str| {
        let wrong =
            || format!("parsing time {value:?} as {layout:?}: cannot parse {rest:?} as {token:?}");
        if token == "-" {
            rest = rest.strip_prefix('-').ok_or_else(wrong)?;
            return Ok(0);
        }
        let digits = rest.get(..token.len()).ok_or_else(wrong)?;
        if !digits.bytes().all(|v| v.is_ascii_digit()) {
            return Err(wrong());
        }
        let n = digits.parse::<u32>().map_err(|_| wrong())?;
        rest = &rest[token.len()..];
        Ok(n)
    };
    let year = number("2006")? as i32;
    let (month, day) = if layout == "2006" {
        (1, 1)
    } else {
        number("-")?;
        let month = number("01")?;
        if !(1..=12).contains(&month) {
            return Err(format!("parsing time {value:?}: month out of range"));
        }
        number("-")?;
        (month, number("02")?)
    };
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| format!("parsing time {value:?}: day out of range"))?;
    if !rest.is_empty() {
        return Err(format!("parsing time {value:?}: extra text: {rest:?}"));
    }
    Ok(date
        .and_time(chrono::NaiveTime::MIN)
        .and_utc()
        .fixed_offset())
}

fn translate(mut layout: &str, time: Option<&DateTime<FixedOffset>>) -> Result<String> {
    // Match longer forms first, so e.g. January never becomes Jan + uary.
    const PARTS: &[(&str, &str)] = &[
        ("January", "%B"),
        ("Jan", "%b"),
        ("Monday", "%A"),
        ("Mon", "%a"),
        ("2006", "%Y"),
        ("06", "%y"),
        ("01", "%m"),
        ("15", "%H"),
        ("1", "%-m"),
        ("002", "%j"),
        ("__2", "%_j"),
        ("_2", "%_d"),
        ("02", "%d"),
        ("2", "%-d"),
        ("03", "%I"),
        ("3", "%-I"),
        ("04", "%M"),
        ("4", "%-M"),
        ("05", "%S"),
        ("5", "%-S"),
        ("PM", "%p"),
        ("pm", "%P"),
        ("MST", "%Z"),
        ("Z07:00:00", "%::z"),
        ("-07:00:00", "%::z"),
        ("Z07:00", "%:z"),
        ("-07:00", "%:z"),
        ("Z0700", "%z"),
        ("-0700", "%z"),
        ("Z07", "%:::z"),
        ("-07", "%:::z"),
        ("%", "%%"),
    ];
    let mut out = String::new();
    while !layout.is_empty() {
        if out.len() > super::super::MAX_BYTES {
            return Err("datetime layout is too long".into());
        }
        if let Some(length) = fraction(layout) {
            let sep = &layout[..1];
            if let Some(t) = time {
                let ns = format!("{:09}", t.timestamp_subsec_nanos());
                let digits = &ns[..length];
                let digits = if layout.as_bytes()[1] == b'9' {
                    digits.trim_end_matches('0')
                } else {
                    digits
                };
                if !digits.is_empty() {
                    out.push_str(sep);
                    out.push_str(digits);
                }
            } else if sep == "." {
                out.push_str("%.f");
            } else {
                out.push_str(sep);
                out.push_str("%f");
            }
            layout = &layout[1 + length..];
        } else if let Some(&(part, fmt)) = PARTS.iter().find(|(part, _)| layout.starts_with(part)) {
            let utc = time.is_some_and(|t| t.offset().local_minus_utc() == 0);
            out.push_str(match part {
                "MST" if utc => "UTC",
                "MST" if time.is_some() => "%z",
                _ if part.starts_with('Z') && utc => "Z",
                _ if part.starts_with('Z') && time.is_none() => "%#z",
                _ => fmt,
            });
            layout = &layout[part.len()..];
        } else {
            let first = layout.chars().next().unwrap();
            out.push(first);
            layout = &layout[first.len_utf8()..];
        }
    }
    Ok(out)
}

fn fraction(layout: &str) -> Option<usize> {
    let [b'.' | b',', digit @ (b'0' | b'9'), ..] = layout.as_bytes() else {
        return None;
    };
    let n = layout.as_bytes()[1..]
        .iter()
        .take_while(|b| *b == digit)
        .count();
    (n <= 9 && !layout.as_bytes().get(n + 1).is_some_and(u8::is_ascii_digit)).then_some(n)
}
