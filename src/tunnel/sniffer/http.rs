use super::{Verdict, hpack};
use crate::{dns::domain::lower_simple, go_netip, logging::go_split_host_port};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE",
];
const FRAME_HEADER: usize = 9;
const MAX_FRAME: usize = 1 << 14;

const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const CONTINUATION: u8 = 9;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

/// 从 HTTP/1 请求头或 HTTP/2 首个请求中找出主机名。
pub(super) fn sniff(data: &[u8]) -> Verdict {
    if let Some(frames) = data.strip_prefix(PREFACE) {
        http2(frames)
    } else if PREFACE.starts_with(data) {
        more(data)
    } else {
        http1(data)
    }
}

fn more(data: &[u8]) -> Verdict {
    Verdict::Need(data.len() + 1)
}

fn cut<'a>(data: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let position = data
        .windows(separator.len())
        .position(|window| window == separator)?;
    Some((&data[..position], &data[position + separator.len()..]))
}

fn http1(data: &[u8]) -> Verdict {
    let Some((method, _)) = cut(data, b" ") else {
        let partial = METHODS.iter().any(|method| {
            method
                .get(..data.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(data))
        });
        return if partial { more(data) } else { Verdict::Reject };
    };
    if !METHODS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(method))
    {
        return Verdict::Reject;
    }
    let Some((request, fields)) = cut(data, b"\r\n") else {
        return more(data);
    };
    // 固定版不看短于 14 字节的请求行。
    if request.len() < 14 {
        return Verdict::Reject;
    }
    let Some((uri, _)) = cut(&request[method.len() + 1..], b" ") else {
        return Verdict::Reject;
    };
    match uri.first() {
        None => Verdict::Reject,
        Some(b'/' | b'*') => host_field(data, fields),
        Some(_) => {
            let uri = cut(uri, b"://").map_or(uri, |(_, rest)| rest);
            let authority = uri
                .split(|byte| matches!(byte, b'/' | b'?' | b'#'))
                .next()
                .unwrap_or_default();
            let authority = cut(authority, b"@").map_or(authority, |(_, rest)| rest);
            host(authority).map_or_else(|| host_field(data, fields), Verdict::Host)
        }
    }
}

/// 找到第一条完整的 `Host` 即可判定，不等请求头结束。
fn host_field(data: &[u8], mut fields: &[u8]) -> Verdict {
    while let Some((line, rest)) = cut(fields, b"\r\n") {
        if line.is_empty() {
            return Verdict::Reject;
        }
        fields = rest;
        if let Some((name, value)) = cut(line, b":")
            && name.eq_ignore_ascii_case(b"host")
        {
            return host(value).map_or(Verdict::Reject, Verdict::Host);
        }
    }
    more(data)
}

/// 去掉端口、方括号与末尾的点并转成小写。空名称和 IP 地址不算主机名。
fn host(value: &[u8]) -> Option<String> {
    let value = String::from_utf8_lossy(value);
    let value = value.trim();
    let host = go_split_host_port(value).map_or(value, |(host, _)| host);
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let host = lower_simple(host.trim_end_matches('.'));
    (!host.is_empty() && go_netip::parse_addr(&host).is_err()).then_some(host)
}

fn http2(frames: &[u8]) -> Verdict {
    let total = PREFACE.len() + frames.len();
    let mut rest = frames;
    let mut decoder = hpack::Decoder::new();
    let mut stream = 0;
    loop {
        let position = total - rest.len();
        let Some((header, body)) = rest.split_at_checked(FRAME_HEADER) else {
            return Verdict::Need(position + FRAME_HEADER);
        };
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let (kind, flags) = (header[3], header[4]);
        let id = u32::from_be_bytes([header[5] & 0x7f, header[6], header[7], header[8]]);
        let payload = position + FRAME_HEADER;

        // 连接前言之后必须是非 ACK 的 SETTINGS。
        if position == PREFACE.len() && (kind != SETTINGS || flags & ACK != 0) {
            return Verdict::Reject;
        }
        if length > MAX_FRAME {
            return Verdict::Reject;
        }
        if kind == SETTINGS
            && (id != 0
                || if flags & ACK != 0 {
                    length != 0
                } else {
                    length % 6 != 0
                })
        {
            return Verdict::Reject;
        }
        if stream == 0 {
            if kind == CONTINUATION || kind == HEADERS && id == 0 {
                return Verdict::Reject;
            }
            if kind != HEADERS {
                let Some(next) = body.get(length..) else {
                    return Verdict::Need(payload + length);
                };
                rest = next;
                continue;
            }
            stream = id;
        } else if kind != CONTINUATION || id != stream {
            // 头部块的 CONTINUATION 必须连续且属于同一个流。
            return Verdict::Reject;
        }

        let (mut start, mut end) = (0, length);
        if kind == HEADERS {
            if flags & PADDED != 0 {
                if length == 0 {
                    return Verdict::Reject;
                }
                let Some(&padding) = body.first() else {
                    return Verdict::Need(payload + 1);
                };
                if usize::from(padding) >= length {
                    return Verdict::Reject;
                }
                start += 1;
                end -= usize::from(padding);
            }
            if flags & PRIORITY != 0 {
                if end - start < 5 {
                    return Verdict::Reject;
                }
                start += 5;
            }
        }
        let available = body.len().min(end);
        if available > start {
            let valid = decoder.feed(&body[start..available]).is_ok();
            for name in [&decoder.authority, &decoder.host] {
                if !name.is_empty() {
                    return host(name).map_or(Verdict::Reject, Verdict::Host);
                }
            }
            if !valid {
                return Verdict::Reject;
            }
        }
        if flags & END_HEADERS != 0 && (start == end || available == end) {
            return Verdict::Reject;
        }
        if body.len() < length {
            // 头部块还没收完时，多一个有用的字节就值得再试。
            return Verdict::Need(if available < end {
                payload + body.len().max(start) + 1
            } else {
                payload + length
            });
        }
        rest = &body[length..];
    }
}
