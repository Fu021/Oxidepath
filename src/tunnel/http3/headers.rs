//! 请求头的校验与转换，接受和拒绝的范围与 quic-go 的 `requestFromHeaders` 一致。

use hyper::{
    HeaderMap, Method, Request, Uri, Version,
    header::{self, HeaderName, HeaderValue},
};

use super::qpack::Decoder;

/// 解压后的字段总量上限，每个字段另计 32 字节。
pub(super) const LIMIT: usize = 1 << 20;

pub(crate) struct Head {
    /// URI 只含路径与查询。
    pub(crate) request: Request<()>,
    /// 原样保留的 `:authority`，不要求是合法的主机名。
    pub(crate) host: String,
    pub(super) length: Option<u64>,
}

#[derive(Debug, PartialEq)]
pub(super) enum Refusal {
    /// 字段区无法解码。
    Encoding,
    /// 字段内容违反 HTTP/3 的规定。
    Message,
    TooLarge,
}

#[derive(Default)]
struct Pseudo {
    method: Vec<u8>,
    scheme: Vec<u8>,
    authority: Vec<u8>,
    path: Vec<u8>,
    protocol: Vec<u8>,
}

pub(super) fn request(block: &[u8], limit: usize) -> Result<Head, Refusal> {
    let mut pseudo = Pseudo::default();
    let mut headers = HeaderMap::new();
    let mut length: Option<Vec<u8>> = None;
    let mut cookies: Vec<u8> = Vec::new();
    let mut regular = false;
    fields(block, limit, |name, value| {
        if name.starts_with(b":") {
            let slot = match name {
                b":method" => &mut pseudo.method,
                b":scheme" => &mut pseudo.scheme,
                b":authority" => &mut pseudo.authority,
                b":path" => &mut pseudo.path,
                b":protocol" => &mut pseudo.protocol,
                _ => return Err(Refusal::Message),
            };
            if regular || !slot.is_empty() {
                return Err(Refusal::Message);
            }
            slot.extend_from_slice(value);
            return Ok(());
        }
        let (name, field) = regular_field(name, value)?;
        regular = true;
        if name == header::CONTENT_LENGTH {
            // 重复但相同的长度可以接受。
            if length.get_or_insert_with(|| value.to_vec()) != value {
                return Err(Refusal::Message);
            }
        } else if name == header::COOKIE {
            if !cookies.is_empty() {
                cookies.extend_from_slice(b"; ");
            }
            cookies.extend_from_slice(value);
        } else if name != header::TRAILER {
            headers.append(name, field);
        }
        Ok(())
    })?;
    let length = match length.filter(|value| !value.is_empty()) {
        Some(value) => {
            let number = std::str::from_utf8(&value)
                .ok()
                .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|text| text.parse::<u64>().ok())
                .filter(|&number| number <= i64::MAX as u64)
                .ok_or(Refusal::Message)?;
            let field = HeaderValue::from_bytes(&value).map_err(|_| Refusal::Message)?;
            headers.insert(header::CONTENT_LENGTH, field);
            Some(number)
        }
        None => None,
    };
    if !cookies.is_empty() {
        let field = HeaderValue::from_bytes(&cookies).map_err(|_| Refusal::Message)?;
        headers.insert(header::COOKIE, field);
    }
    let uri = target(&pseudo).ok_or(Refusal::Message)?;
    let mut request = Request::new(());
    // 固定版不检查方法名，非法的方法对各处理程序而言都只是未知方法。
    *request.method_mut() = Method::from_bytes(&pseudo.method)
        .unwrap_or_else(|_| Method::from_bytes(b"UNKNOWN").expect("valid method"));
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_3;
    *request.headers_mut() = headers;
    Ok(Head {
        request,
        host: String::from_utf8_lossy(&pseudo.authority).into_owned(),
        length,
    })
}

/// 校验尾部字段，内容本身没有用处。
pub(super) fn trailers(block: &[u8]) -> Result<(), Refusal> {
    fields(block, LIMIT, |name, value| {
        if name.starts_with(b":") {
            return Err(Refusal::Message);
        }
        let (name, _) = regular_field(name, value)?;
        // 与 Go 的 `httpguts.ValidTrailerHeader` 相同。
        let forbidden = name.as_str().starts_with("if-")
            || matches!(
                name.as_str(),
                "authorization"
                    | "cache-control"
                    | "content-encoding"
                    | "content-length"
                    | "content-range"
                    | "content-type"
                    | "expect"
                    | "host"
                    | "max-forwards"
                    | "pragma"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "range"
                    | "realm"
                    | "trailer"
                    | "www-authenticate"
            );
        if forbidden {
            Err(Refusal::Message)
        } else {
            Ok(())
        }
    })
}

fn fields(
    block: &[u8],
    mut left: usize,
    mut accept: impl FnMut(&[u8], &[u8]) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let mut decoder = Decoder::new(block).map_err(|_| Refusal::Encoding)?;
    while let Some((name, value)) = decoder.next().map_err(|_| Refusal::Encoding)? {
        left = left
            .checked_sub(name.len() + value.len() + 32)
            .ok_or(Refusal::TooLarge)?;
        let control = |&byte: &u8| byte < b' ' && byte != b'\t' || byte == 0x7f;
        if name.iter().any(u8::is_ascii_uppercase) || value.iter().any(control) {
            return Err(Refusal::Message);
        }
        accept(&name, &value)?;
    }
    Ok(())
}

fn regular_field(name: &[u8], value: &[u8]) -> Result<(HeaderName, HeaderValue), Refusal> {
    let name = HeaderName::from_bytes(name).map_err(|_| Refusal::Message)?;
    let field = HeaderValue::from_bytes(value).map_err(|_| Refusal::Message)?;
    let forbidden = matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    );
    if forbidden || name == header::TE && value != b"trailers" {
        return Err(Refusal::Message);
    }
    Ok((name, field))
}

fn target(pseudo: &Pseudo) -> Option<Uri> {
    let connect = pseudo.method == b"CONNECT";
    if connect && !pseudo.protocol.is_empty() {
        HeaderName::from_bytes(&pseudo.protocol).ok()?;
        if pseudo.scheme.is_empty() || pseudo.path.is_empty() || pseudo.authority.is_empty() {
            return None;
        }
    } else if !pseudo.protocol.is_empty() || pseudo.authority.is_empty() {
        return None;
    } else if connect {
        return pseudo.path.is_empty().then(|| Uri::from_static("/"));
    } else if pseudo.path.is_empty() || pseudo.method.is_empty() {
        return None;
    }
    h2::ext::request_target(&pseudo.path).map(Uri::from)
}
