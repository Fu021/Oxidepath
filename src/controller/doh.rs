use std::sync::Arc;

use axum::{
    Extension,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    alphabet::URL_SAFE,
    engine::general_purpose::{GeneralPurpose, NO_PAD},
};
use futures_util::StreamExt;

use crate::{config::Config, dns, runtime::Runtime};

const DNS_MESSAGE: &str = "application/dns-message";
const MAX_PACKET: usize = u16::MAX as usize;
const DNS_QUERY: GeneralPurpose =
    GeneralPurpose::new(&URL_SAFE, NO_PAD.with_decode_allow_trailing_bits(true));

pub(super) async fn fallback(
    State(config): State<Arc<Config>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    request: Request,
) -> Response {
    let endpoint = config.controller_doh.trim_end_matches('/');
    let path = request.uri().path();
    if !config.controller_doh.starts_with('/')
        || !path
            .strip_prefix(endpoint)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
    {
        return (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    }

    let snapshot = runtime.snapshot();
    if snapshot.resolver.is_none() {
        return dns_error("DNS section is disabled");
    }
    let data = match *request.method() {
        Method::GET => {
            let query = request.uri().query().unwrap_or_default().as_bytes();
            let value = url::form_urlencoded::parse(query)
                .find(|(key, _)| key == "dns")
                .map(|(_, value)| value)
                .unwrap_or_default();
            match decode_query(value.as_bytes()) {
                Ok(data) => data,
                Err(offset) => {
                    return dns_error(format!("illegal base64 data at input byte {offset}"));
                }
            }
        }
        Method::POST => {
            if request
                .headers()
                .get(header::CONTENT_TYPE)
                .is_none_or(|content_type| content_type != DNS_MESSAGE)
            {
                return dns_error("invalid content-type");
            }
            let mut stream = request.into_body().into_data_stream();
            let mut data = Vec::new();
            while let Some(chunk) = stream.next().await {
                let Ok(chunk) = chunk else {
                    return dns_error("unexpected EOF");
                };
                data.extend_from_slice(&chunk[..chunk.len().min(MAX_PACKET - data.len())]);
                if data.len() == MAX_PACKET {
                    break;
                }
            }
            data
        }
        _ => return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response(),
    };

    match dns::respond_doh(&data, &snapshot).await {
        Ok(answer) => ([(header::CONTENT_TYPE, DNS_MESSAGE)], answer).into_response(),
        Err(error) => dns_error(error),
    }
}

fn dns_error(message: impl Into<String>) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message.into()).into_response()
}

fn decode_query(value: &[u8]) -> Result<Vec<u8>, usize> {
    let mut input = Vec::with_capacity(value.len());
    let mut offsets = Vec::with_capacity(value.len());
    for (offset, byte) in value.iter().copied().enumerate() {
        if byte != b'\r' && byte != b'\n' {
            input.push(byte);
            offsets.push(offset);
        }
    }
    DNS_QUERY.decode(&input).map_err(|error| {
        let index = match error {
            base64::DecodeError::InvalidByte(index, _)
            | base64::DecodeError::InvalidLastSymbol(index, _) => index,
            base64::DecodeError::InvalidLength(length) => length.saturating_sub(1),
            base64::DecodeError::InvalidPadding => {
                input.iter().position(|byte| *byte == b'=').unwrap_or(0)
            }
        };
        offsets.get(index).copied().unwrap_or(value.len())
    })
}
