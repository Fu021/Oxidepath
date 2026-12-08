use std::{io, ops::RangeInclusive, str::Split};

use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, header};
use base64::{
    Engine, alphabet,
    engine::{GeneralPurpose, general_purpose::NO_PAD},
};
use url::form_urlencoded;

use super::{LayoutOptions, Metadata, Padding, huffman_bits, invalid};

pub(crate) struct Layout {
    padding: RangeInclusive<usize>,
    padding_obfs: bool,
    padding_key: String,
    padding_header: String,
    padding_placement: String,
    tokenish: bool,
    session: Metadata,
    sequence: Metadata,
    needs_credentials: bool,
    uplink: Uplink,
    uplink_key: String,
}

#[derive(Clone, Copy)]
enum Uplink {
    Auto,
    Body,
    Header,
    Cookie,
    Absent,
}

impl Uplink {
    fn new(placement: &str) -> Self {
        match placement {
            "auto" => Self::Auto,
            "" | "body" => Self::Body,
            "header" => Self::Header,
            "cookie" => Self::Cookie,
            _ => Self::Absent,
        }
    }
}

impl Layout {
    pub(crate) fn new(options: LayoutOptions) -> io::Result<Self> {
        let session = Metadata::new(
            options.session_placement,
            options.session_key,
            "X-Session",
            "x_session",
        );
        let sequence = Metadata::new(options.seq_placement, options.seq_key, "X-Seq", "x_seq");
        let needs_credentials = matches!(session, Metadata::Cookie(_))
            || matches!(sequence, Metadata::Cookie(_))
            || options.x_padding_placement == "cookie"
            || options.uplink_data_placement == "cookie";
        Ok(Self {
            padding: options
                .x_padding_bytes
                .parse(100..=1000)
                .ok_or_else(|| invalid("invalid XHTTP padding"))?,
            padding_obfs: options.x_padding_obfs_mode,
            padding_key: options.x_padding_key,
            padding_header: options.x_padding_header,
            padding_placement: options.x_padding_placement,
            tokenish: options.x_padding_method == "tokenish",
            session,
            sequence,
            needs_credentials,
            uplink: Uplink::new(&options.uplink_data_placement),
            uplink_key: options.uplink_data_key,
        })
    }

    pub(crate) fn uses_path(&self) -> bool {
        matches!(self.session, Metadata::Path) || matches!(self.sequence, Metadata::Path)
    }

    pub(crate) fn needs_credentials(&self) -> bool {
        self.needs_credentials
    }

    pub(crate) fn obfuscated_padding(&self) -> bool {
        self.padding_obfs
    }

    pub(crate) fn repeat_padding(&self) -> String {
        Padding::generate(self.padding.clone(), false).unwrap_or_default()
    }

    pub(crate) fn packet_uses_body(&self) -> bool {
        matches!(self.uplink, Uplink::Auto | Uplink::Body)
    }

    pub(crate) fn packet_fields(&self, headers: &HeaderMap) -> Result<Vec<u8>, &'static str> {
        let mut payload = Vec::new();
        if matches!(self.uplink, Uplink::Auto | Uplink::Header) {
            let mut encoded = String::new();
            for index in 0.. {
                let value = header_text(headers, &format!("{}-{index}", self.uplink_key));
                if value.is_empty() {
                    break;
                }
                encoded.push_str(value);
            }
            payload =
                decode_payload(&encoded).map_err(|_| "invalid base64 in header's payload\n")?;
        }
        if matches!(self.uplink, Uplink::Auto | Uplink::Cookie) {
            let mut encoded = String::new();
            for index in 0.. {
                let Some(value) = cookie(headers, &format!("{}_{index}", self.uplink_key)) else {
                    break;
                };
                encoded.push_str(value);
            }
            let cookie_data =
                decode_payload(&encoded).map_err(|_| "invalid base64 in cookies' payload\n")?;
            payload.extend_from_slice(&cookie_data);
        }
        Ok(payload)
    }

    pub(crate) fn metadata(&self, request: &Request<impl Sized>, suffix: &str) -> (String, String) {
        let mut parts = suffix.split('/');
        (
            metadata(&self.session, request, &mut parts),
            metadata(&self.sequence, request, &mut parts),
        )
    }

    pub(crate) fn valid_padding(&self, request: &Request<impl Sized>) -> bool {
        let value = self.request_padding(request);
        if value.is_empty() {
            return false;
        }
        if self.tokenish {
            let length = value.bytes().map(huffman_bits).sum::<usize>().div_ceil(8);
            (*self.padding.start()).saturating_sub(2) <= length
                && length <= self.padding.end().saturating_add(2)
        } else {
            self.padding.contains(&value.len())
        }
    }

    fn request_padding(&self, request: &Request<impl Sized>) -> String {
        let query = request.uri().query().unwrap_or_default();
        if !self.padding_obfs {
            let referer = header_text(request.headers(), "referer");
            return query_value(
                if referer.is_empty() {
                    query
                } else {
                    url_query(referer)
                },
                "x_padding",
            );
        }
        let cookie = cookie(request.headers(), &self.padding_key).unwrap_or_default();
        if !cookie.is_empty() {
            return cookie.to_owned();
        }
        let value = header_text(request.headers(), &self.padding_header);
        if !value.is_empty() {
            return if self.padding_placement == "header" {
                value.to_owned()
            } else {
                query_value(url_query(value), &self.padding_key)
            };
        }
        query_value(query, &self.padding_key)
    }

    pub(crate) fn write_padding(&self, headers: &mut HeaderMap) -> io::Result<()> {
        let value = Padding::generate(self.padding.clone(), self.padding_obfs && self.tokenish)?;
        if !self.padding_obfs {
            headers.insert(
                "x-padding",
                HeaderValue::from_str(&value).map_err(io::Error::other)?,
            );
            return Ok(());
        }
        let (name, value) = match self.padding_placement.as_str() {
            "header" => (self.padding_header.as_str(), value),
            "queryInHeader" => (
                self.padding_header.as_str(),
                format!("?{}={value}", self.padding_key),
            ),
            "cookie" if !self.padding_key.is_empty() && !value.is_empty() => (
                "set-cookie",
                format!("{}={value}; Path=/", self.padding_key),
            ),
            _ => return Ok(()),
        };
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            headers.insert(name, value);
        }
        Ok(())
    }
}

fn metadata(
    placement: &Metadata,
    request: &Request<impl Sized>,
    path: &mut Split<'_, char>,
) -> String {
    match placement {
        Metadata::Path => path.next().unwrap_or_default().to_owned(),
        Metadata::Header(key) => header_text(request.headers(), key).to_owned(),
        Metadata::Query(key) => query_value(request.uri().query().unwrap_or_default(), key),
        Metadata::Cookie(key) => cookie(request.headers(), key)
            .unwrap_or_default()
            .to_owned(),
        Metadata::Absent => String::new(),
    }
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|field| field.to_str().ok())
        .flat_map(|field| field.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| {
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value)
        })
}

fn decode_payload(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        NO_PAD.with_decode_allow_trailing_bits(true),
    );
    ENGINE.decode(value)
}

fn url_query(url: &str) -> &str {
    let (url, _) = url.split_once('#').unwrap_or((url, ""));
    url.split_once('?').map_or("", |(_, query)| query)
}

fn query_value(query: &str, name: &str) -> String {
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.into_owned())
}
