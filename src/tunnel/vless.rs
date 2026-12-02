use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

use aws_lc_rs::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::Target;

pub(crate) async fn read_target(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Target> {
    let port = stream.read_u16().await?;
    let host = match stream.read_u8().await? {
        1 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        2 => {
            let mut name = vec![0; usize::from(stream.read_u8().await?)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        3 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            Ipv6Addr::from(bytes).to_canonical().to_string()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS address type",
            ));
        }
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty VLESS host",
        ));
    }
    Ok(Target { host, port })
}

pub(crate) fn parse_uuid(text: &str) -> [u8; 16] {
    let original = text;
    let text = text
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .or_else(|| text.strip_prefix("urn:uuid:"))
        .unwrap_or(text);
    let compact = if text.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| text.as_bytes()[index] == b'-')
    {
        text.replace('-', "")
    } else {
        text.to_owned()
    };
    if compact.len() == 32 && compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut uuid = [0; 16];
        for (index, byte) in uuid.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).unwrap();
        }
        return uuid;
    }
    let mut digest = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    digest.update(&[0; 16]);
    digest.update(original.as_bytes());
    let result = digest.finish();
    let mut uuid: [u8; 16] = result.as_ref()[..16].try_into().unwrap();
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}
