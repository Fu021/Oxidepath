use aws_lc_rs::{
    error::Unspecified,
    hkdf::{HKDF_SHA256, Salt},
};

pub(crate) fn authentication_key(
    exchange: &[u8],
    random: &[u8; 32],
) -> Result<[u8; 32], Unspecified> {
    let mut key = [0; 32];
    Salt::new(HKDF_SHA256, &random[..20])
        .extract(exchange)
        .expand(&[b"REALITY"], HKDF_SHA256)?
        .fill(&mut key)?;
    Ok(key)
}

pub(crate) fn short_id(encoded: &str) -> Option<[u8; 8]> {
    let encoded = encoded.as_bytes();
    let mut id = [0; 8];
    if encoded.len() > 2 * id.len() || !encoded.len().is_multiple_of(2) {
        return None;
    }
    for (pair, byte) in encoded.chunks_exact(2).zip(&mut id) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = ((high << 4) | low) as u8;
    }
    Some(id)
}
