//! DNS reply compression and EDNS payload sizes below 512.
//!
//! mihomo echoes and forwards a client's OPT payload size unchanged, even below 512, while
//! hickory raises such sizes to 512 when decoding and again when encoding. The listener
//! records the original size in a private option on the request's OPT record. The option
//! travels with every copy of that record, so replies that echo the request's OPT and
//! queries forwarded upstream both carry it, and [`encode`] and [`encode_query`] remove it
//! again and write the size back into the encoded OPT class.

use hickory_proto::{
    ProtoError,
    op::{Message, emit_message_parts},
    rr::{
        Name, RData, Record, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder, NameEncoding},
};

/// A local-use option code (RFC 6891 section 9) that never leaves the process.
const RAW_PAYLOAD: u16 = 65_534;

/// Records `packet`'s OPT payload size on `message` when hickory raised it to 512.
pub(super) fn keep(packet: &[u8], message: &mut Message) {
    let Some(size) = opt_class(packet).and_then(|offset| read_u16(packet, offset)) else {
        return;
    };
    let Some(edns) = message.edns.as_mut() else {
        return;
    };
    let options = edns.options_mut();
    if size >= 512 || options.get(EdnsCode::Unknown(RAW_PAYLOAD)).is_some() {
        return;
    }
    options.insert(EdnsOption::Unknown(
        RAW_PAYLOAD,
        size.to_be_bytes().to_vec(),
    ));
}

/// Removes the recorded size from `message`, returning it.
pub(super) fn take(message: &mut Message) -> Option<u16> {
    let options = message.edns.as_mut()?.options_mut();
    let size = match options.get(EdnsCode::Unknown(RAW_PAYLOAD))? {
        EdnsOption::Unknown(_, data) => <[u8; 2]>::try_from(data.as_slice()).ok()?,
        _ => return None,
    };
    options.remove(EdnsCode::Unknown(RAW_PAYLOAD));
    Some(u16::from_be_bytes(size))
}

/// Writes `size` into the class of the encoded message's OPT record.
pub(super) fn restore(packet: &mut [u8], size: Option<u16>) {
    if let Some(size) = size
        && let Some(offset) = opt_class(packet)
    {
        packet[offset..offset + 2].copy_from_slice(&size.to_be_bytes());
    }
}

/// Encodes `message` with the OPT payload size it was received with.
pub(super) fn encode(message: &Message) -> Result<Vec<u8>, ProtoError> {
    let mut message = message.clone();
    let size = take(&mut message);
    let mut packet = encode_reply(&message)?;
    restore(&mut packet, size);
    Ok(packet)
}

// Hickory limits general name-compression searches to 120 names. A large
// RRset with the exact question name needs no search: its owner is always
// the first name after the twelve-byte header. Keep the normal encoder for
// mixed owners, names inside RDATA and all other messages.
struct SameOwner<'a>(&'a Record);

impl BinEncodable for SameOwner<'_> {
    fn emit(&self, encoder: &mut BinEncoder<'_>) -> Result<(), ProtoError> {
        let record = self.0;
        encoder.emit_u16(0xc00c)?;
        record.record_type().emit(encoder)?;
        record.dns_class.emit(encoder)?;
        encoder.emit_u32(record.ttl)?;
        let length = encoder.place::<u16>()?;
        record.data.emit(encoder)?;
        let size = encoder.len_since_place(&length);
        length.replace(encoder, size as u16)?;
        Ok(())
    }
}

pub(super) fn emit_reply(
    message: &Message,
    encoder: &mut BinEncoder<'_>,
) -> Result<(), ProtoError> {
    if message.answers.len() < 120
        || message.queries.len() != 1
        || message.queries[0].name.is_root()
        || message.signature.is_some()
        || !message.answers.iter().all(|record| {
            matches!(record.data, RData::A(_) | RData::AAAA(_) | RData::TXT(_))
                && record.name.eq_case(&message.queries[0].name)
        })
    {
        return message.emit(encoder);
    }
    let answers: Vec<_> = message.answers.iter().map(SameOwner).collect();
    emit_message_parts(
        &message.metadata,
        &mut message.queries.iter(),
        &mut answers.iter(),
        &mut message.authorities.iter(),
        &mut message.additionals.iter(),
        message.edns.as_ref(),
        None,
        encoder,
    )?;
    Ok(())
}

pub(super) fn encode_reply(message: &Message) -> Result<Vec<u8>, ProtoError> {
    let mut packet = Vec::with_capacity(512);
    emit_reply(message, &mut BinEncoder::new(&mut packet))?;
    Ok(packet)
}

/// Encodes a query forwarded upstream with the OPT payload size it was received with.
/// miekg/dns packs mihomo's upstream queries without name compression, which shows when a
/// relayed request carries several questions.
pub(super) fn encode_query(message: &Message) -> Result<Vec<u8>, ProtoError> {
    let mut message = message.clone();
    let size = take(&mut message);
    let mut packet = Vec::new();
    let mut encoder = BinEncoder::new(&mut packet);
    encoder.set_name_encoding(NameEncoding::Uncompressed);
    message.emit(&mut encoder)?;
    restore(&mut packet, size);
    Ok(packet)
}

/// Finds the offset of the first OPT record's class field. Section counts larger than the
/// records present are tolerated, as the lenient request decoders lower them.
fn opt_class(packet: &[u8]) -> Option<usize> {
    let count = |index: usize| read_u16(packet, 4 + 2 * index).map(usize::from);
    let records = count(1)? + count(2)? + count(3)?;
    let mut decoder = BinDecoder::new(packet).clone(12);
    for _ in 0..count(0)? {
        Name::read(&mut decoder).ok()?;
        decoder.read_slice(4).ok()?;
    }
    for _ in 0..records {
        if decoder.is_empty() {
            break;
        }
        Name::read(&mut decoder).ok()?;
        let start = decoder.index();
        let header = decoder.read_slice(10).ok()?.unverified();
        if RecordType::from(u16::from_be_bytes([header[0], header[1]])) == RecordType::OPT {
            return Some(start + 2);
        }
        decoder
            .read_slice(usize::from(u16::from_be_bytes([header[8], header[9]])))
            .ok()?;
    }
    None
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(size: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        packet.extend_from_slice(b"\x01a\x04test\x00\x00\x01\x00\x01");
        packet.extend_from_slice(&[0, 0, 41]);
        packet.extend_from_slice(&size.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x80, 0, 0, 0]);
        packet
    }

    #[test]
    fn many_equal_owners_stay_compressed_without_changing_case_or_truncation() {
        use std::net::Ipv4Addr;

        let mut message = Message::from_vec(&query(4096)).unwrap();
        let owner = message.queries[0].name.clone();
        for n in 1..=180 {
            message.add_answer(Record::from_rdata(
                owner.clone(),
                30,
                RData::A(Ipv4Addr::new(192, 0, 2, n).into()),
            ));
        }
        let packet = encode_reply(&message).unwrap();
        // Two bytes for the pointer, ten fixed record bytes and four address bytes.
        assert_eq!(packet.len(), query(4096).len() + 180 * 16);
        let parsed = Message::from_vec(&packet).unwrap();
        assert_eq!(parsed.answers, message.answers);
        let limited = crate::dns::encode_truncated(message.clone(), 2048).unwrap();
        let truncated = Message::from_vec(&limited).unwrap();
        assert!(truncated.metadata.truncation);
        assert_eq!(truncated.answers.len(), 125);
        assert_eq!(
            truncated.answers,
            message.answers[..truncated.answers.len()]
        );
        message.answers[140].name = Name::from_ascii("A.test.").unwrap();
        let packet = encode_reply(&message).unwrap();
        assert_eq!(packet, message.to_vec().unwrap());
        assert!(
            Message::from_vec(&packet).unwrap().answers[140]
                .name
                .eq_case(&message.answers[140].name)
        );
    }

    #[test]
    fn small_payload_survives_decode_and_encode() {
        for size in [0, 100, 511] {
            let packet = query(size);
            let mut message = Message::from_vec(&packet).unwrap();
            keep(&packet, &mut message);
            assert_eq!(encode(&message).unwrap(), packet);
            assert_eq!(take(&mut message), Some(size));
            assert_eq!(message.to_vec().unwrap()[27..29], 512_u16.to_be_bytes());
        }
    }

    #[test]
    fn forwarded_queries_repeat_names_uncompressed() {
        let mut packet = query(100);
        packet[5] = 2;
        packet.splice(24..24, *b"\x02bb\x04test\x00\x00\x01\x00\x01");
        let mut message = Message::from_vec(&packet).unwrap();
        keep(&packet, &mut message);
        assert_eq!(encode_query(&message).unwrap(), packet);
        assert!(encode(&message).unwrap().len() < packet.len());
    }

    #[test]
    fn regular_payload_is_left_to_hickory() {
        let packet = query(1232);
        let mut message = Message::from_vec(&packet).unwrap();
        keep(&packet, &mut message);
        assert_eq!(take(&mut message), None);
        assert_eq!(encode(&message).unwrap(), packet);
    }
}
