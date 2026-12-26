//! 未由 hickory 解析的旧式记录可能包含指向原报文的压缩域名。
//! 在应答离开解码器前把它们展开，缓存、控制器和重新编码都不依赖原来的偏移。
use std::io;

use hickory_proto::{
    op::{Header, Message, MessageType, OpCode, Query},
    rr::{Name, RData, rdata::NULL},
    serialize::binary::{
        BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError, NameEncoding,
    },
};

/// 域名前是否有优先级，域名有几个。
pub(crate) fn layout(code: u16) -> Option<(bool, usize)> {
    match code {
        3 | 4 | 7..=9 | 23 | 39 => Some((false, 1)),
        14 | 17 | 58 => Some((false, 2)),
        18 | 21 | 36 | 107 => Some((true, 1)),
        26 => Some((true, 2)),
        _ => None,
    }
}

/// NXNAME 和未单独解码的 ATMA、UNSPEC 可以带空值。只有通用解码器明确
/// 拒绝空记录时才重读各段。库会将空记录标为 Update0，在这里逐一检查类型，
/// 不能让 A 等要求固定长度的记录借此通过，也不改变消息的操作码。
fn empty_records(packet: &[u8]) -> Result<Message, DecodeError> {
    let mut input = BinDecoder::new(packet);
    let header = Header::read(&mut input)?;
    let meta = header.metadata;
    if meta.op_code != OpCode::Query || meta.message_type != MessageType::Response {
        return Err(DecodeError::InvalidEmptyRecord);
    }
    let mut message = Message::response(meta.id, meta.op_code);
    message.metadata = meta;
    for _ in 0..header.counts.queries {
        message.queries.push(Query::read(&mut input)?);
    }
    let mut section =
        |n: u16, extra| Message::read_records(&mut input, usize::from(n), extra, OpCode::Update);
    message.answers = section(header.counts.answers, false)?.0;
    message.authorities = section(header.counts.authorities, false)?.0;
    (message.additionals, message.edns, message.signature) =
        section(header.counts.additionals, true)?;
    if let Some(edns) = &message.edns {
        message.metadata.merge_response_code(edns.rcode_high());
    }
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        if let RData::Update0(code) = record.data {
            if !matches!(u16::from(code), 34 | 103 | 128) {
                return Err(DecodeError::InvalidEmptyRecord);
            }
            record.data = RData::Unknown {
                code,
                rdata: NULL::new(),
            };
        }
    }
    Ok(message)
}

pub(super) fn decode(packet: &[u8]) -> io::Result<Message> {
    let mut message = match Message::from_vec(packet) {
        Err(DecodeError::InvalidEmptyRecord) => empty_records(packet),
        other => other,
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("dns: {error}")))?;
    let mut wire = BinDecoder::new(packet);
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        let RData::Unknown { code, rdata } = &mut record.data else {
            continue;
        };
        let kind = u16::from(*code);
        // 固定版把 AMTRELAY 的发现位也算入地址类型，此时不消耗地址字节。
        if (kind == 260 && matches!(&rdata.anything[..], [_, 0x80..=0xff, _, ..]))
            || (kind == 128 && !rdata.anything.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dns: bad rdlength",
            ));
        }
        let Some((pref, names)) = layout(kind) else {
            continue;
        };
        if !rdata.anything.iter().any(|&b| b >= 0xc0) {
            continue;
        }
        if wire.index() == 0 && skip_questions(&mut wire, message.queries.len()).is_none() {
            break;
        }
        let Some(mut input) = find_data(&mut wire, kind, &rdata.anything) else {
            break;
        };
        if let Some(data) = expanded(&mut input, rdata.anything.len(), pref, names) {
            rdata.anything = data;
        }
    }
    Ok(message)
}

fn skip_questions(wire: &mut BinDecoder<'_>, questions: usize) -> Option<()> {
    wire.read_slice(12).ok()?;
    for _ in 0..questions {
        Name::read(wire).ok()?;
        wire.read_slice(4).ok()?;
    }
    Some(())
}

/// 只在遇到含指针的旧记录时才沿报文向前走。按类型和原始值核对，
/// 不依赖 OPT 等特殊记录在解析后仍处于同一位置。
fn find_data<'a>(wire: &mut BinDecoder<'a>, kind: u16, raw: &[u8]) -> Option<BinDecoder<'a>> {
    while !wire.is_empty() {
        Name::read(wire).ok()?;
        let code = wire.read_u16().ok()?.unverified();
        wire.read_slice(6).ok()?;
        let size = wire.read_u16().ok()?.unverified();
        let start = wire.index();
        let bytes = wire.read_slice(usize::from(size)).ok()?.unverified();
        if code == kind && bytes == raw {
            return Some(wire.clone(u16::try_from(start).ok()?));
        }
    }
    None
}

fn expanded(input: &mut BinDecoder<'_>, size: usize, pref: bool, names: usize) -> Option<Vec<u8>> {
    let end = input.index() + size;
    let mut bytes = Vec::new();
    let mut output = BinEncoder::new(&mut bytes);
    output.set_name_encoding(NameEncoding::Uncompressed);
    if pref {
        output.emit_u16(input.read_u16().ok()?.unverified()).ok()?;
    }
    for _ in 0..names {
        Name::read(input).ok()?.emit(&mut output).ok()?;
    }
    (input.index() == end).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(answers: u8, authority: u8, extra: u8) -> Vec<u8> {
        let mut bytes = vec![0, 7, 0x81, 0x80, 0, 1, 0, answers, 0, authority, 0, extra];
        bytes.extend_from_slice(b"\x03One\x04test\0\0\xff\0\x01");
        bytes
    }

    fn record(bytes: &mut Vec<u8>, kind: u16, data: &[u8]) {
        bytes.extend_from_slice(&[0xc0, 12]);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 0, 90]);
        bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(data);
    }

    #[test]
    fn names_survive_reencoding_with_different_offsets() {
        let mut bytes = packet(2, 1, 1);
        record(&mut bytes, 1, &[192, 0, 2, 12]);
        let first = bytes.len() + 12;
        record(&mut bytes, 18, b"\0\x03\x03sub\xc0\x0c");
        let target = (0xc000 | (first + 2) as u16).to_be_bytes();
        record(&mut bytes, 17, &[target[0], target[1], 0xc0, 12]);
        record(&mut bytes, 3, &target);
        let mut parsed = decode(&bytes).unwrap();
        parsed.answers.remove(0);
        parsed.queries.clear();
        let encoded = parsed.to_vec().unwrap();
        let after = Message::from_vec(&encoded).unwrap();
        let name = b"\x03sub\x03One\x04test\0";
        for (record, wanted) in [
            (&after.answers[0], [&[0, 3][..], name].concat()),
            (
                &after.authorities[0],
                [&name[..], b"\x03One\x04test\0"].concat(),
            ),
            (&after.additionals[0], name.to_vec()),
        ] {
            let RData::Unknown { rdata, .. } = &record.data else {
                panic!()
            };
            assert_eq!(rdata.anything, wanted);
        }
    }

    #[test]
    fn empty_record_exceptions_preserve_questions_and_edns() {
        let mut bytes = packet(2, 0, 1);
        record(&mut bytes, 128, &[]);
        record(&mut bytes, 1, &[192, 0, 2, 12]);
        bytes.extend_from_slice(&[0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
        let parsed = decode(&bytes).unwrap();
        assert_eq!(parsed.queries.len(), 1);
        assert_eq!(parsed.metadata.op_code, OpCode::Query);
        assert_eq!(u16::from(parsed.metadata.response_code), 16);
        assert_eq!(parsed.edns.as_ref().unwrap().max_payload(), 1232);
        assert_eq!(parsed.answers.len(), 2);
        assert_eq!(u16::from(parsed.answers[0].record_type()), 128);
        assert_eq!(decode(&parsed.to_vec().unwrap()).unwrap(), parsed);
    }

    #[test]
    fn other_empty_records_still_fail() {
        let mut bytes = packet(1, 1, 0);
        record(&mut bytes, 128, &[]);
        record(&mut bytes, 1, &[]);
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
