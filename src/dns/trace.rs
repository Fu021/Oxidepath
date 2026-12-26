//! mihomo 的 DNS 调试日志：上游查询、应答摘要与缓存命中。

use std::net::IpAddr;

use hickory_proto::{
    op::Message,
    rr::{RData, RecordType, rdata::svcb::SvcParamValue},
};

/// miekg/dns `msgToDomain`：首个问题的名称，去掉末尾的点。
pub(super) fn domain(message: &Message) -> String {
    message
        .queries
        .first()
        .map(|query| query.name.to_string().trim_end_matches('.').to_owned())
        .unwrap_or_default()
}

/// miekg/dns `Type.String()`。
pub(super) fn qtype(message: &Message) -> String {
    message
        .queries
        .first()
        .map(|query| super::qtype::name(u16::from(query.query_type)))
        .unwrap_or_default()
}

/// mihomo `msgToLogString`：HTTPS 查询列出 ALPN、ECH 公开名称与地址提示，其他查询列出应答中的地址。
pub(super) fn summary(message: &Message) -> String {
    let kind = qtype(message);
    if message
        .queries
        .first()
        .is_some_and(|query| query.query_type == RecordType::HTTPS)
    {
        return format!("[{}] {kind}", https_info(message));
    }
    let addresses = message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(address) => Some(IpAddr::V4(address.0)),
            RData::AAAA(address) => Some(IpAddr::V6(address.0).to_canonical()),
            _ => None,
        })
        .map(|address| address.to_string())
        .collect::<Vec<_>>();
    format!("[{}] {kind}", addresses.join(" "))
}

fn https_info(message: &Message) -> String {
    let mut alpns: Vec<String> = Vec::new();
    let mut public_name = String::new();
    let (mut ipv4, mut ipv6) = (false, false);
    for record in &message.answers {
        let RData::HTTPS(binding) = &record.data else {
            continue;
        };
        for (_, value) in &binding.0.svc_params {
            match value {
                SvcParamValue::Alpn(alpn) if alpns.is_empty() && !alpn.0.is_empty() => {
                    alpns.clone_from(&alpn.0);
                }
                SvcParamValue::Ipv4Hint(hint) if !hint.0.is_empty() => ipv4 = true,
                SvcParamValue::Ipv6Hint(hint) if !hint.0.is_empty() => ipv6 = true,
                SvcParamValue::EchConfigList(list) if public_name.is_empty() => {
                    if let Some(name) = ech_public_name(&list.0) {
                        public_name = name;
                    }
                }
                _ => {}
            }
        }
    }
    let mut parts = Vec::new();
    if !alpns.is_empty() {
        parts.push(format!("alpn:{}", alpns.join(",")));
    }
    if !public_name.is_empty() {
        parts.push(format!("pn:{public_name}"));
    }
    if ipv4 {
        parts.push("ipv4hint".to_owned());
    }
    if ipv6 {
        parts.push("ipv6hint".to_owned());
    }
    parts.join(";")
}

/// mihomo `echparser.ParseECHConfigList` 取得的首个配置的 `public_name`：
/// 跳过未知版本，任一配置格式错误时整表无效。
fn ech_public_name(list: &[u8]) -> Option<String> {
    let mut reader = Reader(list);
    let mut configs = Reader(reader.vector16()?);
    if !reader.0.is_empty() {
        return None;
    }
    let mut first = None;
    while !configs.0.is_empty() {
        let version = configs.u16()?;
        let mut contents = Reader(configs.vector16()?);
        if version != 0xfe0d {
            continue;
        }
        contents.take(1)?; // config_id
        contents.u16()?; // kem_id
        contents.vector16()?; // public_key
        contents.vector16()?; // cipher_suites
        contents.take(1)?; // maximum_name_length
        let length = usize::from(contents.take(1)?[0]);
        let name = contents.take(length)?;
        contents.vector16()?; // extensions
        first.get_or_insert_with(|| String::from_utf8_lossy(name).into_owned());
    }
    first.filter(|name| !name.is_empty())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        if self.0.len() < length {
            return None;
        }
        let (head, tail) = self.0.split_at(length);
        self.0 = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vector16(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }
}

/// miekg/dns `Question.String()`：分号、名称、制表符、类别、制表符加空格、类型。
pub(super) fn question(message: &Message) -> String {
    let Some(query) = message.queries.first() else {
        return String::new();
    };
    let class = match u16::from(query.query_class) {
        1 => "IN".to_owned(),
        2 => "CS".to_owned(),
        3 => "CH".to_owned(),
        4 => "HS".to_owned(),
        254 => "NONE".to_owned(),
        255 => "ANY".to_owned(),
        code => format!("CLASS{code}"),
    };
    format!(
        ";{}\t{class}\t {}",
        query.name,
        super::qtype::name(u16::from(query.query_type))
    )
}

/// mihomo 普通 UDP 上游收到截断应答、改用 TCP 重试时的调试日志。
pub(super) fn log_truncated(host: &str, port: u16, request: &Message) {
    crate::logging::log(crate::config::LogLevel::Debug, || {
        format!(
            "[DNS] Truncated reply from {host}:{port} for {} over UDP, retrying over TCP",
            question(request)
        )
    });
}
