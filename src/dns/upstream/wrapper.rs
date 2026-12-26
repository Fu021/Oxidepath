use std::{collections::BTreeSet, io, net::IpAddr};

use hickory_proto::{
    op::{Edns, Message, MessageType, ResponseCode},
    rr::{
        RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use ipnet::IpNet;
use percent_encoding::percent_decode_str;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct UpstreamWrapper {
    ecs: Option<IpNet>,
    ecs_override: bool,
    disable_types: BTreeSet<u16>,
    /// The `ecs` value as mihomo logs it: the unmasked prefix, or the rejected text.
    ecs_text: Option<Result<String, String>>,
}

impl UpstreamWrapper {
    pub(crate) fn parse(fragment: &str) -> io::Result<Self> {
        let mut wrapper = Self::default();
        if fragment.is_empty() {
            return Ok(wrapper);
        }
        let fragment = percent_decode_str(fragment)
            .decode_utf8()
            .map_err(io::Error::other)?;
        let mut ecs_raw: Option<&str> = None;
        let mut ecs_override = false;
        for part in fragment.split('&') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            match key {
                "ecs" => ecs_raw = Some(value),
                "ecs-override" => ecs_override = value == "true",
                "disable-ipv4" if value == "true" => {
                    wrapper.disable_types.insert(u16::from(RecordType::A));
                }
                "disable-ipv6" if value == "true" => {
                    wrapper.disable_types.insert(u16::from(RecordType::AAAA));
                }
                _ if value == "true" => {
                    if let Some(code) = key
                        .strip_prefix("disable-qtype-")
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u16>().ok())
                        && crate::dns::qtype::filterable(code)
                    {
                        wrapper.disable_types.insert(code);
                    }
                }
                _ => {}
            }
        }
        if let Some(raw) = ecs_raw.filter(|s| !s.is_empty()) {
            let parsed = raw.parse::<IpNet>().map(|net| net.trunc()).or_else(|_| {
                raw.parse::<IpAddr>().map(|ip| {
                    let prefix = if ip.is_ipv4() { 32 } else { 128 };
                    IpNet::new(ip, prefix).expect("valid host prefix")
                })
            });
            wrapper.ecs_text = Some(match parsed {
                Ok(prefix) => {
                    wrapper.ecs = Some(prefix);
                    wrapper.ecs_override = ecs_override;
                    Ok(raw.parse::<IpNet>().unwrap_or(prefix).to_string())
                }
                Err(_) => Err(raw.to_owned()),
            });
        }
        Ok(wrapper)
    }

    /// The line mihomo logs for this upstream's `ecs` option when it builds the client.
    pub(crate) fn ecs_log(&self, address: &str) -> Option<(crate::config::LogLevel, String)> {
        use crate::config::LogLevel;
        Some(match self.ecs_text.as_ref()? {
            Ok(prefix) => (
                LogLevel::Debug,
                format!("DNS [{address}] config with ecs: {prefix}"),
            ),
            Err(raw) => (
                LogLevel::Warning,
                format!("DNS [{address}] config with invalid ecs: {raw}"),
            ),
        })
    }

    pub(crate) fn blocks_request(&self, request: &Message) -> bool {
        !self.disable_types.is_empty()
            && request
                .queries
                .iter()
                .any(|q| self.disable_types.contains(&u16::from(q.query_type)))
    }

    pub(crate) fn empty_answer(request: &Message) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.message_type = MessageType::Response;
        response.metadata.authoritative = true;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        response.metadata.response_code = ResponseCode::NoError;
        response.add_queries(request.queries.clone());
        response
    }

    pub(crate) fn apply_ecs(&self, request: &Message) -> Option<Message> {
        let prefix = self.ecs?;
        let has_subnet = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.option(EdnsCode::Subnet).is_some());
        if has_subnet && !self.ecs_override {
            return None;
        }
        let mut modified = request.clone();
        let edns = modified.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            edns
        });
        edns.options_mut().remove(EdnsCode::Subnet);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                prefix.addr(),
                prefix.prefix_len(),
                0,
            )));
        Some(modified)
    }

    pub(crate) fn filter_response(&self, response: &mut Message) {
        if self.disable_types.is_empty() {
            return;
        }
        // hickory 将 OPT 从附加记录中单独取出。
        if self.disable_types.contains(&u16::from(RecordType::OPT)) {
            response.edns = None;
        }
        response.answers.retain(|record| {
            !self
                .disable_types
                .contains(&u16::from(record.record_type()))
        });
        response.authorities.retain(|record| {
            !self
                .disable_types
                .contains(&u16::from(record.record_type()))
        });
        response.additionals.retain(|record| {
            !self
                .disable_types
                .contains(&u16::from(record.record_type()))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, rdata::A},
    };
    use std::net::Ipv4Addr;

    #[test]
    fn parses_ecs_and_disable_types_like_reference() {
        let w = UpstreamWrapper::parse(
            "DIRECT&ecs=1.2.3.4/24&ecs-override=true&disable-ipv4=true&disable-qtype-65=true&disable-qtype-99999=true&disable-qtype-16=false",
        )
        .unwrap();
        assert_eq!(w.ecs, Some("1.2.3.0/24".parse().unwrap()));
        assert!(w.ecs_override);
        assert!(w.disable_types.contains(&1));
        assert!(w.disable_types.contains(&65));
        assert!(!w.disable_types.contains(&16));

        let host_v6 = UpstreamWrapper::parse("ecs=2001:db8::1").unwrap();
        assert_eq!(host_v6.ecs, Some("2001:db8::1/128".parse().unwrap()));
        assert!(!host_v6.ecs_override);

        let bad = UpstreamWrapper::parse("ecs=invalid&ecs-override=true").unwrap();
        assert_eq!(bad.ecs, None);
        assert!(!bad.ecs_override);
    }

    #[test]
    fn applies_ecs_respecting_override_and_filters_response_rrs() {
        let mut req = Message::query();
        req.add_query(Query::query(
            Name::from_ascii("a.test.").unwrap(),
            RecordType::A,
        ));

        let keep = UpstreamWrapper::parse("ecs=1.2.3.4/24").unwrap();
        let injected = keep.apply_ecs(&req).expect("should inject ECS");
        let Some(EdnsOption::Subnet(subnet)) = injected
            .edns
            .as_ref()
            .and_then(|e| e.option(EdnsCode::Subnet))
        else {
            panic!("missing injected subnet");
        };
        assert_eq!(subnet.addr(), IpAddr::V4(Ipv4Addr::new(1, 2, 3, 0)));
        assert_eq!(subnet.source_prefix(), 24);
        assert_eq!(subnet.scope_prefix(), 0);

        // Existing ECS is preserved when ecs-override is not true.
        assert!(keep.apply_ecs(&injected).is_none());

        // Overridden when ecs-override=true.
        let over = UpstreamWrapper::parse("ecs=10.20.0.0/16&ecs-override=true").unwrap();
        let replaced = over.apply_ecs(&injected).expect("should override ECS");
        let Some(EdnsOption::Subnet(subnet)) = replaced
            .edns
            .as_ref()
            .and_then(|e| e.option(EdnsCode::Subnet))
        else {
            panic!("missing replaced subnet");
        };
        assert_eq!(subnet.addr(), IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)));
        assert_eq!(subnet.source_prefix(), 16);

        // Response filtering removes disabled RR types.
        let dis = UpstreamWrapper::parse("disable-qtype-5=true").unwrap();
        assert!(!dis.blocks_request(&req));
        let mut resp = UpstreamWrapper::empty_answer(&req);
        resp.answers.push(Record::from_rdata(
            Name::from_ascii("a.test.").unwrap(),
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_ascii("b.test.").unwrap(),
            )),
        ));
        resp.answers.push(Record::from_rdata(
            Name::from_ascii("b.test.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        dis.filter_response(&mut resp);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].record_type(), RecordType::A);
    }
}
