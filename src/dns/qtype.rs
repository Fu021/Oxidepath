//! 控制器、DNS 调试日志与上游 disable-qtype 共用固定版的类型表。
//! 未由 hickory 单独建模的类型仍可按原编号查询和过滤。

use hickory_proto::rr::RecordType;

const TYPES: &[(u16, &str)] = &[
    (0, "None"),
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (260, "AMTRELAY"),
    (32768, "TA"),
    (32769, "DLV"),
    (65535, "Reserved"),
];

pub(crate) fn parse(name: &str) -> Option<RecordType> {
    TYPES
        .iter()
        .find(|(_, key)| *key == name)
        .map(|(code, _)| RecordType::from(*code))
}

pub(crate) fn lookup(code: u16) -> Option<&'static str> {
    TYPES
        .binary_search_by_key(&code, |&(n, _)| n)
        .ok()
        .map(|index| TYPES[index].1)
}

pub(crate) fn name(code: u16) -> String {
    lookup(code).map_or_else(|| format!("TYPE{code}"), str::to_owned)
}

pub(super) fn filterable(code: u16) -> bool {
    // 固定版只允许有对应资源记录实现的类型，查询类型表还包含传送类型和保留值。
    !matches!(code, 0 | 34 | 103 | 251..=254 | 65535) && lookup(code).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_numbers_are_sorted_and_round_trip() {
        assert!(TYPES.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for &(code, name) in TYPES {
            assert_eq!(lookup(code), Some(name));
            assert_eq!(parse(name).map(u16::from), Some(code));
        }
        assert!(!filterable(65305));
    }
}
