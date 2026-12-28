//! 控制器下发的网络规则，以及规则引用的标签、能力、归属和撤销凭据。
//! 发送和接收两端都要执行规则，凭据由控制器签名，成员之间互相转交。

use std::collections::HashMap;

use super::{
    identity::{ADDRESS_SIZE, Address, Identity, SIGNATURE_SIZE},
    link::{BROADCAST, ETHER_ARP, ETHER_IPV4, ETHER_IPV6, Frame, is_multicast},
    netconf::{NetworkConfig, controller_of},
};

pub(super) const MAX_RULES: usize = 1024;
pub(super) const MAX_CREDENTIALS: usize = 128;
pub(super) const MAX_OWNERSHIP: usize = 4;
pub(super) const MAX_REVOCATIONS: usize = 64;
const MAX_CAPABILITY_RULES: usize = 64;
const MAX_CUSTODY: usize = 7;
const MAX_THINGS: usize = 16;
const SIGNED_EDGE: [u8; 8] = [0x7f; 8];

const DROP: u8 = 0;
const ACCEPT: u8 = 1;
const TEE: u8 = 2;
const WATCH: u8 = 3;
const REDIRECT: u8 = 4;
const BREAK: u8 = 5;
const PRIORITY: u8 = 6;
const LAST_ACTION: u8 = 15;
const OR: u8 = 0x40;
const NOT: u8 = 0x80;

const CHARACTERISTIC_INBOUND: u64 = 1 << 63;
const CHARACTERISTIC_MULTICAST: u64 = 1 << 62;
const CHARACTERISTIC_BROADCAST: u64 = 1 << 61;
const CHARACTERISTIC_IP_AUTH: u64 = 1 << 60;
const CHARACTERISTIC_MAC_AUTH: u64 = 1 << 59;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rule {
    kind: u8,
    value: Box<[u8]>,
}

impl Rule {
    fn new(kind: u8, value: &[u8]) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    pub(super) fn accept() -> Self {
        Self::new(ACCEPT, &[])
    }

    pub(super) fn ether_type(value: u16) -> Self {
        Self::new(37, &value.to_be_bytes())
    }
}

pub(super) fn parse_rules(mut data: &[u8]) -> Option<Vec<Rule>> {
    let mut rules = Vec::new();
    while !data.is_empty() && rules.len() < MAX_RULES {
        let length = usize::from(*data.get(1)?);
        rules.push(Rule::new(data[0], data.get(2..2 + length)?));
        data = &data[2 + length..];
    }
    Some(rules)
}

/// 端口范围型临时网络只放行 IPv6 的 ICMP 和指定端口。
pub(super) fn adhoc_rules(start: u16, end: u16) -> Vec<Rule> {
    let ports = [start.to_be_bytes(), end.to_be_bytes()].concat();
    let flags = |value: u64| value.to_be_bytes();
    vec![
        Rule::new(37 | NOT, &ETHER_IPV6.to_be_bytes()),
        Rule::new(DROP, &[]),
        Rule::new(36, &[58]),
        Rule::accept(),
        Rule::new(36, &[17]),
        Rule::new(36 | OR, &[6]),
        Rule::new(40, &ports),
        Rule::accept(),
        Rule::new(41 | NOT, &flags(0x02)),
        Rule::accept(),
        Rule::new(41, &flags(0x02)),
        Rule::new(41, &flags(0x10)),
        Rule::accept(),
        Rule::new(DROP, &[]),
    ]
}

// ---- 凭据 ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Membership = 1,
    Capability = 2,
    Tag = 3,
    Ownership = 4,
    Revocation = 6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Detail {
    Capability(Vec<Rule>),
    Tag(u32),
    Ownership(Vec<(u8, [u8; 16])>),
    Revocation {
        kind: u8,
        credential: u32,
        flags: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Custody {
    to: Address,
    from: Address,
    signature: [u8; SIGNATURE_SIZE],
}

/// 撤销凭据的 `timestamp` 是阈值，不晚于它的凭据全部失效。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Credential {
    pub(super) network: u64,
    pub(super) timestamp: u64,
    pub(super) id: u32,
    custody: Vec<Custody>,
    detail: Detail,
    signed: usize,
    pub(super) raw: Vec<u8>,
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(length)?)?;
        self.at += length;
        Some(bytes)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<usize> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().unwrap()).into())
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn address(&mut self) -> Option<Address> {
        Some(Address::from_bytes(self.take(ADDRESS_SIZE)?))
    }

    fn signature(&mut self) -> Option<[u8; SIGNATURE_SIZE]> {
        (self.u8()? == 1 && self.u16()? == SIGNATURE_SIZE)
            .then(|| self.take(SIGNATURE_SIZE))?
            .map(|bytes| bytes.try_into().unwrap())
    }
}

impl Credential {
    /// 返回凭据和占用的字节数。
    pub(super) fn parse(kind: Kind, data: &[u8]) -> Option<(Self, usize)> {
        let mut reader = Reader { data, at: 0 };
        let r = &mut reader;
        let (network, timestamp, id, detail);
        let mut custody = Vec::new();
        let signed;
        match kind {
            Kind::Membership => return None,
            Kind::Capability => {
                (network, timestamp, id) = (r.u64()?, r.u64()?, r.u32()?);
                let count = r.u16()?;
                if count > MAX_CAPABILITY_RULES {
                    return None;
                }
                let mut rules = Vec::with_capacity(count);
                for _ in 0..count {
                    let kind = r.u8()?;
                    let length = r.u8()?;
                    rules.push(Rule::new(kind, r.take(length.into())?));
                }
                detail = Detail::Capability(rules);
                let limit = usize::from(r.u8()?);
                if !(1..=MAX_CUSTODY).contains(&limit) {
                    return None;
                }
                signed = r.at;
                loop {
                    let to = r.address()?;
                    if to.0 == 0 {
                        break;
                    }
                    let from = r.address()?;
                    if custody.len() >= limit || from.0 == 0 {
                        return None;
                    }
                    let signature = r.signature()?;
                    custody.push(Custody {
                        to,
                        from,
                        signature,
                    });
                }
            }
            Kind::Tag | Kind::Ownership | Kind::Revocation => {
                match kind {
                    Kind::Tag => {
                        (network, timestamp, id) = (r.u64()?, r.u64()?, r.u32()?);
                        detail = Detail::Tag(r.u32()?);
                    }
                    Kind::Ownership => {
                        (network, timestamp) = (r.u64()?, r.u64()?);
                        r.u64()?;
                        id = r.u32()?;
                        let count = r.u16()?;
                        if count > MAX_THINGS {
                            return None;
                        }
                        let mut things = Vec::with_capacity(count);
                        for _ in 0..count {
                            let kind = r.u8().filter(|kind| (1..=3).contains(kind))?;
                            things.push((kind, r.take(16)?.try_into().unwrap()));
                        }
                        detail = Detail::Ownership(things);
                    }
                    _ => {
                        r.u32()?;
                        id = r.u32()?;
                        network = r.u64()?;
                        r.u32()?;
                        let credential = r.u32()?;
                        timestamp = r.u64()?;
                        let flags = r.u64()?;
                        let kind = *data.get(r.at + 2 * ADDRESS_SIZE)?;
                        if !(1..=4).contains(&kind) {
                            return None;
                        }
                        detail = Detail::Revocation {
                            kind,
                            credential,
                            flags,
                        };
                    }
                }
                let (to, from) = (r.address()?, r.address()?);
                if kind == Kind::Revocation {
                    r.u8()?;
                }
                signed = r.at;
                let signature = r.signature()?;
                custody.push(Custody {
                    to,
                    from,
                    signature,
                });
            }
        }
        let extension = r.u16()?;
        r.take(extension)?;
        let at = reader.at;
        Some((
            Self {
                network,
                timestamp,
                id,
                custody,
                detail,
                signed,
                raw: data[..at].to_vec(),
            },
            at,
        ))
    }

    pub(super) fn issued_to(&self) -> Address {
        self.custody.last().map_or(Address(0), |last| last.to)
    }

    fn signed_data(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.signed + 18);
        data.extend_from_slice(&SIGNED_EDGE);
        data.extend_from_slice(&self.raw[..self.signed]);
        if matches!(self.detail, Detail::Revocation { .. }) {
            // 两个保留字段按 0 签名。
            data[8..12].fill(0);
            data[24..28].fill(0);
        }
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&SIGNED_EDGE);
        data
    }

    /// 签发链必须从控制器开始，逐级衔接。身份未知时返回缺少的地址。
    pub(super) fn verify<'a>(
        &self,
        identity: impl Fn(Address) -> Option<&'a Identity>,
    ) -> Result<(), Option<Address>> {
        if self.network == 0 || self.issued_to().0 == 0 {
            return Err(None);
        }
        let data = self.signed_data();
        let mut expected = controller_of(self.network);
        for link in &self.custody {
            if link.from != expected {
                return Err(None);
            }
            let signer = identity(link.from).ok_or(Some(link.from))?;
            if !signer.verify(&data, &link.signature) {
                return Err(None);
            }
            expected = link.to;
        }
        Ok(())
    }

    pub(super) fn propagates(&self) -> bool {
        matches!(self.detail, Detail::Revocation { flags, .. } if flags & 1 != 0)
    }

    pub(super) fn tag_value(&self) -> Option<u32> {
        match self.detail {
            Detail::Tag(value) => Some(value),
            _ => None,
        }
    }

    fn rules(&self) -> &[Rule] {
        match &self.detail {
            Detail::Capability(rules) => rules,
            _ => &[],
        }
    }

    fn owns(&self, kind: u8, value: &[u8]) -> bool {
        matches!(&self.detail, Detail::Ownership(things)
            if things.iter().any(|(k, thing)| *k == kind && thing.starts_with(value)))
    }
}

/// 另一个成员交来的凭据，以及针对它的撤销记录。
#[derive(Default)]
pub(super) struct Remote {
    capabilities: Vec<Credential>,
    tags: Vec<Credential>,
    ownership: Vec<Credential>,
    /// 键为（类型，编号），编号 0 表示该类型全部。
    revoked: HashMap<(u8, u32), u64>,
}

impl Remote {
    pub(super) fn revoked(&self, kind: Kind, id: u32, timestamp: u64) -> bool {
        [id, 0].iter().any(|id| {
            self.revoked
                .get(&(kind as u8, *id))
                .is_some_and(|threshold| timestamp <= *threshold)
        })
    }

    fn list(&mut self, kind: Kind) -> (&mut Vec<Credential>, usize) {
        match kind {
            Kind::Capability => (&mut self.capabilities, MAX_CREDENTIALS),
            Kind::Tag => (&mut self.tags, MAX_CREDENTIALS),
            _ => (&mut self.ownership, MAX_OWNERSHIP),
        }
    }

    /// 存入已验证的凭据。已撤销、比现有的旧或数量超限时拒绝。
    pub(super) fn install(&mut self, kind: Kind, credential: Credential) -> bool {
        if self.revoked(kind, credential.id, credential.timestamp) {
            return false;
        }
        let (list, limit) = self.list(kind);
        if let Some(existing) = list.iter_mut().find(|c| c.id == credential.id) {
            let newer = credential.timestamp >= existing.timestamp;
            if newer {
                *existing = credential;
            }
            return newer;
        }
        let room = list.len() < limit;
        if room {
            list.push(credential);
        }
        room
    }

    /// 返回撤销是否带来变化。任何撤销都使对方当前的成员凭据失效，须重新向控制器取得。
    pub(super) fn revoke(&mut self, revocation: &Credential) -> bool {
        let Detail::Revocation {
            kind, credential, ..
        } = revocation.detail
        else {
            return false;
        };
        let threshold = revocation.timestamp;
        if self
            .revoked
            .get(&(kind, credential))
            .is_some_and(|existing| *existing >= threshold)
        {
            return false;
        }
        self.revoked.insert((kind, credential), threshold);
        let membership = self.revoked.entry((Kind::Membership as u8, 0)).or_default();
        *membership = threshold.max(*membership);
        for kind in [Kind::Capability, Kind::Tag, Kind::Ownership]
            .into_iter()
            .filter(|k| *k as u8 == kind)
        {
            self.list(kind)
                .0
                .retain(|c| (credential != 0 && c.id != credential) || c.timestamp > threshold);
        }
        true
    }

    /// 清理与当前配置时间相差过大的凭据。返回是否还有内容。
    pub(super) fn clean(&mut self, config: &NetworkConfig) -> bool {
        for list in [&mut self.capabilities, &mut self.tags, &mut self.ownership] {
            list.retain(|c| config.fresh(c.timestamp));
        }
        !(self.capabilities.is_empty()
            && self.tags.is_empty()
            && self.ownership.is_empty()
            && self.revoked.is_empty())
    }
}

// ---- 执行 ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tee {
    pub(super) target: Address,
    pub(super) length: usize,
    pub(super) watch: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Outcome {
    #[default]
    NoMatch,
    Drop,
    Accept,
}

#[derive(Debug, Default)]
pub(super) struct Decision {
    outcome: Outcome,
    /// 本机是规则指定的抄送或转向目标，跳过网桥检查。
    pub(super) privileged: bool,
    pub(super) tees: Vec<Tee>,
    pub(super) redirect: Option<Address>,
    /// 仅在远程跟踪开启时记录，每条规则占 4 位。
    pub(super) log: Vec<u8>,
    pub(super) capability: Option<(u32, Vec<u8>)>,
}

impl Decision {
    pub(super) fn accepted(&self) -> bool {
        self.outcome == Outcome::Accept
    }
}

pub(super) struct Context<'a> {
    pub(super) config: &'a NetworkConfig,
    pub(super) remote: Option<&'a Remote>,
    pub(super) inbound: bool,
    pub(super) source: Address,
    pub(super) destination: Address,
    pub(super) log: bool,
}

impl Context<'_> {
    pub(super) fn filter(&self, frame: &Frame) -> Decision {
        let decision = self.evaluate(&self.config.rules, frame);
        if decision.outcome != Outcome::NoMatch {
            return decision;
        }
        let capabilities = if self.inbound {
            self.remote.map_or(&[][..], |remote| &remote.capabilities)
        } else {
            &self.config.capabilities
        };
        for capability in capabilities {
            if self.inbound && !self.config.fresh(capability.timestamp) {
                continue;
            }
            let mut granted = self.evaluate(capability.rules(), frame);
            if granted.accepted() {
                granted.capability = Some((capability.id, std::mem::take(&mut granted.log)));
                granted.log = decision.log;
                granted.tees.splice(0..0, decision.tees);
                return granted;
            }
        }
        Decision {
            outcome: Outcome::Drop,
            log: decision.log,
            ..Decision::default()
        }
    }

    fn evaluate(&self, rules: &[Rule], frame: &Frame) -> Decision {
        let mut decision = Decision::default();
        if self.log {
            decision.log = vec![0; MAX_RULES / 2];
        }
        let local = if self.inbound {
            self.destination
        } else {
            self.source
        };
        let (mut matches, mut skip_drop) = (true, false);
        for (index, rule) in rules.iter().enumerate() {
            let kind = rule.kind & 0x3f;
            if kind <= LAST_ACTION {
                if !matches {
                    if self.inbound
                        && matches!(kind, TEE | WATCH | REDIRECT)
                        && forward(&rule.value).is_some_and(|(target, _)| target == local)
                    {
                        decision.privileged = true;
                    }
                    matches = true;
                    continue;
                }
                match kind {
                    DROP if skip_drop => skip_drop = false,
                    DROP => {
                        decision.outcome = Outcome::Drop;
                        return decision;
                    }
                    BREAK => return decision,
                    // 官方同样只解析优先级，不做排队。
                    ACCEPT | PRIORITY => {
                        decision.outcome = Outcome::Accept;
                        return decision;
                    }
                    TEE | WATCH | REDIRECT => {
                        let Some((target, length)) =
                            forward(&rule.value).filter(|(target, _)| *target != self.source)
                        else {
                            continue;
                        };
                        if target == local {
                            if self.inbound {
                                decision.privileged = true;
                                decision.outcome = Outcome::Accept;
                                return decision;
                            }
                        } else if target == self.destination {
                        } else if kind == REDIRECT {
                            decision.redirect = Some(target);
                            decision.outcome = Outcome::Accept;
                            return decision;
                        } else {
                            decision.tees = vec![Tee {
                                target,
                                length,
                                watch: kind == WATCH,
                            }];
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if !matches && rule.kind & OR == 0 {
                record(&mut decision.log, index, 1);
                continue;
            }
            let matched = self.matches(rule, frame, decision.privileged);
            record(
                &mut decision.log,
                index,
                5 + 4 * u8::from(matched) + u8::from(matches),
            );
            let matched = matched != (rule.kind & NOT != 0);
            matches = if rule.kind & OR != 0 {
                matches || matched
            } else {
                matched
            };
            if matched && self.skips_drop(rule, decision.privileged) {
                skip_drop = true;
            }
        }
        decision
    }

    fn tag(&self, id: u32, remote: bool) -> Option<u32> {
        let tags = if remote {
            &self.remote?.tags
        } else {
            &self.config.tags
        };
        tags.iter()
            .find(|tag| tag.id == id)
            .filter(|tag| !remote || self.config.fresh(tag.timestamp))?
            .tag_value()
    }

    /// 发送方还没有对方标签时不丢弃，留给接收方判断。
    fn skips_drop(&self, rule: &Rule, privileged: bool) -> bool {
        let kind = rule.kind & 0x3f;
        if privileged {
            return (44..=50).contains(&kind);
        }
        let Some((id, _)) = tag_operand(&rule.value) else {
            return false;
        };
        !self.inbound
            && self.tag(id, true).is_none()
            && match kind {
                44..=48 => self.tag(id, false).is_some(),
                50 => true,
                _ => false,
            }
    }

    /// 条件无法判断时返回 `not`，使取反后仍算不匹配。
    fn matches(&self, rule: &Rule, frame: &Frame, privileged: bool) -> bool {
        let not = rule.kind & NOT != 0;
        let value = &*rule.value;
        let packet = &*frame.payload;
        let ip = || transport(frame.ether_type, packet);
        match (rule.kind & 0x3f, value.len()) {
            (24, 5) => Address::from_bytes(value) == self.source,
            (25, 5) => Address::from_bytes(value) == self.destination,
            // 本实现没有 VLAN，按 0 处理。
            (26, 2) => value == [0, 0],
            (27 | 28, 1) => value == [0],
            (26..=28, _) => false,
            (29, 6..) => frame.source.to_be_bytes()[2..] == value[..6],
            (30, 6..) => frame.destination.to_be_bytes()[2..] == value[..6],
            (kind @ (31 | 32), 5)
                if frame.ether_type == ETHER_IPV4 && packet.len() >= 20 && value[4] <= 32 =>
            {
                let at = if kind == 31 { 12 } else { 16 };
                prefix(&value[..4], &packet[at..at + 4], value[4])
            }
            (kind @ (33 | 34), 17)
                if frame.ether_type == ETHER_IPV6 && packet.len() >= 40 && value[16] <= 128 =>
            {
                let at = if kind == 33 { 8 } else { 24 };
                prefix(&value[..16], &packet[at..at + 16], value[16])
            }
            (35, 3) => {
                let tos = match frame.ether_type {
                    ETHER_IPV4 if packet.len() >= 20 => packet[1],
                    ETHER_IPV6 if packet.len() >= 40 => packet[0] << 4 | packet[1] >> 4,
                    _ => return not,
                };
                (value[1]..=value[2]).contains(&(tos & value[0]))
            }
            (36, 1) if frame.ether_type == ETHER_IPV4 => {
                packet.len() >= 20 && packet[9] == value[0]
            }
            (36, 1) => ip().is_some_and(|(_, protocol)| protocol == value[0]),
            (37, length) => length == 2 && *value == frame.ether_type.to_be_bytes(),
            (38, 3) => match ip() {
                Some((at, 1 | 58)) if packet.len() >= at + 2 && packet[at] == value[0] => {
                    if value[2] & 1 == 0 {
                        // 只看类型时，匹配不受取反影响。
                        !not
                    } else {
                        packet[at + 1] == value[1]
                    }
                }
                _ => not,
            },
            (kind @ (39 | 40), 4) => match ip() {
                Some((at, 6 | 17 | 132 | 136)) if packet.len() > at + 4 => {
                    let at = at + if kind == 40 { 2 } else { 0 };
                    let port = [packet[at], packet[at + 1]];
                    (frame.ether_type != ETHER_IPV6 || port != [0, 0])
                        && port[..] >= value[..2]
                        && port[..] <= value[2..]
                }
                _ => not,
            },
            (41, 8) => {
                let requested = u64::from_be_bytes(value.try_into().unwrap());
                self.characteristics(frame, requested) & requested != 0
            }
            (42, length) => {
                length == 4
                    && packet.len() >= u16::from_be_bytes([value[0], value[1]]).into()
                    && packet.len() <= u16::from_be_bytes([value[2], value[3]]).into()
            }
            (43, 4) => rand::random::<u32>() <= u32::from_be_bytes(value.try_into().unwrap()),
            (kind @ 44..=50, 8) => {
                let (id, expected) = tag_operand(value).unwrap();
                self.tags_match(kind, id, expected, privileged, not)
            }
            (51, 19) => integer_range(value, packet),
            (51, _) => false,
            (24..=50, _) => not,
            // 未知条件的结果由控制器在网络标志中指定。
            _ => self.config.flags & 0x08 != 0,
        }
    }

    fn tags_match(&self, kind: u8, id: u32, expected: u32, privileged: bool, not: bool) -> bool {
        if kind >= 49 {
            if privileged {
                return !not;
            }
            if (kind == 49) != self.inbound {
                return self.tag(id, false) == Some(expected);
            }
            return match self.tag(id, true) {
                Some(value) => value == expected,
                None if kind == 50 => !not,
                None => not,
            };
        }
        let Some(local) = self.tag(id, false) else {
            return not;
        };
        let Some(remote) = self.tag(id, true) else {
            return if privileged || !self.inbound {
                !not
            } else {
                not
            };
        };
        match kind {
            44 => local.abs_diff(remote) <= expected,
            45 => local & remote == expected,
            46 => local | remote == expected,
            47 => local ^ remote == expected,
            _ => local == expected && remote == expected,
        }
    }

    fn characteristics(&self, frame: &Frame, requested: u64) -> u64 {
        let mut flags = 0;
        if self.inbound {
            flags |= CHARACTERISTIC_INBOUND;
        }
        if is_multicast(frame.destination) {
            flags |= CHARACTERISTIC_MULTICAST;
        }
        if frame.destination == BROADCAST {
            flags |= CHARACTERISTIC_BROADCAST;
        }
        let packet = &*frame.payload;
        if requested & (CHARACTERISTIC_IP_AUTH | CHARACTERISTIC_MAC_AUTH) != 0 {
            if frame.ether_type == ETHER_IPV6
                && packet.len() >= 64
                && packet[6] == 58
                && packet[40] == 135
            {
                flags |= CHARACTERISTIC_IP_AUTH;
            }
            let certificates = if self.inbound {
                self.remote.map_or(&[][..], |remote| &remote.ownership)
            } else {
                &self.config.ownership
            };
            for certificate in certificates {
                if self.inbound && !self.config.fresh(certificate.timestamp) {
                    continue;
                }
                if certificate.owns(1, &frame.source.to_be_bytes()[2..]) {
                    flags |= CHARACTERISTIC_MAC_AUTH;
                }
                if source_ip(frame)
                    .is_some_and(|ip| certificate.owns(if ip.len() == 4 { 2 } else { 3 }, ip))
                {
                    flags |= CHARACTERISTIC_IP_AUTH;
                }
            }
        }
        if let Some((at, 6)) = transport(frame.ether_type, packet)
            && packet.len() > at + 13
        {
            flags |= u64::from(packet[at + 13]) | u64::from(packet[at + 12] & 0x0f) << 8;
        }
        flags
    }
}

fn record(log: &mut [u8], index: usize, value: u8) {
    if let Some(byte) = log.get_mut(index / 2) {
        *byte |= value << ((index & 1) * 4);
    }
}

fn forward(value: &[u8]) -> Option<(Address, usize)> {
    if value.len() != 14 {
        return None;
    }
    let target = Address::new(u64::from_be_bytes(value[..8].try_into().unwrap()));
    let length = u16::from_be_bytes([value[12], value[13]]);
    (!target.reserved()).then_some((target, length.into()))
}

fn tag_operand(value: &[u8]) -> Option<(u32, u32)> {
    let value: [u8; 8] = value.try_into().ok()?;
    let value = u64::from_be_bytes(value);
    Some(((value >> 32) as u32, value as u32))
}

fn prefix(network: &[u8], address: &[u8], bits: u8) -> bool {
    let whole = usize::from(bits / 8);
    network[..whole] == address[..whole]
        && (bits.is_multiple_of(8) || (network[whole] ^ address[whole]) >> (8 - bits % 8) == 0)
}

/// 传输层在包中的位置和协议号，跳过 IPv6 扩展头。
fn transport(ether_type: u16, packet: &[u8]) -> Option<(usize, u8)> {
    if ether_type == ETHER_IPV4 && packet.len() >= 20 {
        let at = usize::from(packet[0] & 0x0f) * 4;
        return (at <= packet.len()).then_some((at, packet[9]));
    }
    if ether_type != ETHER_IPV6 || packet.len() < 40 {
        return None;
    }
    let (mut at, mut protocol) = (40, packet[6]);
    while matches!(protocol, 0 | 43 | 60 | 135) {
        let header = packet.get(at..at + 8)?;
        protocol = header[0];
        at += usize::from(header[1]) * 8 + 8;
    }
    (at <= packet.len()).then_some((at, protocol))
}

fn source_ip(frame: &Frame) -> Option<&[u8]> {
    let packet = &*frame.payload;
    match frame.ether_type {
        ETHER_IPV4 if packet.len() >= 20 => Some(&packet[12..16]),
        ETHER_IPV6 if packet.len() >= 64 && packet[6] == 58 && packet[40] == 136 => {
            Some(&packet[48..64])
        }
        ETHER_IPV6 if packet.len() >= 40 => Some(&packet[8..24]),
        ETHER_ARP if packet.len() >= 28 => Some(&packet[14..18]),
        _ => None,
    }
}

/// 取出负载中指定位置、宽度和字节序的整数，检查是否在范围内。
fn integer_range(value: &[u8], payload: &[u8]) -> bool {
    let field = |at: usize| u64::from_be_bytes(value[at..at + 8].try_into().unwrap());
    let start = field(0);
    let end = start.wrapping_add(u64::from(field(8).wrapping_sub(start) as u32));
    let format = value[18];
    let bits = u32::from(format & 63) + 1;
    let bytes = bits.div_ceil(8) as usize;
    let little = format & 0x80 != 0;
    let index = usize::from(u16::from_be_bytes([value[16], value[17]]))
        + if little { 0 } else { 8 - bytes };
    let mut integer = 0u64;
    if let Some(field) = payload.get(index..index + bytes) {
        let mut raw = [0u8; 8];
        if little {
            raw[..bytes].copy_from_slice(field);
            integer = u64::from_le_bytes(raw);
        } else {
            raw[8 - bytes..].copy_from_slice(field);
            integer = u64::from_be_bytes(raw);
        }
    }
    if bits < 64 {
        integer &= (1 << bits) - 1;
    }
    (start..=end).contains(&integer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Address = Address(0x1122334455);
    const PEER: Address = Address(0x66778899aa);

    fn tag(id: u32, timestamp: u64, value: u32) -> Credential {
        let mut data = Vec::new();
        data.extend_from_slice(&1u64.to_be_bytes());
        data.extend_from_slice(&timestamp.to_be_bytes());
        data.extend_from_slice(&id.to_be_bytes());
        data.extend_from_slice(&value.to_be_bytes());
        data.extend_from_slice(&[0x11; 10]);
        data.extend_from_slice(&[1, 0, 96]);
        data.extend_from_slice(&[0; 96 + 2]);
        let length = data.len();
        data.push(0xff);
        let (tag, used) = Credential::parse(Kind::Tag, &data).unwrap();
        assert_eq!(used, length);
        assert!((0..length).all(|end| Credential::parse(Kind::Tag, &data[..end]).is_none()));
        tag
    }

    fn revocation(kind: Kind, credential: u32, threshold: u64) -> Credential {
        let mut data = vec![0; 20];
        data.extend_from_slice(&credential.to_be_bytes());
        data.extend_from_slice(&threshold.to_be_bytes());
        data.extend_from_slice(&1u64.to_be_bytes());
        data.extend_from_slice(&[0x11; 10]);
        data.extend_from_slice(&[kind as u8, 1, 0, 96]);
        data.extend_from_slice(&[0; 96 + 2]);
        Credential::parse(Kind::Revocation, &data).unwrap().0
    }

    fn frame(port: u16) -> Frame {
        let mut payload = vec![0; 40];
        payload[0] = 0x45;
        payload[9] = 6;
        payload[22..24].copy_from_slice(&port.to_be_bytes());
        Frame {
            destination: 2,
            source: 4,
            ether_type: ETHER_IPV4,
            payload,
        }
    }

    #[test]
    fn revocations_cover_older_credentials_and_membership() {
        let mut remote = Remote::default();
        assert!(remote.install(Kind::Tag, tag(1, 10, 0)));
        assert!(!remote.install(Kind::Tag, tag(1, 9, 0)));
        assert!(remote.install(Kind::Tag, tag(2, 30, 0)));
        let revoked = revocation(Kind::Tag, 0, 20);
        assert!(revoked.propagates());
        assert!(remote.revoke(&revoked));
        assert!(!remote.revoke(&revoked));
        assert_eq!(remote.tags.iter().map(|t| t.id).collect::<Vec<_>>(), [2]);
        assert!(!remote.install(Kind::Tag, tag(1, 20, 0)));
        assert!(remote.install(Kind::Tag, tag(1, 21, 0)));
        assert!(remote.revoked(Kind::Membership, 0, 20));
        assert!(!remote.revoked(Kind::Membership, 0, 21));
    }

    #[test]
    fn missing_remote_tags_only_block_incoming_frames() {
        // 目的端口 80 且双方标签都是 7 才放行，其余丢弃。
        let mut config = NetworkConfig {
            rules: parse_rules(&[
                40, 4, 0, 80, 0, 80, 48, 8, 0, 0, 0, 1, 0, 0, 0, 7, 1, 0, 0, 0,
            ])
            .unwrap(),
            ..NetworkConfig::default()
        };
        config.tags.push(tag(1, 0, 7));
        let accepted = |inbound, remote: Option<&Remote>, port| {
            Context {
                config: &config,
                remote,
                inbound,
                source: if inbound { PEER } else { LOCAL },
                destination: if inbound { LOCAL } else { PEER },
                log: false,
            }
            .filter(&frame(port))
            .accepted()
        };
        let mut same = Remote::default();
        same.install(Kind::Tag, tag(1, 0, 7));
        let mut other = Remote::default();
        other.install(Kind::Tag, tag(1, 0, 8));
        for inbound in [false, true] {
            assert!(!accepted(inbound, Some(&same), 81));
            assert!(accepted(inbound, Some(&same), 80));
            assert!(!accepted(inbound, Some(&other), 80));
        }
        assert!(accepted(false, None, 80));
        assert!(!accepted(true, None, 80));
    }

    #[test]
    fn truncated_rules_are_rejected() {
        assert!(parse_rules(&[]).unwrap().is_empty());
        assert!(parse_rules(&[1]).is_none());
        assert!(parse_rules(&[37, 2, 8]).is_none());
    }
}
