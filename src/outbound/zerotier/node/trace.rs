//! 远程跟踪：把路径、凭据和丢包事件发给指定节点。目标可在配置中指定，也可由控制器下发。

use std::{net::SocketAddr, time::Instant};

use super::{Address, Decision, Engine, Frame, Kind, Packet, Route, Verb};

const NORMAL: u64 = 0;
const VERBOSE: u64 = 10;
pub(super) const RULES: u64 = 15;
const DEBUG: u64 = 20;
const MAX_TRACE: usize = 10_000;
const MAX_QUEUED: usize = 64;

/// 以换行分隔的 `键=值`，数值写成 16 位十六进制。
struct Event(Vec<u8>);

impl Event {
    fn new(code: &str) -> Self {
        Self(Vec::with_capacity(512)).text("event", code)
    }

    fn text(self, key: &str, value: &str) -> Self {
        self.bytes(key, value.as_bytes())
    }

    fn bytes(mut self, key: &str, value: &[u8]) -> Self {
        if !self.0.is_empty() {
            self.0.push(b'\n');
        }
        self.0.extend_from_slice(key.as_bytes());
        self.0.push(b'=');
        for byte in value {
            match *byte {
                0 => self.0.extend_from_slice(b"\\0"),
                b'\r' => self.0.extend_from_slice(b"\\r"),
                b'\n' => self.0.extend_from_slice(b"\\n"),
                b'\\' => self.0.extend_from_slice(b"\\\\"),
                b'=' => self.0.extend_from_slice(b"\\e"),
                byte => self.0.push(byte),
            }
        }
        self
    }

    fn number(self, key: &str, value: u64) -> Self {
        self.text(key, &format!("{value:016x}"))
    }

    fn peer(self, address: Address, endpoint: SocketAddr) -> Self {
        self.number("remoteZtAddr", address.0)
            .text("remotePhyAddr", &endpoint.to_string())
    }

    fn socket(self, route: Route) -> Self {
        self.number("localSocket", route.local as u64)
    }

    fn network(self, network: Option<u64>) -> Self {
        match network {
            Some(network) => self.number("networkId", network),
            None => self,
        }
    }
}

impl Engine {
    pub(super) fn trace_enabled(&self, network: bool, minimum: u64) -> bool {
        !self.trace_targets(network, minimum).is_empty()
    }

    fn trace_targets(&self, network: bool, minimum: u64) -> Vec<Address> {
        let mut targets = Vec::new();
        let config = self.network.config.as_ref().filter(|_| network);
        for (target, level) in self
            .settings
            .trace
            .into_iter()
            .chain(config.map(|config| config.remote_trace))
        {
            if level >= minimum && !target.reserved() && !targets.contains(&target) {
                targets.push(target);
            }
        }
        targets
    }

    fn trace(&mut self, network: bool, minimum: u64, event: Event) {
        let mut data = event.0;
        if data.len() > MAX_TRACE {
            return;
        }
        data.push(0);
        for target in self.trace_targets(network, minimum) {
            if target == self.me() {
                continue;
            }
            let mut packet = Packet::new(target, self.me(), Verb::RemoteTrace);
            packet.push(&data);
            if self.peers.contains_key(&target) {
                self.send(target, packet, true);
            } else {
                let now = Instant::now();
                self.whois(target, now);
                let queue = self.queued_outgoing.entry(target).or_default();
                if queue.len() < MAX_QUEUED {
                    queue.push((now, packet, true));
                }
            }
        }
    }

    pub(super) fn trace_surface_reset(
        &mut self,
        reporter: Address,
        remote: SocketAddr,
        local: SocketAddr,
        scope: u8,
    ) {
        if self.trace_enabled(true, NORMAL) {
            let event = Event::new("1000")
                .peer(reporter, remote)
                .text("localPhyAddr", &local.to_string())
                .number("phyAddrIpScope", scope.into());
            self.trace(true, NORMAL, event);
        }
    }

    pub(super) fn trace_confirming_path(
        &mut self,
        address: Address,
        route: Route,
        packet: u64,
        verb: Verb,
        network: bool,
    ) {
        if self.trace_enabled(network, NORMAL) {
            let event = Event::new("1001")
                .number("packetId", packet)
                .number("packetVerb", verb as u64)
                .peer(address, route.endpoint)
                .socket(route)
                .network(network.then_some(self.network.id));
            self.trace(network, NORMAL, event);
        }
    }

    pub(super) fn trace_learned_path(
        &mut self,
        address: Address,
        route: Route,
        packet: u64,
        network: bool,
    ) {
        if self.trace_enabled(network, NORMAL) {
            let event = Event::new("1002")
                .number("packetId", packet)
                .peer(address, route.endpoint)
                .socket(route)
                .network(network.then_some(self.network.id));
            self.trace(network, NORMAL, event);
        }
    }

    pub(super) fn trace_redirected(&mut self, address: Address, route: Route) {
        if self.trace_enabled(false, NORMAL) {
            let event = Event::new("1003")
                .peer(address, route.endpoint)
                .socket(route);
            self.trace(false, NORMAL, event);
        }
    }

    pub(super) fn trace_authentication(&mut self, route: Route, packet: &Packet, reason: &str) {
        if self.trace_enabled(false, DEBUG) {
            let event = Event::new("1004")
                .number("packetId", packet.id())
                .number("packetHops", packet.hops().into())
                .peer(packet.source(), route.endpoint)
                .socket(route)
                .text("reason", reason);
            self.trace(false, DEBUG, event);
        }
    }

    pub(super) fn trace_dropped_hello(&mut self, route: Route, packet: &Packet, reason: &str) {
        if self.trace_enabled(false, DEBUG) {
            let event = Event::new("1005")
                .number("packetId", packet.id())
                .peer(packet.source(), route.endpoint)
                .socket(route)
                .text("reason", reason);
            self.trace(false, DEBUG, event);
        }
    }

    /// 无法解析的 HELLO。
    pub(super) fn trace_invalid(&mut self, route: Route, packet: &Packet, reason: &str) {
        if self.trace_enabled(false, DEBUG) {
            let event = Event::new("1005")
                .number("packetId", packet.id())
                .number("packetVerb", u64::from(packet.raw_verb()))
                .peer(packet.source(), route.endpoint)
                .socket(route)
                .number("packetHops", packet.hops().into())
                .text("reason", reason);
            self.trace(false, DEBUG, event);
        }
    }

    pub(super) fn trace_credential(
        &mut self,
        kind: Kind,
        id: u32,
        timestamp: u64,
        target: Address,
        value: Option<u32>,
    ) {
        if self.trace_enabled(true, NORMAL) {
            let event = Event::new("2003")
                .number("networkId", self.network.id)
                .number("credType", kind as u64)
                .number("credId", id.into());
            let event = if kind == Kind::Revocation {
                event.number("credRevocationTarget", target.0)
            } else {
                event
                    .number("credTs", timestamp)
                    .number("credIssuedTo", target.0)
            };
            let event = event.text("reason", "invalid ZeroTier packet");
            let event = match value {
                Some(value) => event.number("credInfo", value.into()),
                None => event,
            };
            self.trace(true, NORMAL, event);
        }
    }

    pub(super) fn trace_filter(
        &mut self,
        frame: &Frame,
        (source, destination): (Address, Address),
        inbound: bool,
        replicated: bool,
        decision: &Decision,
    ) {
        let flag = |value| if value { "1" } else { "0" };
        let result = match (
            decision.accepted() && decision.redirect.is_none(),
            decision.privileged,
        ) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 2,
        };
        let mut event = Event::new("2006")
            .number("networkId", self.network.id)
            .number("sourceZtAddr", source.0)
            .number("destZtAddr", destination.0)
            .number("sourceMac", frame.source)
            .number("destMac", frame.destination)
            .number("etherType", frame.ether_type.into())
            .number("vlanId", 0)
            .text("filterNoTee", flag(replicated))
            .text("filterInbound", flag(inbound))
            .number("filterResult", result)
            .bytes("filterBaseRuleLog", &decision.log)
            .number("frameLength", frame.payload.len() as u64);
        if let Some((id, log)) = &decision.capability {
            event = event
                .bytes("filterCapRuleLog", log)
                .number("filterMatchingCapId", (*id).into());
        }
        let data = &frame.payload[..frame.payload.len().min(256)];
        if !data.is_empty() {
            event = event.bytes("frameData", data);
        }
        self.trace(true, RULES, event);
    }

    pub(super) fn trace_outgoing_drop(&mut self, frame: &Frame, reason: &str) {
        if self.trace_enabled(true, VERBOSE) {
            let event = Event::new("2000")
                .number("networkId", self.network.id)
                .number("sourceMac", frame.source)
                .number("destMac", frame.destination)
                .number("etherType", frame.ether_type.into())
                .number("vlanId", 0)
                .number("frameLength", frame.payload.len() as u64)
                .text("reason", reason);
            self.trace(true, VERBOSE, event);
        }
    }

    pub(super) fn trace_access_denied(&mut self, route: Route, packet: &Packet) {
        if self.trace_enabled(true, VERBOSE) {
            let event = Event::new("2001")
                .number("packetId", packet.id())
                .number("packetVerb", u64::from(packet.raw_verb()))
                .peer(packet.source(), route.endpoint)
                .socket(route)
                .number("networkId", self.network.id);
            self.trace(true, VERBOSE, event);
        }
    }

    pub(super) fn trace_incoming_drop(
        &mut self,
        route: Route,
        packet: &Packet,
        (source, destination): (u64, u64),
        reason: &str,
    ) {
        if self.trace_enabled(true, VERBOSE) {
            let event = Event::new("2002")
                .number("packetId", packet.id())
                .number("packetVerb", u64::from(packet.raw_verb()))
                .peer(packet.source(), route.endpoint)
                .socket(route)
                .number("networkId", self.network.id)
                .number("sourceMac", source)
                .number("destMac", destination)
                .text("reason", reason);
            self.trace(true, VERBOSE, event);
        }
    }

    pub(super) fn trace_config_request(&mut self, controller: Address) {
        if self.trace_enabled(false, DEBUG) {
            let event = Event::new("2005")
                .number("networkId", self.network.id)
                .number("networkControllerId", controller.0);
            self.trace(false, DEBUG, event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_use_the_dictionary_encoding() {
        let event = Event::new("1005")
            .number("packetId", 0xab)
            .text("reason", "a=b\\c\nd");
        assert_eq!(
            String::from_utf8(event.0).unwrap(),
            "event=1005\npacketId=00000000000000ab\nreason=a\\eb\\\\c\\nd"
        );
    }
}
