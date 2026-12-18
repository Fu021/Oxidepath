//! The subset of `tailcfg` exchanged with the coordination server.
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

use super::keys::{DiscoPublic, MachinePublic, NodePublic};

/// Capability version of the pinned tailscale client (`tailcfg.CurrentCapabilityVersion`).
pub(super) const CAPABILITY_VERSION: u16 = 142;
pub(super) const LB_HEADER: &str = "Ts-Lb";

fn null_default<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(input)?.unwrap_or_default())
}

#[derive(Deserialize)]
pub(super) struct OverTlsPublicKeyResponse {
    #[serde(rename = "publicKey", default)]
    pub public_key: MachinePublic,
}

#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Hostinfo {
    #[serde(rename = "IPNVersion")]
    pub ipn_version: String,
    pub backend_log_id: String,
    #[serde(rename = "OS")]
    pub os: String,
    #[serde(rename = "OSVersion", skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    pub package: String,
    pub hostname: String,
    pub no_logs_no_support: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub machine: String,
    pub userspace: bool,
    pub userspace_router: bool,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none")]
    pub net_info: Option<NetInfo>,
}

#[derive(Serialize, Default, Clone, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub(super) struct NetInfo {
    #[serde(rename = "PreferredDERP")]
    pub preferred_derp: i32,
    #[serde(rename = "WorkingUDP")]
    pub working_udp: Option<bool>,
    #[serde(rename = "DERPLatency", skip_serializing_if = "BTreeMap::is_empty")]
    pub derp_latency: BTreeMap<String, f64>,
}

#[derive(Serialize)]
pub(super) struct Auth {
    #[serde(rename = "AuthKey")]
    pub auth_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct RegisterRequest {
    pub version: u16,
    pub node_key: NodePublic,
    pub old_node_key: NodePublic,
    #[serde(rename = "NLKey")]
    pub nl_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    pub expiry: String,
    pub followup: String,
    pub hostinfo: Hostinfo,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    pub node_key_signature: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct RegisterResponse {
    pub user: User,
    pub login: Login,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    #[serde(deserialize_with = "null_default")]
    pub error: String,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct User {
    #[serde(rename = "ID")]
    pub id: i64,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct Login {
    pub login_name: String,
    pub display_name: String,
    #[serde(rename = "ProfilePicURL")]
    pub profile_pic_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct MapRequest {
    pub version: u16,
    pub compress: &'static str,
    pub keep_alive: bool,
    pub node_key: NodePublic,
    pub disco_key: DiscoPublic,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stream: bool,
    pub hostinfo: Hostinfo,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoint_types: Vec<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub omit_peers: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct MapResponse {
    pub keep_alive: bool,
    pub node: Option<Node>,
    #[serde(rename = "DERPMap")]
    pub derp_map: Option<DerpMap>,
    #[serde(deserialize_with = "null_default")]
    pub peers: Option<Vec<Node>>,
    #[serde(deserialize_with = "null_default")]
    pub peers_changed: Vec<Node>,
    #[serde(deserialize_with = "null_default")]
    pub peers_removed: Vec<i64>,
    #[serde(deserialize_with = "null_default")]
    pub peers_changed_patch: Vec<PeerChange>,
    #[serde(deserialize_with = "null_default")]
    pub online_change: BTreeMap<String, bool>,
    #[serde(rename = "DNSConfig")]
    pub dns_config: Option<DnsConfig>,
    #[serde(deserialize_with = "null_default")]
    pub domain: String,
    #[serde(deserialize_with = "null_default")]
    pub user_profiles: Vec<UserProfile>,
    pub ping_request: Option<PingRequest>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct UserProfile {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(deserialize_with = "null_default")]
    pub login_name: String,
    #[serde(deserialize_with = "null_default")]
    pub display_name: String,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct PingRequest {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "URLIsNoise")]
    pub url_is_noise: bool,
    pub types: String,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct Node {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "StableID")]
    pub stable_id: String,
    pub name: String,
    pub user: i64,
    pub key: NodePublic,
    pub disco_key: DiscoPublic,
    #[serde(deserialize_with = "null_default")]
    pub addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs", deserialize_with = "null_default")]
    pub allowed_ips: Vec<IpNet>,
    #[serde(deserialize_with = "null_default")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(rename = "DERP", deserialize_with = "null_default")]
    pub legacy_derp: String,
    #[serde(rename = "HomeDERP")]
    pub home_derp: i32,
    #[serde(deserialize_with = "null_default")]
    pub primary_routes: Vec<IpNet>,
    pub online: Option<bool>,
    pub machine_authorized: bool,
    pub expired: bool,
    #[serde(deserialize_with = "null_default")]
    pub hostinfo: NodeHostinfo,
    #[serde(rename = "CapMap", deserialize_with = "null_default")]
    pub cap_map: BTreeMap<String, serde_json::Value>,
    #[serde(deserialize_with = "null_default")]
    pub capabilities: Vec<String>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct NodeHostinfo {
    #[serde(deserialize_with = "null_default")]
    pub hostname: String,
    #[serde(rename = "Location")]
    pub location: Option<serde_json::Value>,
}

impl Node {
    /// The DERP region peers reach this node through.
    pub(super) fn derp_region(&self) -> i32 {
        if self.home_derp != 0 {
            return self.home_derp;
        }
        self.legacy_derp
            .strip_prefix("127.3.3.40:")
            .and_then(|port| port.parse().ok())
            .unwrap_or(0)
    }

    pub(super) fn has_cap(&self, cap: &str) -> bool {
        self.cap_map.contains_key(cap) || self.capabilities.iter().any(|c| c == cap)
    }
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct PeerChange {
    #[serde(rename = "NodeID")]
    pub node_id: i64,
    #[serde(rename = "DERPRegion")]
    pub derp_region: i32,
    #[serde(deserialize_with = "null_default")]
    pub endpoints: Option<Vec<SocketAddr>>,
    pub key: Option<NodePublic>,
    pub disco_key: Option<DiscoPublic>,
    pub online: Option<bool>,
    #[serde(rename = "CapMap")]
    pub cap_map: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct DerpMap {
    #[serde(deserialize_with = "null_default")]
    pub regions: BTreeMap<i32, DerpRegion>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: i32,
    pub region_code: String,
    pub avoid: bool,
    pub no_measure_no_home: bool,
    #[serde(deserialize_with = "null_default")]
    pub nodes: Vec<DerpNode>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct DerpNode {
    pub name: String,
    pub host_name: String,
    pub cert_name: String,
    #[serde(rename = "IPv4")]
    pub ipv4: String,
    #[serde(rename = "IPv6")]
    pub ipv6: String,
    #[serde(rename = "STUNPort")]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly")]
    pub stun_only: bool,
    #[serde(rename = "DERPPort")]
    pub derp_port: i32,
    pub insecure_for_tests: bool,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct DnsConfig {
    #[serde(deserialize_with = "null_default")]
    pub resolvers: Vec<Resolver>,
    #[serde(deserialize_with = "null_default")]
    pub routes: BTreeMap<String, Option<Vec<Resolver>>>,
    #[serde(deserialize_with = "null_default")]
    pub fallback_resolvers: Vec<Resolver>,
    #[serde(deserialize_with = "null_default")]
    pub domains: Vec<String>,
    pub proxied: bool,
    #[serde(deserialize_with = "null_default")]
    pub nameservers: Vec<IpAddr>,
    #[serde(deserialize_with = "null_default")]
    pub extra_records: Vec<DnsRecord>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct Resolver {
    pub addr: String,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct DnsRecord {
    pub name: String,
    #[serde(deserialize_with = "null_default")]
    pub r#type: String,
    pub value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_response_tolerates_nulls_and_patches() {
        let text = r#"{"Node":{"ID":2,"StableID":"2","Name":"edge.ts.example.","User":1,
            "Key":"nodekey:0000000000000000000000000000000000000000000000000000000000000001",
            "Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"AllowedIPs":null,"DERP":"127.3.3.40:999",
            "Hostinfo":{"Hostname":"edge"}},"Peers":null,"PeersChangedPatch":[{"NodeID":1,"DERPRegion":999,
            "Endpoints":["10.77.0.1:41641"]}],"DNSConfig":{"Resolvers":null,"Domains":["ts.example"],"Proxied":true},
            "DERPMap":{"Regions":{"999":{"RegionID":999,"RegionCode":"headscale","Nodes":[{"Name":"999",
            "RegionID":999,"HostName":"127.0.0.1","STUNPort":3478,"DERPPort":443}]}}}}"#;
        let response: MapResponse = serde_json::from_str(text).unwrap();
        let node = response.node.unwrap();
        assert_eq!(node.derp_region(), 999);
        assert_eq!(node.addresses.len(), 2);
        assert_eq!(
            response.peers_changed_patch[0]
                .endpoints
                .as_ref()
                .unwrap()
                .len(),
            1
        );
        assert!(response.dns_config.unwrap().proxied);
        assert_eq!(
            response.derp_map.unwrap().regions[&999].nodes[0].stun_port,
            3478
        );
    }
}
