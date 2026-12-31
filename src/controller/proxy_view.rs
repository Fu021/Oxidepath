//! 单项、列表、订阅共用同一套节点和代理组字段。只在输出当前行时构造视图，
//! 固定字段由 serde 直接写出，代理组的成员名称从状态快照中逐个读取。

use serde::{Serialize, Serializer};
use serde_json::Value;

use super::Proxies;
use crate::outbound::{Entry, Group, GroupType, HealthHistory, Member, Outbounds, Policy};

struct Names<'a>(Vec<Member<'a>>);

impl Serialize for Names<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Member::name))
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct View<'a> {
    alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    all: Option<Names<'a>>,
    #[serde(rename = "dialer-proxy")]
    dialer_proxy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    empty_fallback: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_status: Option<&'a str>,
    extra: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hidden: Option<bool>,
    history: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    interface: String,
    mptcp: bool,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
    #[serde(rename = "provider-name")]
    provider_name: String,
    #[serde(rename = "routing-mark")]
    routing_mark: i64,
    smux: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    test_url: Option<&'a str>,
    tfo: bool,
    #[serde(rename = "type")]
    kind: &'static str,
    udp: bool,
    uot: bool,
    xudp: bool,
}

impl View<'_> {
    fn new(name: &str, kind: &'static str, udp: bool, health: &HealthHistory) -> Self {
        let (alive, history, extra) = health.view();
        Self {
            name: name.to_owned(),
            kind,
            udp,
            alive,
            history,
            extra,
            ..Self::default()
        }
    }
}

impl Proxies {
    pub(super) fn policy(
        &self,
        outbounds: &Outbounds,
        policy: &Policy,
        provider: &str,
    ) -> View<'static> {
        let id: &str = match policy {
            Policy::Direct => &self.direct_id,
            Policy::Reject => &self.reject_id,
            Policy::RejectDrop => &self.reject_drop_id,
            Policy::Compatible => &self.compatible_id,
            Policy::Pass => &self.pass_id,
            Policy::PassRule => &self.pass_rule_id,
            Policy::Proxy(proxy) => proxy.id(),
        };
        let mut view = View::new(
            policy.name(),
            policy.kind(),
            policy.supports_udp(),
            outbounds.policy_health(policy),
        );
        view.id = Some(id.to_owned());
        view.provider_name = provider.to_owned();
        if let Policy::Proxy(proxy) = policy {
            view.dialer_proxy = proxy.dialer_proxy().to_owned();
            view.smux = matches!(proxy.as_ref(), Entry::Mux(_))
                || matches!(proxy.as_ref(), Entry::GostRelay(relay) if relay.mux);
            if let Some(dialing) = proxy.dialing() {
                let (interface, routing_mark, tfo, mptcp) = dialing.view();
                view.interface = interface.to_owned();
                view.routing_mark = routing_mark;
                view.tfo = tfo;
                view.mptcp = mptcp;
            }
            match proxy.udp_adapter() {
                Entry::Vless(proxy) => {
                    view.uot = true;
                    view.xudp = proxy.xudp;
                }
                Entry::Vmess(proxy) => {
                    view.uot = true;
                    view.xudp = proxy.xudp();
                }
                Entry::Mux(_)
                | Entry::AnyTls(_)
                | Entry::Mieru(_)
                | Entry::Snell(_)
                | Entry::Sudoku(_)
                | Entry::Trojan(_)
                | Entry::TrustTunnel(_) => view.uot = true,
                Entry::Naive(proxy) => view.uot = proxy.uot.is_some(),
                Entry::Shadowsocks(proxy) => view.uot = proxy.uot.is_some(),
                _ => {}
            }
        }
        view
    }

    pub(super) fn get<'a>(&self, outbounds: &'a Outbounds, name: &str) -> Option<View<'a>> {
        if let Some(group) = outbounds.group(name) {
            return Some(group_view(outbounds, group));
        }
        let policy = outbounds.leaf(name)?;
        Some(self.policy(outbounds, &policy, ""))
    }
}

pub(super) fn group_view<'a>(outbounds: &Outbounds, group: &'a Group) -> View<'a> {
    let kind = group.options.kind();
    let (members, now, udp, fixed) = outbounds.group_status(group);
    View {
        all: Some(Names(members)),
        now: (kind != GroupType::LoadBalance).then_some(now),
        hidden: Some(group.options.hidden),
        icon: Some(&group.options.icon),
        test_url: Some(group.test_url()),
        empty_fallback: Some(&group.options.empty_fallback),
        expected_status: (kind != GroupType::Select).then(|| group.options.expected_status.input()),
        fixed: kind.can_pin().then_some(fixed),
        ..View::new(&group.options.name, kind.label(), udp, &group.health)
    }
}
