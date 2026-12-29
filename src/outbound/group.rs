use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use serde::Deserialize;
use tokio::{sync::Mutex as AsyncMutex, time::Instant};

use crate::runtime::Snapshot;

use super::{
    ExpectedStatus, HealthHistory, Member, Policy, Probe,
    health::{CheckSchedule, check_timeout},
    load_balance::{HashKey, LoadBalance, Strategy},
    provider::Filters,
};

pub(super) const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum GroupType {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }

    pub fn can_pin(self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct GroupOptions {
    pub name: String,
    #[serde(rename = "type")]
    kind: Option<GroupType>,
    pub proxies: Vec<String>,
    pub default_selected: String,
    pub disable_udp: bool,
    pub include_all: bool,
    pub include_all_proxies: bool,
    pub include_all_providers: bool,
    #[serde(rename = "use")]
    pub use_providers: Vec<String>,
    pub filter: String,
    pub exclude_filter: String,
    pub exclude_type: String,
    pub empty_fallback: String,
    dialer_proxy: Option<serde_json::Value>,
    routing_mark: Option<serde_json::Value>,
    interface_name: Option<serde_json::Value>,
    pub hidden: bool,
    pub icon: String,
    pub url: String,
    pub interval: u32,
    pub timeout: u32,
    pub max_failed_times: u32,
    pub lazy: Option<bool>,
    pub expected_status: ExpectedStatus,
    pub tolerance: u16,
    strategy: Option<Strategy>,
    hash_key: HashKey,
}

impl GroupOptions {
    pub fn validate(&self) -> io::Result<()> {
        if self.kind.is_none() || self.name.is_empty() {
            return Err(invalid("proxy groups require a name and type"));
        }
        // mihomo logs these while parsing and keeps the group.
        for (set, option, verdict) in [
            (self.routing_mark.is_some(), "routing-mark", "was removed"),
            (
                self.interface_name.is_some(),
                "interface-name",
                "was removed",
            ),
            (
                self.dialer_proxy.is_some(),
                "dialer-proxy",
                "is not allowed",
            ),
        ] {
            if set {
                crate::logging::print(
                    crate::config::LogLevel::Error,
                    &format!(
                        "The group [{}] with {option} configuration {verdict}, please set it directly on the proxy instead",
                        self.name
                    ),
                );
            }
        }
        if self.kind() == GroupType::LoadBalance
            && self.strategy == Some(Strategy::RoundRobin)
            && self.hash_key != HashKey::Default
        {
            return Err(invalid("round-robin does not support hash-key"));
        }
        Ok(())
    }

    pub fn kind(&self) -> GroupType {
        self.kind.unwrap_or_default()
    }
}

struct FailedState {
    times: u32,
    first_at: Option<Instant>,
}

pub(crate) struct Group {
    pub options: GroupOptions,
    pub members: Vec<String>,
    pub health: HealthHistory,
    pub implicit: bool,
    pub filters: Filters,
    pub(super) load_balance: Option<LoadBalance>,
    schedule: CheckSchedule,
    last_check: AsyncMutex<Option<Instant>>,
    failed_state: Mutex<FailedState>,
    failed_testing: AtomicBool,
    fastest: Mutex<Option<(Instant, String)>>,
}

impl Group {
    pub fn new(
        options: GroupOptions,
        members: Vec<String>,
        filters: Filters,
        implicit: bool,
    ) -> Self {
        let load_balance = (options.kind() == GroupType::LoadBalance)
            .then(|| LoadBalance::new(options.strategy.unwrap_or_default(), options.hash_key));
        Self {
            options,
            members,
            implicit,
            health: HealthHistory::default(),
            filters,
            load_balance,
            schedule: CheckSchedule::default(),
            last_check: AsyncMutex::new(None),
            failed_state: Mutex::new(FailedState {
                times: 0,
                first_at: None,
            }),
            failed_testing: AtomicBool::new(false),
            fastest: Mutex::default(),
        }
    }

    pub fn global(proxies: Vec<String>) -> Self {
        Self::new(
            GroupOptions {
                name: "GLOBAL".into(),
                empty_fallback: "COMPATIBLE".into(),
                proxies: proxies.clone(),
                ..GroupOptions::default()
            },
            proxies,
            Filters::default(),
            true,
        )
    }

    pub fn test_url(&self) -> &str {
        match self.options.url.as_str() {
            DEFAULT_TEST_URL if self.options.kind() == GroupType::Select => "",
            url => url,
        }
    }

    pub fn provider_test_url(&self) -> &str {
        match self.options.url.as_str() {
            "" => DEFAULT_TEST_URL,
            url => url,
        }
    }

    fn interval(&self) -> Duration {
        if self.options.proxies.is_empty() || self.implicit {
            return Duration::ZERO;
        }
        let seconds = match (self.options.kind(), self.options.interval) {
            (GroupType::Select, seconds) => seconds,
            (_, 0) => 300,
            (_, seconds) => seconds,
        };
        Duration::from_secs(u64::from(seconds))
    }

    pub fn touch(&self) {
        if self.options.lazy.unwrap_or(true) && !self.interval().is_zero() {
            self.schedule.touch();
        }
    }

    pub async fn watch_health(&self, snapshot: &Snapshot) {
        self.schedule
            .watch(self.interval(), self.options.lazy.unwrap_or(true), || {
                self.check_health(snapshot)
            })
            .await;
    }

    pub async fn check_health(&self, snapshot: &Snapshot) {
        let mut last_check = self.last_check.lock().await;
        if last_check.is_some_and(|checked| checked.elapsed() < Duration::from_secs(1)) {
            return;
        }
        let url = self.provider_test_url().trim();
        if url.is_empty() {
            return;
        }
        super::health::logged_check(|id| async move {
            let probe = Probe {
                url,
                expected: &self.options.expected_status,
                timeout: check_timeout(self.options.timeout),
                check_id: Some(&id),
            };
            let members: Vec<_> = self
                .options
                .proxies
                .iter()
                .map(|name| Member::Named(name))
                .collect();
            super::health::check_scheduled(snapshot, &members, &[(probe, &[])]).await;
        })
        .await;
        *last_check = Some(Instant::now());
    }

    pub fn max_failed_times(&self) -> u32 {
        if self.options.max_failed_times == 0 {
            5
        } else {
            self.options.max_failed_times
        }
    }

    pub fn on_dial_success(&self) {
        if !self.failed_testing.load(Ordering::Acquire) {
            let mut state = self.failed_state.lock().unwrap();
            state.times = 0;
        }
    }

    pub fn on_dial_failed(&self, snapshot: &Snapshot, leaf: &Policy, error: &io::Error) {
        if self.options.kind() == GroupType::Select {
            return;
        }
        if !matches!(leaf, Policy::Proxy(_)) {
            return;
        }
        let immediate = error.kind() == io::ErrorKind::ConnectionRefused
            || error
                .to_string()
                .to_ascii_lowercase()
                .contains("connection refused");
        let trigger = if immediate {
            true
        } else {
            let name = &self.options.name;
            let mut state = self.failed_state.lock().unwrap();
            state.times = state.times.saturating_add(1);
            if state.times == 1 {
                crate::logging::log(crate::config::LogLevel::Debug, || {
                    format!("ProxyGroup: {name} first failed")
                });
                state.first_at = Some(Instant::now());
                false
            } else if state
                .first_at
                .is_some_and(|first| first.elapsed() > check_timeout(self.options.timeout))
            {
                state.times = 0;
                false
            } else {
                let times = state.times;
                crate::logging::log(crate::config::LogLevel::Debug, || {
                    format!("ProxyGroup: {name} failed count: {times}")
                });
                let trigger = times >= self.max_failed_times();
                if trigger {
                    crate::logging::print(
                        crate::config::LogLevel::Warning,
                        &format!("because {name} failed multiple times, activate health check"),
                    );
                }
                trigger
            }
        };
        if trigger {
            self.trigger_failed_health_check(snapshot);
        }
    }

    fn trigger_failed_health_check(&self, snapshot: &Snapshot) {
        if !snapshot.is_current() || self.failed_testing.swap(true, Ordering::AcqRel) {
            return;
        }
        let snapshot = snapshot.clone();
        let group_name = self.options.name.clone();
        tokio::spawn(async move {
            let Some(group) = snapshot.config.outbounds.group(&group_name) else {
                return;
            };
            if group.options.kind() == GroupType::UrlTest {
                group.reset_fastest();
            }
            if !group.options.proxies.is_empty() {
                group.check_health(&snapshot).await;
            }
            for provider_name in &group.options.use_providers {
                if !snapshot.is_current() {
                    break;
                }
                if let Some(provider) = snapshot.config.outbounds.provider(provider_name) {
                    provider.check_health(&snapshot).await;
                }
            }
            if group.options.kind() == GroupType::UrlTest {
                group.reset_fastest();
            }
            group.failed_state.lock().unwrap().times = 0;
            group.failed_testing.store(false, Ordering::Release);
        });
    }

    pub fn reset_fastest(&self) {
        if let Some((checked, _)) = self.fastest.lock().unwrap().as_mut() {
            *checked = Instant::now() - Duration::from_secs(10);
        }
    }

    pub(super) fn fastest<'a, 'b>(
        &self,
        members: &'a [Member<'b>],
        fixed: &str,
        status: impl Fn(&Member<'b>) -> (bool, u16),
    ) -> &'a Member<'b> {
        let mut fastest = self.fastest.lock().unwrap();
        let previous = fastest.as_ref().and_then(|(checked, name)| {
            let member = members.iter().find(|member| member.name() == name)?;
            Some((checked.elapsed(), member))
        });
        if let Some((age, member)) = previous
            && age < Duration::from_secs(10)
        {
            return member;
        }
        let selected = members
            .iter()
            .find(|member| member.name() == fixed && status(member).0)
            .unwrap_or_else(|| {
                let best = members
                    .iter()
                    .min_by_key(|member| status(member).1)
                    .unwrap();
                match previous {
                    // 固定版不对排在首位的当前节点应用容差，延迟略有起伏就会切走（#2945）。
                    Some((_, current)) => {
                        let (alive, delay) = status(current);
                        if alive && delay <= status(best).1.wrapping_add(self.options.tolerance) {
                            current
                        } else {
                            best
                        }
                    }
                    None => best,
                }
            });
        // 订阅短暂移除固定节点时，新请求只能拨当前成员。保留原来缓存的名称和
        // 到期时间，节点在窗口内回来时可以直接恢复，不给临时节点另开十秒。
        let missing_fixed = previous.is_none()
            && !fixed.is_empty()
            && fastest.as_ref().is_some_and(|(checked, name)| {
                name == fixed && checked.elapsed() < Duration::from_secs(10)
            });
        if !missing_fixed {
            *fastest = Some((Instant::now(), selected.name().to_owned()));
        }
        selected
    }
}

pub(super) fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_members_do_not_replace_a_cached_pin() {
        let group = Group::new(
            GroupOptions {
                name: "Choose".into(),
                kind: Some(GroupType::UrlTest),
                ..GroupOptions::default()
            },
            Vec::new(),
            Filters::default(),
            false,
        );
        let available = [Member::Named("A"), Member::Named("B")];
        let temporary = [Member::Named("A")];
        let status = |_: &Member<'_>| (true, 10);
        assert_eq!(group.fastest(&available, "B", status).name(), "B");
        let pinned = group.fastest.lock().unwrap().clone();
        assert_eq!(group.fastest(&temporary, "B", status).name(), "A");
        assert_eq!(*group.fastest.lock().unwrap(), pinned);
        assert_eq!(group.fastest(&available, "B", status).name(), "B");
        // 到期时仍缺少 B 才换掉缓存。若 B 还在，等延迟时会按容差继续沿用它。
        group.reset_fastest();
        assert_eq!(group.fastest(&temporary, "B", status).name(), "A");
        assert_eq!(group.fastest(&available, "B", status).name(), "A");
        group.reset_fastest();
        assert_eq!(group.fastest(&available, "B", status).name(), "B");
    }

    #[test]
    fn tolerance_applies_when_the_first_member_is_selected() {
        let group = Group::new(
            GroupOptions {
                name: "Auto".into(),
                kind: Some(GroupType::UrlTest),
                tolerance: 50,
                ..GroupOptions::default()
            },
            Vec::new(),
            Filters::default(),
            false,
        );
        let members = [Member::Named("A"), Member::Named("B")];
        let choose = |a: (bool, u16), b: (bool, u16)| {
            group.reset_fastest();
            group
                .fastest(
                    &members,
                    "",
                    |member| {
                        if member.name() == "A" { a } else { b }
                    },
                )
                .name()
                .to_owned()
        };
        assert_eq!(choose((true, 100), (true, 120)), "A");
        assert_eq!(choose((true, 150), (true, 100)), "A");
        assert_eq!(choose((true, 151), (true, 100)), "B");
        assert_eq!(choose((true, 60), (true, 100)), "B");
        assert_eq!(choose((true, 49), (true, 100)), "A");
        assert_eq!(choose((false, 0xffff), (true, 0xfffe)), "B");
    }

    #[test]
    fn group_options_accept_max_failed_times_and_removed_fields() {
        let json = serde_json::json!({
            "name": "FB",
            "type": "fallback",
            "proxies": ["DIRECT"],
            "max-failed-times": 2,
            "routing-mark": 100,
            "interface-name": "lo"
        });
        let options: GroupOptions = serde_json::from_value(json).unwrap();
        options.validate().unwrap();
        assert_eq!(options.max_failed_times, 2);

        let default_group = Group::new(
            GroupOptions {
                name: "Default".into(),
                kind: Some(GroupType::Fallback),
                ..GroupOptions::default()
            },
            vec!["DIRECT".into()],
            Filters::default(),
            false,
        );
        assert_eq!(default_group.max_failed_times(), 5);
    }
}
