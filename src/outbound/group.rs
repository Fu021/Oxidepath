use std::{io, sync::Mutex, time::Duration};

use serde::Deserialize;
use tokio::time::Instant;

use crate::{runtime::Snapshot, tunnel::statistics::make_id};

use super::{
    ExpectedStatus, HealthHistory, Member, Probe,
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
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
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
    pub hidden: bool,
    pub icon: String,
    pub url: String,
    pub interval: u32,
    pub timeout: u32,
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
        if self.dialer_proxy.is_some() {
            eprintln!(
                "The group [{}] with dialer-proxy configuration is not allowed, please set it directly on the proxy instead",
                self.name
            );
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

pub(crate) struct Group {
    pub options: GroupOptions,
    pub members: Vec<String>,
    pub id: String,
    pub health: HealthHistory,
    pub implicit: bool,
    pub filters: Filters,
    pub(super) load_balance: Option<LoadBalance>,
    schedule: CheckSchedule,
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
            id: make_id(),
            health: HealthHistory::default(),
            filters,
            load_balance,
            schedule: CheckSchedule::default(),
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
        let url = self.provider_test_url().trim();
        if url.is_empty() {
            return;
        }
        let probe = Probe {
            url,
            expected: &self.options.expected_status,
            timeout: check_timeout(self.options.timeout),
        };
        let members = self
            .options
            .proxies
            .iter()
            .map(|name| Member::Named(name))
            .collect();
        probe.members(snapshot, members, 10).await;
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
                    Some((_, current)) if current.name() != members[0].name() => {
                        let (alive, delay) = status(current);
                        if alive && delay <= status(best).1.wrapping_add(self.options.tolerance) {
                            current
                        } else {
                            best
                        }
                    }
                    _ => best,
                }
            });
        *fastest = Some((Instant::now(), selected.name().to_owned()));
        selected
    }
}

pub(super) fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}
