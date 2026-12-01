use std::io;

use serde::Deserialize;

use crate::tunnel::statistics::make_id;

use super::provider::Filters;

const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum GroupType {
    Select,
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
    pub hidden: bool,
    pub icon: String,
    pub url: String,
}

impl GroupOptions {
    pub fn validate(&self) -> io::Result<()> {
        if self.kind.is_none() || self.name.is_empty() {
            return Err(invalid("proxy groups require a name and type"));
        }
        Ok(())
    }
}

pub(crate) struct Group {
    pub options: GroupOptions,
    pub members: Vec<String>,
    pub id: String,
    pub implicit: bool,
    pub filters: Filters,
}

impl Group {
    pub fn new(
        options: GroupOptions,
        members: Vec<String>,
        filters: Filters,
        implicit: bool,
    ) -> Self {
        Self {
            options,
            members,
            implicit,
            id: make_id(),
            filters,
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
            DEFAULT_TEST_URL => "",
            url => url,
        }
    }

    pub fn provider_test_url(&self) -> &str {
        match self.options.url.as_str() {
            "" => DEFAULT_TEST_URL,
            url => url,
        }
    }
}

pub(super) fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}
