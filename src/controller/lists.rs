//! 批量接口沿用单个节点和组的视图，逐项写入响应。面板刷新时只保留排序用的名称
//! 和正在写的那一项，订阅与选择组复用节点时无需保留多份完整的 JSON 树。

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use super::{Name, Proxies, error, group_view};
use crate::{
    outbound::{Group, Outbounds, Policy, ProxyProvider},
    runtime::Runtime,
};

#[derive(Serialize)]
struct Listing<T> {
    proxies: T,
}

#[derive(Clone, Copy)]
struct Catalog<'a> {
    views: &'a Proxies,
    outbounds: &'a Outbounds,
}

impl Serialize for Catalog<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut names = self
            .outbounds
            .default_members()
            .chain(["REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"])
            .collect::<Vec<_>>();
        // 保持 serde_json::Map 的键序和同名覆盖规则。
        names.sort_unstable();
        names.dedup();
        serializer.collect_map(names.into_iter().filter_map(|name| {
            self.views
                .get(self.outbounds, name)
                .map(|view| (name, view))
        }))
    }
}

pub(super) async fn proxies(
    Extension(views): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
) -> Response {
    let snapshot = runtime.snapshot();
    let proxies = Catalog {
        views: &views,
        outbounds: &snapshot.config.outbounds,
    };
    Json(Listing { proxies }).into_response()
}

struct Groups<'a>(&'a Outbounds);

impl Serialize for Groups<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0
                .groups()
                .iter()
                .map(|group| group_view(self.0, group)),
        )
    }
}

pub(super) async fn groups(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    let snapshot = runtime.snapshot();
    Json(Listing {
        proxies: Groups(&snapshot.config.outbounds),
    })
    .into_response()
}

enum Source<'a> {
    Default,
    Group(&'a Group),
    Subscription(&'a ProxyProvider),
}

struct Members<'a> {
    catalog: Catalog<'a>,
    source: Source<'a>,
}

impl Serialize for Members<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Catalog { views, outbounds } = self.catalog;
        let get = |name: &str| views.get(outbounds, name);
        match self.source {
            Source::Default => serializer.collect_seq(outbounds.default_members().filter_map(get)),
            Source::Group(group) => {
                serializer.collect_seq(group.options.proxies.iter().filter_map(|name| get(name)))
            }
            Source::Subscription(provider) => serializer.collect_seq(
                provider
                    .entries()
                    .into_iter()
                    .map(|entry| views.policy(outbounds, &Policy::Proxy(entry), &provider.name)),
            ),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Provider<'a> {
    expected_status: String,
    name: &'a str,
    proxies: Members<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription_info: Option<Value>,
    test_url: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    updated_at: String,
    vehicle_type: &'static str,
}

impl<'a> Catalog<'a> {
    fn provider(self, name: &str) -> Option<Provider<'a>> {
        let (source, name, test_url, expected_status) =
            if let Some(provider) = self.outbounds.provider(name) {
                (
                    Source::Subscription(provider),
                    provider.name.as_str(),
                    provider.test_url(),
                    provider.expected_status(),
                )
            } else if name == "default" {
                (Source::Default, "default", "", "*".to_owned())
            } else {
                let group = self.outbounds.provider_group(name)?;
                (
                    Source::Group(group),
                    group.options.name.as_str(),
                    group.provider_test_url(),
                    group.options.expected_status.label(),
                )
            };

        let subscription = match source {
            Source::Subscription(provider) => Some(provider),
            _ => None,
        };
        let updated_at = subscription
            .and_then(ProxyProvider::updated_at)
            .map_or_else(
                || "0001-01-01T00:00:00Z".to_owned(),
                crate::go_time::rfc3339_nano,
            );
        Some(Provider {
            expected_status,
            name,
            proxies: Members {
                catalog: self,
                source,
            },
            subscription_info: subscription
                .and_then(ProxyProvider::subscription_info)
                .map(|info| json!(info)),
            test_url,
            kind: "Proxy",
            updated_at,
            vehicle_type: subscription.map_or("Compatible", ProxyProvider::kind),
        })
    }
}

#[derive(Serialize)]
struct Providers<'a> {
    providers: BTreeMap<&'a str, Provider<'a>>,
}

pub(super) async fn proxy_providers(
    Extension(views): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let catalog = Catalog {
        views: &views,
        outbounds,
    };
    let providers = outbounds
        .groups()
        .iter()
        .map(|group| group.options.name.as_str())
        .chain(["default"])
        .chain(outbounds.providers.keys().map(String::as_str))
        .filter_map(|name| catalog.provider(name).map(|view| (name, view)))
        .collect();
    Json(Providers { providers }).into_response()
}

pub(super) async fn proxy_provider(
    Extension(views): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Name(name): Name,
) -> Response {
    let snapshot = runtime.snapshot();
    let catalog = Catalog {
        views: &views,
        outbounds: &snapshot.config.outbounds,
    };
    match catalog.provider(&name) {
        Some(provider) => Json(provider).into_response(),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}
