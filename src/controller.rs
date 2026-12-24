use std::{collections::HashMap, io, sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{
        Path, Request, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use futures_util::{Stream, StreamExt};
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::{
    config::{Config, LogLevel, SettingsPatch},
    inbound::Protocol,
    outbound::{
        ExpectedStatus, Group, GroupType, Member, Outbounds, Policy, Probe, ProbeError,
        ProxyProvider, SelectError,
    },
    runtime::{Runtime, Snapshot},
    tunnel::statistics::{self, Manager},
};

mod cors;
mod dns_query;
mod doh;
mod logs;
pub(crate) mod server;
pub(crate) mod storage;
pub(crate) mod tls;
pub(crate) mod ui;
#[cfg(unix)]
mod unix;
mod upgrade;

fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{}\n", json!({ "message": message })),
    )
        .into_response()
}

async fn authorize(State(config): State<Arc<Config>>, request: Request, next: Next) -> Response {
    if !config.secret.is_empty() {
        let websocket = request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|value| value == "websocket");
        let query_token = websocket
            .then(|| {
                url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                    .find(|(key, value)| key == "token" && !value.is_empty())
                    .map(|(_, value)| value.into_owned())
            })
            .flatten();
        let token = query_token.as_deref().or_else(|| {
            request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
        });
        if !token.is_some_and(|token| bool::from(token.as_bytes().ct_eq(config.secret.as_bytes())))
        {
            return error(StatusCode::UNAUTHORIZED, "Unauthorized");
        }
    }
    next.run(request).await
}

async fn hello() -> Json<Value> {
    Json(json!({"hello": "oxidepath"}))
}

async fn update_ui(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    match runtime.update_ui(false).await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(message) => {
            crate::logging::print(LogLevel::Warning, &message);
            error(StatusCode::INTERNAL_SERVER_ERROR, &message)
        }
    }
}

async fn upgrade_core(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    crate::logging::print(LogLevel::Info, "start update");
    // Like Go's `Query().Get`, the first value of each parameter wins.
    let query = request.uri().query().unwrap_or_default();
    let parameter = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    };
    let (channel, force) = (parameter("channel"), parameter("force") == "true");
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(cause) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("getting path: {cause}"),
            );
        }
    };
    let snapshot = runtime.snapshot();
    let result = upgrade::update(&snapshot, &executable, &channel, force)
        .await
        .and_then(|()| {
            runtime
                .request_restart(executable)
                .map_err(|cause| cause.to_string())
        });
    match result {
        Ok(()) => (
            [(header::CONTENT_TYPE, "application/json")],
            "{\"status\":\"ok\"}\n",
        )
            .into_response(),
        Err(message) => {
            crate::logging::print(LogLevel::Warning, &message);
            error(StatusCode::INTERNAL_SERVER_ERROR, &message)
        }
    }
}

async fn restart(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(cause) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("getting path: {cause}"),
            );
        }
    };
    match runtime.request_restart(executable) {
        Ok(()) => (
            [(header::CONTENT_TYPE, "application/json")],
            "{\"status\":\"ok\"}\n",
        )
            .into_response(),
        Err(cause) => error(StatusCode::INTERNAL_SERVER_ERROR, &cause.to_string()),
    }
}

async fn version() -> Json<Value> {
    Json(json!({"meta": true, "version": env!("CARGO_PKG_VERSION")}))
}

async fn configs(Extension(runtime): Extension<Arc<Runtime>>) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let config = &snapshot.config;
    let defaults = config.inbound.defaults.read().unwrap();
    let port = |protocol| {
        defaults
            .ports
            .iter()
            .find(|(current, _)| *current == protocol)
            .map_or(0, |(_, port)| *port)
    };
    let mut value = serde_json::to_value(config.settings()).unwrap();
    let fields = value.as_object_mut().unwrap();
    fields.insert("port".into(), json!(port(Protocol::HttpConnect)));
    fields.insert("socks-port".into(), json!(port(Protocol::Socks5)));
    fields.insert("mixed-port".into(), json!(port(Protocol::Mixed)));
    fields.insert("redir-port".into(), json!(port(Protocol::Redir)));
    fields.insert("tproxy-port".into(), json!(port(Protocol::Tproxy)));
    for (key, value) in config.legacy.read().unwrap().controller_fields() {
        fields.insert(key.into(), value);
    }
    fields.insert("inbound-tfo".into(), json!(config.inbound_tcp.fast_open));
    fields.insert("inbound-mptcp".into(), json!(config.inbound_tcp.multipath));
    #[cfg(target_os = "linux")]
    fields.insert(
        "tun".into(),
        config
            .tun
            .read()
            .unwrap()
            .controller(runtime.tun_device().as_deref()),
    );
    let lan = &defaults.lan;
    fields.insert("allow-lan".into(), json!(lan.enabled));
    fields.insert("bind-address".into(), json!(lan.bind_address));
    fields.insert("lan-allowed-ips".into(), json!(lan.allowed));
    fields.insert("lan-disallowed-ips".into(), json!(lan.denied));
    fields.insert("skip-auth-prefixes".into(), json!(lan.skip_auth));
    fields.insert("authentication".into(), json!(config.inbound.usernames()));
    fields.insert("etag-support".into(), json!(config.etag_support));
    fields.insert("global-ua".into(), json!(config.global_ua));
    let dialing = config.dialing();
    fields.insert("unified-delay".into(), json!(config.unified_delay));
    fields.insert("tcp-concurrent".into(), json!(dialing.tcp_concurrent));
    fields.insert("keep-alive-idle".into(), json!(dialing.keep_alive_idle));
    fields.insert(
        "keep-alive-interval".into(),
        json!(dialing.keep_alive_interval),
    );
    fields.insert(
        "disable-keep-alive".into(),
        json!(dialing.disable_keep_alive),
    );
    fields.insert("interface-name".into(), json!(dialing.interface));
    // Enabling iptables swaps an unset mark for 2158 while the rules are active.
    fields.insert(
        "routing-mark".into(),
        json!(crate::egress::current_default_mark() as i32),
    );
    fields.insert("geox-url".into(), json!(config.geodata.urls()));
    let (geo_auto_update, geo_update_interval) = runtime.geo_updates();
    fields.insert("geo-auto-update".into(), json!(geo_auto_update));
    fields.insert("geo-update-interval".into(), json!(geo_update_interval));
    fields.insert("geodata-mode".into(), json!(config.geodata.dat_mode()));
    fields.insert("geodata-loader".into(), json!(config.geodata_loader));
    fields.insert("geosite-matcher".into(), json!(config.geosite_matcher));
    Json(value)
}

async fn update_geodata(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    let snapshot = runtime.snapshot();
    match snapshot.config.geodata.refresh(&snapshot).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(message) => {
            crate::logging::print(
                LogLevel::Error,
                &format!("[GEO] update GEO databases failed: {message}"),
            );
            error(StatusCode::INTERNAL_SERVER_ERROR, &message.to_string())
        }
    }
}

async fn patch_configs(Extension(runtime): Extension<Arc<Runtime>>, body: Bytes) -> Response {
    match serde_json::from_slice::<SettingsPatch>(&body) {
        Ok(patch) => match runtime.patch_settings(patch).await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(message) => error(StatusCode::INTERNAL_SERVER_ERROR, &message.to_string()),
        },
        Err(_) => error(StatusCode::BAD_REQUEST, "Body invalid"),
    }
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Reload {
    path: String,
    payload: String,
}

async fn reload(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let force = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .any(|(key, value)| key == "force" && value == "true");
    let Ok(body) = axum::body::to_bytes(request.into_body(), 2 * 1024 * 1024).await else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    let Ok(reload) = serde_json::from_slice::<Reload>(&body) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match runtime.reload(&reload.payload, &reload.path, force).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(message) => error(StatusCode::BAD_REQUEST, &message),
    }
}

async fn rules(Extension(runtime): Extension<Arc<Runtime>>) -> Json<Value> {
    Json(json!({"rules": runtime.snapshot().config.rules.view()}))
}

async fn disable_rules(Extension(runtime): Extension<Arc<Runtime>>, body: Bytes) -> Response {
    match serde_json::from_slice::<HashMap<i64, bool>>(&body) {
        Ok(values) => {
            runtime.snapshot().config.rules.disable(values);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => error(StatusCode::BAD_REQUEST, "Body invalid"),
    }
}

struct Proxies {
    direct_id: String,
    reject_id: String,
    reject_drop_id: String,
    compatible_id: String,
    pass_id: String,
    pass_rule_id: String,
}

impl Proxies {
    fn policy(&self, outbounds: &Outbounds, policy: &Policy, provider: &str) -> Value {
        let id = match policy {
            Policy::Direct => &self.direct_id,
            Policy::Reject => &self.reject_id,
            Policy::RejectDrop => &self.reject_drop_id,
            Policy::Compatible => &self.compatible_id,
            Policy::Pass => &self.pass_id,
            Policy::PassRule => &self.pass_rule_id,
            Policy::Proxy(proxy) => proxy.id(),
        };
        let mut view = proxy_view(policy.name(), policy.kind(), id, policy.supports_udp());
        if let Policy::Proxy(proxy) = policy {
            use crate::outbound::Entry;
            view["dialer-proxy"] = json!(proxy.dialer_proxy());
            let mux = matches!(proxy.as_ref(), Entry::Mux(_))
                || matches!(proxy.as_ref(), Entry::GostRelay(relay) if relay.mux);
            view["smux"] = mux.into();
            if let Some(dialing) = proxy.dialing() {
                dialing.view(&mut view);
            }
            match proxy.udp_adapter() {
                Entry::Mux(_) => view["uot"] = true.into(),
                Entry::Vless(proxy) => {
                    view["uot"] = true.into();
                    view["xudp"] = proxy.xudp.into();
                }
                Entry::Vmess(proxy) => {
                    view["uot"] = true.into();
                    view["xudp"] = proxy.xudp().into();
                }
                Entry::AnyTls(_)
                | Entry::Mieru(_)
                | Entry::Snell(_)
                | Entry::Sudoku(_)
                | Entry::Trojan(_)
                | Entry::TrustTunnel(_) => view["uot"] = true.into(),
                Entry::Shadowsocks(proxy) if proxy.uot.is_some() => view["uot"] = true.into(),
                _ => {}
            }
        }
        view["provider-name"] = json!(provider);
        outbounds.policy_health(policy).view(&mut view);
        view
    }

    fn get(&self, outbounds: &Outbounds, name: &str) -> Option<Value> {
        if let Some(group) = outbounds.group(name) {
            return Some(group_view(outbounds, group));
        }
        let policy = outbounds.leaf(name)?;
        Some(self.policy(outbounds, &policy, ""))
    }

    fn subscription(&self, outbounds: &Outbounds, provider: &ProxyProvider) -> Value {
        let proxies = provider
            .entries()
            .into_iter()
            .map(|entry| self.policy(outbounds, &Policy::Proxy(entry), &provider.name))
            .collect::<Vec<_>>();
        let updated = provider.updated_at().map_or_else(
            || "0001-01-01T00:00:00Z".to_owned(),
            |time| {
                chrono::DateTime::<chrono::Utc>::from(time)
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
            },
        );
        let mut view = json!({
            "name": provider.name, "type": "Proxy", "vehicleType": provider.kind(),
            "proxies": proxies, "testUrl": provider.test_url(),
            "expectedStatus": provider.expected_status(), "updatedAt": updated,
        });
        if let Some(info) = provider.subscription_info() {
            view["subscriptionInfo"] = json!(info);
        }
        view
    }
    fn provider<'a>(
        &self,
        outbounds: &Outbounds,
        name: &str,
        members: impl Iterator<Item = &'a str>,
        test_url: &str,
        expected_status: &str,
    ) -> Value {
        let values = members
            .filter_map(|name| self.get(outbounds, name))
            .collect::<Vec<_>>();
        json!({
            "name": name, "type": "Proxy", "vehicleType": "Compatible",
            "proxies": values, "testUrl": test_url,
            "expectedStatus": expected_status, "updatedAt": "0001-01-01T00:00:00Z"
        })
    }
}

fn proxy_view(name: &str, kind: &str, id: &str, udp: bool) -> Value {
    json!({
        "alive": true, "dialer-proxy": "", "extra": {}, "history": [],
        "id": id, "interface": "", "mptcp": false, "name": name,
        "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false,
        "type": kind, "udp": udp, "uot": false, "xudp": false
    })
}

fn group_view(outbounds: &Outbounds, group: &Group) -> Value {
    let name = &group.options.name;
    let kind = group.options.kind();
    let (members, now, udp, fixed) = outbounds.group_status(group);
    let mut view = proxy_view(name, kind.label(), &group.id, udp);
    let fields = view.as_object_mut().unwrap();
    fields.insert(
        "all".into(),
        json!(
            members
                .iter()
                .map(|member| member.name())
                .collect::<Vec<_>>()
        ),
    );
    if kind != GroupType::LoadBalance {
        fields.insert("now".into(), json!(now));
    }
    fields.insert("hidden".into(), json!(group.options.hidden));
    fields.insert("icon".into(), json!(group.options.icon));
    fields.insert("testUrl".into(), json!(group.test_url()));
    fields.insert("emptyFallback".into(), json!(group.options.empty_fallback));
    if kind != GroupType::Select {
        fields.insert(
            "expectedStatus".into(),
            json!(group.options.expected_status.input()),
        );
        if kind.can_pin() {
            fields.insert("fixed".into(), json!(fixed));
        }
    }
    group.health.view(&mut view);
    view
}

struct DelayQuery {
    url: String,
    expected: ExpectedStatus,
    timeout: Duration,
}

impl DelayQuery {
    fn parse(request: &Request, narrow_timeout: bool) -> Option<Self> {
        let pairs =
            url::form_urlencoded::parse(request.uri().query()?.as_bytes()).collect::<Vec<_>>();
        let get = |field| {
            pairs
                .iter()
                .find(|(key, _)| key == field)
                .map_or("", |(_, value)| value.as_ref())
        };
        let milliseconds = if narrow_timeout {
            i32::from(get("timeout").parse::<i16>().ok()?)
        } else {
            get("timeout").parse::<i32>().ok()?
        };
        Some(Self {
            url: get("url").to_owned(),
            expected: ExpectedStatus::parse(get("expected")).ok()?,
            timeout: Duration::from_millis(milliseconds.max(0) as u64),
        })
    }

    fn probe(&self) -> Probe<'_> {
        Probe {
            url: &self.url,
            expected: &self.expected,
            timeout: self.timeout,
            check_id: None,
        }
    }
}

async fn member_delay(snapshot: &Snapshot, member: Member<'_>, request: Request) -> Response {
    let Some(query) = DelayQuery::parse(&request, true) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    drop(request);
    match query.probe().member(snapshot, member).await {
        Ok(delay) => Json(json!({ "delay": delay })).into_response(),
        Err(ProbeError::Timeout) => error(StatusCode::GATEWAY_TIMEOUT, "Timeout"),
        Err(ProbeError::Failed) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

async fn proxy_delay(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    if !snapshot.config.outbounds.contains(&name) {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    member_delay(&snapshot, Member::Named(&name), request).await
}

async fn group_delay(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let Some(group) = outbounds.group(&name) else {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    };
    if group.options.kind().can_pin() {
        clear_group_selection(Arc::clone(&snapshot), name).await;
    }
    let Some(mut query) = DelayQuery::parse(&request, false) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if group.options.kind() == GroupType::UrlTest {
        query.url = group.test_url().to_owned();
    }
    let members = outbounds.group_members(group);
    let limit = members.len();
    let delays = query.probe().members(&snapshot, members, limit).await;
    if delays.is_empty() {
        error(
            StatusCode::GATEWAY_TIMEOUT,
            "get delay: all proxies timeout",
        )
    } else {
        Json(delays).into_response()
    }
}

async fn proxies(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let values = outbounds
        .default_members()
        .chain(["REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"])
        .filter_map(|name| {
            proxies
                .get(outbounds, name)
                .map(|value| (name.to_owned(), value))
        })
        .collect::<serde_json::Map<_, _>>();
    Json(json!({"proxies": values}))
}

async fn proxy(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    match proxies.get(&runtime.snapshot().config.outbounds, &name) {
        Some(value) => Json(value).into_response(),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn update_proxy(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    #[derive(serde::Deserialize)]
    struct Update {
        name: Option<String>,
    }

    if !runtime.snapshot().config.outbounds.contains(&name) {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    let member = match serde_json::from_slice::<Option<Update>>(&body) {
        Ok(update) => update.and_then(|update| update.name).unwrap_or_default(),
        Err(_) => return error(StatusCode::BAD_REQUEST, "Body invalid"),
    };
    let runtime_probe = Arc::clone(&runtime);
    let group_name = name.clone();
    let member_name = member.clone();
    match tokio::task::spawn_blocking(move || runtime.select_proxy(&name, &member)).await {
        Ok(Ok(())) => {
            let snapshot = runtime_probe.snapshot();
            let outbounds = &snapshot.config.outbounds;
            if let Some(group) = outbounds.group(&group_name)
                && group.options.kind() == GroupType::Fallback
                && let Some(target) = outbounds
                    .group_members(group)
                    .into_iter()
                    .find(|candidate| candidate.name() == member_name)
                && !outbounds.member_status(group, &target).0
            {
                let url = group.provider_test_url().trim();
                if !url.is_empty() {
                    let probe = Probe {
                        url,
                        expected: &group.options.expected_status,
                        timeout: Duration::from_secs(5),
                        check_id: None,
                    };
                    let _ = probe.member(&snapshot, target).await;
                }
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(SelectError::UnknownProxy)) => error(StatusCode::NOT_FOUND, "Resource not found"),
        Ok(Err(SelectError::NotSelector)) => error(StatusCode::BAD_REQUEST, "Must be a Selector"),
        Ok(Err(SelectError::UnknownMember)) => error(
            StatusCode::BAD_REQUEST,
            "Selector update error: proxy not exist",
        ),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "Proxy selection failed"),
    }
}

async fn delete_proxy(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    if outbounds
        .group(&name)
        .is_some_and(|group| group.options.kind().can_pin())
    {
        clear_group_selection(snapshot, name).await;
        StatusCode::NO_CONTENT.into_response()
    } else if outbounds.contains(&name) {
        error(StatusCode::BAD_REQUEST, "Body invalid")
    } else {
        error(StatusCode::NOT_FOUND, "Resource not found")
    }
}

async fn clear_group_selection(snapshot: Arc<Snapshot>, name: String) {
    let _ = tokio::task::spawn_blocking(move || {
        let config = &snapshot.config;
        if let Some(group) = config.outbounds.group(&name) {
            config
                .outbounds
                .clear_selection(group, config.log_level() >= LogLevel::Warning);
        }
    })
    .await;
}

async fn groups(Extension(runtime): Extension<Arc<Runtime>>) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let groups = outbounds
        .groups()
        .iter()
        .map(|group| group_view(outbounds, group))
        .collect::<Vec<_>>();
    Json(json!({"proxies": groups}))
}

async fn group(Extension(runtime): Extension<Arc<Runtime>>, Path(name): Path<String>) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    match outbounds.group(&name) {
        Some(group) => Json(group_view(outbounds, group)).into_response(),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn rule_providers(Extension(runtime): Extension<Arc<Runtime>>) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let providers: serde_json::Map<_, _> = snapshot
        .config
        .rule_providers
        .iter()
        .map(|(name, provider)| (name.clone(), provider.view(name)))
        .collect();
    Json(json!({"providers": providers}))
}

async fn update_rule_provider(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    match runtime.refresh_rule_provider(&name).await {
        Some(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Some(Err(cause)) => error(StatusCode::SERVICE_UNAVAILABLE, &cause.to_string()),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn proxy_providers(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let mut providers = outbounds
        .groups()
        .iter()
        .filter(|group| !group.implicit && !group.options.proxies.is_empty())
        .map(|group| {
            let name = &group.options.name;
            (
                name.clone(),
                proxies.provider(
                    outbounds,
                    name,
                    group.options.proxies.iter().map(String::as_str),
                    group.provider_test_url(),
                    &group.options.expected_status.label(),
                ),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    providers.insert(
        "default".into(),
        proxies.provider(outbounds, "default", outbounds.default_members(), "", "*"),
    );
    providers.extend(
        outbounds
            .providers
            .iter()
            .map(|(name, provider)| (name.clone(), proxies.subscription(outbounds, provider))),
    );
    Json(json!({"providers": providers}))
}

async fn proxy_provider(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    if let Some(provider) = outbounds.providers.get(&name) {
        return Json(proxies.subscription(outbounds, provider)).into_response();
    }
    if name == "default" {
        return Json(proxies.provider(outbounds, &name, outbounds.default_members(), "", "*"))
            .into_response();
    }
    if let Some(group) = outbounds.group(&name)
        && !group.implicit
        && !group.options.proxies.is_empty()
    {
        return Json(proxies.provider(
            outbounds,
            &name,
            group.options.proxies.iter().map(String::as_str),
            group.provider_test_url(),
            &group.options.expected_status.label(),
        ))
        .into_response();
    }
    error(StatusCode::NOT_FOUND, "Resource not found")
}

async fn update_proxy_provider(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    match runtime.refresh_proxy_provider(&name).await {
        Some(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Some(Err(cause)) => error(StatusCode::SERVICE_UNAVAILABLE, &cause.to_string()),
        None if name == "default"
            || runtime
                .snapshot()
                .config
                .outbounds
                .group(&name)
                .is_some_and(|group| !group.implicit && !group.options.proxies.is_empty()) =>
        {
            StatusCode::NO_CONTENT.into_response()
        }
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn proxy_provider_member(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Path((name, member)): Path<(String, String)>,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    if let Some(provider) = outbounds.providers.get(&name) {
        return match provider
            .entries()
            .into_iter()
            .find(|entry| entry.name() == member)
        {
            Some(entry) => {
                Json(proxies.policy(outbounds, &Policy::Proxy(entry), &name)).into_response()
            }
            None => error(StatusCode::NOT_FOUND, "Resource not found"),
        };
    }
    let included = if name == "default" {
        outbounds.default_members().any(|name| name == member)
    } else {
        outbounds.group(&name).is_some_and(|group| {
            !group.implicit && group.options.proxies.iter().any(|name| name == &member)
        })
    };
    if included && let Some(view) = proxies.get(outbounds, &member) {
        return Json(view).into_response();
    }
    error(StatusCode::NOT_FOUND, "Resource not found")
}

async fn proxy_provider_health(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path(name): Path<String>,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    if let Some(provider) = outbounds.providers.get(&name) {
        provider.check_health(&snapshot).await;
    } else if let Some(group) = outbounds
        .group(&name)
        .filter(|group| !group.implicit && !group.options.proxies.is_empty())
    {
        group.check_health(&snapshot).await;
    } else if name != "default" {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn proxy_provider_member_health(
    Extension(runtime): Extension<Arc<Runtime>>,
    Path((name, member)): Path<(String, String)>,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let members = match outbounds.providers.get(&name) {
        Some(provider) => provider.members(),
        None => outbounds
            .compatible_provider(&name)
            .map_or_else(Vec::new, |(_, members)| members),
    };
    match members
        .into_iter()
        .find(|candidate| candidate.name() == member)
    {
        Some(member) => member_delay(&snapshot, member, request).await,
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

fn interval_reports<Report>(
    report: impl FnMut() -> Report,
    delay: Duration,
    immediate: bool,
) -> impl Stream<Item = Report> {
    let start = tokio::time::Instant::now() + if immediate { Duration::ZERO } else { delay };
    let mut interval = tokio::time::interval_at(start, delay);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    futures_util::stream::unfold(
        (interval, report),
        |(mut interval, mut report)| async move {
            interval.tick().await;
            Some((report(), (interval, report)))
        },
    )
}

async fn websocket_stream<Report: Serialize>(
    mut socket: WebSocket,
    reports: impl Stream<Item = Report>,
) {
    tokio::pin!(reports);
    loop {
        tokio::select! {
            report = reports.next() => {
                let Some(report) = report else { break; };
                let Ok(mut message) = serde_json::to_string(&report) else {
                    break;
                };
                message.push('\n');
                if !matches!(tokio::time::timeout(Duration::from_secs(5), socket.send(Message::Text(message.into()))).await, Ok(Ok(()))) {
                    break;
                }
            }
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Ping(payload))) => {
                        let sent = socket.send(Message::Pong(payload)).await;
                        if sent.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) => {
                        let _ = futures_util::SinkExt::flush(&mut socket).await;
                        break;
                    }
                    None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

async fn connections(Extension(manager): Extension<Arc<Manager>>, request: Request) -> Response {
    let (mut parts, _) = request.into_parts();
    let Ok(upgrade) =
        <WebSocketUpgrade as axum::extract::FromRequestParts<()>>::from_request_parts(
            &mut parts,
            &(),
        )
        .await
    else {
        return Json(manager.snapshot()).into_response();
    };
    let interval = url::form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "interval")
        .map(|(_, value)| value.parse::<u64>());
    let interval = match interval {
        Some(Ok(value)) if value > 0 => value,
        None => 1000,
        _ => return error(StatusCode::BAD_REQUEST, "Body invalid"),
    };
    upgrade
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| {
            let reports = interval_reports(
                move || manager.snapshot(),
                Duration::from_millis(interval),
                true,
            );
            websocket_stream(socket, reports)
        })
        .into_response()
}

async fn close_connection(
    Extension(manager): Extension<Arc<Manager>>,
    Path(id): Path<String>,
) -> StatusCode {
    manager.close(Some(&id));
    StatusCode::NO_CONTENT
}

async fn close_all(Extension(manager): Extension<Arc<Manager>>) -> StatusCode {
    manager.close(None);
    StatusCode::NO_CONTENT
}

async fn flush_fake_ip(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    match tokio::task::spawn_blocking(move || runtime.flush_fake_ip()).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(failure)) => error(StatusCode::BAD_REQUEST, &failure.to_string()),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "Fake-IP flush failed"),
    }
}

async fn flush_dns_cache(Extension(runtime): Extension<Arc<Runtime>>) -> StatusCode {
    runtime.clear_dns_cache();
    StatusCode::NO_CONTENT
}

async fn controller_stream(
    request: Request,
    report: impl FnMut() -> Value + Send + 'static,
) -> Response {
    let (mut parts, _) = request.into_parts();
    if let Ok(upgrade) =
        <WebSocketUpgrade as axum::extract::FromRequestParts<()>>::from_request_parts(
            &mut parts,
            &(),
        )
        .await
    {
        return upgrade
            .max_message_size(64 * 1024)
            .max_frame_size(64 * 1024)
            .on_upgrade(move |socket| {
                websocket_stream(
                    socket,
                    interval_reports(report, Duration::from_secs(1), false),
                )
            })
            .into_response();
    }
    let stream = futures_util::stream::unfold(report, |mut report| async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let line = format!("{}\n", report());
        Some((Ok::<_, io::Error>(line), report))
    });
    (
        [(header::CONTENT_TYPE, "application/json")],
        Body::from_stream(stream),
    )
        .into_response()
}

async fn traffic(Extension(manager): Extension<Arc<Manager>>, request: Request) -> Response {
    controller_stream(request, move || manager.traffic()).await
}

async fn memory(Extension(manager): Extension<Arc<Manager>>, request: Request) -> Response {
    let mut first = true;
    controller_stream(request, move || {
        let bytes = manager.sample_memory();
        let inuse = if std::mem::replace(&mut first, false) {
            0
        } else {
            bytes
        };
        json!({"inuse": inuse, "oslimit": 0})
    })
    .await
}

pub(crate) fn router(runtime: Arc<Runtime>, manager: Arc<Manager>) -> Router<Arc<Config>> {
    let proxy_state = Arc::new(Proxies {
        direct_id: statistics::make_id(),
        reject_id: statistics::make_id(),
        reject_drop_id: statistics::make_id(),
        compatible_id: statistics::make_id(),
        pass_id: statistics::make_id(),
        pass_rule_id: statistics::make_id(),
    });
    Router::new()
        .route("/", get(hello))
        .route("/version", get(version))
        .route("/configs", get(configs).patch(patch_configs).put(reload))
        .route("/configs/geo", axum::routing::post(update_geodata))
        .route("/rules", get(rules))
        .route("/rules/disable", patch(disable_rules))
        .route("/proxies", get(proxies))
        .route(
            "/proxies/{name}",
            get(proxy).put(update_proxy).delete(delete_proxy),
        )
        .route("/proxies/{name}/delay", get(proxy_delay))
        .route("/group", get(groups))
        .route("/group/{name}", get(group))
        .route("/group/{name}/delay", get(group_delay))
        .route("/providers/rules", get(rule_providers))
        .route(
            "/providers/rules/{name}",
            axum::routing::put(update_rule_provider),
        )
        .route("/providers/proxies", get(proxy_providers))
        .route(
            "/providers/proxies/{name}",
            get(proxy_provider).put(update_proxy_provider),
        )
        .route(
            "/providers/proxies/{name}/{member}",
            get(proxy_provider_member),
        )
        .route(
            "/providers/proxies/{name}/healthcheck",
            get(proxy_provider_health),
        )
        .route(
            "/providers/proxies/{name}/{member}/healthcheck",
            get(proxy_provider_member_health),
        )
        .route("/connections", get(connections).delete(close_all))
        .route("/connections/{id}", axum::routing::delete(close_connection))
        .route("/cache/fakeip/flush", post(flush_fake_ip))
        .route("/cache/dns/flush", post(flush_dns_cache))
        .route("/dns/query", get(dns_query::query))
        .route("/traffic", get(traffic))
        .route("/memory", get(memory))
        .route("/logs", get(logs::subscribe))
        .route("/upgrade", post(upgrade_core))
        .route("/upgrade/", post(upgrade_core))
        .route("/upgrade/ui", post(update_ui))
        .route("/upgrade/geo", post(update_geodata))
        .route("/restart", post(restart))
        .route("/restart/", post(restart))
        .route(
            "/storage/{key}",
            get(storage::get)
                .head(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .put(storage::put)
                .delete(storage::delete),
        )
        .fallback(fallback)
        .layer(Extension(proxy_state))
        .layer(Extension(manager))
        .layer(Extension(runtime))
}

async fn fallback(
    State(config): State<Arc<Config>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    request: Request,
) -> Response {
    let path = request.uri().path();
    if let Some(root) = &config.controller_ui
        && (path == "/ui" || path.starts_with("/ui/"))
    {
        ui::serve(root, request).await
    } else {
        doh::respond(&config, &runtime, request).await
    }
}

pub(crate) fn endpoint(
    mut router: Router<Arc<Config>>,
    config: Arc<Config>,
    authenticate: bool,
) -> Router {
    if authenticate {
        router = router.route_layer(middleware::from_fn_with_state(
            Arc::clone(&config),
            authorize,
        ));
    }
    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&config),
            cors::apply,
        ))
        .with_state(config)
}
