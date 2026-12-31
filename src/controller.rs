use std::{io, sync::Arc, time::Duration};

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
    config::{Config, LogLevel},
    inbound::Protocol,
    outbound::{ExpectedStatus, GroupType, Member, Policy, Probe, ProbeError, SelectError},
    runtime::{Runtime, Snapshot},
    tunnel::statistics::{self, Manager},
};

mod body;
mod cors;
mod dns_query;
mod doh;
mod lists;
mod logs;
mod methods;
mod names;
#[cfg(windows)]
mod pipe;
mod proxy_view;
pub(crate) mod server;
pub(crate) mod storage;
pub(crate) mod tls;
pub(crate) mod ui;
#[cfg(unix)]
mod unix;
mod upgrade;

use names::{Name, ProviderMember};
use proxy_view::group_view;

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

// 完整订阅及面板附带的原文常超过默认的 2 MiB。只放宽配置接口，
// 解析后先释放 JSON 请求体，再等待监听器切换和配置重载。
async fn config_body<T>(
    request: Request,
    decode: impl FnOnce(&[u8]) -> serde_json::Result<T>,
) -> Option<T> {
    let bytes = axum::body::to_bytes(request.into_body(), 32 << 20)
        .await
        .ok()?;
    decode(&bytes).ok()
}

async fn patch_configs(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let Some(patch) = config_body(request, body::patch).await else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match runtime.patch_settings(patch).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(message) => error(StatusCode::INTERNAL_SERVER_ERROR, &message.to_string()),
    }
}

async fn reload(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let force = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "force")
        .is_some_and(|(_, value)| value == "true");
    let Some([payload, path]) =
        config_body(request, |raw| body::strings(raw, ["payload", "path"])).await
    else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match runtime.reload(&payload, &path, force).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(message) => error(StatusCode::BAD_REQUEST, &message),
    }
}

async fn rules(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    Json(runtime.snapshot().config.rules.view()).into_response()
}

async fn disable_rules(Extension(runtime): Extension<Arc<Runtime>>, body: Bytes) -> Response {
    match body::rules(&body) {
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

struct DelayQuery {
    keep_fixed: bool,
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
            keep_fixed: get("keep-fixed") == "true",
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
    Name(name): Name,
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
    Name(name): Name,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    let Some(group) = outbounds.group(&name) else {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    };
    let Some(mut query) = DelayQuery::parse(&request, false) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if group.options.kind().can_pin() && !query.keep_fixed {
        clear_group_selection(Arc::clone(&snapshot), name).await;
    }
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

async fn proxy(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Name(name): Name,
) -> Response {
    match proxies.get(&runtime.snapshot().config.outbounds, &name) {
        Some(value) => Json(value).into_response(),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn update_proxy(
    Extension(runtime): Extension<Arc<Runtime>>,
    Name(name): Name,
    body: Bytes,
) -> Response {
    if !runtime.snapshot().config.outbounds.contains(&name) {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    let member = match body::member(&body) {
        Ok(name) => name,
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

async fn delete_proxy(Extension(runtime): Extension<Arc<Runtime>>, Name(name): Name) -> Response {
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

async fn group(Extension(runtime): Extension<Arc<Runtime>>, Name(name): Name) -> Response {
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
    Name(name): Name,
) -> Response {
    match runtime.refresh_rule_provider(&name).await {
        Some(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Some(Err(cause)) => error(StatusCode::SERVICE_UNAVAILABLE, &cause.to_string()),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn update_proxy_provider(
    Extension(runtime): Extension<Arc<Runtime>>,
    Name(name): Name,
) -> Response {
    match runtime.refresh_proxy_provider(&name).await {
        Some(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Some(Err(cause)) => error(StatusCode::SERVICE_UNAVAILABLE, &cause.to_string()),
        None if name == "default"
            || runtime
                .snapshot()
                .config
                .outbounds
                .provider_group(&name)
                .is_some() =>
        {
            StatusCode::NO_CONTENT.into_response()
        }
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn proxy_provider_member(
    Extension(proxies): Extension<Arc<Proxies>>,
    Extension(runtime): Extension<Arc<Runtime>>,
    ProviderMember(name, member): ProviderMember,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    match outbounds.provider_member(&name, &member) {
        Some(Member::Provider { entry, provider }) => {
            return Json(proxies.policy(outbounds, &Policy::Proxy(entry), provider))
                .into_response();
        }
        Some(Member::Named(name)) => {
            if let Some(view) = proxies.get(outbounds, name) {
                return Json(view).into_response();
            }
        }
        None => {}
    }
    error(StatusCode::NOT_FOUND, "Resource not found")
}

async fn proxy_provider_health(
    Extension(runtime): Extension<Arc<Runtime>>,
    Name(name): Name,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    if let Some(provider) = outbounds.providers.get(&name) {
        provider.check_health(&snapshot).await;
    } else if let Some(group) = outbounds.provider_group(&name) {
        group.check_health(&snapshot).await;
    } else if name != "default" {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn proxy_provider_member_health(
    Extension(runtime): Extension<Arc<Runtime>>,
    ProviderMember(name, member): ProviderMember,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let outbounds = &snapshot.config.outbounds;
    match outbounds.provider_member(&name, &member) {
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
    use methods::Resource::{HealthCheck, Plain, Proxy, ProxySource, RuleSource, SourceMember};

    let mut router = Router::new()
        .route("/", Plain.methods("GET", get(hello)))
        .route("/version", Plain.methods("GET", get(version)))
        .route("/configs/geo", post(update_geodata))
        .route("/rules/disable", patch(disable_rules))
        .route(
            "/proxies/{name}/delay",
            Proxy.methods("GET", get(proxy_delay)),
        )
        .route("/proxies/{name}/delay/", Proxy.missing_child())
        .route(
            "/group/{name}/delay",
            Proxy.methods("GET", get(group_delay)),
        )
        .route("/group/{name}/delay/", Proxy.missing_child())
        .route(
            "/providers/proxies/{name}/healthcheck",
            HealthCheck.methods("GET", get(proxy_provider_health)),
        )
        .route(
            "/providers/proxies/{name}/{member}/healthcheck",
            SourceMember.methods("GET", get(proxy_provider_member_health)),
        )
        .route(
            "/providers/proxies/{name}/{member}/healthcheck/",
            SourceMember.missing_child(),
        )
        .route("/connections/{id}", axum::routing::delete(close_connection))
        .route("/cache/fakeip/flush", post(flush_fake_ip))
        .route("/cache/dns/flush", post(flush_dns_cache))
        .route("/dns/query", Plain.methods("GET", get(dns_query::query)))
        .route("/traffic", Plain.methods("GET", get(traffic)))
        .route("/memory", Plain.methods("GET", get(memory)))
        .route("/logs", Plain.methods("GET", get(logs::subscribe)))
        .route("/upgrade/ui", post(update_ui))
        .route("/upgrade/geo", post(update_geodata))
        .route(
            "/storage/{key}",
            Plain.methods(
                "GET, PUT, DELETE",
                get(storage::get).put(storage::put).delete(storage::delete),
            ),
        );

    // 固定版只在挂载子路由的根路径同时接受两种拼写，不能统一删除末尾的斜杠。
    for (path, methods) in [
        (
            "/configs",
            Plain.methods(
                "GET, PATCH, PUT",
                get(configs).patch(patch_configs).put(reload),
            ),
        ),
        ("/rules", Plain.methods("GET", get(rules))),
        ("/proxies", Plain.methods("GET", get(lists::proxies))),
        (
            "/proxies/{name}",
            Proxy.methods(
                "GET, PUT, DELETE",
                get(proxy).put(update_proxy).delete(delete_proxy),
            ),
        ),
        ("/group", Plain.methods("GET", get(lists::groups))),
        ("/group/{name}", Proxy.methods("GET", get(group))),
        (
            "/providers/rules",
            Plain.methods("GET", get(rule_providers)),
        ),
        (
            "/providers/rules/{name}",
            RuleSource.methods("PUT", axum::routing::put(update_rule_provider)),
        ),
        (
            "/providers/proxies",
            Plain.methods("GET", get(lists::proxy_providers)),
        ),
        (
            "/providers/proxies/{name}",
            ProxySource.methods(
                "GET, PUT",
                get(lists::proxy_provider).put(update_proxy_provider),
            ),
        ),
        (
            "/providers/proxies/{name}/{member}",
            SourceMember.methods("GET", get(proxy_provider_member)),
        ),
        (
            "/connections",
            Plain.methods("GET, DELETE", get(connections).delete(close_all)),
        ),
        ("/upgrade", post(upgrade_core)),
        ("/restart", post(restart)),
    ] {
        router = router
            .route(path, methods.clone())
            .route(&format!("{path}/"), methods);
    }
    router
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
