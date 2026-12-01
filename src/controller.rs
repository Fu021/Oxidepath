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
    routing::{get, patch},
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::{
    config::{Config, Protocol, SettingsPatch},
    runtime::Runtime,
    statistics::{self, Manager},
};

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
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

async fn version() -> Json<Value> {
    Json(json!({"meta": true, "version": env!("CARGO_PKG_VERSION")}))
}

async fn configs(Extension(runtime): Extension<Arc<Runtime>>) -> Json<Value> {
    let snapshot = runtime.snapshot();
    let config = &snapshot.config;
    let port = |protocol| {
        config
            .listeners
            .iter()
            .find(|(_, current)| *current == protocol)
            .map_or(0, |(address, _)| address.port())
    };
    let mut value = serde_json::to_value(config.settings()).unwrap();
    let fields = value.as_object_mut().unwrap();
    fields.insert("port".into(), json!(port(Protocol::HttpConnect)));
    fields.insert("socks-port".into(), json!(port(Protocol::Socks5)));
    fields.insert("mixed-port".into(), json!(port(Protocol::Mixed)));
    fields.insert("allow-lan".into(), json!(false));
    fields.insert("bind-address".into(), json!("*"));
    Json(value)
}

async fn patch_configs(Extension(runtime): Extension<Arc<Runtime>>, body: Bytes) -> Response {
    match serde_json::from_slice::<SettingsPatch>(&body) {
        Ok(patch) => {
            runtime.snapshot().config.patch(patch);
            StatusCode::NO_CONTENT.into_response()
        }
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
    Json(json!({"rules": runtime.snapshot().config.rules_view()}))
}

async fn disable_rules(Extension(runtime): Extension<Arc<Runtime>>, body: Bytes) -> Response {
    match serde_json::from_slice::<HashMap<i64, bool>>(&body) {
        Ok(values) => {
            runtime.snapshot().config.disable_rules(values);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => error(StatusCode::BAD_REQUEST, "Body invalid"),
    }
}

struct Proxies {
    direct_id: String,
    reject_id: String,
}

impl Proxies {
    fn get(&self, name: &str) -> Option<Value> {
        let (kind, id) = match name {
            "DIRECT" => ("Direct", &self.direct_id),
            "REJECT" => ("Reject", &self.reject_id),
            _ => return None,
        };
        Some(json!({
            "alive": true, "dialer-proxy": "", "extra": {}, "history": [],
            "id": id, "interface": "", "mptcp": false, "name": name,
            "provider-name": "", "routing-mark": 0, "smux": false, "tfo": false,
            "type": kind, "udp": true, "uot": false, "xudp": false
        }))
    }
}

async fn proxies(Extension(proxies): Extension<Arc<Proxies>>) -> Json<Value> {
    Json(json!({"proxies": {
        "DIRECT": proxies.get("DIRECT").unwrap(),
        "REJECT": proxies.get("REJECT").unwrap()
    }}))
}

async fn proxy(Extension(proxies): Extension<Arc<Proxies>>, Path(name): Path<String>) -> Response {
    match proxies.get(&name) {
        Some(value) => Json(value).into_response(),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn update_proxy(
    Extension(proxies): Extension<Arc<Proxies>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if proxies.get(&name).is_none() {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    if serde_json::from_slice::<HashMap<String, String>>(&body).is_err() {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    }
    error(StatusCode::BAD_REQUEST, "Must be a Selector")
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

async fn proxy_providers(Extension(proxies): Extension<Arc<Proxies>>) -> Json<Value> {
    Json(json!({"providers": {"default": {
        "name": "default", "type": "Proxy", "vehicleType": "Compatible",
        "proxies": [proxies.get("DIRECT").unwrap(), proxies.get("REJECT").unwrap()],
        "testUrl": "", "expectedStatus": "*", "updatedAt": "0001-01-01T00:00:00Z"
    }}}))
}

async fn websocket_stream(
    mut socket: WebSocket,
    manager: Arc<Manager>,
    delay: Duration,
    send_initial: bool,
    report: fn(&Manager) -> Value,
) {
    let mut interval = tokio::time::interval(delay);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    if !send_initial {
        interval.tick().await;
    }
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let message = format!("{}\n", report(&manager));
                if !matches!(tokio::time::timeout(Duration::from_secs(5), socket.send(Message::Text(message.into()))).await, Ok(Ok(()))) {
                    break;
                }
            }
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() { break; }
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
            websocket_stream(
                socket,
                manager,
                Duration::from_millis(interval),
                true,
                Manager::snapshot,
            )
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

async fn traffic(Extension(manager): Extension<Arc<Manager>>, request: Request) -> Response {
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
                    manager,
                    Duration::from_secs(1),
                    false,
                    Manager::traffic,
                )
            })
            .into_response();
    }
    let stream = futures_util::stream::unfold(manager, |manager| async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let line = format!("{}\n", manager.traffic());
        Some((Ok::<_, io::Error>(line), manager))
    });
    (
        [(header::CONTENT_TYPE, "application/json")],
        Body::from_stream(stream),
    )
        .into_response()
}

pub async fn serve(
    listener: TcpListener,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let config = Arc::clone(&runtime.snapshot().config);
    let proxy_state = Arc::new(Proxies {
        direct_id: statistics::make_id(),
        reject_id: statistics::make_id(),
    });
    let router = Router::new()
        .route("/", get(hello))
        .route("/version", get(version))
        .route("/configs", get(configs).patch(patch_configs).put(reload))
        .route("/rules", get(rules))
        .route("/rules/disable", patch(disable_rules))
        .route("/proxies", get(proxies))
        .route("/proxies/{name}", get(proxy).put(update_proxy))
        .route("/providers/rules", get(rule_providers))
        .route(
            "/providers/rules/{name}",
            axum::routing::put(update_rule_provider),
        )
        .route("/providers/proxies", get(proxy_providers))
        .route("/connections", get(connections).delete(close_all))
        .route("/connections/{id}", axum::routing::delete(close_connection))
        .route("/traffic", get(traffic))
        .layer(Extension(proxy_state))
        .layer(Extension(manager))
        .layer(Extension(runtime))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&config),
            authorize,
        ))
        .with_state(config);
    axum::serve(listener, router).await
}
