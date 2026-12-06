use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::config::{Config, CorsSettings};

const REQUEST_PRIVATE_NETWORK: &str = "access-control-request-private-network";
const ALLOW_PRIVATE_NETWORK: &str = "access-control-allow-private-network";

pub(super) async fn apply(
    State(config): State<Arc<Config>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let origin = headers.get(header::ORIGIN);
    if request.method() == Method::OPTIONS
        && let Some(origin) = origin
        && let Some(method) = headers
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .filter(|method| !method.is_empty())
    {
        return preflight(&config.controller_cors, origin, method, headers);
    }

    let origin = allowed_method(request.method().as_str())
        .and_then(|_| allowed_origin(&config.controller_cors, origin?));
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    response
}

fn preflight(
    config: &CorsSettings,
    origin: &HeaderValue,
    method: &HeaderValue,
    request: &HeaderMap,
) -> Response {
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    for value in [
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ] {
        headers.append(header::VARY, HeaderValue::from_static(value));
    }

    let Some(origin) = allowed_origin(config, origin) else {
        return response;
    };
    let Some(method) = method.to_str().ok().and_then(allowed_method) else {
        return response;
    };
    let Some(requested_headers) = allowed_headers(request) else {
        return response;
    };

    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(method),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("300"),
    );
    if let Some(requested_headers) = requested_headers {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested_headers);
    }
    if config.allow_private_network
        && request
            .get(REQUEST_PRIVATE_NETWORK)
            .is_some_and(|value| value == "true")
    {
        headers.insert(ALLOW_PRIVATE_NETWORK, HeaderValue::from_static("true"));
    }
    response
}

fn allowed_origin(config: &CorsSettings, origin: &HeaderValue) -> Option<HeaderValue> {
    if config.allow_origins.is_empty() || config.allow_origins.iter().any(|allowed| allowed == "*")
    {
        return Some(HeaderValue::from_static("*"));
    }
    let normalized = origin.to_str().ok()?.to_lowercase();
    config
        .allow_origins
        .iter()
        .any(|allowed| {
            let allowed = allowed.to_lowercase();
            match allowed.split_once('*') {
                Some((start, end)) => {
                    normalized.len() >= start.len() + end.len()
                        && normalized.starts_with(start)
                        && normalized.ends_with(end)
                }
                None => normalized == allowed,
            }
        })
        .then(|| origin.clone())
}

fn allowed_method(method: &str) -> Option<&'static str> {
    ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .find(|allowed| method.eq_ignore_ascii_case(allowed))
}

fn allowed_headers(headers: &HeaderMap) -> Option<Option<HeaderValue>> {
    let Some(requested) = headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) else {
        return Some(None);
    };
    let mut allowed = Vec::new();
    for name in requested
        .to_str()
        .ok()?
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        allowed.push(
            ["Content-Type", "Authorization", "Origin"]
                .into_iter()
                .find(|allowed| name.eq_ignore_ascii_case(allowed))?,
        );
    }
    if allowed.is_empty() {
        return Some(None);
    }
    HeaderValue::from_str(&allowed.join(", ")).ok().map(Some)
}
