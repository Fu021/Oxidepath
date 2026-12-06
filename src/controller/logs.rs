use std::{convert::Infallible, sync::Arc};

use axum::{
    Extension,
    body::Body,
    extract::{FromRequestParts, Request, WebSocketUpgrade},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::{error, websocket_stream};
use crate::{
    config::LogLevel,
    tunnel::statistics::{LogEvent, Manager},
};

fn report(event: LogEvent, structured: bool) -> Value {
    if structured {
        let level = if event.level == LogLevel::Warning {
            json!("warn")
        } else {
            json!(event.level)
        };
        json!({
            "time": chrono::Local::now().format("%H:%M:%S").to_string(),
            "level": level,
            "message": event.message.as_ref(),
            "fields": [],
        })
    } else {
        json!({"type": event.level, "payload": event.message.as_ref()})
    }
}

pub(super) async fn subscribe(
    Extension(manager): Extension<Arc<Manager>>,
    request: Request,
) -> Response {
    let (mut parts, _) = request.into_parts();
    let mut level = None;
    let mut format = None;
    for (key, value) in
        url::form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
    {
        match key.as_ref() {
            "level" if level.is_none() => level = Some(value),
            "format" if format.is_none() => format = Some(value),
            _ => {}
        }
    }
    let level = match level.as_deref() {
        None | Some("" | "info") => LogLevel::Info,
        Some("silent") => LogLevel::Silent,
        Some("error") => LogLevel::Error,
        Some("warning") => LogLevel::Warning,
        Some("debug") => LogLevel::Debug,
        _ => return error(StatusCode::BAD_REQUEST, "Body invalid"),
    };
    let structured = format.as_deref() == Some("structured");
    let reports = stream::unfold(
        manager.subscribe_logs(),
        move |mut subscription| async move {
            loop {
                match subscription.recv().await {
                    Ok(event) if event.level <= level => {
                        return Some((report(event, structured), subscription));
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return None,
                }
            }
        },
    );
    if let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        return upgrade
            .max_message_size(64 * 1024)
            .max_frame_size(64 * 1024)
            .on_upgrade(move |socket| websocket_stream(socket, reports))
            .into_response();
    }
    (
        [(header::CONTENT_TYPE, "application/json")],
        Body::from_stream(reports.map(|event| Ok::<_, Infallible>(format!("{event}\n")))),
    )
        .into_response()
}
