use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hickory_proto::rr::{Name, RecordType};
use serde_json::json;

use super::error;
use crate::runtime::Runtime;

pub(super) async fn query(
    Extension(runtime): Extension<Arc<Runtime>>,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let Some(resolver) = &snapshot.resolver else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "DNS section is disabled");
    };
    let params = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes());
    let kind = params
        .clone()
        .find(|(key, _)| key == "type")
        .map(|(_, value)| value);
    let kind = match kind.as_deref().unwrap_or_default() {
        "" => RecordType::A,
        "*" | "ANAME" => return error(StatusCode::BAD_REQUEST, "invalid query type"),
        value => match value.parse() {
            Ok(kind) => kind,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid query type"),
        },
    };
    let name = params
        .filter(|(key, _)| key == "name")
        .map(|(_, value)| value)
        .next()
        .unwrap_or_default();
    let name = if name.is_empty() {
        Name::root()
    } else {
        match Name::from_ascii(name.as_ref()) {
            Ok(name) => name,
            Err(_) => return error(StatusCode::INTERNAL_SERVER_ERROR, "invalid DNS name"),
        }
    };
    let response = match resolver.query(name, kind).await {
        Ok(response) => response,
        Err(failure) => {
            return error(StatusCode::INTERNAL_SERVER_ERROR, &failure.to_string());
        }
    };
    let metadata = response.metadata;
    let questions = response.queries.iter().map(|query| {
        json!({
            "Name": query.name.to_ascii(),
            "Qtype": u16::from(query.query_type),
            "Qclass": u16::from(query.query_class),
        })
    });
    let mut body = json!({
        "Status": u16::from(metadata.response_code),
        "Question": questions.collect::<Vec<_>>(),
        "TC": metadata.truncation,
        "RD": metadata.recursion_desired,
        "RA": metadata.recursion_available,
        "AD": metadata.authentic_data,
        "CD": metadata.checking_disabled,
    });
    for (section, records) in [
        ("Answer", response.answers),
        ("Authority", response.authorities),
        ("Additional", response.additionals),
    ] {
        if !records.is_empty() {
            body[section] = json!(
                records
                    .iter()
                    .map(|record| json!({
                        "name": record.name.to_ascii(),
                        "type": u16::from(record.record_type()),
                        "TTL": record.ttl,
                        "data": record.data.to_string(),
                    }))
                    .collect::<Vec<_>>()
            );
        }
    }
    Json(body).into_response()
}
