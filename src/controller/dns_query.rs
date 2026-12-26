use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hickory_proto::rr::RecordType;
use serde_json::{Value, json};

use super::error;
use crate::{dns::qtype, go_url, runtime::Runtime};

mod address;
mod dnssec;
mod edns;
mod name;
mod record;

pub(super) async fn query(
    Extension(runtime): Extension<Arc<Runtime>>,
    request: Request,
) -> Response {
    let snapshot = runtime.snapshot();
    let Some(resolver) = &snapshot.resolver else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "DNS section is disabled");
    };
    let params = go_url::parse_query(request.uri().query().unwrap_or_default());
    let get = |key| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map_or("", |(_, v)| v.as_str())
    };
    let kind = match get("type") {
        "" => RecordType::A,
        value => match qtype::parse(value) {
            Some(kind) => kind,
            None => return error(StatusCode::BAD_REQUEST, "invalid query type"),
        },
    };
    let query_name = match name::parse(get("name")) {
        Ok(name) => name,
        Err(reason) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("all DNS requests failed, first error: dns: {reason}"),
            );
        }
    };
    let response = match resolver.query(query_name, kind).await {
        Ok(response) => response,
        Err(failure) => {
            return error(StatusCode::INTERNAL_SERVER_ERROR, &failure.to_string());
        }
    };
    let metadata = response.metadata;
    let questions = response.queries.iter().map(|query| {
        json!({
            "Name": name::display(&query.name),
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
            body[section] = Value::Array(
                records
                    .iter()
                    .map(|record| {
                        json!({
                            "name": name::display(&record.name),
                            "type": u16::from(record.record_type()),
                            "TTL": record.ttl,
                            "data": record::data(&record.data),
                        })
                    })
                    .collect(),
            );
        }
    }
    if let Some(edns) = response.edns {
        let opt = edns::additional(&edns);
        if let Some(records) = body["Additional"].as_array_mut() {
            records.push(opt);
        } else {
            body["Additional"] = Value::Array(vec![opt]);
        }
    }
    Json(body).into_response()
}
