use std::{
    collections::VecDeque,
    error::Error,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Extension, body,
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use http_body_util::LengthLimitError;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::sync::Mutex;

use crate::runtime::Runtime;

const CONTENT_TYPE: &str = "application/json";
const STORAGE_LIMIT: usize = 1024 * 1024;
const KEY_LIMIT: usize = 64;
const ENTRY_LIMIT: usize = STORAGE_LIMIT / KEY_LIMIT;

#[derive(Clone, Deserialize, Serialize)]
struct Entry {
    key: Vec<u8>,
    value: String,
}

pub(crate) struct Store {
    path: PathBuf,
    entries: Mutex<VecDeque<Entry>>,
}

impl Store {
    pub(crate) async fn open(directory: &Path) -> Self {
        let path = directory.join("oxidepath-storage.json");
        let entries = match tokio::fs::read(&path).await {
            Ok(data) => serde_json::from_slice(&data).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(VecDeque::new()),
            Err(error) => Err(error),
        };
        Self {
            entries: Mutex::new(entries.unwrap_or_else(|error| {
                crate::logging::print(
                    crate::config::LogLevel::Warning,
                    &format!(
                        "[CacheFile] read cache from {} failed: {error}",
                        path.display()
                    ),
                );
                VecDeque::new()
            })),
            path,
        }
    }

    async fn get(&self, key: &[u8]) -> String {
        self.entries
            .lock()
            .await
            .iter()
            .find(|entry| entry.key == key)
            .map_or_else(|| "null".into(), |entry| entry.value.clone())
    }

    async fn update(self: &Arc<Self>, key: Vec<u8>, value: Option<String>) {
        if key.is_empty() {
            return;
        }
        if key.len() > KEY_LIMIT {
            let message = [
                b"[CacheFile] skip storage for key ".as_slice(),
                &key,
                format!(": key exceeds {KEY_LIMIT} bytes").as_bytes(),
            ]
            .concat();
            crate::logging::print_bytes(crate::config::LogLevel::Warning, &message);
            return;
        }
        let store = Arc::clone(self);
        let result = tokio::task::spawn_blocking(move || store.persist_update(key, value)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!(
                    "[CacheFile] write cache to {} failed: {error}",
                    self.path.display()
                ),
            ),
            Err(error) => crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("[CacheFile] write cache task failed: {error}"),
            ),
        }
    }

    fn persist_update(&self, key: Vec<u8>, value: Option<String>) -> io::Result<()> {
        let mut entries = self.entries.blocking_lock();
        let previous = entries.iter().position(|entry| entry.key == key);
        if previous.is_none() && value.is_none() {
            return Ok(());
        }
        let mut updated = entries.clone();
        if let Some(previous) = previous {
            updated.remove(previous);
        }
        if let Some(value) = value {
            let mut used = updated.iter().map(|entry| entry.value.len()).sum::<usize>();
            while used + value.len() > STORAGE_LIMIT || updated.len() >= ENTRY_LIMIT {
                let Some(oldest) = updated.pop_front() else {
                    break;
                };
                let message = [
                    b"[CacheFile] evict storage entry ".as_slice(),
                    &oldest.key,
                    b" to make room for ",
                    &key,
                ]
                .concat();
                crate::logging::print_bytes(crate::config::LogLevel::Info, &message);
                used -= oldest.value.len();
            }
            updated.push_back(Entry { key, value });
        }
        let directory = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("missing storage directory"))?;
        crate::files::create_dir_all(directory)?;
        let mut temporary = crate::files::temporary_for(&self.path, crate::files::FILE_MODE)?;
        serde_json::to_writer(temporary.as_file_mut(), &updated).map_err(io::Error::other)?;
        temporary.as_file().sync_all()?;
        temporary.persist(&self.path).map_err(|error| error.error)?;
        *entries = updated;
        Ok(())
    }
}

/// Serializes imported entries, oldest first, within the controller limits.
pub(crate) fn encode(entries: Vec<(Vec<u8>, String)>) -> io::Result<Vec<u8>> {
    let mut kept = VecDeque::new();
    let mut used = 0;
    for (key, value) in entries.into_iter().rev() {
        if key.is_empty()
            || key.len() > KEY_LIMIT
            || serde_json::from_str::<&RawValue>(&value).is_err()
            || kept.len() >= ENTRY_LIMIT
            || used + value.len() > STORAGE_LIMIT
        {
            continue;
        }
        used += value.len();
        kept.push_front(Entry { key, value });
    }
    serde_json::to_vec(&kept).map_err(io::Error::other)
}

fn key(request: &Request) -> Vec<u8> {
    let encoded = request
        .uri()
        .path()
        .strip_prefix("/storage/")
        .unwrap_or_default();
    percent_decode_str(encoded).collect()
}

pub(super) async fn get(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let value = runtime.storage.get(&key(&request)).await;
    ([(header::CONTENT_TYPE, CONTENT_TYPE)], value).into_response()
}

pub(super) async fn put(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let key = key(&request);
    let value = match body::to_bytes(request.into_body(), STORAGE_LIMIT + 1).await {
        Ok(data) => data,
        Err(error)
            if error
                .source()
                .is_some_and(|source| source.is::<LengthLimitError>()) =>
        {
            return super::error(StatusCode::PAYLOAD_TOO_LARGE, "payload exceeds 1MB limit");
        }
        Err(error) => return super::error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let value = match String::from_utf8(value.to_vec()) {
        Ok(value) if serde_json::from_str::<&RawValue>(&value).is_ok() => value,
        _ => return super::error(StatusCode::BAD_REQUEST, "Body invalid"),
    };
    if value.len() > STORAGE_LIMIT {
        return super::error(StatusCode::PAYLOAD_TOO_LARGE, "payload exceeds 1MB limit");
    }
    runtime.storage.update(key, Some(value)).await;
    StatusCode::NO_CONTENT.into_response()
}

pub(super) async fn delete(
    Extension(runtime): Extension<Arc<Runtime>>,
    request: Request,
) -> StatusCode {
    runtime.storage.update(key(&request), None).await;
    StatusCode::NO_CONTENT
}
