use std::{
    env, io,
    path::{self, Component, Path, PathBuf},
};

use axum::{
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::http_files;

pub(crate) mod update;

pub(crate) fn configured_path(
    directory: &Path,
    root: Option<&Path>,
    name: Option<&Path>,
) -> io::Result<Option<PathBuf>> {
    if let Some(name) = name
        && name
            .components()
            .try_fold(0usize, |depth, component| match component {
                Component::Normal(_) => Some(depth + 1),
                Component::CurDir => Some(depth),
                Component::ParentDir => depth.checked_sub(1),
                _ => None,
            })
            .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("external UI name is not local: {}", name.display()),
        ));
    }
    let Some(root) = root.filter(|path| !path.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let (root, _) = check_safe_path(directory, root)?;
    Ok(Some(root))
}

pub(crate) fn check_safe_path(
    directory: &Path,
    path: &Path,
) -> io::Result<(PathBuf, Option<PathBuf>)> {
    let directory = normalize(&path::absolute(directory)?);
    let resolved = normalize(&directory.join(path));
    let skip_check = matches!(
        env::var("SKIP_SAFE_PATH_CHECK").as_deref(),
        Ok("1" | "t" | "T" | "true" | "TRUE" | "True")
    );
    if skip_check {
        return Ok((resolved, None));
    }
    if resolved.starts_with(&directory) {
        return Ok((resolved, Some(directory)));
    }
    let safe_paths = env::var_os("SAFE_PATHS").unwrap_or_default();
    for allowed in env::split_paths(&safe_paths) {
        let allowed = allowed
            .to_str()
            .map(str::trim)
            .map(PathBuf::from)
            .unwrap_or(allowed);
        if allowed.is_absolute() {
            let allowed = normalize(&allowed);
            if resolved.starts_with(&allowed) {
                return Ok((resolved, Some(allowed)));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "path is not subpath of home directory or SAFE_PATHS: {}",
            resolved.display()
        ),
    ))
}

fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            component => result.push(component),
        }
    }
    result
}

pub(super) async fn serve(root: &Path, request: Request) -> Response {
    if request.method() != Method::GET {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response();
    }
    if request.uri().path() == "/ui" {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [
                (header::LOCATION, "/ui/"),
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            ],
            "<a href=\"/ui/\">Temporary Redirect</a>.\n\n",
        )
            .into_response();
    }
    let mut request = request.map(|_| ());
    let relative = request
        .uri()
        .path_and_query()
        .and_then(|path| path.as_str().strip_prefix("/ui"))
        .and_then(|path| path.parse().ok());
    if let Some(uri) = relative {
        *request.uri_mut() = uri;
        if let Ok(result) = http_files::serve_file(root, &request).await {
            return result.map(Body::new);
        }
    }
    http_files::not_found(false).map(Body::new)
}
