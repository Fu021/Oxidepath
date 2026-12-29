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
    // Like Go, take a path without a drive as relative, although Windows starts it at the root.
    #[cfg(windows)]
    let path = match path.components().next() {
        Some(Component::RootDir) => path.strip_prefix(r"\").unwrap_or(path),
        _ => path,
    };
    let resolved = normalize(&directory.join(path));
    let skip_check = matches!(
        env::var("SKIP_SAFE_PATH_CHECK").as_deref(),
        Ok("1" | "t" | "T" | "true" | "TRUE" | "True")
    );
    if skip_check {
        return Ok((resolved, None));
    }
    if let Some(root) = root_within(&resolved, &directory) {
        return Ok((resolved, Some(root)));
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
            if let Some(root) = root_within(&resolved, &allowed) {
                return Ok((resolved, Some(root)));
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

/// The leading part of `path` that names the directory `root`.
#[cfg(not(windows))]
fn root_within(path: &Path, root: &Path) -> Option<PathBuf> {
    path.starts_with(root).then(|| root.to_owned())
}

/// The leading part of `path` that names the directory `root`, spelled as in `path`, because
/// Windows ignores the case of names.
#[cfg(windows)]
fn root_within(path: &Path, root: &Path) -> Option<PathBuf> {
    let lower = |component: Component<'_>| component.as_os_str().to_string_lossy().to_lowercase();
    let mut components = path.components();
    let mut result = PathBuf::new();
    for expected in root.components() {
        let component = components.next()?;
        if lower(component) != lower(expected) {
            return None;
        }
        result.push(component);
    }
    Some(result)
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

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn compares_paths_like_go() {
        let directory = Path::new(r"C:\Users\Me\oxidepath");
        let check = |path: &str| check_safe_path(directory, Path::new(path));
        let (path, root) = check(r"c:\users\me\OXIDEPATH\rules\a.yaml").unwrap();
        assert_eq!(
            path.strip_prefix(root.unwrap()).unwrap(),
            Path::new(r"rules\a.yaml")
        );
        assert_eq!(check("/ui").unwrap().0, directory.join("ui"));
        assert_eq!(
            check("./rules/a.yaml").unwrap().0,
            directory.join(r"rules\a.yaml")
        );
        for path in [
            r"C:\Users\Me\oxidepath2\a",
            r"..\a",
            r"D:\Users\Me\oxidepath\a",
            "C:a",
        ] {
            assert!(check(path).is_err(), "{path}");
        }
    }
}
