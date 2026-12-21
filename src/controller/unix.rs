use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::net::{UnixListener, UnixStream};

pub(super) struct BoundPath {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl BoundPath {
    pub(super) fn remove(self) {
        let owned = fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.dev
                && metadata.ino() == self.ino
        });
        if owned
            && let Err(error) = fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("remove unix controller {}: {error}", self.path.display()),
            );
        }
    }
}

pub(super) async fn bind(path: &Path) -> io::Result<(UnixListener, BoundPath)> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)?;
    }
    let listener = match UnixListener::bind(path) {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            if !stale_socket(path).await? {
                return Err(error);
            }
            fs::remove_file(path)?;
            UnixListener::bind(path)?
        }
        result => result?,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    let bound = fs::symlink_metadata(path)?;
    Ok((
        listener,
        BoundPath {
            path: path.to_owned(),
            dev: bound.dev(),
            ino: bound.ino(),
        },
    ))
}

async fn stale_socket(path: &Path) -> io::Result<bool> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_socket() {
        return Ok(false);
    }
    let refused = tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path))
        .await
        .is_ok_and(|result| {
            result.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
        });
    let after = fs::symlink_metadata(path)?;
    Ok(refused && before.dev() == after.dev() && before.ino() == after.ino())
}
