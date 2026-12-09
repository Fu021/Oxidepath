use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use tokio::net::{UnixListener, UnixStream};

pub(crate) async fn bind(path: &Path) -> io::Result<UnixListener> {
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
    Ok(listener)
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
