use std::{
    fs::{self, File},
    io::{self, Cursor, Read},
    path::{Component, Path, PathBuf},
};

use flate2::read::GzDecoder;
use tempfile::TempDir;
use zip::ZipArchive;

use crate::{config::LogLevel, rules::provider::remote::RemoteProvider, runtime::Snapshot};

fn log(level: LogLevel, message: &str) {
    crate::logging::print(level, message);
}

const DEFAULT_URL: &str = "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip";

pub(crate) struct Update {
    directory: PathBuf,
    root: Option<PathBuf>,
    name: Option<PathBuf>,
    url: String,
}

impl Update {
    pub(crate) fn new(
        directory: &Path,
        root: Option<PathBuf>,
        name: Option<PathBuf>,
        url: Option<String>,
    ) -> Self {
        Self {
            directory: directory.to_owned(),
            root,
            name: name.filter(|name| !name.as_os_str().is_empty()),
            url: url.unwrap_or_else(|| DEFAULT_URL.to_owned()),
        }
    }

    pub(crate) fn set_root(&mut self, root: PathBuf) {
        self.root = Some(root);
    }

    pub(crate) fn automatic(&self) -> bool {
        self.root.is_some() || self.name.is_some()
    }

    pub(crate) async fn refresh(&self, snapshot: &Snapshot, automatic: bool) -> Result<(), String> {
        if automatic && !self.automatic() {
            return Ok(());
        }
        let mut destination = self
            .root
            .clone()
            .unwrap_or_else(|| self.directory.join("ui"));
        if let Some(name) = &self.name {
            destination.push(name);
        }
        if automatic {
            if let Ok(mut entries) = tokio::fs::read_dir(&destination).await
                && entries
                    .next_entry()
                    .await
                    .is_ok_and(|entry| entry.is_some())
            {
                log(LogLevel::Info, "UI already exists, skip downloading");
                return Ok(());
            }
            log(LogLevel::Info, "External UI downloading ...");
        }
        let source = RemoteProvider::new(&self.url, String::new(), Default::default(), 0, false)
            .map_err(|error| format!("can't download file: {error}"))?;
        let contents = source
            .download_response_body(snapshot)
            .await
            .map_err(|error| format!("can't download file: {error}"))?;
        let directory = self.directory.clone();
        tokio::task::spawn_blocking(move || install(&directory, &destination, &contents))
            .await
            .map_err(|error| error.to_string())?
    }
}

fn install(directory: &Path, destination: &Path, contents: &[u8]) -> Result<(), String> {
    let requested = destination;
    let (parent, name) = destination
        .parent()
        .zip(destination.file_name())
        .ok_or("invalid external UI directory")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let prepare_error = |error| format!("prepare UI path failed: {error}");
    fs::create_dir_all(parent).map_err(prepare_error)?;
    let parent = parent.canonicalize().map_err(prepare_error)?;
    let destination = parent.join(name);
    let directory = directory.canonicalize().map_err(prepare_error)?;
    if directory.starts_with(&destination) {
        return Err("external UI update cannot replace the configuration directory".into());
    }
    let replace = match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.is_dir() => true,
        Ok(_) => return Err("external UI update requires a directory".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(prepare_error(error)),
    };

    let temporary = tempfile::Builder::new()
        .prefix(".oxidepath-ui-")
        .tempdir_in(&parent)
        .map_err(prepare_error)?;
    let extracted = temporary.path().join("release");
    fs::create_dir(&extracted).map_err(prepare_error)?;
    let extract_error = |error| format!("can't extract compressed file: {error}");
    extract(contents, &extracted).map_err(extract_error)?;
    let source = archive_root(extracted).map_err(extract_error)?;
    if !replace {
        log(
            LogLevel::Info,
            &format!("dir {} does not exist, creating", requested.display()),
        );
    }
    replace_directory(temporary, &source, &destination, replace)
}

fn archive_root(root: PathBuf) -> io::Result<PathBuf> {
    let mut entries = fs::read_dir(&root)?;
    let first = entries.next().transpose()?;
    if entries.next().is_none()
        && let Some(first) = first
        && first.file_type()?.is_dir()
    {
        return Ok(first.path());
    }
    Ok(root)
}

fn replace_directory(
    temporary: TempDir,
    source: &Path,
    destination: &Path,
    replace: bool,
) -> Result<(), String> {
    let backup = temporary.path().join("previous");
    if replace {
        fs::rename(destination, &backup)
            .map_err(|error| format!("cleanup exist file error: {error}"))?;
    }
    if let Err(error) = fs::rename(source, destination) {
        if replace && let Err(restore) = fs::rename(&backup, destination) {
            let recovery = temporary.keep().join("previous");
            return Err(format!(
                "move UI folder failed: {error}; restore failed: {restore}; previous assets: {}",
                recovery.display()
            ));
        }
        return Err(format!("move UI folder failed: {error}"));
    }
    Ok(())
}

fn extract(contents: &[u8], root: &Path) -> io::Result<()> {
    if contents.starts_with(b"PK\x03\x04") {
        let mut archive = ZipArchive::new(Cursor::new(contents)).map_err(io::Error::other)?;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).map_err(io::Error::other)?;
            let path = entry
                .enclosed_name()
                .ok_or_else(|| io::Error::other("invalid file path"))?;
            let path = entry_path(root, &path)?;
            if entry.is_dir() {
                fs::create_dir_all(path)?;
            } else if !entry.is_symlink() {
                let permissions = entry.unix_mode();
                write_asset(&path, &mut entry, permissions)?;
            }
        }
    } else if contents.starts_with(b"\x1f\x8b") {
        let mut archive = tar::Archive::new(GzDecoder::new(contents));
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry_path(root, &entry.path()?)?;
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                fs::create_dir_all(path)?;
            } else if kind.is_file() {
                let permissions = entry.header().mode().ok();
                write_asset(&path, &mut entry, permissions)?;
            }
        }
    } else {
        return Err(io::Error::other("unknown or unsupported file type"));
    }
    Ok(())
}

fn entry_path(root: &Path, name: &Path) -> io::Result<PathBuf> {
    let mut path = root.to_owned();
    for component in name.components() {
        match component {
            // Windows would take the part before a colon for a drive and leave the directory.
            Component::Normal(value)
                if !cfg!(windows) || !value.to_string_lossy().contains(':') =>
            {
                path.push(value);
            }
            Component::CurDir => {}
            Component::ParentDir if path != root => {
                path.pop();
            }
            _ => {
                return Err(io::Error::other(format!(
                    "invalid file path: {}",
                    name.display()
                )));
            }
        }
    }
    Ok(path)
}

fn write_asset(path: &Path, content: &mut impl Read, permissions: Option<u32>) -> io::Result<()> {
    fs::create_dir_all(
        path.parent()
            .ok_or_else(|| io::Error::other("missing asset parent"))?,
    )?;
    let mut file = File::create(path)?;
    io::copy(content, &mut file)?;
    #[cfg(unix)]
    if let Some(permissions) = permissions {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(permissions & 0o777))?;
    }
    #[cfg(not(unix))]
    let _ = permissions;
    Ok(())
}
