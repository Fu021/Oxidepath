//! `POST /upgrade`: replaces the running executable with an Oxidepath release.
//!
//! The flow mirrors mihomo's core updater: query the latest version, refuse an
//! unforced reinstall, download the package for this platform, back up the
//! current executable to `meta-backup/`, unpack into `meta-update/`, replace the
//! executable and restart. Downloads go through the rule engine and verify TLS
//! only against the embedded Mozilla roots. The package must also match its
//! published SHA-256 digest and report the expected version before it replaces
//! anything.

use std::{
    fs, io,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
    time::Duration,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::{rules::provider::remote::RemoteProvider, runtime::Snapshot};

const RELEASES: &str = "https://api.github.com/repos/Fu021/Oxidepath/releases";
const DOWNLOADS: &str = "https://github.com/Fu021/Oxidepath/releases/download";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Packages larger than this are rejected (the reference uses 32 MiB for its
/// smaller Go binaries).
const PACKAGE_LIMIT: i64 = 256 << 20;
const BACKUP_DIRECTORY: &str = "meta-backup";
const UPDATE_DIRECTORY: &str = "meta-update";
const PROGRAM: &str = if cfg!(windows) {
    "oxidepath.exe"
} else {
    "oxidepath"
};

static UPDATING: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    Release,
    Alpha,
}

impl Channel {
    /// `release` and `alpha` are matched case-insensitively; anything else
    /// follows the channel of the running build.
    fn select(requested: &str, current: &str) -> Self {
        if requested.eq_ignore_ascii_case("release") {
            Self::Release
        } else if requested.eq_ignore_ascii_case("alpha") || current.contains('-') {
            Self::Alpha
        } else {
            Self::Release
        }
    }

    fn url(self) -> String {
        match self {
            Self::Release => format!("{RELEASES}/latest"),
            Self::Alpha => format!("{RELEASES}?per_page=1"),
        }
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Releases {
    One(Release),
    Many(Vec<Release>),
}

fn latest_tag(body: &[u8]) -> io::Result<String> {
    let release = match serde_json::from_slice(body).map_err(io::Error::other)? {
        Releases::One(release) => release,
        Releases::Many(releases) => releases
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("no published release"))?,
    };
    let tag = release.tag_name.trim();
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
    {
        return Err(io::Error::other(format!("invalid release tag {tag:?}")));
    }
    Ok(tag.to_owned())
}

/// The release package this program came from, such as `linux-x86_64`. The release workflow
/// names it, because the program itself cannot tell some variants apart.
fn package_target() -> io::Result<String> {
    if let Some(target) = option_env!("OXIDEPATH_PACKAGE").filter(|target| !target.is_empty()) {
        return Ok(target.to_owned());
    }
    match (std::env::consts::OS, std::env::consts::ARCH) {
        (
            os @ ("linux" | "windows" | "macos" | "freebsd" | "android"),
            architecture @ ("x86_64" | "aarch64"),
        ) => Ok(format!("{os}-{architecture}")),
        (os, architecture) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("no release package for {os}-{architecture}"),
        )),
    }
}

fn package_name(version: &str) -> io::Result<String> {
    let extension = if cfg!(windows) { "zip" } else { "tar.gz" };
    Ok(format!(
        "oxidepath-{version}-{}.{extension}",
        package_target()?
    ))
}

fn verify_checksum(package: &[u8], checksum: &[u8], name: &str) -> io::Result<()> {
    let text = std::str::from_utf8(checksum).map_err(io::Error::other)?;
    let mut fields = text.split_whitespace();
    let expected = fields
        .next()
        .ok_or_else(|| io::Error::other("empty checksum file"))?;
    if fields
        .next()
        .is_some_and(|file| file.trim_start_matches('*') != name)
    {
        return Err(io::Error::other("checksum file names another package"));
    }
    let actual = digest(&SHA256, package);
    let actual = actual
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if !expected.eq_ignore_ascii_case(&actual) {
        return Err(io::Error::other("checksum mismatch"));
    }
    Ok(())
}

pub(crate) async fn update(
    snapshot: &Snapshot,
    executable: &Path,
    channel: &str,
    force: bool,
) -> Result<(), String> {
    let _updating = UPDATING.lock().await;
    let metadata = fs::metadata(executable)
        .map_err(|error| format!("check currentExePath {executable:?}: {error}"))?;
    let channel = Channel::select(channel, VERSION);
    let tag = async {
        let source =
            RemoteProvider::new(&channel.url(), String::new(), Default::default(), 0, false)?
                .zero_trust();
        let body = source
            .download_within(snapshot, Duration::from_secs(10))
            .await?;
        latest_tag(&body)
    }
    .await
    .map_err(|error| format!("get latest version: {error}"))?;
    let latest = tag.strip_prefix('v').unwrap_or(&tag).to_owned();
    if latest == VERSION && !force {
        // Panels match this text, as they do for the reference.
        return Err(format!(
            "update error: already using latest version {VERSION}"
        ));
    }

    let name = package_name(&latest).map_err(|error| format!("downloading: {error}"))?;
    let url = format!("{DOWNLOADS}/{tag}/{name}");
    let download = async |url: &str| {
        let source =
            RemoteProvider::new(url, String::new(), Default::default(), PACKAGE_LIMIT, false)?
                .zero_trust();
        source
            .download_within(snapshot, Duration::from_secs(300))
            .await
    };
    let package = download(&url)
        .await
        .map_err(|error| format!("downloading: {error}"))?;
    let checksum = download(&format!("{url}.sha256"))
        .await
        .map_err(|error| format!("downloading: {error}"))?;
    verify_checksum(&package, &checksum, &name).map_err(|error| format!("verifying: {error}"))?;

    let executable = executable.to_owned();
    tokio::task::spawn_blocking(move || install(&executable, metadata, &package, &latest))
        .await
        .map_err(|error| error.to_string())?
}

/// Unpacks `package`, backs up `executable` and atomically replaces it.
fn install(
    executable: &Path,
    metadata: fs::Metadata,
    package: &[u8],
    version: &str,
) -> Result<(), String> {
    let directory = executable
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let update_directory = directory.join(UPDATE_DIRECTORY);
    let _cleanup = Cleanup(&update_directory);
    let unpacked = unpack(&update_directory, metadata.permissions(), package, version)
        .map_err(|error| format!("unpacking: {error}"))?;

    let backup_directory = directory.join(BACKUP_DIRECTORY);
    let backup = backup_directory.join(executable.file_name().unwrap_or("oxidepath".as_ref()));
    fs::create_dir_all(&backup_directory)
        .and_then(|()| {
            if cfg!(windows) {
                // Windows locks the running program, but lets it move.
                fs::rename(executable, &backup)
            } else {
                fs::copy(executable, &backup).map(|_| ())
            }
        })
        .map_err(|error| format!("backuping: {error}"))?;

    // Renaming within the same directory replaces the path without touching the
    // running image, so a failure never leaves a truncated executable behind.
    let staged = directory.join(format!(".oxidepath-upgrade-{}", std::process::id()));
    fs::rename(&unpacked, &staged)
        .and_then(|()| fs::rename(&staged, executable))
        .map_err(|error| {
            let _ = fs::remove_file(&staged);
            if cfg!(windows) {
                let _ = fs::rename(&backup, executable);
            }
            format!("replacing: {error}")
        })
}

struct Cleanup<'a>(&'a Path);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0);
    }
}

fn unpack(
    directory: &Path,
    permissions: fs::Permissions,
    package: &[u8],
    version: &str,
) -> io::Result<PathBuf> {
    match fs::remove_dir_all(directory) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::create_dir(directory)?;
    let output = directory.join(PROGRAM);
    let mut file = fs::File::create(&output)?;
    extract(package, &mut file)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&output, permissions)?;
    let reported = report_version(&output)?;
    let expected = format!("oxidepath {version}");
    if !reported.status.success() || String::from_utf8_lossy(&reported.stdout).trim() != expected {
        return Err(io::Error::other(format!(
            "package executable does not report {expected:?}"
        )));
    }
    Ok(output)
}

fn is_program(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        (components.next(), components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), Some(std::path::Component::Normal(file)), None)
            if file == PROGRAM
    )
}

fn missing_program() -> io::Error {
    io::Error::other("package has no oxidepath executable")
}

#[cfg(not(windows))]
fn extract(package: &[u8], output: &mut fs::File) -> io::Result<()> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(package));
    for entry in archive.entries()? {
        let mut entry = entry?;
        if is_program(&entry.path()?) && entry.header().entry_type().is_file() {
            return io::copy(&mut (&mut entry).take(PACKAGE_LIMIT as u64), output).map(|_| ());
        }
    }
    Err(missing_program())
}

#[cfg(windows)]
fn extract(package: &[u8], output: &mut fs::File) -> io::Result<()> {
    let mut archive = zip::ZipArchive::new(io::Cursor::new(package)).map_err(io::Error::other)?;
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(io::Error::other)?;
        if entry.is_file() && entry.enclosed_name().is_some_and(|path| is_program(&path)) {
            return io::copy(&mut entry.take(PACKAGE_LIMIT as u64), output).map(|_| ());
        }
    }
    Err(missing_program())
}

/// Runs `executable -v`, retrying while another thread's fork briefly holds a
/// write descriptor to the freshly written file.
fn report_version(executable: &Path) -> io::Result<std::process::Output> {
    let mut attempts = 0;
    loop {
        match Command::new(executable).arg("-v").output() {
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn selects_channels() {
        assert_eq!(
            Channel::select("release", "0.1.0-alpha.3"),
            Channel::Release
        );
        assert_eq!(Channel::select("ALPHA", "1.0.0"), Channel::Alpha);
        assert_eq!(Channel::select("", "0.1.0-alpha.3"), Channel::Alpha);
        assert_eq!(Channel::select("other", "1.0.0"), Channel::Release);
    }

    #[test]
    fn reads_release_tags() {
        assert_eq!(latest_tag(br#"{"tag_name":"v1.2.3"}"#).unwrap(), "v1.2.3");
        assert_eq!(
            latest_tag(br#"[{"tag_name":"v0.2.0-alpha.1"},{"tag_name":"v0.1.0"}]"#).unwrap(),
            "v0.2.0-alpha.1"
        );
        assert!(latest_tag(b"[]").is_err());
        assert!(latest_tag(br#"{"tag_name":"../v1"}"#).is_err());
    }

    #[test]
    fn verifies_checksums() {
        let digest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let name = "oxidepath-1-linux-x86_64.tar.gz";
        verify_checksum(b"hello", format!("{digest}  {name}\n").as_bytes(), name).unwrap();
        verify_checksum(b"hello", digest.to_uppercase().as_bytes(), name).unwrap();
        assert!(verify_checksum(b"hellO", digest.as_bytes(), name).is_err());
        assert!(verify_checksum(b"hello", format!("{digest}  other").as_bytes(), name).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn extracts_only_the_windows_executable() {
        use std::io::{Seek, Write};
        use zip::{ZipWriter, write::SimpleFileOptions};

        assert!(package_name("1").unwrap().ends_with(".zip"));
        let mut archive = ZipWriter::new(io::Cursor::new(Vec::new()));
        for name in ["other.exe", "pkg/sub/oxidepath.exe", "pkg/oxidepath.exe"] {
            archive
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(name.as_bytes()).unwrap();
        }
        let bytes = archive.finish().unwrap().into_inner();
        let mut output = tempfile::tempfile().unwrap();
        extract(&bytes, &mut output).unwrap();
        output.rewind().unwrap();
        let mut result = String::new();
        output.read_to_string(&mut result).unwrap();
        assert_eq!(result, "pkg/oxidepath.exe");
    }

    #[cfg(unix)]
    fn package(version: &str, script: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let root = format!("oxidepath-{version}-linux-x86_64");
        for (name, contents) in [("README.md", "readme"), ("oxidepath", script)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("{root}/{name}"), contents.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn installs_and_backs_up() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("core");
        fs::write(&executable, "previous").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let script = "#!/bin/sh\necho oxidepath 9.9.9\n";
        let metadata = fs::metadata(&executable).unwrap();
        install(&executable, metadata, &package("9.9.9", script), "9.9.9").unwrap();
        assert_eq!(fs::read_to_string(&executable).unwrap(), script);
        assert_eq!(
            fs::metadata(&executable).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::read_to_string(directory.path().join("meta-backup/core")).unwrap(),
            "previous"
        );
        assert!(!directory.path().join("meta-update").exists());
    }

    #[cfg(unix)]
    #[test]
    fn keeps_executable_on_bad_packages() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("core");
        fs::write(&executable, "previous").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        for (package, version) in [
            (b"not a package".to_vec(), "9.9.9"),
            (
                package("9.9.9", "#!/bin/sh\necho oxidepath 9.9.9\nexit 1\n"),
                "9.9.9",
            ),
            (
                package("9.9.9", "#!/bin/sh\necho oxidepath 1.0.0\n"),
                "9.9.9",
            ),
        ] {
            let metadata = fs::metadata(&executable).unwrap();
            let error = install(&executable, metadata, &package, version).unwrap_err();
            assert!(error.starts_with("unpacking: "), "{error}");
            assert_eq!(fs::read_to_string(&executable).unwrap(), "previous");
            assert!(!directory.path().join("meta-update").exists());
            assert!(!directory.path().join("meta-backup").exists());
        }
    }
}
