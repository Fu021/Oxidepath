//! OpenWrt's nftables firewall rejects forwarded traffic of unknown devices, so tell it about the
//! TUN. The rules live in a file because the firewall rebuilds its table on every reload.

use std::{
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

use super::tables;
use crate::netlink;

const DIRECTORY: &str = "/etc/nftables.d";
const PREFIX: &str = "0-oxidepath-";
const SUFFIX: &str = "-auto-redirect.nft";

pub(super) struct Accepted(RuleFile);

impl Accepted {
    /// Does nothing on systems without this firewall.
    pub(super) fn install(device: &str) -> io::Result<Option<Self>> {
        if !tables()?.iter().any(|table| table == "table inet fw4") {
            return Ok(None);
        }
        let file = RuleFile::acquire(Path::new(DIRECTORY), device, |name| {
            netlink::device_index(name).is_err_and(|error| {
                matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENXIO))
            })
        })?;
        let accepted = Self(file);
        reload()?;
        Ok(Some(accepted))
    }
}

impl Drop for Accepted {
    fn drop(&mut self) {
        if let Err(error) = self.0.remove().and_then(|()| reload()) {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("[TUN] clean up fw4 rules: {error}"),
            );
        }
    }
}

/// The lock survives until the listener shuts down. A disappearing interface alone does not
/// mean that another instance has finished with its rules.
struct RuleFile {
    directory: File,
    path: PathBuf,
    owner: File,
}

impl RuleFile {
    fn acquire(directory: &Path, device: &str, missing: impl Fn(&str) -> bool) -> io::Result<Self> {
        // Pin the actual directory throughout installation and cleanup. Never follow a symlink
        // substituted for the directory or for a rule file.
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        // Serialize scans with publication. A second start should not mistake the brief lock
        // taken by a scan for ownership of the device.
        directory.lock()?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        // After a forced stop the next TUN may have a different name. Keep live devices, locked
        // files and anything a user has edited, even if its name follows our convention.
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(other) = rule_device(&path)
                && other != device
                && entry.file_type()?.is_file()
                && let Ok(owner) = lock_existing(&path)
                && missing(other)
            {
                remove_owned(&path, &owner)?;
            }
        }
        let path = root.join(format!("{PREFIX}{device}{SUFFIX}"));
        let owner = match lock_existing(&path) {
            // Spare the flash memory if a killed process left the same rules.
            Ok(owner) if unchanged(&owner, device)? => owner,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "foreign fw4 rule file",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Publish only complete, locked rules. A concurrent start must not replace them.
                let mut file = tempfile::NamedTempFile::new_in(&root)?;
                file.as_file().try_lock()?;
                file.write_all(rules(device).as_bytes())?;
                file.persist_noclobber(&path).map_err(|error| error.error)?
            }
            Err(error) => return Err(error),
        };
        directory.unlock()?;
        Ok(Self {
            directory,
            path,
            owner,
        })
    }

    fn remove(&self) -> io::Result<()> {
        self.directory.lock()?;
        let result = remove_owned(&self.path, &self.owner);
        self.directory.unlock()?;
        result
    }
}

fn rule_device(path: &Path) -> Option<&str> {
    let name = path
        .file_name()?
        .to_str()?
        .strip_prefix(PREFIX)?
        .strip_suffix(SUFFIX)?;
    (!name.is_empty() && name.len() < libc::IF_NAMESIZE).then_some(name)
}

fn lock_existing(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    file.try_lock()?;
    Ok(file)
}

fn unchanged(file: &File, device: &str) -> io::Result<bool> {
    let metadata = file.metadata()?;
    let expected = rules(device);
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() != expected.len() as u64 {
        return Ok(false);
    }
    let mut content = vec![0; expected.len()];
    file.read_exact_at(&mut content, 0)?;
    Ok(content == expected.as_bytes())
}

fn remove_owned(path: &Path, owner: &File) -> io::Result<()> {
    // A manually removed file still needs a reload to retire the rules in the kernel.
    let named = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let locked = owner.metadata()?;
    if named.dev() == locked.dev()
        && named.ino() == locked.ino()
        && let Some(device) = rule_device(path)
        && unchanged(owner, device)?
    {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn rules(device: &str) -> String {
    let device = serde_json::json!(device);
    ["input", "forward"]
        .map(|chain| {
            let accept = "counter accept comment \"!oxidepath: Accept traffic from tun\"";
            format!(
                "chain {chain} {{\n\
                 \ttype filter hook {chain} priority filter; policy accept;\n\
                 \tiifname {device} {accept}\n\
                 \toifname {device} {accept}\n\
                 }}\n"
            )
        })
        .concat()
}

fn reload() -> io::Result<()> {
    let output = Command::new("fw4").arg("reload").output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "reload fw4 rules: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn restart_removes_only_unlocked_unchanged_rules_of_missing_devices() {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(format!("{PREFIX}{name}{SUFFIX}"));
        let live = RuleFile::acquire(root.path(), "live", |_| false).unwrap();
        assert!(RuleFile::acquire(root.path(), "live", |_| false).is_err());
        for name in ["old", "other"] {
            fs::write(path(name), rules(name)).unwrap();
        }
        fs::write(path("edited"), "custom rules").unwrap();
        fs::write(root.path().join("outside"), rules("link")).unwrap();
        symlink(root.path().join("outside"), path("link")).unwrap();

        let current = RuleFile::acquire(root.path(), "new", |name| name != "other").unwrap();
        assert!(!path("old").exists());
        assert!(path("live").exists());
        assert!(path("other").exists());
        assert!(path("link").is_symlink());
        assert_eq!(fs::read_to_string(path("edited")).unwrap(), "custom rules");
        assert_eq!(fs::read_to_string(path("new")).unwrap(), rules("new"));
        current.remove().unwrap();
        live.remove().unwrap();
        assert!(!path("live").exists());
        assert!(!path("new").exists());
    }

    #[test]
    fn directory_links_and_replaced_files_are_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let link = root.path().join("link");
        symlink(root.path(), &link).unwrap();
        assert!(RuleFile::acquire(&link, "device", |_| false).is_err());
        let file = RuleFile::acquire(root.path(), "device", |_| false).unwrap();
        fs::write(&file.path, "custom rules").unwrap();
        file.remove().unwrap();
        assert_eq!(fs::read_to_string(&file.path).unwrap(), "custom rules");
        fs::remove_file(&file.path).unwrap();
        file.remove().unwrap();
        fs::write(&file.path, "replacement").unwrap();
        file.remove().unwrap();
        assert_eq!(fs::read_to_string(&file.path).unwrap(), "replacement");
    }
}
