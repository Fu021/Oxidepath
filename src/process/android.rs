//! Android apps share an executable. The process name is their first argument,
//! while a UID can identify the package even when socket descriptors are hidden.

use std::{
    fs,
    io::{self, BufRead, BufReader},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::Path,
};

use super::{Network, go_errno};

pub(super) fn command(process: &Path) -> Result<String, String> {
    let path = process.join("cmdline");
    let failed = |error| format!("open {}: {}", path.display(), go_errno(&error));
    let file = fs::File::open(&path).map_err(failed)?;
    let mut bytes = Vec::new();
    BufReader::with_capacity(256, file)
        .read_until(0, &mut bytes)
        .map_err(failed)?;
    let text = String::from_utf8_lossy(&bytes);
    let first = text
        .trim_matches(' ')
        .split(|c: char| c.is_control() || c.is_whitespace())
        .next()
        .unwrap_or_default();
    Ok(match first {
        "" => ".",
        name if name.trim_end_matches('/').is_empty() => "/",
        name => name.trim_end_matches('/').rsplit('/').next().unwrap(),
    }
    .to_owned())
}

/// Search only after failing to match a descriptor. As in os.ReadDir, the first
/// readable process with the same UID in lexicographic PID order wins.
pub(super) fn command_by_uid(uid: u32, root: &Path) -> Result<String, String> {
    let processes =
        fs::read_dir(root).map_err(|error| format!("open /proc: {}", go_errno(&error)))?;
    let mut paths = processes
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
                && entry
                    .metadata()
                    .is_ok_and(|info| info.is_dir() && info.uid() == uid)
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    paths
        .iter()
        .find_map(|path| command(path).ok())
        .ok_or_else(|| format!("no process found with uid {uid}"))
}

/// Some Android kernels deny INET_DIAG or return UID 0 for app sockets.
/// Keep its result for real root sockets when procfs is also unavailable.
pub(super) fn socket_owner(
    diag: io::Result<(u32, u32)>,
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
    root: &Path,
) -> io::Result<(u32, u32)> {
    // A second table cannot undo an ambiguity already confirmed by INET_DIAG.
    if matches!(diag, Ok((uid, _)) if uid != 0)
        || (listener.is_some()
            && diag.as_ref().is_err_and(|error| {
                error.kind() == io::ErrorKind::AlreadyExists && error.raw_os_error().is_none()
            }))
    {
        return diag;
    }
    let tables = match network {
        Network::Tcp => ["tcp", "tcp6"],
        Network::Udp => ["udp", "udp6"],
    };
    let ip = source.ip().to_canonical();
    let mut best = None;
    let mut line = String::new();
    for table in tables {
        let ipv6 = table.ends_with('6');
        if ip.is_ipv6() && !ipv6 {
            continue;
        }
        let Ok(file) = fs::File::open(root.join(table)) else {
            continue;
        };
        let mut reader = BufReader::new(file);
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Some((address, uid, inode)) = super::procfs::parse(
                &line,
                ipv6,
                source.port(),
                listener,
                cfg!(target_endian = "little"),
            ) else {
                continue;
            };
            if address == ip {
                if listener.is_some() {
                    if uid != 0 || inode != 0 {
                        best = Some(super::unique_tcp_owner(best, (uid, inode))?);
                    }
                    continue;
                }
                return if uid == 0 && diag.is_ok() {
                    diag
                } else {
                    Ok((uid, inode))
                };
            }
            // TUN may supply the gateway's address. Prefer a non-root owner
            // of this port, excluding sockets that have already closed.
            if listener.is_none() && inode != 0 && best.is_none_or(|(old, _)| old == 0 && uid != 0)
            {
                best = Some((uid, inode));
            }
        }
    }
    match best {
        Some(owner) if owner.0 != 0 || diag.is_err() => Ok(owner),
        _ => diag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_preserves_the_process_suffix_and_excludes_arguments() {
        let process = tempfile::tempdir().unwrap();
        for (line, expected) in [
            (
                "org.oxidepath.probe:worker\0socks\0",
                "org.oxidepath.probe:worker",
            ),
            ("  /system/bin/app_process64 --flag\0", "app_process64"),
            ("/tmp/one\u{2003}two", "one"),
            ("program\toption", "program"),
            ("", "."),
        ] {
            fs::write(process.path().join("cmdline"), line).unwrap();
            assert_eq!(command(process.path()).unwrap(), expected);
        }
    }

    #[test]
    fn uid_fallback_skips_unreadable_cmdlines_and_visits_pids_in_name_order() {
        let root = tempfile::tempdir().unwrap();
        let uid = root.path().metadata().unwrap().uid();
        for name in ["1", "2", "10", "0other"] {
            let path = root.path().join(name);
            fs::create_dir(&path).unwrap();
            if name != "1" {
                fs::write(path.join("cmdline"), format!("process-{name}\0")).unwrap();
            }
        }
        assert_eq!(command_by_uid(uid, root.path()).unwrap(), "process-10");
        assert!(command_by_uid(uid ^ 1, root.path()).is_err());
    }

    fn denied() -> io::Result<(u32, u32)> {
        Err(io::ErrorKind::PermissionDenied.into())
    }

    #[test]
    fn hidden_cmdlines_keep_the_known_uid_and_package_but_never_create_an_owner() {
        let root = tempfile::tempdir().unwrap();
        let source = "127.0.0.1:8080".parse().unwrap();
        let packages = crate::packages::Packages::parse(
            br#"<packages><package name="org.oxidepath.probe" userId="10002"/></packages>"#,
        )
        .unwrap();
        let lookup = |diag| socket_owner(diag, Network::Tcp, source, None, root.path());
        assert!(lookup(denied()).is_err());
        let (uid, _) = lookup(Ok((110002, 42))).unwrap();
        let missing = command_by_uid(uid, root.path());
        assert!(missing.is_err());
        let owner = super::super::owner(source, uid, missing, packages.name(uid));
        assert_eq!(owner.uid, 110002);
        assert_eq!(owner.name(), "org.oxidepath.probe");
        assert!(owner.path.is_empty());
    }

    fn row(ip: &str, uid: u32, inode: u32) -> String {
        format!("  0: {ip}:1F90 00000000:0000 01 0:0 00:0 0 {uid} 0 {inode}\n")
    }

    #[test]
    fn diag_keeps_valid_owners_and_yields_to_an_exact_mapped_address() {
        let root = tempfile::tempdir().unwrap();
        let source = "127.0.0.1:8080".parse().unwrap();
        let lookup = |diag| socket_owner(diag, Network::Tcp, source, None, root.path());
        assert_eq!(lookup(Ok((0, 42))).unwrap(), (0, 42));
        assert!(lookup(denied()).is_err());
        fs::write(root.path().join("tcp"), row("00000000", 10001, 4)).unwrap();
        let mapped = format!(
            "0000000000000000{:08X}{:08X}",
            u32::from_ne_bytes([0, 0, 255, 255]),
            u32::from_ne_bytes([127, 0, 0, 1])
        );
        fs::write(root.path().join("tcp6"), row(&mapped, 110002, 5)).unwrap();
        assert_eq!(lookup(Ok((10003, 18))).unwrap(), (10003, 18));
        assert_eq!(lookup(Ok((0, 42))).unwrap(), (110002, 5));
        assert_eq!(lookup(denied()).unwrap(), (110002, 5));
    }

    #[test]
    fn procfs_fallback_cannot_select_another_connection_with_the_same_local_port() {
        let root = tempfile::tempdir().unwrap();
        let ip = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let src = "127.0.0.1:8080".parse().unwrap();
        let peer = "127.0.0.1:7890".parse().unwrap();
        let lookup = || socket_owner(denied(), Network::Tcp, src, Some(peer), root.path());
        let rows = [
            row(&ip, 1, 11).replace("00000000:0000", &format!("{ip}:1ED3")),
            row(&ip, 2, 12).replace("00000000:0000", "00000000:1ED2"),
            row("00000000", 3, 13).replace("00000000:0000", &format!("{ip}:1ED2")),
            row(&ip, 4, 14).replace("00000000:0000", &format!("{ip}:1ED2")),
        ];
        let tcp = root.path().join("tcp");
        fs::write(&tcp, rows[..3].concat()).unwrap();
        assert!(lookup().is_err());
        fs::write(&tcp, rows.concat()).unwrap();
        assert_eq!(lookup().unwrap(), (4, 14));

        // Two devices can carry the same TCP endpoint pair, even for a single UID.
        fs::write(
            &tcp,
            format!("{}{}", rows[3], rows[3].replace(" 14\n", " 15\n")),
        )
        .unwrap();
        let ambiguous = lookup().unwrap_err();
        assert_eq!(ambiguous.kind(), io::ErrorKind::AlreadyExists);
        fs::write(&tcp, &rows[3]).unwrap();
        let retry = socket_owner(Err(ambiguous), Network::Tcp, src, Some(peer), root.path());
        assert!(retry.is_err());
        let system_error = Err(io::Error::from_raw_os_error(libc::EEXIST));
        let retry = socket_owner(system_error, Network::Tcp, src, Some(peer), root.path());
        assert_eq!(retry.unwrap(), (4, 14));
    }

    #[test]
    fn udp_fallback_prefers_non_root_and_skips_closed_or_malformed_sockets() {
        let root = tempfile::tempdir().unwrap();
        let rows = [
            row("00000000", 10000, 0),
            row("GGGGGGGG", 10001, 1),
            row("00000000", 10002, 2).replace("1F90", "1F91"),
            row("00000000", 0, 3),
            row("00000000", 10004, 4),
            row("00000000", 10005, 5),
        ];
        fs::write(root.path().join("udp"), rows.concat()).unwrap();
        let lookup = |source| socket_owner(denied(), Network::Udp, source, None, root.path());
        assert_eq!(
            lookup("198.18.0.1:8080".parse().unwrap()).unwrap(),
            (10004, 4)
        );
        let ipv6 = "[::1]:8080".parse().unwrap();
        assert!(lookup(ipv6).is_err());
        let loopback = format!("{:024X}{:08X}", 0, u32::from_ne_bytes([0, 0, 0, 1]));
        fs::write(root.path().join("udp6"), row(&loopback, 12000, 0)).unwrap();
        assert_eq!(lookup(ipv6).unwrap(), (12000, 0));
    }
}
