//! Points systemd-resolved at the TUN, so that it does not ask the servers of other devices, which
//! it may reach by means that DNS hijacking does not recognize.

use std::{io, net::IpAddr, process::Command, thread};

use crate::{config::LogLevel, logging};

pub(super) struct Link(String);

impl Link {
    /// Does nothing on systems without systemd-resolved.
    pub(super) fn configure(device: &str, servers: &[IpAddr]) -> Option<Self> {
        let mut dns = vec!["dns".to_owned(), device.to_owned()];
        dns.extend(servers.iter().map(ToString::to_string));
        let commands = [
            vec!["domain".into(), device.to_owned(), "~.".into()],
            vec!["default-route".into(), device.to_owned(), "true".into()],
            dns,
        ];
        if !installed() {
            return None;
        }
        let name = device.to_owned();
        thread::spawn(move || {
            for command in commands {
                if let Err(error) = run(&command) {
                    logging::print(
                        LogLevel::Error,
                        &format!("[TUN] set DNS configuration for interface: {name}: {error}"),
                    );
                }
            }
        });
        Some(Self(device.to_owned()))
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = run(&["revert".into(), self.0.clone()]);
    }
}

fn installed() -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join("resolvectl").is_file())
    })
}

fn run(arguments: &[String]) -> io::Result<()> {
    let output = Command::new("resolvectl").args(arguments).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(
        String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    ))
}
