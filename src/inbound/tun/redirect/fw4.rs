//! OpenWrt's nftables firewall rejects forwarded traffic of unknown devices, so tell it about the
//! TUN. The rules live in a file because the firewall rebuilds its table on every reload.

use std::{fs, io, path::PathBuf, process::Command};

use super::tables;

pub(super) struct Accepted {
    file: PathBuf,
}

impl Accepted {
    /// Does nothing on systems without this firewall.
    pub(super) fn install(device: &str) -> io::Result<Option<Self>> {
        if !tables()?.iter().any(|table| table == "table inet fw4") {
            return Ok(None);
        }
        let accepted = Self {
            file: format!("/etc/nftables.d/0-oxidepath-{device}-auto-redirect.nft").into(),
        };
        let rules = rules(device);
        // Spare the flash memory if a killed process left the same rules.
        if fs::read_to_string(&accepted.file).is_ok_and(|current| current == rules) {
            return reload().map(|()| Some(accepted));
        }
        fs::write(&accepted.file, rules)
            .map_err(|error| io::Error::new(error.kind(), format!("write fw4 rules: {error}")))?;
        reload().map(|()| Some(accepted))
    }
}

impl Drop for Accepted {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.file).and_then(|()| reload()) {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("[TUN] clean up fw4 rules: {error}"),
            );
        }
    }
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
