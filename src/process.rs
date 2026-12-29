//! Finds the local process that owns a client socket, for process and UID
//! rules. Linux asks the kernel through `NETLINK_INET_DIAG` for the socket's
//! UID and inode, then searches `/proc/<pid>/fd` for that inode. The other
//! systems list all sockets together with their process and know no UID.

use std::{borrow::Cow, net::SocketAddr, path::Path};

use serde::{Deserialize, Deserializer, Serialize};

use crate::tunnel::Network;

pub(crate) struct Owner {
    pub uid: u32,
    pub path: String,
    name_override: Option<Cow<'static, str>>,
}

impl Owner {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[allow(dead_code, reason = "some systems have no process lookup")]
    fn at(path: String) -> Self {
        Self {
            uid: 0,
            path,
            name_override: None,
        }
    }

    pub(crate) fn inner() -> Self {
        Self {
            uid: 0,
            path: String::new(),
            name_override: Some("oxidepath".into()),
        }
    }

    pub(crate) fn name(&self) -> &str {
        if let Some(name) = &self.name_override {
            return name;
        }
        Path::new(&self.path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&self.path)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FindMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl<'de> Deserialize<'de> for FindMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.to_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "always" => Ok(Self::Always),
            "off" => Ok(Self::Off),
            _ => Err(serde::de::Error::custom("invalid find process mode")),
        }
    }
}

/// Blocks while scanning `/proc`; call from a blocking task. Errors carry mihomo's text.
pub(crate) fn find(network: Network, source: SocketAddr) -> Result<Owner, String> {
    platform::find(network, source)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "process/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "process/macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "process/windows.rs"]
mod platform;
#[cfg(all(target_os = "freebsd", target_pointer_width = "64"))]
#[path = "process/freebsd.rs"]
mod platform;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows,
    all(target_os = "freebsd", target_pointer_width = "64")
)))]
mod platform {
    use std::net::SocketAddr;

    use super::Owner;
    use crate::tunnel::Network;

    pub(super) fn find(_: Network, _: SocketAddr) -> Result<Owner, String> {
        Err("not support on this platform".to_owned())
    }
}
