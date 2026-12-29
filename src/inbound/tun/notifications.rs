use std::{io, os::fd::OwnedFd, time::Duration};

use rustix::{
    io::Errno,
    net::{
        AddressFamily, Protocol, RecvFlags, SocketFlags, SocketType, bind, netlink, recv,
        socket_with,
    },
};
use tokio::io::unix::AsyncFd;

/// Other programs change routing in bursts, such as a network manager dropping every rule.
const SETTLE: Duration = Duration::from_millis(500);

// RTNLGRP_LINK, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_ROUTE and RTNLGRP_IPV6_RULE.
const ROUTING_GROUPS: u32 = 1 | 1 << 6 | 1 << 7 | 1 << 10 | 1 << 18;
// NFNLGRP_NFTABLES.
const NFTABLES_GROUPS: u32 = 1 << 6;

/// Kernel notifications that say something changed, without looking at what it was.
pub(super) struct Changes(AsyncFd<OwnedFd>);

impl Changes {
    pub(super) fn routing() -> io::Result<Self> {
        // NETLINK_ROUTE is protocol zero.
        Self::open(None, ROUTING_GROUPS)
    }

    pub(super) fn nftables() -> io::Result<Self> {
        Self::open(Some(netlink::NETFILTER), NFTABLES_GROUPS)
    }

    fn open(protocol: Option<Protocol>, groups: u32) -> io::Result<Self> {
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            protocol,
        )?;
        bind(&socket, &netlink::SocketAddrNetlink::new(0, groups))?;
        // The descriptor is owned and stays inside the `AsyncFd` until both are dropped.
        Ok(Self(unsafe { AsyncFd::register(socket) }?))
    }

    /// The socket is nonblocking. Leave pending updates for the next call to settled.
    pub(super) fn pending(&self) -> io::Result<bool> {
        match recv(self.0.get_ref(), &mut [0; 1][..], RecvFlags::PEEK) {
            Ok(_) | Err(Errno::NOBUFS | Errno::INTR) => Ok(true),
            Err(Errno::AGAIN) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Waits for a burst of changes to pass. Cancelling keeps the changes for the next call.
    pub(super) async fn settled(&self) -> io::Result<()> {
        self.0.readable().await?.retain_ready();
        tokio::time::sleep(SETTLE).await;
        let mut ready = self.0.readable().await?;
        loop {
            match recv(self.0.get_ref(), &mut [0; 32][..], RecvFlags::empty()) {
                // The kernel reports dropped notifications as ENOBUFS.
                Ok(_) | Err(Errno::NOBUFS | Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    ready.clear_ready();
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}
