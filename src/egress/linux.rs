use std::{
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use socket2::SockRef;

use super::{Route, default_mark};
use crate::netlink::{self, Family, MAIN_TABLE};

static ROUTING_MARK: AtomicU32 = AtomicU32::new(0);

pub(crate) struct RoutingMark;

impl RoutingMark {
    pub(crate) fn new(mark: u32) -> Self {
        ROUTING_MARK.store(mark, Ordering::Relaxed);
        Self
    }
}

impl Drop for RoutingMark {
    fn drop(&mut self) {
        ROUTING_MARK.store(0, Ordering::Relaxed);
    }
}

pub(super) fn uses_mark() -> bool {
    ROUTING_MARK.load(Ordering::Relaxed) != 0 || default_mark() != 0
}

pub(super) fn mark(socket: &SockRef<'_>, mark: u32) -> io::Result<()> {
    let mark = match (mark, ROUTING_MARK.load(Ordering::Relaxed)) {
        (0, 0) => default_mark(),
        (0, mark) | (mark, _) => mark,
    };
    if mark != 0 {
        socket.set_mark(mark)?;
    }
    Ok(())
}

pub(super) fn bind(socket: &SockRef<'_>, _: IpAddr, name: &str) -> io::Result<()> {
    socket.bind_device(Some(name.as_bytes()))
}

pub(super) fn routes(tun: &str) -> io::Result<Vec<Route>> {
    let mut routes = Vec::new();
    for family in [Family::V4, Family::V6] {
        for route in netlink::routes(family)? {
            if route.table != MAIN_TABLE || !route.usable {
                continue;
            }
            // A device may disappear between the two calls.
            let Some(device) = netlink::device_name(route.device) else {
                continue;
            };
            if device != tun && device != "lo" {
                routes.push(Route {
                    network: route.network,
                    device: Arc::from(device),
                    metric: route.metric,
                });
            }
        }
    }
    Ok(routes)
}
