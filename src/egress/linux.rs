use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use ipnet::IpNet;
use socket2::SockRef;

use super::{Route, default_mark};
use crate::netlink::{self, Family, MAIN_TABLE};

static ROUTING_MARK: AtomicU32 = AtomicU32::new(0);

// 每次安装都独立登记。多个监听器可用相同的标记，也可能按任意顺序退出。
// 拨号路径只读原子变量，不需要持锁。
static ACTIVE_MARKS: Mutex<Vec<Arc<u32>>> = Mutex::new(Vec::new());

pub(crate) struct RoutingMark(Arc<u32>);

impl RoutingMark {
    pub(crate) fn new(mark: u32) -> Self {
        let entry = Arc::new(mark);
        let mut active = ACTIVE_MARKS.lock().unwrap();
        active.push(Arc::clone(&entry));
        ROUTING_MARK.store(mark, Ordering::Relaxed);
        Self(entry)
    }
}

impl Drop for RoutingMark {
    fn drop(&mut self) {
        let mut active = ACTIVE_MARKS.lock().unwrap();
        active.retain(|entry| !Arc::ptr_eq(entry, &self.0));
        let mark = active.last().map_or(0, |mark| **mark);
        ROUTING_MARK.store(mark, Ordering::Relaxed);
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
    let table = if cfg!(target_os = "android") {
        match netlink::android_network()?.table {
            Some(table) => table,
            None => return Ok(Vec::new()),
        }
    } else {
        MAIN_TABLE
    };
    let mut routes = Vec::new();
    for family in [Family::V4, Family::V6] {
        for route in netlink::routes(family)? {
            if route.table != table || !route.usable {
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
    // The table of a VPN may only hold parts of the address space. Like mihomo, use its interface
    // for everything.
    if cfg!(target_os = "android")
        && routes.iter().all(|route| route.network.prefix_len() != 0)
        && let Some(device) = routes.first().map(|route| Arc::clone(&route.device))
    {
        routes.push(Route {
            network: IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
            device,
            metric: 0,
        });
    }
    Ok(routes)
}
