use std::{io, net::IpAddr};

use socket2::{SockRef, Type};

use super::{Route, interface_networks};

pub(super) fn uses_mark() -> bool {
    false
}

pub(super) fn mark(_: &SockRef<'_>, _: u32) -> io::Result<()> {
    Ok(())
}

/// These systems cannot tie a socket to a device, so like mihomo it leaves from an address of the
/// device instead. UDP sockets are already bound by [`super::udp_address`].
pub(super) fn bind(socket: &SockRef<'_>, address: IpAddr, name: &str) -> io::Result<()> {
    let local = local_address(name, address)?;
    if socket.r#type()? == Type::STREAM {
        socket.bind(&std::net::SocketAddr::new(local, 0).into())?;
    }
    Ok(())
}

/// The address of the device in the network of the target, or else its first global one.
pub(super) fn local_address(name: &str, target: IpAddr) -> io::Result<IpAddr> {
    let networks = interface_networks()
        .into_iter()
        .filter(|(device, network)| device == name && network.addr().is_ipv6() == target.is_ipv6())
        .map(|(_, network)| network)
        .collect::<Vec<_>>();
    let link_local = |address| match address {
        IpAddr::V4(address) => std::net::Ipv4Addr::is_link_local(&address),
        IpAddr::V6(address) => std::net::Ipv6Addr::is_unicast_link_local(&address),
    };
    networks
        .iter()
        .find(|network| network.contains(&target))
        .or_else(|| networks.iter().find(|network| !link_local(network.addr())))
        .map(|network| network.addr())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no usable address on interface {name}"),
            )
        })
}

pub(super) fn routes(_: &str) -> io::Result<Vec<Route>> {
    Err(io::ErrorKind::Unsupported.into())
}
