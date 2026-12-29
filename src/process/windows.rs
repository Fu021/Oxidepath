use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
};

use super::Owner;
use crate::{egress::check, logging::go_errno, tunnel::Network};

const ESTABLISHED: u32 = 5;

/// Where a row of a socket table keeps its fields.
struct Layout {
    size: usize,
    port: usize,
    address: usize,
    pid: usize,
    state: Option<usize>,
}

impl Layout {
    fn new(network: Network, ipv4: bool) -> Self {
        let (size, port, address, pid, state) = match (network, ipv4) {
            (Network::Tcp, true) => (24, 8, 4, 20, Some(0)),
            (Network::Tcp, false) => (56, 20, 0, 52, Some(48)),
            (Network::Udp, true) => (12, 4, 0, 8, None),
            (Network::Udp, false) => (28, 20, 0, 24, None),
        };
        Self {
            size,
            port,
            address,
            pid,
            state,
        }
    }

    fn search(
        &self,
        table: &[u8],
        ip: IpAddr,
        port: u16,
        listener: Option<SocketAddr>,
    ) -> Option<u32> {
        let number = |row: &[u8], offset: usize| {
            u32::from_ne_bytes(row[offset..offset + 4].try_into().unwrap())
        };
        let count = number(table, 0) as usize;
        table[4..]
            .chunks_exact(self.size)
            .take(count)
            .filter(|row| {
                self.state
                    .is_none_or(|state| number(row, state) == ESTABLISHED)
            })
            .filter(|row| u16::from_be_bytes([row[self.port], row[self.port + 1]]) == port)
            .filter(|row| {
                listener.is_none_or(|peer| {
                    // MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
                    if ip.is_ipv4() {
                        super::peer_matches(peer, &row[16..18], &row[12..16])
                    } else {
                        super::peer_matches(peer, &row[44..46], &row[24..40])
                    }
                })
            })
            .find(|row| {
                let bytes = &row[self.address..];
                let local = if ip.is_ipv4() {
                    IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).unwrap())
                } else {
                    IpAddr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap()).to_canonical()
                };
                // Windows binds a UDP socket to the unspecified address on its first send.
                local == ip || self.state.is_none() && local.is_unspecified()
            })
            .map(|row| number(row, self.pid))
    }
}

fn table(network: Network, ipv4: bool) -> io::Result<Vec<u8>> {
    let family = u32::from(if ipv4 { AF_INET } else { AF_INET6 });
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let mut size = buffer.len() as u32;
        // SAFETY: the buffer has `size` writable bytes. The rows are only read as bytes.
        let code = unsafe {
            let data = buffer.as_mut_ptr().cast();
            match network {
                Network::Tcp => GetExtendedTcpTable(
                    data,
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                ),
                Network::Udp => {
                    GetExtendedUdpTable(data, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
                }
            }
        };
        if code == ERROR_INSUFFICIENT_BUFFER {
            // Leave room for sockets opened in between.
            buffer.resize(size as usize + 4096, 0);
            continue;
        }
        check(code)?;
        return Ok(buffer);
    }
}

pub(super) fn find(
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
) -> Result<Owner, String> {
    let ip = source.ip().to_canonical();
    let table = table(network, ip.is_ipv4()).map_err(|error| go_errno(&error))?;
    let pid = Layout::new(network, ip.is_ipv4())
        .search(&table, ip, source.port(), listener)
        .ok_or("process not found")?;
    let path = match pid {
        0 => ":System Idle Process".to_owned(),
        4 => ":System".to_owned(),
        pid => executable(pid).map_err(|error| go_errno(&error))?,
    };
    Ok(Owner::at(path))
}

fn executable(pid: u32) -> io::Result<String> {
    let mut path = vec![0u16; 32 * 1024];
    let mut length = path.len() as u32;
    // SAFETY: the handle is closed once, and `length` is the size of the buffer.
    let found = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let found = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length);
        let error = io::Error::last_os_error();
        CloseHandle(process);
        if found == 0 { Err(error) } else { Ok(()) }
    };
    found?;
    Ok(String::from_utf16_lossy(&path[..length as usize]))
}
