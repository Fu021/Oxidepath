use std::io;

use socket2::{Domain, Socket, Type};

#[derive(Clone, Copy, Default)]
pub(crate) struct TcpOptions {
    pub fast_open: bool,
    pub multipath: bool,
}

impl TcpOptions {
    pub(crate) fn socket(self, domain: Domain, kind: Type) -> io::Result<Socket> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if kind == Type::STREAM {
            let socket = crate::egress::tcp_socket(domain, self.multipath)?;
            if self.fast_open {
                enable_fast_open(&socket)?;
            }
            return Ok(socket);
        }

        Socket::new(domain, kind, None)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_fast_open(socket: &Socket) -> io::Result<()> {
    let queue = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|value| value.trim().parse::<libc::c_int>().ok())
        .unwrap_or(libc::SOMAXCONN);
    crate::egress::set_tcp_option(socket2::SockRef::from(socket), libc::TCP_FASTOPEN, queue)
}
