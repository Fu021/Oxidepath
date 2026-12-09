use std::io;

use socket2::{Domain, Socket, Type};

#[derive(Clone, Copy, Default)]
pub(crate) struct TcpOptions {
    pub fast_open: bool,
    pub multipath: bool,
}

impl TcpOptions {
    pub(crate) fn socket(self, domain: Domain, kind: Type) -> io::Result<Socket> {
        #[cfg(target_os = "linux")]
        if kind == Type::STREAM {
            let multipath = self
                .multipath
                .then(|| {
                    Socket::new(
                        domain,
                        kind,
                        Some(socket2::Protocol::from(libc::IPPROTO_MPTCP)),
                    )
                    .ok()
                })
                .flatten();
            let socket = match multipath {
                Some(socket) => socket,
                None => Socket::new(domain, kind, None)?,
            };
            if self.fast_open {
                enable_fast_open(&socket)?;
            }
            return Ok(socket);
        }

        Socket::new(domain, kind, None)
    }
}

#[cfg(target_os = "linux")]
fn enable_fast_open(socket: &Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let queue = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|value| value.trim().parse::<libc::c_int>().ok())
        .unwrap_or(libc::SOMAXCONN);
    // The option value is a C integer borrowed only for this syscall.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const queue).cast(),
            std::mem::size_of_val(&queue) as libc::socklen_t,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    ) {
        Ok(())
    } else {
        Err(error)
    }
}
