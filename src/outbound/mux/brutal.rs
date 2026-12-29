use std::{cell::RefCell, io};

use socket2::{SockRef, Socket};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    outbound::encode_socks_address,
    tunnel::{BoxedProxyStream, Target},
};

pub(crate) const EXCHANGE: &str = "_BrutalBwExchange";

#[derive(Clone, Copy)]
pub(crate) struct Rates {
    pub(super) send: u64,
    pub(super) receive: u64,
}

tokio::task_local! {
    pub(crate) static INBOUND: Socket;
    static OUTBOUND: RefCell<Option<Socket>>;
}

// Keep the TCP socket available across protocol wrapping for this dial only.
pub(crate) fn connected(stream: &TcpStream) {
    let _ = OUTBOUND.try_with(|slot| {
        slot.replace(SockRef::from(stream).try_clone().ok());
    });
}

pub(super) async fn capture<T>(
    dial: impl Future<Output = io::Result<T>>,
) -> io::Result<(T, Option<Socket>)> {
    OUTBOUND
        .scope(RefCell::new(None), async {
            let result = dial.await?;
            Ok((result, OUTBOUND.with(RefCell::take)))
        })
        .await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable(socket: &Socket, rate: u64) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
    rustix::net::sockopt::set_tcp_congestion(socket, "brutal").map_err(|error| {
        let error = io::Error::from(error);
        let message = match error.kind() {
            io::ErrorKind::NotFound => "no such file or directory".to_owned(),
            _ => error.to_string(),
        };
        format!("setsockopt IPPROTO_TCP TCP_CONGESTION brutal: {message}: please make sure you have installed the tcp-brutal kernel module")
    })?;
    let mut params = [0u8; 16];
    params[..8].copy_from_slice(&rate.to_ne_bytes());
    params[8..12].copy_from_slice(&20u32.to_ne_bytes());
    // Linux tcp_brutal reads { u64 rate, u32 cwnd_gain } during setsockopt.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            params.as_ptr().cast(),
            params.len() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(format!(
            "setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS: {}",
            io::Error::last_os_error()
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable(_socket: &Socket, _rate: u64) -> Result<(), String> {
    Err("TCP Brutal is only supported on Linux".into())
}

pub(crate) async fn respond(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    rates: Option<Rates>,
) -> io::Result<()> {
    let peer_receive = stream.read_u64().await?;
    let failure = if let Some(rates) = rates {
        match INBOUND.try_with(|socket| enable(socket, rates.send.min(peer_receive))) {
            Ok(Ok(())) => {
                stream.write_u8(1).await?;
                stream.write_u64(rates.receive).await?;
                return stream.flush().await;
            }
            Ok(Err(error)) => format!("enable TCP Brutal: {error}"),
            Err(_) => "enable TCP Brutal: brutal: nested multiplexing is not supported".to_owned(),
        }
    } else {
        "brutal is not enabled by the server".to_owned()
    };
    let mut response = vec![0];
    let mut size = failure.len();
    while size >= 128 {
        response.push(size as u8 | 128);
        size >>= 7;
    }
    response.push(size as u8);
    response.extend_from_slice(failure.as_bytes());
    stream.write_all(&response).await?;
    stream.flush().await
}

impl Rates {
    pub(super) async fn exchange(
        self,
        mut stream: BoxedProxyStream,
        socket: Option<Socket>,
    ) -> io::Result<()> {
        let mut request = vec![0, 0];
        encode_socks_address(
            &Target {
                host: EXCHANGE.into(),
                port: 0,
            },
            &mut request,
        )?;
        request.extend_from_slice(&self.receive.to_be_bytes());
        stream.write_all(&request).await?;
        stream.flush().await?;
        if stream.read_u8().await? != 0 || stream.read_u8().await? == 0 {
            return Err(remote_error(&mut stream).await?);
        }
        let peer_receive = stream.read_u64().await?;
        // The client keeps the negotiated session if the local module is absent.
        if let Some(socket) = socket {
            let _ = enable(&socket, self.send.min(peer_receive));
        }
        Ok(())
    }
}

async fn remote_error(stream: &mut BoxedProxyStream) -> io::Result<io::Error> {
    let mut length = 0;
    for shift in [0, 7, 14] {
        let byte = stream.read_u8().await?;
        length |= usize::from(byte & 127) << shift;
        if byte < 128 && length <= usize::from(u16::MAX) {
            let mut message = vec![0; length];
            stream.read_exact(&mut message).await?;
            return Ok(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "brutal exchange: remote error: {}",
                    String::from_utf8_lossy(&message)
                ),
            ));
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}
