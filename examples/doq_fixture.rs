use std::{
    error::Error,
    io::{self, Write},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use quinn::{Endpoint, VarInt, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

type Failure = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [bind, upstream, certificate, key, rest @ ..] = args.as_slice() else {
        return Err("usage: doq_fixture BIND UPSTREAM CERTIFICATE KEY [close-after-first]".into());
    };
    let close_after_first = match rest {
        [] => false,
        [mode] if mode == "close-after-first" => true,
        _ => return Err("invalid DoQ fixture mode".into()),
    };
    let certificates =
        CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certificates, key)?;
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let quic = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let upstream: SocketAddr = upstream.parse()?;
    let endpoint = Endpoint::server(quic, bind.parse()?)?;
    println!("{}", endpoint.local_addr()?);
    io::stdout().flush()?;
    let closed_once = Arc::new(AtomicBool::new(false));
    while let Some(incoming) = endpoint.accept().await {
        let closed_once = Arc::clone(&closed_once);
        tokio::spawn(async move {
            if let Err(error) =
                serve_connection(incoming, upstream, close_after_first, closed_once).await
            {
                eprintln!("doq-error:{error}");
            }
        });
    }
    Ok(())
}

async fn serve_connection(
    incoming: quinn::Incoming,
    upstream: SocketAddr,
    close_after_first: bool,
    closed_once: Arc<AtomicBool>,
) -> Result<(), Failure> {
    let connection = incoming.await?;
    eprintln!("doq-connect");
    let should_close = close_after_first && !closed_once.swap(true, Ordering::SeqCst);
    loop {
        let (mut send, mut receive) = match connection.accept_bi().await {
            Ok(stream) => stream,
            Err(_) => return Ok(()),
        };
        let close_now = should_close;
        let conn = connection.clone();
        tokio::spawn(async move {
            let _ = handle_stream(&mut send, &mut receive, upstream).await;
            if close_now {
                let _ = send.stopped().await;
                conn.close(VarInt::from_u32(0), b"");
            }
        });
        if should_close {
            return Ok(());
        }
    }
}

async fn handle_stream(
    send: &mut quinn::SendStream,
    receive: &mut quinn::RecvStream,
    upstream: SocketAddr,
) -> io::Result<()> {
    let mut length = [0u8; 2];
    receive
        .read_exact(&mut length)
        .await
        .map_err(io::Error::other)?;
    let size = usize::from(u16::from_be_bytes(length));
    let mut query = vec![0u8; size];
    receive
        .read_exact(&mut query)
        .await
        .map_err(io::Error::other)?;
    if receive
        .read(&mut [0; 1])
        .await
        .map_err(io::Error::other)?
        .is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected trailing DoQ request data",
        ));
    }
    if query.len() >= 2 {
        let id = u16::from_be_bytes([query[0], query[1]]);
        eprintln!("doq-query-id:{id}");
    }
    let mut backend = TcpStream::connect(upstream).await?;
    backend.write_all(&length).await?;
    backend.write_all(&query).await?;
    let mut reply_length = [0u8; 2];
    backend.read_exact(&mut reply_length).await?;
    let reply_size = usize::from(u16::from_be_bytes(reply_length));
    let mut reply = vec![0u8; reply_size];
    backend.read_exact(&mut reply).await?;
    send.write_all(&reply_length)
        .await
        .map_err(io::Error::other)?;
    send.write_all(&reply).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    Ok(())
}
