use std::{error::Error, io, net::SocketAddr, sync::Arc};

use hyper::{Method, Response, body::Bytes};
use reqwest::Client;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

type Failure = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [upstream, certificate, key, bind @ ..] = args.as_slice() else {
        return Err("usage: doh_h2_fixture UPSTREAM CERTIFICATE KEY [ADDRESS]".into());
    };
    let bind = match bind {
        [] => "127.0.0.1:0",
        [address] => address.as_str(),
        _ => return Err("expected at most one listening address".into()),
    };
    let upstream: SocketAddr = upstream.parse()?;
    let certificates =
        CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    let private_key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(tls));
    let client = Client::builder().no_proxy().build()?;
    let listener = TcpListener::bind(bind).await?;
    println!("{}", listener.local_addr()?);
    loop {
        let (stream, _) = listener.accept().await?;
        let tls = tls.clone();
        let client = client.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(stream, tls, client, upstream).await {
                eprintln!("DoH HTTP/2 fixture: {error}");
            }
        });
    }
}

async fn serve(
    stream: TcpStream,
    tls: TlsAcceptor,
    client: Client,
    upstream: SocketAddr,
) -> Result<(), Failure> {
    let client_port = stream.peer_addr()?.port();
    let stream = tls.accept(stream).await?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err("DoH HTTP/2 fixture requires h2 ALPN".into());
    }
    let mut connection = h2::server::handshake(stream).await?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        let client = client.clone();
        tokio::spawn(async move {
            let result: Result<(), Failure> = async {
                let post = request.method() == Method::POST;
                if !post && request.method() != Method::GET {
                    respond.send_response(Response::builder().status(405).body(())?, true)?;
                    return Ok(());
                }
                let path = request.uri().path_and_query().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing DoH query path")
                })?;
                let mut relay = client
                    .request(request.method().clone(), format!("http://{upstream}{path}"))
                    .headers(request.headers().clone());
                if post {
                    // The loopback observer compares reuse of the incoming H2 session,
                    // independently of the relay's outgoing connection pool.
                    relay = relay.header("x-fixture-client-port", client_port);
                    if let Some(authority) = request.uri().authority() {
                        relay = relay.header("host", authority.as_str());
                    }
                    let mut source = request.into_body();
                    let mut message = Vec::new();
                    while let Some(chunk) = source.data().await {
                        let chunk = chunk?;
                        if message.len() + chunk.len() > usize::from(u16::MAX) {
                            return Err("oversized DoH message".into());
                        }
                        source.flow_control().release_capacity(chunk.len())?;
                        message.extend_from_slice(&chunk);
                    }
                    relay = relay.body(message);
                }
                let response = relay.send().await?;
                let mut head = Response::builder().status(response.status());
                if post && let Some(value) = response.headers().get("content-type") {
                    head = head.header("content-type", value);
                }
                let head = head.body(())?;
                let body: Bytes = response.bytes().await?;
                respond.send_response(head, false)?.send_data(body, true)?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                eprintln!("DoH HTTP/2 request: {error}");
            }
        });
    }
    Ok(())
}
