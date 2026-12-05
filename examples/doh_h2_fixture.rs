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
    let [upstream, certificate, key] = args.as_slice() else {
        return Err("usage: doh_h2_fixture UPSTREAM CERTIFICATE KEY".into());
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
    let listener = TcpListener::bind("127.0.0.1:0").await?;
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
                if request.method() != Method::GET {
                    respond.send_response(Response::builder().status(405).body(())?, true)?;
                    return Ok(());
                }
                let path = request.uri().path_and_query().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing DoH query path")
                })?;
                let response = client
                    .get(format!("http://{upstream}{path}"))
                    .headers(request.headers().clone())
                    .send()
                    .await?;
                let head = Response::builder().status(response.status()).body(())?;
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
