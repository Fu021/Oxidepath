use std::{error::Error, io, net::SocketAddr, sync::Arc};

use futures_util::stream;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response,
    body::{Buf, Bytes, Frame},
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

#[path = "xhttp_h3_fixture/request.rs"]
mod request;
#[path = "xhttp_h3_fixture/transport_parameters.rs"]
mod transport_parameters;

type Failure = Box<dyn Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, io::Error>;
type Http3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

#[derive(Clone, Copy)]
enum Requests {
    Any,
    Upload,
    Download,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, endpoint, authority, name] = args.as_slice()
        && flag == "--request"
    {
        return request::run(endpoint.parse()?, authority, name).await;
    }
    let [bind, upstream, certificate, key, rest @ ..] = args.as_slice() else {
        return Err(
            "usage: xhttp_h3_fixture BIND UPSTREAM CERTIFICATE KEY [upload|download|transport-parameters|http2]".into(),
        );
    };
    let certificates =
        CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certificates, key)?;
    if matches!(rest, [role] if role == "http2") {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        return serve_http2(
            bind.parse()?,
            upstream.parse()?,
            TlsAcceptor::from(Arc::new(tls)),
        )
        .await;
    }
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let requests = match rest {
        [] => Requests::Any,
        [role] if role == "upload" => Requests::Upload,
        [role] if role == "download" => Requests::Download,
        [role] if role == "transport-parameters" => {
            return transport_parameters::observe(bind.parse()?, quic);
        }
        _ => return Err("invalid XHTTP HTTP/3 fixture role".into()),
    };
    let upstream: SocketAddr = upstream.parse()?;
    let endpoint = Endpoint::server(quic, bind.parse()?)?;
    println!("{}", endpoint.local_addr()?);
    while let Some(incoming) = endpoint.accept().await {
        eprintln!("xhttp-h3-accept");
        tokio::spawn(async move {
            if let Err(error) = receive(incoming, upstream, requests).await {
                eprintln!("{error}");
            }
        });
    }
    Ok(())
}

async fn receive(
    incoming: quinn::Incoming,
    upstream: SocketAddr,
    requests: Requests,
) -> Result<(), Failure> {
    let quic = incoming.await?;
    let mut connection = h3::server::Connection::new(h3_quinn::Connection::new(quic)).await?;
    while let Some(request) = connection.accept().await? {
        tokio::spawn(async move {
            let result = async {
                let (request, mut stream) = request.resolve_request().await?;
                let allowed = match requests {
                    Requests::Any => true,
                    Requests::Upload => request.method() != Method::GET,
                    Requests::Download => request.method() == Method::GET,
                };
                if !allowed {
                    stream
                        .send_response(Response::builder().status(405).body(())?)
                        .await?;
                    stream.finish().await?;
                    return Ok(());
                }
                forward(request, stream, upstream).await
            }
            .await;
            if let Err(error) = result {
                eprintln!("{error}");
            }
        });
    }
    Ok(())
}

async fn forward(
    request: Request<()>,
    stream: Http3Stream,
    upstream: SocketAddr,
) -> Result<(), Failure> {
    let (parts, ()) = request.into_parts();
    let (mut send, receive) = stream.split();
    let body: Body = if parts.method == Method::GET {
        Empty::new().map_err(|error| match error {}).boxed_unsync()
    } else {
        StreamBody::new(stream::try_unfold(receive, |mut receive| async move {
            let data = receive
                .recv_data()
                .await
                .map_err(io::Error::other)?
                .map(|mut data| Frame::data(data.copy_to_bytes(data.remaining())));
            Ok(data.map(|data| (data, receive)))
        }))
        .boxed_unsync()
    };
    let (headers, mut body) = relay(parts, body, upstream).await?.into_parts();
    send.send_response(Response::from_parts(headers, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            send.send_data(data).await?;
        }
    }
    send.finish().await?;
    Ok(())
}

/// 双向流式反代，用于验证同一 HTTP 隧道经 HTTP/2 或 HTTP/3 入口的互通。
async fn relay(
    mut parts: hyper::http::request::Parts,
    body: Body,
    upstream: SocketAddr,
) -> Result<Response<hyper::body::Incoming>, Failure> {
    if let Some(authority) = parts.uri.authority() {
        parts
            .headers
            .insert(header::HOST, HeaderValue::from_str(authority.as_str())?);
    }
    let uri = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    parts.uri = uri.parse()?;
    parts.version = hyper::Version::HTTP_11;
    let socket = TcpStream::connect(upstream).await?;
    let (mut client, connection) = http1::handshake(TokioIo::new(socket)).await?;
    tokio::spawn(connection);
    let response = client
        .send_request(Request::from_parts(parts, body))
        .await?;
    let (mut headers, body) = response.into_parts();
    headers.headers.remove(header::TRANSFER_ENCODING);
    headers.headers.remove(header::CONNECTION);
    Ok(Response::from_parts(headers, body))
}

async fn serve_http2(
    bind: SocketAddr,
    upstream: SocketAddr,
    acceptor: TlsAcceptor,
) -> Result<(), Failure> {
    let listener = TcpListener::bind(bind).await?;
    println!("{}", listener.local_addr()?);
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(stream).await else {
                return;
            };
            if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                return;
            }
            let service = hyper::service::service_fn(
                move |request: Request<hyper::body::Incoming>| async move {
                    let (parts, body) = request.into_parts();
                    relay(
                        parts,
                        body.map_err(io::Error::other).boxed_unsync(),
                        upstream,
                    )
                    .await
                    .map_err(io::Error::other)
                },
            );
            if let Err(error) = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("HTTP/2 fixture: {error}");
            }
        });
    }
}
