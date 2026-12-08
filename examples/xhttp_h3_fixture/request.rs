use std::{collections::BTreeMap, io, net::SocketAddr, sync::Arc};

use hyper::{
    Request,
    body::{Buf, Bytes},
};
use quinn::{ClientConfig, Endpoint, crypto::rustls::QuicClientConfig};
use serde::{Deserialize, Serialize};
use tokio_rustls::rustls::{
    ClientConfig as TlsClientConfig, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, pem::PemObject},
};

use super::Failure;

#[derive(Deserialize)]
struct Probe {
    method: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
}

#[derive(Serialize)]
struct Observed {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

pub(super) async fn run(endpoint: SocketAddr, authority: &str, name: &str) -> Result<(), Failure> {
    let probes: Vec<Probe> = serde_json::from_reader(io::stdin().lock())?;
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(authority)? {
        roots.add(certificate?)?;
    }
    let mut tls = TlsClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let socket = if endpoint.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let mut client = Endpoint::client(socket.parse()?)?;
    client.set_default_client_config(ClientConfig::new(Arc::new(QuicClientConfig::try_from(
        tls,
    )?)));
    let connection = client.connect(endpoint, name)?.await?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver = tokio::spawn(async move { driver.wait_idle().await });
    let mut results = Vec::with_capacity(probes.len());
    for probe in probes {
        let mut request = Request::builder()
            .method(probe.method.as_str())
            .uri(probe.url);
        for (header, value) in probe.headers {
            request = request.header(header, value);
        }
        let mut stream = sender.send_request(request.body(())?).await?;
        if !probe.body.is_empty() {
            stream.send_data(Bytes::from(probe.body)).await?;
        }
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        results.push(Observed {
            status: response.status().as_u16(),
            headers: response
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    Some((name.to_string(), value.to_str().ok()?.to_owned()))
                })
                .collect(),
            body: String::from_utf8(body)?,
        });
    }
    println!("{}", serde_json::to_string(&results)?);
    driver.abort();
    Ok(())
}
