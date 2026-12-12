//! Send each input byte array on a separate stream of one loopback JLS connection.
use std::{error::Error, io, sync::Arc, time::Duration};

use quinn_jls::{ClientConfig, Endpoint, crypto::rustls::QuicClientConfig, rustls};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [port, version, name, username, password] = args.as_slice() else {
        return Err("usage: shadowquic_fixture PORT VERSION SNI USER PASSWORD".into());
    };
    let requests: Vec<Vec<u8>> = serde_json::from_reader(io::stdin())?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // The fixed JLS listener requires its preferred key share in the first hello.
    let hybrid = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    provider
        .kx_groups
        .retain(|group| group.name() != hybrid.name());
    provider.kx_groups.insert(0, hybrid);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = rustls::jls::JlsClientConfig::new(password, username);
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version.parse()?);
    let endpoint = Endpoint::client(([127, 0, 0, 1], 0).into())?;
    let remote = ([127, 0, 0, 1], port.parse::<u16>()?).into();
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect_with(config, remote, name)?,
    )
    .await??;
    if connection.is_jls() != Some(true) {
        return Err("JLS handshake failed".into());
    }
    let mut responses = Vec::new();
    for request in requests {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&request).await?;
        send.finish()?;
        responses.push(timeout(Duration::from_secs(3), recv.read_to_end(4096)).await??);
    }
    serde_json::to_writer(io::stdout(), &responses)?;
    connection.close(0u32.into(), b"");
    Ok(())
}
