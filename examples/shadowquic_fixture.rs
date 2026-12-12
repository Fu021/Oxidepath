//! Loopback JLS peer for raw ShadowQUIC extension requests and responses.
use std::{error::Error, io, sync::Arc, time::Duration};

use quinn_jls::{ClientConfig, Endpoint, crypto::rustls::QuicClientConfig, rustls};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, name, username, password, response] = args.as_slice()
        && mode == "record"
    {
        return record(name, username, password, response).await;
    }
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

async fn record(
    name: &str,
    username: &str,
    password: &str,
    response: &str,
) -> Result<(), Box<dyn Error>> {
    use quinn_jls::{ServerConfig, crypto::rustls::QuicServerConfig};
    use std::io::Write;
    use tokio::io::AsyncReadExt;

    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![pair.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = Arc::new(rustls::jls::JlsServerConfig {
        enable: true,
        users: vec![rustls::jls::JlsUser::new(password, username)],
        upstream_sni: Some(name.into()),
        ..Default::default()
    });
    let config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into())?;
    println!("{}", endpoint.local_addr()?.port());
    io::stdout().flush()?;
    let connection = timeout(Duration::from_secs(8), endpoint.accept())
        .await?
        .ok_or("closed")?
        .await?;
    if connection.jls_chosen_user().as_deref() != Some(username) {
        return Err("unexpected JLS user".into());
    }
    let response: Vec<u8> = serde_json::from_str(response)?;
    let mut extensions = Vec::new();
    while let Ok(stream) = timeout(Duration::from_millis(750), connection.accept_bi()).await {
        let (mut send, mut recv) = stream?;
        match recv.read_u8().await? {
            1 => {
                // The test client connects to an IPv4 target and sends four bytes.
                let mut packet = [0; 11];
                recv.read_exact(&mut packet).await?;
                if packet[0] != 1 {
                    return Err("expected IPv4".into());
                }
                send.write_all(&packet[7..]).await?;
            }
            0xff => {
                let mut packet = [0; 20];
                recv.read_exact(&mut packet).await?;
                extensions.push(packet);
                send.write_all(&response).await?;
            }
            _ => return Err("unexpected command".into()),
        }
        send.finish()?;
    }
    println!("{}", serde_json::to_string(&extensions)?);
    connection.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    Ok(())
}
