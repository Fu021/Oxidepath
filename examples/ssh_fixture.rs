//! 仅用于回环测试。使用一次性密钥，认证后原样回显 direct-tcpip 数据。
use russh::{
    Channel,
    keys::{Algorithm, PrivateKey, PublicKey, ssh_key::LineEnding},
    server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey},
};
use std::{fs::OpenOptions, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpListener};

struct Echo(Arc<PublicKey>);

impl server::Handler for Echo {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "fixture"
            && *key.algorithm == self.0.algorithm()
            && key.public_key.key_data() == self.0.key_data()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        _port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // 只在通道内回显，不拨出网络连接。
        if host == "127.0.0.1" {
            reply.accept().await;
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(channel.into_stream());
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let algorithm = match std::env::args().nth(1).as_deref() {
        None => Algorithm::MlDsa44Ed25519,
        Some("--ed25519") => Algorithm::Ed25519,
        _ => return Err("usage: ssh_fixture [--ed25519]".into()),
    };
    let host = PrivateKey::random(&mut rand10::rng(), algorithm.clone())?;
    let user = PrivateKey::random(&mut rand10::rng(), algorithm)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    user.write_openssh(&mut options.open("user.key")?, LineEnding::LF)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let allowed = Arc::new(user.public_key().clone());
    println!(
        "{}",
        serde_json::json!({
            "port":listener.local_addr()?.port(),
            "host":host.public_key().to_openssh()?,
            "mismatch":allowed.to_openssh()?,
        })
    );
    let config = Arc::new(server::Config {
        keys: vec![host],
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    loop {
        let (socket, _) = listener.accept().await?;
        let config = config.clone();
        let handler = Echo(allowed.clone());
        tokio::spawn(async move {
            if let Ok(run) = server::run_stream(config, socket, handler).await {
                let _ = run.await;
            }
        });
    }
}
