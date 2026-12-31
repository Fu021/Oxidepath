//! 仅用于回环测试。使用一次性密钥，认证后原样回显 direct-tcpip 数据。
use russh::{
    Channel, MethodKind, MethodSet,
    keys::{Algorithm, PrivateKey, PublicKey, ssh_key::LineEnding},
    server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey},
};
use std::{fs::OpenOptions, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpListener};

struct Echo {
    allowed: Arc<PublicKey>,
    methods: bool,
    first_factor: bool,
}

fn proceed(methods: &[MethodKind], partial_success: bool) -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(MethodSet::from(methods)),
        partial_success,
    }
}

impl Echo {
    // 仅记录协商顺序，不写用户名、密钥或口令。
    fn record(&self, method: &str) -> Result<(), russh::Error> {
        if self.methods {
            use std::io::Write;
            let mut log = OpenOptions::new()
                .create(true)
                .append(true)
                .open("methods")?;
            writeln!(log, "{method}")?;
        }
        Ok(())
    }
}

impl server::Handler for Echo {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        use MethodKind::*;
        if !self.methods {
            return Ok(Auth::reject());
        }
        self.record("none")?;
        Ok(match user {
            "guest" => Auth::Accept,
            "password" | "password-first" => proceed(&[Password], false),
            "either" | "fallback" => proceed(&[Password, PublicKey], false),
            "key-first" | "key" => proceed(&[PublicKey], false),
            _ => proceed(&[KeyboardInteractive], false),
        })
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.record("password")?;
        if !self.methods || password != "oxidepath-fixture" {
            return Ok(Auth::reject());
        }
        Ok(match user {
            "password" | "either" | "fallback" => Auth::Accept,
            "key-first" if self.first_factor => Auth::Accept,
            "password-first" => {
                self.first_factor = true;
                proceed(&[MethodKind::PublicKey], true)
            }
            _ => Auth::reject(),
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.record("publickey")?;
        if *key.algorithm != self.allowed.algorithm()
            || key.public_key.key_data() != self.allowed.key_data()
        {
            return Ok(Auth::reject());
        }
        match user {
            "fixture" if !self.methods => Ok(Auth::Accept),
            "key" | "either" if self.methods => Ok(Auth::Accept),
            "password-first" if self.methods && self.first_factor => Ok(Auth::Accept),
            "fallback" | "key-first" if self.methods => {
                self.first_factor = user == "key-first";
                Ok(proceed(&[MethodKind::Password], self.first_factor))
            }
            _ => Ok(Auth::reject()),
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
    let (algorithm, methods) = match std::env::args().nth(1).as_deref() {
        None => (Algorithm::MlDsa44Ed25519, false),
        Some("--ed25519") => (Algorithm::Ed25519, false),
        Some("--methods") => (Algorithm::Ed25519, true),
        _ => return Err("usage: ssh_fixture [--ed25519|--methods]".into()),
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
    let mut config = server::Config {
        keys: vec![host],
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    if methods {
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.auth_rejection_time = Duration::from_millis(10);
    }
    let config = Arc::new(config);
    loop {
        let (socket, _) = listener.accept().await?;
        let config = config.clone();
        let handler = Echo {
            allowed: allowed.clone(),
            methods,
            first_factor: false,
        };
        handler.record("")?;
        tokio::spawn(async move {
            if let Ok(run) = server::run_stream(config, socket, handler).await {
                let _ = run.await;
            }
        });
    }
}
