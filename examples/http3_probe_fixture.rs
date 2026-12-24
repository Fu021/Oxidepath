//! 向 HTTP/3 服务端发送指定字节的 QUIC 客户端，供兼容性用例观测服务端对异常输入的反应。
//!
//! 标准输入是一组场景，每个场景独占一条连接，由若干步骤组成：
//! `{"open": "uni"|"bi", "data": 十六进制, "end": "fin"|重置码|null}` 打开一条流并写入，
//! `{"stream": 序号, "data": …, "end": …}` 继续写此前打开的流，
//! `{"datagram": 十六进制}` 发送数据报，`{"wait": 毫秒}` 等待。
//! 步骤做完后等待一段时间，输出连接的关闭原因、服务端单向流的内容和各请求流的结局。

use std::{
    error::Error,
    io::Read,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{StreamExt, TryStreamExt, stream};
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, ReadError, RecvStream, SendStream, VarInt,
    crypto::rustls::QuicClientConfig,
};
use serde_json::{Value, json};
use tokio_rustls::rustls::{
    self, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

type Failure = Box<dyn Error + Send + Sync>;

/// 最后一步之后留给服务端反应的时间。
const QUIET: Duration = Duration::from_millis(400);

/// 同时进行的场景数，过多时服务端会丢弃新连接。
const PARALLEL: usize = 12;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [address, name] = args.as_slice() else {
        return Err("usage: http3_probe_fixture ADDRESS SERVER_NAME < SCENARIOS".into());
    };
    let address: SocketAddr = address.parse()?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let scenarios: Vec<Vec<Value>> = serde_json::from_str(&input)?;
    let mut tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let observations = scenarios.into_iter().map(|steps| {
        let config = config.clone();
        async move {
            let endpoint = Endpoint::client(SocketAddr::new(address.ip(), 0))?;
            let connection = endpoint.connect_with(config, address, name)?.await?;
            let observed = run(connection, steps).await;
            endpoint.wait_idle().await;
            observed
        }
    });
    let observations: Vec<_> = stream::iter(observations)
        .buffered(PARALLEL)
        .try_collect()
        .await?;
    println!("{}", Value::Array(observations));
    Ok(())
}

async fn run(connection: Connection, steps: Vec<Value>) -> Result<Value, Failure> {
    let incoming = Arc::new(Mutex::new(Vec::new()));
    let accept = tokio::spawn({
        let connection = connection.clone();
        let incoming = Arc::clone(&incoming);
        async move {
            while let Ok(stream) = connection.accept_uni().await {
                let record = Arc::new(Mutex::new(json!({"data": "", "end": null})));
                incoming.lock().unwrap().push(Arc::clone(&record));
                tokio::spawn(collect(stream, record));
            }
        }
    });
    let mut streams: Vec<(SendStream, Option<Arc<Mutex<Value>>>)> = Vec::new();
    for step in &steps {
        if let Some(wait) = step["wait"].as_u64() {
            tokio::time::sleep(Duration::from_millis(wait)).await;
        } else if let Some(data) = step["datagram"].as_str() {
            let _ = connection.send_datagram(hex::decode(data)?.into());
        } else {
            let index = match step["open"].as_str() {
                Some(kind) => {
                    let opened = if kind == "bi" {
                        connection.open_bi().await.map(|(send, receive)| {
                            let record = Arc::new(Mutex::new(json!({"data": "", "end": null})));
                            tokio::spawn(collect(receive, Arc::clone(&record)));
                            (send, Some(record))
                        })
                    } else {
                        connection.open_uni().await.map(|send| (send, None))
                    };
                    match opened {
                        Ok(stream) => streams.push(stream),
                        Err(_) => break,
                    }
                    streams.len() - 1
                }
                None => step["stream"].as_u64().ok_or("missing stream")? as usize,
            };
            let send = &mut streams[index].0;
            let data = hex::decode(step["data"].as_str().unwrap_or_default())?;
            let _ = send.write_all(&data).await;
            match &step["end"] {
                Value::Null => {}
                Value::Number(code) => {
                    let code = code.as_u64().ok_or("invalid reset code")?;
                    let _ = send.reset(VarInt::from_u64(code)?);
                }
                _ => {
                    let _ = send.finish();
                }
            }
        }
    }
    let _ = tokio::time::timeout(QUIET, connection.closed()).await;
    let mut observed = Vec::new();
    for (send, record) in &mut streams {
        let stopped = match tokio::time::timeout(Duration::from_millis(1), send.stopped()).await {
            Ok(Ok(Some(code))) => json!(code.into_inner()),
            _ => Value::Null,
        };
        let mut result = json!({"stopped": stopped});
        if let Some(record) = record {
            result["reply"] = record.lock().unwrap().clone();
        }
        observed.push(result);
    }
    let closed = connection.close_reason().map(|reason| match reason {
        ConnectionError::ApplicationClosed(close) => json!([
            "application",
            close.error_code.into_inner(),
            String::from_utf8_lossy(&close.reason)
        ]),
        ConnectionError::ConnectionClosed(close) => json!([
            "transport",
            u64::from(close.error_code),
            String::from_utf8_lossy(&close.reason)
        ]),
        other => json!(["local", other.to_string()]),
    });
    let incoming: Vec<_> = incoming
        .lock()
        .unwrap()
        .iter()
        .map(|record| record.lock().unwrap().clone())
        .collect();
    accept.abort();
    connection.close(0u32.into(), b"");
    Ok(json!({"closed": closed, "server": incoming, "streams": observed}))
}

async fn collect(mut stream: RecvStream, record: Arc<Mutex<Value>>) {
    let mut data = Vec::new();
    loop {
        let end = match stream.read_chunk(1 << 16, true).await {
            Ok(Some(chunk)) => {
                data.extend_from_slice(&chunk.bytes);
                record.lock().unwrap()["data"] = json!(hex::encode(&data));
                continue;
            }
            Ok(None) => json!("fin"),
            Err(ReadError::Reset(code)) => json!(code.into_inner()),
            Err(_) => return,
        };
        record.lock().unwrap()["end"] = end;
        return;
    }
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
