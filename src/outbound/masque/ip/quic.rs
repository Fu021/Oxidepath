//! QUIC datagrams and the HTTP/3 control exchange for CONNECT-IP.

use std::{io, net::IpAddr, sync::Arc};

use hyper::body::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendDatagramError, SendStream};
use tokio::task::JoinHandle;

use super::{IpPacketReceiver, IpPacketSender, Masque, deliver, prepare_packet};
use crate::{config::Config, dns::Resolver, outbound::http3_connect, tunnel::ip_tcp::too_big};

const H3_DATAGRAM: u64 = 0x33;
const LEGACY_H3_DATAGRAM: u64 = 0x276;
const ROUTE_ADVERTISEMENT: u8 = 3;

pub(super) struct Carrier {
    _endpoint: Endpoint,
    connection: Connection,
    _control: SendStream,
    request: (SendStream, RecvStream),
    driver: JoinHandle<()>,
    datagram_prefix: Vec<u8>,
    quarter_stream_id: u64,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(0u32.into(), b"");
    }
}

pub(super) async fn connect(
    proxy: &Masque,
    uri: &url::Url,
    quic: &quinn::ClientConfig,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<(Carrier, IpAddr)> {
    let (endpoint, connection, remote) = proxy.dial_quic(quic, config, resolver).await?;
    let mut control = connection.open_uni().await.map_err(io::Error::other)?;
    let mut settings = vec![H3_DATAGRAM as u8, 1];
    http3_connect::encode_varint(&mut settings, LEGACY_H3_DATAGRAM);
    settings.push(1);
    http3_connect::write_frame(&mut control, 4, &settings, &[0]).await?;
    let peer_control = accept_settings(&connection).await?;
    let mut request = http3_connect::connect_ip(&connection, uri).await?;
    let status = http3_connect::read_response(&mut request.1).await?;
    if status != 200 {
        return Err(io::Error::other(format!(
            "CONNECT-IP returned HTTP {status}"
        )));
    }
    http3_connect::write_frame(&mut request.0, 0, &route_capsule(), &[]).await?;
    let quarter_stream_id = request.0.id().index();
    let mut datagram_prefix = Vec::new();
    http3_connect::encode_varint(&mut datagram_prefix, quarter_stream_id);
    datagram_prefix.push(0); // CONNECT-IP context ID for complete IP packets.
    let driver = tokio::spawn(drain_control(connection.clone(), peer_control));
    Ok((
        Carrier {
            _endpoint: endpoint,
            connection,
            _control: control,
            request,
            driver,
            datagram_prefix,
            quarter_stream_id,
        },
        remote,
    ))
}

async fn accept_settings(connection: &Connection) -> io::Result<RecvStream> {
    loop {
        let mut stream = connection.accept_uni().await.map_err(io::Error::other)?;
        if http3_connect::read_varint(&mut stream).await? != Some(0) {
            tokio::spawn(drain(stream));
            continue;
        }
        if http3_connect::read_varint(&mut stream).await? != Some(4) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing HTTP/3 SETTINGS",
            ));
        }
        let length = http3_connect::read_varint(&mut stream)
            .await?
            .filter(|length| *length <= 65_535)
            .ok_or(io::ErrorKind::InvalidData)? as usize;
        let mut settings = vec![0; length];
        stream
            .read_exact(&mut settings)
            .await
            .map_err(io::Error::other)?;
        let mut settings = settings.as_slice();
        let mut datagrams = false;
        while !settings.is_empty() {
            let kind = take_varint(&mut settings).ok_or(io::ErrorKind::InvalidData)?;
            let value = take_varint(&mut settings).ok_or(io::ErrorKind::InvalidData)?;
            datagrams |= kind == H3_DATAGRAM && value == 1;
        }
        if datagrams {
            return Ok(stream);
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTP/3 peer does not enable datagrams",
        ));
    }
}

async fn drain_control(connection: Connection, mut control: RecvStream) {
    let incoming = async {
        while let Ok(stream) = connection.accept_uni().await {
            tokio::spawn(drain(stream));
        }
    };
    let mut sink = tokio::io::sink();
    tokio::select! {
        () = incoming => {}
        _ = tokio::io::copy(&mut control, &mut sink) => {
            connection.close(0x104u32.into(), b"");
        }
    }
}

async fn drain(mut stream: RecvStream) {
    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
}

fn route_capsule() -> Vec<u8> {
    // RFC 9484: each advertised range starts with its IP version and ends
    // with the allowed IP protocol. Zero permits any protocol.
    let mut capsule = vec![ROUTE_ADVERTISEMENT, 44];
    for (version, length) in [(4, 4), (6, 16)] {
        capsule.push(version);
        capsule.resize(capsule.len() + length, 0);
        capsule.resize(capsule.len() + length, 255);
        capsule.push(0);
    }
    capsule
}

fn take_varint(input: &mut &[u8]) -> Option<u64> {
    let first = *input.first()?;
    let (bytes, rest) = input.split_at_checked(1 << (first >> 6))?;
    *input = rest;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

impl Carrier {
    pub(super) async fn transfer(
        mut self,
        inputs: &[IpPacketSender],
        mut packets: IpPacketReceiver,
    ) -> io::Result<()> {
        let incoming = async {
            loop {
                let packet = self
                    .connection
                    .read_datagram()
                    .await
                    .map_err(io::Error::other)?;
                let mut body = packet.as_ref();
                if take_varint(&mut body) == Some(self.quarter_stream_id)
                    && take_varint(&mut body) == Some(0)
                {
                    deliver(inputs, body.to_vec());
                }
            }
        };
        let outgoing = async {
            while let Some(mut body) = packets.recv().await {
                if !prepare_packet(&mut body) {
                    continue;
                }
                let mut packet = Vec::with_capacity(self.datagram_prefix.len() + body.len());
                packet.extend_from_slice(&self.datagram_prefix);
                packet.extend_from_slice(&body);
                match self
                    .connection
                    .send_datagram_wait(Bytes::from(packet))
                    .await
                {
                    Ok(()) => {}
                    Err(SendDatagramError::TooLarge) => {
                        // Until path MTU discovery finds more room, have TCP
                        // send what fits. IPv6 packets never shrink below 1280.
                        let room = self
                            .connection
                            .max_datagram_size()
                            .unwrap_or(0)
                            .saturating_sub(self.datagram_prefix.len());
                        if let Some(reply) = too_big(&body, room) {
                            deliver(inputs, reply);
                        }
                    }
                    Err(error) => return Err(io::Error::other(error)),
                }
            }
            Ok(())
        };
        // Client addresses come from the configuration. The request stream
        // remains open to carry control capsules for the lifetime of the tunnel.
        let mut sink = tokio::io::sink();
        let request = tokio::io::copy(&mut self.request.1, &mut sink);
        tokio::select! {
            result = incoming => result,
            result = outgoing => result,
            result = request => result.map(|_| ()),
        }
    }
}
