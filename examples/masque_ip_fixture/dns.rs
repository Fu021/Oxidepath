use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, SOA},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};
use tokio_smoltcp::Net;

pub(super) async fn serve(
    net: &Net,
    local: IpAddr,
    services: &mut JoinSet<io::Result<()>>,
) -> io::Result<()> {
    let addr = SocketAddr::new(local, 15353);
    let socket = net.udp_bind(addr).await?;
    let mut listener = net.tcp_bind(addr).await?;
    services.spawn(async move {
        let mut buffer = vec![0; 65_535];
        loop {
            let (length, source) = socket.recv_from(&mut buffer).await?;
            if let Ok(reply) = answer(&buffer[..length], local, "udp") {
                socket.send_to(&reply, source).await?;
            }
        }
    });
    services.spawn(async move {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = streams.join_next() => {}
                result = listener.accept() => {
                    let (mut stream, _) = result?;
                    streams.spawn(async move {
                        while let Ok(length) = stream.read_u16().await {
                            let mut packet = vec![0; usize::from(length)];
                            stream.read_exact(&mut packet).await?;
                            let reply = answer(&packet, local, "tcp")?;
                            let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                            frame.extend_from_slice(&reply);
                            stream.write_all(&frame).await?;
                            stream.flush().await?;
                        }
                        Ok::<(), io::Error>(())
                    });
                }
            }
        }
    });
    Ok(())
}

fn answer(packet: &[u8], local: IpAddr, transport: &str) -> io::Result<Vec<u8>> {
    let mut message = Message::from_vec(packet).map_err(io::Error::other)?;
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    message.answers.clear();
    message.additionals.clear();
    message.edns = None;
    for question in &message.queries {
        let name = question.name.to_ascii();
        println!(
            "{}",
            serde_json::json!({
                "dns": name, "transport": transport, "type": question.query_type.to_string(),
            })
        );
        // Cache tests vary the answer TTL by name.
        let ttl = match name.as_str() {
            "resolve.masque.invalid." | "truncated.masque.invalid." | "dual.masque.invalid." => {
                Some(60)
            }
            "ttl3.masque.invalid." => Some(3),
            "ttl0.masque.invalid." => Some(0),
            _ => None,
        };
        match ttl {
            Some(ttl) => {
                message.metadata.truncation = transport == "udp" && name.starts_with("truncated.");
                if !message.metadata.truncation {
                    let answer = match (question.query_type, local) {
                        (RecordType::A, IpAddr::V4(addr)) => Some(RData::A(A(addr))),
                        (RecordType::AAAA, IpAddr::V6(addr)) => Some(RData::AAAA(AAAA(addr))),
                        _ => None,
                    };
                    if let Some(data) = answer {
                        message
                            .answers
                            .push(Record::from_rdata(question.name.clone(), ttl, data));
                    }
                }
            }
            None => {
                message.metadata.response_code = ResponseCode::NXDomain;
                if name == "negative.masque.invalid." {
                    let zone = Name::from_ascii("masque.invalid.").map_err(io::Error::other)?;
                    let soa = SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 60);
                    message
                        .authorities
                        .push(Record::from_rdata(zone, 60, RData::SOA(soa)));
                }
            }
        }
    }
    message.to_vec().map_err(io::Error::other)
}
