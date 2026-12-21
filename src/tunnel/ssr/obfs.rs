use std::{fmt::Write as _, io};

use rand::{
    Rng,
    distr::Alphanumeric,
    seq::{IndexedRandom, IteratorRandom},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tunnel::BoxedProxyStream;

use super::{invalid_data, protocol::Hash, random_bytes, unix_time};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Plain,
    Http { post: bool },
    RandomHead,
    TlsTicket,
}

impl Kind {
    pub(super) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "plain" => Self::Plain,
            "http_simple" => Self::Http { post: false },
            "http_post" => Self::Http { post: true },
            "random_head" => Self::RandomHead,
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => Self::TlsTicket,
            _ => return None,
        })
    }
}

pub(super) struct Obfs {
    kind: Kind,
    param: String,
    host: String,
    port: i64,
    client_id: [u8; 32],
}

impl Obfs {
    pub(super) fn new(kind: Kind, param: String, host: String, port: i64) -> Self {
        Self {
            kind,
            param,
            host,
            port,
            client_id: rand::random(),
        }
    }

    pub(super) fn overhead(&self) -> u16 {
        if matches!(self.kind, Kind::TlsTicket) {
            5
        } else {
            0
        }
    }

    pub(super) fn is_plain(&self) -> bool {
        matches!(self.kind, Kind::Plain)
    }

    pub(super) async fn start(
        &self,
        io: &mut BoxedProxyStream,
        key: &[u8],
        iv: &[u8],
        first: &[u8],
    ) -> io::Result<Records> {
        match self.kind {
            // Like mihomo, the first record goes out in one write, so a peer that closes at once
            // fails the connection only when it is used.
            Kind::Plain => {
                io.write_all(&[iv, first].concat()).await?;
                Ok(Records::Plain)
            }
            Kind::Http { post } => {
                let (head, rest) = if iv.is_empty() {
                    first.split_at(first.len().min(2048))
                } else {
                    (iv, first)
                };
                let mut request = self.http_request(post, iv.len(), head);
                request.extend_from_slice(rest);
                io.write_all(&request).await?;
                Ok(Records::HttpHeader)
            }
            Kind::RandomHead => {
                let mut head = Vec::new();
                random_bytes(&mut head, rand::rng().random_range(4..100));
                head.extend_from_slice(&(u32::MAX - crc32fast::hash(&head)).to_le_bytes());
                io.write_all(&head).await?;
                io.flush().await?;
                let mut reply = [0; 4096];
                if io.read(&mut reply).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                io.write_all(iv).await?;
                io.write_all(first).await?;
                Ok(Records::Plain)
            }
            Kind::TlsTicket => {
                self.tls_handshake(io, key).await?;
                if !iv.is_empty() {
                    io.write_all(&tls_record(iv)).await?;
                }
                for chunk in first.chunks(2048) {
                    io.write_all(&tls_record(chunk)).await?;
                }
                Ok(Records::Tls)
            }
        }
    }

    fn http_request(&self, post: bool, iv_size: usize, data: &[u8]) -> Vec<u8> {
        let (host, headers) = self.param.split_once('#').unwrap_or((&self.param, ""));
        let hosts: Vec<_> = if self.param.is_empty() {
            &self.host
        } else {
            host
        }
        .split(',')
        .collect();
        let host = hosts.choose(&mut rand::rng()).expect("one SSR HTTP host");
        let head_length = if data.len() > iv_size + 94 {
            iv_size + 30 + rand::rng().random_range(0..=64)
        } else {
            data.len()
        };
        let (head, tail) = data.split_at(head_length);
        let mut request = if post { "POST /" } else { "GET /" }.to_owned();
        for byte in head {
            write!(&mut request, "%{byte:02x}").unwrap();
        }
        write!(&mut request, " HTTP/1.1\r\nHost: {host}").unwrap();
        if self.port != 80 {
            write!(&mut request, ":{}", self.port).unwrap();
        }
        request.push_str("\r\n");
        if headers.is_empty() {
            // Preserve the HTTP obfs User-Agent distribution of Mihomo v1.19.35.
            let agent = include_str!("user_agents.txt")
                .lines()
                .choose(&mut rand::rng())
                .expect("SSR HTTP User-Agent list");
            write!(&mut request, "User-Agent: {agent}\r\n").unwrap();
            request.push_str(concat!(
                "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
                "Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n",
            ));
            if post {
                let boundary: String = rand::rng()
                    .sample_iter(Alphanumeric)
                    .take(32)
                    .map(char::from)
                    .collect();
                write!(
                    &mut request,
                    "Content-Type: multipart/form-data; boundary={boundary}\r\n"
                )
                .unwrap();
            }
            request.push_str("DNT: 1\r\nConnection: keep-alive\r\n");
        } else {
            request.push_str(&headers.replace('\n', "\r\n").replace("\\n", "\r\n"));
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        let mut request = request.into_bytes();
        request.extend_from_slice(tail);
        request
    }

    fn hello(&self, key: &[u8]) -> io::Result<Vec<u8>> {
        let hosts = if self.param.is_empty() {
            &self.host
        } else {
            &self.param
        };
        let hosts = if hosts.as_bytes().last().is_some_and(u8::is_ascii_digit) {
            ""
        } else {
            hosts
        };
        let hosts: Vec<_> = hosts.split(',').collect();
        let host = hosts
            .choose(&mut rand::rng())
            .expect("one SSR TLS host")
            .as_bytes();
        if host.len() > 60_000 {
            return Err(invalid_data("SSR TLS host too long"));
        }
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&unix_time().to_be_bytes());
        random_bytes(&mut hello, 18);
        hello.extend_from_slice(&Hash::Sha1.mac(key, &hello[2..])[..10]);
        hello.push(32);
        hello.extend_from_slice(&self.client_id);
        hello.extend_from_slice(&[
            0, 28, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0,
            0x0a, 0xc0, 0x14, 0xc0, 0x09, 0xc0, 0x13, 0, 0x9c, 0, 0x35, 0, 0x2f, 0, 0x0a, 1, 0,
        ]);
        let mut ext = vec![0xff, 1, 0, 1, 0, 0, 0];
        let size = host.len() as u16;
        ext.extend_from_slice(&(size + 5).to_be_bytes());
        ext.extend_from_slice(&(size + 3).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&size.to_be_bytes());
        ext.extend_from_slice(host);
        ext.extend_from_slice(&[0, 0x17, 0, 0, 0, 0x23]);
        let ticket = rand::rng().random_range(8u16..=24) * 16;
        ext.extend_from_slice(&ticket.to_be_bytes());
        random_bytes(&mut ext, usize::from(ticket));
        ext.extend_from_slice(&[
            0, 0x0d, 0, 22, 0, 20, 6, 1, 6, 3, 5, 1, 5, 3, 4, 1, 4, 3, 3, 1, 3, 3, 2, 1, 2, 3, 0,
            5, 0, 5, 1, 0, 0, 0, 0, 0, 0x12, 0, 0, 0x75, 0x50, 0, 0, 0, 0x0b, 0, 2, 1, 0, 0, 0x0a,
            0, 6, 0, 4, 0, 0x17, 0, 0x18,
        ]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        let mut wire = vec![0x16, 3, 1];
        wire.extend_from_slice(&((hello.len() + 4) as u16).to_be_bytes());
        wire.extend_from_slice(&[1, 0]);
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hello);
        Ok(wire)
    }

    async fn tls_handshake(&self, io: &mut BoxedProxyStream, key: &[u8]) -> io::Result<()> {
        let key = [key, &self.client_id].concat();
        io.write_all(&self.hello(&key)?).await?;
        io.flush().await?;
        let mut reply = Vec::new();
        // The final handshake record follows ChangeCipherSpec. A server can
        // send an additional session ticket ahead of ChangeCipherSpec.
        let mut change_cipher_spec = false;
        for _ in 0..4 {
            let mut header = [0; 5];
            io.read_exact(&mut header).await?;
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            reply.extend_from_slice(&header);
            let start = reply.len();
            reply.resize(start + length, 0);
            io.read_exact(&mut reply[start..]).await?;
            if change_cipher_spec {
                break;
            }
            change_cipher_spec = header[0] == 0x14;
        }
        if !change_cipher_spec || reply.len() < 76 {
            return Err(invalid_data("short SSR TLS reply"));
        }
        let tag = reply.len() - 10;
        use subtle::ConstantTimeEq;
        if !bool::from(Hash::Sha1.mac(&key, &reply[11..33])[..10].ct_eq(&reply[33..43]))
            || !bool::from(Hash::Sha1.mac(&key, &reply[..tag])[..10].ct_eq(&reply[tag..]))
        {
            return Err(invalid_data("invalid SSR TLS reply authentication"));
        }
        let mut finished = vec![0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 32];
        random_bytes(&mut finished, 22);
        finished.extend_from_slice(&Hash::Sha1.mac(&key, &finished)[..10]);
        io.write_all(&finished).await
    }
}

fn tls_record(data: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(5 + data.len());
    record.extend_from_slice(&[0x17, 3, 3]);
    record.extend_from_slice(&(data.len() as u16).to_be_bytes());
    record.extend_from_slice(data);
    record
}

pub(super) enum Records {
    Plain,
    HttpHeader,
    Tls,
}

impl Records {
    pub(super) fn encode(&self, data: Vec<u8>) -> Vec<u8> {
        if !matches!(self, Self::Tls) {
            return data;
        }
        let mut wire = Vec::new();
        let mut data = data.as_slice();
        while !data.is_empty() {
            let size = if data.len() > 2048 {
                data.len().min(rand::rng().random_range(100..4196))
            } else {
                data.len()
            };
            let (chunk, rest) = data.split_at(size);
            wire.extend_from_slice(&tls_record(chunk));
            data = rest;
        }
        wire
    }

    pub(super) fn decode(&mut self, wire: &mut Vec<u8>, cipher: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::HttpHeader => {
                if let Some(end) = wire.windows(4).position(|window| window == b"\r\n\r\n") {
                    cipher.extend_from_slice(&wire[end + 4..]);
                    wire.clear();
                    *self = Self::Plain;
                } else if wire.len() >= 64 * 1024 {
                    return Err(invalid_data("SSR HTTP header too long"));
                }
            }
            Self::Plain => cipher.append(wire),
            Self::Tls => {
                let mut position = 0;
                while let Some(header) = wire.get(position..position + 5) {
                    if header[..3] != [0x17, 3, 3] {
                        return Err(invalid_data("invalid SSR TLS application record"));
                    }
                    let end =
                        position + 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
                    let Some(record) = wire.get(position + 5..end) else {
                        break;
                    };
                    cipher.extend_from_slice(record);
                    position = end;
                }
                wire.drain(..position);
            }
        }
        Ok(())
    }
}
