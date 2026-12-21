use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    task::{Context, Poll, ready},
};

use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::{config::Config, dns::Resolver, tunnel::BoxedProxyStream};

use super::{group::invalid, tls, websocket};

const SESSION_NEW: u8 = 0x01;
const SESSION_KEEP: u8 = 0x02;
const SESSION_END: u8 = 0x03;
const SESSION_KEEP_ALIVE: u8 = 0x04;
const OPTION_NONE: u8 = 0x00;
const OPTION_DATA: u8 = 0x01;
const MAX_META_LEN: usize = 512;

/// `v2ray-plugin` mux `SessionStatusNew` frame for ID `[0, 0]`, TCP, `127.0.0.1:0`.
const NEW_FRAME: [u8; 14] = [
    0x00,
    0x0c,
    0x00,
    0x00,
    SESSION_NEW,
    OPTION_NONE,
    0x01,
    0x00,
    0x00,
    0x01,
    127,
    0,
    0,
    1,
];

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    mode: String,
    host: Option<String>,
    path: String,
    headers: BTreeMap<String, String>,
    tls: bool,
    ech_opts: tls::EchOptions,
    fingerprint: String,
    certificate: String,
    private_key: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    mux: Option<bool>,
    v2ray_http_upgrade: bool,
    v2ray_http_upgrade_fast_open: bool,
}

pub(super) struct GostPlugin {
    options: Options,
    directory: PathBuf,
    mux: bool,
}

impl GostPlugin {
    pub fn new(mut options: Options, directory: &Path) -> io::Result<Self> {
        if options.mode != "websocket" {
            return Err(invalid("gost-plugin requires websocket mode"));
        }
        // ECH is decoded at config load. GOST loads TLS credentials at dial time.
        if options.tls {
            options
                .ech_opts
                .parse(options.host.as_deref().unwrap_or("bing.com"))?;
        }
        let mux = options.mux.replace(false).unwrap_or(true);
        options.v2ray_http_upgrade = false;
        options.v2ray_http_upgrade_fast_open = false;
        Ok(Self {
            options,
            directory: directory.to_owned(),
            mux,
        })
    }

    pub async fn connect(
        &self,
        socket: BoxedProxyStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<BoxedProxyStream> {
        let client = Client::new(self.options.clone(), &self.directory)?;
        let stream = client.connect_chained(socket, config, resolver).await?;
        if self.mux {
            // tokio_smux writes frames without flushing. Drive the buffered
            // WebSocket independently so even an isolated SYN is flushed.
            let (local, mut remote) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut stream = stream;
                let _ = tokio::io::copy_bidirectional(&mut remote, &mut stream).await;
            });
            super::mux::smux::single(Box::new(local), false).await
        } else {
            Ok(stream)
        }
    }
}

pub(super) struct Client {
    tls: Option<tls::TransportClient>,
    websocket: websocket::Client,
    mux: bool,
}

type Underlying<Io> = Either<websocket::Transport<Io>, websocket::FastOpenUpgrade<Io>>;
pub(super) type Stream<Io = tls::Stream> = Either<Underlying<Io>, Box<MuxStream<Underlying<Io>>>>;

impl Client {
    pub fn new(options: Options, directory: &Path) -> io::Result<Self> {
        if options.mode != "websocket" {
            return Err(invalid(format!(
                "unsupported Shadowsocks v2ray-plugin mode {:?}",
                options.mode
            )));
        }
        let host = options.host.unwrap_or_else(|| "bing.com".to_owned());
        let websocket = websocket::Client::new(
            &host,
            options.tls,
            false,
            websocket::Options {
                path: options.path,
                headers: options.headers,
                max_early_data: 0,
                early_data_header_name: String::new(),
                v2ray_http_upgrade: options.v2ray_http_upgrade,
                v2ray_http_upgrade_fast_open: options.v2ray_http_upgrade_fast_open,
            },
        )?;
        let tls = if options.tls {
            let server_name = websocket.host_override().unwrap_or(&host);
            let ech = options.ech_opts.parse(server_name)?;
            let alpn = [String::from("http/1.1")];
            Some(tls::TransportClient::new(
                server_name,
                directory,
                tls::Options {
                    skip_cert_verify: options.skip_cert_verify,
                    name_cert_verify: &options.name_cert_verify,
                    fingerprint: &options.fingerprint,
                    certificate: &options.certificate,
                    private_key: &options.private_key,
                    alpn: Some(&alpn),
                },
                "",
                true,
                ech,
                None,
                None,
            )?)
        } else {
            None
        };
        Ok(Self {
            tls,
            websocket,
            mux: options.mux.unwrap_or(true),
        })
    }

    pub async fn connect(
        &self,
        socket: TcpStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<Stream> {
        let stream = match &self.tls {
            Some(client) => client.connect(socket, config, resolver).await?,
            None => Either::Left(socket),
        };
        self.wrap(stream).await
    }

    pub async fn connect_chained(
        &self,
        socket: BoxedProxyStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<BoxedProxyStream> {
        let stream = match &self.tls {
            Some(client) => Either::Right(Box::new(
                client.connect_stream(socket, config, resolver).await?,
            )),
            None => Either::Left(socket),
        };
        Ok(Box::new(self.wrap(stream).await?))
    }

    async fn wrap<Io: AsyncRead + AsyncWrite + Unpin>(&self, stream: Io) -> io::Result<Stream<Io>> {
        let transport = if self.websocket.is_fast_open() {
            Either::Right(self.websocket.connect_fast_open(stream).await?)
        } else {
            Either::Left(self.websocket.connect(stream, &[]).await?)
        };
        if self.mux {
            Ok(Either::Right(Box::new(MuxStream::new(transport))))
        } else {
            Ok(Either::Left(transport))
        }
    }
}

enum ReadState {
    Header {
        buf: [u8; 6],
        pos: usize,
    },
    SkipMeta {
        remaining: usize,
        opcode: u8,
        opts: u8,
    },
    DataLen {
        buf: [u8; 2],
        pos: usize,
    },
    Payload(usize),
    Eof,
}

pub(crate) struct MuxStream<S> {
    inner: S,
    id: [u8; 2],
    read_state: ReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
    sent_new: bool,
    sent_end: bool,
}

impl<S> MuxStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            id: [0, 0],
            read_state: ReadState::Header {
                buf: [0; 6],
                pos: 0,
            },
            write_buf: Vec::new(),
            write_pos: 0,
            sent_new: false,
            sent_end: false,
        }
    }
}

impl<S: AsyncWrite + Unpin> MuxStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let written = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "v2ray-plugin mux write zero",
                )));
            }
            self.write_pos += written;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MuxStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Payload(remaining) => {
                    let limit = buf.remaining().min(*remaining);
                    if limit == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let dest = buf.initialize_unfilled_to(limit);
                    let mut slice = ReadBuf::new(dest);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut slice))?;
                    let read = slice.filled().len();
                    if read == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "v2ray-plugin mux truncated payload",
                        )));
                    }
                    buf.advance(read);
                    *remaining -= read;
                    if *remaining == 0 {
                        this.read_state = ReadState::Header {
                            buf: [0; 6],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Header { buf: header, pos } => {
                    while *pos < header.len() {
                        let mut slice = ReadBuf::new(&mut header[*pos..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut slice))?;
                        let read = slice.filled().len();
                        if read == 0 {
                            if *pos == 0 {
                                this.read_state = ReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "v2ray-plugin mux truncated header",
                            )));
                        }
                        *pos += read;
                    }
                    let meta_len = u16::from_be_bytes([header[0], header[1]]) as usize;
                    if !(4..=MAX_META_LEN).contains(&meta_len) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid v2ray-plugin mux metalen",
                        )));
                    }
                    this.id = [header[2], header[3]];
                    let opcode = header[4];
                    let opts = header[5];
                    if meta_len > 4 {
                        this.read_state = ReadState::SkipMeta {
                            remaining: meta_len - 4,
                            opcode,
                            opts,
                        };
                    } else if opcode == SESSION_KEEP_ALIVE || opts != OPTION_DATA {
                        if opcode == SESSION_END {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_state = ReadState::Header {
                            buf: [0; 6],
                            pos: 0,
                        };
                    } else {
                        this.read_state = ReadState::DataLen {
                            buf: [0; 2],
                            pos: 0,
                        };
                    }
                }
                ReadState::SkipMeta {
                    remaining,
                    opcode,
                    opts,
                } => {
                    let mut scratch = [0u8; 64];
                    let take = (*remaining).min(scratch.len());
                    let mut slice = ReadBuf::new(&mut scratch[..take]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut slice))?;
                    let read = slice.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "v2ray-plugin mux truncated metadata",
                        )));
                    }
                    *remaining -= read;
                    if *remaining == 0 {
                        let (opcode, opts) = (*opcode, *opts);
                        if opcode == SESSION_KEEP_ALIVE || opts != OPTION_DATA {
                            if opcode == SESSION_END {
                                this.read_state = ReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            this.read_state = ReadState::Header {
                                buf: [0; 6],
                                pos: 0,
                            };
                        } else {
                            this.read_state = ReadState::DataLen {
                                buf: [0; 2],
                                pos: 0,
                            };
                        }
                    }
                }
                ReadState::DataLen {
                    buf: length_buf,
                    pos,
                } => {
                    while *pos < length_buf.len() {
                        let mut slice = ReadBuf::new(&mut length_buf[*pos..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut slice))?;
                        let read = slice.filled().len();
                        if read == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "v2ray-plugin mux truncated data length",
                            )));
                        }
                        *pos += read;
                    }
                    let data_len = u16::from_be_bytes(*length_buf) as usize;
                    if data_len == 0 {
                        this.read_state = ReadState::Header {
                            buf: [0; 6],
                            pos: 0,
                        };
                    } else {
                        this.read_state = ReadState::Payload(data_len);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MuxStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(u16::MAX as usize);
        if !this.sent_new {
            this.write_buf.extend_from_slice(&NEW_FRAME);
            this.sent_new = true;
        }
        this.write_buf.extend_from_slice(&[
            0x00,
            0x04,
            this.id[0],
            this.id[1],
            SESSION_KEEP,
            OPTION_DATA,
        ]);
        this.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.write_buf.extend_from_slice(&buf[..chunk_len]);
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_drain(cx))?;
        if !this.sent_end {
            this.sent_end = true;
            this.write_buf.extend_from_slice(&[
                0x00,
                0x04,
                this.id[0],
                this.id[1],
                SESSION_END,
                OPTION_NONE,
            ]);
        }
        let _ = ready!(this.poll_drain(cx));
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
