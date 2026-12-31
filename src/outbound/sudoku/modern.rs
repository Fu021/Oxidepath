use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex as SyncMutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use super::{Sudoku, SudokuOptions, invalid};
use crate::{
    config::Config,
    dns::Resolver,
    outbound::datagram::quic_socket,
    tunnel::{
        BoxedProxyStream, check_dialer_cycle, quic,
        sudoku::{
            self,
            v2::{self, Mode, native},
        },
    },
};
use tokio::sync::Mutex;

type Slot = Arc<Mutex<Option<(v2::Session, IpAddr)>>>;
pub(super) struct Modern {
    client: Arc<v2::Client>,
    mode: Mode,
    http: Option<Arc<super::http::Http>>,
    count: usize,
    next: AtomicUsize,
    slots: SyncMutex<HashMap<usize, Slot>>,
    native: Mutex<Option<Arc<native::Session>>>,
}
impl Modern {
    pub(super) fn new(options: &SudokuOptions) -> io::Result<Self> {
        sudoku::padding(options.padding_rate)?;
        let mut mode = Mode::parse(&options.udp_mode)?;
        let client = v2::Client::new(
            &options.server_key,
            &options.key,
            v2::Layout::parse(&options.table_type)?,
            options.padding_rate,
        )?;
        let http = if let Some(mask) = options.httpmask.as_ref().filter(|mask| !mask.disable) {
            if !mask.mode.is_empty() || !mask.path_root.is_empty() || !mask.multiplex.is_empty() {
                return Err(invalid(
                    "httpmask: mode, path-root and multiplex are for sudoku version 1",
                ));
            }
            if mask.host.contains('/') {
                return Err(invalid("httpmask: invalid host"));
            }
            if mode == Mode::Force && !mask.tls {
                return Err(invalid(
                    "httpmask: udp-mode force takes HTTP/3, which needs tls",
                ));
            }
            let http = super::http::Http::new(options, mask, mode == Mode::Force);
            mode = Mode::Off;
            Some(Arc::new(http))
        } else {
            None
        };
        let count = usize::try_from(options.conns)
            .ok()
            .filter(|n| *n != 0)
            .unwrap_or(2);
        Ok(Self {
            client: Arc::new(client),
            mode,
            http,
            count,
            next: AtomicUsize::new(0),
            slots: SyncMutex::new(HashMap::new()),
            native: Mutex::new(None),
        })
    }

    async fn open(
        &self,
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        address: Option<&[u8]>,
    ) -> io::Result<(v2::Channel, IpAddr)> {
        check_dialer_cycle(&node.id)?;
        // conns 只控制轮转周期，按需建立会话，不按配置值预分配内存。
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.count;
        let slot = self.slots.lock().unwrap().entry(index).or_default().clone();
        let mut current = slot.lock().await;
        if let Some((session, remote)) = current.as_mut()
            && let Ok(channel) = session.open(address)
        {
            return Ok((channel, *remote));
        }
        let (io, remote) = if let Some(http) = &self.http {
            Box::pin(http.open(node, config, resolver)).await?
        } else {
            node.dial(config, resolver, &node.server, None).await?
        };
        let mut session = v2::Session::client(io, Arc::clone(&self.client))?;
        let channel = session.open(address)?;
        *current = Some((session, remote));
        Ok((channel, remote))
    }

    pub(super) async fn socket(
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
        let mut addresses = config
            .lookup_proxy(
                &node.server.host,
                node.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        if node.dialer_proxy.is_empty() {
            node.dialing.order_addresses(&mut addresses);
        }
        let address = addresses
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let socket =
            match quic_socket(address, &node.id, &node.dialer_proxy, config, resolver).await? {
                Some(socket) => socket,
                None => native::wrap(quic::udp_socket_with(
                    address,
                    node.dialing.socket_options(),
                )?)?,
            };
        Ok((socket, address))
    }

    async fn quic(
        &self,
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        address: Option<&[u8]>,
    ) -> io::Result<(Arc<native::Session>, quinn::SendStream, quinn::RecvStream)> {
        check_dialer_cycle(&node.id)?;
        let mut slot = self.native.lock().await;
        let session = if let Some(session) = slot
            .as_ref()
            .filter(|s| s.connection.close_reason().is_none())
        {
            Arc::clone(session)
        } else {
            let (socket, remote) = Self::socket(node, config, resolver).await?;
            let session = native::Session::dial(socket, remote, Arc::clone(&self.client)).await?;
            *slot = Some(Arc::clone(&session));
            session
        };
        drop(slot);
        let open = async {
            let (mut send, recv) = session
                .connection
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            let mut first = vec![u8::from(address.is_none())];
            if let Some(address) = address {
                first.extend_from_slice(address);
            }
            send.write_all(&first).await.map_err(io::Error::other)?;
            Ok((session, send, recv))
        };
        tokio::time::timeout(Duration::from_secs(10), open).await?
    }

    pub(super) async fn connect(
        &self,
        node: &Arc<Sudoku>,
        address: &[u8],
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        if self.mode == Mode::Force {
            let (session, send, recv) = self.quic(node, config, resolver, Some(address)).await?;
            let remote = session.connection.remote_address().ip();
            Ok((
                Box::new(quic::Stream::new(send, recv, session).with_half_close()),
                remote,
            ))
        } else {
            let (channel, remote) = self.open(node, config, resolver, Some(address)).await?;
            Ok((Box::new(channel), remote))
        }
    }
    pub(super) async fn associate(
        &self,
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<v2::Datagrams> {
        if self.mode == Mode::Off {
            let (channel, _) = self.open(node, config, resolver, None).await?;
            Ok(v2::Datagrams::multiplexed(channel))
        } else {
            let (session, send, recv) = self.quic(node, config, resolver, None).await?;
            Ok(v2::Datagrams::native(send, recv, Some(session)))
        }
    }
}
