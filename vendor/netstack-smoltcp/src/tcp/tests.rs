use super::*;
use futures::task::noop_waker_ref;
use std::mem::MaybeUninit;

#[test]
fn receive_windows_keep_the_bridge_bounded_and_fall_back_under_load() {
    let mut buffers = ReceiveBuffers::fixed(40);
    assert_eq!(buffers.capacities(0), (40, 40));
    buffers.tiers[0] = (2, 160);
    buffers.burst_bridge_limit = 16;
    buffers.bridge_limit = 16;
    assert_eq!(buffers.capacities(0), (160, 16));
    assert_eq!(buffers.capacities(1), (160, 16));
    assert_eq!(buffers.capacities(2), (40, 16));
    assert_eq!(buffers.capacities(100), (40, 16));
}

#[test]
fn both_receive_tiers_limit_the_bridge_and_preserve_the_normal_window() {
    let mut buffers = ReceiveBuffers::fixed(40);
    buffers.tiers = [(32, 160), (192, 128)];
    buffers.burst_bridge_limit = 40;
    buffers.bridge_limit = 16;
    assert_eq!(buffers.capacities(31), (160, 40));
    assert_eq!(buffers.capacities(32), (128, 40));
    assert_eq!(buffers.capacities(191), (128, 40));
    assert_eq!(buffers.capacities(192), (40, 16));
    buffers.window = 144;
    assert_eq!(buffers.capacities(32), (144, 40));
}

fn stream() -> TcpStream {
    TcpStream {
        src_addr: ([127, 0, 0, 1], 1234).into(),
        dst_addr: ([127, 0, 0, 1], 4321).into(),
        notify: Arc::new(Notify::new()),
        control: Arc::new(SpinMutex::new(TcpSocketControl::new(16, 8))),
    }
}

fn write(stream: &mut TcpStream, data: &[u8]) -> usize {
    let mut cx = Context::from_waker(noop_waker_ref());
    match Pin::new(stream).poll_write(&mut cx, data) {
        Poll::Ready(Ok(n)) => n,
        other => panic!("unexpected write result: {other:?}"),
    }
}

fn drain(stream: &TcpStream, expected: &[u8]) {
    let mut out = [0; 8];
    let n = stream.control.lock().send_buffer.dequeue_slice(&mut out);
    assert_eq!(&out[..n], expected);
}

// Simulate successive stack checks without a wall-clock wait.
fn check(stream: &TcpStream, second: i64, queued: usize) -> Option<Instant> {
    let mut next = None;
    let now = Instant::from_secs(second);
    let _retired = stream
        .control
        .lock()
        .check_idle_send(queued, now, &mut next);
    next
}

#[test]
fn growing_a_short_write_preserves_the_unread_wrapped_tail() {
    let mut s = stream();
    *s.control.lock() = TcpSocketControl::new(4096, 4096);
    let input: Vec<_> = (0..3000).map(|i| (i % 251) as u8).collect();
    assert_eq!(write(&mut s, &input[..900]), 900);
    assert_eq!(s.control.lock().send_buffer.capacity(), SMALL_BRIDGE);
    let mut out = vec![0; input.len()];
    assert_eq!(
        s.control.lock().send_buffer.dequeue_slice(&mut out[..700]),
        700
    );
    assert_eq!(write(&mut s, &input[900..1500]), 600);
    assert_eq!(s.control.lock().send_buffer.capacity(), SMALL_BRIDGE);
    assert_eq!(write(&mut s, &input[1500..]), 1500);
    let mut control = s.control.lock();
    assert_eq!(control.send_buffer.capacity(), 4096);
    assert_eq!(control.send_buffer.dequeue_slice(&mut out[700..]), 2300);
    assert_eq!(out, input);
}

#[test]
fn a_full_bridge_backpressures_writes_and_keeps_the_wrapped_tail() {
    let mut s = stream();
    *s.control.lock() = TcpSocketControl::new(16, 40 * 1024);
    let limit = SEND_BRIDGE_LIMIT as usize;
    let input: Vec<_> = (0..limit + 791).map(|i| (i % 251) as u8).collect();
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut out = vec![0; input.len()];

    assert_eq!(write(&mut s, &input), limit);
    assert!(Pin::new(&mut s)
        .poll_write(&mut cx, &input[limit..])
        .is_pending());
    let mut control = s.control.lock();
    assert!(control.send_waker.take().is_some());
    let drained = control.send_buffer.dequeue_slice(&mut out[..1024]);
    drop(control);

    assert_eq!(drained, 1024);
    assert_eq!(write(&mut s, &input[limit..]), input.len() - limit);
    let mut control = s.control.lock();
    assert_eq!(
        control.send_buffer.dequeue_slice(&mut out[drained..]),
        input.len() - drained
    );
    assert_eq!(out, input);
}

#[test]
fn only_reclaim_after_last_ack_and_an_uninterrupted_idle_interval() {
    let mut s = stream();
    assert_eq!(write(&mut s, b""), 0);
    assert_eq!(check(&s, 0, 0), None);
    assert_eq!(write(&mut s, b"123456789"), 8);
    assert_eq!(check(&s, 1, 0), None); // bridge still has data
    drain(&s, b"12345678");
    assert_eq!(check(&s, 2, 8), None); // TCP still has unacknowledged data
    assert_eq!(check(&s, 3, 0), Some(Instant::from_secs(4)));
    assert_eq!(write(&mut s, b"again"), 5);
    drain(&s, b"again");
    assert_eq!(check(&s, 4, 0), Some(Instant::from_secs(5)));
    assert_eq!(s.control.lock().send_buffer.capacity(), 8);
    assert_eq!(check(&s, 5, 0), None);
    assert_eq!(s.control.lock().send_buffer.capacity(), 0);
    assert_eq!(check(&s, 6, 0), None); // no periodic wakeup
    assert_eq!(write(&mut s, b"abcdefghi"), 8);
    drain(&s, b"abcdefgh");
}

#[test]
fn half_close_after_reuse_waits_for_all_bytes_and_the_handshake() {
    let mut s = stream();
    assert_eq!(write(&mut s, b"one"), 3);
    drain(&s, b"one");
    assert!(check(&s, 0, 0).is_some());
    assert_eq!(check(&s, 1, 0), None);
    assert_eq!(s.control.lock().send_buffer.capacity(), 0);
    s.control.lock().recv_state = TcpSocketState::Closed;
    assert_eq!(write(&mut s, b"two"), 3);
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(Pin::new(&mut s).poll_shutdown(&mut cx).is_pending());
    assert!(!s.control.lock().ready_to_close(TcpState::Established));
    assert_eq!(check(&s, 2, 0), None);
    drain(&s, b"two");
    assert!(!s.control.lock().ready_to_close(TcpState::Listen));
    assert!(!s.control.lock().ready_to_close(TcpState::SynReceived));
    assert!(s.control.lock().ready_to_close(TcpState::Established));
    assert_eq!(check(&s, 3, 0), None);
    s.control.lock().send_state = TcpSocketState::Closing;
    assert_eq!(check(&s, 4, 3), None);
    assert_eq!(s.control.lock().send_buffer.capacity(), 8);
    assert_eq!(check(&s, 5, 0), None);
    assert_eq!(s.control.lock().send_buffer.capacity(), 0);
    assert!(s.control.lock().send_waker.is_some());
    assert!(matches!(
        Pin::new(&mut s).poll_write(&mut cx, b"late"),
        Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn final_ack_preserves_data_queued_behind_a_full_read_buffer() {
    exercise_final_ack(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn final_ack_releases_the_closed_socket_when_the_reader_drops() {
    exercise_final_ack(true).await;
}

// All endpoints share one client address and port.
#[derive(Clone, Copy)]
struct Target(u8, u16);

impl Target {
    fn segment(self, seq: u32, ack: Option<u32>, fin: bool, payload: &[u8]) -> Vec<u8> {
        let tcp = etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [198, 18, 0, self.0], 64)
            .tcp(1234, self.1, seq, 4096);
        let tcp = match ack {
            Some(ack) => tcp.ack(ack),
            None => tcp.syn(),
        };
        let mut bytes = Vec::new();
        let tcp = if fin { tcp.fin() } else { tcp };
        tcp.write(&mut bytes, payload).unwrap();
        bytes
    }

    async fn reply(self, frames: &mut Receiver<Vec<u8>>, ack: u32, fin: bool) -> u32 {
        loop {
            let frame = frames.recv().await.unwrap();
            let ip = IpPacket::new_checked(frame.as_slice()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.ack() && !tcp.rst());
            if ip.src_addr() != std::net::IpAddr::from([198, 18, 0, self.0])
                || tcp.src_port() != self.1
            {
                continue;
            }
            if tcp.ack_number().0 as u32 == ack && tcp.fin() == fin && tcp.window_len() > 0 {
                assert_eq!(tcp.syn(), ack == 1 && !fin);
                return tcp.seq_number().0 as u32;
            }
        }
    }

    async fn finish(
        self,
        tx: &Sender<Vec<u8>>,
        frames: &mut Receiver<Vec<u8>>,
        stream: &mut TcpStream,
        seq: u32,
        ack: u32,
    ) {
        use std::future::poll_fn;
        // We acknowledged the peer's FIN before local shutdown, so this FIN enters
        // LAST-ACK. Wait for the stack to process its ACK before draining either queue.
        {
            let mut closing =
                std::pin::pin!(poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown(cx)));
            assert!(futures::poll!(closing.as_mut()).is_pending());
            let fin = self.reply(frames, seq, true).await;
            assert_eq!(fin, ack);
            tx.send(self.segment(seq, Some(fin.wrapping_add(1)), false, b""))
                .await
                .unwrap();
            closing.await.unwrap();
        }
        assert_eq!(stream.control.lock().send_state, TcpSocketState::Closed);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_a_stream_while_its_syn_is_queued_still_completes_the_handshake() {
    use futures::StreamExt;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 4321);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(1);
    // With no egress capacity the virtual device leaves the SYN in its input queue.
    output.try_send(Vec::new()).unwrap();
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let stream = listener.next().await.unwrap().0;
        let control = stream.control.clone();
        drop(stream);
        tokio::task::yield_now().await;
        assert_eq!(control.lock().send_state, TcpSocketState::Close);
        assert!(frames.recv().await.unwrap().is_empty());
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        assert_eq!(dest.reply(&mut frames, 1, true).await, ack);
    })
    .await
    .expect("a rejected stream lost its queued SYN");
    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn fresh_syn_can_reuse_a_tuple_in_time_wait() {
    exercise_time_wait(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn time_wait_reuse_in_one_batch_preserves_the_old_streams_unread_tail() {
    exercise_time_wait(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn last_ack_final_ack_and_syn_in_one_batch_reuses_the_tuple() {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 53);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(8);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut old = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        // Peer closes first -> CLOSE-WAIT.
        tx.send(dest.segment(1, Some(ack), true, b""))
            .await
            .unwrap();
        dest.reply(&mut frames, 2, false).await;

        // Local shutdown -> LAST-ACK, waiting for the peer's pure final ACK.
        let mut closing = std::pin::pin!(poll_fn(|cx| Pin::new(&mut old).poll_shutdown(cx)));
        assert!(futures::poll!(closing.as_mut()).is_pending());
        let fin = dest.reply(&mut frames, 2, true).await;

        // Final ACK (no FIN/RST/SYN) and fresh SYN arrive in the same batch.
        const NEXT: u32 = 200_000;
        tx.try_send(dest.segment(2, Some(fin.wrapping_add(1)), false, b""))
            .unwrap();
        tx.try_send(dest.segment(NEXT, None, false, b"")).unwrap();

        closing.await.unwrap();
        let mut fresh = listener.next().await.unwrap().0;
        let frame = frames.recv().await.unwrap();
        let ip = IpPacket::new_checked(frame.as_slice()).unwrap();
        let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack() && !syn_ack.rst());
        assert_eq!(syn_ack.ack_number().0 as u32, NEXT + 1);
        let next_ack = (syn_ack.seq_number().0 as u32).wrapping_add(1);
        tx.send(dest.segment(NEXT + 1, Some(next_ack), false, b""))
            .await
            .unwrap();
        tx.send(dest.segment(NEXT + 1, Some(next_ack), false, b"ok"))
            .await
            .unwrap();
        let mut bytes = [0; 8];
        let mut buf = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut fresh).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"ok");
    })
    .await
    .expect("new SYN after LAST-ACK final ACK timed out");
    task.abort();
}

async fn exercise_time_wait(unread: bool) {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 53);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(8);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut old = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        tx.send(dest.segment(1, Some(ack), false, b"0123456789abcdef"))
            .await
            .unwrap();
        dest.reply(&mut frames, 17, false).await;
        assert_eq!(old.control.lock().recv_buffer.len(), 16);
        let mut bytes = [0; 24];
        let mut buf = ReadBuf::new(&mut bytes);
        if !unread {
            poll_fn(|cx| Pin::new(&mut old).poll_read(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"0123456789abcdef");
            buf.clear();
        }

        // As with a DNS request rejected without a reply, the stack closes first.
        let mut closing = std::pin::pin!(poll_fn(|cx| Pin::new(&mut old).poll_shutdown(cx)));
        assert!(futures::poll!(closing.as_mut()).is_pending());
        let fin = dest.reply(&mut frames, 17, true).await;
        let tail: &[u8] = if unread { b"tail" } else { b"" };
        tx.try_send(dest.segment(17, Some(fin.wrapping_add(1)), true, tail))
            .unwrap();
        if !unread {
            dest.reply(&mut frames, 18, false).await;
        }
        // A delayed copy of the original SYN must not deliver a new stream.
        tx.try_send(dest.segment(0, None, false, b"")).unwrap();
        const NEXT: u32 = 100_000;
        tx.try_send(dest.segment(NEXT, None, false, b"")).unwrap();
        // When the FIN+tail and replacement SYN arrive in one batch, smoltcp's
        // delayed ACK timer for the old TIME-WAIT socket has not expired yet
        // before the new SYN detaches and replaces it, so the next egress frame
        // is the SYN-ACK for the fresh stream.
        let mut fresh = listener.next().await.unwrap().0;
        let frame = frames.recv().await.unwrap();
        let ip = IpPacket::new_checked(frame.as_slice()).unwrap();
        let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack() && !syn_ack.rst());
        assert_eq!(syn_ack.ack_number().0 as u32, NEXT + 1);
        let ack = (syn_ack.seq_number().0 as u32).wrapping_add(1);
        tx.send(dest.segment(NEXT + 1, Some(ack), false, b""))
            .await
            .unwrap();
        tx.send(dest.segment(NEXT + 1, Some(ack), false, b"new"))
            .await
            .unwrap();
        closing.await.unwrap();
        if unread {
            poll_fn(|cx| Pin::new(&mut old).poll_read(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(buf.filled(), b"0123456789abcdeftail");
        }
        buf.clear();
        poll_fn(|cx| Pin::new(&mut old).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert!(buf.filled().is_empty());
        poll_fn(|cx| Pin::new(&mut fresh).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"new");
    })
    .await
    .expect("new SYN was not accepted during TIME-WAIT");
    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn reset_during_handshake_releases_tuple_for_the_next_syn() {
    exercise_handshake_reset(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn reset_immediately_followed_by_syn_does_not_reopen_the_old_stream() {
    exercise_handshake_reset(true).await;
}

async fn exercise_handshake_reset(same_batch: bool) {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::{channel, error::TryRecvError};

    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(8);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let dest = Target(1, 4321);
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut old = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        // A server-first protocol can already have queued a greeting in SYN-RECEIVED.
        assert_eq!(write(&mut old, b"old"), 3);
        let mut reset = Vec::new();
        etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [198, 18, 0, dest.0], 64)
            .tcp(1234, dest.1, 1, 4096)
            .rst()
            .ack(ack)
            .write(&mut reset, b"")
            .unwrap();
        tx.try_send(reset).unwrap();
        if same_batch {
            // No yield between packets. A Listen socket left by RST must not
            // consume the following SYN using the stale stream and greeting.
            tx.try_send(dest.segment(0, None, false, b"")).unwrap();
        }

        // EOF proves the runner processed the reset without dropping the old reader.
        let mut bytes = [0; 8];
        let mut buf = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut old).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert!(buf.filled().is_empty());
        assert_eq!(old.control.lock().send_state, TcpSocketState::Closed);

        if !same_batch {
            tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        }
        let mut fresh = listener.next().await.unwrap().0;
        assert!(!Arc::ptr_eq(&old.control, &fresh.control));
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        tx.send(dest.segment(1, Some(ack), false, b"new"))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut fresh).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"new");
        assert!(matches!(
            listener.stream_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));
    })
    .await
    .expect("handshake reset or tuple reuse timed out");
    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn retransmitted_syn_is_unique_per_live_tuple() {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::{channel, error::TryRecvError};

    async fn connect(
        target: Target,
        tx: &Sender<Vec<u8>>,
        frames: &mut Receiver<Vec<u8>>,
        listener: &mut TcpListener,
        marker: u8,
        retry: bool,
    ) -> (TcpStream, u32) {
        let syn = target.segment(0, None, false, b"");
        tx.send(syn.clone()).await.unwrap();
        if retry {
            // Two SYNs queued before the first poll, then a retransmit while
            // the SYN-ACK is still outstanding.
            tx.send(syn.clone()).await.unwrap();
        }
        let (mut stream, src, dst) = listener.next().await.unwrap();
        assert_eq!(src, SocketAddr::from(([10, 0, 0, 2], 1234)));
        assert_eq!(dst, SocketAddr::from(([198, 18, 0, target.0], target.1)));
        let ack = target.reply(frames, 1, false).await.wrapping_add(1);
        if retry {
            tx.send(syn).await.unwrap();
        }
        tx.send(target.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        tx.send(target.segment(1, Some(ack), false, &[marker]))
            .await
            .unwrap();
        // Processing the marker proves every earlier SYN reached the runner.
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut read))
            .await
            .unwrap();
        assert_eq!(read.filled(), &[marker]);
        assert!(matches!(
            listener.stream_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));
        (stream, ack)
    }

    let (tx, packets) = channel(16);
    let (output, mut frames) = channel(16);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let dest = Target(1, 4321);
        let (mut first, ack) = connect(dest, &tx, &mut frames, &mut listener, 1, true).await;
        let second = connect(Target(2, 4321), &tx, &mut frames, &mut listener, 2, false).await;
        let third = connect(Target(1, 4322), &tx, &mut frames, &mut listener, 3, false).await;

        tx.send(dest.segment(2, Some(ack), true, b""))
            .await
            .unwrap();
        dest.reply(&mut frames, 3, false).await;
        dest.finish(&tx, &mut frames, &mut first, 3, ack).await;
        drop(first);
        let fresh = connect(dest, &tx, &mut frames, &mut listener, 4, true).await;
        for stream in [second.0, third.0, fresh.0] {
            assert_eq!(stream.control.lock().recv_state, TcpSocketState::Normal);
        }
    })
    .await
    .expect("SYN retry or tuple reuse timed out");
    task.abort();
}

async fn exercise_final_ack(drop_unread: bool) {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 4321);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(8);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut stream = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();

        // Fill the bridge, wait for the window to reopen, then send the tail and FIN.
        tx.send(dest.segment(1, Some(ack), false, b"0123456789abcdef"))
            .await
            .unwrap();
        dest.reply(&mut frames, 17, false).await;
        assert_eq!(stream.control.lock().recv_buffer.len(), 16);
        tx.send(dest.segment(17, Some(ack), true, b"tail"))
            .await
            .unwrap();
        dest.reply(&mut frames, 22, false).await;

        dest.finish(&tx, &mut frames, &mut stream, 22, ack).await;

        if drop_unread {
            // A closed socket with unread TCP data no longer receives packet events.
            // The reader's Drop must wake the runner and retire this socket.
            let control = Arc::downgrade(&stream.control);
            drop(stream);
            while control.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
            assert!(!task.is_finished());
            return;
        }

        // The old TCP connection is closed but its tail is still in smoltcp.
        // The same tuple must be available before the previous reader drains it.
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut fresh = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();

        let mut bytes = [0; 24];
        let mut buf = ReadBuf::new(&mut bytes);
        loop {
            let before = buf.filled().len();
            poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buf))
                .await
                .unwrap();
            if buf.filled().len() == before {
                break;
            }
        }
        assert_eq!(buf.filled(), b"0123456789abcdeftail");

        // Retiring the old reader must leave the replacement socket registered.
        tx.send(dest.segment(1, Some(ack), false, b"new"))
            .await
            .unwrap();
        buf.clear();
        poll_fn(|cx| Pin::new(&mut fresh).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"new");
    })
    .await
    .expect("TCP half-close timed out");
    task.abort();
}

#[test]
fn an_idle_receive_check_does_not_drop_unread_bytes() {
    let mut control = TcpSocketControl::new(16, 8);
    let mut next = None;
    assert_eq!(control.recv_buffer.capacity(), 0);
    assert!(control
        .check_idle_receive(Instant::from_secs(0), &mut next)
        .is_none());
    assert!(next.is_none());
    control.recv_buffer = RingBuffer::new(vec![0; 16]);
    assert!(control
        .check_idle_receive(Instant::from_secs(1), &mut next)
        .is_none());
    assert_eq!(next.take(), Some(Instant::from_secs(2)));
    assert_eq!(control.recv_buffer.enqueue_slice(b"tail"), 4);
    assert!(control
        .check_idle_receive(Instant::from_secs(2), &mut next)
        .is_none());
    assert!(next.is_none());
    control.recv_state = TcpSocketState::Closed;
    assert!(control
        .check_idle_receive(Instant::from_secs(3), &mut next)
        .is_none());
    let mut data = [0; 4];
    assert_eq!(control.recv_buffer.dequeue_slice(&mut data), data.len());
    assert_eq!(&data, b"tail");
    assert!(control
        .check_idle_receive(Instant::from_secs(4), &mut next)
        .is_some());
    assert_eq!(control.recv_buffer.capacity(), 0);
}

#[tokio::test]
async fn a_small_receive_can_grow_before_the_first_read() {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 53);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(16);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(4096), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut stream = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(ack), false, b"ping"))
            .await
            .unwrap();
        dest.reply(&mut frames, 5, false).await;
        assert_eq!(stream.control.lock().recv_buffer.capacity(), SMALL_BRIDGE);
        tx.send(dest.segment(5, Some(ack), false, &[7; 1024]))
            .await
            .unwrap();
        dest.reply(&mut frames, 1029, false).await;
        assert_eq!(stream.control.lock().recv_buffer.capacity(), 4096);
        let mut storage = [0; 1028];
        let mut buffer = ReadBuf::new(&mut storage);
        poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buffer))
            .await
            .unwrap();
        assert_eq!(&buffer.filled()[..4], b"ping");
        assert_eq!(&buffer.filled()[4..], &[7; 1024]);
    })
    .await
    .expect("TCP receive bridge did not grow");
    task.abort();
}

#[tokio::test]
async fn reader_wakes_for_the_next_burst_after_reclaim() {
    use futures::StreamExt;
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let dest = Target(1, 53);
    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(16);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(16), 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let mut stream = listener.next().await.unwrap().0;
        let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        assert_eq!(stream.control.lock().recv_buffer.capacity(), 0);
        tx.send(dest.segment(1, Some(ack), false, b""))
            .await
            .unwrap();
        let mut seq = 1;
        for (i, bytes) in [b"ping", b"data", b"tail"].into_iter().enumerate() {
            let mut storage = [0; 4];
            let mut buffer = ReadBuf::new(&mut storage);
            let mut pending = Box::pin(poll_fn(|cx| {
                Pin::new(&mut stream).poll_read(cx, &mut buffer)
            }));
            assert!(futures::poll!(pending.as_mut()).is_pending());
            tx.send(dest.segment(seq, Some(ack), false, bytes))
                .await
                .unwrap();
            seq += 4;
            pending.await.unwrap();
            assert_eq!(buffer.filled(), bytes);
            let mut control = stream.control.lock();
            assert_eq!(control.recv_buffer.capacity(), 16);
            assert!(!control.recv_idle);
            let mut next = None;
            assert!(control
                .check_idle_receive(Instant::from_secs(1), &mut next)
                .is_none());
            if i != 1 {
                assert!(control
                    .check_idle_receive(next.unwrap(), &mut None)
                    .is_some());
                assert_eq!(control.recv_buffer.capacity(), 0);
            }
        }
    })
    .await
    .expect("TCP receive bridge did not resume");
    task.abort();
}

#[test]
fn short_read_initializes_only_the_bytes_dequeued() {
    let mut s = stream();
    s.control.lock().recv_buffer = RingBuffer::new(vec![0; 16]);
    assert_eq!(s.control.lock().recv_buffer.enqueue_slice(b"ping"), 4);
    let mut storage = [MaybeUninit::uninit(); 32];
    let mut buf = ReadBuf::uninit(&mut storage);
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(matches!(
        Pin::new(&mut s).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"ping");
    assert_eq!(buf.initialized().len(), 4);
}

#[tokio::test(flavor = "current_thread")]
async fn consecutive_writes_make_progress_with_only_one_output_slot() {
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    let (tx, packets) = channel(8);
    let (output, mut frames) = channel(1);
    let (runner, mut listener) =
        TcpListener::new(packets, output, 1500, ReceiveBuffers::fixed(4096), 4096).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let dest = Target(3, 4321);
        tx.send(dest.segment(0, None, false, b"")).await.unwrap();
        let (mut stream, _, _) = listener.next().await.unwrap();
        let base = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
        tx.send(dest.segment(1, Some(base), false, b"r"))
            .await
            .unwrap();
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut read))
            .await
            .unwrap();
        assert_eq!(read.filled(), b"r");

        // The writer must yield repeatedly to the reader. Both the bridge
        // and retransmit window wrap before we receive the final short tail.
        let data: Vec<_> = (0..65549).map(|n| (n % 251) as u8).collect();
        let write = async {
            let mut written = 0;
            while written < data.len() {
                let n = poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &data[written..]))
                    .await
                    .unwrap();
                assert_ne!(n, 0);
                written += n;
            }
        };
        let receive = async {
            let mut received = 0;
            while received < data.len() {
                let frame = frames.recv().await.unwrap();
                let ip = IpPacket::new_checked(frame.as_slice()).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(tcp.ack() && !tcp.rst() && !tcp.fin());
                if tcp.payload().is_empty() {
                    continue;
                }
                let start = (tcp.seq_number().0 as u32).wrapping_sub(base) as usize;
                assert!(start <= received);
                let end = start + tcp.payload().len();
                assert_eq!(tcp.payload(), &data[start..end]);
                received = received.max(end);
                let ack = base.wrapping_add(received as u32);
                tx.send(dest.segment(2, Some(ack), false, b""))
                    .await
                    .unwrap();
            }
        };
        futures::join!(write, receive);
        let ack = base.wrapping_add(data.len() as u32);
        tx.send(dest.segment(2, Some(ack), true, b""))
            .await
            .unwrap();
        dest.reply(&mut frames, 3, false).await;
        dest.finish(&tx, &mut frames, &mut stream, 3, ack).await;
    })
    .await
    .unwrap();
    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn many_destinations_share_the_limits_but_wake_independently() {
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    // Keep the same client tuple and destination port. The only difference
    // between connections is the destination IP.
    let (tx, packets) = channel(64);
    let (output, mut frames) = channel(256);
    let receive = ReceiveBuffers {
        window: 16,
        bridge_limit: 16,
        tiers: [(1, 64), (8, 32)],
        burst_bridge_limit: 64,
    };
    let (runner, mut listener) = TcpListener::new(packets, output, 1500, receive, 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut connections = Vec::new();
        for ip in 1..=48 {
            let dest = Target(ip, 4321);
            tx.send(dest.segment(0, None, false, b"")).await.unwrap();
            let (stream, _, remote) = listener.next().await.unwrap();
            assert_eq!(remote, SocketAddr::from(([198, 18, 0, ip], 4321)));
            assert_eq!(
                stream.control.lock().recv_buffer_size,
                receive.capacities(connections.len()).1
            );
            let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
            tx.send(dest.segment(1, Some(ack), false, b""))
                .await
                .unwrap();
            connections.push((dest, ack, stream));
        }
        for (dest, ack, _) in &connections {
            tx.send(dest.segment(1, Some(*ack), false, &[dest.0]))
                .await
                .unwrap();
        }
        for (dest, _, stream) in connections.iter_mut().rev() {
            let mut byte = [0];
            let mut read = ReadBuf::new(&mut byte);
            poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, &mut read))
                .await
                .unwrap();
            assert_eq!(read.filled(), &[dest.0]);
        }

        // No new input arrives to wake the stack after the writes.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        for (dest, _, stream) in &mut connections {
            let sent = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, &[dest.0]))
                .await
                .unwrap();
            assert_eq!(sent, 1);
        }
        let mut seen = std::collections::HashSet::new();
        while seen.len() < connections.len() {
            let bytes = frames.recv().await.unwrap();
            let ip = IpPacket::new_checked(bytes.as_slice()).unwrap();
            let packet = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(!packet.rst());
            if !packet.payload().is_empty() {
                assert_eq!(packet.payload().len(), 1);
                let address = packet.payload()[0];
                assert!((1..=48).contains(&address));
                assert_eq!(ip.src_addr(), std::net::IpAddr::from([198, 18, 0, address]));
                seen.insert(address);
            }
        }

        // Once all streams close, even a different destination gets the
        // first tier again. A leaked count cannot be hidden by a new group.
        for (dest, ack, stream) in &mut connections {
            let ack = ack.wrapping_add(1);
            tx.send(dest.segment(2, Some(ack), true, b""))
                .await
                .unwrap();
            dest.reply(&mut frames, 3, false).await;
            dest.finish(&tx, &mut frames, stream, 3, ack).await;
        }
        tx.send(Target(49, 4321).segment(0, None, false, b""))
            .await
            .unwrap();
        let (stream, _, _) = listener.next().await.unwrap();
        assert_eq!(
            stream.control.lock().recv_buffer_size,
            receive.capacities(0).1
        );
    })
    .await
    .expect("not all connections resumed and closed");
    task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn resting_connections_return_their_slot_but_keep_the_window_and_later_segments() {
    use std::future::poll_fn;
    use tokio::sync::mpsc::channel;

    const WINDOW: usize = 32 * 1024;
    let (tx, packets) = channel(64);
    let (output, mut frames) = channel(256);
    let receive = ReceiveBuffers {
        window: 8 * 1024,
        bridge_limit: 1024,
        tiers: [(2, WINDOW as u32), (0, 0)],
        burst_bridge_limit: 2048,
    };
    let (runner, mut listener) = TcpListener::new(packets, output, 1500, receive, 64).unwrap();
    let task = tokio::spawn(runner);
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let data: Vec<_> = (0..WINDOW).map(|n| (n % 251) as u8).collect();
        let mut streams = Vec::new();
        let mut acks = Vec::new();
        for ip in 1..=3 {
            let dest = Target(ip, 4321);
            tx.send(dest.segment(0, None, false, b"")).await.unwrap();
            streams.push(listener.next().await.unwrap().0);
            let ack = dest.reply(&mut frames, 1, false).await.wrapping_add(1);
            tx.send(dest.segment(1, Some(ack), false, b""))
                .await
                .unwrap();
            acks.push(ack);
        }
        let limit = |stream: &TcpStream| stream.control.lock().recv_buffer_size;
        // The third connection arrives while the first two count as busy.
        assert_eq!(streams.iter().map(limit).collect::<Vec<_>>(), [2048, 2048, 1024]);

        // A segment past a hole is not readable, but must survive the checks.
        let dest = Target(1, 4321);
        tx.send(dest.segment(1001, Some(acks[0]), false, &data[1000..2000]))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        tx.send(Target(4, 4321).segment(0, None, false, b""))
            .await
            .unwrap();
        let fourth = listener.next().await.unwrap().0;
        assert_eq!(limit(&fourth), 2048);

        tx.send(dest.segment(1, Some(acks[0]), false, &data[..1000]))
            .await
            .unwrap();
        // Fill the whole window at once on the one that gave up its storage.
        let other = Target(2, 4321);
        for (index, chunk) in data.chunks(1024).enumerate().rev().take(3) {
            let seq = 1 + index as u32 * 1024;
            tx.send(other.segment(seq, Some(acks[1]), false, chunk))
                .await
                .unwrap();
        }
        for (index, chunk) in data.chunks(1024).enumerate().take(WINDOW / 1024 - 3) {
            let seq = 1 + index as u32 * 1024;
            tx.send(other.segment(seq, Some(acks[1]), false, chunk))
                .await
                .unwrap();
        }
        for (stream, expected) in [(0, &data[..2000]), (1, &data[..])] {
            let mut received = Vec::new();
            while received.len() < expected.len() {
                while frames.try_recv().is_ok() {}
                let mut bytes = [0; 4096];
                let mut read = ReadBuf::new(&mut bytes);
                poll_fn(|cx| Pin::new(&mut streams[stream]).poll_read(cx, &mut read))
                    .await
                    .unwrap();
                assert!(!read.filled().is_empty());
                received.extend_from_slice(read.filled());
            }
            assert!(received == expected);
        }
    })
    .await
    .expect("a resting connection did not resume");
    task.abort();
}
