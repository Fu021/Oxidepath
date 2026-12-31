use super::*;
use futures_util::{Sink, Stream};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::pin::pin;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_smoltcp::{
    NetConfig,
    device::{AsyncDevice, DeviceCapabilities},
    smoltcp::{
        iface::Config,
        phy::Medium,
        wire::{HardwareAddress, IpCidr},
    },
};
use tokio_util::sync::PollSender;

const LIMIT: Duration = Duration::from_secs(20);

/// The peer's end of the wire.
struct Wire {
    receive: mpsc::Receiver<Packet>,
    send: PollSender<Packet>,
    capabilities: DeviceCapabilities,
}

impl AsyncDevice for Wire {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.capabilities
    }
}

impl Stream for Wire {
    type Item = io::Result<Packet>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receive.poll_recv(cx).map(|packet| packet.map(Ok))
    }
}

impl Sink<Packet> for Wire {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send
            .poll_reserve(cx)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Packet) -> io::Result<()> {
        self.send
            .send_item(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Drops one packet in `loss` on average.
async fn lossy(mut from: mpsc::Receiver<Packet>, to: mpsc::Sender<Packet>, loss: u32, seed: u64) {
    let mut random = StdRng::seed_from_u64(seed);
    while let Some(packet) = from.recv().await {
        if loss > 0 && random.random_ratio(1, loss) {
            continue;
        }
        if to.send(packet).await.is_err() {
            break;
        }
    }
}

/// An engine at 10.0.0.2 facing a smoltcp stack at 10.0.0.1.
fn pair(algorithm: Algorithm, loss: u32) -> (Net, tokio_smoltcp::Net) {
    let (input, incoming) = mpsc::channel(256);
    let (others, _) = mpsc::channel(1);
    let (output, sent) = mpsc::channel(32);
    let net = Net::start(
        "10.0.0.2".parse().unwrap(),
        1400,
        algorithm,
        incoming,
        others,
        output,
    );
    let (to_peer, receive) = mpsc::channel(256);
    let (send, from_peer) = mpsc::channel(256);
    tokio::spawn(lossy(sent, to_peer, loss, 1));
    tokio::spawn(lossy(from_peer, input, loss, 2));
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = 1400;
    let address = "10.0.0.1/24".parse::<IpCidr>().unwrap();
    let peer = tokio_smoltcp::Net::new(
        Wire {
            receive,
            send: PollSender::new(send),
            capabilities,
        },
        NetConfig::new(
            Config::new(HardwareAddress::Ip),
            address,
            vec![address.address()],
        ),
    );
    (net, peer)
}

fn data(seed: u64, length: usize) -> Vec<u8> {
    let mut data = vec![0; length];
    StdRng::seed_from_u64(seed).fill(&mut data[..]);
    data
}

#[tokio::test]
async fn both_directions_survive_loss() {
    for algorithm in [
        Algorithm::Cubic,
        Algorithm::Reno,
        Algorithm::Bbr,
        Algorithm::Bbr3,
    ] {
        let (net, peer) = pair(algorithm, 50);
        let address = "10.0.0.1:80".parse().unwrap();
        let mut listener = peer.tcp_bind(address).await.unwrap();
        let (up, down) = (data(3, 300_000), data(4, 200_000));
        let (expected, reply) = (up.clone(), down.clone());
        let server = tokio::spawn(async move {
            let (mut stream, from) = listener.accept().await.unwrap();
            assert_eq!(from.ip(), "10.0.0.2".parse::<IpAddr>().unwrap());
            let mut received = vec![0; expected.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert!(received == expected);
            stream.write_all(&reply).await.unwrap();
            stream.flush().await.unwrap();
            // Stay until the client has everything and ends the connection.
            let _ = stream.read_u8().await;
        });
        timeout(LIMIT, async {
            let mut stream = net.connect(address).await.unwrap();
            stream.write_all(&up).await.unwrap();
            let mut received = vec![0; down.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert!(received == down);
            stream.shutdown().await.unwrap();
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}

/// Talks to the engine packet by packet.
struct Script {
    net: Net,
    input: mpsc::Sender<Packet>,
    output: mpsc::Receiver<Packet>,
}

const LOCAL: &str = "10.0.0.2";
const PEER: &str = "10.0.0.1:80";

impl Script {
    fn new() -> Self {
        Self::with_capacity(256)
    }

    fn with_capacity(capacity: usize) -> Self {
        let (input, incoming) = mpsc::channel(256);
        let (others, _) = mpsc::channel(1);
        let (output, sent) = mpsc::channel(capacity);
        Self {
            net: Net::start(
                LOCAL.parse().unwrap(),
                1040,
                Algorithm::Cubic,
                incoming,
                others,
                output,
            ),
            input,
            output: sent,
        }
    }

    async fn next(&mut self) -> (u16, Segment, Packet) {
        let packet = timeout(LIMIT, self.output.recv()).await.unwrap().unwrap();
        let Inbound::Tcp {
            source, segment, ..
        } = wire::parse(&packet)
        else {
            panic!("not TCP");
        };
        let payload = packet[segment.payload.clone()].to_vec();
        (source.port(), segment, payload)
    }

    async fn send(&self, port: u16, seq: u32, ack: u32, flags: u8, options: &[u8], data: &[u8]) {
        let header = Header {
            source: PEER.parse().unwrap(),
            destination: SocketAddr::new(LOCAL.parse().unwrap(), port),
            seq,
            ack,
            flags,
            window: if flags & SYN == 0 { 1000 } else { u16::MAX },
            options,
        };
        let packet = header.build(data.len(), |packet| packet.extend_from_slice(data));
        self.input.send(packet).await.unwrap();
    }

    /// A connection whose next sequence numbers are the returned ones.
    async fn open(&mut self) -> (TcpStream, u16, u32, u32) {
        let net = self.net.clone();
        let connect =
            tokio::spawn(async move { net.connect(PEER.parse().unwrap()).await.unwrap() });
        let (port, syn, _) = self.next().await;
        assert_eq!(syn.flags, SYN);
        assert_eq!((syn.mss, syn.sack_permitted), (Some(1000), true));
        let ours = syn.seq.wrapping_add(1);
        // Long enough that a busy machine does not trigger early probes.
        tokio::time::sleep(Duration::from_millis(100)).await;
        // MSS 1000, window scale 7, SACK.
        let options = [2, 4, 3, 232, 1, 3, 3, 7, 1, 1, 4, 2];
        // The peer's numbers wrap around soon.
        let theirs = u32::MAX - 500;
        self.send(port, theirs - 1, ours, SYN | ACK, &options, &[])
            .await;
        let (_, ack, _) = self.next().await;
        assert_eq!((ack.flags, ack.seq, ack.ack), (ACK, ours, theirs));
        (connect.await.unwrap(), port, ours, theirs)
    }
}

#[tokio::test]
async fn fast_retransmit_acks_are_preserved_within_a_batch() {
    let mut script = Script::new();
    let (_stream, port, ours, theirs) = script.open().await;
    let at = |offset: u32| theirs.wrapping_add(offset);
    for start in [0, 7000] {
        // Queue an entire burst without yielding to the receiver. Keep
        // three distinct SACKs and coalesce the rest of this same gap.
        for offset in (1000..=6000).step_by(1000) {
            script
                .send(port, at(start + offset), ours, ACK, &[], &[1; 1000])
                .await;
        }
        for end in [2000, 3000, 4000, 7000] {
            let (_, ack, _) = script.next().await;
            assert_eq!(ack.ack, at(start));
            assert_eq!(ack.sack_blocks, 1);
            assert_eq!(ack.sack[0], (at(start + 1000), at(start + end)));
        }
        script
            .send(port, at(start), ours, ACK, &[], &[2; 1000])
            .await;
        let (_, ack, _) = script.next().await;
        assert_eq!((ack.ack, ack.sack_blocks), (at(start + 7000), 0));
    }
}

#[tokio::test]
async fn a_large_gap_coalesces_until_the_missing_range_shrinks() {
    let mut script = Script::new();
    let (_stream, port, ours, theirs) = script.open().await;
    let at = |offset: u32| theirs.wrapping_add(offset);
    for offset in (6000..=9000).step_by(1000) {
        script
            .send(port, at(offset), ours, ACK, &[], &[1; 1000])
            .await;
    }
    let (_, ack, _) = script.next().await;
    assert_eq!(ack.ack, theirs);
    assert_eq!(ack.sack[0], (at(6000), at(10000)));
    for offset in [1000, 2000, 3000] {
        script
            .send(port, at(offset), ours, ACK, &[], &[1; 1000])
            .await;
    }
    for end in [2000, 3000, 4000] {
        let (_, ack, _) = script.next().await;
        assert_eq!(ack.ack, theirs);
        assert_eq!(ack.sack[0], (at(1000), at(end)));
    }
}

#[tokio::test]
async fn a_full_queue_still_delivers_the_latest_gap_ack() {
    let mut script = Script::with_capacity(1);
    let (_stream, port, ours, theirs) = script.open().await;
    let at = |offset: u32| theirs.wrapping_add(offset);
    for offset in [1000, 2000, 3000] {
        script
            .send(port, at(offset), ours, ACK, &[], &[1; 1000])
            .await;
    }
    for end in [2000, 4000] {
        let (_, ack, _) = script.next().await;
        assert_eq!(ack.ack, theirs);
        assert_eq!(ack.sack[0], (at(1000), at(end)));
    }
}

#[tokio::test]
async fn a_gap_is_reported_and_filled_once() {
    let mut script = Script::new();
    let (mut stream, port, ours, theirs) = script.open().await;
    let bytes = data(5, 3000);
    let at = |offset: u32| theirs.wrapping_add(offset);
    script
        .send(port, at(1000), ours, ACK, &[], &bytes[1000..2000])
        .await;
    let (_, ack, _) = script.next().await;
    assert_eq!((ack.ack, ack.sack_blocks), (theirs, 1));
    assert_eq!(ack.sack[0], (at(1000), at(2000)));
    script
        .send(port, at(0), ours, ACK, &[], &bytes[..1000])
        .await;
    let (_, ack, _) = script.next().await;
    assert_eq!((ack.ack, ack.sack_blocks), (at(2000), 0));
    // Data that was already there is reported as a duplicate.
    script
        .send(port, at(1000), ours, ACK, &[], &bytes[1000..2000])
        .await;
    let (_, ack, _) = script.next().await;
    assert_eq!((ack.ack, ack.sack[0]), (at(2000), (at(1000), at(2000))));
    script
        .send(port, at(2000), ours, ACK | FIN, &[], &bytes[2000..])
        .await;
    let (_, ack, _) = script.next().await;
    assert_eq!(ack.ack, at(3001));
    let mut received = Vec::new();
    timeout(LIMIT, stream.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received == bytes);
    // Our side closes too, and a repeated FIN still gets an answer.
    drop(stream);
    let (_, fin, _) = script.next().await;
    assert_eq!((fin.flags & FIN, fin.seq), (FIN, ours));
    script
        .send(port, at(3001), ours.wrapping_add(1), ACK, &[], &[])
        .await;
    for _ in 0..2 {
        script
            .send(port, at(3000), ours.wrapping_add(1), ACK | FIN, &[], &[])
            .await;
        let (_, ack, _) = script.next().await;
        assert_eq!((ack.flags, ack.ack), (ACK, at(3001)));
        assert_eq!(ack.seq, ours.wrapping_add(1));
    }
}

#[tokio::test]
async fn only_the_missing_segment_is_sent_again() {
    retransmit_gap(1000).await;
}

#[tokio::test]
async fn partial_ack_only_retransmits_the_unacknowledged_tail() {
    retransmit_gap(1300).await;
}

async fn retransmit_gap(acknowledged_bytes: usize) {
    let mut script = Script::new();
    let (mut stream, port, ours, theirs) = script.open().await;
    let bytes = data(6, 5000);
    stream.write_all(&bytes).await.unwrap();
    for index in 0..5u32 {
        let (_, segment, payload) = script.next().await;
        assert_eq!(segment.seq, ours.wrapping_add(index * 1000));
        assert_eq!(payload, bytes[index as usize * 1000..][..1000]);
    }
    // Segments 0, 2, 3 and 4 arrived, optionally with a prefix of segment 1.
    let (from, to) = (ours.wrapping_add(2000), ours.wrapping_add(5000));
    let mut sack = vec![1, 1, 5, 10];
    sack.extend_from_slice(&from.to_be_bytes());
    sack.extend_from_slice(&to.to_be_bytes());
    let acknowledged = ours.wrapping_add(acknowledged_bytes as u32);
    script
        .send(port, theirs, acknowledged, ACK, &sack, &[])
        .await;
    let (_, again, payload) = script.next().await;
    assert_eq!(again.seq, acknowledged);
    assert_eq!(payload, bytes[acknowledged_bytes..2000]);
    script.send(port, theirs, to, ACK, &[], &[]).await;
    // Nothing else is outstanding, so the next packet is the end.
    stream.shutdown().await.unwrap();
    let (_, fin, _) = script.next().await;
    assert_eq!((fin.flags & FIN, fin.seq), (FIN, to));
}

#[tokio::test]
async fn resets_and_unknown_segments_are_handled() {
    let mut script = Script::new();
    let (mut stream, port, ours, theirs) = script.open().await;
    // A guess inside the window only provokes an acknowledgement.
    script
        .send(port, theirs.wrapping_add(9), ours, RST, &[], &[])
        .await;
    let (_, challenge, _) = script.next().await;
    assert_eq!((challenge.flags, challenge.ack), (ACK, theirs));
    script.send(port, theirs, ours, RST, &[], &[]).await;
    let error = timeout(LIMIT, stream.read_u8()).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    let error = stream.write_all(b"x").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    // The connection is gone, so further segments are refused.
    script.send(port, theirs, ours, ACK, &[], b"late").await;
    let (_, reset, _) = script.next().await;
    assert_eq!((reset.flags, reset.seq), (RST, ours));

    let net = script.net.clone();
    let connect = tokio::spawn(async move { net.connect(PEER.parse().unwrap()).await });
    let (port, syn, _) = script.next().await;
    script
        .send(port, 0, syn.seq.wrapping_add(1), RST | ACK, &[], &[])
        .await;
    let error = connect.await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn a_narrower_path_splits_what_was_too_big() {
    let mut script = Script::new();
    let (mut stream, port, ours, theirs) = script.open().await;
    let bytes = data(7, 1000);
    stream.write_all(&bytes).await.unwrap();
    script.next().await;
    let quoted = Header {
        source: SocketAddr::new(LOCAL.parse().unwrap(), port),
        destination: PEER.parse().unwrap(),
        seq: ours,
        ack: 0,
        flags: ACK,
        window: 0,
        options: &[],
    }
    .build(0, |_| {});
    let mut icmp = vec![
        0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 9, 10, 0, 0, 2,
    ];
    icmp.extend_from_slice(&[3, 4, 0, 0, 0, 0, 2, 168]);
    icmp.extend_from_slice(&quoted[..28]);
    script.input.send(icmp).await.unwrap();
    let mut received = Vec::new();
    for length in [640, 360] {
        let (_, segment, payload) = script.next().await;
        assert_eq!(segment.seq, ours.wrapping_add(received.len() as u32));
        assert_eq!(payload.len(), length);
        received.extend(payload);
    }
    assert!(received == bytes);
    script
        .send(port, theirs, ours.wrapping_add(1000), ACK, &[], &[])
        .await;
}

#[tokio::test]
async fn an_abandoned_attempt_and_a_stopped_engine_leave_nothing_behind() {
    let mut script = Script::new();
    let net = script.net.clone();
    {
        let mut connect = pin!(net.connect(PEER.parse().unwrap()));
        tokio::select! {
            _ = &mut connect => panic!("connected"),
            _ = script.next() => {}
        }
    }
    timeout(LIMIT, async {
        while !net.shared.table.lock().unwrap().connections.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (mut stream, ..) = script.open().await;
    drop(script.input);
    let error = timeout(LIMIT, stream.read_u8()).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(net.connect(PEER.parse().unwrap()).await.is_err());
}
