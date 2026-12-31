use super::*;

fn open(algorithm: Algorithm, selective: bool, now: Instant) -> Connection {
    let mut stream = Connection::new(
        "192.0.2.1:20000".parse().unwrap(),
        "192.0.2.2:80".parse().unwrap(),
        100,
        1500,
        algorithm,
        now,
    );
    stream.state = State::Open;
    stream.selective = selective;
    stream.peer_limit = 65_535;
    stream
}

fn acknowledge_all(stream: &mut Connection, now: Instant) {
    let ack = Segment {
        window: 65_535,
        ..Segment::default()
    };
    stream.on_ack(stream.next, 0, &ack, now);
    assert!(stream.sent.is_empty());
    assert_eq!(stream.in_flight, 0);
}

fn transfer(stream: &mut Connection, mut now: Instant) {
    for _ in 0..1024 {
        stream.buffer.write(&[1; 1000]);
        stream.send_new(1000, false, now);
        now += Duration::from_millis(10);
        acknowledge_all(stream, now);
    }
}

#[test]
fn non_sack_upload_never_allocates_a_rack_history() {
    let now = Instant::now();
    let mut stream = open(Algorithm::Cubic, false, now);
    transfer(&mut stream, now);
    assert_eq!(stream.order.capacity(), 0);
}

#[test]
fn replacing_the_tail_probe_does_not_pin_later_bbr_samples() {
    let now = Instant::now();
    let mut stream = open(Algorithm::Bbr3, true, now);
    stream.buffer.write(b"tail");
    stream.send_new(4, false, now);
    stream.on_retransmit_timer(now + MS * 100);
    assert!(stream.probe);
    assert!(stream.transmit_data(now + MS * 100).is_some());
    acknowledge_all(&mut stream, now + MS * 110);
    transfer(&mut stream, now + MS * 120);
    let Control::Bbr3(bbr) = &stream.control else {
        unreachable!()
    };
    assert_eq!(bbr.history_len(), 0);
}

#[test]
fn a_smaller_mtu_retires_the_original_bbr_sample() {
    let now = Instant::now();
    let mut stream = open(Algorithm::Bbr3, true, now);
    stream.buffer.write(&[1; 1400]);
    stream.send_new(1400, false, now);
    stream.on_trouble(stream.seq(0), Trouble::TooBig(1040), now + MS);
    assert_eq!(stream.mss, 1000);
    stream.retransmit(0, now + MS);
    stream.retransmit(1, now + MS);
    assert_eq!(stream.in_flight, 1400);
    acknowledge_all(&mut stream, now + MS * 12);
    transfer(&mut stream, now + MS * 20);
    let Control::Bbr3(bbr) = &stream.control else {
        unreachable!()
    };
    assert_eq!(bbr.history_len(), 0);
}
