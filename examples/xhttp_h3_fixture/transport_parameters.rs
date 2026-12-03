use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use hyper::body::Buf;
use quinn_proto::{DatagramEvent, Endpoint, ServerConfig};

use super::Failure;

pub(super) fn observe(bind: SocketAddr, config: ServerConfig) -> Result<(), Failure> {
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    println!("{}", socket.local_addr()?);
    let mut endpoint = Endpoint::new(Default::default(), Some(Arc::new(config)), true, None);
    let mut datagram = [0; 65536];
    let mut response = Vec::new();
    let mut current = None;
    loop {
        let (len, address) = socket.recv_from(&mut datagram)?;
        let now = Instant::now();
        response.clear();
        let event = endpoint.handle(
            now,
            address,
            Some(bind.ip()),
            None,
            datagram[..len].into(),
            &mut response,
        );
        match event {
            Some(DatagramEvent::NewConnection(incoming)) => {
                current = Some(
                    endpoint
                        .accept(incoming, now, &mut response, None)
                        .map_err(|error| error.cause)?,
                );
            }
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some((active, connection)) = &mut current
                    && *active == handle
                {
                    connection.handle_event(event);
                }
            }
            Some(DatagramEvent::Response(transmit)) => {
                socket.send_to(&response[..transmit.size], transmit.destination)?;
            }
            None => {}
        }
        if let Some((_, connection)) = &current
            && let Some(parameters) = connection
                .crypto_session()
                .transport_parameters()
                .map_err(io::Error::other)?
        {
            let mut encoded = Vec::new();
            parameters.write(&mut encoded);
            eprintln!("{}", serde_json::to_string(&windows(&encoded)?)?);
            return Ok(());
        }
    }
}

fn windows(mut encoded: &[u8]) -> Result<[u64; 4], io::Error> {
    let mut windows = [0; 4];
    while encoded.has_remaining() {
        let id = read_varint(&mut encoded)?;
        let length = usize::try_from(read_varint(&mut encoded)?).map_err(io::Error::other)?;
        if length > encoded.remaining() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if (4..=7).contains(&id) {
            let mut value = &encoded[..length];
            windows[(id - 4) as usize] = read_varint(&mut value)?;
        }
        encoded.advance(length);
    }
    Ok(windows)
}

fn read_varint(input: &mut &[u8]) -> Result<u64, io::Error> {
    let Some(&first) = input.first() else {
        return Err(io::ErrorKind::UnexpectedEof.into());
    };
    let length = 1usize << (first >> 6);
    if input.len() < length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let value = input[1..length]
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    input.advance(length);
    Ok(value)
}
