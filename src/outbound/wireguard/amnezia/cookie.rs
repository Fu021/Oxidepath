use std::{
    io,
    time::{Duration, Instant},
};

use aws_lc_rs::rand;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use subtle::ConstantTimeEq;

use super::{key, keyed_mac};

const COOKIE_LIFETIME: Duration = Duration::from_secs(120);

pub(super) struct State {
    local_cipher: XChaCha20Poly1305,
    remote_cipher: XChaCha20Poly1305,
    received_handshake: Option<Handshake>,
    sent_handshake: Option<Handshake>,
    issued_cookie: Option<Cookie>,
    accepted_cookie: Option<Cookie>,
}

impl State {
    pub(super) fn new(local: &[u8; 32], remote: &[u8; 32]) -> Self {
        Self {
            local_cipher: XChaCha20Poly1305::new(&key(b"cookie--", local).into()),
            remote_cipher: XChaCha20Poly1305::new(&key(b"cookie--", remote).into()),
            received_handshake: None,
            sent_handshake: None,
            issued_cookie: None,
            accepted_cookie: None,
        }
    }

    pub(super) fn received_handshake(&mut self, packet: &mut [u8], kind: u32, key: &[u8; 32]) {
        let mac2_offset = packet.len() - 16;
        let mac1_offset = mac2_offset - 16;
        let wire = packet[mac1_offset..mac2_offset].try_into().unwrap();
        let valid_cookie = Cookie::active(&self.issued_cookie).filter(|&cookie| {
            let mac = keyed_mac(cookie, &packet[..mac2_offset]);
            bool::from(mac.ct_eq(&packet[mac2_offset..]))
        });

        packet[..4].copy_from_slice(&kind.to_le_bytes());
        let canonical = keyed_mac(key, &packet[..mac1_offset]);
        packet[mac1_offset..mac2_offset].copy_from_slice(&canonical);
        let mac2 = valid_cookie.map_or([0; 16], |cookie| keyed_mac(cookie, &packet[..mac2_offset]));
        packet[mac2_offset..].copy_from_slice(&mac2);
        self.received_handshake = Some(Handshake::new(packet, canonical, wire));
    }

    pub(super) fn sent_handshake(&mut self, packet: &mut [u8], key: &[u8; 32]) {
        let mac2_offset = packet.len() - 16;
        let mac1_offset = mac2_offset - 16;
        let canonical = packet[mac1_offset..mac2_offset].try_into().unwrap();
        let wire = keyed_mac(key, &packet[..mac1_offset]);
        packet[mac1_offset..mac2_offset].copy_from_slice(&wire);
        let mac2 = Cookie::active(&self.accepted_cookie)
            .map_or([0; 16], |cookie| keyed_mac(cookie, &packet[..mac2_offset]));
        packet[mac2_offset..].copy_from_slice(&mac2);
        self.sent_handshake = Some(Handshake::new(packet, canonical, wire));
    }

    pub(super) fn receive_reply(&mut self, packet: &mut [u8]) -> Option<()> {
        let handshake = self.sent_handshake.as_ref()?.for_reply(packet)?;
        let cookie = open(&self.remote_cipher, packet, &handshake.wire)?;
        seal(&self.remote_cipher, packet, &handshake.canonical, &cookie).ok()?;
        self.accepted_cookie = Some(Cookie::new(cookie));
        Some(())
    }

    pub(super) fn send_reply(&mut self, packet: &mut [u8]) -> io::Result<()> {
        let handshake = self
            .received_handshake
            .as_ref()
            .and_then(|handshake| handshake.for_reply(packet))
            .ok_or_else(|| io::Error::other("AmneziaWG Cookie reply has no handshake"))?;
        let cookie = open(&self.local_cipher, packet, &handshake.canonical)
            .ok_or_else(|| io::Error::other("invalid internal WireGuard Cookie reply"))?;
        seal(&self.local_cipher, packet, &handshake.wire, &cookie)?;
        self.issued_cookie = Some(Cookie::new(cookie));
        Ok(())
    }
}

struct Handshake {
    sender: [u8; 4],
    canonical: [u8; 16],
    wire: [u8; 16],
}

impl Handshake {
    fn new(packet: &[u8], canonical: [u8; 16], wire: [u8; 16]) -> Self {
        Self {
            sender: packet[4..8].try_into().unwrap(),
            canonical,
            wire,
        }
    }

    fn for_reply(&self, packet: &[u8]) -> Option<&Self> {
        (self.sender == packet[4..8]).then_some(self)
    }
}

struct Cookie {
    issued: Instant,
    value: [u8; 16],
}

impl Cookie {
    fn new(value: [u8; 16]) -> Self {
        Self {
            issued: Instant::now(),
            value,
        }
    }

    fn active(cookie: &Option<Self>) -> Option<&[u8; 16]> {
        cookie
            .as_ref()
            .filter(|cookie| cookie.issued.elapsed() < COOKIE_LIFETIME)
            .map(|cookie| &cookie.value)
    }
}

fn open(cipher: &XChaCha20Poly1305, packet: &[u8], mac: &[u8; 16]) -> Option<[u8; 16]> {
    let mut cookie: [u8; 16] = packet[32..48].try_into().unwrap();
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&packet[8..32]),
            mac,
            &mut cookie,
            packet[48..64].into(),
        )
        .ok()?;
    Some(cookie)
}

fn seal(
    cipher: &XChaCha20Poly1305,
    packet: &mut [u8],
    mac: &[u8; 16],
    cookie: &[u8; 16],
) -> io::Result<()> {
    rand::fill(&mut packet[8..32]).map_err(io::Error::other)?;
    let (header, body) = packet.split_at_mut(32);
    body[..16].copy_from_slice(cookie);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&header[8..32]), mac, &mut body[..16])
        .map_err(|_| io::Error::other("could not encrypt AmneziaWG Cookie"))?;
    body[16..32].copy_from_slice(&tag);
    Ok(())
}
