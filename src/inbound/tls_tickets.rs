//! Stateless TLS session tickets as long as those of Go's `crypto/tls`.

use std::{io, sync::Arc};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, MAX_TAG_LEN, NONCE_LEN, Nonce, UnboundKey};
use tokio_rustls::rustls::{
    crypto::GetRandomFailed, server::ProducesTickets, ticketer::TicketRotator,
};

/// How long a key issues tickets. They are accepted until the next key retires as well, which
/// adds up to the seven days Go advertises.
const ROTATION: u32 = 7 * 24 * 60 * 60 / 2;

pub(super) fn ticketer() -> io::Result<Arc<dyn ProducesTickets>> {
    let rotator = TicketRotator::new(ROTATION, || {
        Tickets::new()
            .map(|tickets| Box::new(tickets) as Box<dyn ProducesTickets>)
            .ok_or(GetRandomFailed)
    });
    Ok(Arc::new(rotator.map_err(io::Error::other)?))
}

#[derive(Debug)]
struct Tickets(LessSafeKey);

impl Tickets {
    fn new() -> Option<Self> {
        let mut key = [0; 32];
        aws_lc_rs::rand::fill(&mut key).ok()?;
        let key = UnboundKey::new(&AES_256_GCM, &key).ok()?;
        Some(Self(LessSafeKey::new(key)))
    }
}

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        ROTATION
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.encrypt_sized(plain, 0)
    }

    fn encrypt_sized(&self, plain: &[u8], size: usize) -> Option<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).ok()?;
        let mut ticket = Vec::with_capacity(size.max(NONCE_LEN + plain.len() + MAX_TAG_LEN));
        ticket.extend_from_slice(&nonce);
        ticket.extend_from_slice(plain);
        ticket.resize(ticket.len().max(size.saturating_sub(MAX_TAG_LEN)), 0);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut ticket[NONCE_LEN..],
            )
            .ok()?;
        ticket.extend_from_slice(tag.as_ref());
        Some(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let (nonce, sealed) = ticket.split_first_chunk::<NONCE_LEN>()?;
        let mut sealed = sealed.to_vec();
        let length = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut sealed,
            )
            .ok()?
            .len();
        sealed.truncate(length);
        Some(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_have_the_requested_size() {
        let tickets = Tickets::new().unwrap();
        for (length, size, sealed) in [(55, 105, 105), (100, 105, 128), (77, 105, 105)] {
            let plain = vec![7; length];
            let ticket = tickets.encrypt_sized(&plain, size).unwrap();
            assert_eq!(ticket.len(), sealed);
            let opened = tickets.decrypt(&ticket).unwrap();
            assert_eq!(opened[..length], plain);
            assert!(opened[length..].iter().all(|byte| *byte == 0));
        }
        let ticket = tickets.encrypt(&[1; 8]).unwrap();
        assert!(Tickets::new().unwrap().decrypt(&ticket).is_none());
        assert!(tickets.decrypt(&ticket[..5]).is_none());
    }
}
