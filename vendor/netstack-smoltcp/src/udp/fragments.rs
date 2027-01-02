//! Reassemble UDP payloads before inspecting their ports or UDP length.

use std::{
    borrow::Cow, collections::HashMap, future::Future, net::IpAddr, pin::Pin, task::Context,
    time::Duration,
};

use etherparse::{defrag::IpDefragBuf, IpFragOffset, IpNumber};
use smoltcp::wire::{IpProtocol, Ipv6FragmentHeader};
use tokio::time::{self, Instant, Sleep};

use crate::packet::IpPacket;

// Bound both the number of partial datagrams and the work spent merging
// non-contiguous ranges. In-order fragments take only one range.
const MAX_PENDING: usize = 32;
const MAX_RANGES: usize = 64;
const LIFETIME: Duration = Duration::from_secs(30);

type Key = (IpAddr, IpAddr, u32);

#[derive(Default)]
pub(super) struct Fragments {
    pending: HashMap<Key, (Instant, IpDefragBuf)>,
    expiry: Option<Pin<Box<Sleep>>>,
}

impl Fragments {
    pub(super) fn payload<'a>(&mut self, ip: &IpPacket<&'a [u8]>) -> Option<Cow<'a, [u8]>> {
        let payload = ip.payload();
        let (id, offset, more, data) = match ip {
            IpPacket::Ipv4(header) if header.more_frags() || header.frag_offset() != 0 => (
                u32::from(header.ident()),
                // smoltcp returns bytes, etherparse takes eight-byte units.
                IpFragOffset::try_new(header.frag_offset() / 8).ok()?,
                header.more_frags(),
                payload,
            ),
            IpPacket::Ipv6(header) if header.next_header() == IpProtocol::Ipv6Frag => {
                let (fields, data) = payload.split_first_chunk::<8>()?;
                if fields[0] != u8::from(IpProtocol::Udp) {
                    return None;
                }
                // smoltcp's fragment-specific fields start after the Next
                // Header and reserved bytes. Its IPv6 offset is in units of 8.
                let frag = Ipv6FragmentHeader::new_checked(&fields[2..]).ok()?;
                if !frag.more_frags() && frag.frag_offset() == 0 {
                    return Some(Cow::Borrowed(data));
                }
                (
                    frag.ident(),
                    IpFragOffset::try_new(frag.frag_offset()).ok()?,
                    frag.more_frags(),
                    data,
                )
            }
            _ => return Some(Cow::Borrowed(payload)),
        };
        let key = (ip.src_addr(), ip.dst_addr(), id);
        self.add(key, offset, more, data).map(Cow::Owned)
    }

    fn add(&mut self, key: Key, offset: IpFragOffset, more: bool, data: &[u8]) -> Option<Vec<u8>> {
        let (expires, mut buf) = match self.pending.remove(&key) {
            Some(entry) => entry,
            None if self.pending.len() == MAX_PENDING => return None,
            None => (
                Instant::now() + LIFETIME,
                IpDefragBuf::new(IpNumber::UDP, Vec::new(), Vec::new()),
            ),
        };
        // Discard the entire datagram on overlap or inconsistent lengths.
        let start = offset.byte_offset();
        let end = start.checked_add(u16::try_from(data.len()).ok()?)?;
        if data.is_empty()
            || (!more && buf.data().len() > usize::from(end))
            || buf
                .sections()
                .iter()
                .any(|s| start < s.end && end > s.start)
        {
            return None;
        }
        buf.add(offset, more, data).ok()?;
        if buf.is_complete() {
            return Some(buf.take_bufs().0);
        }
        if buf.sections().len() <= MAX_RANGES {
            self.pending.insert(key, (expires, buf));
        }
        None
    }

    // A single timer per listener also releases incomplete datagrams when
    // no further packets arrive. Later fragments never extend the deadline.
    pub(super) fn poll_expiry(&mut self, cx: &mut Context<'_>) {
        loop {
            if self.pending.is_empty() {
                self.expiry = None;
                return;
            }
            let timer = self.expiry.get_or_insert_with(|| {
                let next = self.pending.values().map(|(at, _)| *at).min().unwrap();
                Box::pin(time::sleep_until(next))
            });
            if timer.as_mut().poll(cx).is_pending() {
                return;
            }
            let now = Instant::now();
            self.pending.retain(|_, (at, _)| *at > now);
            self.expiry = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StackBuilder;
    use etherparse::PacketBuilder;
    use futures::{task::noop_waker_ref, SinkExt, StreamExt};

    #[tokio::test]
    async fn reversed_fragments_and_an_unrelated_datagram_share_the_reader() {
        let (mut input, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
        let (mut reader, _) = udp.unwrap().split();
        let payload = vec![5; 1492];
        let mut v6 = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .udp(12345, 53)
            .write(&mut v6, &payload)
            .unwrap();
        let fragment = |offset: usize, more: bool, data: &[u8]| {
            let mut frame = v6[..40].to_vec();
            frame[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            frame[6] = u8::from(IpProtocol::Ipv6Frag);
            frame.extend_from_slice(&[u8::from(IpProtocol::Udp), 0]);
            frame.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
            frame.extend_from_slice(&57u32.to_be_bytes());
            frame.extend_from_slice(data);
            frame
        };
        let mut small = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64)
            .udp(23456, 53)
            .write(&mut small, b"small")
            .unwrap();
        let (head, tail) = v6[40..].split_at(1448);
        input.send(fragment(1448, false, tail)).await.unwrap();
        input.send(small).await.unwrap();
        input.send(fragment(0, true, head)).await.unwrap();
        input.send(fragment(0, false, &v6[40..])).await.unwrap();
        drop(input);
        assert_eq!(reader.next().await.unwrap().0, b"small");
        for _ in 0..2 {
            let (received, src, dst) = reader.next().await.unwrap();
            assert_eq!(received, payload);
            assert_eq!((src.port(), dst.port()), (12345, 53));
        }
        assert!(reader.next().await.is_none());
    }

    #[tokio::test]
    async fn pending_datagrams_are_bounded_and_expire_without_new_input() {
        let mut pool = Fragments::default();
        let key = |id| {
            (
                IpAddr::from([192, 0, 2, 1]),
                IpAddr::from([192, 0, 2, 2]),
                id,
            )
        };
        let start = IpFragOffset::try_new(0).unwrap();
        for i in 0..=MAX_PENDING {
            assert!(pool.add(key(i as u32), start, true, &[0; 16]).is_none());
        }
        assert_eq!(pool.pending.len(), MAX_PENDING);
        assert!(!pool.pending.contains_key(&key(MAX_PENDING as u32)));
        let next = IpFragOffset::try_new(2).unwrap();
        assert_eq!(pool.add(key(0), next, false, &[1; 8]).unwrap().len(), 24);
        let overlap = IpFragOffset::try_new(1).unwrap();
        assert!(pool.add(key(1), overlap, false, &[2; 16]).is_none());
        assert!(!pool.pending.contains_key(&key(1)));
        let mut cx = Context::from_waker(noop_waker_ref());
        pool.poll_expiry(&mut cx);
        assert!(pool.expiry.is_some());
        let past = Instant::now() - Duration::from_secs(1);
        for (at, _) in pool.pending.values_mut() {
            *at = past;
        }
        pool.expiry.as_mut().unwrap().as_mut().reset(past);
        pool.poll_expiry(&mut cx);
        assert!(pool.pending.is_empty());
        assert!(pool.expiry.is_none());
    }
}
