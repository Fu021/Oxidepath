use bytes::Bytes;
use tracing::{debug, trace, trace_span};

use super::{Connection, SentFrames, spaces::SentPacket};
use crate::{
    ConnectionId, Instant, TransportError, TransportErrorCode,
    connection::ConnectionSide,
    frame::{self, Close, FrameStruct},
    packet::{Header, InitialHeader, LongType, PacketNumber, PartialEncode, SpaceId},
};

pub(super) struct PacketBuilder {
    pub(super) datagram_start: usize,
    pub(super) space: SpaceId,
    pub(super) partial_encode: PartialEncode,
    pub(super) ack_eliciting: bool,
    pub(super) exact_number: u64,
    pub(super) short_header: bool,
    /// Smallest absolute position in the associated buffer that must be occupied by this packet's
    /// frames
    pub(super) min_size: usize,
    /// Largest absolute position in the associated buffer that may be occupied by this packet's
    /// frames
    pub(super) max_size: usize,
    pub(super) tag_len: usize,
    /// Absolute position in the associated buffer where padding goes, instead of the end
    pub(super) padding_start: Option<usize>,
    pub(super) _span: tracing::span::EnteredSpan,
}

impl PacketBuilder {
    /// Write a new packet header to `buffer` and determine the packet's properties
    ///
    /// Marks the connection drained and returns `None` if the confidentiality limit would be
    /// violated, or an Initial token leaves insufficient space for frames.
    pub(super) fn new(
        now: Instant,
        space_id: SpaceId,
        dst_cid: ConnectionId,
        buffer: &mut Vec<u8>,
        buffer_capacity: usize,
        datagram_start: usize,
        ack_eliciting: bool,
        conn: &mut Connection,
    ) -> Option<Self> {
        let version = conn.version;
        // Initiate key update if we're approaching the confidentiality limit
        let sent_with_keys = conn.spaces[space_id].sent_with_keys;
        if space_id == SpaceId::Data {
            if sent_with_keys >= conn.key_phase_size {
                debug!("routine key update due to phase exhaustion");
                conn.force_key_update();
            }
        } else {
            let confidentiality_limit = conn.spaces[space_id]
                .crypto
                .as_ref()
                .map_or_else(
                    || &conn.zero_rtt_crypto.as_ref().unwrap().packet,
                    |keys| &keys.packet.local,
                )
                .confidentiality_limit();
            if sent_with_keys.saturating_add(1) == confidentiality_limit {
                // We still have time to attempt a graceful close
                conn.close_inner(
                    now,
                    Close::Connection(frame::ConnectionClose {
                        error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                        frame_type: None,
                        reason: Bytes::from_static(b"confidentiality limit reached"),
                    }),
                )
            } else if sent_with_keys > confidentiality_limit {
                // Confidentiality limited violated and there's nothing we can do
                conn.kill(
                    TransportError::AEAD_LIMIT_REACHED("confidentiality limit reached").into(),
                );
                return None;
            }
        }

        let space = &mut conn.spaces[space_id];
        let exact_number = match space_id {
            SpaceId::Data => conn.packet_number_filter.allocate(&mut conn.rng, space),
            _ => space.get_tx_number(),
        };

        let span = trace_span!("send", space = ?space_id, pn = exact_number).entered();

        let number = PacketNumber::new(exact_number, space.largest_acked_packet.unwrap_or(0));
        let header = match space_id {
            SpaceId::Data if space.crypto.is_some() => Header::Short {
                dst_cid,
                number,
                // quic-go does not use the spin bit.
                spin: false,
                key_phase: conn.key_phase,
            },
            SpaceId::Data => Header::Long {
                ty: LongType::ZeroRtt,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            SpaceId::Handshake => Header::Long {
                ty: LongType::Handshake,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            SpaceId::Initial => Header::Initial(InitialHeader {
                src_cid: conn.handshake_cid,
                dst_cid,
                token: match &conn.side {
                    ConnectionSide::Client { token, .. } => token.clone(),
                    ConnectionSide::Server { .. } => Bytes::new(),
                },
                number,
                version,
            }),
        };
        let partial_encode = header.encode(buffer);

        let (sample_size, tag_len) = if let Some(ref crypto) = space.crypto {
            (
                crypto.header.local.sample_size(),
                crypto.packet.local.tag_len(),
            )
        } else if space_id == SpaceId::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (zero_rtt.header.sample_size(), zero_rtt.packet.tag_len())
        } else {
            unreachable!();
        };

        // Each packet must be large enough for header protection sampling, i.e. the combined
        // lengths of the encoded packet number and protected payload must be at least 4 bytes
        // longer than the sample required for header protection. Further, each packet should be at
        // least tag_len + 6 bytes larger than the destination CID on incoming packets so that the
        // peer may send stateless resets that are indistinguishable from regular traffic.

        // pn_len + payload_len + tag_len >= sample_size + 4
        // payload_len >= sample_size + 4 - pn_len - tag_len
        let min_size = Ord::max(
            buffer.len() + (sample_size + 4).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 6,
        );
        let max_size = buffer_capacity.saturating_sub(tag_len);
        // A peer-provided Initial token can consume the space needed after the header.
        // Leave room for both a CONNECTION_CLOSE and a CRYPTO frame with data. The
        // CRYPTO writer uses a strict `< max_size` check, hence the extra byte;
        // CONNECTION_CLOSE can exactly fill the available space.
        let required_frame_space = Ord::max(
            frame::Crypto::SIZE_BOUND + 1,
            frame::ConnectionClose::SIZE_BOUND,
        );
        if space_id == SpaceId::Initial
            && (max_size < min_size || max_size.saturating_sub(buffer.len()) < required_frame_space)
        {
            buffer.truncate(partial_encode.start);
            // Both Retry and cached address validation tokens originate from the peer.
            conn.kill(
                TransportError::PROTOCOL_VIOLATION(
                    "Initial token leaves insufficient packet space",
                )
                .into(),
            );
            return None;
        }
        debug_assert!(max_size >= min_size);

        Some(Self {
            datagram_start,
            space: space_id,
            partial_encode,
            exact_number,
            short_header: header.is_short(),
            min_size,
            max_size,
            tag_len,
            padding_start: None,
            ack_eliciting,
            _span: span,
        })
    }

    /// Append the minimum amount of padding to the packet such that, after encryption, the
    /// enclosing datagram will occupy at least `min_size` bytes
    pub(super) fn pad_to(&mut self, min_size: usize) {
        // The datagram might already have a larger minimum size than the caller is requesting, if
        // e.g. we're coalescing packets and have populated more than `min_size` bytes with packets
        // already.
        self.min_size = Ord::max(
            self.min_size,
            (self.datagram_start + min_size).saturating_sub(self.tag_len),
        );
    }

    pub(super) fn finish_and_track(
        self,
        now: Instant,
        conn: &mut Connection,
        sent: Option<SentFrames>,
        buffer: &mut Vec<u8>,
    ) {
        let (exact_number, space_id, ack_eliciting) =
            (self.exact_number, self.space, self.ack_eliciting);
        let (size, padded) = self.finish(conn, now, buffer);
        track(
            now,
            conn,
            sent,
            (space_id, exact_number, ack_eliciting),
            size,
            padded,
        );
    }

    /// Complete the packet except for encryption, so that padding can still be added
    pub(super) fn hold(mut self, sent: Option<SentFrames>, buffer: &mut Vec<u8>) -> HeldPacket {
        let padded = self.pad(buffer);
        buffer.resize(buffer.len() + self.tag_len, 0);
        HeldPacket {
            builder: self,
            sent,
            end: buffer.len(),
            padded,
        }
    }

    /// Append padding up to `min_size`, returning whether there was any
    fn pad(&mut self, buffer: &mut Vec<u8>) -> bool {
        let missing = self.min_size.saturating_sub(buffer.len());
        if missing != 0 {
            let end = buffer.len();
            insert_padding(buffer, self.padding_start.unwrap_or(end), missing);
        }
        missing != 0
    }

    /// Encrypt packet, returning the length of the packet and whether padding was added
    pub(super) fn finish(
        mut self,
        conn: &mut Connection,
        now: Instant,
        buffer: &mut Vec<u8>,
    ) -> (usize, bool) {
        let padded = self.pad(buffer);
        buffer.resize(buffer.len() + self.tag_len, 0);
        (self.encrypt(conn, now, buffer), padded)
    }

    /// Encrypt the packet that ends with `buffer`, returning its length
    fn encrypt(self, conn: &mut Connection, now: Instant, buffer: &mut [u8]) -> usize {
        let space = &conn.spaces[self.space];
        let (header_crypto, packet_crypto) = if let Some(ref crypto) = space.crypto {
            (&*crypto.header.local, &*crypto.packet.local)
        } else if self.space == SpaceId::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (&*zero_rtt.header, &*zero_rtt.packet)
        } else {
            unreachable!("tried to send {:?} packet without keys", self.space);
        };

        debug_assert_eq!(
            packet_crypto.tag_len(),
            self.tag_len,
            "Mismatching crypto tag len"
        );

        let encode_start = self.partial_encode.start;
        let packet_buf = &mut buffer[encode_start..];
        self.partial_encode.finish(
            packet_buf,
            header_crypto,
            Some((self.exact_number, packet_crypto)),
        );

        let len = buffer.len() - encode_start;
        conn.config.qlog_sink.emit_packet_sent(
            self.exact_number,
            len,
            self.space,
            self.space == SpaceId::Data && conn.spaces[SpaceId::Data].crypto.is_none(),
            now,
            conn.orig_rem_cid,
        );

        len
    }
}

/// A packet that precedes others in its datagram and takes the padding of all of them
///
/// quic-go pads the Initial packet, whose length is visible, rather than the last one.
pub(super) struct HeldPacket {
    builder: PacketBuilder,
    sent: Option<SentFrames>,
    end: usize,
    padded: bool,
}

impl HeldPacket {
    /// Encrypt the packet once the datagram, which has to fill `min_size`, is complete
    pub(super) fn finish_and_track(
        mut self,
        now: Instant,
        conn: &mut Connection,
        min_size: usize,
        buffer: &mut Vec<u8>,
    ) {
        let missing = (self.builder.datagram_start + min_size).saturating_sub(buffer.len());
        if missing != 0 {
            let start = self.builder.padding_start;
            insert_padding(buffer, start.unwrap_or(self.end - self.builder.tag_len), missing);
            self.end += missing;
            self.padded = true;
        }
        let packet = (
            self.builder.space,
            self.builder.exact_number,
            self.builder.ack_eliciting,
        );
        let size = self.builder.encrypt(conn, now, &mut buffer[..self.end]);
        track(now, conn, self.sent, packet, size, self.padded);
    }
}

fn insert_padding(buffer: &mut Vec<u8>, position: usize, count: usize) {
    trace!("PADDING * {}", count);
    buffer.resize(buffer.len() + count, 0);
    buffer[position..].rotate_right(count);
}

fn track(
    now: Instant,
    conn: &mut Connection,
    sent: Option<SentFrames>,
    (space_id, exact_number, ack_eliciting): (SpaceId, u64, bool),
    size: usize,
    padded: bool,
) {
    let Some(sent) = sent else {
        return;
    };

    let sent_bytes = size as u64;
    let size = match padded || ack_eliciting {
        true => size as u16,
        false => 0,
    };

    let packet = SentPacket {
        path_generation: conn.path.generation(),
        largest_acked: sent.largest_acked,
        time_sent: now,
        size,
        ack_eliciting,
        retransmits: sent.retransmits,
        stream_frames: sent.stream_frames,
    };

    conn.path
        .sent(exact_number, packet, &mut conn.spaces[space_id]);
    conn.path.congestion.on_packet_sent(
        now,
        exact_number,
        sent_bytes,
        conn.path.in_flight.bytes,
        ack_eliciting,
    );
    conn.stats.path.sent_packets += 1;
    conn.reset_keep_alive(now);
    if size != 0 {
        if ack_eliciting {
            conn.spaces[space_id].time_of_last_ack_eliciting_packet = Some(now);
            if conn.permit_idle_reset {
                conn.reset_idle_timeout(now, space_id);
            }
            conn.permit_idle_reset = false;
        }
        conn.set_loss_detection_timer(now);
        conn.path.pacing.on_transmit(size);
    }
}
