//! QUIC connection transport parameters
//!
//! The `TransportParameters` type is used to represent the transport parameters
//! negotiated by peers while establishing a QUIC connection. This process
//! happens as part of the establishment of the TLS session. As such, the types
//! contained in this modules should generally only be referred to by custom
//! implementations of the `crypto::Session` trait.

use std::{
    convert::TryFrom,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
};

use bytes::{Buf, BufMut};
use rand::{Rng, RngExt};
use thiserror::Error;

use crate::{
    LOC_CID_COUNT, MAX_CID_SIZE, MAX_STREAM_COUNT, RESET_TOKEN_SIZE, ResetToken, Side,
    TransportError, VarInt,
    coding::{BufExt, BufMutExt, Codec, UnexpectedEnd},
    config::{EndpointConfig, ServerConfig, TransportConfig},
    shared::ConnectionId,
};

// Apply a given macro to a list of all the transport parameters having integer types, along with
// their codes and default values. Using this helps us avoid error-prone duplication of the
// contained information across decoding, encoding, and the `Default` impl. Whenever we want to do
// something with transport parameters, we'll handle the bulk of cases by writing a macro that
// takes a list of arguments in this form, then passing it to this macro.
macro_rules! apply_params {
    ($macro:ident) => {
        $macro! {
            // #[doc] name (id) = default,
            /// Milliseconds, disabled if zero
            max_idle_timeout(MaxIdleTimeout) = 0,
            /// Limits the size of UDP payloads that the endpoint is willing to receive
            max_udp_payload_size(MaxUdpPayloadSize) = 65527,

            /// Initial value for the maximum amount of data that can be sent on the connection
            initial_max_data(InitialMaxData) = 0,
            /// Initial flow control limit for locally-initiated bidirectional streams
            initial_max_stream_data_bidi_local(InitialMaxStreamDataBidiLocal) = 0,
            /// Initial flow control limit for peer-initiated bidirectional streams
            initial_max_stream_data_bidi_remote(InitialMaxStreamDataBidiRemote) = 0,
            /// Initial flow control limit for unidirectional streams
            initial_max_stream_data_uni(InitialMaxStreamDataUni) = 0,

            /// Initial maximum number of bidirectional streams the peer may initiate
            initial_max_streams_bidi(InitialMaxStreamsBidi) = 0,
            /// Initial maximum number of unidirectional streams the peer may initiate
            initial_max_streams_uni(InitialMaxStreamsUni) = 0,

            /// Exponent used to decode the ACK Delay field in the ACK frame
            ack_delay_exponent(AckDelayExponent) = 3,
            /// Maximum amount of time in milliseconds by which the endpoint will delay sending
            /// acknowledgments
            max_ack_delay(MaxAckDelay) = 25,
            /// Maximum number of connection IDs from the peer that an endpoint is willing to store
            active_connection_id_limit(ActiveConnectionIdLimit) = 2,
        }
    };
}

macro_rules! make_struct {
    {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {
        /// Transport parameters used to negotiate connection-level preferences between peers
        #[derive(Debug, Copy, Clone, Eq, PartialEq)]
        pub struct TransportParameters {
            $($(#[$doc])* pub(crate) $name : VarInt,)*

            /// Does the endpoint support active connection migration
            pub(crate) disable_active_migration: bool,
            /// Maximum size for datagram frames
            pub(crate) max_datagram_frame_size: Option<VarInt>,
            /// The value that the endpoint included in the Source Connection ID field of the first
            /// Initial packet it sends for the connection
            pub(crate) initial_src_cid: Option<ConnectionId>,
            /// The endpoint is willing to receive QUIC packets containing any value for the fixed
            /// bit
            pub(crate) grease_quic_bit: bool,

            /// Minimum amount of time in microseconds by which the endpoint is able to delay
            /// sending acknowledgments
            ///
            /// If a value is provided, it implies that the endpoint supports QUIC Acknowledgement
            /// Frequency
            pub(crate) min_ack_delay: Option<VarInt>,

            // Server-only
            /// The value of the Destination Connection ID field from the first Initial packet sent
            /// by the client
            pub(crate) original_dst_cid: Option<ConnectionId>,
            /// The value that the server included in the Source Connection ID field of a Retry
            /// packet
            pub(crate) retry_src_cid: Option<ConnectionId>,
            /// Token used by the client to verify a stateless reset from the server
            pub(crate) stateless_reset_token: Option<ResetToken>,
            /// The server's preferred address for communication after handshake completion
            pub(crate) preferred_address: Option<PreferredAddress>,
            /// The randomly generated reserved transport parameter to sustain future extensibility
            /// of transport parameter extensions.
            /// When present, it is included during serialization but ignored during deserialization.
            pub(crate) grease_transport_parameter: Option<ReservedTransportParameter>,
        }

        // We deliberately don't implement the `Default` trait, since that would be public, and
        // downstream crates should never construct `TransportParameters` except by decoding those
        // supplied by a peer.
        impl TransportParameters {
            /// Standard defaults, used if the peer does not supply a given parameter.
            pub(crate) fn default() -> Self {
                Self {
                    $($name: VarInt::from_u32($default),)*

                    disable_active_migration: false,
                    max_datagram_frame_size: None,
                    initial_src_cid: None,
                    grease_quic_bit: false,
                    min_ack_delay: None,

                    original_dst_cid: None,
                    retry_src_cid: None,
                    stateless_reset_token: None,
                    preferred_address: None,
                    grease_transport_parameter: None,
                }
            }
        }
    }
}

apply_params!(make_struct);

/// The delay that quic-go announces: the default and the granularity of its timer
const MAX_ACK_DELAY: u32 = 26;

/// The shortest idle timeout that a peer can ask for, in milliseconds
const MIN_REMOTE_IDLE_TIMEOUT: VarInt = VarInt::from_u32(5_000);

/// Connection IDs of the peer that quic-go keeps
const ACTIVE_CONNECTION_IDS: u32 = 4;

impl TransportParameters {
    pub(crate) fn new(
        config: &TransportConfig,
        endpoint_config: &EndpointConfig,
        initial_src_cid: ConnectionId,
        server_config: Option<&ServerConfig>,
        rng: &mut impl Rng,
    ) -> Self {
        Self {
            initial_src_cid: Some(initial_src_cid),
            initial_max_streams_bidi: config.max_concurrent_bidi_streams,
            initial_max_streams_uni: config.max_concurrent_uni_streams,
            initial_max_data: config.receive_window,
            initial_max_stream_data_bidi_local: config.stream_receive_window,
            initial_max_stream_data_bidi_remote: config.stream_receive_window,
            initial_max_stream_data_uni: config.stream_receive_window,
            max_udp_payload_size: endpoint_config.max_udp_payload_size,
            max_idle_timeout: config.max_idle_timeout.unwrap_or(VarInt(0)),
            disable_active_migration: server_config.is_some_and(|c| !c.migration),
            active_connection_id_limit: ACTIVE_CONNECTION_IDS.into(),
            max_ack_delay: MAX_ACK_DELAY.into(),
            max_datagram_frame_size: config
                .datagram_receive_buffer_size
                .map(|budget| {
                    config
                        .max_datagram_frame_size
                        .unwrap_or_else(|| (budget.min(u16::MAX.into()) as u16).into())
                })
                .filter(|frame_size| frame_size.into_inner() != 0),
            grease_transport_parameter: Some(ReservedTransportParameter::random(rng)),
            ..Self::default()
        }
    }

    /// Check that these parameters are legal when resuming from
    /// certain cached parameters
    pub(crate) fn validate_resumption_from(&self, cached: &Self) -> Result<(), TransportError> {
        if cached.active_connection_id_limit > self.active_connection_id_limit
            || cached.initial_max_data > self.initial_max_data
            || cached.initial_max_stream_data_bidi_local > self.initial_max_stream_data_bidi_local
            || cached.initial_max_stream_data_bidi_remote > self.initial_max_stream_data_bidi_remote
            || cached.initial_max_stream_data_uni > self.initial_max_stream_data_uni
            || cached.initial_max_streams_bidi > self.initial_max_streams_bidi
            || cached.initial_max_streams_uni > self.initial_max_streams_uni
            || cached.max_datagram_frame_size > self.max_datagram_frame_size
            || cached.grease_quic_bit && !self.grease_quic_bit
        {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "0-RTT accepted with incompatible transport parameters",
            ));
        }
        Ok(())
    }

    /// Maximum number of CIDs to issue to this peer
    ///
    /// Consider both a) the active_connection_id_limit from the other end; and
    /// b) LOC_CID_COUNT used locally
    pub(crate) fn issue_cids_limit(&self) -> u64 {
        self.active_connection_id_limit.0.min(LOC_CID_COUNT)
    }
}

/// A server's preferred address
///
/// This is communicated as a transport parameter during TLS session establishment.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct PreferredAddress {
    pub(crate) address_v4: Option<SocketAddrV4>,
    pub(crate) address_v6: Option<SocketAddrV6>,
    pub(crate) connection_id: ConnectionId,
    pub(crate) stateless_reset_token: ResetToken,
}

impl PreferredAddress {
    fn wire_size(&self) -> u16 {
        4 + 2 + 16 + 2 + 1 + self.connection_id.len() as u16 + 16
    }

    fn write<W: BufMut>(&self, w: &mut W) {
        w.write(self.address_v4.map_or(Ipv4Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v4.map_or(0, |x| x.port()));
        w.write(self.address_v6.map_or(Ipv6Addr::UNSPECIFIED, |x| *x.ip()));
        w.write::<u16>(self.address_v6.map_or(0, |x| x.port()));
        w.write::<u8>(self.connection_id.len() as u8);
        w.put_slice(&self.connection_id);
        w.put_slice(&self.stateless_reset_token);
    }

    fn read(mut value: &[u8], len: usize) -> Result<Self, Error> {
        if value.len() < 4 + 2 + 16 + 2 + 1 {
            return Err(UnexpectedEnd.into());
        }
        let available = value.len();
        let r = &mut value;
        let ip_v4 = r.get::<Ipv4Addr>()?;
        let port_v4 = r.get::<u16>()?;
        let ip_v6 = r.get::<Ipv6Addr>()?;
        let port_v6 = r.get::<u16>()?;
        let cid_len = usize::from(r.get::<u8>()?);
        if cid_len == 0 || cid_len > MAX_CID_SIZE {
            return Err(Error(format!("invalid connection ID length: {cid_len}")));
        }
        if r.len() < cid_len + RESET_TOKEN_SIZE {
            return Err(UnexpectedEnd.into());
        }
        let connection_id = ConnectionId::from_buf(r, cid_len);
        let mut token = [0; RESET_TOKEN_SIZE];
        r.copy_to_slice(&mut token);
        let read = available - r.len();
        if read != len {
            return Err(Error(format!(
                "expected preferred_address to be {len} long, read {read} bytes"
            )));
        }
        Ok(Self {
            address_v4: (port_v4 != 0 && !ip_v4.is_unspecified())
                .then(|| SocketAddrV4::new(ip_v4, port_v4)),
            address_v6: (port_v6 != 0 && !ip_v6.is_unspecified())
                .then(|| SocketAddrV6::new(ip_v6, port_v6, 0, 0)),
            connection_id,
            stateless_reset_token: token.into(),
        })
    }
}

/// Reason for rejecting encoded `TransportParameters`, in the words of quic-go
#[derive(Debug, Clone, Eq, PartialEq, Error)]
#[error("{0}")]
pub struct Error(String);

impl Error {
    fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

/// quic-go rejects the parameters within its TLS stack, which hides the proper code from the peer.
impl From<Error> for TransportError {
    fn from(e: Error) -> Self {
        Self::INTERNAL_ERROR(format!("TRANSPORT_PARAMETER_ERROR (local): {e}"))
    }
}

impl From<UnexpectedEnd> for Error {
    fn from(_: UnexpectedEnd) -> Self {
        Self::new("EOF")
    }
}

impl TransportParameters {
    /// Encode `TransportParameters` into buffer
    ///
    /// The order is that of quic-go, which also decides which defaults are spelled out.
    pub fn write<W: BufMut>(&self, w: &mut W) {
        use TransportParameterId as Id;

        fn bytes(w: &mut impl BufMut, id: Id, value: &[u8]) {
            w.write_var(id as u64);
            w.write_var(value.len() as u64);
            w.put_slice(value);
        }
        fn number(w: &mut impl BufMut, id: Id, value: VarInt) {
            w.write_var(id as u64);
            w.write_var(value.size() as u64);
            w.write(value);
        }
        let default = Self::default();

        if let Some(param) = self.grease_transport_parameter {
            param.write(w);
        }
        for (id, value) in [
            (Id::InitialMaxStreamDataBidiLocal, self.initial_max_stream_data_bidi_local),
            (Id::InitialMaxStreamDataBidiRemote, self.initial_max_stream_data_bidi_remote),
            (Id::InitialMaxStreamDataUni, self.initial_max_stream_data_uni),
            (Id::InitialMaxData, self.initial_max_data),
            (Id::InitialMaxStreamsBidi, self.initial_max_streams_bidi),
            (Id::InitialMaxStreamsUni, self.initial_max_streams_uni),
            (Id::MaxIdleTimeout, self.max_idle_timeout),
            (Id::MaxUdpPayloadSize, self.max_udp_payload_size),
        ] {
            number(w, id, value);
        }
        if self.max_ack_delay != default.max_ack_delay {
            number(w, Id::MaxAckDelay, self.max_ack_delay);
        }
        if self.ack_delay_exponent != default.ack_delay_exponent {
            number(w, Id::AckDelayExponent, self.ack_delay_exponent);
        }
        if self.disable_active_migration {
            bytes(w, Id::DisableActiveMigration, &[]);
        }
        if let Some(token) = &self.stateless_reset_token {
            bytes(w, Id::StatelessResetToken, token);
        }
        if let Some(cid) = &self.original_dst_cid {
            bytes(w, Id::OriginalDestinationConnectionId, cid);
        }
        if let Some(address) = &self.preferred_address {
            w.write_var(Id::PreferredAddress as u64);
            w.write_var(address.wire_size() as u64);
            address.write(w);
        }
        if self.active_connection_id_limit != default.active_connection_id_limit {
            number(w, Id::ActiveConnectionIdLimit, self.active_connection_id_limit);
        }
        if let Some(cid) = &self.initial_src_cid {
            bytes(w, Id::InitialSourceConnectionId, cid);
        }
        if let Some(cid) = &self.retry_src_cid {
            bytes(w, Id::RetrySourceConnectionId, cid);
        }
        if let Some(size) = self.max_datagram_frame_size {
            number(w, Id::MaxDatagramFrameSize, size);
        }
        if self.grease_quic_bit {
            bytes(w, Id::GreaseQuicBit, &[]);
        }
        if let Some(delay) = self.min_ack_delay {
            number(w, Id::MinAckDelayDraft07, delay);
        }
    }

    /// Decode `TransportParameters` from buffer
    pub fn read(side: Side, mut r: &[u8]) -> Result<Self, Error> {
        use TransportParameterId as Id;

        let mut params = Self::default();
        let mut seen = Vec::new();

        while !r.is_empty() {
            let id = r.get_var()?;
            let len = r.get_var()?;
            if (r.len() as u64) < len {
                return Err(Error(format!(
                    "remaining length ({}) smaller than parameter length ({len})",
                    r.len()
                )));
            }
            let len = len as usize;
            seen.push(id);
            let Ok(id) = Id::try_from(id) else {
                // unknown transport parameters are ignored
                r.advance(len);
                continue;
            };
            let (value, rest) = r.split_at(len);

            if side.is_server() {
                let name = match id {
                    Id::PreferredAddress => "a preferred_address",
                    Id::StatelessResetToken => "a stateless_reset_token",
                    Id::OriginalDestinationConnectionId => "an original_destination_connection_id",
                    Id::RetrySourceConnectionId => "a retry_source_connection_id",
                    _ => "",
                };
                if !name.is_empty() {
                    return Err(Error(format!("client sent {name}")));
                }
            }
            match id {
                Id::OriginalDestinationConnectionId => {
                    params.original_dst_cid = Some(read_cid(value)?)
                }
                Id::InitialSourceConnectionId => params.initial_src_cid = Some(read_cid(value)?),
                Id::RetrySourceConnectionId => params.retry_src_cid = Some(read_cid(value)?),
                Id::StatelessResetToken => {
                    let token = <[u8; RESET_TOKEN_SIZE]>::try_from(value).map_err(|_| {
                        Error(format!(
                            "wrong length for stateless_reset_token: {len} (expected 16)"
                        ))
                    })?;
                    params.stateless_reset_token = Some(token.into());
                }
                Id::DisableActiveMigration => {
                    if len != 0 {
                        return Err(Error(format!(
                            "wrong length for disable_active_migration: {len} (expected empty)"
                        )));
                    }
                    params.disable_active_migration = true;
                }
                Id::PreferredAddress => {
                    params.preferred_address = Some(PreferredAddress::read(r, len)?)
                }
                Id::GreaseQuicBit => params.grease_quic_bit = len == 0,
                Id::ReservedTransportParameter => {}
                _ => params.read_number(id, r, len)?,
            }
            r = rest;
        }

        if let Some(delay) = params.min_ack_delay {
            // min_ack_delay uses microseconds, whereas max_ack_delay uses milliseconds
            if delay.0 > params.max_ack_delay.0 * 1_000 {
                return Err(Error(format!(
                    "min_ack_delay ({}µs) is greater than max_ack_delay ({}ms)",
                    delay.0, params.max_ack_delay.0
                )));
            }
        }
        if side.is_client() && params.original_dst_cid.is_none() {
            return Err(Error::new("missing original_destination_connection_id"));
        }
        if params.initial_src_cid.is_none() {
            return Err(Error::new("missing initial_source_connection_id"));
        }
        seen.sort_unstable();
        if let Some(pair) = seen.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error(format!(
                "received duplicate transport parameter {:#x}",
                pair[0]
            )));
        }

        Ok(params)
    }

    fn read_number(
        &mut self,
        id: TransportParameterId,
        mut value: &[u8],
        len: usize,
    ) -> Result<(), Error> {
        use TransportParameterId as Id;

        let number = VarInt::decode(&mut value).map_err(|_| {
            Error(format!("error while reading transport parameter {}: EOF", id as u64))
        })?;
        if number.size() != len {
            return Err(Error(format!(
                "inconsistent transport parameter length for transport parameter {:#x}",
                id as u64
            )));
        }
        let problem = match id {
            Id::InitialMaxStreamsBidi if number.0 > MAX_STREAM_COUNT => Some(format!(
                "initial_max_streams_bidi too large: {number} (maximum {MAX_STREAM_COUNT})"
            )),
            Id::InitialMaxStreamsUni if number.0 > MAX_STREAM_COUNT => Some(format!(
                "initial_max_streams_uni too large: {number} (maximum {MAX_STREAM_COUNT})"
            )),
            Id::MaxUdpPayloadSize if number.0 < 1200 => Some(format!(
                "invalid value for max_udp_payload_size: {number} (minimum 1200)"
            )),
            Id::AckDelayExponent if number.0 > 20 => Some(format!(
                "invalid value for ack_delay_exponent: {number} (maximum 20)"
            )),
            Id::MaxAckDelay if number.0 >= 1 << 14 => Some(format!(
                "invalid value for max_ack_delay: {number}ms (maximum 16383ms)"
            )),
            Id::ActiveConnectionIdLimit if number.0 < 2 => Some(format!(
                "invalid value for active_connection_id_limit: {number} (minimum 2)"
            )),
            _ => None,
        };
        if let Some(problem) = problem {
            return Err(Error(problem));
        }

        // quic-go does not go below 5s, whatever the peer asks for.
        let number = match id {
            Id::MaxIdleTimeout => number.max(MIN_REMOTE_IDLE_TIMEOUT),
            _ => number,
        };

        macro_rules! assign {
            {$($(#[$doc:meta])* $name:ident ($id:ident) = $default:expr,)*} => {
                match id {
                    $(Id::$id => self.$name = number,)*
                    Id::MaxDatagramFrameSize => self.max_datagram_frame_size = Some(number),
                    Id::MinAckDelayDraft07 => self.min_ack_delay = Some(number),
                    _ => unreachable!("{id:?} is not a number"),
                }
            }
        }
        apply_params!(assign);
        Ok(())
    }
}

/// A reserved transport parameter.
///
/// It has an identifier of the form 31 * N + 27 for the integer value of N.
/// Such identifiers are reserved to exercise the requirement that unknown transport parameters be ignored.
/// The reserved transport parameter has no semantics and can carry arbitrary values.
/// It may be included in transport parameters sent to the peer, and should be ignored when received.
///
/// See spec: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1>
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct ReservedTransportParameter {
    /// The reserved identifier of the transport parameter
    id: VarInt,

    /// Buffer to store the parameter payload
    payload: [u8; Self::MAX_PAYLOAD_LEN],

    /// The number of bytes to include in the wire format from the `payload` buffer
    payload_len: usize,
}

impl ReservedTransportParameter {
    /// Generates a transport parameter with a random payload and a reserved ID.
    ///
    /// The implementation is inspired by quic-go and quiche:
    /// 1. <https://github.com/quic-go/quic-go/blob/3e0a67b2476e1819752f04d75968de042b197b56/internal/wire/transport_parameters.go#L338-L344>
    /// 2. <https://github.com/google/quiche/blob/cb1090b20c40e2f0815107857324e99acf6ec567/quiche/quic/core/crypto/transport_parameters.cc#L843-L860>
    fn random(rng: &mut impl Rng) -> Self {
        let id = Self::generate_reserved_id(rng);

        let payload_len = rng.random_range(0..Self::MAX_PAYLOAD_LEN);

        let payload = {
            let mut slice = [0u8; Self::MAX_PAYLOAD_LEN];
            rng.fill_bytes(&mut slice[..payload_len]);
            slice
        };

        Self {
            id,
            payload,
            payload_len,
        }
    }

    fn write(&self, w: &mut impl BufMut) {
        w.write_var(self.id.0);
        w.write_var(self.payload_len as u64);
        w.put_slice(&self.payload[..self.payload_len]);
    }

    /// Generates a random reserved identifier of the form `31 * N + 27`, as required by RFC 9000.
    /// Reserved transport parameter identifiers are used to test compliance with the requirement
    /// that unknown transport parameters must be ignored by peers.
    /// See: <https://www.rfc-editor.org/rfc/rfc9000.html#section-18.1> and <https://www.rfc-editor.org/rfc/rfc9000.html#section-22.3>
    fn generate_reserved_id(rng: &mut impl Rng) -> VarInt {
        let id = {
            let rand = rng.random_range(0u64..(1 << 62) - 27);
            let n = rand / 31;
            31 * n + 27
        };
        debug_assert!(
            id % 31 == 27,
            "generated id does not have the form of 31 * N + 27"
        );
        VarInt::from_u64(id).expect(
            "generated id does fit into range of allowed transport parameter IDs: [0; 2^62)",
        )
    }

    /// The maximum length of the payload to include as the parameter payload.
    /// This value is not a specification-imposed limit but is chosen to match
    /// the limit used by other implementations of QUIC, e.g., quic-go and quiche.
    const MAX_PAYLOAD_LEN: usize = 16;
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportParameterId {
    // https://www.rfc-editor.org/rfc/rfc9000.html#iana-tp-table
    OriginalDestinationConnectionId = 0x00,
    MaxIdleTimeout = 0x01,
    StatelessResetToken = 0x02,
    MaxUdpPayloadSize = 0x03,
    InitialMaxData = 0x04,
    InitialMaxStreamDataBidiLocal = 0x05,
    InitialMaxStreamDataBidiRemote = 0x06,
    InitialMaxStreamDataUni = 0x07,
    InitialMaxStreamsBidi = 0x08,
    InitialMaxStreamsUni = 0x09,
    AckDelayExponent = 0x0A,
    MaxAckDelay = 0x0B,
    DisableActiveMigration = 0x0C,
    PreferredAddress = 0x0D,
    ActiveConnectionIdLimit = 0x0E,
    InitialSourceConnectionId = 0x0F,
    RetrySourceConnectionId = 0x10,

    // Smallest possible ID of reserved transport parameter https://datatracker.ietf.org/doc/html/rfc9000#section-22.3
    ReservedTransportParameter = 0x1B,

    // https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    MaxDatagramFrameSize = 0x20,

    // https://www.rfc-editor.org/rfc/rfc9287.html#section-3
    GreaseQuicBit = 0x2AB2,

    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency#section-10.1
    MinAckDelayDraft07 = 0xFF04DE1B,
}

impl PartialEq<u64> for TransportParameterId {
    fn eq(&self, other: &u64) -> bool {
        *other == (*self as u64)
    }
}

impl TryFrom<u64> for TransportParameterId {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        let param = match value {
            id if Self::MaxIdleTimeout == id => Self::MaxIdleTimeout,
            id if Self::MaxUdpPayloadSize == id => Self::MaxUdpPayloadSize,
            id if Self::InitialMaxData == id => Self::InitialMaxData,
            id if Self::InitialMaxStreamDataBidiLocal == id => Self::InitialMaxStreamDataBidiLocal,
            id if Self::InitialMaxStreamDataBidiRemote == id => {
                Self::InitialMaxStreamDataBidiRemote
            }
            id if Self::InitialMaxStreamDataUni == id => Self::InitialMaxStreamDataUni,
            id if Self::InitialMaxStreamsBidi == id => Self::InitialMaxStreamsBidi,
            id if Self::InitialMaxStreamsUni == id => Self::InitialMaxStreamsUni,
            id if Self::AckDelayExponent == id => Self::AckDelayExponent,
            id if Self::MaxAckDelay == id => Self::MaxAckDelay,
            id if Self::ActiveConnectionIdLimit == id => Self::ActiveConnectionIdLimit,
            id if Self::ReservedTransportParameter == id => Self::ReservedTransportParameter,
            id if Self::StatelessResetToken == id => Self::StatelessResetToken,
            id if Self::DisableActiveMigration == id => Self::DisableActiveMigration,
            id if Self::MaxDatagramFrameSize == id => Self::MaxDatagramFrameSize,
            id if Self::PreferredAddress == id => Self::PreferredAddress,
            id if Self::OriginalDestinationConnectionId == id => {
                Self::OriginalDestinationConnectionId
            }
            id if Self::InitialSourceConnectionId == id => Self::InitialSourceConnectionId,
            id if Self::RetrySourceConnectionId == id => Self::RetrySourceConnectionId,
            id if Self::GreaseQuicBit == id => Self::GreaseQuicBit,
            id if Self::MinAckDelayDraft07 == id => Self::MinAckDelayDraft07,
            _ => return Err(()),
        };
        Ok(param)
    }
}

fn read_cid(value: &[u8]) -> Result<ConnectionId, Error> {
    if value.len() > MAX_CID_SIZE {
        return Err(Error::new("invalid Connection ID length"));
    }
    Ok(ConnectionId::new(value))
}

#[cfg(test)]
mod test {
    use std::convert::Infallible;

    use rand::TryRng;

    use super::*;

    #[test]
    fn coding() {
        let mut buf = Vec::new();
        let params = TransportParameters {
            initial_src_cid: Some(ConnectionId::new(&[])),
            original_dst_cid: Some(ConnectionId::new(&[])),
            initial_max_streams_bidi: 16u32.into(),
            initial_max_streams_uni: 16u32.into(),
            ack_delay_exponent: 2u32.into(),
            max_udp_payload_size: 1200u32.into(),
            preferred_address: Some(PreferredAddress {
                address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
                address_v6: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 24, 0, 0)),
                connection_id: ConnectionId::new(&[0x42]),
                stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
            }),
            grease_quic_bit: true,
            max_idle_timeout: 30_000u32.into(),
            min_ack_delay: Some(2_000u32.into()),
            ..TransportParameters::default()
        };
        params.write(&mut buf);
        assert_eq!(
            TransportParameters::read(Side::Client, &mut buf.as_slice()).unwrap(),
            params
        );
    }

    #[test]
    fn reserved_transport_parameter_generate_reserved_id() {
        let mut rngs = [
            StepRng(0),
            StepRng(1),
            StepRng(27),
            StepRng(31),
            StepRng(u32::MAX as u64),
            StepRng(u32::MAX as u64 - 1),
            StepRng(u32::MAX as u64 + 1),
            StepRng(u32::MAX as u64 - 27),
            StepRng(u32::MAX as u64 + 27),
            StepRng(u32::MAX as u64 - 31),
            StepRng(u32::MAX as u64 + 31),
            StepRng(u64::MAX),
            StepRng(u64::MAX - 1),
            StepRng(u64::MAX - 27),
            StepRng(u64::MAX - 31),
            StepRng(1 << 62),
            StepRng((1 << 62) - 1),
            StepRng((1 << 62) + 1),
            StepRng((1 << 62) - 27),
            StepRng((1 << 62) + 27),
            StepRng((1 << 62) - 31),
            StepRng((1 << 62) + 31),
        ];
        for rng in &mut rngs {
            let id = ReservedTransportParameter::generate_reserved_id(rng);
            assert!(id.0 % 31 == 27)
        }
    }

    struct StepRng(u64);

    impl TryRng for StepRng {
        type Error = Infallible;

        #[inline]
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.next_u64() as u32)
        }

        #[inline]
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let res = self.0;
            self.0 = self.0.wrapping_add(1);
            Ok(res)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let mut left = dst;
            while left.len() >= 8 {
                let (l, r) = left.split_at_mut(8);
                left = r;
                l.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            let n = left.len();
            if n > 0 {
                left.copy_from_slice(&self.next_u32().to_le_bytes()[..n]);
            }

            Ok(())
        }
    }

    #[test]
    fn reserved_transport_parameter_ignored_when_read() {
        let mut buf = Vec::new();
        let reserved_parameter = ReservedTransportParameter::random(&mut rand::rng());
        assert!(reserved_parameter.payload_len < ReservedTransportParameter::MAX_PAYLOAD_LEN);
        assert!(reserved_parameter.id.0 % 31 == 27);

        reserved_parameter.write(&mut buf);
        assert!(!buf.is_empty());
        assert_eq!(rejection(Side::Server, &buf), "missing initial_source_connection_id");
    }

    fn rejection(side: Side, encoded: &[u8]) -> String {
        TransportParameters::read(side, encoded).unwrap_err().0
    }

    #[test]
    fn write_order_matches_quic_go() {
        let params = TransportParameters::new(
            &TransportConfig::default(),
            &EndpointConfig::default(),
            ConnectionId::new(&[7; 4]),
            None,
            &mut rand::rng(),
        );
        let mut buf = Vec::new();
        params.write(&mut buf);
        let mut ids = Vec::new();
        let mut rest = buf.as_slice();
        while !rest.is_empty() {
            ids.push(rest.get_var().unwrap());
            let len = rest.get_var().unwrap();
            rest.advance(len as usize);
        }
        assert_eq!(ids[0] % 31, 27);
        assert_eq!(ids[1..], [5, 6, 7, 4, 8, 9, 1, 3, 11, 14, 15, 32]);
    }

    #[test]
    fn read_semantic_validation() {
        let mut buf = Vec::new();
        TransportParameters {
            // This min_ack_delay is bigger than max_ack_delay!
            min_ack_delay: Some(25_001u32.into()),
            initial_src_cid: Some(ConnectionId::new(&[])),
            ..TransportParameters::default()
        }
        .write(&mut buf);
        assert_eq!(
            rejection(Side::Server, &buf),
            "min_ack_delay (25001µs) is greater than max_ack_delay (25ms)"
        );

        for (id, len, reason) in [
            (0x0d, 0, "client sent a preferred_address"),
            (0x02, 16, "client sent a stateless_reset_token"),
            (0x00, 0, "client sent an original_destination_connection_id"),
            (0x10, 0, "client sent a retry_source_connection_id"),
            (0x0f, 21, "invalid Connection ID length"),
            (0x0c, 1, "wrong length for disable_active_migration: 1 (expected empty)"),
        ] {
            let mut buf = Vec::new();
            buf.write_var(id);
            buf.write_var(len);
            buf.resize(buf.len() + len as usize, 0);
            assert_eq!(rejection(Side::Server, &buf), reason);
        }
    }

    #[test]
    fn read_length_mismatch() {
        // `max_datagram_frame_size` claims three bytes of value but encodes a one-byte `VarInt`,
        // so a whole `disable_active_migration` parameter fits inside its declared length.
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::MaxDatagramFrameSize as u64);
        buf.write_var(3);
        buf.write(VarInt::from_u32(0));
        buf.write_var(TransportParameterId::DisableActiveMigration as u64);
        buf.write_var(0);
        assert_eq!(
            rejection(Side::Server, &buf),
            "inconsistent transport parameter length for transport parameter 0x20"
        );
    }

    #[test]
    fn read_min_ack_delay_length_mismatch() {
        // `min_ack_delay` claims no value at all, so its `VarInt` starts on the parameter that
        // follows it.
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::MinAckDelayDraft07 as u64);
        buf.write_var(0);
        buf.write_var(TransportParameterId::InitialMaxData as u64);
        buf.write_var(1);
        buf.write(VarInt::from_u32(7));
        assert_eq!(
            rejection(Side::Server, &buf),
            "inconsistent transport parameter length for transport parameter 0xff04de1b"
        );
    }

    #[test]
    fn read_preferred_address_length_mismatch() {
        // `preferred_address` has a fixed size for a given connection ID length, so bytes past
        // that size are read as a parameter of their own.
        let address = PreferredAddress {
            address_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42)),
            address_v6: None,
            connection_id: ConnectionId::new(&[0x42]),
            stateless_reset_token: [0xab; RESET_TOKEN_SIZE].into(),
        };
        let mut value = Vec::new();
        address.write(&mut value);
        value.write_var(TransportParameterId::DisableActiveMigration as u64);
        value.write_var(0);
        let mut buf = Vec::new();
        buf.write_var(TransportParameterId::PreferredAddress as u64);
        buf.write_var(value.len() as u64);
        buf.extend_from_slice(&value);
        assert_eq!(
            rejection(Side::Client, &buf),
            "expected preferred_address to be 44 long, read 42 bytes"
        );
    }

    #[test]
    fn resumption_params_validation() {
        let high_limit = TransportParameters {
            initial_max_streams_uni: 32u32.into(),
            ..TransportParameters::default()
        };
        let low_limit = TransportParameters {
            initial_max_streams_uni: 16u32.into(),
            ..TransportParameters::default()
        };
        high_limit.validate_resumption_from(&low_limit).unwrap();
        low_limit.validate_resumption_from(&high_limit).unwrap_err();
    }
}
