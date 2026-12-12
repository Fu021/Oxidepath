//! Mekya carries length-prefixed mKCP packets in HTTP requests and responses.
use super::mkcp;
use serde::Deserialize;
use std::io;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    pub enable: bool,
    pub url: String,
    pub kcp: mkcp::Config,
    pub h2_pool_size: i32,
    pub max_write_delay: i32,
    pub max_request_size: i32,
    pub polling_interval_initial: i32,
    pub max_write_size: i32,
    pub max_write_duration_ms: i32,
    pub max_simultaneous_write_connection: i32,
    pub packet_writing_buffer: i32,
}

pub(crate) fn append(bundle: &mut Vec<u8>, packet: &[u8]) -> io::Result<()> {
    let size = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    bundle.extend_from_slice(&size.to_be_bytes());
    bundle.extend_from_slice(packet);
    Ok(())
}

pub(crate) fn split(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (header, packets) = data.split_first_chunk::<2>()?;
    packets.split_at_checked(u16::from_be_bytes(*header) as usize)
}
