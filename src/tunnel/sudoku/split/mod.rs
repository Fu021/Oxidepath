//! HTTPMask split transport. Each logical connection has a session token,
//! sequenced uploads, and one replaceable chunked response.
mod client;
mod server;
pub(crate) use client::connect;
pub(crate) use server::Tunnels;

use super::invalid_data;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io;

const EOF: &str = "X-Sudoku-Stream-EOF";
const UPLOAD: &str = "/api/v1/upload";
const SESSION: &str = "/session";
const PULL: &str = "/stream";
const PIPE: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Codec {
    Stream,
    Poll,
}

fn decode_lines(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    for line in data.split(|&c| c == b'\n') {
        STANDARD
            .decode_vec(line.trim_ascii(), &mut output)
            .map_err(invalid_data)?;
    }
    Ok(output)
}
