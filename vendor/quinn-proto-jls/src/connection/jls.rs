//! Original datagrams retained while a fragmented JLS ClientHello is incomplete.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use super::{Connection, ConnectionError, JlsAuthInner};
use crate::{Transmit, crypto::JlsDatagram};

// jls-quic-go bounds captured input per handshake, per source IP and per listener.
const PER_CONNECTION: usize = 10 << 20;
const PER_IP: usize = 2 * PER_CONNECTION;
const PER_LISTENER: usize = 100 << 20;

#[derive(Default)]
pub(crate) struct Budget {
    total: usize,
    clients: HashMap<IpAddr, usize>,
}

pub(super) struct Capture {
    remote: SocketAddr,
    budget: Arc<Mutex<Budget>>,
    packets: Vec<Vec<u8>>,
    bytes: usize,
}

impl Capture {
    pub(super) fn push(&mut self, first: &[u8], rest: &[u8]) -> bool {
        let size = first.len() + rest.len();
        {
            let mut budget = self.budget.lock().unwrap();
            if self.bytes + size > PER_CONNECTION || budget.total + size > PER_LISTENER {
                return false;
            }
            let used = budget.clients.entry(self.remote.ip()).or_default();
            if *used + size > PER_IP {
                return false;
            }
            *used += size;
            budget.total += size;
            self.bytes += size;
        }
        self.packets.push([first, rest].concat());
        true
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let mut budget = self.budget.lock().unwrap();
        budget.total -= self.bytes;
        let ip = self.remote.ip();
        if let Some(used) = budget.clients.get_mut(&ip) {
            *used -= self.bytes;
            if *used == 0 {
                budget.clients.remove(&ip);
            }
        }
    }
}

impl Connection {
    /// Accept finished before TLS could authenticate the complete ClientHello.
    pub(crate) fn defer_jls(&mut self, mut initial: &[u8], packets: &[Transmit]) {
        let mut capture = Box::new(Capture {
            remote: self.path.remote,
            budget: self.endpoint_config.jls_budget.clone(),
            packets: Vec::new(),
            bytes: 0,
        });
        for packet in packets {
            let (data, rest) = initial.split_at(packet.size);
            if !capture.push(data, &[]) {
                self.kill(ConnectionError::LocallyClosed);
                return;
            }
            initial = rest;
        }
        self.pending_jls = Some(capture);
    }

    pub(super) fn finish_jls_capture(&mut self) {
        let Some(capture) = self.pending_jls.take() else {
            return;
        };
        match self.crypto.is_jls() {
            Some(true) => return,
            None if !self.state.is_closed() => {
                self.pending_jls = Some(capture);
                return;
            }
            _ => {}
        }
        if let Some(route) = &self.endpoint_config.jls_forward {
            for packet in &capture.packets {
                route(capture.remote, packet, JlsDatagram::Rejected);
            }
        }
        self.kill(ConnectionError::JlsAuthFailed(JlsAuthInner {
            upstream_addr: None,
            remote_addr: capture.remote,
        }));
    }
}
