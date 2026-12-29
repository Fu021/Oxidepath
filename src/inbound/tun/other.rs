//! mihomo refuses to open a TUN on these systems as well.

use std::io;

use super::Config;

/// No such device can be opened.
pub(super) enum AsyncDevice {}

impl AsyncDevice {
    pub(super) async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }

    pub(super) async fn send(&self, _: &[u8]) -> io::Result<usize> {
        match *self {}
    }
}

pub(super) struct Routes;

pub(super) fn device_name(configured: &str) -> String {
    super::named_or_default(configured)
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid argument")
}

pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    match *device {}
}

pub(super) fn open(_: &Config, _: &str, _: u16) -> io::Result<AsyncDevice> {
    Err(unsupported())
}

impl Routes {
    pub(super) fn install(_: &Config, _: &AsyncDevice) -> io::Result<Self> {
        Err(unsupported())
    }

    pub(super) async fn watch(&self) -> io::Result<()> {
        Ok(())
    }
}
