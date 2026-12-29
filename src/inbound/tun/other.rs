//! mihomo refuses to open a TUN on these systems as well.

use std::io;

use tun_rs::AsyncDevice;

use super::Config;

pub(super) struct Routes;

pub(super) fn device_name(configured: &str) -> String {
    super::named_or_default(configured)
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid argument")
}

pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    device.name()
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
