//! The controller on a Windows named pipe, protected by the access rules of the pipe alone.

use std::{io, ptr, time::Duration};

use axum::serve::Listener;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
};

use crate::{config::LogLevel, egress::wide, logging};

/// Like mihomo, all users of this computer and the system may connect.
const ACCESS: &str = "D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)";
const BUFFER: u32 = 256 * 1024;

struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is never modified, and any thread may release it.
unsafe impl Send for Descriptor {}

impl Descriptor {
    fn parse(rules: &str) -> io::Result<Self> {
        let rules = wide(rules);
        let mut descriptor = ptr::null_mut();
        // SAFETY: the text is NUL-terminated, and the result is released on drop.
        let parsed = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rules.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if parsed == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(descriptor))
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the system allocated the descriptor for this purpose.
        unsafe { LocalFree(self.0) };
    }
}

pub(super) struct Pipe {
    path: String,
    descriptor: Descriptor,
    next: Option<NamedPipeServer>,
}

pub(super) fn bind(path: &str) -> io::Result<Pipe> {
    let rules = std::env::var("LISTEN_NAMEDPIPE_SDDL")
        .ok()
        .filter(|rules| !rules.is_empty());
    let mut pipe = Pipe {
        path: path.to_owned(),
        descriptor: Descriptor::parse(rules.as_deref().unwrap_or(ACCESS))?,
        next: None,
    };
    pipe.next = Some(pipe.instance(true)?);
    Ok(pipe)
}

impl Pipe {
    fn instance(&self, first: bool) -> io::Result<NamedPipeServer> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: the attributes and their descriptor outlive the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .in_buffer_size(BUFFER)
                .out_buffer_size(BUFFER)
                .create_with_security_attributes_raw(&self.path, (&raw mut attributes).cast())
        }
    }

    /// The next client, or nothing if it left before it was accepted.
    async fn connection(&mut self) -> io::Result<Option<NamedPipeServer>> {
        // Dropping this future while it waits keeps the instance for the next call.
        if self.next.is_none() {
            self.next = Some(self.instance(false)?);
        }
        let connected = self.next.as_ref().unwrap().connect().await;
        let server = self.next.take().unwrap();
        // Clients must always find an instance to connect to.
        self.next = self.instance(false).ok();
        match connected {
            Ok(()) => Ok(Some(server)),
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Listener for Pipe {
    type Io = NamedPipeServer;
    type Addr = String;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.connection().await {
                Ok(Some(server)) => return (server, self.path.clone()),
                Ok(None) => {}
                Err(error) => {
                    logging::print(
                        LogLevel::Error,
                        &format!("External controller pipe serve error: {error}"),
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.path.clone())
    }
}
