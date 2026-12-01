pub(crate) mod access;
pub(crate) mod socks5_udp;
pub(crate) mod tcp;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    HttpConnect,
    Socks5,
    Mixed,
}

impl Protocol {
    pub fn inbound_name(self) -> &'static str {
        match self {
            Self::HttpConnect => "DEFAULT-HTTP",
            Self::Socks5 => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }
}
