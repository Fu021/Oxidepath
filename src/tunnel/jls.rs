use quinn_jls::rustls;

pub(crate) type Stream<Io> = super::shaped_tls::Stream<Io, rustls::Connection>;

pub(crate) fn alpn(protocols: Option<Vec<String>>) -> Vec<Vec<u8>> {
    protocols
        .unwrap_or_else(|| vec!["h2".into(), "http/1.1".into()])
        .into_iter()
        .map(String::into_bytes)
        .collect()
}
