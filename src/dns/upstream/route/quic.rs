use std::io;

use quinn::{ClientConfig, Connection, Endpoint};

use super::{Dialer, Udp, datagram::Datagram};
use crate::tunnel::{Target, quic};

impl Dialer<'_> {
    pub(in crate::dns::upstream) async fn quic(
        &self,
        config: &ClientConfig,
        target: &Target,
    ) -> io::Result<(Endpoint, Connection)> {
        let mut error = io::ErrorKind::AddrNotAvailable.into();
        for address in self.addresses(target).await? {
            let result = match self.udp(target, address).await? {
                Udp::Direct(interface) => {
                    let endpoint = quic::client_endpoint(address, interface)?;
                    quic::connect_endpoint(endpoint, config, address, &target.host).await
                }
                Udp::Proxy(entry) => {
                    async {
                        let datagram = Box::pin(Datagram::open(self, &entry, address)).await?;
                        let endpoint =
                            quic::relayed_endpoint(quic::relayed_socket(address, datagram))?;
                        quic::connect_endpoint(endpoint, config, address, &target.host).await
                    }
                    .await
                }
            };
            match result {
                Ok(connected) => return Ok(connected),
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }
}
