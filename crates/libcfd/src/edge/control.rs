//! Control stream handling: registration, configuration push, unregister.

use std::time::Duration;

use futures_util::AsyncWriteExt;
use libcfd_rpc::AsyncStream;
use libcfd_rpc::tunnel::{
    ClientInformation, ConnectionOptions, ConnectionResponse, TunnelAuthentication, TunnelClient,
};

#[cfg(quic_any)]
use crate::edge::transport::quic::{QuicConnection, QuicStream};
use crate::error::{Error, Result};
use crate::tunnel::Tunnel;

/// The duplicate-connection marker the edge returns, mirroring
/// cloudflared's `DuplicateConnectionError`.
pub(crate) const DUPLICATE_CONNECTION_CAUSE: &str = "EDUPCONN";

/// Bound for a single registration RPC exchange, matching cloudflared's
/// default `--rpc-timeout` of 5 seconds.
pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Default feature list advertised at registration, matching
/// cloudflared's `features/defaultFeatures`.
const DEFAULT_FEATURES: &[&str] = &[
    "allow_remote_config",
    "serialized_headers",
    "support_datagram_v2",
    "support_quic_eof",
    "management_logs",
];

/// Options that go into `ConnectionOptions` at registration.
#[derive(Debug, Clone)]
pub(crate) struct RegistrationOptions {
    pub features: Vec<String>,
    pub number_previous_attempts: u8,
    pub origin_local_ip: Vec<u8>,
}

impl Default for RegistrationOptions {
    fn default() -> Self {
        Self {
            features: DEFAULT_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            number_previous_attempts: 0,
            origin_local_ip: Vec::new(),
        }
    }
}

fn build_connection_options(options: &RegistrationOptions) -> ConnectionOptions {
    ConnectionOptions {
        client: ClientInformation {
            // Cloudflared keeps one connector UUID per process and reuses it for every new connection.
            client_identifier: connector_client_identifier().to_vec(),
            features: options.features.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            architecture: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        },
        origin_local_ip: options.origin_local_ip.clone(),
        replace_existing: false,
        compression_quality: 0,
        number_previous_attempts: options.number_previous_attempts,
    }
}

fn connector_client_identifier() -> &'static [u8; 16] {
    static CLIENT_IDENTIFIER: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    CLIENT_IDENTIFIER.get_or_init(|| {
        let mut identifier = [0u8; 16];
        let _ = getrandom::fill(&mut identifier);
        identifier
    })
}

/// Returns the raw 4-byte IPv4 or 16-byte IPv6 address sent as `originLocalIp`
/// (cloudflared uses the local address for HTTP/2 and the edge address for QUIC).
pub(crate) fn socket_ip_bytes(address: &std::net::SocketAddr) -> Vec<u8> {
    match address.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// Registers the tunnel with the edge on an open control stream.
///
/// Returns the registration details and the still-open client so the caller
/// can unregister later.
#[cfg(quic_any)]
pub(crate) async fn register(
    connection: &QuicConnection,
    tunnel: &Tunnel,
    options: &RegistrationOptions,
) -> Result<(
    libcfd_rpc::tunnel::ConnectionDetails,
    TunnelClient<QuicStream>,
)> {
    let stream = connection.open_control_stream().await?;
    register_on_stream(stream, tunnel, options).await
}

/// Registers the tunnel over any control stream (QUIC stream 0 or the HTTP/2
/// control-stream request body).
pub(crate) async fn register_on_stream<S: AsyncStream + Unpin>(
    stream: S,
    tunnel: &Tunnel,
    options: &RegistrationOptions,
) -> Result<(libcfd_rpc::tunnel::ConnectionDetails, TunnelClient<S>)> {
    let rpc = libcfd_rpc::RpcClient::new(stream);
    let mut client = TunnelClient::new(rpc);
    client.bootstrap().await?;

    let tunnel_identifier = tunnel.tunnel_identifier_bytes()?;
    let authentication = TunnelAuthentication {
        account_tag: tunnel.account_tag().to_string(),
        tunnel_secret: tunnel.tunnel_secret().to_vec(),
    };
    let options = build_connection_options(options);
    let response = client
        .register_connection(authentication, &tunnel_identifier, 0, &options)
        .await?;

    let details = match response {
        ConnectionResponse::Details(details) => details,
        ConnectionResponse::Error(error) => {
            close_and_finish(client.into_inner()).await;
            if error.cause == DUPLICATE_CONNECTION_CAUSE {
                return Err(Error::duplicate_connection(error.cause));
            }
            return Err(Error::registration(error.into()));
        }
    };

    Ok((details, client))
}

/// Tells the edge the local configuration of a registered tunnel that is not
/// remotely managed.
///
/// The edge only shows it, so like cloudflared this has its own time limit and
/// a failure is logged; neither undoes the registration.
pub(crate) async fn push_local_configuration<S: AsyncStream + Unpin>(
    client: &mut TunnelClient<S>,
    details: &libcfd_rpc::tunnel::ConnectionDetails,
    configuration_json: &[u8],
) {
    if details.tunnel_is_remotely_managed {
        return;
    }
    let push = client.update_local_configuration(configuration_json);
    match tokio::time::timeout(RPC_TIMEOUT, push).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::debug!("unable to push local configuration: {error}"),
        Err(_) => tracing::debug!("pushing local configuration timed out"),
    }
}

/// Releases the bootstrapped capability and then finishes the stream, so the
/// release frame is delivered instead of being discarded by a reset on drop.
async fn close_and_finish<S: AsyncStream + Unpin>(rpc: libcfd_rpc::RpcClient<S>) {
    match rpc.close().await {
        Ok(mut stream) => {
            if let Err(error) = stream.close().await {
                tracing::debug!("unable to finish control stream: {error}");
            }
        }
        Err(error) => tracing::debug!("unable to release control capability: {error}"),
    }
}

/// Unregisters the connection gracefully, bounded by the grace period so a
/// dead edge cannot hang shutdown (cloudflared uses the same bound).
pub(crate) async fn unregister<S: AsyncStream + Unpin>(
    client: TunnelClient<S>,
    grace_period: Duration,
) -> Result<()> {
    let result = tokio::time::timeout(grace_period, async {
        let mut client = client;
        match client.unregister_connection().await {
            Ok(()) => {}
            Err(error) => tracing::debug!("unregister failed: {error}"),
        }
        close_and_finish(client.into_inner()).await;
    })
    .await;
    match result {
        Ok(()) => Ok(()),
        Err(_) => {
            tracing::debug!("unregister timed out after {grace_period:?}");
            Ok(())
        }
    }
}

/// The answers of an edge server that registers a tunnel which is not remotely
/// managed, and then says no more.
#[cfg(all(test, feature = "quick-tunnel"))]
#[rustfmt::skip]
pub(crate) const REGISTERING_EDGE: &[&[u8]] = &[
    // To question 0, the bootstrap.
    &[
        0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0,
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 23, 0, 0, 0, 4, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
    // To question 1, the registration: connection details.
    &[
        0, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0,
        1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0,
        37, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 130, 0, 0, 0, 9, 0, 0, 0, 34, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        9, 10, 11, 12, 13, 14, 15, 16, 108, 104, 114, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0,
    ],
];

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};

    use futures_io::{AsyncRead, AsyncWrite};

    use super::*;

    /// A stream whose peer has gone away: reads end immediately, writes are
    /// accepted, and finishing the write side is recorded.
    struct ClosedPeer {
        finished: Arc<AtomicBool>,
    }

    impl AsyncRead for ClosedPeer {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
    }

    impl AsyncWrite for ClosedPeer {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.finished.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn unregister_finishes_the_control_stream() {
        let finished = Arc::new(AtomicBool::new(false));
        let stream = ClosedPeer {
            finished: finished.clone(),
        };
        let client = TunnelClient::new(libcfd_rpc::RpcClient::new(stream));
        unregister(client, Duration::from_secs(1)).await.unwrap();
        assert!(finished.load(Ordering::SeqCst));
    }
}
