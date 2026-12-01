//! A TCP connection by the source rule of a NOTIFY, with no fall back.
//!
//! A secondary talks to its primary over TCP for a transfer, and for an SOA check whose answer came
//! back truncated. A primary allows a transfer by the address of its secondary, so a connection
//! from an address that the operator did not name gets REFUSED, and this server would not see
//! why. So the connection takes the source that [`exact_source`] names, as the datagram socket of
//! `bind_exact` does, and it never falls back to the address that the system picks. The ordinary
//! `connect` of a query does fall back, because there a wrong address beats no answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tadoru_core::Destination;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use crate::client::{Local, socket_error};
use crate::error::UpstreamError;
use crate::ports::TRIES;

/// The longest wait for the connect to a primary. A primary on the same network answers in far
/// less, and a primary that does not answer costs the try no more than this.
pub(crate) const CONNECT_WAIT: Duration = Duration::from_secs(10);

/// The source address of a query to `target` by the source rule of a NOTIFY.
///
/// Where `sources` is empty, the unspecified address of the family of `target`, so the system
/// picks, as for every query. Else the first of `sources` in the family of `target`, never one at
/// random. A list with none of that family is `NoSource`: the query does not go out.
pub(crate) fn exact_source(
    target: SocketAddr,
    sources: &[IpAddr],
) -> Result<IpAddr, UpstreamError> {
    if sources.is_empty() {
        return Ok(match target {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        });
    }
    sources
        .iter()
        .copied()
        .find(|source| source.is_ipv4() == target.is_ipv4())
        .ok_or_else(|| UpstreamError::NoSource {
            address: Destination::Address(target),
        })
}

/// A TCP connection to `target` from the source of [`exact_source`], on a port of `local` where
/// an operator excluded some.
///
/// The connect waits at most [`CONNECT_WAIT`], and never past `until`: a wait that ends first is
/// `TimedOut`. An address of `local` that this machine no longer holds is the error of its bind,
/// with no fall back. A port that is in use is picked again, up to eight times, as for a datagram
/// socket.
pub(crate) async fn connect_exact(
    target: SocketAddr,
    local: Local<'_>,
    until: Instant,
) -> Result<TcpStream, UpstreamError> {
    let peer = Destination::Address(target);
    let source = exact_source(target, local.sources)?;
    let deadline = until.min(Instant::now() + CONNECT_WAIT);
    match tokio::time::timeout_at(deadline, connect_from(target, source, local)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(socket_error(&peer, error)),
        Err(_) => Err(UpstreamError::TimedOut { address: peer }),
    }
}

/// The bind to `source` and the connect, with no deadline of their own.
async fn connect_from(
    target: SocketAddr,
    source: IpAddr,
    local: Local<'_>,
) -> std::io::Result<TcpStream> {
    let Some(ports) = local.ports else {
        let socket = new_socket(target)?;
        socket.bind(SocketAddr::new(source, 0))?;
        return socket.connect(target).await;
    };
    let mut last = std::io::Error::from(std::io::ErrorKind::AddrInUse);
    for _ in 0..TRIES {
        let Some(port) = ports.pick(&mut rand::rng()) else {
            break;
        };
        let socket = new_socket(target)?;
        match socket.bind(SocketAddr::new(source, port)) {
            Ok(()) => return socket.connect(target).await,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// A stream socket of the family of `target`.
fn new_socket(target: SocketAddr) -> std::io::Result<TcpSocket> {
    match target {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
