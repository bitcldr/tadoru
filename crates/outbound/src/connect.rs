//! The connector: a stream to a destination, direct or through the proxy of a route
//! (`11-console-parity/08-outbound-proxy.md`, "The connector").
//!
//! It opens no socket of its own and looks up no name. The caller's `open` makes the one socket,
//! to the proxy or to a direct address. Every check that needs no network runs before `open`, so a
//! refusal of the credential or of the destination opens no socket at all (review OB-001). The
//! deadline holds before each step, during it and after it (review OC-P-005).

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tadoru_core::{Destination, ProxyKind, Route, Secret};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::problem::{IoFact, Problem, Refusal, Stage};
use crate::socks::{self, Address, LONGEST, Login, Read, Reply, Request};
use crate::stream::Stream;

/// The password of `outbound_proxy_password`, as the caller read it from the secret store.
///
/// The caller passes `None` where no password is stored. `Debug` prints `<redacted>` for the
/// password, as [`Secret`] does.
#[derive(Debug, Clone)]
pub enum Credential {
    /// The password that the store holds.
    Password(Secret),
    /// The store holds a password, and it could not be read. A request never tries an empty
    /// password in its place.
    Unreadable,
}

/// A stream to `destination`, direct or through the proxy of `route`, opened by `open` and ready
/// before `deadline`.
///
/// - A `Direct` route takes an address destination alone, and calls `open` with it. A name is
///   refused, because the connector looks up no name.
/// - Through a proxy, `open` gets the address of the proxy, and a name goes to the proxy as a name.
/// - With a user on the route, `credential` holds its password. SOCKS5 refuses a missing or
///   unreadable one before `open`. With no user, `credential` is never read.
/// - Where the deadline has passed at the call, the refusal is the deadline, before any other
///   check. After that, each check that needs no network runs before `open`.
///
/// `connect` spawns no task. A dropped future closes its socket, and leaves nothing behind.
pub async fn connect<Open, Opening>(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    open: Open,
    deadline: Instant,
) -> Result<Stream, Refusal>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = io::Result<TcpStream>>,
{
    let proxy = match route {
        Route::Direct => None,
        Route::Proxy { proxy, .. } => Some(*proxy),
    };
    attempt(destination, route, credential, open, deadline)
        .await
        .map_err(|problem| Refusal::new(proxy, destination.clone(), problem))
}

async fn attempt<Open, Opening>(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    open: Open,
    deadline: Instant,
) -> Result<Stream, Problem>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = io::Result<TcpStream>>,
{
    in_time(deadline, Stage::Open)?;
    match route {
        Route::Direct => {
            let Destination::Address(address) = destination else {
                return Err(Problem::NameDirect);
            };
            let socket = open_within(deadline, open, *address).await?;
            Ok(Stream::new(socket))
        }
        Route::Proxy { proxy, user } => match proxy.kind() {
            ProxyKind::Socks5 => {
                let request = socks_request(destination, user.as_deref(), credential)?;
                let mut socket = open_within(deadline, open, proxy.address()).await?;
                handshake(&mut socket, &request, deadline).await?;
                Ok(Stream::new(socket))
            }
            ProxyKind::Http => Err(Problem::HttpNotBuilt),
        },
    }
}

/// The bytes of SOCKS5 to `destination`, with the login of `user` where one is set. A user with
/// no readable password is refused here, so the client never offers X'00' while a user is set.
fn socks_request(
    destination: &Destination,
    user: Option<&str>,
    credential: Option<&Credential>,
) -> Result<Request, Problem> {
    let login = match (user, credential) {
        (None, _) => None,
        (Some(_), None) => return Err(Problem::PasswordMissing),
        (Some(_), Some(Credential::Unreadable)) => return Err(Problem::PasswordUnreadable),
        (Some(user), Some(Credential::Password(password))) => Some(Login { user, password }),
    };
    Request::new(Address::from(destination), login)
}

/// The handshake of SOCKS5 on `socket`: the offer, the login where the request has one, and
/// `CONNECT`, each followed by its reply.
async fn handshake(
    socket: &mut TcpStream,
    request: &Request,
    deadline: Instant,
) -> Result<(), Problem> {
    within(deadline, Stage::Method, socket.write_all(&request.offer())).await?;
    reply(
        socket,
        Reply::Method(request.method()),
        Stage::Method,
        deadline,
    )
    .await?;
    if let Some(login) = request.expose_login() {
        within(deadline, Stage::Login, socket.write_all(login)).await?;
        reply(socket, Reply::Login, Stage::Login, deadline).await?;
    }
    within(
        deadline,
        Stage::Connect,
        socket.write_all(request.connect()),
    )
    .await?;
    reply(socket, Reply::Connect, Stage::Connect, deadline).await
}

/// Read one reply of kind `reply`, each read the exact count that the codec asks for.
///
/// The codec reads every byte as soon as it is in, before the next read. So a proxy that sends a
/// refusal and closes the stream is refused for what it sent, and the end of the stream counts
/// only where the bytes before it pass. No read asks for a byte past the reply, so the first byte
/// of the tunnel stays in the socket.
async fn reply(
    socket: &mut TcpStream,
    reply: Reply,
    stage: Stage,
    deadline: Instant,
) -> Result<(), Problem> {
    let mut buffer = [0u8; LONGEST];
    let mut have = 0;
    loop {
        // `have` never passes the end of a slot below, which is at most LONGEST.
        let more = match socks::read(&buffer[..have], reply)? {
            Read::Complete { .. } => return Ok(()),
            Read::Incomplete { more } => more,
        };
        let slot = have
            .checked_add(more)
            .filter(|_| more > 0)
            .and_then(|end| buffer.get_mut(have..end))
            .ok_or(Problem::Ask)?;
        let read = within(deadline, stage, socket.read(slot)).await?;
        if read == 0 {
            return Err(Problem::Closed { stage, read: have });
        }
        have += read;
    }
}

/// The socket of `open` to `address`, under `deadline`. The clock is checked before `open` is
/// called, because a caller's `open` can start its work at the call, before its future is polled
/// (review OC-001).
async fn open_within<Open, Opening>(
    deadline: Instant,
    open: Open,
    address: SocketAddr,
) -> Result<TcpStream, Problem>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = io::Result<TcpStream>>,
{
    in_time(deadline, Stage::Open)?;
    within(deadline, Stage::Open, open(address)).await
}

/// `step` under `deadline`, with the clock checked before it and after it. tokio polls a step
/// before its timer, so a step that is ready after the deadline would pass without the second
/// check. An error of the step keeps its kind and its code alone.
async fn within<T>(
    deadline: Instant,
    stage: Stage,
    step: impl Future<Output = io::Result<T>>,
) -> Result<T, Problem> {
    in_time(deadline, stage)?;
    let done = timeout_at(deadline, step)
        .await
        .map_err(|_| Problem::Deadline { stage })?;
    in_time(deadline, stage)?;
    done.map_err(|error| Problem::Io {
        stage,
        fact: IoFact::of(&error),
    })
}

fn in_time(deadline: Instant, stage: Stage) -> Result<(), Problem> {
    match Instant::now() < deadline {
        true => Ok(()),
        false => Err(Problem::Deadline { stage }),
    }
}

#[cfg(test)]
mod tests;
