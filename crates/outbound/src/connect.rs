//! The connector: a stream to a destination, direct or through the proxy of a route
//! (`11-console-parity/08-outbound-proxy.md`, "The connector").
//!
//! It opens no socket of its own and looks up no name. The caller's `open` makes the one socket,
//! to the proxy or to a direct address. Every check that needs no network runs before `open`, so a
//! refusal of the credential or of the destination opens no socket at all (review OB-001). The
//! deadline holds before each step, during it and after it (review OC-P-005).
//!
//! [`connect_gated`] takes a hook of the caller, which each step that sends something polls
//! inside: the open of the socket on its first poll, and each write to the proxy on each of its
//! polls. So once the hook stops running steps, no new write that `connect_gated` makes reaches
//! the socket. What the caller writes on the returned [`Stream`] is not gated (review RC-A-001 of
//! `09-update-check.md`).

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::task::Poll;

use tadoru_core::{Destination, ProxyKind, Route, Secret};
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::http;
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
///   unreadable one before `open`. HTTP sends an empty password where none is stored, and refuses
///   an unreadable one before `open`. With no user, `credential` is never read.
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
    let always = |step: &mut dyn FnMut()| step();
    connect_gated(destination, route, credential, open, deadline, &always).await
}

/// A stream as [`connect`] gives, where each step that sends something polls inside `hook`.
///
/// - `hook` calls the step that it gets once, under the lock of the caller, or does not call it.
/// - The open of the socket polls inside `hook` on its first poll alone. That poll calls `open`,
///   and `open` makes its `connect` call in it, as `TcpStream::connect` does. The later polls of
///   the open, which wait for the end of the handshake of TCP, run outside `hook`.
/// - Each write to the proxy polls inside `hook` on each poll, so the lock is let go each time a
///   poll returns, and never held across a wait for the socket.
/// - Where `hook` does not call a step, the refusal is [`Problem::Stopped`]. So once `hook` stops
///   calling the steps, no new write that `connect_gated` makes reaches the socket. Bytes that an
///   earlier poll gave to the system can still reach the proxy. What the caller writes on the
///   returned [`Stream`] is not gated.
/// - No step that only checks or reads polls inside `hook`.
/// - No step that runs inside `hook` calls it again, so the lock of the caller need not be
///   re-entrant. The caller never polls this future itself inside the same lock.
pub async fn connect_gated<Open, Opening, Hook>(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    open: Open,
    deadline: Instant,
    hook: &Hook,
) -> Result<Stream, Refusal>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = io::Result<TcpStream>>,
    Hook: Fn(&mut dyn FnMut()) + Sync,
{
    let proxy = match route {
        Route::Direct => None,
        Route::Proxy { proxy, .. } => Some(*proxy),
    };
    attempt(destination, route, credential, open, deadline, hook)
        .await
        .map_err(|problem| Refusal::new(proxy, destination.clone(), problem))
}

/// The hook of [`connect_gated`], as each step takes it.
type Hook<'a> = &'a (dyn Fn(&mut dyn FnMut()) + Sync);

async fn attempt<Open, Opening>(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    open: Open,
    deadline: Instant,
    hook: Hook<'_>,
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
            let socket = open_gated(deadline, open, *address, hook).await?;
            Ok(Stream::new(socket))
        }
        Route::Proxy { proxy, user } => match proxy.kind() {
            ProxyKind::Socks5 => {
                let request = socks_request(destination, user.as_deref(), credential)?;
                let mut socket = open_gated(deadline, open, proxy.address(), hook).await?;
                handshake(&mut socket, &request, deadline, hook).await?;
                Ok(Stream::new(socket))
            }
            ProxyKind::Http => {
                let request = http_request(destination, user.as_deref(), credential)?;
                let mut socket = open_gated(deadline, open, proxy.address(), hook).await?;
                let early = tunnel(&mut socket, &request, user.is_some(), deadline, hook).await?;
                Ok(Stream::with_early(socket, early))
            }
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

/// The request of `CONNECT` to an HTTP proxy, with Basic where `user` is set. No password stored
/// is an empty one, as Basic has (RFC 7617). An unreadable one is refused, and never tried empty.
fn http_request(
    destination: &Destination,
    user: Option<&str>,
    credential: Option<&Credential>,
) -> Result<http::Request, Problem> {
    let empty = Secret::new("");
    let login = match (user, credential) {
        (None, _) => None,
        (Some(_), Some(Credential::Unreadable)) => return Err(Problem::PasswordUnreadable),
        (Some(user), None) => Some(http::Login {
            user,
            password: &empty,
        }),
        (Some(user), Some(Credential::Password(password))) => Some(http::Login { user, password }),
    };
    http::Request::new(destination, login)
}

/// The tunnel of an HTTP proxy on `socket`: the request, then the head of the answer, read into
/// a buffer of [`http::LONGEST`] bytes and never past it. Gives the bytes of the tunnel that came
/// after the head. `user` says whether the request sent a user, for the text of a 407.
async fn tunnel(
    socket: &mut TcpStream,
    request: &http::Request,
    user: bool,
    deadline: Instant,
    hook: Hook<'_>,
) -> Result<Vec<u8>, Problem> {
    let stage = Stage::Connect;
    send(socket, request.expose(), stage, deadline, hook).await?;
    let mut buffer = vec![0u8; http::LONGEST];
    let mut have = 0;
    loop {
        // `have` never passes the end of the buffer: each read fills at most the rest of it.
        match http::read(&buffer[..have])? {
            http::Read::Complete { length, status } => {
                refuse_status(status, user)?;
                buffer.truncate(have);
                buffer.drain(..length);
                return Ok(buffer);
            }
            http::Read::Incomplete => {
                // The reader asks for more only below the bound, so the rest is never empty.
                let rest = buffer.get_mut(have..).filter(|rest| !rest.is_empty());
                let rest = rest.ok_or(Problem::HeadTooLarge)?;
                let read = within(deadline, stage, socket.read(rest)).await?;
                if read == 0 {
                    return Err(Problem::Closed { stage, read: have });
                }
                have += read;
            }
        }
    }
}

/// A final status that opens no tunnel. The refusal uses the status code alone. It never includes
/// the reason phrase or the body (review OT-001).
fn refuse_status(status: http::Status, user: bool) -> Result<(), Problem> {
    match (status.value(), user) {
        (200..=299, _) => Ok(()),
        (101, _) => Err(Problem::Switching),
        (403, _) => Err(Problem::PortRefused),
        (407, false) => Err(Problem::AuthenticationAsked),
        (407, true) => Err(Problem::UserRefused),
        (code, _) => Err(Problem::TunnelRefused { code }),
    }
}

/// The handshake of SOCKS5 on `socket`: the offer, the login where the request has one, and
/// `CONNECT`, each followed by its reply.
async fn handshake(
    socket: &mut TcpStream,
    request: &Request,
    deadline: Instant,
    hook: Hook<'_>,
) -> Result<(), Problem> {
    send(socket, &request.offer(), Stage::Method, deadline, hook).await?;
    reply(
        socket,
        Reply::Method(request.method()),
        Stage::Method,
        deadline,
    )
    .await?;
    if let Some(login) = request.expose_login() {
        send(socket, login, Stage::Login, deadline, hook).await?;
        reply(socket, Reply::Login, Stage::Login, deadline).await?;
    }
    send(socket, request.connect(), Stage::Connect, deadline, hook).await?;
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

/// The socket of `open` to `address`, whose first poll runs inside `hook`. The later polls only
/// wait for the end of the handshake of TCP, which writes nothing of this connection.
async fn open_gated<Open, Opening>(
    deadline: Instant,
    open: Open,
    address: SocketAddr,
    hook: Hook<'_>,
) -> Result<TcpStream, Problem>
where
    Open: FnOnce(SocketAddr) -> Opening,
    Opening: Future<Output = io::Result<TcpStream>>,
{
    gated(
        hook,
        Stage::Open,
        Hold::First,
        open_within(deadline, open, address),
    )
    .await?
}

/// All of `bytes` to `writer` under `deadline`, with each poll inside `hook`. Where `hook`
/// refuses a poll, the bytes of the polls before it can have gone, and no more go.
async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    stage: Stage,
    deadline: Instant,
    hook: Hook<'_>,
) -> Result<(), Problem> {
    let write = within(deadline, stage, writer.write_all(bytes));
    gated(hook, stage, Hold::Each, write).await?
}

/// Which polls of a step run inside the hook.
#[derive(Debug, Clone, Copy)]
enum Hold {
    /// The first poll alone.
    First,
    /// Each poll.
    Each,
}

/// `step`, whose polls of `hold` run inside `hook`, and the others outside it. Refused as
/// [`Problem::Stopped`] at `stage` where `hook` does not run a poll.
///
/// A hook that calls the step twice still polls it once, so a step that ended is never polled
/// again.
async fn gated<F: Future>(
    hook: Hook<'_>,
    stage: Stage,
    hold: Hold,
    step: F,
) -> Result<F::Output, Problem> {
    let mut step = pin!(step);
    let mut first = true;
    poll_fn(|context| {
        let inside = match hold {
            Hold::First => std::mem::take(&mut first),
            Hold::Each => true,
        };
        if !inside {
            return step.as_mut().poll(context).map(Ok);
        }
        let mut polled = None;
        hook(&mut || {
            if polled.is_none() {
                polled = Some(step.as_mut().poll(context));
            }
        });
        match polled {
            Some(polled) => polled.map(Ok),
            None => Poll::Ready(Err(Problem::Stopped { stage })),
        }
    })
    .await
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
