//! `tadoru secret set`, `clear` and `list` against a running server, over the socket.
//!
//! The command sends no credential: the kernel's word on the socket proves it. Before anything goes
//! out, the kernel names the process that answers. Its user must be the owner of the state root,
//! and it must be the process that holds the lock of that state root, so a server of another state
//! root on the same socket gets nothing. Every request after goes
//! over that one connection, so a process that takes the name of the socket later gets none.
//!
//! No text here holds a byte of an answer. An answer is read for closed words alone, by `reply`:
//! the reload, the names and the words of the list, or the kind of a problem, never its sentence.
//! So a process that sends back what it got cannot put the value on the screen.

use std::os::fd::BorrowedFd;

use config::Roots;
use hyper::Method;
use rustix::fs::{Mode, OFlags};
use tadoru_core::{Secret, ServerSecret};
use zeroize::Zeroizing;

use super::reply::{self, Failure, Kind, Reload};
use super::value::read_value;
use super::{Change, Said, Stop, terminal};
use crate::socket::held::{ANSWER_LIMIT, Answered, Cause, Held, Unanswered};

/// The list of every secret, which `tadoru secret list` prints. A change of a shared secret asks it
/// first.
const EVERY: &str = "/api/secrets";
/// The list of the secrets of the node. A change of one asks it first, so a server that has no
/// shared secret still takes that change.
const NODE: &str = "/api/node/secrets";

/// The server of the state root, on the socket: the connection that was checked, and the runtime
/// that drives it.
pub(in crate::cli) struct Online {
    held: Held,
    runtime: tokio::runtime::Runtime,
}

/// What the socket gave.
pub(in crate::cli) enum Reached {
    /// The process that holds the lock of the state root answers, as its owner.
    Server(Online),
    /// Nobody answers.
    Nobody,
    /// A process of another user answers, with the user: nothing is sent to it.
    Other(u32),
    /// A process of the owner answers, and it holds no `flock` of the lock of the state root: the
    /// pid of the process on the socket, where the kernel named it.
    NotHolder { peer: Option<i32> },
    /// The socket or the lock could not be asked, with why.
    Unasked(String),
}

/// Ask the socket of `roots` for the server of the state root `root`, which `owner` owns.
pub(in crate::cli) fn reach(roots: &Roots, root: BorrowedFd<'_>, owner: u32) -> Reached {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return Reached::Unasked(format!("this needs a runtime to reach the socket: {error}"));
        }
    };
    let path = roots.runtime.path.join(crate::socket::SOCKET);
    let held = match runtime.block_on(Held::on(&path)) {
        Ok(Some(held)) => held,
        Ok(None) => return Reached::Nobody,
        Err(error) => return Reached::Unasked(error),
    };
    if held.uid() != owner {
        return Reached::Other(held.uid());
    }
    // After the connect, so the claim that is looked for is the claim of now. The connection stays
    // open, so the process of the pid stays the process on the socket.
    match peer_holds(root, held.pid()) {
        Err(error) => Reached::Unasked(error),
        Ok(true) => Reached::Server(Online { held, runtime }),
        Ok(false) => Reached::NotHolder { peer: held.pid() },
    }
}

/// Whether the process `peer`, the process on the socket, holds the claim of the state root
/// `root`: an exclusive `flock` of the file of its `owner.lock`, as the kernel lists it
/// ([`super::holder`]). A `peer` that the kernel does not name holds nothing.
fn peer_holds(root: BorrowedFd<'_>, peer: Option<i32>) -> Result<bool, String> {
    #[cfg(test)]
    if let Some(holder) = LOCK_PID.with(std::cell::Cell::get) {
        return Ok(holder.is_some() && holder == peer);
    }
    let Some(peer) = peer.filter(|pid| *pid > 0) else {
        return Ok(false);
    };
    let failed = |errno: rustix::io::Errno| {
        format!(
            "the lock of the state root, {}, could not be read: {}",
            state::owner::FILE,
            std::io::Error::from(errno)
        )
    };
    let file = rustix::fs::openat(
        root,
        state::owner::FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(failed)?;
    let stat = rustix::fs::fstat(&file).map_err(failed)?;
    super::holder::holds_flock(peer, super::holder::Identity::of(&stat))
}

/// What the socket gave, as the server or as the refusal: `nobody` is the words where nobody
/// answers, and `unasked` where the socket or the lock could not be asked.
pub(super) fn refusal(
    reached: Reached,
    roots: &Roots,
    owner: u32,
    nobody: impl FnOnce() -> String,
    unasked: impl FnOnce(String) -> String,
) -> Result<Online, Stop> {
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let text = match reached {
        Reached::Server(online) => return Ok(online),
        Reached::Nobody => nobody(),
        Reached::Unasked(error) => unasked(error),
        Reached::Other(uid) => format!(
            "a process of user {uid} answers on {}, and the state root belongs to user {owner}, \
             so it is not the server of this state root. Nothing was sent to it",
            socket.display()
        ),
        Reached::NotHolder { peer } => format!(
            "the server on {} does not hold the state root {}, so nothing was sent to it: the \
             socket answers from {}, which holds no lock of its {}",
            socket.display(),
            roots.state.path.display(),
            process(peer),
            state::owner::FILE
        ),
    };
    Err(Stop::failed(text))
}

fn process(pid: Option<i32>) -> String {
    match pid {
        Some(pid) if pid > 0 => format!("process {pid}"),
        _ => String::from("a process that the kernel does not name"),
    }
}

/// What a refusal is about: the list asked for itself, the list ahead of a change, or a change.
#[derive(Clone, Copy)]
enum About {
    List,
    Ahead,
    Change(ServerSecret, Change),
}

impl About {
    /// What goes in front of a refusal: a change, or the list ahead of one, changed nothing.
    fn nothing(self) -> &'static str {
        match self {
            Self::List => "",
            Self::Ahead | Self::Change(..) => "nothing changed: ",
        }
    }
}

impl Online {
    /// Ask `method` on `route`, as [`Held::ask`] says, with an answer of at most `limit` bytes.
    pub(in crate::cli) fn ask(
        &mut self,
        method: Method,
        route: &str,
        body: Option<Zeroizing<Vec<u8>>>,
        limit: usize,
    ) -> Result<Answered, Unanswered> {
        let Self { held, runtime } = self;
        runtime.block_on(held.ask(method, route, body, limit))
    }

    /// `POST` a file, as [`Held::post_file`] says.
    pub(in crate::cli) fn post_file(
        &mut self,
        route: &str,
        body: Zeroizing<Vec<u8>>,
        key: &str,
        limit: usize,
    ) -> Result<Answered, Unanswered> {
        let Self { held, runtime } = self;
        runtime.block_on(held.post_file(route, body, key, limit))
    }

    /// The answer of `GET route`, as [`Held::read`] says.
    pub(in crate::cli) fn read(&mut self, route: &str, limit: usize) -> Result<Answered, Cause> {
        let Self { held, runtime } = self;
        runtime.block_on(held.read(route, limit))
    }

    /// End the connection, with every copy of a body that it holds.
    pub(in crate::cli) fn close(mut self) {
        let Self { held, runtime } = &mut self;
        runtime.block_on(held.close());
    }

    /// The answer of the list, or the refusal that stops the command before anything else.
    fn listed(&mut self, list: &str, about: About, command: &str) -> Result<Answered, Stop> {
        match self.ask(Method::GET, list, None, ANSWER_LIMIT) {
            Ok(answered) if answered.status == 200 => Ok(answered),
            Ok(answered) => Err(Stop::failed(refused(&answered, about, command))),
            Err(Unanswered::NotSent(why) | Unanswered::MayHaveLeft(why)) => {
                Err(Stop::failed(format!(
                    "{}the list of the secrets did not come: {why}",
                    about.nothing()
                )))
            }
        }
    }

    /// `tadoru secret list` over the socket: one line for each secret.
    pub(super) fn list(mut self) -> Said {
        let listed = self.listed(EVERY, About::List, "tadoru secret list");
        self.close();
        Said::of(listed.and_then(|answered| {
            reply::entries(&answered.body)
                .map(|listed| super::lines(&listed))
                .ok_or_else(|| {
                    Stop::failed(
                        "the server answered the list with an answer that does not read. A \
                         server newer than this command can hold words that it does not know",
                    )
                })
        }))
    }

    /// `tadoru secret set` over the socket. The list comes first, so a server that refuses this
    /// user, or knows no such secret, refuses before the value is asked.
    pub(super) fn set(
        mut self,
        secret: ServerSecret,
        input: BorrowedFd<'_>,
        prompt: BorrowedFd<'_>,
    ) -> Said {
        if let Err(stop) = self.known(secret, &Change::Set.command(secret)) {
            self.close();
            return Said::of(Err(stop));
        }
        let read = read_value(input, prompt, secret);
        let after = read.echo_kept_off.then_some(terminal::ECHO_KEPT_OFF);
        let value = match read.value {
            Ok(value) => value,
            Err(unread) => {
                self.close();
                return Said {
                    result: Err(unread.stop()),
                    after,
                };
            }
        };
        let body = body_of(&value);
        drop(value);
        let answered = self.ask(Method::PUT, &route_of(secret), Some(body), ANSWER_LIMIT);
        self.close();
        Said {
            result: changed(secret, Change::Set, answered),
            after,
        }
    }

    /// `tadoru secret clear` over the socket.
    pub(super) fn clear(mut self, secret: ServerSecret) -> Said {
        if let Err(stop) = self.known(secret, &Change::Clear.command(secret)) {
            self.close();
            return Said::of(Err(stop));
        }
        let answered = self.ask(Method::DELETE, &route_of(secret), None, ANSWER_LIMIT);
        self.close();
        Said::of(changed(secret, Change::Clear, answered))
    }

    /// Refuse a server that refuses the list, or that knows no secret of this name. Only the names
    /// are read, so a word of a newer server elsewhere in the list stops nothing.
    fn known(&mut self, secret: ServerSecret, command: &str) -> Result<(), Stop> {
        let answered = self.listed(list_of(secret), About::Ahead, command)?;
        let names = reply::names(&answered.body).ok_or_else(|| {
            Stop::failed(
                "nothing changed: the server answered the list with an answer that does not read",
            )
        })?;
        match names.contains(&secret.name()) {
            true => Ok(()),
            false => Err(Stop::failed(older(secret))),
        }
    }
}

/// The list that has the name of `secret`, and is above its route.
fn list_of(secret: ServerSecret) -> &'static str {
    match secret {
        ServerSecret::Node(_) => NODE,
        ServerSecret::Shared(_) => EVERY,
    }
}

/// The route of one secret.
fn route_of(secret: ServerSecret) -> String {
    format!("{}/{secret}", list_of(secret))
}

/// The body of a write of `value`, `{"value":"..."}`, in one buffer that is wiped at its drop. It
/// is made at its largest size first, so no growth leaves a copy behind. `"`, `\` and each control
/// byte are escaped, as JSON asks; every other byte goes as it is, so UTF-8 stays UTF-8.
pub(crate) fn body_of(value: &Secret) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let text = value.expose().as_bytes();
    let mut body = Zeroizing::new(Vec::with_capacity(12 + 6 * text.len()));
    body.extend_from_slice(b"{\"value\":\"");
    for &byte in text {
        match byte {
            b'"' => body.extend_from_slice(b"\\\""),
            b'\\' => body.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                body.extend_from_slice(b"\\u00");
                body.push(HEX[usize::from(byte >> 4)]);
                body.push(HEX[usize::from(byte & 0x0f)]);
            }
            other => body.push(other),
        }
    }
    body.extend_from_slice(b"\"}");
    body
}

fn kind_of(answered: &Answered) -> Option<Kind> {
    reply::kind(&answered.body)
}

/// The words of a server that knows no secret of this name.
fn older(secret: ServerSecret) -> String {
    format!(
        "the running server knows no secret {secret}: it is older than this command. Nothing \
         changed"
    )
}

/// What a change did, from its answer.
fn changed(
    secret: ServerSecret,
    change: Change,
    answered: Result<Answered, Unanswered>,
) -> Result<String, Stop> {
    let answered = match answered {
        Ok(answered) => answered,
        Err(Unanswered::NotSent(why)) => {
            return Err(Stop::failed(format!(
                "nothing changed: the request did not reach the server: {why}. Run this again"
            )));
        }
        Err(Unanswered::MayHaveLeft(why)) => {
            return Err(Stop::failed(not_known(secret, change, &why)));
        }
    };
    if answered.status != 200 {
        return Err(Stop::failed(refused(
            &answered,
            About::Change(secret, change),
            &change.command(secret),
        )));
    }
    let Some(reload) = reply::changed(&answered.body) else {
        return Err(Stop::failed(not_known(
            secret,
            change,
            "the server answered 200 with an answer that does not read",
        )));
    };
    let done = match change {
        Change::Set => format!("{secret} is written"),
        Change::Clear => format!("{secret} is not set now"),
    };
    match (reload, change) {
        (Reload::Served, Change::Set) => Ok(format!(
            "{done}. The certificate opened with it, and serves the next handshake"
        )),
        (Reload::Served, Change::Clear) => Ok(format!(
            "{done}. The certificate opened with no password, and serves the next handshake"
        )),
        (Reload::NextRequest, _) => Ok(format!(
            "{done}. The next request through the outbound proxy takes the change"
        )),
        // The server says so of each change of a shared secret, which it stores and does not try.
        (Reload::None, _) if matches!(secret, ServerSecret::Shared(_)) => Ok(match change {
            Change::Set if reply::unbound(&answered.body) => format!(
                "{done}. The server stored it and did not try it. {}",
                super::NOT_BOUND
            ),
            Change::Set => match reply::provider(&answered.body) {
                Some((issuer, client_id)) => format!(
                    "{done}. The server stored it and did not try it. {}",
                    super::set_for(issuer, client_id)
                ),
                None => format!("{done}. The server stored it and did not try it"),
            },
            Change::Clear => done,
        }),
        (Reload::None, _) => Ok(format!(
            "{done}. No source of the running configuration reads it"
        )),
        (Reload::Failed(reason), _) => Err(Stop::failed(format!(
            "{done}, and that stays, but the reload after it failed: {}. The old certificate keeps \
             serving, and `tadoru health` names the failure",
            reason_words(reason)
        ))),
    }
}

/// The words of the reason of a reload that failed.
fn reason_words(reason: Option<Failure>) -> &'static str {
    match reason {
        Some(Failure::DoesNotOpen) => "the file of the certificate does not open with it",
        Some(Failure::Refused) => "the certificate cannot serve with it",
        Some(Failure::Moved) => {
            "the configuration or the file moved first, and the next reload takes it"
        }
        None => "the answer gives no reason",
    }
}

/// The words of a change whose result is not known, and what a list can and cannot say about it.
fn not_known(secret: ServerSecret, change: Change, why: &str) -> String {
    let again = match change {
        Change::Set => {
            "Running this again writes the value that you give again, also over a change that \
             another admin made in between"
        }
        Change::Clear => {
            "Running this again clears it again, also over a value that another admin wrote in \
             between"
        }
    };
    format!(
        "it is not known whether {secret} changed: {why}. `tadoru secret list` shows whether it \
         is set and readable. It cannot show which value is in place, and a change that still \
         runs can end after it. {again}"
    )
}

/// The words of an answer that is not 200, from its status and the kind of its problem alone.
/// `command` is the command, for the example.
fn refused(answered: &Answered, about: About, command: &str) -> String {
    let nothing = about.nothing();
    let status = answered.status;
    let kind = kind_of(answered);
    match (status, kind, about) {
        // The socket's word, or a server that does not take it for these routes yet. The process
        // that answers was checked already.
        (401, _, _) => format!(
            "{nothing}the server proved nobody for this. For the secrets, it takes the word of root \
             and of its own user on the socket, from the release that brought `tadoru secret` over \
             the socket. Run this as one of them, as in `sudo -u tadoru \
             {command}`, or update the server"
        ),
        (404, Some(Kind::NotFound), About::Change(secret, _)) => older(secret),
        (404, Some(Kind::NotFound), _) => format!(
            "{nothing}the running server has no list of the secrets: it is older than this command"
        ),
        (429, _, _) | (_, Some(Kind::Busy), _) => format!(
            "{nothing}another change of a secret is running on the server, or a backup that copies \
             the state root holds prune.lock. Run this again once it ends"
        ),
        (_, Some(Kind::Pending), _) => format!(
            "{nothing}a staged password of a change of the PKCS #12 file waits for its settle on \
             the server, so the password does not change alone. The log of the server says what \
             keeps it. Run this again once it is settled"
        ),
        (_, Some(Kind::Refused), About::Change(_, Change::Clear)) => String::from(
            "nothing changed: the server refused the clear: a running certificate source does not \
             open its file with no password, or cannot serve with none. The value stays",
        ),
        (_, Some(Kind::Refused), _) => format!(
            "{nothing}the server refused the value: a running certificate source does not open \
             its file with it or cannot serve with it, or the running outbound proxy cannot carry \
             it. The value of before stays"
        ),
        (
            _,
            Some(Kind::Invalid | Kind::TooLong),
            About::Change(ServerSecret::Shared(secret), _),
        ) => format!(
            "{nothing}the server refused the value: {secret} is 1 to 1024 bytes of printable ASCII"
        ),
        (_, Some(Kind::Invalid | Kind::TooLong), _) => format!(
            "{nothing}the server refused the value: a secret is 1 to 1024 bytes of UTF-8, with no \
             NUL and no line break"
        ),
        (_, Some(Kind::Unwritten), _) => format!(
            "{nothing}the server did not make the change: a step before it failed, or the server \
             is stopping, or its writer was busy. The log of the server says which"
        ),
        (_, Some(Kind::Unavailable), _) => {
            format!("{nothing}nothing on the server answers the secrets, as while it stops")
        }
        (_, Some(Kind::Uncertain), About::Change(secret, change)) => not_known(
            secret,
            change,
            "the server does not know whether the change took, or whether it lasts a crash",
        ),
        (400..=499, Some(_), _) => format!("{nothing}the server refused this with status {status}"),
        (_, kind, about) => {
            let why = match kind {
                Some(_) => format!("the server answered {status}"),
                None => format!("the server answered {status} with an answer that does not read"),
            };
            match about {
                About::Change(secret, change) => not_known(secret, change, &why),
                About::List => why,
                About::Ahead => format!("nothing changed: {why}"),
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// What a test makes the lock of the state root say: `Some(None)` for a free lock, and
    /// `Some(Some(pid))` for a lock that the process `pid` holds.
    pub(crate) static LOCK_PID: std::cell::Cell<Option<Option<i32>>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/secret_online.rs"]
mod tests;
