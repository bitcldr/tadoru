//! `tadoru secret list` against a running server, over the socket
//! (`11-console-parity/07-web-service.md`, "The command", task 9, ADR-343 points 10 and 11).
//!
//! The command sends no credential: the kernel's word on the socket proves it. Before anything goes
//! out, the kernel names the process that answers. Its user must be the owner of the state root,
//! and it must be the process that holds the lock of that state root, so a server of another state
//! root on the same socket gets nothing (reviews SK-P-002 and SK-A-001). Every request after goes
//! over that one connection, so a process that takes the name of the socket later gets none.
//!
//! No text here holds a byte of an answer. An answer is read for closed words alone, by `reply`:
//! the names and the words of the list, or the kind of a problem, never its sentence. So a process
//! that sends back what it got cannot put the value on the screen (reviews SK-P-001, SK-X-001 and
//! SK-Y-001).

use std::os::fd::BorrowedFd;

use config::Roots;
use hyper::Method;
use rustix::fs::{Mode, OFlags};

use super::reply::{self, Entry, Kind};
use super::{Said, Stop};
use crate::socket::held::{Answered, Held, Unanswered};

/// The route of the list.
const LIST: &str = "/api/node/secrets";

/// The server of the state root, on the socket: the connection that was checked, and the runtime
/// that drives it.
pub(super) struct Online {
    held: Held,
    runtime: tokio::runtime::Runtime,
}

/// What the socket gave.
pub(super) enum Reached {
    /// The process that holds the lock of the state root answers, as its owner.
    Server(Online),
    /// Nobody answers.
    Nobody,
    /// A process of another user answers, with the user: nothing is sent to it.
    Other(u32),
    /// A process of the owner answers, and the lock of the state root is free.
    Unheld,
    /// A process of the owner answers, and another process holds the lock: the holder and the pid
    /// of the process on the socket, where the kernel named them.
    NotHolder {
        holder: Option<i32>,
        peer: Option<i32>,
    },
    /// The socket or the lock could not be asked, with why.
    Unasked(String),
}

/// Ask the socket of `roots` for the server of the state root `root`, which `owner` owns.
pub(super) fn reach(roots: &Roots, root: BorrowedFd<'_>, owner: u32) -> Reached {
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
    // After the connect, so the holder that is compared is the holder of now.
    match holder(root) {
        Err(error) => Reached::Unasked(error),
        Ok(None) => Reached::Unheld,
        Ok(Some(holder)) if held.pid() == Some(holder) => Reached::Server(Online { held, runtime }),
        Ok(holder) => Reached::NotHolder {
            holder,
            peer: held.pid(),
        },
    }
}

/// The process that holds the lock of the state root `root`, or `None` where the lock is free:
/// `fcntl(F_GETLK)` for a write lock over the whole of `owner.sqlite`, opened to read alone. The
/// lock of a start is a lock of SQLite on that file.
fn holder(root: BorrowedFd<'_>) -> Result<Option<i32>, String> {
    #[cfg(test)]
    if let Some(holder) = LOCK_PID.with(std::cell::Cell::get) {
        return Ok(holder);
    }
    let failed = |errno: rustix::io::Errno| {
        format!(
            "the lock of the state root, {}, could not be asked who holds it: {}",
            state::owner::FILE,
            std::io::Error::from(errno)
        )
    };
    let file = rustix::fs::openat(
        root,
        state::owner::FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(failed)?;
    let asked = rustix::process::Flock::from(rustix::process::FlockType::WriteLock);
    let lock = rustix::process::fcntl_getlk(&file, &asked).map_err(failed)?;
    // A lock of no process that this names, such as one of a description, matches no peer.
    Ok(lock.map(|lock| lock.pid.map_or(-1, |pid| pid.as_raw_nonzero().get())))
}

/// What the socket gave, as the server or as the refusal: `nobody` is the words where nobody
/// answers, `unheld` where the lock of the state root is free, and `unasked` where the socket or the
/// lock could not be asked.
pub(super) fn refusal(
    reached: Reached,
    roots: &Roots,
    owner: u32,
    nobody: impl FnOnce() -> String,
    unheld: impl FnOnce() -> String,
    unasked: impl FnOnce(String) -> String,
) -> Result<Online, Stop> {
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let text = match reached {
        Reached::Server(online) => return Ok(online),
        Reached::Nobody => nobody(),
        Reached::Unheld => unheld(),
        Reached::Unasked(error) => unasked(error),
        Reached::Other(uid) => format!(
            "a process of user {uid} answers on {}, and the state root belongs to user {owner}, \
             so it is not the server of this state root. Nothing was sent to it",
            socket.display()
        ),
        Reached::NotHolder { holder, peer } => format!(
            "the server on {} does not hold the state root {}, so nothing was sent to it: the lock \
             is held by {}, and the socket answers from {}",
            socket.display(),
            roots.state.path.display(),
            process(holder),
            process(peer)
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

impl Online {
    /// End the connection, with every copy of a body that it holds.
    fn close(mut self) {
        let Self { held, runtime } = &mut self;
        runtime.block_on(held.close());
    }

    /// The answer of the list, or the refusal of the command.
    fn listed(&mut self) -> Result<Answered, Stop> {
        let Self { held, runtime } = self;
        match runtime.block_on(held.ask(Method::GET, LIST, None)) {
            Ok(answered) if answered.status == 200 => Ok(answered),
            Ok(answered) => Err(Stop::failed(refused(&answered))),
            Err(Unanswered::NotSent(why) | Unanswered::MayHaveLeft(why)) => Err(Stop::failed(
                format!("the list of the secrets did not come: {why}"),
            )),
        }
    }

    /// `tadoru secret list` over the socket: one line for each secret.
    pub(super) fn list(mut self) -> Said {
        let listed = self.listed();
        self.close();
        Said::of(listed.and_then(|answered| {
            reply::entries(&answered.body)
                .map(|entries| entries.iter().map(line).collect::<Vec<_>>().join("\n"))
                .ok_or_else(|| {
                    Stop::failed(
                        "the server answered the list with an answer that does not read. A \
                         server newer than this command can hold words that it does not know",
                    )
                })
        }))
    }
}

/// The line of one secret of the list: the name, whether it is set and readable, the reason where
/// it is not, and the time of its last change. Each word comes from a closed set of this command.
fn line(entry: &Entry) -> String {
    let mut line = format!("{}: ", entry.name);
    line.push_str(match entry.set {
        true => "set",
        false => "not set",
    });
    if !entry.readable {
        line.push_str(", unreadable");
        if let Some(reason) = entry.reason {
            line.push_str(&format!(" ({})", reason.word()));
        }
    }
    if let Some(at) = entry.changed_at {
        line.push_str(&format!(", changed {}", crate::cli::when(at)));
    }
    line
}

fn kind_of(answered: &Answered) -> Option<Kind> {
    reply::kind(&answered.body)
}

/// The words of an answer of the list that is not 200, from its status and the kind of its problem
/// alone.
fn refused(answered: &Answered) -> String {
    let status = answered.status;
    match (status, kind_of(answered)) {
        // The socket's word, or a server that does not take it for these routes yet (review
        // SK-P-007). The process that answers was checked already.
        (401, _) => String::from(
            "the server proved nobody for this. For the secrets of the node, it takes the word of \
             root and of its own user on the socket, from the release that brought `tadoru \
             secret` over the socket. Run this as one of them, as in `sudo -u tadoru tadoru \
             secret list`, or update the server",
        ),
        (404, Some(Kind::NotFound)) => String::from(
            "the running server has no list of the secrets of the node: it is older than this \
             command",
        ),
        (429, _) | (_, Some(Kind::Busy)) => {
            String::from("the writer of the secrets on the server was busy. Run this again")
        }
        (_, Some(Kind::Unavailable)) => {
            String::from("nothing on the server answers the secrets of the node, as while it stops")
        }
        (_, Some(_)) => format!("the server answered {status}"),
        (_, None) => format!("the server answered {status} with an answer that does not read"),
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
