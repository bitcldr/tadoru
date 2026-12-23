//! `tadoru transfer identity`: the client identity of zone transfers, which this node shows to a
//! primary that asks for mutual TLS. It prints the pin and the fingerprint, and `--make` and
//! `--replace` ask the server to make one.
//!
//! The lock of the state root and its owner choose the path, by the same code as `tadoru secret`:
//! a server that holds the state root answers over the socket, and the command sends no credential,
//! because the kernel's word on the socket proves it. With the server stopped, the command reads
//! `pki/transfer-client/` under the lock of the state root and writes nothing: it takes the state
//! of the store through the reader of the store of the server, which sweeps and syncs nothing. A
//! make needs the server, so `--make` and `--replace` refuse with the server stopped.
//!
//! A command that asked the server never falls back to the files. A read asks once and never tries
//! again, and a make never goes out a second time: an answer that may not have come, or that the
//! command does not know, is "not known whether it changed", with the advice to read first.
//!
//! The words of a problem are the command's own, by its `type`. Only the reason of a store that
//! does not read or does not open is the server's, and it is printed escaped and cut.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;

use clap::Subcommand;
use config::Roots;
use dns_proto::KeyPin;
use hyper::Method;
use zeroize::Zeroizing;

use super::secret::online::Online;
use super::secret::{Bound, Stop, Taken};
use crate::socket::held::{ANSWER_LIMIT, Answered, Unanswered};
use reply::{Kind, Shown};

/// The reader of an answer of the server.
mod reply;

/// The route of the identity.
const ROUTE: &str = "/api/node/transfer-identity";

/// What `tadoru transfer` can do.
#[derive(Debug, Clone, Subcommand)]
pub enum TransferCommand {
    /// Print the client identity of zone transfers: the pin of its key and the fingerprint of its
    /// certificate. A primary allows this node by the pin, in `client_certificate` of its transfer
    /// rule.
    ///
    /// While the server runs, it asks the server over the socket. With the server stopped, it
    /// reads the files and writes nothing. `--make` makes the identity where the node has none, and
    /// `--replace` makes a new one, with a new pin: each primary that pinned the old key then
    /// refuses this node until it gets the new one. Both need the server running.
    Identity {
        /// Make the identity where the node has none. Refused where it has one.
        #[arg(long, conflicts_with = "replace")]
        make: bool,
        /// Make a new identity, with a new pin, in place of the one in force.
        #[arg(long)]
        replace: bool,
        /// Replace the identity only where it is still the one with this key SHA-256, as the
        /// command printed it, or `none` where it printed none. Refused where another change came
        /// first. Goes with `--replace`.
        #[arg(
            long,
            value_name = "PIN",
            requires = "replace",
            conflicts_with = "make",
            allow_hyphen_values = true
        )]
        pin: Option<String>,
    },
}

/// What the command asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask {
    Read,
    Make,
    Replace,
    /// A replace of the identity with this pin alone, or of none that reads.
    ReplaceSeen(Option<KeyPin>),
}

impl Ask {
    fn command(self) -> &'static str {
        match self {
            Self::Read => "tadoru transfer identity",
            Self::Make => "tadoru transfer identity --make",
            Self::Replace => "tadoru transfer identity --replace",
            Self::ReplaceSeen(None) => "tadoru transfer identity --replace --pin none",
            Self::ReplaceSeen(Some(_)) => "tadoru transfer identity --replace --pin PIN",
        }
    }

    /// What goes in front of a refusal: a make that was refused changed nothing.
    fn nothing(self) -> &'static str {
        match self {
            Self::Read => "",
            Self::Make | Self::Replace | Self::ReplaceSeen(_) => "nothing changed: ",
        }
    }

    /// The request that goes out.
    fn request(self) -> (Method, Option<Zeroizing<Vec<u8>>>) {
        match self {
            Self::Read => (Method::GET, None),
            Self::Make => (Method::POST, Some(Zeroizing::new(b"{}".to_vec()))),
            Self::Replace => (
                Method::POST,
                Some(Zeroizing::new(br#"{"replace":true}"#.to_vec())),
            ),
            Self::ReplaceSeen(seen) => {
                let pin = seen.map(|pin| pin.to_string());
                let body = serde_json::json!({"replace": true, "pin": pin}).to_string();
                (Method::POST, Some(Zeroizing::new(body.into_bytes())))
            }
        }
    }
}

/// Run a `tadoru transfer` command.
pub fn transfer(command: TransferCommand, roots: &Roots) -> std::process::ExitCode {
    match asked(command).and_then(|ask| identity(roots, ask)) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(stop) => {
            eprintln!("tadoru transfer identity: {}", stop.text);
            std::process::ExitCode::from(stop.code)
        }
    }
}

/// What the options ask. A `--pin` can be a key pasted there, so its refusal repeats no part of it.
fn asked(command: TransferCommand) -> Result<Ask, Stop> {
    let TransferCommand::Identity { make, replace, pin } = command;
    Ok(match (make, replace, pin.as_deref()) {
        (_, true, None) => Ask::Replace,
        (_, true, Some("none")) => Ask::ReplaceSeen(None),
        (_, true, Some(text)) => {
            Ask::ReplaceSeen(Some(KeyPin::from_text(text).ok_or_else(|| {
                Stop::failed(String::from(
                    "nothing changed: --pin takes the key SHA-256 that `tadoru transfer identity` \
                     prints, 44 characters of base64, or none where it prints none",
                ))
            })?))
        }
        (true, false, _) => Ask::Make,
        (false, false, _) => Ask::Read,
    })
}

/// The lines of an answer, or the refusal.
fn identity(roots: &Roots, ask: Ask) -> Result<Vec<String>, Stop> {
    // The state root is held before the lock is taken, so a read with the server stopped goes
    // through a directory that the lock covers: see [`stopped`].
    let held = hold(&roots.state.path);
    match Bound::open(roots, ask.command())? {
        Taken::Running(online) => online_run(online, ask),
        Taken::Stopped(bound) => {
            // The lock is held until the read ends.
            let lines = stopped(roots, ask, held);
            drop(bound);
            lines
        }
    }
}

/// The state root, opened as a directory.
fn hold(path: &Path) -> Result<OwnedFd, String> {
    let root = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|errno| format!("{}: {}", path.display(), std::io::Error::from(errno)))?;
    raised(root).map_err(|errno| format!("{}: {}", path.display(), std::io::Error::from(errno)))
}

/// The descriptor as it is. A test build moves it to a number of 7 or more, since a test sandbox
/// refuses a file made under a small descriptor number, as in `Held::open`.
#[cfg(not(test))]
fn raised(root: OwnedFd) -> Result<OwnedFd, rustix::io::Errno> {
    Ok(root)
}

#[cfg(test)]
fn raised(root: OwnedFd) -> Result<OwnedFd, rustix::io::Errno> {
    rustix::io::fcntl_dupfd_cloexec(&root, 7)
}

/// The pin and the fingerprint line of an identity.
fn key_line(pin: &str, fingerprint: &str) -> String {
    format!("key SHA-256 {pin}, certificate SHA-256 {fingerprint}")
}

fn valid_line(not_before: i64, not_after: i64) -> String {
    format!(
        "valid from {} until {}",
        super::blocklist_status::when(not_before),
        super::blocklist_status::when(not_after)
    )
}

/// With the server stopped: a read of the files under the lock of the state root.
fn stopped(roots: &Roots, ask: Ask, held: Result<OwnedFd, String>) -> Result<Vec<String>, Stop> {
    use front::transfer_identity::{IdentityState, read_stopped};
    let shown = roots.state.path.display();
    if ask != Ask::Read {
        return Err(Stop::failed(format!(
            "nothing changed: the server makes the client identity of transfers, and none runs on \
             {shown}. Start it, then run `{}` again",
            ask.command()
        )));
    }
    let held = held.map_err(Stop::failed)?;
    let named = rustix::fs::stat(&roots.state.path).ok();
    let own = rustix::fs::fstat(&held).map_err(|errno| {
        Stop::failed(format!("the state root: {}", std::io::Error::from(errno)))
    })?;
    if named.is_none_or(|named| (named.st_dev, named.st_ino) != (own.st_dev, own.st_ino)) {
        return Err(Stop::failed(format!(
            "the state root moved while this ran: {shown} no longer names the directory that was \
             opened. Nothing was read"
        )));
    }
    let through = format!("/proc/self/fd/{}", held.as_raw_fd());
    let said = |text: &str| reply::escaped(&text.replace(&through, &shown.to_string()));
    match read_stopped(Path::new(&through)) {
        IdentityState::Ready(identity) => {
            let pin = dns_proto::KeyPin::new(identity.fingerprints.public_key);
            let fingerprint = identity
                .fingerprints
                .certificate
                .iter()
                .map(|octet| format!("{octet:02X}"))
                .collect::<Vec<_>>()
                .join(":");
            Ok(vec![
                key_line(&pin.to_string(), &fingerprint),
                valid_line(identity.not_before, identity.not_after),
                String::from("read from the files, as no server runs on this state root"),
            ])
        }
        IdentityState::Absent => Err(Stop::failed(String::from(
            "the node has made no client identity of transfers yet, and no server runs to make \
             one. Start the server, then run `tadoru transfer identity --make`, or name \
             `primary_client_certificate = true` in a zone",
        ))),
        IdentityState::Unreadable(reason) => Err(Stop::failed(format!(
            "{} The files say: {}",
            UNREADABLE,
            said(&reason)
        ))),
        IdentityState::Unopened(reason) => Err(Stop::failed(format!(
            "{UNOPENED} The files say: {}",
            said(&reason)
        ))),
        // The state of a handle that no call opened: a read of the files opens the store, so it
        // never gives it.
        IdentityState::Unasked => Err(Stop::failed(String::from(UNOPENED))),
    }
}

const UNREADABLE: &str = "the client identity of transfers in force does not read, so no pin of it is shown. \
     With the server stopped, repair its files and the pin stays, or start the server and run \
     `tadoru transfer identity --replace --pin none` for a new identity with a new pin.";

const UNOPENED: &str = "the store of the client identity of transfers did not open: pki/transfer-client/ has \
     a wrong mode or owner, or a call of the system failed. Put that right, then run this again.";

/// With a server on the socket: one request, and its answer.
fn online_run(mut online: Online, ask: Ask) -> Result<Vec<String>, Stop> {
    let (method, body) = ask.request();
    let answered = online.ask(method, ROUTE, body, ANSWER_LIMIT);
    online.close();
    let answered = match answered {
        Ok(answered) => answered,
        Err(Unanswered::NotSent(why)) => {
            return Err(Stop::failed(match ask {
                Ask::Read => format!("the client identity did not come: {why}"),
                _ => format!("nothing changed: the request did not go out: {why}"),
            }));
        }
        Err(Unanswered::MayHaveLeft(why)) => {
            return Err(Stop::failed(match ask {
                Ask::Read => format!("the answer of the read did not come: {why}. Run it again"),
                _ => format!(
                    "it is not known whether the client identity changed: {why}. {READ_FIRST}"
                ),
            }));
        }
    };
    let made = ask != Ask::Read;
    let wanted = if made { 201 } else { 200 };
    if answered.status == wanted {
        return match reply::shown(&answered.body, made) {
            Some(shown) => Ok(success(&shown)),
            None => Err(Stop::failed(match ask {
                Ask::Read => String::from(
                    "the server answered the read with an answer that does not read. A server \
                     newer than this command can hold words that it does not know",
                ),
                _ => format!(
                    "the server answered the make with an answer that does not read, so it is not \
                     known whether the client identity changed. {READ_FIRST}"
                ),
            })),
        };
    }
    Err(Stop::failed(refused(&answered, ask)))
}

const READ_FIRST: &str = "Do not run it again yet: `tadoru transfer identity` shows the identity \
     that the server sees now, so compare its key with the one you had";

/// The lines of an identity that the server showed or made.
fn success(shown: &Shown) -> Vec<String> {
    let key = key_line(&shown.public_key_sha256, &shown.certificate_sha256);
    let valid = valid_line(shown.not_before, shown.not_after);
    match shown.replaced {
        None => vec![key, valid],
        Some(false) => vec![
            format!("made the client identity of transfers: {key}"),
            valid,
            String::from(
                "give the key SHA-256 to each primary, in client_certificate of its transfer rule",
            ),
        ],
        Some(true) => vec![
            format!("replaced the client identity of transfers: {key}"),
            valid,
            String::from(
                "every primary that pinned the old key refuses this node until it gets the new \
                 one",
            ),
        ],
    }
}

/// The words of an answer that is no success, from its status and the `type` of its problem.
fn refused(answered: &Answered, ask: Ask) -> String {
    let nothing = ask.nothing();
    let status = answered.status;
    let kind = reply::kind(&answered.body);
    let with_reason = |words: &str| match reply::reason(&answered.body) {
        Some(reason) => format!("{nothing}{words} The server says: {reason}"),
        None => format!("{nothing}{words}"),
    };
    match (status, kind, ask) {
        (401 | 403, _, _) => format!(
            "{nothing}the server took no word for this: it takes the word of root and of its own \
             user on the socket. Run this as one of them, as in `sudo -u tadoru {}`",
            ask.command()
        ),
        (_, Some(Kind::NotFound), _) if status == 404 => format!(
            "{nothing}the running server has no routes of the client identity of transfers: it \
             is older than this command"
        ),
        (_, Some(Kind::MethodNotAllowed), _) if status == 405 => format!(
            "{nothing}the running server shows the client identity of transfers and takes no \
             make: it is older than this command"
        ),
        (_, Some(Kind::Absent), Ask::Read) => String::from(
            "the node has made no client identity of transfers yet. `tadoru transfer identity \
             --make` makes one, and so does a zone that names `primary_client_certificate = true`",
        ),
        (_, Some(Kind::Unreadable), Ask::Read) => with_reason(
            "the client identity of transfers in force does not read, so no pin of it is shown. \
             Stop the server and repair its files, and the pin stays, or run `tadoru transfer \
             identity --replace --pin none` for a new identity with a new pin.",
        ),
        (_, Some(Kind::Unreadable), _) => with_reason(
            "the client identity of transfers in force does not read. Stop the server and repair \
             its files, and the pin stays, or run `tadoru transfer identity --replace --pin \
             none` for a new identity with a new pin.",
        ),
        (_, Some(Kind::Unopened), _) => with_reason(UNOPENED),
        (_, Some(Kind::Busy), Ask::Read) => String::from(
            "a backup or a change of the client identity holds its store, so no pin is shown: \
             the server never shows an old pin while a change is not settled. Run this again in \
             a few seconds. If it stays busy, an earlier change did not settle: the next change of \
             the identity tries the put-back that it owes first, and a restart of the server \
             loads the store again",
        ),
        (_, Some(Kind::Busy), _) => format!(
            "{nothing}another change of the client identity runs, or a backup holds its store. An \
             earlier change can still be uncertain, so run `tadoru transfer identity` and compare \
             the key before you run this again"
        ),
        (_, Some(Kind::Exists), _) => format!(
            "{nothing}the node has a client identity of transfers already. To make a new one, \
             run `tadoru transfer identity` for its key SHA-256, then add `--replace --pin PIN` \
             with that key. It has a new pin, and each primary that pinned the old key then \
             refuses this node"
        ),
        (_, Some(Kind::Moved), _) => format!(
            "{nothing}the client identity of transfers in force is not the one that --pin names, \
             so another change came first, which can be an earlier run of this \
             command. Run `tadoru transfer identity` to see the one in force, and replace that one \
             only where you still want to"
        ),
        // A server that knows no `pin` refuses the body before it asks its store.
        (_, Some(Kind::UnreadableBody), Ask::ReplaceSeen(_)) if status == 422 => format!(
            "{nothing}the running server takes no --pin with a replace: it is older than this \
             command. Without --pin, a replace takes the place of whatever is in force"
        ),
        (_, Some(Kind::Unwritten), _) => with_reason(
            "the identity was not written, and the identity of before stands. The disk may be \
             full, for example. Put that right, then run this again.",
        ),
        (_, Some(Kind::Uncertain), _) => format!(
            "it is not known whether the client identity changed, and the server can still owe a \
             put-back of the old one. {READ_FIRST}"
        ),
        (_, Some(Kind::Unavailable), _) => format!(
            "{nothing}the server runs and nothing answers the route of the client identity: it is \
             starting or stopping. Run this again"
        ),
        // No type that reads, or one that this command does not know, such as the bare 503 of a
        // request that outlasted its bound. Where a make could have started, it is not known.
        (_, _, Ask::Read) => format!(
            "the server answered {status} with words that this command does not know. The server \
             may be of another release than this command"
        ),
        (_, _, _) => format!(
            "it is not known whether the client identity changed: the server answered {status} \
             with words that this command does not know. {READ_FIRST}"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "tests/transfer.rs"]
mod tests;
