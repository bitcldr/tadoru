//! One connection to the server on the socket, kept for every request of one command, with the
//! uid and the pid of the process that answers on it, as the kernel names them at the connect.
//!
//! [`Running`](super::Running) connects anew for each request, so a process that took the name of
//! the socket between two requests would get the second one. `tadoru secret` checks the process on
//! the other end once, and sends every request after on that same connection.
//!
//! The body of a request is a [`Wiped`] buffer, and so is the body of an answer: an answer can hold
//! what a process sent back. Where this process lets either go, on an answer, an error or the end
//! of the time, its bytes are overwritten, and no plain copy of them is made on the way. The copies
//! that `hyper` makes inside its own buffers are not wiped, as for the server.

use std::path::{Path, PathBuf};

use http_body_util::BodyExt as _;
use hyper::body::Buf;
use zeroize::Zeroizing;

use super::{DEADLINE, PROBE_DEADLINE};

/// The most answer that a request reads, where its route sets no other limit. An answer of the
/// routes of the secrets is a few hundred bytes.
pub(crate) const ANSWER_LIMIT: usize = 64 * 1024;

/// The body of a request, whose bytes are overwritten where it is dropped. Its `Debug` prints no
/// byte.
pub(crate) struct Wiped {
    bytes: Zeroizing<Vec<u8>>,
    at: usize,
}

impl Wiped {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes, at: 0 }
    }

    fn empty() -> Self {
        Self::new(Zeroizing::new(Vec::new()))
    }
}

impl std::fmt::Debug for Wiped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wiped(<redacted>)")
    }
}

impl Buf for Wiped {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn chunk(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    fn advance(&mut self, count: usize) {
        self.at = self.at.saturating_add(count).min(self.bytes.len());
    }
}

/// An answer: its status, and its body in a buffer that is wiped at its drop.
pub(crate) struct Answered {
    pub(crate) status: u16,
    /// The seconds that `Retry-After` asked for, where it gave a whole number.
    pub(crate) retry_after: Option<u64>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

/// Why a request got no whole answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// No byte of the request left this process: the connection was closed first, it had no room
    /// within the time, or `hyper` gave the request back. So the request changed nothing.
    NotSent(String),
    /// The request may have left, and no whole answer came. So whether it changed something is not
    /// known.
    MayHaveLeft(String),
}

/// What ended a request without a whole answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// Its time passed.
    Deadline,
    /// The answer was past its limit.
    TooLarge,
    /// The connection ended, or what came was no HTTP.
    Broken,
}

/// The end of a request without a whole answer: whether it left, and what ended it.
struct Failed {
    unanswered: Unanswered,
    cause: Cause,
}

impl Cause {
    fn not_sent(self, why: String) -> Failed {
        Failed {
            unanswered: Unanswered::NotSent(why),
            cause: self,
        }
    }

    fn may_have_left(self, why: String) -> Failed {
        Failed {
            unanswered: Unanswered::MayHaveLeft(why),
            cause: self,
        }
    }
}

/// The body of a request, and the key of its command where the body is a file.
type Sent<'a> = (Option<Zeroizing<Vec<u8>>>, Option<&'a str>);

/// A connection to the process that answers on the socket.
pub(crate) struct Held {
    path: PathBuf,
    /// The uid of the process on the other end, as the kernel named it at the connect.
    uid: u32,
    /// Its pid, where the kernel names one.
    pid: Option<i32>,
    sender: hyper::client::conn::http1::SendRequest<http_body_util::Full<Wiped>>,
    /// A second descriptor of the same socket, which is only polled, to see a close of the other
    /// end before a request goes.
    probe: std::os::fd::OwnedFd,
    /// The task that drives the connection. It holds a request that it has not written yet, so it
    /// is ended and awaited before an error is answered.
    pump: Option<tokio::task::JoinHandle<()>>,
}

impl Held {
    /// The process on the socket at `path`, or `None` where nobody answers there: the name is not
    /// there, or nothing listens on it. Any other failure is an error, as [`super::Running::on`]
    /// says. A connect that does not end within [`PROBE_DEADLINE`] is one.
    pub(crate) async fn on(path: &Path) -> Result<Option<Self>, String> {
        let connect = tokio::net::UnixStream::connect(path);
        let Ok(connected) = tokio::time::timeout(PROBE_DEADLINE, connect).await else {
            return Err(format!(
                "{}: cannot tell whether a server is answering here: the connect did not end in \
                 {} seconds",
                path.display(),
                PROBE_DEADLINE.as_secs()
            ));
        };
        let stream = match connected {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(error) => {
                return Err(format!(
                    "{}: cannot tell whether a server is answering here: {error}",
                    path.display()
                ));
            }
        };
        let credential = stream.peer_cred().map_err(|error| {
            format!(
                "{}: the kernel did not name the process that answers here: {error}",
                path.display()
            )
        })?;
        let probe = rustix::io::fcntl_dupfd_cloexec(&stream, 0)
            .map_err(|errno| format!("{}: {}", path.display(), std::io::Error::from(errno)))?;
        let (sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|error| format!("{}: {error}", path.display()))?;
        let pump = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Some(Self {
            path: path.to_path_buf(),
            uid: credential.uid(),
            pid: credential.pid(),
            sender,
            probe,
            pump: Some(pump),
        }))
    }

    /// The uid of the process on the other end, as the kernel named it.
    pub(crate) fn uid(&self) -> u32 {
        #[cfg(test)]
        if let Some(uid) = PEER_UID.with(std::cell::Cell::get) {
            return uid;
        }
        self.uid
    }

    /// The pid of the process on the other end, where the kernel named one.
    pub(crate) fn pid(&self) -> Option<i32> {
        #[cfg(test)]
        if let Some(pid) = PEER_PID.with(std::cell::Cell::get) {
            return Some(pid);
        }
        self.pid
    }

    /// Ask `method` on `route` over this connection, with `body` as JSON where it is given, and
    /// no credential. An answer of more than `limit` bytes is an error, and the buffer of the
    /// answer is made at that size first. On an error or at the end of the time, the connection
    /// ends, and every copy of the body that this process holds is dropped before the answer.
    pub(crate) async fn ask(
        &mut self,
        method: hyper::Method,
        route: &str,
        body: Option<Zeroizing<Vec<u8>>>,
        limit: usize,
    ) -> Result<Answered, Unanswered> {
        let asked = self.asked(method, route, (body, None), limit).await;
        asked.map_err(|failed| failed.unanswered)
    }

    /// `POST` the file `body`, as its octets, with `key` as the key of the command. The rest is as
    /// [`Held::ask`] says.
    pub(crate) async fn post_file(
        &mut self,
        route: &str,
        body: Zeroizing<Vec<u8>>,
        key: &str,
        limit: usize,
    ) -> Result<Answered, Unanswered> {
        let sent = (Some(body), Some(key));
        let asked = self.asked(hyper::Method::POST, route, sent, limit).await;
        asked.map_err(|failed| failed.unanswered)
    }

    /// The answer of `GET route`, as [`Held::ask`] gives it, or what ended the request.
    pub(crate) async fn read(&mut self, route: &str, limit: usize) -> Result<Answered, Cause> {
        let get = hyper::Method::GET;
        let asked = self.asked(get, route, (None, None), limit).await;
        asked.map_err(|failed| failed.cause)
    }

    async fn asked(
        &mut self,
        method: hyper::Method,
        route: &str,
        sent: Sent<'_>,
        limit: usize,
    ) -> Result<Answered, Failed> {
        let outcome = match self.pump {
            None => Err(Cause::Broken.not_sent(format!(
                "{}: the connection ended before this",
                self.path.display()
            ))),
            Some(_) => self.exchange(method, route, sent, limit).await,
        };
        if outcome.is_err() {
            self.close().await;
        }
        outcome
    }

    async fn exchange(
        &mut self,
        method: hyper::Method,
        route: &str,
        (body, key): Sent<'_>,
        limit: usize,
    ) -> Result<Answered, Failed> {
        let path = self.path.display().to_string();
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(route)
            .header(hyper::header::HOST, "localhost");
        if body.is_some() {
            let content = match key {
                Some(_) => "application/octet-stream",
                None => "application/json",
            };
            request = request.header(hyper::header::CONTENT_TYPE, content);
        }
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        let request = request
            .body(http_body_util::Full::new(
                body.map_or_else(Wiped::empty, Wiped::new),
            ))
            .map_err(|error| {
                Cause::Broken.not_sent(format!("this request cannot be built: {error}"))
            })?;
        // The other end closed the connection, as a server that stopped while the value was asked:
        // nothing goes. `hyper` may not have read the close yet, and would write into it. A poll
        // that does not wait says `POLLHUP` once the other end is closed whole.
        if closed(&self.probe) {
            return Err(Cause::Broken.not_sent(format!("{path}: the server closed the connection")));
        }
        let end = tokio::time::Instant::now() + DEADLINE;
        match tokio::time::timeout_at(end, self.sender.ready()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(Cause::Broken.not_sent(format!("{path}: {error}"))),
            Err(_) => {
                return Err(Cause::Deadline.not_sent(format!(
                    "{path}: the connection had no room for the request in {} seconds",
                    DEADLINE.as_secs()
                )));
            }
        }
        let sent = tokio::time::timeout_at(end, async {
            // `hyper` gives the request back where it did not begin to write it, such as on a
            // connection that the other end closed while the value was asked.
            let response = match self.sender.try_send_request(request).await {
                Ok(response) => response,
                Err(mut refused) => {
                    let unsent = refused.take_message().is_some();
                    let error = format!("{path}: {}", refused.into_error());
                    return Err(match unsent {
                        true => Cause::Broken.not_sent(error),
                        false => Cause::Broken.may_have_left(error),
                    });
                }
            };
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(hyper::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse().ok());
            let mut incoming = http_body_util::Limited::new(response.into_body(), limit);
            // The answer goes into one buffer of its largest size, so no growth leaves a copy.
            let mut body = Zeroizing::new(Vec::with_capacity(limit));
            while let Some(frame) = incoming.frame().await {
                let frame = frame.map_err(|error| {
                    let cause = match error.is::<http_body_util::LengthLimitError>() {
                        true => Cause::TooLarge,
                        false => Cause::Broken,
                    };
                    cause.may_have_left(format!("{path}: the answer could not be read: {error}"))
                })?;
                if let Ok(data) = frame.into_data() {
                    body.extend_from_slice(&data);
                }
            }
            Ok(Answered {
                status,
                retry_after,
                body,
            })
        })
        .await;
        match sent {
            Ok(answered) => answered,
            Err(_) => Err(Cause::Deadline.may_have_left(format!(
                "{path}: no answer in {} seconds",
                DEADLINE.as_secs()
            ))),
        }
    }

    /// End the connection, and wait until its task, with a request that it holds, is dropped.
    pub(crate) async fn close(&mut self) {
        if let Some(pump) = self.pump.take() {
            pump.abort();
            let _ = pump.await;
        }
    }
}

/// Whether the other end of the socket `probe` closed the connection whole, by a poll that does
/// not wait. A poll that fails says no, and the request goes, as before this look.
fn closed(probe: &std::os::fd::OwnedFd) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec};
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut looked = [PollFd::new(probe, PollFlags::IN)];
    matches!(rustix::event::poll(&mut looked, Some(&now)), Ok(1..))
        && looked[0].revents().contains(PollFlags::HUP)
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(pump) = &self.pump {
            pump.abort();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The uid that a test makes the kernel name for the process on the socket.
    pub(crate) static PEER_UID: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    /// The pid that a test makes the kernel name for the process on the socket.
    pub(crate) static PEER_PID: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The buffer gives its bytes in order, in parts, and its `Debug` holds none of them.
    #[test]
    fn the_buffer_gives_its_bytes_and_prints_none() {
        let mut wiped = Wiped::new(Zeroizing::new(b"MARKER-b0dy".to_vec()));
        assert_eq!(wiped.remaining(), 11);
        assert_eq!(wiped.chunk(), b"MARKER-b0dy");
        wiped.advance(7);
        assert_eq!(wiped.chunk(), b"b0dy");
        wiped.advance(100);
        assert_eq!(wiped.remaining(), 0);
        assert_eq!(format!("{wiped:?}"), "Wiped(<redacted>)");
    }

    /// A process that takes the connection and never answers costs one deadline, and the cause says so.
    /// The clock goes on by itself. Break: a stall that counts as a connection that broke.
    #[tokio::test(start_paused = true)]
    async fn a_stall_ends_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        let mut held = Held::on(&path).await.unwrap().expect("a listener");
        let began = tokio::time::Instant::now();
        let read = held.read("/api/health", ANSWER_LIMIT).await;
        assert_eq!(read.err(), Some(Cause::Deadline));
        assert!(began.elapsed() >= DEADLINE);
    }

    /// A missing name, and a name with no listener, are nobody. The uid and the pid of the process
    /// that listens are the kernel's word.
    #[tokio::test]
    async fn nobody_and_the_process_of_a_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        assert!(Held::on(&path).await.unwrap().is_none());
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(Held::on(&path).await.unwrap().is_none());
        std::fs::remove_file(&path).unwrap();
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        let held = Held::on(&path).await.unwrap().expect("a listener");
        assert_eq!(held.uid(), rustix::process::geteuid().as_raw());
        assert_eq!(
            held.pid(),
            Some(rustix::process::getpid().as_raw_nonzero().get())
        );
    }
}
