//! The hook of `connect_gated`: each step that sends something polls inside it, and no write
//! reaches the socket once it closes (review RC-A-001 of `09-update-check.md`).
//!
//! A test makes the hook refuse at a point that it controls: from the start, in its `open` after the
//! socket opens, or in the fake proxy after a message came and before its reply. No test waits on
//! time for the order of the two sides.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Waker};

use super::*;

/// A hook that a test makes refuse, with the count of the polls that it was asked for.
#[derive(Default)]
struct Switch {
    closed: AtomicBool,
    polls: AtomicUsize,
    inside: AtomicBool,
}

impl Switch {
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::SeqCst)
    }

    /// The hook: each call is one poll of a step, run until the test makes it refuse. A step that
    /// called the hook from inside fails the test at once, as a mutex that is not re-entrant would
    /// lock.
    fn hook(&self) -> impl Fn(&mut dyn FnMut()) + Sync + '_ {
        |step: &mut dyn FnMut()| {
            assert!(
                !self.inside.swap(true, Ordering::SeqCst),
                "a step called the hook from inside the hook"
            );
            self.polls.fetch_add(1, Ordering::SeqCst);
            if !self.closed.load(Ordering::SeqCst) {
                step();
            }
            self.inside.store(false, Ordering::SeqCst);
        }
    }
}

/// Where a test makes the hook refuse.
#[derive(Debug, Clone, Copy)]
enum Close {
    /// Before the connection starts.
    AtStart,
    /// In `open`, once the socket opened.
    AfterOpen,
    /// In the fake proxy, once it read this count of bytes in all, before its reply.
    AfterBytes(usize),
}

/// A fake proxy that answers each message once its bytes are in, closes `switch` where `close`
/// says, and gives each byte that it read until the end of the stream.
async fn scripted(
    mut socket: TcpStream,
    messages: Vec<(usize, Vec<u8>)>,
    close: Close,
    switch: Arc<Switch>,
) -> Vec<u8> {
    let mut read = Vec::new();
    let mut messages = messages.into_iter().peekable();
    let mut buffer = [0u8; 512];
    loop {
        while let Some((end, _)) = messages.peek()
            && read.len() >= *end
        {
            if let Close::AfterBytes(at) = close
                && at == *end
            {
                switch.close();
            }
            let (_, reply) = messages.next().unwrap();
            socket.write_all(&reply).await.unwrap();
        }
        let count = tokio::time::timeout(BOUND, socket.read(&mut buffer))
            .await
            .expect("the client neither sent nor closed")
            .unwrap();
        if count == 0 {
            return read;
        }
        read.extend_from_slice(&buffer[..count]);
    }
}

/// One connection through a fake proxy that plays `messages`, with the hook refusing from `close`.
/// Gives the outcome, the bytes that the proxy read, the sockets asked for, and the switch.
async fn through(
    route: impl FnOnce(SocketAddr) -> Route,
    messages: &[&[u8]],
    replies: &[&[u8]],
    close: Close,
) -> (Result<(), Problem>, Vec<u8>, usize, Arc<Switch>) {
    let switch = Arc::new(Switch::default());
    let mut end = 0;
    let script = messages
        .iter()
        .zip(replies)
        .map(|(message, reply)| {
            end += message.len();
            (end, reply.to_vec())
        })
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let route = route(address);
    let opened = AtomicUsize::new(0);
    let open = |at| {
        opened.fetch_add(1, Ordering::SeqCst);
        let switch = Arc::clone(&switch);
        async move {
            let socket = TcpStream::connect(at).await;
            if let Close::AfterOpen = close {
                switch.close();
            }
            socket
        }
    };
    if let Close::AtStart = close {
        switch.close();
    }
    let (destination, credential, hook) = (name(), password(), switch.hook());
    let connecting = connect_gated(&destination, &route, Some(&credential), open, soon(), &hook);
    let (result, read) = match close {
        Close::AtStart => (connecting.await.map(drop), Vec::new()),
        _ => {
            let fake = {
                let switch = Arc::clone(&switch);
                async move {
                    let (socket, _) = tokio::time::timeout(BOUND, listener.accept())
                        .await
                        .expect("no connection came")
                        .unwrap();
                    scripted(socket, script, close, switch).await
                }
            };
            // The stream drops at once, so the fake reads the end of it.
            let client = async { connecting.await.map(drop) };
            tokio::join!(client, fake)
        }
    };
    let result = result.map_err(|refusal| refusal.problem().clone());
    drop(hook);
    (result, read, opened.load(Ordering::SeqCst), switch)
}

/// Each write to a proxy polls inside the hook: the open, and the greeting, the login and the
/// `CONNECT` of SOCKS5. Where the hook refuses from before a step, the refusal names that step,
/// and the proxy read the messages before it alone. No read of a reply is gated: a hook that
/// refuses after the last write still gives the stream. Break: take the hook off the write of the
/// login or of `CONNECT`, and the proxy reads one message more.
#[tokio::test]
async fn each_write_of_socks5_starts_inside_the_hook() {
    let messages: [&[u8]; 3] = [&OFFER_LOGIN, &LOGIN, &CONNECT_NAME];
    let replies: [&[u8]; 3] = [&[0x05, 0x02], &[0x01, 0x00], &BOUND_V4];
    let route = |at| socks5(at, Some(USER));
    let cases = [
        (Close::AtStart, Some(Stage::Open), 0, 0),
        (Close::AfterOpen, Some(Stage::Method), 1, 0),
        (Close::AfterBytes(3), Some(Stage::Login), 1, 3),
        (Close::AfterBytes(26), Some(Stage::Connect), 1, 26),
        (Close::AfterBytes(44), None, 1, 44),
    ];
    let all = [OFFER_LOGIN.as_slice(), &LOGIN, &CONNECT_NAME].concat();
    for (close, refused, opened, sent) in cases {
        let (result, read, asked, switch) = through(route, &messages, &replies, close).await;
        match refused {
            Some(stage) => assert_eq!(result.unwrap_err(), Problem::Stopped { stage }, "{close:?}"),
            None => {
                assert!(result.is_ok(), "{close:?}: {:?}", result.err());
                // A poll at least for each of the open and the three writes.
                assert!(switch.polls() >= 4, "{}", switch.polls());
            }
        }
        assert_eq!(asked, opened, "{close:?}");
        assert_eq!(read, all[..sent], "{close:?}");
    }
}

/// The `CONNECT` of HTTP polls inside the hook. Break: take the hook off its write, and the proxy
/// reads the head after the hook refused.
#[tokio::test]
async fn the_connect_of_http_starts_inside_the_hook() {
    let head = connect_head(Some(ENCODED[0]));
    let messages: [&[u8]; 1] = [&head];
    let replies: [&[u8]; 1] = [b"HTTP/1.1 200 Connection established\r\n\r\n"];
    let route = |at| http_proxy(at, Some(USER));
    let cases = [
        (Close::AtStart, Some(Stage::Open), 0, 0),
        (Close::AfterOpen, Some(Stage::Connect), 1, 0),
        (Close::AfterBytes(head.len()), None, 1, head.len()),
    ];
    for (close, refused, opened, sent) in cases {
        let (result, read, asked, switch) = through(route, &messages, &replies, close).await;
        match refused {
            Some(stage) => assert_eq!(result.unwrap_err(), Problem::Stopped { stage }, "{close:?}"),
            None => {
                assert!(result.is_ok(), "{close:?}: {:?}", result.err());
                assert!(switch.polls() >= 2, "{}", switch.polls());
            }
        }
        assert_eq!(asked, opened, "{close:?}");
        assert_eq!(read, head[..sent], "{close:?}");
    }
}

/// What a [`Writer`] does at a call of `poll_write`.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Not ready, with no byte taken.
    Pending,
    /// Ready, and takes this count of bytes at most.
    Take(usize),
}

/// A writer that answers each call of `poll_write` as its script says, and `Pending` once the
/// script ends.
struct Writer {
    script: VecDeque<Answer>,
    taken: Vec<u8>,
    calls: usize,
}

impl Writer {
    fn new(script: &[Answer]) -> Self {
        Self {
            script: script.iter().copied().collect(),
            taken: Vec::new(),
            calls: 0,
        }
    }
}

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.calls += 1;
        match this.script.pop_front().unwrap_or(Answer::Pending) {
            Answer::Pending => Poll::Pending,
            Answer::Take(most) => {
                let count = most.min(bytes.len());
                this.taken.extend_from_slice(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Each poll of a write runs inside the hook (review TG-P-001). A first poll can write nothing
/// and wait, or write a part and wait. Where the hook refuses from the next poll on, that poll is
/// refused, and the writer gets no further call and no further byte. The control, with a hook
/// that runs each poll, writes every byte. Break: poll the write inside the hook on its first poll
/// alone, and the second poll writes the rest after the hook refused.
#[tokio::test]
async fn no_poll_of_a_write_runs_once_the_hook_refuses() {
    const BYTES: &[u8] = b"CONNECT dns.invalid:853";
    let cases = [
        (vec![Answer::Pending], 0, 1),
        (vec![Answer::Take(3), Answer::Pending], 3, 2),
    ];
    let mut context = Context::from_waker(Waker::noop());
    for (first, before, calls) in cases {
        for closes in [true, false] {
            let switch = Switch::default();
            let hook = switch.hook();
            let mut script = first.clone();
            script.push(Answer::Take(BYTES.len()));
            let mut writer = Writer::new(&script);
            {
                let mut write = pin!(send(&mut writer, BYTES, Stage::Connect, soon(), &hook));
                assert!(write.as_mut().poll(&mut context).is_pending(), "{first:?}");
                if closes {
                    switch.close();
                }
                let polled = write.as_mut().poll(&mut context);
                let expected = match closes {
                    true => Err(Problem::Stopped {
                        stage: Stage::Connect,
                    }),
                    false => Ok(()),
                };
                assert_eq!(polled, Poll::Ready(expected), "{first:?} {closes}");
            }
            match closes {
                true => {
                    assert_eq!(writer.taken, BYTES[..before], "{first:?}");
                    assert_eq!(writer.calls, calls, "{first:?}");
                }
                false => assert_eq!(writer.taken, BYTES, "{first:?}"),
            }
            assert_eq!(switch.polls(), 2, "{first:?} {closes}");
        }
    }
}
