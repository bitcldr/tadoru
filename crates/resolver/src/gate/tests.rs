use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Waker;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

/// One poll of `future`, with a waker that does nothing.
fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// A write that returned `Pending` asks the gate again at its next poll. The gate fails between the
/// two polls, so the far side holds the 4 octets that went out before, and no more. The control,
/// with the gate held, reads the whole frame. Break: the gate asked once before the write.
#[tokio::test]
async fn a_pending_write_asks_the_gate_at_its_next_poll() {
    for holds in [false, true] {
        let (near, mut far) = tokio::io::duplex(4);
        let open = AtomicBool::new(true);
        let gate = || open.load(Ordering::SeqCst);
        let mut gated = Gated::new(near, &gate);
        let frame = [7u8; 50];
        {
            let mut write = Box::pin(gated.write_all(&frame));
            assert!(
                poll_once(&mut write).is_pending(),
                "the buffer holds 4 octets"
            );
            open.store(holds, Ordering::SeqCst);
            let mut first = [0u8; 4];
            far.read_exact(&mut first).await.unwrap();
            match holds {
                false => match poll_once(&mut write) {
                    Poll::Ready(Err(error)) => assert!(is_withdrawn(&error), "{error}"),
                    other => panic!("the write went on: {other:?}"),
                },
                true => {
                    let reader = tokio::spawn(async move {
                        let mut rest = Vec::new();
                        far.read_to_end(&mut rest).await.unwrap();
                        rest.len()
                    });
                    write.await.unwrap();
                    drop(gated);
                    assert_eq!(reader.await.unwrap(), 46);
                    continue;
                }
            }
        }
        drop(gated);
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert!(
            rest.is_empty(),
            "{} octets went out past the gate",
            rest.len()
        );
    }
}

/// A read and a flush of a stream ask the gate too, and the close asks none.
#[tokio::test]
async fn a_read_and_a_flush_ask_the_gate() {
    let (near, mut far) = tokio::io::duplex(64);
    far.write_all(b"abc").await.unwrap();
    let shut = || false;
    let mut gated = Gated::new(near, &shut);
    let mut buffer = [0u8; 3];
    let read = gated.read_exact(&mut buffer).await.unwrap_err();
    assert!(is_withdrawn(&read), "{read}");
    let flush = gated.flush().await.unwrap_err();
    assert!(is_withdrawn(&flush), "{flush}");
    gated.shutdown().await.unwrap();
}

/// The poll of a datagram asks the gate at each poll: a poll that gives `Pending` once makes two
/// calls of the gate. Break: the gate asked once before the poll.
#[tokio::test]
async fn a_datagram_asks_the_gate_at_each_poll() {
    let calls = AtomicUsize::new(0);
    let gate = || {
        calls.fetch_add(1, Ordering::SeqCst);
        true
    };
    let mut polls = 0;
    let sent = poll_fn(|cx| {
        gated(&gate, || {
            polls += 1;
            match polls {
                1 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                _ => Poll::Ready(Ok(5)),
            }
        })
    })
    .await
    .unwrap();
    assert_eq!(sent, 5);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let shut = || false;
    let refused: io::Result<usize> = poll_fn(|_| gated(&shut, || Poll::Ready(Ok(1)))).await;
    assert!(is_withdrawn(&refused.unwrap_err()));
}

/// A send over a socket that the gate stops sends nothing: the peer reads no datagram before a
/// control that passes.
#[tokio::test]
async fn a_stopped_send_sends_no_datagram() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(peer.local_addr().unwrap()).await.unwrap();
    let shut = || false;
    let refused = send(&socket, b"stopped", &shut).await.unwrap_err();
    assert!(is_withdrawn(&refused));
    send(&socket, b"control", OPEN).await.unwrap();
    let mut buffer = [0u8; 16];
    let len = peer.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"control");
}

/// The words of a stopped exchange, and an error of another cause is no stop.
#[test]
fn the_words_of_a_stop() {
    assert_eq!(
        Withdrawn.to_string(),
        "the revision in force no longer asks this primary over plain DNS, so nothing more went out"
    );
    assert!(!is_withdrawn(&io::Error::other("another")));
    assert!(!is_withdrawn(&io::ErrorKind::BrokenPipe.into()));
}
