//! The guard of each send and write of a forward against the fakes of the parent module: the
//! deadline and the listeners of this server, read before each poll, with its residual window of
//! one send, and the delivery where nothing went.

use super::*;

/// The clock is read again right before the first send and the write: a connect that ends past
/// the deadline sends nothing, over UDP and over TCP. Break: drop that read of the clock.
#[tokio::test]
async fn nothing_goes_after_the_deadline() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script: Script =
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]);
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let client = client(Duration::from_secs(30));
        let local = |_: SocketAddr, _: ForwardWay| false;
        AFTER_CONNECT.with(|wait| wait.set(Some(Duration::from_millis(400))));
        let (done, sent) = forward_with(
            &client,
            &[fake.address],
            held_request(),
            (way, Duration::from_millis(200)),
            &local,
        )
        .await;
        AFTER_CONNECT.with(|wait| wait.set(None));
        assert_eq!(done, Err(ForwardFailed::Unsent("no time left")), "{way:?}");
        assert!(!sent, "{way:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(fake.got().is_empty(), "{way:?}");
    }
}

/// A socket that turns writable at the deadline alone sends nothing: the clock is read before each
/// poll of the send and of the write. Nothing went, over UDP and over TCP, so the delivery goes
/// back. Break: poll the send or the write before the clock, keep the mark of an unwritten frame.
#[tokio::test]
async fn a_socket_writable_at_the_deadline_sends_nothing() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script: Script =
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]);
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let client = client(Duration::from_secs(30));
        let local = |_: SocketAddr, _: ForwardWay| false;
        WRITABLE_AT_DEADLINE.with(|writable| writable.set(true));
        let (done, sent) = forward_with(
            &client,
            &[fake.address],
            held_request(),
            (way, Duration::from_millis(200)),
            &local,
        )
        .await;
        WRITABLE_AT_DEADLINE.with(|writable| writable.set(false));
        assert_eq!(done, Err(ForwardFailed::Unsent("no time left")), "{way:?}");
        assert!(!sent, "{way:?}: nothing went");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fake.got().is_empty(), "{way:?}");
    }
}

/// A first datagram that fails to go turns the delivery back, so a forward that then skips its
/// other primaries says that nothing went. Break: keep the mark after a failed first send.
#[tokio::test]
async fn a_failed_first_send_leaves_nothing_sent() {
    let first = udp_fake(Box::new(|_, _| Vec::new())).await;
    let second = udp_fake(Box::new(|_, _| Vec::new())).await;
    let client = client(Duration::from_secs(30));
    let skipped = second.address;
    let local = move |primary: SocketAddr, _: ForwardWay| primary == skipped;
    SEND_FAILS.with(|fails| fails.set(true));
    let (done, sent) = forward_with(
        &client,
        &[first.address, second.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    SEND_FAILS.with(|fails| fails.set(false));
    assert_eq!(
        done,
        Err(ForwardFailed::Unsent(
            "the primary is a listener of this server"
        ))
    );
    assert!(!sent, "nothing went");
}

/// A primary that turns into a listener of this server while its socket opens gets nothing: the
/// listeners are read again right before the first send and the write. Break: drop that read,
/// over UDP or over TCP.
#[tokio::test]
async fn a_listener_that_appears_during_the_connect_gets_nothing() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script: Script =
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]);
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let client = client(Duration::from_secs(30));
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let local = |_: SocketAddr, _: ForwardWay| calls.fetch_add(1, Ordering::SeqCst) > 0;
        let (done, sent) = forward_with(
            &client,
            &[fake.address],
            held_request(),
            (way, Duration::from_secs(2)),
            &local,
        )
        .await;
        assert_eq!(
            done,
            Err(ForwardFailed::Unsent(
                "the primary is a listener of this server"
            )),
            "{way:?}"
        );
        assert!(!sent, "{way:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(fake.got().is_empty(), "{way:?}");
    }
}

/// A frame that goes in short writes stops at the deadline: a write of the socket that is due after
/// it never starts, so the primary gets the first part alone, and the update may have arrived.
/// Break: write the rest of the frame with no guard.
#[tokio::test]
async fn a_short_write_stops_at_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let reading = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buffer[..read]);
        }
    });
    let client = client(Duration::from_secs(30));
    let local = |_: SocketAddr, _: ForwardWay| false;
    SHORT_WRITES.with(|short| short.set(true));
    let (done, sent) = forward_with(
        &client,
        &[address],
        held_request(),
        (ForwardWay::Tcp, Duration::from_millis(300)),
        &local,
    )
    .await;
    SHORT_WRITES.with(|short| short.set(false));
    let unknown = ForwardFailed::Unknown {
        primary: address,
        reason: "the write did not end",
    };
    assert_eq!(done, Err(unknown));
    assert!(sent, "the first part went");
    let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
    assert_eq!(got.lock().unwrap().len(), SHORT_WRITE);
}

/// A primary that turns into a listener of this server after the first short write of a frame,
/// with time left, gets no more octets: the guard reads the listeners before each write. The update
/// may have arrived, so the forward ends there and the next primary gets nothing. Break: read the
/// listeners before the first write alone.
#[tokio::test]
async fn a_listener_published_after_a_short_write_gets_no_more() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    // The primary turns into a listener once the first write came, and the next write waits for
    // that.
    let published = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(tokio::sync::Notify::new());
    let reading = {
        let (published, gate) = (Arc::clone(&published), Arc::clone(&gate));
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            while let Ok(read) = stream.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buffer[..read]);
                published.store(true, Ordering::SeqCst);
                gate.notify_one();
            }
        })
    };
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let after = next.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _)) = next.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    let client = client(Duration::from_secs(30));
    let seen = Arc::clone(&published);
    let local =
        move |primary: SocketAddr, _: ForwardWay| primary == address && seen.load(Ordering::SeqCst);
    SHORT_WRITES.with(|short| short.set(true));
    SHORT_WRITE_GATE.with(|held| *held.borrow_mut() = Some(Arc::clone(&gate)));
    let (done, sent) = forward_with(
        &client,
        &[address, after],
        held_request(),
        (ForwardWay::Tcp, Duration::from_secs(2)),
        &local,
    )
    .await;
    SHORT_WRITES.with(|short| short.set(false));
    SHORT_WRITE_GATE.with(|held| *held.borrow_mut() = None);
    let unknown = ForwardFailed::Unknown {
        primary: address,
        reason: "the primary turned into a listener of this server",
    };
    assert_eq!(done, Err(unknown));
    assert!(sent, "the first part went");
    let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
    assert_eq!(got.lock().unwrap().len(), SHORT_WRITE);
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "the next primary got a connection"
    );
    accepting.abort();
}

/// The residual window of the guard is one send or write at most. A read of the listeners that
/// crosses the deadline lets the poll after it go, so the primary gets one datagram, or one short
/// write of a frame, and the update may have arrived. The next poll sees the deadline: no resend
/// and no second write. Break: write the rest of the frame with no guard.
#[tokio::test]
async fn a_read_of_the_listeners_that_crosses_the_deadline_lets_one_send_go() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_at = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let reading = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buffer[..read]);
        }
    });
    let datagram = udp_fake(Box::new(|_, _| Vec::new())).await;
    for (way, primary) in [
        (ForwardWay::Udp, datagram.address),
        (ForwardWay::Tcp, stream_at),
    ] {
        let client = client(Duration::from_millis(20));
        let calls = std::sync::atomic::AtomicUsize::new(0);
        // The first read is the check before the primary, and the second is the guard of the
        // first poll, while the socket waits. The third, the guard of the next poll, takes past
        // the deadline, and the socket is ready then.
        let local = |_: SocketAddr, _: ForwardWay| {
            if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                std::thread::sleep(Duration::from_millis(300));
            }
            false
        };
        WAIT_BEFORE_IO.with(|wait| wait.set(Some(Duration::from_millis(50))));
        SHORT_WRITES.with(|short| short.set(true));
        SHORT_WRITE_WAIT.with(|wait| wait.set(Some(Duration::ZERO)));
        let (done, sent) = forward_with(
            &client,
            &[primary],
            held_request(),
            (way, Duration::from_millis(200)),
            &local,
        )
        .await;
        WAIT_BEFORE_IO.with(|wait| wait.set(None));
        SHORT_WRITES.with(|short| short.set(false));
        SHORT_WRITE_WAIT.with(|wait| wait.set(None));
        assert!(
            matches!(done, Err(ForwardFailed::Unknown { .. })),
            "{way:?}: {done:?}"
        );
        assert!(sent, "{way:?}");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(datagram.got().len(), 1, "one datagram");
    let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
    assert_eq!(got.lock().unwrap().len(), SHORT_WRITE, "one write");
}

/// A primary that turns into a listener of this server while its first send or write waits for
/// its socket gets nothing: the guard reads the listeners at each poll. Break: read them once
/// before the send, over UDP or over TCP.
#[tokio::test]
async fn a_listener_published_while_the_send_waits_gets_nothing() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script: Script =
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]);
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let client = client(Duration::from_secs(30));
        let published = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&published);
        let local = move |_: SocketAddr, _: ForwardWay| seen.load(Ordering::SeqCst);
        let publish = {
            let published = Arc::clone(&published);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                published.store(true, Ordering::SeqCst);
            })
        };
        WAIT_BEFORE_IO.with(|wait| wait.set(Some(Duration::from_millis(200))));
        let (done, sent) = forward_with(
            &client,
            &[fake.address],
            held_request(),
            (way, Duration::from_secs(2)),
            &local,
        )
        .await;
        WAIT_BEFORE_IO.with(|wait| wait.set(None));
        publish.await.unwrap();
        assert_eq!(
            done,
            Err(ForwardFailed::Unsent(
                "the primary is a listener of this server"
            )),
            "{way:?}"
        );
        assert!(!sent, "{way:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(fake.got().is_empty(), "{way:?}");
    }
}

/// The residual window of the guard for a listener is one send or write at most. A reload that
/// makes the primary a listener of this server right after a read of the listeners lets the send or
/// write that the read let through go. The next read sees the listener: no resend over UDP, and no
/// second write over TCP. Break: resend with no read of the listeners, or write the rest of the
/// frame with no guard.
#[tokio::test]
async fn a_listener_published_right_after_its_read_lets_one_send_go() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_at = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let reading = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buffer[..read]);
        }
    });
    let datagram = udp_fake(Box::new(|_, _| Vec::new())).await;
    for (way, primary) in [
        (ForwardWay::Udp, datagram.address),
        (ForwardWay::Tcp, stream_at),
    ] {
        let client = client(Duration::from_millis(20));
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let published = AtomicBool::new(false);
        // The first read is the check before the primary, and the second is the guard of the
        // first poll, while the socket waits. The third, the guard of the next poll, says no
        // listener, and the reload publishes the primary right after it.
        let local = |_: SocketAddr, _: ForwardWay| {
            if published.load(Ordering::SeqCst) {
                return true;
            }
            if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                published.store(true, Ordering::SeqCst);
            }
            false
        };
        WAIT_BEFORE_IO.with(|wait| wait.set(Some(Duration::from_millis(50))));
        SHORT_WRITES.with(|short| short.set(true));
        SHORT_WRITE_WAIT.with(|wait| wait.set(Some(Duration::ZERO)));
        let (done, sent) = forward_with(
            &client,
            &[primary],
            held_request(),
            (way, Duration::from_millis(300)),
            &local,
        )
        .await;
        WAIT_BEFORE_IO.with(|wait| wait.set(None));
        SHORT_WRITES.with(|short| short.set(false));
        SHORT_WRITE_WAIT.with(|wait| wait.set(None));
        assert!(
            matches!(done, Err(ForwardFailed::Unknown { .. })),
            "{way:?}: {done:?}"
        );
        assert!(sent, "{way:?}");
        assert!(published.load(Ordering::SeqCst), "{way:?}: the reload came");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(datagram.got().len(), 1, "one datagram");
    let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
    assert_eq!(got.lock().unwrap().len(), SHORT_WRITE, "one write");
}
