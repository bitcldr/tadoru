//! The gate of the channel of the zone of a forward ([`Plain`]): once the revision in force makes
//! the zone take its copy over TLS or QUIC alone, no primary gets anything more of the update over
//! plain DNS, before its first send, between its resends, and between the short writes of a frame.

use std::sync::atomic::AtomicUsize;

use super::*;

/// A channel that is encrypted before the forward starts sends nothing, over UDP and over TCP: no
/// socket of a primary hears a datagram or a connection gets an octet, and the delivery says that
/// nothing went. Breaks: drop the read of the gate before each primary and in the guard.
#[tokio::test]
async fn an_encrypted_channel_sends_nothing() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script: Script =
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]);
        let fake = match way {
            ForwardWay::Udp => udp_fake(script).await,
            ForwardWay::Tcp => tcp_fake(script).await,
        };
        let client = client(Duration::from_secs(30));
        let local = |_: SocketAddr, _: ForwardWay| false;
        let (done, sent) = forward_plain(
            &client,
            &[fake.address],
            held_request(),
            (way, Duration::from_secs(2)),
            (&local, &|| false),
        )
        .await;
        assert_eq!(done, Err(ForwardFailed::Unsent(WITHDRAWN)), "{way:?}");
        assert!(!sent, "{way:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fake.got().is_empty(), "{way:?}");
    }
}

/// A channel that turns encrypted after the connect and before the first send, the window of a
/// switch while the forward waits for its socket, sends nothing: the gate is read before each poll
/// of the send and of the write. The control with the gate open gets its answer. Break: the gate
/// before each primary alone.
#[tokio::test]
async fn a_switch_after_the_connect_sends_nothing() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        for open in [true, false] {
            let script: Script = Box::new(|_, request| {
                vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
            });
            let fake = match way {
                ForwardWay::Udp => udp_fake(script).await,
                ForwardWay::Tcp => tcp_fake(script).await,
            };
            let client = client(Duration::from_secs(30));
            let local = |_: SocketAddr, _: ForwardWay| false;
            // The first read, before the primary, holds; each later read fails, unless open.
            let reads = AtomicUsize::new(0);
            let plain = || open || reads.fetch_add(1, Ordering::SeqCst) == 0;
            let (done, sent) = forward_plain(
                &client,
                &[fake.address],
                held_request(),
                (way, Duration::from_secs(2)),
                (&local, &plain),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            match open {
                true => {
                    assert!(
                        matches!(done, Ok(Forwarded::Held { .. })),
                        "{way:?}: {done:?}"
                    );
                    assert_eq!(fake.got().len(), 1, "{way:?}");
                }
                false => {
                    assert_eq!(done, Err(ForwardFailed::Unsent(WITHDRAWN)), "{way:?}");
                    assert!(!sent, "{way:?}");
                    assert!(fake.got().is_empty(), "{way:?}");
                }
            }
        }
    }
}

/// A channel that turns encrypted once the first datagram came gets no resend over UDP, and the
/// forward ends with no answer. Break: the resend skips the gate.
#[tokio::test]
async fn a_switch_after_the_first_datagram_stops_the_resends() {
    let turned = udp_fake(Box::new(|_, _| Vec::new())).await;
    let client = client(Duration::from_millis(100));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let plain = || turned.got().is_empty();
    let (done, _) = forward_plain(
        &client,
        &[turned.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_millis(500)),
        (&local, &plain),
    )
    .await;
    assert!(
        matches!(done, Err(ForwardFailed::Unknown { .. })),
        "{done:?}"
    );
    assert_eq!(turned.got().len(), 1, "a resend went after the switch");
}

/// A channel that turns encrypted after the first short write of a frame gets no more octets, and
/// the forward ends there, as the update may have arrived. Break: the write skips the gate.
#[tokio::test]
async fn a_switch_after_a_short_write_sends_no_more_octets() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let switched = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(tokio::sync::Notify::new());
    let reading = {
        let (switched, gate) = (Arc::clone(&switched), Arc::clone(&gate));
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            while let Ok(read) = stream.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buffer[..read]);
                switched.store(true, Ordering::SeqCst);
                gate.notify_one();
            }
        })
    };
    let client = client(Duration::from_secs(30));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let seen = Arc::clone(&switched);
    let plain = move || !seen.load(Ordering::SeqCst);
    SHORT_WRITES.with(|short| short.set(true));
    SHORT_WRITE_GATE.with(|held| *held.borrow_mut() = Some(Arc::clone(&gate)));
    let (done, sent) = forward_plain(
        &client,
        &[address],
        held_request(),
        (ForwardWay::Tcp, Duration::from_secs(2)),
        (&local, &plain),
    )
    .await;
    SHORT_WRITES.with(|short| short.set(false));
    SHORT_WRITE_GATE.with(|held| *held.borrow_mut() = None);
    let unknown = ForwardFailed::Unknown {
        primary: address,
        reason: WITHDRAWN,
    };
    assert_eq!(done, Err(unknown));
    assert!(sent, "the first part went");
    let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
    assert_eq!(got.lock().unwrap().len(), SHORT_WRITE);
}

/// A forward that its gate stops before the first octet ends there. A later read of the gate that
/// holds again, as after a second reload that makes the zone plain, sends it to no next primary,
/// over UDP and over TCP. Break: the withdrawal goes on to the next primary.
#[tokio::test]
async fn a_withdrawn_forward_goes_to_no_next_primary() {
    for way in [ForwardWay::Udp, ForwardWay::Tcp] {
        let script = || -> Script {
            Box::new(|_, request| vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))])
        };
        let (first, next) = match way {
            ForwardWay::Udp => (udp_fake(script()).await, udp_fake(script()).await),
            ForwardWay::Tcp => (tcp_fake(script()).await, tcp_fake(script()).await),
        };
        let client = client(Duration::from_secs(30));
        let local = |_: SocketAddr, _: ForwardWay| false;
        // The read before the first primary holds, the next read, in the guard of its send, fails,
        // and every later read holds again.
        let reads = AtomicUsize::new(0);
        let plain = || reads.fetch_add(1, Ordering::SeqCst) != 1;
        let (done, sent) = forward_plain(
            &client,
            &[first.address, next.address],
            held_request(),
            (way, Duration::from_secs(2)),
            (&local, &plain),
        )
        .await;
        assert_eq!(done, Err(ForwardFailed::Unsent(WITHDRAWN)), "{way:?}");
        assert!(!sent, "{way:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(first.got().is_empty(), "{way:?}");
        assert!(
            next.got().is_empty(),
            "{way:?}: the next primary got the update"
        );
    }
}
