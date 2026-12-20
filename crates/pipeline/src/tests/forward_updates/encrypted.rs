//! A secondary whose primaries are encrypted, over TLS or QUIC alone, forwards no update over plain
//! DNS: a fresh update takes the path of a zone with no forward, and a forward that a revision
//! crosses sends nothing once the pipeline takes that revision.

use super::*;

/// A primary over TCP that counts each octet that comes, also of a frame that never ends, and
/// answers each whole frame with [`answered`]. Its address, and the count.
async fn counting_tcp() -> (SocketAddr, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let address = listener.local_addr().expect("an address");
    let octets = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&octets);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut held = Vec::new();
            let mut buffer = [0u8; 4096];
            while let Ok(read) = stream.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                count.fetch_add(read, Ordering::SeqCst);
                held.extend_from_slice(&buffer[..read]);
                while let Some(&[high, low]) = held.get(..2) {
                    let len = usize::from(u16::from_be_bytes([high, low]));
                    let Some(request) = held.get(2..2 + len).map(<[u8]>::to_vec) else {
                        break;
                    };
                    held.drain(..2 + len);
                    let reply = answered(&request, 0);
                    let mut framed = u16::try_from(reply.len())
                        .expect("a frame")
                        .to_be_bytes()
                        .to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed).await;
                }
            }
        }
    });
    (address, octets)
}

/// A held and a foreign update of a secondary whose primaries are encrypted get the answer of a
/// zone with no forward, over UDP and over TCP, and no primary hears them. The control: the same
/// secondary with plain primaries forwards both. Break: drop the guard.
#[tokio::test]
async fn an_update_of_an_encrypted_secondary_is_not_forwarded() {
    for transport in [Transport::Udp, Transport::Tcp] {
        let primary = match transport {
            Transport::Udp => answering(0).await,
            _ => {
                tcp_fake(Box::new(|_, request| {
                    vec![(Duration::ZERO, answered(request, 0))]
                }))
                .await
            }
        };
        let mut encrypted = Secondary::of(vec![primary.address]);
        encrypted.encrypted = true;
        let guarded = service(&encrypted);
        let mut none = Secondary::of(vec![primary.address]);
        none.rules = None;
        let today = service(&none);
        for key in [HELD, FOREIGN] {
            let (wire, _) = signed(update(), key);
            let (_, out) = ask(&guarded, &wire, ctx(transport)).await;
            let (_, before) = ask(&today, &signed(update(), key).0, ctx(transport)).await;
            assert_eq!(rcode(&out), rcode(&before), "{transport:?} {key}");
            assert_eq!(tsig_error(&out), tsig_error(&before), "{transport:?} {key}");
        }
        assert!(
            primary.got().is_empty(),
            "{transport:?}: a primary heard an update"
        );
        let plain = service(&Secondary::of(vec![primary.address]));
        let (_, out) = ask(&plain, &signed(update(), FOREIGN).0, ctx(transport)).await;
        assert_eq!(
            tsig_error(&out),
            Some(wire_tsig::TsigError::NOERROR),
            "{transport:?}: the control"
        );
        assert_eq!(primary.got().len(), 1, "{transport:?}: the control");
    }
}

/// An update that passed every gate while its secondary was plain, and waits right before its
/// forward while a revision makes the zone encrypted at the same primaries, sends no octet once the
/// pipeline takes that revision: the gate of each send reads the settings that the pipeline serves.
/// Over TCP the primary counts each octet that comes, so a part of a frame counts too.
/// The answer is a SERVFAIL that says nothing went. The control: a reload that keeps the zone plain
/// lets the forward go. Breaks: drop the guard; drop the gate of each send and keep the choice to
/// forward.
#[tokio::test]
async fn a_forward_held_across_a_switch_sends_nothing_after_it() {
    for transport in [Transport::Udp, Transport::Tcp] {
        for switch in [false, true] {
            let (address, heard): (SocketAddr, Box<dyn Fn() -> usize>) = match transport {
                Transport::Udp => {
                    let primary = answering(0).await;
                    (primary.address, Box::new(move || primary.got().len()))
                }
                _ => {
                    let (address, octets) = counting_tcp().await;
                    (address, Box::new(move || octets.load(Ordering::SeqCst)))
                }
            };
            let plain = Secondary::of(vec![address]);
            let service = service(&plain);
            let mut encrypted = Secondary::of(vec![address]);
            encrypted.encrypted = switch;
            let barrier = Arc::new(Barrier::new(2));
            hooks::BEFORE_FORWARD.with(|held| *held.borrow_mut() = Some(Arc::clone(&barrier)));
            let (wire, _) = signed(update(), FOREIGN);
            let revision = async {
                barrier.wait().await;
                service.reload_zones(encrypted.zones(), None);
                barrier.wait().await;
            };
            let ((_, out), ()) = tokio::join!(ask(&service, &wire, ctx(transport)), revision);
            hooks::BEFORE_FORWARD.with(|held| *held.borrow_mut() = None);
            tokio::time::sleep(Duration::from_millis(100)).await;
            match switch {
                true => {
                    assert_eq!(heard(), 0, "{transport:?}: an octet went after the switch");
                    assert_eq!(rcode(&out), Rcode::SERVFAIL, "{transport:?}");
                }
                false => {
                    assert!(heard() > 0, "{transport:?}: the control");
                    assert_eq!(
                        tsig_error(&out),
                        Some(wire_tsig::TsigError::NOERROR),
                        "{transport:?}: the control"
                    );
                }
            }
        }
    }
}
