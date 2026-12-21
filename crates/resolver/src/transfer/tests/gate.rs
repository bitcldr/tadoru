//! The gate of a transfer: a revision that switches the zone to TLS or QUIC stops the request
//! before its first octet, and stops a running transfer at its next message.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::gate::accepts::Accepts;

/// A listener on loopback that logs each connection that it accepts, and counts the octets of
/// each, to the end of the stream, before it takes the next.
async fn counting() -> (SocketAddr, Accepts, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let octets = Arc::new(AtomicUsize::new(0));
    let read = Arc::clone(&octets);
    let (noted, accepts) = crate::gate::accepts::log();
    tokio::spawn(async move {
        while let Ok((mut stream, peer)) = listener.accept().await {
            noted.note(peer);
            let mut all = Vec::new();
            let _ = stream.read_to_end(&mut all).await;
            read.fetch_add(all.len(), Ordering::SeqCst);
        }
    });
    (address, accepts, octets)
}

/// A gate that has failed before the transfer starts makes no TCP connect and sends no octet of
/// the request, and the transfer ends with `Withdrawn`. Break: no gate check before the connect,
/// where the listener takes one connection with no octet on it.
#[tokio::test]
async fn a_failed_gate_makes_no_connect() {
    let (address, mut accepts, octets) = counting().await;
    let shut = || false;
    let until = Instant::now() + Duration::from_secs(5);
    let client = UpstreamClient::new();
    let ended = client
        .transfer_while(
            address,
            &apex(),
            TransferAsk::axfr(),
            None,
            LIMITS,
            until,
            &shut,
        )
        .await;
    match ended {
        Err(TransferFailed::Withdrawn { primary }) => assert_eq!(primary, address),
        other => panic!("{other:?}"),
    }
    // The listener reads each connection to its end before it takes the next, so the octets of
    // each connection before the control are counted.
    let connects = accepts.before_a_control(address).await;
    assert_eq!(connects, 0, "a TCP connect went out");
    assert_eq!(octets.load(Ordering::SeqCst), 0, "an octet went out");
}

/// A gate that fails once the primary sent its first message ends the transfer at its next
/// message: the client reads no further message, and the primary heard one request. Break: a
/// read of a message skips the gate.
#[tokio::test]
async fn a_gate_that_fails_mid_transfer_reads_no_further_message() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let switched = Arc::new(AtomicBool::new(false));
    let flip = Arc::clone(&switched);
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut prefix = [0u8; 2];
            if stream.read_exact(&mut prefix).await.is_err() {
                continue;
            }
            let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut wire).await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let query = Message::parse(&wire).unwrap().into_owned();
            let records = zone();
            let first = message(&query, vec![soa(7), records[0].clone()]);
            let rest = [
                message(&query, records[1..].to_vec()),
                message(&query, vec![soa(7)]),
            ];
            let framed = |bytes: &[u8]| {
                let mut out = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                out.extend(bytes);
                out
            };
            stream.write_all(&framed(&first)).await.unwrap();
            flip.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(200)).await;
            for bytes in &rest {
                let _ = stream.write_all(&framed(bytes)).await;
            }
        }
    });
    let gate = move || !switched.load(Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(5);
    let ended = UpstreamClient::new()
        .transfer_while(
            address,
            &apex(),
            TransferAsk::axfr(),
            None,
            LIMITS,
            until,
            &gate,
        )
        .await;
    match ended {
        Err(TransferFailed::Withdrawn { primary }) => assert_eq!(primary, address),
        other => panic!("{other:?}"),
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

/// A gate that fails after a FORMERR or a NOTIMP to the OPT record makes no second connection for
/// the retry with no OPT record, so no octet of it goes out, and the transfer ends with
/// `Withdrawn`. The control with the open gate asks the retry on a second connection, after each
/// code. Breaks: the retry with the open gate; the retry after NOTIMP alone with the open gate; no
/// gate check before the connect, where the retry makes a second connection with no octet on it.
#[tokio::test]
async fn a_gate_that_fails_after_a_formerr_makes_no_connect_for_the_retry() {
    for (rcode, close) in [Rcode::FORMERR, Rcode::NOTIMP]
        .into_iter()
        .flat_map(|rcode| [(rcode, false), (rcode, true)])
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let retried = Arc::new(AtomicUsize::new(0));
        let read = Arc::clone(&retried);
        let (noted, mut accepts) = crate::gate::accepts::log();
        tokio::spawn(async move {
            let (mut first, peer) = listener.accept().await.unwrap();
            noted.note(peer);
            let mut prefix = [0u8; 2];
            first.read_exact(&mut prefix).await.unwrap();
            let mut wire = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            first.read_exact(&mut wire).await.unwrap();
            let query = Message::parse(&wire).unwrap().into_owned();
            let refusal = code(&query, rcode);
            let mut framed = u16::try_from(refusal.len()).unwrap().to_be_bytes().to_vec();
            framed.extend(&refusal);
            first.write_all(&framed).await.unwrap();
            // Each later connection, the retry or the control, is read to its end or for a
            // second before the next.
            while let Ok((mut next, peer)) = listener.accept().await {
                noted.note(peer);
                let mut all = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(1), next.read_to_end(&mut all)).await;
                read.fetch_add(all.len(), Ordering::SeqCst);
            }
        });
        let shut = Arc::new(AtomicBool::new(false));
        let flip = Arc::clone(&shut);
        let gate = move || !shut.load(Ordering::SeqCst);
        let hook: Arc<dyn Fn() + Send + Sync> =
            Arc::new(move || flip.store(close, Ordering::SeqCst));
        let until = Instant::now() + Duration::from_secs(5);
        let client = UpstreamClient::new();
        let ended = crate::transfer::BEFORE_RETRY
            .scope(
                hook,
                client.transfer_while(
                    address,
                    &apex(),
                    TransferAsk::axfr(),
                    None,
                    LIMITS,
                    until,
                    &gate,
                ),
            )
            .await;
        let connects = accepts.before_a_control(address).await;
        let octets = retried.load(Ordering::SeqCst);
        match close {
            true => {
                assert!(
                    matches!(ended, Err(TransferFailed::Withdrawn { .. })),
                    "{ended:?}"
                );
                assert_eq!(connects, 1, "the retry after {rcode:?} made a TCP connect");
                assert_eq!(octets, 0, "an octet of the retry after {rcode:?} went out");
            }
            false => {
                assert_eq!(connects, 2, "after {rcode:?}: {ended:?}");
                assert!(
                    octets > 0,
                    "the control asked no retry after {rcode:?}: {ended:?}"
                );
            }
        }
    }
}

/// The open gate gives the whole zone, as `transfer` does.
#[tokio::test]
async fn the_open_gate_changes_nothing() {
    let mut primary = Primary::new(|_, query| whole(query)).await;
    let until = Instant::now() + Duration::from_secs(5);
    let received = UpstreamClient::new()
        .transfer_while(
            primary.address,
            &apex(),
            TransferAsk::axfr(),
            None,
            LIMITS,
            until,
            crate::gate::OPEN,
        )
        .await
        .unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    assert_eq!(primary.heard().len(), 1);
}
