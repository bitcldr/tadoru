//! The send and the receive of the socket of a link over QUIC: a plain datagram with no ECN in
//! either way, and one datagram a send. A peer that quinn-udp reads sees each mark that reaches
//! it, so a mark on the wire fails the test. Each wait has a cap.

use std::io::{self, IoSliceMut};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::AsyncUdpSocket;
use quinn::udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState};
use socket2::SockRef;

use super::LinkUdp;
use crate::SocketBudget;

/// The longest real time that a wait of these tests takes.
const CAP: Duration = Duration::from_secs(5);

/// The ECN mark ECT(0) in the low bits of the octet of the type of service.
const ECT0: u32 = 0b10;

/// A socket of a link on loopback, which can send at once.
async fn link(budget: &SocketBudget) -> Arc<LinkUdp> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let link = Arc::new(LinkUdp::new(socket, budget.acquire().unwrap()).unwrap());
    let mut poller = Arc::clone(&link).create_io_poller();
    tokio::time::timeout(
        CAP,
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    link
}

/// A peer on loopback that quinn-udp reads, with the marks it sees.
fn peer() -> (std::net::UdpSocket, UdpSocketState) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let state = UdpSocketState::new((&socket).into()).unwrap();
    (socket, state)
}

/// The next datagram that the peer reads, with what quinn-udp reads of its control data.
fn read_by_peer(socket: &std::net::UdpSocket, state: &UdpSocketState) -> (Vec<u8>, RecvMeta) {
    let start = Instant::now();
    loop {
        let mut buffer = vec![0; 65_536];
        let mut meta = [RecvMeta::default()];
        match state.recv(
            socket.into(),
            &mut [IoSliceMut::new(&mut buffer)],
            &mut meta,
        ) {
            Ok(count) => {
                assert_eq!(count, 1);
                let [meta] = meta;
                buffer.truncate(meta.len);
                return (buffer, meta);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < CAP, "no datagram came within {CAP:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

/// The next datagram that the socket of a link reads.
async fn read_by_link(socket: &LinkUdp) -> (Vec<u8>, RecvMeta) {
    let mut buffer = vec![0; 65_536];
    let mut meta = [RecvMeta::default()];
    let count = tokio::time::timeout(
        CAP,
        std::future::poll_fn(|cx| {
            socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut meta)
        }),
    )
    .await
    .expect("a datagram came")
    .unwrap();
    assert_eq!(count, 1);
    let [meta] = meta;
    buffer.truncate(meta.len);
    (buffer, meta)
}

/// A datagram that quinn marks reaches the peer whole and with no mark, and a marked datagram of
/// the peer reads as unmarked, so quinn answers with no count of marks.
///
/// Break: a send with the ECN mark, or a receive that passes the mark on.
#[tokio::test]
async fn a_datagram_goes_and_comes_with_no_ecn() {
    let budget = SocketBudget::new(1);
    let sender = link(&budget).await;
    let (socket, state) = peer();
    let to = socket.local_addr().unwrap();
    let marked = Transmit {
        destination: to,
        ecn: Some(EcnCodepoint::Ect0),
        contents: b"plain",
        segment_size: None,
        src_ip: None,
    };
    sender.try_send(&marked).unwrap();
    let (contents, meta) = read_by_peer(&socket, &state);
    assert_eq!(contents, b"plain");
    assert_eq!(meta.addr, sender.local_addr().unwrap());
    assert_eq!(meta.ecn, None, "the mark at the peer");

    SockRef::from(&socket).set_tos_v4(ECT0).unwrap();
    socket
        .send_to(b"marked", sender.local_addr().unwrap())
        .unwrap();
    let (contents, meta) = read_by_link(&sender).await;
    assert_eq!(contents, b"marked");
    assert_eq!(meta.ecn, None, "the mark that the link read");
}

/// A send is one datagram: the socket says so to quinn, and refuses a batch of segments.
///
/// Break: the offload of the segments of quinn-udp on the socket of a link.
#[tokio::test]
async fn a_batch_of_segments_is_refused() {
    let budget = SocketBudget::new(1);
    let sender = link(&budget).await;
    assert_eq!(sender.max_transmit_segments(), 1);
    let batch = Transmit {
        destination: sender.local_addr().unwrap(),
        ecn: None,
        contents: b"twotwo",
        segment_size: Some(3),
        src_ip: None,
    };
    let refused = sender.try_send(&batch).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
}
