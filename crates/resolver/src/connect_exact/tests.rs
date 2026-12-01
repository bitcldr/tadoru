//! The source rule of a TCP connection to a primary, against a listener on loopback, and beside
//! the datagram socket of `bind_exact`, which keeps the same rule.

use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::*;
use crate::client::{bind_exact, connect};
use crate::ports::PortSet;

const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const THIRD: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
const LOOPBACK_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
/// An address of the documentation range, which this machine does not hold.
const ABSENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

fn local(sources: &[IpAddr]) -> Local<'_> {
    Local {
        ports: None,
        sources,
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// The source of each list, for a target of each family: the unspecified address where the list
/// is empty, the first of the family where it holds one, and `NoSource` where it holds none.
#[test]
fn the_source_is_the_first_of_the_family_or_none() {
    let v4: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
    let cases: [(SocketAddr, &[IpAddr], Option<&str>); 7] = [
        (v4, &[], Some("0.0.0.0")),
        (v6, &[], Some("::")),
        (v4, &[LOOPBACK_V6, THIRD, SECOND], Some("127.0.0.3")),
        (v4, &[SECOND, THIRD], Some("127.0.0.2")),
        (v6, &[THIRD, LOOPBACK_V6], Some("::1")),
        (v4, &[LOOPBACK_V6], None),
        (v6, &[SECOND, THIRD], None),
    ];
    for (target, sources, source) in cases {
        match (exact_source(target, sources), source) {
            (Ok(picked), Some(source)) => assert_eq!(picked.to_string(), source, "{sources:?}"),
            (Err(UpstreamError::NoSource { address }), None) => {
                assert_eq!(address, Destination::Address(target));
            }
            (other, _) => panic!("{target} from {sources:?}: {other:?}"),
        }
    }
}

/// A connection goes out from the source of the rule, at each connect and never one at random.
/// The control: with no source, the system picks the loopback address.
#[tokio::test]
async fn a_connection_goes_out_from_the_source_of_the_rule() {
    let (listener, address) = listener().await;
    let cases: [(&[IpAddr], IpAddr); 3] = [
        (&[], IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (&[SECOND], SECOND),
        (&[LOOPBACK_V6, THIRD, SECOND], THIRD),
    ];
    for (sources, from) in cases {
        for _ in 0..4 {
            let stream = connect_exact(address, local(sources), soon())
                .await
                .unwrap();
            let (_accepted, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), from, "{sources:?}");
            assert_eq!(stream.local_addr().unwrap(), peer);
        }
    }
}

/// The datagram socket of `bind_exact` and the stream of `connect_exact` take the same source for
/// the same list, so the check over UDP and the transfer over TCP leave from one address.
#[tokio::test]
async fn the_stream_and_the_datagram_take_the_same_source() {
    let (listener, address) = listener().await;
    let lists: [&[IpAddr]; 4] = [
        &[],
        &[SECOND],
        &[THIRD, SECOND],
        &[LOOPBACK_V6, SECOND, THIRD],
    ];
    for sources in lists {
        let stream = connect_exact(address, local(sources), soon())
            .await
            .unwrap();
        listener.accept().await.unwrap();
        let datagram = bind_exact(address, local(sources)).await.unwrap();
        datagram.connect(address).await.unwrap();
        assert_eq!(
            datagram.local_addr().unwrap().ip(),
            stream.local_addr().unwrap().ip(),
            "{sources:?}"
        );
    }
    for sources in [&[LOOPBACK_V6][..], &[ABSENT][..]] {
        let stream = connect_exact(address, local(sources), soon()).await;
        let datagram = bind_exact(address, local(sources)).await;
        match (stream, datagram) {
            (Err(UpstreamError::NoSource { .. }), Err(UpstreamError::NoSource { .. })) => {
                assert_eq!(sources, &[LOOPBACK_V6])
            }
            (
                Err(UpstreamError::Socket { source: tcp, .. }),
                Err(UpstreamError::Socket { source: udp, .. }),
            ) => {
                assert_eq!(sources, &[ABSENT]);
                assert_eq!(tcp.kind(), std::io::ErrorKind::AddrNotAvailable);
                assert_eq!(udp.kind(), std::io::ErrorKind::AddrNotAvailable);
            }
            (stream, datagram) => panic!("{sources:?}: {stream:?} and {datagram:?}"),
        }
    }
}

/// A source that this machine does not hold fails the connect, where the `connect` of an ordinary
/// query falls back to the address that the system picks. Both are asked of one listener, so the
/// connection that it accepts is the fall back alone.
#[tokio::test]
async fn a_source_that_is_gone_fails_with_no_fall_back() {
    let (listener, address) = listener().await;
    let ports = PortSet::excluding(&[1024..=20_000, 20_001..=40_000]).unwrap();
    for ports in [None, Some(&ports)] {
        let gone = Local {
            ports,
            sources: &[ABSENT],
        };
        match connect_exact(address, gone, soon()).await {
            Err(UpstreamError::Socket {
                address: peer,
                source,
            }) => {
                assert_eq!(peer, Destination::Address(address));
                assert_eq!(source.kind(), std::io::ErrorKind::AddrNotAvailable);
            }
            other => panic!("ports {ports:?}: {other:?}"),
        }
        let fallen_back = connect(address, gone).await.unwrap();
        let (_accepted, peer) = listener.accept().await.unwrap();
        assert_eq!(peer, fallen_back.local_addr().unwrap(), "ports {ports:?}");
    }
}

/// A port where nothing listens fails with the refusal of the system.
#[tokio::test]
async fn a_port_where_nothing_listens_is_refused() {
    let (listener, address) = listener().await;
    drop(listener);
    match connect_exact(address, local(&[]), soon()).await {
        Err(UpstreamError::Socket { source, .. }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::ConnectionRefused);
        }
        other => panic!("{other:?}"),
    }
}

/// A listener on loopback whose queue of connections is full, so the system drops each new SYN
/// and a connect to it waits. Each filler that the queue takes is kept open. Under a paused clock
/// a filler that waits ends at once, so the queue is full where one waits.
async fn full_listener() -> (TcpListener, SocketAddr, Vec<TcpStream>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let listener = socket.listen(1).unwrap();
    let address = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    for _ in 0..16 {
        match tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(address)).await {
            Ok(stream) => fillers.push(stream.unwrap()),
            Err(_) => return (listener, address, fillers),
        }
    }
    panic!("the queue of the listener took 16 connections");
}

/// A connect that does not finish ends at [`CONNECT_WAIT`], or at `until` where that comes first,
/// as `TimedOut`. Under a paused clock the time that passed is exactly the wait.
#[tokio::test(start_paused = true)]
async fn a_connect_that_does_not_finish_times_out() {
    let (_listener, address, _fillers) = full_listener().await;
    for (until, waited) in [
        (Duration::from_secs(60), CONNECT_WAIT),
        (Duration::from_secs(3), Duration::from_secs(3)),
        (Duration::ZERO, Duration::ZERO),
    ] {
        let started = Instant::now();
        match connect_exact(address, local(&[]), started + until).await {
            Err(UpstreamError::TimedOut { address: peer }) => {
                assert_eq!(peer, Destination::Address(address));
            }
            other => panic!("{until:?}: {other:?}"),
        }
        assert_eq!(started.elapsed(), waited, "{until:?}");
    }
}

/// The ports that the operator excluded are not the source port of a connection.
#[tokio::test]
async fn a_connection_keeps_off_the_excluded_ports() {
    let (listener, address) = listener().await;
    let ports = PortSet::excluding(&[1024..=20_000, 20_001..=40_000]).unwrap();
    let local = Local {
        ports: Some(&ports),
        sources: &[SECOND],
    };
    for _ in 0..8 {
        let stream = connect_exact(address, local, soon()).await.unwrap();
        listener.accept().await.unwrap();
        let port = stream.local_addr().unwrap().port();
        assert!(port > 40_000, "{port}");
        assert_eq!(stream.local_addr().unwrap().ip(), SECOND);
    }
}
