//! The round against a fake secondary on loopback, which reads each request through
//! `Received::read`, so the tests check the wire with a reader, not with the writer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::notify::Received;
use dns_proto::{Class, RData, Soa, Ttl};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::*;
use crate::client::Local;
use crate::ports::PortSet;

/// The flags word of a reply of NOERROR: QR, OPCODE 4 and AA.
const ANSWERED: u16 = 0xa400;
/// NOTIMP, with AA clear, as a server with no use for NOTIFY answers (RFC 1996 section 3.12).
const NOTIMP: u16 = 0xa004;
/// REFUSED, with AA clear.
const REFUSED: u16 = 0xa005;

fn apex() -> Name<'static> {
    Name::from_text("example.test.").unwrap()
}

fn soa(serial: u32) -> Record<'static> {
    let name = |text: &str| Name::from_text(text).unwrap();
    Record::new(
        apex(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: name("ns1.example.test."),
            rname: name("hostmaster.example.test."),
            serial: dns_proto::Serial::new(serial),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// A reply in hand-written octets: the ID, the flags word, and the question of the request where
/// `question` is set. No other section.
fn reply(id: u16, flags: u16, question: bool) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend(flags.to_be_bytes());
    wire.extend([0, u8::from(question), 0, 0, 0, 0, 0, 0]);
    if question {
        wire.extend(b"\x07example\x04test\x00\x00\x06\x00\x01");
    }
    wire
}

/// One datagram that the fake secondary got.
struct Heard {
    from: SocketAddr,
    wire: Vec<u8>,
    request: Received,
}

/// A fake secondary on `127.0.0.1`. For its `n`th datagram, from 1, it sends the replies that
/// `answer` gives, and it reports each datagram.
async fn secondary<F>(mut answer: F) -> (SocketAddr, mpsc::UnboundedReceiver<Heard>)
where
    F: FnMut(usize, u16) -> Vec<Vec<u8>> + Send + 'static,
{
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (seen, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut count = 0;
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            count += 1;
            let wire = buffer[..len].to_vec();
            let request = Received::read(&wire).expect("a NOTIFY request that reads");
            for datagram in answer(count, request.id()) {
                socket.send_to(&datagram, from).await.unwrap();
            }
            let _ = seen.send(Heard {
                from,
                wire,
                request,
            });
        }
    });
    (address, heard)
}

/// Everything the secondary heard by now, after a pause for datagrams in flight.
async fn drained(heard: &mut mpsc::UnboundedReceiver<Heard>) -> Vec<Heard> {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut all = Vec::new();
    while let Ok(one) = heard.try_recv() {
        all.push(one);
    }
    all
}

fn waits(first: u64, rest: u64) -> Vec<Duration> {
    let mut waits = vec![Duration::from_millis(first)];
    waits.extend([Duration::from_millis(rest); 5]);
    waits
}

/// One round with no key, which also checks that `sent` ran once for each datagram that went out,
/// and that a round with no key drops no reply for its TSIG record.
async fn round(client: &UpstreamClient, target: SocketAddr, waits: &[Duration]) -> NotifyExchange {
    let mut counted = 0;
    let exchange = client
        .exchange_notify(&apex(), Some(&soa(7)), None, target, waits, || counted += 1)
        .await;
    assert_eq!(counted, exchange.sends, "sent runs once for each send");
    assert!(exchange.dropped.is_none(), "{:?}", exchange.dropped);
    exchange
}

/// A reply to the second send ends the round with 2 sends. Both sends carry the same octets and
/// the same ID, and the request names the apex and the serial of its hint.
#[tokio::test]
async fn a_reply_to_the_second_send_ends_the_round() {
    let (target, mut heard) = secondary(|n, id| match n {
        1 => vec![],
        _ => vec![reply(id, ANSWERED, true)],
    })
    .await;
    let done = round(&UpstreamClient::new(), target, &waits(200, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::NOERROR)
    ));
    assert_eq!(done.sends, 2);
    let heard = drained(&mut heard).await;
    assert_eq!(heard.len(), 2);
    assert_eq!(heard[0].wire, heard[1].wire);
    assert_eq!(heard[0].request.id(), heard[1].request.id());
    assert_eq!(heard[0].request.apex(), &apex());
    assert_eq!(heard[0].request.serial(), Some(dns_proto::Serial::new(7)));
    assert!(
        !heard[0].request.signed(),
        "a round with no key signs nothing"
    );
}

/// No reply gives `Unanswered` after one send for each wait, and never a seventh.
#[tokio::test]
async fn no_reply_ends_unanswered_after_the_last_wait() {
    let (target, mut heard) = secondary(|_, _| vec![]).await;
    let done = round(&UpstreamClient::new(), target, &waits(20, 20)).await;
    assert!(matches!(done.outcome, NotifyOutcome::Unanswered));
    assert_eq!(done.sends, 6);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(drained(&mut heard).await.len(), 6);
}

/// A reply with another ID is dropped and the round goes on to its second send. Control: the
/// right ID to the first send ends the round there.
#[tokio::test]
async fn a_reply_with_another_id_is_dropped() {
    let (target, _heard) = secondary(|n, id| match n {
        1 => vec![reply(id.wrapping_add(1), ANSWERED, true)],
        _ => vec![reply(id, ANSWERED, true)],
    })
    .await;
    let done = round(&UpstreamClient::new(), target, &waits(200, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::NOERROR)
    ));
    assert_eq!(done.sends, 2);
    let (target, _heard) = secondary(|_, id| vec![reply(id, ANSWERED, true)]).await;
    let done = round(&UpstreamClient::new(), target, &waits(5000, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::NOERROR)
    ));
    assert_eq!(done.sends, 1);
}

/// A REFUSED with no question is dropped, and the matching reply after it ends the round. Control:
/// a REFUSED with the question ends it with REFUSED.
#[tokio::test]
async fn a_refused_with_no_question_is_dropped() {
    let (target, _heard) =
        secondary(|_, id| vec![reply(id, REFUSED, false), reply(id, ANSWERED, true)]).await;
    let done = round(&UpstreamClient::new(), target, &waits(5000, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::NOERROR)
    ));
    assert_eq!(done.sends, 1);
    let (target, _heard) = secondary(|_, id| vec![reply(id, REFUSED, true)]).await;
    let done = round(&UpstreamClient::new(), target, &waits(5000, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::REFUSED)
    ));
}

/// NOTIMP ends the round after one send (RFC 1996 section 3.12).
#[tokio::test]
async fn notimp_ends_the_round() {
    let (target, mut heard) = secondary(|_, id| vec![reply(id, NOTIMP, true)]).await;
    let done = round(&UpstreamClient::new(), target, &waits(5000, 5000)).await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Replied(Rcode::NOTIMP)
    ));
    assert_eq!(done.sends, 1);
    assert_eq!(drained(&mut heard).await.len(), 1);
}

/// A closed port answers with ICMP port unreachable, which Linux reports on the connected socket.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let closed = crate::scripted::closed_udp();
    let done = round(&UpstreamClient::new(), closed, &waits(5000, 5000)).await;
    assert!(matches!(done.outcome, NotifyOutcome::Unreachable));
    assert_eq!(done.sends, 1);
}

/// The closed port of `closed_udp` is held: no other socket binds it while the process lives, so
/// a bind of another test or process cannot turn it into a port that takes datagrams, and a
/// datagram from any sender is refused. Break: free the socket after the bind (the port can be
/// taken at once, and a bind to it succeeds).
#[cfg(target_os = "linux")]
#[test]
fn a_closed_port_cannot_be_taken() {
    use std::io::ErrorKind;
    let closed = crate::scripted::closed_udp();
    let taken = std::net::UdpSocket::bind(closed);
    assert_eq!(
        taken.as_ref().err().map(std::io::Error::kind),
        Some(ErrorKind::AddrInUse),
        "{closed} was free to bind"
    );
    let sender = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    sender.connect(closed).unwrap();
    sender
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = [0u8; 16];
    let refused = sender.send(b"probe").and_then(|_| sender.recv(&mut buffer));
    assert_eq!(
        refused.err().map(|error| error.kind()),
        Some(ErrorKind::ConnectionRefused)
    );
}

/// The hard errors of ICMP end the round as `Unreachable`: port unreachable, host and network
/// unreachable, and a filter that refused the datagram. Control: any other error, such as an
/// address that is gone or a timeout, is a failure.
#[test]
fn the_hard_errors_of_icmp_end_the_round_as_unreachable() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::ConnectionRefused,
        ErrorKind::HostUnreachable,
        ErrorKind::NetworkUnreachable,
        ErrorKind::PermissionDenied,
    ] {
        assert!(unreachable(&Error::from(kind)), "{kind:?}");
    }
    for kind in [
        ErrorKind::AddrNotAvailable,
        ErrorKind::TimedOut,
        ErrorKind::ConnectionReset,
        ErrorKind::Other,
    ] {
        assert!(!unreachable(&Error::from(kind)), "{kind:?}");
    }
}

/// The socket budget holds the round: a budget of none sends nothing, and a budget of one serves
/// two rounds in turn, because the first gives its place back.
#[tokio::test]
async fn the_round_takes_a_place_of_the_socket_budget() {
    let (target, mut heard) = secondary(|_, id| vec![reply(id, ANSWERED, true)]).await;
    let done = round(
        &UpstreamClient::new().with_max_sockets(0),
        target,
        &waits(50, 50),
    )
    .await;
    assert!(matches!(
        done.outcome,
        NotifyOutcome::Failed(UpstreamError::NoSocketsLeft { limit: 0 })
    ));
    assert_eq!(done.sends, 0);
    assert!(drained(&mut heard).await.is_empty());
    let one = UpstreamClient::new().with_max_sockets(1);
    for _ in 0..2 {
        let done = round(&one, target, &waits(5000, 5000)).await;
        assert!(matches!(
            done.outcome,
            NotifyOutcome::Replied(Rcode::NOERROR)
        ));
    }
}

/// A round signed by a key.
mod tsig;

/// The source rule of a NOTIFY.
mod sources {
    use super::*;

    /// A loopback address that the system does not pick for `127.0.0.1` by itself, where this
    /// machine holds one, which Linux does for the whole of `127.0.0.0/8`.
    #[cfg(target_os = "linux")]
    fn held(last: u8) -> Option<IpAddr> {
        let address = IpAddr::V4(Ipv4Addr::new(127, 0, 0, last));
        std::net::UdpSocket::bind((address, 0))
            .ok()
            .map(|_| address)
    }

    async fn sent_from(client: &UpstreamClient) -> (NotifyExchange, Vec<Heard>) {
        let (target, mut heard) = secondary(|_, id| vec![reply(id, ANSWERED, true)]).await;
        let done = round(client, target, &waits(2000, 2000)).await;
        (done, drained(&mut heard).await)
    }

    /// An empty list sends, from the address that the system picks.
    #[tokio::test]
    async fn an_empty_list_lets_the_system_pick() {
        let (done, heard) = sent_from(&UpstreamClient::new()).await;
        assert!(matches!(
            done.outcome,
            NotifyOutcome::Replied(Rcode::NOERROR)
        ));
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    /// A list of IPv6 alone fails a round to an IPv4 target, and no datagram goes out.
    #[tokio::test]
    async fn a_list_with_no_address_of_the_family_sends_nothing() {
        let client = UpstreamClient::new().with_sources(&[IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        let (done, heard) = sent_from(&client).await;
        assert!(matches!(
            done.outcome,
            NotifyOutcome::Failed(UpstreamError::NoSource { .. })
        ));
        assert_eq!(done.sends, 0);
        assert!(heard.is_empty());
    }

    /// A list with `127.0.0.1` sends from it: the control of the tests around it.
    #[tokio::test]
    async fn a_named_address_is_the_source() {
        let client = UpstreamClient::new().with_sources(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let (done, heard) = sent_from(&client).await;
        assert!(matches!(
            done.outcome,
            NotifyOutcome::Replied(Rcode::NOERROR)
        ));
        assert_eq!(heard[0].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    /// The source is the first address of the family, never another one of the list. Linux holds
    /// `127.0.0.2` and `127.0.0.3`, where the test proves the most.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_first_address_of_the_family_is_the_source() {
        let (Some(two), Some(three)) = (held(2), held(3)) else {
            return;
        };
        let client =
            UpstreamClient::new().with_sources(&[IpAddr::V6(Ipv6Addr::LOCALHOST), two, three]);
        for _ in 0..10 {
            let (done, heard) = sent_from(&client).await;
            assert!(matches!(
                done.outcome,
                NotifyOutcome::Replied(Rcode::NOERROR)
            ));
            assert_eq!(heard[0].from.ip(), two);
        }
    }

    /// An address that this machine does not hold fails the round with no fall back, with and
    /// without excluded ports, and no datagram goes out. `192.0.2.1` is a documentation address,
    /// which no machine holds.
    #[tokio::test]
    async fn an_address_that_is_gone_fails_with_no_fall_back() {
        let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        for client in [
            UpstreamClient::new().with_sources(&[gone]),
            UpstreamClient::new()
                .with_sources(&[gone])
                .with_excluded_ports(std::slice::from_ref(&(1..=1023))),
        ] {
            let (done, heard) = sent_from(&client).await;
            assert!(
                matches!(&done.outcome, NotifyOutcome::Failed(UpstreamError::Socket { source, .. })
                    if source.kind() == std::io::ErrorKind::AddrNotAvailable),
                "{:?}",
                done.outcome
            );
            assert_eq!(done.sends, 0);
            assert!(heard.is_empty());
        }
    }

    /// `bind_exact` keeps to the ports of `local`, and picks again past a port in use. The test needs
    /// one port that stays free, and the machine can give it to another process at any moment, as
    /// the tests of this crate open many sockets at once. So a pair of ports that fails is replaced
    /// by a new pair, up to five times, and only the last pair can fail the test.
    #[tokio::test]
    async fn the_socket_takes_a_port_that_is_not_excluded() {
        let sources = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        for attempt in 1..=5 {
            let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let taken = held.local_addr().unwrap().port();
            let other = if taken == u16::MAX {
                taken - 1
            } else {
                taken + 1
            };
            // A port that something else holds now cannot be the free one.
            if std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, other)).is_err() && attempt < 5 {
                continue;
            }
            let (low, high) = (taken.min(other), taken.max(other));
            let mut excluded = Vec::new();
            if low > 1024 {
                excluded.push(1024..=low - 1);
            }
            if high < u16::MAX {
                excluded.push(high + 1..=u16::MAX);
            }
            let ports = PortSet::excluding(&excluded).unwrap();
            let mut bound = 0;
            for _ in 0..20 {
                // `other` can be in use by something else on this machine, which is the error path.
                if let Ok(socket) = bind_exact(
                    target,
                    Local {
                        ports: Some(&ports),
                        sources: &sources,
                    },
                )
                .await
                {
                    assert_eq!(socket.local_addr().unwrap().port(), other);
                    bound += 1;
                }
            }
            // One pick in two lands on the port in use, so a bind with no second pick passes about
            // ten times in twenty.
            if bound >= 18 {
                return;
            }
            assert!(attempt < 5, "{bound} of 20 binds took port {other}");
        }
    }
}
