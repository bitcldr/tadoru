#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// Two clients built on one table read one another's marks, which is how the forwarding path
/// and the walk share them, and how a reload keeps them.
#[test]
fn clients_on_one_table_share_its_marks() {
    let marks = std::sync::Arc::new(CaseMarks::default());
    let forwarding = UpstreamClient::new().with_case_marks(std::sync::Arc::clone(&marks));
    let walking = UpstreamClient::new().with_case_marks(std::sync::Arc::clone(&marks));
    let server = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
    let now = std::time::Instant::now();
    forwarding
        .case
        .as_ref()
        .unwrap()
        .mark(&Destination::Address(server), now);
    assert!(
        !walking
            .case
            .as_ref()
            .unwrap()
            .randomises(&Destination::Address(server), now)
    );
}
use dns_proto::{Class, Name, Opcode, RData, Rcode, Record, RecordType, Ttl};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A resolver we control, in the test process.
///
/// Faster than a real one, independent of the network, and able to send the
/// mismatched and malformed replies a real resolver never will. Those
/// replies are the point: every rule in `answers` exists to reject one.
struct FakeUpstream {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
}

impl FakeUpstream {
    async fn bind() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        Self {
            socket: Arc::new(socket),
            address,
        }
    }

    fn upstream(&self) -> Upstream {
        Upstream::udp([self.address])
    }

    /// Read one query and reply with whatever `reply` builds from it.
    fn answer_once<F>(&self, reply: F)
    where
        F: FnOnce(Message<'_>) -> Option<Vec<u8>> + Send + 'static,
    {
        let socket = Arc::clone(&self.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            if let Some(bytes) = reply(query) {
                socket.send_to(&bytes, from).await.unwrap();
            }
        });
    }

    /// Send `count` replies to the first query, in order. Used to prove a
    /// bad reply does not end the wait for a good one.
    fn answer_many<F>(&self, count: usize, reply: F)
    where
        F: Fn(Message<'_>, usize) -> Vec<u8> + Send + 'static,
    {
        let socket = Arc::clone(&self.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap().into_owned();
            for n in 0..count {
                let bytes = reply(query.clone(), n);
                socket.send_to(&bytes, from).await.unwrap();
            }
        });
    }
}

fn question() -> Question<'static> {
    Question {
        name: Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// The address a real upstream returns.
const REAL: [u8; 4] = [93, 184, 216, 34];
/// The address an attacker would rather we cached. Every forged reply below
/// carries this, so accepting one is visible in the assertion rather than
/// hidden behind an identical answer.
const POISON: [u8; 4] = [6, 6, 6, 6];

fn answer_with(query: &Message<'_>, address: [u8; 4]) -> Message<'static> {
    let mut response = Message::response_to(query, 1232).into_owned();
    response.set_rcode(Rcode::NOERROR);
    response.answers.push(Record::new(
        query.questions[0].name.clone().into_owned(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(address.into()),
    ));
    response
}

/// A delegation record, for the authority section.
fn ns_record() -> Record<'static> {
    Record::new(
        name(b"\x03com\x00"),
        Class::IN,
        Ttl::new(172800).unwrap(),
        RData::Ns(name(b"\x01a\x0cgtld-servers\x03net\x00")),
    )
}

/// The record that makes an empty answer a denial rather than a referral.
fn soa_record() -> Record<'static> {
    Record::new(
        name(b"\x07example\x03com\x00"),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name(b"\x03ns1\x07example\x03com\x00"),
            rname: name(b"\x04root\x07example\x03com\x00"),
            serial: dns_proto::Serial::new(1),
            refresh: 7200,
            retry: 3600,
            expire: 604800,
            minimum: 3600,
        }),
    )
}

/// An owned name from its wire form. `Name` has no way to be built from
/// text yet, so tests spell names as the wire spells them.
fn name(wire: &[u8]) -> Name<'static> {
    Name::parse(wire, 0).unwrap().0.into_owned()
}

fn encode(message: &Message<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// A well-formed answer to `query`, with the real address in it.
fn good_answer(query: &Message<'_>) -> Vec<u8> {
    encode(&answer_with(query, REAL))
}

#[tokio::test]
async fn a_matching_reply_is_the_answer() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| Some(good_answer(&query)));

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("the fake upstream answered");

    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(answer.questions[0].name.to_string(), "example.com.");
}

/// The answer must survive the read buffer, or it cannot reach the cache.
#[tokio::test]
async fn the_answer_owns_its_bytes() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| Some(good_answer(&query)));

    let answer: Message<'static> = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .unwrap();

    // The `'static` above is the assertion. This only proves it is usable.
    assert_eq!(answer.answers[0].ttl, Ttl::new(300).unwrap());
}

/// Builds one forged reply from the query that provoked it.
type Forge = fn(&Message<'_>) -> Vec<u8>;

/// Every one of these is a reply an attacker can send. Each must be
/// discarded, and none of them may end the wait: the client keeps waiting
/// for the real answer until its timeout.
#[tokio::test]
async fn a_mismatched_reply_is_discarded_and_the_wait_continues() {
    let cases: Vec<(&str, Forge)> = vec![
        ("wrong identifier", |query| {
            let mut reply = answer_with(query, POISON);
            reply.id = query.id.wrapping_add(1);
            encode(&reply)
        }),
        ("a query, not a response", |query| {
            let mut reply = answer_with(query, POISON);
            reply.flags = Message::query(reply.id, Opcode::QUERY, query.questions[0].clone()).flags;
            encode(&reply)
        }),
        ("wrong opcode", |query| {
            let mut reply = answer_with(query, POISON);
            reply.flags = reply.flags.with_opcode(Opcode::IQUERY);
            encode(&reply)
        }),
        ("wrong question name", |query| {
            let mut reply = answer_with(query, POISON);
            reply.questions[0].name = Name::parse(b"\x05other\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned();
            encode(&reply)
        }),
        ("wrong question type", |query| {
            let mut reply = answer_with(query, POISON);
            reply.questions[0].qtype = RecordType::AAAA;
            encode(&reply)
        }),
        ("wrong question class", |query| {
            let mut reply = answer_with(query, POISON);
            reply.questions[0].qclass = Class::new(3);
            encode(&reply)
        }),
        ("no question at all", |query| {
            let mut reply = answer_with(query, POISON);
            reply.questions.clear();
            encode(&reply)
        }),
        ("not a DNS message at all", |_| b"garbage".to_vec()),
    ];

    for (label, bad) in cases {
        let upstream = FakeUpstream::bind().await;
        // The bad reply first, then the good one. If the bad reply ended
        // the wait, the client would fail or return the wrong answer.
        upstream.answer_many(2, move |query, n| {
            if n == 0 {
                bad(&query)
            } else {
                good_answer(&query)
            }
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .unwrap_or_else(|error| panic!("{label}: {error}"));

        assert_eq!(answer.answers.len(), 1, "{label}");
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(REAL.into()),
            "{label}: the forged reply was accepted"
        );
    }
}

/// A stream upstream in the test process, framing replies the way
/// RFC 1035 section 4.2.2 says.
struct FakeStreamUpstream {
    address: SocketAddr,
}

impl FakeStreamUpstream {
    /// Serve one connection, replying with the address given.
    async fn bind(address: [u8; 4]) -> Self {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        Self::serve(listener, address)
    }

    /// A datagram socket, and a stream upstream on the same port number that serves one
    /// connection.
    async fn paired(address: [u8; 4]) -> (UdpSocket, Self) {
        let (datagram, listener) = crate::scripted::one_port().await;
        (datagram, Self::serve(listener, address))
    }

    /// Serve one connection on the listener given.
    fn serve(listener: tokio::net::TcpListener, address: [u8; 4]) -> Self {
        let local = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();

            let query = Message::parse(&body).unwrap();
            let reply = encode(&answer_with(&query, address));
            let length = u16::try_from(reply.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        Self { address: local }
    }

    fn upstream(&self) -> Upstream {
        Upstream::tcp_per_query([self.address])
    }
}

#[tokio::test]
async fn a_tcp_upstream_answers() {
    let upstream = FakeStreamUpstream::bind(REAL).await;

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("the fake stream upstream answered");

    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
}

/// A truncated UDP answer is an instruction to ask again, not a partial
/// answer. The client must discard it and use the stream reply instead.
///
/// The two fake upstreams share one port. UDP and TCP port numbers are
/// separate namespaces, so one address names both, which is what a real
/// resolver looks like.
#[tokio::test]
async fn a_truncated_udp_answer_is_asked_again_over_tcp() {
    // A UDP port, and the listener on the same number.
    let (datagram, stream) = FakeStreamUpstream::paired(REAL).await;
    let shared = stream.address;

    // The datagram side answers TC, carrying the poison address so that
    // returning it rather than asking again would be visible.
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
        let query = Message::parse(&buffer[..len]).unwrap();
        let mut reply = answer_with(&query, POISON);
        reply.flags = reply.flags.with_truncated(true);
        datagram.send_to(&encode(&reply), from).await.unwrap();
    });

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &Upstream::udp([shared]))
        .await
        .expect("the stream reply answers it");

    assert!(!answer.flags.truncated(), "the TC reply was returned as-is");
    assert_eq!(
        answer.answers[0].rdata,
        RData::A(REAL.into()),
        "the truncated datagram was accepted instead of asking again"
    );
}

/// A stream carries one reply from one peer, so a mismatch is a broken or
/// hostile upstream rather than an injected packet. There is nothing to
/// keep waiting for, so it is an error rather than a discard, and it must
/// never be returned as an answer.
#[tokio::test]
async fn a_mismatched_tcp_reply_is_refused() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut body).await.unwrap();

        // An answer to a question nobody asked, carrying the poison
        // address. Everything else about it is well formed.
        let query = Message::parse(&body).unwrap();
        let mut reply = answer_with(&query, POISON);
        reply.questions[0].name = Name::parse(b"\x05other\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned();
        let bytes = encode(&reply);
        let length = u16::try_from(bytes.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });

    let upstream = Upstream::tcp_per_query([address]);
    let error = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream)
        .await
        .expect_err("an answer to another question is not our answer");
    assert_eq!(error.label(), "unparsable", "got {error}");
}

/// Ask a TCP server that writes the question back in lower case, with `store_names` as given,
/// and return its log at `warn`. The name has 26 letters, so a random case that comes out all
/// lower case is one chance in 2^36.
async fn log_of_a_reply_in_another_case(store_names: bool) -> String {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // The client asks again over a new connection, so the server answers each one.
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();
            let query = Message::parse(&body).unwrap();
            let mut bytes = encode(&answer_with(&query, POISON));
            let span =
                dns_proto::Header::LEN..dns_proto::Header::LEN + query.questions[0].name.wire_len();
            bytes[span].make_ascii_lowercase();
            let length = u16::try_from(bytes.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).await.unwrap();
            let _ = stream.write_all(&bytes).await;
        }
    });
    let asked = Question {
        name: Name::parse(b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let request = Request {
        store_names,
        ..Request::new(asked)
    };
    crate::scripted::logged(tracing::Level::DEBUG, async {
        // The server lower-cases the question, so the retry in the caller's case may pass or
        // not. Only the log of the first reply matters here.
        let _ = UpstreamClient::new()
            .with_case_randomisation(true)
            .resolve(&request, &Upstream::tcp_per_query([address]))
            .await;
    })
    .await
}

/// With `store_names` off, the line of a reply in another case is there and names no question.
/// Break: log the name whatever the request says.
#[tokio::test]
async fn a_reply_in_another_case_names_no_question_with_store_names_off() {
    let log = log_of_a_reply_in_another_case(false).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        !log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{log}"
    );
    assert!(!log.contains("example"), "{log}");
    // The target is `resolution`, in place of the path of this module.
    assert!(log.contains(" resolution: "), "{log}");
}

/// With `store_names` on, the line names the question, as it did before the switch.
#[tokio::test]
async fn a_reply_in_another_case_names_the_question_with_store_names_on() {
    let log = log_of_a_reply_in_another_case(true).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz.example.com"),
        "{log}"
    );
    assert!(log.contains(" resolution: "), "{log}");
}

/// A stream reply with TC set is a cut answer with nowhere left to ask.
/// Returning it would hand the client part of an answer with no sign that
/// part is missing, because the response this server composes carries its
/// own flags.
#[tokio::test]
async fn a_truncated_stream_reply_is_refused() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut body).await.unwrap();

        let query = Message::parse(&body).unwrap();
        let mut reply = answer_with(&query, POISON);
        reply.flags = reply.flags.with_truncated(true);
        let bytes = encode(&reply);
        let length = u16::try_from(bytes.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });

    let upstream = Upstream::tcp_per_query([address]);
    let error = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream)
        .await
        .expect_err("a cut answer is not an answer");
    assert_eq!(error.label(), "truncated_over_stream", "got {error}");
}

/// A delegation is not an answer. An upstream that sends one is not the
/// recursive resolver it was configured as, and passing the empty answer
/// section on would tell the client the name has no records of this type.
#[tokio::test]
async fn a_referral_is_refused() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let error = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect_err("a referral is not an answer");
    assert_eq!(error.label(), "referral", "got {error}");
}

/// No record has type ANY, so comparing the answer's types against the
/// question's would call every answered ANY query a referral. A minimal ANY
/// answer (RFC 8482 section 4) carries one record of some other type.
#[tokio::test]
async fn an_any_answer_is_not_mistaken_for_a_referral() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(REAL.into()),
        ));
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let mut asking_for_any = question();
    asking_for_any.qtype = RecordType::ANY;
    let answer = UpstreamClient::new()
        .resolve(&Request::new(asking_for_any), &upstream.upstream())
        .await
        .expect("an ANY answer is an answer");
    assert_eq!(answer.answers.len(), 1);
}

/// NODATA has no record of the type asked for, exactly like a referral, and
/// is a real answer. The SOA is what separates them (RFC 2308 section 2.2).
///
/// The authority section here carries an NS record as well as the SOA, so
/// the test fails if the SOA stops being what decides. A resolver that
/// rejected both shapes would fail every AAAA lookup of a name that has
/// only an address.
#[tokio::test]
async fn a_nodata_answer_is_not_mistaken_for_a_referral() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.authorities.push(soa_record());
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("NODATA is an answer");
    assert!(answer.answers.is_empty());
    assert_eq!(answer.rcode(), Rcode::NOERROR);
}

/// The other referral shape from RFC 2308 section 2.1: the alias is
/// answered, its target lives in another zone, and the authority section
/// delegates to that zone. The answer section is not empty, and nothing in
/// it answers the question, so this is still a delegation.
#[tokio::test]
async fn a_referral_after_an_alias_is_refused() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(name(b"\x03www\x05other\x03com\x00")),
        ));
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let error = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect_err("a delegation after an alias is not an answer");
    assert_eq!(error.label(), "referral", "got {error}");
}

/// An alias chain that reaches the address is a complete answer, whatever
/// else the reply carries. Rejecting it would break every name behind a
/// content network.
#[tokio::test]
async fn a_finished_alias_chain_is_an_answer() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        let target = name(b"\x03www\x05other\x03com\x00");
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(target.clone()),
        ));
        reply.answers.push(Record::new(
            target,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(REAL.into()),
        ));
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("the chain reached an address");
    assert_eq!(answer.answers.len(), 2);
}

/// Ask one address the way the walk will, through `exchange` rather than through `resolve`.
/// Every exchange asked here also holds its [`Sends`] to the cost it returns, which is what a
/// hedge reads for a loser it drops.
async fn exchanged(upstream: &Upstream, recursion: Recursion) -> Exchange {
    let client = UpstreamClient::new();
    let address = upstream.addresses().first().expect("the fake bound one");
    let sends = Sends::default();
    let exchange = client
        .exchange_counted(
            Ask {
                request: &Request::new(question()),
                protocol: upstream.protocol(),
                address,
                deadline: Instant::now() + Duration::from_secs(2),
                recursion,
                on_mismatch: OnMismatch::Escalate,
            },
            &sends,
        )
        .await;
    assert_eq!(
        sends.count(),
        exchange.queries,
        "the count and the cost differ"
    );
    exchange
}

/// An exchange dropped while it waits for a reply counted the one datagram it sent. A hedge
/// charges that count for its loser, rather than the most an exchange can cost.
#[tokio::test]
async fn a_dropped_exchange_counted_what_it_sent() {
    let upstream = FakeUpstream::bind().await;
    let address = UpstreamAddress::plain(upstream.address);
    let client = UpstreamClient::new();
    let sends = Sends::default();
    let waited = tokio::time::timeout(
        Duration::from_millis(100),
        client.exchange_counted(
            Ask {
                request: &Request::new(question()),
                protocol: UpstreamProtocol::Udp,
                address: &address,
                deadline: Instant::now() + Duration::from_secs(2),
                recursion: Recursion::Clear,
                on_mismatch: OnMismatch::Escalate,
            },
            &sends,
        ),
    )
    .await;
    assert!(waited.is_err(), "the fake never answers");
    assert_eq!(sends.count(), 1);
}

/// A query to an encrypted upstream is padded to a block of 128 octets, with the padding option
/// last in its OPT record.
#[tokio::test]
async fn a_query_to_an_encrypted_upstream_is_padded() {
    use crate::dot::tests::{NAME, peer, read_frame, write_frame};

    let mut peer = peer(NAME).await;
    let client = UpstreamClient::new().with_encrypted(Encrypted::new(
        &TlsClients::new(peer.roots.clone()).unwrap(),
    ));
    let upstream = Upstream::tls(
        peer.address.server_name().cloned().unwrap(),
        [peer.address.socket()],
    );
    let heard = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        let query = Message::parse(&frame).unwrap();
        let mut out = Vec::new();
        Message::response_to(&query, 1232).write(&mut out).unwrap();
        write_frame(&mut stream, &out).await;
        frame
    };
    let request = Request::new(question());
    let (answer, frame) = tokio::join!(client.resolve(&request, &upstream), heard);
    answer.expect("the peer answered");
    assert_eq!(frame.len(), 128, "a short query fills one block");
    let query = Message::parse(&frame).unwrap();
    let codes: Vec<u16> = query
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(code, _)| code)
        .collect();
    assert_eq!(codes.last(), Some(&dns_proto::PADDING));
}

/// An encrypted exchange dropped while it waits for its answer counted the query it sent, as a
/// datagram exchange does, so a hedge charges its loser for it.
#[tokio::test]
async fn a_dropped_encrypted_exchange_counted_what_it_sent() {
    use crate::dot::tests::{NAME, peer, read_frame};

    let mut peer = peer(NAME).await;
    let client = UpstreamClient::new().with_encrypted(Encrypted::new(
        &TlsClients::new(peer.roots.clone()).unwrap(),
    ));
    let sends = Sends::default();
    let request = Request::new(question());
    let exchange = client.exchange_counted(
        Ask {
            request: &request,
            protocol: UpstreamProtocol::Tls,
            address: &peer.address,
            deadline: Instant::now() + Duration::from_secs(5),
            recursion: Recursion::Desired,
            on_mismatch: OnMismatch::Escalate,
        },
        &sends,
    );
    let heard = async {
        let mut stream = peer.streams.recv().await.unwrap();
        read_frame(&mut stream).await.unwrap();
        stream
    };
    // The server reads the query and never answers, and the exchange drops after that.
    tokio::select! {
        _ = exchange => panic!("the server never answers"),
        _stream = heard => {}
    }
    assert_eq!(sends.count(), 1);
}

/// A name server is asked what it holds, so the query carries RD clear.
///
/// Asking an authoritative server to recurse is a question it cannot answer, and some refuse it.
#[tokio::test]
async fn a_name_server_is_asked_with_recursion_clear() {
    let upstream = FakeUpstream::bind().await;
    let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&asked);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
        let query = Message::parse(&buffer[..len]).unwrap();
        recorder
            .lock()
            .unwrap()
            .push(query.flags.recursion_desired());
        let _ = socket.send_to(&good_answer(&query), from).await;
    });

    let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

    assert!(exchange.reply.is_ok(), "the fake name server answered");
    assert_eq!(exchange.queries, 1, "one question, one query");
    assert_eq!(
        *asked.lock().unwrap(),
        vec![false],
        "the name server was asked to recurse"
    );
}

/// Every leg of an exchange with recursion clear leaves with the bit clear: the datagram, the
/// stream after a truncated reply, and the two queries asked again without the OPT record where
/// the server refused it. Break: build the sending of the retry from `Recursion::Desired`, or
/// let `exchange_steps` hand the later legs another value, and one of the four queries has RD
/// set.
#[tokio::test]
async fn every_leg_of_an_exchange_keeps_recursion_clear() {
    let (datagram, listener) = crate::scripted::one_port().await;
    let shared = datagram.local_addr().unwrap();
    // Each query as `(over a stream, has an OPT record, RD set)`, in the order they arrived.
    let seen: Arc<std::sync::Mutex<Vec<(bool, bool, bool)>>> = Arc::default();
    let udp_seen = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            udp_seen.lock().unwrap().push((
                false,
                query.edns.is_some(),
                query.flags.recursion_desired(),
            ));
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.flags = reply.flags.with_truncated(true);
            let _ = datagram.send_to(&encode(&reply), from).await;
        }
    });
    let tcp_seen = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&tcp_seen);
            tokio::spawn(async move {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                seen.lock().unwrap().push((
                    true,
                    query.edns.is_some(),
                    query.flags.recursion_desired(),
                ));
                let mut reply = match query.edns.is_some() {
                    true => {
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.set_rcode(Rcode::FORMERR);
                        reply
                    }
                    false => answer_with(&query, REAL),
                };
                reply.edns = None;
                let bytes = encode(&reply);
                let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                let _ = stream.write_all(&framed).await;
            });
        }
    });

    let exchange = exchanged(&Upstream::udp([shared]), Recursion::Clear).await;

    assert!(exchange.reply.is_ok(), "the plain stream answered");
    assert_eq!(
        *seen.lock().unwrap(),
        [
            (false, true, false),
            (true, true, false),
            (false, false, false),
            (true, false, false)
        ],
        "the datagram and the stream with the record, then both again without it"
    );
}

/// A referral comes back as the message that arrived.
///
/// The walk follows it, so it needs the delegation. `resolve` reads the same reply as a failure,
/// because a forwarder asked a resolver to do the work and got a delegation instead.
#[tokio::test]
async fn an_exchange_answers_with_a_referral() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        reply.authorities.push(ns_record());
        Some(encode(&reply))
    });

    let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

    let reply = exchange
        .reply
        .expect("a referral is a reply, not a failure");
    assert!(reply.answers.is_empty());
    assert_eq!(
        reply.authorities.len(),
        1,
        "the delegation did not come back"
    );
}

/// A truncated datagram and the stream that follows it are two queries.
///
/// A walk that charged one for the pair sends twice the queries its own bound allows.
#[tokio::test]
async fn an_exchange_charges_two_queries_for_a_stream_after_a_truncated_reply() {
    let (datagram, stream) = FakeStreamUpstream::paired(REAL).await;
    let shared = stream.address;
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
        let query = Message::parse(&buffer[..len]).unwrap();
        let mut reply = answer_with(&query, POISON);
        reply.flags = reply.flags.with_truncated(true);
        datagram.send_to(&encode(&reply), from).await.unwrap();
    });

    let exchange = exchanged(&Upstream::udp([shared]), Recursion::Clear).await;

    let reply = exchange.reply.expect("the stream reply answers it");
    assert_eq!(reply.answers[0].rdata, RData::A(REAL.into()));
    assert_eq!(exchange.queries, 2, "the pair charged as one query");
}

/// One exchange with `upstream`, cut at 300 milliseconds, as the resolution sends it.
async fn heard_within(upstream: &Upstream) -> Exchange {
    let address = upstream.addresses().first().expect("the fake bound one");
    UpstreamClient::new()
        .exchange_counted(
            Ask {
                request: &Request::new(question()),
                protocol: upstream.protocol(),
                address,
                deadline: Instant::now() + Duration::from_millis(300),
                recursion: Recursion::Desired,
                on_mismatch: OnMismatch::Escalate,
            },
            &Sends::default(),
        )
        .await
}

/// A datagram with TC and then a stream that never answers is an exchange whose server
/// replied, though its last error is a timeout. The rest of an upstream reads silence from an
/// exchange that heard nothing, and that last error alone would have rested a server that
/// answers every small question.
///
/// The control is a server that answers nothing at all: the same timeout, and no reply. Break:
/// drop `sends.hear` after the datagram, and the first assertion fails.
#[tokio::test]
async fn a_truncated_datagram_is_a_reply_whatever_the_stream_after_it_did() {
    // A stream that is taken and never answered.
    let (datagram, listener) = crate::scripted::one_port().await;
    let shared = datagram.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((held, _)) = listener.accept().await else {
            return;
        };
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(held);
    });
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
        let query = Message::parse(&buffer[..len]).unwrap();
        let mut reply = answer_with(&query, POISON);
        reply.flags = reply.flags.with_truncated(true);
        datagram.send_to(&encode(&reply), from).await.unwrap();
    });

    let cut = heard_within(&Upstream::udp([shared])).await;
    assert!(
        matches!(cut.reply, Err(UpstreamError::TimedOut { .. })),
        "got {:?}",
        cut.reply
    );
    assert!(cut.replied, "the datagram was a reply of the server");

    let silent = FakeUpstream::bind().await;
    let nothing = heard_within(&silent.upstream()).await;
    assert!(matches!(nothing.reply, Err(UpstreamError::TimedOut { .. })));
    assert!(!nothing.replied, "nothing came back");
}

/// A reply with a failure code is a reply of the server too: the server is there and said no.
/// Break: count only `Ok` replies that are not failure codes, and this fails.
#[tokio::test]
async fn a_failure_code_is_a_reply() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::SERVFAIL);
        Some(encode(&reply))
    });

    let exchange = heard_within(&upstream.upstream()).await;
    let reply = exchange.reply.expect("a reply came");
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);
    assert!(exchange.replied);
}

/// The retry without an OPT record is a second query as well.
#[tokio::test]
async fn an_exchange_charges_two_queries_for_the_edns_retry() {
    let upstream = FakeUpstream::bind().await;
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let query = Message::parse(&buffer[..len]).unwrap();
            let bytes = match query.edns.is_some() {
                true => {
                    let mut reply = Message::response_to(&query, 512).into_owned();
                    reply.edns = None;
                    reply.set_rcode(Rcode::FORMERR);
                    encode(&reply)
                }
                false => encode(&answer_with(&query, REAL)),
            };
            let _ = socket.send_to(&bytes, from).await;
        }
    });

    let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

    let reply = exchange.reply.expect("the retry answered");
    assert_eq!(reply.answers[0].rdata, RData::A(REAL.into()));
    assert_eq!(exchange.queries, 2, "the retry charged nothing");
}

/// An upstream that predates EDNS answers FORMERR or NOTIMP. One retry
/// without an OPT record tells that apart from a resolver that simply
/// dislikes the question.
#[tokio::test]
async fn a_formerr_is_asked_again_without_edns() {
    for rejection in [Rcode::FORMERR, Rcode::NOTIMP] {
        let upstream = FakeUpstream::bind().await;
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let query = Message::parse(&buffer[..len]).unwrap();
                let had_edns = query.edns.is_some();
                recorder.lock().unwrap().push(had_edns);

                let bytes = if had_edns {
                    // Pretend not to understand the OPT record.
                    let mut reply = Message::response_to(&query, 512).into_owned();
                    reply.edns = None;
                    reply.set_rcode(rejection);
                    encode(&reply)
                } else {
                    encode(&answer_with(&query, REAL))
                };
                let _ = socket.send_to(&bytes, from).await;
            }
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .unwrap_or_else(|error| panic!("{rejection:?}: {error}"));

        assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![true, false],
            "{rejection:?}: the retry must drop the OPT record"
        );
    }
}

/// A rejection that is not about EDNS is not retried. Asking twice for
/// every REFUSED would double the traffic to an upstream that is already
/// saying no.
#[tokio::test]
async fn a_refused_answer_is_not_asked_again() {
    let upstream = FakeUpstream::bind().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::REFUSED);
            let _ = socket.send_to(&encode(&reply), from).await;
        }
    });

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("REFUSED is an answer, even if not a useful one");

    assert_eq!(answer.rcode(), Rcode::REFUSED);
    assert_eq!(asked.load(Ordering::Relaxed), 1, "REFUSED was retried");
}

/// Dropping the OPT record drops the DO bit with it, so a query that asked
/// for DNSSEC would come back unsigned and the caller could not tell. That
/// is a silent downgrade of the one request that asked not to be
/// downgraded.
#[tokio::test]
async fn a_dnssec_query_is_never_downgraded_by_the_edns_fallback() {
    let upstream = FakeUpstream::bind().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.edns = None;
            reply.set_rcode(Rcode::FORMERR);
            let _ = socket.send_to(&encode(&reply), from).await;
        }
    });

    let request = Request {
        question: question(),
        dnssec_ok: true,
        checking_disabled: false,
        client_subnet: None,
        store_names: false,
    };
    let answer = UpstreamClient::new()
        .resolve(&request, &upstream.upstream())
        .await
        .expect("FORMERR is an answer");

    assert_eq!(answer.rcode(), Rcode::FORMERR, "the rejection stands");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "a DNSSEC query was retried without its DO bit"
    );
}

/// A request that needs its OPT record keeps it: one with DO, one with a client subnet option,
/// and any request of a validating client. The server refuses the record, and the refusal
/// stands, with one query asked. The control, a plain request, is asked again without the
/// record and answered. Break: leave the client subnet option out of `edns_required`, and its
/// request is asked again without the option.
#[tokio::test]
async fn a_request_that_needs_its_opt_record_keeps_it() {
    let upstream = FakeUpstream::bind().await;
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&seen);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            recorder.lock().unwrap().push(query.edns.is_some());
            let bytes = match query.edns.is_some() {
                true => {
                    let mut reply = Message::response_to(&query, 512).into_owned();
                    reply.edns = None;
                    reply.set_rcode(Rcode::FORMERR);
                    encode(&reply)
                }
                false => encode(&answer_with(&query, REAL)),
            };
            let _ = socket.send_to(&bytes, from).await;
        }
    });
    let subnet = dns_proto::ClientSubnet::new("192.0.2.0".parse().unwrap(), 24);
    let cases = [
        (
            "dnssec ok",
            Request {
                dnssec_ok: true,
                ..Request::new(question())
            },
            false,
        ),
        (
            "client subnet",
            Request {
                client_subnet: Some(subnet),
                ..Request::new(question())
            },
            false,
        ),
        ("validating", Request::new(question()), true),
    ];
    for (case, request, validating) in cases {
        seen.lock().unwrap().clear();
        let outcome = UpstreamClient::new()
            .with_dnssec(validating)
            .resolve(&request, &upstream.upstream())
            .await;
        match outcome {
            Ok(reply) => assert_eq!(reply.rcode(), Rcode::FORMERR, "{case}"),
            Err(error) => assert_eq!(error.label(), "edns_refused", "{case}"),
        }
        assert_eq!(*seen.lock().unwrap(), [true], "{case}");
    }

    seen.lock().unwrap().clear();
    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("the plain retry answers");
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(
        *seen.lock().unwrap(),
        [true, false],
        "the control falls back"
    );
}

/// A datagram server that refuses the OPT record with FORMERR and no record of its own. A query
/// without the record gets an answer, or `plain_code` where that is not NOERROR. It notes
/// whether each query carried the record.
async fn refusing_opt(plain_code: Rcode) -> (FakeUpstream, Arc<std::sync::Mutex<Vec<bool>>>) {
    let upstream = FakeUpstream::bind().await;
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&seen);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            recorder.lock().unwrap().push(query.edns.is_some());
            let mut reply = match query.edns.is_some() {
                true => {
                    let mut reply = Message::response_to(&query, 512).into_owned();
                    reply.set_rcode(Rcode::FORMERR);
                    reply
                }
                false => answer_with(&query, REAL),
            };
            if query.edns.is_none() && plain_code != Rcode::NOERROR {
                reply.answers.clear();
                reply.set_rcode(plain_code);
            }
            reply.edns = None;
            let _ = socket.send_to(&encode(&reply), from).await;
        }
    });
    (upstream, seen)
}

/// The second question to a server that refused the OPT record and answered without it goes
/// without the record at once: one round trip, not two. The control, a client with no table,
/// pays both again. Break: let `marked` return what it was given, and the second question
/// carries the record.
#[tokio::test]
async fn a_server_that_refused_the_opt_record_is_asked_plainly_the_next_time() {
    let (upstream, seen) = refusing_opt(Rcode::NOERROR).await;
    let marks = Arc::new(EdnsMarks::default());
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    for _ in 0..2 {
        client
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("the plain query answers");
    }
    assert_eq!(*seen.lock().unwrap(), [true, false, false]);
    assert!(marks.refuses(
        &Destination::Address(upstream.address),
        UpstreamProtocol::Udp,
        std::time::Instant::now()
    ));

    seen.lock().unwrap().clear();
    let forgetful = UpstreamClient::new();
    forgetful
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        [true, false],
        "no table, both round trips"
    );
}

/// A mark never takes the OPT record from a request that needs it: one with DO, one with a
/// client subnet option, or any of a validating client. The control, a plain request, goes
/// without it. Break: drop the `edns_required` test from `marked`, and the DO query goes plain.
#[tokio::test]
async fn a_mark_never_takes_the_record_from_a_request_that_needs_it() {
    let (upstream, seen) = refusing_opt(Rcode::NOERROR).await;
    let marks = Arc::new(EdnsMarks::default());
    marks.mark(
        &Destination::Address(upstream.address),
        UpstreamProtocol::Udp,
        std::time::Instant::now(),
    );
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    let subnet = dns_proto::ClientSubnet::new("192.0.2.0".parse().unwrap(), 24);
    let needing = [
        (
            Request {
                dnssec_ok: true,
                ..Request::new(question())
            },
            false,
        ),
        (
            Request {
                client_subnet: Some(subnet),
                ..Request::new(question())
            },
            false,
        ),
        (Request::new(question()), true),
    ];
    for (request, validating) in needing {
        seen.lock().unwrap().clear();
        let _ = client
            .clone()
            .with_dnssec(validating)
            .resolve(&request, &upstream.upstream())
            .await;
        assert_eq!(*seen.lock().unwrap(), [true], "{request:?} kept its record");
    }
    seen.lock().unwrap().clear();
    client
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), [false], "the control goes plain");
}

/// No mark without its proof: a validating client never falls back, so it marks nothing, and a
/// server that refuses the plain query too dislikes the question rather than the record.
/// Break: mark whatever the plain query got back, and the second case marks the server.
#[tokio::test]
async fn a_mark_needs_an_answer_without_the_record() {
    let (answering, _) = refusing_opt(Rcode::NOERROR).await;
    let marks = Arc::new(EdnsMarks::default());
    let validating = UpstreamClient::new()
        .with_dnssec(true)
        .with_edns_marks(Arc::clone(&marks));
    let refused = validating
        .resolve(&Request::new(question()), &answering.upstream())
        .await
        .expect_err("a refusal of EDNS is a failed attempt here");
    assert_eq!(refused.label(), "edns_refused");
    let now = std::time::Instant::now;
    assert!(!marks.refuses(
        &Destination::Address(answering.address),
        UpstreamProtocol::Udp,
        now()
    ));

    let (failing, seen) = refusing_opt(Rcode::FORMERR).await;
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    let _ = client
        .resolve(&Request::new(question()), &failing.upstream())
        .await;
    assert_eq!(*seen.lock().unwrap(), [true, false]);
    assert!(!marks.refuses(
        &Destination::Address(failing.address),
        UpstreamProtocol::Udp,
        now()
    ));
}

/// A query that a mark sent without the OPT record refused nothing of it, so its FORMERR gets
/// no retry: one query, not two. Break: say the datagram carried what the sending of the
/// exchange carried, before the mark, and the plain question goes twice.
#[tokio::test]
async fn a_refusal_of_a_query_without_the_record_gets_no_retry() {
    let (failing, seen) = refusing_opt(Rcode::FORMERR).await;
    let marks = Arc::new(EdnsMarks::default());
    marks.mark(
        &Destination::Address(failing.address),
        UpstreamProtocol::Udp,
        std::time::Instant::now(),
    );
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    let refused = client
        .resolve(&Request::new(question()), &failing.upstream())
        .await
        .expect("the refusal is the reply");
    assert_eq!(refused.rcode(), Rcode::FORMERR);
    assert_eq!(*seen.lock().unwrap(), [false]);
}

/// Two requests to one server that refuses the OPT record, in a fixed order. The first goes
/// with the record, and its refusal waits. The second gets its refusal, answers without the
/// record and marks the server, and only then does the refusal of the first come back. The
/// first still sends its retry without the record and gets the answer, because its own query
/// carried one. Reading the mark again after the reply said it had not. Break: read whether the
/// leg carried the record from the mark after the reply, as the first version did, and the
/// first request ends with FORMERR.
#[tokio::test]
async fn a_mark_written_while_a_request_waits_leaves_it_its_retry() {
    let upstream = FakeUpstream::bind().await;
    let socket = Arc::clone(&upstream.socket);
    let seen: Arc<std::sync::Mutex<Vec<(String, bool)>>> = Arc::default();
    let recorder = Arc::clone(&seen);
    let held = Arc::new(tokio::sync::Notify::new());
    let holding = Arc::clone(&held);
    let (release, mut released) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut waiting: Option<(Vec<u8>, SocketAddr)> = None;
        loop {
            tokio::select! {
                _ = &mut released, if waiting.is_some() => {
                    let (bytes, from) = waiting.take().unwrap();
                    let _ = socket.send_to(&bytes, from).await;
                }
                read = socket.recv_from(&mut buffer) => {
                    let Ok((len, from)) = read else { return };
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let name = query.questions[0].name.to_string();
                    let carried = query.edns.is_some();
                    recorder.lock().unwrap().push((name.clone(), carried));
                    let mut reply = match carried {
                        true => {
                            let mut reply = Message::response_to(&query, 512).into_owned();
                            reply.set_rcode(Rcode::FORMERR);
                            reply
                        }
                        false => answer_with(&query, REAL),
                    };
                    reply.edns = None;
                    let bytes = encode(&reply);
                    match carried && name.starts_with("first") {
                        true => {
                            waiting = Some((bytes, from));
                            holding.notify_one();
                        }
                        false => {
                            let _ = socket.send_to(&bytes, from).await;
                        }
                    }
                }
            }
        }
    });

    let marks = Arc::new(EdnsMarks::default());
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    let named = |name: &str| {
        Request::new(Question {
            name: Name::from_text(name).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
    };
    let (first, second) = (named("first.example"), named("second.example"));
    let target = upstream.upstream();
    let (waited, ()) = tokio::join!(client.resolve(&first, &target), async {
        held.notified().await;
        client
            .resolve(&second, &target)
            .await
            .expect("the second answers without the record");
        assert!(
            marks.refuses(
                &Destination::Address(upstream.address),
                UpstreamProtocol::Udp,
                std::time::Instant::now()
            ),
            "the second marked the server"
        );
        release.send(()).unwrap();
    });
    let answer = waited.expect("the first answers");
    assert_eq!(answer.rcode(), Rcode::NOERROR, "the first sent its retry");
    let seen = seen.lock().unwrap().clone();
    let seen: Vec<(&str, bool)> = seen
        .iter()
        .map(|(name, carried)| (name.as_str(), *carried))
        .collect();
    assert_eq!(
        seen,
        [
            ("first.example.", true),
            ("second.example.", true),
            ("second.example.", false),
            ("first.example.", false),
        ]
    );
}

/// A server that refused the record over the stream after a truncated datagram is marked over
/// TCP alone. The next datagram still carries the record, and only the stream after it goes
/// without. Break: mark the transport of the first query, and the next datagram goes plain.
#[tokio::test]
async fn a_mark_of_the_stream_leaves_the_datagram_its_record() {
    let (datagram, listener) = crate::scripted::one_port().await;
    let shared = datagram.local_addr().unwrap();
    let over_udp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let over_tcp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let udp_seen = Arc::clone(&over_udp);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            udp_seen.lock().unwrap().push(query.edns.is_some());
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.flags = reply.flags.with_truncated(true);
            let _ = datagram.send_to(&encode(&reply), from).await;
        }
    });
    let tcp_seen = Arc::clone(&over_tcp);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&tcp_seen);
            tokio::spawn(async move {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                seen.lock().unwrap().push(query.edns.is_some());
                let mut reply = match query.edns.is_some() {
                    true => {
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.set_rcode(Rcode::FORMERR);
                        reply
                    }
                    false => answer_with(&query, REAL),
                };
                reply.edns = None;
                let bytes = encode(&reply);
                let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                let _ = stream.write_all(&framed).await;
            });
        }
    });

    let marks = Arc::new(EdnsMarks::default());
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    for _ in 0..2 {
        client
            .resolve(&Request::new(question()), &Upstream::udp([shared]))
            .await
            .expect("the plain stream answers");
    }
    assert_eq!(*over_udp.lock().unwrap(), [true, false, true], "datagrams");
    assert_eq!(*over_tcp.lock().unwrap(), [true, false, false], "streams");
    let now = std::time::Instant::now();
    assert!(marks.refuses(&Destination::Address(shared), UpstreamProtocol::Tcp, now));
    assert!(!marks.refuses(&Destination::Address(shared), UpstreamProtocol::Udp, now));
}

/// A pooled `tcp://` upstream that a mark says refuses the OPT record gets its first query
/// without one, as a datagram upstream does. Break: hand `query_tcp_pooled` the sending that
/// the exchange started with, and not what `marked` made of it, and the query carries the
/// record, which the server refuses.
#[tokio::test]
async fn a_pooled_stream_upstream_marked_as_refusing_opt_gets_no_record() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&seen);
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        loop {
            let mut prefix = [0u8; 2];
            if stream.read_exact(&mut prefix).await.is_err() {
                return;
            }
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();
            let query = Message::parse(&body).unwrap();
            recorder.lock().unwrap().push(query.edns.is_some());
            let mut reply = answer_with(&query, REAL);
            reply.edns = None;
            let bytes = encode(&reply);
            let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
            framed.extend_from_slice(&bytes);
            let _ = stream.write_all(&framed).await;
        }
    });

    let marks = Arc::new(EdnsMarks::default());
    marks.mark(
        &Destination::Address(address),
        UpstreamProtocol::Tcp,
        std::time::Instant::now(),
    );
    let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
    client
        .resolve(&Request::new(question()), &Upstream::tcp([address]))
        .await
        .expect("the server answers a query without the record");

    assert_eq!(
        *seen.lock().unwrap(),
        [false],
        "the first query had a record"
    );
}

/// A mark of the datagram leaves the stream after it its record: the datagram goes without the
/// OPT record, comes back truncated, and the stream carries one. Break: mark the stream from
/// what the mark of the datagram made of the sending, as the first version did, and the stream
/// goes without it too.
#[tokio::test]
async fn a_mark_of_the_datagram_leaves_the_stream_its_record() {
    let (datagram, listener) = crate::scripted::one_port().await;
    let shared = datagram.local_addr().unwrap();
    let over_udp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let over_tcp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let udp_seen = Arc::clone(&over_udp);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            udp_seen.lock().unwrap().push(query.edns.is_some());
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.flags = reply.flags.with_truncated(true);
            let _ = datagram.send_to(&encode(&reply), from).await;
        }
    });
    let tcp_seen = Arc::clone(&over_tcp);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&tcp_seen);
            tokio::spawn(async move {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                seen.lock().unwrap().push(query.edns.is_some());
                let bytes = encode(&answer_with(&query, REAL));
                let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                let _ = stream.write_all(&framed).await;
            });
        }
    });

    let marks = Arc::new(EdnsMarks::default());
    marks.mark(
        &Destination::Address(shared),
        UpstreamProtocol::Udp,
        std::time::Instant::now(),
    );
    UpstreamClient::new()
        .with_edns_marks(marks)
        .resolve(&Request::new(question()), &Upstream::udp([shared]))
        .await
        .expect("the stream answers");
    assert_eq!(*over_udp.lock().unwrap(), [false], "the datagram is marked");
    assert_eq!(*over_tcp.lock().unwrap(), [true], "the stream is not");
}

/// A validating client never drops the OPT record either, whatever the request says. The
/// refusal is a failed attempt, so the caller asks the next server, and the query that went
/// out carried DO and CD.
#[tokio::test]
async fn a_validating_client_reads_a_refusal_of_edns_as_a_failure() {
    let upstream = FakeUpstream::bind().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let flags = Arc::new(std::sync::Mutex::new(None));
    let (counter, seen) = (Arc::clone(&asked), Arc::clone(&flags));
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            let query = Message::parse(&buffer[..len]).unwrap();
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            *seen.lock().unwrap() = Some((dnssec_ok, query.flags.checking_disabled()));
            let mut reply = Message::response_to(&query, 512).into_owned();
            reply.edns = None;
            reply.set_rcode(Rcode::FORMERR);
            let _ = socket.send_to(&encode(&reply), from).await;
        }
    });

    let outcome = UpstreamClient::new()
        .with_dnssec(true)
        .resolve(&Request::new(question()), &upstream.upstream())
        .await;
    assert!(matches!(outcome, Err(UpstreamError::EdnsRefused { .. })));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "no retry without the OPT record"
    );
    assert_eq!(
        *flags.lock().unwrap(),
        Some((true, true)),
        "DO and CD went out"
    );
}

/// A FORMERR carrying an OPT record comes from a resolver that read our
/// OPT record and disliked something else. Asking again without it only
/// wastes a round trip.
#[tokio::test]
async fn a_formerr_carrying_opt_is_not_asked_again() {
    let upstream = FakeUpstream::bind().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let socket = Arc::clone(&upstream.socket);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            let query = Message::parse(&buffer[..len]).unwrap();
            // `response_to` keeps an OPT record, which is the difference.
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::FORMERR);
            assert!(reply.edns.is_some());
            let _ = socket.send_to(&encode(&reply), from).await;
        }
    });

    let answer = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect("FORMERR is an answer");

    assert_eq!(answer.rcode(), Rcode::FORMERR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "an EDNS-aware FORMERR was retried"
    );
}

/// Advertising more than a datagram read returns invites an answer whose
/// tail the kernel discards. That arrives as a parse failure and then as a
/// timeout, with no TC bit to trigger the stream fallback.
#[test]
fn the_advertised_payload_never_exceeds_what_we_read() {
    let ceiling = u16::try_from(MAX_DATAGRAM).unwrap();
    for asked in [0u16, 128, 512, 1232, 4096, 8192, u16::MAX] {
        let client = UpstreamClient::new().with_payload_size(asked);
        let advertised = client.payload_size();
        assert!(
            advertised <= ceiling,
            "advertised {advertised} but only read {ceiling}"
        );
        assert!(
            advertised >= Edns::MIN_PAYLOAD_SIZE,
            "advertised {advertised}, below the 512 floor"
        );
    }
    // And an ordinary value is left alone.
    assert_eq!(
        UpstreamClient::new().with_payload_size(1232).payload_size(),
        1232
    );
}

/// Sockets are a bounded resource, so a query past the ceiling is refused
/// rather than queued. A queue here is memory a client chooses the size of.
#[tokio::test]
async fn the_socket_budget_refuses_rather_than_queues() {
    let upstream = FakeUpstream::bind().await;
    // Nothing answers, so the first query holds its socket for its timeout.
    let client = UpstreamClient::new()
        .with_max_sockets(1)
        .with_timeout(Duration::from_millis(300));

    let held = tokio::spawn({
        let client = client.clone();
        let upstream = upstream.upstream();
        // A clone shares the budget, which is the property under test.
        async move { client.resolve(&Request::new(question()), &upstream).await }
    });
    // Give the first query time to take the only permit.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let refused = client
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect_err("the budget is spent");
    assert_eq!(refused.label(), "no_sockets_left", "got {refused}");

    // And the permit comes back when the first query gives up.
    let _ = held.await;
    let after = client
        .with_timeout(Duration::from_millis(50))
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect_err("still nobody answering");
    assert_eq!(after.label(), "timeout", "the permit leaked: {after}");
}

/// An upstream that never answers must not hold the query forever.
#[tokio::test]
async fn silence_ends_at_the_timeout() {
    let upstream = FakeUpstream::bind().await;
    // Nothing spawned: the socket exists and never replies.

    let client = UpstreamClient::new().with_timeout(Duration::from_millis(50));
    let error = client
        .resolve(&Request::new(question()), &upstream.upstream())
        .await
        .expect_err("silence is not an answer");

    assert_eq!(error.label(), "timeout", "got {error}");
}

/// A client built without the encrypted transports refuses an encrypted upstream at once,
/// rather than waiting for a timeout.
#[tokio::test]
async fn a_client_without_transports_refuses_an_encrypted_upstream() {
    for protocol in [
        UpstreamProtocol::Tls,
        UpstreamProtocol::Https,
        UpstreamProtocol::Quic,
        UpstreamProtocol::Http3,
    ] {
        let name = rustls::pki_types::ServerName::try_from("one.one.one.one").unwrap();
        let address: std::net::SocketAddr = "1.1.1.1:853".parse().unwrap();
        let path = || tadoru_core::UrlPath::parse("/dns-query").unwrap();
        let upstream = match protocol {
            UpstreamProtocol::Tls => Upstream::tls(name, [address]),
            UpstreamProtocol::Https => Upstream::https(name, path(), [address]),
            UpstreamProtocol::Http3 => Upstream::http3(name, path(), [address]),
            _ => Upstream::quic(name, [address]),
        };
        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream)
            .await
            .expect_err("this client has no encrypted transports");
        assert_eq!(error.label(), "no_transport");
    }
}

#[tokio::test]
async fn an_upstream_with_no_addresses_is_refused() {
    let upstream = Upstream::udp([]);
    let error = UpstreamClient::new()
        .resolve(&Request::new(question()), &upstream)
        .await
        .expect_err("nowhere to send it");
    assert_eq!(error.label(), "no_addresses");
}

/// Two clients must not produce the same identifier sequence. This does not
/// prove unpredictability, which no test can: the guarantee comes from
/// naming the operating system's generator as the source.
#[test]
fn identifiers_differ_between_queries() {
    let ids: std::collections::HashSet<u16> = (0..64).map(|_| transaction_id()).collect();
    assert!(
        ids.len() > 40,
        "only {} distinct identifiers in 64",
        ids.len()
    );
}

/// A port already in use is retried, and the bind lands on the one left.
#[tokio::test]
async fn a_port_in_use_is_retried() {
    let held = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let other = if taken == u16::MAX {
        taken - 1
    } else {
        taken + 1
    };
    let (low, high) = (taken.min(other), taken.max(other));
    let mut excluded = Vec::new();
    if low > 1024 {
        excluded.push(1024..=low - 1);
    }
    if high < u16::MAX {
        excluded.push(high + 1..=u16::MAX);
    }
    let ports = PortSet::excluding(&excluded).unwrap();
    let target: SocketAddr = "192.0.2.53:53".parse().unwrap();
    for _ in 0..20 {
        // `other` can be in use by something else on this machine, which is the error path.
        if let Ok(socket) = bind_ephemeral(
            target,
            Local {
                ports: Some(&ports),
                sources: &[],
            },
        )
        .await
        {
            assert_eq!(socket.local_addr().unwrap().port(), other);
        }
    }
}

/// The source addresses of the outbound network.
mod sources {
    use super::*;

    /// A loopback address the kernel does not choose by itself where the machine holds one,
    /// which Linux does for the whole of 127.0.0.0/8. Elsewhere 127.0.0.1, and the test then
    /// proves less.
    fn second_loopback() -> IpAddr {
        let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        match std::net::UdpSocket::bind((second, 0)) {
            Ok(_) => second,
            Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }

    /// A datagram server on `at` that answers every query and reports where each came from.
    async fn recording(at: IpAddr) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<IpAddr>) {
        let socket = UdpSocket::bind((at, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                let _ = seen.send(from.ip());
                let _ = socket
                    .send_to(&encode(&answer_with(&query, REAL)), from)
                    .await;
            }
        });
        (address, heard)
    }

    async fn asked(client: &UpstreamClient, target: SocketAddr) -> Exchange {
        client
            .exchange(
                Ask {
                    request: &Request::new(question()),
                    protocol: UpstreamProtocol::Udp,
                    address: &UpstreamAddress::plain(target),
                    deadline: Instant::now() + Duration::from_secs(2),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::Escalate,
                },
                Allowance::FULL,
            )
            .await
    }

    #[tokio::test]
    async fn a_named_address_is_used() {
        let source = second_loopback();
        let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let client = UpstreamClient::new().with_sources(&[source]);
        assert!(asked(&client, target).await.reply.is_ok());
        assert_eq!(heard.recv().await, Some(source));
    }

    /// One address of each family: each destination is reached from the address of its own.
    #[tokio::test]
    async fn both_families_are_bound() {
        let four = second_loopback();
        let six = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let client = UpstreamClient::new().with_sources(&[four, six]);
        let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        assert!(asked(&client, target).await.reply.is_ok());
        assert_eq!(heard.recv().await, Some(four));
        let (target, mut heard) = recording(six).await;
        assert!(asked(&client, target).await.reply.is_ok());
        assert_eq!(heard.recv().await, Some(six));
    }

    /// A list of IPv4 alone says nothing about IPv6, so an IPv6 server is still reached.
    #[tokio::test]
    async fn a_family_with_no_entry_is_left_to_the_kernel() {
        let client = UpstreamClient::new().with_sources(&[second_loopback()]);
        let (target, mut heard) = recording(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
        assert!(asked(&client, target).await.reply.is_ok());
        assert_eq!(heard.recv().await, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    /// An address the machine does not hold, which is an interface gone down while the server
    /// ran, falls back to the kernel's choice rather than failing the query. 192.0.2.1 is a
    /// documentation address, which no machine holds.
    #[tokio::test]
    async fn a_bind_that_fails_at_send_time_falls_back() {
        let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        for client in [
            UpstreamClient::new().with_sources(&[gone]),
            UpstreamClient::new()
                .with_sources(&[gone])
                .with_excluded_ports(std::slice::from_ref(&(1..=1023))),
        ] {
            assert!(asked(&client, target).await.reply.is_ok());
            assert_eq!(heard.recv().await, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        }
    }

    /// A truncated reply sends the query again over TCP, and the connection binds the same
    /// address.
    #[tokio::test]
    async fn tcp_binds_too() {
        let source = second_loopback();
        let (datagram, listener) = crate::scripted::one_port().await;
        let shared = datagram.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.flags = reply.flags.with_truncated(true);
            datagram.send_to(&encode(&reply), from).await.unwrap();
        });
        let connected = tokio::spawn(async move {
            let (mut stream, peer) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();
            let query = Message::parse(&body).unwrap();
            let reply = encode(&answer_with(&query, REAL));
            let length = u16::try_from(reply.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).await.unwrap();
            stream.write_all(&reply).await.unwrap();
            peer.ip()
        });
        let client = UpstreamClient::new().with_sources(&[source]);
        let exchange = asked(&client, shared).await;
        assert_eq!(
            exchange.reply.expect("the stream answers").answers[0].rdata,
            RData::A(REAL.into())
        );
        assert_eq!(connected.await.unwrap(), source);
    }

    /// Two addresses over two hundred picks, each between a third and two thirds. That is a
    /// spread rather than a proof of randomness, and it catches a picker that returns the
    /// first.
    #[test]
    fn every_named_address_of_a_family_is_used() {
        let one = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let two = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let six = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let target = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 53));
        let picks = (0..200)
            .filter(|_| pick_source(target, &[one, six, two]) == one)
            .count();
        assert!((67..=133).contains(&picks), "{picks} of 200 from the first");
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 53));
        assert_eq!(
            pick_source(v6, &[one, two]),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
    }
}

/// An encrypted query carries the name in the case the caller wrote, though the client
/// randomizes the case. An answer in another case is no mismatch, and nothing goes to the
/// plain TCP port: the peer accepts one connection, the TLS one.
#[tokio::test]
async fn an_encrypted_query_keeps_its_case_and_never_reaches_plain_tcp() {
    use crate::dot::tests::{NAME, peer, read_frame, write_frame};

    let mut peer = peer(NAME).await;
    let client = UpstreamClient::new()
        .with_case_randomisation(true)
        .with_encrypted(Encrypted::new(
            &TlsClients::new(peer.roots.clone()).unwrap(),
        ));
    let upstream = Upstream::tls(
        peer.address.server_name().cloned().unwrap(),
        [peer.address.socket()],
    );
    // 26 letters, so a random case that comes out all lower case is one chance in 2^26.
    let asked = Question {
        name: Name::parse(b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let serving = async {
        let mut stream = peer.streams.recv().await.unwrap();
        let frame = read_frame(&mut stream).await.unwrap();
        let query = Message::parse(&frame).unwrap().into_owned();
        let exact = query.questions[0].name.eq_exact(&asked.name);
        let mut reply = Vec::new();
        answer_with(&query, REAL).write(&mut reply).unwrap();
        // The server writes the question back in upper case.
        let span = dns_proto::Header::LEN..dns_proto::Header::LEN + asked.name.wire_len();
        reply[span.clone()].make_ascii_uppercase();
        write_frame(&mut stream, &reply).await;
        (stream, exact)
    };
    let request = Request::new(asked.clone());
    let (answer, (_stream, exact)) = tokio::join!(client.resolve(&request, &upstream), serving);
    assert_eq!(
        peer.accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a query reached the plain TCP port"
    );
    assert!(exact, "the name went out in another case");
    assert_eq!(answer.unwrap().answers[0].rdata, RData::A(REAL.into()));
}

/// A query to a DoH upstream goes out with ID 0 and gets its answer, with the `Age` of the
/// HTTP answer taken off each lifetime.
#[tokio::test]
async fn a_doh_answer_loses_its_age() {
    use crate::doh::tests::{Close, Reply, Seen, server};

    let aged: Reply = std::sync::Arc::new(|seen: &Seen| {
        let query = Message::parse(&seen.body).unwrap();
        assert_eq!(query.id, 0, "the ID went out other than 0");
        let mut reply = Vec::new();
        answer_with(&query, REAL).write(&mut reply).unwrap();
        http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::AGE, "100")
            .body(http_body_util::Full::new(bytes::Bytes::from(reply)))
            .unwrap()
    });
    let server = server(&[b"h2"], aged, Close::Never).await;
    let client = UpstreamClient::new().with_encrypted(Encrypted::new(
        &TlsClients::new(server.roots.clone()).unwrap(),
    ));
    let upstream = Upstream::https(
        server.address.server_name().cloned().unwrap(),
        tadoru_core::UrlPath::parse(server.address.path().unwrap()).unwrap(),
        [server.address.socket()],
    );
    let answer = client
        .resolve(&Request::new(question()), &upstream)
        .await
        .unwrap();
    assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
    assert_eq!(answer.answers[0].ttl.seconds(), 200);
}

/// A query to a DoQ upstream goes out with ID 0 on a stream and gets its answer. Its
/// connection opens on the endpoint that `Encrypted` owns, which every protocol over QUIC
/// shares. Break: give `Doq` endpoints of its own in `Encrypted::new`.
#[tokio::test]
async fn a_doq_query_gets_its_answer() {
    use crate::doq::tests::{NAME, framed, serve_with, server};

    let mut server = server(None).await;
    let encrypted = Encrypted::new(&TlsClients::new(server.roots.clone()).unwrap());
    assert_eq!(encrypted.endpoints.v4(), None);
    let client = UpstreamClient::new().with_encrypted(encrypted.clone());
    let upstream = Upstream::quic(
        rustls::pki_types::ServerName::try_from(NAME).unwrap(),
        [server.socket],
    );
    let serving = async {
        let connection = server.connections.recv().await.unwrap();
        serve_with(&connection, |query| {
            let query = Message::parse(query).unwrap();
            let mut reply = Vec::new();
            answer_with(&query, REAL).write(&mut reply).unwrap();
            framed(&reply)
        })
        .await
    };
    let request = Request::new(question());
    let (answer, seen) = tokio::join!(client.resolve(&request, &upstream), serving);
    assert_eq!(seen[..2], [0, 0], "the ID went out other than 0");
    assert_eq!(answer.unwrap().answers[0].rdata, RData::A(REAL.into()));
    assert!(
        encrypted.endpoints.v4().is_some(),
        "the connection did not open on the endpoint of Encrypted"
    );
}

/// The roots that trust both test servers.
fn both(one: &crate::dot::tests::Peer, two: &crate::dot::tests::Peer) -> rustls::RootCertStore {
    let mut roots = one.roots.clone();
    roots.roots.extend(two.roots.roots.iter().cloned());
    roots
}

/// With a budget of one, an open DoT connection holds the place: a query on it takes none,
/// and a connect to a second upstream is refused.
#[tokio::test]
async fn an_open_connection_holds_its_place_in_the_budget() {
    let (first, to_first) = crate::dot::tests::answering().await;
    let (second, to_second) = crate::dot::tests::answering().await;
    let client = UpstreamClient::new()
        .with_max_sockets(1)
        .with_encrypted(Encrypted::new(
            &TlsClients::new(both(&first, &second)).unwrap(),
        ));
    let request = Request::new(question());
    for _ in 0..2 {
        assert!(client.resolve(&request, &to_first).await.is_ok());
    }
    let refused = client.resolve(&request, &to_second).await.unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");
    assert_eq!(first.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(second.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// The budget is one value for the run. A connection opened by the client of one revision
/// stays open for the client of the next, which reuses it, and its place still counts.
#[tokio::test]
async fn the_budget_and_the_connections_outlive_a_revision() {
    let (first, to_first) = crate::dot::tests::answering().await;
    let (second, to_second) = crate::dot::tests::answering().await;
    let encrypted = Encrypted::new(&TlsClients::new(both(&first, &second)).unwrap());
    let budget = crate::SocketBudget::new(1);
    let request = Request::new(question());
    let before = UpstreamClient::new()
        .with_budget(budget.clone())
        .with_encrypted(encrypted.clone());
    assert!(before.resolve(&request, &to_first).await.is_ok());
    drop(before);

    let after = UpstreamClient::new()
        .with_budget(budget)
        .with_encrypted(encrypted);
    assert!(after.resolve(&request, &to_first).await.is_ok());
    let refused = after.resolve(&request, &to_second).await.unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");
    assert_eq!(first.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A DoQ endpoint holds one place in the budget, so with a budget of one a plain query waits
/// for no socket and fails with `NoSocketsLeft`.
#[tokio::test]
async fn a_doq_endpoint_holds_its_place_in_the_budget() {
    use crate::doq::tests::{NAME, framed, serve_with, server};

    let mut server = server(None).await;
    let client = UpstreamClient::new()
        .with_max_sockets(1)
        .with_encrypted(Encrypted::new(
            &TlsClients::new(server.roots.clone()).unwrap(),
        ));
    let upstream = Upstream::quic(
        rustls::pki_types::ServerName::try_from(NAME).unwrap(),
        [server.socket],
    );
    let serving = async {
        let connection = server.connections.recv().await.unwrap();
        serve_with(&connection, |query| {
            let query = Message::parse(query).unwrap();
            let mut reply = Vec::new();
            answer_with(&query, REAL).write(&mut reply).unwrap();
            framed(&reply)
        })
        .await;
        connection
    };
    let request = Request::new(question());
    let (answer, _connection) = tokio::join!(client.resolve(&request, &upstream), serving);
    assert!(answer.is_ok());
    let plain = Upstream::udp(["127.0.0.1:9".parse().unwrap()]);
    let refused = client.resolve(&request, &plain).await.unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");
}

/// The DNAME shape of a referral from an upstream: the DNAME above the name, the CNAME it
/// implies, and a delegation of the target. It is no answer to a question for a DNAME, and the
/// attempt fails as a referral.
#[tokio::test]
async fn a_dname_referral_from_an_upstream_is_refused() {
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| {
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(Rcode::NOERROR);
        let ttl = Ttl::new(300).unwrap();
        reply.answers.push(Record::new(
            name(b"\x03com\x00"),
            Class::IN,
            ttl,
            RData::Dname(name(b"\x05other\x00")),
        ));
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            ttl,
            RData::Cname(name(b"\x07example\x05other\x00")),
        ));
        reply.authorities.push(Record::new(
            name(b"\x05other\x00"),
            Class::IN,
            ttl,
            RData::Ns(name(b"\x03ns1\x05other\x00")),
        ));
        Some(encode(&reply))
    });

    let mut asking_for_dname = question();
    asking_for_dname.qtype = RecordType::DNAME;
    let error = UpstreamClient::new()
        .resolve(&Request::new(asking_for_dname), &upstream.upstream())
        .await
        .expect_err("a delegation of the target is not an answer");
    assert_eq!(error.label(), "referral", "got {error}");
}

/// `is_referral` on hand-written replies: which record answers a question, by the end of its
/// alias chain.
mod referrals {
    use super::super::is_referral;
    use dns_proto::{
        Class, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Ttl,
    };

    fn named(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn rr(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(named(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
    }

    fn cname(owner: &str, target: &str) -> Record<'static> {
        rr(owner, RData::Cname(named(target)))
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        rr(owner, RData::Dname(named(target)))
    }

    fn a(owner: &str) -> Record<'static> {
        rr(owner, RData::A([192, 0, 2, 1].into()))
    }

    fn ns(owner: &str) -> Record<'static> {
        rr(owner, RData::Ns(named("ns1.example.org")))
    }

    fn soa(owner: &str) -> Record<'static> {
        rr(
            owner,
            RData::Soa(dns_proto::Soa {
                mname: named("ns1.example.org"),
                rname: named("hostmaster.example.org"),
                serial: dns_proto::Serial::new(1),
                refresh: 7200,
                retry: 3600,
                expire: 604_800,
                minimum: 3600,
            }),
        )
    }

    fn rrsig(owner: &str, covered: RecordType) -> Record<'static> {
        rr(
            owner,
            RData::Rrsig(dns_proto::Rrsig::new(
                covered,
                dns_proto::Algorithm::ECDSAP256SHA256,
                3,
                300,
                2,
                1,
                7,
                named("example.com"),
                vec![0x5A; 64],
            )),
        )
    }

    /// A record of `qtype` at `owner`, or an address for a type no record has.
    fn of_type(owner: &str, qtype: RecordType) -> Record<'static> {
        match qtype {
            RecordType::DNAME => dname(owner, "decoy.example"),
            RecordType::RRSIG => rrsig(owner, RecordType::A),
            RecordType::CNAME => cname(owner, "decoy.example"),
            RecordType::AAAA => rr(owner, RData::Aaaa(std::net::Ipv6Addr::LOCALHOST)),
            _ => a(owner),
        }
    }

    fn reply(
        qname: &str,
        qtype: RecordType,
        rcode: Rcode,
        answers: Vec<Record<'static>>,
        authorities: Vec<Record<'static>>,
    ) -> Message<'static> {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: named(qname),
                qtype,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.set_rcode(rcode);
        reply.answers = answers;
        reply.authorities = authorities;
        reply
    }

    fn referral(qname: &str, qtype: RecordType, answers: Vec<Record<'static>>) -> bool {
        let reply = reply(
            qname,
            qtype,
            Rcode::NOERROR,
            answers,
            vec![ns("sub.example.net")],
        );
        is_referral(&reply, &reply.questions[0])
    }

    /// The DNAME above the name is a link of the chain, not the answer to a question for a
    /// DNAME, and the target is delegated (RFC 6672 section 3.2). The first version found a
    /// record of type DNAME in the section and called it an answer. Its control has a DNAME
    /// at the end of the chain.
    #[test]
    fn a_dname_question_below_a_dname_with_a_delegation_is_a_referral() {
        let chain = vec![
            dname("old.example.com", "sub.example.net"),
            cname("www.old.example.com", "www.sub.example.net"),
        ];
        assert!(referral(
            "www.old.example.com",
            RecordType::DNAME,
            chain.clone()
        ));

        let mut answered = chain;
        answered.push(dname("www.sub.example.net", "elsewhere.example.org"));
        assert!(!referral(
            "www.old.example.com",
            RecordType::DNAME,
            answered
        ));
    }

    /// A question for a DNAME at its owner is answered by it: a DNAME never rewrites its owner
    /// (RFC 6672 section 2.3).
    #[test]
    fn a_dname_question_at_the_owner_is_an_answer() {
        let answers = vec![dname("old.example.com", "sub.example.net")];
        assert!(!referral("old.example.com", RecordType::DNAME, answers));
    }

    /// The signature over the DNAME above the name answers no question for signatures.
    #[test]
    fn an_rrsig_question_below_a_signed_dname_with_a_delegation_is_a_referral() {
        let answers = vec![
            dname("old.example.com", "sub.example.net"),
            rrsig("old.example.com", RecordType::DNAME),
            cname("www.old.example.com", "www.sub.example.net"),
        ];
        assert!(referral("www.old.example.com", RecordType::RRSIG, answers));
    }

    /// A record of the type asked for at a name the chain never reaches answers nothing. The
    /// first version took it, and the delegation of the target passed as the answer.
    #[test]
    fn a_record_of_the_type_off_the_chain_answers_nothing() {
        let answers = vec![
            cname("www.example.com", "www.sub.example.net"),
            a("x.example.com"),
        ];
        assert!(referral("www.example.com", RecordType::A, answers.clone()));

        let mut reached = answers;
        reached.push(a("www.sub.example.net"));
        assert!(!referral("www.example.com", RecordType::A, reached));
    }

    /// A question for a CNAME is answered by the alias at its own name, whether a DNAME made
    /// it or not, and by no alias at another name.
    #[test]
    fn a_cname_question_is_answered_by_the_alias_at_its_name() {
        let ordinary = vec![cname("www.example.com", "www.sub.example.net")];
        assert!(!referral("www.example.com", RecordType::CNAME, ordinary));
        let implied = vec![
            dname("old.example.com", "sub.example.net"),
            cname("www.old.example.com", "www.sub.example.net"),
        ];
        assert!(!referral("www.old.example.com", RecordType::CNAME, implied));
        let elsewhere = vec![cname("x.example.com", "www.sub.example.net")];
        assert!(referral("www.example.com", RecordType::CNAME, elsewhere));
    }

    /// An ANY question below a DNAME goes on to the target, because the CNAME the DNAME implies
    /// is not what it asks for (RFC 6672 section 3.2). The target is delegated, so the reply is
    /// a referral. An ordinary CNAME at the name answers the same question.
    #[test]
    fn an_any_question_below_a_dname_with_a_delegation_is_a_referral() {
        let implied = vec![
            dname("old.example.com", "sub.example.net"),
            cname("www.old.example.com", "www.sub.example.net"),
        ];
        assert!(referral("www.old.example.com", RecordType::ANY, implied));
        let ordinary = vec![cname("www.old.example.com", "www.sub.example.net")];
        assert!(!referral("www.old.example.com", RecordType::ANY, ordinary));
    }

    /// MAILA takes the ordinary rule, so an address at the name is no answer to it. ANY is the
    /// only type that any record answers.
    #[test]
    fn a_maila_question_takes_the_ordinary_rule() {
        for qtype in [RecordType::new(253), RecordType::new(254)] {
            assert!(
                referral("www.example.com", qtype, vec![a("www.example.com")]),
                "{qtype}"
            );
        }
        assert!(!referral(
            "www.example.com",
            RecordType::ANY,
            vec![a("www.example.com")]
        ));
    }

    /// Two aliases of one name with two targets are a referral beside a delegation, in both
    /// orders, although one target holds the answer. The first reader of the chain followed the
    /// first alias in the section.
    #[test]
    fn two_aliases_of_one_name_with_a_delegation_are_a_referral_in_both_orders() {
        let one = cname("www.example.com", "a.example.com");
        let other = cname("www.example.com", "b.example.com");
        for (first, second) in [(&one, &other), (&other, &one)] {
            let answers = vec![first.clone(), second.clone(), a("a.example.com")];
            assert!(referral("www.example.com", RecordType::A, answers));
        }
    }

    /// A DNAME with no CNAME beside it is a link on its own (RFC 6672 section 5.3.1), so an
    /// answer at its target is an answer, and none there is a referral. The first version
    /// ended the chain at the asked name, and refused the answer. Found by review.
    #[test]
    fn a_dname_without_its_cname_leads_to_the_answer() {
        let bare = vec![dname("old.example.com", "sub.example.net")];
        assert!(referral("www.old.example.com", RecordType::A, bare.clone()));
        let mut answered = bare;
        answered.push(a("www.sub.example.net"));
        assert!(!referral("www.old.example.com", RecordType::A, answered));
    }

    /// Only records of the question's class count. A CNAME of another class does not divert
    /// the chain from the answer, and a record of another class at the end does not answer.
    /// The first version read every class. Found by review.
    #[test]
    fn only_the_class_of_the_question_counts() {
        let chaos = |owner: &str, rdata| {
            Record::new(named(owner), Class::CH, Ttl::new(300).unwrap(), rdata)
        };
        let answered = vec![
            a("www.example.com"),
            chaos(
                "www.example.com",
                RData::Cname(named("www.sub.example.net")),
            ),
        ];
        assert!(!referral("www.example.com", RecordType::A, answered));
        let other = vec![
            cname("www.example.com", "www.sub.example.net"),
            chaos("www.sub.example.net", RData::A([192, 0, 2, 1].into())),
        ];
        assert!(referral("www.example.com", RecordType::A, other));
    }

    /// The SOA and the NS set of the authority section count only in the question's class. A
    /// forged SOA of another class does not make a referral an answer, and an NS set of another
    /// class does not make a referral of a reply with no delegation. Found by review.
    #[test]
    fn the_authority_section_counts_only_in_the_class_of_the_question() {
        let chaos =
            |record: Record<'static>| Record::new(record.name, Class::CH, record.ttl, record.rdata);
        let unanswered = || vec![dname("old.example.com", "sub.example.net")];
        let read = |authorities: Vec<Record<'static>>| {
            let reply = reply(
                "www.old.example.com",
                RecordType::A,
                Rcode::NOERROR,
                unanswered(),
                authorities,
            );
            is_referral(&reply, &reply.questions[0])
        };
        assert!(read(vec![ns("sub.example.net"), chaos(soa("example.net"))]));
        assert!(!read(vec![ns("sub.example.net"), soa("example.net")]));
        assert!(!read(vec![chaos(ns("sub.example.net"))]));
        assert!(read(vec![ns("sub.example.net")]));
    }

    /// A chain past the bound of aliases proves nothing, so it is no referral, with the answer
    /// at its end or without it. The first version read it as a loop. Found by review.
    #[test]
    fn a_chain_past_the_bound_is_no_referral() {
        let chain: Vec<Record<'static>> = (0..17)
            .map(|hop| {
                cname(
                    &format!("h{hop}.example.com"),
                    &format!("h{}.example.com", hop + 1),
                )
            })
            .collect();
        assert!(!referral("h0.example.com", RecordType::A, chain.clone()));
        let mut answered = chain;
        answered.push(a("h17.example.com"));
        assert!(!referral("h0.example.com", RecordType::A, answered));
        let looped = vec![
            cname("h0.example.com", "h1.example.com"),
            cname("h1.example.com", "h0.example.com"),
        ];
        assert!(referral("h0.example.com", RecordType::A, looped));
    }

    /// Every chain shape, every type, every authority section and both response codes.
    ///
    /// The end of each chain is written by hand from RFC 1034 section 4.3.2 step 3a and RFC
    /// 6672 section 3.2, not read from `ChainEnd`. Three properties hold:
    ///
    /// - A reply with an SOA, without an NS set, or with NXDOMAIN is never a referral.
    /// - A record of the type at a name other than the end changes nothing.
    /// - A record of the type at the end answers, and changes every referral into an answer.
    #[test]
    fn every_chain_and_type_reads_by_the_end_of_its_chain() {
        const Q: &str = "www.old.example.com";
        const PLAIN: &str = "t1.example.net";
        const IMPLIED: &str = "www.sub.example.net";
        const SECOND: &str = "t2.example.org";
        // The links: `true` for a CNAME a DNAME explains, `false` for an ordinary one. A
        // second link is always ordinary.
        let shapes: [&[bool]; 5] = [&[], &[false], &[true], &[false, false], &[true, false]];
        let types = [
            RecordType::A,
            RecordType::AAAA,
            RecordType::DNAME,
            RecordType::RRSIG,
            RecordType::CNAME,
            RecordType::ANY,
            RecordType::new(251),
            RecordType::new(252),
            RecordType::new(253),
            RecordType::new(254),
        ];
        let only_query = |qtype: RecordType| qtype.is_query_only() && qtype != RecordType::ANY;
        let mut changed = 0;
        for shape in shapes {
            let mut chain = Vec::new();
            let mut walked = vec![Q];
            for (hop, &implied) in shape.iter().enumerate() {
                let target = match (hop, implied) {
                    (0, true) => IMPLIED,
                    (0, false) => PLAIN,
                    _ => SECOND,
                };
                if implied {
                    chain.push(dname("old.example.com", "sub.example.net"));
                }
                chain.push(cname(walked[hop], target));
                walked.push(target);
            }
            for qtype in types {
                // Where the chain ends, and whether the chain alone already answers.
                let (end, answered) = match qtype {
                    RecordType::CNAME => (Q, !shape.is_empty()),
                    RecordType::ANY => match shape {
                        [] => (Q, false),
                        [false, ..] => (Q, true),
                        [true] => (IMPLIED, false),
                        _ => (IMPLIED, true),
                    },
                    _ => (walked[walked.len() - 1], false),
                };
                let decoy = match qtype {
                    RecordType::ANY | RecordType::CNAME => RecordType::A,
                    other => other,
                };
                let answer = match qtype {
                    RecordType::ANY => RecordType::A,
                    other => other,
                };
                let read =
                    |answers: &[Record<'static>], authorities: Vec<Record<'static>>, rcode| {
                        let reply = reply(Q, qtype, rcode, answers.to_vec(), authorities);
                        is_referral(&reply, &reply.questions[0])
                    };
                let delegated = || vec![ns("sub.example.net")];
                let case = format!("{qtype} after {shape:?}");

                for (authorities, rcode) in [
                    (vec![], Rcode::NOERROR),
                    (
                        vec![ns("sub.example.net"), soa("example.net")],
                        Rcode::NOERROR,
                    ),
                    (delegated(), Rcode::NXDOMAIN),
                ] {
                    assert!(!read(&chain, authorities, rcode), "{case}");
                }

                let base = read(&chain, delegated(), Rcode::NOERROR);
                assert_eq!(base, !answered, "{case}");
                let decoys = ["old.example.com", "x.example.com"]
                    .into_iter()
                    .chain(walked.iter().copied().filter(|walked| *walked != end));
                for at in decoys {
                    let mut with = chain.clone();
                    with.push(of_type(at, decoy));
                    assert_eq!(
                        read(&with, delegated(), Rcode::NOERROR),
                        base,
                        "{case}, decoy at {at}"
                    );
                }

                let mut with = chain.clone();
                with.push(of_type(end, answer));
                let reached = read(&with, delegated(), Rcode::NOERROR);
                assert_eq!(reached, only_query(qtype), "{case}, answer at {end}");
                if base && !reached {
                    changed += 1;
                }
            }
        }
        assert!(changed > 20, "{changed}");
    }
}

/// A peer that is a name fails each protocol with `Unrouted` naming it, before anything is
/// taken: no query of the allowance, none of the budget of the resolution, no socket and no
/// pool slot. The socket budget holds no place at all, so a socket or a pool connect taken
/// before the check would fail with `no_sockets_left` instead. The budget of the resolution has
/// one query left, which a loopback upstream asked after it still takes. Breaks: take the
/// allowance before `direct` in `attempt` (the count is 1, the budget spent 1); check after the
/// socket budget (the label is `no_sockets_left`).
#[tokio::test]
async fn a_named_peer_fails_closed_before_anything_is_taken() {
    let peer = crate::dot::tests::peer(crate::dot::tests::NAME).await;
    let client = UpstreamClient::new()
        .with_max_sockets(0)
        .with_timeout(Duration::from_millis(300))
        .with_encrypted(Encrypted::new(
            &TlsClients::new(peer.roots.clone()).unwrap(),
        ));
    let budget = Budget::new(1);
    let request = Request::new(question());
    for (protocol, per_query) in [
        (UpstreamProtocol::Udp, false),
        (UpstreamProtocol::Tcp, false),
        (UpstreamProtocol::Tcp, true),
        (UpstreamProtocol::Tls, false),
        (UpstreamProtocol::Https, false),
        (UpstreamProtocol::Quic, false),
        (UpstreamProtocol::Http3, false),
    ] {
        let mut upstream = Upstream::named(protocol, "dns.invalid", 853);
        if per_query {
            upstream = upstream.per_query();
        }
        let sends = Sends::within(Allowance::FULL).spending(&budget);
        let exchange = client
            .resolve_within(
                &request,
                &upstream,
                Instant::now() + client.timeout(),
                &sends,
            )
            .await;
        let case = format!("{protocol:?}, per query {per_query}");
        match &exchange.reply {
            Err(UpstreamError::Unrouted { address }) => {
                assert_eq!(address.to_string(), "dns.invalid:853", "{case}");
            }
            other => panic!("{case}: {other:?}"),
        }
        assert_eq!(exchange.queries, 0, "{case}");
        assert_eq!(exchange.used.total(), 0, "{case}");
        assert_eq!(sends.count(), 0, "{case}");
        assert_eq!(budget.spent(), 0, "{case}");
    }
    let upstream = FakeUpstream::bind().await;
    upstream.answer_once(|query| Some(good_answer(&query)));
    let open = UpstreamClient::new().with_timeout(Duration::from_secs(2));
    let sends = Sends::within(Allowance::FULL).spending(&budget);
    let exchange = open
        .resolve_within(
            &request,
            &Upstream::udp([upstream.address]),
            Instant::now() + open.timeout(),
            &sends,
        )
        .await;
    assert!(exchange.reply.is_ok(), "{:?}", exchange.reply);
    assert_eq!(budget.spent(), 1);
}

/// The checks of a reply and of a send name a peer that is a name as it is, so a named peer
/// that reaches a transport in a later task fails with its own name and not an address made
/// up for it: an unparsable reply, one that is not ours, a case mismatch and a truncation over
/// a stream, a refusal of EDNS, both bounds of a resend, and a query too long to pad. Break:
/// build the error of any of them from a socket address, and it no longer names
/// `dns.invalid:853`.
#[test]
fn the_checks_of_a_reply_name_a_named_peer() {
    let peer = crate::upstream::named("dns.invalid", 853);
    let request = Request::new(question());
    let outbound = request.question.name.clone();
    let plain = Sending {
        payload_size: 1232,
        edns: false,
        dnssec: false,
        recursion: Recursion::Desired,
    };
    let query = with_name(&request, &outbound).to_query(7, plain);
    let mut wire = Vec::new();
    answer_with(&query, REAL).write(&mut wire).unwrap();
    let mut truncated = answer_with(&query, REAL);
    truncated.flags = truncated.flags.with_truncated(true);
    let mut cut = Vec::new();
    truncated.write(&mut cut).unwrap();
    let mut other = wire.clone();
    other[0] ^= 0xff;
    let names = |error: UpstreamError| {
        let shown = error.to_string();
        assert!(shown.contains("dns.invalid:853"), "{shown}");
        error.label()
    };
    let read = |bytes: Vec<u8>| stream_reply(bytes, 7, &request, &outbound, false, &peer);
    assert_eq!(names(read(vec![0; 3]).unwrap_err()), "unparsable");
    assert_eq!(names(read(other).unwrap_err()), "unparsable");
    assert_eq!(names(read(cut).unwrap_err()), "truncated_over_stream");
    let mut upper = Vec::new();
    let shouted = Name::from_text("EXAMPLE.com.").unwrap();
    answer_with(&with_name(&request, &shouted).to_query(7, plain), REAL)
        .write(&mut upper)
        .unwrap();
    let mismatch = stream_reply(upper, 7, &request, &outbound, true, &peer);
    assert_eq!(names(mismatch.unwrap_err()), "case_mismatch");
    let mut formerr = Message::response_to(&query, 1232).into_owned();
    formerr.set_rcode(Rcode::FORMERR);
    let validating = Sending {
        edns: true,
        dnssec: true,
        ..plain
    };
    let refused = refused_by(Ok(formerr), validating, &peer);
    assert_eq!(names(refused.unwrap_err()), "edns_refused");
    let spent = Allowance::FULL.after(
        Used::one(UpstreamProtocol::Tls)
            .and(Used::one(UpstreamProtocol::Tls))
            .and(Used::one(UpstreamProtocol::Tls)),
    );
    let address = Sends::within(spent);
    let lost = address.take_resend(UpstreamProtocol::Tls, &peer);
    assert_eq!(names(lost.err().unwrap()), "connection_lost");
    let none = Budget::new(0);
    let resolution = Sends::within(Allowance::FULL).spending(&none);
    let bounded = resolution.take_resend(UpstreamProtocol::Tls, &peer);
    assert_eq!(names(bounded.err().unwrap()), "bounded");
    // A query whose questions alone pass the 65,535 octets of a message cannot be padded.
    let mut huge = query.clone();
    huge.questions = (0..1200)
        .map(|n| Question {
            name: Name::from_text(&format!("{n:0>63}.example.com.")).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
        .collect();
    match padded_query(&huge, &peer) {
        Err(error @ UpstreamError::Unparsable { .. }) => {
            let UpstreamError::Unparsable { address, .. } = &error else {
                unreachable!("matched above");
            };
            assert_eq!(*address, peer);
            assert_eq!(names(error), "unparsable");
        }
        other => panic!("{:?}", other.map(|body| body.len())),
    }
}
