//! Send a query to an upstream resolver and bring back the answer.
//!
//! This is the first code in the server that trusts bytes from a machine we did
//! not choose. The parser in phase 01 assumes every packet is hostile; the job
//! here is to decide which hostile packet is pretending to be the answer we
//! asked for.
//!
//! See `docs/02-forwarder-and-cache/01-upstream-client.md`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use dns_proto::{Message, MessageKind, Opcode, Question};
use metrics::{counter, histogram};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::error::UpstreamError;
use crate::telemetry::{
    TCP_FALLBACKS, UPSTREAM_ANSWERS, UPSTREAM_DURATION, UPSTREAM_FAILURES, UPSTREAM_MISMATCHES,
    UPSTREAM_QUERIES,
};
use crate::upstream::{Upstream, UpstreamAddress, UpstreamProtocol};

/// The largest reply we will read from a datagram.
///
/// A reply longer than this had its tail cut off by the kernel, which the
/// parser will reject. The EDNS payload size we advertise is smaller, so a
/// well-behaved upstream never reaches this.
const MAX_DATAGRAM: usize = 4096;

/// Sends queries and decides which replies are answers.
///
/// Concrete, not a trait: there is one implementation, and ADR-006 says a trait
/// waits for the second.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamClient {
    timeout: Duration,
}

impl Default for UpstreamClient {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamClient {
    /// How long one attempt waits before giving up.
    ///
    /// The whole resolution gets 3 seconds inside the pipeline's 4
    /// (`docs/02-forwarder-and-cache/01-upstream-client.md`), so one attempt
    /// gets less than that or a single dead upstream spends the budget.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

    pub const fn new() -> Self {
        Self {
            timeout: Self::DEFAULT_TIMEOUT,
        }
    }

    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How long one attempt waits. `resolution` reads it to give an attempt
    /// the smaller of this and what is left of the whole deadline.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Ask one upstream one question, within this client's own timeout.
    ///
    /// The answer owns its bytes, because the read buffer dies when this
    /// returns.
    pub async fn resolve(
        &self,
        question: &Question<'_>,
        upstream: &Upstream,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_until(question, upstream, Instant::now() + self.timeout)
            .await
    }

    /// Ask one upstream one question, finishing by `deadline`.
    ///
    /// The deadline covers the **whole** attempt, including a fallback from a
    /// truncated datagram to a stream. Giving each transport its own timeout
    /// would let one attempt take both of them: a truncated reply arriving late
    /// followed by a stalled stream is otherwise two timeouts long.
    pub async fn resolve_until(
        &self,
        question: &Question<'_>,
        upstream: &Upstream,
        deadline: Instant,
    ) -> Result<Message<'static>, UpstreamError> {
        if !upstream.protocol.is_supported() {
            return Err(UpstreamError::unsupported(upstream.protocol));
        }
        let address = upstream
            .addresses
            .first()
            .ok_or(UpstreamError::NoAddresses)?;

        let protocol = upstream.protocol.label();
        let started = std::time::Instant::now();
        let outcome = self.attempt(question, upstream, address, deadline).await;

        counter!(UPSTREAM_QUERIES, "protocol" => protocol).increment(1);
        match &outcome {
            Ok(_) => {
                counter!(UPSTREAM_ANSWERS, "protocol" => protocol).increment(1);
                histogram!(UPSTREAM_DURATION, "protocol" => protocol)
                    .record(started.elapsed().as_secs_f64());
            }
            Err(error) => {
                counter!(UPSTREAM_FAILURES, "protocol" => protocol, "reason" => error.label())
                    .increment(1);
            }
        }
        outcome
    }

    async fn attempt(
        &self,
        question: &Question<'_>,
        upstream: &Upstream,
        address: &UpstreamAddress,
        deadline: Instant,
    ) -> Result<Message<'static>, UpstreamError> {
        match upstream.protocol {
            UpstreamProtocol::Udp => {
                let answer = self.query_udp(question, address, deadline).await?;
                if !answer.flags.truncated() {
                    return Ok(answer);
                }
                // The answer did not fit a datagram (RFC 1035 section 4.2.1).
                // RFC 1123 section 6.1.3.2 says to ask again over TCP, and an
                // answer we cannot read is no answer, so we treat that as a
                // rule. The truncated reply is discarded rather than returned:
                // it is an instruction to ask again, not a partial answer.
                counter!(TCP_FALLBACKS).increment(1);
                self.query_tcp(question, address, deadline).await
            }
            UpstreamProtocol::Tcp => self.query_tcp(question, address, deadline).await,
            other => Err(UpstreamError::unsupported(other)),
        }
    }

    async fn query_udp(
        &self,
        question: &Question<'_>,
        address: &UpstreamAddress,
        deadline: Instant,
    ) -> Result<Message<'static>, UpstreamError> {
        let target = address.socket;
        let socket = bind_ephemeral(target).await?;

        // Connecting a datagram socket makes the kernel drop anything that did
        // not come from this peer, before it reaches the matching below. That
        // is the reply source address check from RFC 5452 section 9.1, done by
        // the operating system.
        socket
            .connect(target)
            .await
            .map_err(|source| socket_error(target, source))?;

        let id = transaction_id();
        let query = Message::query(id, Opcode::QUERY, question.clone().into_owned());
        let mut wire = Vec::new();
        query
            .write(&mut wire)
            .map_err(|source| UpstreamError::Unparsable {
                address: target,
                source,
            })?;
        socket
            .send(&wire)
            .await
            .map_err(|source| socket_error(target, source))?;

        // A reply that does not match is discarded and the wait continues. It
        // is an attempt at spoofing, not an answer, so it must not end the
        // wait or the attacker only has to be fast rather than right. The
        // deadline does not restart, so a flood of mismatches costs the
        // attempt its budget and no more.
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                () = &mut sleep => return Err(UpstreamError::TimedOut { address: target }),
                read = socket.recv(&mut buffer) => {
                    let len = read.map_err(|source| socket_error(target, source))?;
                    let Ok(reply) = Message::parse(&buffer[..len]) else {
                        // Not a message at all. Keep waiting for one.
                        counter!(UPSTREAM_MISMATCHES).increment(1);
                        continue;
                    };
                    if !answers(&reply, id, question) {
                        counter!(UPSTREAM_MISMATCHES).increment(1);
                        continue;
                    }
                    return Ok(reply.into_owned());
                }
            }
        }
    }
}

impl UpstreamClient {
    /// Ask over a stream, where the only size limit is what the length prefix
    /// can express.
    ///
    /// A connection per query, closed when it returns. RFC 7766 section 6.2.1
    /// recommends reuse, and phase 08 builds the pool that DNS over TLS needs
    /// anyway. Building it here, where TCP is the uncommon path, would be
    /// building it twice.
    async fn query_tcp(
        &self,
        question: &Question<'_>,
        address: &UpstreamAddress,
        deadline: Instant,
    ) -> Result<Message<'static>, UpstreamError> {
        let target = address.socket;
        let id = transaction_id();
        let query = Message::query(id, Opcode::QUERY, question.clone().into_owned());
        let mut body = Vec::new();
        query
            .write(&mut body)
            .map_err(|source| UpstreamError::Unparsable {
                address: target,
                source,
            })?;
        let length = u16::try_from(body.len()).map_err(|_| UpstreamError::Unparsable {
            address: target,
            source: dns_proto::ProtoError::MessageTooLong { len: body.len() },
        })?;

        // The whole exchange shares one timeout. A stream can stall at the
        // connect, at the prefix, or halfway through the body, and a deadline
        // per step would let a slow peer hold us for the sum of them.
        let exchange = async {
            let mut stream = TcpStream::connect(target).await?;

            // The prefix and the body in one write, so they land in one
            // segment (RFC 7766 section 8 recommends this).
            let mut framed = Vec::with_capacity(body.len() + 2);
            framed.extend_from_slice(&length.to_be_bytes());
            framed.extend_from_slice(&body);
            stream.write_all(&framed).await?;

            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await?;
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        };

        let bytes = match tokio::time::timeout_at(deadline, exchange).await {
            Err(_) => return Err(UpstreamError::TimedOut { address: target }),
            Ok(Err(source)) => return Err(socket_error(target, source)),
            Ok(Ok(bytes)) => bytes,
        };

        let reply = Message::parse(&bytes).map_err(|source| UpstreamError::Unparsable {
            address: target,
            source,
        })?;

        // A stream carries one reply from one peer, so a mismatch here is a
        // broken or hostile upstream rather than an injected packet. There is
        // nothing to keep waiting for, so it is an error rather than a discard.
        if !answers(&reply, id, question) {
            return Err(UpstreamError::Unparsable {
                address: target,
                source: dns_proto::ProtoError::TrailingBytes {
                    offset: 0,
                    len: bytes.len(),
                },
            });
        }
        Ok(reply.into_owned())
    }
}

/// Bind a socket for one query, on a port the kernel chooses.
///
/// A socket per query rather than one per upstream, because one socket has one
/// port and RFC 5452 section 9.2 asks for queries to be spread over many. It
/// also means a late reply to a finished query arrives at a closed port instead
/// of at the matching logic.
async fn bind_ephemeral(target: SocketAddr) -> Result<UdpSocket, UpstreamError> {
    let any: SocketAddr = match target {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    UdpSocket::bind(any)
        .await
        .map_err(|source| socket_error(target, source))
}

/// A transaction identifier that an off-path attacker cannot guess.
///
/// RFC 5452 section 9.2 requires this to be unpredictable. A counter, or a
/// generator seeded once at startup, hands an attacker the one value they need.
///
/// `rand::rng` is a ChaCha stream cipher seeded from the operating system and
/// reseeded periodically. That is a cryptographically strong generator, and it
/// is the right one here rather than reading the operating system on every
/// query: `OsRng` costs a system call per identifier, and its API is fallible,
/// so using it would put a panic on the path that answers queries. The strength
/// is the same; the cost and the failure mode are not.
fn transaction_id() -> u16 {
    rand::Rng::random(&mut rand::rng())
}

/// Is this reply an answer to the query we sent?
///
/// The rules are RFC 5452 section 9.1, less the two the socket already
/// enforced: the source address and the destination port, which `connect` gave
/// us. What is left is the identifier, the question, and the two header fields
/// that say this is a response to the question we asked.
fn answers(reply: &Message<'_>, id: u16, question: &Question<'_>) -> bool {
    reply.id == id
        && reply.flags.kind() == MessageKind::Response
        && reply.flags.opcode() == Opcode::QUERY
        && reply.questions.len() == 1
        && reply.questions[0].qtype == question.qtype
        && reply.questions[0].qclass == question.qclass
        && reply.questions[0].name == question.name
}

fn socket_error(address: SocketAddr, source: std::io::Error) -> UpstreamError {
    UpstreamError::Socket { address, source }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Rcode, Record, RecordType, Ttl};
    use std::sync::Arc;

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
            .resolve(&question(), &upstream.upstream())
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
            .resolve(&question(), &upstream.upstream())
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
                reply.flags =
                    Message::query(reply.id, Opcode::QUERY, query.questions[0].clone()).flags;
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
                .resolve(&question(), &upstream.upstream())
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
            Self::bind_at((Ipv4Addr::LOCALHOST, 0).into(), address).await
        }

        /// Serve one connection on a chosen socket address.
        async fn bind_at(at: SocketAddr, address: [u8; 4]) -> Self {
            let listener = tokio::net::TcpListener::bind(at).await.unwrap();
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
            Upstream {
                protocol: UpstreamProtocol::Tcp,
                addresses: vec![UpstreamAddress::plain(self.address)],
            }
        }
    }

    #[tokio::test]
    async fn a_tcp_upstream_answers() {
        let upstream = FakeStreamUpstream::bind(REAL).await;

        let answer = UpstreamClient::new()
            .resolve(&question(), &upstream.upstream())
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
        // Take a UDP port first, then put the listener on the same number.
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shared = datagram.local_addr().unwrap();
        let _stream = FakeStreamUpstream::bind_at(shared, REAL).await;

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
            .resolve(&question(), &Upstream::udp([shared]))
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

        let upstream = Upstream {
            protocol: UpstreamProtocol::Tcp,
            addresses: vec![UpstreamAddress::plain(address)],
        };
        let error = UpstreamClient::new()
            .resolve(&question(), &upstream)
            .await
            .expect_err("an answer to another question is not our answer");
        assert_eq!(error.label(), "unparsable", "got {error}");
    }

    /// An upstream that never answers must not hold the query forever.
    #[tokio::test]
    async fn silence_ends_at_the_timeout() {
        let upstream = FakeUpstream::bind().await;
        // Nothing spawned: the socket exists and never replies.

        let client = UpstreamClient::new().with_timeout(Duration::from_millis(50));
        let error = client
            .resolve(&question(), &upstream.upstream())
            .await
            .expect_err("silence is not an answer");

        assert_eq!(error.label(), "timeout", "got {error}");
    }

    /// The encrypted protocols parse and configure, and fail loudly rather than
    /// silently doing something else.
    #[tokio::test]
    async fn an_unsupported_protocol_is_refused() {
        for protocol in [
            UpstreamProtocol::Tls,
            UpstreamProtocol::Https,
            UpstreamProtocol::Quic,
        ] {
            let upstream = Upstream {
                protocol,
                addresses: vec![UpstreamAddress::plain("1.1.1.1:853".parse().unwrap())],
            };
            let error = UpstreamClient::new()
                .resolve(&question(), &upstream)
                .await
                .expect_err("phase 08 has not happened");
            assert_eq!(error.label(), "unsupported_protocol");
        }
    }

    #[tokio::test]
    async fn an_upstream_with_no_addresses_is_refused() {
        let upstream = Upstream {
            protocol: UpstreamProtocol::Udp,
            addresses: Vec::new(),
        };
        let error = UpstreamClient::new()
            .resolve(&question(), &upstream)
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
}
