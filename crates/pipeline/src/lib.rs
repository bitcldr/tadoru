//! The transport-neutral request pipeline: query bytes in, response bytes out.
//!
//! Every transport calls [`DnsService::handle`]. The transport reads bytes from
//! a socket and writes bytes back. It decides nothing about DNS. Everything that
//! decides what a query means lives here.
//!
//! The stages run as plain sequential code inside `handle`: decode, policy,
//! route, answer, finalize. They are not a chain of handler objects.
//!
//! A later phase adds work to a stage rather than a layer to a stack. Phase 02
//! puts the cache and the forwarder in `route`. Phase 04 puts blocking in
//! `policy`.
//!
//! See `docs/01-wire-format-and-transports/07-request-pipeline.md`.

pub mod telemetry;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use metrics::{counter, histogram};

use dns_proto::{
    Class, MAX_MESSAGE_LEN, Message, MessageKind, Name, Opcode, RData, Rcode, Record, RecordType,
    Ttl,
};

/// How the query reached us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
}

impl Transport {
    /// The name this transport carries in a metric label and a log line.
    ///
    /// A fixed string rather than `Debug`, because a metric label that changes
    /// when someone renames a variant breaks every dashboard built on it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
        }
    }

    /// True when one message must fit one datagram.
    ///
    /// Only plain UDP is limited this way. The others carry a length prefix or a
    /// stream, so a large answer is delivered rather than truncated. That is why
    /// DNS over QUIC counts as a stream here despite riding on datagrams.
    pub const fn is_datagram(self) -> bool {
        matches!(self, Self::Udp)
    }
}

/// What a transport knows about a query before anything parses it.
#[derive(Debug, Clone, Copy)]
pub struct QueryContext {
    pub client: SocketAddr,
    pub transport: Transport,
    /// The largest UDP response this server will send, before the peer's own
    /// limit is taken into account. Ignored on a stream transport.
    pub max_udp_payload: u16,
    pub received_at: Instant,
}

/// What the transport must do with the buffer after `handle` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// Bytes were written. Send them.
    Answered,
    /// Nothing was written. Send nothing.
    ///
    /// Silence is the only safe answer to a packet we cannot read, because a
    /// reply to a forged source address makes this server an amplifier.
    Drop,
}

/// The pipeline.
///
/// Cheap to clone, so every transport worker holds its own copy. It holds only
/// settings today. When it gains real state, such as a cache handle or a
/// configuration snapshot, that state goes behind an `Arc` and this stays cheap.
#[derive(Debug, Clone, Copy)]
pub struct DnsService {
    deadline: Duration,
}

impl Default for DnsService {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsService {
    /// How long one query gets before the server gives up and answers SERVFAIL.
    ///
    /// A client that waits longer than this has usually given up already, so
    /// work past the deadline helps nobody and holds resources.
    pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(4);

    pub fn new() -> Self {
        Self {
            deadline: Self::DEFAULT_DEADLINE,
        }
    }

    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Answer one query.
    ///
    /// Writes the response into `out` and returns [`Response::Answered`], or
    /// writes nothing and returns [`Response::Drop`].
    pub async fn handle(&self, query: &[u8], ctx: QueryContext, out: &mut Vec<u8>) -> Response {
        let transport = ctx.transport.label();

        // Decode. A packet we cannot read gets no reply at all.
        let Ok(request) = Message::parse(query) else {
            counter!(telemetry::MALFORMED, "transport" => transport).increment(1);
            return Response::Drop;
        };

        // A response is not a question. Answering one starts a loop between two
        // servers, so drop it.
        if request.flags.kind() == MessageKind::Response {
            counter!(telemetry::MALFORMED, "transport" => transport).increment(1);
            return Response::Drop;
        }

        counter!(
            telemetry::QUERIES,
            "transport" => transport,
            "opcode" => request.flags.opcode().to_string(),
        )
        .increment(1);

        let budget = self.budget(&request, &ctx);

        // Policy and routing. Both are stubs in phase 01.
        let answer = match tokio::time::timeout(self.deadline, self.route(&request, &ctx)).await {
            Ok(answer) => answer,
            Err(_) => Answer::code(Rcode::SERVFAIL),
        };

        let mut response = Message::response_to(&request, ctx.max_udp_payload);
        response.set_rcode(answer.rcode);
        response.answers = answer.records;
        response.flags = response.flags.with_authoritative(answer.authoritative);

        // Finalize. A message we cannot serialize is a bug on our side, so the
        // client gets SERVFAIL rather than silence.
        let outcome = match response.write_within(out, budget) {
            Ok(truncated) => {
                if truncated {
                    counter!(telemetry::TRUNCATED).increment(1);
                }
                Response::Answered
            }
            Err(_) => Self::write_failure(&request, ctx, out, budget),
        };

        if outcome == Response::Answered {
            counter!(
                telemetry::RESPONSES,
                "transport" => transport,
                "rcode" => response.rcode().to_string(),
            )
            .increment(1);
        }

        // Measured from the moment the transport received the datagram, so the
        // number covers everything the client waited for, not only our own work.
        histogram!(telemetry::QUERY_DURATION, "transport" => transport)
            .record(ctx.received_at.elapsed().as_secs_f64());

        outcome
    }

    /// The largest response this query can receive.
    ///
    /// On UDP the peer's advertised EDNS size and our own limit both apply. A
    /// peer that did not ask for EDNS is held to the original 512 bytes. On a
    /// stream transport the only limit is what the wire can express.
    fn budget(&self, request: &Message<'_>, ctx: &QueryContext) -> usize {
        if ctx.transport.is_datagram() {
            usize::from(request.effective_payload_size(ctx.max_udp_payload))
        } else {
            MAX_MESSAGE_LEN
        }
    }

    /// Decide what the answer is.
    ///
    /// Phase 01 answers from two compiled-in names so the transports have
    /// something to prove themselves against: `example.test`, which holds one
    /// address, and `big.example.test`, whose answer is too large for a UDP
    /// datagram. Phase 02 puts the cache and the forwarder here; phase 04 puts
    /// the zone lookup here.
    async fn route<'a>(&self, request: &Message<'a>, _ctx: &QueryContext) -> Answer<'a> {
        // Exactly one question. Every major server refuses anything else,
        // because the response format cannot express two answers cleanly.
        if request.questions.len() != 1 {
            return Answer::code(Rcode::FORMERR);
        }
        if request.flags.opcode() != Opcode::QUERY {
            return Answer::code(Rcode::NOTIMP);
        }

        let question = &request.questions[0];

        // The one place query detail is logged, and it sits at trace level. At a
        // hundred thousand queries a second, a line per query is a denial of
        // service this server performs on itself. The span opened by the
        // transport carries the client and the transport onto this event.
        tracing::trace!(name = %question.name, qtype = %question.qtype, "routing");

        if question.qclass != Class::IN {
            return Answer::code(Rcode::NOTIMP);
        }

        let (Some(name), Some(big)) = (test_zone_name(), big_zone_name()) else {
            return Answer::code(Rcode::SERVFAIL);
        };
        // A name, not a measurement: whether the answer fits is the writer's
        // business, not this function's.
        let is_big_name = question.name == big;
        if question.name != name && !is_big_name {
            return Answer::code(Rcode::NXDOMAIN);
        }

        if question.qtype != RecordType::A {
            // The name exists but holds no record of this type. That is NOERROR
            // with no answers, not NXDOMAIN.
            return Answer::authoritative(Vec::new());
        }

        if is_big_name {
            return Answer::authoritative(big_answer(big));
        }

        Answer::authoritative(vec![Record {
            name,
            class: Class::IN,
            ttl: Ttl::new(300).unwrap_or(Ttl::ZERO),
            rdata: RData::A([127, 0, 0, 1].into()),
        }])
    }

    /// Answer SERVFAIL when the real response cannot be written.
    ///
    /// The failure is written inside the same budget as any other answer. It
    /// carries no records, but it does echo the question section, and a query
    /// with many questions has a question section that does not fit. Writing it
    /// unbounded put a datagram on the wire larger than the client asked for,
    /// and made this server amplify by the size of the questions it echoed. A
    /// fuzzer found it: nine questions in 345 bytes came back as 586 against a
    /// budget of 512.
    ///
    /// When even the failure does not fit, silence is all that is left. The
    /// client asked for an answer it cannot receive.
    fn write_failure(
        request: &Message<'_>,
        ctx: QueryContext,
        out: &mut Vec<u8>,
        budget: usize,
    ) -> Response {
        out.clear();
        let mut response = Message::response_to(request, ctx.max_udp_payload);
        response.set_rcode(Rcode::SERVFAIL);
        match response.write_within(out, budget) {
            Ok(_) => Response::Answered,
            Err(_) => {
                out.clear();
                Response::Drop
            }
        }
    }
}

/// What the routing stage decided, before it becomes a message.
struct Answer<'a> {
    rcode: Rcode,
    records: Vec<Record<'a>>,
    authoritative: bool,
}

impl<'a> Answer<'a> {
    fn code(rcode: Rcode) -> Self {
        Self {
            rcode,
            records: Vec::new(),
            authoritative: false,
        }
    }

    fn authoritative(records: Vec<Record<'a>>) -> Self {
        Self {
            rcode: Rcode::NOERROR,
            records,
            authoritative: true,
        }
    }
}

/// The name this phase answers for: `example.test`.
///
/// Built by parsing its wire form, because `Name` has no way to be built from
/// text yet. Phase 09 needs that for zone files and will add it.
fn test_zone_name() -> Option<Name<'static>> {
    const WIRE: &[u8] = b"\x07example\x04test\x00";
    Name::parse(WIRE, 0).ok().map(|(name, _)| name.into_owned())
}

/// A name whose answer does not fit a UDP datagram: `big.example.test`.
///
/// The phase has to show a truncated answer on the wire, and one A record
/// cannot do it: at about fifty bytes it is far inside the 512 byte floor that
/// RFC 6891 section 6.2.5 sets. So this name exists purely to be too large.
///
/// Phase 02 replaces the whole routing stub with a cache and a forwarder, and
/// this goes with it.
fn big_zone_name() -> Option<Name<'static>> {
    const WIRE: &[u8] = b"\x03big\x07example\x04test\x00";
    Name::parse(WIRE, 0).ok().map(|(name, _)| name.into_owned())
}

/// How many addresses `big.example.test` holds.
///
/// Each record costs sixteen bytes once its owner name is a pointer, so this is
/// about two kilobytes: over the 1232 byte default, and well over the 512 byte
/// floor. One name, one type, one class, so it is a single record set, and the
/// writer drops a set whole rather than in part.
const BIG_ANSWER_RECORDS: u8 = 120;

/// The addresses of `big.example.test`, all in 10.0.0.0/24.
fn big_answer(owner: Name<'static>) -> Vec<Record<'static>> {
    (1..=BIG_ANSWER_RECORDS)
        .map(|last| Record {
            name: owner.clone(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap_or(Ttl::ZERO),
            rdata: RData::A([10, 0, 0, last].into()),
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Edns;

    fn context(transport: Transport) -> QueryContext {
        QueryContext {
            client: "192.0.2.1:53535".parse().expect("valid address"),
            transport,
            max_udp_payload: Edns::DEFAULT_PAYLOAD_SIZE,
            received_at: Instant::now(),
        }
    }

    fn query_for(name: &[u8], qtype: RecordType) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&qtype.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes
    }

    /// A query carrying an OPT record that advertises `payload`.
    ///
    /// Without one the peer is held to 512 bytes, so a test that means to
    /// exercise a larger budget has to send this.
    fn query_with_edns(name: &[u8], qtype: RecordType, payload: u16) -> Vec<u8> {
        let mut bytes = query_for(name, qtype);
        bytes[10..12].copy_from_slice(&1u16.to_be_bytes()); // arcount
        bytes.push(0); // root owner name
        bytes.extend_from_slice(&41u16.to_be_bytes()); // OPT
        bytes.extend_from_slice(&payload.to_be_bytes()); // the advertised size
        bytes.extend_from_slice(&0u32.to_be_bytes()); // version, flags
        bytes.extend_from_slice(&0u16.to_be_bytes()); // no options
        bytes
    }

    async fn answer(query: &[u8], transport: Transport) -> (Response, Vec<u8>) {
        answer_within(query, transport, Edns::DEFAULT_PAYLOAD_SIZE).await
    }

    /// Answer with `server_limit` as what this server is willing to send over
    /// UDP, which is the other half of the budget.
    async fn answer_within(
        query: &[u8],
        transport: Transport,
        server_limit: u16,
    ) -> (Response, Vec<u8>) {
        let mut out = Vec::new();
        let ctx = QueryContext {
            max_udp_payload: server_limit,
            ..context(transport)
        };
        let response = DnsService::new().handle(query, ctx, &mut out).await;
        (response, out)
    }

    /// A label is written once and read by every dashboard built on it, so it
    /// cannot follow a variant name that someone renames later.
    #[test]
    fn every_transport_has_a_stable_label() {
        assert_eq!(Transport::Udp.label(), "udp");
        assert_eq!(Transport::Tcp.label(), "tcp");
        assert_eq!(Transport::Tls.label(), "tls");
        assert_eq!(Transport::Https.label(), "https");
        assert_eq!(Transport::Quic.label(), "quic");
    }

    /// A query with many questions gets FORMERR, and the response echoes every
    /// question it was sent. That echo can be larger than the budget, and the
    /// failure path used to write it unbounded: a datagram bigger than the
    /// client asked for, and this server amplifying by the size of the question
    /// section. The `pipeline` fuzz target found it in seconds.
    #[tokio::test]
    async fn a_failure_answer_never_leaves_the_udp_budget() {
        // Twenty questions, each with a name of its own, so the section the
        // response has to echo is larger than the budget even after compression.
        const QUESTIONS: u16 = 20;
        let mut query = vec![0x12, 0x34, 0x01, 0x00];
        query.extend_from_slice(&QUESTIONS.to_be_bytes()); // qdcount
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        for n in 0..QUESTIONS {
            let label = format!("question-number-{n}-padded-out-to-be-long");
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
            query.extend_from_slice(b"\x07example\x04test\x00");
            query.extend_from_slice(&RecordType::A.value().to_be_bytes());
            query.extend_from_slice(&Class::IN.value().to_be_bytes());
        }

        let (response, out) = answer_within(&query, Transport::Udp, 512).await;

        // Whatever it decides, it must not put an oversized datagram on the wire.
        match response {
            Response::Drop => assert!(out.is_empty(), "silence means no bytes"),
            Response::Answered => {
                assert!(out.len() <= 512, "wrote {} bytes into 512", out.len());
                let message = Message::parse(&out).expect("an answer must parse");
                assert_eq!(message.rcode(), Rcode::FORMERR);
            }
        }
    }

    /// The oversized name is the fixture the phase needs to show a truncated
    /// answer on the wire. The budget is the smaller of what the peer asks for
    /// and what this server will send, and a peer that sends no OPT record is
    /// held to 512 bytes, so each of those gets its own case. Without them, a
    /// server that always clamped UDP to 512 would pass.
    #[tokio::test]
    async fn the_oversized_name_truncates_on_every_udp_budget() {
        const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
        let server_limit = Edns::DEFAULT_PAYLOAD_SIZE;

        let cases = [
            (
                "no OPT record, so 512",
                query_for(BIG, RecordType::A),
                512usize,
            ),
            (
                "OPT asking for 512",
                query_with_edns(BIG, RecordType::A, 512),
                512,
            ),
            (
                "OPT asking for the default",
                query_with_edns(BIG, RecordType::A, server_limit),
                usize::from(server_limit),
            ),
            (
                "OPT asking for more than we send",
                query_with_edns(BIG, RecordType::A, 4096),
                usize::from(server_limit),
            ),
        ];

        for (label, query, budget) in cases {
            let (response, out) = answer_within(&query, Transport::Udp, server_limit).await;

            assert_eq!(response, Response::Answered, "{label}");
            assert!(out.len() <= budget, "{label}: wrote {} bytes", out.len());

            let message = Message::parse(&out).expect("a truncated answer still parses");
            assert!(message.flags.truncated(), "{label}: the client must retry");
            assert!(
                message.answers.is_empty(),
                "{label}: one record set is written whole or not at all"
            );
        }
    }

    /// The other side of the same rule: raise both halves of the budget above
    /// the answer and it goes out over UDP whole, with no TC bit. Without this
    /// the truncation cases above would also pass on a server that never
    /// answers anything.
    #[tokio::test]
    async fn the_oversized_name_fits_udp_when_the_budget_is_large_enough() {
        const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
        let query = query_with_edns(BIG, RecordType::A, 4096);

        let (response, out) = answer_within(&query, Transport::Udp, 4096).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).expect("the whole answer parses");
        assert!(
            !message.flags.truncated(),
            "it fits, so nothing was dropped"
        );
        assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
        assert!(
            out.len() > usize::from(Edns::DEFAULT_PAYLOAD_SIZE),
            "the fixture has to exceed the default budget, or it proves nothing"
        );
    }

    /// A stream transport has no datagram limit, so the whole set goes out.
    #[tokio::test]
    async fn the_oversized_name_fits_on_tcp() {
        let query = query_for(b"\x03big\x07example\x04test\x00", RecordType::A);

        let (response, out) = answer(&query, Transport::Tcp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).expect("the whole answer parses");
        assert!(!message.flags.truncated());
        assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
    }

    #[tokio::test]
    async fn answers_the_test_zone() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.id, 0x1234, "the identifier is echoed");
        assert_eq!(message.flags.kind(), MessageKind::Response);
        assert!(message.flags.authoritative());
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.questions, Message::parse(&query).unwrap().questions);
    }

    #[tokio::test]
    async fn an_unknown_name_is_nxdomain() {
        let query = query_for(b"\x07unknown\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NXDOMAIN);
        assert!(message.answers.is_empty());
    }

    /// A name that exists without a record of the asked type is NOERROR with no
    /// answers, not NXDOMAIN. Conflating the two breaks negative caching.
    #[tokio::test]
    async fn a_known_name_without_the_type_is_noerror() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::AAAA);
        let (response, out) = answer(&query, Transport::Udp).await;

        assert_eq!(response, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.answers.is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_packet_gets_silence() {
        for garbage in [
            b"".as_slice(),
            b"\x00",
            b"\xff\xff\xff",
            b"not a dns message",
        ] {
            let (response, out) = answer(garbage, Transport::Udp).await;
            assert_eq!(response, Response::Drop, "input {garbage:?}");
            assert!(out.is_empty(), "input {garbage:?}");
        }
    }

    /// Answering a response starts a loop between two servers.
    #[tokio::test]
    async fn a_response_gets_silence() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[2] |= 0x80; // set QR

        let (response, out) = answer(&query, Transport::Udp).await;
        assert_eq!(response, Response::Drop);
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn an_unsupported_opcode_is_notimp() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[2] |= 0x28; // opcode 5, UPDATE

        let (_, out) = answer(&query, Transport::Udp).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOTIMP);
    }

    /// The response format answers one question. Zero or two both get FORMERR.
    ///
    /// One case does not reach this rule. A header that claims zero questions
    /// while the question bytes are still present is a malformed packet, because
    /// the parser accounts for every byte. That packet is dropped, not
    /// answered.
    #[tokio::test]
    async fn a_query_without_exactly_one_question_is_formerr() {
        // No questions at all: a bare header.
        let empty = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let (response, out) = answer(&empty, Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);

        // Two questions, both present and counted.
        let mut two = query_for(b"\x07example\x04test\x00", RecordType::A);
        two[5] = 0x02;
        two.extend_from_slice(b"\x07example\x04test\x00");
        two.extend_from_slice(&RecordType::AAAA.value().to_be_bytes());
        two.extend_from_slice(&Class::IN.value().to_be_bytes());

        let (response, out) = answer(&two, Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);
    }

    /// A header that lies about its counts is malformed, so it gets silence.
    #[tokio::test]
    async fn a_lying_question_count_gets_silence() {
        let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
        query[5] = 0x00; // claims no questions, but the bytes are still there

        let (response, out) = answer(&query, Transport::Udp).await;
        assert_eq!(response, Response::Drop);
        assert!(out.is_empty());
    }

    /// The response must never reflect flags the client set. AA, RA, and AD are
    /// ours to decide.
    #[tokio::test]
    async fn the_response_does_not_reflect_client_flags() {
        let mut query = query_for(b"\x07unknown\x04test\x00", RecordType::A);
        query[2] |= 0x04; // AA
        query[3] |= 0xA0; // RA and AD

        let (_, out) = answer(&query, Transport::Udp).await;
        let message = Message::parse(&out).unwrap();
        assert!(
            !message.flags.authoritative(),
            "AA is ours, and this is NXDOMAIN"
        );
        assert!(!message.flags.recursion_available());
        assert!(!message.flags.authentic_data());
    }

    /// A stream transport is not held to the EDNS payload size, so the same
    /// query yields the same answer with a much larger budget.
    #[tokio::test]
    async fn a_stream_transport_uses_the_whole_message_limit() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        let (response, out) = answer(&query, Transport::Tcp).await;

        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().answers.len(), 1);
    }

    #[tokio::test]
    async fn every_prefix_of_a_valid_query_is_safe() {
        let query = query_for(b"\x07example\x04test\x00", RecordType::A);
        for len in 0..query.len() {
            let mut out = Vec::new();
            let _ = DnsService::new()
                .handle(&query[..len], context(Transport::Udp), &mut out)
                .await;
        }
    }
}
