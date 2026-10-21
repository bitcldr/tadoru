# EDNS Padding

Tracked in [#69](https://github.com/bitcldr/tadoru/issues/69).

## What

The server pads each answer it sends over an encrypted transport, so that the size of the answer
tells an observer less about the name. [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830)
defines the padding, as option 12 of EDNS. EDNS is the Extension Mechanisms for DNS, and
[RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) defines it. The size policy comes from
[RFC 8467](https://datatracker.ietf.org/doc/html/rfc8467), and it is called Block-Length Padding.
An answer grows to the next multiple of 468 octets. A query grows to the next multiple of 128
octets.

Three transports are encrypted: DNS over TLS (DoT, feature 01), DNS over HTTPS (DoH, feature 02)
and DNS over QUIC (DoQ, feature 03). TLS is Transport Layer Security
([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)). QUIC is the transport of
[RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000). The server pads its answers on all
three. The encrypted forwarders of feature 04 pad the queries they send. Plain UDP and plain TCP
never carry padding, in either direction.

The padding is written by the message writer of `dns-proto`, as its last act. It never costs a
record, and it never sets the TC (truncated) bit.

## Why

Encryption hides the bytes of a message, and it does not hide their number. An observer on the
path sees the length of each TLS record or QUIC packet. A query for a long name is longer than a
query for a short one. An answer with many addresses is longer than an answer with one. A study
that RFC 8467 cites measures how well these lengths alone identify names. So DoT without padding
still tells a reader much of what the client asked.

Padding rounds every length up to a few fixed sizes. Many names then share one size, and the
observer learns less. The cost is bandwidth: a small answer of 80 octets goes out as 468.

Without this feature, the phone of the phase exit criterion gets encryption with a leak in it.
RFC 9250 section 5.4 also makes padding a requirement for DoQ, not an option.

## Spec

Where this list says that an RFC asks for a thing, the RFC words it as a recommendation rather than
as a must.

### The option (RFC 7830)

- The option code is 12. Its value is the padding octets, and its length can be zero (section 3).
- The option must occur at most once in one OPT record, so at most once in one message
  (section 3).
- The RFC asks for the padding octets to be 0x00 (section 3).
- A receiver must accept padding octets of any value (section 3).

### When a responder pads (RFC 7830)

- A padded message must not exceed the payload size that the requestor advertised in the CLASS
  field of its OPT record (section 4).
- A query with the option gets a padded answer. A responder must pad it, unless the padding
  breaks that limit (section 4).
- A query with an OPT record and no padding option can get a padded answer (section 4).
- A query with no OPT record must not get a padded answer (section 4).
- An implementation must not use the option where the DNS transport is not encrypted (section 6).
  Padding then only adds traffic, and it helps amplification attacks.
- The RFC asks for TLS compression to be off (section 6). Compression changes the length that the
  padding sets.

### The size policy (RFC 8467)

- The padding option must be the last EDNS option applied before a message is sent (section 3).
- The size to pad must be measured without the two-octet length field of TCP (section 3).
- The RFC asks for Block-Length Padding (section 4.1). A client pads a query to the closest
  multiple of 128 octets. A server pads an answer to a multiple of 468 octets.
- A query with the option gets a padded answer, and a server must pad it (section 4.1).
- Maximal-Length Padding and Random-Length Padding are not recommended (sections 4.2.1 and 4.2.2).
- The padding option itself costs 4 octets, even with no padding octets (section 4.1). No padding
  is allowed only where fewer than 4 octets remain (appendix A.1).

### What the transports say

- RFC 9250 section 5.4 requires a DoQ implementation to protect against traffic analysis by
  padding. The QUIC stack can pad its packets. Where it does not, every DoQ query and answer
  must be padded to a small set of fixed sizes. The padding is the option of RFC 7830. The RFC
  asks for the sizes of RFC 8467.
- RFC 8484 section 9 says that a DoH server can add padding where the client asks for it in the
  query. DoH is [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484).
- A DoH server must ignore the UDP payload size of the query (RFC 8484 section 6). DoQ ignores it
  too, and a DoQ message can hold 65535 octets (RFC 9250 section 4.6).
- RFC 7858 section 8 asks client and server to consider padding. Feature 01 left the policy to
  this file.

## Design

### Where the code lives

Padding is a step of the writer in `crates/dns-proto/src/message.rs`. The padding length depends
on the final length of the message, and only the writer knows it. The pipeline adds the client
subnet option and each Extended DNS Error (EDE,
[RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)) to `response.edns` before the write.
It cannot add the padding option in that way. The padding option comes out of the write.

`dns-proto` gains two types and one method:

```rust
/// How the writer pads a message (RFC 8467 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Padding {
    block: NonZeroU16,
    ceiling: u16,
}

impl Padding {
    pub const QUERY_BLOCK: u16 = 128;
    pub const RESPONSE_BLOCK: u16 = 468;

    pub fn new(block: NonZeroU16, ceiling: u16) -> Self;
    /// Blocks of 128 and no ceiling but the message limit.
    pub fn query() -> Self;
    /// Blocks of 468, up to the ceiling that `ceiling` names.
    /// `None` where the query carried no OPT record (RFC 7830 section 4).
    pub fn response_to(query: &Message<'_>, ceiling: Ceiling) -> Option<Self>;
}

/// Where the padding of an answer stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// The payload size that the query advertised (DoT).
    Advertised,
    /// The message limit of 65535 octets (DoH and DoQ).
    MessageLimit,
}

impl Message<'_> {
    pub fn write_within_padded(
        &self,
        out: &mut Vec<u8>,
        limit: usize,
        padding: Padding,
    ) -> Result<Written, ProtoError>;
}
```

`Padding::response_to` mirrors `Message::response_to`, which builds the answer to the same query.
`Written` gains one field, `padded: Padded`. `Edns` gains `with_padding(len)`, which is
`pub(crate)`. A caller outside the crate cannot put a padding option of the wrong length into a
message.

`Padded` says whether the writer padded. For an unpadded message, it names the exit. Every
`Written` carries the field, so `write_within` returns `Padded::NotRequested`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padded {
    /// The caller asked for no padding (`write_within`).
    NotRequested,
    /// The message carries one padding option, at the padded length.
    Yes,
    /// The message has no OPT record (step 3).
    NoOptRecord,
    /// Fewer than 4 octets remain under the ceiling (step 3).
    NoRoom,
    /// Three padded writes missed the padded length (step 5).
    Missed,
    /// The correction of step 5 asked for fewer than zero octets.
    BelowZero,
    /// A padded write passed the 65535 octets of a message (step 5).
    Overflow,
}
```

A `bool` cannot tell the fuzz target which exit the writer took. The three exits of step 5 are
the deviation that this file records.

`Transport` in `crates/core/src/transport.rs` gains `is_encrypted()`, true for `Tls`, `Https` and
`Quic`. It sits beside `is_datagram()` and has the same shape.

No configuration entry, no new dependency, and no new file on disk.

### The writer

`write_within_padded` works in five steps:

1. It removes every padding option from the OPT record. A record never carries two (RFC 7830
   section 3), and the new option goes last (RFC 8467 section 3).
2. It runs the three steps of `write_within` (ADR-055) with that record and `limit`. This step
   decides which records and which EDE options go out, and whether TC is set. It also keeps its
   plan: the sections it wrote whole, and the records it kept of the section it cut.
3. It stops there, unpadded, in two cases. The message has no OPT record (`NoOptRecord`). Or
   fewer than 4 octets remain under the ceiling (`NoRoom`).
4. Otherwise it writes the plan of step 2 again with `write_body`. The OPT record is the one that
   step 2 chose, with one padding option of `p` zero octets. The header takes the TC bit of step 2.
5. It measures that write. If its length is the padded length, the writer returns the `Written`
   of step 2 with `Padded::Yes`. If not, it changes `p` by the difference and writes again. Three
   cases end the loop. It then writes step 2 again and returns it unpadded:
   - three writes missed (`Missed`)
   - the new `p` is below zero (`BelowZero`)
   - a write passed 65535 octets (`Overflow`)

The ceiling is the smaller of `limit` and the ceiling of the `Padding`. With `len` for the length
of step 2, the padded length is the smaller of two values. One is `len + 4` rounded up to the next
multiple of the block. The other is the ceiling. Then `p` is that length less `len` and 4.
Each correction of step 5 uses `checked_sub`, so a `p` below zero is `BelowZero` and never an
underflow.

Step 2 makes every decision about truncation, and the padded write only repeats its plan. So the
padded write cannot drop a record, cut an EDE option, or change TC. The `Kept` value and the TC bit
that the writer returns are the ones of step 2. A second call of `write_within` with the chosen
OPT record does not give this. That call starts again at `Kept::Whole`, and it sets TC only for
what it drops itself. An answer whose EDE text step 2 cut then comes back with `Kept::Whole` and
TC clear. A review probe of the current writer showed this for `Kept::Codes` and `Kept::Nothing`.

A truncated answer is padded like any other. RFC 7830 section 4 and RFC 8467 appendix A.1 allow
No Padding only where the size limit leaves no room for the option. TC gives no other exception.
The TC bit of step 2 stays as it is, whether the writer set it or the message arrived with it.

Step 5 exists because the padded write can be longer than the padded length. The OPT record does
not always go last. `write_body` puts it back at its parsed position, so a trailing TSIG record
stays last (RFC 8945 section 5.2). Padding then moves each record after the OPT record by `4 + p`
octets. `NameOffsets` records no compression target past offset 16383 (`wire::MAX_OFFSET`). A
target that moves past that offset is lost, and a later name that pointed at it is written in
full. The padded write then misses the padded length by the octets of the lost pointers. A
smaller `p` moves the target less far, so the next write comes closer. A review probe showed
it with a message of 16416 octets, a target at offset 16371, and a limit of 16848. With 428
octets of padding the write missed the block. With 415 octets it was 16848 octets, a multiple of
468, and it kept every record.

A correction can ask for fewer than zero octets. The four octets of the option itself can move a
target past offset 16383, with `p` at 0. Then the padded write is longer than the ceiling, and no
`p` of zero or more fits. A review probe showed it with a message of 16427 octets, a target at
offset 16382, and a ceiling of 16431. The correction asked for 13 octets less than zero.

Each write in step 5 runs under the 65535 limit of a message. A write that overflows it ends the
loop at once with `Overflow`, also on the first write. A review probe showed it with a message of
65518 octets and a target at offset 16371. Its OPT record came before two additional records.

The three exits of step 5 are a deviation from RFC 7830 section 4 and RFC 8467 appendix A.1. They
need a parsed message whose OPT record is not last, and a padded length over 16383 octets. The
baseline itself can be shorter. A target moves by `4 + p`, so it passes offset 16383 only where
the padded length does. A review probe showed `Missed` with a baseline of 16379 octets and a
target at offset 16364, under a ceiling of 16399. The three writes used 16, 15 and 16 octets of
padding, and gave 16400, 16398 and 16400 octets. An answer that
`Message::response_to` builds puts the OPT record last, so it never reaches them. This file is the
record of the deviation, for the RFC index rows of RFC 7830 and RFC 8467.

The measurement excludes the TCP length field, as RFC 8467 section 3 requires. The writer never
sees that field. The transport adds it after the write.

Rejected: insert the option into the bytes of step 2 in place. A record after the OPT record then
moves, and every pointer into it becomes wrong. The splice has to rewrite those pointers, which is
a second compressor. `write_body` also has to report the offset of the OPT record. The second
write costs one more serialization, of an answer that is mostly under 1232 octets, on the
encrypted transports alone. That cost buys a writer with one way to build a message.

Rejected: a padding option that the pipeline adds to `response.edns` with a length it works out
itself. The pipeline does not know the compressed length, and the truncating writer can still
cut the EDE text after it. The guess is then wrong, and the answer leaks its size. ADR-016 puts
an invariant where it can break, and this one breaks in the writer.

### Padding never costs an answer

Steps 3 and 5 give the writer one rule: padding comes after every other decision of the write.
Padding never drops a record, never drops an EDE option, and never sets TC. An answer that only
fits unpadded goes out unpadded. This is the No Padding case of RFC 8467 appendix A.1.

On the encrypted transports this rule rarely applies. The pipeline gives a stream a limit of
65535 octets (`DnsService::budget` in `crates/pipeline/src/lib.rs`). Only an answer within 3
octets of its ceiling, or one that takes an exit of step 5, goes out unpadded.

### The ceiling depends on the transport

The ceiling comes from `Ceiling`, and the pipeline picks it by transport:

- DoT uses `Ceiling::Advertised`. The ceiling is the payload size of the OPT record of the
  query, raised to 512 as `Edns::effective_payload_size` raises it. The server limit
  `max_udp_payload` plays no part, because it is a limit for UDP.
- DoH and DoQ use `Ceiling::MessageLimit`, which is 65535 octets. RFC 8484 section 6 and RFC 9250
  section 4.6 tell the server to ignore the advertised size on these transports. `budget` already
  gives them 65535 octets.

So a DoT client that advertises 1232 gets answers of 468, 936 or 1232 octets. An answer longer
than the ceiling still goes out whole over the stream, as it does today, and it goes out
unpadded. RFC 7830 section 4 binds a padded message, and an unpadded one breaks no rule. A DoH or
DoQ answer of 1400 octets goes out at 1404, whatever the query advertised.

Rejected: the stream limit of 65535 as the ceiling on DoT too. RFC 6891 section 6.2.3 defines the
payload size for UDP, so one reading lets a stream ignore it. But RFC 7858 has no sentence that
tells a DoT server to ignore it, as RFC 8484 and RFC 9250 do. The RFC 7830 sentence is a must and
names no transport. A DoT client with a fixed buffer of its advertised size pays for the other
reading. Answers over 1232 octets are rare on a stub, and the strict reading costs only their
padding.

### Which answers are padded

The pipeline pads an answer where both of these are true:

- The query arrived on an encrypted transport, so `ctx.transport.is_encrypted()`.
- The query carried an OPT record, so `Padding::response_to` returns `Some`.

Whether the query carried a padding option makes no difference. The two writes of
`DnsService::handle` become one helper. The answer uses it, and so do the SERVFAIL that replaces
an answer that does not write and the REFUSED of the rate limiter. The helper calls
`write_within_padded` where a `Padding` exists, and `write_within` where none does.

Rejected: pad only an answer to a query that carried the option. RFC 7830 section 4 and RFC 8484
section 9 allow it. But RFC 9250 section 5.4 requires padding on every DoQ answer, whatever the
query carried. One rule for the three transports is a rule that one test holds. A client that pads
nothing still hides the size of its answers. That is the larger leak, because answers vary more
than queries.

Rejected: a configuration entry to turn padding off, or to change the block sizes. RFC 8467
names one policy, and it does not recommend the others. A homelab has no reason to trade the
privacy of its phone for 400 octets per answer. A number that nobody changes is a number that a
test holds.

### The REFUSED of the rate limiter

`limited_response` builds the REFUSED of the rate limiter from the first octets of the query,
without a parse. It is 12 octets of header, with no OPT record. Two paths reach it in
`crates/pipeline/src/lib.rs`. One refuses a query over the query limit before the parse. The other
refuses a resolution that a rate limit refused, after the parse. RFC 7830 section 4 gives a
refusal no exception, so both paths change on an encrypted transport.

On an encrypted transport, both paths read the bytes of the query with one bounded reader,
`Message::refusal_to(query, payload_size)` in `dns-proto`. It reads the header, the one question,
and the fixed fields of at most two additional records. It does not parse the data of a record.
It returns `None` in these cases:

- QDCOUNT is not 1.
- The query carries an answer or an authority record.
- The query carries more than two additional records, or more than one OPT record.
- The bytes that it reads do not parse, or bytes follow the last record.
- The owner of the OPT record is not the root name.

Otherwise it returns a `Refusal`, which holds two messages. `query` is what the reader took of the
query: the header, the question, and an OPT record with no option. `response` is the REFUSED. The
helper of the pipeline pads `response` with `Padding::response_to(&query, ceiling)`, as it pads
any answer. The implementation added the `Refusal` type, because the padding of DoT needs the size
that the query advertised, and the REFUSED carries the size of this server.

For each additional record, the reader reads the owner name, the type, the class, the TTL and
RDLENGTH. Then it skips RDLENGTH octets and makes sure that they lie inside the query. It reads
no option of the OPT record and no octet of the TSIG data. From the OPT record it takes three
fields of the fixed part: the payload size, the version and the DO bit. These are all that
`Message::response_to` reads of the query's OPT record, and all that `Padding::response_to` reads.

Otherwise it returns a REFUSED with that question and an OPT record, which it builds as
`Message::response_to` builds it. A version above the one this server supports gives BADVERS, as
it does there. The helper pads that message. Where the reader returns `None`,
the transport gets the 12 octets of today. Two additional records hold an OPT record and a TSIG
record, which is the most that a stub query carries.

The reader parses three names at most, each with the label and pointer limits of `Name::parse`,
and three fixed parts. So its work has a bound that does not grow with the query, and it builds a
message of one question. `Edns::parse` walks every option, and `RData::parse` walks every
character string of a TXT record. A review probe gave one OPT record with 16376 empty options in
a query of 65532 octets. The reader skips those options in one step. The full parse and
`Message::response_to` stay off this path, after the parse too. A review probe showed why. A
query of 63543 octets with 8160 questions parses, and its REFUSED from `Message::response_to`
needs 505943 octets and does not write. The reader gives that query the 12 octets.

The 12 octets carry no OPT record, so they are unpadded. A query that carried an OPT record in a
shape that the reader refuses then gets an unpadded answer. That is a deviation from RFC 7830
section 4, and this file is its record for the RFC index. A stub does not send such a query.

A malformed option inside the OPT record does not reach `None`, because the reader does not read
the options. That query gets a padded REFUSED, not the FORMERR of RFC 6891 section 6.1.1. A
refused client gets no parse.

Plain UDP and plain TCP keep the 12 octets of today on both paths.

Rejected: close the connection with no DNS answer. The rate limiting design rejected silence on a
stream, because a client that gets silence waits for its own timeout.

### The DoQ answer to a query without EDNS

An answer to a query with no OPT record carries no padding. RFC 7830 section 4 forbids the option
there. RFC 6891 section 7 forbids an OPT record in the answer to such a query. On DoT and DoH this
breaks no rule. On DoQ it is a gap against RFC 9250 section 5.4, which asks for padding on every
answer. Only padding of the QUIC packets can close it.

This file owns that gap. The plan was to read the quinn version that the build pins, and to
leave the task blocked if quinn had no padding control. quinn 0.11 has one:
`TransportConfig::pad_to_mtu`. It pads each datagram that carries a 1-RTT packet to the current
maximum UDP payload, and it exempts loss probes. It has no control per stream, so it pads every
datagram of the connection, an ACK alone too.

The DoQ endpoint sets it, through `Protocol::pads_datagrams` in `crates/server/src/quic.rs`, and
ADR-064 records the decision. The HTTP/3 endpoint does not. RFC 8484 does not ask for padding
of every answer, so DoH pads with the EDNS option alone, on HTTP/2 and on HTTP/3.
So every DoQ answer is padded: by the EDNS option where the query carried an OPT record, and by
the datagram in every case. The cost is about 1200 octets for each datagram after the handshake.
Under a flood, the padded datagrams fill the congestion window, and quinn then holds a
CONNECTION_CLOSE until its close timer ends. The client gets a stateless reset in place of the
code of the close.

### The query that arrives padded

The pipeline reads the client subnet option and nothing else of the options in a query. A padding
option in a query is accepted with any octet values, as RFC 7830 section 3 requires. A query with
two padding options is also accepted. RFC 7830 forbids the second option, and it names no answer
for a receiver that sees one. The option says nothing about the question, so FORMERR gains
nothing.

`Message::response_to` builds a new OPT record for the answer, so the padding of the query is never
copied into it. The padding of an upstream answer stops in the same way, because the forwarder
rebuilds the OPT record for the client. The cache stores records and never an OPT record, so no
padding enters the cache or its snapshot.

### Queries the forwarders send

Feature 04 writes the queries to encrypted upstreams. The client of `crates/resolver/src/client.rs`
writes a query with `Message::write` today, after `Request::to_query`. An encrypted protocol
(`UpstreamProtocol::Tls`, `Https` and `Quic`) uses `write_within_padded` instead, with
`Padding::query()` and the limit `MAX_MESSAGE_LEN`. Plain `Udp` and `Tcp` keep `Message::write`.

A query carries an OPT record wherever `Sending::edns` is true. A retry without EDNS, after an
upstream refused it, can carry no padding, because no OPT record exists to hold it. So an
encrypted protocol never retries without EDNS. A FORMERR or NOTIMP of an encrypted upstream counts
as a failure of that upstream, and the retry moves to the next upstream. An encrypted upstream
that refuses EDNS is rare, and its unpadded queries leak the names. A query of 60 octets goes out
as 128. For DoH with the GET method, the query lives in the URL in base64url, so
the URL grows by the same factor.

The upstream answers this server with or without padding. Its padding is read as any option is,
and dropped with its OPT record.

### Transports that are not quite one or the other

- Feature 02 plans a mode of plain HTTP behind a reverse proxy, which holds the TLS session with
  the client. Padding follows what the client sees. If that mode reports `Transport::Https`, its
  answers are padded, and that is the intent. The hop to the proxy is local, and the bytes on it
  are plain in any case. Feature 02 decides the variant.
- Feature 07 accepts the PROXY protocol on plain TCP behind a load balancer. If the load balancer
  holds the TLS session, the query still arrives as `Transport::Tcp` and is not padded. A load
  balancer that passes TLS through to `tls_listen` keeps the padding.

### Compression and the TLS layer

RFC 7830 section 6 asks for TLS compression to be off. rustls has no TLS compression, and feature 01
records it. HTTP/2 compresses headers only, so the DNS message of DoH stays at its padded length.

This file pads at the DNS layer. TLS 1.3 can pad its own records (RFC 8446 section 5.4), and
QUIC can pad its packets. The padding option of `dns-proto` covers the three transports the same
way, and a test reads its result in the message. TLS 1.3 record padding is not used. The DoQ
endpoint pads its datagrams too, for the gap above, and the option stays in its answers.

### Telemetry

One counter: `dns_padded_responses_total`, with a `transport` label. It counts the answers that
went out with a padding option, beside `dns_truncated_responses_total`. The gap between it and the
encrypted rows of `dns_responses_total` is mostly the answers to queries without EDNS. A large gap
tells an operator that a client sends no OPT record and gets no padding.

The query log does not change. It records no answer size today.

### Allocation and cost

A padded answer costs a second write into the same buffer, and at most `468 + 4` more octets.
Step 5 adds at most two more writes, for a parsed message with a padded length over 16383
octets alone. A
padded query costs the same at 128. Plain UDP and plain TCP take the path they take today, with
one branch more.

### The status of the RFCs

The RFC index carries the status alone. This part records what stands behind it.

- RFC 7830 and RFC 8467 are `partial`. The server pads every answer over DoT, DoH and DoQ to a
  query with an OPT record, to blocks of 468, and the forwarders pad their queries to blocks of
  128. Three deviations remain, each described above, and they keep the rows from `done`. The three exits of step 5 send an unpadded
  answer, and only a parsed message whose OPT record is not last reaches them. A query outside
  the bound of `Message::refusal_to` gets an unpadded REFUSED of 12 octets. A malformed option
  in a refused query gets a padded REFUSED, not FORMERR.
- RFC 9250 stays `partial` for zone transfers over DoQ, which wait for phase 12. Its padding of
  section 5.4 landed here: the EDNS option, and the padding of every datagram (ADR-064).

## Tasks

- [x] `Edns::with_padding(len)`, `pub(crate)`, removes every option of code 12 and appends one with
      `len` zero octets. A unit test holds the bytes by hand: code 12, the length, the zeros, last
      after an ECS and an EDE option.
- [x] `Padding` with `new`, `query`, `response_to` and the two block constants, and `Ceiling`.
      A unit test holds the `Ceiling::Advertised` ceiling for an advertised size of 400, of 1232
      and of 4096 octets. It holds 65535 for `Ceiling::MessageLimit`, and `None` for a query with
      no OPT record.
- [x] `Message::write_within_padded`, `Padded` and `Written::padded`. Unit tests hold these
cases. A short answer goes out at 468. An answer of 466 octets goes out at 936, because the option
needs 4. An answer between the last block and the ceiling goes out at the ceiling. An answer within
3 octets of the ceiling goes out with `NoRoom`. A message with no OPT record goes out as
`write_within` writes it, with `NoOptRecord`.
- [x] Unit tests hold that a truncated answer is padded and keeps its records and TC. One case
      arrives with TC already set. One case gets TC because step 3 of ADR-055 dropped the EDE
      options. Each pads where 4 octets remain under the ceiling. Each asserts `Padded::Yes`,
      the `Kept` value that the writer returns, and the TC bit.
- [x] A unit test holds that an answer whose EDE text step 2 of ADR-055 cut keeps that cut when
      padded, and that its EDE codes stay. It asserts `Padded::Yes` and `Kept::Codes`, with TC
      clear, because step 2 of ADR-055 cuts a text and keeps TC clear.
- [x] Step 5 of the writer, and a regression test of the case it covers. A parsed message of
      16416 octets keeps its OPT record before two additional records, with a compression target
      at offset 16371, under a limit of 16848. The first padding moves that target past offset
      16383. The test holds that the answer goes out padded at 16848 octets, with both records and
      without TC. The case goes into `fuzz/regressions/write_within/` too.
- [x] Regression tests of the two other exits of step 5, also in `fuzz/regressions/write_within/`.
      A message of 16427 octets with a target at offset 16382, under a ceiling of 16431, returns
      `BelowZero`. A message of 65518 octets has its OPT record before two additional records,
      and a target at offset 16371. With a block of 468 and a ceiling of 65535, it returns
      `Overflow`. A message of 16395 octets has its OPT record before two additional records,
      and a target at offset 16364. With a block of 468 and a limit of 16415, it returns
      `Missed`. A probe of it showed three writes with 16, 9 and 16 octets of padding. The input
      has the shape of the other three inputs, so its numbers differ from the review probe of the
      Design section.
      Each returns the baseline with every record, and its TC bit.
- [x] The `write_within` fuzz target in `crates/dns-proto/fuzz/` also calls
      `write_within_padded`, with a block and a ceiling from two more control bytes. It asserts
      the rules of the Testing section. Seeds in `fuzz/seeds/write_within/` gain the control bytes.
      One more seed holds one A record and an OPT record with 20 octets of padding, under a limit
      of 64. The baseline keeps the record there, and `write_within` of the original drops it.
- [x] `Transport::is_encrypted()` in `crates/core/src/transport.rs`. A test holds it true for
      `Tls`, `Https` and `Quic`, and false for `Udp` and `Tcp`.
- [x] The pipeline helper that writes an answer and the SERVFAIL that replaces it. The REFUSED of
      the rate limiter uses it from the `limited_response` task on. It pads where the transport is encrypted and the query carried an OPT
      record, with `Ceiling::Advertised` for `Tls` and `Ceiling::MessageLimit` for `Https` and
      `Quic`. Pipeline tests send one query with `Transport::Tls` in the `QueryContext`, and the
      answer is a multiple of 468. The same query over `Transport::Udp` and `Transport::Tcp`
      comes back unpadded, with a padding option in the query as well. A query with no OPT record
      over `Transport::Tls` comes back unpadded.
- [x] A pipeline test holds the ceiling by transport. A query advertises 1232 and gets an answer
      of about 1400 octets. Over `Tls` it goes out unpadded. Over `Https` and `Quic` it goes out
      at 1404.
- [x] `Message::refusal_to` in `dns-proto`. Unit tests hold a padded REFUSED for a query with an
      OPT record, and for one with an OPT record and a TSIG record. They hold `None` for QDCOUNT 2
      with a compressed second name, and for a query of 8160 questions. They also hold `None` for
      an answer record, three additional records, two OPT records, and bytes cut in the question.
      They hold `None` for an RDLENGTH that runs past the end of the query, and for an OPT owner
      that is not the root. A query of 65532 octets with one OPT record of 16376 empty options
      gets a padded REFUSED, and the query that the reader took carries none of the options.
      A query with a version above the supported one gets BADVERS. The plan named a counter of
      the octets that the reader visits. The reader has no hook for it, and the bound holds by
      its shape: three names and three fixed parts, and one step over the data of each record.
- [x] `limited_response` on an encrypted transport. Pipeline tests hold both paths: a query over
      the query limit and a resolution that a rate limit refused. Each gets a padded REFUSED over
      `Tls`, and the 12 octets of today over `Tcp`. A query that does not parse, and a query of
      8160 questions, get the 12 octets on `Tls` too.
- [x] `dns_padded_responses_total` in `crates/pipeline/src/telemetry.rs`, counted where
`Written::padded` is `Padded::Yes`. A test reads the counter after one padded and one plain answer.
- [x] The pipeline fuzz target selects `Tls`, `Https` and `Quic` as well as `Udp` and `Tcp`, from
      the control byte that picks the transport today. On an encrypted transport, an answer to a
      query with an OPT record carries one padding option. Otherwise it is an unpadded case of the
      Testing section.
- [x] A DoT test in `crates/server/` sends a query over a tokio-rustls client and reads a padded
      answer (needs the TLS listener from file 01).
- [x] The DoH and DoQ tests read a padded answer (needs the listeners from files 02 and 03).
- [x] Padding of the QUIC packets of a DoQ answer to a query with no OPT record, with
      `pad_to_mtu` of quinn 0.11 (ADR-064). A test sends the query through a UDP relay. It holds
      that the answer carries no OPT record, and that each datagram of the server that starts
      with a short header is at least 1200 octets.
- [x] The encrypted forwarders write their queries with `Padding::query()`. A test captures the
      bytes a forwarder sends, and their length is a multiple of 128 (needs the encrypted client
      from file 04).
- [x] An encrypted forwarder that gets FORMERR or NOTIMP does not retry without EDNS. A test holds
      that the next query goes to the next upstream, with an OPT record (needs the encrypted client
      from file 04).
- [x] `manual/encrypted-dns.md` gains a short section on padding. It says which answers are
      padded, the sizes, and the counter, and that plain listeners never pad (needs the page from
      file 01).
- [x] `docs/00-project/03-rfc-index.md`: RFC 7830 moves to `partial`, and RFC 8467 gains a row,
      phase 08, also `partial`. The plan named `done` after the DoT, DoH and DoQ tests. The three
      deviations of "The status of the RFCs" keep both rows at `partial`. The RFC 9250 row stays `partial` for zone transfers alone,
      because the padding task of DoQ closed its gap of section 5.4. The step to `partial` did not
      happen with the pipeline task, because the PRs of this file went up as one stack, and the
      index moved with this task.

## Testing

**Unit tests in `dns-proto`.** The cases of the Tasks section, each with the exact length. Each
padded message parses, carries one option of code 12 as its last option, and has only zero octets
in it.

**The fuzz target.** `write_within` gains a second write, `write_within_padded`, of the same
message and limit. It asserts these rules:

- The padded message fits the limit.
- The padded message parses, with at most one padding option, last among the options.
- The baseline is `write_within` of the same message after every option of code 12 is removed,
  as step 1 removes them. The padded message carries the same records, the same EDE step and the
  same TC bit as the baseline. Padding never drops a record.
- Where `Written::padded` is `Yes`, the message fits the ceiling. Its length is a multiple of the
  block, or equal to the ceiling.
- Where it is any other value, the message is the output of the baseline, octet for octet. The
  value then has to match the message. `NoOptRecord` has no OPT record. `NoRoom` sits within 3
  octets of the ceiling, or past it. `Missed`, `BelowZero` and `Overflow` each have an OPT record
  that is not last, and a padded length over 16383 octets. The target computes that length from
  the baseline length, the block and the ceiling, as the writer does.
- `write_within` returns `NotRequested`, and `write_within_padded` never does.
- A padding option that arrived in the message is replaced, and two that arrived become one.

Run it as usual, from `crates/dns-proto/`:

```bash
cargo +nightly fuzz run write_within fuzz/corpus/write_within fuzz/seeds/write_within \
  fuzz/regressions/write_within -- -max_total_time=300
```

**Pipeline tests.** One query, the same answer, five transports. `Tls`, `Https` and `Quic`
return 468 octets, and `Udp` and `Tcp` return the unpadded length. These tests need no listener,
because `QueryContext` names the transport.

**Live, against a running server.** dig 9.18 and later speaks DoT and pads its query with
`+padding`. The OPT pseudosection of the answer then shows the padding option and its length.

```bash
dig +tls +padding=128 @192.168.1.2 example.com A
kdig +tls +padding @192.168.1.2 example.com A
```

A capture with `tcpdump` on port 853 shows TLS records of the same length for `example.com` and for
a much longer name.

## References

- [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830) - The EDNS(0) Padding Option.
  Section 3 is the option, section 4 the rules for a responder, section 6 the rule about
  plain transports.
- [RFC 8467](https://datatracker.ietf.org/doc/html/rfc8467) - Padding Policies for Extension
  Mechanisms for DNS (EDNS(0)). Section 4.1 is Block-Length Padding, appendix A.1 the No Padding
  case.
- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) - EDNS(0). Section 6.1.1 is the OPT
  record of a response, section 6.2.3 the payload size.
- [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) - DNS over Dedicated QUIC
  Connections. Section 5.4 makes padding a requirement.
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) - DNS Queries over HTTPS. Section 9
  mentions padding.
- [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) - DNS over TLS. Section 8 asks for
  padding to be considered.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Errors, whose cut
  happens before the padding.
- `01-wire-format-and-transports/04-edns.md` - the OPT record and its options.
- `07-dnssec-validation/06-extended-dns-errors.md` - the three steps of the truncating writer.
- `01-dot.md` - the TLS listener that carries the first padded answer.
- `04-encrypted-forwarders.md` - the client that pads the queries.
