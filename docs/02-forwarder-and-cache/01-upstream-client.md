# Upstream Client

Tracked in [#12](https://github.com/bitcldr/tadoru/issues/12).

## What

Send a query to another resolver and bring back the answer. This is the
outbound half of forwarding: a User Datagram Protocol (UDP) socket, a
Transmission Control Protocol (TCP) fallback, a timeout, a retry, and the
checks that decide whether the reply is genuine. It lives in the `resolver`
crate.

## Why

Until this exists, Tadoru answers from one compiled-in record. With it, the
server answers the public internet by asking someone who already knows.

It is also the first code that trusts bytes from a machine we did not choose.
The parser in phase 01 assumes every packet is hostile; this code has to decide
which hostile packet is pretending to be the answer we asked for. An off-path
attacker who guesses the identifier and the port can put whatever they like into
the cache, and it stays there for the lifetime of its own time to live (TTL).
That attack is the reason most of the rules below exist.

## Spec

### Matching a reply to a query

Source: [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452), which
collects the rules that make blind spoofing hard.

Section 9.1 lists what a reply must agree with before it is considered at all:

- The source and destination addresses of the packet.
- The destination port, which is the port we sent from.
- The 16-bit identifier in the header.
- The question: name, class, and type.

The list names the reply's source **address** and the **destination** port,
which is the port we sent from. It does not name the reply's source port. We
constrain that anyway by connecting the socket to the upstream address and port,
so the kernel drops anything from elsewhere before it reaches us.

The client also requires these of the reply itself:

- The QR (query or response) bit says response.
- The opcode is the one we sent.

The client discards anything else without a reply and without ending the wait. A
mismatched packet is an attempt, not an answer, so the query keeps waiting for
the real one until its timeout runs out.

### Making a reply hard to forge

Source: [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) section 9.2,
which covers both the identifier and the port.

- **Randomize the source port.** A fixed port leaves only the 16-bit identifier
  to guess.
- **Randomize the identifier**, from a cryptographically strong generator, not a
  counter and not a fast generator seeded once at startup.
- Section 9.2 also asks for queries to be spread over **many** ports rather than
  reusing one unpredictable port, which is what the socket-per-query design in
  the Design section gives.

Together these raise the work for a blind attacker by the size of the ephemeral
port range. They do not make forgery impossible, and they do nothing at all
against an attacker who can see the query. Phase 08 adds encrypted transports,
which is the real answer.

### Falling back to TCP

Sources: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) sections
4.2.1 and 4.2.2, [RFC 1123](https://datatracker.ietf.org/doc/html/rfc1123)
section 6.1.3.2, [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766).

- A reply with the TC (truncated) bit set means the answer did not fit
  (RFC 1035 section 4.2.1). RFC 1123 section 6.1.3.2 says a client **should**
  ask again over TCP, and recommends rather than requires TCP support. We
  treat the recommendation as a rule, because an answer we cannot read is no
  answer.
- RFC 1035 section 4.2.2 defines the two-byte length prefix TCP uses. RFC 7766
  section 8 **recommends** sending the prefix and the message together, so they
  land in one segment rather than two.
- RFC 7766 section 6.2.1 recommends that a client keep a connection open for
  reuse. We do not, in this phase. See the Design section.

### Timeouts and retries

Sources: [RFC 1123](https://datatracker.ietf.org/doc/html/rfc1123) section
6.1.3.3 for retry limits and backoff, and
[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.1, which
bounds retries per server address and transport.

- A query gets a timeout, not an unbounded wait. The default is 2 seconds.
- A whole resolution gets a deadline across all its attempts. The pipeline
  deadline from phase 01 is 4 seconds (`DnsService::DEFAULT_DEADLINE`), and this
  has to finish inside it with room to write the answer, so the default is 3
  seconds. Two attempts at 2 seconds would exceed that, which is why the retry
  budget is a deadline and not a count: attempts stop when the deadline is
  spent, whichever number they have reached.
- Backoff between attempts, which RFC 1123 section 6.1.3.3 asks for. The first
  retry waits 100 milliseconds and each further one doubles. Inside a 3 second
  deadline that is a small share of the budget, and it stops a burst of retries
  arriving at an upstream that is already struggling.
- At most 2 retries within that deadline, and a retry goes to a **different**
  upstream where one is
  available. Retrying the address that just failed to answer usually fails
  again, and RFC 9520 section 3.1 exists because retrying without a bound is how
  a resolver attacks its own upstreams.
- A retry uses a **new identifier and a new source port**. Reusing either gives
  an attacker a second guess at the same target.
- **Three queries of one question to one server address over one transport**, and
  no more (RFC 9520 section 3.1). The question is the name, the type and the class.
  UDP, TCP, DNS over TLS, DNS over HTTPS and DNS over QUIC are five transports
  (RFC 9520 section 1), so each has its own three. The stream after a truncated
  datagram is a query over another transport, which section 3.1 allows. An address
  can so receive three datagrams and three streams for one question. A fourth on
  either is past the bound.

### EDNS toward the upstream

EDNS is the Extension Mechanisms for DNS, the OPT pseudo-record that carries
a payload size and flags. Source:
[RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891).

We advertise our own payload size, not the client's. The upstream answers us,
and what we can receive has nothing to do with what the client can receive. The
writer from phase 01 re-fits the answer to the client's budget.

The OPT record belongs to one transaction between us and one upstream
(RFC 6891 sections 6.2.1 to 6.2.3). It is not part of the answer, so it never
reaches the cache: the payload size, the DO bit, and any option in it describe
that hop and nothing else. `Message` already lifts OPT out of the additional
section, so this falls out of the phase 01 design rather than needing a rule.

An upstream that does not understand EDNS answers FORMERR or NOTIMP with **no
OPT record of its own**. The client retries that upstream once without an OPT
record before deciding it has failed. A rejection that carries an OPT record
came from a resolver that read ours and disliked something else, so asking again
without it only wastes a round trip.

**Never for a query that asked for DNSSEC.** Dropping the OPT record drops the
DO bit with it, so the answer comes back unsigned and the caller cannot tell.
That is a silent downgrade of the one request that asked not to be downgraded,
and RFC 6891 section 6.2.2 says not to fall back when DNSSEC is required.

**Never for a query that carries a client subnet option either.** RFC 6891
section 6.2.2 says the same of "any future option using EDNS". The refusal of
such a query stands, and the walk asks the question again without the option
(`05-recursive-resolver/08-ecs.md`). One predicate, `edns_required`, holds the
four cases: DO, validation, a client subnet option and an encrypted transport.

**A server that refused the record is remembered for five minutes.** Where the
query without the record answered, the server is marked, per address and per
transport, and the next queries over that transport go without the record at
once. RFC 6891 section 6.2.2 lets a requestor "cache this knowledge for a brief
time", and five minutes is this server's reading of brief. A server that was
fixed is noticed within five minutes. A forged refusal costs at most five minutes
of plain queries, which never carry a DO bit or an option a request needed,
because `edns_required` gates every read and write of a mark. A plain query that
failed as well marks nothing: that server dislikes the question. A datagram and
the stream after it are two transports, so a server that refuses the record over
the stream alone keeps it on the datagram. A refusal falls back where the query
it answered carried the record, as that query was sent. Reading the mark again
after the reply was wrong: another request can mark the server while this one
waits, and this one then lost the retry its refusal needs (R-UF2-002). The walk
keeps no such memory, because its servers come from the namespace and validation
is on by default.

The RFC words this as a server that "does not support EDNS(0)". Section 7 says
such a responder answers FORMERR with no OPT record. That NOTIMP with no OPT
record counts too is this server's choice.

**Never where this server validates.** Phase 07 sends DO on every query then, so
no query falls back. A refusal of EDNS is a failed attempt, `EdnsRefused`, and
the next server or upstream is asked. One forged FORMERR from off the path is
then not enough to make a signed name Bogus.

**A lost datagram that offered more than 1232 lowers the size, not the record.**
On a path that drops fragments, an answer larger than the path is lost, and the
same size asked again is lost again. RFC 6891 section 6.2.5 asks for a smaller
size then. So where a datagram with an OPT record that offered more than 1232
times out, each later datagram of the same client question offers at most 1232:
the attempts of a forwarded resolution with the probe of an upstream at rest and
the chain questions of its chase, and the exchanges of a walk, which share the
state through its budget. A larger answer then comes back with TC and is read
over TCP. The record, DO, CD and every option stay, so no rule of the retry
without the record applies. A stream, a datagram without the record and a reply
of any kind start nothing. A stream and a setting of 1232 or less keep their
size. The tries of one question of the refresh of a learned stub share one
offer (task 9e), and so do the parts of an alias chain across routes (task 9g).
A single exchange, such as the DNS-01 check, has an offer of its own. See
`11-console-parity/06-transport-settings.md`, task 9b.

**A server that lost a large datagram is remembered for one minute.** Where such
a datagram waited its whole timeout, one that the deadline of the question did
not cut, its server is marked by address and port, and every question in the
next minute offers it at most 1232 over UDP from its first query. The forwarders
and the walk share one table, which a reload keeps. A mark mostly ends by its
minute, or by a change of `edns_upstream_payload`. A UDP reply from the server
that one packet of 1500 bytes cannot carry, more than 1472 bytes from an IPv4
server or 1452 from an IPv6 one, forgets it too. A mark that a chance loss made
costs up to a minute: only the answers of that server that are larger than 1232
go over TCP, and they fail where TCP does not finish inside the deadline. See
`11-console-parity/06-transport-settings.md`, task 9f.

### The flags we send, and the flags we return

Deferring DNSSEC validation to phase 07 does not defer the flags. They change
what an upstream returns and what we can reuse, so they are decided here.

Sources: [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) section 6.1.3
for DO, [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 3.2.1
and 3.2.2 for CD and AD, and
[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.1.1 for RD
and RA.

| Flag | Outgoing                       | On the answer to the client                |
| ---- | ------------------------------ | ------------------------------------------ |
| RD   | Always set. We want recursion. | Copied from the query, as phase 01 does.   |
| RA   | Not ours to send.              | Always set. We do offer recursion.         |
| DO   | Set only if the client set it. | Follows the client's query (RFC 3225 section 3), not what the upstream returned. |
| CD   | Copied from the client.        | Copied from the query.                     |
| AD   | Not ours to send.              | Always cleared. See below.                 |

With validation on, the outgoing column changes. `UpstreamClient::with_dnssec` sets DO and CD on
every query, whatever the client sent (RFC 4035 section 3.2.1, RFC 6840 section 5.9). AD stays
clear, because this server reads no AD from a reply (RFC 4035 section 4.6).
`07-dnssec-validation/01-chain-of-trust.md` owns the answer column then.

**DO changes the answer, so it changes the cache key's usefulness.** An upstream
asked with DO returns signature records that an upstream asked without it does
not. Serving a DO answer to a client that did not ask for one is harmless but
wasteful; serving a non-DO answer to a client that did ask breaks the client. So
this phase sends DO only when the client did.

Reuse goes one way. An answer fetched **with** DO carries the signature records,
so it can serve a query without DO after those records are stripped. An answer
fetched **without** DO is missing them and can never serve a query with DO. So
the value carries a `fetched_with_do` flag of its own. That is not the
`validation` field from ADR-009: one says what we asked for, the other says what
we proved, and phase 07 needs both.

The DO bit on the answer to the client follows the client's query
([RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225) section 3), not
whatever the upstream happened to set.

**CD can turn a SERVFAIL into data**, because it tells the upstream to skip
validation. A CD query and a non-CD query are therefore different questions with
possibly different answers, and their results must not be shared. In this phase
a CD query bypasses the cache in both directions: it is not answered from cache
and its answer is not stored. That is the conservative choice, it costs a cache
miss on a rare query, and phase 07 replaces it when validation exists here.

**AD is always cleared.** It means this server validated the answer. We do not
validate anything yet, so setting it would be a lie, and a client that trusts it
would be wrong. Phase 01 already clears it and the test
`response_template_does_not_reflect_client_bits` holds that.

**A query with RD unset** is asking for an answer only from our own data. We have
none to give in this phase, so it is answered REFUSED rather than forwarded.
Forwarding it would recurse on behalf of a client that asked us not to.

**Coalescing sees these flags.** Two queries are the same request only when DO
and CD match as well as the question. `04-request-coalescing.md` states the
equality; this is where the fields come from.

## Design

Crate: `resolver`. It depends on `dns-proto` and `core`, and never the reverse.

### What an upstream is

Not an address. The reference server's built-in forwarder list has 53 entries over 6
operators, and its shape says what the type has to hold:

```json
{ "name": "Cloudflare (DNS-over-TLS)",
  "protocol": "TLS",
  "addresses": ["cloudflare-dns.com (1.1.1.1:853)",
                "cloudflare-dns.com (1.0.0.1:853)"] }
```

Three things follow, and all three change the type rather than the code that
uses it:

- **The protocol is a field, not a guess.** The same operator appears once per
  protocol, and the address format follows from it: a bare IP for UDP and TCP, a
  hostname with a port for TLS, a URL for HTTPS. Phase 02 implements UDP and TCP
  only, and phase 08 adds the rest. The type accommodates them now, because a
  protocol added later means rewriting everything that holds an `Upstream`.
- **One upstream has several addresses.** They are alternates for one operator,
  usually a primary and a secondary and an IPv6 pair. Latency is measured per
  **address**, not per entry, because `1.1.1.1` and `1.0.0.1` are different
  machines that can fail separately.
- **An encrypted upstream carries a bootstrap address.** `cloudflare-dns.com
  (1.1.1.1:853)` gives the hostname for the certificate and the IP to reach it
  at. Without the IP, connecting to the resolver needs a resolver, which is the
  problem the server is there to solve. The field exists now even though nothing
  reads it until phase 08.

```rust
/// One upstream resolver: how to speak to it, and where it lives.
pub struct Upstream {
    pub protocol: UpstreamProtocol,
    /// Alternates for one operator. Tried in latency order, measured
    /// separately.
    pub addresses: Vec<UpstreamAddress>,
}

pub enum UpstreamProtocol {
    Udp,
    Tcp,
    /// Phase 08. Present so that adding it is a new arm, not a new field on
    /// every caller.
    Tls,
    Https,
    Quic,
}

pub struct UpstreamAddress {
    pub socket: SocketAddr,
    /// The name on the certificate, for the encrypted protocols. `None` for
    /// UDP and TCP, which authenticate nothing.
    pub server_name: Option<String>,
}

/// Sends queries and matches answers. Concrete, not a trait: there is one
/// implementation, and ADR-006 says a trait waits for the second.
pub struct UpstreamClient { /* sockets, timeouts, identifier source */ }

impl UpstreamClient {
    /// One attempt against one upstream, finishing by `deadline`.
    pub async fn resolve_until(
        &self,
        request: &Request<'_>,
        upstream: &Upstream,
        deadline: Instant,
    ) -> Result<Message<'static>, UpstreamError>;
}

/// A question plus the two client bits that change its answer. See the flag
/// table below.
pub struct Request<'a> {
    pub question: Question<'a>,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}
```

### A socket per query, with a budget

The obvious design is one long-lived socket per upstream. RFC 5452 section 9.2
rules it out: one socket has one port, so every query to that upstream shares
it, and guessing it once is guessing it for all of them. The section asks for
queries to be spread over many ports.

A socket per query gives that, and two things follow. A late reply to a finished
query arrives at a closed port rather than into the matching logic. And the port
comes from the kernel's ephemeral allocator, which on Linux and the BSDs is
randomized, though that is a property of the host rather than something this
code can assert. The client therefore does not claim a number of bits of
entropy. It claims that it does not reuse a port, which is what it controls.

Real resolvers do not choose between these two extremes. Dnsmasq randomizes
ports and lets an operator cap the range; Unbound has an outgoing port budget
with permitted ranges. Both exist because sockets are a bounded resource, so
ours is bounded too: a configured ceiling on sockets in flight, defaulting to
1024, and reaching it is a SERVFAIL rather than a wait. The coalescing in
`04-request-coalescing.md` is what keeps the number far below that in normal
traffic.

### No connection reuse yet

RFC 7766 section 6.2.1 recommends that clients reuse TCP connections. We open
one per truncated answer and close it. Reuse needs a pool with idle timeouts and
per-upstream limits, and phase 08 adds DNS over TLS (Transport Layer Security),
which needs a real pool for its own reasons. Building it there, where it is
load-bearing, beats building it here.

The assumption behind deferring it is that TCP is the uncommon path. That is
untested. A zone signed with DNSSEC (Domain Name System Security
Extensions) or a large TXT record forces it, and an upstream
can set TC whenever it likes. So the TCP fallback counter is a metric, and if it
turns out to be a common path the pool moves earlier.

### The answer is owned

`Message<'a>` borrows the packet buffer it was parsed from, and that buffer is a
local read buffer that dies when `resolve` returns. So the answer is converted
to `Message<'static>` before it leaves.

That is not one allocation. A message owns its section vectors, and every name
and payload inside them borrows separately, so the conversion walks the whole
message and each borrowed piece becomes owned. `Name::into_owned` already exists
from phase 01; `Record`, `RData` and `Message` need the same, and writing them
is a task below rather than an assumption.

### What one address may still receive

Every query leaves through one exchange with one address. The exchange spends from
an `Allowance` before each query leaves: the first datagram, the stream after a
truncated one, the question without an OPT record, each step of the case sequence,
and the resend of an encrypted query after a lost connection. A step with nothing
left over its transport sends nothing. The resolution keeps what each address has
left, and hands the rest to the next attempt. An attempt to an address with nothing
left over its first transport does not start. Only what left is charged: an
over-charge for a refusal of the OPT record once spent a datagram nobody sent, and
the attempt that would have answered was not made. Found by review.

A step the allowance stops ends the exchange with what the last reply means. A
truncated datagram whose stream is withheld is `UpstreamError::Bounded`, because a
truncated reply is an instruction to ask again and not an answer. The error says a
reply came, so the walk does not count the server as silent. A withheld query
without an OPT record leaves the refusal of the record as the reply. A withheld case
step leaves the reply in another case as the failure. A resend that the allowance of
the address withholds leaves the lost connection. One that a bound of the caller
withholds ends with that bound, as `Bounded`, so a walk ends at its bound rather than
moving on as from a lost connection, which review found. Each refusal of the address
bound counts once in `dns_address_bound_total`, by its step.

The first version tested a count before an attempt and charged it after, so one
attempt could spend past it. The worst server truncates every datagram, refuses the
OPT record over the stream, and rewrites the case of the stream without it. Then one
address received three datagrams and four streams for one question.

### A query counts once its bytes leave

A query takes a permit before anything is set up for it, an encrypted connection
included, and keeps it only where its bytes begin to leave: after the socket is bound,
after the connection is up, when the writer of a DNS over TLS connection takes its
frame, when a DNS over QUIC stream is open, and when a DNS over HTTPS request goes to
its connection. Where the attempt ends before that, the permit gives back the
allowance of the address and stays counted, because a walk charges an attempt that
failed before its bytes left as work. A resend after a lost connection is held the
same way. A cancelled attempt gives back both. A close of a DNS over TLS connection
keeps the entry of each query that still waits until that query leaves, so a frame
that never left its queue is not counted as sent, and it drops at once the entries
that their callers abandoned. Review found a bind failure, a queued frame, a frame
queued behind a close and a resend whose new connection failed counted wrongly.

## Tasks

- [x] `resolver` crate, depending on `dns-proto` and `core` only.
- [x] `Upstream` with its protocol, its addresses, and the certificate name each
      address carries. Only the UDP and TCP arms are reachable in this phase, and
      `only_the_plain_protocols_are_supported_yet` fails when phase 08 widens
      that, so it is widened deliberately.
- [ ] A configured list of upstreams, read from a snapshot rather than from a
      file: `config` does not exist until phase 03, so the list is passed in for
      now. A built-in list of well-known operators belongs to phase 03, and the
      picker that presents it to phase 04.
- [x] Measure latency per address rather than per upstream, because the
      alternates for one operator fail separately. Built in
      `05-latency-based-selection.md`, where the choosing that reads it lives.
- [x] `into_owned` for `Record`, `RData`, `Question`, `Edns` and `Message`, so an
      answer can outlive the buffer it was parsed from. `TxtData` and the EDNS
      options became `Cow` to allow it, and a test holds that the parse path
      still borrows.
- [x] Identifier from `rand::rng`, a ChaCha stream cipher seeded from the
      operating system and reseeded periodically. The plan said `OsRng`, which
      reads the operating system on every call. That costs a system call per
      query and has a fallible API, so it would put a panic on the path that
      answers queries. The strength is the same and the cost is not. The
      generator is named in the code, because no test can prove
      unpredictability and the choice of source is the whole guarantee.
- [x] UDP query on a socket per query, connected to the upstream address so the
      kernel drops replies from anywhere else. That is the source address check
      from RFC 5452 section 9.1, done by the operating system.
- [x] A ceiling on sockets in flight, default 1024, refusing past it. The
      budget is shared state held by the client rather than a global, so two
      servers in one process do not spend each other's, and a permit guard gives
      the place back on every path out.
- [x] Reply matching per RFC 5452 section 9.1: identifier, question name, type
      and class, plus the QR bit and the opcode. The address and port come from
      the connected socket. A mismatch is discarded and the wait continues.
      Each of the seven rules is checked by mutation: removing any one of them
      fails `a_mismatched_reply_is_discarded_and_the_wait_continues`.
- [x] Per-query timeout, default 2 seconds, and a whole-resolution deadline,
      default 3 seconds, inside the 4 second pipeline deadline from phase 01.
      Attempts stop when the deadline is spent, not when a count is reached, and
      each attempt gets the smaller of its own timeout and what is left. The
      deadline arithmetic lives in one function called twice, because a second
      copy of it is how a deadline quietly stops being enforced.
- [x] At most 2 retries, each on a different upstream, with a new identifier and
      a new port, and 100 millisecond backoff doubling between attempts. The
      backoff never outlasts what is left, because a wait with no attempt after
      it is only a delay.
- [x] TCP fallback when TC is set: the two-byte length prefix from RFC 1035
      section 4.2.2, sent together with the message in one write. The truncated
      reply is discarded rather than returned, because TC means ask again, not
      here is part of it. A connection per query, closed when it returns.
- [x] A TCP mismatch is an error, not a discard. A stream carries one reply
      from one peer, so there is nothing to keep waiting for.
- [x] Advertise our own EDNS payload size, not the client's, and retry once
      without EDNS against an upstream that answers FORMERR or NOTIMP
      (RFC 6891 section 6.2.2). No other response code is retried: asking twice
      for every REFUSED would double the traffic to an upstream already saying
      no.
- [x] Flags toward the upstream, in `Request`: RD always, DO and CD as the
      client set them, never AD. The flags on the answer to the **client** are
      the pipeline's job and stay with phase 01's response template.
- [x] Wire `Request` into the pipeline, so the DO and CD bits reach the resolver
      from a real query rather than from a test.
- [x] One predicate says where a query must keep its OPT record:
      `UpstreamClient::edns_required`. This client validates, the request has DO, it carries a
      client subnet option, or the transport is encrypted. It gates the retry without the record
      and the resolution's list of addresses that refused it. A query with a client subnet option
      was asked again without the record, and so without the option. Now the refusal stands, and
      the walk asks the question again without the option, as it does after REFUSED, and marks
      the server only where that question answered (`05-recursive-resolver/08-ecs.md`). Split from
      the line below on 2026-10-30, after the plan pass.
- [x] Remember which upstreams are EDNS-blind. Every query to one paid two round
      trips, because nothing recorded that the first one failed. `EdnsMarks` holds
      a mark per address and transport for five minutes, written only where the
      query without the record answered, and read and written only where
      `edns_required` allows. Each transport reads its own mark, so a mark of the
      stream leaves the datagram its record and a mark of the datagram leaves the
      stream after it its record (R-UF-004). The `DnsService` keeps one table for its
      life, so a reload keeps it. At most 4,096 marks. Found by review.
- [x] `Request::from_query` accepts a message the pipeline should already have
      rejected: several questions, a response, an opcode we do not serve, an
      EDNS version above zero. Decided: it documents the caller's obligation and
      the pipeline answers all four before calling it. Checking twice puts the
      rule in two places, and the second copy is the one that goes stale.
- [x] Refuse a query with RD unset rather than forwarding it.
- [x] A CD query bypasses the cache in both directions until phase 07. A DO
      query does too, and for a reason the plan did not have: nothing stores
      signatures yet, so a cached answer would be an unsigned copy of a signed
      name, which a validating client has to treat as an attack. Found by
      review when the cache was wired in.
- [x] A `fetched_with_do` flag on the cached value, separate from `validation`.
      A DO answer serves a non-DO query with the signatures stripped; a non-DO
      answer never serves a DO query. Closed on 2026-10-27 with no flag: phase 07 fetches every
      entry with DO where validation is on, and a DO query stores nothing where it is off, so the
      flag is not needed (`07-dnssec-validation/01-chain-of-trust.md`).
- [x] The DO bit on the answer follows the client's query (RFC 3225 section 3).
      `Message::response_to` copies it, so every answer this server composes has
      it right and no caller has to remember. Tested in `dns-proto`.
- [x] A failure code from one upstream moves the question to the next one.
      SERVFAIL and REFUSED say the resolver could not answer, not that the name
      has no records, so a second upstream can still answer. NOERROR and
      NXDOMAIN end the resolution, an empty NOERROR included: that is a real
      answer, and asking everybody for every AAAA of an IPv4-only name would
      multiply the traffic. When every upstream fails, the client gets the last
      upstream's own code rather than an invented SERVFAIL, because REFUSED and
      SERVFAIL tell an operator different things.
- [x] FORMERR and NOTIMP fail over as well, and a transmission count per
      address is what keeps that inside RFC 9520 section 3.1. Those two codes
      cost two queries in one attempt, because the client asks again without an
      OPT record, so three attempts against one address would be six queries.
      The resolution counts what each address has cost and stops asking it at
      three. It also remembers which addresses rejected the OPT record, and asks
      those plainly next time, so the fallback is not bought twice. Two review
      rounds shaped this: the first version failed over and broke the bound, the
      second kept the bound by not failing over, which left one FORMERR upstream
      able to end a DNSSEC query, because a query with DO set gets no fallback.
- [x] The cost of an attempt comes from the exchange rather than from its reply. A stream after a
      truncated datagram is a second query, and reading the reply alone counted it as one. So the
      bound of RFC 9520 section 3.1 allowed six queries to one address where it meant three. The
      resolution charges `Exchange::queries` now
      (`05-recursive-resolver/01-iterative-resolution.md`). Found by review.
- [x] An address is marked as refusing the OPT record only where dropping that record is allowed.
      A FORMERR that carries an OPT record of its own is about the question. A request that asked
      for DNSSEC must not be asked again without the DO bit (RFC 6891 section 6.2.2). The client
      holds the same two conditions for its own retry, and this held neither. Found by review.
- [x] The per-address bound is tested before an attempt and charged after it. So one address can
      receive more than three queries for one resolution. The worst case is six. An attempt that
      truncates, falls back to a stream, and then retries with no OPT record spends four, and it
      starts with two already spent. A ceiling passed into the exchange is the shape that fixes it.
      The walk of `05-recursive-resolver/01-iterative-resolution.md` needs the same ceiling, so both
      land together with that file's bounds. Found by review. Built as the allowance above, by
      transport as RFC 9520 section 3.1 counts. The six were three datagrams and three streams,
      which the RFC allows, and the real excess was a fourth stream through the case sequence.
- [x] A referral is caught in both of its shapes. RFC 2308 section 2.1 shows the
      second one: the alias is answered, its target is in another zone, and the
      authority section delegates to that zone. So the test is "no record of the
      type asked for at the end of the chain" rather than "no records at all".
      ANY is its own case. No record has type ANY, so any record at the end of
      the chain answers it (RFC 8482 section 4). The line below made "at the end
      of the chain" part of the test.
- [x] The walk and the cache read a question for a DNAME at the end of its chain,
      and tests hold them to it. A DNAME above the name is a link of the chain
      whatever the type. A server substitutes the name before it looks for the
      type (RFC 6672 section 3.2). So `Step::read` follows it, and `cacheable`
      keeps no DNAME above the name as the answer. Both were right, and nothing
      held them to it. The `step_read` target now checks one more rule. An
      answer to any type but CNAME and ANY holds a record of that type at the
      end of its chain. That target reads the walk, not the forwarder below.
- [x] One reader says where the alias chain of an answer ends: `ChainEnd` in
      `resolver`. The chain ends at a name with no alias. Or it loops, runs past
      16 aliases, or cannot be read at a name, such as a name with two aliases.
      The order of the records decides none of it, and only the class of the
      question counts. A DNAME above the name is a link with or without its
      CNAME, as `Step::read` reads it. An ANY question stops at a CNAME, but not
      at one that a DNAME makes: there the chain goes on (RFC 6672 section 3.2).
      Each step reads the answer section once.
- [x] The DNSSEC check and the route of a stub read the end of a chain from
      `ChainEnd`. The check took the first alias of a name, and did not follow a
      DNAME without its CNAME. It let the CNAME that a DNAME made answer an ANY
      question. The stub route stopped every ANY question at its name, so a
      chain below a DNAME that left the stub was judged as a denial. Found by
      review.
- [x] A referral passed as an answer for QTYPE=DNAME. An ancestor DNAME with its
      synthesized CNAME passed the type test while the authority section
      delegated the target (RFC 6672 section 3.2). So did the signature over that
      DNAME for QTYPE=RRSIG, and a record of the type at a name off the chain for
      any type. Now a record answers only at the end of the chain, in the class
      of the question. `ChainEnd` reads that end, as for the DNSSEC check. The
      SOA and the NS records of the authority section count in that class too. A
      chain that loops or cannot be read answers nothing. A chain past 16
      aliases proves nothing, so it is no referral. Only ANY takes any record,
      so MAILA and MAILB take the ordinary rule. Found by review. It waited for
      recursion, which phase 05 built.
- [x] A referral is refused rather than returned. An upstream that answers with
      a delegation is an authoritative server, not the recursive resolver it was
      configured as, and passing its answer section on would tell the client the
      name has no records of this type. NODATA looks the same from the answer
      section, so the SOA is what separates them (RFC 2308 section 2.2).
- [x] An answer whose alias chain cannot be walked fails the attempt, and the next upstream or
      address is asked. Two links at one name, a name that is an alias and owns other data of
      any type, and a chain past 16 links are read on the reply as it arrived, before the
      validation, the cache and every client see it (`alias_chain::AliasWalk`). The error is
      `UpstreamError::Unwalkable`, label `unwalkable`, sampled as an upstream that did not
      answer. An address that sent one is not asked again in the resolution, and the turn that
      comes back to it waits for no backoff and counts no retry, because it sends nothing. Every
      response code that is not a failure code is read, YXDOMAIN among them, because the pipeline
      validates and serves its records. Where nobody answers and no upstream sent a failure code,
      the resolution fails with it, whatever failed after it. Found by review
      (`04-blocking-and-first-deploy/08-cname-cloaking.md`).
- [x] A stream reply with TC set fails the attempt. Over TCP the frame limit is
      65535 bytes, so RFC 7766 section 8 expects no truncation, and asking the
      same upstream again returns the same cut answer. Handing a client part of
      an answer is worse than asking somebody else.
- [x] Spread the attempts over more than three upstreams. Every upstream now
      gets at least one attempt, whatever the retry count says. It became
      urgent rather than untidy when failures started being cached: a failure
      reported while an upstream was never asked would suppress the one that
      could have answered.
- [x] Metrics in `resolver::telemetry`, following the naming rules from
      `09-observability-skeleton.md`: queries, answers, failures by reason,
      mismatched replies, TCP fallbacks, rejections by response code, and a
      duration histogram. The mismatch counter is the one that shows a spoofing
      attempt, the fallback counter is what tests the assumption that TCP is the
      uncommon path, and the rejection counter separates a broken upstream from
      a broken name.

## Testing

- **A fake upstream in the tests.** A UDP socket in the test process that
  answers whatever the test tells it to. It is faster than a real resolver, it
  does not depend on the network, and it can send the malformed and mismatched
  replies a real one never will.
- **One address in the worst case.** A scripted server on one port for UDP and
  TCP counts what each transport received. It truncates every datagram, refuses
  the OPT record over the stream, and rewrites the case of the stream without it.
  One forwarded question gives it three datagrams and three streams, written by
  hand, where it received three and four before. Each step the allowance can stop
  has its own test, with its count in `dns_address_bound_total`.
- **Every mismatch is its own test**: wrong identifier, wrong port, wrong source
  address, wrong question, a query instead of a response, and the right answer
  arriving after a wrong one. Each must be discarded, and the last must still
  produce the answer.
- **The timeout is a test, not a hope.** A paused clock cannot drive a real
  socket, so these use short real waits instead: tens of milliseconds, chosen so
  that one timeout and two are far enough apart to tell apart.
- **Truncation.** The fake upstream sets TC, and the test proves the client asks
  again over TCP and returns the larger answer.
- Against a real resolver, once by hand, with whichever upstream is configured:
  `dig @localhost -p 5300 example.com A` answers what the upstream answers for
  the same question.

## References

- [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) - resilience against
  forged answers. The whole document is short and every section applies here.
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) - DNS over TCP.
- [RFC 8085](https://datatracker.ietf.org/doc/html/rfc8085) - UDP usage
  guidelines, for the retry and timeout behavior.
- `01-wire-format-and-transports/07-request-pipeline.md` - where the answer
  goes next.
- `04-request-coalescing.md` - what bounds the number of queries in flight.
