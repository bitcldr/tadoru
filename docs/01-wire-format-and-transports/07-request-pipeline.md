# Request Pipeline

Tracked in [#8](https://github.com/bitcldr/tadoru/issues/8).

## What

The transport-neutral core that turns a parsed query into a response. Every transport
(UDP, TCP, and later DoT/DoH/DoQ) adapts bytes into one call on this pipeline. In
phase 01 the pipeline is nearly empty - its value is the shape, which every later
phase fills in.

## Why

External review was explicit: the pipeline must not live inside the `server` crate or
grow transport assumptions. Getting the interface right now means phases 02-18 add
stages without touching transports, and transports (phase 08) add encryption without
touching logic.

## Spec

No RFC defines this; it is our architecture. Behavior rules the pipeline owns from
phase 01:

- Response header discipline: build responses with `Header::response_to`, which
  inherits only the identifier, question count, opcode, RD, and CD. QR is set; AA, TC,
  RA, AD, and the response code start cleared and must be set deliberately by the
  stage that knows the answer. Never copy a query's flags wholesale and patch them -
  that reflects untrusted client bits back out. A test asserts this
  (`response_template_does_not_reflect_client_bits`).
- Opcode routing: QUERY handled; everything else NOTIMP (NOTIFY and UPDATE claim
  their slots in phases 12 and 09).
- Exactly one question supported (QDCOUNT != 1 gets FORMERR) - matches all major
  servers.
- Truncation decision (see 04-edns.md): serialize under the transport-provided size
  budget; UDP passes the EDNS effective limit, TCP passes 65535.
- Resource limits: a per-query deadline (client timeout budget, default 4 s
  end-to-end) exists from day one, even while answers are instant.

## Design

Crate: `pipeline`. Depends on `dns-proto` and `core`; knows nothing about sockets.

```rust
/// Everything a transport knows about the query's origin.
pub struct QueryContext {
    pub client: PeerAddress,        // never in ::ffff:0:0/96 (04-blocking-and-first-deploy/05-client-identity.md)
    pub transport: Transport,       // Udp | Tcp | Tls | Https | Quic
    pub size_budget: usize,         // max serialized response size
    pub received_at: Instant,
}

/// The one entry point transports call.
impl DnsService {
    pub async fn handle(&self, query: &[u8], ctx: QueryContext, out: &mut Vec<u8>)
        -> Response; // Answered | Drop (garbage-in-silence-out)
}
```

- Input and output are byte slices/buffers, not parsed types: parsing happens inside,
  so transports stay dumb and the pooled-buffer story stays simple.
- Internally, stages run as plain sequential async code, not a dyn-Handler chain:
  `decode -> policy -> route -> answer -> finalize`. Stages are functions; the "chain"
  is the function body of `handle`. We resist middleware abstraction until a real
  second consumer needs it (ADR-006 spirit). Phase 02 inserts cache/forwarder in
  `route`; phase 04 inserts blocking in `policy`; the file stays readable
  top-to-bottom.
- The phase 01 `answer` stage: a compiled-in test zone of two names, one A record
  for `example.test` and 120 for `big.example.test`, so both exit criteria work
  end to end - replaced by real routing
  in phase 02/04.
- `DnsService` holds settings only, so it derives `Clone` and `Copy` rather than
  wrapping an `Arc`. The `Arc` arrives with the first real state, such as a cache
  handle or a configuration snapshot. Adding it now would wrap nothing.
- The deadline wraps the routing stage, not the whole call. Serialization happens
  after the timeout resolves, so a cancelled query cannot leave a partial message
  in the transport's buffer.
- A name that exists without a record of the asked type answers NOERROR with no
  answers, never NXDOMAIN. Conflating the two breaks negative caching in phase 02.
- `DnsService` is cheap to clone (`Arc` inside); one instance shared by all
  transports and workers.
- The config snapshot (`arc_swap` read) is loaded once per query at entry into a
  local, so a mid-query config change cannot give one query two views of the world.

## Tasks

- [x] `QueryContext`, `Transport`, `DnsService::handle`.
- [x] Header discipline plus the FORMERR, NOTIMP, and question-count rules, with
      tests. A response arriving as a query is dropped, because answering one
      starts a loop between two servers.
- [x] Size-budgeted serialize: UDP uses the EDNS effective size, a stream
      transport uses `MAX_MESSAGE_LEN`. `Message::write_within` sets TC.
- [x] Per-query deadline. The timeout wraps the routing stage rather than the
      whole call, so a cancelled query cannot leave half a message in the buffer.
- [x] Compiled-in test zone: one A record for `example.test`, and 120 for
      `big.example.test`, whose answer cannot fit a UDP datagram.
- [x] Show a truncated answer on the wire, a phase exit criterion. The server
      sets TC, `dig` reacts to it by asking again over TCP, and gets the whole
      set. See the run below.
- [x] Keep the failure answer inside the budget. A SERVFAIL echoes the question
      section, and a query with many questions has one that does not fit, so
      writing the failure unbounded put a datagram on the wire larger than the
      client asked for. The `pipeline` fuzz target found it in seconds: nine
      questions in 345 bytes came back as 586 against a budget of 512, an
      amplification of 1.7 for a spoofed source address. When even the failure
      does not fit, the query gets silence.
- [x] Golden tests: byte-exact expected responses for a matrix of queries.
      `crates/pipeline/tests/golden.rs` holds 24 cases against the zone
      `example.test`, each a query and the whole response as hex, worked out by
      hand from the RFCs with the meaning of each group beside it. They cover the
      address, alias, glue, SOA, NODATA, NXDOMAIN and empty non-terminal answers;
      the OPT record, with and without DO, and BADVERS; Extended DNS Error 20;
      REFUSED for a client outside the recursion list; the TC bit under 512, and
      the whole set over TCP; the flags a response may carry; NOTIMP, FORMERR and
      the two silent drops. The cases are hex in the source and not files, so the
      diff of a changed case shows the change next to its reason.
- [x] Build a `Name` from text. `Name::from_text` landed with the master file reader of phase 04
      (`04-blocking-and-first-deploy/10-local-zone-lite.md`), which needed it before phase 09.
- [ ] Decide whether response assembly wants a `Message` builder (ADR-017). This is
      the first caller that sets many optional fields at once - answers, the AA bit,
      a response code, an echoed EDNS payload size, truncation - so judge it against
      this code rather than in the abstract.

## The truncated answer on the wire

One A record is about fifty bytes, far inside the 512 byte floor RFC 6891
section 6.2.5 sets, so the routing stub grew a second name for the sole purpose
of being too large. `big.example.test` holds 120 addresses in 10.0.0.0/24: about
two kilobytes once the owner names are pointers, over the 1232 byte default and
well over the floor. One name, one type, one class, so it is a single record set.
Phase 02 replaces the routing stub and this goes with it.

The answer does not fit, and the writer drops a set whole rather than in part, so
what comes back over UDP is a header, the question, the OPT record, and the TC
bit:

```
$ dig @127.0.0.1 -p 5300 big.example.test A +ignore
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 59857
;; flags: qr aa tc rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
; EDNS: version: 0, flags:; udp: 1232
;; MSG SIZE  rcvd: 45
```

`+ignore` stops `dig` acting on the TC bit. Without it, `dig` does what a client
is supposed to do:

```
$ dig @127.0.0.1 -p 5300 big.example.test A
;; Truncated, retrying in TCP mode.
;; flags: qr aa rd; QUERY: 1, ANSWER: 120, AUTHORITY: 0, ADDITIONAL: 1
;; MSG SIZE  rcvd: 1965
```

Asking for the floor instead of the default changes nothing, because the set does
not fit either budget:

```
$ dig @127.0.0.1 -p 5300 big.example.test A +ignore +bufsize=512
;; flags: qr aa tc rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
;; MSG SIZE  rcvd: 45
```

The metrics agree. These counters are cumulative from server start, and the
server had answered other queries in the same session, so read them as a shape
and not as a sum of the three commands above: every UDP query for this name was
answered with TC set, and every one of them came back over TCP.

```
dns_queries_total{transport="udp",opcode="QUERY"} 4
dns_queries_total{transport="tcp",opcode="QUERY"} 3
dns_responses_total{transport="udp",rcode="NOERROR"} 4
dns_responses_total{transport="tcp",rcode="NOERROR"} 3
dns_truncated_responses_total 3
```

**This section is a record of one run, not a maintained expectation.** The
behavior it shows is held by
`the_oversized_name_truncates_on_every_udp_budget` and its two neighbours in
`crates/pipeline/src/lib.rs`, which cover each budget the wire run cannot: no
OPT record, an OPT asking for 512, an OPT asking for more than this server
sends, and a budget large enough that the answer goes out over UDP whole.

## Testing

- Golden tests: hex dumps of query and expected response, diffed byte-exact -
  these become the regression net for every later pipeline change. They are
  cases in `crates/pipeline/tests/golden.rs`, not files, and one run prints every
  case that differs, with both sides.
- Same query over UDP and TCP paths yields identical answers modulo TC.
- Deadline test with an artificially slow stage hook.

## References

- [RFC 1035 section 4.1.1](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1) - header semantics
- docs/00-project/01-architecture.md - crate rules this file implements
