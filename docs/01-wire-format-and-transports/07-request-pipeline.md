# Request Pipeline

## What

The transport-neutral core that turns a parsed query into a response. Every transport
(UDP, TCP, and later DoT/DoH/DoQ) adapts bytes into one call on this pipeline. In
phase 01 the pipeline is nearly empty - its value is the shape, which every later
phase fills in.

## Why

External review was explicit: the pipeline must not live inside the `server` crate or
grow transport assumptions. Getting the interface right now means phases 02-15 add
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
  their slots in phases 10 and 09).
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
    pub client: SocketAddr,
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
- The phase 01 `answer` stage: a compiled-in test zone (one A record for
  `example.test`) so the exit criterion works end to end - replaced by real routing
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
- [x] Compiled-in test zone: one A record for `example.test`.
- [ ] Golden tests: byte-exact expected responses for a matrix of queries.
- [ ] Build a `Name` from text. The test zone parses its own wire bytes because
      no other way exists yet. Phase 09 needs this for zone files.
- [ ] Decide whether response assembly wants a `Message` builder (ADR-017). This is
      the first caller that sets many optional fields at once - answers, the AA bit,
      a response code, an echoed EDNS payload size, truncation - so judge it against
      this code rather than in the abstract.

## Testing

- Golden-file tests: hex dumps of query and expected response, diffed byte-exact -
  these become the regression net for every later pipeline change.
- Same query over UDP and TCP paths yields identical answers modulo TC.
- Deadline test with an artificially slow stage hook.

## References

- [RFC 1035 section 4.1.1](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1) - header semantics
- docs/00-project/01-architecture.md - crate rules this file implements
