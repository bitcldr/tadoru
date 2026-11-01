# TCP Transport

Tracked in [#7](https://github.com/bitcldr/tadoru/issues/7).

## What

Serve DNS over TCP (Transmission Control Protocol) per
[RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766): length-prefixed messages,
persistent connections, multiple in-flight queries per connection with out-of-order
responses.

## Why

TCP is not optional (RFC 7766 section 5: implementations MUST support it). It is the
fallback for truncated UDP answers, the base for DoT (phase 08) and zone transfers
(phase 12), and the reason review moved it into phase 01: a pipeline designed
UDP-only grows assumptions (one buffer, one response, fire-and-forget) that
connection-oriented transports break.

## Spec

Source: RFC 7766 (obsoletes RFC 5966 for these rules).

- **Framing** (RFC 1035 section 4.2.2): each message is preceded by a 2-byte
  big-endian length. Maximum message size is therefore 65535 bytes - EDNS payload
  size does not apply to TCP.
- **Persistent connections** (section 6.2.1): clients may send many queries over one
  connection; servers must not close after the first response.
- **Pipelining** (section 6.2.1.1): clients may send query 2 before response 1
  arrives.
- **Out-of-order responses** (section 7): the server SHOULD answer in completion
  order, not arrival order - a slow query must not head-of-line-block fast ones on
  the same connection. Responses are matched by message ID (and question), so IDs on
  one connection must be treated as client-chosen and possibly duplicated - handle
  gracefully.
- **Idle timeout** (section 6.2.3): close idle connections; we default to 10 seconds
  server-side, configurable.
- TC=1 never applies on TCP except the edge case of a >65535-byte answer (trim to
  fit; realistically only giant zone transfers hit this, and XFR has its own framing
  rules in phase 12).

Resource limits (ours):

- Max concurrent connections (default 1000) and max in-flight queries per connection
  (default 100, mirrors the reference server's QUIC stream cap).
- Read timeout for a partially-received message; send timeout for stuck clients.
  Defaults 10 s / 10 s, configurable (values from the audit of the reference server).

## Design

Crate: `server`.

- Accept loop per listener; each connection gets one tokio task owning the read half.
- Read half: decode length prefix, read exactly N bytes into a pooled buffer, then
  **spawn the query** into the pipeline with a clone of a per-connection response
  sender (mpsc channel). This is what makes out-of-order natural: whoever finishes
  first sends first.
- Write half: one task draining the mpsc channel to the socket. One writer means
  no two answers interleave their bytes. The prefix and the body go out as one
  buffer in one write, under one deadline (RFC 7766 section 8). Phase 08 made it
  one write, because over TLS a prefix written alone can become a TLS record of its
  own (`08-encrypted-transports/01-dot.md`).
- Backpressure: the mpsc channel is bounded; a connection with too many in-flight
  queries stops being read until responses drain (natural TCP backpressure).
- Connection budget: a semaphore around accept; over budget, accept-then-close
  immediately (cheaper than SYN backlog games, visible in metrics).
- This read-task/write-task/channel shape is the template DoT reuses verbatim in
  phase 08 with a TLS stream substituted - keep the logic generic over
  `AsyncRead + AsyncWrite`.

### A zone transfer keeps a connection open, and a half-close drains

Phase 12 sends a zone transfer over this loop (`12-zone-replication/02-axfr.md`, ADR-193). A
transfer is many messages, which can take minutes, so the reader changed in three ways:

- The read of the two-octet length is one future across every wake of the loop. A length whose
  first octet arrived before a wake is read whole, so the framing never slips.
- The idle timer is a sleep of its own beside that read. It is off while a transfer of the
  connection streams, and starts again when the last one ends. An ordinary query in flight does not
  stop it, as before.
- A clean end of file between two messages is a half-close: the peer still reads. The loop reads no
  query again, lets every admitted answer go out within its own deadline, and then closes. Before,
  an end of file cancelled the queries in flight. A reset, a read error, an end of file inside a
  message, and a write that fails still cancel every query of the connection. A write that fails
  wakes the reader now, so the connection ends at once. The wait of a half-close has a hard
  bound: 10 minutes after the end of file, or the latest deadline of a transfer, plus the write
  timeout. At the bound the loop cancels what is left, and the writer and the close end by the
  same bound.

### A failed accept does not end the listener

The accept loop returned every error, and a listener that returns ends the process.
An aborted connection is the cheap way to trigger that. A client sends a reset
between the handshake and the accept, macOS and the BSDs report `ECONNABORTED`
here, and the server stopped. Review found it.

The loop now follows the rule `05-udp-transport.md` describes, and
`server/src/lib.rs` holds it for both transports. An error about one connection
costs nothing. Any other error counts, and the first 100 in a row still accept
again at once. Past that each failure waits a millisecond, because a loop that
accepted nothing 100 times in a row is making no progress. An accept that works
clears the count. Nothing here ends the listener.

That threshold is the answer to an aborted connection used as an attack. A client
that resets every connection it opens never slows this loop, whatever the volume.

The wait is a millisecond and not more, because a failed accept can take a
connection out of the kernel's queue. A good connection then waits behind every
bad one, so a long wait turns a queue of failures into a queue of delays.

### A retired listener takes its connections with it

The connections run in a set the accept loop owns. A reload aborts the loop for an
address the new configuration dropped, and dropping the set aborts the connections
with it. Each connection held a descriptor and a slot, and detached tasks kept
both for up to the idle timeout. So several reloads inside ten seconds held
several times the budget, which review found.

The slot and the gauge come back from one value's `Drop` rather than from a line
after the await. A cancelled task runs no more code, so a decrement written there
never runs, and the gauge climbs for the life of the process.

Each failure increments `dns_listener_errors_total` with a `transport` label of
`tcp`. The connection cap is what an attacker reaches first, and that has its own
counter, so the two numbers say which limit the server met.

### Timeouts are counted

`dns_tcp_timeouts_total` counts the connections that the clock ended, with a `transport`
label of `tcp` or `tls` and a `kind` label. A connection that ends because the peer
closed it counts nowhere, so a connection that ended badly no longer looks like one that
ended well.

- `idle`: no complete length prefix arrived within the idle timeout. That is 10 seconds
  for TCP and 30 for DNS over TLS. A connection that never sent a query counts here too.
  So does a plain TCP source outside `proxy_protocol_from` that sends nothing, or one octet
  that could start a PROXY header, because the check before the loop ends it first, in
  the same 10 seconds.
- `read`: the length arrived and the body did not, within 10 seconds. A peer that sends
  one octet a second ends here.
- `write`: an answer did not leave within 10 seconds, because the peer stopped reading.

The handshake timeout of DNS over TLS and the timeout of a PROXY header have counters of
their own, and a connection that waits for the drain after a close is not counted. A
timeout is counted where the clock fires, in the three places of the connection loop and in
the check that runs before it.

One connection counts one timeout at most, so the counter is a count of connections. The
reader and the writer run their own clocks, and both can fire in the same turn: a peer that
stops reading and sends nothing more runs out the write timeout and the idle timeout
together. A flag that the two halves share lets the first timeout count. The writer's
timeout also wakes the reader, so the connection ends when the write timeout fires, even
where the idle timeout is longer, as it is for DNS over TLS. Review found both.

## Tasks

- [x] Framing over the two-byte length prefix. `read_message` and `write_message`
      serve the tests. The connection loop frames its own messages, because it
      reads the prefix and the body under separate timeouts and writes from one
      half of a split stream.
- [x] A reader task and a writer task joined by a bounded channel. One writer owns
      the socket, so no two answers interleave their bytes.
- [x] Out-of-order answers. Each query is spawned, and whichever finishes first
      sends first.
- [x] Prove it. The test pipelines twenty queries and checks that every
      identifier returns exactly once, which a strictly ordered server also
      passes. Every query takes the same time there, so no answer has the chance
      to overtake another. `a_fast_answer_overtakes_a_slow_one_on_the_same_connection`
      does it with the forwarding pipeline of phase 02: the first query goes to an
      upstream that waits 600 milliseconds, the next two are local, and the slow
      answer must arrive last.
- [x] Idle, read, and write timeouts, a connection cap, and an in-flight cap. The
      reader reserves a channel slot before it reads the body, so a peer cannot
      hold one buffer per outstanding query, and TCP stops it sending.
- [x] A peer that stops reading is disconnected. Without the write timeout the
      writer waits for ever, the channel fills, the reader stops, and the
      connection holds its slot until the process ends.
- [x] Query work cannot outlive its connection. The queries run in a set that is
      cancelled when the connection ends, so abandoned work cannot build up
      outside the connection cap.
- [x] A connection cannot outlive its listener either. The connections run in a set
      the accept loop owns, so a reload that retires an address closes them. The
      slot and the gauge come back on drop, because a cancelled task runs no code.
- [x] Generic over the stream, so phase 08 passes a TLS stream to the same code.
      The tests already use an in-memory stream rather than a socket.
- [x] Metrics: open connections as a gauge, refused connections as a counter, and
      queries and answers by transport from the pipeline.
- [x] No accept error ends the listener. One aborted connection used to stop the
      server, and the same rule now serves both transports (`server/src/lib.rs`).
      A client that resets every connection costs the accept loop nothing.
- [x] `dns_listener_errors_total` with a `transport` label, beside the counter for
      refused connections.
- [x] Count the timeouts. An idle close, a read that ran out, and a peer that
      stopped reading were all invisible, so a connection that ended badly
      looked like one that ended well. `dns_tcp_timeouts_total` has them under
      `kind`: `idle`, `read` and `write`.

## Testing

- `dig +tcp`, and `dig` retry-over-TCP after a forced truncation (exit criterion).
- Pipelining test: send 3 queries where the first goes to a slow upstream
  (`testing::slow_upstream`, no hook in the pipeline); assert the slow answer arrives
  last.
- Idle timeout, half-open (client vanishes mid-message), and slow-loris (1 byte per
  second) tests.
- 1000+1 connections: the extra one is closed, metric increments.

## References

- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) - DNS over TCP requirements
- [RFC 1035 section 4.2.2](https://datatracker.ietf.org/doc/html/rfc1035#section-4.2.2) - framing
- [RFC 9210](https://datatracker.ietf.org/doc/html/rfc9210) - DNS over TCP operational requirements (updates 7766)
