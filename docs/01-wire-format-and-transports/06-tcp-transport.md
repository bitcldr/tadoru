# TCP Transport

## What

Serve DNS over TCP (Transmission Control Protocol) per
[RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766): length-prefixed messages,
persistent connections, multiple in-flight queries per connection with out-of-order
responses.

## Why

TCP is not optional (RFC 7766 section 5: implementations MUST support it). It is the
fallback for truncated UDP answers, the base for DoT (phase 08) and zone transfers
(phase 10), and the reason review moved it into phase 01: a pipeline designed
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
  rules in phase 10).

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
  no two answers interleave their bytes. The prefix and the body are two writes
  under one deadline, not one vectored write.
- Backpressure: the mpsc channel is bounded; a connection with too many in-flight
  queries stops being read until responses drain (natural TCP backpressure).
- Connection budget: a semaphore around accept; over budget, accept-then-close
  immediately (cheaper than SYN backlog games, visible in metrics).
- This read-task/write-task/channel shape is the template DoT reuses verbatim in
  phase 08 with a TLS stream substituted - keep the logic generic over
  `AsyncRead + AsyncWrite`.

## Tasks

- [x] Framing over the two-byte length prefix. `read_message` and `write_message`
      serve the tests. The connection loop frames its own messages, because it
      reads the prefix and the body under separate timeouts and writes from one
      half of a split stream.
- [x] A reader task and a writer task joined by a bounded channel. One writer owns
      the socket, so no two answers interleave their bytes.
- [x] Out-of-order answers. Each query is spawned, and whichever finishes first
      sends first.
- [ ] Prove it. The test pipelines twenty queries and checks that every
      identifier returns exactly once, which a strictly ordered server also
      passes. Every query takes the same time here, so no answer has the chance
      to overtake another. This needs a pipeline that can be slow, which arrives
      with upstream queries in phase 02.
- [x] Idle, read, and write timeouts, a connection cap, and an in-flight cap. The
      reader reserves a channel slot before it reads the body, so a peer cannot
      hold one buffer per outstanding query, and TCP stops it sending.
- [x] A peer that stops reading is disconnected. Without the write timeout the
      writer waits for ever, the channel fills, the reader stops, and the
      connection holds its slot until the process ends.
- [x] Query work cannot outlive its connection. The queries run in a set that is
      cancelled when the connection ends, so abandoned work cannot build up
      outside the connection cap.
- [x] Generic over the stream, so phase 08 passes a TLS stream to the same code.
      The tests already use an in-memory stream rather than a socket.
- [x] Metrics: open connections as a gauge, refused connections as a counter, and
      queries and answers by transport from the pipeline.
- [ ] Count the timeouts. An idle close, a read that ran out, and a peer that
      stopped reading are all invisible today, so a connection that ends badly
      looks like one that ended well.

## Testing

- `dig +tcp`, and `dig` retry-over-TCP after a forced truncation (exit criterion).
- Pipelining test: send 3 queries where the first is artificially slow (test-only
  pipeline hook); assert responses arrive out of order.
- Idle timeout, half-open (client vanishes mid-message), and slow-loris (1 byte per
  second) tests.
- 1000+1 connections: the extra one is closed, metric increments.

## References

- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) - DNS over TCP requirements
- [RFC 1035 section 4.2.2](https://datatracker.ietf.org/doc/html/rfc1035#section-4.2.2) - framing
- [RFC 9210](https://datatracker.ietf.org/doc/html/rfc9210) - DNS over TCP operational requirements (updates 7766)
