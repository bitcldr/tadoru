# UDP Transport

## What

Listen for DNS queries on UDP (User Datagram Protocol,
[Wikipedia](https://en.wikipedia.org/wiki/User_Datagram_Protocol)) port 53, hand each
datagram to the pipeline, send the response datagram back. This is the hot path: the
100k+ qps target lives or dies here.

## Why

UDP carries the overwhelming majority of DNS traffic. One datagram in, one datagram
out, no connection state - which is why it is fast and why it is the spoofing and
amplification vector every defense in later phases guards.

## Spec

There is no single RFC for "DNS over UDP" beyond RFC 1035 section 4.2.1:

- One message per datagram.
- Historic limit 512 bytes without EDNS; with EDNS, the negotiated size (see 04-edns.md).
- Responses go to the source address and port of the query.
- If the response exceeds the effective limit: truncate, set TC=1 (client retries
  over TCP).

Operational rules we adopt:

- Never send an error for a packet that cannot produce a well-formed DNS response
  (garbage in, silence out) - avoids being a reflection amplifier for junk.
- Response must always be sent from the same local address the query arrived at
  (matters on multi-homed hosts; clients drop answers from unexpected addresses).

## Design

Crate: `server` (adapter only; all logic lives in `pipeline`).

### Worker model

- N independent worker tasks (N = core count), each with **its own UDP socket** bound
  to the same address using `SO_REUSEPORT` (Linux): the kernel hashes flows across
  sockets, so there is no user-space accept lock and no shared socket contention.
  On macOS `SO_REUSEPORT` exists with weaker balancing - accepted, it is a dev
  platform; Docker/Linux is the performance target.
- Each worker: `recv_from` -> parse -> pipeline -> serialize -> `send_to`, in a loop.
  A query is processed inline in its worker task; no per-query `tokio::spawn` (the
  spawn cost and cache-miss dance is measurable at this rate; the pipeline is
  CPU-bound and short).
- Slow work (a cache miss needing an upstream query, from phase 02 on) does get
  spawned so it never blocks the worker loop - the fast path stays inline, the slow
  path detaches. This split is a core performance idea worth benchmarking both ways.

### Buffers

- Per-worker buffer pool: fixed-size receive buffers (advertised EDNS size, 1232
  default, one memory page in practice) reused across queries. Zero allocation on the
  cached-answer path is the goal; verify with heaptrack/dhat in the benchmark phase.
- Response serialization writes into a pooled `Vec<u8>` cleared between uses.

### Config and lifecycle

- Listen addresses come from the config snapshot; the listener manager reconciles
  actual sockets against desired state on config change (hot reload, phase 03 doc).
- Socket receive/send buffer sizes (`SO_RCVBUF`/`SO_SNDBUF`) configurable; defaults
  2 MB - drops under burst show up as `udp_recv_drops` in metrics (read from
  /proc/net/udp on Linux).
- Port 53 needs privilege: bind before dropping privileges, or
  `CAP_NET_BIND_SERVICE` on Linux (packaging, phase 04).

## Tasks

- [ ] Single-socket echo server answering a hardcoded A record (first dig moment).
- [ ] SO_REUSEPORT worker-per-core setup (socket2 crate for options).
- [ ] Buffer pool; wire parse/serialize to pooled buffers.
- [ ] Reply-from-correct-local-address handling (IP_PKTINFO / recvmsg) for
      multi-homed hosts.
- [ ] Garbage-in-silence-out policy; FORMERR only for parseable-ID malformed queries.
- [ ] Metrics: queries received, responses sent, drops, malformed count, per-worker.

## Testing

- `dig @127.0.0.1 -p 5300` (unprivileged dev port) for every response path.
- Flood test with dnsperf: confirm linear scaling with worker count; record baseline.
- Multi-address test: query each interface address, verify the response source IP.
- Malformed packets from the fuzz corpus over a real socket: server stays up, stays
  silent.

## References

- [RFC 1035 section 4.2.1](https://datatracker.ietf.org/doc/html/rfc1035#section-4.2.1)
- [socket2 crate](https://docs.rs/socket2) - SO_REUSEPORT and friends
- [Cloudflare blog: how to receive a million packets per second](https://blog.cloudflare.com/how-to-receive-a-million-packets/)
