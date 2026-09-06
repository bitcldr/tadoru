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

- Per-worker buffers: one receive buffer and one send buffer, reused for every
  query, so the transport allocates nothing per query. The pipeline still
  allocates for the answer it builds, so this is not yet a zero-allocation path.
  The benchmark phase measures the rest with heaptrack or dhat.

`SO_REUSEPORT` also lets another process on the same host, running as the same
user, join the group and receive some of our traffic. No socket option prevents
it.

Two things limit the exposure. The option is asked for only when more than one
worker needs it, so a single-worker deployment carries none of the risk. Beyond
that the protection is at the host: give the server its own user and run nothing
else as that user. Phase 04 packaging owns that part.

### Wildcard addresses are refused

A wildcard bind takes every address on the host. When the answer goes out, the
kernel picks its source address by route, and on a host with several addresses
that can differ from the address the query arrived at. The client checks the
source and drops the answer, so queries fail and nothing reports an error.

`udp::serve` therefore refuses a wildcard address and says what to do instead.
The refusal lifts once the destination address is read with `IP_PKTINFO`. TCP
needs none of this, because an accepted connection already carries the right
local address.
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

- [x] A listener that answers a real `dig` query. `dig @127.0.0.1 -p 5300
      example.test A` returns the compiled-in record.
- [x] One socket per worker on the same address, using `SO_REUSEPORT` through the
      socket2 crate. A test binds two sockets to one address to prove it works.
- [x] Reused buffers. Each worker keeps one receive buffer and one send buffer for
      the life of the process, so the transport allocates nothing per query. The
      pipeline still allocates for the answer it builds.
- [x] An oversized datagram is dropped, not answered. The kernel cuts what does
      not fit, so the first bytes can parse as a whole message that the peer never
      sent.
- [x] A receive error that describes an earlier datagram does not remove the
      worker. Linux reports `ECONNREFUSED` on an unconnected socket when an
      answer bounced off a closed port.
- [x] A send that cannot complete is abandoned after two seconds, so a full local
      send buffer does not stop the worker serving everyone else.
- [x] Silence for a packet we cannot read, and a worker that keeps serving after
      one. Both have tests.
- [x] A wildcard address is refused, with an error that says why and what to do.
      A silent wrong-source failure becomes a startup message.
- [x] Address sharing is asked for only when more than one worker needs it, so a
      single-worker deployment cannot be joined by another process.
- [ ] Reply from the address the query arrived at (IP_PKTINFO and recvmsg). This
      is what lifts the wildcard refusal above. It needs a dependency, because
      tokio exposes neither call, the option name differs between Linux and
      macOS, and this workspace denies unsafe code.
- [ ] Prove the kernel spreads datagrams across the workers. The test shows only
      that the sockets bind. Distribution differs between Linux and macOS and
      belongs with the benchmark work in phase 04.
- [ ] Move the slow path off the worker. A query is answered inline, so a
      pipeline that waits blocks that worker. Nothing waits in this phase; phase
      02 adds upstream queries and needs this.
- [x] Metrics by transport: queries received, responses sent, and malformed
      packets. The pipeline records them, because it is the one place that knows
      the opcode and the response code.
- [ ] Metrics per worker: datagrams received and dropped, and the kernel's own
      drop counter. Tracked in `09-observability-skeleton.md`, which owns the
      whole metric set.
- [ ] Socket buffer sizes (`SO_RCVBUF` and `SO_SNDBUF`) from configuration.
      Needs phase 03.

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
