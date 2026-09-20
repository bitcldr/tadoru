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
- Each worker: `recv_from` -> spawn -> parse -> pipeline -> serialize -> `send_to`.
  Phase 01 ran all of that inline, because nothing in the pipeline waited. Phase 02
  added forwarding, and a forwarded query waits up to three seconds, so one slow
  lookup would hold every other query on that socket, including the ones this
  server answers from its own data.
- The plan was to spawn only the slow path and keep the fast one inline. The
  transport cannot make that split: which path a query takes is what routing
  decides, and routing is in the pipeline. The pipeline could make it, by
  answering immediately or handing back work to defer, and that is the shape to
  try. Spawning everything is what phase 02 built, because it is correct and
  small. Phase 04 benchmarks the two.
- The number of tasks per worker is bounded (256). Without a bound, a flood spawns
  a task per datagram, which is memory an attacker chooses the size of. The permit
  is taken **before** the read, so a worker at the bound stops reading and the
  datagrams queue in the kernel instead of in this process.

### Buffers

- One receive buffer per worker, reused for every datagram. It stops there:
  since phase 02 each query is copied out of that buffer into its task, and each
  task builds its own answer buffer, so a query costs two allocations in the
  transport plus whatever the pipeline allocates. Phase 01 allocated nothing
  here, and the spawn is what changed it. A buffer pool would take both back,
  and phase 04 measures whether the cost is worth removing (heaptrack or dhat).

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
      the life of the process. That held while queries were answered inline. Since
      phase 02 each query is copied into its own task and each task builds its own
      answer buffer, so a query costs two allocations here. A pool would take them
      back, once a measurement says it matters.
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
- [x] Move the slow path off the worker. Done in phase 02, when forwarding gave
      the pipeline something to wait for: each query runs in its own task, and
      256 of them per worker may be in flight at once. The permit is taken
      before the read rather than after, so a worker at the bound stops reading
      and the queue stays in the kernel, where an attacker's datagrams cost us
      nothing. `a_stalled_query_does_not_block_the_next_one` is the test.
- [x] Metrics by transport: queries received, responses sent, and malformed
      packets. The pipeline records them, because it is the one place that knows
      the opcode and the response code.
- [ ] Metrics per worker: datagrams received and dropped, and the kernel's own
      drop counter. Tracked in `09-observability-skeleton.md`, which owns the
      whole metric set.
- [ ] Socket buffer sizes (`SO_RCVBUF` and `SO_SNDBUF`) from configuration. Phase 03 built the
      configuration, so this waits on nothing but a reason to set them.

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
