# UDP Transport

Tracked in [#6](https://github.com/bitcldr/tadoru/issues/6).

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

### A failed read does not end the worker

A worker returned every error it did not recognize. When a listener returns,
`main.rs` ends the process. So one `ENOBUFS` under a flood stopped the whole
server. Review found it.

No read error ends a worker now. Both transports share the rule, and
`server/src/lib.rs` holds it.

- An error about one peer costs nothing. The ICMP of an answer that bounced off a
  closed port arrives here, and it says nothing about the next datagram.
- Any other error counts. The first 100 in a row read again at once, and every
  failure past that waits a millisecond first.
- A read that works clears the count. A failure beside a success costs nothing
  either.

The threshold is what makes the two classes safe to get wrong. Rust names a kind
for some of the errors about one peer and leaves the rest uncategorized. A full
descriptor table lands there as well. Review named five errnos that Linux
reports from `accept` and asks a caller to retry, and four of them land in the
wrong class here. One in the wrong class costs a millisecond, and only once the
loop has read nothing 100 times in a row.

The wait is a millisecond rather than the 50 of an earlier draft, which is review
again. A failed accept can take a connection out of the kernel's queue, so a good
connection waits behind every bad one. A thousand of those cost a second here and
cost 45 seconds at 50 milliseconds each. A millisecond is still 1000 attempts a
second rather than millions, which is what keeps a stuck loop off its core.

A worker never gives up. An earlier draft of this ended the worker after 30
seconds of failures, so the process exited and a supervisor started a new one.
Review named what that costs under descriptor pressure. The restart drops a
thousand healthy connections, it frees nothing the machine wants, and systemd
stops restarting a unit after five tries.

What that gives up is the one error a retry cannot fix. A closed descriptor fails
every call, and this loop tries for ever rather than reporting it. Nothing closes
the descriptor a loop owns, so the case needs a bug here to reach. The counter
below is the report until phase 18 gives a watchdog something to read.

Every failure increments `dns_listener_errors_total`, which carries a `transport`
label. A run of them writes one warning at the start and another every 10000
failures. One line per failure is a second denial of service this server performs
on itself.

### Config and lifecycle

- Listen addresses come from the config snapshot; the listener manager reconciles
  actual sockets against desired state on config change (hot reload, phase 03 doc).
- Socket receive/send buffer sizes (`SO_RCVBUF`/`SO_SNDBUF`) become settings with
  `11-console-parity/06-transport-settings.md`. Absent, the kernel default stays. A revision applies
  them to the sockets that run. Drops under burst show up as `dns_udp_kernel_drops_total` in metrics
  (read from /proc/net/udp on Linux, see "Metrics of a worker").
- Port 53 needs privilege: bind before dropping privileges, or
  `CAP_NET_BIND_SERVICE` on Linux (packaging, phase 04).

### Metrics of a worker

A worker is named by the `address` of its listener and its `worker` number among the
workers of that address, from 0. Two addresses each have a worker 0, so the address is a
label too. A reload that retires an address leaves its series until the process ends,
because the exporter removes none by name. The handles are made once, when the worker
starts, so a datagram costs one atomic add.

- `dns_udp_datagrams_received_total` counts every datagram the worker read, before it
  checked anything.
- `dns_udp_datagrams_dropped_total` adds a `reason`: `oversized` for a datagram past the
  size limit, `proxy_header` for one whose PROXY header was refused or whose client no rule
  can name, and `silent` for one that the pipeline answered with silence. The last overlaps
  `dns_malformed_packets_total` and `dns_rate_limited_total`, which say why. This one says
  which worker got no answer to how many. A datagram whose answer could not be sent is not
  here, because a failed send says nothing about the datagram.
- `dns_udp_kernel_drops_total` is the number the kernel keeps for the socket: datagrams it
  dropped before a worker saw them. Nearly always the receive queue was full. The kernel
  also counts a datagram with a bad checksum and one that a socket filter refused.

**The kernel counter reads `/proc/net/udp` and `/proc/net/udp6`, so it exists on Linux
alone.** Several workers share one address, so the address does not name a row of the
table. The inode does: `stat` of the descriptor under `/proc/self/fd` reports the inode of
a socket, and each row has it as a column. Both are plain reads, so no `unsafe` is needed.
A system without the table, and a socket with no row in it, get no series, which says
"unknown" where zero would say "no drops". A task reads the table every ten seconds, in a
blocking task, because the table lists every UDP socket on the host. The kernel keeps the
number in 32 bits and it wraps, and the table writes it as a signed number, so the task
reads the bits as unsigned and adds the growth since the last read, across a wrap too. A
listener that ends loses what the kernel dropped since its last read, up to ten seconds.
A last read at the end is not worth its cost: a listener usually ends by being cancelled,
which runs no more code, so the read would need a guard that blocks in `Drop`.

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
- [x] No receive error removes the worker. The first 100 failures in a row read
      again at once. Every failure past that waits 50 milliseconds. So a misread
      error kind costs a working worker nothing. The rule is in
      `server/src/lib.rs`, and its tests build the errors rather than a socket that
      fails on demand.
- [x] `dns_listener_errors_total` with a `transport` label, and one warning per run
      of failures rather than one per failure.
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
      macOS, and this workspace denies unsafe code. Where it opens a socket of
      both families rather than an IPv6 only one, that socket gives a real IPv4
      client as `::ffff:192.0.2.1`. Then the listener reads the peer as IPv4
      rather than dropping it, `arrived_on` is read for each datagram, and the
      local address of a TCP or QUIC connection on such a socket is read as IPv4
      too. Every other listener keeps the drop
      (`04-blocking-and-first-deploy/05-client-identity.md`).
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
- [x] Metrics per worker: datagrams received and dropped, and the kernel's own
      drop counter. Tracked in `09-observability-skeleton.md`, which owns the
      whole metric set. See "Metrics of a worker" above. The kernel counter is Linux only.
- [ ] Socket buffer sizes (`SO_RCVBUF` and `SO_SNDBUF`) from configuration.
      `11-console-parity/06-transport-settings.md` builds it, as `udp_receive_buffer_kib` and
      `udp_send_buffer_kib`.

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
