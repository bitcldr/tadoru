# Transport Settings

Tracked in [#567](https://github.com/bitcldr/tadoru/issues/567).

## What

This feature adds the settings of transport of the console of the reference server that Tadoru
lacks.

- `edns_answer_payload` sets the largest answer over UDP that this server sends to a client, and the
  size that its answers offer. `edns_upstream_payload` sets the size that this server offers to the
  servers it asks. Both are 1232 by default, as today.
- `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds` and `tcp_write_timeout_seconds` set the
  waits of a TCP connection. They are 10 seconds each by default, as today.
- `tcp_backlog` sets how many connections wait for the accept of a TCP listener. It is 128 by
  default, as today.
- `udp_receive_buffer_kib` and `udp_send_buffer_kib` set the socket buffers of each UDP listener.
  Absent, the kernel default stays, as today. A revision applies these three to the sockets that
  run. This is the open task of `01-wire-format-and-transports/05-udp-transport.md`.
- An entry of a DNS listener can name a device, such as `192.0.2.1:53@eth0` or
  `10.8.0.1:53@vrf-blue`. The listener then takes queries from that interface or that VRF (a virtual
  routing and forwarding table) alone.
- `rate_window_minutes`, `rate_prefix` and `rate_udp_queries_per_minute` shape the limits of
  queries: the window that a count runs over, the prefix that groups the clients, and a separate bar
  for UDP.
- A deny entry, such as `!10.1.0.0/16`, can stand in `allow_recursion`, `encrypted_allow_recursion`,
  `api_trust` and `http_trust`.

## Why

The Listening tab and the Safety tab of the console wait for this feature. The rows of
`tadoru-console/docs/07-parity/00-phase.md`, "Where each function goes", are:

- "Parallel queries of recursion, and the EDNS payload size", on DNS, Resolving tab (with 11.05)
- "Query limits by UDP and TCP, with a prefix length and a window", on DNS, Safety tab
- "TCP timeouts and backlog, UDP buffers, an interface or a VRF", on This node, Listening tab
- "Deny entries in `allow_recursion`, `api_trust` and `http_trust`", on This node, Listening and
  Disk and API tabs

Without it:

- A network that drops fragments loses every answer larger than its path takes, and a network that
  carries large datagrams pays a TCP retry for each answer over 1232 bytes. The network to the
  clients and the network to the internet are often not the same.
- A slow link, such as a satellite or a VPN, closes TCP connections that a client still uses.
- A burst of datagrams fills the default socket buffer of the kernel, and the kernel drops them.
  `dns_udp_kernel_drops_total` counts them, and nothing lets the operator act on the count.
- On a host with a VPN or a VRF, an address can move between interfaces. A listener cannot keep to
  one of them.
- A house behind a carrier NAT shares one address with its neighbours, and the fixed `/24` groups
  them all into one limit.
- An operator who allows `10.0.0.0/8` cannot leave out one subnet of it without writing every other
  subnet by hand.

## Spec

- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) section 6.2.5: the payload size is the
  largest UDP message that the sender can take. Values under 512 are read as 512.
- [DNS Flag Day 2020](https://www.dnsflagday.net/2020/): 1232 bytes avoids IP fragmentation on most
  paths, and is the default of this server today.
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) section 6.2.3: a server closes an idle
  TCP connection after a timeout, and a few seconds is the advice.
- The Linux socket options `SO_RCVBUF`, `SO_SNDBUF` and `SO_BINDTODEVICE`, from `socket(7)`. The
  facts below come from the kernel source of `net/core/sock.c`, which the plan pass read at the tags
  v5.6 and v5.7:
  - The kernel caps a buffer at `net.core.rmem_max` or `net.core.wmem_max`, doubles the value for
    its own accounting, and reports the doubled value. A floor of the kernel applies too. A buffer
    set on a socket that is bound already applies at once.
  - A second `listen` on a listening TCP socket sets its backlog again. The kernel caps the backlog
    at `net.core.somaxconn`.
  - Since Linux 5.7, `SO_BINDTODEVICE` needs `CAP_NET_RAW` only where the socket is bound to a
    device already. Linux 5.6 asks for it always. A security module can still refuse the call.
  - A VRF is a device, so the same option binds a socket to a VRF ([kernel VRF
    documentation](https://docs.kernel.org/networking/vrf.html)).
  - A run on Linux 5.10, as a user with no capability, showed the same. A receive buffer of 64 KiB
    read back as 128 KiB. A buffer of 64 MiB read back as twice `net.core.rmem_max`. A first bind to
    `lo` passed, and a second bind to another device failed with `EPERM`. A device that does not
    exist failed with `ENODEV`.

## Design

Crates: `core` for the access list, the form of a listen entry and the device of a served listener.
`config` for the settings and their checks. `server` for the socket options and the TCP waits.
`pipeline` for the payload size of an answer, the trust of a proxy and the rate limits. `resolver`
takes the upstream payload through the builder that it has. `api` for the trusted proxies of the
API. `tadoru` for the wiring and the listeners.

### The EDNS payload sizes (decision 311)

`server.toml` gains two settings, each 512 to 4096 bytes, 1232 by default:

| Setting                 | What it does                                                                     |
| ----------------------- | -------------------------------------------------------------------------------- |
| `edns_answer_payload`   | The largest answer over UDP that this server sends, and the size its answers offer |
| `edns_upstream_payload` | The size that this server offers to a forwarder and to each server of the walk   |

Two settings, because the network to the clients and the network to the internet differ. A LAN can
carry 4096 bytes where the path upstream drops fragments.

**Answers.** Today `MAX_UDP_PAYLOAD` of `tadoru/src/main.rs` is 1232, and the binary passes it once
to `Listeners::new`, for the life of the process. It reaches each query in
`QueryContext::max_udp_payload`.

- The listener passes `MAX_DATAGRAM` (4096) as its hard cap, because a UDP socket of this server
  reads at most that much.
- `DnsService::handle` and `DnsService::handle_stream` fold the setting into
  `QueryContext::max_udp_payload` once, at the top: the smaller of the cap and `edns_answer_payload`
  of the snapshot that answers. So every reader of the field gets it, with no change of its own.
- The readers of today are the answer of a query, the refusal of a stream query over a rate limit
  (`Message::refusal_to`), the answers of a zone transfer (`transfer.rs`), and the answers of an
  UPDATE (`update.rs`). Every stream listener passes the field too: DoT, DoH, DoQ and HTTP/3.
- The largest UDP answer is the smallest of that value and the size that the client offers. A client
  with no OPT record gets 512, and an offer under 512 is read as 512, as today.
- An answer that does not fit is cut with TC set, as today.
- The OPT record of every answer offers `edns_answer_payload`, through `Message::response_to`. A
  stream answer does too, and a stream answer is never cut for the UDP size.
- A revision applies it at the next query, with no new socket.

What task 8 built:

- `config::Server::edns_answer_payload`, 512 to 4096 and 1232 by default, with its rule in
  `Server::RULES` and its block in the default `server.toml`. `pipeline::Settings` carries it, and
  the binary sets it from each revision.
- `MAX_UDP_PAYLOAD` of `tadoru/src/main.rs` is 4096 now, the largest datagram that a socket of this
  server reads (`MAX_DATAGRAM` of `server/src/udp.rs`). The binary passes it to `Listeners::new`,
  and each listener passes it as before.
- The fold is in `DnsService::answer`, the body that `handle` and `handle_stream` share, right
  after the one read of the policy: `ctx.max_udp_payload` becomes the smaller of the cap and the
  setting. It comes before the check of the claims, the rate limit, an UPDATE and the parse, so
  each reader of the field reads the folded value. The readers of the field do not change.
- The default keeps the bytes of every answer: at 1232 under the cap of 4096, an answer is the
  answer of the cap of 1232 of before. A test holds that, over UDP and TCP.
- Where the client offers less, the answer is cut to that size, and its OPT record still offers
  the setting, which is this server's own size, by the choice of this design (RFC 6891 section
  6.2.4), and never more than the 4096 that the server reads. The design left this open, and this
  is the rule of `Message::response_to` today. A client with no OPT record gets 512, the size of
  RFC 1035 section 4.2.1.
- The cap is `server::udp::MAX_DATAGRAM`, now a public `u16`, so the cap of the listener and the
  size that a socket reads cannot drift apart (review EP-A-006). A fuzz target and its replays
  build their service with `DnsService::with_answer_payload(u16::MAX)`, so the limit of the input
  alone decides, as before the setting (review EP-A-002).

**Upstream.** `UpstreamClient::with_payload_size` exists, and clamps its value to 512 and 4096. The
builder of the forwarding client and the builder of the walking client in the binary call it with
`edns_upstream_payload`. A revision builds a new client, so it applies there. The fallback without
OPT of today keeps its rule.

What task 9 built:

- `config::Server::edns_upstream_payload`, 512 to 4096 and 1232 by default, with its rule in
  `Server::RULES` (the range of `edns_answer_payload`) and its block in the default `server.toml`.
- `build_forwarding` and `outbound_client` of `tadoru/src/main.rs` call
  `with_payload_size(settings.edns_upstream_payload())`. The second builds the client of the walk,
  of priming and of the refresh of a stub that learns its servers. A `[[forward]]` takes the
  `Resolution` of the forwarding, so it offers the setting too. Each revision builds both clients,
  so a change applies to the next query. A test drives a real walk from a root hint that a route
  of `resolver` sends to a server on loopback (the dev feature `test-routes`).
- The client of the DNS-01 probe of ACME (`client_of` in `tadoru/src/dns01_wait.rs`) offers the
  setting too (review EU-C-001). A TXT set of a name can hold several values, so its answer can
  pass 512 bytes, and an operator who lowers the size for a path that drops fragments needs the
  probe to follow. A test cuts such an answer at 512 and reads it over TCP.
- The fallback is that of `UpstreamClient` (RFC 6891 section 6.2.2): a FORMERR or a NOTIMP with no
  OPT record is asked once more with no OPT record, and a FORMERR that carries one is not. The
  retry runs only where the query does not need the record (`edns_required`): validation off, no
  DO bit and no client subnet option in the request, and a plain UDP or TCP upstream. Otherwise
  the refusal fails that attempt (review EU-C-002), as `manual/troubleshooting.md`, "An upstream
  that does not take EDNS", says. Tests hold both at 1400.
- On a path that drops fragments, an answer larger than the path is lost each time, and task 9
  did not fall back to a smaller size after a reply that does not arrive (review EU-A-002). Task
  9b does.

What task 9b built (decision 418):

- `resolver::Offer` is the state of one client question: the size of the client, until a datagram
  with an OPT record that offered more than 1232 times out, and at most 1232 from then on (RFC
  6891 section 6.2.5). It never goes back, and it dies with the question. 1232 is 1280, the
  smallest MTU of IPv6, less 40 bytes of IPv6 header and 8 of UDP header. It is below the 1280 to
  1410 of the RFC, on the side of an answer that fits. The step to 512 is not built.
- Each `Sends` carries an offer, and the datagram of `UpstreamClient::attempt` offers what it
  says. The stream after TC, a TCP upstream and the encrypted transports keep the setting: a
  stream is not fragmented, and QUIC sizes its own packets. Only the size changes. The OPT record,
  DO, CD, the client subnet option and the padding stay, so `edns_required` does not gate it.
- What starts it: `TimedOut` of the datagram itself, where it carried the record and offered more
  than 1232, the whole timeout or one that the deadline cut short. A TC reply, a reply of any
  kind, a socket error, a datagram sent without the record (by a mark or the retry after
  FORMERR), a timeout of a stream and an exchange dropped while it waits start nothing.
- Who shares it: `Budget` holds one offer, and `Sends::spending` takes it, so every exchange of a
  walk shares it, with its lookups, its chase, priming and the forwarders of a stub. The
  `Schedule` of a forwarded resolution takes the offer of its budget where it has one, and a new
  one otherwise, and gives it to the probe of an upstream at rest and to each attempt
  (`Sends::offering`, review EF-A-005). A single exchange, such as the DNS-01 probe, has its own,
  so its loss changes no later query. The tries of a question of the refresh of a learned stub
  share one since task 9e.
- What an operator sees: `dns_upstream_payload_fallbacks_total` counts each start, once per offer
  however many exchanges time out at once: once per question, the probe of an upstream at rest
  included, and once per single exchange. It counts a question that fails after it, and one that
  sends nothing more, so it is no count of answers saved (review EF-A-004). One debug line names the server and the size. The manual says the
  cost: one timeout of the question, 2 seconds of 3 by default.
- A memory of a server across questions was not built in 9b. Task 9f builds it.

What task 9c built (decision 418, review EF-P-001):

- A walk asks each address one whole question once. Where the zone has one address, or a hedge
  sent to both before either timed out, the datagram at 1232 had no address to go to, and the
  zone failed. So `Iteration::ask` keeps the first address of the zone whose own datagram of more
  than 1232 bytes got no reply. `Exchange::lost_large` says it of an exchange, from what its
  `Sends` saw, and `Lost` carries it for the half of a hedge that the walk does not read. A half
  that got TC and then lost its stream lost no datagram, so it is not the one, and the half beside
  it is (review EF-C-001). Where every server of the zone was asked and none answered, that
  address is asked once more, at 1232: the one exception to one whole question per address. Once
  per zone and question.
- A zone is marked failing only where every server was silent for its whole wait and the retry
  at 1232 waited its whole time and stayed silent too; the walk then answers Unresolvable. A retry
  that the deadline cuts says nothing, as any cut wait says nothing: the zone stays unmarked and
  the walk answers DeadlineSpent (decision 421). A live server that answers the retry a moment
  past the deadline would otherwise be marked, and every name under it fail for a minute without
  a query (review EF-C2-001). The cost: under 2 seconds a wait and 3 a question, the retry has
  about one second, so a dead zone of one address is not marked, and each later question to it
  pays its deadline (review EF-A-001, which a first fix marked on any silent retry). A server that
  drops fragments but answers TC to a datagram at 1232 replied, so it is never marked.
- The retry goes through the same loop as any address: the deadline, the walk budget
  (`walk.permit`), the allowance of the address (its datagrams of three), the step of the path and
  the health of the server. A server asked after the question fell back offered 1232, so its
  silence earns no retry, and neither does a setting of 1232 or less. Tests hold the bound of the
  walk, a deadline that leaves no time, and an allowance whose two datagrams were spent before
  the third lost its answer: none sends a retry.

What task 9d built (decision 418, review EF-P-002):

- The pipeline chases a forwarded answer after the resolution, with chain questions of its own,
  each a new resolution or a new walk. Each started with a new offer, so a question that fell
  back to 1232 asked its DNSKEY and DS questions at the setting again, lost them, and spent the
  deadline. Now `Forwarder::forward_traced` makes one `Offer` for the question, and hands it to
  the resolution (`Resolution::resolve_offering`) and to the chase. The chase passes it to each
  chain question, on every route: to forwarders through `resolve_offering`, to the walk from the
  root through `Iteration::resolve_unjudged`, and to the walk of a stub through
  `StubWalk::resolve_offering`. A walk takes it with `Walk::offering`, which gives it to its
  `Budget`. The walk of a stub whose reply the pipeline chases shares it with that chase too.
- A chain question that another question leads in the single flight of the chain store goes out
  with the offer of the leader, and the waiters send nothing.
- A later half of a chase across routes (ADR-179) started with an offer of its own, which task 9g
  ends. The probes of the routes keep an offer of their own.
- A test runs a cold validated question under the policy of the server, 2 seconds an attempt and 3
  a question, through a path that drops each reply of more than 1232 bytes. The first datagram is
  lost, and the second and each of the three chain questions offer 1232, come back cut and are
  read over TCP. The answer is Secure inside the 3 seconds. A second test runs a validating stub
  behind such a path: the walk of the stub falls back, and the chase of its reply asks the keys of
  the stub on the stub and the DS and the root keys on the forwarder at 1232. Resolver tests hold
  `Iteration::resolve_unjudged`, `StubWalk::resolve_offering` and `Walk::offering` on the wire
  (review EF-C-003). A pipeline test asks the walk from the root a chain question through
  `Forwarder::ask_unjudged`, as a chase asks it: handed the offer of a question that fell back,
  the walk asks the root at 1232, priming included.

What task 9e built (decision 418):

- The refresh of a learned stub (`tadoru/src/learned.rs`, `ask`) asks each question of a primary
  up to three times over UDP. Each try built its own `Sends`, so its own offer, and a try after a
  lost datagram of more than 1232 bytes asked the same size again. Now each question makes one
  `Offer`, and each try calls `exchange_counted` with `Sends::within(allowance).offering(&offer)`.
  `exchange` built the same `Sends` with an offer of its own, so the allowance and the count stay
  as they were. The next question of the refresh starts at the setting again.
- The counter counts once per question of the refresh, not once per lost try.
- A test puts a primary behind a path that drops the answer to a query that offers more than 1232.
  Each of the four questions is heard at 4096 and then at 1232, and the refresh learns its server.

What task 9f built (decisions 432 and 433, review EM-P-001 to EM-P-008):

- `resolver::PayloadMarks` holds the servers that lost a large datagram, by address and port,
  each for one minute (`MARK_LIFE`), at most 4096. A full table drops the marks that ended, and
  where none ended, the 256 that end soonest, the oldest, in one scan. A lookup reads one entry.
  It drops the marks that ended at most every 10 seconds, and a count keeps an empty table free of
  the lock. With no lookup, nothing sweeps, so ended marks wait in memory, within the bound.
- Under a writer that marks new servers into a full table without a stop, about 500,000 marks a
  second, four threads that look up wait about 0.5 µs at the median, 15 µs at the 99th
  percentile and 80 µs at the 99.9th, in a release build (review EM-P-006). The first version
  dropped one mark per scan: each mark then held the lock for a scan of 15 µs, and a lookup waited
  16 ms at the 99th percentile. A real stream of marks is far slower, because each mark needs a
  whole timeout of a query.
- The key is the destination alone. Only the UDP datagram of plain DNS reads or writes the table:
  the stream after TC, TCP and the encrypted transports keep the setting. So a node with several
  source addresses, NAT or anycast shares one mark per server across its paths.
- What marks a server: the loss of 9b (a timeout of a datagram with an OPT record that offered
  more than 1232), where the deadline of the exchange was a whole timeout of the client from the
  send. The caller that chooses the deadline says so with `Sends::uncut`: the forwarding
  `Schedule` (`Attempt.full`), the probe of an upstream at rest, the walk (`until == full`), each
  half of a hedge, and the refresh of a learned stub. Every other exchange marks nothing, which
  fails safe. Each server whose datagram was lost is marked, not only the one that started the
  fallback of its question. A live mark keeps its end: a second loss does not renew it.
- What a mark does: the datagram offers the least of the setting, the offer of the question and
  1232. It never raises a setting below 1232, and it never turns the offer of the question, so
  the other servers of that question keep the setting.
- What forgets a mark: mostly its end, or a change of `edns_upstream_payload`.
  `DnsService::marking` calls `PayloadMarks::follow` with the size of the forwarding client, which
  the binary builds from the same setting as the walk's client. Each mark carries the size of the
  client that lost the datagram, and `mark` refuses a size other than the one the table follows,
  so a query still in flight under the old size cannot mark after the change (review EM-A-001).
  An eviction forgets a mark too, and so does a UDP reply of that server that the client accepted
  and that one packet of 1500 bytes cannot carry: more than 1472 bytes on the wire from an IPv4
  server, more than 1452 from an IPv6 one (`PayloadMarks::proves_fragments`, decision 436). The
  size its OPT record offers does not count. A reply of 1233 to 1472 bytes fits one packet on
  most paths, so it proves nothing, and neither does a reply at 1232 with TC or a timeout at
  1232.
- Who shares it: `DnsService` holds one table for its life, and `marking` gives it to the clients
  of the forwarders and of the walk of each policy (both `WalkBase` kinds, so the walks of stubs
  and priming, and the forwarding `Resolution`, which the forwarders of a stub and each
  `[[forward]]` take), so a reload and a rebuild of the stubs keep it. The
  refresh of a learned stub reads it through `DnsService::payload_marks`. The DNS-01 probe and
  NOTIFY have none. A restart forgets it, and nothing of it is on disk.
- The 9c retry: a marked server is offered 1232, so its silence is no loss of a large datagram and
  earns no retry. Decision 432: a dead zone of one address, setting above 1232. The first question
  waits at the setting and marks the server, and the deadline cuts its retry: DeadlineSpent, the
  zone unmarked, as in 9c. A second question within the minute asks at 1232 at once. Where that
  wait runs its whole timeout, the zone is marked failing by the rule of every zone, and later
  questions fail at once for `failure_ttl`. A wait that the deadline cuts never marks a zone.
- The cost of a chance loss (decision 433): up to a minute of queries at 1232 to that server. Its
  large answers then need TCP, and where TCP does not finish inside the deadline, the question
  fails, though the server serves TCP.
- What an operator sees: `dns_upstream_payload_marks_total` counts each new mark, a mark after an
  end or an eviction included. `dns_upstream_payload_fallbacks_total` keeps its meaning: one
  start per shared offer. Two servers lost in one question are one start and two marks, and a cut
  loss is a start and no mark. Neither counter proves a loss of fragments or a saved answer. One
  debug line names each mark and each mark forgotten by a large reply.

What task 9g built (decision 418, review EM-P-004):

- A client question that `ask_elsewhere` sends to a forwarding route that validates has one
  `Spend` for all its halves (ADR-179 point 5). `Spend` now holds one `Offer` too, made with it.
  `Forwarder::forward_traced` takes it for the resolution and the chase of each half, the first
  half included, and `Forwarder::recurse` for the walk of a stub and for the walk from the root.
  So a loss of a datagram of more than 1232 bytes in one half makes every half after it offer 1232.
- `Iteration::resolve_sharing` takes the offer. Its branch with a validator builds its walk with
  `Walk::offering`, and its branch without one calls `resolve_offering` and gives the share back
  as it came.
- Unchanged: a chase out of a zone of this server or out of a stub has no `Spend`, so each of its
  routes keeps an offer of its own. A half that joins the flight of another question sends nothing
  of its own. A later half on another route, such as a `[[forward]]` on the LAN behind a public
  first half, takes a fallen offer too, and its large answers come back with TC and go over TCP.
- Tests: an alias of the ordinary route whose first datagram at 4096 is lost leaves for a
  `[[forward]]`, and its server hears 1232 on every datagram, and 4096 where the path carries
  4096. The same holds for an alias into a stub, and for an alias out of a validating
  `[[forward]]` into a name of the walk from the root: priming, the keys of the root, the DS of the
  forward and the target all offer 1232 at the root (review EM-A-004). A resolver test holds both
  branches of `resolve_sharing`, handed an offer that fell back and a new one. A chase across
  three routes, where a loss in the second half makes the third offer 1232, has no test.

The manual row of each says the cost of a value above 1232: an answer that is fragmented on the way
can be lost, or forged by a fragment attack.

### The waits of a TCP connection (decision 312)

`node.toml` gains three settings. Each applies to plain TCP and to DNS over TLS, which run one loop
(`server/src/tcp.rs`).

| Setting                     | Default | Range        | What it does                                                           |
| --------------------------- | ------- | ------------ | ---------------------------------------------------------------------- |
| `tcp_idle_timeout_seconds`  | `10`    | 1 to 300     | How long a plain TCP connection can wait for a query                   |
| `tcp_read_timeout_seconds`  | `10`    | 1 to 60      | How long the rest of a message can take, once its length arrived       |
| `tcp_write_timeout_seconds` | `10`    | 1 to 60      | How long one answer can take to reach the client                       |

- Today these are the constants `IDLE_TIMEOUT`, `READ_TIMEOUT` and `WRITE_TIMEOUT` of `tcp.rs`. The
  defaults keep their values.
- `READ_TIMEOUT` and `WRITE_TIMEOUT` stay, because DoQ (`doq.rs`) and HTTP/3 (`http3.rs`) import
  them, and the comment of `SHUTDOWN_BOUND` in `https.rs` ties to the write wait. They are renamed
  `QUIC_READ_TIMEOUT` and `QUIC_WRITE_TIMEOUT`, and keep their 10 seconds. Only the loop of TCP and
  DoT reads `Waits`.
- A connection reads the three values once at its accept, from the snapshot that runs, into a
  `Waits` of its own. So a revision applies them to each new connection, and a connection that runs
  keeps the values it started with.
- **The idle wait** reaches the first wait of a connection too. `starts_as_dns` waits for the first
  octets before the loop starts, with the fixed `IDLE_TIMEOUT` today. It takes the idle wait of the
  connection. So a client gets the same wait before its first query and between queries.
- The idle wait applies to plain TCP alone. DNS over TLS keeps its own idle wait of 30 seconds
  (`tls.rs`), because a TLS handshake costs more, and the profile of each transport holds its own. A
  setting for the idle wait of DoT is a later task.
- **The read wait** is what closes a client that sends one byte a second to hold a place. The manual
  row says so, and says that a long value lets one client hold a place for longer.
- **The write wait** reaches each place that waits on a write today. One is the writer of the
  connection. Two are the paths of the drain of a connection that closes. The last are the waits of
  the queue of a zone transfer.
- These waits keep their constants: the wait for a PROXY header (`PROXY_HEADER_TIMEOUT`), the TLS
  handshake (`HANDSHAKE_TIMEOUT`), DNS over HTTPS (`https.rs`), DoQ and DoH over HTTP/3. Each has a
  rule of its own, and the item of the phase names the TCP waits.

What task 10 built:

- `config::Node` reads the three settings, 1 to 300 seconds for the idle wait and 1 to 60 for the
  other two, 10 each by default, with their rules in `Node::RULES` and their blocks in the default
  `node.toml`. `tcp_idle_timeout`, `tcp_read_timeout` and `tcp_write_timeout` give each as a
  `Duration`.
- `server::tcp::Waits` holds the three, and `Waits::DEFAULT` holds 10 seconds each. The design did
  not say how a revision reaches a connection. `server::tcp::LiveWaits` is a live value, as the
  HTTP settings are (`LiveHttp`): `Listeners` of `tadoru/src/listeners.rs` stores the waits of
  each revision at its commit, before a listener starts, and `tcp::serve_bound` and
  `tls::serve_bound` take it. The closure of each accept loads it once, so the connection keeps
  that copy. No new socket and no restart of a listener. The store at `Listeners::commit` is the
  boundary: the pipeline takes the new revision before that commit, so a connection accepted
  during the commit can keep the waits of the revision before (review TW-C-005).
- `Profile` carries `waits` in place of `idle_timeout`. Plain TCP takes the three. DNS over TLS
  takes them through `dot_waits`, which keeps its own idle wait of 30 seconds.
- Each wait reaches its place: `starts_as_dns` takes the idle wait of the connection, the read of
  a body takes the read wait, and the writer, `drain_bound`, `drain_half_closed` and the queue of
  the terminator of a zone transfer (`transfer::Streams`, which holds the write wait) take the
  write wait.
- `READ_TIMEOUT` and `WRITE_TIMEOUT` of `tcp.rs` are `QUIC_READ_TIMEOUT` and
  `QUIC_WRITE_TIMEOUT`, 10 seconds each, which DoQ and HTTP/3 import. `IDLE_TIMEOUT` of `tcp.rs`
  is gone. `doq::serve` takes no `Waits`, so a TCP setting cannot reach a stream of DoQ.
- `12-zone-replication/02-axfr.md`, `08-encrypted-transports/07-proxy-protocol.md`, `02-doh.md`
  and `03-doq.md` named `WRITE_TIMEOUT`. They now name the write wait of the connection, or the
  waits that DoH and DoQ keep.
- The one bound of the writer and the close after a read timeout, from the commit before this
  task (review TW-C-001), is the write wait of the connection.
- The tests run on real sockets in real time, with waits of a fraction of a second. The write
  test sets a receive buffer of 4096 octets on the client and asks for 100 answers of about 50 KB
  each, so the buffers of the kernel fill.

### The options of a listening socket (decisions 317 and 320)

Three settings of `node.toml` set options of each socket of a DNS listener:

| Setting                  | Default            | Range            | What it does                                               |
| ------------------------ | ------------------ | ---------------- | ---------------------------------------------------------- |
| `tcp_backlog`            | `128`              | 16 to 4096       | Connections that wait for the accept of a TCP listener     |
| `udp_receive_buffer_kib` | The kernel default | 64 to 65536 KiB  | The receive buffer of each UDP socket of a DNS listener    |
| `udp_send_buffer_kib`    | The kernel default | 64 to 65536 KiB  | The send buffer of each UDP socket of a DNS listener       |

- `tcp_backlog` applies to every TCP listener of DNS: plain TCP, DoT, DoH and the plain HTTP
  listener of a proxy (`http_listen`). It is the argument of `listen` in `server::tcp::bind`, where
  `listen(128)` stands today. `quic_backlog` stays the backlog of QUIC.
- The buffers apply to each socket of each UDP worker, and to the sockets of DoQ and of DoH over
  HTTP/3. `server::udp::bind` and `server::quic::bind` set them on a new socket after
  `handle::Udp::of` has read its defaults, and before the bind. `server::listening_socket` never
  sets them, because a buffer set there comes before the handle, which would keep it as the
  default (review SH-A-002).
- `SO_RCVBUFFORCE` is not used. It needs `CAP_NET_ADMIN`, and ADR-035 keeps the service to
  `CAP_NET_BIND_SERVICE` alone.

**A revision applies them to the sockets that run (decision 320).** Linux applies a buffer to a UDP
socket that is bound already. A second `listen` sets the backlog of a listening socket again. So a
change of these three needs no new socket and no restart.

- Each running listener keeps a handle on each of its sockets: a `socket2::Socket` from `try_clone`
  at its bind. quinn and the workers own the sockets themselves, and the handle shares the same open
  socket. Each handle is one more descriptor. The test of the descriptors of
  `packaging/tadoru.service` (`tadoru/tests/packaging.rs`) counts them.
- At the commit of a revision, after it is published, the binary sets the buffers and calls `listen`
  with the new backlog on each served socket whose value changed.
- A call that fails does not undo the revision, which is published already. The server writes a
  warning, and the socket keeps its old value. On Linux these calls do not fail for a value in the
  range.
- A new address takes the options of the revision at its bind, as today.
- These three need no rule of a restart, and no state of what a served socket asked for.

**A removed buffer setting gives back the default.** A socket keeps the buffer of its last explicit
value until something sets it again. So the server keeps the default before any explicit value
replaces it.

- At the bind of each UDP socket of a DNS listener, before any explicit value, the server reads the
  receive and the send buffer that the kernel gave it. The handle of the socket keeps these two
  values as the default of that socket. This holds for each UDP worker, and for the sockets of DoQ
  and of DoH over HTTP/3.
- The handle keeps the raw values. On Linux, a reset asks for the raw value halved, in the terms of
  the setting, which gives the same raw value back in the usual case. On another system, it asks
  for the raw value.
- On Linux the reset is best effort (decision 425). The kernel sets the default raw, but caps an
  explicit value at `net.core.rmem_max` or `wmem_max` and then doubles it. So a reset cannot give
  back the raw default where the raw default is odd, where half of it is above the cap, or where
  the cap was lowered after the bind below half of it. The reset then reads back another size. It
  answers both raw values, and task 12 writes a warning line that names them and the sysctl, and
  the gauge gives the size given (review SH-C-002).
- A revision that removes a buffer setting, from `Some` to `None`, sets each served socket back to
  its kept default, and reads it back. The gauge then gives that default. A revision from `None` to
  `Some` sets the value, and a revision from `Some` to `Some` sets the new one.
- On Linux, an explicit value sets a lock flag of the kernel on the socket, which stays after the
  reset. A UDP buffer does not grow by itself, so the flag changes nothing for these sockets.
- A new socket of an address bound while the setting is absent gets no call, and keeps the kernel
  default, as today.

**What the kernel gives.** The server reads each buffer back after it sets it, at a bind or at a
commit.

- On Linux, the kernel reports twice the size that it keeps for the socket. The server halves the
  raw value to get the size in the terms of the setting. Where that is less than the setting, it
  writes one warning line. The line names the address, the size asked, the size given, and the
  sysctl that raises the cap, `net.core.rmem_max` or `net.core.wmem_max`.
- On another system, the server reports the raw value, with no halving and no sysctl. Where the call
  fails, such as for a size past the limit of the system, the server writes a warning and keeps the
  value of the socket. The listener still runs.
- The gauge `dns_udp_socket_buffer_bytes{address, direction}` gives the size given, in the terms of
  the setting.
- The backlog cannot be read back. On Linux, the server reads `/proc/sys/net/core/somaxconn` and
  writes one warning line where the setting is higher, because the kernel then cuts it with no word.

What task 11 built:

- `server::handle` holds two handles. `handle::Udp` is a handle on a UDP socket of a DNS listener:
  each worker of `listen`, and the socket of each DoQ and HTTP/3 endpoint. `handle::Tcp` is a
  handle on the listening socket of a plain, DoT, DoH or HTTP address. `doh.sock`, the ACME
  responder and the doors of the API get none, because no setting of this feature reaches them.
- Each is a `socket2::Socket` from `try_clone`, behind an `Arc`, so one socket has one handle and
  one descriptor more. The bound sockets hold it, through `udp::Bound::handles`,
  `tcp::Bound::handle` and `quic::Bound::handle`. The design did not say how a handle reaches the
  commit.
- A handle holds its socket open, so the task that serves the socket holds it: the UDP listener
  holds the handles of its workers, the accept loop of `tcp.rs` that of its listening socket, and
  the accept task of a QUIC endpoint that of its socket. `Listeners::commit` puts a `WeakUdp` or a
  `WeakTcp` into the entry of the running listener, and `upgrade` gives the handle back while the
  task runs. So the sockets close when the task ends, by a stop, a failure or the drop of the
  runtime, while the listener set lives on (review SH-A-001). Tests stop a listener by a revision
  and stop the runtime, and bind the ports again.
- `handle::Udp` reads the two raw buffers when it is taken, which is in the bind, right after the
  socket opens and before any option, and keeps them as the defaults of the socket. `Udp::buffer`
  and `set_buffer` answer the size in the terms of the setting: half the raw value on Linux, the
  raw value elsewhere. `Udp::reset_buffer` answers a `Reset`: the size given, the two raw values,
  and `restored`, which says whether the raw value of the bind came back. `Tcp::set_backlog` calls
  `listen` again. Task 12 calls them.
- The sockets of today do not change: no option is set, and a TCP listener still listens with 128.
  The test of `LimitNOFILE` counts a handle for each listening socket, each UDP worker and each
  QUIC socket.
- A revision that replaces a listener binds the new sockets in its preflight while the old ones
  serve, and the commit closes the old ones after. With the handles, a revision that replaced two
  busy plain addresses passed the 8192 of the unit (review SH-C-001). So the unit allows 16384
  (decision 424), and the test of `LimitNOFILE` counts a revision that replaces every listener at
  once, the connections of the old and the new listeners together for a moment after its commit
  (review SH-C2-003), and 256 other files of the process: 14,436 in all. A limit of 14,000 is
  refused. `manual/install.md` and `manual/troubleshooting.md` say the limit and what a unit with
  8192 risks.
- A test in a child process counts `/proc/self/fd`: a plain address of three workers costs 8
  descriptors after its preflight and its commit, a revision that replaces it holds 16, and 8
  again after its commit (review SH-A-006).

What task 12 built:

- `config::Node` reads `tcp_backlog`, 16 to 4096 and 128 by default, and `udp_receive_buffer_kib`
  and `udp_send_buffer_kib`, 64 to 65536 KiB and absent by default, with their rules in
  `Node::RULES` and their blocks in the default `node.toml`. `udp_receive_buffer_bytes` and
  `udp_send_buffer_bytes` give each in bytes.
- `server::handle::Buffers` holds the two sizes that a revision asks for. `Udp::apply_buffer` sets
  one, or resets it where the size is `None`, and answers a `Given`: the size asked, a size that
  the cap cut, the default given back, or a reset that could not give it back. `Outcome` holds a
  `Given` or the error of the call. `handle::warnings` writes the lines of the sockets of one
  address: each line once, so the workers that got the same say it once, and a worker that got
  another outcome or an error says so (review SO-C-003). The line of a cut names the sysctl on
  Linux. The line of a reset gives both sizes in the terms of the setting, with the raw ones beside
  them, and names the sysctl only where half the raw default is above the cap of now (review
  SO-A-004). `handle::backlog_warning` writes the line of a backlog over `net.core.somaxconn`,
  which `handle::somaxconn` reads.
- At the bind, `udp::bind_all_with` and `quic::bind_with` set the buffers that the revision names
  after the handle and before the bind, and keep what each socket got in the bound sockets. A
  buffer that the revision does not name gets no call. `tcp::bind_with` listens with the backlog of
  the revision. `Listeners::bind_checked` binds DoT, DoH and `http_listen` through it too, in
  place of `tls::bind` and `https::bind`, which keep the default of 128. The old binds keep the
  defaults for their callers.
- The bind writes no line and no gauge. `Listeners::commit` writes the lines of each address that
  it serves for the first time, from what its bind kept, and sets its gauge from its first UDP
  socket, `Udp::publish_buffers`, after the address entered the running set. So a candidate that
  never commits says nothing (review SO-C-002).
- The start commits its first revision before the recorder of metrics runs. So
  `Listeners::publish_buffers` sets the gauge of each address again, and `Reload::commit` calls it
  where it installs the recorder, beside `publish_sessions` (review SO-C-001).
- The design said "each served socket whose value changed". `Listeners` keeps the options of the
  last commit. A commit compares its own with them, and applies each change to each listener that
  served before it, with a handle that it upgrades for the call alone, then writes the lines of
  all its workers and sets the gauge. An address that the revision binds took its options at the
  bind. `backlog_line` decides the line of `net.core.somaxconn`: at the first commit, and at a
  commit whose backlog differs from the one before.
- `handle::Tcp::backlog` gives the backlog that the last `listen` of a socket asked for, because
  the kernel cannot give it back. A test sets `tcp_backlog` at the bind and changes and removes it
  by revisions, and reads it on plain TCP, DoT, DoH and `http_listen` (review SO-C-005). The tests
  of `server::tcp` hold that the first `listen` and the second reach the kernel, by the connections
  that the queue takes, and skip where `net.core.somaxconn` is under 8 (review SO-C-006).
- The tests read the buffers back through the handles of the running listeners. A test sets both
  buffers on a plain address of two workers, DoQ and HTTP/3, and removes them: each socket reads
  back the size asked, then the default of the kernel or the cap of the host where that is lower,
  the gauge of each address follows, and no socket is bound again (review SO-C-004).
- The gauge of an address that a revision removes keeps its last value until a restart. The
  facade of metrics has no removal. `manual/observability.md` says so.

### A listener on a device (decision 316)

An entry of `listen`, `tls_listen`, `https_listen`, `http_listen`, `quic_listen` or `http3_listen`
can end with `@` and the name of a device:

```toml
# node.toml
listen = ["192.168.1.2:53@eth0", "10.8.0.1:53@wg0"]
tls_listen = ["10.20.0.1:853@vrf-blue"]
```

- The socket of the entry is bound to the device with `SO_BINDTODEVICE`, before its bind, through
  `socket2::Socket::bind_device`. It then takes packets that arrive on that device alone.
- A VRF is a device. A socket bound to a VRF device takes the packets of that VRF, and its answers
  leave by the routing table of that VRF.
- `http_listen` is a listener of DNS too: plain DoH from a reverse proxy. A proxy on another VRF or
  interface is the same case as a client there, so it takes a device as the others do.
- The address must still be an address of this host, and a wildcard address stays refused, with or
  without a device. ADR-035 refuses it for a reason of the transport: a wildcard UDP socket cannot
  answer from the address that a query reached. A device does not change that.
- A device name is 1 to 15 bytes, the limit of the kernel (`IFNAMSIZ`), with no `/`, no `:`, no
  `@`, no white space and no control character, and not `.` or `..`. A character whose UTF-8 holds
  the byte 0xA0 is refused too, because the kernel reads that byte as a space (review LD-P-006).
  The check refuses another name.
- An IPv6 address with a scope takes no device, at the check and at the bind of the server: the
  bind of an address with a scope binds the socket to the device of the scope, with no error
  (review LD-P-002).
- The form works on Linux alone. On another system, the check refuses an entry with a device, with a
  message that says so. `socket2` gives `bind_device` only on Linux.
- A device needs Linux 5.7 or later. Linux 5.6 refuses the option to a process with no
  `CAP_NET_RAW`, and the packaged unit never has it: `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
  (`packaging/tadoru.service`), as ADR-035 says. The refusal names the release of the kernel and
  Linux 5.6 as one cause, and a security policy of the host as another (review LD-P-007).
  `manual/install.md` says so.
- The queries that this server sends keep the routing of today. A device binds a listener, not the
  sockets of a forwarder or of the walk. The manual says so, and a walk inside a VRF is a later task
  beside `outbound_addresses`.
- The listeners of the API, of the console, of metrics and of ACME take no device. They serve the
  operator, not the clients, and the item of the phase names the DNS listeners.

**One entry type.** `tadoru_core::ListenEntry` holds the address and the device. The six lists hold
it in place of `SocketAddr`, and each reader of them takes `ListenEntry::address`. The writer writes
each entry in its canonical form: the address with its port, and `@` with the device after them.
The health answer of `api/src/routes.rs` shows each entry of `listen`
as it is written, so a device shows there, and `manual/api.md` says so. The form lands first with
the device refused, and a later task turns the device on, so no commit offers a form that does
nothing.

**The identity of a listener stays its kind and its address.** `Listeners::bind_checked` and the
reconcile of `tadoru/src/listeners.rs` key a served listener by `(Kind, SocketAddr)`. They keep that
key. The device that a served listener was bound with is held in `tadoru_core::Serving`, beside the
count of UDP workers of today.

| A revision that                          | Does                                                                     |
| ---------------------------------------- | ------------------------------------------------------------------------ |
| adds an address, with or without a device | Binds it in the preflight, with its device                              |
| adds, changes or drops the device of a served address | Keeps the served socket. The check half of the preflight probes the new device, or the address with no device where it drops one, and `waits_for_restart` names the list |
| removes an address                        | Stops its listener, as today                                            |
| moves an address to another list          | Takes two revisions, as today, because the old listener holds the port  |

- A change of the device of a served address waits for a restart. A socket with a device cannot take
  another one without `CAP_NET_RAW`, and a new socket on the served port collides with the old one.
  This is the rule of `udp_workers` today.
- So the rules of the six lists in `Node::RULES` gain `Applies::SometimesAfterRestart`, and
  `Node::waits_for_restart` names the list whose served entry changed its device. The schema then
  marks these lists as "sometimes after a restart", which the console reads.
- The check half of the preflight probes each device that the binds of now do not hold: that of a
  new address, and each change of the device of a served address, its removal too (review
  LD-P-001). For each transport of its list, it opens a socket, binds it to the device of the
  entry or to none, binds the address of the entry with port 0, and closes it. So a device that
  does not exist refuses the revision before it is published. So does an address that the routing
  table of the device does not hold, which is the table of its VRF where it has one. A dry run
  runs the check half, so it probes too, and it does not test the port (review Q2).
- A change of the device of a served address that the revision in force asks for already passed
  its probe, and waits for a restart. A later revision that asks for the same device does not
  probe it again, so an unrelated change, such as an edit of a zone, is not refused while that
  device is down (review LD-A-004).
- An address with a scope and the same address with a device are two keys, even where the scope
  is the index of the device. So a move of a served link-local address from one form to the other
  takes two revisions, as a move from one list to another does: the new key binds while the old
  socket holds the port (review LD-A-005).
- What a probe shows holds at that moment. The kernel does not check that a device of the default
  VRF holds an IPv4 address, or an IPv6 address of global scope, and `ip_nonlocal_bind` lets any
  address pass. It checks a link-local and a loopback IPv6 address on the device itself. A device
  that goes away later still stops the next start (review LD-P-008).
- One address and port is refused in two entries of one list, or in two lists of one transport,
  whatever their devices, as today. A TCP list and a UDP list can share one (review LD-P-004).

What task 13 built:

- `tadoru_core::ListenEntry` holds a `SocketAddr` and an optional `tadoru_core::Device`.
  `ListenEntry::parse` splits a text at its first `@`. It reads the part before it as the lists
  read an address before, and it reads the part after it through `Device::new`. `Display` writes
  the address as `SocketAddr` does, and `@` with the device after it. `ListenEntryProblem` says
  what a text lacks.
- `Device::new` holds the name rule of this design: 1 to 15 bytes, with no `/`, no `@`, no white
  space and no control character. The kernel also refuses `:`, `.` and `..` (`dev_valid_name`).
  Task 14 proposes those rules, and this task does not add them (review LE-P-004).
- The six lists of `config::Node` hold `ListenEntry`, and their getters give `&[ListenEntry]`.
  `listen_entries` reads each list. First the address must read, then the name of the device,
  then the refusal of a device, then the rules of a listener, with the words of before. So a
  wildcard with a device gets the refusal of the device in this version. The checks of a
  collision, of a certificate and of `metrics_listen` compare the addresses of the entries.
- The writer of `node.toml` writes each entry with `Display`. For the six lists, the canonical
  output of an entry with no device is the one of before.
- The readers in `cross_file.rs`, `tadoru/src/listeners.rs`, `tadoru/src/main.rs` and
  `tadoru/src/designation.rs` take the address. A served listener is still keyed by its kind and
  its address.
- Two places write each entry of `listen` with `Display`: the health answer, and the start line
  `tadoru started` of `tadoru/src/main.rs`, in its field `listen`. Both are the same while no
  entry has a device, and both show `@device` after task 14.
- The read of the fuzz target `setting_write` gives each `node.toml` that it writes to
  `Node::validate`. Where the node reads, the six lists that its writer gives must read back to
  the same entries, and none of them may hold a device. The seed `node-set-listen-device` reaches
  the refusal (review LE-P-001).

What task 14a built:

- `server::listening_socket` takes a `ListenEntry`. Where the entry names a device, it calls
  `socket2::Socket::bind_device` after `IPV6_V6ONLY` and before any other option, so the handle
  of task 11 reads its defaults from a socket that has its device, and the bind is checked in the
  routing table of the device. `udp::bind_all_with`, `tcp::bind_with` and `quic::bind_with` take
  the entry, and the binds that take a `SocketAddr` bind with no device, as before.
- The UDP workers of an entry with port 0 bind the port that the first got, with the address and
  the device of the entry. Not the address that the first socket gives back: the kernel names the
  device of a link-local address there as its scope (review LD-P-002).
- `server::device::set` refuses an entry with a scope and a device before any call, at the
  server as `config` does in task 14b, because the bind of an address with a scope binds the
  socket to the device of the scope in place of the one named, with no error (review LD-P-002).
- The refusals of the kernel keep their error and its kind, in words of their own:
  - `ENODEV`: no device of that name exists on this host;
  - `EPERM`: one cause is Linux 5.6 or older, which asks for `CAP_NET_RAW`, which the packaged
    unit does not grant, and a security policy of the host can refuse it too. The words name the
    release of the kernel, from `/proc/sys/kernel/osrelease`, where it reads (reviews LD-P-007 and
    LD-A-003);
  - `EADDRNOTAVAIL` with a device: for a link-local or a loopback IPv6 address, the device does not
    hold it, because the kernel looks for such an address on the device itself (review LD-A-002).
    For any other address, it is not an address of this host in the routing table of the device,
    which is the table of its VRF where it has one;
  - `EINVAL` of a link-local address with no device and no scope: such an address binds only
    with one of them.
- `server::device::probe_udp` and `probe_tcp` are public, for the preflight of task 14b. Each
  opens a socket of `listening_socket` for the entry on port 0, binds it, and closes it, and
  answers the address that it was bound to. What a probe shows holds at the moment of the call.
  It does not test the port of the entry.
- `handle::Udp::device` and `handle::Tcp::device` read back the device of the socket, `None` on a
  system that is not Linux.
- No entry reaches a device yet: `config` refuses it, as task 13 left it.
- The tests take `lo`, so they need no privilege on Linux 5.7 and later. Where the kernel refuses
  `lo` to a process with no capability, they skip, and they fail instead where
  `TADORU_REQUIRE_DEVICE_TESTS=1` is set. CI sets it (review LD-P-003).

What task 14b built:

- `tadoru_core::Device::new` takes the rules of the kernel above. `tadoru_core::ListenList` names
  one of the six lists, with `ListenList::ALL` in the order of `Node::RULES` and `setting`, its
  name in `node.toml`. `Serving::devices` holds the device of each served DNS listener, `None`
  for none, by its list and its address.
- `config::Node::validate` takes a device on Linux. Off Linux the same step refuses it, and an
  address with a scope and a device is refused everywhere, after the form and the name read and
  before the rules of a listener. So a wildcard with a device gets the words of a wildcard.
  `Node::listen_list` gives one list by its `ListenList`. The rules of the six lists take
  `Applies::SometimesAfterRestart`, so the schema marks them with `x-restart`, and
  `waits_for_restart` names a list where an address of it is served with another device.
- The doors and `acme_http_listen` keep `SocketAddr`, so an entry with `@` is not an address
  there, as before. Their docs in `config/src/raw.rs` say that they take no device.
- `Prepared` and `Running` of the listener set keep the device of the bind, and
  `Listeners::devices` gives the map of `Serving`. A bind that fails names the entry with its
  device.
- `Listeners::probe_devices` runs in `Reload::check_for`, after the certificate. It probes each
  entry whose device the binds of now do not hold, with the probes of each transport of its list
  from `server::device`, and the first refusal refuses the revision. A new address with no device
  is not probed: its bind is the test. The probe of a served address says which entry is served.
  Each commit keeps in `Listeners::asked` the device that its revision asks for each entry, and a
  device change that the revision in force asks for already is not probed again (review
  LD-A-004).
- The test module of `tadoru/src/listeners/device.rs` is built on Linux alone, because it binds
  devices and joins namespaces (review LD-001). The words off Linux are tests of `config`.
- `warn_restart` writes one line for a list that waits, with each address and the device it
  keeps. The health answer and the start line show each entry of `listen` with its device.
- The tests with a dummy, a VRF or a pair of virtual Ethernet devices run the test binary again
  in a child process, under `unshare --user --map-root-user --net`, which makes the devices with
  `ip` and sets the sysctls that the kernel reads to their defaults. The query on another device
  comes from a second namespace, behind the pair, held by a process of its own: a thread of the
  child joins it with `setns`, so the query enters through a device. The child writes a line when
  its body ran, and another where it could not make its devices, so the parent tells a skip from a
  failure. It is killed after two minutes. Each client waits 5 seconds at most, and a wait that
  runs out fails.

What task 18 built (decision 805, reviews DG-P-001 to DG-P-008):

- A socket keeps the index of the device of its bind (`sk_bound_dev_if`), and the kernel never
  changes it. A device that is deleted and made again under its name has another index, and a
  socket on the old index takes no packet. The task line said that the bind keeps the index. The
  socket keeps it already, so the bind keeps no copy. A copy can drift from the socket.
- `server::device::Held` says what the kernel shows now of a socket against the device of its
  entry: `Same`, `Gone { index }`, `MadeAgain { index, named }` or `Renamed { index, name, named }`.
  `handle::Udp::held` and `handle::Tcp::held` read it, in three reads:
  - the index of the socket, with `getsockopt(SO_BINDTOIFINDEX)`, since Linux 5.1. On Linux
    `socket2::Socket::device_index_v4` reads that option for either family.
  - the index of the name, with `SIOCGIFINDEX` on the same socket
    (`rustix::net::netdevice::name_to_index`).
  - Where the two differ,
  `getsockopt(SO_BINDTODEVICE)` gives the name of the index of the socket, or `ENODEV` where no
  device has it. All three read the network namespace of the socket. `/sys/class/net` is not read,
  because it shows the namespace of the process that mounted it.
- Each state is what the kernel shows at the read, not a history. A device moved to another
  namespace reads as `Gone`. A device can take the old index in two ways. A device moved in from
  another namespace keeps its index, where no device here has it. A person can give an old index
  by hand. Such a device reads as `Same` or `Renamed`, though it is not the device of the
  bind (review DG-A-101).
- `listeners::watch_devices`, started in `start` beside the watch of the certificate, runs one pass
  every 10 seconds, the first 10 seconds after the start. The pass runs on the blocking pool, one
  at a time, because a read of the kernel has no bound on its time. A pass that panics writes an
  error, and the watch goes on. It holds the listeners and no socket, and it ends with the runtime.
- `Listeners::check_devices` copies the weak handles of each served listener with a device under
  the lock of `running`. It reads the sockets outside the lock, and upgrades each handle for its
  read alone. It writes each result only into the bind that it read. A marker of each bind in
  `Running::seen` tells it from a new bind of the same address. A listener whose every handle
  expired keeps what was seen.
- `Seen` keeps the state of each socket. A socket whose read fails keeps the state of the pass
  before, so a failed read never reads as a recovery or lowers a count (review DG-X-101).
- A listener is in a new state where the set of its sockets that are not `Same`, by state and
  transport, changes. Then it writes one warning for each state. The fields are `listener`,
  `setting` and `sockets`, such as `UDP 1 of 3, TCP 1 of 1`. Where the set is empty again, it
  writes one info line. The words say what the kernel shows. A rename says nothing of queries.
  Nothing limits the lines of a device that flaps. The period is a poll, so a change undone
  within it can go unseen. A device that is down, or an address gone from its device, is not
  checked.
- The advice of a restart comes from `Listeners::asked`, the entry that the revision in force
  names. Its device can differ from the device of the bind, as for a change of the device that
  waits for a restart. Then the line names that entry, which a restart binds (review DG-X-102).
  The commit writes `asked` under the lock of `running`, and the pass reads it under that lock.
  So the asks and the listeners are of one commit. A new advice for the same sockets is a change, so
  a revision that changes the entry writes the line again (review DG-Z-001).
- This task did not change the health answer, which stayed ok during this fault. Task 18b added
  the field.
- Tests:
  - the reads of `lo`, in `server`.
  - in a namespace of the test: a dummy device deleted, made again and renamed. Also a revision
    between the read and the write of a pass.
  - a peer whose queries a socket on the old index refuses, while a new bind answers them.
  - the watch on a paused clock, with a signal at the end of each pass.
  - `tadoru/tests/device_gone.rs`: the binary in a namespace, and the warning in its log.
  A skip writes its line past the capture of the test runner, in both modules of device tests.

What task 18b built (decisions 805 and 824, reviews DH-P-001 to DH-P-007):

- `tadoru_core::DeviceFault` is one served listener with a device where the last read saw a
  socket that does not hold the device of its name: its list, the entry of its bind, the entry
  that a restart binds where the revision in force names another, its live sockets by protocol in
  `SocketCounts`, and each `DeviceState` with its sockets. `DeviceHeld` is `Held` of `server`
  with no `Same`, so a fault cannot hold a socket that is well.
- The fold counts the sockets by protocol, UDP or TCP, in place of the label of the transport. The
  lines make the label from the kind of the listener, so their words did not change. The same
  observation gives the lines and the entry of the health, and `Seen` keeps the entry, built once.
- A pass prepares what it saw of each bind and the entries of the health under the lock of
  `running`, and then applies them, with moves alone, and stores the report. A pass that panics
  while it prepares changes neither what was seen nor the health, so the next pass gives every
  change that waited (review DH-P-001). The kernel reads stay outside the lock (review DH-P-007).
- Each commit publishes the report too, under the same lock, so a listener that it stops leaves
  the health at once. A new bind starts with nothing seen. A pass with the faults of the pass
  before gives no line, and its entry carries the live sockets of the pass (review DH-P-005).
- The health and the log come from one observation. The watch writes the lines after the lock is
  given back, so the health can show a state a moment before its line (review DH-P-002).
- The field `listener_devices` of the full health (`api::listener_device_health`) holds each
  entry: `listener`, `setting` (the enum `ListenSetting` of the six lists), `sockets` as
  `{udp, tcp}`, `states` with `state` (`gone`, `made_again` or `renamed`), `index`, `named`,
  `name` and `sockets`, and `restart`. The optional keys are absent, never null (review
  DH-P-003). It is absent where no listener is in this state, and on the answer of liveness. It
  carries the indexes of the kernel and the new name of a device, which `listen` does not (review
  DH-P-006).
- `tadoru health` counts the listeners with sockets on an index that no device has, the listeners
  whose device has another name, and the listeners in a state of a later server. A listener counts
  once in each part that applies (review DH-P-004). The exit code stays zero, because the
  command says whether the server answers on its socket. Whether to restart is a separate choice:
  a restart binds a device that was made again, and a start while the device is still missing
  fails (review DH-X-103).
- Tests: the entry of the health against the lines, a failed read, a pass with the same faults,
  and a pass that panics while it prepares, in `tadoru`; the report through a device made again,
  a rename, a rebind of one address inside a pass, a stopped listener, and a listener whose every
  handle expired, in a namespace; the JSON of each state, the schema and the roles, in `api`; the
  parts of the line, in `cli.rs`; and `tadoru/tests/device_gone.rs` runs `tadoru health --json`
  and `tadoru health` in the namespace of the server.
- The console does not read the field yet. Its status icon can take it in a later task.

### The limits of queries (decisions 313, 314 and 315)

Three settings of `server.toml` shape the limits of `05-recursive-resolver/07-rate-limiting.md`:

| Setting                       | Default                                | Range                        | What it does                                                    |
| ----------------------------- | -------------------------------------- | ---------------------------- | --------------------------------------------------------------- |
| `rate_window_minutes`         | `1`                                    | 1 to 60                      | How many minutes one count of a client runs over                |
| `rate_prefix`                 | `"24/56"`                              | IPv4 8 to 32, IPv6 32 to 128 | The prefix around a client that is counted beside its address   |
| `rate_udp_queries_per_minute` | The value of `rate_queries_per_minute` | 0 to 1000000                 | The bar of queries in a minute, for a query over UDP            |

#### The window (decision 314)

Each limit with "a minute" in its name stays an average for one minute. A window of
`rate_window_minutes` holds that limit times the minutes. With 5, a client can send 5000 queries in
its window of five minutes, at the default. The names of the limits stay true, so no setting is
renamed.

- The whole allowance of a window can come at once, as a burst. With 60 minutes, a client can send
  60000 queries in its first minute and then nothing for an hour. The manual row says so.
- The window applies to `rate_queries_per_minute`, `rate_udp_queries_per_minute`,
  `rate_resolutions_per_minute`, and the connections that a client opens in a minute.
- `rate_resolutions_in_flight` and `rate_connections` count what runs now, so the window does not
  change them.
- The suppression of one second after a costly failure keeps its second.

**One value, read in one place.** Today the window is the constant `WINDOW` of
`pipeline/src/rate.rs`, 60 seconds. It becomes a value of the table, which the apply of a revision
sets with `RateTable::set_window`. Every reader of the window reads that one value: `Spend::roll`,
the charge, the probe of admission, `Spend::evictable`, the shared bucket, and the half-budget check
of a prefetch (ADR-039).

**The transition.** A revision that changes the window applies the new length to every key at once.
A key's window ends at its start plus the length that runs now.

- A longer window extends each running window, and its counts stay.
- A shorter window ends each window whose start plus the new length is past. The next charge of that
  key rolls it, as a window ends today.
- A roll clears the counts of the window alone. The counts of what runs now, in flight and open,
  stay, as today.
- An entry over a limit stays pinned in the table until its window ends (`07-rate-limiting.md`, "The
  table"). A window of 60 minutes pins it for an hour. The table keeps its bound of 65536 keys and
  its shared bucket, so the bound holds.

**As built (task 15).** The window is `pipeline::rate::Window`, whole minutes from 1 to 60, and the
table holds it behind a `RwLock`, after the Codex pass of the plan (RW-P-001). The plan had an
atomic, and a call that read one minute just before a change to five could clear the 1000 charges
of a window that the change extends, which gave the client a new allowance.

- Each public call of the table takes the read side once, builds one `Budget` from it, and holds it
  to its end, the refund of a refused prefix included. The budget carries the window, so the roll,
  the limits and the eviction of one call read one length. No inner function and no drop of a
  `Permit` takes the read side, so no read nests.
- `Budget::of` multiplies the limits of a minute by the minutes: queries, resolutions and the
  connections accepted. Resolutions in flight and connections open stay as they are.
- `RateTable::set_window_and` stores the window and runs the store of the policy under one write
  guard, so a query that loads the new policy reads the new window. A query that loaded the old
  policy before the swap and reaches the table after it counts the limits of a minute of that
  policy over the new window. A change touches no entry.
- Each entry keeps a `period`, which moves at each roll. A refund takes the count of the window
  only from the window that its charge landed in, and always gives back the count in flight or
  open (RW-P-002). That race was there before the window, at the end of any window.
- `pipeline::Settings::rate_window` carries the setting, and `DnsService::reload` puts it in force.
  A builder gives the service it builds a table of its own with the window of its settings, as it
  gives it a policy of its own, so a builder on a clone never changes the window of the origin
  (RW-P-004).

#### The prefix (decision 315)

`rate_prefix` takes the form of `ecs_send`: two lengths, IPv4 then IPv6, such as `"24/56"`.

- It replaces the fixed `/24` and `/56` of `rate::prefix_of` for the limits of queries, resolutions
  and connections, through a new `prefix_within`.
- The suppression of one second after a costly failure (`Suppressed::hold` and `Suppressed::holds`)
  counts per prefix too. It is a limit of clients, so it takes `rate_prefix`. With `"32/128"`, the
  neighbours of a house behind a carrier NAT are then no longer held together.
- The limits of a zone transfer and the plan of NOTIFY call `pipeline::rate::prefix_of`, and keep
  its fixed prefix. They limit the peers of this server, not its clients. The sessions of the server
  have their own `prefix_of` (`server/src/sessions.rs`), which this feature does not touch.
- A prefix of 32 or 128 makes the prefix the address. The prefix limits then add nothing, and the
  manual row says so.
- The prefix limits stay eight times the limits of one address (`PREFIX_FACTOR`).
- `Key::Prefix` holds the length beside the first address. So two prefixes of different lengths with
  the same first address are two keys.

**The grouping and its epoch.** The table holds its grouping, the two lengths, and an epoch, behind
one `RwLock`.

- Each public call of the table takes the read side once, at its start, and passes the guard down.
  No inner call takes it again: not `refund`, and not the drop of a `Permit` inside a call. The
  `RwLock` of std on Linux lets a waiting writer go first. So a nested read waits for the writer,
  and the writer waits for the outer read.
- A charge takes the read side, which no other charge contends for. A regroup takes the write side,
  and adds one to the epoch.

**A permit knows where it landed.** A `Permit` holds, as today, the key and the `Landed` of each of
its two charges: `Tracked`, `Shared` or `Skipped`. It also holds the epoch of its charge. When it
drops:

| The permit                                       | Gives back to                                                 |
| ------------------------------------------------ | ------------------------------------------------------------- |
| of the epoch that runs                           | each key where it landed, as today. A `Skipped` prefix gets nothing |
| of an older epoch, with its address `Tracked`    | its address, and the new prefix of its address, which the regroup gave its count |
| of an older epoch, with its address `Shared`     | the shared bucket, as today. It charged no prefix              |

**A live regroup keeps the counts of what runs.** Under the write side, the regroup drops every
prefix entry. It builds new ones from the address entries.

- It rolls each address entry first, so a window that ended adds nothing.
- Each address entry adds its counts to the entry of its new prefix: the counts of its window, and
  its counts in flight and open. A new prefix entry starts its window at the time of the regroup.
- An address entry with a resolution in flight or a connection open is never evicted
  (`Spend::evictable`). So the counts in flight and open of each new prefix are the sum of those of
  its addresses. That is what each permit gives back.
- The counts of a window can come out lower than the truth, because an address entry that was
  evicted is not there to add. They can also come out higher, because an address keeps a query that
  its prefix refused. The manual row says that a change of the prefix starts each prefix window
  afresh, from the counts of its addresses.
- A new prefix entry with a count in flight or open is always kept. A new prefix entry with counts
  of its window alone fills the room of its shard, up to its bound, and the rest is dropped. So a
  shard can hold more than its bound for a while, by at most the prefixes with a live count. The
  caps of resolutions and of connections bound those.

**As built (tasks 16a1 and 16a2).** The plan had a Codex pass (decision 597, reviews RP-P-001 to
RP-P-008).

- The grouping is `pipeline::rate::Grouping`, two lengths held to 8 to 32 and 32 to 128. The lock
  of the table holds a `Shape`: the window, the grouping and the epoch. `RateTable::with_shape` and
  `RateTable::set_shape_and` replace `with_window` and `set_window_and`.
- A `Permit` holds its client, where its two charges landed and the epoch, and no key. In the epoch
  of its charge the grouping is the same, so the drop finds the key that it charged.
- The drop of a counted permit takes the read side, before the lock of any shard, and holds it to
  its end. So it gives back wholly before a regroup or wholly after it. Without it, a drop that read
  the epoch before a regroup and gave back after it left a count in the new prefix for ever.
- No permit drops while its thread holds the lock of its table. Each public call makes its
  permit after it lets go of the read. In a debug build, each guard marks its table on its thread.
  Outside an unwind, the drop of a counted permit panics where it finds the mark, in place of a
  hang. During an unwind, it skips its release and keeps its counts, so the first panic is the one
  reported (review RP-C-002). The mark is a guard of its own, so it goes on unwind too.
- `set_shape_and` runs under one write guard, in this order: the window, the regroup with the limits
  of the new policy and the next epoch, the grouping of the suppression, and the publication of the
  policy (review RP-P-003). So a query that sees the new revision sees the new grouping everywhere.
  A reload that keeps the grouping does not regroup, and keeps the epoch.
- In a full shard, the new prefixes with counts of their window alone go in this order: first those
  that eviction cannot take under the new limits, then the latest used.
- A new entry goes in a shard only where the shard holds fewer than its bound after the one eviction
  of the charge (review RP-P-001). Before, an eviction in a shard that a regroup left past its bound
  made no room. So that shard grew at each regroup.
- `Suppressed` keeps its grouping under the mutex of its holds. A change of the grouping clears the
  holds. A builder gives the service that it builds a `Suppressed` of its own, as it gives it a table.
- `Over` carries the length of its key, and the warning line of a limit names it as `length`. A
  regroup writes one info line after the write guard goes, with the two groupings and the counts of
  the prefixes kept and dropped.
- `pipeline::rate::prefix_of` keeps its `/24` and `/56` for the transfers and NOTIFY.

**As built (task 16b).**

- `config::Server::rate_prefix` gives a `config::RatePrefix`, with private lengths. The binary turns
  it into a `Grouping` with `Grouping::of_lengths`, as it turns the window with `Window::of_minutes`.
- The rule of `rate_prefix` has the pattern `^[0-9]{1,3}/[0-9]{1,3}$`, which the console asked for.
  The read takes that form alone, then checks the two ranges. So a sign, a space or a digit that is
  not ASCII is refused, and the pattern and the read agree. The pattern takes `"7/56"`, and the
  range refuses it.
- Leading zeros are read, and the value is written back without them: `"024/056"` reads back as
  `"24/56"`.
- The refusal names `rate_prefix`, and reads `is "7/56", and it takes two prefix lengths such as
  "24/56": 8 to 32 bits of an IPv4 address and 32 to 128 of an IPv6 one`.

**As built (task 15a).** The plan had a Codex pass (decision 637, reviews PL-P-001 to PL-P-005).

- `RateTable::start_prefetch` locks the shard of the address and the shard of the prefix together,
  in the order of their index, and once where they are one shard. Under both locks it checks each
  place that it charges against half of its budget, and only then charges them. Where the address
  lands in the shared bucket, that bucket is the one place, and the prefix is skipped. So prefetches
  that run at once cannot pass the half together. Every other call of the table holds one shard at a
  time. It waits for no other shard while it holds one, so this order cannot meet a reverse one.
- The plan first had the check and the charge of each key under its own lock, the address first.
  The address then held the charge of the prefetch while its prefix was not yet checked. So a real
  resolution of that client was refused for it, and the refund came too late (PL-P-001).
- The check reads the address where its charge lands, and answers that place, as
  `Keys::admits` does for a connection. That is its entry, or a fresh entry where the shard has
  room or an eviction makes it. For an address with no room, it is the shared bucket.
- Where the address lands in the shared bucket, the charge skips the prefix, so the check skips
  it too (PL-C-001). Otherwise it reads the prefix: its entry, a fresh entry, or nothing where the
  prefix has no room, because its charge skips it. Before, a key with no entry in a full shard
  read the shared bucket, whatever the charge did.
- In the shard of its address, a prefix is read before the address is charged. That charge can
  take the last room or evict the entry of the prefix, which then lands in a fresh entry or is
  skipped. Both pass, so the answer of the check still holds (PL-A-003).
- The check reads a copy, and picks an eviction without making it. So a refused prefetch changes
  nothing: no count, no warning bit, no last use, no entry, no eviction and no draw (PL-P-004).
- A limit of 1 has a half of 0, so it admits no prefetch. That holds for a key with an entry and
  for a key without one (decision 637, Q1).
- A hook of the tests runs between the check and the charge, with both locks held, and reads that
  they are (PL-P-002).

#### UDP and the other transports (decision 313)

One count, and two bars.

- A client has one count of queries in its window, as today, over every transport.
- A query over UDP passes where the count is under `rate_udp_queries_per_minute`. A query over any
  other transport passes where it is under `rate_queries_per_minute`.
- So a query over TCP spends the same count, and it counts against the bar of UDP. A client that
  sends 900 queries over TCP has 100 left over UDP with a UDP bar of 1000. The manual row says so.
- Absent, `rate_udp_queries_per_minute` takes the value of `rate_queries_per_minute`, and the server
  counts as today.
- An operator can hold UDP lower than TCP. A UDP source can be forged, and a reply to a forged
  source is the reflection that the limit is for. A TCP client proved its address in a handshake.
- "UDP" is plain DNS over UDP. DoQ and DoH over HTTP/3 run on UDP, but a QUIC handshake proves the
  address, so they take the bar of the other transports.

**Zero.** A bar of 0 is off for its transports.

| `rate_queries_per_minute` | `rate_udp_queries_per_minute` | What the table does                                         |
| ------------------------- | ----------------------------- | ----------------------------------------------------------- |
| on                        | on                            | Counts every query, and holds each transport to its bar     |
| on                        | 0                             | Counts every query, and refuses none over UDP               |
| 0                         | on                            | Counts every query, and refuses none over the other transports |
| 0                         | 0, or absent                  | Counts nothing, as today                                    |

So `charge_query` returns at once only where both bars are off. Where one is on, it counts every
query, and then tests the bar of the transport of the query.

**Eviction.** `Spend::evictable` keeps an entry that is at or over half of a limit. With two bars,
it reads the smallest bar that is on, whatever the transport of the charge that asks for a place. So
an entry at the UDP bar stays pinned, and a flood over TCP cannot evict it to give that client a new
UDP allowance. The rule holds for address keys, prefix keys at eight times, and the shared bucket,
which carries the bars of one address.

**As built (task 17).** The plan had a Codex pass (reviews UR-P-001 to UR-P-004, all of them gaps of
its tests).

- `tadoru_core::RateLimits` holds the bar of UDP beside the other bar. `RateLimits::new` gives both
  one value, so a caller that sets no bar of UDP counts as before, and `with_udp_queries` sets it
  alone.
- `config::Server` keeps `None` where the file names no `rate_udp_queries_per_minute`, as it does
  for `forwarder_retries`. Its accessor then answers `rate_queries_per_minute`, so a later change of
  that one reaches UDP, and the write-back keeps the key absent. The default `server.toml` names it
  in prose alone, so the schema has no default. `tadoru config show` prints the bar in use.
- `RateTable::charge_query` takes the transport of the query. A private `Bar` comes from it by a
  match that names each transport, so a new transport does not compile until it has a bar. Plain
  UDP takes the bar of UDP, and TCP, DoT, DoH, DoQ and DoH over HTTP/3 take the other one. The
  transport is in `QueryContext` already, so no listener changed.
- The count of queries of `Spend` stays one count. A query is tested against the bar of its
  transport alone. A bar that is off refuses nothing, and the query is still counted where the
  other bar is on. `Spend::evictable` tests the count against both bars, which is the smallest bar
  that is on, for the eviction of a charge and for the order of a regroup. The half check of a
  prefetch reads resolutions alone, as before.
- A refusal under either bar is `Limit::Queries`, with one warning bit, so the line and
  `dns_rate_limited_total` say `queries`, as they did with one bar (decision 652, Q1). `config`
  takes a bar of UDP above the other bar, which one count makes harmless (Q2).
- The help of `rate_queries_per_minute`, in the schema, the default `server.toml` and the manual,
  names it the bar of every transport but plain UDP, which UDP follows only where its own setting is
  absent, and says that zero turns off all counting only where the bar of UDP is off too (reviews
  UR-A-001 and UR-C-001).

### Deny entries (decisions 309, 310 and 321)

An entry of `allow_recursion`, `encrypted_allow_recursion`, `api_trust` or `http_trust` can start
with `!`. A deny entry takes an address or a subnet away from the list:

```toml
# node.toml
allow_recursion = ["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"]
```

Here every address of `10.0.0.0/8` is allowed, but `10.1.0.0/16`. Inside that, `10.1.2.0/24` is
allowed again.

**The longest prefix decides.** For an address, the entry with the longest prefix that holds it
decides: allow or deny. An address that no entry holds is outside the list, as today.

- The order of the entries does not count. The console edits the list as rows, and a person can move
  a row with no change of meaning.
- An allow entry and a deny entry of the same range are refused, because neither can decide.
- A deny entry is refused where it does not change the allowed set. That is a deny whose closest
  shorter entry that holds it is not an allow, such as a deny inside another deny or inside no entry
  at all. It is also a deny whose whole range longer allow entries give back. A typo of a range is
  the likely cause of each.
- A list of deny entries alone is refused for the same reason.
- The checks of an allow entry hold for a deny entry: a range with a bit outside its prefix, a range
  named twice, and an IPv4 range written as IPv6 are each refused.
- The limit of entries counts both kinds: 64 for the recursion lists and `http_trust`, and 16 for
  `api_trust`.

#### Written entries, the allowed set, and coverage

A list has three views, and each reader takes the one it needs.

- **The written entries.** Each entry with its sign, in the order of the file. The writer of a
  generation writes these back, so a write and a read keep every deny entry. The writer of
  `node.toml` wrote `Recursion::allowed()`, which returned the allowed ranges alone. Task 4 put
  `Recursion::entries` in its place, which returns each entry with its sign
  (`AccessList::entries`).
- **The allow entries.** The entries with no `!`, read with no deny applied:
  `AccessList::allow_entries`. The refusal of a list that trusts a whole family reads these.
- **The allowed set.** The addresses that the list allows, after the longest prefix decides. It is a
  list of disjoint ranges for each family, which `AccessList::allowed_set` builds once at the read
  of the file.

Two questions read them:

- **Membership.** `AccessList::allows(address)` answers for one address, by the longest prefix. It
  takes the canonical form of the address first, so `::ffff:10.1.1.1` is `10.1.1.1` whatever the
  caller passes. Before task 4 each caller did that itself, and `core/src/recursion.rs` did not. One
  rule inside the type means that a caller that forgets cannot slip past a deny with an IPv4-mapped
  address.
- **Coverage.** `AccessList::covers(nets)` answers whether the allowed set holds every address of
  each net. It reads the allowed set, so a denied hole counts as a hole, and an allow that fills it
  again counts as filled.

`tadoru_core::AccessList` holds all of this. ADR-006 holds: one concrete type, and no trait.

What task 3 built, in `core/src/access.rs`:

- An entry is an `AccessEntry`: an `IpNet` and a `Sign`, allow or deny. `AccessEntry::parse` reads
  the text of a file, and its `Display` writes the `!` back, so the writer of a generation and the
  reader agree on one form.
- `AccessList::new` refuses a list with one of the reasons of `AccessProblem`. The type also
  refuses a range named twice with one sign, beside an allow and a deny of one range, so no list of
  this type holds one range twice. It refuses an entry of either sign that writes IPv4 addresses in
  the IPv6 form, by the rule of `not_a_mapped_range` in `config`: under `::/0`,
  `!::ffff:10.1.0.0/112` reads like a deny of `10.1.0.0/16` and denies nobody, because `allows`
  reads a mapped address as IPv4 (review AL-A-002). The limit of entries stays with the reader of
  the file, which checks the count before it calls `new`.
- A deny that longer allow entries hold whole is refused, as the rule above says. A longer deny
  does not count toward the cover: where one is part of it, it is that deny that lies inside a
  deny, and the refusal names it in either order of the rows (review AL-A-001).
- `allows` searches the allowed set, which holds the same decisions as a search of every entry. A
  property test holds the two to each other.
- `covers` reads each net as numbers of the family that it is written in, as `IpNet::union_covers`
  does today. So an allowed `::/0` still covers a `query_from` of `::/0`, and a list with no `!`
  decides as today. This is never looser than `allows`. For an IPv4 net, the numbers and the
  canonical addresses are the same. An IPv6 net such as `::/0` also holds the numbers of the
  IPv4-mapped addresses, but `allows` and the match of `query_from` (`in_query_from` in
  `pipeline/src/update.rs`) both read a mapped client as IPv4. So no client of an IPv6 net is a
  mapped one, and the check of those numbers can only refuse more than it must, never less
  (reviews AL-A-004 and AL-C-002).

What task 4 built, for the two recursion lists:

- `tadoru_core::Recursion` holds an `AccessList`. `Recursion::of` takes the list, so a list is
  checked once, by `AccessList::new`. `allowed()` became `entries()`, and `Recursion::covers`
  passes the question to `AccessList::covers`. `Recursion::default` builds `DEFAULTS` through
  `new`, and gives the empty list where `new` refuses it, which a test holds to never happen.
- `recursion_list` in `config/src/node.rs` reads both lists. It checks the count first, then each
  entry with `AccessEntry::parse` and `not_a_mapped_range`, so a deny entry meets the checks of an
  allow entry with the same messages. Then `AccessList::new` refuses the list, and the message of
  `AccessProblem` names the setting. The writer of `node.toml` writes `entries()`, so `GET
  /api/node`, `tadoru config show` and a `PATCH` that sends the answer back keep every sign.
- `Recursion::allows` reads a client in its canonical form, by `AccessList::allows`. Before, a
  client of the IPv4-mapped form was not inside an IPv4 range. No listener takes a mapped address,
  so only a client that a proxy names could reach that case, and the claims of a proxy are read in
  the canonical form already (`pipeline/src/lib.rs`).

#### The rules of each list (decisions 310 and 321)

Each list keeps its safeguards. A refusal of a list that trusts every address reads the allow
entries alone.

| List                        | The refusal of a whole family                                           |
| --------------------------- | ----------------------------------------------------------------------- |
| `allow_recursion`           | None. `0.0.0.0/0` and `::/0` are read, and the manual warns, as today   |
| `encrypted_allow_recursion` | None, as `allow_recursion` (ADR-060)                                    |
| `api_trust`                 | Refused where the allow entries hold every public address of a family (ADR-089, ADR-349, `trusted_proxies` in `config/src/node.rs`) |
| `http_trust`                | Refused where the allow entries hold every public address of a family (ADR-342, ADR-349) |

**`api_trust` reads the allow entries alone.** A deny entry must not get past the refusal of
ADR-089. `api_trust = ["0.0.0.0/0", "!192.168.0.0/16"]` trusts every machine of the internet but one
range. Each of them can then choose the address that its failed logins count under. So the refusal
reads the allow entries with no deny applied, through `holds_every_address` (since task 5b
`holds_every_public_address`), and refuses that list as it refuses `["0.0.0.0/0"]`. In task 5, a
list with no deny entry got the same answer as before, so no list that loaded before stopped
loading. Task 5b changed that, as below.

The refusal did not bound what a list trusts (review AT-A-001, decision 399). It refused a list
whose allow entries hold every address of a family, and nothing narrower. `["2000::/3"]` holds
every global unicast IPv6 address, and `["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"]` every unicast
IPv4 address, and both loaded, with no deny entry. Task 5b closed that (ADR-349): a list whose
allow entries hold every public address of a family is refused. Below that the refusal still
bounds nothing: `["0.0.0.0/1"]` trusts half of the IPv4 addresses and loads.
`manual/configuration.md` says this limit.

What task 5 built, for `api_trust`:

- `Node::api_trust` returns the `AccessList`. `trusted_proxies` in `config/src/node.rs` checks the
  count of 16 first, deny entries counted, so a long list never reaches `AccessList::new` (review
  AL-A-005). Then `access_list`, the reader that it shares with `recursion_list`, checks each entry
  as task 4 does and calls `new`. Then the refusal of a whole family reads
  `AccessList::allow_entries`. The refusal runs after `new`, so a list that `new` refuses, such as
  `["0.0.0.0/0", "!0.0.0.0/0"]`, gives the message of `new`. Each is a refusal.
- The message of the refusal says "the allow entries together hold every IPv4 address", and that a
  deny entry does not change that.
- The writer of `node.toml` writes `entries()`, so `GET /api/node` and a `PATCH` keep every sign.
- `api::guard::trusts` calls `AccessList::allows`, which reads the peer in its canonical form. It is
  the one reader: the layer `remote` and the exemption of a proxy from the caps of a door
  (`tadoru/src/listeners.rs`) both call it.

**`http_trust` gains the same refusal (decision 321).** A header from a trusted proxy names the
client of a DoH query. A list that trusts a whole family lets any machine on a public DoH listener
name a LAN address. That gets past `encrypted_allow_recursion`, the client rules, the bypass list of
blocking, and the limits of each client (review A342-001). So `http_trust` refuses, as `api_trust`
and `proxy_protocol_from` do, a list whose allow entries hold every address of a family.

- This is a change for a list that loads today. A `node.toml` with `http_trust = ["0.0.0.0/0"]`, or
  two `/1` entries, stops loading after the upgrade. The refusal names the setting and says to name
  the reverse proxies.
- `manual/troubleshooting.md` gives the row of the refusal, with the upgrade that causes it. The row
  of `http_trust` in `manual/configuration.md` says so.
- It lands as a task of its own, apart from the deny entries.

What task 7 built:

- `http_proxies` in `config/src/node.rs` calls `no_whole_family` after `access_list`, the refusal
  that `trusted_proxies` of `api_trust` now shares. It reads `AccessList::allow_entries` through
  `holds_every_address`, so `["0.0.0.0/0", "!192.168.0.0/16"]` is refused, as `["0.0.0.0/0"]` is.
  It runs after `AccessList::new`, so a list that `new` refuses gives the message of `new`.
- The message is that of `api_trust`, with the setting `http_trust`: "the allow entries together
  hold every IPv4 address, so any machine could name its own client address, and a deny entry
  does not change that. Name the reverse proxies, by address or by their own subnet".
- As for `api_trust`, the refusal did not bound what a list trusts (decision 399): `["2000::/3"]`
  and `["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"]` loaded. A test held both, and
  `manual/configuration.md` said the limit. Task 5b, a stricter refusal of the three lists of
  proxies, waited for the maintainer, and ADR-349 decided it.
- `manual/troubleshooting.md` gives the message, the upgrade that causes it, and what to write
  instead: the reverse proxies, or `[]` until they are known.
- A restore takes an archive whose earlier generation holds such a list (ADR-349, review
  HF-A-001). `usable` in `tadoru/src/cli.rs` checks each generation of the history with
  `config::check_file_of_history` and `check_set_of_history`, which skip the refusal of a whole
  family in `http_trust` and `api_trust`, as they skip the cuts, the stubs and the rules of an
  ANAME. The generation that the restore makes active, and a later rollback to the earlier one,
  get the whole check and refuse it. A refusal of a generation of the history names it, such as
  `generations/4/node.toml`. A test hook, `config::without_whole_family_refusal`, writes such a
  generation in a test, as a build before task 7 did.

What task 5b built (ADR-349, decisions 405 and 409):

- `holds_every_address` of `config/src/node.rs` became `holds_every_public_address`. It asks
  whether the entries hold each span of `public_spans`: for IPv4, `0.0.0.0/0` less the ranges of
  `NOT_PUBLIC_V4` (`224.0.0.0/3`, `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
  `169.254.0.0/16`, `172.16.0.0/12` and `192.168.0.0/16`), which leaves seven spans, and for IPv6
  `2000::/4`. A list that holds a whole family, or `2000::/3`, holds them too, so every list that
  the refusal of a whole family refused is still refused. A test holds the seven spans to numbers
  written by hand.
- The first version took all of IPv4 unicast and all of `2000::/3` (decision 405). Review UC-A-001
  found that a list of every public address that leaves out a range that is not public, such as
  `["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2",
  "128.0.0.0/2", "192.0.0.0/3"]`, and `["2000::/4"]`, still loaded, and the maintainer narrowed the
  target to the public space (decision 409).
- `no_whole_family` (`api_trust`, `http_trust`) and `proxy_sources` (`proxy_protocol_from`) call
  it, and the first still reads the allow entries alone. The messages say "every public IPv4
  address, all of 0.0.0.0/0 but 224.0.0.0/3 and the private and special ranges" and "every IPv6
  address that the registries allocate, all of 2000::/4".
- Lists that loaded before and stop loading: `["2000::/4"]`, `["2000::/3"]`, `["::/1"]`, which
  holds all of `2000::/4`, and a list that holds every public IPv4 address but leaves out a range
  that is not public, in each of the three lists. `["0.0.0.0/1"]`, `["3000::/4"]`, `["64:ff9b::/96"]` and the private ranges still
  load. `manual/troubleshooting.md` gives the row of the upgrade.
- A generation of the history skips the refusal in all three lists, as it skipped the refusal of a
  whole family, and a rollback to it refuses it. For `proxy_protocol_from` this is new, because its
  list had no exception before: `proxy_sources` takes the generation too. A test of the binary
  restores an archive whose history holds `proxy_protocol_from = ["2000::/3"]` and whose running
  generation names the load balancers, and refuses an archive whose running generation holds it.
- ADR-349 records the rule of the three lists and the history exception, and supersedes the
  wording of point 1 of ADR-089 and point 5 of ADR-342.
- The design text of `08-encrypted-transports/07-proxy-protocol.md`, `02-doh.md` and
  `10-web-console/01-console-listener.md`, which named every address of a family, says so too.

#### The checks of an ANAME

Two checks keep an ANAME owner from serving the data of a private route to a wider audience. Both
ask whether a recursion list covers the `query_from` of the zone of the owner:

- `no_private_aname_route_serves_a_wider_owner` in `config/src/cross_file.rs`
- the check of the pipeline in `pipeline/src/lib.rs`, `Policy::may_flatten`

Both called `IpNet::union_covers` on the allowed ranges before task 4. Both call
`Recursion::covers` now, which is `AccessList::covers`. So a
denied subnet inside the `query_from` of an owner makes the list not cover it. The owner then cannot
serve the private data to the clients that the deny refuses for direct recursion. `manual/zones.md`
says that `query_from` must lie inside the allowed set of `allow_recursion`, deny entries applied.

#### The readers of `http_trust`

Three readers decide whether a sender is a trusted proxy, and all three take `AccessList::allows`:

- the check of a sender at each accept, in `server/src/https.rs`
- `Relays::trusted_by` in `pipeline/src/lib.rs`, which checks the claim again at the admission of
  the query
- the discovery of designated resolvers in `pipeline/src/lib.rs`, which leaves out DoH for a sender
  in the list

The transport keeps its refusal of a peer in the form of an IPv4-mapped address. Take a revision
that adds a deny entry while a request waits. `trusted_by` then refuses the claim at the pipeline,
as it does today after a revision that removes an entry. `manual/encrypted-dns.md` says how a deny
entry leaves out a proxy.

`api_trust` has one reader, `trusts` in `api/src/guard.rs`, which takes `AccessList::allows`.

What task 6 built, for `http_trust`:

- `Node::http_trust` returns the `AccessList`. `http_proxies` in `config/src/node.rs` checks the
  count of 64 first, deny entries counted, so a long list never reaches `AccessList::new` (review
  AL-A-005). Then `access_list` checks each entry as task 4 does and calls `new`. The writer of
  `node.toml` writes `entries()`, so `GET /api/node` and a `PATCH` keep every sign. The refusal
  of a whole family came with task 7.
- `pipeline::Settings::http_trust` and `server::https::Http` hold the list. The binary builds
  both from one revision, as before. `Http::trusts` calls `AccessList::allows`, and the accept of
  a plain or a TLS listener, `relay` after a PROXY header, and HTTP/3 all call `trusts`. So the
  three listeners of a proxy read one decision, and no reader keeps ranges of its own.
- `Relays::trusted_by` and `designated` call `AccessList::allows` too, in place of their own
  search of the ranges. `allows` takes the canonical form, so a claim of `::ffff:198.51.100.7`
  meets the deny entry of `198.51.100.7`. A peer in the mapped form is still dropped at the
  accept, before any list is read (`server/src/lib.rs`, `peer_of`).
- `manual/configuration.md` gives the list of allow entries alone to write for an older build,
  which keeps out the proxy that the deny entry left out. Deleting the deny entries would make it
  a trusted proxy. The test of that page reads the example of `http_trust` too.

**Why four lists.** The item names three. `encrypted_allow_recursion` is the same type as
`allow_recursion` (ADR-060), so it reads the same entries. A list that takes `!` where its twin
refuses it is a trap. Every other list of client rules keeps its form. Among them are `rate_bypass`,
`ecs_trust`, `proxy_protocol_from`, `query_from` and the lists of a zone transfer (review A342-003).
Each of the first three is a short list of named hosts, and nobody asked for a deny entry there.
`query_from` is the inner side of the checks of an ANAME. A `!` there needs the allowed set on both
sides of those checks.

**The schema and the console.** The schema of each list says that an entry can start with `!`. The
console shows a row with the choice "Allow" or "Deny", and writes the `!` itself
(`tadoru-console/docs/07-parity/00-phase.md`, feature 01).

### The routes and settings of this feature

No route is new. Two schemas gain fields:

| Method and path                    | Role     | What changes                                                       | Console page                     |
| ---------------------------------- | -------- | ------------------------------------------------------------------ | -------------------------------- |
| `GET`, `PATCH /api/server`, schema | As today | `edns_answer_payload`, `edns_upstream_payload`, `rate_window_minutes`, `rate_prefix`, `rate_udp_queries_per_minute` | DNS, Resolving and Safety tabs |
| `GET`, `PATCH /api/node`, schema   | As today | The three waits of TCP, `tcp_backlog` and the two UDP buffers. The device of a listen entry. Deny entries in four lists. The refusal of a whole family in `http_trust` | This node, Listening, and Disk and API tabs |
| `GET /api/health`                  | As today | Each entry of `listen` as written, with its device                 | The status icon, This node       |

Each new setting has a rule in `Server::RULES` or `Node::RULES`, with its default and its limits,
and a row in `manual/configuration.md`. A change of the device of a served entry waits for a
restart, so the rules of the six listen lists gain `Applies::SometimesAfterRestart`. Every other
setting applies with its revision, the buffers and the backlog to the sockets that run.

The health answer shows each entry of `listen` as it is written, with its device.

### What an operator sees

- Answers over UDP up to the size that the operator sets, and a size offered upstream that can
  differ.
- TCP connections that stay open for the waits that the operator sets, from the first octet.
- Buffers and a backlog that change on the sockets that run, with a warning line and a gauge where
  the kernel gives a UDP buffer less than the setting, and a warning where the backlog passes
  `net.core.somaxconn`.
- A listener that answers on one interface or one VRF.
- Limits that group clients by the prefix the operator sets, over a window of several minutes, with
  a lower bar for UDP where the operator wants one.
- Lists with deny entries.
- An `http_trust` that trusts a whole family stops loading, after the upgrade.
- The new refusals have their rows in `manual/troubleshooting.md`. Four are of a device: on a system
  that is not Linux, a device that does not exist, an address outside its table, and a kernel older
  than 5.7. Three are of a list: a deny that does not change the allowed set, an allow and a deny of
  one range, and a whole family in `http_trust`.

### Failure and crash points

1. A device that does not exist, an address that is not in the table of its device, or a kernel that
   refuses the option: the preflight fails, for a new address and for a new device of a served one.
   The revision is refused with nothing changed.
2. A kernel that caps a buffer: the socket runs with what it got, and the warning says so. On a
   system that is not Linux, a buffer that the system refuses keeps the value of the socket.
3. A revision that changes a buffer or the backlog: the commit sets them on the sockets that run. A
   call that fails writes a warning, and the revision stays published.
4. A revision that changes the device of a served address: the listener keeps its socket and its
   device, and `waits_for_restart` names the list.
5. A revision that changes the window: every key takes the new length at once, by the rule of the
   transition above.
6. A revision that changes the prefix: the regroup holds the write side of the lock while it runs,
   and charges wait for it. Each permit gives back to the entry that holds its count.
7. A crash or a restart: nothing of this feature is state. The rate table starts empty, as today.

### The ADR this feature needs

Task 2 writes ADR-342, after ADR-341 of feature 05. Its title: "An access list takes deny entries,
the longest prefix decides, and a refusal of a whole family reads the allow entries (extends ADR-060
and ADR-089, and supersedes part of `08-encrypted-transports/02-doh.md`)". That file takes a list
that holds every address of a family in `http_trust` today. Point 5 refuses such a list. Its points:

1. `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and `http_trust` take entries that
   start with `!`.
2. For an address, the entry with the longest prefix that holds it decides, on its canonical form.
   The order does not count.
3. An allow and a deny of one range, a deny that does not change the allowed set, and a list of deny
   entries alone are refused.
4. The refusal of ADR-089 for `api_trust` reads the allow entries, with no deny applied. So a deny
   entry cannot open the API to every proxy but a hole.
5. `http_trust` gains the same refusal. A list that trusts a whole family stops loading.
6. The two checks of an ANAME read the allowed set, deny entries applied. A written deny entry
   survives each write of a generation.
7. Every other list of client rules keeps its form. Among them are `rate_bypass`, `ecs_trust`,
   `proxy_protocol_from`, `query_from` and the lists of a zone transfer.

The rest needs no ADR. The payload sizes, the waits, the socket options and the limits are settings.
The buffers and the backlog apply to the sockets that run. Linux takes a buffer on a bound socket,
and a second `listen` sets the backlog again. Only a change of the device of a served address waits
for a restart, by the rule of `udp_workers`. The device of an entry keeps ADR-035: a wildcard stays
refused, the platform still grants the port, and a device needs no more capability on Linux 5.7 and
later.

### Decisions

Zeus logged decisions 309 to 317, for the review of the maintainer. The maintainer decided 320 and
321.

1. 309: a deny entry, where the longest prefix decides. An allow and a deny of one range are
   refused.
2. 310: deny entries in four lists, each with its own safeguards kept.
3. 311: two payload sizes, for answers to clients and for the offer upstream, both 1232 by default.
4. 312: the three waits of TCP, with the first wait of a connection, and the idle wait of DoT kept.
5. 313: one count with a bar for UDP, with the rule of eviction and of zero above. The manual says
   that TCP spends the shared count.
6. 314: a window of minutes that multiply the limits of a minute. The manual says that the whole
   allowance can come as a burst. A change applies to every key at once.
7. 315: one prefix for the limits of queries, and a live regroup that keeps the counts of what runs.
8. 316: a suffix `@device` on each entry of a DNS listener, on Linux, with the wildcard still
   refused. Upstream sockets keep their routing.
9. 317: the identity of a listener stays its kind and its address.
10. 320 (the maintainer): the UDP buffers and the TCP backlog apply to the sockets that run. Only a
    change of the device waits for a restart.
11. 321 (the maintainer): `http_trust` refuses a list whose allow entries hold every address of a
    family, as `api_trust` does, in a task of its own, with the effect of the upgrade in the manual.

## Tasks

Each task that adds a setting gives it a rule in `Server::RULES` or `Node::RULES` and a row in
`manual/configuration.md`, and writes `manual/api.md` again:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. It also writes fresh seeds of the fuzz
targets `setting_write` (`config`) and `settings_body` (`api`). A setting lands with its whole
behavior, and a form lands refused until its behavior is complete. Each task is one commit of about
400 changed lines of code and docs, with its tests on top. The estimate of each is in brackets.

- [x] 1. Docs: this feature file, with the row of phase 11 in `docs/README.md`. [docs]
- [x] 2. Docs: ADR-342 in `docs/00-project/02-decisions.md`. In the same commit, the open task of
      `01-wire-format-and-transports/05-udp-transport.md` names this file, and its old line of a
      default of 2 MB says that the kernel default stays.
      `05-recursive-resolver/07-rate-limiting.md` names the three settings of its limits. [about
      150]
- [x] 3. `core`: `AccessList`, with its written entries, its allow entries, its allowed set,
      `allows` on the canonical form, and `covers`, and the refusals of a list. No list uses it yet.
      Tests:
      - the example of the design: `10.1.5.1` denied, `10.1.2.1` and `10.2.0.1` allowed
      - the order of the entries does not change a decision
      - an allow and a deny of one range, a deny inside a deny, a deny that longer allows give back
        whole, and a list of deny entries alone: refused
      - under `["::/0", "10.0.0.0/8", "!10.1.0.0/16"]`, `10.1.1.1` and `::ffff:10.1.1.1` are denied,
        and `10.2.0.1` and `::ffff:10.2.0.1` are allowed
      - `covers`: a denied hole inside a net is not covered, and an allow that fills it is
      - property: `allows` agrees with a search of every entry for the longest prefix, and `covers`
        agrees with `allows` on every address of a small net
      - property: to remove any accepted deny entry changes the allowed set [about 300]
- [x] 4. `config`, `core` and `pipeline`: `Recursion` holds an `AccessList`, so `allow_recursion`
      and `encrypted_allow_recursion` take `!`. `allowed()` becomes `entries()`. The writer of
      `node.toml` writes each entry with its sign. Both checks of an ANAME call `covers`.
      `manual/configuration.md`, `manual/zones.md`, and the refusals in `manual/troubleshooting.md`.
      `09-authoritative-zones/03-aname.md`, "Design": the rule of coverage reads the allowed set,
      deny entries applied (review A342-008). Tests:
      - a write and a read of a generation keep every deny entry
      - a denied subnet inside the `query_from` of an owner: both checks refuse the private route
      - an allow inside that denied subnet: the checks still refuse where a hole stays, and pass
        where the allow fills it
      - a deny entry with a bit outside its prefix: refused, as an allow entry is
      - a list over 64 entries is refused with the error of the count, before `AccessList::new`
        runs (review AL-A-005)
      - control: a list with no `!` decides as today [about 400]
- [x] 5. `config` and `api`: `api_trust` holds an `AccessList`. `trusted_proxies` refuses where the
      allow entries hold every address of a family. `guard.rs` takes `allows`.
      `manual/configuration.md`. Tests:
      - `0.0.0.0/0`, and two `/1` entries: refused
      - `0.0.0.0/0` with `!192.168.0.0/16`: refused
      - a list of named proxies with a deny inside one: read, and the denied address is not believed
      - the limit of 16 entries counts deny entries, and a list over it is refused with the error
        of the count, before `AccessList::new` runs (review AL-A-005) [about 250]
- [x] 5b. `config`: a stricter refusal of a list of proxies (ADR-349, decisions 405 and 409,
      which close decision 399). `api_trust`, `http_trust` and `proxy_protocol_from` refuse allow
      entries that together cover all public IPv4 or all of `2000::/4`, deny entries or not
      (review AT-A-001). A restore keeps its exception for a generation of the history.
      `manual/configuration.md` and `manual/troubleshooting.md`. Tests: `["2000::/4"]`, and lists
      that hold every public IPv4 address but leave out `0.0.0.0/8` or `10.0.0.0/8`, are refused
      in each list; a list of named proxies, a private `/8` and `fd00::/8` load. [about 120]
- [x] 6. `config`, `server`, `pipeline` and `tadoru`: `http_trust` holds an `AccessList`, with its
      three readers. `docs/00-project/01-architecture.md` names the type. `manual/configuration.md`
      and `manual/encrypted-dns.md`. Tests:
      - a proxy inside a denied range: its header is not believed, at the accept and at `trusted_by`
      - a deny entry added while a request waits: `trusted_by` refuses its claim
      - a connection exempt today stays exempt where no deny reaches it
      - DoH over HTTP/3 and the plain HTTP listener of a proxy read the same decision
      - an IPv4-mapped claim is read in its canonical form, and a mapped peer is still refused
      - designated discovery leaves out DoH for a sender that the list allows, and not for a denied
        one
      - a list over 64 entries is refused with the error of the count, before `AccessList::new`
        runs (review AL-A-005) [about 300]
- [x] 7. `config`: `http_trust` refuses a list whose allow entries hold every address of a family.
      `manual/configuration.md`, and the row of `manual/troubleshooting.md` with the effect of the
      upgrade. Tests: `0.0.0.0/0`, two `/1` entries, and `::/0` are refused, and a list of named
      proxies is read. [about 100]
- [x] 8. `config`, `pipeline` and `tadoru`: `edns_answer_payload`. The listener passes its cap of
      4096, and `handle` and `handle_stream` fold the setting into `max_udp_payload`. Tests:
      - with 1400, an answer of 1300 bytes goes over UDP, and with 1232 it is cut with TC
      - a client with no OPT record gets 512, and an offer of 300 is read as 512
      - the size that the client offers still wins where it is smaller
      - a stream answer is whole, and its OPT record offers the setting
      - the REFUSED of a rate limit over DoT, and the answer of an UPDATE over UDP, offer the
        setting
      - a revision applies it to the next query, with no new socket
      - control: at 1232, the answers of today [about 300]
- [x] 9. `config` and `tadoru`: `edns_upstream_payload`, through `UpstreamClient::with_payload_size`
      in the builders of the forwarding and the walking clients. Tests: the OPT record of a
      forwarded query and of a query of the walk offers the setting, and the fallback without OPT
      keeps its rule. [about 150]
- [x] 9b. `resolver`: the fallback to a smaller size after a timeout, as RFC 6891 section 6.2.5
      asks (decision 418). Today a path that drops fragments loses each large answer. The next
      attempt offers the same size again (review EU-A-002). After a timeout, each later datagram
      of the question offers 1232: `Offer`, shared through `Sends`, the walk `Budget` and the
      forwarding `Schedule`. Tests: a fake upstream behind a path that drops each answer over 1232
      answers the second attempt, and an upstream that answers at once keeps the size of the
      setting. [about 150]
- [x] 9c. `resolver`: where a walk has no untried address left and a datagram of the zone at more
      than 1232 was lost, it asks that address once more at 1232, inside the same deadline,
      budget, allowance and health accounting (decision 418, review EF-P-001). Tests: a zone of
      one address, and a hedge that sent to both. [about 90]
- [x] 9d. `resolver` and `pipeline`: the chase of a forwarded answer, and its chain questions on
      every route, share the offer of the question (decision 418, review EF-P-002). Tests: a cold
      validated question with large DNSKEY answers under the default policy. [about 100]
- [x] 9e. `tadoru`: the refresh of a learned stub shares one offer across the retries of each
      question (decision 418). Tests: a primary behind a path that drops each answer over 1232
      hears each question at 4096 and then at 1232. [about 25]
- [x] 9f. `resolver`: remember a server that lost a large datagram across questions, for a short
      while and within a bound, so a later question does not pay the timeout again (decisions
      418, 432 and 433). Tests: a second question asks a marked server at 1232 at once, a cut wait
      marks nothing, a large reply and a new setting forget a mark, a reload keeps the table, and
      a dead zone of one address is marked failing after one whole wait at 1232. [about 380]
- [x] 9g. `pipeline`: a later half of a chase across routes (ADR-179) shares the offer of its
      question, through `Spend`. Tests: an alias that leaves a route after a lost datagram asks
      the route of its target at 1232. [about 60]
- [x] 10. `config`, `server` and `tadoru`: the three waits of TCP, read at each accept into `Waits`,
      and carried to `starts_as_dns`, the writer, both drains and the queue of a transfer. The
      renamed waits of DoQ and HTTP/3. Tests:
      - a client that sends nothing closes at `tcp_idle_timeout_seconds`, also before its first
        query
      - a message whose rest does not come closes at `tcp_read_timeout_seconds`
      - a client with a small receive window that stops reading, under answers larger than the
        buffers of the kernel: it closes at `tcp_write_timeout_seconds`
      - a revision changes the next connection, not the one that runs
      - DoT keeps its idle wait of 30 seconds and takes the read and write waits
      - DoQ keeps its 10 seconds under a `tcp_read_timeout_seconds` of 60
      - first, in a commit of its own: after a read timeout, the writer and the close get one
        `WRITE_TIMEOUT` in all, not one per queued answer (review TW-C-001, decision 415)
      - the PROXY header and the TLS handshake keep their waits [about 350]
- [x] 11. `server` and `tadoru`: the handles of the sockets of each running listener, from
      `try_clone`, and the calls that set a buffer and the backlog and read a buffer back, by
      platform. Each handle keeps the default buffers of its UDP socket, read at the bind before any
      explicit value. No setting. The test of the descriptors of the unit counts the handles. Tests:
      the sockets of today are the same, and a buffer set on a bound socket reads back. A reset to
      the kept default reads back the default. [about 300]
- [x] 12. `config`, `server` and `tadoru`: `tcp_backlog`, `udp_receive_buffer_kib` and
      `udp_send_buffer_kib`, at the bind and at the commit, with the warning lines and the gauge.
      `manual/configuration.md`, `manual/observability.md` and `manual/install.md` for the sysctls.
      Tests:
      - a buffer under `net.core.rmem_max`, which the test reads from `/proc`, reads back as asked
      - a buffer over the cap: the warning names the sysctl
      - a revision that changes a buffer and the backlog of a served address: the sockets that run
        read back the new buffer, and nothing waits for a restart.
      - a buffer from `None` to `Some` to `None` on the UDP workers, DoQ and HTTP/3: each socket
        reads back its default, and the gauge gives it
      - a socket bound while the setting is `Some`, then a revision to `None`: it reads back the
        default of the kernel, not the value of its bind (review SH-A-002)
      - a reset that does not restore the raw default writes its warning
      - a backlog over `net.core.somaxconn`: the warning names it
      - a new address takes the options of the revision at once [about 350]
- [x] 13. `core`, `config`, `api` and `tadoru`: `ListenEntry` in the six lists, its reader and its
      writer, with the device refused by the check until task 14. Each reader of the lists takes the
      address, `tadoru/src/designation.rs` included. The health answer shows each entry as written.
      `manual/api.md`. Tests:
      - every list reads and writes back as today, and the health answer of today is the same
      - an entry with a device: refused, with a message that names the later support
      - property: the reader of an entry and its writer round-trip [about 400]
- [x] 14a. `server` and `tadoru`: a listening socket binds to the device of its entry, and
      `config` still refuses a device (decision 576). `listening_socket` takes the entry. The new
      module `server::device` words each refusal of the kernel and holds the public probes
      `probe_udp` and `probe_tcp`. The handles read the device back. The server refuses a scope
      with a device too (review LD-P-002). Tests:
      - an entry with `@lo`: each of two UDP workers on port 0, a TCP listener and a QUIC socket
        read back `lo`, and an entry with no device binds sockets with none
      - a device that does not exist: each bind and each probe refuse it by name
      - a probe gives back the port that it bound (review LD-P-005)
      - a scope and a device: refused before any bind
      - the words of `EPERM`, `EADDRNOTAVAIL` and `EINVAL` keep the error of the kernel, and those of
        `EADDRNOTAVAIL` tell a link-local or a loopback address from the others (reviews LD-P-007
        and LD-A-002) [about 150]
- [x] 14b. `config`, `core`, `api` and `tadoru`: the device turns on. The name rules of the kernel,
      `ListenList`, and the device in `Serving`. The check half of the preflight probes each new
      device, and each change of the device of a served address, its removal too, so a dry run
      probes as well (reviews LD-P-001 and Q2). The rules of the six lists with
      `Applies::SometimesAfterRestart`. The refusal on a system that is not Linux, and of a scope
      with a device. `manual/configuration.md`, `manual/troubleshooting.md`, `manual/install.md`,
      and `manual/api.md` written again. Tests:
      - an entry with a device in each of the six lists: the socket reads back that device
      - in a network namespace of the test, with a second namespace behind a pair of virtual
        Ethernet devices: a query that arrives on another device than that of the listener is
        refused over UDP and over TCP, and a query on its device is answered. The test skips
        without user namespaces, and fails instead where `TADORU_REQUIRE_DEVICE_TESTS` is set, as
        in CI (reviews LD-P-003 and LD-P-009)
      - a name of 16 bytes, a name with `/`, `:` or a byte 0xA0, the names `.` and `..`, and a
        wildcard with a device: refused
      - a device that does not exist, for a new address and for a served one: the preflight and a
        dry run refuse the revision, and the served socket stays
      - with a VRF device that does not hold the address of the entry, the probe refuses the
        revision. With `lo` and `127.0.0.1`, it passes. A dummy device of the default VRF that
        does not hold the address binds, as the kernel allows
      - the removal of the device of a served link-local address: the probe refuses the revision
      - a change of the device of a served address: the socket stays, and `waits_for_restart` names
        the list. A later revision does not probe that device again, so it is not refused once the
        device is gone (review LD-A-004)
      - `tls_listen` and `quic_listen` take one address and port with two devices, and one list
        refuses it twice [about 350]
- [x] 15. `config` and `pipeline`: `rate_window_minutes`, one value of the table that every reader
      reads, and the transition. `manual/configuration.md`. Tests:
      - with 5 minutes, a client sends 5000 queries in its window, and the next is refused
      - in-flight and open counts do not change with the window
      - a longer window extends a running window, and a shorter one ends a window that is past
      - the shared bucket and the half-budget check of a prefetch read the same window
      - property: for random windows and charges, a key never passes its limit times its minutes
        [about 300]
- [x] 15a. `pipeline`: the half check of a prefetch and its charge under one lock of a shard
      (review RW-P-003, older than task 15). Today `start_prefetch` reads each key under half of its
      budget, lets go of the lock, and then charges against the whole budget. So two prefetches of
      one client that both read 24 resolutions against a half of 25 both pass, and the key ends at
      26, past the half that ADR-039 gives a prefetch. The check and the charge of each key, the
      address, the prefix, or the shared bucket where the key has no room, belong under the lock
      of its shard. Tests: two prefetches at 24 of a half of 25, run in turn between the check and
      the charge with a hook of a test: one passes and one is refused. The same in the shared
      bucket. A refused prefetch charges nothing [about 150]
- [x] 16a1. `pipeline`: `Grouping`, `prefix_within`, the length in `Key::Prefix`, the length in a
      refusal and its log line, and the grouping of `Suppressed`. The table still groups by the
      default, so nothing changes yet (decision 623). Tests:
      - `10.0.0.0/8` and `10.0.0.0/24` are two keys, and masks of lengths that are not whole octets
      - with `"32/128"`, two addresses of one `/24` are suppressed apart
      - the warning line of a refusal names its length [about 230]
- [x] 16a2. `pipeline`: the grouping with its epoch behind one lock, the regroup, the release of a
      permit, the tripwire of debug builds, and `Settings::rate_prefix`. The default grouping is
      the one of before, so nothing changes yet. Tests:
      - with `"32/128"`, two addresses of one `/24` are counted apart
      - a permit whose prefix was skipped, with no regroup: its drop gives nothing to a later prefix
        entry
      - the same across a regroup, across three regroups, and a permit of the shared bucket
      - a regroup to `"32/128"` on a full table, with connections open and resolutions running:
        every live prefix is kept, and each permit gives back to it. Then the shard shrinks back to
        its bound
      - a drop paused under its read holds off a regroup
      - a permit dropped under a guard of its table panics in a debug build
      - the limits of a transfer keep the `/24` and the `/56`
      - property: after a regroup, the counts in flight of each prefix equal the sum of its
        addresses [about 720]
- [x] 16b. `config`, `tadoru` and `api`: the setting `rate_prefix`, its pattern, its check and its
      default, `build_settings`, and `manual/configuration.md`. Tests: the refusal words and the
      grammar, the read-back, the schema, and the setting that reaches the policy [about 150]
- [x] 17. `config`, `core`, `pipeline` and `server`: `rate_udp_queries_per_minute`, one count with
      two bars, the rule of zero and the rule of eviction. `manual/configuration.md`. Tests:
      - a UDP bar of 100 and a bar of 1000: the 101st query over UDP is refused, and a query over
        TCP passes
      - 900 queries over TCP leave 100 over UDP at a UDP bar of 1000
      - each row of the table of zero
      - an entry at the UDP bar under a flood of new keys over TCP: it stays pinned
      - DoQ takes the bar of the other transports
      - absent: the count of today, with the refusals, the line and the counter of before
      - from the Codex pass: pinned from half of an odd UDP bar and evictable just below, for an
        address and a prefix, with either bar off; a regroup keeps first a prefix that the UDP bar
        alone pins; a prefetch reads no bar of queries (UR-P-001 to UR-P-004); and from the review,
        the shared bucket holds both bars of one address (UR-A-002) [about 300]
- [x] 18. `server` and `tadoru`: a warning where the device of a served listener is gone, or was
      made again under its name. A socket keeps the index of the interface of its bind, and a
      device made again has another index, so the listener takes no query until a restart. The
      socket keeps that index, and a check compares it with the index of the name now, rather than
      the name alone (decision 805). Tests: a dummy device deleted and made again under its name,
      in a network namespace of the test (review LD-P Q3) [about 150]
- [x] 18b. `api`, `core` and `tadoru`: the field of the health answer for a listener whose sockets
      do not hold the device of its name, with the state of task 18, and its part in the line of
      `tadoru health`. Until then the health answer stays ok during this fault (decision 805)
      [about 150]

Notes for Zeus:

- 18 tasks: 1 of docs, 1 of an ADR, 16 of code and tests. All of 2 to 18 are of high risk. Each
  changes one of these: who gets recursion, whose header is believed, or what an ANAME can serve. Or
  it changes the size of a UDP message, the listeners, or the limits against a flood. Task 1 is of
  medium risk.
- Tasks 3 to 7 land in order: 4 to 6 use the type of 3, and 7 reads the allow entries of 6. Tasks 11
  and 12 land in order, and so do 13 and 14. Tasks 15 to 17 can land in any order after 2.
- Task 7 is the one change that refuses a file that loads today. It lands alone, so that a release
  note can name it.
- Task 14 needs Linux for its tests of a bind. The tests skip on another system, and the check of
  the form runs everywhere.
- The console needs tasks 4 to 7 for the rows "Allow" and "Deny", 8 and 9 for the Resolving tab, 10,
  12 and 14 for the Listening tab, and 15 to 17 for the Safety tab. Task 14 marks the six listen
  lists "sometimes after a restart" in the schema.

## Testing

- **A deny entry takes its range away**, and the longest prefix decides in any order, on the
  canonical form.
- **A refusal of a whole family reads the allow entries**, for `api_trust` and `http_trust`.
- **The checks of an ANAME read the allowed set**, and a deny entry survives a write and a read.
- **The three readers of `http_trust` agree.**
- **Each payload size reaches its direction**, and every reader of the answer size gets it.
- **The waits of TCP close what they name**, from the first octet, and DoQ keeps its own.
- **A buffer and a backlog change on the sockets that run.** Where the kernel gives less, a warning
  says so. A buffer that the setting no longer names goes back to the default of its socket.
- **A device keeps a listener to one interface**, the socket reads it back, the probe checks the
  address in the table of the device, and a wildcard stays refused.
- **The window and the prefix shape the limits**, a regroup keeps the counts of what runs, and each
  permit gives back where its count is.
- **UDP can have a lower bar** over one count, and eviction reads the lower bar.
- **Controls.** With every new setting at its default, each listener, each answer and each limit
  behaves as today.

Property tests cover the decision, the coverage and the denies of `AccessList` in task 3, and the
form of a listen entry in task 13. They also cover the bound of a window in task 15, and the counts
of a regroup in task 16. No new fuzz target: the readers of these settings are the readers of
`setting_write`, whose seeds each task writes again.

## References

- `01-wire-format-and-transports/05-udp-transport.md` - the UDP listener, and its open task of the
  socket buffers.
- `01-wire-format-and-transports/06-tcp-transport.md` - the TCP listener and its waits.
- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the refusal of a wildcard listener.
- `05-recursive-resolver/07-rate-limiting.md` - the limits of queries.
- `08-encrypted-transports/01-dot.md` - the loop that DoT shares with TCP.
- `08-encrypted-transports/02-doh.md` - the proxies of `http_trust`.
- ADR-006, ADR-035, ADR-039, ADR-060 and ADR-089 in `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` - the Listening, the Safety and the Resolving tabs.
- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891), [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766), and [DNS Flag Day 2020](https://www.dnsflagday.net/2020/).
