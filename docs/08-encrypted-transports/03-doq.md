# DNS over QUIC and DNS over HTTP/3

Tracked in [#67](https://github.com/bitcldr/tadoru/issues/67).

## What

The server answers DNS over QUIC (DoQ, [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250))
on the addresses in `quic_listen`, UDP port 853 by default. It also answers DNS over HTTPS on
HTTP/3 (DoH3, [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114)) on the addresses in
`http3_listen`, UDP port 443 by default.
[QUIC](https://datatracker.ietf.org/doc/html/rfc9000) is a transport that runs over UDP. It
carries TLS 1.3 inside its own handshake and many independent streams on one connection.

DoQ sends each query on its own stream, with the two-octet length field of TCP in front of it.
DoH3 sends each DNS request as one HTTP request, as feature 02 does over HTTP/1.1 and HTTP/2.
Both ride [quinn](https://docs.rs/quinn), and both read one certificate, one QUIC transport
configuration and one budget. This file adds the QUIC listener, the DoQ stream rules, the HTTP/3
adapter, and three tuning entries: the idle timeout, the streams per connection, and the backlog.

## Why

A DoT connection (feature 01) carries every query on one TCP stream. One lost packet stops every
answer behind it until TCP sends it again. QUIC has no such stop between streams, so a lost packet
delays only its own query. A QUIC connection also survives a change of the client's address,
for example a phone that moves from Wi-Fi to mobile data. A TCP connection breaks at that move.

Some clients speak only DoQ or DoH3. AdGuard apps speak DoQ, and some browsers try HTTP/3 first.
The phase plan puts both after DoT and DoH because quinn and h3 are younger than rustls and hyper.

## Spec

[RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) defines DoQ. The rules below bind a
server. The rules for a client belong to feature 04. Where this list says that the RFC asks for a
thing, the RFC words it as a recommendation rather than as a must.

### The port and the handshake

- A server that supports DoQ must listen on UDP port 853 by default. A server and its clients can
  agree on another port (section 4.1.1).
- DoQ must not use UDP port 53 (section 4.1.1). A plain DNS client must never meet a QUIC packet.
- The ALPN token is `doq` (section 4.1). ALPN is Application-Layer Protocol Negotiation
  ([RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301)), the TLS extension that names the
  protocol inside the session.
- QUIC uses TLS 1.3 alone ([RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001) section 4.2).
- When ALPN is in use and no protocol is agreed, the endpoint must close the connection with the
  `no_application_protocol` alert (RFC 9001 section 8.1).

### One stream per query

- Each query uses its own client-initiated bidirectional stream (section 4.2).
- The client must send the query and then the FIN mark of the stream, which says that no more data
  follows. The server must send the answer on the same stream and then a FIN (section 4.2).
- Each message carries the two-octet length field of
  [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.2.2 (section 4.2). So a
  message holds 65535 octets at most (section 4.6).
- A sender must set the message ID to 0 (section 4.2.1). The stream already pairs the query with
  its answer.
- A message that goes from DoQ to another transport gets an ID by the rules of that transport. A
  message that goes from another transport to DoQ gets ID 0 (section 4.2.1).
- The RFC asks a server to prepare answers in parallel, and to send each answer as soon as it is
  ready (section 5.6). [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) section 7 asks
  the same of TCP.

### Error codes

Section 4.3 defines the codes that close a stream or a connection.

| Code         | Name                    | Meaning                                         |
| ------------ | ----------------------- | ----------------------------------------------- |
| `0x0`        | `DOQ_NO_ERROR`          | No error. Used to close a connection normally   |
| `0x1`        | `DOQ_INTERNAL_ERROR`    | The implementation met an internal error        |
| `0x2`        | `DOQ_PROTOCOL_ERROR`    | The peer broke a rule of this protocol          |
| `0x3`        | `DOQ_REQUEST_CANCELLED` | A client cancelled an outstanding query         |
| `0x4`        | `DOQ_EXCESSIVE_LOAD`    | The connection closes because of load           |
| `0x5`        | `DOQ_UNSPECIFIED_ERROR` | No reason is given                              |
| `0xd098ea5e` | `DOQ_ERROR_RESERVED`    | Reserved, for tests of a peer's error handling   |

- A client cancels a query with STOP_SENDING and code `DOQ_REQUEST_CANCELLED` (section 4.3.1).
  The RFC asks a server to stop work on a query whose stream the client reset.
- A server normally answers a failure with a DNS answer such as SERVFAIL. The RFC asks a server
  that cannot write any answer to reset the stream with `DOQ_INTERNAL_ERROR` (section 4.3.2).
- Section 4.3.3 lists the protocol errors that bind this server:
  - a message ID that is not 0,
  - a FIN before all the octets that the length field promises,
  - more than one query on one stream,
  - no FIN after the query,
  - the edns-tcp-keepalive option of [RFC 7828](https://datatracker.ietf.org/doc/html/rfc7828)
    in a message,
  - a unidirectional stream that the client opens,
  - a query in 0-RTT data that is not safe to replay.
- The RFC asks an endpoint that sees a protocol error to close the connection with
  CONNECTION_CLOSE and `DOQ_PROTOCOL_ERROR` (section 4.3.3).

### Connections

- QUIC closes a connection that stays quiet for its idle timeout. Each side announces a value,
  and the smaller one applies ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000)
  section 10.1).
- Client and server must not send the edns-tcp-keepalive option on DoQ (section 4.4). That option
  is for TCP and TLS alone.
- Before a server proves the client's address, it must not send more than three times the bytes
  it received (RFC 9000 section 8.1). A Retry packet proves the address at the cost of one round
  trip (RFC 9000 section 8.1.2).
- A server can refuse connection migration (RFC 9000 section 9). This server does:
  `quic::server_config` sets `migration(false)`, so quinn drops a packet of a connection from
  another address. With migration on, a stream that started on one path and ended on another,
  such as a path in the IPv4-mapped form, was answered with the context of the first
  (`04-blocking-and-first-deploy/05-client-identity.md`). A client that moves opens a new
  connection.

### 0-RTT

A resumed TLS 1.3 session can carry data in its first flight, before the handshake ends. That is
0-RTT (zero round-trip time) data. Anybody who saw it can send it again
([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) section 8).

- Section 4.5 lets 0-RTT carry only a query whose opcode is QUERY or NOTIFY.
- A server can refuse 0-RTT. It does not accept the early data, and the client sends it again
  after the handshake (RFC 8446 section 4.2.10).

### DNS over HTTP/3

[RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) defines DoH for any version of HTTP.
Feature 02 owns its rules: the GET and POST forms, the media type and the cache lifetime. HTTP/3
adds these:

- The ALPN token is `h3` (RFC 9114 section 3.1).
- Each request uses one client-initiated bidirectional stream (RFC 9114 section 4.1).
- Each side opens a control stream, which is a unidirectional stream (RFC 9114 section 6.2.1).
  The header compression of [RFC 9204](https://datatracker.ietf.org/doc/html/rfc9204) section 4.2
  opens two more.
- A server can tell a client on HTTP/1.1 or HTTP/2 that HTTP/3 waits at another port, with the
  Alt-Svc header of [RFC 7838](https://datatracker.ietf.org/doc/html/rfc7838) (RFC 9114
  section 3.1.1).
- `H3_NO_ERROR` (`0x0100`) closes a connection normally, and `H3_EXCESSIVE_LOAD` (`0x0107`) closes
  it because of load (RFC 9114 section 8.1).

### What the RFC leaves to other files

- Section 5.4 asks for padding against traffic analysis. Feature 05 owns the padding policy.
- Section 5.7 carries zone transfers over DoQ. Zone transfers wait for phase 12, so the RFC index
  lists RFC 9250 for phases 08 and 12.

## Design

### Where the code lives

Three new modules in `crates/server/src`, beside `tcp.rs` and the `tls.rs` of feature 01:

- `quic.rs`: the endpoint. It binds the UDP socket, builds the quinn server configuration from
  the tuning, runs the accept loop with its budget, and runs the handshake.
- `doq.rs`: one DoQ connection. It accepts streams, reads one query from each, and calls the
  pipeline.
- `http3.rs`: one HTTP/3 connection. It runs [h3](https://docs.rs/h3) over the glue of the crate
  `http3-quic`, which bounds what h3 holds of each stream and connection (ADR-367). It hands each
  request to the DoH request reader of feature 02. Its setup and the head of each request have a
  deadline of 10 seconds. A late head is reset with `H3_REQUEST_REJECTED`, a setup past its
  deadline closes the connection with `H3_EXCESSIVE_LOAD`, and a client that stops the answer of a
  query drops the query.

The accept loop serves both protocols. It takes a `Protocol` enum with two variants, `Doq` and
`Http3`, and a `match` picks the connection function. No trait stands between them, because
two variants of one enum are not two implementations of a contract (ADR-006).

`server` gains `quinn`, `h3` and `h3-quinn`, and since ADR-367 the glue of `http3-quic` in place
of `h3-quinn`, which the tests keep for their client. ADR-001 names quinn and h3. quinn takes
`default-features = false` with `runtime-tokio` and `rustls-ring`, so `ring` stays the one crypto
provider. The h3 crate is still at version 0.0, so the workspace pins it to one minor version, and
the HTTP/3 tests hold its behavior.

The query context reads `Transport::Quic` for DoQ. `Transport::Quic` is already not a datagram
transport, so the pipeline never truncates a DoQ answer. DoH3 read `Transport::Https` until 11.05
task 21. Since then it reads `Transport::Http3`, with the label `h3` in the query log, the metrics
and the API, and rows that an older build wrote keep `https` (ADR-362, decision 678). Every rule of
DoH reads `Transport::is_http`, which holds for both versions, so the pipeline still treats DoH the
same on every version of HTTP.

Rejected at first, and taken by ADR-362: a new `Transport::Http3` variant. The reason was that a
query log column that splits HTTPS in two makes every report count two rows for one transport.
Task 21 needs one word for HTTP/3 in the DNS client, its request and its answer, so the maintainer
chose the variant.

### Configuration

Five new entries in `node.toml`. All five belong to this machine, as `tls_listen` does.

| Setting                     | Default | What it does                                                    |
| --------------------------- | ------- | --------------------------------------------------------------- |
| `quic_listen`               | `[]`    | Addresses that answer DoQ. The port defaults to 853             |
| `http3_listen`              | `[]`    | Addresses that answer DoH3. The port defaults to 443            |
| `quic_idle_timeout_seconds` | `30`    | The idle timeout this server announces. 5 to 300                |
| `quic_max_streams`          | `100`   | Queries or requests one connection can have open. 1 to 1000     |
| `quic_backlog`              | `256`   | Connection attempts that wait for the accept loop. 16 to 4096   |

Both lists take the same entries as `listen`. A name, a wildcard address and port zero are
refused, for the reasons of ADR-035. Port 53 is refused in `quic_listen`, by RFC 9250
section 4.1.1. These clashes are refused as well:

1. An address and port in `quic_listen` or `http3_listen` that `listen` also holds. Both bind
   UDP on that port.
2. An address and port in both `quic_listen` and `http3_listen`. The next section says why.

An address and port in both `quic_listen` and `tls_listen` is allowed. One is UDP and the other
is TCP. Port 853 on both is the usual case. The same holds for `http3_listen` and `https_listen`
of feature 02 on port 443.

A non-empty `quic_listen` or `http3_listen` needs `tls_certificate_file` and
`tls_private_key_file`, with the refusals of feature 01. Feature 06 relaxes this rule for
`tls_listen`, and for both lists at the same time.

The three tuning entries apply to every QUIC listener, DoQ and DoH3 alike. That is the shared
endpoint configuration that the phase plan asks for.

- The idle timeout is 30 seconds, which is the DoT value of feature 01, for the same reason. A
  phone asks again a few seconds later, and a short timeout makes it pay a new handshake.
- The streams per connection are 100, which is `MAX_IN_FLIGHT` of `tcp.rs`. QUIC flow control
  holds the client to this number, so a client that wants more waits, and no queue grows.
- The backlog is the `max_incoming` limit of quinn. Past it, quinn drops a new attempt before the
  accept loop sees it. It sends no CONNECTION_REFUSED, because deriving the keys of an Initial to
  refuse it costs work under load, and it counts nothing (quinn-proto 0.11, `endpoint.rs`). The
  client sends its Initial again.

Rejected: no tuning entries, with fixed numbers as feature 01 chose. The idle timeout of QUIC is
announced to the client, and clients differ more than TCP clients do. An operator who sees a phone
reconnect too often needs a number to change. Rejected also: one `listen_backlog` for TCP and
QUIC. The TCP backlog lives in the kernel, which caps it, and nothing in this phase measures it.

### One endpoint per address, and one configuration for both protocols

Each address in either list is one quinn `Endpoint` on one UDP socket. An endpoint offers one
ALPN token: `doq` for `quic_listen`, `h3` for `http3_listen`.

The two protocols share everything else. The binary builds one `quic::Tuning` from the three
entries. `quic.rs` builds the quinn `ServerConfig` from the tuning, the TLS configuration and the
`Protocol`. It differs between the protocols in two values only: the ALPN token, and the limit on
unidirectional streams. DoQ allows none. HTTP/3 allows 8, which are the three it needs and room
for the reserved stream types that RFC 9114 section 6.2.3 lets a client open.

Rejected: one endpoint that offers both tokens and picks the connection function by the agreed
ALPN. The stream limits are part of the endpoint configuration, and quinn fixes them before ALPN
is agreed. So DoQ then accepts unidirectional streams, and the rule of section 4.3.3 becomes code
in `doq.rs` rather than a limit that QUIC enforces. The operator gains little, because the two
protocols use different ports by default.

With no unidirectional streams allowed, a DoQ client that opens one gets the QUIC error
`STREAM_LIMIT_ERROR` (RFC 9000 section 4.6), not `DOQ_PROTOCOL_ERROR`. The connection closes in
both cases. "The status of the RFCs" below records it as a deviation.

### TLS for QUIC

`server::quic::tls_config` builds the TLS configuration, as `server::tls::server_config` does for
DoT. The binary passes it the certificate from `tadoru/src/certificates.rs`. For QUIC it builds
a `rustls::ServerConfig` with three differences from the DoT one:

1. TLS 1.3 alone, by RFC 9001 section 4.2.
2. The ALPN token of the protocol, and no other.
3. Early data off. This is the default of rustls for a server, and quinn accepts 0-RTT only when
   the rustls configuration allows early data.

A certificate change of feature 01 rebuilds every TLS configuration from the one key: DoT, DoH,
DoQ and DoH3. DoQ and DoH3 get new ticket keys, and DoT and DoH an empty store of sessions. quinn
holds its configuration inside the endpoint and reads no `ArcSwap`. So `Served` in `tadoru/src/listeners.rs` holds a
`server::quic::Live` for each QUIC endpoint, beside the DoT and DoH slots. A `Live` is the
endpoint with its protocol and the quinn configuration it started on. An install replaces the TLS
part of that configuration alone. So the limits stay, and so does the key of the address token
that a Retry carries. quinn sends no other tokens here, because the `bloom` feature that NEW_TOKEN
needs is off. A new key voids every token, and each client then proves its address again. `Configurations::of` turns each QUIC configuration into
the form of quinn (`QuicServerConfig`), which also checks that a TLS 1.3 suite is present. So a
key that cannot serve QUIC refuses the change before anything is stored. `Served::store` then
calls `Live::install` on each endpoint, in the same function that stores the DoT and DoH slots.
`install` calls `Endpoint::set_server_config`, which takes `&self` and does not wait, by the
quinn 0.11 source. A connection that is open keeps what it has. A handshake that starts after the
rebuild returns gets the new certificate. `server` reads no file.

The tickets of DoQ and DoH3 come from `server::tickets::Tickets` (ADR-305), not from the ring
ticketer of rustls alone. The ring ticketer changed its key only when a ticket was sealed or
opened, one step at a time, so after a quiet stretch its old key still opened a ticket of any age.
`Tickets` keeps generations of keys, each one ring ticketer, so the sealing stays with rustls. A
generation seals new tickets for 6 hours after it was made and opens them until 12 hours after it
was made, by the later of the wall clock and the monotonic clock: the wall clock goes on while the
machine sleeps, and the monotonic clock does not go back when somebody sets the wall clock. Each
call drops the generations that ended before it seals or opens. At most two generations live, so
up to four AEAD keys, because each ring ticketer keeps its current key and, once it changed on its
own clock, the one before. A new generation is made outside the lock, and the lock is taken again
to check that no other call made one first. DoQ and DoH3 of one certificate share one `Tickets`,
`server::quic::TicketKeys`, so the two hold two generations in all, and a ticket of one opens in
the other. A ticketer starts with no key, and the first ticket it seals makes the first, so a key
that ring cannot draw costs the tickets of that moment and not the configuration of the
certificate. `dns_quic_ticket_key_failures_total` counts such a key, and a warning says so at most
once an hour. The first key starts a task that drops ended generations once a minute, from the
runtime that seals it, so a quiet endpoint holds no ended key for more than a minute. The task
holds the ticketer weakly and ends with it.

Rejected: a `tokio::sync::watch` channel to a task in `quic.rs`. A send wakes the receiver and
does not wait for it (`tokio` 1.53.1, `sync/watch.rs`). A slow receiver then keeps the old
certificate on QUIC after DoT and DoH changed. The rebuild also gets no signal of the install.

A client that offers no ALPN, or only other tokens, fails the handshake, by RFC 9001 section 8.1.
This differs from DoT, where a client without ALPN is served. rustls refuses a missing token under
QUIC by itself, with the alert `no_application_protocol`, and a test holds the refusal.

### Why 0-RTT stays off

ADR-060 lets `encrypted_allow_recursion` name everybody, because the handshake proves the client
owns its source address. 0-RTT data arrives before the handshake ends, so it comes from an address
that nothing proves. A forged 0-RTT query, from a captured flight, then gets an answer
toward its source. That is the reflection that ADR-060 keeps off the encrypted lists.

0-RTT also lets an observer replay a query and see that the same name was asked again. The gain is
one round trip on a resumed connection, and a phone holds its connection for 30 seconds.

Rejected: 0-RTT for QUERY alone, which section 4.5 allows. It saves the round trip, and it breaks
the premise of ADR-060. Session resumption stays on: a resumed handshake without early data still
skips the certificate, and it proves the address. Tickets close 0-RTT a second time, because
rustls never lets a ticket carry early data. Only its session store can. The ticketer of
ADR-305 keeps this: it is a ticketer, so rustls refuses early data on its tickets.

### The accept loop

The accept loop of `quic.rs` follows the one of `tcp.rs`, with a budget of 1000 connections
(`tcp::MAX_CONNECTIONS`). The order of checks differs, because a QUIC attempt arrives before
anything proves its address. A TCP accept comes after the TCP handshake, so the address is proven
there.

The budget, the threshold of a Retry and the latch below are one `quic::Places`, which every DoQ
and DoH3 listener of the process shares, and which `tadoru` keeps across revisions (decision 844).
Until task 20b each endpoint had 1000 of its own, as each TCP listener does, and a listener that a
reload retired took its budget with its loop while quinn still held its connections. A TCP
connection that its listener drops is gone at once, and a QUIC one is not, so only one budget for
all bounds what quinn holds. What an operator loses: a node with several QUIC addresses held up to
1000 on each, and now holds 1000 in all, and the two protocols are no longer kept apart, so load
on DoH3, or on one address, can refuse DoQ or another address. Rejected: a budget per protocol,
which keeps them apart at twice the bound, and a budget per address kept across revisions, which
starts a new one for each new address beside the drains of the old.

For each `Incoming` that quinn yields, each check in the loop before any state is spent:

0. If its address is an IPv4 address in the mapped form, ignore it (`Incoming::ignore`), which
   sends nothing and keeps no state. The socket is IPv6 only, so such a source is forged
   (`04-blocking-and-first-deploy/05-client-identity.md`).
1. If an accept once started a connection that the places cannot follow (below), refuse it, with
   the reason `untracked`.
2. If the budget is full, refuse it (`Incoming::refuse`), which sends
   CONNECTION_REFUSED. Otherwise the attempt takes its place here.
3. If the address is not proven, and either 64 attempts weigh on the threshold of a Retry or the
   client is at its connection cap, send a Retry (`Incoming::retry`). The Retry costs this server
   no state. The attempts that weigh on it are the handshakes in progress, and the attempts from an
   address that nothing proved that took no permit of their client yet, until quinn drops them.
4. If the address is proven, take the client's connection permit with
   `DnsService::admit_connection`, or refuse it. A client over its cap costs no handshake, and one
   client cannot fill the budget with handshakes.
5. Otherwise quinn accepts the attempt in the loop, and its handshake runs in the task of the
   connection, under a deadline of 10 seconds.
6. After the handshake, an address that nothing proved takes the client's permit. If it refuses,
   close with `DOQ_EXCESSIVE_LOAD` or `H3_EXCESSIVE_LOAD`. The attempt then still weighs on the
   threshold of a Retry until quinn drops it.

Step 3 needs a check that reads the cap without taking a permit. `pipeline` gains
`DnsService::admits_connection(ip) -> bool` beside `admit_connection`.

The permit of an unproven address comes after the handshake, unlike on TCP. A forged source
address then cannot spend a victim's connection cap. The threshold of a Retry bounds what forged
attempts hold: each holds a place until quinn drops it, and a forged attempt past 64 meets a Retry.

Rejected: the TCP order for every address, with the client cap before the handshake. Over QUIC
that counts an address that nobody proved, so an attacker spends the cap of any address it names.
A proven address takes it before, because its address is proven. Rejected also: a Retry on every
attempt. It proves every address, and it costs every phone one round trip on each new connection.
A homelab sees few attempts, and the Retry then waits for load.

The connection takes `client` from `Connection::remote_address`, read again for each stream. A
QUIC connection can move to a new client address, and QUIC proves the new path before it uses it
(RFC 9000 section 8.2). So each query meets the access list and the query rate limit with the
address it came from. The connection permit stays with the first address.

#### A place lasts until quinn drops the connection

The places of a connection are its place of the budget, its client's permit, and, for an address
that nothing proved, its weight on the threshold of a Retry. Until task 20b of
`11-console-parity/07-web-service.md`, they came back when the task of the connection ended. quinn
keeps a closed connection for three probe timeouts after its close, and the peer stretches that:
the probe timeout adds its `max_ack_delay`, up to 16 seconds, to the round trip that it steers. So
a client that connected and closed in a loop made quinn hold more connections than the budget, and
a failed handshake counted nowhere.

quinn says nowhere when one connection drained, but it spawns the driver of each connection with
the runtime of its endpoint, inside `Incoming::accept`, and the driver ends only once the
connection drained. Each endpoint runs on the runtime of `http3_quic::tracking`, which the UDP doors
of `api` run on too (task 20a). The loop lends the places of the attempt for the length of its
accept, and the runtime ties them to the driver. The task of the connection holds them too, and so
does each task of a stream or a request (`Admission::holding`), because such a task holds quinn
streams and the cancel of a `JoinSet` runs only later. So the places come back at the latest of
three ends: quinn dropped the connection, its task ended, and every task that holds it ended.

Where an accept starts a connection whose driver took no places, as a later quinn that spawns the
driver elsewhere would, the loop closes it, logs one `ERROR` line, and refuses every new attempt
with the reason `untracked`, on every endpoint that shares its places. An attempt that read the
latch before another loop set it still runs its accept. The tests of the accept loop fail first on
such a quinn, because every one of them needs its places to follow the driver.

What the budget covers: the connections that quinn accepted, until their drivers ended, and what
the tasks of this server hold for them. It does not cover an attempt before its accept, which
`quic_backlog` and the buffers of quinn bound, nor the entry of a connection in the endpoint for the
one turn between its drain and its removal, nor the endpoint itself.

The connections live in a `JoinSet`, as on TCP, so a listener that a reload retires aborts their
tasks. Before it aborts them, it closes the endpoint with `DOQ_NO_ERROR` or `H3_NO_ERROR`. A client
then learns at once that the connection ended. Without the close it waits for its idle timeout.
Their places come back once quinn dropped each one.

### One DoQ connection

`doq.rs` accepts bidirectional streams in a loop. QUIC flow control holds the client to
`quic_max_streams` open streams. Each stream is one task inside the `JoinSet` of the connection,
as each query is on TCP. Each task does this:

1. Read the whole stream to its FIN, at most 65537 octets, under a deadline of 10 seconds. This is
   the `READ_TIMEOUT` of `tcp.rs`.
2. Check the frame. The length field must equal the octets after it, and the first two octets of
   the message, the ID, must be zero.
3. Call the pipeline with `Transport::Quic`.
4. Write the length field and the answer in one write, then the FIN, under the 10-second
   `QUIC_WRITE_TIMEOUT`, which DoQ keeps whatever `tcp_write_timeout_seconds` says.

A frame that fails step 2 closes the connection with `DOQ_PROTOCOL_ERROR`, and the
`dns_quic_protocol_errors_total` metric counts it. Each case of section 4.3.3 that this server
detects maps to step 1 or step 2:

| Case                               | Where it shows                                          |
| ---------------------------------- | ------------------------------------------------------- |
| A message ID that is not 0         | Step 2, the first two octets                            |
| A FIN before the promised octets    | Step 2, fewer octets than the length field              |
| Two queries on one stream          | Step 2, more octets than the length field               |
| No FIN after the query             | Step 1, the deadline                                    |
| A unidirectional stream            | QUIC, by the stream limit of zero                       |
| A query in 0-RTT data              | Cannot happen, because 0-RTT is off                     |

A stream that misses its FIN is reset with `DOQ_PROTOCOL_ERROR`, and the connection stays. The
client can be slow rather than wrong, and the deadline already freed the slot. A message shorter
than two octets goes to the pipeline unchecked, and the pipeline drops it.

The stream is read to its FIN before the query starts. Rejected: start the query at the last
octet of the message and check the FIN later. A client sends the FIN in the same packet as the
query, so the gain is nothing. The check then also runs after the answer that it refuses.

The ID check reads two octets of framing that RFC 9250 defines. It is a rule of the transport,
so it sits in the adapter. The answer carries ID 0 with no code for it, because the pipeline
copies the ID of the query.

Rejected: answer a query with an ID that is not 0. A client that agreed on the token `doq`
follows RFC 9250. A client that follows a draft agrees on a draft token, such as `doq-i11`, which
this server does not offer. So a non-zero ID is a broken client, and closing the connection is
what section 4.3.3 asks.

The edns-tcp-keepalive option in a query is not refused. Finding it means a parse of the
additional section, which is DNS logic, and the architecture keeps DNS logic out of the adapter.
The pipeline ignores the option, and it never writes one in an answer. Closing a connection
with other queries in flight, for an option that changes nothing here, punishes the client and
protects nothing. "The status of the RFCs" below records it as a deviation from section 4.3.3.

What each pipeline result does on a DoQ stream:

- `Response::Answered`: send the answer and the FIN.
- `Response::AnsweredThenClose`: send the answer and the FIN, and accept no more streams. Wait up
  to one second for quinn to report that the client acknowledged the stream. Then close the
  connection with `DOQ_EXCESSIVE_LOAD`. A close sent at once discards an answer still in flight.
- `Response::Drop`: reset the stream with `DOQ_UNSPECIFIED_ERROR`. On a stream, silence holds the
  slot until the deadline, and the client waits for its own timeout. A reset frees both at once.

The task of each stream also waits on the stream's stop signal beside the pipeline. If the client
sends STOP_SENDING or resets the stream, the task drops the query, as section 4.3.1 asks. A
background resolution that the query started carries on, because the cache wants its answer.

### One HTTP/3 connection

`http3.rs` hands the quinn connection to `h3::server`, which runs the control and header
compression streams. For each request it reads the head and the body under the same deadlines.
It passes them to the request reader of feature 02 (`crates/server/src/https/request.rs`), calls
the pipeline, and sends the response.
The query context reads `Transport::Https`, so the access list, the rate limits and the query log
treat DoH3 the same as DoH on HTTP/2.

That reader is a pure function of the method, the URI, the headers and the body. It takes no
type of hyper. So one reader serves HTTP/1.1, HTTP/2 and HTTP/3, and the refusals and their
status codes are the same on every version. The code that turns an answer into a response is
shared the same way.

For `Response::AnsweredThenClose`, the adapter takes no more requests, and sends the HTTP response
first. Then it closes the connection with `H3_EXCESSIVE_LOAD`. h3 reports no acknowledgement of a
response, so the wait before the close is one second, or less where the client closes first.

A client learns of DoH3 in two ways. This file adds an Alt-Svc header to the responses of
`https_listen`, such as `h3=":443"; ma=86400`. It does so only where `http3_listen` holds an
entry on the IP address that the request reached. Feature 08 also advertises the `doq` and `h3`
endpoints. It uses DDR (Discovery of Designated Resolvers,
[RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)) for that.

### Health and metrics

The certificate entry of feature 01 covers the QUIC listeners, because they read the same
certificate. Five metrics:

- `dns_quic_connections_open`, a gauge, with a `protocol` label: `doq` or `h3`. A connection
  counts from its admission, after the handshake and the client's permit, to the end of its task.
  One that step 6 refuses closes at once and never counts.
- `dns_quic_connections_held`, a gauge with no label: the places of the budget taken now, by
  connections open, in their handshake, closed and not yet dropped by quinn, or held by a task of
  the server. It can read more than `dns_quic_connections_open` (task 20b).
- `dns_quic_connections_refused_total`, a counter, with a `reason` label: `budget`, `client` or
  `untracked`. A Retry is not a refusal, and `dns_quic_retries_total` counts it. The plan had a
  `backlog` reason too. quinn drops an attempt past the backlog before this server sees it, and
  counts nothing, so no metric can hold it.
- `dns_quic_handshake_failures_total`, a counter, with a `reason` label: `timeout` or `protocol`.
- `dns_quic_protocol_errors_total`, a counter, with a `reason` label: `message_id`, `length` and
  `fin`.

`dns_https_responses_total` of feature 02 gains a `version` label: `1.1`, `2`, or `3` for DoH3.
The fixed 403 of a proxy listener is an HTTP/1.1 response, so it counts as `1.1`.

### The descriptor budget

A QUIC endpoint serves every connection on one UDP socket. So a QUIC address costs one
descriptor, not the 1000 of a TCP or TLS address. The packaging test, which holds `LimitNOFILE`
to four listening addresses, counts a QUIC address as one descriptor. `packaging/` needs no new
number. Since 11.06 task 11, the socket also has a handle, so a QUIC address costs two
(`11-console-parity/06-transport-settings.md`).

The memory cost is per connection rather than per descriptor. At 1000 connections and 100 streams
each, the budget allows 100000 queries in flight. The rate limits of
`05-recursive-resolver/07-rate-limiting.md` bound the queries of each client long before that.

### The status of the RFCs

The RFC index carries the status alone. This part says what each `partial` holds.

- RFC 9250 is `partial`. A DoQ server landed: the port, the token `doq`, one query per stream, the
  frame check, the error codes of section 4.3, and 0-RTT off. Zone transfers over DoQ (section
  5.7) wait for phase 12. Padding (section 5.4) landed with feature 05: the EDNS padding option on
  an answer to a query with an OPT record, and padding of every datagram (ADR-064). The client side landed with
  feature 04: one stream per query with ID 0 and FIN, the protocol errors of section 4.3.3, which
  close the connection with `DOQ_PROTOCOL_ERROR`, and `DOQ_REQUEST_CANCELLED` on a query that
  stops waiting. The client allows the server no stream, and it falls back neither to DoT nor to
  plain text, which section 5.2 allows.
  Two points deviate from section 4.3.3. A unidirectional stream gets the QUIC error
  `STREAM_LIMIT_ERROR`, not `DOQ_PROTOCOL_ERROR`, because the limit of zero is in the transport
  parameters. The edns-tcp-keepalive option is not refused, because finding it is DNS logic that
  the adapter does not do.
- RFC 9000 is `partial`. quinn implements QUIC. This server owns the idle timeout, the stream
  limits, the backlog, and its Retry policy: a Retry goes to an unproven address where the endpoint
  is busy with handshakes or the client is at its cap.
- RFC 9001 is `partial`. This server owns TLS 1.3 alone, the one ALPN token and its refusal, and
  early data off. quinn and rustls do the rest.
- RFC 9114 is `partial`. h3 implements HTTP/3: the control stream, the frames, and the streams of
  QPACK. This server answers the DoH requests on it, with the header limit of HTTP/2 and the close
  codes of section 8.1. It sends no server push.
- RFC 9204 is `partial`. h3 implements QPACK, and this server sets nothing in it.
- RFC 7838 is `partial`. A response of `https_listen` carries the Alt-Svc header. The ALTSVC frame
  of HTTP/2 is not sent.

## Tasks

- [x] `node.toml` reads `quic_listen`, `http3_listen`, `quic_idle_timeout_seconds`,
      `quic_max_streams` and `quic_backlog`, with the refusals of the Configuration section. A
      test for each refusal by name. `manual/configuration.md` gains all five in the same commit.
      The reader of the TCP lists became `listener_addresses`, which takes the transport, so one
      reader serves the TCP and the UDP lists. No QUIC listener exists yet, so the preflight of
      the binary refuses a non-empty `quic_listen` or `http3_listen`, as it did for the lists of
      features 01 and 02. The listener set task lifts that refusal.
- [x] `server::quic::tls_config` builds the QUIC TLS configuration: TLS 1.3 alone, one ALPN
      token, early data off. `quic.rs` installs a rebuilt configuration on each endpoint after a
      certificate change. A test holds each of the three values and the install (needs the
      certificate rebuild from file 01). The plan named `tadoru/src/certificates.rs`. The
      configuration is built beside the DoT one in `tls.rs` instead, and the rebuild runs in
      `tadoru/src/listeners.rs`, where the DoT and DoH rebuild already was. The install needs the quinn configuration, so `Tuning`,
      `Protocol` and `server_config` of the next `quic.rs` task landed here. Two tests hold the
      install: one on an endpoint alone, one through a certificate change of the listener set.
      The listener set task registers each endpoint it binds in `Served::endpoints`.
- [x] `DnsService::admits_connection` reads the client cap without taking a permit. A test holds
      that a client at its cap reads `false` and that the call changes no count.
      `RateTable::admits_connection` reads the address and its prefix as a charge does, on a copy
      of each entry. So the window rolls in the copy alone, and no entry is made. Where the table
      is full, it reads the shared bucket, which is stricter than a charge that can evict.
- [x] `crates/server/src/quic.rs`: the bind and the accept loop with its five steps. `Tuning`,
      `Protocol` and the quinn configuration landed with the TLS configuration above. Tests: a
      full budget refuses, a busy endpoint sends a Retry to an unproven address, and a handshake
      that stalls closes at 10 seconds. The bind returns a UDP socket in the preflight, and
      `Bound::endpoint` starts quinn on it at the commit, because quinn needs the runtime. The
      numbers sit in `Limits`, so a test runs the deadline at 300 milliseconds. A fourth test
      holds that a client at its cap gets a Retry and then a refusal, with no handshake. The tests
      read the counters, so `dns_quic_connections_refused_total` (`budget` and `client`),
      `dns_quic_retries_total` and `dns_quic_handshake_failures_total` landed here.
- [x] A client that offers no ALPN, and a client that offers `h3` to a DoQ endpoint, fail the
      handshake. A test holds both. rustls refuses a missing token under QUIC by itself, with the
      alert `no_application_protocol`, so `quic.rs` needs no check after the handshake. The test
      reads the close code, 0x0178, and the `protocol` count of the failed handshakes.
- [x] `crates/server/src/doq.rs`: one stream per query, the frame check and the four pipeline
      results. A test runs a query over a quinn client against the fixture certificate, and the
      answer carries ID 0. The pipeline has three results today: `Response::Close` comes with the
      `ConnectionGate` of feature 07. Tests hold the other three: an answer with ID 0, a dropped
      query that resets its stream with `DOQ_UNSPECIFIED_ERROR`, and a refusal that answers and
      then closes with `DOQ_EXCESSIVE_LOAD`. The close of a broken rule, its counter
      `dns_quic_protocol_errors_total`, and the drop of a query whose stream the client stopped
      landed here too. The next two tasks hold them with tests.
- [x] One test per detected protocol error: a non-zero ID, a short message, two messages on one
      stream, and a unidirectional stream each close the connection. A missing FIN resets its
      stream alone. A fourth case closes as well: a stream longer than 65537 octets, which
      `read_to_end` refuses before the frame check. A quinn client never opens a stream past the
      limit of zero, so no test sees the connection close for one. The test holds the limit from
      the client side instead, against an HTTP/3 endpoint as the control. The
      missing FIN runs with a read deadline of 300 milliseconds, through `serve_within`.
- [x] A client that resets its stream cancels the query. A test holds that the pipeline call is
      dropped and that the connection serves the next stream. The client cancels with
      STOP_SENDING and `DOQ_REQUEST_CANCELLED`, which section 4.3.1 names. A reset of its own half
      after the end changes nothing, because the server already read the query. The test sends a
      query to an upstream that never answers, stops the stream, and waits past the deadline: no
      response is counted. The same query on the next stream, not stopped, answers SERVFAIL.
- [x] A 0-RTT attempt is refused. A test resumes a session, tries 0-RTT, and sees the early data
      refused and the query answered after the handshake. Two settings close 0-RTT, and the
      first is early data off. The second: rustls puts the session in a ticket, and it never lets
      a ticket carry early data (`server/tls13.rs` of rustls 0.23). So the client gets no ticket
      that allows early data, and quinn refuses the attempt on the client side. The test has a
      control, an endpoint with early data on and tickets off, where the same client sends 0-RTT.
      With both settings gone from `tls_config`, the test fails.
- [x] `crates/server/src/http3.rs`: h3 over h3-quinn, onto the request reader. A test sends a GET
      and a POST over HTTP/3 and gets the answers of HTTP/2 (needs `https/request.rs` from file
      02). The response builders and the status counter of `https.rs` serve HTTP/3 too, so the
      headers, the cache lifetime and the refusals are the same. Two more tests hold a refusal,
      400 and 405 with `Allow`, and the close with `H3_EXCESSIVE_LOAD` after a refusal for a
      client over its limit. h3 reports no acknowledgement, so that close waits one second, or
      less where the client closes first.
- [x] The listener set of `tadoru/src/listeners.rs` binds both lists in the preflight and
      serves them after the revision publishes. A retired listener closes with the no-error code
      of its protocol. A test holds that a client sees the close at once. The preflight binds a
      UDP socket per address, and the commit starts each endpoint inside the runtime and adds it
      to the endpoints that a change of certificate installs on. A revision that changes the three
      numbers puts them on the endpoints that stay, and a second test holds it. The refusal of the
      two lists in the preflight of the binary is gone. The explicit close sends the code, and the
      drop of a connection sends the same one: quinn closes a DoQ connection with 0, and h3 closes
      its own with `H3_NO_ERROR`. So the test holds what the client sees, and a mutation that
      removes the explicit close passes it. Until task 20c of `11-console-parity/07-web-service.md`,
      a DoH3 connection still in the setup of HTTP/3 had no h3 yet, and its abort let quinn close it
      with 0. A guard of `http3.rs` now closes every connection that reached `serve` with
      `H3_NO_ERROR` at its drop, and a close with a code of its own comes first and keeps it. A
      connection still in its handshake, or whose handshake ended before its task saw it, has no
      guaranteed code of HTTP/3, so the test gives the handshake 200 ms before the reload.
- [x] The pipeline reads `encrypted_allow_recursion` for `Transport::Quic`. A test sends one query
      from an address outside `allow_recursion` and inside the encrypted list, over TCP and over
      DoQ. TCP answers REFUSED and DoQ answers (needs the encrypted list from file 01). The
      pipeline did so already, since feature 01 named the transport, so this task is the test. A
      fake upstream on loopback answers the name, so the DoQ answer is NOERROR with one record.
      With `Transport::Quic` on the plain list, the test fails.
- [x] The Alt-Svc header on the HTTP/1.1 and HTTP/2 responses, where `http3_listen` holds the
      same IP address (needs the HTTPS listener from file 02). `Http` carries the addresses of
      `http3_listen`, so a revision changes the header with no listener restart. Only
      `https_listen` sends it: a plain listener serves a proxy, and the proxy decides what its
      clients are told. The lifetime is one day (`ma=86400`). One test holds the header case by
      case on both versions, and one holds it through a revision of the listener set.
- [x] The four metrics, and the `version` label on `dns_https_responses_total` (needs that metric
      from file 02). The refusals of `budget` and `client`, the Retry count and the handshake
      failures landed with the accept loop, and the protocol errors with `doq.rs`. The gauge
      landed here, held by `quic::Admission`, so a cancelled connection counts down as well. The
      `backlog` refusal is gone: quinn drops an attempt past the backlog and counts nothing. The
      manual said such an attempt is refused at once, and now says it is dropped. Tests hold the
      gauge up and down, and the version label of HTTP/1.1, HTTP/2 and HTTP/3.
- [x] The packaging test counts a QUIC address as one descriptor. It counts four QUIC addresses
      on top of the four TCP listeners, at one descriptor each. The comment of the unit and
      `13-packaging-basics.md` say the same, and `LimitNOFILE` stays 8192.
- [x] `manual/encrypted-dns.md` gains a DoQ part and a DoH3 part: the five entries, the router
      forward of UDP 853 and UDP 443, and what the three tuning entries change (needs the page
      from file 01). `manual/troubleshooting.md` gains each new refusal with its message. The
      messages were printed from the code, so each one in the page is the text the server writes.
      The page also names the clients, Alt-Svc, a check with kdig and curl, and the metrics.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9250 moves to `partial` with the first DoQ answer. It
      stays `partial` until phase 12 carries zone transfers. This file names the two deviations:
      the keepalive option and the stream limit error. RFC 9000, RFC 9001 and RFC 9114 gain rows
      where the index does not list them yet. RFC 7838 gains a row too, because the Alt-Svc header
      landed, and so does RFC 9204, which HTTP/3 uses. "The status of the RFCs" above says what each
      `partial` holds. Two sentences of the Design pointed to the index for the deviations. They
      point to that part now, because the index carries the status alone.
- [x] The ring ticketer of DoQ and DoH3 changed its key only when a ticket was used. So after a
      quiet stretch an old key still opened a TLS 1.3 ticket of any age, against the rule of
      RFC 9325 section 3.4 that old ticket keys are destroyed. Found by the plan pass of ADR-175.
      Built as ADR-305: `server::tickets::Tickets`, generations of ring ticketers that each seal
      for 6 hours and open for 12 after they were made, by the later of the wall clock and the
      monotonic clock, two at most. DoQ and DoH3 of one certificate share them through
      `server::quic::TicketKeys`, so the two hold two generations in all. A ticketer starts with
      no key, so a key that ring cannot draw costs tickets and not the configuration. The
      tickets still keep 0-RTT off a second time, because `enabled` is true. Tests hold the end
      at 12 hours by each clock alone, a wall clock set back, a quiet stretch of three days
      beside a return after 11 hours, the 6 hours of sealing, the cap of two after a jump of the
      wall clock, a ticket of another ticketer, eight threads at the boundary, a seeded run of
      20000 steps, the keys that DoQ and DoH3 share beside a control of keys of their own, in
      the ticketer and through `Configurations::of` of the binary, where a DoQ ticket resumes on
      DoH3, a first key that cannot be made, a DoQ resumption through quinn at 11 hours and not
      at 12, and early data refused on DoQ and DoH3 beside a control without tickets. The tests
      through quinn read a resumption from the certificate checks of the client, because the
      server opens a ticket before rustls can still refuse it, which a control holds. A failed
      handshake checks no certificate either, so the resumed connection must also answer a
      query, and a control holds a second handshake that fails.
- [x] Drop an ended ticket key of DoQ and DoH3 on a timer, and count a key that cannot be made.
      A quiet endpoint kept an ended key in memory until its next handshake, and a key that ring
      could not draw stopped every new ticket with no sign (ADR-305). A task of each ticketer
      drops ended keys once a minute. The first key starts it, from the runtime of the endpoint
      that seals the first ticket, because the binary builds the configuration of a certificate
      outside the runtime. The task holds the ticketer weakly. `dns_quic_ticket_key_failures_total`
      counts a key that cannot be made, with no label because DoQ and DoH3 share their keys, a
      warning says so at most once an hour, and `manual/troubleshooting.md` names it. Tests hold
      a key that the task of a ticketer built on a plain thread drops at 12 hours with no
      handshake beside one it keeps at 11, and a source that fails, two counts, one warning, an
      old key that still opens, and a new key once the source works.
- [ ] Bound the whole life of a chain of TLS 1.3 resumptions of DoQ and DoH3, as ADR-305 does
      for DoT and DoH. A ticket of a resumption opens 12 hours after its own key was made, so a
      client that resumes inside every 6 hours never makes a full handshake. A ticketer sees no
      handshake, so the bound needs a configuration per connection, which
      `quinn::Incoming::accept_with` can give, at the cost of a `QuicServerConfig` each.
- [ ] The live check: `kdig +quic` and an HTTP/3 client get answers from outside the LAN. The
      query log shows `quic` and `https` (needs a public host name and its certificate).

## Testing

**Unit and integration, in `cargo test`.** The tests run a quinn client in the same process.
They use the PEM fixtures of feature 01 in `tadoru/tests/fixtures/tls/`.

- A DoQ query gets the same answer as over TCP, with ID 0 and `transport = "quic"` in the query
  log.
- Ten queries on ten streams, the first slow, get ten answers, and the slow one comes last.
- A query with ID 1 closes the connection with code `0x2`.
- A length field that promises more octets than the stream holds closes the connection with code
  `0x2`. So does a stream with two messages.
- A stream with no FIN is reset at 10 seconds, and a second stream on the same connection is
  answered.
- A DoQ endpoint allows no unidirectional stream. A quinn client cannot open one, while the same
  open against an HTTP/3 endpoint finishes at once.
- With `quic_max_streams = 2`, a third stream waits until one of the first two finishes.
- An idle connection closes at `quic_idle_timeout_seconds`.
- A resumed session that tries 0-RTT gets its early data refused, and the query is answered after
  the handshake.
- A client over its rate limit gets REFUSED, and then the connection closes with code `0x4`.
- A DoH3 GET and POST get the same answers as on HTTP/2, with `transport = "https"` in the query
  log.
- A certificate reload serves the next QUIC handshake, as it serves the next DoT handshake.

**No fuzz target.** The frame check is two comparisons on octets that quinn has already read. The
pipeline target of `crates/pipeline/fuzz/` covers the message itself.

**Live, against a running server.** The dig of BIND does not speak DoQ. `kdig` from Knot 3.3 and
later does. curl speaks HTTP/3 where it was built with it.

```bash
kdig +quic @192.168.1.2 example.com A
kdig +quic +tls-ca=/path/to/ca.pem +tls-host=dns.example.net @192.168.1.2 example.com A
# DoH3 GET: the dns parameter is the query in base64url, with no padding.
curl --http3-only -H 'accept: application/dns-message' \
  'https://dns.example.net/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' | xxd
```

**The exit criterion.** A client on mobile data, with DoQ set to the host name, opens a page. The
query log of the server shows its queries with `quic`.

## References

- [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) - DNS over Dedicated QUIC
  Connections. Section 4.2 is the stream mapping, section 4.3 the error codes, section 4.5 0-RTT.
- [RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000) - QUIC, a UDP-based multiplexed and
  secure transport. Section 8 is address validation, section 10.1 the idle timeout.
- [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001) - Using TLS to secure QUIC.
  Section 8.1 is ALPN.
- [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114) - HTTP/3.
- [RFC 9204](https://datatracker.ietf.org/doc/html/rfc9204) - QPACK, the header compression of
  HTTP/3.
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) - DNS queries over HTTPS, which
  feature 02 owns.
- [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) - TLS 1.3. Section 8 is the replay of
  0-RTT data.
- [RFC 7838](https://datatracker.ietf.org/doc/html/rfc7838) - HTTP Alternative Services.
- [RFC 7828](https://datatracker.ietf.org/doc/html/rfc7828) - the edns-tcp-keepalive option.
- [quinn](https://docs.rs/quinn), [h3](https://docs.rs/h3) and
  [h3-quinn](https://docs.rs/h3-quinn) - the QUIC and HTTP/3 crates.
- `01-dot.md` - the certificate, the encrypted access list and the connection budget this file
  reuses.
- `02-doh.md` - the DoH request mapping that DoH3 calls.
- `05-recursive-resolver/07-rate-limiting.md` - the connection cap and the query limits.
