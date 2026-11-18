# DNS over TLS

Tracked in [#65](https://github.com/bitcldr/tadoru/issues/65).

## What

The server answers DNS over TLS (DoT, DNS inside a TLS session over TCP) on the addresses in
`tls_listen`, port 853 by default. A DoT connection is a TCP connection of phase 01 with a TLS
session under it. The connection loop of `crates/server/src/tcp.rs` serves it unchanged: one
connection, many queries, answers in the order they finish. What this file adds is the handshake,
the certificate, the timeouts that differ, and the list of clients that an encrypted listener
serves.

The certificate comes from two files that the operator names in `node.toml`. Feature 06 adds a
certificate that ACME orders. Nothing in this file waits for it.

## Why

A plain query crosses the network as text. Every machine on the path reads the name, and any of
them can answer first. TLS stops both. Neither DNSSEC (phase 07) nor the cache does this, because
DNSSEC signs answers and hides nothing, and only a few zones are signed.

The phase exit criterion is a phone that uses this server as its private DNS from outside the LAN.
Android calls this setting Private DNS, and it speaks DoT alone. So DoT is the transport that the
criterion needs first. DoH (feature 02) follows, for clients that speak only HTTPS.

## Spec

[RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) defines DoT. The rules below bind a
server. The rules for a client belong to feature 04. Where this list says that the RFC asks for a
thing, the RFC words it as a recommendation rather than as a must.

### The port and the handshake

- A server that supports DoT must listen on TCP port 853. A server and its clients can agree on
  another port, and that port must not be 53 (section 3.1).
- The first exchange on the connection must be the TLS handshake (section 3.1).
- Port 853 must never carry a plain DNS message. A server must not answer a plain message on any
  port it uses for DoT, after a failed handshake as well (section 3.1).
- Each message in the session must carry the two-octet length field of
  [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.2.2 (section 3.3).
- The RFC asks for the length field and its message to go to TCP together, in one write
  (section 3.3).
- With TCP Fast Open, the TLS handshake must start at once, and no plain DNS goes first
  (section 3.4).

### Connections

- The RFC asks client and server to keep a connection open after an answer (section 3.4). It
  asks them to reuse it while they have the resources.
- It asks an implementation to follow the best practice for DNS over TCP in
  [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) (section 3.4). Phase 01 does:
  queries in parallel, answers out of order (RFC 7766 section 7), and an idle timeout (RFC 7766
  section 6.2.3).
- A side that keeps idle connections open must survive the other side closing them (section 3.4).
- A server can close a connection at any time, for example to free resources (section 3.4).
  Section 5 also lets a server refuse new clients past its limits.
- The RFC sets no idle timeout value. It says a timeout can be longer while the server is quiet,
  and shorter while it is busy (section 3.4).

### TLS itself

- The RFC asks a server to turn on TLS session resumption
  ([RFC 5077](https://datatracker.ietf.org/doc/html/rfc5077)) (section 3.4). A client then
  reconnects at a lower cost.
- It asks a server to send the TLS close-notify alert before it closes. The TCP TIME-WAIT state
  then moves to the client (section 3.4).
- Client and server must follow BCP 195 (section 8). Today that is
  [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325). Section 3.1.1 refuses TLS 1.0 and
  1.1, requires TLS 1.2, and asks for TLS 1.3 where the implementation has it. Section 3.3 asks
  for TLS compression to be off.
- RFC 9325 section 4.5: a server that signs with RSA must use a certificate with a modulus of at
  least 2048 bits. Its rule against SHA-1 and MD5 cites RFC 9155, so it covers the signatures of
  the handshake. The rustls `ring` provider offers neither.
- A resumed TLS 1.3 session can carry data in its first flight (0-RTT, early data). Anybody who
  saw that data can replay it ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)
  section 8). RFC 7858 says nothing about it, because it came before TLS 1.3.

### What the RFC leaves to feature 05

Section 8 asks client and server to consider padding, because a reader can measure message sizes.
The padding is that of [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830). Feature 05 owns
the padding policy for every encrypted transport. This file sends what the pipeline writes.

## Design

### Where the code lives

The TLS listener is `crates/server/src/tls.rs`, beside `tcp.rs` and `udp.rs`. It accepts a TCP
connection, runs the handshake, and hands the TLS stream to the connection loop of `tcp.rs`. That
loop is already generic over the stream, because phase 01 wrote it for this file. No DNS logic
moves into the adapter. The pipeline reads `Transport::Tls` in the query context, and `core`
already has that variant.

`server` gains `tokio-rustls` as a dependency, with `ring` as its crypto provider (ADR-001). The
workspace already holds both for the blocklist fetch, so the build gains no new crate.

The binary reads the certificate files (`tadoru/src/certificates.rs`) and `server::tls` turns the
key it loaded into the configuration, with `server_config`. The split follows who owns the choice.
The paths are the operator's, and so is the judgement of a file. The versions, the ALPN name, the
ticketer and the early data are this transport's, and an operator sets none of them. `server`
therefore reads no file, and a listener receives an `Arc<ArcSwap<rustls::ServerConfig>>`, which
feature 06 can fill from ACME instead.

### Configuration

Four new entries in `node.toml`. All four belong to this machine, because a certificate names
a host.

| Setting                     | Default                    | What it does                                              |
| --------------------------- | -------------------------- | --------------------------------------------------------- |
| `tls_listen`                | `[]`                       | Addresses that answer DoT. The port defaults to 853        |
| `tls_certificate_file`      | none                       | The certificate chain, PEM, leaf first                    |
| `tls_private_key_file`      | none                       | The private key of that leaf, PEM                         |
| `encrypted_allow_recursion` | loopback and private ranges | Which clients an encrypted listener resolves for          |

`tls_listen` takes the same entries as `listen`. A name, a wildcard address and port zero are
refused, for the reasons of `04-blocking-and-first-deploy/11-first-deploy-safety.md`. Port 53 is
refused as well, by RFC 7858 section 3.1. One TCP port cannot be plain and encrypted at once. So an
address and port in both `listen` and `tls_listen` is refused. The same address on another port is
another socket, and it stays. `metrics_listen`, `console_listen` and `api_listen` cannot take an
address of `tls_listen`, for the reason they cannot take one of `listen`. `metrics_listen` can be a
wildcard. `0.0.0.0` holds its port on every IPv4 address, and `[::]` holds it on every address of
both families. So a wildcard on the port
of a DNS listener is refused as well, for `listen` and `tls_listen` alike. The two doors of the API
refuse a wildcard (`10-web-console/01-console-listener.md`).

A non-empty `tls_listen` needs both files. A revision that names one file without the other, or
`tls_listen` without the files, is refused. Feature 06 relaxes the second rule, because ACME then
supplies the certificate. The two files without an address are accepted, and they serve nothing.
Each path must be absolute, the rule of `clock_synchronized_file`, because a relative path names a
file by the working directory of the process.

`config` holds the pair as one `TlsFiles` value, `Option<TlsFiles>` on the node. One file without
the other has no value to be, so no later code tests for it. The default file names the two in
prose and writes no line for them, because neither has a default.

A path is not a secret, so the paths live in the configuration. The key itself never enters a
TOML file, so ADR-012 rule 5 holds. But rule 5 also puts every secret under the state root, and
this key lives outside it. The usual source is certbot, whose files under `/etc/letsencrypt/live/`
the server reads in place. ADR-059 records this exception. The server never copies the key into
its own roots, so a backup of the server does not carry it.

### Loading the certificate

`certificates.rs` reads both files, parses the PEM, and builds one `rustls::sign::CertifiedKey`. It
refuses a revision for any of these five reasons:

1. A file that does not open or does not parse.
2. A chain with no certificate, or a key file with no key or with two keys.
3. A key that does not match the leaf. `CertifiedKey::keys_match` tests this, and a mismatch
   otherwise shows only as a failed handshake on the first client.
4. A file with the wrong owner or mode, as ADR-059 says. The key must have no bit for other
   users and no group write bit (mode bits `0o027`). The certificate must have no group or other
   write bit (`0o022`). The owner must be root or the service account. The check reads the
   metadata of the opened descriptor, so a swap of the file after the check changes nothing. The
   error names the file and the mode. Group read of the key is allowed, because certbot setups
   often grant a group.
5. A key that ring refuses, or an RSA modulus under 2048 bits. ring accepts ECDSA P-256, ECDSA
   P-384, Ed25519, and RSA up to 4096 bits. Its floor rounds the modulus up to whole octets, so
   a 2047-bit key passes it when both primes have 1024 bits. OpenSSL makes a 2047-bit key from a
   1024-bit and a 1023-bit prime. ring refuses that key for the prime. So a script builds the
   test key from two primes of 1024 bits. RFC 9325 section 4.5 asks for 2048 bits. So
   `certificates.rs` loads an RSA key through `ring::rsa::KeyPair` as well. It counts the bits of
   the modulus from `PublicKeyComponents` and refuses fewer than 2048. The server parses no DER itself. The error
   names the kinds that it accepts, because the refusal of ring carries no reason. The chain
   above the leaf is the client's to judge.

The check runs in the preflight of a revision, beside the bind of the listener
(`03-config-store-and-api/07-hot-reload.md`). So a bad file is a refused revision with a reason,
and the old listener keeps serving. At a start with no revision to fall back to, the start fails
with the same message, as a bind failure does today.

An expired certificate is not refused. rustls serves it, and the client refuses it. The health
report names it, and the next part says how.

### Reloading the certificate

certbot renews a certificate without telling anybody. So the server reads both files again every
hour and at each revision. If the content differs and passes the five checks, the new certificate
serves the next handshake. A connection that is open keeps the session it has.

A change builds a new `rustls::ServerConfig`, and one `ArcSwap` holds the current one. The builder
is `server::tls::server_config`. It takes the `CertifiedKey` that `certificates.rs` built, through
`rustls::sign::SingleCertAndKey`. `with_single_cert` builds the same resolver after it parses the key
itself. The key is parsed and judged already. So this skips the second parse, and the second
failure path with it. The builder sets `session_storage` to a new store of sessions,
`server::sessions::Sessions`, before it publishes the configuration ("TLS settings" below). The
new configuration has an empty store. So no client resumes a session that the old certificate
authenticated. A reload that finds the same
content builds nothing, so a read of the watch of the files costs no client a full handshake
(`11-console-parity/07-web-service.md`).
The content is a SHA-256 digest of both files, which `certificates::load` returns beside the key.
So the server keeps no second copy of the key text.
Feature 06 adds a second source of certificates. The reload then carries a source generation, and a
stale reload publishes nothing.

The accept loop reads the `ArcSwap` after the ClientHello arrives, through
`tokio_rustls::LazyConfigAcceptor`. A `TlsAcceptor` holds one configuration from the TCP accept
on. A client that connects before a change and sends its ClientHello after it then resumes on
the old configuration. With the lazy acceptor, every handshake that starts after the change meets
the new certificate. The handshake deadline covers the wait for the ClientHello too.

Rejected: a swap of the `CertifiedKey` alone, behind `rustls::server::ResolvesServerCert`. rustls
resumes a session without a call to the resolver. So a resumed client keeps the old identity
until its ticket expires, and a broken new certificate stays hidden from it.

One certificate serves every name, so the server ignores the server name the client sends (SNI).
A client that sends no server name gets the same certificate.

If a reload fails, the old certificate keeps serving, and a warning names the file and the
reason. The health report then shows the failure until a reload works.

### Health and metrics

The health report gains one entry per certificate, in a `certificates` list. Its `state` reads
`ok`, `expires_soon` inside 14 days, `reload_failed`, or `expired`. The plan wrote the words with a
space. They have an underscore, as every other word of the health report does. Where two hold,
the state is the worse one: `expired`, then `reload_failed`, then `expires_soon`. A failed reload
outranks a near expiry, because it is why the renewal does not arrive. Fourteen days is half of the
renewal margin certbot leaves by default, so a renewal that failed once still shows in time. The
entry also names the certificate file, the expiry time, and the refusal of a failed reload.
Later words: `06-acme.md` "Health and metrics" for ACME, and task 15f of
`11-console-parity/07-web-service.md` for `waiting_for_files`.

The expiry time is the `notAfter` field of the leaf. `x509-parser` reads it (ADR-061), because
rustls reads the field only to verify a chain and gives it to nobody. `certificates::load` reads it
beside the other checks, and a leaf it cannot read is refused. The report is
`tadoru_core::CertificateReport`, in `core` because the binary writes it and the API reads it.
The listener set writes it at each commit and each read of the watch of the files.

Four metrics:

- `dns_tls_certificate_expiry_seconds`, a gauge, the Unix time at which the leaf expires.
- `dns_tls_handshake_failures_total`, a counter, with a `reason` label: `timeout`, `protocol`
  and `eof`.
- `dns_tls_sessions_evicted_total`, a counter, with a `transport` label, `tls` or `https`, and a
  `reason` label: the sessions that the store dropped before their 12 hours (ADR-175).
  `capacity_new` is a new session that a full store dropped, `capacity_resumed` a resumed one,
  `address` a new session of an address that held its 32, and `address_resumed` a resumed one of
  an address that held 32 resumed ones, and `prefix` and `prefix_resumed` the same for a prefix
  that held 256 (ADR-305).
- `dns_tls_sessions_stored`, a gauge, with a `transport` label and a `part` label, `new` or
  `resumed`: the sessions that the store of the configuration that serves holds (ADR-305).
- `dns_tcp_connections_open` gains a `transport` label, `tcp` or `tls`. The name stays, because a
  dashboard reads it.

A reset during the handshake counts as `eof`, beside a close, because the client left in both. Any
other error of rustls is `protocol`. The expiry gauge keeps its last value after a revision removes
the files, because the exporter cannot drop one series. The health report is what says that no
certificate serves.

### Who an encrypted listener serves

The phone of the exit criterion arrives from an address that nobody knows in advance. So no list
of addresses names it, and the useful value of the list is everybody. A separate list keeps that
choice off the plain listeners. `encrypted_allow_recursion` replaces `allow_recursion` for a query
that arrives over TLS, and every other rule of `05-recursive-resolver/06-recursion-acl.md` stays.

The separate list is a guard. A router that forwards port 53 by mistake turns
`allow_recursion = ["0.0.0.0/0"]` into an open UDP resolver, which is a reflection weapon. The
same value on the encrypted list costs nothing like it. The TLS handshake needs the TCP handshake
first, and that proves the client owns its address, so nobody forges a source through it.

An open encrypted listener gives a stranger the resolver, the blocking decisions and the local
zones. Every client reaches the local zones (`06-recursion-acl.md`). The rate limits of
`05-recursive-resolver/07-rate-limiting.md` bound the cost. The manual says this plainly next to
the setting.

The server name of the handshake (SNI) is not a client key. The client sends it in clear text,
and any client can send any name. ADR-033 trusts a claim only from a trusted sender, so a name
from SNI identifies nobody. An encrypted listener therefore knows a client by its address alone.
That is why the default of the list stays private, and why the manual warns about an open list.

### The connection

The accept loop of `tls.rs` is the one of `tcp.rs`. It is the same code rather than a copy:
`tcp::accept_loop` accepts, takes the admission, and calls what the transport does next. Plain TCP
serves the stream, and DoT runs a handshake on it first. So the budget and the order of the checks
cannot drift between the two. The client cap of the rate limiter comes first, then the listener
cap. Only then does the handshake start, so a refused client costs no handshake.

The handshake runs inside the task of its connection, under a deadline of 10 seconds. A client
that opens the TCP connection and then sends nothing holds a slot for 10 seconds at most. A plain
client that sends half a message holds one for the same time. A handshake that fails closes the
connection, and nothing plain is ever read from it. That is the RFC 7858 section 3.1 rule, and it
costs no code: the TLS stream returns no bytes until the handshake is done.

After the handshake, the stream goes to the connection loop of `tcp.rs`. `serve_stream`, which
the tests of the crate use, takes a client permit of its own. A TLS connection already holds its permits from before the
handshake, so a second admission charges it twice. So `tcp.rs` has a `pub(crate)` entry point,
`serve_admitted`. It takes the stream and an `Admission`, which holds the client permit and the
listener slot together. The admission lives until the close is over. The TCP accept loop builds
the same `Admission` and calls the same entry point. The loop runs with three differences, which
are the fields of a `Profile`:

1. The transport is `Transport::Tls`, so the query log and every metric label say `tls`.
2. The idle timeout is 30 seconds rather than the 10 of plain TCP. A phone keeps one connection
   and asks again a few seconds later. With 10 seconds, nearly every query pays a new handshake.
   Thirty is the value Unbound uses for the same reason.
3. The close sends close-notify, waits up to one second for the client to close its side, and then
   drops the socket. A client that closes first takes the TIME-WAIT state, as section 3.4 asks.
   `tokio_rustls::server::TlsStream::poll_shutdown` cannot do this. It sends close-notify and then
   shuts down the TCP write side at once, so the server sends the first FIN. `tls.rs` therefore
   closes by hand. It calls `send_close_notify` on the rustls connection and flushes the stream.
   A TLS end of stream proves only that the client sent close-notify, not that it sent its FIN.
   So `tls.rs` then reads the inner `TcpStream` until it returns zero octets. Both waits share
   the one second. Only then does it drop the socket.
   A client that sends neither inside the second gets an abort. The drop then sends a FIN, or a
   reset where unread data waits, and the server keeps the TIME-WAIT state. That is the cost of
   a slot that a silent client cannot hold.

The close is a function in the profile, and it receives the whole stream. The writer task hands
its half back when it ends in order, and the loop joins the two halves again. A writer that failed
hands nothing back, so the connection is dropped without a close. Its peer stopped reading, and a
close that writes waits on it as well. The plain close is a small future of its own, `ShutDown`,
rather than an `async fn`. A profile has to name the type of its close, and the future of an
`async fn` has no name.

Rejected: a timeout that falls as the listener fills. Section 3.4 allows one. The listener cap
already refuses a connection past 1000, and a homelab never reaches it. One fixed number is a
number an operator can read and a test can hold.

### One write per message

The writer of `tcp.rs` sent the length field and the message as two writes. Over TLS that can
make the length field a TLS record of its own, which shows an observer where each answer starts.
RFC 7858 section 3.3 asks for one write. The writer now builds one buffer of length and message
and writes it once. Plain TCP gets the change as well, because RFC 7766 section 8 asks the same
of it. The buffer costs one copy of each answer, at most 64 KiB.

One write does not mean one TLS record. rustls splits a write at 16 KiB of plain text, so a large
answer still spans several records. It also does not mean one read on the far side, because TCP
keeps no write boundaries. So the test holds the writer, not the wire: a recording `AsyncWrite`
receives one call that holds the length field and the whole message.

The writer flushes after that write, under the same deadline. A TLS stream takes the whole answer
into a buffer of its own and writes what the socket accepts. A write that returns can therefore
leave ciphertext behind, and nothing drives that buffer out until the next write. Review found the
answer waiting for the next query, or for the close 30 seconds later. A plain socket flushes
nothing, so the call costs it a return. A test sends one query through a stream of 64 octets and
holds that the answer arrives with no second query behind it.

### TLS settings

- Versions: TLS 1.2 and 1.3, the two that rustls has. TLS 1.3 is preferred, which is the rustls
  default and RFC 9325 section 3.1.1. Android 9 was the first with Private DNS, and it speaks
  TLS 1.2 alone. Android 10 added TLS 1.3.
- Cipher suites: the defaults of the `ring` provider. rustls offers only AEAD suites with forward
  secrecy, and no compression.
- ALPN: the server offers `dot`. A client that offers no ALPN is served. A client that offers only
  other protocols fails the handshake, as
  [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) section 3.2 requires.
- Resumption: from a store of sessions of its own, `server::sessions::Sessions`, for 12 hours
  after the handshake that stored each session (ADR-175). The plan was the ring ticketer, which
  changes its key every six hours, with the rustls cache of 256 sessions. Review found that rustls
  bounds no age: the ring ticketer changes its key only when a ticket is used, a TLS 1.2
  resumption renews its ticket with the same master secret, and the cache keeps a session until
  256 newer ones push it out. So a TLS 1.2 client could resume a session of any age, against
  RFC 9325 section 3.4.

  Now no ticket holds its own secret, so rustls keeps every session in the store. A TLS 1.2
  client resumes by session ID. The store keeps its session from the full handshake, and a
  resumption stores nothing, so the session ends 12 hours after its full handshake. A TLS 1.3
  ticket is a random ID of the store. A resumption takes it, so it serves once, and the listener
  sends one ticket per handshake, so a client that keeps resuming holds one entry. A ticket ends
  12 hours after the full handshake that began its chain (ADR-305), so every client makes a full
  handshake at least once in 12 hours. A handshake stores its ticket in the earliest chain of
  the tickets it took, and a step after the handshake then moves it into the chain of the ticket
  that rustls resumed, or into a new chain for a full handshake. The store keeps 4096 entries at
  most, in two parts (ADR-305). A session that a full handshake stored is new. It is resumed once
  a client resumed from it: the ticket a TLS 1.3 resumption stores, and a TLS 1.2 session after
  its first resumption. A full store drops a new session, the one that ends first, while 3072 or
  fewer are resumed, and the resumed one that ends first while more are. So a flood of full
  handshakes pushes out new sessions alone, and an empty store, after a start, holds 4096 new
  ones. "Ends first" counts by both clocks: the store keeps the start of each chain on the
  monotonic clock and on the wall clock, so after a wall clock set back or a sleep of the
  machine it still drops the session that ends first by both clocks. One address holds 32 sessions at most: the client a PROXY header named, or the peer of
  the socket. A new session of an address that holds 32 pushes out the new one of that address
  that ends first, and where the address holds 32 resumed ones alone, its resumed one that ends
  first. A probe that never resumes then pushes out its own sessions alone, and the phones
  behind one NAT compete among themselves. A TLS 1.2 session that a client resumes from another
  address moves to that address. A prefix, a `/24` or a `/56` as in the rate limits, holds 256
  by the same rule. A list of an address or a prefix gives its room back as it empties.
  `dns_tls_sessions_evicted_total` counts each fresh entry that the store drops, by reason,
  and nothing else: a restart and a new certificate drop sessions without a count, and an entry
  it counts may be one its client had left. The store wipes a session when it
  drops it, and drops an old one at its next call rather than on a timer. It refuses a key that is not 32 octets before its lock,
  because a TLS 1.3 client chooses the identities it offers, and a session larger than 512
  octets. DoT and DoH have a store each. The sessions live in memory alone, so a restart costs
  every client one full handshake. Each handshake reaches the store through a view of its own:
  `server::tls::Config::handshake` copies the rustls configuration for it, with the view as its
  store.

  What a client sees: a client that resumes TLS 1.2 by ticket alone gets a full handshake each
  time. A TLS 1.3 ticket says it lasts 24 hours, which rustls writes for a ticket in a store, and
  the server refuses it after 12. rustls takes early data only on a ticket from a store, so the
  one guard left against it is `max_early_data_size = 0`, which a debug build checks.
- Early data: off, which is the rustls default for a server. A replayed query
  costs this server a lookup and tells an observer that the same name was asked again. A
  connection that a phone holds for 30 seconds saves little from it.
- No client certificate. A client is who its address says.

### The descriptor budget

A TLS listener costs what a TCP listener costs: 1000 connections and its own socket. So the
packaging test, which holds `LimitNOFILE` to four listening addresses, now counts an address of
`tls_listen` as one of the four. The test says so, and `packaging/` needs no new number.

## Tasks

- [x] `tcp.rs` writes the length field and the message in one write. A test with a recording
      `AsyncWrite` holds that one call carries the length field and the whole message.
- [x] `serve_connection` takes the transport, the idle timeout and the close as parameters. A
      `pub(crate)` entry point takes a stream and the permit it already holds. The TCP path
      passes what it uses today, so its tests stay as they are. A test holds that a connection
      through the entry point takes one client permit and one listener slot. The same test over
      TLS belongs to the `tls.rs` task, because no TLS listener exists before it.
- [x] `node.toml` reads `tls_listen`, `tls_certificate_file`, `tls_private_key_file` and
      `encrypted_allow_recursion`, with the refusals of the Configuration section.
      `manual/configuration.md` gains all four in the same commit. `raw::Node` feeds the API
      schema, so `manual/api.md` is regenerated in that commit too. Until the listener task lands, the preflight of the
      binary refuses a non-empty `tls_listen`. A setting the server accepts is never one it
      ignores. The listener task removes that refusal.
- [x] `tadoru/src/certificates.rs` loads and checks the files, with a test for each of the five
      refusals. Fixtures with a 2047-bit and a 2048-bit RSA key hold the boundary of the fifth.
      The test certificates come from `tadoru/tests/fixtures/tls/make.sh`, which the tests run
      once per test run into a temporary directory. The plan was PEM files made once and
      committed, but a committed private key trips the secret scanner, so no key is in the
      repository. The tests need OpenSSL 3 and python3.  The
      preflight of the running server loads the files beside the bind, whenever `node.toml`
      names them, with or without `tls_listen`. The command line does not, because it binds
      nothing and runs as whoever typed it, so the owner rule has no service account to read. The open does not wait for a writer, so a named pipe at the path is refused rather than
      waited on. A file over 1 MiB is refused as one that does not parse.
- [x] `crates/server/src/tls.rs`: the accept loop, the handshake deadline, the ALPN and
      resumption choices, and the close-notify close. A test runs a query over a tokio-rustls
      client against the fixture certificate. A second test holds a client that sends nothing
      after TCP to the handshake deadline. A third test sends a plain DNS message to the TLS port
      and receives no DNS answer. A fourth holds that one TLS connection takes one client permit
      and one listener slot. Five more hold the ALPN refusal and the resumption. They
      also hold the close that waits for the client, the drop at the end of the second, and the
      flush of the writer. The certificate of these tests comes
      from rcgen in the test rather than from a file. The fixture files of `tadoru/tests/` are
      not in this crate, and a transport test wants a handshake rather than a file. `tcp::accept_loop` is the shared accept loop that this task took out of
      `tcp::serve_bound`.
- [x] The listener set of `tadoru/src/listeners.rs` binds `tls_listen` in the preflight and
      serves it after the revision publishes. The interim refusal of `tls_listen` is gone. The
      preflight builds the TLS configuration where the files changed, and the commit stores it in
      the one pointer that every TLS listener reads. A revision with the same files builds
      nothing. A running listener is keyed by its kind and its address, so an address that moves
      between `listen` and `tls_listen` is bound for its new kind. That move takes two
      revisions, because the old listener holds the port until the commit. Tests hold a query
      over TLS through the set, the stop of an address that leaves the list, the kept
      configuration for the same files, the new leaf for other files, and the move in two
      revisions. Their certificates come from rcgen rather than from `make.sh`. A process that a
      test spawns keeps a copy of a socket that a parallel test binds at that moment, and the
      other test then finds its port held until the process ends.
- [x] The pipeline reads `encrypted_allow_recursion` for `Transport::Tls`, and the feature 02 and
      03 transports later. A test sends one query from an address outside `allow_recursion` and
      inside the encrypted list, over TCP and over TLS. TCP answers REFUSED and TLS answers.
      `pipeline::Settings::recursion_for` picks the list from the transport, and the HTTPS and
      QUIC transports already read the encrypted list. It landed with the listener task, because
      a TLS listener that read `allow_recursion` would accept the encrypted list and ignore it.
- [x] The hourly reload. A test holds that a changed file serves the next handshake, and that a
      broken file leaves the old certificate. `Listeners::reload_certificate` reads the files
      outside the publishing lock and stores inside it, only while the revision it read is the
      running one. A second test holds that a reload of a revision that left stores nothing. A
      failed reload is a warning for now. The health entry of the next task reports it.
- [x] The health entry and the three metrics. Tests hold each state at its boundary
      (`tadoru_core::certificate`), the JSON of an entry (`api`), the report through a commit, a
      refused reload and a revision without files (`listeners.rs`), the expiry read of the leaf
      (`certificates.rs`), and each reason of a failed handshake (`tls.rs`).
- [x] The packaging test counts a TLS address among its four. It computes the cost of a TLS
      address beside the cost of a plain one, holds that the TLS one is not larger, and counts
      the four at the larger cost. `LimitNOFILE` stays at 8192.
- [x] A new manual page, `manual/encrypted-dns.md`. It holds the four entries, a certbot example and
      the router forward of port 853. It also says what an open encrypted listener answers to a
      stranger. The page goes in both tables that list manual pages. certbot leaves its key at
      0600 for root, under directories at 0700, so the page grants the `tadoru` group read of the
      key and a way through the two directories. A container mounts the directory read-only and
      gets that group with `--group-add`.
- [x] `docs/00-project/03-rfc-index.md`: RFC 7858 moved to `partial` with the first answer a
      listener gave. The rows of RFC 9325, RFC 7301 and RFC 5077 landed with `tls.rs`, which is the
      code that cites them. The plan moved RFC 7858 to `done` here, with the manual page. It stays
      at `partial` instead, because every rule of the Spec section above binds a server and every
      one of them landed, but the rules for a client did not. Feature 04 builds that client, and
      it moves the row to `done`. Padding, which section 8 asks both sides to consider, belongs to
      feature 05 and the RFC 7830 row. Feature 04 built the client: a pooled connection per
      upstream, pipelined queries with IDs unique in flight, session resumption, and a certificate
      check by name. The row is `done` since then.
- [ ] The live check: a phone set to use the host name for DNS over TLS gets answers from outside
      the LAN. The query log shows `tls` (needs a public host name and its certificate). An Android
      phone uses Private DNS. An iPhone takes a configuration profile with a DNS
      settings payload (`com.apple.dnsSettings.managed`, protocol `TLS`), because iOS has no
      setting for it. Either one passes the
      check.
- [x] Bound the age of a resumed TLS 1.2 session of DoT and DoH. rustls keeps its cache of sessions
      by count and never by age, its ticket key turns only when a ticket is used, and a renewed
      TLS 1.2 ticket keeps the master secret, so a TLS 1.2 client can resume a session of any age,
      against RFC 9325 section 3.4. A test holds a session past the bound to a full handshake.
      Found by the review of the TLS of the management API (ADR-100). Built as ADR-175: a store of
      sessions of its own (`crates/server/src/sessions.rs`), 12 hours from the handshake that
      stored a session, and no ticket that holds its own secret. RFC 9325 stays `partial`:
      section 3.4 holds for DoT and DoH, and the ticket keys of DoQ, DoH3 and the doors still
      change only when a ticket is used (the two lines below and `03-doq.md`). RFC 5077 stays
      `partial`: DoT and DoH issue no RFC 5077 ticket now, and the client of feature 04 takes one.
- [x] Give each handshake of DoT and DoH its own view of the store of sessions, the first step of
      the next task. rustls calls a store with a key and a value alone, so the store cannot tell
      one handshake from another. `server::tls::Config` now holds the choices of a listener and
      its store, and `Config::handshake` gives each handshake a copy of the rustls configuration
      whose store is a view of the shared one (`sessions::Handshake`). rustls calls the store of
      the configuration of the handshake, so what one handshake takes and stores passes through
      one view. The template keeps no session, so no handshake can skip the view. A client sees
      no change. The copy costs a few counts of shared pointers and three small lists.
- [x] Order the store of sessions by the time the chain of each entry began, the second step of
      the next task. Each entry holds that time, and a full store drops the entry that ends first.
      A key of 32 octets is held in place rather than in an allocation of its own, and each entry
      has a serial that later indexes can point at. For now every chain begins at the put, so the
      entry that ends first is the oldest, and a client sees no change. A test holds an entry of
      an old chain to the end of its chain, and holds that a full store drops it first.
- [x] Bound the whole life of a chain of TLS 1.3 resumptions of DoT and DoH. Each ticket ended 12
      hours after its handshake, but a client that resumed inside every 12 hours never made a
      full handshake, and RFC 8446 section 4.6.1 recommends a limit on the chain. Built as
      ADR-305: every session ends 12 hours after the full handshake that began its chain. It is a
      limit in time, chosen in place of a count of resumptions. The view of the first task keeps
      the chain of each ticket a handshake took, and the handshake stores its own ticket in the
      earliest of them, or in a new chain where it took none. Tests hold the end of a chain at
      12 hours to the second, a chain through a HelloRetryRequest, the earliest of two tickets,
      and a wrong binder that stores nothing. A chain ages by the later of the wall clock and the
      monotonic clock, so a sleep of the machine, which the monotonic clock of Linux does not
      count, still ends it, and a wall clock set back does not keep it alive. A test holds the
      end by each clock alone. RFC 8446 gains a row at `partial`. DoT and DoH bound the chain of
      resumptions of section 4.6.1 with a limit in time, chosen in place of the count that the
      section recommends, and keep early data off. DoQ and DoH3 do not bound the chain yet, an open
      line of `03-doq.md`. The client side of feature 04 follows rustls.
- [x] Set the chain of a new ticket from the ticket that rustls resumed. rustls can take a ticket
      and then refuse it, for its server name or its cipher suite, and go on to a full handshake,
      and the ticket of that handshake kept the chain of the refused one. The line of the chain
      bound said tokio-rustls gives no hook. It has one, `into_stream_with`, but it runs after
      rustls chose the ticket, so it cannot refuse one, and after a HelloRetryRequest it runs
      before the second ClientHello. So three parts work together (ADR-305): the view, a marker
      that the callback writes into each stored session through `set_resumption_data`, and a
      step after the handshake. That step reads the kind of the handshake and
      `received_resumption_data`, the marker of the ticket rustls resumed, and moves the new
      ticket into the chain of that ticket, or into a new chain for a full handshake. A
      handshake that fails keeps the earliest chain. Tests hold a ticket refused by name and by
      cipher suite that begins a chain of its own, the marker that a resumption hands back, the
      ticket rustls chose among two, a handshake that never finishes, and on a DoT and a DoH
      listener a resumption through the callback and the step, whose ticket keeps the chain of
      the full handshake. The test certificate gains the name `other.test` for the first.
- [x] Keep the sessions that resumed out of reach of a flood of full handshakes, in DoT and DoH.
      Each full handshake stored one session, so a flood of new clients pushed out every other
      session, and each client that came back paid one full handshake (ADR-175). Built as
      ADR-305: two parts, new and resumed. A full store drops a new session while 3072 or fewer
      are resumed, so new sessions take any room the resumed ones leave and a cold store holds
      4096 of them. The step after the handshake moves a TLS 1.3 ticket of a resumption into the
      resumed part, and a TLS 1.2 session the first time a client resumed it, never at a mere
      read. The counter gains the `reason` label, `capacity_new` and `capacity_resumed`. Tests
      hold a cold store of 4096 new sessions, a flood of 5000 that leaves 3072 resumed ones, its
      control of 3073, the part of a TLS 1.3 and of a TLS 1.2 resumption beside a refused one,
      the resumed part of a resumption through a DoT and a DoH listener, the reason of a count,
      eight threads on one store, and a seeded run of 20000 steps. The comment of the counter
      in `pipeline::telemetry` names the reasons.
- [x] Limit the sessions that one address can store in the store of DoT and DoH, 32 at most
      (ADR-305). One peer that never resumes, such as a probe every 10 seconds, still pushed out
      the new sessions of others. A new session pushes out the new one of its own address that
      ends first, and where the address holds 32 resumed sessions alone, its resumed one that
      ends first, so a newcomer behind a busy NAT still gets a ticket and no other address pays.
      A TLS 1.2 session resumed from another address moves there under the same rule, in one
      step under the lock. A list of an address gives its room back once it holds a quarter of
      it. The view of each handshake carries the address: the client a PROXY header named on
      DoT, the sender of the header on DoH, or the peer of the socket. The counter gains the
      reasons `address` and `address_resumed`. Tests hold the 33rd session of an address beside
      its control of 32, a resumed session of the address and a session of another one that
      stay, a newcomer of an address of 32 resumed sessions beside a control of 31, a TLS 1.2
      session resumed from another address and from a crowded one, a list that gives its room
      back, the count, and the address of a relayed client on a DoT and a DoH listener.
- [x] Limit the sessions that one prefix, a `/24` or a `/56`, can store, 256 at most, by the same
      rule (ADR-305). A host can take any address of its network, and an IPv6 host has a whole
      `/64`. The prefixes and the eight times are those of the rate limits. A new session pushes
      out the new one of its prefix that ends first, and where the prefix holds resumed ones
      alone, its resumed one that ends first, counted as `prefix` and `prefix_resumed`. The two
      limits choose what goes before anything goes, and an entry of the address that goes makes
      room in the prefix too. A TLS 1.2 session that moves to another prefix moves its count;
      inside one prefix it stays. Tests hold the prefix of an address by hand, the 257th session
      of a `/24` and of a `/56` beside a control of 256, a session of the next prefix that stays,
      a newcomer of a prefix of resumed sessions beside a control of 255, one eviction that makes
      room for both limits, a move inside a prefix that pushes out nothing beside a move out of
      it, a list that gives its room back, and a seeded run of four profiles that reaches every
      reason and checks what each put and each move dropped, by reason and by part.
- [x] Count the stored sessions by part in a gauge, and measure the memory and the lock of the
      store with every index (ADR-305). `dns_tls_sessions_stored` is new, in
      `server::telemetry`, the first metric name of this crate, so `server` stops naming
      `pipeline::telemetry` as `telemetry` in `lib.rs`. It follows the store that serves: the
      binary calls `tls::Config::serve` when it puts a configuration in its slot and again once
      its recorder of metrics runs, which comes after the first commit, so a quiet start still
      shows 0. A store that a preflight built or a reload replaced sets nothing, and a clear of
      the certificate, or a revision that drops it, sets 0 (`tls::clear_sessions`). The store
      takes its two handles at `serve` and sets them only where a count changed, and it checks
      that it serves and sets them under one lock, so a store that lost its place sets nothing
      after the one that took it. Tests hold a store that does not serve, the two parts through
      a resumption, a newer store that takes over, a clear, a store held in the middle of its
      publish while another takes over, and a revision that drops the certificate. The
      measure (`docs/99-reference/benchmarks.md`) found about 6 MB a full store at worst, 512
      octets a session with an address and a prefix each whose lists once held their limits,
      and about 3 MB for sessions of 200 octets, against the 3 MB at worst that ADR-175
      estimated. ADR-305 records the new bound. A put that evicts costs about 3 microseconds
      with eight threads on the lock, and the expiry of a whole store about 1.5 milliseconds.
- [ ] For the machine of phase 10 (ADR-100): the ring ticketer of the doors of the API changes its
      key only when a ticket is used, so after a quiet stretch an old key still opens a TLS 1.3
      ticket of any age, against the rule of RFC 9325 section 3.4 that old ticket keys are
      destroyed (ADR-175). This task belongs in `10-web-console/01-console-listener.md`, which the
      other machine owns. The other machine must copy this line into that file. This line stays
      here until it does.
- [x] Drop the sessions of DoT and DoH in the order in which they end by both clocks. A chain
      ends when either clock says 12 hours, but the store keeps its entries in the order of the
      monotonic clock alone. Where the two clocks drift apart, such as a wall clock set back and
      then a sleep of the machine, an entry that ended by the wall clock can sit behind one that
      has not ended. The expiry stops at the first entry that has not ended, so the dead one keeps
      its room, and a store that needs room can push out a session that still lives. This fails
      safe: a take reads both clocks, so no session lives past 12 hours, and the cost is one more
      full handshake for the client that lost its session (ADR-305). The fix is an index by the
      end on both clocks, or a scan by that end where the room is bounded, with a test of entries
      whose clocks cross. Found by the review of the chain bound (R-TLS2-001).
      - What it built: each part of the store keeps two indexes, the start of each chain on the
        monotonic clock and on the wall clock. An entry that ended by one clock is among the first
        of that index, so the expiry takes the first of each while it has ended, and after it every
        entry left lives. The entry that ends first is the first of one of the two, the one of the
        larger age, and of two equal ages the older put. A full store and the limit of an address
        or a prefix push out by that order. A finish moves its tickets into their chains, then
        drops what ended, then moves a TLS 1.2 session it resumed. Tests hold the expiry, a full
        store in each part and the limit of an address with clocks that cross both ways and with
        clocks that agree, a tie of the two indexes, and a
        seeded run whose clocks jump, sleep and go back. A put costs about the same, and the
        store holds a little more (`docs/99-reference/benchmarks.md`).
- [ ] Count no fresh session as pushed out for a ticket whose chain ended during its handshake.
      A handshake stores its ticket in the earliest chain of the tickets it took. Where that chain
      crosses 12 hours between the take and the put, the put can push out a fresh session of the
      store, and count it, for a ticket that has already ended, before the finish of the handshake
      moves the ticket into its true chain. It costs one session at most for each such handshake.
      Found by the plan pass of the task above.

## Testing

**Unit and integration, in `cargo test`.**

- A query over TLS gets the same answer as over TCP, with `transport = "tls"` in the query log.
- Ten queries on one connection, the first slow, get ten answers, and the slow one comes last.
- A client that sends nothing after the TCP handshake is closed at 10 seconds.
- A client idle for 30 seconds after an answer is closed, with a close-notify before the FIN.
- A plain DNS query sent to the TLS port gets no DNS answer.
- A client that offers ALPN `h2` alone fails the handshake. A client with no ALPN is served.
- A second connection with the ticket of the first resumes, which the client reports.
- Each of the five certificate refusals, by name.
- A close sends close-notify and no FIN before the client closes. A client that sends
  close-notify and keeps TCP open gets no FIN from the server until the one second ends. For a
  client that never closes, a test holds that the server drops the socket after one second.
- A certificate change ends resumption. A client with a ticket from before the change gets a
  full handshake and the new certificate. A client that connects before the change and sends its
  ClientHello after it also gets the new certificate.
- A second connection with the ticket of the first resumes. This holds that the builder installs
  a store of sessions.
- A TLS 1.2 session resumes a minute before its 12 hours end and not a minute after, on DoT and on
  DoH, with a resumption in between. A TLS 1.3 chain that resumes each hour resumes a second
  before its 12 hours and not at them, and the next connection resumes a new chain. The same
  holds through a HelloRetryRequest. A ticket refused for its name or its cipher suite leaves a
  full handshake that begins a chain of its own. The very ClientHello that resumed, sent again,
  gets a full handshake. A client that resumes 20 times holds one entry of the store (`sessions.rs`). Fifty clients that
  never resume leave fifty entries, and new clients past 4096 entries push out the session of a
  client that resumes, beside a control one client short.
- A ClientHello that offers 800 identities, or one of 60000 octets, gets a full handshake and
  costs no other client its session. A key of another length is refused while another thread
  holds the lock of the store. A resumed session of DoT and of DoH takes no early data, beside a
  control that allows it. A seeded run of 20000 steps holds the bounds of the store.
- A reload with a changed file serves the next handshake, and a reload of a broken file keeps
  the old one.

**Live, against a running server.** dig 9.18 and later speaks DoT. The dig that macOS ships does
not, and `kdig` from Knot does.

```bash
dig +tls @192.168.1.2 example.com A
kdig +tls-ca=/path/to/ca.pem +tls-hostname=dns.example.net @192.168.1.2 example.com A
```

**The exit criterion.** A phone on mobile data, set to use the host name for DNS over TLS, opens a
page. That is Private DNS on Android, and a configuration profile with a DNS settings payload on an
iPhone. The query log of the server shows the phone's queries with `tls`.

## References

- [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) - Specification for DNS over
  Transport Layer Security (TLS).
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) - DNS Transport over TCP,
  Implementation Requirements. Section 6.2.3 is the idle timeout, section 7 the order of answers,
  section 8 the one write.
- [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) - Recommendations for Secure Use of
  TLS and DTLS (BCP 195).
- [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) - TLS 1.3. Section 8 is the replay of
  early data.
- [RFC 5077](https://datatracker.ietf.org/doc/html/rfc5077) - TLS session resumption without
  state on the server.
- [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) - the ALPN extension of TLS.
- [RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830) - the EDNS padding option, which
  feature 05 owns.
- `01-wire-format-and-transports/06-tcp-transport.md` - the connection loop this file reuses.
- `05-recursive-resolver/06-recursion-acl.md` - the access list that the encrypted list mirrors.
