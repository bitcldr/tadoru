# Encrypted Forwarders

Tracked in [#68](https://github.com/bitcldr/tadoru/issues/68).

## What

The server forwards over three encrypted transports:

- DNS over TLS (DoT), which [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) defines.
- DNS over HTTPS (DoH), which [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) defines.
- DNS over QUIC (DoQ), which [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) defines.

An entry of `forwarders` in `server.toml` names its protocol with a scheme. It also names the
certificate name and one or more IP addresses. The tests and the manual use Cloudflare, Google,
Quad9 and AdGuard.

The client keeps one connection per upstream address and sends many queries over it. It resumes a
TLS session after a reconnect. It checks every certificate against the trust store of the machine.
It never sends a query in plain text to an upstream that the configuration names as encrypted.

Features 01 to 03 are the server side. This file is the client side, and it changes nothing that a
client of this server sees.

## Why

A forwarder sees every name that the house asks. Today the query travels to it as plain UDP, so
every network on the path reads the name and can answer first. Phase 02 named this gap: about two
thirds of the 53 forwarder entries that the reference server ships are TLS, HTTPS or QUIC
(`02-forwarder-and-cache/00-phase.md`). An operator who uses one of them today cannot move to
Tadoru without a loss of privacy.

The case randomization and the random source ports of phase 02 stop a forger who cannot see the
query. They do nothing against a reader on the path, or against a forger who sees the query. An
authenticated TLS session stops both.

The phase exit criterion says it directly: forwarders work over TLS, HTTPS and QUIC upstream.

## Spec

The rules below bind a client. The rules for a server are in features 01 to 03. Where this list
says that the RFC asks for a thing, the RFC words it as a recommendation rather than as a must.

### Privacy profiles

[RFC 8310](https://datatracker.ietf.org/doc/html/rfc8310) section 5 defines two usage profiles
for a DoT client.

- The Strict Privacy profile needs an encrypted and authenticated connection. If the client
  cannot get one, the query fails. It never falls back to plain text.
- The Opportunistic Privacy profile tries encryption and accepts less. It can use an
  unauthenticated session, or plain text.
- A client gets the name that it authenticates from its configuration or from discovery. A name
  and an address that the operator writes together is the strongest source.
- A Strict client must know an authentication domain name or a pin set of the public key (SPKI)
  for each server (section 6.6). IP addresses as identifiers are outside the scope of the RFC
  (section 3).
- Section 9 asks a client to implement raw public keys
  ([RFC 7250](https://datatracker.ietf.org/doc/html/rfc7250)). A client offers them only with a
  configured pin set.

### DNS over TLS (RFC 7858)

- A client connects to TCP port 853, unless it and the server agree on another port (section 3.1).
  That other port must not be 53.
- Each message carries the two-octet length field of
  [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.2.2 (section 3.3).
- Answers can arrive out of order. The client must match an answer to its query by the message ID.
  If the answer has a question section, the client must match QNAME, QCLASS and QTYPE as well
  (section 3.3).
- The RFC asks clients to keep a connection open after an answer, and to reuse it (section 3.4).
- A client that keeps idle connections open must survive the server closing them (section 3.4).
- The RFC asks clients to use TLS session resumption
  ([RFC 5077](https://datatracker.ietf.org/doc/html/rfc5077)) (section 3.4).
- Client and server must follow BCP 195 (section 8). Today that is
  [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325), which needs TLS 1.2 or later.

[RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) gives the same rules for plain TCP.
Section 6.2.1 asks a client to reuse a connection, and section 6.2.1.1 asks it to send queries
without a wait for each answer (pipelining). Section 7 holds the match by message ID and question.

### DNS over HTTPS (RFC 8484)

- The client sends the query with POST, the message as the body, or with GET and the `dns` variable
  (section 4.1).
- The RFC asks a client to set the message ID to 0, which helps HTTP caches (section 4.1).
- The RFC asks a client to send an `Accept` header with the media type that it reads (section 4.1).
- A 2xx answer carries a DNS message, whatever its response code. A non-2xx status is an HTTP error,
  and no DNS answer (section 4.2.1).
- A client must take the value of the `Age` header off the time to live of the answer
  (section 5.1).
- The RFC asks for HTTP/2 as the minimum version (section 5.2).
- The media type is `application/dns-message` (section 6).

### DNS over QUIC (RFC 9250)

- The client offers the Application-Layer Protocol Negotiation (ALPN,
  [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301)) token `doq` (section 4.1). The
  default port is UDP 853. DoQ must not use UDP port 53 (section 4.1.1).
- One query goes on one new client-initiated bidirectional stream. The client sends the query, then
  ends the stream with FIN. The query carries the two-octet length field (section 4.2).
- The server sends one answer on the same stream, then FIN (section 4.2).
- The message ID must be 0 (section 4.2.1).
- A client that gives up on a query cancels its stream with the code `DOQ_REQUEST_CANCELLED`
  (section 4.3.1).
- Section 4.3.3 lists the protocol errors, for example extra data after the answer. A protocol
  error closes the connection with `DOQ_PROTOCOL_ERROR`.
- If a DoQ connection fails, the client can fall back to DoT, and then to plain text, as its
  privacy profile allows (section 5.2).

### TLS early data

A resumed TLS 1.3 session can carry data in its first flight (0-RTT). Anybody who saw that data can
send it again ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) section 8). QUIC uses the
same mechanism.

### What the RFCs leave to feature 05

RFC 7858 section 8 asks client and server to consider padding. Feature 05 owns the padding policy,
including the padding of queries that this client sends.

## Design

### The entry in `server.toml`

An entry of `forwarders` stays a string. A plain entry keeps its form, so every existing file reads
as before. An encrypted entry starts with a scheme:

```toml
forwarders = [
  "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)",
  "https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)",
  "quic://dns.adguard-dns.com (94.140.14.14, 94.140.15.15)",
]
```

The part before the parentheses is the name on the certificate, an optional port and, for HTTPS,
the path. The parentheses hold the IP addresses that the client connects to, up to 8, with no port.
The port comes from the scheme: 853 for `tls` and `quic`, 443 for `https`. A port after the name
replaces it, as in `tls://dns.example.net:8853 (192.0.2.1)`. The address list is the last
parenthesis, because a DoH path can hold one and an address cannot.

These forms are refused, each with a reason that names the entry:

1. A scheme that is not `tls`, `https` or `quic`.
2. A name with no parentheses after it. The next part says why.
3. An `https` entry with no path. The message names `/dns-query` as the common path.
4. An `https` entry with a query string. A trailing `{?dns}` is the exception. Operators publish
   the URI template in that form, so the reader drops it.
5. A name that is not a host name of letters, digits and hyphens, and is not an IP address. A
   host name whose last label is digits alone, such as `resolver.123`, is refused too. rustls
   refuses it, so the entry would have no upstream.
6. An address that `forwarders` refuses today: a wildcard, `::ffff:0.0.0.0` included, a port of
   zero, or an address of this machine. The last check now covers `tls_listen` as well as `listen`.
7. A list that mixes plain and encrypted entries. The section on fallback says why.
8. A `tls` or `quic` entry with port 53. RFC 7858 section 3.1 and RFC 9250 section 4.1.1 forbid
   it. An `https` entry can name any port other than zero.

The constructor of `EncryptedForwarder` holds refusal 8 too, so no path around `config` builds
such an entry.

The name can be an IP address, as in `tls://1.1.1.1`. The certificate must then list that address.
No server name (SNI) goes in the handshake, because an address cannot be one. Cloudflare, Google
and Quad9 publish certificates with their addresses in them, so this form works for them. RFC 8310
does not cover an address as the identity, so this form is an extension of the Strict profile. The
part on fallback below gives the limits.

The entries of the four operators, as each operator documents them:

| Operator   | DoT                                      | DoH                                             | DoQ                                 |
| ---------- | ---------------------------------------- | ----------------------------------------------- | ----------------------------------- |
| Cloudflare | `tls://one.one.one.one (1.1.1.1, 1.0.0.1)` | `https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)` | none                 |
| Google     | `tls://dns.google (8.8.8.8, 8.8.4.4)`    | `https://dns.google/dns-query (8.8.8.8, 8.8.4.4)` | none                              |
| Quad9      | `tls://dns.quad9.net (9.9.9.9, 149.112.112.112)` | `https://dns.quad9.net/dns-query (9.9.9.9, 149.112.112.112)` | none            |
| AdGuard    | `tls://dns.adguard-dns.com (94.140.14.14, 94.140.15.15)` | `https://dns.adguard-dns.com/dns-query (94.140.14.14, 94.140.15.15)` | `quic://dns.adguard-dns.com (94.140.14.14, 94.140.15.15)` |

The live task below runs each cell against the operator. A cell that the operator changes is fixed
in the same commit as the manual.

Rejected: a `[[forwarder]]` table with `protocol`, `name` and `addresses` keys. It is easier to
read for a long entry. But it is a second way to write a plain forwarder, and every existing file
then has two forms to choose from. The string keeps one key and one list.

Rejected: a form with an at sign and a hash, `9.9.9.9@853#dns.quad9.net`. It has no protocol, and it needs one
entry per address. The form above is the form of `crates/resolver/src/upstream.rs`, which quotes
the list of the reference server.

### Bootstrap: the addresses come from the configuration

A DoH entry names a host. Something has to turn that host into an address before the first query.
The server never resolves it. The operator writes the addresses, and the server connects to them
and checks the certificate against the name.

**Superseded in part by ADR-346:** through a SOCKS5 proxy alone, an encrypted entry can leave out
its addresses, and can be an onion service. The proxy resolves the name, so no lookup of this
machine starts, and the loop below cannot form. The rule stands for every other entry. The reader of
an entry keeps refusing an entry with no address (`11-console-parity/08-outbound-proxy.md`,
"Forwarders through a proxy").

The reasons:

- A lookup of the forwarder name needs a resolver. At a cold start, that resolver is the forwarder
  itself. Any way around that loop is a second resolver path to configure and to test.
- The four operators publish anycast addresses that do not change. A homelab DoT resolver has a
  fixed address on the LAN.
- The certificate check carries the security. A wrong address fails the handshake, and it never
  gives a wrong answer.
- The blocking of phase 04 can block the names of public DoH services
  (`04-blocking-and-first-deploy/09-bypass-prevention.md`). A forwarder that needs no lookup cannot
  be broken by that list.

Rejected: a bootstrap list of plain resolvers, as some DNS filters have. It sends the forwarder name in
plain text and adds a fallback path. Rejected also: an address from the system resolver of the
host. On a homelab host, that resolver is often this server.

An operator address that moves is a configuration change. The live check in the Tasks section is
where a moved address shows.

### The types

`config` cannot depend on `resolver`, so the checked entry lives in `core`. This is the split of
`tadoru_core::Recursion` and `tadoru_core::Forwards`.

```rust
// crates/core/src/forwarder.rs
/// One entry of `forwarders`, checked.
pub enum Forwarder {
    /// Plain UDP, with TCP for an answer that does not fit. The form of phase 02.
    Plain(SocketAddr),
    Encrypted(EncryptedForwarder),
}

pub struct EncryptedForwarder {
    protocol: Encryption,      // Tls, Https { path }, Quic
    name: PeerName,            // a host name, or an IP address
    port: u16,
    addresses: Vec<IpAddr>,    // 1 to 8
}
```

`config::Resolving::Forward` holds `Vec<Forwarder>` rather than `Vec<SocketAddr>`. The binary turns
each `Forwarder` into `resolver::Upstream` values in `build_forwarding`, in `tadoru/src/main.rs`.
Every entry becomes one upstream per address, plain or encrypted. The upstreams of one encrypted
entry share its name, port and path.

So the latency choice of `UpstreamHealth::choose` works on each address. A fast secondary wins
the first attempt of a query, and the slow primary does not go first. The retry floor of
`Resolution::resolve` is one attempt per upstream, so it now covers all 8 addresses of an entry.
The deadline still bounds the wall time.

The explore share of `UpstreamHealth::choose` needs a change for this. It sends turns 90 to 99 of
each block of 100 to the upstreams that are not the fastest. The position starts again in each
block. With 16 upstreams, 15 are not the fastest, and only 10 of them ever get a turn. The other 5
keep old samples for good. So the explore position becomes a counter of its own, which moves on
across blocks. Each upstream that is not the fastest then gets a turn once in each 15 explore
turns.

Rejected: one upstream with all the addresses of an entry. `Resolution::resolve` starts each
query at address 0 and moves to the others only on a retry. A fast secondary then raises the
score of its upstream, and every query still goes first to the slow primary.

`resolver::UpstreamAddress` carries `server_name: Option<String>` today, and nothing reads it. That
field becomes private, and it holds the parsed `rustls::pki_types::ServerName<'static>` and the
HTTPS path. Four constructors make an upstream: `Upstream::udp`, which exists, and `Upstream::tls`,
`Upstream::https` and `Upstream::quic`. A TLS upstream without a name then cannot exist, which
ADR-011 asks for. `UpstreamProtocol` stays a `Copy` enum, because it is a metric label and a key of
the latency table.

`UpstreamProtocol::is_supported` answered true for all five arms once the types landed, and it
went with the task of the errors, because nothing it answered could be false.

`[[forward]]` kept plain destinations in this file, and `09-authoritative-zones/07-zone-types.md`
gave its `to` every form of `forwarders` (ADR-072). `tadoru_core::Forward` holds `Forwarder` values,
and each becomes its upstreams through `resolver::Upstream::routed`, with the route of its entry
(`11-console-parity/08-outbound-proxy.md`).

### Where the code lives

The encrypted transports are new files in `crates/resolver/src/`:

- `connections.rs`: the pool, keyed by protocol, socket address, name and path.
- `dot.rs`: one TLS stream, a writer task and a reader task that matches answers to queries.
- `doh.rs`: one HTTP/2 connection from `hyper::client::conn::http2`.
- `doq.rs`: one QUIC connection from `quinn`, and a stream per query.

`UpstreamClient::attempt` in `client.rs` gains three arms beside `Udp` and `Tcp`. Each arm takes a
connection from the pool, sends one query and waits for its answer. The answer then goes through the
checks that a TCP answer passes today: the question, the referral test and `TruncatedOverStream`.

`resolver` gains `tokio-rustls` and `hyper`, and the workspace `hyper` gains its `http2` feature.
`quinn` arrives with feature 03. `rustls-native-certs` stays out of `resolver`, for the reason of
the next part. The crate rule stays true: `resolver`
talks to upstream resolvers and name servers, and nothing else. Its `description` gains one
sentence about the encrypted transports.

Rejected: a new crate for the client transports. `UpstreamClient` chooses the transport per
attempt, so `resolver` depends on that crate whatever it is. The crate adds a boundary and no rule.
Rejected also: the client in `server`. That crate holds the listeners, and `resolver` cannot depend
on it.

### The trust store

The binary reads the trust store of the machine once at start, with `config::trust_store`. This is
the read that `crates/blocklist-sources/src/fetch.rs` makes for a blocklist over HTTPS. The binary
builds one `rustls::ClientConfig` per ALPN and hands them to the resolver as one value,
`resolver::TlsClients`. The resolver reads no file. Feature 01 made the same split for the server
certificate.

The read picks its paths as `rustls-native-certs` 0.8.5 picks them. `SSL_CERT_FILE` counts where it
is set, even to nothing. `SSL_CERT_DIR` counts where it names a directory after a split by the
separator of the platform. Where neither counts, it reads the bundle and the directories that
`openssl-probe` finds, and on macOS and Windows the store of the platform. The crate itself opened
`SSL_CERT_FILE` by its path and read it with no bound, so a FIFO there held the start of the server
and `tadoru dig` (review DG-Y-001, `11-console-parity/03-dns-client.md`, task 18a). Now each file is
opened without waiting on a FIFO, following a link, and its kind is read again from the descriptor,
so a file that changes after the look is judged as it is. Only regular files are read. A plain
subdirectory and a dangling link in a directory are skipped without a word, as the crate skipped
them. A FIFO, a socket or a device is refused by name. On Linux the file system of the descriptor
is read too, with `fstatfs`, and a regular file of a file system of the kernel (procfs, sysfs,
debugfs, tracefs, securityfs, the two cgroup systems, configfs, pstore, efivarfs, bpffs, fusectl,
binfmt_misc, selinuxfs, smackfs, rpc_pipefs, nfsd and mqueue) is refused by name. A read of such a
file can wait with no end whatever `O_NONBLOCK` says, as `/sys/power/wakeup_count` does (review
TB-X-001). A file whose file system cannot be told, where `fstatfs` fails, is refused too (review
TB-Y-001). A link of `/proc/self/fd` to an ordinary file still reads, since the descriptor is of
that file. A file is read once, by its device and inode, however many links name it.

| Bound                      | Value  | Past it                                    |
| -------------------------- | ------ | ------------------------------------------ |
| Bytes of one file          | 16 MiB | The file is refused by name                |
| Bytes of one read          | 64 MiB | The read stops, with one line, at its file |
| Paths one read looks at    | 10,000 | The read stops, with one line, at its path |
| Problems listed one by one | 16     | One line counts the rest                   |

A PEM section that does not parse is one problem: the path, the number of the section and a fixed
kind, such as `its body is not base64`. The error of the parser is never in the words, because it
can hold the bytes of the line, and the problems go to the log and to standard error. A private key
named by mistake must not show there (review TB-Y-002).

The problems of a read come in that order: at most 16 listed, then one line that counts the rest,
and last the line that says where the read stopped, where it did. The errors of the store of the
platform go through the same cap. The bytes of a refused read count too. The bundle of Amazon Linux 2 is 334 kB, and a directory such
as `/etc/ssl/certs` holds a few hundred entries, so a working store is far from each bound. A store that
a pipe or a device feeds, such as `SSL_CERT_FILE=/dev/fd/3`, gives no root now. The store of the
platform on macOS and Windows opens no PEM file, keeps its trust settings, and is outside these
bounds but the cap of its problems. So is a file system that a process serves, such as FUSE, and a
network mount that does not answer.

A refused file is never fatal by itself. Its line goes in the errors of the store, and the server
start logs each one as a warning, `a part of the trust store of this machine is not used`, with or
without a root left. `tadoru dig` writes them to standard error for an encrypted transport. A store with no usable root still refuses a revision with an encrypted
forwarder, as below, and that includes the revision that runs at start.

The three client configurations:

| Protocol | ALPN       | TLS versions | Provider |
| -------- | ---------- | ------------ | -------- |
| DoT      | `dot`      | 1.2 and 1.3  | `ring`   |
| DoH      | `h2`       | 1.2 and 1.3  | `ring`   |
| DoQ      | `doq`      | 1.3, by QUIC | `ring`   |

A revision with an encrypted forwarder and an empty trust store is refused in the preflight. The
message names the trust store and the count of certificates that did not parse. The container image
is `gcr.io/distroless/cc-debian12`, which carries the Debian CA bundle, so the store is not empty
there.

A homelab resolver with a private certificate authority works after its root goes into the trust
store of the host. The server reads the store once at start, so a root installed later serves after
a restart. The manual says how.

The server does not check revocation. rustls checks the chain, the dates and the name. A public
DNS certificate lives 90 days or less.

Rejected: the `webpki-roots` crate, a copy of the Mozilla roots built into the binary. It goes stale
with the binary, and it ignores a private root that the operator installs. Rejected: a switch that
turns off the certificate check. Without the check, any machine on the path can be the forwarder.
That is the Opportunistic profile, and the next part refuses it. Rejected for now: a pin of the
public key of an upstream (RFC 7858 section 4.2). A pin breaks at each key rotation of the operator,
and nothing in this phase needs one.

### No fallback to plain text

This server follows the no-fallback rule of the Strict Privacy profile. If an encrypted upstream
fails, the attempt fails. The retry of `05-latency-based-selection.md` then moves to the next
upstream. No step of it sends the query in plain text.

The server implements a subset of RFC 8310, and the RFC index records it as `partial`:

- Implemented: authentication of a domain name by PKIX (RFC 8310 section 8.1). The name and the
  addresses come from the configuration (section 7.1).
- An extension: authentication of an IP address that the certificate lists. RFC 8310 section 3
  leaves addresses out of its scope.
- Not implemented: pin sets of the public key, and raw public keys (RFC 8310 section 9). The part
  on the trust store gives the reason. The client does not offer raw public keys.
- Not implemented: DANE (RFC 8310 section 8.2), and names from discovery (section 7.3).

So a `forwarders` list that mixes plain and encrypted entries is refused. The operator who writes
`tls://` asks for privacy. A plain entry in the same list turns each failure into a plain query.
Somebody who blocks port 853 then reads every name.

Three plain paths of the client also stay closed for an encrypted upstream:

- Case randomization is off. The TLS session authenticates the answer, so a random case adds
  nothing. A case mismatch over UDP escalates to plain TCP (`OnMismatch::Escalate`), and that path
  must never run for an encrypted upstream.
- The truncation fallback does not exist. A stream answer with TC set is `TruncatedOverStream`, as
  over TCP.
- The EDNS fallback does not exist. A query without EDNS has no OPT record to hold the padding of
  feature 05. So a FORMERR or NOTIMP of an encrypted upstream is a failure of that upstream.

The EDNS fallback has three homes in the code today, and each one gets a protocol guard:

1. `UpstreamClient::exchange` (`client.rs`) retries without the OPT record after a refusal, for a
   request without DO. For an encrypted protocol, it returns `refused_by` instead, as it does for
   a DNSSEC request now.
2. `Resolution::resolve` (`resolution.rs`) adds a refusing address to `edns_blind`, and a later
   visit asks it through `without_edns`. An encrypted address never enters `edns_blind`.
3. `Resolution::resolve` charges a refusal two transmissions, because the fallback usually ran.
   An encrypted exchange sends one query, so it is charged `outcome.queries`, the count it sent.

These guards hold with validation off. Today only `self.client.dnssec()` keeps a validating
client out of both fallbacks.

A DoQ upstream that fails does not fall back to DoT on its own. RFC 9250 section 5.2 allows it. An
operator who wants it writes both entries, and the retry moves between them. Two entries give two
rows in the latency table, which show which protocol answers.

A plain `[[forward]]` destination travels in plain text, as before, and an encrypted one follows
the rule above: one forward holds one kind, and its encrypted destinations never fall back to plain
text (`09-authoritative-zones/07-zone-types.md`, ADR-072).

Rejected: the Opportunistic profile as an option. It adds a mode in which the configuration says
`tls://` and the query travels in plain text. That difference is the one an operator cannot see.

### Connections and reuse

The pool holds one connection per key. The key is the protocol, the socket address, the name and,
for HTTPS, the path. A slot is in one of three states:

```rust
enum Slot<C> {
    /// A handshake in progress. Every query for this key waits on the same one, through a
    /// `tokio::sync::watch` channel that carries its result.
    Connecting { id: u64, done: watch::Receiver<Option<Result<C, PoolError>>> },
    Open { connection: C, used: Instant },
    /// The last connect failed. Queries fail at once until `until`.
    Down { until: Instant, reason: Arc<UpstreamError> },
}
```

`Pool<C>` is generic over the connection of each transport, with no trait between them: a query
hands it the function that connects, and that function answers the connection with the local
address of its socket. A `watch` channel replaced the `Shared` future of the plan, so `resolver`
needs no `futures` crate. The failure is an `Arc`, because every waiter gets the same one and
`UpstreamError` holds I/O errors that do not clone.

The pool is a `std::sync::Mutex` around a map. No lock is held across an `await`.

The first query for a key opens the connection. The handshake runs in a task of its own, under a
limit of 5 seconds. Each query waits on it under its own deadline. A handshake that ends after the
first deadline still serves the next query, so a slow first handshake costs one query and no more.

The connect task checks its socket before the slot becomes `Open`. Under the pool lock, it compares
the local address and port with the outbound rules that the pool holds at that moment. A revision
writes those rules under the same lock. So a handshake that started under the old rules cannot
open under the new ones. A socket that does not fit closes, and its permit goes back. The slot
becomes empty rather than `Down`, the waiting queries fail with `ConnectionLost`, and the retry
moves on.

Rejected: a connection to each upstream at start. It costs a handshake to every entry, also those
that the latency choice never picks. The first query pays the handshake. A cold start already pays
for an empty cache, so the cost is the same kind.

A failed connect marks the key `Down` for 5 seconds. A refused TCP connection, a failed handshake
and a refused certificate all count. `NoSocketsLeft` does not count. It is a shortage on this
machine and says nothing about the peer. In that time, a query for the key fails at once. The retry
then moves on with no timeout spent. Without it, a dead upstream costs a TCP handshake or a timeout
on each query that the explore share sends it.

How each protocol shares its connection:

- DoT sends queries without a wait for each answer. Each query has a random ID that no other entry
  of the pending map uses. The reader task looks the ID up in the map and hands the answer to the
  waiting query. The map holds at most 100 entries. Past that, the attempt fails with `Busy`, and
  the retry moves on. The socket budget of phase 02 also refuses rather than queues. The next part
  gives the rules for a query that stops waiting.
- DoH uses one HTTP/2 stream per query. The server sets the limit of concurrent streams. A query
  past that limit waits for a stream, under its deadline.
- DoQ uses one QUIC stream per query. The peer sets the stream limit, with the same wait.

A connection idle for 30 seconds closes. That is the server idle timeout of feature 01. DoT sends
close-notify, DoH sends GOAWAY, and DoQ closes with `DOQ_NO_ERROR` (RFC 9250 section 4.3).

The server end can close a connection at any time. A query in flight at the close fails with
`ConnectionLost`. Assume that the connection served an answer before, and this query got no reply
bytes. Then the query goes again once, on a new connection, inside the same attempt. That second
send is taken from the allowance of the address over its transport, as the first one is
(`02-forwarder-and-cache/01-upstream-client.md`). `Resolution::resolve` gives the attempt what the
address has left. If a send is left after the first one, the client sends again. If none is left,
the lost connection is the answer. If a bound of the caller has none left, the attempt ends with
that bound. The walk that asks the forwarders of a stub ends there with its bound spent, where the
lost connection once moved it on, or left it with no address. A query that never left, on a
connection that turned out closed, keeps its one send for the move to a new connection.
`Exchange::queries` counts both sends. A server that closes an idle connection then costs no failed
query. A query on a new connection that loses it fails, and the retry moves on.

### A DoT query that stops waiting

A query stops waiting at its deadline, or because its caller drops it. The connection owns the
pending entry, so the entry outlives the query. The state of the entry decides what happens:

1. Queued: the frame waits in the channel to the writer task. The query removes its own entry
   from the pending map, under the map lock, so the ID is free at once. Each entry carries a
   sequence number, and so does its frame. Under the same lock, the writer marks an entry written
   before it writes the frame. It skips a frame whose sequence number the map does not hold. A
   reused ID therefore cannot send a stale frame, and nothing goes on the wire.
2. Written, or in the middle of a write: the entry becomes abandoned. Its ID stays reserved until
   its answer arrives or the connection closes. The reader drops that late answer, and the entry
   then goes.

Only the writer task writes to the TLS stream, and it writes each frame whole. A query that stops
waiting cannot stop a write in the middle, so no part of a frame reaches the stream on its own.
The channel to the writer holds at most 100 frames, the bound of the pending map.

A write of one frame has a limit of the wait of a forwarder: `forwarder_timeout_ms`, or
`upstream_timeout_ms` where that is absent (`11-console-parity/05-resolver-and-forwarders.md`). The write is `write_all` and then
`flush`, under one deadline. `write_all` can return while the ciphertext still waits in `rustls`,
so a deadline on it alone misses a blocked last frame. A write past that limit closes the
connection. Every waiting query then fails with `ConnectionLost`. The entry that a caller
abandoned goes at once, and the entry of each other query goes when that query stops waiting,
once it has read whether its frame went out. A server that stops reading therefore holds the
slots for one timeout at most. Without the limit, a blocked
writer kept every queued entry, and new queries failed with `Busy`.

An abandoned ID is never drawn again while its entry exists. A late answer therefore cannot reach
a newer query that asks the same question. An abandoned entry counts against the 100.

A connection with 16 abandoned entries drains: it takes no new query, and it closes once no query
waits on it. Each waiting query ends at its deadline, so the close comes within one attempt
deadline. The next query opens a new connection. A server that stops answering therefore costs at
most 16 slots before the pool replaces the connection.

### Message IDs

| Protocol | ID                      | Why                                        |
| -------- | ----------------------- | ------------------------------------------ |
| DoT      | random, unique in flight | The answer is matched by ID (RFC 7858 section 3.3) |
| DoH      | 0                       | RFC 8484 section 4.1. The stream matches   |
| DoQ      | 0                       | RFC 9250 section 4.2.1 makes it a must     |

Every protocol still checks the question of the answer against the query.

### DoH requests

The query goes as a POST to `https://<name>:<port><path>`. The `Host` header is the name. The body
is the message, with `content-type` and `accept` both `application/dns-message`. A reply needs a 2xx
status and that content type. Anything else fails the attempt with `Http { status }`. The body
limit is 65535 octets.

An `Age` header takes its value off each time to live in the answer before the cache sees it.

Rejected: GET. It exists for HTTP caches, and this server is the cache. POST carries the message
without a base64url copy of it in the URL.

Rejected for now: HTTP/1.1. It carries one query at a time per connection. All four operators speak
HTTP/2, and RFC 8484 section 5.2 asks for it. DoH over HTTP/3 waits for feature 03, which shares
the QUIC endpoint.

The client offers only `h2`, and then reads the result of the negotiation. Anything other than
`h2` fails the attempt with `Handshake`, and the client sends no HTTP octet. A server that
selects no protocol fails too. rustls accepts an absent ALPN over TCP, and hyper starts HTTP/2 on
any stream, so this check belongs to `doh.rs`. A DoT connection keeps the rustls rule. It accepts
`dot` or no protocol, because RFC 7858 asks for no ALPN.

### DoQ

One `quinn::Endpoint` per address family serves every DoQ upstream. It binds the way
`bind_ephemeral` in `client.rs` binds a UDP socket: from `outbound_addresses`, and on a port outside
`exclude_ports` (`05-recursive-resolver/09-outbound-network.md`). Each query opens a stream, writes
the length and the message, and sends FIN.

The query then reads the stream to its end under the attempt deadline. A valid stream holds one
complete length-prefixed message, then FIN, with nothing after it. These
cases are protocol errors (RFC 9250 section 4.3.3):

- FIN before a complete message.
- Any octet after the message.
- An answer with a message ID other than 0.

A protocol error fails the attempt with `Protocol` and closes the connection with
`DOQ_PROTOCOL_ERROR`. A stream that is still open at the deadline is not an error of the server.
The client sends STOP_SENDING with `DOQ_REQUEST_CANCELLED` (RFC 9250 section 4.3.1). It also calls
`reset` with that code on every cancellation, `finish` or not. After `finish` and before the peer
acknowledges the FIN, the query octets can still wait or come again, and the reset stops them.
After the acknowledgment, `quinn` has no send half to reset, and the reset returns `ClosedStream`.
The client ignores that error. This reading of the `quinn` 0.11.9 source comes from the review,
because the source is not in the local registry. Tests hold it. A caller that drops the query
gets the same signals, and the connection serves the next query. The query type sends them in its
own drop. It does not rely on the drop behavior of `quinn` streams.

The client transport configuration allows the server to open no stream, of either kind. A server
that opens one breaks the QUIC stream limit, and `quinn` closes the connection.

The QUIC idle timeout is 30 seconds, the pool value. The client sends no keep-alive.

### Session resumption and early data

Each `ClientConfig` keeps the rustls in-memory store of sessions, at its default of 256. The
`TlsClients` value lives for the whole run, so a new revision keeps the tickets. A restart costs one
full handshake per upstream. The tickets are not written to disk, because they are secrets and are
cheap to get again.

Early data is off for all three protocols, which is the rustls default. A replayed query tells an
observer that the same name went out again. A pooled connection reconnects seldom, so 0-RTT saves
one round trip at long intervals.

### What a revision keeps

The pool, the socket budget and `TlsClients` live outside the generation, beside the `Walking`
value of `tadoru/src/main.rs`. They hold facts about the network, as the case marks do. A revision
that keeps an entry keeps its open connection. A connection whose key no revision names closes at
its idle timeout.

A connection also has to fit the outbound rules of the active revision: `outbound_addresses` and
`exclude_ports`. Each revision hands the pool its outbound rules. The pool then compares the local
address of each open connection with them. A connection that does not fit drains, as in the part
on DoT: it takes no new query, and it closes once no query waits on it. The next query for its key
opens a new connection from an allowed address and port.

The DoQ endpoint follows the same rule. If its local address does not fit, the pool binds a new
endpoint, and new DoQ connections use it. The old endpoint keeps its connections until they drain,
then it closes. The point at which an old `quinn::Endpoint` closes is an inference from the
documentation of `quinn`, and the task holds it with a test.

### Timeouts

One deadline covers the whole attempt, as `resolve_until` says today. That is the wait of a
forwarder: `forwarder_timeout_ms`, or `upstream_timeout_ms` where that is absent, 2000 by default
(`11-console-parity/05-resolver-and-forwarders.md`). On a new connection it covers the TCP connect, the TLS handshake, the HTTP/2 or
QUIC setup, and the answer. At 30 ms to a public operator, DoH needs about four round trips. That is
120 ms, inside the budget.

The latency sample is the whole wait, handshake included. A handshake is part of what that query
cost. The average moves a fifth of the way per sample, so one handshake does not move the choice.

### The socket budget

An open DoT or DoH connection holds one permit of the socket budget for its life. A connect that
gets no permit fails with `NoSocketsLeft`. A query on an open connection takes no permit. The DoQ
endpoint holds one permit per address family.

The budget is one value for the whole run. Today `build_forwarding` calls `UpstreamClient::new`
for each revision, and each call makes a new budget. A pool that outlives the revision then holds
permits of an old budget, and each revision adds a new allowance. So the binary makes the budget
once, beside the pool, and hands it to the client of each revision.

The permit moves with the socket:

1. The connect task takes the permit before the TCP connect or the UDP bind.
2. A failed connect drops it at once.
3. The open connection holds it while it serves and while it drains.
4. The close of the socket gives it back.

A drain and its replacement share the budget. A retired connection with no waiting query closes
at once, so its permit goes back before the replacement asks for one. A retired connection with a
waiting query keeps its permit until that query ends, one attempt deadline at most. In that time,
a connect for the key can fail with `NoSocketsLeft`. The move to an open connection, in the next
paragraph, then applies.

A retired DoQ endpoint keeps its permit until its UDP socket closes, not until `Endpoint::close`.
In the review's reading of `quinn` 0.11.9, `close` only signals the connections. The endpoint
driver and each connection state keep an `Arc` of the socket. A dropped `Endpoint` handle only
wakes the driver, and `wait_idle` waits for an empty connection table, not for the socket. So no
step of the `Endpoint` API proves that the socket closed.

So the permit rides on the socket itself. `quic.rs` wraps the bound `std::net::UdpSocket` in
`BudgetSocket`, which holds the permit and implements `quinn::AsyncUdpSocket`. The endpoint comes
from `Endpoint::new_with_abstract_socket` with that wrapper. The drop of `BudgetSocket` closes the
inner socket first and then drops the permit. So the permit goes back only after the last clone of
the socket is gone, whoever held it. The use of `new_with_abstract_socket` and `AsyncUdpSocket` is
also the review's reading of `quinn` 0.11.9, and the task holds it with a test.

The retire task awaits `Endpoint::wait_idle`, then calls `close`, and drops its `Endpoint`
handle. The pool keeps no `Connection` or stream handle of a retired endpoint past its last query.
`wait_idle` lasts the draining period of each connection, three probe timeouts (RFC 9000 section
10.2). With a budget of one, a new DoQ connection fails with `NoSocketsLeft` for one attempt
deadline plus that period at most. The new endpoint binds once the permit is free.

`Resolution::resolve` stops at `NoSocketsLeft` today, because each attempt needed a socket of its
own. With the pool, that is no longer true: another upstream can have an open connection that
needs no permit. So a connect that fails with `NoSocketsLeft` does not end the resolution at once.
The next attempt goes to the next upstream in the turn order that has an open connection, with no
backoff. If no such upstream exists, the resolution returns `NoSocketsLeft`, as today. This move
counts as an attempt, so the retry bound stays the same.

### Errors and metrics

`UpstreamError` gains `Handshake`, `Certificate`, `ConnectionLost`, `Busy`, `Down`, `Protocol`
and `Http { status }`. `Protocol` is a DoQ protocol error. Each has a stable `label()`, which
`dns_upstream_failures_total` already carries as `reason`. `UnsupportedProtocol` goes, because
every protocol is supported, and `NoTransport` takes its place for a client built without the
encrypted transports.

Each error also decides the latency sample. Today `Resolution::resolve` records a sample only for
`TimedOut` and `EdnsRefused`, and `UpstreamHealth::choose` puts an upstream with no sample first.
An upstream with a bad certificate then gets no sample, and it starts every resolution. So
`Handshake`, `Certificate`, `ConnectionLost`, `Down`, `Protocol` and `Http` each record a sample
at the timeout value. `Busy` and `NoSocketsLeft` are shortages on this machine, and they record no
sample. An upstream that recovers wins its place back through the explore share.

The first certificate failure of a key after a success logs a warning. It names the entry and the
kind of the refusal, such as `the name does not match`, and never the text of rustls, which holds
the names that the certificate presents (`11-console-parity/04-logs-and-stats.md`, task 8s). A
QUIC upstream gives the kind of the alert that this client sent. The next failures of the same key log at debug, so a broken upstream writes one
warning and not one per query.

Two new metrics:

- `dns_upstream_connections_open`, a gauge, with a `protocol` label.
- `dns_upstream_handshakes_total`, a counter, with `protocol` and `resumed` labels. rustls tells
  which kind of handshake ran through `handshake_kind()`. `quinn` does not pass that on, so a DoQ
  handshake counts with `resumed="unknown"`.

The `protocol` label of the existing upstream metrics now also reads `tls`, `https` and `quic`.

### What this file does not do

- Encrypted queries to authoritative servers in the recursive mode. Nothing in this phase does that.
- Discovery of the designated resolver of an upstream. Feature 08 serves this side of it.
- A built-in list of operators to pick from. The manual holds the table above.

## Tasks

- [x] `tadoru_core::Forwarder` and `EncryptedForwarder`, with tests that each constructor holds
      its invariants. The constructor refuses port 53 for `Tls` and `Quic`. It also refuses port 0,
      no address, more than 8, and one address twice. The name and the path are newtypes with
      private fields: `PeerName::parse` reads a host name in lower case, in its ASCII form, or an
      IP address, and `UrlPath::parse` holds an HTTPS path to `/` first and no query. So no caller
      builds an entry that breaks a rule.
- [x] `config` reads the encrypted forms of `forwarders`, with a test for each of the eight
      refusals. `tls://dns.example.net:53` and `quic://dns.example.net:53` are refused, and
      `https://dns.example.net:53/dns-query` is not. `Resolving::Forward` holds `Vec<Forwarder>`.
      A test holds that every plain entry of phase 02 reads as before. An entry writes back in the
      form of the file, with the port only where it is not the transport's own, so a revision
      round-trips. The check against this machine covers each address of an encrypted entry, on
      its own port. No encrypted transport exists yet, so the preflight of the binary refuses an
      encrypted entry. The `build_forwarding` task lifts that refusal, once the transports answer.
- [x] `[[forward]]` refuses an encrypted entry in `to`, with a test. The message names the entry
      and its scheme, and says to write a plain address or move the entry to `forwarders`.
- [x] The check that no forwarder points at this machine compares against `tls_listen` as well
      (needs `tls_listen` from file 01). An encrypted forwarder meets `listen` and the listener of
      its own transport: TLS meets `tls_listen`, HTTPS meets `https_listen` over TCP, and QUIC meets
      `quic_listen`. Aimed there, it is the same loop. Aimed at the listener of another transport,
      it gets no answer, so it stays. A plain forwarder, `[[forward]]` and the root hints meet
      `listen` alone, because an encrypted listener does not answer them.
- [x] `resolver::Upstream` gets private fields, the constructors `tls`, `https` and `quic`, and a
      parsed server name. `is_supported` answers true for all five arms, and
      `only_the_plain_protocols_are_supported_yet` becomes a test that each arm is supported. The
      name is a `rustls::pki_types::ServerName<'static>`, on every address of the upstream, and an
      HTTPS address carries its path as an `tadoru_core::UrlPath`, so the path rule holds here too. Until the transports land, the client still answers
      `unsupported_protocol` for an encrypted arm, at its dispatch on the protocol. A test-only
      `Upstream::tcp` replaces the struct literals the tests used. The task of the errors later
      removed `is_supported` and turned `unsupported_protocol` into `no_transport`.
- [x] `tadoru/src/trust_store.rs` loads the trust store and builds `TlsClients`. A test holds the
      refusal of an empty store, with an empty store passed in. `resolver::TlsClients` builds the
      three clients of the table from the roots, so the TLS choices sit beside the transports, and
      the binary reads the store once at start. The refusal runs in the preflight of the server and
      of the command line, beside `node_refusals`. While the preflight refuses every encrypted
      entry, that refusal comes first, and the one of the store takes over once the transports
      land.
- [x] `connections.rs`: the slots, the shared connect, the 5 second connect limit, `Down` for 5
      seconds, and the idle close at 30 seconds. Tests run under `tokio::time::pause`. A test
      pauses a handshake, changes the outbound rules, then ends the handshake, and the socket
      closes. A test holds that `NoSocketsLeft` never marks a key `Down`. `Pool::sweep` closes an
      idle connection, and the task of the client that calls it on a timer comes with `dot.rs`,
      the first transport. Until then the module allows dead code outside its tests.
- [x] `dot.rs`, with a test server from `rcgen` and `tokio-rustls` on loopback. Ten queries on one
      connection, the first slow, get ten answers. A second connection resumes, and
      `dns_upstream_handshakes_total` counts `resumed`. A certificate for another name fails with
      `Certificate`. A server that closes an idle connection costs no failed query. `Dot::ask`
      takes the bytes of a query and answers the bytes of the answer with the ID it went out
      with, so the client task reads the answer with the checks of a TCP answer. `Dot::new`
      starts the task that sweeps the pool every 5 seconds. `UpstreamError` gains `Handshake`,
      `Certificate`, `ConnectionLost`, `Busy` and `Down` here, because the transport returns them.
      The written and abandoned entries of the next task came here too, with a test that a
      written query keeps its ID until its late answer, because a freed ID let a late answer reach
      a newer query with the same question. The drain at 16 and the write limit stay with it.
- [x] `dot.rs` rules for a query that stops waiting, each with a test under
      `tokio::time::pause`. A timeout frees a queued ID and sends nothing. A drop in the middle of
      a write leaves the next frame whole. 16 abandoned entries drain the
      connection. A blocked writer with 99 cancelled queued frames frees their IDs, and a new query
      gets an entry. A write past `upstream_timeout_ms` closes the connection. A test runs the
      client over `tokio::io::duplex` with a small buffer and a peer that stops reading.
      `write_all` returns, `flush` blocks, no frame follows, and the connection closes at the
      deadline. The connection takes any stream, so the tests run it over `tokio::io::duplex`.
      Each frame carries the write limit of its query, because the pool outlives a revision that
      changes it. A query that finds its connection closed or draining sent nothing, so it moves
      to a new connection once, apart from the one resend.
- [x] `client.rs` sends no case-randomized name and no plain TCP escalation to an encrypted
      upstream. A test holds that a case mismatch over TLS sends nothing over plain TCP.
      `UpstreamClient::with_encrypted` takes `resolver::Encrypted`, the value of the run that
      holds the transports and their connections. A client without it still answers
      `unsupported_protocol` for an encrypted upstream, until `build_forwarding` hands it one. That
      error is `no_transport` since the task of the errors.
      `UpstreamProtocol::is_encrypted` decides the case, and a TCP answer and a TLS answer share
      one reader.
- [x] `doh.rs`: POST, ID 0, the headers, the status and type checks, the `Age` adjustment, and the
      body limit. A test server from `hyper` with HTTP/2 answers each case. A 500 fails with
      `Http { status: 500 }`. A TLS test server that selects no ALPN, and one that selects
      `http/1.1`, fail with `Handshake`, and neither receives an HTTP octet. A 2xx of another
      media type fails with `Http` too, and a media type with a parameter counts. A body past
      65535 octets fails with `Unparsable`. The resend rules of DoT hold for DoH, with a test
      for a server that closes with a GOAWAY and one that drops the connection at the next
      request. `Encrypted` carries the DoH transport, and `UpstreamError` gains `Http` here.
- [x] `doq.rs` (needs `quinn` in the workspace from file 03): one stream per query, ID 0, FIN after
      the query. A test runs against a `quinn` server on loopback. Tests hold the protocol errors:
      octets after the answer, FIN before a full answer, a nonzero ID, and a stream that the
      server opens. A cancellation during the send of the query sends STOP_SENDING and
      RESET_STREAM with `DOQ_REQUEST_CANCELLED`. A UDP relay on loopback holds back the
      acknowledgments of the server, and a cancellation after `finish` then sends both signals. A
      cancellation after the peer acknowledges the FIN sends STOP_SENDING, ignores
      `ClosedStream`, and the connection then serves another query.
      The client grants the server no stream, so `quinn` on the server never opens one: the test
      holds that the open of the server does not complete, and the query is answered. The first
      connection of an address family binds its endpoint under the outbound rules, and a connect
      binds a new one where the old one no longer fits them. `TlsClients`
      checks the DoQ client in the form `quinn` takes, so `Encrypted::new` cannot fail on it.
      `quinn` reports a refused certificate as a TLS alert, which becomes `Certificate`.
      `UpstreamError` gains `Protocol` here. Each of the two resend paths has a test.
- [x] The EDNS guards for encrypted protocols. With validation off, a FORMERR without an OPT record
      from a DoT upstream gets no retry without EDNS. A later visit to the same address in one
      resolution still carries the OPT record. That attempt charges one transmission, not two.
      The test makes four attempts possible against one address, and the address gets three
      queries, each with the OPT record. A mutation of each of the three guards fails it.
- [x] The socket budget counts open connections, and it is one value for the run. A test with a
      budget of one refuses the second connect. A second test keeps a connection open across a
      revision and refuses a new connect after it. `resolver::SocketBudget` is the public value,
      in `budget.rs`, and `UpstreamClient::with_budget` shares it. Its permit owns a handle of the
      budget. `Budgeted` holds the permit of a DoT or DoH connection beside its stream and drops
      the stream first, with a unit test. A DoQ endpoint holds one permit, with a test, until
      `BudgetSocket` moves it onto the socket. The test of a rules change during an active DoT
      query moved to the task of the drain, and the two tests of a retired DoQ endpoint moved to
      the task of `BudgetSocket`, because each needs the code of that task.
- [x] `BudgetSocket` in `doq.rs` holds the permit and wraps the UDP socket of the endpoint, through
      `Endpoint::new_with_abstract_socket`. Its drop closes the socket, then drops the permit. A
      unit test drops it, then holds that the old local address binds and the permit is back. A
      test with a budget of one retires a DoQ endpoint with an active query. The permit comes
      back only after the socket closed: a UDP bind to the old local address then succeeds. A
      second DoQ test keeps a clone of a `Connection` past `wait_idle`. The permit stays out
      until that clone drops, and then the bind succeeds.
      Each poller that `quinn` asks the socket for holds a handle of the wrapper too, and the unit
      test holds it. An endpoint that no longer fits the rules retires at the next connect of its
      family, before that connect asks for a place. The tests confirm the reading of `quinn` on
      0.11.12: a kept `Connection` holds the socket open past `wait_idle`.
- [x] `Resolution::resolve` moves past `NoSocketsLeft` to an upstream with an open connection. A
      test with a budget of one holds an open connection to upstream B and chooses upstream A
      first, and B answers.
      `UpstreamClient::is_connected` asks the pool of the protocol, and every transport makes its
      pool key with `Key::of`, so the check and the query name the same slot. The move uses the
      address of the same turn, and it skips the backoff, because the attempt that found no
      socket asked nobody.
- [x] `build_forwarding` turns each `Forwarder` into one `Upstream` per address, and the pool
      survives a revision. A test holds that a revision with the same entry reuses the open
      connection. A test with a slow primary and a fast secondary holds that the secondary gets
      the first attempt. A test with 8 addresses holds that the retry reaches the eighth.
      `Walking` holds the `Encrypted` and the `SocketBudget` of the run, beside the other values
      that a revision keeps, and the clients of forwarding and of the walk both spend that one
      budget. Each revision puts its outbound rules on the pools for the next connect. The preflight
      no longer refuses an encrypted entry, so the refusal of an empty trust store takes over. The
      binary tests hold the upstreams of an entry and the shared connections. The latency choice
      and the eighth address are held in `resolution.rs`, against DoT test servers.
- [x] A revision that changes `outbound_addresses` or puts the local port of an open connection
      in `exclude_ports` drains that connection. Tests hold it for DoT and for the DoQ
      endpoint, and the next query uses an allowed source. A test with a budget of one changes
      the outbound rules during an active DoT query, and the replacement connects once that
      query ends.
      `Pool::set_rules` answers the open connections that break the new rules and forgets them,
      so no new query reaches them. Each closes when the last query on it drops its handle,
      which is the drain of every transport. An endpoint that breaks them retires at once, and
      the retire waits for its connections to end before it closes the endpoint.
- [x] `UpstreamHealth::choose` keeps an explore counter of its own. A test with 16 measured
      upstreams holds that each of the 15 that are not the fastest gets fresh samples. A starved
      upstream that turns fast wins first place.
      Both tests fail under the old rule, where upstreams 11 to 15 never got a turn.
- [x] Each peer error records a sample at the timeout value. A test with a primary that fails
      with `Certificate` and a healthy secondary holds that the secondary goes first after one
      resolution. The primary wins back first place once it is fixed and `Down` ends.
      The test server switches its certificate from another name to the right one, through a
      certificate resolver, so the primary is fixed at the same address.
- [x] The resend after `ConnectionLost` counts against `MAX_TRANSMISSIONS`. A test loses pooled
      connections again and again, and the fourth send to one address never leaves.
      Each transport counts a query in `Sends` when it leaves, so `Exchange::queries` counts the
      resend, and an attempt that sent nothing still charges one. `Resolution` allows the resend
      only where the address has two sends left. Two scripted tests hold the two rules. Later the
      allowance of `02-forwarder-and-cache/01-upstream-client.md` took the place of
      `MAX_TRANSMISSIONS` and of `with_resend`, and the two tests stand.
- [x] The end of `UnsupportedProtocol`, the warning rule, and `dns_upstream_connections_open`.
      The other errors and `dns_upstream_handshakes_total` came with `dot.rs`, `Http` with
      `doh.rs`, and `Protocol` with `doq.rs`.
      `UnsupportedProtocol` becomes `NoTransport`, for a client built without the encrypted
      transports, which only a caller of the library meets. `is_supported` goes, because it
      answered true for every arm. The pool keeps the keys that warned since their last connect
      that succeeded, and the gauge counts each connection from its handshake until its last
      handle drops.
- [x] The `resolver` description and the crate map of `docs/00-project/01-architecture.md` name the
      encrypted transports.
      The architecture gains a rule: `resolver` holds the client side of the encrypted transports
      and `server` the listener side, and neither depends on the other.
- [x] `manual/configuration.md`: the entry for `forwarders` gives the three forms, the eight
      refusals and the rule against mixed lists. `manual/encrypted-dns.md` gains a part on encrypted
      forwarders: the operator table, a private root in the trust store, and the plain path of
      `[[forward]]`. `manual/troubleshooting.md` gains the certificate failure and the empty trust
      store.
      The table of `[[forward]]` refusals gains the encrypted destination, and the old sentence
      that `forwarders` refuses the encrypted endpoints goes.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9250 records the client part in the file that owns
      its row, `03-doq.md`. It stays `partial` until phase 12 carries zone transfers. RFC 8484
      records the client part in the file that owns its row, `02-doh.md`, and moves to `done` with
      it, because the server part is complete there. RFC 8310 gains a row, at `partial`, and this
      file owns it. The part on fallback lists what landed, the extension and the parts that did
      not. RFC 7250 gains a row at `planned`. RFC 7858 records the client part in the file that
      owns its row, `01-dot.md`, and moves to `done` with it, because the server part is complete
      there.
      This file owns RFC 8310, at `partial`: "No fallback to plain text" lists the parts that
      landed, the extension for an IP address, and the parts that did not. RFC 7250 sits at
      `planned` in the table of the other RFCs, beside RFC 7301.
- [x] The live check: each cell of the operator table answers `example.com A` from a running
      server. The query log shows the answer, and the upstream metrics show the protocol.
      Run 2026-10-03 from a home connection, one server per cell, on the build of commit
      `da151f5`. All nine cells answered `example.com A` with two addresses. Each query log row
      reads NOERROR, `forwarded`, and DNSSEC `secure`, so validation works through every
      encrypted upstream. `dns_upstream_answers_total` counted each answer under the protocol of
      its cell, `tls`, `https` or `quic`, and `dns_upstream_failures_total` counted nothing. The
      `upstream` column of the query log stays empty, as `manual/query-log.md` already says.
- [x] Encrypted destinations in `[[forward]]`. `09-authoritative-zones/07-zone-types.md` made
      `tadoru_core::Forward` hold `Forwarder` values (ADR-072).
- [ ] The live check of a `[[forward]]` with a `tls://` destination: a suffix answers through a DoT
      resolver, and its query log rows read `forwarded` (needs a resolver of a private zone that
      speaks DoT).

## Testing

**Unit and integration, in `cargo test`.**

- Each encrypted form parses into the right `Forwarder`, and each refusal names its entry.
- A mixed list of plain and encrypted entries is refused.
- A query over each protocol to a loopback test server gets the same answer as over UDP.
- Ten queries on one DoT connection, the first slow, get ten answers in the order they finish.
- Two queries in flight on one DoT connection carry two different IDs. DoH and DoQ queries carry 0.
- A second DoT connection to the same key resumes the session.
- A certificate for another name fails with `Certificate`, and no byte goes out in plain text.
- A connect failure marks the key `Down`, and the next query fails at once with `Down`.
- A server that closes an idle connection costs the next query nothing.
- A DoH answer with status 500 or with another content type fails the attempt.
- An `Age` of 100 on an answer with a time to live of 300 reaches the cache as 200.
- A revision that keeps an entry keeps its connection, and `dns_upstream_connections_open` stays 1.
- A revision that excludes the local port of an open connection drains it.
- A DoT query that times out after its write keeps its ID until the late answer arrives.
- A handshake that ends after a revision changed the outbound rules does not open.
- A primary with a bad certificate does not start every resolution.
- 16 upstreams each get explore turns.
- A DoQ answer with octets after the message closes the connection with `DOQ_PROTOCOL_ERROR`.
- A DoH server that selects no ALPN receives no HTTP octet.
- `tls://dns.example.net:53` is refused.

**Live, against a running server.** Write one cell of the operator table as the only forwarder.
Then ask for a name that is not in the cache.

```bash
dig @127.0.0.1 -p 5300 example.com A
sudo tcpdump -n -i any port 53 and not host 127.0.0.1
```

The `dig` gets an answer, and `tcpdump` shows no query to the upstream. The metric
`dns_upstream_queries_total` counts the query under the protocol of the cell.

## References

- [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) - DNS over TLS. Section 3.3 is the
  match by ID, section 3.4 the reuse and the resumption.
- [RFC 8310](https://datatracker.ietf.org/doc/html/rfc8310) - Usage Profiles for DNS over TLS and
  DNS over DTLS. Section 5 is the Strict and the Opportunistic profile, section 6.6 the
  authentication in the Strict profile.
- [RFC 7250](https://datatracker.ietf.org/doc/html/rfc7250) - Raw public keys in TLS.
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) - DNS Queries over HTTPS.
- [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) - DNS over Dedicated QUIC Connections.
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) - DNS Transport over TCP. Section 6.2.1
  is the reuse, section 7 the order of answers.
- [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325) - Recommendations for Secure Use of
  TLS and DTLS (BCP 195).
- [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) - TLS 1.3. Section 8 is the replay of
  early data.
- [RFC 5077](https://datatracker.ietf.org/doc/html/rfc5077) - TLS session resumption.
- [RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301) - the ALPN extension of TLS.
- `02-forwarder-and-cache/01-upstream-client.md` - the `Upstream` type and the client this file
  extends.
- `02-forwarder-and-cache/05-latency-based-selection.md` - the retry and the latency table.
- `05-recursive-resolver/04-case-randomization.md` - the escalation that an encrypted upstream
  skips.
- `08-encrypted-transports/01-dot.md` - the server side of DoT, and the idle timeout of 30 seconds.
