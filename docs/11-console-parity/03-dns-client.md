# DNS Client

Tracked in [#564](https://github.com/bitcldr/tadoru/issues/564).

## What

This feature adds the DNS client of the console of the reference server, and `tadoru dig`.

- `POST /api/dns-client` asks one server one question, over UDP, TCP, DoT (DNS over TLS), DoH
  (DNS over HTTPS) or DoQ (DNS over QUIC). It answers with the message, the transport, the server,
  and the time of each attempt.
- Each record of the answer that a zone can hold comes with a line in the form that the record
  change of `POST /api/zones/{id}/records` reads. So the console puts an answer into a zone in one
  step, through the route of `09-authoritative-zones/07-zone-types.md` that exists.
- `tadoru dig` asks the same from the command line, in its own process. It needs no running
  server.
- The route has limits. Only an operator or an admin calls it. The whole server takes one query at
  a time, and 60 in any minute. It refuses loopback, link-local, multicast and broadcast
  addresses, apart from the DNS listeners of this server on loopback. It never shows the body of
  an HTTP reply, or the octets of a reply that does not read.
- The limits bound the route. They do not make it harmless. An operator can still scan the DNS
  ports of the private network slowly, within the rate, and the rule of the target cannot see
  where the network translates or routes an address. "What the limits do not do" says so.

A query of the DNS client is one question that a person asks of a server that they name. The
target is that server: an address, a port, and for an encrypted transport the name that its
certificate must hold. An attempt is one exchange over one transport. A query has one attempt, or
two where a UDP reply was cut short and the query asks again over TCP.

## Why

The DNS client page of the console waits for this feature. Its exit criterion in
`tadoru-console/docs/07-parity/00-phase.md` reads "The DNS client page asks a server over UDP,
TCP, DoT, DoH and DoQ". Its row in "Where each function goes" is "The DNS client, and an answer
into a zone", on the page Tools, DNS client. The row "A DNS client that asks any server over any
transport (11.03)" of `tadoru-console/docs/99-reference/server-requests.md` names the need. Gap E12
of `99-reference/admin-portal-gaps.md` asks for diagnostics, and names this file.

Without it:

- An operator who wants to know what a forwarder answers needs a shell and a tool that speaks the
  transport. Few machines have a client for DoQ.
- The console cannot show why a name answers what it answers at its source.
- A record that an operator wants to copy from another server into a zone is typed by hand.

This was feature 07 of phase 18, `07-dns-client.md`: "built-in DNS client API (resolve + import
responses to local zones), the `tadoru dig` subcommand". That file was never written. ADR-101
moved the feature here.

## Spec

The DNS client sends one query and reads one reply. The rules of each transport:

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4: the message. Section 4.1.1:
  a reply has QR set, the opcode of the query and its ID. Section 4.2.1: a datagram reply with TC
  (the bit that says the message was truncated) is cut short, and the client can ask again over
  TCP.
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) section 8: over TCP, each message has
  a length of two octets in front.
- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891): the OPT record, its payload size, the
  DO bit, and the extended response code.
- [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858) section 3.1: DoT on port 853.
  [RFC 8310](https://datatracker.ietf.org/doc/html/rfc8310) section 5: the strict profile, which
  checks the certificate against the name of the server (review DC-A-020).
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) sections 4.1 and 6: DoH sends the
  message with `POST` as `application/dns-message`, and the reply has that type. Section 4.1 asks
  for an ID of 0.
- [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) sections 4.1.1 and 4.2.1: DoQ on port
  853, with the ALPN (Application-Layer Protocol Negotiation) `doq`. Each query has one stream, a
  length of two octets in front of the message, and an ID that must be 0.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914): Extended DNS Errors, which the answer
  shows with their code and their text.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5: the generic form of a type
  that a zone file does not write in its own form, `\# <length> <hex>`.
- [RFC 6052](https://datatracker.ietf.org/doc/html/rfc6052) section 2: NAT64 (the translation of
  IPv6 to IPv4). Its well-known prefix `64:ff9b::/96` holds an IPv4 address in its last 32 bits.
  Section 2.2 places the IPv4 address by the length of the prefix, from 32 to 96 bits, and skips
  bits 64 to 71 (review DC-A-002).
- [RFC 8215](https://datatracker.ietf.org/doc/html/rfc8215): the prefix `64:ff9b:1::/48` for
  local use, inside which a network chooses any length of RFC 6052.
- [RFC 3056](https://datatracker.ietf.org/doc/html/rfc3056) section 2: 6to4, `2002::/16`, with an
  IPv4 address in bits 16 to 47. [RFC 4291](https://datatracker.ietf.org/doc/html/rfc4291) section
  2.5.5: the compatible form `::a.b.c.d` and the mapped form `::ffff:a.b.c.d`.
  [RFC 2765](https://datatracker.ietf.org/doc/html/rfc2765) section 2.1: the translated form
  `::ffff:0:a.b.c.d`. RFC 6145 replaced RFC 2765, and it and RFC 7915 after it no longer define
  the form (review A338-006).
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457): each refusal is a problem with a
  stable rule token.

No RFC defines a DNS client of a management API.

## Design

Crates: `core` for the form of a target, which `config` and this feature share. `core` also holds
the rule of the target, which `resolver` and the binary run (`tadoru_core::destination`), and the
question and the bounds of a query (`tadoru_core::client_query`, task 5a). Of these, `api` reads
`ClientTarget`, `ClientQuestion`, `PayloadSize` and `AttemptTime` alone (review A338-007).
`resolver` for the query, over each transport. `zone` for the line of a record that a zone reads.
`api` for the route, its checks, its admission and the shape of its answer. `tadoru` for the task
that answers the route, the resolution of a host name, the log line, the metric and `tadoru dig`.

`api` does not depend on `resolver` or on `pipeline` (`00-project/01-architecture.md`). So the
route sends its query over a channel to a task of the binary. The cache routes and the search of
the blocking lists do the same (`06-advanced-cache/04-cache-api.md`).

Names. The route is `/api/dns-client`, the name of the console page. In code,
`tadoru_core::ClientTarget` is the target as the request writes it, and
`tadoru_core::destination::client_allowed` is its rule. `resolver::dns_client` holds four types:
`ClientQuery`, the checked question and target. `Gate`, the rule that `ask` applies. `Attempt`, one
exchange. `ClientReply`, what the attempts gave. `api` holds `DnsClientControl` for the channel and
its admission, and the schemas `DnsClientQuery` and `DnsClientReply`. The names stay apart from
`pipeline::Lookup`, the internal lookup of the server, and from the probe of the DNS-01 wait.

### The request

`POST /api/dns-client` takes a JSON body of 16 KiB at most, the bound of the guard for a small
body:

```json
{
  "server": "https://cloudflare-dns.com/dns-query (1.1.1.1)",
  "transport": "https",
  "name": "www.example.com",
  "type": "AAAA",
  "class": "IN",
  "recursion": true,
  "checking_disabled": false,
  "dnssec": true,
  "edns": true,
  "payload_size": 1232,
  "tcp_after_truncation": true,
  "timeout_ms": 3000
}
```

| Field                  | Holds                                                                         | Default |
| ---------------------- | ----------------------------------------------------------------------------- | ------- |
| `server`               | The target, in the form of an entry of `forwarders`, or a host name (below)    | Required |
| `transport`            | `udp`, `tcp`, `tls`, `https`, `quic` or `h3`                                   | `udp`, or the scheme of `server` |
| `name`                 | The name, in ASCII. An internationalized name is sent as its A-label          | Required |
| `type`                 | A type by name or number                                                       | `A`     |
| `class`                | `IN` or `CH`                                                                   | `IN`    |
| `recursion`            | The RD bit                                                                     | `true`  |
| `checking_disabled`    | The CD bit                                                                     | `false` |
| `dnssec`               | The DO bit of the OPT record                                                   | `false` |
| `edns`                 | Whether the query carries an OPT record                                        | `true`  |
| `payload_size`         | The payload size of the OPT record, 512 to 4096                                | 1232 where `edns` is true |
| `tcp_after_truncation` | Whether a UDP reply with TC is asked again over TCP                            | `true`  |
| `timeout_ms`           | The time of one attempt, 100 to 5000 ms                                        | 3000    |

**The form of a target (reviews DC-P-010 and DC-A-003).** The text of a `forwarders` entry is read
today by a private function of `config/src/server.rs`. `core` holds its parts:
`EncryptedForwarder`, `Encryption`, `UrlPath` and the name of a certificate. Task 3 moves the reader
into `tadoru_core::Forwarder::parse(text) -> Result<Forwarder, ForwarderError>`, with no change of
behavior, and `config` calls it. That reader refuses an encrypted entry with no addresses, and a
plain entry is a socket address. So it cannot read a host name, and it does not change for one.

The target of the DNS client is a type of its own, beside it:

```rust
pub enum ClientTarget {
    /// A plain address and its port, which `Forwarder::parse` reads, asked over UDP or TCP. The
    /// fields of `PlainTarget` are private too.
    Plain(PlainTarget),
    /// An encrypted entry that `Forwarder::parse` reads, with its addresses.
    Encrypted(EncryptedForwarder),
    /// A host name that waits for its lookup: the name, the port, and the transport with the
    /// DoH path. The fields are private, and `parse` is the one way to make one.
    Named(NamedTarget),
}

pub enum ClientTransport { Plain(PlainTransport), Encrypted(Encryption) }
```

From 11.05 task 17 to task 21, the types `ClientEntry` and `ClientEncryption` held no HTTP/3
(decision 659). Since task 21 the DNS client asks over HTTP/3, and since task 27 the two types are
gone: a target holds `EncryptedForwarder` and `Encryption`, whose `transport` is total.
`ClientTarget::parse` takes `h3://` in both forms and `tcp://` with a host name, which is asked
over TCP alone.

Task 4a built this shape in place of `Entry(Forwarder)` and a `Named` with an `Option<UrlPath>`.
`Forwarder::Plain` does not hold the transport, and a plain address can be asked over UDP or TCP.
The path lives in `Encryption::Https`, so an `https` target with no path, or a `tls` target with
one, cannot be built. A refusal is a `ClientTargetError`. It holds a `ForwarderError` for each
rule that a target shares with an entry, so those keep their words, and its own variants for the
rest.

`ClientTarget::parse(text, transport)` reads `Forwarder::parse` first. Where that fails because the
text names no address, it reads a host name: `dns.google`, `dns.google:5353`, `tcp://dns.google`,
`tls://dns.google`, `https://dns.google/dns-query`, `quic://dns.google:8853` or
`h3://dns.google/dns-query`. The route and `tadoru dig` call it, so the two read one syntax. The
parts keep their rules:

- The default port is 53 for `udp` and `tcp`, 853 for `tls` and `quic`, and 443 for `https` and
  `h3`.
- A TLS or QUIC target on port 53 is refused, as RFC 7858 and RFC 9250 keep that port for plain
  DNS. A plain target takes a port from 1 to 65535.
- A host name follows the rule of the name of a certificate, so `resolver.123` is refused.
- An `https` or `h3` target needs its path. A `tls` or `quic` target refuses one.
- A path can hold parentheses, so `https://dns.example/dns-query(v1)` is a host name with that
  path. `Forwarder::parse` reads the last parenthesis as the list of addresses. Where that list
  holds no address and the text has no space, the text is read again as a host name. A list that
  is not closed, or that names an address, keeps its refusal (review CT-C-002).
- A name under `onion` is refused in every form, with addresses or without, on the name in lower
  case with no final dot. Such a name is reached through Tor alone, and the DNS client goes direct
  (ADR-346, Zeus decision 378). Task 4a adds this refusal, which task 14 of `08-outbound-proxy.md`
  named, because the DNS client can be reached before that task lands.

The checks, each a `422` that names its field in `setting`:

- `server` reads through `ClientTarget::parse`. It is an address with a port or without one,
  `tcp://` and an address, or `tls://`, `https://`, `quic://` or `h3://` with the name of the
  certificate and the addresses in parentheses. It can also be a host name with no addresses, alone
  or after a scheme, `tcp://` included (decision 4, 11.05 task 21).
- `transport` agrees with `server`. An entry with a scheme takes that transport, so `transport` is
  absent or the same word. A plain address takes `udp` or `tcp`. An `https` or `h3` entry needs its
  path.
- An entry names one to eight addresses. The query goes to the first that the rule of the target
  takes, and the answer names it.
- `name` reads as a name (`dns_proto::Name`), 255 octets at most in its wire form.
- `type` is refused where it is `AXFR`, `IXFR`, `OPT`, `TKEY`, `TSIG`, `MAILA` or `MAILB`. A zone
  transfer is several messages, and the others are not a question. `ANY` is a question.
- `class` is `IN` or `CH`. `CH` serves the questions of a server about itself, such as
  `id.server` TXT.
- `dnssec` with `edns` false is refused, because the DO bit lives in the OPT record. So is an
  explicit `payload_size` with `edns` false. An absent `payload_size` with `edns` false is no
  refusal: the query has no OPT record (review DC-P-015).
- An unknown field is refused, as on every body of the API (`deny_unknown_fields`).

The body is the question and the target alone. A caller never sends the octets of a message, so
the route never carries a message that it did not build. The opcode is QUERY. The ID is random
for UDP, TCP and DoT, and 0 for DoH and DoQ. The name keeps the case that the caller wrote.

### Who can ask

`operator` or `admin`, through `writer` (decision 1, Zeus decision 270). A viewer is refused with
`403`. A session sends `x-csrf-token`, as on every route that is not a read. The kernel's word on
the socket does not prove a caller here, because no command uses the route (ADR-093 point 2). So
the row of the guard needs a credential on the socket too (review DC-P-014). `tadoru dig` asks in
its own process (decision 2). `manual/accounts.md` adds the DNS client to what an operator can do
(review DC-A-012).

This is a new power of an operator, and not the same as one that the operator has (review of
question 1). The checks of `forwarders` refuse three things: the wildcard address, port 0, and a
listener of this node, by its address and its port (`config/src/check.rs`, `destination`, and
`config/src/cross_file.rs`). So `forwarders = ["127.0.0.1:22"]` passes them today (review
DC-A-009). But an entry serves every query of the clients, and the operator reads no reply of it.
The route lets a person choose the target for each question, and read each reply at once. That is
the power of a diagnostic tool, bounded below. A viewer does not get it.

### The rule of the target

The rule holds each attempt, not only the request (review DC-P-003). It is pure, and it lives in
`tadoru_core::destination`, so `resolver`, `api` and the binary read one rule (review DC-A-001).
`destination::client_allowed(address, port, transport, listeners, nat64) -> Result<(), Refusal>`
holds it (decision 3, Zeus decision 271). Its five steps:

1. The address is canonical first: an IPv4 address in its mapped IPv6 form is the IPv4 address,
   as `sendable` reads it.
2. A form of translation holds an IPv4 address, and the IPv4 address meets the rule (reviews
   DC-P-001 and DC-A-002). The rule reads the IPv4 address with the logic of RFC 6052 section 2.2
   that `tadoru_core::Rebinding` uses (`rebinding.rs`, `embedded_ipv4`). Task 4b makes that logic
   a public helper of `destination`, which `Rebinding` then calls, so the two never differ. The
   forms:
   - the well-known prefix `64:ff9b::/96`
   - each prefix of `rebind_nat64` of the snapshot that runs, at its own length
   - inside `64:ff9b:1::/48`, a network chooses its length (review DC-C-001, decision 12). The rule
     reads the four layouts of RFC 6052 whose prefix fits inside the /48: 48, 56, 64 and 96 bits.
     The layouts of 32 and 40 bits are left out. They put the `1` of the prefix into the IPv4
     address, so they read `0.1.x.x` for every address. The address is refused where any of the four
     layouts gives an IPv4 address that the rule refuses. A `rebind_nat64` prefix that covers the
     address decides its layout instead, so the rule then reads that layout alone.
   - the translated form `::ffff:0:a.b.c.d`, the compatible form `::a.b.c.d`, and 6to4
     `2002::/16`. The compatible form leaves out `::` and `::1`, as
     `dns_proto::ip_net::embeds_ipv4_address` does, so `::1` stays the IPv6 loopback (review
     DC-A-005).
   So `64:ff9b::a9fe:a9fe` and `64:ff9b:1:a9fe:a9:fe00:808:808`, which a translator sends to
   `169.254.169.254`, are refused.
3. The address passes `dns_proto::ip_net::sendable`. That refuses unspecified and the rest of
   `0.0.0.0/8`, loopback, link-local (the metadata service of most clouds is at
   `169.254.169.254`), multicast, and the IPv4 broadcast address. A private address passes.
4. One exception, for loopback alone. A loopback address passes where a DNS listener of this
   server is bound there, at that port, for the transport of the attempt. `listeners` is a list of
   `tadoru_core::destination::DnsListener`, each an address, a port and a transport (review
   DC-C-002). It is the list of the listeners that the binary holds bound now, not the text of
   `node.toml`. The binary's own `Listeners` stays private to the binary: its listener reconciler
   publishes the descriptors on a `tokio::sync::watch` channel after each bind and each close. A
   listener of the wildcard address `0.0.0.0` counts as `127.0.0.1`, and one of `::` as `::1`. No
   other address that the rule refuses passes because a listener names it.
5. Each attempt meets the rule for its own transport. A UDP attempt that passes on a listener of
   UDP alone does not make the TCP attempt after TC pass. Where the TCP attempt is refused, the
   reply holds the UDP attempt, and the TCP attempt with the outcome `refused` and the rule.

`sendable` itself does not change. The recursive walk and the configuration keep their rule, and
the DNS client adds steps 2, 4 and 5 around it.

As built in task 4b, a refusal is a `destination::Refusal`: the address itself, with what it is
(`Unsendable`, such as `link-local`), or the form of translation, the IPv4 address that it holds
and what that address is. `Unsendable::of` takes its verdict from `sendable` and only names it,
so the two cannot differ. A `DnsListener` is a socket address and a `tadoru_core::Transport`. A
prefix of `rebind_nat64` whose length RFC 6052 does not allow cannot be read, so every address
inside it is refused, and the rule fails closed (Zeus decision 378, review CT-A-009). The
configuration refuses such a prefix, so only a value that walked past it meets this.

Task 4b lands the pure rule in `core`, with the forms of RFC 6052, RFC 8215, RFC 4291 (the
compatible form), RFC 2765 (the translated form) and RFC 3056 (6to4). The rule reads the IPv4
address that each form holds, and nothing else of those RFCs. The gate of each attempt, which runs
the rule, comes with tasks 5 to 10, and the route with task 16.

**Where the rule runs (review DC-A-001, decision 8).** `api` has no set of the bound listeners.
Only the binary holds them (`tadoru/src/listeners.rs`). So the binary runs the rule:

- The task runs the rule on the addresses that the request names, before any packet and before
  any lookup. Where no address passes, the task answers `Refused` with each address and its rule.
  The handler answers `422 target-refused`, and the window is not charged. The task writes the log
  line of the refusal.
- `ask` runs the rule again before each socket opens, through its `Gate` (below), so the retry over
  TCP and a looked-up address meet it too.

The listener of an attempt. The rule reads the set of listeners as the attempt starts. A listener
that closes between the check and the connect frees its port, and another process of the machine
can bind it in that moment. The window is the time of one connect on loopback. The doc does not
claim more.

### Admission, time and size

**The admission (decision 5, Zeus decisions 272 and 278).** `DnsClientControl` sits in `ApiState`.
So one instance holds every account, every token and every listener of the API. These are the
socket, the TCP doors of `api_listen` and the console listener. It holds one permit, as
`SearchControl` does, and a window of 60 queries over the last 60 seconds (review DC-P-004). The
order (review DC-A-016):

1. The handler checks the body. A refusal of the checks charges nothing.
2. It takes the permit. A second query while one runs is `429 dns-client-busy` with
   `Retry-After: 1`, and charges nothing.
3. It looks at the window. A query past it is `429 dns-client-rate`, with `Retry-After` in seconds
   until the window has room. The permit goes back at once.
4. It sends the query, the permit and a handle of the window to the task. It waits one second for
   the task to decide (review CC-P-003). A task that does not decide by then gives
   `503 dns-client-unavailable`. The task charges nothing for an ask that it comes to after that
   second, and the permit goes back.
5. The task runs the rule of the target on the addresses of the request. Where none passes, it
   answers `Refused`, the handler answers `422 target-refused`, and the window is not charged.
6. Otherwise the task accepts. It charges the window itself, through the handle, before any lookup
   and any packet. So a query that the task accepts is charged, whether the handler waits or not.
   The permit serializes steps 3 to 6, so no other query charges the window between the look and
   the charge.

The burst is accepted. 60 quick queries in a row are taken, and the 61st is refused.

**The path of the permit (review DC-A-008, decision 518).** The permit travels inside the query to
the task. The permit of a search does the same (`api/src/search.rs`). The permit goes back when two
waits have both ended: the conversion of the reply, and the wait on the register of the sockets of
the query (`dns_client::Lingering::closed`). The handler and a cleanup task of the query hold the
permit in one `Arc`, so it drops when the later of the two ends. The task answers the handler at the
result of the query, with the octets of the reply. It does not wait for its sockets, because a socket
of DoQ can outlive its answer: quinn closes it only when the drain of its connection ends (RFC 9000
section 10.2). The handler moves its share into the blocking closure of the conversion. The cleanup
task keeps its share until no socket of the query is open. The handler can be gone, and then the
cleanup task alone holds the permit. So the permit covers the network work and the conversion, and
never goes back while a socket of the query is open.

The register counts the open sockets, so a wait on it that is cut loses nothing. The attempt adds
each socket to the register when the socket opens, before any wait, so a cancel of the query cannot
lose it.

**Each query is a task of its own.** The task of the binary that reads the channel spawns one task
for each query. `tadoru/src/search_route.rs` does the same for a search. So a panic fails that query
alone, which answers `503 dns-client-unavailable`, and the next query runs.

What one query costs, in three units:

| Unit          | One query                                                                       |
| ------------- | ------------------------------------------------------------------------------- |
| API requests  | One                                                                             |
| DNS queries   | One or two of the DNS client, and the lookups of a host name where `server` is one |
| Packets       | One datagram each way over UDP, more over TCP, and a handshake of several over TLS and QUIC |

The lookup of a host name goes through the resolver of this server, for AAAA and for A. A name that
is not in the cache can take the queries of one resolution for each, within the deadline below.
That is up to 64 for each type in the recursive mode, so up to 128 in all
(`05-recursive-resolver/01-iterative-resolution.md`, review DC-A-015).

**The deadline (reviews DC-P-006 and DC-A-016).** One absolute deadline holds every step of a query:
the lookup of a host name, each connect and handshake, each attempt and the retry over TCP. The
task accepts the query at step 6, and the deadline is 15 seconds after that moment. So the time of
the read of the accounts and of the body does not count in it. Each step takes the smaller of its
own allowance and the time left:

- the lookup of a host name: `timeout_ms` for AAAA and A together, which run at the same time. A
  timeout of the task wraps them, because `flatten_lookup` holds the deadline of the resolver and
  not one of the route.
- each attempt: `timeout_ms`, 5 seconds at most
- the retry over TCP: only where 100 ms are left at least. Otherwise its outcome is `timeout` with
  "no time was left"
- the network part, the lookup and the attempts, ends one second before the deadline. That second
  is kept for the conversion (review DC-C-003).

So a query does three steps of 5 seconds at most, inside 15 seconds. The task tells the handler
the absolute deadline as it accepts, and the handler converts by it. The route's budget has five
parts, 30 seconds in all, inside the 35 seconds of a request:

- 3 seconds for the read of the accounts (ADR-336)
- 10 seconds for the body
- one second for the task to decide (review CC-P-003)
- 15 seconds for the query
- one second of the wait for the task

The handler waits for the task until the deadline and one second more, then answers
`503 dns-client-unavailable`. The task ends the query at the deadline, whether the handler waits or
not.

**The size (reviews DC-P-007 and DC-P-008).**

- Over UDP, the task reads into a buffer of 4097 octets. A datagram of 4097 octets is longer than
  any reply of a payload of 4096. The task does not read its first 4096 octets as a message. It
  drops the datagram and counts it, as any datagram that does not answer (below).
- Over TCP and DoT, the length field gives the size, 65535 octets at most.
- Over DoQ, the length field of two octets comes first on the stream, and the stream holds 65537
  octets at most (`resolver/src/doq.rs`). A message past 65535 octets, or a length field that does
  not match the stream, is `malformed` (review DC-A-020).
- Over DoH, the body is read with a bound of 65535 octets and one more. A body past the bound is
  `malformed`, and the task never reads its prefix as a message.
- The conversion to JSON has its own bounds, because a message of 65535 octets with compressed
  names can write megabytes. The conversion stops past 4,096 records in all, or past 1 MiB of text
  in the names and the data that it writes. The reply then holds the header and the counts of each
  section, with the outcome `too-large`, and no record.
- The conversion runs on a blocking thread, by the deadline, under the permit (review DC-C-003):
  - Where the deadline is past before the closure starts, the closure does nothing but drop the
    permit. The handler then sets a flag that the closure reads first, so queued work that nobody
    waits for never runs.
  - The running conversion reads the deadline after each 256 records. Where it is past, the
    conversion stops.
  - In both cases the answer is `200` with the outcome `timeout` of the query, the attempts with
    their own outcomes and times, no `message`, and the problem "no time was left to convert the
    reply".

### The query

`resolver::dns_client::ask(query: &ClientQuery, gate: Gate<'_>, transports: &Transports, lingering:
&Lingering, deadline) -> ClientReply` sends the question and reads the reply (decision 6). `lingering`
is the register of decision 518, which the attempt over DoQ needs. It reuses the parts of the
forwarder code that send and receive, and none of its pools or its retries.

**The gate (review DC-A-004).** `ask` checks `gate` before each socket opens, the retry over TCP
included:

```rust
pub enum Gate<'a> {
    /// The rule of the route: the reader of the bound DNS listeners, and the prefixes of
    /// `rebind_nat64` of the snapshot that accepted the query.
    Route { listeners: &'a watch::Receiver<Arc<[DnsListener]>>, nat64: &'a [IpNet] },
    /// No rule: `tadoru dig`, which speaks for the person who runs it.
    Local,
}
```

The task of the binary passes `Gate::Route`, and `tadoru dig` passes `Gate::Local`. Before each
socket opens, `Gate::Route` reads the list that the reader holds at that moment. A listener can
close between the UDP attempt and the retry over TCP. After the reconciler publishes its close, it
no longer makes the retry pass (review DC-C-002).

**What it does not take from a forwarder.** No case randomisation, so the reply shows the case of
the caller. `case::read_reply` is not used, because it writes the case of the query over the names
of the reply (review DC-P-009). No retry without the OPT record after a `FORMERR`. No second
address. No pool of connections. The person sees what the server answered.

**The retry over TCP.** A UDP reply can have TC set, where `tcp_after_truncation` is true. The query
then asks again over TCP, to the same address and port, after the rule of the target for TCP. The
reply holds both attempts. Where the TCP attempt fails, `message` is the UDP reply with TC set, and
the TCP attempt holds its outcome.

**One connection for each attempt (review DC-P-005).** Each pool of `Dot`, `Doh` and
`Doq` starts a connect in a task of its own. That task has the five seconds of `CONNECT_LIMIT`
(`connections.rs`, `Pool::get`). The pools keep the connection. The DNS client cannot use them: an
attempt of 100 ms ends and leaves the connect running. So each transport gains a function for one
exchange, with the parts of the pool that make and use a connection:

- The attempt owns its socket, its connection and the task that drives it. At its end, whatever the
  outcome, it closes the connection and ends the driver task. A QUIC endpoint closes with no wait
  for the drain past the deadline.
- Each socket takes its place in the `SocketBudget` of the server, as a forwarder socket does, and
  keeps it until the socket closes.
- No connection serves a second attempt or a second query. So the time of an attempt holds its
  handshake, and the reply says how much of it was the handshake.
- The task answers the handler at the result of the query. A cleanup task keeps the permit until
  every socket of the query is closed, as "The path of the permit" says. So the permit never goes
  back while a socket of the query is open.

**What a reply must be (reviews DC-P-009, DC-A-006 and DC-A-007).** A reply answers the attempt
where each of these holds:

- The length is within the bound of the transport: 4096 octets over UDP, and 65535 on a stream.
  The bound is checked before any octet is read.
- The ID is the ID of the query over UDP, TCP and DoT, and 0 over DoH and DoQ.
- QR is set, and the opcode is QUERY.
- The question count is 1, and the question is the one asked: the same type, the same class, and the
  same name, compared without case. The reply keeps the case that the server wrote. Over TCP, DoT,
  DoH and DoQ the count can also be 0, because the ID or the stream ties the reply to the query, as
  in a FORMERR with no question (decision 493). Over UDP such a reply is dropped, because only the
  question ties a datagram to its query.
- The message reads as a whole. The data of a record of a class other than IN is not read by its
  type. It is kept as octets, and the answer shows it in the generic form of RFC 3597, because RFC
  1035 section 4.1.3 makes the form of the data depend on the class too. So a CH A, which holds a
  name and 16 bits, is never read as an IPv4 address (decision 495). A record of a type that only a
  question has, such as ANY, is refused in every class (RFC 1035 section 3.2.3).
- Over DoQ, the reply carries no option of TCP keepalive (RFC 9250 sections 4.3.3 and 5.5.2). A
  reply with it breaks a rule, and the attempt gives up its connection.

The rules are checked in this order, and the first rule broken is the verdict. Any response code
answers, and so does TC: over UDP it leads to the retry over TCP, and over a stream the reply is
shown as the server sent it. The text of a broken rule names numbers and the words of the rule
alone, never a name or other text of the reply.

Over UDP, the socket is connected to the target, as the socket of a forwarder is
(`resolver/src/client.rs`). So the kernel drops most datagrams from another address or port before
the task reads them. One that came between the bind and the connect can still wait in the queue, so
the attempt reads the source of each datagram and ignores one from another address or port. Nothing
counts either (review DU-001). The connect also lets an ICMP refusal reach the attempt, which gives
`unreachable`. A datagram from the target that breaks a rule, the ID included, does not end
the attempt. It is dropped and counted in `dropped_datagrams`, and the attempt waits for its reply
until its deadline. An off-path sender who guesses the ID then loses the attempt nothing. Where the
attempt ends at its deadline, its `problem` names the last rule that a dropped datagram broke.

Over TCP, DoT, DoH and DoQ, the reply on the stream is the reply, and a reply that breaks a rule is
`malformed`.

**The outcomes of an attempt (review DC-P-015).**

| Outcome       | Means                                                                          |
| ------------- | ------------------------------------------------------------------------------ |
| `answered`    | A reply that answers the attempt came back, whatever its response code         |
| `timeout`     | Nothing that answers came back by the end of the attempt, or a part of a reply on a stream, or the attempt had no time left to begin (decision 515) |
| `unreachable` | The connection was refused, or the network said that there is no route         |
| `refused`     | The rule of the target refused this attempt, such as the TCP after TC          |
| `tls`         | The handshake failed, the certificate did not pass, or the machine has no trust store that the server reads |
| `http`        | A DoH reply that is not `200` with `application/dns-message`                   |
| `malformed`   | A reply on a stream that is not a reply to the attempt, or that passes a bound |
| `local`       | The attempt did not start here: no place in the `SocketBudget`, or the bind of a socket failed (review DC-A-010). Or a socket of this machine failed at the connect, the send or a read of a stream, for a reason that is not a refusal of the network (reviews DU-P-005, DU-A-001 and DT-A-006) |

The outcomes of the query, beside those of its attempts:

| Outcome      | Means                                                                            |
| ------------ | -------------------------------------------------------------------------------- |
| `unresolved` | The host name of `server` gave no address: a response code other than NOERROR, no A or AAAA, or `Lookup::Skipped`, where the server had no room for the lookup. A lookup that did not end in its time is `timeout` instead, unless the other type answered NXDOMAIN (task 15) |
| `refused`    | The host name gave addresses, and the rule refused each of them                  |
| `too-large`  | The reply passed the bounds of the conversion                                    |

A failure of the target is a result of the query, not a failure of the route. So the route answers
`200` with the reply for each outcome, and a problem only where the route did not ask.

**Padding (decision 494).** A query with EDNS over DoT, DoH and DoQ carries the padding option of
RFC 8467 section 4.1, to a block of 128 octets. A query without EDNS has no OPT record to hold it,
and the DNS client adds no record that the person did not ask for, so the message stays as asked.
Over DoQ, RFC 9250 section 5.4 asks for padding, so the attempt pads the QUIC packets that carry
such a query. quinn can pad them (`pad_to_mtu`), so task 9 refuses no query for it. Over DoT and DoH,
a query without EDNS goes unpadded, because the person asked for no OPT record (decision 501).

**As built in tasks 5a to 5c.** `tadoru_core::client_query` holds `ClientQuestion`, the name, the
type and the class, with the seven refused types and the classes IN and CH. It also holds
`PayloadSize`, 512 to 4096, and `AttemptTime`, 100 ms to 5 s. So `api` and `tadoru dig` check one
set of rules. `resolver::dns_client` holds `ClientQuery`, whose fields are these types and the bits
of the request. `ClientServer` is the server pinned to one address of its target, with its
transport, the name of its certificate and the path of DoH. `ClientEdns` is the OPT record, so DO
cannot be asked without it. `ClientQuery::first` gives the query of the first attempt, over the
transport of the server, and `ClientQuery::retry_over_tcp` the retry over TCP, only for a server
over UDP whose query asks again. Each is a `Sent`, with its ID, its padding and its question. A
query that was to be padded and that the writer could not pad is refused, and never sent without its
padding. `Gate::check` runs the rule of the target on the list of listeners that the watch holds at
that moment. `Sent::judge` holds the rules of a reply above. `dns-proto` reads the data of a record
by its type alone, so the whole message is read by a walk in `dns_client`, which keeps the rules and
the errors of `Message::parse` and leaves the data of the other classes unread. A test holds the
walk to `Message::parse` where every class is read by its type. A record of a question type, such as
ANY, is refused in every class. Over DoQ the walk also sees the option of TCP keepalive, and
`Broken::Keepalive` refuses it. `Broken::Framing` is the rule of the length field of a stream, for
task 9. Task 11b replaced the walk with a reader of `dns-proto`. `AttemptOutcome` holds the eight words of the
table, and `ClientReply` gives `message` and the outcome of the query from its attempts, so they
cannot disagree. `ClientReply::single` holds one attempt, and `ClientReply::retried` two, only where
the first went over UDP and answered with TC and the retry went over TCP. A timeout after dropped
datagrams holds their count, at least one, and the rule that the last one broke.

**As built in task 6.** `dns_client::Transports` holds the socket budget of the server and the
outbound rules of `node.toml`: the excluded ports and the source addresses. Task 14 wires it, and
the binary is to build it with the budget of its `UpstreamClient`, so the DNS client and the
forwarders share one ceiling of sockets. `dns_client::over_udp` asks once over UDP, by one absolute
deadline that bounds the bind, the connect, the send and each read. The clock is read before each
step and after it, so a reply that is ready at the deadline is no answer, and a flood of datagrams
that break a rule ends at the deadline. A send that returns after the deadline sent its query, so
the attempt then times out as a query that went out. It refuses a query whose server is not over
plain UDP first, then reads the deadline, writes the query, runs the gate, and takes a place of the
budget only after the gate. The socket binds through the port and source rules of a forwarder, is
connected, and reads into 4097 octets. A datagram that came between the bind and the connect can
still wait in the queue of the socket, so the attempt reads the source of each datagram, and ignores
one from another address or port without counting it (review DU-001). At the connect and the send,
`ConnectionRefused`, `HostUnreachable`, `NetworkUnreachable` and `ConnectionReset` are
`unreachable`, `TimedOut` is the timeout of the attempt, and every other kind of error is `local`.
After the send, an error of a read is an ICMP error of the network, so every kind but `TimedOut` is
`unreachable` (review DU-A-001). Every outcome keeps the count of the datagrams dropped so far. Task
7 makes `over_udp` crate-private, because `ask_plain` calls it.

**As built in task 7.** `dns_client::ask_plain` asks a plain server: over UDP with its retry over
TCP after TC, or over TCP alone. Its contract is limited to plain servers, and a server over DoT,
DoH or DoQ gets one attempt with `Unsent::NotPlain`. `ask`, which asks every server, comes with the
attempts of those transports. `ask_plain` takes the deadline of the network part, and task 14 passes
it: the binary is to work it out once, as the deadline of the query less the second of the
conversion, so the lookup, UDP and TCP all end by it. Each attempt ends at the smaller of its
`attempt_time`, read as it starts, and that deadline. The retry goes to the same address and port
through the gate for TCP, read again at that moment, and only where at least 100 ms are left.
Otherwise it is a TCP attempt with `Timeout(NoTimeLeft)` and no time, and no socket opens.
`NoTimeLeft` is only for an attempt that the deadline stops before its first step: a bind, a
connect, a write or a read that the deadline cuts is `Timeout(Silent)`, or `Timeout(Partial)` with
the octets of a reply that came in part (decision 515). The attempt over TCP writes the length field
and the query as one buffer through one write, which makes one segment likely, not certain. It reads
the length field and the message with a counted loop under the one deadline, so a stream that ends
early, or that a reset ends after a part of the reply, is `malformed` with `Broken::Closed` and the
octets that came. A port in use or an address that this machine does not hold at the connect is
`Local::Bind`, as for UDP. It reads one message and never waits for the end of the stream. It does
not connect again after a close, though RFC 7766 section 6.2.4 asks a client to send again a query
that a closed connection did not answer: the person sees what the server did. `ClientReply::retried`
gives both attempts back where it refuses a pair.

**As built in task 8.** `dns_client::over_dot` asks once over DNS over TLS. It is public until `ask`
calls it in task 10, as the task line of task 10 says. One absolute deadline, the smaller of the
attempt time and the time that the query has left, covers the connect, the handshake, the write and
its flush, and the reads. A machine with no TLS clients gives `tls` with no socket. A host name is
sent as the server name and checked against the certificate, and an address sends no server name and
must be an IP address of the certificate. The gate for TLS comes before a place of the budget. The
handshake uses a copy of the client of DoT of the forwarders, with the same verifier, roots,
versions, ALPN and early data, but with resumption off, so each attempt checks the certificate that
the server shows and offers no ticket of a forwarder (decision 516). Its time goes in
`handshake_us`. A refusal of rustls, or a peer that closes, resets or aborts the handshake, is
`tls`. A refused connect is `unreachable`, and a handshake that the deadline cuts is
`Timeout(Silent)` (decision 515). The exchange is that of TCP, with a flush after the write, which
TLS needs. After the handshake, an error of TLS, such as the alert of a server that asks for a
certificate of the client, is `tls` with the reason of rustls, and a peer that ends the TLS stream
with no close_notify is `malformed` with the octets that came (`Broken::Closed`). The attempt drives
the handshake and its one exchange itself, with no task, so nothing outlives it, and no query goes
on in plain DNS after a failure of TLS.

**As built in task 9a.** `dns_client::Lingering` is the register of the sockets of a query that
can outlive its attempts (decision 518). It counts the open sockets in a watch channel, and
`Lingering::closed` ends at a count of 0, so a wait on it that is cut loses nothing.
`Transports::with_tls` makes the DoQ client of the DNS client: a copy of the client of DoQ of the
forwarders with resumption off (decision 516), in the form that quinn takes. Where quinn cannot
take it, each attempt over DoQ is `tls` with the reason of quinn. `Broken::Stopped` and
`Unsent::NotQuic` are the two words of DoQ that the outcomes gain.

**As built in task 9b.** `dns_client::over_doq` asks once over DNS over QUIC. It is public until
`ask` calls it in task 10. One absolute deadline covers the bind, the handshake, the open of the
stream, the write with its FIN, and the reads. The attempt owns its endpoint, on a socket of the
outbound rules that holds its place of the budget. The gate for QUIC comes before that place. The
handshake uses the DoQ client of 9a, the ALPN `doq` and the name rules of DoT. The server may open
no stream. The query goes with the ID 0 and its length field on one stream, then FIN. The attempt
reads the stream to its FIN in counted reads, at most 65537 octets, so a cut stream gives the true
count.

A reply that breaks a rule of 5b, a length field that does not match the stream, and a stop of the
stream of the query by the server are `malformed`, and the connection closes with the code 2
(`DOQ_PROTOCOL_ERROR`). A stop that is ready comes before octets that are ready too, so a reply
that came with the stop cannot hide it. quinn drops a stop that comes after the server acknowledged
the whole query, so the attempt then waits for the reply until its deadline. A TLS alert is `tls`,
in the handshake and after it, also where the peer closes the connection with it, as a server that
asks for a certificate of the client does. A stream that the server resets with any code, and
another close of the connection by the server after the handshake, are `unreachable`
(`ConnectionReset`). A timeout of quinn is a timeout, and quinn reads no ICMP, so a closed port is a
timeout too.

An answer closes the connection with the code 0. An attempt that the deadline or a cancel ends
cancels its stream with the code 3 (`DOQ_REQUEST_CANCELLED`). The close, the close of the endpoint
and the drain run in a task of their own, so the attempt returns at its result. That task tries to
send the code 3 first: it waits until quinn counts the STOP_SENDING sent, at most one round trip,
from 1 ms to 50 ms, and then closes. Past that bound, the server can see the close alone. The
socket says when it closed through the register of 9a. A query without EDNS has its datagrams of
application data padded to the MTU, 1200 octets at least, with `pad_to_mtu` of quinn. quinn does
not pad a loss probe. RFC 9000 pads the datagrams that carry an Initial packet, and a datagram of
Handshake packets alone can go unpadded. So no query is refused for padding.

**As built in task 10a.** `dns_client::over_doh` asks once over DNS over HTTPS. It is crate-private,
and `ask` of 10b calls it. One absolute deadline covers the connect, the TLS handshake, the handshake
of HTTP/2, the head and each frame of the body, and a step that is ready at it is late. The attempt
connects to the pinned address, makes the handshake with a copy of the client of DoH of the
forwarders with resumption off (decision 516), and needs the server to choose `h2`. It sends one
`POST` of the query, with the ID 0, as `application/dns-message`, to the path of the target. Only
`200` with that type answers, its first part in any case. Any other reply is `http` with its status
and its type, and its body is never polled. The attempt follows no redirect, so nothing connects to a
`Location`. The `Age` header, digits alone, goes in `age`, and the TTLs stay. The body is counted
frame by frame up to 65535 octets, and the windows of HTTP/2 hold the body and one frame more, so a
server cannot send far past the bound.

The attempt speaks HTTP/2 with the client of h2, which the resolver now takes directly, and drives
the connection itself, with no task of its own. The connection owns the TLS stream, and the stream
holds the place of the budget, so the socket closes and the place goes back when the attempt ends,
at every exit and at a cancel. The end of the connection future does not end the attempt, so a reply
that came after a GOAWAY still answers. The body ends only at its end of stream: a reset before it,
a reset with no error included, is `unreachable`, so a reset never reads as a whole reply. The
verdict of the judge counts only where the clock is still before the deadline after the judge, and
the attempt over DoQ now follows the same rule. A late verdict is `Partial` with the octets that
came, and over DoQ the connection then closes with the code 0.

A rule of HTTP/2 that h2 finds broken, such as a `Content-Length` that does not match the body, is
`malformed` with the new `Broken::Http`, whatever the socket does after it. An error of TLS is `tls`,
after the handshake too: h2 keeps only the kind and the text of an error of the socket, so the attempt
notes the first error of its TLS stream itself. A reset of the stream, a GOAWAY and a close by the
server are `unreachable`.

**As built in task 10b.** `dns_client::ask` is the one entry of the DNS client, and the only one
that is public. A plain server goes to `ask_plain`, which keeps its rule of the retry over TCP. A
server over DoT, DoH or DoQ gets one attempt, which ends at the smaller of its `attempt_time` and the
deadline of the query. `ask_plain`, `over_dot`, `over_doh` and `over_doq` are crate-private, so task
12 and task 14 call `ask` alone.

**As built in task 10c.** Over UDP, TCP and DoT, the verdict of the judge counts only where the
clock still reads before the deadline after the judge, as over DoH and DoQ. Over TCP and DoT, a late
verdict gives `Partial` with the octets that came, length field included. Over UDP, a late answer is
the timeout of the attempt, and a late datagram that breaks a rule is counted first.

**As built in task 11b.** `Message::parse_keeping_classes` of `dns-proto` is the reader of rule 11,
in place of the walk of task 5b. It reads a record of class IN as `Message::parse` does. It keeps
the data of a record of any other class as `RData::Unknown` of its type, so a CH A of a name and 16
bits reads, and a CH A of four octets is no address. The data of the eleven types of RFC 1035 that
hold names (NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO, MX), of every type of RFC 3597 section 4
(SRV, RP and NAPTR among them) and of RRSIG has each name written out in full. Each name is bounded
by the length of the data, with the case and every other octet as the server wrote them, so a
pointer such as `c0 0c` in a CH NS of `version.bind` does not point into another message. A DNAME
keeps the rule of its typed reader: one name, a pointer included, is written out in full, data with
a pointer that is not one name is refused, and other data stays as it came. NSEC and SVCB keep their
data as it came, because a sender must not compress their names. The canonical form lowercases the
names, as the typed writers do. The
order of the rules, the errors and their offsets are those of `Message::parse`, which both readers
share, and `Message::parse` itself does not change (decision 501). The judge finds the option of TCP
keepalive in the EDNS of the message that it read. A new fuzz target, `message_parse_keeping`, holds
the reader to `Message::parse` where every record is of class IN. It also holds each payload to the
typed reader of that payload alone, written out, where that reader reads it, and to the octets of
the input otherwise. A message that reads must give a write that reads again.

**As built in task 12a.** `api::dns_client::convert` turns the octets of a reply into
`DnsClientMessage`, with `Message::parse_keeping_classes`, the reader of the judge. It refuses a
slice past 65,535 octets before it reads it. The bounds are 4,096 questions and records together,
4,096 options of the OPT record, and 1 MiB of text as JSON writes it, escapes included. That text is
the names of the questions, the owners, the data, the zone lines and the texts of the Extended DNS
Errors. Each text is counted as it is written, so a piece that passes the bound is dropped at once.
A reply past a bound is `too-large`. It keeps the header part, the response code with its extended
part joined in, and the counts, and no question, no record and no `edns` (Zeus decision 558). The
memory, part by part:

- the parsed message: names of at most 48 times the octets, about 3.1 MB, as in a MINFO or an RP of
  16 octets whose owner and two names are pointers to names of 255 octets (review CR-A-003)
- the kept text: at most 1 MiB
- one record while it is written: about 560 KB at most
- the fixed fields of the JSON: under 1 MiB

The clock is read before the parse and after it, whatever the parse gave (review CR-002). It is
read after each 256 entries, before and after a record of 1,024 octets of data or more, after each
256 options as they are counted and again as they are written, and before the end. So a conversion
that ends late gives no message (review CR-P-002). The count of the options stops at the one past
the bound (review CR-003). The work that cannot see the clock is the parse of 65,535 octets at most,
the walk of the TTLs below, and the text and the zone line of one record.

A TTL with its top bit set reads as 0, as RFC 2181 section 8 says and as a resolver reads it. The
record shows 0 in `ttl` and in its zone line, and the value of the wire in `wire_ttl`, so the
answer shows the fault of the server (review CR-A-002). The reader of `dns-proto` keeps no value of
the wire, so a reply with a TTL of 0 walks its records once more to find them, and reads the clock
after that walk.

`dns_proto::InfoCode::name` is public now, for the name of each Extended DNS Error. An option of
code 15 that does not read is kept as an option, with its code and length. The fuzz target
`dns_client_reply` holds the conversion to an oracle that reads the octets again
(`api/tests/support/dns_client_reply.rs`). It converts each input twice: within 1 MiB, and within a
bound of text that the first two octets give, so the bound is fuzzed on small replies too (review
CR-A-005).

**As built in task 12b.** `api::dns_client::DnsClientReply` is the answer of the route, with
`DnsClientServer`, `DnsClientAttempt` and the words of the outcomes: eight for an attempt, and two
more for the query, `unresolved` and `too-large`. The task of the binary hands back an
`Unconverted`: the server and the attempts, with the octets of the reply that answered, or with an
`Unanswered` outcome and its problem. `Unanswered` holds no `answered` and no `too-large`, so no
answer comes without its octets, and only the conversion gives `too-large`.
`Unconverted::convert(deadline, permit)` builds a query with no answer at once. It converts an
answer with `spawn_blocking`, and waits for it until the deadline. The permit waits in a slot. The
closure takes it as it starts, and the cancel takes it where the closure has not, so whoever comes
first owns it (review CR-001). The cancel comes when the future goes away or the deadline passes
first. It sets a flag, and drops a permit that no closure took, at once, even while every blocking
thread is busy. A closure that finds no permit converts nothing. A running closure reads the flag
and the deadline at each read of the clock of the conversion (review CR-P-004). A result that comes after the deadline counts as none. No
result, or `Late`, answers `timeout` with the attempts, no `message`, and the problem "no time was
left to convert the reply". `too-large` keeps the header part, and its problem names the bound.
Octets that do not read answer `malformed`. A panic of the conversion is `ConversionPanicked`,
which task 16 answers with `503 dns-client-unavailable` (Zeus decision 558). No route serves the
answer yet, so `manual/api.md` gains its schemas with the route of task 16.

**As built in task 13a.** `api::dns_client::DnsClientQuery` is the body. `check` gives a
`DnsClientRequest` of the types of `core`, or the first `QueryRefusal`. The order of the checks is
`transport`, `server`, `name`, `type`, `class`, the rule of the question, `dnssec`, `payload_size`
and `timeout_ms`. Each refusal is a `422` with the type `unusable-query` and the field in
`setting`. Its `detail` starts with the field. A server that reads alone but disagrees with
`transport` names `transport`. `server` and `name` are read as optional, so their absence names its
field too, and the schema marks the two required. The route reads the body with
`DnsClientQuery::read`. An unknown field and a value of the wrong JSON type stay
`422 unreadable-body` with no `setting`, as on every body of the API. But their words name the field
alone, never a value or a key of the body, because the words of serde quote the value that they
refuse (review CC-002). The type reads as the blocking search reads it. The class
is `IN` or `CH` in any case. The OPT record of the request is `RequestEdns`, so DO cannot be asked
without it.

The text of `server` can hold a user and a password, or a token in the path of a DoH URL. So no
refusal and no `Debug` shows it as the caller wrote it (reviews CC-P-001 and CC-P-002):

- A refusal that follows the entry starts with the scheme and the host that
  `config::url::shown_entry` keeps, where the scheme is `tls`, `https` or `quic`. It drops the
  userinfo before it cuts off the list of addresses, so a `(` in a password shows nothing of it
  (review CC-A-001). `config` shows an entry of `forwarders` the same way.
- Any other text shows "the server" in its place. `user:password@host` has no scheme, and a prefix
  such as `secret123://` is no scheme that the client takes (review CC-001).
- In `core`, `ClientTargetError::PlainNotATarget` withholds its text. `AddressWithNoList` writes its
  example from the scheme, the address and the port alone, with `/dns-query` for the path.
- `UrlPath` withholds its path in `Debug`, so a target or an entry of `forwarders` shows none there.
- No refusal of `transport`, `name`, `type` or `class` repeats the text either, and the `Debug` of
  the body shows no text of it. The `Debug` of `DnsClientRequest` shows no name of the question and
  no host name of the target (ADR-338 point 5, review CC-A-004).

**As built in task 13b.** `api::dns_client::DnsClientControl` holds one permit and one window for
every clone. So each listener holds a clone of the one control that the binary makes, and task 14
puts it in `ApiState`. `ask` takes the permit, or answers `Busy`. Under the permit it looks at the
window, or answers `Rate` with the wait until the oldest charge frees its place.
`NotAsked::retry_after` gives 1 second for `Busy`, and that wait rounded up for `Rate`. The window
keeps the moment of each charge of the last 60 seconds on the monotonic clock. So it slides, and a
charge frees its place 60 seconds after it. A restart empties it.

The task receives a `DnsClientAsk`. It holds the request, the actor, and the permit as an
`Admitted`, whose window is not charged:

- `refuse` frees the permit and answers `Refused` with each address and its rule. Nothing is
  charged.
- `accept` charges the window, sets the deadline 15 seconds later, and tells the handler. It gives
  an `Accepted`: the request, the deadline, and the share of the permit of the cleanup task, an
  `Arc<Charged>`. Its `Reply` carries the share of the handler back with the `Unconverted`.
- A charge consumes the `Admitted`. So a refused ask cannot be charged, and an accepted one always
  is.

The handler waits one second for the decision (`NotAccepted`). Then it waits for the reply until
the deadline and one second more (`Late`). The ask and the handler share the permit in one claim,
and whoever takes it first owns it (reviews CC-A-002 and CC-A-003):

- The task takes it to refuse or to accept, and sends its decision while it holds the claim. The
  claim also holds the end of the second, and `accept` reads the clock under the lock. So an ask
  that is overdue is `Expired` and charges nothing, even where the handler has not yet run its own
  timer (review CC-C-001, Zeus decision 585).
- The handler takes it when its second ends, or when its future goes away before the decision,
  and drops it. So the permit is free at once, and the task finds the ask `Expired` and charges
  nothing.
- So a query that the handler answered `NotAccepted` never runs. A task that stalls and never reads
  its asks holds no permit: each later ask gives `NotAccepted` after its second, not `Busy` for
  good.

A handler that goes away after the acceptance leaves the query to the task, which charged it. A
task that drops an ask or a reply, as a panic does, gives `Failed`. A
closed channel gives `Gone`. The actor is the account name, or `token:` and the identifier of the
token. It is cut to 64 octets at the boundary of a character. Task 16 carries the identifier of the
token through `auth::Caller`.

**As built in task 14a.** The list of the DNS listeners is the set of their leases, not a copy of
the running set (review CT-P-002). Each task that serves DNS holds a lease of its transport at its
address (`tadoru/src/listeners/dns_leases.rs`). A plain listener has one for UDP and one for TCP,
because the two tasks end on their own. DoT, DoH and DoQ each have one. DNS over HTTP/3, plain
HTTP, `doh.sock` and the doors have none, because the DNS client does not speak them. A listener
bound to a device has none, `lo` included. With `SO_BINDTODEVICE`, a socket takes only the packets
of its device, and another process can bind the same port on another device, so the rule trusts no
listener with a device on loopback. A lease is made once its socket is bound, just before its task
starts. A `Hold` keeps the lease and strong handles of the sockets. The commit makes it once the
sockets are bound, before the start of a QUIC endpoint, which drops its socket where it fails, and
before the spawn. A future that serves drops its own sockets as it returns and as a panic unwinds
it, so the handles keep the port bound until the lease has gone (reviews CT-C-001 and CT-K-001).
The lease goes first and the handles after it: at a failed start, at a return, at a panic and at an
abort, one before the first poll included. A revision that drops a listener withdraws its leases before it aborts the
tasks. Each change of the set and the publish of the list happen under one lock, and an id is
never used twice. So no publish brings back a descriptor that the end of its task took out. A
socket that the preflight bound and no commit served has no lease. `Listeners::dns_listeners`
gives the reader of the list.

**As built in task 14b.** The task hands back an `Unconverted` built from the `ClientReply` of
`ask`, in `tadoru/src/dns_client_route.rs`. The server is the pinned address and port, with the
name of the certificate and the path of DoH. Each attempt keeps its transport, the word of its
outcome, its problem whole, its times in microseconds, the size of an answer, the status and the
type of an `http` reply, the dropped datagrams of UDP, and the `Age` of DoH. An answered DoH attempt
shows the status 200 and no `content_type`, because the attempt does not keep the header of an
answer. The message is the octets of the last attempt that answered. Otherwise the outcome of the
query is that of its attempts.

**As built in task 14c.** `tadoru/src/dns_client_route.rs` answers the channel. A loop spawns the
task of each ask into a `JoinSet`, and a task that panics or is cancelled gives the line "a query of
the DNS client failed" with its id alone, never the message of the panic (review CT-P-004). The
task reads the snapshot that runs, and runs the rule of the target on the addresses of the request,
for the transport of the first attempt, against the list of the leases. It refuses, or it pins the
first address that passes, and accepts. A host name is accepted with no rule yet, and task 15
looks it up in the network part. The network
part runs in a task of its own, with the query, the gate of the route, the `Transports` of the run
with the outbound rules of the snapshot, a new `Lingering`, and the deadline less the second of the
conversion. The `Transports` of the run hold the socket budget of the forwarders and their TLS
clients. A backstop at the deadline answers `timeout` with no attempt and the problem "the query
did not end by its deadline" (review CT-P-005). The task of the ask keeps the share of the cleanup
until the network part ends, by a return or a panic, and then until `Lingering::closed`. Past the
deadline and 10 seconds, it says once that a socket is still open, and waits on with the permit
(review CT-P-006). `resolver` lends `Lingering::hold_for_tests` with
the feature `test-lingering` and debug assertions, so the tests of the binary hold a socket of a
query open through the real register (review CT-P-003).

**As built in task 14d.** The task writes one `info` line at the end of each query that it
accepted, "a query of the DNS client ended", and one `warn` line for a refused target, "the DNS
client refused a target", with each address and its rule. The line reads `store_names` from the
snapshot that runs as it is written. While it is on, the line holds the name of the question, the
host name of the target and the problems. The problems go through an allowlist with no wildcard
arm (review CT-P-001). The reason of TLS, the type of an HTTP reply, the text of h2 for a broken
rule of HTTP/2 and the reason of an unsent query get a fixed text, and the answer of the route
keeps them whole. The outcome of the line is that of the network part, because the conversion runs
in the handler, which can be gone. `dns_client_attempts_total` counts each attempt that came back,
by `transport` and `outcome`. A refused target, the backstop and a host name that no query went to
count nothing.

**As built in task 15a.** In `pipeline`, a line of a refusal of the rebinding check names its
question only where `store_names` was on as the resolution started and is on in the settings in
force as the line is written (`DnsService::names_at`). So a reload that turns names off during a
resolution keeps the names out of its line, and one that turns them on names no question that was
asked while they were off. A question that goes outside for a lookup of the server itself, whose
origin is the server, goes to the resolver with `store_names` off (`names_outside`), so its two
lines that can name a question name none. Both hold for every caller: the first for a client's
query too, and the second for the lookups of ANAME and DNS-01 too, whose lines of the resolver no
longer name their target. There is one exception, which `12-privacy-levels.md` names. With names
off, the refusal of an alias that points into this network keeps its target, a name of the
operator's network that the hostile answer chose, and leaves out the question.

**As built in task 15.** A host name is looked up in the network part, after the acceptance, so the
window is charged first and the backstop holds the lookup and the attempts together
(`tadoru/src/dns_client_route/named.rs`). The task asks this server through `flatten_lookup` for
AAAA and A at the same time. Each is cut at the first of three moments: the time of one attempt,
`timeout_ms`; 100 ms before the deadline that the server gives a lookup of its own
(`DnsService::lookup_deadline`, the smaller of the deadline of a query and
`resolution_deadline_ms`), or half of that deadline where it is under 200 ms, so a deadline of 100
ms gives 50 ms; and the end of the network part. So a lookup that no upstream answered in time is
the cut of the route, `timeout`, and not the SERVFAIL of the deadline of the resolution (review
CN-A-002). The clock is read before each lookup and after its answer is read, as an attempt reads
it, so an answer that is ready at the cut or later is no answer (review CN-X-002). Only a NOERROR
answer gives addresses. Of it, only the records of the type asked that are owned by the end of the
chain from the name count, as the flattening task of an ANAME reads them, so a record of another
owner is never an address of the target. Each address is made canonical, so an IPv4 address mapped
into IPv6 is that IPv4 address, and none comes twice. IPv6 addresses come first, then IPv4, each in
the order of its answer.

The rule of the target runs on every address in that order, against the list of the listeners as
it is after the lookup, and the first that passes is pinned. One function holds the rule for the
addresses of a request and for those of a lookup. Once the `ClientServer` is pinned, nothing looks
the name up again, so an answer that changes after the lookup moves nothing. The retry over TCP goes
to the same address, through the gate for TCP. The answer shows the host name, at most 32 of the
addresses in `resolved`, and the address taken. The bound holds what is shown alone, and the rule
reads every address (review CN-P-003).

Where no address passes, no query leaves. The outcome of the query is `refused`, and the problem
names each address with its rule, at most 32, with the count of the rest. The line of the log is the
one `info` line, with outcome `refused` and a field `refused` built from each typed refusal, never
from the text of a problem. Where no address came, the outcome is `timeout` if either lookup was cut
and neither answered NXDOMAIN, because an NXDOMAIN says that the name holds nothing (RFC 8020,
review CN-A-006). Otherwise it is `unresolved`: a response code other than NOERROR, no address of
the type, or `Lookup::Skipped`. The problem says what each type gave. Where either answered
SERVFAIL, it adds that no upstream answered in time or that the rebinding check of this server took
a private address out, and that the address itself in `server` asks with no lookup. Where one type
gave an address and the other was cut, the query asks that address. No problem holds the host name.

The cut ends the wait of the route, not the resolution under it (review CN-P-001, Zeus decision
704). A resolution that the lookup starts runs in a task of its own, which other questions can wait
on too. So it runs to the deadline of the resolver, fills the cache, and answers its other
subscribers. The work that outlives a query is bounded by three things. It takes a place under half
of `max_concurrent_resolutions`, or the lookup is `Skipped`. It ends by the deadline of the
resolver. And each query that can start it is charged in the window, 60 a minute. The permit of
the query does not cover it.

The lookup asks as the server itself, as the ANAME and DNS-01 lookups do: no blocking list, no
client group and no recursion list apply to it, and it writes no row of the query log. A host name
under a zone that the server holds as special, such as `test`, `invalid`, `local`, `onion` or
`home.arpa`, is `unresolved` unless an operator zone holds it, because the built-in zone answers
NXDOMAIN and asks nobody (RFC 6761).

The lines that a lookup can write, and what each does with names (reviews CN-P-002, CN-A-001,
CN-A-003 and CN-X-001):

- The line of the route at the end of the query, "a query of the DNS client ended", reads
  `store_names` from the snapshot that runs as it is written (task 14d).
- The line of a refusal of the rebinding check, for an address and for an alias, names the
  question only where names were on as the resolution started and are on as the line is written
  (task 15a).
- The two lines of the resolver that can name a question, the warning of a reply in another case
  and the debug line of a shortened name that failed, never name it for a lookup of the server
  (task 15a). The resolver reads its setting once, as a resolution starts, so this is what keeps a
  reload during a lookup from meeting a name there.
- The line of the routing of each question, at `trace`, names it whatever the setting, for a
  client's query and a lookup alike. It is older than this feature, and the level `trace` is for
  debugging alone. This task does not change it.

### TLS and the name of the certificate (decision 7, review DC-P-010)

DoT, DoH and DoQ check the certificate by the strict profile of RFC 8310, with the roots of the
forwarders (`resolver::TlsClients`).
The binary reads them from the trust store of the machine. No field turns the check off. A
certificate that does not pass is the outcome `tls`, with the reason of rustls. A query never goes
on in plain DNS after a failure of TLS.

- A target whose name is an IP address, such as `tls://1.1.1.1 (1.1.1.1)`, needs the address in a
  subject alternative name of the certificate, and the handshake sends no server name.
- A target with a host name connects to the pinned address, sends the host name as the server
  name, and checks the certificate against the host name.
- A machine with no trust store that the server reads gives the outcome `tls` with that reason, and
  no packet leaves.
- A test server with a certificate of a private authority passes where the trust store of the
  machine holds that authority.

### DoH and HTTP (review DC-P-002)

DoH sends `POST` with the message as its body, to the path of the entry, as RFC 8484 allows.

- It connects to the pinned address alone. The host of the request is the name of the target.
- It follows no redirect. A reply of `3xx` is the outcome `http`, with its status, and the task
  opens no connection to its `Location`.
- A reply that is not `200` with `application/dns-message` is `http`, with its status code and its
  content type. A reply with that type that does not read is `malformed`. In both, the answer holds
  no octet of the body.

So the most that the route makes a web server receive is a `POST` with a DNS body to a path. The
route reads nothing of it but its status code and its content type.

### A server named by its host name (decision 4, review DC-P-002)

`server` can be a host name with no addresses, such as `dns.google` with `transport = "tls"`, or
`https://dns.google/dns-query`. The task resolves the name before the query, inside the deadline:

- It asks this server, as the server itself, through `DnsService::flatten_lookup`, for AAAA and A
  at the same time. Such a lookup writes no row of the query log and counts as no client's query,
  as the wait of DNS-01 does (`tadoru/src/dns01_wait.rs`).
- The lookup meets the rebinding check of this server (review DC-A-015). `lookup_as_server` puts an
  answer from outside through it, and `rebind_protection` is on by default. So a name that a
  forwarder answers with a private address comes back as SERVFAIL, and the query is `unresolved`.
  Its `problem` says that the rebinding check can be the cause. The way through is the address
  itself in `server`. `manual/dns-client.md` says so.
- It takes the first address that the rule of the target takes, IPv6 first. The address is pinned:
  every attempt of the query, the retry over TCP included, connects to that numeric address. Nothing
  looks the name up again. The host name serves the certificate and the host of DoH alone.
- Where some addresses pass the rule and others do not, the first that passes is taken. Where none
  passes, no query leaves. The lookup came after the admission. So this is the outcome `refused` of
  the query, with each address and its rule, and not a `422`.
- A name that gives no address is `unresolved`, with the response code, and no query leaves. A
  lookup that does not end in its time is `timeout` (task 15).
- The reply names the host name, the addresses that the lookup gave, at most 32, and the address
  that the query used.

`forwarders` refuses a name, because the forwarder is the resolver that looks the name up. The DNS
client is not that resolver. It can ask this server.

**As built in task 15c (review CN-Y-001, Zeus decision 710).** The cut of the route comes before the
deadline of a lookup. A lookup can still answer SERVFAIL by a deadline first. It can join a shared
resolution that started earlier, or a reload can shorten the deadline after the route read it. So
`pipeline::Lookup::Answered` carries `timed_out`, true only with SERVFAIL, where nothing answered in
time:

- the last attempt of a forward timed out
- the deadline of the resolution, or of its question, was spent
- a walk ran out of its deadline, also while it primed the root (review CT-A-003)
- the chase of a reply ran out of its deadline before a verdict, because its chain questions went
  unanswered (`Unjudged::Late`, review CR-X-001), also in a later half of a chase across routes
- a chain question that the chase asked itself timed out on its own attempt, or ran out of its own
  deadline, while the chase still had time, where the chase then ends unresolvable on that
  question (task 15d, reviews CR-Y-001 and CT-A-001). `Forwarder::ask_unjudged` says
  `Unjudged::Late` where the last attempt of the upstreams timed out or their deadline was spent,
  and the chase that ends unresolvable on the question it heard last is `Unjudged::Late`. This
  holds where the chain question goes to the upstreams of another forward too. On the route of a
  walk, from the root or of a stub, only the deadline of the walk counts, also while it primes
  the root: a walk whose servers all time out reads unresolvable, as the answer of the walk does
  (review CT-A-002). A chain question that the chase joins in the flight of another chase gives
  no cause, and the chase asks it again itself where that flight heard nothing
- the deadline of the query cut the lookup

A shared resolution sends a clone of its answer to each waiter, so a waiter keeps the fact. The task
reads such a type as `OfType::TimedOut`. The query is then `timeout`, with "no upstream answered in
time" and no hint of the rebinding check. An NXDOMAIN of the other type still makes it
`unresolved`. A failure that the failure cache gives back carries no `timed_out`. So a name that
timed out a moment ago reads as `unresolved`, with the hint that names that cause. A chain question
answered with a failure code or with bytes that do not parse, a route of a chain question with
nobody to ask, and a verdict such as Bogus carry no `timed_out`.

### The answer

`200` with `DnsClientReply`. The schema names each field, and no field holds raw octets of a reply
(review DC-P-008):

- `server`: the address and the port that the query went to, the name of the certificate for an
  encrypted transport, and the path for DoH. Where the request named a host name, also that name,
  the addresses that it gave, at most 32, and the address taken.
- `outcome`: the outcome of the query, `answered` where an attempt answered.
- `attempts`: for each attempt, `transport`, `outcome`, `problem` (a text, for an outcome other than
  `answered`), `handshake_us`, `elapsed_us`, `size` (the octets of the reply), `status` and
  `content_type` for a DoH reply, and `dropped_datagrams` for UDP. `elapsed_us` of the last
  attempt is "the time it took".
- `message`: the message of the last attempt that answered, or absent. It holds:
  - `id`, `opcode`, and `rcode` as a word with the extended code of the OPT record joined in, such
    as `NOERROR` or `BADVERS`
  - `flags`: `qr`, `aa`, `tc`, `rd`, `ra`, `ad`, `cd`
  - `question`, and `answer`, `authority` and `additional`, each a list of records
  - `edns`: the version, the payload size, the DO bit, the Extended DNS Errors with their code,
    their name and their text, and the other options by their code and their length. Absent where
    the reply has no OPT record.
  - `counts`: the four counts of the header, which `too-large` keeps
- Each record holds `owner`, `ttl`, `class`, `type` and `data`, the presentation form of its data.
- The TTLs are the TTLs that the server sent. A DoH reply can carry an `Age` header, and the
  forwarder takes it off the TTLs (`resolver/src/doh.rs`). The DNS client does not. The attempt
  holds `age`, the value of the header, apart (review DC-A-021, decision 10). A TTL with its top bit
  set reads as 0 (RFC 2181 section 8), and the record holds the value of the wire in `wire_ttl`
  (review CR-A-002).

**The line for a zone (review DC-P-011).** `Record`'s `Display` writes the presentation form of
every type it knows. The reader of a zone file reads the presentation form of the types of its list
`HELD` alone. It reads every other type in the generic form of RFC 3597. MINFO is known to
`dns-proto` and not in `HELD`, so its presentation form does not read in a zone. So the line comes
from the writer of the zone export, `Zone::master_line`, which was public already. It writes the
owner in full, the TTL, the class, the type, and the data in the form that the reader reads. Task 11
adds `zone::record_line(record) -> Result<String, NotAddable>`, which gives that line only where
`zone::read_line` reads it back into the same owner in its case, the same lifetime, the same type
and the same octets of the data, with every name in full. Octets and not equality, because a name
compares without case. So the `zone_line` of a record and the `record` that
`GET /api/zones/{id}/records` gives for the same record are one text.

- A record has `zone_line` where a zone can hold it: class `IN`, a type that the record change
  takes, and data that reads back. The record change refuses the SOA and each type that a signer
  makes (`signer-type`). `zone::addable(record_type)` holds that list, and `Edit::check_each` reads
  it, each rule in its own pass, so the order of its refusals stays.
- `zone::addable` also refuses each type that a zone file cannot hold as data: OPT (`opt`), and
  types 0 and 65535 and 128 to 255 (`not-data`, `not_record_data` in `zone/src/master.rs`, review
  DC-A-011). It takes CDS and CDNSKEY, which a child publishes for its parent (RFC 7344) and which
  the reader of a zone takes in the generic form. It takes NULL in the generic form, as the reader
  of a zone of this server does. RFC 1035 section 3.3.10 keeps NULL out of a master file, so that
  is a policy of this server.
- A class and a type that a zone takes are not enough. Data that stays opaque for a type with a
  variant, such as a HINFO of one string, and data that breaks a rule of its type, such as a TLSA
  whose SHA-256 hash is not 32 octets, read in no zone line (ADR-066). Such a record has the reason
  `data` (review RL-P-002).
- Every other record has `zone_line` absent, and `not_addable` gives the reason: `class`, `soa`,
  `signer-type`, `opt`, `not-data` or `data`. A record of a reply has a type number, and ANAME has
  none in this server (ADR-068), so no record of a reply is an ANAME and `aname` is not a reason
  here. The record change still refuses an ANAME line as `aname`.
- Task 11 fixed two faults of the text form that the read back found. A CAA from the wire whose tag
  has a capital, such as `Issue`, wrote its tag in lower case, which read back as other octets. Its
  `Display` now writes the generic form, which keeps the octets, so the DNS client, the logs and the
  export of a zone show such a CAA as `\#` and hex. And the text reader of SVCB refused the value of
  a parameter of more than 65,535 octets of text, though a `mandatory` of 10,000 keys is 20,000
  octets on the wire and about 81,000 of text. It now takes 5 times that bound, and the bound of
  the data holds after the read. A list value stops as soon as its items pass the 65,535 octets of
  the data, so a value of commas alone holds no item for each comma (review RL-002).
- `record_line` reads each line twice, once for each origin of the reader. The read is linear in
  the line: the check of a `mandatory` against the parameters of an SVCB walks the two sorted lists
  once (review RL-P-001), and the reader sorts the parameters once. The line of a record of 65,535
  octets of data is at most about 290 KB: 132 KB in the generic form, 262 KB for a TXT of escapes,
  and 284 KB, the longest, for an SVCB in AliasMode whose `mandatory` lists the keys 1 to 32,764
  (review RL-001).

**Into a zone.** The console takes the `zone_line` of the records that the person picks. It sends
them in `add` of `POST /api/zones/{id}/records`, with the `Idempotency-Key` and the `If-Match` that
the record change needs. That route judges each line as it judges every line. An owner outside the
zone is `outside-zone`, and a lifetime that differs from the set of the zone is `lifetime-differs`.
So this feature adds no route for it. The old plan of phase 18 named an "import of responses to
local zones". The record change is that import, with every rule of the record change.

### The log and the metric (review DC-P-013)

The task of the binary owns the log line and the metric, because it runs the query to its end. The
handler can go away before that.

- The channel carries the actor with the query: the account name, or `token:<id>`, 64 octets at
  most.
- At the end of each query, the task writes one line at `info`: the actor, the address and the
  port, the transport, the type, the outcome of the query and of each attempt, and the time.
- A request that the rule of the target refuses at step 5 of the admission writes its line at
  `warn`, from the task too, with each address and its rule. So every refusal of a target has a
  line, and the handler writes none (review DC-A-001).
- The task reads `store_names` twice: from the snapshot that accepts the query, and from the
  snapshot that runs as it writes the line. The line holds the name of the question, the host name
  of the target, and the text of each `problem` only where both are on. Otherwise it holds none of
  the three, because a host name and a text of rustls can hold a name. It holds the words of the
  outcomes alone. So a reload that turns names on during a query names no question that was asked
  while they were off. This is the rule of the lines of the rebinding check (Zeus decisions 706 and
  708, task 16a). It replaces the rule of task 14, which read the moment of the line alone.
- A query to a listener of this server is a query of a client there, and the query log holds it as
  any other.
- A query of the DNS client is no command, so it writes no audit row.
- `dns_client_attempts_total{transport,outcome}` counts the attempts, with the outcomes above, so a
  query with a retry counts two (review DC-A-019, decision 11). The task writes it.
  `manual/observability.md` names it once, in task 14.

### `tadoru dig` (decision 2)

`tadoru dig` asks a server from the command line, in its own process, with the same code:

```bash
tadoru dig www.example.com AAAA
tadoru dig --server 'tls://dns.quad9.net (9.9.9.9)' example.com MX --dnssec
tadoru dig --server 192.168.1.1 --transport tcp router.home.arpa
tadoru dig --json www.example.com
```

- The flags follow the fields of the request: `--server`, `--transport`, `--class`,
  `--no-recursion`, `--checking-disabled`, `--dnssec`, `--no-edns`, `--payload-size`,
  `--no-tcp-retry` and `--timeout`. The name and the type are the two arguments. `--server` reads
  through `ClientTarget::parse`, as the route does (review DC-C-005).
- Without `--server`, it asks this server: the first address of `listen` in `node.toml` of the
  config root, with a wildcard address read as loopback. Without a config root, it asks
  `127.0.0.1:53`.
- It needs no running server, no account and no socket. It speaks for the person who runs it, as
  any DNS tool on the machine does. So the rule of the target, the admission and the role of the
  route do not apply to it. A host name of `--server` resolves through the resolver of the
  machine, and the address is pinned in the same way.
- It keeps every check of a certificate. It reads the trust store of the machine, as the server
  does (`tadoru/src/trust_store.rs`).
- The output is the sections of the message as text, with the times, the transport and the server.
  The text of a server can hold anything, such as the extra text of an Extended DNS Error. So the
  output escapes each control character (C0, DEL and C1) in that text and in each `problem`, as
  `\x1b`, and each format character (the Unicode categories Cf, Zl and Zp, such as U+202E, which
  turns the direction of the text), as `\u{202e}` (review DG-X-001). Names and data come in their
  escaped presentation form (review DC-A-014). `--json` prints `DnsClientReply`, the answer of the
  route, with the same characters as `\u` escapes of JSON.
- The exit code is 0 for `answered`, whatever the response code, and 1 for every other outcome. It
  is 2 where the command refused to run: a flag that does not parse, an option that the checks
  refuse, or a default server that does not read (Zeus decision 730).

**As built in task 17.** The query is `cli::dig::ask`, in `tadoru/src/cli/dig.rs`. Its options are
the fields of the body of the route, `api::dns_client::DnsClientQuery`, so `DnsClientQuery::check`
reads them, and a refusal is the refusal of the route with its field. Where the options name no
server, it asks the first address of `listen` in `node.toml` of the config root, as the file writes
it. The file refuses a wildcard address in `listen`, so no wildcard is read as loopback, as the
design said. The file is read as the start reads it before its lock: a regular file, with no link
followed. A config root with no `node.toml` gives `127.0.0.1:53`. An entry with `@` and a device is
skipped, because that listener answers only what comes in on its device, and a query from this
machine may not (review DG-A-006). A file that does not read, a `listen` that is empty, and a
`listen` whose every entry names a device are each a refusal that says to name a server. The query
to a host name uses the resolver of the machine, `tokio::net::lookup_host`, within the time of one
attempt. It pins the first address that the resolver gives, in the order of the machine, and not
IPv6 first as the route does. The route has a rule that can refuse an address, and `dig` has none.
So the machine chooses the address that it can reach. A lookup that gives no address is
`unresolved`, and one that does not end in time is `timeout`, each with no attempt. The machine
resolves a name under a special-use zone, such as `.local` or `home.arpa`, as it resolves it for any
program, so that name is no longer `unresolved` as on the route. The query then runs `ask` with
`Gate::Local` and the TLS clients of the trust store of the machine. Its deadline is the 15 seconds
of the route, less the second of the conversion (the route's `CONVERSION`). A backstop cuts the
network part at that time too, as the route does, so a fault of a driver is `timeout` with the words
of the route and does not hang the command (review DG-A-005). The answer converts through
`Unconverted::convert`, with the functions of the task of the route (`client_query`, `shown_server`,
`named_server` and `unconverted`). So `--json` is the answer of the route for the same reply. No
line of a log is written, so no DoH path goes into one.

**As built in task 18.** The command is `cli::dig::dig`, with its flags in `DigArgs`. The words
after the flags are the name and the type. A word that starts with `@` names the server, as
`--server` does, in any place among them, so `tadoru dig @h3://dns.google/dns-query example.com`
reads as other DNS tools read it. A server named twice, no name, or a word past the type is refused.
A refusal of the route names the field of the body, so the command names the flag in its place,
such as `--payload-size`. The two refusals about the OPT record name `--no-edns`. The config root
comes from the flags and the built-in default, as for `config validate`: `bootstrap.toml` never
moves it, so the command reads no such file, and a damaged file, a link or a pipe there stops no
query (review DG-X-002).

The output is text by `cli::dig::text`: a line for the server, a line for each attempt, the outcome,
the header, the OPT record with each Extended DNS Error, and each section with a record on a line.
Each control character (C0, DEL and C1) of every text is written as `\x` and two hex digits, and each
format character, of the categories Cf, Zl and Zp of Unicode 16, as `\u{` and its hex digits. The
design named C0, DEL and C1 alone. A format character such as U+202E or U+2066 turns how a line
looks, so it is escaped too (review DG-X-001). A text that a server or the network writes freely,
such as the text of an Extended DNS Error, a problem, a content type or a path, also stands in
quotes, with its `\` and `"` escaped, so it cannot fake an escape of the output. `--json` writes the
answer of the route with `serde_json`, and then writes DEL, each C1 character and each format
character as a `\u` escape too, which JSON leaves as they are. A character past U+FFFF is written as
its two halves of UTF-16. The value reads back the same.

The exit code follows Zeus decision 730: 0 where the outcome is `answered`, whatever the response
code, 1 for every other outcome, `too-large` and `unresolved` included, and 2 where the command
refused to run. A failure of the conversion is 1. For an outcome other than `answered`, standard
error says the outcome and its problem, escaped. `cli::dig::finished` makes the output, the words of
standard error and the code of each end as a pure function, so a test reads each of them (reviews
DG-A-007 and DG-X-004).

The command checks the options before anything else, and `cli::dig::ask` takes the checked
request. It reads the trust store of the machine only for an encrypted transport, so a plain query
reads no file of it (review DG-Y-001). Task 18a bounds that read for every caller, the start of the
server included: `config::trust_store` takes only regular files, opened without waiting on a FIFO,
up to 16 MiB each and 64 MiB and 10,000 paths a read, and names each file it refuses
(`08-encrypted-transports/04-encrypted-forwarders.md`, "The trust store").

The test that holds `manual/cli.md` to the flags is `the_manual_names_every_command_and_flag` in
`tadoru/src/main.rs`, and not `tadoru/tests/manual.rs`, as the task line said. A test also reads
each example of `tadoru dig` in the page as a query that passes the checks. The command writes no
line of a log. A lookup of the machine runs on a blocking thread that its timeout cannot stop, so
the command shuts its runtime down without waiting for that thread.

### What the limits do not do

The rules above bound the route. They do not make it harmless, and the manual says so:

- An operator can scan the DNS ports, and any other port over UDP and TCP, of the private network:
  60 targets a minute, one at a time. A `timeout` and an `unreachable` tell a closed port from a
  silent one. The limits make a scan slow and logged, not impossible.
- The rule reads the address that the route sends to. A network can translate or route that address
  to another one: a NAT64 gateway with a prefix of its own, a port forward of a router, or a host
  that relays. The rule reads the forms of step 2 of "The rule of the target" alone: the
  well-known prefix of RFC 6052, the local-use prefix of RFC 8215, the prefixes of
  `rebind_nat64`, the translated form, the compatible form and 6to4. The firewall of the network is
  what protects a service behind such a path.
- The rule does not read Teredo (`2001::/32`) or ISATAP (an interface ID of `0:5efe` or
  `200:5efe`), which hold an IPv4 address too (Zeus decision 378, review CT-A-006). That address
  names the end of a tunnel, not a destination that a NAT64 translator makes. Such an address leads
  into the network only where this machine runs a Teredo client or has an ISATAP interface itself.
- Some metadata services of clouds sit at addresses that the rule takes (Zeus decision 279). The
  IPv6 service of one cloud is at `fd00:ec2::254`, a unique local address. Another cloud answers at
  `100.100.100.200`, in the shared address space. The rule refuses neither, because each range also
  holds real DNS servers of networks. The harm is small: a metadata service speaks plain HTTP, so
  DoT, DoH and DoQ fail at the handshake, and the route never shows a body. But the rule does not
  cover them (review DC-A-017).
- DoH makes a web server at the target receive a `POST` with a DNS body. A web server whose `POST`
  to a path does something receives it.
- A listener of this server on loopback that closes during an attempt frees its port for a moment,
  until the reconciler publishes the close.
- Inside `64:ff9b:1::/48`, the rule refuses some addresses that reach a public server (decision 12).
  The rule cannot know the layout of the network, so it refuses where any of the four layouts gives
  a refused IPv4 address. A network that uses a /96 prefix often has zeros after the /48. The /48,
  /56 and /64 layouts then read its addresses as `0.0.x.x` or `0.0.0.x`, which the rule refuses. The
  way through is to write the prefix of the network in `rebind_nat64`. The rule then reads the
  layout of that prefix alone.

### The routes of this feature

| Method and path                | Role                  | What changes                                     | Console page                       |
| ------------------------------ | --------------------- | ------------------------------------------------ | ---------------------------------- |
| `POST /api/dns-client`         | `operator` or `admin` | New: one question to one server                  | Tools, DNS client                  |
| `POST /api/zones/{id}/records` | As today              | Nothing: it takes the `zone_line` of the records | Tools, DNS client, "Add to a zone" |

The answers of `POST /api/dns-client`:

| Status | Body              | When                                                                     |
| ------ | ----------------- | ------------------------------------------------------------------------ |
| 200    | `DnsClientReply`  | The route asked, whatever the outcome of the target                      |
| 400    | `Problem`         | A body that does not read as JSON                                        |
| 408    | `Problem`         | The body did not arrive within 10 seconds of the head (review DC-A-010)  |
| 401    | `Problem`         | No credential, or none that this server knows, on the socket too        |
| 403    | `Problem`         | A viewer, or a session with no forgery token                             |
| 413    | `Problem`         | A body past 16 KiB                                                       |
| 415    | `Problem`         | A content type other than `application/json`                             |
| 422    | `Problem`         | A field that the checks refuse, or `target-refused`                      |
| 429    | `Problem`         | `dns-client-busy`, `dns-client-rate`, or the limit of failed attempts    |
| 503    | `Problem`         | `dns-client-unavailable`: no task answers, the task of the query panicked, or it did not answer in time. `accounts-busy`: the read of the accounts did not end in 3 seconds (ADR-336). `busy`: the budget of the bodies in flight is full |

The route is in `routes::router`, in `PATHS`, and in the OpenAPI document with a `#[utoipa::path]`
that names every answer. `info.version` moves once for the phase, at its last task that changes a
type.

**As built in task 16.** The handler is `api::dns_client::route::ask_server`. Its order:

1. `auth::writer` proves the caller again after the body, which the guard read after its own proof.
   So an account that lost its role while its body arrived gets `403 forbidden`, and a revoked
   credential gets `401`, with no ask (review CR-P-002). `writer` never reads the word of the
   kernel.
2. `DnsClientQuery::read` and `check` read the body.
3. `DnsClientControl::ask` asks the task, and `Unconverted::convert` converts the reply.

The problem types are the shared ones where the guard or the reader of a body answers:
`unreadable-body` for broken JSON (400) and for a body that is not a query (422),
`wrong-content-type` (415), `forbidden` for a viewer and `forgery-token` for a session without its
token (403), and `unauthenticated` (401) (review CR-P-001). The guard counts the 10 seconds of the
body from the head, as for the upload of a list, through `dns_client::PATH` (review CR-P-003). Each
request holds at most 16 KiB of the shared protected budget of the bodies until the handler returns
(review CR-P-007).

The `200` answer shows the host name, the name of the certificate and the path of a DoH server as
the caller wrote them, and a path can hold a token (review CR-A-003). A host name whose every
address the rule refuses is `200` with the outcome `refused`, and counts, because the task accepts
before the lookup (reviews CR-X-002 and CR-A-004). The tag of the route is `DNS client` (review
CR-A-002).

The actor of a session is the name of its account. The actor of a bearer token is `token:` and its
identifier, which `auth::bearer_id` reads through the parser of the proof, so a request with a
token and a session cookie names the token (Zeus decision 713). A conversion that fails writes one
`error` line with no field of the query, and answers 503 (review CR-P-006). The task of the channel
that is gone writes one `error` line too.

### What an operator sees

- The console asks a server and shows the answer, its response code, its sections and the time it
  took. "Add to a zone" opens the record dialog with the lines of the records that a zone can hold.
- `tadoru dig` works on any machine where the binary is, with or without a server.
- A query to a loopback or link-local address, or to a well-known NAT64 form of one, other than a
  listener of this server, is refused with the rule.
- A viewer cannot ask, and the socket needs a token for it.
- The log holds one line for each query, with no name, host name or problem text where
  `store_names` is off.
- `dns_client_attempts_total` counts the attempts by transport and outcome.
- `manual/accounts.md` says that an operator can ask any DNS server through the DNS client.
- The new refusals have their rows in `manual/troubleshooting.md`: `target-refused`,
  `dns-client-busy`, `dns-client-rate` and `dns-client-unavailable`.
- A new page `manual/dns-client.md` says how to ask, what each outcome means, how the limits work,
  and "What the limits do not do". It goes in the tables of `manual/README.md` and of `README.md`.

### Failure and crash points

1. A target that does not answer: the outcome `timeout` at the end of the attempt, and the route
   answers `200`.
2. A client that goes away: the task ends the query at the deadline, writes its log line, and the
   permit goes back after the last socket closes.
3. A connect or a handshake that stalls: the attempt ends it at its deadline, and the driver task
   ends with it.
4. The task of one query panics: that query answers `503 dns-client-unavailable`, its sockets close
   as the task unwinds, and the next query runs. The log names the panic.
5. A reply that does not read, or that passes a bound: the outcome `malformed` or `too-large`, with
   no panic.
6. A spoofed datagram from the target's address, with a guessed ID or not: it does not answer the
   attempt, so it is dropped and counted, and the attempt goes on. The real reply still answers
   it. A datagram from another address is dropped by the kernel, because the socket is connected,
   or, where it came before the connect, ignored by the attempt, and neither is counted.
7. A DoH server that answers with a web page or a redirect: the outcome `http`, with the status and
   the type, and no body.
8. No state. A crash or a restart loses nothing, because the route keeps no store.

### The ADR this feature needs

With this route, for the first time, a caller makes this server send packets to an address that
the caller chooses. So the decision gets an ADR of its own. Task 2 writes it with the next free
number: ADR-338, after the ADR-337 that feature 02 holds (review DC-A-018). Its title: "The DNS
client asks one server one question for an operator, within limits, and `tadoru dig` asks from its
own process (supersedes part of ADR-043)".

The ADR supersedes part of ADR-043 (Zeus decision 341, review A338-002). ADR-043 says that, with
validation on, every query that the server sends carries DO and CD. The DNS client sends the bits
that the person asks for, because a reply of the DNS client never goes into the cache. ADR-043
still holds for every query of a resolution. Its points:

1. `POST /api/dns-client` takes `operator` or `admin`. The kernel's word on the socket does not
   prove a caller for it, by point 2 of ADR-093. It is a new power of a diagnostic tool, not the
   power of `forwarders`.
2. The target follows `dns_proto::ip_net::sendable` for each attempt, through a pure rule in
   `tadoru_core::destination`. The IPv4 address inside a form of translation meets the IPv4 rule.
   The forms are the well-known prefix of RFC 6052, the local-use prefix of RFC 8215 and the
   prefixes of `rebind_nat64`. RFC 6052 reads each of them. The forms are also 6to4, the compatible
   form and the translated form. The compatible form leaves out `::` and `::1`. Inside
   `64:ff9b:1::/48`, the four layouts that fit in a /48 must each pass, unless a prefix of
   `rebind_nat64` names the layout. Private addresses pass. The bound DNS listeners of this server
   on loopback pass for their own transport. The binary runs the rule before any packet, and `ask`
   runs it before each socket. `sendable` does not change.
3. One query at a time and 60 in any minute, for the whole server, across every account, token and
   listener, with the burst taken. The task charges the window as it accepts a query. A target
   that the rule refuses charges nothing. Each query has one deadline, 15 seconds after it is
   accepted.
4. The request holds the question and the target alone, never the octets of a message. A host name
   is looked up once, and the address is pinned. DoH sends `POST`, follows no redirect, and shows
   the status and the type of a reply that is not DNS, never its body. No field turns off the check
   of a certificate.
5. The task writes one log line for each query, with no name where `store_names` is off, and no
   audit row.
6. `tadoru dig` asks in its own process, with no rule of the route, and with every check of a
   certificate.
7. The limits do not protect against a translated or routed destination, or a slow scan within the
   rate. The manual says so.
8. The query carries the DO and CD bits that the person asks for, and an OPT record only where
   `edns` is true. This supersedes ADR-043 for the DNS client alone. ADR-043 still holds for every
   query of a resolution, whose reply feeds the cache.

### Decisions

The maintainer answered the seven questions of the plan on 2026-11-06, with the picks of the draft
(Zeus decisions 270 to 273).

1. The role: `operator` or `admin`, and a viewer gets `403` (decision 270). Any role was refused,
   because a read-only account then makes the server send packets inside the network.
2. `tadoru dig`: in its own process, with every check of a certificate (decision 273). The way
   through the socket was refused, because `dig` then fails while the server is broken.
3. The targets: public and private addresses, and the DNS listeners of this server on loopback.
   Other loopback, link-local, multicast and broadcast addresses are refused (decision 271).
4. A host name of the server: looked up through this server, with the address pinned, and one
   deadline across AAAA, A and the exchange (decision 273).
5. The rate: one query at a time for the whole server, and 60 in any minute. The burst is taken.
   One limiter holds every account, token and listener of the API (decision 272).
6. The repeats: one query for each attempt, and one retry over TCP after TC, which a person can
   turn off. The reply shows both attempts (decision 273).
7. TLS: no field turns the check of a certificate off (decision 273).

Zeus decided these after the review r1, while the maintainer was away. They are logged for the
review of the maintainer:

8. Where the rule of the target runs (Zeus decision 278). The handler takes the permit, and the task
   of the binary runs the rule on the addresses of the request before any packet. It answers
   `Refused`, and the handler maps it to `422`. The window is charged only after the task accepts.
   The task writes the log line of a refused request. The pure rule lives in
   `tadoru_core::destination`. A copy of the listeners in `ApiState` was refused, because a second
   copy of a set that the binary owns can lag it.
9. Metadata services at addresses that the rule takes, such as `fd00:ec2::254` and
   `100.100.100.200`. The doc names them in "What the limits do not do", and the rule adds no
   refusal for them (Zeus decision 279).
10. The TTLs of a DoH reply: as the server sent them, with `Age` shown apart.
11. The metric is `dns_client_attempts_total`, because it counts attempts.
12. Inside `64:ff9b:1::/48`, the rule reads only the layouts that fit in a /48: 48, 56, 64 and 96
    bits. It refuses where any of them gives a refused IPv4 address (Zeus decision 280, review
    DC-C-001). A `rebind_nat64` prefix that covers the address decides its layout, so an operator
    whose network uses the /48 can name it there.
13. ADR-338 supersedes part of ADR-043 (Zeus decision 341, review A338-002). The DNS client sends
    the DO and CD bits that the person asks for. Its reply never goes into the cache, so the reason
    of ADR-043 does not hold for it.

## Tasks

Each task that adds a route or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. Each task is one commit of about 400
changed lines of code and docs, with its tests on top. Every part of the route lands before the
route, so the route lands with its whole behavior (review DC-P-014).

- [x] 1. Docs: this feature file. It passes the size of one commit, as the files of features 01 and
      02 did, and Zeus takes the size exception for it. In the same commit (review DC-A-018):
      - the row of phase 11 in `docs/README.md` says that the doc of feature 03 is written
      - the row E12 of `99-reference/admin-portal-gaps.md` no longer says that the file does not
        exist
- [x] 2. Docs: the ADR of "The ADR this feature needs", in `docs/00-project/02-decisions.md`. In the
      same commit:
      - `00-project/01-architecture.md`: the route asks the binary over a channel, `resolver` holds
        the DNS client, and `core` holds the form and the rule of a target
      - the row E12 of `99-reference/admin-portal-gaps.md`, as designed
      - `00-project/03-rfc-index.md`: rows for RFC 3056, RFC 2765, RFC 8215 and RFC 8310 where they
        have none, as cited
      - the term "DNS client" in `99-reference/glossary.md`
- [x] 3. `core` and `config`: `tadoru_core::Forwarder::parse`, the reader of an entry of
      `forwarders`, moved from `config/src/server.rs` with no change of behavior. `config` calls it.
      Tests: every test of the entries of today passes unchanged, and each refusal keeps its words.
- [x] 4a. `core`: `ClientTarget` and its reader, beside `Forwarder::parse`, with the helpers of
      the reader that the two share in `forwarder.rs` (Zeus decision 379, review CT-A-008). Tests:
      - each form of `ClientTarget`, its default port for each transport, and each refusal: port 53
        for TLS and QUIC, an `https` target with no path, and `resolver.123`
      - a name under `onion` refused in every form, in any case, with a final dot and with
        addresses, and `notonion` and `onion.example` taken (Zeus decision 378, review CT-C-001)
      - a path with parentheses, with addresses and without, and a parenthesis with no `)`, and a
        list that names an address, refused (review CT-C-002)
      - a property test of drawn targets and of text of any shape
- [x] 4b. `core`: the rule of the target in `destination`: `client_allowed` with its five steps,
      and the RFC 6052 helper that `Rebinding` now calls. Tests:
      - each address that `sendable` refuses, and a private address taken
      - each form of translation, with an allowed and a refused IPv4 address inside. The forms
        are the /96 prefix, a `rebind_nat64` /64 prefix, the translated and compatible forms, and
        6to4.
      - inside `64:ff9b:1::/48`: an address whose four layouts each give an allowed address,
        taken. A /48 address that carries `169.254.169.254`, refused. `64:ff9b:1::808:808`,
        refused, and taken where `rebind_nat64` names `64:ff9b:1::/96` (review DC-C-001)
      - a prefix of `rebind_nat64` of a length that RFC 6052 does not allow refuses every address
        inside it (review CT-A-009)
      - `::1` with a listener there taken, and `::` and `::1` not read as compatible
      - a loopback listener for its own transport taken, and refused for another transport, for an
        address of no listener, and after the listener is gone from the list of `DnsListener`
      - the full text of a loopback refusal, itself and inside a form (review CT-A-001)
      - a property test against an oracle that reads each form by the text of its RFC (reviews
        CT-C-003 and CT-A-002)
      - control: every test of `Rebinding` passes unchanged
- [x] 5a. `core` and `resolver`: the question and the bounds of a query in
      `tadoru_core::client_query` (`ClientQuestion`, `PayloadSize`, `AttemptTime`), and
      `resolver::dns_client::ClientQuery`, with its server pinned to an address of its target, its
      OPT record, its IDs and its padding (decision 494). No socket. Tests: each refused type and
      class, each bound, each bit of the query, the ID of each transport, the padding at the edge of
      128 octets, and the pinning of a server.
- [x] 5b. `resolver`: `Gate`, and the rules of a reply on its octets (`Sent::judge`), with a walk
      of the whole message that leaves the data of a class other than IN unread (decisions 493 and
      495). Tests: each rule of a reply (QR, the opcode, the count, the question with another case,
      each ID rule), alone and together, the case of the server kept, a reply with no question on a
      stream, a CH A in its two forms, the gate with a listener that closes, and property tests
      against an oracle of the rules and against `Message::parse`.
- [x] 5c. `resolver`: the outcomes of an attempt and of a query (`AttemptOutcome`, `Attempt`,
      `ClientReply`). Tests: the message of the last attempt that answered, the outcome of the
      query, the words of the outcomes, and the texts of a timeout and a refusal.
- [x] 6. `resolver`: the attempt over UDP, on a connected socket. It owns its socket from the
      `SocketBudget`, follows the outbound rules, reads into 4097 octets, holds the deadline, and
      checks the gate. Tests against a fake server on loopback:
      - an answer, and the time of the attempt
      - a datagram from the target with another ID, and one with the right ID and a wrong question,
        before the real one: each dropped and counted, and the real one answers (review DC-A-007)
      - a datagram of 4097 octets: dropped and counted
      - a server that does not answer: `timeout`, with the last rule broken in `problem`
      - a full socket budget: `local`
- [x] 7. `resolver`: the attempt over TCP, and the retry after TC, each through the gate. Tests:
      - an answer over TCP
      - a datagram with TC, with and without the retry, with `Gate::Route` and `Gate::Local`, and a
        retry that the gate refuses
      - a UDP listener and a TCP listener on loopback, with the TCP listener removed from the watch
        between the UDP attempt and the retry: the retry is `refused` (review DC-C-002)
      - a retry that fails: `message` is the UDP reply with TC
      - a closed port: `unreachable`, and a retry with less than 100 ms left
- [x] 8. `resolver`: the attempt over DoT, with a function for one exchange from the parts of `Dot`:
      no pool, an owned connection and driver, and the time of the handshake. The name of a
      certificate for an address and for a host name. Tests with a test certificate:
      - an answer over DoT, and no reuse of its connection by a second query
      - a certificate for another name, and an address that the certificate does not list: `tls`
      - a handshake that stalls past a short deadline: the attempt and its driver end
- [x] 9. `resolver`: the attempt over DoQ, from the parts of `Doq`: an owned endpoint, the ALPN
      `doq`, an ID of 0, the length field, and the close of the endpoint with no wait past the
      deadline. The socket keeps its place in the budget until it closes. A query without EDNS has
      its QUIC packets padded (RFC 9250 section 5.4), or the attempt refuses it with a clear message
      where quinn cannot pad them (decision 494). Tests:
      - an answer over DoQ
      - a server that sends a nonzero ID, and a length field that does not match the stream:
        `malformed`
      - repeated queries leave no endpoint open, and a full socket budget gives `local`
      - [x] 9a. `resolver`: the parts that `over_doq` stands on: the register of the sockets of a
            query (`Lingering`, decision 518), the DoQ client of `Transports` with resumption off,
            `Broken::Stopped` and `Unsent::NotQuic` (decision 523)
      - [x] 9b. `resolver`: `over_doq` on the parts of 9a, and its tests (decision 523)
- [x] 10. `resolver`: the attempt over DoH, from the parts of `Doh`: `POST`, the pinned address, no
      redirect, the bound of the body, and `age` apart from the TTLs. With it comes `ask`, the one
      entry for every transport, which calls `ask_plain` for a plain server and the attempt of DoT,
      DoQ or DoH for the others, and the attempts `over_*` become crate-private (review DD-A-007).
      Tests:
      - an answer, with `application/dns-message`, and a reply with an `Age` header whose TTLs stay
      - a `404`, a `200` with `text/html`, and a `302` to loopback: `http`, with the status and the
        type, no body, and no connection to the `Location`
      - a body of a valid message and junk past 65535 octets: `malformed`
      - a body with the DNS type that does not read: `malformed`, and no octet in the reply
      - [x] 10a. `resolver`: `over_doh`, with the DoH client of `Transports`, `Unsent::NotHttps` and
            `Broken::Http`, on HTTP/2 that the attempt drives itself
      - [x] 10b. `resolver`: `ask`, the one entry for every transport, with `ask_plain` and the
            `over_*` crate-private
      - [x] 10c. `resolver`: the clock after the judge over UDP, TCP and DoT too, as over DoH and
            DoQ (`step::judged`, review DH10-003). Tests: a verdict at the deadline for each, on a
            clock that the test gives
- [x] 11. `zone`: `zone::record_line`, the writer of the export made public, and `zone::addable`,
      shared with the record change, with the types that a zone file cannot hold as data. Tests: a
      line of each type of `HELD`, of MINFO and of an unknown type, each read by `zone::read_line`
      to the same record. An escaped name, empty data, and each reason of `addable`, `not-data` with
      type 200 included. It landed as 867891071.
- [x] 11b. `dns-proto`: an additive reader for the DNS client that keeps the record data of a class
      other than IN as octets, with the walk of 11.03 task 5b moved into it. A name inside the data
      of a type of RFC 1035, such as NS, CNAME, SOA, PTR or MX, of any class, is written out in full
      before the data is kept raw, so a pointer such as `c0 0c` in a CH NS of `version.bind` does
      not point into another message. The server's `Message::parse` does not change (decision 501).
- [x] 12. `api`: `DnsClientReply` and the conversion from the octets of a reply, with its bounds, on
      a blocking thread. A new fuzz target `dns_client_reply` reads any octets as a reply (review
      DC-P-012). Its oracle: the conversion never panics. A record has a `zone_line` only where it is
      of class `IN` and `addable` takes its type, and then `zone::read_line` reads it to the same
      owner in its case, type, TTL and octets of the data. A record of class `IN` that `addable`
      takes and that has no `zone_line` has the reason `data`, and its generic line, which the
      target writes itself, does not read back either. Each other record has no `zone_line`, and
      the reason of `addable` or `class`. The seeds cover each catalog, compressed names, escapes,
      unknown types, type 200, data that stays opaque, data that breaks a rule of its type, a CAA
      whose tag has a capital, and the bounds. A test breaks the writer and sees the
      oracle fail. Tests:
      - a reply with each section, an OPT record with two Extended DNS Errors, and an unknown type
      - the extended response code joined into `rcode`
      - a reply of 65535 octets of compressed names of 255 octets: `too-large`
      - a deadline that passes before the closure starts: the closure does nothing, and the permit
        drops. A deadline that passes during a long conversion: it stops at the next 256 records.
        Each answers `timeout` with the attempts and no `message` (review DC-C-003)
      - [x] 12a. `api`: `DnsClientMessage`, `convert` with its bounds and its clock, the fuzz target
            `dns_client_reply` with its oracle and its seeds, and `InfoCode::name` made public
            (Zeus decision 558)
      - [x] 12b. `api`: `DnsClientReply`, its server, its attempts and the words of the outcomes,
            `Unconverted`, and the blocking thread with its flag, its deadline and the permit
- [x] 13. `api`: the checks of the request through `ClientTarget::parse`, and `DnsClientControl`
      with its permit, its window and the handle that the task charges. The types of the channel,
      with the actor and the permit inside. No route and no task yet (review DC-A-013). Tests:
      - each refusal of each field, and each refused type
      - a second query while one runs: busy, and charged nothing
      - 60 quick queries taken and the 61st refused with its wait, and the window at a minute
        boundary
      - two callers at once, from two listeners: one runs
      - [x] 13a. `core` and `api`: the checks of the request (`DnsClientQuery::check`), each refusal
            a `422 unusable-query` that names its field in `setting`. No refusal and no `Debug`
            shows the text of `server`: `ClientTargetError` withholds the text that it refused,
            and `UrlPath` its path in `Debug` (reviews CC-P-001 and CC-P-002, Zeus decision 578)
      - [x] 13b. `api`: `DnsClientControl`, with its permit, its window, the ask and the decision of
            the task, which sets the deadline as it accepts (review CC-P-003, Zeus decision 578)
- [x] 14. `tadoru`: the task of the binary that answers the channel. It spawns a task for each
      query. That task runs the rule on the addresses of the request, against the listeners that the
      binary holds bound. It answers `Refused`, or it accepts and charges the window, which sets
      the deadline and tells it to the handler (review CC-A-005). Then it calls `ask` with
      `Gate::Route` and that deadline, and answers with the reply. The
      listener reconciler publishes the `DnsListener` list on its watch. It owns the log line and
      `dns_client_attempts_total`. `manual/observability.md`. Tests:
      - a refused target: `Refused`, the window not charged, and the `warn` line written
      - a handler that goes away: the query ends at the deadline, its log line is written, and the
        permit drops after the last socket closes
      - the log line with `store_names` on and off, and the switch turned off during a query
      - a query that panics: the handler gets no answer of the task, and the next query runs. Its
        `503` comes with the route, in task 16
      - [x] 14a. `tadoru`: the leases of the DNS listeners and the list that the rule reads, with
            the end of a task at a return, a panic and an abort, UDP and TCP apart (review CT-P-002)
      - [x] 14b. `tadoru`: the shape of the answer from what the attempts of `ask` gave: the
            server, each attempt and the outcome of the query, with no task yet
      - [x] 14c. `tadoru`: the task, with the rule, the acceptance, the network part in a task of
            its own, the cleanup that keeps the permit until the sockets close, the drain warning
            and the supervisor of each task (reviews CT-P-003 to CT-P-006)
      - [x] 14d. `tadoru`: the log lines with an allowlist of their problems, and
            `dns_client_attempts_total` (review CT-P-001)
- [x] 15. `tadoru`: a server named by its host name, looked up through `flatten_lookup` for AAAA and
      A at the same time, inside the deadline, with the rule of the target on each address and the
      address pinned. Tests:
      - a name with an allowed and a refused address: the allowed one, pinned for the retry too
      - a name whose answer changes between the lookup and the connect: the pinned address stays
      - a name with refused addresses alone: `refused`, and no query leaves
      - a name that does not resolve, a name that the rebinding check stops, and `Lookup::Skipped`:
        `unresolved`
      - a lookup that does not end in `timeout_ms`: `timeout`, with no attempt
      - a `tcp://` host name, and an `h3://` host name: each looked up, pinned, and asked over its
        transport alone (11.05 task 21, decision 679)
      - [x] 15a. `pipeline`: a line of a refusal of the rebinding check names its question only
            where names were on as the resolution started and are on as the line is written, for
            every caller, and a lookup of the server names no question in a line of the resolver
            (reviews CN-P-002, CN-A-001 and CN-X-001, Zeus decisions 704 and 706)
      - [x] 15b1. `tadoru`: the lookup of AAAA and A, the rule on every address, the pin, the bound
            of what is shown, and their tests
      - [x] 15b2. `tadoru` and `pipeline`: the cut of the lookup before the deadline of a
            resolution (`DnsService::lookup_deadline`), the reads of the clock around it, and an
            NXDOMAIN before the cut, with their tests (reviews CN-A-002, CN-X-002 and CN-A-006, Zeus
            decision 708)
- [x] 15c. `pipeline` and `tadoru`: a lookup of the server keeps the fact that its resolution ran
      out of its deadline, so the query of the DNS client is `timeout` and not `unresolved` where it
      joins an older shared resolution that ends before the cut of the route (review CN-Y-001, Zeus
      decision 710). The cut of task 15b2 starts with the query, and a joined resolution can end
      first, or a reload can shorten the deadline after the route read it. Today such a query is
      `unresolved`, with the hint that no upstream answered in time. Tests:
      - lookups of AAAA and A against a silent upstream already run when the route joins them:
        `timeout`
      - a reload that shortens the resolution deadline between the read of the route and the
        lookup: `timeout`
- [x] 15d. `pipeline` and `tadoru`: a chain question of the chase that times out on its own short
      attempt, while the chase still has time, keeps that cause, so the chase that it leaves
      unjudged says `timed_out` and the query is `timeout` and not `unresolved` (review CR-Y-001,
      Zeus decision 723). Before this task, `ask_unjudged` dropped the error of the chain
      question, and the chase ended `Unjudged::Unknown`. A conclusive verdict such as Bogus, and a
      failure that is no timeout, stay false. Tests, those of a forward with one attempt of 200
      ms, no retry and a resolution deadline of 5 s, and the answer signed while every DS and
      DNSKEY question stays silent:
      - `pipeline`: the lookup of the server answers SERVFAIL with `timed_out`, also where the
        chain question goes through another forward. The controls, with an attempt of 2 s: the
        same chain questions answered at once with SERVFAIL, or over TCP with bytes that do not
        parse, say nothing of time (reviews CT-A-005 and CT-A-006)
      - `pipeline`: a chain question of a walk that runs out of its deadline while it primes the
        root, and one of the walk of a stub whose server stays silent past the deadline of the
        chase, are `Unjudged::Late` (reviews CT-A-003 and CT-A-004)
      - `tadoru`: through the route, the query is `timeout`, with no hint of the rebinding check
- [x] 16. `api`: `POST /api/dns-client`, with the role, the forgery token, the guard row that needs
      a credential on the socket, and each answer of the table. `manual/api.md`,
      `manual/dns-client.md` (new, with its rows in `manual/README.md` and `README.md`),
      `manual/troubleshooting.md` and `manual/accounts.md`. Tests:
      - an operator asks a fake server through the whole channel, and the answer holds the message
        and the times
      - a viewer: `403`. A session with no forgery token: `403`. The socket with no token: `401`
      - a refused target: `422 target-refused`
      - a body past 16 KiB, a slow body, an unknown field, and a content type of text
      - a table test of each outcome and each status of the route, 408 and the 503 `busy` included
      - a query whose task panics answers `503 dns-client-unavailable`, and the next query runs
        (moved from task 14, review CT-A-005)
      - the forms `tcp://` with a host name and `h3://`, and the transport `h3`, in the route, the
        page and the OpenAPI document, with an answer over HTTP/3 that names `h3` and the status
        200 (11.05 task 21, decision 679)
      - the line of the end of a query and the line of a refused target (`log_ended` and
        `log_refused`) name the question and the host name only where `store_names` was on as the
        query was accepted and is on as the line is written, the rule of task 15a. A test turns
        names on during a held query, and the line holds no name (review CN-A-001, Zeus decision
        708)
      - [x] 16a. `tadoru`: the rule of names of decision 708 in `log_ended` and `log_refused`, with
            the Design of "The log and the metric" (review CR-P-005)
      - [x] 16b. `api`: the route, its guard row with the 10 seconds of the body from the head, its
            document and every page of the manual, in one commit (reviews CR-P-001 to CR-P-007,
            Zeus decision 713)
- [x] 17. `tadoru`: the query of `tadoru dig`, with no public command yet (review DC-C-004). A
      function of the binary does five things:
      - it builds a `ClientQuery` from the options
      - it reads the server through `ClientTarget::parse`
      - it takes its default server from `node.toml`
      - it looks a host name up through the resolver of the machine
      - it calls `ask` with `Gate::Local` and the checks of a certificate

      Tests, through the function:
      - each option builds its field
      - a query against a running server, and one with no server and no config root
      - a certificate for another name: refused
      - a `tcp://` host name and an `h3://` target, each over its transport (11.05 task 21)
- [x] 18. `tadoru`: the command `tadoru dig`, with its flags, the text of the sections with each
      control character escaped, `--json`, and the exit codes, in one commit. `manual/cli.md`, which
      `tadoru/tests/manual.rs` holds to the flags. Tests:
      - each flag reaches its option
      - an Extended DNS Error whose text holds `ESC` and a line end prints them escaped
      - `--json` prints what the route answers for the same reply
      - the exit code of each outcome
      - `--transport h3`, and `tadoru dig @h3://...` and `@tcp://name`, in `manual/cli.md` (11.05
        task 21, decision 679)
- [x] 18a. `config` and `tadoru`: the read of the trust store has a bound (review DG-Y-001, Zeus
      decision 737). Today `TrustStore::load` reads `SSL_CERT_FILE` and `SSL_CERT_DIR` with no size
      limit and no check of the file kind. A FIFO there stops the start of the server and
      `tadoru dig` over TLS. Each read takes only regular files, up to a cap. The error names a
      refused file. Tests: a FIFO, a link to a FIFO, and a file over the cap each fail at once,
      with their path in the words. [about 150]
- [x] 19. Tests and docs: the exit criterion of the phase. It changes no code that runs. Tests:
      - the route asks a test server over UDP, TCP, DoT, DoH, DoQ and DoH on HTTP/3, and answers
        each with the message and the time it took
      - `tadoru dig` does the same for each transport, `h3` included (11.05 task 21)
      - the `zone_line` of the records of an answer go into a zone through
        `POST /api/zones/{id}/records`

Notes for Zeus:

- 19 tasks: 2 of docs, 17 of code and tests. Of high risk: 2 (an ADR) and 3 to 18. Each does one of
  these:
  - it reads octets from servers that anybody runs, or prints them
  - it decides what this server sends where, and who can make it send
  - it checks a certificate or pins a resolved address
  - it moves the reader of an entry of `forwarders`

  Tasks 17 and 18 are high risk now (review DC-A-013). Of medium risk: 1 and 19. Task 19 changes no
  code that runs.
- The console needs tasks 12 and 16 for its page: the shape of the answer and the route. Its "Add to
  a zone" needs no task of the server: the record change exists. The console keeps the
  `Idempotency-Key` and the `If-Match` of that route.
- One new fuzz target: `dns_client_reply` in `api` (task 12). `AGENTS.md` lists it, and Zeus edits
  that file.
- No new row of `server-requests.md` is needed. The row of 11.03 covers the page.
- Feature 05 adds `tcp://` to `forwarders`, and a DoH forwarder over HTTP/3. Where it lands, the DNS
  client takes `tcp://` as a server form, and HTTP/3 as a transport, in a task of that feature.
- Feature 08 decides whether the encrypted transports of the DNS client go through the outbound
  proxy.

## Testing

- **Each transport answers.** A test server with a UDP, a TCP, a DoT, a DoH and a DoQ listener
  answers one question over each. The answer holds the message and the time of each attempt.
- **The rule of the target holds for each attempt.** `127.0.0.1:22`, `169.254.169.254`,
  `64:ff9b::a9fe:a9fe`, `64:ff9b:1:a9fe:a9:fe00:808:808`, `224.0.0.1` and `0.0.0.0` are refused.
  A refused target charges no place of the window. `192.168.1.1` is taken. A listener of
  the test server on `127.0.0.1` is taken for its own transport, and refused for another, the retry
  over TCP included.
- **The admission holds across callers.** A second query while one runs is `429`, and the 61st in a
  minute is `429`, from any account and any listener.
- **One deadline holds the query.** A lookup, a UDP attempt and a TCP retry end inside 15 seconds,
  and the request inside 35.
- **No socket outlives its query.** A stalled handshake ends at the deadline, and no endpoint or
  connection stays.
- **A viewer cannot ask**, and the socket gives no operator.
- **A web server is not read.** A DoH target that answers with a page or a redirect gives `http`,
  with the status and the type, and no octet of the page.
- **A cut reply is not an answer.** A valid message with junk past a bound is `malformed`.
- **A spoofed datagram is dropped.** One with the right ID and a wrong question does not end the
  attempt, and the real reply answers.
- **An answer goes into a zone.** The `zone_line` of each record that a zone can hold reads as a
  line of `add`, and the record change takes it.
- **`tadoru dig` needs no server**, keeps the checks of a certificate, and escapes the text of a
  server.
- **Fuzz.** `dns_client_reply` for the conversion, and `message_parse` of `dns-proto` for the
  reader under it. Each runs a smoke campaign of 60 seconds in its task.

**As built in task 19.** The exit criterion has three tests, each on loopback with no network,
and each on servers that the tree had already: the plain UDP and TCP servers of the tests of the
task, and the DoT, DoH, DoQ and HTTP/3 servers of `resolver::testing::Peer`. Each wait has a bound
of seconds that fails rather than hangs.

- `dns_client_route::tests::exit::the_route_asks_over_each_transport_with_the_message_and_its_time`
  asks `POST /api/dns-client` on the socket of the API, through the guard, the handler, the
  channel, the real task and the real network part. The six servers are in the list of the
  listeners, so the rule passes each one for its own transport. Each answer is `200` and
  `answered`, with one attempt of its transport, the message with its question, and an
  `elapsed_us` above 0. The handshake of an encrypted transport is inside that time, and UDP and
  TCP have none. DoH and HTTP/3 show the status 200.
- `cli::dig::tests::each_transport_answers_with_the_message_and_its_time` asks the same six
  servers through `cli::dig::ask`, as `tadoru dig` does, with the TLS clients of the roots of the
  four servers in place of the trust store of the machine. The text of the command names the
  transport of the server and of the attempt, with its time, and the exit code is 0.
- `dns_client_route::tests::exit::the_zone_lines_of_an_answer_go_into_a_zone` asks a DoH server
  that answers with nine records and a SOA, each with a TTL of 3600, which is not the 300 of the
  zone. Seven of the records have a `zone_line`, and each is the line that the test writes by
  hand: the text forms of A, AAAA, MX, TXT with quotes, a backslash and an octet past ASCII, SRV
  and CAA, and the generic form of an unknown type. The record of class CH, the RRSIG and the SOA
  have none, with
  the reasons `class`, `signer-type` and `soa`. The seven lines go as they are in `add` of
  `POST /api/zones/{id}/records` on the same socket, each is `applied`, and the records of the
  zone after the change are those before it and the seven lines, octet for octet, with the serial
  of the SOA moved once.

## References

- `02-forwarder-and-cache/01-upstream-client.md` - the client of a forwarder.
- `08-encrypted-transports/04-encrypted-forwarders.md` - DoT, DoH and DoQ of a forwarder, and the
  form of an entry.
- `05-recursive-resolver/01-iterative-resolution.md` - the rule of the addresses that a query can
  go to, and the budget of a resolution.
- `06-advanced-cache/04-cache-api.md` - a route that asks the binary over a channel.
- `09-authoritative-zones/04-zone-files.md` - the forms of the data of a record in a zone file.
- `09-authoritative-zones/07-zone-types.md` - the record change.
- `09-authoritative-zones/09-acme-dns01.md` - the lookup as the server itself.
- `03-config-store-and-api/12-privacy-levels.md` - `store_names` and the log.
- ADR-025, ADR-073, ADR-093, ADR-101 and ADR-336 in `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` and `04-tools.md` - the DNS client page.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035), [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766),
  [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891), [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858),
  [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484), [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250),
  [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914), [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597),
  [RFC 6052](https://datatracker.ietf.org/doc/html/rfc6052) and [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457).
