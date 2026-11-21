# PROXY Protocol

Tracked in [#71](https://github.com/bitcldr/tadoru/issues/71).

## What

A load balancer in front of this server hides the client. Every query then arrives from the
address of the load balancer, and every client looks like one machine. The PROXY protocol of
HAProxy fixes this. The load balancer puts a short header in front of the data it relays. The
header names the client and the address that the client reached.

This file reads that header on the plain UDP and TCP listeners of `listen` and on the DoT listeners
of `tls_listen` (`01-dot.md`). The DoH listener of feature 02 uses the same reader. A list in
`node.toml`, `proxy_protocol_from`, names the load balancers. A source in the list must send a
header, and a source outside it never has a header read. The client that a header names fills the
delegated part of the identity (ADR-033). So client groups, the recursion access list, the rate
limits and the query log see the phone and not the load balancer.

## Why

A homelab often has one public address and one reverse proxy, such as HAProxy, nginx or Traefik.
That proxy shares port 443 or 853 between several services. Behind it, this server sees one
client. The client model of `04-blocking-and-first-deploy/05-client-identity.md` then puts
every query in one client and one group. The per-client policy that ADR-015 puts in the core
stops working. The rate limits of `05-recursive-resolver/07-rate-limiting.md` also count every
client against the load balancer, and the first busy minute drops everybody.

The phase exit criterion asks for the PROXY protocol on UDP and TCP behind a load balancer.

The header is a claim, and the danger is the same as for EDNS Client Subnet. A header from a
stranger lets that stranger choose its own address. It can then pass the recursion access list,
take the rules of another client, or spend the rate limit of a victim. So the server reads a
header only from a source that the operator names.

## Spec

The PROXY protocol is not an RFC. HAProxy publishes it as
[proxy-protocol.txt](https://github.com/haproxy/haproxy/blob/master/doc/proxy-protocol.txt), and
the section numbers below are those of that text. Where this list says that the text asks for a
thing, the text words it as a recommendation rather than as a must.

### Rules for every version

- The sender puts the header at the start of the connection, before any data of the protocol
  that it relays (section 2).
- The receiver must be configured to receive the header. It must not try to guess whether a
  header is present (section 2). The text says that this rule prevents one port from serving
  public and private access at once. The Design section says where this server parts from that.
- The header goes one way. The receiver sends no header in its answer.

### Version 1, the text form (section 2.1)

- The header is one line of US-ASCII text that ends in CR LF. It starts with `PROXY` and a
  single space.
- The protocol word comes next. It is `TCP4`, `TCP6` or `UNKNOWN`. Version 1 has no form for UDP.
- With `TCP4` or `TCP6`, four fields follow, each after one space. They are the source address,
  the destination address, the source port and the destination port.
- An address is in the text form of its family. A port is a decimal number from 0 to 65535.
- The longest line, CR LF included, is 107 characters. A receiver that sees no CR LF within the
  first 107 characters can refuse the line.
- With `UNKNOWN`, the receiver ignores the rest of the line. The text asks the receiver to accept
  the connection and to use the real addresses of the connection.

### Version 2, the binary form (section 2.2)

- The header starts with a fixed 12-octet signature:
  `0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A`.
- Octet 13 holds the version in its high four bits and the command in its low four bits. The
  version must be 2. The command is `LOCAL` (0) or `PROXY` (1). A receiver must drop a connection
  with another value in either half.
- `LOCAL` means the sender made the connection for itself, for example as a health check. The
  receiver must accept it and must use the real addresses of the connection. It ignores the
  address block.
- Octet 14 holds the address family in its high four bits: `UNSPEC` (0), `INET` (1), `INET6` (2)
  or `UNIX` (3). Its low four bits hold the transport: `UNSPEC` (0), `STREAM` (1) or `DGRAM` (2).
  A receiver must refuse any other value.
- Octets 15 and 16 are the length of the rest of the header, in network order.
- For `INET` the address block is 12 octets: the source address, the destination address, the
  source port and the destination port. For `INET6` it is 36 octets, and for `UNIX` it is 216.
- Type-length-value entries (TLV,
  [Wikipedia](https://en.wikipedia.org/wiki/Type%E2%80%93length%E2%80%93value)) can fill the
  rest of the length. Each one is a type octet, a two-octet length and the value. A receiver
  can ignore a type it does not know.
- `DGRAM` is the form for UDP. A datagram has no connection, so each datagram carries its own
  header.

## Design

### Where the code lives

The reader of the header is `crates/server/src/proxy.rs`. It is protocol logic, so it is written by
hand (ADR-001). It does no IO and holds no async code, the same rule as `dns-proto`. The crate map
of `00-project/01-architecture.md` already gives the PROXY protocol to `server`. No other crate
reads the header, so it needs no crate of its own.

```rust
/// What a PROXY header says, after it was read in full.
pub enum Header {
    /// The sender relayed a client. `source` is that client, `destination` the
    /// address the client reached on the sender.
    Proxied { source: SocketAddr, destination: SocketAddr },
    /// The sender spoke for itself: version 2 `LOCAL`, version 1 `UNKNOWN`, or an
    /// address family with no IP address in it.
    Local,
}

/// How far the reader got.
pub enum Read {
    /// The header is not complete. Read exactly `more` octets, then call again.
    Incomplete { more: usize },
    /// The header is complete and took `length` octets of the input.
    Complete { header: Header, length: usize },
}

/// Read a header from the start of `input`, which arrived over `carrier`.
pub fn read(input: &[u8], carrier: Carrier) -> Result<Read, Refusal>;
```

`Carrier` is `Stream` or `Datagram`. `Refusal` names the reason, and the metric label below reads
it.

The reader never asks for an octet past the header. For version 2 it asks for 16 octets, then for
the length that they name. For version 1 it asks for one octet at a time until the line feed. So
the first DNS octet or the first octet of the TLS handshake stays in the socket for the code that
reads it next. No wrapper stream holds octets that a reader took too early.

Rejected: a reader that takes a buffer of 107 octets in one read and gives back the rest. That
needs a stream type that replays the rest, both for TCP and for TLS. The cost of the octet reads is
at most 107 small reads once per connection.

### What the reader accepts

- Version 1 on a stream, with `TCP4`, `TCP6` or `UNKNOWN`. Version 1 on a datagram is refused,
  because the text defines no UDP form.
- Version 2 with `LOCAL`. The reader checks the signature, the version, the command and the
  512-octet bound. Then it skips the octets that the length names and gives `Header::Local`. It
  reads no family, no transport, no address block and no TLV entry, because section 2.2 tells the
  receiver to ignore them. So a health check with odd octets there still gets through.
- Version 2 with `PROXY`. The transport half of octet 14 must match the carrier: `STREAM` on TCP
  and `DGRAM` on UDP. The `UNSPEC` transport is refused.
- With `PROXY`, the `UNIX` and `UNSPEC` families give `Header::Local`. A client that reached the
  load balancer over a Unix socket lives on that machine, so the load balancer is a fair name for
  it.
- An IPv4 address written as an IPv6 mapped address, `::ffff:192.0.2.1`, becomes `192.0.2.1`. A
  selector names an IPv4 client in IPv4 form (`check::not_a_mapped_client`), so a mapped address
  otherwise matches nothing.
- The whole header is at most 512 octets. A version 2 length past that is refused before its
  octets are read. Version 1 stops at 107.
- With `PROXY`, each TLV entry must fit inside the length. The reader walks them and keeps none.
  Ignoring the CRC32C checksum entry is allowed, and checking it needs a checksum crate for data
  that TCP already checks.

### Who sends a header

`proxy_protocol_from` in `node.toml` names the load balancers, as an address or a subnet per
entry. It goes in `node.toml` because it names neighbours of this machine, as `ecs_trust` and
`rate_bypass` do.

| Setting               | Default | What it does                                                   |
| --------------------- | ------- | -------------------------------------------------------------- |
| `proxy_protocol_from` | `[]`    | Sources that must send a PROXY header, on every DNS listener    |

The list goes through `client_ranges` and `check::not_a_mapped_range`, the same as every list of
client rules. It holds 64 entries at most. Entries that together hold every address of a family
are refused, because they let every client on the internet choose its own address. A `/0` entry is
the plain case, and `0.0.0.0/1` with `128.0.0.0/1` is the same list written another way. Since
task 5b of `11-console-parity/06-transport-settings.md` (ADR-349), every public address of a family
is refused too, such as `["2000::/4"]`, which holds every IPv6 address that the registries
allocate. The list
changes with a revision, and a transport reads it for each connection and for each datagram from
the published snapshot. `DnsService` gains `expects_proxy_header(peer)` for that, beside
`admit_connection`. It reads the peer in its canonical form, because a dual-stack socket reports an
IPv4 peer as `::ffff:192.0.2.1` and the list holds IPv4 entries in the IPv4 form.

A revision can change the list while a connection is open, and `listeners.rs` keeps a connection
open where its listener stays. So each query carries the claims that its transport acted on, and
`DnsService::handle` checks them against the policy that admits that query. `QueryContext` gains
the field `relays`:

```rust
/// The claims a transport acted on, so that `handle` can check them against its own policy.
pub enum Relays {
    /// A peer on an IP socket.
    Ip {
        /// The transport read a PROXY header from the peer.
        proxy_header: bool,
        /// The HTTP sender and what the transport did with its header. `None` for plain DNS.
        http: Option<HttpClaim>,
    },
    /// A peer on `doh.sock`. The file mode trusts it, and it never sends a PROXY header.
    UnixSocket {
        /// The name of the HTTP header that named the client.
        header: Box<str>,
    },
}

/// The HTTP sender of a DoH request on an IP socket, with the header decision of the transport.
pub struct HttpClaim {
    /// The machine that spoke HTTP: the peer, or the source that a PROXY header named.
    pub sender: IpAddr,
    /// The name of the header that named the client. `None` where the transport did not trust
    /// the sender and so read no header.
    pub header: Option<Box<str>>,
}
```

A peer of a QUIC listener, DoQ or DoH over HTTP/3, gets a third variant, `Relays::Quic`, with
the HTTP claim of an HTTP/3 request. A header in front of a QUIC packet breaks QUIC, so that peer
never sends one, and the check never reads `proxy_protocol_from` for it. The plan had two variants,
and the code found that HTTP/3 reports `Transport::Https`, the transport of DoH over TCP, so the
transport alone cannot tell the check whether a header was possible. `Relays` holds a `Box<str>`,
so `QueryContext` is `Clone` and no longer `Copy`.

A peer on `doh.sock` has no address, and feature 02 reports it as `127.0.0.1:0`. That value
must never meet `proxy_protocol_from`, because a list that holds `127.0.0.1` then refuses every
request on the socket. So the variant says where the peer came from, and only `Relays::Ip`
reads the peer address. Rejected: a `bool` beside the placeholder. The placeholder then still
reaches the check of every reader that forgets the `bool`.

`handle` loads the policy once, as it does today, and runs the check before the rate limit. For
`Relays::Ip`, the check asks whether the peer is in `proxy_protocol_from` and compares the answer
with `proxy_header`. Where `http` is present, it asks whether `sender` is in `http_trust` and
compares the answer with `header.is_some()`. Every DoH request on an IP socket carries `http`,
also where the transport read no header. So a revision that adds a sender to `http_trust`
refuses a request that the transport answered as the sender's own. Where a header named the
client, its name must equal `http_client_header`, compared without case as HTTP does. That holds
for both variants. A revision that changes the header then refuses a claim that the old header
made. If an
answer differs, `handle` writes nothing and returns a new variant, `Response::Close`. The rate
limit, the access list and the log then never read a claim that the policy no longer trusts.

The check reads `pipeline::Settings`, because `Policy` holds those and no `config::Snapshot`.
So `Settings` gains `proxy_protocol_from`, `http_trust` and `http_client_header`, and
`build_settings` in `tadoru/src/main.rs` fills them from the snapshot.
`DnsService::expects_proxy_header` reads the same fields, from the published policy.

The check sits in `handle` because a check in the transport reads a different snapshot.
A revision between the two reads lets a revoked claim pass under the new policy. The `handle`
check also runs after every wait of the transport: the length, the body and the channel slot.

`Response::Close` stops new queries on the connection and lets the admitted ones finish. A query
that passed the check under the old policy finishes under that policy, as every query does across
a revision (`03-config-store-and-api/07-hot-reload.md`).

A later request on the same connection cannot rely on the same check. Over HTTP/2, each request
carries its own header, and a further revision can trust the sender again. So each connection
holds a gate, `ConnectionGate` in `pipeline`, and `QueryContext` carries it as an
`Option<Arc<ConnectionGate>>`. UDP carries `None`, and `handle` then computes its deadline as it
does today. The gate is the one point of admission for the queries of its connection. It is a
`std::sync::Mutex` over a state, `Open` or `Draining`, and `latest: Option<Instant>`, the latest
deadline of an admitted query. Each method holds the lock with no await inside:

- `admit(&self, allowance: Duration) -> Option<Instant>`. If the state is `Draining`, it returns
  `None`. Otherwise it computes the deadline as now plus `allowance`, keeps the later of it and
  `latest`, and returns the deadline.
- `close(&self) -> Option<Instant>`. It sets `Draining` and returns `latest`. A second call
  changes nothing and returns the same value.

`handle` uses the gate right after it loads its policy (`crates/pipeline/src/lib.rs`, line
2008), before the rate check:

1. If the trust check fails, `handle` calls `close` and returns `Response::Close`.
2. `handle` calls `admit` with `policy.settings.deadline`, from the policy it captured. If `admit`
   returns `None`, `handle` returns `Response::Close`.
3. Otherwise the query is admitted, and it uses the deadline that `admit` returned. The local
   deadline of `handle` (line 2047) goes away, so the query and the gate hold one value.
4. If the rate check then limits the client, `handle` calls `close` before it returns
   `Response::AnsweredThenClose`.

The deadline now starts before the parse and the rate check, so a query loses the time of the
parse from its budget. `Response` gains no field, because the gate carries the deadline to the
connection task. Three triggers end admission, and each one calls `close`: a failed trust check,
`AnsweredThenClose`, and the idle shutdown of feature 02.

So admission and every shutdown are serialized on one lock. A query that `admit` accepts has its
deadline in `latest` before a later `close` returns. Once a request enters `Draining`, the gate
never opens again, and each request that reaches `handle` later is refused. A revision that
restores the trust does not change that. Rejected: a read of the current policy at the shutdown.
It loses the longer deadline of a query admitted before a revision. Rejected: a record of the
deadline after the lock is released. A shutdown between the two steps misses an admitted query.

The drain has no fixed length. Each admitted query ends at the deadline that `admit` returned:
`resolution_deadline_ms` of its policy plus the 500 milliseconds of `ANSWER_ALLOWANCE`, so 10500
milliseconds at most. A revision that shortens the deadline does not shorten that of a query
admitted before it. The writer then sends each answer under the write wait of the connection,
`tcp_write_timeout_seconds`, 10 seconds by default (`11-console-parity/06-transport-settings.md`).
After the admitted queries end and the writer is empty, the connection closes. No admitted query
outlives 10500 milliseconds.

The drain also has a hard bound. The connection task calls `close` at the start of the drain, and
the call returns `latest`. The bound is the write wait of the connection after the later of the
start and `latest`.
No query enters after `close`, so a later revision or a later request does not move the bound. At
the bound, the task drops the connection and releases its permit. Rejected: a fixed `CLOSE_DRAIN`
of 2 seconds. It cut off a query that its policy still allowed to run.

- TCP and TLS: the reader stops, as for `Response::AnsweredThenClose`. The writer sends the
  answers of the queries already admitted, and the loop then closes the socket.
- DoH over HTTP/2: the refused stream gets a reset and no answer. The connection starts the
  graceful shutdown of hyper, which sends GOAWAY. Streams already admitted get their answers. A
  stream that reaches `handle` later meets the `Draining` gate and gets a reset too. So does a
  request that ends its body after `close`. After the
  admitted streams end, the connection closes. h2 0.4.15 sends the final GOAWAY only after the
  client acknowledges the shutdown PING. So the task keeps polling the hyper connection until it
  ends or the hard bound passes. This is the one bounded shutdown of feature 02. Which reset
  code hyper sends for a refused stream is a reading of the hyper API to make sure of at
  implementation.
- DoH over HTTP/1.1: the connection holds one request at a time, so it closes with no answer.
- DoH over HTTP/3: the refused request gets 503, and the connection stays open. Its gate refuses
  every later request the same way, and the requests it admitted before finish. The close path of
  an answer that ends an HTTP/3 connection cuts every request but the one that asked for it, so
  it is not used here. QUIC is outside this file, so the idle timeout of QUIC ends the connection.
- UDP: the datagram is dropped.

The client of a refused query asks again. Rejected: an abort of the whole connection. Over
HTTP/2, one refused stream then ends up to 100 streams of other clients behind a reverse proxy,
which the old policy admitted.

The transport also checks before each read, from the current snapshot. That check saves the read
of a message that `handle` refuses, and it guarantees nothing. The check also runs after the
header read and before the first query. The loop never reads the rest of the stream as plain DNS
from a relay that it no longer trusts.

A source in the list must send a header on every listener, and a source outside it never has one
read. So the configuration and the address that the kernel reports decide. The octets on the wire
never do. This keeps the "do not guess" rule of section 2.

It breaks the second half of that rule, because one port serves the load balancer and other
clients at once. A homelab has one machine and few ports, and a port per path doubles every
listener in `listen` and `tls_listen`. PowerDNS Recursor makes the same choice with its
`proxy-protocol-from` list. The cost is that a listed address cannot speak plain DNS. A load
balancer on `127.0.0.1` makes `dig @127.0.0.1` fail, and the manual says so.

Rejected: a flag per listener that requires a header from everybody. It still needs a list of
trusted sources, because a header from a stranger forges an address. So it adds a second
switch and removes no list.

Rejected: the name `proxy_protocol_trust`, beside `ecs_trust`. A sender in `ecs_trust` can leave
the option out, and a source in this list must send the header. A name that reads the same
hides that difference.

### A header from a source outside the list

A datagram or a connection from an unlisted source is plain DNS. Some start with the version 2
signature or with `PROXY `. The server drops such a datagram or closes such a connection. The
counter label is `untrusted`. No real DNS message starts with those octets. The version 2
signature gives a message with 0x0A51 answers and no question. `PROXY ` gives opcode 9, which
is unassigned.

The server does not read such a header. The check only stops a FORMERR answer to a load balancer
that is missing from the list. On TCP the listener reads the first octets with `peek`, so they stay
in the socket for the DNS reader, and a first octet that starts neither form answers at once. A
client that sends nothing is closed at the idle timeout there, as the connection loop would close
it. The counter tells the operator why a client behind it gets
nothing. Over TLS the check is not needed, because the handshake fails on the first octet.

### TCP and TLS

For a listed source the accept loop of `tcp.rs` changes order. The listener cap comes first,
because the load balancer holds those slots. Then the header is read, inside the task of the
connection. Then the client cap of `admit_connection` runs on the source that the header names.
The peer address is never charged, because one load balancer carries many clients.

A DoH listener charges the HTTP sender of "Two claims on one DoH connection", as feature 02 does.
That sender is the named source, or the peer after `Header::Local`. A sender in `http_trust` is
a reverse proxy that carries many clients, so `admit_connection` does not run for it. The cap of
the listener still applies. Any other named source is a client, and its address is charged.

A connection admitted for a sender in `http_trust` serves that sender alone. `Admission` records
the decision where it is made: at the accept for a peer, and in `relay` for a named source. A
revision can remove the sender from `http_trust` while the connection is open. Its next request
then gets no answer, and the connection shuts down as for `Response::Close`. The sender comes back
on a new connection, which the client cap counts. Before this rule, `answer` read `http_trust`
again for each request and served the removed sender as an ordinary client, on a connection that
its cap never counted. On `http_listen` it got 403 for each request, and the connection never
closed. Rejected: closing such a connection when the revision lands. That needs a registry of
open connections by sender. An idle connection stays open until its idle timeout and the
shutdown bound, 40 seconds at most, in one slot of the listener cap.

The header read and, on a TLS listener, the TLS handshake share one deadline of 10 seconds. That
is the handshake deadline of `01-dot.md`. A load balancer that sends nothing holds a slot for 10
seconds at most, the same as a client that sends nothing. A header that is refused closes the
connection before any DNS octet is read.

For an unlisted source nothing changes. The order is the one in `01-dot.md`: the client cap, the
listener cap, then the handshake.

`serve_connection` gains the header result as a parameter, and each query on the connection
carries it. `serve_stream` takes the same parameter and runs `admit_connection` on the named
source where there is one.

Rejected: reading the PROXY header inside the TLS session. A load balancer that relays TLS does not
open it, so the header can only come before the handshake.

### UDP

A UDP worker asks `expects_proxy_header` for each datagram. For a listed source it calls `read`
with `Carrier::Datagram` and takes the DNS message from the octets after the header. A datagram
whose header is refused is dropped with no answer. An answer to a load balancer that sent bad
data helps nobody.

The answer goes back to the peer, which is the load balancer, with no header. The load balancer
knows which client it belongs to.

The receive buffer grows by 512 octets, the largest header. A datagram from an unlisted source is
still held to `MAX_DATAGRAM`. The DNS part of a datagram from a listed source is held to the same
limit.

UDP trust is weaker than TCP trust. Anybody who can forge the source address of the load balancer
can then choose a client address. The answer goes to the real load balancer, so the forger does
not read it. The forger can still spend the rate limit of a chosen client, or make this server
resolve names. The manual says to list a UDP load balancer only where its address cannot be
forged from outside, and to prefer TCP otherwise.

### What the header changes for a query

`QueryContext` gains one field, `client_address: Option<IpAddr>`. It is the same claim as the
HTTP client header of feature 02, so one field holds both. For this file it holds the source
address of a `Header::Proxied`. It is `None` without a header or with `Header::Local`. The port
of the header is not kept, because no rule reads a client port and an HTTP header has none.

The field holds one form of each address. `QueryContext::with_client_address` is the one way to
fill it, and it returns `Option<Self>`. It calls `IpAddr::to_canonical`, so `::ffff:192.0.2.1`
becomes `192.0.2.1`. It refuses the deprecated compatible form, `::192.0.2.1`, with `None`.
`::` and `::1` are not refused, because they mean themselves. The PROXY reader and the HTTP
header of feature 02 both go through it. The field stays public, so `QueryContext::claimed_address`
reads it in the same form: a mapped address as IPv4, and a compatible one as no claim. Without that step, an IPv4 selector misses the mapped
form (`IpNet::contains` compares the family). The rate limit then puts mapped addresses from
unrelated IPv4 networks in one IPv6 prefix.

`IpAddr::to_canonical` converts the mapped form only. A compatible address then enters a space
that no client rule can name, because `check::not_a_mapped_client` refuses both forms. So the
predicate of that check moves to `core` as `ip_net::embeds_ipv4_address`, in `dns-proto` since
ADR-073, and the setter and the check read the one rule. A PROXY header with a compatible source is `unsupported`, and the
connection closes. An HTTP header with one is not one address, so it gets 400.
`client` stays the peer that the socket saw, so `Observed` stays what this server observed
(ADR-033).

```rust
impl QueryContext {
    /// The address this query is answered for: the client a trusted proxy named, or the sender.
    pub fn client_ip(&self) -> IpAddr {
        self.claimed_address().unwrap_or_else(|| self.client.ip())
    }
}
```

Feature 02 built this reader before this file, as `client_ip`, and every per-client rule of the
pipeline reads it. The plan named it `origin`. The name of the code stays, because one reader with
two names is the drift that `00-project/06-rust-style.md` forbids. The readers are the recursion
access list, both rate limits and both holds of a failed walk. One hold is `Deciding::client`, and
one is the hold after the query deadline. They are also the sender check of `ecs_trust`, the
`bypass` list of blocking, and the `client` column of the query log. The client group comes from
`Clients::of_identity`, which reads the claim from `Delegated`. A test holds each one. The call
sites are in `crates/pipeline/src/lib.rs`, at `limited`, `handle`, `Deciding`, the deadline hold,
`inbound_subnet`, `blocked` and the row builder.

The reason is what the operator listed the load balancer for. The load balancer relays, and it
does not resolve. A rule about "the client" means the machine behind it. An EDNS Client Subnet
claim is different. A resolver in front of this one does its own resolving, so its claim picks a
client and changes no access rule (`05-recursive-resolver/08-ecs.md`).

Rejected: writing the header source into `client`. It changes no call site. It also makes the
observed part hold a claim, and ADR-033 keeps the two kinds of evidence apart.

The identity fills the delegated part. `Delegated` gains the field `client_address`, which
feature 02 fills from an HTTP header and this file fills from a PROXY header. The set of names
becomes `with_client_subnet` and `client_subnet`, `with_client_address` and `client_address`.
`Delegated::claiming` becomes `with_client_subnet`, so the two pairs read the same
(`00-project/06-rust-style.md`). The pipeline copies `QueryContext::client_address` into the
identity, and then adds the subnet where one is honoured. Today it builds `Delegated` from the
subnet alone, so that call must keep both claims.

Both claims can be present: a phone behind a load balancer can send its own EDNS Client Subnet
option. That option counts where `ecs_trust` lists the phone. `Clients::of_identity` reads them
in this order, which feature 02 uses too:

1. A trusted EDNS Client Subnet claim, as today.
2. The claimed client address, against the exact addresses and then the subnets.
3. The observed peer, against the same two.
4. `arrived_on`, which stays the local address of the listener.
5. `default`.

The claim that sits closest to the real client comes first. The subnet claim comes from a sender
that is already a claimed client, so it sits closer than that client.

Feature 02 built the claimed address as a second pass of `Clients::of` with the claimed address
in place of the peer. A claimed address that the table did not hold then went to `arrived_on` and
skipped the peer, step 3. `of_identity` now reads the order above, with the exact address and the
subnets of a claim in `Clients::of_address`.

Rejected: a separate `proxied` field beside the address of feature 02. Two fields for one claim
let two transports give the same client two identities.

The destination in the header is not used. It names an address of the load balancer, and an
`arrived_on` selector names an address of this server. The listener is still the one the load
balancer reached.

### The query log

The `client` column holds `client_ip`, because that is the machine the operator looks for. A new
column, `via`, holds the peer where a header named another client, and stays empty otherwise.
It is an append-only migration on `telemetry.sqlite`. `store_clients` governs `via` the same as
`client`, because the address of a load balancer can name one machine as well
(`03-config-store-and-api/12-privacy-levels.md`). So `via` goes on each path that clears or
counts `client` today:

- the row builder
- the privacy reading of the writer, which clears a queued row written before a revision
- `carrying(Column::Client)`, which counts the old rows that still name a client
- `redact_column` for `Column::Client`, which clears the old rows

The row builder fills `via` from `QueryContext::client`, wherever `claimed_address` holds a
claim. So the HTTP header of feature 02 fills it too, because it is the same claim. A request on
`doh.sock` is the exception: its peer has no address, and `client` holds a placeholder, so its
row has no `via`. The API
answers `via` beside `client`, and `manual/query-log.md` names it in the same commit as the
column, as the manual rule asks.

### Metrics

- `dns_proxy_headers_total`, a counter, with a `version` label: `1` or `2`, and `local` for a
  header that named no client.
- `dns_proxy_header_failures_total`, a counter, with a `reason` label: `missing` for a listed
  source that sent something else, `malformed`, `unsupported`, `too_long`, `timeout` and
  `untrusted`.

The TCP reader counts both, and the UDP worker counts both for a datagram. One test in
`crates/server/src/tcp.rs` gives one input for each label. Each label counts once, and each total
equals the number of its labels, so no input counts under a second label.

### Two claims on one DoH connection

A PROXY header and an HTTP client header are two claims, and each one has its own sender. The
PROXY sender is the socket peer. So `proxy_protocol_from` is checked against the peer. The HTTP
sender is the machine that spoke HTTP, which is the source that the PROXY header named. So
`http_trust` is checked against that source, and not against the peer.

- Without a PROXY header, the HTTP sender is the peer, as in feature 02.
- With a PROXY header that names a source in `http_trust`, the server reads the HTTP header of
  that source. Its address fills `client_address`. This is a reverse proxy behind a load
  balancer.
- With a PROXY header that names any other source, that source is the client. Its address fills
  `client_address`. `https_listen` ignores its HTTP header, and the other DoH listeners answer
  403.

The load balancer itself gains nothing from a place in `http_trust`. It relays TLS unopened, so
it never wrote an HTTP header. A client that sends a forged `X-Forwarded-For` through it is
judged as itself.

### What this file leaves out

- DoQ and DoH over HTTP/3 (feature 03). A header in front of a QUIC packet breaks QUIC, and the
  text defines nothing else for it.
- The real-IP header of HTTP, such as `X-Forwarded-For`, on the DoH listener. Feature 02 owns it,
  with its own list of trusted proxies, `http_trust`. A source in `proxy_protocol_from` must send
  a PROXY header, and an HTTP proxy does not.
- The `PP2_TYPE_SSL` entry, which says that the client used TLS to reach the load balancer. A load
  balancer that ends TLS and relays plain TCP to `listen` gets `allow_recursion` and the `tcp`
  label. The supported shape relays TLS unopened to `tls_listen`.

## Tasks

- [x] `crates/server/src/proxy.rs`: `read`, `Header`, `Read`, `Carrier` and `Refusal`, with a
      unit test for each rule of "What the reader accepts". Test vectors include the version 1
      and version 2 examples of the text.
- [x] A writer for both versions in `crates/server/src/testing.rs`, for the tests and the fuzz
      seeds. A test holds that `read` of a written header gives back what was written.
- [x] The `proxy_header` fuzz target in the `crates/server/fuzz/` workspace, with seeds from
      `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p server seeds`. It holds that `read` never panics,
      never asks for octets past 512 in total, and that `Complete` never names a length past the
      input. The CI smoke fuzz, the nightly job, `AGENTS.md` and
      `01-wire-format-and-transports/08-fuzzing.md` gain the target.
- [x] `crates/server/tests/regressions.rs` replays `fuzz/regressions/proxy_header/`.
- [x] `proxy_protocol_from` in `node.toml`, with the 64-entry bound, the mapped-address check and
      the refusal of entries that hold every address of a family. A test holds each refusal.
      `manual/configuration.md` gains the row in the same commit.
- [x] `DnsService::expects_proxy_header`, read from the published snapshot. A test holds that a
      revision that adds a source changes what the next call answers. `node_refusals` refuses a
      non-empty list until the listeners read the header, and the DoH listener task removes it.
- [x] `QueryContext::client_address` and `QueryContext::client_ip`. Every per-client rule reads
      `client_ip`. A pipeline test per rule sends a query whose claimed client is inside a list and
      whose peer is outside it: recursion, both rate limits, `rate_bypass`, `ecs_trust` and
      blocking.
- [x] Both holds of a failed walk read `client_ip`. Two claimed clients in different prefixes sit
      behind one peer. Tests: after a failed resolution, the first client is held and the second
      client still starts a resolution. The same test runs for the hold after the query deadline.
- [x] `Delegated::with_client_address` and `Delegated::client_address`, shared with feature 02,
      and the rename of `claiming` to `with_client_subnet`. The pipeline keeps both claims in one
      `Delegated`. `Clients::of_identity` follows the order above. A test holds each step of the
      order. A pipeline test holds that one client address gives one client over DoH and over
      TCP, the transports of the two headers, with and without a subnet claim. The listener
      tasks send it through each header.
- [x] `Relays`, `Response::Close` and the trust check in `DnsService::handle`, against the
      policy that the query uses. Tests: a revision removes the load balancer while a connection
      is open, and its next query closes the connection with no answer. A revision adds a peer
      that has a plain connection open, and its next query closes the connection.
- [x] A revision removes the load balancer during the header read, and the connection closes
      before the first query.
- [x] The trust check at the boundaries of a read. Tests hold a pause at each point and land a
      revision there: during the read of a TCP message, during the body of an HTTP/2 POST, and
      between the transport check and `handle`. Each refused query gets no answer. The last
      point is a context that the transport built under the old policy, which reaches `handle`
      after the revision, and the tests of `handle` hold it.
- [x] The drain of `Response::Close`. One HTTP/2 connection holds stream A, admitted and waiting
      on an upstream, and stream B, paused in its body. A revision removes the sender. B gets a
      reset, A gets its answer, and the connection then closes. The same test runs on TCP with
      two pipelined queries. A third test holds an admitted query for 1500 milliseconds under a
      deadline of 3000, and a revision shortens the deadline to 300. The query gets its answer.
- [x] The hard bound of the drain. A raw HTTP/2 peer reads the admitted answers and never
      acknowledges the shutdown PING. A test holds that the connection closes at the bound and
      that its permit returns. A second revision during the drain does not move the bound.
- [x] `ConnectionGate`. Tests: two HTTP/2 streams pause in their bodies, and a revision changes
      `http_client_header`. The stream with the old header gets a reset. A stream opened after the
      revision, with the new header, then gets a reset too. A second revision restores the trust
      during the drain, and the other paused stream still gets a reset.
- [x] `admit` and `close`. Unit tests: many tasks call `admit` while one calls `close`. Each
      admitted deadline is at or before the value that `close` returns, and every `admit` after
      `close` returns `None`. A revision shortens the deadline from 3000 to 1000 milliseconds, and
      a query admitted before it keeps 3000. A second query admitted after it does not lower
      `latest`, and the bound of the drain follows the first query.
- [x] `HttpClaim` with no header. Tests: a paused POST from an untrusted sender, then a revision
      adds the sender to `http_trust`. The request gets a reset, without a header and with one.
- [x] The same test runs behind a PROXY header that names the sender (needs the header read of
      the DoH listener task).
- [x] `Relays::UnixSocket` and the header name in `Settings`. Tests: a request on `doh.sock`
      gets its answer while `proxy_protocol_from` holds `127.0.0.1`, and after a revision adds
      it. A paused POST, then a revision that changes only `http_client_header`, gets a reset
      on `https_listen` and on `doh.sock`. A header name in other case still matches.
- [x] `QueryContext::with_client_address` and the canonical form. Pipeline tests name one IPv4
      client as `192.0.2.1` and as `::ffff:192.0.2.1`, over DoH and over TCP. Each form gets the
      same client, access rule and rate key, and the same `client_ip`, which both holds of a
      failed walk read. The listener tasks send both forms through each header.
- [x] `ip_net::embeds_ipv4_address` in `core` (in `dns-proto` since ADR-073), read by the setter and by
      `check::not_a_mapped_client`, the PROXY reader and the reader of the HTTP header. Tests
      send `::192.0.2.1` through each header: the PROXY
      connection closes as `unsupported`, and the HTTP request gets 400. A native IPv6 client,
      `::` and `::1` pass through each header unchanged.
- [x] The TCP accept loop: the new order for a listed source, the header deadline, and the client
      cap on the named source. Tests: a listed source with a valid header gets an answer logged
      under the named client. A listed source with no header is closed and counted under
      `missing`. A listed source that sends nothing is closed at 10 seconds. A load balancer with
      20 clients is not refused by the per-client cap. One IPv4 client named as `192.0.2.1` and
      as `::ffff:192.0.2.1` gets one client, with and without a subnet claim.
- [x] The check for a header from an unlisted source, on TCP and UDP. A test holds that each one
      is dropped and counted under `untrusted`.
- [x] The UDP worker: a header per datagram, the larger buffer, and the answer to the peer with
      no header. Tests: a version 2 `DGRAM` header gets an answer. A version 1 header and a
      `STREAM` header on UDP are dropped.
- [x] The TLS listener: the header before the handshake, inside the one deadline. A test sends a
      version 2 header and then a TLS query (needs `crates/server/src/tls.rs` from file 01).
- [x] The DoH listener reads the header the same way, and checks `http_trust` against the source
      that the header named (needs the DoH listener from file 02). Tests: a load balancer in both
      `proxy_protocol_from` and `http_trust` relays a client that sends a forged
      `X-Forwarded-For`, and the query is judged as that client. A source in `http_trust` behind
      the load balancer has its HTTP header read. Thirty connections through a reverse proxy in
      `http_trust` behind the load balancer are all admitted. A named source outside
      `http_trust` is refused at its 21st connection. One IPv4 client named in either form gets
      one client through the HTTP header and through the PROXY header. Every listener then reads
      the header, so the refusal of a non-empty `proxy_protocol_from` in `node_refusals` goes.
- [x] The `via` column of the query log, as a migration, on each path of "The query log". Tests:
      a row with and without a header. A database from before the migration opens. A row queued
      before `store_clients` turns off reaches the disk with no `via`. A row whose only client
      column is `via` counts in `carrying` and is cleared by the redaction.
- [x] The two metrics, with a test that reads each label once.
- [x] Manual pages. `manual/encrypted-dns.md` gains a section on a load balancer in front, with an
      HAProxy example for TCP and TLS (needs the page from file 01). `manual/clients.md` gains the
      order of selection behind a load balancer.
      `manual/troubleshooting.md` gains the case of a listed address that gets no answer, such as
      `dig @127.0.0.1` with a local load balancer.
- [x] `docs/00-project/03-rfc-index.md`: the PROXY protocol row moves to `partial` with the TCP
      path, and to `done` with UDP and TLS. Its link moves to the current text in the HAProxy
      repository.
- [x] A revision that removes a sender from `http_trust` closes the connections admitted for it
      with no client cap, at their next request. Tests: a trusted proxy is answered, loses its
      connection after the revision, and is answered on a new connection. A proxy that a PROXY
      header named loses its connection the same way.
- [ ] The live check: HAProxy in TCP mode with `send-proxy-v2` relays port 853 to `tls_listen`. A
      phone on mobile data gets answers. The query log names the phone in `client` and HAProxy
      in `via` (needs a public host name and its certificate).

## Testing

**Unit and integration, in `cargo test`.**

- Each version 1 form: `TCP4`, `TCP6` and `UNKNOWN`. A line of 107 characters is read, and one
  with no line feed in 107 is refused.
- Each version 2 form: `INET`, `INET6`, `UNIX` and `UNSPEC`, with `PROXY` and `LOCAL`. A version
  other than 2 and a command other than 0 or 1 are each refused. With `PROXY`, a family past 3 is
  refused.
- A `LOCAL` header with a family and a transport that do not match the carrier, and a payload of
  octets that are not TLV entries, gives `Header::Local`. The DNS message right after it is read
  whole.
- A length past 512 is refused before more octets are read. A TLV that runs past the length is
  refused.
- A mapped IPv6 source reads as its IPv4 address.
- The reader never asks for an octet past the header. A DNS message sent after the header in the
  same write is read whole by the connection loop.
- The per-rule pipeline tests of the Tasks section. Each one fails where the rule reads the peer.
- `Clients::of_identity` with a claimed client address and a peer that two clients select picks
  the client of the claimed address.

**Fuzzing.** The `proxy_header` target replays its seeds in CI, and runs in the smoke fuzz and the rotation of
`scheduled.yml`.

```bash
cd crates/server
cargo +nightly fuzz run proxy_header fuzz/seeds/proxy_header -- -runs=0
```

**Live, against a running server.** HAProxy in TCP mode, with `send-proxy` or `send-proxy-v2` on
the server line, relays to `listen` and to `tls_listen`. `proxy_protocol_from` names the HAProxy
address.

```bash
dig +tcp @haproxy.lan example.com A
kdig +tls @haproxy.lan example.com A
```

The query log shows the machine that ran `dig` in `client` and HAProxy in `via`. A `dig` sent
straight from the HAProxy machine gets no answer, and the counter for `missing` moves.

For UDP, dnsdist with `useProxyProtocol=true` on the backend sends version 2 on UDP and TCP.

## References

- [proxy-protocol.txt](https://github.com/haproxy/haproxy/blob/master/doc/proxy-protocol.txt) -
  The PROXY protocol, versions 1 and 2. Section 2.1 is version 1, and section 2.2 is version 2.
- [PowerDNS Recursor, `proxy-protocol-from`](https://doc.powerdns.com/recursor/settings.html) -
  the same choice of a list of sources rather than a flag per listener.
- `01-dot.md` - the TLS listener, the handshake deadline and the order of the connection caps.
- `04-blocking-and-first-deploy/05-client-identity.md` - the three parts of an identity.
- `05-recursive-resolver/08-ecs.md` - the other delegated claim, and why it changes no access rule.
- `05-recursive-resolver/07-rate-limiting.md` - the connection cap that the load balancer passes.
- `00-project/02-decisions.md` - ADR-015 (per-client policy is core), ADR-033 (three kinds of
  evidence).
