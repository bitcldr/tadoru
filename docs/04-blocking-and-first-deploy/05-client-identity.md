# Client Identity

Tracked in [#36](https://github.com/bitcldr/tadoru/issues/36).

## What

Who asked. This feature turns what a transport knows about a query into a named client. So
a policy can be about a machine rather than about the whole network.

An identity has three parts that never mix, because they are three kinds of evidence. The
observed part is what this server saw: the source address of the packet, and the listener it
arrived on. The delegated part is what a trusted sender claimed inside the request, such as an
EDNS Client Subnet option or a PROXY protocol header. The derived part is what another store of
this server says about the observed address. A MAC address out of the DHCP lease table is one.
Only the observed part exists in this phase. The other two have a place in the model and no
contents yet, which is the point of designing them now. ADR-033 says why three rather than two.

Selectors today are an address, a subnet, and the address a query arrived on.
`06-client-groups.md` maps the named client to a group, and the group carries the policy.

## Why

Per-client policy is the feature homelab users care most about, and ADR-015 puts it in the
core rather than in the plugin system. A house wants the children's tablet on a strict
list, the television blocked hard, and the work laptop left alone. All three ask from one
network.

The three parts matter more than the selectors. An address in a packet is a fact this
server observed. An address in an EDNS option is a claim by whoever sent the packet. A
claim is usable only where the sender is trusted to make it. Conflating the two is how a
policy becomes a thing any client can choose for itself: a laptop that asserts the
television's subnet gets the television's rules, or worse, asserts the work laptop's and
gets none.

Phase 05 brings trusted inbound EDNS Client Subnet, phase 08 brings the PROXY protocol,
and phase 15 brings MAC addresses from the lease table. Each one fills a part of a model
that already keeps the three apart, rather than a rewrite of a model that does not. Phase 05
and phase 08 fill the delegated part, and phase 15 fills the derived one.

## Spec

The relevant document for the delegated part is [RFC
7871](https://datatracker.ietf.org/doc/html/rfc7871), EDNS Client Subnet. Nothing here
implements it, and its section 11 is the reason this model separates a claim from an
observation.

### An identity has three provenances

```rust
/// Who asked, as far as this server knows.
pub struct Identity {
    /// What the transport saw. Always present.
    pub observed: Observed,
    /// What a trusted party claimed in the request. Empty in phase 04.
    pub delegated: Delegated,
    /// What another store says about the observed address. Empty in phase 04.
    pub derived: Derived,
}

pub struct Observed {
    /// The source address and port of the packet.
    pub client: PeerAddress,
    /// The local address the packet was sent to, which names the listener.
    pub arrived_on: SocketAddr,
    pub transport: Transport,
}

/// The source of a packet, where its address is not in `::ffff:0:0/96`.
pub struct PeerAddress(SocketAddr);

impl PeerAddress {
    pub const fn new(reported: SocketAddr) -> Option<Self>; // None for the mapped range
    pub const fn ip(self) -> IpAddr;
    pub const fn port(self) -> u16;
}
```

`::ffff:0:0/96` is the IPv4-mapped range of [RFC 4291](https://datatracker.ietf.org/doc/html/rfc4291)
section 2.5.5.2: an IPv6 socket that takes IPv4 traffic reports an IPv4 client as
`::ffff:192.0.2.1`. Every listener of this server is IPv4, or IPv6 only (`IPV6_V6ONLY`), so no real
client arrives in that form. A peer in it is an IPv6 packet whose source was written to look like
an IPv4 address. Unmapping it would give that source the rules of `192.0.2.1`: its client, its
group, `allow_recursion` and its rate budget. So `PeerAddress::new` refuses it, and each transport
drops it at the read and counts it in `dns_forged_peers_total` by `transport`. UDP drops the
datagram and the TCP accept closes the connection, before the connection cap. The QUIC accept
ignores the attempt, before the cap and before a Retry, so it costs no state. QUIC connection
migration is off, so quinn drops a packet of a connection from any other address, and a stream that
started on a good path cannot end on a mapped one (review RM-002). `quic::Bound::endpoint` and
`quic::Live::new` turn it off in any configuration they are given. A DoQ stream and an HTTP/3
request still read the address again, and a connection on such a path closes, as a second guard.
`QueryContext.client` holds the same type, so the connection cap, the client table, recursion, the rate limits, ECS and the query log read no other form. The address a
UDP answer goes to stays with the worker, which names it `reply_to`.

The doors of the API and the console close such a peer at the accept as well, before the places
of the door, the cap of a peer and `api_trust`, and count it in `dns_api_forged_peers_total` by
`door`. Before, the door unmapped it, so with `192.0.2.10` a proxy of `api_trust`, a forged
`::ffff:192.0.2.10` was that proxy, and named any client it liked in its header (review RM-001). `DoorPeer` and
`Remote::peer` hold a `PeerAddress`, so a reader after the accept cannot meet the mapped form. The
http-01 responder closes one with nothing read and no count, because its tokens are public.

Only that range is refused. The NAT64 prefixes `64:ff9b::/96` (RFC 6052) and `64:ff9b:1::/48`
(RFC 8215), the translated form `::ffff:0:0:0/96` and the compatible form `::a.b.c.d` are IPv6
addresses, and they stay as they are. A claimed address is different: a PROXY header or an HTTP
header names it, and `with_client_address` reads its mapped form as IPv4, because a trusted
sender wrote it rather than the kernel.

This is the part of RFC 4291 the server reads, and the index lists it as `partial`. The plan was
to unmap the peer. The plan pass refused it (MP-001), because no listener opened its socket IPv6
only, so a forged source would have met the rules of an IPv4 address. A future socket of both
families, which the `IP_PKTINFO` task of `01-wire-format-and-transports/05-udp-transport.md`
would bring, is the place where unmapping is right, and that task says so.

Three rather than two, and review is the reason. An EDNS Client Subnet option is a claim inside
the request, and the sender either is or is not trusted to make it. A MAC address from a DHCP
lease is neither: nobody claimed it in the request, and this server looked it up from a store
of its own. Those are different kinds of evidence with different failure modes, so they are
different fields.

| Provenance  | Comes from                          | Arrives with            |
| ----------- | ----------------------------------- | ----------------------- |
| `observed`  | The packet and the socket            | This phase              |
| `delegated` | An EDNS Client Subnet option, a PROXY protocol header | Phase 05, phase 08 |
| `derived`   | The DHCP lease table                 | Phase 15                |

`Delegated` and `Derived` are structs with no fields in this phase. They are in the type so
that the reader who adds one has to say which kind it is.

`Transport` moves from `pipeline` to `core` with this change. `Observed` lives in `core`,
and a crate below the pipeline cannot name a type inside it. `QueryContext` gains
`arrived_on`, which every transport already knows.

### The three selectors

`clients.toml` names a client and the selectors that pick it out.

```toml
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]
```

| Selector     | Matches                                                        |
| ------------ | -------------------------------------------------------------- |
| `addresses`  | One source address, of either family                            |
| `subnets`    | A source address inside a prefix                                |
| `arrived_on` | A query sent to one of this server's own listening addresses     |

The third selector names an address this server listens on rather than an interface. ADR-015
says "interface", and review was right that this server cannot honestly say which interface a
packet came in on. What it knows is the address the packet was sent to, which is the listener
that received it. A machine on the guest link asks the guest address, so the selector says what
the operator means. ADR-033 records the reversal, together with the third kind of evidence that
ADR-015 also left out.

Three consequences, each stated rather than discovered:

- A wildcard listener cannot report such an address on UDP, and `node.toml` refuses one anyway.
  `check::not_a_wildcard` refuses `0.0.0.0` and `::` under `listen`, for a reason older than
  this selector: a reply from an address the query did not arrive on gets discarded. So every
  configured listener has one address, and `arrived_on` has something to compare. The UDP path
  reads it from the socket and the TCP path from the accepted connection, and the two agree while
  that refusal holds. Nothing compares an `arrived_on` value against `listen`. The two live in
  different files and `clients::validate` reads one of them, so an address this node never listens
  on is accepted and matches nothing. This bullet said the selector works only against named
  addresses, which is true and gave the reason as a limit of this phase. Found while writing
  `manual/clients.md`, by giving a running server a wildcard listener and reading the refusal.
- A link-local IPv6 address is refused in every selector, not only in `arrived_on`. It is
  ambiguous without a zone, and a policy about an ambiguous address is a policy nobody can read.
  The design first refused it only under `arrived_on`. Implementation showed the argument covers
  `addresses` and `subnets` the same way, because `fe80::1` names a different machine on every
  link whichever list it sits in. A subnet is refused where it holds the whole of `fe80::/10`,
  and not only where its own network address is link-local. `fe00::/8` holds every link-local
  address, so the first version of the check let the same ambiguity through the wider prefix.
  Review found that. An IPv4 link-local address is a different case and is accepted:
  `169.254.1.5` carries no zone anywhere, so it names one machine the way any other IPv4
  address does.
- `clients.toml` is a shared file and a listening address belongs to one machine
  (`00-project/05-storage-layout.md`). In a cluster, a rule about `10.0.5.53` applies on
  whichever node holds that address. That is what an operator means on one machine. Phase 14 is
  where a per-node override belongs.

Nothing here selects by port. A source port is a number the operating system picked, and a
policy about it is a policy about nothing.

### Which selector wins

A query can match more than one client. The order is fixed rather than by declaration:

1. An exact address.
2. The longest matching subnet, by prefix length.
3. An `arrived_on` address.
4. The name `default`, which every unmatched query gets.

Most specific first, and nothing about the order of a file. A file where moving two blocks
changes the policy is a file nobody can review.

A `/0` subnet is refused. It matches every address, so it defeats every `arrived_on` selector
in the order above, and "every client" is what the `default` client already means. Review found
that hole, and refusing the prefix closes it where somebody writes it.

The order is only total where each lookup holds one client per key. That takes six refusals,
and a revision that breaks any of them is refused with both clients named. The first four are
about a selector, and the last two are about the name, so no rank comes into those:

- Two clients naming one address.
- Two clients naming subnets that are canonically equal, so `192.168.1.0/24` twice, however
  each is spelled.
- Two clients naming one `arrived_on` address.
- A client naming an address that is also a whole subnet another client names, such as
  `10.0.0.1` and `10.0.0.1/32`.
- Two clients with one name.
- A client named `default`, which is the name of the fallback rather than a client to declare.

Review found five of those missing. It was right that the lookup tables below work only
because they hold one client per key.

Implementation added a seventh, which is about one client rather than a pair. A client that
names no selector at all is refused. No query can ever be it, so the entry is a typing mistake
and the file says nothing about it. The refusal names the three lists one of which the client
needs.

One client that names one selector twice hits the same collision, and its message reads
differently. It says that client once and says one entry is enough, because one block is all
an operator edits. That message needed the name of the client being read to be in the table
before its selectors are read. The first version pushed the name afterwards, so the other
client in the message came out as `default`. Review found that.

### What a stable identity is, and what is not

An address is a stable identity on a home network with DHCP reservations, and it is not stable
otherwise.

IPv6 makes that sharper. A phone with privacy extensions
([RFC 8981](https://datatracker.ietf.org/doc/html/rfc8981)) changes its address every day and
keeps its prefix. So a `/64` selector is what catches that phone tomorrow.

What a `/64` selects is the link rather than the phone. Every device on that link is in
it, so the selector answers "the guest network" and not "the tablet". Review found the
first draft calling it a client identity, which it is not. Per-device policy over IPv6
needs a stable address, from a DHCPv6 reservation or a static one. Phase 15 is where the
lease table makes a device identity out of what the network already knows.

### The two empty parts, and the shape of the door

A delegated identity needs three things: the claim, the claimant, and a rule that says the
claimant is trusted for that claim. The model carries the first two, and phase 04 has no source
for either.

What matters now is that nothing reads an EDNS Client Subnet option into `Observed`. A future
reader puts it in `Delegated` with the address that sent it, and the policy decides whether that
sender is trusted. That rule is phase 05's, and RFC 7871 section 11 says why it has to exist.

A derived identity needs one thing more: a store to look it up in, and a statement about
how stale an answer from it is allowed to be. A lease that expired an hour ago is not
evidence about the machine at that address now. Phase 15 owns that, and it owns it in
`Derived` rather than in `Observed`. So a reader never mistakes a lookup for a fact about
the packet.

### What the log carries, and what a privacy setting clears

The query log's `client` column holds the source address, subject to `store_clients`
(`03-config-store-and-api/12-privacy-levels.md`). This feature adds the client's name
beside it, in a `client_name` column. A name is what an operator reads, and an address is
what they have to look up.

`store_clients = false` clears more than the address. It clears the client name, the group
name in `block_group`, and any provenance that names a group. A group called `work-laptop`
identifies one machine as surely as its address does. A setting that removes the address
and leaves that behind removes nothing. Review found the first draft leaving exactly that
gap. It also found that the writer redacts `client` and `name` today, and writes every
other column as it comes.

So the rule is one sentence: with `store_clients = false`, no column names a client or a group.
`06-client-groups.md` carries the same rule for the columns it fills.

## Design

Three crates, and the split is the dependency rule.

`core` holds `Identity`, `Observed`, `Delegated`, `Derived` and `Transport`. Every crate above
speaks them, and `Transport` moves here from `pipeline` for that reason. `pipeline` re-exports
it. A transport that builds a `QueryContext` has to name the type, and the fuzz crate depends on
`pipeline` alone.

`QueryContext` carries `arrived_on` beside `client` and `transport`. `QueryContext::observed`
builds the observed part from those three fields. The context holds two more, the UDP payload
limit and the arrival moment. Both are about answering the query rather than about who asked. So
the part is three fields rather than the whole context.

Each transport reads `arrived_on` from what it already has. A UDP worker asks its own socket
once, before the read loop. So a configured port of zero reports the port the operating system
chose. `bind_all` binds the sibling workers to that same address rather than to port zero again.
A TCP connection asks the accepted connection rather than the listener, which stays honest
even where a listener holds a wildcard address. `serve_stream` takes the address as an argument,
because a stream with no socket under it cannot report one. That is the case in the tests, and
for the TLS streams of phase 08.

`config` holds the checked configuration: the selectors as they were written, and the table
built while a generation is checked. Nothing in `config` names a type inside `pipeline`.

`pipeline` holds the runtime policy it builds from a published snapshot, which is how
`03-config-store-and-api/07-hot-reload.md` already works. The binary is where a checked
configuration becomes a running policy.

The table itself is in `core`, decided during implementation. `pipeline` reads it on the query
path and cannot depend on `config`, so neither crate can own a type the other names. `core`
holds the lookup and its invariants. `add` gives a name an id, and three `claim` methods refuse
a key that is taken. `written_twice` reports the one rule a table cannot hold while it is being
filled, because either selector can arrive first. `config` holds the keys, the bounds and the
nine refusals, because a refusal names a file and two clients
(`00-project/01-architecture.md`).

`claim_subnet` inserts in sorted position rather than sorting at the end. So the table answers
correctly at every moment, and there is no step a caller can forget.

`ClientId::at` is private to `core`, which is what makes a claimed selector belong to a client
the table names. The ids another crate holds are the fallback and what `add` gave it. So a
`claim` method needs no third answer for a number no caller can build. Review asked what stops
one, and the first version had no answer.

The lookup sits where the log row is made, not in `handle`. That is one lookup per row rather
than one per query, because a query the log does not take asks nobody who it was. The plan said
`handle`, before this file had a second reader of the id. `06-client-groups.md` is that reader,
and it needs the id inside `decide`. When that file lands, the lookup moves up to just after the
policy loads. The id then goes to `decide` and to the row as an argument, rather than through
`Outcome`.

```rust
/// The clients of one revision, ready to answer "who is this".
pub struct Clients {
    /// Exact addresses, which is the common case on a home network.
    exact: HashMap<IpAddr, ClientId>,
    /// Prefixes, longest first, so the first match is the most specific.
    subnets: Vec<(IpNet, ClientId)>,
    /// The listening addresses a client claims.
    arrived_on: HashMap<IpAddr, ClientId>,
    names: Vec<ClientName>,
}

impl Clients {
    /// Who asked, or the default client.
    pub fn of(&self, observed: &Observed) -> ClientId;
}
```

Each table holds one client per key, which the six refusals above are what guarantee. A
`HashMap` for the two exact cases and a sorted `Vec` for the prefixes. A home network has tens
of entries, so the scan over prefixes is a handful of comparisons and needs no tree. The
revision sorts that `Vec` by prefix length as it is built, which is where the cost belongs.

`ClientId` is an index into `names` rather than a name, so the query path carries a number and
the log carries what the number means. Slot zero is `default`, so the fallback needs no special
case in the lookup and no entry in the file. A table of no clients is that one name alone.

The counts are bounded, the same as every other list a file holds: 256 clients, and 64 selectors
on one client. A file past either limit is refused with the limit in the message. The prose of
the shipped `clients.toml` states both numbers, and a test holds it to them.

`Clients` is part of the published configuration snapshot. A request also loads the compiled
source content, which the refresh task owns (`02-atomic-list-compilation.md`), so a request
holds two guards rather than one. Those two cannot disagree about a revision, because the
content is keyed by the source and its settings rather than by a revision number.

## Tasks

- [x] `Identity`, `Observed`, `Delegated` and `Derived` in `core`, with the last two empty and
      documented as the doors phases 05, 08 and 15 come through.
- [x] `Transport` moved from `pipeline` to `core`, and every user updated.
- [x] `arrived_on` in `QueryContext`, and every transport filling it.
- [x] `clients.toml` in `config`: `[[client]]` with `name`, `addresses`, `subnets` and
      `arrived_on`, each with its row in `manual/configuration.md`.
- [x] `Clients` and `Clients::of`, with the fixed precedence and the default client.
- [x] The six refusals that make the order total, each naming both clients: one address twice,
      two canonically equal subnets, one `arrived_on` address twice, an address that is also a
      whole subnet, one client name twice, and a client called `default`.
- [x] A `/0` subnet selector is refused, and a link-local IPv6 address is refused in every
      selector. A subnet that holds the whole of `fe80::/10` counts as one. Widened during
      implementation, after review found `fe00::/8` accepted.
- [x] A client that names no selector is refused. Nothing can ever be it, so the entry is a
      mistake rather than a policy. Added during implementation.
- [x] One client that names one selector twice is refused, and the message names that client
      once. Added during implementation, after review read `default` in that message.
- [x] `Clients` moved from `config` to `core`, and `config` builds it through `add` and the three
      `claim` methods. Added during implementation: `pipeline` reads the table and cannot name a
      type inside `config`, which the task list did not say who owns
      (`00-project/01-architecture.md`).
- [x] `Clients` in `Snapshot`, carried into `pipeline::Settings` by the binary, and read where
      the log row is made. That is one lookup per row rather than one per query, and none with
      `store_clients` off. Added during implementation, because the column below has nothing to
      write until the pipeline knows who asked.
- [x] The `client_name` column on `telemetry.sqlite`, as an append-only migration. The name and
      not the id: an id means nothing after the file changes, and a row outlives its revision.
- [x] `store_clients = false` clears the address and the client name. The writer's redaction
      covers both, and a test holds it to that. The group name and the group-owned provenance
      columns arrive with the groups themselves (`06-client-groups.md`), which is where the rest
      of this task goes.
- [x] `manual/clients.md`: the selectors, the precedence, the refusals, and why an IPv6 device
      needs a stable address. A new page goes in both README tables. It says the three things the
      key table cannot. How the name is read back out of the query log. That an `arrived_on` value
      nothing listens on is accepted and matches nothing. That a listening address belongs to one
      node of a cluster, while the file is the same on all of them.
- [x] Every IPv6 listener is IPv6 only (`IPV6_V6ONLY`): UDP, TCP, DNS over TLS, DNS over HTTPS
      and QUIC open their socket in `server::listening_socket`, and the doors of the API and the
      console (`api::tcp::bind`) and the http-01 responder (`acme::responder::bind`) set the same
      option before their bind. Such a socket takes no IPv4 traffic and refuses a bind to a
      mapped address, so the kernel never gives it a real IPv4 client as `::ffff:192.0.2.1`.
      Split from the line of review QFC1-001, after the plan pass found that unmapping a peer
      gives a forged source the rules of an IPv4 address (MP-001).
- [x] `PeerAddress` in `core`: the source of a packet, whose one constructor refuses an address
      in `::ffff:0:0/96` (RFC 4291 section 2.5.5.2) and keeps every other address as the socket
      gave it. NAT64, the translated and the compatible forms are IPv6 and stay. Split from the
      line below to keep each commit near 400 lines (review RMA-006).
- [x] The observed peer is read once, into `PeerAddress`, which cannot hold an address in
      `::ffff:0:0/96`. On an IPv6 only socket such a peer is forged, so UDP and the TCP accept
      drop it at the read, a DoQ stream and an HTTP/3 request close their connection, and
      `dns_forged_peers_total` counts each by transport. `Observed.client` and
      `QueryContext.client` take the type, so the connection cap, the client table, recursion,
      the rate limits, ECS and the query log never read the mapped form.
- [x] The doors of the API and the console close a peer in the mapped form at the accept, before
      their places, the cap of a peer and `api_trust`, and count it in
      `dns_api_forged_peers_total`. `DoorPeer` and `Remote::peer` hold a `PeerAddress`. The http-01
      responder closes one without a count. A test on a door of both families that trusts every
      peer and is full sees the connection closed and counted (review RM-001).
- [x] A test drives UDP, the TCP accept and `serve_stream` with a peer in the mapped form, on a
      test socket of both families, and sees it dropped and counted, with a peer of `::1` on the
      same socket answered. The cap of a connection is full first, so a drop after it fails the
      test. `serve_stream` is for the tests of `server` alone, so no caller hands it a stream of a
      socket of both families (review RM-003). A machine with no IPv6 loopback skips these tests
      and says so (review RM-006).
- [x] The QUIC accept ignores a mapped peer with `Incoming::ignore`, before the endpoint budget,
      the cap and the Retry, and counts it. `quic::accept` takes a `quic::Listening`, which only
      `quic::Bound::endpoint` makes, so no caller can hand it an endpoint on a socket of both
      families, whose IPv4 clients arrive in the mapped form (review RM-003). It never gives the
      `quinn::Endpoint` out, so no caller can rebind it or change its configuration: it answers
      its address and closes, and three `compile_fail` examples hold that (review RMC-001). A
      test with the cap full and a Retry for every unproven address sees no Retry go to the
      mapped peer, and the control on `::1` connects (review RMA-003).
- [x] QUIC connection migration is off (`quinn::ServerConfig::migration(false)`), in
      `quic::server_config` and in any configuration that `quic::Bound::endpoint` or
      `quic::Live::new` is given, so a DoQ stream or an HTTP/3 request that started on a good
      path and ends after a move to a mapped path is never read to its end: tests through a relay
      that moves from `::1` to 127.0.0.1 see no answer and no query in the pipeline, and fail with
      migration on (review RM-002, RMA-005, RMC-001). `manual/encrypted-dns.md` says a client
      that moves opens a new connection.
- [x] A claim in the mapped form, from a PROXY header or an HTTP header, meets ECS as the IPv4
      address it holds: the outbound option is of family 1 at the IPv4 width, and an IPv4 trust
      range honours its inbound option. NAT64 and the translated form are IPv6 (MP-002).

## Testing

- **Each selector matches what it says.** An address, an address inside a subnet, and a query
  sent to a listening address a client claims.
- **Precedence holds.** A machine covered by an exact address, a `/24` and an `arrived_on`
  address lands on the exact address. Remove that, and it lands on the `/24`.
- **The longest prefix wins.** A `/28` inside a `/24` takes the `/28`, whichever order the file
  names them in.
- **Order in the file changes nothing.** Two revisions with the blocks swapped answer the same
  client for the same query.
- **Each of the six refusals refuses**, and each message names both clients.
- **A `/0` subnet is refused**, and so is a link-local address under any of the three selectors.
  An IPv4 address in `169.254.0.0/16` is accepted, because it is not ambiguous.
- **A subnet that holds all of `fe80::/10` is refused.** `fe00::/8`, `fe00::/7` and `fc00::/6`
  each hold the range without starting inside it, and `fd00::/8` holds none of it and stays a
  subnet an operator can name.
- **A client with no selector is refused**, and the message says no query can ever be it.
- **One client that names one selector twice is refused once**, for each of the three lists. The
  message names that client and never names `default`.
- **A revision with no `clients.toml` names every query `default`.** Adding the file is the next
  generation, and deleting it goes back to the default client.
- **A subnet under `addresses` is refused**, and the message names the list it belongs in.
- **A key this build does not know is refused** rather than ignored.
- **The counts are bounded**, and each refusal states the limit it passed.
- **An unmatched query is the default client**, including one from a family the file never
  mentions.
- **An IPv6 privacy address matches its `/64`.** Two addresses from one prefix land on one
  client, which is the link rather than the device.
- **A query to an address no client claims falls through** to the source selectors and then to
  the default client.
- **An EDNS Client Subnet option changes nothing** in this phase. A query carrying one is the
  client its packet came from, and the option is not read into `Observed`.
- **With `store_clients = false` no column names a client or a group.** The address, the client
  name, `block_group` and every group-owned column are empty, and the test reads the row rather
  than the code.
- **A row carries the name of the client that asked.** A query from an address one client names
  writes that name, and a query nothing names writes `default`.
- **A redaction of the client column takes the name with the address.** A row holding a name and
  no address still counts as carrying a client, so the count an operator reads is not zero while
  `kids-tablet` is still on the disk.
- **A database from before the migration opens.** The row it already held reads back with no
  client name rather than with `default`, because nothing recorded one.
- **A peer in the mapped form is never a client.** `PeerAddress` refuses every address of
  `::ffff:0:0/96` in a sample of both families and at both ends of the range, and keeps its
  neighbours, NAT64, the translated and the compatible forms. On a test socket of both families,
  UDP, the TCP accept, `serve_stream`, the QUIC accept and the doors of the API each drop it and
  count it, while `::1` on the same socket is answered. Each drop runs before the cap that a full
  test sets, and the QUIC drop before the Retry.
- **A QUIC connection does not move.** A DoQ stream and an HTTP/3 request that end after a move to
  a mapped path get no answer, and the pipeline never reads their query, also where the
  configuration given to the endpoint asked for migration.
- **A mapped claim meets ECS as IPv4.** Behind a trusted proxy, `::ffff:93.184.216.34` sends
  `93.184.216.0/24`, and its own option is honoured by an IPv4 trust range. Without the unmapping
  the option left as `::/56`. NAT64 and the translated form send no option of family 1. Each case
  is answered NOERROR and reaches the zone.

## References

- `06-client-groups.md` - what a named client is for.
- `04-blocking-responses.md` - the `bypass` list, which is this model's smallest form.
- `03-config-store-and-api/07-hot-reload.md` - the snapshot the client table travels in.
- `03-config-store-and-api/12-privacy-levels.md` - why no name is stored.
- `00-project/02-decisions.md` - ADR-015 (per-client policy is core), ADR-004 (the cache stays
  policy-neutral).
- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) - EDNS Client Subnet, and section
  11 on trusting a claim.
- [RFC 8981](https://datatracker.ietf.org/doc/html/rfc8981) - the IPv6 privacy addresses that
  make a `/64` the stable selector.
- [RFC 4291](https://datatracker.ietf.org/doc/html/rfc4291) section 2.5.5.2 - the IPv4-mapped
  addresses that `PeerAddress` refuses.
