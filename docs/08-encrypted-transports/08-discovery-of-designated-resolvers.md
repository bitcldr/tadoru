# Discovery of Designated Resolvers

Tracked in [#72](https://github.com/bitcldr/tadoru/issues/72).

## What

A client asks this server for `_dns.resolver.arpa`, type SVCB, and gets back the encrypted
endpoints of this same server. This is DDR (Discovery of Designated Resolvers,
[RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)). SVCB is the service binding record of
[RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460). Each record names one transport:
DoT (DNS over TLS, `01-dot.md`), DoH (DNS over HTTPS, feature 02) or DoQ (DNS over QUIC,
feature 03). It carries the host name of this server, the port, and the address of the
listener.

The records come from what `node.toml` says: the encrypted listeners and `tls_server_name`.
Nobody writes them by hand. The rest of `resolver.arpa` becomes a zone that this build serves,
beside `localhost` and `home.arpa`, and no query under it leaves the machine.

## Why

A client that was given a plain resolver asks this question before anything else. Windows 11,
Apple systems and Android clients do. With an answer, the client moves to the encrypted endpoint
of the same resolver, and its queries leave the plain path.

Without an answer, two bad things happen. The first is that the client stays on plain DNS, and
the phone of the phase exit criterion has to be configured by hand. The second is worse. Today
the pipeline forwards `_dns.resolver.arpa` like any other name. So the upstream answers it, and
the answer describes the upstream. A client that accepts that answer moves to the public
resolver, and the blocking and the local zones of this server stop applying to it.

`04-blocking-and-first-deploy/09-bypass-prevention.md` left `resolver.arpa` alone on purpose. It
said that a block stops a client from moving to this server's own encrypted endpoints. This file
gives the right answer in place of a block.

## Spec

Three documents apply. RFC 9462 defines the discovery. RFC 9460 defines the SVCB record.
[RFC 9461](https://datatracker.ietf.org/doc/html/rfc9461) defines SVCB for the `dns` scheme,
which is what DDR uses. The rules below bind a resolver that answers. The rules for a client
belong to feature 04. Where this list says that the RFC asks for a thing, the RFC words it as a
recommendation rather than as a must.

### The question and the answer (RFC 9462)

- A client asks its plain resolver for `_dns.resolver.arpa`, type SVCB (64) (section 4).
- The answer is a set of SVCB records in ServiceMode, one per designated resolver endpoint
  (section 4).
- `resolver.arpa` is a special-use name that nobody owns. So the TargetName of each record must
  not be `.` and must not be `resolver.arpa`. It names the designated resolver (section 4).
- The RFC asks the resolver to put A and AAAA records of the TargetName in the additional section
  (section 4).
- A resolver that answers DDR must treat `resolver.arpa` as a locally served zone, as
  [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) defines (section 6.4).
- The RFC asks such a resolver to answer NODATA for `_dns.resolver.arpa` of any type other than
  SVCB. It asks for NODATA for every type at every other name under `resolver.arpa` (section 6.4).
- The RFC asks a forwarder not to forward a query for `resolver.arpa` or a name under it
  (section 6.1). Otherwise a client gets the upstream's records, and verification of them fails,
  because the upstream certificate does not hold the forwarder's address.

### How a client checks the answer (RFC 9462)

These rules bind a client, not this server. They decide what the server must offer for an upgrade
to happen.

- Verified discovery (section 4.2). The client connects to the encrypted endpoint and checks the
  certificate chain up to a trust anchor. The certificate must hold the IP address of the plain
  resolver as an `iPAddress` entry of its subjectAltName extension (SAN,
  [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) section 4.2.1.6). The client does not
  check the TargetName against the certificate. The address is the identity.
- A client that found the resolver by its IP address uses that address as the URI host of its DoH
  requests (section 6.3). It does not send `resolver.arpa` as the TLS server name (SNI). It can
  send no server name at all, so the server must present its certificate without one (section 6.3).
- If that check passes, the RFC asks the client to use the designated resolver wherever it used
  the plain one (section 4.2).
- Opportunistic discovery (section 4.3). An encrypted endpoint at the same IP address as the
  plain resolver lets a client skip the address check. The TLS session then protects against
  a passive reader, not against a machine on the path that answers first.

A public certificate authority does not issue a certificate for a private address. So on a home
network, the address check of section 4.2 fails for nearly every operator. The upgrade then rests
on section 4.3, which needs an encrypted listener on the same address as the plain one.

### The SVCB record (RFC 9460)

- The RDATA is SvcPriority (16 bits), TargetName, then SvcParams (section 2.2).
- SvcPriority 0 is AliasMode. A value from 1 is ServiceMode, and a lower value is preferred
  (section 2.4.1).
- The TargetName is an uncompressed name (section 2.2).
- Each SvcParam is a 16-bit key, a 16-bit length and a value. Keys must appear in strictly
  increasing order, and a client treats any other order as a malformed record (section 2.2).
- The keys this file sends are `alpn` (1), `port` (3), `ipv4hint` (4) and `ipv6hint` (6)
  (section 7). An `alpn` value is a list of protocol names, each with a one-octet length
  (section 7.1).
- `ipv4hint` and `ipv6hint` give addresses for the TargetName, so a client can connect without an
  address query first (section 7.3). A client that holds A or AAAA records of the TargetName uses
  them rather than the hints. It also looks them up for later connections (section 7.3).

### SVCB for DNS (RFC 9461)

- The `alpn` key names the transport: `dot` for DoT, `h2` and `h3` for DoH, `doq` for DoQ
  (section 4.1).
- Without a `port` key, a client uses the default port of the transport. That is 853 for DoT and
  DoQ, and 443 for DoH (section 4.2).
- The `dohpath` key (7) carries a relative URI template (Uniform Resource Identifier,
  [RFC 6570](https://datatracker.ietf.org/doc/html/rfc6570)) for DoH, such as
  `/dns-query{?dns}`. The template must contain the `dns` variable (section 5).
- A record without `dohpath` does not offer DoH (section 5).

## Design

### Where the code lives

Six crates take one part each. The build gains no new crate: the binary names `rustls-webpki`,
which `rustls` already brings, as a direct dependency (ADR-065).

| Crate         | Part                                                                           |
| ------------- | ------------------------------------------------------------------------------ |
| `dns-proto`   | `svcb.rs`: the SVCB value, its writer and its reader                            |
| `zone`        | `resolver.arpa` joins the special names, with a new shape                       |
| `pipeline`    | `designation.rs`: the records and the local answer, and the answer in `decide`   |
| `tadoru-core` | `DiscoveryReport`, the plain data of the health report                          |
| `api`         | The `discovery` object of `GET /api/health`                                     |
| `tadoru`      | Reads the listeners from `node.toml`, and checks the report against the certificate |

`server` does not change. The answer is the same on every transport, and the adapters stay about
bytes and sockets.

### The SVCB value in `dns-proto`

`dns-proto` keeps SVCB as opaque bytes today (`crates/core/src/rebinding.rs` names that gap).
`RecordType` gains `SVCB` (64) and `HTTPS` (65) as constants. A new module, `svcb.rs`, holds one
value type:

```rust
/// One SVCB record's data: a priority, a target, and its parameters in key order.
pub struct ServiceBinding<'a> {
    priority: u16,
    target: Name<'a>,
    params: Vec<SvcParam<'a>>,
}

/// One parameter, typed where this crate knows the key.
pub enum SvcParam<'a> {
    Alpn(Vec<Cow<'a, [u8]>>),
    Port(u16),
    Ipv4Hint(Vec<Ipv4Addr>),
    Ipv6Hint(Vec<Ipv6Addr>),
    DohPath(Cow<'a, str>),
    Unknown { key: u16, value: Cow<'a, [u8]> },
}
```

The constructor sorts the parameters by key and refuses a key twice. So a value with keys out of
order cannot exist, and the writer cannot send one. The reader refuses the same faults on the
wire, and keeps a key it does not know as `Unknown`. A record read and written again is the same
bytes, which is the rule for unknown data (RFC 3597).

Each fault has a variant of `SvcbError`. The reader also refuses a TargetName with a compression
pointer, because section 2.2 writes it uncompressed. It refuses a typed value that does not have the
format of its key. Examples are an empty `alpn`, an `alpn` identifier of zero octets, a `port` that
is not two octets, a hint that is empty or not a whole number of addresses, and a `dohpath` that is
not UTF-8. The constructor refuses the values that the writer would write as such bytes. It also
refuses `Unknown` with a key that has a typed variant, because its bytes read back as another value.
The keys `mandatory` (0) and `no-default-alpn` (2) stay `Unknown`, because this file never sends
them. Their values are still held to their formats: `mandatory` is a rising list of other keys that
the record holds, and `no-default-alpn` is empty and needs an `alpn` beside it (RFC 9460 sections
7.1.1 and 8).

Naming the two types changes one more place. `HTTPS` was the example of a query type that the
blocklist import does not read by word, and it now reads. The example was then `CAA`, with the
number form `TYPE257`, until the record catalog of phase 09 named CAA. It is now `AFSDB`, `TYPE18`.

The record still rides as `RData::Unknown`, with type SVCB. `UnknownRdata::new` accepts it,
because SVCB has no typed variant. Phase 09 serves SVCB from master files, and that phase decides
whether SVCB becomes a typed variant of `RData`.

Rejected: a typed `RData::Svcb` now. Every match on `RData` then gains an arm, and the cache, the
canonical writer and the DNSSEC code meet it. This file only writes a few records that it built
itself. The reader exists for the tests and for a new fuzz target, `svcb_parse`.

### `resolver.arpa` is a special name

`crates/zone/src/served.rs` gains `resolver.arpa` as the seventh special name. `SERVED_ZONES`
becomes `33 + 64 + 7`. It is served whatever `local_zones` says, because no upstream holds a true
answer for it.

Section 6.4 asks for NODATA at every name under the apex. No shape does that today.
`Shape::Written` answers NXDOMAIN for a name its file does not hold, and `Shape::Nothing` answers
NXDOMAIN everywhere. So `Shape` gains a fourth variant, `Empty`: every name under the apex exists
and holds no record. The apex answers its own SOA and NS records, as the reverse zones of RFC 6303
do.

The zone itself holds no SVCB record. The records depend on this node's listeners and on the
client that asks, and a compiled zone knows neither.

An operator cannot take the name over. `reserved_apex` gains `resolver.arpa`, so a zone at it or
under it is refused. A `[[forward]]` at it or under it is refused as well, with section 6.1 as the
reason. That refusal sits in `Server::NOT_FORWARDED` beside `localhost` and `invalid`, because it
reads `server.toml` alone. A forward for a wider suffix, such as `arpa`, is still allowed. But `resolver.arpa` beats
it, because `Policy::route` checks this one name before the forwards. That is the shape of the
`ds_goes_upstream` rule at the top of `route` today.

Rejected: `Shape::Written`, with an NXDOMAIN under the apex. Section 6.4 asks for NODATA, and an
NXDOMAIN at `_dns.resolver.arpa` tells a client that the name does not exist. A later SVCB query
for it then has a negative answer cached in the client.

### The designation

The pipeline settings gain one field:

```rust
/// The SVCB records this node answers for `_dns.resolver.arpa`, or `None` where it advertises
/// no encrypted endpoint.
pub designation: Option<Designation>,
```

`Designation` lives in `pipeline` and holds the records, built once per revision. A query copies
them into the answer. It does no encoding work.

`pipeline::designation` builds the records from typed input: per plain address, the ports of each
encrypted listener on that address. `tadoru/src/designation.rs` reads that input from `node.toml`
once per revision, and the settings builder of `main.rs` stores the result. The plan put the build
in `tadoru/src/listeners.rs`. That file binds sockets, and `node.toml` already names every
listener, so a module of its own reads the lists. The rules of the records sit in `pipeline`, where
a test reads them without a socket.

A designation is a set of records per plain listener address. A query gets the set of the address
that it arrived on, `QueryContext::arrived_on`. Each set describes the encrypted listeners on that
same address and on no other. The reason is the client identity of `05-client-identity.md`. An
`arrived_on` selector gives a client a group by the address that it asked. A record that sent the
client to another address of this host can give it another group, and other blocking. A plain
address with no encrypted listener on it has no set. A query there gets NODATA.

The rules for one set:

1. One record per transport and port. DoT gets priority 1, DoH priority 2 and DoQ priority 3.
   Lower is preferred, so a client that speaks DoT and DoQ takes DoT first. DoT is the transport
   with the most clients today.
2. The TargetName is `tls_server_name` (the next part).
3. `alpn` is `dot` or `doq`. A DoH record carries `h2` where `https_listen` holds the address at
   that port, and `h3` where `http3_listen` holds it at that port. One record carries both only
   where both lists hold the same address and port. An HTTP/3 listener alone gives a record with
   `h3` and no `h2`.
4. `port` is absent for the default port of the transport, and present for any other port.
5. `ipv4hint` or `ipv6hint` carries the one address of the set.
6. A DoH record carries `dohpath`, the path of feature 02, with `{?dns}` after it. The record
   exists only where the path keeps its exact form after expansion. The next paragraph gives the
   rule.
7. No `mandatory` key. Every key sent is one that RFC 9461 names for this use.

A client expands the template by RFC 6570 section 3.2.1, and it can normalize the result by
RFC 3986 section 6.2.2. The handler of feature 02 wants the exact path. So the path of a DoH record
is `/` followed by segments that `/` separates. A segment holds only the unreserved characters of
RFC 3986 section 2.3: ASCII letters, digits, `-`, `.`, `_` and `~`. Expansion and normalization
copy each of these unchanged.

Any other character gives no DoH record. That includes `%`, because normalization decodes
`%64` to `d`, and it includes the sub-delimiters, `:` and `@`. Examples are `/dns-{dns}`,
`/a|b`, `/résolve`, `/a%zz`, `/%64ns-query`, `/a!b` and `/a:b`. Feature 02 accepts some of these
paths, and a client of feature 02 that has the URI still reaches them. The health report names
the path, and the DoT and DoQ records stay.

A path longer than 1000 octets gives no DoH record either, so the record stays far inside the 65535
octets of its data. The health report names such a path with the others.

Two more shapes give no DoH record, although each character passes. A path that starts with `//`
reads as a reference to another host by RFC 3986 section 4.2. RFC 3986 section 5.2.4 removes
each segment that is `.` or `..` from the URI that the client resolves. The client then asks for
another path, and feature 02 answers 404. Examples are `//other.example/dns-query`,
`/./dns-query` and `/a/../dns-query`.

The TTL (time to live) of each record is 300 seconds. A client caches the set for that long. So a
revision that removes a listener reaches every client within five minutes. The cost is one query
per client every five minutes.

Rejected: one record that lists every transport in its `alpn`. The ports can differ, and
`dohpath` belongs to the HTTP transports alone. One record per transport also lets the priority
say which transport this server prefers.

Rejected: every encrypted address of the host in every set. A client that takes another address
can get another client group, and the honest path of the next part gives it no reason to move.

The answer carries one A or AAAA record of the TargetName in the additional section. It holds the
address of the set, with a TTL of 300 seconds. Section 4 asks for it. A client then has an address
of the TargetName, and RFC 9460 section 7.3 tells it to prefer that over the hints.

Rejected: no additional records, with the hints alone. A client that holds a public A record of
the name then connects to the WAN address, and opportunistic discovery needs the original address.

### Where an honest client lands

The additional record does not settle the address for later connections. A client can look up the
TargetName again through its plain resolver, and RFC 9460 section 7.3 lets it use any address of
the answer. So the server builds the designation from its own answer for the name.

The local answer is the A and AAAA records of `tls_server_name` in the local zones of this node.
The binary reads it once per revision, in `tadoru/src/listeners.rs`. The local answer must hold
exactly one address, and that address must have a set. Anything else gives no designation.
Examples are no local record, two A records, one A and one AAAA record, and an address with no
set. A public record of the name can give a WAN address, so the server never reads one. The
health report names the local answer and the reason.

With one address, the designation holds the set of that address alone. A query on any other plain
address gets NODATA. A set holds a concrete listener address. So a plain or encrypted listener
bound to an unspecified address, such as `0.0.0.0`, gives no set. `node.toml` already refuses a
wildcard in every listener list, so no such listener exists. A listener with an IPv6 scope, such as
`fe80::1%7`, gives no set either. A record and a local AAAA record carry no scope, and `fe80::1%7`
and `fe80::1%8` are two listeners on two links.

A client that follows the records connects to the address that it asked on. The hint, the
additional record and the local answer all name that one address. So the client keeps its
destination, and the host selects the same source for it by RFC 6724.

The rest of the client lookup then gives the same answer. `Clients::of_identity` reads a claimed
subnet first, then an exact source, then a subnet, then `arrived_on`. A claim comes from a relay,
and the claimed addresses of features 02 and 07 come from a header. A relay reads its header on
every listener, so the claim is the same on every listener. The source steps, `arrived_on` and
`Recursion::allows` read the same source and the same address as for the plain query.

Rejected: a set per plain address, with a local answer of several addresses. The previous draft
did that, with a test that every address gives one `arrived_on` client and one address family.
Two IPv6 destinations can still select different sources by RFC 6724. A client can then lose its
group or its access. Found by review.

### The threat model

Client groups and blocking are policy for an honest network. They are not a defense against
somebody on the path, and discovery does not make them one. The certificate check of this file
holds under this model.

A machine on the path that forges plain answers already answers every plain query of the client.
It can give any address for any name, and no group of this server changes that. A forged
designation that names another listener of this server gives that attacker less. The client then
reaches this server, over an encrypted channel, with a group that the operator wrote.

An `arrived_on` group is not a boundary against the client either. A client that reaches one plain
address of this host can name any other listener address itself, by hand. So a move between
listeners is something the client can always do. RFC 9461 section 8.1.2 forbids two services to
share a host name where an attacker's choice between them is not harmless. Here the choice gives
nothing that the client cannot take, so the listeners share one certificate (`01-dot.md`).

What a forged move adds is time. The client keeps the forged records for their TTL, after the
attacker leaves the path. RFC 9462 section 4.2 lets a client ask again before an overly long TTL
ends. The manual says that an `arrived_on` group is no access control, and that the access lists
`allow_recursion` and `encrypted_allow_recursion` are the boundary. Those lists read the source
and hold on every listener.

Rejected: a health warning for a local answer of both families, with the designation kept. The
previous draft did that. A client with no declared selector then lost its DNS, and the warning
named nobody. Found by review.

Rejected: no designation where the encrypted addresses give different groups. The previous draft
did that. It stopped the honest move of the previous part, which the local answer of one address
now stops. It did not stop a forged move, because the attacker writes the records. Found by review.

Rejected: one certificate per group. Feature 01 serves one certificate, and the threat model gives
no reason for more.

### The host name

A record needs a TargetName, and `.` is not allowed for this question. `node.toml` gains two
entries. Both belong to this machine, because a host name and a certificate belong to a host.

| Setting               | Default | What it does                                                      |
| --------------------- | ------- | ----------------------------------------------------------------- |
| `tls_server_name`     | none    | The host name that the records name as their TargetName           |
| `advertise_encrypted` | `true`  | Whether this node answers `_dns.resolver.arpa` with its endpoints |

`tls_server_name` is a host name of two labels or more. An address, a wildcard and a name with a
trailing dot are refused. So are `resolver.arpa` and every name under it, in any case. RFC 9462
section 4 forbids that TargetName, and the zone of this file answers NODATA for its address. A
revision that sets it with no encrypted listener is refused, because the entry then does nothing.
An address in `console_listen` or `api_listen` counts as one too, because decision 324 makes the
name the name of the certificate that the server makes for those doors
([Web Service](../11-console-parity/07-web-service.md), "The name of the server").

With no `tls_server_name`, with `advertise_encrypted = false`, or with no address in `tls_listen`,
`https_listen`, `quic_listen` or `http3_listen`, there is no designation, and the health report has
no discovery part. Every query under `resolver.arpa` then answers NODATA from the zone.

Rejected: reading the host name from the certificate. A certificate can hold several names, and a
wildcard name is not a host name. An explicit entry also gives feature 02 the host of its URI, and
gives feature 06 the name to order.

Rejected: `advertise_encrypted` defaulting to `false`. The operator who adds an encrypted listener
and a host name wants clients to use them. A second step that nobody knows about is a feature that
nobody gets.

### The certificate check

`tadoru/src/certificates.rs` (from `01-dot.md`) gains a report on the leaf certificate. It uses
`rustls-webpki`, which `rustls` already depends on (ADR-065). The listener set keeps the leaf
that serves and fills the report again at each change of certificate, because the hourly read
and ACME change the certificate without a revision. `EndEntityCert` parses the leaf, and
`verify_is_valid_for_subject_name` tests one name or one address. The report is never a refusal.

A client that found this server by its address checks the address and not the TargetName
(section 4.2). It uses the address as the DoH URI host and can send no server name (section 6.3).
So a certificate that holds the listener address and not `tls_server_name` is correct for
discovery. A refusal of it shuts out a correct setup. The DoT, DoH and DoQ listeners already
present their one certificate to a client that sends no server name (`01-dot.md`). The DoH
listener of feature 02 does not compare the URI host with any name, so an address host is served.

The report has three parts. The first says whether the certificate is valid for
`tls_server_name`. A client set up with that name by hand checks it. The second says, per set,
whether this node answers the name with the address of the set. The third gives one of three
values per plain address:

- `verified`: the answer names the encrypted listeners at this address, and the certificate holds
  the address. Section 4.2 then passes.
- `opportunistic`: the answer names a DoT or a DoQ listener at this address, and the certificate
  does not hold it. Section 4.3 then applies. It defines that profile for DoT and DoQ, and not for
  DoH, so a set of DoH records alone reads `none` here.
- `none`: the answer names no listener at this address, or names DoH alone and the certificate does
  not hold the address. A client that asks here has nothing it can move to.

The health report gains this list. A homelab with a public certificate and its listeners on one
private address reads `opportunistic` for that address, which is the expected case.

Rejected: refusing a revision where the certificate holds no plain address. A public certificate
authority does not issue one for a private address, so that refusal shuts out nearly every
operator.

Rejected: refusing a revision where the certificate is not valid for `tls_server_name`. The first
draft did that. Discovery by address does not check the name, so the refusal stops a certificate
that holds only the address. It also stops the first start under ACME (feature 06), before the
first certificate for the name exists. Found by review.

### The answer in the pipeline

Every query under `resolver.arpa` takes one branch of the pipeline, and the branch always
answers. It sits after the recursion access list and the rate limits. It sits before the disable
switch, the bypass subnets and the blocklists. So no blocklist entry for a name under
`resolver.arpa` changes the answer. A blocklist that holds `resolver.arpa` cannot replace NODATA
or the records. Condition 4 below reads the blocking test for another name.

A client outside the recursion list of its transport never reaches the branch. The gate of
`11-first-deploy-safety.md` sends it to the zone lookup, and the zone answers NODATA. That client
is not rate limited, so it gets no records. A designation with additional records is larger than
the NODATA answer, and over UDP the source of a stranger can be forged. Here the stranger gets the
same answer as for any other local zone.

A client in the branch is inside the recursion list of its transport, and the rate limits charged
its query. A certificate must serve the encrypted listeners, because a client that moves fails its
handshake otherwise: the first start under ACME serves none until the first order finishes. The
listener set keeps a flag current between revisions, and the branch reads it. Three more conditions
decide the answer. With all three, the pipeline answers with a set
of the designation:

1. The question is `_dns.resolver.arpa`, class IN, type SVCB.
2. The settings hold a designation, with a set for `QueryContext::arrived_on`.
3. The client address is inside `encrypted_allow_recursion` (ADR-060). A client that the
   encrypted listener refuses gains nothing from the records. It loses its DNS after it follows
   them.
4. The blocking test of `decide` lets `tls_server_name` through for this client, for type A and
   for type AAAA. The branch asks it twice, with the group of the client. A rule can block one
   type alone, and RFC 9460 section 7.3 has the client look up both. So a block of either type
   gives NODATA. The test runs per query, so a blocklist refresh takes effect on the next answer.

Condition 4 holds the TargetName that the client looks up later. That lookup goes through the
blocking test before the zone lookup, so a group that blocks the name gets no listener address.
The disable switch and the bypass subnets apply as for any other question.

Two kinds of record drop from the set for one client. The test reads `QueryContext::client_ip()`,
the address the query is answered for, which is the client that follows the records. The plan named
`QueryContext::origin()`, which does not exist:

- Where the address is in `http_trust`, the DoH records drop. Feature 02 wants a client header
  from that sender, and a standard DoH client sends none.
- Where the address is in `proxy_protocol_from`, every record drops. Feature 07 wants a PROXY
  header from that source on every listener.

A set with no record left after this answers NODATA.

With any condition false, the branch answers from the zone, and the zone answers NODATA. A
client inside `encrypted_allow_recursion` and outside `allow_recursion` asks over plain DNS and
gets NODATA. That is the intent. A client that this server does not resolve for over plain DNS
gets no help to leave plain DNS.

Rejected: the branch at the place of the built-in table of `09-bypass-prevention.md`. The first
draft put it there. A query under the name that did not meet the conditions then went on to the
blocklists, and a blocked name replaced NODATA. Found by review.

Rejected: records for every client inside `encrypted_allow_recursion`, on every transport. The
first draft did that. A stranger over UDP then got the larger answer, with no rate limit, because
the limits charge clients inside the recursion list alone. Found by review.

The answer is the same on every transport. A client that already uses DoT and asks again gets the
same records. The query log row has no `block_origin`, as for any zone answer. One counter,
`dns_designation_answers_total`, with the `transport` label, counts the answers that carry records.

### What is not built

Discovery by the name of a resolver, RFC 9462 section 5, is not built. There a client that knows the
resolver by name asks for `_dns.<name>` SVCB. That record belongs in the zone of the name, and this
server serves SVCB from a zone in phase 09 at the earliest. RFC 9461 is built for the one use this
file has, the answer at `_dns.resolver.arpa`, and not for an SVCB record of a resolver by name. RFC
9462 and RFC 9461 stay `partial` in the RFC index until then.

### What a client does next

A client that upgrades connects to the address of its set, from the additional record or the
hints. That is the address that it asked over plain DNS. So an `arrived_on` selector gives it the
same client, and its source address does not change (`05-client-identity.md`). Its group and its
blocking stay the same. A client that resolves `tls_server_name` gets the one address of the
local answer, which is the same address. Condition 4 of the branch holds that its group blocks
neither the A nor the AAAA lookup of the name. So that client also keeps its group and its DNS.

A client behind another forwarder, such as a router that forwards to this server, asks through
that forwarder. If the router forwards `_dns.resolver.arpa`, the client gets these records. Its
plain resolver is the router, at another address. So section 4.2 fails and section 4.3 does not
apply, and the client does not upgrade. That is harmless, and nothing here detects it.

## Tasks

- [x] `RecordType::SVCB` and `RecordType::HTTPS` as constants. A test holds their values to 64 and
      65.
- [x] `crates/dns-proto/src/svcb.rs`: `ServiceBinding` and `SvcParam`, the writer and the reader.
      Tests: the RFC 9460 Appendix D vectors read and write back to the same bytes. A key twice,
      keys out of order, and a length past the end are each refused.
- [x] The fuzz target `svcb_parse`, with seeds from the test vectors. It runs under `cargo test`
      through `crates/dns-proto/tests/regressions.rs`, and `AGENTS.md` lists it.
- [x] `Shape::Empty` in `zone`. A test holds NODATA for every type at three names under the apex,
      and the SOA at the apex.
- [x] `resolver.arpa` in `served::special()`, with `SERVED_ZONES` at `33 + 64 + 7`. The tests
      `zones_are_the_registry` and `the_count_is_the_list` follow.
- [x] `reserved_apex` holds `resolver.arpa`. A `[[forward]]` at or under it is refused in
      `crates/config/src/server.rs`, as `Server::NOT_FORWARDED` refuses `localhost`. The plan said
      `cross_file.rs`, but the refusal needs no zones, and in `server.rs` it comes from
      `tadoru config validate server.toml` too. A test for each refusal, and a test that a forward
      for `arpa` is accepted.
- [x] `Policy::route` sends every name under `resolver.arpa` to the built-in zone, ahead of the
      forwards. A test with a `[[forward]]` for `arpa` to a counting upstream holds that the
      upstream hears nothing.
- [x] `node.toml` reads `tls_server_name` and `advertise_encrypted`, with the refusals of the host
      name part. A named test refuses `resolver.arpa`, `Resolver.ARPA` and `x.resolver.arpa`.
      `manual/configuration.md` gains both in the same commit.
- [x] `tadoru/src/certificates.rs` reports the three parts of the certificate report. A fixture
      certificate that holds `127.0.0.1` gives `verified`, and one that does not gives
      `opportunistic`. A trusted fixture that holds `127.0.0.1` and no DNS name is accepted.
      Its report says that it is not valid for `tls_server_name` (needs `certificates.rs` and the
      fixtures from file 01).
- [x] `pipeline::designation` and `tadoru/src/designation.rs` build the `Designation` for DoT,
      one set per plain address, with the seven rules of the designation part. A test reads the
      records back with `ServiceBinding` and checks each key. Two plain addresses and a DoT
      listener on one of them give one set. The test that a query to the other address gets
      NODATA belongs to the pipeline branch, which answers the query.
- [x] The DoH record, with `alpn` `h2` and `dohpath` (needs the listener and the path from
      file 02). A test sends a DoH request with the IP address as the URI host and no server
      name, and gets an answer. A test expands the template of `/dns-query`, `/resolve`, `/v1/dns`
      and `/a~b_c.d`. It resolves and normalizes each result by RFC 3986 sections 5.2 and 6.2.2,
      then sends the request and gets an answer. These paths give no DoH record: `/dns-{dns}`,
      `/a|b`, `/it's`, `/résolve`, `/a%zz`, `/%64ns-query`, `/a%7Eb`, `/a!b`, `/a;b`, `/a:b` and
      `/a@b`. The paths `//other.example/dns-query`, `/./dns-query` and `/a/../dns-query` also
      give none. The health task names each of them in the health report.
- [x] The DoQ record with `alpn` `doq`, and `h3` on the DoH record (needs file 03). Tests: HTTPS
      and HTTP/3 on the same address and port give one record with `h2` and `h3`. Different ports
      give two records. HTTP/3 alone gives `h3` and no `h2`. HTTPS on the address of the local
      answer and HTTP/3 on another address give `h2` and no `h3`.
- [x] The additional A or AAAA record of the TargetName, with the address of the set.
- [x] The pipeline branch. Tests: SVCB at `_dns.resolver.arpa` returns the set of the address
      that the query arrived on. A of the same name returns NODATA. A client outside
      `encrypted_allow_recursion` gets NODATA. A client inside `encrypted_allow_recursion` and
      outside `allow_recursion` gets NODATA over UDP, and no rate limit is charged. A blocklist
      that holds `resolver.arpa` changes no answer. That test runs with each of four cases:
      `advertise_encrypted = false`, no designation, a type other than SVCB, and a client outside
      the encrypted list. The same commit removes the sentences that say this build does not answer
      with the endpoints yet, from `tls_server_name` and `advertise_encrypted` in
      `crates/config/src/raw.rs`, `crates/config/src/defaults.rs` and `manual/configuration.md`.
- [x] The local answer, in `pipeline::designation::local_answer` and `tadoru/src/designation.rs`.
      Tests: no local record of
      `tls_server_name` gives no designation. So do two A records, one A and one AAAA record, and
      one address with no set. With a local answer of A, a query on the plain address B gets
      NODATA. A plain or encrypted listener on `0.0.0.0` gives no set: `node.toml` refuses a
      wildcard in every listener list, and a test holds that refusal for the lists.
- [x] A test with the plain addresses A and B and a local answer of A. A client asks on A,
      follows the records, looks up the TargetName, and connects to A. It keeps its group, its
      blocking and its DNS.
- [x] Condition 4 and the dropped records. Tests: a group that blocks `tls_server_name` gets
      NODATA, and another group gets the set. A rule that blocks the AAAA type alone gives
      NODATA, and so does a rule for the A type alone. A blocklist refresh that adds the name
      changes the next answer. A source in `http_trust` gets the DoT record and no DoH record.
      A source in `proxy_protocol_from` gets NODATA (needs files 02 and 07).
- [x] The health entry, the `discovery` object of `GET /api/health`, and the counter
      `dns_designation_answers_total`. The three parts of the certificate report join the object
      with the certificate task. It names each set and record that the local answer dropped,
      with the reason. It also names a local answer that is not exactly one address with a set, and
      a path that gives no DoH record.
- [x] `manual/encrypted-dns.md` gains a section on discovery. It says what the three upgrade kinds
      mean and why a private address reads `opportunistic`. It says that `tls_server_name` must
      resolve, in a local zone, to exactly one plain listener address. It says that an
      `arrived_on` group is no access control, and that the recursion access lists are. It names no
      client yet, and says so: each live check below adds the client it proved, with its version
      and its settings. `manual/blocking.md` changes its paragraph on `resolver.arpa`, which says the
      name is forwarded. `manual/troubleshooting.md` gains the refusals of a zone and a forward
      at `resolver.arpa`.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9462 moves to `partial`. RFC 9461 gains a row, phase
      08, with the same status. The plan said `done` with the DoQ record, but discovery by the name
      of a resolver is not built ("What is not built" below says why), so both stay `partial`. RFC 9460
      moves to `partial`, because this file writes SVCB and serves none from a zone. Its phases
      read 08 and 09, because phase 09 serves SVCB from zone files. RFC 6303 and RFC 6761 keep
      their status.
- [x] `04-blocking-and-first-deploy/09-bypass-prevention.md`: its test line says that
      `_dns.resolver.arpa` is forwarded. That line now points at this file.
- [ ] The live check of verified discovery. A certificate from a private authority that the client
      trusts holds the plain address. The check names the client, its version, and the settings
      that turn on its discovery, and adds them to `manual/encrypted-dns.md`. The query log shows `tls` or `https` for its queries after the
      first (needs a host name and a certificate from file 01).
- [ ] The live check of opportunistic discovery, on a private address, with a public certificate.
      No client is known to do this. Review cited an Apple talk (WWDC22 session 10079) that
      excludes private addresses from discovery, and nobody here read it yet. This task stays
      open until a named client version upgrades, and the manual claims nothing for it before
      then.

## Testing

**Unit and integration, in `cargo test`.**

- The RFC 9460 Appendix D vectors read and write back to the same bytes.
- A `ServiceBinding` built with keys out of order writes them in order.
- `_dns.resolver.arpa` SVCB, from a client inside the encrypted list, returns one record per
  transport on the address that it asked. Each record has the TargetName `tls_server_name` and
  that one address as its hint. The additional section holds the same address for the TargetName.
- A DoT listener on port 853 gives a record with no `port` key. A DoT listener on port 8853 gives
  `port=8853`.
- `_dns.resolver.arpa` A and `foo.resolver.arpa` SVCB both return NODATA, with the SOA in the
  authority section.
- With no `forwarders` reachable and a `[[forward]]` for `arpa`, no query under `resolver.arpa`
  leaves the machine.
- A zone at `resolver.arpa` and a forward at `_dns.resolver.arpa` are both refused, by name.
- A trusted certificate that holds the plain address and not `tls_server_name` is accepted.
- A `tls_server_name` with no local record gives no designation.
- A local answer of two A records, or of one A and one AAAA record, gives no designation.
- A group that blocks `tls_server_name` gets NODATA for `_dns.resolver.arpa` SVCB. A rule for the
  AAAA type alone also gives NODATA.
- The DoH path `/%64ns-query` gives no DoH record, and `/dns-query` gives one.
- `tls_server_name = "resolver.arpa"` is refused.

**Live, against a running server.** dig 9.18 and later prints SVCB records in their text form.

```bash
# The records a client reads first.
dig @192.168.1.2 _dns.resolver.arpa SVCB

# Any other type at the same name is NODATA.
dig @192.168.1.2 _dns.resolver.arpa A
```

The expected answer for a DoT listener on `192.168.1.2:853`:

```text
;; ANSWER SECTION:
_dns.resolver.arpa. 300 IN SVCB 1 dns.example.net. alpn="dot" ipv4hint=192.168.1.2

;; ADDITIONAL SECTION:
dns.example.net.    300 IN A    192.168.1.2
```

**The upgrade.** The query log of this server shows the queries of the client move from `udp` to
`tls` or `https`. Windows 11 has its own switches for discovery, global and per interface, in
`netsh dnsclient`. The live check names the ones that it set.

## References

- [RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462) - Discovery of Designated Resolvers.
  Section 4 is the question, 4.2 and 4.3 the two checks, 6.1 the forwarder rule, 6.3 the server
  name, 6.4 the NODATA rule.
- [RFC 9461](https://datatracker.ietf.org/doc/html/rfc9461) - Service Binding Mapping for DNS
  Servers. Section 4 is `alpn` and `port`, section 5 is `dohpath`.
- [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460) - Service Binding and Parameter
  Specification via the DNS (SVCB and HTTPS). Section 2.2 is the wire format, section 7 the keys,
  Appendix D the test vectors.
- [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) - Locally Served DNS Zones.
- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) - X.509 certificates. Section
  4.2.1.6 is the subjectAltName extension.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - Handling of Unknown DNS Resource
  Record Types.
- `01-dot.md` - the TLS listener, the certificate files and `encrypted_allow_recursion`.
- `04-blocking-and-first-deploy/09-bypass-prevention.md` - the built-in table, and why it left
  `resolver.arpa` to this file.
- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the special names and the listener
  rules.
