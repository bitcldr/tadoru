# EDNS Client Subnet

Tracked in [#53](https://github.com/bitcldr/tadoru/issues/53).

## What

EDNS Client Subnet ([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)) puts part of a
client's address into a query. The server that answers can then pick an answer near that
client.
A content network with servers on four continents uses it to send a client in Oslo to the
European one.

It has two directions and they are different features.

Outbound is this server telling an authoritative server where its client is. That costs the
client's privacy and buys a nearer answer.

Inbound is somebody telling this server where their client is. A stub or another resolver in
front of this one sends the option, and this server either honours it or ignores it. Where the
sender is trusted, the claim also becomes part of who the client is, which is the `delegated`
field of ADR-033.

Both directions are off by default, and the document asks for exactly that in its privacy and
security sections.

## Why

The reason to have it is the nearer answer. A client sent to a server on another continent waits
150 milliseconds for every connection it makes afterwards. The DNS answer is what chose that
server.

The reason it is off by default is the address. The option hands part of a client's address to
every authoritative server on the way to a name, and to anybody watching that traffic. The
document that defines it spends its privacy section on three requests. Disable it by default.
Truncate what you do send. And think hard before turning it on. This project takes that at its
word.

The reason to implement it at all, rather than never, is narrower than it looks, and review
made that clear.

A resolver behind NAT gains almost nothing outbound. Its clients are on private addresses. Section 10 says an
authoritative server is to ignore a private address in the option, and to answer from the
resolver's own address instead. So sending it changes nothing. The same section says a
resolver behind NAT is not to send its external address either.

So the outbound direction is for one of two resolvers. One whose clients are on addresses the
internet can route. Or one told its own egress prefix by an operator who knows it. A house behind
one public address is neither, and the manual says so beside the setting.

The inbound direction has a second use, and ADR-033 named it before this phase. A resolver in
front of this one knows which client asked. Without the option, every query from it looks like
one client. With it, and with trust, this server can put those clients in different groups.

## Spec

RFC 7871 is dense and most of it is normative. This section is the rules that apply to a
recursive resolver, which is what this server is in both directions.

### The option

Option code 8 in the OPT record, with four fields: FAMILY, SOURCE PREFIX-LENGTH,
SCOPE PREFIX-LENGTH and ADDRESS (section 6).

FAMILY is 1 for IPv4 and 2 for IPv6, and no other value has a defined format. SOURCE
PREFIX-LENGTH is how many leftmost bits of the address are meant. SCOPE PREFIX-LENGTH is how
many bits the answer covers, and in a query it must be 0. ADDRESS must be truncated to the bits
SOURCE names, padded to the octet boundary.

A server that receives too few or too many address octets, or bits set past SOURCE, is told to
answer FORMERR. A FAMILY that is neither 1 nor 2 has no defined format and is refused the same
way. A query whose SCOPE is not 0 is malformed, because SCOPE in a query has one legal value.

### Sending it as a resolver

Section 7.1.1 governs the outbound direction.

With no option from the client, the resolver sets FAMILY from the client's address and SOURCE to
the longest prefix it is willing to cache. For privacy that length is recommended to be shorter
than the whole address.

With an option from the client, the resolver must read its SOURCE. The outgoing SOURCE is then
the shorter of that and its own cacheable maximum. It must send only enough octets to
cover those bits, and SCOPE must be 0.

A resolver must not send more bits than it is willing to cache answers for, which is
section 11.3.

A query this resolver sends to refresh an entry of its own carries the longest SOURCE it is
willing to cache, rather than one client's. Section 7.1.1 says so, and the reason is that
such an answer is for every client rather than for one.

### A source length of zero

A client that sends SOURCE 0 is asking for its address not to be used. The resolver must not
add the client's address to its queries for that request, and this is transitive: a resolver
that receives SOURCE 0 must not include client address information in any query it makes to
answer that request (sections 7.1.2 and 7.5).

A query must not be refused only because it carries 0 address bits.

An entry cached as /0 from a query's SOURCE 0 is not the same as one cached as /0 from an
answer's SCOPE 0. The two look alike, mean different things, and must be kept apart.

### Answering a client

Section 7.2.2 governs what this server puts in its own answers. It mirrors the client. No option
in means no option out. An option in means an option out, even where this
server did not use it. SCOPE is then 0, to say the answer is for everybody.

The FAMILY, SOURCE and ADDRESS in the answer must match the query.

### What comes back, and whether to believe it

An answer from an authoritative server must carry the same FAMILY, SOURCE and ADDRESS as the
query. A resolver must test that, and where they do not match it is told to discard the whole answer
(sections 7.3 and 11.2).

An answer with no option is treated as SCOPE 0. A REFUSED answer to a query that carried the
option means the query is sent again without it. So does a FORMERR or NOTIMP with no OPT record:
a query with the option keeps its OPT record (`02-forwarder-and-cache/01-upstream-client.md`), so
the question without the option is what may then go without one.

SCOPE longer than SOURCE means the server wanted more bits than it was given. SCOPE shorter
means the answer covers a wider network. SCOPE 0 means it covers every address in that family.

### Caching

Section 7.3.1 gives three rules for what network an answer is stored under.

Where SCOPE is at most SOURCE, the answer is stored under SCOPE bits and answers every client in
that range. Where SOURCE was this resolver's configured maximum, the answer is stored under
SOURCE bits and answers that range. Where SOURCE was below the maximum and SCOPE is longer
than SOURCE, the answer is stored under SOURCE bits. It then answers only a client that asked
with exactly that SOURCE length.

Two rules come with those. Every record in the answer section is tied to the network. No record
in the authority or additional sections is tied to a network at all.

Section 7.3.2 gives the matching rule. After the ordinary lookup by name, type and class, the
record set is chosen by the longest prefix that matches the client. With no option from the
client, the client's own address is what matches.

Section 7.4 adds that a delegation and a negative answer are not to be relied on as
network-specific. An authoritative server is told to return SCOPE 0 on a
delegation. A resolver is told to treat a non-zero scope on one as zero.

Section 7.3.1 also says where DNSSEC records sit: at /0, with the exception of an RRSIG record,
which is tied to the record set it signs.

### Who to send it to

Section 12.1 is the practical half. A resolver is recommended to remember which authoritative
servers do not return the option and to stop sending client data to those. It is told to be
configured never to send the option to root servers, to top-level domain servers, or to
effective top-level domain servers. Probing, where a resolver does it, must repeat
periodically, and the document suggests daily.

### Privacy

The document asks for the feature to be off in a default configuration. Section 11.1 strongly
encourages truncating an IPv4 address to 24 bits and recommends 56 bits for IPv6.

Section 11.3 adds a rule about addresses that do not route. A server is to treat one as standing for the sender
itself. It is never to forward an option carrying a routable address it does not serve.

### Private addresses and NAT

Section 10 says a resolver behind NAT is told not to send its external address. An
authoritative server is told to ignore an address in the private ranges, and to answer from the
resolver's own address instead.

ADR-341 departs from section 10 with `ecs_network`, a network that the operator declares, which
can be the external network of the house. The rules of this file that it changes each carry a note
below (`11-console-parity/05-resolver-and-forwarders.md`, "A fixed network for EDNS Client
Subnet").

## Design

### Two settings, both off

```toml
# server.toml
# ecs_send = "off"        # "off", or a prefix length pair like "24/56"
# ecs_accept = "off"      # "off", or "trusted"
```

`ecs_send` off means no option is ever added, which is what this server does today and what
section 11.1 asks for. A value like `24/56` turns it on and names the maximum this server sends
and caches: 24 bits of an IPv4 address and 56 of an IPv6 one, which are the two numbers
section 11.1 recommends. A longer value than the recommendation is accepted. An
operator who runs a resolver for one house has a defensible reason, and the manual says what it
costs.

`ecs_accept` off means an inbound option is read and not used. `trusted` means an option from a
sender in `ecs_trust` is honoured, and one from anywhere else is still not.

```toml
# node.toml
# ecs_trust = ["10.0.0.5"]
```

In `node.toml`, because it is a list of this machine's own neighbours, which is where
`allow_recursion` and `rate_bypass` live for the same reason.

### Ignoring an option rather than refusing the query

Three sections recommend REFUSED for a resolver unwilling to use what a client sent: 7.1.1,
7.3.2 and 7.5. Section 7.5 warns that ignoring a claim is worse than refusing it, because the
client learns nothing. This build answers the query instead, with an option carrying SCOPE 0,
and the deviation is deliberate.

A stub that adds the option by default is common, and its user did not ask for anything unusual.
Refusing that query breaks a name this server answers perfectly well. The client has no way to
learn that dropping one option fixes it.

What SCOPE 0 says is that the answer is good for every address, which is true: this server
tailored nothing. It does not say "your option was ignored", because the protocol has no way to
say that. An operator who needs to know reads the counter of ignored options. SCOPE 0 is the honest answer: this server
used no part of the address, so the answer is good for every client.

The document's own section 7.2.2 requires an option in the answer where the query had one, so
the client learns what happened either way.

### Where the trust matters

An option from an untrusted sender is read and then dropped. It never reaches a query this
server sends, it never reaches the cache, and it never becomes part of who the client is.

It also turns the outbound direction off for that resolution. Where `ecs_send` is on, such a query otherwise goes out
carrying the sender's own observed address. That is neither what the client asked for nor a
network this server was told to speak about. Review found it. The rule is one line: an option
this server did not honour means no option goes out.

The reason is in section 11.3. An address in an option is a claim. A claim from an untrusted
sender is a way to make this server ask about somebody else's network. It is also a way to poison
a network-specific entry for a network the sender does not own.

An option from a trusted sender does three things. It bounds the bits this server sends, which
section 7.1.3 requires. It selects the answer out of the network-aware cache. And it fills
`Identity::delegated`, which is the field ADR-033 defined for exactly this and left empty in
phase 04.

That third one is the reason `ecs_trust` is a list of senders rather than a boolean. A claim is
only as good as the trust in the sender, which is what that ADR says and what section 11 says.

### The network-aware cache

The plain cache is keyed by name and type inside a generation. A network-aware entry needs a
third dimension. Putting that dimension on every entry costs memory and a comparison, for a
feature that is off by default.

So the network-aware answers live in a store of their own, beside the plain cache:

```rust
/// Answers that are only true for part of the internet.
///
/// Keyed by the name, the type, the class and the generation, which is what the
/// plain cache keys on, plus the family. Separate from the plain cache because
/// the plain cache has no network dimension and most answers need none.
struct Scoped {
    /// One entry per network, longest prefix first, so the match of
    /// section 7.3.2 is a walk down a short list.
    networks: Vec<Tailored>,
}

struct Tailored {
    /// The network this answer is stored under, which is what section 7.3.1
    /// decides from the source and the scope.
    stored: IpNet,
    /// The scope the server returned, kept because the answer to a client has to
    /// carry it.
    returned_scope: u8,
    /// Which clients this entry answers.
    matches: Match,
    answer: Cached,
}

enum Match {
    /// Any client inside `stored`, which is the ordinary case.
    Inside,
    /// Only a client whose own option asked with exactly this source length.
    /// That is the third rule of section 7.3.1, and a bool cannot hold it.
    ExactSource(u8),
}
```

The generation is in the key for the reason ADR-004 gives. A change that alters what an answer
means moves the generation, and every entry under the old one stops being found. A scoped entry is
no different, and leaving it out leaves tailored answers behind a change.

The lookup asks the scoped store first for a name that has an entry there, and the plain cache
otherwise. An earlier draft had the plain cache first, and review took
it apart. A name with both a general answer and a tailored one answers from the general one for
ever. Two reads in the wrong order break the longest-prefix rule of section 7.3.2.

Three rules from the document land here directly. Only the answer section is tied to a network,
so the authority and additional records of such an answer go where they always go. Every
delegation is stored at scope zero. And every DNSSEC record but an RRSIG is stored at /0.

The store is bounded on its own, and section 11.3 asks for that. A number of networks per name,
a number of entries overall, and a number of bytes. The eviction takes the most specific network
first, because a broader entry answers more clients.

The invariants of the plain cache still hold on the plain side. A name-wide denial and a per-type
entry live together under one name there, and nothing in this store changes that: a tailored
answer is a per-type entry for part of the internet, and a denial stays where it was.

### Coalescing

`02-forwarder-and-cache/04-request-coalescing.md` already names this file as the thing that
breaks its equality rule. Two clients on different networks asking one question want two
answers, so they cannot share one outgoing query.

So the key that decides whether two queries coalesce gains the outbound network, where there is
one. With `ecs_send` off there is none, the key is what it is today, and every client shares as
before. With it on, clients inside one network share and clients in two networks do not.

### Which servers get the option

Three rules, and the first is where review found a hole.

Never to a server of the root, of a top-level domain, or of an effective top-level domain, which
is section 12.1. The depth of the zone is not enough to decide that. `co.uk` and `example.com` both have two
labels, and only one of them is somebody's own. An earlier draft of
this file used depth alone.

So the rule reads the apex of the zone being asked, and it refuses three cases. An apex of one
label or none, which is the root and every top-level domain. An apex in a short list of
multi-label public suffixes this build ships, which covers `co.uk` and its common neighbours. And
an apex in a list an operator adds, for the suffix this build has not heard of.

The whole Public Suffix List is the complete answer and it is not in this file. It is a data file of thousands of entries with wildcard
and exception rules. Taking it on is a decision about a dependency rather than about this
feature. A task below records it.

Never to a server that has not shown it supports the option. A server this build has not asked
before gets one query with the option, which is the probe. A server that answers without an option is remembered
as not supporting it, in the per-address table `05-ns-selection.md` owns. The option then stops
going to it. That memory expires after a day, which is the period section 12.1
suggests, and the next query is the probe again.

And never at all where `ecs_send` is off, which is the default.

### What this server sends

The bits are the smaller of two numbers: what `ecs_send` names, and what a trusted client's own
SOURCE allows. A client that asked for SOURCE 0 gets no address sent
anywhere for that request. That rule is transitive through every query the walk makes.

The address is truncated to those bits and padded to the octet boundary, and only the octets
needed are sent. SCOPE is 0 in every query.

### Checking what comes back

Three tests, all from the document.

FAMILY, SOURCE and ADDRESS have to match what went out. A mismatch drops the whole answer, which
is section 11.2, and it is the same class of rule as the case check in
`04-case-randomization.md`: a field this server chose and the other end echoes is a field an
attacker has to guess.

A REFUSED answer to a query that carried the option means one retry without it, which is
section 7.3. A FORMERR or NOTIMP with no OPT record means the same retry, since 2026-10-30: the
client keeps the OPT record of a query with the option, where it once dropped the record and the
option together. That server is marked as not supporting the option only where the retry
answered. A refusal of the record says nothing about the option, and the same refusal of the
retry, a retry the allowance withheld, or a forged datagram would otherwise turn the option off
for that server for a day (R-UF-005). The retry is the same question to the same address, so it spends what the first
exchange left of the allowance of RFC 9520 section 3.1
(`01-iterative-resolution.md`). With no datagram left it does not go, and the REFUSED stands.
Both exchanges spend from the budget of the walk as each query leaves, so the retry stops at the
bound of the walk too. Review found the retry reserved before the first exchange was charged.

No option in the answer means SCOPE 0, so the answer goes in the plain cache rather than the
scoped store.

### Answering our own clients

The option in an answer mirrors the query, which is section 7.2.2. No option in, none out. An
option in, one out, with FAMILY, SOURCE and ADDRESS copied from the query and SCOPE set to what
this server actually used: 0 where it used nothing, and the stored network's length where it
answered from the scoped store.

### What an operator sees

Counters for options sent, options received, options ignored for want of trust, mismatched
answers dropped, and servers marked as not supporting the option. `manual/configuration.md` gains a row for each of the
three values, with what each one costs in plain words. `manual/troubleshooting.md` gains the case
where a content network keeps answering from the wrong continent, which is the symptom of the
feature being off.

### What was built

The option is `ClientSubnet` in `dns-proto`, with `Edns::client_subnet` to read it and
`Edns::with_client_subnet` to set it. Its reader refuses an unknown family, a length past the
address, too few or too many octets, and a bit set past SOURCE. A fuzz target holds it to a
round trip. The pipeline answers FORMERR for any of those and for a query whose SCOPE is not 0.

The policy is `tadoru_core::SubnetPolicy`, built from `ecs_send` and `ecs_accept` in
`server.toml` and `ecs_trust` in `node.toml`. `inbound_subnet` in the pipeline reads a query's
option as absent, ignored or honoured. An honoured option fills `Delegated::claiming`, and
`Clients::of_identity` picks the client by the claimed subnet before the socket's address. A
claimed subnet selects a written subnet at least as wide as the claim. A claimed `/26` does not
say which `/28` it is, so it never selects a `/28`.

`outbound_subnet` decides what a query carries. It carries nothing where the direction is off,
where the option was ignored, or where SOURCE is 0. It carries nothing either where the address
does not route on the internet, which `routes_publicly` in `core` decides. Otherwise the address, cut to the shorter of the
configured bits and the client's own SOURCE. It goes on the resolver's `Request`, which is the
coalescing key. So two networks never share one outgoing query, and the key is unchanged where
nothing is sent. Only the walk sends it. A forwarder is somebody else's recursive resolver, and
the option is for the authoritative server that answers.

**Superseded in part by ADR-341:** `ecs_network` can name a prefix of the family of the client.
Where no option of the client decides, the query then carries that prefix in place of the address
of the client. A client on a private address then gets the declared network sent. An ignored option
and a SOURCE of 0 still send nothing, and a forwarder still gets no option.

The walk sends the option to a zone `resolver::subnet::may_carry` allows. That is not the root
and not a top-level domain. It is not one of the multi-label suffixes this build ships either, and
not one in `ecs_exclude`. A shortened query of `03-qname-minimization.md` carries none, because it goes to
the zones above. A server with no record gets the option once, and `ServerHealth` remembers for a
day whether it echoed it. `checked_subnet` holds a reply to the three checks. A reply with an
option that does not echo the address and SOURCE is dropped whole, as a reply the rules refuse.
A REFUSED costs one query without the option, and so does a FORMERR or NOTIMP with no OPT record,
which marks the server only where that query answered. No option means SCOPE 0, and the server is
marked as not supporting it. A query that carries the option is not hedged, because its two halves can
go to servers that differ in whether they support it. The widest SCOPE a reply returned comes
back on the walk's answer.

The network-aware store is `Scoped` in `pipeline/src/scoped.rs`, keyed by name, type, class,
generation and family. `stored_under` holds the three rules of section 7.3.1, with the exact
source case as `Match::ExactSource`. So a /0 from a zero source is not the /0 of a zero scope.
`resolve` reads it before the plain cache. `fetch` writes an answer with a non-zero SCOPE there
rather than to the plain cache, and a denial always goes to the plain cache. It holds 16
networks a name, 4096 entries and 4 mebibytes, and the most specific entry goes first. The answer
to a client whose option was honoured carries the SCOPE the stored network has.

Review found eight gaps, and each one is closed. The case escalation of `04-case-randomization.md`
sent the option whatever the zone was and read its reply unchecked. Now it takes the same
decision and the same checks as the first exchange. A claimed network wider than a stored one
matched it, because its first address was inside. It now matches only where the whole claim
fits. A SOURCE of 0 and an ignored option both read the store by the sender's own address. The
second then answered SCOPE 0 for a tailored answer. The store is now read by what the option
names, and an ignored option reads nothing there. A query with RD clear and a late waiter of a
flight read the plain cache alone, so they now read the store first. And a tailored alias whose
target is denied went to the plain cache. Now the alias goes to the store, and the denial to the
plain cache.

Three rules hold without code of their own. A delegation never reaches the store, because the
delegation store is apart from it. DNSSEC records never do either, because a query with DNSSEC
OK skips every cache. And this server never sends its own external address, because the only
address it sends is a client's. `ecs_network` is the one exception, a network that the operator
declares (ADR-341).

RFC 7871 stays `partial` in the index, for the deliberate deviation of the section on ignoring an
option: an untrusted option gets an answer with SCOPE 0 rather than REFUSED. The refresh query landed with `06-advanced-cache/02-prefetch.md`.
A due hit on a tailored answer refreshes with the client's own request. That request carries the
longest SOURCE this server caches, unless the client's trusted option asked for fewer bits, as
section 7.1.1 allows, or a network that `ecs_network` declares is shorter. A declared network goes
as its own SOURCE, and so does its refresh (ADR-341, `11-console-parity/05-resolver-and-forwarders.md`). A change to `ecs_send` moves the cache generation, which landed after this file.

## Tasks

- [x] The option itself in `dns-proto`: code 8, the four fields, truncation to SOURCE bits, the
      octet padding. FORMERR for four things. A length that does not match. Bits set past SOURCE. A
      FAMILY that is neither 1 nor 2. And a query whose SCOPE is not 0. `ClientSubnet` and
      `Edns::client_subnet` landed, with the first three refusals, a fuzz target and its seeds.
      The pipeline refuses a query whose SCOPE is not 0.
- [x] `ecs_send` in `server.toml`, off by default, taking a prefix length pair, with its row in
      `manual/configuration.md` saying what a resolver behind NAT gains from it, which is nothing.
- [x] `ecs_accept` in `server.toml` and `ecs_trust` in `node.toml`, both off and empty by default.
      `ecs_trust` names senders, so it goes through `check::not_a_mapped_client` with every other
      list of client rules: an IPv4 sender written as an IPv6 one is trusted for nothing, because
      that sender arrives as an IPv4 address. Review asked for this list by name.
- [x] No option sent where the client's address does not route, because an authoritative server is
      told to ignore one, and no option carrying this server's own external address. Since
      ADR-341, both hold where `ecs_network` is empty. Where it is set, the declared network goes
      in place of the address, and it can be the external network of the house.
- [x] A refresh query carrying the longest SOURCE this server caches rather than one client's.
      Built with `06-advanced-cache/02-prefetch.md`: the refresh sends the client's own request,
      whose option `outbound_subnet` built, and never one cut to the SCOPE of an earlier answer.
      A declared network shorter than `ecs_send` goes as its own SOURCE, the refresh included
      (ADR-341).
- [x] An inbound option from an untrusted sender read, dropped, and answered with SCOPE 0 rather
      than REFUSED. The deviation from sections 7.1.1, 7.3.2 and 7.5 is written in the code comment
      as well as here.
- [x] An option this server did not honour turning the outbound direction off for that resolution,
      so the sender's own address never goes out in its place.
- [x] A trusted inbound option bounding the outbound bits, selecting from the scoped store, and
      filling `Identity::delegated`, which ADR-033 left empty.
- [x] SOURCE 0 honoured transitively: no address in any query of that resolution.
- [x] The `Scoped` store: keyed by name, type, class, generation and family. Each entry carries the
      network it is stored under, the scope the server returned, and which clients it answers.
- [x] The three storage rules of section 7.3.1, with the exact-source case as a value of `Match`
      rather than a flag, so a /0 from a zero source is not a /0 from a zero scope.
- [x] The scoped store read before the plain cache for a name that has an entry in it, so the
      longest-prefix rule is not broken by the order of two reads.
- [x] Only the answer section tied to a network. A delegation stored at scope zero, and every
      DNSSEC record but an RRSIG at /0.
- [x] The store bounded by networks per name, entries overall and bytes, with the most specific
      network evicted first.
- [x] The coalescing key gaining the outbound network, so two clients in two networks do not share
      one outgoing query. With `ecs_send` off the key is unchanged.
- [x] No option to the root, to a top-level domain, to a multi-label public suffix this build
      ships, or to a suffix an operator adds. The apex of the zone decides, not the depth.
- [x] A server with no record probed once, remembered as not supporting the option where it answers
      without one, and probed again after a day.
- [x] The three checks on an answer: the fields match or the answer is dropped, REFUSED means one
      retry without the option, and no option means scope zero. A FORMERR or NOTIMP with no OPT
      record means the same retry, and marks the server only where the retry answered (R-UF-005).
- [x] The answer to a client mirroring the query, with SCOPE set to what was used, which for a
      scoped entry is the scope that was stored.
- [x] The five counters, and the two manual pages.
- [x] `docs/00-project/03-rfc-index.md`: RFC 7871 with the status the code earns.
- [x] Decide whether to take the Public Suffix List as a dependency in place of the shipped list
      of multi-label suffixes. It is a data file of thousands of entries with wildcard and
      exception rules. So it is a decision about a dependency rather than about this feature.
      Not now. The feature is off by default, the shipped list covers the common suffixes, and
      `ecs_exclude` covers the rest. The list is worth taking once phase 06 gives the cache a
      network dimension of its own.
- [x] A tailored answer held to `minimum_ttl` and `maximum_ttl`, as the plain cache holds every
      answer. `DnsService` passes the answer's record sets to `Scoped::insert` as they arrived,
      and only `Cache::insert` applies the two limits. So a tailored answer with a time to live of
      a week lived a week. Found while designing `06-advanced-cache/02-prefetch.md`. Each set is
      now clamped before the insert, and an answer with a set of lifetime zero is not stored.
- [x] A change to `ecs_send` moving the cache generation, so an entry stored under the old number
      of bits is not read. Found while building this file, and built with
      `09-outbound-network.md`.

## Testing

**The option, as a unit test in `dns-proto`.**

- **A well-formed option round-trips**, for both families and for several prefix lengths.
- **Bits set past SOURCE are FORMERR**, which is the check section 6 asks for.
- **Too few and too many octets are both FORMERR.**
- **An unknown FAMILY is FORMERR**, and so is a query whose SCOPE is not 0.
- **SOURCE 0 carries no address octets.**

**The outbound direction, against the namespace fixture.**

- **Off by default, no option goes out**, which is one test that the default is the document's.
- **On, the option carries at most the configured bits**, and the address is truncated.
- **A client on a private address gets no option sent**, because an authoritative server is told
  to ignore one. Since ADR-341, this holds where `ecs_network` is empty.
- **Nothing goes to the root or to a top-level domain server.** The fixture records what each
  server received, and the two above the zone got no option.
- **Nothing goes to a multi-label public suffix.** The fixture serves `co.uk`, and the query to it
  carries no option although its apex has two labels.
- **A server with no record is probed once.** The first query to it carries the option, and where
  it answers without one the second does not.
- **The probe returns after a day**, and the query carries the option again.
- **A mismatched answer is dropped whole.** The fixture echoes a different ADDRESS, and the
  resolution fails rather than caching it.
- **A REFUSED answer costs one retry without the option**, and that retry succeeds.
- **A refused OPT record costs the same retry**, and marks the server only where it answers. Where
  the question without the option is refused too, or the allowance withholds it, the next question
  still carries the option.
- **A refresh carries the longest source**, not the source of the client that first asked.

**The inbound direction.**

- **An option from an untrusted sender is ignored**, the query is answered, and the answer carries
  an option with SCOPE 0.
- **An ignored option turns the outbound direction off**, so the query that goes out carries no
  option at all although `ecs_send` is on.
- **The same option from a trusted sender is used**, and the query that goes out carries the bits
  it allowed rather than the configured maximum.
- **A trusted option fills the delegated identity**, and a client table that selects on it puts the
  query in the right group.
- **SOURCE 0 from any sender sends no address anywhere**, including through the nested lookups of a
  walk.
- **A query with SOURCE 0 is not refused**, which section 7.1.2 requires.

**The cache.**

- **An answer with SCOPE 0 goes in the plain cache**, and a later query from another network reads
  it.
- **An answer with a scope goes in the scoped store**, and a client in another network does not
  read it.
- **A name with both a general and a tailored answer serves the tailored one** to a client inside
  its network, which is the read order.
- **The longest prefix wins.** Two entries, a `/8` and a `/24`, and a client inside the `/24` gets
  that answer.
- **An exact-source entry answers only an exact source.** A client asking with another source
  length misses it and the resolution goes out.
- **A /0 from a zero source is not a /0 from a zero scope.** The first answers only a client that
  asked with SOURCE 0, and the second answers everybody.
- **The generation moves the store.** A change that moves the generation leaves every scoped entry
  unfound, the same as the plain cache.
- **The two families are apart.** An IPv4 entry is never served to an IPv6 client.
- **The authority and additional records are not tied to a network**, so a client in another network
  reads the same SOA.
- **A delegation is stored at scope zero** even where the answer said otherwise.
- **A negative answer is not tied to a network**, which is what section 7.4 asks a resolver to
  assume.
- **The store is bounded three ways.** A name with a thousand networks keeps the per-name bound,
  the whole store keeps its entry bound, and a store of large answers keeps its byte bound. The
  most specific entries go first.
- **A plain denial survives a tailored answer for the same name**, which is the invariant the plain
  cache already carries.

**Coalescing.**

- **Two clients in one network share one outgoing query.**
- **Two clients in two networks send two**, which is the key gaining the network.
- **With `ecs_send` off they share again**, which is the behavior of every earlier phase.

**By hand, against a running server.**

```bash
# ecs_send = "24/56", against a name a content network tailors.
dig @127.0.0.1 -p 5300 www.example.com A +subnet=0.0.0.0/0   # no address sent
dig @127.0.0.1 -p 5300 www.example.com A                     # the client's /24 goes out
```

## References

- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) - the option in section 6, sending it
  in 7.1, answering in 7.2, the cache in 7.3. Delegations in 7.4, transitivity in 7.5, NAT in 10.
  Privacy in 11.1, spoofing in 11.2 and 11.3, and who to send it to in 12.1.
- ADR-033 - the three kinds of evidence, and the `delegated` field this file fills.
- ADR-015 - per-client policy in the core, which is what makes an asserted subnet worth reading.
- `04-blocking-and-first-deploy/05-client-identity.md` - the client table that selects on an
  identity.
- `05-ns-selection.md` - the per-address table that remembers which servers support the option.
- `04-case-randomization.md` - the same class of check on an answer, which is a field the other
  end has to echo.
- `06-advanced-cache` - the phase that owns a network-aware store once it outgrows what this
  file gives it.
