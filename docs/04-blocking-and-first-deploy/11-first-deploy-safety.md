# First Deploy Safety

## What

Four rules that make a box on a home network safe on the day it is plugged in.

It listens where it is told and nowhere else. It offers recursion to the networks it was told
about and refuses everybody else. It refuses an answer from the internet that points at a private
address. And it answers the private reverse zones itself, so nothing about the inside of the house
leaves it.

None of these is a feature an operator asks for. They are the difference between a first deploy
and an incident.

## Why

An open resolver on the internet is found and abused in hours. The abuse is amplification: a
forged query with a victim's source address, and a large answer sent to the victim. A homelab box
with a public address and recursion for everybody is a weapon somebody else fires.

Rebinding is the mirror image. A name on the internet answers with `192.168.1.1`. A
browser then connects to it as the site's own server. A page on the internet ends up
talking to the router. The answer costs nothing to refuse and it is the defense every
resolver has.

The reverse zones are a privacy leak rather than an attack. A query for
`10.0.0.5.in-addr.arpa` sent to the root servers tells a stranger the shape of a private
network. There is no answer out there to find either.

Phase 05 is where the resolver and its rate limits live, and phase 04 is the deploy. Review of
the plan moved these four rules forward for that reason, and this file is where they land.

## Spec

Three documents carry these rules. [RFC
5358](https://datatracker.ietf.org/doc/html/rfc5358) is about not being an amplifier. [RFC
6303](https://datatracker.ietf.org/doc/html/rfc6303) lists the locally served zones. [RFC
6761](https://datatracker.ietf.org/doc/html/rfc6761) has the special names every resolver
answers itself.

### Where it listens

The default `listen` is `127.0.0.1:5300`, which is loopback and an unprivileged port
(`03-config-store-and-api/02-config-files.md`). A first start therefore answers the machine it
runs on and nothing else.

A wildcard address is refused. `0.0.0.0:53` and `[::]:53` are not values this server accepts,
which the configuration reader already enforces. An operator names the addresses they mean, one
at a time.

`::ffff:0.0.0.0` is the third spelling, and it is refused with the other two. It is the IPv4
wildcard written as an IPv6 address, and a socket bound to it takes every IPv4 address. The
standard library answers "not unspecified" to it, so the rule asks the mapped form separately.
Review found that spelling walking through.

Every other IPv4 address written as an IPv6 address is refused as well, and that rule is the
second review's. A socket bound to `::ffff:192.168.1.5` serves IPv4 traffic and reports each
client in the same mapped form. No IPv4 range holds a client of the other family. So an
`allow_recursion` of IPv4 ranges holds none of those clients, and the listener refuses the whole
network it serves. The alternative was to unmap each client address before the list reads it. That
was rejected, because the bypass list and the client table read the address too. One address then
gets two answers, and one spelling per listener keeps a client in one family instead.

Two reasons, and the second is the one people forget. A wildcard binds to an address the machine
gains later, so a laptop that joins a public network starts answering on it. And a wildcard
listener cannot say which address a query arrived on, which is what `05-client-identity.md` needs
for its `arrived_on` selector.

Port 53 needs a privilege the service account does not have. `13-packaging-basics.md` owns that: the
platform grants `CAP_NET_BIND_SERVICE`, and this server never runs as root or drops privileges of its
own.

### Who gets recursion

```toml
# node.toml, because a listening machine's own clients are node-local.
allow_recursion = [
  "127.0.0.0/8", "::1",
  "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
  "169.254.0.0/16", "fe80::/10", "fc00::/7",
]
```

Those are the defaults. A query from anywhere else is answered REFUSED.

Loopback is `::1` rather than `::1/128`, because a range of one address is written bare. The
default file, the manual row and the API answer all carry this list. Two of the three get it from
`IpNet` rather than from the text. So a default written the other way makes them disagree over one
range. Implementation found that, and a test in `core` holds every default to the spelling `IpNet`
reads back.

The list holds 64 entries at the outside, which is what `bypass` holds. The reason is the same:
every query that needs recursion reads the whole list.

What the list guards is work this server does on somebody's behalf. Three kinds of query, and they
are not the same:

| Query                                  | Needs the list |
| -------------------------------------- | -------------- |
| A name in a local zone                 | No             |
| A name this server has to ask upstream | Yes            |
| A name already in the cache            | Yes            |

A cached answer needs the list as much as an upstream one does. It is the same work with
the cost already paid. Answering it for a stranger answers a question they had no right to
ask. Review found the first draft leaving that boundary unclear.

Local zone data is different. This server holds it, and refusing it protects nothing.

A client outside the list reads that zone data and nothing else. The blocking test does not run
for it, and neither do the two built-in answers. The second review found the hole the first fix
left: a name a zone covers passed the access list, and the blocking test sat between that gate and
the zone lookup. An operator whose zone covers a blocked name handed a stranger a synthesized
answer. The canary name and a Private Relay name did the same, and a `block_report` answer is a
TXT record larger than the query. Filtering is what this server does for its own clients, so a client it does not
resolve for gets the zone and no policy.

The RA bit is clear in a refusal, because recursion is exactly what this client is not
offered. A refusal with RA set says "recursion available" and then declines to do it. That
is a mixed message a client's own diagnostics repeat back to its user.

REFUSED rather than silence. A refusal carries the header and the question back, and no records at
all. So it is the smallest answer this server writes. It also tells a misconfigured client on the
operator's own network the truth. Silence is indistinguishable from a broken server, and an operator
debugging one loses an evening to it.

"Smaller than the query" is what the first draft claimed, and two reviews took that claim apart. A
question can arrive with its name written as a compression pointer. The refusal writes that name out
in full, so the answer grows by the octets the pointer saved. The first fix said a pointer reaches
header bytes only, which is wrong: a label that starts inside the header keeps going past it. An
18-octet query built that way is answered with 33 octets, and `pipeline` measures both numbers.

What bounds a refusal is the shape of it: the header, one question, and no records. A name is 255
octets at the outside, so a refusal is 271 octets at the outside, whatever asked for it. That is
below the 512 octets every DNS client accepts, so the cap needs no budget to enforce it. A budget does not
do the work anyway. `Message::write_within` writes the question before it counts, and a refusal
without its question tells the client nothing.

The defaults are not every address a home network uses, and review was right to say so. A
house with a routed IPv6 prefix from its provider has global addresses on the inside, and
no default list can guess which prefix. An operator with IPv6 from an internet provider
adds their `/56` or `/64`. The manual page says so beside the setting, rather than leaving
them to find out from a REFUSED.

Rate limiting is phase 05. This list is the part that cannot wait, because it is what stops the
abuse rather than slowing it down.

### Answers that point inside

```toml
# server.toml, because it is about answers rather than about this machine.
rebind_protection = true              # the default
rebind_allow = ["nas.example.com"]    # names whose private answers are expected
```

An answer from outside this server's own zones is refused where a record the question reaches holds
an address in one of these ranges:

| Range                                               | What it is                                                    |
| --------------------------------------------------- | ------------------------------------------------------------- |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`     | Private IPv4                                                  |
| `127.0.0.0/8`, `::1/128`                            | This host                                                     |
| `169.254.0.0/16`, `fe80::/10`                       | Link-local                                                    |
| `fc00::/7`                                          | Unique local IPv6                                             |
| `100.64.0.0/10`                                     | Carrier-grade NAT, which addresses a provider's own equipment |
| `198.18.0.0/15`                                     | Benchmarking, common inside labs and appliances               |
| `192.0.0.0/29`                                      | The locally usable part of the protocol assignments           |
| `0.0.0.0/8` except `0.0.0.0` itself                 | This network                                                  |
| `::ffff:0:0/96` or `::/96` holding any of the above | An IPv4 address in IPv6 clothing                              |

The three ranges review added are ranges IANA marks as non-global destinations. The second IPv6 form
is the deprecated IPv4-compatible spelling, `::192.168.1.5`, which the mapped test alone misses.

`0.0.0.0` and `::` are **not** in that list, and review found the first draft refusing
them. A filtering upstream answers `0.0.0.0` for a name it blocks, which is what this
server's own `zero` mode does (`04-blocking-responses.md`). Refusing it turns every
blocked answer from an upstream into SERVFAIL. The exception is those two addresses and no
more of the range around them. Review found the code letting the whole of `0.0.0.0/8`
through while this table named one address. A browser reached a service on this host through
`0.0.0.0` in an attack of this kind. So the exception is a cost this file records rather than a
free choice.

Which records are read depends on how far the chain walk got, and the walk is the one
`08-cname-cloaking.md` uses:

- The walk finished. The records read are the ones at the question's own name and at the names
  the chain passes through. An answer can carry a record about an unrelated name. Refusing a whole
  answer for one of those is the defect review found in that file.
- The walk stopped early, over the hop bound, over two aliases of one name, or over a bare DNAME.
  Then every record of the answer is read. A walk that stopped leaves a name no rule was read
  against, and the address can sit on exactly that name. `08-cname-cloaking.md` refuses such an
  answer already, but only where a rule tests the question, so a server that blocks nothing serves
  it. Review found it.

Three kinds of answer are left alone whatever they carry. An answer whose response code is not
NOERROR is a failure the resolver already recorded. A second refusal replaces it with one the
failure cache never sees. A question for a CNAME is answered with the alias, and the chain it starts
is not followed (RFC 1034 section 4.3.2). A record of a type the question did not ask for is not an
address the client connects to. Review found all three read.

The check runs before the answer reaches the cache. A refused answer is never stored,
which is what "the next query tries again" needs. The pipeline's own fetch path admits
records to the cache today. Review found that ordering. It is the difference between the
rule working and the rule looking as if it works.

Refused means the answer is dropped and the query is answered SERVFAIL, with the address in the log.
The name is in the log as well where `store_names` is on, the way `08-cname-cloaking.md` logs its own
refusal. A refusal is uncached, so an attacker can ask for one per query. A warning that carries
the name, once per query, is a query log nobody asked for.

Three things are deliberately outside this rule. A local zone answers whatever an operator wrote,
because a private address is the whole point of `nas.home.arpa`. A name in `rebind_allow` is an
operator saying they know. And a reverse zone answer is a name rather than an address, so nothing
here applies to it.

An alias into this network is inside the rule, and it took a second look to see why. The check reads
the rdata of each record for an address, and the rdata of a CNAME holds a name. So an answer of
`evil.example CNAME nas.home.arpa` carries no address, passes, and reaches the client. The client
asks this server for the target next, and a zone answers it with 192.168.1.10. Nothing reads a zone's
answer, because a zone is the operator's own data. The page is still `evil.example`, so its script
reaches that machine with the access it has to the page. That is the attack this whole rule exists to
stop, arriving one query later. The first version of this file called it a preference about hiding
the shape of a network.

So an answer from outside whose alias leads into this network is refused, the same way and with the
same counter. What counts as leading in is what the target resolves to here, rather than which zone
covers it. Three things do: a zone holding an address that points inside, an alias of its own that
leads to one, and a `[[forward]]` whose `rebind_protection` is off. The 103 zones this build serves itself are empty, so
an alias into `something.test` or into a private reverse zone leads nowhere and is served. `localhost`
is the exception among them and the sharpest case of all, because RFC 6761 section 6.3 makes it answer
127.0.0.1. A first version of the check asked only whether a zone covered the target, and it refused
three answers of this crate's own tests.

Two edges follow from the same reasoning. A query for the CNAME record itself is answered. The chain is not
followed and nothing connects to an alias (RFC 1034 section 4.3.2), which is the rule the address
check already reads. And a router's own alias between two names it answers for is
served, because that is what `rebind_protection = false` exempts. An alias owned by a name that router
does not answer for is not exempt, and `Policy::exempts` is the one rule both checks read. So one
answer cannot carry an alias for a name nobody forwarded there
(`12-reverse-forwarding.md`).

`ariadne_core::points_inside` is public for this, so the two halves of one protection cannot disagree
about what inside means. A second copy of the ranges is a second copy that drifts.

An allowed answer goes to the clients that asked and no further. The cache is keyed by name and
shared by every client. The resolver stores the set at the end of a chain under that set's own
name. So a cached exception hands the private address to a client asking the chain's target
directly. No exception names that target. Review found it, with `allowed.example CNAME
target.example` and the address at `target.example`. The cost is one forwarded query per client that
asks for an allowed name.

Three gaps stay open, and each one is a task below. An SVCB or HTTPS record carries `ipv4hint` and
`ipv6hint` values a client connects to. This server keeps both types as opaque bytes (RFC 3597),
so the check cannot read them. A globally scoped IPv6 prefix from a provider is inside
one house and outside the next, and so is a NAT64 prefix. Both need a setting rather than a
constant. An upstream that answers `evil.example CNAME nas.home.arpa` and nothing else carries no address
for the check to read. A client that follows the alias reaches the local zone.

### The zones this server answers itself

[RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) lists the zones a resolver
answers locally rather than sending to the root. This server holds each one as an empty
zone. That is a zone with a SOA and an NS record at the apex and nothing else.

| Zone                                                                        | Covers                                 |
| --------------------------------------------------------------------------- | -------------------------------------- |
| `10.in-addr.arpa`                                                           | Private IPv4                           |
| `16.172.in-addr.arpa` to `31.172.in-addr.arpa`                              | Private IPv4                           |
| `168.192.in-addr.arpa`                                                      | Private IPv4                           |
| `0.in-addr.arpa`, `127.in-addr.arpa`                                        | This host and the zero network         |
| `254.169.in-addr.arpa`                                                      | Link-local IPv4                        |
| `2.0.192.in-addr.arpa`, `100.51.198.in-addr.arpa`, `113.0.203.in-addr.arpa` | The documentation networks             |
| `255.255.255.255.in-addr.arpa`                                              | Broadcast                              |
| `d.f.ip6.arpa`                                                              | Unique local IPv6                      |
| `8.e.f.ip6.arpa` to `b.e.f.ip6.arpa`                                        | Link-local IPv6                        |
| All 32 nibbles of `::` and of `::1`, under `ip6.arpa`                       | The unspecified and loopback addresses |
| `8.b.d.0.1.0.0.2.ip6.arpa`                                                  | The IPv6 documentation prefix          |

That is 33 zones. The first draft missed seven of them. A second review then found two wrong
entries in the corrected list. `0.0.0.0.in-addr.arpa` is in no section of that document. The two
IPv6 zones of section 4.3 spell out all 32 nibbles, and `0.ip6.arpa` is not the same thing. The
short form is wrong rather than generous: `0.ip6.arpa` covers all of `0000::/4`, which holds the
IPv4-mapped addresses. A server that answers NXDOMAIN for those breaks the reverse lookup of every
mapped address. A count passes on a list with the wrong zone in it. So the list in
`crates/zone/src/served.rs` is written out, and a test reads it name by name.

Review also found the answer wrong.
An empty zone is a zone, so a query inside it answers the way `10-local-zone-lite.md`
says: A name that is not there answers NXDOMAIN with the SOA. The apex asked for a type it
does not hold answers NODATA with the SOA. The apex asked for its SOA or its NS answers
that record. "NXDOMAIN for everything" refuses the apex's own SOA, and the apex is a name
that exists.

The names of [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) are answered as well:

| Name                               | Answer                                                          |
| ---------------------------------- | --------------------------------------------------------------- |
| `localhost` and any name under it  | `127.0.0.1` and `::1` for the address types, NODATA for others  |
| `test`, `invalid`                  | The apex answers its own SOA and NS, and NODATA for other types |
| Any name under `test` or `invalid` | NXDOMAIN with the SOA                                           |
| `local`, `onion`, and any name under either | NXDOMAIN with the SOA, the apex included               |

Names **under** `localhost` matter: `db.localhost` is a loopback name too, and section 6.3 of that
document says a resolver answers it the same way. Review found the first draft covering only the
apex.

`test` and `invalid` are empty zones, so the row above them applies to them too. The first draft
said NXDOMAIN for the whole subtree, including the apex, and implementation found that wrong for
the same reason: the apex of a zone is a name that exists, and it holds a SOA.

The apex of `localhost` and `invalid` is a recorded deviation from RFC 6761. An earlier note here
called the finding a misreading, and that note was wrong. Section 6.4.4 recommends an immediate
NXDOMAIN response to every `invalid` query. Section 6.3.4 recommends loopback for an address query
for `localhost`, and an immediate negative response for every other query type. Five questions here
answer positively against that text: `invalid. SOA`, `invalid. NS`, `invalid. ANY`, `localhost. SOA`
and `localhost. NS`. Every other question matches the document.

The five stay positive, for two reasons. A server that serves a zone and then denies that zone's own
SOA contradicts itself. Every negative answer it sends carries that same SOA in the authority
section.

The shipped resolvers answer the same way. Unbound's `services/localzone.c` lists `test.` and
`invalid.` in `default_zones_special_array` and enters each one through `add_empty_default`. That
function makes a `static` local zone with a SOA and an NS at the apex. For `localhost.` it enters a
`redirect` zone with a SOA, an NS, `127.0.0.1` and `::1`. Those are this build's two shapes. A public
resolver answers NXDOMAIN for all of these names, which says nothing about the question. It answers
from the root, and it serves no locally served zone at all.

Two reviews asked for NXDOMAIN for every type at these names. That is stronger than either section
asks for `localhost`. What shipped splits the difference along the normative line.

`local` and `onion` answer NXDOMAIN for every question, their own apexes included.
`Shape::Nothing` is the zone shape that does it. RFC 6762 section 22.1 item 4 asks a unicast server
for that under `local`. RFC 7686 section 2 item 4 requires it for `onion`. A zone here is the
device that makes a name answer locally, rather than a claim that the name exists. So denying its SOA
denies nothing the document allows to exist.

`invalid` keeps its apex, and that is the deviation this file records. Section 6.4.4 recommends rather
than requires, and the resolver this section cites answers the apex the same way. The
self-contradiction argument above applies where no document overrides it. So the five positive answers
stay five: `invalid. SOA`, `invalid. NS`, `invalid. ANY`, `localhost. SOA` and `localhost. NS`. A test
pins each one, so the deviation stays a decision rather than becoming a surprise.

`localhost` is the one name an operator's own zone cannot take over at all. A revision with a zone
at `localhost`, or at any name under it, is refused. The first version allowed a zone whose every
address was loopback, and review found the hole. RFC 6761 section 6.3 promises that every name
under `localhost` answers loopback. A file with one address family, or with the apex alone, keeps
that promise for some names and drops it for the rest. No program on a client expects the
difference, so the whole subtree stays this build's.

Everything else in both tables is an operator's to override, and `12-reverse-forwarding.md` is how
the reverse zones go to a router instead.

`local_zones = true` in `server.toml` is the default, and it governs the RFC 6303 reverse zones
alone. Turning it off sends a private reverse query upstream, which is a choice an operator makes
with a reason and not by accident. A router holds a true answer for such a name, because it handed
the address out.

The three names of RFC 6761 are answered whatever that setting says. No upstream holds a true
answer for `localhost`, `test` or `invalid`, so there is nothing to send a query there for. Review
found the first version sending all three upstream with the reverse zones. That lets a resolver
outside the network decide what `localhost` means.

### What this cannot do

The firewall is not here. A client with its own resolver ignores every rule in this file, and the
answer is a rule on the router (`09-bypass-prevention.md`).

Neither is the privilege drop, the systemd unit or the container, which are
`13-packaging-basics.md`. This file is about what the server answers, and that file is about how
it starts.

## Design

Crate `core` for the two values, `config` for the settings that build them, and `pipeline` for the
three tests. The values are in `core` for the reason `IpNet` is: `config` checks what an operator
wrote, `pipeline` asks the question once per query, and neither crate can depend on the other.

```rust
/// Who may ask this server to resolve something for them.
pub struct Recursion {
    allowed: Vec<IpNet>,
}

impl Recursion {
    /// Whether this client gets recursion. A local zone answer does not ask.
    pub fn allows(&self, client: IpAddr) -> bool;
}

/// The ranges an answer from outside must not point into.
pub struct Rebinding {
    on: bool,
    allowed: Vec<Name<'static>>,
}

/// How far the chain walk got, which decides which records the check reads.
pub enum Reach<'a> {
    Walked(&'a [&'a Name<'a>]),
    Unknown,
}

impl Rebinding {
    /// The first record that points inside, and the address it carries.
    pub fn inside<'a>(
        &self,
        question: &Question<'_>,
        reach: Reach<'_>,
        records: &'a [Record<'a>],
    ) -> Option<(&'a Record<'a>, IpAddr)>;

    /// Whether `rebind_allow` names this question.
    pub fn allows(&self, question: &Name<'_>) -> bool;
}
```

`Recursion::allows` is one pass over a handful of prefixes, which is the same shape
`05-client-identity.md` uses for its subnet selectors. The two lists are separate values with
separate meanings, so nothing has to guess whether a client is known or trusted.

The pipeline reads the list once per query, beside the client's group. It carries the answer as
one bool into the places that need it. The refusal sits in `decide`, ahead of the blocking test and
of the lookup. A client outside the list gets REFUSED for every name no local zone covers, which is
the one thing the list allows them.

The first draft put the refusal in `ask_elsewhere` instead, which is the one path to the cache and
to the forwarder. Review found that too low. The blocking test answers a blocked name, the DoH
canary and a Private Relay name from local data, ahead of any lookup. So a stranger got those three
answers. A `block_report` TXT answer is also larger than the query that asks for it, which is the
amplification this list exists to stop.

So the gate reads the zones itself: outside the list and outside every zone is the refusal. That
lookup runs for a client outside the list only, so an ordinary query pays nothing for it. It also
sits above the blocking switch, because a switch that is off leaves the query to the cache and the
forwarder.

The second review found the hole that fix left. A name a zone covers passed the gate and then met
the blocking test. So the three synthesized answers came back for a stranger after all. Take an
operator whose zone covers a blocked name, the canary name or a Private Relay name. That server
handed out the `block_report` TXT answer, which is larger than the query. So the gate now sends a
client outside the list to the zone lookup alone. No blocking test runs, and no built-in table
answers, between the gate and the zone. Filtering is what this server does for its own clients, and
a stranger is not one. The exception is the zone's own data and nothing else.

Three review findings were rejected, and the reasons are in the code beside what they asked to
change. The first asked for the gate above the protocol refusals: BADVERS, FORMERR, NOTIMP and a
refused AXFR. AXFR already answers REFUSED for every client. The other three describe a message with
no answerable name, so a recursion refusal in front of them adds nothing. The second asked the TCP
listener to refuse a wildcard the way the UDP one does. A TCP answer leaves the connection it
arrived on, and that connection carries the address the client reached, so the wrong-source problem
cannot happen there. The third asked the reload to commit the listeners before the settings. The
settings go first on purpose: a revision that narrows `allow_recursion` then takes effect before any
new socket serves a query.

The RA bit is `forwarder.is_some() && recursion`. So a refusal cannot claim recursion, and a client
this server does resolve for is told the truth. A chase that leaves a local zone reads the same
bool. A client outside the list gets the aliases this server holds, and no lookup past them.

The locally served zones are compiled `Zone` values from `10-local-zone-lite.md`, built once at
start with a synthetic SOA. So there is one lookup path for a name this server answers itself,
whether an operator wrote the zone or this list did. Each one is a master file in `zone::served`.
The reader is the one an operator's zone goes through, so a built-in zone cannot hold a record the
format refuses.

`Zones::new` takes a `Served` value and appends the built-in zones itself, after the count limit
and the duplicate apex test. Three things follow from that order. The 103 built-in zones do not
count against an operator's budget of 50, so `MAX_SET` rather than `MAX_ZONES` is the bound on a
lookup. A built-in zone whose apex an operator already wrote is dropped. So the operator's zone is
the only one with that apex, and `covering` finds it. A server with no zones directory at all still
answers them. That is why `config::zones::read` returns through the same assembly rather than an
empty set.

The `Served` value reaches that call from `server.toml`, and two callers read it. `config::load`
reads the file before it reads the zones, and `check_set` reads it out of the staged file set.
Review found `check_set` hard-coding `Served::Locally`, which made a restore check a zone set the
start after it does not build.

`localhost` needs every name under it to answer loopback, and this build has no wildcard. So the
zone carries a shape: `Shape::Addresses` folds the apex's A and AAAA records down to the name that
was asked for. The fold makes records rather than lending them, because the map holds one entry per
owner and the owner here is the question. `Found::Made` is that case.

The fold runs only for a name under the apex. `Zones::covering` picks the zone, so the query path
never asks a zone about a name that is not its own. `Zone::look_up` is public. Review found a direct
call answering `example.com` with the loopback addresses of `localhost`, because the fold ran on
every name the map missed.

Three refusals guard `localhost`, at three levels, and an operator meets the outermost one.
`config::zones::validate_meta` refuses a `name` in `zone.toml` that is `localhost` or a name under
it. That is where the name is read, so `ariadne config validate` on one directory refuses it as well
as the write path does. Review found that call passing a zone the write path then refused, because
the set was the only place that asked.

Below it, `Zone::compile` refuses a non-loopback address and an alias at any name under `localhost`,
whatever the zone's own apex is. The first version read the apex once before the record loop, and
review found the hole: a zone whose apex sits above `localhost` holds a `db.localhost.` record inside
its own apex and keeps it. `Zones::new` then refuses a zone whose apex is `localhost` or under it,
which holds the subtree promise of RFC 6761 section 6.3. All three read the last label rather than a
parsed name to compare against, because a name built there has nowhere to report a failure.

The two inner refusals are now unreachable from a configuration an operator writes, and they stay. An apex above
`localhost` means the root, and `validate_meta` already refuses the root for its own reason. The zone
crate is a library with its own invariants, and its fuzz target reads master files that no operator
wrote. Review found the manual showing the inner message as the one an operator reads. That is fixed:
`manual/troubleshooting.md` shows the `zone.toml` refusal, which is the one that happens.

The `localhost` pass in `Zones::new` runs before the duplicate-apex pass rather than beside it. Two
zones at `db.localhost` break both rules, and the message that names `localhost` is the one an
operator can act on. Review found the two checks interleaved, where the file order decided which
came out.

`Rebinding::inside` returns the offending record and the address it carries, so the log line names
the address rather than saying an answer was refused. The check sits in `fetch`. That is the one
place an upstream answer enters this server, and the check is above both the cache write and the
`bypass` return. So one test covers the leader, every waiter behind it, the cache, and a query
with CD or DO set.
The chain is walked only where the check can refuse something. The setting off returns before the
walk rather than after it.

The check has three outcomes rather than two, and the third is what review made necessary. An
ordinary answer goes on to the cache. A refused answer becomes SERVFAIL. An answer `rebind_allow`
covers returns to the client from inside the check, above the cache write, so nothing it carries is
stored for anybody else. The question `allows` reads is the question this server asked the upstream.
For an alias in a local zone that is the alias target rather than the name the client typed. The log
line names that target, so an operator writes the name the log shows.

A change from off to on moves the cache generation. A lookup reads the cache without reading the
rule, so an entry the cache took while the check was off keeps answering past the check. Turning the
check on has to leave those entries behind. Nothing else about the setting moves it. While the check
is on, an answer that points inside is refused or served uncached. So the cache holds nothing a
narrower `rebind_allow` has to refuse later. So an edit to the list keeps the cache, and an operator who
reorders two names does not cost every client a slow answer. Review found the first rule flushing for
a reordered list, and it found the reason written here false: a rebinding refusal never reaches
`Cache::fail`. The generation is read once per reload rather than per answer, so the rule costs the
hot path nothing.

Four rebinding findings were rejected. The first asked the check to read the record's class as well
as its type. An address record outside class IN is useless to every resolver, and no client connects
to one. The second asked for the next upstream after a private answer, rather than a refusal. A
refusal is the fail-closed choice, and SERVFAIL leaves the client free to ask again. The third asked
the reload to set the cache limits before it publishes the policy. That window is `commit` in
`ariadne/src/main.rs`, it predates this rule, and it belongs to whoever changes that order. The
fourth asked the configuration reader to reject a duplicate name in `rebind_allow` and to sort the
list. Both are harmless now the generation reads the meaning of the change rather than the text of
it.

## Tasks

- [x] `allow_recursion` in `node.toml` with the loopback and private defaults, and its row in
      `manual/configuration.md`. The manual says an operator with global IPv6 adds their prefix.
- [x] A query needing recursion, cached or not, refused for a client outside the list, with RA
      clear. A blocked name, the canary and a Private Relay name are refused too, because they
      answer ahead of the lookup. Local zone data is answered anyway, and so is a local alias
      whose target this server does not chase. A client outside the list reaches the zone lookup
      alone, with no blocking test and no built-in table between.
- [x] An IPv4 address written as an IPv6 address refused as a `listen` entry, with its rows in
      `manual/configuration.md` and `manual/troubleshooting.md`. A socket bound to one reports
      every client in the mapped form, which no IPv4 range in the list holds.
- [x] `rebind_protection` and `rebind_allow` in `server.toml`, with the range table above and both
      IPv4-in-IPv6 forms.
- [x] The rebinding check running before the answer reaches the cache, over the records the question
      reaches rather than every record in the answer. Ahead of the `bypass` return as well, so a
      query with CD or DO set does not walk past the rule.
- [x] Every record of the answer read where the chain walk stopped early, so a server that blocks
      nothing does not serve what the cloaking test catches on a server that blocks something.
- [x] A non-NOERROR answer, a CNAME question and a record of another type left to the ordinary path,
      so a refusal does not replace a failure the resolver recorded.
- [x] An answer `rebind_allow` covers served to the clients that asked and stored nowhere, because
      the cache is shared and the chain's target is stored under its own name.
- [x] A refused answer dropped rather than cached, and the query answered SERVFAIL with the address
      in the log. Where `store_names` is on, the log line carries the name as well.
- [x] The cache generation moved by the change from off to on, so an entry the cache took while the
      check was off does not answer past it. An edit to `rebind_allow` alone keeps the cache.
- [ ] A zone at `invalid` refused, the way one at `localhost` and one at `onion` already are. RFC 6761
      section 6.4 says the RDATA of that name cannot be modified by local configuration, which is what
      an operator's own zone there does. `reserved_apex` names two, and this adds the third. Review
      found it while reading that section for the apex answer above.
      `local` is the open question beside it. RFC 6762 gives the name to multicast DNS, and a managed
      network that serves those names over unicast DNS is a thing people run. So the answer for `local`
      is a decision rather than a reading, and it belongs with whoever runs this.
- [ ] `ipv4hint` and `ipv6hint` in an SVCB or HTTPS record read by the check. It needs those two
      types parsed in `dns-proto` first, because they are opaque bytes there today, and phase 09
      brings them. Until then an address inside a hint reaches a client without being read. A
      signed public name can point a browser at a machine on this network through that field alone.
      Nothing bounds the gap. The check reads the records of the
      type the question asked for. The answer carries every record the upstream sent, so a hint
      rides in an answer for another type. Review found the earlier claim of a bound.
- [ ] A setting for the prefixes this house calls inside: a routed IPv6 prefix from a provider, and a
      NAT64 prefix. Both are global addresses that reach the inside of one network only.
- [x] An external alias into a local zone refused, so `evil.example CNAME nas.home.arpa` does not
      hand a client the private answer one query later. This was written here as a preference, and it
      is a hole in the rule above. The check reads each record's rdata for an address, and a CNAME's
      rdata holds a name. So such an answer carries nothing to refuse and reaches the client. The
      client then asks for the target, a zone answers it, and the page's origin is still the public
      name. The earlier note said no client reaches an address it cannot ask for
      directly. That is true about reach and beside the point, because rebinding is about origin.
      What refuses it is what the target resolves to here, rather than which zone covers it. The 103
      served zones are empty, and an alias into one leads nowhere. `localhost` is the
      exception and the sharpest case, at 127.0.0.1. The Spec section above has the rule, the two
      edges and the reason `ariadne_core::points_inside` is public.
- [x] The 33 RFC 6303 zones as empty zones with an apex SOA and NS, and the three RFC 6761 names.
      103 zones in `zone::served`, appended by `Zones::new` after the limit test, so they cost an
      operator none of their 50. `local_zones` governs the reverse zones alone and gets its row in
      `manual/configuration.md` and its block in the commented `server.toml`.
- [x] An operator's own zone taking precedence, except at `localhost` and under it, where a zone of
      an operator's own is refused whatever addresses it holds. `Zone::compile` refuses a
      non-loopback address or an alias at any such name, and `Zones::new` refuses the zone itself.
      `manual/troubleshooting.md` carries both, with the message an operator reads.
- [x] `local_zones` read from `server.toml` on both paths: `config::load` for a start, and
      `check_set` for a restore of a staged file set. The command write path is the third, and it
      already read the setting, so a test holds the published snapshot to it.
- [x] The loopback fold held to the names of the zone. `Zone::look_up` answers `Missing` for a name
      outside the apex, whatever the shape is, so a caller that reaches past `Zones::covering` gets
      the same answer the query path gets.
- [x] A zone at `localhost` refused where the name is read, in `config::zones::validate_meta`, so
      `ariadne config validate` on one zone directory refuses what the write path refuses. The
      message names `zone.toml` and the `name` setting.
- [x] The RFC-literal answer at the apex, for the two names a document requires it for. `local` and
      `onion` answer NXDOMAIN for every question, their own apexes included, and `Shape::Nothing` is
      the third zone shape that does it. The zone still holds the SOA that answer carries. RFC 6762
      section 22.1 item 4 asks a unicast server for that under `local`. RFC 7686 section 2 item 4
      requires it for `onion`.
      `invalid` keeps its apex, against the first reading of this task. Section 6.4.4 recommends rather
      than requires, and the resolver this file cites answers the apex the same way. A zone that denies
      its own SOA contradicts itself where no document says otherwise. The Spec section above holds
      both sides, and the five positive answers it lists stay five.
      `localhost` needed no change, and its two positive answers are the other half of that five.
      Six tests now pin all of it, at both layers: what a zone answers, and what a client receives.
      Each asks every type, because the SOA is the question the shape decides. A counting upstream
      proves nothing left the machine.
- [x] A way to send `test` to a forwarder. RFC 6761 section 6.2 allows it: "unless configured
      otherwise by an administrator". The same sentence is absent for `localhost` in section 6.3,
      which is why that name stays. A `[[forward]]` for `test` is that route: the suffix is accepted
      where `localhost` and `invalid` are refused, and a forward beats a zone this build serves
      (`12-reverse-forwarding.md`). The two settings are one mechanism rather than two.
- [x] `local` ([RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762) section 22.1) and `onion`
      ([RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686) section 2) as locally served names,
      both empty. The decision this file said it did not make is the one both documents already made.
      RFC 6762 item 4 asks a caching server to answer NXDOMAIN for a name under `local` rather
      than ask anybody. RFC 7686 item 4 is stronger: a caching server that is not adapted to Tor
      must answer NXDOMAIN for `onion`. A client with a Tor resolver never reaches this server,
      because Tor takes the name first. Two earlier citations here were wrong: RFC 6761 section 6.4
      is `invalid`, and RFC 6762 section 22 is IANA considerations.
- [x] `home.arpa` ([RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375)) as a locally served
      name, empty, beside the three names of RFC 6761. Section 4 says a query for a name inside it
      must not be forwarded, and it was forwarded until now. That section carries one exception. A DS query for
      the apex with the DNSSEC OK bit set must get the real answer from the global tree.
      `zone::ds_goes_upstream` sends that one query out. It is the one of the four an
      operator commonly holds a zone for. That zone replaces the empty one, which is the ordinary
      rule for a served name. Phase 05 no longer owes this.
- [x] The shared address space reverse zones of
      [RFC 7793](https://datatracker.ietf.org/doc/html/rfc7793), `64.100.in-addr.arpa` to
      `127.100.in-addr.arpa`. 64 zones, because the block is a `/10` and a reverse zone is a whole
      octet. A single `100.in-addr.arpa` zone is wrong rather than cheaper, because the rest of
      `100.0.0.0/8` is ordinary public space. The rebinding range table covered `100.64.0.0/10` in
      the forward direction already.
- [x] Index the zone lookup. `Zones` holds a map from each apex, as lowercased wire bytes, to its
      place in the set. Both readers walk the suffixes of the query name and probe it. `covering_in`
      takes the first hit of its class. `covering` returns the first operator zone, and keeps a served
      one in case none turns up, which is the rule it always had.
      A plain query costs 84 ns of zone lookup where it cost 616, and the cost no longer follows the
      set. `docs/99-reference/benchmarks.md` has the numbers from before and after.
      It needs no buffer: a name is stored as decompressed wire bytes, so a suffix is a subslice, and
      `Name::wire` is public for that. Lowercasing takes 255 bytes of stack at most, because two names
      that differ only in case are one name.
      The earlier note here said the 64 zones needed a cheaper shape first, because 64 is more than
      `MAX_ZONES`. That reason was wrong: `MAX_ZONES` bounds what an operator writes, and `Zones::new`
      appends this list after that check.
      One bug in this is worth keeping written down. The index was built inside a `debug_assert!`. A release
      build evaluated none of it, so the map came out empty and every lookup answered `None`.
      Every test passed, because a test build does evaluate it. What caught it was the equivalence
      assertion in `crates/zone/benches/covering.rs`. It exists because review said a benchmark that
      compares two implementations without one compares two different questions.
- [x] `dns_refused_total{reason}` as a counter, so an operator sees a scan rather than guessing.
      The name is `dns_refused_total` rather than `ariadne_refused_total`: every metric here reads
      `dns_*`, because the prefix names the domain rather than this program
      (`01-wire-format-and-transports/09-observability-skeleton.md`). Two reasons: `recursion`
      and `rebinding`. One counter covers both, although the second answers SERVFAIL rather than
      REFUSED, because an operator reading it wants the queries this server refused to serve.
- [x] `manual/install.md` gains the safety paragraph: the defaults, what opening the LAN address
      means, the IPv6 prefix an operator adds, and the firewall rule this does not replace.
- [x] `manual/troubleshooting.md` gains the two refusals an operator meets: REFUSED for a client
      outside the list, and SERVFAIL for a rebinding answer.

## Testing

- **A first start answers loopback only.** The default configuration binds `127.0.0.1:5300` and
  nothing else.
- **A wildcard listen address is a refused revision**, which the configuration reader already does,
  and this test holds it. All three spellings: `0.0.0.0`, `::` and `::ffff:0.0.0.0`.
- **A client inside the list gets recursion**, and one outside gets REFUSED with RA clear.
- **A cached answer needs the list too.** Warm the cache from an allowed client, ask again to prove
  the cache answers, then ask as a client outside the list and assert REFUSED.
- **A blocked name is refused for a client outside the list**, rather than blocked, because the
  blocking test answers ahead of the lookup.
- **A local zone answers a client outside the list**, because that answer needs no recursion.
- **A zone answers a stranger with no blocking test.** A name that is both in a zone and on a
  blocklist answers from the zone for a client outside the list, and from the blocklist for a client
  inside it.
- **An IPv4 address written as an IPv6 address is a refused `listen` entry.** `::ffff:192.168.1.5`
  is refused, and `192.168.1.5`, `::1` and `2001:db8::1` are accepted.
- **A local alias is answered without the chase**, so a client outside the list reads the aliases
  and this server asks nobody.
- **A refusal is not larger than the query.** Measure both, which is the property that makes REFUSED
  safe.
- **A compressed question expands by what the pointer saved.** Measure the two cases where a refusal
  is larger than its query, so the bound is a number rather than a claim. The larger is an 18-octet
  query answered in 33 octets, and the test holds every refusal under 271 octets.
- **A private address in an answer for a public name is refused**, with SERVFAIL, no records, and a
  log line naming the address.
- **A refused answer never reaches the cache.** Ask twice and assert the upstream was asked twice.
- **An unrelated private record in an answer is not refused.** An answer whose chain ends at a public
  address is served, even where another record in it holds a private one. Assert both records are
  still there, because an answer with one quietly dropped passes a response code test.
- **An upstream answering `0.0.0.0` is not refused**, which is what a filtering upstream does for a
  name it blocks. `0.0.0.1`, `100.64.0.1`, `198.18.0.1` and `192.0.0.1` are refused, so the
  exception is one address rather than a range.
- **An IPv4 address inside an IPv6 answer is caught**, in the `::ffff:` form and the `::` form.
- **`rebind_allow` lets a named exception through**, and only that name. The address is in the
  answer, and a name under the exception is refused.
- **An allowed answer is cached for nobody.** Ask an allowed name whose answer is a CNAME to an
  outside target, then ask that target directly. The second query reaches the upstream and is
  refused, because a cached exception serves every client.
- **A chain this server cannot walk is refused on a server that blocks nothing.** Two aliases of one
  name with the address on the second, refused with the check on and served with it off.
- **A failure carrying a private record stays a failure.** A SERVFAIL with a private address in it is
  remembered, so the second query spends no attempts.
- **A question of another type is served.** A TXT question and a CNAME question both answer NOERROR,
  although the answer holds a private address record.
- **A reordered `rebind_allow` keeps the cache.** Warm a public answer, reload with the two names
  swapped, and assert the second query still comes from the cache.
- **A local zone's private addresses are never refused**, whatever the rebinding setting says.
- **Each empty zone answers as a zone.** Its apex answers a SOA. A name inside it answers NXDOMAIN
  with the SOA, and the apex asked for A answers NODATA. `local` and `onion` are the exception: they
  answer NXDOMAIN for every question, their own apex included.
- **`localhost` and `db.localhost` both answer loopback**, and `something.test` answers NXDOMAIN.
- **A zone that answers `localhost` as a non-loopback address is refused**, and so is a zone at
  `localhost` or under it with loopback addresses alone.
- **An operator's own reverse zone wins** over the built-in one for the same name.
- **`local_zones = false` sends a private reverse query upstream**, which is the escape hatch.
- **`local_zones = false` still answers `localhost`, `test` and `invalid` here.**
- **The counter counts.** A scan from outside the list moves `dns_refused_total`.
- **`dig` against a running server:**

```bash
# From an address outside the list, refused.
dig @192.0.2.1 example.com A          # REFUSED, RA clear

# A private reverse name, answered here rather than at the root.
dig @127.0.0.1 -x 10.0.0.5            # NXDOMAIN with a SOA

# The empty zone's own apex.
dig @127.0.0.1 10.in-addr.arpa SOA +short

# localhost, and a name under it.
dig @127.0.0.1 localhost A +short     # 127.0.0.1
dig @127.0.0.1 db.localhost A +short  # 127.0.0.1
```

## References

- `09-bypass-prevention.md` - the firewall rule this file cannot replace.
- `10-local-zone-lite.md` - the zone type the locally served zones are built from.
- `12-reverse-forwarding.md` - sending the private reverse zones to a router instead.
- `13-packaging-basics.md` - binding port 53 and dropping privileges.
- `03-config-store-and-api/02-config-files.md` - `node.toml`, its defaults, and the refused
  wildcard.
- `05-client-identity.md` - the other list of prefixes, and why the two are separate.
- [RFC 5358](https://datatracker.ietf.org/doc/html/rfc5358) - not being an amplifier.
- [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) - the locally served zones.
- [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) - `localhost` and the other special
  names.
