# First Deploy Safety

Tracked in [#42](https://github.com/bitcldr/tadoru/issues/42).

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
second review's. A socket bound to `::ffff:192.168.1.5` served IPv4 traffic and reported each
client in the same mapped form. No IPv4 range holds a client of the other family. So an
`allow_recursion` of IPv4 ranges held none of those clients, and the listener refused the whole
network it served. The alternative was to unmap each client address before the list reads it. That
was rejected, because the bypass list and the client table read the address too. One address then
gets two answers, and one spelling per listener keeps a client in one family instead.

Since then every IPv6 listener is IPv6 only (`IPV6_V6ONLY`), and such a socket cannot bind a mapped
address at all. The refusal stays, because it names the IPv4 form while the file is read, rather
than at the bind. A peer in the mapped form is dropped at the read (`05-client-identity.md`).

Later, ADR-342 point 2 made the recursion list read a client in its canonical form, so
`::ffff:10.1.5.1` is `10.1.5.1` to `allow_recursion` and `encrypted_allow_recursion`
(`11-console-parity/06-transport-settings.md`, task 4). That does not bring back the two answers
above. The address that every reader takes, `QueryContext::client_ip`, is canonical already: a peer
in the mapped form is refused by `PeerAddress::new`, and the client that a proxy names is converted
to its IPv4 form by `QueryContext::with_client_address` and `claimed_address`. The test
`a_mapped_claim_reads_as_ipv4` of `pipeline` holds that. So the bypass list, the client table and
the recursion list read the same address. The canonical read inside the list only keeps a caller
that forgets this from slipping past a deny entry.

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

Local zone data is different. This server holds it, and refusing it protects nothing. The
exception is `query_from` of `[zones]`, which narrows who reads the zones of an operator at all
(`09-authoritative-zones/08-zone-defaults.md`).

A client outside the list reads that zone data, where `query_from` holds it, and nothing else. The blocking test does not run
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
rebind_inside = ["2001:db8:1234::/56"]  # prefixes this house calls its own
rebind_nat64 = ["64:ff9b::/96"]         # prefixes this house reaches IPv4 through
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
| Every prefix in `rebind_inside`                     | What this operator calls their own network                    |
| An address in `rebind_nat64` carrying one of these  | A machine this network reaches IPv4 through a translator      |

The three ranges review added are ranges IANA marks as non-global destinations. The second IPv6 form
is the deprecated IPv4-compatible spelling, `::192.168.1.5`, which the mapped test alone misses.

The last two rows are the operator's, because one family of address is inside one house and outside
the next. `rebind_inside` holds the first of them. A provider delegates a global IPv6 prefix to one
customer, so `2001:db8:1234::/56` reaches that house and nothing else. No constant can name it.

`rebind_inside` takes at most 16 entries. It refuses a prefix of length zero, the same prefix twice,
and a range inside the part of IPv6 that holds an IPv4 address. A zero-length prefix holds every
address of its family. A server that took one refuses every answer that carries one, which is a
server that resolves nothing for half the internet. An entry in the IPv6 spelling of an IPv4 range
answers one spelling of an address and not the other. So it is written in its IPv4 form or not at
all.

A NAT64 prefix is not an entry for that list, and the first version of the setting said it was. It
gets `rebind_nat64` instead, which is a rule rather than a range. An address in such a prefix carries
an IPv4 address inside it, at a place the prefix length decides. That embedded address is what the
check reads. `64:ff9b::192.168.1.5` carries a private address, and `64:ff9b::203.0.113.5` carries
a global one that the translator reaches for a client with no IPv4 of its own. Calling the whole
prefix inside refuses the second one, which is most of the reason a network runs NAT64 at all.

[RFC 6052](https://datatracker.ietf.org/doc/html/rfc6052) section 2.2 says where the four octets sit,
for six prefix lengths and no others. An entry has to be one of those six lengths. The embedded
address then meets the whole rule rather than the built-in ranges alone. So an operator's own
`rebind_inside` prefix covers a NAT64 answer that carries an address in it. A NAT64 prefix is asked before the ranges, and that order is the rule rather than a detail. A
network-specific prefix sits inside the delegation it belongs to, so the two settings hold ranges
that nest. Asking `rebind_inside` first refused every translated address, the global ones included,
which is the internet for a client behind that translator. Review found it.

Bits 64 to 71 are the octet that document reserves and requires to be zero. At the five shorter
lengths it sits outside the prefix, and this reads the address whatever it holds. An upstream that
fills it is the upstream this whole file is about. At 96 the octet is part of the prefix, so an
address that fills it is outside the prefix and reaches no translator. The configuration refuses a 96
entry that fills it.

Section 3.1 of that document forbids the well-known prefix with a non-global IPv4 address. A
translator that follows it never produces the answer this refuses. The check is for the answer that
does not come from the translator.

So the well-known prefix, `64:ff9b::/96`, is read whether or not `rebind_nat64` names it. An
address inside it carries an IPv4 address by definition, and reading that address is right on
every network: where no translator exists, such an address reaches nothing, and refusing an answer
that points there costs nothing real. Leaving it to the setting let `64:ff9b::c0a8:105` through on
a network with 464XLAT, where the client's own stack turns it into `192.168.1.5`. That is the whole
bypass this file exists to close, arriving through a default. Found by review.

The setting is still the place for a network-specific prefix, which nothing can guess. An operator
who writes the well-known one changes nothing, and the configuration still holds it to the one
length the document defines.

`rebind_nat64` takes at most four entries. Beside the six lengths it refuses three more things. The
well-known prefix at any other length, because RFC 6052 section 2.1 defines it at 96 alone. An entry
in the part of IPv6 that already holds an IPv4 address. And two entries that overlap. Two such prefixes read
the address out of different octets, so the answer follows the order of the file. The local-use prefixes of RFC 8215 do not reach the well-known one, so none of them is
refused.

Two addresses are outside the setting's reach. `0.0.0.0` and `::` are read before the list, for the
reason the table above gives. No entry turns a filtering upstream's answer into a failure.

`Rebinding::points_inside` is the one place that answers the question, and both halves of the rule
ask it. A setting that reached the address check and missed the alias check is the same
drift a second copy of the ranges causes. It arrives through configuration rather than through
code.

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

`Rebinding::points_inside` answers what inside means, for both halves of one protection, so the two
cannot disagree. A second copy of the ranges is a second copy that drifts. It is a method rather than
a free function, because `rebind_inside` puts part of the answer in the configuration. The free
function of that name is private now.

An allowed answer goes to the clients that asked and no further. The cache is keyed by name and
shared by every client. The resolver stores the set at the end of a chain under that set's own
name. So a cached exception hands the private address to a client asking the chain's target
directly. No exception names that target. Review found it, with `allowed.example CNAME
target.example` and the address at `target.example`. The cost is one forwarded query per client that
asks for an allowed name.

An SVCB or HTTPS record carries `ipv4hint` and `ipv6hint` values a client connects to. Phase 09
gave both types their variants, and the check reads the hints as it reads an A record, whatever
type the question asked for. A set with a record that does not read as its type leaves the answer,
because the check cannot read its hints (`09-authoritative-zones/02-record-catalog.md`).

The other gaps this file listed are closed. `rebind_inside` names the prefixes no constant can guess,
and `rebind_nat64` reads the address a translated one carries. An alias that leads into this network
is refused.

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
| `test`, `invalid`, `local`, `onion`, and any name under them | NXDOMAIN with the SOA, the apex included |
| `home.arpa` and the reverse zones  | The apex answers its own SOA and NS, and NODATA for other types |

Names **under** `localhost` matter: `db.localhost` is a loopback name too, and section 6.3 of that
document says a resolver answers it the same way. Review found the first draft covering only the
apex.

The first draft said NXDOMAIN for the whole subtree including the apex. Implementation reversed it, on
the argument that a zone's apex is a name that exists. The shape then settled back to the first draft,
for the four names that resolve nowhere. The paragraphs below hold that whole argument, because a
decision reversed twice is one the next reader deserves to see the reasoning for.

The apex of `localhost` is a recorded deviation from RFC 6761, and it is the only one left. Section
6.3.4 recommends loopback for an address query and an immediate negative response for every other
query type. Two questions here answer positively against that text: `localhost. SOA` and
`localhost. NS`. Every other question at every one of these names matches the document.

Those two stay positive, and the reason is that `localhost` is not a name that resolves nowhere. It
resolves to the machine that asks, so its zone is a zone with data in it. A zone that serves data and
then denies its own SOA contradicts itself. Every negative answer it sends carries that same SOA in
the authority section. Both of the servers this section compares against answer the same way.
Unbound enters `localhost.` as a `redirect` zone with a SOA, an NS and the two addresses. The reference server
creates it as an internal primary zone.

The four names that resolve nowhere answer NXDOMAIN for every question, their own apexes included, and
`Shape::Nothing` is the zone shape that does it. RFC 6762 section 22.1 item 4 asks a unicast server for
that under `local`. RFC 7686 section 2 item 4 requires it for `onion`. RFC 6761 asks for an immediate
negative answer for `test` and for `invalid`, and NXDOMAIN is the unambiguous form of one.

A zone here is the device that makes a name answer locally, rather than a claim that the name exists.
So denying its SOA denies nothing any document allows to exist.

The two servers split on this, and the split is why the decision moved twice. Unbound enters `test.`,
`invalid.` and `onion.` as `static` zones, which answer their apex with its own SOA and NS. It ships no
`local` default at all. The reference server answers NXDOMAIN for `test`, `invalid`, `local` and `onion`
alike, the apex included, and an administrator can turn that off. This project follows the reference server. The reason is
written down rather than left as a preference. A name defined to resolve nowhere answers that it is
nowhere. The reading that said otherwise argued about zone mechanics rather than about what the name
means.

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
three tests. The values are in `core` because `config` checks what an operator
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
    /// Whether this address belongs to this network, by a built-in range or an operator's prefix.
    pub fn points_inside(&self, address: IpAddr) -> bool;

    /// The first record that points inside, and the address it carries.
    pub fn refuses<'a>(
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
count against an operator's budget of 50 (200 since phase 09), so `MAX_SET` rather than `MAX_ZONES` is the bound on a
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
it. That is where the name is read, so `tadoru config validate` on one directory refuses it as well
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

`Rebinding::refuses` returns the offending record and the address it carries, so the log line names
the address rather than saying an answer was refused. The caller refuses such an answer unless
`rebind_allow` covers the question, which is why the allow list is not read there. The check sits in
`fetch`, where an upstream answer enters this server. It is above both the cache write and the
`bypass` return, so a refused answer is never stored.

Its alias check reads the zones of this server, and those can change while the cache holds an
answer, or while a question waits on one in flight. So the alias check runs again as each answer
from outside leaves for the client, with the zones in force (`DnsService::guarded`). That holds for
the cache, a stale answer, a joined question, and the chain that a failure of validation holds for a
client with CD set. The check of addresses reads no zone and runs once. A refused answer stays in
the cache with the data of the upstream, and the check decides again each time the answer leaves, so
no refusal is stored. Nothing drops the entry, because a drop races with a resolution in flight that
writes it again.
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
check on has to leave those entries behind. A change to `rebind_inside` moves it for the same reason. An
address the setting now calls this network's own can already be in the cache, under a name that
reached it. Review found that one.

`rebind_allow` does not move it, and the direction of the edit is the difference. While the check is
on, an answer that points inside is refused or served uncached. So the cache holds nothing a narrower
`rebind_allow` has to refuse later. An edit to the list keeps the cache, and an operator who reorders
two names does not cost every client a slow answer. `rebind_inside` runs the other way, because it
makes the check refuse more than it did. A prefix that leaves the setting widens what is served and
needs no flush. The rule reads the whole list rather than the direction of the change. One
flush on a rare edit costs less than a rule that has to be right about which way it went. Review found the first rule flushing for
a reordered list, and it found the reason written here false: a rebinding refusal never reaches
`Cache::fail`. The generation is read once per reload rather than per answer, so the rule costs the
hot path nothing.

Four rebinding findings were rejected. The first asked the check to read the record's class as well
as its type. An address record outside class IN is useless to every resolver, and no client connects
to one. The second asked for the next upstream after a private answer, rather than a refusal. A
refusal is the fail-closed choice, and SERVFAIL leaves the client free to ask again. The third asked
the reload to set the cache limits before it publishes the policy. That window is `commit` in
`tadoru/src/main.rs`, it predates this rule, and it belongs to whoever changes that order. The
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
      `manual/configuration.md` and `manual/troubleshooting.md`. A socket bound to one reported
      every client in the mapped form, which no IPv4 range in the list holds. Every IPv6 listener
      is IPv6 only now, so such a bind fails as well (`05-client-identity.md`).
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
      check was off does not answer past it. An edit to `rebind_inside` moves it as well, because
      that edit makes the check refuse more than it did. Review found the first version keeping the
      cache. An edit to `rebind_allow` alone keeps the cache.
- [x] `ipv4hint` and `ipv6hint` in an SVCB or HTTPS record read by the check. Phase 09 parses
      both types (`09-authoritative-zones/02-record-catalog.md`), and `Rebinding::address_inside`
      reads the hints beside the address records. The check reads the hints whatever type the
      question asked for, because an answer for another type can carry a hint. An SVCB or HTTPS
      set with a record that stays opaque leaves the answer and the cache, because no rule can read
      its hints, unless `rebind_allow` names the question. The rule of an alias into this network
      reads hints for an SVCB or HTTPS question, and reads the target of an SVCB or HTTPS record
      as the target of an alias.
- [x] A setting for the prefixes this house calls inside. The one it exists for is the routed IPv6
      prefix a provider delegates, which reaches the inside of one network only.
      `rebind_inside` in `server.toml`, beside the two settings it belongs with, and at most 16
      entries. It lands in `Rebinding` rather than beside the check, so `Rebinding::points_inside`
      is the one answer both halves of the rule read. The free function of that name is private now.
      The method that was called `inside` is `refuses`, which is what its own doc comments already
      called it.
      A prefix of length zero is refused, and that is the one value worth a rule of its own. It
      holds every address of its family. A server that took it refuses every answer from outside and
      resolves nothing. A duplicate is refused the way `allow_recursion` refuses one. An IPv4 range
      written as an IPv6 one is refused too, the way `check::not_mapped_ipv4` refuses a listener
      spelled that way. The check reads such an answer as the IPv4 address it is, so an entry in the
      other family matches nothing. Review found it accepted and doing nothing.
      Two more things review found. An operator's IPv4 prefix now reads both spellings of an
      address, so `::ffff:10.1.2.3` cannot walk past a prefix that holds `10.1.2.3`. And the
      unspecified address is answered before the list is read, so no entry can turn `0.0.0.0` into a
      refusal and break every filtering upstream.
      `manual/configuration.md` gains the row and the paragraph, and `manual/troubleshooting.md`
      says the setting beside the ranges in both refusals.
- [x] A setting for a NAT64 prefix, which is a different rule rather than another entry in
      `rebind_inside`. An address in such a prefix carries an IPv4 address inside it (RFC 6052), and
      what decides the answer is that embedded address. `64:ff9b::203.0.113.5` carries an address a
      translator reaches, and `64:ff9b::192.168.1.5` carries one on this network. So the rule reads
      the IPv4 address out and asks the ordinary question about it.
      RFC 6052 is `partial` in the index for this, and what landed is the address format read in one
      direction. Nothing here writes such an address, which is what DNS64 does, and phase 17 owns
      that. RFC 8215 arrives with it, for the prefix an operator uses inside one network.
      The first version of `rebind_inside` told an operator to write the NAT64 prefix as an entry.
      That refuses every IPv4-only site for a client on such a network. Review found it, and the
      recommendation came out of every page. RFC 6052 section 3.1 forbids the
      well-known prefix with a private IPv4 address, so a compliant translator never produces the
      case this refuses. The check is for the upstream that is not compliant, which is the whole
      subject of this file.
      `rebind_nat64` in `server.toml`, at most four entries, each an IPv6 prefix of one of the six
      lengths RFC 6052 defines. `Rebinding::embedded_ipv4` reads the octets by that document's own
      table, and `points_inside` asks itself about the address it gets. So the embedded address meets
      every rule rather than the built-in ranges alone. The reserved octet is not read, because an
      upstream that fills it is the upstream this check exists for.
      The test data is the example table of RFC 6052 section 2.4, address for address. The reading
      then agrees with the document rather than with itself, and the test asserts the address that
      comes out rather than the verdict. The private half of that table is this file's own, and a
      vector encoded wrong there reads as a global address and fails.
      Review found four more things, all fixed. A NAT64 prefix is asked before the ranges. A
      network-specific prefix nests inside the delegation it belongs to, and asking the ranges first
      refused every translated address. `rebind_nat64` is in the cache generation comparison beside
      `rebind_inside`, because it moves answers in both directions. Two entries that overlap are
      refused, because they read the address out of different octets. Three more entries are refused. The well-known
      prefix at a length other than 96. An entry that fills the octet RFC 6052 reserves. And one
      inside the part of IPv6 that already holds an IPv4 address.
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
      edges and the reason `Rebinding::points_inside` is one method.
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
      `tadoru config validate` on one zone directory refuses what the write path refuses. The
      message names `zone.toml` and the `name` setting.
- [x] NXDOMAIN at the apex, for all four names that resolve nowhere. `test`, `invalid`, `local` and
      `onion` answer NXDOMAIN for every question, their own apexes included, and `Shape::Nothing` is
      the third zone shape that does it. The zone still holds the SOA that answer carries. RFC 6762
      section 22.1 item 4 asks a unicast server for that under `local`. RFC 7686 section 2 item 4
      requires it for `onion`. RFC 6761 asks for an immediate negative answer for `test` and for
      `invalid`.
      This moved twice. The shape first covered `local` and `onion` alone, on the argument that a zone
      denying its own SOA contradicts itself. Unbound's `static` zones were the precedent cited.
      The reference server answers NXDOMAIN at the apex of all four, which is the closer reference for this
      project, so the two remaining names joined them. The Spec section above holds the reasoning, and
      the positive answers it lists are now two, both at `localhost`.
      Nothing more is reserved. A zone at `invalid` stays an operator's to write, the way one at
      `local` and one at `test` already are. `reserved_apex` keeps `localhost` and `onion` alone.
      RFC 6761 section 6.4 addresses what a resolver answers for a name nobody configured it for.
      An operator who writes a zone at `invalid` configured it. `reserved_apex` refuses a whole
      subtree rather than an apex, so reserving the name also refuses `catalog.invalid`, which
      the reference server's own documentation recommends for that purpose. Review argued the other way, on
      the ground that a catalog zone answers no query and this build serves queryable zones alone.
      That is true and it is an argument for reserving the name once such a zone exists here.
      Four tests now pin all of it, at both layers: what a zone answers, and what a client receives.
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
      rule for a served name. Phase 05 no longer owes this. A review in phase 07 found that the
      chase of a local alias did not read this rule. An alias to `home.arpa` sent that DS query to
      a `[[forward]]` for `home.arpa`. The chase now takes the route that `Policy::route` gives.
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
      The name is `dns_refused_total` rather than `tadoru_refused_total`: every metric here reads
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
- **One `rebind_inside` prefix refuses an address and an alias.** The address half reads an answer
  carrying an address in the prefix. The alias half reads an alias into a zone that answers with one.
  Both are served on a server that wrote no prefix, so the setting is what refused them.
- **A prefix that arrives leaves the cache behind.** Warm a public answer under no setting. Then
  reload with a prefix that holds its address, and assert the second query is refused rather than
  answered from the cache.
- **An operator's IPv4 prefix reads both spellings.** `::ffff:10.1.2.3` and `::10.1.2.3` against a
  prefix holding `10.1.2.3`, so one written form cannot walk past the setting.
- **A NAT64 answer is decided by what it carries.** One prefix, two answers, and only the embedded
  address differs. The private one is refused and the public one is served, so a client behind a
  translator still reaches an IPv4-only site.
- **No entry makes `0.0.0.0` a refusal.** A prefix that holds the unspecified address, and an answer
  of `0.0.0.0` served anyway. A filtering upstream sends that for a name it blocks.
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
  with the SOA, and the apex asked for A answers NODATA. `test`, `invalid`, `local` and `onion` are the
  exception: they answer NXDOMAIN for every question, their own apex included.
- **`localhost` and `db.localhost` both answer loopback**, and `test` and `something.test` both answer
  NXDOMAIN.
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
