# Zone Lookup

Tracked in [#184](https://github.com/bitcldr/tadoru/issues/184).

## What

The lookup that an authoritative server runs, from
[RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2, with the parts that phase 04
left out. A zone can now delegate a part of itself to other servers. A name at or below such a point
gets a referral: the NS records of the child, and the addresses of those servers where this zone
holds them. A DNAME record maps a whole subtree onto another name
([RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672)). The additional section carries the
addresses that a resolver needs next.

Phase 04 built the rest of the algorithm in `zone`: an exact match, the CNAME, NODATA against
NXDOMAIN, the empty non-terminal and the wildcard (ADR-056). This file keeps all of it and adds the
three missing pieces. It also raises the limits of a zone, because a public domain is larger than a
house.

## Why

A goal of the phase, held by a live check of `00-phase.md`, is a real public domain, served by this
server, with the right SOA, NS and glue. Before this feature, a domain with a delegated subdomain
could not be served, because the reader refused an NS record below the apex. A resolver on the
internet asks this server for names in the subdomain, and it needs a referral to move on. NODATA or
an answer from the wrong zone breaks the subdomain for the whole internet.

DNAME is in the first exit criterion, and the resolver of phase 05 already follows one. A server that
cannot serve one cannot be compared with BIND on the same zone data.

## Spec

### The algorithm (RFC 1034 section 4.3.2)

For a question in a zone that this server holds, the server walks down from the apex towards the
name, one label at a time:

1. If a name on the way holds an NS set and is not the apex, that name is a cut. The answer is a
   referral (step 3b of the algorithm).
2. If a name on the way, above the question name, holds a DNAME record, the DNAME rewrites the rest
   of the name (RFC 6672 section 3.2).
3. If the walk reaches the name itself, the data of the name answers: the records of the type, a
   CNAME, NODATA, or the wildcard rules where the name does not exist (step 3a and 3c).
4. Step 6 adds the addresses of the names that the answer points at, where they help the next
   query.

The cut test comes first because the data below a cut belongs to the child. The parent knows the
names of the child servers and nothing else.

### A cut and what sits at it (RFC 1034 section 4.2.1)

- A cut is a name below the apex that holds an NS set. The names at and below it belong to the child
  zone.
- The parent holds the NS set at the cut. It holds the DS set there as well, because DS is the data
  of the parent ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 2.4).
- At and below the cut, the parent holds glue alone: the address records of servers that the NS set
  names, where the server's name is the cut or a name inside the child. `sub.example. NS sub.example.`
  needs `sub.example. A` in the parent, and RFC 9499 counts that server as in-domain. A server outside the child is found by its own name,
  so its address in the parent is not glue.
- Other data at the cut or below it is not served. It is occluded data: the child answers for those
  names.

### A referral (RFC 1034 section 4.3.2 step 3b, RFC 9471)

- The answer section is empty, and the AA bit is clear, because the parent is not the authority for
  the name.
- The authority section holds the NS set of the cut.
- The additional section holds the glue. [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471)
  section 3 makes in-domain glue required: the address of a server whose name is at or below the
  cut. If all of it does not fit, the server sets TC, and the resolver asks again over TCP.
- Sibling glue is the address of a server whose name is below another cut of the same zone. RFC
  9471 section 3 lets a server leave it out, and this server adds it where it fits.
- A server that holds the child zone too answers from the child, with AA set, rather than with a
  referral to itself. RFC 1034 section 4.3.2 step 2 starts the lookup at the nearest zone that the
  server holds, and BIND does the same. `Zones::covering` already picks the longest apex, so the
  child wins. The referral is for a cut whose child this server does not hold.
- A question of type DS at the cut is not a referral. The parent answers it with its DS set, or with
  NODATA and its SOA (RFC 4035 section 3.1.4.1). A server that also holds the child zone still
  answers DS from the parent.

### DNAME (RFC 6672)

- A DNAME at owner `o` with target `t` maps every name below `o` to the same labels below `t`
  (section 2.1). It never maps `o` itself.
- A server that meets a DNAME above the question name puts the DNAME in the answer, then a CNAME from
  the question name to the mapped name, with the lifetime of the DNAME (section 3.1). The lookup then
  goes on with the mapped name, as with any CNAME.
- If the mapped name is longer than 255 octets, the answer is YXDOMAIN with the DNAME in it
  (section 2.2).
- A name holds one DNAME at most, and no CNAME beside it. No data exists below a DNAME owner. Both
  rules are in section 2.4.
- Section 2.3 covers the owner itself. A DNAME at a cut is not allowed, so a DNAME and an NS set
  share an owner at the apex alone.
- A question for the DNAME type at the owner is answered with the record, like any other data.
- The target is one name in full, and the writer never compresses it (section 2.5). The reader of
  `dns-proto` follows a pointer in a target all the same, as it does for SRV. Bytes kept as they
  arrived aim the pointer at another name in the next message that carries the record.
- A payload from upstream that is not one name, such as a name with bytes after it, stays opaque
  data where it holds no compression pointer. The query path gives it no target, and the generic
  form of a zone file refuses it. A payload with a pointer reads as one name or refuses the
  message. Kept as bytes, its pointer aims at other bytes in the next message, and the record then
  means another thing. The fuzz target `write_within` found that.

### Wildcards and cuts (RFC 4592)

RFC 4592 section 2.2 says that a wildcard does not match across a cut. The walk of step 1 finds the
cut first, so a name below a cut gets the referral before the wildcard rule runs. Section 4.2
discourages an NS set at a wildcard owner, and phase 04 already refused one. A DNAME at a wildcard owner is
left unspecified by section 4.4. This server refuses one.

### The additional section (step 6)

A NS, MX or SRV record names another host. The server adds the A and AAAA records of that host where
the same zone holds them. The section is a help, not a promise. The truncating writer drops it before
any answer record (ADR-055), except the glue of a referral, which is required.

### The authority section of a positive answer

RFC 1034 does not require the NS set of the zone beside a positive answer. Modern servers leave it
out, and BIND does too since version 9.16 with `minimal-responses no-auth`. This server leaves it out.
A smaller answer fits in one UDP datagram more often, and a resolver that wants the NS set asks for
it.

### What this file adds to the RFCs

The rows of `00-project/03-rfc-index.md` carry the status alone. This is what the feature adds to
each row it touches, and what stays open.

- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034): the cut of section 4.2.1, and steps 3b
  and 6 of the lookup of section 4.3.2: the referral, the alias in front of it, and the additional
  section. The row stays `partial`. Zone transfers and secondary zones (section 4.3.5) come with
  phase 12, `12-zone-replication/00-phase.md`.
- [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592): a wildcard does not answer at or below
  a cut, because the lookup meets the cut first. Section 4.2 discourages an NS set at a wildcard
  owner, section 4.4 leaves a DNAME there unspecified, and section 4.6 calls a DS there meaningless.
  This server refuses all three, which is stricter than the RFC. The row stays `partial`. The proof of
  a wildcard answer in a signed zone comes with phase 13.
- [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672): the DNAME record, its mapping and
  YXDOMAIN (sections 2 and 3), and the refusals of section 2.4. The row stays `partial`. The dynamic
  updates of section 5.2 come with `05-dynamic-updates.md`, which records its one deviation: an update
  that adds a DNAME above existing names is REFUSED rather than occluding them. The signatures of a
  DNAME come with phase 13.
- [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471): every in-domain glue record, or TC where
  one does not fit (section 3.1), and the sibling glue where it fits (section 3.2). Phase 05 read
  glue. With the referral of this file, the row is `done`.
- [RFC 9499](https://datatracker.ietf.org/doc/html/rfc9499): the terms in-domain and sibling domain,
  which the glue of a cut follows. The row is new, and `partial`, because the RFC defines many more
  terms than these two.

`manual/rfcs.md` carries the same states for the operator. RFC 3007 gains a row as well, `planned`,
because `05-dynamic-updates.md` cites it and phase 12 builds it.

## Design

### The zone holds its cuts

`Zone` in `crates/zone/src/lib.rs` gains two maps beside `names` and `empty`, both keyed by the same
key bytes:

```rust
/// One delegation of this zone: the NS set at the cut, the DS set beside it, and the glue below it.
pub struct Cut {
    name: Name<'static>,
    ns: Vec<Record<'static>>,
    ds: Vec<Record<'static>>,
    /// The address records of servers named by `ns` whose names are at or below the cut.
    in_domain: Vec<Arc<[Record<'static>]>>,
    /// The address records of servers named by `ns` that sit below another cut of the zone.
    /// `compile` fills it from `Zone::glue`, so a referral reads one list.
    sibling: Vec<Arc<[Record<'static>]>>,
}

pub struct Zone {
    // ... the fields of phase 04 ...
    /// Every cut of the zone, by key.
    cuts: HashMap<Vec<u8>, Cut>,
    /// Every DNAME owner of the zone, by key, with its record.
    dnames: HashMap<Vec<u8>, Record<'static>>,
    /// Every glue record of the zone, by the key of its owner.
    glue: HashMap<Vec<u8>, Arc<[Record<'static>]>>,
}
```

The glue goes into the cut rather than into `names`. A name below a cut is not data of this zone. It
must not answer an ordinary question, and it must not make an empty non-terminal. The first plan
kept a map of sibling glue alone. `Zone::glue` holds all of the glue instead, because a server can be
glue of its own cut and sibling glue of another. Each cut shares the sets of glue that its NS set
names, and `Zone::holds` reads each record once from `glue`. A copy per cut was the first build.
Review found that 5,000 cuts that name one server with 5,000 addresses make 25 million copies. For
the same reason, two cuts compare their glue by owner, and `Zone` compares each set once in `glue`.

A cut below another cut is data of the zone below, so the topmost cut above a name owns it. A record
at a cut other than the NS set, the DS set and glue is `DataAtCut`. A record below a cut that is not
glue is `BelowCut`. `compile` refuses both as it builds the cuts, because the cut has no place for
that data.

`Zone::read` builds a cut from an NS set below the apex. Phase 04 refused that NS set with
`NsBelowApex`, and the refusal stayed until the lookup answered a name below a cut for every client.
Until then, the tests of other crates built cuts through a feature of `zone` for tests. The master
file reader takes DNAME and DS as well, so a zone file writes the records of this feature.
`Zone::read_with` stayed behind the feature `test-records` for MX, until the record catalog
(`02-record-catalog.md`) let the reader take MX and both went.

The names above a cut are another matter. The owner of a cut, of a DNAME and of an ANAME alone
(`03-aname.md`) each exist. So `empty_names` walks up from them as it walks up from the owners in
`names`, and they count against `MAX_NAMES`. With a cut at `a.b.example.com` and nothing at
`b.example.com`, a question for `b.example.com` answers NODATA, as RFC 4592 and BIND do. NXDOMAIN
there tells a resolver that follows RFC 8020 that the child does not exist.

### The answers

`Found` gains three answers:

```rust
pub enum Found<'a> {
    // ... the six answers of phase 04 ...
    /// A cut at or above the name. The pipeline answers with a referral.
    Referral(&'a Cut),
    /// A DNAME above the name, the CNAME it makes, and the name to look up next.
    Rewritten { dname: &'a Record<'static>, alias: Record<'static> },
    /// A DNAME above the name whose mapping is longer than a name can be.
    TooLong(&'a Record<'static>),
}
```

The rebinding check reads the three as follows. `Policy::local_answer` reads `Found::Referral`
itself, because the answer depends on the forwards: a name below a cut takes the
`rebind_protection` of the `[[forward]]` that covers it, at, below or above the cut, through
`Policy::forwarded`, the same rule as a forwarded suffix. With no forward, the name leads outside.
Its recursive query goes to the ordinary route, and the check of addresses reads that answer.
`LeadsTo::of` reads `Found::Rewritten` as `LeadsTo::Alias` to the mapped name, so the check follows
a local DNAME as it follows a CNAME, and `Found::TooLong` as outside, because the client gets
YXDOMAIN and no name to ask for next.

`Cut` is public, with private fields, and the accessors `ns()`, `glue()` and `sibling_glue()`. The pipeline builds the
referral from them.

### The walk

`look_up` walks the suffixes of the question's key from the apex down. A key holds the labels
leftmost first, so the suffixes are the ancestors. The first step is the apex itself, for a DNAME
alone. The apex is never a cut, and it can hold a DNAME (RFC 6672 section 2.3). The next step is
the shortest suffix after the apex. The walk stops at the first cut or DNAME owner that it meets:

- A cut at a name above the question name, or at the name itself for any type but DS, answers
  `Found::Referral`.
- A DNAME owner above the question name answers `Found::Rewritten` or `Found::TooLong`.
- A DS question at a cut answers from `Cut::ds`, or `Found::NoData`.

A zone with no cut and no DNAME skips the walk. The flag is the two maps of `Zone`, `cuts` and
`dnames`, which are empty there. Phase 04 measured the
lookup of a plain name at 83 ns through the map from apex to zone. The walk must not tax the zones
that do not need it. `crates/zone/benches/lookup.rs` holds the cost of a zone with cuts, and
`docs/99-reference/benchmarks.md` records it: a plain zone looks up a host in 54 ns, as before the
cuts, and the walk adds about 140 ns in a zone with 100 cuts and a DNAME.

### What the reader refuses

`Zone::compile` gains these refusals. Each names the zone and the name, and the manual page lists
them:

| Refusal            | When                                                                       |
| ------------------ | -------------------------------------------------------------------------- |
| `DataAtCut`        | A record at a cut other than NS, DS, and A or AAAA of a server a cut names |
| `BelowCut`         | A record below a cut that is not the address of a server a cut of the zone names |
| `NoGlue`           | A cut whose servers all sit below cuts of the zone, and none has an address |
| `BelowDname`       | Any record below a DNAME owner, or a zone of the set whose apex is below one |
| `TwoDnames`        | Two DNAME records at one name                                              |
| `DnameAtAlias`     | A DNAME and a CNAME at one name                                            |
| `DnameAtCut`       | A DNAME at a cut                                                           |
| `WildcardDname`    | A DNAME at a wildcard owner                                                |
| `WildcardCut`      | An NS or a DS record at a wildcard owner                                   |
| `DnameLoops`       | A chain of DNAME mappings that comes back to a name it already mapped     |

`NoGlue` refuses a cut that no resolver can follow: every server lives inside the cut, and none has
an address in the zone. A server below another cut of the zone, with no glue, is reachable where
that cut is, because the zone below holds its address. Two cuts whose servers sit below each other,
with no glue, are a loop that RFC 9471 section 2.3 describes, and `NoGlue` refuses both. Review found
that the first build let that loop pass. RFC 9471 asks for the glue that is available, and it does
not ask a server to refuse a zone. So a cut with one server that has no address, beside a server that can be reached, is
accepted. `Zone::warnings` names the server without an address, and `config` logs it where it reads
the zone, because `zone` does no IO.

A DS record anywhere but at a cut is refused as well (`DsPlace`). DS at the apex belongs to the
parent zone, which is somewhere else. A DS whose digest has another length than its digest type
makes is refused too (`DsDigestLength`), as BIND refuses it. A short digest makes the child bogus for
every validating resolver. The text reader of `dns-proto` reads such a DS all the same. The wire
form carries it, and each record reads back from its text.

`Zones::new` checks the second half of `BelowDname` across the set, because one zone cannot see
another. The update path runs the same check (`05-dynamic-updates.md`).

The rules of a set come in two halves. `Zones::unchecked` runs the rules of the names alone: the
count of zones, the root, the reserved names and two zones at one apex. It gives an
`UncheckedZones`, which serves nothing and no lookup reads, so a set that no check ran on cannot be
published (ADR-011). `UncheckedZones::with_stopped` and `UncheckedZones::with_zones` give the set
the stops and the replays of its journals and keep it unchecked. `with_zones` runs the rules of the
names again, because a zone in place can have another apex. `UncheckedZones::check` consumes the
set, runs the rules of the records on it as it is, and gives the `Zones` to serve. Those rules are
the budget, the DNAMEs, the chains, the targets and the ANAMEs. The budget belongs to the records,
because a replay or a stop changes what a zone holds while its name stays. It counts the zones of
an operator alone: a zone this build serves spends nothing, even where a caller passes a copy of it
in. `Zones::new`, `with_zone`, `with_zones` and `with_zones_from` run both halves, and a test holds
each refusal of `new` to the two in turn, the budget included. The one difference is a set past the
budget that breaks a rule of the names too: `new` spends the budget first, as before, so it names
the budget.

The checks across the set read the zones as the query path reads them (`Zones::covering_query`). A
name under `resolver.arpa` goes to the built-in zone, ahead of an operator's zone at `arpa`. Every
other name goes to `Zones::covering`. A DNAME is hidden where another zone answers for its owner: a
deeper zone, or the built-in zone of `resolver.arpa`. The query path never reads it, so the set
reads it nowhere. Before, the set read it. So a chain past the bound through it, which no query
follows, was refused, and so was a zone below its owner. Both now pass. An alias or a target of an
operator's zone under `resolver.arpa` is not read either. A built-in zone below a zone of an
operator answers nothing, so the check of `BelowDname` passes over its apex. Before, an operator's
`in-addr.arpa` with a DNAME at `192` refused the built-in `168.192.in-addr.arpa`.

A stopped zone keeps its name alone (`05-dynamic-updates.md`), so the checks across the set read no
DNAME, alias, target or ANAME of it. A chain or a target that enters it ends there. It still covers
the names at and below its apex. So a DNAME that it hides stays hidden, and an owner of an outer
zone under it is not read. Its apex still counts, so a stopped zone below a DNAME of another zone is
refused. Each rule has a test with a stopped zone, beside a control.

`check_chains` counts a DNAME as a link of a chain, and the bound of eight links stays. A DNAME loop
needs a mapping from one owner into a name below another owner and back. The check walks the graph of
owners whose targets sit below an owner, and refuses a cycle. Each owner leads to one owner at most,
the one at or above its target. So a walk from each owner finds its loop or its end. `Zone` walks the
owners of one zone, and `Zones::new` walks them across the set, because a loop can cross zones. Take an
owner where the shortest name below it maps past 255 octets. Every rewrite there is YXDOMAIN, so
that owner leads nowhere.

Both walks of the aliases, in `Zone` and in `Zones::new`, take the names of a zone in the order of
their keys. So a zone with two names at fault is refused for the same name on every run. The names
sit in a map whose walk takes another order in each map. The fuzz target `zone_update` found an
update whose zone after loops through `ns` and `nas`, and its two modes named the loop apart. The
count of the DNAME links into each alias finds the first name past the bound in the same order, by
one pass over the names of each zone, with no second sort. `Zone` takes the first step of each chain
once, as it picks the names that start one.

A query below a DNAME owner starts a chain at a name that no file holds. `Zones::new` walks a chain
from one made-up name below each owner, one label of one byte, which counts the DNAME links and any
wildcard alias. A query can also map onto a name that starts a chain of aliases. So each such name
adds the most DNAME links that lead into a target above it. Review found a chain of nine DNAME links
that passed without these two walks. The second count ignores the length of the names on the way. It
can refuse a chain near the bound whose names pass 255 octets before the aliases, which no query
follows whole. That corner needs names close to the longest a name can be.

### The pipeline

`answer_in_zone` in `crates/pipeline/src/lib.rs` gains three arms:

- `Found::Referral` can come after an alias, where a CNAME or a DNAME target sits below a cut. The
  aliases already in the answer section stay there, and AA stays set, because the first owner is in
  the zone. The authority section and the additional section then hold the referral, as BIND does.
  The route below the cut is asked for the target name.
- `Found::Referral` first asks whether a route below the cut serves this client (below). Where none
  does, it builds `Answer::referral(cut)`. AA is clear, and the answer section is empty. The
  authority section holds the NS set. The additional section holds the in-domain glue and then the
  sibling glue. After them come the addresses that the zone holds as data for a server outside the
  cut. RFC
  1034 section 4.3.2 step 3b asks for whatever addresses are available. Only the first group is
  required. The answer marks how many of its additional records are required, and the
  truncating writer sets TC rather than drop one of them. `Message::set_required_additionals`
  carries the count to the writer. A TSIG record counts as required too, because a signed
  message without it reads as one that was never signed.
- `Found::Rewritten` pushes the DNAME and the CNAME, and routes the mapped name the way a CNAME
  target is routed today. So a mapped name in another local zone continues there, and one outside
  every zone goes through `chase_outside` with the rights of the client.
- `Found::TooLong` answers YXDOMAIN with the DNAME in the answer section.

A DS question can name the apex of a zone that this server holds. It goes to the zone of the parent
where this server holds that zone too and the parent holds a cut at that apex. Phase 04 allows two
nested zones with no cut in the parent, such as `home.arpa` and `iot.home.arpa`. There the child's
apex is not a name of the parent at all, and the parent answers NXDOMAIN. A resolver that follows
RFC 8020 then denies the whole child. So without a cut, the child answers its own DS question with
NODATA, as in phase 04. `Policy::route` holds this rule beside `ds_goes_upstream`.

`Answer::with_addresses_in` adds the additional section of step 6 to a local answer: the A and AAAA
records, in the same zone, of each host that an NS, MX or SRV record of the answer names. A host
below a cut adds nothing. Feature 02 adds the targets of
the types that it brings.

### The route below a cut (ADR-067)

A `[[forward]]` at or below a cut is now allowed. A client that has recursion and sets RD gets the
answer. It comes through that forward or a stub where one covers the name, and through the ordinary
route otherwise. Every other client gets the referral. RFC 1034 section 4.3.1 gives a client that asks for
recursion an answer, a name error or a temporary error, never a referral. `config` changes the refusal of a nested forward in
`crates/config/src/cross_file.rs`: a forward inside an operator's zone is refused unless a cut of that
zone is at or above the suffix of the forward.

The route order of `12-reverse-forwarding.md` stays the same: `Policy::route` finds the operator's
zone before it asks `forward_for`. So the decision sits in the `Found::Referral` arm of
`answer_in_zone`, after the lookup found the cut:

1. RD is set, the client is on the recursion list (`11-first-deploy-safety.md`), and this server
   resolves anything, which is what the RA bit says. Then the query takes
   the route that a name of no zone takes, through `ask_elsewhere`, with the deadline of the request.
   That is a `[[forward]]` or a stub zone (`07-zone-types.md`) that covers the name, at or below the
   cut or above it. `in-addr.arpa` above a zone that delegates a part of `168.192.in-addr.arpa` is
   such a forward. Without one, it is the forwarders or the walk from the root. The answer
   is not authoritative, so AA is clear. A public delegation such as a CDN resolves this way. A
   private delegation does not, because the public tree does not hold it. The manual says that such a
   cut needs a `[[forward]]` or a stub at or below it.
2. Otherwise: the referral.

**Signatures below a cut.** A forward checks signatures by default, and its answers go through the chain of
trust. Each chain question goes through `Policy::chain_route`, which picks the operator's zone first.
So `DS sub.example.com` reaches the local zone, and today that answer counts as no answer: the chain
is unresolvable and the client gets SERVFAIL.

The zones of this server are unsigned until phase 13, so no chain of trust passes through them. A
chain question at or below the apex of a primary zone of this server reads as Insecure: the
operator's own zone takes the place of a signed parent. A stub zone holds no data, so the rule is
about primary zones alone. Under a stub with no primary zone above it, the chain questions go to the
walk of the stub. The DS question at the apex of the stub goes to the route above it. For a stub
such as `corp.example`, that is the public route. So `dnssec = "validate"` on such a stub checks signatures. A forward or a stub at a cut then answers without the AD
bit, whatever its `dnssec` says. A negative trust anchor below such a cut stays refused by
`no_negative_anchor_lands_where_nothing_validates`, because nothing there checks a signature. Phase 13 signs
the zones and revisits this rule. The state is `Insecure(Unsigned::Operator)`, the state of a negative
trust anchor. Both are an operator's choice, and neither is kept in the cache or a snapshot.

### The limits

Phase 04 bounded a zone for a house. A public domain is larger, and the bounds move:

| Limit                          | Phase 04 | Now       | Because                                                       |
| ------------------------------ | -------- | --------- | ------------------------------------------------------------- |
| Zones of an operator           | 50       | 200       | A small hosting setup, and still one screen of `zone list`    |
| Records per zone               | 10,000   | 100,000   | A large domain written by hand, or a reverse zone of a /16   |
| Names per zone                 | 50,000   | 300,000   | Three names per record leaves room for deep names             |
| Records in all zones together  | none     | 1,000,000 | One budget for memory, whatever the number of zones          |
| Names in all zones together    | none     | 3,000,000 | Three names per record, as in one zone                        |

The last row is new, because the per-zone limits alone allow twenty million records. A record held in
memory costs about 150 bytes with its share of the maps, so one million records cost about 150 MB.
That fits a Raspberry Pi 4 with room for the cache.

The last row came from review. Without it, two hundred zones of a few thousand deep records each
name sixty million names inside the budget of records.

The two budgets count records and names, not bytes. Every record comes from a line, so the bound of
the text of a generation also bounds the bytes of the records. A name above an owner comes from no
line of its own, so the text does not bound it. Each costs its key and a slot of a set: under 100
bytes for a name of typical length, and about 300 bytes for a name near 255 bytes. So three million
names cost under 300 MB in a typical set, and up to about 900 MB in a set built of the longest names.
A reload holds two sets while the new one compiles, because the old one answers until the new one
is published. So that worst case needs a Raspberry Pi 4 with 4 GB. A count is what an operator can
read in a refusal, so the budget stays a count.

`zone::Budget` holds both rows, as `MAX_SET_RECORDS` and `MAX_SET_NAMES`, and refuses with
`ZoneError::TooManySetRecords` or `ZoneError::TooManySetNames`. `config` adds each zone to it as the
zone compiles, so a set past the budget stops at the zone that passes it, with at most one zone
more in memory. `Zones::new` adds them all again. The served zones of this build hold a few records
each and do not count. A stopped zone keeps its name alone, so it holds and spends nothing. The
check of an update, of a generation and of the start read a zone stopped for its journal that way.
A zone held stopped whose journal replays is read with its replay. The check of a generation and
the check of an update both read it so (`05-dynamic-updates.md`).

The text of the master file of a zone is bounded at 16 MiB, and `04-zone-files.md` holds that
bound. 100,000 records with long names and their comments fit in it, PTR records with long targets
included. It was 4 MiB before, which refused 100,000 such PTR records by the bound of the text.

## Tasks

- [x] `dns_proto::text::Word`, which the tokenizer of `zone` now produces, and `RData::from_text` in
      `dns-proto` (ADR-066), with the `Display` of `RData` as the writer. The reader of the seven
      types of phase 04 moves there from `zone/src/master.rs`. Each type has a round trip test
      through the text and the wire. The design of the pair is in `02-record-catalog.md`. It lands
      here, because DNAME and DS need it first.
- [x] `RData::Dname` in `dns-proto`, with its wire codec, its text pair (ADR-066) and the canonical
      form, which folds the target to lower case (RFC 4034 section 6.2). DS gains its text pair too,
      because a cut holds it. The text pairs of the other types come with `02-record-catalog.md`.
- [x] The readers of DNAME data move from `RData::Unknown` to `RData::Dname`:
      `crates/resolver/src/step.rs`, and in `crates/pipeline/src/lib.rs` the rebinding check and
      `dname_rewrite`, which `without_volunteered` uses. A DNAME from upstream that stays opaque has
      no target: the rebinding check reads the root, and the walk and the strip read nothing. A
      test with an upstream DNAME answer holds each reader, because a reader left behind returns
      nothing and fails quietly.
- [x] The rebinding check knows the cuts. `Policy::local_answer` and `LeadsTo::of` in
      `crates/pipeline/src/lib.rs` read `Found::Referral` as follows. A name below a cut takes the
      `rebind_protection` of the route that a recursive query for it takes: a `[[forward]]` or a
      stub that covers it, at or below the cut or above it, as a forwarded suffix does today. A name
      below a cut that no forward or stub covers counts as outside: its recursive query goes to the
      ordinary route, and a client without recursion gets a referral alone. An upstream answer that carries
      addresses for it already goes through the check of addresses. `Found::Rewritten` reads as an
      alias to the mapped name, `LeadsTo::Alias`, so the check follows a local DNAME as it follows a
      CNAME. `Found::TooLong` reads as outside. The stub half of the rule comes with the stub zones
      of `07-zone-types.md`.
- [x] `Cut`, `cuts`, `dnames` and `glue` in `Zone`, built by `compile`, with the glue kept out of
      `names` and `empty`, and the owners of cuts and DNAME records feeding `empty` and `MAX_NAMES`.
      The ANAME owners of `03-aname.md` do the same with the ANAME map. The owner of a cut is an
      existing name for the closest encloser of `wildcard_source`. `chain_alias` and the alias check
      of RFC 2181 stop at a cut. So a target below a cut never reads as covered by a wildcard above
      it. `DataAtCut` and `BelowCut` come with it, and `Zone::read` keeps `NsBelowApex`.
- [x] The refusals of the table above, `DsPlace` and `DsDigestLength`, each with a test. The refusal
      of a DNAME loop comes with the DNAME chain check. `manual/zones.md` names them with the task
      that lets `Zone::read` take them.
- [x] The DNAME chain check, with a loop through two owners refused.
- [x] The walk from the apex down, behind the flag for zones with no cut and no DNAME.
- [x] `Found::Referral`, `Found::Rewritten` and `Found::TooLong`.
- [x] `Answer::referral` with AA clear and the required glue marked, and TC from the truncating writer
      where required glue does not fit.
- [x] The truncating writer (`write_within` in `crates/dns-proto/src/message.rs`) drops an optional
      additional record without setting TC, and sets TC only where a required record does not fit.
      RFC 2181 section 9 forbids TC for extra information. Before this task, any dropped record set it.
- [x] The DS question at a cut, and at the apex of a child zone that this server also holds.
- [x] DNAME in `answer_in_zone`, with the mapped name routed like a CNAME target.
- [x] The additional section of step 6 for NS, MX and SRV targets in the same zone.
- [x] The route below a cut in the `Found::Referral` arm, with the two steps above, for the question
      name and for an alias target.
- [x] A referral after an alias keeps the aliases in the answer section with AA set.
- [x] `Zone::read` takes a cut, and the master file reader takes DNAME and DS. The section on refusals
      of `manual/zones.md` names each refusal of this file, and the section on what the server does
      not do drops delegation. `config` logs each `ZoneWarning`, which this task can test.
      `manual/configuration.md`, the comment of `[[forward]]` in `crates/config/src/defaults.rs`
      and the advice under the refusal of a forward in `manual/troubleshooting.md` allow a
      `[[forward]]` at or below a cut, and say that a cut to a server inside the network needs one
      or a stub. A test of `load` and one of a command accept a forward below a cut that
      a zone file writes.
- [x] `Policy::chain_route` and `chain_store` read a chain question at or below the apex of a primary
      zone as Insecure, for the reason under "Signatures below a cut". The pipeline calls
      `Chase::hear_local` where `chain_route` finds a zone of this server for a chain question. The stub half of the
      rule comes with the stub zones of `07-zone-types.md`.
- [x] `config` allows a `[[forward]]` at or below a cut, and still refuses one at a name the zone
      holds as data (ADR-067). `12-reverse-forwarding.md` says so. `manual/configuration.md` says so
      with the task that lets `Zone::read` take a cut, because no zone of an operator holds one
      before it.
- [x] The new limits, the budget across zones, and `manual/zones.md`.
- [x] A benchmark of the lookup in a zone with cuts, recorded in `docs/99-reference/benchmarks.md`.
- [x] The fuzz target `zone_read` builds zones with cuts and DNAME owners, and asserts that a name
      below a cut never answers data. The task that lets `Zone::read` take a cut added the
      checks of a name at and below a cut and below a DNAME owner, because the target failed on a
      cut without them. This task added the seeds with cuts, glue, a DS set and DNAME owners.
- [x] A differential test against BIND: the same zone files in `named` and in this server, the same
      list of questions, and the sections compared without their order. `named.conf` sets
      `recursion no;` and `minimal-responses no-auth;`, the policy of this server: no NS set beside a
      positive answer, and the additional section kept. It runs in a container, by
      hand and from a workflow that runs by hand. `differential/` holds it, and `extended-checks.yml`
      is the workflow. All 60 questions agree with BIND 9.20, apart from two choices of this server
      that `differential/README.md` names. In a referral, this server adds the addresses of a
      server outside the cut, as RFC 1034 section 4.3.2 step 3b asks, and BIND leaves them out.
      Where the in-domain glue does not fit, this server sets TC, as RFC 9471 section 3 asks, and
      BIND leaves part of the glue out without TC.
- [x] `docs/00-project/03-rfc-index.md`: the rows of RFC 6672 and RFC 9471 gain phase 09, and the
      note of RFC 6672 names the deviation of `05-dynamic-updates.md`. RFC 9499 and RFC 3007 gain
      rows. RFC 1034 and RFC 4592 say what this file adds.
      `manual/rfcs.md` gets the same change for the operator. The index carries the status alone, so
      the notes are the section "What this file adds to the RFCs" above. RFC 9471 is `done`, and
      RFC 9499 is `partial`.
- [x] The chain checks walk the names of a zone in the order of their keys, so a loop is refused
      for the same name on every run. The fuzz target `zone_update` found the two modes of an
      update naming one loop by its two names. Tests: a loop of two aliases, a loop across two
      zones, and the input of the fuzz target in `fuzz/regressions/zone_update/`.
- [x] The count of the DNAME links into each alias names the first alias past the bound in the order
      of the keys, by one pass with no second sort, and `Zone::check_chains` takes the first step of
      each chain once. Review of the order found the third pass untested and its sort done twice
      (CL-001, CL-002). Tests: eight DNAME links into two aliases, `a` and `b`, which name `a` on
      every build. `with_zone/1m-cname` and `with_zone/1m-cname-dname` in the benchmark of updates,
      recorded in `docs/99-reference/benchmarks.md`.
- [ ] The live check: a public domain delegated to this server, with a delegated subdomain, passes
      Zonemaster and DNSViz without an error
      (a manual test of the maintainer, on a machine with a public address; the steps are in
      "Live checks" of `00-phase.md`. It does not hold the end of the phase. Parked until Tadoru
      serves the homelab, 2026-10-22).

## Testing

- **A referral for a name below a cut**, for a client with RD clear or without recursion.
  `a.sub.example.com` in a zone that delegates `sub` answers
  NOERROR, AA clear, no answer records, the NS set in authority and the glue in additional.
- **A referral for the cut itself**, for an A question and for an NS question, with RD clear.
- **DS at the cut is the parent's answer**, with AA set. With no DS set, NODATA and the SOA.
- **DS at the apex of a child that this server also holds** comes from the parent zone.
- **A child that this server holds answers itself.** Take zones for `example.com` and
  `sub.example.com`, with a cut at `sub` in the first. An NS question and an A question for
  `sub.example.com` and below answer from the child with AA set. A DS question at `sub.example.com`
  answers from the parent.
- **Required glue sets TC.** A referral with thirteen servers inside the cut and long names, asked
  over UDP with a 512-octet limit, comes back with TC set. The glue goes a set at a time, so the sets
  that fit stay whole, and no server keeps part of its addresses.
- **A forward at a cut with the default `dnssec` answers**, without the AD bit, and so does a stub at
  a cut.
- **An outside alias into a local DNAME is dropped.** With `lan.example.com DNAME home.arpa.` and
  `nas.home.arpa A 192.168.1.10`, an upstream answer `evil.example CNAME nas.lan.example.com` is
  dropped by the rebinding check.
- **A public answer below a delegated cut passes.** An upstream alias to `edge.cdn.example.com`,
  where `cdn` is a cut with no route, passes the name check.
- **DS at the apex of a nested zone without a cut** answers NODATA from the child.
- **An outside alias into a forwarded cut is dropped.** With `corp` a cut of `example.com`, forwarded
  with `rebind_protection = false` to a server inside, an upstream answer `evil.com CNAME
  dc1.corp.example.com` is dropped by the rebinding check.
- **A CNAME into a cut**, asked with RD clear, answers the CNAME with AA set, the NS set of the cut in authority and its
  glue in additional. So does a DNAME whose mapped name sits below a cut.
- **Sibling glue is accepted.** An address below cut `a` that only the NS set of cut `b` names reads,
  and the referral of `b` carries it.
- **A forward above the cut lends its rebinding setting.** With `[[forward]] in-addr.arpa` and
  `rebind_protection = false`, an upstream alias to a name below the cut at `1` of
  `168.192.in-addr.arpa` is dropped by the rebinding check.
- **A forward above the cut answers a recursive client.** A `[[forward]]` for `in-addr.arpa` and a
  zone `168.192.in-addr.arpa` with a cut at `1`: a recursive client below the cut gets the answer of
  that forward, and a client with RD clear gets the referral.
- **A referral carries an address of a server outside the cut** where the zone holds it as data.
- **Sibling glue is dropped first.** The same referral with room for the in-domain glue alone has no
  TC and no sibling glue.
- **A name above a cut is an empty non-terminal.** With a cut at `a.b.example.com`, a question for
  `b.example.com` answers NODATA, also beside a wildcard `*.example.com`.
- **A target below a cut is not a wildcard alias.** With a cut at `sub` and `*.example.com CNAME
  other.`, an MX target `mx.sub.example.com` is accepted.
- **An NS set at a wildcard owner is refused**, in a file and through an update.
- **Occluded data is refused**, for a TXT record below a cut and for an A record at the cut that no
  NS of the cut names.
- **A server named by its own cut gets its glue.** `sub.example. NS sub.example.` with an A record at
  `sub.example.` answers a referral with that A record in the additional section.
- **A cut that no resolver can follow is refused.** A cut with two in-domain servers and no glue is
  refused. A cut with one of those beside a server outside the cut is accepted with a warning.
- **A wildcard does not cross a cut.** With `*.example.com` and a cut at `sub`, a name below `sub`
  gets the referral.
- **DNAME maps a name below the owner** and answers the DNAME, the CNAME with the DNAME's lifetime, and
  the data of the mapped name.
- **A DNAME at the apex maps every name below it**, and the apex answers its own SOA and NS set.
- **DNAME does not map its owner.** A question for the owner gets the owner's own data.
- **A mapping past 255 octets answers YXDOMAIN.**
- **A DNAME loop is refused**, and so is data below a DNAME owner.
- **A child zone below a DNAME is refused.** A zone for `x.old.example.com` beside a zone whose
  `old.example.com` holds a DNAME fails the check of the set (RFC 6672 section 2.4). An update that
  adds such a DNAME is REFUSED for the same reason.
- **The additional section carries the addresses of an MX target** in the zone, and none from another
  zone.
- **A positive answer carries no NS set in authority.**
- **A forward at a cut is accepted.** For one cut and one name, a client on the recursion list with RD
  gets the forwarded answer. The same client with RD clear gets the referral, and so does a client
  outside the recursion list with RD set.
- **A recursive client below a cut with no route gets the answer.** With `cdn` delegated and
  `www CNAME www.cdn.example.com`, a client on the recursion list with RD gets the CNAME and the
  addresses from the forwarders, not a referral.
- **The differential test agrees with BIND** on every question of its list, apart from the two
  choices that `differential/README.md` names: the addresses of a server outside the cut in a
  referral, and TC where the in-domain glue does not fit.
- **`dig` against a running server:**

```bash
dig @127.0.0.1 www.sub.example.com A +norec     # referral: NS in authority, glue in additional
dig @127.0.0.1 sub.example.com DS +norec        # the parent's DS set, AA set
dig @127.0.0.1 x.old.example.com A +norec       # DNAME, synthesized CNAME, then the data
```

## References

- `04-blocking-and-first-deploy/10-local-zone-lite.md` - the lookup this file extends.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - the four routing classes, and the nested
  forward that ADR-067 allows below a cut.
- `05-recursive-resolver/01-iterative-resolution.md` - the walk that reads the referrals this server
  writes.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) sections 4.2.1 and 4.3.2 - zones, cuts and
  the lookup.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 3.1.4.1 - DS at a cut.
- [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) - wildcards, and cuts.
- [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) - DNAME.
- [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) - glue in referrals.
