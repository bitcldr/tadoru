# ANAME

Tracked in [#186](https://github.com/bitcldr/tadoru/issues/186).

## What

An ANAME record says that a name has the addresses of another name. `example.com. ANAME
lb.provider.net.` makes `example.com` answer A and AAAA questions with the addresses of
`lb.provider.net`, owned by `example.com`. It works at the apex, where a CNAME cannot stand, and it
works beside other records at the same name.

No RFC defines ANAME. The reference server, PowerDNS and several hosted services offer the same idea under the
names ANAME, ALIAS and CNAME flattening. This server keeps ANAME inside the zone (ADR-068). A task of
the server looks up each target on its own timer, and a query reads the last result. No question can
ask for an ANAME, and no answer carries one.

## Why

A domain behind a content delivery network or a load balancer gets a host name from the provider.
The provider changes the addresses behind that name. A CNAME follows those changes, but a
CNAME cannot sit at the apex: the apex holds the SOA and the NS set, and a CNAME owner holds nothing
else (RFC 1034 section 3.6.2). So `www.example.com` can follow the provider and `example.com` cannot.

Without ANAME, an operator copies the provider's addresses into an A record, and the domain breaks
the day the provider moves.

## Spec

There is no RFC. The IETF draft `draft-ietf-dnsop-aname` expired in 2020 without a type number. So
this file is the definition, and the manual says that the record is particular to this server.

### What the master file holds

- The type is written `ANAME`, and the data is one name: `@ IN ANAME lb.provider.net.`
- ANAME has no type number. The generic form of RFC 3597 cannot express it, so it is refused there.
- A name can hold several ANAME records. Their targets form one address set.
- A name with an ANAME holds no A and no AAAA record. The ANAME is the source of both.
- A name with an ANAME holds no CNAME, as with any other data (RFC 1034 section 3.6.2).
- An ANAME at a cut, below a cut, or below a DNAME owner is refused, like any data there
  (`01-zone-lookup.md`).
- An ANAME at a wildcard owner is allowed. The flattened set answers every name that the wildcard
  covers.
- A server with no route for a target is refused: a zone with an ANAME whose target lies outside
  every zone of this server, on a server with no forwarders and no recursion. Such an owner
  answers SERVFAIL forever.
- A target at or below a cut of a zone of this server resolves like a name of a client that has
  recursion and sets RD (`01-zone-lookup.md`): through the route that a name of no zone takes. That
  is a `[[forward]]` or a stub that covers the target, at, below or above the cut, and otherwise the
  forwarders or the walk. The task asks as the server, so it passes the first step of
  that rule. A server with no such forward or stub, no forwarders and no recursion has no route
  for it. The rule above refuses such a target.
- One name holds at most eight ANAME records, and all zones together hold at most 1,000 ANAME owners.
- A target whose route is a `[[forward]]` or a stub can be read only by clients on the recursion
  list. Such a target is refused unless the `query_from` of the owner's zone lies inside each
  recursion list of a transport that this node listens on: `allow_recursion`, and
  `encrypted_allow_recursion` where an encrypted listener exists. In practice that is the narrower of
  the two. Otherwise a public owner hands the private answers of that route to everybody.
- A target in a zone of this server must be readable by every client that can read the owner. The
  `query_from` of the target's zone must cover the `query_from` of the owner's zone
  (`08-zone-defaults.md`). The rule holds for every zone of this server that the chain from the
  target reaches through a CNAME or a DNAME. The first zone alone is not enough. Otherwise the flattened set hands the addresses of a narrowed zone to
  clients that the zone refuses. Such a target is refused.
- A target never leads to an ANAME owner. A target that is an ANAME owner of a zone of this server,
  that a wildcard ANAME owner covers, or that reaches one through a local CNAME or DNAME, is refused
  while the set of zones is checked. So `*.example. ANAME foo.example.` is refused. A lookup of the
  task that meets an ANAME owner on its chain at run time fails. An outside alias that changed to
  point at one is the case. A lookup never reads another flattened set. Without the rule, two owners
  that point at each other feed each other the last good set, and the old addresses never leave.

### What a question at the owner gets

- **A or AAAA.** The addresses of that family from the flattened set, owned by the name that was
  asked for, with AA set.
- **ANY.** The records of the name and the flattened addresses of both families. Never an ANAME.
- **Any other type.** The ordinary answer of the zone: the records of that type, or NODATA.
- **A family with no address.** The targets resolved, and none has an address of that family. The
  answer is NODATA with the SOA, the same as a name with no record of that type.
- **No set.** No lookup succeeded within the stale limit. The answer is SERVFAIL with the Extended
  DNS Error 14, "Not Ready" ([RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) section 4.15).

### The lifetime

The lifetime of a set is the smallest of these numbers: the TTL of the ANAME records, and the time
left on each record of each target's chain at the moment the task read it. The chain counts every
CNAME and every DNAME on the way, not only the address records at its end. A short-lived alias over a
long-lived address then gives a short lifetime. A family that answered NODATA counts too, with the
lifetime of that negative answer (RFC 2308 section 5). So an AAAA record added at the target appears
within the negative lifetime, not at the next lookup of the A records. One set has one lifetime, whatever the
number of targets (RFC 2181 section 5.2).

The lifetime of an answer is the time left until the lifetime of the set ends, so no client holds
the set past the lifetime of its sources. The task looks up again at nine tenths of
the lifetime (below). A lookup that succeeds before the end replaces the set while it is still fresh.
A set past its lifetime whose next lookup has not failed stays fresh for 30 more seconds, the time
that lookup has to replace it, and answers with a lifetime of zero then. A set whose lookup failed is
stale from the end of its lifetime. The clock alone decides, whether the lookup runs or
not. A set that no new set replaced by then is stale, whatever its lookup does later. So a set goes stale where a lookup failed, or where no lookup succeeded within 30 seconds of
the end of the lifetime.

A stale set answers with a lifetime of 30 seconds, inside the stale limit. The 30 seconds are the
figure of [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) section 4 for a stale answer.
The lifetime never reaches past the stale limit: a query a few seconds before the limit gets those
few seconds.

## Design

### The zone holds the targets, and the query path holds the result

`Zone` keeps ANAME records in a map of their own, by owner key. They are not in `names`, so the
lookup never answers one. The owner is a name of the zone. It is in `names` with its other records.
An owner that holds an ANAME alone is in `empty`, the names that hold no record, so the lookup reads
it as a name that exists.

`Found` gains one answer:

```rust
pub enum Found<'a> {
    // ...
    /// An A, AAAA or ANY question at an ANAME owner. The query path reads the flattened set.
    Flattened { owner: &'a Name<'static>, data: Cow<'a, [Record<'static>]> },
}
```

`data` holds the other records of the owner for an ANY question, and is empty for A and AAAA. For
a wildcard owner, the records are named `*.<something>`. So the zone copies each one with the
question name, as it does for `Found::Made`, and the records of an owner itself stay borrowed. The
first plan had the pipeline rename them. The zone already does that for every other wildcard
answer, so one place does it. `owner` is the name that keys the set: the wildcard owner, for a name
it covers.

`pipeline` holds the results:

```rust
/// The last good address set of each ANAME owner, written by the flattening task and read by a
/// query. One pointer for the map of owners, and one pointer per owner for its set.
pub struct Flattened {
    slots: ArcSwap<HashMap<OwnerKey, Arc<ArcSwapOption<FlatSet>>>>,
    /// The revision that the last reload handed over. A write of a set and a hand-over take this
    /// lock, and a query takes none.
    revision: Mutex<u64>,
}

pub struct FlatSet {
    a: Vec<Ipv4Addr>,
    aaaa: Vec<Ipv6Addr>,
    /// When the lifetime of the set ends. An answer counts down to it, and a set past it that has
    /// not failed answers with zero for 30 seconds.
    expires: Instant,
    /// When the set is dropped.
    stale_until: Instant,
    /// Whether a lookup after the one that made the set failed. A failed set is stale past its
    /// lifetime, and so is one that no new set replaced within 30 seconds of it.
    failed: bool,
}
```

`OwnerKey` is the id of the zone and the name of the owner, so two zones never share a set. A query
reads the map once and never waits. `DnsService` holds the map behind an `Arc` and hands it to the
flattening task. A query takes the set out of the map as an `Arc`, so it builds its answer with no
lock held.

The first plan swapped the whole map at each write. The task writes a set after each lookup, and a
target with a lifetime of 5 seconds is looked up every 4.5 seconds. With 1,000 owners, each write
copied the map of 1,000 owners. So each owner has a slot of its own, and a write to an owner that
the map holds swaps that slot alone. The map is copied only where an owner comes or goes.

`add` makes the slot of an owner, `insert` writes a set into a slot that exists, and `remove` drops
the slot. A write never makes a slot. A lookup can end after its owner is gone, and its set then
finds no slot, or a slot that nothing reads, so it cannot bring the owner back.

A question with no set within its stale limit answers SERVFAIL with Extended DNS Error 14. NODATA
there would stay in the cache of a resolver after the set arrives.

`lifetime_of` gives the lifetime of one answer of a lookup: its shortest record, aliases included,
and the lifetime of its denial where it holds no record of the type asked for. The task takes the
smallest of these over every answer, and the lifetime of the ANAME records. `FlatSet::read` makes
the set of one lookup from the time of the read and that lifetime, and `FlatSet::with_failed` marks
it after a lookup that failed.

`FlatSet::ttl_at` holds the lifetime rule. A fresh set answers with the time left, never past its
stale limit. Past its lifetime, a set whose next lookup has not failed answers with zero for
`LOOKUP_WAIT`, 30 seconds, the time that lookup has to replace it. A failed set, and one that no
new set replaced within the wait, is stale, and answers with 30 seconds, never past its stale
limit. A lifetime under two seconds
answers with zero from the read on. The wait is in the query path, so a task that stopped, or a
timer that never fired, cannot keep a set fresh until its stale limit. The first plan named the end
of the lifetime `fresh_until`, and `expires` replaced it, because a set past it can still be fresh.

The rebinding check follows an alias from outside into the zones of this server
(`04-blocking-and-first-deploy/11-first-deploy-safety.md`). An ANAME owner leads where its targets
lead and where its set leads, for the family asked for. `Policy` does not hold the map of sets, so
the check takes it from `DnsService` as an argument.

The targets come first, each read as the flattening task asks it: A and AAAA. A target in a local
zone leads where its records lead, and a target behind a `[[forward]]` without rebinding protection
leads inside. A name in `rebind_allow` on the way leads inside too, at the target or behind a local
alias, because the task can get an address of this network for it. `Policy::target_leads_inside`
holds that walk. The set alone is not enough. A set changes without a revision, and an answer from
the cache is read again only as it leaves, with the set of that moment. Before the first lookup of
the flattening task, there is no set at all. So a target that can lead inside makes its owner lead
inside, with or without a set, and no decision waits on a lookup.

The targets are read with no map of sets, so an ANAME owner met on the way reads as leading inside.
The zones refuse a target that leads to an owner, so that is a shape that changed, and refusing is
the safe answer. It also ends each walk at the first owner, which an HTTPS record in AliasMode
could otherwise lead back to.

Then the addresses of the set, through `LeadsTo::of_set`. A set counts until its stale limit, fresh
or not, because a stale set can still answer. A set from a target outside passed the rebinding check
of the lookup, so it agrees with the targets. The set stays in the rule as a second reading of the
same fact.

### Where each rule is checked

The master file reader returns the ANAME records apart from the records, in `master::File`. An ANAME
has no type number, so no `Record` can hold it. `Zone::compile` groups them by owner into the ANAME
map. It refuses an owner beside an A, AAAA or CNAME record, at or below a cut, below a DNAME owner,
or with a ninth target. A name that holds an ANAME alone goes into `empty`, with each name above it
that holds nothing. So it counts toward `MAX_NAMES`, and it answers NODATA until `Found::Flattened`
answers its addresses.

`Zones::new` refuses a target that leads to an ANAME owner, and more than 1,000 owners in all zones.
It follows the chain from each target through the zones of the set, one CNAME or DNAME step at a
time. `Zone::check_targets` runs the same walk in one zone, for `tadoru config validate`. A deeper
zone of the set can answer for an owner. That owner is never flattened, so neither check reads its
targets.

The rule of the route needs `server.toml`, so `config::cross_file` holds it. `Zones::exit` gives the
name where the chain from a target leaves the zones of the set: a name of no zone, or one at or
below a cut. A chain that enters a stopped zone ends there, because such a zone answers SERVFAIL for
every name in it (`05-dynamic-updates.md`). The owners of a stopped zone need no route either,
because such a zone flattens nothing. The check of the route reads an owner as the query path does
(`Zones::covering_query`). The query path answers a name under `resolver.arpa` from the built-in
zone. So an owner there, in an operator's zone at `arpa`, needs no route. Before, the check read the
owner with `Zones::covering`, and such an ANAME was refused. A server with forwarders or recursion
has a route for every such name. Without them, a `[[forward]]` that covers the name is the only
route, and a target with no route is refused. `query_from` is read from `[zones]` and from each
`zone.toml` (`08-zone-defaults.md`). The first of the two rules above, a target in a narrower zone,
is checked with the set: `cross_file::no_aname_target_is_narrower_than_its_owner` reads every zone
of an operator that the local chain of the target reaches. The check again at each lookup holds both
rules, step 3 below. The second rule, a target behind a forward or a stub for a wider owner, is
checked with the set by `cross_file::no_private_aname_route_serves_a_wider_owner`. The check follows
the locally known CNAME and DNAME chain in the route order of `Policy::route`
(`Zones::exit_by_route`): `resolver.arpa`, an operator zone, the longest forward or stub after a cut
or where no operator zone answers, and only then another built-in zone or the ordinary route. At a
forward or a stub, the union of the networks of the owner zone's `query_from` must lie inside
`allow_recursion`, and inside `encrypted_allow_recursion` where this node has an encrypted listener
(`tadoru_core::Recursion::covers`, which `Policy::may_flatten` reads too). The rule reads the
allowed set of each list, deny entries applied (ADR-342 point 6, review A342-008): a denied subnet
inside the owner's `query_from` is a hole, so the list does not cover it, and an allow entry inside
that deny fills only the part it names. The rule was `dns_proto::IpNet::union_covers` on the
ranges of each list, which is the same answer for a list with no deny entry
(`11-console-parity/06-transport-settings.md`, task 4). The rule reads the
`node.toml` of the node that judges: the live callers pass the node of the revision being judged,
`check_set` reads the staged `node.toml`, and a generation of the history is left out, because a
rollback checks it whole at its time. A start refuses a configuration that breaks the rule, as it
refuses any other refused revision. Once a chain leaves locally known data, the set check cannot see
later outside aliases. `Policy::may_flatten` repeats the rule for every name observed during each
lookup, including a chain that leaves and later returns. In a cluster, one node can accept a
generation that another refuses for its own `node.toml`. Phase 14 decides how a generation is
judged.

### The flattening task

The binary runs one task, in `tadoru/src/aname.rs`. It holds a timer per owner:

1. For each owner, it asks for A and AAAA of each target through the query path, as the server
   itself. The question goes through the zones first, then the cache and the resolver, so a target in
   a local zone answers from that zone.
2. The question is not a client's question. It has no client group, so no blocklist applies, and no
   recursion list applies. The operator wrote the target, and the task is the only thing that can ask
   for it.
3. The task checks the `query_from` rule again at each lookup, for every zone of this server
   that the chain of that lookup reached, and the rule of a target behind a forward for every
   name of that chain that a `[[forward]]` or a stub answers. An outside alias can change after
   the configuration was checked, and point into a narrower zone or out to such a route. A lookup
   that breaks either rule drops the set, because its last value came by a way that the rule
   refuses now as well, and the owner answers Not Ready until a lookup passes.
4. An answer from outside goes through the rebinding check, with the setting of the route that
   answered it (`04-blocking-and-first-deploy/11-first-deploy-safety.md`). A target in a local zone
   is local data, and the check does not apply to it.
5. The task joins the addresses of all targets, removes duplicates, and sorts them, so the same
   addresses make the same set.
6. The next lookup is at nine tenths of the lifetime of the set after the read, at least one second
   and at most one hour after it. A lifetime of less than two seconds, zero included, counts as
   zero, and gets the next lookup one second after the read. So its 30 seconds below start at the
   read. Unless that lookup fails, such a set stays fresh for 30 seconds past its lifetime, the time
   that lookup has to replace it, and it answers with a lifetime of zero, so no client caches it. A
   set goes stale where a lookup failed, or where no lookup replaced it within 30 seconds of the end
   of the lifetime. The background budget bounds what a target with a short lifetime costs. A failed
   lookup tries again after 30 seconds, then after a time that doubles up to five minutes.
7. The stale limit is one day after the last success. A set past it answers nothing.

The check of step 3, as built. `DnsService::flatten_lookup_of` takes the zone of the owner, and
`Policy::may_flatten` reads the chain that the lookup read, the target first, through
`flattened::chain`. Each name takes the route of the query path. A name in a zone of an operator
needs a zone whose `query_from` covers that of the owner's zone, which is the rule of the check of
the set. A name at or below a cut keeps that rule for the zone of the cut, and then takes the
route of a name that no zone holds (`Policy::elsewhere`), as the query path answers it. A stopped
zone on the chain ends it, as the query path answers SERVFAIL there. A name that a `[[forward]]`
or a stub answers needs the `query_from` of the owner's zone inside `allow_recursion`, and inside
`encrypted_allow_recursion` where `Settings::encrypted_listener` says a listener reads that list.
`Node::encrypted_listener` gives it: DNS over TLS, HTTPS, QUIC or HTTP/3, or plain HTTP from a
reverse proxy, on an address or on `doh.sock`. The ordinary upstream and the zones that this build
serves itself need no rule. A zone of the owner that the running revision lacks fails the lookup
too. A broken rule is `pipeline::Forbidden`, which names it. The task drops the set of such a lookup
(`Flattened::forbid`), where any other failed lookup marks the set failed and keeps it, and the
warning of the streak names the rule. `flatten_lookup`, which the wait of DNS-01
calls, keeps no owner and checks neither rule. The plan had one method with the owner as an
argument. A second method leaves the DNS-01 wait as it was. Review found a name below a cut read
as its zone alone, and a refusal that only a debug line named.

A set is failed where any target fails, rather than where all of them fail. A partial set answers
with the addresses of some targets and hides the failure of the rest, which an operator cannot see
from outside. A target fails where its answer is not NOERROR: a target that does not exist fails,
as one that does not resolve does.

`DnsService::flatten_lookup` asks one question for the task. It takes the path of a client's
question that has recursion, under a group that tests nothing, as the server: no client address
counts, so no client rule applies and no client is charged. A lookup that meets an ANAME owner
answers SERVFAIL: a flag on the query fails a local chain at the owner, and an alias from outside
that leads to an owner fails the same way. So does a lookup whose chain enters a stopped zone, which
keeps its name alone and holds no owner to tell (`05-dynamic-updates.md`). The lookup routes each
name of its chain as the query path does, so a name under `resolver.arpa` is read in the built-in
zone. A lookup that misses the cache resolves under its own trigger, `Trigger::Background`: it takes
a place under half the cap, and charges no client's rate budget, because no client asked. A server
with a cap of one has no place for it, as it has none for a prefetch (ADR-039), so an owner whose
target is outside its zones gets no set there. A resolution that finds no place, or a full table of
questions in flight, asks nothing, and the lookup answers `Lookup::Skipped`. A local answer and a
cache hit need no place, so a target in a local zone refreshes under any load. With sixteen lookups
running, a due owner waits for one to end.
`DnsService::aname_owners` names the owners of the running revision that this server answers for.
It reads the zone of each owner through `Zones::covering_query`, as the query path answers it. So an
owner at or under `resolver.arpa`, in a zone of the operator at `arpa`, is not flattened, because the
built-in zone answers that name. The sets that a revision drops read the owners the same way.

The lookups of the owners run beside one another, sixteen owners at most, so a slow owner holds up
no other one. The targets of one owner are asked in turn, so an owner takes one place at a time. A
lookup that finds no place ends the turn of its owner at once. The owner tries again after one
second, then after a time that doubles up to 30 seconds, so a server under load gets fewer lookups.
A wait for a place would keep the lookup in flight, and an owner with a local target, which needs no
place, would wait behind it. A lookup of the server never takes stale data from the cache, and never
claims the prefetch of an entry, which belongs to the next client. An answer that failed validation
fails the lookup, as it is SERVFAIL to a client. A lookup reads the records of the chain of aliases
from the target alone: the addresses at its end, and the lifetime of the chain and of its denial. No
other record of the answer section counts. Each answer runs out at the time it arrived plus that
lifetime. The set is read when the last answer arrives. It is fresh until the first answer runs out,
and never past the read plus the lifetime of the ANAME records. So a slow target does not stretch
the lifetime of a fast one. A set counts as zero by the whole seconds of its answers, not by the
time left at the read, which is always a little less. The next lookup is due at nine tenths of the
time left at the read, and one second after the read at least. So a slow lookup that leaves little
time starts the next one a second later. A set read after its first answer ran out counts as zero:
it is the replacement of the last set, so it is not stale.

The task keeps one rule: every running lookup started from the owners of the revision that the task
follows. At each turn, and when a lookup ends, the task compares the revision in force with its own.
A new revision ends every running lookup, and every owner is due again at once. Each of those
lookups started from the owners of an older revision, so its result would be dropped, and ending it
at once frees one of the lookups in flight for a lookup that counts. An owner keeps its set until
its new lookup ends: a route of a target can differ under the new revision, and the reload drops a
set that the new revision forbids. A revision is an edit of the operator, because a dynamic update
makes none (ADR-070), so a lookup per owner is cheap. A new owner gets a slot in `Flattened` and a
lookup at once. An owner whose ANAME records changed loses its set, because the set of the old
targets is no answer for the new ones, and starts again. An owner that is gone loses its slot. A
lookup carries the revision it started from, and one that ends under another writes nothing. A
lookup that panics counts as a failed one, so its owner keeps going. The task keeps no copy of a
set: a failed lookup marks the set in `Flattened`.

The hand-over judges each set again. Each set records the chain of names that each of its
lookups read, the target first, with the type it asked: the chain that `flatten_lookup_of`
judged (`FlatSet::chains`). At the hand-over of a revision, the new policy runs
`Policy::may_flatten` on each chain for the zone of the owner (`Policy::keeps_set`), before any
query reads that policy, and a set whose chain fails is dropped. The publish of new zones after
a dynamic update does the same, because an update can add a cut. So a narrower recursion list, an
encrypted listener, a forward or a stub on the way, a wider `query_from` of the owner's zone,
and a cut that makes an unchanged forward answer a name of the chain each drop the sets that
they forbid, and only those. The drop of the rebinding settings and of changed ANAME records
stays. A set holds 16 chains at most, one per target and type, of at most `zone::MAX_CHAIN` + 1
names. A hand-over and a publish each move a fence (`flattened::Fence`), which a lookup of the
task reads when it starts. A lookup writes its set only where the fence did not move
(`Flattened::insert_read`), so a lookup across a publish of zones, which moves no revision, stores
no set that the new zones forbid. Review found the first rule, a list of the settings to compare,
missing a change in the shape of a zone, and then a set stored after the re-judge. The identity of
a cached answer leaves `encrypted_listener` out, because it says who may ask, as the recursion
lists do.

Each reload hands its revision to `Flattened` before queries read it. `DnsService::reload` calls
`Flattened::hand_over` just before it swaps the policy that queries read, and the commit step of the
binary calls `reload` inside the activation of `Live::publish_after`, before the snapshot pointer
moves. From the hand-over on, `Flattened::insert` refuses a set from any revision but the one handed
over. A write of a set and a hand-over take one lock, and a query takes none. So a lookup that
started before a revision and ended after the hand-over stores nothing, and the task starts that
lookup again. The abort in the task stays. The fence in `Flattened` covers a lookup that ends after
the hand-over and before the task reads the new revision.

A revision drops every set where a rebinding setting changed and its check is on: the check turned
on, another `rebind_allow`, `rebind_inside` or `rebind_nat64`, or another `rebind_protection` in the
`[[forward]]` map, a suffix that comes or goes included. A change that only widens the check drops
the sets too, because such an edit is rare and one lookup per owner is cheap. `dropped_after` in the
pipeline holds that rule, and compares each list as a set, so the same entries in another order keep
the sets. The check turned off, or another destination of a forward, keeps the sets, because the
check reads the route, not the address it went to. Without the drop, a failed lookup keeps the last
good set, which the new setting forbids, for up to a day. The `rebind_protection` of a stub joins
the rule with the stub zones (`07-zone-types.md`). Otherwise the hand-over drops the set of each
owner whose ANAME records differ between the two revisions, an owner that comes or goes included. So
no query reads the set of the old targets under the new records, also where a revision takes an
owner away and the next one brings it back before the task removed its slot.

The drop takes every set, not only the sets whose route changed, because a set does not record the
route of its lookup. A change of the rebinding configuration is rare, and each owner gets a lookup
at once. The drop runs inside the hand-over, so no query reads the new policy beside a set that it
forbids. An owner whose set was dropped answers Not Ready until its next lookup. The task makes
every owner due at once when it reads a new revision, so the lookups that the drop needs run right
after the publication. Another destination of a forward, another upstream, or a target whose route
moves from a local zone to the outside keeps the set until that lookup ends. Its addresses passed
the check of their route, and a lookup that fails keeps a set as stale, as it does for a record
deleted from a zone. A service that a builder makes with new settings gets a map of sets of its own,
as it gets a policy of its own.

The lookups spend from the background budget of ADR-039, the same budget as prefetch. So a zone with
many ANAME owners cannot starve the clients.

### What the operator sees

- `dns_aname_refreshes_total`, a counter with a `result` label: `ok`, `failed` for a target that
  failed or a lookup that panicked, and `skipped` for a lookup that found no place for background
  work or a full table of questions in flight. The spec had the first two. A skipped lookup is no
  failure, and without the third label a server whose cap leaves no place shows nothing.
- `dns_aname_sets`, a gauge with a `state` label: `fresh`, `stale` and `missing`.
  `FlatSet::state_at` reads the clock as `FlatSet::ttl_at` does: a set that answers with zero while
  its next lookup has time is fresh, and a set past its stale limit is missing. The task samples the
  sets every ten seconds, as the binary samples the size of the cache.
- A warning in the log for the first failed lookup of a streak, with the owner, the target, the type
  and the reason, which is the response code of the answer, and a line when a lookup reads the
  targets again. The spec had a warning for each failed lookup. A revision looks every owner up
  again at once, so that logged every broken owner at each edit, and the counter counts each failure
  anyway. The task logs and counts a lookup only where its result is settled: a lookup of a revision
  that the last reload did not hand over counts nothing and logs nothing. A panic is the exception:
  it is a bug, so each panic logs an error with its owner, also for a lookup that a revision ended,
  and it does not stand for the warning of the streak.
- `GET /api/zones/{id}` lists each ANAME owner with its state and the time of the last success
  (`07-zone-types.md` owns the route). As built, the task publishes `tadoru_core::AnameReport` with
  the revision it follows, at each revision and at each sample of the gauge, from the sample that
  sets the gauge. So a state is at most ten seconds old and agrees with `dns_aname_sets`. The time
  of the last success is that of the last lookup that wrote the set since the start, or since a
  revision changed the ANAME records of the owner. Revisions that the task did not follow one by
  one clear it too, because they can change the targets and change them back. The times of the
  report never move back where the clock steps back.

### Transfers and signing (ADR-068)

Phase 12 refuses to transfer a zone that holds an ANAME, and phase 13 refuses to sign one. A transfer
gives an external secondary the ANAME, which it cannot read, or a flattened set. That set goes stale
without a change of serial. Signing needs a new signature at each refresh. Each phase can lift
its refusal with a design of its own. `12-zone-replication/00-phase.md` and
`13-dnssec-signing/00-phase.md` carry the note.

## Tasks

- [x] `ANAME` in the master file reader and the ANAME map in `Zone`, with the refusals of the spec.
      The owners feed `empty` and `MAX_NAMES`, as the owners of cuts do. A target never leads to an
      ANAME owner, a target with no route is refused, and the generic form of the type is refused.
- [x] The refusal of a target in a narrower zone, at the check of the set, for every zone of an
      operator that the local chain of the target reaches through a CNAME or a DNAME.
- [x] The check of both rules again at each lookup, for every zone and route that the chain of the
      lookup reached (step 3 of "The flattening task" above), a name below a cut by the route of
      a name that no zone holds: `DnsService::flatten_lookup_of`. The hand-over, and the publish of
      new zones, judge each set again, and drop a set whose chain the new policy refuses.
- [x] The refusal of a target behind a forward or a stub for a public owner, at the check of the
      set. It reads `node.toml`, so `cross_file::check_zones` takes the node.
- [x] `Found::Flattened`: an A, AAAA or ANY question at an ANAME owner, a wildcard owner included.
- [x] `pipeline::Flattened`, and the answers of the spec: A, AAAA, ANY, NODATA and SERVFAIL with
      Extended DNS Error 14.
- [x] `LeadsTo::of` reads `Found::Flattened` through the addresses of `pipeline::Flattened`, so the
      rebinding check sees where an ANAME owner leads.
- [x] The lifetime rule, and the 30 seconds of a stale set.
- [x] The flattening task in `tadoru/src/aname.rs`: the timers, the join of the targets, the rebinding
      check, the stale limit and the background budget. It builds each set through `lifetime_of` and
      `FlatSet::read`, and marks it with `FlatSet::with_failed` after a failed lookup. A test holds
      the lifetime that a client gets from the ANAME TTL, an alias and a denial, end to end.
- [x] Each revision reaches `Flattened` before its snapshot is published: the reload hands it over,
      and drops every set where a rebinding setting changed, and the set of an owner whose ANAME
      records changed. The task keeps an unchanged owner, starts a new one, drops a changed
      or a gone one at its next turn, stores nothing from a lookup that started under an older
      revision, and looks every owner up again at once.
- [x] The two metrics and the warning.
- [x] The notes in `12-zone-replication/00-phase.md` and `13-dnssec-signing/00-phase.md`.
- [x] `manual/zones.md`: ANAME, what it answers, what is refused, and that only this server reads
      it.
- [x] The tests that read the log of the flattening task logged nothing in about one full run in
      twelve. A callsite that another test thread met first, with no subscriber, kept the interest
      "never" while one dispatcher was registered. `Kept`, and the log captures in `config` and
      `api`, now keep a second dispatcher alive, and `kept_logs_a_callsite_that_another_thread_met_first`
      holds the rule. The tests that start the binary lost their port to another test, and now lease
      one with a lock on a file for the life of the test process.

## Testing

- **The apex answers the target's addresses.** A zone with `@ ANAME target.test.` and a stub upstream
  that answers `target.test` with two addresses answers A at the apex with those two, owned by the
  apex, with AA set.
- **Two targets make one set**, without a duplicate, with the smallest lifetime.
- **ANY at the owner carries the SOA, the NS set and the addresses**, and no ANAME.
- **A question for MX at the owner is unchanged** by the ANAME.
- **An A record beside an ANAME is refused**, and so is a CNAME.
- **A short-lived alias decides the lifetime.** A target whose CNAME has a lifetime of 5 seconds over
  an A record of one hour gives a set of 5 seconds.
- **A target of lifetime zero answers with zero**, right after the lookup and a second later, and
  never with the 30 seconds of a stale set while lookups succeed within 30 seconds.
- **A target of lifetime one** answers with zero until the next lookup ends, for 30 seconds at most.
- **A new AAAA record appears within the negative lifetime.** A target with A records of one hour and
  AAAA NODATA of 30 seconds is looked up again within 30 seconds.
- **A target in a narrower zone is refused**, also where a public alias leads into that zone. A
  public zone whose ANAME points into a zone with `query_from` of one network does not read.
- **An outside alias that turns to a narrower zone fails the lookup.** An outside CNAME that changes
  after the start to point into a private zone of this server leaves the set at its last good value.
- **A target that leads to an ANAME owner is refused**: another owner, `*.example. ANAME
  foo.example.`, and an owner reached through a CNAME in another zone.
- **An outside alias that turns to an ANAME owner fails the lookup**, and the set keeps its last good
  value until the stale limit.
- **No query meets a forbidden set.** A query sent at the moment a narrowing revision is published
  gets SERVFAIL or the old answer under the old snapshot, never the old set under the new one.
- **A narrowed zone on the chain drops the set at once.** Narrow the `query_from` of a zone that the
  chain of an owner reaches, and the next query at the owner answers SERVFAIL until a lookup passes.
- **An ANAME target below a cut** resolves through the route of a name of no zone. Any forward or
  stub that covers the target takes it, at, below or above the cut. A stub below the cut and a
  forward for `in-addr.arpa` above it are two such cases. Only where none covers the target do the forwarders or the
  walk take it. A test covers a forward at the cut, a stub below it, a forward above it, and none.
- **The rebinding check reads a flattened set.** An upstream alias to an ANAME owner whose set points
  into this network is dropped, because `LeadsTo::of` reads the addresses of the set.
- **A lookup across a narrowing revision stores nothing.**
- **A new rebinding rule drops the set.** Turn on `rebind_protection` for the forward of a target,
  and the owner answers SERVFAIL until a lookup passes.
- **A target behind a forward is refused for a public owner**, also where `encrypted_allow_recursion`
  holds every address and `allow_recursion` does not.
- **ANY at a name under a wildcard ANAME** carries every record under the question name.
- **A widened `query_from` drops the set.** Widen the zone of an owner, and the next query answers
  SERVFAIL until the new lookup ends.
- **A wildcard ANAME** answers a name under it with the addresses owned by that name.
- **No lookup yet answers SERVFAIL** with Extended DNS Error 14.
- **A target with a lifetime of 5 seconds** is looked up again after 4.5 seconds, and its set never
  answers as stale while the lookups succeed within 30 seconds of the end of the lifetime.
- **The lifetime of an answer counts down to the end of the set.** With a set of lifetime 100, an
  answer at the read carries 100, and an answer 60 seconds later carries 40.
- **A slow lookup that succeeds** leaves no stale answer: the old set answers fresh until the new one
  replaces it, when the lookup ends within 30 seconds of the end of the lifetime. Past those 30
  seconds the set is stale, whether or not the lookup fails, until a new set replaces it.
- **A stale answer stops at the limit.** A query 10 seconds before the stale limit carries a lifetime
  of 10.
- **A failed refresh keeps the set** with a lifetime of 30 seconds, and a day later the owner answers
  SERVFAIL.
- **A target that points into this network is dropped** by the rebinding check, and a target in a
  local zone is not.
- **A query never waits for a lookup.** With an upstream that never answers, an A question at an owner
  with a fresh set answers at once.
- **A new revision keeps an unchanged set** until a lookup replaces it, and looks every owner up
  again at once, a new owner included.

## References

- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the rebinding check.
- `06-advanced-cache/02-prefetch.md` - the background budget of ADR-039.
- `06-advanced-cache/01-serve-stale.md` - the 30 seconds of a stale answer.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2 - why a CNAME cannot sit at
  the apex.
- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) - serving stale data.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Errors.
- `draft-ietf-dnsop-aname` - the idea, without a type number. The draft expired in 2020.
