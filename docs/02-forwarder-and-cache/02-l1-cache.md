# L1 Cache

Tracked in [#13](https://github.com/bitcldr/tadoru/issues/13).

## What

Keep answers in memory so the same question is not asked upstream twice. L1
means level 1: the in-process cache in front of everything else, as opposed to
the optional level 2 over a network that ADR-003 leaves for later. The cache is
a sharded map from a question to a set of records, with a time to live (TTL) on
every entry and a hard limit on how much memory it can use. It lives in the
`cache` crate, and it is concrete and synchronous.

## Why

A home network asks the same few hundred questions over and over. Without a
cache every one of them becomes a round trip to an upstream resolver, which
turns a sub-millisecond answer into a 20 millisecond answer and puts the whole
network's browsing on somebody else's rate limit.

The bound matters as much as the cache. An unbounded cache exhausts memory under
a flood: an attacker who asks for a million random names under a domain they
control fills it with a million entries that will never be asked for again. The
machine then runs out of memory and the kernel kills the process using the most,
which is us.

## Spec

### What a TTL means

Source: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1
and [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8.

- The TTL is how many seconds an answer can be reused. It counts down from when
  the answer arrived, not from when it was created upstream.
- **A served answer carries what is left, not what arrived.** A record cached
  with a TTL of 300 and served 100 seconds later goes out with 200. This is the
  rule that makes every downstream cache expire in step with ours. Serving the
  original 300 would let a client hold the answer 100 seconds past the point the
  zone owner allowed, and a chain of resolvers each doing it would keep an
  answer alive indefinitely.
- The remaining TTL is rounded down for the answer. Expiry is a separate test,
  `now >= expires_at`, so an entry with a one second TTL lives for a second
  rather than expiring the moment it is stored.
- A TTL of zero on arrival means use this answer for the transaction in hand and
  do not store it.
- The top bit is reserved. A value with it set is treated as zero (RFC 2181
  section 8). `dns-proto` already does this in `Ttl::from_wire`, so the cache
  never sees one.

### A record set is the unit

Source: [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) sections 5.1
and 5.2.

- Records sharing a name, type, and class are one set. The cache stores and
  expires sets, never individual records.
- Section 5.2 requires every record in a set to carry the same TTL. When they
  differ on the wire, the receiver reduces them all to the smallest.
- Section 5.1 requires a set to be complete or the answer to say it was
  truncated. Storing records separately would let half a set expire and be
  served as though it were whole, which is the state that rule forbids.

### Clamping

Operational practice rather than a rule from an RFC.

- A **minimum** TTL stops a domain that publishes a TTL of one second from
  turning the cache off. It is a deviation, and worth naming as one: holding an
  answer longer than its owner asked for is the resolver overruling the zone.
  The default is therefore **0**, which is no deviation at all, and an operator
  who wants the protection sets it. The reference server defaults to 10 seconds, so this
  is a place where we are the more conservative of the two.
- A **maximum** TTL stops a domain that publishes a week from pinning an answer
  that has since changed. It also bounds how stale an entry can be after a
  configuration change.
- Both are configuration. The minimum defaults to **0**, which is no deviation
  from what the zone asked for. The maximum defaults to 24 hours.

### What is never cached

- Answers to a question we did not ask. The upstream client already discards
  those, but the cache is the second place it would matter.
- Any record from a truncated answer that we did not fetch again over the
  Transmission Control Protocol (TCP).
- A record the upstream volunteered and was not asked about. This is the classic
  cache-poisoning vector: an answer for `example.com` that also offers a new
  address for `bank.example`.

That last rule needs care, because the obvious version of it is wrong. "Only
records at or under the queried name" breaks an ordinary alias: `www.example` is
a CNAME to `cdn.other`, and the address that answers the question lives under
`cdn.other`, outside the queried name. Refusing it throws away the answer.

The rule that works follows the chain the upstream itself returned:

- A record answers the question when its name is the queried name, or a name the
  answer section reached by following a CNAME from the queried name.
- Every other record in the answer section is dropped.
- The authority section is kept only for the SOA of a negative answer
  (`03-negative-caching.md`).
- The additional section is dropped. A forwarder does not need glue, because it
  is not following delegations.

A chain the upstream did not return cannot extend the set of names we accept, so
volunteering `bank.example` still fails.

The client reads the same answer section, which it did not used to. A record dropped on the way
into the cache travelled to whoever asked. A stub that caches more than its own question then
caches it, so the poisoning attempt fails here and lands there. The answer section a client reads
holds the records of the names the chain reached, and no others. Found by review.

Four shapes stay, which is the list above read record by record:

- The records of the type asked for, at the name the chain reached.
- The alias at each name the walk left, where its target is the next name the walk read.
- A DNAME the answer explains, and the signature over it.
- Every record at a name the walk read, where the question asks for any type.

The type asked for is tested first, so a question for a DNAME or for a signature is answered with
one. The two rules below are about a record that came beside the answer.

A DNAME is tested rather than trusted. RFC 6672 section 3.2 sends the DNAME and the alias it
synthesizes together, and the query path reads the rewrite out of the payload. So the pair has to
agree. The rewrite of a name the walk read is the target of the alias at that name. RFC 6672
section 5.3.1 has a client act on a DNAME with no alias beside it, which moves every name under the
owner. An upstream that adds one to an answer the chain already explains gets that rewrite to the
client, and this drops the record instead. Each DNAME is read on its own payload rather than on its
owner, because an answer can carry two of them at one name.

A signature travels with the record set it covers and with nothing else. The first field of the
payload holds the type it covers (RFC 4034 section 3.1). So a signature of a set this took out goes
with that set. The answer has to hold that set as well, because a signature of a set that is not
there covers nothing. A request without the DO bit gets no signature at all, because RFC 4035 section 3.2.1
sends them to nobody else. That bit is no way past the rule either. It says the client accepts
DNSSEC records rather than that it validates them (RFC 3225 section 3).

A question for an alias keeps the queried name alone, and the chain that alias starts is not
followed (RFC 1034 section 4.3.2).

Two shapes keep the whole answer section. A chain that did not end cleanly is one, because a scrub
against a set of names that stops early takes the last record out. No such answer reaches the
scrub any more: the forwarder and the walk read each reply as it arrives, and take an answer whose
chain cannot be walked from no server (`04-blocking-and-first-deploy/08-cname-cloaking.md`), so the
rule is a guard. Before that, the scrub also mended an alias that owned other data into one of the
two answers it held. A question in every class is the other. The walk matches the class of a record against the question's,
so it reads no chain at all.

The authority and the additional sections travel as they arrived. An SOA belongs to a zone above
the name, and an address for a mail exchange belongs to a name nobody asked for. So "the chain
reached it" is the wrong question about them. Neither section is cached.

The scrub runs after the rebinding check of
`04-blocking-and-first-deploy/11-first-deploy-safety.md`, not before it. That check reads every
record, and a volunteered private address is what says an upstream is hostile. A refusal for the
whole answer is worth more than a quiet drop of the record that earned it.

## Design

Crate: `cache`. It depends on `core` for the key type and on `dns-proto` for
records. `resolver` depends on `cache`, never the reverse (see
`00-project/01-architecture.md`).

### Concrete and synchronous

ADR-003. A memory lookup takes a few hundred nanoseconds and cannot fail, be
cancelled, or time out. An async trait that also has to describe a network call
to Redis gives every caller the failure modes of the slowest implementation, on
the path where the fast one is the whole point. So `Cache` is a struct with
methods that return values, and the optional level 2 trait comes later, if ever.

### The key lives in `core`

ADR-004 and ADR-009. The key carries fields this phase does not use:

```rust
pub struct CacheKey {
    pub name: Name<'static>,   // folded to lowercase once, on the way in
    pub class: Class,
    /// Which configuration produced this entry (ADR-004). An entry from an
    /// older generation is stale by definition, whatever its TTL says.
    pub generation: Generation,
}
```

Folding the name is the half of RFC 4343 this phase owns: two spellings of one
name are one entry, so a lookup for `WWW.example` reaches what `www.example`
stored. The answer keeps the spelling the client sent, which `01-dns-message-format.md`
does. The other half is phase 05's, where a query is sent with a spelling of this
server's choosing (`05-recursive-resolver/04-case-randomization.md`). So the RFC
index reads `partial` for it rather than `planned`.

Later phases added two fields: `route`, the part of the cache an entry is in, and `epoch`, the
trust epoch of that part. The shared part holds the ordinary route, the walk from the root and the
zones of this server. Each stub zone and each `[[forward]]` has a part of its own, so no route
reads what another said about a name (ADR-153, ADR-178,
`04-blocking-and-first-deploy/12-reverse-forwarding.md`).

**The key has no record type.** Every type for one name lives in one value, so a
name-wide denial and a per-type answer cannot be written independently and
cannot disagree. `03-negative-caching.md` has the interleaving that forced this.
Both the key and the value live in `core`, because `01-architecture.md` puts
cache keys and results there so `resolver` can depend on `cache` and never the
reverse.

```rust
pub struct NameEntry {
    types: HashMap<RecordType, Cached>,
    /// Set by an NXDOMAIN. Setting it clears `types` in the same mutation.
    /// Arrives with `03-negative-caching.md`.
    denial: Option<Cached>,
}

pub struct Cached {
    pub value: Value,       // see `03-negative-caching.md`
    pub expires_at: Instant,
    /// Validation state for DNSSEC, the Domain Name System Security Extensions
    /// (ADR-009). Unused until phase 07. On the value and not the key: it is a
    /// result, and a lookup cannot know it in advance.
    pub validation: Validation,
}
```

The fields of `NameEntry` and of `RecordSet` are **private**, which the first
draft of this file did not say. Public ones let a caller store a set of one
type under the key of another, and then a lookup for A answers with MX
records. They would also let
`types` and `denial` hold values at the same time, which is the state this shape
exists to make impossible. One lock makes the transition atomic; private fields
are what make it the only transition. The same argument applies to `RecordSet`:
a public `rtype` can be assigned after the set is built, and a set of addresses
filed under the MX type answers an MX lookup with addresses. Found by review.

For the same reason `Cache::insert` takes the generation and the set, and builds
the key itself. A caller holding both can hand over a key for one name and
records for another, and the lookup then answers a question nobody asked. A set
is stored at the name its own records are at, which is also what makes an alias
chain work: the target's records live under the target's name.

`Value` starts with one variant, `Positive`. The denials and the failure state
arrive with `03-negative-caching.md`, which is where the rules that tell them
apart are written. Adding them now would be the speculative generality ADR-011
warns about: the variants would exist with nothing able to produce or read
them.

Both are unused in this phase, and the honest case for each is different.

The generation belongs in the **key**. ADR-004 makes correctness after a
configuration change depend on it: an entry from an older generation is stale
whatever its TTL says, and that only works if a lookup under the new generation
misses. A field added later would be a field every lookup has to be taught
about.

The validation state does **not** belong in the key. ADR-009 says DNSSEC state
infects cache entries, and it does: a validated answer and an unvalidated one
are different things. But it describes a result, and a lookup does not know the
result before it finds the entry. Keying on it would mean asking for a validated
answer and missing the unvalidated one that is there. It belongs on the
**value**, with the question of how a client that sets CD (checking disabled)
selects between them deferred to phase 07.

ADR-011 warns against speculative generality, and one of these two is exactly
that. Carrying the generation is a decision ADR-004 already made. Carrying a
validation field on the value costs one word and settles nothing early, which is
different from designing a query API around a phase that does not exist yet.

### A CNAME excludes everything else at its name

RFC 1034 section 3.6.2, restated in RFC 2181 section 10.1. Storing a CNAME
clears the other types at that name, and storing any other type clears the
CNAME. Without the rule, a name that changed from an address to an alias keeps
answering with the old address until that entry expires, and the cache serves a
combination the DNS does not allow.

A write displaces what it contradicts, and only that. A NODATA for the CNAME
type says the name is not an alias, and it contradicts nothing stored beside
it, so it displaces nothing. The first build applied the CNAME rule to that
denial too. One query for the CNAME type then erased every cached type at the
name. One packet from any client emptied the cache for a name of its choosing.
Found by review.

The other direction covers denials as well. A NODATA for another type also
says the name is not an alias, so it removes a positive CNAME set the way
records do. Two honest answers across a zone change can otherwise leave both
stored. The cache then answers one type as an alias while it denies another. A
write that agrees with a stored NODATA for the CNAME type leaves it in place.
Found by review.

DNSSEC lets signatures and denial records sit beside a CNAME. Nothing stores
those until phase 07, and this rule is where the exception goes.

A reply that breaks the rule is kept out whole. `resolver::cacheable` reads the
reply with `alias_chain::AliasWalk`, the walk the pipeline reads too. A name the
walk reaches that is an alias, by its own CNAME or by a DNAME above it, may own
nothing but the CNAME, an NSEC and the signatures over those two (RFC 4035
section 2.5). Every type there is read, not only the type asked for: a CNAME
and an MX at one name keep nothing, and so do a CNAME and an address for a
query of the CNAME type, which once kept the alias alone. Two links at one name
keep nothing either. Found by review.

The NSEC and its signature are allowed beside an ordinary CNAME alone. A name
below a DNAME is in no zone, so an NSEC there denies a name no zone holds, and
it keeps nothing, as a question for the NSEC type at that name once stored it.
The CNAME the DNAME implies, and a signature over it, may sit there. Found by
review.

A DNAME above the name with no CNAME for it is a link the reply did not spell
out (RFC 6672 section 5.3.1). The name is somewhere else, so the links before
it are kept and no denial. Read as a denial, such a reply once stored a NODATA
for a name that has an answer. Found by review.

A DNAME that rewrites the name past 255 octets ends the chain, and the answer
is YXDOMAIN (RFC 6672 section 2.2). The name is still below the DNAME, so it owns
nothing: an address beside that DNAME keeps nothing, and the DNAME alone keeps
no denial. The walk once read such a name as one with no alias, so the address
was stored as the direct answer. Found by review.

A question of every class reads every class. The classes a name is an alias in
are a set over the sixteen bits of a class, so an answer that gives each record
a class of its own costs one probe per record, and not a scan of a list.
Found by review.

### A served TTL is capped by the stored one

Two threads produce a lookup whose clock reading is older than the insert that
answered it: the reader took its timestamp, the writer inserted, the reader
arrived. Subtracting instants then gives more time than the answer ever had. So
the entry keeps the TTL it was stored with, and what is served is the smaller of
that and what is left. Found by review.

### ANY is not cached

A query of type ANY asks for every type at a name, and it does not fit a cache
keyed by type. A cached answer for ANY cannot say whether it holds every type or
only the ones we happened to fetch, and serving a subset as though it were
complete is a wrong answer.

So ANY is forwarded every time and its response is never stored. The records in
it are not inserted under their own types either: an ANY response is not a
statement that the absent types are absent, so treating it as one would
manufacture NODATA entries that were never asked for.

This is cheap because ANY is rare and getting rarer.
[RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482) lets a server answer
ANY with a single synthesized record precisely so it stops being a useful
amplification tool, and most upstreams now do.

### Sharding

One lock over the whole cache serializes every lookup on a machine with ten
cores. The cache is an array of shards, each with its own lock, chosen by the
hash of the **name**. Reads take a read lock, so readers on different shards
never meet and readers on the same shard do not block each other.

The name and not the whole key, because every type for one name has to be
written together. `03-negative-caching.md` explains why. The cost is that a hot
name is hot on one shard, and the answer is that a name hot enough to matter is
a name whose answer is cached, so the work there is a read.

The shard count is fixed at construction, a power of two, defaulting to
`available_parallelism` rounded up. It is not configurable: the right answer is
a property of the machine, and a wrong value is worse than no choice. The
rounding happens inside the constructor rather than being trusted from the
caller, because the index is a mask and a count of three would leave a shard
unreachable while the cache still looked like it worked.

The hash that chooses the shard is **seeded**, once per cache and randomly. An
unseeded hash is the same on every machine, so a list of names that all land on
one shard can be computed in advance, and a sharded cache becomes a single lock
under a flood. The maps inside the shards randomize their own hashing already;
this is the choice of shard, which they do not cover. Found by review.

### The bound is on bytes, not entries

An entry count is the easy limit and the wrong one. Entries differ by two orders
of magnitude: an A record is a few dozen bytes and a TXT record with a long
policy is a few thousand. A limit of 100,000 entries is 10 megabytes or 400,
depending on what an attacker chooses to ask for.

So each entry knows its own size, each shard tracks its total, and the limit is
in bytes.

The shard's **table** is counted too, and separately. A `HashMap` allocates
buckets it has not filled and rehashes without telling anybody, so its size
cannot be tracked incrementally the way an entry's can. Leaving it out would let
a large, mostly expired table sit outside the bound entirely. Found by review.

The table is counted at every bucket it holds: filled, spare, kept in reserve,
or left as a tombstone by a removal. Each bucket costs a slot and a control
byte, and a group of sixteen control bytes follows the last one. The map's
capacity is not that number. A tombstone lowers the capacity by one and frees
nothing, and the capacity leaves out the eighth of the buckets that std keeps
free. The first version counted the capacity, so under churn the count fell
below the memory, and the bound was softer than it said. So the shard keeps the
number of names its map holds before it must resize. It keeps the largest
capacity read after a write. A resize leaves no tombstone, so right after one
the capacity is exact, and at other times it is lower. A new budget rebuilds the
map for its names, which resets the number.

The map of types inside each name is counted by the same rule, so "every bucket"
holds for both maps. Each name keeps the number of types its map holds before it
must resize, beside the map. When the sweep of a write takes a type out and
leaves a tombstone, the name moves its few types into a new map of the same
size. Then the tombstone cannot make the map grow at its next insert. The
estimate admission makes of a newcomer counts the first map std allocates, four
buckets with their control bytes, which is what one record set needs.

The map grows for names alone, and only where the shard can pay for the larger
map. std rehashes a map in place only while it is at most half full. Past that,
a map with no free slot doubles, whether names or tombstones took the slots. A
shard that admits one name for each one it evicts leaves tombstones, so its map
doubled with no more names than before. Eviction then took the names that the
doubled map had no room for: a shard of 32 kibibytes fell from 43 names to 14,
and it stayed there. Two rules stop that:

- When the next insert resizes the map, and the names alone fit in seven eighths
  of its slots, the shard moves its names into a new map of the same size. It
  does so below half full too, where std would rehash in place, so the rule does
  not rest on where std draws that line. That gives back the slots of the
  tombstones. With an eighth left free, a rebuild comes at most once in an
  eighth of the slots. So it costs at most eight moves per insert, spread over
  the inserts between.
- For a map past seven eighths of its slots, room for a newcomer needs a shard
  that can pay for the doubled map with the newcomer in it. Otherwise the map is
  full, the same way the budget can be full: the newcomer needs the place of a
  name it was asked for more often than, or it is refused.

The other ways out cost more. A shrink after eviction lets the map refill and
double again, so the shard loses most of its names at each turn. A map sized
from the budget at the start has to hold twice the names to never double. That
spends most of a small shard on empty buckets.

Expiry is per name, not per shard. Sweeping the whole shard on every insert
would put the size of the shard under its write lock, so filling one costs the
square of its size. A write at a name drops that name's dead types; what
reclaims the dead entries of other names is eviction.

"Knows its own size" needs saying precisely, because Rust gives no general way
to ask. Each type in the cache implements a `heap_size` method that adds up what
it owns: the length of a name's bytes, the capacity of a record vector, the
length of a payload. It is computed once when the entry is built and stored
alongside it, so eviction never recomputes it.

It is an estimate, and it **undercounts**. Counting a vector's capacity rather
than its length pushes the number up, but allocator overhead pushes it down by
more: a header per allocation, and rounding to a size class. Many small
allocations make the gap worse, which is exactly the shape of a DNS cache.

So the two numbers are named separately and neither is confused for the other:

- The **accounted bytes** are what the shards add up and what eviction acts on.
- The **resident bytes** are what the operating system reports, and what a flood
  actually threatens.

The configured limit is on accounted bytes, because that is the number the cache
can act on. The flood test asserts the accounted bytes, because the cache can
only bound those. `crates/cache/tests/memory.rs` ties the two together. It fills
a cache in a fresh child process and compares the accounted bytes with the rise
of `VmRSS`. On the system allocator of glibc, with the cache half full and filled
from one thread, the process grew by 1.13 to 1.17 times the accounted bytes, for
one address per name, four, and two sets per name. That is about 15 percent more.
The test holds the ratio between 1.0 and 1.4. The server fills the cache from
many threads, so its ratio can differ, and a full cache that evicts was not
measured. The numbers and the method are in `99-reference/benchmarks.md`. The
default limit is a small part of the smallest target machine, and nothing derives
it from a measured ceiling.

### Eviction and admission

**Eviction takes the least valuable of a sample, per shard.** A global order
needs a global lock, which is what sharding removes. Each shard gets an equal
share of the budget for the same reason: spending another shard's share needs a
number they both write to, which is that same global lock. Names spread over the
shards, so the shares fill together.

Reaching an entry to evict it needs a way in that is not a walk of the map. A
`HashMap` offers none, so each shard keeps a list of its keys to draw from,
shared with the map rather than copied so a name is stored once.

The list and the map hold exactly the same keys, and each entry records where in
the list its key sits, so removing one costs nothing and cannot leave the two
disagreeing. The first version let the list keep keys the map no longer held and
cleaned them lazily, on a draw that landed on one. Review found two ways that
fails: a name refused and re-inserted in turn adds a key each time, and the draw
never lands on the old one because a live name with the same value is there; and
a key the list still holds keeps its name in memory while the accounting has
already given those bytes back. A shard could be filled with memory it could not
see and then hold nothing at all.

The draw is not from a random generator. The list is private, its order comes
from insertion, and nothing outside can see or steer where a draw lands, so
asking the operating system would buy nothing. Mixing the tick with the draw
number spreads eight draws over the list.

Exact least-recently-used order needs a write on every hit, which contradicts a
read-locked lookup. Two ways out, and the second is the choice: keep an atomic
timestamp per entry, updated on a hit with a relaxed store, and choose from a
small sample rather than from the whole shard. Sampling eight entries is close
enough for a cache, and it keeps the read path on a read lock.

**Admission** is what the flood test is for. Under pressure, admitting a new
entry means evicting an existing one, and a stream of names that will never be
asked again would evict the entries answering real traffic.

The policy, stated so it can be built:

- Each shard keeps a count-min sketch of how often each key has been **asked
  for**: four counters per key, in four rows, and an estimate is the smallest of
  them.
- The counters are **eight bits**, not the four the first draft of this file
  named. Four bits means two counters to a byte, and a lookup increments them
  while holding the shard's read lock, so packing them would need either a lock
  or a read-modify-write of a shared byte. Eight bits is what an atomic updates
  on its own. The cost is four bytes per counted name, which the bound counts.
- "Per entry the shard can hold" needs a number, and a cache bounded in bytes
  has none. The width is the shard's budget divided by a nominal entry of 256
  bytes, between 64 and a million. 256 is below what a name with one small
  record set accounts for, so the table errs toward being large, which costs
  memory and buys accuracy.
- A lookup increments the sketch whether it hits or misses. A flood of unique
  names therefore leaves every one of them at a count of one.
- When a shard has no room for a newcomer, it samples eight entries and takes
  the least valuable: the one asked for least often, and the least recently used
  of those. The newcomer is admitted only when its own count is higher, and then
  **that** entry is the one evicted. Otherwise the newcomer is refused and the
  answer is served without being cached.
- Two details of that were wrong in the first version and the flood test found
  both. Comparing the newcomer against one sample and then evicting from another
  decides nothing: a newcomer can beat some cold name and cost a name in
  constant use its place. And choosing the victim by recency alone loses the
  working set, because a name in constant use is still less recent than a name
  inserted a moment ago, so under a flood the working set is always the oldest
  thing in the cache. Frequency first, recency as the tie-break.
- The question asked is whether there is room for **this** name, not whether the
  shard is full at this instant. Eviction leaves a shard just under its budget,
  so the second question admits everything.
- The size rule is applied **before** admission and before anything is evicted.
  A name too large to keep would otherwise clear a place on its way to being
  refused, and a client asking for it over and over would drain the shard while
  nothing was ever stored.
- The estimate of what a name will cost must never come out under the truth. It
  decides whether a newcomer is compared or waved through, and one waved through
  that then does not fit makes the shard evict somebody to pay for it.
- The counting table tells generations and classes apart even though the shard
  does not. Sharing a count between two generations of one name means a lookup
  under the new one raises the old entry's count as well, the two stay equal for
  ever, and a rule that admits only on a strictly higher count can never replace
  the stale entry with the current one.
- A newcomer needing more than one place is compared against each of them, and
  every comparison is made before any victim goes. The second victim can be
  warmer than the first, because eviction samples a few names and does not take
  the coldest of the shard. A newcomer that beat the first and lost to the
  second is refused, and the first stays. Removing each victim as it lost left
  the shard a cold name short for a name it did not take.
- The sketch halves every counter when the shard has seen ten times its width in
  lookups. Without that ageing, a name that was popular yesterday keeps out a
  name that is popular now.

A newcomer that ties with the entry it would displace is refused, because the
rule is "asked for more often" rather than "as often". That has a sharp edge
worth naming: inside one ageing period, a full cache admits almost nothing new,
since a name asked for once loses to an entry asked for once. Traffic recovers
it, because the halving pulls old counts down while a name being asked for now
keeps climbing, but the first minutes after a cache fills are worse than they
need to be. The published fix is W-TinyLFU's admission window, a small area
where everything is admitted and only what leaves it faces this test. It is a
task below rather than code here, because it needs the hit ratio measured before
and after to be worth its complexity.

An entry larger than a sixteenth of a shard's budget is never admitted. One
answer displacing a large part of a shard is a denial of service with extra
steps.

A shard has a floor on its budget for the same reason. The smallest counting
table is a fixed size, and no name may take more than a sixteenth of a shard, so
a shard has to be at least sixteen times the size of an entry worth keeping. A
smaller bound passes its own arithmetic and then refuses every name that
arrives, which is what a floor of a few kilobytes did.

This is the admission side of TinyLFU, which is the published version of the
same idea. Naming it is useful because the failure modes are documented.

Expiry is lazy: an entry past its TTL is treated as absent on lookup and
replaced on the next insert. A background sweep is a later optimization and
needs a reason from a measurement.

## Tasks

- [x] `cache` crate, and `CacheKey` in `core` with the generation field. The
      validation state goes on the value, not the key.
- [x] Nothing folds the name, and nothing needs to. `Name` already compares and
      hashes without regard to ASCII case (`dns-proto/src/name.rs`), so
      `EXAMPLE.com` and `example.COM` are one key with the bytes untouched. The
      plan above said to fold on the way in and keep the original separately,
      which would have thrown away the bytes the 0x20 defense needs in phase 05
      and added a second copy of every name. Found by review before it was
      built.
- [x] A sharded map, read-write locked per shard, shard count from
      `available_parallelism`, rounded up to a power of two so the modulo is a
      mask. `Cache::new` derives it and a private constructor takes it, which is
      how the tests get a number they can reason about without the operator
      knob this file rejects.
- [x] Store record sets, never single records, with one TTL per set.
      `RecordSet` holds the name, class, type and TTL once and a payload per
      record, so a set with two TTLs cannot be represented. Mixed TTLs on the
      wire are reduced to the smallest on the way in (RFC 2181 section 5.2).
- [x] TTL clamps, minimum and maximum, with defaults. Configuration arrives in
      phase 03; today `TtlLimits` is passed to the constructor. The zero check
      comes **before** the clamp: a TTL of zero is an instruction not to store,
      so a minimum must not turn it into thirty seconds of storage. A test
      caught that order, which the first version had wrong.
- [x] Absolute expiry time per entry, computed on insert. Comparing an instant
      is cheaper than subtracting on every read.
- [x] Serve the remaining TTL, not the stored one, rounded down. Expiry is the
      separate test `now >= expires_at`, so a one second entry lives a second.
      `RecordSet::to_records` takes the TTL to serve, so the one place that
      builds records from a set is the one place that can get it wrong.
- [x] `heap_size` on every cached type, accumulated per entry and per shard.
      The number is kept on the shard rather than computed, because eviction
      reads it on every insert and walking the map would make an insert cost the
      size of the shard.
- [x] Take the current time as an argument rather than reading the clock, so
      expiry is testable. `Instant` is the type: a test cannot name an absolute
      instant, but it does not need to, because `start + Duration` is what every
      expiry test compares against.
- [x] Sampled eviction: an atomic timestamp per entry stored on a hit, and the
      least valuable of a sample of eight is dropped. Least valuable and not
      least recent, which the plan said and the flood test disproved: under a
      flood the working set is always the least recent thing in the cache. The
      timestamp counts milliseconds from when the cache was built, because an
      `Instant` cannot be put in an atomic. A name is evicted whole, so its age
      is the **most** recent use of any type at it: taking the oldest would
      evict a name whose addresses are asked for constantly because nobody asks
      for its mail record. The age read the per-type entries alone until
      2026-09-26. So a name that held only a denial looked never used, and it
      went first while clients asked for it. It reads the denial and the failures
      now. Found by review in phase 06.
- [x] Count-min sketch per shard, incremented on every lookup, halved every ten
      widths of lookups. Eight-bit counters rather than four-bit, so a lookup
      can increment them under the read lock, and a width derived from the
      budget because a byte-bounded cache has no entry count. Both deviations
      are argued above.
- [x] Admission: a newcomer displaces a sampled victim only when it has been
      asked for more often. A refused newcomer is served to the client and not
      remembered. Eviction still runs afterwards, because the shard can be over
      its budget for reasons that have nothing to do with the name that arrived.
- [ ] An admission window, so a full cache is not closed to new names for a
      whole ageing period. Needs the hit ratio measured with and without it
      first: this is W-TinyLFU's answer to a weakness that traffic already
      corrects slowly, and the complexity has to earn its place.
- [x] Refuse an entry larger than a sixteenth of a shard. The rule measures the
      **whole name entry** after the write rather than the set that was added,
      because a name already in the cache grows one type at a time and a rule
      that looked only at newcomers would never see it happen. A name that grows
      too large is dropped rather than left half-updated, so the cache never
      holds a version of a name that the rule would have refused.
- [x] Report accounted bytes and resident bytes separately, and record the gap
      between them in `99-reference/benchmarks.md`. The accounted number is the
      metric `dns_cache_accounted_bytes`. The resident one is measured by
      `crates/cache/tests/memory.rs`, in a fresh child process per case, and
      it is not a metric: the host already reports the resident size of a
      process, and the cache cannot say how much of it is its own. The gap is
      1.13 to 1.17 times (about 15 percent), and the test fails outside 1.0 to 1.4.
- [x] Accept a record only at the queried name or a name the answer section
      reached by a CNAME from it, and only of the type that was asked for. A
      name the chain reached is not an invitation to store everything there: an
      upstream that answers an address query with an address and a mail record
      has volunteered the second one. Drop the rest of the answer section and
      the whole additional section. The authority section is not read at all
      here; the SOA of a negative answer is `03-negative-caching.md`'s to store.
      The class travels with the question, so an alias in one class cannot carry
      a query in another to a name it could not otherwise reach, and two aliases
      at one name are refused rather than guessed between. `resolver::cacheable`
      holds the rule, because it reads an upstream's answer in the light of a
      question, which is the resolver's business and not the cache's.
- [x] Assemble an answer by following a cached CNAME chain, with a hop limit of
      16 and a check that a hop does not point at itself or return to a name it
      has already been to. All of the chain or none of it: a chain whose end is
      not cached is a miss, because returning the links alone would answer a
      question about an address with an alias and the client would have to ask
      again. Each link carries its own remaining time to live, since each was
      cached at its own moment. `resolver::assemble` holds it, next to the rule
      that decided what to store.
- [x] Forward every ANY query and store nothing from its response, neither the
      response nor the records inside it.
- [x] Metrics: hits, misses, evictions, admissions refused, accounted bytes and
      entry count. A hit or a miss is counted once per **query** rather than
      once per lookup, because an answer behind an alias takes several lookups
      and an operator reading a hit ratio means "how many queries did this
      save". The cache does not count them for that reason; whoever serves the
      query does. The hit ratio is a phase exit criterion. A refusal carries
      the reason, which is either that the name was too large or that it had not
      been asked for enough. The two gauges are sampled by a task in the binary
      every ten seconds, because reading them takes a read lock on every shard
      and the query path should not pay for its own reporting.
- [x] Flood test with random names under one domain, asserting the memory bound
      holds and that entries answering real traffic survive. Also a phase exit
      criterion. Twenty thousand junk names against a working set of a hundred:
      all hundred survive, and with admission removed the flood takes ninety
      four of them.
- [x] The client reads the answer section the cache keeps, record for record.
      `pipeline::without_volunteered` holds the rule, and it runs after the
      rebinding check so that check still reads every record. Four shapes stay.
      The records of the type asked for at the name the chain reached, and the
      alias at each name the walk left. A DNAME the answer explains stays as
      well, with the signature over it. A question for any type keeps every
      record at a name the walk read. A signature travels with the set its
      payload names. A chain that did not end cleanly is left alone,
      and `04-blocking-and-first-deploy/08-cname-cloaking.md` carries the refusal
      such an answer earns. A question in every class is left alone as well.
      Found by review, which then found a DNAME nobody tested, a second DNAME at
      one owner, and the DO bit standing in for validation.
- [x] Count each map of the cache at the buckets it holds, the shard's map of
      names and each name's map of types, and grow the shard's map only for
      names the shard can pay for. The count read each map's capacity, which a
      tombstone lowers while the memory stays. Under churn the shard's map also
      doubled with no name more, and a small shard kept a third of its names for
      good. Found by a test that failed in two or three runs of a hundred. The
      design is under "The bound is on bytes, not entries".
- [x] Follow-up hardening: the cost of a name that a restore of the snapshot
      brought back left out its tables, so admission could price it under its
      memory. The byte bound held, because the count of the shard reads the
      tables. One rule, `Price::of`, now prices every write: the values, the key,
      the table of types and the slot each outer table keeps. The size limit reads
      an exact sum by the shape of the name: a set or a NODATA owns a table of
      types, a denial of the whole name owns none, and a failure owns a list. A
      store passes one type. A restore passes the count of types of the name,
      because it brings them at once and the table of types grows with them, from three slots to
      seven, fourteen and twenty-eight as std grows it. A name of three types or
      fewer pays the first table. The size limit reads the same measure before a
      write as after it: the entry and its key. A name already in the shard,
      with failures alone, is measured as it will stand after the restore, and a
      refusal leaves it as it was. So a name that stores let grow to the limit
      comes back from a snapshot. Tests in `lib.rs` sweep the budget of a full
      shard and offer it the same name by a store and by a restore: a set of
      one, four and twenty addresses is taken at the same budgets by both, a
      name of three types is taken wherever a store takes a slightly larger set,
      and a name of four, eight and fifteen types costs no resident its place.
      A fresh set, NODATA, denial of the name and failure is taken exactly when
      it measures within the limit. Each fails with the price cut back.

- [x] Admission that needs more than one victim chooses and checks all of them
      before it evicts any, so a refused newcomer evicts nobody. `Shard::admit`
      chose a victim, removed it as soon as the newcomer beat it, and looked
      again, so a newcomer that lost the next comparison left a cached name lost
      and was refused. It failed safe, since no wrong answer followed. Now the
      loop picks each victim from the names not yet chosen and reads the room as
      it would stand with them gone, and the removals come after the last
      comparison. A test holds eighty names, one asked for once and the rest nine
      times, and offers a place that needs two evictions to a name asked for three
      times, which is refused with the cold name in place, and to a name asked for
      ten times, which takes two places. It fails with the removal inside the loop.

## Testing

- **An alias chain survives the cache.** Store `www.example CNAME cdn.other` and
  `cdn.other A ...` from one reply, then ask for `www.example A` and get both
  records back. This is the test the first draft of this file would have failed,
  because its rule threw the address away.
- **A volunteered record is still refused.** A reply to `example.com` that also
  carries `bank.example A` stores the first and not the second.
- **The client gets the same answer section.** That reply reaches the client with
  the first record and not the second, and a TXT record beside the address does
  not travel either. A DNAME travels only beside the alias it implies, and a
  second DNAME at that owner does not. A signature travels with the set its
  payload names, and only to a request that asked for one.
- **The bound is the test that matters.** Insert a million distinct names and
  assert the process stays inside the configured limit. Assert the count of
  entries with the size, because a bound that holds only for small entries is
  not a bound.
- **The flood must not evict the working set.** Warm the cache with a hundred
  names, ask for them in a loop while a flood of random names arrives, and
  assert the hundred are still answered from cache.
- **Expiry, on a clock the test controls.** `tokio::time::pause` does not move
  `std::time::Instant`, so a cache that reads `Instant::now` internally cannot
  be tested that way. The synchronous cache methods therefore take the current
  time as an argument, and the caller supplies it. That makes a 24 hour maximum
  TTL testable in microseconds and removes a hidden dependency on the clock.
- **A set expires whole.** Insert a set of four addresses, expire it, and assert
  no lookup returns two of them.
- **The served TTL counts down.** Insert with 300, advance 100, and assert the
  answer carries 200. Then advance past 300 and assert a miss rather than a
  zero. This is the test that keeps every downstream cache in step with ours.
- **Case.** `EXAMPLE.com` and `example.COM` are one entry.
- Concurrency: readers on many threads while a writer inserts, under
  `cargo test` and again under a thread sanitizer if one is available.

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1 - TTL.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) sections 5 and 8 -
  record sets and TTL rules.
- [RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343) - case
  insensitivity.
- ADR-003 (concrete and synchronous), ADR-004 (generations), ADR-009 (DNSSEC
  state) in `00-project/02-decisions.md`.
- `03-negative-caching.md` - the other half of what this stores.
