# L1 Cache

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

**The key has no record type.** Every type for one name lives in one value, so a
name-wide denial and a per-type answer cannot be written independently and
cannot disagree. `03-negative-caching.md` has the interleaving that forced this.
Both the key and the value live in `core`, because `01-architecture.md` puts
cache keys and results there so `resolver` can depend on `cache` and never the
reverse.

```rust
pub struct NameEntry {
    pub types: HashMap<RecordType, Cached>,
    /// Set by an NXDOMAIN. Setting it clears `types` in the same mutation.
    pub denial: Option<Cached>,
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
a property of the machine, and a wrong value is worse than no choice.

### The bound is on bytes, not entries

An entry count is the easy limit and the wrong one. Entries differ by two orders
of magnitude: an A record is a few dozen bytes and a TXT record with a long
policy is a few thousand. A limit of 100,000 entries is 10 megabytes or 400,
depending on what an attacker chooses to ask for.

So each entry knows its own size, each shard tracks its total, and the limit is
in bytes.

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
can act on. The flood test asserts the process resident size, because that is
the number that matters. The gap between them is measured once and written into
`99-reference/benchmarks.md`, and the default limit is set below the real
ceiling by that margin.

### Eviction and admission

**Eviction is least recently used, per shard.** A global order needs a global
lock, which is what sharding removes.

Exact least-recently-used order needs a write on every hit, which contradicts a
read-locked lookup. Two ways out, and the second is the choice: keep an atomic
timestamp per entry, updated on a hit with a relaxed store, and evict the oldest
of a small sample rather than the true oldest. Sampling eight entries and
evicting the oldest of them is close enough to least-recently-used for a cache,
and it keeps the read path on a read lock.

**Admission** is what the flood test is for. Under pressure, admitting a new
entry means evicting an existing one, and a stream of names that will never be
asked again would evict the entries answering real traffic.

The policy, stated so it can be built:

- Each shard keeps a count-min sketch of how often each key has been **asked
  for**, sized at four counters of four bits per entry the shard can hold.
- A lookup increments the sketch whether it hits or misses. A flood of unique
  names therefore leaves every one of them at a count of one.
- When a full shard must evict, it samples eight entries, takes the one with the
  lowest recent use, and admits the newcomer only when the newcomer's count is
  higher. Otherwise the newcomer is refused and the answer is served without
  being cached.
- The sketch halves every counter when the shard has seen ten times its capacity
  in lookups. Without that ageing, a name that was popular yesterday keeps out a
  name that is popular now.

An entry larger than a sixteenth of a shard's budget is never admitted. One
answer displacing a large part of a shard is a denial of service with extra
steps.

This is the admission side of TinyLFU, which is the published version of the
same idea. Naming it is useful because the failure modes are documented.

Expiry is lazy: an entry past its TTL is treated as absent on lookup and
replaced on the next insert. A background sweep is a later optimization and
needs a reason from a measurement.

## Tasks

- [ ] `cache` crate, and `CacheKey` in `core` with the generation field. The
      validation state goes on the value, not the key.
- [ ] Fold the name to lowercase on the way into the key (RFC 4343 section 2,
      ASCII letters only). Both stored and lookup names are folded, or they
      would not compare. The **question's original bytes are kept separately**
      for the response, because a client matches the case it sent and the 0x20
      defense in phase 05 depends on it.
- [ ] A sharded map, read-write locked per shard, shard count from
      `available_parallelism`.
- [ ] Store record sets, never single records, with one TTL per set.
- [ ] TTL clamps, minimum and maximum, from configuration with defaults.
- [ ] Absolute expiry time per entry, computed on insert. Comparing an instant
      is cheaper than subtracting on every read.
- [ ] Serve the remaining TTL, not the stored one, rounded down. Expiry is the
      separate test `now >= expires_at`, so a one second entry lives a second.
- [ ] `heap_size` on every cached type, accumulated per entry and per shard.
- [ ] Take the current time as an argument rather than reading the clock, so
      expiry is testable.
- [ ] Sampled least-recently-used eviction: an atomic timestamp per entry stored
      on a hit, evicting the oldest of a sample of eight.
- [ ] Count-min sketch per shard, incremented on every lookup, halved every ten
      shard-capacities of lookups.
- [ ] Admission: a newcomer displaces a sampled victim only when it has been
      asked for more often. Refuse an entry larger than a sixteenth of a shard.
- [ ] Report accounted bytes and resident bytes separately, and record the gap
      between them in `99-reference/benchmarks.md`.
- [ ] Accept a record only at the queried name or a name the answer section
      reached by a CNAME from it. Drop the rest of the answer section, the whole
      additional section, and the authority section except a negative SOA.
- [ ] Assemble an answer by following a cached CNAME chain, with a hop limit of
      16 and a check that a hop does not point at itself.
- [ ] Forward every ANY query and store nothing from its response, neither the
      response nor the records inside it.
- [ ] Metrics: hits, misses, evictions, admissions refused, bytes per shard, and
      entry count. The hit ratio is a phase exit criterion.
- [ ] Flood test with random names under one domain, asserting the memory bound
      holds and that entries answering real traffic survive. Also a phase exit
      criterion.

## Testing

- **An alias chain survives the cache.** Store `www.example CNAME cdn.other` and
  `cdn.other A ...` from one reply, then ask for `www.example A` and get both
  records back. This is the test the first draft of this file would have failed,
  because its rule threw the address away.
- **A volunteered record is still refused.** A reply to `example.com` that also
  carries `bank.example A` stores the first and not the second.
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
