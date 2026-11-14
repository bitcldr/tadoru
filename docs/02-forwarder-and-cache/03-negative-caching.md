# Negative Caching

Tracked in [#14](https://github.com/bitcldr/tadoru/issues/14).

## What

Remember that a name does not exist, and remember that an upstream resolver
failed to answer. Both are answers worth keeping: without them, every lookup of
a misspelled domain and every query during an upstream outage goes back out on
the wire.

## Why

A network generates a surprising amount of traffic for names that do not exist.
Search-domain suffixes, a typo in a configuration file, a laptop probing for a
work domain on a home network: each of these repeats, and each one costs a full
round trip if the answer is thrown away.

Failure caching matters for a different reason. When an upstream stops
answering, every client retries, and each retry becomes a new upstream query
with its own timeout. The queue of waiting queries grows until the server runs
out of the memory or the sockets holding them. Remembering the failure for a
minute turns a self-inflicted flood into one query a minute.

## Spec

### The two kinds of negative answer

Source: [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2.

- **NXDOMAIN**, a name error: the name does not exist, for any type. Response
  code 3.
- **NODATA**: the name exists, but holds no record of the type asked for. The
  name is from RFC 2308 rather than the wire; there is no response code for it.
  Response code 0 with an empty answer section. There is no response code for
  it, which is why it has to be recognized by shape: NOERROR, no answer records,
  and a Start of Authority (SOA) record in the authority section.

Both are cached. They are not the same entry: a name with a NODATA for AAAA can
still have an A record.

### How long to keep it

Source: [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 5.

- The lifetime is the **smaller** of the SOA record's own time to live (TTL) and
  the MINIMUM field inside that SOA record.
- The MINIMUM field used to mean something else. RFC 2308 section 4 redefined it
  as the negative caching lifetime, and that is what it means now.
- RFC 2308 section 5 says a negative answer with no SOA record **should not** be
  cached. We treat that as a rule and do not cache it: there is nothing to say
  how long it is good for, and inventing a lifetime is inventing an answer.
- **Superseded in part by ADR-341:** a bare denial is an NXDOMAIN or a NODATA with no SOA in its
  authority section, an empty answer section, and no referral. An alias chain with nothing at its
  end is not one, and ADR-179 keeps it. `denial_without_soa_ttl` is 0 to 300 seconds, and 0 by
  default. It keeps a bare denial for the smallest of the setting, `maximum_ttl`, and the lifetime
  of its proof where it has one. `minimum_ttl` never raises it, and a Bogus bare denial stays a
  failure. It is never served stale and never written to a snapshot. The cache does not reuse a
  bare NXDOMAIN for the names below it (RFC 8020). With 0, the rule above holds as it is
  (`11-console-parity/05-resolver-and-forwarders.md`, "A bare denial").
- The SOA record has to be one that can be the zone's, which RFC 2308 section 3 asks
  for. The zone of a denied name is that name or one above it. An SOA owned by anything
  else is a record about another zone. Reading any SOA let an upstream set this lifetime
  from a zone nobody asked about. It also put that zone's record in the answer a client
  reads. Found by review.
- An NXDOMAIN needs the zone **above** the name. An SOA owned by the denied name says
  that name is a zone apex, and an apex exists, so such an answer contradicts itself. A
  NODATA is the opposite case. The apex of a zone with no record of one type is ordinary,
  and its own SOA is the right one. Review found the first version of this rule taking
  either for both.
- What this cannot do is prove which zone. The root is above every name, so an SOA owned
  by the root passes for any denial. Nothing in this phase holds the delegation chain that
  says otherwise. Phase 07 proves a denial rather than believing it. Until
  then this refuses what cannot be the zone rather than proving what is.
- A cap applies, as it does for positive answers. RFC 2308 section 5 suggests
  one to three hours; ours is configuration with a default of 15 minutes,
  because a name that did not exist an hour ago often exists now.

### Caching a failure is not the same thing

Source: [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520).

A timeout is not an answer, so RFC 2308 does not apply. RFC 9520 covers it, and
the rules below are all from section 3.2:

- A resolver **must** cache a resolution failure, and must suppress the repeat
  queries that would otherwise follow. Retrying without a cache is a denial of
  service against both the upstream and ourselves.
- The lifetime is **at least 1 second and at most 5 minutes**. Our default is 60
  seconds.
- Section 3.1 separately bounds retries per server address and transport, which
  `01-upstream-client.md` implements.
- The cache entry is per upstream and per question. One upstream failing does
  not mean the answer is unobtainable.

RFC 9520 requires the caching and the suppression. It does not say what response
code to send while a failure is cached. We send SERVFAIL, which is what a
resolver that could not resolve says, and it is our choice rather than a rule.

### What a negative entry must not do

- It must not hide a positive answer that arrives later from another upstream in
  the same query. Failure caching happens after the query gives up, not after
  the first upstream fails.
- It must not be created from a response we would not otherwise trust. Every
  matching rule in `01-upstream-client.md` applies first.

## Design

The negative entries live in the same cache as the positive ones. They are the
same shape of thing: a key, a lifetime, and a size. Two caches would mean two
sets of locks, two eviction policies, and two ways to be wrong about the bound.

`Value` lives in `core` alongside `CacheKey`, because `01-architecture.md` puts
cache keys and results there.

```rust
/// What the cache holds for a key. The negative variants are why this is an
/// enum and not a `Vec<Record>`.
pub enum Value {
    /// Records, with the set semantics of `02-l1-cache.md`.
    Positive(RecordSet),
    /// The name does not exist, for any type (RFC 2308 section 2.1).
    NameDoesNotExist(Denial),
    /// The name exists and holds nothing of this type (RFC 2308 section 2.2).
    NoRecordsOfThisType(Denial),
    /// Nobody answered. Served as SERVFAIL (RFC 9520).
    Failed,
}

/// What a negative answer has to carry to be re-served.
pub struct Denial {
    /// The SOA from the authority section. RFC 2308 section 6 requires a cached
    /// negative reply to carry it, and it is also where the lifetime came from.
    pub soa: Record<'static>,
    /// The alias chain the upstream returned, if any. A NODATA answer can carry
    /// CNAME records, and dropping them turns a valid answer into a wrong one.
    pub chain: Vec<Record<'static>>,
}
```

### The denial belongs at the end of the chain

An upstream asked for `alias.example A` can answer with
`alias.example CNAME missing.example` and rcode NXDOMAIN. Reading that as
"`alias.example` does not exist" is wrong twice over: `alias.example` plainly
does exist, because it has a CNAME, and the name that does not exist is
`missing.example`.

So the negative entry is stored under the **terminal** name of the chain, and
the chain itself is stored with it. A later query for `alias.example` follows
the cached CNAME, reaches the cached denial, and rebuilds the same answer the
upstream gave: the chain in the answer section, the SOA in the authority
section, and the original rcode.

This is how the reference server does it. Its cached negative is a record whose payload
keeps the response code, the answer section, and the authority section together,
so a hit reconstructs the reply rather than inventing one.

A chain that cannot be followed ends nowhere, so it carries no denial either. Two
aliases at one name is a reply the DNS does not allow. `02-l1-cache.md` already
refuses its records rather than guess which of them to follow. The denial half of
the same reply was still read. It was read at the queried name, rather than at an
end the chain never reached. That manufactured a NODATA, or an NXDOMAIN, for a
question the reply never answered. The denial then displaced the alias this server
held for that name, so one malformed reply emptied it. Nothing from such a reply
is kept now. Review found it.

### NXDOMAIN covers every type, and one entry per name gives that for free

An NXDOMAIN says the name does not exist at all, so it answers a later question
about any type at that name. An earlier draft of this file put the record type
in the cache key, which made that awkward: a stored NXDOMAIN for A did not match
a lookup for AAAA, and the fix on offer was a reserved type value that "no query
can ask for". ADR-011 rejects that, because a reserved wire value is still
representable and a crafted question collides with it.

Keying by name alone removes the problem rather than working around it. The
denial sits beside the per-type entries in one value, so any lookup for that
name sees it.

### Which entry wins

Two entries can exist for one name: a positive or NODATA entry under a type, and
a name-wide NXDOMAIN. They can disagree, because they arrived at different
times.

The problem is that they live in different shards. The shard comes from the hash
of the whole key, so `(name, A)` and `(name, NameError)` are not under one lock,
and no sequence of per-shard operations makes a write to both atomic. Codex
found an interleaving that defeats an ordered pair of writes: an NXDOMAIN writer
deletes the exact entries, a positive writer deletes the NXDOMAIN and inserts an
A record, and then the NXDOMAIN writer inserts its own entry. Both survive.

Two ways to fix it, and the second is the choice.

**Shard by name alone.** Every entry for one name lands in one shard, so a write
across types is one locked operation and the rules become a sequence anybody can
execute. The cost is that a popular name concentrates on one shard, and the
whole point of sharding was to spread the load.

**Make the pair unrepresentable.** One key per `(name, class, generation)`,
holding all types for that name:

```rust
/// Everything cached for one name. A name-wide denial and a per-type entry are
/// fields of one value, so they cannot be written independently and cannot
/// disagree.
pub struct NameEntry {
    pub types: HashMap<RecordType, (Value, Instant)>,
    /// Set by an NXDOMAIN. Setting it clears `types` in the same mutation.
    pub denial: Option<(Denial, Instant)>,
}
```

Now writing an NXDOMAIN and clearing the per-type entries is one mutation under
one lock, because they are one value. Writing a positive answer clears `denial`
in the same mutation. There is no interleaving, because there is no pair.

The lookup rules follow from the shape rather than needing to be enforced:

1. An unexpired entry in `types` for the queried type answers.
2. Otherwise, an unexpired CNAME in `types` answers, and the lookup continues at
   its target. A query for CNAME itself stops at step 1 instead.
3. Otherwise an unexpired `denial` answers, for any type.
4. Neither is a miss.

Three writes clear something else, and all three are one mutation because they
touch one value:

- An NXDOMAIN clears every entry in `types`. The name has ceased to exist.
- A positive or NODATA answer clears `denial`. The name exists after all.
- A positive CNAME clears every other type, and every other write removes a
  positive CNAME. Records of another type and a NODATA of one both say the
  name is not an alias. RFC 1034 section 3.6.2 says a name with a CNAME holds no
  other data. Keeping both lets one lookup say alias and another say address.
  A denial of the CNAME type contradicts nothing stored beside it, so
  it displaces nothing. A write that agrees with it leaves it in place. The
  first build applied the CNAME rule to that denial as well. One packet from any
  client then emptied the cache for a name of its choosing. Found by review.

This also removes the second lookup the earlier draft described, and the
insertion timestamp it needed. The cost is that the shard is chosen by name, so
this is the first option wearing the second option's clothes. That is the honest
summary: **the cache shards by name, not by name and type**, and a name that is
hot is hot on one shard. A name hot enough for that to matter is a name whose
answer is in the cache, so the work on that shard is a read under a read lock.

### What counts as a failure

"Failure" needs defining before it can be cached, and the earlier draft used the
word without saying what it meant. One resolution attempt against one upstream
ends in exactly one of these:

| Outcome                                 | Is it an answer? | What happens next                           |
| --------------------------------------- | ---------------- | ------------------------------------------- |
| NOERROR, NXDOMAIN, or NODATA            | Yes              | Cache it, answer the client                 |
| REFUSED, SERVFAIL, NOTIMP from upstream | No               | Try the next upstream                       |
| FORMERR                                 | No               | Retry once without EDNS, then next upstream |
| Timeout, or a network error             | No               | Try the next upstream                       |
| A reply that fails the RFC 5452 match   | Not even a reply | Keep waiting on this attempt                |

A rcode-bearing rejection is not a resolution. REFUSED means that upstream will
not serve us, and passing it to the client hides a working answer that another
upstream would have given.

**A failure of the whole resolution** is different from a failure of one
attempt. It happens when every upstream has been tried, or when the deadline is
spent. Only then does the client get SERVFAIL, and only then does anything go
into the failure cache.

That ordering matters: a fast SERVFAIL from one upstream must never beat a
slower real answer from another. The resolution waits for the answer it can get.

### The failure entry is keyed per upstream

A failure is a property of an upstream, not of a name. Two upstreams are
configured and one is down: the question is answerable, so a failure keyed by
question alone would deny an answer that exists.

RFC 9520 section 3.2 does not require this keying. It requires caching the
failure and suppressing the repeat queries, and per-upstream keying is our
choice, because it is the one that keeps the second upstream usable.

So there are two entries with two jobs:

- **Per upstream and question**, consulted when choosing where to send a query.
  An upstream with a live failure entry for this question is skipped. This is
  the one RFC 9520 is about.
- **Per question**, written only when the whole resolution failed, and served as
  SERVFAIL. This is what stops a client retrying in a loop.

What was built for the first is not keyed by the question. It is the rest of an upstream in
`05-latency-based-selection.md`: per configured destination of one route. Three attempts in a
row that heard nothing make the upstream suspect, and the silence of a probe of the server's own,
`. NS`, starts the rest, so no client question can rest an upstream. With the question in the key,
a dead upstream keeps its
explore share, because each new question explores it again. An upstream at rest is asked after the
others rather than skipped, and a route whose every upstream rests sends one probe and fails its
other questions at once. The paragraphs below give the reasoning as it was argued before the plan
pass of 2026-10-30.

The first is closer to the health state in `05-latency-based-selection.md` than
to a cached answer, and both are read when choosing an upstream. They stay
separate because they answer different questions: one is "is this upstream
usable for this name", the other is "how fast is this upstream". Merging them
would put a name-keyed map inside a per-upstream statistic.

**The failure state is bounded like everything else.** It is keyed by question
and upstream, so a flood of random names fills it exactly as it would fill the
cache. It therefore lives in the same sharded structure under the same byte
budget, with the same eviction. A separate unbounded map beside a bounded cache
would defeat the bound the phase exists to prove.

**Repeated failure backs off.** An upstream that fails again while its entry is
live gets a longer entry: 60 seconds, then 120, then 240, capped at the 5
minutes RFC 9520 allows. One success clears it. As built, the rest keeps the
upstream from the first attempts, so it cannot fail again while its rest is
live: the rest grows when the probe at its end hears nothing. Without the backoff, a long
outage is a query every 60 seconds per name, forever.

## Tasks

- [x] `Value` enum in `core`, replacing the record-set-only value. The denials
      are boxed. An enum is as large as its largest variant, and a `Denial`
      holds a whole SOA, so inlining it made **every** entry that much larger
      and the memory bound paid for it in evictions: the flood test slowed by a
      factor of eight and the cache held fewer names for the same budget.
- [x] `NameEntry`: every type for one name in one value, with the name-wide
      denial beside them, so the two cannot be written independently. It lives
      in `cache` rather than in `core` as this file said, because it is how the
      cache stores things and nothing outside needs its shape. What both crates
      do need is `NegativeAnswer`, and that is in `core`.
- [x] Recognize NXDOMAIN and NODATA from a response, including the NODATA shape
      that has no response code of its own: NOERROR, nothing of the type asked
      for, and an SOA in the authority section.
- [x] Lifetime from the smaller of the SOA TTL and the SOA MINIMUM field.
- [x] Refuse to cache a negative answer with no SOA in the authority section. Since ADR-341, this
      holds where `denial_without_soa_ttl` is 0, the default.
- [x] Refuse to read a denial out of a reply whose chain cannot be followed. Two
      aliases at one name is a reply the DNS does not allow, so neither half of it
      is kept. Reading one as a denial named the queried name, and that denial
      then displaced the alias the cache held for it.
- [x] Cap the negative lifetime. It goes through the same clamp as a positive
      answer, so an operator's ceiling applies to both. A separate negative cap
      waits for the configuration file in phase 03; this file's 15 minute
      default is a number nothing can set yet.
- [x] Serve a cached denial for a question of any type at that name, rebuilding
      the reply the upstream gave: the chain, the SOA, and the original rcode.
      The chain is the one the lookup walked to arrive, not one stored beside
      the denial.
- [x] Writing a denial clears the per-type entries in the same mutation, and
      writing a positive answer clears the denial. One lock, no interleaving.
      A denial and an answer go through **one** function in the shard, not two
      alike ones: the first version gave the denial its own copy of the size
      and admission rules, and the copy left out the check that measures the
      whole entry after the write, so a name could grow past the limit one
      NODATA at a time. Found by review.
- [x] An entry that has expired must not hide a denial that has not. Each
      candidate is tested for life before the next is considered, because the
      obvious spelling picks one and then tests it.
- [x] `Denial` carries the SOA, stored at the terminal name of the chain. It
      does **not** carry the chain, which this file's plan put there. Two
      aliases can reach one missing name, and a direct query for that name must
      receive neither of their chains; the chain a query travelled is the one
      the lookup walked, so the lookup already knows it and a stored copy could
      only disagree. This is the "alias chain replay" gap `00-phase.md` listed,
      and it is answered.
- [x] Classify every attempt outcome by the table above, so a REFUSED moves to
      the next upstream instead of reaching the client. Built with the
      forwarder; `01-upstream-client.md` carries the reasoning, including why
      FORMERR and NOTIMP are handled differently from the rest.
- [x] Fail the resolution only when every upstream is tried or the deadline is
      spent. A fast SERVFAIL must not beat a slower real answer, and it cannot:
      the failure is written after the resolution gives up, not after an
      attempt does. Since 2026-10-30 it is every upstream that does not rest,
      and the ones at rest after them. A route whose every upstream rests fails
      at once (`05-latency-based-selection.md`).
- [x] Failure entries live in the same sharded structure and byte budget as
      cached answers, through the same function, so a flood of names nobody can
      resolve is bounded exactly as a flood of names nobody wants is.
- [x] Per-upstream failure entries: moved to `05-latency-based-selection.md`,
      where the task now lives, so this list does not count it twice. The
      reasoning stays here because this file is where it was argued: 60
      seconds, doubling on repeat, capped at the 5 minutes RFC 9520 allows,
      cleared by one success. Deferred to `05-latency-based-selection.md`, for
      the reason this file already gives: it is health state read when choosing
      where to send, not a cached answer, and that file owns the choosing. The
      per-question entry above is the half RFC 9520 requires, and it is done.
      The key is also the open question: `CacheKey` is a name, a class and a
      generation, with nowhere for an address, and widening it for this would
      cost every key in the cache.
- [x] A per-question failure entry, written only when the whole resolution
      failed, served as SERVFAIL. Sixty seconds, inside the one second to five
      minutes RFC 9520 section 3.2 allows. It is keyed by the question and not
      by the name: another type at that name is a different question and
      nothing has been learned about it. An upstream answering SERVFAIL counts
      as a failed resolution the same as silence does, because no answer was
      obtained either way.
- [x] Metrics: negative hits by kind, and failure entries created. A rising
      failure count is the first sign an upstream is unwell.

## Testing

- **The shape of NODATA**, which has no response code of its own and so has to
  be recognized by shape. A NOERROR with no answers and an SOA is NODATA; a
  NOERROR with no answers and no SOA is not cacheable; a NOERROR with answers is
  positive. Since ADR-341, the second holds where `denial_without_soa_ttl` is 0, the default.
- **The lifetime is the smaller of two numbers.** Test both orders: SOA TTL 300
  with MINIMUM 60 gives 60, and SOA TTL 60 with MINIMUM 300 gives 60.
- **NXDOMAIN answers a different type.** Cache an NXDOMAIN from an A query, then
  ask for AAAA and MX at the same name and get the cached answer, not a query.
- **NODATA does not.** Cache a NODATA for AAAA, then ask for A and see a miss.
- **The precedence rules, both directions.** Cache an A record, then an
  NXDOMAIN, and assert the A record is gone rather than still answering. Then
  the reverse.
- **The denial keeps its SOA.** Cache an NXDOMAIN, serve it, and assert the
  authority section carries the same SOA the upstream sent (RFC 2308 section 6).
- **An alias to a missing name.** `alias.example CNAME missing.example` with
  NXDOMAIN. Assert the denial is stored at `missing.example`, that a later query
  for `alias.example` gets the CNAME plus the denial, and that a query for
  `alias.example` does not report `alias.example` as non-existent.
- **A failure does not hide a working upstream.** Two upstreams, one timing out,
  and the answer still arrives.
- **A REFUSED does not reach the client.** One upstream answers REFUSED and the
  other answers properly. The client gets the answer.
- **A fast rejection does not beat a slow answer.** One upstream returns
  SERVFAIL in 1 millisecond, the other a real answer in 100. The client gets the
  answer.
- **Backoff lengthens.** An upstream that keeps failing produces entries of 60,
  120 and 240 seconds, and one success returns it to 60.
- **The failure lifetime bounds the retry rate.** On a paused clock, a hundred
  queries during one failure lifetime produce one upstream query.

## References

- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) - negative caching.
  Short, and sections 2 and 5 are the whole of it for our purposes.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) - caching resolution
  failures. Published 2023, and the reason failure caching is a requirement
  rather than an optimization.
- `02-l1-cache.md` - the cache these entries live in.
- `01-upstream-client.md` - what has to be true before an answer gets this far.
