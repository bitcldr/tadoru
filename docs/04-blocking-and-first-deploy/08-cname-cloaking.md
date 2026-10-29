# CNAME Cloaking

Tracked in [#39](https://github.com/bitcldr/tadoru/issues/39).

## What

A second blocking test, against the names inside an answer rather than the name in the
question. A query for `metrics.example.com` can come back as an alias chain that ends at a
tracker on a list. The name the client asked for is on no list at all.

This feature walks the chain in the answer, tests each name it holds, and blocks the answer where
one of them is blocked. The log row records the name that matched and the whole chain.

## Why

Cloaking is how the advertising industry answered DNS blocking. A site publishes
`metrics.example.com` as a CNAME to `tracker.adtech.test`. The name a browser asks for
then belongs to the site, and the answer belongs to the tracker. No blocklist can hold the
first name, because it is different for every site and it changes whenever the site likes.

Every serious blocker tests the chain for that reason. Without it, a list of a million tracker
names blocks none of the traffic that reaches them through a first-party alias.

The recording matters as much as the test. "Why was `metrics.example.com` blocked" has no answer
that makes sense unless the row says which name in the chain matched.

## Spec

The alias rules are
[RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2 and
[RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 10.1. A CNAME is an alias for
the whole name, and a name with a CNAME has no other data.

### Where the second test runs

The first test is on the question, before the cache and before the resolver
(`01-blocklist-engine.md`). This one is after an answer exists and before it is written to the
client. So a request has two decision points, and the second one only runs where the first found
nothing.

The answer this test reads is the one the cache or the resolver produced. Nothing about the
answer changes because of this test, apart from replacing it with a blocked answer.

One case runs the test earlier, and it is the one where a query leaves this machine because of a
name a zone here holds. An alias in a local zone whose target no local zone holds is chased
through the ordinary path (`10-local-zone-lite.md`). The target went to an upstream before
anything read it against the lists. A blocked name never reaches an upstream, which is the
privacy half of blocking, so the target goes through the test first. The client still reads what
this test writes on the way out, because the chase's answer comes back through here. What the
early test decides is whether a query leaves at all. It asks the same group the same question, so
a group with `cname_blocking` off chases as it did. Found by review.

The disable switch reaches this test through the value the first test returns, and one path
returned the wrong one. A client outside the recursion access list is answered from a local zone
without the question being tested, and that path said the policy applied. So this test ran on a
server where an operator had turned blocking off, and a local alias chain came back blocked.
Found by review.

A query whose type is CNAME is one exception. Such a query asks for the alias record itself, so the
answer ends there and RFC 1034 section 4.3.2 forbids following it. The first test already read the
question's name. `resolver::assemble` reads the same rule, and review found this test breaking it.

The exception holds under a DNAME too. Review asked for the second test in that case, because a
CNAME query below a DNAME owner comes back as the synthesized alias. The answer carries a name and
no address either way. A client that wants what the name leads to asks for that name next, and the
first test reads it.

A query whose type is `ANY` is not an exception, even though RFC 1034 answers it with the alias and
does not follow it. A forwarder can answer it with the chain walked and the address in it, and that
answer is a route to the target. So `ANY` keeps the second test. The cost is a block for an `ANY`
answer that carries the alias alone. The gain is a client that cannot reach a blocked name by
asking for `ANY` instead of an address.

### What it walks

The chain, from the question name forward, one hop at a time.

```
metrics.example.com.  CNAME  cdn.example.net.
cdn.example.net.      CNAME  tracker.adtech.test.
tracker.adtech.test.  A      203.0.113.5
```

The walk starts at the question's name and finds the CNAME record whose owner is that
name. It takes that record's target and looks for a CNAME owning it. It stops where no
CNAME owns the current name. The names tested are the targets: `cdn.example.net` and
`tracker.adtech.test`.

Following owners rather than reading the answer in order is the correction review asked
for. An answer section holds the records a resolver collected, and their order is not the
chain's order. A forwarded answer can hold a record about a name that is not in the chain
at all. Testing it blocks an answer for a reason nobody can see in it.

The question's own name is not tested here. It was tested before the lookup
(`01-blocklist-engine.md`), and testing it twice is work with no answer in it.

The walk is bounded at 16 hops, which is the bound the resolver's own assembly uses. The first
draft said the resolver's bound covered this, and review was right that it does not: a forwarded
answer arrives whole from somebody else, and a cached answer is assembled under a bound of its own.
A walk over an answer needs its own number, and 16 is that number.

Each target goes through the decision of `01-blocklist-engine.md`, with the client's group and the
order of `06-client-groups.md`. The first target that is blocked blocks the answer.

An allow entry exempts the name it is about and nothing else. An allowed name in the
middle of a chain therefore does not clear a blocked target after it. Review found that
laundering. A publisher who owns one allowed name otherwise carries any tracker behind it.

### A DNAME this server cannot follow is refused

A DNAME rewrites a subtree rather than one name ([RFC
6672](https://datatracker.ietf.org/doc/html/rfc6672)). This server does not synthesize a
CNAME from one. `dns-proto` keeps the payload as opaque bytes (RFC 3597), and the query path reads
the target out of it where a rule needs that name. Phase 09 is where a zone engine gains the
rewrite.

Most answers built from a DNAME are tested anyway. A server that answers from one sends the CNAME it
synthesized beside it (RFC 6672 section 3.1). The walk follows that CNAME like any other.

The answer with no such CNAME is the one this feature refuses. RFC 6672 section 5.3.1 permits it, and
a client that knows the type follows the DNAME itself. The name it reaches is a name no rule was
read against, and this build cannot even read that name. So the answer gets SERVFAIL, with a
journal line, rather than going out untested.

The test is narrow. Only a DNAME whose owner is a proper ancestor of the name the walk stopped at
rewrites that name (RFC 6672 section 2.3). A DNAME of another subtree, or of the stopping name
itself, changes nothing.

Review corrected this three times. The first draft's test claimed the DNAME target was treated as a
name in the answer, which contradicted the algorithm. The second claimed a tracker behind a DNAME
was invisible here, which contradicted RFC 6672. The third sent a bare DNAME through, on the claim
that it leads a client nowhere, which contradicts RFC 6672 section 5.3.1.

The answer scrub of `02-forwarder-and-cache/02-l1-cache.md` reads the same payload for a second
purpose. A DNAME reaches the client only where the answer carries the alias that DNAME implies. So
an upstream cannot add a rewrite of a subtree to an answer the chain already explains. That is a
test of the pair rather than a synthesis.

So this phase holds part of RFC 6672 and names the rest. It reads the target out of a DNAME payload.
It refuses an answer rewritten by a DNAME the walk cannot follow. It keeps a DNAME only beside the
alias it implies. It does not synthesize an alias of its own, and a served zone gains that in
phase 09. It does not follow a DNAME while it resolves either, because a forwarder reads the chain
the upstream returned.

### The decision is not cached, and the answer is

The answer from upstream goes into the cache as it arrived, which is what keeps the cache
policy-neutral (ADR-004). The blocking decision is made per request against the group's policy.

So a cached cloaked answer is tested again on every request. That costs a handful of searches per
answer, which is the same handful the first test costs. What it buys is one cache for every group,
and a policy change taking effect on the next query rather than at the next expiry.

### What the log row carries

| Column         | Holds                                                                |
| -------------- | -------------------------------------------------------------------- |
| `block_name`   | The name in the chain that matched                                   |
| `chain`        | The whole chain as JSON, in order, starting with the question's name |
| `block_origin` | What kind of rule matched, the same as any other block               |
| `block_list`   | The source id, where a source matched                                |

`block_name` is empty for a block on the question's own name, which is how a row says which of
the two tests fired. `chain` is present only where the answer held one.

Both columns exist since phase 03 and are empty until this feature
(`03-config-store-and-api/11-query-log.md`). `store_names = false` clears both, because a chain is
a list of names.

### Turning it off

`cname_blocking = true` in `blocking.toml` is the answer for every group. A group in
`clients.toml` can write its own `cname_blocking` and get another one. Off means the second test
never runs for that group.

The first draft made it one switch for the whole server. The argument was that the cost is per
answer, and that a group wanting no blocking can turn its blocking off. Review was right that both
halves are wrong. The setting changes what this server protects, so it belongs where the rest of
the group's protection is. `00-phase.md` says blocking settings attach to groups. Turning a
group's blocking off instead takes every rule away from it, which is not what one tolerated vendor
is worth. `Group.blocked` is the precedent: the group's own value where it wrote one, and the
`blocking.toml` answer where it did not.

### What this does not catch

Three things, named so nobody expects them.

An answer with no CNAME and a tracker's address in it. This feature tests names. An
address list is a different feature, and nobody asked for it.

A tracker reached by an alias that resolves inside the same answer through a name no list holds.
The test is only as good as the lists.

A client that resolves the tracker itself, over its own encrypted resolver. That is
`09-bypass-prevention.md`, and its honest answer is a firewall rule.

## Design

Crate `pipeline`, in the step that writes an answer.

```rust
/// The chain of an answer, from the question's name forward.
///
/// Needs the question, because the walk starts there and follows CNAME owners. Borrowed from
/// the answer rather than copied, and bounded at `MAX_CHAIN` hops.
fn chain_of<'a>(question: &Question<'a>, answer: &'a Answer<'a>) -> Chain<'a>;

/// The second test. `None` means the answer goes out as it is.
///
/// Takes both guards a request holds: the policy of its revision, and the source content the
/// refresh task published (`02-atomic-list-compilation.md`). A decision made from one without
/// the other is a decision about half a policy.
fn cloaked(chain: &Chain<'_>, policy: &Policy, sources: &Sources, group: GroupId)
    -> Option<Matched>;
```

`chain_of` borrows the names, so the common case of an answer with no CNAME allocates
nothing and the walk ends at once. It answers a `Chain` rather than an iterator. The walk
looks a record up by owner at each hop, and it needs a bound to stop at.

The test reuses the decision function of `01-blocklist-engine.md` per name. There is no second
matcher and no second order, because a rule about a name means the same thing wherever the name
came from.

The `chain` column is built only where a block happens. Serializing a chain for every
answer that is not blocked is work for a column nobody reads.

### What was built

Two names of the sketch above changed, and one rule got an answer the sketch left open.

`chain_of(question, records)` takes the records rather than the whole answer, because the walk
reads the answer section and nothing else. `cloaked` became a method on the pipeline and answers
the `Answer` to send rather than a `Matched`. It has to build the blocked answer anyway. The
name-by-name decision came out of the first test as `hit_of`, so both tests read one order. Since 10.05 it is named
`judged`, and it keeps the allow rule too
([Blocking and clients](../10-web-console/05-blocking-and-clients.md)).

A chain of 17 hops answers SERVFAIL. The walk stops at `MAX_CHAIN`, and `Chain::stop` says whether
a 17th hop was there. A cut chain with nothing blocked in the walked part is refused rather than
sent. The untested part of it is where a tracker hides from this test. Failing closed
costs an answer for a chain no ordinary site publishes.

The walk also stops at a name it saw before, or at the question's name again. A loop in an answer
is a loop somebody else assembled, and walking it to the bound tests the same names twice. A 17th
hop back into the chain is not a refusal either, because every name in it went through a rule.

Review then changed eleven things in the feature.

Both tests read one snapshot of the lists, taken once per query beside the policy. Two reads let a
refresh land between them: the old content blocks only the target, the new content blocks only the
question, and the query in the middle is answered by neither. `blocked` and `cloaked` take the
snapshot as an argument, so neither can read a second one.

A group with no rule that can block refuses nothing. The first test had that as a fast path, and
the second test needed it as a rule: a fresh install blocks nothing, so it must answer a long chain
rather than refuse it. `tests_nothing` is the one place that decides it.

An answer whose response code is not NOERROR is sent as it arrived. The records of a failure are
whatever the upstream sent with it, and the resolver recorded that failure before this runs. A
block built from them answers one query with a block and the next from the cached failure.

Two different aliases of one name are refused with SERVFAIL. One name owns one CNAME ([RFC 1034
section 3.6.2](https://datatracker.ietf.org/doc/html/rfc1034#section-3.6.2)), and two of them are a
bypass rather than a shape to choose from: the record the walk reads first decides the answer, so a
harmless target above a blocked one carries the blocked one through. `resolver::cacheable`
refuses the same shape. The same alias written twice has one next hop, so it is walked.
`Chain::cut` became `Chain::stop`, which is a `Cut`, because each refusal logs a different line.
The DNAME refusal of the next round made it a fourth value.

Where `store_names` is on, the refusal line carries the name. Where it is off, the line carries the
hop count and no name. A line in the journal is a name
written down, which is the one thing that setting asks this server not to do.

Where the chain's JSON is longer than the column holds, the column is left out. The queue cuts a long
column to its bound, and half a JSON array is a column nothing can parse. Sixteen names of escaped
bytes pass four kilobytes. The row still names the target that matched.

`GET /api/queries` answers both columns. Storing an explanation an operator cannot read through the
API is storing it for nobody. The `chain` field of that answer is a list of names rather than the
text of one, because the column holds a list. A caller that parses a string twice is a caller
reading the storage format.

A second round of review then found four more.

A query for a CNAME is answered rather than chased, which the "Where the second test runs" section
above describes. A bare DNAME is refused, which the DNAME section describes.

`tests_nothing` reads whether a rule can block rather than whether a container is empty. Reading
emptiness refused a long chain for a group that blocks nothing. Five shapes are full containers that
block nothing:

- allow-only entries in the group,
- a named source this server does not hold,
- a held source whose set holds exceptions only,
- a block pattern for another query type,
- allow-only entries in `blocking.toml`.

`tests_nothing` answers what a rule can do rather than what it will do. Take an allow entry and a
block entry for one name, or a pattern that no name matches. Such a rule can never fire, and this
function still says the group blocks. Deciding the other question per query means walking the name
space, so the answer is the reachable one.

The cache keeps nothing from a reply that holds a CNAME and the asked-for type at one owner.
`resolver::cacheable` collected the direct records before the aliases, so such a reply cached the
address alone. The first query was then blocked through the alias target, and the second was
answered from a cache entry with no chain in it. The whole reply is now refused, which is what one
name owning an alias and other data is worth (RFC 1034 section 3.6.2).

One finding was rejected. It asked for a chain that stops on a loop to be refused like a chain cut
at the bound. A loop's every name went through a rule, so there is no untested name to fail closed
about. `resolver::cacheable` treats a loop the same way.

## Tasks

- [x] `chain_of`, taking the question and the answer, following CNAME owners from the question's
      name, bounded at 16 hops.
- [x] The second test after the answer exists and before it is written, running only where the
      first test found nothing, and taking both guards.
- [x] The first blocked target in chain order wins, and an allow entry exempts only the name it is
      about.
- [x] `block_name` and `chain` filled, and cleared where `store_names` is false.
- [x] `cname_blocking` in `blocking.toml`, default true, and per group in `clients.toml`, with a
      row for each in `manual/configuration.md`.
- [x] `manual/blocking.md` explains cloaking, what the chain column holds, and the four things
      this does not catch, including a DNAME.
- [x] One snapshot of the lists per query, read beside the policy and passed to both tests.
- [x] A group that can block nothing refuses nothing, and a response code that is not NOERROR is
      sent as it arrived.
- [x] Two different aliases of one name are refused, and the same alias twice is walked.
- [x] The two columns in `GET /api/queries` and in `manual/query-log.md`.
- [x] `cname_blocking = true` in the `blocking.toml` the installer writes.
- [x] A CNAME query is answered rather than chased, and a DNAME this server cannot follow is
      refused with a journal line.
- [x] `tests_nothing` asks whether a rule can block, over entries, sources and patterns.
- [x] `resolver::cacheable` keeps nothing from a reply holding an alias beside the asked-for type.
- [x] The `chain` field of `GET /api/queries` is a list of names.
- [x] `cname_blocking` in the group of `GET /api/clients/groups`, absent where the group names no
      answer of its own.
- [x] An answer this server cannot walk is refused on every path, not only where a rule can block.
      What was built: the forwarder and the walk read each reply as it arrived, with
      `alias_chain::AliasWalk`, before the validation, the scrub, the single flight and the cache.
      Two links at one name, a name that is an alias and owns other data, and in a forwarded
      reply a chain past 16 links, fail that attempt, and the next upstream or name server is
      asked. A name below a DNAME is an alias, a DNAME whose rewrite is too long included, and
      every response code that is not a failure code is read, YXDOMAIN among them. The hedge,
      the probe of a negative trust anchor and the DNSSEC chase of a priming read the same
      check. Where none gives a clean answer, the client gets SERVFAIL with Extended DNS Error 0
      and a fixed text, and the failure is cached as any other. So a group that blocks nothing, a
      client the bypass list names, a group with `cname_blocking` off and a validating route get
      the same SERVFAIL. The maintainer chose the retry, the code and the cache on 2026-10-29.
      Found by review.
- [x] A name that owns an alias and the type asked for is refused. The walk did not stop at such a
      name, as this line first said: it followed the alias, and the scrub then dropped the other
      data, so the client read an answer this server repaired. Every record of the alias's class at
      the name is read, not only the type asked for. An NSEC and the signatures over the CNAME and
      the NSEC may sit there (RFC 4035 section 2.5), and nothing else may. It is refused with the
      task above. Found by review.
- [ ] A local alias to a blocked target is blocked once. The chase out of a local zone blocks the
      target and keeps the aliases in front. For a NOERROR block, the answer-side test then walks
      that answer, blocks the same target again and counts it a second time. Its answer replaces the
      first, so the aliases of the zone are lost. The fix is one owner for the block: the test skips
      an answer that is `Source::Blocked` already, or the chase leaves the block to the test. Found
      by the review of `07-dnssec-validation/06-extended-dns-errors.md`.

## Testing

- **A cloaked name is blocked.** An answer whose chain ends at a blocked name is replaced by the
  blocked answer, and the row names the chain.
- **An unrelated record in the answer is not tested.** An answer holding a blocked name that no
  hop of the chain reaches is sent as it is. This is the case reading the answer in order gets
  wrong.
- **The walk follows owners.** An answer whose records are in a shuffled order gives the same
  chain as one in order.
- **A name the first test blocks reports no chain**, and `block_name` stays empty for it.
- **The first blocked target is the one reported**, with two blocked names in one chain, and the
  same pair of names in a shuffled answer section.
- **An allowed name in the middle does not clear a later block.** A chain of an allowed name
  followed by a blocked one is blocked, which is the laundering this refuses.
- **An allow entry for the final target answers the query**, because that is the name the entry is
  about.
- **A chain of 17 hops stops at 16**, and the answer is refused rather than walked further.
- **An answer with no CNAME is sent as it is.** What the walk costs is not asserted here, because a
  test at this level cannot see an allocation.
- **The cache holds the real answer.** Block a cloaked name for one group, then ask as a group with
  no blocking, and assert the second answer came from the cache and holds the chain.
- **A policy change takes effect on the next query**, not at the next expiry.
- **A DNAME with no alias beside it is refused**, **a DNAME that covers no name in the answer is
  answered**, and **the alias a DNAME answer carries is walked**. **A conforming DNAME answer is
  answered whole**, with the DNAME, the alias and the address all in it. That holds the refusal to
  the case the RFC calls wrong.
- **Two aliases of one name are refused**, with one alias of that name answered, and **the same
  alias written twice is walked**.
- **A long chain is not refused where the group blocks nothing**, and **a rule that cannot block
  leaves an answer alone**, over each of the five shapes that hold rules and block nothing.
- **A CNAME query is answered rather than chased.**
- **One cached answer serves a group with the test off and a group with it on**, with one query to
  the upstream.
- **A list that commits while a query waits is not read by it**, and the next query reads it.
- **A hop past the bound that goes back into the chain is answered**, because every name in it went
  through a rule.
- **A failure carrying an alias is not blocked**, with the same records under NOERROR blocked, so
  the test cannot pass by doing nothing.
- **A chain too long for the column is left out**, and one hop of the same size fits.
- **The longest name a query can carry fits the column that holds one.** The test builds the 255
  wire bytes, prints them as 1004 characters, and holds that against the query log bound.
- **`cname_blocking = false` sends the answer through** and logs no block, and turning it back on
  blocks the next query out of the same cache entry.
- **`store_names = false` clears the chain** and leaves the origin column saying what matched.
- **A `dig` against a running server**, which is how an operator sees this:

```bash
# The chain, from an upstream that is allowed to answer it.
dig @127.0.0.1 metrics.example.com A +noall +answer

# The same name with cloaking on, which answers the block response.
dig @127.0.0.1 metrics.example.com A +short
```

## References

- `01-blocklist-engine.md` - the decision this test reuses, name by name.
- `04-blocking-responses.md` - what replaces the answer.
- `06-client-groups.md` - the group whose policy the chain is tested against.
- `09-bypass-prevention.md` - the bypass this feature cannot answer.
- `03-config-store-and-api/11-query-log.md` - the `block_name` and `chain` columns this fills.
- `00-project/02-decisions.md` - ADR-004, and why the decision is not cached.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2 and
  [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 10.1 - what a CNAME is.
- [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) - DNAME, which this does not follow.
