# CNAME Cloaking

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

### DNAME is not in this

A DNAME rewrites a subtree rather than one name ([RFC
6672](https://datatracker.ietf.org/doc/html/rfc6672)). This server does not synthesize a
CNAME from one. Phase 09 is where a zone engine gains that.

The walk follows CNAME owners, so a DNAME record in an answer is not walked and its target is not
tested. A forwarded answer can carry one, because an upstream sends what it likes, and this feature
steps over it. That is a gap rather than a decision: a tracker reached through a DNAME is not caught
until this walk knows what a DNAME means. Review found the first draft's test claiming the target
was treated as a name in the answer, which contradicted the algorithm.

### The decision is not cached, and the answer is

The answer from upstream goes into the cache as it arrived, which is what keeps the cache
policy-neutral (ADR-004). The blocking decision is made per request against the group's policy.

So a cached cloaked answer is tested again on every request. That costs a handful of searches per
answer, which is the same handful the first test costs. What it buys is one cache for every group,
and a policy change taking effect on the next query rather than at the next expiry.

### What the log row carries

| Column         | Holds                                                               |
| -------------- | ------------------------------------------------------------------- |
| `block_name`   | The name in the chain that matched                                   |
| `chain`        | The whole chain as JSON, in order, starting with the question's name  |
| `block_origin` | What kind of rule matched, the same as any other block                |
| `block_list`   | The source id, where a source matched                                |

`block_name` is empty for a block on the question's own name, which is how a row says which of
the two tests fired. `chain` is present only where the answer held one.

Both columns exist since phase 03 and are empty until this feature
(`03-config-store-and-api/11-query-log.md`). `store_names = false` clears both, because a chain is
a list of names.

### Turning it off

`cname_blocking = true` in `blocking.toml`, global rather than per group. Off means the second
test never runs.

Global because the cost is per answer rather than per group. A house that wants cloaking
blocked on one machine wants it blocked on all of them. A per-group switch is a setting
with no question behind it, and `06-client-groups.md` has the answer for a machine that
wants no blocking at all.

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

## Tasks

- [ ] `chain_of`, taking the question and the answer, following CNAME owners from the question's
      name, bounded at 16 hops.
- [ ] The second test after the answer exists and before it is written, running only where the
      first test found nothing, and taking both guards.
- [ ] The first blocked target in chain order wins, and an allow entry exempts only the name it is
      about.
- [ ] `block_name` and `chain` filled, and cleared where `store_names` is false.
- [ ] `cname_blocking` in `blocking.toml`, default true, with its row in
      `manual/configuration.md`.
- [ ] `manual/blocking.md` explains cloaking, what the chain column holds, and the four things
      this does not catch, including a DNAME.

## Testing

- **A cloaked name is blocked.** An answer whose chain ends at a blocked name is replaced by the
  blocked answer, and the row names the chain.
- **An unrelated record in the answer is not tested.** An answer holding a blocked name that no
  hop of the chain reaches is sent as it is. This is the case reading the answer in order gets
  wrong.
- **The walk follows owners.** An answer whose records are in a shuffled order gives the same
  chain as one in order.
- **The question's name is tested once.** A blocked question does not report a chain, and
  `block_name` stays empty for it.
- **The first blocked target is the one reported**, with two blocked names in one chain.
- **An allowed name in the middle does not clear a later block.** A chain of an allowed name
  followed by a blocked one is blocked, which is the laundering this refuses.
- **An allow entry for the final target answers the query**, because that is the name the entry is
  about.
- **A chain of 17 hops stops at 16**, and the answer is refused rather than walked further.
- **An answer with no CNAME costs nothing.** Assert no allocation and no search beyond the first
  test.
- **The cache holds the real answer.** Block a cloaked name for one group, then ask as a group with
  no blocking, and assert the second answer came from the cache and holds the chain.
- **A policy change takes effect on the next query**, not at the next expiry.
- **A DNAME target is not tested**, which is the gap this feature names rather than hides.
- **`cname_blocking = false` sends the answer through** and logs no block.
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
