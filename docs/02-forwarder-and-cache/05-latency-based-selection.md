# Latency-Based Upstream Selection

Tracked in [#16](https://github.com/bitcldr/tadoru/issues/16).

## What

Choose which upstream resolver to ask, using how fast each one has been
answering over User Datagram Protocol (UDP) or Transmission Control Protocol
(TCP). A slow or dead upstream stops receiving queries without anybody editing a
configuration file.

## Why

A configured list of upstreams is a list of equals until one of them is not.
Resolvers go slow before they go down, and a fixed order sends every query to a
resolver that takes 400 milliseconds while a healthy one sits idle. Round-robin
is no better: it spreads the damage evenly instead of avoiding it.

The failure caching in `03-negative-caching.md` handles an upstream that is
plainly broken. This handles the more common case, where an upstream still
answers but is now the slowest path to an answer.

## Spec

There is no RFC here either. These are our rules.

### What is measured

- Round-trip time per upstream, from sending the query to accepting a matching
  reply.
- A timeout is recorded as a sample at the timeout value, not skipped, and not
  at what the clock says either. An upstream that never answers must look slow,
  and skipping the sample makes it look like it has no history. An attempt gets
  the smaller of its own timeout and what is left of the deadline, so a late
  attempt gives up early: recording that elapsed time would make an upstream
  that did not answer at all look faster than one that did. Found by review.
- A discarded reply, the mismatches from `01-upstream-client.md`, is not a
  sample. It says nothing about the upstream's speed.
- A reply carrying a failure code is a sample at the timeout value, the same as a
  timeout. SERVFAIL, REFUSED, NOTIMP and FORMERR are the upstream saying it cannot
  answer, and answering that takes no time. An upstream that refuses in a millisecond
  otherwise holds the best measurement on the table. It then takes the first attempt
  of every resolution, ahead of one that answers in twenty. The explore share is what
  gives it another chance. Found by review.
- Two costs of that come with it, and both are accepted rather than unnoticed. A zone
  whose answer is a real SERVFAIL, such as one that fails validation upstream, demotes
  every upstream that answers about it. They are demoted together, so which one is
  fastest does not change. And an upstream asked twice in one resolution is sampled
  twice, which a timeout already was. Review named both.
- Not sampling such a reply at all is the other option, and it is worse. `choose`
  prefers an upstream with no sample over every measured one. So that one buys an upstream
  which only ever fails a permanent place at the front.
- A socket error after the query left is a sample at the timeout value too. On a connected
  datagram socket it is how an ICMP port unreachable arrives, which RFC 9520 section 2.3 counts
  with the timeouts as a server that is not there. Without the sample, a router whose DNS port
  closed kept its last average and took the first attempt of every resolution. A socket error
  before anything left, such as a bind that failed, is this machine's own and is no sample. Found
  by the plan pass of the rest below.
- Neither a timeout nor a failure code reaches the latency histogram. There is no
  measurement in either, and a REFUSED that arrived at once is not a ten second answer.
  The difference between the query counter and the histogram's count says how many
  attempts nobody answered, which the metrics task below promises. Review
  found the synthetic value going into the histogram, which made that difference always
  zero.

### How it is summarized

- A rolling average, so old measurements fade. A plain mean over all time means
  an upstream that was slow an hour ago is still being punished.
- The average is per **address** and per protocol, not per upstream. One
  upstream holds several addresses, which are separate machines that fail
  separately (`01-upstream-client.md`). UDP and TCP to the same address also
  have different costs, and mixing them makes both numbers wrong.
- What an **upstream** is worth, for the choosing, is what its best address is
  worth. A retry moves to the next address of the same upstream, so the one that
  answers is the one that matters.

### How the choice is made

**One query goes to one upstream.** Configuring several does not send a query to
several. This is worth stating because the opposite reading is the natural one,
and it is wrong: a second upstream is a fallback and a measurement, not a
duplicate.

- A new upstream, with no history, is tried. Otherwise the list can never
  change, because an upstream with no samples would never be chosen and so would
  never get any.
- The fastest is preferred, but not exclusively. Sending everything to the
  current winner means the others have no fresh samples, and their averages
  become stale rather than wrong.
- A second query goes out only when the first upstream **failed**. That is the
  retry in `01-upstream-client.md`, and it costs the failed attempt's timeout
  before it starts.

Concurrent forwarding is a separate switch, and the phase goal names it: ask
more than one upstream at once and take the first answer. It is configuration,
off by default, and bounded to two.

With three upstreams configured and the defaults, one query goes to one place:

| Situation                    | Upstreams queried                          |
| ---------------------------- | ------------------------------------------ |
| Ordinary query               | One, the fastest, about 90 percent of them |
| Exploration                  | One, a slower one, about 10 percent        |
| The chosen upstream fails    | A second, after the first attempt gave up  |
| The fastest upstream rests   | One of the others, and the one at rest last |
| Every upstream rests         | None, or one probe at the end of a rest     |
| Concurrent forwarding, if on | Two at once, every query                   |

The difference between the last two rows is the whole argument below. The retry
sends a second query only when it has to. Concurrency sends one always,
including on the large majority of queries where the first upstream was fine.

### An upstream that stops answering

The average alone does not stop a dead upstream from costing. One timeout puts it last, but the
explore share still sends it first attempts, and each one costs a client a whole timeout before the
retry. So an upstream that answers nothing, and then fails a probe of the server's own, rests, and
while it rests it is asked after the others.

- **What counts.** An attempt that heard nothing from the upstream for its whole timeout. A reply
  of any kind ends the count and ends a rest: an answer, a failure code, a referral, a reply in
  another case, and a datagram with TC whose stream then failed. The machine is there. A timeout
  that the deadline cut short says nothing, because a second attempt gets what is left of the
  deadline, and a server that answers in a second would look silent. A socket error says nothing
  either: a forged ICMP message can raise one, as the walk's rule says
  (`05-recursive-resolver/05-ns-selection.md`). Nor does a failed handshake of an encrypted
  upstream, which proves a peer that speaks. Each still lowers the average, as above.
- **When it starts.** Three such attempts in a row make the upstream suspect, and nothing more.
  A client chooses its question, and an upstream is silent on the names of a zone whose servers
  drop queries while it answers every other name. So the server then asks a question of its own,
  `. NS`, over the route's transport and with its EDNS, and only the silence of that probe, for its
  whole timeout, starts a rest of 60 seconds. A client question can never start or lengthen a
  rest. One lost datagram does not cost a probe either. Review found the first version resting a
  working upstream on three questions of one client, which took its route down (R-UFA-001). The
  maintainer chose the probe of the server's own on 2026-10-30.
- **How it ends.** At the end of the rest, one resolution claims the probe, which is the same
  `. NS`. The claim keeps the level, and it holds the upstream for the attempt timeout and a second
  or two. A probe that was sent and heard nothing doubles the rest: 120, then 240, then 300
  seconds, and 300 after that. A probe that was sent and cut short by the deadline settles
  nothing, and the next resolution claims the upstream once the claim runs out. A probe that was
  cancelled, or that could not be sent because the budget, the sockets or the deadline of its
  resolution kept it back, settles nothing either, and it gives its claims back at once, that of
  the upstream and that of the route, so the next resolution sends the probe. Where the route is
  at rest, the question of a probe that could not be sent fails with that cause, such as
  `no_sockets_left`, not with `resting`: the cause is this machine's, not the route's
  (R-UF2-001). An attempt that was in flight when the rest began, or that
  reached the upstream some other way, is not the probe, and its silence changes nothing. A reply
  of any kind, from the probe or from any other attempt, ends the rest and the suspicion.
- **The key.** The rest is per configured destination of one route, beside its average, and it is
  kept and dropped with it on a reload. Two routes that list one address keep two rests. The
  question is not in the key: with it, a dead upstream keeps its explore share, because each new
  question explores it again.
- **What an operator sees.** A suspicion logs an info line. A rest that starts, and each probe at
  the end of a rest that gets no answer, log a warning, and the reply that ends a rest logs an info
  line. Each line names the route, `ordinary` or the suffix of a `[[forward]]`, the address and the
  transport, since two routes can list one router. `dns_upstream_suspects_total` counts the
  suspicions and `dns_upstream_rests_total` every failed probe, the ones at the longest rest
  included, by the same three labels, a set the configuration bounds.

How the order reads it:

- The upstreams that do not rest go first, the first of them by the latency choice, and an upstream
  at rest takes no explore turn. The ones at rest go after them, so one is still asked where every
  other upstream failed the question. A resolution fails after every upstream that does not rest
  was tried. That replaces the rule of `03-negative-caching.md` that it fails after every upstream
  was tried. Without the order, the rest bought nothing.
- A suspect upstream does not rest, so it keeps its place. Where an upstream is suspect, or its
  rest is over, the resolution that sees it first claims its probe and sends `. NS` before the
  client's question. The probe goes out whatever is left of the deadline. Its reply ends the rest,
  and only its silence for a whole timeout settles one, so a short deadline cannot keep a route at
  rest (R-UFA-002). Then the order is read again, with no second claim.
- Where the claim of a route at rest finds nothing left to take, a reply moved a rest after the
  rests were read. The rests are read again, and the question does not fail (R-UF-006).
- A route whose every upstream rests sends one probe at a time. Its lease is claimed with a
  compare-and-swap before the probe's upstream is, so two resolutions never probe two upstreams of
  that route at once. Every other question fails at once with `resting`, and nothing is asked. A
  route with one upstream is such a route whenever its upstream rests. The maintainer chose this
  on 2026-10-30, over asking every upstream anyway, because a dead upstream otherwise cost a
  timeout on each new question.
- `resting` is SERVFAIL with no failure entry and no hold-off of the client's prefix. The rest is
  the cached failure, keyed by the destination, and an entry for the question would outlive a
  probe that answers by up to `failure_ttl`. A question with stale data behind it gets the stale
  answer, and the failed refresh writes the recheck entry of ADR-038, as any refresh that failed
  does. At the end of a chase across routes (ADR-179), the hold of the alias question keeps it as
  it keeps a target that timed out, so the alias is not asked again on each client question. Found
  by review (R-UF-003).
- The rests are read again before each send. Where every upstream of the route rests by then,
  because another resolution's probe heard nothing after this one read the order, no question goes
  out but a probe (R-UF-001).
- The move to an upstream with an open connection, after a socket budget ran out, follows the order
  from where the attempt stands, and the attempts after it go on from where it moved to. The numbers
  of the list took a resting upstream ahead of one that answers, found by the plan pass. Going on
  from the number of the attempt asked the moved-to upstream twice, found by review (R-UF-002).
- A reload keeps the health of a route, rests included, only where the upstreams, the alpha, the
  timeout and the deadline stay the same. The deadline decides which attempts had their whole
  timeout, so a rest learned under one is not one under another (R-UFA-002).

These are Tadoru's rules. RFC 9520 section 3.2 asks a resolver to cache resolution failures and
leaves the key to the implementation. Its own example keys an unresponsive server by its address
alone. The rest takes its five-minute ceiling and its backoff from that section. The cache entry per
question that the section requires is `03-negative-caching.md`'s, and it is unchanged.

## Design

Crate: `resolver`.

```rust
/// What we know about how each upstream has been behaving.
pub struct UpstreamHealth { /* per upstream: rolling latency, sample count */ }

impl UpstreamHealth {
    /// The order to try upstreams in for this query.
    pub fn order(&self) -> impl Iterator<Item = &Upstream>;
    pub fn record(&self, upstream: &Upstream, outcome: Outcome);
}
```

### An exponentially weighted average, not a window

A window of the last N samples needs a ring buffer per upstream and a walk over
it to get the average. An exponentially weighted moving average needs one
number:

```
average = average + alpha * (sample - average)
```

Old samples fade geometrically rather than falling off a cliff, which is the
behavior we want anyway, and `alpha` says how fast. It is one multiply and one
add per sample, and one word of state per upstream.

The number to keep is the smoothed round-trip time, not the raw last one. A
single slow answer from a healthy resolver is normal and must not move the
choice.

### The policy, with numbers

Naming explore-and-exploit describes the problem and decides nothing. The
constants below are the starting policy. They are a guess, and the tests measure
them rather than assume them.

- `alpha` is 0.2. Each sample moves the average a fifth of the way toward it.
- A new upstream starts with **no** average rather than an optimistic one, and
  is tried once before it can be compared. An invented starting value is a guess
  that takes several samples to undo.
- The fastest upstream gets 90 percent of queries. The remaining 10 percent is
  split evenly over the others. With one alternative that alternative gets 10
  percent; with three it is 3.3 percent each.

**What `alpha` of 0.2 actually does.** A single sample moves the average a long
way, and the earlier draft of this file claimed the opposite:

| Before | Sample          | After    |
| ------ | --------------- | -------- |
| 20 ms  | 200 ms answer   | 56 ms    |
| 1 ms   | 2000 ms timeout | 400.8 ms |

One timeout therefore removes an upstream from first place immediately. That is
deliberate: an upstream that just failed to answer is not the one to ask next.
It also means a single packet loss costs an upstream its position for a while,
so `alpha` is configuration and 0.2 is the starting value, not a conclusion.

**How long recovery takes.** The average approaches its target geometrically:

```
average after n samples = recovered + (initial - recovered) * 0.8^n
```

An upstream going from 2000 ms to 1 ms, against an incumbent at 20 ms, needs 21
samples to overtake. At a 10 percent share that is **210 queries on average**,
and at 5 percent it is 420. These are expectations and not guarantees, because
the share is a probability: no finite number of queries is certain to produce a
sample.

### The average is not a timer

An exponentially weighted average moves when samples arrive, and not otherwise.
An upstream that stops being chosen keeps its last average forever, however
stale.

That is why the exploration share is load-bearing rather than a refinement: it
is the only thing that produces samples for an upstream that is losing. Without
it the averages freeze and the system cannot notice a recovery at all.

It also bounds the worst case. An upstream that has gone bad still receives its
share of queries, and each one pays its latency. That is the price of finding
out, and it is why the share is small.

### State is shared and hot

Every query reads this and every answer writes it, from every worker. The read
path must not take a lock, or every query in the server queues behind one mutex.

The first version is an atomic per upstream: the smoothed latency as an
`AtomicU32` of microseconds, read with `Relaxed` ordering and updated with a
compare-and-swap. A lost update under contention loses one sample, which an
exponentially weighted average does not care about.

`arc_swap` is the wrong tool here and the earlier draft of this file reached for
it out of habit. It publishes an immutable snapshot cheaply, which suits
configuration that changes rarely. This changes on every answer. If the atomic
per upstream turns out to be contended, the fix is a periodic publisher that
aggregates samples and swaps a snapshot on an interval, and that is when
`arc_swap` earns its place.

### Concurrent forwarding is off by default

Asking two upstreams and taking the first answer lowers the tail latency and
doubles the upstream traffic. How much it lowers it depends on how the two
upstreams fail, and the phrase "halves the tail" would be a claim this design
cannot support.

It is worth being clear about what it buys, because the two features look
redundant and are not. Latency selection is good in steady state and blind
during a transition: its average moves only when samples arrive, so in the
window after an upstream goes bad it is still confidently choosing that
upstream. Concurrent forwarding is the opposite. It is waste in steady state and
immediate during a transition, because it does not need to know which upstream
is sick. It covers the reaction time the moving average cannot.

Three reasons the default is one, and the third is the strongest:

- **Volume.** Every query costs two upstream queries. Public resolvers rate
  limit, and a home network forwarding to one has no headroom to spare.
- **The trade is bad when the link is good.** A working connection rarely hits
  the tail this fixes, so the cost is paid on every query and the benefit
  arrives on almost none.
- **Privacy.** Concurrent forwarding sends every question to two operators. Both
  then hold the whole browsing history of the network, rather than one of them.
  A server that exists partly to keep that history off other people's machines
  must not double the number of people who get it, and must not do so by
  default.

When it is on, the loser's answer still updates its latency before being
discarded. That sample is not free: the query cost an upstream a lookup, and
cost us a socket and a task. It is already paid for, which is a different thing.

## Tasks

- [x] Per-upstream failure entries, first part: an exchange says whether its server replied
      (`Exchange::replied`). An answer, a failure code, a reply in another case, and a datagram
      with TC before a stream that then timed out are replies. A socket error after a query left,
      such as an ICMP port unreachable, is a sample at the timeout, and one before anything left
      records nothing. The entries are 60 seconds, doubling on repeat, capped at the 5 minutes RFC
      9520 section 3.2 allows, cleared by one success. Moved here from `03-negative-caching.md`,
      which argues they belong with the choosing rather than with the cache. The key is the
      configured destination of one route, not the question. With the question in the key, a dead
      upstream keeps its explore share, because every new question explores it again. The
      destinations of a route are fixed by its configuration, so one atomic each bounds the state.
      Split into four lines on 2026-10-30, after the plan pass.
- [x] The rest of an upstream: three attempts in a row that heard nothing for a whole timeout
      make it suspect. Only the silence of the server's own probe, claimed with a token, starts a
      rest of 60 seconds or doubles one, to 300 seconds at most, so no client question can rest an
      upstream (R-UFA-001). A reply of any kind ends it. One word per upstream in
      `UpstreamHealth`, written with a compare-and-swap (`resolver::rest`). Recorded here. The
      probe and the order are the lines below.
- [x] A suspicion logs an info line, each failed probe a warning, and the reply that ends a rest
      an info line. Each names the route (`ordinary` or the suffix of a `[[forward]]`), the
      address and the transport. `dns_upstream_suspects_total` and `dns_upstream_rests_total` count
      them by the same three labels, every failed probe at the cap as well (R-UFA-003).
- [x] The order reads the rest: the upstreams at rest go after the others. A suspect upstream,
      or one whose rest is over, gets the server's own probe, `. NS`, before the client's question.
      A route whose every upstream rests sends that probe alone, and its other questions fail at
      once. `UpstreamHealth::order`, `Resolution::probe` and `UpstreamError::Resting`.
- [ ] `/api/health` names the upstreams at rest and when each rest ends. It needs `crates/api`.

- [x] `UpstreamHealth` in `resolver`, one rolling average per address and
      protocol, not per upstream. The entries are a vector fixed at
      construction, indexed by position in the configured list, which is what
      makes the read path an index rather than a lookup behind a lock. A list
      that changes is a new one, which phase 03 builds when a generation
      commits.
- [x] Record a timeout as a sample at the timeout value.
- [x] Do not record a discarded reply as a sample. Nothing has to enforce it: a
      discarded reply never ends an attempt, so the only outcomes that reach the
      recording are an answer and a timeout.
- [x] Try an upstream with no history, so a new one can earn its place.
- [x] Weighted choice: 90 percent to the fastest, 10 percent split evenly over
      the others, so a losing upstream keeps producing samples. A counter and
      not a random draw: the share is what matters, and a counter gives exactly
      the share where a generator gives it on average and a test would have to
      hedge. One query spends one turn of it, which the first version got wrong
      by choosing twice per query.
- [x] `alpha` from configuration, defaulting to 0.2. `server.toml` sets
      `latency_alpha` in hundredths and `UpstreamHealth::with_alpha` takes it,
      done in phase 03 file `02-config-files.md`.
- [x] Lock-free read path: an atomic per upstream, not `arc_swap`.
- [ ] Concurrent forwarding to two upstreams, off by default, with the loser's
      answer used as a sample and discarded. It needs the configuration switch
      that phase 03 brings, and it is off by default, so nothing is missing from
      what this phase ships. Parked on 2026-10-31 after a plan and its Codex pass. Two points
      decide the next design. A fast answer must not win before it is judged, or a Bogus or
      stripped reply beats a slow Secure one. And a loser read in a task of its own outlives its
      resolution, so it must hold a place of `max_concurrent_resolutions` across revisions
      (ADR-039), and must send nothing after the winner: no stream after TC, no retry without
      OPT.
- [x] Metrics: latency per upstream as a histogram, and queries per upstream.
      Both labelled by the configured address and the protocol. That reverses
      what `01-upstream-client.md` said, and the reason is in that file: the
      worry was a time series per resolver in the world, and a configured
      address is one an operator chose. Timeouts per upstream are visible as the
      difference between the query counter and the histogram's count, so they
      are not a third metric. Measured on the wire: three upstreams, and 27, 2
      and 1 queries.

## Testing

- **A slow upstream loses traffic.** Two fake upstreams, one answering in 1
  millisecond and one in 200. After a warm-up, most queries go to the fast one.
  Assert a share, not all of them: all of them would be the bug in the next
  test.
- **A losing upstream keeps being sampled.** After a thousand queries, the slow
  upstream has a recent sample. Without this, the system cannot notice it
  recovering.
- **Recovery is noticed, within a bound the policy sets.** With one alternative
  at a 10 percent share and `alpha` at 0.2, an upstream returning from 2000 ms
  to 1 ms against a 20 ms incumbent needs 21 samples, so about 210 queries. The
  test asserts recovery inside 1000, which is generous because the share is a
  probability rather than a schedule. The number comes from the constants, not
  from a hope.
- **A timeout counts against an upstream.** One upstream never answers, and it
  stops being chosen without ever having returned an error.
- **A mismatch does not.** Discarded replies leave the average untouched.
- **Concurrent forwarding.** With it on, both upstreams see the query and the
  faster answer is the one returned. With it off, one query goes out.
- All of it on a paused clock, so a test that reasons about 200 milliseconds
  does not take 200 milliseconds.

## References

- `01-upstream-client.md` - what makes a sample, and what does not.
- `03-negative-caching.md` - failure caching, which handles the upstream that
  has stopped answering entirely.
- [arc_swap](https://docs.rs/arc-swap/latest/arc_swap/) - already a workspace
  dependency, and the tool for the aggregated snapshot if the atomic per
  upstream turns out to be contended. Not what the first version uses.
