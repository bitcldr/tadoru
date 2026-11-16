# Prefetch

Tracked in [#56](https://github.com/bitcldr/tadoru/issues/56).

## What

Prefetch refreshes a cached answer shortly before it expires, so the next client reads a fresh
entry rather than waiting for a resolution. The client that finds the entry near its end gets the
cached answer at once. The refresh runs behind it.

Two things start a refresh. The first is a client hit in the last tenth of an entry's time to live
(TTL). Unbound and the reference server both build that one. Auto prefetch is the second. It refreshes a name
that clients asked for in each life of its entry, although no hit landed in that last tenth. Auto
prefetch is off by default.

This file owns the triggers. It says which entries can be refreshed, the moment a refresh starts,
how popularity is read, and who pays. The refresh itself is one operation that `01-serve-stale.md`
owns, the same one that refreshes a stale entry. This file calls it and does not define a second
one.

## Why

An entry that expires costs the next client a whole resolution. From a forwarder that is 20
milliseconds. From the root it is a walk, which is 100 milliseconds warm and a second or more
cold. The name is usually a popular one, because a popular name is the one somebody asks for in
the moment after its entry ends.

Without prefetch, every popular name pays that cost once per TTL, for ever. A name with a TTL of 60
seconds that a household asks for all day costs 1440 slow answers a day. With prefetch it costs
none, and the upstream sees about the same number of queries.

Serve-stale does not remove the cost. It answers from an expired entry where the upstream fails
or is slow. With a working upstream, `01-serve-stale.md` waits up to 1800 milliseconds for the live
answer first. Prefetch is what keeps the entry from expiring in the first place.

The exit criteria of this phase ask for exactly this. Popular names refresh before expiry, and no
client sees the latency.

## Spec

No RFC defines prefetch. Three RFCs still govern what a refresh does. Two servers show the practice,
and the Design section says where this server differs from each.

### A refreshed answer is a new answer

[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1 and
[RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8 make the TTL count down from
the moment an answer arrives. A refresh does not extend the entry it replaces. It stores the answer
that came back, with the TTL that answer carries, counted from its own arrival.

So prefetch is no deviation. A client is never told more time than the zone owner gave. The old
entry is served until the new one replaces it, and it is still inside its own TTL while that
happens. An entry past its TTL is `01-serve-stale.md`'s business, not this file's.

### A refresh of a tailored answer

EDNS Client Subnet (ECS, [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)) is an option.
The Extension Mechanisms for DNS (EDNS, [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891))
carry it. It puts part of a client's address into a query, and the server that answers can tailor
the answer to that network. `05-recursive-resolver/08-ecs.md` builds it, and it is off by default.

Section 7.1.1 has one sentence about a refresh, and it is a MUST. A query that refreshes cached data
carries the longest SOURCE PREFIX-LENGTH this resolver is willing to cache. That holds even where
the earlier answer said a shorter prefix was enough. The one exception is a SOURCE that an incoming
query restricted: a client that asked for fewer bits keeps that limit.

The sentence stops a resolver from shrinking a refresh to the SCOPE of the last answer. A far end
that once said a `/16` was enough can say a `/24` later. It can say so only to a query that carries
24 bits. The word "prefetch" does not appear in the RFC. This file reads the sentence as covering
it, because a prefetch is a query that refreshes cached data.

### A failed refresh

[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 asks a resolver to cache a
resolution failure, so the queries that repeat it stop. A failed refresh here writes no failure
entry. That reads like a deviation, and it is not one.

The entry being refreshed is still live, and it is a good answer. A failure written over it throws
away a fact to record the absence of one. The repeat the RFC asks to stop is stopped another way:
an entry gets one refresh per life, so a failing upstream sees one query for it and no more. The
section below on the claim says how.

### The practice

Unbound, the resolver from NLnet Labs, refreshes an entry on a cache hit in the last 10 percent of
its TTL. The option is `prefetch`, and it is off by default. Its manual says it costs about 10
percent more traffic and load, and that popular items then do not expire from the cache. Unbound
drops a prefetch where its table of running queries has no room.

The reference server has two settings. `cachePrefetchEligibility` is the smallest original TTL an entry needs
to be refreshed at all, 2 seconds by default. `cachePrefetchTrigger` is the remaining TTL, in
seconds, at or below which a hit starts a refresh. It is 9 seconds by default, and 0 turns
prefetch off. Its resolver pool drops a refresh where the pool is full.

The reference server also had auto prefetch, which sampled its query statistics every few minutes and
refreshed the names asked for most. Version 15.5, released on 19 September 2026, removed it. The
release note says it was not effective and needed too many resources. Only the hit trigger stays.

## Design

### Three settings

```toml
# server.toml
# prefetch_trigger_percent = 10   # 0 turns prefetch off, both kinds
# prefetch_minimum_ttl = 10       # seconds an entry is stored for, at least, to be refreshed
# prefetch_auto = false           # refresh names asked in each life, without a hit in the window
```

All three are in `server.toml`, because they are about how this server resolves. A cluster
resolves the same way on every node, which is the reason `ipv6` is there too.

`prefetch_trigger_percent` is 0 to 50, and 10 by default. Zero turns off both triggers. Fifty is
the ceiling, because a refresh in the first half of a life refreshes a name more often than it
expires.

`prefetch_minimum_ttl` is 1 to 86400 seconds, and 10 by default. It must not exceed `maximum_ttl`,
because then no entry is ever eligible and the setting reads like it does something. The reader
refuses that pair, the same way it refuses a `minimum_ttl` above `maximum_ttl`.

`prefetch_auto` is off by default. The section on auto prefetch says why.

Hit prefetch is on by default, which is the reference server's choice and not Unbound's. The budget rules
below bound the cost. The gain is the exit criterion of this phase.

No change to these three moves the cache generation. ADR-004 moves the generation for a change
that alters what an answer means. Prefetch changes the moment an answer is fetched, and an
answer means the same whichever trigger fetched it.

The rule lives in `tadoru_core`, because `config` builds it and `pipeline` and `cache` read it:

```rust
/// When a cached answer is refreshed before it expires (`06-advanced-cache/02-prefetch.md`).
///
/// The settings hold `Option<Prefetch>`, and `None` is off. A percent of zero is then not a
/// value of this type, so no caller tests for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefetch {
    /// The share of the stored TTL left where a hit makes the entry due. 1 to 50.
    percent: NonZeroU8,
    /// The shortest stored TTL an entry needs to be refreshed at all.
    minimum: Ttl,
    /// Whether names asked in each life of their entry are refreshed without a hit.
    auto: bool,
}

impl Prefetch {
    /// Whether an entry stored for `stored`, with `left` to go, is due for a refresh.
    pub fn due(&self, stored: Ttl, left: Duration) -> bool;
}
```

### Which entries are eligible

An entry is eligible where the TTL it is stored with is at least `prefetch_minimum_ttl`. The stored
TTL is the one after the clamps of `02-forwarder-and-cache/02-l1-cache.md`, because that is how
long the entry lives. An operator who raised a floor with `minimum_ttl` asked for entries that live
that long, and the refresh keeps to it.

The bound exists for the rate. An entry is refreshed at most once per life, and a life is at least
the minimum. So one name costs at most one refresh every nine tenths of 10 seconds, whatever its
owner publishes.

Three kinds of entry are never refreshed, whatever their TTL:

- A denial, which is an NXDOMAIN (the name does not exist) or a NODATA (the name has no record of
  that type). A name that is asked for often and does not exist is usually a device with a wrong
  setting. Refreshing it spends upstream queries to keep an error fast.
- A cached failure, because its lifetime is RFC 9520's, and a refresh of a failure is the retry that
  section asks a resolver to hold off.
- A denial of a name above, which `resolver::assemble_reaching` reads by RFC 8020. It is a denial
  as well, and its entry sits at another name.

### The trigger

A hit makes the entry due where the TTL left is at most `prefetch_trigger_percent` of the stored
TTL. With the defaults, an entry stored for 300 seconds comes due at 270 seconds and stays due until
it expires.

The test is on milliseconds, not on the whole seconds a client is told. The TTL a client reads is
rounded down. So a test on seconds starts the window of a 10 second entry up to a second early. That
is a tenth of its life.

A share of the TTL rather than a count of seconds is the one real difference from the reference server, and
the reason is the rate. Take its defaults and an entry of 10 seconds. It is due at 9 seconds left,
which is one second after it arrived. A refresh stores a fresh 10 seconds, and the next hit a second
later is due again. A name asked once a second is then refreshed once a second. A share keeps the
gap between two refreshes at nine tenths of a life, however short the life is. Unbound uses a share
for the same reason.

Only one path triggers. `DnsService::resolve` reads `tailored` and then `cached`, and a hit there is
a client's hit on a question it wants resolved. Four other reads of the cache do not trigger:

- A query with RD clear (recursion desired) asks for this server's own data and no more. A refresh
  is recursion. A client that asks without RD over and over also looks exactly like somebody
  snooping the cache, and a snooper must not keep entries alive.
- A waiter reading the cache again after it joins a flight. The entry it finds is seconds old.
- The walk reading the address of a name server out of the cache. That is not a client's question.
- A query with DO (DNSSEC OK) or CD (checking disabled) set. Such a query reads no cache at all.

The hit costs nothing it did not cost before, where the entry is not due. The comparison is one
multiplication on numbers the lookup already holds. Where the entry is due, the cost is one atomic
swap and the admission below, which is the lock a miss takes anyway.

### One refresh per life: the claim

A popular name gets many hits in its window. The first one starts the refresh, and the rest must
not start another.

So each entry carries a claim. `Cached` gains a flag, and `Cache::claim` sets it. It answers true
once per entry, and only for the entry the caller read. It takes the `expires_at` of that hit, and
another entry at the same name and type answers false. A write stores a new `Cached`, so a fresh
answer starts unclaimed. The claim is an `AtomicBool`, swapped under the shard's read lock. So a hit
stays on the read lock, as the rest of the lookup does.

A claim belongs to one process. The snapshot of `03-persistent-cache.md` does not carry it, so an
entry restored after a restart starts unclaimed. A restart can then give an entry one more prefetch
in the same life. That is harmless: it costs one query, and the cap and the budgets bound it.

Two writes with the same expiry at one name and type pass that test, and that is accepted. Both
arrived at the same instant with the same TTL, so they are the same answer. A refresh claimed for
one is right for the other. A version number on every entry costs eight bytes to rule out a case
that changes nothing.

The claim also bounds a failure. A refresh that fails leaves the entry and its claim in place. No
later hit in that life starts another, so a failing upstream sees one refresh per entry and no more.
That is the repeat RFC 9520 section 3.2 asks a resolver to stop. The entry then expires the ordinary
way, and `01-serve-stale.md` takes over.

A refresh that the budgets below refuse keeps its claim as well. A refusal means the server or the
client is busy. Letting every later hit try again spends the lock a miss needs, at the moment the
server has the least of it.

An answer behind an alias is a chain of entries at several names. The chain walk of `assemble`
remembers the first link it finds due. It claims that link only after the whole answer turns out
positive. So a due alias whose target is a NODATA keeps its claim for a later answer that is
positive. The walk copies the key of a due link only, which is rare, so an ordinary hit allocates
nothing new. The refresh asks the client's whole question again, and the answer stores every link
again. So one refresh covers the chain.

The single flight is a second guard, and the claim does not replace it. A hit prefetch joins
`InFlight` under the client's own `Request`. So a client that misses the moment after expiry, with
the same request, joins that refresh rather than asking again. Another client in another network
sends a request with another option, and it asks on its own, as two such misses do today.

### What this file needs from `01-serve-stale.md`

This file calls `DnsService::refresh` of `01-serve-stale.md`. That file owns its shape. A `Request`
and a `Trigger` go in, and a `Refresh` comes back. The client sits inside the variants that have
one: `Trigger::Query { client }` and `Trigger::Stale { client }`. This file adds two variants,
`Trigger::Prefetch { client }` for the hit trigger and `Trigger::Auto` with no client.

`refresh` matches on the trigger to take its permits inside `InFlight::join_admitted`, so a refused
prefetch opens no slot. This file defines the permits of its two variants:

| Variant                        | The server's cap                | The payer's budget                            |
| ------------------------------ | ------------------------------- | --------------------------------------------- |
| `Trigger::Prefetch { client }` | `Capacity::start`, half the cap | `RateTable::start_prefetch` for `client`      |
| `Trigger::Auto`                | `Capacity::start`, half the cap | `Watch::start`, which answers an `AutoPermit` |

`refresh` also reads the flush counter `tadoru_core::Flushes` of `04-cache-api.md` at its start,
and drops every write where a flush moved it since. A prefetch inherits that rule and adds nothing.
A prefetch also resolves through `fetch`. The rebinding check and the scrub of volunteered records
apply to it as they apply to a miss. So does the choice of the plain cache or the scoped store.

A prefetch drops the receiver that `Refresh::Leader` or `Refresh::Waiter` carries, because nobody
waits for it. A `Refresh::Waiter` means a flight for that `Request` is open already.

What the shape does not give by itself is this list. Each item is a requirement on that file:

1. An answer nobody waits on is not counted as abandoned. That counter says clients gave up before
   the answer came, and a prefetch has no client to give up.
2. A failed prefetch writes what the table below says. `01-serve-stale.md` leaves this case to this
   file, because only a prefetch has fresh data behind a failed refresh. `fetch` today calls
   `Cache::fail`, which stores `Value::Failed` under the type and replaces the live entry.
3. A costly result of `Prefetch` or `Auto` holds no prefix in `Suppressed`, because no client asked.
4. No query log row, and no query, hit or miss is counted. `dns_cache_refreshes_total` carries
   `trigger="prefetch"` and `trigger="auto"` beside `trigger="stale"`.
5. A refused prefetch writes no rate limit line and counts nothing in `dns_rate_limited_total`,
   because nothing was dropped. The `Refusal` it returns is the reason this file counts.

What a failed prefetch writes depends on the store and on the state of the entry at the end of the
refresh:

| The entry                         | What a failed prefetch writes                                        |
| --------------------------------- | -------------------------------------------------------------------- |
| Plain, still inside its TTL       | Nothing. The live entry stays                                        |
| Plain, past its TTL by the end    | A failure of `stale_reset_ttl`, the stale rule of `01-serve-stale.md` |
| Tailored, still inside its TTL    | Nothing, in either store. The live entry stays                       |
| Tailored, past its TTL by the end | Nothing, in either store                                             |

A refresh can outlast the window, because the resolution deadline is 3 seconds and the window of a
10 second entry is 1 second. A plain entry that went stale meanwhile takes the stale rule. Otherwise
every stale query after it starts a refresh again at once.

A tailored entry has no stale window, because `01-serve-stale.md` keeps the scoped store out of
serve-stale. So a tailored entry past its TTL is gone, and nothing stands behind a failure
entry to protect. A failure in the plain cache is wrong for it as well. That entry answers every
client, and the failure was met for one network. The next query from that network misses and
resolves, under the failure rules of phases 02 and 05, as any miss does.

The claim flag is this file's, and a stale read ignores it. The flag says one thing only: a refresh
started while this entry was live.

### Who pays

A prefetch spends what a miss spends: a socket, a task, a slot in the single flight and a place
under the resolution cap of `05-recursive-resolver/09-outbound-network.md`. Three rules keep it from
taking what a client needs, and all three say the same thing. A prefetch spends only the first half
of a budget. The second half stays for queries a client waits on.

**The client whose hit found the entry due pays for a hit prefetch.** It is charged a resolution,
through a new `RateTable::start_prefetch`. That method locks the shards of both keys of the client,
the address and the prefix, and tests them before it charges anything. Each place that it charges
has to be under half of its resolutions of the window and of its resolutions in flight. For an
address, those are `rate_resolutions_per_minute` times `rate_window_minutes` and
`rate_resolutions_in_flight`, and a prefix has eight times them. An address that a full table sends
to the shared bucket charges no prefix, so only the bucket is tested. If a charged place is not
under half, the method refuses on its own, so a refused prefetch sets no `warned` bit. The warning
line of a real refusal later in that window still comes. Where it admits, it charges what
`start_resolution` charges, under the same locks, and that charge cannot reach a limit. So a
prefetch counts against the client's budget and never spends its second half.

Charging nobody is a hole. A client inside the access list first fills the cache, which costs its
resolution budget. It then asks for those names in their last tenth, which costs only its query
budget. Each hit then turns into a resolution. That turns a budget of 1000 queries a minute into
1000 resolutions a minute, and the limit of 100 means nothing. Charged, the client gets 50
prefetches a minute at most.

Charging the full budget is the opposite hole. A home router that forwards to this server is one
address for the whole house. Its prefetches alone reach its limit, and then its real misses are
dropped in silence. The half rule keeps 50 resolutions a minute for those misses, whatever the
prefetches do.

A client in `rate_bypass` pays nothing, as it pays nothing for a miss. A limit of zero is off, and
then the prefetch is free as well.

**The server pays for an auto prefetch**, because no client triggered it. The auto list has one
budget of its own, the size of one prefix's: 800 resolutions a minute and 80 in flight with the
defaults. It spends only the first half, by the same rule. So all auto prefetch together starts at
most 400 resolutions a minute and runs 40 at once, whatever the clients do. A limit of zero leaves
auto prefetch bound by the cap alone.

The budget is a `Spend` of `rate.rs`, held in the list under its mutex. `Watch::start` charges it
and answers an `AutoPermit`, which the leader's task holds and which gives the in-flight place back
on drop. That is the shape of `rate::Permit`, and for the same reason: a count that goes up with no
guard to bring it down leaks a place for every refresh that panics or is cancelled.

Without that budget, auto prefetch is the hole above, one level up. A client keeps a thousand names
of 10 seconds alive with one hit each per life. That costs its query budget, and the server pays
every refresh. The cap bounds how many run at once, not how many start in a minute.

**Every prefetch starts only under half of `max_concurrent_resolutions`.** The cap is 256 by
default, so prefetches run while fewer than 128 resolutions are running. `rate::Capacity::start`
already takes the cap as an argument, and the refresh passes half of it. A prefetch takes a real
place under the cap, so the gauge `dns_resolutions_in_flight` counts it honestly.

A client miss still starts at the full cap. So the rule never refuses a client for the sake of a
prefetch. It refuses the prefetch for the sake of a client. This is the choice Unbound and
the reference server make as well: each drops a prefetch where its own table or pool is full.

The `InFlight` table has its own bound of 1024 questions. A prefetch past it is refused and
counted, the same as a miss. The half of the cap keeps prefetches to 128 of those at most.

The rules together bound the cost. Per client, at most half its resolution budget. For auto
prefetch, at most half of one prefix's budget. For the server, at most half its sockets. For one
name, at most one refresh per life. The half rule is a candidate for a decision record that covers
every background resolution. A stale refresh with nobody waiting meets the same question.

### A tailored answer

This is the open task of `05-recursive-resolver/08-ecs.md`: a refresh query carrying the longest
SOURCE this server caches rather than one client's. It needs a refresh to exist, and this file makes
one.

A tailored answer lives in `Scoped`, under a network and a `Match`. A hit on one comes from
`tailored`, and the trigger is the same as on the plain cache. `Tailored` gains the claim flag, a
plain `bool`, because the store is behind one mutex. The read claims under that mutex, so `Found`
answers whether it claimed rather than carrying the times.

The stored TTL of a tailored entry is the shortest TTL of its sets as they were stored. The pipeline
clamps each set by `minimum_ttl` and `maximum_ttl` before the insert, so eligibility reads the
clamped number. `08-ecs.md` added that clamp after this file was written.

**A hit prefetch sends the client's own `Request`, for a tailored entry as for a plain one**.
`ask_elsewhere` already built that request, with the option `outbound_subnet` gave it. It is the
query this client's miss sends, so it discloses nothing the miss does not. It also joins that miss
in the single flight, because the key is the same.

That request meets RFC 7871 section 7.1.1 by construction. `outbound_subnet` sends the most bits
`ecs_send` allows for the family, which is the longest SOURCE this server caches. The one exception
is a trusted client whose own option asked for fewer bits, and there the section lets that incoming
SOURCE restrict the refresh. `outbound_subnet` never shrinks the SOURCE to the SCOPE of an earlier
answer, so the far end can ask for more bits again.

"Rather than one client's" in that task reads as the SOURCE of the client that first created the
entry. The refresh never carries that. It carries what the rules give the client whose hit found the
entry due.

The answer goes through `fetch` and `stored_under`, as any answer does. Where the far end returns
the same SCOPE, the answer lands under the same network and replaces the entry. Where the far end
now wants more bits, the answer lands under the client's finer network, and the wider entry expires.
Clients elsewhere in it then miss and resolve. That is correct, because the far end changed its
answer.

An `ExactSource` entry answers only a client that asked with exactly that SOURCE, so its refresh
carries exactly that SOURCE. A refresh of a tailored entry takes the same walk as any query, so
`resolver::subnet::may_carry` still decides which zone gets the option.

One alternative was rejected. The refresh can send the stored network's own address, padded with
zeros to the most bits `ecs_send` allows. That names no client at all. It also names a network no
client is in: an entry scoped to `198.51.0.0/16` sends `198.51.0.0/24`. Where the far end then wants
more bits, it answers for that empty `/24`, and the answer lands where nobody reads it. The query
also coalesces with nothing. Unbound and the reference server give a prefetch the triggering client's data as
well.

A hit on the plain cache sends the same client's `Request`. Where `ecs_send` is on and the client
routes publicly, it carries that client's option. Where the answer comes back tailored, it goes to
the scoped store, and the plain entry keeps its claim and expires.

An auto prefetch sends no option, because no client asked. The section on auto prefetch keeps
tailored entries out of its list for that reason.

### Auto prefetch

The hit trigger misses one shape of traffic. A name asked for a few times per life of its entry
often gets no hit in the last tenth. Its entry expires, and the next client pays. A name with a TTL
of 60 seconds asked every 40 seconds lands in its 6 second window about one time in seven.

Auto prefetch refreshes such a name without a hit in the window. The question is which names, and
the answer has to cost almost nothing, because the reference server found its version cost too much.

**The popularity signal is the cache's own count.** The admission policy of
`02-forwarder-and-cache/02-l1-cache.md` keeps a count-min sketch per shard. It holds how often each
name was asked, and `Cache::times_asked` reads it. Every lookup already pays for that count, so
reading it is free. The reference server read its query statistics instead. Here those live in
`telemetry.sqlite`, off the query path. They are also empty of names where `store_names` is false,
so auto prefetch reading them stops without a word where an operator turns names off.

**The sample is taken once per life of an entry, not once per query.** Nothing on the hit path
changes. The decision happens at two moments, and both are already rare:

1. Where `fetch` writes a positive answer to the plain cache, the question can enter the auto list.
   It enters where its entry is eligible and where the sketch says the name was asked at least
   twice. A name asked once never enters, so a flood of one-off names costs nothing here. The list
   keeps the question alone, as `Request::new` builds it, with no DNSSEC bit and no client subnet.
   A plain entry can come from a query that carried a client's option and got SCOPE 0 back. An
   auto refresh of it must not send that client's bits.
2. Where the entry comes due, the list checks it again. The entry has to be the same one, still
   live, still unclaimed, and asked by a client at least once in this life. Where all four hold, the
   list claims it and calls `refresh` with `Trigger::Auto`, charged to the list's own budget. Where
   the name was not asked in this life, it leaves the list.

The rule in step 2 is what keeps the cost honest. A name is refreshed only while clients keep asking
for it at least once per life. It stops after the first life nobody asked in. So auto prefetch
spends at most one query per life on a name that the clients were asking for once per life anyway.
The waste is one refresh at the end of a name's popular period, and no more.

"Asked in this life" needs one new flag. `last_used` counts milliseconds and starts at the moment
of the write. So a hit in that same millisecond reads as no hit at all. `Cached` gains `asked`
instead, an `AtomicBool` that a write sets false. `Cache::mark_asked` sets it true, and the pipeline
calls it after a client's hit, for the type asked and an alias at the name asked. It loads the flag
first and stores only where it is false, so a popular entry costs no second write per hit. The plan
set it inside `Cache::get`, but the walk and the second reads of a query read through `get` too.
Review found a first query marking an alias just before the late counter read it.
An entry restored by `03-persistent-cache.md` starts with `asked` false, as any new write does. So
it counts as asked only once a client of this process asks for it.

A new `Cache::peek` answers the times of an entry, whether it is positive, the target where it is an
alias, the claim and `asked`. It copies no record set, because it runs on a miss. The plan had it
answer the whole `Hit`, and review found that copy on every miss. It counts nothing and touches nothing. A check that raised
the count makes every name look asked. It also answers an entry past its TTL that the cache still
holds, because the late counter below reads one.

For an alias chain, "asked" is read at the first link, the name the client asked for. The due moment
is the earliest due moment of any link. `resolver::due_at` walks the chain the way `assemble`
does, with `peek` in place of `get`. It is not named after freshness, because `01-serve-stale.md`
gives `Freshness` a meaning of its own.

The list is `prefetch::Watch` in `pipeline`, and it is bounded:

```rust
/// The questions auto prefetch refreshes, each with the moment its entry comes due.
///
/// Bounded at `MOST_WATCHED`. A newcomer takes the place of the least asked entry only where the
/// sketch says it is asked more, which is the admission rule of the cache itself.
pub(crate) struct Watch {
    held: Mutex<Watched>,
    /// Wakes the task where a new entry comes due sooner than the one it sleeps for.
    sooner: tokio::sync::Notify,
}

struct Watched {
    /// Each key is built by `Request::new`, so it carries no client's subnet.
    by_request: HashMap<Request<'static>, Scheduled>,
    /// The due moment, and a sequence number so two entries due at once stay apart.
    by_due: BTreeMap<(Instant, u64), Request<'static>>,
    next: u64,
    /// The auto list's own budget, which the half rule reads.
    budget: Spend,
}

struct Scheduled {
    due: Instant,
    sequence: u64,
    /// What the sketch said at the write. The rank for eviction.
    asked: u8,
    generation: Generation,
}
```

`MOST_WATCHED` is 4096, a constant and not a setting. A home network asks a few thousand distinct
names a day, and the popular ones are a few hundred of those. An operator has no question that a
different number answers. The list costs a few hundred kilobytes at most.

The two maps change together, under the one mutex. A question scheduled again removes its old due
moment from `by_due` before it adds the new one. So the two always hold the same number of entries.
A test holds them to that.

Where the list is full, the newcomer is compared with the least asked resident. The newcomer takes
its place where its count is higher, and is refused otherwise. That is a scan of 4096 entries under
the mutex, and it runs once per resolution, not once per query. A measurement says whether it needs
an index.

The task that reads it is `DnsService::run_auto_prefetch`, a loop the binary spawns once, as it
spawns the metrics sampler. It sleeps until the earliest due moment. It takes what is due, drops
what no longer holds, and calls `refresh` for the rest. It never holds the mutex across an `.await`.

The loop is thin on purpose. The step that takes what is due is `Watch::take_due`, and it is
synchronous and takes the moment as an argument, as the cache does. `tokio::time::pause` does not
move `std::time::Instant`, so a test drives that step with instants of its own.

Each due entry is routed again at the moment it is due, the way `handle` routes a query. The route
reads the current policy. A zone that now holds the name takes it out of the list. A `[[forward]]`
that now covers it sends the refresh there. An entry of an older generation leaves the list, because
nothing reads its cache entries now (ADR-004).

The list lives on `DnsService` beside `capacity`, outside the policy snapshot, and a reload keeps
it. Turning `prefetch_auto` off empties it at the next due moment rather than at once. That costs
nothing, because a due entry reads the current policy first.

Three things stay out of the list, and each has a reason:

- Tailored entries. An auto refresh has no client. The only address it can send is the stored
  network, which the section above rejects. The scoped store holds 4096 entries at most, it is off
  by default, and the hit trigger covers it. A second list for it is work for a case with no
  measurement.
- Entries loaded from a snapshot by `03-persistent-cache.md`. The list is in memory and starts
  empty, and only a write by `fetch` adds to it. So a restart does not refresh the whole snapshot
  at once. A loaded entry still gets the hit trigger.
- A question with DO or CD set, because `fetch` stores nothing for one.

The list is cleared where `store_names` turns on. A reload that moves the switch from false to true
empties it, under its mutex. Otherwise the list holds names learned while the switch was off. An
auto refresh then writes such a name back into the cache with a new arrival, and the snapshot of
`03-persistent-cache.md` writes it to disk. That snapshot skips only what arrived before the switch
came on. Clearing costs one life of auto prefetch for each popular name. A tag on every entry is the
other choice, and it costs a field to keep a list that refills from ordinary traffic anyway. A hit
prefetch needs no rule of its own, because its client asks with the switch on.

Auto prefetch is off by default for the reason the reference server gave for removing its own. Its value is
not measured yet. So a counter comes first: `dns_cache_prefetch_late_total` counts a miss that auto
prefetch prevents. The cache still holds the expired entry of such a miss, because expiry is lazy
and `01-serve-stale.md` keeps it for the stale window. The count is taken where the plain cache
misses, by the chain walk of `resolver::due_at` over `peek`. It counts where the walk reaches a
positive link past its TTL that was eligible and asked in its life. One `peek` at the question's
name alone misses a live alias whose target expired. The task list below builds the counter before
the list, and a measurement decides whether the list is built.

### A forwarder that caches

A forwarder answers with what is left in its own cache. A refresh that reaches it in the last tenth
of its own copy gets back that short remainder. That copy was the one this server stored first, so
the two age together.

So against a caching forwarder that does not prefetch, each refresh stores a shorter TTL than the
last. A few refreshes later the TTL falls under `prefetch_minimum_ttl`, and the chain stops. The
next miss then reaches the forwarder after its own entry expired, and gets a full TTL. The cost is a
few extra queries per name, and the minimum TTL is what bounds it. The large public resolvers
prefetch themselves, so their remainder stays long.

### What an operator sees

`dns_cache_refreshes_total` of `01-serve-stale.md` counts each prefetch that runs, with
`trigger="prefetch"` or `trigger="auto"` and its outcome. Three metrics of this file stand beside
it:

- `dns_cache_prefetch_skipped_total`, labelled `trigger` and `reason`. Four reasons: `limited` is the
  payer's half spent, and `capacity` is the server's half spent. `busy` is a full `InFlight`
  table, and `joined` is a flight for that question already open.
- `dns_cache_prefetch_late_total`, the misses auto prefetch prevents, as the section above defines
  them.
- `dns_cache_prefetch_watched`, a gauge of how many questions the auto list holds.

`manual/configuration.md` gains a row for each of the three settings. `manual/query-log.md` gains
one sentence: a refresh writes no row, so the upstream sees more queries than the log holds.

### What this does not do

- It does not refresh an expired entry. That is `01-serve-stale.md`.
- It does not persist the auto list. `03-persistent-cache.md` owns what survives a restart, and the
  list fills again from ordinary traffic within one life of each entry.
- It does not expose the list over the API. `04-cache-api.md` owns the routes, and nothing here
  needs one.
- It does not change what a client is told. The records of a hit carry the TTL left, as before.
- It does no DNSSEC validation of its own. Phase 07 adds validation to `fetch`, and a refresh goes
  through `fetch`. So a refresh gets validation there with nothing added here.

## Tasks

- [x] `tadoru_core::Prefetch` with the trigger share and the minimum TTL, and `Prefetch::due`
      tested on milliseconds. `Settings` holds `Option<Prefetch>`, and `None` is off.
- [ ] The auto switch on `Prefetch`, with `prefetch_auto`, which the measurement below gates.
- [x] `prefetch_trigger_percent` in `server.toml`, 0 to 50 and 10 by default, with zero turning both
      triggers off. Its row in `manual/configuration.md`, in the same commit.
- [x] `prefetch_minimum_ttl` in `server.toml`, 1 to 86400 seconds and 10 by default, refused above
      `maximum_ttl`. Its row in `manual/configuration.md`, in the same commit.
- [x] `Hit` gains the stored TTL and the expiry, so the trigger reads a hit without a second lookup.
- [x] The claim: a flag on `Cached`, false on every write, and `Cache::claim`, which takes the
      expiry of the hit it claims for. It answers true once per entry, only while the entry is live,
      and only for that entry. It runs under the shard's read lock.
- [x] `resolver::assemble` and `assemble_reaching` take the rule, remember the first link of the
      chain that is due, and claim it only where the whole answer is positive. `CachedAnswer` says
      whether it claimed. The read of the RD clear path and the second read of a waiter pass no
      rule.
- [x] `RateTable::start_prefetch`: both keys tested under half of the resolutions a minute and half
      of the resolutions in flight, before any charge, and a refusal that sets no `warned` bit. An
      admission charges what `start_resolution` charges, under the same lock.
- [x] `Trigger::Prefetch { client }` in the refresh of `01-serve-stale.md`, with the permits of the
      table above and the five requirements. A leader nobody waits on finishes through
      `Leader::finish_unwatched`, so it is not counted as abandoned. Since
      `04-request-coalescing.md` counts the reads of clients alone, a prefetch reads nothing and
      every leader finishes through `Leader::finish`.
- [ ] `Trigger::Auto`, with the auto list below (waits for the week of measurement).
- [x] The hit trigger in `DnsService::resolve`, after a hit in the plain cache. It calls
      `refresh` with `Trigger::Prefetch` and the client, and drops the receiver.
- [x] The same trigger after a hit in `tailored`, with the task on `Tailored` below.
- [x] A failed prefetch writes what the table in the Design section says: nothing for a live
      entry, the stale rule of `01-serve-stale.md` for a plain entry that went stale, and nothing in
      either store for a tailored entry. Built as one rule: a failed prefetch writes the stale rule
      and nothing else, which gives all four rows of the table.
- [x] `Tailored` gains the claim, and `Found` gains the stored TTL and the time left. Built as
      `Found::claimed`: the read claims under the store's lock, so the caller needs no second
      look, and `Found` carries no time. A hit on a
      tailored entry refreshes with the client's own `Request`, whose option `outbound_subnet`
      built.
- [x] Tick the task in `05-recursive-resolver/08-ecs.md` that asks for a refresh with the longest
      SOURCE, in the same commit as the task above.
- [x] `docs/00-project/03-rfc-index.md`: RFC 7871 moves from `partial` to `done` in that commit,
      where nothing else in `08-ecs.md` is still open. That file then says the refresh landed.
      No task stayed open, but the deliberate deviation of `08-ecs.md` on ignoring an option
      remains, so the row stays `partial` and that file says why. Found by review.
- [x] `dns_cache_prefetch_skipped_total` with its two labels, and `trigger="prefetch"` on
      `dns_cache_refreshes_total`.
- [x] `manual/query-log.md` says a refresh writes no row.
- [x] `asked` on `Cached`: false on every write, and set by `Cache::mark_asked` after a client's
      hit, with a load first and a store only where it is false.
- [x] `Cache::peek`, which answers the times, the kind and an alias target of an entry with the
      claim and `asked` beside them, and counts and touches nothing. It answers an entry past its TTL that the cache still
      holds, because the late counter reads one.
- [x] `resolver::due_at`: the chain walk of `assemble` with `peek`, answering the earliest due
      moment, whether the first link was asked, and the first positive link past its TTL.
- [x] `dns_cache_prefetch_late_total`, counted where the plain cache misses and `due_at` finds a
      positive link past its TTL that was eligible and asked in its life. Only while prefetch is on.
- [ ] Measure the late misses against all misses on the homelab deployment for a week, with hit
      prefetch on, and write the numbers in `docs/99-reference/benchmarks.md` with the commit hash.
      (needs a week of the homelab deployment with this build.)
      The tasks below wait on that number. Where it is small, they are deleted with the number as
      the reason, and `00-phase.md` loses auto prefetch.
- [ ] `prefetch::Watch`, bounded at 4096, entered at a write by `fetch` where the entry is eligible
      and the sketch says two or more. Its keys come from `Request::new`, with no client subnet. The
      least asked resident is displaced only by a higher count (waits for the week of measurement).
- [ ] The auto list's budget: a `Spend` with the limits of one prefix, spent to half by the rule of
      `start_prefetch`, and `Watch::start` answering an `AutoPermit` that gives its place back on
      drop (waits for the week of measurement).
- [ ] `Watch::take_due`, synchronous and given the moment, and `DnsService::run_auto_prefetch`, the
      loop the binary spawns around it. The loop calls `refresh` with `Trigger::Auto`. It routes
      each question again, and drops an entry of an old generation, one a zone now holds, and one
      nobody asked in its life. It waits for the week of measurement.
- [ ] `prefetch_auto` in `server.toml`, off by default, with its row in `manual/configuration.md`
      (waits for the week of measurement).
- [ ] A reload that turns `store_names` on clears the auto list (waits for the week of measurement).
- [ ] `trigger="auto"` on `dns_cache_refreshes_total`, and the gauge `dns_cache_prefetch_watched`
      (waits for the week of measurement).
- [x] `docs/99-reference/glossary.md`: an entry for prefetch.
- [ ] `docs/99-reference/glossary.md`: an entry for auto prefetch, with the auto list
      (waits for the week of measurement).

## Testing

**The rule, as a unit test in `core`**.

- **An entry stored for 10 seconds comes due at 9 seconds**, and not at 8.999, with the default
  share. The test uses milliseconds on purpose.
- **An entry stored for less than the minimum is never due**, at any time left.
- **A share of zero is not a `Prefetch`.** The reader turns 0 into `None`.

**The claim, as a unit test in `cache`**.

- **A claim succeeds once per entry.** A thousand calls on one entry answer true once.
- **A write starts unclaimed.** A claimed entry replaced by a new answer can be claimed again.
- **An expired entry cannot be claimed**, because it is `01-serve-stale.md`'s.
- **A claim names its entry.** A claim that carries the expiry of an entry since replaced answers
  false, and the new entry stays unclaimed.
- **A peek touches nothing.** A thousand peeks leave `times_asked`, `last_used` and `asked` as they
  were.
- **"Asked in this life" is false after a write and true after one hit**, and a hit in the same
  millisecond as the write counts.

**The hit trigger, against the forwarding fixture that counts queries**.

- **A hit in the last tenth is answered from the cache at once**, and the fixture receives one query
  behind it. The answer carries the TTL left, not a fresh one.
- **A hit before the last tenth sends nothing.**
- **A hundred hits in the window send one query.** That is the claim.
- **A failed refresh leaves the entry.** The fixture fails the refresh. The next hit is still
  answered from the cache, and no second refresh goes out in that life.
- **A failed refresh of a tailored entry writes nothing.** The fixture fails it, once while the entry
  is live and once after it expired. Neither store gains a failure, and the next query from that
  network resolves.
- **A failed refresh that outlasts the TTL leaves the stale rule in force.** The fixture fails the
  refresh after the entry expired. A failure of `stale_reset_ttl` is written, and the stale query
  after it starts no second refresh.
- **A refresh that comes back NXDOMAIN replaces the entry**, because the refresh learned the name is
  gone.
- **A refused rebinding answer leaves the old entry**, and nothing is stored.
- **A miss after expiry joins a slow refresh.** The fixture waits a second before it answers the
  refresh, the entry expires meanwhile, and a client that misses gets the refresh's answer. The
  fixture sees one query.
- **A due alias whose target is a NODATA keeps its claim.** Nothing is sent, and a later positive
  answer through that alias can still claim it.
- **An alias chain refreshes whole.** A chain whose target entry comes due first is refreshed by the
  client's question, and both links are stored again.
- **RD clear triggers nothing**, and neither does a query with DO set.
- **A denial and a cached failure trigger nothing.**

**Who pays**.

- **A client at half its resolution budget triggers no prefetch**, and its next miss still resolves.
  The skip counts `reason="limited"`, and `dns_rate_limited_total` does not move.
- **A refused prefetch leaves the warning to the real refusal.** The same client then reaches its
  limit with misses, and the line is written once, for that refusal.
- **Fifty prefetches leave fifty misses.** A client with the default limits spends half on
  prefetches, and its next fifty misses all resolve.
- **A client in `rate_bypass` pays nothing** for a prefetch.
- **With half the cap running, a due hit sends nothing**, and the skip counts `reason="capacity"`. A
  client miss at the same moment still resolves, up to the full cap.
- **A prefetch counts in `dns_resolutions_in_flight`** while it runs.
- **An answer nobody waits on is not abandoned.** A prefetch that completes leaves the abandoned
  counter of the single flight where it was.
- **A prefetch writes no query log row**, and `dns_queries_total` moves once for the client's query
  alone.

**A tailored answer, against the namespace fixture with `ecs_send = "24/56"`**.

- **A refresh carries the longest SOURCE.** A client with no option hits an entry stored under a
  `/16`, and the refresh carries that client's `/24` with SOURCE 24, as its miss does.
- **A client's own SOURCE caps the refresh.** A trusted client that asked with SOURCE 20 hits an
  `Inside` entry stored under a `/16`, and the refresh carries 20.
- **The SOURCE of the client that created the entry plays no part.** The entry was created by a
  client with SOURCE 20, and a hit from a client with no option refreshes it with 24.
- **An exact source entry keeps its SOURCE**, because only a client asking with that SOURCE reads
  it.
- **A refresh that comes back finer stores the finer entry.** The fixture answers the refresh with
  SCOPE 24 where it said 16 before. The client's `/24` entry is stored and the `/16` one is left to
  expire.
- **A tailored refresh joins the client's miss.** The fixture answers the refresh slowly, the entry
  expires meanwhile, and the same client's miss joins the refresh. The fixture sees one query.
- **A plain entry's refresh carries the client's own request**, option and all, where `ecs_send` is
  on.
- **Nothing goes to the root or a top-level domain.** The rules of `may_carry` hold for a refresh.

**Auto prefetch, with instants the test supplies to `Watch::take_due`, and the fixture**.

- **Off by default.** A popular name with no hit in its window expires, and the fixture sees nothing
  until the next miss.
- **A name asked once per life is refreshed with no hit in its window.** The fixture sees the
  refresh before expiry, and the next client gets a cache hit.
- **A name nobody asked in a life is not refreshed again.** It leaves the list, and the gauge goes
  down.
- **A name asked once never enters the list.**
- **An auto refresh sends no option.** A plain entry stored from a query that carried a client's
  option, with SCOPE 0 back, is refreshed with no option at all.
- **The auto budget holds.** A client keeps a thousand short names asked, and auto prefetch starts
  400 refreshes in that minute and no more. The skip counts `reason="limited"`.
- **The list keeps its bound.** Five thousand names leave 4096, and the ones asked least are gone.
  One question scheduled a thousand times leaves one entry in each map.
- **An auto permit comes back.** A refresh that panics or is cancelled leaves the list's in-flight
  count where it was before.
- **A zone added for a watched name stops its refresh.**
- **A reload that moves the generation empties the list** at each entry's due moment.
- **A restart with a snapshot refreshes nothing** until a client asks. A restored entry reads
  `asked` false and unclaimed.
- **Turning `store_names` on clears the list.** The gauge reads zero after the reload, and no auto
  refresh follows for a name watched before it.
- **The late counter counts the miss auto prefetch prevents**, and not a miss on a name asked for
  the first time. A live alias whose target expired counts as well.

**By hand, against a running server**.

```bash
# A name stored for 300 seconds, asked in its last tenth, with a capture on the upstream side.
dig @127.0.0.1 -p 5300 example.com A        # a miss: the upstream sees one query
sleep 270; dig @127.0.0.1 -p 5300 example.com A   # a hit, answered at once, and one refresh
dig @127.0.0.1 -p 5300 example.com A        # a fresh TTL, and the upstream sees nothing
```

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1 and
  [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8: the TTL counts from arrival.
- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) section 7.1.1: a refresh carries the
  longest SOURCE this resolver caches. Section 7.3.1 stores what comes back.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2: the repeat of a failure,
  which the claim stops.
- [Unbound `unbound.conf`](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html):
  the `prefetch` option, a hit in the last 10 percent.
- The API documentation of the reference server:
  `cachePrefetchEligibility` and `cachePrefetchTrigger`.
- The change log of the reference server:
  version 15.5 removes auto prefetch.
- `01-serve-stale.md`: the refresh operation this file calls, and everything past the TTL.
- `03-persistent-cache.md`: the snapshot, which this file keeps out of the auto list.
- `02-forwarder-and-cache/02-l1-cache.md`: the sketch, `last_used`, lazy expiry and the clamps.
- `02-forwarder-and-cache/04-request-coalescing.md`: the single flight a refresh joins.
- `05-recursive-resolver/07-rate-limiting.md`: the client budgets a hit prefetch spends half of.
- `05-recursive-resolver/08-ecs.md`: the scoped store, and the open task this file closes.
- `05-recursive-resolver/09-outbound-network.md`: the resolution cap a prefetch spends half of.
- ADR-004 in `00-project/02-decisions.md`: why no prefetch setting moves the generation.
- ADR-039 in `00-project/02-decisions.md`: background resolution spends at most the first half of
  any budget.
