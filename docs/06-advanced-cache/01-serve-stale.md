# Serve stale

Tracked in [#55](https://github.com/bitcldr/tadoru/issues/55).

## What

An answer stays in the cache for a time past its time to live (TTL). That time is the stale
window. While it lasts, the server can answer from the expired entry, and only where it cannot
get a new answer in time. That is serve-stale, from
[RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) (Request for Comments 8767).

A query that finds only an expired entry starts a refresh and waits for it, 1800 milliseconds at
most. A new answer that arrives inside that wait is served and cached. Otherwise the client gets
the expired answer with a TTL of 30 seconds, and the refresh continues without it.

This file owns four things. How an entry lives past its TTL. When a stale answer is served. The
race between a stale answer and a live one. And the one operation that serving stale starts,
which is "refresh this question in the background". `02-prefetch.md` calls that same operation
earlier, before the TTL ends, and adds nothing to it. `03-persistent-cache.md` owns the snapshot
on disk, and `04-cache-api.md` owns the routes.

## Why

An upstream outage takes the network down one TTL at a time. Most popular names carry a TTL of
five minutes or less. So ten minutes after the upstream stops answering, almost every name a
house uses answers SERVFAIL (server failure). The server still holds a good answer for each.

The first exit criterion of this phase is the fix: clients keep getting answers for the window
the operator configured. The cost is that an answer can be older than its owner asked for. RFC
8767 accepts that cost, and it updates RFC 1035 to allow it.

The race matters as much as the window. A stale answer served at once, on every expiry, hides a
changed record for as long as the refresh takes. A stale answer served only after a long wait
makes every client wait out a dead upstream. A bounded wait is the middle: a working upstream
answers inside it, and a dead one costs 1.8 seconds, and then 30 seconds of no waiting.

## Spec

Source: [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767), sections 4 to 7.

### What changes about a TTL

Section 4 updates the meaning of a TTL.

- A record whose TTL ended, and which the resolver cannot refresh, is usable as though it is
  not expired. The section permits this rather than requiring it.
- Each expired record in an answer MUST carry a TTL greater than 0. The RECOMMENDED value is 30
  seconds. A client then caches the stale answer for a short time and asks again.
- A TTL is to be capped at days to weeks, and the RECOMMENDED cap is 604800 seconds (7 days).
  `maximum_ttl` already stops at 604800, so this file changes nothing about it.

### What counts as a refresh

Also section 4.

- A NOERROR or NXDOMAIN (name does not exist) response with AA (Authoritative Answer) set MUST
  count as a refresh of the data.
- Any other response code is to count as a failure to refresh, and to leave the previous state
  as it is. That is a recommendation rather than a requirement.

Section 6 adds two notes, and both leave the choice to the implementation. Stale data is allowed
where every authority answers SERVFAIL. REFUSED from every authority is allowed as a reason not to
serve stale data. An
NXDOMAIN for a name that existed counts as a refresh, although it can be a mistake of the zone.

### The four timers

Section 5 is an example method rather than a set of rules. Its four timers are where the four
settings of this phase come from.

| Timer in section 5     | Value it suggests                 | Setting here        | Default here |
| ---------------------- | --------------------------------- | ------------------- | ------------ |
| Maximum stale timer    | 1 to 3 days                       | `stale_ttl`         | 3 days       |
| Stale answer TTL       | 30 s (section 4)                  | `stale_answer_ttl`  | 30 s         |
| Failure recheck timer  | 30 s, no more than 5 minutes      | `stale_reset_ttl`   | 30 s         |
| Client response timer  | 1.8 s, under a common 2 s timeout | `stale_max_wait_ms` | 1800 ms      |

The fifth timer of section 5 is the query resolution timer. It bounds the whole resolution, and
`resolution_deadline_ms` is that timer here.

The names of the settings follow the reference server, which calls the failure recheck timer the "reset
TTL". The name says what it does there. A failed refresh resets the stale entry to usable for
that long, so the resolver does not try again on every query.

### The method

Section 5 orders a query this way:

1. Start the client response timer.
2. Answer from data that is not expired, where there is some.
3. A query with RD (Recursion Desired) clear gets an answer without stale data.
4. Inside the failure recheck window, answer from stale data at once.
5. Otherwise start a resolution.
6. Where the client response timer fires before an answer is ready, answer from stale data.

Section 7 adds that the resolution continues after the stale answer goes out, up to the query
resolution timer. It also says a record that arrived with a TTL of zero is not usable for stale
data, because it is not cached at all.

### What this file does not take

RFC 8914 (Extended DNS Errors) gives a code to say an answer is stale: 3, "Stale Answer", in
section 4.4, and 19, "Stale NXDOMAIN Answer", in section 4.20. Phase 07 owns RFC 8914.
`07-dnssec-validation/06-extended-dns-errors.md` sends both codes, from `from_cache`.

## Design

Four crates change. `cache` keeps an entry past its TTL and gives stale data out through one
method. `resolver` builds a stale answer from it. `pipeline` holds the refresh and decides which query
gets a stale answer. `config` reads the four settings.

### The four settings

```toml
# server.toml
# stale_ttl = 259200         # seconds past the TTL an answer is kept, 0 turns serve-stale off
# stale_answer_ttl = 30      # the TTL a stale record goes out with
# stale_reset_ttl = 30       # after a failed refresh, how long stale data answers at once
# stale_max_wait_ms = 1800   # how long a query waits for the refresh before it gets stale data
```

| Setting             | Range              | Why that range                                                   |
| ------------------- | ------------------ | ---------------------------------------------------------------- |
| `stale_ttl`         | 0 to 604800 s      | 7 days is the longest section 6 names. Zero is off               |
| `stale_answer_ttl`  | 1 to 300 s         | Section 4 forbids zero. The reference server allows zero, and this does not |
| `stale_reset_ttl`   | 1 to 300 s         | The range `failure_ttl` has, from RFC 9520 section 3.2           |
| `stale_max_wait_ms` | 0 to 1800 ms       | The reference server's range. Past 1.8 s, a stub resolver gives up |

Serve-stale is on by default. `minimum_ttl` defaults to zero, because a floor overrules the
zone. Serve-stale is different. It is a standards-track update to the meaning of a TTL, and it
acts only where the fresh answer is not there to give.

Zero for `stale_max_wait_ms` serves the stale answer at once and refreshes behind it. That is
the reference server's zero too.

A wait longer than `resolution_deadline_ms` needs no refusal. The refresh ends at its own
deadline and answers failed, and a failed refresh serves the stale answer. So the wait is the
shorter of the two in effect. The query's own deadline is the resolution deadline plus
`ANSWER_ALLOWANCE`, which is 500 milliseconds in `tadoru/src/main.rs`. So the stale answer goes
out before the query's deadline cuts `resolve` short. This argument depends on that allowance,
and a test below holds it: the shortest resolution deadline with the longest wait.

A change to any of the four does not move the cache generation. None of them changes what a
stored answer is. The window and the answer TTL are read at each lookup, so a change applies to
every entry at once. `stale_ttl = 0` then hides every stale entry at the next query.

### What an entry holds for the window

Nothing new. `Cached` already holds `expires_at` and the stored `ttl`. The window ends at
`expires_at` plus `stale_ttl`, and the cache reads `stale_ttl` at the moment of the lookup.

The window lives on the `Cache`, beside the TTL bounds, and the same way:

```rust
/// How long an answer outlives its TTL, and the TTL it is served with then.
///
/// One word in one atomic, for the reason `TtlLimits` gives: a lookup reads
/// both, a reload writes both, and two atomics let a lookup read a pair that
/// never held together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleLimits {
    /// Zero turns serve-stale off.
    window: Ttl,
    /// Never zero where `window` is not, which section 4 of RFC 8767 requires.
    answer: Ttl,
}

impl StaleLimits {
    /// A zero window, which is serve-stale off.
    pub const OFF: Self;
    /// `None` for an answer TTL of zero with a window that is not.
    pub fn new(window: Ttl, answer: Ttl) -> Option<Self>;
}
```

The fields are private, unlike those of `TtlLimits`. A window with an answer TTL of zero is a
pair the RFC forbids, and ADR-011 asks for a type that cannot hold it. `Cache::new` and
`Cache::reload` take a `StaleLimits` beside the `TtlLimits`.
`StaleLimits::OFF` is a zero window, and the tests of phases 02 to 05 pass it, so they keep the
behaviour they test today.

A window per entry, fixed at insert, was the other choice. It costs eight bytes on every entry.
It also makes `stale_ttl = 0` wait three days to take effect, which is the opposite of what an
operator who turns a feature off expects.

Three kinds of entry have a window. A positive record set, a NODATA (no records of this type) and
an NXDOMAIN. RFC 8914 has a code for a stale NXDOMAIN, so resolvers serve them. A failure has no
window, because a failure is not data about the name. A denial with no SOA has no window either, so
its lifetime stays the bound of how long it is served (`11-console-parity/05-resolver-and-forwarders.md`).

The lazy sweep changes with it. `NameEntry::expire` drops a record set or a denial where its
window ends, rather than where its TTL ends. It drops a failure where its lifetime ends.

### One way out for stale data

`Cache::get` does not change. It answers only an entry whose TTL has not ended. Every reader of
the cache today calls it, and each one keeps its meaning without an edit. That list includes
`resolver::assemble`, `resolver::assemble_reaching`, the reach of RFC 8020 in `denial_above`, and
`Cache::denial`.

Stale data leaves the cache through one new method:

```rust
/// Whether a hit was inside its TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Past its TTL and inside the stale window. `Hit::ttl` is then the
    /// stale answer TTL rather than what is left, which is zero.
    Stale,
}

impl Cache {
    /// The records of one type at one name, fresh or stale.
    ///
    /// Never a failure. A failure is not data, and a stale answer stands in
    /// for the data a failure hides.
    pub fn get_or_stale(&self, key: &CacheKey, rtype: RecordType, now: Instant) -> Option<Hit>;
}
```

`Hit` gains a `freshness` field. `Cache::get` sets it to `Fresh` every time. An enum rather than a
flag, because `stale: false` at a call site says nothing, and ADR-011 asks for the type.

A stale hit carries the stale answer TTL, so `RecordSet::to_records` gives each stale record the
30 seconds section 4 asks for. A stale denial carries its SOA (Start of Authority) record with
that TTL. A client takes a negative lifetime from the smaller of the SOA TTL and its MINIMUM
field. So the denial lives 30 seconds downstream at most, and less where MINIMUM is less.

`resolver::assemble_stale` builds an answer out of `get_or_stale` the way `assemble` builds one
out of `get`. Its `CachedAnswer` gains a `freshness`, which is `Stale` where any link of the chain
was stale. Each link keeps its own TTL. A fresh alias carries what is left of it, and a stale
target carries 30 seconds. `assemble_stale` differs from `assemble` in three ways:

- It does not call `Cache::record`. The fresh lookup of the same query called it once for each
  name. A second call makes a name the query reached count twice, which is the admission error
  `02-l1-cache.md` describes.
- It does not climb to a denial above the name. The reach of RFC 8020 reads a denial the walk
  proved while it is live. A stale denial above covers a whole subtree of names nobody asked
  about.
- It reads past a failure, as `get_or_stale` does.

### A failure never destroys stale data

The failure cache and the stale entry sit at the same place today, and that is a defect for this
feature. `NameEntry::fail` puts `Value::Failed` in `types` under the question's type. That slot
holds the expired record set, so writing the failure throws away the stale answer. The phase file
names this interaction: a failure entry must not block stale serving.

So the failures move out of `types` into a list of their own:

```rust
pub struct NameEntry {
    types: HashMap<RecordType, Cached>,
    denial: Option<Cached>,
    /// Questions at this name that could not be answered (RFC 9520 section 3.2).
    /// Beside the data rather than in its place, so a failure never throws
    /// away the stale answer that stands in for it. A `Vec`, because a name
    /// holds one or two at most and an empty one allocates nothing.
    failures: Vec<(RecordType, Cached)>,
}
```

The writes clear the list where they clear `Value::Failed` today, and nowhere else. A write
under one type removes the failure of that type. An NXDOMAIN removes all of them. A positive CNAME
removes all of them, because it clears every type. So the behaviour of phase 02 holds without
serve-stale.

`NameEntry::get` reads three places in order: live data of the type, then a live failure of the
type, then a live denial. That is the order the one slot gave before, with one difference. Live
data and a live failure of one type can now stand together. Only a query that skips the cache can
write a failure beside data that did not expire. The data answers. Before, that
failure overwrote the data, so one failed query of that kind hid a good answer from every client.
Found by review. A failure at the question's
name still answers before an alias at that name is followed. So the failure cache still stops a
query that reaches its target through a chain.

`NameEntry::get_or_stale` reads two places. Data of the type inside its window, then a denial
inside its window. It never reads the failures.

### When a stale answer is served

`DnsService::resolve` reads in this order. The first two steps are the code of today.

1. A query with DO (DNSSEC OK) or CD (Checking Disabled) set goes past the cache in both
   directions, as it does today. It gets no stale answer either.
2. `tailored` reads the network-aware store, and `cached` reads the plain cache. A hit that is not
   a failure answers.
3. A hit that is a failure means the question is held. `stale` reads the cache through
   `assemble_stale`. A stale answer is served at once, with no refresh. Without one, the client
   gets SERVFAIL, as today.
4. A miss reads `stale` as well. Without a stale answer, the rest of `resolve` runs as today.
5. A client prefix the one-second suppression of `07-rate-limiting.md` holds gets the stale
   answer, with no refresh.
6. Otherwise the query starts a refresh, or joins one, and races it. The next section says how.

The query with RD clear stays where it is, in the branch before `resolve`. It reads `tailored`
and `cached` and nothing else, which is step 3 of section 5.

A waiter that joined a single flight looks in the cache again before it waits
(`02-forwarder-and-cache/04-request-coalescing.md`). That second look reads the same way as step
3. A failure there serves the stale answer too. Otherwise a waiter that subscribed a moment late
gets SERVFAIL, while every other client gets the stale answer.

### The race

The timer starts at the stale read in `resolve`, which is microseconds after the query arrived.
The query then waits for the shared answer with `tokio::time::timeout`, for `stale_max_wait_ms`.
Three outcomes:

- **The refresh answers inside the wait, and the answer is a refresh.** The next section says
  what that is. The client gets the new answer, and `fetch` already wrote it to the cache.
- **The refresh answers inside the wait, and the answer is not a refresh.** The client gets the
  stale answer at once. It does not wait out the rest of the 1.8 seconds.
- **The wait ends first.** The query reads the fresh cache once more. The leader writes the
  cache before it sends, so an answer can be in the cache and not yet on the channel. Without it
  the client gets the stale answer. The refresh runs on in its own task, and writes the cache
  where it succeeds.

The refresh continues without a client because the leader already runs in a task of its own.
Phase 02 built that so no client's disconnection ends a query others wait for. The timeout drops
the receiver alone. So section 7's rule costs no code.

### The refresh operation

The part of `resolve_new` that joins the single flight and starts the task becomes a function of
its own:

```rust
/// A resolution of one question, started or joined, and nobody obliged to wait for it.
///
/// The variants carry the names of `Admitted`, which is what they come from.
enum Refresh {
    /// This call started it, in a task of its own. The receiver hears the answer.
    Leader(resolver::Waiting<Arc<Answer<'static>>>),
    /// One was running already, and this call joined it.
    Waiter(resolver::Waiting<Arc<Answer<'static>>>),
    /// None started, and the `Refusal` says why.
    Refused(Refusal),
}

/// Why a resolution was wanted, and who pays for it. The leader's task
/// carries it, so the rules that differ by cause live in one match.
enum Trigger {
    /// A client asked, and waits with no bound.
    Query { client: IpAddr },
    /// A client asked, found stale data, and waits `stale_max_wait_ms` at most.
    Stale { client: IpAddr },
}

impl DnsService {
    fn refresh(
        &self,
        forwarder: &Arc<Forwarder>,
        request: Request<'static>,
        policy: &Arc<Policy>,
        bypass: bool,
        trigger: Trigger,
    ) -> Refresh;
}
```

The client is `std::net::IpAddr`, the type `resolve` and `RateTable::start_resolution` take today.
It lives inside the variants that have one, rather than as an argument of its own. A refresh no
client asked for then has no client to invent. `02-prefetch.md` adds two variants:
`Trigger::Prefetch { client: IpAddr }` for the hit trigger, and `Trigger::Auto`, with no client.

`Refusal` gains a third variant, `Full`, for the table of questions in flight. Today that case is
`Admitted::Refused`, and `Refusal` holds only `Capacity` and `Limited`. `Trigger` labels the
refresh counter below. The rules of this file are for `Trigger::Query` and `Trigger::Stale`.
`02-prefetch.md` writes the rules of its own two variants: the permits, and what a failed prefetch
writes.

`resolve_new` becomes `refresh` followed by a wait with no bound. A stale race is `refresh`
followed by a wait of `stale_max_wait_ms`. `02-prefetch.md` calls `refresh` and does not wait at
all. So the three share one single flight, one task, one match that takes the permits, and one
write to the cache. A refresh a prefetch started is one a stale query can join, and the reverse.

`02-prefetch.md` puts a claim on `Cached`, an `AtomicBool` that allows one prefetch per life of an
entry. A stale read ignores that claim. `get_or_stale` does not read it, and a stale query starts
its refresh whatever it says. A prefetch that failed or was refused leaves its claim set, and that
claim then never stops the stale refresh of the same entry.

`refresh` takes its permits by a match on the `Trigger`, inside the closure `join_admitted` runs
under its lock. So a refused refresh still opens no slot. `Trigger::Query` and `Trigger::Stale`
take the permits a leader takes today. That is the whole `max_concurrent_resolutions` cap of
`09-outbound-network.md`, and the ordinary resolution permit of the client from
`RateTable::start_resolution`. A stale query names its own client, because its query caused the
work. `02-prefetch.md` defines the permits of its two variants. They are half of the cap,
`RateTable::start_prefetch` for `Trigger::Prefetch`, and the budget of the auto list for
`Trigger::Auto`.

`refresh` also reads `tadoru_core::Flushes` once, where it starts a resolution, and the leader's
task carries that reading into `fetch`. `04-cache-api.md` owns the counter. Every write of that
resolution is dropped where a flush moved it since the reading: the record sets, the denial, the
failure entry this file adds, and a tailored answer. The client still gets the answer. A waiter
joins the leader's resolution, so it shares the leader's reading. `02-prefetch.md` calls
`refresh`, so its writes pass the same test with no code of its own.

A refresh carries the query's EDNS (Extension Mechanisms for DNS) Client Subnet option where the
query carried one, as a miss does. So the open task of `05-recursive-resolver/08-ecs.md`, a
refresh with the longest SOURCE this server caches, is not this file's. A stale refresh is one
client's question. The task is about a refresh no client asked for, which is `02-prefetch.md`.

### What counts as a refresh

An answer refreshes the question where two things hold:

- Its response code is NOERROR or NXDOMAIN.
- It is not marked `failed`, `costly` or `limited`.

Whether `fetch` stores it does not matter. The client gets a current answer either way. A name
already in the cache skips the admission test. So a refusal there is the size limit, and that
drops the whole name, stale data with it.

Everything else is a failed refresh, and it leaves the stale entry as it is. That is SERVFAIL,
REFUSED, FORMERR and NOTIMP from an upstream, silence until the deadline, and each of the costly
failures of phase 05. `recurse` returns a walk's reply as `Ok` whatever its response code, so the
code is read here rather than trusted from the `failed` flag.

REFUSED does not stop a stale answer, although section 6 allows it. Phase 02 reads REFUSED as
"this upstream does not serve us" and tries the next one. A server every upstream refuses is an
outage from the client's side, which is what serve-stale is for.

Section 4 asks for AA on a refresh. The walk meets that, because its reader takes no denial
without AA. A forwarded answer never carries AA, because a recursive upstream does not own the
zone. The forwarding mode counts its NOERROR and NXDOMAIN as a refresh anyway. Section 4 says
which answers MUST count, and does not forbid others. Without this, the forwarding mode refreshes
nothing.

A refreshing answer replaces the stale data through the writes of phase 02. A record set replaces
the set of its type. An NXDOMAIN clears every type at the name, so a name that stopped existing
answers NXDOMAIN at once. A NODATA replaces the set of its type.

Three answers of the rebinding check need a sentence
(`04-blocking-and-first-deploy/11-first-deploy-safety.md`). A refused answer returns SERVFAIL from
`fetch` before any write, so it is a failed refresh, and the client gets the stale answer. The stale
address passed the check of addresses on its way into the cache. Its alias meets the alias check
again as it leaves, with the zones in force, so a change of the zones that makes it lead into this
network refuses it with SERVFAIL. The entry stays in the cache, and each later query decides again.
An answer `rebind_allow` lets through goes to the clients that asked and is not cached. It counts as
a refresh for them, and the stale entry stays for the next query.

### The failure recheck window

A refresh that ran and failed writes a failure entry for the question, where stale data stands
behind it. Its lifetime is `stale_reset_ttl`. That entry is the failure recheck timer of section
5. While it lives, step 3 above serves the stale answer at once. Where it ends, the next query
refreshes again.

`fetch` decides which lifetime a failure gets, at the end of the leader's task:

- Where `stale` finds a stale answer for the question, a failed refresh writes a failure with
  `stale_reset_ttl`. That includes a walk that spent its query budget, its lookup budget or its
  deadline on this question, which phase 05 does not cache.
- A failure of the machine rather than of the question stays scoped to the prefix, stale data or
  not. That is a socket budget spent, and a forward whose deadline passed before any attempt.
- Where `stale` finds no stale answer, the rules of phases 02 and 05 hold unchanged. A network
  failure gets `failure_ttl`, and a costly one is not cached.

So `Answer::costly` becomes an enum of two kinds rather than a flag. `Cost::Question` is a walk
that spent a budget or its deadline. `Cost::Machine` is a socket budget or a forwarding deadline
spent before any attempt. The suppression holds the prefix for both, as today.

The question kind is the one real change, and the argument is this. Phase 05 does not cache a
costly failure because the SERVFAIL then reaches every client, for a failure one client caused.
With stale data behind it, the failure entry sends no client SERVFAIL. It sends them the stale
answer. Without it, a walk that spends its deadline on every refresh costs each query 1.8 seconds
for the whole outage.

The machine kind stays out, because a failure entry there is shared. One client that spends the
socket budget otherwise stops every refresh of every name it touched, for 30 seconds after the
sockets came back. Repeated, that pins old answers for the whole window.

"A stale answer" in these rules means `Freshness::Stale`. A failed refresh with fresh data
behind it writes what phase 02 writes. Only a prefetch meets that case, and `02-prefetch.md`
owns it.

A refresh that never ran writes nothing. A refusal at the cap, at a client's limit, or at the
table of questions in flight returns before `fetch`. The client gets the stale answer, and the
next query tries again.

One edge stays. A failure entry can outlive the stale data behind it, where the window ends
inside the 30 seconds. The question then answers SERVFAIL until the entry ends. That is at most
`stale_reset_ttl`, once, at the end of a window of days.

The failure recheck window and the failure cache are one mechanism rather than two. A second
timer on the stale entry was the other choice. It needs a write on the stale entry, a second
place to read, and a rule for the case where the two disagree. The failure entry already has all three
properties a recheck timer needs. It lives per question, it suppresses a query to the upstream,
and a real answer clears it.

### The rate limits and the suppression

A client past its resolution limit is still answered from the cache (`07-rate-limiting.md`). A
stale answer is from the cache. So such a client gets the stale answer, and no refresh starts,
because a refresh is a resolution charged to that client. Without stale data, the client is
refused as today.

The server at `max_concurrent_resolutions` answers the same way. The stale answer goes out, and no
refresh starts. The refusal still holds the prefix off for a second, as today. The stale answer
costs nothing, so the hold does no harm.

The one-second suppression reads after the stale read, which is step 5 above. A held prefix
gets the stale answer rather than SERVFAIL.

The query limit is charged at the top of `DnsService::handle`, before the bytes are parsed.
Nothing here changes it. A client past it gets silence, stale data or not.

### The cache generation

The key of every entry carries a generation (ADR-004). A reload that moves it leaves every entry
of the old generation unreachable. That includes the stale ones. So a reload that changes the
upstream list during an outage leaves the server with no stale data at all.

That is correct. The old entries are answers from a generation that no longer runs, and
ADR-004 says such an entry is wrong whatever its TTL says.

The word needs care here. ADR-004 calls an entry of an older generation "stale by definition".
This file uses "stale" in the sense of RFC 8767 alone, which is an entry past its TTL under the
running generation. An entry of an old generation is never served, stale or fresh.

A refresh in flight across a reload writes under the generation it started with, because its task
owns the policy it started under. The new generation never reads that answer. Nothing here changes
that.

### EDNS Client Subnet

The network-aware store of `05-recursive-resolver/08-ecs.md` gets no stale window. Its entries end
at their TTL, as they do today. It is off by default and bounded to 4 mebibytes. An outage
answer for part of the internet is not worth three days of that bound.

The stale read goes to the plain cache alone. A plain entry was stored with SCOPE 0, which says it
is good for every client. So a client whose tailored answer expired can get the plain stale
answer, with SCOPE 0 in its option. That is true about the answer. It is further from the client
than the tailored one was, which is the price of an outage.

### DNSSEC state

ADR-009 puts a validation state on every entry, and `Hit` carries it. A stale hit carries the
state the entry was stored with. A stale read never changes it.

Phase 07 reads that state. A query with DO or CD set reads the cache there, and a stale Secure set
goes out with its signatures. Three rules of this file hold it, and the first two landed with
`Cache::get_or_stale`:

- A bogus entry gets no stale window. A bogus answer is not served fresh, so it is not served
  stale either.
- A secure entry whose signatures ended inside the window is not served as secure. RFC 4035
  section 5.3.1 bounds a signature by its expiration field, and a stale TTL does not extend it.
  Phase 07 decides whether such an entry is served as insecure or not at all.
- A query with DO set that reads the cache reads stale data under the same rules as any other.

### Blocking and the answer section

A stale answer comes out of `resolve`, so everything after `resolve` applies to it. The second
blocking test of `04-blocking-and-first-deploy/08-cname-cloaking.md` reads its names. A blocked
name never reaches `resolve`, so it is never served stale.

The answer section of a stale answer is what the cache kept, and the cache kept what
`resolver::cacheable` allowed. Section 7 warns about stale aliases mixed with other types. The
cache keeps a CNAME exclusive of every other type at its name (`02-l1-cache.md`). So a stale read
never serves an alias and an address at one name.

### Memory and eviction

A window of three days keeps every answer three days past its TTL, unless eviction takes it. The
byte bound does not change, so the cache holds the same bytes with more of them expired.

Eviction does not change either. It takes the least often asked name of a sample, and the least
recently used of those. A stale name nobody asks for is cold on both counts, so it goes first. A
stale name that clients ask for during an outage is warm, and a stale read counts as a use. So
the names worth keeping for an outage are the names eviction keeps. A rule that evicts stale
entries first throws away the outage answers at the moment the outage needs them.

One name has a size limit, a sixteenth of its shard. Kept data counts toward it, so a name
sheds what it keeps for the window before a write forgets it whole.

A stale entry that nobody refreshes is also a poisoned entry that lives longer. An entry that
passed every rule and was still wrong keeps answering for up to three days of outage. The ways out
are `stale_ttl = 0` and a flush, which `04-cache-api.md` owns.

### What the snapshot and the API inherit

`03-persistent-cache.md` owns the snapshot. What this design gives it is that the window needs
nothing past `expires_at`. An entry restored after its TTL ended, and inside the window, loads as
stale. The failure list lives five minutes at most, and that file decides whether to keep it.

`04-cache-api.md` owns the routes. A flush removes stale entries with the fresh ones. A route that
lists entries can show `Freshness`.

### What an operator sees

Two counters, in `cache::telemetry` beside the hit counter:

- `dns_cache_stale_served_total`, labelled by `reason`. `waited` is the wait ending first.
  `failed` is a failed refresh inside the wait. `held` is the failure recheck window. `refused`
  is a refresh that did not start: the suppression, a limit, or the cap.
- `dns_cache_refreshes_total`, labelled by `trigger` and `outcome`. This file writes
  `trigger="stale"`, and `02-prefetch.md` adds its own trigger to the same counter. A plain miss,
  `Trigger::Query`, is not counted here, because the miss counter already counts it. The outcome
  is `refreshed`, `failed` or `refused`.

Both names keep the `dns_cache_` prefix that the test in `cache::telemetry` holds every name to.
`02-prefetch.md` names its own metrics `dns_cache_prefetch_` for the same rule.

A stale answer counts once, in the first counter. It is not a hit as well, because an operator
reading the hit ratio asks how many queries the cache answered with current data. `cached` counts
a hit or a miss today, and a held failure is a hit and a negative hit there. So the count moves
out of `cached` to the point in `resolve` that chooses the answer. Otherwise one stale answer
moves three counters.

The query log gains a source. `Source::Stale` in `state::telemetry`, with the label `stale`. A
row for a stale answer says so, which is how an operator finds which names the outage touched.
No log line per stale answer, for the reason `07-rate-limiting.md` gives: an outage that writes
a line per query is an outage of the disk as well.

### What was built

Serve-stale is on by default, as ADR-038 decided. What landed:

- `cache::StaleLimits`, the stale window in the sweep, and `Cache::get_or_stale` as the one way
  stale data leaves the cache.
- `resolver::assemble_stale`, and in `pipeline` the read order of `resolve`, the race, the second
  look of a waiter, the failure recheck entry, the counters and `Source::Stale`.
- The four settings in `server.toml`.

Three deviations from the plan. `refresh` takes the request by reference, and clones it for a
leader alone. A refusal of a refresh keeps its side effects, the capacity counter and the hold on
the prefix, and only the answer differs. And where live data and a live failure of one type stand
together, the data answers, which the section on failures says.

Three parts waited for phase 07, and all three landed there: Extended DNS Error 3 and 19, the
rules for a bogus or expired secure entry, and stale data for a DO query. So the RFC index marks
RFC 8767 done. The flush counter landed with `04-cache-api.md`. `DnsService::fetch` reads it before it
forwards, which is inside the leader task `refresh` spawns rather than in `refresh` itself. A flush
moves the count before and after it removes, so a read at either place drops the same writes. Only the hit path
reads the prefetch claim of `02-prefetch.md`. So a stale read and a stale refresh ignore it, as the
plan asked. The forwarding mode counts a NOERROR or NXDOMAIN without AA as a refresh, which
is a reading of section 4 rather than a deviation.

## Tasks

- [x] `StaleLimits` in `cache`, with `window` and `answer`, packed into one atomic beside the TTL
      bounds. `Cache::new` and `Cache::reload` take it. `StaleLimits::OFF` passed by the tests of
      phases 02 to 05, so they keep what they test. The server passes `OFF` as well until the
      four settings reach `server.toml`, so nothing a client sees changes yet. The window
      goes to the shard with each write, in `shard::Moment`. So the one word in the `Cache` is
      the only copy.
- [x] `NameEntry::expire` keeping a record set or a denial until its window ends, and a failure
      until its lifetime ends. A failure has no window. With the window on, a failure written after
      an answer's TTL now leaves that answer in place. That closes the loss the `failures` task
      below left open. A name that a write pushes past its size limit sheds its kept data first.
      It is forgotten whole only where it is still over. Review found a small write dropping
      the fresh data of a name that held stale data.
- [x] `failures` beside `types` in `NameEntry`, cleared by the writes that clear `Value::Failed`
      today and by no others. `NameEntry::get` reads data, then a failure, then a denial. The flood
      test and the size of `Held` measured before and after, because every name grows by the
      inline size of the list. Measured on 2026-09-26: `Held` went from 152 to 176 bytes and
      `NameEntry` from 136 to 160, the 24 bytes of an empty `Vec`. The flood tests pass unchanged.
      The shard swept an expired set before each write. So a failure still lost the stale data
      there, until `NameEntry::expire` kept it for the window in the task above.
- [x] `NameEntry::heap_size` counting the capacity of `failures` and each entry in it, and
      `NameEntry::last_used` reading them as it reads `types`. Otherwise a failure's bytes escape
      the bound, and a name that holds only a failure looks older than it is.
- [x] `Freshness` on `Hit`, `Fresh` from `Cache::get` every time. `Cache::get_or_stale` returning
      data or a denial inside its window, with the stale answer TTL, and never a failure.
- [x] `resolver::assemble_stale`, with `CachedAnswer::freshness`. It does not call
      `Cache::record`, does not climb to a denial above, and reads past a failure.
- [x] `DnsService::stale`, beside `tailored` and `cached`, reading the plain cache alone.
- [x] `refresh` split out of `resolve_new`, answering `Refresh` with the variant names of
      `Admitted`, and taking a `Trigger`. `Trigger::Query { client }` and
      `Trigger::Stale { client }`, with the client an `IpAddr` inside the variant.
      `Refusal::Full` for the table of questions in flight. `resolve_new` becomes `refresh` and a
      wait with no bound, and every test of phases 02 and 05 still passes. It takes the request by
      reference and clones it for a leader alone, so a waiter pays for no copy.
- [x] The permits taken by a match on the `Trigger`, inside the closure of `join_admitted`. `Query`
      and `Stale` take the whole cap and `RateTable::start_resolution`.
- [x] `refresh` reading `tadoru_core::Flushes` where it starts a resolution, and `fetch` dropping
      each write of that resolution where a flush moved it since. `fetch` reads it, in the leader
      task `refresh` spawns.
- [x] `get_or_stale` and the stale refresh ignoring the prefetch claim of `02-prefetch.md`.
- [x] `Answer::costly` as an enum of `Cost::Question` and `Cost::Machine` rather than a flag, set
      where `forward` and `recurse` set the flag today.
- [x] The order of `resolve`: a held failure served stale at once, a miss read for stale data, a
      suppressed prefix served stale, then the race.
- [x] The race: a wait of `stale_max_wait_ms` on the shared answer, a failed refresh inside the
      wait served stale at once, one more fresh read where the wait ends, and the refresh running
      on past the wait.
- [x] The second look of a waiter reading a held failure the way step 3 does.
- [x] The rule of what counts as a refresh: NOERROR or NXDOMAIN, and not `failed`, `costly` or
      `limited`. A walk's reply read by its code rather than by the flag.
- [x] `fetch` writing a failure of `stale_reset_ttl` for a failed refresh with a stale answer
      behind it, `Cost::Question` included and `Cost::Machine` left to the prefix. The rules of
      phases 02 and 05 where there is no stale answer.
- [x] The hit and miss counters moved out of `cached` to where `resolve` chooses the answer, so a
      stale answer counts once.
- [x] A client past its resolution limit, and the server at its cap, answered stale with no
      refresh started.
- [x] `stale_ttl`, `stale_answer_ttl`, `stale_reset_ttl` and `stale_max_wait_ms` in `server.toml`,
      read in `crates/config/src/raw.rs` with the ranges above, and carried into the pipeline.
      None of them moves the cache generation, and a test says so.
- [x] `manual/configuration.md` gains the four rows in the same commit as the settings. The row
      for `stale_ttl` says zero turns the feature off. The row for `stale_max_wait_ms` says what
      zero does, and that a value past the resolution deadline waits for the refresh to end.
- [x] `Source::Stale` with the label `stale`, and `manual/query-log.md` naming it among the sources.
- [x] `manual/troubleshooting.md` gains two cases. A name keeps its old address while every upstream
      is down, which is serve-stale doing its work, and `stale_ttl = 0` or a flush ends it. Stale
      answers stop after a reload that changed the upstreams, which is the generation.
- [x] The two counters in `cache::telemetry`, with the labels above, and the test there that holds
      every name to the `dns_cache_` prefix.
- [x] The `description` of the `cache` crate in its `Cargo.toml` names the stale window.
- [x] `docs/00-project/03-rfc-index.md`: RFC 8767 moves to `done` where every task above lands, and
      to `partial` naming the missing part where one does not. The forwarding mode's refresh
      without AA is written there as a reading of section 4 rather than a deviation.
- [x] `docs/99-reference/glossary.md` gains "stale window" and "refresh", because
      `02-prefetch.md` and `03-persistent-cache.md` use both.
- [x] Extended DNS Error 3 on a stale answer, and 19 on a stale NXDOMAIN (needs the option from
      `07-dnssec-validation/06-extended-dns-errors.md`).
- [x] No stale window for a bogus entry, and no secure answer served past its signatures (needs
      the validation states of phase 07). A bogus answer is a failure entry, and a failure has no
      window. `Cache::get_or_stale` takes the wall clock and ends the window of a Secure set at
      its earliest Signature Expiration.
- [x] A query with DO set reading stale data under the rules above, once it reads the cache at all
      (needs phase 07). The reader gives each stale set its signatures, with the seconds left to
      the earliest expiration where that is less than the stale answer TTL.

## Testing

The cache methods take the current time as an argument, so every window below runs on a clock the
test controls. A three-day window costs a microsecond.

**The window, in `cache`.**

- **A stale entry is served inside the window.** Insert with a TTL of 300, move to 301, and
  `get_or_stale` answers with `Freshness::Stale` and a TTL of 30. `get` misses at the same moment.
- **The window ends.** Move to 300 plus the window, and `get_or_stale` misses.
- **A zero window is off.** With `StaleLimits::OFF`, `get_or_stale` misses at 301, as `get` does.
- **A reload applies at once.** A stale entry, then a reload with a window of zero, and the next
  `get_or_stale` misses.
- **A fresh entry is fresh.** `get_or_stale` answers `Fresh` with what is left of the TTL.
- **A denial is served stale.** An NXDOMAIN and a NODATA each answer stale, and the SOA carries 30.
- **A failure has no window.** A failure past its lifetime is gone for both methods.
- **The pair the RFC forbids cannot be built.** `StaleLimits::new` with a window and an answer TTL
  of zero answers `None`.
- **A failure counts toward the bound.** A name with a failure accounts for more bytes than the
  same name without one.
- **A failure does not destroy stale data.** A stale A set, then a failure for A at that name, and
  `get` answers the failure while `get_or_stale` answers the set. Phase 02's code fails this,
  which is the point of it.
- **A write clears the failure it answers.** A failure for A, then an A set, and `get` answers the
  set.
- **The lazy sweep keeps stale data.** An insert of another type at the name, inside the window of
  the first, keeps the first.

**The chain, in `resolver`.**

- **A fresh alias and a stale target.** `www CNAME cdn` with time left, `cdn A` stale. The answer
  carries both, the alias with its own TTL and the address with 30, and `freshness` is `Stale`.
- **Admission counts once.** One query that reads a stale chain moves the counts of each name by
  one, not two.
- **No climb.** A stale NXDOMAIN of a parent does not answer a child in the recursive mode.

**The race, in `pipeline`.** Each test has a fixture upstream it controls.

- **A working upstream wins.** The fixture answers in 50 ms with a new address. The client gets
  the new one, and the cache holds it.
- **A dead upstream loses.** The fixture never answers. The client gets the stale answer after
  1800 ms, not before and not at the deadline. A paused tokio clock measures it.
- **A failed refresh answers at once.** The fixture answers SERVFAIL in 10 ms. The client gets the
  stale answer in about 10 ms rather than 1800.
- **REFUSED serves stale.** The same with REFUSED.
- **NXDOMAIN refreshes.** The fixture answers NXDOMAIN, and the client gets NXDOMAIN rather than
  the stale address.
- **The refresh runs on.** The fixture answers after 2500 ms. The first client gets stale data at
  1800, and a second query at 2600 gets the new answer fresh, with the fixture asked once.
- **Zero wait.** With `stale_max_wait_ms = 0`, the stale answer goes out before the fixture sees
  the query, and the fixture still sees one.
- **The recheck window.** After a failed refresh, a hundred queries inside 30 seconds get the stale
  answer at once, and the fixture sees none of them. The first query after 30 seconds refreshes
  again.
- **A costly failure holds too.** A walk that spends its deadline with stale data behind it writes
  a failure of 30 seconds. Without stale data behind it, it writes nothing, as phase 05 tests.
- **A socket shortage does not hold.** A refresh that finds no socket left writes no failure. A
  query from another prefix a moment later refreshes, and gets the new answer.
- **The shortest deadline and the longest wait.** With `resolution_deadline_ms = 100`,
  `stale_max_wait_ms = 1800` and a dead fixture, the client gets the stale answer after about 100
  ms rather than SERVFAIL. This holds the argument that needs no refusal.
- **One stale answer counts once.** A held failure served stale moves the stale counter by one,
  and neither the hit counter nor the negative hit counter.
- **Fifty clients, one refresh.** Fifty queries for one stale name inside the wait send one query
  to the fixture, and all fifty get the same answer.
- **A late waiter gets stale data.** A waiter that joins after the failure is written gets the stale
  answer from its second look, not SERVFAIL.

**The other features.**

- **RD clear gets no stale data.** A stale entry and a query with RD clear answer REFUSED, as a
  miss does today.
- **DO and CD get no stale data with validation off.** Both go past the cache as today. With
  validation on, both read stale data under the rules of
  `07-dnssec-validation/01-chain-of-trust.md`.
- **A client past its limit gets stale data.** The client is at its resolution limit, the answer is
  stale, and no resolution is charged.
- **The cap serves stale data.** At `max_concurrent_resolutions`, a stale name answers stale and a
  cold name answers SERVFAIL.
- **A suppressed prefix gets stale data** rather than SERVFAIL.
- **A reload that moves the generation ends stale serving.** A new upstream list, a dead fixture,
  and the name answers SERVFAIL.
- **A reload of the four settings keeps the generation.** `cache_generation` is the same after.
- **A flush during a refresh drops its write.** A stale name, a slow fixture, and a flush of that
  name before the fixture answers. The client gets the new answer, and the cache holds nothing for
  the name afterwards.
- **A claim does not stop a stale refresh.** An entry whose prefetch claim is set and whose
  prefetch failed expires. The next query finds it stale and refreshes, and the fixture sees the
  query.
- **A tailored query reads the plain stale entry.** With ECS on, an expired tailored entry and a
  stale plain one answer the plain one with SCOPE 0.
- **The rebinding refusal serves stale data.** The fixture answers a private address. The client
  gets the stale public address, and nothing new is cached.
- **The query log says stale.** The row's source is `stale`.
- **The counters move.** One test per `reason` of `dns_cache_stale_served_total`.

**The exit criterion, end to end.** A server warm with thirty names, then its upstream stopped.
Every name answers for the window, each with a TTL of 30, and the query log says `stale` for each.

## References

- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) - serving stale data. Section 4 holds
  the rules, section 5 the timers, sections 6 and 7 the notes this file follows.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 - the failure cache, which
  becomes the failure recheck timer here.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) sections 4.4 and 4.20 - the codes of a
  stale answer, which `07-dnssec-validation/06-extended-dns-errors.md` sends.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.3.1 - a signature ends at its
  expiration, which a stale window does not extend.
- ADR-004 (generations), ADR-009 (DNSSEC state on every entry) and ADR-011 (an enum rather than a
  flag) in `00-project/02-decisions.md`.
- `02-forwarder-and-cache/02-l1-cache.md` - the entry, the lazy sweep and the eviction.
- `02-forwarder-and-cache/03-negative-caching.md` - the failure entry and the denials.
- `02-forwarder-and-cache/04-request-coalescing.md` - the single flight a refresh joins.
- `05-recursive-resolver/07-rate-limiting.md` - the limits and the one-second suppression.
- `05-recursive-resolver/08-ecs.md` - the network-aware store, which keeps no stale window.
- `02-prefetch.md` - the other caller of the refresh operation.
- ADR-038 in `00-project/02-decisions.md`: serve-stale on by default, and the failure entry as its
  recheck timer.
