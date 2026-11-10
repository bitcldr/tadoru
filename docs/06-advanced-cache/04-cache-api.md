# The cache API

Tracked in [#58](https://github.com/bitcldr/tadoru/issues/58).

## What

Two routes of the management API (application programming interface) read and empty the cache.
`GET /api/cache` shows what the cache holds at one name, and which names below it hold something.
`POST /api/cache/flush` removes entries: at one name, at a name and every name below it, or
everywhere. The command line does the same two things with `tadoru cache show` and
`tadoru cache flush`.

Here "the cache" is three stores and not one. The answer cache in `cache`, the tailored answers
of `pipeline::scoped`, and the delegation store of the recursive resolver in
`resolver::delegations`. This file says why the third one belongs, and which stores stay out.

The reference server calls a node of the name tree a "zone" in its cache screen. This file says "name",
because a zone in this project is something the server serves (`09-authoritative-zones/`).

## Why

The cache holds an answer for as long as its time to live (TTL) says, up to a day by default.
Serve-stale keeps it for days longer (`01-serve-stale.md`). Three things go wrong for an operator
because of that:

1. **A name moved.** A site changed its address, or a domain moved to a new DNS provider. The
   server keeps the old answer until the TTL runs out.
2. **A name failed, and the failure stays.** The cache holds a failure for up to five minutes
   ([RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2). The upstream is back,
   and clients still get SERVFAIL.
3. **Nobody can see why.** "Why does this name answer that address?" has no answer without a
   way to read the cache.

Today the only tool is a restart. It empties everything to fix one name, and DNS stops for the
length of the restart. After `03-persistent-cache.md` a restart loads the snapshot again, so a
restart does not even empty the cache any more.

## Spec

No RFC defines a management interface for a cache. These rules from the DNS apply to what the
routes show and remove:

- **A TTL shown is what is left.** A client is told the remaining TTL
  ([RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8). The browse shows the same
  number a client gets at that moment, and not the number that arrived.
- **A denial of a name reaches the names below it.**
  [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) section 2 says an NXDOMAIN at a name
  means nothing exists below it. The recursive mode answers from that rule. So a cached NXDOMAIN at
  `example.com` answers `www.example.com`, and a flush of `www.example.com` alone does not change
  the answer. The flush design below removes such a denial as well.
- **A failure is cached to stop a flood.** RFC 9520 section 3.2 asks a resolver to remember a
  failure, so that clients that ask again do not each start a query upstream. A flush removes such
  an entry. One flush is one extra query, so it does not bring back the flood the rule stops.
- **A tailored answer belongs to a network.** EDNS (Extension Mechanisms for DNS,
  [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)) Client Subnet
  ([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) section 7.3) stores an answer under the
  network it is true for. That network comes from a client's address.
- **A stale answer is still data.** [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767)
  lets a resolver answer from an expired entry. It does that while the upstream stays silent. The
  RFC says nothing about a flush. A flush removes stale entries with the rest.
- **Records are shown as text.** The text form of a record is the master file form of
  [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5.1. A type this server does
  not know is written in the generic form of
  [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5, `\# length hex`.

The audit of the reference server named three operations: list the cache, delete a name with the names below
it, and flush everything. This file gives all three. One difference is deliberate. The reference server's
delete always removes the names below. Here the caller asks for that with `below: true`, and
without it the flush removes the one name.

## Design

### Three stores, and which of them is the cache

| Store                         | Crate      | Holds                                                    | Flushed | Shown |
| ----------------------------- | ---------- | -------------------------------------------------------- | ------- | ----- |
| `cache::Cache`                | `cache`    | Answers, denials and failures, per name and type          | Yes     | Yes   |
| `pipeline::scoped::Scoped`    | `pipeline` | Tailored answers, per name, type and network             | Yes     | Yes   |
| `resolver::Delegations`       | `resolver` | Zone cuts: their servers, the addresses looked up, the failing marks | Yes | Yes |
| `resolver::selection::ServerHealth` | `resolver` | How fast each server address answers              | No      | No    |
| `resolver::CaseMarks`         | `resolver` | Servers known to rewrite the case of a name              | No      | No    |
| `rate::RateTable`, `rate::Suppressed` | `pipeline` | What each client asked this minute             | No      | No    |
| The admission counts          | `cache`    | How often each name was asked, as a count-min sketch     | No      | No    |
| The in-flight maps            | several    | Questions being asked right now                          | No      | No    |

The delegation store is in, and the case of a moved domain is why. A domain that moved to a new
provider has a new set of name servers. The store still holds the old set, learned from the
top-level domain with a TTL of up to two days. The walk then asks the old provider, which often
still serves the old zone. A flush that removed the answers and kept the cut asks the old provider
again, and it gets the old answer again. So a flush that leaves the store alone does not work for
the case it exists for. BIND's `rndc flushname` and Unbound's `flush_zone` both remove the
delegation for the same reason.

The store is apart from the answer cache for a good reason: nothing in it is served to a client
(`05-recursive-resolver/01-iterative-resolution.md`). That reason is about how the walk trusts
it. It is not a reason to keep it through a flush.

The rest stay out, because they are facts about the network rather than about a name. A health
sample says that an address is slow. Removing it makes the next queries slower and corrects no
answer. Unbound keeps its flush of server health as a separate command for the same reason. The
admission counts hold no name. They only decide whether a name earns a place in a full cache.

A flush of everything also removes the root's cut. The next walk then primes again, once for all
clients that wait (`05-recursive-resolver/02-root-priming.md`). One query to a root server is the
cost, and "everything" then means everything.

### The routes

| Route                    | Role                      | Does                                              |
| ------------------------ | ------------------------- | ------------------------------------------------- |
| `GET /api/cache`         | `viewer` and above        | What the cache holds at one name, and below it    |
| `POST /api/cache/flush`  | `operator` and `admin`    | Removes entries at a name, below a name, or all   |

`POST` rather than `DELETE`, for two reasons. The API writes an action as `POST` to a verb already:
`/revisions/{n}/rollback`, `/blocking/sources/{id}/refresh` and `/queries/redact`. And the body
names what to flush, so a flush of everything has to say `all`. A `DELETE /api/cache?name=` with a
parameter left out, or spelled wrong, empties the whole cache. A body that refuses unknown fields
makes that a refusal.

#### `GET /api/cache`

| Parameter | Type    | Default | Means                                                                 |
| --------- | ------- | ------- | --------------------------------------------------------------------- |
| `name`    | string  | `.`     | The name to look at, in ASCII. An internationalized name is sent as its A-label |
| `limit`   | integer | 100     | The most labels `below` lists, from 1 to 1000                         |
| `after`   | string  | none    | Start `below` after this label, for the next page                    |

The answer, for a name the cache holds something at:

```json
{
  "name": "example.com.",
  "entries": [
    { "type": "A", "kind": "records", "ttl": 212, "stale": false, "validation": "unchecked",
      "records": ["example.com. 212 IN A 192.0.2.1"] },
    { "type": "MX", "kind": "no-records", "ttl": 3000, "stale": false, "validation": "unchecked",
      "soa": "example.com. 3000 IN SOA ns.example.com. hostmaster.example.com. 7 3600 900 604800 3000" },
    { "type": "AAAA", "kind": "failed", "ttl": 42, "stale": false, "validation": "unchecked" }
  ],
  "does_not_exist": null,
  "denied_by": null,
  "tailored": [
    { "type": "A", "network": "198.51.100.0/24", "ttl": 20,
      "records": ["example.com. 20 IN A 192.0.2.7"] }
  ],
  "delegation": {
    "ttl": 86400, "failing": false,
    "servers": [ { "name": "a.iana-servers.net.", "addresses": ["199.43.135.53"] } ]
  },
  "below": [ { "label": "www", "names": 2 } ],
  "more": null,
  "names_hidden": false,
  "totals": {
    "answers": { "names": 18234, "older": 311, "bytes": 9437184 },
    "tailored": { "answers": 3, "bytes": 2048 },
    "delegations": { "cuts": 1210, "bytes": 720896 }
  }
}
```

- `entries` has one item per type. `kind` is `records`, `no-records` (a NODATA,
  [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2.2) or `failed`. A denial
  carries its SOA as text, because the SOA is where its TTL came from.
- `does_not_exist` is the name-wide NXDOMAIN at this name, with its TTL and its SOA.
- `denied_by` names the closest name above this one that holds a live NXDOMAIN. That denial
  answers this name too (RFC 8020), and a browse that left it out explains nothing. It is named
  only where the walk answers the name from it: in the recursive mode, not under a `[[forward]]`,
  and with no cut the walk knows between the two. The forwarding mode reads the name alone, so it
  names none. The walk also stops at a DNAME between the two. The browse does not look for one,
  because reading a DNAME through `Cache::get` marks the entry as used.
- `tailored` holds the answers stored per network. `network` is absent where `store_clients` is
  off, as the privacy section below says.
- `delegation` is the cut at this exact name, from the store of the walk of its route: the walk of
  its stub, or the walk from the root. It is absent where neither holds one, as in the forwarding
  mode for a name that no stub routes. Each server shows its live addresses alone, because a dead
  address set is glue the walk no longer uses.
- `below` lists the labels directly below this name that hold something in any of the three
  stores, in the canonical order of [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034)
  section 6.1. `names` counts the names at or below that label. A name two stores hold counts once. `more` is the `after` value for the
  next page, or `null` for the last page.
- `totals` covers each store whole. `older` counts names of an older cache generation, and of an
  older trust epoch of a stub or a forward. No query reaches those, and they stay until
  eviction or their TTL removes them (ADR-004, ADR-153).
- `stale` comes from `01-serve-stale.md`. That file decides what makes an entry stale and how long
  a stale entry lives. This route writes the flag and nothing else. A stale entry shows the stale
  answer TTL, which is what a client gets. Where stale data and a live failure of one type stand
  together, the entry shows the stale data, for the same reason.
- `validation` is `unchecked` for every entry until phase 07 adds the other values.

The labels below are in the canonical order of RFC 4034 section 6.1. That order is the one part
of RFC 4034 this file builds. For one label it is the order of the label's bytes in lowercase,
which `tadoru_core::cached::Label` derives. The records of DNSSEC and the rest of that RFC are
phase 07's.

`kind`, `validation` and the store names are schema enums, not strings with the words in a comment.
The store names are the three fields of `totals` and of a flush's counts, so the schema names them
as fields.
`09-http-api.md` lists eight fields that got that wrong, and a new route does not add a ninth.

A name the cache holds nothing at answers 200 with empty lists. The absence is the answer, and a
404 reads as a route that does not exist. Pages are not a snapshot. A label can appear or leave
between two pages, because the cache changes while somebody reads it.

| Status | When                                                                  |
| ------ | --------------------------------------------------------------------- |
| 200    | The answer above                                                      |
| 400    | `name` is not a name, `after` is not a label, or `limit` is outside 1 to 1000 |
| 401    | No credentials, or credentials this server does not accept           |
| 429    | Another browse is running. The answer carries `Retry-After: 1`       |
| 503    | Nothing answers cache requests, so there is nothing to read          |

#### `POST /api/cache/flush`

The body is one of three shapes, and unknown fields are refused:

```json
{ "name": "example.com" }
{ "name": "example.com", "below": true }
{ "all": true }
```

`below` is `false` by default. A body with `name` and `all` together is refused. So is an empty
body, and `all: false`, because each of them asks for nothing or for two things. A typo is refused
by name, for the reason `SetBlockingState` refuses one: a misread body here removes more than the
caller meant.

A name alone removes the entries at that name in all three stores. A name with `below: true` also
removes every name under it. Both forms remove three more things above the name, because each of
them answers the name:

- Each name-wide NXDOMAIN at a name above it (RFC 8020).
- Each DNAME set at a name above it. A DNAME rewrites every name below its owner.
- The closest cut above the name that the delegation store holds, unless that cut is the root's.
  A flush of `www.example.com` alone otherwise keeps the cut of `example.com`, and the walk asks the
  old provider again.

The root's cut goes only with `all`, or with a flush of `.` itself. Losing it makes every walk prime
again, which is a cost a flush of one name does not ask for.

The rule removes more than the exact reach of the lookup. A denial above a known cut does not
answer the name, and this rule removes it anyway. Each extra removal costs one query. Repeating the
reach rule of the walk here is a second copy of that rule, and the two copies can drift apart. Where
the flush leaves one of these, the flush does nothing the caller can see.

A flush does not follow an alias. A flush of `www.example.com`, which is a CNAME to
`example.cdn.net`, leaves the records at `example.cdn.net`. The target is its own name, and other
names can point at it too. The browse shows the CNAME and its target, so the operator can flush the
target as well.

The answer says what went:

```json
{ "flushed": { "answers": 3, "tailored": 1, "delegations": 1 } }
```

`answers` counts names, of every generation and class. A name above the one flushed that lost its
denial or its DNAME counts too, because the flush changed it. `tailored` counts tailored answers.
`delegations` counts cuts.

| Status | When                                                                  |
| ------ | --------------------------------------------------------------------- |
| 200    | The flush ran, and the answer counts what it removed                  |
| 500    | The memory is flushed, and the snapshot on disk still holds what went |
| 400    | No body, or a body that is not JSON                                   |
| 401    | No credentials, or credentials this server does not accept           |
| 403    | A caller whose role does not include this                             |
| 415    | A content type other than `application/json`                          |
| 422    | Unknown fields, both `name` and `all`, neither, `all: false`, or a `name` that is not a name |
| 429    | Another flush is running. The answer carries `Retry-After: 1`        |
| 503    | Nothing answers cache requests, or the flush outlasted the wait and its outcome is unknown |

The flush takes no `If-Match` and no `Idempotency-Key`. It has no revision to compare, and two
flushes of one name leave the same state. A retry after a timeout removes only what arrived in
between, which the caller asked for anyway.

### Who may call them

A browse needs `viewer`, which is what reads the query log (`03-config-store-and-api/10-auth-tokens.md`).
The cache holds the same kind of fact as the log: which names this network asked. A flush needs
`operator` or `admin`, the roles that write. It is a change to what the server does, so a
session echoes its forgery token for it, through `auth::writer`. No new role is needed, and no role
changes.

The kernel's peer credential on the socket counts for both routes, through
`auth::reader_or_socket` and `auth::writer_or_socket`. ADR-025 admits that credential for the
configuration and revisions routes only, and ADR-031 and ADR-032 each name their own routes. So
these two need a decision of their own, which extends ADR-025 the way those two did. Until that
decision is in the log, both routes take a credential and nothing else. The argument
is the one ADR-032 makes. The uid already has a wider form of both powers offline. It can stop the
server, which empties the memory, and delete the snapshot, which is disposable
(`00-project/05-storage-layout.md`). It can read the snapshot and `telemetry.sqlite`, which hold
more names than a browse shows. The route is the narrow form: DNS keeps running.

### A flush is not a command, and ADR-005 still holds

Two hard rules apply. Every configuration change goes through the command write path (ADR-005).
No API handler writes a file or a database directly. A flush changes no configuration:

1. **No configuration file and no database row changes.** The configuration stays as it was, and
   so does its revision. The snapshot of `03-persistent-cache.md` is a generated file, and its own
   task writes it.
2. **Nothing replays.** A command log replays in order. A flush replayed an hour later removes
   answers that arrived after it, which nobody asked for.
3. **Nothing replicates.** A cache is one node's copy of other servers' data. Its correctness comes
   from the cache generation on each node (ADR-004), and not from a stream of changes.
4. **It is safe to repeat without an identifier.** The idempotency key exists so that a retry does
   not apply a change twice. A second flush is harmless.

The handler writes nothing. It asks the owner of the memory to remove entries, and the owner is the
query path. The disable switch (ADR-032) and a blocklist refresh (ADR-031) have the same shape. Both live
outside the write path for the same reason. The snapshot on disk is written by the
task of `03-persistent-cache.md`, never by a handler.

The audit record is a log line at `warn`, with the caller and what was flushed. That is the record
ADR-032 keeps for the switch. The configuration audit trail is for commands, and a flush is not one.

### How a request reaches the running cache

The three stores are reachable together from one place, `pipeline::DnsService`. It holds the answer
cache and the tailored store. Its policy holds the walk, and the walk holds the delegation store in
use. The binary replaces that store where its budget or its hints change (`main.rs`,
`settings_for`). So only the policy knows which one is current.

`api` must not depend on `pipeline`. `04-blocking-and-first-deploy/04-blocking-responses.md` states
that rule for the switch. So a request travels over a channel:

- `tadoru_core::cached` holds the plain data both ends need: `Flush`, `Flushed`, and `Survey`
  with its parts. No tokio and no serde, which `core` has neither of.
- `DnsService::flush(&self, &Flush) -> Flushed` and
  `DnsService::survey(&self, &Name, &Page, now) -> Survey` do the work, from one load of the policy.
  A flush needs no clock, because it removes what is there whatever its age.
- `api::CacheControl` wraps a `tokio::sync::mpsc::Sender<CacheAsk>`. A `CacheAsk` carries the
  request and a `oneshot::Sender` for the reply. `ApiState` gains `cache: Option<CacheControl>`.
  `None` answers 503, the same as `blocking` does with no refresh task behind it.
- The binary makes the channel. A task receives each request and runs it on a blocking thread
  against its clone of `DnsService`. That task is wiring, in `tadoru/src/cache_routes.rs`.
- The two permits live in `CacheControl` beside the sender, rather than in `ApiState`, because
  nothing else reads them. With no `CacheControl` there is nothing to hold a permit for, and both
  routes answer 503.

```rust
// tadoru-core
pub enum Flush {
    /// The entries at one name, and what answers it from above: a denial, a DNAME, the closest cut.
    Name(Name<'static>),
    /// One name and every name below it.
    Below(Name<'static>),
    All,
}

pub struct Flushed {
    pub answers: usize,
    pub tailored: usize,
    pub delegations: usize,
}
```

Three other shapes were rejected. `api` depending on `pipeline` breaks the rule above. A closure or
a trait object in `ApiState` has one implementation, which ADR-006 and ADR-011 refuse. And `api`
holding the three stores itself fails in a quiet way. The delegation store is replaced on a reload,
and a pointer the API holds then names a store nothing reads. Every flush of it succeeds and
changes nothing.

Each store gets the same two methods: `flush(&Flush) -> usize` and `survey(...)`. Each `survey`
adds the names it holds below the browsed name to one `BelowCounts` the caller passes, or to none
where the caller passes none. So the three stores fill one count of labels, and no store takes a
flag. The two privacy switches are applied in `DnsService::survey`, which is the one place that
reads them: no count at all with `store_names` off, and no network with `store_clients` off. `Cache` has
`insert`, `deny`, `fail` and `get` already, and `flush` is the one new verb. `Scoped` and
`Delegations` use it in the same sense. Inside a shard a flush goes through `Shard::remove`, the
path eviction uses. That keeps `names` and `sample` in step and gives the bytes back. A flush does
not count in `dns_cache_evictions_total`, so that counter keeps meaning memory pressure.

A flush removes a name in every generation, because an entry of an older generation is memory that
answers nobody. A browse shows the current generation alone, from `DnsService::cache_generation`,
and in it the part of each stub and each forward at its trust epoch, and counts the rest as
`older`.

The shard of a name comes from a hash of the name alone, so every generation and class of a name
lives in one shard. The key holds the generation, though, and the cache keeps no list of the
generations in use. So a flush of one name walks the keys of that one shard to find each of them.
A browse shows the class IN alone, which is the one class the route asks about. It reads the cache
without touching an entry, so a browse does not make a name look used to eviction.

The forwarding mode has no walk, so the store the binary keeps for a later switch is not reached. A
flush in that mode cannot reach it either. So a generation that turns recursion on builds a new,
empty store, rather than reusing the kept one. A cut from before a flush then never comes back. The
cost is one priming and a few referrals, on a change an operator makes rarely. The generation moves
on that change already.

### Locks, and what a browse costs

A browse walks every shard. The shard of a name comes from a hash, so the names below a name are
spread over all of them. It takes one shard's read lock at a time. A query that reads keeps
reading. An insert into that shard waits for the walk of that shard. A flush takes each write lock
in turn in the same way. A name alone is one shard of the answer cache and one of the delegation
store. `below` and `all` walk every shard.

For 200,000 names over 16 shards, one shard is about 12,500 names. At about 100 nanoseconds a name,
a shard holds its lock for about a millisecond. That was the estimate. The measurement in
`docs/99-reference/benchmarks.md` found a worst-case browse holding a shard for up to about 5 ms,
at about 750 nanoseconds a name. The first flush of everything held a shard for up to 6.5 ms while
it freed each entry. So `Shard::clear` now moves the names out under the lock and frees them after.

One browse runs at a time, and one flush at a time, each with its own permit in `ApiState`. A
second one answers 429. The permits are separate so that a viewer who browses in a loop cannot hold
off an operator's flush. The permit is an `OwnedSemaphorePermit`, and it travels inside the
`CacheAsk` until the work ends. A handler that gave up at its timeout otherwise frees the permit
while the first flush still runs, and a retry then runs beside it.

A browse and a flush can run at once. The browse can then show some entries from before the flush
and totals from after it. One answer is not a snapshot of the cache in any case, because queries
insert while a browse reads. A gate between the two makes the flush wait for a browse, and it
makes no answer a snapshot.

A flush does not stop a resolution in flight, and that resolution can bring back what the flush
removed. A walk that read
the old cut of `example.com` before the flush still asks the old provider. Its answer arrives after
the flush, and without a rule it goes into the cache for a whole TTL. The operator then sees a flush
that did not work.

So every flush moves one counter, `tadoru_core::Flushes`, which `DnsService` holds outside the
policy snapshot. Each resolution reads it at its start. Each write that resolution makes is dropped
where the counter moved after that read: an answer, a denial and a failure in the answer cache, a
tailored answer, and a cut or an address in the delegation store. The walk writes the last two, so
`resolver::Iteration` gets the counter, the way it gets the cache through `caching`. The client that
asked still gets its answer. It is only not stored. A prefetch of `02-prefetch.md` is a resolution,
so the same rule covers it.

The rule drops the writes of every resolution in flight, for any flush. A resolution lasts four
seconds at most, and a flush is rare, so the cost is a few answers asked again. A counter per name
costs a map that a flood can fill. The test on each write is one atomic load.

What was built. `DnsService::fetch` reads the count before it forwards. The walk reads it again at
the start of `Iteration::resolve`, from the same counter, which `build_ordinary` lends it with
`Iteration::with_flushes`. A flush moves the count twice. The first move comes before it removes
anything, so a write that the test lets through lands before the removal, and the removal takes it.
The second comes after, so a resolution that started during the removal, and read a cut the removal
had not reached yet, is dropped too. Since 11.05 task 4h a flush also marks itself running from
before its first move to after its second, with a count of the flushes that run, and a read that
sees a mark holds nothing at once. That makes the second read in the walk safe: whenever it
reads, before, during or after a flush, only a read after the flush stores. Each write asks again
just before it runs. The test runs before the write takes the store's lock, so one window stays: a flush that moves the count and passes that
store between the test and the lock lets one answer through. The window is one lock acquisition,
and a second flush removes what it let through. Priming is outside the rule. It writes the root's
cut alone, from the root's own servers, and the root does not move. A restore of the snapshot reads
the same count, and asks it again just before it takes the lock for each name. It stops there
where a flush ran since it began.

The cache generation does not do this job. The generation says which configuration produced an
answer (ADR-004). A flush of one name has no use for it. A flush of everything that moved it leaves
every old entry in memory.

### What a browse shows and hides

A browse shows what the cache holds for the current generation. A name that a stub routes is read
in the part of the cache of the stub, and the answer names the apex of the stub
(`09-authoritative-zones/07-zone-types.md`). It hides:

- Entries of an older generation, and entries of an older trust epoch of a stub or a validating
  forward, which no query reaches. The totals count their names as `older`.
- Entries past their TTL that `01-serve-stale.md` does not keep as stale.
- The admission counts and the questions in flight.
- Blocked names and the names of this server's own zones. Neither is ever in the cache.

#### Privacy

A browse shows which names the house asked. `03-config-store-and-api/12-privacy-levels.md` gives an
operator two switches for the query log, and a browse that ignored them is the endpoint that file
warns about. So both switches apply here, read once per browse from the policy that `survey` loads.
That is the same reading the query row uses. The handler reads both again from the published
snapshot before it answers, and applies the stricter value. A switch turned off during a slow browse
then still hides the names. `12-privacy-levels.md` reads the switches twice, in the pipeline and in the writer, for the same reason.

- **`store_names` off.** `below` is an empty list, `more` is `null`, and `names_hidden` is `true`. `totals` still counts. A
  browse never names a name the caller did not send. The entries at the exact name sent are still
  shown. The caller named it already. A DNS client on the recursion list can ask the same with RD
  (recursion desired) clear. The cache answers it (`05-recursive-resolver/06-recursion-acl.md`). Refusing it here withholds nothing a client lacks.
  The records at that name can name other names, such as a CNAME target. Those are the zone's own
  data, which anybody can ask for, and not a record of what the house asked.
- **`store_clients` off.** A tailored answer shows no `network`. A network stored for a client
  subnet comes from a client's address, and it is the fact `store_clients` withholds.

The log line of a flush follows `store_names` too. With it off, the line says a name was flushed and
does not say which one. `12-privacy-levels.md` requires that no name reaches the log at the default
level while the switch is off.

No layer of the API logs a request's query string today. A request log added later has to drop
`name`, or it becomes a list of what the house asked.

### Records as text

`dns-proto` has no text form of a record, and a browse needs one. So `RData` gains a `Display`. It
writes the RFC 1035 master file form, and the RFC 3597 generic form for a type it does not know. It
is pure and does no IO, so it belongs in `dns-proto`. `zone` reads that form already. A test in
`zone` reads each written record back and compares it with the original, so the two halves hold
each other to one form.

`Record` gains a `Display` too, which writes one master file line: owner, TTL, class, type and
payload. A browse writes each record with the TTL that is left, so the line is what a client gets.

The round trip found one gap in `Name`. Its text form escaped a dot, a backslash and the bytes
outside printable ASCII. A name from the network can also hold `;`, `(`, `)`, `"`, `@` or `$`. A
master file reads each of those as something else, such as the start of a comment. So `Name` now
escapes all six with a backslash, and `Name::from_text` reads them back. Names in log lines change
the same way. No name this server writes itself holds one of the six.

### Serve-stale, prefetch and the snapshot

- **`01-serve-stale.md`.** A flush removes stale entries with the rest. During an upstream outage,
  those are the answers clients live on. A flush then takes them away, and clients get SERVFAIL. The
  operator asked for it, and the answer counts what went.
- **`02-prefetch.md`.** A prefetch in flight stores what it fetched after the flush, the same as any
  question in flight.
- **`03-persistent-cache.md`.** One rule belongs to this file: after a flush answers, no later start
  loads an entry that the flush removed. The snapshot on disk otherwise brings flushed names back
  after a crash or a restart. How to meet the rule is 03's decision. Two ways work: the snapshot task
  writes a new snapshot before the flush answers, or it removes the old one. Both happen through that
  task, never through the handler. The flush waits for the task to confirm. A full disk can stop a
  write, and removing the file needs no space, so removal is the fallback. Where neither is
  confirmed, the answer is 500. It says that the memory is flushed and that the next start can load
  the removed entries again.

  What was built is the removal. The snapshot task takes a `Delete` job beside its timer. It runs
  the job after any write in progress, so a write that began before the flush cannot rename its
  file over the deletion. The task answers whether the file and its temporary file are gone. A task that
  ended, or a deletion that failed, is an answer of no, and the route then answers 500. A rewrite
  instead of the removal is left out: it needs the disk space the removal does not.

### A cluster

A flush is node-local. Each node has its own cache (`14-clustering/00-phase.md`). A secondary does
not proxy a flush to the primary, because ADR-005 proxies configuration writes, and a flush is not
one. A flush on a secondary empties the cache of that secondary.

Phase 14 decides whether a flush can reach every node. Its purge hints are an optimization, and never
proof (ADR-004). A flush that travels by them can only say which nodes confirmed it.

### The command line

```
tadoru cache show [NAME] [--limit N] [--after LABEL] [--json]
tadoru cache flush NAME [--below]
tadoru cache flush --all
```

Both go through the socket to a running server, with the peer credential, like `tadoru blocking`.
`show` prints the entries, the cut and the labels below. `--json` prints the route's own answer.
`flush` prints the three counts.

With no server running, `show` is refused, because no cache is in memory. `flush NAME` is refused
for the same reason. `flush --all` with no server removes the snapshot under the state root's lock.
That makes the next start cold, which is what the command asks for. It waits for
`03-persistent-cache.md`, which owns the file.

### What an operator sees

Two counters, under the `dns_cache_` prefix the cache already uses:

- `dns_cache_flushes_total`, with the label `reach` as `name`, `below` or `all`.
- `dns_cache_flushed_total`, with the label `store` as `answers`, `tailored` or `delegations`,
  counting what each flush removed.

Neither label carries a name. `dns_cache_entries` and `dns_cache_accounted_bytes` fall after a flush
without a change of their own.

A new route above a validating forward is no flush. It moves the trust epoch of the forward
(ADR-153), so neither counter counts it (`09-authoritative-zones/07-zone-types.md`).

## Tasks

- [x] `tadoru_core::cached`: `Flush`, `Flushed`, `Survey` and its parts, as plain data.
- [x] `RData` text in `dns-proto`: the RFC 1035 section 5.1 form for each known type, and the
      RFC 3597 section 5 form for the rest.
- [x] A test in `zone` that reads each written record back to the same record.
- [x] `Cache::flush` and `Cache::survey`, through `Shard::remove`, one shard lock at a time, every
      generation for a flush and the current one for a survey.
- [x] A flush of a name, with or without `below`, also removes each name-wide denial and each DNAME
      above it, and the closest cut above it unless that is the root's.
- [x] `tadoru_core::Flushes`: a flush moves it, each resolution reads it at its start, and each
      write of that resolution to the three stores is dropped where it moved. `resolver::Iteration`
      gets it for the walk's own writes.
- [x] `Scoped::flush` and `Scoped::survey`, with the network left out where `store_clients` is off.
      `DnsService::survey` leaves it out, where both switches are read.
- [x] `Delegations::flush` and `Delegations::survey`. A flush of everything removes the root's cut.
- [x] `DnsService::flush` and `DnsService::survey`, from one load of the policy, with the privacy
      switches read from that policy.
- [x] A generation that turns recursion on builds a new delegation store, in `settings_for`,
      through `needs_new_store`.
- [x] `api::CacheControl`, `ApiState::cache`, and the task in the binary that answers it.
- [x] `GET /api/cache` with `name`, `limit` and `after`, one browse at a time, and the statuses above.
      The handler reads both privacy switches again before it answers.
- [x] Each permit an `OwnedSemaphorePermit` that travels in the `CacheAsk` until the work ends.
- [x] `POST /api/cache/flush` with the three body shapes, unknown fields refused, one flush at a
      time, and the statuses above.
- [x] `kind`, `validation` and the store names as schema enums.
- [x] The log line of a flush at `warn`, with the caller, the reach and the counts, and the name only
      where `store_names` is on.
- [x] The two counters, and the `reach` and `store` labels as constants.
- [x] `stale` on each entry.
- [x] No flushed entry loaded by a later start, confirmed by the snapshot task before the flush
      answers, and 500 where it cannot confirm.
- [x] The peer credential for both routes, which ADR-041 decided.
- [x] `tadoru cache show` and `tadoru cache flush`, through the socket, refused with no server.
- [x] `tadoru cache flush --all` with no server removes the snapshot under the state root's lock.
- [ ] A flush that reaches every node of a cluster (needs `14-clustering/04-gossip-purge.md`).
- [x] The paths in `routes::PATHS`, and `manual/api.md` generated again with
      `TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`.
- [x] `manual/cli.md`: the `cache` commands, their flags, and their rows in the table of what needs
      the server stopped.
- [x] `manual/accounts.md`: the role table says a `viewer` reads the cache and an `operator` flushes
      it, and which routes the socket's uid can call.
- [x] `manual/troubleshooting.md`: a name that answers the old address, a failure that stays after
      the upstream is back, and a flush during an outage that takes the stale answers away.
- [x] The time a browse and a flush of everything hold each shard, at 200,000 names, in
      `docs/99-reference/benchmarks.md`.

## Testing

**The browse.**

- **An answer shows its remaining TTL.** Insert with 300, browse 100 seconds later by the test's
  clock, and read 200.
- **Each kind is shown.** A positive set, a NODATA with its SOA, a failure, and an NXDOMAIN in
  `does_not_exist`, each at its own name.
- **A denial above is named.** An NXDOMAIN at `example.com` and a browse of `www.example.com` gives
  `denied_by: "example.com."`.
- **Labels below are counted and ordered.** Names at `a.example`, `b.x.example` and `c.x.example`
  give `a` with 1 and `x` with 2, in canonical order.
- **Pages join up.** Three labels with `limit=2` give two, then `more`, then the third with `more`
  null.
- **An older generation is hidden.** Insert, move the generation with a reload, and browse. The
  entry is absent and `older` counts it. The same holds for an older trust epoch of a validating
  forward, with the generation unmoved (`a_browse_reads_the_part_of_a_validating_forward`).
- **A tailored answer shows its network**, and the delegation cut shows its servers and addresses.
- **An empty name is 200** with empty lists.
- **A second browse at once is 429**, and a flush during a browse is not.

**Privacy.**

- **With `store_names` off, no name leaves that the caller did not send.** Browse `.` and assert
  against the whole body that no cached name appears. `totals` still counts.
- **With `store_names` off, the exact name still answers.**
- **With `store_clients` off, no network is shown**, and the tailored answer still is.
- **The flush log line carries no name with `store_names` off**, read from the tracing output at the
  default level.

**The flush.**

- **A name alone goes, and its neighbours stay.** Flush `www.example.com`, and `example.com` and
  `mail.example.com` are still held.
- **`below` takes the tree.** Flush `example.com` with `below`, and every name under it goes, and
  `example.net` stays.
- **The denial above goes too.** An NXDOMAIN at `example.com`, and a flush of `www.example.com`,
  leaves no denial that answers `www.example.com`. The same holds with `below`, and for a DNAME.
- **The cut above goes, and the root's stays.** A flush of `www.example.com` removes the cut of
  `example.com`. A flush of `www.example` with only the root's cut above keeps the root's cut.
- **A resolution in flight stores nothing after a flush.** Hold a fixture's reply, flush, then
  release it. The client gets the answer, and a browse shows nothing stored. A resolution that
  starts after the flush stores as usual.
- **A permit outlives a timeout.** A flush that outlasts the handler's wait still holds its permit,
  and a second flush answers 429 until the first ends.
- **A switch turned off during a browse hides the names.** Turn `store_names` off between the survey
  and the answer, and `below` is absent.
- **Every store is reached.** One name with an answer, a tailored answer and a cut gives counts of
  1, 1 and 1, and a browse after it shows none of them.
- **The cut goes, and the walk asks again.** In a fixture, flush a zone whose servers moved, and the
  next query reaches the new servers.
- **Everything goes, and the walk primes.** After `all`, the next recursive query sends one priming
  query and answers.
- **Every generation goes.** A name held under two generations is removed from both.
- **A failure goes, and the next query goes upstream.** A cached SERVFAIL, a flush, and an upstream
  that now answers gives the answer.
- **The accounting stays right.** After a flush of everything, `len` is zero and `accounted_bytes`
  is what an empty cache accounts for, because the counting table keeps its size. Inserts fill the
  cache to its budget again. After each partial flush, the byte count and the `sample` list agree
  with the names held.
- **A flush is not an eviction.** `dns_cache_evictions_total` does not move, and
  `dns_cache_flushed_total` does.
- **A flush in the forwarding mode reaches no walk**, and a later switch to recursion starts from an
  empty delegation store.

**The route.**

- **Each wrong body is 422**: both `name` and `all`, neither, `all: false`, and a misspelled field.
- **A viewer cannot flush** and gets 403. A session without its forgery token is refused.
- **The socket's uid can call both routes** without a token.
- **No task behind the API is 503** on both routes.
- **Every route is in the schema**, which the existing test covers once the paths are in
  `routes::PATHS`.

**The command line.**

- **`tadoru cache flush NAME` prints the three counts** against a running server.
- **`tadoru cache show` with no server is refused**, and says why.

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5.1 - the master file form a
  record is shown in.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8 - the remaining TTL.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2 - NXDOMAIN and NODATA.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5 - the text form of an
  unknown type.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 6.1 - the canonical order of
  names.
- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) section 7.3 - tailored answers.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - an NXDOMAIN denies the names below it.
- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) - serving stale data.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 - caching a failure.
- The API documentation of the reference server - the
  cache list, delete and flush calls this file matches.
- `02-forwarder-and-cache/02-l1-cache.md` - the shards, the budget and eviction.
- `05-recursive-resolver/01-iterative-resolution.md` - the delegation store.
- `05-recursive-resolver/08-ecs.md` - the tailored store.
- `03-config-store-and-api/09-http-api.md` and `10-auth-tokens.md` - the API's rules and roles.
- `03-config-store-and-api/12-privacy-levels.md` - the two switches a browse follows.
- `01-serve-stale.md`, `02-prefetch.md`, `03-persistent-cache.md` - the three stores of state this
  file reads or has to agree with.
- ADR-041 in `00-project/02-decisions.md`: the kernel's word on the socket for the two cache
  routes.
