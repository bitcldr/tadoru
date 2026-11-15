# Rate limiting

Tracked in [#52](https://github.com/bitcldr/tadoru/issues/52).

## What

A client inside the access list is allowed to ask. This file decides how much. Each client prefix
gets four limits: queries a minute, resolutions a minute, resolutions in flight, and connections
open at once. A prefix past any of them is dropped rather than answered.

Four limits rather than one, because the costs are not alike. Answering from the cache is a
lookup. Starting a walk is up to 64 queries, several sockets and a second of waiting. A
connection that sends nothing costs a slot and no queries at all. A limit that counts them the
same is either too tight for the cheap case or too loose for the expensive one.

The bypass list holds the prefixes no limit applies to. That is the operator's own monitoring,
and whatever machine has a reason to ask a thousand times a minute.

## Why

`06-recursion-acl.md` decides who. Without this file, everybody it allows can spend the whole
server.

One client is enough. A machine on the network runs a scanner, or a piece of malware asks for a
thousand random names under one domain a second. In the forwarding mode that is a thousand
queries a second at one upstream. In the recursive mode each miss walks from the root. So it
is tens of thousands of queries a second, aimed at the root, at a registry, and at whatever zone
the names are under. This server becomes the attack.

The second reason is the server itself. Sockets, the in-flight table, the delegation store and
the budget are all finite, and a client that fills them makes every other client wait. A limit
is what keeps one client's flood from being everybody's outage.

The third reason is what the phase file already notes. Dropping is the right answer for a recursive server and
truncation is not. A truncated answer invites a retry over TCP, and a flood of TCP connections
costs more than the flood of queries did.

## Spec

No RFC defines rate limiting for a recursive resolver. What exists is one technique and two
documents that touch the edges, and this file says which is which.

### The technique

Response Rate Limiting, by Paul Vixie and Vernon Schryver, is the design every authoritative
server implements. It counts responses per client prefix and drops what is over
the limit. It then answers a small share of the dropped ones truncated, so a real client behind a
shared prefix has a way through. That share is what the implementations call the slip.

It is a technique rather than a standard. It was written for an authoritative server, whose
answers are cheap and whose attacker is using it as a reflector. A recursive server has the
opposite problem: the answer is expensive and the attacker is inside the access list.

So this file takes the shape and changes two things. The limit counts what costs, which is a
resolution rather than a response. And a dropped query is dropped, with no truncated share,
which is what the phase file already argued.

### What the documents say

[RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) section 10 recommends that services
generating many DNS queries per connection be rate limited, and it names email servers. That is
advice to whoever runs such a service rather than a rule for a resolver, and it is the closest
any standard comes.

[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 requires a cache of
resolution failures, and asks for a measure against a flood of failures filling it. A limit per
client prefix is one such measure, and the failure cache is the other. They work on different
things: the cache stops repeated work on one name, and this file stops one client from asking
about a million names.

### What a spoofed source does to any of this

A limit keyed on a source address is a way to deny service to whoever owns that address. An
attacker who can forge a source sends a flood as the victim, the victim reaches the limit, and
the victim stops being answered.

Two things reduce it here and neither one removes it. The access list means a forged source has
to be inside a network this operator named, which is a much smaller set than the internet. And
DNS cookies ([RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873)) prove a client is where
it says it is, which is why `04-case-randomization.md` names them as unowned work.

The honest statement is that a rate limit on a recursive resolver protects the server and the
internet. It is not a defense a client can rely on.

## Design

### What is counted

Four limits, and each one answers a different attack.

A rate of queries a minute, which is the cheap case and a generous number. A rate of
resolutions a minute, which is the expensive case. A count of resolutions in flight at
once, which is the burst neither rate catches. And a cap on connections, which a section below
owns, because a connection that sends nothing passes all three of the others.

```rust
/// What one client has spent this minute, and what it is spending now.
struct Spend {
    /// Queries of any kind, cached or not.
    queries: u32,
    /// Resolutions started, which is what a miss costs.
    resolutions: u32,
    /// The start of the window those two count in.
    since: Instant,
    /// Resolutions running right now. Up and down rather than up alone.
    in_flight: u16,
    /// Connections accepted in that same window, so churn costs the budget.
    connections: u32,
    /// Connections open right now, counted the same way as `in_flight`.
    open: u16,
}
```

A resolution means becoming the leader of a single-flight slot, which is
`02-forwarder-and-cache/04-request-coalescing.md`. A query that joins a slot somebody else opened costs
nothing more than the answer. So it counts as a query and not as a resolution.
Both the recursive and the forwarding modes count, because a forwarded miss also spends this
server's sockets and time. The recursive one costs more, which is what the two rates are for.

The in-flight count is the one that bounds a burst. A fixed window lets a client send two
windows' worth across a boundary, which is twice the rate for one moment. Twice 100 resolutions
is 12800 queries leaving this server at once. Review found that. A cap of resolutions in flight per client bounds the
instant cost whatever the window does. At 100, a walk of 64 queries each is 6400 at once, half of that. It is also cheap to enforce: one
counter up before a walk and down after it.

The three numbers here are a starting point rather than a measurement. A browser and a laptop
together ask tens of queries a minute, so 1000 queries covers about a hundred machines behind
one address. A hundred resolutions a minute is a machine meeting a hundred new names a minute. A browser
does that on a busy page, and a scanner does it for ever. The first number was ten in flight, and it
was too low. One Mac that used this server as its own resolver went past it after a restart. macOS asks
A, AAAA and HTTPS for each name together, and the cache was empty, so a few page loads held more
than ten. A hundred covers that burst. `max_concurrent_resolutions` still bounds the whole server. `14-benchmark-harness.md` in phase 04
is the tool that turns these into measured numbers, and a task below says so.

### Two keys, not one

Every limit is counted twice: once for the client's own address, and once for the prefix
around it. Both have to pass.

```
address      one /32 or one /128
prefix       a /24 for IPv4, a /56 for IPv6, or the lengths of rate_prefix
```

The prefix is the shape Response Rate Limiting uses. On its own it lets one infected machine
spend the budget of every other machine beside it. The per-address limit keeps a neighbour's flood off this
client. The per-prefix limit keeps a client with a whole `/64` from multiplying itself. Review found the prefix alone.

The prefix limits are eight times the address limits: 8000 queries, 800 resolutions, 80 in
flight. A `/24` holds 254 machines and a `/56` holds 256 networks. Eight times one machine's budget is
generous for a home network, and still far below what a flood needs.

The order of the two tests matters. The address is tested and charged first, and only a query
that passed it is charged to the prefix. Charging both at once lets one address spend the
prefix budget and deny every neighbour, which is the thing two keys exist to prevent. Review
found it.

### The table

A bounded map from key to `Spend`, holding 65536 entries. That is a few megabytes, and more
addresses than any network this server is for.

The eviction is the interesting part. Least recently used is the obvious rule and it is wrong
here: an attacker who invents a million keys evicts the entry of the client being limited, and that
client starts again with a clean window. Review found it.

So an entry that is over any of its limits is pinned until its window ends. Eviction picks the
least recently used entry that is under half of every limit. An attacker sitting just below a
limit can otherwise force their own entry out and start a fresh window, and review found that
one too.

Where no entry is under half, nothing is evicted. A key with no entry is admitted and charged to
one shared bucket instead, which carries the limits of one address. So a table an attacker filled
costs the untracked clients one shared budget between them. It neither denies them nor lets them
through unmeasured.

### What happens to a query over a limit

Over UDP, nothing. The query is dropped, no answer goes out, and a counter moves.

Dropping rather than REFUSED, because REFUSED is an answer and an answer is what an attacker
using this server as a reflector wants. Dropping rather than truncating, for the reason the
phase file gives: a truncated answer invites a connection, and a flood of TCP connections is
worse than the flood of datagrams.

Over TCP the answer is REFUSED, and the connection closes after it. Silence is wrong there and
review found it. The connection already cost this server its state, so
saying nothing protects nothing. A client that gets silence on a stream waits for its own
timeout rather than learning anything. REFUSED is 12 bytes more than nothing and it ends the exchange.

A legitimate client behind a limited prefix retries, and its retry is dropped too while the
window lasts. That is the cost, and it is why the numbers are generous rather than tight.

### One expensive name, asked again and again

A client can ask for one name that fails expensively. The walk spends its budget, the failure
is this server's own rather than the network's, and `01-iterative-resolution.md` says such a
failure is not cached. So the next query for that name walks again.

A rate limit catches the hundredth of those and not the second. So one more rule, and it is a
rate limit rather than a cached denial: one resolution ends by spending its budget, hitting its
deadline, or being refused for capacity. For one second after it, the same client prefix asking
the same name and type is answered SERVFAIL without a new walk.

One second is the floor RFC 9520 section 3.2 sets for a failure entry, and scoping it to the
client keeps feature 01's rule intact: the name is not denied to anybody else.

It does store something, and an earlier draft of this file said otherwise. The entry is the
client prefix, the name and the type, in a bounded table of its own with the least recently used
entry evicted. The scope is the prefix rather than the address, so a client with a whole `/64`
cannot walk the same failing name once per address. What it is not is a cached denial: nothing
about the name is visible to another client, and the entry lives one second.

### Connections, not only queries

A client can also spend this server's TCP slots rather than its queries. The server holds a bounded number of connections. One
client opening all of them is a denial of service no query rate sees, because those connections
send nothing.

So the per-address and per-prefix keys carry two more counts. Connections open at once, capped at
20, with a connection past it closed rather than read from. `crates/server/src/tcp.rs` holds 1000
connections per listening address, so a cap of 20 per key means 50 clients fill one listener
rather than one client. Review found the earlier reading of that number, which called 1000 the
whole server's budget.

The second count is connections accepted in the window, capped at five times the first number.
Opening and closing in a loop never reaches the open cap. It costs an accept every time, and
review found that churn. One setting sets both numbers, so an operator has one thing to raise.

### The bypass list

```toml
# node.toml
# rate_bypass = ["192.168.1.10", "10.0.5.0/24"]
```

A prefix in this list is never counted and never dropped. It is for the monitoring box that
asks every name every minute, and for a mail server whose own rate is somebody else's problem.

In `node.toml` rather than `server.toml`, because the addresses of a machine's own neighbours
are node-local, which is the same reason `allow_recursion` lives there. The same 64-entry bound
and the same `IpNet` parsing as that list.

### Where each check happens

The query count is charged per datagram, at the transport, before the bytes are parsed. The
address comes from the socket rather than from the message, so nothing has to be understood
first. A flood of malformed packets then costs a key its
budget exactly as a flood of queries does. Review found that a check after parsing pays for the
parse first.

Everything else happens at the top of the request. The pipeline reads two things about a client
there, before it decides anything: whether the access list allows recursion, and which group the
client is in. The rest of the rate check goes beside the first of
those. So it runs before the group lookup and before any lookup of a name.

The access list is applied inside the decision, and the rate limit is applied at the top,
because the two answer differently. A client outside the access list gets REFUSED, which is a
decision about a name. A client over its rate gets silence, which is a decision about the
client, and there is nothing to decide about the name at all.

The resolution counter is written later, at the moment a query becomes the leader of a
single-flight slot. That is after the cache read and after the coalescing decision, so a cache
hit and a waiter both cost nothing against it.

The permit and the slot are taken together, under the lock that `InFlight` already holds. A check before the insert lets a query denied its permit
create a slot anyway. Then fifty waiters park behind a leader that is never going to ask. Review
found that.

A client that has spent its resolution budget is still answered from the cache. That is the
point of counting the two apart: the flood stops, and the client keeps reading the names it
already asked for.

### What an operator sees

One counter per limit under the `dns_` prefix, each one labelled by which limit was
reached. One log line per prefix per window at warning level, naming the prefix and which limit
it hit, and never one line per dropped query: a flood that produces a log line per query is a
flood of log lines.

Four settings beside the bypass list:

```toml
# server.toml
# rate_queries_per_minute = 1000
# rate_resolutions_per_minute = 100
# rate_resolutions_in_flight = 100
# rate_connections = 20
```

Zero on any one of them turns that limit off, which an operator with one client and a reason does.
`manual/configuration.md` gains all five rows, and `manual/troubleshooting.md` gains the case an
operator meets: a client that stopped being answered, with no refusal to see, and the counter
that says why.

`11-console-parity/06-transport-settings.md` adds three settings that shape these limits:

- `rate_window_minutes`: a window of that many minutes holds each limit of a minute times the
  minutes, 1 by default
- `rate_prefix`: two lengths, `"24/56"` by default, in place of the fixed `/24` and `/56`
- `rate_udp_queries_per_minute`: a second bar on the one count of queries, for a query over plain
  UDP. So a query over TCP spends the shared count too. It takes the value of
  `rate_queries_per_minute` by default

### What was built

Four slices built this file: the table and the query limit, the two resolution limits, the
one-second suppression, and the connection caps. The measurement of the defaults is the last task.

The table is `RateTable` in `pipeline/src/rate.rs`, and `DnsService` holds one, shared by every
clone and kept across a reload. It is split into 16 shards by a hash seeded per table. Each shard holds
its share of the bound and a shared bucket of its own. Every datagram takes a lock here, and one
lock for the table let one client's flood queue every other client behind it. Review found it. The limits come from `tadoru_core::RateLimits`, which `config`
builds from `server.toml` and the bypass list of `node.toml`. `Spend` holds the five counts and the
window.

The query count is charged at the top of `DnsService::handle`, before the bytes are parsed,
rather than in each transport. That is the same point for every transport, and it keeps the
decision in `pipeline`, which the crate rules ask for. The address comes from the socket, so
nothing is read first. A client outside the access list is not counted. It gets REFUSED for
every name this server does not hold, which the order section above asks for.

Eviction draws a sample of 16 entries from a list of every key, as the delegation store does.
It takes the least recently used entry that the rules above let it take. An address that the
full table has no room for is charged to the shared bucket, and its prefix is not charged again.
The first version charged the bucket for both keys, which halved it. A prefix with no room is not
charged at all, because its address was. Charging the bucket for it let one busy prefix spend the
bucket of every untracked client. An entry is under half of a limit where twice its count is below
the limit, so an odd limit rounds up. The shared bucket's window starts at its first query. Review found those three as well.

A limited query over TCP gets a bare REFUSED of twelve bytes. It is built from the first bytes of
the query without parsing it, with the identifier, the opcode and the RD bit copied.
`Response::AnsweredThenClose` tells the transport to send it and to stop reading. The TCP
writer closes after it, so an answer that finished later is not sent after the refusal. The
reader stops at once, even halfway through a message body. The policy is read once, before the
rate check, and the rest of the query uses the same snapshot. Review found all three. The warning line
comes on the first refusal of each key's window, and `dns_rate_limited_total` counts every
refusal, labelled by `limit` and `scope`.

A resolution is charged in `resolve`, through `InFlight::join_admitted`. The single flight asks
the table for a permit only where the caller becomes a leader, under its own lock. So a leader
the limit refuses opens no slot. A cache hit and a waiter never reach the table. The permit
is a `Resolving` guard. The leader's task holds it until the resolution ends, and dropping it gives the place back,
whether or not the client is still waiting. A prefix that refuses takes
back both counts its address was charged, because that resolution never ran. An entry with a resolution running is never
evicted, so a guard never gives back a place nobody took. A refused resolution comes back as an
`Answer` marked `limited`. `handle` then drops it over UDP, or refuses and closes a stream, as it
does for the query limit.

Review of this slice found four defects. The prefix's lock was still held where a refusal gave
back what the address took. So two keys in one shard deadlocked, under the single flight's lock.
A refused attempt kept its charge against the address's minute. The log line said a refusal
lasts until the minute ends, which the in-flight limit does not. And `join_admitted` answered a
pair that let a leader come back without a permit, so it now answers `Admitted`, whose leader
carries one.

The suppression is `Suppressed` in the same module, keyed by the client's prefix, the name and
the type, with 4096 entries at most. A full table drops what ended, and then the entry closest to
its end. `resolve` reads it after the cache and before the single flight, and writes it where an
answer comes back marked `costly`. A walk that spent its query or lookup budget, reached its
deadline, or found no socket left is costly. So is a question the single flight had no room for. A client the bypass list holds is never held off.

Review found six gaps. The query's own deadline dropped `resolve` before it held a
failure, so `handle` holds the name where that deadline fires. The forwarding mode cached a full
socket budget and a deadline spent before any attempt as the name's failure, for every client.
Those two are now costly and not cached, which changes what phase 02 shipped. A query with DNSSEC
OK or checking disabled skips the failure cache, so any failure it meets is costly. The leader
holds its own prefix before its flight closes, as it writes the cache before. And a full table
drops the least recently met half at once, rather than scanning for one entry per insert.

 `dns_rate_limited_total` counts a held-off query with
`limit="suppressed"`.

The connection caps charge `Cost::Connection` to the same two keys. `DnsService::admit_connection`
answers a `Permit`, which the TCP accept loop takes before the listener's own budget and holds
for the life of the connection. Before, so an accept a full listener refuses still counts against
the client's minute, and `serve_stream` takes one as well. Review found both gaps. A refused
connection is dropped before anything is read. The
guard that gives a resolution back is the same `Permit`, so one type gives back either count.
Unlike the query limits, the connection caps count clients outside the access list too. A
connection costs a slot whatever its queries are answered, and a client outside the list can
hold slots as easily as one inside it.

The tests of the pipeline that are not about limits run with the limits off. They run with the
access list open to every client for the same reason. The tests of the limits write the limits they mean.

The test for the bound runs 200000 keys, three times the table, rather than the million the
Testing section names. A million took thirteen seconds in a debug build for the same assertion.

## Tasks

- [x] `Spend` with the five counts and the window, and the fixed one-minute window per key
      starting at that key's first query. All five landed.
- [x] Two keys per client: the address, and the prefix around it, which is a `/24` for IPv4 and
      a `/56` for IPv6. Both have to pass.
- [x] The bounded table of 65536 entries. An entry over any limit is pinned until its window
      ends. Eviction picks the least recently used entry under half of every limit. A key with no
      entry is charged to one shared bucket where nothing can be evicted.
- [x] The address tested and charged before the prefix, so one address cannot spend its
      neighbours' budget.
- [x] The query count charged per datagram at the transport, before the bytes are parsed, so a
      flood of malformed packets costs the same as a flood of queries. It is charged at the top
      of `DnsService::handle`, which every transport calls with the bytes it read.
- [x] The rest of the check beside the access list at the top of a request, so it runs before the
      group lookup and before any name is looked up. The query limit is read there. The
      resolution limits are read at the leader, because a client past them still reads the cache.
- [x] The resolution count written where a query becomes a single-flight leader, in both the
      recursive and the forwarding modes, so a cache hit and a waiter cost nothing. The permit and
      the slot are taken under one lock, or a denied leader collects waiters.
- [x] The in-flight count up before a walk and down after it, with its own cap.
- [x] A client over its resolution limit still answered from the cache.
- [x] A query over a limit dropped over UDP, and answered REFUSED with the connection closed
      over TCP.
- [x] The one-second suppression after a resolution that spent its budget, hit its deadline, or
      was refused for capacity. It is keyed by the client prefix, the name and the type, in a
      bounded table with the least recently used entry evicted.
- [x] A per-key cap of 20 connections open at once, eight times that for a prefix as every
      limit is, with a connection past it closed rather than read. A count of connections accepted in the window beside it, capped at five times that,
      so churn costs the same budget. One setting sets both.
- [x] `rate_bypass` in `node.toml`, 64 entries at most, parsed by `IpNet` like
      `allow_recursion`. It goes through `check::not_a_mapped_client` with every other list of
      client rules: an IPv4 entry written as an IPv6 one matches no client, so it reads like a
      rule and bypasses nobody. Review asked for this list by name.
- [x] `rate_queries_per_minute`, `rate_resolutions_per_minute`, `rate_resolutions_in_flight` and
      `rate_connections` in `server.toml`, with zero turning one off, and rows in
      `manual/configuration.md`. `rate_queries_per_minute` landed, from 0 to 1000000, then
      `rate_resolutions_per_minute`, from 0 to 100000, and `rate_resolutions_in_flight`, from 0
      to 1000. `rate_connections` last, from 0 to 1000.
- [x] Counters per limit, and one log line per key per window rather than one per query. The
      query and resolution limits have both, with `limit` naming which one. The connection cap
      adds `limit="connections"` to the same counter.
- [x] `manual/troubleshooting.md` gains the silent client, because there is no refusal to read
      over UDP.
- [ ] Measure the four defaults with the load the `bench/` directory runs, which
      `04-blocking-and-first-deploy/14-benchmark-harness.md` documents, and write the numbers
      down. They are a starting point until then, and this task says so. (needs `dnsperf` and the
      second machine of `14-benchmark-harness.md`. A single-machine run landed 2026-09-26 on
      commit `d92110c`, recorded in `99-reference/benchmarks.md`, but it does not measure this: the
      task below exempts the generator through `rate_bypass` and turns every limit off upstream, so
      the stock `bench/` load never meets the four defaults. This task needs a separate load that
      leaves them on.)
- [x] The benchmark fixture exempts its generator through `rate_bypass`, and its upstream runs
      with every limit off. The generator is one address sending a hundred thousand queries a
      second, so the defaults dropped the run. Found by this slice.

## Testing

**The counters, as a unit test over one table.**

- **A key under every limit is answered.** 999 queries in a window, all answered.
- **A key over the query limit is dropped**, and nothing goes out.
- **Two addresses in one `/24` share the prefix limit** and keep their own address limits, which
  is what two keys buy.
- **One address cannot spend its neighbour's budget.** One address at ten times its own limit
  leaves the address beside it answered, because a query denied by the address limit is never
  charged to the prefix.
- **An IPv6 client is counted by its `/56` and by its `/128`**, so a client with a whole `/64`
  cannot multiply itself.
- **The window resets.** A key at its limit is answered again after a minute.
- **Windows are not aligned.** Two keys that started at different times reset at different
  times.

**The table.**

- **A million keys leave the table at its bound.**
- **A key over its limit is not evicted.** The test fills the table with fresh keys while one key
  is over, and that key is still over at the end. Least recently used eviction fails this, which
  is the point of it.
- **A key just under its limit is not evicted either.** The same test with a key at 90 percent of
  its limit, which is the attack of forcing your own entry out.
- **A full table of pinned entries charges a new key to the shared bucket**, and that bucket has
  its own limits rather than none.

**The three query limits apart.** The connection cap is under the transports below.

- **A thousand cached answers spend no resolution budget.** The cache is warm, the query counter
  reaches a thousand, and the resolution counter is zero.
- **A waiter spends no resolution budget.** Fifty clients ask one cold name at once, one becomes
  the leader, and the count is one.
- **A hundred misses spend the resolution budget**, and the hundred and first is dropped although
  the query limit is nowhere near.
- **A cached answer is still answered while the resolution limit is spent.**
- **Eleven resolutions at once is ten.** The eleventh is dropped although both rates have room,
  which is the burst the window misses.
- **A forwarded miss counts as a resolution** as well as a recursive one.

**The transports.**

- **Over UDP a limited query gets silence.**
- **Over TCP it gets REFUSED and the connection closes.**
- **A key past its connection cap has the next connection closed** without a query being read.
- **Opening and closing in a loop spends the window's connection count**, so churn does not get
  round the cap.

**The one expensive name.**

- **A second query for a name whose walk spent its budget is answered SERVFAIL without a walk.**
  The fixture receives nothing for that second query.
- **A third query a second later walks again.**
- **Another client is not affected.** The suppression is per client prefix, so a second client
  asking the same name starts its own walk.

**The bypass list.**

- **A bypassed key is never dropped**, at ten times every limit.
- **A bypassed key is not counted at all**, so it does not fill the table.

**The order.**

- **A client outside the access list gets REFUSED rather than silence**, whatever its rate.
- **A limited client inside the access list gets silence**, and no group lookup happens, which
  the counter of group lookups proves.
- **A malformed datagram spends the query budget.** A thousand bytes of rubbish from one key
  reaches the limit, and the parser is never called, which a counter proves.
- **A denied leader collects no waiters.** One client at its in-flight cap asks a cold name, and a
  second client asking the same name starts its own resolution rather than parking.

**The log.**

- **A flood produces one line per window**, not one per query.

## References

- Response Rate Limiting, by Paul Vixie and Vernon Schryver. The technique this file takes the
  prefix shape from. Written for authoritative servers, and the differences are in the Spec
  section.
- [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) section 10 - the closest a standard
  comes, which is advice about services that generate many queries.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 - the failure cache and
  its own bound, which is the other half of this protection.
- [RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873) - DNS cookies, which tell a real
  client from a forged source, and which nobody owns yet.
- `06-recursion-acl.md` - who is allowed to ask, and the place in the order this check sits
  beside.
- `01-iterative-resolution.md` - the budget of one resolution, which is what makes a miss
  expensive.
- `05-ns-selection.md` - the other limits, which are about what this server does to one zone
  rather than what one client does to this server.
