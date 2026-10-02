# Phase 02: Forwarder and Bounded Cache

Milestone: [02 Forwarder and bounded cache](https://github.com/bitcldr/ariadne/milestone/2). Its checklist is tracked in [#11](https://github.com/bitcldr/ariadne/issues/11).

## Goal

Ariadne answers real queries by forwarding to upstream resolvers (plain UDP/TCP for
now) and caching the answers. After this phase it can replace `8.8.8.8` in a router.

## Exit criteria

All four met on 2026-09-08, checked against a running server forwarding to
1.1.1.1 and 9.9.9.9.

- [x] Ariadne resolves the public internet through a configurable upstream list.
      `ARIADNE_UPSTREAMS` was that list; phase 03 replaced it with
      `forwarders` in `server.toml`.
- [x] Cache hit ratio and per-upstream latency are visible in metrics.
      `dns_cache_hits_total` against `dns_cache_misses_total`, and
      `dns_upstream_duration_seconds` labelled by the configured address.
- [x] The cache respects hard memory bounds under a random-QNAME flood test.
      Three thousand random names on the live server accounted for 3 megabytes
      against a 64 megabyte budget, which is under the bound without reaching
      it; what proves the bound is the test, which floods a 128 kilobyte cache
      and asserts the number after every insert.
- [x] Negative answers (NXDOMAIN, NODATA) are cached per RFC 2308. A denial is
      answered from the cache with its SOA and the lifetime counting down.

## Features

1. `01-upstream-client.md` - outbound UDP/TCP client, retries, timeouts, source port
   randomization (RFC 5452 basics).
2. `02-l1-cache.md` - concrete synchronous sharded cache, TTL clamps (min/max record
   TTL), eviction, hard size limits, admission policy.
3. `03-negative-caching.md` - RFC 2308 (SOA MINIMUM), RFC 9520 (failure caching,
   default failure TTL 60s).
4. `04-request-coalescing.md` - single-flight: identical concurrent questions produce
   one upstream query; bounded in-flight state.
5. `05-latency-based-selection.md` - concurrent forwarding: query fastest upstreams
   selected by rolling average latency.

## Key design notes

- The L1 cache is concrete and synchronous (see ADR-003). The async L2 trait comes much
  later, if ever.
- Cache keys and values live in the `core` crate. The key carries the config
  generation (ADR-004), because correctness after a configuration change depends on a
  lookup under the new generation missing. The DNSSEC validation state sits on the
  value, not the key (ADR-009): it is a result, and a lookup cannot know it in advance.
  Both are unused in this phase and both are cheap to carry now.
- The random-QNAME flood test is part of this phase: attacks that fill the cache with
  garbage names must hit the admission policy, not the OOM killer.

## Measured against the reference server

The reference server is the parity target. Its defaults were read from
`DnsServerCore/Dns/DnsServer.cs` and
`DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs` on 2026-09-07. Where we
differ, the difference is a choice, and the reason is here so a later reader does
not have to guess.

| Setting               | Reference server | Ariadne    | Note                                    |
| --------------------- | ---------- | ---------- | --------------------------------------- |
| Forwarder timeout     | 2000 ms    | 2 s        | Same                                    |
| Forwarder retries     | 3          | a deadline | See below                               |
| Concurrency ceiling   | 2          | 2          | Same                                    |
| Concurrent forwarding | on         | off        | See below                               |
| Minimum record TTL    | 10 s       | 0 s        | We do not overrule the zone by default   |
| Maximum record TTL    | 7 days     | 24 hours   | See below                               |
| Failure TTL           | 10 s       | 60 s       | See below                               |

**Retries.** The reference server counts them; we spend a deadline. A count of 3 with a
timeout of 2 seconds has a worst case of 6 seconds, which nobody computes until
it happens. `01-upstream-client.md` stops when the 3 second budget is gone,
whatever number of attempts that turns out to be.

**Concurrent forwarding.** The reference server ships it on, we ship it off. The trade is
upstream traffic for tail latency. Their audience configured a server
deliberately; ours starts as a homelab box replacing a router's resolver, where
doubling outbound queries to a public resolver is a poor default. Worth
revisiting once `05-latency-based-selection.md` has measurements.

**Minimum TTL.** A floor holds an answer longer than its owner asked for, which
is the resolver overruling the zone. The reference server ships 10 seconds; we ship none,
so the default deviates from the zone in no way at all. An operator who wants
the protection sets it and knows they asked for it. This row said 5 seconds
until the cache was built, which contradicted `02-l1-cache.md`.

**Maximum TTL.** A week pins an answer long past a configuration change. ADR-004
makes a generation bump the escape hatch, so a shorter cap costs us little.

**Failure TTL.** RFC 9520 section 3.2 allows 1 second to 5 minutes, so 10 and 60
are both legal. Ten recovers from a transient blip six times faster; sixty
suppresses six times more repeat traffic during a real outage. Ours is the more
conservative choice for a network with one or two upstreams, and it is
configuration.

**Socket pooling.** The reference server pools UDP sockets and enables the pool on Windows
only (`EnableUdpSocketPool = Environment.OSVersion.Platform ==
PlatformID.Win32NT`). That is a Windows-shaped decision: ephemeral port
allocation there is more expensive and the usable range narrower.
`01-upstream-client.md` uses a socket per query, which suits the Linux and BSD
targets, and bounds the count instead.

**The one real gap.** The reference server forwards over DNS over TLS, HTTPS, and QUIC.
We speak plain UDP and TCP until phase 08. The reference server ships 53 built-in
forwarder entries over 6 operators, and roughly two thirds of them are TLS,
HTTPS or QUIC. A network that forwards to any of those today cannot use Ariadne
yet. The phase goal says "replace `8.8.8.8` in a router", which is plain UDP, so
the goal stands; the claim is narrower than the reference server's.

The upstream list is configuration in every case. `01-upstream-client.md` shapes
`Upstream` to carry its protocol and several addresses now, so phase 08 adds an
arm rather than rewriting the type. A built-in list of well-known operators is
phase 03 work, and presenting it as a picker is phase 04.

## Known gaps in these documents

Three review passes ran over these files. The first found 14 problems, the second
found 14, and the third found 7 more that the fixes themselves created. The count
is not falling, and that is a signal about the method rather than about any one
document: a design document deepens under review indefinitely, because every
answer creates a surface for the next question.

So these are written down and left open on purpose. Each one is a decision that
writing the code will settle better than more prose, or a decision that belongs
to a later phase.

- **Resident memory ceiling.** The byte budget counts what the cache accounts
  for, which undercounts what the process actually holds. The gap needs one
  measurement, not an argument. It becomes a benchmark task once the cache runs.
- **Sketch synchronization.** The admission sketch is read and written by every
  lookup. Whether it needs atomics, a per-shard lock, or sloppy counters is a
  contention question, and contention questions answered on paper are guesses.
- **A late waiter whose answer was never cached.** The re-check after subscribing
  covers an answer that reached the cache. An answer that was refused admission,
  evicted at once, or came from a CD query is not there, so that waiter waits for
  its deadline. The fix is for the leader to hold the result briefly after
  sending, and the shape of that is clearer with the code in front of us.
- **DNSSEC denial proofs.** A negative answer to a DO query carries NSEC or NSEC3
  records that prove the denial (RFC 4035 section 3.1.3). We store the SOA and
  drop them, so a cached negative answer cannot be validated by a downstream
  resolver. That is phase 07 work, and the hook is that `Denial` already holds
  the authority section rather than a flag.
- **Alias chain replay.** Answered when the assembly code was written. The
  denial carries the SOA and nothing else, and the chain a query is served is
  the one the lookup walked to reach the denial. Two aliases to one missing name
  each get their own, and a direct query for that name gets neither.
- **NameEntry growth.** Answered when eviction was built. Adding a type to a
  name that is already cached re-runs both rules against the **whole** entry:
  the one-sixteenth limit measures the entry after the write, and eviction runs
  afterwards whether or not the name was new. A name that grows past the limit
  is dropped rather than left half-updated, so the cache never holds a version
  of a name that the rule would have refused. Growth is therefore bounded the
  same way a newcomer is, and no separate rule was needed.

None of these blocks starting. Each one is a comment to write next to the code
that answers it.

## Deliberately not in this phase

Written down because each one has a hook in this phase's design, and finding
that out later would mean rework.

- **EDNS Client Subnet** ([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)).
  We do not send it and we do not honor it. It breaks both the cache key and the
  coalescing rule: two clients on different subnets asking the same question want
  different answers. Sections 7.3 and 7.5 are explicit that a cache which ignores
  the subnet must not forward the option. Adding it means a subnet-aware key.
  The reference server supports it for both recursion and forwarding, so this is a parity
  gap we are choosing to carry for now.
- **DNS cookies** ([RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873)).
  Hardening against off-path spoofing. A cookie belongs to one transaction with
  one upstream rather than to a cached answer.
- **0x20 encoding.** Randomizing the case of the question name adds entropy
  against a blind attacker. The hook it needs is here: `02-l1-cache.md` keeps the
  question's original bytes rather than only the folded form. Phase 05 turns it
  on.
- **CNAME chasing.** A forwarder passes the upstream's alias chain through as it
  arrived. Following a chain ourselves is recursion, which is phase 05. What this
  phase must get right is preserving and re-serving the chain the upstream sent.
- **Root hints.** Not needed. A forwarder asks a recursive resolver; it does not
  start at the root.
- **Serve stale, prefetch, persistent cache.** The reference server has all three; they are
  our phase 06.
- **Minimal responses.** An optimization, not a correctness rule.
