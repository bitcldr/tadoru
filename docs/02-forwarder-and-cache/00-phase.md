# Phase 02: Forwarder and Bounded Cache

## Goal

Ariadne answers real queries by forwarding to upstream resolvers (plain UDP/TCP for
now) and caching the answers. After this phase it can replace `8.8.8.8` in a router.

## Exit criteria

- Ariadne resolves the public internet through a configurable upstream list.
- Cache hit ratio and per-upstream latency are visible in metrics.
- The cache respects hard memory bounds under a random-QNAME flood test.
- Negative answers (NXDOMAIN, NODATA) are cached per RFC 2308.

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
- Cache keys live in the `core` crate and already reserve fields for DNSSEC validation
  state and config generation (see ADR-004, ADR-009), even though both are unused here.
  This is deliberate: adding them later would mean rewriting the cache.
- The random-QNAME flood test is part of this phase: attacks that fill the cache with
  garbage names must hit the admission policy, not the OOM killer.
