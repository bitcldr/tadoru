# Phase 06: Advanced Cache

Milestone: [06 Advanced cache](https://github.com/bitcldr/tadoru/milestone/6). Its checklist is tracked in [#135](https://github.com/bitcldr/tadoru/issues/135).

## Goal

The cache survives restarts warm and hides upstream failures from clients.

## Exit criteria

- [x] Upstream outage: clients keep getting answers (stale) for the configured window.
- [x] Restart: cache reloads from snapshot with TTLs adjusted for wall-clock time passed, where
      `store_names` is on and the snapshot interval is not zero.
- [x] Popular names refresh before expiry (prefetch) without client-visible latency.
- [x] A flush of one name makes the next query for it go upstream, and a browse of the cache names
      nothing while `store_names` is off.

## Features

1. `01-serve-stale.md` - RFC 8767 with four knobs (parity with the reference server): stale TTL
   (default 3 days), stale answer TTL (30s), stale reset TTL, and `stale_max_wait_ms` (the
   race: wait up to 1800 ms for a live answer, then serve stale).
2. `02-prefetch.md` - eligibility (a minimum stored TTL), trigger (the share of the stored
   TTL left), and auto-prefetch from the cache's own popularity sketch. Auto-prefetch is off
   by default and waits on a measurement of how often a hit prefetch comes too late.
3. `03-persistent-cache.md` - periodic snapshots (not shutdown-only, so crashes keep a
   warm cache), TTL and wall-clock adjustment on load, DNSSEC-state handling on
   restore. Review recommended deferring this; we keep it for parity with the reference server but
   snapshot periodically and document the hazards.
4. `04-cache-api.md` - browse the cached names, flush selectively, flush all (API surface
   from the audit of the reference server). The cache is three stores here: the answer cache, the
   tailored answers of EDNS Client Subnet, and the recursive resolver's zone cuts.

## Key design notes

- Serve-stale interacts with RFC 9520 failure caching: a failure entry must not
  block stale serving.
- Snapshot format is versioned, and a reader refuses a version it does not know. A bad
  snapshot is discarded, never trusted.
