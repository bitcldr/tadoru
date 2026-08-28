# Phase 06: Advanced Cache

## Goal

The cache survives restarts warm and hides upstream failures from clients.

## Exit criteria

- Upstream outage: clients keep getting answers (stale) for the configured window.
- Restart: cache reloads from snapshot with TTLs adjusted for wall-clock time passed.
- Popular names refresh before expiry (prefetch) without client-visible latency.

## Features

1. `01-serve-stale.md` - RFC 8767 with four knobs (parity with the reference server): stale TTL
   (default 3 days), stale answer TTL (30s), stale reset TTL, and max-wait-time (the
   race: wait up to 1800 ms for a live answer, then serve stale).
2. `02-prefetch.md` - eligibility (minimum initial TTL), trigger (remaining TTL),
   auto-prefetch from query stats sampling.
3. `03-persistent-cache.md` - periodic snapshots (not shutdown-only, so crashes keep a
   warm cache), TTL and wall-clock adjustment on load, DNSSEC-state handling on
   restore. Review recommended deferring this; we keep it for parity with the reference server but
   snapshot periodically and document the hazards.
4. `04-cache-api.md` - browse cached zones, flush selectively, flush all (API surface
   from the audit of the reference server).

## Key design notes

- Serve-stale interacts with RFC 9520 failure caching: a failure entry must not
  block stale serving.
- Snapshot format is versioned and forward-compatible; a bad snapshot is discarded,
  never trusted.
