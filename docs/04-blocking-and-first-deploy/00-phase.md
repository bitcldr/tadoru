# Phase 04: Blocking, Local Records, First Homelab Deploy

## Goal

Ariadne replaces a common blocker: ad and malware blocking from blocklist URLs plus local name
records, deployed for real in the homelab with basic packaging and a benchmark
baseline.

## Exit criteria

- Blocklists download, parse, and refresh on an interval; ads are blocked on the LAN.
- `nas.home.arpa` and friends resolve from a local zone.
- Docker image and systemd unit exist; binary drops privileges after binding port 53.
- Benchmark harness runs and the first numbers are recorded in
  `docs/99-reference/benchmarks.md`.
- Ariadne is the primary DNS server for the homelab.

## Features

1. `01-blocklist-engine.md` - URL fetch, hosts/domain-list parsing, compressed
   in-memory set, update interval, manual allow/block zones with import/export/flush.
2. `02-blocking-responses.md` - response modes: 0.0.0.0 (default), NXDOMAIN, custom
   address; blocking answer TTL; TXT blocking report; bypass list by client IP;
   temporary disable with auto re-enable timer.
3. `03-cname-cloaking.md` - block domains whose CNAME chain resolves to a blocked name.
4. `04-local-zone-lite.md` - a minimal but honest authoritative core: AA bit, SOA,
   NXDOMAIN semantics, CNAME handling. Explicitly zone data, not policy rewrites, so
   phase 09 extends it instead of replacing it (external review finding).
5. `05-packaging-basics.md` - Dockerfile (multi-arch: amd64, arm64), systemd unit,
   privilege dropping, /health endpoint, one-line install script draft.
6. `06-benchmark-harness.md` - dnsperf-based workload, flamegraph workflow, the 100k
   qps target defined as: cached UDP responses by packet size, core count, hit ratio,
   platform.

## Key design notes

- This is the first deployment milestone, so crash-safety and packaging belong here,
  not in phase 16 (review finding).
- Local-zone-lite is the seed of the phase 09 zone engine. Its lookup semantics must be
  correct from the start even though its feature set is tiny.
