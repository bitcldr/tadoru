# Benchmarks

## The target, defined precisely

"100,000+ requests per second" means: **cached responses over UDP**, measured as a
matrix, not a single number. A vague target cannot fail; this one can.

| Dimension | Values to measure |
|---|---|
| Workload | 100% cache hit; 90/10 hit/miss; blocked-domain responses |
| Packet size | Small (A record, ~64 byte answer); large (DNSSEC-sized, ~1200 byte) |
| Core count | 1, 4, all cores |
| Platform | Reference desktop (Intel i7 class), Raspberry Pi 4/5 |
| Metrics | qps at <1 ms p99; p50/p99/p999 latency; memory RSS |

## Tooling

- Load: [dnsperf](https://github.com/DNS-OARC/dnsperf) with recorded query files.
- Profiling: `cargo flamegraph`, `perf`, tokio-console for async stalls.
- Comparison baselines on identical hardware: the reference server, Unbound.

## Methodology rules

1. Same machine, same kernel settings, documented sysctl values.
2. Warm the cache before measuring cached workloads.
3. Three runs minimum; report median; publish the raw output.
4. Record the git commit hash with every result.

## Results

| Date | Commit | Platform | Workload | qps | p99 | RSS | Notes |
|---|---|---|---|---|---|---|---|
| - | - | - | - | - | - | - | First results land in phase 04 |
