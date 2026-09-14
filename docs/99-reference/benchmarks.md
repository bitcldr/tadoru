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

## The matcher: a sorted buffer against a hash table

Measured 2026-09-14, on work based on commit `91541fa` with that tree dirty. The numbers come
from `cargo bench -p blocklist`, which is `crates/blocklist/benches/matcher.rs`.

The question is the one `04-blocking-and-first-deploy/01-blocklist-engine.md` left open. Both
structures hold the same encoded names in one buffer. One searches the buffer, and the other
keeps a hash set of the bytes that borrow from it. The set is keyed by the name's bytes and
compares them, so it has no collision problem and allocates nothing per name.

Platform: Apple M5 Pro, 18 cores, macOS 26.6.2, `--release` through `cargo bench`. One
process, one thread, no server running. Three runs, and the medians below. Each case cycles
through 4,096 keys spread across the buffer, so no one search path stays hot, which is why a
hit costs more here than a first, one-key draft of this benchmark reported.

List: Hagezi's `wildcard/pro-onlydomains.txt`, version 2026.0914.0815.27, fetched on the
day. 223,233 lines, 223,220 rules, 13 ignored, 0 unsupported, 0 invalid. The rules are
exactly the 223,220 the publisher's own header declares, and the lines are what `wc -l`
counts.

| Question           | Sorted buffer | Hash table | Table is     |
| ------------------ | ------------- | ---------- | ------------ |
| A miss             | 31.1 ns       | 14.4 ns    | 2.2x faster  |
| An exact hit       | 93.0 ns       | 14.9 ns    | 6.2x faster  |
| A subtree walk     | 211 ns        | 37.2 ns    | 5.7x faster  |
| A whole `decide`   | 371 ns        | not built  | -            |
| Bytes for the set  | 5,159,786     | 9,059,178  | 76% more     |
| Bytes per name     | 23.1          | 40.6       | +17.5        |

The subtree walk is up to four searches, one per ancestor of `img.<name>`, stopping at the
first ancestor found, which is what the matcher does. `A whole decide` is a real
`blocklist::decide` over three sources, checking the exact and subtree sets of each, over a
key mix that is mostly misses. That is the honest per-query number, rather than one set's
search time multiplied by three, which an earlier draft of this record used.

The three runs, as `cargo bench` printed the middle of each estimate:

```
run 1  sorted/miss 31.4  table/miss 14.2  sorted/hit 93.6  table/hit 14.8  sorted/subtree 206.8  table/subtree 37.1  decide 370.8
run 2  sorted/miss 31.1  table/miss 14.5  sorted/hit 94.5  table/hit 14.9  sorted/subtree 216.5  table/subtree 37.2  decide 367.5
run 3  sorted/miss 30.6  table/miss 14.4  sorted/hit 90.9  table/hit 15.0  sorted/subtree 210.6  table/subtree 37.8  decide 374.4
```

**The sorted buffer stays.** The table wins every lookup, and the gap is real: a spread of
hits costs the buffer 93 ns against the table's 15, because a hit walks a cold path down the
buffer. The reason to keep the buffer is that the win does not reach the server and the
memory it costs does.

A whole `decide` over three sources is 371 ns per query, measured. At the phase-04 target of
100,000 queries per second that is 3.7 percent of one core, or 0.46 percent of an eight-core
machine. A table `decide` was not built, so its number is not here, but the per-lookup ratios
put it near a quarter of that. Either way the blocking test is a fraction of a core.

Against that, the table costs 76 percent more memory. The threat-intelligence feed of 2.4
million names costs about 55 megabytes as a buffer and about 97 with a table beside it, and
this server runs on a Raspberry Pi. The table's bytes count one control byte per slot beside
the pointer and length, which is how hashbrown lays a table out.

Two more costs the table carries, and the buffer does not:

- A table is built rather than loaded. The artifact is the buffer
  (`02-atomic-list-compilation.md`), so a start with the table would hash every name again
  before answering anything.
- A refresh pays that a second time, per source.

So the hash table is not built. This record is what says the choice was measured, and a
later feature that needs a faster lookup has the method and the numbers to argue with.