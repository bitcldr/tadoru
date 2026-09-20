# Benchmark Harness

## What

A way to measure how fast this server answers, repeatably, and a place to write the numbers down.

Three parts. A load generator driving real queries from another machine. A profile that says where
the time goes. And a definition of the 100,000 queries per second target that names every number
it depends on, so the claim means something.

## Why

The vision file carries a performance target, and a target without a method is a wish. Two
people measuring one server disagree by a factor of ten. One uses loopback and the other a
switch, or one asks for a single name and the other for a million.

The second reason is regression. Phase 04 adds a blocking test to every request, and phase 05 adds
a resolver. Both are on the path a cached answer takes. Without a number from before, "it feels the
same" is the only report anybody can give.

## Spec

No RFC. The tools are [dnsperf](https://www.dns-oarc.net/tools/dnsperf) for load and
[flamegraph](https://github.com/flamegraph-rs/flamegraph) for profiles.

### Two targets, written so each can be true or false

The first draft had one sentence and no run that measured it, which review found. There are two
numbers, and they are measured separately:

> **The cached target.** 100,000 queries per second, every answer from the cache, over UDP, on 8
> cores, with 512 byte responses. Measured from a second machine on the same 1 gigabit switch, over
> 60 seconds after a 30 second warm-up, with no lost queries.

> **The mixed target.** The rate this server sustains at a 95 percent hit ratio. The 5 percent of
> misses go to one upstream on the same switch, answering from its own cache. This one is recorded
> rather than promised: the number belongs as much to the upstream as to this server.

Every part of the first sentence changes the answer, so every part is in it:

| Part                | Why it changes the number                                                                  |
| ------------------- | ------------------------------------------------------------------------------------------ |
| Cached              | An answer from the cache is a map read. An answer from an upstream is a network round trip |
| UDP                 | A stream transport pays for a connection, and QUIC pays for crypto                         |
| 8 cores             | The UDP path is one worker per core, so the number scales with them                        |
| 512 byte responses  | Bigger answers move more bytes per query, and the network becomes the limit                |
| A second machine    | Loopback skips the driver path, which flatters the result                                  |
| 60 seconds after 30 | A short run measures a cache filling rather than a server serving                          |
| No lost queries     | A run that drops packets is not a faster run                                               |

The platform is part of the claim and not a footnote. A record names the processor and its
clock policy. It names whether the worker threads were pinned, the generator's own
hardware, the network between them, and the build the binary came from. "Eight cores" is
not a platform, which review was right about.

### The load generator, and what makes a run repeatable

`dnsperf` reads a query file and sends at a rate the run controls. Three files, and the shape of the
load is what decides the result:

| File          | Holds                                                                             |
| ------------- | --------------------------------------------------------------------------------- |
| `hot.txt`     | 1000 names, all served from a local zone through the cache, for the cached target |
| `mixed.txt`   | 100,000 names drawn so 5 percent miss, for the mixed target                       |
| `blocked.txt` | 10,000 names from a real blocklist, for the block path                            |

The answers are a fixture rather than whatever the internet says today. `bench/config/`
holds a local zone whose records are 512 bytes of answer. The misses in `mixed.txt` go to
one upstream on the switch, with a fixed TTL. So two runs a month apart compare, which the
first draft had no way to promise.

A run is four steps, and skipping any of them makes a different number:

1. Restart the server, so the cache is empty and the run starts from a known state.
2. Prefill: one pass over the query file at a low rate, so every answer the run needs is cached.
3. Warm up for 30 seconds at the offered rate, and discard it.
4. Measure for 60 seconds.

```bash
# The cached target: a fixed rate, bounded outstanding queries, and per-second output.
dnsperf -s 192.168.1.2 -d hot.txt -c 8 -T 8 -Q 120000 -q 512 -l 90 -S 1

# The mixed load, whose misses reach the upstream on the switch.
dnsperf -s 192.168.1.2 -d mixed.txt -c 8 -T 8 -Q 120000 -q 512 -l 90 -S 1

# The block path, which this phase adds.
dnsperf -s 192.168.1.2 -d blocked.txt -c 8 -T 8 -Q 120000 -q 512 -l 90 -S 1
```

`-Q` offers a rate rather than sending as fast as the server answers, which is what makes latency
mean anything: a saturated run measures queueing. `-q` bounds the queries in flight, so a stall shows
up as lost queries rather than as memory. `-S 1` prints a line a second, and the percentiles come
from `dnsperf`'s own summary at the end of the measured window.

A run also checks that the answers are right. `bench/run.sh` sends one `dig` per query
file before the load and compares the answer against the fixture. A server that reaches
the rate while answering the wrong records has reached nothing. Review was right that
response codes alone do not catch that.

### What a run records

Queries per second is the headline and it is not the whole answer:

| Number                             | Why it is in the record                                        |
| ---------------------------------- | -------------------------------------------------------------- |
| Queries per second                 | The headline                                                   |
| Latency at 50, 95 and 99 percent   | An average hides the slow tail, which is what a person notices |
| Lost queries                       | A run that drops packets is not a faster run                   |
| Response codes seen                | A run answering SERVFAIL quickly is not answering              |
| Memory at the end                  | A number bought with a gigabyte of memory is a different trade |
| Cache hit ratio the server reports | The server's own view, to compare with the intent              |

The machine is part of the record too: the processor, the core count, the memory, the kernel, and
whether both machines were on one switch.

### Where the numbers live

`docs/99-reference/benchmarks.md`, one block per run, with the commit hash. That file already
exists for this purpose and the doc rules already say a benchmark run goes in it
(`AGENTS.md`).

A run against an uncommitted working tree is recorded with the hash it was based on and a note
saying it was dirty. A number with no commit behind it is a number nobody can reproduce.

### The profile

A profile of an idle server shows an idle server, so the load runs while the profile is taken:

```bash
# One terminal: the server under the profiler, stopped by a signal when the load ends.
cargo flamegraph --release --pid $(pidof ariadne) --duration 60

# The other: the load that gives it something to do.
dnsperf -s 192.168.1.2 -d hot.txt -c 8 -T 8 -Q 120000 -q 512 -l 60
```

`--duration` is the stop condition, and it matches the measured window rather than the whole run.
Review found the first draft's command able to profile a server answering nothing.

Linux with `perf` is the reference platform, because that is where this server runs. On
macOS the tool is `xctrace` behind the same front end. It gives a different picture of the
same code, so a profile taken there goes in the record with its platform named.

The profile is a tool rather than a number. Nothing is recorded from it except a sentence about what
it showed. A flame graph is an image, and a repository is not the place for a hundred of them.

### What this measures about phase 04

Three questions this phase's own work has to answer, and these runs are how:

- **Does the blocking test cost anything?** A run with blocking off and a run with three sources
  loaded, on the same query file. The difference is the cost of the test, per query.
- **Is the sorted buffer the right matcher?** `01-blocklist-engine.md` leaves that open, with a
  hash table over the same arena as the alternative. This is where the two are measured against a
  real list rather than argued about.
- **What does a group cost?** One group with one source against one group with five, which is what
  says whether "one search per source" needs the compact index that file mentions.

The first and third are `dnsperf` runs. The second is a `criterion` benchmark in the `blocklist`
crate, because it is a question about a data structure rather than about a server.

That second one cannot wait for this feature. `01-blocklist-engine.md` says the matcher choice is a
plan until a measurement settles it, and feature 01 is where the matcher is written. So the criterion
benchmark belongs to feature 01's tasks, and this file is where its method and its record live.
Review found the ordering, and the tasks below reflect it.

### What is not a benchmark

A number from a run on the same machine as the server, unless it is labeled that way. A number
from a run of ten seconds. A number with lost queries in it. And a number from a build without
`--release`, which is the mistake that makes this server look 20 times slower than it is.

Each of those is written here because each of them was somebody's benchmark once.

## Design

A directory of scripts, and one change inside a crate.

| File                        | Holds                                                         |
| --------------------------- | ------------------------------------------------------------- |
| `bench/queries.py`          | Builds the three query files from a name list and a hit ratio |
| `bench/run.sh`              | Runs the three loads and prints one block for the record      |
| `bench/config/`             | A configuration for the runs: three sources, two groups       |
| `crates/blocklist/benches/` | The `criterion` benchmark for the matcher                     |

`bench/run.sh` prints the block in the shape `docs/99-reference/benchmarks.md` already uses.
Recording a run is then a copy rather than a formatting job.

The `criterion` benchmark is in the crate it measures, which is where `cargo bench` looks. That
changes `crates/blocklist/Cargo.toml`: a development dependency and a `[[bench]]` section, with
`harness = false`. The first draft said nothing in the crates changes, which review corrected.

It builds both matchers from one real list and reports the lookup cost of each, for a hit and for a
miss. The miss is the case that matters: a name nobody blocked is the common case, and it is the one
a hash table and a binary search disagree about.

## Tasks

- [ ] `bench/queries.py`, building `hot.txt`, `mixed.txt` and `blocked.txt` against the fixture, with
      a stated hit ratio.
- [ ] `bench/config/`, a configuration with a local zone of 512 byte answers, three real sources and
      two groups.
- [ ] `bench/run.sh`: the four steps, the three loads, the correctness check with `dig`, and a record
      block on standard output.
- [ ] The record block naming the processor, the clock policy, the thread pinning, the generator, the
      network and the build.
- [ ] The two targets in `docs/99-reference/benchmarks.md`, replacing any bare "100k qps" claim
      wherever one is written.
- [ ] The first numbers in that file, with the commit, for all three loads.
- [ ] The `criterion` benchmark for the matcher, in `01-blocklist-engine.md`'s tasks rather than here,
      with the manifest change it needs. This file holds its method.
- [ ] The profile recipe, with the load beside it and a duration that matches the measured window.
- [ ] Measure the zone lookup, and decide whether to index it. `Zones::covering_in` walks the whole
      set, which is 103 built-in zones plus an operator's own, and one query walks it two to four
      times. A map from an apex to its zone, probed against the suffixes of the query name, walks the
      name rather than the set. The reverse load is the one that shows it, because a reverse name
      has more labels than a forward one. `11-first-deploy-safety.md` records why this waits for a
      number.

## Testing

A tool like this is tested by being used, and three things are worth asserting anyway:

- **The query files match their intent.** A generated `mixed.txt` gives the hit ratio it claims,
  measured from the server's own cache statistics after a run.
- **The record block parses.** `bench/run.sh` output goes into `benchmarks.md` with no editing,
  which a test asserts by comparing against the shape already in that file.
- **The matcher benchmark runs in CI without asserting a number.** `cargo bench --no-run` builds
  it, so a change that breaks the benchmark is caught without making a timing test flaky.

The runs themselves are not in CI. A shared runner's numbers say more about the runner
than about this server. A benchmark that fails for that reason is one people learn to
ignore.

## References

- `01-blocklist-engine.md` - the matcher question these runs settle.
- `06-client-groups.md` - the per-source search cost this measures.
- `13-packaging-basics.md` - the static build this decides for or against.
- `docs/99-reference/benchmarks.md` - where the numbers go.
- `01-wire-format-and-transports/09-observability-skeleton.md` - the metrics a run reads from the
  server's own side.
- [dnsperf](https://www.dns-oarc.net/tools/dnsperf) and
  [flamegraph](https://github.com/flamegraph-rs/flamegraph) - the two tools.
