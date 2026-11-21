# Benchmark Harness

Tracked in [#45](https://github.com/bitcldr/tadoru/issues/45).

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
2. Prefill: one pass over `hot.txt` at a low rate, so every answer that has to be cached is cached.
3. Warm up for 30 seconds at the offered rate, and discard it.
4. Measure for 60 seconds.

Step 2 is `hot.txt` for every load, and not the file being measured. This file said "one pass over
the query file" until the harness was written, and that is wrong for the mixed load: a pass over
`mixed.txt` caches the names that are supposed to miss, and the measured window then reports 100
percent hits whatever the file says. The warm-up finishes the job, because 30 seconds at the
offered rate cycles a 100,000 line file many times over.

So the fixture carries the ratio rather than the run order. A name that has to stay a miss gets a
TTL of 0. RFC 2181 section 8 makes that "use once", and this server stores nothing for it
(`crates/cache/src/lib.rs`). Every query for one is a miss, however often the load asks. A hot name
keeps the fixture TTL of an hour. The ratio is then a property of the file, and no amount of cycling
moves it.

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
up as lost queries rather than as memory. `-S 1` prints a line a second, and the summary at the end
of the measured window is where the numbers come from.

Not the percentiles, though. This file asked for a 50th, a 95th and a 99th, and `dnsperf` reports
none of them. It gives an average with a minimum and a maximum, and a standard deviation. So that is
what a record carries, and a tail number needs a different tool. `-e` is on every pass, because an
answer to a query without EDNS is 11 bytes smaller than the fixture is sized for.

A run also checks that the answers are right. `bench/run.sh` sends one `dig` per query
file before the load and compares the answer against the fixture. A server that reaches
the rate while answering the wrong records has reached nothing. Review was right that
response codes alone do not catch that.

### What a run records

Queries per second is the headline and it is not the whole answer:

| Number                             | Why it is in the record                                        |
| ---------------------------------- | -------------------------------------------------------------- |
| Queries per second                 | The headline                                                   |
| Queries completed, and lost        | A run that drops packets is not a faster run                   |
| Latency average, with its range    | An average alone hides the slow answers, so the range is here  |
| Latency standard deviation         | How wide that spread is                                        |
| Response codes seen                | A run answering SERVFAIL quickly is not answering              |
| Average packet size                | Holds the run to the answer size the target names              |
| Memory at the end                  | A number bought with a gigabyte of memory is a different trade |
| Cache hit ratio the server reports | The server's own view, to compare with the intent              |

The hit ratio is the difference across the measured window rather than the counter's own total. A
total includes the prefill, which is every miss there is, so it reports a ratio the window never
had.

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
# The load, and the profiler attached to the running server, both for one window.
dnsperf -s 192.168.1.2 -d hot.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -e &
flamegraph --pid "$(cat /tmp/tadoru-bench/under-test.pid)" --output flamegraph.svg &
sleep 60 && kill -INT %2
```

`bench/profile.sh` is that, with the pid found for you. It is `flamegraph` rather than `cargo
flamegraph`: the cargo front end builds and runs a target of its own and takes no `--pid`, and
neither of the two takes a `--duration`. This file named `cargo flamegraph --pid ... --duration 60`
until somebody installed the tool and read its help. Attached to a running process the profiler
records until it is interrupted, so the window is a sleep and a signal. `perf` writes its data out on
SIGINT and `flamegraph` renders it after that.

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

| File                         | Holds                                                         |
| ---------------------------- | ------------------------------------------------------------- |
| `bench/queries.py`           | Builds the three query files and the fixture zone             |
| `bench/run.sh`               | Serves a run, or drives one, and prints a block per load      |
| `bench/profile.sh`           | A flame graph with the load beside it                          |
| `bench/config/under-test/`   | The server being measured: three sources, three groups        |
| `bench/config/upstream/`     | The fixture upstream, which holds the zone with the answers   |
| `bench/README.md`            | What to install, what to run, and the three comparisons       |
| `tadoru/tests/bench.rs`     | What the fixture and the record block must be true of         |
| `.github/workflows/scheduled.yml`| One tiny run each Sunday, so the load side is not shipped unrun |
| `crates/blocklist/benches/`  | The `criterion` benchmark for the matcher                     |
| `crates/zone/benches/`       | The `criterion` benchmark for the zone lookup                 |

`bench/run.sh` prints the block in the shape `docs/99-reference/benchmarks.md` already uses.
Recording a run is then a copy rather than a formatting job.

Four things are not what this file first wrote, and each came from running it.

There are two configuration roots rather than one. The cached target says every answer comes from
the cache. A zone this server holds itself is not a cache read. So the answers live in a second
instance, the upstream, and the server under test forwards to it. After the prefill pass every
answer the run needs is in the cache of the server being measured, which is what the target asks
for. The upstream can share the machine for the cached run, because it answers nothing during the
measured window. For the mixed run it belongs on a third machine: 5 percent of 100,000 queries a
second is 5,000 reaching it.

`run.sh` has two sides. A run is two machines, so one script that does everything cannot exist.
`serve` assembles the roots and starts both instances, and `load` prefills, measures and prints.
`load --local` does both on one machine and marks every block, because that number is not the
target. Both sides build the query files from the same fixed seed, so nothing is copied between the
machines.

The fixture lives under `bench.example`. A name this server serves itself never leaves it, so
nothing is cached and nothing is measured. `test`, `invalid`, `localhost`, `home.arpa`, `local` and
`onion` are all served here (`11-first-deploy-safety.md`), which rules out the obvious choice. A
reserved name that resolves nowhere leaves the forward unable to reach the real DNS by accident.
The forward is `dnssec = "insecure"`. A zone with no chain to the root is bogus to a validating
resolver, and a run of SERVFAIL measures nothing.

The answer size counts the EDNS record. A first fixture aimed at 512 bytes. Then `dig` measured
523. Both `dnsperf -e` and `dig` send EDNS, so a response carries an OPT record of 11 bytes.
`queries.py` subtracts it. `run.sh` puts the measured size in the record rather than the intended
one.

One more thing the samples forced. The lists in `crates/blocklist/tests/lists/` are truncated to
about a thousand rules each and they keep the publisher's header, which declares two hundred
thousand. The count check then refuses the source for being 99 percent short, which is the check
doing its job. So `run.sh` drops the comment lines as it copies each list, and `--lists` points at
full lists for a number that goes in the record.

The `criterion` benchmark is in the crate it measures, which is where `cargo bench` looks. That
changes `crates/blocklist/Cargo.toml`: a development dependency and a `[[bench]]` section, with
`harness = false`. The first draft said nothing in the crates changes, which review corrected.

It builds both matchers from one real list and reports the lookup cost of each, for a hit and for a
miss. The miss is the case that matters: a name nobody blocked is the common case, and it is the one
a hash table and a binary search disagree about.

## Tasks

- [x] `bench/queries.py`, building the three query files against the fixture. The hit ratio is an
      argument, and `--self-test` holds the output to it. It writes the fixture zone too, because
      the names asked for have to be the names answered.
- [x] `bench/config/`, a configuration with a zone of 512 byte answers, three real sources and three
      groups. It is two roots rather than one, and the Design section says why.
- [x] `bench/run.sh`: the four steps, the three loads, the correctness check with `dig`, and a record
      block on standard output. Two subcommands, because a run is two machines.
- [x] The record block naming the processor, the clock policy, the thread pinning, the generator, the
      network and the build. The clock policy comes from `scaling_governor` on Linux. On any other
      platform the block says it is not readable, rather than leaving it out.
- [x] The two targets in `docs/99-reference/benchmarks.md`, replacing any bare "100k qps" claim
      wherever one is written. The matrix that stood there is gone: it named dimensions to measure
      rather than a number that can be false.
- [x] `manual/benchmarks.md`, so whoever has the hardware can run this without reading a design file.
      It holds what to install, what to type on each machine, and how to read
      the block. It also holds the four ways a run is wrong, and a table for the numbers.
      `tadoru/tests/bench.rs` holds it to `bench/run.sh`. A flag an operator runs, and a row of the
      record block, each fail the build without a page entry. `bench/README.md` lost the commands to it and keeps the fixture's own reasoning, because
      two copies of one command drift.
- [ ] The first numbers, with the commit, for all three loads. It needs the hardware
      the targets name: two machines on one switch, eight cores, and `dnsperf`. Everything else in
      this feature is written and exercised. This one cannot come from a laptop. A number from one
      machine is not the target, and a number from a shared runner is worse. A single-machine pass
      landed 2026-09-26 on commit `d92110c`, recorded in `docs/99-reference/benchmarks.md`. A
      two-machine attempt the same day found a real bug: `metric()` let a failed curl kill the whole
      script under `set -euo pipefail` once a second machine's metrics were unreachable. That bug is
      fixed. A two-machine run then landed the same day: two Proxmox VMs, eight cores, three runs a
      load. The network was the host's internal switch rather than a physical wired one. It clears
      the 100,000 target by close to 20,000, recorded in `docs/99-reference/benchmarks.md`. A third
      run the same day used a wired laptop as the generator, against the same eight-core VM, three
      runs a load. It cleared 100,000 every time, with loss under 0.05 percent. That is the target
      this task names, except the generator is the laptop this task's own wording rules out. Left open
      because the network was virtual, not the wired one the target names.
- [x] The `criterion` benchmark for the matcher, in `01-blocklist-engine.md`'s tasks rather than here,
      with the manifest change it needs. This file holds its method. It landed with feature 01, and
      its record is in `docs/99-reference/benchmarks.md`.
- [x] The profile recipe, with the load beside it and a duration that matches the measured window.
      `bench/profile.sh` drives the load itself, so it cannot profile a server answering nothing.
- [x] Measure the zone lookup, and decide whether to index it. `crates/zone/benches/covering.rs` is
      the measurement, and `docs/99-reference/benchmarks.md` holds it with the decision, which is to
      index it. It is a `criterion` benchmark rather than a `dnsperf` run, because it is a question
      about a data structure. The reverse load did show it, and this file had the reason
      backwards. A reverse name is long, so the walk pays for its labels 103 times over. The map pays
      once. A plain query costs 616 ns of zone lookup by walking, and 83 ns by the map. The first of
      those is 1.7 times the whole blocking test. Writing the code is `11-first-deploy-safety.md`'s
      open task, with the trap named there.
      Two claims in an earlier version of this were wrong, and review found both. A permitted query
      routes once rather than twice. And 103 served zones is a default rather than a floor.

## Testing

A tool like this is tested by being used, and `tadoru/tests/bench.rs` asserts what use alone does
not catch:

- The query files match their intent. `bench/queries.py --self-test` holds `mixed.txt` to the ratio
  it claims. The test runs that rather than counting the ratio again. A second implementation of it
  is the thing that drifts. It also asserts that a ratio of 1.5 is refused, or the self-test is
  decoration.
- The record block and the record agree. The row labels `run.sh` prints and the labels
  `benchmarks.md` documents are compared as two lists, in order. A number added on one side cannot
  go missing on the other.
- Every fixture file validates, through `tadoru config validate`. A setting renamed in
  `crates/config/` leaves the fixture refused. A failed run on the day somebody wanted a number is a
  bad place to find that out.
- One suffix runs through the whole fixture. The forward, the upstream's zone and `queries.py` all
  name `bench.example`, and the forward is `insecure`. A change to one of the three gives a run that
  reaches the real DNS, or one that reaches an upstream holding nothing. Neither number is this
  server's.
- The two instances listen on different ports, and the forward points at the upstream rather than at
  the server itself. The configuration reader refuses a forward that points at this node, so that
  mistake is a refused revision at the worst moment.
- The matcher benchmark builds in CI and runs no timing. `cargo bench --workspace --no-run` is in
  `ci.yml`, so a benchmark that stops compiling is caught without a timing test that measures the
  runner.
- The load side runs each Sunday in the job `harness` of `scheduled.yml`, and by hand through its `bench` or
  `all` suite. The runner has `dnsperf` from its setup. The job does a three second run of all three loads on
  one machine. Then it asserts every row of the record block came out with something in it. Nothing else can catch a `dnsperf` flag that does not exist, or a parser that pulls `rcvd:` out
  of a line where a number belongs. Both of those were in the first version of this harness.
- The mixed load really misses. The same job reads the hit ratio out of the mixed block and refuses
  a run that reports more than 99.5 percent. A 95 percent fixture reporting 100 means the prefill or
  the warm-up cached the names that had to miss. That is the defect the TTL of 0 exists to prevent.
  It keeps no number from that run, because a rate from a shared runner is a rate of the runner.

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
