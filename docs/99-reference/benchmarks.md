# Benchmarks

## The two targets

Two numbers, measured separately, and each one written so it can be true or false. A target
without a method is a wish, and two people measuring one server disagree by a factor of ten.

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

A third load is measured beside them and promises nothing: the block path, over 10,000 names from a
real blocklist. It is here because phase 04 put a blocking test on the path of every request.

## What is not a benchmark

A number from a run on the same machine as the server, unless it is labeled that way. A number from
a run of ten seconds. A number with lost queries in it. And a number from a build without
`--release`, which is the mistake that makes this server look 20 times slower than it is.

Each of those is written here because each of them was somebody's benchmark once.

## Tooling

- Load: [dnsperf](https://github.com/DNS-OARC/dnsperf), driven by `bench/run.sh`.
- The query files and the fixture zone: `bench/queries.py`, from a fixed seed.
- Profiling: `bench/profile.sh`, which is `cargo flamegraph` with the load beside it.
- Comparison baselines on identical hardware: the reference server, Unbound.

`bench/run.sh` has two sides, because a real run is two machines. `serve` assembles the two
configuration roots and starts both instances. `load` prefills, warms up, measures, and prints one
record block per load. `load --local` does both on one machine and marks every block it prints,
because that number is not the target.

## Methodology rules

1. Same machine, same kernel settings, documented sysctl values.
2. Warm the cache before measuring cached workloads.
3. Three runs minimum; report median; publish the raw output.
4. Record the git commit hash with every result.
5. Check the answers before the rate. A server that reaches the rate while answering the wrong
   records has reached nothing, and a response code alone does not catch that.

## Results

One block per run, in the shape `bench/run.sh` prints. Recording a run is a copy rather than a
formatting job, and `ariadne/tests/bench.rs` holds the script and this shape to each other.

Each block opens with a heading naming the date and the load. Then the commit, and whether that
tree was dirty. Then the platform, the generator, the network, the build and the offered rate. Then
a table of these numbers, in this order:

| Number                             | Why it is in the record                                        |
| ---------------------------------- | -------------------------------------------------------------- |
| Queries per second                 | The headline                                                   |
| Queries completed                  | The count the rate is of                                       |
| Queries lost                       | A run that drops packets is not a faster run                   |
| Latency average, with its range    | An average alone hides the slow answers, so the range is here  |
| Latency standard deviation         | How wide that spread is                                        |
| Response codes seen                | A run answering SERVFAIL quickly is not answering              |
| Average packet size                | Holds the run to the answer size the target names              |
| Memory at the end                  | A number bought with a gigabyte of memory is a different trade |
| Cache entries at the end           | What the ratio below is over                                   |
| Cache hit ratio the server reports | The server's own view, to compare with the intent              |

Then the raw `dnsperf` output, in a fenced block.

There is no 50th or 99th percentile in that list, and the reason is the tool. `dnsperf` reports an
average with a minimum and a maximum, and a standard deviation. It reports no percentiles at all. An
earlier version of this page asked for a 50th and a 99th, which nothing here produces, so the record
would have carried two empty cells for ever. A tail number needs another tool, and the range plus
the deviation is what this one gives.

**No run is recorded yet.** The scripts are written, and the serving side is run: it starts both
instances, answers a 512 byte query, reaches the upstream for a miss, and blocks a name from a real
list. The loading side is unrun, because `dnsperf` was not installed on the machine that wrote it.
So every `dnsperf` call and every line that reads its output waits for the first real run. That run
needs two machines on one switch, eight cores, and that tool.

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