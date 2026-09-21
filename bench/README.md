# The benchmark harness

Measure how fast this server answers, repeatably. `docs/99-reference/benchmarks.md` holds the two
targets and every number a run records. `docs/04-blocking-and-first-deploy/14-benchmark-harness.md`
holds the reasoning.

## What you need

- `dnsperf`. On Debian, `apt install dnsperf`. On macOS, `brew install dnsperf`.
- `dig`, for the correctness check.
- `python3`, for the query files.
- `cargo build --release`, because a debug build makes this server look 20 times slower.
- Two machines on one switch. One machine works and it is not the target, for the reason below.

## A run

The harness has two sides, because a run that meets the target uses two machines.

On the machine that serves:

```bash
./bench/run.sh serve --listen 192.168.1.2:5300 --generator 192.168.1.3
```

It writes the query files, assembles two config roots under `$TMPDIR/ariadne-bench`, and
starts two instances. The second one is the fixture upstream, which holds the zone with the answers.
Ctrl-C stops both.

On the machine that loads:

```bash
./bench/run.sh load --server 192.168.1.2:5300 --generator 192.168.1.3
```

Pass the same `--generator` to both sides. The serving side puts that address in a client entry,
which is what decides the group. The loading side binds it, so the queries come from it.

It prefills the cache from `hot.txt`, warms up for 30 seconds, measures for 60, and prints one record
block per load. Copy each block into `docs/99-reference/benchmarks.md`.

Two lines of a block cannot come from the loading side. The server's own platform is printed by
`serve`, so copy it from there. The cache hit ratio is read from the server's metrics endpoint. A run
from a second machine needs `metrics_listen` set to an address that machine reaches. Pass
`--metrics URL` where it is not port 9153 on the server's own host.

One machine runs both sides, and what it prints is not a number for the record:

```bash
./bench/run.sh load --local
```

Every block from `--local` says it is not the target. The generator and the server share the cores,
and loopback skips the driver path.

## The three loads

| Load      | Asks for                                        | Says                              |
| --------- | ----------------------------------------------- | --------------------------------- |
| `hot`     | 1,000 names, every answer from the cache        | The cached target                 |
| `mixed`   | 100,000 names, 95 percent from the cache       | The rate at a real hit ratio      |
| `blocked` | 10,000 names from a real blocklist             | What the block path costs         |

`--loads "hot mixed"` runs a subset.

## The three comparisons this phase needs

**What the blocking test costs.** Two runs of one load, one with the sources and one without:

```bash
./bench/run.sh serve --listen 192.168.1.2:5300 --generator 192.168.1.3
./bench/run.sh serve --listen 192.168.1.2:5300 --generator 192.168.1.3 --no-blocking
```

**What a group costs.** Two runs, with the generator in a group of one source and a group of all:

```bash
./bench/run.sh serve --generator 192.168.1.3 --group one
./bench/run.sh serve --generator 192.168.1.3 --group five
```

`--group none` turns blocking off for that group alone, which is the floor the other two measure
against.

**Which matcher is right.** That one is `cargo bench -p blocklist`, because it is a question about a
data structure rather than about a server. Its answer is already in
`docs/99-reference/benchmarks.md`.

## The blocklists

By default the three sources read the samples in `crates/blocklist/tests/lists/`, so a run needs no
network. Those samples are truncated to about a thousand rules each, and a real list is two hundred
thousand. A list size changes what the blocking test costs, so a number for the record uses full
lists:

```bash
./bench/run.sh serve --lists /path/to/full/lists --generator 192.168.1.3
```

The directory needs `hagezi-pro.txt`, `oisd-domainswild2.txt` and `adguard-dns.txt`.

`run.sh` drops the comment lines out of each list as it copies it. A publisher declares its entry
count in a header, and the count check refuses a truncated sample for being 99 percent short.

## A profile

A profile of an idle server shows an idle server, so this drives the load itself:

```bash
./bench/run.sh serve &
./bench/profile.sh --server 127.0.0.1:5300 --duration 60
```

It is `flamegraph` rather than `cargo flamegraph`. The cargo front end builds and runs a target of
its own and takes no `--pid`, and neither of them takes a `--duration`. Attached to a running process
the profiler records until it is interrupted, so `profile.sh` sleeps for the window and then sends a
signal.

Linux with `perf` is the reference platform, and it needs `kernel.perf_event_paranoid` below 2. On
macOS the tool underneath is dtrace and it needs root. It gives a different picture of the same code,
so name the platform beside whatever the profile showed.

Nothing from a profile goes in the record except a sentence about what it showed. A repository is not
the place for a hundred images.

## What the fixture is

`config/under-test/` and `config/upstream/` are templates. `run.sh` copies them, because a server
writes its own config root.

The whole fixture lives under `bench.example`. That name is reserved and resolves nowhere, so a
forward for it cannot reach the real DNS by accident. It is also not one of the names this server
serves itself. A query for one of those never leaves the server, so nothing gets cached and nothing
gets measured.

Every answer is a TXT record sized so the response is 512 bytes, with the EDNS record counted.
`run.sh` measures a real answer with `dig` and puts that number in the record. So a change to the
message layout shows up rather than being assumed away.

The hit ratio is a property of the fixture rather than of the run order. A name in `mixed.txt` that
has to stay a miss carries a TTL of 0, and this server caches nothing with a zero TTL. So the ratio
holds however many times the load cycles the file. The hot names keep the fixture TTL of an hour, and
one prefill pass caches all of them.

`dnsperf` reports no latency percentiles. A record carries the average with its minimum and maximum,
and the standard deviation, because those are what the tool gives.
