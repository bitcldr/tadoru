# The benchmark harness

The scripts that measure how fast this server answers.

**`manual/server/benchmarks.md` is how to run it.** That page has what to install and what to type on each
machine. It also says how to read the block a run prints, and where the numbers go. It is the page an
operator finds, so the commands live there rather than here. This file is the rest: what the fixture
is, and why.

The same page holds the two targets that a run is held against.

## The files

| File             | Holds                                                                   |
| ---------------- | ----------------------------------------------------------------------- |
| `queries.py`     | The four query files and the fixture zone, from a fixed seed           |
| `run.sh`         | `serve` starts both instances, `upstream` the fixture upstream alone, `load` measures and prints a record |
| `lib.sh`         | The functions that the scripts share: the wait for a server, the checks of an answer, the platform line, the readings of the metrics and of a `dnsperf` summary. `run.sh` sources it |
| `side.sh`        | The readings of the server machine for a comparison: `facts`, `idle`, `sample`, `throttle-check` and `check-adapter` |
| `compare.sh`     | The comparison of two servers, part one: the flags, the checks of both machines, the query files with their sums, `facts.md`, the plan and `--dry-run` |
| `side-test.sh`   | A test of `side.sh` on fake /proc and /sys files, which `bench.rs` runs |
| `reference.example.sh` | The template of the adapter of the other server, with six empty functions |
| `profile.sh`     | A flame graph with the load beside it                                   |
| `scrape-test.sh` | A test of how a record reads the dropped-rows counter, which `bench.rs` runs |
| `config/`        | Two templates: the server under test, and the upstream with the answers |

`tadoru/tests/bench.rs` holds all of it to the code. Every fixture file validates through the
configuration reader. One suffix runs through the forward, the zone and the generator. The record
block matches what the reference page documents, and the manual page names every flag an operator
runs.

## Why the sample lists need their headers dropped

By default the three sources read the samples in `crates/blocklist/tests/lists/`, so a run needs no
network. Those samples are truncated to about a thousand rules each and they keep the publisher's
header, which declares two hundred thousand. The count check then refuses the source for being 99
percent short, which is that check doing its job.

So as it copies each list of the samples, `run.sh` drops the comment lines. The declared count goes with
them. `--lists` points at full lists, and the manual page gives the reason to use it. A directory other
than the samples is copied as it is, comment lines and all, so every server of a comparison reads the
same bytes.

## Why it is `flamegraph` and not `cargo flamegraph`

The cargo front end builds and runs a target of its own and takes no `--pid`. Neither of the two takes
a `--duration`. Attached to a running process the profiler records until it is interrupted, so
`profile.sh` sleeps for the window and then sends a signal: `perf` writes its data out on SIGINT, and
`flamegraph` renders it after that.

This file named `cargo flamegraph --pid ... --duration 60` until somebody installed the tool and read
its help.

## The upstream on another machine

`run.sh serve --no-upstream --upstream ADDR:PORT` starts the server under test alone, and its forward
points at `--upstream`. `run.sh upstream --upstream ADDR:PORT` starts the fixture upstream alone, on
the machine that sends the load. It serves its metrics on `--upstream-metrics` (default
`127.0.0.1:9154`), which is where that machine reads the count of the queries that the upstream saw. The
upstream keeps one row in 1,000 of its query log. `--assemble-only` writes the roots and starts nothing,
which is how `tadoru/tests/bench.rs` checks them.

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

The line under the title of a block says how many query log rows the log dropped over the window,
read from `dns_querylog_dropped_total` before and after it. A server that drops rows does less work
per query than one that keeps them, so a rate with a count above zero is not a rate to compare with
one of zero. The line says what a failed scrape, an absent series and a counter that went down (a
restart in the window) leave unknown, and prints no window count in those cases. `scrape-test.sh`
holds that logic, in `dropped_text` of `lib.sh`. `tadoru/tests/bench.rs` runs it, and so can
`bash tools/bench/scrape-test.sh`.

`ci.yml` runs `shellcheck -x` over every script under `tools/bench/`, in the job of the workflow lint.

`dnsperf` reports no latency percentiles. A record carries the average with its minimum and maximum,
and the standard deviation, because those are what the tool gives.
