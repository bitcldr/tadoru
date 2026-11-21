# Benchmarks

## The two targets

Two numbers, measured separately, and each one written so it can be true or
false. A target without a method is a wish, and two people measuring one server
disagree by a factor of ten.

> **The cached target.** 100,000 queries per second, every answer from the
> cache, over UDP, on 8 cores, with 512 byte responses. Measured from a second
> machine on the same 1 gigabit switch, over 60 seconds after a 30 second
> warm-up, with no lost queries.

> **The mixed target.** The rate this server sustains at a 95 percent hit ratio.
> The 5 percent of misses go to one upstream on the same switch, answering from
> its own cache. This one is recorded rather than promised: the number belongs
> as much to the upstream as to this server.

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

A third load is measured beside them and promises nothing: the block path, over
10,000 names from a real blocklist. It is here because phase 04 put a blocking
test on the path of every request.

## What is not a benchmark

A number from a run on the same machine as the server, unless it is labeled that
way. A number from a run of ten seconds. A number with lost queries in it. And a
number from a build without `--release`, which is the mistake that makes this
server look 20 times slower than it is.

Each of those is written here because each of them was somebody's benchmark
once.

## Tooling

- Load: [dnsperf](https://github.com/DNS-OARC/dnsperf), driven by
  `bench/run.sh`.
- The query files and the fixture zone: `bench/queries.py`, from a fixed seed.
- Profiling: `bench/profile.sh`, which is `cargo flamegraph` with the load
  beside it.
- Comparison baselines on identical hardware: the reference server, Unbound.

`bench/run.sh` has two sides, because a real run is two machines. `serve`
assembles the two configuration roots and starts both instances. `load`
prefills, warms up, measures, and prints one record block per load.
`load --local` does both on one machine and marks every block it prints, because
that number is not the target.

## Methodology rules

1. Same machine, same kernel settings, documented sysctl values.
2. Warm the cache before measuring cached workloads.
3. Three runs minimum; report median; publish the raw output.
4. Record the git commit hash with every result.
5. Check the answers before the rate. A server that reaches the rate while
   answering the wrong records has reached nothing, and a response code alone
   does not catch that.

## Results

One block per run, in the shape `bench/run.sh` prints. Recording a run is a copy
rather than a formatting job, and `tadoru/tests/bench.rs` holds the script and
this shape to each other.

Each block opens with a heading naming the date and the load. Then the commit,
and whether that tree was dirty. Then the platform, the generator, the network,
the build and the offered rate. Then a table of these numbers, in this order:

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

There is no 50th or 99th percentile in that list, and the reason is the tool.
`dnsperf` reports an average with a minimum and a maximum, and a standard
deviation. It reports no percentiles at all. An earlier version of this page
asked for a 50th and a 99th, which nothing here produces, so the record would
have carried two empty cells for ever. A tail number needs another tool, and the
range plus the deviation is what this one gives.

The first `dnsperf` run landed on `./bench/run.sh load --local`, so it is not
the target. One machine ran both sides. The generator and the server competed
for the same cores instead of one side driving the other over a switch. It is
also one pass, not the three runs and a median the rule above asks for. So it
is a single data point, not a result. The three blocks below are that one
pass, and the real one, on two machines and three times over, still needs
doing.

### 2026-09-26, the hot load

Measured on work based on commit `d92110c`. **Not the target.** The generator
and the server shared one machine, so loopback skipped the driver path and the
two competed for cores.

Server platform: Apple M1 Pro, 10 cores, clock policy not readable, Darwin
27.0.0, which is also the generator's. Generator: 127.0.0.1, which is Apple M1
Pro, 10 cores, clock policy not readable, Darwin 27.0.0. Network: loopback, one
machine. Build: `--release`. Worker threads: not pinned. Offered rate: 120000
queries a second, 512 outstanding, 8 clients over 8 threads. Answer size
measured with `dig`: 512 bytes. Blocked check: not checked.

| Number                             | Value                                             |
| ---------------------------------- | ------------------------------------------------- |
| Queries per second                 | 49994.665955                                      |
| Queries completed                  | 3000217 (100.00%)                                 |
| Queries lost                       | 0 (0.00%)                                         |
| Latency average, with its range    | 0.010218 (min 0.000232, max 0.022752)             |
| Latency standard deviation         | 0.000949                                          |
| Response codes seen                | NOERROR 3000217 (100.00%)                         |
| Average packet size                | request 49, response 512                          |
| Memory at the end                  | 39 MB                                             |
| Cache entries at the end           | 1000                                              |
| Cache hit ratio the server reports | 100.0% over the window, 3000217 hits and 0 misses |

Raw output:

```
DNS Performance Testing Tool
Version 2.16.0

[Status] Command line: dnsperf -s 127.0.0.1 -p 5300 -d /var/folders/k1/x2543lgd5td6n78ccqqd9www0000gn/T//tadoru-bench/hot.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 127.0.0.1
[Status] Sending queries (to 127.0.0.1:5300)
[Status] Started at: Fri Sep 25 23:05:26 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         3000217
  Queries completed:    3000217 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 3000217 (100.00%)
  Average packet size:  request 49, response 512
  Run time (s):         60.010742
  Queries per second:   49994.665955

  Average Latency (s):  0.010218 (min 0.000232, max 0.022752)
  Latency StdDev (s):   0.000949
```

### 2026-09-26, the mixed load

Measured on work based on commit `d92110c`. **Not the target.** The generator
and the server shared one machine, so loopback skipped the driver path and the
two competed for cores.

Server platform: Apple M1 Pro, 10 cores, clock policy not readable, Darwin
27.0.0, which is also the generator's. Generator: 127.0.0.1, which is Apple M1
Pro, 10 cores, clock policy not readable, Darwin 27.0.0. Network: loopback, one
machine. Build: `--release`. Worker threads: not pinned. Offered rate: 120000
queries a second, 512 outstanding, 8 clients over 8 threads. Answer size
measured with `dig`: 512 bytes. Blocked check: not checked.

| Number                             | Value                                                 |
| ---------------------------------- | ----------------------------------------------------- |
| Queries per second                 | 53959.202336                                          |
| Queries completed                  | 3238047 (100.00%)                                     |
| Queries lost                       | 0 (0.00%)                                             |
| Latency average, with its range    | 0.009461 (min 0.000233, max 0.026748)                 |
| Latency standard deviation         | 0.001550                                              |
| Response codes seen                | NOERROR 3238047 (100.00%)                             |
| Average packet size                | request 49, response 512                              |
| Memory at the end                  | 42 MB                                                 |
| Cache entries at the end           | 1000                                                  |
| Cache hit ratio the server reports | 95.0% over the window, 3076138 hits and 161909 misses |

Raw output:

```
DNS Performance Testing Tool
Version 2.16.0

[Status] Command line: dnsperf -s 127.0.0.1 -p 5300 -d /var/folders/k1/x2543lgd5td6n78ccqqd9www0000gn/T//tadoru-bench/mixed.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 127.0.0.1
[Status] Sending queries (to 127.0.0.1:5300)
[Status] Started at: Fri Sep 25 23:06:57 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         3238047
  Queries completed:    3238047 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 3238047 (100.00%)
  Average packet size:  request 49, response 512
  Run time (s):         60.009171
  Queries per second:   53959.202336

  Average Latency (s):  0.009461 (min 0.000233, max 0.026748)
  Latency StdDev (s):   0.001550
```

### 2026-09-26, the blocked load

Measured on work based on commit `d92110c`. **Not the target.** The generator
and the server shared one machine, so loopback skipped the driver path and the
two competed for cores.

Server platform: Apple M1 Pro, 10 cores, clock policy not readable, Darwin
27.0.0, which is also the generator's. Generator: 127.0.0.1, which is Apple M1
Pro, 10 cores, clock policy not readable, Darwin 27.0.0. Network: loopback, one
machine. Build: `--release`. Worker threads: not pinned. Offered rate: 120000
queries a second, 512 outstanding, 8 clients over 8 threads. Answer size
measured with `dig`: 512 bytes. Blocked check: www.alive-airport.com is blocked.

| Number                             | Value                                                                 |
| ---------------------------------- | --------------------------------------------------------------------- |
| Queries per second                 | 54541.415581                                                          |
| Queries completed                  | 3273324 (100.00%)                                                     |
| Queries lost                       | 0 (0.00%)                                                             |
| Latency average, with its range    | 0.009364 (min 0.000191, max 0.019854)                                 |
| Latency standard deviation         | 0.001122                                                              |
| Response codes seen                | NOERROR 3273324 (100.00%)                                             |
| Average packet size                | request 51, response 67                                               |
| Memory at the end                  | 43 MB                                                                 |
| Cache entries at the end           | 1000                                                                  |
| Cache hit ratio the server reports | no queries counted, which cannot be right for a run that measured one |

Raw output:

```
DNS Performance Testing Tool
Version 2.16.0

[Status] Command line: dnsperf -s 127.0.0.1 -p 5300 -d /var/folders/k1/x2543lgd5td6n78ccqqd9www0000gn/T//tadoru-bench/blocked.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 127.0.0.1
[Status] Sending queries (to 127.0.0.1:5300)
[Status] Started at: Fri Sep 25 23:08:28 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         3273324
  Queries completed:    3273324 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 3273324 (100.00%)
  Average packet size:  request 51, response 67
  Run time (s):         60.015384
  Queries per second:   54541.415581

  Average Latency (s):  0.009364 (min 0.000191, max 0.019854)
  Latency StdDev (s):   0.001122
```

The next run still needed is the target this page names above: two machines on
one switch, eight cores, and `dnsperf` on the sending side.

The second run is two real machines, one Proxmox VM sending to another. Both sit on the Proxmox
host's internal network rather than a physical wired switch. It ran three times, as the rule above
asks. The block for each load below is the median of the three, with the other two given beside it.

### 2026-09-26, the hot load, one Proxmox VM to another

Three runs: 118954.40, 119470.13, and 119405.03 queries a second, losing 0, 0, and 0. The median is
119405.03, and its block is below.

Measured on work based on commit `08723da`.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.107, which is a Proxmox VM, 2 cores, governor not readable, Linux
6.12.74+deb13+1-amd64. Network: an internal Proxmox virtual network shared with the server.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: not checked.

| Number | Value |
| ------ | ----- |
| Queries per second | 119405.029844 |
| Queries completed | 7164324 (100.00%) |
| Queries lost | 0 (0.00%) |
| Latency average, with its range | 0.000477 (min 0.000019, max 0.028600) |
| Latency standard deviation | 0.000853 |
| Response codes seen | NOERROR 7164324 (100.00%) |
| Average packet size | request 49, response 512 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output:

```
DNS Performance Testing Tool
Version 2.14.0

[Status] Command line: dnsperf -s 10.0.40.110 -p 5300 -d /tmp/tadoru-bench/hot.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 10.0.40.107
[Status] Sending queries (to 10.0.40.110:5300)
[Status] Started at: Sat Sep 26 19:07:51 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         7164324
  Queries completed:    7164324 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 7164324 (100.00%)
  Average packet size:  request 49, response 512
  Run time (s):         60.000186
  Queries per second:   119405.029844

  Average Latency (s):  0.000477 (min 0.000019, max 0.028600)
  Latency StdDev (s):   0.000853
```

### 2026-09-26, the mixed load, one Proxmox VM to another

Three runs: 119306.10, 118847.40, and 119290.74 queries a second, losing 2, 376, and 0. The median is
119290.74, and its block is below.

Measured on work based on commit `08723da`.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.107, which is a Proxmox VM, 2 cores, governor not readable, Linux
6.12.74+deb13+1-amd64. Network: an internal Proxmox virtual network shared with the server.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: not checked.

| Number | Value |
| ------ | ----- |
| Queries per second | 119290.737291 |
| Queries completed | 7157538 (100.00%) |
| Queries lost | 0 (0.00%) |
| Latency average, with its range | 0.000518 (min 0.000019, max 0.035938) |
| Latency standard deviation | 0.000921 |
| Response codes seen | NOERROR 7157538 (100.00%) |
| Average packet size | request 49, response 512 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output:

```
DNS Performance Testing Tool
Version 2.14.0

[Status] Command line: dnsperf -s 10.0.40.110 -p 5300 -d /tmp/tadoru-bench/mixed.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 10.0.40.107
[Status] Sending queries (to 10.0.40.110:5300)
[Status] Started at: Sat Sep 26 19:09:25 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         7157538
  Queries completed:    7157538 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 7157538 (100.00%)
  Average packet size:  request 49, response 512
  Run time (s):         60.000786
  Queries per second:   119290.737291

  Average Latency (s):  0.000518 (min 0.000019, max 0.035938)
  Latency StdDev (s):   0.000921
```

### 2026-09-26, the blocked load, one Proxmox VM to another

Three runs: 119531.30, 119497.78, and 119482.40 queries a second, losing 0, 0, and 4. The median is
119497.78, and its block is below.

Measured on work based on commit `08723da`.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.107, which is a Proxmox VM, 2 cores, governor not readable, Linux
6.12.74+deb13+1-amd64. Network: an internal Proxmox virtual network shared with the server.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: www.alive-airport.com is blocked.

| Number | Value |
| ------ | ----- |
| Queries per second | 119497.776519 |
| Queries completed | 7169874 (100.00%) |
| Queries lost | 0 (0.00%) |
| Latency average, with its range | 0.000468 (min 0.000018, max 0.024256) |
| Latency standard deviation | 0.000854 |
| Response codes seen | NOERROR 7169874 (100.00%) |
| Average packet size | request 51, response 67 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output:

```
DNS Performance Testing Tool
Version 2.14.0

[Status] Command line: dnsperf -s 10.0.40.110 -p 5300 -d /tmp/tadoru-bench/blocked.txt -c 8 -T 8 -Q 120000 -q 512 -l 60 -S 1 -e -a 10.0.40.107
[Status] Sending queries (to 10.0.40.110:5300)
[Status] Started at: Sat Sep 26 19:06:13 2026
[Status] Stopping after 60.000000 seconds
[Status] Testing complete (time limit)

Statistics:

  Queries sent:         7169874
  Queries completed:    7169874 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 7169874 (100.00%)
  Average packet size:  request 51, response 67
  Run time (s):         60.000062
  Queries per second:   119497.776519

  Average Latency (s):  0.000468 (min 0.000018, max 0.024256)
  Latency StdDev (s):   0.000854
```

This meets the cached target named at the top of this page: 100,000 queries a second, every answer
from the cache, over UDP, on 8 cores, with 512 byte answers. It clears that number by close to
20,000. The gap left against the target as written is the network itself: two Proxmox VMs on the
host's internal switch, not a physical wired one.

The third run closes that gap. The generator is a real machine on a wired switch this time, not a
Proxmox VM and not Wi-Fi. It sends to the same eight-core VM as the run above, and it also ran three
times.

### 2026-09-26, the hot load, a wired machine to a Proxmox VM

Three runs: 114728.91, 119976.28, and 119992.35 queries a second, losing 1568, 844, and 456. The
median is 119976.28, and its block is below.

Measured on work based on commit `08723da`, with that tree dirty.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.193, which is Apple M1 Pro, 10 cores, clock policy not readable, Darwin 27.0.0.
Network: wired Ethernet from the generator to the switch the server's host is on.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: not checked.

| Number | Value |
| ------ | ----- |
| Queries per second | 119976.284673 |
| Queries completed | 7198579 (99.99%) |
| Queries lost | 844 (0.01%) |
| Latency average, with its range | 0.000833 (min 0.000276, max 0.052231) |
| Latency standard deviation | 0.000366 |
| Response codes seen | NOERROR 7198579 (100.00%) |
| Average packet size | request 49, response 512 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output: 7,198,579 answers over 60 seconds, with a `[Timeout] Query timed out` line for each of
the 844 lost. The full dump is too long for this page. The numbers above are the ones the table asks
for.

### 2026-09-26, the mixed load, a wired machine to a Proxmox VM

Three runs: 114834.38, 119986.75, and 119990.91 queries a second, losing 1469, 792, and 543. The
median is 119986.75, and its block is below.

Measured on work based on commit `08723da`, with that tree dirty.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.193, which is Apple M1 Pro, 10 cores, clock policy not readable, Darwin 27.0.0.
Network: wired Ethernet from the generator to the switch the server's host is on.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: not checked.

| Number | Value |
| ------ | ----- |
| Queries per second | 119986.750006 |
| Queries completed | 7199208 (99.99%) |
| Queries lost | 792 (0.01%) |
| Latency average, with its range | 0.000824 (min 0.000222, max 0.022085) |
| Latency standard deviation | 0.000407 |
| Response codes seen | NOERROR 7199208 (100.00%) |
| Average packet size | request 49, response 512 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output: 7,199,208 answers over 60 seconds. Kept out of this page for the same reason as the hot
load above. The first of the three runs for this load printed one obviously wrong reading: a max
latency of billions of seconds. That is most likely a clock jump on the generator mid-run, not a real
answer, and that run is not the one recorded here.

### 2026-09-26, the blocked load, a wired machine to a Proxmox VM

Three runs: 113149.64, 115350.28, and 115375.18 queries a second, losing 3161, 3142, and 3019. The
median is 115350.28, and its block is below.

Measured on work based on commit `08723da`, with that tree dirty.

Server platform: a Proxmox VM, 8 cores, governor not readable, Linux 6.12.74+deb13+1-amd64.
Generator: 10.0.40.193, which is Apple M1 Pro, 10 cores, clock policy not readable, Darwin 27.0.0.
Network: wired Ethernet from the generator to the switch the server's host is on.
Build: `--release`. Worker threads: not pinned. Offered rate: 120000 queries a second,
512 outstanding, 8 clients over 8 threads.
Answer size measured with `dig`: 512 bytes. Blocked check: www.alive-airport.com is blocked.

| Number | Value |
| ------ | ----- |
| Queries per second | 115350.278217 |
| Queries completed | 6921019 (99.95%) |
| Queries lost | 3142 (0.05%) |
| Latency average, with its range | 0.000754 (min 0.000216, max 0.015417) |
| Latency standard deviation | 0.000255 |
| Response codes seen | NOERROR 6921019 (100.00%) |
| Average packet size | request 51, response 67 |
| Memory at the end | read it on the server machine, which this is not |
| Cache entries at the end | not read |
| Cache hit ratio the server reports | not read from http://10.0.40.110:9153/metrics |

Raw output: 6,921,019 answers over 60 seconds. Kept out of this page for the same reason as the other
two.

This is the target this page names at the top: a real second machine, on a wired switch, eight
cores, 512 byte answers, over UDP. Every load cleared 100,000 queries a second on every one of the
three runs, with loss under 0.05 percent throughout.

## The zone lookup: a walk of the set against a walk of the name

Measured 2026-09-21, on work based on commit `5cd3a92` with that tree dirty. The
numbers come from `cargo bench -p zone`, which is
`crates/zone/benches/covering.rs`.

`Zones::covering_in` filters the whole set and takes the longest match. The set
is an operator's zones plus the ones this build serves itself: 103 with
`local_zones` on, and six with it off. The alternative is a map from an apex to
its zone, probed against the suffixes of the query name. That walks the name
rather than the set, and a name has four or five labels where the set has a
hundred. `04-blocking-and-first-deploy/11-first-deploy-safety.md` left the
choice open and said it waits for a number.

Platform: Apple M5 Pro, 18 cores, macOS 26.6.2, `--release` through
`cargo bench`. One process, one thread, no server running. Three runs, and the
medians below.

Two things about the method, because a first version of this got both wrong and
review found them. Each case cycles through 512 names rather than repeating one,
so no single hash bucket or branch stays hot. And the map is keyed by the wire
bytes of each apex and probed with a byte slice, so a lookup allocates nothing:
the name goes into a buffer once, and every probe after that is an offset and a
hash. The first version cloned a `Name` per label, which measured the allocator
and made the map look three times slower than the walk.

The benchmark also asserts that the two answer the same, for every name it times
and for the edges: the root, an apex asked for by itself, a name under a served
zone, and a name nobody holds. A comparison that never checks the replacement
agrees is a comparison of two different questions.

`route-internet` is the row that matters. `Policy::route` asks the operator
class and then the built-in class for a name neither holds, which is every query
for the internet. It is measured as those two calls rather than worked out from
the halves.

| Question, 113 zones, `local_zones` on  | Walk     | Map     | Map is       |
| -------------------------------------- | -------- | ------- | ------------ |
| `route-internet`, both classes         | 616.1 ns | 83.3 ns | 7.4x faster  |
| An operator hit                        | 107.2 ns | 25.7 ns | 4.2x faster  |
| An operator miss                       | 80.0 ns  | 43.2 ns | 1.9x faster  |
| A built-in hit, a private reverse name | 808.8 ns | 42.2 ns | 19.2x faster |
| A built-in miss                        | 537.3 ns | 43.1 ns | 12.5x faster |

| Question, 153 zones, at the zone limit | Walk     | Map     | Map is       |
| -------------------------------------- | -------- | ------- | ------------ |
| `route-internet`, both classes         | 814.9 ns | 88.1 ns | 9.3x faster  |
| An operator hit                        | 333.8 ns | 25.9 ns | 12.9x faster |
| A built-in hit                         | 825.8 ns | 44.4 ns | 18.6x faster |

| Question, 16 zones, `local_zones` off | Walk    | Map     | Map is      |
| ------------------------------------- | ------- | ------- | ----------- |
| `route-internet`, both classes        | 92.7 ns | 83.4 ns | 1.1x faster |
| A built-in hit                        | 52.1 ns | 64.3 ns | slower      |
| A built-in miss                       | 38.0 ns | 43.1 ns | slower      |

The built-in class is where the cost is, and it is the half a first version of
this benchmark never measured. It holds 103 zones against an operator's ten. A
private reverse name is six labels where a forward name is three, so every one
of those 103 comparisons is longer. The map does not care about either number.

The last table is the honest limit of the case. With `local_zones = false` the
set is six zones, the walk is 93 ns, and the map is 83 ns. There the index buys
nothing, and for a built-in name it loses.

**Index it.** A plain query for an internet name costs 616 ns of zone lookup in
the configuration a new install runs. At the zone limit it costs 815 ns. The map
is 83 ns either way.

At the phase-04 target of 100,000 queries a second that is 6.2 percent of one
core today. At the limit it is 8.2 percent, against the map's 0.83 percent. The
comparison that decides it is in this file: a whole `blocklist::decide` over
three sources is 371 ns a query. In the default configuration the zone lookup
costs 1.7 times the whole blocking test that this phase was built around. Nobody
noticed, because nobody measured it.

Two things this does not say. A permitted client's plain query calls
`Policy::route` once and not twice: the recursion gate calls it only for a
client that is not allowed recursion, so the 616 ns is one route and not two.
And the walk is linear in a set whose size is a default rather than a floor:
`local_zones = false` takes it to six.

Whoever writes the code has one trap to avoid, and it is a bug this repository
already fixed once. A suffix walk that returns the first apex it finds gives the
longest match. The rule is not the longest match. An operator's zone at a
shorter apex beats a served one at a longer apex (`11-first-deploy-safety.md`).
`covering_in` asks one class, so for it the first hit of that class is right,
and the benchmark asserts that. `Zones::covering` asks both in order, and a map
version of that one walks the whole name and keeps the best. The overlap is
reachable. An operator zone at `in-addr.arpa` sits above the built-in zone at
`10.in-addr.arpa`. Leaving out a served zone whose apex an operator already
holds does not prevent that.

### After the index, 2026-09-21

Built, on work based on commit `38bbc2b` with that tree dirty. Three runs and
the medians, same platform and same method. `Zones::covering_in` now walks the
suffixes of the query name and probes a map from an apex to its zone. Both
readers share that one walk.

The benchmark keeps the implementation this replaced and times it beside the new
one. So the two columns below come from one run rather than from two dates. It
is also the oracle. `they_agree` asserts that the index answers what the walk
answered, for every name it times and for the edges, before anything is timed. A
first version of it walked the suffixes the same way the crate does. That made
it a second guess at the same algorithm rather than a check on it, and review
found it.

| Question, 113 zones, `local_zones` on | Indexed | Walked   | Change       |
| ------------------------------------- | ------- | -------- | ------------ |
| `route-internet`, both classes        | 84.7 ns | 639.0 ns | 7.5x faster  |
| An operator hit                       | 28.2 ns | 110.3 ns | 3.9x faster  |
| An operator miss                      | 43.2 ns | 83.9 ns  | 1.9x faster  |
| A built-in hit                        | 32.0 ns | 603.2 ns | 18.9x faster |
| A built-in miss                       | 43.0 ns | 555.8 ns | 12.9x faster |

| Question, 153 zones, at the zone limit | Indexed | Walked   | Change       |
| -------------------------------------- | ------- | -------- | ------------ |
| `route-internet`, both classes         | 90.5 ns | 857.1 ns | 9.5x faster  |
| An operator hit                        | 27.8 ns | 345.7 ns | 12.4x faster |
| A built-in hit                         | 34.7 ns | 613.4 ns | 17.7x faster |

| Question, 16 zones, `local_zones` off | Indexed | Walked  | Change      |
| ------------------------------------- | ------- | ------- | ----------- |
| `route-internet`, both classes        | 86.6 ns | 93.2 ns | 1.1x faster |
| An operator hit                       | 27.8 ns | 85.5 ns | 3.1x faster |
| A built-in hit                        | 24.6 ns | 36.6 ns | 1.5x faster |
| A built-in miss                       | 49.9 ns | 43.2 ns | slower      |

A plain query costs 84.7 ns of zone lookup where it cost 639.0. That is 7.5
times less, and 9.5 times less at the zone limit. The cost no longer follows the
set: 84.7 against 90.5 across 40 more zones, where the walk went from 639
to 857.

At the phase-04 target of 100,000 queries a second that is 0.85 percent of one
core rather than 6.4. At the limit it is 0.91 rather than 8.6. The blocking test
at 371 ns a query is now four times the zone lookup. That is the right way round
for the thing this phase was built around.

One case is slower, and it is worth writing down. With `local_zones = false` the
set is 16 zones: ten of an operator's own and the six special names, without the
private reverse zones. A built-in miss there costs 49.9 ns against the walk's
43.2, because six zones is few enough that reading them all beats hashing a
name. Nothing regresses per query, because the per-query number is still the
better of the two at 86.6 against 93.2.

The empty-index bug is the other thing this run found. The index was built
inside a `debug_assert!`, so a release build evaluated none of it and every
lookup answered `None`. Every test passed, because a test build does evaluate
it. What caught it was the oracle assertion, on the first release run. `ci.yml`
now runs `cargo test -p zone --release` as well, which is the guard for that
class.

`Zones::covering` has one caller outside tests, and it is not on the query path:
the alias-chain validation inside `Zones::new`, which runs once per generation.
The query path calls `covering_in` twice instead, because a suffix forward sits
between the two classes and only the two-call form can express that. So both are
needed, and one index serves both.

## The matcher: a sorted buffer against a hash table

Measured 2026-09-14, on work based on commit `91541fa` with that tree dirty. The
numbers come from `cargo bench -p blocklist`, which is
`crates/blocklist/benches/matcher.rs`.

The question is the one `04-blocking-and-first-deploy/01-blocklist-engine.md`
left open. Both structures hold the same encoded names in one buffer. One
searches the buffer, and the other keeps a hash set of the bytes that borrow
from it. The set is keyed by the name's bytes and compares them, so it has no
collision problem and allocates nothing per name.

Platform: Apple M5 Pro, 18 cores, macOS 26.6.2, `--release` through
`cargo bench`. One process, one thread, no server running. Three runs, and the
medians below. Each case cycles through 4,096 keys spread across the buffer, so
no one search path stays hot, which is why a hit costs more here than a first,
one-key draft of this benchmark reported.

List: Hagezi's `wildcard/pro-onlydomains.txt`, version 2026.0914.0815.27,
fetched on the day. 223,233 lines, 223,220 rules, 13 ignored, 0 unsupported, 0
invalid. The rules are exactly the 223,220 the publisher's own header declares,
and the lines are what `wc -l` counts.

| Question          | Sorted buffer | Hash table | Table is    |
| ----------------- | ------------- | ---------- | ----------- |
| A miss            | 31.1 ns       | 14.4 ns    | 2.2x faster |
| An exact hit      | 93.0 ns       | 14.9 ns    | 6.2x faster |
| A subtree walk    | 211 ns        | 37.2 ns    | 5.7x faster |
| A whole `decide`  | 371 ns        | not built  | -           |
| Bytes for the set | 5,159,786     | 9,059,178  | 76% more    |
| Bytes per name    | 23.1          | 40.6       | +17.5       |

The subtree walk is up to four searches, one per ancestor of `img.<name>`,
stopping at the first ancestor found, which is what the matcher does.
`A whole decide` is a real `blocklist::decide` over three sources, checking the
exact and subtree sets of each, over a key mix that is mostly misses. That is
the honest per-query number, rather than one set's search time multiplied by
three, which an earlier draft of this record used.

The three runs, as `cargo bench` printed the middle of each estimate:

```
run 1  sorted/miss 31.4  table/miss 14.2  sorted/hit 93.6  table/hit 14.8  sorted/subtree 206.8  table/subtree 37.1  decide 370.8
run 2  sorted/miss 31.1  table/miss 14.5  sorted/hit 94.5  table/hit 14.9  sorted/subtree 216.5  table/subtree 37.2  decide 367.5
run 3  sorted/miss 30.6  table/miss 14.4  sorted/hit 90.9  table/hit 15.0  sorted/subtree 210.6  table/subtree 37.8  decide 374.4
```

**The sorted buffer stays.** The table wins every lookup, and the gap is real: a
spread of hits costs the buffer 93 ns against the table's 15, because a hit
walks a cold path down the buffer. The reason to keep the buffer is that the win
does not reach the server and the memory it costs does.

A whole `decide` over three sources is 371 ns per query, measured. At the
phase-04 target of 100,000 queries per second that is 3.7 percent of one core,
or 0.46 percent of an eight-core machine. A table `decide` was not built, so its
number is not here, but the per-lookup ratios put it near a quarter of that.
Either way the blocking test is a fraction of a core.

Against that, the table costs 76 percent more memory. The threat-intelligence
feed of 2.4 million names costs about 55 megabytes as a buffer and about 97 with
a table beside it, and this server runs on a Raspberry Pi. The table's bytes
count one control byte per slot beside the pointer and length, which is how
hashbrown lays a table out.

Two more costs the table carries, and the buffer does not:

- A table is built rather than loaded. The artifact is the buffer
  (`02-atomic-list-compilation.md`), so a start with the table would hash every
  name again before answering anything.
- A refresh pays that a second time, per source.

So the hash table is not built. This record is what says the choice was
measured, and a later feature that needs a faster lookup has the method and the
numbers to argue with.

## The cache snapshot: writing a full cache

Measured 2026-09-26 at commit `883efc7`, in release mode, on an Apple M5 Pro with 18 cores. The
snapshot is the one of `06-advanced-cache/03-persistent-cache.md`. The test is `measure_a_full_snapshot` in
`crates/cache/src/lib.rs`, which is ignored by default:
`cargo test --release -p cache --lib -- --ignored --nocapture measure`.

| Measure                                   | Result                                  |
| ----------------------------------------- | --------------------------------------- |
| Names in a cache of `Cache::DEFAULT_BYTES`| 69,472, each with a set of two addresses |
| Bytes the cache accounts for              | 60.4 MB, nine tenths of 64 MiB          |
| The snapshot file                         | 16.5 MB                                 |
| One whole write, encoding included        | 58.6 ms                                 |
| Shards                                    | 32                                      |
| The read lock of one shard, on average    | about 1.8 ms, the whole write over 32   |
| One shard's walk without copying a value  | 62 µs at the most                       |

The per-shard figure for a real write is the whole write divided by the shards, and not a
measured maximum. Most of a shard's time under its lock is the copy of each record set, which the
walk alone leaves out. An insert into a shard waits for that shard's walk alone. So a query that
writes the cache during a snapshot waits a few milliseconds at the most, once every 15 minutes.

The file is about a quarter of what the cache accounts for. The limit a load reads is four times
the budget, so this file is under a tenth of it.

## The cache memory: accounted bytes against resident bytes

Measured 2026-10-27 in release mode, on `ad5e4115` with the test file `crates/cache/tests/memory.rs` of
the commit that records this added. The machine had 16 cores (AMD EPYC 9R14), glibc 2.26 and
Linux 5.10, and other builds ran beside it. The server uses the system allocator, so this is the
ratio on a glibc host. Another allocator gives another ratio. The question is how far the memory of
the process rises while the cache fills, set beside `Cache::accounted_bytes`, the number that the
limit `cache_bytes` bounds and that the metric `dns_cache_accounted_bytes` reports.

Each case runs in a fresh child process. The child reads `VmRSS` of `/proc/self/status`, makes
the cache, fills it with names until the cache accounts for half of its budget, and reads `VmRSS`
again. Nothing is evicted or refused, and the child checks that. A name is asked for before it is
stored, as a query does. The names are `host-N.example.com`, and each has this shape:

- `one address`: one A record.
- `four addresses`: four A records.
- `two sets`: four A records and one AAAA record at the same name.

The control is a buffer of 64 MiB that the child writes, and the test fails if the process does not
grow by that much, less 1 MiB. The method: `cargo test -p cache --release --test memory -- --ignored
--nocapture measure_the_gap`. Three runs. Each row has the numbers of the run with the median ratio
of that row. One thread fills the cache.

| Shape          | Budget  | Names   | Accounted    | Resident rise | Gap         | Ratio |
| -------------- | ------- | ------- | ------------ | ------------- | ----------- | ----- |
| one address    | 16 MiB  | 8,000   | 9,472,212    | 10,878,976    | 1,406,764   | 1.15  |
| one address    | 64 MiB  | 30,000  | 36,028,020   | 40,587,264    | 4,559,244   | 1.13  |
| one address    | 256 MiB | 115,000 | 135,258,372  | 153,104,384   | 17,846,012  | 1.13  |
| four addresses | 16 MiB  | 7,000   | 9,686,532    | 11,358,208    | 1,671,676   | 1.17  |
| four addresses | 64 MiB  | 26,000  | 34,492,020   | 40,148,992    | 5,656,972   | 1.16  |
| four addresses | 256 MiB | 101,000 | 135,047,972  | 156,815,360   | 21,767,388  | 1.16  |
| two sets       | 16 MiB  | 6,000   | 8,877,422    | 10,006,528    | 1,129,106   | 1.13  |
| two sets       | 64 MiB  | 23,000  | 34,436,910   | 39,075,840    | 4,638,930   | 1.13  |
| two sets       | 256 MiB | 89,000  | 134,474,862  | 151,977,984   | 17,503,122  | 1.13  |

The three runs of one row differ by at most 0.05 in the ratio, and by less than 0.01 in most rows.
So the process takes 1.13 to 1.17 times the accounted bytes, about 15 percent more, and the
accounted bytes fall short of the resident ones, as the design says. The ratio does not grow with
the budget. Each case filled the cache to half of its budget, from one thread, and evicted nothing.
The server fills the cache from many threads, which use more than one arena of the allocator, so
its ratio can differ. A full cache that evicts was not measured either. The 64 MiB of the default
limit are about 15 percent more in resident memory when the cache is half full of such names, and a
machine that runs the server adds the rest of the process.

The names are short and the sets are small. A cache of large sets was not measured. The test holds
the ratio between 1.0 and 1.4. That leaves room for a change of allocator or of hash seed. It fails
when the cache holds a large table that it does not count, such as the map of names: with the bytes
of that map left out of the count, the ratio of the case of one address reached 1.65.

## The cache API: what a browse and a flush of everything hold

Measured 2026-09-27 on commit `096a78d` with the change to `Shard::clear` below, in release mode,
on an Apple M5 Pro with 18 cores. The routes are the ones of `06-advanced-cache/04-cache-api.md`.
The test is `measure_a_browse_and_a_flush` in `crates/cache/src/lib.rs`, which is ignored by
default: `cargo test --release -p cache --lib -- --ignored --nocapture measure`. Each of the
200,000 names sits directly under `example.com`. So a browse of it counts 200,000 labels, which is
the most work one browse can do. Three runs.

| Measure                                           | Result                     |
| ------------------------------------------------- | -------------------------- |
| Names, each with a set of two addresses           | 200,000                    |
| Shards                                            | 32, about 6,250 names each |
| A browse of `example.com` in the answer cache     | 118 to 129 ms              |
| One shard's read lock during that browse          | 4.8 ms at the most         |
| A flush of everything in the answer cache         | 49 to 52 ms                |
| One shard's write lock during that flush          | under 1 µs at the most     |

The numbers are the answer cache's alone. The tailored answers and the zone cuts are small stores
beside it. A route adds its channel and the page of labels, and a flush adds the deletion of the
snapshot. The read lock is timed around the whole body a browse runs for one shard, and the flush
is timed through `Cache::flush` itself.

The design estimated about a millisecond per shard, at about 100 nanoseconds a name. A browse
costs about 750 nanoseconds a name in this worst case. Each name here is a label of its own, so
each one is copied into the set that counts it. A browse of a name with few labels below it copies
few names. A lookup reads beside a browse, and an insert into one shard waits a few milliseconds
at the most. One browse runs at a time.

The first run of the flush held each shard's write lock for up to 6.5 ms. The lock was held while
each entry was freed. `Shard::clear` now moves the names out under the lock and drops them
after it lets go. The whole flush takes the same time, and a lookup no longer waits for it.

## The signature check: one set per algorithm, and the handoff to the blocking pool

Measured 2026-09-30 on commit `312a4c8` with the benchmark added, in release mode, on an Apple M5
Pro with 18 cores, with ring 0.17.14. The check is the one of
`07-dnssec-validation/02-signature-validation.md`. The benchmark is
`crates/resolver/benches/signature.rs`: `cargo bench -p resolver --bench signature`. Each run gives
the mean of criterion, and not a 99th percentile. The table gives the three runs and their median,
in microseconds.

| Case                         | Run 1  | Run 2  | Run 3  | Median |
| ---------------------------- | ------ | ------ | ------ | ------ |
| `verify/rsasha1-2048`        | 10.7   | 11.8   | 11.1   | 11.1   |
| `verify/rsasha256-1024`      | 3.25   | 3.32   | 3.23   | 3.25   |
| `verify/rsasha256-2048`      | 10.7   | 10.7   | 11.0   | 10.7   |
| `verify/rsasha256-4096`      | 40.9   | 40.9   | 40.6   | 40.9   |
| `verify/rsasha256-4096-e33`  | 121    | 123    | 120    | 121    |
| `verify/rsasha512-2048`      | 10.7   | 11.2   | 10.7   | 10.7   |
| `verify/ecdsap256sha256`     | 28.0   | 28.2   | 28.1   | 28.1   |
| `verify/ecdsap384sha384`     | 352    | 357    | 352    | 352    |
| `verify/ed25519`             | 19.3   | 19.5   | 19.3   | 19.3   |
| `spent/rsasha1-2048`         | 85.5   | 85.4   | 85.6   | 85.5   |
| `spent/rsasha256-1024`       | 25.4   | 25.3   | 25.2   | 25.3   |
| `spent/rsasha256-2048`       | 84.8   | 84.8   | 85.7   | 84.8   |
| `spent/rsasha256-4096`       | 327    | 322    | 324    | 324    |
| `spent/rsasha256-4096-e33`   | 971    | 961    | 968    | 968    |
| `spent/rsasha512-2048`       | 85.2   | 85.2   | 88.1   | 85.2   |
| `spent/ecdsap256sha256`      | 224    | 223    | 224    | 224    |
| `spent/ecdsap384sha384`      | 3257   | 2792   | 2794   | 2794   |
| `spent/ed25519`              | 170    | 155    | 156    | 156    |
| `handoff/block_on`           | 0.017  | 0.016  | 0.016  | 0.016  |
| `handoff/empty`              | 7.08   | 6.24   | 6.74   | 6.74   |
| `handoff/rsasha256-2048`     | 19.2   | 17.3   | 16.9   | 17.3   |

A `verify` case is one set of one address record with one good signature. That is one crypto call,
with the checks of the key tag, the time and the length around it. A `spent` case is the same set
with nine wrong signatures. The check makes eight calls, each on its own signed data, and stops at
the bound of one set. It stands in for many keys of one tag, which make their eight calls on one
signed data. So it costs a little more than that shape. The keys are read before the timing. Every RSA key has the exponent 65537,
except the `e33` key. Its exponent is 2^33 - 1, the largest the check accepts.

The expensive call is P-384. ring checks it in 352 µs, three and a half times the threshold of
100 µs, on a fast machine. RSA at 4096 bits costs 41 µs with the exponent 65537. The zone chooses
its exponent, and the largest one costs 121 µs. So RSA at 4096 bits is over the threshold too.

A failed call costs what a good one costs. So the worst set is `spent/ecdsap384sha384`, 2.8 ms on
this machine. The worst resolution is 128 calls, and at 352 µs each that is 45 ms. The first
estimate of the design was 64 ms on a Raspberry Pi, from RSA at 4096 bits. The Pi number is open.

The handoff is about 6.7 µs, and it is an upper bound. The bench waits in `block_on`, outside the
runtime, and the thread that waits parks until the pool wakes it. A step waits inside a worker, as a
task, so its wake is not the same. The bench does not measure the share of the park and the wake.
`handoff/block_on` costs 16 ns, but its future is ready at once, so it never parks. A check of RSA
at 2048 bits costs 10.7 µs on the worker and 17.3 µs with the handoff. The two handoff rows vary by
about 12 percent between runs. So the handoff is a third to a half of a cheap step, and a small
share of a P-384 step.

The numbers of the Raspberry Pi and of x86 are still open. The metrics of the check have no
recorder in the bench, so a counter costs less here than in the server.

## The lookup in one zone: a zone with cuts against a plain zone

Measured 2026-10-06 on commit `95821a0` of `main`, with the zone limits of the next commit and the
benchmark added, in release mode, on an Apple M1 Pro with 10 cores, macOS 27.0. The lookup is
`Zone::look_up` of `09-authoritative-zones/01-zone-lookup.md`. The benchmark is
`crates/zone/benches/lookup.rs`: `cargo bench -p zone --bench lookup`. Each run gives the median
estimate of criterion. The table gives the three runs and their median, in nanoseconds.

Two zones hold the same 1,000 hosts, two labels below the apex. `plain` holds them alone, so the
lookup skips the walk. `delegated` adds 100 cuts, each with a server inside it and its glue, and one
DNAME, so the lookup walks the suffixes of the name from the apex down. The `before` rows are the
plain cases on commit `71092db`, the last commit before the zone held cuts. That commit has no
`lookup` bench. To repeat the rows, copy `crates/zone/benches/lookup.rs` into a checkout of it, keep
`hosts`, `plain`, `data_names`, `missing_names`, `case` and the two `plain` cases, and add the
`[[bench]]` entry of `lookup` to `crates/zone/Cargo.toml`. Give that checkout its own
`CARGO_TARGET_DIR`.

| Case                         | Run 1 | Run 2 | Run 3 | Median |
| ---------------------------- | ----- | ----- | ----- | ------ |
| `before/plain/data`          | 53.2  | 53.8  | 53.0  | 53.2   |
| `before/plain/missing`       | 180   | 189   | 186   | 186    |
| `plain/data`                 | 54.2  | 53.8  | 54.2  | 54.2   |
| `plain/missing`              | 174   | 178   | 172   | 174    |
| `delegated/data`             | 198   | 187   | 193   | 193    |
| `delegated/missing`          | 319   | 312   | 311   | 312    |
| `delegated/referral`         | 89.2  | 90.9  | 89.8  | 89.8   |
| `delegated/rewritten`        | 199   | 199   | 199   | 199    |

A zone with no cut and no DNAME pays nothing for them. The plain lookup of a host is 54 ns now and
53 ns before, which is inside the spread of the runs. A name the zone does not hold is about 6
percent faster now, in all three runs. These runs do not show the cause, and nothing on the path of
a missing name changed for it.

The zone with cuts takes about 140 ns more for the same host: 193 ns there against 54 ns in the
plain zone. The walk is the step that the plain zone skips, and these fixtures do not separate it
from the other differences between the two zones.

The walk builds the key of the apex, then hashes each suffix of the name's key, from the apex down,
in the map of cuts and in the map of DNAME owners. A host two labels below the apex makes three steps
and six probes before the lookup of phase 04 runs. A name below a cut answers in 90 ns, because the
walk stops at the cut, one label below the apex, and the data maps are not read. A name below the
DNAME takes 199 ns, because the lookup allocates the CNAME of its answer. A query costs microseconds
end to end, so 140 ns is a small share of it. One map of the owners of both kinds, probed once per
suffix, is the change to try if the walk ever shows in a profile.

The numbers of the Raspberry Pi and of x86 are still open.

## The update of a zone: `Zone::update` and `Zones::with_zone`

Measured 2026-10-15 on commit `ee76a22` of `main`, with the benchmark added, in release mode. The
machine is an AMD EPYC 9R14 virtual machine with 16 cores and Linux 5.10. No other build ran on
it. The update is the one of `09-authoritative-zones/05-dynamic-updates.md`. The benchmark is
`crates/zone/benches/update.rs`: `cargo bench -p zone --bench update`. Each run gives the median
estimate of criterion. The table gives the three runs and their median, in milliseconds.

A zone of 1,000 records holds exactly 1,000, and a zone of 100,000 holds exactly 100,000, which is
`zone::MAX_RECORDS`. The benchmark checks the size of the zone that `Zone::update` gets. The records
are the SOA, the NS of the apex, its address, and the hosts, two labels below the apex. `replace`
gives a host a new address: it deletes its record and adds another, so the zone keeps its size.
`delete` deletes the A record of a host. `unchanged` adds a record that the zone holds, which changes
nothing. `prerequisite` fails its prerequisite with NXRRSET. `with_zone/1m` puts the zone after
`replace` into a set of ten zones of 100,000 records, which holds `zone::MAX_SET_RECORDS` records.
The benchmark checks what each case does before it times anything. It also checks that the new set
shares the nine other zones of the set by their pointer. The zone or the set that an iteration
builds is dropped outside the time.

| Case                       | Run 1 | Run 2 | Run 3 | Median |
| -------------------------- | ----- | ----- | ----- | ------ |
| `update/replace/1k`        | 1.86  | 1.86  | 1.87  | 1.86   |
| `update/delete/1k`         | 1.87  | 1.87  | 1.87  | 1.87   |
| `update/unchanged/1k`      | 1.87  | 1.87  | 1.87  | 1.87   |
| `update/prerequisite/1k`   | 0.598 | 0.603 | 0.606 | 0.603  |
| `update/replace/100k`      | 635   | 657   | 645   | 645    |
| `update/delete/100k`       | 636   | 641   | 646   | 641    |
| `update/unchanged/100k`    | 642   | 644   | 644   | 644    |
| `update/prerequisite/100k` | 218   | 216   | 219   | 218    |
| `with_zone/1m`             | 963   | 1,002 | 976   | 976    |

An update of a zone of 1,000 records costs about 1.9 ms. An update of a zone of 100,000 records
costs about 645 ms, which is more than 300 times as much for 100 times the records. An update that
changes nothing costs the same as one that changes the zone. An update whose prerequisite fails
costs a third of that, 218 ms, although it changes nothing either.

`with_zone` costs about 1 second on a set of one million records. The new set shares the nine other
zones, so this time is not a copy of them. `with_zone` runs every refusal of a set, and these runs
do not show which part of it takes the time.

## Step 3 of an update and a checkpoint, on a set of one million records

Measured 2026-10-15 on commit `ee76a22` of `main`, with the measurements added, on the machine and
in the conditions of the section above. The measurements are two ignored tests in
`crates/config/src/command/updates.rs`:
`cargo test --release -p config --lib -- --ignored --nocapture measure_step_three`, and the same
command for `measure_a_checkpoint`. Each test prints the median and the slowest of the runs of each
phase. The tables give the median of each test run, the median of the three test runs, and the
slowest of all runs.

Both tests serve ten zones of 100,000 records, which is `zone::MAX_SET_RECORDS`, and update `zone0`.
The update that changes the zone gives one host a new address, so the zone keeps its size. The
update that changes nothing adds a record that the zone holds. The generation of the set takes
about 5.4 seconds before any update. The first update makes the journal of `zone0`.

Each timed part holds its step alone. Its input is built before the clock starts, and its output
is dropped after the clock stops. A whole call still drops what it builds or replaces inside its
time. A whole `submit_update` that changes nothing drops the zone that `Zone::update` built, and
what `bound` gave. A whole `submit_update` of a change drops the zones that it replaces in the live
snapshot. A checkpoint drops the snapshot that its publish replaces. Nothing else holds them in
these tests. Before each phase that reads the journal, the test reads the journal. It checks how many
transactions the journal holds, and how many come after the base of the live revision.

The numbers are warm-cache numbers. Every phase runs again and again on files that the run before
it read. The check of the journal reads the journal as well. So the page cache holds them. A cold
cache is not measured.

`measure_step_three` times the phases of step 3 one by one, 20 times each:

- `bound`: the decode of the record of the live revision, and the open of the journal with its three
  syncs of directories and its read.
- `Zone::update` on `zone0`, and `Zones::with_zone` and `cross_file::check` on the set.
- The whole `submit_update` of an update that changes nothing. It stops where step 3 decides.
- 99 whole `submit_update` calls of an update that changes the zone. Each is steps 3 to 5: it also
  appends, syncs, publishes and records.

`bound` reads the whole journal, so `bound` and the update that changes nothing run with the journal
at one transaction and again at 100.

| Phase, in milliseconds                       | Run 1 | Run 2 | Run 3 | Median | Slowest |
| -------------------------------------------- | ----- | ----- | ----- | ------ | ------- |
| `bound`, journal of 1                        | 0.540 | 0.543 | 0.545 | 0.543  | 0.791   |
| `bound`, journal of 100                      | 1.21  | 1.18  | 1.19  | 1.19   | 1.43    |
| `Zone::update`                               | 695   | 694   | 699   | 695    | 757     |
| `Zones::with_zone`                           | 970   | 970   | 960   | 970    | 1,016   |
| `cross_file::check`                          | 0.001 | 0.001 | 0.001 | 0.001  | 0.007   |
| An update that changes nothing, journal of 1 | 754   | 759   | 767   | 759    | 826     |
| The same, journal of 100                     | 797   | 808   | 803   | 803    | 845     |
| An update that changes the zone              | 1,786 | 1,789 | 1,790 | 1,789  | 2,007   |

`cross_file::check` takes about 530 nanoseconds on this configuration. The `Zone::update` row is
about 50 ms above the benchmark of the section above, and both leave the drop of the zone out.
These runs do not show the cause of the difference.

`measure_a_checkpoint` grows the journal of `zone0` to 100 transactions, and times one
`ConfigManager::checkpoint`. Then it times three more, each after one update, and then the first
update after them. A checkpoint moves the base and keeps the transactions of the journal. So the
journal holds 101, 102 and 103 transactions before the next three, each with one after the base.

| Phase, in seconds                   | Run 1 | Run 2 | Run 3 | Median | Slowest |
| ----------------------------------- | ----- | ----- | ----- | ------ | ------- |
| A checkpoint of a journal of 100    | 165.9 | 171.0 | 170.6 | 170.6  | 171.0   |
| A checkpoint after one update       | 10.46 | 10.68 | 10.73 | 10.68  | 10.81   |
| The first update after a checkpoint | 1.82  | 1.85  | 1.90  | 1.85   | 1.90    |

### What the numbers say against the deadline

An update waits for its answer until the deadline of its query, about 3.5 seconds by default
(`resolution_deadline_ms` of 3,000 and 500 ms more).

An update that changes a zone of 100,000 records, in a set of one million, takes 1.8 seconds. That
is half of the deadline. An update that waits behind one other update has about 1.7 seconds left,
and it takes 1.8. So it gets a late SERVFAIL for a change that applies. An update that waits behind
two others finds its deadline passed, and it is dropped before it writes anything. On this machine,
such a zone takes about one update every 1.8 seconds.

Almost all of the 1.8 seconds is `Zone::update` and `Zones::with_zone`, about 0.7 and 1 second. The
small rest is the append, the sync, the publish, the record of the outcome and the drops inside the
call. An update that changes nothing skips `with_zone`. Its 0.76 seconds hold `Zone::update`, the
drop of the zone that it built, `bound` and the rows of the ledger, and these runs do not split
them. With a warm cache, `bound` takes
0.54 ms, and 1.2 ms with 100 transactions in the journal. So with a warm cache, a cache of the
binding of each zone per revision saves less than 0.1 percent of an update. A cold read of the
journal is not measured, so these runs say nothing of its share.

A checkpoint of a zone of 100,000 records holds the lock of the applier for a long time. It is 10.7
seconds after one update, and 171 seconds after 100. An update that comes while it runs waits past
its deadline in both cases, and answers SERVFAIL. The time grows by about 1.6 seconds per
transaction of the journal, (170.6 - 10.7) / 99. The checkpoint replays the journal from its base
to read the zone at its head (`replay_one`), one transaction at a time. It builds the files once to
check them and once more to stage them (`crates/config/src/command/checkpoint.rs`). These runs do
not split the time between those steps. Since the fold, the replay of the journal costs about one
build of the zone on the journals measured, and a checkpoint of this zone took about 7 to 8 s after
1 and after 100 transactions of one record each (the replay of a journal, below).

A zone of 1,000 records costs 1.9 ms per update in `Zone::update`. The numbers above concern the
largest zones and sets that this server takes. The numbers of the Raspberry Pi are still open.

## The checks of `Zones::with_zone`, on a set of one million records

Measured 2026-10-20 on commit `7c9e87f4` of `main`, in release mode, on the machine of the sections
above, while other builds ran on it (a load average of 5 to 13). The set is the one of
`with_zone/1m` in `crates/zone/benches/update.rs`: ten zones of 100,000 records, and `zone0` after
`replace`. A scratch copy of `crates/zone` timed each check of `Zones::from_shared_after` and of
`check_records` around 9 calls of `with_zone`, and split `check_alias_targets` into its sort and its
loop. No profiler ran, because `perf` is not installed on the machine. The table gives the median
and the slowest of the 9 calls, in milliseconds.

| Check                                    | Median | Slowest |
| ---------------------------------------- | ------ | ------- |
| `with_zone`, the whole call              | 1,042  | 1,117   |
| `check_alias_targets`, all ten zones     | 999    | 1,077   |
| Of it: the sort of the owners, a zone    | 79     | 112     |
| Of it: the loop over the records, a zone | 15     | 42      |
| `check_chains`                           | 36     | 39      |
| `spend`, the budget                      | 5.0    | 5.8     |
| `named`, with the index                  | 0.09   | 0.10    |
| Every other check                        | < 0.01 | < 0.01  |

The check of the alias targets took 96 percent of `with_zone`. It sorted every owner of each zone
by its key. It looked up the zone that answers the owner of each of the 1,000,000 records of the
set, and the zone of each target, 1,000,010 lookups in all. Only 10 records of the set, the NS of
each apex, are of a type whose target the check reads: NS, PTR, SRV and MX.

Since then, the check sorts and looks up only the owners that hold a record of those types. The
benchmark gained a second case for the zones where that is no help, `with_zone/1m-ptr`: the same
set with its last zone replaced by a reverse zone of 100,000 records, a PTR record at the address
of each host of `zone1`, to that host. Both cases ran three times before the change, on `2f72834b`
with the new case added, and three times on the code of the commit that records them:
`cargo bench -p zone --bench update -- with_zone`. Other builds ran on the machine, with a load
average of 5 to 14. `crates/zone` is the same on `7c9e87f4` and on `2f72834b`, as
`git diff --stat 7c9e87f4 2f72834b -- crates/zone` shows nothing, and no commit between `2f72834b`
and that commit changes it. The table gives the median estimate of each run, in milliseconds.

| Case                  | Run 1 | Run 2 | Run 3 | Median |
| --------------------- | ----- | ----- | ----- | ------ |
| `with_zone/1m` before | 1,149 | 1,058 | 1,079 | 1,079  |
| `with_zone/1m` after  | 65.7  | 64.4  | 66.6  | 65.7   |
| `1m-ptr` before       | 1,180 | 1,080 | 1,259 | 1,180  |
| `1m-ptr` after        | 236   | 213   | 235   | 235    |

In `1m-ptr`, the reverse zone still sorts its 100,000 owners and looks up each owner and each
target, and the filter passes over each owner once more. By the difference of the two cases, the
reverse zone took about 210 ms before the change: 1,180 - 1,079 ms more than a zone of hosts, which
took about 108 ms. After it, the reverse zone takes about 175 ms of the 235, with the nine zones of
hosts at about 6.5 ms each. So the extra pass costs less than the spread of these runs, and the
reverse zone is now most of the cost of `with_zone` on such a set. A list of the owners with such
a target, kept in each zone when it is built, would take the sort out, and stays a later choice.

## The chain checks of `Zones::with_zone`, on a set of one million records with 100,000 aliases

Measured 2026-10-22, in release mode, on the machine of the sections above, while other builds ran
on it (a load average of 4 to 13). The benchmark is `crates/zone/benches/update.rs`:
`cargo bench -p zone --bench update -- with_zone/1m-cname`. `with_zone/1m-cname` is the set of
`with_zone/1m` with its last zone replaced by `cnames.test`, 100,000 records with a CNAME at
`alias<n>` to each host of `zone1`. `with_zone/1m-cname-dname` adds one DNAME to that zone, so the
set also counts the DNAME links into each alias. The code before is `257ceedf`, with the benchmark
added. The code after is the commit that records this, which counts the links into each alias by one
pass instead of a sort of the aliases again. The runs took turns, before and after. The table gives
the median estimate of each run, in milliseconds.

| Case                         | Run 1 | Run 2 | Run 3 | Median |
| ---------------------------- | ----- | ----- | ----- | ------ |
| `with_zone/1m-cname` before  | 228   | 223   | 228   | 228    |
| `with_zone/1m-cname` after   | 225   | 220   | 216   | 220    |
| `1m-cname-dname` before      | 526   | 493   | 503   | 503    |
| `1m-cname-dname` after       | 438   | 417   | 426   | 426    |

Without a DNAME, the third pass does not run, and the two codes take the same time within the spread
of the runs. With one DNAME, the second sort of the 100,000 aliases took about 77 ms, which the pass
saves. The rest of the 426 ms is the walk of the made-up names below the DNAME and the count of the
links into each alias, which looks up the ancestors of each alias in `into`. `with_zone` takes a
zone that is already built, so the first step that `Zone::check_chains` now takes once is not in
these numbers.

## The replay of a journal: one by one against the fold

Measured 2026-10-20 on commit `3a700e61` (the code of the commit that records it, before it landed), in release mode, on the machine of the sections above: an AMD
EPYC 9R14 virtual machine with 16 cores and Linux 5.10. Other builds ran on it, at a load average
between 3 and 7. The replay is the one of `09-authoritative-zones/05-dynamic-updates.md`. The
benchmark is `crates/zone/benches/replay.rs`: `cargo bench -p zone --bench replay`. Each run gives
the median estimate of criterion. The table gives the three runs and their median, in milliseconds.

The zone holds 100,000 records, `zone::MAX_RECORDS`: the SOA, the NS of the apex, its address, and
the hosts. Each transaction gives one host a new address and moves the serial on by one, so the zone
keeps its size. `one_by_one` is `Zone::replay` of each transaction in turn, and `fold` is
`Zone::replay_all` of the same journal. `fold_off` folds 100 transactions on a zone that holds every
host from the 40,000th on turned off, about 60,000 records. The benchmark checks the zone of every
case before it times anything: the zone of the replay one by one for 1 and 10, and the zone with
each host moved, read from its text, for every length. A journal of 100 one by one is left out,
because ten samples of it take more than ten minutes.

| Case                   | Run 1 | Run 2 | Run 3 | Median |
| ---------------------- | ----- | ----- | ----- | ------ |
| `replay/one_by_one/1`  | 653   | 630   | 667   | 653    |
| `replay/fold/1`        | 596   | 663   | 623   | 623    |
| `replay/one_by_one/10` | 7,665 | 7,670 | 7,765 | 7,670  |
| `replay/fold/10`       | 617   | 614   | 609   | 614    |
| `replay/fold/100`      | 609   | 622   | 713   | 622    |
| `replay/fold_off/100`  | 261   | 278   | 283   | 278    |

One by one, each transaction costs about 0.77 s, so a journal of 100 costs about 77 s. On these
journals of 1, 10 and 100 transactions of one record each, the fold costs about 0.6 s: one build of
the zone, and a cost for each changed record that these runs do not show. A journal of larger
transactions costs more for its records. The zone of `fold_off` serves about 40,000 records, so its
build costs less. The fold builds the index of its list of records turned off once, and again after
a compaction of the list, and the build of the zone at the head reads the list once more.

`measure_a_checkpoint` of the section above ran once on the same commit, while other builds ran. A
checkpoint of a journal of 100 took 7.87 s, against 170.6 s on `ee76a22`. A checkpoint after one
update took a median of 6.84 s over its 3 checkpoints, the slowest 7.08 s, against 10.68 s. The first
update after a checkpoint took 1.90 s, against 1.85 s. The commits since `ee76a22` changed the
checkpoint too, such as ADR-094, and this one run does not show the cause of the change after one
update.

## Migration 13 of `control.sqlite` on a large ledger

Measured 2026-10-23 in release mode, on commit `15bff0f0` (the code of the commit that records
it, before this section was added). The machine is the one of the sections above: an AMD EPYC
9R14 virtual machine with 16 cores and Linux 5.10. Other builds ran on it, at a load average
between 6 and 16. Migration 13 adds the index of the prune of the ledger (ADR-157). The test is
`migration_13_on_a_large_ledger` in `crates/state/src/control/ledger_prune/tests.rs`, run by hand:

```bash
TADORU_LEDGER_ROWS=1000000 SQLITE_TMPDIR=/tmp/empty-dir cargo test --release -p state \
  migration_13_on_a_large_ledger -- --ignored --nocapture
```

The ledger holds that many finished updates, each with a zone and a place in a journal. Each id
holds 128 bits that look random, as the ids of updates do. The test removes the index and its
version, then times `ControlStore::open`, which runs migration 13, on a file with no free pages.
A thread reads every 2 ms, through the open and the close with its checkpoint, the sum of the
file, its WAL, its shared memory and the temporary files of SQLite. SQLite unlinks a temporary
file once it opens it, so the thread finds them among the open descriptors of the process. The
peak memory is `VmHWM` of the process, reset before the open. The ledger and `SQLITE_TMPDIR` were
on one filesystem.

| Commands  | Open   | Files before | Files after | Peak of the files | Peak temporary files | Peak memory |
| --------- | ------ | ------------ | ----------- | ----------------- | -------------------- | ----------- |
| 100,000   | 0.38 s | 46.4 MB      | 51.7 MB     | 57.1 MB           | 0 MB                 | 42 MiB      |
| 1,000,000 | 4.47 s | 464.3 MB     | 517.6 MB    | 571.4 MB          | 0 MB                 | 208 MiB     |

At 1,000,000 commands the files grow by 53.3 MB for good, the index. At their peak, at the
checkpoint of the close, they hold 107.1 MB more than before: the index in the file and its pages
again in the WAL. While the server runs, the WAL keeps its size after a checkpoint, and it goes when the last
connection closes. The sort of the index fitted in the
memory of the cache, so SQLite wrote no temporary file. Earlier runs of the open on the same
commit took 3.41 s and 4.16 s. The steps of the runner, timed one by one on a copy of the same
ledgers, show where the time goes:

| Commands  | Page cache      | Index  | Check of every foreign key | Commit |
| --------- | --------------- | ------ | -------------------------- | ------ |
| 100,000   | 2 MiB (default) | 0.16 s | 0.49 s                     | 0.09 s |
| 100,000   | 128 MiB         | 0.10 s | 0.15 s                     | 0.10 s |
| 1,000,000 | 2 MiB (default) | 1.25 s | 10.09 s                    | 1.27 s |
| 1,000,000 | 128 MiB         | 0.97 s | 2.23 s                     | 1.37 s |

The slow step is the check of every foreign key, which the runner makes after each migration. It
looks up the command of each zone and each place by the index of the id. Random ids put each
lookup on another page. With the default cache, the open of 1,000,000 commands took 12.76 s, and
11.96 s and 11.80 s on two more runs. So the runner gives the connection a cache of 128 MiB while
its steps run, and the size it had after them. SQLite takes the memory of the sort of the index
from the same size, which the peak memory shows. The plan of the prune set a bound for 1,000,000
commands: under 10 s, and about 15 percent of the file in temporary disk. The part of the peak that goes
again, the WAL, was 53.8 MB, the peak less the files after: 11.6 percent of the file. So the
migration of 1,000,000 commands takes two amounts of disk. The index stays: 53.3 MB, 11.5 percent
of the file. The WAL is temporary: 53.8 MB more while the step runs, 11.6 percent of the file. The
bound counts the temporary part, which is under it.

The file was written just before the open, so the operating system held it in memory. A first
start after an upgrade on a cold disk reads the file first and can take much longer, on slow
storage most of all. A ledger of 1,000,000 commands is about a year of 100 hosts that renew every
hour with no prune. With the prune, a ledger keeps about 7 days of such rows.

## Migration 14 of `control.sqlite` on a large ledger

Measured 2026-10-23 in release mode, on the code of the commit that records it, on top of
`c92e5f46`. The machine is the one of the sections above. Other builds ran on it, at a load average between
3 and 9. Migration 14 adds the column `kept_from` and the two partial indexes of the stamp of the
prune of the ledger (ADR-166). The test is `migrations_of_the_prune_on_a_large_ledger` in
`crates/state/src/control/ledger_prune/tests.rs`, with the method of the section on migration 13
above. `TADORU_LEDGER_FROM` sets the version that the ledger starts at: 13 measures migration 14
alone, and 12 measures migrations 13 and 14 in one open, as a ledger of an older build meets them.

| Commands  | From | Open   | Files before | Files after | Peak of the files | Peak temporary files | Peak memory |
| --------- | ---- | ------ | ------------ | ----------- | ----------------- | -------------------- | ----------- |
| 100,000   | 13   | 0.35 s | 52.4 MB      | 57.3 MB     | 62.2 MB           | 0 MB                 | 42 MiB      |
| 100,000   | 12   | 0.58 s | 46.4 MB      | 56.6 MB     | 62.0 MB           | 0 MB                 | 53 MiB      |
| 1,000,000 | 13   | 4.59 s | 524.7 MB     | 573.0 MB    | 621.7 MB          | 0 MB                 | 200 MiB     |
| 1,000,000 | 12   | 7.44 s | 464.3 MB     | 565.9 MB    | 619.7 MB          | 0 MB                 | 208 MiB     |

The steps one by one, on a copy of the ledger of 1,000,000 commands:

| From | Page cache      | Statements | Check of every foreign key | Commit |
| ---- | --------------- | ---------- | -------------------------- | ------ |
| 13   | 2 MiB (default) | 1.47 s     | 9.69 s                     | 0.41 s |
| 13   | 128 MiB         | 1.54 s     | 2.41 s                     | 1.71 s |
| 12   | 2 MiB (default) | 2.73 s     | 9.89 s                     | 0.56 s |
| 12   | 128 MiB         | 2.43 s     | 6.61 s                     | 1.99 s |

From 12, the runner checks every key twice, once after each migration. At 1,000,000 commands,
migration 14 alone keeps 48.3 MB for good, 9.2 percent of the file. That is the index of the rows
with no stamp. The index of the rows with a stamp starts empty. The part of the peak that
goes again, the WAL, was 48.7 MB, 9.3 percent of the file. From 12, the two migrations keep
101.6 MB for good and take 53.8 MB more for a while, 11.6 percent of the file. Each open is under
the bound of the plan of the prune: under 10 s, and under 15 percent of the file in temporary
disk. The steps one by one ran on a copy of the ledger under load, so their sum can pass the time
of the open. The file was in memory before the open, so a cold disk takes longer, as the section on
migration 13 says.

### One batch of the prune of the ledger

The same test then times one batch of `ControlStore::ledger_batch` on the migrated ledger, with the
page cache of a store, 2 MiB. The first batch stamps 1,000 rows of the backlog. Then every row gets
an old stamp, and the WAL is checkpointed. A batch past the start hold then deletes rows with their
zones and places. The WAL is read after each batch. The first runs deleted 1,000 rows a batch. The
batch now deletes at most 100 (ADR-166 point 3), and the second runs measure that, at a load average
between 3 and 17.

| Commands  | Stamp 1,000 | WAL after | Delete 1,000 | WAL after | Delete 100 | WAL after |
| --------- | ----------- | --------- | ------------ | --------- | ---------- | --------- |
| 100,000   | 0.09 s      | 4.2 MB    | 0.72 s       | 20.6 MB   | 0.06 s     | 2.6 MB    |
| 1,000,000 | 0.09 s      | 4.2 MB    | 1.19 s       | 25.1 MB   | 0.04 s     | 2.6 MB    |

A delete of 1,000 rows held the lock of the applier for about a second on a large ledger. Each delete
updates eight indexes of `commands` and the indexes of its zones and places, and the ids are random.
So the delete takes at most 100 rows of the allowance, and a batch holds the lock for about 0.1 s,
whether it stamps 1,000 rows or deletes 100. While a backlog of stamps waits, the stamps take the allowance
first, so the deletes wait for them. After an upgrade, the start hold of 7 days covers that.

## Migration 15 of `control.sqlite` on a large ledger

Measured 2026-10-23 in release mode, on the code of the commit that records it, on top of
`f724c649`, on the same machine, with other builds running. Migration 15 drops the index of
migration 13, which no query reads after ADR-166. The test is the one of the two sections above,
on a ledger of 1,000,000 commands. `TADORU_LEDGER_FROM` 14 measures migration 15 alone, 13
measures migrations 14 and 15 in one open, and 12 measures 13, 14 and 15, as a ledger of a build
before the prune meets them.

| From | Open    | Files before | Files after | Peak growth | Peak temporary files | Peak memory |
| ---- | ------- | ------------ | ----------- | ----------- | -------------------- | ----------- |
| 14   | 2.34 s  | 578.2 MB     | 578.2 MB    | 1.6 MB      | 0.8 MB               | 139 MiB     |
| 13   | 7.43 s  | 524.7 MB     | 573.0 MB    | 97.8 MB     | 0.7 MB               | 200 MiB     |
| 12   | 10.45 s | 464.3 MB     | 565.9 MB    | 155.5 MB    | 0.1 MB               | 208 MiB     |

The drop itself takes about 0.1 s. The runner checks every foreign key after each migration, and
that check takes about 2.2 s here with the page cache of the runner, so migration 15 adds about
2.5 s to each chain. From 12, the open passes the bound of the plan of the prune, under 10 s, by
0.45 s. The maintainer chose on 2026-10-23 to keep the check after every migration. A skip that
is safe needs the authorizer hook of SQLite, for a gain of a few seconds once per upgrade. The part of the peak that goes again stays under 15 percent of the file in each chain:
from 12, the three migrations keep 101.6 MB for good and take 53.9 MB more for a while, 11.6
percent of the file. With the index gone, a batch that deletes 100 rows takes 0.03 s and leaves
2.1 MB of WAL, and a batch that stamps 1,000 rows takes 0.10 s.

## The check of the changes of records at a start

Measured 2026-10-24 in release mode, on the code of the commit that records it, on top of
`9f26ccd2`, on the machine of the sections above (16 cores of an AMD EPYC 9R14), at a load average
of about 1.5. Each start reads every row of `record_changes` with a place in one statement, and
decodes each row whole by the decoder of the read of one row. It reads the journal of each zone with
rows once, syncs its file first, finishes its new journal, and checks each settled row against it
(tasks 8a4c, 8a4d and 8a4g of `07-zone-types.md`, reviews R8Q-007, R8A-009 and R8AA-011). The test
is `the_start_checks_a_full_window` in `crates/config/src/command/record_recovery/tests.rs`. It spreads
the rows over the zones, gives the journal of each zone one frame for each of its rows, each row
settled `applied` at its frame, and times the read of the rows alone and the whole of `recover`.
`TADORU_RECOVERY_ROWS` sets the count of rows, and `TADORU_RECOVERY_ZONES` the count of zones. 20,000
is the quota of the server for rows that wrote a journal, in the window of 24 hours, so a start
meets no more than that and the rows that the prune has not reached yet.

| Rows   | Zones | Journals | Read of the rows | `recover` |
| ------ | ----- | -------- | ---------------- | --------- |
| 20,000 | 1     | 1.8 MB   | 0.25 s           | 0.53 s    |
| 20,000 | 4     | 1.8 MB   | 0.25 s           | 0.57 s    |
| 50,000 | 1     | 4.5 MB   | 0.63 s           | 1.35 s    |
| 50,000 | 4     | 4.5 MB   | 0.64 s           | 1.41 s    |

50,000 is the bound of the pinned commands of the server, past which no change of records that
writes a journal starts. The setup copies one landed row in one transaction of the ledger, past its
triggers, and took 5 s and 13 s, which the start does not pay. The time of `recover` grows with the
rows and the frames, once each: 2.5 times the rows took 2.5 times as long. Each zone with rows adds
about 12 ms at 20,000 rows: the two syncs of its file, the finish of its new journal and its own
reading. The decode of each row whole, which the review asked for, costs about a third more in the
read of the rows than the read of 2026-10-23, at 0.18 s and 0.47 s.

## The readers of a journal: the check of form record by record

Measured 2026-10-25 in release mode, on the machine of the sections above, at a load average of 1.8
to 5. "After" is the code of the commit that records it, on top of `fb16e7cc`: its tree of
`crates/zone` is `8b1de57b`. "Before" is `fb16e7cc` with four files of that
commit added: the benchmark, its `[[bench]]` entry, and the memory test with its harness. The
readers are the ones of `09-authoritative-zones/05-dynamic-updates.md` and ADR-171. Before, each
frame was decoded with every record owned. Then it was written again whole for the check of its
form. Now each record is written again on its own, and `Frames` keeps no record.

The benchmark is `crates/zone/benches/journal.rs`: `cargo bench -p zone --bench journal`. Each run
gives the median estimate of criterion. The journals:

- `short`: one change that removes 100,000 addresses, as a rollback of a full zone writes, 3 MB.
- `large`: one change that removes 64 records of 65,535 octets, 4.2 MB.
- `updates`: 1,000 changes that each move one host to a new address.

Before:

| Case             | Run 1    | Run 2    | Run 3    | Median   |
| ---------------- | -------- | -------- | -------- | -------- |
| `read/short`     | 15.53 ms | 15.63 ms | 15.44 ms | 15.53 ms |
| `frames/short`   | 17.41 ms | 17.49 ms | 17.59 ms | 17.49 ms |
| `read/large`     | 1.873 ms | 1.864 ms | 1.883 ms | 1.873 ms |
| `frames/large`   | 1.886 ms | 1.917 ms | 2.005 ms | 1.917 ms |
| `read/updates`   | 837 µs   | 832 µs   | 838 µs   | 837 µs   |
| `frames/updates` | 827 µs   | 827 µs   | 834 µs   | 827 µs   |

After:

| Case             | Run 1    | Run 2    | Run 3    | Median   | Change |
| ---------------- | -------- | -------- | -------- | -------- | ------ |
| `read/short`     | 16.87 ms | 16.81 ms | 16.68 ms | 16.81 ms | +8%    |
| `frames/short`   | 11.96 ms | 11.89 ms | 11.87 ms | 11.89 ms | -32%   |
| `read/large`     | 1.156 ms | 1.138 ms | 1.132 ms | 1.138 ms | -39%   |
| `frames/large`   | 1.056 ms | 1.073 ms | 1.075 ms | 1.073 ms | -44%   |
| `read/updates`   | 663 µs   | 617 µs   | 636 µs   | 636 µs   | -24%   |
| `frames/updates` | 461 µs   | 462 µs   | 461 µs   | 461 µs   | -44%   |

`read/short` ran twice more, back to back with the build before. It took 15.57 ms and 15.56 ms
before, and 16.89 ms and 17.01 ms after. So the reading that keeps every record of short records
costs 8% more. It now writes each record again into a small buffer and hands the record on to be
kept, where it wrote the whole frame once. Every other case got faster. The write of a whole frame
is gone, and `Frames` makes no owned name and no list.

The peak of memory of each reader over one frame comes from `measure_the_peaks_of_the_readers` in
`crates/zone/tests/memory.rs`:
`cargo test -p zone --release --test memory -- --ignored --nocapture measure_the_peaks`. It is the
rise of `VmHWM` in a fresh child process, in MB.

| Frame                                         | Octets | `Frames` before | after | `read` before | after |
| --------------------------------------------- | ------ | --------------- | ----- | ------------- | ----- |
| 500,000 short records                         | 9.0    | 106.1           | 9.2   | 97.1          | 87.9  |
| 256 records of 65,535 octets                  | 16.8   | 50.4            | 16.9  | 33.5          | 16.8  |
| 64 SVCB of 32,764 protocols, 64 APL of 16,383 | 8.4    | 167.9           | 9.4   | 159.5         | 151.0 |

`Frames` now holds the frame and one decoded record. It held three times a frame of large records.
It held twelve to twenty times a frame of short records, or of records of the worst shape. `read`
holds the data of large records once, where it held them twice. It still keeps every decoded
record. A short record of 18 octets takes about 176. Records of SVCB and APL of the worst shape
take about 18 times their octets. A task of `10-dynamic-updates-later.md` audits the callers of
`read` that take no record.

## The readers of a journal: the outline

Measured 2026-10-25 in release mode, on the machine of the sections above, at a load average of
about 1 to 4. "After" is the code of the commit that records it, on top of `5d43eaad`. "Before" is
`5d43eaad` with the test module of that commit added,
`crates/config/src/command/updates/tests/outline.rs`, and its `mod` line. The readers are the ones
of `09-authoritative-zones/05-dynamic-updates.md`: a reader that takes no record reads the outline
of the journal, and the replay reads every record with the outline in one pass (review JFFP-007).

The start and the update come from `measure_a_start_and_an_update`:
`cargo test --release -p config --lib -- --ignored measure_a_start_and_an_update --nocapture`. The
peak is the rise of `VmHWM` in a fresh child process over the whole start, in MB. The time of a
start is the median of three starts in the parent, each timed from the open of the manager to the
publish of the replay, before the manager drops. The time of an update is the median of three. Each
sample of an update makes its own journal of 999 frames first, checks that the zone is not due for
a checkpoint, and times the update alone. Each line is the median of three runs of the measure.
The journals:

- `past`: 50 updates of 1,000 addresses each, past the base of the zone, about 2.2 MB. The start
  replays the 50 frames.
- `below`: the same journal after a checkpoint, so that its base is its head. The start replays
  no frame.
- `update`: 999 updates of one address past the base, below the trigger of 1,000.

| Case                          | Before            | After             | Change           |
| ----------------------------- | ----------------- | ----------------- | ---------------- |
| start, `past`                 | 299 ms, 161.8 MB  | 294 ms, 150.0 MB  | -2%, -11.7 MB    |
| start, `below`                | 198 ms, 83.7 MB   | 188 ms, 72.0 MB   | -5%, -11.8 MB    |
| an update after 999 frames    | 14.7 ms           | 11.4 ms           | -22%             |

The start held two decoded readings of the journal at once: one for the lost rule of ADR-079, and
one for the replay. It holds one now. It also held two copies of the file, and drops the first now.
The 11.7 MB that it no longer holds are one decoded reading of 50,000 short records, about 9.5 MB,
and one copy of the file, 2.2 MB. The replay still decodes every record of the journal, those below
its floor too, which the start of `below` shows: it replays nothing and holds the same decoded
reading. The zone of 50,000 records takes the rest of the peak. An update decoded its whole
journal, and wrote each frame past the base again to learn its length. It reads the outline now.
The times of the start vary by a few percent from run to run, so its change is small next to that.

The memory test `an_update_holds_no_record_of_its_journal` holds the update to it. Over a journal
whose last frame removes 500,000 short records, 9.0 MB, the update held 96.4 MB before and 9.0 MB
after: the octets of the file once. The test fails on the build before.

The readers of one journal, from `cargo bench -p zone --bench journal`, the median estimate of
criterion, the median of three runs. The journals are those of the section above.

| Case               | Before   | After    |
| ------------------ | -------- | -------- |
| `read/short`       | 17.04 ms | 16.96 ms |
| `frames/short`     | 11.85 ms | 11.86 ms |
| `outline/short`    |          | 11.65 ms |
| `read/large`       | 1.144 ms | 1.153 ms |
| `frames/large`     | 1.039 ms | 1.080 ms |
| `outline/large`    |          | 843.5 µs |
| `read/updates`     | 650.0 µs | 630.2 µs |
| `frames/updates`   | 459.6 µs | 460.6 µs |
| `outline/updates`  |          | 449.1 µs |

`read` costs the same: it runs the one loop of the outline now. The outline costs 27% to 31% less
than `read`. It checks every record as `read` does, and keeps none.

## The offsets table of the name writer: a scan against a byte-keyed map

Measured 2026-10-27 in release mode, on the code of the commit that records it, on top of
`ad5e4115`. The machine is an AMD EPYC 9R14 with 16 cores, Linux 5.10. Other builds ran beside it, at
a load average of 3 to 4, so the scan moves by up to 25 percent from run to run, and the map by less
than 3. Each process was pinned to one core. The numbers come from
`cargo test --release -p dns-proto --lib -- --ignored measure_the_offsets_table --nocapture`, which
is `crates/dns-proto/src/compress.rs`, three runs and the median of the three. Each figure in a run
is the median of seven timings, and the two figures of the whole writer the median of five.

The question is the one `02-name-compression.md` left open. `NameOffsets` keeps a vector of
offsets and scans it, comparing the candidate with the bytes already in the output buffer, label
by label, and following a pointer where it meets one. The other side is a `HashMap` keyed by the
bytes of the suffix, which allocates one key per entry and stops learning at the same 256
entries. It runs with SipHash, the default, and with FNV-1a, which the test writes out itself so
that it adds no dependency. Both sides walk a name one suffix at a time, and every name is parsed
once before the timing, so neither side pays for the parse. The test
`the_map_walk_writes_what_the_table_writes` checks that the map walk writes the same bytes as
`Name::write_compressed`, chains included. The walk of the map has no chain depths, so it is a
little cheaper than a real map table would be.

Four kinds of name fill a table of 256 entries:

- Hosts of 24 bytes under `example.com`, such as `mail-server-cluster-0001`. Any two share their
  first 20 bytes, so a comparison reads far into a label before it fails. 254 hosts and the two
  entries of `example.com` fill the table.
- Long names: `a.a. ... a.a.` of 127 labels, the most a name can hold, and `a.a. ... a.b.` of 127
  labels, and two names of one label. The entries are the suffixes of the long names, 127 and 126
  labels down to 1. A candidate of 127 labels, `a.a. ... a.z.`, shares its leading labels with
  every entry for as long as the entry lasts.
- Long names as chains: the same 256 entries, written the way a message writes them when the longer
  names come last. A name of 120 labels in full, then each longer name as a label and a pointer to
  the one before, up to 127 labels. The seven longest names of each run are chains of 1 to 7 pointers,
  which is as deep as the chain limit of 8 offers as a target.
- Chains of 8: 32 groups of 8 names, each a label and a pointer to the one before, so the depths
  run from 0 to 7. The candidate shares 7 labels with the entries and differs in the last.

Lookups, in nanoseconds for one call of `find`:

| Case                                          | Entries | Offsets | SipHash map | FNV map |
| --------------------------------------------- | ------- | ------- | ----------- | ------- |
| Hosts, miss that shares 20 bytes              | 16      | 93      | 23          | 41      |
| Hosts, miss that shares 20 bytes              | 64      | 383     | 23          | 41      |
| Hosts, miss that shares 20 bytes              | 256     | 1,475   | 23          | 41      |
| Hosts, miss that differs in the first byte    | 256     | 1,235   | 22          | 41      |
| Hosts, hit on the first host                  | 256     | 18      | 27          | 39      |
| Hosts, hit on the last host                   | 256     | 1,555   | 26          | 39      |
| Long names, miss, 126 labels shared           | 256     | 60,263  | 63          | 273     |
| Long names, miss, first label differs         | 256     | 1,177   | 64          | 280     |
| Long names as chains, miss, 126 labels shared | 256     | 63,744  | 64          | 274     |
| Chains of 8, miss, 7 labels shared            | 256     | 6,308   | 21          | 20      |

Writing names, in nanoseconds for one name written:

| Case                                                 | Offsets   | SipHash map | FNV map |
| ---------------------------------------------------- | --------- | ----------- | ------- |
| 30 writes of 10 hosts, from an empty start           | 66        | 80          | 101     |
| 2,000 late hosts, full table of hosts                | 1,522     | 50          | 61      |
| 8 late names of 8 labels, full table of chains       | 38,312    | 186         | 191     |
| 8 late names of 127 labels, full table of long names | 5,476,441 | 5,589       | 19,101  |
| The same, the longest names as chains                | 6,912,524 | 5,566       | 18,907  |

A late name is one that comes after the table filled, so none of them is ever recorded and each
write is a miss that every entry has to refuse. A name of 127 labels is 127 suffix lookups, one for
each label that misses. Whole answers, through `write_within`, in milliseconds for one query, with
the two long names first and 246 names of 125 labels after them, each in a set of its own:

| Limit                | Milliseconds |
| -------------------- | ------------ |
| 1232, a UDP datagram | 34.6         |
| 65,535, a stream     | 2,611        |

**The scan is right for a small message.** For the 10 hosts of a small answer it is the fastest of
the three, 66 ns a name against 80 for the map with SipHash, with the runs of the scan at 66 to 67
and those of the map at 78 to 80. It allocates nothing per name. The cached target of 512 byte
answers writes a few names, so this is the case that the server lives in. FNV loses to SipHash
because it hashes one byte at a time, and a name is tens of bytes.

**Inside one label, a shared prefix costs nothing extra.** A miss that shares 20 bytes costs the
scan no more than one that differs in the first byte (1,475 against 1,235 for 256 entries), because
the comparison of a label is a slice comparison that reads the whole label either way. That is the
case the design text feared, and it is not the bad one.

**The bad case is many labels in a full table.** The scan compares label by label, so it pays once
for each label an entry shares with the candidate. The test
`a_miss_on_names_of_many_labels_compares_up_to_every_label_of_every_entry` counts these, which does
not move with the load of the machine. One lookup of the candidate above makes 16,384 label
comparisons: 8,254 for the entries that end in `a`, 8,128 for those that end in `b`, and 2 for the
short ones. It costs 60 microseconds, about 3.7 ns a comparison, against 63 nanoseconds for the map,
which is 950 times. Written as chains, the same lookup makes the same comparisons and follows 56
pointers, and costs 64 microseconds. A name of 127 labels that misses everywhere is 127 lookups,
1,390,015 comparisons, and 5.5 milliseconds, against 5.6 microseconds for the map. As chains it
costs 6.9 milliseconds. The pointers of the chains of 8 cost less, 6.3 microseconds for one lookup,
about 25 ns for each entry: a pointer adds a jump and not the comparison of a label.

These are close to the worst case that a table of 256 entries can be made to cost, and that case is
bounded by arithmetic. No entry is walked past the end of the candidate, so a lookup makes at most
256 times 127 comparisons, which is 32,512, and a name of 127 labels at most 256 times (1 + 2 + ...
+ 127), which is 2,080,768, or about 8 milliseconds at this speed. The entries are suffixes of names,
which shorten by one label each, and a pointer chain adds at most seven entries to a run, so a fill
cannot reach the bound. The fill above reaches half of it: 16,384 and 1,390,015.

The limit of 256 entries bounds one lookup, not a message. A name of 127 labels is 255 bytes, so a
message of 65,535 bytes holds about 246 of them, and about 31,000 suffix lookups. Written through
`write_within`, which writes the answer once to find where it overflows and once more without the
record that did, a stream message of that kind costs 2.6 seconds, on this machine. A datagram of
1232 bytes holds four such records. The writer finds the overflow at the fifth and writes the first
four again, which is about six name writes of the long kind, and takes 35 milliseconds. A cached or
forwarded answer with such names costs that much on every query that it answers.

Who supplies the names and who makes the server write them are two parties. The owner of a zone
that this server serves, or an upstream that it forwards to, supplies the names, and a long name
costs the owner a few labels. Any client that the server answers can ask for them, over any
transport, and makes the server pay: 35 milliseconds over UDP, and over a stream transport (TCP,
DoT, DoH, DoQ) the whole cost of the message, with padding on an encrypted transport writing
the plan again, up to three more times (`08-encrypted-transports/05-padding.md`). The message needs the two long names
first, to fill the table, and every other name must differ from them. This is open, and is an item of
`02-name-compression.md`. The choices are a cap on the work for one name, or a map in place of the
scan once the table is large. The suffix index of the next section closed it.

## The offsets table of the name writer: a suffix index against the scan

Measured 2026-10-28 in release mode, on the code of the commit that records it, on top of
`70572373`, on the machine of the section above. Other builds ran beside it, at a load average of 2
to 3, and each process was pinned to one core. The command and the method are those of the section
above: three runs, the median of the three, each figure the median of seven timings. The counters
of comparisons that the tests turn on are off in these runs.

The scan is the old table, kept in `crates/dns-proto/src/compress/scan.rs` to hold the index to it,
so its figures in the first and the last table are measured here, beside the index. The maps are
the walks of the section above, which skip the chain depths, so they are a little cheaper than a
real map table would be. The scan figures of whole answers through `write_within` are not measured
here: the writer has only the index now, and they come from the section above.

The index keeps a node for each distinct name in the message: one label, and the name it is a label
of. A write walks the candidate from its last label, one child a level, and stops at the first
miss. `02-name-compression.md` has the design. It writes the same bytes as the scan.

Writing names, in nanoseconds for one name written:

| Case                                                 | Index | Scan      | SipHash map | FNV map |
| ---------------------------------------------------- | ----- | --------- | ----------- | ------- |
| 30 writes of 10 hosts, from an empty start           | 88    | 72        | 79          | 101     |
| 2,000 late hosts, full table of hosts                | 1,293 | 1,915     | 50          | 61      |
| 8 late names of 8 labels, full table of chains       | 173   | 40,745    | 185         | 191     |
| 8 late names of 127 labels, full table of long names | 361   | 6,586,362 | 5,527       | 18,879  |
| The same, the longest names as chains                | 367   | 6,610,176 | 5,562       | 18,861  |

Whole answers through `write_within`, the answer of the section above, in milliseconds:

| Limit                | Scan, from the section above | Index |
| -------------------- | ---------------------------- | ----- |
| 1232, a UDP datagram | 34.6                         | 0.2   |
| 65,535, a stream     | 2,611                        | 0.5   |

A message of 65,535 bytes on many siblings, in microseconds for the message: 240 names of one label
of 63 bytes under `p.`, any two of which share 62 bytes, then `q.`, then about 3,100 records of 16
bytes whose name is one of the siblings:

| Name of the records                             | Index | Scan  | SipHash map |
| ----------------------------------------------- | ----- | ----- | ----------- |
| The oldest sibling, the last the index looks at | 3,974 | 70    | 119         |
| The newest sibling, the last the scan looks at  | 170   | 5,733 | 118         |

**The index is right for the bad case.** A late name of 127 labels costs 361 ns, against 6.6
milliseconds for the scan in these runs, about 18,000 times less, and 15 times less than the map.
The section above measured the scan at 5.5 milliseconds for the same name; the scan moves with the
load more than the others. The answer that took 2.6 seconds over a stream transport takes half a
millisecond. The test `the_index_writes_a_late_name_of_many_labels_in_four_comparisons` counts the
work, which does not move with the load: 4 label comparisons of 2 bytes each, against 1,390,015 for
the scan on the same name.

**It costs a small message more.** The 10 hosts of a small answer cost 88 ns a name against 72 for
the scan in these runs, 23 percent more. Earlier runs gave 86 against 73 at a load of 7, 18 percent,
and 81 to 84 against 59 to 64 at a load of 1, 27 to 42 percent. Part of the difference is the read
back: before the writer emits a pointer, it compares the copy at the target with the suffix, so
that a defect of the index can only cost compression. Without it the index took 72 ns at a load of
1, so the read back is about 10 ns of it. A first version also set up a slot for each of 127 labels
on the stack for every name, and took 117 ns; the slots now live in the table.

**Many siblings stay linear.** Under one parent, the index compares a name with each sibling until
it finds it, newest first, as the scan compared it with each entry, oldest first. Each structure has
an order that it pays for: 4.0 milliseconds for the message of the index, 5.7 for the scan, about
1.3 microseconds a record, against 0.12 milliseconds for the map, which is 33 times less. The
siblings here are labels of 63 bytes that share 62, so each comparison reads the whole label. The
test `many_siblings_cost_the_index_a_comparison_each` counts it: a hit on the oldest of 240
siblings is 245 label comparisons and 15,431 bytes. That case is open in `02-name-compression.md`.

## The digest of the content of a zone

Measured 2026-10-28 in release mode, on the machine of the sections above, at a load average of 2
to 2.4. The code is the commit that records it, on top of `dfe8be34`. The digest is the one of
`12-zone-replication/01-serial-witness.md` and ADR-194 Decision 3: the wire form of each record,
sorted, and hashed with BLAKE3 after the count and the lengths. The benchmark is
`crates/zone/benches/digest.rs`: `cargo bench -p zone --bench digest`. Each run gives the median
estimate of criterion.

A zone of each size holds exactly that many records: the SOA, the NS of the apex and its address,
and the hosts, two labels below the apex. The benchmark checks the size before it times anything.

| Case          | Run 1    | Run 2    | Run 3    | Median   |
| ------------- | -------- | -------- | -------- | -------- |
| `digest/1k`   | 193.1 µs | 195.5 µs | 191.8 µs | 193.1 µs |
| `digest/10k`  | 2.994 ms | 3.005 ms | 2.991 ms | 2.994 ms |
| `digest/100k` | 53.81 ms | 54.50 ms | 53.40 ms | 53.81 ms |

The digest of a zone of 100,000 records, `zone::MAX_RECORDS`, costs about 54 ms. The design
estimated 50 ms. One build of such a zone costs about 600 ms (ADR-095), so the digest adds about a
tenth to each publish of a full zone. The cost grows faster than the records: ten times the records
of 10,000 cost eighteen times as much. The sort of the forms and their many small allocations are
the likely cause, and these runs do not split the time between the steps. An earlier run at a
load of 7 to 11 gave 59 ms for 100,000 records.

## The store of TLS sessions of DoT and DoH

Measured 2026-10-29 in release mode, on the machine of the sections above: an AMD EPYC 9R14
virtual machine with 16 cores and Linux 5.10, at a load average of 3 to 6. The source measured is
that of `ee82dd89`, a commit of the lane on top of `76734014`. The commit that records this
section differs from it in comments and text alone. The store is `server::sessions::Sessions` of
ADR-175. The measurement is the ignored test `measure_the_store` in
`crates/server/src/sessions/tests.rs`: `cargo test --release -p server --lib measure_the_store -- --ignored --nocapture`.

It measures three things:

1. Full TLS 1.3 handshakes on one thread, in memory, the client side included. The first 4096
   fill an empty store, and the next 1000 each push out the oldest entry.
2. A store filled to 4096 entries, and eight threads that each put 100,000 keys of their own, so
   every put pushes out an entry under the one lock.
3. A store of 4096 entries that all end at once, and the one call that drops them. Each run does
   this 20 times and gives the median.

| Case                                     | Run 1    | Run 2    | Run 3    |
| ---------------------------------------- | -------- | -------- | -------- |
| Handshakes that fill the store, a second | 3057     | 3047     | 3056     |
| Handshakes that each evict, a second     | 3028     | 3057     | 3058     |
| An evicting put over 8 threads           | 1.38 µs  | 1.55 µs  | 1.44 µs  |
| The expiry of 4096 entries in one call   | 974 µs   | 938 µs   | 942 µs   |

One thread fills the store in about 1.3 seconds, so a flood of new clients pushes out every
session in about a second, and a larger store only delays that. An eviction adds little to a
handshake: about 1.5 µs a put with eight threads on the lock, against about 330 µs for a
handshake. The handshake that drops a whole store at once waits about 1 ms, once per 12 hours at
most.

## The store of TLS sessions with its parts and its limits

Measured 2026-10-30 in release mode, on the machine of the sections above: an AMD EPYC 9R14
virtual machine with 16 cores and Linux 5.10, at a load average of 2 to 3. The source measured is
that of this commit. The store is `server::sessions::Sessions` of ADR-305: two parts, a limit per
address and per prefix, and an index of the serials of each address and each prefix, whose lists
give their room back as they empty. The measurements are the ignored tests `measure_the_store`,
`measure_the_memory_of_the_worst_store` and `measure_the_memory_of_a_usual_store` in
`crates/server/src/sessions/tests.rs`, each run as
`cargo test --release -p server --lib NAME -- --ignored --nocapture`.

The memory is the growth of the resident size while eight full stores of 4096 sessions are built,
half of them resumed, divided by eight. The worst case gives each session 512 octets, the largest
the store takes, and an address and a prefix of its own, and the lists of 3840 of those addresses
and prefixes first held 32 and 256 sessions, which the store then took back. That is the most an
attacker gets from many prefixes. The usual case gives each session 200 octets, from 256 addresses
in 16 prefixes, so each address holds 16 sessions and each prefix 256. The lock is eight threads
that each put 100,000 sessions into a full store, from addresses of their own, so each put pushes
out an entry of the full store, or from one address each, so each put pushes out an entry of that
address.

| Case                                       | Run 1    | Run 2    | Run 3    |
| ------------------------------------------ | -------- | -------- | -------- |
| Handshakes that fill the store, a second   | 3056     | 3050     | 3046     |
| Handshakes that each evict, a second       | 3053     | 3051     | 3052     |
| A put of a full store over 8 threads       | 2.81 µs  | 2.65 µs  | 2.54 µs  |
| A put of a full address over 8 threads     | 3.01 µs  | 3.03 µs  | 2.90 µs  |
| The expiry of 4096 entries in one call     | 1545 µs  | 1556 µs  | 1536 µs  |
| A full store, worst case                   | 5.77 MB  | 5.75 MB  | 5.73 MB  |
| A full store, usual case                   | 2.68 MB  | 2.69 MB  | 2.72 MB  |

A full store holds about 6 MB at worst and about 3 MB for sessions of a usual size, so DoT and DoH
hold about 12 MB at worst together. ADR-175 estimated 3 MB at worst for the store before, and
ADR-305 records the new bound. The values are 2.1 MB of the worst case. Each map of 4096 entries
takes 8192 slots, the map of entries about 0.9 MB of them, and the maps of 4096 addresses and 4096
prefixes about 0.6 MB each. The resident size also keeps what the allocator held for the sessions
that the store took back, and the smaller tables that each map left when it grew. Before the lists
gave their room back, the same worst case held 14.3 MB a store, because each list kept the room of
its 32 or 256 sessions. A put costs about twice what it cost before, 3 µs against about 330 µs for
a handshake, and a put of a full address, which scans its 32 entries, costs the same. The expiry
of a whole store takes about 1.5 ms, once per 12 hours at most.

## The store of TLS sessions with an index on each clock

Measured 2026-11-02 in release mode, on the machine of the sections above, at a load average of 12
to 24 from other builds. The source measured is that of this commit, and the base is `edf34842`,
built and run in turn under the same load. The store now keeps the start of each chain on the
wall clock as well as on the monotonic clock, so it drops the session that ends first by both
(`08-encrypted-transports/01-dot.md`, R-TLS2-001). The tests and the command are those of the
section above.

| Case                                       | Base, runs 1 to 3          | This commit, runs 1 to 3   |
| ------------------------------------------ | -------------------------- | -------------------------- |
| Handshakes that fill the store, a second   | 2998, 3041, 3046           | 3036, 3039, 3002           |
| A put of a full store over 8 threads       | 1.25, 2.32, 3.15 µs        | 1.51, 1.69, 2.70 µs        |
| A put of a full address over 8 threads     | 1.69, 3.12, 2.93 µs        | 2.37, 3.02, 4.09 µs        |
| The expiry of 4096 entries in one call     | 1627, 1622, 1546 µs        | 1764, 1681, 1793 µs        |
| A full store, worst case                   | 5.77, 5.76, 5.73 MB        | 6.11, 6.13, 6.12 MB        |
| A full store, usual case                   | 2.69, 2.70, 2.70 MB        | 2.92, 2.92, 2.92 MB        |

The second index costs about 0.35 MB a full store at worst and 0.2 MB in the usual case, so a
store holds about 6 MB at worst, the figure of ADR-305, and DoT and DoH about 12 MB together. The
put costs spread with the load more than they differ, and stay under 5 µs against about 330 µs for
a handshake. The expiry of a whole store takes about 10 percent longer, under 2 ms, once per 12
hours at most.

## The footprint of one version of a zone

Measured 2026-10-31 in release mode, on the machine of the sections above (16 cores of an AMD EPYC
9R14, glibc 2.26, Linux 5.10), at a load average of 3 to 4. The code is commit `cbabca7f`, which
adds the charge, with the test of the commit that records this section, on top of `0a11710f`. The
charge is `Zone::footprint` of `12-zone-replication/02-axfr.md`, "The
retained memory": every heap field of a zone at its capacity, each block rounded by
`dns_proto::heap_block` as glibc lays it out, each hash table by its buckets after the maps are
settled, each record by `Record::heap_bound`, and one 32nd more for the room that the allocator
keeps between the blocks.

The memory comes from `crates/zone/tests/footprint.rs`:
`cargo test -p zone --release --test footprint -- --ignored --nocapture measure_the_footprint`.
Each case runs in a fresh child process. The child reads the zone six times and keeps every
version, and reads `VmRSS` after each. The first version fills the free lists of the allocator, so
each of the five later versions gives a step. The table gives the largest step, which is what the
test gates. Each zone holds the SOA, the NS of the apex and its address, and the lines of its shape:

- `flat`: one A record at each owner.
- `dense`: ten A records at each owner.
- `deep`: one A record at each owner `xN.yN.zN`, so each record makes three names.
- `txt`: one TXT record of 1,004 octets at each owner.
- `timed`: `flat` with a `;refreshed=` mark on each record.
- `cuts`: a cut with its NS record and the A record of its server below it.
- `svcb`: an SVCB record of 32,764 ids of one octet, the most that its data holds.
- `apl`: an APL record of 16,383 prefixes of no octet, the most that its data holds.

Three runs. The charge is the same in each, and the largest step differs by less than 1 percent in
every row, so the table gives the first run.

| Case           | Records | Names   | Largest step | Footprint  | Ratio | Step a record | Step a name |
| -------------- | ------- | ------- | ------------ | ---------- | ----- | ------------- | ----------- |
| `flat` 1k      | 1,003   | 1,002   | 823,296      | 835,131    | 1.01  | 820           | 821         |
| `flat` 10k     | 10,003  | 10,002  | 7,766,016    | 8,004,975  | 1.03  | 776           | 776         |
| `flat` 100k    | 100,000 | 99,999  | 75,190,272   | 77,521,801 | 1.03  | 751           | 751         |
| `dense` 100k   | 100,000 | 10,002  | 26,972,160   | 27,803,754 | 1.03  | 269           | 2,696       |
| `deep` 100k    | 100,000 | 299,993 | 92,930,048   | 95,829,129 | 1.03  | 929           | 309         |
| `txt` 20k      | 20,003  | 20,002  | 36,081,664   | 37,123,383 | 1.03  | 1,803         | 1,803       |
| `timed` 100k   | 100,000 | 99,999  | 91,865,088   | 92,911,747 | 1.01  | 918           | 918         |
| `cuts` 30k     | 60,003  | 30,002  | 42,262,528   | 43,271,745 | 1.02  | 704           | 1,408       |
| `svcb` 16      | 19      | 18      | 29,454,336   | 30,361,089 | 1.03  | 1,550,228     | 1,636,352   |
| `apl` 64       | 67      | 66      | 67,244,032   | 69,529,548 | 1.03  | 1,003,642     | 1,018,848   |

The ratio is the footprint over the largest step. It is 1.01 to 1.03 in every row, so in these
cases the charge is at least what one version holds, and counts at most 3 percent more. The blocks
alone, without the 32nd, read up to 0.6 percent below the largest step for the zones of cuts and
of times. That is the room that glibc keeps between the blocks, and the 32nd covers it. A zone
whose compile takes most names out for its cuts held a map of names with room for all of them,
until compile settled its maps: the zone of 30,000 cuts took 51.8 MB a version before, and 42.3 MB
after. Settling also clears the tombstones that removals leave, which can make a map report a
capacity below its buckets, and the charge reads the capacity. One version
of the largest zones takes 75 to 93 MB, so the budget of 256 MiB holds two or three retained
versions of a zone of 100,000 records. A cost per record does not exist: it is 269 to 929 octets
for zones of A records, by the shape of the names, and a million octets for a record of the worst
SVCB or APL shape. That is why the charge reads the structure.

The test `the_footprint_holds_what_a_version_of_a_zone_holds` gates the same rule under `cargo
test`, on one smaller case of each shape. Each case is sized so that each step is 8 MiB or more,
and a smaller step fails it. The steps must agree within a tenth, and the largest step must be at
most the charge, with no tolerance. The ratio does not gate. Without the 32nd, the zones of cuts
and of times fail it. Two controls hold the measure: a buffer of
64 MiB, and batches of 200,000 small blocks kept after a warm-up that freed as many. The first such
batch reads low, because it takes the freed blocks again, and the later ones read whole.

The time comes from `crates/zone/benches/footprint.rs`: `cargo bench -p zone --bench footprint`.
Each run gives the median estimate of criterion. `svcb-16` and `apl-64` are the zones of the table.

| Case                    | Run 1    | Run 2    | Run 3    | Median   |
| ----------------------- | -------- | -------- | -------- | -------- |
| `footprint/1k`          | 8.608 µs | 8.600 µs | 8.574 µs | 8.600 µs |
| `footprint/10k`         | 110.8 µs | 111.2 µs | 115.9 µs | 111.2 µs |
| `footprint/100k`        | 2.657 ms | 3.089 ms | 2.706 ms | 2.706 ms |
| `footprint/svcb-16`     | 377.8 µs | 399.9 µs | 380.7 µs | 380.7 µs |
| `footprint/apl-64`      | 885.4 µs | 880.0 µs | 921.0 µs | 885.4 µs |

The charge of a zone of 100,000 records costs about 3 ms, beside 54 ms for its digest. The
pipeline reads it once for each version that a transfer retains, after the cheap limits, so a
client past its starts or its places costs none.

Not measured: a version that shares its glue with the one before, as a copy of `Zones::with_frozen`
does, whose marginal cost is below its charge, and allocators other than glibc.

## The lists of differences: the walk, the publish and the eviction

Measured 2026-11-02 in release mode, on the machine of the sections above (16 cores of an AMD EPYC
9R14, glibc 2.26, Linux 5.10). Other builds ran on it, at a load average of 7 to 25. So each case
gives the lowest of three runs, and each run gives the median estimate of criterion. The runs were
made on the tree of `b11d1281`, on top of `9b6514ab`, before one check outside the time was added
to the benchmark. No code of `zone` or `config` changed from there to the commit that records this
section. The lists are those of `12-zone-replication/03-ixfr.md`, task 19.

The time comes from `crates/zone/benches/differences.rs`: `cargo bench -p zone --bench
differences`. Every publish of zones runs under the lock of the applier, so the time of
`Zones::with_published` is the time that the lists add to that lock. The zones of 1,000, 10,000
and 100,000 records are those of the digest above. The update moves the address of one host.

- `difference/of`: `Zone::difference` at the owners of the update, as a journal publish walks it.
- `difference/all`: the same over every owner, as a generation walks it.
- `publish/journal` and `publish/generation`: `with_published` of the update onto an empty list.
- `publish/digest`: `Zone::digest` of the zone after, which both publishes compute (ADR-311).

| Case                      | Run 1    | Run 2    | Run 3    | Lowest   |
| ------------------------- | -------- | -------- | -------- | -------- |
| `difference/of/1k`        | 1.705 µs | 1.704 µs | 1.706 µs | 1.704 µs |
| `difference/of/10k`       | 1.760 µs | 1.770 µs | 1.749 µs | 1.749 µs |
| `difference/of/100k`      | 2.118 µs | 2.088 µs | 2.125 µs | 2.088 µs |
| `difference/all/1k`       | 346.0 µs | 356.5 µs | 347.4 µs | 346.0 µs |
| `difference/all/10k`      | 7.589 ms | 6.585 ms | 6.507 ms | 6.507 ms |
| `difference/all/100k`     | 233.2 ms | 232.0 ms | 228.0 ms | 228.0 ms |
| `publish/journal/1k`      | 296.3 µs | 368.5 µs | 271.0 µs | 271.0 µs |
| `publish/journal/10k`     | 4.939 ms | 5.182 ms | 4.885 ms | 4.885 ms |
| `publish/journal/100k`    | 111.3 ms | 115.1 ms | 98.68 ms | 98.68 ms |
| `publish/generation/1k`   | 677.0 µs | 678.6 µs | 651.1 µs | 651.1 µs |
| `publish/generation/10k`  | 14.01 ms | 15.23 ms | 11.35 ms | 11.35 ms |
| `publish/generation/100k` | 354.2 ms | 345.4 ms | 329.7 ms | 329.7 ms |
| `publish/digest/1k`       | 276.9 µs | 263.0 µs | 274.2 µs | 263.0 µs |
| `publish/digest/10k`      | 5.412 ms | 6.213 ms | 5.042 ms | 5.042 ms |
| `publish/digest/100k`     | 118.3 ms | 84.63 ms | 108.4 ms | 84.63 ms |

The load makes these times high. The digest of 100,000 records took 85 ms here, and 54 ms on a
quiet machine (the digest above), so a case of 100,000 records can read up to 1.6 times high.

The walk of a journal publish costs about 2 µs at every size, because it walks only the owners of
the change and the apex. So a journal publish costs about its digest alone: 99 ms against 85 ms
for 100,000 records. That is the second digest of ADR-311, beside the one of the serial witness.
An update of a zone of 100,000 records in a set of one million holds the lock for about 1.8 s, so
the digest adds about 3 to 6 percent to it.

The walk over every owner grows faster than the records: 0.35 ms, 6.5 ms and 228 ms. A generation
that changes a zone of 100,000 records adds about 330 ms to its lock: the digest, the walk and one
pass for the octets of a whole answer. A generation reads every zone again, so each zone is a new
`Arc`, and each zone that did not change still costs its digest before rule 3 keeps its list.

The eviction comes from the same benchmark, on 200 zones, `zone::MAX_ZONES` (task 19a). Each zone
holds four TXT records of 60,000 octets, so a whole answer leaves room for a long list. Rounds of
one update for each zone, which moves the address of one host, fill the lists. After 439 rounds,
in about 34 s, the lists hold 87,800 differences, 66,789,910 octets of the 67,108,864 of
`DIFFERENCES_BUDGET`, about 760 octets a difference. The fill stops below the budget, with room
for one more small difference. Then:

- `evict/large`: the worst case of one difference. A generation adds 16,777 TXT records of about
  1,000 octets to one zone, a difference that holds 19,171,616 octets by `heap_size`.
- `evict/none`: the same generation onto the 200 zones with empty lists, which evicts nothing.
- `evict/small`: one more update of one zone onto the full lists, named alone. It evicts nothing,
  because the fill left room for it.
- `evict/unchanged`: a publish that names the 200 zones as they serve, the same `Arc` each, so rule
  3 keeps each list. That is what a journal publish pays for the other 199 zones that it names
  (ADR-316). It is not a generation, which reads every zone again.
- `evict/whole-zone-time`: `Zones::in_whole_zone_time` for each of the 200 zones, which
  `ConfigManager::with_lists` asks for each zone of a publish inside a whole-zone time (task 11a).

| Case                    | Run 1    | Run 2    | Run 3    | Lowest   |
| ----------------------- | -------- | -------- | -------- | -------- |
| `evict/large`           | 90.31 ms | 86.67 ms | 92.34 ms | 86.67 ms |
| `evict/none`            | 89.64 ms | 81.46 ms | 86.43 ms | 81.46 ms |
| `evict/small`           | 115.1 µs | 114.1 µs | 115.9 µs | 114.1 µs |
| `evict/unchanged`       | 351.6 µs | 352.9 µs | 356.7 µs | 351.6 µs |
| `evict/whole-zone-time` | 58.67 µs | 58.90 µs | 58.76 µs | 58.67 µs |

The eviction adds about 5 ms to the publish of the large difference, against 81 ms for the same
publish that evicts nothing, and the two overlap in their runs. The large difference does not
empty many lists, as the plan expected. Its own list is the largest by far, so the eviction drops
the 439 small differences of that list and then the large one, and every other list keeps all of
its differences. The benchmark checks that. A publish of one small difference onto the full lists
costs 114 µs, with the copy of the tables of 200 lists. The other 199 zones of a journal publish
cost 0.35 ms more, so a journal publish onto the full lists costs about 0.47 ms. A generation also
pays the digest of each zone that it reads again, which is not measured here. The check of the
whole-zone time of all 200 zones costs 59 µs.

The memory comes from `crates/zone/tests/list_memory.rs`: `cargo test -p zone --release --test
list_memory -- --ignored --nocapture`. A child process builds a full list, from generations that
each move the address of some hosts. It then copies the list in eight steps that it keeps, each of
32 MiB or more by `heap_size`. The peak measure of `tests/support/peak.rs` reads each step, and the
child gives the largest. The first steps take the blocks that the build freed again, so they read
low.

- `1k`: one host a version, until the octets of a whole answer bound the list.
- `10k`: one host a version, up to `MAX_DIFFERENCES`.
- `100k`: 10,000 hosts a version, until the octets of a whole answer bound the list.

| Case   | Differences | Octets    | `heap_size` | Allocated  | Ratio |
| ------ | ----------- | --------- | ----------- | ---------- | ----- |
| `1k`   | 185         | 40,700    | 144,582     | 174,036    | 1.20  |
| `10k`  | 1,000       | 220,000   | 780,282     | 940,032    | 1.20  |
| `100k` | 5           | 4,179,620 | 16,381,482  | 18,472,960 | 1.13  |

The three runs gave the same numbers. The allocator gives a list 13 to 20 percent more than
`heap_size` counts, about as the cache measures above. So a budget of 64 MiB by `heap_size` is
about 72 to 77 MiB of memory. A list holds 3.5 to 4 times its octets on the wire.

Not measured:

- A generation on a set of 1,000,000 records, which costs the digest of each zone that it reads
  again and the walk of each changed zone.
- A generation that changes many zones at once on the full lists.
- The steady eviction of one difference at each publish, on lists at the budget. `evict/small`
  evicts nothing.
- Allocators other than glibc.

## One count of the live hours of the statistics

Measured 2026-11-03 in release mode, on the code of the commit that records it, on top of
`254ba791`, on the machine of the sections above (16 cores of an AMD EPYC 9R14), at a load average
of about 15 from other builds. The test is `the_time_of_one_count` in
`crates/state/src/telemetry/live_top_tests.rs`: `TADORU_LIVE_ROWS=N cargo test --release -p state
--lib -- --ignored the_time_of_one_count --nocapture`. It writes N rows into each of the two clock
hours, with 2000 names, 50 clients and a fifth of the rows blocked, sets the bound to N, and times
one read of `top`, which counts both hours: the bucket, the types, the codes, both top lists and
the blocked names of each (`10-web-console/07-hourly-stats.md`, "The work of a live read is
bounded"). Two runs at each size.

| Rows per hour | One count     |
| ------------- | ------------- |
| 200,000       | 2.58 s, 2.58 s |
| 100,000       | 1.23 s, 1.28 s |
| 50,000        | 0.60 s, 0.59 s |
| 30,000        | 0.29 s, 0.29 s |
| 20,000        | 0.20 s, 0.20 s |

The time grows in step with the rows, about 10 µs a row. A read that finds a count running waits for
it `LIVE_WAIT`, 1 s, at most, so a count must end well before that. `LIVE_ROWS` is 30,000: about
0.3 s here. An hour with more rows answers its bucket until the folding reaches it. The first design
said 200,000, which takes 2.6 s.

## The live read at the default size, the fold of the busiest hour, and the lists by `dbstat`

Measured 2026-11-04 in release mode, on the code of the commit that records it, on top of
`62c1b457`, on the machine of the sections above (16 cores of an AMD EPYC 9R14, 30 GB of memory, an
EBS volume reached through NVMe). The load average was 2 to 25 from other builds, and each figure
says where it matters. The tests are in `crates/state/src/telemetry/measure_tests.rs`, and both are
ignored.

### The live read and the fold, at 512 MiB of rows

`TADORU_QUERIES_MIB=512 cargo test --release -p state --lib -- --ignored
the_live_read_at_the_size_of_the_log --nocapture`. It writes rows of 20,000 an hour into old hours
until the file holds 512 MiB of data pages (the last chunk of ten hours takes it to 525 MiB: 2.6
million rows in 130 hours, about 200 bytes a row), folds them, and then:

1. writes `TADORU_BUSY_ROWS` rows (1,000,000) into one hour, 100,000 names and 1000 clients, and
   times the fold of that hour alone;
2. writes `LIVE_ROWS` (30,000) rows into each of the two clock hours, and times one read of
   `top`, which counts both hours, and one of `hourly` after the count is voided, so that `hourly`
   makes a count of its own (the test checks the number of counts after each read, and that `top`
   counted both hours);
3. reads the size of the counts and the lists of the buckets by `dbstat`.

The rows of an hour go in the order of their time, as the writer writes them. A first try
scrambled the times within an hour, which made the count read the table at random: the same read
took 0.6 s and the fold of the busiest hour 45 s. The numbers below are of the fixture that
matches the log.

| What                                                    | Run 1        | Run 2        |
| ------------------------------------------------------- | ------------ | ------------ |
| The live read of `top`, two hours of 30,000 rows        | 0.294 s      | 0.293 s      |
| The live read of `hourly`, the same hours, own count    | 0.289 s      | 0.290 s      |
| The same count of `top` on a store with no old rows (a) | 0.299 s      | 0.305 s      |
| The fold of the busiest hour, 1,000,000 rows            | 11.5 s       | 16.0 s       |
| The fold of 130 hours of 20,000 rows (6 passes)         | 19.7 s       | 21.4 s       |
| The measure of the lists, 131 hours, 27 MiB             | 28 ms        | 28 ms        |

(a) `the_time_of_one_count` in `crates/state/src/telemetry/live_top_tests.rs`: `TADORU_LIVE_ROWS=30000
cargo test --release -p state --lib -- --ignored the_time_of_one_count --nocapture`, run on the
same day. A first try timed `hourly` straight after `top` and read 72 µs, because `hourly` reused
the count of `top`; the figure above is of a count of its own.

Both runs ran at a load average of 15 to 25.

The size of an hour. In this fixture an hour of counts (`stats_hourly`, `stats_kept`,
`stats_qtypes`, `stats_rcodes`) holds 175 bytes of data, because the fixture has three record
types and one response code. That is not the worst case, which is 32 types and 16 codes at about
2.5 KiB (`Retention::COUNTS_PER_DAY`), and the test does not measure it. "The counts of the worst hour" below
measures it. Four small trees take
four pages, so a store with few hours reads as 12 KiB; the figure of an hour is its data. An hour
of lists, with 1000 names, 1000 clients and 1000 blocked names, took 217,000 bytes in pages here
(the file said "about 200 KiB" before), and 307,000 bytes in the lists test below, whose names are
longer.

What it means. A store at the default size costs the live read nothing: the count walks the rows
of the two clock hours by the index of the time, and the old rows are not read. The read is
10 µs a row, as above. The fold is the cost that the size of the hour sets: about 11 to 16 µs a row
at 1,000,000 rows in an hour, 100,000 names. That is 11 to 16 s in one transaction, in which the
writer does not write rows. The fold rebuilds each hour that has a new row from all the rows of
that hour, so a busy hour that is still current pays it again at each pass of five minutes, and the
stall comes back as long as the hour grows. At 20,000 rows an hour the fold of an hour takes 0.15 s. Such an hour
(278 queries a second for an hour) is far past the 30,000 rows of `LIVE_ROWS`, so its live read
answers the bucket until the fold reaches it.

### The measure of the lists, up to the top of `retention_mib`

`TADORU_LISTS_MIB=N cargo test --release -p state --lib -- --ignored the_measure_of_the_lists
--nocapture`. It writes the three lists of N MiB straight into their tables, as the fold writes
them: 1000 names, 1000 clients, 1000 blocked names and their `other` rows an hour, then times
`lists_bytes` three times, and `hold_lists` with a share 10 percent under the lists, which cuts one
pass of the oldest rows. The share is a quarter of `retention_mib`, so 16 GiB of lists is the
share at the top, 65536 MiB. Each size was built in the same process, so a part of the file is
still in the cache of the system when the measure starts.

| The lists          | Built in | `lists_bytes`, runs 1, 2, 3         | `hold_lists` |
| ------------------ | -------- | ----------------------------------- | ------------ |
| 552 MiB (1800 h)   | 11 s     | 0.48 s, 0.52 s, 0.49 s              | 0.71 s       |
| 2.1 GiB (6800 h)   | 41 s     | 1.82 s, 1.96 s, 1.82 s              | 2.5 s        |
| 16 GiB (52,000 h)  | 342 s    | 114 s, 164 s, 27 s                  | 19.6 s (a)   |

(a) `hold_lists` measures the lists first, a whole `lists_bytes`, so 19.6 s is a fourth run of
the measure with the cut inside it: the measure took about 20 s when most of the file was warm.

The 16 GiB case was built and measured whole, so nothing here is extrapolated. It took 11 minutes
and 20 GB of disk with the write-ahead log. Up to 2 GiB the measure is linear: 0.9 s for each
GiB, because `dbstat` reads every page of the three trees. At 16 GiB it is not. The three runs
differ by a factor of six, and the file is larger than the memory that the system keeps for its
cache, so the time depends on how much of the file the cache holds: 27 s and about 20 s with most of it warm,
114 s and 164 s with much of it read from disk. About 7 to 10 s a GiB cold, in this run, with
other builds on the machine.

What it means for `retention_mib`. At the default 512 MiB the share is 128 MiB and the measure
takes about 0.1 s, once a pass at most. That is an estimate from the run at 552 MiB, 0.5 s for
4.3 times the pages, and not a run of its own. At 4096 MiB (1 GiB of lists) it takes about 1 s. At
65536 MiB it takes about 20 s to nearly three minutes (20 to 164 s), in the first pass after each fold,
because a fold makes the lists unmeasured. The pass runs on the writer thread, so the writer does
not write rows for that time, and the queue of 4096 rows (`QUEUE_DEPTH`) drops rows after a few
seconds of a busy log. Where the lists really reach their share, they are there because hours of
names have piled up for years, and such a store pays this at each fold.

## The count of the pages of the lists, and the first measure off the writer

Measured 2026-11-04 in release mode, on the code of the commit that records it, on top of
`451958bd`, on the machine of the sections above (16 cores of an AMD EPYC 9R14, 30 GB of memory, an
EBS volume reached through NVMe). The load average was 1 to 2. The pass now reads the count of the
pages of the lists that each write keeps (ADR-323), and the first measure after the upgrade runs on
a thread of its own, on a read snapshot.

`TADORU_LISTS_MIB=N cargo test --release -p state --lib -- --ignored the_measure_of_the_lists
--nocapture`, in `crates/state/src/telemetry/measure_tests.rs`. It writes the lists of N MiB into a
log of migration 16, straight into their tables as the fold writes them (1000 names, 1000 clients
and 1000 blocked names and their `other` rows an hour), and opens it at the newest version, so the
count is not known, as after the upgrade. Then:

1. the first measure on its own snapshot, with the folds of the writer meanwhile: up to five folds
   of an hour of 20,000 rows, each timed. The first run follows the build of the file, with most
   of the file in the cache of the system. Then the count is forgotten, `dd iflag=nocache` drops
   the file from the cache (`fincore` shows 0 bytes cached), and the measure runs again from the
   disk;
2. `dbstat` on the writer, as each pass after a fold did before, once, with the file in the cache;
3. the step of a pass with the count known, three times, without the check of the tests that
   compares the count with `dbstat`;
4. the step with a share 10 percent under the lists, which cuts one pass of the oldest hours.

| The lists         | First measure, cached | From the disk | Folds meanwhile    | `dbstat` on the writer | Step, count known | One cut |
| ----------------- | --------------------- | ------------- | ------------------ | ---------------------- | ----------------- | ------- |
| 552 MiB (1800 h)  | 0.97 s                | 6.2 s         | 0.13 to 1.47 s     | 0.60 s                 | 89 to 186 µs      | 57 ms   |
| 2.1 GiB (7000 h)  | 3.7 s                 | 23.4 s        | 0.12 to 1.70 s     | 2.25 s                 | 91 to 241 µs      | 70 ms   |
| 16 GiB (52,000 h) | 74.1 s (a)            | 185.6 s       | 0.09 to 1.89 s     | 16.9 s                 | 70 to 203 µs      | 75 ms   |

(a) The build of 16 GiB had just written the file, so the system was still writing it to the disk
while this run read it. The time lies between a read from the cache and one from the disk.
The `dbstat` on the writer ran after the run from the disk had read the whole file into the cache.

What it means. The pass no longer stops the writer to measure the lists: the step reads one row,
in well under a millisecond at every size, where `dbstat` took 0.6 s at 552 MiB and 17 s to nearly
three minutes at 16 GiB, in the first pass after each fold. One pass of the cut takes 57 to 75 ms,
because it reads only the rows that it deletes. The first measure after the upgrade, or after a
`VACUUM`, still reads every page of the lists, about 3 minutes at 16 GiB from the disk, but on its
own thread, a row a page, so a writer that stops can cancel it. The folds of the writer meanwhile
take 0.1 to 1.9 s, the cost of a fold of 20,000 rows on a disk that the measure keeps busy, where
before they would have waited for the whole measure.
Until it ends, the rows give way by age and not by size. A file with at most 128 MiB of data is
still measured on the writer, once: about 0.1 s from the cache and about 1.5 s from the disk, by
the rows of 552 MiB above.

## What a redaction and its scrub cost

Measured 2026-11-04 in release mode, on the code of the commit that records it, on top of
`9ec6f6c6`, on the machine of the sections above (16 cores of an AMD EPYC 9R14, 30 GB of memory, an
EBS volume reached through NVMe). The load average was 3 to 7 for the log of 256 MiB and 13 to 19
for the log of 2 GiB, from other builds, so the times of the larger log are rough. The test is
`the_cost_of_a_redaction_and_its_scrub` in `crates/state/src/telemetry/scrub_tests.rs`, ignored:
`TADORU_QUERIES_MIB=256 cargo test --release -p state --lib -- --ignored
the_cost_of_a_redaction_and_its_scrub --nocapture`.

It writes rows until the file holds the size. Half the rows carry a path of 200 to 6000 bytes, as on
a server that forwards or walks half its queries, with its upstream; every row has a name, a client
name and a group. Each way of redacting runs on its own copy of the file, on a connection opened as
the writer opens one, and with no writer thread, so nothing else writes meanwhile. "Redaction" is the
`UPDATE`, the purge of the lists and the commit, with the checkpoint that SQLite runs at the commit.
"Temporary files" is the most that the deleted files that the process held open took, sampled
every 20 ms. The scrub runs in chunks of 1024 pages, as on a server. ADR-324 says what each part is
for.

| Log     | Way                         | Redaction | `-wal` after it | Temporary files | Freed    | Scrub work, steps, longest | File after |
| ------- | --------------------------- | --------- | --------------- | --------------- | -------- | -------------------------- | ---------- |
| 256 MiB | names, `ON`                 | 3.3 s     | 249 MiB         | 0               | 91 MiB   | 3.6 s, 23, 0.28 s          | 164 MiB    |
| 256 MiB | names, `FAST` (the control) | 2.4 s     | 160 MiB         | 0               | 91 MiB   | 3.5 s, 23, 0.21 s          | 164 MiB    |
| 256 MiB | clients, `ON`               | 5.7 s     | 250 MiB         | 2 MiB           | 2 MiB    | 0.09 s, 1, 0.09 s          | 255 MiB    |
| 256 MiB | names, failed at last row   | 3.5 s     | 247 MiB         | 248 MiB         | 0        | 1.2 s, 1, 1.2 s            | 256 MiB    |
| 2 GiB   | names, `ON`                 | 64 s      | 1992 MiB        | 0               | 736 MiB  | 76 s, 185, 0.89 s          | 1311 MiB   |
| 2 GiB   | names, `FAST` (the control) | 83 s      | 1285 MiB        | 0               | 736 MiB  | 43 s, 185, 0.40 s          | 1311 MiB   |
| 2 GiB   | clients, `ON`               | 68 s      | 1998 MiB        | 30 MiB          | 18 MiB   | 1.7 s, 5, 0.47 s           | 2038 MiB   |
| 2 GiB   | names, failed at last row   | 81 s      | 1990 MiB        | 1986 MiB        | 0        | 0.46 s, 1, 0.46 s          | 2048 MiB   |

The log of 2 GiB holds 1,039,000 rows, and writing it took 13 minutes.

What the figures say:

- `ON` costs the pages that the redaction frees, once more, in the write-ahead log: 249 against
  160 MiB at 256 MiB, and 1992 against 1285 MiB at 2 GiB. The difference, 89 and 707 MiB, is about
  the freed pages, 91 and 736 MiB, as the bound of the plan says. The times of the two ways are
  within the noise of the load.
- A redaction rewrites about the whole table: its write-ahead log is about the size of the file.
  It needs that much free room on the disk, and the check of that room is an open task.
- A redaction that succeeds opens no statement journal. The failed one is held to its last row by
  a trigger that can raise an error, which makes SQLite keep a statement journal the size of the
  log in a temporary file. A redaction of a server has no such trigger.
- The writer takes no row while a redaction runs: 3 to 6 s at 256 MiB, and about a minute at 2 GiB.
  The queue holds 4096 rows, so at 1000 queries a second it drops rows after about 4 s. That is
  the cost of the redaction before ADR-324 as well, and the control shows it.
- The scrub gives back the freed pages and the file shrinks by them. Its longest step held the
  writer 0.28 s at 256 MiB and 0.89 s at 2 GiB under load. At 1000 queries a second the queue
  takes 4 s to fill, so a step drops no row.
- "Scrub work" is the steps run back to back, as the test runs them. On the writer, a pass runs
  steps for up to 0.1 s and comes every 0.5 s, and a step here takes about 0.15 s, so a pass runs
  one. At that pace the scrub ends after about 15 s at 256 MiB and about 3 minutes at 2 GiB. That
  is an estimate from the steps, not a measure (review A-SD-004).
- At 16 GiB, the rate of 2 GiB gives a redaction of about 9 minutes and about 10 minutes of
  scrub work. That is an estimate from the two sizes, not a measure.

## The fold of a busy hour on a snapshot of its own

Measured 2026-11-04 in release mode, on the code of the commit that records it, on top of
`fa0786b0`, on the machine of the sections above (16 cores of an AMD EPYC 9R14, 30 GB of memory, an
EBS volume reached through NVMe). The load average was 8 to 12 from other builds. The fold reads
each pass on a thread of its own, and the writer writes what it read and then cuts the write-ahead
log (ADR-325). The tests are in `crates/state/src/telemetry/measure_tests.rs`, and both are ignored.

### A busy hour under rows that keep coming

`cargo test --release -p state --lib -- --ignored the_fold_on_a_snapshot_under_ingestion
--nocapture`. It writes 1,000,000 rows into the current hour, 100,000 names and 1000 clients
(`TADORU_BUSY_ROWS`), and opens the writer loop of a store on them. A thread records 2000 rows a
second (`TADORU_RATE`) for the whole test. The first pass starts a second later, when the switches
are known. A reader watches the commits every 10 ms: the longest gap with no new row, the time from
the record of each row to its commit, and the size of the write-ahead log. Then the control:
`fold_now` folds the same hour again, on the writer, under the same rows.

| What                                                   | Run 1       | Run 2       |
| ------------------------------------------------------ | ----------- | ----------- |
| The pass of the busy hour, to its watermark            | 10.2 s      | 10.8 s      |
| The longest gap of the commits while the thread read   | 133 ms      | 142 ms      |
| The longest wait of a row, and its 99th percentile     | 142, 135 ms | 143, 135 ms |
| Rows dropped while the thread read                     | 0           | 0           |
| The write-ahead log at most                            | 12 MiB      | 13 MiB      |
| The control: `fold_now` of the same hour on the writer | 11.8 s      | 12.0 s      |
| The longest gap of the commits while the writer folded | 11.6 s      | 11.9 s      |
| Rows dropped while the writer folded                   | 19,466      | 19,840      |

A gap of about 130 ms is the time that 2000 rows a second take to fill a batch of 256 rows. So the
thread costs the writer nothing that the watch can see, and the publication of the hour, one
transaction of its bucket and about 3,000 rows of lists, and the cut of the log after it, fit
within one batch. On the writer, the same fold stops the commits for its whole length, and the
queue of 4096 rows drops the rest. Two earlier runs, on the code before the cut after each answer,
gave the same figures within 2 s and 10 ms.

The write-ahead log grew by about 1.2 MiB a second under the snapshot, about 630 bytes a row at
2000 rows a second, so a pass of this hour holds about 13 MiB. At the default `retention_mib` of
512, the allowance of a pass is 32 MiB, so at 2000 rows a second a pass that reads for more than
about 25 s is cancelled, and the next one waits five minutes. At R rows a second the log grows by
630 x R bytes a second, so a pass may read for 32 MiB / (630 x R), 25 s x 2000 / R. The thread reads
about 90,000 rows a second, so it reads an hour of N rows in N / 90,000 s, and the pass is
cancelled where N x R is more than 32 MiB x 90,000 / 630, about 4.8 x 10^9. An hour holds N <=
min(3600 x R, 2.7 million) rows: the rows of the hour, and at most what the file holds, about 2.7
million rows at 512 MiB (2.6 million in 525 MiB in the measure of the live read above). The file
fills within the hour above about 750 rows a second, so from there N is 2.7 million, and N x R
passes the bound at about 1,800 rows a second. Below 750 rows a second, 3600 x R x R stays under it.
That figure, about 1,800 rows a second, counts the log of the inserts alone. At such a rate the file
is full, so each new row makes the prune remove an old one, and those deletes grow the log too:
the rate where the passes stop is lower, down to about 900 where a delete writes as much log as an
insert. Both are estimates from this measure, on this machine, and no cancel was measured. That is
the limit that the manual names (decision 142).

### The publication of a full pass, and its memory

`cargo test --release -p state --lib -- --ignored the_publication_of_a_full_pass --nocapture`.
It writes 24 hours, each with 1001 names, 1001 blocked names and 1001 clients, every name of 253
bytes, so every list holds 1000 keys and `other`. One pass reads all 24 hours on its thread, and the
writer publishes them: 72,072 rows of lists. The peak of the memory of the process is read from
`/proc/self/status` after its reset.

| What                                                         | Run 1           | Run 2           |
| ------------------------------------------------------------ | --------------- | --------------- |
| The turn of the writer that publishes the 24 hours           | 445 ms          | 432 ms          |
| The turn of the writer that publishes one hour of the same   | 56 ms           | 53 ms           |
| The peak of the memory over the memory before the pass       | 16 MiB (13 MiB) | 17 MiB (15 MiB) |

The turn includes the cut of the log after the answer: the earlier runs, before that cut, took 14 to
15 ms for one hour and 435 to 447 ms for 24 hours. The publication of 24 hours of full lists is the
longest stop of the writer that the fold has left. A pass holds that many hours only when it
catches up, after a restart or a cancel. The peak of 16 to 18 MiB holds what the pass read and the
cache of the connection of the thread, inside the bound of 20 to 30 MB that the plan gave.

## What the serial witness costs: the update path and a start with a full store

Measured 2026-11-04 in release mode, on the code of the commit that records it, on top of
`7e736656`, on the machine of the sections above (16 cores of an AMD EPYC 9R14). Its disk is an
Amazon EBS volume reached through NVMe: storage built on SSDs, over the network, not a local SSD. A
sync of 4 KiB to it took 2.9 ms at the median and 4.2 ms at the 99th percentile, at the time of
these runs. The load average was 10 to 24 from the builds of other lanes, so the spread between runs
is wide, and the numbers are rough. No SD card is at hand, so that part of task 20 of
`12-zone-replication/01-serial-witness.md` waits for a device.

The tests are ignored, in `crates/config/src/command/witness/tests/cost.rs`:

```bash
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo test --release -p config --lib -- \
  --ignored --nocapture --test-threads=1 witness::tests::cost
```

The update path without the sync turns the sync off on the connection of the witness, with
`PRAGMA synchronous = OFF`, through the seam `SerialWitness::lock_for_tests`. That seam is only in
a build with debug assertions, so the comparison runs in a release build with them on. The same
command without the variable measures the update path with the sync alone, in a plain release
build. Each run makes a root with one primary zone, starts it, and sends 500 dynamic updates one
after the other, as one client does. Each update adds a record, so each one writes a transaction of
the journal and moves the row of the witness, which the test checks. The two ways take turns, five
runs each, so a change of the load falls on both. The time is that of `submit_update` alone, and the
rate is the updates over the time of the whole run.

### The update path

Three test runs of the build with debug assertions, 2,500 updates of each way in each:

| Test run | Load    | With the sync: p50, p99, rate | Without the sync: p50, p99, rate | Difference at p50 |
| -------- | ------- | ----------------------------- | -------------------------------- | ----------------- |
| 1        | 14 - 18 | 36.3 ms, 58.5 ms, 29/s        | 28.8 ms, 49.0 ms, 37/s           | 7.5 ms            |
| 2        | 14 - 19 | 22.5 ms, 60.6 ms, 37/s        | 15.6 ms, 46.0 ms, 56/s           | 6.9 ms            |
| 3        | 10 - 17 | 14.1 ms, 38.0 ms, 62/s        | 10.1 ms, 21.5 ms, 91/s           | 4.0 ms            |

The plain release build, with the sync, three test runs: p50 38.5, 24.5 and 16.7 ms, p99 56.8, 52.6
and 31.6 ms, 26, 35 and 57 updates a second, at loads of 11 to 19. That is within the spread of the
build with debug assertions, so they cost little here beside the disk.

What the figures say:

- The sync of the witness costs 4 to 8 ms at the median of an update on this disk, a little more
  than one sync of a small write to it, and 9 to 17 ms at the 99th percentile. An update without it
  still takes 10 to 29 ms at the median. These tests do not split that time into its parts.
- One client that waits for each answer gets 30 to 60 updates a second with the sync, against 37 to
  91 without it. The update path has one writer, so several clients share that rate.
- The load moves the figures by a factor of 2.5 between test runs, more than the sync does. A quiet
  machine and a local SSD are both left to measure.

### A start with a full witness

The store holds 100,000 witness rows, with the tables of the quarantine and of the applied commands
empty: the row of the zone and 99,999 rows of apexes that no zone holds, as a server keeps after its
zones go. That file is 13.3 MB. The starts follow each other, so the page cache holds the file:
these are warm starts. A cold start after a reboot is not measured. Five starts each, in the
order of the binary: the open of the manager, `open_witness`, the recovery and the replay with its
publish. The table gives the median of the five starts in one test run, for three test runs.

| Rows    | `open_witness`      | The whole start     | `SerialWitness::open` and `read_all` |
| ------- | ------------------- | ------------------- | ------------------------------------ |
| 1       | 11.7, 10.9, 13.2 ms | 31.3, 27.0, 31.9 ms | 13.3, 9.8, 11.2 ms                   |
| 100,000 | 189, 188, 187 ms    | 210, 210, 206 ms    | 91, 88, 90 ms                        |

The plain release build gave 195, 196 and 187 ms for `open_witness` with 100,000 rows, and 223, 222
and 204 ms for the whole start. The slowest start of all was 255 ms.

- A full store adds about 180 ms to a start. About half of it is the open and the read of the rows
  by the store. The rest is what `open_witness` does at a start beyond that read: the integrity
  check of the file and the two prunes, of the applied commands and of the passed quarantine rows.
- The fill took 2.5 s, in batches of 10,000 rows. A start does not pay it.

## The counts of the worst hour

Measured 2026-11-05 by `the_counts_of_the_worst_hour_fit_the_budget` in
`crates/state/src/telemetry/budget_tests.rs`, which runs in `cargo test`, on the bundled SQLite
(3.50.2). The budget is `Retention::COUNTS_PER_DAY / 24`, 2,560 bytes (ADR-320). The figure is the
pages of the four tables of the counts and their indexes, from `dbstat`, for each hour.

The test writes each hour 12 times through the code of the fold, as the fold writes the current
hour every five minutes, at 2000 hours. Each hour has a row of `stats_kept`. On the path of the
current hour, every count of the bucket grows from 1 to 2^31 - 1, and the three times to
`i64::MAX`. The record types and the response codes join from one key to 32 and 16, with the
largest keys, and at each pass one tail key leaves and another joins. The bands of time grow from a
blob of 43 bytes to one of 176, seven counts of five bytes and 35 of four, the most that an hour of
fewer than 2^31 questions can hold.

| The types and the codes of an hour            | Bytes of pages an hour |
| --------------------------------------------- | ---------------------- |
| Rowid tables, rewritten in place, with bands  | 2,842                  |
| Without a rowid (migration 18), in place      | 1,478                  |
| Without a rowid, deleted and inserted again   | 1,478                  |

A rowid table keeps an index of its key beside it. A key that leaves leaves a hole in a page, and a
key that joins takes a larger rowid at the end of the table, so the holes stay. The first gate of
this task kept every key from the first pass and every count wide, and gave 2,348 bytes in rowid
tables rewritten in place, and 2,607 where they were deleted and inserted again at 300 hours. Two
reviews measured 2,799 bytes with keys that alternate and 2,867 with rowids past 2^21. A table
without a rowid holds the rows of an hour together by its key, and has no rowid to grow, so
migration 18 copies the two tables into such tables (decision 168).

The widest bands of time (ADR-329) are a blob of 176 bytes. On a scratch program, at 2000 hours
written once, 42 columns of 4-byte counts took 2,542 bytes an hour with the rowid tables, and a blob
of 175 bytes 2,492. So the bands are one blob.

## The bands of time in the fold

Measured 2026-11-05 in release mode, on the machine of the sections above, at a load average of 11
to 18, by `the_live_read_at_the_size_of_the_log` and `the_time_of_one_count`, as in "The live read
at the default size". The base is `9d14b730`, and the other two runs are the lane of ADR-329 with
each way of counting the bands of time. One run each.

| What                                                   | Base    | 41 sums | One walk |
| ------------------------------------------------------ | ------- | ------- | -------- |
| The fold of the busiest hour, 1,000,000 rows           | 11.6 s  | 15.1 s  | 12.1 s   |
| The fold of 130 hours of 20,000 rows (6 passes)        | 19.6 s  | 22.5 s  | 20.5 s   |
| One count of two live hours of 30,000 rows             | 0.29 s  | 0.38 s  | 0.31 s   |
| The live read of `top`, the same hours                 | 0.30 s  | 0.37 s  | 0.31 s   |

"41 sums" is one `SUM(elapsed_us < edge)` for each edge, in the statement that counts the hour.
"One walk" reads the times of the hour in a statement of its own, in the same snapshot, and counts
them in Rust: this is what the fold does. A scratch program on the same SQLite, with 1,000,000 rows
in a file, gave the reason: the 41 sums added 1.17 s to a statement of 0.88 s, and the walk took
0.22 s. The sums of the bundled SQLite cost more than those of a newer one on the command line,
which added 1.08 s to 0.79 s, and more again in the table of the log, with its wider rows. The
counts of an hour in this fixture take 207 bytes of data, against 175 before the bands.


## The figures of a range of years

Measured 2026-11-05 in release mode, by `the_time_of_a_read_of_years` in
`crates/state/src/telemetry/latency_tests.rs`, on the machine of the sections above. The store holds
one bucket an hour, each with the bands of a typical hour, and `Reader::latency` reads all of them,
five times.

| Range    | Hours  | Median of five reads |
| -------- | ------ | -------------------- |
| 5 years  | 43,800 | 14 ms                |
| 10 years | 87,600 | 53 ms                |

So `GET /api/stats/latency` needs no bound of hours.

## The percentiles of an hour from one band

Measured 2026-11-05 in release mode, on the machine of the sections above, at a load average of 1
to 9, by `the_fold_of_the_busiest_hour` in `crates/state/src/telemetry/measure_tests.rs`:

```bash
TADORU_RUNS=5 cargo test --release -p state --lib -- --ignored the_fold_of_the_busiest_hour --nocapture
```

The hour holds 1,000,000 questions, and the store no other row. Each figure is the median of five
folds of the same rows, or of five calls of `bucket_of`. Two runs of each tree give the two numbers.
The trees:

- Base: `7a54d963` with the measure added. Dirty: yes, `measure_tests.rs` alone.
- One band: the commit that adds this section, `perf(state): read each percentile of an hour from
  the rows of its band`. A commit cannot name its own hash. Dirty: no.

| What                                               | Base           | One band     |
| -------------------------------------------------- | -------------- | ------------ |
| The fold, times even from 0 to 5 ms                | 11.8 s, 11.9 s | 6.4 s, 6.4 s |
| `bucket_of` alone, the same rows                   | 7.7 s, 7.8 s   | 2.3 s, 2.3 s |
| The fold, 70 % under 100 µs and the rest 10-100 ms | 8.0 s, 8.0 s   | 6.8 s, 6.8 s |
| `bucket_of` alone, the same rows                   | 3.9 s, 4.0 s   | 2.6 s, 2.7 s |

The lines that the measure printed, base first:

```text
even, 0 to 5 ms: the fold of 1000000 rows 11.820783983s, bucket_of 7.743116656s (p50 2499, p95 4749, p99 4949 µs)
70 % under 100 µs: the fold of 1000000 rows 8.044930975s, bucket_of 3.936209557s (p50 70, p95 84993, p99 96993 µs)
even, 0 to 5 ms: the fold of 1000000 rows 11.865828653s, bucket_of 7.766772069s (p50 2499, p95 4749, p99 4949 µs)
70 % under 100 µs: the fold of 1000000 rows 8.04827183s, bucket_of 3.954788508s (p50 70, p95 84993, p99 96993 µs)
even, 0 to 5 ms: the fold of 1000000 rows 6.431471907s, bucket_of 2.320021569s (p50 2499, p95 4749, p99 4949 µs)
70 % under 100 µs: the fold of 1000000 rows 6.773888273s, bucket_of 2.649190269s (p50 70, p95 84993, p99 96993 µs)
even, 0 to 5 ms: the fold of 1000000 rows 6.411437199s, bucket_of 2.325223761s (p50 2499, p95 4749, p99 4949 µs)
70 % under 100 µs: the fold of 1000000 rows 6.760245823s, bucket_of 2.651082864s (p50 70, p95 84993, p99 96993 µs)
```

The base sorts every question of the hour once for each of the three figures. One band sorts the
rows of one band: about 16 % of the hour for each figure where the times are even, and 70 % for the
median where the cache answers most questions, which still cuts `bucket_of` by a third. Each read
still walks the hour in the time index, so the cost left is that walk, three times. The fold less
`bucket_of` is 4.08 to 4.12 s in every run of both trees. The read of a band does not use the index
of the sort by time taken: that index holds the band of every hour of the log, so its walk would
grow with `retention_mib` and not with the hour.

An earlier pair of runs at a load average of 4 to 21, beside other lanes, gave 12.0 and 14.5 s for
the fold of the base with even times, against 6.6 and 6.4 s with one band.

## The first figure of a redaction: the walk of the waiting rows

Measured 2026-11-06 in release mode, on the code of the commit that records it, on top of
`0d12dec9`, on the machine of the sections above, at a load average of 8 to 15 from other builds.
The test is `measure_the_quick_figure_of_a_redaction` in
`crates/state/src/telemetry/redact_walk_tests.rs`, ignored:
`cargo test --release -p state --lib -- --ignored measure_the_quick_figure_of_a_redaction
--nocapture`.

It writes 100,000 folded rows and 65,536 waiting rows, the bound of the walk, each with a path of
`TADORU_PATH_BYTES` bytes, and times the first figure of a redaction of `client`: the header, the
seeks, the walk of the waiting rows and the probe of their hours. "Cold" runs after a checkpoint
and `fadvise(DONTNEED)` on the file, which drops its pages from the cache of the system, but not
from the cache of SQLite's connection. "Warm" runs again at once.

| Path of a row | File    | Cold    | Warm    |
| ------------- | ------- | ------- | ------- |
| 3,000 bytes   | 665 MiB | 1.28 s  | 0.17 s  |
| 100 bytes     | 54 MiB  | 0.16 s  | 0.02 s  |

What the figures say:

- With paths of 3,000 bytes, a row takes about one page of 4 KiB, so the walk reads about 65,536
  pages, 256 MiB. From the disk, that takes more than a second, and the writer waits for it.
- These are measures of one machine, not bounds. A slower or busier disk takes longer. The walk has
  a budget of 2 s, which it checks after each row, and past it counts every hour of the log, as past
  its bound of rows (decision 228), so the cold case of the long paths is within it. Where that
  figure does not fit, the exact measure runs too, for up to 5 s more.

## The cached path in the process: `handle`, `Cache::get` and `assemble`

Measured 2026-11-20 in release mode, on the code of `7f054d6a5` (the benches) and `55faa2b70` (the allocation
budget), on a shared build host under load from other builds. These are Criterion benches in the process, not
the load test of the two targets above: they time one call, with no socket and no second machine. Each
bench checks every answer it times, so the figures carry a few comparisons of names. Run them with
`cargo bench -p pipeline --bench cached_path`, `cargo bench -p cache` and
`cargo bench -p resolver --bench assemble`, with `--warm-up-time 1` and `--measurement-time 3`
(5 for the pipeline).

| Bench                 | What it times                                                    | Time     |
| --------------------- | ---------------------------------------------------------------- | -------- |
| `handle/cached-a-udp` | `DnsService::handle` of an A query over UDP, from a warm cache | 4.62 µs  |
| `get/hit`             | `Cache::get` of a name in the cache                            | 437 ns   |
| `get/hit-records`     | `Cache::get` of a name in the cache, with its records read     | 474 ns   |
| `get/miss`            | `Cache::get` of a name not in the cache                        | 285 ns   |
| `assemble/a-hit`      | `resolver::assemble` of an A answer from the cache             | 780 ns   |
| `assemble/alias-hit`  | `resolver::assemble` of an alias chain and its end A record    | 2.73 µs  |

The pipeline bench and the budget test run with prefetch at the default of `server.toml` and with a metrics
recorder installed, as the server does. The allocation budget test, `crates/pipeline/tests/allocations.rs`,
counts 25 blocks (1,603 bytes) for one cached A answer over UDP. Each later task of PERF-6 lowers the budget
and gives the new number. `bench/run.sh` now writes the rows that the query log dropped over the window
(`dns_querylog_dropped_total`) under the title of each record.
