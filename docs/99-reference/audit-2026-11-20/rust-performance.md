# Audit 2026-11-20: data structures, memory and performance

The scope is five parts: `crates/pipeline`, `crates/cache`, `crates/dns-proto`, the UDP and TCP
loops of `crates/server`, and the query log of `crates/state`. The audit read the code at `7dd6f0b93`. It ran no build, no test and no benchmark. Every cost below
comes from reading the code. A number of allocations or atomic operations is a count by reading,
not a measurement. Line numbers are of `7dd6f0b93`.

## Verdicts

### 1. Hot-path quality: C

The design of the hot path is sound, but its execution spends a lot per query. A cached UDP answer
costs about 20 to 25 heap allocations by my count. The cache copies each record set twice for each
hit. The pipeline takes one global mutex on every query that reaches the cache (PERF-1). Each UDP
datagram clones a service of about 20 `Arc` fields (PERF-4). Each query does five or more lookups
in the metrics registry, and two of them allocate a `String` for a label (PERF-5). The last
hot-path benchmark is from 2026-09-26. It ran on `08723da`, and 3,167 commits came after it
(PERF-6). That run reached 119,405 queries a second on an 8-core VM, at an offered rate of 120,000.
So the target held then, but the run did not saturate the server, and nothing measures the code
that runs now.

### 2. Data structure choices: B-

The base types are good. `Name` is `Cow<[u8]>` and borrows the packet. The parse checks the
counts of the header before it reads. The zone index walks the suffixes of a name in a stack
buffer. The blocklist key lives on the stack and the rules are sorted buffers. The weak choice is
the cache value. `Value::Positive(RecordSet)` holds an owned `Name` and `Vec<RData<'static>>` by
value. So each hit is a deep copy, and the copy is copied again into `Record`s (PERF-2). The query
log is SQLite with four indexes and the addresses stored as text. Above about 900 to 1,800
rows a second, the hourly folds of that design start to stop. That is two orders of magnitude under
the DNS target (PERF-7).

### 3. Concurrency: B-

The bounds and the backpressure are good. UDP takes its permit before `recv_from`, so pressure
stays in the kernel. TCP caps the connections and the queries in flight. The query log uses
`try_send` on a bounded queue and counts what it drops. The API reaches SQLite through
`spawn_blocking`, at 119 call sites. The data plane uses no unbounded channel. The update channel
is unbounded, but the per-zone places bound it, and the code says so. The weak points are global
locks on the query path: the ECS store mutex on every query (PERF-1), the suppression table, and
the single-flight table on misses (PERF-8). The cache has as many shards as cores, and one hit
takes the read lock of its shard up to four times (PERF-3). One API handler reads a file
synchronously on an async worker (PERF-12).

### 4. Memory behavior: B+

Each map keyed by client input that I read has a bound. The rate table holds 65,536 keys. The
suppression table and the chase holds hold 4,096 each. The ECS store holds 4,096 entries and 4 MiB,
and the cache holds its byte budget. The cache counts the bytes of the hash table itself. It admits by a
count sketch, evicts by a sample of 8, and caps one name at a sixteenth of a shard. The query log
queue is 4,096 rows, and its worst case of about 75 MB is written down. Two sizes are unknown: the
future that each UDP datagram spawns, and `Answer`, which moves by value through every async step
(PERF-10). When the chase-hold table is full, each insert scans the whole table under the lock
(PERF-9).

## Findings

### PERF-1, Major: a global mutex on every query that reaches the cache

Evidence:

- `crates/pipeline/src/lib.rs:8041-8043`: `resolve` calls `self.tailored(...)` first for each query
  that is not bypassed.
- `crates/pipeline/src/lib.rs:11713-11716`: `Deciding::asker` gives `Some` for every client query
  with no ECS option (`Subnet::Absent`). That is nearly every query.
- `crates/pipeline/src/lib.rs:8580-8583`: `tailored` then calls `self.scoped.is_empty()`.
- `crates/pipeline/src/scoped.rs:322-327`: `is_empty` is `lock(&self.held).count == 0`. That is one
  `std::sync::Mutex` for the whole server.

Scenario: 100,000 cached queries a second on 8 cores. ECS can be off and the store can be empty.
Each query still locks and unlocks the same mutex. All cores fight for one cache line. The waiter
of a coalesced flight calls `tailored` again at line 8199.

Fix: keep the count in an `AtomicUsize` beside the mutex, as `ChaseHolds` already does at
`lib.rs:3247-3251`, and read it without the lock. If ECS is not configured, return `None` before
the lock.

### PERF-2, Major: each cache hit copies the record set twice

Evidence:

- `crates/cache/src/lib.rs:1978-1990`: `Cache::get` returns `entry.value.clone()` under the read
  lock. `Value::Positive(RecordSet)` holds `name: Name<'static>` (an owned `Vec<u8>`),
  `rdata: Vec<RData<'static>>` and a box of signatures (`crates/core/src/value.rs:26-40`). So the
  clone allocates the name, the vector, the heap part of each payload that holds a name (CNAME,
  MX, SRV, NS) and the signatures.
- `crates/resolver/src/assemble.rs`, `lookup`: the hit goes through `set.to_records(hit.ttl)` and
  `set.signature_records(...)` (`crates/core/src/value.rs:290-295` and `233-245`). Those clone each
  `RData` again and clone the owner `Name` once for each record.
- The clone of the set is dropped once the records are built.

Scenario: an A answer with four records costs about eight allocations in the cache alone. A
signed answer, or one behind a CNAME chain, costs more. The first copy happens while the shard read
lock is held, so it also lengthens the time that a writer of that shard waits.

Fix: store `Value::Positive(Arc<RecordSet>)` so a hit costs one reference count. Then build
`Record<'a>` that borrow from the `Arc` for the writer, or build the records straight from the
borrowed set without the first clone. A further step is to keep the encoded wire form of each set
and copy bytes into the response.

### PERF-3, Major: one cache hit takes the shard lock up to four times and hashes the name up to seven times

Evidence:

- `crates/resolver/src/assemble.rs`, `lookup`: each hop calls `cache.record(&key)` and then
  `get(&key, ...)`. On a due link it also calls `cache.claim(...)`.
- `crates/pipeline/src/lib.rs:8068-8078`: with prefetch on, each client hit builds a new `CacheKey`
  (a new owned name) and calls `cache.mark_asked`, which locks the shard again.
- `crates/cache/src/lib.rs:1726-1731`, `1978`, `2074`, and `2448-2507`: each of these calls hashes
  the name to pick the shard. `counted` hashes it again for the sketch. The `HashMap` of the shard
  hashes the whole `CacheKey` a third time.
- `crates/dns-proto/src/name.rs:544-549`: `Hash for Name` calls `state.write_u8` once for each
  byte. With the default SipHash, this is the slowest way to feed it.
- `crates/cache/src/lib.rs:1251-1253`: the shard count is the core count. On 8 cores a popular name
  shares one `RwLock` word with an eighth of the cache. The sketch also does a `fetch_add` on
  `seen` for each lookup (`crates/cache/src/sketch.rs:96`).
- `crates/resolver/src/assemble.rs`, `lookup`: `question.name.clone().into_owned()` and then
  `CacheKey::within(wanted.clone(), ...)` give two name allocations for each hop.
  `Forwarder::partition` is at `crates/pipeline/src/lib.rs:9413-9424`, and `Forwarder::via` is at
  `9441`. Each call clones the suffix `Name` of a `[[forward]]`. A query calls them several times.
  The benchmark configuration uses a `[[forward]]`, so it pays this.

Scenario: a Zipf workload, where a few names take most of the queries. Every core takes the same
read lock word three or four times for each query, and it writes the same sketch line too.

Fix: add one `Cache::lookup` that records, gets and claims under one guard with one hash that the
caller computes once. Give `CacheKey` a borrowed form, for example `CacheKey<'a>` with
`Name<'a>` and `&PartRoute`, so a lookup allocates nothing. Hash the name by lowercasing it into a
255-byte stack buffer and calling `state.write` once. Use 4 to 8 times as many shards as cores.

### PERF-4, Major: each UDP and TCP query clones the whole service

Evidence:

- `crates/server/src/udp.rs:569`: `let service = service.clone();` for each datagram.
- `crates/server/src/tcp.rs:1016`: the same for each TCP query.
- `crates/pipeline/src/lib.rs:332-420`: `DnsService` derives `Clone` over about 17 `Arc`s, an
  `Option<state::QueryLog>` (a `SyncSender` and three more `Arc`s, `crates/state/src/telemetry.rs:2008-2014`)
  and `Option<update::Updates>`. One clone and its drop are about 40 atomic read-modify-write
  operations on cache lines that every core shares.
- `crates/pipeline/src/lib.rs:5736` and `5881`: `load_full()` on the policy and on the sources adds
  two more shared counts for each query.
- `crates/pipeline/src/lib.rs:329-331`: the doc comment says that the type holds
  no state yet, only its configuration. That is stale.

Scenario: at 100,000 queries a second this is about four million contended atomic operations a
second, before the query does any work.

Fix: hold the fields in one `Arc<Inner>`, so a clone is one count. Or give the spawned task an
`Arc<DnsService>`. Correct the doc comment.

### PERF-5, Major: metric labels allocate and look up the registry on every query

Evidence:

- `crates/pipeline/src/lib.rs:5866-5871`: `"opcode" => request.flags.opcode().to_string()`.
- `crates/pipeline/src/lib.rs:6159-6164`: `"rcode" => response.rcode().to_string()`.
- `crates/pipeline/src/lib.rs:6125-6127`: `"code" => code.to_string()` for each extended error.
- `crates/pipeline/src/lib.rs:5776-5781` and `5842-5847`: the same on the update path.
- The non-test part of `pipeline/src/lib.rs` has 56 `counter!` and 2 `histogram!` calls. Each call
  builds a `Key` and looks it up in the Prometheus recorder. A cache hit passes through at least
  five: `QUERIES`, `HITS`, `DNSSEC_VALIDATIONS`, `RESPONSES` and `QUERY_DURATION`.
- `crates/server/src/udp.rs:67-110` does it the right way: it makes the handles once and then only
  increments them.

Scenario: two `String`s and five or more hashed registry lookups for each query.

Fix: use `&'static str` labels, because opcode and rcode have small fixed sets. Keep prebuilt
`Counter` handles in a table indexed by transport, opcode and rcode. If the recorder changes,
build the table again. The comment at `crates/state/src/telemetry.rs:2249-2252` gives the reason that
handles are looked up each time. A generation number on the recorder solves that.

### PERF-6, Major: the hot path has no benchmark of the current code

Evidence:

- `docs/99-reference/benchmarks.md:110-540`: every hot, mixed and blocked load is dated 2026-09-26,
  on `d92110c` and `08723da`. `git log 08723da..HEAD` counts 3,167 commits since.
- The best run reached 119,405 queries a second at an offered 120,000
  (`benchmarks.md:292`). It shows that the server kept up with the generator, not where the server
  stops.
- The record of a run does not hold the count of dropped query-log rows, or whether the log was on.
- The crates with `benches/` are `blocklist`, `resolver` and `zone`. `pipeline`, `cache` and
  `dns-proto` have none.

Scenario: a change makes the cached path 30 percent slower. Nothing sees it until a person runs
`bench/run.sh` on two machines.

Fix: add a Criterion (or `divan`) bench of `DnsService::handle` on a warm cache, and of
`Cache::get` together with `assemble`, in one process. Count allocations with a counting global
allocator in a test, and fail the test above a budget, for example 10 for a cached A answer. Run
the two-machine load again at an offered rate above the target, and add
`tadoru_query_log_dropped_total` to the record of each run.

### PERF-7, Major: the query log tops out far below the DNS target

Evidence:

- `crates/state/src/telemetry.rs:265-274`: a queue of 4,096 rows, a batch of 256 rows, a wait of
  500 ms, and one writer thread.
- `crates/state/src/telemetry.rs:950-952` and `1238`: four indexes on `queries`: time, client,
  name and duration.
- `crates/state/src/telemetry.rs:4586-4660`: 25 columns for each row. The writer turns the
  addresses into text (`address.to_string()`) and lowercases the name into another `String`.
- `manual/query-log.md:411-415` and `benchmarks.md:2318-2327`: above about 900 to 1,800 rows a
  second, the hourly folds stop at the default `retention_mib`.
- At about 200 bytes for each row, 512 MiB holds about 2.6 million rows. At 100,000 queries a
  second, that is under 30 seconds of history, so `retention_days = 30` means nothing at that
  load.
- On the query thread, `row_for` (`crates/pipeline/src/lib.rs:12008-12120`) allocates
  `client_name`, `client_group`, `name` (through `Display`), and
  `dnssec: validation.map(|state| state.word().to_owned())`. That is a `&'static str` copied into
  a `String` for each row.

Scenario: a server at 20,000 queries a second drops most rows, or keeps only seconds of them. Each
query still pays three to five allocations to build a row that the writer then drops.

Fix: in the short term, make the row fields `&'static str` or `Arc<str>` where the value comes
from configuration (group name, client name, DNSSEC word, upstream). Keep the name as wire bytes
and format it on the writer thread. Store the addresses as 16-byte blobs. In the longer term, add a
sampling option that keeps one row in N. Also add a path that counts in memory, so the statistics
do not need every row. Measure the rate that the writer sustains, and write it next to the 100,000
target.

### PERF-8, Minor: global mutexes on the miss path

Evidence:

- `crates/pipeline/src/rate.rs:1680` and `1710-1730`: `Suppressed` is one `Mutex<Holds>`. `holds`
  runs for each client miss (`lib.rs:8118-8121`), and it calls `question.name.clone().into_owned()`
  before it takes the lock.
- `crates/resolver/src/inflight.rs:60`: the single-flight table is one
  `Mutex<HashMap<Request<'static>, ...>>`.

Scenario: a cold cache, or a flood of random subdomains, sends every query through both locks.

Fix: shard both tables by the hash of the name, as `RateTable` already does with 16 shards. Look
up with a borrowed key, or hash once and use the `raw_entry` API of `hashbrown`, so a check that
finds nothing allocates nothing.

### PERF-9, Minor: a full chase-hold table scans itself on every insert

Evidence: `crates/pipeline/src/lib.rs:3279-3290`. When the table holds `MOST` (4,096) entries,
`hold` runs `held.retain(...)` over the whole map under the mutex. If nothing expired, it refuses
the new entry, and the next insert scans again.

Scenario: a burst of failing Bogus chases fills the table. Then each failure costs a scan of 4,096
entries under a global lock.

Fix: use the half-eviction of `forget_held` (`crates/pipeline/src/rate.rs:1767-1791`). It costs one
pass for thousands of inserts. Another fix is to keep the time of the earliest expiry and skip the
scan until that time.

### PERF-10, Minor: the size of each spawned query future is unknown

Evidence:

- `crates/server/src/udp.rs:581-611`: one `JoinSet::spawn` for each datagram. The future holds
  the whole `DnsService::answer` state machine.
- `crates/pipeline/src/lib.rs:12146-12176`: `Answer<'a>` has 28 fields, among them five `Vec`s,
  `Option<String>`, `Option<Arc<_>>` and `Option<Name>`. It moves by value through
  `resolve_or_answer_locally`, `ask_elsewhere`, `continue_chain` and `follow_target`, which are all
  `async`.
- The update path, the zone transfer path and the chase across routes all live inside the same
  `answer` future, so every plain query reserves space for them.

Scenario: the future can be several kilobytes. Each datagram then allocates and zeroes that much,
and `MAX_IN_FLIGHT = 256` workers' worth stays resident.

Fix: print `size_of_val(&service.handle(...))` in a test and keep it under a budget. Put the cold
arms (update, transfer, chase) behind `Box::pin`. Turn on `clippy::large_futures`.

### PERF-11, Minor: routing does three suffix walks and two linear scans for each query

Evidence:

- `crates/pipeline/src/lib.rs:1727-1804`: `Policy::route` walks the zones of the operator, then the
  stubs, then the built-in zones. Each walk lowercases the name and does one SipHash lookup in
  `HashMap<Vec<u8>, usize>` (`crates/zone/src/lib.rs:3454`) for each label.
- `crates/core/src/forward.rs:253-259`: `Forwards::for_name` scans every `[[forward]]`, and
  `crates/pipeline/src/lib.rs:1356-1371` then scans `by_suffix` again.
- A query outside the recursion list calls `route` twice (`lib.rs:6337` and `6447`).
- `recursion_for(...).allows(client)` runs at `lib.rs:4361` and again at `5887-5890`.

Scenario: small with a homelab configuration. It grows in a straight line with the number of
forwards and client subnets.

Fix: lowercase the name once and walk its suffixes once against one index that holds zones, stubs
and forwards together. Compute the route once in `answer` and pass it down.

### PERF-12, Minor: a synchronous file read in an async API handler

Evidence: `crates/api/src/routes.rs:2269-2275` (`file_text_at`, `async`) calls `running_bytes`
(`2311-2330`). That calls `state.config.file_of(...)` and `std::fs::symlink_metadata` on the
runtime thread. `clients_file_at` (`2372-2376`) does the same.

Scenario: a slow disk, or a large generation, stalls one Tokio worker. That worker also serves DNS
over HTTPS and the TCP tasks.

Fix: wrap the read in `spawn_blocking`, as the other 119 store calls already are.

### PERF-13, Suggestion: TCP copies each answer once more than it has to

Evidence: `crates/server/src/tcp.rs:1000` allocates the query buffer for each query. Line `1043`
starts the answer from `Vec::new()`. Then `frame` (`1356-1361`) copies the whole answer into a new
`Vec` behind its two length bytes.

Fix: reserve two bytes at the front of `answer` and write the length in place. Or use
`write_vectored` with the length and the message. Start `answer` with a capacity of 512.

### PERF-14, Suggestion: the system allocator under 20 or more allocations a query

Evidence: there is no `#[global_allocator]` in `tadoru/src/main.rs`. A UDP query allocates in the
worker task (`udp.rs:567`) and frees in the spawned task, which can run on another thread.

Fix: measure `mimalloc` or `jemalloc` with `bench/run.sh`. Do this after PERF-2 to PERF-5, because
those remove the allocations, and an allocator only makes them cheaper.

## Strengths


- `Name` borrows the packet (`crates/dns-proto/src/name.rs:46-50`), and `Message::parse` refuses
  counts that the bytes cannot hold before it reads anything (`message.rs:266-278`).
- The zone suffix walk allocates nothing (`crates/zone/src/lib.rs`, `at_suffixes`). The blocklist
  key is on the stack. The name compressor uses a suffix index. Each of these has a benchmark that
  says why it was chosen.
- The cache has a real memory bound. It counts the bytes of its own hash table, admits by a count
  sketch, evicts by a sample, caps one name, and seeds the shard hash against a chosen-name attack.
- Each table keyed by client input that I read is bounded. The data plane has no unbounded channel.
- UDP uses one `SO_REUSEPORT` socket for each worker and takes the in-flight permit before the read.
- The query log never waits on the query path, counts what it drops, and writes from one thread in
  batches.
- The API reaches SQLite through `spawn_blocking`.
