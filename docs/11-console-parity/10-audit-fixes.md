# Audit Fixes

Tracked in an issue that the next sync makes.

## What

This feature fixes the findings of the audit of 2026-11-20 that fall to the server and its manual. Five reviewers
read the repository at `7dd6f0b93`, and their reports are in `docs/99-reference/audit-2026-11-20/`. Each task line
below names its finding IDs and its report. The console findings have a feature file of their own in the console
tree.

The work has six parts:

- The server stops being a reflector for clients outside `allow_recursion` (SEC-1).
- The cached path costs fewer locks, copies and allocations, and a bench holds the result (PERF-1 to PERF-6).
- Three crates come out of larger ones: the query log out of `state`, the long-running tasks out of the binary, and
  the parts of `config` that a plan names (ARCH-1, ARCH-2, ARCH-4, ARCH-5).
- Large files split, the public boundaries take typed values, and the rules of the style files match the code
  (ARCH-3, ARCH-7 to ARCH-17).
- The manual says how to point a network at the server, what the build holds, how to upgrade, and where to look when
  nothing resolves (DOC-1 to DOC-7).
- The Minor findings and the suggestions, in bounded tasks or as open lines.

## Why

The maintainer made the audit the top priority (decision 851). Phase 11 closes only when every Major finding is
done. There are 25 Major findings: 1 of security, 7 of performance, 8 of architecture, 2 of the console and 7 of the
manual. The triage of 2026-11-20 checked each finding at `e3242c95a`. All 87 still hold, three of them in part. The
maintainer decided every question of the triage in decisions 852 to 887.

Without SEC-1, a server whose port 53 is open to the internet sends answers of up to 1232 bytes, or 4096 where an
operator raised `edns_answer_payload`, for queries of about 50 bytes. That makes it a reflector with about 20x to
30x amplification. With the default `query_from`, it also gives the names of a home zone to anybody who can reach
the port.

## Spec

- [RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482), "Providing Minimal-Sized Responses to DNS Queries That
  Have QTYPE=ANY". Section 4.1: a server can answer ANY with one RRset of the name. Section 7: an answer over TCP can
  be complete. This feature takes section 4.1 over UDP (decision 853).
- Response Rate Limiting, by Paul Vixie and Vernon Schryver. It counts answers per client prefix and answers past the
  limit with TC=1, so a real client asks again over TCP. `05-recursive-resolver/07-rate-limiting.md` describes it.
  This feature applies the TC=1 answer to zone answers for clients outside the recursion list (decision 852).
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982), "Serial Number Arithmetic". Two serials are compared by
  the rule of section 3.2, and `<` on the raw number is wrong across the wrap (ARCH-10).
- [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945), TSIG, stays in phase 12 (`12-zone-replication/00-phase.md`).
  SEC-3 here only closes the path of a UDP PROXY claim (decision 856).

## Design

### A. Answers from a zone to outside clients (SEC-1, decisions 852 to 854 and 877 to 880)

Today `DnsService::limited` returns before `charge_query` for a client outside `recursion_for(transport)`. Such a
client gets REFUSED for each name this server does not hold, and that answer is small. But it gets a full answer
for each name of a zone, and nothing counts it.

- REFUSED stays uncounted. Every other UDP answer from a zone to a client outside the list counts against the query
  rate of its address and of its subnet (`rate_queries_per_minute`, or `rate_udp_queries_per_minute` where it is
  set, and the subnet of `rate_prefix`). Past the limit, the answer is empty and carries TC=1. A real client asks
  again over TCP, and a forger gains no amplification. TCP and the encrypted transports prove the address with their
  handshake, so they keep the limits they have today.
- QTYPE ANY over UDP gets one RRset of the name. TCP and the encrypted transports answer in full. The resolver path
  does not change, because the cache already refuses to keep an answer to ANY.
- The default of `query_from` becomes the eight ranges of the default of `allow_recursion`: `127.0.0.0/8`, `::1`,
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10` and `fc00::/7` (decision 879).
  While the default is in force, the start logs one line that says so. `manual/install.md` gets an upgrade note.
- A zone that needs the world on the new default, such as a zone of DNS-01 challenges or one whose ANAME needs a
  world-wide `query_from`, refuses the start after the upgrade. That refusal is accepted. Its repair path is tested,
  and the note about it comes first in the upgrade text (decision 877).
- UPDATE, zone transfers and NOTIFY keep sharing `query_from`. The upgrade note says what the new default refuses and
  how NOTIFY behaves under it (decision 878).

States and failure points: the charge happens in `handle` before the zone answer is written, so a crash between the
charge and the answer costs one count. Clients outside the list get counts of their own: a separate table, or a
reserved share of the rate table, as the plan picks with a test. So a flood of strangers cannot take the count of a
client of the house, and cannot grow the table past its bound (decision 880). The plan pass findings S1-P-001 to
S1-P-008 fold into the plan.

What an operator sees: `dns_rate_limited_total` counts zone answers too. `manual/configuration.md` says which answers
count and what the new default of `query_from` holds. `manual/troubleshooting.md` gets a row for a client that gets
TC=1 past the limit, and one for a client outside the new default. The manual says that the change bounds the
amplification and does not remove it (decision 880). The ADR supersedes the sentence "A client outside
the access list is not counted" of `07-rate-limiting.md`.

### B. The hot path (PERF-6, PERF-1, PERF-4, PERF-2, PERF-3, PERF-5)

The bench comes first, because a `perf` commit carries a measurement in its body (`04-doc-style.md`). The audit
lists PERF-6 after PERF-1 to PERF-4. This file puts it first for that reason.

- The bench is a Criterion bench of `DnsService::handle` on a warm cache, and one of `Cache::get` with `assemble`,
  in one process. Criterion is already a workspace dependency.
- The allocation budget is a test with a counting allocator. A counting allocator of our own needs `unsafe`, which
  the workspace denies, so the test uses `dhat` as a dev dependency, in its heap testing mode (decision 869).
- PERF-1: an `AtomicUsize` count beside the mutex of the ECS store, read with no lock, and a return before the store
  when ECS is off. A query that races an insert can miss the new entry once and get the general answer. That fails
  safe.
- PERF-4: `DnsService` holds its fields in one `Arc<Inner>`, so a clone is one count.
- PERF-2: `Value::Positive` holds `Arc<RecordSet>`. The records of a hit are built from the shared set. The byte count
  of an entry stays the same, so the cache bound does not move, and the snapshot format does not change.
- PERF-3: the hash of a `Name` lowercases into a 255-byte buffer and writes once, and agrees with its `Eq`. One
  `Cache::lookup` records, gets and claims under one guard, with one hash. A borrowed `CacheKey` serves a lookup, and
  the bench picks the shard count. The shard hash keeps its seed against chosen names.
- PERF-5: counter handles built once per recorder, with `&'static str` labels for the opcode, the rcode and the
  extended error code.

### C. The telemetry crate and the query-log row (ARCH-1, ARCH-6, ARCH-12, ARCH-18, PERF-7, decision 860)

The whole of `state::telemetry`, about 55,000 lines with its tests, moves into a new crate. `pipeline` then depends
on that crate and not on `state`. `state` keeps what is left: control, auth, the serials, the record times and the
backup. The backup of the query log reads the new crate. A plan comes first, with its ADR and the crate map: the name
of the crate, its dependencies, which `state` modules it needs (the database helpers, the place of its files), and
how `state::backup` reaches it without a cycle.

The move itself is move-only and needs a quiet window on the telemetry files (decision 862). The open lanes of
`roster.md` that edit telemetry and its backup (F170, F174, F176) must land first.

After the move, the row gets typed private fields and one constructor that takes a `Privacy` value, so redaction is
a property of the type (ARCH-6, ARCH-12). The names `Origin` and `Policy` of telemetry get names that no other crate
uses (ARCH-18). Then PERF-7 measures the writer, and makes both a faster store (compact addresses, fewer indexes, longer batches)
and a sampling setting that keeps one row in N with the statistics in memory. The manual states the measured rate
(decision 870).

### D. The split of `config` (ARCH-2, ARCH-5, decision 861)

A plan comes before any move. It proposes one coherent target for the whole of `config`: the `command` module and
`ConfigManager` too, not only the leaf crate and the zone store. The plan answers:

- Which crates the target holds, and what each owns. The candidates the audit names: a leaf crate for `url`, `atomic`
  and `trust_store`; a `zone-store` crate for the journal, the replay, the stub file, the zone clock and the record
  times; and a cut of `command` by the kind of write.
- How `ConfigManager` stays the sole writer (ADR-005) and keeps its order of commits (ADR-013), whichever crate holds
  each part.
- Which of its 99 public methods move, and which seams become traits under the ADR of decision 868.
- The order of the moves, each a move-only commit in a quiet window, and the rows of `05-storage-layout.md`.

The plan gets a Codex plan pass and an ADR. The tasks after it are the moves that the plan lists. The leaf crate
comes first in any target, because it frees `acme` and `blocklist-sources` from `config` (ARCH-5).

### E. The tasks crate (ARCH-4, decision 864)

The long-running tasks leave the binary for a new `tasks` library crate: the ANAME flattening, the NTA probe, the stub
refresh, NOTIFY, the certificate judge, the self-signed issue, the release check and the secrets task, as the plan
picks. The binary keeps the start, the wiring and the commands. A plan with its ADR and the crate map comes first. The
moves need quiet windows on `tadoru/src/`, which many lanes edit today.

### F. Large files (ARCH-3, decision 862)

A plan lists the files and their order. The first set: the inline tests of `pipeline/src/lib.rs` go beside their
modules, the production part of that file splits into `policy`, `route`, `forward`, `chase`, `row` and `restore`,
`main.rs::start` becomes named phases, and the inline tests of `config/src/command/updates.rs` go to their own file. A
move-only commit does not count against the size limit. It needs a quiet window on the moved file, and its review
reads `git diff --color-moved`. A large Major counts as done when its failure scenario no longer holds and the rest has open task lines in a later
phase (decision 873).

### G. Types and rules (ARCH-7 to ARCH-17, decisions 865 to 868)

- `Revision(u64)` and the typed times `UnixSeconds` and `UnixMillis` in `tadoru-core`, at the public boundary of
  each of `core`, `pipeline`, `state`, `config`, `api` and `blocklist-sources`. The JSON shape of the API stays the
  same, so `manual/api.md` does not change by a byte (decision 865).
- `QueryContext` keeps its fields private. A constructor and the cleaning builder are the only ways in.
- `Node` keeps one certificate source. The reader already refuses two, and its message stays the same.
- `Serial` in `dns-proto`, with no `Ord`, and `is_ahead_of` as the one comparison.
- The error rule becomes one error type per operation or module, with `thiserror`, and no `Result<_, String>`
  across a public boundary (decision 866).
- A new ADR allows a trait at a crate seam that inverts a dependency, even with one implementation (decision 868).
  `UpdatesWaiting`, `Preflight`, `ZonesCommitted` and seams like them become traits with typed errors. The hard rule
  of `AGENTS.md` that cites ADR-006 changes with it.
- No new comment cites a review ID or a decision number, and the old ones go now, file by file, in quiet windows
  (decision 867). A comment keeps the reason in its own words. A file that a planned move takes is cleaned after its
  move, so the move stays move-only.

### H. The manual (DOC findings)

The manual tasks stay in the plain English of `04-doc-style.md`. The link check (DOC-25) lands before the move of the
troubleshooting page (DOC-6), so the move cannot break a link without a failing test. The audit lists DOC-25 as a
suggestion, but it guards a Major. The changes of `manual/install.md` land as one commit, because six findings edit
the same page. DOC-16 and the console side of DOC-17 are in the console file.

## Tasks

Each task is one commit of about 600 changed lines of code and docs, with its tests on top (decision 863). A
move-only commit is exempt from that limit, needs a quiet window on its files, and is reviewed with
`git diff --color-moved` (decision 862). The estimate is in brackets. Each task that changes what an operator sees
updates `manual/` in the same commit. Every task line cites its report in `docs/99-reference/audit-2026-11-20/`.

- [x] 1. Docs: this feature file, its entry in `00-phase.md` with an exit criterion "Each Major finding of the
      audit of 2026-11-20 is fixed", the row of phase 11 in `docs/README.md`, and the move of the six reports to
      `docs/99-reference/audit-2026-11-20/`. The line of `AGENTS.md` that says "about 400 changed lines" says about
      600 (decision 863). [docs]
- [x] 2. `tadoru`: the test `the_quic_listeners_answer_and_close_with_the_revision` (`tadoru/src/listeners.rs:5709`)
      waits for a fact rather than 200 ms (`:5740`). It waits until the server confirms the handshake of both
      connections, for example through one answered request on each, under a deadline. Tests: the test fails where
      the wait is taken out, and passes 50 runs in a row. (review DC-A-101) [about 40]

Group A, the reflector:

- [ ] 3. Docs: the plan of tasks 4 to 6, with its Codex pass, and the ADR of decisions 852 to 854 and 877 to 880,
      with the plan pass findings S1-P-001 to S1-P-008 folded in. The sentence "A
      client outside the access list is not counted" of `05-recursive-resolver/07-rate-limiting.md` changes. A row
      for RFC 8482 in `docs/00-project/03-rfc-index.md`, as `planned`. (SEC-1, `rust-security.md`) [about 150]
- [ ] 4. `pipeline`: each UDP answer from a zone to a client outside `allow_recursion` counts against the query rate
      of its address and its subnet, and past the limit the answer is empty with TC=1. REFUSED stays uncounted.
      Clients outside the list get counts of their own, as the plan picks (decision 880). `manual/configuration.md`
      (which answers count, and that the change bounds the amplification and does not remove it) and
      `manual/troubleshooting.md` (a row). Tests:
      - a client outside the list sends ten times the limit of ANY over UDP for a zone name: each answer past the
        limit is empty with TC=1, and the control inside the limit is answered in full
      - the same flood over TCP: answered, and no UDP count moves
      - a name this server does not hold: REFUSED each time, and nothing is counted
      - a client inside the list is charged once, not twice
      - two addresses of one /24 and of one /56 share the subnet count
      - a flood from many outside addresses does not take the count of a client inside the list: the client of the
        house is answered in full, and the control without the separation is not [about 450]
- [ ] 5. `zone` and `pipeline`: ANY over UDP gets one RRset of the name, and TCP and the encrypted transports answer
      in full. The RFC 8482 row becomes `partial`, with its deviations. `manual/zones.md` (one paragraph). Tests:
      - hand-written wire bytes of the UDP answer at a name that holds A, AAAA, TXT and MX
      - the same question over TCP holds all four sets
      - DO=1: the answer carries the signatures of its one set only
      - ANY at an empty non-terminal and at a missing name: the same answer as today
      - a 60-second run of `message_parse` and `zone_read` [about 300]
- [ ] 6. `config`: the default of `query_from` becomes the eight ranges of the default of `allow_recursion`
      (decision 879), with a start log line while the default is in force. The row and the paragraph of
      `manual/configuration.md`, an upgrade note in `manual/install.md` whose first point is the start refusal of a
      zone of DNS-01 challenges or of a world-wide ANAME and its repair (decision 877), and what the new default
      refuses for UPDATE, transfers and NOTIFY (decision 878), and a row in `manual/troubleshooting.md`. Tests:
      - the default holds exactly those eight ranges
      - an explicit world list still answers an outside client, and a zone with its own `query_from` does not change
      - the log line shows with the default and not with an explicit list
      - a zone of DNS-01 challenges and a zone with a world-wide ANAME refuse the start on the new default, and start
        after the repair that the upgrade note gives
      - an UPDATE, a transfer and a NOTIFY from outside the new default are refused, and from inside are taken
        (SEC-1, `rust-security.md`) [about 350]

Group B, the hot path:

- [x] 7. `pipeline` and `cache`: a Criterion bench of `DnsService::handle` on a warm cache, and of `Cache::get` with
      `assemble`. A row in `docs/99-reference/benchmarks.md` with the commit hash, and the field
      `dns_querylog_dropped_total` in the record of a run. (PERF-6, `rust-performance.md`) [about 300]
- [x] 8. `pipeline`: an allocation budget test of a cached A answer over UDP, at the count of the time it lands.
      Each later task of this group lowers the budget and gives the new number in its body. Tests: the budget test
      fails with one more clone of the answer, and passes without it. (decision 869: `dhat` as a dev dependency) (PERF-6,
      `rust-performance.md`) [about 200]
- [ ] 9. `pipeline` and `server`: the ECS store keeps its count in an `AtomicUsize` beside its mutex, and `tailored`
      returns before the store when ECS is off. `DnsService` holds its fields in one `Arc<Inner>`, and its stale doc
      comment goes. Tests: with ECS off, a query takes no lock of the store (a counter of the test build); with ECS
      on, an answer stored for a subnet is read by the next query from that subnet, and the control from another
      subnet is not; a reload is seen by every clone, and two clones share the cache and the rate table. Bench numbers
      in the body. (PERF-1, PERF-4, `rust-performance.md`) [about 350]
- [ ] 10. `tadoru-core`, `cache` and `resolver`: `Value::Positive` holds `Arc<RecordSet>`, and a hit builds its
      records from the shared set. Tests: the bytes counted for an entry are the same as before, against hand
      values; the snapshot round trip and the `snapshot_decode` seeds do not change; a flush while a hit holds the
      set. (PERF-2, `rust-performance.md`) [about 400]
- [ ] 11. `dns-proto`, `cache`, `resolver` and `pipeline`: the hash of a `Name` lowercases into a stack buffer and
      writes once, and one `Cache::lookup` records, gets and claims under one guard of its shard, with one hash that
      the caller computes, and the mark of prefetch in the same call. Tests: a property that two names equal by `Eq`
      hash the same, over mixed case and every byte value; the counts of the sketch and the metrics of a hit, a miss
      and a due entry match hand values; two lookups of a due entry give one claim; a 60-second run of
      `name_parse`. (PERF-3, `rust-performance.md`) [about 550]
- [ ] 12. `cache`, `resolver` and `pipeline`: a borrowed `CacheKey` for a lookup, no clone of the suffix in
      `Forwarder::partition` and `Forwarder::via`, and a shard count that the bench picks. Tests: a borrowed key
      finds the entry of an owned key; the shard hash stays seeded. (PERF-3, `rust-performance.md`) [about 350]
- [ ] 13. `pipeline`: counter handles built once per recorder, with static labels for the opcode, the rcode and the
      extended error code, and a generation of the recorder. Tests: the lines of `/metrics` after a hit and after a
      REFUSED match hand-written text; an unknown opcode gets a bounded label; a new recorder gets new handles.
      (PERF-5, `rust-performance.md`) [about 300]

Group C, the telemetry crate:

- [ ] 14. Docs: the plan of the move of `state::telemetry` into a new crate, with its Codex pass, its ADR and the
      crate map (decision 860): the name, the dependencies, the helpers of `state` it needs, how `state::backup`
      reaches it without a cycle, and the quiet window. The plan also measures the rate that the writer keeps up
      with today, on the bench of task 7. (ARCH-1, PERF-7, `rust-architecture.md`, `rust-performance.md`) [about
      250]
- [ ] 15. The new crate and `state`: `state::telemetry` and its tests move, with no change inside them. Move-only.
      (ARCH-1, `rust-architecture.md`) [move only]
- [ ] 16. The new crate, `state`, `pipeline`, `api` and `tadoru`: the `use` lines and manifests follow the move.
      `pipeline` drops `state`. A boundary test that `pipeline` does not depend on `rusqlite` through `state`, the
      edge with its reason in `01-architecture.md`, and the `description` of each crate that changed its job.
      `05-storage-layout.md` names the crate that writes `telemetry.sqlite`. The fuzz target `bands_decode`
      moves with it, with its row in `01-wire-format-and-transports/08-fuzzing.md`, the CI matrices and
      `crates/dns-proto/tests/fuzz_schedule.rs`. Tests: the boundary test fails where
      `pipeline` depends on `state`; the query log and backup tests pass as they are. (ARCH-1,
      `rust-architecture.md`) [about 300]
- [ ] 17. The telemetry crate and `pipeline`: the row gets typed private fields and one constructor that takes
      `Privacy`, and `store_names` with `store_clients` become `Privacy`. `Origin` and `Policy` of telemetry get names
      of their own. The row of a query allocates nothing for the group, the client name, the DNSSEC word and the
      upstream. Tests: with names off, and with clients off, no column of a written row holds the name or the client,
      for every column; the writer writes the same columns as before for a hand-written row; a `compile_fail` doc
      test that a field cannot be set from outside. (ARCH-6, ARCH-12, ARCH-18, PERF-7, `rust-architecture.md`,
      `rust-performance.md`) [about 600]
- [ ] 18. The telemetry crate: a faster store, by the measurement of the plan of task 14 (decision 870): compact
      addresses, fewer indexes, longer batches, and the name as wire bytes that the writer formats, with a new form
      version of `telemetry.sqlite` and its
      migration. The measured rate goes in `benchmarks.md` beside the target of 100,000, and in
      `manual/query-log.md`. Tests: a store of the old form opens, migrates and reads the same rows; a crash at each
      step of the migration leaves a store that opens; the measured rate after the change is higher than before.
      (PERF-7, `rust-performance.md`) [about 500]
- [ ] 19. `config`, the telemetry crate and `pipeline`: a sampling setting that keeps one row in N, and the
      statistics counted in memory (decision 870), with its rows in `manual/configuration.md` and
      `manual/query-log.md`. Tests: one row in N is kept, by a hand count over a fixed sequence; the statistics count
      every query, sampled or not; N = 1 keeps every row. (PERF-7, `rust-performance.md`) [about 350]

Group D, the split of `config`:

- [x] 20. Docs: the plan of the whole split of `config` (decision 861): the `command` module and `ConfigManager` as
      well as the leaf crate and the zone store, with each crate of the target and what it owns, the sole writer
      kept, the methods that move, the seams that become traits (task 46), the order of the move commits, and the
      rows of `05-storage-layout.md`. Its Codex plan pass and its ADR. The ADR is ADR-379, and the plan is the
      sub-tasks of task 22 below. (ARCH-2, ARCH-5, `rust-architecture.md`) [about 400]
- [ ] 21. A new leaf crate, `config`, `acme` and `blocklist-sources`: `url`, `atomic` and `trust_store` move, and so
      do the ACME outcome types and `acme_id`, as the plan of task 20 says. `acme` drops `config`. The crate map and
      the reason of each edge in `01-architecture.md`. Tests: a boundary test that `acme` does not depend on
      `config`; the tests of `acme` and `blocklist-sources` pass as they are. (ARCH-5, `rust-architecture.md`) [about
      300, plus the move]
- [ ] 22. The moves that the plan of task 20 lists, each a move-only commit in a quiet window with a follow-up commit
      for its `use` lines and manifests. The plan writes them here as sub-tasks 22a, 22b and so on, in its order.
      The last one gives `config` the `description` of what it does then, and the rows of `05-storage-layout.md`.
      (ARCH-2, `rust-architecture.md`) [moves, plus about 300 each]

      Task 21 runs in five commits beside the first sub-tasks. 21a moves the rule of how a URL shows
      (`tadoru_core::redact`) and the ACME record words (`tadoru_core::acme`) into core. 21b makes the crate
      `file-io` with `atomic`, `moment`, `unread_at` and `FileError`, after 22c makes `FileError`. 21c makes the
      crate `cert-files` with `trust_store`. 21d puts `acme` and `blocklist-sources` on the new paths, drops `config`
      from `acme` and adds its boundary test, after task 47 lands. 21e puts `api` and the binary on the new paths
      and drops the public re-exports. Each move keeps its old path by a re-export until its follow-up (ADR-379 point
      9). The order: 21a, 22b to 22d, 21b to 21e, then 22a and 22e on.

  - [ ] 22a. `cert-files` and `config`: `pkcs12` moves, with the fuzz targets `pkcs12_read` and `pkcs12_inside`,
        their seeds, regressions and seed writer, the rows of `ci.yml` and `nightly-fuzz.yml`, and
        `08-fuzzing.md`. Move-only, after the lanes of PKCS #12 land.
  - [ ] 22b. `config`: `JournalMark`, `ZoneMarks` and `exactly` move from `generation.rs` into `journal.rs`, and
        the marking logic of the journals (`Lineage`, `marks` and their tests) moves out of `journal.rs` into
        `generation/marks.rs`, where it stays (decision 907). `Marks` stays in `generation.rs`. The journal and its
        submodules then name nothing of `generation`, so the move of 22e takes no edge back to it. Tests: the stored
        TOML of a record with marks against a hand-written fixture, before and after; an id of 15 or 17 octets and a
        checksum of 31 or 33 do not read.
  - [ ] 22c. `config`: one `FileError`, with the text and the `logged()` of `ConfigError`, for `learned_stubs`
        and the file of the zone clock, and `ConfigError::of_file` (decision 907). It moves to `file-io` in 21b.
        The three trigger constants of a checkpoint move into `journal::prune`. `ZONE_CLOCK_HELD` moves in 22e, into
        a `telemetry.rs` of `zone-store`, which the test of the page of metrics reads. Tests: each text of a
        refusal stays the same, by a literal.
  - [ ] 22d. `config`: the `cfg(test)` hooks of the journal, and the probe of the zone clock that a test of the
        witness reads, move behind `debug_assertions` and the feature `test-support`, each with its twin. Task 52
        groups them into one module later. Tests: `hook_gates.rs`; a hook broken once makes a test that uses it
        fail; a twin makes a release build with the feature fail where a gate loses `debug_assertions`.
  - [ ] 22e. A new crate `zone-store`: `journal`, `learned_stubs` and `zone_clock` move, and `config` re-exports
        them and turns on `zone-store/test-support` in its dev-dependencies. Each test of `config` that calls a
        hook of the moved modules then carries `#[cfg(debug_assertions)]`, as a test that calls a hook of another
        crate does, so a test build in release does not name a hook that it lacks. Move-only. Tests: each of
        `zone-store`, `config`, `api` and `tadoru` alone, with each hook broken once.
  - [ ] 22f. `api` and the binary name `zone_store`. The crate map and the rule of `zone` in
        `01-architecture.md` (the file of a journal is `zone-store`'s, its bytes `zone::journal`'s), the rows of
        `05-storage-layout.md` with a row of `aging.clock`, `manual/crates.md`, the boundary test of `zone-store`,
        and `tadoru/tests/writers.rs` (ADR-379 point 4), with fixtures that it refuses.
  - [ ] 22g. `config`: task 33 first, then `command/` is filed by the kind of write, in four move-only commits:
        `prune/`, `stopped/`, `zone_files/`, and `journal/` with `witness/lists`.
  - [ ] 22h. `config`: the fields of the journals go into `ZoneBook` and those of the witness into `WitnessBook`,
        both in the state `W` of a new `Gate<W>`, whose guard gives the `Turn` that every write of a book takes
        (ADR-379 point 5). Every lock stays its own, the books keep the place and the order where they drop today,
        and `Applying` keeps its `Drop`. A change of structure with a full review: a normalized diff of every method
        body, the order of the struct literal, and where each closure field drops. Tests: the cases of `Gate`
        that point 5 lists, two that compile and four that must fail. A test compiles each of the four from a file
        with the `rustc` of `rust-toolchain.toml` against the built crate, and checks that the output holds its
        code: E0451, E0616, E0597 and E0505. The same cases are `compile_fail` doctests too, as extra cover. And a
        unit test that the turn of one manager changes its own books and not those of another.
  - [ ] 22i. `config`, `api` and the binary: the handles `zones()`, `witness()` and `stopped()`, in four commits.
        The public methods of `ConfigManager` are 50 or fewer, by a test that counts them.
  - [ ] 22j. Docs: the measure of 22m, by making the fields of both books private in a scratch tree and counting
        the errors per file, written here as the sub-tasks of 22m.
  - [ ] 22k. `config` and docs: the `description` of `config`, its line in the crate map, `manual/crates.md` and
        the rows of `05-storage-layout.md` as they stand. E1 to E3 hold.
  - [ ] 22l. Stage L3: the crate `settings`, with the four setting fuzz targets, after task 16 and the move of the
        setting values of telemetry to core. Its own plan pass first. E4 holds.
  - [ ] 22m. Stage L1: the state of each book private to its module, by the sub-tasks of 22j. E5 holds.
  - [ ] 22n. Stage L2: the writers of the journal kind and of the witness move into `zone-store` as
        `writer/journal` and `writer/witness`. They take the snapshot of `settings`, the marks of the running
        generation and `&ControlStore`, and return what `config` publishes. `Gate`, `GateGuard`, `Turn` and the
        state of the books move with them, and `Applying` with its `Drop` stays in `config`. E6 and E7 hold.

      ARCH-2 is done only when E1 to E7 hold (ADR-379 point 8, decision 902). Each is a check that a reader runs:

      - E1: `cargo tree -p zone-store -e normal` names no `config`, and `crates/zone-store/tests/boundary.rs` holds it.
      - E2: `tadoru/tests/writers.rs` passes, and the table of who writes each file in `05-storage-layout.md` names
        `zone-store` in the rows of the journal, `stub.zone` and `aging.clock`.
      - E3: `ConfigManager` has at most 50 public methods, by the test of 22i.
      - E4: `cargo tree -p settings -e normal` names no `config`, `state`, `zone-store` or `rusqlite`, and the four
        setting fuzz targets build from `crates/settings/fuzz`.
      - E5: the fields of `ZoneBook` and `WitnessBook` are private to their modules, and the test of 22h passes:
        each of its four cases fails to compile with its own error code, and the two others compile.
      - E6: `test ! -e crates/config/src/command/journal && test ! -e crates/config/src/command/witness` passes,
        and `crates/zone-store/src/writer/journal.rs` and `writer/witness.rs` exist. `zone-store` compiles them:
        `crates/zone-store/tests/boundary.rs` names `zone_store::writer::journal::ZoneWriter` and
        `zone_store::writer::witness::WitnessWriter`, the two entry points that `config` calls, so it builds only
        where both modules are in the crate. `grep -rn "impl ConfigManager" crates/zone-store/src` exits with 1, which is no
        match. An exit of 2 is an error of the check, not a pass.
      - E7: `cargo tree -p zone-store -e normal,build --prefix none` names neither `config` nor `notify`. It reads
        the resolved graph, so no build that is already in place can hide an edge.

Group E, the manual Majors that the audit puts first:

- [x] 23. `manual/install.md`: a last section "Make your network use it" (the address on the network at port 53,
      `forwarders`, the DNS option of the router, a check from another machine); the container example listens on an
      address of the network; "What you need to build" names the build with the console and the one without it; the
      release table says that the binary holds the console; the clone step says that it needs a login while the
      repository is private; a section "Upgrade" for the container, the systemd unit and a checkout (a backup first,
      the lines of the first start, what a downgrade does); and "Ask it something" gives the directory and the port of
      each way, with a variable in the commands. (DOC-1, DOC-19, DOC-4, DOC-22, DOC-5, DOC-7, `manual.md`) [about
      450]
- [ ] 24. `tadoru`, `state` and `manual/`: the product is "a DNS server" only, and no text names or promises DHCP
      (decision 874): the help text (`tadoru/src/main.rs:189`), the `description` of `tadoru/Cargo.toml` and of
      `crates/state/Cargo.toml` (its "The DHCP leases join it in phase 15"), `manual/README.md`, `manual/install.md`,
      the repository `README.md` (its lines 21 and 51), and the pages that promise it (`manual/databases.md:3,30,194`
      and `manual/configuration.md:1659`). A sentence about a DHCP server of another product that sends updates stays.
      `crates/state/tests/databases_page.rs` follows the table of `databases.md`. The sentence of
      `manual/configuration.md` on what waits for a restart names `telemetry_storage` and `telemetry_memory_mib`, and
      says that a removal of a device from an entry applies at once. Tests: the help test, and the page test of
      `databases.md`. (DOC-2, DOC-3, `manual.md`) [about 100]
- [x] 25. `tadoru/tests/manual.rs`: a check of every relative link and anchor in `manual/` and `console/manual/`.
      Tests: the check fails on a broken anchor and on a missing file, each in a temporary page. (DOC-25, `manual.md`)
      [about 150]
- [ ] 26. `manual/troubleshooting.md`: an index by symptom at the top (nothing resolves, one name fails, a change is
      refused, a start stops, a backup or a restore fails), with the common cases first, and the title "Troubleshooting"
      (decision 875). The link texts of other pages follow the title, among them the three of `manual/zones.md` that
      read "When something is refused". Needs a quiet window on the page. After task 25, which guards the move.
      (DOC-6, DOC-11, `manual.md`) [about 300]

Group F, the tasks crate and the large files:

- [ ] 27. Docs: the plan of the `tasks` crate (decision 864), with its Codex pass and its ADR: which long-running
      tasks leave the binary, what the binary keeps, the dependencies of the new crate, the order of the moves and
      their quiet windows, and the crate map with what the binary owns then. (ARCH-4, ARCH-16, `rust-architecture.md`)
      [about 250]
- [ ] 28. The moves that the plan of task 27 lists, each a move-only commit with a follow-up for its `use` lines,
      as sub-tasks 28a, 28b and so on. Tests: the tests of the binary pass as they are; the hook gate test reads the
      new crate. (ARCH-4, `rust-architecture.md`) [moves, plus about 300 each]
- [ ] 29. Docs: the plan of the split of large files: the files, their order and their quiet windows. The plan names
      the part that removes the harm of ARCH-3 before phase 11 closes, and turns the rest into open lines of a later
      phase (decision 873). (ARCH-3, `rust-architecture.md`) [about 100]
- [ ] 30. `pipeline`: the inline tests of `lib.rs` move to test files beside their modules. Move-only. (ARCH-3,
      `rust-architecture.md`) [move only]
- [ ] 31. `pipeline`: the production part of `lib.rs` splits into `policy`, `route`, `forward`, `chase`, `row` and
      `restore`, with no change but visibility and `use` lines. Move-only, in two commits where the plan says so.
      (ARCH-3, `rust-architecture.md`) [move, plus about 150]
- [ ] 32. `tadoru`: `main.rs::start` becomes named phases, with no change of behavior. Tests: the start refusal tests
      and the tests of the binary pass as they are. (ARCH-3, `rust-architecture.md`) [about 400]
- [ ] 33. `config`: the inline tests of `command/updates.rs` move to their own file. Move-only. The other large
      files of the plan become open lines here. (ARCH-3, `rust-architecture.md`) [move only]
- [ ] 34. Docs: `01-architecture.md` says the true line of `core`, `cache` and `api`, marks the planned crates as
      planned, and states its rules, not the history of a correction. The edges of tasks 16, 21 and 28 come with
      those tasks. (ARCH-16, `rust-architecture.md`) [about 150]

Group G, types at the boundaries:

- [ ] 35. `tadoru-core`, `pipeline` and `state`: `Revision(u64)`, `UnixSeconds` and `UnixMillis`, with serde as a
      plain number, at the public boundaries of the three crates (decision 865). Tests: `manual/api.md` and the
      OpenAPI document do not change; a revision and a `Generation` do not mix, and seconds and milliseconds do not
      mix (`compile_fail` doc tests). (ARCH-7, ARCH-11, `rust-architecture.md`) [about 600]
- [ ] 36. `config`: `Revision` and the typed times at the boundaries of `config`, after the moves of task 22 that
      touch them. (ARCH-7, ARCH-11, `rust-architecture.md`) [about 600]
- [ ] 37. `api` and `blocklist-sources`: `Revision` and the typed times at their boundaries, and the example of
      `06-rust-style.md` is then real. Tests: `manual/api.md` does not change. (ARCH-7, ARCH-11,
      `rust-architecture.md`) [about 500]
- [ ] 38. `pipeline`, `server` and `tadoru`: the fields of `QueryContext` go private, with a constructor and
      getters, and the clean on each read goes. Tests: an IPv4-mapped and an IPv4-compatible address reach every
      getter in their clean form through each way in; a `compile_fail` doc test that the address cannot be set
      directly. (ARCH-8, `rust-architecture.md`) [about 450]

The Minor findings:

- [ ] 39. `pipeline` and `resolver`: the suppression table and the single-flight table split into shards by the hash
      of the name, and a lookup that finds nothing allocates nothing. A full table of chase holds drops half its
      oldest holds in one pass. Tests: a flood of random names over two shards keeps the bound of each table; a held
      failure still holds the same name; 4,096 chase holds and one more cost one scan, by a counter of the test build,
      and a hold that still stands is kept. (PERF-8, PERF-9, `rust-performance.md`) [about 400]
- [ ] 40. `pipeline`, `server` and the workspace lints: a size budget test of the future of `handle`, `Box::pin` of
      the update, transfer and chase arms, and `clippy::large_futures`. Tests: the size test fails above its budget.
      (PERF-10, `rust-performance.md`) [about 200]
- [ ] 41. `api`: the file reads of `file_text_at` and `clients_file_at` run in `spawn_blocking`. Tests: the answers do
      not change. (PERF-12, `rust-performance.md`) [about 60]
- [ ] 42. `pipeline`, `tadoru-core` and `zone`: the route of a query is computed once per query from one lowercase
      name, and passed down. Tests: each case of the routing tests gives the same route as today. After task 31.
      (PERF-11, `rust-performance.md`) [about 450]
- [ ] 43. The workspace manifests and `.github`: `tokio` names no features in the workspace entry, each crate asks
      for what it needs, and `pipeline` builds without `net`, `fs` and `process`. `cargo deny check advisories` runs
      in `ci.yml` on each push and by hand, with a `deny.toml` (decision 859). (ARCH-19, SEC-6,
      `rust-architecture.md`, `rust-security.md`) [about 160]
- [x] 44. Docs and `state`: the ADR of the archive (decision 855) and its Codex plan pass, then the code: with a
      passphrase, a MAC over the manifest from a key that HKDF derives from the Argon2id output, the KDF settings in
      `Encryption`, and a cost of 64 MiB and 3 passes. `03-config-store-and-api/14-backup-restore.md`,
      `05-storage-layout.md` and `manual/backup.md`. Tests: a restore with the right passphrase refuses an archive in
      which one plaintext entry and its blake3 changed; an old archive restores; a wrong passphrase is refused before
      any entry is read; the settings written in the archive are the ones read back. (SEC-2, `rust-security.md`)
      [about 550]
- [ ] 45. `pipeline`, `api` and docs: an UPDATE or a NOTIFY over UDP that carries a PROXY claim is refused, and TCP
      claims stay as they are (decision 856); the sentence of `08-encrypted-transports/07-proxy-protocol.md:409-413`
      says the real risk. One counter of failed logins per account across addresses: past a threshold, a log line and
      a metric, with no delay (decision 857). `manual/troubleshooting.md`, `manual/accounts.md` and
      `manual/observability.md`. Tests: an UPDATE with a UDP PROXY claim that a rule admits for the claimed address:
      refused; the same UPDATE from the address itself: applied; failures from many addresses at one account pass the
      threshold and log once per window; failures at many accounts from one address do not. Two commits, one per
      crate, if review asks. (SEC-3, SEC-4, `rust-security.md`) [about 350]
- [ ] 46. Docs and `config`: the ADR that allows a trait at a crate seam that inverts a dependency (decision 868), and
      the line of `AGENTS.md` that cites ADR-006 says so. `UpdatesWaiting`, `Preflight`, `ZonesCommitted` and the
      seams like them become traits with typed errors, where the plan of task 20 puts them. Tests: the tests of each
      seam pass as they are; each typed error names its cause. (ARCH-14, ARCH-13, `rust-architecture.md`) [about 500]
- [ ] 47. `blocklist-sources` and `config`: the public-address check on every hop of a list URL; a source setting
      `private = true` for a list inside the house, refused after the upgrade until it is set, with a refusal that
      names it; and a coarse error text for a role below admin (decision 858). `manual/blocking.md`,
      `manual/configuration.md` and `manual/troubleshooting.md`. Tests: a first hop at `127.0.0.1` and at `10.0.0.1`:
      refused, and allowed with the setting; a same-host redirect whose name now resolves to a private address:
      refused; the error text for an operator names no address, and for an admin it does. (SEC-5, `rust-security.md`)
      [about 400]
- [ ] 48. `config`: `Node` stores one certificate source, and the message of two sources stays the same. Tests: each
      pair of sources is refused with that message; each single source reads. (ARCH-9, `rust-architecture.md`) [about
      250]
- [ ] 49. `dns-proto`, `zone`, `state`, `config` and `api`: `Serial`, with no `Ord`, and `is_ahead_of`, at every
      boundary, with the API shape unchanged. Tests: the RFC 1982 table of section 3.2 by hand, the wrap, and the pair
      that is undefined. Two commits if it passes 600 lines: `dns-proto` with `zone`, then the rest. (ARCH-10,
      `rust-architecture.md`) [about 600]
- [ ] 50. `zone`, `server` and `state`: the boolean-blind parameters of the report take a type: `Transport` for
      `Policy::allows`, a mode for `plain::of` and `at_accept`, and a named state for the constructor at
      `state/src/record_times.rs:83`. (ARCH-12, `rust-architecture.md`) [about 250]
- [ ] 51. Docs, `config` and `api`: `06-rust-style.md` holds the error rule of decision 866, where a test hook goes,
      and the rule of decision 867. `04-doc-style.md` holds the comment rule too. The errors of type `String` at
      public boundaries that task 46 does not cover become typed errors. (ARCH-13, ARCH-17, `rust-architecture.md`)
      [about 450]
- [ ] 52. `config` and `state`: the fault hooks of a crate sit in one module, so the applier reads without them, and
      the `cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))` files lose that attribute. After the
      moves of tasks 15 and 22 that touch the files. Tests: `tadoru/tests/hook_gates.rs` passes. (ARCH-15,
      `rust-architecture.md`) [about 400]
- [ ] 53. All crates and the binary: the old review IDs and decision numbers go from the comments, file by file in
      quiet windows (decision 867). Each comment keeps its reason in its own words. A file that a planned move takes
      is cleaned after its move. One commit per group of about 600 changed lines: (ARCH-17, `rust-architecture.md`)
  - [ ] 53a. `dns-proto`, `core`, `cache` and `blocklist`.
  - [ ] 53b. `zone`.
  - [ ] 53c. `resolver`.
  - [ ] 53d. `server`, `http3-quic`, `outbound` and `acme`.
  - [ ] 53e. `api`, in two commits where it passes 600 lines.
  - [ ] 53f. `blocklist-sources` and `console-files`.
  - [ ] 53g. `pipeline`, after tasks 30 and 31.
  - [ ] 53h. `state` and the telemetry crate, after task 15.
  - [ ] 53i. `config`, after the moves of task 22, in as many commits as it needs.
  - [ ] 53j. `tadoru` and the `tasks` crate, after the moves of task 28, in as many commits as it needs.
- [x] 54. `manual/crates.md`, `manual/cli.md` and `manual/README.md`: the row of `http3-quic` and the count, with a
      test that `crates.md` names every crate of `crates/`; the synopsis of `cli.md` names `acme` and `secret`, its
      list of commands that need a running server holds `blocking` and `secret list`, its table of stopped commands
      covers `blocking`, and its prose explains all eleven; the README lists the pages that a test holds and what each
      test holds, links the index of the console manual, and groups the pages for a contributor. (DOC-8, DOC-9,
      DOC-10, DOC-17, DOC-26, `manual.md`) [about 250]
- [ ] 55. `tadoru`: the test of `cli.md` walks every level and matches the heading of a command rather than any
      mention, and the doc comments of the two tests at `main.rs:5735-5742` part. The doc comment of `Accounts` keeps
      its ADR numbers in `//` comments, and a test refuses `ADR-` in the long help of every command. (DOC-9, DOC-20,
      `manual.md`) [about 250]
- [ ] 56. `manual/console.md` and `manual/README.md`: the page starts with "Turn on the web console" and the example
      with a self-signed certificate, and the index row names the console. (DOC-18, `manual.md`) [about 120]
- [ ] 57. `manual/`: a glossary page, linked from `manual/README.md`, and a short definition at the first use of each
      house word on each page, with the terms of decision 876: "config root" and "state root", and one sentence that a device of the console is
      an entry of `clients.toml`. (DOC-12, DOC-13, `manual.md`)
      [about 350]
- [ ] 58. `manual/`: a prose pass, one page group per commit: the long sentences, the paragraphs that explain the
      code, the quoted section names that become links, the links to the top of `configuration.md`, and the link
      texts. After tasks 23 and 26. (DOC-11, DOC-14, DOC-15, DOC-21, DOC-23, `manual.md`)
  - [ ] 58a. `install.md`, `README.md`, `console.md`, `blocking.md` and `clients.md`. [about 500]
  - [ ] 58b. `configuration.md`. [about 600]
  - [ ] 58c. `observability.md` and `backup.md`. [about 600]
  - [ ] 58d. `cli.md`, `zones.md` and `query-log.md`. [about 600]

Suggestions:

- [ ] 59. `server`: the TCP answer keeps two bytes in front for its length, so `frame` copies nothing. Tests: the wire
      bytes of a framed answer, and an answer of 65,535 octets and one past it. (PERF-13, `rust-performance.md`)
      [about 60]
- [ ] 60. `resolver`: an `Exchange` parameter struct for the variants of `exchange*`. (ARCH-21,
      `rust-architecture.md`) [about 300]
- [ ] 61. `manual/`: a page for a home network, one path from start to end, each step linked to its reference.
      (DOC-24, `manual.md`) [about 150]
- [ ] 62. `tadoru`: a measure of `mimalloc` against the system allocator on the bench of task 7, after tasks 9 to 12
      (PERF-1 to PERF-4). The choice is made then, by the measurement (decision 872). (PERF-14,
      `rust-performance.md`) [about 30, plus a measurement]
- [ ] 63. Open line for a later phase: the forwarder race and the chase budget move into `resolver` (ARCH-22), and the
      names that several crates share outside telemetry get names of their own (ARCH-18). Each needs its own plan.
      (`rust-architecture.md`)

The suspicions of `rust-security.md` (decision 887). S-4 is closed with no task:

- [ ] 63a. `server` and fuzz: a fuzz target `tcp_frames` of the length prefix and the pipelining of
      `crates/server/src/tcp.rs`, fed through the reader of the connection with no socket. Its seeds, a 60-second
      run, its row in `01-wire-format-and-transports/08-fuzzing.md`, the CI matrices, and its directory of
      regressions under `cargo test`. (S-3, `rust-security.md`) [about 200]
- [ ] 63b. `api` and fuzz: a fuzz target `client_header` of `named_client` (`crates/api/src/guard.rs:214`), the reader of
      the client header behind `api_trust`, in the fuzz workspace of `api`, with the same parts as task 63a. (S-3,
      `rust-security.md`) [about 150]
- [ ] 63c. `tadoru-core` and fuzz: a fuzz target `presented_parse` of `Presented::parse`
      (`crates/core/src/verifier.rs:151`), for the cookie and the bearer token, in a new fuzz workspace of `core`,
      with the same parts as task 63a and `crates/dns-proto/tests/fuzz_schedule.rs`. (S-3, `rust-security.md`)
      [about 200]
- [ ] 63d. `blocklist-sources` and fuzz: a fuzz target `redirect_beside` of `Address::beside`
      (`crates/blocklist-sources/src/fetch.rs:913`), which resolves the `Location` of a redirect, in a new fuzz
      workspace of `blocklist-sources`, behind a `cfg(fuzzing)` entry, with the same parts as task 63c. (S-3,
      `rust-security.md`) [about 200]
- [ ] 63e. A read-only check of S-1: whether a TCP peer that stops reading is dropped by a write timeout, and the most
      memory that 1,000 connections with 100 answers each in flight can hold (`crates/server/src/tcp.rs:79,86,859`).
      It writes its finding to a file outside the repository. It becomes a task line here only if it finds a defect.
      (S-1, `rust-security.md`) [read only]
- [ ] 63f. A read-only check of S-2: the proofs of DS absence and of an insecure delegation in `resolver`. It becomes a
      task line here only if it finds a defect. (S-2, `rust-security.md`) [read only]
- [x] 64. Two tests of the stopped-server commands failed now and then in the lanes: the lane sandbox refuses a
      file made under `/proc/self/fd/5` and `/proc/self/fd/6`, and a stopped command names its state root by that
      path. In a test build `Held::open` and `fits_the_proxy` move the root to a descriptor of 7 or more; the server
      build keeps `/proc/self/fd/N`, because a path by the number of the process can name another process in a
      container. Found while fixing the flakes, not an audit finding. [test only]
- [ ] 65. `backup_live`: `a_backup_beside_a_server_carries_the_rows_of_its_store_in_the_state_root` read the copy of
      the query log out of a live backup as corrupt (`DatabaseCorrupt`) in one of three full runs. Find whether a live
      backup can copy `telemetry.sqlite` corrupt, and fix it with a test that fails before the fix. [investigation]

ARCH-20 needs no task: `01-architecture.md:62-70` gives the reason for each part of `dns-proto` that the report
names.

Notes for Zeus:

- 69 lines, three of them with sub-tasks that a plan or a group fills (22, 28, 53). Of high risk: 3 (an ADR), 4, 5,
  6, 9, 10, 11, 12, 14, 16, 17, 18, 19, 20, 21, 22, 27, 28, 38, 39, 42, 44, 45, 46, 47, 49 and 59. One Codex plan pass
  covers a group: task 3 for 4 to 6, task 14 for 15 to 19, task 20 for 21 and 22, task 27 for 28, and the ADR of task
  44 for its code. Of medium risk: 2, 7, 8, 13, 23 to 26, 29 to 37, 40, 41, 43, 48, 50 to 52, 54 to 58, 60, 61, 62 and 63a to
  63d (fuzz targets, as tasks 10 and 10a of `09-update-check.md`). Tasks 63e and 63f are read only and need no review
  unless they find a defect. Of low risk: 1 and 53 (comments only; one Athena review per commit is enough, and a pure comment commit can skip
  review as a mechanical text change).
- The move-only commits (15, 22, 28, 30, 31, 33) are medium: their review reads `git diff --color-moved` and checks
  that nothing moved changed. The follow-up commit of each move carries the risk of its group.
- Task 2 is a test fix only, so it is medium. `tadoru/src/listeners.rs` is held by F179, F180 and F181 today. It can
  ride with the next of them that lands, or wait for them.
- Task 17 changes no column of the store, so it stays high only for the privacy rule of the row. Tasks 35 to 37 change
  no wire shape, so they are medium, but a test must hold `manual/api.md` byte for byte.
- The order follows the audit's "What to fix first": SEC-1, then the hot path, then ARCH-1 and ARCH-2 as planned
  splits, then DOC-1, DOC-2 and DOC-6, then the other Majors, then the Minors. Three changes to that order: the bench
  (task 7) comes before PERF-1, so each later `perf` commit has a measurement; the link check (task 25, a suggestion)
  comes before the move of the troubleshooting page, which it guards; and the test fix of task 2 comes first because
  it is small and stands alone.
- The Majors and their tasks: SEC-1 3-6; PERF-1 9; PERF-2 10; PERF-3 11-12; PERF-4 9; PERF-5 13; PERF-6 7-8; PERF-7
  14, 17-19; ARCH-1 14-16; ARCH-2 20, 22; ARCH-3 29-33; ARCH-4 27-28; ARCH-5 21; ARCH-6 17; ARCH-7 35-37; ARCH-8 38;
  DOC-1, DOC-4, DOC-5 and DOC-7 23; DOC-2 and DOC-3 24; DOC-6 26. Phase 11 closes when these are done. A large Major,
  such as ARCH-3 or PERF-7, counts as done when its failure scenario no longer holds and the rest has open task
  lines in a later phase (decision 873). ARCH-2 is the exception: it counts as done only by its exit criteria E1 to E7
  under task 22, and its stages L1 to L3 stay in this phase (ADR-379 point 8, decision 902).
- No line waits for a decision: the maintainer took them all in decisions 852 to 887.
- Quiet windows: the moves of tasks 15, 22, 28, 30, 31 and 33, task 26 on `manual/troubleshooting.md`, and the clean-up
  of task 53 each need a window with no other lane on their files. The open lanes of `roster.md` that hold telemetry
  (F170, F174, F176), `tadoru/src/listeners.rs` and its siblings (F166, F169, F175, F178 to F181) and
  `manual/troubleshooting.md` (most of them) land first.
- `pipeline/src/lib.rs` is edited by tasks 4, 9, 11, 12, 13, 17, 38, 39, 40 and 42. Land them before the split of task
  31, or after it, but not across it. Task 42 is written for after it.
- `AGENTS.md` and `console/AGENTS.md` are untracked steering (`.gitignore`), so the line of task 1 and the ADR-006
  line of task 46 are local edits of Zeus, not parts of the commit. `console/AGENTS.md` moves to about 600 lines too
  (decision 871).
- Fuzz: task 5 runs `message_parse` and `zone_read`, task 11 runs `name_parse`, the moves of task 22 keep the journal
  targets and their seeds where the plan puts them, and the fuzz target `bands_decode` of `state` reads
  `state::telemetry::bands`, so it moves with task 15 into a `fuzz/` workspace of the new crate. Task 16 then updates
  its row in `08-fuzzing.md`, the list of targets in `AGENTS.md`, the CI matrices and
  `crates/dns-proto/tests/fuzz_schedule.rs`. Tasks 63c and 63d make two new fuzz workspaces, so the same four places
  name them, and the list of targets in `AGENTS.md` gains the four targets of tasks 63a to 63d. Seeds that a format
  change moves are written in the same commit.
