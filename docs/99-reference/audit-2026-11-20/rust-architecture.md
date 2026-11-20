# Rust architecture audit: opinions, organization, crate APIs

Date: 2026-11-20. Tree: `tadoru/` at `7dd6f0b93` (main). I only read the code. I did not run cargo.
The line counts come from `wc` and from a script. The script cuts each file at its first
`mod tests`. Thus the production counts are estimates (about ±5%).

Production lines and test lines per crate (estimated):

| Crate | Prod | Test | | Crate | Prod | Test |
|---|---|---|---|---|---|---|
| config | ~120k | ~98k | | zone | ~22k | ~46k |
| tadoru (bin) | ~55k | ~91k | | pipeline | ~21k | ~58k |
| state | ~50k | ~68k | | dns-proto | ~14k | ~18k |
| resolver | ~50k | ~58k | | core | ~11k | ~12k |
| api | ~43k | ~63k | | server | ~10k | ~17k |

---

## Q1. How opinionated is the code? Grade: B-

The code has strong opinions, and they are written down. At the bottom of the stack, the code
keeps them with real discipline. `dns-proto`, `core` and `blocklist` are pure in fact: they hold no
`tokio`, no `std::fs` outside tests, and no sockets. ADR-006 holds almost exactly: the production
code defines two traits, and each has two impls. The workspace denies `unwrap_used`, and every
`allow(clippy::unwrap_used/expect_used)` I sampled sits in test code. The accessor names of `Flags`
follow the style file with no exception (`authoritative()` / `with_authoritative()`).

Higher up the stack, the code drifts from its own rule book. Some rules stopped being true, and nobody changed the text:

- `06-rust-style.md` uses `Revision(u64)` as its model newtype, but no such type exists. 193
  production sites pass `revision: u64`.
- "One error enum per crate" is false everywhere. `zone` has about 26 error types, `config` 19,
  `core` 18 and `dns-proto` 9.
- "Keep the raw field private" fails at the most important boundary of the query path. A review
  found the bypass, and the fix re-cleans the value on each read, so the field is still public.

The comments have a habit of their own. About 1,700 production comments in `crates/` cite review
IDs, and 188 distinct "decision N" numbers point to nothing that I found in the repository.
The rules are strong. The upper crates obey them unevenly, and the comments record the history of
each change in place of its design.

## Q2. How well is the code organized? Grade: C

The crate graph has no cycles. Its edges mostly match `01-architecture.md`, and two `boundary.rs`
tests guard the pure engines. Five things pull the grade down:

1. **One undocumented edge.** `pipeline` depends on `state`, the SQLite crate. That puts
   `rusqlite`, `tar`, `flate2`, `chacha20poly1305` and `argon2` into the build of the query path.
   For `blocklist`, the architecture argues that `pipeline` must not depend on the filesystem.
   This edge breaks that argument, and no document mentions it.
2. **`config` is a god crate.** Its `command` module alone is about 133k lines (143 files).
   `ConfigManager` has 99 public methods across 50 `impl` blocks. It owns the zone journals, the
   stub files, the zone clock, ACME outcomes, the serial witness and the dynamic-update replay.
   All of this is "durable", but none of it is the TOML text of the operator. Its own `lib.rs` says "It knows
   nothing about DNS".
3. **The binary is not thin.** The doc says "thin binary crate", but `tadoru/` holds about 55k
   production lines. It owns domain tasks: ANAME flattening, the NTA probe, the stub refresh,
   NOTIFY, certificate judging, self-signed issuance and the release check.
4. **Very large files and functions.**
   - `pipeline/src/lib.rs` is 56,250 lines: about 14.2k lines of production code and one inline
     `mod tests` of 42k lines.
   - `impl DnsService` is one block of about 5,200 lines.
   - `main.rs::start` is 987 lines.
   - `resolver::iterate::ask` is 746 lines.
   - `pipeline::answer` is 505 lines.
5. **Helpers in the wrong crate force heavy edges.** `acme` depends on all of `config` for
   `url::shown` and `atomic::write_bytes`. It does not use the node data that the doc gives as the
   reason.

## Q3. API design between crates (ADR-011 "invalid states unrepresentable"). Grade: C+

Two crates do this well:

- **`core`:** `ClientName`, `ClientId(u16)`, `GroupName`, `HostName`, `UrlPath`, `CommandId`,
  `Generation(u64)`, `AccessList`.
- **`dns-proto`:** `RecordType`, `Rcode`, `Ttl`, `Opcode`. Its modules are private, and it
  exports a curated list of types.

`config::Node` also keeps its fields private, and its accessors return `Duration`.

At the boundaries where the data has the most meaning, primitives leak:

- **The query-log row.** The row that `pipeline` hands to `state` uses `qtype: u16`, `rcode: u16`,
  `dnssec: Option<String>`, `chain` and `path` as JSON `String`s, `client_group: Option<String>`
  and `at: i64` ms. Its fields are all public, and its constructor takes `(i64, u16, u16, …)`.
  This happens even though `state` already depends on both `dns-proto` and `core`.
- **Revisions and times.** Revisions are a raw `u64` in six crates. About 315 production
  parameters or fields carry time as `i64` or `u64`.
- **SOA serials.** Serials live in RFC 1982 sequence space, where `<` is wrong. They are a bare
  `u32` across `dns-proto`, `zone`, `state`, `config` and `api`. The only thing that keeps them
  correct is the habit of calling `is_ahead`.
- **The certificate source.** `config::Node` stores it as four independent fields, which allows
  combinations that the accessor then resolves by priority.

---

## Findings

### ARCH-1 — Major — `pipeline` depends on the SQLite crate, and no document says so
- Evidence: `crates/pipeline/Cargo.toml:15` (`state.workspace = true`). Its uses are
  `crates/pipeline/src/lib.rs:46` (`use state::telemetry::Source`), `:351`
  (`queries: Option<state::QueryLog>`), `:5676` (`with_query_log`), `:12118`
  (`state::QueryRow::new`), and `crates/pipeline/src/search.rs:12`, `transfer.rs:20`,
  `update.rs:185`. The `state` dependencies come from `crates/state/Cargo.toml`: `rusqlite`,
  `tar`, `flate2`, `chacha20poly1305`, `argon2`, `tempfile`, `rustix`.
- Rule broken: `docs/00-project/01-architecture.md` lists each edge with its reason, and lists no
  `pipeline → state` edge. `docs/04-blocking-and-first-deploy/01-blocklist-engine.md:507` says the
  purpose of the split is to keep "HTTP and the filesystem out of the crate `pipeline` depends on".
  The comment at `pipeline/src/lib.rs:5670` shows that the query log is only a bounded
  `try_send`. The query path needs a row type and a sender, not the crate that holds the backup
  archive and the account store.
- Why it matters: the layering argument of the whole document has an exception that the document
  does not show. Because `state` holds telemetry (about 55k lines) beside auth, backup and control,
  any later change to `state` reaches the query path.
- Fix: move `state::telemetry` out into its own crate (`telemetry` or `query-log`). Better still,
  move only the row, the `Source`/`Policy` enums and the sender into `core`, and keep the writer
  in `state`. Then add a `pipeline` entry to the `boundary.rs` tests.

### ARCH-2 — Major — `config` is a god crate, and `ConfigManager` is a god object
- Evidence:
  - `crates/config/src/command.rs` (15,774 lines) and `crates/config/src/command/` (143 files,
    117,665 lines).
  - `ConfigManager` has 99 `pub fn` across 50 `impl ConfigManager` blocks. The struct is at
    `command.rs:582`.
  - `config/src/lib.rs:1-5` says "It knows nothing about DNS". Yet the crate holds:
    - `command/updates.rs`, the RFC 2136 update path, with 5.6k production lines.
    - `journal.rs`, which owns `STATE_ROOT/zones/<id>/updates.jnl` (6.5k lines with its
      directory).
    - `zone_clock.rs` (4.9k lines).
    - `learned_stubs.rs`, which owns `STATE_ROOT/zones/<id>/stub.zone`.
    - `command/acme.rs`, `pkcs12.rs`, `trust_store.rs`, `url.rs` and `catalog.rs`, the table of
      known blocklists (2.3k lines).
  - `lib.rs:68-105` re-exports about 90 names from `command` alone.
- Rule broken: `01-architecture.md:23` says "Config manager: TOML files, watcher, generations,
  snapshot builder". The crate's real job is "every durable write that is not a SQLite row". So
  files under `STATE_ROOT` are split between `config` and `state` with no rule that a reader can
  state.
- Why it matters: compile times and the cost of review grow with the crate. Any task that touches
  "a write" lands in one 120k-line crate. Inside that crate, the sole-writer invariant (ADR-005) is
  the only rule that organizes the code.
- Fix: keep `ConfigManager` as the serializer. Move the zone persistence (journal, replay, stub
  file, zone clock, record times) into a `zone-store` crate that `config` drives. Move `url`,
  `atomic` and `trust_store` into a small utility crate (see ARCH-5).

### ARCH-3 — Major — Very large files and functions, and inline test modules of 25–42k lines
- Evidence:
  - `crates/pipeline/src/lib.rs`: 56,250 lines. Production code ends near `:14172`, and
    `mod tests` runs from `:14179` to `:56250`.
  - The `impl DnsService` block spans `:4152` to about `:9397` (about 5,200 lines).
    `async fn answer` at `:5717` is about 505 lines.
  - `crates/config/src/command/updates.rs` is 30,942 lines, and its tests run from `:5645` (about
    25k lines inline).
  - `tadoru/src/main.rs:766` `fn start` is about 987 lines.
  - `crates/resolver/src/iterate.rs:1842` `async fn ask` is about 746 lines.
  - `tadoru/src/cli.rs` is 17,437 lines, and about 9k of them are production.
  - `crates/api/src/routes.rs` holds about 8.5k production lines in one file.
  - 32 files hold more than 2,000 production lines.
- Rule broken: none is written down, but the `lib.rs` of `pipeline` says the stages are "plain
  sequential code inside `handle`". In practice that has become one 14k-line module. The policy,
  the routing, the forwarder race, the chase budget, the cache restore and the row building are
  all private items of one file.
- Why it matters: an edit to any test of `pipeline` recompiles the crate's 56k-line root module.
  A reader cannot find where a stage ends. A module gives a privacy boundary: it says which
  items the forwarder can touch. Here that boundary does not exist, because everything is private
  to one file.
- Fix: split `pipeline/src/lib.rs` into `policy.rs`, `route.rs`, `forward.rs`, `chase.rs`,
  `row.rs` and `restore.rs`. Move each `mod tests` beside its module, as `state` already does
  (`telemetry.rs:36-49`). Break up `main.rs::start` into named phases.

### ARCH-4 — Major — The binary crate is not "thin"
- Evidence: `01-architecture.md:34` says "Thin binary crate: read bootstrap.toml, wire crates
  together, CLI subcommands." In fact `tadoru/` holds about 55k production lines and about 91k
  test lines (the third-largest crate), with 50 entries in `tadoru/src/`. Domain logic lives
  there:
  - `aname.rs`: the flattening task, its timers and its backoff.
  - `negative.rs`: the NTA probe and lift.
  - `learned.rs`: the stub refresh protocol.
  - `notify.rs`: 3.7k lines with its directory.
  - `certificates.rs`: the judge of a certificate (`01-architecture.md:142-144` says that
    `config` hands certificates to it).
  - `self_signed.rs`: 4.2k lines.
  - `release_check.rs`: 6k lines.
  - `secrets.rs`: 4.4k lines.
  - `listeners.rs`: 15.7k lines with its directory.
- Why it matters: the binary cannot be a dependency, so this logic can be tested only through the
  tests of the binary. Also, the crate map does not show where the behavior lives. For
  example, nothing on the map tells a reader that ANAME resolution lives in `tadoru/`.
- Fix: either update the map so it says what the binary owns, or move the long-running tasks into
  a `tasks` (or `runtime`) library crate that the binary wires together.

### ARCH-5 — Major — `acme` depends on all of `config` for two helpers, and the documented reason is stale
- Evidence: `01-architecture.md:133-135` says that `acme` depends on `config` to read the
  checked node file. But in fact, `acme` uses `config::url::shown` (12 sites, for example
  `crates/acme/src/client.rs:324,363,700,727`), `config::atomic::write_bytes`
  (`crates/acme/src/store.rs:756`) and `config::command::acme::{AcmeOutcome, acme_id}`
  (`crates/acme/src/run.rs:12,536,877`). I found no use of `config::Node`, `config::Acme` or
  `config::Snapshot` in `crates/acme/src`. `blocklist-sources` also reaches into `config` for
  `config::trust_store::read` (`crates/blocklist-sources/src/fetch.rs:424`).
- Why it matters: a protocol client compiles the whole storage stack (`config → state → rusqlite`,
  `zone`, `blocklist`) to redact a URL. The documented reason for the edge is false, so a reviewer
  who trusts the map is misled.
- Fix: move `url`, `atomic` and `trust_store` into a leaf crate. Move the ACME outcome types into
  `core` or `acme`. Then the `acme → config` edge goes away.

### ARCH-6 — Major — The boundary type between the query path and the query log is primitives, all `pub`
- Evidence: `crates/state/src/telemetry.rs:752-830` (`pub struct QueryRow`) has these public
  fields:
  - `at: i64` (ms).
  - `qtype: u16` and `rcode: u16`.
  - `client_name: Option<String>` and `client_group: Option<String>`, although `core` has
    `ClientName` and `GroupName`.
  - `upstream: Option<String>`.
  - `dnssec: Option<String>`.
  - `chain: Option<String>` ("as JSON") and `path: Option<String>` ("as JSON").
  - `extended_errors: Option<Vec<u16>>`, although `dns-proto` has `InfoCode`.

  The constructor `:844` is `pub fn new(at: i64, qtype: u16, rcode: u16, source: Source)`, which
  has two adjacent `u16`s that a caller can swap. The call site at
  `crates/pipeline/src/lib.rs:12118-12123` passes `question.map_or(0, |q| q.qtype.value())`, so
  0 is a sentinel for "no question". At `:12107`, `dnssec` becomes
  `validation.map(|s| s.word().to_owned())`, so an enum turns into a `String` at the boundary.
- Rule broken: ADR-011 (`02-decisions.md:113-137`) says "`RecordType(u16)`, not bare `u16`" and
  "no sentinel values". `01-architecture.md:120-121` says public APIs "speak domain types only".
  `state` already depends on `dns-proto` and `tadoru-core`, so nothing stops the use of those
  types.
- A second risk: the privacy redaction (`store_names` / `store_clients`) is applied field by field
  at this one call site (`lib.rs:12090-12117`). Because every field is public and the struct has
  `..QueryRow::new(..)` defaults, a new column is stored unless somebody remembers to clear it.
- Fix: type the fields (`RecordType`, `Rcode`, `InfoCode`, `ClientName`, `GroupName`, a
  `Validation` enum, a `UnixMillis` newtype). Build a row only through a constructor that takes
  the privacy switches, so that redaction is a property of the type.

### ARCH-7 — Major — The style file's model newtype `Revision(u64)` does not exist
- Evidence: `docs/00-project/06-rust-style.md:163-165` says "Newtypes over primitives for anything
  with meaning: `Opcode(u8)`, `Rcode(u16)`, `Revision(u64)`". No `struct Revision(u64)` exists. The
  only `Revision` types are an API DTO (`crates/api/src/routes.rs:6857`) and a private struct
  (`crates/blocklist-sources/src/refresh.rs:2106`). `revision: u64` appears at 193 production
  sites: config 122, api 27, state 17, blocklist-sources 13, pipeline 9, core 4, zone 1. Examples:
  `crates/pipeline/src/lib.rs:5420` (`pub fn reload(&self, revision: u64, settings: Settings)`),
  `crates/state/src/control.rs:2065` (`by_revision(&self, revision: u64)`),
  `crates/core/src/command.rs:67`. Revisions also share the type `u64` with `Generation`, which
  *is* a newtype (`crates/core/src/key.rs:14`), and with byte counts and serial-witness counters.
- Why it matters: the headline example of the project's own rule is not followed. A config
  revision and a cache generation are both `u64` at many call sites, and mixing them up is a quiet
  correctness bug.

### ARCH-8 — Major — A public field defeats a sanitizing builder, and the fix re-cleans on each read
- Evidence: `crates/pipeline/src/lib.rs:106` has `pub client_address: Option<std::net::IpAddr>`,
  with a doc that says "Set through [`QueryContext::with_client_address`]". The builder at `:236`
  makes the address canonical and refuses the IPv4-compatible form. The comment at `:244-247`
  admits the gap: "The field is public, so a caller can set it without the builder". Its fix
  ("Found by review") cleans the value again on each read. Callers set the field directly (`crates/server/src/doq.rs:149`,
  `http3.rs:146`, `https.rs:881,1237`, `tadoru/src/dns01_wait.rs:273`). All other fields of
  `QueryContext` are public too (`:86-118`).
- Rule broken: `06-rust-style.md:172-175` says "Enforce invariants at construction so no caller
  has to remember a cleanup step… Keep the raw field private."
- Why it matters: this is the address that every ACL, rate limit, client table and query-log row
  reads (`:255-258`). The invariant is now kept by a second normalization on each read, which is
  exactly the "cleanup step" that the rule forbids.
- Fix: make the fields private, and give the struct a constructor and getters.

### ARCH-9 — Minor — Certificate source is stored as four independent fields
- Evidence: `crates/config/src/node.rs:143-147` has `tls_files: Option<TlsFiles>`,
  `tls_pkcs12_file: Option<PathBuf>`, `tls_self_signed: bool` and `acme: Option<Acme>`. The
  accessor at `:383-396` returns the first present one in a fixed priority. Its doc says "Never
  two", but the type does not enforce that. A `CertificateSource` enum already exists
  (`crates/config/src/certificate.rs:34-44`).
- Rule broken: ADR-011 says "Make invalid states unrepresentable in types before adding runtime
  validation."
- Fix: store `certificate: Option<OwnedCertificateSource>`, and have the reader of the file refuse
  two sources.

### ARCH-10 — Minor — SOA serials are a bare `u32` in five crates
- Evidence: `crates/dns-proto/src/rdata.rs:332` (`pub serial: u32`), and
  `crates/dns-proto/src/serial.rs:6` (`pub fn is_ahead(new: u32, old: u32)`). The same bare type
  appears at `crates/state/src/witness.rs:201,232`, `crates/api/src/zone_records.rs:117`,
  `crates/config/src/command/statement.rs:470` and
  `crates/config/src/command/witness/gate.rs:207-212` (`new(zone, first: u32, serial: u32)`).
- Why it matters: `<` on serials is wrong (RFC 1982). Today nobody compares them by mistake: I
  found no raw comparison in production code, and `is_ahead` has 87 call sites. But only habit
  keeps it so. This is the textbook case for a newtype with no `Ord` and a named
  `is_ahead_of`.

### ARCH-11 — Minor — Time travels as raw integers with units only in the names
- Evidence: about 315 production parameters or fields named `now`, `at`, `until` or `*_at` have
  the type `i64` or `u64`. Examples: `crates/config/src/command.rs:1899` (`check(&self,
  command, if_changed: bool, now: i64)`), `crates/api/src/setup.rs:74,105,160`,
  `crates/acme/src/task.rs:107`, `crates/blocklist/src/record.rs:299,330`. The unit varies:
  `QueryRow.at` is milliseconds (`telemetry.rs:753`), and others are seconds.
- Fix: add one `UnixSeconds` / `UnixMillis` newtype in `core`.

### ARCH-12 — Minor — Boolean-blind parameters, against the style file
- Evidence: `06-rust-style.md:118-120` says "Avoid boolean-blind setters". Production examples
  that break it:
  - `crates/state/src/telemetry.rs:2744`: `reload(&self, retention, store_names: bool,
    store_clients: bool)`. The call site is `.reload(Retention::default(), true, true)` at
    `crates/pipeline/src/update.rs:2517`.
  - `crates/state/src/telemetry.rs:419`: `set(&self, names: bool, clients: bool)`.
  - `crates/server/src/https/plain.rs:35,85`: `of(doh: bool, challenge: bool)` and
    `at_accept(mode, listed: bool, trusted: bool)`.
  - `crates/state/src/record_times.rs:83`: `new(ttl: u32, off: bool, at: u64)`.
  - `crates/zone/src/policy.rs:36`: `allows(&self, update, sender, udp: bool)`, although
    `Transport` exists.
  - `crates/config/src/command.rs:7853`: `crash_next_stage_for_tests(marked: bool)`.

  The pair `store_names`/`store_clients` recurs in `pipeline::Settings`
  (`crates/pipeline/src/lib.rs:528-560`) and in `state`. Make it one `Privacy` type.

### ARCH-13 — Minor — The rule "one error enum per crate" is dead
- Evidence: `06-rust-style.md:179` says "One error enum per crate, with `thiserror`." In fact
  `zone` has about 26 error types, for example `JournalError`, `HeaderError`, `EditError` and
  `UpdateError`. `config` has about 19 and `core` about 18. `dns-proto` has 9, for example
  `ProtoError`, `SvcbError`, `TextError` and `NotifyError`. There are also `Result<_, String>` errors across public boundaries:
  `crates/config/src/command/statement.rs:555`, `crates/config/src/command/acme.rs:63`,
  `crates/api/src/logs/page.rs:53`, and `Preflight` at `crates/config/src/command.rs:797`
  (`Box<dyn Fn(&Snapshot) -> Result<(), String>>`).
- Verdict: an error type per operation is arguably the better idiom. But the written rule and the
  code disagree, and the repository's own rule says that a stale doc is a bug. Change the rule,
  or follow it.

### ARCH-14 — Minor — ADR-006 by the letter gives structs of closures, which are traits in disguise
- Evidence: `crates/config/src/command.rs:775-788` (`pub struct UpdatesWaiting`) holds four
  `Box<dyn Fn(&zone::ZoneId) …>` fields (`waiting`, `longest`, `close`, `open`). That is a vtable
  that somebody wrote by hand. Also `Preflight` (`:797`), `ZonesCommitted` (`:763`), and a
  comment at `:609-611`: "A closure rather than a trait, because there is one implementation".
  `config` has 25 boxed `Fn` in production, and `state` has 17.
- Why it matters: this is the dependency-inversion seam that a trait names and documents. The
  rule pushes it into an unnamed record with `String` errors. An honest exception to ADR-006
  ("a trait at a crate seam that inverts a dependency") is clearer.

### ARCH-15 — Minor — Test seams woven through production modules
- Evidence: 104 `thread_local!` blocks in production files under `crates/` and 16 under
  `tadoru/`. 216 `cfg`s name a `test-*` feature, and 433 mentions of `_for_tests`. Examples:
  `crates/config/src/command.rs:7729-7862` (`CRASH_BEFORE`, `crash_point` and a `panic!` behind
  `debug_assertions + test-support`), `as_an_older_build()` at `:7824-7830`, which the judgment
  path reads, and `crates/state/src/backup.rs:261,269`. Twelve production files carry
  `#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]`, for example
  `crates/config/src/command/ledger_prune/reads.rs:6`.
- Mitigation that exists: `tadoru/tests/hook_gates.rs` checks that every hook also needs
  `debug_assertions`. That is good work.
- Why it matters: debug and release builds run different code. A reader of the applier has to
  filter out the fault-injection branches by eye.

### ARCH-16 — Minor — `01-architecture.md` is out of date in several places
- `:17`: `core` holds "query context, config snapshot types". In fact `QueryContext` is in
  `pipeline` (`lib.rs:86`) and `Snapshot` is in `config::live`.
- `:18`: `cache` has "optional async L2 trait". No such trait exists (`crates/cache/src/` holds
  `lib, shard, sketch, snapshot, spans, telemetry`).
- `:33`: `api` "never writes files or databases directly". In fact `api` writes `auth.sqlite`
  rows (`crates/api/src/routes.rs:2789,2982,6523`) and the setup token file
  (`crates/api/src/setup.rs:174-195,334`). The real rule is "never writes the TOML files".
- `:34`: "Thin binary crate" is false (ARCH-4).
- `:133-135`: the reason for the `acme → config` edge is false (ARCH-5).
- The `pipeline → state` edge is missing (ARCH-1).
- `:9-10` and `:129-131`: the document tells the story of its own corrections ("Review found the
  sentence here…"). A map must state the rule, not its history.

### ARCH-17 — Minor — Production comments record review history, and some IDs cannot be resolved
- Evidence: about 1,700 production comments in `crates/` and about 240 in `tadoru/` match "Found
  by review", "Review found", "review XX-NNN" or "(R-…)". 188 distinct "decision N" numbers appear
  in `.rs` files, and they go up to "decision 824". The ADR log stops at ADR-371
  (`docs/00-project/02-decisions.md`), and I found no ledger in the repository that defines the
  higher numbers. Some citations cannot be resolved by a reader of the repository at all:
  `crates/pipeline/src/lib.rs:9078` ("the maintainer, Q4 (a)"), and `:9072` ("decision 346,
  review RACE-15").
- Why it matters: the comment density of production code is 30–33% in `pipeline/src/lib.rs` and
  `config/src/command.rs`, against 20% in `dns-proto/src/message.rs`. A large share of it is
  history. A citation that cannot be resolved is noise that looks like evidence.

### ARCH-18 — Minor — The same word means different things in different crates
- Evidence: 175 public type names are defined in two or more crates. `Origin` is in `blocklist`,
  `config`, `state` and `zone`, where it is the zone apex. `Kept` is in `dns-proto`, `core`,
  `config` and `zone`. `Outcome` is in 7 crates, `Refusal` in 7, `Limits` in 7, and `Held`,
  `Found`, `Asked` and `Checked` in 4 each. The clash forces aliases such as
  `crates/pipeline/src/search.rs:12` (`use state::telemetry::{Origin, Policy as Standing}`) and
  `crates/api/src/routes/vocabulary.rs:45,91,178,203` (`… as State`, `… as Origin`).
- Why it matters: this breaks the project's own "one word, one meaning" rule. Grep and
  rust-analyzer "go to type" become hard to use across crates.

### ARCH-19 — Minor — The workspace `tokio = ["full"]` makes per-crate feature narrowing a no-op
- Evidence: `Cargo.toml:14` (`tokio = { version = "1", features = ["full"] }`) and
  `crates/pipeline/Cargo.toml:25` (`tokio = { workspace = true, features = ["time", "sync"] }`).
  A crate that inherits a workspace dependency gets the workspace features plus its own, so
  `pipeline` compiles with `net`, `fs` and `process`. Its description says "Knows nothing about
  sockets", but the build does not enforce that.
- Fix: set no features in the workspace entry, and let each crate ask for what it needs.

### ARCH-20 — Suggestion — `dns-proto` holds policy and allocator models that are not wire format
- Evidence: `crates/dns-proto/src/heap.rs:1-25` models the chunk layout of glibc for a memory
  budget. `crates/dns-proto/src/ip_net.rs:190` (`pub fn sendable`) is a policy about which
  addresses a query can go to. `crates/dns-proto/src/freshness.rs` holds the HTTP cache lifetime.
  The docs justify each one (`01-architecture.md:62-70`), but the crate's description now runs to
  four claims.

### ARCH-21 — Suggestion — Signatures with many arguments where one struct is enough
- Evidence: 49 production `#[allow(clippy::too_many_arguments)]` in `crates/`. Ten of them are on
  the variants of `exchange*` in `crates/resolver/src/client.rs:1163-2114`, each with 7 or 8
  typed arguments, and four are in `crates/resolver/src/iterate.rs` (`:1474,1795,2616,3261`). The
  arguments are well typed (`Recursion`, `OnMismatch`, `Allowance`), so the fault is a missing
  `Exchange` parameter struct, not primitive obsession.

### ARCH-22 — Suggestion — `pipeline` is coupled to about 40 types of `resolver`
- Evidence: `crates/pipeline/src/lib.rs` names `resolver::` 694 times. Among the names are
  `Path` (32 times), `Chain` (19), `Verdict` (17), `Validator` (14), `Offer` (13), `Chase` (11),
  `Share`, `Entrant`, `Race` and `Speaker`. `resolver` exports 41 `pub mod`s
  (`crates/resolver/src/lib.rs:1-63`). The forwarder race and the chase budget live in
  `pipeline` (`lib.rs:3834` `struct Forwarder`, `:9081` `race_forward`, `:10068`
  `chase_spending`). The map says that `resolver` holds the forwarders (`01-architecture.md:22`).
- Why it matters: the line between "decides policy" and "resolves" is porous. Neither crate can
  change its resolution strategy without the other.

---

## Strengths (to be fair)

- **The pure crates are pure.** `dns-proto`, `core`, `zone` and `blocklist` use no `tokio`, no
  sockets, and no `std::fs` outside tests or fuzz helpers. I checked all four.
  `crates/zone/tests/boundary.rs` and `crates/outbound/tests/boundary.rs` turn the rule into a
  test.
- **ADR-006 is kept.** Production code defines two traits
  (`crates/api/src/list_upload/route.rs:523`, `crates/dns-proto/src/compress.rs:1055,1062`), and
  each has two impls. `state/src/lib.rs:8-11` explains why it has no `Store` trait.
- **Lint discipline is real.** All crates opt into `[lints]`. Every
  `unwrap_used`/`expect_used` escape that I sampled is test-only. `clippy.toml` bans
  `JoinError::into_panic` and the raw `toml_edit` parse, with reasons.
- **The API of `dns-proto` is the best in the workspace.** Its modules are private, and it exports a
  curated list of types (`lib.rs`). The names of `Flags` follow one rule with no exception, for
  example `authoritative` and `with_authoritative`.
- **`core` has good newtypes**, for example `ClientName(String)`, `ClientId(u16)`, `GroupName`,
  `HostName`, `UrlPath`, `CommandId`, `Generation(u64)` and `AccessList`.
- **`config::Node` keeps its fields private**, and its accessors return `Duration`
  (`node.rs:287,464,480,486`).
- **Every crate has a plain `description`**, and the hook-gate test
  (`tadoru/tests/hook_gates.rs`) is an unusually careful guard against test hooks leaking into a
  release build.
- **The crate graph has no cycles**, and most of its edges have a written reason.
