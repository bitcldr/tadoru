# Adversarial audit of Tadoru, 2026-11-20

Five independent review agents judged the repository at commit `7dd6f0b93`. Each agent read the
project's own design rules first and then judged the code against them. No agent built, ran,
or fuzzed anything, so every finding comes from reading the code. The agents sampled the code,
because the repository holds about one million lines of Rust. A clean area in this report can
still hold defects that the sample missed.

The five full reports sit next to this file. Each finding there carries an ID, a severity, a
file with a line, a failure scenario, and a suggested fix.

| Report                 | Scope                                              |
| ---------------------- | -------------------------------------------------- |
| `rust-architecture.md` | Crate layout, style rules, cross-crate API         |
| `rust-performance.md`  | Hot path, data structures, memory, concurrency     |
| `rust-security.md`     | Untrusted input, auth, outbound, crypto, poisoning |
| `console.md`           | The web console: rules, organization, React        |
| `manual.md`            | The operator manual: clarity, gaps, freshness      |

## Scorecard

| Area                                  | Grade |
| ------------------------------------- | ----- |
| Rust: security                        | A-    |
| Rust: memory behavior                 | B+    |
| Rust: opinion and style discipline    | B-    |
| Rust: data structures                 | B-    |
| Rust: concurrency                     | B-    |
| Rust: cross-crate API design          | C+    |
| Rust: organization                    | C     |
| Rust: hot-path quality                | C     |
| Console: opinion and rule discipline  | A-    |
| Console: organization                 | B-    |
| Console: React usage                  | B-    |
| Console: tests                        | C+    |
| Manual: freshness                     | A-    |
| Manual: completeness                  | B     |
| Manual: writing quality               | C+    |
| Manual: clarity                       | C     |

## The shape of the result

The project is strongest where it states its opinions and holds them with a gate. The lint
denies `unsafe` and `unwrap`. The purity of `dns-proto` and `core`, the fuzz corpus, the
constant-time comparisons, and the console's generated API types all hold in the code. The
security reviewer verified the mitigations it looked for and found no panic that network
input can reach.

The project is weakest where a rule has no gate. The upper Rust crates drifted from the style
file. The manual pages that no test reads drifted from the code. The console tests match
source text instead of running components. The pattern across all five reports is the same:
a stated opinion with a test or a lint behind it held, and a stated opinion held only by
discipline did not.

## Rust

**How opinionated the code is: B-.** The rules are strong, written down, and real in the lower
crates. `dns-proto` has a clean, consistent API, production code holds only 2 traits (ADR-006
holds), and the boundary tests guard the pure crates. The upper crates drift. The style file
promises a `Revision(u64)` newtype, but `revision: u64` appears at 193 production sites.
About 315 time values cross boundaries as raw `i64` or `u64`. The rule of one error enum per
crate is dead, because `zone` holds about 26 error types. About 1,700 production comments cite
review IDs, and 188 cited decision numbers point at nothing in the repository (ARCH findings).

**How the code is organized: C.** The crate graph has no cycle, and that is the good news. The
bad news has four parts. First, `config` is a god crate (ARCH-2). It holds 214k lines, a
`command` module of about 133k lines in 143 files, and a `ConfigManager` with 99 public
methods. Its own header says that it knows nothing about DNS. Second, `pipeline` depends on
`state`, the SQLite crate, through an edge that the architecture page does not list. That
edge pulls rusqlite, tar, flate2 and argon2 into the build of the query path (ARCH-1).
Third, the files are too large (ARCH-3). `pipeline/src/lib.rs` is 56k lines with a
5,200-line `impl`, and `main.rs::start` is 987 lines. The binary crate holds about 55k lines
of real domain logic instead of wiring (ARCH-4). Fourth, `QueryContext.client_address` is
public, so callers can skip its cleaning builder (ARCH-8).

**How well the code is written: C for the hot path, B+ for memory behavior.** Every table
keyed by client input is bounded. The cache counts its own bytes and evicts by sampling. The
data plane has no unbounded channel. That is rare discipline. But a cached UDP answer costs
about 20 to 25 heap allocations, and the cheap fixes are known:

- Every cached query takes one global mutex in the ECS store (PERF-1).
- Each cache hit clones the record set twice (PERF-2).
- One hit takes a shard lock up to four times and hashes the name up to seven times (PERF-3).
- Each query clones a service handle of about 20 `Arc` fields (PERF-4).

The last hot-path benchmark ran 3,167 commits ago, and no bench or allocation budget guards
the path today (PERF-6). The query log tops out near 1,000 to 2,000 rows a second against a
DNS target of 100,000 (PERF-7).

**Security: A-.** The strongest area. The name parser follows pointers only backward and caps
the jumps. Query IDs are random, and 0x20 case mixing is on by default. Upstream sockets are
connected, and the cache keeps only the answer section along the alias chain. Sessions,
CSRF, TLS 1.3-only doors and the socket trust model all checked out. One Major finding
stands (SEC-1). Answers from local zones are never rate limited for clients outside
`allow_recursion`. The default `query_from` admits every address, and ANY returns everything
with no RFC 8482 short answer. A server with port 53 open to the internet is a UDP reflector
with about 20-30x amplification. The Minor findings:

- Backups carry no keyed integrity check, and the KDF cost is weak and unrecorded (SEC-2).
- A forged PROXY header can satisfy an address-based UPDATE rule, and there is no TSIG
  (SEC-3).
- Login failures are counted per address, so a botnet is not slowed (SEC-4).
- The blocklist fetcher checks for internal addresses only on cross-host redirects, not on
  the first hop (SEC-5).

## Console

**How opinionated: A-.** The stated rules hold, and the reviewer scripted the checks. No
feature imports another feature. No `fetch` call exists outside `lib/api`. There is no `any`
and no `@ts-ignore`. Every used translation key exists. In the whole git history, nothing
ever edited a file under `components/ui`. The one rule break: 4 tables bypass TanStack Table
(UI-5).

**How organized: B-.** The layer split is right, but the big pages are copies of one page.
Devices, rules and blocklists each re-implement the same four parts, each copy with its own
i18n keys (UI-2). The parts are row focus, dialog close on a deleted entry, the drawer that
keeps its form while it closes, and the revision conflict line. Pager logic and table markup repeat across 10 files (UI-3, UI-4). The
zones feature is a flat folder of 78 files. ADR-048 says shared parts move to the core, and
here they were copied instead.

**How well it uses React: B-.** The good parts: server state lives in TanStack Query, and
invalidation lives in one audited table. Stale sessions cannot write into new ones. API calls
return a Result and never throw. Loading, empty and error states share components. The bad
parts:

- A save of `node.toml` notifies the top bar through a window event instead of the
  invalidation table (UI-6).
- Children push query data up to parents through effects (UI-7).
- There are 24 state updates during render where a shared helper already exists (UI-8).
- Focus moves through global `document.querySelector` with retries (UI-9).

Two comments claim a React Compiler that is not configured.

**Tests: C+, and this is the console's real gap.** No test renders a component or runs a hook.
About 60 test files read the source text of components and match it with regex (UI-1). Such a
test fails on a rename and passes on wrong behavior. The stateful hooks never run under test.
The fix is a DOM test runner with Testing Library.

## Manual

**Freshness: A-.** The facts are current. All 21 sampled refusal messages exist in the code,
every sampled default matches the code, and a link check found no broken link. More pages are
test-guarded than the manual claims: tests hold all or part of about ten pages, not two.

**Completeness: B.** Every setting, command, metric and refusal is covered. The gaps are
whole tasks. No page tells the operator to point the network at the server, and `install.md`
ends at a `dig` against localhost (DOC-1). The systemd path builds without the console and
does not say so (DOC-4). There are no container upgrade steps. `crates.md` misses
`http3-quic`, and the `cli.md` synopsis misses `acme` and `secret`.

**Clarity: C.** On the big pages, 15 to 27 percent of sentences pass 25 words, about 2,200 in
all. House terms such as "door", "ledger" and "the walk" appear before their definitions, and
there is no glossary for the manual reader. `troubleshooting.md` is 5,804 lines and 149
sections with no index, and "Nothing resolves" sits at line 4879 (DOC-6). The two trees name
one thing two ways: "state root" against "state folder", "client" against "device".

**One honesty gap:** the help text and `Cargo.toml` call the product a "DNS and DHCP server",
and no DHCP code exists. The manual never says that DHCP is not built yet (DOC-2).

## What to fix first

1. SEC-1. Rate limit zone answers for every client, answer ANY over UDP with the RFC 8482
   short form, and decide the default of `query_from`. This is the one internet-facing risk.
2. UI-1. Add a DOM test runner to the console and retire the regex source tests. Until then,
   the console's A- rule discipline rests on tests that cannot catch wrong behavior.
3. PERF-1 to PERF-4, then PERF-6. Remove the global ECS mutex, return `Arc` record sets from
   the cache, cut the per-query clones, and add a benchmark that guards the result.
4. ARCH-1 and ARCH-2. Move telemetry out of `state` so the pipeline stops depending on
   SQLite, and start splitting `config`. These are the changes that keep the next 500k lines
   cheap.
5. DOC-1, DOC-2 and DOC-6. Add the "point your network at it" page, state the DHCP status
   honestly, and give `troubleshooting.md` an index.

The findings above are the reviewers' top picks. The five reports hold 80 or so findings in
all, most of them Minor, each with its evidence and a suggested fix.
