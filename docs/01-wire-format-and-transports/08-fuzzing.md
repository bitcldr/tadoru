# Fuzzing

## What

Continuous automated testing of the parsers with random and mutated inputs, using
cargo-fuzz (libFuzzer). Set up in phase 01 and kept running for the life of the
project.

## Why

`dns-proto` reads attacker-controlled bytes at line rate. Hand-written tests cover
the mistakes we can imagine; fuzzing covers the ones we cannot. Every serious DNS
implementation has shipped parser CVEs (see RFC 9267 for a catalog); a from-scratch
parser without a fuzzer is negligence.

## Spec

Not an RFC feature - engineering practice with concrete deliverables:

1. Fuzz targets that exercise every parse entry point.
2. A seed corpus of real DNS packets.
3. CI integration: short fuzz runs on every push, long runs nightly.
4. A crash-triage habit: every finding becomes a named regression test.

## Design

Directory: `crates/dns-proto/fuzz/` (cargo-fuzz convention).

### Requirements

`cargo-fuzz` drives libFuzzer, which needs a nightly toolchain:

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
```

The fuzz crate lives at `crates/dns-proto/fuzz` and declares its own empty
`[workspace]`, keeping nightly and its profile out of the main workspace. Every
command below runs from `crates/dns-proto`.

### Targets

Each target checks a round trip as well as absence of crashes, because a silent
misparse that produces wrong-but-plausible output is worse than a panic: it poisons
whatever caches the value downstream.

| Target          | What it does                                                                                                                                                    | Status                  |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `name_parse`    | `Name::parse` at **every offset** into the input; asserts the end offset stays in the buffer and that writing then reparsing gives an equal name                | done                    |
| `rdata_parse`   | `RData::parse` with the record type and declared range taken from the first four input bytes, so type-and-range interactions get fuzzed, not just payload bytes | done                    |
| `header_parse`  | `Header::parse`, then asserts the written bytes equal the input with only the reserved Z bit cleared - a mistyped flags mask shows up here                      | done                    |
| `record_parse`  | `Question::parse` and `Record::parse` at every offset, each with a write and reparse                                                                            | done                    |
| `message_parse` | `Message::parse` on arbitrary bytes, then write, reparse, and write again: the round trip must preserve the value and the second write must be byte-identical | done |
| `pipeline`      | `DnsService::handle` - the garbage-in-silence-out policy                                                                                                        | waiting on the pipeline |

Deriving the record type and range from the input, rather than fixing them, is what
makes `rdata_parse` useful: most RDATA bugs live in the interaction between a declared
length and the fields that fill it.

### Corpus and seeds

Two different things, kept apart:

- **Seeds** are curated inputs committed to the repo under `fuzz/seeds/<target>/`:
  a plain name, the root name, a compressed name, a pointer chain, a real `dig` query
  header, and one payload per interesting record type. Small, reviewable, meaningful.
- **The corpus** is what libFuzzer grows from those seeds. It is machine-specific and
  large, so `fuzz/.gitignore` excludes `corpus/`, `artifacts/`, and `target/`.

**Pass the corpus directory first and the seeds second.** libFuzzer writes newly
discovered inputs into the *first* directory it is given and treats the rest as
read-only. Naming only the seed directory makes it write there, which quietly buries the
curated seeds under hundreds of hash-named files - it happened here, and the
`message_parse` seed directory had grown to 428 files before it was noticed.

Run a target against the seeds only, the fast check that they still parse:

```bash
cargo +nightly fuzz run name_parse fuzz/seeds/name_parse -- -runs=0
```

Fuzz for real, growing the corpus while leaving the seeds alone:

```bash
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  -- -max_total_time=3600
```

### Structure-aware mutation (later, phase 05+)

libFuzzer mutates bytes blindly; most mutations die at the header. When coverage
plateaus, add an `arbitrary`-based target that builds semi-valid messages
structurally so mutations reach RDATA and compression logic. Not needed for the
first pass.

### Differential fuzzing (phase 05+, noted now)

Parse the same input with `dns-proto` and with hickory-proto; flag disagreements
(one accepts, other rejects). Finds spec-interpretation bugs no single-parser fuzz
can. Planned for the resolver phase where correctness stakes rise.

## Tasks

- [x] `cargo fuzz init` with its own workspace; nightly and cargo-fuzz installed.
- [x] `name_parse`, `rdata_parse`, and `header_parse` targets, each asserting a round
      trip rather than only absence of crashes.
- [x] Committed seed corpus under `fuzz/seeds/<target>/`.
- [x] First run: 45 seconds per target, about 85 million executions total, no crashes.
- [x] `record_parse` target. It paid for itself on its first run: within a minute it
      found that `Record` canonicalized the TTL on write rather than on parse, so two
      records that meant the same thing compared unequal while producing identical
      bytes, and parse-write-parse was not stable. Fixed by canonicalizing on the way
      in. This is the calibration evidence the task below asks for, arrived at by
      accident rather than by design - the deliberate check is still worth doing.
- [x] `message_parse` target. The outermost entry point, and the exact call the
      transports will make on bytes off the network. First run: 10.7 million executions,
      no crashes.
- [ ] `pipeline` target (needs the request pipeline, `07-request-pipeline.md`).
- [ ] CI: short smoke fuzz per target on push; longer scheduled run.
- [ ] `fuzz/regressions/` - every crash file becomes a unit test via `include_bytes!`.
- [ ] Calibration: introduce a deliberate off-by-one in the name parser on a throwaway
      branch and confirm the fuzzer finds it in minutes. Until this is done we do not
      know the setup can actually fail.
- [ ] One-hour clean run on all targets, a phase 01 exit criterion.

## Testing

This file is the testing. Meta-check: introduce a deliberate off-by-one in the name
parser on a branch and confirm the fuzzer finds it within minutes (calibrates trust
in the setup).

## References

- [cargo-fuzz book](https://rust-fuzz.github.io/book/cargo-fuzz.html)
- [RFC 9267](https://datatracker.ietf.org/doc/html/rfc9267) - DNS parser vulnerability catalog
- [Arbitrary crate](https://docs.rs/arbitrary) - structure-aware fuzzing
