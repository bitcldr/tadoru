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

### Targets

| Target | What it does |
|---|---|
| `fuzz_message_parse` | `Message::parse(data)` must never panic, never overflow, never loop |
| `fuzz_name_parse` | `Name::parse(data, offset)` for every offset - the compression engine |
| `fuzz_roundtrip` | if parse succeeds: write it, parse again, assert equal (semantic identity) |
| `fuzz_pipeline` | full `DnsService::handle` on arbitrary bytes - the garbage-in-silence-out policy |

The round-trip target is the strongest one: it catches not only crashes but silent
misparses where wrong-but-no-panic output would poison caches downstream.

### Corpus

- Seed with real captures: `dig` against a public resolver for every record type we
  support, plus queries from a short `tcpdump port 53` session on the homelab.
- Store the corpus in the repo (`fuzz/corpus/`, small files) so CI and every machine
  share it; minimize periodically with `cargo fuzz cmin`.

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

- [ ] `cargo fuzz init`, four targets above.
- [ ] Seed corpus script (`tools/capture-corpus.sh` using dig).
- [ ] CI: 60-second smoke fuzz per target on push; 30-minute nightly.
- [ ] `fuzz/regressions/` - every crash file becomes a unit test via include_bytes.
- [ ] One-hour clean run on all targets = phase 01 exit criterion.

## Testing

This file is the testing. Meta-check: introduce a deliberate off-by-one in the name
parser on a branch and confirm the fuzzer finds it within minutes (calibrates trust
in the setup).

## References

- [cargo-fuzz book](https://rust-fuzz.github.io/book/cargo-fuzz.html)
- [RFC 9267](https://datatracker.ietf.org/doc/html/rfc9267) - DNS parser vulnerability catalog
- [Arbitrary crate](https://docs.rs/arbitrary) - structure-aware fuzzing
