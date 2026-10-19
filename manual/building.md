# Build and test from source

You build Tadoru with `cargo`, and you test it with three commands. This page has the build, the tests, the lints and
the fuzz targets. [The crates](crates.md) says what each crate holds.

## What you need

Tadoru needs a recent stable Rust. The workspace uses edition 2024, which needs 1.85 or newer. SQLite is built in. The
system C library is the only other library.

Fuzzing needs a nightly toolchain and the `cargo-fuzz` tool. Nothing else needs nightly.

## Build

```bash
git clone https://github.com/bitcldr/tadoru.git
cd tadoru
cargo build --release
```

The binary lands in `target/release/tadoru`. `cargo build` with no flag makes a debug build in `target/debug/tadoru`. It
is slower, and it builds faster while you change the code.

To run the binary, read [Install and run](install.md).

## Test

```bash
cargo test               # every test in the workspace
cargo test -p dns-proto  # the tests of one crate
```

Two tests hold the written pages of this manual to the code. If a setting or a command has no entry on its page, the
build fails. The section "What is generated" in [The Tadoru Manual](README.md) says which pages they cover.

## Lints and format

Three commands must pass before you send a change:

```bash
cargo test
RUSTFLAGS="-D warnings" cargo clippy --all-targets
cargo fmt --all -- --check
```

The `RUSTFLAGS` value turns every warning into an error. The continuous integration (CI) job runs the same three
commands on Rust 1.98.0, which `.github/workflows/ci.yml` pins. Another toolchain adds or drops lints, so a warning
can pass on your machine and fail in CI. To match CI, name that version, as in `cargo +1.98.0 clippy`.

Two lints are denied in the whole workspace: `unsafe_code` and `clippy::unwrap_used`. Do not weaken them.

## Fuzz

The parsers that read network input, files and archives are fuzzed with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). Each target lives in the crate that owns it. The crate has a
`fuzz/` directory with its own workspace.

```bash
cd crates/dns-proto
mkdir -p fuzz/corpus/name_parse
cargo +nightly fuzz run name_parse fuzz/seeds/name_parse -- -runs=0   # seeds only
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  fuzz/regressions/name_parse -- -max_total_time=300
```

Name the corpus directory first. The fuzzer writes to the first directory and only reads the others.

These crates carry targets: `dns-proto`, `pipeline`, `server`, `blocklist`, `cache`, `zone`, `resolver` and `acme`. The
command `cargo fuzz list`, run in a crate, names its targets.

Every input that ever crashed a target is kept in `fuzz/regressions/`. `cargo test` replays each one, so a fixed bug
cannot come back without a failing test.

## Continuous integration

CI runs the three commands above and a one-minute fuzz of each target on every pull request and on every push to
`main`. One job runs nightly: it fetches seven published blocklists and holds the reader to them. Two more jobs run by
hand from the Actions tab. One fuzzes each target for an hour. One builds the container image for amd64 and arm64.
