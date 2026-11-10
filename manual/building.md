# Build and test from source

You build Tadoru with `cargo`, and you test it with three commands. This page has the build, the tests, the lints and
the fuzz targets. [The crates](crates.md) says what each crate holds.

## What you need

Tadoru builds with Rust 1.98.0. `rust-toolchain.toml` at the root of the repository names that version, so `rustup`
installs it and `cargo` uses it in the repository. SQLite is built in. The system C library is the only other library.

If your shell sets `RUSTUP_TOOLCHAIN`, that variable wins over the file. Unset it in the repository, or set it to
1.98.0.

Fuzzing needs a nightly toolchain and the `cargo-fuzz` tool. Nothing else needs nightly.

Run every command on this page at the root of the repository, unless the page says otherwise. The web console lives in
the `console/` directory of the same repository. It has its own tools and its own build, which
[Building and Testing the Console from Its Source](../console/manual/building.md) describes.

## Build

```bash
git clone https://github.com/TadoruDNS/tadoru.git
cd tadoru
cargo build --release
```

The binary lands in `target/release/tadoru`. `cargo build` with no flag makes a debug build in `target/debug/tadoru`. It
is slower, and it builds faster while you change the code.

Two environment variables change what the build records. `TADORU_COMMIT` names the commit, which `tadoru --version`
and `GET /api/info` show. It takes 7 to 40 lower-case hexadecimal digits, and any other text stops the build.
`SOURCE_DATE_EPOCH` gives the time of the commit. The server treats a clock earlier than that time as wrong. The build
runs no `git`, so you set both yourself. The image build takes both as build arguments of `packaging/Dockerfile`:

```bash
TADORU_COMMIT=$(git rev-parse --short HEAD) SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) cargo build --release
docker build -f packaging/Dockerfile -t tadoru:local \
  --build-arg TADORU_COMMIT=$(git rev-parse --short HEAD) \
  --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) .
```

To run the binary, read [Install and run](install.md).

## Build with the web console

A plain build holds no web console. The feature `console` puts the pages of one console release into the binary, so
`console_listen` can serve them. The file `crates/console-files/console.toml` names that release and the SHA-256 of each
of its files. It now names the console release `0.1.0-alpha.2`. Fetch that release, then build with the feature:

```bash
LANG=C.UTF-8 scripts/fetch-console.sh
cargo build --release -p tadoru --features console
```

The script needs `curl`, `unzip`, and `sha256sum` or `shasum`. It also needs a UTF-8 locale, because the names of the
console files are UTF-8. It downloads the release that `console.toml` names, checks it, and unpacks it into
`crates/console-files/unpacked/`. The build then checks every unpacked file against `console.toml` again, and fails
on a file that differs.

The script reads the release from the releases of the old console repository, `TadoruDNS/tadoru-console`. Its published releases
stay there, and this repository publishes no console release yet. That repository is private for now. So the
script needs a GitHub token with read access to it. Log in with
`gh auth login`, or set `GH_TOKEN` (or `GITHUB_TOKEN`) to such a token. The script then reads the release through the
GitHub API, and makes the same checks. It sends the token only to `https://api.github.com`. It never prints the token,
it writes it to no file, and it takes it out of the environment of every program that it starts. Without a token, the
download fails with 404, and the message names the token that it needs.

To use a console that is unpacked somewhere else, name its directory in `TADORU_CONSOLE_DIR`. A relative directory
counts from `crates/console-files/`, so name an absolute one:

```bash
TADORU_CONSOLE_DIR=/srv/tadoru-console cargo build --release -p tadoru --features console
```

A build with the feature and no unpacked console fails, and the message names the script. The build prints the size of
the `Content-Security-Policy` header of the console. Past 4 KiB, it warns, because a reverse proxy with a small buffer
refuses such a header. [Console and remote API](console.md) says what to set.

`cargo test -p tadoru --features console` adds the test that holds the policy to the pages. Each script inside a page
must have its hash in the policy.

### Build with a console you built yourself

To try the server with a console from source, run `scripts/pin-local-console.sh` at the root of the repository, and
name the `console/` directory. You need no other clone. The script needs `node` and `pnpm` at the versions of
`console/mise.toml`. Run `mise install` in `console/` first. The script uses `mise exec` where mise is on `PATH`. It
also needs what `fetch-console.sh` needs: `curl`, `unzip`, a UTF-8 locale, and `sha256sum` or `shasum`. It downloads
nothing in this mode.

The repository holds the pin of a release, so the first run must replace it, with `--force`. Later runs replace their
own local pin without it.

```bash
LANG=C.UTF-8 scripts/pin-local-console.sh --force console
cargo build -p tadoru --features console
```

The script builds the console in `console/`, creates or rewrites `crates/console-files/console.toml` for that build, and
unpacks the pages into `crates/console-files/unpacked/`.

**Warning.** `console.toml` belongs to a release. The pin the script writes is for your machine, and its first line is
`# A LOCAL PIN`. Its url names the release of the version of your checkout. Your build is not that release, even where a
release of that version exists. Never commit it. Put the old file back with
`git checkout crates/console-files/console.toml`. The script replaces a pin with that first line. It refuses to replace
any other `console.toml`, and `--force` replaces that too.

## With just

The file `justfile` at the root of the repository holds the commands of the server and of the console. Install
[just](https://just.systems) with `mise install` at the root, then run `just` for the list:

| Recipe               | What it does                                                                     |
| -------------------- | -------------------------------------------------------------------------------- |
| `just console`       | Installs the packages of the console and builds it into `console/out/`           |
| `just server`        | `cargo build --release`: the server, with no console in it                       |
| `just all`           | Builds the console, then the server with it. Not ready yet: it stops and says so |
| `just check-server`  | The three checks of the server, as below                                         |
| `just check-console` | The five checks of the console                                                   |
| `just check`         | Both                                                                             |

Today a server with the console embeds the release that `console.toml` pins, as the section above says. `just all`
will embed `console/out/` once the server builds the console from source. Until then it stops with that message.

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
commands on Rust 1.98.0, the version of `rust-toolchain.toml`. Another toolchain adds or drops lints, so a warning can
pass on your machine and fail in CI. The file keeps the two on one version.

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

CI does not run the checks of the console yet. For now, run them yourself, as
[Building and Testing the Console from Its Source](../console/manual/building.md) says.
