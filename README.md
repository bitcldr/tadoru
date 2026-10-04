# Tadoru: a DNS and DHCP server written in Rust from scratch

[![CI](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml/badge.svg)](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml)

Tadoru is a DNS (Domain Name System) server for a homelab, written in Rust with no
protocol libraries. 辿る (tadoru) is Japanese for following a path step by step, which is what
a recursive resolver does from the root down to the answer. Every byte of the wire format is parsed and built by hand. DHCP
(Dynamic Host Configuration Protocol) joins it later.

What it is built to be: one static binary, TOML configuration you can edit over SSH,
a management API on a local socket, and a Prometheus endpoint built in. It is small
enough to read and to hold in your head, which is the other reason it exists.

**Tadoru is early.** It answers real queries by forwarding them, it keeps them in a
cache, and it can be configured while it runs. Read [Status](#status) before you use
it for anything.

## Status

What works today:

- The full DNS message format of RFC 1035, plus EDNS (RFC 6891) and unknown record
  types that survive a parse and a write unchanged (RFC 3597).
- Typed records: A, AAAA, NS, CNAME, PTR, SOA, MX, TXT, SRV, MINFO, and the obsolete
  mail names. Everything else passes through as opaque data.
- UDP and TCP listeners, name compression, truncation with a TCP retry, and a
  transport-neutral request pipeline.
- Forwarding to a list of upstream resolvers over UDP and TCP, with source port
  randomization, reply matching (RFC 5452), retries against a deadline, and failover
  when an upstream fails or refuses.
- A bounded in-memory cache, with negative caching (RFC 2308) and one upstream query
  for many clients asking the same question at once.
- TOML configuration files, every change a durable revision with an audit trail. An
  edit made with an editor over SSH becomes a revision and takes effect with no
  restart.
- A management API over a Unix domain socket, with an OpenAPI schema, API tokens,
  session cookies, and three roles.
- A query log in SQLite, hourly aggregates read back over the API, and redaction
  decided at write time.
- Recursion from the root, as an alternative to forwarding.
- DNSSEC validation of every forwarded and walked answer, with the root keys kept up to date
  (RFC 5011), negative trust anchors, and extended DNS errors (RFC 8914).
- `tadoru backup` and `tadoru restore`, with a checksum for every file and the
  secrets encrypted under a passphrase.
- A Prometheus metrics endpoint.
- Blocking: published lists, allow entries, pattern rules, per-client groups, a choice
  of what a blocked name answers, and a switch that turns it all off.
- Local zones: a zone directory of two files, answered from this server with the AA bit
  set, a chased alias, and NXDOMAIN told apart from NODATA.

What does **not** exist yet: zone transfers, dynamic updates, DHCP,
and a management API on a network address. There is no release binary and no package.

## Quick start

Tadoru needs a recent stable Rust. The workspace uses edition 2024, which needs 1.85 or
newer.

```bash
git clone https://github.com/bitcldr/tadoru.git
cd tadoru
cargo build --release

# The first start writes the configuration files, adopts them, and serves.
./target/release/tadoru --data-dir ./data --runtime-dir ./data/run
```

Out of the box the server answers on `127.0.0.1:5300`, holds no name and forwards nothing, so
every name gets NXDOMAIN. [manual/install.md](manual/install.md) takes it from here. It has the
zone that gives the server a name of its own, and where the files land. It also has the
upstream list, the setup token, and the metrics endpoint.

To keep it running after a power cut, install it as a container or as a systemd service.
`packaging/` holds the image, the unit, an example compose file, and a draft install script, and
[manual/install.md](manual/install.md) says which to pick.

## The manual

Everything about running the server is in [manual/](manual/README.md). This file does not
repeat it.

| Page                                                  | Read it for                                              |
| ----------------------------------------------------- | -------------------------------------------------------- |
| [install.md](manual/install.md)                        | A container, the systemd unit, a checkout, and where files land |
| [configuration.md](manual/configuration.md)            | Every setting, its default and its range                  |
| [cli.md](manual/cli.md)                                | Every command and flag                                    |
| [accounts.md](manual/accounts.md)                      | Roles, the setup token, passwords, tokens, sessions       |
| [api.md](manual/api.md)                                | Every route, with a call you can run                      |
| [blocking.md](manual/blocking.md)                      | Name a blocklist, allow a name, read the counts           |
| [clients.md](manual/clients.md)                        | Name a client, and which entry wins                       |
| [zones.md](manual/zones.md)                            | Write a zone this server answers itself                   |
| [dnssec.md](manual/dnssec.md)                          | What AD, CD and a failed signature mean to a client       |
| [encrypted-dns.md](manual/encrypted-dns.md)            | DNS over TLS and HTTPS, a certificate, and a reverse proxy |
| [query-log.md](manual/query-log.md)                    | Reading the query log, privacy, retention                 |
| [backup.md](manual/backup.md)                          | Backup, restore, and what a restore replaces              |
| [benchmarks.md](manual/benchmarks.md)                  | Measure how fast your hardware answers                    |
| [troubleshooting.md](manual/troubleshooting.md)        | What a refusal means, and what to do                      |

## Development

```bash
cargo build              # build everything
cargo test               # run all tests
cargo test -p dns-proto  # tests for one crate
cargo clippy --all-targets
cargo fmt --all
```

Run all three of `cargo test`, `cargo clippy --all-targets`, and
`cargo fmt --all -- --check` before you send a change. CI runs the same three, plus a
one-minute smoke fuzz per target. A longer run per target is scheduled nightly.

The parser is fuzzed with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which
needs a nightly toolchain. Targets live in the crate that owns them.

```bash
cd crates/dns-proto
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  fuzz/regressions/name_parse -- -max_total_time=300
```

Every input that ever crashed a target is kept in `fuzz/regressions/` and replayed by
`cargo test`, so a fixed bug cannot come back quietly.
See [docs/01-wire-format-and-transports/08-fuzzing.md](docs/01-wire-format-and-transports/08-fuzzing.md).

## Crates

The workspace splits by concern, and the dependency direction is a rule rather than a
habit. The rules are in the architecture page, and no rule of theirs makes a cycle.

| Crate               | Holds                                                          |
| ------------------- | -------------------------------------------------------------- |
| `crates/dns-proto`  | The DNS wire format. No IO, no async, and it never panics on network input |
| `crates/core`       | Shared domain types: cache keys, secrets, password and token hashing |
| `crates/cache`      | The bounded in-memory cache, sharded and synchronous            |
| `crates/blocklist`  | Compiles lists, entries and pattern rules into what a query is tested against. Pure |
| `crates/blocklist-sources` | Fetches a source and keeps the sets current: HTTPS, files, the timer |
| `crates/zone`       | The authoritative engine: it compiles a master file, then answers from it. Pure |
| `crates/resolver`   | The upstream client, retries and failover, and the walk from the root to the zone that holds a name |
| `crates/config`     | The configuration manager: files, generations, the watcher, the write path |
| `crates/state`      | The SQLite stores, and backup and restore                       |
| `crates/pipeline`   | The transport-neutral request pipeline                          |
| `crates/server`     | Transport adapters only: UDP and TCP today                      |
| `crates/api`        | The management API. It turns requests into commands and writes nothing itself |
| `tadoru`           | The binary. It wires the crates together, runs, and carries the command line |

More crates arrive with the features that need them. The target shape is in
[01-architecture.md](docs/00-project/01-architecture.md).

## What is hand-rolled

All protocol logic: the DNS and DHCP wire codecs, the resolver, the cache, the zone
engine, DNSSEC validation and signing, zone transfers, and the blocking engine.

Proven crates carry the rest. tokio runs the async work, rustls does TLS, quinn does
QUIC, and hyper and axum serve HTTP. ring and RustCrypto give the crypto primitives,
and SQLite holds the state and the telemetry. The line is drawn in
[ADR-001](docs/00-project/02-decisions.md).

Two workspace lints are denied and stay that way: `unsafe_code` and
`clippy::unwrap_used`.

## The design tree

To run the server, read [manual/](manual/README.md), above. To change the server, read
`docs/`. It is the source of truth for what to build: it says what, why, and in what order.
Code follows the documentation, not the other way around.

- [docs/README.md](docs/README.md): the map of the design tree, and where the work
  stands.
- [docs/00-project/00-vision.md](docs/00-project/00-vision.md): what Tadoru is for,
  and what it refuses to be.
- [docs/00-project/01-architecture.md](docs/00-project/01-architecture.md): the crate
  map and the dependency rules between crates.
- [docs/00-project/02-decisions.md](docs/00-project/02-decisions.md): the decision log
  (ADRs). Append-only: a decision is superseded, never edited.
- [docs/00-project/03-rfc-index.md](docs/00-project/03-rfc-index.md): every RFC that
  applies, with what is implemented.
- [docs/00-project/05-storage-layout.md](docs/00-project/05-storage-layout.md): every
  file and database, what is replicated, and what the server rebuilds for itself.
- [docs/03-config-store-and-api/](docs/03-config-store-and-api/): the configuration
  files, the write path, the API, authentication, the query log, and backup.
- [docs/99-reference/glossary.md](docs/99-reference/glossary.md): the terms, expanded.

## Contributing

Read `AGENTS.md` first. It carries the work order, and the commit message format, which is
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) with the crate as
the scope. It carries one more rule: a documentation update ships in the same commit as
the code that makes it necessary. Stale documentation is a bug.

## License

MIT. See [LICENSE](LICENSE).
