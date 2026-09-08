# Ariadne — a DNS and DHCP server written in Rust from scratch

[![CI](https://github.com/bitcldr/ariadne/actions/workflows/ci.yml/badge.svg)](https://github.com/bitcldr/ariadne/actions/workflows/ci.yml)

Ariadne is a DNS (Domain Name System) server for a homelab, written in Rust with no
protocol libraries. Every byte of the wire format is parsed and built by hand. DHCP
(Dynamic Host Configuration Protocol) joins it later.

What it is built to be: one static binary, TOML configuration you can edit over SSH,
and a Prometheus endpoint built in. It is small enough to read and to hold in your
head, which is the other reason it exists.

**Ariadne is early.** It answers real queries by forwarding them, and that is all it
does. Read [Status](#status) before you try to use it for anything.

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
- A Prometheus metrics endpoint.

What does **not** exist yet: the cache, blocking, recursion, DNSSEC, zone files, the
HTTP API, the configuration file, and DHCP. There is no release binary and no package.

## Install

Ariadne needs a recent stable Rust. The workspace uses edition 2024, so 1.85 or newer.

```bash
git clone https://github.com/bitcldr/ariadne.git
cd ariadne
cargo build --release
```

The binary lands in `target/release/ariadne`.

## Run

```bash
# Write the configuration files, then serve on what they say.
cargo run -- --data-dir ./data
```

The first run writes `data/config/node.toml` and `data/config/server.toml`, every
setting commented out at its default with prose above it saying what it does. A run
after that reads them and changes nothing. Without `--data-dir` the files go to
`./data/config` in a development build and `/etc/ariadne` on Linux.

Out of the box the server answers on `127.0.0.1:5300` and forwards nothing, so every
name it does not hold itself gets NXDOMAIN. Port 5300 rather than 53, because 53 needs
privilege a development run does not have. Binding 53 and dropping privilege comes
later.

To forward, name some upstreams in `data/config/server.toml`:

```toml
forwarders = ["1.1.1.1", "9.9.9.9"]
```

An entry is an address, with a port after it or left to default to 53. Names are not
accepted: a name needs a resolver to become an address, which is the thing this list
configures.

To answer somewhere else, or on more than one address, edit `data/config/node.toml`:

```toml
listen = ["127.0.0.1:5300", "[::1]:5300"]
udp_workers = 0          # 0 means one per core
metrics_listen = ""      # empty turns the metrics endpoint off
```

Every address serves both UDP and TCP. A value the server cannot use stops it starting,
with a message naming the file, the setting and the problem:

```
ariadne: data/config/server.toml, setting latency_alpha: 500 hundredths is outside 1 to 100 hundredths
```

Set `RUST_LOG` to change what is logged. The default is `info`.

## Try it

```bash
# A name Ariadne holds itself, with no upstream needed.
dig @127.0.0.1 -p 5300 example.test A

# A name it does not hold, so it asks an upstream.
dig @127.0.0.1 -p 5300 example.com A

# The same over TCP.
dig +tcp @127.0.0.1 -p 5300 example.com A

# An answer too large for a datagram: the reply sets TC and dig asks again over TCP.
dig @127.0.0.1 -p 5300 big.example.test A
```

`example.test` and `big.example.test` are compiled in, so the transports have something
to prove themselves against. Real zone files replace them.

## Metrics

Prometheus metrics are served at `http://127.0.0.1:9153/metrics`, on the loopback
address only. These numbers describe the inside of the server, so they belong to
whoever runs it. The endpoint moves behind the management API once that exists, with
authentication in front of it.

```bash
curl -s http://127.0.0.1:9153/metrics | grep dns_
```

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
habit. A crate never depends on one below it.

| Crate               | Holds                                                          |
| ------------------- | -------------------------------------------------------------- |
| `crates/dns-proto`  | The DNS wire format. No IO, no async, and it never panics on network input |
| `crates/core`       | Shared domain types: cache keys, query context                 |
| `crates/resolver`   | The upstream client, retries, and failover                     |
| `crates/pipeline`   | The transport-neutral request pipeline                         |
| `crates/server`     | Transport adapters only: UDP and TCP today                     |
| `ariadne`           | The binary. It wires the crates together and runs              |

More crates arrive with the features that need them. The target shape is in
[01-architecture.md](docs/00-project/01-architecture.md).

## What is hand-rolled

All protocol logic: the DNS and DHCP wire codecs, the resolver, the cache, the zone
engine, DNSSEC validation and signing, zone transfers, and the blocking engine.

Proven crates carry the rest: tokio for the runtime, rustls for TLS, quinn for QUIC,
hyper and axum for HTTP, ring and RustCrypto for crypto primitives, and SQLite for state
and telemetry. The line is drawn in
[ADR-001](docs/00-project/02-decisions.md).

Two workspace lints are denied and stay that way: `unsafe_code` and
`clippy::unwrap_used`.

## Documentation

`docs/` is the source of truth. It says what to build, why, and in what order. Code
follows the documentation, not the other way around.

- [docs/README.md](docs/README.md) — the map of everything, and where the work stands.
- [docs/00-project/00-vision.md](docs/00-project/00-vision.md) — what Ariadne is for,
  and what it refuses to be.
- [docs/00-project/01-architecture.md](docs/00-project/01-architecture.md) — the crate
  map and the dependency rules between crates.
- [docs/00-project/02-decisions.md](docs/00-project/02-decisions.md) — the decision log
  (ADRs). Append-only: a decision is superseded, never edited.
- [docs/00-project/03-rfc-index.md](docs/00-project/03-rfc-index.md) — every RFC that
  applies, with what is implemented.
- [docs/99-reference/glossary.md](docs/99-reference/glossary.md) — the terms, expanded.

## Contributing

Read `AGENTS.md` first. It carries the rules that a change must follow: the work order,
the commit message format ([Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)),
and the rule that documentation updates ship in the same commit as the code that makes
them necessary. Stale documentation is a bug.

## License

MIT. See [LICENSE](LICENSE).
