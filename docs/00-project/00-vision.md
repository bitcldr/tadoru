# Ariadne: Vision

## What

Ariadne is a DNS (Domain Name System) and DHCP (Dynamic Host Configuration Protocol) server
written in Rust from scratch. It is inspired by
an existing DNS server, called the reference server here, and aims for feature
parity with it, while being faster and lighter.

## Goals

1. **Learn Rust deeply.** Multithreading, sync primitives, allocations, borrow checker,
   async IO, lock-free data structures. All DNS and DHCP protocol logic is written by hand.
2. **Learn how DNS works.** From wire format to DNSSEC (DNS Security Extensions) to
   recursive resolution.
3. **Run in a homelab long-term.** Linux (including Raspberry Pi ARM64), macOS, Docker.
   Installs in a minute, works with zero configuration.
4. **High performance.** Target: 100,000+ requests per second over Gigabit Ethernet on
   commodity desktop hardware (reference: Intel i7-8700). See
   [benchmarks](../99-reference/benchmarks.md) for the exact workload definition.
5. **Become an OS component someday.** Keep the core portable and dependency-light.

## Non-goals (for now)

- **UI dashboard.** Server only. The HTTP API is designed API-first with an OpenAPI
  contract so a UI can be added later with zero server changes.
- **DHCPv6 and Router Advertisements.** The DHCP server is IPv4 only, same as
  the reference server. If this is ever revisited, Router Advertisement with RDNSS (Recursive
  DNS Server option) is the better fit for a homelab than stateful DHCPv6, and it
  would be its own phase after phase 13. IPv6 support in the DNS server core is
  unaffected and included.
- **Hand-rolled crypto or TLS.** We use audited crates (rustls, ring/RustCrypto).
  Everything above them is ours.

## What we do better than the reference server

| Area                 | Reference server                  | Ariadne                                                    |
| -------------------- | --------------------------------- | ---------------------------------------------------------- |
| Runtime              | .NET                              | Single static Rust binary (~10 MB, musl)                   |
| TLS certificates     | Manual PKCS #12 files             | Built-in ACME (Let's Encrypt), including DNS-01 self-solve |
| Plugins ("DNS Apps") | .NET DLL files                    | WASM (WebAssembly) sandboxed plugins                       |
| Metrics              | Third-party exporters             | Native Prometheus endpoint + OTLP (OpenTelemetry Protocol) |
| Settings API         | One flat call with ~90 parameters | Grouped REST resources with OpenAPI schema                 |
| Configuration format | Hand-rolled binary files          | Editable TOML files you can change over SSH (ADR-012)      |
| Client policies      | Per-client via a plugin app       | Client groups and per-group policy in core (ADR-015)       |
| Query log            | Optional app, external database   | Built in: indexed SQLite with per-client history           |
| Memory footprint     | Hundreds of MB                    | Raspberry Pi friendly                                      |

## The from-scratch line

We hand-roll: DNS and DHCP wire codecs, recursive resolver, cache, authoritative zone
engine, DNSSEC validation and signing logic, zone transfers, clustering, blocking engine.

We use proven crates for: async runtime (tokio), TLS (rustls), QUIC (quinn), HTTP (hyper,
h3, axum for the API only), crypto primitives (ring/RustCrypto), TOML parsing (toml,
toml_edit), and SQLite for state and telemetry (ADR-012).

Rule of thumb everywhere: **a trait only when a second implementation is real; concrete
otherwise.** The crate boundary is the abstraction.
