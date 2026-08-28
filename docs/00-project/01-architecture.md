# Architecture

## Crate map

Cargo workspace. Arrows show allowed dependency direction. A crate must never depend on
anything to its left on the same row or on anything below it.

```
ariadne/
├── crates/
│   ├── dns-proto/    # DNS wire format: parse/serialize, record types, EDNS. No IO. Fuzzable.
│   ├── dhcp-proto/   # DHCP/BOOTP wire format and options. No IO. Fuzzable.
│   ├── core/         # Shared domain types: cache keys, query context, config snapshot types.
│   ├── cache/        # L1 in-memory cache (concrete, sync) + optional async L2 trait.
│   ├── zone/         # Authoritative engine. Consumes immutable compiled zone data. Never opens the DB.
│   ├── resolver/     # Recursive iteration, forwarders, DNSSEC validation. Depends on cache, never the reverse.
│   ├── store/        # redb wrapper. Concrete struct, no trait. Public API speaks domain types only.
│   ├── pipeline/     # Transport-neutral request pipeline (the DnsService). Policy, blocking, routing.
│   ├── server/       # Transport adapters only: UDP/TCP/DoT/DoH/DoQ + PROXY protocol -> DnsService.
│   ├── cluster/      # Replication: command log, primary/secondary, gossip purge hints.
│   ├── dhcpd/        # DHCP engine: scopes, leases. Emits DNS updates through a coordinator, not into zone directly.
│   └── api/          # HTTP API (axum). Maps DTOs to control-plane commands. Never mutates the store directly.
└── ariadne/          # Thin binary crate: read bootstrap TOML, wire crates together.
```

Crates are created when their phase starts (phase 01 creates dns-proto, core,
pipeline, server, and the binary); the map above is the target shape, not a promise
that every directory exists today.

Dependency rules that prevent cycles (from external review):

- Cache keys and results live in `core`, so `resolver` depends on `cache` and never the
  reverse.
- `zone` consumes immutable compiled zone data handed to it; it never opens redb.
- `api` and `cluster` both produce commands; neither calls the other.
- `dhcpd` requests DNS record changes through an application-level coordinator in the
  binary crate, not by depending on `zone`.
- The request pipeline lives in its own crate; `server` only adapts bytes from a
  transport into calls on the pipeline.

## Request flow

One pipeline regardless of transport:

```
transport -> decode (dns-proto) -> client policy (ACL, rate limit, blocking) ->
  zone match? -> zone engine
  else       -> L1 cache hit? -> answer (maybe stale + background refresh)
                else          -> resolver (recurse or forward) -> cache fill
-> post-process (EDNS, padding, logging, metrics) -> encode -> transport
```

## Write path (control plane)

Every mutation is a versioned, idempotent command from day one:

```
API request -> DTO -> Command { id, revision, payload } -> apply to store -> notify
```

On a cluster secondary the command is proxied to the primary (not redirected).
This command log is what makes Raft possible later without rewriting write paths.

## Hot reload

1. A config change commits to the store.
2. A builder assembles one immutable, validated runtime snapshot.
3. The snapshot is published atomically via `arc_swap`; the hot path reads it lock-free.
4. `tokio::sync::watch` notifies reconcilers (for example the listener manager) that a
   new revision exists. Watch channels may skip intermediate values, so they carry only
   "latest revision" signals, never ordered mutations or purge events.

## Threading model

- tokio multi-threaded runtime.
- UDP: one socket per worker with SO_REUSEPORT on Linux for kernel-level load spreading.
- Buffer pooling on the hot path to control allocations.
- L1 cache: sharded, synchronous, lock-per-shard or lock-free; measured, not guessed.

## Data stores (separate write paths)

| Data | Store | Why separate |
|---|---|---|
| Config, zones, users, scopes | redb (single writer) | Low write rate, needs transactions and versions |
| Query log | Append-only files | High churn must not block config writes |
| Stats aggregates | In-memory + periodic spill | Same reason |
| DHCP leases | Own redb table or file, own write path | Frequent renewals |
| Cache snapshots | Own file, periodic | Crash-safe warm restarts |
