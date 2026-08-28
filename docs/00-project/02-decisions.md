# Decision Log

Append-only. Newest at the bottom. Each entry: context, decision, consequences.
All entries below were made on 2026-08-27 during the initial design session and reviewed
by an external model review (OpenAI Codex).

## ADR-001: tokio + proven stacks; hand-roll all protocol logic

- **Context:** Learning project, but also a real server targeting 100k+ qps with
  DoT/DoH/DoQ. Hand-rolling TLS, QUIC, or HTTP is a multi-year detour and a security
  liability.
- **Decision:** Use tokio, rustls, quinn, hyper/h3, axum (API only). Hand-roll DNS and
  DHCP wire codecs, resolver, cache, zone engine, DNSSEC validation logic. Crypto
  primitives from ring/RustCrypto only.
- **Consequences:** Deep learning stays in protocol, concurrency, and cache design.
  Encrypted transports arrive on schedule. Keep axum out of the DNS hot path.

## ADR-002: Bootstrap TOML + embedded redb store, API-first config

- **Context:** Zero-config goal, future UI, cluster replication of settings.
- **Decision:** Tiny bootstrap TOML (listen addresses, data dir, node name) with full
  defaults. Everything else lives in redb as versioned JSON records, mutated only
  through the HTTP API. Settings are partitioned cluster-scope (replicated) vs
  node-scope (local).
- **Consequences:** Clean replication ("send me everything newer than revision N").
  JSON records are debuggable. Needs schema versioning and migrations, plus an offline
  recovery/export CLI because API-only mutation is fragile when the API is broken.

## ADR-003: L1 cache concrete and synchronous; trait only for optional L2

- **Context:** We wanted a swappable cache backend (Redis later). Review pointed out a
  memory lookup and a network call have different latency, cancellation, and failure
  semantics; one async trait hiding both is a known anti-pattern.
- **Decision:** The mandatory L1 cache is a concrete, synchronous, sharded in-process
  structure. A `CacheStore`-style async trait exists only at the optional L2 layer.
- **Consequences:** Hot path stays microsecond-fast and simple. Swappability preserved
  where it is actually safe.

## ADR-004: Cache correctness via generations; gossip is an optimization

- **Context:** We wanted cluster-wide cache purges when config changes.
- **Decision:** Correctness comes from a config-generation number in the cache key;
  old generations are reclaimed asynchronously. Authoritative answers bypass the
  recursive cache. Gossip purge messages exist only to lower purge latency and are
  never treated as proof of consistency.
- **Consequences:** No correctness dependency on gossip delivery. Simple mental model.

## ADR-005: Primary/secondary replication behind a command log; Raft later

- **Context:** Homelab scale is 2-5 nodes. Raft is a wanted learning project but heavy.
- **Decision:** One primary accepts all config writes. Secondaries proxy API writes to
  the primary (no 307 redirects; redirects break clients and leak credentials across
  origins). Every mutation is a versioned, idempotent command with a request ID from
  day one, so the store can become a replicated state machine under Raft later.
- **Consequences:** Simple, debuggable clustering now. Raft slots in behind the same
  command log as a dedicated learning phase.

## ADR-006: Crate boundary is the abstraction; traits need two real implementations

- **Context:** Question: should `store` hide redb behind a trait "just in case"?
- **Decision:** No. `store::Store` is a concrete struct whose public API speaks domain
  types and never leaks redb types. A trait is introduced only when a second
  implementation is real.
- **Consequences:** Less boilerplate, no premature interface guessing. Swapping the
  engine later means rewriting crate internals only.

## ADR-007: One source of truth for zone data inside the cluster

- **Context:** Zones could replicate both via the cluster command log and via
  AXFR/IXFR — two sources of truth for the same records.
- **Decision:** Inside the cluster, zone data replicates through the cluster command
  log. AXFR/IXFR/NOTIFY serve external (non-Ariadne) secondaries only. Dynamic updates
  (RFC 2136) enter through the same command write path.
- **Consequences:** No split-brain between two replication channels.

## ADR-008: First-boot credential is a one-time setup token

- **Context:** Printing a permanent admin password to the console persists forever in
  Docker and journald logs.
- **Decision:** First boot writes an expiring one-time setup token to a mode-0600 file
  (printed only when the terminal is interactive). The token can only be used to create
  the real admin credentials.
- **Consequences:** No permanent secret in logs. Docker flow documented explicitly.

## ADR-009: Resolver and DNSSEC are designed together

- **Context:** Review flagged that DNSSEC validation state infects cache entries, trust
  anchor storage, CD/DO flag handling, and negative proofs. Bolting it on later forces
  a cache and resolver rewrite.
- **Decision:** Phase 05 designs resolver and cache data structures DNSSEC-aware
  (validation status on every entry, room for proofs). Algorithms and full validation
  land in phase 07. Until then the recommended deployment forwards to a validating
  upstream resolver.
- **Consequences:** No rework; honest security posture in the meantime.

## ADR-010: Phase order puts persistence and packaging before the first deploy

- **Context:** Original order deployed the blocker (phase 03) before the config store
  (phase 04). Blocklists, local records, and credentials already need durable storage,
  and a deployed binary needs packaging, benchmarks, and privilege dropping.
- **Decision:** Store + API move to phase 03; the first homelab deploy (blocking +
  local records) is phase 04 and includes basic Docker/systemd packaging and the
  benchmark harness. TCP and EDNS move into phase 01 so the pipeline is
  transport-neutral from the start.
- **Consequences:** No throwaway persistence hacks; performance is measured from the
  first deployable build.

## ADR-011: Rust decisions follow idiomatic Rust, not patterns ported from other languages

- **Context:** This is a Rust learning project. The easiest mistake for contributors
  (human or agent) coming from Java/C#/Go is to port that language's patterns into
  Rust, which produces working but un-Rusty code and defeats the learning goal.
- **Decision:** Every design and code decision picks the idiomatic Rust approach.
  Concretely:
  - Model states and errors with enums, `Result`, and exhaustive `match` - no
    sentinel values, no error codes, no exception-style flows.
  - Ownership and borrowing express design intent: borrow on the hot path, convert
    to owned at explicit boundaries; no defensive cloning to silence the borrow
    checker.
  - Newtypes over primitive obsession (`RecordType(u16)`, not bare `u16`).
  - Crate boundaries and concrete types over interface-first design; traits need two
    real implementations (ADR-006). No dependency-injection containers, no factory
    hierarchies, no getter/setter classes.
  - Prefer the standard library and small focused crates over frameworks.
  - Make invalid states unrepresentable in types before adding runtime validation.
  - When idiom and habit conflict, idiom wins; when two idiomatic options exist,
    measure or pick the simpler one.
- **Consequences:** Some designs will feel unfamiliar coming from OOP languages -
  that is the point. Reviews (including Codex consultations) should flag un-Rusty
  patterns explicitly.
