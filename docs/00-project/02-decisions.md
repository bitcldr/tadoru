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

**SUPERSEDED by ADR-012 on 2026-08-28.** Kept for the record; do not implement.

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

- **Context:** Question: should the storage crate hide its engine behind a trait "just
  in case"?
- **Decision:** No. Storage types are concrete structs whose public APIs speak domain
  types and never leak engine types. A trait is introduced only when a second
  implementation is real. (The engine choice changed in ADR-012; this rule did not,
  and now applies to `ConfigManager`, `ControlStore`, `AuthStore`, `LeaseStore`, and
  `TelemetryStore`.)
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

## ADR-012: Config lives in text files; state and telemetry live in SQLite (supersedes ADR-002)

Decided 2026-08-28 after studying how the reference server and a common blocker store data, and after an
external model review (Codex) of the proposed reversal.

- **Context:** ADR-002 put all configuration in an embedded redb store, mutated only
  through the HTTP API. The owner's actual workflow is to connect over SSH (Secure
  Shell) and edit settings by hand, which a binary store makes impossible. Research
  showed that neither reference implementation uses a general-purpose database for
  config: the reference server writes hand-rolled binary files (`dns.config`, `auth.config`,
  per-zone binary files, binary stats files) and offers query logging only as an
  optional app backed by SQLite or a real database; a common blocker uses a
  human-editable single TOML file plus separate SQLite databases for lists and queries.
- **Decision:** Storage splits by data category, and redb is dropped entirely.
  1. **Config (human intent)** lives in TOML files, which are the source of truth,
     watched for external edits: settings, client groups and policies, blocklist
     source URLs, DHCP scope definitions, zone metadata, user identities and roles.
  2. **Zone data** lives in RFC 1035 master files (text, hand-editable) with a
     per-zone append-only journal for dynamic updates (RFC 2136), checkpointed into
     the master file - the BIND journal model.
  3. **Runtime state** lives in SQLite databases, one per concern: `control.sqlite`
     (revisions, command log, audit), `auth.sqlite` (credential verifiers, tokens,
     TOTP seeds, sessions), `leases.sqlite` (DHCP offers, leases, DNS outbox).
  4. **Observability** lives in `telemetry.sqlite`: indexed query log and stats
     aggregates, off the DNS hot path, batched writes, bounded ingestion queue.
     This replaces the append-only query log files of the original plan, because
     per-client historical filtering needs a real index.
  5. **Secrets are never configuration.** Credential verifiers, tokens, TOTP seeds,
     DNSSEC private keys, ACME account keys, and node identity keys live in
     `auth.sqlite` or in mode-0600 files under the state root, never in a TOML file
     that users are encouraged to edit and copy.
  6. **Generated and downloaded artifacts are state**, not config: compiled
     blocklists (millions of domains), signed zone output, transferred secondary
     zones, cache snapshots.
- **Consequences:**
  - Two storage technologies instead of one, which is honest about two different
    jobs: small transactional replicated intent versus large append-heavy local data.
    Global cross-store atomicity was never available under redb either (ADR-002
    already used separate write paths), so nothing is lost.
  - The RFC 1035 master file parser becomes load-bearing rather than an
    import/export convenience, which moves work earlier in phase 09.
  - No schema migrations for config; a text file with a version key and a documented
    upgrade path replaces them. SQLite schemas still need migrations.
  - A damaged or partially-written config file must never be replaced by defaults,
    and a bad hand edit must never stop DNS service: validate on load, keep the last
    known good snapshot, log loudly, report on the health endpoint.
  - Full layout, ownership, permissions, and replication scope per file:
    `docs/00-project/05-storage-layout.md`.

## ADR-013: Config changes ship as durable generations, not loose file writes

- **Context:** The first version of the reversal shipped "write the changed files,
  bump a revision number, reload", and cluster replication shipped a changed file
  set. Review found this is not atomic: a crash between steps leaves files, the
  revision marker, and runtime state disagreeing, which silently breaks the ordered
  command guarantee of ADR-005.
- **Decision:** The unit of config change is a durable generation:
  `ConfigGeneration { revision, parent_revision, manifest, files, deletions }`.
  Applying one means: stage the complete generation in a temporary directory,
  validate all of it, `fsync` the files, atomically flip a `current` pointer, then
  publish the rebuilt snapshot via `arc_swap`. Secondaries perform the identical
  staged activation. Generations flow through the single ordered command stream, so
  ADR-007 (one source of truth per zone) stands unchanged - there is no second raw
  file replication channel.
- **Consequences:** Any interrupted change leaves the previous generation active and
  intact. Rollback is flipping the pointer back. Backups capture "the active
  generation" as a well-defined object rather than a directory scrape.
- **Superseded in part by ADR-019:** the rollback sentence. A rollback is a new
  generation holding the old content, not the pointer moved backwards.

## ADR-014: Hand edits are supported through a locking CLI, not through hash checks

- **Context:** To reconcile hand edits with API writes, the plan was to have API
  writes carry the hash of the file they read and reject on mismatch. Review pointed
  out this cannot work: POSIX offers no compare-and-swap for "replace this file only
  if its content hash is still H", so a user's save can land between the check and
  the rename, silently losing one of the two writes.
- **Decision:**
  - `ariadne config edit` is the supported SSH workflow: it takes the config manager
    lock, opens the file in `$EDITOR`, validates on save, and applies as a generation.
    `ariadne config apply <file>` does the same non-interactively.
  - Raw editor saves remain supported and are picked up by the watcher. They are
    safe when no API write is racing them, and this limit is documented rather than
    papered over.
  - The watcher imports accepted external changes as commands with
    `ChangeOrigin::Filesystem`, so hand edits appear in the audit log with an
    explicitly unknown human identity.
  - The config manager is the single writer for every config file; API, CLI,
    watcher, and cluster paths all funnel through it.
- **Consequences:** Honest guarantees. The audit log covers hand edits. Users who
  want conflict-free editing have a first-class tool instead of a warning.

## ADR-015: Per-client and per-group policy is core, not a plugin

- **Context:** The gap analysis against a common blocker found that per-client and per-group blocking
  policy (clients map to groups; lists and rules attach to groups) is the single
  feature homelab users care most about, and the original plan pushed it to the
  phase 15 plugin system.
- **Decision:** The client identity and group policy model is part of the core
  server: clients are selected by IP address, subnet, interface, and later by MAC
  address (phase 13) or asserted identity such as trusted inbound EDNS Client Subnet
  (phase 05) and PROXY protocol (phase 08). Observed identity and asserted identity
  are separate fields and never conflated. Policy evaluation happens per request
  against a policy-neutral shared cache, so ADR-004 (generation-keyed cache) holds.
  Phase 15 narrows to genuinely custom behavior that no configuration can express.
- **Consequences:** Phase 04 grows a data model it did not have. Blocking decisions
  become explainable (which group, which list, which rule), which the future
  dashboard needs.

## ADR-016: Message guards its invariants by encapsulation, not by a builder

Decided 2026-09-03, after a review found two ways to put a `Message` into a state
the API was written to prevent.

- **Context:** `Message` accumulated fields that are not plain data. The section
  counts are derived, so `header` is crate-private. The OPT pseudo-record is
  message metadata rather than a resource record, so `edns` is lifted out of the
  additional section into its own field. Two findings then showed invariants
  leaking: a caller could `set_rcode(BADVERS)` and afterwards assign
  `edns = None`, and the message would silently serialize as NOERROR; and
  serialization reordered OPT relative to other additional records.

  The obvious reaction was a builder: construct a `Message` through
  `MessageBuilder`, validating on `build()`. That reaction is worth recording
  because it is wrong for these defects.

- **Decision:** Guard the invariants where they can actually be broken, rather
  than at construction time.
  1. `Message` stores the full twelve-bit `rcode` canonically. Serialization
     derives both wire halves from it and fails when an extended code has no OPT
     record to carry its upper bits. The bad state stops being representable
     instead of being checked for at one doorway.
  2. `rcode` is private with `rcode()` and `set_rcode()`, because the header's
     nibble is derived from it and the two must not drift apart. `edns` stays a
     public field: once the code is stored whole, replacing or clearing the EDNS
     state cannot corrupt anything, it only changes whether an extended code is
     writable - and `write` reports that. Privacy there would be ceremony rather
     than safety. Plain data such as the section vectors stays public.
  3. `Edns` no longer keeps its own copy of the extended response code. Two
     places to store one value is two places for it to disagree; `Edns::parse`
     hands the bits to `Message` and `write` takes them back as an argument.
  4. No builder for now. See ADR-017 for when to revisit.

- **Consequences:**
  - The two defects become impossible rather than merely discouraged, which is
    what ADR-011 asks for.
  - A test that asserted "removing the EDNS state narrows the response code" is
    deleted rather than kept. It documented the hole as though it were a feature.
  - Construction ergonomics get slightly worse for callers that set many fields.
    That cost is accepted until the request pipeline shows what those callers
    actually need.

- **Why not a builder:** a builder validates one moment, `build()`. Both defects
  occur after that moment - one inside `write`, one in ordinary field assignment
  on an already-built value. A builder would have added a second way to make a
  `Message` and left both bugs in place. The precedent in this crate points the
  same way: the two invariants that already hold, derived section counts and at
  most one OPT, hold because the bad state cannot be expressed, not because
  something checks for it.

## ADR-017: Revisit a message builder when the request pipeline exists

- **Context:** ADR-016 rejected a builder as the fix for two specific defects.
  That is not an argument that builders are wrong here in general. Builders are
  idiomatic Rust - `std::process::Command`, `std::fs::OpenOptions`,
  `std::thread::Builder` - and the Rust API Guidelines recommend one where
  construction has many optional parameters or multi-step setup.
- **Decision:** Defer the decision rather than settle it. Revisit when the
  request pipeline (`docs/01-wire-format-and-transports/07-request-pipeline.md`)
  assembles real responses, because that is the first caller that sets many
  optional fields at once: answers, the AA bit, a response code, an echoed EDNS
  payload size, and truncation. Judge it then against what that code actually
  needs, not against what we imagine it will need (ADR-006).
- **Shape if adopted:** a builder for the construction path only. `parse` keeps
  returning a `Message` directly, because a parsed message is not built, it is
  read. Two vocabularies for making a `Message` is the cost to weigh.
- **Consequences:** `Message::response_to` plus field assignment stays the
  construction path until then. If that proves awkward in the pipeline, this ADR
  is the trigger to act rather than to rediscover the question.

## ADR-018: The management API keeps to its socket until the transports carry TLS

- **Context:** `09-http-api.md` refuses `api_listen`, the setting that puts the
  management API on a network address, and says that `10-auth-tokens.md` is what
  makes an address possible. Authentication now exists: API tokens, session
  cookies with a forgery token, three roles, and a rate limit on failed attempts.
  So the reason written into that refusal has been met.
- **Decision:** Keep refusing `api_listen`, and change the reason. A bearer token
  on plain HTTP is a bearer token any machine on the path can read and reuse, and
  a session cookie without `Secure` is one a browser sends over plain HTTP as
  well. Authentication makes a network listener **possible** and TLS is what makes
  it **safe**, and TLS arrives with the encrypted transports in phase 08. Until
  then the API is served on the socket in the runtime directory, at mode 0660,
  where the caller is already a local user in the service group.
- **Consequences:** `X-Forwarded-For` handling stays unbuilt, because nothing
  reaches the socket through a proxy. The failed-attempt limit counts per
  identifier rather than per address, for the same reason. Phase 08 lifts the
  refusal by giving the listener TLS, and the message names this decision so that
  whoever reads it knows what is missing rather than guessing.

## ADR-019: A rollback is a new generation, not the pointer moved backwards

- **Context:** ADR-013 says rollback is "flipping the pointer back". The write path
  built in phase 03 does not do that: `Payload::Rollback` reads the target
  revision's files, checks them against the manifest that revision was recorded
  with, and applies them as a **new** revision. Review found the contradiction
  between the code and the ADR that authorises it.
- **Decision:** A rollback stays a new generation. Moving the pointer backwards
  makes the revision sequence stop being a history. The audit log then holds
  revisions after the target that describe nothing. Recovery has to decide which
  direction the pointer last went. And "what is running" stops being "the newest
  revision". A rollback that
  is a new revision keeps one rule for everything: the running configuration is
  the newest generation, and every change is an entry after the last one.
- **Consequences:** A rollback to revision 3 produces revision 9 with revision 3's
  content, and the audit row says what it was a rollback of. Rolling back a
  rollback is another revision, which reads correctly rather than as an
  oscillating pointer. ADR-013's other decisions stand: staged, fsynced, one
  pointer flip forward, published afterwards.

## ADR-020: The API path carries no version

Decided 2026-09-10, at the maintainer's call, after the API of phase 03 shipped
under `/api/v1`.

- **Context:** The first version of the management API mounted every route under
  `/api/v1`. A version in the path pays for one thing: serving two shapes of the
  interface at once. That is what lets a client written against the old shape keep
  working while a client written against the new shape arrives. Nothing in this
  project intends to do that. A common blocker, which is the closest comparable tool,
  serves its REST interface at `/api` with no version segment.
- **Decision:** Routes are mounted under `/api`. The interface is not promised to
  be compatible across releases of the binary. A change that breaks a client is a
  release and a line in the release notes, not a second prefix served beside the
  first. The version moves into the schema document. `info.version` at
  `/api/openapi.json` is the contract's own number, set explicitly rather than
  taken from the crate version. It goes up on a change that breaks a client.
- **Consequences:** Shorter paths, and the number a client checks is a number that
  moves for a reason. A breaking change breaks every script written against the old
  shape at the moment of the upgrade. The session cookie's `Path=/api` now matches
  the mount exactly rather than a prefix of it.
- **What this is not:** it is not a claim that one binary cannot serve two
  prefixes. It can. Review was right that the first draft of this entry argued
  that, and wrong about the same thing in the feature file. This is a choice about
  what to promise. Two things are worth reversing it for. One is a client this
  project does not ship and cannot update. The other is the rolling upgrade of
  phase 12, where two nodes of one cluster run two releases and something talks to
  both. Reversing it means a new ADR that says which one happened.
