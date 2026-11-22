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

**Rule 1 is superseded in part by ADR-021**: accounts are not configuration. **The
rationale is superseded by ADR-022**: a consistency boundary is what a store is for. The
layout and rule 5, which says no secret is ever configuration, stand. Kept as written,
because this log is append-only.

**Rule 1 is superseded in part by ADR-337**: a list file of a source is raw text, not TOML, and
it is configuration.

**The layout is superseded in part by ADR-340**, and rule 4 stands: with `telemetry_storage =
"memory"`, `telemetry.sqlite` lives on a verified memory mount of the runtime root, not in the state
root.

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
- **Superseded in part by ADR-086:** the phase. Phase 10, the web console, gives the listener
  TLS, not phase 08.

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

## ADR-021: An account is one object in one store (supersedes part of ADR-012)

Decided 2026-09-10, after the maintainer challenged the split that ADR-012 rule 1
set up. Two rounds of review had already found defects that all came from it.

- **Context:** ADR-012 rule 1 lists "user identities and roles" as configuration, so
  `users.toml` held the name and the role while `auth.sqlite` held the password
  verifier, the tokens and the sessions. The rule that put verifiers in the database
  is sound. It does not follow that the identity has to be on the other side of it.
  An account is one object with one lifecycle: a create, a rename, a delete, a
  backup and a restore have to treat every part of it together. The split made that
  impossible, and the cost was not theoretical:
  1. Nothing can change both halves in one transaction, so the code carried a
     reconciliation pass, a compensating delete, and two re-checks around a password
     write.
  2. The join key was the **name**, which is mutable. A rename disconnected a
     credential. A name that came back inherited the old one, and the pass that was
     supposed to prevent that logged its failures and moved on.
  3. A restore of one half moved authority between installations: `users.toml` from
     the archive beside the credentials that were already on the machine.
  4. A rollback restored `users.toml`. So rolling back a forwarder change restored
     somebody's old role, and two attempts to guard that were both wrong.
  5. A hand edit creates an administrator with no credential. The setup token flow
     then has to tell that state apart from a demoted administrator.
  6. Roles were going to replicate as configuration while credentials stayed
     node-local. One person then has different powers on different nodes of one
     cluster. `14-authn-authz/00-phase.md` already plans to replicate secrets through
     their own commands, so node-local credentials were never the requirement the
     split was paying for.
- **Decision:** The whole account lives in `auth.sqlite`: the name, the role, the
  display name, the password verifier, the tokens and the sessions. `users.toml` is
  gone. Accounts are keyed by an immutable identifier that is never reused, and the
  tokens and the sessions hang off that rather than off the name. ADR-012's other
  rules stand, including rule 5: secrets are never configuration.
- **Consequences:**
  - A rename keeps the tokens and the sessions. A name that comes back is a new
    account and inherits nothing.
  - Removing an account is one transaction that takes its verifier, its tokens and
    its sessions with it. The reconciliation pass is gone.
  - An account change is not a revision, so `POST /api/accounts` and the rest carry
    no `If-Match` and produce no generation. The audit moves with the object: an
    `account_changes` table in the same database, read at `GET /api/accounts/history`.
  - A rollback needs no more than the role that writes, because it cannot reach an
    account any more.
  - Accounts are not hand-editable. When nobody can log in, `ariadne accounts` is
    the way in, and it needs the server stopped, the same as `ariadne config apply`.
    The setup token still covers a server with no administrator who can log in
    (ADR-008). **Superseded by ADR-025 and ADR-026:** neither command needs the server
    stopped now.
  - A state root from an earlier build keeps no accounts. The schema makes the new
    tables and drops the old ones without carrying rows: a credential is half an
    account, and the role that went with it was in a file the migration cannot read.
    This project has no release, so the accounts on a development machine are made
    again through the setup token. The first version of this bullet promised an import
    that read the roles out of `users.toml`. A rollback then restored that file and ran
    the import again, and review was right that the machinery cost more than it was
    worth.
  - Cluster replication of accounts becomes the secret-command channel that
    `14-authn-authz/00-phase.md` already plans, rather than riding the configuration
    generations. That is one channel to build instead of one channel and one
    exception.

## ADR-022: A consistency boundary is what a store is for (supersedes part of ADR-012)

Decided 2026-09-10, after the maintainer took apart the rationale in ADR-012 rather
than its file layout.

- **Context:** ADR-012 sorts data by what it is: human intent goes to TOML, runtime
  state goes to SQLite, generated artifacts go to purpose-built files. That is useful
  guidance for a reader. It is the wrong rule for drawing a boundary, because it says
  nothing about what has to commit together. ADR-021 is the proof: an account was
  filed correctly by that rule and still ended up split across two stores with no
  transaction and a mutable join key. Four claims in ADR-012 do not hold:
  1. **"No schema migrations for config."** A renamed setting, a changed default and a
     new representation all need upgrade logic. Text moves that logic into the reader.
     It does not remove it.
  2. **"TOML files are the source of truth, hand-editable."** Since ADR-013 the active
     generation is what the server runs, and the config root is a copy of it that a
     person edits. An edit is imported as a command. So the config root is an editable
     checkout, which is a different promise and a true one.
  3. **"One database per concern isolates failures."** True for workloads that share
     nothing, which the query log and the leases do. Not a rule: "concern" is a
     judgment, and the accounts were two concerns by that judgment and one object in
     fact.
  4. **"Generated means safe to delete."** It covers four different guarantees. A cache
     snapshot is disposable. A signed zone needs the local keys. A compiled blocklist
     needs the remote source to answer. Secondary zone data needs the primary to be
     reachable, and deleting it can stop authoritative service.
- **Decision:** The rule for drawing a boundary is what has to commit, restore,
  replicate and change identity together. That set is one aggregate, and one aggregate
  lives in one store with one lifecycle owner. Six rules follow:
  1. One authoritative commit marker per aggregate. Everything else about its state is
     derived and reconciled from it.
  2. Every aggregate that outlives a rename carries an immutable identifier. Accounts
     have one today, and zones and cluster nodes get one as they arrive.
  3. Generated artifacts split in two. Disposable ones can be deleted to recover disk
     space. The ones that need a source outside this machine are not disposable, and
     the layout says which is which.
  4. A boundary that has to stay split names its recovery rules. The setup token is the
     example that stays: a file and a row that have to be made and spent together, with
     the rules in `03-config-store-and-api/10-auth-tokens.md`.
- **Consequences:**
  - ADR-012 keeps its layout and rule 5, which says no secret is ever configuration.
    Its rationale is replaced by this one. The file categories were mostly right. The
    reason given for them was not the reason.
  - The configuration aggregate already follows rule 1, and the documents did not say
    so. `generations/current` is the marker. `control.sqlite` holds the audit and the
    idempotency ledger, which are derived: a command whose row says `staged` is settled
    by recovery against the pointer, in the direction the pointer says.
  - The boundaries this leaves standing do not change. `bootstrap.toml` is separate so
    that recovery works without the other stores. `telemetry.sqlite` is separate
    because it is high-volume and loss-tolerant. `leases.sqlite` is separate because
    allocation needs its own transactions. The large materializations stay outside
    SQLite.
  - The zones, the keys and the cluster nodes get their boundaries in the phases that
    build them. This decision gives the rule for drawing one. Writing the detail now,
    for machinery nobody designed yet, is how a plan collects rules that a later phase
    corrects.

## ADR-023: Accounts are cluster state on a node-local file, and sessions stay local

Decided 2026-09-10, after review found that `05-storage-layout.md` tagged `auth.sqlite`
as never replicated while ADR-021 and `14-authn-authz/00-phase.md` said its accounts
replicate.

- **Context:** ADR-021 moved the whole account into `auth.sqlite` and said that cluster
  replication of accounts rides the secret-command channel. It did not say what a node
  that joins does before it has any. Three documents then disagreed, and the tags in the
  layout made it worse. One letter answered two questions at once: whose file this is,
  and whether the content replicates. Every path in the layout is a local file on some
  node, so the first question has one answer everywhere and tells a reader nothing. The
  gap was not only a wording one:
  1. A joining node holds no accounts, so a start writes a setup token (ADR-008).
     Whoever reads that token becomes an administrator of a cluster that never made
     them, and two nodes then answer to different people.
  2. Nothing said whether a token made on one node works on another, or whether a
     browser session survives a failover. Both are the kind of question an operator
     asks once and expects the same answer to twice.
  3. Nothing said what a restore does to the accounts of a node that belongs to a
     cluster. The archive is older than the cluster, and phase 12 already fences a
     restored node for exactly that reason.
- **Decision:** This is about who owns what. The protocol is phase 12's, and writing it
  here would fix the details of machinery nobody has built.
  1. `auth.sqlite` is a node-local file. Its accounts are cluster-scoped: the identifier,
     the name, the role, the display name, the password verifier and the API tokens.
     Every node converges on all of it, and the two-factor material phase 14 adds joins
     that list.
  2. Sessions are node-scoped. A session is a cookie one node issued, and it never
     replicates. A failover asks for the password again.
  3. The cluster owns the accounts, so a node serves no management request until it
     holds them. DNS and DHCP service is unaffected, because neither reads an account.
  4. A node in a cluster mints and redeems no setup token of its own. Only the cluster
     makes accounts, and a joining node holds none, so without this rule the token a
     start writes hands somebody an administrator the cluster never made.
  5. The layout answers two questions per file, and keeps them apart: whose file this
     is, and whether the nodes converge on the content. One file can be split across the
     second, and `auth.sqlite` is.
- **Consequences:**
  - Phase 12 builds it, in `12-clustering/08-auth-replication.md`: what a joining node
    receives, how later changes travel, where the stream position lives, what a join
    discards, and what a restore onto a member does. Those are protocol decisions, and
    they belong with the code that makes them.
  - Phase 14 stops carrying the rule as one line at the end of its notes.
  - A single-node install is unaffected. Nothing here runs until a cluster exists.
  - Phase 03 cannot ask whether this node belongs to a cluster, because there is no
    membership yet. The rule is written down here and in
    `03-config-store-and-api/10-auth-tokens.md`, and phase 12 enforces it.
  - A session that does not survive a failover costs one login. Replicating sessions
    instead costs a node the ability to end a session it did not issue.

## ADR-024: Two documentation trees, and a generated reference

Decided 2026-09-11, after the API reference was written and the question became where it
belongs.

- **Context:** `docs/` was the only tree, and it is written for whoever changes the code:
  phases in work order, feature designs, and this log. The API reference is not that. Its
  reader has a server running and a question about one route. Sending them into
  `docs/03-config-store-and-api/` walks them past a phase plan, an exit-criteria list,
  and the reasoning behind a decision they did not ask about. The two kinds of page
  answer different questions. A design page says why, and an operator page says what.
  Mixing them costs the operator every time.
- **Decision:**
  1. `manual/` is the operator tree, beside `docs/`. It holds the API, and later the
     configuration, the command line, accounts, backup and troubleshooting. `docs/`
     stays the design tree and the source of truth for what to build.
  2. A page belongs to one tree. An operator instruction in `docs/` is in the wrong
     tree. So is design history in `manual/`: what was considered, what was rejected,
     which phase adds what. A short reason that changes what an operator does stays,
     because a rule with no reason is a rule somebody works around.
  3. Links go one way. A manual page can link into `docs/`, and a `docs/` page does not
     link into the manual. A task that says to write or update a manual page is the
     exception, and it names the file. The repository `README.md` is the front door to
     both trees.
  4. A reference page is generated where the code already holds the facts.
     `manual/api.md` is rendered from the OpenAPI document the handlers derive, and a
     test compares the committed page with what the build renders. A generated page is
     never edited by hand, and a formatter counts as editing it.
  5. A written page whose subject is a list the code owns is held to that list by a test.
     `manual/configuration.md` names every setting, and `manual/cli.md` names every
     command and flag. The words are ours, and the list is the code's.
  6. A design citation inside generated prose becomes a link into `docs/`. A route's doc
     comment cites a feature file or an ADR, which is right for a code reader, and a
     bare `12-privacy-levels.md` means nothing to an operator.
- **Consequences:**
  - Two trees mean two places to forget. The rule lives in `AGENTS.md` next to the other
    doc-upkeep rules, and the doc-upkeep list names `manual/`.
  - Written pages in `manual/` can rot, the same as any prose. Generating what the code
    already knows is what keeps most of the manual honest, so a page that can be
    generated is generated.
  - A generated page's words are the handlers' doc comments. A test proves the routes,
    parameters and statuses are this build's, and nothing proves a sentence describes
    what a handler does. `manual/README.md` says so rather than implying more.
  - The root `README.md` becomes the front door to both trees rather than to `docs/`.
  - Reversing this means one tree again, and moving `manual/` back under `docs/` with
    `reference::PAGE` and every link changed. Nothing else depends on the split.

## ADR-025: The command line proves itself with the kernel's word on the socket (supersedes part of ADR-014)

**Point 3 is amended by ADR-343** for the three routes of a secret of the node: there the kernel's
word on the socket proves the right of an admin. Kept as written, because this log is append-only.

Decided 2026-09-13, to close the phase 03 exit criterion that `ariadne config edit` works
while the server runs.

- **Context:** One process owns the state root, so a command that takes the lock is
  refused while a server holds it (`owner.rs`). That left `config apply` and
  `config edit` working only with the server stopped, which is the opposite of the
  workflow they exist for: somebody reaches a running homelab server over SSH and
  changes one setting. The API can do it, and the API wants a credential on every
  route, so the question was what proves the command line. Three answers were on the
  table. A bearer token from a file or an environment variable keeps one authentication
  model, and makes the simplest local workflow need a secret first. Trusting anybody who
  can open the socket makes the socket's mode the whole boundary. Review refused that
  once already: a management interface any local process can call is a management
  interface with no authentication. Or the kernel can say who connected.
- **Decision:**
  1. The API accepts the kernel's peer credential on the socket, for the configuration
     routes and the revisions routes and for nothing else. `SO_PEERCRED` is not
     something a caller can claim. It never appears in a header, and the accept loop
     decides it before a handler ever sees one.
  2. Two uids count: the uid the server runs as, and root. That uid already owns the
     state root and the lock that guards it, so it can make every one of these changes
     offline. Authenticating it over the socket grants it nothing it did not have. The
     rest of the service group gets nothing, and still logs in.
  3. The role is `operator`, not `admin`. It changes the configuration and rolls back.
     It does not touch who exists, which stays with `ariadne accounts` and the state
     root's own lock.
  4. The audit row records `uid:998` rather than a name. Turning a uid into a person
     needs the password database, and a management interface that reads that to write an
     audit row is a management interface with a new failure mode.
  5. `config apply` and `config rollback` send no `If-Match`, because `apply` means
     "make this the configuration, whatever is current" (`06-config-cli.md`).
     `config edit` sends the revision it started from, so a change that arrived while
     somebody was typing is refused rather than replaced.
  6. The command line sends no `Idempotency-Key`. The server derives the identifier
     from the change and the revision that is running. That rule makes a bare retry one
     command, and it keeps a later change back to an older value a change of its own. A
     key derived from the change alone has no time in it: set A, set B, set A again, and
     the third one carries the first one's key. It is then answered as already applied,
     without applying anything. The first version of this sent such a key, and review
     caught it. ADR-319 amends this point for `config rollback`. Superseded in part by ADR-337:
     `tadoru blocklist import` sends a random `Idempotency-Key`.
- **Supersedes part of ADR-014:** that decision said `config edit` takes the config
  manager's lock. It still does with no server running. Against a running server it
  holds nothing and sends the revision instead. ADR-014's reasoning holds. There is no
  compare-and-swap for a file, so the answer is a lock or an ordered write path, and
  `If-Match` is the second of those. The older plan was a lock held for the length of
  somebody's editor session. That lock stops every other writer, the watcher included,
  for as long as an editor stays open.
- **Consequences:**
  - `GET /api/server` and `GET /api/node` answer with the file's own text for
    `Accept: text/plain`. An editor needs the comments, and a JSON object has none.
  - A change that writes what is already running spends no revision number. The write
    path answers that under its own lock, for a caller that asks
    (`04-command-write-path.md`). The API asks for a request with no key, and the command
    line asks for an offline apply. The first version compared the text in the command line
    before sending. Review found that a change from somebody else landing in between made
    the answer a statement about a configuration nobody had looked at.
  - The command decides between the two paths by asking the socket first. Nobody
    answering means it does the work itself. A socket it cannot reach is a refusal
    rather than an absence, because a fallback there takes a lock the server holds.
  - Two limits are written down rather than hidden. A binary that runs with the service
    uid authenticates as that uid, whatever real user started it, which is what a
    set-user-ID binary does everywhere. A process that hands its connected socket to
    another process hands the decision with it, the same way a leaked token travels.
    Review named both.
  - A container that shares the runtime directory without the state root gains a write
    path it does not have offline. Nothing ships such an arrangement, and the packaging
    in phase 04 keeps the socket beside the state root.
  - When a TCP listener arrives with TLS (ADR-018), this path does not travel with it.
    The kernel has nothing to say about a caller on a network address.

## ADR-026: An account change needs no lock on the state root (supersedes part of ADR-021)

Decided 2026-09-13, after the maintainer asked why adding an account needed the server
stopped.

- **Context:** Every `ariadne accounts` subcommand took the state root's exclusive lock,
  so all five were refused while a server was running. The refusal spoke of two writers
  each writing configuration generations without seeing the other. That is true of a
  configuration change, and not of an account. A configuration change stages a directory
  and flips one pointer, and no database orders that for us. An account change is a few
  statements in `auth.sqlite`, and ordering statements is what a database does. The lock
  was there because one function took it for all five subcommands.
- **Decision:**
  1. No `ariadne accounts` subcommand takes the state root's lock. All five work beside a
     running server.
  2. SQLite is what serializes them. Every write to `auth.sqlite` takes the database's
     write lock for its whole transaction with `BEGIN IMMEDIATE`, so a read that decides
     a write cannot be split by another writer. The last-administrator guard is the
     invariant that needed this, and it is inside the transaction that removes or demotes.
  3. Every store connection waits for another writer rather than failing at once, up to
     `state::open::BUSY_TIMEOUT`. Without it the loser of a race reads "database is
     locked" in the same millisecond. That is a refusal about timing rather than about
     anything somebody did.
  4. A migration takes the write lock first and reads the version again with it held, so
     two processes opening a fresh database do not both apply the same migration. Finding
     the work already done is not a way past the version check. A database beyond what
     this build knows is refused, whichever process took it there.
  5. A write that reads first passes what it read. `ariadne accounts password` sends the
     verifier it saw, so a password the API replaced in between is not written over.
  6. The state root's lock keeps every other job it had: the configuration write path, a
     backup and a restore.
- **Supersedes part of ADR-021:** the sentence that said `ariadne accounts` needs the
  server stopped, the same as `ariadne config apply`. Neither is true now. ADR-025 gave
  `config apply` a path through the running server, and this gives the account commands a
  path of their own.
- **Consequences:**
  - `05-storage-layout.md` said one writer per file, always. For `auth.sqlite` that is now
    one writer at a time rather than one writer: the server and the command line both
    write it, and the database orders them.
  - The command line resolves a name to an identifier before it writes, and the write acts
    on that identifier. A rename that lands in between means the change reaches the
    account that had the name. The API acts by identifier for this reason (ADR-021), and
    the command line prints the account it changed.
  - Two writers can now meet, so a refusal can be about timing. `password` says the
    password moved and asks for another run, rather than replacing what it did not read.
  - An older binary and a newer one must not share a state root. That was already true,
    and two writers make it easier to reach: the older one now refuses on a schema it does
    not know rather than writing under it.

## ADR-027: A backup runs beside a running server (supersedes part of 14-backup-restore.md)

Decided 2026-09-13, because the maintainer did not want to stop the server to take a
backup.

- **Context:** `ariadne backup` took the state root's lock, so it was refused while a
  server was running. That lock was reused as the quiesce: with the server stopped nothing
  is writing, so there is nothing to hold still. The cost was written down at the time and
  is what somebody meets: a backup of a homelab DNS server meant a gap in DNS. Most of an
  online backup already worked. Each database is copied through SQLite's own backup
  interface, which is consistent against a live one. And a generation directory never
  changes after it is written, because a change makes a new one and flips a pointer
  (ADR-013).
- **Decision:**
  1. `ariadne backup` takes the state root's lock where nothing holds it, and runs
     without it where a server does. Neither the lock nor a server on the socket is a
     refusal: a state root this cannot lock and cannot explain is not one to read.
  2. With the lock, the archive carries the whole generation store, which is what it
     always did.
  3. Without it, the archive carries the revisions whose content is what was recorded for
     them, and a pointer this writes naming the revision that was running. A generation
     being staged is on disk and not recorded, and one that was refused does not match its
     record. A restore refuses either, so carrying one is carrying a refusal.
  4. The count goes in the output. A revision the archive left out is a revision a restore
     of that archive cannot roll back to, and an operator reads that rather than
     discovering it later.
  5. A restore still needs the server stopped. It replaces the files a server is reading,
     which is a different thing from copying them.
  6. A backup checks the restore mark before it starts and again before it finishes. A
     restore that began beside it makes half of what it copied one installation and half
     another, and the archive is deleted rather than kept.
- **Consequences:**
  - An archive taken online holds a control database that can know a revision the archive
    does not carry. A start reads the pointer, which names a revision that is there, so it
    serves. A rollback to the missing one is refused with the message that says the
    generation is not there.
  - Two backups can run at once now, and neither writes anything, so nothing breaks.
  - The archive is a little weaker than the offline one, and the difference is the
    generations it left out. Both restore.
  - `14-backup-restore.md` said a backup needs the server stopped, and its section on the
    quiesce said the gate for an online backup arrives with whatever needs it. This is
    that, and it needed no gate. The lock is taken where it is free and skipped where it
    is held.

## ADR-028: The manual does not link into the design tree (supersedes part of ADR-024)

Decided 2026-09-14, because the maintainer asked for a manual that points at nothing in
`docs/`, and for the rule to live in the steering file.

- **Context:** ADR-024 split the two trees and let links run one way: a `manual/` page
  could link into `docs/`, and a design citation inside generated prose became such a
  link. `manual/api.md` carried fourteen of them, and five written pages cited an ADR by
  number. Reading one of those pages, an operator meets `ADR-018` or
  `12-privacy-levels.md` and has to decide whether the design tree is something they are
  supposed to read. It is not. A decision number is a fact about how this repository was
  written, and an operator needs what the server does.
- **Decision:**
  1. A `manual/` page points into `docs/` nowhere, and it cites no ADR. It names no
     numbered design file either, which is the same pointer with the path left off.
  2. The reason for a rule stays where it changes what somebody does, in the page's own
     words. A page that needs the design history to make sense is a page that is saying
     too much.
  3. A doc comment keeps its citation. `crates/api/src/reference.rs` takes each one out
     on the way to the page: a parenthesis whose whole content is citations goes, and the
     space in front of it goes with it.
  4. A citation the pass cannot take out cleanly fails a test rather than reaching the
     page. The fix is to reword that doc comment.
  5. Three tests hold this. `the_page_names_no_design_file` covers the generated page, and
     `ariadne/tests/manual.rs` covers every page in the tree for a path, a marker and a
     numbered file name.
  6. `AGENTS.md` carries the rule, next to the other rule about the two trees.
- **Consequences:**
  - A reader of the manual who wants the reasoning has to find it themselves. That is the
    trade, and it is the right way round: the manual is short and says what is true of
    the server.
  - A doc comment written for the API reference now has two audiences with different
    needs, and the pass is what keeps them apart. A comment that cites the design in the
    middle of a sentence has to be reworded, which the test says.
  - ADR-024's sixth point is reversed, and its fifth and fourth stand. The generated page
    is still generated, and the written pages are still held to the code's lists.

## ADR-029: The impure half of blocking is its own crate (supersedes part of 01-blocklist-engine.md)

Decided 2026-09-15, because the maintainer asked why the fetch and the refresh task were in the
binary crate.

- **Context:** `01-blocklist-engine.md` split blocking into a pure crate and a task, and said
  the task is "wired in the binary crate". The code followed it: `ariadne/src/blocklists/` held
  an HTTPS client of about 500 lines and a refresh task of about 350, with 800 lines of tests.
  `01-architecture.md` calls the binary a "thin binary crate: read bootstrap.toml, wire crates
  together, CLI subcommands", and 1,600 lines of fetch and refresh logic is not wiring. The
  reason for keeping it out of `blocklist` still holds: `pipeline` depends on `blocklist`, so a
  TLS client in that crate is a TLS client in the dependency graph of everything that answers a
  query, and `blocklist`'s line reader is a fuzz target that has to build with no runtime.
- **Decision:**
  1. `blocklist` stays pure: the checked types, the reader, the compiler, the matcher, the
     compiled sets, the gates over counts. No HTTP, no filesystem, no timer, no async.
  2. A new crate `blocklist-sources` holds the impure half: the HTTPS client, the file reader,
     the refresh timer and the pointer swap. It depends on `blocklist` and on `config`.
  3. Nothing on the query path depends on `blocklist-sources`. `pipeline` reads the compiled
     sets through a pointer the binary hands it, and the binary hands the other end to the task.
  4. The two halves are not one crate behind a cargo feature. The task reads a checked source
     out of `config`, and `config` reads the checked types out of `blocklist`, so one crate is a
     dependency cycle. A feature would also unify across this virtual workspace: a plain
     `cargo test` builds every member, so `pipeline` and `config` would be tested against the
     impure build and the pure one would never be checked.
  5. No trait crosses the boundary. Concrete types both ways, which is ADR-006 and ADR-011
     applied rather than changed.
- **Consequences:**
  - One more crate to build, and one more manifest to keep honest. That is the cost, and it is
    paid once.
  - The binary keeps its own dependency list smaller: rustls, tokio-rustls, the certificate store
    and flate2 left it with the code that used them.
  - `blocklist-sources` depends on `config`, which is a dependency the pure crate does not have.
    That is what makes the task's values already checked, which was the point of `config` turning
    raw TOML into checked types in the first place.
  - A later phase adding a second impure consumer of blocklists, such as an import command, has a
    crate to put it in rather than a choice to make again.

## ADR-030: Filesystem calls `std` does not expose come from rustix (extends ADR-001)

Decided 2026-09-15, while closing the two hardenings `01-blocklist-engine.md` asked for.

- **Context:** A `path` source is a file inside the config root. `config` refuses a link when the
  revision is made, and the refresh task looked at every step of the path again as it read the
  file. Review took that apart. A path is walked with `lstat` per step and then opened whole, so
  a directory replaced by a link between a step's check and the open is followed: the `lstat`
  and the open both resolve through the new link, so the device and inode comparison on the
  handle agrees with itself. Closing it needs each component opened relative to the directory the
  last step opened, with `O_NOFOLLOW`, so no step is resolved twice. Stable `std` has no
  directory-relative open. `libc::openat` is `unsafe`, and the workspace denies `unsafe_code`.
- **Decision:** `rustix` with its `fs` feature is the crate for filesystem calls `std` does not
  expose. It is a safe wrapper over the syscalls, so `unsafe_code = deny` stands, and it was
  already in the dependency tree through `tempfile`.
- **Why this is ADR-001 rather than against it:** ADR-001 says protocol logic is hand-rolled and
  primitives come from named crates. A syscall wrapper is a primitive of the same kind as `ring`
  for crypto: nobody gains from a second hand-rolled `openat`, and a wrong one is a security
  bug rather than a slow function. The list in ADR-001 names families, and this adds one for the
  filesystem rather than replacing any of them.
- **Consequences:**
  - `blocklist-sources` walks a `path` source one component at a time. A link at any step is
    refused, and below the config root there is no window between a check and an open for one to
    arrive in.
  - Three limits stay, and all three are written down beside the walk. The config root's own path
    is resolved once per pass, and `O_NOFOLLOW` covers its last step only, so somebody who can
    replace a directory **above** the root can point the whole walk elsewhere: that is the
    operator's own tree rather than anything this server manages. A **hard** link inside the root
    to a file outside it reads that file, because a hard link is the file under a second name. And
    a mount that replaces a directory under the root points the walk at what was mounted, which
    usually needs root, and on Linux a user namespace or a FUSE mount can do it without.
  - The Unix walk is the one this server is built for. A build for another platform keeps the
    `lstat` walk, which leaves the race, and says so in a comment rather than pretending.
  - The next caller that needs `openat`, `fstatat` or `renameat` has a crate to use rather than a
    decision to make again.
- **Superseded in part by ADR-337:** the first consequence, for a list file. The pass no longer
  walks the checkout of the config root to read it. It reads the file from the generation of its
  revision, through the held walk of this decision.

## ADR-031: The kernel's word on the socket also proves an operator for the blocklist routes (extends ADR-025)

Decided 2026-09-16, with the routes that report and refresh a blocklist source.

- **Context:** ADR-025 admits the kernel's peer credential on the socket for the configuration
  routes and the revisions routes, and says "for nothing else". The blocking routes are neither.
  So `ariadne blocklist status` and `ariadne blocklist refresh` against a running server would
  need a token, which means a homelab operator with a shell needs an account before they can read
  why a list stopped blocking. The same operator can already do both without the API: they own the
  state root, so they can delete a compiled artifact and restart to force a refetch, and they can
  edit `blocking.toml`. Extending an ADR by using it for something it excludes is how a decision
  stops meaning anything, so this is a decision of its own rather than a quiet reading of that one.
- **Decision:**
  1. The peer credential proves a caller for `GET /api/blocking/sources`,
     `POST /api/blocking/sources/{id}/refresh` and `POST /api/blocking/sources/{id}/accept`, and
     for no other route this phase adds.
  2. The rest of ADR-025 applies unchanged: two uids count, the role is `operator`, and a credential
     that arrives wins over the kernel's word. The actor is recorded as `uid:998` rather than a name,
     in the log line for the pass. Not in the audit trail: that trail is for configuration commands,
     and a refresh changes no file an operator wrote. Review found the first version of this bullet
     claiming a record that nothing wrote.
  3. `accept` is in the list on purpose. It publishes a body the continuity gate refused, and the
     operator who can do that over the socket is the operator who can already put
     `min_share_percent = 0` on that source and let the next pass publish it. That is the offline
     equivalent, and it is a wider hole than the route: the setting stays until somebody removes it,
     and the route is one body named by its checksum. The first version of this bullet said they could
     write the body into `blocklists/` by hand, which is false: the artifact is the commit point and
     nothing writes one but this server. Found by review.
- **Why not a token for these:** a token is right for a program and wrong for a person at a shell.
  The workflow these routes exist for is "a list stopped working, and I am on the machine". A
  credential requirement there produces one of two things: an operator who makes an account to read
  a report, or an operator who reads the state root's files by hand. Neither is better than the
  kernel saying who connected.
- **Consequences:**
  - `GET /api/blocking/sources` is a read, so it follows ADR-025's reads: a reader role, and the
    socket counts. It reports the origins of every list, the checksums of refused bodies and the
    reasons a fetch failed, which is why it still needs a caller rather than being open like
    `/api/health`.
  - The two `POST` routes are bounded by the pass guard rather than by the credential, and the guard
    bounds passes at once rather than passes per hour: a caller who asks twice at once is refused the
    second time, and a caller who asks once a second in turn is not
    (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`). What that costs is this server
    asking a publisher repeatedly, and who can do it is somebody who can already edit the
    configuration. Review named the gap, and the answer is that this is a decision about who rather
    than about how often.
  - A container that shares the runtime directory without the state root gains a refresh it does not
    have offline, which is the same consequence ADR-025 wrote down for the configuration routes and
    the same answer: nothing ships such an arrangement.
  - When a TCP listener arrives with TLS (ADR-018), this does not travel with it, for ADR-025's
    reason. The kernel has nothing to say about a caller on a network address.

## ADR-032: The kernel's word on the socket also proves an operator for the disable switch (extends ADR-025)

Decided 2026-09-17, with the route that reads and writes whether blocking is on.

- **Context:** ADR-025 admits the kernel's peer credential for the configuration routes and the
  revisions routes. ADR-031 admits it for three routes about a blocklist source, and names no
  other route it covers. `04-blocking-responses.md` adds a third kind of route:
  `GET /api/blocking/state` and `PUT /api/blocking/state`, for the switch that turns blocking off
  for a while. Whether the kernel's word proves a caller here is a decision of its own, the same
  reason ADR-031 was.
- **Why this one is not a close call:** the workflow this switch exists for is ADR-031's own,
  word for word: an operator on the machine, with something broken in front of them. The uid
  already has the power this route grants, and it has it in a worse form. Somebody who can edit
  `blocking.toml` writes `bypass = ["0.0.0.0/0", "::/0"]` and stops every block for every
  client. That is the offline equivalent, and `manual/configuration.md` names it. It is durable,
  it survives a restart, and it is a configuration revision that another node converges on.
  The route grants the narrower form of the same power. It lives in memory, a timed disable is
  bounded to a day, and a restart ends it. So this is ADR-025's premise rather than an exception
  to it. Refusing the peer credential here withholds nothing. It sends the operator to the wider
  tool instead, or to making an account first.
- **The draft this replaced:** the first version argued that the switch has no offline
  equivalent at all. It concluded that refusing the credential left making an account as the
  only way in. Review found the bypass list, which is exactly such an equivalent. The corrected
  argument is the stronger one, because it puts this route inside ADR-025 rather than beside it.
- **Decision:**
  1. The peer credential proves a caller for `GET /api/blocking/state` and
     `PUT /api/blocking/state`, and for no other route this phase adds.
  2. The rest of ADR-025 applies unchanged: two uids count, the role is `operator`, and a
     credential that arrives wins over the kernel's word. The actor is recorded as `uid:998`
     rather than a name, in the log line the write leaves.
  3. Not in the audit trail, the same reason a refresh is not. That trail is for configuration
     commands, and the switch is not a revision (`04-blocking-responses.md`). The log line is the
     record. It carries the caller and the length asked for. Both ends of the pair are at `warn`,
     so one level holds the disable and the enable that ended it. A first version logged the
     enable at `info` and the length nowhere. Review found it, and half a trail is not one.
- **Consequences:**
  - `GET /api/blocking/state` is a read, so it follows ADR-025's reads: a reader role, and the
    socket counts.
  - `PUT /api/blocking/state` is bounded by the setting's own rule, a day at most for a timed
    disable, rather than by anything this ADR adds. An untimed disable is not bounded, and
    `04-blocking-responses.md` says why that is the safe direction rather than a hole this
    decision opens.
  - A container that shares the runtime directory without the state root gains the switch. It
    does not gain the bypass list, which needs the config root. So it gains the bounded form of
    the power without the durable one, which is the safer half. This is the same consequence
    ADR-025 wrote down, and the same answer: nothing ships such an arrangement.
  - When a TCP listener arrives with TLS (ADR-018), this does not travel with it, for ADR-025's
    reason. The kernel has nothing to say about a caller on a network address.

## ADR-033: A client is selected by the address a query arrived on, and evidence has three kinds (supersedes part of ADR-015)

Decided 2026-09-17, with the identity types in `core`.

- **Context:** ADR-015 names three selectors, and the third one is an interface. It also says
  that observed identity and asserted identity are separate fields, which reads as two kinds of
  evidence. Writing the types proved both parts wrong. This server never
  learns the interface a packet came in on. A datagram socket reports the address it is bound
  to, and an accepted connection reports its own local address. Neither one is an interface
  name. To learn the interface, a socket has to ask the kernel for packet information on every
  datagram, which nothing in this phase reads. The second part fails for a different reason: a
  MAC address out of the DHCP lease table is not asserted and it is not observed. Nobody claimed
  it in the request, and this server looked it up in another store of its own.
- **Decision:**
  1. The third selector is `arrived_on`, the local address a query was sent to. It names the
     listener that received the query. An operator who means "the guest link" writes the guest
     address, because `node.toml` names each listening address one at a time.
  2. Evidence has three kinds rather than two. `observed` is what the socket and the packet
     say. `delegated` is what a trusted sender claimed inside the request. `derived` is what
     another store of this server says about the observed address. The three are three fields
     of `Identity` in `core`, and a later phase fills one rather than replacing the constructor.
  3. Everything else in ADR-015 holds: per-client policy is core rather than a plugin, a claim
     is usable only where the sender is trusted, and evaluation runs per request against the
     policy-neutral shared cache.
- **Why three fields rather than two:** the three have different failure modes, and a reader of
  a policy has to know which one an address came from. An observed address is a fact. A claimed
  address is only as good as the trust in the sender, which RFC 7871 section 11 says. A derived
  address goes stale, and a lease that ended an hour ago says nothing about the machine at that
  address now. One field named "asserted" holds the last two together. It hides the difference
  between "somebody said so" and "our own record said so an hour ago".
- **Consequences:**
  - A wildcard listener has no honest `arrived_on` for a datagram. `udp::bind` refuses one.
    `bind_all` binds every worker socket of one listener to one address. So a worker never
    reports an address `Bound::address()` did not name.
  - A TCP connection reads its own local address rather than the listener's, so the value stays
    honest even where a wildcard listener exists.
  - An interface selector stays possible later. It needs packet information from the kernel, and
    the phase that wants it can add a fourth selector without moving this one.
  - `Delegated` and `Derived` are closed to a literal from outside `core`, so the phase that
    fills one adds a constructor beside it and says where the contents came from.

## ADR-034: The pattern rules of a revision compile into one program

Decided 2026-09-19, with the size limit of the pattern rules.

- **Context:** the `regex` crate bounds the program it builds and reports no size.
  `RegexSetBuilder::size_limit` takes a number of bytes and refuses to build past it, and that is
  the only bound available. The first design built one set per group, per action, and per query-type
  bucket, and gave each inverted rule an expression of its own. Sixty-four groups, two actions and
  seventeen buckets is over two thousand programs, each allowed ten megabytes, with nothing
  bounding the sum. So the number written down as the limit bounded one program rather than a
  revision. A revision took gigabytes while every part of it passed.
- **Decision:** every pattern of a revision compiles into one `regex::RegexSet`, and
  `REVISION_BYTES` is the limit that set is built with. The set holds each distinct pattern once,
  whatever the number of groups and actions that take it. A query searches the set once and reads
  the answer twice, once for the allow rules of its group and once for the block rules. A rule
  holds the position of its pattern in the set, so reading the answer for a rule is one boolean.
- **Why the crate's own limit:** a limit of our own needs a size, and the crate does not report
  one. Building the program and then measuring it is not possible. Counting patterns or bytes of
  source text is not the same measure. Two hundred realistic host patterns build about 600
  kilobytes. Two hundred patterns of the same length written with `\w` and `\d` build about 21
  megabytes. So the source text says little about the program. Handing the number to the builder
  puts the refusal where the program is built, and needs no new dependency.
- **Why thirty-two megabytes:** it is far above what two hundred host patterns build. It is far
  below what a homelab machine notices. The crate applies the number to each automaton it builds,
  and calls the number approximate. A set builds more than one, so a program can hold more bytes
  than the number says. It is not a bound on every byte a match uses. The cache the
  search fills sits outside it, and the crate bounds that cache with a number of its own. It does
  not bound how many revisions are alive either: a query holds the policy it started with, so a
  reload keeps the old program until the last query reading it ends.
- **Consequences:**
  - The limit of eight inverted rules per group is deleted. `SetMatches::matched` gives a boolean
    per pattern, so "did not match" is that boolean negated. An inverted rule costs what any other
    rule costs, and `MAX_PATTERNS` bounds it with the rest.
  - The query-type buckets are gone. A group and action holds its rules in one list, and a query
    walks it: at most two hundred rules, each one a type test and one boolean read. One search reads the
    name once whatever the number of patterns, so the walk replaces a search per bucket rather than
    a cheaper search. What a group with one rule pays now is a larger automaton, because the program
    holds the patterns of every group. No measurement here says which design runs faster, and the
    reason for the change is the bound.
  - The refusal names the revision rather than a group. `BlocklistError::PatternSet` carries the
    number of patterns and the limit, and it is returned only after each pattern alone compiled.
    So the message cannot accuse a rule that is not the problem.
  - A position is meaningful only inside the set it came from. `GroupPatterns::new` takes the set
    and the two rule lists. It refuses a rule the set does not hold. It refuses a rule the set holds
    at another position. It refuses a rule list in the half of the other action. Its fields are
    private and the search answer is private with them, so every rule reads the answer of its own
    pattern. Common origin is what the check does not prove: parts of three revisions whose
    positions agree pass, and each rule there still reads its own pattern.

## ADR-035: The platform grants the port, and no setting turns on a wildcard listener

Decided 2026-09-20, with the packaging of phase 04.

- **The heading was wrong until 2026-09-23.** It read "and a container names its listener with one
  setting". That is the draft this decision reversed. Point 3 refuses the setting, and point 5 leaves
  the container's listener open. A heading is what a reader meets in a list of decisions, so that was
  the worst place for it. The rest of the entry is unchanged, as an ADR log has to be. Found by
  review.

- **Context:** port 53 is privileged, and phase 04's exit criterion said the binary drops
  privileges after binding it. Writing the unit showed that criterion is the wrong shape. Dropping
  privileges well is a list of steps in a strict order: the supplementary groups, then the group,
  then the user, then a check that none of it can be undone. The wrong order leaves a process that
  can return to root, and the mistake is invisible until somebody looks for it. Doing it after a
  tokio runtime starts its threads adds a second problem. On some systems a thread made before the
  change keeps the old credentials. The platform already solved this, and it solved it
  once for every service on the machine.
- **Decision:**
  1. The binary never runs as root and never drops privileges. There is no privilege-dropping
     code, and this is the record that says not to add any.
  2. The platform grants `CAP_NET_BIND_SERVICE`, whose whole meaning is the right to bind a
     privileged port. systemd does it with `AmbientCapabilities`, a container with
     `--cap-add=NET_BIND_SERVICE`, and a manual run uses the unprivileged default port or
     `setcap` on the binary.
  3. A wildcard listener stays refused, and no setting turns it on. This reverses what the draft
     of this decision said, and the reason is in the transport rather than in policy.
  4. The exit criterion in `00-phase.md` is amended to say the platform grants the capability, and
     the sentence in `11-first-deploy-safety.md` about dropping privileges goes with it.
  5. How a container names its listener stays open. `13-packaging-basics.md` holds the three ways
     out, so it is written down rather than left as a surprise.
- **Why no wildcard setting:** the draft added `listen_wildcard = true` to `node.toml`, and review
  found that `server::udp::bind_all` refuses a wildcard as well. That refusal is not policy. Without
  `IP_PKTINFO` the kernel picks the source address of a reply by route. On a host with several
  addresses the reply then leaves from an address the client did not ask. The client drops it, so
  queries vanish with nothing in a log. A setting the transport rejects is a setting that cannot
  work, and a setting that hides dropped queries is worse than one that cannot work.
- **Why not read the container's own address:** that needs a dependency, because the standard
  library enumerates no interfaces. Where a runtime gives two addresses, it also needs a rule for which
  one to take. It is the safe shape, though, because it names a real address and a reply from one is
  correct. Review pointed out that a restart enumerates again, so the stale binding the draft
  worried about was not a real cost. It stays the leading option.
- **Consequences:**
  - The image ships no seed `node.toml` yet, because there is no address to put in one. Host
    networking is the deployment that works today: the container shares the host namespace, so the
    host's own named addresses are the ones to listen on.
  - A container on a bridge network needs `IP_PKTINFO` or the address lookup first. That is the open
    task of `01-wire-format-and-transports/05-udp-transport.md`, and this is a second reason to want
    it.
  - A container needs no capability where the host publishes `53:5300` and the container listens on
    an unprivileged port. Review found the draft implying otherwise. The capability is for a bare
    systemd install, and for a container an operator runs on port 53 itself.
  - Nothing in the crates changes for the unit or the image, which is the point of both.

## ADR-036: The container's runtime directory is on the image, not in the data volume (supersedes part of ADR-025)

**Added to by ADR-340**: in memory mode, `/run/tadoru` of a container is a `tmpfs` private to the
container, never a named volume, and writable by uid 65532.

Decided 2026-09-20, after the image was run rather than only written.

- **Context:** ADR-025 ends with a sentence about packaging: "the packaging in phase 04 keeps the
  socket beside the state root". `13-packaging-basics.md` then wrote `--runtime-dir /data/run`, which
  is the state root's volume. That sentence answers one worry: a second container that mounts the
  runtime directory without the state root. Such a container reaches the socket. The socket is a
  write path an offline command cannot take, because offline needs the state root's lock.
- **Decision:** the image ships `/run/ariadne` owned by uid 65532, and no flag names it. It is the
  compiled-in Linux default (`crates/config/src/roots.rs`), so the image and the unit agree. The data
  volume holds the config root and the state root, and nothing else.
- **Why it is safer rather than looser:** a directory on the container's own layer cannot be mounted
  by a second container at all. A directory inside a named volume can. So this tightens the case
  ADR-025 was written about. The sentence it supersedes described the arrangement with the larger
  attack surface.
- **Why it is also the working arrangement:** two failures made the first version unusable. A
  `VOLUME` nothing creates belongs to root. Uid 65532 cannot write, and the first start stopped at
  `/data/config/bootstrap.toml: Permission denied (os error 13)`. Distroless has no shell, so the
  build stage makes the directories and `COPY --chown` carries them across. And a bind mount is often
  a filesystem that cannot hold a unix socket. A mount from macOS answers `the management API failed:
  Invalid argument (os error 22)`. That is a server which serves DNS and refuses every management
  command.
- **Consequences:**
  - A socket does not survive the container that made it, which is right for a thing that is not
    data. A restart reuses the container layer, so the file is still there, and the server takes the
    name back because nothing answers on it.
  - A deployment that replaces `/run` with its own mount has to make that mount writable by uid
    65532. Nothing ships such an arrangement.
  - ADR-025's peer-credential check is untouched. Which uid can call is the same question wherever
    the socket lives.

## ADR-037: Randomness and a fast checksum are foundation dependencies (extends ADR-001)

Decided 2026-09-23, from a reading of the whole repository against its own decisions.

- **Context:** ADR-001 names the crypto primitives as "ring/RustCrypto only", and two crates outside
  that sentence arrived in phase 02. `rand` makes a transaction identifier and a
  source port that an attacker cannot guess, which RFC 5452 section 9.2 asks for. `blake3` is the
  checksum on each file in a backup archive. Review read the sentence and the manifest together and
  found they disagree. Neither crate arrived by accident, and each is justified where it is declared,
  so the record is what was missing.
- **Decision:** the foundation list holds these and nothing else.
  - tokio, rustls, quinn, hyper and h3, for the runtime and the encrypted transports.
  - axum for the management API, and nothing of it on the DNS path.
  - ring and RustCrypto for cryptography.
  - rustix for the filesystem calls `std` does not expose (ADR-030).
  - `rand` for a value an attacker must not be able to guess.
  - `blake3` for a checksum that is not a promise to anybody.

  Protocol logic is still always hand-rolled, which is the part of ADR-001 that matters most.
- **Why `rand` rather than a RustCrypto generator:** the values it makes are identifiers and ports
  rather than keys. `rand` takes its bytes from the operating system for exactly this use. A wrapper
  of our own over `getrandom` is code with no reader.
- **Why `blake3` rather than SHA-256:** a backup reaches several gigabytes. The hash is there to
  catch a truncated or swapped file rather than to resist a forger. The archive's secrets are
  encrypted separately, with RustCrypto. SHA-256 stays where a hash is a promise to somebody else: a
  configuration generation and a token.
- **Consequences:**
  - A new dependency that is neither protocol logic nor one of these needs an ADR of its own. That
    is the rule this entry exists to restate rather than to weaken.
  - The two crates keep the comment in `Cargo.toml` that says what each is for, because a reader
    meets the manifest before the decisions.

## ADR-038: Serve-stale is on by default, and a failure entry is its recheck timer

Decided 2026-09-26, with the design of `06-advanced-cache/01-serve-stale.md`.

- **Context:** RFC 8767 lets a resolver answer from an expired entry where every upstream fails.
  It is the standards-track update to what a time to live means, and the reference server ships it on. The
  cache already holds an expired entry until it is pushed out, so the data is there. The setting
  `minimum_ttl` defaults to zero, because holding an answer longer than its owner asked is the
  resolver overruling the zone. Serve-stale overrules the zone only where the zone cannot answer,
  so it is not that kind of deviation. RFC 8767 section 5 also asks for a failure recheck timer. That is a
  time after a failed refresh in which stale data answers at once, with no new attempt.
- **Decision:**
  1. Serve-stale is on by default, with a stale window of three days. `stale_ttl = 0` turns it off.
  2. A failed refresh with stale data behind it writes a failure entry that lives
     `stale_reset_ttl`, 30 seconds by default. That entry is the recheck timer. It is shared by
     every client that asks the name.
    3. A costly failure, the kind phase 05 does not cache, is one of two kinds. `Cost::Question` is
     a walk that spent a budget or its deadline on this question. `Cost::Machine` is this server's
     own limit: a socket budget spent, or a forward whose deadline passed before any attempt. With
     stale data behind it, only the question kind writes the shared entry. The machine kind stays
     scoped to the client's prefix. An ordinary network failure keeps its own rule. So does a query
     refused before any resolution starts, such as one past a rate limit or the cap.
- **Consequences:**
  - A walk failure that phase 05 did not cache becomes a shared entry of 30 seconds where stale
    data is behind it. A name that recovers answers fresh up to 30 seconds late.
  - A failure of this server's own never makes every client wait out a timer.
  - A failure entry stops overwriting the expired answer under the same type, which destroyed the
    stale data before. It moves to a list of its own on the name.

## ADR-039: Background resolution spends at most the first half of any budget

Decided 2026-09-26, with the design of `06-advanced-cache/02-prefetch.md`.

- **Context:** A prefetch refreshes an entry before it expires, and nobody waits on its answer.
  Phase 05 bounds resolutions three ways: the per-client limits of `07-rate-limiting.md`, and the
  global cap `max_concurrent_resolutions` of `09-outbound-network.md`. A refresh that takes the
  last place under any of them refuses a query that a client waits on. It does that to save a query
  that no client has sent yet.
- **Decision:** background work starts only where the budget it charges is under half of its size.
  The rule covers three budgets. A hit prefetch charges the per-client resolution limits of the client
  whose hit found the entry. Auto-prefetch has a budget of its own. And every prefetch counts
  against `max_concurrent_resolutions`. Past
  the half, a prefetch is skipped rather than queued, and the entry expires as it did before prefetch.
- **Consequences:**
  - A refresh that nobody waits on never refuses a query that somebody waits on.
  - Under load, prefetch stops first. A client then sees the latency of an ordinary miss, which is
    the behavior before prefetch existed.
  - A later kind of background resolution follows the same rule, or needs an ADR of its own.

## ADR-040: A cache snapshot is keyed by the configuration that decides an answer (extends ADR-004)

Decided 2026-09-26, with the design of `06-advanced-cache/03-persistent-cache.md`.

- **Context:** ADR-004 keys the cache by a generation number. The number moves where a setting that
  decides an answer changes, and it starts again at one on every start. A snapshot written by one
  process and read by the next cannot compare generation numbers, because two processes count
  separately. Loading a snapshot under a configuration that answers differently serves answers the
  running configuration does not give.
- **Decision:** the snapshot carries `AnswerIdentity`: the canonical bytes of every setting that
  `Policy::cache_generation_after` compares. A load compares them byte for byte, not as a hash, and
  refuses the file where they differ. `AnswerIdentity::of` destructures `Settings` with no `..`, so
  a new setting fails to compile until somebody decides whether it decides an answer.
- **Consequences:**
  - A change to a setting that moves the generation also makes the next start cold. That is the same
    cost the change has on a running server.
    - `cache_generation_after` is rewritten on top of the identity, so the two read the same settings.
    The compile error is what keeps a new setting from slipping past both. One test per field of
    `AnswerIdentity` holds that each one refuses a file, and every existing test of
    `cache_generation_after` still passes.
  - The load is stricter than the live rule in one place, on purpose. Turning the rebinding check
    off moves no generation on a running server. But a server with the check on refuses a file
    written with it off, and the reverse as well. The reverse costs one cold start after a rare
    edit, which is cheaper than a rule about which direction is safe.

## ADR-041: The kernel's word on the socket also proves an operator for the cache routes (extends ADR-025)

Decided 2026-09-26, with the design of `06-advanced-cache/04-cache-api.md`.

- **Context:** ADR-025 admits the kernel's peer credential on the socket for named routes only, and
  ADR-031 and ADR-032 each extended it by name. `GET /api/cache` and `POST /api/cache/flush` are new
  routes. An operator with a shell on the machine can already do what they do. They can stop the
  server and delete the snapshot, which holds nothing of value. They can read `telemetry.sqlite`,
  which holds the same names. A credential requirement there makes an operator create an account to flush a name.
- **Decision:** the peer credential proves a caller for `GET /api/cache` and
  `POST /api/cache/flush`, and for no other route this phase adds. A browse needs `viewer`, and a
  flush needs `operator`. The rest of ADR-025 applies unchanged.
- **Consequences:**
  - A flush is not a configuration command (ADR-005). It changes no file an operator wrote, nothing
    replays or replicates it, and it is safe to repeat. The handler writes nothing: it asks the query
    path over a channel, as the refresh routes of ADR-031 do.
  - A flush acts on one node. Phase 12 owns reaching the others.
  - When a TCP listener arrives with TLS (ADR-018), this does not travel with it, for ADR-025's
    reason.

## ADR-042: DNSSEC validation is on by default in both modes, behind one switch

Decided 2026-09-27, with the design of `07-dnssec-validation/01-chain-of-trust.md`.

- **Context:** The exit criteria of phase 07 ask for validation on the walk, on forwarders and on
  conditional forwarders. Many home routers strip signatures or refuse EDNS. A validator that breaks
  every signed name there needs a way off in one edit. ADR-009 made forwarding the recommended mode
  until this phase.
- **Decision:** `dnssec_validation` in `server.toml`, true by default. False gives the behavior of
  phase 06 exactly: the client's DO and CD bits go upstream, and a query with either bit goes past
  the cache. A check at start and at each reload asks each forwarding route for a signed name. The
  health endpoint reports an upstream that strips signatures. The server never turns validation
  off by itself. `resolution = "forward"` stays the default. Making the walk the default needs its
  own ADR, after the differential run against Unbound.
- **Consequences:**
  - The setting moves the cache generation and joins `AnswerIdentity` (ADR-040).
  - An upstream that strips signatures makes every signed name SERVFAIL. The health endpoint and
    `manual/troubleshooting.md` name that cause, and the switch is the way out.

## ADR-043: Every query the server sends asks for signatures and for unvalidated data (supersedes part of `02-forwarder-and-cache/01-upstream-client.md`)

**Superseded in part by ADR-338**: the DNS client sends the DO and CD bits that the person
asks for. This ADR still holds for every query of a resolution, whose reply feeds the cache.

Decided 2026-09-27, with the design of `07-dnssec-validation/01-chain-of-trust.md`.

- **Context:** Phase 02 copied the client's DO and CD bits upstream, and a query with either bit
  skipped the cache, because the upstream gave each combination another answer. RFC 4035 section
  3.2.1 says a validating resolver MUST set DO. RFC 6840 section 5.9 recommends CD on every upstream
  query, so the upstream's own validation cannot hide the data this server judges.
- **Decision:** with validation on, every outgoing query carries DO and CD and leaves AD clear,
  whether a client or the chain of trust asked it. The client's DO, CD and AD travel to the response
  writer as `Asked`, and shape the response alone. The EDNS fallback never runs, and a refusal of
  EDNS counts as a failed attempt.
- **Consequences:**
  - One single flight and one cache entry serve all four combinations of DO and CD. The bypass of
    phase 02 ends, and the planned `fetched_with_do` flag is not needed.
  - A forged FORMERR cannot downgrade a signed name to a query without EDNS.
  - A zone whose every server refuses EDNS stops resolving, which is the position of DNS Flag Day
    2019.

## ADR-044: Validation is one machine with no IO and two drivers, and a chain question follows the route of the zone that holds its answer

Decided 2026-09-27, with the design of `07-dnssec-validation/01-chain-of-trust.md`.

- **Context:** The chain of trust needs DS and DNSKEY answers. The walk asks the zone's own servers,
  and a forwarder asks its upstreams. A `[[forward]]` answers for the names below its suffix, and the
  public tree answers for the cut above it. With a split horizon, one route can prove something about
  a zone that is not true on another route.
- **Decision:** `resolver::Chase` judges one answer and asks for the DS, DNSKEY and SOA questions it
  needs, with no IO. The walk and `Forwarder::forward` drive it. `Policy::chain_route` routes a DS
  question by the name one label above its owner, and every other chain question by its owner. Each
  route keeps its own `Chain` store of proved links, and every store is rebuilt where the cache
  generation moves. One chase asks 24 chain questions at most. A signer must not sit above a cut the
  stores already know.
- **Consequences:**
  - Every rule is testable with hand-written messages, as the reader of `step.rs` is.
  - The transports of phase 08 get validation with no new code.
  - `Trust::chains` is a closure rather than a trait (ADR-006).

## ADR-045: A signature lives in its record set, and a Bogus answer is a failure entry that holds the whole answer

Decided 2026-09-27, with the design of `07-dnssec-validation/01-chain-of-trust.md`.

- **Context:** RFC 4035 section 4.5 caches an answer with its DNSSEC records as one entry. Sections
  4.7 and 3.2.2 keep a bad cache whose data goes to a client with CD set alone. RFC 9520 section 3.4
  asks for a validation failure to be cached. Serve-stale must not serve Bogus data, or a Secure set
  past its signatures (`06-advanced-cache/01-serve-stale.md`).
- **Decision:**
  - The RRSIG records of a set live inside `RecordSet`, in a private box.
  - A write takes `Kept`, which cannot hold Bogus, and a Secure set with no signature is refused. The
    one exception is a CNAME made from a DNAME.
  - A Bogus answer is `Value::Bogus(Box<BadAnswer>)` in `NameEntry::failures`, at the question. It
    lives `failure_ttl`, or `stale_reset_ttl` where stale data stands behind it.
  - A Secure set's TTL is capped by the four limits of RFC 4035 section 5.3.3, after the
    `minimum_ttl` clamp. Its stale window ends at its earliest signature expiration.
  - Indeterminate is cached for 30 seconds at most. The snapshot writes neither Bogus nor
    Indeterminate.
- **Consequences:**
  - The CNAME rule of the cache needs no exception for RRSIG records.
  - A refresh that comes back Bogus serves the stale Secure answer.
  - `get_or_stale` takes the wall-clock time.
  - Each set costs 16 more bytes, and the flood test measures that.

## ADR-046: DNSSEC signatures are checked with ring, and Ed448 waits for a stable RustCrypto crate (extends ADR-037)

Decided 2026-09-27, with the design of `07-dnssec-validation/02-signature-validation.md`.

- **Context:** Phase 07 validates RSA (algorithms 5, 7, 8 and 10), ECDSA P-256 and P-384 (13 and
  14) and EdDSA (15 and 16), and computes DS digests of SHA-1, SHA-256 and SHA-384. ADR-001 and
  ADR-037 allow ring or RustCrypto. ring 0.17 is in the build already, through rustls, and it holds
  every one of these but Ed448. RustCrypto's `ed448-goldilocks` has had pre-releases alone since
  version 0.14. The IANA registry lists Ed448 as RECOMMENDED for validation, not MUST. RFC 5702
  allows 512-bit keys for algorithm 8, and ring does not check a key under 1024 bits.
- **Decision:**
  - ring checks every supported algorithm and computes every DS digest.
    `crates/resolver/src/crypto.rs` is the one file that names it.
  - An RSA key of 1024 to 4096 bits is checked. A key outside that range is `KeySize`, and a DS that
    names such a key makes the zone Bogus. That fails closed on purpose, because an Insecure zone
    takes any unsigned answer.
  - Ed448 is unsupported, so a zone signed with Ed448 alone is Insecure (RFC 4035 section 5.2).
- **Consequences:**
  - One crypto crate serves both TLS and DNSSEC.
  - An Ed448 zone answers without AD. A task waits for a stable `ed448-goldilocks` and an ADR that
    names it.
  - A zone with an RSA key under 1024 bits is SERVFAIL until a negative trust anchor covers it. The
    RFC index records the deviation from RFC 5702.

## ADR-047: SHA-1 signing algorithms are Insecure by default, and one setting validates them (RFC 9905)

Decided 2026-09-27, with the design of `07-dnssec-validation/02-signature-validation.md`.

- **Context:** RFC 9905 pulls two ways. An implementation MUST keep validation of algorithms 5 and
  7, and an operator MUST treat them as unsupported. The registry still lists them as RECOMMENDED for
  validation. Section 4 tells an operator how to keep validation where the platform dropped SHA-1. So
  code for 5 and 7 with no switch has no caller.
- **Decision:** `dnssec_sha1 = "insecure"`, the default, or `"validate"`, in `server.toml`.
  - Under `insecure`, a key of algorithm 5 or 7 is unusable, and a zone whose DS set names no other
    supported algorithm is Insecure.
  - A zone with a supported DS path keeps that path, and a set there with a SHA-1 signature alone is
    Bogus. Reading RFC 9905 per response lets an on-path attacker strip the strong signatures.
  - DS digest type 1 is outside the setting. The rule of RFC 4509 section 3, extended to SHA-384,
    drops a SHA-1 DS record where a stronger digest is present.
  - The setting joins `AnswerIdentity` and moves the cache generation.
- **Consequences:**
  - The default follows the RFC. A zone signed with SHA-1 alone answers without AD.
  - The setting is one row in `manual/configuration.md`, and a change to it makes the next start
    cold.

## ADR-048: One resolution spends at most 128 signature checks, 16 of them failed, 8 per set, and 2400 NSEC3 hash calls (KeyTrap)

Decided 2026-09-27, with the designs of `07-dnssec-validation/02-signature-validation.md` and
`03-denial-of-existence.md`.

- **Context:** KeyTrap (CVE-2023-50387) multiplies colliding key tags by many signatures into
  billions of checks, and CVE-2023-50868 does the same with NSEC3 hashing. RFC 6840 section 5.4
  recommends trying every signature before a set is Bogus. Phase 05 bounds a resolution to 64
  queries (RFC 9520 section 3).
- **Decision:**
  - `CryptoLimits { per_set: 8, calls: 128, failures: 16, hashes: 2400 }`, spent from one
    `CryptoBudget` per resolution, carried in `Walk`, and one per forwarded question. `hashes` counts
    SHA-1 calls, `iterations + 1` for each NSEC3 hash.
  - A call is reserved before it is made. A signature skipped for its type, its key, its time or its
    length costs nothing, and the check stops at the first success.
  - A spent bound makes the set `Bogus(Fault::Budget)`, cached as a failure. It carries EDE 6, with
    the limit named in the extra text, and the counter `dns_dnssec_crypto_limits_total{limit}` names
    it too. The chain keeps no key and no zone conclusion from it, so a later resolution with the
    keys cached can pass. A signature check never charges `hashes`, and a hash never charges
    `calls`.
  - The checks run on the blocking pool of tokio, until a benchmark on the Pi shows a set of one
    check under 100 µs at the 99th percentile.
- **Consequences:**
  - A set with more than 8 failing signatures before a good one is Bogus. That deviates from RFC 6840
    section 5.4, and the RFC index records it.
  - The worst case is about 64 ms of CPU on a Pi per hostile resolution. That is an estimate, and a
    benchmark task measures it.
- **Superseded in part by ADR-057:** the condition of the blocking pool and the worst case. The
  benchmark found P-384 the costly call, and not RSA at 4096 bits. The bounds stay.
- **Superseded in part by ADR-058:** the counter. A lookup in the span store spends from a budget
  that counts nothing, because the lookup is not a resolution.

## ADR-049: Aggressive use of validated NSEC and NSEC3 is on by default, in a store keyed by zone and route (RFC 8198)

Decided 2026-09-27, with the design of `07-dnssec-validation/03-denial-of-existence.md`.

- **Context:** RFC 8198 section 7 updates RFC 4035 section 4.5: a validator answers the names that
  validated NSEC, NSEC3 and wildcard records prove, until their TTL or their signatures end. About two
  thirds of root queries get NXDOMAIN, and a flood of random names costs one resolution per name. The
  answer cache is a hash map by name, so it cannot find a record that covers a name it is not stored
  under. A span answers names nobody asked about. So a span proved on the default route must not
  deny a name an operator sent to a `[[forward]]`.
- **Decision:** `aggressive_nsec` in `server.toml`, on by default, and read only where validation is
  on.
  - Only the records of a proof that holds fill `cache::Spans`, a store apart inside `Cache`. That is
    `Proven`, or `OptOut` for matches alone.
  - The store is keyed by zone apex and `Via`, the route the proof came by, and carries the cache
    generation.
  - A span lives the least of its TTL, the time left on its signature, the SOA TTL and MINIMUM, and
    10800 seconds. Each read also compares the wall clock with the signature expiration.
  - The store gets a sixteenth of `cache_bytes`, and one zone a quarter of that. A zone past its
    share is dropped whole.
  - Spans have no stale window, are not in the snapshot, and are never read at or below an active
    negative trust anchor.
- **Consequences:**
  - A flood of names inside one proved gap costs one upstream query.
  - A name a zone just added stays NXDOMAIN here for up to three hours, or the zone's SOA MINIMUM. A
    flush of the name, or `aggressive_nsec = false`, ends that.
  - A flush of a name drops the spans of every zone at or above it.
  - The answer cache gives a sixteenth of its bytes to spans while validation is on.

## ADR-050: NSEC3 past 150 iterations is Insecure (deviation from RFC 9276 section 4)

Decided 2026-09-27, with the design of `07-dnssec-validation/03-denial-of-existence.md`.

- **Context:** RFC 9276 section 3.2 allows Insecure or SERVFAIL for NSEC3 with more than zero
  iterations. It asks for the signature check before Insecure, and for EDE 27. Section 4 recommends
  one point where Insecure and SERVFAIL start together. A band that is Insecure below a higher
  SERVFAIL point leaves the zones in the band open to forgery. Unbound, the acceptance bar of this
  phase, marks more than 150 iterations Insecure by default.
- **Decision:** `MAX_ITERATIONS` is 150. Past it, the proof stops before any hash, and after the
  NSEC3's signature holds the answer is `Insecure(Unsigned::Iterations)` with EDE 27. Hashing below
  it spends from the `hashes` bound of ADR-048, and synthesis from spans gets 64 calls per lookup and
  declines past them.
- **Consequences:**
  - A zone signed with more than 150 iterations answers without AD, and it is open to a forged
    denial, as an unsigned zone is, its unsigned children included. The zone's own count chose that.
  - The RFC index row of RFC 9276 names the deviation from section 4. The first differential run
    against Unbound shows its default.

## ADR-051: A negative trust anchor is a list of its own with an end time, and an insecure forward is never one (supersedes part of `04-blocking-and-first-deploy/12-reverse-forwarding.md` and a note of `07-dnssec-validation/00-phase.md`)

Decided 2026-09-27, with the design of `07-dnssec-validation/04-trust-anchors.md`.

- **Context:** The phase file left open whether a negative trust anchor (NTA) is a `[[forward]]` with
  no destination or a list of its own. RFC 7646 asks that an NTA has a limited life, a week at most,
  and ends by itself. It also asks for a check of the name while the NTA stands, and a flush at its
  end.
  `ariadne_core::Forward` requires a destination by its type (ADR-011). A route and an NTA are two
  different matches by longest suffix. Nobody knows whether the public tree signs a suffix at the
  moment a file is read. So an end time that only the signed case needs cannot be checked there.
- **Decision:**
  - `[[negative_trust_anchor]]` in `server.toml`, with `suffix`, `until` (a TOML date and time with
    an offset), `note` (255 bytes at most) and `probe` (true by default). At most 32 entries. The
    root, a repeated suffix, and a suffix at or inside an operator's zone are refused.
  - The write path refuses an `until` in the past or more than 7 days ahead, for a new or changed
    entry alone, and never at start. An entry past its `until` does nothing.
  - The NTA task publishes the active set. At a start it publishes, then flushes the tree of the
    name. At an end or a lift it flushes, publishes, and flushes again.
  - The probe asks for the SOA of the suffix every 5 minutes, past every NTA and every insecure
    forward, and in the recursive mode it asks each known server of the zone. A lift lives in memory.
  - EDE 33 is added where the server answers, never cached. A covered query goes out with CD set.
  - `[[forward]]` with `dnssec = "insecure"` states a private zone or a split horizon for good. It is
    never an NTA and never carries EDE 33, and its `note` is not sent to a client.
- **Consequences:**
  - The configuration gains one check that reads the clock, on the write path alone.
  - An operator who wants a route and an NTA writes two entries.
  - The `dnssec` word of a forward joins its tuple in `AnswerIdentity` (extends ADR-040).
  - The Conditional Forwarder zone of phase 09 takes the same split.

## ADR-052: The root trust anchor is built in and tracked in a file of the node that no backup carries (extends ADR-040)

Decided 2026-09-27, with the design of `07-dnssec-validation/04-trust-anchors.md`.

- **Context:** KSK-2024 signs the root from 2026-10-11, and one build runs for years on a Pi. The
  30-day hold-down of RFC 5011 is wall-clock time, and NTP has no authentication. A revocation is
  permanent, and an old copy of the state can bring back a revoked key. RFC 5011 section 5 deletes a
  trust point whose every anchor is revoked.
- **Decision:**
  - `resolver::anchors::ROOT_ANCHORS` holds whole DNSKEY records, with the date ranges of RFC 9718,
    and is refreshed as `ROOT_HINTS` is.
  - `STATE_ROOT/trust-anchors.toml` is written by the anchor task alone. At start the file wins for
    every key it knows, a built-in key it does not know is added as Valid, and a key past its
    `validUntil` moves to Removed. A damaged file is renamed aside, and the server starts from the
    build. No backup carries the file, and a restore leaves it where it is.
  - The hold-down counts monotonic time, plus one refresh interval at most after a restart. A pending
    key starts again where every anchor that introduced it is revoked.
  - A revocation writes the file, then publishes the anchors, then flushes the whole cache. The
    snapshot header carries the anchors, and a load refuses a mismatch.
  - No key that matches fails closed. `Deleted`, reached by revoking the last trusted key alone, fails
    open to Indeterminate.
- **Consequences:**
  - The storage layout gains a row. A restore onto a new machine starts from that machine's built-in
    keys.
  - Each revocation costs one cold cache, and each change of anchors one cold start.
  - The hold-down takes longer on a server that restarts often or goes offline.

## ADR-053: The clock gate reads the clock and never sets it, and an untrusted clock takes validation off for the time servers alone

Decided 2026-09-27, with the design of `07-dnssec-validation/05-clock-sanity-gate.md`.

- **Context:** A Raspberry Pi with no real-time clock starts with a clock earlier than the true time,
  so every current signature reads as not yet valid (RFC 4035 section 5.3.1). The time client
  resolves its server names through this server, so strict validation keeps the clock from ever
  being set. Setting the clock needs `CAP_SYS_TIME` and trusts time with no authentication, and the
  phase file rejects that. Forgiving the signature times for every name lets a replayed old DS denial
  make a zone Insecure. Then any name in it can be forged. The kernel's sync flag is out of
  reach, because `rustix` 1.1 does not expose `adjtimex` and `unsafe_code` is denied.
- **Decision:**
  - The gate reads three facts. The floor is built into the binary: the earlier of
    `SOURCE_DATE_EPOCH` and the build machine's clock, less one day. The witness is a file that says
    a time client set the clock since boot. The third is the monotonic time since start. The floor
    wins over the witness.
  - Four verdicts, in `ariadne_core::clock::Clock`: `Wrong`, `Unconfirmed`, `Synchronized` and
    `Assumed`. The grace window only gets shorter while the server runs.
  - While the verdict is `Wrong` or `Unconfirmed`, the names in `clock_grace_names` are answered
    unvalidated, with AD clear and EDE 5. Every other name the gate stops gets SERVFAIL with EDE 14.
    Under `Unconfirmed` other names are still validated, and a failure on the times alone is
    `Indeterminate(Undecided::Clock)` rather than Bogus.
  - `clock_grace_names`, `clock_grace_minutes` and `clock_synchronized_file` are in `node.toml`, and
    none of them moves the cache generation.
- **Consequences:**
  - The deviation from RFC 4035 section 5.3.1 is held to the names of the time servers. The time
    client already trusts NTP with no authentication, so validating those names protected nothing.
  - While the clock is `Wrong`, every other name fails loudly, and each such answer lives 30 seconds.
  - A floor in the future stops validation. The earlier of two times and the margin of one day make
    that rare.
  - The unit must never be ordered after `time-sync.target`. The witness file gives way to the
    kernel's flag once `rustix` exposes `adjtimex`.

## ADR-054: An Extended DNS Error is worked out for each answer, never stored and never relayed

Decided 2026-09-27, with the design of `07-dnssec-validation/06-extended-dns-errors.md`.

- **Context:** A code says three kinds of thing: what the data is (the validation state and its
  reason, which the cache stores already), how the answer was read (stale, blocked, refused), and
  what policy was in force (the NTAs and the lists). Stored option bytes repeat the stored state, and
  a change of policy leaves them out of date. RFC 8914 section 3 lets a forwarder drop an upstream's code.
  Section 6 says a code has no authentication and MUST NOT change processing. This server asks its
  upstreams with CD set (ADR-043), so they send no codes about DNSSEC.
- **Decision:** the cache and the snapshot hold no code. Each answer works out its codes from the
  folded validation state of the answer, how it was read, and the NTAs and lists of the running
  revision with the NTAs its resolution passed. No code from an upstream or an authoritative server
  reaches a client.
- **Consequences:**
  - A cached answer and a fresh one carry the same validation code, and a change of policy reaches
    the very next answer.
  - The snapshot format does not change for this.
  - The reason a filtering upstream gives, such as code 17, stops at this server. The answer itself
    still arrives.

## ADR-055: The truncating writer gives up the extra text, then the options, before any record

Decided 2026-09-27, with the design of `07-dnssec-validation/06-extended-dns-errors.md`.

- **Context:** `write_within` reserves room for the OPT record first and never drops it, so an EDE
  option costs answer records today. A long code 33 text can make the write fail, and the client gets
  SERVFAIL. RFC 8914 section 3 says to drop EDE options before other data, and to set TC where an
  option is dropped. The NTA draft asks for text on every code 33 where one response carries more
  than one.
- **Decision:** `dns-proto` writes in three steps: the message whole, then each text cut to the
  prefix its sender marked (`with_kept`, which is the suffix for code 33 and nothing for other
  codes), then no EDE options at all. TC is set in the third step and not in the second.
  `write_within` returns `Written`, which says which step it took.
- **Consequences:**
  - An explanation never costs a record and never causes a SERVFAIL.
  - A client loses the text before it loses the code. In the rare third step, a complete answer can
    carry TC and cost the client a retry over TCP.
  - Every caller of `write_within` reads the field of `Written` it needs.

## ADR-056: A wildcard owner answers by closest-encloser matching, ahead of phase 09, because this
engine has no delegation for the hard part of the rule to meet

Decided 2026-09-29, with the design of `04-blocking-and-first-deploy/10-local-zone-lite.md`. This
reverses the wildcard refusal that file recorded at the start of phase 04.

- **Context:** That file refused a `*` owner on purpose rather than for time. RFC 4592 has three
  rules an implementation must get right together, or an operator's wildcard misleads them: it does
  not match a name that already exists, it does not match across a delegation, and it changes NODATA
  against NXDOMAIN. Getting the first and third right while skipping the second is the half wildcard
  the phase 04 file warned against. This engine refuses every NS record below the apex, so it holds
  no delegation to begin with. The second rule has nothing to apply to here, so the risk the phase 04
  design note raised does not exist in this engine.
- **Decision:**
  - The master file reader accepts an owner name whose first label is `*`, the same as any other
    label. It still refuses one anywhere else in a name, because only the leftmost label carries the
    rule.
  - `Zone::look_up` tries an exact match first, as before. `Zone::wildcard_look_up` runs only after
    that name and every empty non-terminal above it miss.
  - `wildcard_look_up` walks the query name's ancestors by key bytes, not by `Name::parent`. A
    `Name` walk borrows from its own last step, and that is the problem this avoids. The first
    ancestor found in `names` or `empty` is the closest encloser. A `*` label prepended to that
    encloser's key is the one wildcard this query can match.
  - A match synthesizes `Found::Made` or the new `Found::MadeAlias`, with the record's owner
    rewritten to the name that was asked for. No match answers `Found::Missing`, the ordinary
    NXDOMAIN a name with no wildcard above it already got.
  - `Found::MadeAlias(Record<'static>)` exists because `Found::Alias` borrows a record under its own
    name, and a synthesized CNAME is a record under a name the zone never wrote.
- **Consequences:**
  - RFC 4592's delegation rule is untested here, because nothing in this engine can build the zone
    that exercise needs. Phase 09 owns that zone shape, and its own feature file inherits the
    algorithm this ADR describes rather than writing a new one.
  - A zone with a wildcard answers a name three or more labels below it, as long as nothing between
    the wildcard and that name is a real node of its own. A closer empty non-terminal still wins over
    a wildcard higher up. That is the subtle case RFC 4592 warns about, and a fuzz target alone
    cannot prove it.
  - `crates/zone/fuzz/fuzz_targets/zone_read.rs` no longer asserts NXDOMAIN for an absent name once
    the fuzzed file holds any wildcard owner, because a wildcard can make that assertion false on
    input the fuzzer is free to generate. The zone crate's own unit tests hold the wildcard rule
    itself to RFC 4592, which a generic fuzz assertion cannot.

## ADR-057: The signature checks stay on the blocking pool, because P-384 is the costly call (supersedes part of ADR-048)

Decided 2026-09-30, with the `signature` benchmark of
`07-dnssec-validation/02-signature-validation.md`. This supersedes the condition and the worst case
of ADR-048. Its bounds stay.

- **Context:** ADR-048 put the checks on the blocking pool of tokio until a benchmark on the Pi
  showed one set under 100 µs at the 99th percentile. It estimated the worst case at 64 ms of CPU on
  a Pi, from RSA at 4096 bits. The benchmark ran on the development machine, an Apple M5 Pro, with
  ring 0.17.14. One P-384 check costs 352 µs there, and a failed one costs the same. RSA at 4096 bits
  costs 41 µs with the exponent 65537, and 121 µs with 2^33 - 1, the largest exponent the check
  accepts. Eight failed P-384 calls, the most one set can spend, cost 2.8 ms. The benchmark makes
  them with nine signatures over one key. That costs a little more than many keys of one tag, which
  make their eight calls on one signed data.
- **Decision:**
  - The checks stay on the blocking pool. A check runs deep inside `Chase::next`, which is
    synchronous, so a step cannot send one costly set to the pool and keep the cheap ones. A step
    on the worker carries every set it meets. P-384, and RSA at 4096 bits with a large exponent, are
    over the threshold on a fast machine.
  - The worst case comes from the benchmark, and not from an estimate: `spent/ecdsap384sha384` for
    one set, and 128 times one P-384 call for a resolution.
  - The question opens again where every algorithm and key the check accepts costs under 100 µs at
    the 99th percentile on the Pi. A 99th percentile needs a measurement other than the mean
    criterion gives.
- **Consequences:**
  - The worst case is about 45 ms of CPU per hostile resolution on the development machine, and more
    on a Pi. The Pi number is still open, and a task of that file measures it.
  - Every step pays the handoff, about 6.7 µs on the development machine. That is a third to a half
    of a step that checks one RSA set at 2048 bits.

## ADR-058: A lookup in the span store counts no bound it reaches (supersedes part of ADR-048)

Decided 2026-09-30, with the NSEC3 synthesis of `07-dnssec-validation/03-denial-of-existence.md`.
This supersedes the counter clause of ADR-048. Its bounds stay.

- **Context:** ADR-048 counts each bound reached in `dns_dnssec_crypto_limits_total{limit}`. ADR-050
  gives a lookup in the span store 64 hash calls. A zone of 150 iterations spends 151 calls on one
  hash, so each lookup in that zone reaches the bound. The lookup then declines, and the query
  resolves with the budget of a resolution. A count per lookup tells the operator of an attack that
  is not there.
- **Decision:**
  - `CryptoBudget::uncounted` makes a budget that stops at its bounds and counts nothing. The lookup
    in the span store uses it.
  - Every other budget counts as ADR-048 says. `CryptoBudget::new` counts. Only a budget that its
    code makes with `uncounted` counts nothing.
- **Consequences:**
  - `dns_dnssec_crypto_limits_total` counts resolutions and forwarded questions only. Where a
    resolution that follows a declined lookup reaches a bound, the counter counts it.
  - No metric shows a lookup that reaches its bound. The query then resolves, and the metrics of a
    resolution show it.

## ADR-059: A TLS certificate and its key are files that the operator names in `node.toml` (supersedes part of ADR-012)

Decided 2026-09-30, with `08-encrypted-transports/01-dot.md`. For one kind of secret, this
supersedes two clauses of ADR-012 rule 5: the location under the state root and the mode 0600.
The rest of rule 5 stands, so no secret is ever in a TOML file.

- **Context:** ADR-012 rule 5 keeps secrets out of TOML, and puts each secret in `auth.sqlite` or
  in a mode-0600 file under the state root. A homelab already has a certificate before DoT starts,
  most often from certbot under `/etc/letsencrypt/live/`. certbot renews those files in place. A
  copy under the state root goes stale at the first renewal. Only a renewal hook keeps it fresh.
- **Decision:**
  - `node.toml` names two paths: `tls_certificate_file` and `tls_private_key_file`. A path is not a
    secret, so it is configuration.
  - The server reads both files in place, every hour and at each revision. It never copies the key
    into its own roots.
  - The server checks each file through the descriptor that it opened, so a swap after the check
    changes nothing. The target of a symbolic link must be a regular file. Its owner must be root
    or the service account.
  - The key file must have no bit for other users and no group write bit. The certificate file
    must have no group or other write bit. Group read of the key is allowed, because certbot
    setups often grant a group. A write bit is refused, because whoever can write the key can
    replace the certificate at the next reload.
  - A certificate that ACME issues (feature 06) is state, and it lives under `pki/acme/` as the
    storage layout says. This ADR covers only the files that the operator supplies.
- **Consequences:**
  - `05-storage-layout.md` lists both files, with their owner, mode and backup rule.
  - A backup of the server does not carry the key. A restore on a new machine needs the
    operator's files at the same paths, or the TLS listeners refuse the revision.
  - The key file is outside the roots that the server owns, so the server cannot fix its mode. It
    can only refuse it.
  - Two nodes of a cluster each name their own files, because `node.toml` is per node.

## ADR-060: An encrypted listener reads its own recursion list, `encrypted_allow_recursion`

Decided 2026-09-30, with `08-encrypted-transports/01-dot.md`.

- **Context:** The phase 08 exit criterion is a phone that uses the server from outside the LAN.
  Its address is not known in advance, so `allow_recursion` has to name everybody for the phone to
  work. On a plain listener that turns the server into an open UDP resolver, which attackers use
  to reflect traffic at a forged source. A query over TLS, HTTPS or QUIC comes after a handshake,
  and the handshake proves that the client owns its source address.
- **Decision:**
  - `encrypted_allow_recursion` in `node.toml` replaces `allow_recursion` for a query that arrives
    over an encrypted transport. Its default is the same as the default of `allow_recursion`:
    loopback and the private ranges.
  - Every other rule of the recursion access list stays the same. The local zones answer every
    client, as before.
  - The TLS server name (SNI) is not a client key. Any client can send any name, and ADR-033
    trusts a claim only from a trusted sender. So the list knows a client by its address alone.
- **Consequences:**
  - An operator can open the encrypted listeners to everybody and keep the plain listeners closed.
    A port 53 forward on the router by mistake then does not make an open resolver.
  - An open encrypted listener gives a stranger the resolver, the blocking decisions and the
    local zones. The rate limits bound the cost. The manual says this next to the setting.
  - An encrypted transport that a later feature adds reads this list. DoH behind a
    reverse proxy (feature 02) and PROXY protocol (feature 07) decide in their own files which
    list a forwarded client gets.

## ADR-061: The expiry date of a TLS certificate comes from `x509-parser` (extends ADR-001)

Decided 2026-10-01, with the health task of `08-encrypted-transports/01-dot.md`.

- **Context:** The health report names a certificate that expires inside 14 days, and a gauge
  carries the time it expires. That time is the `notAfter` field of the leaf, inside its DER.
  rustls and webpki read the field when they verify a chain, and neither one gives it to a
  caller. The design says the server parses no DER itself, because a hand-written walk of X.509
  is a parser of untrusted input that buys no learning in DNS. Three readers were weighed:
  `x509-parser`, the RustCrypto `x509-cert`, and a short DER walk of the server's own.
- **Decision:**
  - `ariadne` depends on `x509-parser` with no features. It reads the validity of the leaf, and
    it verifies nothing. rustls stays the only code that judges a certificate.
  - The binary reads the field in `certificates.rs`, next to the other checks of the files. A leaf
    that `x509-parser` cannot read is refused, as a leaf that rustls cannot read is.
- **Consequences:**
  - The build gains no new crate. rcgen, a development dependency since the blocklist fetch,
    already brings `x509-parser` and its `nom` and `asn1-rs` into the lock. They now reach the
    server binary as well.
  - `x509-cert` matched the wording of ADR-001 more closely, but it added four crates for one
    field. The DER walk contradicted the rule that the server parses no DER itself.
  - Feature 06 reads the expiry of an ACME certificate through the same function.

## ADR-062: The container image carries `CAP_NET_BIND_SERVICE` on its binary (supersedes part of ADR-035)

Decided 2026-10-01, when the packaging workflow failed its port 53 step. This replaces the clause
of ADR-035 point 2 that says a container gets the capability from `--cap-add=NET_BIND_SERVICE`.
The rest of ADR-035 stands: the binary never runs as root and never drops privileges.

- **Context:** The image runs as uid 65532. Docker gives an added capability to root alone and
  never sets an ambient one, so a non-root process gets no capability from `--cap-add`. On a
  network namespace of its own, Docker lowers the unprivileged port floor to 0, so that case hid
  the problem. On host networking, which the manual recommends, the host's floor of 1024 applies.
  The bind of port 53 then failed with `Permission denied`, and the workflow step that tests it had
  never passed. Three ways were weighed: a file capability on the binary, root inside the
  container with one capability, and no port 53 in a container.
- **Decision:**
  - The build stage runs `setcap cap_net_bind_service=+ep` on the binary. A file capability is
    raised at exec, as long as the container's bounding set holds it. Docker's default set does.
  - The image stays uid 65532. The manual and the compose file keep `--cap-add NET_BIND_SERVICE`,
    which keeps the capability in the bounding set where a setup drops the rest.
  - The packaging workflow holds that a container with `--cap-drop ALL` refuses to start the
    binary, and that one with the capability added back starts it.
- **Consequences:**
  - A container with no capability in its bounding set cannot start the binary. Linux refuses the
    exec of a file whose capability it cannot grant. The manual says so beside the docker command.
  - The binary holds the capability whatever port `listen` names. The capability is the right to
    bind a low port and nothing else, so a binary on port 5300 gains nothing it uses.
  - A file capability starts the binary in the secure mode of glibc. The loader then ignores
    `LD_PRELOAD` and strips a fixed list of variables, among them `TMPDIR` and the resolver's
    `RES_OPTIONS` and `LOCALDOMAIN`. The server reads none of them. `RUST_LOG` is not on that list,
    so the log level still follows it.
  - Root inside the container was rejected because it breaks the promise of ADR-035 point 1.
    Dropping port 53 from containers was rejected because host networking is the deployment the
    manual tells an operator to use.
- **Superseded in part by ADR-083:** the log level follows `TADORU_LOG`, and the server reads no
  `RUST_LOG`. Secure mode strips neither name.

## ADR-063: The project is named Tadoru

Decided 2026-10-03, before the first release and with no install outside the maintainer's own.

- **Context:** The project started as Ariadne. The name is common across software projects,
  libraries and developer tools, and its link to DNS needs the story of the thread in the
  labyrinth to explain it. A name is cheapest to change before a release, a crate on crates.io, or
  an operator who has paths and a unit file under it.
- **Decision:**
  - The project, the binary, the crates and every path, unit, image and variable that carried
    `ariadne` now carry `tadoru`. `ariadne-core` is `tadoru-core`, `/etc/ariadne` is `/etc/tadoru`,
    and `ARIADNE_` variables are `TADORU_`.
  - The GitHub repository is `bitcldr/tadoru`. GitHub redirects the old URL.
  - The git history stays as it is. Commits before the rename say Ariadne.
  - The ADRs before this one keep the names they were written with, because this log is only
    appended to. `ariadne_core` there is `tadoru_core` now, and the `ariadne` command is
    `tadoru`.
- **Consequences:**
  - 辿る (tadoru) is Japanese for following a path, step by step along a chain. That is what
    recursive resolution does: from the root, to the top-level domain, to the authoritative server,
    to the answer. The name says what the software does.
  - `tadoru` is free on crates.io, and short for a command line: `tadoru reload`, `tadoru cache`.
  - Nobody ran a build under the old name but the maintainer, so no migration of paths or units
    ships. A machine that ran Ariadne moves its files by hand.
- **Superseded in part by ADR-347:** the sentence that names the GitHub repository. The public
  repository of the project is `TadoruDNS/tadoru`, and `bitcldr/tadoru` redirects to it. The
  sentence on the redirect of the old URL of Ariadne is outside ADR-347, which did not check it
  again.
- **Superseded in part by ADR-357:** the repository carries `bitcldr/tadoru` again, which is the
  name of ADR-063. ADR-357 holds `TadoruDNS/tadoru` as an old name of the project.

## ADR-064: quinn pads every datagram of a DoQ connection (extends ADR-001)

Decided 2026-10-04, with the padding task of `08-encrypted-transports/05-padding.md`.

- **Context:** The server pads an answer with the EDNS padding option (RFC 7830). An answer to a
  query with no OPT record cannot carry that option, because RFC 6891 section 7 forbids an OPT
  record in it. On DoQ that is a gap against RFC 9250 section 5.4, which asks for padding on every
  answer. The design left the gap open until quinn had a padding control. quinn 0.11 has one:
  `TransportConfig::pad_to_mtu`. It pads each datagram that carries a 1-RTT packet to the current
  maximum UDP payload, and it exempts loss probes. It has no control per stream or per answer.
  Three ways were weighed: the option on every DoQ connection, the gap left open, and a close of
  the connection for a query with no OPT record.
- **Decision:**
  - The DoQ endpoint sets `pad_to_mtu`. `Protocol::pads_datagrams` says so, and
    `quic::server_config` reads it.
  - The HTTP/3 endpoint does not set it. RFC 8484 does not ask for padding of every answer, so
    DoH pads with the EDNS option alone, on HTTP/2 and on HTTP/3, as DoT does.
  - The EDNS padding option stays on every DoQ answer to a query with an OPT record. One
    mechanism, in `dns-proto`, pads the message on all three transports, and the datagram padding
    adds to it on DoQ.
- **Consequences:**
  - Every datagram that the DoQ endpoint sends after the handshake grows to about 1200 octets, or
    to the size that path MTU discovery finds. An ACK alone grows too. A homelab pays some
    kilobytes per connection for it.
  - The DoQ answer to a query with no OPT record is padded, so RFC 9250 section 5.4 holds for
    every answer.
  - The padded datagrams fill the congestion window sooner. Under a flood, quinn holds a
    CONNECTION_CLOSE behind that window until its close timer ends. The client then gets a
    stateless reset in place of `DOQ_PROTOCOL_ERROR` or `DOQ_EXCESSIVE_LOAD`. A test showed it
    for a stream past 65537 octets. The connection still ends, and only the code is lost.
  - Leaving the gap open was rejected, because the control exists. Closing the connection for a
    query with no OPT record was rejected, because RFC 9250 allows such a query, and a client
    that sends it gets no answer.

## ADR-065: The certificate report of discovery asks `rustls-webpki` (extends ADR-061)

Decided 2026-10-05, with the certificate task of
`08-encrypted-transports/08-discovery-of-designated-resolvers.md`.

- **Context:** Discovery tells a client to move to the encrypted listeners. The health report then
  says whether the certificate holds `tls_server_name`, and whether it holds each plain address,
  because a client that found the server by its address checks the address (RFC 9462 section
  4.2). ADR-061 keeps rustls as the only code that judges a certificate, and `x509-parser` reads
  one field. A name check by hand needs the wildcard rules of RFC 6125 and the IP address rules of
  RFC 5280, and it can disagree with the check that a client makes.
- **Decision:**
  - The binary depends on `rustls-webpki`, as `webpki`, with the `alloc` feature and no crypto.
    `EndEntityCert::verify_is_valid_for_subject_name` answers each name and each address.
  - It is the verifier that rustls itself runs, at the version that rustls locks. So the report
    and a rustls client judge a name the same way.
  - The report is never a refusal. A certificate that holds the address and not the name is
    correct for discovery by address.
- **Consequences:**
  - The build gains no new crate. rustls already brings `rustls-webpki` into the lock.
  - The report checks names alone. It does not check the chain or the dates, which the load of
    the files and the expiry gauge already cover.

## ADR-066: The text form of record data lives in `dns-proto`, and the generic form of a known type obeys that type

Decided 2026-10-05, with the design of `09-authoritative-zones/02-record-catalog.md`.

- **Context:** Phase 04 read the data of seven record types inside `zone/src/master.rs`. Phase 09
  holds about twenty types, and writes them back as text for an export and for the checkpoint of a
  journal. `dns-proto` already reads a name written as text (`Name::from_text`) and holds the wire
  codec of every type. A text reader in `zone` and a wire codec in `dns-proto` are two places that
  must agree about one layout. RFC 3597 section 5 also lets a file write any type in the generic
  form `\# <length> <hex>`, the known types included.
- **Decision:**
  - Each type that has a text form gets a pair of functions in `dns-proto`, beside its wire codec:
    one reads the words of the data, and one writes them. A test per type holds the two to a round
    trip through the wire form.
  - The master file syntax stays in `zone`: the words, `$ORIGIN`, `$TTL`, `$INCLUDE`, the
    parentheses, the comments and the owner rules. `zone` hands `dns-proto` the words of the data
    and the origin.
  - A known type written in the generic form is decoded by the wire codec of that type, and the zone
    holds it to the same rules as the text form. A `TYPE5` record is a CNAME. A `TYPE2` record below
    the apex is a cut.
  - A type that `dns-proto` does not know is held as opaque data, from the generic form alone.
  - A primary zone refuses the meta types, OPT, and the DNSSEC types that a signer makes: RRSIG,
    NSEC, NSEC3, NSEC3PARAM and DNSKEY. It refuses them in both forms. Phase 11 makes them, in a
    generated file beside the source. DS is accepted at a cut, because it is the data of the parent.
- **Consequences:**
  - The text reader of `zone` loses the per-type code that phase 04 put in it.
  - `dns-proto` gains text, which is still no IO, no async and no panic on input.
  - A record that a generic tool wrote in the generic form cannot step around a rule of its type.

## ADR-067: A cut answers a referral to a client that asks for no recursion, and a client that has recursion gets the answer (supersedes part of `04-blocking-and-first-deploy/12-reverse-forwarding.md`)

Decided 2026-10-05, with the design of `09-authoritative-zones/01-zone-lookup.md`.

- **Context:** A zone of phase 09 can hold an NS set below its apex, which is a cut. The first plan
  resolved a name below a cut for a client that has recursion and sets RD, from the servers of the
  cut. Review found three faults. A public authoritative server then answers one question two ways,
  according to who asks. The forward mode has no way to start a walk from an NS set. And the plan
  guessed a resolver route from authoritative data that the operator wrote for the parent side
  alone. The second plan gave a referral to every client. A later review found that it breaks RFC
  1034 section 4.3.1: a client that asks for recursion, where recursion is offered, gets an answer, a
  name error or a temporary error, never a referral. A stub resolver reads a referral as NODATA, so
  the laptops of a house could not open `www.example.com CNAME www.cdn.example.com` below a
  delegated `cdn`. `12-reverse-forwarding.md` refused a `[[forward]]` for a name inside an
  operator's zone, because no delegation existed to make sense of one.
- **Decision:**
  - A question at or below a cut from a client without recursion, or with RD clear, gets a referral.
    A DS question at the cut is the exception, and the parent answers it.
  - A client that has recursion and sets RD gets the answer, through the route that a name of no
    zone takes: a `[[forward]]` or a stub zone (`09-authoritative-zones/07-zone-types.md`) that covers
    the name, at, below or above the cut, and otherwise the forwarders or the walk from the root.
    That is what BIND does, and it is what a public delegation is for.
  - The ordinary route cannot see a private delegation, so a cut to a server inside the network needs
    a `[[forward]]` or a stub. The manual says so.
  - A `[[forward]]` inside an operator's zone is refused unless its suffix is at or below a cut of
    that zone. A forward at a name that the zone holds as data stays refused, for the reason that
    file gave.
- **Consequences:**
  - A client without recursion gets the authoritative answer of the data alone, the referral. A
    client with recursion gets resolution, as RFC 1034 section 4.3.1 asks. The two differ by design,
    the way RD and RA always make them differ.
  - `12-reverse-forwarding.md` keeps its order of four classes. Its refusal of a nested forward
    narrows to names that are not below a cut.

## ADR-068: ANAME is a zone-only record, flattened by a task of its own, and never sent or transferred

Decided 2026-10-05, with the design of `09-authoritative-zones/03-aname.md`.

- **Context:** ANAME puts the addresses of another name at a name that cannot hold a CNAME, such as
  the apex. No RFC defines it, and no IANA number belongs to it. The first plan resolved the target
  while a client waited, for any client. Review found three faults. A public query then starts an
  outbound lookup. Two clients with different rights can see two answers. The zone engine answers
  from compiled snapshots, and a lookup in flight does not fit them.
- **Decision:**
  - ANAME is a record type of the master file alone. It has no number on the wire, so no question
    asks for it and no answer carries it.
  - A task of the server resolves each ANAME target on its own timer, as the server rather than as a
    client. It hands the result to the query path as a flattened address set per owner. A query
    reads the last good set and never starts a lookup.
  - Several ANAME records at one name are one set: the union of the targets, without duplicates,
    with one lifetime.
  - A set older than its limit is dropped, and the owner answers SERVFAIL for A and AAAA until a
    lookup succeeds again. The start of the server answers SERVFAIL until the first lookup ends.
  - Phase 10 refuses to transfer a zone that holds an ANAME, and phase 11 refuses to sign one,
    until each phase designs how a flattened set changes a serial or a signature.
- **Consequences:**
  - A query costs a map read, the same as any zone answer.
  - The answer is the same for every client at one moment.
  - A zone with an ANAME is a zone of this server alone. The manual says so.

## ADR-069: A disabled record is a record written as a comment, and the aging time is a comment beside a record

Decided 2026-10-05, with the design of `09-authoritative-zones/05-dynamic-updates.md` and
`09-authoritative-zones/07-zone-types.md`.

- **Context:** An operator turns a record off without deleting it, and a record that a dynamic update
  added carries the time of its last refresh, so that aging can remove it. Both facts belong to one
  record. The master file is the source of truth of a zone (ADR-012). A sidecar file must commit with
  the master file under one marker (ADR-022). It also has to name a record by its text. Review asked for a parsed extension rather than a free comment, and for a disabled
  record that cannot satisfy a rule of the zone.
- **Decision:**
  - A disabled record is a whole record written after the comment mark `;off ` on a line of its
    own, such as `;off www IN A 192.0.2.1`. The reader reads the text after the mark as a record and
    keeps it in a list beside the zone. The line after it names its owner, because a tool that
    reads the mark as a comment would give that line the owner of the line above. A disabled record does not exist for the lookup. It makes no
    empty non-terminal, it does not satisfy the apex NS rule, and it is no cut and no wildcard.
  - The refresh time is the comment `;refreshed=<RFC 3339 time>` after the last word of a record,
    on the line where the record ends.
  - Both marks are exact text at the start of a comment. Any other comment is a comment.
- **Consequences:**
  - A tool that knows nothing about the marks reads a disabled record as a comment, so the record
    stays off. A tool that drops the time leaves a record that never ages. Both failures are safe.
  - The marks are the only extension of the file format, and `manual/zones.md` names them.
- **Superseded in part by ADR-334:** the decision bullet "Both marks are exact text at the start of
  a comment. Any other comment is a comment", and the last consequence. A comment on the line of a
  record is the comment of the record, and `;expires=` is a third mark in a zone with
  `record_expiry`.

## ADR-070: The journal of a zone is the store of its dynamic changes, and a change makes no generation (supersedes part of `03-config-store-and-api/03-generations.md` and `04-command-write-path.md`)

Decided 2026-10-05, with the design of `09-authoritative-zones/05-dynamic-updates.md` and
`09-authoritative-zones/06-freeze-thaw.md`.

- **Context:** Phase 03 planned `Payload::ZoneUpdate` as a command that makes a revision, and a
  generation that records the mark of each journal. A generation stages the whole file set, and
  updates can arrive every few seconds from DHCP. A revision per update also pushes the ten kept
  generations out within a minute. Phase 03 also planned a rollback that truncates a journal to a
  mark, which destroys transactions that a later generation still needs. Review found both.
- **Decision:**
  - `STATE_ROOT/zones/<zone-id>/updates.jnl` is the store of the dynamic changes of one zone. Its
    commit marker is its last whole transaction, after `fsync`. An update, a record change through
    the API and a challenge record of ACME each append one transaction. They are commands of the
    ordered log (ADR-005), with the id of the command in the transaction, and they make no
    generation.
  - A transaction holds a sequence number, the SOA serial before and after, the records removed,
    the records added, the time, and a checksum. A start reads the journal and drops a tail that
    never finished: a short last frame that no outcome and no generation names. Any other bad frame
    is damage, and the zone stops (`09-authoritative-zones/05-dynamic-updates.md`).
  - A generation records two marks per zone: the base, which is the transaction that its
    `records.zone` already holds, and the head, which is the last transaction at the moment the
    generation was made. A checkpoint is a generation whose `records.zone` holds the zone at the head, so its
    base and its head are the same.
  - A rollback commits as a generation. Where the zone stays one file with the same apex, a
    transaction holds the difference between the zone now and the zone at the head of the generation
    it restores. Where the zone is written out, or restored from the files of that generation, a base
    transaction marks the file. The journal is never truncated by a rollback.
  - A transaction is dropped only where no kept generation needs it: its sequence number is at or
    below the base of every kept generation.
  - Freeze and thaw are transactions of the journal that change no record
    (`09-authoritative-zones/06-freeze-thaw.md`).
- **Consequences:**
  - An update makes no generation. A checkpoint does, after 1,000 transactions or 4 MiB of them, so
    the ten kept generations stay mostly configuration changes.
  - A rollback reaches as far back as the kept generations, for zones as for files.
  - `Payload::ZoneUpdate` becomes a command that writes the journal, not a file.

## ADR-071: An update policy by address is a policy of a trusted network, and it accepts updates over a connection, and over UDP where a rule says so

Decided 2026-10-05, with the design of `09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** RFC 2136 lets anybody send an update. TSIG arrives in phase 10, and a DHCP server of
  the home network needs updates before that. A source address proves nothing over UDP, because a
  sender can forge it. Over TCP the handshake proves that a reply reached the address. That is
  still not the identity of the sender: any program on that machine, or behind that NAT, can send.
- **Decision:**
  - Updates are refused until `zone.toml` names a policy.
  - A policy by address names networks, and under them the names and the types they can change. It
    covers every name and type that the update section touches, deletions included.
  - Such a policy accepts an update over TCP, DoT or DoQ. Over UDP it accepts one only where the
    rule says `udp = true`.
  - A policy by address never changes the SOA record or the NS set at the apex.
  - The manual calls this policy what it is: trust in a network, not proof of a sender.
- **Consequences:**
  - `nsupdate -v` works, and a plain `nsupdate` works where an operator allowed UDP on purpose.
  - Policies by key name follow TSIG in phase 10.
- **Superseded in part by ADR-082:** the first point of the decision. Updates from clients are
  refused until `zone.toml` names a policy. A record that the server writes for ACME is a command of
  its own kind, which no update policy reads.

## ADR-072: A stub zone resolves through a walk that starts at its servers, and a conditional forwarder zone is a `[[forward]]`

Decided 2026-10-05, with the design of `09-authoritative-zones/07-zone-types.md`.

- **Context:** The reference server has stub zones and conditional forwarder zones. This server already has
  `[[forward]]`, which is a conditional forwarder without local records. A zone of local records
  whose misses go elsewhere cannot tell its misses apart: NXDOMAIN, NODATA, an empty non-terminal,
  a wildcard miss and a cut each mean something different. Review found that forwarding every miss
  leaks private names and contradicts the zone.
- **Decision:**
  - A conditional forwarder zone is a `[[forward]]`. An override of one name inside a forwarded
    suffix is an operator's zone for that name, which beats the forward already
    (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
  - `[[forward]]` takes the encrypted destinations of `forwarders`, with the same check of the
    certificate. That closes the open task of `08-encrypted-transports/04-encrypted-forwarders.md`.
  - A stub zone holds the NS set of a zone and the addresses of its servers. It learns them from
    its primaries on the timers of their SOA record and keeps them in
    `STATE_ROOT/zones/<zone-id>/stub.zone`, or an operator writes them as a static stub. One stub
    zone is one or the other, never both.
  - A name under a stub zone resolves through the walk of `resolver`, which starts at the servers of
    the stub rather than at the root. This works in both modes.
- **Consequences:**
  - One way to forward a suffix, as before.
  - A stub zone needs the walk, so a forward-mode server builds one for the stub zones alone.

## ADR-073: `IpNet` lives in `dns-proto`, so the update policy of a zone can live in `zone`

Decided 2026-10-08, for the update policy of `09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** The policy of a zone names networks, and two places check it: `pipeline` before an
  update waits in the queue, and `config` under the lock of the zone. `pipeline` cannot depend on
  `config`, so the policy type lives in a crate both reach, and that crate is `zone`. `zone` depends
  on `dns-proto` alone, and the network type, `IpNet`, lived in `tadoru-core`.
- **Decision:**
  - The module `ip_net`, with `IpNet` and `embeds_ipv4_address`, moves from `tadoru-core` into
    `dns-proto`. Every caller names `dns_proto::IpNet`, and `tadoru-core` keeps no second path to it.
  - The update policy and its check live in `zone`.
- **Consequences:**
  - `dns-proto` holds one value that is not the wire format: an address or a canonical range of
    them, std alone, with no IO. Its description says so. A crate of its own was considered, and it
    would change the dependency rule of `zone` for one small module.
  - `IpNet::parse` takes an IPv4 range written in IPv6 form. A reader of a policy refuses it, as
    `config` refuses it in a client rule, because the type does not.
  - Rejected: a second network type in `zone`, which copies `IpNet`; `zone` on `tadoru-core`, which
    breaks the rule that the pure engine depends on `dns-proto` alone; and a policy in
    `tadoru-core` checked by a function that takes the types a name holds, which splits the check
    of one rule across two crates.

## ADR-074: A generation lists the zones whose journal it cannot mark (adds to ADR-070)

Decided 2026-10-08, with the task of `JournalMark` in `09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** ADR-070 gives each zone two marks in a generation, the base and the head. An update
  makes no generation, so the first transaction of a journal always comes between two generations.
  The next generation finds a journal that no parent marked. That journal can be one made since the
  parent, onto the parent's records. It can also be a journal whose history the files do not hold:
  after a rollback, after a restore, under records that changed, or for a zone made again over a
  kept journal. A generation that leaves the zone out cannot tell the next one which case it was.
  Review found both a rule that marked every such journal and a rule that marked none of them.
- **Decision:**
  - A generation lists in `unmarked` each zone whose journal it cannot mark.
  - A journal that no parent marked or listed is marked from the base of its header to its last
    transaction, where the parent holds the zone and its records and apex match the parent's. Every
    other journal with history is listed.
  - A rollback and a restore put back the files of another generation. Their generation lists each
    zone that the parent marked or listed, and takes no first marking.
  - A journal of a zone that the parent does not hold is listed, empty or not, because no journal
    is made for a zone that does not exist. The same holds where no parent is known: where no
    generation is running, and for a rollback whose running record cannot be read.
  - A listed zone stays listed until a checkpoint, a thaw, a lost, cut or remade journal, or a
    rollback or a restore that records its own marks, binds the journal to the files again.
- **Consequences:**
  - A generation says "not known" for a zone, rather than marks that replay the wrong history.
  - Each reader of the marks has a third case to handle: the prune, the path of a lost journal, the
    replay at the start, the replay in the checks, and the test of a dynamic zone.
  - A generation written before this decision reads with an empty list.

## ADR-075: A change of the records of a zone makes no revision (adds to ADR-070)

Decided 2026-10-08 by the maintainer, with the first task of `Payload::ZoneUpdate` in
`09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** ADR-070 makes an RFC 2136 update, a change of records through the API and a challenge
  record of ACME into commands that append to the journal of a zone and make no generation. Every
  command of the ledger took a revision, so each of them would still move the number. A DHCP server
  renews a name every few seconds, and the revision would move by thousands between two edits of a
  file. `04-command-write-path.md` already said such a command makes no revision.
- **Decision:**
  - A change of the records of a zone makes no revision. Its row in `control.sqlite` holds none, and
    migration 3 lets the column be empty.
  - The audit (`ControlStore::audit`) leaves out the rows of RFC 2136 updates and keeps every other
    command, a change of records through the API and an ACME record included. No route reads the
    audit yet. A later task gives each
    update a row in the query log, where the query log is on.
  - `GET /api/revisions` lists the commands that made a revision, filtered before its limit.
  - `/health` reports the last refused command that made a revision.
  - An identifier names one command. A configuration command whose identifier names a row without a
    revision is refused, whatever the state of that row.
- **Consequences:**
  - A revision is a change of the configuration, and the numbers count those alone.
  - A reader of the ledger meets a row without a revision, and `Recorded.revision` is an `Option`.
  - The migration runner turns foreign keys off while a migration runs, because migration 3 makes
    the table of commands again, and it checks every key before the commit.

## ADR-076: A journal with history is first-marked only if made under the parent (adds to ADR-074)

Decided 2026-10-09, with the task of `journal::marks` and the order in which journals were made, in
`09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** ADR-074 first-marks a journal that no parent marked or listed, where the records and
  the apex of its zone match the parent's. That match does not say when the journal was written. A
  journal written before the parent, missing when the parent was made and back since, also passes,
  and its history then binds to records that do not hold it. The ledger orders commands by a time
  in seconds, which two commands often share. Its places go with their command, and a place that
  the start recovers cannot know the revision that was served. Review found each.
- **Decision:**
  - The ledger keeps, for each journal id, the revision that was served when the command applier
    made the journal: the table `journal_first_revision` of `control.sqlite`, migration 4. The
    applier writes it before the file of the journal exists, so every transaction of the journal
    comes after it. A journal that the applier did not make gets no row, and an append to it writes
    none.
  - The first marking of a journal with history past the base of its header, where the parent
    neither marked nor listed the zone, needs that revision to be the parent's revision. The next
    generation after a journal is made has the revision served at that time as its parent, so an
    ordinary journal passes. A journal made before the parent, one whose revision is past the
    parent's, and one that the ledger holds no row for are listed in `unmarked`.
  - Where the publish of a generation did not return, the live snapshot still serves the revision
    before it. A journal made then records that revision, and the next generation lists it, because
    the parent's records can differ from the records the journal was written onto. The applier
    records the revision served, not the one the pointer names.
  - A journal that holds no transaction past its header keeps the rule of ADR-074: it is marked at
    that base. A later task checks it against the highest sequence of the ledger.
  - The rows of `journal_first_revision` do not go with the rows of their commands, and nothing
    deletes them. Every path that makes a journal records its id, or a journal with history that it
    made is listed at its first marking.
- **Consequences:**
  - A journal with history that the local ledger holds no row for, such as one copied in by hand
    from another server or out of a backup, is listed at its first marking, until a task that binds
    a journal to the files again clears the entry.
  - A journal with history made before migration 4 is listed at its first marking.
  - A restore replaces the ledger and the journals with those of the archive, so each row of
    `journal_first_revision` is compared only with revisions of the same history. The generation of
    the restore puts back files and first-marks nothing (ADR-074).

## ADR-077: An empty journal known past its base follows the rules of history (adds to ADR-076)

Decided 2026-10-09, with the task of the empty journal in
`09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** ADR-074 marks a journal that holds no transaction past its header at that base, as
  base and head. ADR-076 left that rule to a later task. A journal cut to its header looks the
  same as one just made. Its transactions can come back, and the next generation then moves the
  marks forward onto records that do not hold them. Review found the case, and then a first rule
  that listed every such journal, also where the history rules mark it correctly.
- **Decision:**
  - A journal that holds no transaction past its header takes the empty-journal rule of ADR-074
    only where no witness knows a sequence of its id past the base. Otherwise it follows the rules
    of a journal with history (ADR-074, ADR-076).
  - The witnesses are the highest sequence of the ledger and the place in a head of this process:
    the place of an append that this process published, the place an append returned whose
    publish did not return, or the place the journal held before an append that failed. An
    append that failed is no witness of its own, because `Journal::append` cuts the file back where
    it can, and a witness would list the zone at the next generation that changes its records. The
    head of the zone keeps the place before it, so the witness of an earlier append stays.
  - A ledger that cannot be read counts as knowing more.
  - The rules of a journal with history can still mark it at its base: where it was made under the
    parent onto the same records. Otherwise they list it.
- **Consequences:**
  - After a restart the heads are gone. Where the parent holds the zone but neither marks nor lists
    it, and the ledger records no sequence of the journal past the base, nothing tells hidden
    history from an empty journal, and the journal is marked as empty. The recovery at the start
    writes the place of a transaction it finds where its scan is complete, so this needs a journal
    cut before such a start.
  - An append that failed with an I/O error after it wrote a whole frame and could not remove it,
    followed by a cut of the journal to its header, can be marked as empty in the same process too:
    where the parent holds the zone but neither marks nor lists it, the ledger can be read and knows
    no sequence past the base, and no head of this process knows one either.

## ADR-078: The start stops a zone whose files are behind its journal (adds to ADR-070)

Decided 2026-10-09, with the task of a stopped zone in
`09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** At the start, a zone whose journal does not replay cannot serve both its files and
  every update that was answered. Serving the files can drop an answered update. Answering SERVFAIL
  is an outage. The generations of this build still serve each zone from its files, so a zone that
  took updates and then had its records edited, or was rolled back, is listed as unmarked (ADR-074),
  and nothing places its files against its journal. Review found the first rule, which stopped every
  zone whose journal did not replay. It stopped such a zone at every start, and nothing lifted the
  stop until a later task bound the journal to the files again.
- **Decision:**
  - The start stops a zone where its files are known to be behind its journal: the journal is
    damaged, does not open or read, belongs to another zone, is behind a link to nothing, does not
    hold the marks of the revision, ends short of a sequence that the ledger or a head knows, holds
    a transaction that does not replay, or is missing while the revision marks it, and where the
    replayed zone breaks a check of the set or across the files. Where the journal exists, a ledger
    that cannot be read is a stop too. A stopped zone answers SERVFAIL and takes no update until the
    process ends or a generation deletes the zone.
  - The start leaves a zone at its files, taking no update, where nothing places the files against
    the journal: the revision lists the zone as unmarked and its journal is whole, torn at its end,
    or missing, or the ledger places a journal with history that no revision marks under another
    revision or none. Where the journal exists, neither the ledger nor a head knows a sequence past
    its end, and the ledger can be read: a known sequence past the end stops the zone. The start
    cuts no journal of such a zone, and reads the journal of a listed zone without opening it.
- **Consequences:**
  - A zone left at its files can lack an answered update. A generation that served the zone from its
    files after the update leaves such files, and so does a generation whose publish did not return,
    or a zone stopped for a reason its journal does not show and then edited or rolled back. The
    task that replays the journal in every generation closes the case of a generation that served
    the zone from its files, and the case of a zone edited or rolled back after a stop. It does not
    close the case of a generation whose publish did not return: that generation was made before the
    journal existed, so a replay in each new generation does not reach it. No task closes it yet.
  - So does a journal with history whose first revision the ledger does not hold: one made before
    migration 4, one copied from elsewhere, or one whose ledger was put back from an older copy. An
    update that this server answered onto an empty journal that the revision served does not mark,
    and that the ledger does not hold as made under that revision, is such history: the next start
    leaves the zone at its files without it. A test can run an update before the replay of the
    start, and the start then takes that update off the query path where it publishes. The binary
    starts the channel of updates after the replay, so a running server does not do this. A later
    task makes `bound` refuse such an update.
  - A zone made again over the damaged journal of the zone it replaces is stopped at the next start,
    until a later task handles the journal of a deleted zone, or a cut of the journal replaces it.
  - A stop lasts until the process ends or a generation deletes the zone. The next start decides
    again from the journal and the ledger.

## ADR-079: A lost journal stops its zone until it comes back, or an operator cuts or makes it again (adds to ADR-070 and ADR-077, supersedes part of ADR-074, ADR-076 and ADR-078)

Decided 2026-10-10, with the tasks of a lost journal in
`09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** The design under "The journal (ADR-070)" has the start make a lost journal again on
  its own, above every known sequence number. Review found that design fragile:
  - The start cannot tell from the kept generations which journal is the current one of a zone. A
    journal made again then reads as lost at the next start.
  - A file that is there can hold the only copy of answered updates.
  - A missing journal is often a state that a person can undo. A journal made again at once takes
    updates that the old one can never be merged with.
  - The ledger records the journal id and the sequence of each place, but not the zone. A journal
    made after the last generation and then lost is taken as never made, and its updates go without
    a word.

  Several rounds of review then found a rule per class of journal: marked, made since the last
  generation, cut, and made again. The readers of the marks did not agree on these rules.
- **Decision:**
  - The running revision is the revision that the server serves. At the start it is the active
    generation. In the command applier it is the revision of the live snapshot. The two journal
    commands read the active generation, and refuse while a staged command waits.
  - The ledger records for each journal id:
    - its zone
    - the base and checksum of its header, which the prune keeps up to date
    - its first revision (ADR-076)
    - its link
    - whether its file is in place
  - The ledger records the zones of each command that writes to journals. A command row or a journal
    row written before migration 5 names no zone. The header of the file then gives the zone of a
    journal. Migration 5 records each journal row as in place, with base 0 and a checksum of zeros.
    That is what the applier always wrote, and no release holds a row without its file.
  - A journal that replaces another names it in its header, and the ledger records the same link.
    The flag of the header tells the two kinds apart:
    - A cut keeps the frames up to a point, each with its sequence number and checksum, and names
      that point. It keeps the header base of the journal it replaces, so it keeps its numbering.
    - A remake keeps no frame. Its header base and its point are 0, with a checksum of zeros, so it
      starts a numbering of its own. A remake with no link names an id of zeros.
  - The ledger refuses a link out of a journal that already has one, and a link into a journal that
    it recorded before. It also refuses a link between journals of two zones. For a journal row that
    names no zone, the writer of the link gives the zone, from the header of its file. Without a
    file, it gives the zone of the other journal of the link. The ledger records that zone on the
    row. The walk of a chain stops at a journal of another zone.
  - A pair of a journal id and a sequence counts for a journal J where the pair names J. It also
    counts where it names a journal that J replaces through cuts alone, at or below each cut point.
    A pair behind a remake never counts. J holds a mark where the pair of the mark counts for J. J
    must also hold the same sequence and checksum, as a frame or as its header base.
  - Every reader of the marks uses this rule. The readers are the replay at the start, the recovery,
    `bound` and `zone_states`. They are also `journal::marks`, the rollback, the prune, the checks
    of a generation, and the two journal commands.
  - The anchor of a zone is the point that the files of the running revision hold:
    - Where the revision marks the zone, the anchor is its base mark.
    - Where the revision neither marks nor lists the zone, the anchor is the header base of a
      journal made under that revision. It is the journal that no link from another journal of that
      revision reaches. Of several with no link between them, it is the one the file holds, or else
      the last one recorded.
    - Where the revision lists the zone, the anchor is the header base of the last remake made under
      that revision. Without such a remake, the zone has no anchor.
    - A zone with no anchor, listed or not, keeps the rule of ADR-078 at the start and in `bound`.
      The applier makes its first journal with no link, as today.
  - The chain starts at the journal of the anchor and follows each link out. A header link counts
    only where the ledger records no link out of the journal that it names. The walk visits each
    journal once. The current journal of the zone is the last of the chain. A journal outside the
    chain does not count for the zone.
  - The floor of the current journal is the point it starts from over the files. It is the header
    base of the last remake in the chain after the journal of the anchor. Where the chain holds no
    such remake, the floor is the anchor.
  - The end of a file is its last whole frame. A missing file, and a file whose header is cut short,
    end at the floor. A file with no ledger row, which only a header link reaches, is read as the
    file holds it. The file of the zone is `updates.jnl`, and `updates.jnl.new` is never read as it.
    A missing file is one that is not there, where `zones/` and the directory of the zone are each a
    directory or absent. A link to a directory counts as a directory, as the scan reads it today. An
    absent directory of the zone, or an absent `zones/`, makes the file missing. Such a file is not
    a reason that names no zone. A link to nothing, or a name that is not a directory, in place of
    either makes a file that does not read. A file also does not read where it cannot be opened or
    is damaged, or where it belongs to another zone. Where the ledger records the current journal in
    place, a header cut short does not read. Where the ledger does not record it in place, the
    header reads like a missing file. Where the ledger can be read and the journal is not lost, the
    start moves such a header to `updates.jnl.torn`, whatever the marks. A listed zone with no
    anchor keeps the rule of ADR-078.
  - The current journal is lost where one of these holds:
    - A pair that counts for it is past the end of its file. The pairs come from the places and the
      highest sequences of the ledger, and from the marks of the running revision. The point of the
      cut that made it, and a head of this process, are pairs too.
    - Its file holds a journal outside the chain, or one that the chain replaced.
    - Its file is missing or its header is cut short, the ledger records it in place, and a command
      names the zone. The command is one that an earlier run left at `received`. A command that
      names no zone counts for every zone. `bound` does not read this rule, because its own update
      is at `received`.
    - The file of the zone is missing, and the ledger cannot be read.
  - A header cut short is a create that did not finish only where the ledger does not record the
    journal in place. Otherwise it is damage.
  - The start stops a zone whose current journal is lost, and writes nothing for it. `bound` refuses
    its updates, and the health report names it with the reason. A mark whose pair does not count
    for the current journal is no reason for a stop (ADR-078).
  - `bound` takes the zone served as holding its journal in two cases. This process published the
    zone after its last append, and that revision is live. Or the current journal holds no
    transaction past its floor.
  - The recovery keeps at `received` each command of a zone whose scan is incomplete, and decides
    the others. The scan of a zone is incomplete where its current journal is lost. It is also
    incomplete where the file of the zone does not read. For a zone with no anchor, the scan is
    incomplete in two more cases. The file of the zone is there, and a pair that counts for the
    journal it holds is past its end. Or the zone is listed, and its last recorded journal is in
    place, has no link out, and is missing. A reason that names no zone makes every scan incomplete.
    Such a reason is a directory of the zones that cannot be read whole, or a running record that
    cannot be read. A command that names no zone waits for every zone.
  - Where the file of the current journal is missing and it is not lost, the files hold every known
    transaction. The start serves them. At the next update, the applier makes the next journal as a
    remake of the current one, under its lock. Before it records the row of the update, it checks
    without a write:
    - that the zone is held, published, not stopped and settled
    - that no `pending.jnl` exists
    - that the ledger holds no row of the identifier of the update
    - that the journal is not lost by the lost rule above, with the commands that the recovery of
      this start kept at `received`

    Where each holds, it makes the remake there, before the row, and logs one line. So a crash
    during the remake leaves no waiting command of its own. After the remake, and for an update that
    needs none, the update takes the path of today, with its row and its refusals. A remake that
    fails instead answers SERVFAIL, writes no row, and logs one line. Where the check reads the
    journal as lost, or a remake fails, `zone_states` names the zone with the reason. The entry ends
    at the next update that passes the check, or at the next start. `bound` refuses a missing
    current journal of a zone with an anchor where no remake was made. The first journal of a zone
    is made after the row, as today.
  - The applier, `tadoru zone journal cut` and `tadoru zone journal remake` make a journal in one
    order:
    1. They write the new journal to `updates.jnl.new`, and sync it and the directory of the zone.
       They sync the directory above each directory that they make, as `Journal::create` does. They
       make no directory through a link, as today.
    2. In one transaction of the ledger, they record the journal and its link. A journal command
       records its audit row there too, as `activated`. Only the run that records the journal writes
       the audit row.
    3. They move the old file, where there is one, to `updates.jnl.replaced`.
    4. They move the new journal into place, and sync the directory of the zone.
    5. They record it in place.
  - No append goes to a journal before the ledger records it in place. A writer can find the current
    journal recorded but not in place. Where `updates.jnl.new` holds it, the writer finishes the
    steps that remain. Where `updates.jnl` holds it with a header that reads, the writer records it
    in place. Where no file holds it, the writer finishes nothing and reads it as a missing journal.
    A writer does this first: the applier before its check, and a command before its refusals. It
    then reads the zone again before it acts. A command whose work is finished this way stops there.
    A `.new` that holds no recorded journal, or one that is not the current journal, is moved to
    `updates.jnl.replaced` first.
  - A generation marks each zone by the chain under the parent:
    - A zone with no anchor under the parent takes the rules of ADR-074, ADR-076 and ADR-077, as
      today.
    - The parent marks the zone, and the current journal reads and is not lost. It also holds each
      mark of the parent whose pair counts for it. The marks then move to the current journal. The
      base is its floor, with the same sequence and checksum, and the head is its last whole frame.
    - The parent marks the zone, and the current journal is lost or does not read, or it does not
      hold such a mark. The generation then keeps the parent's marks.
    - The parent does not mark the zone, and the current journal is lost or does not read. The
      generation then keeps the anchor as base and head, naming the journal of the anchor. Where the
      records or the apex of the zone differ from the parent's, it lists the zone instead.
    - Any other current journal takes the first marking of ADR-074, ADR-076 and ADR-077 from its
      floor. A listing parent does not stop that first marking where the floor is the header base of
      a remake made under that parent.
  - A rollback and a restore keep no anchor. Their generation lists each zone that the parent marked
    or listed, and each zone whose current journal under the parent is lost. It takes no first
    marking of a journal with history. An empty journal is marked at its base, as today.
  - `tadoru zone journal remake <zone-id>` runs with the server stopped, on a zone that the running
    revision holds. It runs where the zone has no anchor, or is stopped for its journal:
    - the lost reading above
    - a journal that does not read
    - a journal that does not hold a mark whose pair counts, or holds a transaction that does not
      replay

    A stop for a check of the set is not a stop for its journal. The remake writes no transaction
    and decides no waiting command. It names each waiting command of the zone. With an anchor, it
    says how many known transactions past the floor are gone. With no anchor, it names the journal
    that it replaces and the highest sequence that the ledger knows of it. It links from the current
    journal. With no anchor, it links from the journal of the zone that the file holds, where that
    has no link out. Without such a journal, it links from the last journal that the ledger records
    for the zone, where that has no link out. Otherwise it links from none.
  - `tadoru zone journal cut` takes a damaged journal, or one that ends short with no damage. It
    refuses a point below the floor, a missing file, and a zone with no anchor. It also refuses a
    file whose header does not read, and one that holds a journal other than the current one. It
    names the remake for each.
  - Both commands refuse while `pending.jnl` exists.
- **Consequences:**
  - No start loses an answered update on its own. A lost journal is an outage of its zone until the
    journal comes back, or an operator cuts or makes it again.
  - The two commands need the server stopped. That is an outage of every zone for the seconds they
    take. An API route that runs them under the lock of the applier is a later task.
  - A missing journal that is not lost is made again by the next update that passes the check, with
    no command. Where `zones/` is a mount that did not come up, each such zone makes a new journal
    under the mount point. When the mount comes back, each of those zones stops, and the updates
    taken between are under the mount point.
  - A zone deleted, its directory removed, and made again under the same id has no journal in its
    chain. It serves its files and takes updates. Where the old file is still there, the generation
    that makes the zone again lists it, as before.
  - A command row written before migration 5 at `received` names no zone. It stops every zone whose
    current journal is missing or cut short and is in place. A remake of each lifts it, because the
    remade journal is whole. No release holds such a row, because the binary takes no update yet.
  - A generation that changes the records of an unmarked zone whose journal is lost lists the zone.
    It then serves its files and takes no update. The journal that comes back later is not replayed.
    The remake is the way back, and it drops that journal. That guard holds for the generation that
    keeps the anchor. Later generations treat the zone as marked, and only the refusal of the freeze
    task guards it, as for any marked zone. A static zone with a journal has no such guard.
  - A rollback lists a zone whose journal is lost, as it lists each zone that its parent marked. A
    restore on the same machine does the same, and the updates of a journal missing at that time are
    gone from service. The backup task that copies the journals decides how a restore keeps them.
  - A cut or a remake can move the SOA serial of the zone back. A later update can then repeat a
    serial with other records. The rollback starts from the serial served now. Nothing else in this
    phase compares serials over time. Phase 10 moves the serial past every serial sent to a
    secondary.
  - A remake drops the frames past the floor where damage is at or below it.
  - A remade journal of a marked zone moves its marks forward over an edit of the records, as any
    marked journal does. For a dynamic zone, the refusal of the freeze task is the guard for both.
    This supersedes, for a remade journal, the records match of ADR-074 and the parent condition of
    ADR-076.
  - ADR-078 reads the journal of a listed zone without opening it. A listed zone with the anchor of
    a remake made under its revision is read and opened as any zone with an anchor.
  - Today's archive carries no journal. On a new machine, the generation of a restore lists each
    zone that the archive's revision marked or listed. It also lists each zone whose journal made
    under that revision is lost. Such a zone serves its files and takes no update until a remake,
    and the health report names it. The updates that the restored ledger knows for it are gone,
    because the archive does not hold them.
  - A journal made while the publish of a generation did not return records the revision served.
    After a restart, the active generation is another, so that journal gives no anchor. The gap of
    ADR-078 for that case stays, and the remake is its way back.
  - ADR-074 says a lost, cut or remade journal binds a listed zone again. A lost journal binds
    nothing, and a cut binds nothing of its own. A remake made under the revision that lists the
    zone binds.
  - ADR-076 writes the row of a journal before its file. The row now comes after `updates.jnl.new`
    exists and before the file is in place. The first marking now starts from the floor.
  - ADR-077 applies to a remade journal of a listed zone too.
  - ADR-078 stops a zone whose journal is missing while the revision marks it. That now holds only
    where the journal is lost. ADR-078 stops a zone whose journal does not hold the marks of the
    revision. That now holds only for a mark whose pair counts for it. ADR-078 stops a zone whose
    journal does not open or read. That now leaves out a header cut short of a journal not in place.
    ADR-078 leaves at its files a zone whose file holds a journal with history that the ledger
    places under another revision. That now holds only where no current journal is lost.

## ADR-080: A missing journal with no ledger stops only a zone that had a journal (refines ADR-079)

Decided 2026-10-10, with the task of the start in `09-authoritative-zones/05-dynamic-updates.md`.

- **Context:** ADR-079 reads a journal as lost where the file of the zone is missing and the
  ledger cannot be read. At the start, every operator zone that never had a journal has no file.
  So one failed read of the ledger stopped every such zone, static zones that never took an update
  included. Review found it, and the maintainer chose the narrower rule.
- **Decision:** Where the ledger cannot be read, a missing file stops a zone only where something
  says that the zone had a journal: the running revision marks or lists it, a head of this process
  names it, or the directory of the zone in `STATE_ROOT/zones/` is there, which only the create of
  a journal makes. Any other zone with a missing file serves its files and takes no update until a
  start that can read the ledger, so no update makes a journal over one that only the ledger knows.
  A header cut short is not moved aside where the ledger cannot be read, because only the ledger
  says that its journal is not in place. It stops the zone.
- **Consequences:** A zone whose journal took an update since the last generation keeps its
  directory, so it stops while the ledger cannot be read. A zone whose directory went with its
  journal, and that nothing else names, serves its files and takes no update, and the next start
  that can read the ledger decides. The recovery keeps its commands waiting, so no answered update
  is decided while the ledger cannot be read. Review found an update in the same process making a
  new journal over a lost one, before the rule kept such a zone from updates.

## ADR-081: A checkpoint is due by the work of its replay (supersedes the numbers of ADR-070)

Decided 2026-10-16, with the task of the size trigger in `09-authoritative-zones/05-dynamic-updates.md`.

- **Context:**
  - ADR-070 makes a zone due for a checkpoint after 1,000 transactions or 4 MiB of them past its
    base. Benchmarks on ee76a22 measured a zone of 100,000 records in a set of one million records.
  - A start and the check of a generation replay each journal from its base. Each transaction
    rebuilds the whole zone, at about 7 µs a record: about 0.7 s per transaction for that zone.
  - At 1,000 transactions, one start or one generation spends about 12 minutes on that zone.
  - A flat limit low enough for that zone makes a small zone with many updates checkpoint many
    times a day. Each checkpoint is a generation, and the store keeps ten, so such a zone pushes
    every other generation out within a day or two.
  - A count of transactions times the records of the zone now is not the work of the replay. A zone
    that shrinks falls back below the limit, and a due zone can then be dropped.
- **Decision:**
  - The work of the replay is the size of the zone, in records, after each transaction past its
    base, summed. A zone is due for a checkpoint where that work passes `CHECKPOINT_REPLAY`,
    4,000,000. That is about 28 s of replay at the measured rate.
  - The work only grows. A transaction that removes records adds the smaller size after it, and
    no reading takes work back. The applier, the start and the tick read it the same way.
  - The limits of ADR-070 stay as caps: more than 1,000 transactions, or more than 4 MiB of them,
    makes a zone due whatever its size.
  - Against the strict limit, a zone of 100,000 records that keeps its size is due at its 41st
    transaction, one of 10,000 at its 401st, and one of 4,000 records or fewer at its 1,001st, by
    the limit of transactions.
  - The bound is per zone, and it is soft. A due zone gives way to waiting updates for up to ten
    minutes, but no longer once its work passes twice the limit.
  - A failed checkpoint of a large zone is tried again after the limit over its records in
    transactions, at least one and at most 100, or after an hour.
  - The applier carries the size of the zone from one update to the next, so no update counts the
    records of the zone one by one.
- **Consequences:**
  - A start or a generation spends about 28 s at most on the replay of each zone. A zone that grows
    past twice the limit before the tick runs costs up to twice that.
  - The bound does not hold for a whole set. A set of many zones near the limit costs about 28 s
    for each of them at a start or a generation. The replay that folds every change and builds the
    zone once (`10-dynamic-updates-later.md`) is what bounds a whole set.
  - A large zone makes more checkpoints. A zone of 100,000 records with 200 transactions a day is
    due every 41 of them, so it makes about five checkpoints a day. The ten kept generations then
    reach back about two days, where nothing else makes a generation. A small zone keeps the rate of
    ADR-070, a few checkpoints a week.
  - The value follows the cost of a replay. Once the folding replay lands, the value is measured
    again and changed by a new ADR.
  - The rest of ADR-070 stands: an update makes no generation, and a checkpoint is a generation.

## ADR-082: A record that the server writes for ACME is a command of its own kind, not an RFC 2136 update (supersedes part of ADR-071)

Decided 2026-10-17, with the design of
[ACME DNS-01](../09-authoritative-zones/09-acme-dns01.md).

- **Context:**
  - DNS-01 (the DNS challenge of ACME, [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)
    section 8.4) needs one TXT record at `_acme-challenge.<name>` while an order runs. The record goes
    after the order. ADR-070 makes such a record one transaction of the journal of its zone, and a
    command of the ordered log of ADR-005.
  - ADR-071 refuses every update until `zone.toml` names a policy. A policy by address names the
    networks of the senders that it lets in. The server has no sender address of its own. A rule
    that lets the server in lets in every client that the same rule names.
  - `Payload::ZoneUpdate` carries a parsed update of RFC 2136 with its sender, and the applier holds
    it to the policy. To send the record that way, the binary names a sender, or the command carries
    a flag that skips the policy. An update that a client builds can then carry the flag too.
  - A payload that names its zone and its owner gives its caller that authority. A type that limits
    the record to one TXT does not limit where it goes.
  - A node orders its own certificate from its own `node.toml`. In a cluster, the node that orders
    and the primary that applies are two nodes, and the primary does not hold the `acme_names` of
    the other. That path needs a decision of its own.
- **Decision, the scope:**
  - This ADR covers a server of one node, which is its own primary.
  - A cluster decides its path in phase 12, with an ADR of its own. Until then, the preflight of a
    node that is not the primary refuses `acme_challenge = "dns-01"`. The preflight is
    `node_refusals` in the binary, which already refuses dns-01 until the five steps land.
- **Decision, the command:**
  - The record of a DNS-01 challenge is a command of its own kind, `Payload::AcmeRecord`, with the
    origin `ChangeOrigin::Acme { zone }`. It is not an update of RFC 2136. No update policy applies
    to it, ADR-071 included. Turning on `acme_challenge = "dns-01"` is the authorization, and a zone
    needs no policy of its own for it.
  - The label of the origin is `acme`, and its actor is the id of the zone. `ChangeOrigin::from_parts`
    reads the pair back.
  - The payload is opaque. Its fields are private to `config`, and it has no constructor outside
    `config`. Only `config` makes a request to add. It reads the checked `node.toml` of the live
    snapshot, one name of its `acme_names`, and the value of the challenge.
  - `ConfigManager::submit_acme_record` is the one entry point. A revision, a batch,
    `submit_update`, the API and the command line refuse the payload. The recovery of a start
    settles the rows that it finds, and never builds a command of this kind.
- **Decision, the identity of a command:**
  - The id of a command is `acme:` and 128 random bits in hex. The task chooses it before it
    submits, and writes it into the line of `pki/acme/challenges.toml` and syncs the file first.
  - An add has one id. A retry of the add, after a lost answer or a restart, sends the same id, and
    the applier answers a repeat from the row of that id, as ADR-005 asks of every command. So a
    retry never meets its own record as a value that stands. Where the recovery of a start settles
    the row as failed, because the journal holds no transaction of it, the add added nothing. The
    order fails, and the line goes.
  - Each try of a removal has a new id, which the task writes into the line before it submits. A
    removal matches the record by its data, and a record that is gone is a success with no
    transaction. So a second removal of one record finds it gone, and a removal that a crash left
    without its transaction is tried again under a new id. The line keeps the id of the add, which
    the proof reads.
- **Decision, the record:**
  - The command adds or removes one TXT record of class IN at one owner. The applier builds the
    record under its lock, from the fields of the request. So the command cannot change another
    name, another type, or another value.
  - An add writes the record with a lifetime of 60 seconds. An owner that holds TXT records of 60
    seconds takes it, because the set keeps one lifetime. The preflight and the add refuse an owner
    whose TXT set has another lifetime. An add there changes every record of the set.
  - A removal matches the data of the TXT record, the value, whatever the lifetime of the set is at
    that moment. It deletes that one record, and every other value of the set stays.
  - The transaction of a removal records the record as the zone holds it, its lifetime included. A
    replay of the journal compares the lifetime of a removed record, so it removes the same record.
  - The value is the base64url of a SHA-256 digest of a key authorization. The authority makes a new
    token for each challenge, and a node runs one order at a time. So two leases of one value do not
    happen. An add of another id whose value stands at the owner already is refused.
- **Decision, the placement:**
  - `config::cross_file::dns01_place` is the one implementation of the rules of placement. The
    preflight calls it, and the applier calls it again under its lock with the live snapshot. The
    rule of the name servers belongs to the wait, so the preflight alone reads it.
  - The add proves its owner. Under the lock, the name must be in `acme_names` of the live
    `node.toml`, and its placement must give the zone and the owner of the request.
  - The line of `challenges.toml` holds the name, the zone, the owner, the value, a digest of the
    placement, the id of the add, and the id of the removal once it is chosen.
- **Decision, the proof of a removal:**
  - The removal proves itself by its add. The row of the id of the add must be an applied add of the
    same zone, owner and value. The removal does not place again, so a CNAME that changed since the
    add does not move it. It needs only that the zone is held.
  - The ledger keeps the row of an add until a removal of it settles as applied, gone or final,
    whatever a prune of the journal drops. The applier then lets the row go, in the same commit as
    the outcome of the removal. So the proof outlives a checkpoint.
  - A ledger that cannot be read gives no answer. The outcome is unsettled, and the task tries again.
    It never drops a line for a proof that it failed to read.
  - A removal of a record that is not there deletes nothing and succeeds. It writes no transaction
    and moves no serial.
- **Decision, the journal and the crash contract:**
  - The command takes the journal change of an update, the same function and the same steps:
    - It records the zones of the command in its row.
    - It writes the digest of the command into the transaction.
    - It publishes the new zones.
    - It records the place of the transaction, and the witness of the highest place.
  - The digest covers the action, the zone, the owner and the value. The recovery finds a
    transaction by that digest, as for an update, and never rebuilds the payload.
  - The applier reads the serial scheme of the live zone and the clock under its lock, as for an
    update. The serial moves by that scheme.
  - The command makes no generation (ADR-070).
- **Decision, the outcomes:** each outcome is typed. No DNS response code stands for one.

  | Outcome | Add | Removal | The line of `challenges.toml` |
  | ------- | --- | ------- | ----------------------------- |
  | Applied | One transaction, and the serial moves | One transaction, and the serial moves | Kept after an add. Dropped after a removal |
  | Gone | Does not happen | The record is not there. No transaction, no serial | Dropped |
  | Unsettled | No answer came, or the ledger cannot be read. The task sends the same id again | The same. The task tries again with a new id | Kept |
  | Refused, tried again | The zone is frozen, stopped for its journal, or turned off. The order fails, and its problem names the reason | The same reasons. The task tries again every 10 minutes and at each start | Dropped after a refused add, which added nothing. Kept after a refused removal |
  | Refused, final | The zone is not held, or the owner is not placed there. The causes are a deleted zone, a new apex or a changed CNAME. A narrowed `query_from`, a split by `$INCLUDE` and a kind other than primary count too. So do a TXT set of another lifetime and a name gone from `acme_names`. The order fails | The zone is not held, or the row of the add does not prove the removal. One line in the log | Dropped |

- **Decision, backup and restore:**
  - An archive holds `control.sqlite` and all of `pki/`, so `pki/acme/challenges.toml` too, where
    the passphrase seals the secrets. It holds no journal. A checkpoint can write a challenge record
    into `records.zone` while it stands.
  - At its end, `tadoru restore` holds the lines of `challenges.toml` and the rows of adds in the
    restored ledger to each other, whatever the restore put back:
    - A row of an add that no line names gets a line, with the zone, the owner, the value and the
      id of the add. The task then removes the record, or finds it gone.
    - A line whose add the restored ledger does not hold cannot prove a removal. The restore drops
      the line and lists its record as a candidate.
  - It then lists every other candidate: a TXT record at the owner of a name of `acme_names` that
    no line names, such as one that a checkpoint wrote. A candidate can be a record of the operator
    or of another ACME client. So the list says to check each one, and never to delete one on its
    word. The start lists nothing.
  - The 09 text drops the claim that no record outlives its line.
- **Consequences:**
  - DNS-01 works on a zone that names no update policy, and the operator writes no rule for it.
  - ADR-071 stands for every update that a client sends. Its first point now reads: updates from
    clients are refused until `zone.toml` names a policy.
  - The log of commands shows a challenge record with the origin `acme` and the zone, apart from
    updates and changes through the API.
  - A record that the server added and failed to remove stays until a removal commits. A frozen zone
    holds it until the thaw, and the task then removes it.
  - The row of an add stays in the ledger past its prune until a removal of it settles. After a
    restore, the rows that this keeps are again as many as the lines of `challenges.toml`.
  - An owner that holds TXT records of another lifetime than 60 seconds cannot take a challenge. The
    preflight says so, so the operator learns it before an order runs.
  - A secondary of a cluster cannot use dns-01 until phase 12 decides how.
- **Rejected:**
  - A rule of the update policy that lets the server in. It costs the operator a step, and a rule by
    address cannot name the server alone.
  - A policy principal of ACME in `zone.toml`, limited to the owner of the challenge. It grants no
    network updates, but it is a second switch beside `acme_challenge = "dns-01"`. A zone that the
    operator forgot to switch fails the order after the authority asked.
  - A flag on `Payload::ZoneUpdate` that skips the policy. An update that a client builds can carry
    it.
  - A write through the document of the zone, as the API writes a record. ADR-070 puts a challenge
    record in the journal, and a zone that `$INCLUDE` splits takes no write of its document.
  - A new id for each try of an add. A retry after a lost answer then meets its own record as a
    value that stands.
  - One id for every try of a removal, with a state of the recovery that takes that id again after
    a crash. The recovery of the ledger is shared with updates, and a removal that matches by data
    needs no such state.
  - A proof of the removal by a secret in the line, such as a keyed digest. It needs a key of its
    own and a way to rotate it, where a kept row of the ledger already proves the add.
  - For the lifetime: give the record the lifetime of the TXT set that stands there. A resolver of the
    authority can then hold the old set for that lifetime, and the check fails.
  - For the lifetime: change the lifetime of the set and restore it at the removal. The command then
    changes records that it does not own, and a crash between the two leaves the set changed.
  - For backup: leave `challenges.toml` out of the archive. The restored ledger then keeps rows of
    adds with no line, and their records with no removal.
  - For backup: a restore that removes TXT records at `_acme-challenge` owners. A restore then
    changes records that the operator wrote, such as those of another ACME client.
  - For backup: a checkpoint that leaves challenge records out. The `records.zone` of a checkpoint
    then differs from the zone at its head, which ADR-070 makes the same.
  - For backup: a warning at each start. A start cannot tell an orphan from a record of the operator,
    and a warning that repeats at every start teaches the operator to ignore it.

## ADR-083: The log follows `TADORU_LOG`, and `TADORU_LOG_FORMAT` chooses its form (supersedes part of ADR-062)

Decided 2026-10-17. The maintainer chose to rename the log variable from `RUST_LOG` to `TADORU_LOG`,
so that the variable carries the name of the product. This replaces one consequence of ADR-062,
which says that the log level still follows `RUST_LOG`. The rest of ADR-062 stands.

- **Context:** `RUST_LOG` is read by many programs written in Rust. A host or a container that sets
  it for one program changes what every other program of that host logs. A value meant for a
  tool, such as `trace`, turns on the query-level detail of this server. The log was also only
  text. A log collector must cut each line by a pattern, and the pattern breaks when a message
  changes.
- **Decision:**
  - The server reads `TADORU_LOG` for what it logs, in the syntax of `RUST_LOG`. The default is
    `info`. A value that does not read gives `info` and one warning at the start that names the
    value.
  - The server does not read `RUST_LOG`. Where `RUST_LOG` is set and `TADORU_LOG` is not, the server
    logs one warning at the start, so an operator who kept the old name learns why it does
    nothing.
  - `TADORU_LOG_FORMAT` chooses the form: `text`, the default and today's output, or `json`, one
    JSON object to a line with `timestamp`, `level`, `target`, the message and the fields of the
    event as keys (`flatten_event`). A value that is neither gives `text` and one warning at the
    start that names the value and the two choices.
  - Both variables are read once at the start. A new value needs a restart.
- **Consequences:**
  - A setup that set `RUST_LOG` loses its level on upgrade, and the warning says so. This is a
    change an operator sees, so the manual (`observability.md`, `install.md`) names the new
    variables and the old one.
  - The file capability of ADR-062 starts the binary in the secure mode of glibc. That mode strips
    a fixed list of variables:
    - the `LD_` family
    - `GCONV_PATH`, `GETCONF_DIR`, `GLIBC_TUNABLES` and `HOSTALIASES`
    - `LOCALDOMAIN`, `LOCPATH`, `MALLOC_TRACE`, `NIS_PATH` and `NLSPATH`
    - `RESOLV_HOST_CONF`, `RES_OPTIONS`, `TMPDIR` and `TZDIR`

    Neither `TADORU_LOG` nor `TADORU_LOG_FORMAT` is on the list, and `RUST_LOG` was not. So the
    container image keeps the setting.
  - The subscriber is installed through `try_init`, which also bridges the `log` crate, so the
    records of rustls, notify and mio still reach the log.
  - The JSON form adds the `json` feature of `tracing-subscriber`, which pulls in one new crate,
    `tracing-serde`. The journal still stores a JSON line as text. A collector that parses it
    makes the keys searchable.
  - Reading both names was rejected. It needs a rule for which name wins. Every host that sets
    `RUST_LOG` for another program also still changes this server. The one warning is the whole cost
    of the rename.

- **Superseded in part by ADR-084:** `node.toml` also chooses the level and the form, and a revision
  changes them with no restart. The variables still win where they are set.

## ADR-084: `node.toml` chooses the log level and the log form, and a revision changes them (supersedes part of ADR-083)

Decided 2026-10-17. The maintainer asked for the level and the form of the log to be settings of
the configuration, as well as variables of the environment. This replaces two lines of ADR-083.
Its fallback for a variable that does not read was `info` and text, and it is now the file. Its
rule that a new value needs a restart holds for the variables and not for the file. The rest of
ADR-083 stands. Both variables are still read once at the start.

- **Context:** An operator who runs the server from a service file or a container can set a
  variable, and the other operators of the manual edit `node.toml`. The log is a property of one
  machine, as `metrics_listen` is. A change of the level to find a fault should not cost a
  restart, because a restart can end the fault under study.
- **Decision:**
  - `log_level` and `log_format` are settings of `node.toml`. `log_level` is one of `error`,
    `warn`, `info`, `debug` and `trace`, and the default is `info`. `log_format` is `text` or
    `json`, and the default is `text`. A word that is not one is a refusal, as any bad value of the
    file is. The words are in lower case.
  - The file names one level for every target. A level for each target stays with `TADORU_LOG`,
    because a list of targets names crates, and the file is for the operator rather than for the
    reader of the code.
    **Superseded in part by ADR-348:** at `debug` and `trace`, the file reaches every target but the
    HTTP and QUIC libraries, which stay at `info`.
  - A variable that is set and reads wins over the file. The operator who sets one has decided for
    this run, as with a flag. When a revision names a value that the variable overrides, the log
    says so once for each change. A variable that is set and does not read is ignored, with the
    warning of ADR-083, and then the file chooses.
  - The log starts from the environment alone, because it must be up before the roots, the lock
    and the first revision. Its first lines are at `info` and in text unless a variable says
    otherwise. The first revision then gives it the file's values.
  - A revision changes the level and the form with no restart. Each commit compares the two
    values with the last pair applied, and it touches the filter or the form only where a value
    changed. The log says when it changed one, and it says that the file changed nothing in a
    `WARN` line where a variable fixed the value.
- **Consequences:**
  - The binary holds the filter behind a `tracing_subscriber::reload` handle. Both forms are
    installed for the life of the process inside one layer, which passes every span to both and
    writes each event in the form that a flag names. Swapping the writing layer was rejected. Each
    form keeps the fields of an open span in its own type, and the JSON form panics at an event
    inside a span that opened under the text form. A revision that changed the form during a query
    would then lose the query. A filter for each layer was rejected as well. Each filter reads the
    flag on its own, so a flip between the two reads writes an event in both forms or in neither.
    One layer reads the flag once for each event. The filter is the inner layer, so that the level
    hint of the subscriber is the level of the filter.
  - A `TADORU_LOG_FORMAT=json` in the environment keeps the first lines of a start in JSON. A
    file alone writes them as text, so a collector that needs JSON from the first line sets the
    variable.
  - `log_level` and `log_format` are in the API schema of `node.toml`, and `manual/api.md` is
    generated again.
  - A shared `node.toml` is not a concept: the file stays on the machine. A cluster node sets its
    own level.
  - A level for each target in the file was rejected. It needs the syntax of `RUST_LOG` checked in
    `config`, which has no dependency on `tracing-subscriber`, or a second parser that drifts from
    the first.
  - A file that wins over the variable was rejected. A container image sets the variable once,
    and a later edit of a mounted file would then override a decision of the deployment.
- **Superseded in part by ADR-085:** the log no longer starts from the environment alone. The start
  reads `node.toml` on disk before the first line.

## ADR-085: The first line of a start follows `node.toml` on disk (supersedes part of ADR-084)

Decided 2026-10-17. The maintainer set `log_format = "json"`, started the server, and saw its first
lines in text, up to the first revision. This replaces the point of ADR-084 that the log starts
from the environment alone. The rest of ADR-084 stands.

- **Context:** A collector that parses each line as JSON drops or mangles the lines of the start,
  and those lines say where the roots are and why a start refused. ADR-084 accepted that and told
  the operator to set the variable. An operator who set the file expects the file to hold.
- **Decision:**
  - The start resolves the roots first, then reads `log_level` and `log_format`, then brings up the
    log. Resolving the roots logs nothing, and an error there goes to standard error as before.
  - It reads two files: the `node.toml` of the config root, which the operator edits and the start
    adopts in the reconcile, and the `node.toml` of the active generation, which runs when the
    reconcile refuses that edit. A file that is missing or does not read counts as absent.
  - The format comes from the config root, then from the active generation, then the default. A
    format cannot hide a line, so an edit decides it at once.
  - The level is the louder of the two files. An edit that asks for `error` and is refused must not
    hide its own refusal by itself, which is a `WARN` line. A generation that already runs at
    `error` hides it, as it hid every refusal before.
  - A warning about `TADORU_LOG`, `TADORU_LOG_FORMAT` or `RUST_LOG` raises the first lines to `warn`.
    That warning is the one sign that a variable does nothing.
  - Both files are read the way the reconcile reads them: a regular file, opened without following a
    link and without waiting on a pipe, and refused past the size limit before it is read whole
    (`Node::read_regular`). A pipe named `node.toml` would otherwise hold the start before any line.
    The pointer to the active generation is read as the start reads it later. It is in the state
    root, which only the server writes.
  - The read writes nothing and logs nothing. A file that does not read is refused later, by the
    reconcile, with its own message.
  - A variable that is set and reads still wins.
- **Consequences:**
  - The config root is read before the state root's lock is taken. A second start that loses the
    lock reads the file and changes nothing, so the early read needs no lock.
  - The first revision usually names the values that the log already runs on, so it says nothing.
    Where the config root is refused and the active generation differs, the first revision moves
    the log to the values of the generation, and the log says so. An edit to a quieter level takes
    effect at the first revision rather than at the first line.
  - Holding the early lines back until the first revision was rejected. It needs a buffer for lines
    that a failed start never writes, and a start that stops early is when those lines matter most.

## ADR-086: The web console is phase 10, and the phases after 09 move up by one (supersedes part of ADR-018)

Decided 2026-10-18, at the maintainer's call. The web console, `tadoru-console`, is a separate
repository. It reached the end of its own phase 04, and its pages wait for the server. Issue
#323 lists 28 changes to the API that it waits for. This replaces the point of ADR-018 that phase
08 gives the management API its TLS listener. The rest of ADR-018 stands.

- **Context:** The work order is the order of the directory names. Zone replication was phase 10,
  and the five phases after it come before the console in that order. In that order, the console
  waits for clustering, DHCP and plugins, which it does not need. ADR-018 gave the TLS listener to phase
  08, but no feature, task or exit criterion of phase 08 builds it (gap A2 of
  `docs/99-reference/admin-portal-gaps.md`). The console is the first user of that listener.
- **Decision:**
  - A new phase 10, `10-web-console/`, holds the server side of the console: the listener with
    TLS, the console files in the binary, and the changes to the API that the console waits for.
  - The phases after 09 move up by one, directories and milestones with them:

    | Phase                               | Before | After |
    | ----------------------------------- | ------ | ----- |
    | Zone replication                    | 10     | 11    |
    | DNSSEC signing                      | 11     | 12    |
    | Clustering                          | 12     | 13    |
    | DHCP                                | 13     | 14    |
    | Authentication and authorization    | 14     | 15    |
    | WASM plugins                        | 15     | 16    |
    | Ops polish and stretch goals        | 16     | 17    |

  - Phase 10 builds the TLS listener of the API, not phase 08.
  - A change that the console waits for, and that needs an engine of a later phase, stays with
    that phase: the routes between nodes with clustering, and the DHCP routes with DHCP. The zone
    routes stay with phase 09, which already designs them.
- **Consequences:**
  - The entries above this one keep the old numbers, because this log is append-only. In an entry
    before ADR-086, a phase from 10 to 16 means the phase one higher in the table. A directory
    such as `12-clustering/` moves the same way. A "Superseded" line added to an older entry uses
    the new numbers. Every other page of `docs/` and the code comments use the new numbers.
  - The GitHub milestones keep their numbers in the URL and change their titles. The issue of each
    moved phase changes its `NN.00` the same way.
  - Phase 08 stays the current phase. Phase 10 starts after phase 09, as the work order says.
- **Superseded in part by ADR-101:** the reading of the numbers in older entries. ADR-101 moves
  the phases after 10 up by one more, and its rule says how to read each older number.

## ADR-087: The kernel's word on the socket also proves an operator for the zone routes (extends ADR-025)

Decided 2026-10-19, with the zone routes of `09-authoritative-zones/07-zone-types.md`.

- **Context:** ADR-025 admits the kernel's peer credential on the socket for the configuration
  routes and the revisions routes. ADR-031, ADR-032 and ADR-041 extend it to the blocklist routes,
  the switch of blocking and the cache routes, and each names the routes it covers. The zone routes
  of phase 09 are none of these. The commands `tadoru zone list`, `create`, `delete`, `enable`,
  `disable` and `export` against a running server need them (`07-zone-types.md`,
  `04-zone-files.md`). Without the socket, each of these needs an account. The question is what
  each route gives the uid that the socket admits, which already owns the configuration root and
  the state root.
  - The reads give nothing new to read. `tadoru zone export` reads the active generation with no
    server and no account, and the journal of a dynamic zone is a file of the state root. The
    routes give the head with the journal applied in one consistent read.
  - `POST /api/zones` makes a zone whole: `zone.toml` and `records.zone` in one revision. The uid can
    write the same directory into the configuration root, and the watcher applies it as one
    revision.
  - `DELETE /api/zones/{id}` deletes a zone whole. The uid can delete the directory, and the
    refusal of a hand edit lets a whole zone go (`06-freeze-thaw.md`).
  - `PATCH /api/zones/{id}` changes `zone.toml` alone, and never `name` or `kind`. The watcher takes
    the same edit of `zone.toml`.
  - The freeze and the thaw are refused offline while a server runs (`06-freeze-thaw.md`), so the
    routes are their only way against a running server. The uid can stop the server and run
    `tadoru zone freeze` and `thaw`.
  So each route does what the uid can do with the files of its roots or with the server stopped,
  and each refuses what the watcher and the command applier refuse, such as a hand edit of a
  dynamic zone or a change of a frozen one. The route is the narrower form of each power.
- **Decision:**
  1. The peer credential proves a caller for these routes, and for no other route:
     `GET /api/zones`, `GET /api/zones/{id}`, `GET /api/zones/{id}/records`,
     `GET /api/zones/{id}/export`, `POST /api/zones`, `DELETE /api/zones/{id}`,
     `PATCH /api/zones/{id}`, `POST /api/zones/{id}/freeze` and `POST /api/zones/{id}/thaw`. The
     reads take `reader_or_socket`, and the writes take `writer_or_socket`. `HEAD` of a read route
     follows its `GET`. The record change of `POST /api/zones/{id}/records` is not in the list. It
     changes records rather than files, and its own ADR decides. A route of this list that later
     takes a kind of zone that it does not take today, such as a secondary, decides again too.
  2. The rest of ADR-025 applies unchanged. Two uids count: the uid that the server runs as, and
     root. The role is `operator`. A credential that arrives wins over the kernel's word, in any
     `Authorization` header and in any `Cookie` header of the request. A write that becomes a recorded
     command records the actor as `uid:<n>` of the peer, such as `uid:998` or `uid:0`, as ADR-025
     says for the configuration routes. A refusal of a check before the change, such as a key of
     `zone.toml` that the route does not take, records no row where the request has no key, and one
     failed row under its identifier where it has one, so a retry with that key gets the same
     refusal. A write that changes nothing records no row.
  3. The command line follows points 5 and 6 of ADR-025. It sends no `Idempotency-Key`, and the
     server derives the identifier from the change and the running revision. So a bare retry is one
     command while the revision has not moved, and a change that landed moves it. `tadoru zone
     enable` and `disable` send the revision that they read as `If-Match`, so a retry after a change
     that landed gets `409` with the current revision. `create`, `delete`, `freeze` and `thaw` send
     none: a create refuses a zone that exists, a delete refuses a zone that is gone, a freeze
     refuses a frozen zone and a thaw refuses a zone that is not frozen. So a retry after a lost
     answer gets that refusal, and the command line says that the change can have landed. The routes
     keep every other rule of a write: the command write path (ADR-005) and the refusal of a frozen
     zone.
- **Why not a token for these:** ADR-031 gave the reason. A token is right for a program and wrong
  for a person at a shell. The workflow is "I am on the machine, and I want this zone listed, made,
  changed or out". An account for that only moves the operator to the files of the roots, which do
  the same with fewer checks.
- **Consequences:**
  - The commands that the Context names work against a running server with no account.
    `tadoru zone change` is not among them, because it uses the record route of point 1.
    `tadoru zone import` against a running server is not among them either: no route of this list
    takes an imported master file or replaces the records of a zone that exists, so the import waits
    for one (`04-zone-files.md`).
  - Any program that runs as one of the two uids can use these routes with no credential. That is
    ADR-025's premise: such a program owns the roots already.
  - A container that reaches the socket without the state root would gain durable zone changes that
    converge on every node, the wider form of this power. ADR-036 keeps the runtime directory on
    the image's own layer, so no second container mounts it.
  - Clustering (phase 13) decides how a write that a secondary takes reaches the primary. A peer
    credential is the word of the secondary's kernel alone, so it does not travel to the primary
    as proof. That decision covers every socket route, the configuration routes of ADR-025 too.
  - When a TCP listener arrives with TLS (ADR-018), this does not travel with it, for ADR-025's
    reason. The kernel has nothing to say about a caller on a network address.
  - `crates/api/src/zones.rs`, `zone_changes.rs`, `03-config-store-and-api/09-http-api.md` and the
    test that a socket caller needs a credential change with this decision.

## ADR-088: The management API gets two TLS listeners, with the node's certificate and its own ports

**Point 3 is amended by ADR-343 and ADR-344**: a PKCS #12 file and a certificate that the node
makes are sources of the certificate of the node too. **The reason of the rejected option** of a
certificate that the server makes itself **is superseded by ADR-344**: an operator can turn one on.
The server still makes none where no source is named. Kept as written, because this log is
append-only.

Decided 2026-10-19, with `10-web-console/01-console-listener.md`. It lifts the refusal of `api_listen` in the way that ADR-018 foresaw, and it decides the
three questions that ADR-018 left open: how many listeners, which certificate, and whether the
console shares port 443 with DNS over HTTPS (DoH).

- **Context:** ADR-018 refuses `api_listen` until the listener carries TLS, and ADR-086 gives that
  listener to phase 10. The web console is a static export with no server of its own (console
  ADR-001). It needs an origin that serves its files and the API together, so the browser calls
  `/api` with no CORS (cross-origin resource sharing). Console ADR-004 asks for two listeners,
  `console_listen` and `api_listen`, and says that the server's ADR wins where the two disagree.
  The node already has one certificate, from two files (ADR-059) or from ACME. It already has a
  TLS listener on port 443 where DoH runs. A homelab often forwards port 443 of its router to that
  listener, so a phone outside the house reaches DoH.
- **Decision:**
  1. `node.toml` gains `console_listen` and `api_listen`. Each is a list of addresses, empty by
     default. An empty list binds no port. `console_listen` serves the console files and every
     route under `/api`. `api_listen` serves the routes under `/api` alone. The default ports are
     8443 and 8453.
  2. Both always carry TLS. No setting serves either of them over plain HTTP.
  3. Both serve the one certificate of the node: the source of ADR-059 or the certificate that
     ACME orders. A non-empty list needs a certificate source. A console under a host name of its
     own puts that name on the same certificate, in `acme_names` or in the files.
  4. Neither list shares an address and port with another listener, DoH included. One TCP
     address and port serves one protocol, as the other listeners already say. The console can
     take port 443 on an address where `https_listen` does not.
  5. A wildcard address is refused in both lists. The operator names the interface that reaches
     the API.
  6. A request over TCP carries none of the trust of the socket. ADR-025, ADR-031, ADR-032,
     ADR-041 and ADR-087 already say that the kernel's word does not travel. This decision makes it
     the rule of the code: a TCP listener inserts no peer credential into a request.
  7. No CORS. No answer carries an `Access-Control-` header, and `OPTIONS` answers 405.
  8. The session cookie gets `Secure` on both listeners. The socket keeps it without the flag.
  9. The `api` crate holds the two listeners, their TLS configuration and their handshake. It does
     not depend on `server`. The listeners answer no TLS-ALPN-01 challenge, and the configuration
     refuses `acme_challenge = "tls-alpn-01"` where one of them takes port 443. So the authority
     never meets a listener that cannot answer it.
  10. `api_listen` changes from one string to a list. The reader still takes the old string form,
      so a hand-written `api_listen = ""` in an active generation does not stop a start.
- **Why not the alternatives:**
  - **One listener on port 443 for DoH and the console.** One port and one public certificate is
    the simplest setup for a phone and a browser outside the house. But a DoH listener is meant
    for strangers: `encrypted_allow_recursion` is often every address, so that a phone works from
    anywhere. The login page of the management API then faces the whole internet on the port that
    every scanner tries first. The two also want different rules on one socket. DoH takes 1000
    connections, bodies of 64 KiB and its own proxy header rules. The console takes a strict
    policy, cookies and a body limit per route. A listener that sends each path to one of two
    services can keep the DNS path clear of axum, so ADR-001 does not forbid it. The reasons
    against it are the exposure and the operation. An address that is open to strangers for DoH
    is then open to them for the login page too. One firewall rule cannot tell the two apart.
  - **One port, split by the server name of the handshake (SNI).** Two host names on one port 443,
    one for DoH and one for the console. SNI is routing data, so a choice by it is sound, and many
    proxies work that way. But both services are still on one address, so a stranger who reaches
    DoH reaches the login page by sending the other name. The exposure is the same as one
    listener, with a shared accept loop and a table of names to keep in step.
  - **`console_listen` alone, with the API on it.** A script reaches the API there too. But a build
    without the console then has no TCP door at all. A network of scripts and a network of browsers
    also cannot get two addresses with two firewall rules.
  - **A certificate of its own for the console.** Two certificate sources double the slots, the
    generation lock of ACME, the health entries and the reload. One certificate can carry both
    names, because the server ignores SNI.
  - **A certificate that the server makes itself where no source is named.** A browser warns on
    every visit, and an operator who clicks through the warning once clicks through it for an
    attacker too. A node with no certificate keeps the socket.
  - **A wildcard address.** TCP can serve one, unlike UDP (ADR-035). But it reaches every interface,
    also the WAN side of a router that the operator forgot. The listener is the management API, so
    the operator names the network.
  - **The handshake of `server::tls`.** It knows the challenge table and the DNS metrics. `api`
    then depends on `server`, and `server` depends on `pipeline`. The architecture forbids `api`
    to depend on `pipeline`. A handshake of about 40 lines in `api` costs less than that edge.
  - **Keep `api_listen` a string.** A dual-stack node then picks one family for its API, and the
    two doors have two shapes. The list costs one bump of `info.version` (ADR-020), because
    `GET /api/node` changes the type of a field.
- **Consequences:**
  - ADR-018 is met, not reversed. Its refusal of `api_listen` goes, because the listener carries
    TLS.
  - A node that names neither list has the doors that it has today: the socket alone.
  - A browser by the IP address of the node gets a warning where the certificate holds names
    alone. The manual tells the operator to open the console by a name of the certificate.
  - A cookie is not isolated by port (RFC 6265 section 8.5). Another web service on the same host
    name receives the session cookie for a path under `/api`. The manual tells the operator to give
    the console a host name that no other web service shares.
  - Managing the server from outside the house needs a second forwarded port, or a VPN. That is
    the cost of keeping the login page off port 443 of DoH.
  - `01-architecture.md` gains the rule that `api` holds the listeners of the management API and
    never depends on `server`. The `description` of `api` changes.
  - The descriptor budget of `packaging/` counts each address of the two lists.

## ADR-089: `api_trust` names the proxies of the API, and failed attempts count per address

Decided 2026-10-19, with `10-web-console/01-console-listener.md`. It supersedes part of ADR-018. This replaces two sentences of the Consequences of
ADR-018: "`X-Forwarded-For` handling stays unbuilt" and "The failed-attempt limit counts per
identifier rather than per address". The rest of ADR-018 stands.

- **Context:** ADR-018 left both unbuilt, because nothing reached the socket through a proxy and a
  socket has no address. The TLS listeners of the management API change both facts. A caller has
  an address, and a homelab often puts Caddy, nginx or Traefik in front of every web service. Today
  a login counts its failures under `uid:<n> <name>`. Over TCP the uid is gone, and a count per
  name alone lets any stranger lock `admin` out. That is gap S2 of
  `docs/99-reference/admin-portal-gaps.md`. A count per address lets each stranger lock out only
  the users who share its address. Behind a proxy, though, every user has the address of the
  proxy, so one stranger behind it locks out everybody. ADR-033 says that a claim counts only from
  a trusted sender, and `http_trust` already names the proxies that DoH believes. Two more facts
  shape the counts. `Attempts::allow` counts an attempt on the way in, so a hundred guesses at once
  cannot all pass before one is counted. And a console polls every 15 seconds with a good session.
  A count that a success adds to and never takes back then locks the console out of itself.
- **Decision:**
  1. `node.toml` gains `api_trust`, up to 16 addresses or subnets of reverse proxies, and
     `api_client_header`, the header that they name a client in. `api_trust` is empty by default,
     and the header is `X-Forwarded-For`. Entries of `api_trust` that together hold every address
     of a family are refused, the rule of `proxy_protocol_from`.
  2. For each request from a peer in `api_trust`, the TLS listeners of the API read the last
     address of the last field of that header. That entry is the one that the proxy wrote. A proxy
     that sends no such header, or no single address in it, gets 400 with the problem type
     `proxy-header`. The address is a fact of the request, not of the connection, because a proxy
     carries many users on one connection.
  3. From any other peer, the header changes nothing, and the peer is the client.
  4. Failed attempts fall in two classes, each with its own keys: logins (a password, a setup
     token, the current password of a change) and credentials (a token, a session).
  5. Over TCP, each class counts per prefix of the client: the whole IPv4 address, or the first 64
     bits of an IPv6 address, 30 a minute. A second key counts per IPv6 `/48`, 120 a minute. A login
     also counts per name and prefix, 10 a minute. A token or a session also counts per identifier,
     10 a minute, as today.
  6. Each key holds the failures that are done and the reservations in flight. A check takes the
     keys of one attempt under one lock. Only where every key is under its limit does it reserve
     one on each, and it returns a `Reservation`. A `Reservation` ends in one of three ways.
     `failed` turns it into a failure. `succeeded` takes it back. A drop takes it back and counts
     nothing. A drop covers a busy server, an error of the store and a cancelled request.
     A success also clears the failures that are done on the key of its name or identifier. It
     leaves the reservations of other attempts, and the failures on a key of an address. So the
     limit of a name is the ten that the constant says.
  7. A login checks every key of its class before it waits for the hashing permit.
  8. A credential that proves no caller gets 401 on every protected route and on the open health
     route, and it counts. A request with no credential gets liveness alone from the health route.
     The other open routes read no credential, so a dead cookie never stands between a user and a
     new login.
  9. The socket keeps `uid:<n> <name>` and has no key of an address. Points 4, 6 and 7 hold there.
  10. The listeners of the API read no PROXY protocol header.
- **Why not the alternatives:**
  - **`http_trust` for both.** One list of the proxies of this node is less to write. But the two
    lists grant two powers. A proxy in `http_trust` names the DNS client of a query, and it is
    exempt from the connection cap of DoH. A proxy in `api_trust` names the address that the
    failed logins of the management API count under. An operator can put a public proxy in front
    of DoH and keep the console on the LAN. One list then trusts the public proxy for both.
  - **One fixed header.** Most proxies send `X-Forwarded-For`, but DoH already takes a header
    setting for a proxy that sends `X-Real-IP`. The same shape on both is one rule to learn.
  - **`Forwarded` of RFC 7239.** It carries quoted IPv6 addresses, ports and names that hide an
    address, which `08-encrypted-transports/02-doh.md` rejected for the same reasons.
  - **A count per name across addresses.** It lets any stranger lock that name out for everybody,
    which is gap S2 over the network.
  - **A count per prefix alone.** It bounds a stranger to 30 failures a minute. The key of a name
    narrows the guesses at one name to 10 of those.
  - **A key per IPv6 address, or per `/64` alone.** One host has a whole `/64`, and a home
    connection often has a `/56` or a `/48`. A key per address gives an attacker 2^64 fresh
    counts. A key per `/64` alone gives one with a `/48` 65536 of them.
  - **A count only on a failure.** Then a hundred guesses at once all pass the check before the
    first failure is counted, which is the race that counting on the way in closed.
  - **A count on the way in with no refund.** Then each good request of a console that polls adds
    a count, and the console locks itself out within a minute.
  - **A success that clears the whole key, as today.** Then a good try clears the reservations of
    bad tries in flight beside it, and a mix of good and bad tries passes the limit of an
    identifier. A reservation that a busy server keeps locks out a user who did nothing wrong.
  - **One budget for both classes.** Then a stranger who sends bad tokens to the open health route
    uses up the budget that a login needs.
  - **Liveness for a credential that proves no caller.** A dead session cookie then looks alive to
    the console, and a revoked token looks alive to a monitor. A 401 says what happened.
  - **A trusted proxy without the header counts as itself.** A proxy that somebody set up wrong
    then looks like one user, and every user shares its count, in silence. The 400 shows the fault
    at once. It is the rule of DoH.
- **Consequences:**
  - The open task of `03-config-store-and-api/09-http-api.md` for `X-Forwarded-For` and the task of
    `10-auth-tokens.md` for a count per address close with this.
  - Behind a proxy that is not in `api_trust`, or behind one NAT (network address translation)
    router, every user shares one count of the address. The manual says so beside both settings.
  - A stranger with many `/48`s still reaches the last bound, the four hashing permits of
    `10-auth-tokens.md`. A login then waits up to five seconds and answers 503. The socket is the
    way in that such a stranger cannot reach.
  - An operator who puts every address in `api_trust` lets any machine choose its own address.
    The refusal of a whole family stops the plain form of that mistake, not a list of the wrong
    subnets.
  - The door reads one hop of proxy, as DoH does. Behind two proxies, every user has the address
    of the outer one.
  - The audit rows still carry no address. Phase 15 owns the audit log.
- **Superseded in part by ADR-349:** the wording of point 1, "entries that together hold every
  address of a family". The entries of `api_trust` are refused where they together hold every
  public address of a family, as ADR-349 says.

## ADR-090: The console is one pinned release, unpacked by a script and embedded by a feature

Decided 2026-10-19, with `10-web-console/01-console-listener.md`. The maintainer chose the split of
a script and a build, as RustFS does it, with the pin of this repository. This is the server half of
console ADR-004, which says that the server records it in an ADR of its own.

- **Context:** RustFS takes the newest release of its console at build time. Its script
  `build-rustfs.sh` downloads the zip and unpacks it into a folder, and the crate `rust-embed`
  embeds that folder. So two builds of one commit can ship two consoles. Console ADR-004 asks for
  one pinned build instead. The console repository, `Tadoru-DNS/tadoru-console`, publishes each
  release as a zip file with its SHA-256, and its build is reproducible (console `05-release.md`).
  The names of its files hold the route groups of the console, such as `(dashboard)`. The same zip
  holds `csp-hashes.json`, the hashes that the content security policy of the server must carry
  (console ADR-017). A developer of the server, and the CI of every pull request, build without a
  network and without the console. This repository has no release workflow yet.
- **Decision:**
  1. `crates/console-files/console.toml` is the pin. It holds the version, the URL and the
     SHA-256 of one release, and a list of every file of that release with its own SHA-256. A new
     console is a commit that changes the pin.
  2. `scripts/fetch-console.sh` downloads the pinned zip with `curl`, checks its SHA-256 against
     the pin, and unpacks it with `unzip` into a fresh directory. It renames that directory onto
     `crates/console-files/unpacked/`. With `--pin <version>`, it writes a new pin from a release
     and the `.sha256` file published beside it.
  3. The binary has the Cargo feature `console`, off by default. It turns on `api/console`, and
     that turns on the crate `console-files` with its feature `embed`. A build without the
     feature has no console file, and its preflight refuses a non-empty `console_listen`.
  4. `build.rs` fetches nothing and unpacks nothing. With the feature, it reads the directory that
     `TADORU_CONSOLE_DIR` names, or `crates/console-files/unpacked/`. No directory fails the build,
     and the message names the script.
  5. `build.rs` follows no link and takes regular files alone. It computes the SHA-256 of each
     file and compares it with the list of the pin. A file that the list lacks fails the build, and
     so does a listed file that is missing or whose digest differs.
  6. Each path follows the rules of a name: UTF-8 with no control character, `\`, `%`, `?` or
     `#`, no empty segment, and no `.` or `..` segment. Parentheses are allowed. Each extension
     must be in the closed table of types. The bounds are 4096 files and 64 MiB.
  7. `csp-hashes.json` must hold the keys `script-src` and `style-src` alone, with values of the
     form `'sha256-<base64>'` alone. Any other value fails the build, so a console release cannot
     put `'unsafe-inline'` or a host into the policy of the server.
  8. The build measures the policy. It warns past 4 KiB and fails past 16 KiB.
  9. `build.rs` writes a table with `include_bytes!` of each checked file, its type, its tag and
     the policy. No crate embeds the files.
  10. The server serves each file as it is: no rewrite, no prefix and no compression.
  11. Before `console_listen` serves a console, the pin names a console release that reads every
      field of the server in the shape that it has at that time. The last task of the phase moves
      the pin to the console release that takes the final `info.version` of the phase.
- **Why not the alternatives:**
  - **"Latest" at build time, as RustFS does.** One commit of the server then names no console, and
    a test of the server passes against a console that nobody pinned.
  - **The files in this repository.** Each release then adds megabytes of generated JavaScript to
    the history, and a review of a console update reads a diff of minified files.
  - **A download inside `build.rs`.** An offline build and a sandboxed one then fail, and a build
    script that reaches the network is a build that a reader cannot reproduce from the source tree.
  - **A zip reader of our own in Rust, over `flate2`.** It is about 150 lines of a parser that this
    server has no other use for, with its own tests of a format. `unzip` already does that work,
    outside the build. The list of digests then checks every file that `unzip` wrote, so a fault
    of the unpack fails the build rather than reaching the binary.
  - **The `zip` crate.** It is a proven reader, but it is a new dependency for one use at build
    time, with features for formats that this build never reads. The same list of digests makes
    any reader enough.
  - **One digest of the zip alone, checked by the build.** It proves which zip the script fetched,
    and nothing about the directory that the build reads. A file left from an older unpack, or
    added by hand, then enters the binary. The list of each file closes that.
  - **The `rust-embed` crate, as RustFS does.** It walks the folder again by its own rules, apart
    from the checks, so a file that the checks never saw can enter the binary. It guesses a type
    through `mime_guess`, which disagrees with the closed table. And it is a new dependency where
    `include_bytes!` of the checked files does the same.
  - **A policy for each page.** The header is shorter, but the console tests one policy with every
    hash on every page. A page then meets a policy that its own test never sent. It waits for a
    map of hashes per page from the console.
- **Consequences:**
  - `cargo build` and `cargo test` need no download. A build with the feature needs the script
    first, or `TADORU_CONSOLE_DIR`. The script needs `curl`, `unzip` and a SHA-256 tool, and the
    image build installs them in its build stage.
  - A new console is one run of `scripts/fetch-console.sh --pin <version>` and a commit of the
    pin, whose list shows each file that changed.
  - A new kind of file in the console, such as a new image type, is a change of the table of types
    here before the pin can move.
  - The policy carries every inline script hash of the export, so its header grows with the
    console. The manual names the buffer setting of a proxy, such as `proxy_buffer_size` of nginx.
  - The architecture gains the crate `console-files`, which is pure and depends on nothing in the
    workspace. `api` depends on it only with its feature `console`.
  - The image holds the console. A release binary holds it once a release workflow exists. A build
    from source holds it only where the builder asks for the feature.
- **Superseded by ADR-351:** the pin, `scripts/fetch-console.sh`, the list of digests and point 11.
  The server and the console are one repository now, and the build embeds the console that
  `console/` builds. Points 3, 6, 8, 9 and 10 stay, and points 4, 5 and 7 stay in the form that
  ADR-351 gives them.

## ADR-091: A session reads back its own forgery token

Decided 2026-10-19, with `10-web-console/02-session-and-node.md`.

- **Context:** A browser session is an `HttpOnly` cookie and a forgery token
  (`03-config-store-and-api/10-auth-tokens.md`). Only the answer of `POST /api/session` carries the
  token, and a change made with the cookie must echo it in `x-csrf-token`. The web console keeps
  the token in the memory of the page and nothing secret in web storage (console ADR-003). So a
  reload or a new tab loses the token. Every change then answers 403 until the user logs in again,
  and an edit that was not saved is lost (gap E3). The console needs a way to get the token back
  with the cookie alone.
- **Decision:**
  1. `GET /api/session` answers the identity of the session of the cookie, with its forgery token
     and its `expires_at`. It is the shape of the login answer, `Identity`.
  2. It takes a session cookie alone. A bearer token gets 400. With no usable session, the answer is
     401. The socket proves nobody here, because the route is not a configuration route or a
     revisions route of ADR-025.
  3. The answer, and the answer of the login, send `Cache-Control: no-store` and `Vary: Cookie`.
  4. The read does not move the end of the session. A session lasts eight hours from the login.
  5. No listener of the API sends a CORS header that admits another origin. This was true by
     construction on the socket. It is now a rule that `console_listen` and `api_listen` keep
     (`01-console-listener.md`), and a test holds it.
- **What this gives away:** the read widens what two attackers can do, and the decision accepts
  it.
  - *A stolen cookie.* Today a cookie without its forgery token can read and cannot change
    anything. With the read, the cookie alone gets the token, so a stolen cookie is a whole session
    that writes, until it ends.
  - *A script in a page of the console.* Today such a script has the token only in the tab that
    logged in, and `frame-ancestors 'none'` keeps it from framing that tab. With the read, a script
    in any page load of the console has the token.
  The OWASP cheat sheet on forgery says that a script in the page defeats every defence against
  forgery. So the second cost follows from a cost that is already there. Both costs rest on the
  controls that keep the cookie and the script out, not on the token:
  - The cookie is `HttpOnly`, `SameSite=Strict`, and `Secure` on a listener with TLS.
  - The session ends eight hours after the login. A logout or a new password ends it at once.
  - The content security policy of feature 01 runs no script that the console build did not hash.
    The console writes no HTML from data.
  - Point 5 keeps a page of another origin from reading the answer.
  - Point 3 keeps the token out of every cache.
- **Why not the alternatives:**
  - *The token in `sessionStorage`.* Console ADR-003 refuses it: any script in the page reads web
    storage, and the token then outlives the memory of the page. It also does not cover a new tab.
  - *A cookie the page can read, the double-submit pattern.* It needs a second cookie that is not
    `HttpOnly`. Any script of the page reads it, and a stolen cookie jar holds both cookies.
  - *A token that the server derives from the cookie, such as an HMAC of the session id.* It gives
    the same answer to the same question, with a key to keep, and the same two costs.
  - *A new login after each reload.* That is the state today, and it loses the unsaved edits that
    the console exists to keep.
- **Consequences:**
  - A reload keeps the session, and a new tab shares it.
  - Tests hold the controls of this server: the flags of the cookie, no CORS header on any answer,
    and `no-store` on both answers that carry the token. Feature 01 holds `Secure` and the policy.
  - A proxy that ignores `no-store` keeps one copy per cookie, because of `Vary: Cookie`. Whoever
    runs such a proxy in front of the console runs a proxy that stores secrets. The manual says so.
  - A session that grows with each request stays a separate decision. This one does not make it.

## ADR-092: A `PATCH` replaces an array of tables whole, as `[[name]]` blocks

Decided 2026-10-19, with `10-web-console/03-settings-forms.md`.

- **Context:** `server.toml` holds two arrays of tables, `[[forward]]` and
  `[[negative_trust_anchor]]`, and `blocking.toml` and `clients.toml` hold more. `PATCH` refuses a
  JSON object, so these change only through a `PUT` of the whole text (gap C3). The web console
  edits in forms and never sends a file (console ADR-008), so it cannot change a forward at all.
  `05-storage-layout.md` says that a program edits a file with `toml_edit`, so comments and layout
  survive. The open task of `03-config-store-and-api/09-http-api.md` planned to write each array as
  one inline line, `forward = [{ ... }]`, and named the cost: the blocks that a person wrote come
  back as one long line.
- **Decision:**
  1. A JSON array of objects replaces the whole array, for a setting that its rule marks as an
     array of tables, and for no other setting. This is the rule of JSON Merge Patch for an array
     ([RFC 7396](https://datatracker.ietf.org/doc/html/rfc7396) section 2). An array of objects
     for any other setting is refused.
  2. An array equal to the array of the file changes nothing. Both sides are compared by value,
     after the default of each rule fills each key that an entry leaves out. The text stays as it
     is, and a change with no `Idempotency-Key` spends no revision.
  3. Otherwise the write puts `[[name]]` blocks in the file, not an inline array. The keys of each
     block come in the order of the rules of its table. A key at its default is left out, unless
     the entry at the same place of the old array wrote it.
  4. The comment lines above the n-th block of the file stay above the n-th new block, for each
     place that both arrays have. The comment lines inside a block are lost. An array that becomes
     empty keeps the comments above its first block.
  5. An empty array, and `null`, take every block out of the file.
  6. A `PATCH` cannot change one entry. `If-Match` keeps two writers from replacing each other.
- **Why not the alternatives:**
  - *An inline array.* It keeps no comment either, and it turns the form that the default file and
    the manual teach into a line a person cannot read.
  - *A change of one entry by its index, such as `forward[1].to`.* Another writer can add an
    entry above it, and the index then moves. `If-Match` refuses the whole change in that case
    anyway. A forward has no identifier to name it by.
  - *Matching the old blocks to the new ones by their content, such as by `suffix`, to keep the
    comments inside each.* A change of the `suffix` then loses the comment, and a reader cannot
    predict which comment stays. The rule by place is one sentence, and the manual can state it.
- **Consequences:**
  - The forwarders form of the console works with one `PATCH`.
  - A form that sends the array it read, with each default filled in, changes nothing and keeps
    every comment (point 2).
  - A real change of an array loses the comment lines that a person wrote inside its blocks. A
    person who keeps notes there uses `PUT` or `tadoru config edit`, which keep the text as
    written. The manual says so.
  - `05-storage-layout.md` gains one sentence beside its rule of `toml_edit`: a `PATCH` that changes
    an array of tables keeps the comments above each block by its place, and loses the comments
    inside a block.
  - The same code serves the arrays of tables of `blocking.toml` and `clients.toml`
    (`05-blocking-and-clients.md`).

## ADR-093: The kernel's word on the socket also proves an operator for the routes of `blocking.toml` and `clients.toml` (extends ADR-025)

Decided 2026-10-19, with the design of `10-web-console/05-blocking-and-clients.md`.

- **Context:** ADR-025 admits the kernel's peer credential on the socket for the configuration
  routes and the revisions routes. When it was written, the configuration routes were
  `/api/server` and `/api/node`. ADR-031, ADR-032, ADR-041 and ADR-087 each extend it by name, and
  the comment on `GET /api/clients` reads ADR-025 as those two paths alone. Phase 10 adds the routes
  of `blocking.toml` and `clients.toml`. Without the socket, `tadoru config apply blocking.toml`,
  `config edit` and `config show` against a running server need an account. Today they are refused
  (`route_of` in `tadoru/src/cli.rs`), and the operator stops the server or edits the file by hand.
  The question is what each route gives the uid that the socket admits. That uid already owns the
  configuration root and the state root.
  - The reads give nothing new. The uid reads both files in the configuration root.
  - `PATCH` and `PUT` change one configuration file. The uid can write the same file into the
    configuration root, and the watcher applies it as one revision.
  - The dry run checks a change and records nothing. `tadoru config validate` does the same
    offline.
  So each route is the narrower form of a power that the uid has. Each route also keeps every check
  of the write path, which a hand edit meets only at the watcher.
- **Decision:**
  1. The peer credential proves a caller for these eight routes, and for no other route:
     `GET /api/blocking`, `PATCH /api/blocking`, `PUT /api/blocking`, `POST /api/blocking/check`,
     `GET /api/clients`, `PATCH /api/clients`, `PUT /api/clients` and `POST /api/clients/check`.
     The reads take `reader_or_socket`, and the changes and the dry runs take `writer_or_socket`.
     `HEAD` of a read follows its `GET`.
  2. `POST /api/blocking/refresh` and `GET /api/blocking/search` are not in the list. No command of
     the command line uses them, and ADR-025 extends the socket for a command, not for a route. A
     later command that needs one of them decides again.
  3. The rest of ADR-025 applies unchanged. Two uids count: the uid that the server runs as, and
     root. The role is `operator`. A credential that arrives wins over the kernel's word, in any
     `Authorization` header and in any `Cookie` header. A write that becomes a recorded command
     records the actor as `uid:<n>`.
  4. The command line follows points 5 and 6 of ADR-025 for the two files. `tadoru config apply`
     sends no `If-Match` and no `Idempotency-Key`. `tadoru config edit` sends the revision that it
     read. Superseded in part by ADR-337: `tadoru blocklist import` sends a random
     `Idempotency-Key`.
- **Why not a token for these:** ADR-031 gave the reason, and it holds. A token is right for a
  program and wrong for a person at a shell. An account for these routes moves the operator to the
  files of the roots, which do the same with fewer checks.
- **Why not read ADR-025 as covering them already:** the two files are configuration files, so a
  reading of "the configuration routes" covers them. The code reads ADR-025 as two paths. A
  decision that a later reader has to infer is one that stops meaning anything, which is what
  ADR-031 said about its own case.
- **Consequences:**
  - `tadoru config apply`, `config edit` and `config show` work against a running server for
    `blocking.toml` and `clients.toml`.
  - `GET /api/clients` takes the socket, which it refuses today. The comment above it in
    `crates/api/src/routes.rs` changes with this decision.
  - Any program that runs as one of the two uids can use these routes with no credential. That is
    ADR-025's premise: such a program owns the roots already.
  - A process that hands its connection to the socket to another process hands this trust with it,
    as ADR-025 says of a handed-over socket. A bridge from TCP to the socket does that for every
    caller that reaches the bridge. Nothing that the project ships runs such a bridge.
  - A container that reaches the socket without the configuration root gains durable changes of
    both files, which converge on every node. ADR-036 keeps the runtime directory on the image's
    own layer, so no second container mounts it.
  - When a TCP listener carries the API with TLS (ADR-018, ADR-086), this does not travel with it,
    for ADR-025's reason. The kernel has nothing to say about a caller on a network address.
  - `03-config-store-and-api/09-http-api.md` lists the routes that take the socket, and gains these
    eight.

## ADR-100: The doors of the management API take TLS 1.3 alone

Decided 2026-10-20, with the task `api::tls` of `10-web-console/01-console-listener.md`.

- **Context:** ADR-088 gives the management API two TLS listeners, the doors. The design took TLS
  1.2 and TLS 1.3, the defaults of rustls, as DoT and DoH do. Review of the handshake found that
  rustls 0.23 ages no TLS 1.2 session. Its cache of sessions keeps an entry by count and never by
  age. Its ticket key turns only when a ticket is used, so after a quiet week the old key still
  opens a ticket. A renewed TLS 1.2 ticket keeps the master secret of the first handshake. So a
  TLS 1.2 client can resume a session of any age, and RFC 9325 section 3.4 asks for a bound. A TLS
  1.3 ticket carries its age, and a resumed TLS 1.3 connection derives new secrets.
- **Decision:** the doors take TLS 1.3 alone. They keep tickets, from a ticketer of their own, and
  no cache of sessions.
- **Why not keep TLS 1.2 and bound it:** a bound needs a ticketer of our own that reads the age of
  the first handshake, and a cache that ages. That is code of the TLS layer, which ADR-001 leaves to
  rustls. The doors serve a browser and `curl`, and every current one speaks TLS 1.3.
- **Why not TLS 1.2 without resumption:** rustls offers no switch for that. It would need the same
  ticketer of our own, to refuse a TLS 1.2 ticket.
- **Consequences:**
  - A client that speaks TLS 1.2 alone fails the handshake of a door, and counts as `protocol`.
  - DoT and DoH keep TLS 1.2, for older phones (`08-encrypted-transports/01-dot.md`). Their cache of
    sessions has the same unbounded age, which a task of `01-dot.md` takes.
- **Superseded in part by ADR-175:** the two points "Why not keep TLS 1.2 and bound it" and "Why
  not TLS 1.2 without resumption". A store of sessions that ages bounds TLS 1.2, with no ticketer
  of our own. The decision stands: the doors take TLS 1.3 alone.

## ADR-094: Every writer of a zone leaves room for its checkpoint

Decided 2026-10-20, with the first task of `09-authoritative-zones/10-dynamic-updates-later.md`.
ADR-095 is held for the record change of the API, which waits for this decision.

- **Context:** a checkpoint writes the zone at its head as `records.zone` in a generation
  (ADR-070). The generation holds one master file to 16 MiB and the whole configuration to
  256 MiB. A change of records makes no generation, so no writer of a journal checks either cap.
  Three writers can grow a zone until its checkpoint no longer fits: an update, the record of an
  ACME challenge, and later the record change of the API. The checkpoint then fails, it is tried
  again, and the journal grows with nothing to stop it. The export of a zone does not add up
  record by record: `$TTL` and the widths of its columns follow the whole zone. Drafts 2 and 3 of
  the record change failed on that (AD2-001, AD3-001). The 256 MiB is also a sum over every zone,
  so a check of one zone alone does not hold it.
- **Decision:**
  1. The bound E of a zone is an upper bound of its export that adds up record by record. It is
     the sum of these parts:
     - the apex, and 25 octets for `$ORIGIN` and `$TTL`
     - for each record, served or turned off, its master line and 64 octets, and 512 more for the
       SOA
     - for each ANAME target, its owner, its target and 80 octets

     The 64 octets cover the widest columns that the export pads, and the 512 cover the lines of
     the numbers of a SOA. A change carries the bound: the bound after is the bound before, less
     each record that leaves, plus each record that joins (`zone::Zone::text_bound`,
     `zone::Change::text_bound_after`). The change carries records alone. A writer that changes
     the ANAME sets of a zone carries their lines too.
  2. The room of a zone past its file is what its checkpoint can add to the files of the running
     revision:
     - A zone with a transaction past its base, which the snapshot serves whole, takes its bound
       less its `records.zone`. Where the file is larger, it takes none.
     - A zone held stopped or at its files, a zone that the running revision lists as unmarked,
       one whose head did not settle, and one that the snapshot does not serve take one whole
       master file less their `records.zone`. The zone served can lack part of their journal.
     - Any other zone takes none.

     The room of the set is every file of the running revision, plus the room past its file of
     each zone.
  3. A change passes where the zone after fits one master file by its bound, and the set after
     fits the whole configuration. Otherwise only a change whose zone after writes a shorter
     export passes, where that export fits one master file and the set. So a zone past a cap by
     its loose bound can shrink, and its text never grows there. A zone past a cap by its export
     takes no change of records: its operator freezes it, edits its files and thaws it. The check
     runs in `apply_update`, after the zone after is built and before the checks across files. So
     every writer of a change of records meets it.
  4. The refusal of a zone past one master file is final: a client update gets REFUSED and its row
     is stored failed, and the record of an ACME challenge is refused for good. A set past the
     whole configuration waits for the checkpoints of the zones with updates, which each free
     their room. Those zones are noted due. A client update gets REFUSED, and the record of an
     ACME challenge is tried again.
  5. A bound that is less than the records that a change removes drifted from its zone. The change
     is refused, and the next update counts the bound again.
  6. A checkpoint keeps the layout of the file where the kept text fits one master file, and what
     the other zones leave of the whole configuration with their room counted. Otherwise it writes
     the export, which the bound holds, and logs once that the layout was not kept.
  7. The bound of a zone is counted record by record once. It is kept under the place of its head,
     the digest of its journal up to that place, and the digests of its `records.zone` and its
     `zone.toml`. A revision that changes none of them keeps it, and a checkpoint keeps it under
     the file that it writes. Each update carries it from there.
- **Why this is enough:** a checkpoint writes the export, which its room holds, or a kept text that
  the room of the other zones leaves space for. The zone then has nothing past its base, so it
  counts its new file alone. So the room of the set never passes the whole configuration at a
  checkpoint. Each bound fits one master file, and the room of the set fits the whole
  configuration. While both hold, every checkpoint fits, in any order.
- **Why not the exact size of the checkpoint:** the text that a checkpoint writes is known only by
  building it, which costs seconds to minutes under the lock of the applier in a large zone. A
  bound per record costs one master line per record of the change.
- **Why not a check of each zone alone:** two zones can each fit against the file of the other, and
  the second checkpoint then passes 256 MiB.
- **Consequences:**
  - The bound is loose. A record of type A counts about 100 octets, so 16 MiB holds about 160,000,
    more than the 100,000 records that a zone holds. A TXT record of 250 characters counts about 350
    octets, so 16 MiB holds about 48,000 of them, where the export of about 60,000 fits. So a zone
    near the cap is refused while its checkpoint still fits.
  - A count of the bound of 99,000 records of type A takes about 60 ms, and their export about
    270 ms, in a release build. The count runs once for a zone, and again only after a revision
    that changes its files. A zone past a cap counts its export twice for each change.
  - A zone held stopped, at its files, or with an unsettled head counts one whole master file.
    Sixteen such zones fill the set, and every update that grows a zone waits until they settle.
  - A generation is not checked against the room of the set. An edit by the operator, a thaw or a
    restore can raise the files so that a later checkpoint of another zone fails. Each update that
    grows a zone is then refused, so the journal stops growing, and the operator makes the
    configuration smaller. A task of `10-dynamic-updates-later.md` checks a generation too.

## ADR-096: A generation is held to the room of the set, and the ways out of a bad revision warn (extends ADR-094)

Decided 2026-10-20, with the task of `09-authoritative-zones/10-dynamic-updates-later.md` that
ADR-094 names.

- **Context:** ADR-094 holds each writer of a journal to the room that each checkpoint needs: one
  master file for a zone, and the whole configuration for the set once each zone with updates is
  checkpointed. It says that a generation is not checked yet, and that a task of
  `10-dynamic-updates-later.md` checks a generation too. A generation can raise the files of the set
  so that the checkpoint of another zone no longer fits. The writers of a generation are not alike:
  - an edit of the operator, a zone made or deleted, and a thaw, which the operator can make smaller
  - a rollback and an adoption, which a restore and a start submit, and the recovery of a staged
    revision, which are the ways out of a bad revision
  - a checkpoint, which binds a zone to its files
- **Decision:**
  1. Every generation counts the room of the set before it is staged, on the files and the zones
     that it serves: every file, plus the room past its file of each zone with a transaction past
     its base. A zone that the generation serves whole counts its bound. A zone held stopped or at
     its files, listed as unmarked, or whose head did not settle counts one whole master file.
  2. An edit of the operator and a thaw are refused where the count passes the whole configuration
     and is larger than the count of the running revision. A generation that does not raise the
     count passes, even past the cap. Where no live snapshot serves the running revision, its count
     is a lower bound from its own files. So the escape stays with the command line and the start.
  3. A rollback, an adoption and the recovery of a staged revision warn and activate, whenever the
     count passes the whole. The refusal and the warning name three kinds of zone: the zones that
     checkpoints free, the frozen zones, whose room waits for their thaw, and the zones that count
     a whole file. They say what frees each kind. The zones with updates are noted due for room,
     which the tick checkpoints whatever their limits say. A frozen zone is not noted due.
  4. A checkpoint is not counted. It never leaves the count past the whole configuration: it keeps
     a text only where it fits what the others leave, and otherwise writes the export, which its
     bound holds.
- **Why warn and not refuse:** a refusal of a rollback or a restore can lock an operator out of the
  way back from a bad revision. They already pass the refusals that read the clock for that reason.
  After the warning, the writers of ADR-094 refuse every update that grows a zone, so the journals
  stop growing. The operator then makes the configuration smaller, or binds the listed zones again.
- **Consequences:**
  - The consequence of ADR-094 that a generation is not checked no longer holds. A restore and a
    rollback can still leave the set past the whole, with a warning. Until the operator makes room,
    a later checkpoint of such a zone can fail, as before this decision.
  - A revision that a build before this check staged is counted at its recovery, and warns.
  - Each generation that changes no zone counts no bound again, because the cache of the writers
    keeps it under the files of the zone.

## ADR-097: The replay trigger of ADR-081 keeps its value, for the replay that is refused and the rate of generations (supersedes the reason of the trigger in ADR-081)

Decided 2026-10-20, with the replay that folds a journal of
`09-authoritative-zones/10-dynamic-updates-later.md`.

- **Context:**
  - ADR-081 makes a zone due for a checkpoint where the work of its replay passes
    `CHECKPOINT_REPLAY`, 4,000,000. The work is the size of the zone after each transaction past its
    base, summed.
  - Its reason was the cost of a replay one transaction at a time. Each transaction built the whole
    zone again. So a start or a generation spent the work at about 7 µs a record, about 28 s per
    zone at the limit.
  - `Zone::replay_all` folds the journal and builds the zone once. A journal that replays costs
    about one build of the zone, plus microseconds for each change: about 0.6 s for a zone of
    100,000 records, with 1, 10 or 100 transactions (`benchmarks.md`).
  - A journal that the fold refuses is judged one by one, so every error stays the same error at the
    same transaction. That replay costs what it cost before the fold, up to the transaction that it
    refuses, after the fold that failed. An upgrade to a build with a stricter rule can refuse the
    journal of every zone that breaks the new rule.
  - ADR-081 asked for the value to be measured again once the fold landed.
- **Decision:**
  - The trigger stays, with the same count and the same value, 4,000,000.
  - It has two reasons now:
    - It bounds the replay that is refused. The fold and then the replay one by one cost about 28 s
      per zone at the limit, as ADR-081 measured. Past twice the limit, they cost about 56 s. The
      bound is soft.
    - It bounds how often a large zone checkpoints, and so the rate of generations, which ADR-081
      accepted. A zone of 100,000 records that keeps its size is due every 41 transactions, and one
      of 10,000 every 401. A small zone is due at the cap of 1,000 transactions of ADR-070. The ten
      kept generations then reach back as far as ADR-081 says.
  - The rest of ADR-081 stands: the work only grows, the caps of ADR-070, the soft bound, and the
    retry of a failed checkpoint.
- **Why not a higher value:** a higher value makes the replay that is refused cost more, in
  proportion. It also changes the rate of generations, which is a choice of its own. Nothing
  measured asks for it. A later change of the value states both costs.
- **Consequences:**
  - A start or a generation whose journals replay costs about one build of each zone, not 28 s each.
  - A zone whose journal the fold refuses still costs up to about 28 s more, or about 56 s past
    twice the limit.
  - The comment of `CHECKPOINT_REPLAY` and the text of the triggers in `05-dynamic-updates.md` give
    these two reasons.

## ADR-101: Console parity is phase 11, and the phases after 10 move up by one (supersedes part of ADR-086)

Decided 2026-10-21, at the maintainer's call. The maintainer compared the console of the reference server
with the phase files, and asked that each of its functions work in the server and in
`tadoru-console`. About 45 of them are in no phase.

- **Context:**
  - Most of the missing functions need no engine of a later phase. Examples are a comment on a
    record, an import of a zone file through the API, the TCP timeouts as settings, a viewer of
    the log, and a DNS client.
  - Some functions are in ops polish, which comes last in the work order. It was phase 17 before
    this entry, and it is phase 18 after it. Examples are
    the DNS client, the proxy for outbound requests and the check for an update. They need no
    engine of the phases before them.
  - The console waits for each of them, because it calls nothing that the API does not serve.
- **Decision:**
  - A new phase 11, `11-console-parity/`, holds the functions of the reference server that no phase plans
    and that need no later engine. It also holds the DNS client, the outbound proxy and the check
    for an update, which leave ops polish.
  - The phases after 10 move up by one, directories and milestones with them:

    | Phase                               | Before | After |
    | ----------------------------------- | ------ | ----- |
    | Zone replication                    | 11     | 12    |
    | DNSSEC signing                      | 12     | 13    |
    | Clustering                          | 13     | 14    |
    | DHCP                                | 14     | 15    |
    | Authentication and authorization    | 15     | 16    |
    | WASM plugins                        | 16     | 17    |
    | Ops polish and stretch goals        | 17     | 18    |

  - A missing function that needs the engine of a later phase goes to that phase. LDAP needs the
    groups of authentication and authorization. A new TSIG secret needs the keys of zone
    replication. A conversion of a zone to another kind needs the secondary kinds of zone
    replication. The local root zone of RFC 8806 is a secondary zone, so it moves from ops polish
    to zone replication.
- **Why not one phase at the end:** the work order puts the last phase after DHCP and plugins. The
  console then waits for both, and needs neither.
- **Why not spread the functions over the phases that exist:** most of them fit no phase. A phase
  that is done stays done, and its exit criteria do not grow.
- **Consequences:**
  - The entries above this one keep the numbers of their own date, because this log is
    append-only. This rule replaces the rule of ADR-086 for reading them:
    - In an entry before ADR-086, and in ADR-086 outside its table, a phase from 10 to 16 means
      the phase two higher.
    - In the table of ADR-086, the column "Before" holds numbers before ADR-086. The column
      "After" holds numbers from 11 to 17 of the next rule.
    - In an entry from ADR-087 to ADR-100, a phase from 11 to 17 means the phase one higher.
    - A directory name in an older entry, such as `12-clustering/`, reads the same way as the
      number at its start. A "Superseded" line added to an older entry uses the new numbers. Every other page of
    `docs/` and the code comments use the new numbers.
  - The GitHub milestones keep their numbers in the URL and change their titles. The issue of each
    moved phase changes its `NN.00` the same way.
  - Phase 11 starts after phase 10, as the work order says.

## ADR-099: The entity tag of a read of the configuration names the record of its revision

- **Context:** a read answers with the revision that it is from in its `ETag`, and a change sends
  it back in `If-Match` (`03-config-store-and-api/09-http-api.md`). The tag was the revision number
  alone. A restore puts the ledger of its archive back. The revision that records the restore is
  the one after the last revision of the archive. That number can be one that the server gave to
  other files before the restore. So a tag from before the restore matched other files after it.
  A change against it then applied over a configuration that the client never saw. Each
  generation record holds a nonce of 16 random bytes, which the version of the records of a zone
  already names (`09-authoritative-zones/07-zone-types.md`).

- **Decision:** the maintainer decided on 2026-10-20 that the tag names the nonce of the record,
  that a bare revision is stale, which reads carry the tag, and that a stale tag stays a 409.
  1. A read whose body is the configuration answers with `ETag: "<revision>.<record>"`. These
     reads are `/api/server` and `/api/node`, as JSON and as text, `/api/clients` and
     `/api/zones/{id}`. `<record>` is 32 lowercase hexadecimal digits: the first 16 bytes of
     `ConfigGeneration::identity`. That identity is a digest of the nonce. A record that an older
     build wrote has no nonce, and its identity is a digest of its stored bytes. So every record
     has one.
  2. A read of state that moves with no new revision carries no tag: `/api/health`, the list of
     the zones, the blocklist sources and their refresh and accept. A strong tag says that the
     bytes stay the same, and those bytes do not.
  3. A row of `GET /api/revisions` carries the tag of its revision in `tag`, made by the same
     function as the header. A refused change has none.
  4. `If-Match` is read as RFC 9110 section 13.1.1 writes it. A bare `*` means whatever is
     current, as no header does. Otherwise it is a list of entity tags over every field line. The
     change applies where one tag of the list is the tag of the running revision, compared
     strongly, byte for byte. `"*"` in quotes, a weak tag, a bare revision such as `"12"`, a
     revision with a leading zero, and a tag of another server never match. The field is read as
     bytes, so a tab and obs-text are read as RFC 9110 allows. A field that is not a list of entity
     tags is a 400.
  5. The applier compares the tags under its lock, with the revision, and not the API before it.
     So a keyed repeat gets its first answer, whatever tag it sends. A keyed stale refusal is
     recorded under its key. A change that reaches the applier is recorded with its refusal, as
     before, but a refusal of a route without a key records nothing, as before too. A record of
     the running revision that does not read, is gone, or names another revision is a failure of
     the store, and not a stale tag.
  6. The ledger writes a record once, and only for a command at `received`
     (`ControlStore::stage`). A second write of the record of a command is refused, and so is a
     record for a command that was refused. A row tags its revision only where it is staged or
     activated.
  7. The answer of a stale tag stays `409 stale-revision` with `current_revision`, and not the
     412 of RFC 9110 section 13.1.1. This decision breaks every client that sends a bare revision
     already, so compatibility is not the reason. The reason is one answer for every stale
     precondition of this API: a tag of another record, a revision that moved, and a bare
     revision all say "read again", and a client handles one status and one problem type for
     them. This is a deviation from RFC 9110, and `09-http-api.md` records it.
  8. The contract number of the API goes from 1 to 2 (ADR-020).

- **Why the record and not the revision alone:** the revision number is not unique across a
  restore, and the record is. The nonce of each record is random, so two records of one number have
  two tags.
- **Why the identity and not the nonce:** a record that an older build wrote has no nonce. Its
  identity is a digest of its stored bytes, which no code writes again, so it stays one tag.
- **Why under the lock:** a check before the command answered a keyed repeat with a 409 rather
  than its first answer, and it left a stale refusal without its row (ET1-001). Under the lock,
  the order of the applier holds for the record as it holds for the revision.

- **Rejected:**
  - A bare revision accepted as before. Scripts that build `If-Match` from a revision in a JSON
    body keep working, but they keep the defect of the context. The maintainer chose the 409.
  - A header of its own for the tag of the configuration, beside a tag of each representation.
    The maintainer chose to keep `ETag` and `If-Match` on the reads of the configuration alone.
  - 412 for a stale tag. It is what RFC 9110 says, and a generic HTTP client knows it. The
    maintainer kept the 409, so that every stale precondition of this API has one answer.
  - `current_tag` in the answer of a 409. A client that sends it back without a new read defeats
    the check.

- **Consequences:**
  - A client sends the `ETag` back as it read it. A script that sends a revision number gets 409,
    and `manual/configuration.md` says so. `tadoru config edit` and `tadoru zone enable` and
    `disable` send the tag that they read, as it came.
  - A change against a tag from before a restore is refused, also where the number came back.
  - The tag is a tag of one node. Each node writes its own records with their own nonces, so a tag
    read from one node does not match on another. That holds until a replicated generation carries
    its record to every node (ADR-005), and the cluster of phase 13 decides that.
  - Docs: `03-config-store-and-api/03-generations.md`, `09-http-api.md`,
    `09-authoritative-zones/07-zone-types.md`, `99-reference/admin-portal-gaps.md` and the owner
    of RFC 9110 in `00-project/03-rfc-index.md`. The console docs change on the phase 10 laptop.
  - Manual: `manual/configuration.md` and `manual/troubleshooting.md`, and `manual/api.md`
    regenerated.
  - Tests in `crates/config`, `crates/state` and `crates/api` hold each point. A test over the
    socket restores an archive that brings a revision number back. A change against the tag from
    before is then a 409, and a change against the tag of a new read applies.

## ADR-150: The kernel's word on the socket also proves an operator for the import of a zone (extends ADR-087)

Decided 2026-10-20, with `tadoru zone import` against a running server
(`09-authoritative-zones/04-zone-files.md`).

- **Context:**
  - `tadoru zone import` reads a master file and makes a zone of it, or replaces the records of a
    zone that exists. It runs with the server stopped, under the lock of the state root. Against
    a running server it refuses, and names two ways out: stop the server, or write the files of
    the zone into the configuration root.
  - ADR-087 admits the peer credential of the socket for the zone routes of `07-zone-types.md`.
    None of them takes a master file or replaces records, so its Consequences say the import
    waits for a route of its own.
  - The uid that the socket admits can already do what the route does. It can write the
    directory of the zone into the configuration root, and the watcher applies it as one
    revision. Or it can stop the server and run the import. So the route is the narrower form of
    a power the uid has, and it refuses what the watcher and the command applier refuse.
  - A master file is up to 16 MiB, the bound of a `records.zone` (`MAX_ZONE_FILE_BYTES`). The
    limit of a body of a change is 1 MiB, and of the whole API 8 MiB. The protected bodies in
    flight share a budget of 28 MiB.
  - The guard of the role checks the credential before any route reads its body (review ZW1-06),
    so a larger limit on one route is not one that a caller with no credential can fill.
- **Decision:**
  1. `PUT /api/zones/{id}/import` takes the text of a master file as its body. With the query
     `name=<apex>`, it makes zone `id`: `zone.toml` with that name and the kind `primary`, and
     `records.zone` with the text, in one revision. With no `name`, it replaces the records of
     zone `id`: `records.zone` takes the text, and every other master file of the zone goes, in
     one revision. It goes through the command write path (ADR-005), so every rule of a revision
     applies. These are the check of the set and the room of the set (ADR-096). They are also the
     refusal of a hand edit of a dynamic zone, and of a change of a frozen zone
     (`06-freeze-thaw.md`). So a zone that takes updates takes no import in any state. Its way is
     the freeze, a copy of the file into the configuration root, and the thaw.
  2. Without an `Idempotency-Key`, the same text again with no other file is no change, and makes
     no revision. It still meets the rules of a frozen zone and of a hand edit first, under the
     lock of the applier, as any other text does. With a key, every request is recorded, as for every change with a key
     (`04-command-write-path.md`). So the same text again is a revision of its own, with the same
     files. That record is what lets a try of the key, after one that landed, get the answer of
     that one.
  3. The body is read as UTF-8 text, whatever its `Content-Type` says, as `PUT /api/server` reads
     its file, so `curl --data-binary` works. No answer is a 415.
  4. The route makes the cheap checks first: the headers, the name, whether the zone is there, and
     an `If-Match` that does not name the revision of the view. That `If-Match` is a 409 before
     the master file is parsed. The guard still reads the whole body first, as it reads every
     body, and holds the place of a large body for it. Then the route parses the text once, on a
     blocking thread, by the deadline of the change. It parses the text again only where a
     revision that moved changed the apex. The digest of the text names it in the command, in place of the text. The files of
     the zone and the digest of its `records.zone` come from the record of the revision, not from
     its generation. So a generation pruned meanwhile is a revision that moved.
  5. The peer credential proves a caller for this route, through `writer_or_socket`, and for no
     other new route. The rest of ADR-025 and ADR-087 applies unchanged. Two uids count: the uid
     that the server runs as, and root. The role is `operator`. A credential that arrives wins
     over the kernel's word. A change records its actor as `uid:<n>` of the peer.
  6. On the TCP doors of phase 10, an account alone proves a caller: a session with its forgery
     token, or a bearer token, with the role `operator` or `admin`. The kernel's word exists on
     the socket alone. The route opens no listener and binds nothing.
  7. The body of this route is up to 16 MiB, the bound of a `records.zone`, and one byte more is
     a 413 before any handler. The route sets the same bound on its extractor, and every other
     route keeps its limit, so `MAX_BODY` stays 8 MiB. The guard checks the credential and the
     role before it reads a byte of the body. So a large body with no credential gets 401, not
     413.
  8. A body that its row lets take more than half of its budget is a large body. It takes the one
     place of the large bodies before it reads a byte. A second large body waits 1 second for it,
     then answers 503 `busy`. So it never waits in the budget ahead of the small bodies behind it.
     The place and the bytes of a large body go with a `Charge`. Each blocking task that holds the
     text keeps a `Charge`, the change included, so they stay taken until the last such task ends.
     A declared length is taken whole at the first part, not by doubling the buffer.
  9. The command line departs from ADR-087 point 3 for this command alone, and sends an
     `Idempotency-Key`. Each run makes one random key, and sends the import with it, with the same
     body and the same `If-Match`, at each try. Where an answer is lost, or is a 503, it tries
     again, up to four times, a second apart. It does not read the zone again. A try after
     one that landed gets the answer of that one. So no retry writes over a change that landed
     after it, and a zone that exists for `--name` is never one that this run made. The client
     waits 40 seconds for an answer, past the 35 seconds that the server gives a request. A
     replace sends the entity tag of `GET /api/zones/{id}` as `If-Match`, so it is not written
     over a change between the read and the import. Superseded in part by ADR-337: "for this
     command alone". `tadoru blocklist import` sends a random key the same way.
- **Why not a token for this:** the reason of ADR-031 and ADR-087. A token is right for a program,
  and wrong for a person at a shell who imports a zone on the machine.
- **Why not a field of `POST /api/zones`:** a master file in JSON is escaped, which makes the body
  up to twice the file, and the replace needs a route of its own anyway. One route does both, as
  the two forms of the command do.
- **Why not the import without a key, as the other zone commands:** a replace whose answer is lost
  cannot tell, by a read, an import that never landed from one that landed with a change after it.
  A retry that reads the zone again sends the old text against the tag of the newer change, and
  writes over it. A key derived from the text answers a later import of the same text as a
  repeat of an older one, the fault that `Running::change` names. So the key is random for each
  run.
- **Why not a parse inside the applier alone:** the applier refuses a hand edit or a text that is
  no zone in the words of a configuration error. The route gives `invalid-import` with the line
  and the reason, as the offline command does, and it refuses an `$INCLUDE` in its own words.
- **Consequences:**
  - `tadoru zone import` works against a running server with no account, through the socket. With
    no server, it keeps the offline path under the lock.
  - Any program that runs as one of the two uids can import a zone with no credential. That is
    the premise of ADR-025: such a program owns the roots already.
  - One import runs at a time. A second gets 503 `busy` while the first runs, and while the write
    path holds a change of the first that already answered `still-writing`. Its memory is one
    import. That is the buffer of the body, which becomes the text without a copy. It is also one
    copy in the payload of the change in flight, and the zone that the parse builds.
  - The body has to arrive within 10 seconds of the head, on every door, its wait for the place
    included. A file of 16 MiB then takes about 13.4 Mbit/s, which a TCP door over a slow link
    does not reach. The socket is local, and the reference says so.
  - The same file again through the command line is a revision of its own, because the command
    sends a key. With the server stopped, it is no change.
  - A run of the command that ends between two tries takes its key with it. The next run is a
    new import, which reads the zone again, and an operator reads `tadoru zone records` first.
  - The record change of `POST /api/zones/{id}/records` stays out, as ADR-087 says. It comes
    later, with a limit of its own.
  - The task of `04-zone-files.md` for a larger body on the zone routes reads 16 MiB, for this route
    alone.

## ADR-098: The kernel's word on the socket also proves an operator for the checkpoint of a zone (extends ADR-087)

Decided 2026-10-20, with the task of `09-authoritative-zones/10-dynamic-updates-later.md` for
`tadoru zone checkpoint`.

- **Context:** ADR-087 admits the kernel's peer credential on the socket for nine zone routes, and
  for no other route. A later route of the zones decides again. `tadoru zone checkpoint <zone-id>`
  writes the updates of the journal of a zone into its `records.zone`, as a new revision. It is the
  one way to bind a zone that the configuration lists as unmarked and keep the updates of its
  journal. A remake binds it too, and drops them. Such a zone takes no update, and counts one whole
  master file in the room of the set (ADR-096). With the server stopped, the command does it under
  the lock of the state root. Against a running server, it needs a route,
  `POST /api/zones/{id}/checkpoint`. Without the socket, the route needs an account. The question
  is what the route gives the uid that the socket admits, which already owns the configuration root
  and the state root.
  - The uid can stop the server and run `tadoru zone checkpoint`, which does the same work.
  - The tick of the server makes the same checkpoint on its own, for a zone past its limits or
    quiet, or noted due for room (ADR-094, ADR-096). The route adds the zone that no tick takes, a
    listed zone, and the time: now rather than at the next tick.
  - A checkpoint changes no answer. The new files hold the zone at its head, which the server
    already serves. It moves the base of the journal to that head.
  - The route refuses what the tick refuses, and more states that a person meets:
    - a frozen zone, a stopped zone and an unsettled head
    - a zone with no journal, and a listed zone whose journal is not whole
    - a command that waits for the start, and a zone that the configuration does not hold
  - The command with the server stopped refuses three more states that a start settles first:
    - an edit in the configuration root that the running revision lacks
    - an `updates.jnl.new` that a writer left
    - a revision that fails the checks of the machine

    The route has a running server, which settles the last two itself. The watcher has not always
    taken an edit of the root yet. The projection of the route then writes over it, and keeps a
    copy of it, as every change of the configuration does (ADR-014).

  So the route does what the uid can do with the server stopped, within the rules of every write of
  a running server. It is the narrower form of that power, because the uid needs no stop of the
  server and no lock of the state root.
- **Decision:**
  1. The peer credential proves a caller for `POST /api/zones/{id}/checkpoint`. The route takes
     `writer_or_socket`. The list of ADR-087 point 1 gains this route, and no other.
  2. ADR-025 and ADR-087 apply, but for what point 6 below says. Two uids count: the uid that the
     server runs as, and root. The role is `operator`. A credential that arrives wins over the
     kernel's word, in any `Authorization` header and in any `Cookie` header of the request.
  3. The kernel's word counts on the socket alone. The extractor of a handler reads it only for a
     request of the socket door, so a TCP door never carries it, behind the guard of the role or
     not. On a network listener (ADR-088), the route answers an account with the role `operator` or
     `admin`, as the freeze and the thaw do. A `viewer` is refused.
  4. The checkpoint records its actor: `uid:<n>` of the peer on the socket, the name of the account
     on a network listener, and the name of the user for the command with the server stopped, as
     `tadoru zone journal cut` records it. The checkpoint of the tick keeps its origin, the zone.
  5. A checkpoint by hand runs at once under the lock of the applier. It does not give way to the
     updates that wait in the queue of the query path, as the tick does. A person asked for it, and
     a tick that gives way for ten minutes is the reason that a person asks.
  6. The route takes an `Idempotency-Key`, which names the checkpoint of that zone, as
     `09-http-api.md` says of every change. A repeat of the key answers what the ledger holds for its
     first try, though updates landed since: the revision of the checkpoint, the revision that had
     the zone at its files already, or its refusal. A request
     with no key is a command of its own, with an id of its own. The route does not derive the id
     from the change and the revision, as ADR-025 point 6 and ADR-087 point 3 do. Such an id names
     two checkpoints of one zone at one revision as one, and a checkpoint moves the revision. The
     answer of a request that ran out of time names its command. The command line sends a key of its
     run. Where the answer is lost, or says that the checkpoint has not settled, it asks again with
     that key. The route takes no `If-Match`, as the freeze does: a checkpoint keeps the answers, so a
     revision says nothing that a retry needs. It takes no body.
  7. A frozen zone is a `409 zone-frozen`. A stopped zone and an unsettled head are a `409
     zone-state`, and a command that waits for the start a `409 unfinished`. Each is a state that a
     later change or the start settles, and not a configuration that the server refuses.
- **Why not a token for this:** ADR-031 gave the reason. A token is right for a program and wrong
  for a person at a shell. The workflow is "I am on the machine, and I want this zone written to its
  files now". An account for that only moves the operator to stopping the server.
- **Why not give way to waiting updates:** the tick gives way so that no update waits for a
  checkpoint that nobody asked for. A person who runs the command waits for its answer, and a
  checkpoint that gives way can wait up to ten minutes (`CHECKPOINT_WAIT_SECONDS`).
- **Consequences:**
  - `tadoru zone checkpoint` works against a running server with no account, and binds a listed
    zone without a stop of the server.
  - While a checkpoint by hand runs, every update and every generation waits for the lock of the
    applier, of every zone. With the fold (ADR-097), a checkpoint of the largest zone of the
    benchmark took about 6.8 s after one update. It took 7.9 s after 100 (`benchmarks.md`, on
    3a700e61). An update in that time can pass its deadline and answer SERVFAIL. The client sends
    it again. A freeze holds the lock the same way.
  - A checkpoint by hand waits for the lock first, behind a checkpoint of the tick of another large
    zone for example. On a slower machine it can then pass the write timeout of the route, which
    answers `still-writing` with the command while the checkpoint still lands. A repeat with the
    key gets its revision.
  - A caller can ask for one checkpoint after each update of a zone. A second call with no update
    between finds the zone at its files in the running revision, answers `already`, and writes
    nothing. So repeated calls cost at most one checkpoint per update. An operator account can
    already submit a generation at any time, which holds the same lock.
  - Any program that runs as one of the two uids can use the route with no credential. That is
    ADR-025's premise: such a program owns the roots already.
  - A container that reaches the socket without the state root gains a durable revision that
    converges on every node, the wider form of this power. ADR-036 keeps the runtime directory on
    the image's own layer, so no second container mounts it.
  - Clustering (phase 13) decides how a checkpoint of a secondary reaches the primary, as ADR-087
    says for every socket route.
  - `crates/api`, `crates/config`, `tadoru/src/cli.rs`, `03-config-store-and-api/09-http-api.md`,
    `05-dynamic-updates.md`, `manual/api.md` and `manual/cli.md` change with this decision.
    `ConfigManager::checkpoint` takes the origin of point 4, and `CommandError` gains `ZoneState`.

## ADR-095: A change of records through the API is a desired-state edit that the journal path applies, with a stored result and a version of the inputs of a zone (extends ADR-087 point 1, and supersedes parts of ADR-087 points 2 and 3, of ADR-099, of `07-zone-types.md` and of `09-http-api.md` for this route)

Decided 2026-10-20, with the record change of `09-authoritative-zones/07-zone-types.md`. Nine
drafts went through review rounds of Codex and Nemesis. The maintainer decided the full scope, the
version per zone, and the fixes of each round. The short check of the ninth draft found three
majors and two minors. The maintainer decided to fix them as Codex proposed, with no further
review. The numbers of Decision 10 are proposals that the maintainer sets, and the text names them
so. The tasks are in `07-zone-types.md`.

- **What it changes in other decisions, for `POST /api/zones/{id}/records` alone, unless it says
  so:**
  - ADR-087 point 1 gains this route. ADR-087 point 2 keeps its rules of the credential, the role
    and the audit name, and two of its rules change here. Its point 3, and its consequence that
    `tadoru zone change` is not among its commands, change too (Decision 9).
  - ADR-099 landed before this decision. This decision follows its points 4 and 5 for `If-Match`
    and a keyed repeat. It departs from its points 1, 2, 4 and 5 by name for the two records routes
    (Decision 9). Its Context says that the version of the records of a zone names the nonce. That
    no longer holds, because the version of Decision 7 names none.
  - `09-authoritative-zones/07-zone-types.md` loses six texts:
    - the sentence that makes a record change a `ZoneUpdate` command with origin `Api`
    - the sentence that makes `If-Match` carry "the revision and the journal sequence of the head"
    - the paragraph of the records version, from "The version is opaque to a client" to "no route
      takes it as a condition"
    - the whole paragraph "A record change through the API follows the rules of an update, with one
      difference". A paragraph that names this decision takes its place.
    - "An update or an API change that adds a record that is off changes nothing", for the API
    - in the as-built text of `tadoru zone records`, "The version moves at every revision, so a
      change of another zone moves it too"
  - `03-config-store-and-api/09-http-api.md` loses three rules for this route, and its list of the
    zone routes of the socket gains it (Decision 9).

- **Context:**
  - `POST /api/zones/{id}/records` changes the records of one zone: records to add, remove, turn off
    and turn on, and the lifetime of a set. It goes through the journal path of feature 05: one
    transaction of the journal (ADR-070), no revision (ADR-075), with its recovery, its caps and its
    outcome rows. It is not an RFC 2136 update.
  - The `;off` flag is built. `zone::Change` carries `off_removed` and `off_added`, and
    `Transaction::change` journals a turn off, a turn on and a deletion of a record turned off. No
    writer builds such a change yet, because an RFC 2136 update cannot say "turn off".
  - ADR-071 names sender addresses. A caller of the API has a role, and no address that a policy
    judges. ADR-082 gave the ACME record a payload and an entry point of its own for the same
    reason.
  - RFC 2136 lets an update ignore a change and still answer NOERROR, and an add there retimes the
    whole set. An operator in a console expects each line to do what it says, and nothing that it
    does not say. So this route states the records that the operator wants, and the journal path
    writes them.
  - The work that this decision stands on:
    - The room of a checkpoint, ADR-094 and ADR-096, holds every writer of a journal.
    - The task "A rollback moves the serial forward from the last serial that the zone served" of
      `08-zone-defaults.md` landed on `main` in 1ca361e3 and cc56f25c.
    - The replay of a journal with the fold (ADR-097) builds a zone once.
    - `tadoru zone checkpoint` and its route (ADR-098, the socket for the checkpoint of a zone) are
      a prerequisite of the route, because the way out of `zone-listed` names the command.
    - The high-water serial waits for phase 11 (Decision 12).

- **Decision 1, the command:**
  1. A change of records is `Payload::RecordChange`, with the origin `ChangeOrigin::Api { user }`.
     `user` is the audit name: the account name, or `uid:<n>` for a peer of the socket. Only
     `config` builds the payload. It holds four things:
     - the zone id
     - the caller id, which never changes: the account id of ADR-021, or `uid:<n>`
     - the five lists of Decision 3, in the order sent
     - the fingerprint of Decision 4
  2. `ConfigManager::submit_record_change` is its one entry point. It enters `submit_change` as a
     third writer, `Writer::Api`, beside `Writer::Client` and `Writer::Acme`. A revision, a batch,
     `submit_update` and `submit_acme_record` refuse the payload.
  3. No update policy applies, as for the ACME writer. `refused_by_policy` answers `false` for the
     payload by name, as it does for `Payload::AcmeRecord`, so `remake_missing` and `held_replays`
     run for it. The route is the authorization: `operator` or `admin`, with the forgery token of a
     session, as for every write route.
  4. `zone` gains `Zone::edit(&Edit, scheme, now)`, built on the `Working` set of `Zone::update_as`
     with the off list added. A removal, an add and a turn on go through `Working::apply`. So every
     rule of a zone that the update path has, the edit has. `NoEffect` from `Working` is no refusal
     of the edit. The planner of Decision 3 decides which lines are in effect. So a line that an
     earlier line of the same request already brought about is a no-op. `LastApexNs` stays a guard
     that the planner makes unreachable. The serial moves once, at the end, where the change is not
     empty. An add and a turn on write no time of refresh, and retime no record that no line names.
  5. The commit is the journal path, in the order of ADR-094 point 3. The room of ADR-094
     (`room_after`) comes first. The checks across files with the held replays come next. Then come
     the append through `Transaction::change`, the publish, the head, `note_size`, `note_due` and
     the outcome with its witness. A zone without an update policy also gets `note_quiet`.
  6. The journal digest is `command_digest(id)`, as for a client update.

- **Decision 2, the route:** The body is JSON. Each list holds record lines in the form that `GET
  /api/zones/{id}/records` gives in `record`, every name absolute. An absent list is empty, and any
  other field is a `400`.

  ```json
  {
    "add":      ["www.example.com. 300 IN A 192.0.2.10", "api.example.com. IN A 192.0.2.11"],
    "remove":   ["old.example.com. 300 IN A 192.0.2.9"],
    "turn_off": ["test.example.com. 300 IN A 192.0.2.7"],
    "turn_on":  [],
    "set_ttl":  [{ "owner": "www.example.com.", "type": "A", "ttl": 600 }]
  }
  ```

  - A line is one record, read by the reader of a master file with no origin. A relative name, `@`,
    a directive, a parenthesis, a second record, or a class other than `IN` is a `400`. An add can
    leave out its lifetime (Decision 3). A removal and a turn take a line with or without a
    lifetime, and read none.
  - A removal and a turn name a record by its identity: the owner without regard to case, the type
    and the canonical data. A line copied from `GET` always names its record.
  - `set_ttl` sets the lifetime of a whole set, named by its owner and its type. It is the one way
    to change the lifetime of a record that the zone serves. A `ttl` above 2,147,483,647 is a `400`,
    as RFC 2181 section 8 and the reader of a master file have it.
  - The answer of a change that lands is `200` with an `ETag` of the version after it. It gives one
    outcome for each line, in the order sent:

  ```json
  { "command": "records:…", "result": "applied", "version": "…", "serial": 2026102001,
    "outcomes": { "add": ["applied", "in_effect"], "remove": ["applied"],
                  "turn_off": ["applied"], "turn_on": [], "set_ttl": ["applied"] } }
  ```

    `result` is `applied` where at least one line acted, or `unchanged` where every line was in
    effect already. An outcome is `applied` or `in_effect`.
  - A refusal is a problem of RFC 9457, with a stable rule token. A refusal that one line causes
    names the list, the index of the line in the order sent, and an excerpt of the line. The excerpt
    is the line cut at the last character boundary at or before octet 200, as `state::truncated`
    cuts. A refusal of the whole request names no line: `kind`, `last-apex-ns`, `broken`,
    `too-large`, `change-too-large` and `cross-file`.
  - A console sends `If-Match`, because a removal with a typo in its data reads `in_effect`, and
    only the version says that the console read the zone it edits. `manual/api.md` says so.

- **Decision 3, what the request means:** The route states the records that the operator wants. Each
  line acts where the zone is not yet as it says, and is in effect where the zone already is. It
  changes nothing that no line names. The one exception is the lifetime of an add, which states the
  lifetime that the set has or starts with, and never changes it (below).

  The zone serves a record where it holds it and the record is not turned off. A glue record and a
  record below a delegation or a DNAME count, though no lookup reaches them.

  The request alone. These run before any lock, need no zone, give the same answer each time, and
  record no row:
  - `400`: a body or a line of another form, a missing key, a `ttl` past its bound, or every list
    empty.
  - `413`: a body over 1 MiB, or more than 1,000 lines and `set_ttl` items together
    (`MAX_UPDATE_RECORDS`).
  - `422`, with its rule and its line:
    - `named-twice`: one identity in two lines, in one list or across lists, or one set named twice
      in `set_ttl`.
    - `two-lifetimes`: two lines that state two lifetimes for one set: two adds, or an add and a
      `set_ttl` item.
    - `soa`: a SOA in any list. The serial moves by the scheme of the zone, and a SOA changes
      through a freeze, an edit and a thaw.
    - `aname`: an ANAME in any list.
    - `signer-type`: a type that a signer makes.
    - `replaces-itself`: two adds that replace each other under RFC 2136.

  The zone, under the applier lock, against the zone `before` that the engine then takes:
  - `404` `not-held`: no zone of an operator and no stub zone has the id.
  - `422` `kind`: any zone but a primary whose records are one file. That is a static stub, a
    learned stub, a primary that `$INCLUDE` splits, and any kind that a later phase adds, such as
    the secondary of phase 11.
  - `422` `outside-zone`: an owner that is not at or below the apex.
  - Each line is in effect, acts, or is refused:

    | List       | In effect where                              | Acts where                       | Refused as `422` where                                      |
    | ---------- | -------------------------------------------- | -------------------------------- | ----------------------------------------------------------- |
    | `add`      | the zone serves it                           | it is not served                 | the zone holds it off (`turned-off`), or its lifetime is not that of its set (`lifetime-differs`) |
    | `remove`   | the zone neither serves it nor holds it off  | it is served or held off         | never                                                       |
    | `turn_off` | the zone holds it off                        | it is served                     | neither served nor off (`absent`)                           |
    | `turn_on`  | the zone serves it                           | it is held off                   | neither served nor off (`absent`)                           |
    | `set_ttl`  | the set has that lifetime                    | the set has another              | the set ends empty (`absent`)                               |

  - Where every line is in effect, the result is `unchanged`, and nothing is journaled. Otherwise
    the lines that act apply together, and each outcome says which acted.
  - The lifetime of a set, as the request leaves it, is the first of these that gives one:
    1. the lifetime of the `set_ttl` item that names the set
    2. the lifetime that the zone served the set with, where it served the set before the request.
       That holds whether or not any record of the set stays. So a request that replaces every
       record of a set keeps the lifetime of the set, unless a `set_ttl` item names it.
    3. for a set that the zone did not serve, the lifetime of its adds and its turns on, which must
       agree, or the request is refused (`two-lifetimes`). A turn on gives the lifetime that its
       `;off` line holds. An add with no lifetime gives none.
    4. for a set that the zone did not serve, the lifetime for an add of the API in the zone's
       `zone.toml`, else in `[zones]` (`08-zone-defaults.md`).
  - So the lifetime of an add or a turn on never chooses the lifetime of a set that the zone serves.
    A request that removes every record of a set at 300 and adds others at 600, with no `set_ttl`
    item, is `lifetime-differs`.
  - Then:
    - An add with a lifetime must have the lifetime of its set as the request leaves it, or it is
      refused (`lifetime-differs`). So the lifetime of an add is never dropped, and never changes
      the set. An add of a record that the zone serves at another lifetime is `lifetime-differs`,
      not "in effect". A console leaves out the lifetime of an add to a set that the zone serves. It
      sends one only with a `set_ttl` item for the set.
    - An add with no lifetime takes the lifetime of its set as the request leaves it.
    - A turn on takes the lifetime of its set as the request leaves it, whatever lifetime its `;off`
      line holds. A turn on counts as an add for `set_ttl`.
    - A `set_ttl` item is `absent` only where the set ends empty. So one request replaces a set with
      a new lifetime: `remove` the old records, `add` the new ones, and a `set_ttl` item for the
      set.
  - `replaces-record`: an add or a turn on of a CNAME, a DNAME or a WKS record that replaces a
    record that the zone serves, where the request does not remove or turn off that record. A CNAME
    beside data, or data at a CNAME, that a turn on brings is a stored `422` that names the line.
  - `last-apex-ns`: the apex serves no NS record in the zone that the change leaves.

  The engine applies the lines in six steps:
  1. the adds and turns on of NS records at the apex
  2. every removal
  3. every turn off
  4. every other turn on
  5. every `set_ttl` item
  6. every other add

  Within each step, it takes the canonical order: the octets of Decision 4, sorted. So two orders of
  one request make one change. A rule of strict mode that the planner did not make unreachable is a
  stored `422` with its rule. A zone that does not compile is a stored `422` `broken`.
  `Unreplayable`, a defect of this build, is a stored `500`.

  The change that the engine makes is capped on its own, because one `set_ttl` item retimes a whole
  set. The materialized `zone::Change` holds at most 10,000 records in all its lists. Its
  transaction holds at most 1 MiB in the encoding of the journal, the cap of a body. A change past
  either is a stored `422` `change-too-large`. The problem says how to go on. Changes of many sets
  go in more requests. A set has one lifetime (RFC 2181 section 5.2), so a `set_ttl` of a set past
  about 5,000 records cannot be split: freeze the zone, edit the file, and thaw it.

  The serial moves by the scheme of the zone's `zone.toml`, else by `[zones]`, at the time read
  under the lock. A change of the off lists or of lifetimes alone moves it too.

- **Decision 4, identity, repeats and `If-Match`:**
  - Every request needs an `Idempotency-Key`, text of 1 to 255 octets. A request without one is a
    `400`. The command line makes a random key for each run.
  - `If-Match` is optional and separate. It is read as ADR-099 point 4 reads it: a bare `*` means
    whatever is current, as no header does. Otherwise it is a list of entity tags. The change goes
    on where one tag of the list is the current version of Decision 7, compared strongly. A weak
    tag, `"*"` in quotes, a version of another zone and a revision tag never match. A field that is
    not a list of entity tags is a `400`. So is a tag with octets outside visible ASCII, because the
    tags of this server are hex. So is an `If-Match` over 1,024 octets in all its field lines. These
    run before the lock, so the row keeps every precondition that passes them.
  - The bytes. `field(x)` is the length of `x` as a `u64` little-endian, then `x`. Every hash is
    SHA-256.
    - A record is its wire form with no compression: the owner, the type, the class, the lifetime
      and the data. Each name, in the owner and in the data of a type that RFC 4034 section 6.2
      lists, is in lowercase. Other data is its octets. A removal, a turn and an add with no
      lifetime write the lifetime as `0xFFFFFFFF`, which no line can state. An add with a lifetime
      writes it.
    - A `set_ttl` item is the owner in lowercase wire form, the type as a `u16` little-endian, and
      the lifetime as a `u32` little-endian.
    - `fingerprint = SHA-256("tadoru/record-change/v3" ‖ field(zone id) ‖ L(add) ‖ L(remove) ‖
      L(turn_off) ‖ L(turn_on) ‖ L(set_ttl))`, where `L` is the count as a `u64` little-endian, then
      `field` of each item, in the order sent. So the indexes of a stored answer name the lines of
      every request that matches it.
    - The key id is the first 16 octets of `SHA-256("tadoru/record-change-key/v1" ‖ field(caller id)
      ‖ field(key))`. So one caller and one key name one row of `record_changes`, whatever the body.
    - The command id is `records:`, the hex of the key id, `:`, and the hex of 16 random octets, 73
      characters in all. Where the insert finds that id in `commands`, it draws again, in the same
      transaction, three times at most, and then answers `503`.
  - A repeat is a row of `record_changes` in the window of Decision 10, found by the key id. It
    compares the caller id and the fingerprint alone. The precondition of the first request stays in
    the row, and the audit name too. Neither is compared. So a repeat after an account is renamed
    matches. A repeat with another `If-Match` gets the first answer, as ADR-099 point 5 says of
    every keyed repeat.
  - A repeat that matches gets the first answer, its status, its body and its `ETag`, as the row
    keeps them (Decision 6).
  - A repeat whose fingerprint differs is `422` `key-reused`. The problem carries the command id,
    and the status and the body of the first answer, or `pending`. So a client whose answer was lost
    learns what its first request did. A row of another caller is never shown.
  - `If-Match` is a gate under the lock, after the repeat and before any journal work. A version
    that is not current is `409` `version-moved`, stored under the key (Decision 5). The answer does
    not carry the current version: a client that sends it back without a read defeats the check
    (ADR-099, Rejected).

- **Decision 5, the order of the route and the gates:**
  Which answers the key keeps:
  - Every refusal of steps 6 to 11 below, and the stored `500` of the engine, is stored under the
    key with its command row, in one SQL transaction. A repeat inside the window gets it again. So
    where the zone moves back, a refusal under a key never turns into an apply. That covers
    `version-moved`, `zone-off`, `zone-frozen`, `zone-listed`, `journal-lost`, `not-held`, `kind`,
    and every `422` of the zone.
  - A `503` and a `429` say "send it again". They record no row, and a repeat after them can apply.
    They cover these states:
    - nothing published, or a zone stopped or unsettled in this process
    - a result owed (Decision 6)
    - a set past the room, a drifted bound, a read of the ledger that fails, or a failure of
      `made_journal`
    - the admission of writers, the quotas, and the bound of the audit (Decision 10)
  - `key-reused` is answered from the row that holds the key, and stores nothing. A refusal before
    the lock records no row, because it reads the request alone and gives the same answer each time.

  Before the lock, in this order:
  - the role, the forgery token or the socket (Decision 8)
  - the checks of the request alone, the fingerprint and the key id
  - a repeat lookup, which answers a settled row alone. A pending row goes on to the lookup under
    the lock, so a retry while the first request still runs waits for it.
  - the admission of writers. Where the writers are full, a second repeat lookup of the same kind,
    and then `503`.

  Under the lock of the applier:
  1. The try of every owed result of the zone (Decision 6), first, before any read of the snapshot.
     Where a try fails: `503` `unsettled` with the command id. Every step below reads the snapshot
     after this one.
  2. The check that the request is still wanted.
  3. The repeat lookup by the key id. A pending row of this key that the try did not settle answers
     `503` `unsettled` with the command id.
  4. Nothing published: `503`.
  5. No zone with the id: the caller's quota of rows that wrote nothing, then a stored `404`
     `not-held`. Any kind but a primary in one file: the same quota, then a stored `422` `kind`.
  6. The gates, in this order:
     - the zone turned off: a stored `409` `zone-off`
     - the zone frozen: a stored `409` `zone-frozen`
     - the zone stopped in this process: `503`
     - the head unsettled: `503`
     - `If-Match` of another version: a stored `409` `version-moved`
     - the zone listed as unmarked with no anchor: a stored `409` `zone-listed`, which names
       `tadoru zone checkpoint <zone-id>`, and `tadoru zone journal remake <zone-id>` where the
       journal is not whole
     - `remake_missing`, `held_replays` and `bound`. A lost journal is a stored `409` `journal-lost`
       with the way out. Any other failure of these is `503`.
  7. The check that the request is still wanted, again: the reads of step 6 can take long.
  8. The planner and the engine. A refusal is stored. An empty change: the row with the result
     `unchanged`, its outcomes, its version and its serial, in one transaction.
  9. The cap of the change: a stored `422` `change-too-large`.
  10. The room of ADR-094, then the checks across files:
      - A zone past one master file is final (ADR-094 point 4): a stored `422` `too-large`.
      - A set past the whole configuration waits for checkpoints (ADR-094 point 4): `503` with
        `Retry-After`. The zones with updates are noted due, as for a client update.
      - A bound that drifted (ADR-094 point 5), or a record that `room_after` cannot read: `503`.
        The next try counts the bound again.
      - A refusal of the checks across files is a stored `422` `cross-file`, which names the rule.
  11. Each stored answer of steps 5 to 10 checks the caller's quota of rows that wrote nothing just
      before its insert. Past the quota, it answers `429` and stores nothing.
  12. The quotas of rows that write a journal, of the caller, the zone and the server, and the bound
      of the audit (Decision 10), just before the insert of step 14. Past one: `429` or `503`.
  13. `made_journal` where the zone has none. It gives the journal id. A failure is `503`.
  14. The rows of the change, in one SQL transaction: the row of `commands` at `received`, its row
      of `command_zones`, and the row of `record_changes` with its pending result. That row holds
      the intended place: the journal id, and the sequence that the append writes. It holds the
      outcomes, the serial and the answer that the change gives where it lands. The same transaction
      deletes an expired row of the same key id, past the window and not yet pruned. Where that row
      was `unchanged`, its row of `commands` goes too. Every other row of `commands` stays as audit.
  15. The append:
      - `Append::Io` can have written a whole frame, a short frame, or nothing. The head becomes
        unsettled, the result is owed as an append that did not settle (Decision 6), and the answer
        is `503` `unsettled`. `Append::Io` says whether the write or the sync failed.
      - `Append::Refused`, and any other failure that wrote nothing, settles `failed` at once. Where
        that settlement fails, the result is owed.
  16. The publish, the head, `note_size`, `note_due` and `note_quiet`.
  17. The settlement of Decision 6, with the place and the result `applied`. Where it fails after
      the read again, the process writes the highest witness alone, as the update path does
      (`record_highest`). The head stays `Head::At` where that witness is written, and becomes
      `Unsettled { known: place }` where it is not. The result is owed, and the answer is `503`
      `unsettled` with the command id. A repeat gets `applied` once the settlement is written.

  The revision of the row is `live.snapshot().revision`, which the lock holds still.

- **Decision 6, the stored result:**
  `control.sqlite` gains a table `record_changes`, keyed by the key id of Decision 4, with:
  - the command id, unique, which names the row of `commands`
  - the caller id, the fingerprint (32 octets), the precondition (none, or the list of tags as sent,
    visible ASCII, at most 1,024 octets), and the revision of the live snapshot
  - the result: `pending`, `applied`, `unchanged`, `not_held`, `refused`, `failed` or `unknown`, and
    the time of its settlement
  - for `pending`, `applied`, `failed` after a pending row, and `unknown`: the intended place, the
    journal id and the sequence. For `failed` and `unknown`, it is audit, and never a witness
    (below).
  - for `pending`, `applied` and `unchanged`: the outcomes, one octet a line in the order sent, and
    the serial
  - for `refused`: the rule, and where one line caused it, the list, the index and the excerpt
  - for every result past `pending`: the answer, as the route sends it. That is the status, the
    `ETag` where there is one, and the body as serialized, at most 16 KiB. The route builds every
    first answer from the row it commits. One serializer makes the first answer and a repeat, so a
    repeat gives the same octets. The problem in a body is cut at a character boundary before it is
    serialized.

  The bound of 16 KiB holds every answer, with room to spare:
  - An answer of a change holds at most 1,000 outcomes, each `"in_effect",` of 12 octets at most, so
    12,000 octets. The rest of the body adds less than 400: the command id of 73 characters, the
    version of 32, a serial of 10 digits, and the names of the five lists. So it holds less than
    12,400.
  - A refusal holds a problem of 1,024 octets and an excerpt of 200. JSON escapes a control
    character as six octets, so they hold at most 6,144 and 1,200. The type, the title, the status,
    the rule, the list and the index add less than 400. So it holds less than 7,800.
  - The test of the stored answer sends 1,000 lines that are all in effect, and a refusal whose
    problem and excerpt hold control characters and characters of several octets. A repeat gets the
    same octets.

  `CHECK`s make each column `NOT NULL` where its result needs it, and `NULL` where it does not. A
  row holds at most about 18 KiB.

  The state of the command follows the result:
  - `pending`: `received`. It counts as a command that waits, for `waiting_names` and for the lost
    reading of ADR-079.
  - `applied` and `unchanged`: `activated`.
  - `not_held`, `refused` and `failed`: `failed`, with the problem.
  - `unknown`: `failed`, because a command has no other end state. Its problem starts with "the
    outcome is not known", so the audit does not say that the change failed.

  What each result writes as a witness of the journal:

  | Result    | `journal_places`          | `journal_highest`          | The head                           |
  | --------- | ------------------------- | -------------------------- | ---------------------------------- |
  | `pending` | nothing                   | nothing                    | as the append and the publish left it |
  | `applied` | the place, proved         | the place                  | `Head::At` at the place, where the conditions below hold |
  | `failed`  | nothing                   | nothing                    | never moves to the intended place  |
  | `unknown` | nothing                   | nothing                    | never moves to the intended place  |
  | others    | nothing                   | nothing                    | does not move                      |

  So a frame that never landed never reads as history, and the lost reading of ADR-079 never stops a
  zone for it.

  The writes:
  - A result that writes no journal is inserted settled, with its command row and its row of
    `command_zones`, in one SQL transaction.
  - A change that appends is inserted `pending` (Decision 5, step 14), and settled once.
    `settle_record_change` is the one store method that settles it. In one SQL transaction it
    writes, in this order: the witnesses of the table above, the result with its answer, and then
    the state of the command, last.
  - `settle_record_change` succeeds where the row already holds the same result, the same witnesses
    and the same state. So a second call after a commit that answered with an error is no failure.
    After an error, the caller reads the row again before it calls the settlement failed.
  - No other method moves the state of a command that has a row in `record_changes`. Three triggers
    hold the rule. One refuses a state that moves without its result. One refuses a result that
    moves from a settled value. One refuses an insert whose result is `applied`, `failed` or
    `unknown`. A test reads the triggers after the last migration, because a rebuild of a table
    drops its triggers.

  An owed result is a result that the ledger does not hold yet. There are three kinds:
  - a decided result whose settlement failed after the read again, at step 15 or 17
  - an append that did not settle (`Append::Io`)
  - a pending row that a start left, because its recovery did not finish

  The barrier of an owed result:
  - Every writer of the zone's journal tries every owed result of the zone first, right after it
    takes the lock of the applier, before the answer of a zone turned off, `remake_missing`,
    `held_replays`, and any read of the snapshot. Those writers are these:
    - a client update, an ACME record and a record change
    - a checkpoint by the tick or by hand, a freeze and a thaw
    - the prune of the journal, and the route of a journal cut or remake that
      `10-dynamic-updates-later.md` plans
  - A repeat of the key and the tick of the checkpoints try too.
  - A try that fails answers `503` before any read, any append and any change of a head.
  - A generation tries every owed result too, in the same place. Where a try fails, the generation
    goes on, and does not wait. It holds the zone instead. The head of the zone stays `Unsettled`.
    The zone counts one whole master file in the room of the set (ADR-096 point 1). The generation
    serves it as `settle_generation` serves an unsettled head today. So a rollback and every other
    generation still run while one zone owes a result.
  - With the barrier on the writers of its journal, a zone has at most one owed result.

  What a try decides, by kind:
  - A decided result: the try writes the settlement. Where the result is `applied`, it puts the head
    back to `Head::At` at the place, with the history that this process wrote, where two things
    hold. The head is still the one that the failure left: `Unsettled { known: place }`, or `At` at
    that place. The live revision is the revision of the row. Otherwise it writes the ledger alone,
    and the head stays.
  - An append that did not settle, that this process made: the try decides it in this process only
    where the head is still `Unsettled { known: place before }` and the live revision is the
    revision of the row. So no generation ran since. Otherwise the result stays owed until the next
    start.
    - Where the error of the append came from the sync of the journal, the try never decides
      `applied`. A second sync after a failed one can succeed while the frame is not on the disk,
      and the read then comes from the cache. The result is `unknown`, `500`, "read the records
      before you send the change again". The zone stays held until the next start reads its journal.
    - Otherwise the try syncs the journal, and reads it again. Every result below needs that sync to
      succeed, and every write below needs its own sync. A sync, a cut, a replay or a publish that
      fails leaves the result owed, and the answer `503`.
    - No whole frame at the intended place: a torn frame at the end is cut, and the cut is synced.
      Then the result is `failed`, and the head goes back to `Head::At` at the place before, where
      its history reads the same.
    - A whole frame with the digest of the command: the process replays the frame onto the zone that
      it serves at the place before, publishes the zone, and sets the head. Then the result is
      `applied`.
    - A journal that does not read: the result stays owed.
  - A pending row that a start left: the try answers `503` with no read. A start alone decides it.

  The health report names each owed result: its command, its zone, and the way out. A ledger that
  failed for a moment needs nothing, because the next try settles. A journal that does not read
  needs a restart once the cause is gone, such as a full disk that has room again. Where the
  journal stays damaged, the operator stops the server and runs `tadoru zone journal cut` or
  `tadoru zone journal remake`, and the next start settles the row.

  The recovery at a start settles each pending row in two steps. The generic recovery of `received`
  commands with no revision passes over every command that has a row in `record_changes`. So neither
  its finish nor its discard reaches one.
  1. In `recover`, after the start finishes the journals that ADR-079 leaves, the recovery reads the
     journal at the intended place, or where a cut moved it. It settles `failed` and `unknown`
     there, and marks a frame of the command as a candidate:
     - The running revision must still read the intended journal for the zone. The zone is not
       listed as unmarked. The journal that its marks name, or that the ledger anchors for it, is
       the intended journal or a journal that replaces it. Otherwise the result is `unknown`. The
       archive of a backup carries no journal, so a restore lists such a zone. A change that the
       restored zone does not serve then never reads `applied`.
     - A journal cut at or past the intended sequence keeps the frame there, with its sequence, its
       checksum and its digest (ADR-079, the counting pair). The recovery follows the link of the
       cut to that journal, and reads the frame there.
     - The frame at the intended place has the digest of the command: a candidate. Where the ledger
       holds that place for another command, the durable state disagrees with itself. The result is
       then `unknown`, and the log names both commands. A frame of this command never reads
       `failed`.
     - The intended journal is current, and its last whole frame is before the intended sequence:
       `failed`, "the change is not in the zone".
     - The intended journal is current, and holds a frame of another digest at the intended
       sequence: `failed`. One sequence holds one frame, so this change never landed there.
     - A cut below the intended sequence, a remake, or a base that moved past the intended place
       with no frame that survives: the result is `unknown`, `500`, "read the records before you
       send the change again".
     - A scan that does not finish leaves the row `pending`.
  2. After the replay of the start publishes the zones, `replay_and_publish` settles each candidate
     `applied`, where the zone that it published holds the journal at or past the intended place. A
     candidate whose zone the start stops, or serves at its files, stays `pending`. So `applied`
     means that the zone serves the change.

  A row that stays `pending` is an owed result of the third kind. The barrier holds for the writers
  of its zone's journal, and the health report names it.

  An `applied` result from the recovery takes its outcomes and its serial from the row. Its version
  comes from the function of Decision 7. The inputs are the files of the revision of the row and the
  head at the intended place. The head carries the history of the journal up to that place. That is
  the function that the live answer used, so both give one version, and the answer that the row
  keeps is the live answer. Where the record of the revision of the row does not read, the result is
  `applied` with no version. The stored answer then has no `version` and no `ETag`.

- **Decision 7, the version of the inputs of a zone:** The version names the inputs that the records
  of one zone are made from. It is the first 16 octets, in lowercase hex, of
  `SHA-256("tadoru/records-version/3" ‖ …)` over these inputs:
  - the zone id
  - each file of the zone's directory in the running revision: its path and its SHA-256 digest from
    the manifest, in the order of the paths. `$INCLUDE` reads files of that directory alone
    (`04-zone-files.md`), so every file that the records come from is there.
  - the head, one of:
    - the zone at its files, which a listed zone with no anchor always is
    - the journal id, the base, the sequence of the head, and the digest of the journal up to the
      head, which `Head::At` keeps (`history_of`). The base is the base of the marks of the revision
      where they name that journal. Where they do not, it is the base in the header of the journal,
      which the digest covers too. The first journal that `made_journal` makes under a revision is
      such a case. So the next generation, which marks that journal at that base, does not move the
      version.

  A zone whose head did not settle has no version, as today. The records of a zone are its files
  with the frames of its journal from the base to the head. So two equal versions of one zone name
  the same records and `;off` flags, but for a collision of 128 bits. That holds across a restart, a
  rollback and a restore. The other way round does not hold: an edit of the directory that changes
  no record, such as a comment of `records.zone` or the policy in `zone.toml`, moves the version
  too. A client then gets one `409` and reads again. That is the cost of a version that reads no
  record.

  The version moves with each change of that zone: an update, a record change, an ACME record, a
  checkpoint of that zone, and a revision that changes a file of its directory. It does not move for
  a revision that changes another file, nor for an update or a checkpoint of another zone. A console
  that edits again after the quiet checkpoint of its own last edit still gets one `409` and reads
  again. `manual/api.md` says so.

  The `ETag` of `GET /api/zones/{id}/records`, and the `ETag` and `If-Match` of this route, are this
  version as a strong tag. The cursor of the pages of `GET /api/zones/{id}/records` names this
  version too. So a walk through the pages of one zone ends in a `409` only where that zone changed.

- **Decision 8, the socket, for a single writer:** ADR-087 point 1 gains `POST
  /api/zones/{id}/records`. The peer credential of the socket proves an operator for it, by the
  rules of ADR-087 point 2. A credential that arrives wins, also one that does not prove anyone. The
  caller id and the audit name are `uid:<n>`. A TCP door of phase 10 never carries the kernel's
  word, so there an account alone is a caller.

  This holds while each node is the only writer of its zones, which every node is until phase 13.
  Phase 13 adds the role of a node. The exit criteria of phase 13 gain a line, with a test: a node
  that is not the primary takes no change of records from any caller, an account or the socket. It
  refuses the change, or forwards it to the primary as phase 13 decides for every write. A socket
  caller on such a node is refused on every zone route of ADR-087, on the import of ADR-150 and on
  the checkpoint of ADR-098 too. The kernel's word of a secondary proves nothing to the primary.

- **Decision 9, what this supersedes, for this route:**
  - ADR-087 point 2 says that a write that changes nothing records no row. Here an `unchanged`
    answer records a row, so a repeat with the same key gets the same answer.
  - ADR-087 point 2 says that a keyed refusal of a check before the change records one failed row
    under its key, and ADR-099 point 5 records a keyed refusal under its key. Here the refusals of
    Decision 5 are stored, but a `503` and a `429` record no row, because they say "send it
    again".
  - ADR-087 point 3 says that the command line of its routes sends no `Idempotency-Key`, and that
    the server derives the identifier. Here a key is required, and `tadoru zone change` sends a
    random one for each run (Decision 11). The consequence of ADR-087 that `tadoru zone change` is
    not among its commands no longer holds.
  - ADR-099 point 1 gives a read of the configuration a revision tag, and point 2 gives a read of
    state that moves no tag. Here `GET /api/zones/{id}/records` and this route carry the version of
    Decision 7 as their tag. An update moves no revision tag, so a revision tag cannot guard a
    change of records.
  - ADR-099 point 4 reads the field of `If-Match` as bytes, obs-text included. Here a tag with
    octets outside visible ASCII is a `400`, because the versions of this server are hex, and the
    row keeps the precondition as text.
  - `09-http-api.md` hashes the key with the change, so one key with two bodies is two commands, and
    its test "One key sent with two different bodies applies both" holds that. Here the caller and
    the key are the command, and a second body is `key-reused`.
  - `09-http-api.md` derives the identifier from the change and the revision where no key is sent.
    Here a key is required.
  - `09-http-api.md` answers the repeat of a refused command with `409`, and its test "A replay of a
    refused change is 409" holds that. Here a repeat answers with the status and the body that the
    row keeps, so a client tells a `404` from a `422`.
  - The list of the zone routes of the socket in `09-http-api.md` gains this route.

- **Decision 10, retention, quotas and the bound of the audit:** The key of a record change lasts 24
  hours from the settlement of its row. The draft of the IETF for `Idempotency-Key` lets a server
  publish such an expiry, and `manual/api.md` says so.
  - The window is a rule of time. A repeat lookup and every quota count ignore a row whose
    settlement is past 24 hours, whether or not the prune has run. The prune is housekeeping.
  - The prune of record changes runs at each tick of the checkpoints and at a start. It deletes each
    row of `record_changes` past the window. It never deletes a `pending` row.
  - An `unchanged` result loses its row of `commands` in the same SQL transaction. ADR-087 point 2
    keeps no row for a write that changes nothing.
  - A refusal keeps its row of `commands` as audit, because a log that holds only what worked cannot
    say why a change did not happen. So does a result that wrote a journal: `applied`, `failed`
    after a pending row, and `unknown`.
  - A key sent again after its row left the window is a new command, with a new command id. No
    tombstone keeps the key, so a second body under an old key is no longer `key-reused`.

  The audit of record changes is the set of rows of `commands` whose id starts with `records:`,
  which no other command has. Its bound holds now, and does not wait for the prune of the ledger of
  `10-dynamic-updates-later.md`. The numbers are proposals for the maintainer:
  - A row of the audit is kept for 90 days, and the audit holds at most 200,000 rows. Past either,
    the prune deletes the oldest rows, with their places and their zones.
  - A row is pinned where a reading still needs its place: it wrote a journal, and the base of its
    zone in the running revision is not past its place yet. The prune never deletes a pinned row.
  - Pinned rows have a hard bound of their own: 5,000 for each zone, and 50,000 for the server. A
    record change that passes either is refused before its rows, with `503` `audit-full` and
    `Retry-After` of one tick, until a checkpoint folds the journal. The tick notes the zone due for
    that checkpoint. A client update and an ACME record are not refused for it, because they are not
    rows of this audit.
  - The bound in octets: a row of `commands` with its place and its zone takes about 400 octets with
    its indexes, so 200,000 rows hold about 80 MiB. The rows of `record_changes` in the window hold
    at most about 18 KiB each. The journal frames of pinned rows hold at most 1 MiB each. The room
    of the set (ADR-094) holds the zone after them to one master file.

  The quotas count rows in the window. They are proposals, and the maintainer sets the numbers:

  | Quota                                   | Counts                             | Proposed |
  | --------------------------------------- | ---------------------------------- | -------- |
  | A caller, rows that wrote a journal     | each caller alone                  | 2,000    |
  | A caller, rows that wrote nothing       | each caller alone                  | 5,000    |
  | A zone, rows that wrote a journal       | every caller of the zone together  | 5,000    |
  | The server, rows that wrote a journal   | every caller together              | 20,000   |

  - A request is counted against the quotas of its class, just before the insert of its row
    (Decision 5, steps 11 and 12). So a zone at its quota of journal rows still answers an
    `unchanged` request. A caller at its quota of rows that wrote nothing still makes a change.
  - A row that wrote nothing counts against its caller alone, never against a zone or the server. So
    a script that asks for the same records each minute, 1,440 rows a day, locks out no other
    caller.
  - A caller of the socket, and an account with the role `admin`, count against their own caller
    quotas alone, never against a zone or the server.
  - `uid:0` and the uid of the server are one caller each. Two scripts that run as root share its
    quota, and a runaway script locks out a person at the shell as root too. The way around is an
    account of the person's own, which is a caller of its own.
  - A pending row counts against nothing. A zone has at most one.
  - Past a quota, the route answers `429`, and records no row. Its `Retry-After` is the time until
    the oldest counted row of that quota leaves the window. A repeat of a key is never refused by a
    quota.

  A backup carries `control.sqlite`, the rows of record changes with it. A restore closes the window
  of every row of the archive: each key is new after a restore, and the rows of `commands` stay as
  audit. So a key settled `applied` before the backup never answers `200` for a change that the
  restored zone lacks. The start settles each pending row by Decision 6, which reads a zone that the
  restore lists as `unknown`. `manual/backup.md` says both.

- **Decision 11, the command line:** `tadoru zone change <id>` takes five options. They are `--add`,
  `--remove`, `--off`, `--on`, and `--ttl <owner> <type> <ttl>`. It reads the version from `GET
  /api/zones/{id}/records?limit=1`, and sends the change with that version as `If-Match` and a
  random key of its own. A `409` says that the records of the zone moved since the read. A retry
  inside one run sends the same key and the same `If-Match`. A new run makes a new key, so a stored
  refusal of an earlier run never blocks it. `tadoru zone records <id>` prints the records page by
  page.

- **Decision 12, the limits, and the gates that hold them:**
  - A zone that a rollback brings back after a delete, a zone whose journal a cut or a remake
    replaced, and every zone after a restore can serve a serial behind one that the zone served. A
    record change then counts from the serial served. No secondary follows a serial of this server
    before phase 11.
  - The exit criteria of phase 11 gain a line, with a test. The serial that a zone serves never goes
    behind a serial that its apex served before. One serial never names two contents either. A
    secondary compares serials by the apex, and not by the id of the zone. Phase 11 keeps a durable
    witness for each apex: the last serial that the apex served, and a digest of the records that it
    served with it. The witness survives a restore, a delete and a zone made again under another id.
    A zone serves first at a start, a restore or a generation. Before it serves, its candidate
    serial C is compared with the serial W of the witness, by RFC 1982:
    - C equals W, and the records match the digest: the zone serves as it is. So a start or a
      generation that leaves a zone as it was moves no serial.
    - C is ahead of W, which RFC 1982 defines as a difference modulo 2^32 from 1 to 2^31 - 1: the
      zone serves, and the witness takes C and its digest.
    - C is behind W, C equals W with other records, or the difference is exactly 2^31, which RFC
      1982 leaves undefined: the serial moves past W by the scheme of the zone, in the revision that
      serves it, and the witness takes the new serial. Where the move cannot be made, the zone does
      not serve at all, an ordinary query of its SOA included, until it can. The test asks the SOA
      of a restored zone directly, as well as for a transfer. It also holds that a start with
      nothing changed moves no serial.
  - The route runs on a node that is the only writer of its zones (Decision 8).

- **Consequences:**
  - A zone takes changes of records through the API with no update policy. ADR-071 stands for every
    update that a client sends.
  - A change through the API does what its lines say and nothing else. Each line gets an outcome. No
    record changes its lifetime unless a `set_ttl` item says so. The lifetime of an add is never
    dropped, and a set that a request replaces keeps its lifetime.
  - A keyed refusal stays the answer of its key for the window, and a `503` or a `429` does not.
  - `control.sqlite` gains `record_changes`, its triggers, its migration and its prune, and the
    audit of record changes has a hard bound. `05-storage-layout.md` lists the table, its window and
    the bound, and `manual/backup.md` says what a restore does with it.
  - The version is per zone. A change of one zone no longer moves the version of the others. The
    quiet checkpoint of a zone moves its version once, and so does an edit of its directory that
    changes no record. The comment on `ConfigGeneration::nonce` no longer says that the version
    names the nonce.
  - An owed result holds back the writers of its zone's journal until the ledger takes it. A
    generation does not wait for it, and holds the zone instead. Where the head of the zone is
    unsettled, the zone takes no update. It counts one whole master file in the room of the set
    (ADR-096), and is a held zone for `held_replays`. Each update of another zone then replays it.
    With the fold (ADR-097), that is about one build of the zone, some 0.6 s at 100,000 records.
    Where the fold refuses the journal, it is up to about 28 s (ADR-081). The try at the next writer
    or tick ends that once the ledger works again. A journal that does not read ends it at a start,
    or after a cut or a remake with the server stopped.
  - `submit_change` of the client writer and of the ACME writer, the checkpoint, the freeze, the
    thaw, the prune of the journal and every generation gain the try of an owed result, right after
    they take the lock of the applier.
  - `Append::Io` says whether the write or the sync of the journal failed.
  - `manual/api.md`, `manual/cli.md`, `manual/troubleshooting.md` and `manual/backup.md` gain the
    route, the command, the refusals, the window, the quotas, the bound of the audit and the
    restore.
- **Superseded in part by ADR-334:** Decisions 1 to 4 for the lists of the payload, the fingerprint
  and the lifetime of a replaced set. Decision 1 point 4 for the serial: a change of notes alone
  moves the head of the journal and keeps the serial. Decision 6 for the row of a key and its
  outcomes, and for the list of writers that try an owed result first. Decision 11 for the options
  of `tadoru zone change`.

## ADR-151: The prune of a journal raises its header base in place, behind the floors of the kept revisions (adds to ADR-079, and supersedes part of it)

Decided 2026-10-20, with the prune of the journal of
`09-authoritative-zones/10-dynamic-updates-later.md`. The maintainer chose the prune alone. The
journal of a deleted zone waits for a task of its own. The maintainer took the fixes of the last
check of the draft (JPC3-001 to JPC3-004) with no further review. The bounds of the last append
in point 4, 256 frames and 1 MiB, and its three rounds, are proposals that the build can move.

- **Context:**
  - A journal only grows. A checkpoint moves the base mark of the next generation forward (ADR-070,
    ADR-081), but it keeps every frame of the file. So a zone with updates keeps every transaction
    that it ever took. The file grows, and so does the read of it at a start.
  - ADR-079 names the prune among the readers of the marks. It says that the ledger records the
    base and checksum of the header of each journal, "which the prune keeps up to date". It leaves
    three things open: the time of the prune, what it keeps, and the order of its writes.
  - No replacement of ADR-079 can prune. A cut keeps the header base of the journal it replaces,
    and `ControlStore::record_replacement` holds it to that. A remake starts at 0, resets the
    floor, and makes every kept mark stop counting, which breaks each kept rollback. So the prune
    keeps the journal and its id, and only raises its header base.
  - A revision replays a zone from its floor: the anchor, or the header base of the last remake of
    its chain after the journal of the anchor (`config::journal::chain::chain`). The anchor of a
    revision that neither marks nor lists the zone is the header base of a journal made under it.
    So a kept revision can need frames below every base mark.
  - The start stops a journal whose file does not hold the floor (ADR-079). So the ledger and the
    file must agree at every step of a prune and after a crash.
  - A live backup copies `control.sqlite` and the generations, and it takes no lock that a command
    wants (ADR-027). Its archive carries no journal yet. The backup task of
    `10-dynamic-updates-later.md` adds the journals after `control.sqlite`, and a prune can then
    run between those copies. A restore runs with the server stopped, under the lock of the state
    root, and a live backup can still be copying then.
- **Decision:**
  1. **What it keeps.** The prune takes the current journal J of a zone.
     - The kept revisions are every revision directory on the disk under `generations/`, but for
       a directory whose ledger row says that its revision never ran, such as a refused stage.
       The running revision is one of them.
     - For each kept revision R, the prune reads the chain of the zone under R with the standing
       of the zone in R, the ledger, and the header of the file, as `chain()` does. Where J is in
       that chain, the floor of R counts.
     - The new header base B' is the lowest sequence of the floors that count, and of each base
       mark of a kept revision that counts for J by ADR-079. B' is never past the floor of the
       running revision.
     - Where the record of any kept revision does not read, a read error included, the prune
       stops for that tick, with one warning. This is the rule of `ConfigManager::prune`: every
       way of not knowing what to keep deletes nothing.
     - The prune keeps every frame past B' byte for byte, and writes B' and the checksum of frame
       B' into the header.
     So every kept revision whose chain holds J still finds its floor and its marks in J. A kept
     revision whose marks a cut or a remake already stopped counting does not get them back. Its
     rollback stays refused, as before.
  2. **Which zones it takes.** The prune leaves these zones alone:
     - a listed zone with no anchor
     - a zone held stopped, lost or at its files
     - a zone whose head did not settle
     - a zone that a command at `received` names, and every zone while a command at `received`
       names no zone
     - a zone with `pending.jnl`
     - a zone whose journal the ledger does not record in place
     - a zone whose chain under a kept revision does not read

     A remake after the anchor of a kept revision needs no rule of its own. The floor of that
     revision is the header base of the remake, so B' is that base, and nothing is dropped. A
     frozen zone needs no rule of its own either, because no kept base passes its freeze.
  3. **When it runs.** The timer of the binary that runs the checkpoints runs at most one prune in
     each tick of a minute, after the checkpoint of that tick.
     - A zone is due where the frames at or below B' are more than 1,000, or take more than 4 MiB,
       the numbers of ADR-070.
     - It gives way to waiting updates as a checkpoint does (ADR-081): for up to ten minutes, and
       no longer once its dropped part passes twice the bound.
     - Of the zones that are due, the tick takes the one that has been due longest. A zone whose
       prune gave up its tick goes behind every other due zone, and keeps the time it became due
       for the order among those that gave up. So a zone that a stream of updates outruns does
       not hold off the prune of the others.
     - The prune of generations after a command runs no prune of a journal.
  4. **The order of a prune.** It is an exception to the order of a replacement of ADR-079,
     because the journal keeps its id and gets no link. The file comes first, and the ledger after
     it.
     1. Take the lock of point 6, exclusive, with no wait. Where a backup or a restore holds it,
        skip the tick. Keep it to the end of step 5.
     2. Under a short hold of the lock of the applier: check the gates of point 2, read B', and
        take the id and the header of J, and a whole end E with the checksum of its frame.
     3. Without the lock of the applier: write the header with B', and the frames past B' up to E,
        to `updates.jnl.prune`. The copy reads the file a frame at a time, and it syncs once, at
        its end. Where the frames past E are then more than 256, or take more than 1 MiB, the
        prune takes the new whole end as E, and copies the frames to it the same way. After three
        such rounds, it gives up the tick, deletes `updates.jnl.prune`, and a later tick tries
        again.
     4. Under one hold of the lock of the applier, from its check to its end:
        1. Check that J is still current, that its frame at E has the checksum of step 3, that the
           gates hold, and that the lowest floor that counts is still at or past B'.
        2. Measure the frames past E again. Where they are more than 256, or take more than 1 MiB,
           let the lock of the applier go, and go back to step 3 for another round, which counts
           toward its three. Otherwise append them, and sync the file and the directory of the
           zone.
        3. Rename `updates.jnl.prune` over `updates.jnl`, and sync the directory again.
        4. Only where that sync succeeded, record the new base and checksum of J in the ledger.
           The ledger refuses a base below the one it records, and a journal that it does not
           record in place.
        5. Where that sync failed, set `Head::Unsettled { known }` with the place of the old head,
           whether or not the new file reads. No update lands on the zone until the next start
           reads the file that the disk kept.
        6. Where that sync succeeded, open the journal again. Move the `Head::At` of the zone to the
           history of the new file, at the same place and revision, and move the key of the cached
           text bound of ADR-094 with it. Where the new file does not read, set
           `Head::Unsettled { known }` with the place of the old head. The room and the gates
           already treat that state as held back.
     5. Let the lock of point 6 go.

     The commit point of a prune is the rename together with the sync of the directory after it.
     A failure before the rename deletes `updates.jnl.prune`, keeps the old file, and logs a
     warning, and a later tick tries again. Where the sync after the rename fails, the disk can
     hold either file after a power loss, so an update that the new file took can be lost with
     it. Step 4.5 keeps every update off the zone until the next start. Review found a new file
     that read taking `Head::At` after such a failure (JPC3-001). A test fails that sync, reopens
     the new file, and holds that an update is refused. After a sync that succeeded, step 4.6
     runs whatever step 4.4 did. No update sees the new header with the old head, because the one
     hold of the lock covers both.

     A stray `updates.jnl.prune` is deleted by the start and by the next prune, and no writer reads
     it as a journal. Its name is not `updates.jnl.new`, so the finisher of a replacement of
     ADR-079 never takes it.
  5. **The base of the file and the base of the ledger.** A crash between the sync after the
     rename and step 4.4 leaves a file whose header base is above the base that the ledger
     records. One rule reads the two: the file base is at or above the ledger base, and the file
     holds the floor and every mark that counts. An equal sequence with another checksum is
     damage, and neither base moves back. These readers take the rule:
     - The start compares the floor with the file, not the bases. It then records the base of the
       file for each zone that it runs. A zone that it stops keeps the ledger base, and the cut
       below takes it as it is.
     - The recovery of a command at `received` (ADR-079) accepts a file base at or above the ledger
       base, where the file holds the floor and the marks that count. It does not refuse the scan
       for that alone. It can run before the start raised the row.
     - `cut_of` (`command/cut.rs`) accepts a file base at or above the ledger base, where the file
       holds the floor and the marks. Today it refuses any other base.
     - `ControlStore::record_replacement` (`crates/state`) takes the base of the file for a cut,
       and raises the row of the journal that it cuts to that base, in the same transaction.
       Today it refuses a cut whose base is not the base of the row.
     - `chain::base_of`, and the anchor of a listed zone or of a zone that is neither marked nor
       listed, read the ledger base of J. Point 1 keeps B' at or below each such floor of a kept
       revision, so a prune never passes what they read.
     - `journal::marks`, `bound`, `zone_states`, the check of a generation and the rollback each
       compare a mark or the floor with what the file holds. Point 1 keeps those in the file.
  6. **The lock of a backup and a restore.** A file `prune.lock` in the state root carries an
     advisory lock (`flock`).
     - A live backup holds it shared from before its copy of `control.sqlite` to after its copy of
       the last journal.
     - A restore takes it exclusive after the lock of the state root, and holds it until
       `mark_finished`. Where a backup holds it, the restore says so on standard error, and
       waits. So a restore never replaces the ledger, the generations or the
       journals under a backup that is still copying.
     - The prune takes it exclusive with no wait, from step 1 to step 5 of point 4. Where it is
       busy, the prune skips the tick.
     - No configuration command takes it, so ADR-027 holds for them.

     The kernel lets the lock go where a backup or a restore is killed, so nothing stays behind.
     A lock holds an inode and not a name, so the file is never replaced while it is in use:
     - The server makes it at its start, as its own user, with mode 0644 whatever the umask. No
       other process makes it. A backup beside a running server refuses where it is missing, and
       a backup or a restore with the lock of the state root does without it.
     - Each process opens it with no link followed, and refuses a file that is not a regular one.
       A hold that waited checks that the name still names the inode that it locked.
     - It belongs to this node alone. No backup writes its archive into the state root, and a
       restore refuses an archive that names it or `owner.sqlite`.
     - A restore keeps it in place, and puts back nothing over it.

     So the copy of a backup never meets a prune or a restore. Until the backup task copies the
     journals, the hold only orders a backup against the prune. Once it does, the ledger of an
     archive records the base of its journals.
  7. **What it records.** A prune writes no audit row, because it changes no record, no answer and
     no configuration. It logs one line at `info`: the zone, the old base, the new base, and the
     frames and octets that it dropped. A failure logs a warning.
  8. **What this supersedes.**
     - ADR-079, "the base and checksum of its header, which the prune keeps up to date": the file
       comes first, and the ledger after it, so after a crash the ledger records a base at or
       below the file (point 5).
     - ADR-079, "A cut keeps the header base of the journal it replaces" and "A remake … Its header
       base and its point are 0": both stay true at the time that the journal is made. A prune
       raises the base later, and a cut of a pruned journal takes the base of its file (point 5).
     - `05-dynamic-updates.md`, "The floor of a remake is its header base as the ledger keeps it,
       because the prune moves it": the prune never moves the floor of a kept revision (point 1).
     - `05-dynamic-updates.md`, "The prune moves both, so no check of the table can hold it": the
       prune raises both, and `record_replacement` takes the base of the file (point 5).
     - `05-dynamic-updates.md`, "It writes the rest to a new file and syncs it. It renames the new
       file over the old one and syncs the directory. Only then does the zone accept the next
       append.": the order of point 4.
     - `05-dynamic-updates.md`, "A journal only grows between two prunes, and the prune keeps every
       transaction that a kept generation needs.": the lock of point 6 keeps a prune out of a
       backup.
     - The task "The prune of the journal behind the kept generations" of
       `10-dynamic-updates-later.md`, "The ledger records the new base of a journal before the file
       with that base takes its place": the file comes first.
- **Why not a new kind of replacement with a link:** a replacement can carry the kept frames and
  their pairs to a new journal. It needs a kind of its own in ADR-079, and a row and a link at each
  prune. The chain then grows with each prune. The walk of each chain then reads one more journal
  at each prune, until something compacts the links. The prune of the same journal needs none of
  that.
- **Why not in the prune of generations:** that runs after every command, under the lock of the
  applier. The rewrite of a journal of some MiB there holds every command and update.
- **Why not option (a) alone, a ledger below the file for a backup:** a backup that copies an old
  generation before a prune keeps it in the archive. The live server can then prune past the floor
  of that generation, because it left the kept set. The archive offers a rollback that its
  journals cannot replay. The lock of point 6 keeps the prune out of the backup.
- **Consequences:**
  - A journal holds about the frames of its kept revisions, plus the frames past B' that are not
    due yet. The 1,000 frames or 4 MiB of point 3 are the usual threshold, not a bound. The part
    past them grows beyond twice that threshold where updates keep the prune waiting, where a
    backup holds the lock of point 6 for long, and where the prune of a zone gives up tick after
    tick.
  - The lock of the applier holds for the frames that land during the copy, not for the copy.
  - A rollback to a kept revision whose chain holds J finds its frames. A rollback to a generation
    that the prune of generations deleted is refused, as before.
  - The pairs of the ledger that name frames below B' stay. The lost rule reads them against the
    end of the file alone, so they count as held.
  - A backup that runs for an hour holds the prune off for that hour, and a restore waits for it.
    No configuration command waits for it.
  - The state root holds one more file, `prune.lock`. It is empty, it belongs to one node, and no
    archive holds it. It is deleted only with no server, backup or restore running, because a
    process that makes it again then locks another file. `05-storage-layout.md` gets its row.
  - A prune that a stream of updates outruns gives up its tick. The zone goes behind the others,
    and a later tick tries it again.
  - The journal of a deleted zone stays, as today. Its deletion is a task of its own in
    `10-dynamic-updates-later.md`. It needs a terminal state of the ledger that each reader and
    writer of ADR-079 knows, and a hold of the lock of the applier for the check and the deletion.
    The maintainer moved it out of this ADR on 2026-10-20.

## ADR-152: The kernel's word on the socket also proves an operator for a new stub zone (extends ADR-087)

Decided 2026-10-20 by the maintainer, with the task of `09-authoritative-zones/07-zone-types.md`
for the files of a zone by kind in `POST /api/zones`.

- **Context:**
  - ADR-087 admits the kernel's peer credential on the socket for nine zone routes, `POST
    /api/zones` among them, which made a primary alone. Its point 1 says that a route of the list
    that later takes a kind of zone that it does not take today decides again.
  - `POST /api/zones` now takes `"kind": "stub"`. A static stub gets `zone.toml` and a
    `records.zone` of its servers. A learned stub gets `zone.toml` alone, with its primaries.
  - A stub decides where the walk for the names under it starts, and a learned stub asks its
    primaries over plain DNS. So a stub sends the questions under its apex to servers that its
    files name. Review ZK1-001 found this power granted with no decision.
  - The uid that the socket admits owns the configuration root. It can write
    `zones/<id>/zone.toml`, and a `records.zone` beside it, and the watcher applies them as one
    revision, with the same checks. The route is the narrower form of that power, as for ADR-098
    and ADR-150, and it refuses what the watcher and the command applier refuse.
- **Decision:**
  1. The peer credential proves a caller for `POST /api/zones` of each kind that it takes: a
     primary, a static stub and a learned stub, through `writer_or_socket`. The rest of ADR-025
     and ADR-087 applies unchanged. Two uids count: the uid that the server runs as, and root. The
     role is `operator`. A credential that arrives wins over the kernel's word. A change records
     its actor as `uid:<n>` of the peer.
  2. On the TCP doors of phase 10, an account alone proves a caller: a session with its forgery
     token, or a bearer token, with the role `operator` or `admin`. The kernel's word exists on
     the socket alone. The route opens no listener and binds nothing.
  3. A kind that the route takes later, such as a secondary, decides again, as ADR-087 point 1
     says.
- **Why not an account for a stub alone:** the uid writes the same files into the configuration
  root with no account, so an account on the route would protect nothing that the files do not
  give. It would also take the route away from a person at a shell on the machine, the reason of
  ADR-031 and ADR-087.
- **Consequences:**
  - Any program that runs as one of the two uids can make a stub with no credential, and so
    direct the questions under its apex. That is the premise of ADR-025: such a program owns the
    roots already.
  - `tadoru zone create` makes primary zones alone, so the command line gains no stub through
    this ADR.
  - The deletion of a stub through `DELETE /api/zones/{id}` is a task of its own in
    `07-zone-types.md`. Its peer credential follows ADR-087, which lists the route.

## ADR-153: The snapshot of the cache keeps the part of each validating forward at its trust epoch (extends ADR-040)

Decided 2026-10-21 by the maintainer, with the task of `09-authoritative-zones/07-zone-types.md`
for a trust epoch of a validating forward.

- **Context:**
  - ADR-040 keys a cache snapshot by the configuration that decides an answer. The snapshot holds
    the shared part of the cache. The part of each stub zone stays out, because its trust epoch
    is a number of one process, and the walk of the stub asks again after a start.
  - The answers of a validating `[[forward]]` rest on the DS set of the route above its suffix.
    They sat in the shared part, so a change of that route moved the cache generation and emptied
    the whole cache: a zone or a cut over the suffix, and each refresh of a learned stub above it
    that brings other servers (review FE2-003, a cost the maintainer accepted).
  - Each validating forward now has a part of the cache of its own, at a trust epoch that its new
    chain store moves, as a stub has. A change of the route above it empties that part alone.
  - Today the answers of a forward are in the snapshot, because they sat in the shared part. Left
    out like the parts of the stubs, the names of a forward would start cold after each restart,
    such as the names of a private domain of the network behind a forward.
- **Decision:**
  1. The snapshot holds the shared part, and the part of each validating forward at its trust
     epoch. Each name block says its route: 0 for the shared part, or 1 and the suffix of the
     forward. The form goes to version 4, and a file of version 3 is refused until the next
     snapshot write of the build replaces it, which costs a cold start.
  2. A load files each name of a forward in the part of the same suffix, at the trust epoch that
     runs in the new process. A name of a forward that does not validate there is not filed.
  3. `AnswerIdentity` keeps the routes above each validating forward. A snapshot written under
     other routes above does not load, as before. The identity holds no list for each forward, so
     a snapshot written before a refresh that brought other servers loads nothing after it, as
     before.
  4. The parts of the stub zones stay out, as before.
- **Why not leave the parts of the forwards out:** a restart would empty the names of every
  validating forward, which the snapshot keeps today, and the reason of ADR-040 is a warm start.
- **Why not the routes above each forward in the snapshot:** a load could then drop the names of
  one forward and keep the rest. That is more work in the identity and the load for a restart
  after a refresh, which is rare beside the refreshes that the running server now takes with no
  cold cache. A later task can add it.
- **Consequences:**
  - A running server keeps the rest of the cache when the route above a validating forward
    changes. Only the part of that forward goes, until its lifetime ends or the cache evicts it.
  - A forward that does not validate keeps its answers in the shared part, as before.
  - This build refuses a snapshot of version 3, and starts cold, until its next snapshot write
    replaces the file. A stop before that write refuses it again at the next start.
  - This is a second exception to the "same cost" of ADR-040, beside the switch of rebinding. A
    change of the route above a validating forward costs the running server the part of that
    forward, and the next start the whole snapshot, because `AnswerIdentity` keeps the routes
    above whole. It is accepted because a restart after such a change is rare beside the changes
    that the running server now takes with the rest of its cache, and the list of the routes above
    each forward is left for later (above).
  - The part of a forward holds every name of its answers, an alias out of its suffix and its
    target included, so the reader takes a name of a forward part outside its suffix. Review found
    such a name refused, which made every start cold while the entry lived (FN1-001).
  - The fuzz seeds of `snapshot_decode` are written again (`cargo test -p cache seeds`).

## ADR-156: Aging keeps a time per record in the journal and the file, and an hourly sweep removes stale groups behind a clock of its own (adds to ADR-069, ADR-070, ADR-075, ADR-087, ADR-094 and ADR-095)

Decided 2026-10-21 by the maintainer, with the aging tasks of
`09-authoritative-zones/10-dynamic-updates-later.md`. The maintainer took the fourteen defaults of
the plan pass of aging, and three answers of the review of the first draft: a grace kept on the
disk that fails closed, a grace as long as the outage, and a maximum interval of 365 days. After the
check of the second draft, the maintainer chose one state of aging on the disk, which a restart
keeps. An operation that takes times back gives a full grace. The intervals follow a common model
of aging: a no-refresh interval, then a refresh interval, and a sweep only after both. Where an
operator turns aging on or changes it, a grace interval comes first.
Safety comes first.

- **Context:**
  - ADR-069 decides the mark `;refreshed=<time>` beside a record in the master file, and nothing
    else. The design of `05-dynamic-updates.md` says that a record that an update added ages: the
    server removes the ones that nobody refreshed for a time that the operator sets.
  - The journal already writes a time on each added record (`journal::Added.refreshed`, zero for
    none), and the replay refuses any time today (`ReplayError::Refreshed`). Nothing reads the mark
    in a file.
  - The plan pass and the review of the first draft found these gaps:
    - every change transaction must move the serial, and a refresh changes no record
    - a time was set but never cleared, so a rollback kept times that its files do not have
    - the group of a name had no rule for a name with several clients or several types
    - nothing kept a sweep from removing the address of a name server
    - the clock gate of the process trusts a wall clock once it is synchronized, and does not see a
      later jump. So after a clock that jumps a month forward, the next sweep removes every dynamic
      record.
    - a grace held only in memory is lost at a restart, and a lost file of state looked like a
      first start
- **Decision:**
  1. **The time of a record.** A zone keeps a time per served record, by its identity: the owner in
     any case, the type and the canonical data. The time is whole seconds since 1970. A record with
     no time is static and never ages. A valid mark is an explicit opt-in to aging, whoever wrote
     it.
     - Where a record leaves the zone or is turned off, it loses its time.
     - A turn on, and an add through the API or ACME, give none.
     - A new lifetime keeps the time.
     - A rollback and a restore take the times of the target files exactly: a record that the
       target marks has its time, and one that it does not mark has none. The zone is listed as
       today, and serves those files.
  2. **The journal.** The format does not change, and only `Addition::New` carries a time:
     - An `Addition::New` of a record that the zone does not serve adds it, with its time or none.
     - An `Addition::New` of a record that the zone serves, the same as written with its lifetime,
       is a time change. A time sets it, and zero clears it. A record whose identity the zone serves
       at another lifetime is refused, because a new lifetime is a removal first.
     - A change of the lifetime is a removal and an add, and the add carries the final time.
     - The replay judges an add after the removals of its transaction. It refuses a time on
       `Addition::TurnedOn` and on `Addition::AddedOff`, and an off record has no time. The fold
       holds the same rules.
  3. **The serial.** A change transaction keeps the serial equal only where every added record is a
     time change and nothing is removed. Any change of a record, of the list of records turned off,
     or of the SOA moves the serial ahead, and so does a mix. The replay and the fold both check
     it. A transaction of time changes alone passes the room of ADR-094 where it does not grow the
     export of the zone. It costs no replay of records.
  4. **Upgrade and downgrade.**
     - A file with a comment that starts `;refreshed=` and does not read as a mark is refused at
       the upgrade, with its line and the way out: fix the mark or remove it.
     - A build without aging refuses a time set in a frame past the base before it checks the
       serial. Each kind of frame gives this result there, and each result but the last stops the
       zone:
       - times set alone, at an equal serial: `ReplayError::Refreshed`
       - times cleared alone, at an equal serial: `ReplayError::SerialNotAhead`
       - times set and times cleared, at an equal serial: `ReplayError::Refreshed`
       - a change of records with a time set, at a serial ahead: `ReplayError::Refreshed`
       - a change of records that clears the time of a record that it keeps, at a serial ahead:
         `ReplayError::Held`
       - a change of records with no time set and no clear, and a sweep: the frame replays, and
         the records that it adds are static
     - Marks in a checkpointed file read as comments in that build, so those records become static
       and stop ageing. That is the safe side.
     - The supported downgrade: remove `[update.aging]`, run `tadoru zone checkpoint` for each zone
       with aging, then install the older build. The checkpoint leaves no frame past the base.
  5. **The file.**
     - The mark is `;refreshed=<YYYY-MM-DDTHH:MM:SSZ>`, the first word of the comment on the line
       where a record ends. It is UTC, in whole seconds, from 1970-01-01T00:00:01Z to
       9999-12-31T23:59:59Z. A record is in a file once, so it has one mark at most.
     - Each of these is a refusal with its line:
       - another form, an offset, a zero time, or a time out of range
       - two marks on one record: `;refreshed=` right after the time, or at the start of a later
         word of the comment, a word that blanks delimit. The text inside a word, such as
         `note;refreshed=x`, `\;refreshed=x` or a URL that holds it, is comment.
       - a mark where no record ends: on a line of its own, inside parentheses, or on a directive
       - a mark on an `;off` line, on the SOA, or on an ANAME. An ANAME has no record on the wire
         and no update adds one, so it never ages.
       - a mark in a zone that is not a primary
       The reader refuses the first four. The check of the configuration refuses the last.
     - A rewrite puts the mark right after the `;` of an existing comment, or at the end of a line
       with none, or changes it in place, or takes it away for a clear. A record turned off loses
       its mark. The export writes each mark.
     - The text bound of ADR-094 counts 32 octets more for each timed record.
  6. **The time and its arithmetic.** Every computation of aging uses checked arithmetic. A
     deadline that overflows is not reached. A time in the future neither refreshes nor expires
     until the clock passes it. A record is in its no-refresh interval while now less its time is
     below the no-refresh interval. It is stale where now less its time is at least the no-refresh
     interval plus the refresh interval.
  7. **An update.**
     - With aging on, a record that an update adds as new gets the time now.
     - An add that takes effect on a record that the zone serves before and after is a refresh: a
       repeat add, or a delete and an add of the same record. The Working set of an update keeps a
       trace of the adds that took effect, and the refresh comes from it.
     - A group is the RFC 4703 set at one owner: A, AAAA, PTR and DHCID. Each member keeps its own
       time.
     - The gate of a group reads one snapshot: its timed members after the removals of the
       transaction and before its adds. A record that the transaction removes and adds again
       counts as kept, with its time. The adds do not change the snapshot, so their order changes
       nothing.
     - Where the snapshot holds no timed member, or its newest time is out of its no-refresh
       interval, a refresh of any member or an add of a member with a time moves every timed member
       of the group to now. Otherwise only a new member gets its time, and no other time moves.
     - Another type at that owner refreshes alone, by the same rule, with its own record as its
       snapshot.
     - A refresh alone writes a transaction of time changes, with an equal serial.
  8. **The sweep.**
     - Protection is judged on the zone before the sweep. The sweep never removes these:
       - the A or AAAA records at the owner of an NS target of the apex inside the zone
       - glue that any delegation names
       - an NS record at the apex, and the SOA
     - A group is stale by its newest member, before the protected members leave it. The rest of a
       stale group goes together. A lone record is stale by its own time. Neither goes before the
       grace of point 11.
     - It takes whole groups, oldest first, then in canonical order, up to 1,000 records and 1 MiB
       in the journal. The rest waits for the next sweep. A group larger than that bound is taken
       alone, in a sweep of its own, within the hard limit of a journal frame. A group past that
       limit is kept, with the reason `bound`.
     - The removal is one transaction, and moves the serial once by the scheme of the zone.
     - It is all or nothing. Where a rule of the zone or a check across files refuses the zone
       after, the sweep removes nothing. It keeps every record, with one warning.
  9. **The clock of aging.**
     - Updates, refreshes and sweeps read a clock of their own. It is anchored at a trusted wall
       reading, and moves with the boot-time clock of the host (`CLOCK_BOOTTIME` on Linux), so a
       suspend of the host is no jump. Where the host has no such clock, the monotonic clock
       serves, and a suspend reads as a jump.
     - A step: at each tick the clock takes the wall time less the boot time. A change of that
       offset by more than 5 minutes since the last tick is a step, and a slower drift is none. A
       step holds the clock:
       - no sweep runs
       - no refresh moves a time
       - a new record takes the time of the aging clock
     - A quiet timer of boot time starts at each step, and a further step starts it again. After
       one quiet hour, where the clock gate says `Synchronized`, the anchor moves to the wall clock.
       Otherwise it moves only with `tadoru zone aging resume`, which the gate refuses where it says
       `Wrong`, below the floor of the build. The resume takes the wall clock as it is, right or
       wrong. Only the grace of point 11 then protects the records.
     - A restart keeps no boot time, so a restart during a hold starts the quiet hour again.
  10. **The state of aging on the disk.** `STATE_ROOT/aging.clock` holds every piece of the state
      of aging, with a version:
      - the last aging time
      - whether the clock is held, the aging time where the hold began, and the sum of the forward
        steps since then
      - for each zone: the start of an outage that is still open, the end of its grace, and a mark
        that the zone owes a full grace
      - a running mark, which says that a server runs aging on this file
      - The server writes the file on each change of that state and once an hour. It writes
        `aging.clock.new`, syncs it, renames it over the file and syncs the directory. A change
        that lets a sweep run is on the disk before that sweep. The end of a hold and the end of
        an outage are such changes. A change that holds the clock or protects a zone is on the
        disk before the step that needs it goes on. A start deletes a `.new` that a crash left.
      - A restart during a hold stays held, because the hold is in the file.
      - The server writes the running mark, synced, at its start before any aging runs, and clears
        it at a clean stop. Where that write fails, the start runs no aging. A start that finds the
        mark set, or a `.new` that a crash left, cannot know that the file holds the last change of
        state. A hold whose write failed or never finished is such a change. So the clock is held
        until one quiet hour or the resume, and the end of that hold gives every zone a full grace.
      - It fails closed. Where the node has aging state and the file is missing, does not read, has
        another version, or cannot be written or synced, the clock is held, and no sweep runs until
        `tadoru zone aging resume`. The node has aging state where a kept generation records
        `aging_since` for any zone. Only a node with none starts a new file. A resume over a file
        that was missing or did not read gives every zone a full grace, because the file held the
        history.
      - At a start, the clock never begins before the time of the file. Where the wall clock is
        more than the shortest refresh interval past it, the clock is held until the resume
        command. Otherwise the time between is an outage of the stopped server (point 11).
  11. **The grace.** No record of a zone is swept before the end of each grace of the zone. Each
      grace has a start that the disk keeps, and an end that the server writes before the sweep
      that it allows.
      - Activation. The record of each generation carries `aging_since` per zone, from the aging
        clock. A generation that turns aging on, or changes an interval, sets it to its activation,
        and a generation that changes neither carries it forward. No record is swept before
        `aging_since` plus the refresh interval.
      - An activation while the clock is held changes no generation. At the end of the hold, the
        server gives each zone whose `aging_since` is at or after the start of the hold a full
        grace, in `aging.clock`, before any sweep. The override is local to the node.
      - A full grace. A rollback, a restore, a remake and a cut give their zones a grace of one full
        refresh interval, because how far the times went back is unknown. Each writes the mark of a
        full grace for its zones into `aging.clock`, synced, before it commits. A mark without its
        operation, after a crash, costs only a grace. The operation holds the lock of the applier
        from the write of its mark through its commit. The tick of aging takes the same lock to
        turn a mark into an end, so no tick takes a mark before its operation commits. At its first
        tick with the clock not held, the server turns each mark into an end. The end is now plus
        the refresh interval, and it is on the disk before any sweep of the zone.
      - A restore runs with the server stopped, under the lock of the state root, and no tick runs
        then. Where the local `aging.clock` reads at this version, the restore writes the marks
        into it, synced, before it commits. Otherwise the restore commits, the clock fails closed
        by point 10, and the resume gives every zone a full grace.
      - An outage. These states stop refreshes, and each gives a grace as long as it lasted, at
        most one refresh interval, from its end:
        - the server stopped, from the last time of the file to the start
        - the zone frozen, stopped, at its files or listed, from the aging time where it entered
          the state. As the zone enters the state, the server writes that start. A zone found in
          the state at a start with no start in the file takes the last time of the file.
        - the clock held, from the start of the hold to its end, plus the sum of its forward steps
        At the end of an outage, the server writes the end of the grace and clears the start. Both
        are on the disk before the next sweep of the zone. A zone keeps the earliest start that is
        open and the latest end.
      - Turning aging off keeps the times and stops the sweeps.
  12. **The configuration of a zone.** `zone.toml` gains `[update.aging]`, with
      `no_refresh_interval` and `refresh_interval`, 7 days each by default, from 1 hour to 365 days.
      Aging is on where the table is there. It needs `[update]`, and a stub refuses it.
  13. **The sweep as a writer.**
      - The sweep has an origin of its own, `aging`, as ACME has (ADR-082). Its commands are in the
        audit, which adds to ADR-075. Its id is `aging:` and 128 random bits.
      - It goes through the path of an update under the lock of the applier, as
        `Payload::AgingSweep`. It computes its change before its row. A sweep records no row where
        it removes nothing, or where a check refuses it.
      - It joins the writers that try an owed result first (ADR-095 Decision 6).
  14. **The scheduler.**
      - The tick of the checkpoints runs the sweep, then the checkpoint, then the prune, so ADR-151
        keeps its checkpoint before its prune.
      - At most one sweep runs a tick, in the fair order of the prune, by the zone due longest.
      - A zone is due one hour after its last sweep. A zone passed over, or whose sweep failed, is
        due again one hour later. A change of its intervals makes it due at once. A deleted zone is
        forgotten.
      - At a start, the zones are due one a minute, in the order of their ids.
      - A sweep gives way to waiting updates by the ten-minute rule of ADR-081.
      - It passes over a zone that is frozen, off, held stopped or at its files, unsettled, listed,
        with a command at `received`, or under a held clock.
  15. **The resume.** The kernel's word on the socket proves an operator for
      `POST /api/aging/resume`. That extends the list of ADR-087 point 1. With the server stopped,
      `tadoru zone aging resume` writes `aging.clock` under the lock of the state root.
  16. **Each operation.**
      - A checkpoint writes every time into the file.
      - A prune keeps the frames past the floor, and with them their times.
      - A cut gives the times of the replay to its point, and a full grace.
      - A remake keeps the marks of the files that it binds, and gives a full grace.
      - A rollback and a restore take the marks of the target files, as point 1 says, and give a
        full grace.
  17. **For phase 12, zone replication.** A transaction of time changes alone is never a reason for
      NOTIFY or a delta of IXFR, and a checkpoint that changes only marks causes no NOTIFY. A sweep
      that removes records moves the serial, and causes NOTIFY.
  18. **What the operator sees.**
      - `dns_aging_removed_total{zone}`, a counter.
      - `dns_aging_kept{zone,reason}`, a gauge of the last sweep, with the reasons `ns-address`,
        `glue`, `rule`, `cross-file` and `bound`.
      - `dns_aging_clock_held`, 1 while the clock is held and 0 otherwise.
      - A warning per zone and reason at most once a day, and one warning for the node at each step
        of the clock.
      - The health report names a held clock, with the way out.
      - The export shows the times, and the version of the records of a zone (ADR-095 Decision 7)
        moves with each refresh.
- **Why not a new flag of addition for a refresh:** a build without aging reads it as damage.
  `Added.refreshed` already gives a precise stop, and a flag adds no invariant.
- **Why not a serial for each refresh:** each renewal past the no-refresh interval then moves the
  serial, and a secondary fetches a zone that did not change.
- **Why not every timed record of a name as one group:** an unrelated stale record then lives for
  ever beside a renewing address. One stale imported mark also removes a fresh record.
- **Why not a gate that counts the new members:** a new member has the time now, so the gate then
  never opens, and two adds give a result that depends on their order.
- **Why not a sweep group by group:** it costs one check per group under the lock, and its result
  depends on the order.
- **Why not the clock gate alone:** it does not see a jump after it trusts the clock.
- **Why not a state of aging in memory, or in the generation:** a restart then loses a hold or a
  grace, and a generation does not change after it commits, so it cannot hold the end of a hold
  that comes later.
- **Why not a grace after a rollback as long as the rollback took:** the target files hold times
  that are older by an amount that nothing records.
- **Why not a share of the records per sweep:** it slows a mass removal after a jump, and does not
  stop it.
- **Why not a total age with no grace:** turning aging on again, or shortening it, then removes in
  bulk at once.
- **Why not an audit row for every sweep:** a zone with aging then adds 24 rows a day that say
  nothing.
- **Consequences:**
  - A DHCP server must send an update on each renewal, and the refresh interval must be longer than
    the time between two renewals. `manual/zones.md` says so.
  - A downgrade takes the path of point 4.
  - A record kept for a check across files stays until an operator removes it, and the gauge names
    it each hour.
  - The state root gains `aging.clock`, which belongs to one node and which no archive carries. A
    restore on a new machine, or a lost file, holds the clock until the resume, and the resume
    gives every zone a full grace. `05-storage-layout.md` gets its row.
  - Each refresh moves the version of the records of its zone, so a console that edits a zone
    under refreshes meets more `409` answers.
  - The resume route and its socket rule are a change of authorization, which the review of its
    task reads as one.
- **Superseded in part by ADR-334:** point 2, where the journal format does not change: a frame
  gains a section of notes. Point 3, where a frame of notes alone also keeps the serial. Point 4,
  where no downgrade crosses a build that writes notes, and its consequence "A downgrade takes the
  path of point 4". Point 5, for the order of the marks. Points 9 and 10: the clock half is built
  first, as the zone clock, and a zone with `record_expiry` also fails closed. Point 13: the expiry
  sweep is a second writer, of the origin `expiry`. Point 15, for the name of the resume. Point 17:
  a frame of notes alone is no reason for NOTIFY or a delta of IXFR either. Point 18, for the name
  of the gauge. The refresh encoding rules of point 2 stand.
- **Superseded in part by ADR-354:** point 9, "a slower drift is none". A running clock that is
  more than 5 minutes away from the wall holds, as after a step.
- **Superseded in part by ADR-355:** point 10, "the last aging time". While an outage of expiry is
  open, the file holds its start in place of the last time of the clock.

## ADR-157: The ledger forgets a finished update, ACME or aging command at least 7 days after it finishes, and the id of each holds 128 fresh random bits (adds to ADR-079, ADR-082 and ADR-095 Decision 10, supersedes part of ADR-075)

Decided 2026-10-21 by the maintainer, with the prune of the ledger in
`09-authoritative-zones/10-dynamic-updates-later.md`.

- **Context:**
  - Every dynamic update and every ACME record adds a row to `commands` of `control.sqlite`, with
    its zone and its place in a journal. Nothing deletes one. A DHCP server that renews every hour
    adds thousands of rows a month for ever. The sweep of aging (ADR-156) adds one row for each
    sweep that removes records.
  - The recovery of a start finds a command of a journal by the digest of its id, among the commands
    at `received` (ADR-079). Once old rows go, a new command can take the id of an old one whose
    frame is still in a journal. Its old row of `journal_places` is gone, so `finish_in_journals`
    then takes the old place for the new command. The recovery marks it activated, though its change
    never landed.
  - The writers of these rows draw fresh ids today: `update_command` for the query path, and
    `acme_id` for ACME, which also binds the record into its digest. Each other writer keeps its
    rows for a reason of its own:
    - A change of the configuration, a rollback and a checkpoint that writes a file record a
      revision through `ControlStore::record`. An automatic checkpoint also draws 128 random bits
      in `ConfigManager::checkpoint_kept`, but its row keeps its revision.
    - A freeze, a thaw, a checkpoint that writes nothing and a journal command have no revision.
      They keep the origin of the operator, which this prune does not name.
      `ControlStore::record_journal_command` refuses the origin of a dynamic update.
    - A record change keeps the rules of ADR-095 Decision 10.
  - The plan pass weighed tombstones: a place kept for each pruned row. They need a table, triggers,
    the lineage of every cut, and a rule for each restore whose journals and ledger come from
    different moments.
- **Decision:**
  1. **The contract.** Every row that this prune can delete has an id that the server made fresh,
     with 128 random bits in it. These are the rows of origin `dynamic-update`, `acme` or `aging`
     with no revision. A caller that submits such a command with an id of its own is outside this
     guarantee. The risk of a collision of 128 bits is accepted. The doc comments of
     `ConfigManager::submit_update`, `submit_update_while` and `submit_acme_record` say so.
     Every other writer keeps every row, by its revision, by its origin, or by the rules of
     ADR-095 Decision 10, as the context says. To prune a row of another kind takes an ADR of its
     own.
  2. **What goes.** A row of `commands` goes where all of these hold:
     - Its origin is `dynamic-update`, `acme` or `aging`, and it has no revision.
     - It is `activated` or `failed`, so a row at `received` never goes.
     - It finished before the cutoff, now less 7 days. The cutoff is computed with checked
       arithmetic, and a row at the cutoff exactly stays.
     - It is not an ACME add that `held` keeps (ADR-082). A removal can expire while its add stays
       held. An add that a removal released can expire by its age.

     Its rows of `command_zones` and `journal_places` go with it. Its row of `acme_records` goes
     first, in the same transaction. A record change keeps the rules of ADR-095 Decision 10, with
     one exception to them. Decision 10 says that the prune of its window deletes each row past
     the window. The prune keeps an `applied`, `failed` or unknown row of `record_changes` past its
     window while its command is at `received`, until the repair settles the command, as the start
     keeps it.
  3. **What stays.** `journal_highest` stays for every journal id, and so do `journals` and
     `journal_links`. The lost rule of ADR-079 reads `journal_highest` and the marks, so a pruned
     command never makes a journal read as lost.
  4. **The recovery.** A pruned command is not at `received`, so it claims no frame. A frame whose
     command is gone has no owner, and the scan passes over it, as today. `PlaceHeld` still covers a
     place whose row is in the ledger. No row needs a pin: a command that the recovery reads is at
     `received`, and is never pruned.
  5. **Repeats.** A command sent again with the same id gets the answer of its row while the row
     is there. A row stays at least 7 days after it finished, and until a prune that commits
     deletes it. A batch limit, a failure or older rows can make it wait longer, and a held ACME add
     stays while it is held. An id is a new command only after its row is gone.
  6. **When.** `ConfigManager::prune_ledger` runs it. It takes the lock of the store and not the
     lock of the applier.
     - The tick of the checkpoints runs it after the checkpoint and the prune of the journal.
     - A start runs one batch, after the recovery and the replay.
     - A batch is one transaction of at most 1,000 rows, in the order of `finished_at` and the id,
       over a partial index of its own.
     - The tick starts no further batch after 10 batches or 50 ms. A batch that runs can overrun
       the 50 ms, so the hard bound is 1,000 rows a transaction.
  7. **The audit.** ADR-075 keeps every command but the updates in the audit. The rows of ACME and
     of aging now stay in it until a prune deletes them, at least 7 days after they finish. The rule
     holds for every other command. No route or command reads the audit yet.
  8. **What the operator sees.**
     - The pages that old finished rows free are used again. Where the prune keeps up, the rows of
       updates, ACME and aging reach a steady high-water mark. Rows wait while the prune fails or
       falls behind, and a held ACME add stays while it is held. The file does not shrink, and
       other data can still grow it.
     - An archive carries the metadata of the commands, not the updates: it holds no journal.
       After a restore, the old rows go over the next ticks, and a held ACME add stays.
     - There is no setting. The retention keeps the ledger small, and the safety of the recovery
       does not rest on it.
     - Two counters, `dns_ledger_rows_pruned_total`, which grows only after a batch commits, and
       `dns_ledger_prune_failures_total`.
     - One warning at most once an hour while the prune fails.
  9. **What this supersedes.**
     - ADR-075, "keeps every other command, a change of records through the API and an ACME record
       included": an ACME row and an aging row stay at least 7 days after they finish, and until a
       prune deletes them.
     - `05-storage-layout.md`, the row of `control.sqlite`: "A command of a dynamic update or of
       ACME stays while the journal holds its transaction". The first task of the prune changes it.
     - The task line of the prune in `10-dynamic-updates-later.md`, which asked how a stale frame
       is told from a new command.
- **Why not tombstones:** they make reuse safe only with the lineage of every cut and a rule for
  every restore. Each costs a table, triggers and a reading of their own in the recovery. They also
  guard against an event that fresh random ids make negligible.
- **Why not the time of the frame against the time of the row:** the time of a frame is the time of
  its command's row, so one step back of the clock makes an old frame look new.
- **Why not keeping every row:** that is the growth this decision removes.
- **Consequences:**
  - A freeze, a thaw, a checkpoint, a journal command and every change of the configuration keep
    their rows, as before.
  - A test that submits an update with an id of its own stays valid, because no prune runs inside
    it.
  - The index of the prune is migration 12, after migration 11 of the record changes, because the
    runner applies only versions past the highest one it has.
  - `05-storage-layout.md`, `manual/backup.md` and `manual/observability.md` change with the code
    that makes them true.

## ADR-158: `replaces-itself` holds any two lines among the adds and the turns on (extends ADR-095 Decision 3)

Decided 2026-10-21 by the maintainer, with tasks 3 and 4 of the record change in
`09-authoritative-zones/07-zone-types.md`.

- **Context:**
  - ADR-095 Decision 3 refuses `replaces-itself`, "two adds that replace each other under RFC
    2136", from the request alone. A CNAME replaces a CNAME at its name, a DNAME a DNAME, and a WKS
    record the WKS record of its address and protocol.
  - The engine turns records on in step 4, before the adds of step 6. A turn on and an add of two
    CNAMEs at one name would then turn the first on, and the add would replace it. The turn on
    reads `applied`, and its record is in no list of the zone after: not served, and not off.
    Two turns on of two CNAMEs at one name do the same inside step 4.
  - `replaces-record` covers a record that the zone serves, and these records are not served
    before the request. So no rule of ADR-095 refuses the case. The review of the plan found it
    (RPZ-009).
- **Decision:** `replaces-itself` holds two lines among the adds and the turns on of one request
  that replace each other under RFC 2136: two adds, an add and a turn on, or two turns on. Each
  case is a `422` of the request alone, which names the second line, as ADR-095 refuses two adds.
  A turn on is a record line of the request, so the check needs no zone.
- **Why not let the second line win:** the first line would then read `applied` and do nothing,
  which is the answer of RFC 2136 that ADR-095 sets aside: each line does what it says.
- **Consequences:**
  - The checks of the request alone (`zone::Edit::new`) read the turns on with the adds. The
    tests hold an add and a turn on, and two turns on, of CNAME, DNAME and WKS.
  - The other rules of ADR-095 stay as they are.

## ADR-160: The 1,024 octets of `If-Match` count the form that the row keeps (narrows ADR-095 Decision 4)

Decided 2026-10-22 by the maintainer, with task 5a of the record change in
`09-authoritative-zones/07-zone-types.md`.

- **Context:**
  - ADR-095 Decision 4 refuses "an `If-Match` over 1,024 octets in all its field lines" with a
    `400`, and says that the row keeps every precondition that passes.
  - The row keeps the field lines joined with `, `, at most 1,024 octets (Decision 6, migration 9).
    The join adds two octets between two lines. So two lines of 512 octets each are 1,024 octets
    in all, and 1,026 joined: by the lines the route takes them, and the row refuses them.
  - The short check of task 5a found the code bounding the joined form while the decision named
    the lines (R5B-002).
- **Decision:** The bound of 1,024 octets counts the precondition as the row keeps it: the field
  lines of `If-Match`, joined with `, `, separators included. A request whose joined form goes over
  1,024 octets is a `400` before the lock, as Decision 4 has it. `Precondition::from_lines` joins
  the lines and holds the bound, so a request that the route takes fits the row.
- **Why not count the lines alone:** the row then meets a precondition that it does not keep, and
  the route answers a `500` under the lock for a request that is the client's mistake.
- **Why not keep the lines apart in the row:** a list of lines needs a table of its own, or a form
  of its own in one column, for one header that a repeat never compares.
- **Consequences:**
  - A client that sends one `If-Match` line meets the same bound as before. A client that sends
    several lines has two octets fewer for each line past the first.
  - The rest of Decision 4 stays as it is.

## ADR-161: A pruned record change ends its window for good, whatever the clock does after (amends ADR-095 Decision 10)

Decided 2026-10-22 by the maintainer, with task 9 of the record change in
`09-authoritative-zones/07-zone-types.md`. The review of task 9a sharpened the text on the same day,
with the rule as approved. When the maintainer is back, the maintainer reads that text again.

- **Context:**
  - The key of a record change answers for 24 hours from the settlement of its row, by the wall
    clock (`answers_at`). ADR-095 Decision 10 says: "A repeat lookup and every quota count ignore a
    row whose settlement is past 24 hours, whether or not the prune has run. The prune is
    housekeeping."
  - The as-built text of `07-zone-types.md` adds that a clock that steps back makes a row answer
    longer, because the ledger keeps no watermark of the clock.
  - The prune deletes the rows that no longer answer at its `now`. A forward step of the clock
    makes it delete rows early. When the clock comes back, `answers_at` puts such a row back in its
    window by its time, but it is gone, and nothing can bring it back.
  - A forward step is not always an operator's correction. NTP has no authentication (ADR-053), and
    ADR-156 names a clock that jumps a month forward as a real event.
  - A durable clock that never moves back closes that gap. It costs a new field of the ledger,
    read by each lookup, quota and prune, and a rule for a restore.
- **Decision:**
  1. Once the prune deletes a row of `record_changes`, its window is over, whatever the clock does
     after. A repeat of its key then starts a new change, as for a key past its window.
  2. A new change of that kind is guarded against a later writer only where it sends a concrete
     version in `If-Match`. `If-Match` is optional, and `*` compares no version. So a repeat with
     neither, after its row was pruned, can undo the change of a writer that came between. This
     build accepts that risk. A client that needs the guard sends the version that it read.
  3. The prune and a request read the clock under the lock of the applier, a request after its
     barrier, so the two see the clock in the order of the lock. A repeat that answers before the
     lock reads its row in one read of the store. That read comes wholly before or wholly after
     the transaction of a batch of the prune. So it answers the row, or finds it gone.
  4. A row that the prune has not deleted keeps the rule of the as-built text: a clock that steps
     back makes it answer longer.
  5. `manual/api.md` says that a large correction of the clock can end windows early, with the
     route of the record change (task 10).
- **Why not a durable clock:** the gap opens only after a forward step and a prune, and it closes
  at the end that the window had by the true clock. A client that sends a concrete `If-Match` keeps
  its guard.
- **Consequences:**
  - The sentence of ADR-095 Decision 10 "whether or not the prune has run ... The prune is
    housekeeping" no longer holds after a step back: whether the prune ran decides the repeat
    lookup and the quota count of such a row. Before a step back, nothing changes.
  - After a forward step past 90 days, the prune of the audit can delete, by their age, old
    commands that no journal pins: at most 100 a batch, one batch a tick, and only those that its
    walk reaches, so commands that stay can hold others back. What it deletes stays deleted.
    Refusals leave the audit with them, which ADR-095 keeps as audit. This build accepts that loss
    of history. A hold of the age rule while the clock is not trusted is a later choice of the
    maintainer.
  - Rows that settle at a time past the true clock answer, and count against the quotas, until the
    true clock passes their window. That is the other half of the same step, and stays as it is.
  - No migration and no new field. The as-built text of `07-zone-types.md` changes with task 9.

## ADR-162: A zone listed with no anchor pins every journal of its own from 0 (amends ADR-095 Decision 10)

Decided 2026-10-22 by the main agent on the recommended option, while the maintainer is away, with
task 9a of the record change in `09-authoritative-zones/07-zone-types.md`. When the maintainer is
back, the maintainer reads it again.

- **Context:**
  - ADR-095 Decision 10 pins a place where a reading still needs it: the place wrote a journal, and
    the base of its zone in the running revision is not past it. The as-built text of
    `07-zone-types.md` says that a journal of an archive after a restore is not named, and its
    places pin nothing.
  - A rollback or a restore can leave a zone that the running revision lists with no anchor: it
    serves its files, and no mark of the revision places them against a journal (ADR-079). Task 6b
    reads no chain for such a zone. Its bases pin every journal of the zone that the ledger or the
    header of its file names, from sequence 0. The maintainer chose that safe side over no span.
- **Decision:**
  1. A zone that the running revision lists with no anchor pins every journal of its own from 0:
     each that the ledger knows for the zone, and the one that the header of its file names.
  2. That holds after a restore too, for the journals that the restored ledger knows. It replaces,
     for such a zone, the as-built rule that a journal of an archive after a restore pins nothing.
  3. Every other zone keeps the rule of ADR-095: a journal that no reading of the running revision
     needs pins nothing.
- **Why not pin nothing:** a span that reads too little lets the prune of the audit take a command
  whose place a later reading of the zone still needs. Pinning too much costs rows and room, never
  history.
- **Consequences:**
  - After a restore or a rollback that lists a zone, its old commands stay in the audit and count
    against the bounds of pinned commands and of the audit, which hold for the whole server. So one
    such zone can make a change of records of another zone meet `PinnedServer`, and every new
    change meet `audit-full`, until a checkpoint gives the zone an anchor and folds its journal.
  - The as-built text of `07-zone-types.md` says this in both of its places.

## ADR-163: The prune of the ledger is an arm of the rounds of the prunes of a tick (supersedes ADR-157 point 6)

Decided 2026-10-22 by the main agent on the recommended option, while the maintainer is away, with
task 9a of the record change in `09-authoritative-zones/07-zone-types.md`. When the maintainer is
back, the maintainer reads it again.

- **Context:** ADR-157 point 6 gives the prune of the ledger a runner of its own,
  `ConfigManager::prune_ledger`, with the lock of the store and no lock of the applier, and a
  budget of its own of 10 batches or 50 ms a tick. Task 9a builds the rounds of the prunes of a
  tick, `ConfigManager::prune_rounds`, for the window and the audit of the record changes, under
  one budget of the same size.
- **Decision:** point 6 of ADR-157 is replaced by this.
  1. The prune of the ledger is the ledger arm of `prune_rounds`. L2 builds its batch.
  2. Its batch takes the lock of the applier, as the other arms do, and reads the clock right
     after it.
  3. It shares the budget of a tick, 10 batches and 50 ms, with the window and the audit, and it
     takes part in the turn of the order from tick to tick.
  4. A start runs one batch of it, with the other arms, after the recovery and the replay.
  5. The rest of ADR-157 stays: a batch is one transaction of at most 1,000 rows, in the order of
     `finished_at` and the id, over its partial index.
- **Why one budget:** two budgets let a tick hold the applier and the store for twice the time that
  ADR-157 meant to bound. One coordinator gives the queue of updates one place to give way.
- **Consequences:** with a backlog of every kind, the ledger takes about four batches of ten a
  tick, and more once the other arms are out. The line of L2 in `10-dynamic-updates-later.md`
  says so.

## ADR-164: A sweep keeps every delegation whole, and a timed DS can age (supersedes ADR-156 point 8 for cuts)

Decided 2026-10-23 by the main agent on the recommended option of the plan pass of A4 (A4P-001) and
of its review (A4C-001), while the maintainer is away, with A4a of
`09-authoritative-zones/10-dynamic-updates-later.md`. When the maintainer is back, the maintainer
reads it again.

- **Context:**
  - ADR-156 point 8 keeps the A and AAAA records at the owner of an NS target of the apex inside
    the zone, the glue that any delegation names, the NS records of the apex and the SOA. The rest
    of a stale group goes, so a timed NS record of a cut can go.
  - A sweep that removes the NS records of a cut leaves its glue below no cut, which the rules of a
    zone refuse. Point 8 is all or nothing, so that sweep removes nothing, and so does every sweep
    of the zone after it. A sweep that removes some NS records of a cut can leave a server of the
    cut named by no record and its address with no reason to stay.
  - The plan pass of A4 found it, and the review of A4 found that the stack left ADR-156 as it was.
- **Decision:** for the records of a delegation, this replaces the first bullet of point 8.
  1. A sweep never removes an NS record of a cut, timed or not.
  2. It never removes the A or AAAA records at the owner of a server that an NS record of the apex
     or of a cut names inside the zone, glue or not. The NS records of the apex and the SOA stay,
     as point 8 says.
  3. A timed DS record of a cut is no part of that rule. It ages as a lone record.
  4. Nothing removes a cut on its own. A removal of a delegation by aging needs a design of its
     own, and an ADR.
  5. A record that both rules keep counts once in `dns_aging_kept`: as `ns-address` where the apex
     names its server, else as `glue`.
  6. The rest of point 8 stays: a group is stale by its newest member, before the protected members
     leave it, and the rest of a stale group goes together.
- **Why not let a cut age:** its removal breaks a rule of the zone, so with an all or nothing sweep
  it stops every later sweep of the zone, which is worse than a delegation that stays.
- **Consequences:**
  - A delegation that a client added by an update stays until an operator or an update removes it.
  - A stale DS of a cut can go while its NS records stay, so a signed parent then has a cut with no
    DS, which is an insecure delegation. A client that adds a DS refreshes it.
  - The as-built text of `05-dynamic-updates.md` and the A4a line of
    `10-dynamic-updates-later.md` say so.

## ADR-165: A client update with no safe time of aging gives a new record no time (amends ADR-156 points 7 and 9)

Decided 2026-10-23 by the main agent on the recommended option of the plan of A3 (D6) and of its
review (A3N-006), while the maintainer is away, with A3a1 of
`09-authoritative-zones/10-dynamic-updates-later.md`. When the maintainer is back, the maintainer
reads it again. A3b does not wire the reading before then.

- **Context:**
  - ADR-156 point 7 gives a record that an update adds as new the time now, and point 9 gives it
    the time of the aging clock while a step holds the clock.
  - Point 10 holds the clock where `aging.clock` fails closed: a file that is missing, unreadable or
    of another version, or a time that is negative or past the range of a mark. Then the clock can
    have no time at all that it may stamp. A made-up time could later remove a record that a client
    still renews.
- **Decision:** one reading of the clock of aging for one client update, `AgingNow`, is one of three:
  1. `Running(time)`: the clock runs. A new record takes the time, and a refresh past the
     no-refresh interval moves times to it (point 7).
  2. `Held(time)`: the clock is held after a step, at a start with the running mark set, or until
     the quiet hour or the resume. A new record takes the aging time of the clock, and no time moves
     (point 9).
  3. `Unavailable`: the clock has no time that it may stamp. A new record takes no time and stays
     static, no time moves, and the update still changes its records. A record that the update
     replaces at a new lifetime or in another case keeps its time (ADR-156 point 1).
- **Why not refuse the update:** a DHCP server that cannot register a name breaks the network now.
  A static record only waits for an operator.
- **Consequences:**
  - A record added while the reading is `Unavailable` stays static for good. A later repeat add
    from the same client does not give it a time, because a static record stays static. Its removal
    is the operator's, which is the safe side.
  - The A6a line of `10-dynamic-updates-later.md` names when `AgingClock::now` gives each reading,
    and `manual/zones.md` says it with A3b.

## ADR-167: A refresh moves only the records of its group that the sender may change (amends ADR-156 point 7)

Decided 2026-10-23 by the main agent on the recommended option of the review of A3a3 (A3R-001,
A3N2-004), while the maintainer is away, with A3a3 of
`09-authoritative-zones/10-dynamic-updates-later.md`. When the maintainer is back, the maintainer
reads it again, with ADR-161 to ADR-166.

- **Context:**
  - ADR-156 point 7 moves every timed member of a group of RFC 4703 (the A, AAAA, PTR and DHCID
    records of one name) where a refresh of any member opens its gate.
  - A policy of `zone.toml` (ADR-071) can let one sender change the A records of a name and not its
    DHCID, or the other way round, and `Zone::allows` holds an update to the records that it names.
    A refresh of the group then moved the time of a set that the sender may not change, and kept
    alive a record of another client that had stopped.
- **Decision:** where the gate of a group opens, a refresh moves the time of each timed member of
  the group that a rule of the sender covers at that name, by its type, as `Zone::allows` reads an
  add, over the transport of the update. The time of any other member stays. The gate still reads
  the newest time of every timed member of the group, covered or not. A new member takes its time
  as before, because the sender added it.
- **Why it costs nothing for RFC 4703:** the sweep judges a group by its newest member (ADR-156
  point 8, ADR-164), so a DHCID beside an A that its client keeps fresh is not swept, even where
  the DHCID keeps an old time.
- **Consequences:**
  - `Zone::update_aged` takes the sender and the transport. A3b passes them where it wires the
    client update.
  - A sender that may change every type at a name refreshes the whole group, as point 7 says.

## ADR-166: The prune of the ledger deletes by a stamp that it writes after the commit, from a clock of its own process (amends ADR-157 points 2, 5, 6 and 8, and ADR-163 for deletes)

Decided 2026-10-23 by the main agent, while the maintainer is away. It takes the recommended
options of the plan pass of L2d (L2D-001 to L2D-007) and of its short check (L2K-001 to L2K-011),
with L2d of `09-authoritative-zones/10-dynamic-updates-later.md`. When the maintainer is back, the
maintainer reads it again.

- **Context:**
  - ADR-157 point 5 promises that a row of the prune stays 7 days after it finished, so that a
    repeat of its id gets its first answer. An ACME add retries with the same id.
  - The first build of the arm deleted by `finished_at`. That time is the wall clock that the
    caller read before the lock of the applier, and the clock that the prune trusted was another
    one. Review r2 of the arm found three ways in which a young row looked old (L2-001, L2-002,
    L2N-001). The first is a step back of the clock. The second is a wait for the lock. The third
    is a row written before the first sync of a board that boots with a clock that is behind.
  - A guard on the cutoff alone cannot fix a stamp that is too low, and a guard on every writer
    touches the files of other lanes.
- **Decision:**
  1. **The stamp.** Migration 14 adds `commands.kept_from`, with two partial indexes over the rows
     of the prune: one by `(kept_from, id)` for the rows that have a stamp, and one by `id` for
     those that have none. Migration 15 drops the index of migration 13. Only the ledger batch
     writes a stamp that is not null. Every write of the state of a command sets it to null, so a
     terminal state written again is stamped again after its commit. Two triggers of migration 14
     hold that for every writer: a write of `state` that keeps a stamp is refused, and so is a new
     row with a stamp. `finished_at` stays the time that an operator sees, and the prune does not
     read it.
     The prune trusts the origin of a row as ADR-157 point 1 says, and the store holds each writer
     to its origin: a command with no revision cannot take the origin of ACME, which goes with its
     entry, an ACME record takes that origin alone, and a journal command takes neither it nor
     that of an update.
  2. **The frame.** The arm keeps one clock for each process: the wall time and the monotonic
     instant of its first batch. The frame time at an instant is that wall time plus the whole
     seconds since that instant, with saturating arithmetic. The wall clock is not read again.
  3. **One batch.** Under the lock of the applier, in one transaction that takes the writer lock of
     SQLite first and reads the instant after it, at frame time F:
     - Cap: a stamp past F becomes F. Only an earlier process can leave one.
     - Stamp: a terminal row of the prune with no stamp gets F.
     - Delete: past the start hold, a row of the prune whose stamp is earlier than F less 7 days
       and 1 hour, with no held ACME add, goes as ADR-157 point 2 says.
     The three share one allowance of 1,000 command rows for each transaction, which keeps the
     hard bound of ADR-163. Of those, the delete takes at most 100. A delete updates eight indexes
     of `commands` and those of its zones and places, so 1,000 deletes held the lock of the
     applier for about a second on a ledger of 1,000,000 commands, while 1,000 stamps took 0.09 s.
     For deletes alone, this amends the 1,000 rows of a batch of ADR-157 point 6 and of ADR-163.
  4. **The start hold.** No row goes until 7 days and 1 hour of the monotonic clock pass after the
     frame of the process began. The hold counts a duration, never a time of the wall clock. A row
     of an earlier process committed before this one started. So it stays 7 days of real time,
     whatever the clocks of the two processes said.
  5. **The clock assumption.** The monotonic clock of the host moves no faster than real time by
     more than 500 parts in a million, the bound of a slew: about 5 minutes in 7 days. The hour
     added to the cutoff and to the hold covers that. A suspend stops the monotonic clock, which
     only keeps rows longer. A forward jump of the monotonic clock is a fault of the host and
     falls outside this guarantee.
  6. **No clock gate.** The guarantee does not read the clock gate of phase 07 or any later
     reading of the wall clock, so the arm reads neither. The gate rule of the first build (D8 of
     the plan of L1 and L2) goes before the arm is turned on. So do its step rule and the warning
     that named the witness file. A node with no time client prunes like any other.
  7. **What the operator sees.** Point 8 of ADR-157 stands, with these changes:
     - No row of the ledger goes in the first 7 days and 1 hour after a start, and the gauge
       `dns_ledger_prune_start_hold` reads 1 until then. A node that restarts more often than that
       keeps every row. This is a cost of retention, not of safety.
     - After the upgrade to migration 14, every finished row waits for its stamp and then for 7
       days and 1 hour, once.
     - The counters count the rows deleted, and also the rows stamped and capped.
  8. **Restores.** An archive from before migration 14 enters with no stamps, and an archive at 14
     with the stamps of another process, node and clock. The cap and the start hold of 7 days and
     1 hour of the next start cover both. An archive with no ledger keeps the one here, with its stamps.
- **Why a stamp after the commit:** a row that has no stamp is never deleted, so every gap of
  timing fails closed. The stamp batch reads only committed rows, under the writer lock, so the
  stamp is later than the commit. No writer of another lane changes.
- **Why not a guard on the wall clock:** a time client steps the clock at the first sync of nearly
  every boot of a board, so a hold on a divergence of the wall clock holds at every boot. Within
  one process the error of the wall clock cancels, because every stamp and every cutoff use the same
  frame. Across processes, the start hold covers it.
- **Why not a durable clock now:** the boot-time clock of aging (ADR-156 points 9 and 10) can
  replace the frame and shorten the start hold once it is built.
- **Consequences:**
  - `ControlStore::prune_journal_commands` gives way to `ControlStore::ledger_batch`.
  - `ClockHold` and `PruneFailure::Clock` of config go.
  - The task lines L2d1 to L2d5 of `10-dynamic-updates-later.md` build it, before L2b2 turns the
    arm on.

## ADR-168: The writer of a journal writes no frame past 512 MiB, and the reader takes any length (adds to ADR-070)

Decided 2026-10-23 by the main agent, while the maintainer is away. It takes the recommended options
of the plan pass of the frame reader (JFP-003) and of its review (decision 74: JFR-001, JFRN-004,
JFRN-008 and JFRN-009) and of the short check of its fixes (JFF-002), with "The frames, 1 of 9" of
`09-authoritative-zones/10-dynamic-updates-later.md`. When the maintainer is back, the maintainer
reads it again, with ADR-161 to ADR-167.

- **Context:**
  - The length of a frame of `updates.jnl` (ADR-070) is four octets, so a frame can say up to
    4 GiB. Every build before this one wrote and read any such length.
  - The copy of a prune reads a frame at a time (ADR-151 point 4), so one frame is the memory that
    it needs. A writer with no bound can build a frame that no machine of a homelab holds.
  - A bound of the reader turns a frame that an older build wrote into damage, and the start then
    stops its zone. Review found such a frame possible: a zone that an older journal let grow past
    its room shrinks by one update whose removed records pass the bound (JFR-001).
- **Decision:**
  1. The writer writes no frame past `zone::journal::MAX_FRAME`, 512 MiB, its length and the check
     of the length included. `Transaction::write` checks the frame after each record that it
     encodes, and refuses at the first record past the bound with `JournalError::TooLong`. It
     leaves nothing of the frame in its buffer.
  2. Every writer of a frame already answers that error: an update gets SERVFAIL, an edit of
     records holds 1 MiB at most (ADR-095), and a mark holds no record.
  3. The reader takes any length that four octets say, past the bound too, as every build did. A
     length below the smallest transaction is damage of its size, as before. So no journal on a disk
     stops reading, and the format needs no new version.
- **Why 512 MiB:** the bound is above the largest transaction that a writer of today makes, by an
  argument and not a measure. The comment of `MAX_FRAME` holds it:
  - A change removes records of the zone before and adds records of the zone after.
  - The room holds the zone after a change to a text bound of 16 MiB, with every name in full
    (ADR-094). A zone that the start reads from its files holds at most 32 MiB of text and 100,000
    records, turned off ones counted.
  - A record in wire form takes at most 16/3 octets for each octet of its text, and 832 more. A
    list of `::` in an `ipv6hint` gives the ratio: 16 octets for the 3 characters of `::,`. A record
    has three names at most, and its text can leave each out or write it relative, for 256 octets
    each. Its fixed fields take the rest of the 832. A test holds the ratio over the widest text of
    each type that the build reads.
  - So a frame holds at most about 16/3 x 16 MiB + 16/3 x 32 MiB + 100,000 x 832 octets, which is
    335 MiB. The bound leaves room above that.
- **Why the writer alone:** the reader keeps every journal readable. The writer refuses before
  anything is written, so a refusal never loses data.
- **Consequences:**
  - A legal change past the bound is refused with SERVFAIL, and nothing is written. The zone that
    an older build let grow past its room is the known case: its operator shrinks it in smaller
    updates. `manual/troubleshooting.md` names the refusal.
  - A damaged length that passes its check still costs a reader as many octets as the file holds
    after it, up to 4 GiB. The buffer of the reader of frames grows to the largest frame that it
    read, and no further. At its peak the reader of a frame holds the octets of the frame, the
    records that it decodes from them, and the frame written again for the check of its form. Many
    short records decode to several times their octets, so the peak is not a fixed multiple of the
    frame. The reader before this one decoded the whole journal, so that cost is older than the
    reader of frames. A bound on the decoded size of a frame, or a check of the form that streams,
    is a task of its own in `10-dynamic-updates-later.md` (review JFF-002).
  - A new record type with a wider wire form needs the argument again.

## ADR-169: The console listens on port 5343 by default (amends ADR-088 point 1)

Decided 2026-10-23 by the maintainer, with `10-web-console/01-console-listener.md`.

- **Context:** ADR-088 gives `console_listen` the default port 8443. The maintainer wants a
  number that is easy to remember and that says DNS. 8443 says nothing of DNS, and as the usual
  second port of HTTPS, another web service on the same host can already hold it.
- **Decision:**
  1. An address of `console_listen` without a port takes port 5343: 53 for DNS, 43 for the 443 of
     HTTPS.
  2. The console still always carries TLS, as ADR-088 point 2 says. The main agent offered a plain
     HTTP port, 5380 by the same rule, and the maintainer declined it.
  3. `api_listen` keeps its default port 8453.
- **Consequences:** a `node.toml` that names a console address without a port moves from 8443 to
  5343 at the next start. No build serves the console yet: the first pin is open, a build with
  the `console` feature stops without it, and a build without the feature refuses the address.
  So no running node changes.

## ADR-170: A start keeps a pending change of records pending where its journal is not read, and stops its zone where the journal and the ledger disagree (amends ADR-095 Decision 6)

Decided 2026-10-23 by the maintainer, in the chat, with tasks 8a and 8b of the record change in
`09-authoritative-zones/07-zone-types.md`. The plan pass of the two tasks found the first case,
and its short check found the second. The review of the build found the stops of points 5 and 6,
and the maintainer kept them on 2026-10-24 (decisions D1 and D2). The tasks are in
`07-zone-types.md`.

- **Context:**
  - ADR-095 Decision 6, "The recovery at a start", step 1, settles a pending row `unknown` where
    the running revision does not read the intended journal of its zone. The zone is not in the
    revision, the revision lists it as unmarked, or neither its marks nor its anchor name that
    journal or a journal that replaces it. A restore lists such a zone, because an archive carries
    no journal.
  - The plan pass found that this answer can turn false. A journal that the running revision does
    not read is not gone. ADR-162 keeps every journal of a listed zone from 0, because a later
    reading can need it. Such a journal can be bound again later, and its frames can come back
    into the zone. By then the row can be gone: the window of a key ends 24 hours after its
    settlement, and a client that sends the key again deletes the row. Nothing then holds
    `unknown` against a zone that serves the change.
  - Step 1 also settles `unknown` where the base of the journal moved past the intended place with
    no frame that survives. The short check found that no writer of this build makes that state.
    A command at `received` holds back the prune of its journal, and the owed result holds back
    every checkpoint of its zone. So a base past a pending place is damage, or a file of another
    build, and `unknown` would hide it.
  - The two other cases of `unknown` stay. No reading follows a link past a cut below the place, or
    past a remake (ADR-079, ADR-151), so the frame never comes back.
  - The review of the build found that step 1 answers some states that no writer of this build
    makes, and that the answer can then be false for good. Where the ledger gives the place to
    another command, ADR-095 settles `unknown`. Where a frame of another kind carries the digest
    of the command, it reads a candidate. A row or a list that does not read leaves the start
    unable to tell which journal a change can change.
- **Decision:**
  1. Where the running revision does not read the intended journal of a pending row, the start
     leaves the row `pending`. Its zone stays held, as for a row that a start left: every writer of
     its journal is refused, a repeat of the key answers `503` `unsettled`, and the health report
     names the command. A later build decides it.
  2. Where the base of the current journal of the zone is at or past the intended place of a
     pending row, the start stops the zone and leaves the row `pending`. The reason names the
     base, the place and the command. This rule comes before any other reason that the file does
     not read.
  3. The rows of points 1 and 2 stay pending while the point holds, until a table of the changes
     that did not land exists: one row for each change whose frame a journal can still hold, kept
     until no journal that a revision can read holds it. That table is the way back of task 7b,
     which is parked. A later task decides such a row from that table. Where a later cut below the
     place, or a remake, replaces the intended journal, no reading reaches the frame again, and the
     next start settles the row `unknown`, as ADR-095 says.
  4. Where the intended journal is current, its last whole frame is just before the place, its end
     is whole, and it holds no frame of the change, the start stores `failed` with the answer `500`
     `not-in-journal`, "The journal holds no change", detail "The start found no whole frame of
     this change at its place in the journal". So does a frame of another command at the place.
     Where the journal ends before the transaction just before the place, or is damaged after it,
     the row stays `pending` until the next start. A short frame right after the transaction
     before the place is cut by the replay of the start, and then the row settles `failed`.
     `append-failed` keeps its meaning for the running server.
  5. In place of these sentences of ADR-095 Decision 6 step 1, the start stops the zone and leaves
     the row `pending`. The reason names the command.
     - "Where the ledger holds that place for another command, the durable state disagrees with
       itself. The result is then `unknown`, and the log names both commands." The start stops
       the zone, in the intended journal and in the journal of a cut that kept the place.
     - "The frame at the intended place has the digest of the command: a candidate." This holds
       for a frame of kind change alone. A frame of another kind with the digest stops the zone.
     - Where the row would settle `failed` or `unknown` and the ledger gives its place to the
       command itself, or the journal holds a frame of the command at another place, the zone
       stops. A frame of this command never reads `failed`, as ADR-095 says, and never `unknown`
       either.
     - A cut that should have kept the frame and lacks it stops the zone.
     - A settled row stops its zone where its journal disagrees with it. An `applied` row needs its
       frame at its place alone, where the chain reads the place past the base. A `failed` or
       `unknown` row needs no frame of its command in the journal, or in the file of a zone that
       the running revision gives no chain, which a later revision can read again.
     - A command at `received` with the prefix of a change of records and no row stops every zone
       whose journal holds its frame, whatever zone the ledger gives it.
     - Two pending rows in one zone stop it, because a zone owes one result at most. Both rows stay
       pending, and the reason names both commands. They settle only where each settles
       `unknown`, after a cut below the first of their places or a remake.
  6. Where the ledger cannot list the rows, a row does not read, a row names a zone that is no zone
     id, or a settled row names a journal that is not of its zone, the start cannot tell which
     journal a change can change. It stops every zone, and the zones that a change of the
     configuration adds, until the process ends. Each command at `received` that such a row names
     holds every zone. No command is moved on, and no row is decided. A pending row whose journal
     is not of its zone stops nothing, and holds every zone.
  7. With the server stopped, `tadoru zone journal cut` below the place and `tadoru zone journal
     remake` take a zone that the recovery of the start stops by point 2 or point 5, as they take a
     zone that the replay stops for its journal. Each is the way out, and the next start then
     settles each pending row of the zone `unknown`. A base past the place keeps a cut below it
     from the zone, so its way out is the remake. A journal command still drops no freeze. The way
     out of point 6 is a repair of `control.sqlite`, or a restore of an archive whose ledger reads.
  8. Each stop of the start lasts until the process ends, through every generation, for a zone
     made again under its name too. Where the replay of the start stops the zone as well, the
     reason names the reason of the start first, and then the reason of the replay. Where the
     ledger cannot say whether the journal of a row is a journal of its zone, the start stops that
     zone alone until the next start, whatever the state of its commands, because it checks no row
     of the zone, and each command at `received` there holds the zone.
- **Rejected:**
  - Settling `unknown` at once, as ADR-095 states it: its answer can turn false after the row is
    gone.
  - Stopping the zone in the case of point 1: a stop says that the journal and the zone disagree,
    which is not known here, and the zone would answer SERVFAIL for a fault that is not there.
  - `unknown` in the case of point 2: it settles a state that no writer makes, and hides it.
  - `unknown` or a candidate in the cases of point 5, as ADR-095 states them: each answers a state
    that no writer makes, and the stored answer can be false for good. A stop shows the state, and
    the journal commands clear it.
  - Settling one of two pending rows: one entry of the barrier holds one result, so the zone would
    take changes while the other row waits.
  - Stopping one zone where a row does not read: nothing says which journal its change can change,
    so any zone can serve it.
- **Consequences:**
  - A restore of an archive taken while a change of records was pending holds its zone after the
    restore, until the later task. The zone takes no update, no change of records, no checkpoint,
    no freeze, no thaw and no prune of its journal, and a change of the configuration holds it.
    The health report names the command. `manual/backup.md` says so.
  - A zone that a change of the configuration deleted while a row was pending stays held under its
    name, and so does a zone made again under that name. A zone that the start stopped stays
    stopped under its name the same way, until the process ends.
  - A zone that the start stops by point 2 or point 5 answers SERVFAIL after each start, until an
    operator cuts or remakes its journal with the server stopped. A cut or a remake moves the
    version of the records of the zone, so an `If-Match` of the version before gets `409`.
  - The stop of every zone of point 6 answers SERVFAIL for every zone until the ledger reads.
  - The sentence of ADR-095 Decision 10 that the start reads a zone that a restore lists as
    `unknown` no longer holds: it stays pending.

## ADR-171: The reader of a journal checks a frame record by record, and the reader of frames keeps no record (amends ADR-168)

Decided 2026-10-25 by the main agent, while the maintainer is away. It takes the recommended options
of the plan of "The decoded size" in `09-authoritative-zones/10-dynamic-updates-later.md`. That task
answers review JFF-002 of the frames, and its plan pass confirmed the options (JFFP-001 to
JFFP-009). When the maintainer is back, the maintainer reads it again, with ADR-168.

- **Context:**
  - ADR-168 says what the reader of a frame holds at its peak. It holds the octets of the frame and
    the records that it decodes from them. It also holds the frame written again, for the check of
    its form.
  - A short record takes a few dozen octets of a frame. Decoded, it takes about a hundred and fifty
    octets, and a block of the heap for its owner. So a frame of many short records takes several
    times its size. A frame of large records takes three times its size.
  - Each caller of `Frames` takes four things of a frame: its sequence, its checksum, its offset
    and its octets. Those callers are the copy of a prune, its rounds, its checks, and the count of
    a plan. None takes a record.
  - `journal::read` gives every transaction of a journal at once, with its records. A bound on the
    records of one frame does not bound it, because a file of many frames under the bound decodes
    to the same.
  - A bound in octets of decoded memory differs from one target and allocator to another. So a
    journal can read on one machine and not on another.
- **Decision:**
  1. The reader checks the form of a frame record by record. It reads each record from a slice that
     starts at it, so a name can point at nothing before it. It writes the record again into a
     buffer of its own, with no compression. Then it holds it to the octets it was read from. It
     writes no whole frame again.
  2. This rests on an invariant of the format. No record's octets depend on another record or on
     where the record sits. Every field around the records writes again to itself. So the frame
     writes again to its octets where each record does, a mark holds no record, and a freeze
     records one serial. A change of the format or of `dns-proto` keeps this invariant.
  3. A frame reads, or is damage of the same kind, as when the reader wrote the whole frame again.
     The kinds come in their old order: a field that does not read, then the sequence, then the
     form. A record that writes again to other octets does not stop the reading of the fields
     after it.
  4. `Frames` gives the sequence, the checksum, the offset and the octets of each frame. It keeps no
     record: it reads each record, checks it and drops it. It holds the largest frame read so far,
     one decoded record and that record written again.
  5. `journal::read` keeps each record once. Its lists grow as records decode, and take no size
     from a count that the frame says.
  6. Neither reader bounds the records or the decoded size of a frame. Every journal that read
     before reads after, and the format does not change.
- **Why not a bound:**
  - A bound on the records of a frame protects one frame, and `journal::read` holds them all.
  - An ordinary change holds at most the records of the zone before and of the zone after. So a
    bound would refuse only frames that came from outside, and a cut can keep such a frame.
  - A refusal would stop a zone whose journal reads today.
  - A bound in octets depends on the target.
- **Consequences:**
  - The copy of a prune, its rounds, its checks and the count of a plan hold one frame and one
    decoded record. One record decodes to about a megabyte at the most. An SVCB record of 32,764
    protocol names of one octet is such a record.
  - `journal::read` still holds every record of a journal at once, which the start needs for its
    replay. Most of its callers take less. A task of `10-dynamic-updates-later.md` audits them.
  - A frame whose length is damaged costs what ADR-168 says: up to 4 GiB, as the file holds them.
    A process that the system cannot give that memory stops, as before.
  - A later phase can bring frames from another node. A reader of those frames needs a bound of its
    own, because they do not come from the state root.
  - This replaces two parts of the consequences of ADR-168. One is the sentences on the peak of
    the reader of a frame. The other is the sentences on the task of a bound.

## ADR-172: The check of a pruned journal reads no frame after the rename, and a journal that differs from what this process wrote stops its zone in this process (amends ADR-151 point 4 step 4.6)

Decided 2026-10-25 by the main agent, while the maintainer is away. It takes the recommended
option of the plan pass of the task of review JFG-002 in
`09-authoritative-zones/10-dynamic-updates-later.md`: option B, no gate (JFGP-001, JFGP-006). Its
review (RJG-001 to RJG-004, RJGA-001 to RJGA-005) is folded in. When the maintainer is back, the
maintainer reads it again, with the other decisions of that time.

- **Context:**
  - ADR-151 point 4 step 4.6 says that the prune opens the journal again after the rename, and
    moves the head only where the new file reads. The build reads the frames of the copy before the
    rename: the copy whole outside the lock of the applier, and the frames of the last append under
    it (`Copy::check`). After the rename, `check_renamed` compares the open file with that check by
    its device, its inode and its length, and reads its header. It reads no frame, so a read of the
    whole journal does not hold the lock (JFF-001).
  - Review JFG-002 found two changes that pass that check: a write of the same length to the same
    file after the check of the copy, and a rename of another file over the name after the open of
    `check_renamed`. The head then moves to a history that the file does not hold.
  - Each update, ACME record and change of records reads the whole journal through `bound` under
    the lock, and refuses one whose history is not the history of the head. The check of a
    generation did not: it compared the places that a head knows, and then took a new head from
    what the file held. So a generation could serve octets that this process never wrote, and
    nothing told them apart after it.
  - Where `check_renamed` found a difference, the head went `Unsettled` alone. The next generation
    then replayed the file and served it, because no reading compares a history with an unsettled
    head (RJGA-001).
- **Decision:**
  1. **The check after the rename.** In place of "open the journal again" of ADR-151 point 4 step
     4.6: after the rename and the record of the base, `check_renamed` reads no frame. The open file
     must have the device, the inode and the length that the last check of the copy read. The file
     must hold the header of the copy. The name, read with no link followed, must then give that
     same file. That last check holds on Unix targets alone, where a file has a device and an
     inode, and the docs name no other target. Only then does the head move. Otherwise the prune
     stops the zone in this process under the same hold of the lock, with the reason of the check,
     as point 3 says, and its head goes `Unsettled` at its place. A head `Unsettled` alone is not
     enough: the next generation would replay the file and serve it (RJGA-001). The sentence "No
     update sees the new header with the old head, because the one hold of the lock covers both"
     holds for the writers of this process. Another process is outside it (point 4).
  2. **What a read of the whole journal detects.** Each update, ACME record and change of records
     reads the whole journal through `bound` under the lock, and compares its history with the head
     of the zone. From this decision on, a reading of a generation, a checkpoint, a freeze and a
     thaw does it too, before it takes a head (point 3). Each such read detects a difference that is
     already in the file when it reads. It does not detect:
     - a change after the read, such as a write of the same length to frames that the read passed
     - a rename of another file over the name after a writer opened the journal. The append of that
       writer then goes to a file that no name holds, and its update can be answered and then lost
       (JFGP-001)
     - a change after the last such read, which the next start reads as the disk holds it
     - a journal whose head this process does not hold `At`: a stopped or unsettled head, or none
     So no check here guarantees that a difference is found, and none authenticates the writer of
     a file. A read of the whole journal is no lock, and it orders nothing (RJG-004).
  3. **The stop for a journal that differs.** Where a reading of a writer under the lock replays at
     least one transaction of a zone, it would take a new head for it. Where this process holds a
     head `At` of the journal that the file holds, the file must then end at its place and hold its
     history up to it (`ConfigManager::differs_from_head`). The history starts with the whole header
     and steps over the checksum of each frame, so a frame written again with a valid checksum of
     its own gives another history. Otherwise the reading answers `Stop::Differs`, with the reason
     "the journal differs from what this process wrote".
     - The first reading that finds it stops the zone in this process, and its head goes
       `Unsettled`. That holds for a generation, also one that is refused because it changes and
       marks the zone, and for a checkpoint, a freeze and a thaw, which are refused (RJGA-003).
     - The cause stays beside the stop. Each later generation that changes and marks the zone is
       refused with the reason of the stop, though its head no longer says what the file should
       hold (RJGA-003).
     - The words of each refusal are true for this cause: "this process stops it for its journal
       until a start of the server reads the journal again". They never say what the next start
       does. A start has no head, and reads the journal by its own rules (RJG-002, RJGA-002).
     - The stop lasts until the process ends, or until a published generation deletes the zone. The
       deletion takes the stop, its cause and the head with it. A zone made again under the id is
       another zone (RJG-003).
     A stop and not a head `Unsettled` alone: a generation replays a zone with an unsettled head
     from its file, and would serve the changed octets. A head of another journal is left to the
     chain and its lost reading. The finish of a replacement of ADR-079 puts in place the journal
     that the ledger records as current, under a head of the journal that it replaces. A file of a
     journal that the chain does not name already stops the zone.
  4. **The guarantee.** The journals of the zones belong to the service account: `zones/` of the
     state root, each `updates.jnl` and the files beside it (`05-storage-layout.md`). A change of
     them by another process while the server runs is outside what the server guarantees. That
     covers another process of that account, root, and a tool that restores or syncs files. The
     checks are for faults of this build, and they report a difference that they happen to see.
     Nothing orders a write of another process against a writer of the server. An attacker who can
     write `zones/` can write a valid frame with a valid checksum, which a check finds only where a
     whole read comes after it and a head `At` names the journal. A read just after a write comes
     from the page cache, so no check reads the media. The checksum of each frame finds a fault of
     the media at the next start. This decision says nothing of the other files of the state root:
     `tadoru accounts` writes `auth.sqlite` beside a running server, as ADR-026 says (RJGA-004).
- **Rejected:**
  - A gate of the zone for a read of the whole renamed journal outside the lock, then a check of the
    gate, the old head and the name under it again (option A of the plan pass). It takes about 1,500
    lines in four commits. It refuses every writer of the zone at every prune, for one read of its
    journal: SERVFAIL for an update, 503 for a change of records, 409 for a checkpoint, a freeze and
    a thaw, and a failed order for ACME. It closes no window against a writer that takes no lock: a
    change after its read, or after the head moves, passes as before. Its plan pass also found
    four more rules that it needs: a head that a generation sets during the read, a generation that
    stops the zone during it, a head set outside the lock, and the test of a refusal under a key
    (JFGP-002 to JFGP-005).
  - A read of the whole renamed journal under the last hold of the lock: every command and update
    of every zone waits for it (JFF-001).
  - A head `Unsettled` for a read outside the lock: each update of another zone then replays the
    zone under the lock (`held_replays`), and an unsettled head has no way back to `At` in this
    process.
  - A check of the change time of the file: Linux 5.10 keeps coarse times, so a write in the same
    tick passes, and a time says nothing of the content.
  - A check of the name that fails closed on a target with no inode: with point 1 it would stop
    every zone at every prune there (RJG-001).
- **Consequences:**
  - Nothing changes while no other process writes `zones/`.
  - A zone whose journal another process changed, and that a reading under the lock finds, answers
    SERVFAIL in this process until a start. The health report names it stopped, with the reason.
    `manual/troubleshooting.md` says what to do.
  - A checkpoint of such a zone is refused and stops it. The first build replayed the journal and
    wrote those octets into `records.zone`.
  - The task of the gate in `10-dynamic-updates-later.md` is replaced by the two tasks of this
    decision.

## ADR-173: A backslash at the very end of a zone file is refused in a new text, and a file that runs keeps loading with a warning (adds to ADR-005 and ADR-013, amends ADR-150 point 2)

Decided 2026-10-25. The maintainer chose "refuse new, warn old" for the open task of review
R10AA-003 in `09-authoritative-zones/07-zone-types.md`. The main agent took options B of Q1 and Q2
of its plan pass, which follow that choice, and folded in the findings of the plan pass (BSP-001 to
BSP-006) and of the review (RBS-001 to RBS-004, RBSA-001 to RBSA-004).

- **Context:**
  - RFC 1035 section 5.1 makes `\X` the character `X`. A backslash with no character after it
    escapes nothing.
  - The reader of a zone file refuses a backslash before a line end (`EscapedLineEnd`). The reader
    of a line of the record route refuses one at the end of its line (task 10a1). The reader of a
    file drops one at the very end of a file with no line end, with no word: `abc\` reads as `abc`,
    and a lone `\` reads as an empty word.
  - A refusal at every read refuses a generation that runs today. A start that refuses its
    generation serves none of its zones, so the zones go dark after an upgrade.
  - The command write path is the one way into a generation (ADR-005, ADR-013).
- **Decision:**
  1. **The reader.** It reads such a file as every build did. The cut of the reader marks the end
     of a text that ends right after such a backslash, in an included file and on a last `;off`
     line too. The zone then carries `ZoneWarning::DanglingEscape`, with the file and the line. A
     stub carries `StubWarning::DanglingEscape`, which names `records.zone` of a static stub or
     `stub.zone` of a stub that learns its servers. An update keeps the warning, because it is about
     the files. `config` logs each warning where it reads the zones for the server.
  2. **The check of a new text.** `Zone::check_new_text` reads the last line of one text by the
     rules of a bare word, in a lexical pass of its own. It refuses the text with
     `Problem::DanglingEscape` where the line ends in such a backslash. It counts no backslashes, so
     a comment or a quoted string at the end passes. An error of the text before its end hides
     nothing, because no escape, quoted string or comment runs past a line end (RBS-001). Where the
     reader reads the whole text, the check agrees with its mark.
  3. **What is a new text.** The write path refuses such a backslash, with the file and the line,
     in:
     - each `.zone` file that a command writes, read by the zone or not yet: a `ReplaceFile` or a
       `CreateFile` of a `zones/<id>/*.zone` path, alone, in a batch, or in the files of a thaw. An
       import writes `records.zone` this way.
     - each `.zone` file that a written file makes the zone read for the first time, as a new
       `$INCLUDE` line does. A file that the command does not write is old where the reading of the
       zone in the running generation warns for it: its bytes are the same, so that reading read it.
       With no record of the running generation, or no such zone in it, the file is new.
     A file that the command does not write and that the zone already reads keeps its warning. It
     does not block an edit of another file of the zone.
  4. **Before every shortcut.** The check runs before every answer of no change and in every dry
     run. A command that would write what runs counts as a change where it writes such a text, so it
     goes on to the checks and is refused. `tadoru config apply` checks a `.zone` file before its own
     test of no change. The import checks its text before its answer of no change, by the route and
     by the command line. `tadoru config validate` of a zone directory checks every `.zone` file in
     it. `tadoru config edit` is the one exception: where the editor saves the running bytes
     untouched, it answers that the file is unchanged and sends nothing, because no text comes in
     from outside (RBSA-004).
  5. **An old text is accepted.** A start, the recovery of a staged generation, a rollback, a
     restore, a first boot, and a command that writes no `.zone` file of the zone take the file with
     the warning, while its bytes stay. The serial move of a rollback can write `records.zone`
     whole, because `Document::apply` gives `Rewrite::Canonical` for such a text. That drops the
     backslash and keeps the records, and the note of the rollback says why without naming
     `$INCLUDE` alone.
  6. **ADR-150 point 2.** Without an `Idempotency-Key`, the same text again with no other file is
     no change, except a text that ends in such a backslash: the import refuses it, as point 4 says
     (RBS-003).
- **Why not a refusal at every read:** the start after an upgrade refuses its generation, and no
  zone of it serves.
- **Why not a warning alone:** a new file keeps a byte that the server drops, with no word to the
  person who wrote it. The reader of a file and the reader of a line then disagree about a new text.
- **Why not every file of a zone that a command edits:** an old backslash in an untouched file blocks
  an edit of another file of the zone (BSP-003).
- **Why not the files that the zone reads alone:** a file that the zone does not read yet takes a new
  backslash, and the include that reads it later finds it old (BSP-001).
- **Why not only a backslash that the running generation does not read:** an edit that keeps the
  backslash passes for good, and an editor that adds a final line end gets `EscapedLineEnd` anyway.
- **Consequences:**
  - The first new text of a file that ends so needs the fix. The refusal names the file and the
    line, and the last good generation keeps serving.
  - The warning shows in the log at every read of the set, as `Unread` does.
  - An import of the text that a zone already holds is refused where it ends so. Before, it was no
    change.
  - A later rule of the reader that a file of today breaks can split a new text from an old text the
    same way.
  - A backslash right before a CRLF line end escapes the CR. That is an open task of its own, under
    the same rule.

## ADR-174: A backslash right before a CRLF line end is refused in a new text, and a file that runs keeps its CR with a warning (extends ADR-173, amends ADR-173 point 2)

Decided 2026-10-26. ADR-173 left this case open under its own rule, and the maintainer chose that
rule for it: a warning where a file runs, and a refusal in a new text. The maintainer kept the CR in
the word (Q1 A of the plan pass) and chose the rewrite in place of review ECP-001 for what the
server writes. The main agent folded in the findings of the plan pass (ECP-001 to ECP-006, and
ECR-007 of the lane) and of the review (REC-001 to REC-006, RECA-001 to RECA-008).

- **Context:**
  - The reader takes an LF as the line end and a CR as a blank, so a file with CRLF line ends reads
    as a file with LF line ends. A backslash right before an LF is refused (`EscapedLineEnd`),
    because a word does not carry the line end.
  - Right before a CRLF line end, the backslash escapes the CR. So `x IN TXT a\` with a CRLF line
    end reads the string `a` and a CR, and a name that ends so ends in byte 13. Every build read it
    so, and a file that runs can hold one.
  - RFC 1035 section 5.1 lets `\X` quote any character X that is not a digit, "so that its special
    meaning does not apply", and lets "text literals ... contain CRLF within the text". It does not
    say what a backslash before a line end means. This rule is the stricter reading of this server
    for an edge that the RFC does not settle, and the RFC does not ask for it.
- **Decision:**
  1. **What counts.** A backslash that escapes a CR with an LF right after it: an odd run of
     backslashes, outside a quoted string and a comment, on any line, inside parentheses too, and in
     the record of an `;off` line. A backslash before a CR with no LF right after it escapes a
     blank, as `\ ` does, and stays as it is: mid-word, before another CR, and at the very end of a
     file. In a quoted string, the LF after it ends the line inside the string, which the reader
     refuses already.
  2. **The reader** reads such a file as every build did: the word keeps the CR. The cut marks the
     first such line of each file and counts them, with no list of lines. The zone carries
     `ZoneWarning::EscapedCrlf`, and a stub `StubWarning::EscapedCrlf`, once for each file, with
     the file, the first line and the count. An update keeps the warning, because it is about the
     files. `config` logs it where it reads the zones for the server.
  3. **The check of a new text.** `Zone::check_new_text` reads every line of the text in a lexical
     pass of its own, by the rules of a bare word. It refuses the first line that ends in a
     backslash right before its line end, an LF or a CRLF, with `Problem::EscapedLineEnd`: the
     refusal of the reader for a backslash before an LF line end. The lines come in order, so a file
     with both line ends names its first such line, whatever the line end (reviews REC-001 and
     RECA-002). A file that no `$INCLUDE` reads is held to a backslash before an LF too, which the
     reader refuses wherever it reads the file. Each such line comes before the last line, so this
     refusal comes before the one of ADR-173 point 2. This amends ADR-173 point 2, whose pass reads
     the last line alone.
  4. **The paths.** ADR-173 points 3, 4 and 6 hold for this case as written: what a new text is,
     the check before every answer of no change, and ADR-150 point 2. ADR-173 point 5 holds for an
     old text, which every path that is not a new text accepts, and point 5 below replaces its whole
     write of `records.zone` for this case (review RECA-005). A thaw with `--serial-bump` checks the
     files that the operator wrote before it moves the serial, because the move rewrites
     `records.zone` (point 5), and a new text must meet the refusal that a thaw without the flag
     gives (ECR-007).
  5. **What the server writes.** `Document::apply` runs the pass of point 3 over the text that it
     builds, and writes the backslash of each such escape as `\013`, in place. The CR stays as the
     blank of the line end, the word keeps byte 13, and every other byte stays. So a checkpoint, a
     freeze that checkpoints the zone, the serial move of a rollback and the bump of a thaw keep the
     comments and the layout of the file, and the warning goes. A freeze with no update past the
     base of its journal writes no file, so the backslash and its warning stay (review RECA-004).
     It is a check of the output, so it covers a rewrite that makes the shape too: a mark taken
     away after a word that ends in an escaped CR, and a line added after a text that ends in one.
     The export writes byte 13 as `\013` as well.
- **Why not drop the CR at the read:** the records of a zone change at the upgrade, with no edit and
  no new serial. Two records that differ by the CR become one, which the reader refuses, and the
  zone goes dark.
- **Why not a refusal at every read:** as ADR-173.
- **Why the refusal of an LF line end:** it is the same mistake. One refusal for both line ends is one
  rule to learn, and the line that it names shows the backslash.
- **Why not the export where the text holds such a line (plan 1, Q3 A):** a checkpoint and a rollback
  then drop every comment of the file, and a thaw with `--serial-bump` is refused (ECP-001).
- **Why a check of the text that `apply` builds:** a rewrite can make the shape where its input has
  none. A text that the server wrote with such a line would make the next edit of the file refused
  for a line that the server wrote.
- **Consequences:**
  - The first new text of such a file needs the fix of each such line. The warning gives the first
    line and the count. The refusal names one line at a time.
  - A rewrite by the server grows the text by three bytes for each such backslash. Where the text
    then passes its room, a checkpoint writes the export, as before (ADR-094), and the serial move
    of a rollback keeps the old serial with its `Unwritten` warning (review RECA-005).
  - The last consequence of ADR-173 is done.

## ADR-190: A zone is transferred over plain TCP to the clients of its `[[transfer.allow]]` rules, inside its `query_from` and that of its children, and a transfer reads one snapshot

Decided 2026-10-27 and 2026-10-28, with the design of `12-zone-replication/02-axfr.md`. The
maintainer decided the shape of the rules and the rule of a child on 2026-10-27. On 2026-10-28 the
maintainer decided the rest: the rule that reaches a whole family, the rule that reaches past
`query_from`, the code for a name that this server does not hold, the limits as constants, the zone
with an ANAME, the code past a limit, and plain TCP alone. Findings AXC-002, AXC-007, AXC-008,
AXC-009, AXC-010, AXA-02, AXA-05, AXA-10, AXA-15.

- **Context:**
  - Every build since phase 01 answers AXFR and IXFR with REFUSED for every name.
  - A transfer hands over a whole zone in one answer. A query hands over one name. So the access
    rule of a transfer protects more than `query_from` does.
  - RFC 5936 section 5 asks four things of an implementation. It restricts transfers to chosen
    clients. It takes addresses and ranges. It lets an operator open transfers to all. It is not
    open to all by default.
  - The project's security rule for anything reachable over a network is private by default, with
    an explicit allow.
  - TSIG arrives in `05-tsig.md`, and a zone then names the keys allowed to transfer it. Two flat
    lists, one of networks and one of keys, cannot say "network A with key A, or network B with key
    B". Either combination of two lists makes a cross product (AXC-002).
  - The update path already decides who learns that a zone exists
    (`pipeline::update::zone_verdict`).
  - A parent zone holds the NS set, the DS set and the glue of each cut. Where this server also
    holds the child, the query path hides those from a client outside the `query_from` of the child
    (`Policy::may_ask`). A transfer of the parent hands them over (AXA-02).
  - The query rate limit counts only clients inside the recursion list (`DnsService::limited`), and
    an authoritative server answers clients outside it (AXC-007).
  - A transfer that holds an old version of a zone keeps it in memory. A large zone holds many names
    and maps beside its records (AXC-008).
  - ADR-068 refuses the transfer of a zone that holds an ANAME.
- **Decision:**
  1. A zone names who can transfer it in `[[transfer.allow]]` rules. Inside one rule, every
     condition must match. Across rules, any one rule allows. This decision has one condition,
     `from`, a list of networks in the forms of `query_from`. `05-tsig.md` adds the condition `key`.
  2. The rules stand in `[zones]` of `server.toml` as `[[zones.transfer.allow]]`, and in `zone.toml`
     of a primary as `[[transfer.allow]]`, which replace the rules of `[zones]` whole. There is no
     rule by default, so no address can transfer any zone, loopback included. A file holds at most
     16 rules, and a `from` at most 64 entries.
  3. A client can transfer a zone where three things hold: a rule allows it, its address is inside
     the `query_from` of the zone, and its address is inside the `query_from` of each child zone of
     this server at a cut of the zone. A child is an operator's zone, turned on, whose apex is a
     cut. The address is the one that `query_from` judges.
  4. The check of a revision warns, and refuses nothing, in five cases:
     - a rule that reaches a whole family of addresses
     - a rule that the `query_from` of the zone does not cover whole
     - a rule that the `query_from` of a child does not cover whole
     - a zone with an ANAME that a rule reaches
     - a record too large for any message
  5. A transfer is served over plain TCP alone. Every other transport answers REFUSED.
  6. The codes follow the rule of the update path:
     - A name below the apex of an operator's zone that answers, from a client that the zone allows:
       NOTAUTH, with Extended DNS Error 20.
     - Every other name or client the zone does not allow: REFUSED, with Extended DNS Error 18 over
       TCP. A zone turned off and a stub zone read as a name outside every zone. The stub check
       comes before the search for the covering zone, because a stub sits at a cut of a primary
       (AXA-05).
     - A zone that is stopped, or that the serial witness holds, to a client it allows: SERVFAIL.
     - A zone that holds an ANAME, or whose child refuses the client, to a client it allows: REFUSED
       with code 18 and a text.
     - A transfer past a limit: SERVFAIL.
     - A fault of shape: FORMERR. An AXFR query holds no record in its answer or authority section.
       An IXFR query holds one SOA in its authority section. The additional section holds at most
       one OPT record and nothing else until `05-tsig.md`, so a TSIG record gets FORMERR (AXC-009).
  7. A transfer reads the `Arc<Zone>` that answers at the moment of the decision, and sends that
     zone to its end. It holds nothing of the `Policy` (AXA-15). A revision during the transfer does
     not cut it. A withdrawn trust in the relay of its connection does (ADR-193).
  8. A transfer has limits of its own, apart from recursion, as constants of this decision:
     - 10 transfers at once on the server, and 2 for one address and for one prefix.
     - 6 starts a minute for one address, and 12 for one prefix. A refusal counts.
     - 1 GiB of messages an hour for one address.
     - 2 versions of one zone held by transfers after the live set moved on, and 256 MiB for all
       such versions, by `Zone::footprint`, which a benchmark measures.
     - 10 minutes for one transfer, and 10 seconds for each message to reach the peer.

     The counters live in `DnsService`, so a revision does not reset them. A query past a limit gets
     SERVFAIL.
- **Rejected:**
  - Flat lists of networks and of keys. They cannot tie a key to a network (AXC-002).
  - A transfer of the parent without the cuts that a child hides. The secondary then holds a zone
    with a cut taken out under the serial of the whole zone, which is two contents for one serial.
  - Loopback allowed by default. A local program that is not the server's own user cannot read the
    zone files. With loopback allowed, it reads the zone through the listener.
  - Refusing a rule that reaches every address. RFC 5936 asks for a way to open a zone to all.
  - Refusing a revision whose rule reaches past `query_from`. The rules of `[zones]` are a default
    for every zone, and that refusal makes the default unusable where one zone narrows `query_from`.
    The client is refused at run time instead, which fails closed.
  - NOTAUTH for every name this server does not hold. It tells any client which zones exist.
  - The query rate limit for a transfer. It skips the clients outside the recursion list, which are
    most of the clients of an authoritative zone (AXC-007).
  - A count of records alone for the retained memory. It misses the names and the maps (AXC-008).
  - Transfers over DNS over TLS now. RFC 9103 adds rules of its own, and a transfer over TLS that
    follows half of them is a partial XoT.
- **Consequences:**
  - A default install transfers nothing.
  - `zone` gains `TransferRule`, `TransferRules`, `Requester`, `Zone::footprint`, `Zones::at_apex`,
    `Zones::children_at_cuts` and `Overrides::with_transfer`. `Overrides::new` keeps its eight
    callers.
  - `dns_proto::IpNet` gains `covers`, for the warnings.
  - `manual/configuration.md`, `manual/zones.md`, `manual/troubleshooting.md`,
    `manual/observability.md`, `manual/query-log.md`, `manual/rfcs.md` and the generated
    `manual/api.md` gain the rules, the refusals, the metrics and the row.
  - RFC 5936 becomes `partial`.

## ADR-191: The serial witness is a feature of its own, and it lands before AXFR

Decided by the maintainer on 2026-10-27. Finding AXC-001.

- **Context:**
  - ADR-095 Decision 12 puts the witness in this phase. The exit criteria of the phase hold its
    rule, with a test that asks the SOA of a restored zone directly and for a transfer.
  - A transfer is the first thing that follows the serial of a zone of this server. A BIND secondary
    transfers only where the serial moved ahead. After a restore or a remade journal, a serial can
    go back, and the secondary keeps its copy. After a hand edit that keeps the serial, the
    secondary keeps the old content. No log shows either split.
  - The first draft put the witness after AXFR, and refused every transfer rule until it landed. The
    code of AXFR then landed with its BIND test and its fuzz campaign waiting for the next feature,
    against the order of the features (AXC-001).
  - The phase notes also leave two rules to this phase: a hand edit that changes records and keeps
    the serial, and the serial of a rollback of a static zone.
- **Decision:**
  1. The witness is `01-serial-witness.md`, the first feature of the phase. AXFR is `02-axfr.md`,
     and every later feature moves down by one: `03-ixfr.md` to `10-local-root.md`.
  2. AXFR lands working, with no refusal of its rules in the check of a revision. Its BIND test and
     its fuzz targets run in its own file.
  3. A zone that the witness holds answers SERVFAIL for every name, so a transfer reads it as a
     stopped zone. The transfer needs no rule of its own for the serial.
  4. The witness file decides the hand edit that keeps a serial, and the serial of every rollback.
  5. The test of Decision 12 lands in two halves: the SOA of a restored zone with the witness, and
     its transfer with AXFR.
- **Rejected:**
  - The witness after AXFR, with transfers refused until it lands. The code of a feature then lands
    while its tests wait for another feature (AXC-001).
  - The witness inside the file of AXFR. It doubles the file, and puts a storage design under the
    review of a protocol design.
  - No gate, with the witness later. A restore or a remade journal then splits a secondary from this
    server, with no word in a log.
- **Consequences:**
  - `00-phase.md` lists `01-serial-witness.md` first, and its note that gave the serial rule to IXFR
    now gives it to the witness. No GitHub issue of a feature of this phase exists yet, so no title
    changes.

## ADR-192: The reader of a transfer lands with the serving half in `dns-proto`, with three modes, and the secondary zone waits for `09-secondary-zone-types.md`

Decided 2026-10-28, with the design of `12-zone-replication/02-axfr.md`. The maintainer decided the
question of what of the consuming side lands with the serving half. Findings AXC-003, AXC-011,
AXA-06, AXA-07, AXA-17.

- **Context:**
  - `00-phase.md` names this feature "serve and consume". `09-secondary-zone-types.md` owns the
    secondary zone kinds, the clamps of the SOA timers and EDNS EXPIRE.
  - To consume a transfer, a server needs five things:
    - a reader of the stream of messages
    - a client that opens the connection and sends the query
    - a zone kind that names its primaries
    - a file of the node for the received zone, `STATE_ROOT/zones/<zone-id>/secondary.zone`
    - the timers of refresh, retry and expire, with the atomic load of RFC 5936 section 6
  - Only the reader is protocol logic over untrusted input. The other four are the life of a zone
    kind.
  - The serving half needs a strict, independent check of each stream it writes, for AXFR and for
    the two answers to an IXFR of this feature: the whole zone, and one SOA (AXC-003, AXA-06).
- **Decision:**
  1. `dns_proto::transfer` holds the writer of one message, `Pack`, and the reader of a whole
     answer, `Reader`. Both are pure, with no IO, and never panic on input.
  2. `Reader::new` takes the mode of the answer: `Axfr`, `IxfrFull` or `IxfrCurrent`. The reader
     gives the records only once the answer is whole.
  3. The limits of the reader count what arrives, duplicates included (AXA-07). An error of a code
     is `TransferError::Rcode(Rcode)` (AXA-17).
  4. The tests of the serving half read every answer back through the reader. The fuzz target of the
     reader checks every rule of its table on its own, in each mode (AXC-011).
  5. The client exchange, the secondary zone kind, `secondary.zone`, the timers, the atomic load and
     the compile of the received records wait for `09-secondary-zone-types.md`. `03-ixfr.md` extends
     the reader for the incremental form.
- **Rejected:**
  - Every part of the consuming side here, with a minimal secondary kind. The later file then
    designs the kind again around a kind that already ships.
  - The reader later too. The serving half then lands with a checker in its tests that is not the
    reader, and the first fuzz run of the reader comes several features later.
  - The reader in `zone`. It reads messages, not zones.
- **Consequences:**
  - Some public code of `dns-proto` has no caller outside tests until `09-secondary-zone-types.md`.

## ADR-193: A transfer is a value that the pipeline hands to the stream transport, which queues its messages with a cancel token, and the TCP loop drains at a half-close

Decided 2026-10-28, with the design of `12-zone-replication/02-axfr.md`. Findings AXA-01, AXC-004,
AXC-005, AXC-006, AXA-03, AXA-04, AXA-09.

- **Context:**
  - `DnsService::handle` writes one message into one buffer and returns a `Response`. A transfer
    answers one query with many messages.
  - The TCP loop reads a query, reserves one slot of a channel of 100, and a task of the connection
    answers into that slot. A writer task drains the channel under a write timeout of 10 seconds.
  - The reader closes a connection after 10 seconds without a query. Its timer is armed around one
    read of the length, and a read that the timer cancels loses the octets that it read
    (AXC-004, AXA-03).
  - An end of file cancels every query in flight today. RFC 5936 section 4.1.2 cancels the transfers
    of a connection that is "closed remotely" (AXC-005, AXA-04).
  - A queue shared by a transfer can be full at its deadline, with the producer waiting for a slot.
    An error message at the end then has no bounded way out (AXC-006, AXA-09).
  - The gate of a connection bounds how long its admitted queries run after a revision withdraws the
    trust in a relay. With an admission of 10 minutes, a transfer streams a whole zone to an address
    that the policy no longer trusts (AXA-01).
- **Decision:**
  1. `DnsService::handle_stream` is the entry point of a stream transport. It returns `Streamed`:
     either a `Response`, as `handle` does, or a `Transfer`. `handle` stays the entry point of every
     other transport, and its type cannot carry a transfer. An IXFR answered with one SOA is a
     `Response`, and takes no place of a transfer.
  2. `pipeline::Transfer` owns what the stream needs: the `Arc<Zone>`, the ID, the question, the RD
     bit, the OPT record, the permits, the octet counter, the deadline and the gate. Its messages
     come from an iterator that borrows it.
  3. Each item of the channel carries the transfer it belongs to, with a cancel token. One transfer
     holds at most 8 items. The wait for each slot counts against the deadline. The writer skips an
     item whose token fired.
  4. Every end path of a transfer either queues one terminator, SERVFAIL with a copy of the
     question, within `WRITE_TIMEOUT`, or closes the connection. A transfer at its deadline, past an
     oversized record, or on a drain first fires its token.
  5. A transfer is admitted once, as a query. It takes no second admission, and never enters the
     `latest` deadline of the gate. It reads the gate before each message, and a drain ends it.
  6. The read of the length is one pinned future across the ticks of the idle timer. The idle timer
     is off while a transfer of the connection streams, by a count and a `Notify`.
  7. A TCP half-close drains every admitted answer, ordinary queries and transfers, each within its
     own deadline. A reset or a failed write cancels them all. RFC 5936 section 4.1.2 says "closed
     remotely", and this reads it as a connection that can no longer carry an answer. The feature
     file marks the reading.
- **Rejected:**
  - A new variant of `Response`. Every transport then matches a transfer that it never gets.
  - A sink trait that the pipeline writes into. A trait with one implementation is against ADR-006.
  - A transfer that takes the connection for itself. RFC 5936 section 4.1.2 asks for other queries
    on the same connection.
  - A second admission of the transfer for its 10 minutes. It moves the bound of a drain past what
    the PROXY design promises (AXA-01).
  - An end of file that drains transfers and cancels ordinary queries. One connection then follows
    two rules (AXC-005).
  - An end of file that cancels everything. A client that closed its half after its query then gets
    no answer, whatever it asked.
- **Consequences:**
  - DNS over TLS shares the loop, so `06-xfr-over-tls-quic.md` opens a transfer there by the check
    of the transport in the pipeline.
  - The end of file changes for ordinary queries too: they now drain rather than cancel.

## ADR-194: A durable witness per apex holds its first serial, its last serial and a digest, every writer counts from it, and the guarantee holds inside half the serial space (amends ADR-095 Decision 12 and the last exit criterion of phase 12)

Decided 2026-10-27 and 2026-10-28, with the design of `12-zone-replication/01-serial-witness.md`. It
builds ADR-095 Decision 12. The maintainer decided five questions on 2026-10-27:

- the bound at half the space
- a lost history per apex
- the fence of a restore onto a new machine
- the stop on an uncertain freeze
- a statement of the operator as the way out of that stop

On 2026-10-28 the maintainer decided the other questions: where the witness lives, whose it is, when
it moves, the digest, the hand edit that keeps a serial, where a move is written, the order of the
writes, and the rows of a deleted apex. The findings of the review of Codex (SWC-001 to SWC-010) and
of Athena (SWA-01 to SWA-15) are folded in.

- **Context:**
  - ADR-095 Decision 12 sets the rule: the serial of an apex never goes behind one that it served,
    one serial never names two contents, and a durable witness per apex holds the last serial and a
    digest. It survives a restore, a delete and a zone made again under another id. A zone moves its
    serial past it before it serves, or it does not serve, an SOA query included.
  - RFC 1982 order is not transitive over an unlimited history. After 2^31 moves the newest serial
    is undefined against the first, and after 2^32 a serial comes back with other content. So the
    rule of Decision 12 cannot hold over an unlimited history with 32-bit serials (SWC-001).
  - Phase 09 has seven ways to break the rule: a restore, a rollback after a delete, a cut journal,
    a remade journal, a zone made again, a hand edit that keeps its serial, and a change of apex.
  - A restore replaces `control.sqlite` and every file of the configuration. It leaves
    `aging.clock`, a file of the node, alone (ADR-156).
  - A lost journal stops its zone until an operator acts (ADR-079). A lost aging clock holds aging
    (ADR-156).
  - The journal is the only record of a freeze, and a damaged frame, a lost journal or a remake can
    lose it. The typed freeze witness of `06-freeze-thaw.md` is parked (SWC-005).
  - `replay_and_publish` holds the lock of the applier through the publish and the settle of the
    recovery. A writer sent from inside it locks again, and a writer sent around the applier skips
    the owed result of ADR-095 and ADR-170 (SWC-004).
  - A move depends on inputs of one node: a crash, a merge, `raise`, `accept` and the clock of a
    scheme (SWC-006, SWA-09).
  - Phase 13 can change signed records without a change of the unsigned zone (SWC-007).
- **Decision:**
  1. **The bound.** Each apex keeps F, the first serial that it ever served. Every serial that it
     serves lies less than 2^31 ahead of F. A serial at or past the bound, or a move that reaches
     it, is refused, and the zone stops with the reason `witness-bound`. `tadoru zone witness reset
     <apex>` starts the history again on purpose. This amends Decision 12 and the last exit
     criterion of phase 12: the two rules hold inside that bound. On such an arc RFC 1982 order is
     total, so F, the last serial W and its digest are enough to hold both rules.
  2. **The store.** `STATE_ROOT/serials.sqlite`, a store of the node of one concern, with the
     concrete type `state::SerialWitness`. A row per apex holds F, W, a digest, the version of the
     digest and a state, `served` or `fenced`. A store row holds `history_lost`. A row stays after
     its zone goes, up to 100,000 rows. The limit holds for a seed, a writer, a merge, `accept` and
     `raise`. The store allows only the changes of a table of transitions, by the kind of each write
     (SWR-001). A W never goes back or reaches the bound. Only `reset` moves F. Only an audited
     `accept`, `raise` or `reset` turns `fenced` into `served`. Every write at an equal W, by a
     writer, an `accept` or a restore, needs an equal digest of the same version (SWD-001, SWE-001).
     An `accept` that fails it names `raise` or `reset`. A `raise` of a row that exists leaves W
     plus 1 inside the bound, so the move past W has room (SWD-002). Each of the three commands
     writes an audit row in `control.sqlite` at `received`, with the actor and the old and the new
     rows. It then writes the witness, and settles the audit row last. The transaction of the
     witness also writes three values into a table `applied`: the id of the command, the lineage of
     the store, and the fingerprint of the intent. The id holds 128 fresh random bits, so an older
     ledger cannot reuse it. Every writer of the witness first settles each audit row left at
     `received`, by that table and with no comparison of values (SWD-003, SWE-002). The start, a
     restore and its revision are such writers. A missing id proves failure only in the store of the
     same lineage. A new lineage, or a lost history since the audit row, settles it `unknown` with a
     log line (SWF-003). A restore settles each restored audit row at `received` as `unknown`. A
     merge takes the union of `applied` by id, and an id with two fingerprints fails the restore
     before any merge. Each entry holds its own settle and its time, and an entry whose audit row a
     restore replaced settles `unknown`, for good (SWG-002). An entry stays while it is open and 30
     days after it settles, up to 100,000 entries (SWF-004). A restore fills at most 99,000. So
     1,000 places stay for `accept`, `raise` and `reset`. Each of them deletes the oldest settled
     entries where it needs a place. A restore runs the preflight of the union, the prune and the
     merge in one transaction. `config` is the one writer of the witness. It is the node's, not
     replicated.
  3. **The digest.** `zone::ContentDigest`, BLAKE3 in two parts (SWD-005). The transferable part
     covers the sorted, uncompressed wire forms of the records that a transfer sends, with the case
     of names kept: `Zone::transferable`, which `02-axfr.md` holds equal to the set of a transfer.
     A separate ANAME part covers the ANAME records of the zone, which no transfer sends. Records
     turned off and the times of aging are in neither part. A row of an older `digest_version` moves
     its serial once.
  4. **The judgment.** `zone::Witnessed::judge` gives `Same`, `Ahead`, `MovePast { to, reason }` or
     `Stop(Bound | Fenced | HistoryLost)`. A move takes `scheme.next(W, now)`.
  5. **The order.** The row moves before each publish of a new content: judge, move, write the row
     and sync, commit the source, publish. A failed write refuses the change before anything else is
     written. A crash after the row costs one extra serial, never a serial that goes back.
  6. **The serve gate.** `ConfigManager::serve_gate` runs every move of a zone from not serving to
     serving (SWA-04). Its callers are a start, a generation, a zone turned on and a thaw. The
     settle of an owed result, a stop of ADR-170 or ADR-172 that lifts, and a `SerialMove` that
     lands call it too.
  7. **The writers.** Every journal writer counts its serial from the row, and an SOA that an update
     sends is judged too. A generation moves a serial in the staged text through `serial_moved`. It
     records the digest of the text it replaced, so a start finishes its projection. A thaw judges
     against the row and stays one frame, from the frozen head H. The journal rules of phase 09 do
     not change (SWD-004, the maintainer's choice). The table of transitions itself holds the bound
     from H (SWE-003, SWF-005). On a zone that is frozen or `freeze-uncertain`, `raise` and `accept`
     keep W less than 2^31 - 1 ahead of H. Past that, each is refused, and names the thaw first. No
     refusal of this bound names `reset`, which keeps W and so helps nothing (SWF-007). A generation
     that makes a zone over a kept frozen journal checks the same bound before it publishes. So W
     plus 1 is always one step ahead of H. `--serial-bump` moves with no record change. A rollback
     counts from the row, which closes case B. Its four cases that kept a serial become stops.
  8. **`SerialMove`.** Where no generation runs, the server publishes the zone stopped with the
     reason `witness`, under the lock of the replay. It settles the recovery, releases the lock, and
     submits `Payload::SerialMove` with the origin `ChangeOrigin::Witness`. It is a full journal
     writer: the owed result first, the lineage, the difference and the stop checks. It writes up to
     three change transactions, each ahead of the one before, so that each one replays (SWA-01). A
     zone whose edit waits in the configuration root is moved by the generation of that edit
     instead.
  9. **The freeze.** A zone whose freeze state is not certain stops with the reason
     `freeze-uncertain`. That covers a journal that does not read whole, and a journal that is gone.
     It covers a remake that did not read the journal it replaced, or found that it ended frozen.
     Neither `SerialMove`, nor a cut, nor a remake passes the stop. A frozen zone behind its row
     stops until `thaw --serial-bump`.
  10. **The statement of a freeze state.** The way out of `freeze-uncertain` is `tadoru zone journal
      settle-freeze <zone-id>`, with the server stopped, under the lock of the state root. It takes
      one of two flags. `--not-frozen` writes no frame. `--frozen-at <serial>` names the serial at
      the head of the current journal, and appends a freeze frame there. Any other serial is
      refused. So is a W of the row 2^31 - 1 or more past that head (SWE-003). That refusal names
      `--not-frozen` and a restore of a backup. It follows the protocol of a journal command of
      ADR-079 (SWR-004). It finishes the work that a crash left, and refuses a state of ADR-170. It
      records itself at `received`, appends and syncs once, records its place and the highest
      sequence, and settles once. Its settled row, of the kind `settle-freeze`, holds the zone, the
      journal id and the sequence after the append. It also holds the statement, the actor `uid:<n>`
      and the time. The prune of the ledger keeps it, as a row of a journal command. A row at
      `received` counts only where its frame is at its place. The next start reads it: where the
      journal and the sequence match, the freeze state is certain, and the zone goes through the
      serve gate. A later remake makes a journal with a new id, so the zone needs a new statement. A
      cut that keeps the place carries it, and a prune keeps it. Its success text promises a start
      that serves only where no other stop remains.
  11. **The first start.** It opens or makes the file, seeds and syncs the rows, then writes and
      syncs the mark `witness_since` in `control.sqlite`, then publishes. A file with no mark is
      reconciled, and never made again or cut (SWC-008).
  12. **A lost witness.** A mark with no file, or a file that does not read, makes a new file with
      `history_lost` set for good. Every apex with no row then stops with `witness-history-lost`.
      `tadoru zone witness accept` writes a row for each zone that serves now, from its serial and
      digest. `raise <apex> <serial>` writes a row for one apex. A new row takes F and W at that
      serial. A row that exists keeps F, and takes a W ahead with room for one more step. A zone
      with no row stays stopped until a `raise` names it. In such a store no start seeds a row, and
      every row that a restore adds or raises comes in `fenced` (SWF-001).
  13. **Backup and restore.** `tadoru backup` carries a copy. `tadoru restore` first checks the
      union of the local and the archived apexes against the limit, and fails before any merge where
      it passes (SWR-005). It then merges the copy into the local file. A new apex comes in with its
      rows, `fenced` where the store has `history_lost` (SWF-001). With one first serial, the W that
      is ahead wins. A fence comes first: `fenced` on either side, or a lost history, gives
      `fenced`, whatever the digests (SWF-002). Two `served` rows can share F and W and differ in
      the digest or its version. Then the local row stays, so only the local content serves at W,
      and other content moves past it (SWE-001). With two first serials, the local F stays and the
      row becomes `fenced`. `fenced` on either side stays `fenced` through every later restore
      (SWR-002). A restore can come onto a node with no witness of its own. Each restored row is
      then `fenced`, and `history_lost` is set. So each restored zone stops until `accept` or
      `raise`. The revision of the restore moves each restored serial past the merged rows. Before
      any change, the restore checks each frozen journal that phase 09 lets through against the
      bound from its head (SWE-003, SWF-006). The four kinds of such a journal are all covered, a
      state root whose manager does not open included. It reads the zone id from the header of the
      journal and H from its freeze frame. It takes the apex from the staged `zone.toml` of that id,
      which the next start reads, and the merged W from the staged merge (SWG-003). The run with
      `--yes` does it again under the lock of the state root, right before its first change. It
      fails where the bound fails, and where it cannot read H or the merged W.
  14. **Later phases.** Phase 13 extends the digest to the records that it generates and moves the
      serial before they change. Phase 14 carries the chosen apex, serial and digest in the
      replicated command of each change, or makes the witness shared.
  15. **What the guarantee covers.** The two rules hold for the commands that this server supports:
      the start, every generation, every journal command, the commands of `tadoru zone witness`,
      `settle-freeze`, `tadoru backup` and `tadoru restore` (SWG-001). Four changes are outside
      them:

      - a hand copy of `serials.sqlite`
      - a snapshot of the state root put back
      - an edit of the file with a tool of SQLite
      - a lost state root with the configuration root kept

      A copy of the file comes back by `tadoru restore` alone, into the store, and fenced where the
      history is lost. No way out of a lost witness puts the old file back by hand. The storage
      layout, `manual/backup.md` and `manual/troubleshooting.md` say so in one line.
- **Rejected:**
  - A guarantee over an unlimited history. It cannot hold with 32-bit serials (SWC-001).
  - A bound by the expire time of the secondaries. A server does not know which secondaries exist,
    or how long each keeps a copy.
  - A table of `control.sqlite`. A restore replaces that file, which takes the rows back.
  - A text file written by rename. A whole file and two syncs for each update.
  - A witness moved at each transfer alone. A serial that a client saw in an SOA answer counts too.
  - A digest of the unsigned zone alone. Signing then gives one serial two contents (SWC-007).
  - The canonical form of RFC 4034 for the digest. It folds the case, and a transfer keeps it.
  - Refusing a hand edit that keeps its serial. Every homelab edit then needs a serial too.
  - A `SerialMove` sent from inside the replay, or around the applier (SWC-004).
  - One global `accept` that clears a lost history. It forgets the deleted apexes (SWC-003).
  - A restore onto a new machine that serves the serials of its archive (SWC-002).
  - A `SerialMove` past an uncertain freeze. It writes into a zone that an operator froze (SWC-005).
  - A restore of a backup as the only way out of an uncertain freeze. A disk fault then stops one
    zone until a restore, though the operator knows its state.
  - A copy of the mark in `bootstrap.toml`. The service cannot write that file.
  - A file put back by hand as a way out of a lost witness. A copy keeps a lineage that reads as
    valid, and it misses what this node served since (SWG-001).
  - The apex of a frozen journal read from its frames. A freeze frame holds no record, and phase 09
    lets an apex change while a zone is frozen (SWG-003).
- **Consequences:**
  - The last exit criterion of phase 12 and Decision 12 state the bound.
  - `docs/00-project/05-storage-layout.md` gains `serials.sqlite`, of the node, not secret, and not
    replaced by a restore, with the two losses that the witness cannot see: a snapshot of the whole
    state root put back, and a lost state root with the configuration root kept.
  - Each update pays one more sync, which a benchmark measures, with a histogram of its time.
  - A hand edit can come back to the configuration root with a new serial.
  - Case B of `08-zone-defaults.md` closes. A rollback that cannot move a serial stops its zone.
  - A remade journal whose old journal did not read stops its zone until the operator states its
    freeze state, while the typed freeze witness stays parked. The server cannot check that
    statement, and the ledger records who made it.
  - The notes of `13-dnssec-signing/00-phase.md` and `14-clustering/00-phase.md` carry the duties of
    those phases.
  - `manual/zones.md`, `manual/troubleshooting.md`, `manual/backup.md`, `manual/observability.md`,
    `manual/cli.md` and the generated `manual/api.md` change. They gain the rule, the bound, the
    stops, the merge, the fence and the metrics. They also gain the four commands of `tadoru zone
    witness`, and `tadoru zone journal settle-freeze`.

## ADR-195: An IXFR answer sends the differences that this node published, kept in memory beside each zone, and the whole zone where they do not reach the serial of the client (amends ADR-190 points 5, 6 and 8, and adds to ADR-194)

Decided 2026-10-28 by the maintainer, with the design of `12-zone-replication/03-ixfr.md`. The
maintainer decided the restart, the generation, condensation, UDP, the bounds, the setting, the
cluster and the new history of an apex. Findings IX-001 to IX-009, IXA-001 to IXA-015 and IXC-001 to
IXC-005.

- **Context:**
  - `02-axfr.md` answers an IXFR behind the serial of the zone with the whole zone, and refuses an
    IXFR over UDP (ADR-190 point 5). A zone that DHCP updates then costs each secondary the whole
    zone at each change.
  - The journal of a zone (ADR-070) holds the frames of its journal writers. A generation, such as a
    hand edit or a thaw, changes the records with no frame. A thaw and a base hold no record.
  - A frame can add a record that changes nothing that a transfer sends: a record held off, or a
    record whose time of aging it sets (ADR-156). The flags of a frame cannot tell those from a new
    record.
  - A start replays only the frames after the base of the running revision, so it cannot tell the
    exact difference of an older frame.
  - A `SerialMove` writes up to three frames, and only its last serial serves. In one case a middle
    serial lands on a serial that the apex served with other content: W at F plus 2^31 - 2, N at W
    plus 1 (`01-serial-witness.md`).
  - The witness covers each serial that a node published, with its digest, before the publish
    (ADR-194). It belongs to one node. Two nodes can name two contents with one serial (IX-001).
  - `reset`, `accept`, `raise` and a lost witness start a new history of an apex. A serial of the new
    history can reuse the number of an old one that a cut-off secondary still holds (IX-002).
  - A wire count of octets does not bound memory: each record holds its name and its data apart
    (IX-005).
  - Many paths publish a zone: the journal path and each caller of the serve gate. A list set apart
    from its zone can go stale on any of them (IX-004, IXA-002).
  - `pipeline` reads no file. It reads the zones that `config` publishes.
- **Decision:**
  1. A difference is `Zone::difference(before, after, owners, limit)`: the records of
     `Zone::transferable` that one version holds and the other does not, compared by their wire
     forms with the case and the lifetime. The walk stops past `limit`.
  2. `zone::Zones::with_published` is the one call that changes the list of a zone, together with
     the zone and its digest. It takes a `Publish`. `Journal` carries the owners of the frames, and
     only the publish of the command applier after the append of a journal command uses it.
     `Generation` walks every owner. `Fresh` empties the list. Every other setter that replaces or
     stops a zone drops its list. A freeze keeps it.
  3. A difference is added only where the zone before served and the zone after serves, at the same
     apex. The same SOA and digest keep the list. Every `SerialMove` empties it, whatever the zone
     before, so no difference starts at, ends at or crosses a middle serial.
  4. The list lives in memory. A start begins with an empty list. The journal stays the durable store
     of the changes.
  5. Each list keeps the newest differences inside the octets of a whole answer, counted with the SOA
     twice and its changes, and inside 1,000 differences. All lists together stay inside a fixed
     64 MiB by `heap_size`, as the cache counts memory. Past that budget, the oldest difference of
     the largest list goes first. `Zones` keeps an ordered set of list sizes in step with each
     publish. It finds the largest list in O(log z) for z lists (IXC-004). A gauge shows the sum.
  6. After `reset`, `accept`, `raise` or the recovery from a lost witness, the apex sends the whole
     zone for every IXFR until a deadline: the time of the command plus the largest SOA EXPIRE that
     the apex ever served. Then it starts a fresh list.
     - The table `witness` of `serials.sqlite` gains `max_expire`, which each `serve` write raises
       and never lowers. A restore keeps the larger value.
     - The deadline is a row of a new table `quarantine` of `serials.sqlite`, by apex. A `reset` of an
       apex with no zone deletes the witness row and keeps the quarantine row, so a zone made there
       again still waits (IXC-001).
     - The commands write the quarantine row in the transaction of the witness rows, and the
       fingerprint of the audit covers it. A backup copies it. A restore takes the union by apex,
       with the later deadline and the larger EXPIRE. The start and the hourly tick prune a row whose
       deadline passed. The limit of 100,000 rows counts apexes across both tables.
     - After a lost witness, the operator states the largest EXPIRE that a secondary can hold, with
       `--max-expire <seconds>` of `accept`, and of `raise` where it lifts a lost history (IXC-002,
       decided on 2026-10-28). The default is the EXPIRE of the current SOA of the zone. A `raise` of
       an apex that no zone holds needs the flag. The value goes into the `max_expire` of the
       quarantine row and into the audit row and its fingerprint, with the actor. The deadline is the
       command time plus the larger of that value and the `max_expire` of the witness row.
     - A deadline that no row and no statement sets uses 2^32 - 1 seconds, the largest value of the
       field. Only an older row with no `max_expire` meets it.
     - This adds to the schema, the transitions, the audit, the merge, the limit and the commands of
       ADR-194.
  7. Incremental answers are for one node. `pipeline::Settings::ixfr` is `Whole` by default, and the
     server of one node sets `Incremental`. A cluster keeps `Whole` until phase 14 carries the chosen
     apex, serial and digest of each change in the replicated command. The whole-zone time then
     travels with the witness.
  8. An IXFR over TCP from a client at a `from` of the list gets the differences from it, one
     difference sequence per publish, with no condensation. The list must match the zone: its SOA in
     full, and its digest. Any other client behind the serial gets the whole zone, with a reason.
  9. The decision also checks the children at each NS and DS owner of the differences that it sends.
     A hosted child that refuses the client gives the whole zone. A difference footprint past the
     room of `RETAINED_BUDGET` gives the whole zone too. An incremental transfer holds its
     differences and no `Arc<Zone>`.
  10. An IXFR over UDP takes the checks of the shape, the zone, the client, the state and the
      children of TCP, with the same codes. Where TCP answers with a transfer, UDP answers with the
      SOA alone. The answer stays outside the admission of a transfer: no place, no start and no
      octet budget. It does no work that depends on the differences: no read of a list, and no `Arc`
      of a difference (IXC-005). This amends ADR-190 point 5 for IXFR, point 6 for its codes over
      UDP, and point 8 for its limits. AXFR over UDP stays REFUSED.
  11. No setting turns IXFR off.
- **Rejected:**
  - The differences from the flags of the frames. A time of aging and an add of a record held off
    then read as new records, and a secondary gets an add of a record that it holds.
  - A rebuild of the list at a start from the frames since the base. Each recovery path then needs a
    rule for the serials that never served: a `SerialMove` from outside the arc of the witness, a
    torn `SerialMove`, a cut, a remake and a restore.
  - A durable file of differences per zone. It is a second durable record of each change.
  - An empty list after each generation. Most homelab zones are static and edited by hand.
  - Condensation from the serial of the client to the serial of the zone. It costs a set of records
    per answer, and the answer then skips served serials.
  - The differences over UDP where they fit. A forged address then gets zone data sent to its real
    holder, for the saving of one TCP connection.
  - A bound of wire octets alone. It does not bound the memory of many small records (IX-005).
  - A list set apart from its zone, checked by the serial alone. A stop, a lift or a new apex can
    keep a stale list at the same serial (IX-003, IX-004).
  - Incremental answers in a cluster now. A secondary that moves between two nodes can apply the
    difference of one node to the content of the other (IX-001).
  - A new history that sends differences at once. A cut-off secondary can hold an old content under
    a reused number (IX-002).
  - The deadline as a column of the witness row. A `reset` with no zone deletes that row (IXC-001).
  - Four weeks where no EXPIRE is known. It is the top of a recommended range, and no limit
    (IXC-002).
  - 2^32 - 1 seconds after every lost witness. It ends IXFR for those apexes for good, where the
    operator knows the EXPIRE that the secondaries hold.
  - The list as a field of `Zone`. `Zone` compares equal by its records and states, and a transfer
    of differences then keeps the whole version alive.
- **Consequences:**
  - `dns-proto` gains `transfer::Difference`.
  - `zone` gains `Zone::difference`, `Owners`, `DifferenceError`, `Differences`, `Published`,
    `Publish`, `Fresh`, `Zones::with_published` and `testing::apply_strict`.
  - `state` gains the column `max_expire` and the table `quarantine`. `tadoru zone witness reset`,
    `accept`, `raise` and `list` print the deadline. `accept` and `raise` gain `--max-expire`, which
    `manual/cli.md` names. `docs/00-project/05-storage-layout.md` names the
    table in the row of `serials.sqlite`.
  - `pipeline` gains the kind `IxfrIncremental`, the answer over UDP and `Settings::ixfr`. `server`
    does not change.
  - A secondary that is behind the serial at a start of this server takes the whole zone once.
  - `manual/zones.md`, `manual/troubleshooting.md`, `manual/observability.md`,
    `manual/query-log.md`, `manual/cli.md`, `manual/backup.md` and `manual/rfcs.md` change. RFC 1995
    stays `partial` until `09-secondary-zone-types.md` applies differences.
  - Deviations 3 and 4 of `02-axfr.md` close in the task that opens the gate.
  - `01-serial-witness.md` holds the column `max_expire`, the table `quarantine` and the flag
    `--max-expire`, in its tasks 5a, 6a, 13 and 17. `14-clustering/00-phase.md` holds the duty of a
    cluster.

## ADR-196: The reader of an IXFR answer finds the form in the answer, with one mode for IXFR, and every reader fails on empty messages and on an early end (amends ADR-192 points 2 and 3)

Decided 2026-10-28 by the maintainer, with the design of `12-zone-replication/03-ixfr.md`. Findings
IXA-003, IXA-004, IX-006 and IX-007. It lands before the reader task of `02-axfr.md`, which builds
it.

- **Context:**
  - ADR-192 gives `Reader::new` three modes: `Axfr`, `IxfrFull` and `IxfrCurrent`. The caller then
    names the form of an IXFR answer before it reads it. A client cannot know the form.
  - RFC 1995 section 4 tells the forms apart by the second record of the answer: an SOA for the
    incremental form, any other record for the whole zone, and nothing for one SOA alone. Over UDP,
    one SOA alone ahead of the client means "ask over TCP" (section 2). Over TCP, the next message
    can go on.
  - At a distance of exactly 2^31, neither serial is ahead (RFC 1982).
  - The limits of ADR-192 count records. A message with no record spends none, and a stream can then
    go on without end. A stream that stops early has no call that ends the reader (IX-006).
  - A boundary of two differences that matches by serial alone lets one serial name two SOA records
    in one answer (IX-007).
  - `is_ahead` lives in `zone`, and the reader needs it.
- **Decision:**
  1. `Mode` has two values: `Axfr`, and `Ixfr { serial, datagram }`.
  2. `Transferred` is an enum: `Whole`, `Current`, `OverTcp` and `Incremental`. `02-axfr.md` builds
     the first three, and `03-ixfr.md` adds `Incremental` with `transfer::Difference`.
  3. `Current` needs the serial of the server equal to that of the client, or behind it. Where the
     two lie 2^31 apart, a lone SOA is `OverTcp` over UDP and goes on over TCP. The incremental form
     needs the serial of the server ahead of that of the client.
  4. In the incremental form, each boundary SOA equals the one before it in full, every difference
     moves ahead on the arc from the client to the server, and the closing SOA equals the first one.
  5. In every mode, a message after the first with no record in its answer section fails the
     stream. The limits count the messages and the octets of each whole message, beside the
     records. `Reader::finish` ends a reader at the end of the stream, with `Unfinished`.
  6. `is_ahead` moves to `dns-proto` in the reader task of `02-axfr.md`, and `zone` re-exports it.
- **Rejected:**
  - Three modes, as ADR-192 has them. A secondary then guesses the form, or reads the answer twice.
  - The form chosen by the caller after the first message. The caller then holds a rule of RFC 1995
    that belongs to the reader, and the fuzz target does not reach it.
  - Boundaries compared by serial alone (IX-007).
  - A limit of records alone (IX-006).
- **Consequences:**
  - The reader task of `02-axfr.md` builds `Mode::Ixfr`, the forms `Whole`, `Current` and
    `OverTcp`, the rule of an empty message, the limits of messages and octets, and `finish`. Its
    fuzz target `transfer_read` takes the new mode, empty messages and early ends.
  - `03-ixfr.md` adds the incremental form, its checks and its fuzz rules.

## ADR-197: A restore carries the lost-history mark of an archive, and a lost store fences only the rows a restore adds or changes (amends ADR-194 Decision 13)

Decided 2026-10-28 by the maintainer, with task 6 of `12-zone-replication/01-serial-witness.md`.
Findings RSA-005, RG-001 and RGA-001 of the review of that task.

- **Context:**
  - ADR-194 Decision 13 says in short that a lost history gives `fenced`, whatever the digests. The
    table of transitions of `01-serial-witness.md` says more: in a store with `history_lost`, a row
    that an import adds or changes comes in `fenced`. A local row that an audited command lifted
    after the loss is left as it was. The two readings differ for such a row (RSA-005).
  - An archive can come from a node whose witness was lost. Its copy of `serials.sqlite` then holds
    `history_lost`. The merge took the rows of that copy into a local store with no such mark. The
    apexes with no row then started a new history at their file serial, and nothing showed the loss
    (RG-001, RGA-001).
  - An archive can come from another node, with a witness of another lineage. Its rows say what
    that node served, not what this node served (SWC-002).
  - The restore command decides how to treat a node with no witness of its own. It needs the mark
    and the lineage of the copy for that.
- **Decision:**
  1. In a store with `history_lost`, a row that the merge of a restore adds or changes comes in
     `fenced`. A row that the merge leaves as it was keeps its state. This replaces the words "a
     lost history gives `fenced`, whatever the digests" of Decision 13. A fence on either side still
     gives `fenced` (SWF-002).
  2. Where the copy of the archive holds `history_lost` and the local store does not, the merge sets
     `history_lost` in the local store, in the same transaction and before the rows. Every apex with
     no row then stops with `witness-history-lost` until `accept` or `raise` names it.
  3. Rows from a copy of another lineage, a foreign archive, come in `fenced` (SWC-002).
  4. The merge returns the mark of a lost history and the lineage of the copy. Task 17 of
     `01-serial-witness.md`, the restore command, reads them to tell a node with no witness of its
     own.
- **Rejected:**
  - Every row `fenced` in a store with `history_lost`. A row that an operator lifted with an audited
    command after the loss stops again at each restore.
  - A restore that refuses an archive whose copy holds `history_lost`. It locks an operator out of a
    backup, which is the way back after a loss.
  - A merge that ignores the mark of the copy. The apexes that the lost history covered then start
    over at their file serials, and a secondary can hold a serial ahead of them.
- **Consequences:**
  - The merge of task 6 of `01-serial-witness.md` follows points 1 to 3, and task 17 reads point 4.
  - The design text of the restore in `01-serial-witness.md` points at this decision.
  - `manual/backup.md` says that an archive of a node with a lost witness stops the zones that it
    restores until `accept` or `raise`.

## ADR-175: DoT and DoH keep their TLS sessions in a store of their own for 12 hours, and send no ticket that holds its own secret (supersedes two points of ADR-100)

Decided 2026-10-29, with the task of `08-encrypted-transports/01-dot.md` that bounds the age of a
resumed TLS 1.2 session. The maintainer chose option A of the plan and a bound of 12 hours. The
lane folded in the plan pass of Codex (TA-001 to TA-009) and the review (RT-001 to RT-004,
RTA-001 to RTA-008).

- **Context:**
  - RFC 9325 section 3.4 asks a TLS 1.2 server not to resume a session that is too old, because
    TLS 1.2 keeps one master secret for the whole session. It asks that ticket keys change on a
    schedule and that old keys are destroyed, and that a ticket lasts a reasonable time.
  - rustls 0.23 bounds no age on the server. Its ring ticketer changes its key only when a ticket
    is used, so after a quiet stretch the old key still opens a ticket. A TLS 1.2 resumption
    renews the ticket with the same master secret and a new time. Its cache of sessions keeps 256
    entries by count. It reads the age of a TLS 1.3 ticket only to decide on early data.
  - ADR-100 kept TLS 1.2 off the doors, and said that a bound needs a ticketer of our own.
- **Decision:**
  1. DoT and DoH issue no ticket that holds its own secret. The builder leaves the ticketer of
     rustls that issues none.
  2. They keep every session in `server::sessions::Sessions`, an implementation of
     `rustls::server::StoresServerSessions`, one per configuration. rustls then stores a TLS 1.2
     session under its session ID once, at the full handshake, and reads it at each resumption.
     It stores a TLS 1.3 ticket under a random ID and takes it at the resumption, so a ticket
     serves once.
  3. An entry resumes for 12 hours after it was stored, and never after, on a monotonic clock. So a
     TLS 1.2 session ends 12 hours after its full handshake, whatever resumed it in between. Each
     TLS 1.3 ticket ends 12 hours after the handshake that issued it, and a resumption issues a
     new one, so a chain of TLS 1.3 resumptions ends only at a restart or a new certificate. 12
     hours is the lifetime that the tickets of these listeners advertised before. It is a
     constant, not a setting, as the other choices of the TLS of these listeners are.
  4. The store holds 4096 entries at most and drops the oldest first. It refuses a key that is not
     32 octets before it takes its lock, and a session larger than 512 octets.
     `dns_tls_sessions_evicted_total` counts, by `transport`, each fresh entry that a full store
     drops, and nothing else. An entry that it counts can be one its client had already left. A
     restart and a new certificate drop every session without a count.
  5. The listeners send one TLS 1.3 ticket per handshake, so a client that keeps resuming holds one
     entry. The capacity counts sessions that nobody resumed yet, not clients: each full handshake
     stores one. One peer that never resumes, such as a probe every 10 seconds, fills the store in
     12 hours and pushes out every other session, and so does a flood of new clients, in seconds.
     No limit per peer or per rate of handshakes holds it. A task of `01-dot.md` takes that.
  6. The store wipes the session of an entry when it drops the entry (`zeroize::Zeroizing`; the
     crate is already built for rustls). It drops old entries at its next call rather than on a
     timer. No call returns an old entry, so a quiet store only keeps old secrets in memory until
     the next handshake. The copy that a read hands to rustls is not wiped.
  7. DoQ, DoH3 and the doors keep the ring ticketer. They speak TLS 1.3 alone.
- **Why not a ticketer of our own:** it would have to tell TLS 1.2 from TLS 1.3 inside `encrypt`,
  and only the private format of the session of rustls says which. It would also write key
  rotation and encryption, which ADR-001 leaves to rustls.
- **Why not TLS 1.2 without resumption:** the store bounds TLS 1.2 to the second, and a phone that
  speaks TLS 1.2 alone keeps its resumption.
- **Why not six hours:** one period of the old key. The tickets advertised 12 hours, and a home
  network gains little from a shorter bound.
- **What this supersedes:** the points "Why not keep TLS 1.2 and bound it" and "Why not TLS 1.2
  without resumption" of ADR-100. Neither needs a ticketer of our own, only a store that ages.
  The decision of ADR-100 stands: the doors take TLS 1.3 alone.
- **Consequences:**
  - A TLS 1.2 client resumes by session ID. A client that resumes by ticket alone gets a full
    handshake each time.
  - A TLS 1.3 ticket says it lasts 24 hours, the value that rustls writes for a ticket in a store,
    and the server refuses it after 12. A client that offers it then makes a full handshake.
  - rustls takes early data only on a ticket from a store. The one guard left on DoT and DoH is
    `max_early_data_size = 0`, which a debug build checks and a test holds for each listener.
  - Memory: at most about 3 MB per configuration, about 1 MB for sessions of a usual size.
  - A flood of new clients, or one peer that never resumes, can push every session out. One
    thread of the test machine made about 3050 full handshakes a second, the client side included,
    so 4096 entries go in about 1.3 seconds. Each client then makes one full handshake when it
    comes back. A larger store only delays that. A put that evicts costs about 1.5 microseconds
    with eight threads on the lock, against about 330 microseconds for a handshake, so the lock is
    no bottleneck. The call that drops 4096 entries at once takes about 1 millisecond, once per 12
    hours at most (`docs/99-reference/benchmarks.md`).
  - TLS 1.2 session IDs and TLS 1.3 ticket IDs share one map. A TLS 1.2 session ID travels in
    clear text in the ServerHello, so anyone who observes the ID can offer it as a TLS 1.3
    identity. That takes the session out, and rustls refuses it for its cipher suite before any
    secret is used. The client of the session then pays one full handshake. It is accepted,
    because it costs one full handshake and leaks no secret, as a flood of new clients does.
  - These rules depend on two habits of rustls that it does not promise: no new store of a TLS 1.2
    session at a resumption, and a take of a TLS 1.3 ticket. Tests fail if a later rustls changes
    either.
  - A chain of TLS 1.3 resumptions has no limit as a whole. Each resumption runs a new key
    exchange, which RFC 9325 asks for, but RFC 8446 section 4.6.1 recommends a limit on the chain.
    A task of `01-dot.md` takes it.
  - The ring ticketer of DoQ, DoH3 and the doors still changes its key only when a ticket is
    used. A task of `03-doq.md` takes DoQ and DoH3. The task of the doors belongs in
    `10-web-console/01-console-listener.md`, which the other machine owns, so the other machine
    must copy the line of `01-dot.md` there. The line stays in `01-dot.md` until it does.
  - A restart and a new certificate start an empty store, so every client makes one full
    handshake, as before.

## ADR-177: The witness rows and the quarantine rows each have a limit of 100,000 apexes, and a reset of an apex with no zone frees a witness place at once (amends ADR-195 point 6)

Decided 2026-10-29 by the maintainer, with task 5a of `12-zone-replication/01-serial-witness.md`.
Findings R5A-004 and R5AA-003 of the review of that task.

- **Context:**
  - ADR-195 point 6 says that the limit of 100,000 rows counts apexes across the witness rows and
    the quarantine rows, so a `reset` of an apex with no zone moves the apex from one table to the
    other and never grows the count.
  - ADR-194 Decision 2 names `tadoru zone witness reset` as the way to drop the row of an apex that
    no secondary follows any more, and so to make room for a new apex.
  - With one count, that reset frees nothing until the deadline of the quarantine row passes. A row
    from before migration 3 holds no `max_expire`, so its deadline counts 2^32 - 1 seconds: the
    place stays taken for about 136 years. A full witness then refuses every new apex for that
    long.
- **Decision:**
  1. The table `witness` holds at most 100,000 rows, and the table `quarantine` holds at most
     100,000 rows. Each limit counts its own table.
  2. A `reset` of an apex with no zone deletes the witness row, and its place in the witness goes
     with it at once. The quarantine row stays until its deadline passes, as ADR-195 says.
  3. A command that needs a new quarantine row while the quarantine holds 100,000 rows is refused,
     before any change, with a message that names the limit: `StoreError::QuarantineFull`. A
     command that updates the quarantine row of an apex that has one needs no new place.
  4. A quarantine row whose deadline passed counts against no limit. Each audited command, and the
     read of its intent, prunes such rows first, and so does the start.
  5. This replaces the words "The limit of 100,000 rows counts apexes across both tables" of
     ADR-195 point 6.
- **Rejected:**
  - One count across both tables, as ADR-195 had it. A reset frees no place, for up to 136 years.
  - An audited command that releases an apex: it states that no secondary holds the zone, and
    deletes the witness row and the quarantine row together. It is one more command for an
    operator to learn, and the server cannot check the statement.
  - A `reset` that takes `--max-expire`, so a reset of an older row sets a shorter deadline. The
    place still stays taken until that deadline, and the operator must know the EXPIRE.
- **Consequences:**
  - `state` holds `MAX_QUARANTINE_ROWS` beside `MAX_WITNESS_ROWS`. The read of each table at a
    start is bounded on its own, and the limit of the size of the file has room for both.
  - The merge of a restore counts the witness rows alone. Task 6a adds the union of the quarantine
    rows and holds it to its own limit.
  - `01-serial-witness.md`, `03-ixfr.md` and the row of `serials.sqlite` in
    `docs/00-project/05-storage-layout.md` state the two limits. `manual/troubleshooting.md` names
    the refusal of a full quarantine with the commands of task 13.

## ADR-176: An account command and a restore take `auth.gate` and `auth.lock`, shared and exclusive, and a start reads the mark of a restore again under its claim (adds to ADR-026 and ADR-027)

Decided 2026-10-29 by the maintainer, with the task of `03-config-store-and-api/14-backup-restore.md`
that keeps an account change out of a restore. The lane folded in the plan pass of Codex (AL-001 to
AL-009), and the review of the code added the gate of point 3 (RAL-001) and the make of point 1
(RAL-003).

- **Context:**
  - ADR-026 lets `tadoru accounts` run with no lock, beside a running server, because SQLite
    orders its statements. A restore replaces `auth.sqlite`: it removes the write-ahead log and
    the shared-memory file of the database there, copies the restored file beside it and renames
    it over it. An account command between the claim of the restore and that rename changes a
    database that is about to go, and says that it worked. One that holds the database open across
    the rename can leave its write-ahead log beside the restored database, where the next open can
    replay pages of the other database. A read does it too, because an open makes those files and
    can migrate.
  - The running server never meets a restore: both take the lock of the state root, one try and
    no wait. But a start read the mark of a restore before it took that lock. A restore could
    claim the root in between, replace files and stop, and the start then served the mixture.
  - A restore with the passphrase that stopped among its files could be finished by a run without
    it. That run left the sealed files as they were and cleared the mark over a mixture. The mark
    named the archive and not what a run restores.
- **Decision:**
  1. `auth.lock` and `auth.gate` are empty files in the state root, each with an advisory `flock`,
     under the rules of `prune.lock` (ADR-151): no link followed, a regular file, the inode checked
     after a hold that waited. An account command and a restore make them where they are missing,
     with mode 0644. A maker writes a new file under a name of its own, sets its mode, and links it
     to the name, so a maker that dies leaves no file of another mode under the name, such as a
     file of root that the user of the server cannot open. The server neither makes them nor holds
     them, because the lock of the state root keeps a restore away from a running server. The
     server makes `prune.lock` the same way. On a file system that refuses a hard link the make
     fails and says so: the state root must allow hard links, and a make under the name would bring
     back the file of the umask.
  2. Every `tadoru accounts` subcommand, `list` included, holds `auth.lock` shared from before it
     opens `auth.sqlite` until the store has closed. Where a restore holds it, the command refuses
     at once and says that it neither read nor changed an account. It does not wait, because a
     restore can take minutes. Under the lock it reads the mark of a restore, and refuses where a
     restore stopped half-way.
  3. A restore, a preview included, takes `auth.gate` exclusive and then `auth.lock` exclusive
     right after its claim on the state root, and holds both to its end. It waits for each, and
     says so once. An account command takes `auth.gate` shared with no wait, then `auth.lock`
     shared with no wait, and then lets the gate go. It refuses where either is busy. A `flock`
     gives an exclusive hold that waits no turn before a new shared hold, so without the gate a
     command that starts while a restore waits would take `auth.lock` beside the commands that
     hold it, change a database that the restore then replaces, and a steady run of commands could
     hold the restore off for ever. Once the restore holds the gate, no new command starts, and the
     restore waits only for the commands that already hold `auth.lock`. A command holds the gate
     only for the moment between its two holds. So commands hold a restore off at the gate only
     where each starts before the one before it has let the gate go, with no gap, for as long as
     the restore waits, which no person at a shell does. The order is the lock of the state root,
     then `auth.gate`, then `auth.lock`, then `prune.lock`. An account command holds the gate with
     no wait and the lock with no wait, and takes no other lock, so no cycle can form.
  4. A start reads the mark of a restore before it takes the lock of the state root, for a clear
     refusal, and again after it. Under the claim no restore runs, so the second answer holds.
  5. The mark of a restore names the files that its run left sealed. A run may finish the restore
     only where it leaves no file sealed that the first run did not, so a run can restore more than
     the first, never less. A mark from before this rule names none.
  6. No code that holds `auth.gate`, `auth.lock` or `prune.lock` starts another process. A forked child keeps
     the open file, and with it the lock, after its parent ends. `O_CLOEXEC` helps only at an exec.
- **Why not `auth.lock` alone:** Linux gives no preference to an exclusive `flock` that waits, so
  a new shared hold goes past it, as point 3 says. Review found it (RAL-001).
- **Why not `prune.lock`:** only the server makes it, so a state root where no server started has
  none, and an account command would make the prune skip its ticks.
- **Why not the mark alone:** a check of the mark and a later write is a race with the restore that
  writes it, and a change before the mark is lost as well.
- **Why not a lock on `auth.sqlite`:** the restore renames a new inode over the name. A lock on the
  old inode stops nobody who opens the new one.
- **Why not the lock of the state root:** an account command cannot tell a restore from a running
  server where it is held, and ADR-026 keeps the commands beside a server.
- **Consequences:**
  - ADR-026 point 1 stays true: no account command takes the lock of the state root. Its point 6
    gains `auth.gate` and `auth.lock` in the order of the locks of a restore.
  - An account command during a restore, or after one that stopped, is refused, and a person runs
    it again. A change made before the claim of a restore belongs to the installation that the
    restore replaces, as before.
  - A restore waits behind a stuck account command, and says so. Ending the restore there replaces
    nothing. While it waits, a new account command is refused rather than run beside it.
  - A maker killed between its new file and the link leaves that file, empty, under its own name
    beside the lock. Deleting it costs nothing.
  - A retry of a restore needs the passphrase file of the first run where the first run had one.
  - The fix of points 4 and 5 is older than this decision: the plan pass found both.

## ADR-178: Every `[[forward]]` has a part of the cache of its own, and the snapshot holds each one in version 5 (supersedes part of ADR-153)

Decided 2026-10-29 by the maintainer, with the open line of
`04-blocking-and-first-deploy/12-reverse-forwarding.md` for an answer cached under a forwarded
suffix by another route.

- **Context:**
  - ADR-153 gives a validating `[[forward]]` a part of the cache. A forward that does not validate,
    with `dnssec = "insecure"` or on a server with validation off, kept its answers in the shared
    part, beside the ordinary route.
  - A router behind such a forward answers a name of its suffix with an alias to a public name and
    an address or a denial there. That set answered every client of the ordinary route. A validating
    server stored it unchecked, and a hit on an unchecked set is served with no verdict, so a
    forged address for a signed public zone went out with no SERVFAIL. The reverse held too: the
    ordinary route's chain into the suffix answered the forward's own questions, the router never
    asked. Review of the recursive mode found the leak, and the plan pass confirmed the downgrade.
  - A snapshot of version 4 holds the shared part, so the leak survived a restart.
  - This decision reverses two points of ADR-153. Decision 2 of ADR-153 leaves out at a load a name
    of a forward that does not validate there; now such a name is filed in the part of its forward.
    And its consequence "A forward that does not validate keeps its answers in the shared part, as
    before" no longer holds. Decision 1 of ADR-153 widens from each validating forward to every
    forward. The rest of ADR-153 stands.
- **Decision:**
  1. `Forwarder::partition` gives every `[[forward]]` the part of its suffix: at its trust epoch
     where it validates, and at epoch 0 where it does not. The stub arm stays first. The ordinary
     route, the walk from the root and the zones of this server keep the shared part.
  2. The snapshot holds the shared part and the part of every forward. The form of a name block
     is the same: route 1 and the suffix. A load files a name of a suffix where a forward runs at
     that suffix, at the epoch that runs.
  3. The version goes to 5. A file of version 4 is refused with `Version`, because its shared part
     holds what each forward that did not validate answered.
  4. Each route reads only what it wrote, so no validator change is needed: the unchecked sets of a
     forward answer only that forward.
- **Why not a cache per route:** the byte bound, the shards, the flush, the browse, the snapshot
  and the generation all assume one cache. A bound per route also stops a router from using memory
  that the public route leaves free.
- **Why not a forward that keeps only the names of its suffix, as a stub does:** the cached chain
  of a name of the suffix then lacks its target, and every hit asks again, unless the fresh answer
  is cut at the edge of the suffix too, which changes what the clients of a forward get.
- **Why not keep version 4 and drop at load the shared names that a forward routes:** the poisoned
  name is the public target, which no forward routes.
- **Consequences:**
  - After the upgrade, each start refuses the old file and starts cold until the server writes a
    snapshot of version 5. A stop before that write refuses it again at the next start.
  - Each entry of a forward holds the suffix in its key, up to 255 bytes and the allocation beside
    them, and a public name that a router's alias and the ordinary route both reach is held in two
    parts. The byte bound holds the whole cache, so memory does not grow, but the cache holds
    fewer names on a server whose forwards answer many.
  - A forward's cached chain whose target the ordinary route holds no longer joins that target. A
    router that answers an alias to a public name with no data at the target, as a router can, then
    misses in the cache on each later question, and the router is asked again. Before, the target
    came from the shared part, which the ordinary route had filled.
  - The browse names the forward for the names of every forward, and its totals count every part.
  - A query with DO or CD on a route that does not validate still stores nothing, as before.

## ADR-179: An alias that leaves a validating route with nothing at its end is chased on the route of its target, inside one budget (amends ADR-044, adds to ADR-178)

Decided 2026-10-29 by the maintainer, with the open line of `07-dnssec-validation/01-chain-of-trust.md`
for an alias of the ordinary route that comes without its target, and with the plan pass and the
review of Codex.

- **Context:**
  - A public resolver that answers `alias.example. CNAME www.corp.test.` can stop at the alias, or
    deny the target, because it cannot see the private zone behind a `[[forward]]`. Under
    validation the chase then judged a denial of a name of another route. It asked the forward for
    the SOA of the target, got none, and the answer was SERVFAIL. Nobody asked the forward for the
    target.
  - A Secure denial of the public tree overrode the forward in the same way: the client got
    NXDOMAIN with AD for a name that the forward answers.
  - The walk of a stub already judges a chain that leaves the stub as its aliases, and the pipeline
    asks the target on its own route.
- **Decision:**
  1. On a route that validates, these answers start a chase on the route of the target:
     - from the ordinary list or a `[[forward]]`: NOERROR with no SOA and nothing of the type asked
       at the end of the chain (an alias alone);
     - from the ordinary list: NXDOMAIN, or NOERROR with a SOA (a denial).
     In both cases the chain, read in the class of the question, must reach a name of another
     route: a forward, a stub, or the ordinary route. A zone of this server does not count. A
     question of type CNAME, ANY or RRSIG never starts it. A forward's denial of a public name stays
     the forward's answer, as ADR-178 kept it.
  2. `Forwarder::forward` judges such an answer as the aliases before the first name of the other
     route, with no denial. It keeps those aliases alone, with NOERROR and no authority section,
     for every client, a client with CD included, and caches nothing of them. The answer carries
     the name where the chain left. `DnsService::ask_elsewhere` hands it to `continue_chain`, which
     asks the target on its own route: its part of the cache, its single flight, its check of
     rebinding, its validation, and its client subnet option where that route is the walk from the
     root. The answer joins the two halves. AD is set only where every half is Secure, and the code
     of the half that failed goes out. An answer that leaves and cannot be chased under the policy
     in force is SERVFAIL, costly and not cached.
  3. One chase across routes takes at most 8 alias steps. A name passed twice is a loop. Both
     answer SERVFAIL.
  4. The final failure of such a chase is held for the client's own question for `failure_ttl`:
     a target that failed, a loop, or a chain past the bound. The hold is in a table of its own, not
     in the cache, keyed by the part of the route that gave the alias, the question, and the client
     subnet option that a walk from the root sends for the client. It records the trust epoch of
     every route of the policy, the cache generation and the count of flushes when it was written.
     A move of any epoch, any flush, and a move of the generation each drop it. A Bogus hold gives
     the joined data to a client with CD. The table holds 4,096 entries at most, and a full table
     first drops every hold that no longer stands. A chase out
     of a stub that validates holds its failure the same way. A failure that this server caused, a
     spent deadline or a spent budget, is not held.
  5. One client question that `DnsService::ask_elsewhere` sends to the ordinary list or a
     `[[forward]]` that validates has one deadline and one work budget across all its crossings:
     the deadline of its first resolution, 24 chain questions, and one crypto budget (`Spend`). A
     chase out of a zone of this server or out of a stub has none, and each of its routes resolves
     as before. The first half resolves as any question does, and spends from the budget.
     Only the chase makes a later half, as it follows the alias: a refresh of the first half
     behind a stale answer is still the first half. Each later half gets the rest: the deadline
     bounds its resolution, as an upper bound of its own clock, and its chase and its walk from
     the root spend the same count and budget. A walk keeps its own bound of queries besides. Root
     priming is the exception: one priming serves every question, from one flight, so it keeps
     its own budget, and a cold root can spend past the share once per priming. A half that joins
     the flight of another question spends nothing and waits until the deadline at most. A stale
     answer that races a refresh spends from it too. This amends ADR-044: its 24 questions are now for one client question, not for one
     chase.
  6. A later half that fails because of what is left of the budget, its deadline, or a count or
     crypto budget that an earlier half reduced, fails for this question alone: SERVFAIL, costly,
     no failure entry, no hold, and no hold-off of the prefix. A later half on a whole budget that
     runs it out fails the name, as any question does. A client that waited on such a half waits
     for its leader to leave, and asks again on its own budget, once.
  7. Nothing changes where the route that gave the alias validates nothing. A server with
     validation off, and a forward with `dnssec = "insecure"`, answer as before, and so do the
     chases out of a zone and out of a stub that does not validate. ADR-042 stands.
- **Why not cut every chain of the ordinary route at a name of a forward, answered or not:** the
  cache reads a chain within one part, so the alias question asks the ordinary route again on
  every client question, and it reverses the answer that ADR-178 kept for a whole chain. It is an
  open line, with a read of a cached chain that stops at a name of another route.
- **Why not chase with validation off too:** ADR-042 promises the behavior of phase 06 there, and
  a client with validation off still asks the target itself.
- **Why not one budget for each crossing:** eight crossings then give nine deadlines, nine times 24
  chain questions and nine crypto budgets for one client question.
- **Why not hold the failure in the cache:** a failure entry is keyed by one part, so it cannot
  name the epochs of the other routes it rests on.
- **Consequences:**
  - The alias question is not cached, so each client question asks the ordinary route once. The
    flight merges clients that ask at the same moment. The target comes from its own part.
  - A later half that leads a flight with little budget left can still fail for a waiter, and the
    waiter asks again. The second try can fail as well under a load that keeps budgets short.
  - The walk from the root still follows an alias into the suffix of a forward through the public
    tree. That is an open line.

## ADR-198: A move of a serial writes its journal before its witness row, with its zone stopped throughout (amends ADR-194 for `SerialMove` alone)

Decided 2026-10-30 by the maintainer, with task 8 of `12-zone-replication/01-serial-witness.md`.
Findings R-W8-001 and R-W8A-001 of the review of that task.

- **Context:**
  - ADR-194 gives every writer one order: the row of the witness takes the new serial and syncs,
    then the writer commits its source, then it publishes. A crash between the row and the source
    leaves a row ahead of the source, and the next start moves the zone once more.
  - A `SerialMove` writes up to three change transactions, from C through middle steps to N, in
    one write. With the row at N first, a crash before the append, or one that keeps only a prefix
    of the frames, leaves the zone at C or at a middle step, judged against the row at N.
  - Review found two cases where that judgment stops the zone at the bound, whose only way out is
    `tadoru zone witness reset`, which gives up the history. Two steps where C is 2^31 + 1000 and
    the row holds F = W = 1000: C on the disk is past the bound from F and not behind N. Three
    steps, which need N = F + 2^31 - 1, the end of the arc: C = N + 1 and each prefix lie where no
    move past N has room.
- **Decision:**
  1. A `SerialMove` appends its whole group of transactions to the journal and syncs it before it
     writes the row of the witness. Then it writes the row and syncs, and then it publishes. Every
     other writer keeps the order of ADR-194.
  2. The zone stays stopped, with the reason of its wait, from before the move until its publish.
     No answer, no transfer and no checkpoint reads the zone while its journal is ahead of its row.
  3. A crash before the row leaves the source ahead of the row. The next start replays what the
     disk holds, and judges it against the row as it was before the move, before it serves: the
     serve gate writes the row of a zone ahead of its row before its publish, and moves again a
     zone that is behind it. A failed write of the row after the append stops the zone until the
     process ends, with its head unsettled, and the next start does the same.
- **Why it is safe:**
  - Nothing serves a serial of the move before a row covers it. During the move the zone is
    stopped. After a crash, the start judges the replayed zone before its publish, and writes the
    row first where the zone is ahead.
  - Against the row before the move, each state that a crash leaves is a move past the row or a
    serial ahead of it inside the bound, never a stop at the bound. C itself is the candidate that
    the gate judged `MovePast`. The whole group is N, ahead of W inside the bound. A middle step of
    two steps, C + 2^31 - 1, is behind N, so it lies behind W, or between W and N. Of three steps,
    which need W = F, the first middle step N + 2^31 is F - 1, behind W, and the second, N - 1, is
    ahead of W inside the bound.
  - A row is written only for a serial that the disk holds, so the row never names a serial that
    no source holds, and a crash costs no extra serial: one more move at most, from a middle step.
- **Rejected:**
  - The order of ADR-194 for a move, with the docs saying that the two cases stop at the bound.
    The way out is a reset, which costs the history of the apex for a crash.
  - A durable intent of the move, so the next start resumes the same move. It is a record of its
    own, with its own crash points, for what the order alone gives.
- **Consequences:**
  - The crash table of `01-serial-witness.md` gains the rows of a move, and "How a serial moves"
    states this order.
  - A move whose append fails leaves the row as it was. A move whose row fails after its append
    leaves a source ahead of its row, which the next start covers before it serves.

## ADR-199: An adoption is named by the revision it takes, so the next start judges a refused one again (amends the derived names of `03-config-store-and-api/04-command-write-path.md` for `Adopt`)

Decided 2026-10-31 by the maintainer, with the task of `10-web-console/01-console-listener.md` that
the maintainer found that day. Findings AP-01 to AP-05 of the plan pass.

- **Context:**
  - A start with no running revision adopts the files of the config root. The command was named by
    a hash of the files alone, and the ledger replays the answer of a name it holds.
  - Many refusals of an adoption come from outside the files: a build without the console, a port
    in use, a certificate file that is not there yet, an address the machine does not hold, an
    empty trust store, a full disk. A start that stops part way leaves a row that the recovery
    writes off too.
  - So a start of a build without the console refused `console_listen`, and every later start of
    a build with it answered "already refused" with the old reason. Only an edit of a byte of a
    file got out of it.
- **Decision:**
  1. `adopt` takes the lock of the applier, then tests the pointer, reads the next revision, and
     names the command by a hash of that number and the files. A refused or interrupted attempt
     spends its number, so the next start gets a name of its own and judges the files again.
  2. No repeat is a success. A row that holds the name of an adoption can only be one that somebody
     wrote by hand, and its answer is returned as an error.
  3. Every refused start stays in the history as a failed revision with its reason. Nothing prunes
     these rows now. A prune follows if the list grows.
  4. A start with no pointer, whose directories of revisions each have a row that never activated,
     and whose ledger never ran a revision, is a first start that stopped part way, not a lost
     pointer. It lets the recovery settle those rows: a staged one is finished, and after a row
     written off, the start adopts the files as the next revision. Any other directory without a
     pointer is still refused.
- **Why it is safe:**
  - The replay of a name protects a caller that retries a change: the change does not land twice,
    and a refusal is not reported as a success. An adoption has no such caller. It runs once at a
    start, after the recovery, and only while no revision runs.
  - It is once-only because of the test of the pointer, which runs under the lock with the read of
    the number. The start owns the state root before it adopts, so no other process records a
    revision between the read and the record.
  - Adoptions are local to a node, and a refused one has no generation to replicate (ADR-005).
- **Consequences:**
  - The first revision that runs can be 2 or later. Nothing in the server takes revision 1 as the
    first one.
  - A server that a supervisor restarts in a loop adds one failed row per start.
  - The names that the watcher, the command line and an API write with no key derive from a
    change keep their rule. A refusal from the machine sticks there too, and a later task of the
    same feature file decides it.

## ADR-200: A refused change whose name is derived is judged again when its submitter asks, as a new attempt of that name (amends ADR-025 point 6, ADR-087 point 3 and ADR-099 for a request with no key, and the last consequence of ADR-199)

Decided 2026-10-31 by the maintainer, with the tasks of `10-web-console/01-console-listener.md`
that follow ADR-199. Findings DI-01 to DI-09 of the plan pass.

- **Context:**
  - The watcher names a command by the change and the running revision, and a request with no key
    by the change and the running revision or the tags of its `If-Match`. The ledger answers a
    name that it holds with the first answer.
  - A refusal can come from outside the change: a port in use, a certificate file not there yet, an
    address the machine does not hold, an empty trust store, a full disk, a build without the
    console, a stop of the server between the record and the stage. The same change then answered
    "already refused" with the old reason until the file or the revision moved.
  - `tadoru config apply` against a running server sends no key, so it met this too.
  - A name that moves with the refusals of the whole ledger was rejected: it gave a change that
    landed a new name after a refusal of another change, so a lost answer of a rollback applied
    twice, and the dry run and the save could name one change apart.
- **Decision:**
  1. Names do not change. A submitter says what a refused newest attempt of its name means: the
     refusal is the answer (every submitter, as before), a new attempt is judged, or a new attempt
     is judged while fewer than a number of attempts were refused.
  2. A row that landed answers with its first answer, and a row that has not settled is joined,
     whatever the submitter asks. The lookup runs under the lock of the applier, so a request that
     waited behind an attempt sees how it settled: behind one that landed it gets that answer, and
     behind one that was refused, a request with no key is judged again as an attempt of its own.
  3. A new attempt is recorded as `<name>#<revision>`, with the revision that it takes. The lookup
     of the newest attempt and the write of the new one are one `BEGIN IMMEDIATE` transaction,
     under the lock of the applier. The newest attempt is the row of the name or of an attempt of
     it with the highest revision, and every repeat, the dry run included, reads it.
  4. A request with no key asks for a new attempt. So does the reconcile at a start, while the
     name was refused fewer than five times, by any pass. The passes of the watcher after it take
     the refusal as the answer.
  6. `#` is kept for the names of attempts: the ledger refuses to record a chosen name that holds
     one. A repeat reads the names and states of the attempts of a name, and only the newest row in
     full.
  5. A request with a key keeps exact replay, a refusal included.
- **Why it is safe:**
  - A refusal applied nothing, so judging it again cannot apply a change twice, and a success is
    never judged again.
  - A retry that waits behind an attempt gets the answer of that attempt once it landed. A retry
    with no key behind one that was refused is judged again, which is the point.
  - A retry with no key after its change landed applies twice only where no `If-Match` names the
    revision it was written against: without one, its name holds the revision that runs, which the
    change moved. That was so before this decision, and a key is the way to make it exact.
  - The server never sends a request again by itself. Each new row comes from one send of a client,
    or one start, and five refusals at most for an edit at the starts.
  - Each name is unique and fixed once recorded (ADR-005). An attempt is local to its node, as the
    command it repeats.
- **Consequences:**
  - Each resend of a refused change with no key adds one failed row. An edit that stays refused adds
    one at each start, until it was refused five times. Nothing prunes them.
  - A machine fixed while the server runs needs a restart, an edit of the file, or
    `tadoru config apply`, for an edit of the config root.
  - The history shows each attempt as a row of its own, and its command carries `#<revision>`.
  - A request with no key whose answer was lost, sent again after its revision moved, has a new
    name, as before. A key makes that exact, and a later task gives `tadoru config rollback` one.

## ADR-300: A zone whose serial move waits on an owed result takes its head back from the replay of a later generation, where everything agrees (amends ADR-095 Decision 6 for that case alone)

Decided 2026-10-30 by the maintainer, with task 9 of `12-zone-replication/01-serial-witness.md`.
Finding R-W82-001 of the short check of task 8, and W9-005 of the plan pass of task 9.

- **Context:**
  - ADR-095 Decision 6 gives the head of a zone back, once the try of an owed result settles it,
    only where the live revision is the revision of the row. Otherwise the try writes the ledger
    alone, and the head stays `Unsettled`. A zone with an unsettled head takes no write of its
    journal until the next start.
  - A `SerialMove` is a writer of the journal (ADR-194 Decision 8, ADR-198). A zone that waits for
    its move holds no other way to serve. Where a generation ran while it owed a result, the move
    meets the unsettled head once the result settles, and stops the zone until a restart, though
    nothing is in doubt any more.
  - The generation that ran read the journal of the zone to its end under the lock of the applier,
    and published the zone at that place. The barrier of the owed result held every writer of the
    journal since (ADR-095 Decision 6).
- **Decision:**
  1. Each generation keeps, in the wait of each zone that waits for its move and whose head stays
     `Unsettled`, the head that its replay gave the zone: the place, the history, the revision and
     the base of the header. A change of the kind of the wait keeps it, as `Move` to `Owed`, and
     the next generation replaces it.
  2. Once a try settles an owed result as done, and the head stays `Unsettled` by the rule of
     Decision 6, the head comes back from that evidence where everything agrees: the wait names
     the command of the result, or waits for its move with no command; the head is still
     `Unsettled` at the place that the result names; and the evidence names that place, in the
     same journal, with the same history, under the revision that runs. Then the move rebuilds
     its candidate and judges it again, in the same process.
  3. Anything else keeps the rule of Decision 6: the head stays, and the move stops the zone until
     a start. A zone that waits for no move keeps the rule as it is.
- **Why it is safe:** the generation's own reading is the evidence that the zone it serves holds the
  journal up to that place with that history, and the barrier kept every writer away since. A
  writer that came between would have moved the head or the journal, and the evidence would not
  agree.
- **Rejected:**
  - The same rule for every zone that owes a result. It changes what the update path does after a
    generation, and a test of phase 09 holds that path to Decision 6. The finding needs the move
    alone.
  - Keeping the stop until a restart. The zone answers SERVFAIL with nothing in doubt.
- **Consequences:**
  - `Wait::replayed` holds the evidence, `ConfigManager::note_replayed_heads` keeps it at the end of
    `settle_generation`, and `ConfigManager::reconcile_waiting_head` gives the head back in the try
    of the result.
  - The test `an_owed_result_holds_the_move_until_it_settles` asserts the move where a generation
    came between, and a test holds a replay whose history differs to the stop.

## ADR-303: The transfer of a zone is refused to a client that any hosted zone below it refuses, and the covers of ADR-190 is `IpNet::union_covers` (amends ADR-190 point 3 and its consequences, and supersedes the child check of ADR-195 point 9)

Decided 2026-10-30 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, and listed for the maintainer's review. Findings AZ-001 and AZ-010 of the Codex pass on the
plan of the zone tasks of `12-zone-replication/02-axfr.md`, and R-AZA-003 of the review of those
tasks.

- **Context:**
  - ADR-190 point 3 refuses a transfer to a client outside the `query_from` of a child zone. A
    child is an operator's zone, turned on, whose apex is a cut of the zone.
  - A transfer carries every record of the zone, its glue and its records below a hosted zone
    included (RFC 5936 section 3). The query path answers each name from the deepest zone that
    holds it, under the `query_from` of that zone.
  - So two shapes still hand a client records that the query path hides from it:
    - The zone cuts at `lab.example.com`, which this server does not hold, and holds
      `x.lab.example.com` with a narrow `query_from`. The glue of the zone at
      `ns.x.lab.example.com` goes out in its transfer.
    - The zone holds records below `lab.example.com` with no cut, and this server holds
      `lab.example.com`. The query path answers those names from `lab.example.com`, and the
      transfer of the zone sends them.
  - A transfer that leaves those records out is not a conforming answer, and it sends two contents
    under one serial.
  - ADR-190 lists `IpNet::covers` among its consequences. `IpNet::union_covers(outer, inner)`
    already answers that question, and `config` and `pipeline` call it (`03-aname.md`).
- **Decision:**
  1. A client can transfer a zone only where its address is also inside the `query_from` of each
     descendant of the zone. A descendant is an operator's zone of this server, turned on, whose
     apex is strictly below the apex of the zone, at a cut or not, and at any depth. A stopped
     descendant counts, because its `query_from` still guards its names. A zone turned off and a
     zone that this build serves itself do not count.
  2. `zone::Zones::descendants(zone)` gives them, in the order of the set. It replaces the
     `children_at_cuts` of ADR-190.
  3. The refusal, its code and its text, and the warning of the check of a revision, read
     "descendant" where ADR-190 reads "child". ADR-195 reads the rule the same way for IXFR.
  4. The "covers whole" of the warnings is `dns_proto::IpNet::union_covers`. No method is added.
  5. This supersedes the child check of ADR-195 point 9 for every answer to an IXFR. A client that a
     descendant refuses is refused, with code 18 and the text of the descendant, before the answer
     to its IXFR is chosen, over TCP and over UDP. The check of the NS and DS owners of the
     differences stays as a second guard. Under point 1 it never fires, because a hosted zone at
     such an owner is a descendant that refused the client already. It answers the whole zone with
     the reason `child`, so that a later change of point 1 cannot open those owners without a word.
- **Rejected:**
  - The rule of ADR-190 as written. It leaks the two shapes above.
  - A transfer that leaves out the records of a descendant. That is a second content under one
    serial, and a secondary then holds a zone with holes.
  - `IpNet::covers` as a wrapper of `union_covers`. That is two names for one question
    (`06-rust-style.md`).
- **Consequences:**
  - A parent with a hosted zone below it, at a cut or not, transfers only to clients that every
    such zone allows. An operator who opens the parent and keeps the zone below it narrow gets the
    refusal and the warning, and no records.
  - The work is a walk of at most 200 zones per decision, not of the cuts.
  - `03-ixfr.md` reads the descendants where it read the children, and its tests of a refused client
    cover a descendant at a cut, below a cut and with no cut. The reason `child` stays in its list,
    marked as one that no client reaches while point 1 stands.

## ADR-304: A rollback counts from the row of the apex that it puts back, and a thaw whose row lies behind its head takes the serial after the head (amends ADR-194 Decision 7)

Decided 2026-10-31 with task 10 of `12-zone-replication/01-serial-witness.md`: the maintainer takes
the recommended option of each decision of the plan, and the plan pass of Codex (W10-001,
W10-002), the review of Codex and Athena (R-W10-001, R-W10-003, R-W10A-001) and the short check
of Codex (R-W102-001, R-W102-003) shaped it.

- **Context:**
  - ADR-194 Decision 7 says that a rollback counts from the row, and that its four cases that kept
    a serial become stops. One of the four is a zone whose apex changed under its id since the
    revision put back.
  - Since task 9, the serve gate of a generation judges each zone that a rollback brings back
    against the row of its apex. The row of the apex put back records every serial that this apex
    served, under any id. The serials that the running revision serves under the other apex
    belong to that apex, and its secondaries no longer get an answer from this zone.
  - The serials that phase 09 counts for a rollback are those of one zone id. Another zone id can
    serve the apex put back now, with an update ahead of the row before the journal writers count
    from the row (task 11). Codex found that case (W10-001).
  - Decision 7 also says that a thaw that cannot reach past W in one step from the head H takes W
    plus 1. Where W lies behind H, W plus 1 can lie behind H too, and no serial of that rule is one
    step ahead of H (W10-002).
- **Decision:**
  1. A rollback, with the witness held, counts from the row of the apex X that it puts back and
     from every serial that X serves now: each zone of the live snapshot at X, the files of each
     zone of the running revision whose `zone.toml` names X, and the marked journal head of each,
     whatever their ids. A zone whose apex changed is no stop: the serials of the other apex do
     not count, and the rollback counts from the row of X. The other cases that kept a serial
     stop the zone, as Decision 7 says: no served serial ahead of the others, a next serial not
     ahead of each, and a text that cannot take the serial.
  2. Where the row of X is ahead of every such serial, or equal, the rollback keeps the serial
     that it puts back, and the serve gate of the generation moves it past the row, once. The
     gate knows whether the zone serves its files, its journal or a freeze.
  3. A thaw takes the first of the serial that the judgment gives, W plus 1, and H plus 1 that
     lies ahead of H, ahead of W and inside the bound from F (`Witnessed::thaw_to`). H plus 1
     serves a row behind H. Where W plus 1 passes the bound, no serial has room, and the thaw is
     refused with `tadoru zone witness reset`. Where serials have room and none lies one step
     ahead of H, the thaw is refused, and its refusal names no command. A cut or a remake does not
     drop a standing freeze, and a reset keeps W, so none of them is a way out. Task 13 of
     `01-serial-witness.md` owns the way out of that case (R-W10-003, R-W102-003).
- **Why it is safe:** the row of X holds every serial that X served since its first serial, once
  every writer of a journal writes the row before its append (task 11). A serial that X serves now
  under another id joins it, so such a serial counts before task 11 too. One serial stays out until
  task 11: an update of a zone that was deleted since, of any id, which no row and no zone holds
  (R-W10-001, R-W10A-001). No running server meets it before then, because the binary opens the
  witness with task 13, after task 11. A thaw writes only a serial that is one step ahead of its
  head and ahead of its row inside the bound, so its frame replays and the witness holds both
  rules.
- **Rejected:**
  - A stop for a zone whose apex changed. A restart lifts it, and the start then judges the zone
    against the row of X alone, the same result later and with a time of SERVFAIL.
  - The serials of one zone id alone (W10-001). Another id at the same apex can hold a serial
    ahead of the row.
  - W plus 1 alone for a thaw. It leaves a row behind the head with no serial.
  - The head of the journal that the zone put back kept after its delete (R-W102-001). The journal
    proves the id of the zone and not which zone of that id wrote it. Where that id served another
    apex since, its head belongs to that apex, and a rollback could reuse a serial or move too far.
    The row of task 11 holds that serial by apex instead.
- **Consequences:**
  - The case B of `08-zone-defaults.md` closes with task 11, where the witness is held. A command
    of the command line with the server stopped holds none, and keeps the rule of phase 09; the
    next start judges each zone against the row.
  - The table "Where a move cannot be made" of `01-serial-witness.md` names three cases of a
    rollback, not four.

## ADR-305: A TLS session of DoT and DoH ends 12 hours after the full handshake that began its chain, a flood of full handshakes cannot push out a resumed one, and a ticket key of DoQ and DoH3 opens for 12 hours (amends ADR-175 points 3, 4, 5 and 7)

Decided 2026-10-30, with the tasks of `08-encrypted-transports/01-dot.md` that bound a chain of
TLS 1.3 resumptions. The maintainer chose a bound in time of 12 hours. The lane folded in the plan
pass of Codex (TS-001 to TS-010).

- **Context:**
  - ADR-175 ends each TLS 1.3 ticket 12 hours after the handshake that issued it. A resumption
    issues a new ticket, so a client that resumes inside every 12 hours never makes a full
    handshake again. Each resumption runs a new key exchange, which RFC 9325 section 3.4 asks
    for. RFC 8446 section 4.6.1 asks for a limit on such a chain as a whole.
  - rustls calls a store of sessions with a key and a value alone. It can take a ticket and then
    refuse it, for its server name, its cipher suite or its binder, and go on to a full
    handshake. So the take alone does not say that a ticket resumed.
  - tokio-rustls has a callback, `StartHandshake::into_stream_with`. It runs after rustls handled
    the ClientHello and chose its ticket, so it cannot refuse one. After a HelloRetryRequest it
    runs before the second ClientHello, where rustls chooses.
- **Decision:**
  1. Every session ends 12 hours after the full handshake that began its chain, and never after.
     The chain ages by the later of the wall clock and the monotonic clock, so a sleep of the
     machine, which the monotonic clock of Linux does not count, still ends it, and a wall clock
     set back does not keep it alive. A TLS 1.2 session is its own chain, so its rule of ADR-175 stays. A TLS 1.3 ticket that a
     resumption stores carries the chain of the ticket it resumed. So every client makes a full
     handshake at least once in 12 hours. This is a limit in time, chosen in place of a count of
     resumptions. 7 days is the longest life RFC 8446 allows one ticket, not a limit of a chain.
  2. Each handshake reaches the store through a view of its own, `sessions::Handshake`.
     `tls::Config::handshake` copies the rustls configuration for the handshake with the view as
     its store. The template keeps no session, so no handshake skips the view.
  3. The view stores a ticket in the earliest chain of the tickets it took, or in a new chain
     where it took none. That can only end the ticket sooner than its true chain.
  4. The callback writes a marker of the handshake into every session it stores, through
     `set_resumption_data`. Once the handshake has finished, the view reads the kind of the
     handshake and `received_resumption_data`, the marker of the ticket that rustls resumed. A
     resumption moves the new ticket into the chain of that ticket. A full handshake moves it
     into a chain that begins at its put. A handshake that fails leaves its ticket in the chain
     of point 3.
  5. The store drops the entry that ends first, in place of the oldest (ADR-175 point 4). For an
     entry of a new chain the two are the same.
  6. The store has two parts. A session is new when a full handshake stored it, and resumed once
     a client resumed from it: the ticket that a TLS 1.3 resumption stores, by the step of
     point 4, and a TLS 1.2 session when that step sees its resumption, not when rustls only
     read it. A full store drops the new session that ends first while 3072 or fewer of its 4096
     are resumed, and the resumed one that ends first while more are. So new sessions use every
     place that resumed ones leave, and a cold store holds 4096 new ones, but a flood of full
     handshakes pushes out new sessions alone. `dns_tls_sessions_evicted_total` gains a
     `reason` label, `capacity_new` or `capacity_resumed`.
  7. One address holds 32 sessions at most. It is the client a PROXY header named on DoT, the
     sender of the header on DoH, or the peer of the socket, and the view of the handshake
     carries it. A new session of an address that holds 32 pushes out the new session of that
     address that ends first, counted as `address`. Where the address holds 32 resumed sessions
     alone, as behind a NAT of many phones, it pushes out the resumed one of that address that
     ends first, counted as `address_resumed`. So the clients of one address compete among
     themselves, no other address loses a session through this limit, and no put is refused. A
     TLS 1.2 session that a client resumes from another address moves to that address, by the
     same rule, under the one lock, so the session counts where its client is.
  8. One prefix, a `/24` of IPv4 or a `/56` of IPv6, holds 256 sessions at most by the rule of
     point 7, counted as `prefix` and `prefix_resumed`. These are the prefixes and the eight times
     of the rate limits of `pipeline::rate`, so an operator learns one rule. Both limits choose
     what goes before anything goes, and an entry of the address that goes makes room in the
     prefix too. A list of an address or a prefix gives its room back as it empties.
  9. DoQ and DoH3 keep tickets that hold their own secret, so rustls still refuses early data on
     them, but their keys come from `server::tickets::Tickets`. It keeps generations, each one
     ring ticketer of rustls, so rustls still seals and opens. A generation seals for 6 hours
     after it was made and opens until 12 hours after it was made, by the later of the wall
     clock and the monotonic clock, and each call drops the generations that ended. DoQ and DoH3
     of one certificate share one ticketer, so at most two generations live for both, so up to
     four AEAD keys, and a jump of the wall clock that would leave three drops the oldest. A
     ticketer starts with no key, and its first seal makes one, so a key that ring cannot draw
     costs the tickets of that moment and not the configuration of the certificate. The ticket
     says 12 hours, as the ring ticketer said.
  10. The first key of a ticketer starts a task that drops the ended generations once a minute,
      from the runtime that seals it, so a quiet endpoint keeps no ended key for more than a
      minute, and a ticketer that the binary built outside the runtime gets its task too. A key
      that ring cannot make leaves rustls with no ticket to send, and
      `dns_quic_ticket_key_failures_total` counts it, with a warning at most once an hour.
- **Why not a time inside the session data:** the store would have to read the private format
  of rustls to find it, as ADR-175 says of a ticketer of our own.
- **Why not a ticketer of our own for DoQ and DoH3 (ADR-175):** both reasons of ADR-175 hold
  for DoT and DoH alone. DoQ and DoH3 speak TLS 1.3 alone, and `Tickets` writes no encryption;
  it only decides which ring ticketer seals and which ones open.
- **Why not a time inside each ticket:** it bounds the ticket and not the key, which stays in
  memory, and it needs a format of our own inside the seal.
- **Why not a session store for DoQ and DoH3:** rustls takes early data from a store, so the
  second guard against 0-RTT would go.
- **Why not a fixed part for new sessions:** after a start, a new certificate or a quiet night,
  no session is resumed, and a fixed part of 1024 would leave three quarters of the store empty
  while new clients push each other out.
- **Why not end the connection in the callback:** the callback comes after rustls chose the
  ticket. A client would see a failed connection rather than a full handshake.
- **Consequences:**
  - A client that is always active makes two full handshakes a day, about 0.3 ms of CPU each.
  - A ticket that another handshake takes before the first one finished keeps the chain of
    point 3, which ends it sooner.
  - The rules depend on two more habits of rustls: it calls the store of the configuration of
    the handshake, and it hands back the data of the session it resumed. Tests fail if a later
    rustls changes either.
  - A client that resumed once is safe from a flood of new clients. One that has not resumed
    yet is not, and pays one full handshake more after a flood.
  - Many addresses that each make a full handshake and a resumption still fill the resumed part,
    at two handshakes an entry, as ADR-175 says of a flood. It takes 12 prefixes, and a holder
    of a large IPv6 network has them.
  - Behind a load balancer that relays TLS without a PROXY header, every client is the address
    of the load balancer, and all of them share 32 sessions.
  - Memory: a full store holds about 6 MB at worst, 512 octets a session with an address and a
    prefix of its own, whose lists once held 32 and 256 sessions, and about 3 MB for sessions of
    200 octets (`docs/99-reference/benchmarks.md`). DoT and DoH hold about 12 MB at worst
    together. This amends the bound of ADR-175, which estimated about 3 MB per configuration at
    worst: the maintainer accepted the measured figure. The lists of an address and a prefix give
    their room back as they empty, or the same worst case held 14 MB a store.
  - An ended key of DoQ or DoH3 stays in memory for a minute at most. ring does not promise to
    wipe a key it drops, so nothing here promises it.
  - A chain of TLS 1.3 resumptions of DoQ and DoH3 still has no bound as a whole. A task of
    `03-doq.md` takes it.


## ADR-306: The counts of a zone transfer sit in a table of 4,096 tagged keys that fails closed, the budget of retained memory reserves each version that a transfer holds, and the octets of an hour stop a stream that would pass them (amends ADR-190 point 8)

Decided 2026-10-31 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, and listed for the maintainer's review. Findings AP-002, AP-003 and AP-004 of the Codex
plan pass on the pipeline tasks of `12-zone-replication/02-axfr.md`, and the review findings
R-AP-001, R-AP-002, R-APA-002 and R-APA-003 of the code.

- **Context:**
  - ADR-190 point 8 gives a transfer limits of its own: starts a minute for an address and for a
    prefix, places at once, octets an hour, and 2 versions and 256 MiB of retained memory. A
    refusal counts as a start.
  - Each count needs a key per address and per prefix. Every transfer query on plain TCP counts,
    a stranger's too, so the keys need a bound. A table with a bound has to say what happens when
    it is full, and an address equal to the first address of its prefix must not share a key with
    that prefix (AP-002).
  - ADR-190 bounds the memory of the versions held "after the live set moved on". A check at
    admission that charges only those versions lets a live version that a transfer holds turn
    retained at the next reload, with no check at all, so the sum passes the bound (AP-003).
  - A check of the octets at admission alone lets a client one octet under its limit start a whole
    transfer past it (AP-004).
- **Decision:**
  1. The counts sit in one table in `DnsService`, keyed by `Address(IpAddr)` and by
     `Prefix(IpAddr)`, at most 4,096 keys. A full table first drops each count that holds no
     place, whose minute is over, and whose hour holds no octets. A prefix holds no octets, so it
     stays while a count of an address under it stays: a client that the table counts never loses
     half of its count (R-APA-002).
  2. A start that a full table cannot record is not recorded. It records the address and the
     prefix together or not at all, so a start refused for want of room never counts against the
     client once there is room (R-AP-001). A query that reaches the limits for a client with no
     count gets SERVFAIL, as at any limit, with the outcome `busy` and the limit `keys`. A FORMERR
     or a refusal decided before the limits still wins, so a stranger never sees it.
  3. The budget of 256 MiB reserves the `Zone::footprint` of each version that a transfer holds,
     live or not, from its first holder to its last. The sum changes only at an admission, which
     checks it, and at a drop, so it holds at every moment, across any reload. The count of
     versions keeps the bound of ADR-190, at most 2 of one zone held after the live set moved on.
     Each held version is retained once the set moves past it, so the count takes each version of
     the zone that a transfer holds once, this one included, at most 2. A live version that a
     transfer holds has its turn reserved that way, and one that no transfer holds takes no room
     (R-AP-002).
  4. The octets of an hour are a bound. A transfer starts only where what is left of the hour
     holds one message of 65,535 octets, the largest that the length of a TCP message carries. So
     a transfer that runs alone for its address gives its first message, and a client with less
     left gets the SERVFAIL of the limit `octets` at once (R-APA-003). Each message is charged
     before the stream gives it, under the lock of the table, so two transfers of one address
     share the count. A message that does not fit ends the stream, which the transport then ends
     with SERVFAIL, the reason of the cut `octets`. The terminator is not charged, so every stream
     can end.
- **Why not a table with no bound:** a stranger on many addresses then grows it without end.
- **Why not drop a busy count to make room:** a count that holds a place, or octets in its hour,
  is what keeps those limits exact. Dropping it lets a client pass them.
- **Why not a shared count for the keys that do not fit, as the rate table has:** under a flood it
  denies a real secondary just as well, with more code.
- **Why not charge only the versions that are retained, and check them at a reload:** a reload of
  zones cannot be refused, so the check could only cut running transfers, a new way to end one.
- **Why not reserve the octets of a whole stream at admission:** its length is known only once
  `Pack` has written every message.
- **Consequences:**
  - A flood of 4,096 addresses that finish a TCP handshake within one minute can fill the table,
    and an allowed client with no count then gets SERVFAIL until the minute ends.
  - Two large live zones held at once can fill the budget, although the live set holds both. A zone
    whose footprint alone passes 256 MiB never transfers. The largest zone of `MAX_RECORDS`
    measured 96 MB (`docs/99-reference/benchmarks.md`).
  - A transfer can end part way with the reason `octets`. The secondary keeps its copy and asks
    again after its retry time. A client with less than 65,535 octets left of its hour starts no
    transfer until the hour ends.

## ADR-307: Each node keeps the time that each record of a zone last changed in `record_times.sqlite`, a store of its own that the applier writes and that never holds a guess (adds to ADR-022, ADR-095, ADR-099 and ADR-156)

Decided 2026-11-01 by the maintainer, from the plan of the task "The time a record last changed"
of `09-authoritative-zones/07-zone-types.md` and the Codex plan pass on it (RM-P01 to RM-P08). The
maintainer chose a store of its own over times kept in memory alone. The maintainer also chose the
meaning of a change, a missing field where the time is not known, the time in
`tadoru zone records`, and the time of aging in the API. The review of the first text (RM-A01 to
RM-A05, RM-B01 to RM-B12) set the commit points, the point of the times, the repair and the checks
of the store. The maintainer kept the strong tag over the records alone, with the exception of
Decision 12. The check of the fixes (RM-C01 to RM-C03) closed rule 0 of the repair, the move of a
damaged store, and the view after a failed write.

- **Context:**
  - The records table of the console shows, for each record, when it last changed. The route
    `GET /api/zones/{id}/records` gives the line of each record and its `off` flag, and no time.
  - Each frame of a journal has a time, and its lists of removed and added records give the change
    of each record. A checkpoint folds the frames into `records.zone`. For a zone with no update
    policy it runs five minutes after the last change. For any zone it runs past 1,000 frames or
    4 MiB. The prune of ADR-151 then drops the frames that no kept revision needs. So the journal
    keeps the time of a change only while a kept revision needs its frame.
  - The store keeps ten generations for the whole configuration, and a change of any setting
    counts. A diff of the kept generations reaches back ten changes of the configuration, not ten
    changes of the zone.
  - The `;refreshed=` mark of ADR-156 is the time of aging. A refresh moves it with no change of
    the record, and a record that the API adds has none.
  - The records version of ADR-095 Decision 7 is a digest. It says whether two reads saw the same
    records, across a restart, a rollback and a restore. It cannot say where in the journal a read
    stopped (RM-P01).
  - A generation record holds no time. The command row in `control.sqlite` holds `received_at`,
    written when the command arrives, before its generation is staged. Its `finished_at` is written
    after the pointer moves, by the applier or by the recovery of a start, so after a crash it is
    the time of the recovery (RM-B01).
- **Decision:**
  1. **What a change is.** A record is its identity: the owner in any case, the type, and the
     canonical data of RFC 4034 section 6.2, or the bytes for a type that does not read by its
     layout (RFC 3597). A zone holds each identity once (`ZoneError::Duplicate`). The time of a
     record moves where it is added, where its lifetime changes, and where it is turned off or on.
     A change of the data is a removal and an add. A change of the case of a name alone keeps the
     identity, the lifetime and the off flag, so it does not move the time (RM-B05). A refresh of
     aging that changes nothing else does not move it. A change of the SOA moves the time of the
     SOA alone.
  2. **Whose time it is.** Whole seconds since 1970, from 1 to the last second of the range of
     `Refreshed`. A change with a time outside that range writes no time, and its record shows none
     (RM-B09).
     - For a frame, the time that its writer stamped in the frame. Today the writer is the command
       applier of this node. A frame that a cluster carries keeps the time of its writer (RM-A04).
     - For a generation, `received_at` of its command on this node: written before the pointer
       moves, so a crash does not change it (RM-B01). A hand edit therefore has the time at which
       the server took the edit. With the server stopped, it is the time of the start that took it.
     - Two nodes do not promise one time.
  3. **The store.** `record_times.sqlite` in the state root, owned by the `state` crate. It is
     derived state. No node promises the rows of another, the store is not secret, and the archive
     does not carry it.
     - A row: the zone, the digest of the identity, the lifetime, the off flag and the time, keyed by
       the zone and the digest. The digest is `blake3` over a fixed encoding: a tag with the version
       of the encoding, then each part with its length (RM-B10). The schema version of the store
       names the version of the encoding, so a new encoding is a new schema.
     - The point of the times of a zone: the records version of ADR-095 Decision 7, the revision and
       the identity of its record (ADR-099), a digest of the files of the zone in that revision, the
       journal id, and the sequence of the head. The rows of the zone are its records at that point.
  4. **The commit points and their order (RM-A02).** A change commits at the marker that already
     decides it: for a frame, the append of the frame as the start reads and settles it (ADR-095);
     for a generation, the rename of `generations/current`. Then, under the lock of the applier, the
     applier writes the store, then it publishes the view. A crash before the write leaves the point
     behind its head, and the repair of point 7 mends it. A frame that the start does not settle
     leaves a point that is not on the path to the head, and the repair takes rule 3.
  5. **The writer.** The command applier of `config` alone writes the store, under its lock. One
     transaction holds the rows of a change and the new point of the times:
     - For a frame, its own lists, each judged against the zone before the frame and never against
       the store (RM-B02). A removal and an add of one identity in one frame are paired first. Then
       `Removal::Deleted` and `Removal::DeletedWhileOff` delete the row,
       `Removal::TurnedOff`, `Addition::TurnedOn` and a new lifetime set the columns and the time,
       and `Addition::New` and `Addition::AddedOff` of a new identity add a row. An `Addition::New`
       of an identity that the zone serves at the same lifetime is a refresh, and changes no row.
     - For a generation that changes the files of a zone, the diff of the zone before and after, at
       the time of the generation. A rollback, a thaw and a base are a generation and a frame. The
       two are one change: the diff of the zone before the generation and after the frame, at the
       time of the generation (RM-B06). A checkpoint changes no record, so its diff is empty.
     - Each generation moves the point of every zone whose records version it does not change, in
       one statement, so a change of a setting keeps every time (RM-B03).
     - A deleted zone loses its rows and its point.
     - The store runs in WAL mode with `synchronous=NORMAL`. A commit of the store then does not wait
       for the disk. A power cut can lose its last transactions, and the repair mends them (RM-B09).
  6. **A write that fails.** The change stands, and the store never fails a change, a serve or a
     start. The log takes one warning. The zone is marked unrepaired in memory, its point stays, and
     its later changes write no row. The applier drops the map of the zone from memory at once, and
     the view that it publishes after the failed write holds no map for the zone. So its records
     show no time until the repair, whatever version the zone reaches, a version of the point
     included (RM-P05, RM-C03). Before a
     checkpoint, a prune or a generation that changes an unrepaired zone, the applier tries the
     repair first. Where the store still fails, that step runs all the same, and the zone can then
     lose every time at the next repair (RM-A01).
  7. **The repair, exact or nothing.** A start runs it for each zone after its recovery has decided
     the running revision and the heads, and before the first view. The next change of an
     unrepaired zone runs it under the lock. It takes the first rule that applies:
     0. The records version of the point is the version of the zone, the journal id and the
        sequence of the point are the head of the zone, and no generation since the revision of the
        point changed the files of the zone. The last holds where the revision of the point is the
        current revision. Otherwise each revision from the point to the current one is read from
        its generation record, and each holds the digest of the files of the point for the zone. A
        revision that the prune removed proves nothing, so the rule then fails. The rows stand, and
        the point moves to the current revision. A generation that changed the zone and a later one
        that put the same records back fail this rule, because the version alone is equal again
        and the rows can be older than the change (RM-C01).
     1. The journal of the point is the current journal, the digest of the files of the point is the
        digest of the files of the zone, and the sequence of the point lies between the base and
        the head. The replay from the files gives the zone before each frame after the point, and
        those frames give the rows at their own times.
     2. The revision of the point is the parent of the current revision, the current revision
        changed the files of the zone, and the head of the point is the head that the current
        revision records for the zone. The diff of the zone at the point and the zone now gives the
        rows, at the time of the current generation. A rollback, a thaw and a base pass this rule as
        one change.
     3. In any other case the zone loses every row, and its point moves to its head. Its times are
        unknown until each record changes again. A checkpoint or a prune between, a cut, a remake, a
        lost journal and a point that is not on the path to the head are such cases. The repair
        does not cross a checkpoint, because that needs a replay from an older generation for a path
        that only a failure takes (RM-B07).
  8. **A restore.** `tadoru restore` deletes `record_times.sqlite`, then its `-wal` and `-shm`, as its
     first step, under the mark `restore-unfinished`, before it replaces any file (RM-B08). A crash
     between the deletes leaves side files with no store, which the next start moves aside by
     point 9. After a
     restore every time is unknown (RM-P06).
  9. **A damaged store (RM-A03, RM-C02).** The start reads the whole store before it publishes any
     time. It checks the application id and the schema version, runs `PRAGMA quick_check`, and
     checks each row and each point: a valid zone id, a digest of 32 bytes, a lifetime from 0 to
     2147483647, an off flag of 0 or 1, a time in the range of point 2, and each field of a point.
     Any failure makes the whole store damaged, and a store of a later schema is the same. Every
     time is then unknown, and the server starts. Each step of the move is safe after a crash:
     1. The start closes the store and renames `record_times.sqlite` to
        `record_times.sqlite.damaged`, or `.damaged.2` and on. The live name is then free, so no
        later start opens the damaged file as the store.
     2. It renames `record_times.sqlite-wal` and `-shm`, where they exist, to the same name with
        `-wal` and `-shm`, and syncs the directory.
     3. It makes the new store as `record_times.sqlite.new`, writes its schema, closes it, renames it
        to `record_times.sqlite`, and syncs the directory.

     Before it opens the store, each start does two things. It deletes a `record_times.sqlite.new`
     with its `-wal` and `-shm`, from a step 3 that a crash cut short. Where `record_times.sqlite`
     is missing, it moves a `-wal` and a `-shm` that remain aside, under the next free
     `.damaged` name, before it makes a new store. So a new store never opens with a side file
     of another store. A missing store is not damage: the start makes a new one by step 3, and every
     time is unknown.
  10. **The read (RM-A05, RM-B12).** The applier publishes the times of each zone in the `ZoneView`,
      one shared map for each zone with the records version of its point. A change makes a new map
      for its zone alone. A page gives a time only where the version of the point is the version of
      the zone in the same view, and only where the lifetime and the off flag of the row are those
      of the record on the page. Otherwise the field is absent. A read opens no SQLite. The view
      counts the changes of the times, so a repair or a failed write builds a new view.
  11. **The API.** Each `RecordLine` gets `modified_at`, seconds since 1970, absent where the time
      is not known, never `null` or 0. A second task gives `refreshed_at`, the time of aging of
      ADR-156, with the same rule. `tadoru zone records` prints the time of the change.
  12. **The entity tag (RM-B04).** The tag of the records route stays the records version, strong.
      It names the records, not the bytes of the body. That was already so: each page of one
      version carries one tag over other bytes. `modified_at` and `refreshed_at` are notes outside
      the tag. For one version they change only after a failed write, a repair or a restart, and
      the route answers no `If-None-Match`, so no client reads a cached time through the tag. This
      adds to ADR-099 point 2 for this route alone. A weak tag is not used, because `If-Match`
      compares strongly, and a change of the records through the API would then never match.
- **Why not derive the time from the journal at each read:** the checkpoint folds the frames, and
  the prune then drops them, so the time goes with them.
- **Why not derive it from the kept generations:** they reach back ten changes of the whole
  configuration, so the times of a quiet zone go for reasons that the operator cannot see, and a
  cold read replays up to ten zones.
- **Why not a mark of the time in `records.zone`:** it changes the format of the file and the line
  of every record, and a hand edit that changes a record and keeps its mark keeps a false time.
- **Why not keep the times in memory alone:** each restart makes every time unknown. The
  maintainer chose the store.
- **Why not give an unknown record the time of a start, of a generation or of its recovery:** that
  time says that a change happened then, and none did.
- **Why not hold a checkpoint or a prune back while a zone is unrepaired:** the room of ADR-094 and
  the bounds of ADR-081 and ADR-151 depend on them. A store that fails costs the times alone.
- **Consequences:**
  - The store holds about 100 bytes for each record with its key, about 10 MB for a zone of
    100,000 records. The view holds about the same in memory. Each change adds one transaction under
    the lock of the applier, and copies the map of its zone, as the change copies the zone itself.
    Each generation that changes a zone adds one diff of it.
  - Records from before this build, every record after a restore or a damaged store, and the
    records of a zone that took rule 3 show no time until they change.
  - A wall clock that jumps gives the times of that clock. The time is a note for a person, and
    nothing decides on it.
  - A cluster that needs one time on every node carries the time of a generation in its commands,
    in a later ADR.
- **Superseded in part by ADR-331:** the sentence of point 12 on the times of one version.

## ADR-308: A history that a journal writer finds spent is a durable mark of the row of its apex, and a reset alone clears it (amends ADR-194 Decisions 1, 2 and 13)

Decided 2026-11-01 by the maintainer, with task 11g of `12-zone-replication/01-serial-witness.md`.
The plan pass of Codex (WS-P01, WS-P05) and the review of Codex and Athena (WG-C01, WG-A01 to
WG-A07) shaped it. Task 11g1 builds the store (`state`). Task 11g2 builds the writer that sets the
mark and the start that reads it (`config`).

- **Context:**
  - A journal writer needs a serial one step past W. Where W is F + 2^31 - 1, the last serial
    inside the bound, no such serial exists (`ThawStop::Exhausted`). Task 11d refuses the change
    and stops the zone with `witness-bound`, by the apex, in the memory of the process alone.
  - At a restart the zone equals its row, so the serve gate judges `Same`, and the zone serves.
    The next change stops it again (W11-002). So the stop of Decision 1 lasts only until a restart.
  - A row at F + 2^31 - 1 is a legal place to serve. A thaw, a generation or a writer can reach
    it, and nothing is wrong until a change needs the next serial.
  - The other paths that meet the bound judge a candidate that differs from the row, so each
    start finds their stop again.
- **Decision:**
  1. Migration 4 of `serials.sqlite` adds the column `spent_at` to `witness`: `NULL`, or the time
     when a journal writer found the history of the apex spent, in seconds since 1970. A CHECK
     holds it at 0 or more, and the table is `STRICT`, so a write can store no other value. A
     value that does not read as an integer all the same reads as a mark at time 0, with a
     warning: the zone stops, and no other apex loses its history. The mark lives on the row of the
     apex, so it stops whichever zone serves the apex, under any id (R-W11-001).
  2. A new write kind, `spend`, sets it. The table of transitions takes it only on a row whose W
     plus 1 passes the bound from F. It refuses it on a row with room and on an apex with no row.
     A second `spend` keeps the first time.
  3. A write that keeps W keeps the mark: `serve` and `accept`. A write that moves W drops it,
     since only a row with room can move. `raise` cannot reach such a row. `reset` clears it,
     because F becomes W and the history has room again. A `reset` of an apex with no zone deletes
     the row with its mark.
  4. A merge never changes a mark that the local file holds, whatever W wins. A mark of the copy
     comes only where the local row has none, and the merged W is the last serial inside the bound
     from the F of the merged row. That one rule holds in every case: a new apex, one F or two, an
     equal W, a copy ahead, and a store with a lost history or not. A mark of a copy lies at the
     last serial from its own F, so across two F it never comes. The preview of a restore shows
     the mark of each merged row.
  5. With task 11g2, a journal writer that finds no next serial writes `spend` before it publishes
     its stop, and the start stops the apex of each row with a mark, with `witness-bound` and the
     way out `tadoru zone witness reset <apex>`. A mark on a row with room, which only a hand edit
     of the file makes, then reads as spent, with a warning, and moves no file aside.
- **Why not a third value of `state`:** `state` says who vouches for the row, and a fenced row
  can be spent too. A column keeps the two apart, and no rule of a fence changes.
- **Why not a rule of the row alone:** a row at its last serial is a legal place to serve. Only a
  refused change says that the zone must stop, so the mark records that refusal.
- **Why not read a damaged mark as damage of the file:** that moves the whole file aside, and
  every apex loses its history, for a fault that stops one zone.
- **Consequences:**
  - A build before migration 4 refuses to open the file, with `SchemaFromTheFuture`, and changes
    nothing. So no older build serves a spent apex.
  - An archive from before migration 4 holds no mark. Its rows come in with none.
  - From task 11g2, the stop of a spent history lasts across a restart, until a reset with the
    server stopped. Until then the store holds the mark and nothing writes it.

## ADR-309: A cut and a remake record whether they read the journal that they replaced, and the start reads a freeze state as uncertain from that record, from a journal that does not read, and from a journal that is gone (adds to ADR-079, amends ADR-194 Decision 9)

Decided 2026-10-31, with task 12 of `12-zone-replication/01-serial-witness.md`: the maintainer takes
the recommended option of each decision of the plan (D1, D2, D3 and D8), and the plan pass of Codex
found nothing.

- **Context:**
  - ADR-194 Decision 9 stops a zone with `freeze-uncertain` where its freeze state is not certain: a
    journal that does not read whole, a journal that is gone, and a remake that did not read the
    journal that it replaced, or found it ended in a freeze. "The remake records which of these
    held in its row of the ledger, so the start can tell."
  - A cut takes a damaged journal, one that ends short, or a whole one that a change of records
    stops (ADR-079, ADR-170). In the first two, the frames that it drops can hold a freeze. After
    the cut the journal reads whole, so a start that reads only the journal finds the zone certain.
    The test line "a cut does not lift it" asks for more.
  - A remake or a cut can read the journal that it replaced whole, and that journal can itself be
    the cut or the remake of one that did not read.
  - The command applier makes a missing journal again in a process that holds the zone and knows
    that it is not frozen (ADR-079, task 11f of `01-serial-witness.md`).
  - The binary does not open the serial witness yet, and the way out of `freeze-uncertain`,
    `tadoru zone journal settle-freeze`, is task 15.
- **Decision:**
  1. **The field.** Migration 19 of `control.sqlite` adds `journals.freeze_read`: `read`, `unread`
     or `held`, written in the transaction of step 2 of ADR-079 with the journal and its link. It is
     NULL for a first journal and for a row from before the migration. Every writer of a cut or a
     remake states it: the type `state::FreezeRead` is an argument of the record of a replacement.
  2. **`read`.** The writer read the journal that it replaced whole to its known end: a header of
     this zone, no damage, its marks in order, and no pair of the ledger past its end. That journal
     was itself certain by point 4. The new journal starts in the same freeze state: a remake keeps
     only a thawed one, or the freeze that a thaw of the running generation follows, and a cut keeps
     it where the frames that it drops hold no freeze and no thaw. Anything else is `unread`.
  3. **`held`.** The command applier makes a missing journal again, in a process whose start found
     no doubt for the zone, and which holds it not frozen. Where its start found one, it records
     `unread`.
  4. **The doubt.** At each start, for each zone of the operator of the running revision, the zone
     is in doubt where:
     - the reading of its journal stops it for its journal, except a thaw of the running generation
       that the start could not append, whose state that generation holds;
     - its journal is missing while the zone has a chain whose journal took a place, or the running
       revision marks or lists it, or the ledger records a journal of the zone in place (ADR-079,
       ADR-080), even where ADR-079 does not read it as lost;
     - the journal that it reads is a remake or a cut whose field is `unread`, or NULL as a row of an
       older build, or a cut with `read` whose own way back holds such a journal, back to the
       journal that began its numbering. A journal with no row of the ledger, a row on that way
       back that names another zone, a row behind the current journal that names none, or a read
       of the ledger that fails, is a doubt too.
     A generation finds the same doubt for each zone that it holds under an id that the process did
     not read, whether the zone serves, is turned off or is stopped, and the process keeps that
     reading with the witness held or not.
  5. **The stop.** The start finds the doubts whether or not it holds the serial witness, for point
     3. It stops a zone in doubt, with `freeze-uncertain`, only where it holds the witness, as every
     stop of the witness. The stop lasts until the process ends, by the zone id, through a delete and
     a make again of the zone. No serve gate judges such a zone, so no seed, no wait and no
     `SerialMove` comes to it.
- **Why it is safe:** a zone serves under the witness only where each frame that its chain of
  journals ever held is read, or was read by a writer that recorded so, back to a first journal, or
  where this process wrote the journal itself. A frame that can be gone makes a stop, never a
  certain state. A row of an older build said nothing, so it is read as the case that says least.
- **Rejected:**
  - A field of the remake alone. A cut then drops a freeze with no word.
  - Reading a row of an older build as `read`. The gap that ADR-194 closes stays open for the zones
    that went through a cut or a remake before this build.
  - The stop with no witness held. The binary of today would stop such zones with no way out but a
    restore.
  - The places of the freezes in the ledger as the record. A restore replaces the ledger, and the
    typed witness of `06-freeze-thaw.md` stays parked.
- **Consequences:**
  - Under the witness, a zone that a cut or a remake of a damaged journal made, or whose journal is
    gone, stops until `tadoru zone journal settle-freeze` states its freeze state. Phase 09 served
    such a zone thawed, or at its files.
  - After an upgrade, a zone whose current journal a cut or a remake of an older build made stops
    once, until a statement.
  - The binary opens the witness with tasks 13, 15 and 17 of `01-serial-witness.md`.
  - Task 15 reads the statements into the doubt of point 4.

## ADR-310: In the rules of a zone, an empty list closes the zone and `null` gives it back the rules of `[zones]` (amends ADR-092 point 5 for `[[transfer.allow]]` of `zone.toml`)

Decided 2026-11-01 by the maintainer, with the plan of the `PATCH` of the transfer rules in
`12-zone-replication/02-axfr.md`.

- **Context:**
  - ADR-092 point 5 says that an empty array and `null` both take every block of an array of tables
    out of the file. For `[[forward]]` and the other arrays of that time, the two are the same: a
    file with no block holds no entry.
  - The rules of `[[transfer.allow]]` in `zone.toml` say one of three things. Rules of its own. A
    `[transfer]` table with no rule, which closes the zone to every client (ADR-190, review
    AC-003). No `[transfer]` table at all, which gives the zone the rules of
    `[[zones.transfer.allow]]` of `server.toml`.
  - A form in the web console sends one `PATCH`, and it has two values to say the last two with: an
    empty list and `null`. Under ADR-092 point 5 both give the same text, and what that text means
    depends on whether the file held a `[transfer]` header before. The same body then closes one
    zone and opens another to the rules of `[zones]`.
- **Decision:**
  1. For `transfer.allow` of `zone.toml`, an empty list takes every block out and keeps a
     `[transfer]` table. Where the file holds no header of it, the write puts `[transfer]` where the
     first block stood, or at the end of the file. The zone is closed.
  2. For `transfer.allow` of `zone.toml`, `null` takes every block out and takes the `[transfer]`
     table out with its header, and an `allow = []` with it. The zone takes the rules of `[zones]`.
  3. The comment lines above the first block, and above a `[transfer]` header that point 2 takes
     out, stay, as ADR-092 point 4 keeps them.
  4. A stub zone takes no rules. On a stub, an empty list writes `[transfer]` as point 1 says, and
     the check of the revision refuses it, with the message of a key of a primary zone. `null`
     finds no table to take out, so it changes nothing.
  5. ADR-092 point 5 stays as it is for every other array, `zones.transfer.allow` of `server.toml`
     included. There a table with no rule and no table both mean no rule, which is the default.
  6. The rule of an array says which of the two it follows (`config::rules::Emptied`), so the next
     array whose table means something takes the rule of this decision by a word in its rule.
- **Rejected:**
  - *Both take the blocks out, as ADR-092 point 5.* The result of an empty list then depends on the
    file, and a reader of the body cannot tell what it does.
  - *An empty list refused, and `null` the only way to take the rules out.* A form then cannot close
    a zone, and the operator edits the file for it.
- **Consequences:**
  - `PATCH /api/zones/{id}` says the three states with the two values and a list of rules.
  - `manual/configuration.md` states both rules, with the task of `02-axfr.md` that opens the
    route.
  - The fuzz target `setting_write` holds them: an empty list leaves a `[transfer]` table, and an
    `Unset` leaves none.

## ADR-311: `Zones::with_published` decides the lists of many zones of a set built by any setter, from the set that served before, and computes the digest of each zone itself (amends ADR-195 Decision 2)

Decided 2026-11-01, with task 7a2 of `12-zone-replication/03-ixfr.md`: the maintainer takes the
recommended option D1 of the plan of tasks 5 to 8, with the fixes IX2P-001 and IX2P-002 of its plan
pass.

- **Context:**
  - ADR-195 Decision 2 makes `Zones::with_published` the one call that changes the list of a zone,
    together with the zone and its digest. The design gave it one zone, which it put in place
    through `Zones::with_zone`.
  - A generation builds a whole new set from its files. It can add zones, drop zones and change many
    zones at once, and a start builds every zone at once. One zone at a time through `with_zone`
    cannot take such a set. Zone by zone, it also runs the rules of a set on a mix of old and new
    zones, which `Zones::with_zones` says can refuse a set that the whole set does not break.
  - A digest that the caller gives is not bound to the zone. Where it is the digest of the old
    content, at the same SOA, the old list would stay beside new content (IX2P-001).
  - Two entries for one zone in one publish let the order of the entries pass over the precedence
    of a fresh list, such as a `SerialMove` (IX2P-002).
- **Decision:**
  1. `with_published(&self, before: &Zones, published: &[Published])` takes the set after, built
     and checked by any setter, and the set that serves now. Each `Published` names a zone of the
     set after by its id, and how it publishes. The call decides the list of each named zone from
     the zone and the list that `before` holds at that id, by the rules of precedence of
     `03-ixfr.md`, and gives the set with those lists and the reason of each list that started
     empty. A zone that the call does not name keeps what the set after holds for it, but for the
     total budget of ADR-195 Decision 5: the call ends with it, and it can drop the oldest
     differences of any list of the set, named or not.
  2. It is still the one call that sets a list. Every setter of `Zones` that replaces or stops a
     zone drops its list, and keeps the others. So between a setter and the publish, the list of
     the replaced zone is absent, which sends the whole zone, and no set holds a list beside a zone
     that it does not match.
  3. The call computes the digest of each zone after itself (`Zone::digest`). The one exception is
     a zone after that is the zone before, the same `Arc`, whose list already holds its digest.
  4. A publish that names a zone that the set after does not hold as an operator's zone, or one zone
     twice, is refused whole, before any list changes (`PublishError`).
  5. A zone after that does not serve, stopped or turned off, gets no list.
- **Rejected:**
  - *One zone, through `with_zone`, as the design first had it.* It cannot publish a generation,
    and zone by zone it can refuse a set that the whole set does not break.
  - *A second call for a generation beside the call of one zone.* Two places would then set lists.
  - *The digest from the caller.* It costs one pass less on a journal publish, but rule 3 would
    then rest on a value that nothing binds to the zone (IX2P-001).
  - *The first entry of a zone named twice decides.* An entry that the order places first could
    pass over a fresh list (IX2P-002).
- **Consequences:**
  - The journal path of `config` (task 9) builds the set after with `with_zone` and publishes it
    with one `Published`. A generation (task 10) names every operator's zone of its new set: rule 3
    keeps the list of each zone that did not change, for the cost of its digest.
  - A journal publish computes the digest of the zone after once more, beside the digest that
    `config` computes for the serial witness. Task 19 measures it.
  - The decision of the pipeline (task 12) reads the list and its digest from the same set as the
    zone, and compares the SOA of the list with the SOA of the zone in full.

## ADR-312: A thaw that no frame from its head reaches runs with the server stopped, and the next start moves its serial; `accept` names the zones that a fence or a lost history stops (amends ADR-194 Decisions 7 and 12)

Decided 2026-11-01, with task 13 of `12-zone-replication/01-serial-witness.md`: the maintainer takes
the recommended option of each decision of the plan (D1 to D11), with the plan pass of Codex
(W13P-001 to W13P-007) folded in.

- **Context:**
  - A thaw stays one frame from the frozen head H (ADR-194 Decision 7). By RFC 1982 order, a serial
    one step ahead of H and ahead of the serial W of the row exists unless W - H, modulo 2^32, is
    2^31 - 1, 2^31 or 2^31 + 1. A reset moves F to W and keeps W, so it does not change that.
  - Decision 7 says "So W plus 1 is always one step ahead of H". A crash of a bump to the last serial
    one frame from H leaves W 2^31 - 1 ahead of H (R-W10A-002), and a zone made over a kept frozen
    journal can hold a row far from H. `Witnessed::thaw_to` then gives `OutOfReach`, or `Exhausted`
    where W plus 1 passes the bound too, and task 10 named no way out.
  - A command of the command line with the server stopped holds no serial witness. Its writes are
    judged by the serve gate of the next start, which moves a zone past its row with a
    `SerialMove` of up to three steps (ADR-198).
  - Decision 12 says that `accept` writes a row for each zone that serves now. A zone whose row is
    served needs no row from `accept`, and a write of it starts a whole-zone time of ADR-195 that
    the zone did not need.
- **Decision:**
  1. **The rule of the command line.** A command run with the server stopped holds no serial
     witness, and the next start judges what it wrote before anything serves. Every later command
     keeps that rule, or keeps another way out for the cases of point 2.
  2. **The way out of a thaw that no frame reaches.** Where `thaw_to` gives `OutOfReach` and no
     serial lies one frame ahead of H and of W, the way out is `tadoru zone thaw <id>
     --serial-bump` with the server stopped, then a start, which moves the serial past W in more
     than one step. With `Exhausted` there, a `tadoru zone witness reset <apex>` comes first. Where
     such a serial exists, the bound from F is the cause, and a reset, a start and a thaw are the way
     out. `zone::thaw_reaches(head, witness)` tells the two apart, and each refusal names its way
     out. No refusal names a cut or a remake, which do not drop a standing freeze.
  3. **What `accept` covers.** `accept` writes the row of each zone of the running revision that the
     witness stops with `witness-fenced` or `witness-history-lost`. A zone with a served row is left
     to the start. A zone that `accept` cannot write is left out with its reason and its way out,
     the rest land in one audited command, and the command exits 1.
  4. **How a command opens the witness.** `accept`, `raise` and `reset` need the mark
     `witness_since`, and open the store as a start does: a lost store is made again with the mark
     of a lost history, then the audit rows left at `received` settle. `list` writes nothing. Each
     tells apart a first start that did not finish, a store that the next open recovers, and a real
     loss.
  5. **The actor.** The audit row names `uid:<n>`, the real uid of the process.
- **Rejected:**
  - A thaw in two parts in a running server: the thaw frame to H plus 1, the zone stopped, then a
    `SerialMove`. It adds a path to the generation and to the waits, for a state that only a crash
    or an old journal leaves.
  - A group of frames in the thaw itself. It changes the durable record of a thaw.
  - A reset that moves W back to H. A secondary that holds W then holds a serial ahead of the zone.
  - An `accept` of every zone, and an `accept` that refuses every zone where one fails.
- **Consequences:**
  - The thaws of task 10 that no frame reaches have a way out, and the refusals of a thaw, of the
    start gate at the bound of a frozen zone and of a generation over a kept frozen journal name it.
  - The binary opens the witness only after tasks 11g, 13, 15 and 17, and the commands of `tadoru
    zone witness` show in the commit that opens it.

## ADR-313: A zone notifies only the addresses of its notify list, at each change of the serial that it serves, over UDP from the source address that the rule of `outbound_addresses` names, in rounds paced near the limits of a transfer as best effort, and the binary sends nothing until zone transfers open

Decided 2026-11-01 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, and listed for the maintainer's review. The design of `12-zone-replication/04-notify.md`
and the plan pass of Codex (NT1P-002 to NT1P-004) shaped it. The review of the documents (A-001
to A-003, R-NT-001, R-NT-003, C-002, C-003 and C-005) narrowed it.

- **Context:**
  - The first exit criterion of phase 12 is a BIND secondary that stays in sync through AXFR, IXFR
    and NOTIFY ([RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996)). Without NOTIFY, a
    secondary learns of a change at its refresh time, one hour by default.
  - RFC 1996 section 2.1 makes the NS set of a zone, less the server of the SOA MNAME, the default
    set to notify. It lets an implementation replace that set. An NS record can name any host, and
    an update policy by address (ADR-071) can change it.
  - A `[transfer]` table of `zone.toml` that is there closes the zone to transfers (ADR-310). A
    notify list inside it closes a zone that only wanted a list.
  - `config::Live::changed` signals a new revision alone. `publish_zones` sends no signal, because
    the readers of that signal restart on it.
  - A transfer gives one client 2 places at once, and 6 starts a minute for an address and 12 for
    its prefix (ADR-190 point 8). A secondary starts one transfer for each NOTIFY of a new serial.
    A NOTIFY past either limit leads to a transfer that gets SERVFAIL, and the secondary then waits
    its retry time with old data (NT1P-004). The pacing of a sender cannot see every limit: a
    secondary can transfer from another address, its own refresh spends starts, and the server has
    a limit of 10 transfers for every client (R-NT-001).
  - RFC 1996 section 3.6 suggests a send each 60 seconds and 5 retransmissions, as settings. A
    reply must match the ID, the question, the source address and the port. Section 4.3 forbids a
    delay past the REFRESH of the zone.
  - A secondary checks the source address of a NOTIFY against its primaries (section 3.10). Where
    the source address of a query went away, the resolver client falls back to an address that the
    system picks (`bind_ephemeral`). A NOTIFY can then leave from an address that the secondary does
    not know (NT1P-002).
  - The listeners refuse every transfer until the task of `02-axfr.md` that opens them, and the
    binary opens the serial witness in that task (ADR-191).
- **Decision:**
  1. A zone notifies the addresses of its notify list, and no other server. The list is `notify`
     in `zone.toml` of a primary, or `notify` in `[zones]` of `server.toml` for each zone that names
     none. A key that is there replaces the list of `[zones]` whole, and `notify = []` names
     nobody. No list is the default. A list holds at most 16 entries, each an address with an
     optional port. The check refuses the unspecified address, a multicast address, the broadcast
     address, port zero, a scheme and an entry twice. A stub refuses the key.
  2. The list is a list of strings, so a `PATCH` writes it as one key, as it writes `query_from`.
     ADR-092 does not apply. `[]` names nobody, and `null` gives back the list of `[zones]`, the
     meanings of ADR-310.
  3. A zone sends where it is an operator's primary zone that serves, holds no ANAME, and has a
     target. A round starts at each change of the SOA serial of such a zone. The task reads the
     serial from the live set after each publish of the zones. `config::Live` gains
     `zones_changed`, which `publish_after` and `publish_zones` both move. A start, a new target, a
     zone turned on and a zone that serves again after a stop each start a round too.
  4. A round goes over UDP, on a connected socket with a random port and a random ID. Its source
     follows the source rule (NT1P-002, R-NT-003). Where `outbound_addresses` is
     empty, the system picks the source address, as for every query of this server. Where it names
     addresses, the source is the first of them in the family of the target. Where it names none of
     that family, the round fails, and no datagram goes out. Where that address cannot be bound, the
     round fails with no fall back, and no datagram goes out. A round sends once for each of the
     waits 2, 4, 8, 16, 32 and 60 seconds, so 6 sends at most. No send follows the last wait. A
     reply ends the round, whatever its code, only where it matches. It carries the ID and the
     question of the request. Its bits TC, RD, RA and Z are clear, and AA is set where its code is
     NOERROR (C-002). An ICMP port unreachable ends it too. The request carries the SOA where it
     fits in 512 octets and the target is inside the `query_from` of the zone.
  5. Rounds are paced for each target address and for its prefix, near both limits of a
     transfer, as best effort:
     - A round starts only where the address and the prefix each hold fewer than 2 places. A place
       is a round of that target in `Sending`, until it ends (A-001). A round of it that a reply
       ended in the last 30 seconds is a place too. So is a transfer of that client in flight, which
       `pipeline::DnsService::transfer_places` gives.
     - A burst of 2 rounds, then one each 15 seconds for an address and each 6 seconds for a
       prefix, so a minute holds at most 6 and 12.
     - Rounds of a change go before rounds of a start. A round that waits past the REFRESH of its
       zone is dropped. At most 16 rounds are in flight.
     - A newer serial replaces the serial of a round that waits. A round in `Sending` runs to its
       end, and the newer serial waits behind it (A-002). Only a zone or a target that leaves cuts a
       round.
     - The pacing promises no admission of the transfer that a round leads to. Where a limit
       refuses it, the secondary asks again at the RETRY of the SOA, and the next change notifies it
       again (R-NT-001).
     - The pacing changes no limit of a transfer for any client.
  6. The values are constants.
  7. The check of a revision warns, and refuses nothing, in three cases. A target that the transfer
     rules or the `query_from` of its zone refuse. A zone with an ANAME and a list. A target of a
     family that a list of `outbound_addresses` with addresses does not name.
  8. The binary starts the task that sends NOTIFY only after the task of `02-axfr.md` that opens
     zone transfers. Until then it reads and checks each list and sends nothing.
  9. Which node of a cluster notifies is an open question, which `14-clustering/00-phase.md`
     carries (C-005). Until then, each node notifies the lists of its own revision.
  10. A secondary zone sends NOTIFY downstream after each transfer that moves its serial (RFC 1996
      sections 4.2 and 4.6), a requirement that `09-secondary-zone-types.md` carries. RFC 1996
      stays `partial` until it lands (C-003).
- **Rejected:**
  - The NS set as the default notify set. A record then chooses where this server sends, and each
    name needs a lookup.
  - A notify list inside `[transfer]`. It closes the zone to transfers (ADR-310).
  - A `[notify]` table, or `[[notify]]` blocks. Each needs a new writer and a new rule for an
    empty table, where a flat key needs neither.
  - A hook in each publish path. A path left out sends nothing, with no word.
  - Pacing for the starts alone, with a burst of 5. A secondary that gets 5 NOTIFY opens 5
    transfers, and 3 of them get SERVFAIL (NT1P-004).
  - A promise that each transfer of a round is admitted. It needs a reservation against the
    address that the transfer comes from and against every limit, which the sender cannot know
    (R-NT-001).
  - A newer serial that cuts the round in flight. A secondary that is down for a zone that changes
    often then never meets the end of a round, and its warning never comes (A-002).
  - The system pick for a family that a list with addresses does not name. The secondary refuses a
    NOTIFY from an address that the operator did not name (R-NT-003).
  - A failure where `outbound_addresses` is empty. Every query of this server lets the system pick
    there, and a NOTIFY then needs one more setting with no gain (R-NT-003).
  - A higher limit of places for a secondary. It changes a limit of ADR-190 for every client that a
    rule allows.
  - The source fall back of `bind_ephemeral`. A NOTIFY from an address that the secondary does not
    know is refused, and the log of this server says nothing of the cause (NT1P-002).
  - A reply of an error code with no question as the end of a round. It cannot show which request
    it answers (NT1P-003).
  - Settings for the waits and the pacing now. Feature 06 of phase 11 decides the timeouts of a
    file, and these can join them then.
  - TCP. RFC 1996 section 3.4 makes UDP the rule, and TCP costs a client exchange of its own.
- **Consequences:**
  - A default install sends no NOTIFY.
  - `dns-proto` gains `notify`. `zone` gains `NotifyTargets` and `Overrides::with_notify`. `config`
    gains `notify` and `Live::zones_changed`. `resolver` gains `bind_exact` and
    `UpstreamClient::exchange_notify`. `pipeline` gains `DnsService::transfer_places`. `tadoru`
    gains the task.
  - A round can wait for a free place of its target, up to the REFRESH of its zone.
  - A server whose `outbound_addresses` names addresses names one of each family of its targets.
  - RFC 1996 becomes `partial` in the task that opens NOTIFY in the binary, and `done` only with
    the NOTIFY downstream of point 10. The feature file records three deviations: no NS set, the
    waits as constants, and the delay as pacing.
  - `manual/configuration.md`, `manual/zones.md`, `manual/troubleshooting.md`,
    `manual/observability.md`, `manual/rfcs.md` and the generated `manual/api.md` gain the list,
    the warnings, the log lines and the metrics.

## ADR-314: A secondary zone takes a NOTIFY from its primaries and from `notify_from`, answers only after its refresh took the NOTIFY, and gives no answer over UDP to any NOTIFY that it does not take

Decided 2026-11-01 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, and listed for the maintainer's review. The design of `12-zone-replication/04-notify.md`
and the plan pass of Codex (NT1P-001 and NT1P-005 to NT1P-007) shaped it. The review of the
documents (A-004, A-005, R-NT-002, C-002 and C-006) narrowed it. It is built with
`09-secondary-zone-types.md`.

- **Context:**
  - RFC 1996 section 3.10 asks a secondary to ignore a NOTIFY from a host that is not a known
    primary of the zone. Section 3.12 lets a server with no use for NOTIFY answer NOTIMP.
  - An answer over UDP to a forged source address is a datagram to a third party, one for each
    datagram of the forger, whatever its size. The pipeline already drops a query over UDP that a
    rate limit stops for that reason (NT1P-001).
  - The update path and the transfer path give a stranger one code for every name, so a client
    learns that a zone exists only where the zone allows it (ADR-190 point 6).
  - Any response ends the retries of the primary (section 3.3), a SERVFAIL included (NT1P-006).
  - Section 3.2 asks a reader to ignore a message where a field that it does not describe is set,
    and section 4.5 gives a request the flag AA and the code NOERROR. AD and CD came after RFC 1996
    (NT1P-007, C-002).
  - An address proves no sender. A forged source inside the primaries or a broad `notify_from`
    gets an answer, one datagram for one (R-NT-002).
  - A wake for each datagram, on a queue, grows with a flood (C-006).
  - Section 4.4 asks a secondary to finish the check that a NOTIFY began before it acts on a later
    one. A hint equal to the serial held lets a secondary skip a check (section 3.7). Where a later
    hint replaces an earlier one, an equal hint can skip the check that a real change asked for
    (NT1P-005).
  - A NOTIFY with a forged source address can make a secondary send SOA queries to its primaries
    (section 5).
- **Decision:**
  1. Until `09-secondary-zone-types.md` opens the receiving side, a NOTIFY gets NOTIMP, as today.
     After it too, a service with no `DnsService::with_notifies` takes no route, and keeps NOTIMP
     (A-005).
  2. A response, and a request outside the profile of RFC 1996 section 4.5 (AA clear, a code other
     than NOERROR, or TC, RD, RA or Z set), get no answer on every transport. The bits AD and CD are
     read as 0.
  3. Over UDP, a NOTIFY gets an answer only where it is allowed: a request of one question SOA IN,
     at the exact apex of a secondary zone that is turned on, from one of its primaries or from
     inside its `notify_from`. Every other NOTIFY over UDP gets no answer.
  4. Over plain TCP, a fault of the shape gets FORMERR, and a NOTIFY that is not allowed gets
     REFUSED with Extended DNS Error 18, whether a zone is there or not. DNS over TLS, HTTPS and
     QUIC get REFUSED with code 18. A signed request from an allowed sender gets FORMERR until
     `05-tsig.md`.
  5. For an allowed NOTIFY, the pipeline merges it into the slot of the zone and sends the wake of
     the refresh. NOERROR goes out only after both took. Where the wake cannot go, the NOTIFY gets
     no answer, so the primary sends again. The wake is one `tokio::sync::watch` value, so a flood
     leaves one pending wake and one slot for each zone (C-006).
  6. The slot merges in one direction. Its flag `check` is set by a NOTIFY with no hint or with a
     hint that differs from the serial held, and no later NOTIFY clears it. Its `sender` is the
     first primary that set the flag. The refresh takes the slot whole and leaves it empty.
  7. `notify_from` is a list of networks in the forms of `query_from`, 64 entries at most, in
     `zone.toml` of a secondary and in `[zones]` as a default that the zone replaces whole. The
     primaries of a zone can always notify it. The check of a revision warns where an entry is a
     network of IPv4 shorter than `/16` or of IPv6 shorter than `/48`.
  8. Over UDP, a forged source inside the primaries or `notify_from` gets one NOERROR for each
     datagram, no larger than the request. No check of an address closes that. TSIG
     (`05-tsig.md`) closes it, because only a signature proves a sender (R-NT-002).
  9. The refresh runs one check of a zone at a time, and a slot filled during a check leads to one
     more check after it. A slot with no `check` leads to no check. The hint never starts a
     transfer and never changes a timer. The check asks the `sender` first. The checks that NOTIFY
     starts stay at 20 a second over the server.
  10. A refusal is a debug line and a count.
- **Rejected:**
  - REFUSED over UDP. It makes this server a reflector for forged source addresses (NT1P-001).
  - A claim that the receiving side reflects nothing. An allowed address can be forged, so the
    claim holds only outside the primaries and `notify_from` (R-NT-002).
  - A wake on an unbounded channel, as the queue of updates is. A flood fills it (C-006).
  - Dropping a NOTIFY that is not allowed over TCP too. A primary that sends from the wrong address
    then never learns why, and a stream has no forged source.
  - NOTAUTH for a zone that this server does not hold as a secondary. It tells a stranger which
    secondary zones exist.
  - SERVFAIL where the wake cannot go. It ends the retries of the primary for a NOTIFY that nobody
    acts on (NT1P-006).
  - A slot where the latest NOTIFY wins. An equal hint after a change skips the check of the change
    (NT1P-005).
  - RD, TC, RA and Z read as 0. Section 3.2 asks for the message to be ignored (NT1P-007).
  - The primaries alone. A primary with a second address, or a hidden primary, cannot notify.
  - `notify_from` in place of the primaries. A setting can then lock the primaries out.
- **Consequences:**
  - `pipeline` gains the route of opcode 4 and `DnsService::with_notifies`. `config` gains
    `notify_from`. `09-secondary-zone-types.md` builds the refresh under points 6 and 9.
  - The feature file records the readings of sections 3.2 and 3.10.
  - RFC 1996 stays `partial` with the receiving side, until the NOTIFY downstream of ADR-313
    point 10.

## ADR-315: A statement of a freeze state binds a journal, the walk of ADR-309 ends at it, a cut or a remake carries it where it records `read`, and a statement that writes no frame is one transaction (amends ADR-194 Decision 10, adds to ADR-309 point 4)

Decided 2026-11-01, with task 15 of `12-zone-replication/01-serial-witness.md`: Zeus takes the
recommended option of each decision of the plan (D1 to D16), on the maintainer's instruction of
2026-10-30, with the plan pass of Codex (W15P-001) folded in.

- **Context:**
  - ADR-194 Decision 10 makes `tadoru zone journal settle-freeze <zone-id>` the way out of
    `freeze-uncertain`, with `--not-frozen` or `--frozen-at <serial>`, and says that a statement
    holds where "the journal and the sequence match" the latest statement. It says that a cut that
    keeps the place carries a statement, a cut below the place drops it, and a later remake needs a
    new statement.
  - Read as written, an exact match of the sequence fails after the first update: the zone is
    stated not frozen at S, it serves, an update appends S + 1, and the next start finds the same
    doubt and another head. The zone stops again at every start after any change (P-1).
  - The rule of the place is unsound both ways (P-2). A cut of a damaged tail that keeps the place
    drops frames appended after the statement, and one of them can be a freeze. A cut below the
    place that records `read` drops frames that hold no freeze and no thaw (ADR-309 point 2), so
    the state at its point is the stated state. A remake that records `read` carried the state.
  - A command at `received` that names a zone makes a missing journal that the ledger records in
    place read as lost (ADR-079). A statement of a gone journal recorded at `received` first would
    turn a gone journal into a lost one at a crash, and the recovery would keep the row at
    `received` for good.
  - A freeze frame that stands carries the digest of the command that wrote it. A statement over it
    that records itself at `received` and settles by its own digest finds no frame (W15P-001).
- **Decision:**
  1. **The store.** Migration 21 of `control.sqlite` adds `freeze_statements`: the command, the zone,
     the journal that the statement binds, its sequence, `bound`, which says whether the journal
     read whole or was gone when the statement was made, `not-frozen` or `frozen-at` with the
     serial, the actor `uid:<n>` from the kernel and the time. The row of `commands` of the same id, of origin
     `api` with no revision, holds its settle, and the prune of the ledger keeps it (ADR-157). A start
     trusts a statement whose command is `activated` alone.
  2. **What a statement binds.** The journal: the journal that the reading of the start reads whole,
     or, for a journal that is gone, the journal of the zone that the ledger records last, or none.
     Its sequence is a pair of the lost rule of ADR-079: the place of the frame of a `frozen-at`, and
     the highest sequence of its journal otherwise. So a journal that loses frames up to it reads as
     lost, and a statement never lifts the doubt of a journal that does not read.
  3. **The walk.** The walk of ADR-309 point 4 ends with no doubt at a journal that an activated
     statement of the zone binds, after the checks of its row and its zone, whatever its `bound`. A
     gone journal is in no doubt where an activated statement made over a gone journal binds the
     journal of point 2. A statement made over a journal that read says nothing of the frames that
     the journal took after it and lost with its file, so it never lifts that doubt (A-001). A statement counts as certain
     for ADR-309 point 2, so a cut or a remake carries it exactly where it records `read`, whatever
     the place. A cut or a remake of a damaged journal records `unread`, so the zone needs a new
     statement. A prune keeps the id of the journal (ADR-151), so it keeps the statement.
  4. **The protocol.** The command finishes what an earlier writer of the journal left, and settles
     a statement of an earlier run that waits at `received`: `activated` where its freeze frame is at
     its place with its digest, and `failed` where the journal reads whole and holds no such frame.
     Then it refuses, before any write, a journal that does not read whole, a zone whose freeze state
     is certain, a change of records, any other command that the next start decides, and a thaw of
     the zone that waits. Then:
     - `--frozen-at H` on a journal that does not end in a freeze: the command at `received` and the
       statement in one transaction, one freeze frame with the digest of its id, synced, then the
       settle with its place and the highest sequence in one transaction. Where the settle fails,
       the highest sequence takes the place alone, and the next start or a run again settles it.
     - `--frozen-at H` on a journal that ends in a freeze at H that stands: no frame and no row at
       `received`. One transaction holds the command `activated`, the statement at the sequence of
       that freeze, and the highest sequence raised to it. It writes no place: the place stays with
       the command that wrote the freeze, and the frame keeps its digest (W15P-001).
     - `--not-frozen`: one transaction with the command `activated`, the statement at the head of
       the journal, or at the floor for a gone journal, and the highest sequence raised to it.
  5. **The refusals of a flag.** `--not-frozen` is refused on a journal that ends in a freeze that
     stands, and names `--frozen-at` at its serial and a thaw, or, where no thaw frame from that
     freeze passes the serial W of the row, the thaw with the server stopped of ADR-312. `--frozen-at`
     at the serial of a freeze that stands writes no frame, so no bound from its head refuses it,
     and the two refusals never point at each other (C-001). `--frozen-at` is refused on a gone
     journal, on a zone that serves its files, on a journal that holds updates past the files (a
     freeze writes them into its files first, so the zone was not frozen at the head), at a serial
     that is not the serial at the head, and, where it appends a frame, where
     `zone::thaw_reaches(H, W)` fails for the serial W of the row of its apex, a row past the bound
     included. These refusals name `--not-frozen` and a
     restore. The check of W reads the serial witness as immutable, and the next start judges a zone
     whose witness does not read now.
  6. **The answer.** The command names the journal, its sequence and the serial at the head, and
     what the next start does, read with the server stopped: a stop that the replay gives the zone
     first, such as a check across the files, and then, as the serial witness reads now, the zone
     serves, serves once its serial moves past the row, serves frozen, or stays stopped for the stop
     of its row. Each stop is the text that the start gives it, from the same functions. A
     `--not-frozen` also says where an edit of the files of the zone waits in the configuration
     root, by the comparison of the pass of the start, since the next start takes it in as an edit
     of a zone that is not frozen.
- **Rejected:**
  - The journal and the sequence both matched at the next start: the zone stops again after any
    change (P-1).
  - The rule of the place for a cut: it carries a statement over a lost freeze, and drops one that
    held (P-2).
  - The six steps with a row at `received` for a statement that writes no frame: a crash makes a gone
    journal lost (ADR-079), and no outside step needs the row.
  - A row at `received` settled by the frame of a freeze that stands: the frame carries another
    digest, and its place has another command (W15P-001).
  - `--frozen-at` on a gone journal by a journal made again with one freeze frame: the command would
    become a writer of a journal for a zone that serves its files.
  - A checkpoint before `--frozen-at` over updates past the files: it changes what the statement
    says.
  - The rule of the store for `accept` and `raise`, W - H < 2^31 - 1: it refuses a W just behind H,
    which a crash of a `SerialMove` leaves (ADR-198).
- **Consequences:**
  - A build of migration 20 refuses `control.sqlite` after migration 21.
  - `docs/00-project/05-storage-layout.md` names the table.
  - The reasons of `freeze-uncertain` name the command with its flags. A gone journal names
    `--not-frozen` alone.
  - A zone that was frozen when its journal went is stated `--not-frozen`, serves its files, and is
    frozen again after the first update makes its journal again, since a freeze refuses a zone that
    serves its files.
  - The command shows in `manual/cli.md` in the commit that opens the witness, with tasks 13g and 17.

## ADR-316: A journal publish names every operator's zone of its set, so a zone that a setter put back keeps its list (amends ADR-311 Consequences)

Point 4 was built by task 10c of `03-ixfr.md`. Kept as written, because this log is append-only.

Decided 2026-11-01 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, with task 9a of `12-zone-replication/03-ixfr.md`. The plan pass of Codex found that the
plan changed what ADR-311 records (IX3P-001).

- **Context:**
  - ADR-311 says, in its consequences, that the journal path of `config` builds the set after
    with `with_zone` and publishes it with one `Published`, for the zone of the command.
  - The journal path builds the set after with `set_with`. Where a zone is held, because its last
    append did not settle or a stop holds it, `set_with` checks the set with the replay of that
    zone, and then puts the zone that serves back by its `Arc` with `Zones::with_zones_from`.
  - Every setter that replaces a zone drops its list (ADR-311 point 2), `with_zones_from` too. A
    held zone whose head did not settle still serves, with its list. One `Published` drops that
    list at each journal command of another zone, and the zone then sends the whole zone until
    its next change (risk K3 of the plan of tasks 5 to 8).
- **Decision:**
  1. A journal publish names every operator's zone of the set after. The zone of the command is
     `Journal`, with the owners of its change. Every other zone is `Generation`.
  2. Every other zone is the zone that serves, the same `Arc`, so rule 3 of `with_published` keeps
     its list, and computes no digest: the list holds it. A zone that is not the same `Arc` gets
     the exact difference over every owner, which is safe for any two versions.
  3. The zone of the command publishes as `Journal` only where the zone that serves is the zone
     that its change was applied to. Else it publishes as `Generation`, because the owners of the
     change cover the difference from that zone alone.
  4. A publish of one fresh zone, a `SerialMove` or the lift of a wait, names the other zones the
     same way. Task 10c of `03-ixfr.md` builds it. Until then `write_move` and `lift` name no
     zone: their setters drop the list of each zone that they replace or put back, a held zone
     too, which then sends the whole zone until its next change. That fails safe.
- **Rejected:**
  - *One `Published`, as ADR-311 forecast.* It fails safe, but a held zone that serves loses its
    differences at each journal command of another zone.
  - *Name only the zones that `with_zones_from` put back.* It is exact, but it needs the ids that
    `set_with` keeps to itself, and it saves only a lookup for each zone.
  - *A `with_zones_from` that keeps the list of a zone that it puts back.* It breaks ADR-311 point
    2, which keeps `with_published` the one call that sets a list.
- **Consequences:**
  - Each journal publish costs, for each other zone of up to 200, a lookup by id in both sets and
    a compare of two SOA records. Task 19 of `03-ixfr.md` measures the publish.
  - The budget of the lists runs over every list of the set at each publish, as ADR-311 point 1
    already says.
  - `config/src/command/lists.rs` holds the names of each publish. A test holds a zone with an
    unsettled head to its list through an update of another zone. The publishes of the move path
    take their names in task 10c.

## ADR-317: A restore merges the copy of the serial witness that an archive holds under `witness-copy/`, refuses its preflight before its mark, and makes no store for a node with neither a witness nor a copy (adds to ADR-194 Decision 13 and ADR-197)

Decided 2026-11-01 by the maintainer, with task 17 of `12-zone-replication/01-serial-witness.md`.
The plan pass of Codex (W17P-001 to W17P-007) shaped it.

- **Context:**
  - ADR-194 Decision 13 says that a backup carries a copy of `serials.sqlite`, and that a restore
    merges it into the file of the node and never replaces that file. A restore writes each entry of
    the manifest of an archive into the state root, so an entry at the name of the witness would
    replace it.
  - The check of a path of a manifest took `.` as a part of a path. A check that compares the path as
    it is written then misses another spelling of it: `./serials.sqlite` beside the reserved names,
    `./control.sqlite` beside the check of a name named twice, and `./secrets/...` beside the check
    of a secret (W17P-001).
  - The merge refuses before any write, but a restore replaces its files before it merges, under its
    mark `restore-unfinished`. A refusal after the mark leaves a server that refuses to start until
    another archive finishes the restore.
  - An archive of a build before the witness carries no copy, and its node sent no transfer, so no
    secondary follows its serials (ADR-191).
  - A `-wal` or a `-shm` of the witness with no file is a lost witness at a start: SQLite can replay
    such a log into a new file (task 7, P7-05).
  - After its files, the ledger of a restore is the archive's. Its audit rows at `received` prove
    nothing about the witness of this node (task 6).
- **Decision:**
  1. **The copy.** `tadoru backup` copies `serials.sqlite` with the online backup of SQLite into the
     archive under `witness-copy/serials.sqlite`, after the generations, so the copy holds a row at or
     past each serial that a carried generation serves. No file, no entry.
  2. **The names.** A path whose first part is outside ASCII is refused before any other check: a
     volume that folds Unicode case and normalization, as APFS does, takes `ſerials.sqlite` as
     `serials.sqlite` and `auth.locK` with a Kelvin sign as `auth.lock`, and no fold of ASCII sees
     that (R-W17B-001). Every name that a restore treats in a special way is a first part. A part
     below it can be outside ASCII, as a file of the configuration root that a generation holds
     (decision 89).
     Every other check of an archive path compares one identity: the path as text, with
     ASCII folded to lowercase, since a volume that ignores case takes two spellings as one file. A
     manifest is refused before anything is staged where an entry has a part that is `.` or empty,
     where two entries share one identity, where a name that a backup writes at the root is spelled
     in another case, or where its first part starts with `serials.sqlite`: the file, its `-wal`,
     `-shm`, `.new`, `.aside` and each `.damaged` name, and any path below one. A restore puts the
     copy in no place. It merges it.
  3. **The names of the store.** Before a restore opens or copies the witness of the node, it holds
     `serials.sqlite`, its `-wal`, its `-shm` and the record `serials.sqlite.aside` each to a regular
     file of one name, or to no file, as it holds `control.sqlite`. A start writes that record new,
     with no link followed, and reads no record that is a link. The copy of an archive is held the
     same way, in a directory of its own that is no link.
  4. **The preflight.** Before its mark, a restore reads the witness of the node with no remake and no
     move, settles the audit rows of the node against its ledger, and runs the preview of the merge:
     against the store that reads, or against a store with a lost history in a directory of its own
     where none reads. Each refusal of the merge is a refusal of the restore there, with its way out,
     and nothing is replaced. A refusal carries each settle written before it, for its line. Where
     the witness of the node is lost, the preflight writes the mark `witness_since` into the ledger
     that the restore puts in place, so the merge reads the loss and not a first start. Where the mark of an unfinished restore stands, the restore settles the
     audit rows at `received` of the ledger in place as `unknown` first, because that ledger can be
     the archive's.
  5. **The merge.** After its files, a restore settles the restored ledger, opens the witness as a
     start does, a loss included, merges the copy, and writes the mark `witness_since` into the
     restored ledger where a store stands. A lone `-wal` or `-shm` is a lost witness, whatever the
     mark says: the mark first, then the group moves aside, then a store with a lost history.
  6. **A node with no witness of its own.** Where neither the mark nor a store stands at the merge and
     the archive carries a copy, the restore writes the mark, and makes a store with a new lineage and
     the mark of a lost history, so each row of the copy comes in fenced. Where the archive carries no
     copy and the restored ledger holds no mark, it makes no store and writes no mark: the next start
     is a first start. Where that ledger holds the mark, the witness is lost, and the restore makes it
     again as a start does.
  7. **The revision.** The process of the restore holds the witness while it records its revision,
     so the gate of that revision moves each restored serial in its text and stops each zone that a
     fence or a lost history stops.
- **Rejected:**
  - The copy under `serials.sqlite`, skipped by its name: a build without the skip puts it over the
    witness of the node.
  - A check of the paths that strips `.`: each check then has to compare the stripped form, and a
    new check can forget it.
  - The merge before the files and after the mark: a refusal there leaves the mark.
  - A store with a lost history for every node with no witness, a copy or not: every zone of an
    archive of an older build stops until `accept`.
  - Telling a node with no witness of its own by the lineage of the copy alone: an archive of another
    node onto a node with a witness has another lineage too, and ADR-197 fences its rows with no lost
    history.
- **Consequences:**
  - An archive with a copy that a build of this version without task 17 restores leaves a stray
    `witness-copy/serials.sqlite` in the state root, which no build reads.
  - A refused restore leaves the witness of the node migrated to this build, as a start does.
  - A file of the configuration root whose name is outside ASCII goes into a generation, and an
    archive that holds one restores. On a volume that folds Unicode, two such names in one
    generation that alias each other land on one file; the duplicate check folds ASCII alone, and
    an open task of `12-zone-replication/01-serial-witness.md` holds it.
  - Task 18 reads the merged W from the preflight, and lands with task 17 in the commit that opens
    the witness.
  - `manual/backup.md` and `manual/troubleshooting.md` name the copy, the merge, the fence, and each
    refusal.

## ADR-318: The pipeline checks a list of differences against its zone by the zone itself and its SOA record in full, and does not compute the digest of the zone again at each answer (amends ADR-195 point 8)

Decided 2026-11-02 by Zeus, on the maintainer's instruction of 2026-10-30 to take the recommended
option, with task 12b of `12-zone-replication/03-ixfr.md` (decision D1 of the plan of tasks 12 to 14,
which the plan pass of Codex took).

- **Context:**
  - ADR-195 point 8 says that a list must match its zone, its SOA in full and its digest, before an
    IXFR gets differences from it.
  - `Zone::digest` hashes `Zone::transferable`, which builds the wire form of every record of the
    zone. At each IXFR from behind, that is time and memory in the size of the whole zone, where an
    incremental answer costs the size of its differences.
  - `Zones::with_published` is the one call that sets a list (ADR-311). It computes the digest of
    each zone of the set after, from that very `Arc`, and keeps it in the list. Every other setter
    that replaces a zone drops its list, with one exception: `Zones::with_frozen` gives the zone a
    new `Arc` and keeps its list, because a freeze changes no record, so the digest and the SOA of
    the frozen zone are those of the zone before it (ADR-195 point 2).
  - `Zones::differences` gives a list only for the operator's zone that the set holds at its id,
    the same `Arc`, and never for a copy or a zone of another set.
- **Decision:**
  1. The decision of the pipeline takes a zone and its list from one set, through
     `Zones::differences`, and checks that the list ends at the zone: `Differences::ends_at`
     compares the SOA of the list with the SOA record of the zone by their exact wire forms, the
     case and the TTL included. A list that does not end at its zone reads as empty, with the
     reason `stale`.
  2. The pipeline does not compute the digest of the zone again. The digest of the list is the
     digest of that zone, from the publish that set the list, or of the zone that a freeze copied,
     whose records are the same. Nothing changes a zone in place.
  3. ADR-195 point 10 says that an IXFR over UDP does no work that depends on the differences, with
     no read of a list. That holds as follows: the path calls no `Zones::differences`, walks no
     difference, prices no run and keeps no `Arc<Difference>`. It may read whether the list of its
     zone is empty and why it started empty, through `Zones::in_whole_zone_time`, so a client of
     an apex inside its whole-zone time is sent to TCP for the whole zone. ADR-195 is kept as
     written, because this log is append-only.
- **Rejected:**
  - *The digest computed at each decision, as ADR-195 point 8 reads.* It makes an incremental answer
    as dear as a whole one in time, and it allocates the wire form of each record for each IXFR
    from behind.
  - *A digest kept beside each zone in `Zones`, compared with that of the list.* It is the same
    value from the same call, so it checks nothing that the identity does not.
- **Consequences:**
  - `zone` gains `Differences::ends_at`. The tests of `zone` hold that each list of a published set
    carries the digest of its zone, that a frozen zone keeps a list whose digest and SOA are its
    own, and the case and the TTL of `ends_at`.
  - A future setter that keeps a list for a zone whose records it changes breaks this decision.
    ADR-311 point 2 already forbids it.

## ADR-319: `tadoru config rollback` sends a key of its own run, and sends the rollback again with it after a lost answer (amends ADR-025 point 6)

Decided 2026-11-02 by the maintainer, with the last task of `10-web-console/01-console-listener.md`,
which ADR-200 named in its Consequences. Findings RK-P01 to RK-P07 of the plan pass, and RK-A01,
RK-A02 and RK-C01 to RK-C03 of the review.

- **Context:**
  - ADR-025 point 6 says that the command line sends no `Idempotency-Key`, so the server names a
    change by the change and the revision that runs.
  - A rollback moves the revision that runs. So a rollback whose answer was lost, sent again, had
    a new name, and made a second rollback. ADR-200 said that a key makes this exact, and that a
    later task gives `tadoru config rollback` one.
  - The server names a keyed command by the caller, the key and the change, with no revision in
    it (`09-http-api.md`). It answers a repeat of a row that landed with its first answer, joins a
    row that has not settled, and replays a refusal as `409 already-refused` (ADR-200 point 5).
- **Decision:**
  1. While a server runs, each run of `tadoru config rollback` makes one random
     `Idempotency-Key`, 16 random bytes after `config-rollback-`. It keeps the key in the process
     alone, and no message shows it. It sends the rollback with that key and no `If-Match` at each
     try, so a rollback still means "put this revision back over whatever runs" (ADR-025 point 5).
  2. It sends the rollback again with the same key, up to four tries a second apart, where the
     answer is lost, is a `503` other than `stopping`, or is a `500`. The key makes each of these
     safe: a try after one that landed gets the answer of that one, and a try after nothing was
     recorded is the first attempt of the name.
  3. On the first try, a `503 stopping` ends the run with the words of the server, because the
     server took no change. On a later try, a `503 stopping` and a `409 unfinished` end the run at
     once as an outcome that is not known: a try before can have landed. The command then says that
     the rollback can have landed, and that `GET /api/revisions` shows whether it did. It says the
     same where no try of the four settles.
  4. Any other answer settles the run: a success prints the revision that the server names, and a
     refusal prints the words of the server.
  5. A run never falls back to the path with no server. That path names a rollback by the revision
     that runs, which a try of this run can have moved.
  6. `config apply` and `config edit` keep ADR-025 points 5 and 6, as ADR-200 amends them.
- **Why it is safe:**
  - The key is made for one run and never from the change, so the trap of point 6 does not come
    back: two runs of the same rollback are two commands.
  - The server needs no change. The name of a keyed command holds the payload, so the same key
    with another revision is another command, and the command line never sends that.
- **Consequences:**
  - A new run after a run that died, or that gave up, has a new key. Where the first run landed, a
    new run makes a second revision with the same content. The message of a run that gives up says
    so, and so do `manual/cli.md` and `manual/troubleshooting.md`.
  - A `500` that lasts costs four tries and about three seconds before the run ends.

## ADR-320: The hourly counts are kept for 5 years by a setting, the top lists have a quarter of the size of the query log, and that size is a setting (amends `13-stats.md` "Retention: buckets outlive rows")

Decided 2026-11-02 by the maintainer, with `10-web-console/07-hourly-stats.md`. Findings G13 of the plan and HS-A05 of
the review.

- **Context:**
  - `13-stats.md` keeps every bucket for 400 days (`BUCKET_DAYS`), and the size limit of the query log is a fixed
    512 MiB that only the rows of `queries` give way to.
  - `07-hourly-stats.md` adds `stats_blocked`, a list of up to 1001 names an hour, beside `stats_domains` and
    `stats_clients`. Three lists can hold about 200 KiB an hour, so a year of them is larger than the limit. Nothing
    prunes them by size, so the rows would give way to them until no row is left.
  - The counts of an hour are small, about 2.5 KiB at most, and an operator asks about years of them ("how much did
    this network grow").
- **Decision:**
  1. `stats_retention_days` in `server.toml`, 30 to 3650 days, 1826 (5 years) by default, says how long the hourly
     counts and the lists are kept. It replaces `BUCKET_DAYS`.
  2. `retention_mib` in `server.toml`, 64 to 65536 MiB, 512 by default, is the most room that the query log and its
     statistics take. It replaces the fixed 512 MiB.
  3. The counts are pruned by age alone. A configuration where 5 years of counts, at 60 KiB a day, would pass a
     quarter of `retention_mib` is refused: `stats_retention_days x 60 KiB <= retention_mib / 4`.
  4. The three lists together keep at most a quarter of `retention_mib`. Past it, the lists of the oldest hour go from
     all three tables in one transaction, measured after a fold pass.
  5. The rows keep the rest. They give way by age and then by size as before, after the counts and the lists are
     held to their bounds.
  6. All three settings reload at once, and the next prune applies them. No migration.
- **Why a quarter:** the rows keep at least half, because they are what an operator reads to find out why a name
  failed. The counts are held to a quarter by point 3, and the default 5 years fit it. A quarter of the lists holds
  about two months at the size of a busy home, which covers the day, the week and the month that the console draws.
  The share is fixed and not a setting, so it follows `retention_mib` and adds no setting to get wrong.
- **Consequences:**
  - An old range keeps its counts and loses its names to `other`, oldest first. `top-blocked` answers `exact: false`
    for it.
  - On a busy server the rows reach back less far than `retention_days`, as today, because they give way.
  - The prune reads `dbstat` over the three lists every five minutes, 128 MiB at most at the default.
  - A restore keeps the file as it is, and the restored configuration prunes it at the next start.
  - `top` and `top-blocked` answer an object with the list and `names_since`, the oldest hour that still holds
    names, so a reader can say how far back the names reach. The maintainer chose the new field on 2026-11-02.
- **Superseded in part by ADR-323:** the consequence that the prune reads `dbstat` over the three
  lists every five minutes. Each write of the lists keeps a count of their pages, and the pass reads
  it. `dbstat` measures them only where the count is not known.

## ADR-321: A restore onto a machine that holds no journal of a zone passes a thaw that the restored revision records for that zone (amends task 19e of `12-zone-replication/01-serial-witness.md`)

Decided 2026-11-03 by the maintainer (decision 118), in the review of task 19e (A-19E-001).

- **Context:**
  - A thaw is recorded in the record of the revision that it makes (`ConfigGeneration::thaws`), and a start appends
    it to the journal of the zone. While the journal does not hold it, the write path refuses every change, the
    revision of a restore too (`ConfigManager::waiting_thaw`). An archive carries no journal.
  - Task 19e first refused, before the mark, every restore whose restored revision records a thaw that no journal
    here holds. On a new machine that is every archive of a revision that a thaw made, even one taken long after
    the thaw was appended on its node. Athena's case of a disaster: a node whose last change was a thaw dies, and
    the operator restores its newest archive onto a new machine. That archive is refused, and so is every newer one,
    since none is newer. The only way left is an older archive, which loses changes, or a change made on a node that
    is gone.
- **Decision:**
  1. Where no journal file of the zone stands in the state root, the check of a restore passes the thaw of that
     zone (`ConfigManager::unheld_thaws_of`).
  2. The revision of the restore, the `Adopt` that records it after the files, passes such a thaw too
     (`ConfigManager::no_waiting_thaw_for`), so the restore finishes and its mark clears.
  3. The revision that the restore records holds no thaw, so nothing waits after the restore. The thaw itself is
     not replayed: no journal is there to take it. The start then meets the zone as it meets any zone whose journal
     is gone: it stops the zone as freeze-uncertain until `tadoru zone journal settle-freeze` states its freeze, and
     then the zone serves its restored files. A restore onto a new machine fences its witness rows as ever
     (ADR-317), so `tadoru zone witness accept` or `raise` comes first.
- **Scope:** only a zone with no journal file here. Where a journal of the zone is here and does not hold the thaw,
  the refusal of 19e stays: a start first where a start here appends this very thaw, else an archive of another
  revision. Every other change keeps waiting for a thaw as before.
- **Consequences:**
  - A new machine takes any archive of a revision that a thaw made. The files of the restored revision are what the
    thaw put in place, so the zone serves them once its freeze is stated.
  - A node whose journal of the zone was deleted by hand takes the archive the same way, and its zone meets the same
    stop of a gone journal.
  - The write path holds one more rule for `Adopt`. A first boot never meets it, since no revision runs then.

## ADR-322: After a new history of an apex, an IXFR gets the whole zone until the deadline passed and the zone serves a serial ahead of every serial that a secondary can still hold of the old history (amends ADR-195 point 6 and ADR-177 point 4)

Decided 2026-11-03 by the maintainer (decisions 120, 121 and 122), with task 14b of
`12-zone-replication/03-ixfr.md`. Finding IX5P-005 of the plan pass of task 11, and IX14B-P-001 to
IX14B-P-003 of the plan pass of task 14b.

- **Context:**
  - ADR-195 point 6 sends the whole zone for every IXFR of an apex until the time of `reset`,
    `accept` or `raise` plus the largest EXPIRE that the apex served. A secondary that is cut off
    drops its copy by then.
  - A secondary that can reach this node checks the SOA, finds a serial equal to its own or behind
    it, and keeps its old content. RFC 1034 section 4.3.5 restarts its timers at each such check, so
    the deadline does not bound its copy. Once the new history serves the serial that it holds and
    moves on, it asks for the differences from that serial. After the deadline it gets a difference
    of the new history, and applies it to the old content.
  - A cut-off secondary can come back before the deadline, keep its copy the same way, and so
    outlive it too. So no deadline covers a serial that the mark leaves out (IX14B-P-001).
  - RFC 1982 order is not total across two histories. Being ahead of the highest old serial alone
    is not enough: an old history longer than half the circle holds serials that the new history
    reaches.
  - A build before this one pruned a quarantine row at its deadline, so the serials before the first
    serial of a witness row can be unknown. `accept` and `raise` lift a fence or a lost history,
    whose old serials this node does not know.
  - A secondary that refreshed only while the served serial was behind its own keeps its copy after
    the served serial moves ahead, so the served serial being ahead now proves nothing about what a
    secondary holds (IX14B-P-002).
- **Decision:**
  1. Each quarantine row holds an arc of RFC 1982 serials, from `old_first` forward to `old_last`:
     every serial that a secondary can still hold of the old histories of its apex. The arc from 1
     to 0 holds every serial.
  2. A `reset` of a covered row takes, with the arc that stands, the first and the last serial of
     the row: the shortest arc that holds both. A row is covered where it is `Served` and its apex is
     not in the table `uncovered` of `serials.sqlite`. Every row that stood before this decision is
     there, and so is each row that an import adds or changes, each mark of `uncovered` that a
     restore brings, and each row that the first start of the witness seeds, whose zone served
     serials before it that no row holds (decision 122). A `reset` of any other row, `accept`,
     and `raise` with no statement set every serial. `raise <apex> <serial> --old-serials A..B`
     sets the arc A to B, in place of the arc that stands: the operator states that every serial
     that a secondary of the apex can hold, reachable or cut off, lies there. It refuses an arc
     that spans 2^31 - 1 steps or more, one that does not hold the last serial of the row before
     it, and one that leaves out an end of a standing arc that some serial passes.
     Each of these commands takes its apex out of `uncovered`.
  3. A serial is ahead of an arc where the arc spans fewer than 2^31 - 1 steps, from `old_first`
     to `old_last`, and the serial is ahead of both of its ends. Then it is ahead of every serial
     of the arc. No serial is ahead of a longer arc.
  4. A publish of the apex is `Fresh(WholeZoneTime)` unless the deadline of ADR-195 passed and both
     the zone before and the zone after are ahead of the arc. So no difference starts or ends at a
     serial of the arc. The deadline stays as a second bound.
  5. A quarantine row goes where its deadline passed and no witness row stands at its apex: no zone
     served there since the command, so each secondary failed every refresh for the largest EXPIRE.
     Any other row stays until a command replaces it, and counts against the limit of 100,000 rows.
     This replaces ADR-177 point 4.
  6. A restore keeps, for an apex on both sides, the shortest arc that holds both arcs.
  7. Each line that names an arc that no serial passes, of 2^31 - 1 steps or more, names
     `tadoru zone witness raise` with `--old-serials`.
  8. The intent of a command holds the arc before and after, and the stated arc, as version 3, and
     its fingerprint covers them.
- **Rejected:**
  - The deadline alone, as ADR-195 had it (IX5P-005).
  - Ahead of the highest old serial alone.
  - The last serial alone for a reset, and for `accept` and `raise`. A serial that it leaves out
    outlives the deadline (IX14B-P-001).
  - A prune of a row once the served serial is ahead of its arc. A secondary that refreshed while
    the served serial was behind its own still holds its copy (IX14B-P-002).
  - A duty of the operator alone, a full transfer on every secondary after each command: no server
    can check it, and one forgotten secondary takes a wrong zone.
  - Differences wherever neither end of a difference is an old serial, before the zone is ahead. It
    sends differences sooner, and decision 120 did not choose it.
  - The end of the time written at a publish. A writer then writes the quarantine table, which only
    a command with the server stopped writes.
- **Consequences:**
  - `serials.sqlite` gains migration 5, the table `uncovered` with each witness row that stood,
    and migration 6, `old_first` and `old_last` of each quarantine row, every serial for a row
    that stood before it. `control.sqlite` gains a
    migration for the intent of version 3. `05-storage-layout.md` says so.
  - `config` keeps the arc beside each deadline, and checks the serials of the zone before and after
    at each publish, with no lock of the witness. `pipeline` does not change.
  - After `accept`, after `raise` with no statement, after a reset of a spent history, and after a
    reset of a row from before this decision, the apex sends whole zones until a `raise` with
    `--old-serials` names a range that it then serves past. A zone made again below its old serials
    sends whole zones until it serves past them.
  - Quarantine rows of apexes with a zone stay. Each apex holds one at most.
  - The commands, `tadoru zone witness list` and the line of the start name the arc.
    `manual/cli.md`, `manual/backup.md` and `manual/troubleshooting.md` change.
  - A secondary that holds a serial ahead of the one served, or equal to it, keeps its old copy,
    because it asks for nothing. The line of `reset` still tells the operator to start a fresh
    transfer on it.

## ADR-323: The share of the lists is measured by a count of their pages that each write of the lists keeps (amends ADR-320, the consequence on `dbstat`)

Decided 2026-11-04 by the maintainer (lane D, plan pass LM-P-001 to LM-P-004), with the measure of
the lists in `10-web-console/07-hourly-stats.md`.

- **Context:**
  - ADR-320 holds the three lists of the hours to a quarter of `retention_mib`, and says that the
    prune reads `dbstat` over them. The rows give way by size only after a measure has found the
    lists within their share (decisions 123 and 124).
  - `dbstat` reads every page of the trees. At the top of `retention_mib` the lists take 16 GiB,
    and one measure took 20 to 164 s on the writer thread, in the first pass after each fold, every
    five minutes (`99-reference/benchmarks.md`, 2026-11-04). The queue of 4096 rows drops rows after
    a few seconds of a busy log.
  - The share must count pages and not the bytes of the rows: a page that keeps one row stays, and
    pages sit from about a third full to full, so a count of bytes says less than the lists take.
- **Decision:**
  1. `stats_lists_pages` (migration 17) holds the pages of the three lists. Inside a transaction of
     the writer, `page_count` less `freelist_count` less the pointer-map pages and the lock-byte
     page is the pages of every b-tree, and a statement that writes one list table changes its own
     two trees alone. So each write of a list adds the change across it to the count, in the
     transaction of the write: the fold, the fold of an hour with no question, a purge, the prune
     by age and the cut. A rollback or a crash takes the count back with the write.
  2. The pointer-map pages are placed by the usable size, the page size less the bytes that the
     header of the file reserves at the end of each page.
  3. The pass compares the count with the share and reads no page of the lists. The cut takes the
     oldest hours one by one and counts the pages that each gives back, until the lists are within
     their share or `PRUNE_ROWS` rows of the three tables went.
  4. The count is not known after the migration that adds it, after a `VACUUM`, which repacks the
     trees and forgets the count before it, and after a write that would take it below zero. Then
     `dbstat` measures the lists once, and the count is known again. Where the file holds more than
     128 MiB of data, a thread of its own measures them, on a read snapshot that reads the count
     too, so the writer does not stop for it. The writes add their pages to the count meanwhile,
     and the writer adds the difference that the snapshot found. A measure from before a forget is
     not taken. Until the count is known, the rows give way by age and not by size; a measure that
     fails lets them give way by size and starts again at its minute (decision 123). In a smaller
     file the writer measures them, in about 0.1 s from the cache of the system and about 1.5 s
     from the disk. A writer that stops cancels the thread, which ends before its next tree or
     within 1024 pages.
  5. Rules that stand: the rows give way by size only after a measure within the share; a failed
     measure or cut lets them give way by size and tries again at its own minute (decision 123); the
     lists of an hour go from the three tables in one transaction.
- **Consequences:**
  - The pass reads one row where it read every page of the lists. A cut of one pass reads only the
    rows that it deletes, where it counted every row of the three tables.
  - The log says when a measure on its own snapshot starts and when it ends, with the time and the
    bytes. While it runs, the file can pass `retention_mib`, and the snapshot holds the
    write-ahead log.
  - A count that lost a change upwards stays too high, and the lists then lose names that fit.
    Nothing in a running server finds it. The tests compare the count with `dbstat` after every
    write of every writer, and every test that passes the step of the lists checks it too.
  - A later migration that writes a list table forgets the count in the same migration.
  - Rejected: a count of the bytes of the rows (it says less than the pages take); a `dbstat` of
    the pages that a write touched (it cannot be limited so); the lists in a file of their own (a
    transaction across two files is not atomic across a crash); a measure again on a timer (the
    stall again).

## ADR-324: A redaction of the query log clears its values and zeroes the pages that it frees, and a scrub of the free pages and the write-ahead log follows it

Decided 2026-11-04 by Zeus overnight, for the maintainer to confirm (lane E, plan pass SD-P-001 to
SD-P-008, review R-SD-001 to R-SD-003 and A-SD-001 to A-SD-010, overnight decision 27), with the
task of `10-web-console/06-query-log.md`, "Follow-up hardening".

- **Context:**
  - A redaction set the cleared columns to `NULL`, and SQLite left their bytes where they were: in
    the free space of each page that the update changed, in the overflow pages of the long paths
    that it freed, and in older copies of its pages in the main file and in the write-ahead log,
    until the log was cut. A backup copies free pages as they are, so an archive held them too.
    `state` set no `PRAGMA secure_delete`.
  - In the bundled SQLite 3.50.2, `secure_delete = FAST` zeroes the cell that a delete or an
    update drops and adds no write. It leaves a page that goes to the free list as it was, so it
    misses the overflow pages of a path. `ON` zeroes those too, at one more write for each page
    that it frees.
  - Neither zeroes all of the unused space inside a page that stays in use. A balance rebuilds a
    page and leaves gaps of old bytes in it, a free page that becomes a trunk of the free list
    keeps its old bytes, and an overflow page that a new row reuses keeps the tail that the new
    row does not fill (review R-SD-001 and A-SD-001, `sqlite3.c` `rebuildPage`,
    `allocateBtreePage` and `fillInCell`). Only a rewrite of the whole file clears that space.
  - The rows of a path go past a page of 4 KiB, because `MAX_PATH_TEXT` is 8192.
- **Decision:**
  1. The answer of `POST /api/queries/redact` means that the values are cleared from every row, and
     that the clearing is on the disk: its commit runs with `synchronous = FULL`. The route does not
     change.
  2. The transaction of a redaction runs with `secure_delete = ON`, so the cells that it drops and
     the pages that it frees are zeroed in that commit. Every other write of the query log runs
     with `secure_delete = FAST`, set before the migrations at each open. An open that cannot set
     it fails the log. The guard of the redaction sets back what the writer had, so a change to
     `ON` for every write is the setting of the open alone.
  3. After the answer, the writer scrubs the file: it gives back every free page with
     `incremental_vacuum`, 4 MiB at a time, and folds and cuts the write-ahead log. It runs between
     the batches of rows, up to 0.1 s of each pass. No page moves while a checkpoint without a
     wait finds a reader that holds the log, in the scrub, in the prune, in the give-back of the
     free pages and in the `VACUUM` of a file without auto-vacuum, so a read that holds the log delays the scrub and the size prune deletes no row for
     moved pages. A read that begins on a log that was just cut does not show at that checkpoint,
     so it can get one chunk of moved pages; after that, no page moves until it ends. A step that
     fails waits a minute. The scrub is owed in memory, after each redaction, failed or not, and at each start, so
     a crash before its end is scrubbed at the next start.
  4. The scrub ends with a log line, `dns_querylog_scrub_pending` at 0, and a count in
     `dns_querylog_scrubs_total`. `complete` means that the file has no free page and that the
     write-ahead log is cut. Where the file has no auto-vacuum, it ends `limited`: its free pages
     keep what earlier deletions left, and it says so.
  5. An archive holds the query log as the backup's copy of it ended, before the archive is
     written. The copy starts again when the log changes under it, so a copy that a redaction
     overtakes ends with the cleared log. A copy that ended before the redaction keeps the values,
     and a restore of it brings them back.
  6. Out of reach: the unused space inside pages still in use, which can keep copies of what a
     redaction or a prune cleared, in this build too (the third point of the context), and which a
     prune after the scrub can free with those copies in it; the blocks
     of the disk (a cut write-ahead log, a deleted staging copy, a snapshot of the file system, the
     remapping of an SSD, swap); and the temporary files of SQLite. The first one needs a rewrite of
     the log with the server stopped, which is an open task.
  7. `auth.sqlite` and the other stores keep the default of SQLite for now. Their deletions are an
     open task.
- **Consequences:**
  - The writer adds no write in its steady state. A redaction writes each page that it frees once
    more, and its scrub moves the free pages to the end of the file and cuts them off, so the file
    shrinks after it. `99-reference/benchmarks.md` has the measures.
  - The scrub at each start gives back the whole free list too, which the prune by age leaves for
    the rows to reuse. A start then writes about the free list once, and the file grows again with
    the rows.
  - The scrub runs on the one writer. A checkpoint after a long read can copy what that read held,
    as the checkpoint of the prune does today, and rows wait in the queue meanwhile.
  - While a read holds the log, the prune by size deletes rows and gives no page back, so the file
    keeps its free pages until the read ends.
  - The redaction has no check of its room. A full disk fails it, nothing changes, and the scrub
    cuts the log that it left. The check is an open task. Superseded in part by ADR-333: a
    redaction now measures its room first and refuses where the disk does not hold it.
  - Rejected: `ON` for every write (each prune would write each page that it frees once more, and
    the unused space inside pages in use would stay all the same); `FAST` and a scrub without `ON`
    (a backup between the commit and the end of the scrub copies the freed paths); a full `VACUUM`
    after each redaction (room for a second copy, and the writer held for the rewrite); a field in
    the answer that says whether the scrub ended (the route changes, and it needs a second read
    anyway); a checkpoint on a second connection (a `TRUNCATE` checkpoint holds the writer anyway,
    and a second writer breaks `03-config-store-and-api/08-state-stores.md`).
- **Superseded in part by ADR-328:** point 7. `auth.sqlite` zeroes what its deletes free and cuts
  its write-ahead log, and the other state stores zero the cells that they drop.

## ADR-326: A log line is dropped rather than hold the server where standard output does not take it (adds to ADR-083 to ADR-085)

**Points 1, 2, 4, 5, 6 and 7 are amended by ADR-339**: the log also writes to a ring of recent lines
and to a file. Each sink that can wait has a queue of its own. Kept as written, because this log is
append-only.

Decided 2026-11-04 by the maintainer (decision 129), for the open line of review R-NTS-001 in
`12-zone-replication/04-notify.md`. ADR-083 to ADR-085 choose what is logged and in what form, and
they stand. This decides how a line reaches standard output.

- **Context:** each thread that logged wrote standard output itself. A reader that stops reading,
  such as a log driver in its blocking mode, a paused terminal or a stuck collector, held every
  thread that logged: the start, the query path where it logs, NOTIFY, the updates and the stop.
  The thread of the signals logged too, so a second SIGTERM could not end the process, and only
  SIGKILL did.
- **Decision:**
  1. A line goes into a bounded queue in memory, of 16 384 lines and 8 MiB, and one thread, `log`,
     writes the queue to standard output. The bytes of a line are reserved before they are copied,
     and a buffer that grows reserves its old and its new size for the moment of the move. So the
     queue, the line being written and the copies being made stay inside 8 MiB together. The
     thread writes a descriptor of its own, with no buffer, and never `std::io::Stdout`, whose
     flush at the exit of the process could otherwise wait on a full standard output.
  2. Where the queue is full, the new line is dropped whole. The log never cuts a line it admits,
     and keeps the oldest lines rather than the newest. A thread that logs never waits.
  3. Every log line is best effort, at every level, the lines of the start, of the stop and of
     errors included. The audit rows of `auth.sqlite` and the command ledger are records, not log
     lines, and keep their guarantees. A record that must not be lost goes to durable storage,
     never to a class of log lines that waits.
  4. The thread of the log writes one `WARN` line with the count of what was dropped, once the
     queue has room again, on its own thread and outside the queue. The line obeys the level and
     the targets of the log. The count waits until such a line is written.
  5. The counter `dns_log_dropped_total{reason}` counts every line lost while the process runs:
     `queue_full`, `too_large`, `write_failed`, and `writer_gone` for the lines of a thread of the
     log that ended in a panic. Each reason is on the page from the start, at 0. It counts where
     the warning cannot: while standard output is blocked and while warnings are hidden. The lines
     that still wait at the exit are lost with no count.
  6. A stop gives the queue 2 seconds to reach standard output, and a second signal 500
     milliseconds. Past them, what waits is lost. The numbers are constants.
  7. A start whose thread of the log cannot start fails before it serves, with exit status 1.
     There is no fallback to a log that waits.
  8. The setup token on a terminal goes through the same queue, outside the log, and a full queue
     drops it. The file of the token holds it.
  9. Standard error is outside the queue: the message of a panic and the last error line of a
     start still write it at once, and can wait on a full standard error at the very end.
- **Consequences:**
  - The server and its stop never wait on whoever reads the log, and the second signal ends the
    process again.
  - Lines can be lost at a stalled reader, at a crash, and past the bound of a stop. A reader
    slower than a log at `trace` loses lines rather than slowing the queries.
  - Up to about 9 MiB more memory: 8 MiB of lines and about 1 MiB of slots of the queue. The
    buffer of each thread in which `tracing-subscriber` formats an event is outside that bound.
  - A test that reads the log of a built binary reads it after the exit, so it relies on the drain
    at each way out of the start. A new `std::process::exit` in the server path loses the queue.
  - Rejected: a queue that waits when full (it moves the wait, and does not remove it);
    `O_NONBLOCK` on standard output (unsafe code, or a flag on a descriptor that other processes
    share, which changes their writes); dropping the oldest lines (a lock across the queue, and
    the start of an incident is what an operator reads first); a class of lines that waits and is
    never dropped (it brings the wait back); a fallback to the old writer where the thread cannot
    start (it brings the stall back).

## ADR-327: A panic message and the last error line wait 1 second at most for standard error (supersedes point 9 of ADR-326)

Decided 2026-11-04 by Zeus, for the maintainer to confirm, for the open line of decision 129 (M4)
of the maintainer in `12-zone-replication/04-notify.md`. Point 9 of ADR-326 said that standard error is outside the
queue, so a panic message and the last error line of a start can wait on a full standard error.
This replaces that point. The rest of ADR-326 stands.

- **Context:** the default panic hook of std writes standard error on the thread that panics,
  before the unwind. So that thread still holds every lock that it took, and the hook holds the
  backtrace lock of std for the whole write. A reader of standard error that stops reading held
  the thread, its locks and every later panic for good, not for a moment. The last line of a start
  that failed held the exit, so the status 1 that a supervisor waits for never came. Under systemd,
  standard error and standard output are by default one stream to the journal, so the reader that
  ADR-326 is about holds standard error too.
- **Decision:**
  1. The server path installs its own panic hook. The hook and the last line of a start that
     fails go to one thread, `errors`, which writes a descriptor of its own for standard error,
     with no buffer and no lock of std. The subcommands keep the hook of std, because their reader
     is the person or the script that runs them.
  2. A caller waits for its own message to be written for 1 second at most. A panic does not wait
     at all where the write in progress began 1 second ago or more, so a reader that stopped costs
     each thread that panics one second at most, once. The last line waits its own second whatever
     else waits. The line comes after the drain of the log, as before.
  3. A message that is not written within its second stays in the queue and is written later
     while the process lives. The exit loses it, and no counter counts it.
  4. Nine messages at most are held at once, the one being written and those being made included,
     and each holds 64 KiB at most, its text formatted into that bound. A message that fits is
     whole. One past 64 KiB is cut, on a character, and ends with
     `[the message was cut at 64 KiB]`. The head comes first: the thread, its id, the place and the
     payload, then the backtrace. A message with no free slot is dropped before it is made, and is
     counted. The next message that is made says the count on its first line, and a count that
     waits at the exit is lost.
  5. The message keeps the form of std: `thread '<name>' (<id>) panicked at <place>:`, the payload,
     and the note on `RUST_BACKTRACE` on the first panic. `RUST_BACKTRACE` is read as std reads it.
     The short backtrace shows the frames that std shows, those between its two marks, so it holds
     no frame of the hook. A double panic gets no forced full backtrace, and the id is left out
     where the system gives none.
  6. A start whose thread `errors` cannot start, or that cannot get the copy of standard error for
     it, at a limit of open files, ends with status 1 and writes nothing, before the log starts. Writing the reason directly is the one way left, and it can wait for good.
- **Consequences:**
  - A thread that panics, its locks, and the exit of a start that failed wait for standard error 1
    second at most.
  - The bound is on the wait for standard error, not on the whole hook. The hook still allocates
    its message, captures and resolves a backtrace under the backtrace lock of std where
    `RUST_BACKTRACE` asks for one, and takes one mutex for a few steps. That is work on the
    processor, and no lock is held across a write.
  - Up to 576 KiB of memory for messages.
  - std still writes standard error itself, outside any hook, and those writes can wait: the
    message of a stack overflow in its signal handler, a panic inside a hook, a panic while
    panicking, a panic that cannot unwind, a panic in the cleanup of the runtime, and a failed
    allocation. Each of them ends the process with an abort once its write is done.
  - Rejected: saying why not, as point 9 did (the hold is for good, with the locks of the thread);
    `O_NONBLOCK` on standard error (under systemd it is the stream of standard output, so the flag
    would turn the writes of the log into errors, and on a terminal it stays after the exit); a
    pipe of our own in place of standard error, with a thread that copies it (`eprintln!` panics
    where the pipe is full, and a drain at the exit needs a count of what the pipe holds); a thread
    for each message (it can fail to start at the moment of a panic); the panic message through
    the queue of the log (standard output and standard error can have two readers, the thread of
    the log can be what panicked, and an event from the hook can come back into the subscriber or
    a lock that it holds).

## ADR-325: The fold reads its hours on a snapshot of its own thread, and the writer writes what it read (amends `13-stats.md` "Aggregation is a job, not a trigger")

Decided 2026-11-04 by the maintainer (item 26 a to c, decisions 141 and 142), with the task "A busy
hour does not stop the writer at each pass" of `10-web-console/07-hourly-stats.md` (plan pass
FS-P-001 to FS-P-006).

- **Context:**
  - A pass of the fold rebuilds each hour that has a new row from all its rows, on the writer
    thread, in one transaction. An hour of 1,000,000 rows took 11 to 16 s, and a busy hour that is
    still current paid it again at each pass of five minutes. The writer takes no row off its queue
    meanwhile, and the queue of 4096 rows drops rows after a few seconds of a busy log
    (`99-reference/benchmarks.md`).
  - The look for the hours that wait, `pending`, groups every row past the watermark before its
    limit. After a restart with a backlog, it is a long read too (FS-P-001).
  - The rules of the fold stand: a reader sees one bucket whole, with its lists, its tallies and
    the watermark; the percentiles, the devices and the lists are exact; the watermark never
    passes a row whose hour was not rebuilt from a state that holds it; nothing written puts back
    what a redaction cleared or a switch turned off; the writer is the only writer; a pass is
    idempotent.
- **Decision:**
  1. Every pass of the writer loop, every five minutes or at once after a pass that stopped at its
     bound, runs on a thread of its own, with a read-only connection that the thread opens. In one
     read transaction, the thread reads the watermark, looks for the hours that wait, and reads
     each hour. It writes nothing. Every pass with rows goes to the thread, a small one too. No
     estimate from the ids decides, because the ids say nothing of the rows of an hour (FS-P-002).
  2. The writer then writes what the thread read in one transaction, the publication: the
     buckets, the lists, the tallies, the change of the count of the pages of the lists (ADR-323)
     and the watermark. The lists count their pages in the layout of the writer's file at that
     moment. The watermark moves to the last row of the snapshot and never to a later one, so a
     row written after the snapshot waits for the next pass.
  3. The publication writes nothing where one of three checks fails: a redaction, a purge or a
     fold of the writer came after the start of the pass, whatever its answer; the watermark in the
     file is not the one of the snapshot; or the switches `store_names` and `store_clients` are not
     the ones that the read followed. The switches are read inside the write transaction, so a
     reload after that read comes after the publication. The answer is dropped, and the next pass
     starts at once.
  4. One pass runs at a time. A thread that cannot start is a warning, and the next pass tries
     again at its interval. The writer never runs the pass itself in its place.
  5. The log says when a pass starts, with the watermark and the hours, and when it ends: the
     hours, the ids that it covered, the time that it took, and whether it was written or dropped,
     and why. A publication that fails is a warning, and the next pass tries again at the interval.
  6. These still run on the writer: the publication, `fold_now`, the fold of the rows that wait
     inside a redaction of `client`, and the prune.
  7. The writer cancels the pass that reads at a redaction, a purge or a fold of the writer, before
     it runs, so the snapshot does not keep in the log what a redaction clears. A cancel sets a
     flag and interrupts the statement that runs. The thread reads the flag after its open, before
     each hour, and every 10,000 steps of SQLite inside each statement, through the progress
     handler of the `hooks` feature of rusqlite: an interrupt with no statement running is lost
     (FS-P-003). No pass starts until the thread of the cancelled one has ended, which proves that
     it closed its read transaction and its connection. A second cancel keeps that thread, so
     the stop still waits for it. The redaction does not wait for that end. No pass starts while
     its scrub is owed, for a minute at most, so the scrub ends before a new snapshot holds the log
     (ADR-324); the minute keeps a read of a route that holds the log from stopping the fold. A
     writer that stops cancels the pass and waits up to 5 seconds for its thread. A thread that
     has not ended by then, where its file or its scheduler is slow, is a warning: it holds a
     read-only connection alone and writes nothing, and it can outlive the stop.
  8. A snapshot holds the write-ahead log, and the prune by size counts the log (FS-P-004). The
     writer cancels a pass whose log grew past an allowance since its start, a sixteenth of
     `retention_mib` and 16 MiB at least, or that read for 10 minutes. The growth counts every
     holder of the log, a measure of the lists too (ADR-323), and cancels the pass alone. It is
     counted from the smallest size of the log seen in the pass, and checked before each prune. A
     pass that has answered is not cancelled. Once the thread ends, after a cancel or an answer,
     the writer cuts the log at once. After a cancel for the log or the time, the next pass waits
     its interval. A fold of the writer, `fold_now`, counts as the pass that is due. While a pass holds the log, no page moves for a cut of the lists either, as
     for the prune of the rows (ADR-324).
  9. While a pass holds its snapshot, the prune by size does not count the growth of the log since
     the start of the pass, up to the allowance (decision 141). The file can then pass
     `retention_mib` by the allowance, and no row gives way to the log that the pass holds. The
     deletes of the prune grow that log too, so a prune that counted it removed rows for its own
     deletes, up to 20,000 a pass, while the snapshot held. Past the allowance, the writer cancels
     the pass before the prune; a prune that still finds growth past the allowance counts only the
     excess that it found at its start, never the log of its own deletes, and a pass that is
     cancelled and still ends counts none of its log. So the rows that give way are at most the
     excess, and the file comes back under its size when the log is cut.
  10. The log says why a pass was cancelled, with the growth and the time. It warns once where the
      passes of one watermark are cancelled for the log or the time three times in a row, and once
      where rows wait and no pass was written for 30 minutes. It says when a pass is written again.
      The rate where the allowance stops the passes of a busy hour stays as it is (decision 142).
      At the default `retention_mib` it is an estimate from the measure on one machine, not a
      measured cancel. With the log of the inserts alone, it is about 1,800 queries a second,
      sustained. At that rate the file fills within the hour, so the prune removes old rows as new
      ones come, and its deletes grow the log too: the rate is lower, down to about 900 where a
      delete writes as much log as an insert (`99-reference/benchmarks.md`).

**On the disk, the first sentence of point 8 and point 9 are superseded by ADR-364**: the prune by size there counts
the pages in use and not the write-ahead log, so no row gives way to a log that a fold holds. The cancel of a pass past
its allowance stands, because it ends the hold. In memory both points stand. Kept as written, because this log is
append-only.

- **Consequences:**
  - The writer stops for the publication alone, one transaction of up to 24 hours of lists. A
    bucket is as old as the last publication. Redactions that repeat drop the passes, and delay
    the buckets with no bound, and so does a log that reaches its allowance at each pass: at the
    default size, a sustained rate of more than about 900 to 1,800 queries a second, by the
    estimate of point 10. A larger or an adaptive allowance is an open task.
  - A thread holds its read snapshot for the length of its read, so it holds the write-ahead log,
    as the read of a route does. The scrub of a redaction (ADR-324) waits for its end, which the
    cancel brings within one statement. While it reads, the file can be over `retention_mib` by
    the allowance.
  - A pass holds what it read in memory until its publication: 24 hours of 3,053 rows of lists at
    most.
  - Rejected: the steps of a fold on the writer (each step is a stall, and a bucket must be
    whole); an exact state kept per hour as the rows come (a second fold, which a redaction must
    clear too); histograms per bucket (the percentiles are not exact); an index alone (the read is
    still every row of the hour); a bound on a pass by its ids, with the small passes on the writer
    (FS-P-002); a fold on the writer where the thread cannot start (it brings the stall back); an
    interrupt from the writer at each turn in place of the progress handler (a statement that
    starts between two turns runs to its end); holding the prune while a pass reads (the file then
    passes `retention_mib` with no bound); the prune as before under a snapshot (it removes rows for
    the log that its own deletes write).

## ADR-328: `auth.sqlite` zeroes what its deletes free and cuts its write-ahead log after each, and the other state stores zero the cells that they drop (supersedes point 7 of ADR-324)

Decided 2026-11-04 by the maintainer (decision 144), for the task of
`10-web-console/06-query-log.md`, "Follow-up hardening" (plan pass AZ-P-001 to AZ-P-010).

- **Context:**
  - Point 7 of ADR-324 kept the default of SQLite for every store but the query log. A delete then
    left the bytes of its rows in the free space of their pages, in the pages that it freed, in
    the older version of each page in the main file until a checkpoint, and in the old frames of
    the write-ahead log until a writer reuses them. A backup copies the newest version of every
    page, free pages included, so an archive held those bytes too.
  - `auth.sqlite` holds the one secret worth an attack there: the argon2id verifier of a password,
    which allows an offline guess at a password that a person may use elsewhere. A deleted account,
    an old password and the setup mend leave one. A session row holds a SHA-256 verifier and the
    forgery token in plain text, and a token row holds a SHA-256 verifier. Neither gives anything
    once its row is gone, and they sit in the same pages.
  - `secure_delete = ON` zeroes the cells that a delete drops and the pages that it frees, at one
    more write for each freed page. `FAST` zeroes the cells alone, at no write of its own. Neither
    clears the unused space inside pages still in use (ADR-324, the third point of its context).
    Only a rewrite of the file clears it, and a rewrite of a running store needs room, a pause of
    its writer and a stable `seq` of the account history (AZ-P-002, AZ-P-004, AZ-P-005).
- **Decision:**
  1. `auth.sqlite` opens with `secure_delete = ON` at every open. Each call that deletes a row or
     replaces a verifier cuts the write-ahead log after its commit, with
     `PRAGMA wal_checkpoint(TRUNCATE)`: the removal of an account, a new password, the setup mend
     and redemption, the end of a session, the prune of the sessions that ran out, the revocation of
     a token, and the end of every session in a restore. The cut folds the newest version of each
     page into the file and empties `auth.sqlite-wal`.
  2. The cut never waits. It runs with no busy timeout, so a reader that holds the log makes it
     answer at once. A cut that does not end leaves the change as it committed, and marks the cut
     pending. The server tries the cut again at its start and every 60 seconds, wherever the cut is
     pending or `auth.sqlite-wal` is not empty. So it also cuts what a `tadoru accounts` command
     or a process that stopped left behind. No page moves: the store runs no `VACUUM` and no
     `incremental_vacuum`.
  3. The gauge `dns_auth_log_cut_pending` reads 1 while the log of the file holds frames that the
     last cut of the server could not take, and 0 after a cut. It speaks for the file of its own
     node, and the server sets it at its start once its metrics are installed. One `WARN` line marks
     each move to pending, with the reason of the cut that did not end, and one `INFO` line marks
     its end. The line says that the log was not cut, not that it holds a deleted row: a login
     leaves frames too. `tadoru accounts` says on standard error, and `tadoru restore` in its
     report, where its own cut stays pending, with its reason.
  4. The promise has three parts, and the manual names each. When a call returns, the row is gone.
     The cells and the freed pages hold zeros in the newest version of each page, which is what a
     backup after the call copies. After the cut, the file holds that version and the log is empty.
  5. Out of reach, and said in the manual: the unused space inside pages still in use, until a
     rewrite of each state store with the server stopped (the open task of `06-query-log.md`); the free
     pages that a build before this one left; an archive whose copy of `auth.sqlite` ended before
     the delete, because the cutoff is the end of that copy, as point 5 of ADR-324 says for the
     query log; the blocks of the disk, as point 6 of ADR-324 says; and the history of the
     accounts, which keeps account names, actor names, recorded display changes and token
     identifiers by design.
  6. `control.sqlite`, `serials.sqlite` and `record_times.sqlite` open with `secure_delete = FAST`.
     They hold no secret (ADR-012). FAST zeroes the cells that a delete drops, and adds no write.
     The pages that a delete frees, the overflow pages of a long payload included, keep their
     bytes. So do the space inside live pages and the old frames of the log. `owner.sqlite` holds
     no rows. `telemetry.sqlite` stays as ADR-324 says. Phase 15 chooses the setting of
     `leases.sqlite`.
  7. Each store names its setting at its open, and the open has no default. An open that asks for
     a setting and reads another fails.
  8. A peer node. Accounts are cluster state on a file of each node, and sessions are the node's
     (ADR-023). The setting and the cut live in `AuthStore`, so a node that applies a removal
     through it, as a secret command of the clustering phase will, zeroes and cuts its own file,
     with its own pending state. No node can clean the file of another.
  9. What a held reader lets the log hold. While a reader holds the file, the log grows by the
     writes of the store alone, the few pages that each login, logout or prune changes, because no
     page moves and the cut runs no copy of its own. The store sets
     `journal_size_limit` to 1 MiB, so a log that a long reader let grow goes back to 1 MiB at
     most at the next reset of the log by SQLite, even where a cut never ends.
- **Consequences:**
  - A logout, a prune or a revocation adds one checkpoint of a small file. A prune that frees whole
    pages writes each page once more. A login adds nothing, and is cut at the next tick.
  - The cut pauses the writer. It holds the lock of the store and the write lock of SQLite while it
    copies the log into the file and syncs both, as the automatic checkpoint of SQLite does every
    1000 pages. A request that reads an account waits for that. The copy is what the log held since
    the last cut, so its length follows the writes made while a reader held the file. Moving the
    reads of the accounts off the workers of the runtime is an open task.
  - A reader that holds `auth.sqlite` for long, such as a backup in its copy, keeps the cut
    pending until it ends. The tick then cuts it.
  - The feature file of the replication of accounts, in the clustering phase, must test the
    setting and the cut on a node that applies a removal.
  - Rejected: a `VACUUM` after a removal and at each start (decision 144: it moves pages, needs room
    for a copy, holds the writer that the request path waits for, and renumbers a `seq` without an
    explicit key); `ON` for every store (each prune of the ledger would write each freed page once
    more, for data that is no secret); a cut that waits for readers (it holds the request path);
    one warning with no gauge (a log line is best effort, ADR-326).

## ADR-331: The times of one version of a zone can change (corrects point 12 of ADR-307)

Decided 2026-11-05 by the maintainer, from the review of task 6 of the record times
(`09-authoritative-zones/07-zone-types.md`, Athena RT6-001).

- **Context:** point 12 of ADR-307 says that for one version the times of `modified_at` change only
  after a failed write, a repair or a restart. The version is a digest of the zone id, its files and
  its head. A rollback, or a hand edit that undoes a change, puts back the same files, so the version
  is the same again. But the change and its undo each wrote new rows, so the records of that version
  now show the time of the undo, and a record with no row can gain a time. A failure of the writer
  stops the times for the process too, which is not a failed write of one zone.
- **Decision:**
  1. The times of one version of a zone can differ between two reads. Causes are a rollback or a
     hand edit that brings back the same records, a failed write, a failure of the writer, a repair
     and a restart.
  2. A client never caches a time by the version or by the entity tag. The tag stays the records
     version, as point 12 of ADR-307 says, and the route still answers no `If-None-Match`.
  3. The rest of point 12 stands.
- **Consequences:** `manual/zones.md` and the text of `GET /api/zones/{id}/records` say so. No code
  changes.

## ADR-329: Each hourly bucket counts its answers in 42 bands of time, so a range of hours has its percentiles within a band (amends `13-stats.md` "Aggregation is a job, not a trigger" and "Latency is percentiles, not an average")

Decided 2026-11-04 and 2026-11-05 by the maintainer (decisions 150, 151 and 159 to 164), with the
task of the percentiles of a range of `10-web-console/07-hourly-stats.md` (plan pass RP-P-001 to
RP-P-007). It keeps ADR-320 as it is.

- **Context:**
  - Each bucket keeps the exact 50th, 95th and 99th percentiles of its hour. Exact percentiles do
    not add, so no figure of a range of hours can come from them. The Response time card of the
    console gives the newest hour alone for that reason.
  - `13-stats.md` chose exact percentiles over a histogram per bucket, because a histogram gives
    approximate figures. That choice was about the hour, and it stands for the hour.
  - The rows of a range are gone after 30 days, or sooner by size, so a read of the rows cannot
    give the figures of a range either.
  - ADR-320 holds the counts of a day to 60 KiB, `Retention::COUNTS_PER_DAY`, and the configuration
    refuses bounds where the counts would take more than a quarter of `retention_mib`. The worst
    hour was an estimate. Measured on the path that the current hour takes, keys that join and
    leave across the passes and counts that grow, the types and the codes in their rowid tables
    took the counts of an hour to 2,842 bytes, over the 2,560 of the budget, with the bands of time
    (`99-reference/benchmarks.md`, "The counts of the worst hour").
- **Decision:**
  1. Each bucket also counts its questions in 42 bands of time: under 100 µs, eight bands a decade
     up to 10 s, and 10 s or more. The lower edge of a band is inside it, and its upper edge is
     not. The questions are those of the exact percentiles.
  2. The bands are one blob a bucket, `stats_hourly.bands` of migration 18: a version byte, then an
     unsigned LEB128 count for each band, with the zeros at the end left out. The decoder takes only
     what the encoder writes, and a blob it refuses is no bands. An hour of 2^31 questions or more
     keeps none, so a blob holds 176 bytes at most. An hour with a negative time, which only a
     damaged file holds, keeps none either: its exact percentiles answer the size of that time.
  3. The fold counts the bands in one walk of the times of the hour, in the snapshot that counts
     it, and writes them in the upsert of the bucket, in the publication of ADR-325. No backfill: a bucket of an older build gets
     bands only when a new row lands in its hour.
  4. Migration 18 copies `stats_qtypes` and `stats_rcodes` into tables without a rowid, with the
     room check of the copy of migration 10, so the counts of an hour stay within the budget of
     ADR-320 with their bands: 1,478 bytes in the worst case (decision 168). The fold rewrites them
     in place too (decision 164). A test that `cargo test` runs measures the worst hour on the
     bundled SQLite, on the path of the current hour, and fails past `COUNTS_PER_DAY / 24`.
  5. A read of a range adds the bands of its hours and answers, for each of the three shares, the
     band of the nearest rank of `13-stats.md`. The exact percentile of the same answers is inside
     that band. `GET /api/stats/latency` gives the three, over any range of hours, with the count of
     the answers that they cover and the oldest hour with bands. The exact percentiles of each hour
     stay in `GET /api/stats/hourly`.
- **Why:**
  - An hour keeps its exact figures, and a range gets figures that are exact to a band, over the
    whole history of the buckets.
  - A blob of about 40 bytes in a typical hour fits the budget. One column a band did not: 42
    columns took 2,542 bytes an hour in the worst case, written once.
  - The bands are part of the row of the bucket, so the fold, the prune and the clear of an hour of
    updates handle them with it, and nothing of a redaction or a purge reaches them.
  - A route of its own leaves the answer of `GET /api/stats/hourly` as it is, so the contract stays
    at 3 (ADR-020), and its bound of 744 hours does not bound the figures of a range.
- **Consequences:**
  - The hours from before the migration are left out of the figures of a range, and so is any hour
    whose blob does not read. The answer says how many questions it counts and from which hour,
    and covered hours can have gaps.
  - The figures have the width of a band: two finite edges differ by at most 34 %. An answer under
    100 µs has no figure finer than "under 0.1 ms", and one of 10 s or more none finer than "10 s
    or more".
  - The fold reads the times of each hour once more: the fold of an hour of 1,000,000 rows took
    12.1 s, against 11.6 s before, and one live count of two hours of 30,000 rows 0.31 s, against
    0.29 s. One sum below each edge in the statement that counts the hour took them to 15.1 s and
    0.38 s, and was dropped.
  - The counts of an hour have 1,082 bytes of margin left in the worst case. A new count of an hour
    passes the test of point 4 first.
  - The upgrade copies the types and the codes of every hour once, and needs free space of twice
    their pages; with less, the query log does not open, as for the copy of migration 10.
  - Rejected: one column a band (past the budget); a table of the bands (about 350 bytes an hour);
    fewer bands (decision 151 asks for about 40); a raise of `COUNTS_PER_DAY` (a `server.toml` at
    its edge would no longer be read, and the maintainer kept the budget); a rewrite in place alone
    in rowid tables (2,842 bytes on the path of the current hour); a field of `GET /api/stats/hourly`
    (it answers a list, and a change of it breaks every reader).

## ADR-330: `tadoru rewrite` copies each state store with the server stopped, checks the copy row by row, and renames it over the store (completes point 6 of ADR-324 and point 5 of ADR-328)

**Points 1, 2 and 8 are amended by ADR-340**: in memory mode the rewrite works on the telemetry
store at its effective place, and its copy and its room are on that mount. A rewrite whose copy
does not fit refuses, and every row stays. Kept as written, because this log is append-only.

Decided 2026-11-04 by the maintainer (decision 144, its questions Q1 to Q7 as the plan pass of
Codex answered them, and decision 152), for the task of `10-web-console/06-query-log.md`, "A
command that rewrites each state store with the server stopped" (plan pass RW-P-001 to RW-P-010).

- **Context:**
  - SQLite leaves copies of old values in pages still in use: the gaps of a page that a balance
    rebuilds, a free page that comes back as a trunk of the free list, the tail of an overflow page
    that a new row reuses. Neither `secure_delete` setting clears them (ADR-324, the third point of
    its context). ADR-324 point 6 and ADR-328 point 5 left them out of reach "until a rewrite of
    each state store with the server stopped". A release before those ADRs left more: rows that it
    pruned, columns that it cleared, verifiers of removed accounts in free pages, and the old
    spelling of the names that migration 11 of the query log folded.
  - A full `VACUUM` in place needs room for two copies, writes a temporary copy outside the state
    root, and may number again the rows of a table with no `INTEGER PRIMARY KEY`. The `seq` cursor
    of `GET /api/accounts/history` is the `rowid` of `account_changes`, which has none.
  - A store can be in write-ahead logging with frames that a killed process left, or in
    rollback-journal mode, and another process can hold it open: an account command, a `sqlite3`
    shell. A copy renamed over a store while a writer can still commit to the old file loses that
    commit in silence.
- **Decision:**
  1. `tadoru rewrite [--only STORE]...`, with `STORE` one of `auth`, `control`, `serials`,
     `record-times` and `telemetry`, repeatable. Without it, every store, in that order. It needs
     the server stopped: it takes the lock of the state root, refuses the mark of a restore, and
     takes `auth.gate` and `auth.lock` exclusive where `auth.sqlite` is chosen, in the order of a
     restore (ADR-176). The claim, the mark and the locks go through the descriptor of the opened
     root (`/proc/self/fd/N`), and after its open the claim must be on the file of that root, which
     this process must hold open (maintainer decision 178). The path that the operator gave must
     still name that root once they are held. Run as root over a root of another user, it refuses
     before any lock or sweep. It never makes a root. It asks for
     no confirmation, because every row stays.
  2. The copy is `VACUUM INTO` a file `<store>.rewrite` that the command makes first, empty, at
     0600, with `O_EXCL` and no link followed, under the descriptor of the root that it opened with
     no link followed. Then the copy is flushed and takes the name of the store by an exchange,
     `renameat2` with `RENAME_EXCHANGE` (decision 178). It first moves to an aside name with
     `RENAME_NOREPLACE`, so a file that took that name is never replaced (decision 191). The aside
     name holds the identities of the store and of the copy and the BLAKE3 digest of the copy as it
     was checked. The file that had the name of the store goes where it is the held store. Where
     another process put it there, it goes back only where the copy, under an exclusive lock of
     SQLite, still has that digest and no journal or log beside it; otherwise both files stay. The
     directory is flushed after. Linux, as the server is.
     The room is about one copy, inside the state root, and no copy of a secret store goes outside
     it: the connection uses `temp_store = MEMORY`, and the check sorts nothing.
  3. One connection holds the source with an `EXCLUSIVE` lock from before the copy to after the
     rename: `main.locking_mode = EXCLUSIVE` before its first read, `journal_mode = TRUNCATE`,
     which folds a log into the file with `synchronous = FULL`, and `BEGIN EXCLUSIVE; COMMIT` for a
     file that was in rollback-journal mode. No other process can then read the store, write it, or
     open a journal or a log of it. The journal of 0 bytes that the hold leaves is unlinked while
     the lock is held, and `TRUNCATE` keeps the close of the old file from deleting a journal by the
     name of the store, which is then the journal of the new file. The directory is flushed after
     the side files of the source go, because SQLite deletes the log with no flush of its own.
  4. The check runs on the held connection, with the copy attached: `integrity_check` for
     `auth.sqlite`, `control.sqlite`, `serials.sqlite` and `record_times.sqlite`, and `quick_check`
     for `telemetry.sqlite` (decision 152); the page size, the user version and the
     `application_id` of the source, incremental auto-vacuum and no free page; the same objects in
     the schema; and every table row by row, each row with its rowid or its key, in the order of
     its b-tree. The bundled SQLite keeps every rowid in `VACUUM INTO`. A later one that numbers the
     rows again makes the rewrite refuse, and loses nothing. A full `VACUUM` in place of
     `auth.sqlite` still needs `account_changes` to get a key of its own first.
  5. The store must be at the newest schema of this build, hold the tables of its store and the
     `application_id` that its store writes. An older schema is refused until a start brings it up,
     because a migration that rewrites rows after the rewrite leaves new copies. The query log
     forgets the count of the pages of its lists in the copy alone (ADR-323).
  6. A copy that a rewrite left, and its side files, are deleted by the next rewrite and by the
     start of the server under its claim, whether the store is there or not: a copy of
     `auth.sqlite` holds verifiers. A file held aside goes where it is the old store, or the copy
     with its digest unchanged under its lock. It goes back to the name of the store where it is a
     file of another process beside a copy with its digest unchanged. Otherwise both stay. The
     store is then unresolved: a rewrite refuses it, and the start of the server stops before any
     store opens (decision 191). The sweep of `auth.sqlite` runs under the gate and the lock of the
     accounts, at the start too, because an account command can write the copy.
  7. The first refusal stops the run. A refusal says what it left: unchanged before the hold, the
     same rows after it, or after the rename a name that points at a file the rewrite did not
     check, a name that could not be read, or a flush of the directory that failed. The run lists
     the stores that it rewrote, the one that refused, and the stores that it did not reach.
  8. The promise: after a store is rewritten, its file holds the rows of the store and its schema,
     with no free page, no unused space with an old value, and no write-ahead log. Every row stays,
     with its rowid, so sessions, tokens and the cursors of the history stay valid, and the history
     keeps the names by design. Out of reach: the blocks of the disk that held the old file, which
     the rename frees with their bytes; snapshots of the file system; archives taken before, which a
     restore brings back; and the copies that later writes leave.
- **Consequences:**
  - The server is stopped for the copy: about the time to read and write each store once. A
    progress line on standard error comes every 5 seconds for a copy past 64 MiB.
  - The inode of each store changes. No lock or link of the state root names one.
  - A store is in rollback-journal mode after its rewrite, and its next open sets write-ahead
    logging again, as every open does.
  - What the command trusts (decision 191): its own process, and the folders of the state root
    and above it. Its checks of identities find an accident, such as a directory moved by hand,
    and another command of this server. A hostile process that can write those folders, which is
    the user of the service or root (ADR-172), can still swap a file or a directory between two
    steps. That is outside the promise of the command, and no check claims to keep it out.
  - No test cuts the power. The tests kill a process at each gate, make each flush and the rename
    fail, and hold the order of the steps. `docs/99-reference/manual-tests.md` names the power cut.
  - Rejected: a check of the name of the store right before a plain `renameat` (another process
    can put a file there after the check, and the rename deletes it with its rows, RW-R2-001); the
    locks by a path, even one with no link in it (a directory above the root that moves sends them
    to another root, RW-R2-002); a `VACUUM` in place (twice the room, a copy outside the state root, the rowids of a
    table with no key); a migration that gives `account_changes` a key first (a durable change of a
    secret store for what the row comparison guards); `journal_mode = DELETE` for the hold (its
    close deletes the journal of a writer of the new file); a shared lock of the source after the
    switch (a writer takes `RESERVED` and commits to the old file after the rename, RW-P-001); a
    comparison of the sets of rowids (two entries can swap their values, RW-P-003); going on after
    a refusal (the next store would run on a root whose cause is not known).

## ADR-332: A stub zone that holds a trace of a journal of a primary takes no change but its deletion, from every writer (adds to ADR-072 and ADR-079)

Decided 2026-11-05 by the maintainer (decisions 171 to 174 and 190), for the open line of
`12-zone-replication/02-axfr.md` that took the rule of decisions 14, 130 and 137 past `PATCH`
(review r-stb4, plan pass SR-P-001 to SR-P-009, review SR-001 to SR-005 and SR-A-001 to SR-A-011).

- **Context:**
  - A stub reads no journal, so a start replays nothing under its id, and nothing says what a
    journal there holds: a freeze, or updates that a primary made again would replay. Decision 14
    refused every change of the settings of a stub with any trace of such a journal, and decision
    130 built it for `PATCH /api/zones/{id}` alone. A rollback and a restore still changed such a
    stub, and a ledger damaged by hand could hide a trace.
  - A journal can have history in the ledger with no row of `journals` that names its zone, by
    supported writes: a restore that keeps a journal and puts back an older ledger, then a
    statement of its freeze state or updates appended to it; and the rows of `journals` from before
    migration 5, which name no zone. The prune of the ledger drops the places of updates and the
    zones of their commands after 7 days, and a backup carries no journal, so a restore onto
    another machine can leave such history with nothing that names its zone.
- **Decision:**
  1. A trace of a journal under the id of a stub is a freeze state that is not free, a file in the
     place of its journal, a row of `journals` that names the zone, a statement of its freeze
     state, or history that point 2 counts. A look that fails is a trace. One look serves every
     writer.
  2. History of a journal that the ledger holds with no row of `journals` that names a zone is tied
     to a zone by a statement that binds it, by the zones of the commands of its places, by
     the link of the journal that replaced it, or by the header of a journal file of the state
     root, read before the rule of a legacy row. History tied to the zone of the stub is its
     trace. History tied to another zone alone is none. History that nothing ties counts for every
     stub, unless it is a row of `journals` from before migration 5, which counts for none: a known
     gap, so that a machine restored from an old archive keeps its stubs.
  3. The writer of a zone records the row of its journal, with the zone of its header, at its
     first write to a journal that the ledger holds no row of, or whose row names no zone
     (decision 190). No migration: a journal that takes no write keeps the history it has.
  4. A stub zone of the running revision that holds a trace takes no change of its files from
     `PATCH`, a hand edit or a rollback (decision 171). Its deletion always passes and keeps the
     journal, and a rollback that drops it or leaves its files byte for byte passes. `PATCH` refuses
     a request equal to the files too, because its answer of no change would say that the change
     was taken (review R-SN-001). The kind of a zone is read from its `zone.toml` alone, so a stub
     whose other files do not read is still one, and a zone whose `zone.toml` does not read counts
     as one where a trace stands. Each refusal is `422 /problems/invalid-configuration`, a rollback
     of a stub over a frozen journal included, which answered `409 /problems/zone-frozen` before
     (decision 174).
  5. The way out of each refusal is the deletion of the stub, then the writer again: `tadoru zone
     delete` while the server runs, or a rollback to a revision that does not hold the stub with
     the server stopped. A rollback after it makes the zone again, through the checks of a new
     zone. A stub made again under the id holds the same journal (decision 137). No refusal of a
     stub names a thaw, a cut, a remake or a statement of a freeze state, which take no stub.
  6. A known limit, as the one of 2026-10-19 in `09-authoritative-zones/06-freeze-thaw.md`: a build
     from before this rule can stage a rollback that changes such a stub, then crash before the
     flip. The start of this build finishes that generation without the check, because its staged
     row holds no payload to check (decision 173). Only a crash in the upgrade from such a build
     leaves one.
  7. A restore holds the rule of point 4 before its mark: one that changes such a stub, or turns it
     into a primary, is refused, and one that drops it or holds it byte for byte goes on. A stub
     over a journal that ends in a freeze gives a warning where the restore drops it or keeps it,
     because the adoption of the restored revision settles its generation before it projects it,
     and a stub adds no zone to that replay, so nothing holds the files of the stub. A first run
     that cannot judge the stubs of the running revision is refused (review SR-001).
  8. A run of a restore that finds the mark of an unfinished restore of the same archive makes the
     refusals of point 7 warnings (decision 173). The first run judged them before its mark, or a
     build without them ran it, and the server does not start under the mark, so a refusal there
     would leave no way forward.
  9. The refusals of the serial witness at a restore name a way out that the running kind of their
     zone allows. A thaw, a cut, a remake and a statement take a primary zone of the running
     revision alone, so for a stub, or an id that holds no zone, the words name a restore of an
     archive that does not hold the zone, or a primary made at the id first with the server
     running, which takes the journal back, after which a run again names the way out of a
     primary.
- **Consequences:** `crates/state` reads the history of point 2 (`ControlStore::unmatched_journals`)
  and records the row of point 3 (`ControlStore::record_found_journal`), and `crates/config` reads
  every trace in one place (`command/stub_trace.rs`). The deletion of the journal of a deleted
  zone, a parked task of `09-authoritative-zones/10-dynamic-updates-later.md`, must end each source
  of point 1 for its journal, point 2 included. `manual/troubleshooting.md`, `manual/zones.md`,
  `manual/cli.md` and `manual/backup.md` say what each writer does.

## ADR-333: A redaction of the query log measures what it can write first, and refuses where the disk does not hold it (adds to ADR-324)

Decided 2026-11-05 by the maintainer (decisions 169 and 186 to 189), with the task "A check of the
room of a redaction" of `10-web-console/06-query-log.md` (plan pass RC-P-001 to RC-P-008). The
number is to confirm at landing.

- **Context:**
  - A redaction rewrites about the whole table: each page of the rows and of the index of the
    column goes to the write-ahead log once, and `secure_delete = ON` (ADR-324) writes the pages
    that it frees too. A log of 2 GiB wrote 2 GiB of log (`99-reference/benchmarks.md`).
  - Where the disk fills on the way, SQLite rolls the redaction back, so nothing is lost. But the
    disk of the state root holds `control.sqlite`, `auth.sqlite`, `serials.sqlite` and the leases,
    and the refusal said only that the disk was full. The migrations that rewrite rows refuse with
    their figures instead.
- **Decision:**
  1. A redaction measures what it can write inside its transaction, after a checkpoint and before
     its first write, the fold of a redaction of `client` included, and refuses where the disk does
     not hold it. The refusal writes nothing and records no redaction.
  2. The figure is a sum of upper bounds: the pages of `queries` and of the index of the column
     once, the pages of that index again as new pages, the lists that a purge drops, `stats_kept`
     and the fold of the waiting hours for `client` (each hour with full lists of the longest keys
     in the quick figure, and of the keys of its rows in the exact one, written and freed), the
     pointer-map pages and the `-shm`, the growth of the file at the checkpoint, one chunk of the
     scrub at three pages a moved page, and a margin of 8 MiB.
  3. A quick figure reads the header and a few seeks of the indexes, each a query of its own, and
     counts the rows of the waiting hours up to a bound. Where it does not fit, an exact measure of
     the trees and of the waiting hours, with no statement that sorts, runs for 5 seconds at most;
     past that, the quick figure decides (decision 186). The free space is read again just before
     the decision, whatever the first reading gave, and a second reading that fails leaves the
     first. Each disk is judged on its own.
  4. The temporary files of SQLite count too, on the disk of SQLite's temporary directory: 64
     bytes a row for the `UPDATE` of either column, and the sorts of the fold of `client`, over
     every waiting row and over the rows of one hour, the larger of the two. A refusal names that directory where it is another disk, and a disk that
     cannot be read leaves the temporary files unchecked, with a warning (decision 188).
  5. The route answers 507 `no-room` with both figures (decision 187). Where the free space cannot
     be read, the redaction runs without the check, with a warning.
- **Why:** a request to delete data stays honest: it either clears or says, with figures, why it
  did not, and it cannot fill the disk that the other stores share. A bound from a few seeks keeps
  the common case fast; the exact measure keeps a nearly full disk from refusing a small redaction;
  its time limit keeps the writer from stopping for minutes.
- **Consequences:**
  - A redaction can be refused on a nearly full disk, and the data that it would clear stays. The
    first figure is about twice the log without its lists, and the exact one about the size of the
    rows of the log.
  - The check holds the writer for up to 5 s more on a nearly full disk, and rows wait meanwhile.
    Superseded in part by ADR-335: the first figure of a redaction of `client` walks the rows that
    wait, with a cooperative budget of 2 s, whatever the free space, and points 2 and 3 count the
    fold as ADR-335 says.
  - The figure is of one moment: another process can still fill the disk after it, and SQLite then
    rolls the redaction back, as before. The temporary directory is found in SQLite's own order; a
    build of SQLite with another order is outside the check.
  - Where the route gives up after 20 seconds, it answers `still-clearing`, and the log holds the
    refusal.

## ADR-334: A record carries a comment and an expiry time, and a zone clock that a restart cannot fool drives the expiry sweep (supersedes part of ADR-069, ADR-095 and ADR-156, and adds to ADR-070, ADR-082, ADR-087, ADR-094, ADR-150, ADR-157, ADR-194 and ADR-195)

Decided 2026-11-05 by the maintainer, with `11-console-parity/01-zone-editing.md` (the seven
decisions of its "Decisions" section, the Codex plan pass r0 and the review r1 of Athena on the
draft). Zeus decisions 202 and 203 give the names of the zone clock.

- **Context:**
  - The console of the reference server has six zone functions that Tadoru lacks:
    - a comment on each record
    - the removal of a record at a time that the operator sets
    - the replacement of a set in one step
    - the addition of a zone file to a zone that exists
    - the serial scheme of a new zone
    - the lifetime of an NS set

    Phase 06 and phase 07 of the console wait for them.
  - ADR-069 says that its two marks are the only extension of the file format. A comment and a mark
    of an expiry time break that rule.
  - An expiry sweep that reads the wall clock deletes records early after a forward jump or a
    restart. ADR-156 refused a hold kept in memory for aging, for the same reason. Its clock, in
    points 9 and 10, is parked in task A6a of `09-authoritative-zones/10-dynamic-updates-later.md`.
  - A zone that takes dynamic updates refuses every revision of its files, so a merge of a zone file
    cannot be a revision (ADR-150).
- **Decision:**
  1. **The comment and the marks.** The comment on the line where a record ends, after its marks,
     is the comment of the record. This holds for a served record and for an `;off` line. The zone
     carries the comment of its SOA across each move of the serial. `;expires=<time>` is a third
     mark, after `;off` and `;refreshed=`, read only in a zone with `record_expiry`. It follows the
     form of `;refreshed=`, and the order on a line is fixed: `;refreshed=`, then `;expires=`, then
     the comment. So the text after the marks is data of the record. This supersedes the decision
     bullet of ADR-069 "Both marks are exact text at the start of a comment. Any other comment is a
     comment", and its last consequence. The marks `;off`, `;refreshed=` and `;expires=` and the
     comment of a record are the extensions of the file format, and `manual/zones.md` names them.
     It amends ADR-156 point 5 for the order of the marks. A mark of its own for the comment was
     refused, because it hides the notes that operators wrote by hand. A file beside `records.zone` was refused, as ADR-069 and ADR-022 refuse it.
  2. **`record_expiry`.** The key of `zone.toml` turns the expiry times of a zone on. Only a zone
     with `record_expiry = true` reads the mark `;expires=`. In any other zone the text is a comment.
     A revision that turns it on, a rollback included, is refused over an expiry time at or before
     now. A revision that turns it off is refused while the zone at its head holds an expiry time. A
     rollback to a revision without it clears the expiry times in its transaction. So no file of
     today deletes a record by itself. A migration at the upgrade was refused for its states. A mark
     tied to the form of aging was refused, because it is easy to confuse.
  3. **An off record.** A record turned off keeps its expiry time and its comment, and the sweep
     removes it at its time.
  4. **The notes in the journal.** A frame of the journal gains an optional section of notes. This
     adds to the frame of ADR-070 and supersedes the promise of ADR-156 point 2 that the format
     does not change. A frame with no note is byte for byte the frame of today. A section with a
     count of 0 is damage, so each frame has one form, and ADR-171 point 2 holds: each field
     writes again to its own octets. A frame that changes no record keeps its serial, whatever its
     times and its notes. So a change of notes alone through the API moves the head of the journal
     and keeps the serial, which supersedes ADR-095 Decision 1 point 4 and extends ADR-156 point
     3. Such a frame is no reason for NOTIFY and no difference of IXFR, which extends ADR-156 point
     17 and adds to ADR-195. The digest of the witness leaves the notes out, as it leaves out the
     times of aging, which adds to ADR-194.
  5. **The bound.** The bound of ADR-094 counts the octets of each comment and 3 more, and 32
     octets for each expiry time.
  6. **The apex.** The apex keeps one NS record with no expiry time, as a rule of the zone for every
     writer.
  7. **The zone clock.** The clock half of ADR-156 points 9 and 10 lands before the graces of aging,
     under the name of the zone clock. The expiry sweep reads it. A hold kept in memory was
     refused, because a forward jump and a restart then delete records early. The state is
     `STATE_ROOT/aging.clock`. It fails closed for a zone with `record_expiry`, which widens the
     condition of ADR-156 point 10, and the condition for a kept generation that records
     `aging_since` stays with A6a. A record whose time falls after the last time of the file and at
     or before now waits for the outage rule of expiry: one quiet hour with the clock gate
     `Synchronized`, or the resume. Expiry has no grace after that. The graces and the per-zone fields of aging stay parked in A6a. The resume is
     `POST /api/zone-clock/resume` and `tadoru zone clock resume`, and the gauge is
     `dns_zone_clock_held`. These replace the names `POST /api/aging/resume`,
     `tadoru zone aging resume` and `dns_aging_clock_held` of ADR-156 points 9, 10, 15 and 18, none
     of which is built. The resume sits outside `/api/zones/{id}`, because `clock` is a valid zone
     id. The kernel's word on the socket proves an operator for it, as ADR-156 point 15 decided,
     so the list of ADR-087 point 1 gains `POST /api/zone-clock/resume`.
  8. **The sweep as a writer.** The expiry sweep is a writer of its own, of the origin `expiry`, on
     the zone clock, as ACME and aging are writers of their own origins (ADR-082, ADR-156 point
     13). It is a third writer beside ACME and aging. It joins the writers that try an owed result
     first, which extends the closed list of ADR-095 Decision 6. The ledger forgets its commands 7
     days after they finish, as it does for the origins of ADR-157.
  9. **The record change.** `POST /api/zones/{id}/records` gains `replace` and `notes`, with the
     lifetime of a replaced set and the fingerprint `v4`. Rule 4 of the lifetime of an add to a new
     set takes `ns_ttl` first for the type NS. A request with no `replace` and no `notes` keeps the
     fingerprint `v3` and the octets of its answer, so a keyed repeat across the upgrade still
     matches. `tadoru zone change` gains `--replace`, `--comment`, `--no-comment`, `--expires` and
     `--no-expires`. This supersedes ADR-095 Decision 1, for the lists of the payload, Decisions 2,
     3 and 4, Decision 6, for the row of a key and its outcomes, and Decision 11, for the options
     of the command.
  10. **The import into a zone that exists.** `POST /api/zones/{id}/records/import` merges a zone
      file through the journal path, with its own admission, a `kind` and the counts in the row of
      its key, and with the notes resolved against the zone. A merge as a revision was refused.
      A restore closes its keys as it closes those of a record change, which extends ADR-095
      Decision 10. Its `If-Match` takes the records version. The kernel's word on the socket proves
      an operator for it, so the list of ADR-087 point 1 gains
      `POST /api/zones/{id}/records/import`, beside the import `PUT /api/zones/{id}/import` of
      ADR-150. The command `tadoru zone import` gains `--merge` and `--merge --replace-sets`.
      A replace through it still sends the entity tag of the zone as `If-Match` (ADR-150
      Decision 9), and a merge goes to the new route.
  11. **The zone file of a new zone.** It stays on `PUT /api/zones/{id}/import?name=`, which gains
      `serial`. `POST /api/zones` gains `serial` alone, because ADR-150 keeps a master file out of
      its JSON ("Why not a field of `POST /api/zones`"). The serial scheme of a new zone needs no
      ADR of its own, and this point only records the decision.
  12. **`ns_ttl`.** It is a key of `[zones]` and of `zone.toml`. It sets the NS set of a new zone
      and an NS record that the API adds to a new set without a lifetime. `GET /api/zones/{id}`
      reads it.
  13. **No downgrade.** No downgrade crosses this build, as for each migration of `control.sqlite`.
      This supersedes the supported downgrade of ADR-156 point 4, and its consequence "A downgrade
      takes the path of point 4", for a build that writes notes. The way back is the older binary
      on a fresh state root.
- **Why not:**
  - A hold of the clock in memory: a forward jump and a restart then delete records early.
  - A migration of the files at the upgrade: its states are many, and a file of today never deletes
    a record by itself under point 2.
  - The mark of expiry tied to the form of aging: the two are easy to confuse.
  - A merge of a zone file as a revision: a zone that takes updates refuses every revision of its
    files.
- **Consequences:**
  - The file format has the marks `;off`, `;refreshed=` and `;expires=`, and the comment of a
    record, which is text that the reader keeps. `manual/zones.md` names them.
  - A frame with a section of notes is damage to a build before this one. The way back takes the
    older binary and a fresh state root.
  - The clock half of A6a moves to tasks 16 to 18 of `11-console-parity/01-zone-editing.md`. A6a
    keeps the graces of aging, and A6c names the gauge `dns_zone_clock_held`.
  - A restore onto another state root has no `aging.clock`. A zone with `record_expiry` then holds
    the clock until the resume.
  - The resume route and its socket rule are a change of authorization, and the import route adds
    another. The review of each task reads them as such.
  - `manual/zones.md`, `manual/api.md`, `manual/cli.md`, `manual/configuration.md`,
    `manual/observability.md`, `manual/backup.md` and `manual/troubleshooting.md` change with the
    tasks of the feature file.

## ADR-335: The first figure of a redaction walks the rows that wait, and counts the fold whatever the switches (amends ADR-333)

Decided 2026-11-06 by the maintainer (decision 227), with the tasks of the waiting hours and of the
freed lists of `10-web-console/06-query-log.md` (reviews RC-R3-001 and RC-R3-002, plan pass
RG-P-001 to RG-P-009, decisions 217, 226, 228 and 229). The number is to confirm at landing.

- **Context:**
  - ADR-333 point 3 has the quick figure read the header and a few seeks. Its waiting hours were a
    range of time from the first waiting row, and the fold rebuilds the hour of every waiting row,
    wherever the clock put it.
  - ADR-333 point 2 counts the fold with full lists. The lists that it counted followed the privacy
    switches, but the fold clears all three lists of an hour of updates alone, and a reload of the
    switches does not wait for the writer.
  - ADR-333 says that the check holds the writer for up to 5 s more on a nearly full disk. A walk of
    the waiting rows holds it on every disk.
- **Decision:**
    1. Amends point 3. The quick figure of a redaction of `client` reads the times of the rows that
     wait, in the order of their identifiers, at most 65,536 rows with a budget of 2 s, and follows
     the passes of the fold over them: each hour of each pass is a rebuild. Past its bound or its
     time, it counts every hour of the log, each waiting row as a rebuild, and every row of the log
     in one hour, and the log says so.
  2. Amends point 2. Both figures count the fold whatever the switches, known or not. Each rebuild
     writes all three lists. The fold frees every list page that the file holds, or every live page
     where that count is not known, and what it writes: no bound for each hour holds the lists of
     an older build. Each rebuild changes the four count trees, an hour of updates alone too, at
     five pages a level of a tree as deep as the bits of the live pages.
  3. Amends the consequence on the writer. The walk holds the writer whatever the free space. Its
     budget of 2 s is cooperative: the walk checks it after each read and before it answers, so a
     walk past its time never counts as complete, but a read that blocks on the disk runs to its
     end, and the seeks in each hour that it found follow it with no limit of time. Where the quick
     figure does not fit, the exact measure holds the writer for up to 5 s on top.
- **Why:** the figure stays an upper bound of what the fold writes, whatever the clock did, the
  switches do and the history of the file holds, and the budget of the walk keeps a backlog from
  holding the writer long, though not for a strict time.
- **Consequences:**
  - The first figure of a redaction of `client` grows by the lists of the file, and by about 30 MiB
    a rebuild at pages of 4 KiB. On a nearly full disk the exact measure runs more often, and a
    measure that does not end in time refuses more often. Past the bound of the walk, the first
    figure can be far larger than the log, and the refusal names it.
  - `manual/query-log.md` and `manual/troubleshooting.md` say so.

## ADR-336: The API reads `auth.sqlite` off the workers of the runtime, 16 reads at a time, in a budget of 3 seconds a request (completes a consequence of ADR-328)

Decided 2026-11-05 and 2026-11-06 by the maintainer (decisions 207, 208, 210, 223 and 234), for
the task of `10-web-console/06-query-log.md`, "Follow-up hardening" (Codex AZ-001, plan pass
AR-P-001 to AR-P-012).

- **Context:** every request with a credential read the store on a worker of the runtime, twice:
  once in the guard of the role and once in its handler. The store has one connection under one
  lock. A cut of its log (ADR-328), a slow fsync, a slow read and a write of `tadoru accounts`
  beside the server each hold that lock for as long as they last. Each worker that read waited for
  it, and DNS, which answers on the same workers, waited too. `POST /api/setup`, an open route,
  read the token on a blocking thread with no bound, so a stranger chose how many reads waited.
- **Decision:**
  1. These reads of `AuthStore` by the API run on a blocking thread, through `auth::read`: the
     proof of a request in the guard, in the handler and in `GET /api/health`; the lists of the
     accounts and of the tokens, and the history; the account and the token that a change names;
     the state of setup; the first check of a setup token; and the account of a login.
  2. Outside it: the start of the server, and the reads inside the step of a write. One of those
     is the re-check of a setup token in the step that spends it, which holds a permit of the hash,
     so at most 4 of those run.
  3. At most 16 reads hold a place at once (`auth::Reads::AT_ONCE`). A read takes its place before
     it waits for a thread, and keeps it from its start to its end. A request that stops waiting
     gives back the place of a read that has not started, and that read never runs. A read that
     runs keeps its place until its call of the store ends, however long that is.
  4. The reads of one request wait 3 seconds in all (`auth::Reads::BUDGET`), shared through the
     task of the request, so the body and the change keep their room in `REQUEST_TIMEOUT`: 3, 10
     and 20 seconds, and 2 more for the answer of a change that did not settle. Past it, the
     request answers 503 `accounts-busy`, `dns_auth_reads_late_total` counts it by `stage`
     (`place`, `thread` or `read`), and one `WARN` line a minute at most says so.
  5. A try of a token or a session books the keys of its address before its read: its `/64` or its
     IPv4 address at 30 and its `/48` at 120, failures and tries in flight together. So a flood
     from a few addresses is cut before it reads (decision 234). The key of its identifier is
     checked before the read, so an identifier past its limit costs no read, and booked after the
     read, in one step with the verdict. So the requests of one credential at once are not refused
     as tries in flight (decision 223): a busy client with one token must not get a false 429, and
     the socket, which has no key of an address, would have given one. The guesses that are judged
     keep the same limits, because no await comes between the booking of the identifier and the
     verdict. A try whose read did not answer counts nothing.
  6. A proof keeps its order: the credential, its verdict and the forgery token, then the account.
     The verdict reads the clock after the read of the credential, and a session is judged again
     by the clock after the read of the account, so a session that ends during either read is
     refused.
  7. The store, its one connection, its lock and the cut stay as ADR-328 says. A read still waits
     for a write or a cut, on its own thread.
  8. `GET /api/health` on a TCP door with no credential answers that the server lives, with no read.
     With a credential, it answers 503 `accounts-busy` in a stall, and clears no cookie. The socket
     keeps its whole report (decision 208).
  9. The settle of the setup token after a change of an account, and the clean-up after a
     redemption, run in the blocking step of the change that they follow, after its commit.
- **Consequences:**
  - A stall of the store holds no worker. DNS answers that need only a worker go on. A full blocking
    pool still holds work that needs a blocking thread, such as a DNSSEC validation.
  - In a stall past the budget, every request with a credential answers 503, and so do a login and
    setup.
  - A burst at one identifier costs a read for each try that `check` lets through before its
    failures count, on the socket too. A burst from one address costs at most the limits of its
    address in reads at once: 30 for a `/64` or an IPv4 address, 120 for a `/48`. The 16 places
    bound how many of those reads wait for a thread at once, not how many reads a burst costs. The
    tries that are judged stay bound by the limits of `Attempts`, as before. The plan had kept the
    whole reservation before the read, and the tests of the dry run showed a client of 16 requests
    of one token at once refused with 429 as tries in flight with no stall at all.
  - More than 30 requests at once with credentials from one `/64` or IPv4 address, while the store
    is slow, answer 429 `too-many-in-flight` for the extra ones.
  - A read that runs can outlive its request. At most 16 do, and the shutdown of the runtime bounds
    the wait for them.
  - The writes have no bound of their own, as before.
  - A read connection of its own for these reads is a later task, only where
    `dns_auth_reads_late_total` shows stalls (decision 207).
  - Rejected: a read connection of its own now (it makes the server a reader of its own cut, and a
    slow disk still holds its thread); a thread that owns the store (the effect of the bound, with a
    rewrite of the store); `block_in_place` (no bound, and not on a current-thread runtime); a
    budget of 5 seconds and a `REQUEST_TIMEOUT` of 40 (it moves a limit that the manual gives,
    decision 210).

## ADR-337: A list file of a source is configuration and serves the bytes of its revision. An allow source cancels every block of its groups. `blocking.toml` turns blocking off (extends ADR-012, ADR-025, ADR-093 and ADR-150, and supersedes part of ADR-030, of rule 1 of ADR-012, of point 6 of ADR-025, of point 4 of ADR-093 and of point 9 of ADR-150)

Decided 2026-11-06 by the maintainer (decisions 246 to 252 and 258) and by Zeus (decisions 255 to
257 and 259 to 261), for `11-console-parity/02-allow-and-block-lists.md` (reviews AB-A-001 to
AB-A-029, AB-P-001 to AB-P-017 and AB-C-001 to AB-C-005). The number is to confirm at landing.

- **Context:**
  - The console needs uploads, allow sources, a built-in catalog, a durable blocking setting, and
    the import of entries. The import closes gap C10 of `99-reference/admin-portal-gaps.md`.
  - A list file is already part of a generation. The walk of the config root takes every regular
    file, and a hand-written `path = "blocklists/ours.txt"` names one. But `05-storage-layout.md`
    says that the config holds the source URLs alone, and the pass reads the file from the
    checkout, not from the generation.
  - The projection writes the checkout after the snapshot is published and the refresher is woken.
    So a pass that a revision wakes can read the file of the revision before. A hand edit that the
    watcher refuses is read too. A start serves a stored set with no look at the file. An upload
    makes each of these common.
  - ADR-030 walks a `path` source with `openat`, one step at a time, to close a race on the
    checkout. That walk reads the checkout, and the pass no longer reads the checkout.
  - A source blocks its names, and it allows a name only through its own `@@` lines. A published
    list of names to allow can only be typed in as `[[allow]]` entries, 10,000 at most.
  - Blocking stays off only until the next restart (ADR-032). The durable way is
    `bypass = ["0.0.0.0/0", "::/0"]`, which reads as a rule for some clients, not as a switch.
  - `tadoru blocklist import` refuses while the server runs, and no route does what it does.
- **Decision:**
  1. The list file of a source is configuration (decision 246). It is a file of the generation, in
     `blocklists/` of the config root. The upload writes it through the command write path
     (ADR-005), with its `[[source]]`, in one revision. The stage links an unchanged list file to
     the one of the generation before it, so ten kept generations hold one copy. The compiled set
     and its stored body stay state. This adds raw list text to the configuration of rule 1 of
     ADR-012, which names TOML files, by the rule of ADR-022: the list and the source that names
     it must commit, restore and replicate together. It replaces the rule of
     `05-storage-layout.md` that the config holds the source URLs alone. A list file at another
     path of the config root is configuration too, and the same text applies to it.
  2. A file under `blocklists/` has a bound of 16 MiB, `MAX_LIST_FILE_BYTES` (decision 247). That
     is the bound of a master file of a zone. A list file at another path keeps 4 MiB. Every
     other file keeps the bound that it has, and a master file of a zone keeps 16 MiB. The whole
     set keeps 256 MiB.
  3. A pass reads a list file from the generation of its revision, with
     `ConfigManager::file_of`, and not from the checkout. The read holds the bytes to the SHA-256
     digest that the manifest records (ADR-013). The publish compares the digest, and the
     deadline of a source stands for it, so a new file makes its source due at once. The load of a
     stored set at a start serves it only where the blake3 checksum of the file of the running
     revision is the checksum that the stored set records. This replaces the read of the checkout
     in `02-atomic-list-compilation.md`. The walk of the checkout by `blocklist-sources` no
     longer serves a list file. `file_of` reads the generation through the walk below a held
     directory that ADR-030 introduced, which follows no link and waits on no pipe, so the
     guarantee of ADR-030 stays. The binding of the stored set at a start lands before the
     read from the generation (decision 260).
  4. A read error under a revision that no longer runs is a stale generation (decision 259). The
     pass writes no record and keeps no deadline of its own. The source is read again under the
     snapshot that runs. Where the revision still runs, the error is real, and the source is
     `unreachable`.
  5. The check of `blocking.toml` refuses a `path` that the watcher skips, such as an editor's
     file, because no revision can hold it (decision 258). The message names the file and says to
     rename it. This is a new refusal of a key of today, and the upgrade notes say what it does.
  6. `action = "allow"` on a source reads every rule of its body as an allow rule, in the first
     allow tier, as `exceptions = "global"` does (decision 248). It cancels every block of the
     groups that use it. The built-in answers for the canary and the Private Relay names come
     earlier in the order, and it does not change them. `exceptions` on an allow source is
     refused. The floor and each report count the rules of the action. The continuity gate
     compares all four sets, as today. The fingerprint of a block source does not change, so no
     stored set compiles again at the upgrade.
  7. `enabled = false` in `blocking.toml` turns blocking off in each path of the blocking test,
     beside the switch in memory of ADR-032, which stays memory (decision 249). Blocking is in
     force where both say on. Each status, log line, label and metric names the state that it
     gives: the setting, the switch, or blocking in force. An enable turns the switch on, and says
     that the setting keeps blocking off. This amends the reason of `04-blocking-responses.md`
     that no durable setting exists. The sources stay current while blocking is off.
  8. The kernel's word on the socket proves an operator for `POST /api/blocking/import`, through
     `writer_or_socket`, for `tadoru blocklist import`, and for no other route of this feature.
     The rest of ADR-025 and ADR-093 applies unchanged: two uids, the role `operator`, a
     credential that arrives wins, the actor `uid:<n>`, and no such trust on a TCP door. The
     upload, the read and the delete of a list file have no command of the command line, so they
     take no socket (ADR-093 point 2). `tadoru blocklist import` departs from point 6 of ADR-025
     and point 4 of ADR-093, and it widens point 9 of ADR-150 past the zone import: it sends a
     random `Idempotency-Key` for each run, for this command alone. Gap C10 closes in this
     feature, and its work takes a high-risk review (decision 252).
  9. The upload takes the rules of a large body of ADR-150 points 7 and 8, at 16 MiB. Its command
     is named by what the request asks for, with the SHA-256 of the text in place of the text. A
     keyed repeat gets its first answer. The gates of a list file stay on, the continuity gate
     included, because a digest proves which bytes a revision holds and not that a person meant
     them (decision 251). A list that fails the continuity gate alone gets `409 list-shrinks`
     with the checksum of the body, and the same request with `accept=<checksum>` takes it.
  10. The catalog of known lists is a table built into the server, changed by a release (decision
      250). It holds the license of each list and a dated estimate of its size. The route fetches
      nothing.
  11. A keyed import that adds nothing records its command, as a keyed upload of the same text
      does. The answer with no command is for a request with no key alone (decision 261).
  12. Two names that an operator sees: the gauge `dns_blocking_setting_disabled`, and the label
      `action` on `dns_blocklist_rules` (decision 256). `/api/health` gives `blocking_disabled`
      while blocking is not in force for either reason (decision 257).
  13. The feature file lands as one file, with a size exception (decision 255).
- **Why not:**
  - Entries of the list in `blocking.toml`: they hold 10,000 names at most and lose the list that
    they came from.
  - A body in the state root: no backup and no other node carries it, so a restore onto a new
    machine and a node that joins a cluster both lose it (ADR-022).
  - A bound of 4 MiB for a list file is too small for a real list. A bound of 64 MiB makes each
    command read too much, because each command reads the whole configuration.
  - A place for an allow source after the operator's own blocks: it changes the test of every
    query, and it gives two kinds of allow rule two orders.
  - A refusal of the enable while the setting keeps blocking off: scripts run the enable after
    each change.
  - A catalog downloaded from the project: whoever controls it chooses the addresses that the
    console offers.
  - Gates off for every list file: the digest does not show the intent of a person.
  - Reading the checkout and checking it again: the race goes only when the pass reads the
    generation.
  - The import without a key, as the other commands of the command line: a retry with the same
    `If-Match` after a lost answer gets `409`, or reads as `unchanged`, and the operator cannot
    tell a landed import from one that never landed.
- **Consequences:**
  - A restore, a rollback and a cluster carry a list file with its source, because they were one
    revision. After a restore, the first pass compiles each list file again, with no request to
    the network.
  - The pass that an upload wakes reads the bytes of its revision. The gates and the accept decide
    whether it publishes them, and an accept that outlasts its deadline answers `202`. A hand edit
    serves after the watcher takes it as a revision. An edit that the watcher refuses never
    serves.
  - A deleted list file leaves its source with no file. Refresh cannot rebuild the set, a set that
    serves can go on serving, and a restart cannot load it. A rollback to a kept generation, or a
    new upload, brings the file back.
  - A linked list file is one file in many generations. A list file damaged on the disk is damaged
    in each kept generation that links it, and a rollback to those is refused, as for a master
    file of a zone (`09-authoritative-zones/04-zone-files.md`). Task 9 updates that paragraph.
  - A start reads each list file once, 256 MiB at most in all.
  - A config root of today with a source whose `path` the watcher skips does not start after the
    upgrade. The notes of the feature file and `manual/troubleshooting.md` give the way through.
  - An older build refuses `action` and `enabled` and a list file past 4 MiB. The feature file
    gives the steps of the way back.
  - `/api/health` gives `blocking_disabled` while the setting is false too. A monitor that alerts
    on it sees both states.
  - `manual/blocking.md`, `manual/configuration.md`, `manual/api.md`, `manual/cli.md`,
    `manual/observability.md`, `manual/query-log.md`, `manual/backup.md` and
    `manual/troubleshooting.md` change with the tasks of the feature file.

## ADR-338: The DNS client asks one server one question for an operator, within limits, and `tadoru dig` asks from its own process (supersedes part of ADR-043)

Decided 2026-11-06 by the maintainer (decisions 270 to 273) and by Zeus (decisions 278 to 280 and
341), for `11-console-parity/03-dns-client.md`. Zeus listed its decisions for the maintainer's
review. The reviews are DC-P-001 to DC-P-016, DC-A-001 to DC-A-021, DC-C-001 to DC-C-005 and
A338-001 to A338-011. The landing fixes the number.

- **Context:**
  - The console of the reference server has a DNS client: a person names a server and a question,
    and reads the answer. Gap E12 of `99-reference/admin-portal-gaps.md` asks for diagnostics.
  - With this route, for the first time, a caller makes this server send packets to an address that
    the caller chooses. `forwarders` names upstreams in a revision, which a person writes and a
    check reads. The route takes an address in each request.
  - `api` does not depend on `resolver` or on `pipeline` (`00-project/01-architecture.md`).
  - `dns_proto::ip_net::sendable` is the rule of the addresses that a query can go to. It refuses
    loopback, so on its own it refuses each listener of this server. It reads the IPv4-mapped form
    as the IPv4 address, and no other form of translation.
  - A network can translate an address to another one. NAT64 uses the well-known prefix of
    RFC 6052, the local-use prefix of RFC 8215, or a prefix of `rebind_nat64`. The 6to4 form of
    RFC 3056 holds an IPv4 address too. So do the compatible form of RFC 4291 and the translated
    form of RFC 2765 section 2.1, which RFC 6145 replaced.
  - ADR-043 says that, with validation on, every query that the server sends carries DO and CD. A
    person who tests a server asks for the bits that they choose. A reply of the DNS client never
    goes into the cache.
- **Decision:**
  1. `POST /api/dns-client` takes `operator` or `admin`, and a viewer gets `403`. The kernel's word
     on the socket does not prove a caller for it, by point 2 of ADR-093. It is a new power of a
     diagnostic tool, not the power of `forwarders`.
  2. The target follows `dns_proto::ip_net::sendable` for each attempt, through a pure rule in
     `tadoru_core::destination`. The IPv4 address inside a form of translation meets the IPv4
     rule. The forms are the well-known prefix of RFC 6052, the local-use prefix of RFC 8215 and
     the prefixes of `rebind_nat64`. RFC 6052 reads each of them. The forms are also 6to4, the
     compatible form and the translated form. The compatible form leaves out `::` and `::1`. Inside
     `64:ff9b:1::/48`, the four layouts that fit in a /48 must each pass, unless a prefix of
     `rebind_nat64` names the layout. Private addresses pass. The bound DNS listeners of this
     server on loopback pass for their own transport. The binary runs the rule before any packet,
     and `ask` runs it before each socket. `sendable` does not change.
  3. One query at a time and 60 in any minute, for the whole server, across every account, token
     and listener, with the burst taken. The task charges the window as it accepts a query. A
     target that the rule refuses charges nothing. Each query has one deadline, 15 seconds after it
     is accepted.
  4. The request holds the question and the target alone, never the octets of a message. A host
     name is looked up once, and the address is pinned. DoH sends `POST`, follows no redirect, and
     shows the status and the type of a reply that is not DNS, never its body. No field turns off
     the check of a certificate, which follows the strict profile of RFC 8310.
  5. The task writes one log line for each query, with no name where `store_names` is off, and no
     audit row.
  6. `tadoru dig` asks in its own process, with no rule of the route, and with every check of a
     certificate.
  7. The limits do not protect against a translated or routed destination, or a slow scan within
     the rate. The manual says so.
  8. The query carries the DO and CD bits that the person asks for, and an OPT record only where
     `edns` is true. This supersedes ADR-043 for the DNS client alone. ADR-043 still holds for
     every query of a resolution, whose reply feeds the cache.
- **Rejected:**
  - Any role for the route: a read-only account then makes the server send packets inside the
    network.
  - `tadoru dig` through the socket: it then fails while the server is broken.
  - A copy of the listeners in `ApiState` for the rule: a second copy of a set that the binary owns
    can lag it. The task of the binary runs the rule (decision 278).
  - A refusal of the addresses of the metadata services of clouds, such as `fd00:ec2::254` and
    `100.100.100.200`: each range also holds real DNS servers of networks (decision 279).
  - The layouts of 32 and 40 bits inside `64:ff9b:1::/48`: they put the `1` of the prefix into the
    IPv4 address, so they read `0.1.x.x` for every address (decision 280).
  - DO and CD on every query of the DNS client, as ADR-043 says: a person then cannot see what a
    server answers without them (decision 341).
- **Consequences:**
  - The route sends its query over a channel to a task of the binary, as the cache routes do.
    `resolver` holds the DNS client, and `core` holds the form and the rule of a target.
    `00-project/01-architecture.md` says so.
  - An operator can scan the private network at 60 targets a minute, one at a time, and every
    query is logged. A translation, a port forward or a relay that the rule cannot see is the
    firewall's to guard.
  - Inside `64:ff9b:1::/48`, the rule refuses some addresses that reach a public server, until the
    operator names the prefix of the network in `rebind_nat64` (decision 280).
  - `manual/dns-client.md`, `manual/api.md`, `manual/cli.md`, `manual/accounts.md`,
    `manual/observability.md` and `manual/troubleshooting.md` change with the tasks of the feature
    file.

## ADR-339: The log writes to standard output, to a ring of recent lines and to a file, and each sink that can wait has a queue of its own (supersedes the rule of `09-observability-skeleton.md` that the log has no file, and amends points 1, 2, 4, 5, 6 and 7 of ADR-326)

Decided 2026-11-06 by Zeus (decisions 281 to 284, 291 and 292), for
`11-console-parity/04-logs-and-stats.md`. The maintainer was away, and Zeus listed the decisions for
the maintainer's review. The reviews are LG-P-001 to LG-P-021, LG-A-001 to LG-A-023, LG-C-001 to
LG-C-006 and A339-001 to A339-012. The landing fixes the number.

- **Context:**
  - The console of the reference server reads the recent lines of the log of the server. Today the
    log goes to standard output alone, and the journal or the runtime of a container keeps it
    (`09-observability-skeleton.md`, "There is no file appender").
  - The thread `log` writes standard output (ADR-326). A reader of standard output that stops
    reading stops the thread, so a ring or a file fed by that thread stops at the moment an operator
    needs it.
  - A line can hold the names of accounts, the addresses of clients and the paths of files. A line
    of a reply in another case names the question whatever `store_names` says.
- **Decision:**
  1. The pipe carries events, the plain text of the setup token, and barriers, as three kinds. The
     setup token goes to standard output alone (ADR-326 point 8).
  2. The thread `log` distributes each event to the ring and to a queue for each sink that can wait,
     and never waits. Each queue has a bound in items and a budget in bytes, and a full queue drops
     the line for its sink alone. The ring takes a line under a lock that the thread only tries,
     with a short backlog. A read of the ring has a bound of its own. The log takes about 34 MiB at
     most.
  3. A stop drains through barriers, under one absolute deadline.
  4. The ring keeps 10,000 lines or 4 MiB, in `api`, and `GET /api/logs` reads it for an operator or
     an admin, two reads at a time, with cursors of an epoch. No command uses it, so no socket.
  5. A file for each day in `STATE_ROOT/logs/`, owner-only, off by default, kept for `log_file_days`
     and within `log_file_mib`, best effort.
  6. `log_resolution_errors` drops four events through the target `resolution`. `log_local_time`
     writes the zone of the machine, through the `time` crate that exists. `jiff` is not added,
     because `time` does the work. It comes in only where a test shows that `time` cannot do it.
  7. The reasons of `dns_log_dropped_total` gain `stdout_full`, `file_full`, `file_write_failed` and
     `ring_busy`. A stalled standard output moves from `queue_full` to `stdout_full`.
  8. As it turns on, the file writes the lines of the start that the ring holds, up to a boundary
     that the distributor draws, and then the live lines after it. A panic message is never in it
     (ADR-327).
  9. The line of a reply in another case follows `store_names`.
- **What it changes of ADR-326:** point 1, because the thread `log` now distributes and the thread
  `log-out` writes standard output. Point 2, because the ring cuts a line past 64 KiB. Point 4,
  because the thread `log-out` writes the warning, once its own queue has room. Point 5, for the new
  reasons. Point 6, because a stop drains through barriers. Point 7, because two threads must start
  and a third can.
- **Rejected:** a file that the thread `log` writes itself, because a stalled disk then stops
  standard output and the ring. A route that reads the file, because the ring answers the console
  and the file is the operator's to read.
- **Consequences:**
  - A stalled reader of standard output stops neither the ring nor the file.
  - An alert on `reason="queue_full"` no longer fires for a stalled standard output. An alert on
    `stdout_full` takes its place, and `manual/observability.md` gives one for each reason.
  - `STATE_ROOT/logs/` joins the state root, of the node, in no backup.
  - `api` holds the ring, and `00-project/01-architecture.md` says so.
  - `03-config-store-and-api/12-privacy-levels.md` says what the route of the log holds.
  - `manual/observability.md`, `manual/configuration.md`, `manual/api.md`, `manual/accounts.md`,
    `manual/query-log.md` and `manual/troubleshooting.md` change with the tasks of the feature file.

## ADR-340: The telemetry store can live on a verified memory mount (supersedes part of the layout of ADR-012, adds to ADR-036, and amends points 1, 2 and 8 of ADR-330)

Decided 2026-11-06 by Zeus (decisions 285 to 287, 289, 290 and 295), and narrowed 2026-11-07 by Zeus
(decision 345), for `11-console-parity/04-logs-and-stats.md`. The maintainer was away, and Zeus
listed the decisions for the maintainer's review. The reviews are LG-P-001 to LG-P-021, LG-A-001 to
LG-A-023, LG-C-001 to LG-C-006 and A339-001 to A339-012. The landing fixes the number.

- **Context:**
  - The layout of ADR-012 keeps `telemetry.sqlite`, the query log and the statistics, in the state
    root (`00-project/05-storage-layout.md`). Rule 4 of ADR-012 says only that they live in
    `telemetry.sqlite`. The console of the reference server can keep its statistics in memory alone.
    Then the server writes no query log and no statistics to the disk.
  - The packaged unit makes `/run/tadoru` at every start and removes it at every stop
    (`RuntimeDirectory=tadoru`), so a store there goes with a restart.
  - Two state roots can share one runtime root, which `api::bind` calls a known misconfiguration.
  - ADR-036 keeps the runtime directory of a container, with the socket of the API, on the layer of
    the image. A directory there cannot be mounted by a second container.
  - ADR-330 rewrites a store inside the state root, and asks for no confirmation, because every row
    stays.
- **Decision:**
  1. `telemetry_storage = "memory"` puts `telemetry.sqlite` in the runtime root, where the start
     verifies a memory file system with room. Where it does not find one, telemetry is off, and DNS
     runs. There is no fallback to the disk.
  2. The effective place is in `STATE_ROOT/telemetry.place`, and every reader of the store reads it.
  3. `telemetry_memory_mib` is the room of the mount. The data takes three quarters of it, and the
     rule of ADR-320 point 3 holds on that bound. The writer measures the files of the store before
     each batch, and writes no row past the allowance. The check refuses only a change of
     `node.toml`. A change of `server.toml` that does not fit a node turns telemetry off on that
     node, with the reason.
  4. In memory mode, a copy migration at a start that does not fit the room drops the store and
     starts it empty, with a log line and the reason in the health. A `tadoru rewrite` that does not
     fit refuses, names the room that it needs, and keeps every row (decision 345). A redaction that
     lacks room is refused, as ADR-333 says.
  5. The store is in a directory of its own state root, `telemetry-<id>`, so two installations never
     share or delete one store. `ramfs` is refused, and the room counts the store that the mount
     holds.
  6. The packaged unit keeps the runtime root from a stop to the next start, so a restart keeps the
     store, and a reboot loses it.
  7. The start after a change opens the new place first, and only then deletes the copy at the old
     place, by name, under checks of owner and identity. `telemetry.place` holds the pending
     cleanup, with the old identity, until the old copy is gone. So the next start finishes a crash
     or a failed deletion. `telemetry.place` is written atomically, and a file that does not read
     deletes nothing.
  8. A backup, a restore and a rewrite follow the effective place. No archive holds
     `telemetry.place` or `logs/`, and a restore writes the place of a store that it installs.
  9. In a container, memory mode needs a `tmpfs` at `/run/tadoru` that is private to the container:
     `--tmpfs`, or a `tmpfs:` entry of compose, and never a named volume. The mount must be writable
     by uid 65532.

**Point 8 is amended by ADR-365 and ADR-368**: a backup, a restore and a rewrite take the query log only in the state root.

**Point 7 is superseded by ADR-363**: the server never deletes the old copy. After a change it
reports the copy, and the pending record ends once the copy is gone. Kept as written, because this log is append-only.

- **What it changes of ADR-330:** point 1, because in memory mode the rewrite opens the telemetry
  store under the held directory of its effective place, not under the state root. Point 2, because
  the copy and its room are on that mount. Point 8, because the promise holds at that place. A
  rewrite there still keeps every row, or refuses.
- **What it adds to ADR-036:** memory mode puts the socket on the mount of point 9. A named volume
  can be mounted by a second container, which then reaches the socket.
- **Rejected:** a fallback to the disk where the mount fails, because a memory mode that writes to
  the disk breaks the reason for the setting. The statistics alone in memory, apart from the query
  log: one store with one code and one fold is simpler, and the place is the one change. A rewrite
  that drops the store where its copy does not fit: an operator's command must not lose the query
  log with no prompt (decision 345).
- **Consequences:**
  - A reboot empties the query log and the statistics in memory mode.
  - The kernel can still write the pages of a `tmpfs` to swap. A log file at `trace` names every
    query in `STATE_ROOT/logs/` (ADR-339). The manual says both.
  - The runtime root gains `telemetry-<id>/`, and the state root gains `telemetry.place`.
    `00-project/05-storage-layout.md` says so.
  - `RuntimeDirectoryPreserve=yes` joins the unit, and the five places that say a stop takes the
    runtime root change, with task 19 of the feature file.
  - `manual/configuration.md`, `manual/install.md`, `manual/backup.md`, `manual/cli.md`,
    `manual/query-log.md` and `manual/troubleshooting.md` change with the tasks of the feature file.

## ADR-341: Races judge before they pick, a bare denial lives a set time, and a declared network stands in for a client (supersedes part of `02-forwarder-and-cache/03-negative-caching.md` and of `05-recursive-resolver/08-ecs.md`, and adds to ADR-038 and ADR-045)

Decided 2026-11-06 by Zeus (decisions 297 to 307), and on 2026-11-07 by Zeus (decision 346), for
`11-console-parity/05-resolver-and-forwarders.md`. The maintainer was away, and Zeus listed the
decisions for the maintainer's review. The reviews are FW-P-001 to FW-P-021, FW-A-001 to FW-A-018,
FW-C-001 to FW-C-004 and A341-001 to A341-012. The landing fixes the number.

- **Context:**
  - The console of the reference server sets the resolution and the forwarders in ways that Tadoru
    lacks: concurrent forwarding, parallel queries of recursion, a lifetime for a denial with no
    SOA, a fixed network for EDNS Client Subnet, and DoH over HTTP/3.
  - `02-forwarder-and-cache/05-latency-based-selection.md` parked concurrent forwarding on
    2026-10-31. A fast answer must not win before it is judged, or a Bogus or stripped reply beats a
    slow Secure one. A loser read in a task of its own outlives its resolution, and must then hold a
    place of `max_concurrent_resolutions` (ADR-039).
  - Today `DnsService::fetch` takes one reply through `Forwarder::forward`, which validates it and
    trims it at the exit of its route (ADR-179). Then `DnsService::rebound` applies rebinding
    protection to the result.
  - A forwarded question spends one budget of signature checks and NSEC3 hash calls (ADR-048). Point
    6 of ADR-179 lets a later half of a chase that fails on a budget that an earlier half reduced
    fail for that question alone.
  - RFC 2308 section 5 advises a resolver not to cache a negative answer with no SOA.
    `03-negative-caching.md` treats that advice as a rule: the cache refuses such an answer. Some
    forwarders and servers send one all the same, and then each query of a client goes upstream.
  - RFC 7871 section 10 tells a resolver behind NAT not to send its external address. `08-ecs.md`
    holds the server to that: the only address that it sends is the address of a client. A server
    whose walk leaves through a tunnel or a hosted network then gets answers placed for that
    network.
  - Serve-stale serves every kind of entry past its lifetime (ADR-038). The snapshot of the cache
    leaves out Bogus and Indeterminate data (ADR-045).
  - `server` holds `h3` and `h3-quinn` for its listener of DoH over HTTP/3. `resolver` holds the
    client of DoQ, with its QUIC endpoint, and the client of DoH over HTTP/2.
- **Decision:**
  1. `forwarder_concurrency`, 1 by default as today, races two upstreams in one scheduler of the
     route where it is 2. `resolver` gives the replies, and `DnsService::fetch` judges them one at a
     time, with the one budget of the question. A candidate is judged as one reply is judged today:
     its code, then validation, then rebinding protection. A reply wins only where its code is not
     SERVFAIL, REFUSED, NOTIMP or FORMERR, and it passes both checks. Where none passes, the rules
     of today pick the reply that goes out. No candidate writes its answer to the cache before it
     wins. A candidate that runs out of a share of the budget that an earlier candidate reduced
     fails for that question alone: SERVFAIL, costly, with no failure entry and no hold, as point 6
     of ADR-179 says for a later half (decision 346). This decides the parked task of
     `05-latency-based-selection.md`.
  2. A loser that still waits at the win is dropped, with no sample, and no new query of it leaves.
     A loser that already replied or timed out keeps its sample. Writes, connects and blocking jobs
     that started finish, with their accounting. A loser does not count toward the drain of a shared
     connection before the timeout of its attempt. A turn of exploration sends one upstream alone,
     so samples stay fresh.
  3. `recursion_parallel`, 1 by default as today and 3 at most, asks that many distinct addresses at
     once at the first exchange with a zone. A query that carries the subnet of a client never goes
     in a group. The group stays inside the 64 queries of a resolution. A dropped member with no
     sample gets the grace of the race of two families: three times the time of the winner, and at
     least 10 ms.
  4. Background work runs with `forwarder_concurrency` 1 and `recursion_parallel` 1. That is a
     prefetch, and each resolution of `Trigger::Background`. So the extra queries go only to
     questions that a client waits for.
  5. A bare denial is an NXDOMAIN or a NODATA with no SOA in its authority section, an empty answer
     section, and no referral. `denial_without_soa_ttl` is 0 to 300 seconds, and 0 by default. It
     keeps a bare denial for the smallest of the setting, `maximum_ttl`, and the lifetime of its
     proof where it has one. `minimum_ttl` never raises it. A Bogus bare denial stays a failure, for
     `failure_ttl`. A bare denial is never served stale and never written to a snapshot. Above 0,
     the setting departs from the advice of RFC 2308 section 5, and from the rule of
     `03-negative-caching.md`.
  6. `ecs_network` stands in for the address of a client, in the walk alone, where no option of the
     client decides. An ignored option and a SOURCE of 0 still send nothing. `AnswerIdentity` holds
     the network only where it is set, so the identity of a file of today keeps its bytes (ADR-040).
     The declared network can be the external network of the house, so the setting departs from RFC
     7871 section 10.
  7. `h3://` is DoH over HTTP/3, in `resolver`, with `h3` and `h3-quinn`. It shares the QUIC
     endpoint of DoQ, and each connection has the client configuration and the pool of its own
     protocol. It never falls back to HTTP/2 or to plain DNS.
- **Rejected:**
  - A first reply that wins before it is judged: a Bogus or stripped reply then beats a slow Secure
    one.
  - The loser read to its end for a sample, as the parked plan had it: its task outlives the
    resolution, and holds a place of `max_concurrent_resolutions` (ADR-039).
  - A fresh budget for each candidate: a race then spends the budget of ADR-048 twice.
  - A failure entry for a candidate that ran out of a reduced share: one bad fast reply then stores
    a failure for every client of the name.
  - A default above 0 for a bare denial: two resolvers that keep bare denials and ask each other can
    pass one back and forth with no end.
  - The fixed network sent to a forwarder, or in place of an option that the client sent: a
    forwarder gets no option today, and a client that says SOURCE 0 asks for no address.
  - A fallback of `h3://` to HTTP/2: a failed QUIC handshake fails the attempt, as for DoQ.
- **Consequences:**
  - ADR-048 holds for a race as a whole. A candidate takes what the one before it left of the
    budget, and never a fresh share. So a fast reply that spends the budget makes the question fail
    with SERVFAIL, once, while a slow Secure reply is still on its way. The next question asks
    again.
  - ADR-039 holds. A raced question takes one place of `max_concurrent_resolutions`, and a loser
    holds no place past the win.
  - A race sends most questions that a client waits for to two upstreams. Each upstream gets about
    twice the load, and where the two are of different operators, both learn each name. A server
    that sees both queries can tell that they are one question. `manual/configuration.md` says so.
  - ADR-038 gains one kind of entry that serve-stale never serves, and ADR-045 one kind that the
    snapshot never writes: the bare denial.
  - A bare denial can circulate among resolvers that keep such denials and ask each other. The
    setting bounds how long this server keeps one, not how long it lives among resolvers.
    `manual/configuration.md` says so.
  - Each authoritative server that the walk asks outside `ecs_exclude` learns the declared network.
    `manual/configuration.md` states that cost of privacy. RFC 7871 stays `partial` in the index.
  - `03-negative-caching.md` and `08-ecs.md` each note the setting that changes their rules. The
    parked task of `05-latency-based-selection.md` moves to the feature file, and the glossary gains
    the term bare denial.
  - `manual/configuration.md`, `manual/api.md`, `manual/observability.md`,
    `manual/troubleshooting.md`, `manual/encrypted-dns.md`, `manual/cli.md` and
    `manual/dns-client.md` change with the tasks of the feature file.

## ADR-342: An access list takes deny entries, the longest prefix decides, and a refusal of a whole family reads the allow entries (extends ADR-060 and ADR-089, and supersedes part of `08-encrypted-transports/02-doh.md`)

Decided 2026-11-06 by Zeus (decisions 309 and 310) and by the maintainer (decision 321), for
`11-console-parity/06-transport-settings.md`. The maintainer was away for decisions 309 and 310, and
Zeus listed them for the maintainer's review. The reviews are TS-P-001 to TS-P-014, TS-A-001 to
TS-A-017, TS-C-001 to TS-C-002 and A342-001 to A342-008. The landing fixes the number.

- **Context:**
  - The console of the reference server takes a deny entry in a list of addresses. An operator who
    allows `10.0.0.0/8` today cannot leave out one subnet of it without writing every other subnet
    by hand.
  - Today `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and `http_trust` hold allow
    entries alone, and an address is in a list where an entry holds it. ADR-060 gives
    `encrypted_allow_recursion` the rules of `allow_recursion`.
  - ADR-089 point 1 refuses an `api_trust` whose entries together hold every address of a family,
    the rule of `proxy_protocol_from`. `trusted_proxies` in `config/src/node.rs` applies it through
    `holds_every_address`. With a deny entry, `["0.0.0.0/0", "!192.168.0.0/16"]` trusts every
    machine of the internet but one range, in two entries.
  - `http_trust` has no such refusal (`08-encrypted-transports/02-doh.md`). A proxy in it names the
    client of a DoH query, so a list that trusts a whole family lets any machine on a public DoH
    listener name a LAN address. That gets past `encrypted_allow_recursion`, the client rules, the
    bypass list of blocking, and the limits of each client.
  - Two checks keep an ANAME owner from serving the data of a private route to a wider audience. One
    is `no_private_aname_route_serves_a_wider_owner` in `config/src/cross_file.rs`, and its twin is
    in `pipeline`. Each asks whether a recursion list covers the `query_from` of the zone, through
    `IpNet::union_covers` on the allowed ranges.
- **Decision:**
  1. `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and `http_trust` take entries that
     start with `!`.
  2. For an address, the entry with the longest prefix that holds it decides, on its canonical form.
     The order does not count.
  3. An allow and a deny of one range, a deny that does not change the allowed set, and a list of
     deny entries alone are refused.
  4. The refusal of ADR-089 for `api_trust` reads the allow entries, with no deny applied. So a deny
     entry cannot open the API to every proxy but a hole. A list with no deny entry gets the answer
     of today.
  5. `http_trust` gains the same refusal (decision 321). A list that trusts a whole family stops
     loading.
  6. The two checks of an ANAME read the allowed set, deny entries applied. A written deny entry
     survives each write of a generation.
  7. Every other list of client rules keeps its form. Among them are `rate_bypass`, `ecs_trust`,
     `proxy_protocol_from`, `query_from` and the lists of a zone transfer.
- **Rejected:**
  - The first entry in the order of the file decides: a person who moves a row in the console then
    changes what the list means.
  - A refusal of a whole family that reads the allowed set: a deny of one small range then lets a
    list trust the rest of the internet.
  - Deny entries in the three lists that the item names, with `encrypted_allow_recursion` left out:
    it is the same type as `allow_recursion` (ADR-060), and a list that takes `!` where its twin
    refuses it is a trap.
  - `http_trust` with no refusal of a whole family, as today: any machine on a public DoH listener
    can then name a client of the LAN.
- **Consequences:**
  - ADR-060 holds: both recursion lists take the same entries and the same rules.
  - ADR-089 holds, with its refusal read on the allow entries. The bound of 16 entries of
    `api_trust` counts both kinds.
  - `08-encrypted-transports/02-doh.md` says that `http_trust` takes the entries of every list of
    client rules. A `node.toml` with `http_trust = ["0.0.0.0/0"]`, or two `/1` entries, loads today
    and stops loading after the upgrade. The refusal names the setting, and
    `manual/troubleshooting.md` gives its row, with the upgrade that causes it.
  - `tadoru_core::AccessList` is one concrete type for the four lists (ADR-006).
  - `manual/configuration.md`, `manual/api.md`, `manual/zones.md`, `manual/encrypted-dns.md` and
    `manual/troubleshooting.md` change with the tasks of the feature file.
- **Superseded in part by ADR-349:** point 5. `http_trust`, `api_trust` and `proxy_protocol_from`
  refuse a list whose allow entries hold every public address of a family, and a generation of the
  history is not refused for it.

## ADR-343: A certificate can come from a PKCS #12 file that a reader of our own opens, and a node keeps its own secrets in files of mode 0600 that a route and the socket write (extends ADR-059 and rule 5 of ADR-012, amends point 3 of ADR-025 for three routes, and amends point 3 of ADR-088)

**Superseded in part by ADR-361**: the reader reads the names of a certificate in place with `der`
and compares their bytes, so `config` takes no `x509-cert` (point 4 and the Consequences).

Decided 2026-11-07 by the maintainer (decisions 325, 326 and 329), for
`11-console-parity/07-web-service.md`. Zeus decided 331 and 339, and the hand-off of review
WS-A-003. Decision 339 came with the design of `11-console-parity/08-outbound-proxy.md`. Zeus listed
its decisions for the maintainer's review. The reviews are WS-P-001 to WS-P-019, WS-A-001 to
WS-A-022, WS-C-001 to WS-C-005 and A343-001 to A343-017. The landing fixes the number.

- **Context:**
  - The console of the reference server takes a certificate as a PKCS #12 file (RFC 7292, a
    container that holds certificates and a key under a password), which Windows and many routers
    export. The server reads PEM alone: the two files of ADR-059, or a certificate that ACME orders.
    Point 3 of ADR-088 names those two as the sources of the certificate of the node.
  - Rule 5 of ADR-012 keeps a secret out of configuration, in `auth.sqlite` or in a file of mode
    0600 under the state root. No route writes a secret of one node today.
    `tadoru acme rotate-account-key` writes one, the account key of ACME, with the server stopped.
  - ADR-061 keeps rustls the only code that judges a certificate, beside the checks of
    `tadoru/src/certificates.rs`. That file checks that the key matches the leaf (`keys_match`) and
    that the key is of a kind that the server signs with. It checks that an RSA key has at least
    2048 bits, and reads the dates of the leaf through `x509-parser`. ADR-061 rejected `x509-cert`
    for the expiry date, because it added four crates for one field.
  - Point 3 of ADR-025 lets the kernel's word on the socket prove an operator, never an admin. Later
    ADRs grant it more routes, among them ADR-031, ADR-032, ADR-041, ADR-087, ADR-093, ADR-098,
    ADR-150 and ADR-152, all as an operator.
- **Decision:**
  1. `tls_pkcs12_file` in `node.toml` is a third source of the certificate, beside the two PEM files
     and ACME. One revision names one source. The file takes the checks of the key file of ADR-059,
     through the descriptor that the server opened, and is 64 KiB at most.
  2. A reader of our own, in `config/src/pkcs12.rs`, opens the container. The PFX is the outer
     structure of the file, in DER, the binary encoding of ASN.1. The reader checks its MAC, the
     code that proves that nobody changed the file. Then it reads the safes, decrypts them, and
     reads their bags. It uses the parts of RustCrypto (ADR-001) and parses no DER by hand. It hands
     a list of certificates in DER and one key in PKCS #8 to the judge of
     `tadoru/src/certificates.rs`. It orders the chain by the names alone, with no check of a
     signature. So ADR-061 stands whole.
  3. The reader keeps the rules and bounds of the feature file, each checked before the step that it
     guards. A file has a MAC of HMAC with SHA-1 or SHA-256. It names PBES2 (the password-based
     encryption scheme 2 of RFC 8018) with PBKDF2 and AES-CBC, or one of two schemes of PBES1. It
     holds exactly one key, which RC2 never guards. It holds at most 4 safes of at most 16 bags, and
     each KDF (key derivation function) has at most 100,000 iterations. All the KDFs of one file
     share a budget of 400,000 iterations.
  4. The crates are `pkcs12` 0.1.0, `pkcs5` 0.7.1, `hmac` 0.12.1, `sha1` 0.10.7, `aes` 0.8.4, `cbc`
     0.1.2, `des` 0.8.1, `rc2` 0.8.1, `der` 0.7.10, `x509-cert` 0.2.5, `cms` 0.2.3 and `spki` 0.7.3,
     as dependencies of `config`. They are releases. The pre-release line, `pkcs12` 0.2.0-pre.0, is
     not taken: it pulls in release candidates of `der`, `digest`, `spki`, `x509-cert` and `cms`,
     and the reader needs nothing that it adds. A move to another line of a crate is a task of its
     own. It comes with a new ADR that amends this point, and a note under this ADR names it. That
     task runs the tests of each rule and both fuzz targets again.
  5. A secret of a node is a file `secrets/node/<name>` of mode 0600, in a directory of mode 0700
     under the state root, owned by the service account. No generation, no account and no command to
     another node holds it. The first name is `tls_pkcs12_password`. The names are a closed set.
  6. The secret task of the binary is the one writer of `secrets/node/` while the server runs. A
     route sends it the value over a channel, and writes no file. A value that a certificate source
     of the running revision reads is tried on that source first. A value that does not open it is
     refused with 422 `secret-refused`. A secret that only a route reads is not tried, and the next
     request takes it. A write goes to a temporary file of mode 0600, which is synced and renamed
     over the name. The rename is the commit, and a sync of the directory follows.
  7. Each name of secret has a generation of its own, which each write or clear of that name moves
     (decision 339). A reload records the generation of its secret at its start, beside the revision
     and the source generation. A publish stores its certificate only where all three still hold, so
     a reload that read the old value cannot publish after a write.
  8. `GET /api/node/secrets` takes an operator, an admin or the socket. `PUT` and
     `DELETE /api/node/secrets/{name}` take an admin or the socket. A write answers 200 with
     `reload`, which is one of four values. `served` means that the certificate opened with the new
     value. `failed` means that the reload after the commit failed, with its reason, and that the
     old certificate keeps serving (decision 331). `next_request` means that a route reads the
     secret, and its next request takes it. `none` means that no source reads it.
  9. No route, log line, problem, trace field, command record or audit row holds the value. The
     routes read their body with a fixed parser. A body that does not read gets a fixed problem,
     with no part of the input in it.
  10. On the socket, the kernel's word proves the right to the three routes of a secret, because
      root and the service account can write `secrets/node/` on the disk already. A request on the
      socket that carries a bearer token or a session cookie is decided by that credential, as
      today.
  11. `tadoru secret set`, `clear` and `list` match the routes over the socket. With the server
      stopped, `set` and `clear` write the file themselves, under the lock of the state root, as
      `tadoru acme rotate-account-key` does. Run as root over a state root of another user, they
      refuse, as `tadoru restore` does. So no file of the wrong owner stops the next start.
- **What it changes of older ADRs:** point 3 of ADR-025, for the three routes of a secret alone,
  because the socket gets the right of an admin there. It is the first grant of an admin to the
  socket. Point 3 of ADR-088, because a PKCS #12 file is a third source of the certificate of the
  node. ADR-059 and rule 5 of ADR-012 gain a source and a place, and their rules hold.
- **Rejected:**
  - A crate that reads PKCS #12 whole: the rules and bounds above then depend on what its wrapper
    enforces (decision 329 replaces that part of decision 325).
  - The password in `node.toml`: a secret is never configuration (rule 5 of ADR-012).
  - The password in `auth.sqlite`, the other place of rule 5: its accounts are the same on every
    node (ADR-023), and a secret of one node there splits the file further.
  - A route that returns the value, even to an admin: a secret that comes back can leak through the
    console, a proxy or a log.
- **Consequences:**
  - The binary already reads X.509 with `x509-parser`, with `webpki` and with the reader of
    `acme::der`. `x509-cert`, whose types `pkcs12` uses, joins them, for the names in the reader.
    The dates of a leaf still come from `x509-parser`, as ADR-061 says.
  - The lock gains `cipher` 0.4 beside 0.5.2. The feature `pbes2` of `pkcs5` builds `scrypt` and
    `salsa20`, which the reader never calls.
  - A backup with `secrets/node/` refuses to run with no passphrase, as it does for the material of
    ACME. A restore puts a secret back only with the passphrase.
  - A start that cannot open the PKCS #12 file stops. `tadoru secret set` with the server stopped is
    the way out, and `manual/troubleshooting.md` says so.
  - `00-project/05-storage-layout.md` gains `secrets/node/`, and `00-project/01-architecture.md`
    gains the reader and the routes. The descriptions of `config` and `api` in the crate map change
    with their tasks.
  - The pages of `manual/` that the tasks of the feature file name change with those tasks.

## ADR-344: A node can make a certificate of its own, from its first start, kept, renewed with its key, with its fingerprints over the socket (amends point 3 of ADR-088, and supersedes the reason of its rejected option and of a line of `10-web-console/01-console-listener.md`)

Decided 2026-11-07 by the maintainer (decisions 326 and 330) and by Zeus (decision 347), for
`11-console-parity/07-web-service.md`. Zeus listed decision 347 for the maintainer's review. The
reviews are WS-P-001 to WS-P-019, WS-A-001 to WS-A-022, WS-C-001 to WS-C-005 and A343-001 to
A343-017. The landing fixes the number.

- **Context:**
  - A node on a private network with no name in public DNS has no way to get a certificate today.
    Its console and its DoT need the socket or a certificate made by hand.
  - ADR-088 rejected "a certificate that the server makes itself where no source is named", and
    `10-web-console/01-console-listener.md` leaves it out for the same reason: a browser warns at
    each visit, and an operator who accepts the warning once accepts it for an attacker too.
  - `08-encrypted-transports/06-acme.md` rejects a self-signed placeholder while an order waits. It
    also rejects `rcgen` at run time, because it brings its own DER writer and its own crypto
    choices. `acme::der` already writes a certificate of ECDSA P-256 that signs itself, with `ring`,
    for the challenge of TLS-ALPN-01.
  - The clock gate of ADR-053 can distrust the clock at a start, such as on a board with no clock of
    its own.
- **Decision:**
  1. `tls_self_signed = true` in `node.toml`, off by default, is a fourth source of the certificate.
     The check refuses it beside another source.
  2. The certificate signs itself, with a key of ECDSA P-256. The writer of `acme::der` makes it,
     made wider for IP names and for a key that it is given, with `ring` (decision 347). `rcgen`
     stays a dependency of the tests alone. Its names are `tls_server_name` where it is set, the IP
     addresses of the encrypted listeners and of the doors, and `localhost`, in one spelling. It is
     valid for 397 days.
  3. The preflight of the revision that turns it on makes the first certificate. While the clock
     gate does not trust the clock, its `notBefore` is the clock floor, and the server makes it
     again once the clock is trusted (decision 330).
  4. It lives in `pki/self-signed/<serial>/`, with `key.pem` and `chain.pem` of mode 0600 in a
     directory of mode 0700, and `pki/self-signed/current` names the one that serves. A preflight
     writes only the directory of its generation. The commit of its revision renames `current`, as
     for ACME. It does so under the lock of the certificate slots of the listeners and the guard of
     that revision. A refused revision leaves a directory that the next start removes. The store
     keeps the current generation and the one before it.
  5. A new certificate keeps the key of the old one. It comes 30 days before the end, at a change of
     the set of names, and at the first trusted clock after a certificate from the clock floor. So a
     pin of the public key (SPKI, the subject public key info) survives, and a pin of the
     certificate does not.
  6. The full health and `tadoru health` give the SHA-256 of the leaf and of its public key. The log
     line of each new certificate gives both.
  7. ACME keeps its rule of no placeholder: `tls_self_signed` is a source of its own, never a
     stand-in while an order waits.
- **What it changes of older ADRs:** point 3 of ADR-088, because a certificate that the node makes
  is a source of the certificate of the node. ADR-088 rejected such a certificate where no source is
  named, and the server still makes none there. The reason of that rejection no longer holds for a
  source that the operator turns on. Nor does the reason of the line of `01-console-listener.md`
  that leaves it out. Three things change that trade. The source is off by default. The certificate
  changes only at a renewal, a change of names or the first trusted clock, and the server announces
  each change. The fingerprint reaches the operator over the socket, which no attacker on the
  network can touch. `06-acme.md` keeps its rejection of `rcgen` at run time.
- **Rejected:**
  - A certificate that the server makes where no source is named, as ADR-088 rejected it: the
    operator turns this source on.
  - A new key at each renewal: every pin of a client then breaks once a year.
  - `rcgen` at run time: `06-acme.md` rejected it, and `acme::der` with `ring` already writes such a
    certificate (decision 347).
- **Consequences:**
  - A browser warns at the first visit and after each renewal, and the operator compares the
    fingerprint with the one over the socket. A client of DoT or DoH trusts the certificate only
    where the certificate or the pin of its key is set by hand.
  - A start whose `current` names a pair that does not read, or a key that does not match its
    certificate, stops. `manual/troubleshooting.md` gives the way out: remove `pki/self-signed/`,
    and the next start makes a new certificate, with a new key and fingerprint.
  - A backup with `pki/self-signed/` refuses to run with no passphrase, as for ACME.
  - `00-project/05-storage-layout.md` gains `pki/self-signed/`.
  - The pages of `manual/` that the tasks of the feature file name change with those tasks.

## ADR-345: The doors of the console can answer over HTTP/3 (extends ADR-088, ADR-100, ADR-175 and ADR-305)

**Point 2 and the Consequences are amended by ADR-367**: the doors run `h3` on the glue of
`http3-quic`, not on `h3-quinn`. Kept as written, because this log is append-only.

Decided 2026-11-07 by the maintainer (decision 326) and by Zeus (decision 348), for
`11-console-parity/07-web-service.md`. Zeus listed decision 348 for the maintainer's review. The
reviews are WS-P-001 to WS-P-019, WS-A-001 to WS-A-022, WS-C-001 to WS-C-005 and A343-001 to
A343-017. The landing fixes the number.

- **Context:**
  - The console of the reference server answers over HTTP/3. The doors of ADR-088 serve HTTP/1.1 and
    HTTP/2 over TCP, with TLS 1.3 alone and tickets from a ticketer of their own, with no store of
    sessions (ADR-100). ADR-175 point 7 keeps the ticketer of `ring` for the TCP doors. ADR-305
    point 9 gives DoQ and DoH3 keys with a bounded life (`server::tickets::Tickets`). `api` cannot
    reach them, because it never depends on `server`.
  - The workspace holds `quinn`, `h3` and `h3-quinn` for the DoH3 listener of `server`.
  - A peer in `api_trust` names its client in `api_client_header` (ADR-089). A TCP door inserts no
    peer credential into a request (point 6 of ADR-088).
- **Decision:**
  1. `console_http3 = true` in `node.toml`, off by default, serves each address of `console_listen`
     over HTTP/3 too, on its UDP port. `api_listen` takes no HTTP/3.
  2. `api` holds the endpoint, with `quinn`, `h3` and `h3-quinn`. An adapter hands each request to
     the same router, so a request meets the same layers as over TCP: the session, the forgery
     token, the rate limits of a login, the limit of a body and the policy of the console files. The
     adapter inserts the address of the QUIC peer and no peer credential, as point 6 of ADR-088
     says.
  3. TLS 1.3 alone, with the certificate of the node. No 0-RTT, because a write of the API must not
     run twice. Connection migration is off, also after a new certificate. Tickets come from a
     ticketer of the UDP doors, apart from DoQ and DoH3, with no store of sessions (decision 348).
     It is built with each configuration, as `api::tls::server_config` builds one for the TCP doors.
     The bounded keys of ADR-305 point 9 do not reach the UDP doors, as they do not reach the TCP
     doors.
  4. The client of a request is the address of the QUIC connection, in its canonical form. A peer in
     `api_trust` is a proxy, with the rules of ADR-089 whole, and a proxy that names no single
     client gets 400 `proxy-header`.
  5. A response over TCP carries `Alt-Svc` only where the UDP door of its address serves now, and
     only for a peer that is not in `api_trust`.
  6. No address and port of `console_listen` is also in `listen`, `quic_listen` or `http3_listen`,
     whatever `console_http3` says. A browser keeps an `Alt-Svc` for a day, and it must not reach a
     DNS listener there. A `node.toml` that holds such a pair loads today. After the upgrade it
     stops loading, at a start and at the next revision. The refusal names both lists, and
     `manual/troubleshooting.md` gives its row with the upgrade that causes it.
  7. The bounds of the feature file hold: 256 connections in all, 16 of one peer, 64 handshakes at
     once, 100 streams of one connection, 1024 requests at once, and windows of 64 KiB and 256 KiB.
- **What it adds to older ADRs:** point 4 of ADR-088, one address and port for one protocol, gains
  the UDP port of a door. Point 6 of ADR-088 holds for the new door. Point 9 holds: `api` holds the
  doors and never depends on `server`. ADR-100 holds: TLS 1.3 alone, and tickets from a ticketer of
  the doors. ADR-175 point 7 reaches the UDP doors, and ADR-305 point 9 does not. Bounded keys for
  the doors need `Tickets` to move first to a crate that `api` can use, which is a task of its own.
- **Rejected:** HTTP/3 on `api_listen`: its clients are scripts and the command line, which gain
  nothing from it. `Alt-Svc` for a peer behind a proxy: the browser then reaches a port that only
  the proxy knows. The ticketer of `server` for the UDP doors: `api` then depends on `server`
  (decision 348).
- **Consequences:**
  - An operator behind a proxy sets `Alt-Svc` at the proxy, and the manual says so.
  - A ticket key of a door can stay open after a quiet stretch, as on the TCP doors today (RFC 9325
    section 3.4).
  - `00-project/01-architecture.md` says that `api` serves HTTP/3 with `quinn`, `h3` and `h3-quinn`.

## ADR-346: The requests of the server can go through an HTTP or SOCKS5 proxy, never fall back to direct, and let a SOCKS5 proxy resolve the name of a forwarder (extends ADR-001, adds to ADR-338 and ADR-343, and supersedes part of `08-encrypted-transports/04-encrypted-forwarders.md`)

Decided 2026-11-07 by Zeus (decisions 333 to 339), for `11-console-parity/08-outbound-proxy.md`. The
maintainer was away, and Zeus listed the decisions for the maintainer's review. The reviews are
OP-P-001 to OP-P-015, OP-A-001 to OP-A-021 and OP-C-001 to OP-C-002 and A346-001 to A346-010. The
landing fixes the number.

**Point 1, and the choice of `hyper` in Rejected, are amended by ADR-352**: HTTP `CONNECT` is
written and read by a reader of our own. Kept as written, because this log is append-only.

- **Context:**
  - The console of the reference server sends its requests through a proxy, and through Tor. Today
    the server connects direct for each request that it makes for itself: the fetch of a list, the
    requests of ACME, and its forwarders.
  - ADR-001 takes TLS, QUIC and HTTP from `rustls`, `quinn`, `hyper` and `h3`, and hand-rolls the
    protocol logic of DNS. `hyper-util` 0.1.20, which the workspace holds, ships two connectors
    behind its feature `client-proxy`: `SocksV5` and `Tunnel`, an HTTP `CONNECT`.
  - `08-encrypted-transports/04-encrypted-forwarders.md`, "Bootstrap", says that the operator writes
    the addresses of an encrypted forwarder, and that the server never resolves its name. The reason
    is a lookup that loops to the forwarder itself at a cold start. The reader of an entry, in
    `config/src/server.rs`, refuses an encrypted entry with no addresses. Task 3 of
    `11-console-parity/03-dns-client.md` moves it into `tadoru_core::Forwarder::parse`.
  - The fetcher of a list follows a redirect to another host or port only to a public address, which
    it checks after its own lookup (`blocklist-sources/src/fetch.rs`).
  - A connection of the pool of `resolver` has 5 seconds for its setup (`CONNECT_LIMIT` of
    `resolver/src/connections.rs`), and the key of a pool holds no route.
  - ADR-343 gives a node its own secrets, in a closed set of names. ADR-338 lets the DNS client look
    a host name up once, and pin its address.
- **Decision:**
  1. A new crate `outbound` holds the connector. HTTP `CONNECT` goes through the HTTP/1.1 client of
     `hyper` and its upgrade, so ADR-001 holds for HTTP. SOCKS5 is written by hand: a codec with no
     IO, property tests and a fuzz target.
  2. Four kinds of request can use the proxy: `blocklists`, `acme`, `updates` and `forwarders`. The
     first three are the default, and the forwarders are opt-in. The walk, the stub zones, the DS
     question under `recurse`, NOTIFY, the probes of DNS-01 and the DNS client stay direct.
  3. One selector, `Routes::select` in `tadoru-core`, gives one route for each whole target. The
     check of a revision and each connection call it on the same target. Each hop of a list and each
     URL of ACME selects for itself. Loopback is the one exception that no list writes. A target
     that splits between the proxy and the bypass list is refused.
  4. A request through the proxy sends the name, and the machine looks up nothing for it. A redirect
     of a list to another host or port through a proxy is refused, because the check of a public
     address needs a local lookup.
  5. A request that the proxy cannot carry fails, and never goes direct. A forwarder of QUIC through
     a proxy is refused at the check, and a plain forwarder through a proxy asks over TCP alone.
  6. The pools key a connection by its route and by the generation of the password. A connection
     through a proxy has a connect limit of 30 seconds, and a direct one keeps 5.
  7. Through a SOCKS5 proxy alone, an encrypted forwarder can leave out its addresses, and can be an
     onion service. The reader of an entry keeps refusing such an entry. The cross-file check of
     `config`, which knows the route, makes the named form. A name under `onion` needs that form and
     a SOCKS5 route, and the DNS client refuses a target under `onion`.
  8. The proxy is an address, never a name, with no user part in its value. Its password is the node
     secret `outbound_proxy_password` of ADR-343, with the bounds of each kind of proxy. A write of
     it answers `reload: next_request`, and the next request takes it.
- **What it changes of older rules:** the rule of `04-encrypted-forwarders.md` that the operator
  writes the addresses of an encrypted forwarder, for an entry through a SOCKS5 proxy alone. A
  SOCKS5 proxy resolves the name, so no lookup of this machine starts. The rule stands for every
  other entry. ADR-001 gains SOCKS5 among the protocols written by hand, because the connectors of
  `hyper-util` do not meet the rules of the connector (Rejected, below). ADR-338 gains the refusal
  of a target under `onion`, so the DNS client never looks one up (RFC 7686). ADR-343 gains the name
  `outbound_proxy_password` in its closed set. For this name, the try of point 6 of ADR-343 is the
  check of the bounds of the running kind, refused with 422 `secret-refused`. No request tests the
  value on the network. A write answers `reload: next_request`.
- **Rejected:**
  - A fallback to direct where the proxy fails: a network that lets out only a proxy then sees the
    address of the house, and a person who chose Tor loses it in silence.
  - A proxy named by a host name: the lookup of this machine can be this server, whose forwarders
    can go through the same proxy, so a name loops at a cold start.
  - The redirect of a list through a proxy checked by a local lookup: the local resolver and the
    proxy can give two answers for one name.
  - `forwarders` in the default: many HTTP proxies tunnel to port 443 alone, so DoT and plain
    forwarders then fail with 403.
  - The connectors `SocksV5` and `Tunnel` of `hyper-util`, for both kinds. Each reads the reply of
    the proxy into a buffer that can hold the first bytes of the tunnel, and drops the buffer. A
    proxy that sends its reply and the first bytes of the tunnel in one write then loses those
    bytes. `Tunnel` takes only a head that starts with `HTTP/1.1 200` or `HTTP/1.0 200`, so it
    refuses any other 2xx and does not read a 1xx. `with_auth` takes the password as a plain
    `String`, out of `tadoru_core::Secret`. Its local lookup, where it is on, is the blocking
    `to_socket_addrs`. The same reasons choose the HTTP/1.1 client of `hyper` for `CONNECT`
    (decision 335).
- **Consequences:**
  - Both kinds send the user, the password and the destination of each tunnel with no encryption on
    the network to the proxy. Both proxies see the host and port of each tunnel. The manual says so.
    TLS to the proxy is not planned.
  - A named or `.onion` forwarder is valid only on a node whose route of forwarders is SOCKS5. Each
    node checks a revision against its own `node.toml`, and the cluster phase decides how a revision
    reaches nodes that differ.
  - The first query after a cold start of Tor can fail. The handshake keeps running in its slot of
    the pool, and the next queries are quick.
  - `00-project/01-architecture.md` gains the row of `outbound`. The glossary gains SOCKS5, the
    onion service and the outbound proxy, and the RFC index gains RFC 1929 and RFC 7617.
    `04-encrypted-forwarders.md` notes the change of its rule.
  - The pages of `manual/` that the tasks of the feature file name change with those tasks.

## ADR-347: The server can ask GitHub about once a day for a newer release, off by default, and never installs one (supersedes a line of ADR-063)

Decided 2026-11-07 by Zeus (decisions 340, 355, 356 and 357) and by the maintainer (decision 351),
for `11-console-parity/09-update-check.md`. Zeus chose the answers to the five questions of the
feature and to the points of the review. The maintainer was away, and Zeus listed them for the
maintainer's review. The maintainer named the public repository. The reviews are UC-P-001 to
UC-P-013, UC-A-001 to UC-A-016, UC-C-001 to UC-C-003 and A347-A-001 to A347-A-011. The landing
fixes the number.

- **Context:**
  - The status icon of the console and the Disk and API tab of This node wait for this check to
    name a newer release. Today an operator learns of a release with a fix of security only by
    watching the project.
  - The REST API of GitHub lists the releases of a repository, newest first, in pages. An anonymous
    client gets 60 requests an hour for each address. A public repository needs no token.
  - The check asks a third party. GitHub learns the address of the node, or of its proxy, and the
    version of the server.
  - The tree names the repository under three owners. ADR-063 and the units of `packaging/` say
    `bitcldr/tadoru`. The CI badge of `README.md` and the links of phase 10 say
    `Tadoru-DNS/tadoru`. The remote of the checkout says `TadoruDNS/tadoru`.
  - The API of GitHub, read with the credentials of the maintainer, gives one full name for all
    three: `TadoruDNS/tadoru`, the repository with the id 1350953204. The two old names redirect to
    it. The owner `Tadoru-DNS` was renamed `TadoruDNS`, and the rename freed the old name.
  - The repository is private today, so the anonymous feed answers 404. A 404 does not tell a
    private repository from a missing one.
  - The release of the console that the server pins is in `TadoruDNS/tadoru-console`
    (`crates/console-files/console.toml`).
  - ADR-346 gives each request of the server a route, and puts the kind `updates` among those that
    go through the proxy by default. Each request selects its own route, and the next request takes
    a new password.
  - The server has no release yet: the repository holds no tag `v...`.
- **Decision:**
  1. `update_check` in `node.toml`, `false` by default, turns the check on. Each node has its own
     switch, because each node runs its own binary. `update_prereleases`, `false` by default, lets
     a pre-release count. A node that runs a pre-release counts pre-releases whatever it says.
  2. The check reads one fixed feed: the releases of the public repository of the project,
     `TadoruDNS/tadoru`, at `api.github.com`. That is the full name that GitHub gives. The feed is a
     constant of the binary, and no setting changes it. A test holds the owner and the name of the
     constant to the `repository` of `Cargo.toml`. A test hands the task another feed through its
     constructor.
  3. Each page takes the route of the kind `updates` of ADR-346. Before each page, the task reads
     `Routes` and the credential of the proxy again, and selects the route. The check reads at most
     5 pages of 30 releases. It builds the address of each page from the constant, and never reads
     the `Link` header. So it gives the newest eligible release among the 150 most recent, and an
     older one is not seen. A page has a bound of 4 MiB and 30 seconds, and the whole check has 2
     minutes.
  4. The check follows no redirect and sends no token. So a moved repository fails the check with
     `unavailable`, but only while nobody holds the old name. The project keeps every old owner
     name held after a move, so that nobody else can take it.
  5. GitHub learns the address of the node or of the proxy, and the version in the `User-Agent`.
     Direct, the network path sees the address of GitHub and the name `api.github.com` in the TLS
     handshake. The resolver of this machine learns the name too. Through a proxy, the request to
     the proxy crosses the network in the clear, and the proxy learns the name. Nothing else goes to
     GitHub: no name of the node, no setting and no token. Through a proxy with a user, the user and
     the password go to the proxy in the clear (ADR-346).
  6. A release's version comes from its tag alone: `v`, then a version of the grammar of Semantic
     Versioning 2.0.0, with bounds on its length and its digits. A tag with build metadata is
     refused. A release counts unless it is a draft. It is a pre-release where its tag has a
     pre-release part, or where the feed says `prerelease: true`. The link of a release is built
     from its tag. The check never reads `html_url`, the name or the notes of a release.
  7. One task owns the schedule, each request and its connection. `ReleaseCheck` starts and stops
     it through the handle of the runtime. The epoch and the report are one value under one mutex,
     so a stopped task cannot publish. `ReleaseCheck::apply` runs inside `Reload::commit`, in the
     order of the revisions. It does no IO, no asynchronous wait and no join, and it never fails.
  8. Every deadline is on the monotonic clock. The first check runs 1 to 10 minutes after the
     start. The next one runs 24 hours later, plus up to 1 hour. After a failure, the back-off runs
     from 1 to 24 hours, with a random part of up to a quarter of it. After `limit`, the wait is the
     larger of the back-off and the wait that GitHub names. The named wait is clamped to 24 hours,
     and the same random part comes on top. The clamp belongs to the check, not to the shared
     reader of `Retry-After`.
  9. Any role with a session or a token reads the result in the field `update` of `GET /api/info`.
     This is a choice: a viewer of the console also learns of a release. The field is present only
     while the check is on.
  10. The server names a release, and never downloads or installs one. The operator decides.
- **What it changes of older rules:** the line of ADR-063 that names the GitHub repository
  `bitcldr/tadoru`. The public repository of the project is `TadoruDNS/tadoru`. The rest of ADR-063
  stands.
- **Superseded in part by ADR-357:** the name of the public repository and the rejection of
  `bitcldr/tadoru` as the feed. The repository carries `bitcldr/tadoru` again, and the feed and the
  files of the tree name it. The rest of ADR-347 stands.
- **Rejected:**
  - The check on by default: GitHub then learns the address of each node whose operator never
    asked for it.
  - One switch in `server.toml` for every node: a node then cannot opt out, and each node runs its
    own binary.
  - A setting that names the feed, such as `update_check_url`: the reader of the answer then faces
    any server that the setting names. A setting can also point the request at any address.
  - Stable releases alone: a node on a pre-release then learns of nothing until the first stable
    release. Every release: a node on a stable release is then told of each test build.
  - A check every hour: it makes more requests, and many nodes behind one address reach the limit
    of GitHub sooner.
  - A route of its own for an operator or an admin: a viewer of the console is then never told.
  - A redirect or a token: a moved or private repository then reaches the check by another way.
  - A request by the id of the repository, `/repositories/{id}/releases`: the id survives a move,
    but GitHub does not document that path (decision 356).
  - One route for a whole check: a revision that adds a proxy during a check then still sends the
    later pages direct (decision 357).
  - A conditional request with an entity tag: a check costs a few requests a day, so it saves
    nothing. An answer of 304 can also keep a release that new settings exclude (UC-P-004).
  - The link of `html_url`: the feed then chooses the link that the console shows (UC-P-003).
  - A `watch` of the revisions to drive the task: it can skip a value, so a quick off and on can be
    lost (UC-P-005).
  - `bitcldr/tadoru` or `Tadoru-DNS/tadoru` as the feed: each is an old name that only redirects,
    and the check follows no redirect.
- **Consequences:**
  - The check finds nothing until the first release of the server. The pre-releases of today are
    of the console, in another repository, which the check does not read.
  - Until the repository is public, a check fails with `unavailable`. The check is off by default,
    so that costs a failed check and nothing more.
  - A move of the repository needs a new binary, because the feed is a constant. A binary of
    before the move asks the old name. It gets `unavailable` while the old name redirects. If
    somebody else takes the old name, that party can serve a false release to it. So the project
    holds each old name. Today that is `bitcldr`, and `Tadoru-DNS`, which the rename freed.
  - A viewer learns whether the check is on, and what it found. That is new to a viewer.
  - While the feed holds fewer than 30 releases, some checks get a 403 past about 60 nodes behind
    one address. Once a check reads 5 pages, that happens past about 12 nodes. The back-off takes
    them.
  - `Cargo.toml`, the CI badge of `README.md`, the clone commands of the manual and the
    `Documentation=` lines of the units of `packaging/` name `TadoruDNS/tadoru`.
  - The issues and the milestones live in `TadoruDNS/tadoru`. The old links of the feature files,
    under `bitcldr` and `Tadoru-DNS`, work by redirect. An open task of the feature file aligns
    them and the template of `00-project/04-doc-style.md`.
  - `retry_after`, `http_date` and `days_from_civil` move from `acme` to `tadoru-core`, and `acme`
    calls them. `acme` already depends on `tadoru-core`, so the crate map gains no edge.
  - The binary gains `tokio-rustls`, with the feature `ring`, and `rand` as dependencies.
  - The pages of `manual/` that the tasks of the feature file name change with those tasks.

## ADR-348: The log keeps the HTTP and QUIC libraries at `info` (supersedes a line of ADR-084)

Decided 2026-11-07 by the maintainer (decision 374) and by Zeus (decision 375), for
`11-console-parity/04-logs-and-stats.md` task 3b. The review is QL-A-001 to QL-A-008. The landing
fixes the number.

- **Context:**
  - At `log_level = "debug"` the log showed lines such as `frame=Headers { stream_id: StreamId(1),
    ... }`. They come from `h2`, the HTTP/2 library, and from its peers. Each frame and each packet
    is a line, so the lines of the server drown, and each line takes a slot of the ring of 10,000
    lines that the Server log page reads.
  - ADR-084 says that the file names one level for every target. That no longer holds for these
    libraries.
  - A directive of `EnvFilter` matches each target that starts with its name, and a later
    directive for the same target replaces an earlier one.
- **Decision:**
  - The log keeps these roots at `info` where the level for every target is louder than `info`:
    `h2`, `h3`, `hyper`, `quinn`, `rustls`, `tokio_rustls` and `tower`. A name covers each target
    that starts with it, so `hyper_util`, `quinn_proto`, `quinn_udp`, `h3_quinn` and `tower_http`
    are covered. Their `WARN` and `ERROR` lines show. At `warn` and `error`, and at `info`, no
    directive is added, so a library is never louder than the level.
  - The cap is a filter of its own beside the `EnvFilter`, and the log shows an event only where
    both allow it (`logging::level_filter`, `logging::cap_of`). It holds each root at `info` and
    allows every other target as far as the `EnvFilter` does, so it never shows what the
    `EnvFilter` hides and a library never shows `info` under `warn`. A directive of a span cannot
    lift it, such as `[request]=trace`, because the `EnvFilter` checks the span scope before its
    targets and the cap does not. The cap acts on events alone and lets every span pass, so a span
    of a library that the `EnvFilter` needs stays enabled, and the `warn` and `error` events in it
    show. `log_level` builds both at the start and at each revision, and
    the file cannot bring a library back.
    **Superseded in part by ADR-356:** the cap no longer lets every span pass. A span of a library
    passes where the filter names its family or holds a directive of a span, and the cap of
    events stays as it is.
  - `TADORU_LOG` goes through the same cap. The cap reads the targets that the `EnvFilter` itself
    parsed, so a stray comma or a space reads as the filter reads it. A root is left out of the
    cap where a target of the operator starts with its name or where its name starts with that
    target, so `quinn=debug` brings back `quinn_proto` and `quinn_proto=debug` brings back
    `quinn`. Only naming a library, or a target under it, lifts the cap. So `TADORU_LOG=debug` is
    quiet, and `TADORU_LOG=debug,h2=debug` brings `h2` back.
  - `mio` and `notify` are outside the list. They write through the `log` crate, they are I/O
    libraries, and the decision names HTTP and QUIC libraries.
  - A later task that adds a directive to the filter of the file, such as task 13 of the same
    feature file, adds it to the `EnvFilter` that `level_filter` builds, and to that alone.
    `TADORU_LOG` still wins over a setting such as `log_resolution_errors` (decision 376).
- **Alternatives:**
  - Add the caps as `lib=info` directives in front of the `EnvFilter`. Rejected by review QL-C-003:
    a directive of a span lifts them without naming the library.
  - Take `TADORU_LOG` as written, and cap `log_level` alone. A value such as
    `debug,resolver=trace` then brings the frame dumps back with no sign that it did. Rejected by
    decision 375, because naming a library would then do nothing.
  - Cap `log_level` alone and ask the operator to write ten `=info` directives. Rejected for the
    same reason.
  - A cap of every dependency. Rejected: it hides lines of crates that the operator may want, such
    as `notify`.
- **Consequences:**
  - An operator who wants the frames writes `TADORU_LOG=debug,h2=debug`. An operator who wrote
    `debug` for the whole server before now gets no frames.
  - `manual/observability.md` and `manual/configuration.md` say what the default leaves out.
  - A value of `TADORU_LOG` that does not read still falls back to the file with its caps.

## ADR-349: A list of proxies cannot trust every public address of a family, and a restore takes such a list in its history (supersedes the wording of point 1 of ADR-089 and point 5 of ADR-342)

Decided 2026-11-08 by the maintainer (decisions 402, 405 and 409), for
`11-console-parity/06-transport-settings.md` tasks 7 and 5b. The reviews are HF-A-001, AT-A-001
and UC-A-001 to UC-A-007, UC-C-001 to UC-C-003. The landing fixes the number.

- **Context:**
  - Three lists name the senders whose claim of a client address this server believes:
    `api_trust` (ADR-089), `http_trust` (ADR-342) and `proxy_protocol_from`. A list that trusts any
    machine of the internet lets each of them choose its own address: the address that its failed
    logins count under, or the client of its DNS queries.
  - ADR-089 point 1 and ADR-342 point 5 refused a list whose entries hold every address of a
    family. That caught `["0.0.0.0/0"]` and two `/1` entries, and let `["2000::/3"]` and
    `["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"]` load (review AT-A-001, decision 399).
  - A restore checks each generation of an archive. An older build wrote `http_trust =
    ["0.0.0.0/0"]` into generations that a restore of today refused (review HF-A-001).
- **Decision:**
  1. `api_trust`, `http_trust` and `proxy_protocol_from` refuse a list whose allow entries together
     hold every public IPv4 address, or every address of `2000::/4` (decisions 405 and 409).
  2. The public IPv4 addresses are `0.0.0.0/0` less `224.0.0.0/3`, `0.0.0.0/8`, `10.0.0.0/8`,
     `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12` and `192.168.0.0/16`, read
     as a set of spans. `2000::/4` is where the registries allocate. A list that holds a whole
     family, or `2000::/3`, holds these too.
  3. The refusal reads the allow entries alone, with no deny applied (ADR-342 point 4), so a deny
     entry does not change it.
  4. A restore checks each generation of the history without this refusal, as it checks the cuts,
     the stubs and the rules of an ANAME (decision 402). The generation that the restore makes
     active gets the whole check, and so does a rollback to an earlier generation. A refusal of a
     file of a generation names the generation, such as `generations/4/node.toml`.
- **Rejected:**
  - A floor on the length of an allow entry (option b of decision 405): it refuses a wide list of
    a LAN that an operator can mean, and lets a list of many narrow public ranges load.
  - The limit as it was documented (option c): every machine of the internet could then name its
    client address through `["2000::/3"]`.
  - All of IPv4 unicast and all of `2000::/3` as the target (decision 405 before 409, review
    UC-A-001): a list that holds every public address but leaves out a range that is not public,
    such as `0.0.0.0/8` or `10.0.0.0/8`, loaded, and so did `["2000::/4"]`. Each still trusts every
    machine of the internet, because the target that counts is where the internet is.
  - A refusal of each generation of the history: an archive that an older build wrote could not be
    restored, and the generation that runs after the restore is checked in full anyway.
- **Consequences:**
  - A `node.toml` with `["2000::/4"]`, `["2000::/3"]`, `["::/1"]`, or a list that holds every public
    IPv4 address but leaves out a range that is not public, in any of the three lists, loaded
    before, and stops the start after the upgrade.
    `manual/troubleshooting.md` gives the message and the row of the upgrade.
  - The refusal does not bound a narrower list: `["0.0.0.0/1"]`, `["3000::/4"]` and
    `["64:ff9b::/96"]` load. `manual/configuration.md` says so.
  - `config/src/node.rs` holds the rule in `holds_every_public_address`, which the readers of the
    three lists call. `config::check_file_of_history` and `config::check_set_of_history` give the
    check of the history.

## ADR-350: Four workflows separate checks, packaging, external checks and long fuzzing

**The list of workflows and the daily run are amended by ADR-375**: `scheduled.yml` replaces
`extended-checks.yml` and `nightly-fuzz.yml`, and runs on the self-hosted runner. Kept as written, because this
log is append-only.

**The list of workflows is amended by ADR-372**: `packaging.yml` goes, and the tests of a release are jobs of
`release.yml`. Kept as written, because this log is append-only.

**The consequence on the systemd test is amended by ADR-373** for a release: the job `unit` runs on the
self-hosted runner, which the maintainer can rebuild. Kept as written, because this log is append-only.

- **Context:** On 2026-11-09, the maintainer approved consolidation of the GitHub workflows.
- **Decision:** Keep `ci.yml` for the existing checks and short fuzz runs. Keep `nightly-fuzz.yml`
  for manual long fuzz runs. Move the manual AMD64 and ARM64 image job into `packaging.yml`,
  beside its existing image and systemd tests. A manual `multiarch` input selects that job.
  Move the benchmark harness, comparison tests and published blocklist tests into
  `extended-checks.yml`. Its manual input selects one suite or all suites.
  The existing daily schedule runs the blocklist suite alone. The benchmark harness no longer runs on each push.
- **Consequences:** Four workflow files replace seven without removing their test steps.
  Runner assignments stay the same. The systemd installation test still uses a disposable hosted runner.
  Image publication and a combined console release pipeline remain outside this change.

## ADR-351: The server embeds the console that `console/` builds, and the pin goes (supersedes ADR-090)

Decided 2026-11-10 by the maintainer (decisions 461 to 467), with
`10-web-console/01-console-listener.md`. The plan had one Codex pass (F58-P01 to F58-P11).

- **Context:**
  - The server and the console are one repository since decision 461. The console sits in
    `console/`, and one commit can change a route and the page that calls it.
  - ADR-090 pinned one release of the old console repository. A console change waited for a
    release, a run of `scripts/fetch-console.sh --pin` and a commit of the pin. While that
    repository is private, each build with the console needed a GitHub token. The two scripts had
    584 lines and their tests 1484.
  - Decision 462: the Cargo workspace stays at the root, and `just console` builds `console/out/`.
    `build.rs` never runs pnpm. Decision 463: a plain `cargo build` never reads or builds the
    console.
- **Decision:**
  1. `--features console` embeds the files of `console/out/`, which `just console` writes
     (`pnpm install --frozen-lockfile`, then `pnpm build`). `build.rs` starts no program and reaches
     no network.
  2. Without the feature, `build.rs` prints only its own rerun line and reads nothing.
  3. `TADORU_CONSOLE_DIR` can name another built console. It must be an absolute path.
  4. The checks of ADR-090 that keep the build machine, the binary and the policy safe stay: the
     walk that follows no link (ADR-030), the read that refuses a file that changes, the copies in
     `OUT_DIR`, the bounds, the rules of a name, the table of types, `index.html`, `404.html` and
     `csp-hashes.json`, the reader of the hashes and the bounds of the policy. The read also
     compares the times of change of each file before and after it, and an empty directory under
     the root fails.
  5. `script-src` of `csp-hashes.json` must be empty, because the console runs no inline script
     (console ADR-045). The policy then names style hashes alone.
  6. The pin, its list of digests, the two scripts and the reading of a token go.
  7. The build prints a digest of the set of files, and the code holds it as
     `Files::embedded_digest`. No code of the server reads it yet, so the binary need not hold it.
  8. The image builds the console in a Node stage, and its Rust stage builds with the feature.
     `console/out/` of the checkout stays out of the context of the image.
- **What the build trusts:** `console/out/` is input that runs in the browser. The checks keep a
  bad directory from reaching a file outside it or from opening the policy. They do not prove that
  the directory is the build of this tree, that it is one build and not two, or that each file
  that a page loads is in it.
- **Why not the other ways:**
  - **Keep a pinned release, now from this repository.** Each console change then needs a
    release in two steps, and a token while the repository is private.
  - **Commit `console/out/`.** Each change then carries a diff of minified files.
  - **`build.rs` runs pnpm.** Decision 462 refused it. Each build would need Node and the network, a
    plain build would be slower, and a build script would run the install scripts of npm packages.
  - **A pin that a script writes from the local build.** A list that the same machine writes checks
    nothing.
- **Consequences:**
  - `cargo build`, `cargo test` and `cargo clippy` need no Node and no console. A build with the
    feature needs `just console` first, or `just all`.
  - After a pull, a build with the feature embeds the old `console/out/` until `just console` runs
    again. The digest in the output of the build shows which build went in.
  - The trust moves from a reviewed pin to the source tree and `pnpm-lock.yaml`.
  - The release workflow of the console built two times and compared the sums. With the release
    zip removed (decision 465), no gate shows that the console build is reproducible.
  - The tests with the feature run where somebody runs them, until the CI job of the console
    (decision 465).

## ADR-352: The connector reads the answer of an HTTP proxy with a reader of its own (amends point 1 of ADR-346)

Decided 2026-11-10 by the maintainer (decision 483), for task 6 of
`11-console-parity/08-outbound-proxy.md`, after the plan pass of that task (reviews OC-P-002 to
OC-P-004). The rules of the credential follow decision 484. The landing fixes the number.

- **Context:**
  - Point 1 of ADR-346 and decision 335 send HTTP `CONNECT` through the HTTP/1.1 client of `hyper`
    and its upgrade, so that ADR-001 holds for HTTP.
  - The connector must hold the head of the answer to 8 KiB, read no byte of the tunnel that it
    then drops, take every 2xx as the tunnel, and refuse a 101.
  - The plan pass read hyper 1.11. `max_buf_size(8192)` does not hold a strict bound: hyper hands
    the whole spare capacity of its buffer to each read, and the buffer can grow after an interim
    head (OC-P-003). hyper takes a 204 as an answer with no body before it looks at `CONNECT`, so a
    204 opens no tunnel (OC-P-004). Its connection must be driven beside the request, and a
    response that comes with the end of the connection can be lost (OC-P-002).
- **Decision:**
  1. The connector writes the request of `CONNECT` itself: the request line, `Host`, and
     `Proxy-Authorization: Basic` where a user is set, and nothing else.
  2. It reads the head of the answer into a buffer of 8 KiB, never past it, with
     `outbound::http::read`, a reader with no IO in the shape of the codec of SOCKS5. Every head,
     interim ones too, ends within 8 KiB, or the answer is refused.
  3. The reader is narrow and strict. It finds the end of each head and gives its status. It reads
     no field, because a 2xx answer to `CONNECT` has no content (RFC 9110 section 9.3.6). It
     passes over an interim 1xx other than 101. Each line ends with CR LF, and it refuses the
     obsolete folding, a version past 1.1 and a code past 599, which fail safe.
  4. Any 2xx opens the tunnel, 204 too, and the bytes after the head go to the stream. Any other
     final status refuses by its code alone.
  5. The fuzz target `proxy_head` holds the reader, with the properties of its oracle: the bound,
     the end of a head, and a refusal at the first byte after which no head can follow.
- **What it changes of older rules:** point 1 of ADR-346 and decision 335, for HTTP. ADR-001
  still takes the HTTP of the server and of its clients from `hyper`. The answer of a proxy to
  `CONNECT` joins the protocol logic written by hand, as SOCKS5 did in ADR-346, because the reader
  is a small parser of bytes from the network, and no crate of the stack meets its rules.
- **Rejected:**
  - The client of `hyper`, for the three reasons of the context. A fix of hyper would wait for a
    release, and the reader needs the head alone.
  - `httparse`, which hyper uses. It parses one head at a time and takes headers into a table, and
    the connector still needs the bound, the interim heads and the bytes after the head. The
    reader of its own is about 250 lines with its fuzz target.
- **Consequences:**
  - `outbound` depends on `tokio`, `base64` and `tadoru-core`, and no longer plans `hyper`,
    `hyper-util` or `http-body-util`.
  - RFC 9112 gains a row in the RFC index, `partial`, with the deviations of point 3.

## ADR-353: A log line holds no unchecked text from outside the server, and a URL shows its scheme and host alone

Decided 2026-11-10 by the maintainer (decisions 469 and 478, which supersedes 476), with
`11-console-parity/04-logs-and-stats.md`, task 8s.

- **Context:**
  - `GET /api/logs` shows the recent lines of the log to an operator, who is not the person who
    wrote each file or sent each request. A log line quoted what a refused file held, the message of
    a parser, a whole URL with its user and password, the text of an ACME authority and the payload
    of a panic.
  - Decision 469: the route ships only after an audit of every log line.
- **Decision:**
  1. A log line holds no text from outside the code of the server that no check bounded: a value of
     a file of the configuration or of the state root, a part of a request, a URL past its scheme and
     host, text that a remote server sent, the message of a parser, the payload of a panic, and an
     event of a library. Each such text is turned into the code's own words at its source: the
     setting, the line, the rule, the step, the status, a known category or the id of a task.
  2. A refusal of the configuration keeps its whole text in the answer to the person who asked.
     Its log line holds a summary of the file, the setting, the line and the token of the rule.
  3. A URL in an error or a log line shows its scheme and its host alone, and names the setting or
     the source (decision 478). No userinfo, path, query or fragment shows, plain or
     percent-encoded.
  4. A fatal error of the start on standard error is an exception, as the panic hook is (ADR-327).
     Events of libraries stay out of the ring, and standard output keeps them where `TADORU_LOG`
     names a library.
- **Consequences:**
  - The log tells the operator that a file was refused and where, and `tadoru config validate`
    gives the reason. A refusal that comes from the machine, such as a port in use, shows only in
    the answer of `tadoru config apply`.
  - A new rule of the configuration can quote what it refused, and the log stays clean, because the
    boundary is the log line.
  - The four commits of task 8s classify every call of an event or a span of the workspace.

## ADR-354: The zone clock holds where it runs more than 5 minutes away from the wall (supersedes part of ADR-156 point 9)

Decided 2026-11-11 by the maintainer (decision 508), with task 16 of
`11-console-parity/01-zone-editing.md` (reviews ZC-A-001 and ZC-002).

- **Context:**
  - The zone clock of ADR-334 point 7 keeps an anchor: a trusted wall reading and its boot time.
    Only the start, the end of a hold and the resume move it (plan pass ZC-P-001). A tick compares
    the wall time less the boot time with the last tick. A change of more than 5 minutes is a step,
    and a step holds the clock. ADR-156 point 9 says that a slower drift is no step.
  - So corrections of the wall under 5 minutes each move the wall and not the clock, and nothing
    bounds their sum. Twenty corrections of 200 seconds back put the clock 66 minutes ahead of the
    wall with no hold. The expiry sweep then removes records 66 minutes early. A start 200 seconds
    behind the file begins at the file, by the floor of ADR-156 point 10. One more correction of 200
    seconds then puts the clock 400 seconds ahead.
- **Decision:**
  1. At each tick of a running clock with no step, where the clock time is more than 5 minutes away
     from the wall time, the clock holds with `ends = "quiet"`, as after a step. The quiet hour
     starts at that tick.
  2. Where the wall is ahead of the clock, the gap adds to the forward steps of the hold. A wall
     behind the clock adds nothing.
  3. The end of the hold moves the anchor to the wall, as for a step. A held clock is not judged
     against the wall, because its anchor stays until the hold ends.
- **Why not:**
  - An anchor that moves to the wall at each tick: a creep of steps under 5 minutes each then moves
    the clock up to 5 minutes a minute, and the floor of a start no longer holds (plan pass
    ZC-P-001).
  - A bound on the sum of the corrections alone: a start behind the file, and the drift of the
    boot-time clock, put the clock away from the wall with no correction.
- **Consequences:**
  - At each tick of a running clock, the clock time is within 5 minutes of the wall. So the drift
    of a running clock moves an expiry at most about 5 minutes early or late.
  - A hold delays expiry with no fixed bound. It lasts at least one quiet hour, and without the gate
    `Synchronized` it lasts until the resume.
  - A host whose time client makes many small corrections in one direction holds the clock once
    their sum passes 5 minutes, for a quiet hour, and longer without the gate `Synchronized`.

## ADR-355: The time of the zone clock file is the start of an open outage of expiry (supersedes part of ADR-156 point 10)

Decided 2026-11-12 by the maintainer, with task 17 of `11-console-parity/01-zone-editing.md`
(Codex plan pass ZC2-P-002, review ZC2-A-004).

- **Context:**
  - ADR-156 point 10 says that `aging.clock` holds the last aging time. ADR-334 point 7 adds the
    outage of expiry. At a start, a record waits where its expiry time falls after the time of the
    file and at or before now. It waits for one quiet hour with the gate `Synchronized`, or for the
    resume.
  - The hourly write moves the time of the file forward. After a crash or a restart inside
    the outage, the records of the old outage then fell before the time of the file. So they went at
    the first sweep after the next hold.
- **Decision:**
  1. In version 1 of `aging.clock`, `time` is the start of the open outage of expiry, where one is
     open. Otherwise it is the last time of the clock. Every write keeps the start while the outage
     is open: the mark of a start, the hourly write, a hold, a repair and the stop.
  2. The end of the outage writes the clock time into `time`, synced, before the limit of a sweep
     moves to now.
  3. No key is added, and the version stays 1.
- **Why not:**
  - A table `[outage]` with its own start: it adds a key that every reader must agree on, for a
    fact that `time` already holds.
- **Consequences:**
  - A restart inside the outage opens the same outage again, so its records still wait.
  - The floor of a start, the later of the wall and the time of the file, is an older time while
    an outage is open. The clock then begins at the wall, which is the safe side.
  - The backward gap of a start compares the wall with that older time. A wall that went back by
    less than the age of the outage is then no backward gap. The clock begins at that wall, so its
    records leave late, never early.
  - The outages of aging of A6a read `time` with this meaning.

## ADR-356: A span of a library exists only where the filter asks for it (supersedes a point of ADR-348)

Decided 2026-11-12 by Zeus, for task 8s4 of `11-console-parity/04-logs-and-stats.md` (review
LS4-001, short check LS4-F-001). The landing fixes the number.

- **Context:**
  - ADR-348 says that the cap of the HTTP and QUIC libraries acts on events alone and lets every
    span pass, so that a span that a directive of the `EnvFilter` names stays enabled
    (review QL-C3-001).
  - Task 8s4 lets the ring of recent lines take an event only where its target and each span
    around it belong to a crate of the server (ADR-353). A line inside a span of a library can hold
    the fields of that span.
  - Under a bare `debug` or `trace`, with no library named, the cap let the spans of the
    libraries through. quinn polls its connections in its `debug` span `drive`, and rustls calls
    the ticket keys of the server inside it, which warn where a key cannot be made. So that
    warning, and any event of the server inside such a span, fell out of the ring.
- **Decision:**
  1. The cap lets a span through where its target belongs to a crate of the server, where the
     filter names a target of the same family, or where the filter holds a directive of a span
     (`[`). A target is of the same family where the first segment of the target of the span, up
     to its first `::`, is a prefix of the first segment of a target that the filter names, or
     that segment is a prefix of it. So `quinn=debug` lets the spans of `quinn` and of
     `quinn_proto` through the cap. The `EnvFilter` still decides whether each span is enabled.
     This rule is for spans alone, and the cap of events keeps the rule of ADR-348.
  2. Every other span of a library is disabled. So under a bare `debug` or `trace` of `log_level`
     or of `TADORU_LOG`, no span of a library exists, and an event of the server that runs inside
     one reaches the ring with no field of that span.
  3. A span that the filter asks for stays: the operator named its library, or a span. An event of
     the server inside it stays out of the ring, and standard output keeps it, with the span.
  4. The cap of events stays as ADR-348 says: each root at `info`, and only a name of the library
     lifts it.
- **Why not:**
  - Let every span pass and take the events of the server inside a span of a library into the
    ring. The line holds the fields of the span, which can be text of a peer.
  - Format the line of the ring apart from the line of standard output, with no span of a
    library. The ring and standard output share one formatted line (ADR-339), and a second form
    costs a second format of every event.
- **Consequences:**
  - Under a bare `debug` or `trace`, a line of the server on standard output no longer carries the
    spans of quinn or h2 as context, because those spans no longer exist there.
  - A filter with a `[` inside the value of a field reads as one with a directive of a span, and
    lets every span through, as before this decision.
  - Every crate in the lock that makes spans outside its tests, h2, quinn, quinn-proto, hyper,
    tower-http and tokio, is in a family of the cap, or makes spans only behind a configuration
    that this build does not set.

## ADR-357: The public repository is `bitcldr/tadoru` (supersedes the repository name of ADR-347)

Decided 2026-11-13 by the maintainer, with `11-console-parity/09-update-check.md`.

- **Context:**
  - ADR-347 named the public repository `TadoruDNS/tadoru`, because the API of GitHub gave that
    name for all three owners that the tree held, and because the remote of the checkout said so.
  - The repository carries the name `bitcldr/tadoru` again. The remote of the checkout of the
    maintainer says `https://github.com/bitcldr/tadoru.git`, and the maintainer named that address
    as the home of the project.
  - ADR-347 rejected `bitcldr/tadoru` as the feed of the update check, because that name only
    redirected then, and the check follows no redirect.
  - The console is a part of this repository since ADR-351, so the two links of phase 10 to a
    repository of the console alone name a repository that no longer holds it.
- **Decision:**
  1. The public repository of the project is `bitcldr/tadoru`. The feed of the update check is that
     owner and that name.
  2. `repository` of the workspace names `https://github.com/bitcldr/tadoru`, and every crate
     inherits it, so `CARGO_PKG_REPOSITORY` gives it. `console/package.json` names the same
     address, with `directory` set to `console`.
  3. The CI badge of `README.md`, the clone commands of `manual/install.md` and
     `manual/building.md`, the `Documentation=` lines of the units of `packaging/`, and the links of
     the issues and the milestones of the feature files name `bitcldr/tadoru`.
  4. The links of phase 10 to the console point at `console/` of this repository.
  5. The project keeps every old owner name, `Tadoru-DNS` and `TadoruDNS`, as ADR-347 asks for an
     old name. A party that takes a freed name can serve a false release to a binary of before a
     move.
- **What it changes of older rules:** the name of the public repository in ADR-347, and its
  rejection of `bitcldr/tadoru` as the feed. The rest of ADR-347 stands: the feed is a constant of
  the binary, the check follows no redirect and sends no token, and no setting names the feed.
- **Rejected:**
  - `TadoruDNS/tadoru` as the feed with `bitcldr` as the remote alone: the check then asks a name
    that redirects, and a redirect that the check does not follow fails it with `unavailable`.
  - A feed that follows a redirect: a moved or private repository then reaches the check by another
    way, which ADR-347 rejected and this decision does not reopen.
- **Consequences:**
  - The tests of task 5 of `09-update-check.md` compare the feed with `CARGO_PKG_REPOSITORY`, so
    they hold the two to `bitcldr/tadoru`.
  - A binary of before this decision asks `TadoruDNS/tadoru`. While the project holds that name,
    the request redirects and the check fails with `unavailable`, which costs a failed check and
    nothing more.
  - The website keeps its own repository, which this decision does not name.

## ADR-358: One workflow publishes each release, built once and never replaced (amends ADR-350)

**The consequence on the times of the fuzz is superseded by ADR-375**: a pull request runs no fuzz, and a
push to main replays the seeds of each target. Kept as written, because this log is append-only.

**Point 12 is superseded by ADR-372**: the tests of a release are jobs of `release.yml`, and `packaging.yml`
goes. Kept as written, because this log is append-only.

**Point 4 and its consequence on hosted runners are superseded by ADR-374**: `plan` and `publish` run on the
self-hosted runner, with the write token there. Kept as written, because this log is append-only.

Decided 2026-11-16 by the maintainer, with `18-ops-polish/01-packaging-final.md`. The plan had one Codex pass
(P1 to P14), and its first docs had two reviews (D1 to D11, E1 to E22).

- **Context:**
  - ADR-350 kept four workflows and left image publication outside them. Nothing publishes a binary or an
    image today, and `manual/install.md` says that there is no release.
  - The CI (continuous integration) jobs of pull requests ran on the self-hosted runner, so code of any pull
    request ran on the machine that a release builds on.
  - The first draft held the release logic in Node scripts, which no check of the repository covers, and
    built arm64 under emulation.
- **Decision:**
  1. A fifth workflow, `release.yml`, publishes releases. A successful CI run of a push to main, a push of a
     tag `v*`, or a run by hand on main asks for a release. The gates below decide whether one is made. Its
     jobs are `plan`, `build`, `test` and `publish`.
  2. A run publishes only the source of one commit that is on main and whose CI run of a push has a
     successful job `ci passed`. That job needs every other job of `ci.yml`, and the gate reads no other job
     name.
  3. Every job of a push to main runs on the self-hosted runner, so the gate needs no hosted minute. A pull
     request or a run by hand runs `ci.yml` on GitHub-hosted runners with a read-only token. This routing is
     not the control that keeps the code of a pull request off the runner, because a pull request can change
     the routing. The control is the state of the repository: it is private, workflows of fork pull requests
     are off, and the maintainer is the only collaborator. Before the repository goes public, it requires
     approval for every outside contributor.
  4. The build of a release runs on the self-hosted runner with no write token. Publication runs on a hosted
     runner and alone holds the write and signing permissions. It compiles nothing: it runs a helper that the
     read-only `plan` job built, and it checks the helper's digest.
  5. The logic of a release is a Rust crate `xtask`. It is not shipped.
  6. A build of main is version `X.Y.Z-dev.N`, or `X.Y.Z-P.dev.N` where Cargo has the prerelease `P`. N is the
     run number of `release.yml`. A tag must be `v` and the Cargo version. The order rule counts tags only. A
     tag must rank above every earlier tag. A build of main must rank above the newest tag. A build of main
     never blocks a tag. A build of main from a commit that is the commit of the newest dev release, or an
     ancestor of it, is refused.
  7. One publication runs at a time, across all refs, in a queue that keeps up to 100 waiting runs
     (`queue: max`). A run past 100 is cancelled and needs a re-run. A release with the same tag, commit and
     bytes is completed, and no order rule refuses it. Before it creates a release, publication checks the
     order rule, the rule on old commits and the floor of pruning again.
  8. The binary reports this version in `--version`, `GET /api/info`, the log and its user agents. An archive
     of the configuration keeps the Cargo version. The update check must compare this version too.
  9. The owner and the image name come from the repository of the run: `ghcr.io/<owner>/tadoru` (the GitHub
     Container Registry). Image tags are versions alone. No tag moves.
  10. A tag, a release asset or an image tag is never replaced with other bytes. A rerun adds what is missing
      and keeps what matches.
  11. Each asset has the digest that GitHub records, and `SHA256SUMS`. While the repository is private, these
      are the whole check. Once it is public, each archive and the image also get a build provenance
      attestation of GitHub.
  12. `packaging.yml` can be called with a staged payload, and then tests those bytes on amd64 and on arm64.
  13. Each publish run deletes the dev releases past the newest 20, with their tags and their images. A
      stable, alpha, beta or rc release is never deleted. The repository holds the admin role on the image
      package for this, and no token secret is kept.
  14. A run by hand takes the input `stop_after_upload`, off by default. On the first attempt of a run, it
      fails the publication on purpose after the uploads, so the maintainer can prove the recovery.
- **What it changes of older rules:** the count of four workflows of ADR-350, its consequence that runner
  assignments stay the same, and its consequence that image publication stays outside. It also amends the
  word "public" of ADR-357, and nothing else of it. The repository is private for now. The owner, the name
  and the rules of the update feed stand. A download of a release needs a login, and the update check, which
  sends no token, reports `unavailable` until the repository is public.
- **Accepted risk:** build scripts, procedural macros and the build of the payload run only in read-only jobs.
  But the runtime code of the helper's dependencies runs in `publish` with the write token, and `publish`
  trusts the helper that `plan` built. The digest of the helper detects a change in transfer, not a bad build.
  So the helper keeps a small set of dependencies, fixed by `Cargo.lock`.
- **Rejected:**
  - Node scripts for the logic: no lint, format, type check or test of the repository reaches them.
  - Shell alone: the gate and the conflict rules read JSON and compare digests, which shell cannot test well.
  - A signed manifest of our own: GitHub's asset digests, and its attestations once public, cover the need.
  - Keyless signing with `cosign` while private: the public log then holds the name of the private repository.
  - A list of required CI job names in the gate: a renamed step then stops every release, and nothing says why.
  - An order rule over dev builds too: a dev build of `0.2.0` then blocks the tag `v0.2.0-beta.1`, because
    `dev` sorts after `beta`.
  - The default concurrency queue of one waiting run: a third publication then cancels the waiting second one.
- **Consequences:**
  - Each eligible push to main makes a prerelease, and the release list keeps 20 of them.
  - A refused build of main fails the run, and the message says to raise the version in Cargo.toml.
  - Dev versions can go down in SemVer order. After `0.2.0-dev.60`, a Cargo version of `0.2.0-beta.1` gives
    `0.2.0-beta.1.dev.61`, which sorts lower. A node on `0.2.0-dev.60` is not told of it.
  - A pull request fuzzes each target for 10 seconds on a hosted runner. A push to main fuzzes for 60 seconds.
  - The recovery from a failed publication is "Re-run failed jobs", within the 30 days of GitHub.
  - `plan`, `test` and `publish` run on hosted runners. A minutes outage stops publication, but not CI.
  - A tag run uses `release.yml` as it is at the tag.

## ADR-359: A release image takes the binaries of the release build (supersedes point 8 of ADR-351 for release builds)

**Point 5, its rejection of emulated arm64 tests and its consequence on arm64 minutes are superseded by
ADR-373**: the tests of a release run on the self-hosted runner, and arm64 runs under emulation. Kept as
written, because this log is append-only.

Decided 2026-11-16 by the maintainer, with `18-ops-polish/01-packaging-final.md`.

- **Context:**
  - Point 8 of ADR-351 builds the console in a Node stage and the server in a Rust stage of the image. For two
    architectures, that compiles the server two times, and arm64 under emulation, five to ten times slower.
  - A release also ships archives. Two builds of one version give two sets of bytes, and nothing proves that
    the image runs the binary of the archive.
- **Decision:**
  1. A release builds the console once with `just build-console`, and the server once per target with
     `cargo zigbuild` for `x86_64-unknown-linux-gnu.2.31` and `aarch64-unknown-linux-gnu.2.31`, on the x86_64
     self-hosted runner. No build runs under emulation.
  2. The binaries link against glibc 2.31 or older, so they run on Debian 11 and on the 64-bit Raspberry Pi
     OS 11, and later. The build refuses a binary that needs a newer symbol.
  3. `packaging/release/Release.Dockerfile` copies those binaries into the runtime layout of
     `packaging/Dockerfile`. It compiles nothing, and no stage of the target platform runs a command.
  4. The release checks the exported image: two platforms, the binary of each archive, and the file capability
     on each binary.
  5. The full packaging test runs on amd64 and on GitHub's hosted arm64 runner, on the same bytes.
  6. `packaging/Dockerfile` and point 8 of ADR-351 stay for developers and for the packaging test of a pull
     request.
- **What the build trusts:** `console/out/` of a release comes from a clean checkout of the planned commit and
  `pnpm-lock.yaml`, as ADR-351 says. The release job deletes any `console/out/` before the build.
- **Rejected:**
  - Emulated arm64 builds: slow, and a second compiler path to keep.
  - Emulated arm64 tests: GitHub's hosted arm64 runners work in private repositories since 2026-01-29.
  - A static musl build: it changes the allocator of the DNS path, which needs a measurement first.
  - `cross`: it needs Docker for each target and pins its own glibc per image.
- **Consequences:**
  - The release needs `zig` and `cargo-zigbuild`, pinned in `mise.release.toml`.
  - An arm64 hosted runner has 2 vCPUs and takes minutes of the plan of the account.

## ADR-360: The client of HTTP/3 runs `h3` on a glue of its own over quinn (supersedes ADR-341 point 7)

**The clause of point 7 on the listener of `server` is superseded by ADR-367**: the listener runs `h3`
on the glue of `http3-quic`. Kept as written, because this log is append-only.

Decided 2026-11-16 by the maintainer (decision 660), with task 17 of
`11-console-parity/05-resolver-and-forwarders.md`, after the plan pass of Codex (reviews H3C-P-001
to H3C-P-003). The landing fixes the number.

- **Context:**
  - ADR-341 point 7 says that `h3://` is DoH over HTTP/3 in `resolver`, with `h3` and `h3-quinn`.
  - `h3` runs on any QUIC library through the traits of `h3::quic`. `h3-quinn` 0.0.10 is the glue of
    those traits over quinn that the project of `h3` ships. No later release of either exists on
    2026-11-16.
  - The receive stream of `h3-quinn` moves its quinn stream into a read that waits. A stop of the
    stream in that time finds no stream and panics. A client stops the response of every query that
    a race or a deadline drops, so the panic is on the path of an ordinary timeout (H3C-P-001).
  - `h3` buffers a whole frame other than DATA before it decodes it, and each read gives the peer
    more credit. The receive windows of QUIC then bound nothing. A peer can declare a frame of a GiB
    on a request stream or on the control stream, and the control stream has no deadline (H3C-P-003).
  - The send stream of quinn finishes on its drop. A query that drops while `h3` writes its HEADERS
    then ends its request in place of resetting it (H3C-P-002).
- **Decision:**
  1. `h3` stays the library of HTTP/3, and quinn the library of QUIC (ADR-001). `resolver` uses no
     `h3-quinn`. `resolver/src/http3_quic.rs` implements the traits of `h3::quic` over quinn for the
     client of DoH over HTTP/3. It parses no frame of HTTP/3 and no QPACK, and it holds no DNS.
  2. A read polls its quinn stream in place, so a stop, an ID and a drop always find it.
  3. A request stream hands at most 128 KiB to `h3`, its receive window. A unidirectional stream of
     the peer hands at most 16 KiB in its life. A read past its bound fails as an internal error,
     and `h3` closes the connection with `H3_INTERNAL_ERROR`.
  4. A request stream that drops before its own end resets its send side and stops its receive side
     with `H3_REQUEST_CANCELLED`, in every phase.
  5. `resolver` turns on the feature of `h3` for such glue,
     `i-implement-a-third-party-backend-and-opt-into-breaking-changes`. It shows `ConnectionState`,
     whose `is_closing` tells the client that a GOAWAY came. The feature unifies across the
     workspace, and it changes no behavior in `server`. `server` names it on its own `h3` too,
     because the feature drops a mark of `non_exhaustive`, and the listener matches
     `StreamError::RemoteClosing` as a plain unit variant: without the feature, `server` would not
     build alone.
  6. `resolver::testing::Peer::over_http3`, a test server behind the feature `test-signing`, runs
     the server of `h3` on the same glue. Its request streams then take the drop rules of a client,
     which no test of a server reads.
  7. The rest of ADR-341 point 7 stands: the client shares the QUIC endpoint of DoQ, each connection
     has the client configuration and the pool of its own protocol, and it never falls back to
     HTTP/2 or to plain DNS. `server` keeps `h3-quinn` for its listener.
- **What it changes of older rules:** ADR-341 point 7 named `h3-quinn` for the client. The client
  now has its own glue.
- **Rejected:**
  - A copy of `h3-quinn`, fixed, under `[patch.crates-io]`: it forks a dependency for the whole
    workspace, the listener of `server` included, whose bounds are not those of a client.
  - `h3-quinn` with no stop of a read that waits: a cancel resets the send side and drops the
    stream, and quinn's drop stops it with code 0. That fixes the panic alone. The buffer of a frame
    keeps no bound, and a cancel inside `send_request` still finishes the stream.
  - A fork of `h3` from another publisher (`trev-h3`): a new dependency of no review, which
    fixes neither fault.
- **Consequences:**
  - An update of `h3` can change its traits of `h3::quic` or the parts that the feature shows. The
    glue then changes in the commit of the update, and its tests pin what the client relies on.
  - A server that sends many unknown frames on its control stream over a long time passes the bound
    of 16 KiB. Its connection closes, and the next query pays one new handshake.

## ADR-361: The reader of PKCS #12 reads the names of a certificate in place with `der`, and takes no `x509-cert` (supersedes part of ADR-343 point 4 and of its Consequences)

Decided 2026-11-16 by Zeus (decision 665 Q3, after the plan pass PB-P-002 and PB-P-003 of task 13
of `11-console-parity/07-web-service.md`). The grant N1 of decision 665, to add `x509-cert` to the
workspace, was not used.

- **Context:**
  - ADR-343 point 4 lists `x509-cert` 0.2.5 as a dependency of `config`, and its Consequences say
    that it joins the readers of X.509 of the binary "for the names in the reader".
  - Rule 10 orders the chain by the DER bytes of the names. The decoder of `x509-cert` sorts the
    values of each SET of a name, so a name decoded and encoded again is not the bytes of the
    file. `webpki` compares the issuer and the subject as the bytes of the certificate.
  - The decoder of the whole certificate in `x509-cert` also refuses what `webpki` takes, such as
    a serial past 21 bytes.
- **Decision:**
  1. The reader reads each certificate in place with the reader of `der`. It reads the Certificate,
     its TBS and the optional version. The serial is an INTEGER of any length. Then come the
     algorithm, the issuer, the validity and the subject, and after the TBS the algorithm and the
     signature. The rest of the TBS is for the judge.
  2. The issuer and the subject are kept as the bytes of the file, and rule 10 compares those
     bytes. No SET of a name is decoded, sorted or encoded again.
  3. `config` takes no `x509-cert`. It stays in the build only as a dependency of `pkcs12`.
- **What it changes of older rules:** the entry of `x509-cert` in point 4 of ADR-343, and the line
  of its Consequences that gives `x509-cert` the names in the reader. The rest of ADR-343 stands,
  and ADR-061 stands whole.
- **Rejected:**
  - The names decoded with the types of `x509-cert`: two orders of one SET then compare equal, and
    the reader refuses certificates that the judge and a client take.
  - The names decoded with `x509-cert` and compared as the bytes of the file: the decode adds the
    same refusals, and its sort of each SET costs time that grows with the square of its values.
- **Consequences:**
  - Two encodings of one name in the view of RFC 5280, such as a PrintableString and a UTF8String
    of one text, are two names. A file whose chain needs them to be one is refused, or its
    intermediate is left out.
  - A name costs its walk as DER and the compares of its bytes. The root `Cargo.toml` and
    `Cargo.lock` do not change.

## ADR-362: DNS over HTTPS on HTTP/3 is a transport of its own, `h3` (reverses the rejected choice of `08-encrypted-transports/03-doq.md`)

Decided 2026-11-16 by the maintainer (decision 678, review H3-A-001 of task 17 of
`11-console-parity/05-resolver-and-forwarders.md`), and recorded by task 21 of that file.

- **Context:**
  - Phase 08 served DoH on HTTP/3 with `Transport::Https`, and `03-doq.md` rejected a variant of its
    own: one transport for every version of HTTP, and the version as a label of a metric.
  - Task 21 gives the DNS client a transport of HTTP/3, so one word has to name HTTP/3 in the
    request and the answer of the DNS client. The words `h3` of `UpstreamProtocol`, of
    `Encryption::Http3` and of a step of the path of a query (task 17) already name it.
- **Decision:**
  1. `tadoru_core::Transport` gains `Http3`, with the label `h3`. A query over DoH on HTTP/3 carries
     it in the query log, in every metric with a `transport` label, and in the API, apart from
     `https`, which keeps DoH on HTTP/2, HTTP/1.1 and `doh.sock`.
  2. Every rule of DoH reads `Transport::is_http`, which holds for both, so a new transport cannot
     pass a rule of DoH by a comparison with `Https`.
  3. Rows and hours that an older build wrote keep `https`. The query log adds the count `h3` of an
     hour in migration 19, NULL and read as 0 for an hour that an older build counted.
- **What it changes of older rules:** the "Rejected: a new `Transport::Http3` variant" of
  `03-doq.md`, which this reverses. Every ADR stands.
- **Rejected:** one `https` with the version of HTTP in a label alone, the old rule. The DNS client
  and its answer would need a word that the query log and the API do not have.
- **Consequences:**
  - A dashboard or a report that reads `transport="https"` counts less from the upgrade on, and
    adds `h3` to keep its sum. The manual says so.
  - A query log of version 19 is from the future for a build of 18.

## ADR-363: The server never deletes the old copy of the telemetry store (supersedes point 7 of ADR-340, and Zeus decision 672 for the deletion)

Decided 2026-11-17 by the maintainer (decisions 702 and 707), with Zeus decisions 701 and 703, for
task 17 of `11-console-parity/04-logs-and-stats.md`. The reviews are the two plan passes of task
17, PC-P-001 to PC-P-009 and PC-Q-001 to PC-Q-009, and the reviews of its code, PC-X-001 to
PC-X-009 and PC-A-001 to PC-A-012. The landing fixes the number.

- **Context:**
  - Point 7 of ADR-340 had the start delete the copy at the old place after a change of
    `telemetry_storage`, under checks of owner and identity. Zeus decision 672 kept the boot beside
    the identity, so an equal identity after a reboot deleted nothing.
  - Two plan passes found that no check of the server shows that a directory is the copy that it
    left. A copy of a state root carries its id, the identities of its directories and its boot.
    Each proof that the plans added opened a new way to delete a file that was not the old copy:
    the owner of the state root, a marker of the store in memory, a claim against a backup, and the
    recovery of a rewrite.
- **Decision:**
  1. The server never deletes, renames or writes a file at the old place of the store. It reads it
     with no link followed. The start sweeps the leftovers of a rewrite of the query log at its
     effective place alone.
  2. After a change, the start says where the old copy is: its absolute directory, its files and
     their room. It gives no command (decision 707). The manual tells a person how to delete the
     copy by hand after a check, and that no backup runs meanwhile. It never reports an old place
     that is, holds, or sits inside the state root or the directory of the store that runs.
  3. `telemetry.place` keeps the pending record of the old place until the copy is gone. The server
     looks at each start, and once a minute while it runs. Once the copy is gone, it ends the
     record, and tries again where that write fails. A place that does not read, and a runtime
     root that is missing or moved in the same boot, keep the record. The health gives the report
     until then.
  4. An old copy in the state root is judged by the state root of the start, with no recorded
     identity or boot: the boot proves nothing about a disk directory (Zeus decision 701). An old
     copy in the runtime root is judged by the identity and the boot that the record keeps. It was
     on a checked tmpfs, so another boot took it.
- **What it changes of older rules:** point 7 of ADR-340, which this supersedes, and the part of
  Zeus decision 672 that guarded a deletion with the boot. The boot stays in `telemetry.place`, for
  the reboot of a store in memory. Every other point of ADR-340 stands.
- **Rejected:**
  - The deletion of plan v1, by the recorded identity and boot: a copied state root deletes the
    live store of its original (PC-P-001).
  - A command that deletes the copy, in the report: a path that the log escapes or that is
    relative, or a directory that holds the state root, turns the command against the wrong files
    (PC-X-001 to PC-X-003, decision 707). A scan of the open files of other processes, which
    the command needed: it has no bound, and it misses a process that is not dumpable (PC-X-007,
    PC-A-002 and PC-A-003).
  - The proofs of plan v2: the owner, a marker with a token bound to the state root, a claim
    against a backup, and the sweep of a rewrite before the deletion. A state root restored in the
    place of another can carry its numbers and its token, the sweep can put a foreign file back
    under the name that the deletion then removes, and a private name of a removal loses what it
    held (PC-Q-001 to PC-Q-003).
- **Consequences:**
  - The disk or the mount keeps the room of the old copy until a person deletes it, or, for a copy
    in memory, until a reboot.
  - A copy that a person keeps keeps its rows, and a change back takes them again.
  - A state root copied while its store was in memory still names the directory of its original,
    so the two share one store, and the report of the copy can name the store of the original. An
    open task of the feature file binds the id to its state root. Until then the manual tells a
    person to check the path before they delete.

**The last consequence is amended by ADR-371**: the id of a store in memory is bound to its state root, so a copy of
a state root takes an id of its own, and the manual drops its warning on the path.

## ADR-364: The prune by size counts the pages in use of the query log, and the writer spends a budget of time on its upkeep in each pass (supersedes on the disk the first sentence of ADR-325 point 8 and ADR-325 point 9)

Decided 2026-11-17 by the maintainer (decisions 731 and 733), with Zeus decisions 732 and 734, for
task 23 of `11-console-parity/04-logs-and-stats.md`. The review is the plan pass of task 23,
LS-P-001 to LS-P-014.

- **Context:**
  - A server at `retention_mib` lost rows of its query log as `queue_full`, while the console was
    open. Its writer stalled in the prune by size.
  - On the disk the prune counted the pages in use and the whole `-wal` file. A read of the console
    holds the write-ahead log, so a checkpoint cannot cut it. A delete of 1000 rows then writes a
    frame for each page that it touches, up to about 2000 pages of the two scattered indexes, and
    frees far less. So each chunk raised the measure, the loop ran its 20 chunks with a checkpoint
    after each, the pass ended over its size, and the next pass ran the same loop at once.
  - The writer takes no row while it prunes, so the queue of 4096 rows filled. The prune also
    removed 20,000 rows a pass that never needed to go.
  - Deletes never make a held log smaller. So counting it never bounded the disk: under a reader
    that stays, the old prune grew the log faster, and ended with no row left.
- **Decision:**
  1. On the disk, the prune by size compares the pages in use, `(page_count - freelist_count) *
     page_size`, with `retention_mib`. The `-wal` file does not count. In memory the measure stays
     the pages in use and the log, because the log takes room in the mount there, and the prune
     there already waits while a reader holds the log.
  2. A connection that holds the log for hours, such as a shell of `sqlite3` with an open
     transaction, makes the log grow with every write and with no bound. This is accepted
     (decision 733). No row is lost for it. At the end of a prune pass, the writer warns when the log
     is over the larger of an eighth of `retention_mib` and the allowance of a fold, and no fold of
     the server holds it. Its words follow what a checkpoint found: another connection holds the
     log, or the checkpoint failed. It warns again when the size doubles or the cause changes. The
     gauge `dns_querylog_wal_bytes` shows the size, and a line says when the log comes back under.
  3. The upkeep of the writer in each pass, the prune and the give-back of free pages, has a budget
     of 100 ms. The budget is read between operations, so one operation that began runs to its end.
     The first step of the upkeep that has work always runs, and each later step reads the budget
     first. The delete of the gap records by age, one chunk a pass, runs outside the budget, so the
     rows by age never take its turn. A pass that the budget ends with old rows left is followed
     at once. The deletes of the upkeep run with no busy wait, so a lock of another writer fails
     them at once, and they try again at their minute.
  4. While the data is over `retention_mib`, a prune pass ends with no more data than the last pass
     that ended over its size. To hold this, the prune by size runs past the budget and past its
     cap of 20,000 rows a pass (decision 734). Three things end it first: a delete that fails, no
     row or gap record left to remove, and, in memory, a reader that holds the log, because there
     the log takes room and a delete grows it. The reference stays through a pass that fails or
     that waits for the lists. It goes when the data is under its size, or when nothing is left
     to remove. Where the deletes are slower than the inserts, rows then drop as `queue_full`.
  5. A give-back starts where the file is mostly free. It goes on in later passes, within the
     budget, while a page is free, and counts the pages that it gave back. It waits a minute of its
     own after a reader held the log or a checkpoint failed. The give-back of the open has the same
     budget and no busy wait, and the passes go on with the rest. A crash loses only the memory of
     a give-back that goes on: the next start begins one again only where the file is still
     mostly free, and below that the free pages stay for new rows.
  6. A turn of the writer that takes more than 1 s, not counting its wait for rows, logs a line
     with the time of each part of the turn that took 10 ms or more. The prune and the give-back are
     one part. The line comes once a minute at most. It counts the slow turns since the last line,
     and the rows that a full queue lost in them, and it is a warning where that count is above 0.
- **What it changes of older rules:** on the disk, the first sentence of point 8 of ADR-325 ("the
  prune by size counts the log") and its point 9, the allowance that the prune did not count. The
  cancel of a pass of the fold past its allowance stands: it ends the hold of the log. In memory
  both points stand. The sentence of `manual/configuration.md` that `retention_mib` counts the log
  goes.
- **Rejected:**
  - A cap on the passes in a row that end over the size: rows still give way to a log that deletes
    cannot shrink, and the stall only gets shorter.
  - A count of the log only as far as a checkpoint can cut it now: close to point 1, at the cost of
    a checkpoint for each measure.
  - A stop of the writes past a held log of `retention_mib`, or below a floor of free space: each
    bounds the disk, at the cost of rows lost while a reader stays, a new reason of loss and a new
    number. It can follow as an open task (decision 733).
  - A budget that wins over the size: the data can then pass `retention_mib` with no bound.
- **Consequences:**
  - The file on disk can be over `retention_mib` by the size of a log that a connection holds. The
    server's own holders end: the fold at its allowance or after 10 minutes, and a read of a route
    with its request.
  - A busy server keeps about `retention_mib` of rows, and no longer loses 20,000 rows at a time
    while the console is open.
  - A pass can still pass its budget: by one operation, which is a delete chunk, a chunk of the
    give-back, a checkpoint of a large log after its reader lets go, the prune of the buckets, the
    cut of the lists, or the full `VACUUM` of a file without incremental vacuum; by the delete of
    the gap records by age; and by the catch-up of point 4. The line of a slow turn names the part
    of the turn that took the time, such as `prune`, and not the operation inside it.

## ADR-365: A backup, a restore and a rewrite take the query log only in the state root, and the record of its place fails closed (amends point 8 of ADR-340, and points 1, 2 and 8 of ADR-330 as ADR-340 amended them)

Decided 2026-11-17 by the maintainer (decisions 717, 720 and 722) and Zeus (decisions 721 and 725), for task 18 of
`11-console-parity/04-logs-and-stats.md`. The reviews are the three plan passes of task 18, PB-P, PB-Q and PB-R, and
the reviews of its code. The landing fixes the number.

- **Context:**
  - ADR-340 point 8 had the backup, the restore and the rewrite follow the effective place of the query log, in memory
    too. The three plan passes found that the memory case needs a hold of the store in memory, a measure of its peak
    against `telemetry_memory_mib`, a recovery of a restore of its own, and a proof that a backup beside a running
    server reads the store that runs. Each fix of one gap opened another (decision 720).
  - A start let the store run where its write of `telemetry.place` failed. The file could then name a place where the
    store did not run, and a backup read an old copy as the log (PB-P-001, PB-R-001).
- **Decision:**
  1. **The source of a backup and of a rewrite** is the query log in the state root, where `telemetry.place` names the
     state root or is missing. Where it names the runtime root, a backup leaves the log out and says so, and a rewrite
     refuses the query log before it writes anything and says why. The files of the query log in the state root are
     then an old copy, which neither reads as the log nor changes (ADR-363 point 1). Where the file does not read, a
     backup leaves the log out and a rewrite refuses it, each with its reason.
  2. **The record fails closed.** A start runs its store only where `telemetry.place` durably names it: on the disk
     its root, and in memory its id and the identity and the boot of its directory. A write or a sync of the file that
     fails where one of those changes, and a sync of the state root after its read that fails, keep the log off at
     that start. A write that changes no more than that, such as the pending record alone, stays a warning. So each
     store that took rows is at the place that the file names, or at its pending record. Where the file does not
     read, the place is not known: on the disk the log still runs in the state root, and no backup carries it and no
     rewrite takes it until a person resets the file.
- **What it changes of older rules:** point 8 of ADR-340, and points 1, 2 and 8 of ADR-330 as ADR-340 amended them: no
  rewrite runs in memory, so the rewrite of ADR-330 stays one of the state root. The rule of task 16b that a failed
  write is a warning, for a change of the place.
- **Rejected:** the memory case of the plans v1 to v3 of task 18: a restore into `telemetry-<id>` with the hold of
  ADR-330, the peak of the room, an intent in the mark of the restore, the identity of the copy, and a field of the
  health that an online backup would read for the place of the running store.
- **Consequences:**
  - A query log in memory is in no archive, and no command rewrites it.
  - A state root that cannot take a write or a sync of `telemetry.place` keeps the log off at a start that changes its
    place, or that reads the file.

## ADR-366: A pruned dev version is never completed again (amends point 10 of ADR-358)

Decided 2026-11-17 by the maintainer, with task 15 of `18-ops-polish/01-packaging-final.md`, after the plan pass of
Codex.

- **Context:**
  - Point 10 of ADR-358 says that a rerun adds what is missing and keeps what matches. Rule C0 of the feature file
    completes a release with the same tag, commit and bytes, and no order rule refuses it.
  - Pruning deletes a dev version in three steps: the image, the release, the tag (P4). A pruning that stops after
    the image leaves a complete release with no image. C0 would then push the image of a pruned version again.
- **Decision:**
  1. A dev version whose run number is below the floor of pruning is refused in every state, before C0. The floor
     is the lowest N of the 20 published dev releases with the highest N, and a version at the floor completes.
  2. The floor comes from the releases that exist when publication runs. With fewer than 20 dev releases there is no
     floor.
- **What it changes of older rules:** point 10 of ADR-358: a rerun adds what is missing, except for a dev version
  below the floor, which it refuses.
- **Consequences:**
  - A rerun of a pruned run fails, also where its release is still there. The next build of main makes a new version.
  - A dev release deleted by hand lowers the floor, so a pruned run can publish again. Do not delete dev releases by
    hand.
- **Rejected:** a floor kept in a file or a variable of its own. It is a second source of truth that pruning must
  write, and the releases already hold it.

## ADR-367: The listeners of HTTP/3 run `h3` on a glue of our own, `http3-quic`, with bounds on what `h3` holds (extends ADR-001, amends ADR-345 point 2 and its Consequences, and supersedes the clause of ADR-360 point 7 on the listener of `server`)

**Point 2 is amended by ADR-369**: the glue also reads the names of the field lines of the first HEADERS frame
of a request, to refuse a malformed head. Kept as written, because this log is append-only.

Decided 2026-11-18 by the maintainer (decisions 768, 769, 771, 772 and 774), for tasks 18a and 19 of
`11-console-parity/07-web-service.md`, after two plan passes of Codex (reviews H3-P-001 to H3-P-010 and
H3-Q-001 to H3-Q-009). The landing fixes the number.

- **Context:**
  - ADR-345 point 2 gives the doors of the console `quinn`, `h3` and `h3-quinn`. ADR-360 point 7 keeps
    `h3-quinn` for the DoH3 listener of `server`.
  - `h3` 0.0.8 keeps a whole frame other than DATA before it decodes it, and `h3-quinn` 0.0.10 reads with
    no limit and gives the peer more credit at each read. So one client with no login can make a server
    keep a frame of any size. Small known frames do it too: `h3` reads before it decodes, so a flood of
    them grows its buffer (H3-Q-001).
  - `h3` reads one varint from GOAWAY, CANCEL_PUSH and MAX_PUSH_ID and reads the rest of their length as
    frames, so a bound on each frame alone does not hold (H3-Q-002).
  - `h3` keeps the ID of each request stream until it decodes its first HEADERS frame. A stream that
    drops before that stays in its set for the life of the connection (H3-Q-003).
  - `h3-quinn` hides `stopped()`, so a server cannot see a client that cancels its answer after its
    request ended. Its stream finishes with FIN on a drop, so a request dropped before its head reads
    as an empty answer.
- **Decision:**
  1. A new crate, `crates/http3-quic`, holds the server side of the traits of `h3::quic` over quinn. It
     depends on `quinn`, `h3` and `bytes` alone, and on no crate of the project. It holds no router, no
     setting and no listener. `server` and `api` depend on it. `resolver` keeps its client glue
     (ADR-360). The crates of the project no longer depend on `h3-quinn`. The h3 clients of the tests
     use it as a dev dependency.
  2. A reader of the heads of frames, our own, sees every octet before `h3` does. A read never crosses
     the end of a frame. The glue gathers each frame but DATA and hands it to `h3` whole, and hands the
     head of DATA alone and its payload in parts of at most 16 KiB. `h3` decodes after each read
     (`FrameStream::poll_next`) and takes a part of DATA in the call that read it
     (`FrameStream::poll_data`), so it holds no undecoded octet of a stream between two calls. It can
     keep the decoded trailers of a request while it waits for the end of the stream. The glue holds
     at most one frame of each stream, and no buffer between two calls. A stream lets its task go
     once after 64 handoffs or 64 KiB with no pause, so a flood of tiny frames cannot keep one poll
     of `h3` busy and every deadline of the caller fires.
  3. The bounds of a frame:
     - On a request stream: HEADERS at most 17 KiB, DATA of any length up to 4 GiB less one octet, and any other frame
       at most 16 KiB. A frame past its bound ends the stream with `H3_EXCESSIVE_LOAD`.
     - On the control stream: every frame at most 16 KiB, of any type. A frame past it closes the
       connection with `H3_EXCESSIVE_LOAD`.
     - A stream of QPACK, of push or of an unknown type takes 16 KiB in its life.
     - The type of a WebTransport stream (0x41) is refused with `H3_FRAME_ERROR`.
  4. The payload of GOAWAY, CANCEL_PUSH and MAX_PUSH_ID is exactly one varint. Any other length closes
     the connection with `H3_FRAME_ERROR` (RFC 9114 section 7.1), on any stream. So does a stream that
     ends inside a frame: `h3` 0.0.8 can reach an assert on a DATA frame cut by FIN, so the glue never
     hands such an end on.
  5. A request stream counts as taken once its head resolved. A connection on which more than twice
     its limit of streams were abandoned before that closes with `H3_EXCESSIVE_LOAD`.
  6. The frames that the glue gathers on one connection take a budget of 256 KiB (decision 774). A
     frame takes room for its whole length before its payload is read, so a stream that holds room
     always ends its frame, and its room goes back when the frame goes to `h3`. Trailers keep their
     room until the stream ends, because `h3` can keep them. A stream that finds no room waits,
     holding none, until a stream gives room back. The head of a frame and DATA take none.
  7. A breach of a request stream is final for both halves: its send side resets with the code of the
     breach, and no FIN follows.
  8. The caller gets `stopped()` of each request stream. A stream that drops before its end resets and
     stops with `H3_REQUEST_REJECTED` while its head has not resolved, and with
     `H3_REQUEST_CANCELLED` after it. A late head gets `H3_REQUEST_REJECTED`, a setup past its deadline
     `H3_EXCESSIVE_LOAD`, a malformed message `H3_MESSAGE_ERROR`, and a cancel or the deadline of a
     write `H3_REQUEST_CANCELLED`.
  9. The end of the data of a request comes from the reader's count of empty DATA frames, not from a
     count of the empty results of `h3`.
  10. Both builders of a server turn grease off, so a peer that holds back the credit of a stream cannot
      make `h3` lose a frame of the control stream (H3-Q-007).
- **What it changes of older rules:**
  - ADR-001 names `h3` and quinn. This ADR adds a crate of our own between them for the listeners, as
    ADR-360 point 1 did for the client: the protocol logic that it holds is the reading of the heads of
    frames, which ADR-001 asks to be hand-rolled.
  - ADR-345 point 2 named `h3-quinn` for the doors of the console, and its Consequences said that the
    architecture names `h3-quinn` for `api`. They run on `http3-quic`, and the architecture names it.
  - The clause of ADR-360 point 7 that keeps `h3-quinn` for the listener of `server` no longer holds:
    the listener runs on `http3-quic`. ADR-360 point 1 stands: `resolver` keeps its own glue for the
    client. The rest of both ADRs stands.
- **Rejected:**
  - `h3-quinn` with its limits written down: a client with no login can grow the memory of a server
    without bound, a request dropped before its head ends with FIN, and a cancel after the request is
    not seen.
  - Two copies of the glue, in `server` and in `api`: one fix, twice, at each update of `h3`.
  - The glue in `server`, with `api` depending on `server`: it breaks ADR-088 point 9.
  - A patch of `h3`, vendored: kept as the fallback if a guard cannot be proven.
- **Consequences:**
  - An update of `h3` can change the places where it reads. The guards then change in the commit of the
    update, and the tests of the harness, which run the real `FrameStream` and count what it holds
    between two calls, pin what they rely on.
  - After a GOAWAY of the client, `h3` waits for the IDs it keeps. The listeners do not wait on that:
    they close on their own deadlines.

## ADR-368: A restore installs the query log only into the state root (amends ADR-365)

Decided 2026-11-18 by the maintainer (decisions 717 and 722) and Zeus (decisions 764 and 777), for task 18c of
`11-console-parity/04-logs-and-stats.md`. The reviews are the plan passes of task 18 (PB-P, PB-Q and PB-R) and the
reviews of 18c (PB-X-201 to PB-X-205 and PB-A-201 to PB-A-210). The landing fixes the number.

- **Context:** ADR-365 took the backup and the rewrite of the query log to the state root alone, and made the record
  of its place fail closed. A restore installs the log of an archive, so it needs a rule of where it may put it and
  what it may write over.
- **Decision:**
  1. A restore installs the query log of an archive only where the restored configuration keeps it on the disk: into
     the state root, as the store that ran there, or, where `telemetry.place` names the runtime root, into a state root
     that holds no file of the query log, with the store in memory as the pending record. It writes `telemetry.place`
     for the state root before its files, through the descriptor of the state root that it pinned.
  2. It refuses before it changes anything, each refusal with its way out: where it puts the log of the archive in the
     state root, and a rewrite of the query log left a file aside there; at a move from memory, where the state root
     holds a file of the query log (decision 717), or that store in memory is, holds or sits inside the state root, by
     the identities of the directories; and where it writes `telemetry.place`, and `telemetry.place.new` is no file.
  3. A restore whose configuration keeps the log in memory leaves the query log as it is (decision 722), and so does
     one where `telemetry.place` does not read.
- **What it changes of older rules:** ADR-365, whose points hold for the backup and the rewrite, gains the rule of the
  restore. ADR-365 stays as it landed.
- **Rejected:** a restore into `telemetry-<id>` with the hold of ADR-330, and a new id that would start the log in
  memory empty (decision 722 replaced it).
- **Consequences:**
  - After a restore into memory the log keeps the rows of the store that ran here, not those of the archive.
  - After a restore to the disk from memory, the store in memory is kept and no longer runs: the server reports it as
    an old copy until a person deletes it or a reboot takes it.

## ADR-369: The glue of HTTP/3 reads the names of the head of a request, to refuse a malformed head (amends ADR-367 point 2)

Decided 2026-11-18 by Zeus (decisions 797 and 799), for task 19 of `11-console-parity/07-web-service.md`, after
the reviews H3-X-202 and H3-A-211. The landing fixes the number.

- **Context:** `h3` 0.0.8 folds the pseudo-header fields of a head before its caller sees them. It keeps the last of
  two equal fields, takes one that comes after a regular field, and drops `:status` from a request. RFC 9114 section
  4.3 makes each such request malformed. The caller of `h3` cannot see them, and ADR-367 point 2 gives the glue the
  heads of frames alone.
- **Decision:**
  1. The glue reads the names of the field lines of the first HEADERS frame of each request stream before `h3` sees
     the frame (`http3_quic::head`). It reads a name from the static table of QPACK (RFC 9204 appendix A), or as a
     literal, with the Huffman code of RFC 7541 appendix B where the literal says so. It skips each value. It does
     this only to refuse a malformed head.
  2. It refuses a pseudo-header field that comes twice, one after a regular field, `:status`, which the static table
     holds at 24 to 28 and at 63 to 71, and one that RFC 9114 does not define, an uppercase one among them. Both
     callers, the adapter of `api` and the DoH3 listener of `server`, reset such a request with `H3_MESSAGE_ERROR`,
     before the router or the pipeline.
  3. It knows no dynamic table, as the server offers none. A section that it cannot read, such as one that names the
     dynamic table or ends inside a field line, goes on to `h3`, which refuses it. So the reader only adds refusals: a
     head that it cannot read meets the checks of `h3` alone, as before.
  4. `h3` still decodes the head and gives it to its caller, so ADR-001 holds: the reader is protocol logic of our
     own, beside the library.
- **What it changes of older rules:** ADR-367 point 2 named the heads of frames as all that the glue reads. It also
  reads these names now. The rest of ADR-367 stands.
- **Rejected:** a vendored patch of `h3` (decision 771 keeps it as the fallback): one more fork to carry at each
  update. A check in the adapter of `api`: the fields reach it already folded.
- **Consequences:**
  - The fuzz target `head_read` holds the reader, and its tests hold the Huffman code to the examples of RFC 7541.
  - An update of `h3` that checks these fields itself leaves this reader as a second check, which a later task can
    remove.

## ADR-370: The commit of a self-signed certificate only tries its lock, and the renewal task finishes it (amends ADR-344 points 3 and 4)

Decided 2026-11-19 by Zeus (decisions 810 and 818), for task 18 of `11-console-parity/07-web-service.md`, after the
reviews SR-P-001 to SR-P-009, SR-X-101 and SR-A-101. The maintainer confirmed it on 2026-11-19 (decision 833).

- **Context:**
  - ADR-344 point 3 makes the first certificate in the preflight of the revision that turns the source on, and point 4
    renames `current` at the commit of that revision, under the slots of the listeners.
  - A backup holds the `flock` of `pki/self-signed/lock` shared while it copies the store, and waits for nothing
    bounded (task 16a). A change of the store must not wait for it under the publishing mutex of `config::Live` or the
    slots, because every revision, the health and the reload of a certificate wait behind them (BL-P-003, BL-A-001).
  - The generation of the configuration of a revision is active before its commit runs, and no hook runs between the
    preflight and the publishing mutex. So the commit cannot take the flock first, and the revision cannot be refused
    once the certificate part of its commit fails.
- **Decision:**
  1. The bind half of the preflight writes the new generation, with the flock taken first, under no lock of the
     listeners. The open of the store and the hold of its write share one deadline of 30 seconds, so the preflight
     waits for a backup at most that long in all. A wait past it refuses the revision: the store is busy. The renewal
     task waits on a deadline of its own, of 30 seconds too, at each run.
  2. The commit of the revision only tries the flock, under the publishing mutex and the slots. Where the try or the
     commit of the store fails, the generation waits in the slots, and the renewal task commits it. The task takes
     the flock and then the slots, never the publishing mutex. It decides by the slots, which the commit of a
     revision moves before it wakes the task: it commits what waits only where the source generation of the slots is
     still the one that the generation was made under. Its rename of `current`, the sync and the prune run under the
     slots, the boundary of ADR-344 point 4. So a disk that stalls in that write delays the commit of a revision,
     which waits for the slots, until the write ends, as the write of a revision under the publishing mutex does
     already. It never serves a certificate that the durable `current` does not name (decision 823).
  3. Until then the certificate before it keeps serving, with the old names after a change of names. At the first
     revision that turns the source on, no certificate serves until then. The health says `renewal_failing` with the
     reason, or `expired` where the certificate that serves has ended, and the task tries every minute.
  4. Every path serves the generation that the durable `current` names, so no path serves an older one.
  5. The drop of a generation that nothing committed does no work on the tree. The next run of the task, the prune of
     the next commit or the next start removes its directory.
  6. A certificate from the clock floor carries the organizational unit `dates from the clock floor` in its subject,
     and a renewal before the clock is trusted comes only where it ends later than the old one.
- **What it changes of older ADRs:** ADR-344 point 3, which had the first certificate serve at the start of the
  listeners in every case, and point 4, which renamed `current` at the commit of its revision in every case and
  removed a refused generation at the next start alone. The rest of ADR-344 stands.
- **Rejected:**
  - The flock held from the preflight to the commit: a save whose preflight passed and whose stage or activation then
    failed leaves the hold with no bound, and every backup waits for it.
  - A bounded wait for the flock under the publishing mutex and the slots: a backup then holds every revision and the
    health for that bound.
  - Every commit through the task: the first certificate then always serves a moment after the listeners start.
- **Consequences:**
  - A backup that runs at a change of names makes the old names serve for its length, and one that runs at each try
    of the task delays the new certificate each time.
  - `manual/encrypted-dns.md` and `manual/troubleshooting.md` say so.

## ADR-371: The record of a store in memory is bound to its state root by the identity of the state root (carries out ADR-340 point 5, amends the last consequence of ADR-363, and amends points 1 and 2 of ADR-368)

Decided 2026-11-19 by Zeus (decisions 703, 820 and 821), for task 19a of
`11-console-parity/04-logs-and-stats.md`. The maintainer confirmed it on 2026-11-19 (decision 833). The review is
the plan pass SB-P-001 to SB-P-005.

- **Context:**
  - `telemetry.place` names `telemetry-<id>` of the runtime root, and a copy of a state root carries the file. So
    two servers that share a runtime root share one store, and a copy on the disk reports the store of its
    original as its own old copy (ADR-363, Consequences). That breaks ADR-340 point 5.
  - Nothing in the bytes of a state root tells a copy from its original, so a random token goes with the copy
    (PC-Q-001). What differs is the directory: two directories that both exist never have one device and inode.
  - That identity proves nothing across a reboot, where a disk can take another device number (decision 701). But
    a store in memory lives one boot at most.
- **Decision:**
  1. A record whose place is the runtime root also holds the device and the inode of the state root that wrote it,
     links followed: version 3 of `telemetry.place`. A record whose place is the state root holds them already, as
     the identity of its directory.
  2. A start and a restore compare that identity with the state root of now. Where it differs, or where a record of
     the runtime root holds none, the record is of another state root. Only a development build wrote a record in
     memory with none (versions 1 and 2), since no release kept the query log in memory before this rule (review
     SB-P-001). The start reads such a record as a missing file. It keeps no id, no store and no pending record of
     the runtime root, and writes a new id at once, in a record of the state root, before any directory is made. It
     deletes, renames or writes nothing in the directory of the store that the record names; a start in memory then
     makes its own directory under the new id. Its warning names the directory that it leaves, says that its owner
     is not known, and says to check that no server uses it before a deletion. Where that write fails, memory is
     off, and the disk is off too where the file named the runtime root, since the store of the state root is then
     not the log that the durable file names (ADR-365 point 2, review SB-A-101). Before the rename the visible file
     still names the runtime place. After a rename whose sync of the directory failed, the visible file names the
     state root, but the durable one can still name the runtime place, which a loss of power brings back, so the
     disk stays off then too (review SB-Y-003). A missing file, and a record of the
     state root, still run on the disk. A state root whose device and inode do not read writes nothing: the disk
     runs in the state root with the old copy not known, and memory is off (review SB-A-102).
  3. A restore applies the binding to a record of the runtime root alone. A record of the state root, bound or
     not, it leaves as it is, as before, and the next start reads it. For a record of the runtime root that is not
     bound, the restore keeps the refusals of ADR-368 point 2 over a file of the query log or an aside of a rewrite
     in the state root, so it never writes over rows on the disk (review SB-P-002). It then writes the record of
     the state root with a new id, with no pending record and no old copy, and it does not refuse where that store
     in memory is, holds or sits inside the state root, since that store is never reported. So ADR-368 point 1,
     where the store in memory becomes the pending record, and the refusal of point 2 by where that store sits,
     now hold for a record of the runtime root that is bound to the state root.
  4. The judgment of an old copy in the state root keeps decision 701: it is by the state root of the start, apart
     from this binding.
- **Rejected:**
  - A random token in the file or in a marker in the directory of the store: a copy carries it (PC-Q-001).
  - A token that changes at each start: a copy taken after that start carries the token of now.
  - A lock of the store that a running server holds: it misses an original that is stopped.
  - The path of the original in a marker, to follow a move: more state, and one more race, for a rare case.
  - A mismatch that keeps the id and drops only the pending record: a later change of the copy to memory takes the
    store of its original by that id.
  - Trust in a record in memory of version 1 or 2: a copy of one takes the store of its original, and then binds
    it to itself (SB-P-001).
- **Consequences:**
  - While the state root of the original exists in that boot, with the identity that it recorded, a copy never
    takes, reports or touches the store in memory of the original, and a restore into the copy records none of it.
  - A state root whose identity changes in one boot starts its store in memory empty, under a new id: a move to
    another file system, a mount again, or OverlayFS, whose inodes of directories can change between two mounts
    (review SB-P-004). So does a store in memory of a development build, once, at the upgrade. The old directory
    keeps its rows and its room until a reboot, or until a person deletes it after a check, and on a mount sized
    for one store the new one finds too little room until then. A reboot that gives the disk another device
    number draws a new id too, at no cost, since the store in memory went with the reboot.
  - Accepted cost, not a failure that is safe (review SB-P-003): the system can give the identity of a removed
    state root to a later directory, and two file systems can take turns at one device number in one boot. A copy
    whose state root gets the identity of its original that way takes the store in memory of the original. It then
    writes into that store, so the two histories mix, and its retention and its prune delete rows of the original.
    No byte of a state root can tell the two apart. Before this rule, every copy took that store, so the rule only
    narrows the case (decision 821).
  - An older build reads version 3 as a later version. A downgrade needs a fresh state root, as before.
  - The manual drops its warning to check the path of an old copy against a copied state root.

## ADR-372: The tests of a release are jobs of `release.yml`, and `packaging.yml` goes (amends ADR-350, supersedes point 12 of ADR-358)

**Points 4 and 9 are amended by ADR-375**: `scheduled.yml` replaces two workflows, and runs the three root
tests each night. Kept as written, because this log is append-only.

Decided 2026-11-20 by the maintainer, with `18-ops-polish/01-packaging-final.md`. The plan had one Codex pass
(P-1 to P-14).

- **Context:**
  - `packaging.yml` had two modes. A call from `release.yml` tested the payload of a release.
  - A run on its own built the image from source and ran the root tests.
  - Each job split into the two modes, with 31 conditions on one input.
  - The maintainer turned off its own runs on 2026-10-21. Only the call from `release.yml` still ran.
  - Since that day, nothing built `packaging/Dockerfile` from source or ran the three root tests of decision 831.
- **Decision:**
  1. The tests of a release are jobs of `release.yml`: `image`, `unit` and `oldest-libc`.
  2. They need `plan` and `build`, and take the commit and the payload from the outputs of those jobs.
  3. `publish` needs each test job.
  4. `packaging.yml` goes. Four workflows stay: `ci.yml`, `nightly-fuzz.yml`, `extended-checks.yml` and `release.yml`.
  5. The job `image-source` of `ci.yml` builds `packaging/Dockerfile` from source, starts it and asks it one query.
  6. `image-source` builds only where a change touches `packaging/`, `.dockerignore`, `console/`, `ci.yml` or the
     pins of its tools.
  7. `ci passed` needs `image-source`. A broken source image, or a leftover of a test that its last step cannot
     remove, blocks the release of that push. A release builds its own image from `Release.Dockerfile`.
  8. The manual build of both machines from source goes.
  9. The three root tests run nowhere until a later workflow takes them. An open task holds that work.
- **What it changes of older rules:** the list of workflows of ADR-350 and ADR-358. Point 12 of ADR-358,
  where `release.yml` calls `packaging.yml`.
- **Rejected:**
  - Keep `packaging.yml` as a called workflow: 31 conditions split each job, and one mode no longer ran.
  - The root tests in `ci.yml`: each push then builds a release binary and installs the service. Each release waits for that.
  - `image-source` outside `ci passed`: the release reads the conclusion of the whole CI run too, so the job
    blocks a release anyway. A broken `packaging/Dockerfile` is a real fault, and a block is the safe side.
- **Consequences:**
  - The check names of the tests lose the prefix `test /`.
  - A tag made before this change still calls `packaging.yml` at its tag.
  - A change to the console makes CI of that push longer by one image build.

## ADR-373: The tests of a release run on the self-hosted runner, and arm64 runs under emulation (supersedes point 5 of ADR-359)

Decided 2026-11-20 by the maintainer, with `18-ops-polish/01-packaging-final.md`. The plan had one Codex pass
(P-1 to P-14).

- **Context:**
  - Point 5 of ADR-359 runs the full packaging test on a hosted runner of each machine.
  - On 2026-11-20 the account started no hosted job, because its Actions billing was blocked.
  - Hosted minutes cost money while the repository is private. The self-hosted runner already builds each release.
- **Decision:**
  1. `image`, `unit`, `oldest-libc` and `arm64-emulated` run on the self-hosted runner.
  2. `image`, `unit` and `oldest-libc` test amd64.
  3. `arm64-emulated` runs the arm64 payload under QEMU user emulation on the x86-64 runner.
  4. It checks the exact version on Debian 11, the binary of the image, a start and one answer.
  5. `unit` installs the archive on the runner with `sudo`. The runner is a dedicated machine that the maintainer can rebuild.
  6. Each test job first runs one recovery script, `packaging/runner.sh`.
  7. The script removes what an earlier test left, where a label or a marker proves that a test made it.
  8. It never removes an object that no test made. It stops the job instead.
  9. The last step of each job removes what the job made. This is best effort.
  10. A lost runner or a forced cancel skips that step. The next test job then recovers first.
  11. The runner needs a one-time setup, which the feature file lists. No job installs a package.
- **What it changes of older rules:** point 5 of ADR-359, its rejection of emulated arm64 tests, and its
  consequence on hosted arm64 minutes. For a release, the consequence of ADR-350 that the systemd test uses a
  disposable hosted runner.
- **Accepted risk:**
  - Emulation runs the arm64 binary on the x86-64 kernel. It does not test native arm64 behavior.
  - It does not test the unit, the installer, port 53 or the file capability on arm64.
  - The Raspberry Pi of the maintainer is a separate manual test. It is not a gate of a release.
  - The tests run on the machine that built the payload. A second machine no longer checks the bytes.
- **Rejected:**
  - The full tests under emulation: slow, and systemd under emulation needs an arm64 system in a container.
  - `apt-get` in a job: each run then changes the machine.
  - Removal by name: a name proves nothing about who made the object.
- **Consequences:**
  - A release test needs no hosted minute.
  - The test jobs run one after the other.
  - A runner lost in a test can leave state until the next test job starts.

## ADR-374: `plan` and `publish` run on the self-hosted runner, with the write token there (supersedes point 4 of ADR-358 and its consequence on hosted runners)

Decided 2026-11-20 by the maintainer, with `18-ops-polish/01-packaging-final.md`. The plan had one Codex pass
(P-1 to P-14).

- **Context:**
  - Point 4 of ADR-358 runs publication on a hosted runner. That job alone holds the write token.
  - Its consequences keep `plan`, `test` and `publish` on hosted runners, so an outage of hosted minutes stops releases and not CI (review D4).
  - On 2026-11-20 no hosted job started, so no release ran.
  - The self-hosted runner already builds each release. A compromise of it can already put hostile code in a binary.
- **Decision:**
  1. `plan` and `publish` run on the self-hosted runner. Every job of a release then runs there.
  2. `publish` still checks out nothing and compiles nothing. It runs the helper only after the check of its digest.
  3. `plan` and `publish` download gh 2.104.0 in each job, checked by its digest.
  4. `publish` runs skopeo 1.13.3 from the one-time setup, after a check of its owner and its version line.
  5. gh, skopeo and the helper run with a new home directory in the temporary directory of the job, with
     `GH_HOST` set to `github.com`. The steps unset the variables of the runner that name another
     configuration, login or host of gh or of the containers.
  6. The registry login is a file in that directory. The last step removes these files. This is best effort.
  7. `plan` builds the helper with a short list of variables and the target of the host.
  8. `plan` refuses a cargo configuration outside the checkout.
- **What it changes of older rules:** point 4 of ADR-358, and its consequence that `plan`, `test` and
  `publish` run on hosted runners. The accepted risk of ADR-358 stands, and this decision widens it.
- **Accepted risk:**
  - The write token is now exposed to the runner. A compromise of the runner can publish.
  - It can read the token while `publish` runs, change the helper after its check, or change the payload.
  - The token can create tags and releases, push to branches and push images of the package. It ends with the job.
  - Earlier jobs on the runner already had root through Docker. Before this decision, they did not see the write token.
  - The code on the runner is the code on main, its dependencies and the actions of its workflows.
  - So a dependency that main takes in can reach the token of a later release.
  - The checks of each job keep stale tools and files away from `publish`. They do not stop a hostile earlier job.
  - The runner tries to empty its temporary directory between jobs. A process left by an earlier job can still read new files.
  - The control is the one of point 3 of ADR-358. The repository is private and has one collaborator.
  - Workflows of fork pull requests are off. A pull request runs on hosted runners.
- **Rejected:**
  - Publication on a hosted runner: no hosted job starts while billing is blocked.
  - A second account on the same machine: the first account is root, so the second one is not apart.
  - A new virtual machine for each job: it keeps jobs apart. It needs a host and a setup that the maintainer does not want now.
- **Consequences:**
  - A release needs no hosted minute. An outage of the runner stops CI and releases together.
  - A release can wait for the CI of newer pushes. After 24 hours in the queue, GitHub cancels its job.
  - A late run can be refused by the rules of order, and the next push then makes a new version.
  - Attestations, once the repository is public, come from a self-hosted runner. Their design must say what that proves.

## ADR-375: The gate replays the fuzz seeds, and the search and the slow checks run at night on the runner (supersedes a consequence of ADR-358, and amends ADR-350 and points 4 and 9 of ADR-372)

Decided 2026-11-20 by the maintainer, with the proposal to reorganize the workflows.

- **Context:**
  - A push to main took about 55 minutes on the one runner: 22 minutes of tests, then 33 minutes of smoke fuzz.
  - The runner runs one job at a time, so a release waited behind that run.
  - A pull request fuzzed each target for 10 seconds on a hosted runner. Hosted minutes cost money.
  - CI ran no check of the console. The three root tests of decision 831 ran nowhere (ADR-372 point 9).
  - Two scheduled files ran on hosted runners, and the long fuzz ran only by hand.
- **Decision:**
  1. On a push to main, the gate builds each fuzz target. It replays the seeds and the regressions of each
     target once (`-runs=0`), which takes seconds.
  2. The smoke fuzz of 60 seconds for each target leaves the gate and runs at night.
  3. A pull request runs on hosted runners: format, clippy, the Rust tests, the console checks and the
     workflow lint. It runs no fuzz, not even a build, and it builds no image.
  4. A push to main runs the same checks on the self-hosted runner. It adds the fuzz replay and `image-source`.
  5. A new job `console` runs the lint, the type check, the format check, the tests and the build of the
     console. `ci passed` needs it.
  6. `ci passed` needs every job. A skipped job fails it. The one exception is a job that a pull request skips
     on purpose.
  7. One file, `scheduled.yml`, replaces `extended-checks.yml` and `nightly-fuzz.yml`. Each of its jobs runs on
     the self-hosted runner.
  8. Each night it reads the published lists, asks the public forwarders, runs the three root tests and runs
     the smoke fuzz.
  9. Each night, a seventh of the targets fuzz for 30 minutes each. So each target has its turn once a week.
     The corpus stays on the runner. A part does not start while the corpora hold more than 4 GB, and it
     fails where it ends above 4 GB. This is a threshold at the start, not a cap: a part can grow the
     corpora past it, and then the maintainer clears the largest by hand.
  10. Each Sunday it adds the benchmark harness, the comparison with BIND, the bound of a config root and the
      lookups of a named forwarder.
  11. The jobs of the night form one chain, so only one job of the night waits for the runner at a time. A
      release that comes in the night still waits. A release has seven jobs, which run one at a time, and
      before each of them a job of the night can take the runner first. So a release can wait for seven
      jobs of the night. In the worst case it waits until the night ends. The night starts at 03:00 UTC.
  12. `.github/workflows/README.md` lists each workflow, its trigger, its runner and its cost.
- **What it changes of older rules:** the consequence of ADR-358 that a pull request fuzzes for 10 seconds
  and a push for 60. The list of workflows and the daily run of ADR-350. Points 4 and 9 of ADR-372: two
  workflows become one, and the three root tests run again.
- **Accepted risk:**
  - A crash that only a mutation finds shows up the next morning, not on the push. A release of that push
    can go out first.
  - A pull request does not build the fuzz targets or the image. A break there shows on the push to main,
    and blocks the release of that push.
  - The root tests install the service on the runner each night. The runner is a dedicated machine.
  - The runner of the releases now runs more code that comes from outside, each night: cargo-fuzz built
    from crates.io (an exact version), the newest nightly toolchain, the image of BIND built from Docker Hub
    and Debian and run with the host network, and the published blocklists of the day. It keeps its state
    between jobs, and `publish` later runs on it with a token that can write. A night job that leaves
    something behind can reach a release.
  - The condition `main` of each job of `scheduled.yml`, and the routing of `ci.yml`, are in the copy of
    the file on each branch, so a branch can change them. They are not a security control. What keeps the
    code of other people off the runner is one collaborator and no workflow for a pull request from a fork.
    The repository belongs to a user, so GitHub offers no group of runners to limit it further.
  - The night holds the runner for about 4 hours from 03:00 UTC, and for about 5 on Sunday. These are
    estimates. Most nights the fuzz builds start cold, because nightly moves each day, so a night can take
    longer. A release or a push that comes in the night can wait until the night ends.
- **Rejected:**
  - The smoke fuzz in the gate: it doubled the time of a push, and each release waited for it.
  - The root tests in the gate: each push then builds a release binary and installs the service.
  - The corpus in the cache of GitHub: it needs an upload and a download each night. It also shares 10 GB
    with the Rust caches of the gate.
  - The jobs of the night side by side: a release then waits for all of them.
- **Consequences:**
  - A push to main takes about 25 minutes, not 55. This is an estimate, which the first runs measure.
  - A failed console check blocks the release of that push.
  - A new fuzz target needs its name in the matrix of `ci.yml`, the matrix of `scheduled.yml` and the list
    `ROTATION`. A test holds all three to the fuzz workspaces.

## ADR-380: An archive with a passphrase carries a MAC over its manifest, from keys that HKDF splits out of a costlier Argon2id whose settings the archive records

Decided 2026-11-20 by the maintainer (decisions 855 and 889), for task 44 of `11-console-parity/10-audit-fixes.md`
(audit SEC-2). The review is the plan pass AM-P-001 to AM-P-006.

- **Context:**
  - A manifest holds a blake3 of each file, with no key. Only `secrets/`, `pki/`, `cluster/` and, with a passphrase,
    `auth.sqlite` are sealed. The generations, the zones and `control.sqlite` are plain. Somebody who can write where
    the archives are kept can change a plain file and its blake3, and a restore installs it without a word: forwarders
    that point at their resolver, a wider `allow_recursion`, or an `auth.sqlite` with one more admin.
  - The key came from Argon2id with the defaults of the crate, 19 MiB and 2 passes, a cost set for a login. The
    archive did not record them, so they could not change without breaking the archives already written. A restore
    ran Argon2id once for each sealed file.
- **Decision:**
  1. With a passphrase, a backup runs Argon2id (version 0x13) once, at 64 MiB, 3 passes and 1 lane, with an output of
     32 bytes, over the passphrase and the ASCII of the hexadecimal salt. It records the settings, and the names of
     the key function, the split and the MAC, in `encryption.keys` of the manifest. It does so also where it seals
     nothing.
  2. HKDF-SHA256 (RFC 5869), with an empty salt, splits that output into two keys of 32 bytes, by the labels
     `tadoru backup v2 seal` and `tadoru backup v2 mac`. The first seals each secret with XChaCha20-Poly1305, with its
     path as the associated data as before. The second is the key of an HMAC-SHA256. The output of Argon2id is never a
     key itself. HKDF and HMAC come from `ring`.
  3. The MAC is the HMAC over the bytes of `manifest.json` as the archive holds them. It is the entry right after the
     manifest, `manifest.mac`, as 64 lowercase hexadecimal digits. The manifest holds the size and the blake3 of each
     file, and a restore checks each staged file against both, the size first. So the MAC authenticates the bytes of
     the manifest and the content of each listed file as it stands once the archive is unpacked. A restore refuses an
     entry that the manifest does not list, and an entry of a kind that no backup writes, such as a sparse file,
     before anything reads the staged files (AM-X-001). A backup writes plain files alone, so a symbolic link and a
     hard link are refused before `tar` writes them: a hard link in place of one of two equal files passes their
     sizes and checksums, and a link that a later entry overwrites leaves no trace (AM-Y-001). The framing of `tar` is outside the MAC: the order of the
     files after the head, the end of the stream, and an earlier entry under a listed name that a later one
     overwrites.
  4. A restore reads the head of an archive within a bound of its decompressed bytes: the manifest, first and a plain
     file, and the entry after it. A manifest with `keys` and no `manifest.mac` after it, or the reverse, is refused.
  5. With a passphrase, a restore checks the names and the settings before any run of Argon2id: memory up to 64 MiB,
     up to 3 passes, and 1 lane, the cost that this build writes. An archive of a later build is refused by its
     version first. It runs Argon2id once, and checks the MAC with `ring::hmac::verify`, before the staging directory
     is made and before any entry past the head is read. A MAC that does not match gets one refusal, that the
     passphrase is wrong or the archive changed, because nothing tells the two apart. Every other change gets a
     refusal of its own.
  6. An archive with no `keys` is of the old form: one key straight from Argon2id at the frozen settings of 19,456
     KiB, 2 passes and 1 lane, and no MAC. With a passphrase, a restore refuses such an archive, and one written
     without a passphrase, before it unpacks anything, unless the operator passes `--without-mac`. The refusal names
     the three causes. An attacker who drops the
     MAC drops the sealed files with it, since the old key does not open them, and can then add a plain
     `auth.sqlite`. `--without-mac` never passes a MAC that is there. Without a passphrase, a restore checks no MAC,
     as before, and says so.
- **Rejected:**
  - A MAC held inside the manifest over a canonical form of it: a later build that adds a field writes other bytes for
    an old manifest, and its MAC fails.
  - A MAC per file: the manifest binds each file by its blake3 already.
  - Sealing the whole archive: a restore without the passphrase would restore nothing, and a backup of the
    configuration with a lost passphrase is a stated use.
  - A check value beside the MAC, to tell a wrong passphrase from a changed archive: a changed salt or setting gives
    the same answer with the right passphrase, so the message could not be trusted (AM-P-006).
  - A warning in place of the refusal of point 6: the operator of a restore after a loss reads past it.
  - Bounds wider than the cost that this build writes: a crafted archive could ask for that cost before its MAC is
    checked (AM-P-005).
- **Consequences:**
  - A backup and a restore each run Argon2id once: 113 ms and 64 MiB on one server core, measured, and an estimated
    0.5 to 3 seconds on a small board. That is five times the work of a guess before.
  - Without the passphrase, nobody can change a file of an archive with one and have a restore with the passphrase
    take it. An older archive of the same passphrase still passes in place of a newer one, and the preview names its
    revision and its version.
  - An archive without a passphrase is as open to a change as before, and the manual says so.
  - An archive of an older build needs `--without-mac` with its passphrase. Its wrong passphrase is still found only
    at its first sealed file.
  - An older build refuses a new archive by its version. A build of the same version from before this rule refuses
    `manifest.mac` as a name beside the state root.
  - `keys` is left out where it is empty, so the fingerprint in the mark of a restore of an old archive does not
    change across the upgrade.
  - The output of Argon2id, the two outputs of HKDF and the key that seals are wiped when they drop, and so is the
    copy of the key that XChaCha20-Poly1305 holds, with the `zeroize` feature of `chacha20poly1305` (AM-Y-002). The
    key of the MAC lives on in a `ring::hmac::Key`, whose state ring gives no way to wipe, until that value drops.

## ADR-379: The crate `config` splits by aggregate, in stages: two leaf crates, a store of the files of the zones, a crate of the settings, and a manager whose state is held by aggregate (amends the crate map of `01-architecture.md`, and the owner of the file of a journal in ADR-070; supersedes decision 873 for ARCH-2)

Decided 2026-11-21 by the maintainer (decisions 861, 862, 897, 902, 907, 908, 913 and 914), for task 20 of
`11-console-parity/10-audit-fixes.md`. The reviews are the plan pass CS-P-001 to CS-P-008 and the reviews of this
text, CS-A-001 to CS-A-009, CS-X-001 to CS-X-004, CS-Y-001 to CS-Y-005, CS-Z-001 and CS-Z-002. The order of the work
is the sub-tasks of task 22 of that file, 22a to 22n, and ARCH-2 closes by its exit criteria E1 to E7 there.

- **Context:**
  - `config` is about 215k lines in 218 files: 86k of production code and 129k of tests. Its module `command` is
    about 133k of them. `ConfigManager` has 41 fields and 100 public methods in 50 `impl` blocks.
  - The audit of 2026-11-20 (ARCH-2) found that the crate holds every durable write that is not a row of SQLite.
    Inside the crate, the rule of the sole writer is the only rule that sorts the code. The files of the state root
    are split between `config` and `state` with no rule that a reader can state.
  - It also found (ARCH-5) that `acme` builds all of `config`, `state` and `zone` for four helpers: how a URL shows,
    a write that no reader sees half of, the line where a TOML file stopped reading, and the words of a command of an
    ACME record.
- **Decision:**
  1. The state root has one rule for the files that `config` and `state` write today. The rule says which crate
     holds the code of each file. The writer of each file does not change.
     - `state` holds every SQLite store but one. The telemetry store moves to `query-log` with tasks 15 and 16
       (decision 901). `sqlite-base` holds the code that opens a SQLite file, and owns no store.
     - `zone-store` holds the file of the journal of each zone: its open, its append and sync, its side files
       (`.torn`, `.new`, `.replaced`, `.prune`), its rename into place and its prune. `zone::journal` keeps the format
       of its bytes. `zone-store` also holds `stub.zone` with its temporary file, and `aging.clock` with `.damaged`
       and `.new`.
     - `config` holds the config root, `generations/`, `projected.toml`, `pending-lists.toml` and `overwritten/`.
       It also reads `pending.jnl`, which no code writes today: the remake, the update path and the prune read
       whether one is there.
     - `state::backup` names some of these files, and that stays as it is. A backup copies `generations/`, and a
       restore puts it back. No archive holds `aging.clock`, `overwritten/`, `projected.toml` or
       `pending-lists.toml`, and an archive that holds one of those names is refused. A restore keeps
       `aging.clock`, `overwritten/` and `projected.toml` as they are, and deletes `pending-lists.toml` and its
       `.new`. Then the binary adopts the restored generation through the config manager, whose revision projects
       the config root and writes `projected.toml`.
     - `signed.zone` and `secondary.zone` have no writer yet. The phase that writes one names its crate.
  2. Two leaf crates depend on no crate of the workspace. `file-io` holds the write that no reader sees half of, the
     place where a TOML file stopped reading, a TOML date as a moment, and the error of a file of the server that does
     not read or write. `cert-files` holds the bounded read of the trust store of the machine and the reader of PKCS
     #12. It judges no certificate.
  3. `tadoru-core` gains two pure modules. `redact` says how text that can hold a credential, such as a URL, shows
     in an error or a log line. `acme` holds the outcome and the id of a command of an ACME record, which `config`
     and `acme` both speak. `acme` then depends on `tadoru-core`, `file-io` and `outbound`, and never on `config`.
  4. `zone-store` never depends on `config`, and `state` never depends on `zone-store`. Until stage L2,
     `zone-store` holds no lock of the applier, no command and no write of the ledger. Only `config` calls the
     writes of a journal: under the gate, or with the server stopped under the lock of the state root. Only the
     refresh task of the binary writes `stub.zone`, and only the zone clock writes `aging.clock`. The test `tadoru/tests/writers.rs` holds those
     callers: outside `config` and `zone-store`, a file can name only the listed reads of the journal. It says which
     crate can name each write, and no more. From L2 the writers of the journal kind and of the witness are in
     `zone-store`. Only `config` calls them, inside the gate, with the capability of point 5. They read the ledger and
     never write it: `config` records each outcome. `writers.rs` then also lists those writers, and the one crate
     that can call them.
  5. `ConfigManager` stays the one serializer: one gate orders every write (ADR-005), and a generation commits in
     its order (ADR-013). Its state is held by aggregate: the generation path on `ConfigManager`, the journals of the
     zones in a `ZoneBook`, and the serial witness in a `WitnessBook`. No lock is added, removed or merged, and the
     lock of each field stays its own. A write of a book needs the held gate, by these types:
     - `Gate<W>` is the gate: the mutex that says whether the applier is open, and beside it `W`, the fields of the
       books that a writer changes. `Gate::lock` gives a `GateGuard<'g, W>`. Only the guard gives a `Turn<'_, W>`,
       which borrows the guard, and only a turn gives `&W`. A write is a method of the state that the turn gives,
       and it takes no book as an argument. So a turn writes the books of the gate that gave it, and of no other:
       the guard of one manager cannot write the books of another.
     - The readers that take no lock today, such as the view of the zones and the serials of the witness, are not
       in `W`. They stay on the manager and take no turn.
     - `Applying`, the type of `config` that a writer holds, wraps the guard with `&ConfigManager`. Its `Drop`
       drains the times of the records and publishes the view, or loses both after a panic, as it does today. The
       guard inside it releases the mutex only after that `Drop` returns, because a field drops after the `Drop`
       of its struct.
     - The field of the gate takes the place on `ConfigManager` of the first field of the books, and `W` keeps the
       fields of the books in their order. So the books drop where they drop today. The mutex of the gate, the
       clock gate and the frame of the ledger then drop in other places, and none of the three has a `Drop`.
     - At L2, `Gate`, `GateGuard`, `Turn` and `W` move into `zone-store`. `Applying` and its `Drop` stay in
       `config`, so `zone-store` never names `config`. The mutex and every lock stay the same.

     `Gate` is generic, so its cases run with a stand-in for `W`. The commit of 22h adds them. Stable rustdoc does
     not check the error code of a `compile_fail` doctest, so a test of `config` compiles each case that must fail
     from a file of its own, with the pinned `rustc` against the built crate, and reads the code in the output. The
     cases are also doctests, as extra cover. The cases, each with the code that it must fail with:
     - It compiles: a gate, its guard, a turn, a write through the turn, and a second lock after the guard drops.
     - It compiles: two gates, where a turn of each changes its own state and not the other's. This one is also a
       unit test of the books of two managers.
     - E0451: a `Turn` made with a struct literal outside its module.
     - E0616: the state `W` of a gate read as a field, with no turn.
     - E0597: a turn kept past the end of its guard.
     - E0505: the guard dropped while its turn is used.
  6. The public methods of `ConfigManager` are filed by aggregate too. Those of the order and of the generations stay
     on `ConfigManager`. Those of the zones, of the witness and of the server stopped go behind three handles.
  7. The module `command` is filed by the kind of write: a generation, a transaction of a journal, both in one turn,
     the server stopped, the witness, and the prunes.
  8. The split comes in stages, and ARCH-2 stays open until its exit criteria E1 to E7 of task 22 hold. First the
     leaf crates, `zone-store` with the files, the refile, the books and the handles. Then the crate `settings` (stage
     L3), which holds what the configuration files say and the snapshot, and writes nothing. Then the state of each
     book private to its module (L1). Then the writers of the journal kind and of the witness move into `zone-store`
     (L2). `zone-store` then takes the snapshot of `settings` and plain values, returns values, and calls nothing in
     `config`. All three stay in phase 11 (decision 902). So ARCH-2 does not count as done under decision 873, by a
     failure scenario that no longer holds with the rest as open lines. It counts as done only by E1 to E7.
  9. A commit that only moves items (decision 862) keeps the old path by a re-export, until a follow-up commit
     moves the callers. The grouping of the fields into books is a change of structure, not a move. It has a full
     review.
- **Why not the alternatives:**
  - One leaf crate: with it, `acme` builds the RustCrypto set of PKCS #12 and the trust store of the platform for
    one write helper.
  - The store of the times of records in `zone-store`: it is a SQLite store, and point 1 keeps the SQLite stores of
    the zones in `state`. Its writer stays in `config`.
  - Narrow input types of `zone-store` for L2: the update path runs the checks across files, which read `Node` and
    `Server`. With types of its own, `zone-store` copies those rules or calls back into `config`.
  - The zone writer into `zone-store` before L1: its code reads the fields of the generation path in many places, so
    the move needs the state of each book private first.
  - A `&mut ZoneBook` from the gate: the mutex of the gate holds only whether the applier is open, so a mutable
    borrow of a book needs the book inside that mutex. That moves the locks of the readers that take none today.
  - A token that only proves that some gate is held: the guard of one manager can then write the books of another
    (CS-Y-001).
- **Consequences:**
  - `acme` builds without the storage stack, and `config` builds without the crates of PKCS #12.
  - A reader can say which crate holds the code of each file that `config` and `state` write.
  - ADR-070 is amended in one clause: the command applier writes the journal through `zone-store`, which owns the
    file, while `zone::journal` keeps the format of its bytes.
  - The tests that drive the whole applier through `ConfigManager` stay in `config`, in every stage.
  - Phase 11 closes only after the last stage, which waits for task 16 and for quiet windows on the hottest files of
    the phase.

## ADR-378: The query log gets a crate of its own, over a crate of the SQLite code that both store crates share (carries out decision 860, adds to ADR-012 and ADR-022)

Decided 2026-11-21 by the maintainer (decision 860) and by Zeus (decisions 901, 903 and 906), for task 14 of
`11-console-parity/10-audit-fixes.md`. The reviews are the plan pass TP-P-001 to TP-P-008, and the reviews of the
first two commits, TM-A-001 to TM-A-004 and TM-X-001.

- **Context:**
  - `pipeline` depends on `state` for the row of a query and for the sender that queues it. `state` also holds the
    archive, the accounts and their crypto. So the query path compiles with `tar`, `flate2`, `argon2` and
    `chacha20poly1305`, and each change of `state` reaches it. The crate map shows no such edge (ARCH-1).
  - The query log is the largest part of `state`, about 55,000 of 117,000 lines. ADR-022 already keeps
    `telemetry.sqlite` as a store of its own, because it holds much data and can lose some.
  - The query log opens its file with the runner of `state` (`open.rs`), and it returns `StoreError`. The backup
    and the rewrite of `state` read the file of the query log and `telemetry.place`. So a crate of the query log
    under `state` cannot use `state`. A crate of the query log over `state` makes the backup reach up.
- **Decision:**
  1. A crate `query-log` holds the query log and its statistics: all that was `state::telemetry`, with
     `telemetry.place`. It depends on `sqlite-base`, `dns-proto` and `tadoru-core`, and never on `state`. The
     values of the settings of the store, `Storage`, `Room`, `Retention` and `Unfit`, live there too. Before stage
     L3 of ADR-379 they move into `tadoru-core`, and `query-log` re-exports them. So `config` depends on
     `query-log` for them until L3. The crate `settings` of ADR-379 reads them from `tadoru-core`, with no edge to
     `query-log`.
  2. A crate `sqlite-base` holds what every SQLite store shares: the open and the migration of a file, the modes of
     its files, the copy of a live database, and `StoreError`. It depends on no crate of the workspace. Only
     `state` and `query-log` depend on it. It owns no domain store and no domain schema. The runner of the
     migrations owns the generic table `schema_version`: its format, its reads and the version that each step
     adds. Each store owns its sequence of migrations, and the runner applies it.
  3. The public API of `sqlite-base` hands out a raw `rusqlite::Connection`. That is an exception to the rule that
     a store crate speaks domain types only (ADR-006, ADR-011). The API has five parts:
     - the open and the migration: `open_as`, `open_versioned`, `open_committing_with` and
       `open_committing_within`, with `Steps` and its aliases `CommitStep`, `PrepareStep` and `Opened`, and with
       `Migration`, `Durability` and `Freed`.
     - the path, the modes and the holders of a file, and the constants of an open.
     - `online_backup` and `COPY_SUFFIX`.
     - `StoreError` with its constructors, and `Left`.
     - for the tests, under the feature `test-support`: the fixture `open::open`, and the hook `open::seen`.

     Each store has one owner, the crate whose type opens it for writes (ADR-022). `state` owns `control.sqlite`,
     `auth.sqlite`, `serials.sqlite` and `record_times.sqlite`. `query-log` owns `telemetry.sqlite`. Two parts of
     `state` reach every store of the state root as an administrator, and they are the only exceptions. The backup
     and the restore (`state::backup`) copy and install the files. The rewrite (`state::rewrite`) writes each
     store again with the server stopped. No other code opens a store that its crate does not own.

     Three rules hold the exception of the raw connection:
     - Only `state` and `query-log` depend on `sqlite-base`, in any table of a manifest, and a test holds this.
     - No production path of either crate hands a `Connection` of a store to code of another crate: not as a
       re-export, the return of a method, a field, a reference or the argument of a callback. Three hooks of
       the tests give one, and they are the only exceptions: `ControlStore::lock_for_tests` of `state`, for
       `control.sqlite`, `SerialWitness::lock_for_tests` of `state`, for `serials.sqlite`, and `hold_read` of
       `query-log`, for `telemetry.sqlite`. Each is behind `test-support` and debug assertions. Any other item
       that gives a `Connection` is refused, behind that gate or not.
     - A new item of `sqlite-base` that gives a `Connection` names its caller in its doc.
  4. `state` depends on `query-log`. The backup, the restore and the rewrite of the state root carry
     `telemetry.sqlite` and read `telemetry.place`. They stay in `state`, which owns the state root as a whole.
  5. `pipeline` depends on `query-log`, and not on `state`. It still reaches SQLite through that crate, because the
     writer lives beside the row. The query path only queues a row with `try_send`, and the writer runs on a thread
     of its own. A test of `pipeline` refuses `state` and the crates of the archive in its graph.
  6. The metric names of the serial witness live in `state::witness::names`, beside the store. The names of the
     accounts live beside their store the same way.
  7. The events of the moved code keep their targets, `state::telemetry::...` and `state::open`, as constants that
     each event names. So the target `state` of `manual/observability.md` still covers the query log, and
     `TADORU_LOG=info,state=debug` still works. The ring of the log lists the two new crates as crates of the
     server.
  8. A hook changes a path of production where a test sets it. It exists in each build of the tests of its own
     crate (`cfg(test)`), release included. Elsewhere it needs both the feature `test-support` and debug
     assertions. So no release binary holds one, and a test in another crate that sets it runs only in a debug
     build. A fixture, which only adds a function, opens under `any(test, feature = "test-support")` where a
     test of another crate needs it in a release build, with an entry in `ADDITIVE` of
     `tadoru/tests/hook_gates.rs`. Other helpers of the tests can stay behind debug assertions.
  9. Each move is a commit that only moves items (decision 862). The callers follow one crate at a time, and in
     that time `state` re-exports the new crate as `state::telemetry`. The re-export goes after the last caller
     moves. The fuzz target `bands_decode` moves to `crates/query-log/fuzz/` with the code that it reads.
- **Rejected:**
  - The row, its words and the sender in `tadoru-core`, and the writer in `state`. ARCH-1 calls this "better
    still". The maintainer chose the whole module (decision 860), so the row, its writer and its reads change
    together in one crate.
  - `query-log` over `state`, with traits that the binary gives to the backup and the rewrite. It changes the
    restore of ADR-365, ADR-368 and ADR-371, and it makes the runner of `state` public to each crate that names
    `state`.
  - A copy of the open and the migration runner in `query-log`. The runner holds the crash points of each
    migration, and two copies of it can drift apart.
  - New targets `query_log` and `sqlite_base`, with two rows of the manual. A filter `state=debug` of an operator
    then stops covering the query log, with no warning.
  - The name `telemetry` for the crate. Seven crates have a module `telemetry` of metric names, so the name is
    ambiguous at their roots, and one word means two things (ARCH-18).
- **Consequences:**
  - `pipeline` no longer compiles `state`, the archive or its crypto, and it builds beside them.
  - `StoreError` stays one type for both crates, so the API maps their refusals as before. The rule of one error
    type per operation or module (decision 866) can split it later.
  - The constructors of `StoreError` and the open of `sqlite-base` are public in Rust. Point 3 and its boundary
    test keep the open away from `api` and `config`.
  - A test of `state` that starts a query log gets the production constants of the query log, as the tests of
    `api` and of the binary already do.
  - A rename of a module of the query log no longer renames the target of its events. A new event names its
    target, and a test refuses one that does not.
  - A crate names `query-log` in its manifest where it uses the query log: `pipeline`, `config`, `api` and the
    binary. `server` names it in its tests alone.
