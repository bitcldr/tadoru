# Architecture

## Crate map

Cargo workspace. The tree is a map of what each crate holds, and the rules under it are
what say which crate depends on which. Reading the order as the direction is wrong in at
least one place: `blocklist-sources` sits above `config` and depends on it, which the rules
below explain. What no rule allows is a cycle, and the two pure crates at the top depend on
nothing but each other. Review found the sentence here claiming an order the map does not
carry.

```
tadoru/
├── crates/
│   ├── dns-proto/    # DNS wire format: parse/serialize, record types, EDNS, and IpNet. No IO. Fuzzable.
│   ├── dhcp-proto/   # DHCP/BOOTP wire format and options. No IO. Fuzzable.
│   ├── core/         # Shared domain types: cache keys, query context, config snapshot types.
│   ├── cache/        # L1 in-memory cache (concrete, sync) + optional async L2 trait.
│   ├── blocklist/    # Compiles lists, entries and pattern rules into what a query is tested against. Pure. Fuzzable.
│   ├── blocklist-sources/ # Fetches a source and keeps the sets current: HTTPS, files, the timer.
│   ├── zone/         # Authoritative engine: compiles a master file, then answers from it. Pure. Fuzzable.
│   ├── resolver/     # Recursive iteration, forwarders over UDP/TCP/DoT/DoH/DoQ/DoH3, DNSSEC validation. Depends on cache, never the reverse.
│   ├── config/       # Config manager: TOML files, watcher, generations, snapshot builder. Sole writer of config.
│   ├── state/        # SQLite stores: control, auth, leases, serials, record times, and the backup and rewrite of the state root. Concrete types, one per concern. The telemetry store leaves for query-log (ADR-378).
│   ├── sqlite-base/  # Planned (ADR-378). What every SQLite store shares: the open and the migration of a file, its modes, the copy of a live file, StoreError. No store of its own.
│   ├── query-log/    # Planned (ADR-378). telemetry.sqlite: the row of each query, the queue, the writer thread, the folds, the reads, telemetry.place.
│   ├── zone-store/   # Planned (ADR-379). The files of the zones in the state root: the journal and its marks, the learned stubs, the zone clock. Never depends on config.
│   ├── settings/     # Planned (ADR-379, stage L3). What the configuration files say, and the snapshot that the server runs. Writes nothing.
│   ├── file-io/      # Planned (ADR-379). A write that no reader sees half of, the place where a TOML file stopped reading, a TOML date. No crate of the workspace.
│   ├── cert-files/   # Planned (ADR-379). The bounded read of the trust store and the reader of PKCS #12. Judges no certificate. No crate of the workspace.
│   ├── pipeline/     # Transport-neutral request pipeline (the DnsService). Policy, blocking, routing.
│   ├── server/       # Transport adapters only: UDP/TCP/DoT/DoH/DoQ + PROXY protocol -> DnsService.
│   ├── http3-quic/   # The server side of h3 over quinn, with bounds on what h3 holds, and a runtime that follows each QUIC connection. No crate of the project.
│   ├── acme/         # ACME client: gets and renews the listeners' certificate. Off the query path.
│   ├── outbound/     # The connector of the requests of the server: direct, or through an HTTP or SOCKS5 proxy.
│   ├── cluster/      # Replication: config generations, primary/secondary, gossip purge hints.
│   ├── dhcpd/        # DHCP engine: scopes, leases. Emits DNS updates through a coordinator, not into zone directly.
│   ├── console-files/ # The web console that console/ builds: the checks of each file, the types, the policy, the lookup of a path. Pure.
│   └── api/          # HTTP API (axum). Maps DTOs to control-plane commands. Never writes files or databases directly.
├── tadoru/           # Thin binary crate: read bootstrap.toml, wire crates together, CLI subcommands.
└── xtask/            # The release tasks, run as `cargo xtask`. A tool of the repository; it ships nowhere.
```

Crates are created when their phase starts (phase 01 creates dns-proto, core,
pipeline, server, and the binary); the map above is the target shape, not a promise
that every directory exists today.

Dependency rules that prevent cycles (from external review):

- `xtask` is a tool of the repository, not a part of the server. It holds the steps of the release
  workflow, run as `cargo xtask release <command>` (`18-ops-polish/01-packaging-final.md`). It is in
  no archive and no image, and `publish = false` keeps it off any registry. No crate depends on it.
  Of the workspace, it depends on `tadoru-core` alone, for the rules of a release version, and on
  no other server crate. It reaches the network only through `git` and `gh api`, which
  `xtask/src/run.rs` starts. `gh` reads the token, and `git` reaches GitHub through the credential
  helper of `gh`. The crate reads no token itself.
- Cache keys and results live in `core`, so `resolver` depends on `cache` and never the
  reverse.
- `resolver` holds the client side of the encrypted transports, and `server` the listener side.
  Neither depends on the other. `resolver` reads no file: the binary reads the trust store of the
  machine and hands the roots to `resolver::TlsClients`
  (`08-encrypted-transports/04-encrypted-forwarders.md`). Both speak HTTP/3 with `h3` and QUIC
  with quinn. `server` runs `h3` on the glue of `http3-quic`, and `resolver` on a glue of its own,
  `resolver/src/http3_quic.rs` (ADR-360, ADR-367).
- `http3-quic` is the server side of the traits of `h3::quic` over quinn. It depends on `quinn`, `h3`
  and `bytes` alone, and on no crate of the project, so `server` and `api` can both depend on it. It
  holds no router, no setting, no listener and no DNS (ADR-367). Its module `tracking` is a runtime
  of quinn that ties a value to the driver of each connection that an endpoint accepts, so the
  value drops when quinn lets the connection go. The UDP doors of `api` and the DoQ and DoH3
  listeners of `server` run on it, and keep their places, metrics and rules themselves.
- `zone` takes master file text and answers from what it compiled. It never opens a file
  or a database. `config` reads the two files of a zone and compiles them while it checks a
  generation. The query path then holds zones that already parsed
  (`04-blocking-and-first-deploy/10-local-zone-lite.md`). It depends on `dns-proto` for the
  record types, for reading a name written as text, and for `IpNet`, which the update policy of a
  zone names (ADR-073). It depends on `blake3` for the checksums of the journal of a zone, whose
  bytes it writes and reads while `config` owns the file (ADR-037, ADR-070). The rule of which
  addresses a query can go to, `dns_proto::ip_net::sendable`, lives beside `IpNet` for the same
  reason, so a static stub refuses a server at an address that the walk never asks.
- `pipeline` depends on `zone`, which is the `blocklist` rule again: the pure engine is what the
  query path can name. The zones arrive compiled, so a lookup there is a map read. `zone` never
  depends on `pipeline`.
- `api` and `cluster` both produce commands; neither calls the other.
- `api` holds the listeners of the management API, their TLS and their handshake included, and never
  depends on `server` (ADR-088). `server` depends on `pipeline`, so the handshake of `server` would
  put the query path under the API.
- `console-files` is pure and depends on nothing in the workspace (ADR-090, ADR-351). It holds the
  checks that its build runs on each file of the console that `console/` builds, the table of types
  and the content security policy. Its build script reads the console only with its feature
  `embed`, and never builds it. `api` depends on it only with its feature `console`, and in its tests, which
  build a table by hand without `embed` (`10-web-console/01-console-listener.md`).
- `api` depends on `dns-proto`, the pure leaf, for the cache routes: a name read from a request and
  a record written as text (`06-advanced-cache/04-cache-api.md`). It still never depends on
  `pipeline`. A request for the query path travels over a channel the binary answers.
- The DNS client route, `POST /api/dns-client`, asks a task of the binary over a channel too, so
  `api` depends on neither `resolver` nor `pipeline`. `resolver` holds the DNS client
  (`resolver::dns_client`), which asks one server one question over each transport. `core` holds the
  form of a target, `tadoru_core::ClientTarget`. It also holds its rule,
  `tadoru_core::destination::client_allowed`, which `resolver` and the binary run. It holds the
  question and the bounds of a query too, `tadoru_core::ClientQuestion`, `PayloadSize` and
  `AttemptTime`, so the route and `tadoru dig` check one set of rules. `api` reads `ClientTarget`
  and these, and not the rule (`11-console-parity/03-dns-client.md`, ADR-338).
- `api` holds the ring of the recent lines of the log, `api::logs::Ring`, which the binary writes
  and `GET /api/logs` reads. The formats of a line and the threads of the sinks stay in the binary.
  The binary depends on `api` already, so no edge is new (ADR-339,
  `11-console-parity/04-logs-and-stats.md`).
- `api` also serves the doors of `console_listen` over HTTP/3 where `console_http3` is on, with
  `quinn`, `h3` and the glue of `http3-quic`, which the DoH3 listener of `server` runs on too. The
  rule above holds: `api` never depends on `server` (ADR-345, ADR-367,
  `11-console-parity/07-web-service.md`).
- The routes of a secret of the node, under `/api/node/secrets`, send the value to the secret task
  of the binary over a channel, so `api` writes no file. That task is the one writer of
  `secrets/node/` while the server runs (ADR-343).
- `api` depends on `zone` for the zone routes: the id of a zone read from a path, the records,
  the state and the freeze of each zone of the running revision, and each line of a change of
  records, which `zone::read_line` reads (`09-authoritative-zones/07-zone-types.md`).
  `zone` has no IO, and `config` already depends on it, so the edge adds no IO and no cycle. A
  change of records still goes to the config manager as a command.
- `dhcpd` requests DNS record changes through an application-level coordinator in the
  binary crate, not by depending on `zone`.
- The request pipeline lives in its own crate; `server` only adapts bytes from a
  transport into calls on the pipeline.
- `server` reads `http_trust`, the proxies whose client header a DNS over HTTPS listener
  believes (`08-encrypted-transports/02-doh.md`), as a `tadoru_core::AccessList`, whose entries
  can deny a range (ADR-342). It took `dns_proto::IpNet` ranges before (ADR-073). It depends on
  `tadoru-core` for `Transport` and `AccessList`, and `core` is the pure crate under the
  pipeline, so this adds no edge the pipeline does not already have.
- The state root has one rule (ADR-379) for the files that `config` and `state` write today: which crate holds the
  code of each. `state` holds every SQLite store but the telemetry store, which tasks 15 and 16 of
  `11-console-parity/10-audit-fixes.md` move to `query-log`. `sqlite-base` holds the code that opens a SQLite file,
  and owns no store. `zone-store` holds the file of the journal of a zone, its side files, `stub.zone` and
  `aging.clock`, while `zone::journal` keeps the format of the bytes of a journal. `config` holds the config root,
  the generations, `projected.toml`, `pending-lists.toml` and `overwritten/`. A backup copies the generations, and
  `state::backup` names the other files of `config` and `aging.clock` to refuse them in an archive and to keep or
  delete them at a restore. The split of `config` that
  makes this true comes in stages, and until a stage lands, its files are still in `config`. `zone-store` never
  depends on `config`, and `state` never depends on `zone-store`. `file-io` and `cert-files` depend on no crate of
  the workspace. `settings` never depends on `config`, `state` or `zone-store`.
- The query log leaves `state` for `query-log`, over `sqlite-base` (ADR-378). The move comes in stages, and until a
  stage lands, its code is still in `state`. After the last stage, these rules hold:
  - `pipeline` depends on `query-log`, for the row of a query and the sender that queues it with `try_send`
    (`03-config-store-and-api/11-query-log.md`). The writer lives in the same crate and runs on a thread of its
    own. So `rusqlite` is under the query path, and the archive and the accounts are not. `pipeline` never depends
    on `state`, and a test holds this.
  - `query-log` depends on `sqlite-base`, on `tadoru-core` and on `dns-proto`. The filter `subtree` reads each name
    as a `Name` of `dns-proto`. `query-log` never depends on `state`.
  - `state` depends on `query-log`, and `query-log` never on `state`. The backup, the restore and the rewrite of
    the state root carry `telemetry.sqlite` and read `telemetry.place`, so they reach the query log, and not the
    reverse.
  - `sqlite-base` holds the open and the migration of a SQLite file, which both store crates use, and `StoreError`.
    It depends on no crate of the workspace. Only `state` and `query-log` depend on it. No production path gives a
    raw connection to code of another crate. Three hooks of the tests give one, behind `test-support` and debug
    assertions, and they are the only exceptions: `ControlStore::lock_for_tests`, `SerialWitness::lock_for_tests`
    and `hold_read` of the query log. `state` owns
    `control.sqlite`, `auth.sqlite`, `serials.sqlite` and `record_times.sqlite`, and `query-log` owns
    `telemetry.sqlite`. The backup, the restore and the rewrite of `state` reach every store as an administrator.
  - `config` depends on `query-log` for the values of `telemetry_storage` and `telemetry_memory_mib` (`Storage`,
    `Room`), and for `Retention`, which the checked configuration gives to the store.
  - The events of the moved code keep the targets `state::telemetry::...` and `state::open`, which each event
    names, so the target `state` of `manual/observability.md` still covers them.
- `config` and `state` are separate crates because they are separate technologies with
  separate failure modes (ADR-012). Neither exposes a universal storage trait; both
  offer concrete types whose public APIs speak domain types only (ADR-006, ADR-011).
- `blocklist` is pure, the same way `dns-proto` is: no HTTP, no filesystem, no timer and no
  async. `pipeline` depends on it, so a TLS client must never be in it.
- `api` depends on `blocklist` for the same reason `config` does: it reports what the compiled sets
  hold and what the last pass over each source did, and those types are the pure half. It also
  depends on `blocklist-sources`, for one call: the pass a route asks for
  (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`). The refresh task owns that work, so
  a route asks it rather than reaching the files itself, which is the same shape as a route asking the
  config manager for a revision rather than writing a file. The sentence here said `api` never depends
  on `blocklist-sources`, which was written for the reporting route and claimed too much: review found
  it one slice later. The rule that matters is ADR-029's, and it is unchanged. Nothing on the query
  path depends on `blocklist-sources`: `pipeline` depends on `blocklist` and never on `api`.
- `acme` gets and renews the certificate of the encrypted listeners (RFC 8555). It depends on
  `config`, for the checked node configuration, on `tadoru-core`, for the clock gate and the
  routes, and on `outbound`, for the connection of each request. It does
  not depend on `server`, and `server` does not depend on it: the binary hands the certificate
  that `acme` writes to the listeners, and hands `server` a lookup over the table of HTTP-01
  tokens that `acme` keeps, so the plain HTTP listener answers that challenge
  (`11-console-parity/07-web-service.md`). Nothing on the query path depends on it. Its protocol part
  (`jws.rs`, `der.rs`, `order.rs`) has no IO, in the shape of ADR-044
  (`08-encrypted-transports/06-acme.md`).
- `config` holds the reader of a PKCS #12 file (`config/src/pkcs12.rs`), over the parts of
  RustCrypto. It opens the container, and hands the chain and the key to the judge of the binary in
  `tadoru/src/certificates.rs`. So it judges no certificate (ADR-343, ADR-061).
- `config` also holds the bounded read of the PEM files of the machine's trust store
  (`config/src/trust_store.rs`). The binary and `blocklist-sources` both read the store through
  it, so neither opens a file there with no bound. It reads certificates and judges none: the TLS
  clients and their checks stay with the callers (`11-console-parity/03-dns-client.md`, task 18a).
- `outbound` holds the connector of the requests that the server makes for itself: direct, or
  through an HTTP or SOCKS5 proxy (ADR-346, `11-console-parity/08-outbound-proxy.md`). Of the
  workspace, it depends on `tadoru-core` alone, where the pure types of a route live.
  `blocklist-sources`, `acme`, `resolver` and the binary depend on it. It resolves no name and reads
  no file, and the caller opens each socket. Its codec of SOCKS5 has no IO.
- `blocklist-sources` is the impure half: the HTTPS client, the file reader and the refresh
  timer. It reads a list file through the config manager, from the generation of a revision
  (ADR-337). It depends on `blocklist`, on `config`, and on `outbound` for each hop of a fetch,
  and nothing on the query path depends on it. The binary spawns its task and hands the query path the pointer that task writes to
  (ADR-029). One crate for both halves is a cycle, because the task reads a checked source out
  of `config` and `config` reads the checked types out of `blocklist`. "They change together" is not a reason to put a socket in the request path's
  dependencies (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
- `blocklist` depends on `dns-proto` and on `tadoru-core`, the two pure crates under it.
  `dns-proto` is the leaf, and `tadoru-core` depends on it, so neither depends on `blocklist`.
  A pattern rule names the query types it is about and the groups it is about. Those types
  belong to the wire format and to the server rather than to blocking
  (`04-blocking-and-first-deploy/07-regex-rules.md`). `blocklist` re-exports `RecordType`, so
  `config` reads a `[[regex]]` block without depending on `dns-proto` for one type.
- `config` depends on `blocklist`, and `blocklist` never on `config`. `blocking.toml` becomes
  the checked types of `blocklist` while a generation is checked, so a bad source id is a
  refused revision rather than a value the refresh task defends against. The reader must not
  need to know the shape of a TOML file.
- `config` depends on `zone`, and `zone` never on `config`. This is the `blocklist` rule for
  the other pure engine. The two files of a zone become a checked `zone::Zone` while a
  generation is checked. So a master file that does not read is a refused revision, rather than
  a zone the query path defends against. `config` also depends on `dns-proto`, for the one
  name `zone.toml` carries as text.
- `config` depends on `state`, and `state` never on `config`. The command applier needs
  the control database; the database must not need to know the shape of a TOML file.
  What they share, `CommandId`, `ChangeOrigin` and `CommandState`, lives in `core`.
- `state` depends on `dns-proto`, the pure leaf, for two checks: the filter `subtree` of the query
  log reads each name as a `Name` and keeps the names under the zone
  (`10-web-console/06-query-log.md`), and the serial witness orders serials by
  `dns_proto::is_ahead`, the one rule of RFC 1982 (`12-zone-replication/02-axfr.md`).
- The client table is in `core`, and `clients.toml` is in `config`. `pipeline` reads the table
  once per query and cannot depend on `config`. So `tadoru_core::Clients` holds the lookup and
  its invariants. `config` holds the keys, the bounds and the refusals, because a refusal names
  a file and two clients (`04-blocking-and-first-deploy/05-client-identity.md`).
- The recursion access list follows that same split. `tadoru_core::Recursion` answers whether a
  client gets recursion, and `config` reads `allow_recursion` from `node.toml` and refuses what an
  operator cannot have meant (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
  `Recursion`, `api_trust` and `http_trust` hold a `tadoru_core::AccessList`: allow and deny
  entries, where the longest prefix decides (`11-console-parity/06-transport-settings.md`).
- The six DNS listen lists of `node.toml` hold a `tadoru_core::ListenEntry`: an address, and the
  device that its socket binds to (`11-console-parity/06-transport-settings.md`). A
  `tadoru_core::ListenList` names one of the six lists, and `Serving` keys the device of each
  served DNS listener by it and the address.

## Request flow

One pipeline regardless of transport:

```
transport -> decode (dns-proto) -> client identity + policy (ACL, rate limit, group blocking) ->
  zone match? -> zone engine
  else       -> L1 cache hit? -> answer (maybe stale + background refresh)
                else          -> resolver (recurse or forward) -> cache fill
-> post-process (EDNS, padding, telemetry, metrics) -> encode -> transport
```

## Write path (control plane)

Every mutation is an ordered, idempotent command (ADR-005). Config changes commit as
durable generations (ADR-013):

```
API request / CLI / watcher / cluster
  -> Command { id, origin, revision, payload }
  -> validate
  -> preflight (bind what the new generation needs, and refuse it here)
  -> stage generation (temp dir) -> fsync -> flip `current` pointer
  -> commit (serve on the new listeners, reload the query path)
  -> publish the immutable snapshot via arc_swap
  -> record in control.sqlite (audit)
```

`ChangeOrigin` is an enum: `Api`, `Filesystem`, `Cluster`, `DynamicUpdate`. Hand edits
enter as `Filesystem` commands so they appear in the audit log (ADR-014).

On a cluster secondary the command is proxied to the primary (not redirected), and
generations arrive through the same ordered stream - there is no separate raw file
replication channel (ADR-007, ADR-013).

## Hot reload

1. A builder assembles one immutable, validated runtime snapshot from the generation.
2. The preflight binds every new listener without serving on it. Anything that cannot
   bind fails here, before the generation is current, so there is no rollback to get
   right.
3. The generation activates: one pointer flip.
4. The commit starts serving on the new listeners, closes the ones that are gone, and
   reloads the query path.
5. The snapshot is published atomically via `arc_swap`; the hot path reads it lock-free.
   Publishing **last** is deliberate: a reader that sees a revision sees one the query
   path is already running (`03-config-store-and-api/07-hot-reload.md`).
6. `tokio::sync::watch` notifies anything else that a new revision exists. Watch
   channels may skip intermediate values, so they carry only "latest revision"
   signals, never ordered mutations or purge events.

A generation that fails validation never activates: the previous snapshot stays live,
the failure is logged and surfaced on the health endpoint. A bad hand edit must never
take DNS down.

## Threading model

- tokio multi-threaded runtime.
- UDP: one socket per worker with SO_REUSEPORT on Linux for kernel-level load spreading.
- Buffer pooling on the hot path to control allocations.
- L1 cache: sharded, synchronous, lock-per-shard or lock-free; measured, not guessed.
- SQLite transactions and file locks never span an `.await` point.

## Data stores

Storage splits by data category (ADR-012). Full per-file detail, including replication
scope and permissions, lives in `05-storage-layout.md`.

| Data                                                                | Store                                                | Why                                                                                                |
| ------------------------------------------------------------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Settings, client groups, blocklist URLs, DHCP scopes, zone metadata | TOML files (config root)                             | Human intent: SSH-editable, greppable, reviewable                                                  |
| Zone data                                                           | RFC 1035 master files + per-zone append-only journal | The industry's editable format; journal absorbs dynamic updates                                    |
| Revisions, command log, audit                                       | `control.sqlite`                                     | Ordered, queryable, transactional                                                                  |
| Accounts: names, roles, verifiers, tokens, TOTP seeds, sessions     | `auth.sqlite`                                        | One object with one lifecycle, in one store (ADR-021)                                              |
| DHCP offers and leases, DNS registration outbox                     | `leases.sqlite`                                      | Needs transactions and uniqueness constraints to prevent double allocation                         |
| Query log and stats aggregates                                      | `telemetry.sqlite`                                   | Indexed per-client historical queries; off the hot path                                            |
| Compiled blocklists, signed zones, secondary zones, cache snapshot  | Purpose-built files (generated)                      | Large and machine-owned. Made again from local keys, or from a source that has to answer (ADR-022) |

There is no global cross-store transaction, and none is wanted. State transitions are
designed instead: a DHCP scope change explicitly rejects or grandfathers conflicting
leases, and DHCP-to-DNS registration uses a transactional outbox in `leases.sqlite`
(commit the lease and the registration request together, acknowledge, then retry the
DNS command until it applies).
