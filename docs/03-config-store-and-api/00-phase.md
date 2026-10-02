# Phase 03: Configuration Files, State Stores, and HTTP API

Milestone: [03 Configuration files, state stores, and HTTP API](https://github.com/bitcldr/ariadne/milestone/3). Its checklist is tracked in [#17](https://github.com/bitcldr/ariadne/issues/17).

## Goal

Durable configuration and a management API before anything is deployed. Config lives in
TOML files you can edit over SSH; state and telemetry live in SQLite; every mutation
commits as an ordered generation (ADR-012, ADR-013, ADR-014).

## Why before the first deploy

The blocking phase needs somewhere durable for blocklist URLs, client groups, local
records, and credentials. Shipping phase 04 without this would create throwaway
persistence hacks.

## Exit criteria

- [x] Server boots with no config files at all and serves with sane defaults,
      writing commented default files on first boot (zero-config goal). Met
      2026-09-08: a first boot under `--data-dir` writes `node.toml` and
      `server.toml` and serves on the defaults in them, and a second boot
      changes nothing.
- [x] `ariadne config edit server.toml` opens an editor, validates on save, and
      applies without a restart. Met 2026-09-13, after one earlier tick that was wrong.
      Against a running server the command reads the file's text over the socket and opens
      `$EDITOR` on a copy. It validates what is saved and sends it back, with the
      revision it started from (ADR-025). A change that lands while somebody types is
      refused, and the typing is kept. With no server running the
      command still does the work itself under the state root's lock.
- [x] A hand edit made with `vim` over SSH is detected, validated, applied, and
      appears in the audit log with origin `filesystem`. Met 2026-09-09 by
      `05-file-watcher.md` and `07-hot-reload.md`: the edit becomes a revision and
      the running server answers with it, with no restart.
- [x] An invalid or truncated config file does **not** take DNS down: the last
      known good snapshot keeps serving, the failure appears in logs and on
      `/health`. Met 2026-09-13, and verified rather than reasoned about. Truncating
      `server.toml` mid-array on a running server left `dig` answering. The log carried
      the refusal and repeated it every thirty seconds, and `/health` answered with
      `last_failure` naming the file, the line and the problem. A bad file still stops a
      **start**, which is the right answer before anything is running.
- [x] All settings readable and writable via `/api` with a published OpenAPI
      schema. Met 2026-09-09 for the files that exist, which are `node.toml` and
      `server.toml`. The endpoints for `blocking`, `clients` and `zones` arrive with
      the files, in phases 04 and 05. The accounts have their own endpoints and no
      file at all (ADR-021).
- [x] Query log answers "everything client X asked between two timestamps" from
      SQLite. Met 2026-09-09: every answered query becomes a row, and
      `/api/queries` takes a range, a client and a limit.
- [x] First-boot setup token flow works in both a terminal and Docker. Met
      2026-09-09. A first boot with no account writes the token to a mode-0600 file,
      and prints it only from a terminal. One call to `/api/setup` makes the first
      administrator and spends it.
- [x] `ariadne backup` and `ariadne restore` round-trip a full configuration. Met
      2026-09-09. Back up a configured server, wipe both roots, and restore. The
      configuration, the credentials and the audit history come back, and the server
      starts on them.

## Features

1. `01-storage-roots.md` - config root and state root, `bootstrap.toml`,
   `--data-dir`, first-boot default file generation, permissions.
   Implements `docs/00-project/05-storage-layout.md`.
2. `02-config-files.md` - the file set (`node.toml`, `server.toml`, `blocking.toml`,
   `clients.toml`, `dhcp.toml`, `zones/`), parse with serde into raw
   types, validate into domain types with private fields, `toml_edit` for programmatic
   edits that preserve comments. Validation is `validate(raw, file)` rather than
   `TryFrom`, so the error can name the file; the feature file says why.
3. `03-generations.md` - `ConfigGeneration { revision, parent_revision, manifest,
   files, deletions }`: stage, validate, fsync, flip the `current` pointer, publish.
   Rollback by pointer. The most important design piece of this phase.
4. `04-command-write-path.md` - `Command { id, origin, revision, payload }`,
   `ChangeOrigin::{Api, Filesystem, Cluster, DynamicUpdate}`, idempotent replay,
   ordered application, audit rows in `control.sqlite`.
5. `05-file-watcher.md` - `notify` with debouncing and rename awareness; events are
   hints, content hashes are truth; periodic reconcile; never substitute defaults for
   a damaged existing file.
6. `06-config-cli.md` - `ariadne config edit|apply|show|validate|rollback`. With no
   server running it takes the config manager lock, so hand editing has a conflict-free
   path (ADR-014). With one running it sends the change over the socket, and the kernel
   says which uid asked (ADR-025).
7. `07-hot-reload.md` - snapshot builder, `arc_swap` publish, `watch` notification,
   listener reconciliation. Binding happens before the generation is published, so
   there is no rollback to get right.
8. `08-state-stores.md` - SQLite setup: `control`, `auth`, `telemetry`; WAL mode,
   per-database durability settings, schema migrations, concrete `ControlStore` /
   `AuthStore` / `TelemetryStore` types (no universal storage trait). `leases` and its
   store wait for the DHCP engine in phase 13.
9. `09-http-api.md` - axum, grouped REST resources (not one flat settings call),
   utoipa OpenAPI, Unix domain socket option, reverse-proxy real-IP handling.
   Built on the socket alone: a TCP address is refused until `10-auth-tokens.md`
   can authenticate a caller, so the real-IP handling waits for it too.
10. `10-auth-tokens.md` - setup token flow (ADR-008), the first administrator,
    non-expiring API tokens, argon2 password hashing. The whole account is one row in
    `auth.sqlite` (ADR-021), which is a change: the first version put the name and the
    role in a `users.toml`. Built with sessions and a forgery token for the browser
    half. The management API stays on its socket until TLS arrives (ADR-018), so the
    per-address rate limit and the proxy header wait with it.
11. `11-query-log.md` - `telemetry.sqlite` schema: per-query timestamp, client,
    question, response code, latency, cache disposition, DNSSEC status, and the
    blocking decision (which group, list, and rule). Batched writes, bounded
    ingestion queue, retention by age and size.
12. `12-privacy-levels.md` - redaction **at ingestion**, not at query time: explicit
    toggles for storing domains, client addresses, or neither. What is not written
    cannot leak.
13. `13-stats.md` - aggregation (top clients and domains, hourly buckets), retention,
    dashboard-ready endpoints, Prometheus `/metrics`.
14. `14-backup-restore.md` - manifest-based backup: quiesce writers, SQLite online
    backup API, active generation plus journals plus secrets, checksums; restore into
    staging, validate, activate. Built with the state root's own lock as the quiesce
    where the lock is free, and beside a running server where it is not (ADR-027). A
    restore is the one command that needs the server stopped.
15. The manual, which is the operator documentation for everything above (ADR-024). It
    sits in `manual/` rather than here, because its reader runs the server rather than
    changing it. `manual/api.md` is rendered from the schema document by
    `cargo test -p api`, so the routes, parameters and answers it lists are the ones this
    build declares. The written pages are `install.md`, `configuration.md`, `cli.md`,
    `accounts.md`, `query-log.md`, `backup.md` and `troubleshooting.md`.

## What was built

One line per feature file, for whoever reads this next. The feature files carry the
reasoning and the open tasks.

1. **Storage roots.** `bootstrap.toml`, `--data-dir`, the three roots, and the
   commented default files a first boot writes. Nothing in the bootstrap file can
   move the directory it is looked for in.
2. **Config files.** `node.toml` and `server.toml`, parsed into raw
   types and validated into domain types whose fields are private. Every setting has
   prose above it in the default file, and a test compares the two.
3. **Generations.** A change stages a whole file set, fsyncs it, and flips one
   pointer. The manifest lives beside the command, so damage to the files cannot
   damage the chain.
4. **The write path.** One `Command` for every change, from the API, the command
   line, the watcher or a rollback. A repeated identifier answers with the first
   outcome, and every attempt is in the audit log with its origin.
5. **The file watcher.** An edit made with an editor becomes a command. Events are
   hints and content hashes are the truth, and a file that will not parse is left
   alone rather than replaced with a default.
6. **The command line.** `ariadne config validate|show|apply|edit|rollback`, two ways
   round. With no server running it takes the state root's lock and does the work
   itself. With one running it asks that server over the socket, and the kernel's peer
   credential is what proves it (ADR-025).
7. **Hot reload.** Preflight, commit, publish, in that order and under one lock. A
   listener is bound before the generation becomes current, so there is no rollback
   to get right.
8. **State stores.** `control`, `auth` and `telemetry`, one SQLite database per
   concern, with their own durability and their own writers. `leases` arrives with
   phase 13.
9. **The HTTP API.** `/api` on a socket in the runtime directory, with an OpenAPI
   document generated from the handlers. Reads answer from the published snapshot and
   every change is a command.
10. **Authentication.** A one-time setup token makes the first administrator, then
    API tokens and session cookies. The whole account is one row in `auth.sqlite`,
    keyed by an immutable identifier. Removing one takes its verifier, its tokens and
    its sessions with it (ADR-021).
11. **The query log.** Every answered query becomes a row, written in batches from a
    bounded queue that never waits. `/api/queries` reads a range back.
12. **Privacy levels.** What an operator turns off is never written, at the point the
    row is made and again before the disk. What is already written is cleared on
    request, and that is written down.
13. **Statistics.** Hourly buckets folded from the rows on the writer thread, with a
    bounded top list and a remainder row that keeps the totals right. Buckets outlive
    the rows they came from.
14. **Backup and restore.** One archive with a checksum per file and the secrets
    encrypted, and a restore that stages, checks, says what it will replace, and
    becomes a revision of its own.
15. **The manual.** The operator tree this phase's work needed a home in (ADR-024).
    `manual/api.md` is rendered from the schema document. `install.md`,
    `configuration.md`, `cli.md`, `accounts.md`, `query-log.md`, `backup.md` and
    `troubleshooting.md` are written, and two of them are held to the code by a test.
    The settings page names every setting the raw types carry, and the command page
    names every command and flag the binary takes.

## Starting and stopping

The order is the reverse of itself, and it is worth writing down because the seams are
where a phase like this goes wrong.

Starting, in order: the roots. The owner lock. What proves a caller, and the query log.
The cache and the query path. The live pointer with its preflight and commit hooks. The
config manager. The default files, on a first boot only. Recovery, then adopt, then one
reconcile pass. Then bind, commit and publish the generation that is current. Then the
setup token. Then the watcher.

Stopping: the runtime first, because it owns the tasks that are still writing. Then the
watcher, which stops turning edits into commands. Then the query log's writer, which
flushes what it holds. A signal is what starts that, and `SIGTERM` and `SIGINT` both
reach it: without them a `docker stop` killed the process where it stood and the
queued rows went with it. Found by review.

## Key design notes

- The config manager is the **single writer** of every config file. API, CLI,
  watcher, and cluster paths all funnel through it.
- Secrets never live in TOML (ADR-012), and neither do the accounts (ADR-021).
- Blocklist *content* is state, not config; only source URLs are configured.
- The `node.toml` / `server.toml` split makes the cluster replication boundary a file
  boundary, ready for phase 12.
- Explainability is a schema requirement from day one: the query log records exactly
  why a response was what it was, which is what makes a future dashboard useful.
