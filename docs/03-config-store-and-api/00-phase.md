# Phase 03: Configuration Files, State Stores, and HTTP API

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
      applies without a restart. Met 2026-09-09 by `06-config-cli.md`: the editor
      is `$EDITOR`, a file that does not validate is refused with the line, and
      the change applies through the running server.
- [x] A hand edit made with `vim` over SSH is detected, validated, applied, and
      appears in the audit log with origin `filesystem`. Met 2026-09-09 by
      `05-file-watcher.md` and `07-hot-reload.md`: the edit becomes a revision and
      the running server answers with it, with no restart.
- [ ] An invalid or truncated config file does **not** take DNS down: the last
      known good snapshot keeps serving, the failure appears in logs and on
      `/health`. Today a bad file stops a **start**, which is the right answer
      before anything is running and not this criterion, which is about a
      server already serving.
- [x] All settings readable and writable via `/api/v1` with a published OpenAPI
      schema. Met 2026-09-09 for the files that exist, which are `node.toml` and
      `server.toml`. The endpoints for `blocking`, `clients`, `zones` and `users`
      arrive with the files, in phases 04 and 05.
- [x] Query log answers "everything client X asked between two timestamps" from
      SQLite. Met 2026-09-09: every answered query becomes a row, and
      `/api/v1/queries` takes a range, a client and a limit.
- [x] First-boot setup token flow works in both a terminal and Docker. Met
      2026-09-09. A first boot with nobody in `users.toml` writes the token to a
      mode-0600 file, and prints it only from a terminal. One call to
      `/api/v1/setup` makes the first administrator and spends it.
- [x] `ariadne backup` and `ariadne restore` round-trip a full configuration. Met
      2026-09-09. Back up a configured server, wipe both roots, and restore. The
      configuration, the credentials and the audit history come back, and the server
      starts on them.

## Features

1. `01-storage-roots.md` - config root and state root, `bootstrap.toml`,
   `--data-dir`, first-boot default file generation, permissions.
   Implements `docs/00-project/05-storage-layout.md`.
2. `02-config-files.md` - the file set (`node.toml`, `server.toml`, `blocking.toml`,
   `clients.toml`, `dhcp.toml`, `users.toml`, `zones/`), parse with serde into raw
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
6. `06-config-cli.md` - `ariadne config edit|apply|show|validate`, taking the config
   manager lock so hand editing has a conflict-free path (ADR-014).
7. `07-hot-reload.md` - snapshot builder, `arc_swap` publish, `watch` notification,
   listener reconciliation. Binding happens before the generation is published, so
   there is no rollback to get right.
8. `08-state-stores.md` - SQLite setup: `control`, `auth`, `leases`, `telemetry`;
   WAL mode, per-database durability settings, schema migrations, concrete
   `ControlStore` / `AuthStore` / `LeaseStore` / `TelemetryStore` types (no universal
   storage trait).
9. `09-http-api.md` - axum, grouped REST resources (not one flat settings call),
   utoipa OpenAPI, Unix domain socket option, reverse-proxy real-IP handling.
   Built on the socket alone: a TCP address is refused until `10-auth-tokens.md`
   can authenticate a caller, so the real-IP handling waits for it too.
10. `10-auth-tokens.md` - setup token flow (ADR-008), admin user, non-expiring API
    tokens, argon2 password hashing. Identities in `users.toml`, verifiers in
    `auth.sqlite` - never both in one place. Built with sessions and a forgery
    token for the browser half. The management API stays on its socket until TLS
    arrives (ADR-018), so the per-address rate limit and the proxy header wait
    with it.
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
    staging, validate, activate. Built with the state root's own lock as the
    quiesce, so a backup needs the server stopped. The feature file says why and
    what that costs.

## Key design notes

- The config manager is the **single writer** of every config file. API, CLI,
  watcher, and cluster paths all funnel through it.
- Secrets never live in TOML (ADR-012). `users.toml` holds identities and roles only.
- Blocklist *content* is state, not config; only source URLs are configured.
- The `node.toml` / `server.toml` split makes the cluster replication boundary a file
  boundary, ready for phase 12.
- Explainability is a schema requirement from day one: the query log records exactly
  why a response was what it was, which is what makes a future dashboard useful.
