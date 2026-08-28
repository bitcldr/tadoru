# Phase 03: Config Store and HTTP API

## Goal

Durable configuration and a management API before anything is deployed. Every mutation
is a versioned command from day one (see ADR-005) so clustering and Raft can arrive
later without rewriting write paths.

## Why before the first deploy

The blocking phase needs somewhere durable for blocklist URLs, local records, and
credentials. Shipping phase 04 without this would create throwaway persistence hacks.

## Exit criteria

- Server boots with no config file and sane defaults (zero-config goal).
- All settings readable and writable via `/api/v1` with OpenAPI schema published.
- A settings change (for example upstream list) applies without restart.
- First-boot setup token flow works in both terminal and Docker.
- `ariadne export` / `ariadne import` work offline (recovery path).

## Features

1. `01-bootstrap-toml.md` - the tiny startup file: listen addresses, data dir, node name.
2. `02-redb-store.md` - typed schema-versioned JSON records, transactions, migrations,
   the concrete `Store` struct (ADR-006).
3. `03-command-write-path.md` - Command { id, revision, payload }, idempotent replay,
   optimistic concurrency. The single most important design piece of this phase.
4. `04-http-api.md` - axum, grouped REST resources (not one flat settings call),
   utoipa OpenAPI, Unix domain socket option, reverse-proxy real-IP handling.
5. `05-auth-tokens.md` - setup token flow (ADR-008), admin user, non-expiring API
   tokens, argon2 password hashing.
6. `06-hot-reload.md` - snapshot builder, arc_swap publish, watch notification,
   listener reconciliation with rollback.
7. `07-query-log.md` - append-only structured log (separate write path from redb),
   retention (max age), query log API.
8. `08-stats.md` - in-memory aggregation (top clients/domains, hourly buckets),
   periodic spill, retention, dashboard-ready endpoints, Prometheus /metrics.
9. `09-backup-restore.md` - full settings backup/restore, offline export/import CLI.

## Key design notes

- Settings partition into cluster-scope vs node-scope now (tables tagged accordingly),
  even though the cluster arrives in phase 12.
- High-churn data (query log, stats) never writes through redb's single writer.
