# Storage Layout

Where every piece of data lives, who owns it, and whether it replicates. Implements
ADR-012, ADR-013, ADR-014.

## Two roots

| Root        | Native Linux       | Docker         | Contains                                |
| ----------- | ------------------ | -------------- | --------------------------------------- |
| Config root | `/etc/ariadne`     | `/data/config` | Human intent. Text files you may edit.  |
| State root  | `/var/lib/ariadne` | `/data/state`  | Machine-managed data. Do not hand-edit. |
| Runtime     | `/run/ariadne`     | `/run/ariadne` | Unix domain sockets, PID file.          |

`--data-dir=/data` is shorthand that sets both roots underneath one directory, which
is what the Docker image uses (one volume, two subdirectories). macOS development
defaults to `./data/config` and `./data/state` in the working directory.

## Tags

- **R** - logically cluster-replicated (travels as part of a config generation).
- **L** - node-local (never replicated; each node has its own).
- **G** - generated or downloaded (rebuildable; safe to delete).
- **S** - secret (mode 0600, owner-only; never in a backup that leaves the host
  unencrypted).

## Config root

```text
CONFIG_ROOT/
  bootstrap.toml                    L    paths and startup-only settings
  node.toml                         L    listen addresses, interfaces, service enablement
  server.toml                       R    resolver, forwarders, cache policy
  blocking.toml                     R    blocklist source URLs, blocking defaults, rules
  clients.toml                      R    client identities, groups, selectors, group policies
  dhcp.toml                         R    scopes, reservations, options - never leases
  users.toml                        R    user identities and roles only - never credentials
  zones/<zone-id>/zone.toml         R    zone type, ACLs, update policy, DNSSEC policy
  zones/<zone-id>/records.zone      R    unsigned primary zone data (RFC 1035 master file)
```

Rules:

- `bootstrap.toml` is root-owned and read-only to the service account. It answers
  only "where is everything and how do I start", so a broken API or database can
  never stop the server from booting far enough to be fixed.
- The split between `node.toml` (L) and `server.toml` (R) makes the replication
  boundary a file boundary. No per-key "is this replicated?" annotations.
- Every file may be absent. On first boot the server writes each one with commented
  defaults. An **existing but damaged** file is never replaced by defaults - that
  would silently destroy a user's configuration. It fails loudly instead.
- Programmatic edits (API, CLI) use `toml_edit` so comments and formatting survive.

## State root

```text
STATE_ROOT/
  owner.sqlite                      L    the lock that says which process owns this root
  control.sqlite                    L    revisions, command log, audit metadata
  auth.sqlite                       L,S  credential verifiers, API tokens, TOTP seeds, sessions
  setup-token                       L,S  the one-time token that makes the first administrator (ADR-008)
  leases.sqlite                     L    DHCP offers, leases, declines, DNS registration outbox
  telemetry.sqlite                  L,G  query log and stats aggregates
  generations/<revision>/           L    staged config generations (ADR-013)
  generations/current               L    pointer to the active generation
  projected.toml                    L    hash per file of what was last written into CONFIG_ROOT
  zones/<zone-id>/updates.jnl       R    durable dynamic-update transactions
  zones/<zone-id>/signed.zone       L,G  DNSSEC-signed output
  zones/<zone-id>/secondary.zone    L,G  data received by zone transfer
  blocklists/<source-id>.bin        L,G  downloaded and compiled blocklist content
  cache/cache-v1.bin                L,G  disposable cache snapshot
  secrets/dnssec/<zone-id>/         R,S  zone signing keys (replicated by secret commands only)
  pki/acme/                         L,S  ACME account key, certificates, private keys
  cluster/node-key.pem              L,S  node identity
```

Rules:

- `owner.sqlite` is how one process says it owns this state root, and how
  anything else finds out (`06-config-cli.md`). Two processes writing one state
  root would each allocate revisions without seeing the other. The lock is a
  SQLite write transaction held open for the life of the process, so the operating
  system releases it however the process ends. It is here rather than in the
  runtime directory because the state root is what it guards, and `--data-dir`
  moves this and leaves the runtime directory alone. It holds no data and is not
  worth backing up.
- The lock is only as good as the filesystem's locking, so the state root belongs
  on local storage. A network filesystem can break both this and SQLite's own
  locking, and the databases here are not safe on one either.
- One SQLite database per concern, never one shared file: a corrupt or busy
  telemetry database must not be able to block a DHCP lease write.
- SQLite runs in WAL (write-ahead logging) mode. `leases.sqlite` and `auth.sqlite`
  use `synchronous=FULL` because losing the last write means a double-allocated IP
  address or a lost credential change. `telemetry.sqlite` may use `synchronous=NORMAL`
  since a lost query log row is harmless.
- Blocklist content is state, not config. Config holds only the source URLs. A list
  with millions of domains has no business in a file a human edits.
- `auth.sqlite` is marked `S` and it is not a file of keys: what it holds is password
  verifiers and token hashes. A backup carries it either way: a backup nobody can
  take is a backup nobody has. It is encrypted where the operator gives a passphrase
  (`03-config-store-and-api/14-backup-restore.md`).
- `setup-token` exists only while nobody can log in. If `auth.sqlite` holds no credential, a start writes
  it at mode 0600. A start keeps a usable one from an
  earlier start, and takes it away once somebody can log in (ADR-008). It is a secret in a
  file rather than a line in the log, because a log is readable by anybody who can
  read logs.
- Everything tagged G can be deleted to recover disk space; the server rebuilds it.

## Ownership and permissions

| Path                                  | Owner           | Mode                        |
| ------------------------------------- | --------------- | --------------------------- |
| `CONFIG_ROOT/bootstrap.toml`          | root            | 0644 (read-only to service) |
| `CONFIG_ROOT/` and other config files | service account | 0640, directory 0750        |
| `STATE_ROOT/`                         | service account | directory 0750              |
| Anything tagged S                     | service account | 0600, directory 0700        |

The service account needs write access to the config directory (API and CLI writes
land there) but not to `bootstrap.toml`.

## Write ownership

One writer per file, always:

| Data               | Sole writer                                                               |
| ------------------ | ------------------------------------------------------------------------- |
| Config files       | the config manager (API, CLI, watcher, and cluster all funnel through it) |
| Zone journals      | the zone engine                                                           |
| `leases.sqlite`    | the DHCP engine                                                           |
| `telemetry.sqlite` | the telemetry writer task (batched)                                       |
| `auth.sqlite`      | the auth manager                                                          |
| `control.sqlite`   | the command applier                                                       |

## Backup and restore

A backup is a manifest, not a recursive copy (review finding):

1. Briefly quiesce the config, zone journal, control, auth, and lease writers.
2. Copy the active config generation and the zone masters plus journals.
3. Use SQLite's online backup API for `control`, `auth`, and `leases`.
4. Copy secrets (encrypted at rest in the archive).
5. Emit checksums and the revision number into a manifest.

Excluded by default (rebuildable): cache snapshot, compiled blocklists, signed zone
output, secondary zone data, telemetry. Telemetry can be included on request.

Restore unpacks into a staging directory, validates everything against the manifest,
then activates. Restoring onto a cluster node additionally requires a new cluster
epoch (fencing) so a restored stale node cannot act as primary.

## Failure modes to design against

From the external review, all of these are real and must be handled:

- A partially written file can momentarily be _valid_ TOML or a valid truncated zone.
  Treat filesystem events as hints, verify by content hash, and reconcile
  periodically instead of trusting one event.
- Writes must be temp file, `fsync`, rename, then `fsync` the parent directory.
- Bound file sizes, include depth, and record counts. Reject symbolic links and path
  traversal in zone and include paths. Preserve restrictive file modes on rewrite.
- Editing `records.zone` by hand while its journal has unapplied transactions
  creates ambiguous history: require a freeze/edit/thaw workflow for dynamic zones,
  and enforce SOA serial progression on manual edits.
- Journal entries need checksums and transaction boundaries so an incomplete tail is
  discarded rather than half-applied. Checkpoint the master before truncating.
- DNSSEC re-signing never rewrites the unsigned source file.
