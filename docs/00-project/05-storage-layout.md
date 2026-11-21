# Storage Layout

Where every piece of data lives, who owns it, and whether it replicates. Implements
ADR-012, ADR-013, ADR-014, ADR-022, ADR-023.

## Two roots

| Root        | Native Linux       | Docker         | Contains                                |
| ----------- | ------------------ | -------------- | --------------------------------------- |
| Config root | `/etc/tadoru`     | `/data/config` | Human intent. Text files you may edit.  |
| State root  | `/var/lib/tadoru` | `/data/state`  | Machine-managed data. Do not hand-edit. |
| Runtime     | `/run/tadoru`     | `/run/tadoru` | Unix domain sockets, PID file, and the telemetry store of memory mode (ADR-340). |

`--data-dir=/data` is shorthand that sets both roots underneath one directory, which
is what the Docker image uses (one volume, two subdirectories). macOS development
defaults to `./data/config` and `./data/state` in the working directory.

## What the data is

Content first, before any path. An operator asking "does a backup carry this, and does
another node have it" is asking about content, and one piece of content can sit in a file
with something else that answers differently.

| Content                               | Scope                                  | In a backup                                |
| ------------------------------------- | -------------------------------------- | ------------------------------------------ |
| Accounts and API tokens               | Cluster, once there is one             | Yes, encrypted where there is a passphrase |
| Sessions                              | Node                                   | They travel, and a restore ends them       |
| The setup token                       | Node                                   | No                                         |
| Revisions, the command log, the audit | Node                                   | Yes                                        |
| The active generation                 | Node's copy of what the cluster shares | Yes                                        |
| The projection record                 | Node, derived from the generation      | No. The restore's own revision writes it   |
| The lists a watcher pass owes         | Node, of the config root               | No. A restore deletes it                   |
| Zone data and its journal             | Cluster                                | Yes                                        |
| Signed zone output                    | Node, derived from the keys here       | No                                         |
| Secondary zone data                   | Node, from the primary                 | No, and phase 12 revisits that             |
| Compiled blocklists                   | Node, from the source URL or the list file | No                                     |
| List files of `path` sources          | Cluster                                | Yes, with the generation                   |
| The cache snapshot                    | Node, derived                          | No                                         |
| Telemetry                             | Node                                   | On request                                 |
| The log files                         | Node                                   | No                                         |
| Zone signing keys                     | Cluster, by secret command             | Yes, encrypted                             |
| ACME material and the node key        | Node                                   | Yes, encrypted                             |
| The secrets of a node                 | Node                                   | Yes, encrypted                             |
| The certificate that the node makes   | Node                                   | Yes, encrypted                             |
| DHCP leases (phase 15)                | Node                                   | Yes, once they exist                       |

Scope is about the content, not about the file: every path in both trees is a local file
on the machine you are looking at. **Cluster** means the nodes of a cluster converge on
it. **Node** means it belongs to this machine. **Derived** means the server makes it again
from something else here, which is why a backup can leave it out.

"Once there is one" is the honest answer for the accounts. There is no cluster yet, so
today they are one machine's, and the rules that make them the cluster's are written down
before the phase that builds them (ADR-023).

There were five tag letters here before this table, one per file, and a letter cannot
answer a question whose answer is "partly". `auth.sqlite` holds accounts every node shares
and sessions that belong to one node, and `C,S` said none of that. Found by review.

## What carries cluster-scoped content

| Content                                | Carrier                                                      |
| -------------------------------------- | ------------------------------------------------------------ |
| The configuration every node shares    | ordered config generations (ADR-013)                         |
| Accounts, roles, verifiers, API tokens | one snapshot at join, then ordered secret commands (ADR-023) |
| Zone signing keys                      | ordered secret commands (ADR-012 rule 5)                     |
| Zone data and its journal              | the ordered command stream (ADR-007)                         |

Two carriers rather than one, and ADR-012 rule 5 is the reason. A config generation is
text that a node writes into its config root. A secret never goes there. So the table
above says what converges, and this one says what moves it.

## Config root

Where each piece of it lives, one row per file.

| File                           | Holds                                                | Same on every node |
| ------------------------------ | ---------------------------------------------------- | ------------------ |
| `bootstrap.toml`               | Paths and startup-only settings                      | No                 |
| `node.toml`                    | Listen addresses, interfaces, which services run, what this machine writes to disk how often, and the time client of this machine | No |
| `server.toml`                  | Resolver, forwarders, cache policy                   | Yes                |
| `blocking.toml`                | Blocklist source URLs or list file paths, blocking defaults, rules | Yes  |
| `blocklists/<id>.txt`          | A list file that a `[[source]]` with a `path` reads, up to 16 MiB under `blocklists/` (ADR-337). A list file at another path has 4 MiB. A name that the watcher skips cannot hold one. If it goes: the source has no file. A refresh cannot rebuild its set, a set that serves can go on serving, and a restart cannot load it, so its names stop blocking or allowing. A rollback to a kept generation, or a new upload, brings the file back | Yes |
| `clients.toml`                 | Client identities, groups, selectors, group policies | Yes                |
| `dhcp.toml`                    | Scopes, reservations, options, and never leases      | Yes                |
| `zones/<zone-id>/zone.toml`    | The name, the kind and the update policy of the zone | Yes                |
| `zones/<zone-id>/records.zone` | Unsigned primary zone data (RFC 1035 master file)    | Yes                |

Rules:

- `bootstrap.toml` is root-owned and read-only to the service account. It answers
  only "where is everything and how do I start", so a broken API or database can
  never stop the server from booting far enough to be fixed.
- The split between `node.toml` and `server.toml` makes the replication boundary a file
  boundary. No per-key "is this replicated?" annotations. That holds for the
  configuration, and `auth.sqlite` is the one file whose content is split (ADR-023).
- Every file can be absent. On first boot the server writes `node.toml`, `server.toml`,
  `blocking.toml` and `clients.toml` with commented defaults. A zone is not written, because
  the server cannot guess a name it answers for: `zones/` is absent until an operator adds a
  zone, and then both files of that zone are required. An **existing but damaged** file is
  never replaced by defaults - that would silently destroy a user's configuration. It fails
  loudly instead.
- Deleting a config file loses nothing: the generation holds it, and the next pass over
  the config root judges the deletion as an edit (`03-config-store-and-api/03-generations.md`).
- Programmatic edits (API, CLI) use `toml_edit` so comments and formatting survive.
  A `PATCH` that changes an array of tables keeps the comments above each block by its place,
  and loses the comments inside a block (ADR-092).

## State root

Where each piece of it lives. **If it goes** is what deleting the file costs, and
**Secret** means mode 0600, owner-only, and never in a backup that leaves the host
unencrypted.

| Path                             | Holds                                                             | Same on every node                          | If it goes                                                    | Secret |
| -------------------------------- | ----------------------------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------- | ------ |
| `owner.sqlite`                   | The lock that says which process owns this root                   | No                                          | Nothing. It holds no data                                     | No     |
| `prune.lock`                     | The lock that keeps the prune of a journal out of a backup and a restore (ADR-151). The server makes it at its start | No | Nothing while nothing holds it, and the next start makes it again. Deleted while a process holds it, a new file under the name is another lock | No |
| `auth.lock`                      | The lock that keeps `tadoru accounts` out of a restore (ADR-176). An account command and a restore make it where it is missing | No | Nothing while nothing holds it, and the next account command or restore makes it again. Deleted while a process holds it, a new file under the name is another lock | No |
| `auth.gate`                      | The gate of `auth.lock`, which a restore holds so that no new account command starts while it waits for the commands that hold `auth.lock` (ADR-176). An account command and a restore make it where it is missing | No | Nothing while nothing holds it, and the next account command or restore makes it again. Deleted while a process holds it, a new file under the name is another gate | No |
| `<lock>.<pid>-<n>.new`           | An empty lock file of a maker that died before it linked the file to the name of its lock. A maker of a lock file of this table makes a new file under a name of its own, sets its mode to 0644 and then links it to the name, so a file under the name always has that mode (ADR-176) | No | Nothing. No process opens it again | No |
| `aging.clock`                    | The state of the zone clock, with a version (ADR-156, ADR-334). The expiry sweep of the zones with `record_expiry` and, later, the sweep of aging read that clock. It holds the last time and the hold, with its start, the sum of its steps and whether only the resume ends it. The graces of aging add, for each zone, the start of an open outage, the end of its grace and a mark of a full grace (task A6a). A running mark says that a server runs the clock on it. The server writes it on each change of that state and once an hour. It writes `aging.clock.new`, syncs it, renames it and syncs the directory, before any sweep that the change allows. A start deletes a `.new` that a crash left. A write that fails, its sync of the directory included, holds the clock until the resume. An outage of a stopped server keeps the time of the file at its start in each write until it ends (ADR-355). So a restart opens the same outage. A file that does not read stays as it is: the server writes nothing over it until the resume, which moves it to `aging.clock.damaged`. `tadoru zone clock resume` writes it with the server stopped. It belongs to this node, and no archive carries it | No | The clock fails closed: where a zone has `record_expiry`, or a kept generation records aging, the clock is held and no record expires or ages out until `tadoru zone clock resume`. A restore keeps the file of this node. A start that finds the running mark set, or a `.new`, holds the clock until one quiet hour or the resume. A record with an expiry time that falls inside the outage of a stopped server waits for the quiet hour or the resume, and has no grace after it. After task A6a, a restore marks each aging zone that it restores for a full grace, a start that finds the running mark set, or a `.new`, also gives every aging zone a full grace at the end of its hold, and a resume over a lost file gives every aging zone a full grace | No |
| `aging.clock.damaged`            | A file `aging.clock` that did not read, which the resume of the zone clock moved aside for a person. A later resume over another such file replaces it | No | Only the octets kept for a person. The server never reads the file | No |
| `control.sqlite`                 | Revisions, the command log, audit metadata. The record of each generation is in the row of its command: its manifest, the marks of each journal, each thaw it commits, with the digest of the text of `records.zone` that a `--serial-bump` replaced, each serial that it moved past the serial witness, with the digest of the text that the move replaced, and a nonce of 16 random bytes that names the record for the version of the records of a zone. The row of a command also holds what it changed, by file and by setting, with no value: at most 64 files and 32 settings of up to 256 bytes for each, and at most 64 KiB, written once after its checks: the set with each serial that the serve gate moved, or the set as the command asked for it where its judgment refuses it, so a refused change keeps what it tried. A crash during the checks leaves the row with none. A row from before migration 16 holds none, and the column goes with its row. A command of a dynamic update, of ACME, of aging, of a move of the serial witness or of an expiry sweep that made no revision stays at least 7 days after it finishes (ADR-157). The origin `expiry` joins the prune at migration 24 (ADR-334 point 7). Its `kept_from` is the stamp that the prune of the ledger writes after the commit of its terminal state, in a clock of its own process, and the prune deletes by it (ADR-166). A restore brings the stamps of the archive, or none from an archive before migration 14, and the next start covers both by its hold of 7 days and 1 hour. The server runs the prune at each tick of the checkpoints and once at a start, and it deletes nothing in the first 7 days and 1 hour after a start. The add of an ACME record stays until a removal of it settles (ADR-082). A change of records through the API (origin `api`, no revision) is eligible for the audit prune 90 days after `received_at`, or past 200,000 commands, oldest first (ADR-095). It stays while its journal places are pinned, while it is still `received`, or while a `record_changes` row names it. Any other command stays, the row of a journal command included. The table `record_changes` holds the stored result of each change of records through the API, by the key of its caller, with the answer that the route sent, at most 16 KiB (ADR-095). The server writes it for each change of records through the API, and the window prune deletes a settled row 24 hours after it settles (ADR-095). From migration 23 on, the table can hold the lists `replace` and `notes` of a change, and a row of kind `import`, which holds the counts `added`, `removed`, `in_effect` and `skipped` in place of the outcomes and names the line of a zone file as the list `file` (ADR-334). Every row of before is of kind `change`. The merge of a zone file through `POST /api/zones/{id}/records/import` writes the rows of kind `import`, and its window prune is that of a change. The step copies the table once, so it needs about twice the size of the table in free disk, and the start then gives the pages of the old table back with `incremental_vacuum` and empties the write-ahead log, best effort. A ledger made before its file took `auto_vacuum` keeps them until `tadoru rewrite`. The table `witness_commands` holds the audit row of each `accept`, `raise` and `reset` of the serial witness, with its intent whole in `witness_command_rows`: from migration 20 on, the EXPIRE that the command states and the quarantine row that it writes for each apex too (ADR-195), and from migration 22 on, the arc of old serials of that row before and after, and the arc that `raise --old-serials` states (ADR-322). `witness_since` holds the mark that the witness exists (ADR-194). Nothing prunes them, because an operator runs those commands by hand. The ledger row of each journal that a cut or a remake makes records whether its writer read the journal that it replaced to its end, and a row from before migration 19 holds none (ADR-309). The table `freeze_statements`, from migration 21, holds each statement of `tadoru zone journal settle-freeze`: the zone, the journal that it binds and its sequence, whether that journal read whole or was gone, `not-frozen` or `frozen-at` with the serial, the actor `uid:<n>` and the time. Its row of `commands`, of origin `api`, holds its settle, and the prune keeps it (ADR-315) | No | The history goes, and a restore is the way back. A lost mark `witness_since` reads as a first start, and a lost audit row settles its entry of `serials.sqlite` `unknown` | No     |
| `serials.sqlite`                 | The serial witness (ADR-194): per apex, the first and the last serial that this node served, the digest of its records, in the column `max_expire` the largest SOA EXPIRE that it served, and in the column `spent_at` the time when a journal writer found the history of the apex spent, which a reset alone clears (ADR-308). A table `applied` holds the id, the lineage and the fingerprint of each audited command. A store row holds the mark of a lost history. After `reset`, `accept` or `raise`, a table `quarantine` holds the deadline of each apex before IXFR sends differences again, with the EXPIRE that it counts and the id of the command that set it (ADR-195), and the arc of the old serials that the zone must serve past first: every serial where the old range is not known (ADR-322). A row stays while a witness row stands at its apex. After a `reset` deletes the witness row, it stays until its deadline passes. A table `uncovered` holds each apex whose serials before its first serial no quarantine row holds: every row from before migration 5, each row that a restore adds or changes, each mark of the archive, and each row that the first start seeds (ADR-322). Migration 6 adds the arc to each quarantine row. A row stays after its zone goes, up to 100,000 witness rows, and the quarantine holds up to 100,000 rows of its own (ADR-177). `tadoru backup` copies it into the archive | No | The history is lost. Every zone of the operator stops until `tadoru zone witness accept` or `raise` names it, with the server stopped. The operator states the largest EXPIRE that a secondary can hold with `--max-expire`, and IXFR sends whole zones until that deadline and until `tadoru zone witness raise --old-serials` states the serials that a secondary can still hold and the zone serves past them. A restore merges the copy of its archive into this file and never replaces it. The witness holds for the commands of this server alone: a copy, an edit or a rollback of this file by hand is outside it | No     |
| `serials.sqlite.damaged`         | A serial witness that a start found damaged, moved aside with its `-wal` and its `-shm` where they remained. A second one is `serials.sqlite.damaged.2`, and on | No | Only the octets kept for a person. The server never reads the file | No |
| `serials.sqlite.new`             | The new serial witness that a start makes after a loss, with the mark of a lost history, before it renames it into place | No | Nothing: a start deletes one that it finds, and makes it again | No |
| `serials.sqlite.aside`           | The name aside that a start chose for a serial witness that it moves aside, from before its first move until the new store opens | No | A start that a crash cut short then moves the rest of the files under a new name, apart from the file that it moved first. The server never serves from it | No |
| `record_times.sqlite`            | The time that each record of a zone of the operator last changed on this node, with the point in the history of each zone that the rows match (ADR-307). A row holds the zone id, a digest of the identity of the record, its lifetime, its off flag and the time, about 100 bytes with its key. A record with no row has no known time. WAL mode with `synchronous=NORMAL`, so a power cut can lose the last rows, and the next start mends them or drops the times of the zone. `tadoru backup` does not copy it, and `tadoru restore` deletes it, then its `-wal`, `-shm` and `-journal`, first | No | Only the times: every record shows no time until it changes again. The server makes a new empty store and starts | No |
| `record_times.sqlite.damaged`    | A store of the times of records that is no database, did not pass its checks, or holds the schema of a later build. A store that does not read for its permissions or the disk stays in place, moved aside with its `-wal` and its `-shm` where they remained. A `-wal` and a `-shm` that a start finds with no store are moved aside under such a name too. A second one is `record_times.sqlite.damaged.2`, and on | No | Only the octets kept for a person. The server never reads the file | No |
| `record_times.sqlite.new`        | A new store of the times of records, before its rename to `record_times.sqlite`, with its `-wal` and `-shm` | No | Nothing: a start deletes it and makes it again | No |
| `auth.sqlite`                    | The accounts: name, role, verifier, API tokens, and the sessions  | The accounts, not the sessions              | Nobody can log in, and a start writes a setup token           | Yes    |
| `<store>.rewrite`                | The copy of a state store that `tadoru rewrite` writes and checks before it renames the copy over the store, with its `-journal` for a moment (ADR-330). Its store is `auth.sqlite`, `control.sqlite`, `serials.sqlite`, `record_times.sqlite` or `telemetry.sqlite` | No | Nothing: the next rewrite and the next start delete one that a rewrite left, with its side files, whether the store is there or not | Where its store is: a copy of `auth.sqlite` holds verifiers |
| `<store>.rewrite-aside-<device>-<inode>-<inode>-<digest>` | During the exchange that publishes a rewrite: the copy before it, or the file that had the name of the store after it, until the rewrite checks that file and deletes it or puts it back (ADR-330) | No | The next rewrite and the next start delete it where it is the old store or an untouched copy, and put it back where it is a file of another process beside an untouched copy. Otherwise it stays beside the store: a rewrite of that store refuses, and the server does not start, until a person keeps one of the two | Where its store is |
| `setup-token`                    | The one-time token that makes the first administrator (ADR-008)   | No                                          | A start writes another while nobody can log in                | Yes    |
| `restore-unfinished`             | The mark a restore leaves while it replaces files                 | No                                          | A half-restored root starts, so leave this one alone          | No     |
| `leases.sqlite`                  | DHCP offers, leases, declines, DNS registration outbox (phase 15) | No                                          | The server can hand out an address a client already has       | No     |
| `telemetry.sqlite`               | The query log and the statistics. Its writes zero the cells that they drop, a redaction zeroes the pages that it frees too, and a scrub gives the free pages back and cuts the `-wal` after it. The unused space inside pages in use can keep copies of what was cleared, until `tadoru rewrite` rewrites the file with the server stopped (ADR-324, ADR-330). In memory mode it is in `RUNTIME_ROOT/telemetry-<id>/` instead, below (ADR-340). After a change to memory mode the file here, with its side files, is the old copy, with the leftovers of a rewrite of it, which the start then does not sweep: the server never deletes it, and reports it (ADR-363) | No | The log and the statistics go, and nothing else | No |
| `telemetry.place`                | Where the telemetry store runs (phase 11, ADR-340): the word `state` or `runtime`, the `<id>` of `RUNTIME_ROOT/telemetry-<id>/`, and the device and inode of the directory of the store, with the boot of Linux in which they were taken (an equal device and inode after a reboot proves nothing). For a store in memory, version 2 of the file also holds the device and inode of the runtime root that holds the directory. During a change of place it also holds the cleanup of the old place, the pending record, until the old copy is gone, with the runtime root that held a copy in memory, so a runtime root swapped in one boot keeps the record (task 17d), except for a record that an older build wrote. A start in memory under a runtime root that replaced the one of its store in one boot records that store, under the old root, as the pending record too (task 17e). The file holds one pending record only: where a second old copy comes, the server keeps one, warns of the other, and no longer reports it. Version 3 adds, for a store in memory, the device and inode of the state root that wrote the file, which binds the store to its state root (task 19a, ADR-371). A record of the state root holds that identity already, as the identity of its directory. A start or a restore that finds a record of another state root, as in a copy of a state root, or a record in memory with no state root, which only a development build before version 3 wrote, reads it as a missing file: a new id, and nothing of the store in memory that it names is taken, reported or touched. Where that write fails, memory is off, and the disk is off too where the file named the runtime root: before the rename the visible file still names it, and after a rename whose sync of the directory failed the visible file names the state root while the durable one can still name the runtime place, which a loss of power brings back. A start whose state root gives no device and inode writes nothing: the disk runs in the state root, and memory is off. A restore applies the binding to a record of the runtime root alone, and leaves a record of the state root for the next start. Under a record of the runtime root that is not bound it still refuses over files of the query log in the state root, then records no pending record and no old copy (ADR-371 amends ADR-368 points 1 and 2). The server never deletes the old copy. It looks at each start, and once a minute while it runs, and ends the record once the copy is gone (ADR-363). Its last line is `complete = true`, and a text reads only in the one form that the server writes. The start writes it at the first start of a build with it, and again where the place changes: `telemetry.place.new`, synced, renamed, and the directory synced. A start deletes a `telemetry.place.new` that a crash left. A start that cannot write or sync it where the root of the store changes, or in memory its id, the identity or the boot of its directory, or that cannot sync the state root after its read, keeps the log off, so the file names the place of each store that took rows, or its pending record, for a backup and a rewrite (ADR-365). A file that does not read leaves the place not known: the log on the disk still runs in the state root, and no command takes it until a person resets the file. No archive holds it, and `tadoru restore` refuses an archive that names it. A restore leaves it as it is, unless it installs the query log of an archive in the state root: then it writes it for the state root before its files, where it is missing or names the runtime root (ADR-368) | No | A start reads a missing file as the state root, and writes it again with a new id. In memory mode the store then starts empty in a new directory. The old directory stays in the runtime root, and keeps its room on the mount, until a reboot. On a mount sized just past `telemetry_memory_mib`, the next start then finds too little room, and telemetry stays off. So delete the directory of the old id as well, with the server stopped: the file names that id. A file that does not read deletes nothing, and the server never writes over it. The store then runs in the state root, and in memory mode telemetry is off until a person deletes the file with the server stopped. The warning of the start names the directories `telemetry-<id>` of the runtime root that the user of the server owns, and the health says why | No, but 0600 |
| `logs/`                          | The log files of the server, where `log_file_days` is above 0 (phase 11, ADR-339). No archive holds the directory or a file in it, and a restore leaves them as they are | No | The log files go, and nothing else. Delete it only with the server stopped. The server holds the directory open. So while it runs, the file of the day keeps its lines and its room in a file with no name, until the day ends | No, but 0700 |
| `logs/tadoru-YYYY-MM-DD.log`     | The log of one day, in the form of `log_format`. The day is in UTC, or in the time zone of the machine where `log_local_time` is on. The thread `log-file` keeps `log_file_days` days, within `log_file_mib` in all | No | The lines of that day go. Until the next day, the rest of its lines go to the file with no name. When the thread closes that file, its room comes back | No, but 0600 in its 0700 directory |
| `generations/<revision>/`        | One staged configuration generation (ADR-013)                     | The shared files in it, not this node's own | That revision cannot be served or rolled back to              | No     |
| `generations/current`            | Which generation is active                                        | No                                          | A start refuses: the marker is gone (ADR-022 rule 1)          | No     |
| `projected.toml`                 | A hash per file of what was last written into the config root     | No                                          | A start refuses unless the config root matches the generation | No     |
| `pending-lists.toml`             | The lists of bytes that a pass of the watcher took and has not judged yet: the path and the SHA-256 of each, with the version, the revision that ran when it was written, and the id of the command of that revision in `control.sqlite` (task 10d of `11-console-parity/02-allow-and-block-lists.md`). A pass writes it before its first command, only where a list that is not text comes after a command that changes `blocking.toml`, and flushes the state root before that command, also where the record was there and its flush failed. A list leaves it once its command has an outcome, and once a walk finds its file gone, changed or running. A change that is no part of a pass, activated after that revision, spends the record, as the ledger says. A record of a revision past the one that runs, or of another command at its revision, is of another history. The file goes with its last list. At most 4 MiB and 10,000 lists. The server writes `pending-lists.toml.new`, syncs it, renames it and syncs the directory. A record that does not read, or of another history, holds every edit of a file until `tadoru config recover-pending` moves it to `pending-lists.toml.set-aside-<time>`, which the server never reads or deletes. No archive holds any of them. A restore deletes the record and its `.new` under its mark, keeps each copy set aside, and refuses an archive that names one | No | A stop between `blocking.toml` and such a list leaves the list out of the next revision, with the warning of a file that no source names, until a source names it | No |
| `overwritten/<file>`, `<file>.1` and on | The copy of an edit that a command wrote over, its path with each `/` and `\` as `_`, and `.1` and on for a later copy under the same name, kept before the projection writes over the edit or removes the file. A copy never replaces another, and past 10,000 copies of one name no copy is kept: the edit stays in its file, and the next pass takes it for a new change. No backup carries the directory, a restore neither replaces nor sweeps it and refuses an archive that names it, and nothing deletes a copy: the operator does, by hand | No | Only the text of those edits, which nothing reads. The next copy makes the directory again | No |
| `zones/<zone-id>/updates.jnl`    | Durable dynamic-update transactions of one zone. The command applier writes it, under its lock. `tadoru zone journal cut` and `remake` also write it, with the server stopped, under the lock of the state root. The prune of the server replaces it with a copy that holds fewer frames, by a rename under the lock of the applier (ADR-151) | Yes | Where something knows a transaction past the files, or an update of the zone waits, the journal is lost: updates of the zone get SERVFAIL, and at the next start the zone stops and answers SERVFAIL. Every file stays as it was, until the journal comes back or `tadoru zone journal remake` makes a new one (ADR-079). The remake drops the updates since the last checkpoint, and a freeze. Where nothing is known past the files, the zone serves them, and the next update makes a new journal. A listed zone with no remake serves its files and takes no update | No     |
| `zones/<zone-id>/updates.jnl.torn` | A journal whose header was cut short, which the start moved aside. A second one is `updates.jnl.torn.2`, and on | No | Only the octets kept for a person. The server never reads the file | No |
| `zones/<zone-id>/updates.jnl.new` | A new journal of the command applier, `tadoru zone journal cut` or `remake`, before it moves into place | No | Before the ledger records it, or once it is no longer the current journal, the next writer moves it to `updates.jnl.replaced`. Where the ledger records it as the current journal, the next writer moves it into place. Until then, a zone whose file still holds the replaced journal stops. Deleted after the record, a cut journal that holds frames past the floor is lost, and the zone stops. Any other holds nothing, and the zone takes the path of a missing journal | No |
| `zones/<zone-id>/updates.jnl.replaced` | A journal that the applier, `tadoru zone journal cut` or `remake` replaced and moved aside, or a `.new` that holds no current journal. A second one is `updates.jnl.replaced.2`, and on | No | Only the octets kept for a person. The server never reads the file | No |
| `zones/<zone-id>/updates.jnl.prune` | The copy that the prune of a journal writes before it renames it over `updates.jnl` (ADR-151) | No | Nothing: the journal stays as it was, and the next prune makes the copy again. A start deletes each one that it finds, and so does a prune that fails | No |
| `zones/<zone-id>/pending.jnl`    | The encoded transaction of a rollback, a thaw or a base, between the activation of its generation and its append | Yes, with the journal | The start cannot finish that transaction, and the zone takes the path of a lost journal | No     |
| `zones/<zone-id>/signed.zone`    | DNSSEC-signed output                                              | No                                          | The server signs the zone again from the keys here            | No     |
| `zones/<zone-id>/secondary.zone` | Data received by zone transfer                                    | No                                          | It comes back from the primary, and not before                | No     |
| `zones/<zone-id>/stub.zone`      | The time and timers of the last refresh, the primaries that the servers came from, and the NS set and the server addresses that a stub zone learned. A start loads it only for a stub with the same primaries, and deletes the file of a stub that is not in the revision. The refresh task deletes it when the stub leaves the revision or its primaries change. A stub turned off keeps it | No                                          | The stub asks its primaries again, and resolves nothing until one answers | No     |
| `zones/<zone-id>/.stub.zone.<pid>.<n>.tmp` | A refresh cut short before its rename | No | Nothing: the server never reads it, and the last `stub.zone` stays whole | No     |
| `blocklists/<source-id>.bin`     | One source's compiled set, and the record of the body it came from | No                                          | The source is fetched again, or compiled again from its list file: nothing else says what the body beside it is | No     |
| `blocklists/<source-id>.body`    | That body, as this server read it                                 | No                                          | It is fetched again from the source URL, or compiled again from the list file | No     |
| `blocklists/attempts.toml`       | Per source: when it was last asked, what happened, and which body a gate refused | No | Every source reads as never checked until the next pass, and the history goes: the time of the last success and the checksum an `accept` would name | No     |
| `cache/snapshot.bin`             | The answer cache at the last write: names, records, denials, and the wall-clock time each expires. No failure, no denial without an SOA, no tailored answer, no client | No | Nothing. The next start is a cold one | No |
| `trust-anchors.toml`             | The root's keys as RFC 5011 tracks them, and the time of the last query to the root | No | The server starts from the keys built into it. A key it learned since that build is learned again, with a new hold-down | No |
| `trust-anchors.toml.damaged`     | The last file that a start refused as damaged, kept for the operator | No | Nothing. The server never opens it | No |
| `secrets/dnssec/<zone-id>/`      | Zone signing keys                                                 | Yes                                         | The zone cannot be signed, and the parent's DS record changes | Yes    |
| `secrets/node/<name>`            | A secret of this node, one file for each name of a closed set, the password of a PKCS #12 file first (ADR-343). The secret task writes a temporary file beside it, and a start removes one that a stopped write left | No: no command carries it to another node | The secret counts as not set. A source that reads it then fails: a PKCS #12 file that needs its password does not open, and a start stops. `tadoru secret set` writes it again, with the server stopped too | Yes |
| `pki/acme/accounts/<directory-id>/key.pem` | The ACME account key of one directory, PKCS #8 PEM | No | The next order makes a new account. The old one can no longer revoke what it ordered | Yes |
| `pki/acme/accounts/<directory-id>/key.next.pem` | The new account key of a rotation that did not finish | No | The authority may hold this key alone, and then no order can sign for the account. Run the rotation again before it goes | Yes |
| `pki/acme/accounts/<directory-id>/account.toml` | The directory URL, the account URL, the time it was made | No | The next order finds the account again with the key | No, but 0600 in its 0700 directory |
| `pki/acme/certificates/<serial>-<digest>/chain.pem` | One issued chain, leaf first | No | The listeners keep serving what they loaded. A restart cannot serve it, and the task orders a new one where it was current | No, but 0600 |
| `pki/acme/certificates/<serial>-<digest>/key.pem` | The key of that certificate, PKCS #8 PEM | No | As for its chain | Yes |
| `pki/acme/certificates/<serial>-<digest>/order.toml` | The names, the directory, the order URL, and the renewal information state | No | As for its chain | No, but 0600 |
| `pki/acme/challenges.toml`       | The DNS-01 challenge records that a zone holds or may hold, from before each add until its removal settles | No | A record stays in its zone until an operator deletes it | No, but 0600 |
| `pki/acme/current`               | Which certificate directory serves                                 | No                                          | The listeners keep serving what they loaded. A restart serves nothing and orders at once, which spends one of the limits of the authority | No, but 0600 |
| `pki/self-signed/<serial>/key.pem` | The key of the certificate that the node makes, ECDSA P-256 (ADR-344). Each renewal keeps it | No | The pair no longer reads, and the next start stops, as for a key that does not match its certificate. Removing `pki/self-signed/` whole lets the next start make a new key and certificate, with new fingerprints, and each pin of a client then fails | Yes |
| `pki/self-signed/<serial>/chain.pem` | The certificate that the node makes, which signs itself | No | As for its key | No, but 0600 |
| `pki/self-signed/current`         | Which generation of the certificate that the node makes serves, on its first line, and the one before it, on a second line where one is kept | No | The next start finds no generation that serves. It removes the other directories, and makes a new key and certificate, with new fingerprints, and each pin of a client then fails | No, but 0600 |
| `pki/self-signed/.current.tmp`    | The next `current`, before its rename | No | Nothing: a start removes it | No, but 0600 |
| `pki/self-signed/lock`            | An empty file whose `flock` the server holds exclusive across each change of the tree, and a backup holds shared from its listing of the tree to its last read. No archive carries it | No | With no server and no backup running, nothing: the next change makes it again. While one runs, a new file under the name is another lock: a backup checks the name after its hold, before each read and at its end, and refuses, and a change checks it after its hold and opens it again, up to three times. Delete it only with the server stopped and no backup running | No |
| `cluster/node-key.pem`           | This node's identity                                              | No                                          | The node joins the cluster again as a new member              | Yes    |

`<directory-id>` is the host name of the directory URL, a hyphen, and the first 8 hex digits of the
SHA-256 of the whole URL, so staging and production keep separate accounts. `<serial>-<digest>` is the
serial number of the leaf and 16 octets of the SHA-256 of the chain, in hexadecimal, so two chains
never share a directory. Every directory under `pki/acme/` is 0700 and every file 0600, as
`08-encrypted-transports/06-acme.md` says. The task keeps the certificate that served last beside
the current one, and deletes older ones. Every directory under `pki/self-signed/` is 0700 and every
file 0600 too. `<serial>` under `pki/self-signed/` is the serial number of the certificate: the
octets of its DER integer, 1 to 20, in lowercase hexadecimal. A generation writes and syncs its
whole directory before anything names it, and the rename of `current` is its commit. A start checks
`current` and the generations that it names before it touches anything, and syncs the store before
it trusts `current`. Then it removes
`.current.tmp` and every directory of a generation that `current` does not name (ADR-344). An entry
that the store does not make stays as it is, with a warning.

Rules:

- `owner.sqlite` is how one process says it owns this state root, and how
  anything else finds out (`06-config-cli.md`). Two processes writing one state
  root would each allocate revisions without seeing the other. The lock is a
  SQLite write transaction held open for the life of the process, so the operating
  system releases it however the process ends. It is here rather than in the
  runtime directory because the state root is what it guards, and `--data-dir`
  moves this and leaves the runtime directory alone.
- `auth.lock` is an empty file whose `flock` keeps `tadoru accounts` out of a restore (ADR-176).
  Each account command holds it shared and refuses where it is busy. A restore holds it exclusive
  from its claim to its end. `auth.gate` is a second empty file of the same kind: a restore holds
  it exclusive before it waits for `auth.lock`, and an account command takes it shared with no
  wait before `auth.lock` and lets it go after, so no new command starts while a restore waits.
  The server neither makes nor holds them. A forked child keeps the lock of its parent, so no
  holder starts another process.
- `prune.lock` is an empty file whose `flock` keeps the prune of a journal out of a live
  backup and a restore (ADR-151). A backup holds it shared while it copies, a restore exclusive,
  and the prune tries it exclusive with no wait. The kernel lets it go when the process ends. The
  server makes it at its start, as its own user, with mode 0644, and no other process makes it.
  A lock holds an inode and not a name, so each open follows no link, no archive holds it, a
  backup writes no archive into the state root, and a restore keeps it in place. Delete it only
  with no server, backup or restore running.
- The lock is only as good as the filesystem's locking, so the state root belongs
  on local storage. A network filesystem can break both this and SQLite's own
  locking, and the databases here are not safe on one either.
- The file system of the state root must allow hard links. A lock file of the table above is made
  under a name of its own and linked to its name (ADR-176), and a make on a file system that
  refuses a hard link fails and says so, rather than make the file under its name with the mode of
  the umask.
- One SQLite database per concern, never one shared file: a corrupt or busy
  telemetry database must not be able to block a DHCP lease write.
- SQLite runs in WAL (write-ahead logging) mode, except `owner.sqlite`, which holds no data and uses a rollback
  journal. `leases.sqlite` and `auth.sqlite` use `synchronous=FULL` because losing the last write means a
  double-allocated IP address or a lost credential change. `control.sqlite` and `serials.sqlite` use `FULL` too, because
  a lost revision allocation or serial is a wrong answer. `record_times.sqlite` and `telemetry.sqlite` use
  `synchronous=NORMAL`, since a lost time or query log row is harmless and the next start mends or drops the times.
- What a delete leaves (ADR-328). `auth.sqlite` zeroes the cells that a delete drops and the
  pages that it frees (`secure_delete=ON`), and cuts its `-wal` after each delete of a verifier or
  a session. `control.sqlite`, `serials.sqlite` and `record_times.sqlite` zero the cells alone
  (`secure_delete=FAST`), and their freed pages keep their bytes. `telemetry.sqlite` follows
  ADR-324. In every store, the unused space inside pages still in use can keep copies until a
  rewrite of the file.
- Downloaded blocklist content and compiled sets are state, not config. A list file that a source
  names is configuration (ADR-337), because the list and the source that names it must commit,
  restore and replicate together (ADR-022). Config holds the source URLs and those list files. A
  list with millions of domains has no business in a file a human edits, so a list file has a
  bound of 16 MiB under `blocklists/` and 4 MiB elsewhere. A larger list stays a source with a
  URL.
- `auth.sqlite` holds the whole account: the name, the role, and what proves the
  identity (ADR-021). The name and the role used to be in a `users.toml` in the config
  root, and that split one object across two consistency boundaries. There is no
  account file now, and no account is hand-editable.
- It is marked secret and it is not a file of keys: what it holds is password
  verifiers and token hashes. A backup carries it either way, because a backup nobody
  can take is a backup nobody has. It is encrypted where the operator gives a passphrase
  (`03-config-store-and-api/14-backup-restore.md`). With a passphrase, a MAC over the
  manifest also stops a restore that would take a changed archive, and with it a planted
  `auth.sqlite` in the clear (ADR-375).
- A restore without the passphrase therefore leaves the accounts that are already on
  the machine. That is coherent rather than a mixture: an account is one object, so
  the machine keeps all of every account it had, and the archive's accounts stay in
  the archive. Before ADR-021 the same restore put the archive's names and roles
  beside the machine's credentials, which is how an old password reached a restored
  identity.
- The accounts in `auth.sqlite` are the cluster's and the file is this node's (ADR-023).
  One person has one name, one role and one password on every node. A node serves no
  management request until it holds them, and phase 14 says how they arrive.
- The sessions in the same database are this node's own. A session is a cookie one node
  issued, so a failover asks for the password again. They are in this database because
  removing an account has to take them in the same transaction (ADR-021), and a restore
  ends the ones an archive carried.
- A node in a cluster writes no `setup-token`, and redeems none, until it holds the
  cluster's accounts. A joining node holds none, so without that rule it writes a token.
  Whoever reads that token is an administrator the cluster never made. A node cut off
  from its cluster keeps refusing. The way into that node is `tadoru accounts`, which
  runs whether or not the server runs (ADR-026).
- `setup-token` exists only while nobody can log in. If `auth.sqlite` holds no credential, a start writes
  it at mode 0600. A start keeps a usable one from an
  earlier start, and takes it away once somebody can log in (ADR-008). It is a secret in a
  file rather than a line in the log, because a log is readable by anybody who can
  read logs. A start that finds the file readable by more than its owner replaces the
  token. Nothing can un-read a file that was open to everybody.
- `restore-unfinished` exists only while a restore is replacing files. A restore spans
  a directory and several databases, so it cannot be one atomic step, and a failure
  halfway leaves part of one installation beside part of another. A start refuses while
  this file is there, and running the same archive again finishes the job
  (`03-config-store-and-api/14-backup-restore.md`).
- The "if it goes" column is why two categories that used to share one tag are apart
  now. A cache snapshot costs nothing. A URL-backed blocklist needs another download, so its host
  must answer. A file-backed blocklist needs a local compile, with no network. Secondary zone data
  needs another transfer, so its primary must be reachable. The old tag said "safe to delete" about
  all of them, which was true of one (ADR-022).

## Runtime root

The runtime root holds the sockets and the PID file, and a reboot empties it. In memory mode it also
holds the telemetry store, in a directory of this state root alone (phase 11, ADR-340). Two state
roots can share one runtime root. So `<id>` is a random number of 128 bits that
`STATE_ROOT/telemetry.place` holds. A server opens and deletes only in the directory of its own id.
That id is bound to its state root by the device and inode of the state root (ADR-371), so a copy of
a state root takes an id of its own, and a state root whose identity changes in one boot, by a move
to another file system, a mount again or OverlayFS, starts its store in memory anew. The start runs
the store there only on a `tmpfs` with room, and on a runtime root that is not the state root.

| Path                                         | Holds                                                         | Same on every node | If it goes                                                         | Secret       |
| -------------------------------------------- | ------------------------------------------------------------- | ------------------ | ------------------------------------------------------------------ | ------------ |
| `telemetry-<id>/`                            | The directory of the telemetry store in memory mode. After a change to the disk it is the old copy: the server never deletes it, and reports it, until a person deletes it or a reboot takes it (ADR-363) | No                 | As for the files in it                                             | No, but 0700 |
| `telemetry-<id>/telemetry.sqlite`            | The query log and the statistics, as in the state root         | No                 | The log and the statistics go, and nothing else. A reboot takes them in any case | No, but 0600 |
| `telemetry-<id>/telemetry.sqlite-wal`, `-shm` and `-journal` | The side files of SQLite of that store        | No                 | As for the store. Delete them only with the store, with no server running | No, but 0600 |
| `telemetry-<id>/telemetry.reset`, and its `.new` for a moment | The marker of a reset: a migration at a start that did not fit the room, with its figures and `removed = false`. The start writes it before it removes the first file of the store, writes it again with `removed = true` after the last removal and before it makes the empty store, and removes it once the empty store is migrated, before the log is ready. A start that finds one beside the main file with `removed = false` finds the store whole: it removes the marker and measures the migration again, which keeps the rows where they fit now. Any other marker, a marker of version 1 and one that does not read among them, is a reset that the start finishes, with its reason (tasks 16e and 19c) | No | Delete it only with the store. A marker of version 1, or one that does not read, beside a store drops that store at the next start | No, but 0600 |
| `telemetry-<id>/telemetry.sqlite.rewrite` | None that a build writes: `tadoru rewrite` takes the query log only in the state root, and refuses it in memory mode (ADR-365). | No | Nothing: the store does not read it. Delete it with the server stopped | No, but 0600 |
| `telemetry-<id>/telemetry.sqlite.rewrite-aside-<device>-<inode>-<inode>-<digest>` | None that a build writes, for the same reason (ADR-365) | No | Nothing that the server reads. Keep the file with the rows that you need under the name of the store, with the server stopped | No, but 0600 |

After a change of `telemetry_storage`, the start opens the store at the new place first. The
server never deletes, renames or writes the files at the old place (ADR-363). It reports their
absolute directory, their names and their room until a person deletes them, or a reboot takes a
copy in memory. "A change of the place" in `11-console-parity/04-logs-and-stats.md` gives the
steps.

## Ownership and permissions

| Path                                  | Owner           | Mode                        |
| ------------------------------------- | --------------- | --------------------------- |
| `CONFIG_ROOT/bootstrap.toml`          | root            | 0644 (read-only to service) |
| `CONFIG_ROOT/` and other config files | service account | 0640, directory 0750        |
| `STATE_ROOT/`                         | service account | directory 0750              |
| Anything the tables mark secret       | service account | 0600, directory 0700        |
| `STATE_ROOT/telemetry.sqlite` and its journals | service account | 0600          |
| `STATE_ROOT/telemetry.place`          | service account | 0600                        |
| `STATE_ROOT/secrets/node/` and each secret | service account | 0600, directory 0700 |
| `STATE_ROOT/pki/self-signed/` and its files | service account | 0600, directory 0700 |
| `STATE_ROOT/logs/` and each log file  | service account | 0600, directory 0700        |
| `RUNTIME_ROOT/telemetry-<id>/` and the files of the store | service account | 0600, directory 0700 |
| The cache snapshot and its temporary file | service account | 0600                    |
| `STATE_ROOT/overwritten/` and each copy in it | service account | 0640, directory 0750 |
| `STATE_ROOT/pending-lists.toml`, its `.new` and each copy set aside | service account | 0640 |

The copies in `STATE_ROOT/overwritten/` are the text of edits that a command wrote over. They are
not secret, because a configuration holds no secret (ADR-012). They are in the state root so that a
stop, an upgrade and a reboot keep them. A reboot empties the runtime root. The packaged unit keeps
it from a stop to the next start (`RuntimeDirectoryPreserve=yes`, task 19f of
`11-console-parity/04-logs-and-stats.md`, ADR-340 point 6).
A copy is made through a hard link and two flushes of directories, so the filesystem of the state
root has to keep hard links and flush durably. A volatile overlay of a container does not.

The two rows before the copies are not secret, because neither holds a credential. Both hold the names the house
asked, and no member of the service's group needs to read them.

The service account needs write access to the config directory (API and CLI writes
land there) but not to `bootstrap.toml`.

No other process writes `zones/` of the state root, the journals and the files beside them, while
the server runs. The server does not guard against one (ADR-172). It finds a journal that differs
from what it wrote at the next whole read of it, by an update or a change of the configuration, and
then refuses the update or stops the zone. Other files of the state root keep their own rules:
`tadoru accounts` writes `auth.sqlite` beside a running server (ADR-026).

### Files outside both roots

The TLS certificate and its key (`08-encrypted-transports/01-dot.md`) can live outside both
roots, at the paths that `tls_certificate_file` and `tls_private_key_file` name. The operator
owns them, often through certbot, and the server only reads them (ADR-059).
A PKCS #12 file, which `tls_pkcs12_file` names, holds a certificate and its key in one file. It
takes the rules of the key file, and the server only reads it (ADR-343).

| Path                    | Owner             | Mode the server accepts            | Same on every node | In a backup | Secret |
| ----------------------- | ----------------- | ---------------------------------- | ------------------ | ----------- | ------ |
| `tls_certificate_file`  | root or service   | no group or other write bit        | No                 | No          | No     |
| `tls_private_key_file`  | root or service   | no other bit, no group write bit   | No                 | No          | Yes    |
| `tls_pkcs12_file`       | root or service   | no other bit, no group write bit   | No                 | No          | Yes    |

A restore on a new machine does not bring these files back. The operator puts them at the same
paths, or the revision that names them is refused.

## Write ownership

One writer per file, with one exception at the end of this section:

| Data               | Sole writer                                                               |
| ------------------ | ------------------------------------------------------------------------- |
| Config files       | the config manager (API, CLI, watcher, and cluster all funnel through it) |
| Zone journals      | the command applier of `config`, under its lock, with the format from `zone` (ADR-070). `tadoru zone journal cut` and `remake` write it with the server stopped, under the lock of the state root |
| `zones/<zone-id>/stub.zone` | the refresh task of the binary, through `config::learned_stubs`: a temporary file, `fsync`, a rename and a sync of the directory, each new directory and each delete synced too |
| `leases.sqlite`    | the DHCP engine                                                           |
| `telemetry.sqlite` | the telemetry writer task (batched). `tadoru rewrite` replaces it whole with the server stopped, under the lock of the state root (ADR-330), only where `telemetry.place` names the state root or is missing (ADR-365). In memory mode the same writers write it in `RUNTIME_ROOT/telemetry-<id>/`. After a change of place, nothing deletes the copy at the old place but a person, or a reboot for a copy in memory (ADR-363) |
| `telemetry.place`  | the start, the writer thread of the query log once a minute where it ends the record of an old copy (ADR-363), and `tadoru restore` with the server stopped where it installs a store. Each holds the lock of the state root (ADR-340) |
| `logs/`            | the thread `log-file` of the binary: it makes the directory, writes the file of the day and deletes the old files (ADR-339) |
| `cache/snapshot.bin` | the snapshot task of the binary, one job at a time                      |
| `trust-anchors.toml` | the binary: the start, then the anchor task                             |
| `pki/acme/`        | the ACME renewal task of the binary, one order at a time. `current` is written under the lock of the certificate slots of the listeners. `tadoru acme rotate-account-key` writes the account key with the server stopped, under the state root's lock. A backup takes no lock of it: it copies the tree in tries, and keeps one where each file is the one that its name named at the read and `current` names a certificate that the try holds whole. That holds against this writer alone, which never renames a directory of the tree |
| `pki/self-signed/` | the binary. A preflight writes the directory of a new generation. The commit of its revision renames `current` under the lock of the certificate slots of the listeners, as for ACME. The hourly check of the end and the first trusted clock make a new generation the same way. A start checks the end, removes the other directories, and makes a certificate where none serves (ADR-344). Each change of the tree holds the `flock` of `pki/self-signed/lock` exclusive, and a backup holds it shared while it copies the tree, so a change waits for a backup |
| `secrets/node/`    | the secret task of the binary, which the routes of a secret reach over a channel. `tadoru secret set` and `clear` write it with the server stopped, under the lock of the state root (ADR-343) |
| `auth.sqlite`      | the auth manager. `tadoru rewrite` replaces it whole with the server stopped, under the lock of the state root and with `auth.gate` and `auth.lock` exclusive (ADR-330) |
| `serials.sqlite`   | `config`, through the command applier and the generation path, as the one writer of the zones (ADR-194). `tadoru zone witness` and `tadoru restore` write it with the server stopped, under the lock of the state root. `tadoru rewrite` replaces it whole the same way, with every row (ADR-330) |
| `record_times.sqlite` | the command applier of `config`, under its lock, after each change of a zone commits and before the view is published (ADR-307). `tadoru restore` deletes it with the server stopped, under the lock of the state root, and `tadoru rewrite` replaces it whole the same way, with every row (ADR-330) |
| `control.sqlite`   | the command applier. `tadoru restore` replaces it whole with the server stopped, under the lock of the state root, where the archive carries it, and keeps it where the archive does not. Then it moves the era of record changes up through the store, right after the files are in place and before its mark clears (ADR-095). `tadoru rewrite` replaces it whole with the server stopped, under the lock of the state root, with every row (ADR-330) |

In a cluster the primary decides an account change, and each node's auth manager
applies the command that carries it (ADR-023). One writer per file still holds inside a
node: the node's own auth manager is the only thing that writes that node's
`auth.sqlite`.

The exception is `auth.sqlite` and two processes on one machine. `tadoru accounts` writes
it beside a running server, because an account change is a few statements and the database
orders them: every write takes the write lock for its whole transaction, and a writer waits
for another writer rather than failing (ADR-026). So this file has one writer at a time
rather than one writer. Every other file in this table has one writer. The state root's
lock keeps the configuration write path, a backup and a restore to themselves. A restore also
holds `auth.gate` and `auth.lock` exclusive, and every account command holds `auth.lock` shared, so
no account command opens `auth.sqlite` while a restore can replace it (ADR-176).

## Backup and restore

A backup is a manifest, not a recursive copy (review finding):

1. Briefly quiesce the config, zone journal, control, auth, and lease writers.
2. Copy the generation store and the pointer, plus the zone masters and journals.
3. Use SQLite's online backup API for `control`, `auth`, and `leases`.
4. Copy secrets (encrypted at rest in the archive).
5. Emit checksums and the revision number into a manifest.
6. With a passphrase, write a MAC over the bytes of the manifest, from a key that the passphrase
   makes, right after it (ADR-375).

An archive is the state root and nothing else: in memory mode it holds no query log (ADR-365). The config root is a checkout of the
generation (ADR-013), so a restore writes it from the generation it put back rather than
from a copy of somebody else's checkout. Carrying both let an unadopted hand edit ride
along and then be adopted (ADR-022, and `03-config-store-and-api/14-backup-restore.md`).

Excluded by default: cache snapshot, compiled blocklists, signed zone output,
secondary zone data, telemetry. Telemetry can be included on request.

`trust-anchors.toml` is never in an archive, and a restore leaves it alone (ADR-052). A copy
from before a revocation holds the revoked key as trusted.

Two of those are excluded on a promise that has to hold. A compiled blocklist comes back
from its source URL, or from its list file in the generation, and secondary zone data from its
primary. A restore onto a machine
whose primary is gone therefore restores a zone this server cannot answer for until the
primary is back. Phase 12 decides whether the archive carries the secondary data for
that reason, and this is the note that asks the question (ADR-022).

A restore with the passphrase checks the MAC before it unpacks anything. A restore without the
passphrase checks none, and says so (ADR-375). Restore unpacks into a staging directory, validates
everything against the manifest, then activates. Restoring onto a cluster node additionally requires a new cluster
epoch (fencing) so a restored stale node cannot act as primary.

The archive's accounts are stale authority for the same reason. A restored node joins
again and takes the cluster's authentication snapshot, so the accounts in the archive
do not travel back into the cluster (ADR-023).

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
