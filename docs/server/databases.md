# The databases

The server keeps its state in one SQLite file in the [state root](glossary.md#state-root), and the query log in a tree
of files beside it. This page names each file, says what it is for, and lists the tables in it: what one row holds,
why the table exists, and how long a row stays. Read it to know what a backup carries, what a delete costs, and where
a piece of data lives.

You never write these files by hand. Every change goes through a command of the server or of the `tadoru` tool.
[Backup and restore](backup.md) says how the files travel, and [The query log](query-log.md) says what the log holds.

The query log keeps its rows out of the state file, so a busy or damaged log cannot stop a part of it. A failed query
log does not stop DNS.

The state file, `state.sqlite`, is the file that takes the other stores in as parts. A part is a set of tables with
one owner and one schema version. It holds five parts: `auth`, the accounts, `control`, the
[ledger](glossary.md#ledger), `record_times`, the times of records, `serials`, the
[serial witness](glossary.md#serial-witness), and `query_log`, the small state of the query log.

## The files

`state.sqlite` uses WAL ([write-ahead logging](https://www.sqlite.org/wal.html)), so a reader does not block the writer. It has the
side files `-wal` and `-shm` while the server runs, and mode 0600. It has a table
`schema_parts`, with the version of each part. A build refuses a file with a newer schema than its own. A part
of `state.sqlite` that the server can make again, `record_times` or `query_log`, comes back empty instead.

`synchronous` says how much a power cut can lose. `FULL` flushes on every commit, so a committed write survives.
`NORMAL` leaves the flush to the operating system, so a power cut can lose the last rows. On macOS, the flush of
`FULL` also empties the cache of the disk (`PRAGMA fullfsync`), and so does each checkpoint of either setting, which
moves the log into the file. On a volume that refuses this call, SQLite makes a plain flush and gives no error, so
use a local APFS or HFS+ volume.

| File                  | What it is for                                              | `tadoru backup`                 | `tadoru restore`                     | Secret | Journal and sync | Delete zeroes                  |
| --------------------- | ----------------------------------------------------------- | ------------------------------- | ------------------------------------ | ------ | ---------------- | ------------------------------ |
| `state.sqlite`        | The state file. Its part `auth`: the accounts, the API tokens and the sessions. Its part `control`: the history of changes and the audit of the serial witness. Its part `record_times`: when each record of a zone last changed on this node. Its part `serials`: the serial witness of the zones of this node. Its part `query_log`: the id of the store of the query log, the end of its reserved ids, and the records of its redactions | The parts `auth`, `control` and `serials`, as `parts/auth.sqlite`, `parts/control.sqlite` and `parts/serials.sqlite`, and the part `query_log` as `parts/query_log.sqlite` where the archive carries the tree of the query log and the part reads | Puts the parts `auth` and `control` of the copy in place, merges the copy of the part `serials` into the part of the node, and empties the part `record_times`. The part `query_log` comes from the side of the tree of the query log: from the archive where the restore places the tree of the archive, empty where that archive carries no part, and the part of the node where the restore keeps the tree of the node | Yes | WAL, `FULL` for `auth`, `FULL` for `control`, `FULL` for `serials`, `FULL` for `query_log`, `NORMAL` for `record_times` | Cells and the pages it frees   |
| `telemetry/`          | The query log and its hourly statistics: the segments of the rows under `log/`, the month files of the counts under `rollups/`, and the job of a redaction that waits. No SQLite file holds them | With `--include-telemetry`, the segments, the month files and the job of a redaction | Puts the tree of the archive in place of the tree here. It does so only where the restored configuration keeps the query log on the disk | No | No journal. The writer appends whole frames and syncs them at each flush | No delete inside a file. A redaction writes each file again with the value cleared, and retention deletes whole segments |

With `telemetry_storage = "memory"`, the same tree is `telemetry-<id>/` in the
[runtime root](glossary.md#runtime-root), and no archive holds it.

A secret file holds what proves a person. The part `auth` of `state.sqlite` keeps a verifier for each password: an
argon2id hash with its own salt. It keeps a SHA-256 hash of each token and of each session cookie. The forgery token of a
session is in the file in plain text, so the file is secret. The backup encrypts its copy of the part when you give it a
passphrase. The tree `telemetry/` is
not secret, but it can hold names and client addresses. [The query log](query-log.md) says how to limit that.

What a delete leaves differs by file. `state.sqlite` zeroes the pages that a delete frees. The server also tries to
cut its `-wal` after each delete of a verifier or a session. A reader or a failure can block the cut. Older copies then stay in the `-wal`, and the server
retries at its start and every minute. In `state.sqlite`, the unused space
inside a page that stays in use can keep a copy of old bytes until the file is rewritten. The query log deletes
nothing inside a file. A redaction writes each file that holds a cleared value again, as a new file. Then it renames
the new file over the old one ([The query log](query-log.md) says how). Retention deletes whole segments.
`tadoru rewrite`, with the server stopped, writes `state.sqlite` again, with every row and none of
those copies ([The command line](cli.md#tadoru-rewrite) says how). The file then has a new inode,
and its next open puts it back in WAL mode. No command rewrites `telemetry.sqlite` of an older
build: its old bytes stay until you delete the file.

### Side files

These names can appear next to a file. The server and `tadoru rewrite` make them.

| Name                  | What it is                                                                                           |
| --------------------- | ---------------------------------------------------------------------------------------------------- |
| `<file>-wal`, `-shm`  | The write-ahead log and its index. They are part of the database. Never delete them by hand: a `-wal` can hold committed writes that the main file lacks. SQLite removes both at a clean close. |
| `<file>.damaged`      | A file that a start found damaged and moved aside, kept for a person. A second one is `<file>.damaged.2`. The server never reads it. |
| `<file>.new`          | The new file that a start makes after a loss, before it renames it into place. A start deletes one it finds. |
| `<file>.rewrite`      | The copy of a file that `tadoru rewrite` writes and checks before it takes the name of the file, with its `-journal` for a moment. A copy of `state.sqlite` is secret. The next rewrite and the next start delete one that a rewrite left. They leave the copies of `telemetry.sqlite` that an older build left. |
| `<file>.rewrite-aside-...` | For a moment while `tadoru rewrite` puts its copy in place: the copy, or the file it replaced. The next rewrite and the next start delete it, or put it back where another program wrote that file. Where they cannot prove which file holds the rows, both stay, a rewrite refuses the store, and the server does not start until you keep one. |
| `state.sqlite.new`    | The new state file that a start makes, on a first start or for a salvage, before it puts it in place. A start deletes one that no publication names. |
| `state.sqlite.aside`  | The marker of a publication: a new state file takes the place of the old one while it stands. A start after a crash reads it to finish the publication, so leave it. While it stands, nothing opens the state file. |
| `state.sqlite.aside.new` | The marker before it takes its name. A start deletes it. |

A damaged part `record_times` or part `query_log` of `state.sqlite` comes back empty: a start makes a new state file,
and moves the damaged one and its side files aside as `state.sqlite.damaged`, with the part `auth` copied whole into
the new file.
A damaged part `serials` comes back the same way, in a new state file with the mark of a lost history. A damaged
part `control` or part `auth` stops the start with a message, because those two cannot be rebuilt. So does a
`state.sqlite` with no part `control`, a `state.sqlite` of another program, or one whose shared pages, such as its
schema, do not read. So does a part that a later build wrote, except `record_times` and `query_log`. The start then
changes nothing,
and a restore is the way back.

A start that finds no `state.sqlite` makes one. Where the state root shows no earlier start, this is a first start.
The state root shows an earlier start where it holds a side file of `state.sqlite`, a `generations/current`, or the
`control.sqlite` or `serials.sqlite` of an older build. Then the file is lost: the new file holds the mark
`witness_since` in its part `control` and the mark of a lost history in its part `serials`, and every zone of the
operator stops until `tadoru zone witness accept` or `raise` names it.

## The lock of the state root

The lock of the state root is `owner.lock`, an empty file and no database. The process that owns
the state root holds an exclusive `flock` of it while it runs. A second server, or a command that
needs the state root alone, finds the lock taken and says so at once. The operating system lets the
lock go at the end of the process, a crash included, so nothing needs to be cleaned up. Only a start
of the server and `tadoru restore` make the file, with mode 0644. [The command line](cli.md#the-lock-of-the-state-root)
says more.

If you delete it with every process stopped, nothing is lost. The next start makes it again.

A build before this one used `owner.sqlite`, a SQLite file, as the lock. This build refuses a state
root that holds it. Stop each process of the older build, and delete `owner.sqlite` with every
process stopped.

## `state.sqlite`

The state file. It holds five parts. The part `auth` holds the accounts, the part `control` the ledger, the part
`record_times` the time at which each record of a zone of the operator last changed on this node, the part
`serials` the serial witness, and the part `query_log` the small state of the query log. The times
belong to this node and are derived, so a backup does not carry them and a restore empties the part.

A start opens the file first, before any other store and before the server answers: it finishes a publication that
a crash cut short, makes the file on a first start, checks the part, and makes it again empty where it is damaged.
The check reads each table of the part once, and every row. The server writes the part after each change of the
records of a zone commits, before the new view is published. A change writes the rows of the records that it
changed, and the point of the zone moves with it. The point is the place at which the times of the zone are true. A
start keeps the times of a zone only where it can prove them. The point must be the zone that it serves, or only
other parts of the configuration changed since. No cut, remake or rollback can stand between. The start removes
every other time. It begins no removal later than five seconds after the first. A removal that began goes on to its
end, and it can wait up to five more seconds for another writer of the file. The next start judges again what is
left. While the server runs, a write of the times that fails leaves the zone with no times until the next start.
The log has a line for each such zone
([Troubleshooting](troubleshooting.md#change-times-of-records-that-are-not-known)). DNS answers do not change.

The part `record_times` is at schema version 2. The first start of this build after an older build removes the time
of every record once. An older build sometimes kept a time that was wrong. The log shows the usual `migrating` and
`migrated` lines for the part, and no line names the times. After it, `modified_at` is absent until the record
changes again. The records, the DNS answers, the refresh times and the history stay. The step is one transaction,
and for each million times it needs about 100 MB of free space for a short time. If the step runs out of disk
space, the start stops with `migration to version 2 failed`, and the server answers no DNS. Nothing is lost. Free
the space and start the server again ([Troubleshooting](troubleshooting.md#a-database-that-does-not-upgrade)). Do
not run an older build on this state root afterwards. It reads version 2 as damage and makes a new state file with the part
empty. It keeps the old file as `state.sqlite.damaged`, which holds the accounts, so keep that file secret.

A state file whose last page is there only in part counts as damage of the part that holds the cut. A start makes only
the serial witness, the times and the part `query_log` again, as for a damaged page. A file that lost whole pages is no
such case: SQLite reads it as malformed, and the start refuses it. An error of the disk, such as a read that fails, is
no damage: the start stops with it, sets no file aside and makes no part again.

A damaged part `record_times`, or one that a newer build wrote, has the effect of a loss of the times: every record
shows no time until it changes again. A start makes a new file with the part empty as `state.sqlite.new`, and puts it in place
through the marker `state.sqlite.aside`. The damaged file goes to `state.sqlite.damaged`, a second one to
`state.sqlite.damaged.2`, and on. The server never reads them. The part `auth` is copied whole into the new file, and
the part `control` too. A part `auth` or `control` that does not copy whole stops the start with a message and
changes nothing.

Never delete `state.sqlite` by hand. It holds the accounts, the ledger and the serial witness too, and its loss is
not the loss of the times alone. A lost witness stops every zone of the operator.

The part `auth` holds the accounts: who can log in, what each can do, and what proves it. It holds the only secrets,
in the form of salted verifiers. The accounts are the same on every node of a cluster, and the part is the node's own.
The sessions stay on the node that issued them.

The time of the last use of a token or a session is about right, not exact. The server keeps it in memory and writes
the changed ones once an hour and at a stop, so a request costs no write. After a crash, or a power loss, the stored
time can be an hour too old. At most 10,000 tokens and sessions wait for one write. Past that number, one that does
not wait yet keeps its older time until a write made room. A write that fails keeps the times for the next one, and
the log has a warning. No route shows the time yet.

A backup copies the part into `parts/auth.sqlite` of the archive, in the clear without a passphrase and encrypted with
one. A restore puts the accounts of the archive in place of those of the node and ends the sessions that the archive
carried. A restore without the passphrase leaves the accounts of the node. A delete of an account, a verifier or a
session zeroes the bytes it frees, and the server cuts the `-wal` after it.

An account can be off. Nobody logs in to it, its sessions are gone, and its API tokens rest until it is on again.
`tadoru accounts disable` turns an account off, and `tadoru accounts enable` turns it on again, as
[Turn an account off](accounts.md#turn-an-account-off) says. A `PATCH` of the account with
`disabled` does the same. `tadoru accounts totp-off` deletes the rows of an account in `second_factors` and
`recovery_codes`, and with `--all` those of every account. A setup token that repairs an administrator also turns that
account on and deletes these rows of it. If a restore puts the accounts of an archive in place, each account is on or off as the archive has it. So one that was on in the archive is on again, also if somebody
turned it off after the backup.

Four tables hold what a login at a provider outside of this server leaves: `sign_in_state`, `outside_identities`,
`group_map` and `outside_members`. Nothing in this build writes a row in them, and a row gives nobody a right. A backup
carries them. A restore keeps the rows and empties the column `mark` of `sign_in_state`, also where it keeps the
accounts of this server. A salvage and `tadoru rewrite` change nothing in them. A restore refuses an archive that breaks
a bound of these tables. Examples are more than 256 lines of `group_map` for one issuer, and an account in more than 64
groups by hand and from outside together.

This build moves the part `auth` to version 10 at its first start, or at a restore before that. An older build refuses the
file after that. If you want to go back, make a backup with the older build before you change to this one. To go back,
restore that backup with the older build into an empty state root.

The part `serials` is the serial witness. For each zone apex it records the first and the last serial that this node
served. A zone that goes back to a lower serial makes a secondary refuse its updates. The witness stops that. Only a
start or a restore makes the part. A command of `tadoru zone witness` reads and writes it, and refuses where no start
made it.

A backup copies the part into `parts/serials.sqlite` of the archive, in a second read of the file after the
generations, so the copy holds a row at or past each serial that a carried revision serves. A restore merges that
copy into the part of this node and never replaces the part. If the witness is lost, the history is lost. Every zone
of the operator stops until `tadoru zone witness accept` or `raise` names it, with the server stopped. You state the
largest EXPIRE that a secondary can hold with `--max-expire`. Until that deadline passes, IXFR (incremental zone
transfer, [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995)) sends whole zones.

The part also has the tables for DNSSEC signing. This build makes them and carries them through a backup, a restore
and a salvage. Nothing in this build signs a zone, so they stay empty. An archive carries them in the same copy, and
[The serial witness](backup.md#the-serial-witness) says what a restore does with them.

The tables for signing came with version 8 of the part. Version 9 adds the tables `signing_parent` and
`signing_servers`, and columns to three of the older tables. Versions 10 to 13 change the tables for signing again,
and version 14 adds the table `signing_lists`. The first start of this build brings the part to version 14 and changes
no row of another table. A build that knows only an older version of the part then refuses that state file. The way
back to that build is an archive that it made, restored into an empty state root.

A damaged part `serials` has the effect of a lost one. A start makes a new state file with the part made again with
the mark of a lost history, and moves the damaged file aside as `state.sqlite.damaged`. The accounts are copied
whole, and the times of records come back empty. Every zone then stops until you name it with `accept` or `raise`. A
part that a later build wrote stops the start with a message and changes nothing.

A build before this one kept the witness in a file of its own, `serials.sqlite`. This build does not read that file,
and each start logs a warning while it stands. A start that finds that file and no `state.sqlite` reads the state
root as one that lost its file, so it makes the part with the mark of a lost history, and every zone stops until
`accept` or `raise`. Delete `serials.sqlite` once the zones serve again.

The part `query_log` is the small state of the query log: the id of its store, the end of the ids that it reserved,
and the record of each redaction. The query log opens the part only after a start made it, and never makes it. A
start makes the part in a state file of an earlier build, which holds the four other parts, with no salvage. A
damaged part, or one that a later build wrote, comes back empty in a new state file, as the part `record_times`
does. The query log then marks its store as made again after a loss, and its ids go on above the newest id of its
files. A part made again has no record of the redactions before it.

A build before this one kept this part in a file of its own, `telemetry/state.sqlite`, in the folder of the query
log. This build does not read that file, and each start logs a warning while it stands. Delete it once the server
runs.

| Table            | What one row stores                                                                                    | Why it exists                                                                           | How long a row stays                                                              |
| ---------------- | ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `schema_parts`   | One part: its name and the number of the last step that made its schema                                | Tells a start which steps of each part still must run                                   | Forever                                                                           |
| `points`         | One zone: its id, the version and revision of its records, two digests, and the journal and sequence that the rows match | Tells a start whether the rows match the zone as it is now, or must be mended or dropped | Until the zone is removed. The rows of `times` go with it                          |
| `times`          | One record: the zone id, a digest of the identity of the record, its lifetime, its off flag and the time of its last change, about 100 bytes with its key | Shows when a record last changed                                                        | Goes with its zone. A record with no row has no known time                         |
| `accounts`        | One account: an id that never changes, a unique name, a role, a display name, a password verifier, the times it was made and changed, since when it is off, and a mark of 16 random bytes that is new at each change of its password or its role, each time that it goes off or on, and when its second factor comes on or is taken away | The whole account in one place, so a rename or a delete cannot leave a credential behind  | Until an administrator deletes the account                                                        |
| `tokens`          | One token: the verifier of the token, its kind (`setup` or `api`), a label, the account it acts as, and the times it was made, expires and was used up, and the time of its last use. The column `made_by` is empty, because nothing writes it yet | Lets a script or a first start prove itself without a password. The token itself is never stored | An API token stays until it is revoked, its account gets a new password, or its account is deleted. A setup token expires and is used once |
| `sessions`        | One login in a browser: an id, the verifier of its cookie, the account, a forgery token, the times it was made, expires and was last used, and the address and the `User-Agent` of its login. The columns `through`, `identity` and `confirmed_at` are empty, because nothing writes them yet | Keeps a browser logged in, and holds the value that stops another site from acting in the name of the account | Until it expires or ends. An account has at most 64. The server prunes expired rows. An account delete removes its sessions |
| `account_changes` | One change to an account, a group of accounts or a right: the time, who made it, how they came in, the public id of their session or token, their address, the action, the id and the name of the account or the group at that time, a short detail with no secret, and for a new role or a new display name the one before | The history of who changed which account, so a delete does not erase who did it         | Forever. Nothing deletes from it, and a deleted account or group leaves its rows                  |
| `session_acts` | One login, one logout, or one session that somebody ended in another way, such as with a new password, or one alarm about guessed passwords (`login-guessed`, at most one in an hour for an account) or about wrong codes of a second factor (`codes-guessed`, one until the next good code): the time, the id of the account, the public id of the session, who did it, how they came in, the public id of their session or token, and their address. A session that ran out has no row, and neither has a failed login | The history of who logged in, from where and when. The row and its act are one write, so a login whose row cannot be written does not start | `audit.keep_days`. Each clean-up, every ten minutes, also takes the oldest rows of one account past 1,000 |
| `account_groups`  | One group of accounts: an id that never changes, a unique name, a role, and the times it was made and changed | Gives one role and one set of rights to many accounts. No command makes a group yet     | Until an administrator deletes the group, at most 256                                             |
| `group_members`   | One account in one group                                                                               | Says which accounts have what the group gives                                            | Goes with the account or with the group. An account is in at most 64 groups                       |
| `section_rights`  | One right on a part of the server, such as the cache: the account or the group that has it, the part and the level | Lets an account do more than its role allows                                             | Until the right is taken away. Goes with the account or with the group                            |
| `zone_rights`     | One right on one zone: the account or the group that has it, the name of the zone and the level        | Lets an account read, change or delete one zone, as the level says, and no other                                          | Until the right is taken away, also after the zone goes. Goes with the account or with the group. At most 1,000 for an account or a group |
| `second_factors`  | The second factor of one account: the account, 16 random bytes that name the seed, the seed that the phone of the person shares, sealed with a key that is in a file of its own, when the first code confirmed it, the newest time step whose code was used, and when it was made | Keeps what a code of the phone is checked against. A copy of this file alone does not give the seed | Goes with the account, at most one for each |
| `recovery_codes`  | One recovery code of one account: the account, the SHA-256 of the code and when it was used | Lets a person whose phone is lost log in once with each code. The code itself is never stored | Goes with the account, at most 10 for each |
| `sign_in_state` | One row: a mark of 16 random bytes, the SHA-256 of the settings of the provider, the times of the file of the client secret, the issuer, and the days that a login counts. Nothing writes it yet | Ties a login at a provider to the settings that it began with | One row, forever. A restore empties the mark |
| `outside_identities` | One person of one provider: a random id, whether the provider speaks OpenID Connect or LDAP, its issuer, the id of the person there, the account here, the time of the last login, and the number of the newest answer of the provider. Nothing writes it yet | Says which account a person of a provider is here | Goes with the account |
| `group_map` | One line of the map: the issuer, a group there, and the group of accounts here that it gives. Nothing writes it yet | Lets a group of a provider give a group of this server | Goes with the group of accounts. At most 256 for one issuer |
| `outside_members` | One line of the map that gave one person a group at the last login. Nothing writes it yet | Keeps a group from a provider apart from one that somebody gave by hand | Goes with the person or with the line. An account is in at most 64 groups, by hand and from outside together |
| `witness`        | One apex: the first and the last serial served, a digest of its records, the largest EXPIRE served, when it was served, and whether it is fenced | Stops a zone from serving a serial that goes backwards                                             | Stays after its zone goes, up to 100,000 rows. A `reset` of an apex with no zone deletes the row. A `reset` of an apex with a zone rewrites it in place                                          |
| `store` | One row: when the part was made, a random id of it, whether a loss of history was found, the id of the last restore, when the facts about signing were lost, the number of the last write of a wait, and the last number that a goal or a statement about a change of keys took | Tells this part from one made again after a loss, and tells a decision of before a restore from one of after it | One row, forever |
| `applied`        | One audited command: its id, the id of the store, a fingerprint, and how it settled                        | Lets a start settle a command that a crash cut between this part and the part `control`           | A settled row stays 30 days. An open row stays until it settles. At most 100,000 rows                       |
| `quarantine`     | One apex after a new history: the time before which IXFR sends no differences, the EXPIRE it counts, and the old serials | Stops IXFR from sending differences that a secondary could mix with the old history                | A row stays while a witness row stands at its apex. After a `reset` deletes the witness row, it stays until its deadline passes. At most 100,000 rows |
| `uncovered`      | One apex whose old serials no quarantine row covers                                                        | Marks that the zone must serve past every old serial before IXFR sends differences                 | Stays until an `accept`, `raise` or `reset` of the apex removes it                                                              |
| `rekey_pending`  | One apex whose copy of a secondary is in a rekey that its batch has not written                            | Makes a start after a crash in the rekey hold that copy with no TSIG key, so the next signed copy is a rekey again | Until the batch of that rekey writes the witness row, in the same transaction |
| `served_signed` | One apex that this node, or an archive that it restored, served signed, since when, and, when the first wait for the DS record ended, the digest of the key and the time. The serial and the time of the first version with the key file of the zone. The digest of the active zone signing key, and since when it is the active one. The digest of the key file with which this node started to replace the zone signing key, while the zone has that file | Stops a start from serving the zone unsigned while the parent still asks for signatures | Until the signing of the zone ends. At most 100,000 rows |
| `signing_holds`  | One apex that is held after a restore or a loss: whose key file it has, the restore, and since when | Makes the zone answer SERVFAIL until a person or a proof ends the hold | Until the hold ends. At most 100,000 rows |
| `signing_waits` | One wait of a change of keys: what it waits for, how long it must be, how much of it is proved, what it is for, and the number of its last write | Makes a wait count only time that the server proved, also after a restart | Until its step ends, or until a restore. At most 400,000 rows |
| `signing_parent` | One apex of a signed zone: the largest TTL of a DS record that its parent served, whether a DS record came whose TTL nobody could read, and the wait that runs while the list of name servers of the parent is not whole | Makes the server wait long enough for a resolver that keeps an old DS record | Until the signing of the zone ends. At most 100,000 rows |
| `signing_servers` | One address and port that a parent named for a signed zone, with the wait since the parent last named it | Keeps a name server that a parent named, so the server does not forget it too early | Until its wait ends after the parent no longer names it, or until the signing of the zone ends. At most 64 addresses for one zone and 100,000 rows |
| `signing_rollovers` | One apex whose key is being replaced: whether the replacement finishes or is canceled, the number of that goal, and since when | Tells the server where the replacement goes, also after a restart | Until the zone gets another key file, its signing ends, or a restore runs. One for each signed zone, at most 100,000 rows |
| `signing_facts` | One statement of a person about one step of a replacement of a key: that the server at an address is current, or that the parent names one key alone, and whether that also covers the name servers that the parent names. The key file, the serial and the goal of that step, the number of the statement and its time | Lets a person speak for a server that the server cannot ask | Until the zone gets another key file, its signing ends, or a restore runs. A new goal and a statement about a later step also delete it. At most 65 statements for one zone and 100,000 rows |
| `signing_lists` | One apex whose servers a person stated, for a zone that no parent zone names: each address with its port, the number of the statement, its time, and whether a later look found that the list is wrong | Lets a person name the servers of a zone where the server cannot ask a parent for them | Until the signing of the zone ends or a restore runs. Another list takes its place. At most 64 addresses for one zone, and 100,000 rows |
| `signing_decisions` | One decision about signed zones: the id of its command, its kind, the revision, how it ended, and for one that a restore ended, whether its change was made | Lets a start finish what a crash cut | Until the ledger or the audit row holds its result. At most 1,000 rows |
| `signing_targets` | One zone of a decision: the row of `witness` before and after it, what the zone needs, the end of its journal, whether it is done, why a key file stayed, whether it starts or ends a replacement of a key, and the digest of the key that no longer waits for its first DS record | Tells a start which zones of a decision still wait | Goes with its decision. At most 100,000 rows |
| `query_log_store` | One row: the random id of the store of the query log, when the part was made, and whether it was made again after a loss | Tells the store of the query log from one made again                                               | One row, forever                                                                                                                |
| `query_log_ids`  | One row: the end of the ids of the query log that a commit reserved                                        | No id of a row of the query log comes twice, also after a crash                                    | One row, forever                                                                                                                |
| `query_log_redactions` | One redaction: its job and request, the time, the column (`name` or `client`), how many rows changed, who asked, and the files that it deleted | Records that somebody cleared data from the query log                                              | The newest 10,000                                                                                                               |

### The part `control`, the ledger

This part is the [ledger](glossary.md#ledger) of the server. It records every command that changed something, in the order it ran, with the
configuration [revision](glossary.md#revision) it made. It also holds the marks that let a start tell a journal that was lost from one that was
never made. Dynamic updates, ACME (Automatic Certificate Management Environment, [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)) and the serial witness write to it too.

A backup copies the part into `parts/control.sqlite` of the archive, from the same read of the file as the part
`auth`, so the accounts and the ledger of an archive are of one point. A restore puts the ledger of the archive in
place of the part of the node, and an archive that carries no ledger keeps the part of the node. Only a start makes
the part, with a new state file. A damaged part stops the start, and a restore is the way back. A lost audit row of
the serial witness settles its entry in the part `serials` as `unknown`.

A build before this one kept the ledger in a file of its own, `control.sqlite`. This build does not read that file,
and each start logs a warning while it stands. A start over a `state.sqlite` of that build, which holds no part
`control`, stops with a message and changes nothing. An archive of that build names `control.sqlite`, and this build
restores none of it.

A change of the signing keys of a zone that the server makes for itself has the origin `signing`, with the id of the
zone. No request can set that origin, and the row stays. Version 32 of the part brings it. A build that knows only an
older version refuses the state file, so no older build reads such a row. Version 33 makes room for what a person says
of a rollover of a key that the parent zone names. Version 34 changes no table. From it on, such a row can also say
that a person stated the servers of a zone. This build writes no such row yet.

Each choice and each statement about a rollover is a row of `signing_overrides`, and no clean-up takes it. So an
account can add 200 of them for one zone in 24 hours. The refusal of the next one is a 409 `signing-refused`, and its
text gives the time from which one more is possible. The limit never stops a choice of `cancel` while another goal, or
no goal, is chosen. A command on the host of the server, through the socket, has no limit.

| Table                    | What one row stores                                                                                   | Why it exists                                                                                       | How long a row stays                                                                              |
| ------------------------ | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `commands`               | One command: its id, its origin, who sent it, how they came in (a session, a token, the socket, the command line or the server itself), the public id of the session or token, the address of the client, a summary, its state, a problem text, the generation it made, the times it was received and finished, and for a change of the signing keys of a zone what it did and at which apex | The audit of every change, and the record that a start reads to settle a command that a crash cut short | A command that made a revision stays, but after `audit.keep_days` it loses who made it, their address, its summary, its problem text and its values, and `cleared_at` says when. A command that a server part made keeps its summary and its problem text. A finished command of a dynamic update, ACME, aging, a serial witness move or an expiry sweep that made none goes 7 days or more after it ends. A record change through the API (origin `api`, no revision) is eligible after 90 days from its receipt, or when more than 200,000 stand, oldest first. It stays while a journal still needs it, while it is `received`, or while a `record_changes` row names it. An `unchanged` change goes with its `record_changes` row, after 24 hours |
| `acts` | One act that changes no setting and no account, such as a flush of the cache: the time, the act, its object, a short detail with no secret, who did it, how they came in, the public id of their session or token, their address, and how it ended. `started` says that the server was about to do it and that the end is not known, for example after a crash | The audit of the acts that are no command. Its row comes before the act, and an act whose row cannot be written does not run and answers 503 `audit-unavailable`. The switch of blocking alone runs without its row, so a full disk never stops a person who repairs the DNS | `audit.keep_days`. Each clean-up, every ten minutes, also takes the oldest rows of one act past 20,000. A row at `started` goes by its age alone |
| `audit_clock` | One row: when a clean-up of the audit last looked at the clock, and how many seconds the server ran since with no jump of it | A wrong clock must not make each entry old at once, so nothing goes before a day of a steady clock | One row, forever |
| `command_values` | The values before and after of one change that applied, as JSON: each setting that differs, the entries of a list that came and went, and for a file of records or a list file the count of its lines that came and went. Only values that are safe to keep are in it: a free text, such as a note, a path of a file, a regular expression, the name of a key and each setting of transfers over TLS say that they changed and no more. Of a URL, the scheme, the host and the port stay. At most 64 KiB for a change, and a file whose values pass that says so | The server keeps the files of the last 10 revisions, and these values stay after them. A change that failed keeps none. Where they cannot be written, the change still applies, and the log has a warning | `audit.keep_days`, and while their revision is kept |
| `journal_places`         | The journal and the sequence number where a command wrote its transaction                            | Lets a start find out which command wrote which frame of a zone journal                             | Goes with its command                                                                             |
| `journal_highest`        | The highest sequence number of one journal                                                           | A new write never takes a number that an old, pruned command used                                   | Forever                                                                                           |
| `journal_first_revision` | The revision that was served when a journal was made                                                  | Marks which journals carry history of the parent revision                                           | Forever                                                                                           |
| `journals`               | One journal id with its zone, the base and checksum of its header, whether it is a remake, and whether its file is in place | Lets a start tell a lost journal from one that was never made                                       | Forever                                                                                           |
| `journal_links`          | A link from one journal to the journal that it replaces                                              | Keeps the chain of remade and cut journals                                                          | Forever                                                                                           |
| `command_zones`          | The zones that one command touched                                                                    | Lets the audit ask which commands touched a zone, for a command that makes no revision              | Goes with its command                                                                             |
| `acme_records`           | The ACME record of one command: add or remove, the zone, the owner, the value and whether it is held | Makes sure a challenge record is removed, and not left behind, after a crash                         | An add stays until the removal of it settles. The row goes with its command                       |
| `record_changes`         | The stored answer of one change of records through the API, by the key of its caller, with the answer the route sent, at most 16 KiB | Lets a repeat of the same request get the first answer and never apply twice                        | 24 hours after it settles. A pending row stays until it settles. A row of an earlier era goes at the next prune after a restore. A settled row whose command stayed `received` waits for the next start |
| `record_change_era`      | One row: the number of the current era of record changes                                              | A restore moves the era, so a key from before the restore cannot match a row of another history     | One row, forever                                                                                  |
| `record_audit`           | One row: the count of commands of record changes                                                      | Triggers keep the count in step with the commands whose id starts with `records:`. They stop anyone from adding or deleting the row, so the audit prune has the count | One row, forever                                                                                  |
| `witness_commands`       | The audit row of one `accept`, `raise` or `reset` of the serial witness                               | Records who changed the witness, because an operator runs those commands by hand                    | Forever. Nothing prunes it                                                                         |
| `witness_command_rows`   | One apex of one witness command: its serial range before and after, and the EXPIRE and the quarantine it states | Holds the whole intent of the command, so a crash between the two files settles correctly           | Goes with its command row, so forever                                                              |
| `witness_since`          | One row: the time of the first start that made the serial witness                                     | A mark with no part `serials` beside it means a lost witness                                       | One row, forever                                                                                  |
| `freeze_statements`      | One `tadoru zone journal settle-freeze` statement: the zone, the journal and its sequence, whether the journal read whole or was gone, `not-frozen` or `frozen-at` with a serial, the actor and the time | Records what an operator said about the freeze of a zone, so a start can trust it                  | Forever, but the actor goes after `audit.keep_days`. The prune of the ledger keeps its command                                                 |
| `signing_overrides`      | One time that a person ended the hold of a zone, or its signing, with no proof of the parent zone, or said that the DS records of an ended signing are gone: the command, the apex, what was asked, who asked, how they came in (a session, a token, the socket or the command line), the public id of the session or token, the address of the client, what the person saw, and how it ended. A row that an older build wrote has only who asked | Records who took that decision, and on what they decided                                            | Forever, but who asked, how they came in, their session or token and their address go `audit.keep_days` after its end |
| `signing_cleared`        | One end of the signing of a zone that one `resume` clears, by the ids of their two rows in `signing_overrides` | Says which ended signing a person looked at, so a newer one is asked about again. No time decides it | Forever                                                                                            |

## The query log of an older build

The file `telemetry.sqlite` held the query log and the hourly counts of an older build. This build keeps the query
log in the tree `telemetry/`, and no command reads, writes, copies or deletes `telemetry.sqlite`, its side files or
the copies that a rewrite of it left: no start, no backup, no restore and no rewrite. With `--include-telemetry`, a
backup carries the tree and says that it leaves the file out. A restore holds back the file of an archive of an older
build, and the file in the state root stays. The file stays until you delete it, and nothing depends on it. The
tables below are those of the older build, for a read with `sqlite3`.

| Table              | What one row stores                                                                                         | Why it exists                                                                            | How long a row stays                                                                                           |
| ------------------ | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `schema_version`   | The number of one step that made the schema                                                                 | Tells a start which steps still must run                                                 | Forever                                                                                                        |
| `queries`          | One answered question: the time, the client, the name, the type, the code, the count of answers, how long it took, where the answer came from, the block result, and the path of a recursive answer | The query log that `GET /api/queries` reads                                              | `retention_days`, 30 by default, and until the file is under `retention_mib`, oldest first                      |
| `drops`            | One gap: the first and last time, and the count of rows lost                                                | Lets an answer say that a range is incomplete, because the queue was full                | `retention_days`, and the size bound removes it only after all rows of `queries` are gone                       |
| `redactions`       | One redaction: the time, the column (`name` or `client`), how many rows changed, and who asked              | Records that somebody cleared data, because that changed state and not configuration     | Forever                                                                                                        |
| `stats_hourly`     | One hour: the counts of questions, blocked, cached and failed, the median, 95th and 99th percentile of the time to answer, the counts by transport and by source, how many answers took each of 42 bands of time, and how its rows were kept: every question as a row, one question in N with its N, more than one N, or counts alone. An hour of transfers alone, which holds no N and no count, stores -2 and reads as every question a row. The mark is empty for an hour folded before version 22 of the file. Such an hour reads as every question a row where `stats_sampled` does not hold it, and as mixed where it does, because the file no longer says its N | The statistics that a dashboard reads without scanning the log                           | `stats_retention_days`, 1826 by default, counted from the hour                                                 |
| `stats_clients`    | The busiest clients of one hour, with one row `other` for the rest                                          | The list of top clients                                                                  | `stats_retention_days`, and sooner by the size bound: the lists of the oldest hours go first. A purge of `client` drops it |
| `stats_domains`    | The busiest names of one hour, with one row `other` for the rest                                            | The list of top names                                                                    | As `stats_clients`. A purge of `name` drops it                                                                 |
| `stats_blocked`    | The 1000 names with the most blocked questions of one hour, and one row `other`                              | The list of top blocked names                                                            | As `stats_domains`                                                                                             |
| `stats_qtypes`     | The 32 most frequent record types of one hour, and one row for the rest                                     | The split of questions by type                                                           | `stats_retention_days`                                                                                         |
| `stats_rcodes`     | The 16 most frequent response codes of one hour, and one row for the rest                                   | The split of answers by code                                                             | `stats_retention_days`                                                                                         |
| `stats_kept`       | The device and transport counts of one hour as they stood when a redaction of `client` cleared its rows     | A rebuild of the hour after the redaction does not lower the counts                      | `stats_retention_days`                                                                                         |
| `stats_watermark`  | One row: how far the folding of the log into hourly counts has reached                                      | A restart resumes the folding and does not rebuild it                                    | One row, forever                                                                                               |
| `stats_lists_pages`| One row: the count of pages that the three top lists take                                                   | Lets the size bound know the share of the lists without reading their pages              | One row, forever                                                                                               |
| `queries_counted`  | The count of one value of one facet of one hour, for the questions that a sampled log keeps no row of       | The statistics count every question when the log keeps one row in N                      | As long as the rows of its hour                                                                                |
| `counted_watermark` | One row: how far the folding has read `queries_counted`                                                     | A restart folds only the counts that came after it                                       | One row, forever                                                                                               |
| `sample_runs`      | The first row of each run of rows kept as one question in N, and its N                                      | The top lists weigh each kept row by the questions it stands for                         | Until a newer run covers the oldest row that stays                                                             |
| `stats_sampled`    | One hour that a sampled log kept one question in N of: a question was not kept as a row, or a row stands for more than one question | A top list of that hour is never called exact                                            | `stats_retention_days`                                                                                         |
