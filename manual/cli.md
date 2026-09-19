# The command line

`ariadne` with no subcommand runs the server. Every subcommand reads or changes something
and then exits. Almost all of them work whether or not a server is running. A `config`
command that changes something goes through the server's socket where a server answers, and
takes the state root's lock where none does. The `accounts` commands let the database order
the writers, and a backup copies a live state root. `config validate` and `config show` ask
nothing and read on their own. Two need the server stopped: `restore`, because it replaces
the files the server is reading, and `blocklist import`, because nothing serves
`blocking.toml` over the socket yet.

```
ariadne [--data-dir DIR] [--config-dir DIR] [--state-dir DIR] [--runtime-dir DIR]
        [config|accounts|blocklist|backup|restore] ...
```

## The flags every command takes

| Flag                | Sets                                                    |
| ------------------- | ------------------------------------------------------- |
| `--data-dir DIR`    | Both storage roots: `DIR/config` and `DIR/state`         |
| `--config-dir DIR`  | The config root, holding the text you edit               |
| `--state-dir DIR`   | The state root, holding what the server manages          |
| `--runtime-dir DIR` | Where the API socket goes                                |

They are global, so they read the same before or after a subcommand.
`ariadne config show --data-dir ./data` means what `ariadne --data-dir ./data config show`
means. [install.md](install.md) says what each root holds and what the defaults are.

`--version` prints the version. `--help` prints this, and `ariadne <command> --help` prints
one command's own.

## Which commands need the server stopped

| Command             | With the server running                              |
| ------------------- | ---------------------------------------------------- |
| `config validate`   | Works. It takes no lock and reads one file           |
| `config show`       | Works. It reads the running configuration            |
| `config apply`      | Works. The change goes to the server over its socket |
| `config edit`       | Works. The same way, and it sends the revision back  |
| `config rollback`   | Works. The same way                                  |
| `accounts ...`      | Works. All five, reads and writes alike              |
| `blocklist export`  | Works. It reads a file and takes no lock             |
| `blocklist import`  | Refused. Nothing serves `blocking.toml` over the socket yet |
| `blocklist status`  | Works. It reads what the server is serving            |
| `blocklist refresh` | Works. The server makes the pass                     |
| `blocklist accept`  | Works. The same way                                  |
| `backup`            | Works. With the lock where it is free, and live where it is not |
| `restore`           | Refused. It replaces what the server is reading       |

Two commands need the server stopped. `restore` replaces the files the server is reading,
so it takes the state root's lock. `blocklist import` writes a configuration file, and the
socket serves `server.toml` and `node.toml` and no others yet, so it takes the lock as well.

A `config` command asks the socket first. A configuration change writes files and flips
one pointer, and only one writer at a time can do that. A server that answers does the
work, and nobody there means the command does it itself under the lock. A socket it cannot
reach is refused rather than worked around.

An `accounts` command takes no lock at all. An account is a few statements in a database,
and the database is what orders them, so the command and the server can both write. The
last-administrator rule still holds, because the check and the change are one
transaction.

What proves the command to a running server is the kernel. The uid on the other end of the
socket arrives with the connection, and a server accepts its own uid and root. There is no
token to make and no password to type, and the audit trail records the uid that asked, as
`uid:998`. Another user in the server's own group reaches the socket and gets nothing from this
path. They log in like any other client.

A refusal from `restore` says so and names the way in, which is to stop the server.

## `ariadne config`

```bash
# Check a file and change nothing. No lock, so this works any time.
ariadne config validate ./data/config/server.toml
ariadne config validate ./data/config/server.toml --json

# Print the running configuration, or one setting of it. No lock either.
ariadne config show
ariadne config show server.max_retries --json

# Submit a file as a change, from a path or from standard input.
ariadne config apply ./server.toml
cat server.toml | ariadne config apply - --as-file server.toml

# Open a file in $EDITOR, check what you save, and submit it.
ariadne config edit server.toml

# Run an older revision's configuration again, as a new revision.
ariadne config rollback 4
```

| Command                       | Argument                | Options                    |
| ----------------------------- | ----------------------- | -------------------------- |
| `validate <file>`             | A path or a name        | `--json`                   |
| `show [setting]`              | `<file>.<setting>`      | `--json`                   |
| `apply <file>`                | A path, or `-` for stdin | `--as-file NAME`          |
| `edit <file>`                 | A file name             |                            |
| `rollback <revision>`         | A revision number       |                            |

`validate` takes a path or a config file's name. A bare name that is not in the current
directory is the file of that name in the config root. So
`ariadne config validate server.toml` means what `ariadne config edit server.toml` means.
The answer names the file it read, so there is no doubt about which one was checked.

The name decides how a file is read, so a copy has to keep it. `server.toml` works, and
`server.toml.new` is refused with a message naming the files this build checks. A refusal
rather than a pass, because a pipeline reading "valid" from a file nothing looked at is
worse than no check at all.

`apply` from standard input needs `--as-file`, because there is no name to read.

`rollback` writes the old content as a new revision rather than moving a pointer
backwards. The history keeps going forwards, so it loses nothing about which revision ran.
It is also the way out of a damaged generation, which
[troubleshooting.md](troubleshooting.md) covers.

It reaches the ten revisions before the one running now. Their content stays on disk, and
each change deletes what is older than that. The history is longer than the content, because
the audit row for a change outlives its files. `GET /api/revisions` lists the history, and
a rollback to a revision whose content is gone is refused with the name of the missing
directory.

`apply` means "make this file the configuration", whatever is current, so a change that
landed since you read the file is replaced. `edit` is the stricter one: it sends the
revision it started from, and a change that arrived while you were typing is refused with
the revision that moved. Your typing is kept, and the message says where.

Nothing here writes a configuration file by itself. Every change goes through the same
write path the API uses, which is what keeps one writer, one audit log and one sequence of
revisions.

## `ariadne accounts`

An account is not configuration, so these are commands rather than settings in a file.
[accounts.md](accounts.md) has the roles and the rules about names and passwords.

```bash
# Who has an account, and what they may do.
ariadne accounts list

# Make one. The password comes from a file, not an argument.
ariadne accounts add alice --role admin --password-file ./passphrase
ariadne accounts add bob --role viewer --display "Bob Smith"

# Change a role, set a password, remove an account.
ariadne accounts role alice operator
ariadne accounts password alice --password-file ./passphrase
ariadne accounts remove alice
```

| Command                    | Argument   | Options                                             |
| -------------------------- | ---------- | --------------------------------------------------- |
| `list`                     |            |                                                     |
| `add <name>`               | A name     | `--role ROLE`, `--password-file PATH`, `--display S` |
| `role <name> <role>`       | Both       |                                                     |
| `password <name>`          | A name     | `--password-file PATH`                              |
| `remove <name>`            | A name     |                                                     |

A password comes from a file rather than an argument, because an argument is in the process
list and in the shell's history. `add` without one makes an account that cannot log in
until somebody sets a password.

All five work while the server runs. The API does the same over HTTP, for a browser or a
script that has a token.

`accounts password` sets a password without the one being replaced, which is what makes it
the recovery path. Over the API, changing your own password takes the current one.

## `ariadne blocklist`

Your own allowed and blocked names, as a plain file of names.
[blocking.md](blocking.md) says what those names do and how a published list fits beside
them.

```bash
# Read a file of names into your own entries, as one change. The server must be stopped.
ariadne blocklist import allow ./allowlist.txt
ariadne blocklist import block ./blocklist.txt

# Read a blocker regex list into your pattern rules.
ariadne blocklist import regex ./regex.list

# Read from a pipe instead of a file.
grep -v '^#' ./old-allow-list.txt | ariadne blocklist import allow -

# Write your entries out, one name per line, sorted.
ariadne blocklist export allow > allowlist.txt
ariadne blocklist export block > blocklist.txt
```

| Command                  | Arguments                    | Options |
| ------------------------ | ---------------------------- | ------- |
| `import <which> <file>`  | `allow`, `block` or `regex`, and a path or `-` | |
| `export <which>`         | `allow` or `block`           |         |
| `blocklist status`       | A list id, or none for all of them | |
| `blocklist refresh`      | A list id                    |         |
| `blocklist accept`       | A list id                    | `--checksum HEX` |

The other three are about the published lists rather than your own entries:

```bash
# What every list is doing: what it serves, when it was read, and why a body was refused.
ariadne blocklist status
ariadne blocklist status hagezi-pro

# Read one list now, whatever its interval says.
ariadne blocklist refresh hagezi-pro

# Serve the body the continuity gate refused, named by the checksum status shows.
ariadne blocklist accept hagezi-pro --checksum 8f14e45fceea167a5a36dedd4bea2543474d7b1a5bfe6d3f6b2f1a3d7ba7f9c1
```

All three work while the server runs: they ask it over its socket, the same way
`ariadne config apply` does, and they need no token on the machine itself. With the server
stopped they take the state root's lock and do the work themselves, which for `status` means
reading what the server wrote last, and for the other two means fetching the list here and
now.

`status` prints a block per list: where it reads from, what it is serving, when the body
arrived, what the last pass did, how often it is read, and the problem where there is one. A
refused body is printed with the command that accepts it, so you can copy the line.

`refresh` does not change when the list is next read on its own. It is an extra read, not a
new schedule. One pass runs at a time, so a refresh asked for while the server is reading its
lists is refused and says so.

`accept` passes the continuity gate and nothing else. [blocking.md](blocking.md) says which
gate refuses what, and which setting changes it. The checksum is required: it names one body
rather than "whatever arrives next", so this cannot become a habit that turns the gate off. If
the list refused a different body while you were reading, the answer says which one it holds
now.

An import adds. It never takes a name away, so running the same file twice changes nothing
the second time and says so. To remove a name, edit `blocking.toml`.

An import is all or nothing. One line that is not a name refuses the whole file, and the
message names the line and says what is wrong with it. Half an allow list is worse than
none, because you would believe the file landed.

Three shapes of line are read: a bare name, `*.name`, and a hosts line whose address is
`0.0.0.0`, `127.0.0.1` or `::1`. A hosts line naming several names imports all of them. A
comment and a blank line are skipped. A hosts line to any other address is skipped, because
that is somebody's real mapping and not a rule. An Adblock Plus rule such as
`||ads.example.com^` is refused, because this build does not read that syntax yet.

Each list holds 10,000 entries, and one file of names holds 4 mebibytes. An import that would
pass either says so and writes nothing.

`import regex` reads a blocker regex list into your pattern rules instead. Each line becomes
one rule: the pattern, then the `;querytype=`, `;reply=` and `;invert` modifiers. A blank line
and a `#` comment are skipped. One revision carries 200 pattern rules.

`;reply=NXDOMAIN` and `;reply=NODATA` become that rule's answer. `;reply=IP` answers the
address `block_v4` or `block_v6` holds, and the import refuses the file where `blocking.toml`
names neither. A negated query type such as `;querytype=!A` is refused, because no rule here
says "every type except this one". Any other `;reply=` value is refused, and so is any other
modifier. A refusal names the line, and nothing is imported.

A query type this build does not name by word is refused as well. Write the number form, such
as `;querytype=TYPE65` for HTTPS. A common blocker's `;querytype=OTHER` has no form here, because it is
a class of query rather than a type.

An import adds a rule the file does not hold yet. The pattern, the action, the query types, the
groups, `invert` and the answer together decide whether two rules are one rule. So a rule you
wrote for one group stays, and the imported rule covers every group beside it.

An import needs `blocking.toml` in the config root to be what the configuration holds. They
differ after an edit nobody applied, and the refusal names the revision and says to run
`ariadne config apply blocking.toml` first. Applying your edit and then importing is two
changes, and both are in the audit trail.

An export writes your entries and nothing from a published source. The names in a source
belong to that source, and a copy of two million of them is somebody else's list with the
provenance stripped off. A note beside an entry is written as a `#` comment above the name,
so you keep it and read it. It goes nowhere on the way back in, because a comment is a
comment.

`export` reads the file in the config root, so it works while the server runs.

## `ariadne blocking`

Turn blocking off for a while, or on again, on a server that is running.
[blocking.md](blocking.md) says what the switch is and why an untimed disable is safe.

```bash
# Off for ten minutes, then on again with no further command.
ariadne blocking disable 10m

# Off until you say otherwise.
ariadne blocking disable

# On again now.
ariadne blocking enable

# Whether it is on, and how much longer it is off if it is not.
ariadne blocking status
```

| Command             | Arguments                              | Options |
| -------------------- | --------------------------------------- | ------- |
| `blocking disable`  | A duration, or none for until an `enable` |         |
| `blocking enable`   |                                          |         |
| `blocking status`   |                                          |         |

A duration is a number and a unit: `10m` for minutes, `2h` for hours, `600s` for seconds. A
timed disable longer than a day is refused, with the bound in the message.

None of these three has an offline form. The switch lives in the memory of a running server
and nothing else. A server that is not running has no switch for a command to reach.

## `ariadne backup` and `ariadne restore`

[backup.md](backup.md) says what the archive holds and what a restore replaces.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
ariadne backup --data-dir ./data --output ariadne-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and delete, and replace nothing.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase

# Do it.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase --yes
```

| Command             | Argument    | Options                                                      |
| ------------------- | ----------- | ------------------------------------------------------------ |
| `backup`            |             | `--output PATH`, `--include-telemetry`, `--passphrase-file PATH` |
| `restore <archive>` | An archive  | `--passphrase-file PATH`, `--yes`                            |

`backup` without `--output` writes a name with the date in the current directory. It works with the
server running and says so in its output. Such an archive carries the revisions it
checked, rather than every one on disk. [backup.md](backup.md) has the difference.

`restore` without `--yes` lists the files it replaces and the files it deletes, and
replaces nothing. That is the preview, and reading it is the point of having one. It does
make the three roots and take the state root's lock before it prints, so a preview against
a path that does not exist creates it.
