# The command line

`ariadne` with no subcommand runs the server. Every subcommand reads or changes something
and then exits. Two of them work while the server runs, and the rest need it stopped,
because they take the state root's own lock.

```
ariadne [--data-dir DIR] [--config-dir DIR] [--state-dir DIR] [--runtime-dir DIR]
        [config|accounts|backup|restore] ...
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

| Command                    | With the server running                       |
| -------------------------- | --------------------------------------------- |
| `config validate`          | Works. It takes no lock and reads one file    |
| `config show`              | Works. It reads the running configuration     |
| `config apply`             | Refused. Use `PUT` or `PATCH` over the API    |
| `config edit`              | Refused. Use the API                          |
| `config rollback`          | Refused. Use `POST /api/revisions/{n}/rollback` |
| `accounts ...`             | Refused. Use the account routes                |
| `backup`, `restore`        | Refused                                       |

A refusal says so and names the way in: the state root belongs to one writer at a time, so
a command cannot change the same files as a running server.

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
| `validate <file>`             | A path                  | `--json`                   |
| `show [setting]`              | `<file>.<setting>`      | `--json`                   |
| `apply <file>`                | A path, or `-` for stdin | `--as-file NAME`          |
| `edit <file>`                 | A file name             |                            |
| `rollback <revision>`         | A revision number       |                            |

`validate` reads the name of the file to decide how to read it, so a copy has to keep the
name. `server.toml` works, and `server.toml.new` is refused with a message naming the files
this build checks. A refusal rather than a pass, because a pipeline reading "valid" from a
file nothing looked at is worse than no check at all.

`apply` from standard input needs `--as-file`, because there is no name to read.

`rollback` writes the old content as a new revision rather than moving a pointer
backwards. The history keeps going forwards, so it loses nothing about which revision ran
(ADR-019). It is also the way out of a damaged generation, which
[troubleshooting.md](troubleshooting.md) covers.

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

`accounts password` sets a password without the one being replaced, which is what makes it
the recovery path. Over the API, changing your own password takes the current one.

## `ariadne backup` and `ariadne restore`

[backup.md](backup.md) says what the archive holds and what a restore replaces.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
ariadne backup --data-dir ./data --output ariadne-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and delete, and write nothing.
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

`backup` without `--output` writes a name with the date in the current directory.

`restore` without `--yes` lists the files it replaces and the files it deletes, and writes
nothing. That is the preview, and reading it is the point of having one.
