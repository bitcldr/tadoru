# The Configuration Command Line

## What

`ariadne config edit|apply|show|validate`: a way to change the configuration
from a shell that goes through the same write path as everything else. `edit`
opens your editor on a copy, validates what you save, and submits it as a
command.

## Why

Editing the file directly works, and the watcher will notice
(`05-file-watcher.md`). It has two costs that a subcommand removes.

The first is that a mistake is discovered after it is saved. The watcher refuses
the file and the server keeps running the old one, which is safe, but the person
who saved it has already moved on. `edit` validates before the change reaches
the server and puts you back in the editor with the message.

The second is that two editors on one file lose each other's work. Nothing in a
plain `vim /etc/ariadne/server.toml` says somebody else is editing it, or that
the API is about to write it. `edit` takes the config manager's lock for the
whole session, so the conflict is prevented rather than detected afterwards.

Neither cost is a reason to forbid the direct edit. Both are reasons to offer
something better for the people who want it.

## Spec

No RFC. ADR-014 asks for a conflict-free path for hand editing, and this is it.

### The four subcommands

| Command    | Does                                                                |
| ---------- | ------------------------------------------------------------------- |
| `edit`     | Open `$EDITOR` on a copy, validate on save, submit as a command      |
| `apply`    | Submit a file from a path or from standard input                     |
| `show`     | Print the running configuration, whole or one setting                |
| `validate` | Check a file and say what is wrong, changing nothing                 |

`validate` changes nothing and needs no lock, which makes it the one to use in a
pipeline before a deployment.

### `edit` in order

1. Take the config manager's lock. Refuse quickly when somebody else has it,
   naming who.
2. Copy the running file to a temporary file, with its comments.
3. Run `$EDITOR` on the copy and wait.
4. Unchanged? Say so and stop.
5. Validate. On failure, print the message and offer to reopen the editor.
6. Submit as a command with origin `Api`, carrying the revision from step 2.
7. Release the lock.

Step 6 uses `Api` rather than `Filesystem` because the change came through this
program with a user behind it, and the audit log says so. `Filesystem`
means "somebody edited the file behind our back", which is a different event.

Carrying the revision from step 2 is what makes the lock a belt as well as
braces: if the lock were somehow lost, the stale-revision check refuses the
command rather than overwriting.

### The lock is the config manager's, not a file of this program's own

The first version of this file described a lock file in the runtime directory.
Review caught that this is not the lock the API and the watcher take, so it
promises a conflict-free session it cannot deliver: two writers holding two
different locks are two writers.

So there is one lock, and it is the config manager's. With a server running, the
command line asks the server to hold it over the socket and to release it when
the session ends or the connection drops. Without a server, this process starts
a manager of its own and takes it directly.

Dropping the connection releases it. That is what makes a killed editor recover
without a stale lock to detect and break: the lock lives with the connection,
not in a file that outlives the process.

It still does not stop `vim`. Nothing can, and pretending otherwise would be the
mistake: the watcher exists precisely because a direct edit is allowed, and
`05-file-watcher.md` says what happens when one races a program's write.

### Failure leaves the editor's work somewhere

If the submission fails after the editor closed, the temporary file stays and
the message says where. Losing somebody's typing because the server was busy is
not acceptable, and "your edit is at /run/ariadne/edit-4823.toml" costs one
line.

## Design

Crate: the `ariadne` binary, with `clap`. The subcommands are thin: everything
they do is a call into `config`.

The command line talks to a **running** server through its Unix domain socket
(`09-http-api.md`) when there is one. Without a server, it opens the same
`ConfigManager` this process would have used, applies the command through
`submit`, and closes it.

What it never does is write a file. Review found that an offline path writing
directly would bypass the generation, the audit log and the revision allocation,
which is the sole-writer rule broken by the one program most likely to be
trusted with it. Offline means "run the manager here", not "skip the manager".

Two consequences worth stating. Running offline while a server is running is
refused, because two managers on one state root are two writers; the socket's
presence is how that is detected. And an offline change is in the audit log with
origin `Api`, the same as an online one, because it went through the same path.

That distinction matters for `show`: with a server running, the running
configuration is what the server has in memory, and reading the files would show
what is on disk, which is the same thing except in the seconds after an edit.

## Tasks

- [ ] `ariadne config` subcommand group under `clap`.
- [ ] `validate <file>`: parse, validate, print the message, change nothing.
- [ ] `show [setting]`: the running configuration, whole or one dotted path.
- [ ] `apply <file>` and `apply -`: submit as `ReplaceFile`.
- [ ] `edit <file>`: lock, copy, `$EDITOR`, validate, submit, release.
- [ ] Reopen the editor after a validation failure, keeping the text.
- [ ] Hold the config manager's lock over the socket, released when the
      connection drops.
- [ ] Offline: open a `ConfigManager` here and submit through it, never writing
      a file directly.
- [ ] Refuse to run offline while a server holds the state root.
- [ ] Keep the temporary file when a submission fails, and say where it is.
- [ ] Talk to a running server over the Unix socket; fall back to the files.
- [ ] `--json` on `show` and `validate`, for scripts.

## Testing

- **`validate` on a broken file** prints the file, the line and the setting, and
  exits non-zero.
- **`edit` with an editor that changes nothing** makes no revision.
- **`edit` with an editor that writes something invalid** reopens once, and
  leaves the file when the second attempt also fails.
- **Two `edit` sessions**: the second is refused, naming the first.
- **A killed editor releases the lock**, because the connection dropped, and the
  next session takes it without anything to clean up.
- **Offline goes through the manager.** Apply a change with no server running,
  and assert a new revision, an audit row, and the generation directory.
- **Offline is refused while a server is running**, naming the socket.
- **`show` against a running server** and against the files agree, when nothing
  is being written.
- **`apply -` from a pipe** works, which is the shape a deployment script uses.
- `$EDITOR` in tests is a small script, so the tests do not need a terminal.

## References

- ADR-014 (a conflict-free path for hand editing) in
  `00-project/02-decisions.md`.
- `04-command-write-path.md` - what these subcommands submit.
- `05-file-watcher.md` - what happens when somebody edits the file instead.
- `09-http-api.md` - the socket the command line talks to.
