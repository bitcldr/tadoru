# The Configuration Command Line

## What

`ariadne config edit|apply|show|validate|rollback`: a way to change the configuration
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

### The subcommands

| Command    | Does                                                            |
| ---------- | --------------------------------------------------------------- |
| `edit`     | Open `$EDITOR` on a copy, validate on save, submit as a command |
| `apply`    | Submit a file from a path or from standard input                |
| `show`     | Print the running configuration, whole or one setting           |
| `validate` | Check a file and say what is wrong, changing nothing            |
| `rollback` | Run an older revision's content again, as a new revision        |

`validate` changes nothing and needs no lock, which makes it the one to use in a
pipeline before a deployment. `rollback` is the recovery one: a start refuses a generation
that no longer matches its record, so the API is not there to roll back with
(`03-generations.md`).

### `ariadne accounts` is beside them, and not one of them

An account is not configuration (ADR-021). It has no file to validate, no generation
to show, and no revision to apply. `ariadne accounts list|add|role|password|remove`
writes to `auth.sqlite` through the same owner lock these four take. So it needs the
server stopped in the same way.

It exists for two moments. One is a first account on a machine where the API is not
reachable yet. The other is a server nobody can log into, where this is the way back
in. That used to be a hand edit of `users.toml`, and there is no such file now. The everyday way to change
an account is the API, which works while the server runs.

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

### One writer, and a claim that says who it is

The first version of this file described a lock file in the runtime directory.
Review caught that this is not the lock the API and the watcher take, so it
promises a conflict-free session it cannot deliver: two writers holding two
different locks are two writers.

So there is one writer of the state root at a time, and a claim says which
process it is. Without a server, this process claims the state root and runs a manager of
its own, which is what works today. With a server running, the plan is that the command
line asks the server to make the change over its socket, and the server's own lock orders
it against the watcher and the API. That half waits for `09-http-api.md`, and "What was
built" below says what a change refuses in the meantime.

The claim lives with the process, not in a file that outlives it. A killed editor
therefore leaves nothing to detect and break: the socket is unlinked when the
process ends, and a socket nobody answers on is a leftover rather than a
holder.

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

## What was built, and what waits for the API

Everything here works with the server stopped. Talking to a **running** server
needs its socket, which is `09-http-api.md`, so a change while the server runs is
refused with a message saying to stop it or to edit the file and let the watcher
pick the edit up. `show` and `validate` work either way, because neither writes.

The lock is not the config manager's mutex, which lives inside one process and
cannot be held across a socket. It is a lock on the state root: a SQLite write
transaction held open on `owner.sqlite` for as long as the owner runs. The
operating system releases it however the process ends, so a crash leaves nothing
to detect and nothing to clean up.

A Unix domain socket was tried first, and review took it apart. Looking for one
and then creating it is two steps with a race between two starts. A live one looks
dead once its accept queue fills, because nothing accepts. It needs the state root
to be on a filesystem that holds socket nodes, and a path short enough for
`sockaddr_un`. None of that is true of a lock SQLite already knows how to take.

The lock lives in the **state root** rather than the runtime directory, because
the state root is what it guards. `--data-dir` moves the state root and leaves the
runtime directory alone, so a lock in the runtime directory would make two servers
on two data directories look like one server twice.

Two things it does not do. It is only as good as the filesystem's locking, so the
state root belongs on local storage. And a process that can write the state root
can rename the file out from under the lock, which SQLite documents as a way to
corrupt a database; nothing inside this program can prevent that, and the
permissions on the state root are what keep it out of reach.

### What these commands do not promise

Three things, found by review and written down rather than papered over.

`validate` checks one file. The write path checks the **set**: the total size, the
number of files, how deep the tree is. So a file can pass here and be refused
there, and the message then names the set rather than the file.

`show` takes no lock and writes nothing: it reads the pointer and the generation
directory. It prints what the running generation says. Two settings need a restart to
take effect, the metrics endpoint and the worker count of an address that is
already served (`07-hot-reload.md`), so for those two the generation can say one
thing while the process is still doing another.

`apply` means "make this file the configuration", whatever is current. It does not
carry the revision it was written against, so a change that landed in between is
replaced. `edit` does carry it, because somebody was typing in the meantime and a
change that arrived during that is worth refusing. A script that wants the
stricter behaviour has `edit` with a non-interactive editor, or a revision check
of its own.

## Tasks

- [x] `ariadne config` subcommand group under `clap`. The root flags are global,
      so `--data-dir` reads the same before or after the subcommand.
- [x] `validate <file>`: parse, validate, print the message, change nothing. No
      state root, so it runs where the server is not installed.
- [x] `show [setting]`: the running configuration, whole or one dotted path, read
      from the active generation rather than from the config root.
- [x] `apply <file>` and `apply -`: submit as `ReplaceFile`. Text that matches
      what is running says so instead of spending a revision number.
- [x] `edit <file>`: claim, copy, `$EDITOR`, validate, submit, release.
- [x] Reopen the editor after a validation failure, keeping the text.
- [ ] Hold the config manager's lock over the socket, released when the
      connection drops (needs the API in `09-http-api.md`).
- [x] Offline: open a `ConfigManager` here and submit through it, never writing
      a file directly.
- [x] Refuse to run offline while a server holds the state root.
- [x] Keep the temporary file when a submission fails, and say where it is.
- [ ] Talk to a running server over the Unix socket (needs `09-http-api.md`).
- [x] `--json` on `show` and `validate`, for scripts.
- [x] `ariadne accounts list|add|role|password|remove`, under the same owner lock. A
      password comes from a file rather than from an argument, because an argument is
      in the process list and in the shell's history.
- [x] The command line refuses to demote or remove the last administrator who can
      log in, the same as the API. There is no file to repair that from.
- [x] `rollback <revision>`, which runs an older revision's content again as a new
      revision. This is the way out of a generation that no longer matches its record: a
      start refuses one of those (`03-generations.md`), so the API is not there to do it
      with. The content comes from the older generation, which is checked against its own
      record first. Found by review.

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
