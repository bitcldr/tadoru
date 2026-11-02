# The Configuration Command Line

Tracked in [#23](https://github.com/bitcldr/tadoru/issues/23).

## What

`tadoru config edit|apply|show|validate|rollback`: a way to change the configuration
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
plain `vim /etc/tadoru/server.toml` says somebody else is editing it, or that
the API is about to write it. `edit` answers that two ways, and which one depends on
whether a server is running. With none, it holds the config manager's lock for the whole
session, and a second session is refused. With a server running, it carries the revision
it started from. A change that arrived while somebody was typing is then refused, with the
revision that moved (ADR-025). Held or carried, the conflict is answered rather than
discovered afterwards.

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

### `tadoru accounts` is beside them, and not one of them

An account is not configuration (ADR-021). It has no file to validate, no generation
to show, and no revision to apply. `tadoru accounts list|add|role|password|remove`
writes to `auth.sqlite`, and it takes no lock of the state root: that lock is about generations,
which are files and one pointer, and a database orders its own writers. So these work
beside a running server, and the four `config` commands are the ones with two paths. Each
command holds `auth.lock` shared, behind `auth.gate`, and refuses while a restore holds them or
after a restore that stopped half-way, because a restore can replace `auth.sqlite` (ADR-176).

It exists for two moments. One is a first account on a machine where the API is not
reachable yet. The other is a server nobody can log into, where this is the way back
in. That used to be a hand edit of `users.toml`, and there is no such file now. The everyday way to change
an account is the API, which works while the server runs.

### `edit` in order, with no server running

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
not acceptable, and "your edit is at /run/tadoru/edit-4823.toml" costs one
line.

## Design

Crate: the `tadoru` binary, with `clap`. The subcommands are thin: everything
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

## What was built

Everything here works with the server stopped, and `apply`, `edit` and `rollback` also
work with one running: they send the change over the socket, and the kernel's peer
credential is what proves them (ADR-025). The paragraph below is what the first version
did, before that path existed. A change while the server ran was
refused with a message saying to stop it or to edit the file and let the watcher
pick the edit up. `show` and `validate` work either way, because neither writes. With a server
running, `validate` sends `server.toml` and `node.toml` to its dry run, and reads a file alone
where no server answers (`10-web-console/03-settings-forms.md`, "A dry run").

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

`validate` of a file read alone checks one file. The write path checks the **set**: the total
size, the number of files, how deep the tree is. So a file can pass here and be refused
there, and the message then names the set rather than the file. The dry run of a running server
checks the set for `server.toml` and `node.toml`, except the bind of a listener.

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

## Two paths, and how one is chosen

The state root belongs to one process. So there are two ways to make a change here, and
which one runs depends on whether a server is answering on the socket.

Offline, this command opens a `ConfigManager` of its own, takes the lock, and submits.
That is the original path, and it runs on a stopped server. It is also the only way to
reach a generation that a start refused.

Online, the change goes to the server. `apply` sends `PUT` with the file's text and no
`If-Match`. `edit` reads the text with `Accept: text/plain` and opens `$EDITOR` on a copy
beside the runtime directory. It then sends the same `PUT`, with the revision it started
from. `rollback` posts to the rollback route, with one random idempotency key of its run,
and sends it again with that key where the answer is lost or is a 503 or a 500, so a run
makes one rollback at most (ADR-319). `apply` and `edit` send no idempotency key, because
the server derives the identifier from the change and the revision that is running, which
is the rule that keeps a change back to an older value a change of its own (ADR-025). A change that the server refused is judged again when it is sent again (ADR-200), so an
`apply` after the cause of a refusal is gone lands. Sending no key is also what asks the server for "unless it is already
running", so an `apply` of unchanged text says so instead of spending a revision
(`04-command-write-path.md`).

The choice is made once, before anything is read or written, by connecting to the socket.
Three answers and three meanings. A connection means a server is there, and the change
goes to it. `ENOENT` or `ECONNREFUSED` means nobody is there, and this command does the
work itself. Anything else, `EACCES` included, means a server this cannot reach, and the
command refuses: falling back there would take a lock somebody holds.

What proves the command to the server is the kernel, not a secret. The uid on the other
end of the socket arrives with the connection, and the server accepts two of them: its
own, and root. That uid can already do all of this offline, so this grants nothing new. It
also keeps the workflow free of a token somebody has to make first. ADR-025 has the whole
argument, including what it refuses and the two limits it carries.

## Tasks

- [x] `tadoru config` subcommand group under `clap`. The root flags are global,
      so `--data-dir` reads the same before or after the subcommand.
- [x] `validate <file>`: parse, validate, print the message, change nothing. No
      state root, so it runs where the server is not installed. The argument is a path or
      a config file's name, and a bare name that is not in the current directory is read
      from the config root. `validate server.toml` outside that root used to fail while
      `edit server.toml` worked, which is a difference nobody could see a reason for.
      Found by the maintainer.
- [x] `show [setting]`: the running configuration, whole or one dotted path, read
      from the active generation rather than from the config root.
- [x] `apply <file>` and `apply -`: submit as `ReplaceFile`. Text that matches
      what is running says so instead of spending a revision number.
- [x] `edit <file>`: claim, copy, `$EDITOR`, validate, submit, release.
- [x] Reopen the editor after a validation failure, keeping the text.
- Dropped: hold the config manager's lock over the socket, released when the
      connection drops. A lock held for the length of an editor session stops every
      other writer, the watcher included, for as long as the editor stays open.
      `If-Match` gives `edit` the same protection and holds nothing (ADR-025).
- [x] Offline: open a `ConfigManager` here and submit through it, never writing
      a file directly.
- [x] Refuse to run offline while a server holds the state root.
- [x] Keep the temporary file when a submission fails, and say where it is.
- [x] Talk to a running server over the Unix socket. `apply`, `edit` and `rollback`
      ask the socket first and do the work themselves when nobody answers there. The
      kernel's peer credential is what proves the command, and the uid goes in the audit
      row (ADR-025).
- [x] `--json` on `show` and `validate`, for scripts.
- [x] `tadoru accounts list|add|role|password|remove`, with no lock of the state root. ADR-176
      later added `auth.lock`, shared, against a restore. The state
      root's lock is about configuration generations, which are files and a pointer that
      only one writer can flip. An account is a few statements in `auth.sqlite`, and
      SQLite orders those: each write takes the database's write lock for its whole
      transaction and waits its turn. So these commands work beside a running server, and
      the last-administrator guard holds because its read and its write are one
      transaction. A password comes from a file rather than from an argument, because an
      argument is in the process list and in the shell's history.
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
- **Two `edit` sessions with no server running**: the second is refused, naming the
  first.
- **A killed editor releases the lock**, because the process ended, and the next session
  takes it without anything to clean up.
- **`edit` against a running server, with a change landing in between**: refused with the
  revision that moved, and the typing is kept at a named path.
- **`apply` against a running server**: the change becomes a revision, and the same text
  again says so rather than making a second one.
- **The same commands with no server**: they take the lock and do the work themselves,
  which is what `tadoru/tests/online_config.rs` asserts alongside the other two.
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
