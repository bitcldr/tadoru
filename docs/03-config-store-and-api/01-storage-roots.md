# Storage Roots

Tracked in [#18](https://github.com/bitcldr/ariadne/issues/18).

## What

Decide where every file lives before anything writes one. Two roots: a config
root holding text a person edits, and a state root holding data the machine
manages. One startup file, `bootstrap.toml`, says where they are. On a first
boot the server writes a commented default for every config file it expects, so
somebody reading the directory can see what there is to set.

## Why

Every later feature in this phase writes something, and each one would otherwise
invent its own answer to "where does this go". Two of them would disagree, and
the disagreement would surface as a file nobody can find or a permission nobody
set.

The split between the two roots is what makes the rest of the rules statable.
"Do not hand-edit the state root" is a sentence an operator can follow. "Do not
hand-edit some of these files" is not.

A server that cannot boot without configuration is a server that cannot be
fixed when its configuration is wrong. So the goal is zero-config: no files at
all is a valid installation, and the server says what it decided rather than
refusing to start.

## Spec

There is no RFC here. The rules come from `00-project/05-storage-layout.md`,
which this file implements, and from the failure modes its review found.

### The roots

| Root        | Native Linux       | Docker         | Holds                                  |
| ----------- | ------------------ | -------------- | -------------------------------------- |
| Config root | `/etc/ariadne`     | `/data/config` | Human intent. Text files you can edit. |
| State root  | `/var/lib/ariadne` | `/data/state`  | Machine-managed data.                  |
| Runtime     | `/run/ariadne`     | `/run/ariadne` | Unix domain sockets, the PID file.     |

`--data-dir=/data` sets both roots underneath one directory, which is what the
Docker image uses: one volume, two subdirectories. Development on macOS defaults
to `./data/config` and `./data/state` in the working directory, because a
developer running the binary from a checkout does not need root to try it.

### The order things are decided in

Later beats earlier, and every step is visible in the log at startup:

1. The compiled-in defaults for the platform.
2. `bootstrap.toml`, if it is there.
3. `--data-dir`, which sets both roots.
4. `--config-dir` and `--state-dir`, which set one each.

A command-line flag beating a file is the rule that lets somebody start a broken
installation from a shell without editing anything.

### A file cannot move the directory it lives in

`bootstrap.toml` sets the state root and the runtime directory. It does not set
the config root, and a `config_dir` key in it is a parse error rather than a
setting that works.

The plan let it set all three, and a review found what that means. The file
lives in the config root. A file at `/etc/ariadne/bootstrap.toml` saying
`config_dir = "/opt/ariadne"` still controls startup from `/etc`, while the
resolved config root at `/opt` holds no bootstrap file at all. Somebody
debugging then edits the file in the root the log named and nothing changes.

Only a flag moves the config root, because a flag is read before anything is
looked for. That keeps the search one step long and leaves one file in charge.

### `bootstrap.toml` is the smallest file

It answers only "where is everything, and how do I start". Nothing that a
running server changes belongs in it, because it is the file that has to work
when the rest does not: root-owned, read-only to the service account, and read
once at startup.

That ownership is the point. The service account writes every other config
file, since the API and the command-line interface land there. It must not write
this one, so a compromised API cannot move the state root and it cannot make the
next boot read a different file.

### Permissions

| Path                                  | Owner           | Mode                        |
| ------------------------------------- | --------------- | --------------------------- |
| `CONFIG_ROOT/bootstrap.toml`          | root            | 0644 (read-only to service) |
| `CONFIG_ROOT/` and other config files | service account | 0640, directory 0750        |
| `STATE_ROOT/`                         | service account | directory 0750              |
| Anything holding a secret             | service account | 0600, directory 0700        |

A file that already exists keeps the mode it has, except when that mode is wider
than the table allows. Narrowing is safe and widening is not, so the server
narrows and logs it, and never widens.

### First boot writes defaults; a damaged file is never replaced

Every config file can be absent. On the first boot the server writes each one
with its defaults, and the next section says what "with its defaults" has to
mean, because it is the difference between a file worth opening and a file worth
deleting.

An **existing** file that will not parse is a different thing entirely.
Replacing it with defaults would destroy what somebody wrote, and the loss would
look like the server working. So a damaged file fails loudly: the server keeps
serving on whatever it already had, says which file and which line, and writes
nothing.

That distinction is the whole rule, and it is easy to get wrong by treating
"will not parse" and "is not there" as the same case.

### A default file is the reference documentation

The model is `kitty.conf`: every setting appears, commented out, at its default,
with prose above it saying what it does and what values it takes. Somebody who
opens the file learns the whole of what there is to set without going anywhere
else, and somebody who greps for lines that are not comments sees exactly what
they changed.

Four rules make that work, and they are conventions rather than preferences, so
they are worth stating exactly:

- **Prose is `#:`, settings are `#`.** Two kinds of comment, told apart by one
  character. A tool that strips the documentation to show only the settings
  needs that distinction, and so does a person reading a long file.
- **Every setting is commented out, at its default.** The active content of a
  fresh file is nothing, so the server runs on its compiled-in defaults. An
  upgrade that improves a default therefore reaches everybody who did not
  override it, which writing the values out actively would prevent.
- **Sections fold.** `#: Forwarding {{{` and `#: }}}` around each group, which
  editors that fold on markers use and everything else ignores.
- **Every setting says its range and its unit**, in the prose, in words.
  "Between 100 and 10000 milliseconds" is the sentence. A reader who has to find
  the range out by being refused has been failed by the file.

What one looks like:

```toml
#: Forwarding {{{

#: Where to send a question this server cannot answer itself. Each entry is an
#: address, with a port after it or left to default to 53. Names are not
#: accepted: a name needs a resolver to become an address, which is the thing
#: this list configures.
#:
#: With more than one, the fastest is preferred and the others keep receiving a
#: small share, so an upstream that recovers is noticed. Empty means this server
#: forwards nothing and answers only from its own data.

# forwarders = ["1.1.1.1", "9.9.9.9"]

#: How long one resolution takes at most, across every attempt and every
#: upstream. The whole query is allowed 4000 milliseconds and the answer still
#: has to be written, so this finishes inside it.
#:
#: Between 100 and 10000 milliseconds.

# resolution_deadline_ms = 3000

#: }}}
```

The prose is written to the same rules as the documentation, because it is
documentation: it says what the setting does and what changing it costs, not
that it is important.

### Every write is atomic

Temporary file, `fsync`, rename, then `fsync` the parent directory. A reader
that arrives in the middle sees the old file or the new one, never half of
either.

The parent `fsync` is the step people leave out. Without it the rename can be
lost on a power failure while the file's contents survive, which leaves the new
data written and nothing pointing at it.

The rename is also the line the return value is about. `Ok` means the file holds
these bytes, and the rename is what makes that true, so nothing after the rename
turns the answer into an error. A parent `fsync` that fails writes a warning and
returns `Ok`: the file is published, and what is at risk is the name surviving a
power failure in the next moment. The first version returned an error there,
which told the caller the write did not happen about a file every reader could
already see.

## Design

Crate: a new `config` crate. It owns the roots, the file set and the parsing,
and nothing else depends on it except the binary and, later, the API.

```rust
/// Where everything lives, decided once at startup.
pub struct Roots {
    pub config: PathBuf,
    pub state: PathBuf,
    pub runtime: PathBuf,
}

/// What `bootstrap.toml` can say. Every field is optional, because the file
/// itself is. There is no `config_dir`: a file cannot move the directory it
/// lives in without leaving two files and one of them ignored.
pub struct Bootstrap {
    pub state_dir: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}
```

`Roots::resolve(args, bootstrap)` applies the order above and returns what it
decided along with how it decided it, so the startup log can say "config root
/etc/ariadne, from bootstrap.toml" rather than only naming the path.

### We make what we chose, and refuse to invent what you named

A root that is missing is created. Whether its **parents** are created depends
on where the path came from, and the plan had one rule where two are needed.

A path this server picked, from the platform defaults or from `--data-dir`, is
made whole, parents and all. The development default is `./data/state` under the
working directory, and refusing it because `./data` is not there would mean a
checkout cannot be run. The first version did exactly that, and the first boot
of the built server wrote nothing.

A path an operator named, in a flag or in `bootstrap.toml`, is created only when
its parent is already there. A missing parent means the path is wrong rather
than unmade, and quietly building `/srv/ariadne/config` under a `/srv` that does
not exist helps nobody.

That is also the honest limit of the check. It catches a wrong path one level
deep and not a misspelled last component: `--config-dir /etc/ariadn` has a
parent that exists, so it is created. Nothing here can tell that from a
deliberate choice.

A root that is a **symbolic link** is refused, whoever chose it. Following one
would write the configuration somewhere other than the root the startup log just
named, and narrow the modes on that other directory instead. The check looks at
the last component alone: a symbolic link higher up the path is the operator's
own layout. Moving a root is what the flags and `bootstrap.toml` are for, and
they say in the log where everything went.

### The default file writer

One function per config file returns its default content as text, and one table
maps file names to those functions. First boot walks the table.

The text is the source, not a serialization of a struct. A serialized struct
loses the comments, and the comments are the reason to open the file at all.

That leaves the obvious hazard: the value written in the comment and the value
compiled into the code are two statements of one thing, and they drift. The test
**uncomments** every setting in each default file and parses the result, which
catches a typed value that is not valid TOML. Parsing the file as it ships would
prove nothing, because as it ships it is entirely comments.

That was half the guard when this file was written, because the types holding
those defaults arrive in `02-config-files.md`. They are there now, and so is the
other half: uncommenting the file and validating it must produce exactly the
compiled-in default, and the settings named in the file must be the settings the
type has. The second direction catches the case the first cannot, which is a
setting that exists in the code and is documented nowhere.

## Tasks

- [x] `config` crate, depending on `serde`, `toml`, `tracing` and `thiserror`.
- [x] `Roots`, and `resolve` applying defaults, `bootstrap.toml`, `--data-dir`,
      then the per-root flags, returning the source of each decision.
- [x] Platform defaults: Linux paths, the Docker paths under `--data-dir`, and
      the working directory elsewhere.
- [x] Read `bootstrap.toml` if it is there, and treat its absence as ordinary.
      Unparsable is not absent: it is somebody's mistake, and starting on
      defaults would hide it.
- [x] Create a missing root, with the mode from the table. Parents too when the
      path is one this server chose; a path an operator named is refused when
      its parent is absent.
- [x] Narrow a mode that is wider than the table allows, log it, and never
      widen one.
- [x] Atomic write: temporary file, `fsync`, rename, `fsync` the directory. The
      temporary file is beside the target, so the rename stays inside one
      filesystem, and a failure removes it.
- [x] Default file writer, one function per file, with the documentation in the
      text.
- [x] Compare every uncommented default with the value the code uses. Done in
      `02-config-files.md`, where the types are, and it checks both directions:
      no written default disagrees with the code, and no setting exists in the
      code that the file documents nowhere.
- [x] The four conventions: `#:` for prose and `#` for settings, every setting
      commented at its default, folding section markers, and a stated range and
      unit for every value.
- [x] First boot writes every missing config file. `node.toml`, `server.toml` and
      today, and the rest arrive with the phases that read them.
      Split into `make_roots` and `write_missing_defaults`, because the two
      happen at different moments: the directories before anything else, and
      the files only after the reconcile has had its say. Otherwise a config
      file deleted while the server was stopped is written back before anything
      notices it went (`05-file-watcher.md`).
- [x] An existing file that will not parse is never replaced. Saying which file
      and which line waits for `02-config-files.md`, which is what reads them.
- [x] Log every resolved path and its source at startup.

## Testing

- **A first boot in an empty directory** produces the whole file set, and a
  second boot changes nothing. The second half is the test that catches a writer
  that rewrites on every start.
- **Every default file parses when it is uncommented.** Strip the leading `# `
  from every setting line and parse the result, which catches a written default
  that is not valid TOML. Parsing the file as it ships would pass while proving
  nothing. Comparing each value with the default the code uses is the other half
  of this test and waits for the types in `02-config-files.md`.
- **Every setting has prose above it.** Walk the file: each `#` setting line is
  preceded by at least one `#:` line. A setting added without documentation
  fails here rather than being noticed by a reader in a year.
- **A fresh file is inert.** Parse it as it ships and assert it sets nothing, so
  an upgrade's improved default reaches anybody who did not override it.
- **A damaged file is not replaced.** Truncate one to half a line, boot, and
  assert the file is unchanged and the error names it.
- **The order of the four sources**, one test per step, each proving that the
  later source wins.
- **A missing parent is refused**, and the message says the path rather than
  saying "not found".
- **The atomic write**, checked by writing over an existing file and asserting
  no temporary file is left behind on either path out.
- Permissions on Linux only, skipped elsewhere with a reason rather than
  silently.

## References

- `00-project/05-storage-layout.md` - the layout this implements, and the table
  of tags and permissions.
- ADR-012 (config is text, state is SQLite), ADR-013 (generations), ADR-014
  (hand edits are commands) in `00-project/02-decisions.md`.
- `02-config-files.md` - what goes in each file this one places.
