# Storage Roots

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
with its defaults, commented, so the file is documentation as well as
configuration.

An **existing** file that will not parse is a different thing entirely.
Replacing it with defaults would destroy what somebody wrote, and the loss would
look like the server working. So a damaged file fails loudly: the server keeps
serving on whatever it already had, says which file and which line, and writes
nothing.

That distinction is the whole rule, and it is easy to get wrong by treating
"will not parse" and "is not there" as the same case.

### Every write is atomic

Temporary file, `fsync`, rename, then `fsync` the parent directory. A reader
that arrives in the middle sees the old file or the new one, never half of
either.

The parent `fsync` is the step people leave out. Without it the rename can be
lost on a power failure while the file's contents survive, which leaves the new
data written and nothing pointing at it.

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
/// itself is.
pub struct Bootstrap {
    pub config_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}
```

`Roots::resolve(args, bootstrap)` applies the order above and returns what it
decided along with how it decided it, so the startup log can say "config root
/etc/ariadne, from bootstrap.toml" rather than only naming the path.

### Creating a root is not the same as owning it

The server creates a root that is missing, with the mode from the table. It does
not create a root whose **parent** is missing: that means the path is wrong
rather than that the directory has not been made yet, and quietly building
`/etc/ariadn/` because of a typo helps nobody.

### The default file writer

One function per config file returns its default content as text with comments,
and one table maps file names to those functions. First boot walks the table.

The text is the source of the defaults, not a serialization of a struct: a
serialized struct loses the comments, and the comments are what make the file
worth opening. The test that keeps the two honest parses each default file and
asserts it produces exactly the compiled-in default value.

## Tasks

- [ ] `config` crate, depending on nothing but `serde`, `toml`, and the standard
      library.
- [ ] `Roots`, and `resolve` applying defaults, `bootstrap.toml`, `--data-dir`,
      then the per-root flags, returning the source of each decision.
- [ ] Platform defaults: Linux paths, the Docker paths under `--data-dir`, and
      the working directory on macOS.
- [ ] Read `bootstrap.toml` if it is there, and treat its absence as ordinary.
- [ ] Create a missing root, with the mode from the table, and refuse when the
      parent is missing.
- [ ] Narrow a mode that is wider than the table allows, log it, and never
      widen one.
- [ ] Atomic write: temporary file, `fsync`, rename, `fsync` the directory.
- [ ] Default file writer, one function per file, with comments in the text.
- [ ] First boot writes every missing config file.
- [ ] An existing file that will not parse is never replaced, and says which
      file and which line.
- [ ] Log every resolved path and its source at startup.

## Testing

- **A first boot in an empty directory** produces the whole file set, and a
  second boot changes nothing. The second half is the test that catches a writer
  that rewrites on every start.
- **Every default file parses into the compiled-in default.** This is what stops
  the comments and the code drifting apart, and it fails the moment somebody
  changes a default in one place only.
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
