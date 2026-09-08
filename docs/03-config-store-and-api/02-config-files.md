# Configuration Files

## What

The set of TOML files that hold what an operator decided, and the two-step way
they become types the server can use: parse the text into raw fields, then
validate those fields into domain types that cannot hold a wrong value. Edits
made by the API or the command-line interface go back through `toml_edit`, so
the comments and the layout a person wrote survive being changed by a program.

## Why

Configuration is the one input that arrives from a person rather than from the
wire, and it arrives once and stays. A mistake in it is not a bad packet to be
dropped; it is a state the server sits in until somebody notices.

Two steps rather than one because the two failures are different. "This is not
TOML" is a syntax error with a line number. "A cache of zero bytes" is a value
the file can express and the server cannot use, and it needs a message about the
setting rather than about the file.

The one-step alternative is to deserialize straight into the types the server
runs on. It looks shorter and it puts validation inside `serde`, where the
errors lose their line numbers and the rules become invisible.

## Spec

No RFC. These rules come from `00-project/05-storage-layout.md` and ADR-012.

### The file set

| File                            | Scope | Holds                                             |
| ------------------------------- | ----- | ------------------------------------------------- |
| `bootstrap.toml`                | local | Paths and startup-only settings (`01-storage-roots.md`) |
| `node.toml`                     | local | Listen addresses, interfaces, which services run  |
| `server.toml`                   | shared| Resolver, forwarders, cache policy                |
| `blocking.toml`                 | shared| Blocklist source URLs, defaults, rules            |
| `clients.toml`                  | shared| Client identities, groups, selectors, policies    |
| `dhcp.toml`                     | shared| Scopes, reservations, options. Never leases.      |
| `users.toml`                    | shared| User identities and roles. Never credentials.     |
| `zones/<zone-id>/zone.toml`     | shared| Zone type, access lists, update and DNSSEC policy |
| `zones/<zone-id>/records.zone`  | shared| Unsigned primary zone data, RFC 1035 master file  |

"Local" and "shared" are the replication boundary for phase 12, and the boundary
is a file rather than a per-setting flag. A setting is replicated because of
which file it is in, which is a question anybody can answer by looking.

### What must not be in a file

Secrets. ADR-012 puts credential verifiers, tokens and keys in `auth.sqlite` and
in the state root, never in TOML. `users.toml` holds who exists and what they
can do; what proves they are who they say lives elsewhere. That is why the two
can be in one phase without one leaking into the other.

Blocklist **content** is state, not configuration. A list of a million domains
has no business in a file a person edits; the file holds the URL it came from.

### A setting that exists is a setting that is documented

`01-storage-roots.md` sets the format of the default files: every setting
appears, commented out at its default, with prose above it saying what it does
and what values it takes. That makes the file the reference documentation, in
the way `kitty.conf` is.

It is a rule about this file's work as much as about the writer's. A setting
added to a raw type and a domain type without a paragraph in the default file is
a setting nobody outside this repository can discover, and the test that walks
each default file asserting every setting has prose above it is what catches it.

### Every value has a range, and the range is checked

A setting that is a number has a smallest and a largest sensible value, the
validation says so with a message naming the setting, and the default file says
so in words before anybody reaches the validation. The rule matters most for
the numbers this phase inherits: a cache of zero bytes, a time to live floor
above its ceiling, a retry count of four thousand.

Where phase 02 already chose bounds, the file uses those and does not invent new
ones. The cache's shard floor and the failure lifetime's one second to five
minutes are not restated here; they are enforced where they are enforced, and
this file's job is to refuse the values that never reach them.

### Unknown keys are an error, not a shrug

A key the server does not know is almost always a typo in a key it does know,
and ignoring it means the setting silently does nothing. `serde`'s
`deny_unknown_fields` turns that into a message at the line.

The cost is that an older server rejects a file written for a newer one, which
is the right way round: refusing to start on a setting it cannot honour is safer
than starting and ignoring it.

## Design

Crate: `config`, the one `01-storage-roots.md` creates.

Two layers of types, in two modules:

```rust
/// What the file can say. Every field optional, every type permissive.
mod raw {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Server {
        pub cache_bytes: Option<u64>,
        pub minimum_ttl: Option<u32>,
        // ...
    }
}

/// What the server runs on. Every field present, every value already checked.
pub struct Server {
    pub cache_bytes: usize,
    pub ttl_limits: TtlLimits,
    // ...
}

impl TryFrom<raw::Server> for Server {
    type Error = ConfigError;
}
```

The raw type is the shape of the file and the domain type is the shape of the
program, and `TryFrom` is where one becomes the other. Defaults are applied in
that conversion rather than by `serde`, so a missing value and a written-out
default take exactly the same path.

### Errors carry the setting and the place

```rust
pub struct ConfigError {
    /// The file, relative to the config root.
    pub file: PathBuf,
    /// The setting, as a dotted path: `cache.bytes`.
    pub setting: Option<String>,
    /// The line, when the failure came from parsing rather than validating.
    pub line: Option<usize>,
    pub problem: String,
}
```

A validation error has a setting and no line, and a parse error has a line and
often no setting. Both are useful and neither is the other, so the type carries
both rather than flattening them into a string.

### `toml_edit` for writing, `toml` for reading

Reading wants a struct, and `toml` gives one. Writing wants the file back with
one value changed and everything else untouched, and only `toml_edit` does that:
it keeps a document tree with the comments and the whitespace in it.

The API and the command-line interface therefore never serialize a whole struct
over a file. They load the document, set one path, and write it back, so a
program's edit keeps a person's comments and layout.

That is about content and not about timing. A person saving at the moment a
program writes still loses the save, which ADR-014 says and
`05-file-watcher.md` says what is done about it.

### Nothing here writes a file

The config manager in `04-command-write-path.md` is the sole writer, and this
crate hands it the document to write. Keeping the writing out of the parsing is
what makes "one writer" true rather than aspirational: there is no function here
that can be called to write, however convenient it would be.

## Tasks

- [ ] `raw` module: one `Deserialize` struct per file, every field optional,
      `deny_unknown_fields` on each.
- [ ] Domain types: one per file, every field present.
- [ ] A paragraph in the default file for every setting added here, with its
      range and its unit.
- [ ] `TryFrom<raw::X> for X`, applying defaults and checking ranges.
- [ ] Compare every default written in a default file with the value the code
      uses, setting by setting. `01-storage-roots.md` proves the written value
      parses and cannot prove it matches, because the types were not there yet.
      Two statements of one number drift, and a wrong comment is worse than
      none.
- [ ] `ConfigError` with file, setting, line and problem, and a display that
      reads as a sentence.
- [ ] `node.toml`: listen addresses, interfaces, service enablement.
- [ ] `server.toml`: forwarders, the cache policy, the resolver settings phase
      02 left as constants (`alpha`, concurrent forwarding, the TTL limits, the
      cache budget).
- [ ] `blocking.toml`, `clients.toml`, `dhcp.toml`, `users.toml`: the shapes
      only, since the phases that use them are 04 and later.
- [ ] `zones/<id>/zone.toml`: the shape only, for phase 09.
- [ ] Read with `toml`, edit with `toml_edit`, and no function in this crate
      that writes a file.
- [ ] Bound what a file can contain: its size, the number of entries in each
      list, and the depth of any include.
- [ ] Refuse a symbolic link and a path that leaves the config root.

## Testing

- **A file with every value set** parses and validates into the expected domain
  value, field by field. One test per file.
- **An empty file** produces exactly the defaults, and the defaults are the same
  values the default file writer emits.
- **A misspelled key is an error** naming the key and the line.
- **Every range is tested at both ends**: the largest permitted value and the
  first value past it, for each setting that has a range.
- **An edit through `toml_edit` keeps the comments.** Write a file with
  comments, change one value through the editing path, and assert the comments
  are still there and the other values are untouched.
- **A symbolic link out of the config root is refused**, and so is `../`.
- Property test: any file this crate can write, it can read back into the value
  it was written from.

## References

- `00-project/05-storage-layout.md` - the file set and the replication boundary.
- ADR-012 (config is text, state is SQLite; secrets in neither) in
  `00-project/02-decisions.md`.
- `01-storage-roots.md` - where these files live and who can write them.
- `03-generations.md` - how a changed file becomes the running configuration.
- [toml_edit](https://docs.rs/toml_edit/) - the format-preserving document
  model.
