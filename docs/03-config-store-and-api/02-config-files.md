# Configuration Files

Tracked in [#19](https://github.com/bitcldr/tadoru/issues/19).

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
| `zones/<zone-id>/zone.toml`     | shared| The name the zone answers for, and its kind       |
| `zones/<zone-id>/records.zone`  | shared| Unsigned primary zone data, RFC 1035 master file  |

"Local" and "shared" are the replication boundary for phase 14, and the boundary
is a file rather than a per-setting flag. A setting is replicated because of
which file it is in, which is a question anybody can answer by looking.

### What must not be in a file

Secrets. ADR-012 puts credential verifiers, tokens and keys in `auth.sqlite` and
in the state root, never in TOML.

Accounts are not here either, and that is a change. `users.toml` used to hold who
exists and what each of them is allowed to do. An account is one object with one
lifecycle, so the whole of it lives in `auth.sqlite` (ADR-021). No part of who has an
account is a file somebody edits.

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
so in words before anybody reaches the validation.

Some rules span two settings, and those are checked after both are read:
`upstream_timeout_ms` must not outlive `resolution_deadline_ms`, or the timeout
never fires and the second upstream is never tried. `forwarder_timeout_ms` must not
outlive it either, for the same reason (`11-console-parity/05-resolver-and-forwarders.md`).
`minimum_ttl` must not
exceed `maximum_ttl`, because a floor above a ceiling is two rules that cannot
both hold. A cross-field rule also means a setting cannot be tested alone: the
test that walks each range holds the companion value, or it measures the wrong
rule and passes. The rule matters most for
the numbers this phase inherits: a cache of zero bytes, a time to live floor
above its ceiling, a retry count of four thousand.

Where phase 02 already chose bounds, the file uses those and does not invent new
ones. The cache's shard floor and the failure lifetime's one second to five
minutes are not restated here; they are enforced where they are enforced, and
this file's job is to refuse the values that never reach them.

### An endpoint is an endpoint, not a request for one

A listen address must name its port. Port zero asks the operating system to
choose, and every UDP worker and the TCP listener bind separately, so zero gives
each of them a different port and a client none of them. It reads like a small
convenience and it produces a server nobody can reach.

Two addresses in the file must not be the same address. One address is bound
once: a repeat fails at startup, and the failure names the second bind, which
sends somebody looking at the wrong listener. The metrics endpoint and a DNS
listener on one address is the same failure with two services in it, so that is
refused after the defaults are applied rather than before.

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
    pub minimum_ttl: u32,
    pub maximum_ttl: u32,
    // ...
}

impl Server {
    /// Read, parse and validate.
    pub fn read(path: &Path) -> Result<Self, ConfigError>;
    /// Apply the defaults and check every value.
    pub fn validate(raw: raw::Server, file: &Path) -> Result<Self, ConfigError>;
}
```

The raw type is the shape of the file and the domain type is the shape of the
program, and `validate` is where one becomes the other. Defaults are applied in
that conversion rather than by `serde`, so a missing value and a written-out
default take exactly the same path.

The plan said `TryFrom<raw::Server>`, and it is `validate(raw, file)` instead.
The error has to name the file, because a server reads several and an operator
needs to know which one to open, and `TryFrom` takes one argument. That is not
the impossibility it first looks like: `TryFrom<(raw::Server, &Path)>` compiles,
and so does returning an error with no file and attaching one in `read`. Both
work, and both cost a reader something. A tuple hides what its parts are at
every call site, and attaching the file afterwards puts the two halves of one
message in two functions. `validate(raw, file)` names its arguments. ADR-006
says a trait earns its place when a second implementation is real, and there is
no second one here.

The conversion also runs the other way, `From<&Server> for raw::Server`, with
every field written. That is not a file writer: it is how the test proves the
default file names every setting the type has, and it is what the write path in
`04-command-write-path.md` needs to edit one value without inventing the rest.

The plan also showed a `TtlLimits` field, and the type holds two `u32` seconds
instead. `TtlLimits` lives in `cache`, and `config` knowing about DNS is the
dependency this crate exists without: it reads text and hands out numbers, and
the binary makes the cache's type from them. If several crates end up wanting
that pair, `core` is where it belongs, not here.

A number keeps its unit in its name where the file writes one, so
`resolution_deadline_ms` in the file is `resolution_deadline: Duration` in the
program. The file needs a unit because TOML has no `Duration`; the program does
not, because its type carries one.

### The domain types have private fields

Every field of `Node` and `Server` is private, with an accessor named after it.
`validate` is the only way to make one, so a value of either type has been
through every check.

A public field is a way around a check that ran once. `minimum_ttl` assigned
after validation can leave a floor above its ceiling, `listen` can be emptied,
and nothing downstream looks again: the whole point of the domain type is that
what holds it does not have to. `06-rust-style.md` says to enforce invariants at
construction so no caller has to remember a cleanup step, and a struct that
anybody can reach into does not do that. Found by review.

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

`line` is a line, counted from one. The TOML parser reports a **byte offset**,
and the first version stored that offset in a field called `line` and printed it
as "at byte 214". Both were true and neither helped: a person opens a file at a
line. The offset is converted where the error is made, which is why building one
needs the text that failed.

### `toml_edit` for writing, `toml` for reading

Reading wants a struct, and `toml` gives one. Writing wants the file back with
one value changed and everything else untouched, and only `toml_edit` does that:
it keeps a document tree with the comments and the whitespace in it.

The API and the command-line interface therefore never serialize a whole struct
over a file. They load the document, set one path, and write it back, so a
program's edit keeps a person's comments and layout.

A default file is prose with every setting commented out at its default, so the
first change to one has nowhere to go. The document holds no keys, and a new key
lands above the file's own banner while the commented default stays below saying
something else. So a change to a setting the file documents and leaves commented
replaces that line. The setting appears where its prose is, and the value a person
reads is the value the server runs.

Replacing that line is the one write that builds text rather than editing a
document. So the value goes through two checks an edit does not need. A value is
one TOML value and no more. `4` followed by a line break and a second setting
parses as two. Reading the first alone took a payload that asked for two changes.
The rewritten file also has to hold what it held plus the one setting, which
catches a spliced table header. Either splice left the file legal TOML, so it
validated and the change landed while the audit row named one setting. The record
then says less than what happened, against ADR-005. Found by review.

That is about content and not about timing. A person saving at the moment a
program writes still loses the save, which ADR-014 says and
`05-file-watcher.md` says what is done about it.

### The binary is where the files meet the crates

`config` produces its own types and nothing else depends on it except the
binary. `pipeline`, `cache` and `resolver` keep their own settings types and
their own defaults, and the binary maps one onto the other.

The reason is the dependency direction, not a difficulty. `config::Server`
builds without a file: `Server::default()` exists and `validate` takes text.
What a dependency on `config` would buy is a protocol crate that knows the
shape of a TOML file, and every later change to that file becoming a change to
the resolver. `01-architecture.md` keeps the file format on one side of the
binary and the query path on the other, and this is that rule. It is also why
`config` holds two `u32` seconds where the cache holds a `TtlLimits`.

Four constants moved this way:

| Was                                | Now                                        |
| ---------------------------------- | ------------------------------------------ |
| `ALPHA_PERCENT` in `health.rs`     | `UpstreamHealth::with_alpha`               |
| `DnsService::FAILURE_LIFETIME`     | `DnsService::with_failure_ttl`             |
| `Cache::new(default, DEFAULT_BYTES)` inside `DnsService::new` | `DnsService::with_cache`, built by the binary |
| `Resolution::default()` inside `with_upstreams` | `DnsService::with_forwarding`   |

The last one is one value rather than three builder methods. Three would work:
the service could hold the three settings and build the forwarder once, at the
end. It would also mean `with_upstreams` beside `with_alpha` beside
`with_retry_policy`, three names that only mean anything together, and a reader
having to know they are one group. `Forwarding` says so in the type.

The cache arrives built rather than as its settings because the binary owns it.
It chooses the size, it reports the size on a timer, and handing over the thing
it already holds is shorter than handing over the numbers and asking for it
back.

Not every setting reaches something yet. `store_names` and `store_clients`
describe what the query log writes, and the query log is `08-query-log.md`. They
are read and validated and then held, which is the honest state of them.

`node.toml` names a list of addresses, so the binary starts UDP and TCP on each
of them and ends when the first one stops.

### Nothing here writes a file

The config manager in `04-command-write-path.md` is the sole writer, and this
crate hands it the document to write. Keeping the writing out of the parsing is
what makes "one writer" true rather than aspirational: there is no function here
that can be called to write, however convenient it would be.

## Tasks

- [x] `raw` module: one `Deserialize` struct per file, every field optional,
      `deny_unknown_fields` on each. `node.toml` and `server.toml` today, and the
      files below bring their own.
- [x] A file whose contents are entries an operator names, rather than settings this
      build knows. `users.toml` was the first, and it is gone (ADR-021).
      `blocking.toml`, `clients.toml` and the zone files are the next, so the
      default-file tests still ask each file which kind it is.
- [x] Domain types: one per file, every field present.
- [x] A paragraph in the default file for every setting added here, with its
      range and its unit. Two tests enforce it: one asserts every setting has
      prose above it, and one asserts that prose states the two numbers the
      code checks against.
- [x] Applying defaults and checking ranges, as `validate(raw, file)` rather
      than `TryFrom`, so the error can name the file. See the Design section.
- [x] Compare every default written in a default file with the value the code
      uses, setting by setting. `01-storage-roots.md` proves the written value
      parses and cannot prove it matches, because the types were not there yet.
      Two statements of one number drift, and a wrong comment is worse than
      none.
- [x] `ConfigError` with file, setting, line and problem, and a display that
      reads as a sentence. Built in `01-storage-roots.md`, and the line is a
      line here: it held the parser's byte offset and printed "at byte".
- [x] `node.toml`: listen addresses, metrics endpoint, worker count, with the
      endpoint rules (no wildcard, no port zero, no address twice, no metrics
      on a DNS listener). Interfaces and service enablement arrive with the
      phases that have them.
- [x] `server.toml`: forwarders, the cache policy, the resolver settings phase
      02 left as constants (`alpha`, the timeouts and retries, the TTL limits,
      the cache budget).
- [x] The server runs on these files. `TADORU_UPSTREAMS` and the listen
      argument are gone, and the four constants phase 02 left behind take their
      value from `server.toml`.
- [ ] `dhcp.toml`: the shape only, and **phase 15** brings it with the DHCP server, which is
      deferred (`15-dhcp/00-phase.md`). Writing a shape before the code that reads it is how a file
      gets a field nobody needs. Phase 04 brought `blocking.toml` and `clients.toml` as real files
      rather than shapes, for the same reason `zone.toml` below came that way.
- [x] `zones/<id>/zone.toml`. Phase 04 brought the real file rather than a shape, because
      feature `04-blocking-and-first-deploy/10-local-zone-lite.md` needs a zone that answers.
      It holds `name` and `kind`. The access lists, the update policy and the DNSSEC policy
      arrive with the phases that read them, which is the rule the entry above states.
- [x] Read with `toml`, edit with `toml_edit`, and no function in this crate
      that writes a file. Both halves are built: the write path edits, and a `PATCH`
      of one setting keeps the comments and the layout around it, which a live server
      was watched doing.
- [x] Bound what a file can contain: its size and the number of entries in each
      list. There are no includes in this format, so that part of the sentence is gone.
      Done in phase 04 with `blocking.toml`, which is the first file with thousands of
      entries in it. One file holds 4 mebibytes, and the counts per list are in
      `04-blocking-and-first-deploy/01-blocklist-engine.md`. The whole-set bounds were
      already here, and one file could be all of them on its own. The master file of a
      zone holds 16 mebibytes since `09-authoritative-zones/04-zone-files.md`.
- [x] Refuse a symbolic link and a path that leaves the config root. The root
      itself is checked in `01-storage-roots.md`, and a path inside it was not, because
      no setting named a path. Done in phase 04 with a `path` source, and the check sits
      with that setting in `crates/config/src/blocking.rs`.

### What these tests still do not check

The value in a comment and the numbers in a range are compared with the code.
The **prose** is not, past those numbers: a paragraph that describes the wrong
behaviour in words passes every test here. Nothing cheap fixes that, and saying
so is better than implying the tests cover it.

The key-set comparison also has one blind spot. It builds the expected keys from
`From<&Server>`, so a raw field added and left `None` there never reaches the
text and matches a file that never documents it. A count of the settings in each
file stands in for the check, which makes adding one a deliberate act.

## Testing

- **A file with every value set** parses and validates into the expected domain
  value, field by field. One test per file.
- **An empty file** produces exactly the defaults, and the defaults are the same
  values the default file writer emits.
- **A misspelled key is an error** naming the key and the line.
- **Every range is tested at both ends**: the last permitted value and the
  first value past it, for each setting that has a range. Where a cross-field
  rule could decide the outcome, the test sets the companion value, or it
  measures that rule instead and passes while proving nothing.
- **Every default written in a file is the default the code uses**, in both
  directions. Uncommenting the file and validating it produces exactly the
  compiled-in default, and the settings the file names are the settings the
  type has. The second direction is what catches a setting that exists in the
  code and is documented nowhere.
- **An edit through `toml_edit` keeps the comments.** Write a file with
  comments, change one value through the editing path, and assert the comments
  are still there and the other values are untouched. Waits for the editing
  path in `04-command-write-path.md`.
- **A symbolic link out of the config root is refused**, and so is `../`. The
  root itself is checked in `01-storage-roots.md`; a path written inside a file
  waits for a file that holds one.
- Any value this crate can turn into the shape of a file, it reads back
  unchanged. Written by example today, over the defaults and over a value with
  every field at the far end of its range. A generated property test is worth
  more once there are more files to generate.

## References

- `00-project/05-storage-layout.md` - the file set and the replication boundary.
- ADR-012 (config is text, state is SQLite; secrets in neither) in
  `00-project/02-decisions.md`.
- `01-storage-roots.md` - where these files live and who can write them.
- `03-generations.md` - how a changed file becomes the running configuration.
- [toml_edit](https://docs.rs/toml_edit/) - the format-preserving document
  model.
