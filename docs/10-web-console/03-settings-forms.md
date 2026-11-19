# Settings Forms

Tracked in [#358](https://github.com/bitcldr/tadoru/issues/358).

## What

This file gives a settings form of the console what it needs from the API, for `server.toml` and
`node.toml`.

- The schema gives each setting its default, its limits, its closed choices, and whether a change
  of it can wait for a restart. One table in `config` holds those facts, and a test holds the table
  to the checks of `config`.
- A `PATCH` takes an array of tables, such as `[[forward]]`, and writes it as `[[forward]]` blocks.
- A `PATCH` with `null` for a setting puts the setting back to its default.
- A dry run checks a change the way a save checks it, and changes nothing.
- The answer of a change, and `GET /api/info`, name the settings that wait for a restart.

## Why

The console draws its forms from a table of its own, copied by hand from the descriptions of the
server (console ADR-022). A default or a limit that the server changes in its code and not in its
description reaches no form. The schema gives no default, no maximum and no closed choice. Its only
minimum is the 0 of an unsigned type (gap C4 of `docs/99-reference/admin-portal-gaps.md`).
`lame_interval_minutes` starts at 30, and the schema says 0.

`PATCH` refuses an array of tables, so the forwarders form cannot change `[[forward]]` (gap C3). It
also refuses `null`.

No route puts a setting back to its default (gap C6). Only a `PUT` of the whole file without the key
does it, and the console edits in forms (console ADR-008).

The command line checks a file before it sends it, and the API did not (gap C5). So a form showed a
refused value only after "Save changes", and the refusal spent a revision number. The dry run below
closes that gap.

Four changes of `node.toml` wait for a restart. `GET /api/node` then gives the new value while the
process serves the old one, and nothing says so (gap C7). For `udp_workers` and
`clock_grace_minutes` no log line says so either.

## Spec

### The keywords of the schema

The OpenAPI document is version 3.1. Its Schema Object is JSON Schema 2020-12
([OpenAPI 3.1.0](https://spec.openapis.org/oas/v3.1.0) section 4.8.24). This file uses these
keywords of
[JSON Schema Validation 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation):

| Keyword     | Section | Means                                                 |
| ----------- | ------- | ----------------------------------------------------- |
| `enum`      | 6.1.2   | The value equals one of the values of the list        |
| `maximum`   | 6.2.2   | The number is at most this                            |
| `minimum`   | 6.2.4   | The number is at least this                           |
| `maxLength` | 6.3.1   | The string holds at most this many characters         |
| `minLength` | 6.3.2   | The string holds at least this many characters        |
| `pattern`   | 6.3.3   | The string matches this regular expression            |
| `maxItems`  | 6.4.1   | The array holds at most this many entries             |
| `minItems`  | 6.4.2   | The array holds at least this many entries            |
| `uniqueItems` | 6.4.3 | The array holds no entry twice                        |
| `items`     | Core 10.3.1.2 | The schema that each entry of the array matches, here with an `enum` of its own |
| `default`   | 9.2     | An annotation: the value that applies with no value   |

`default` checks nothing. It tells a reader what the server uses for a key that the file leaves out.
So it belongs on the schema of a read. In a `PATCH` body, a key that is left out means "leave it
alone", so the schema of a body has no `default`.

`maxLength` counts characters. A note of `server.toml` is at most 255 bytes, and no standard
keyword counts bytes. A key that starts with `x-` is a specification extension (OpenAPI 3.1.0
section 4.9), and a tool that does not know it reads past it. This file adds two: `x-max-bytes`
and `x-restart`.

### `null` and arrays in a body

[RFC 7396](https://datatracker.ietf.org/doc/html/rfc7396) section 2, JSON Merge Patch, gives two
rules that this body follows:

- A member with the value `null` removes the member from the target.
- An array in the patch replaces the array of the target whole. A patch cannot change one entry.

The body is not a merge patch. Its content type stays `application/json`. A key of a table goes by
its dotted name, such as `zones.default_ttl`, not as a nested object. The two rules above are the
ones a reader of RFC 7396 expects, so the body keeps them.

RFC 7396 is `partial` in the RFC index. Tasks 7, 8a and 8b built `null` of a setting in the three routes
`PATCH /api/server`, `PATCH /api/node` and `PATCH /api/zones/{id}`. A key of a table goes by its
dotted name. Task 9 built the arrays of tables of `server.toml`: a list of objects replaces the
array whole, and `null` takes it out. The arrays of `blocking.toml` and `clients.toml` wait for
their routes (`05-blocking-and-clients.md`). The deviations are the ones above: the body is not a
merge patch, and a key of a table goes by its dotted name. A `null` of a key that the target does
not hold is no change, as RFC 7396 says. A key that the file cannot hold is refused, though. A
`null` of a key inside an entry of a list leaves the key out of the entry, so the list that a read
gave goes back as it came. RFC 7396 has no `null` inside an array, which it replaces as it is.

## Design

### The rules of a setting

A new module, `crates/config/src/rules.rs`, holds the type of one rule:

```rust
/// What `config` checks about one setting, for the schema and for the default file.
pub struct Rule {
    /// The setting as the file spells it. A key of `[zones]` is `zones.retry`.
    pub setting: &'static str,
    /// What a schema keyword can say about it. Empty for an address, for example.
    pub limits: &'static [Limit],
    pub applies: Applies,
    /// The default as TOML text, for a key of one entry of an array of tables alone. A setting of
    /// the file takes its default from the code, and a test refuses `Some` there.
    pub default: Option<&'static str>,
}

pub enum Limit {
    Range { least: i64, most: i64 },
    AtLeast(i64),
    /// The closed words of a setting, such as `forward` and `recurse`.
    Choices(&'static [&'static str]),
    /// A string of this many characters, from the least to the most.
    Length { least: usize, most: usize },
    /// A string of at most this many bytes.
    Bytes(usize),
    /// A string that matches this regular expression, in the syntax of JSON Schema.
    Pattern(&'static str),
    /// A list of at least this many entries.
    LeastItems(usize),
    /// A list of at most this many entries.
    MostItems(usize),
    /// An array of tables, such as `[[forward]]`, of at most this many entries.
    Tables(usize),
}

pub enum Applies {
    AtOnce,
    /// Some changes of it wait for a restart. The description of the setting says which.
    SometimesAfterRestart,
}
```

Every row of a table reads `Rule::of(setting, limits)`, which makes a rule that applies at once and
takes its default from the code. Two builders change the rest: `with_applies(Applies)` and
`with_default(&'static str)`. So no row spells out the fields of the struct.

Each file has its table, beside the consts that its checks read, so a limit names the const and
does not copy its number:

- `Server::RULES`, with `between(Self::RETRIES)` for `max_retries`, which is
  `Limit::Range { least: 0, most: 10 }`. `between` takes a range of `u32`, and `between_u64` a
  range of `u64`, such as that of the two settings in milliseconds. `between_u64` asserts that the
  top fits an `i64`, and each table is a const, so a top past it fails the build. `root_hints`
  has `Limit::LeastItems(1)` and `Limit::MostItems(Self::MAX_ROOT_HINTS)`, and so on.
- `zone_defaults::RULES` for `[zones]`, with each key by its dotted name, such as `zones.retry`.
  `Forward::RULES` and `NegativeTrustAnchor::RULES` for the keys of one entry of each array of
  tables, such as `to`. The checked types of an entry live in `tadoru_core`, so both tables sit on
  the raw types, as `raw::Forward::RULES` and `raw::NegativeTrustAnchor::RULES`, in `server.rs`
  beside the consts. `note` of both has `Limit::Bytes(Server::MAX_NOTE_BYTES)`, and `to` has
  `Limit::LeastItems(1)` and `Limit::MostItems(Server::MAX_DESTINATIONS)`.
- `Node::RULES` for `node.toml`. `listen` has `Limit::LeastItems(1)`, and `name` has
  `Length` of `NODE_NAME_LENGTH`, 1 to 63, and `Pattern(NODE_NAME_PATTERN)`, which is
  `^[A-Za-z0-9_.-]+$`. `is_node_name` reads the same length, and a test of every byte of ASCII holds
  it to the alphabet of the pattern (`02-session-and-node.md`).
  The lists of clients have `Limit::MostItems(MAX_ALLOW_RECURSION)`, `api_trust` has
  `MAX_API_TRUST`, and `acme_names` and `acme_dns01_skip` have the consts of `certificate.rs`.
- `Blocking::RULES` for every setting of `blocking.toml`. The eight settings that
  `Blocking::DOCUMENTED_RANGES` held and `min_refresh_minutes` came first. The three percentages
  read one const, `PERCENT`, which the check reads too. The ceiling of `min_refresh_minutes` is
  what `refresh_hours` says, so its limit is the fixed floor, `Limit::AtLeast(1)`, and its
  description says the rest. Task 2 of `05-blocking-and-clients.md` gave every other property of
  `raw::Blocking` its rule: `mode` reads the const `MODES`, which the check reads too, and
  `source`, `block`, `allow` and `regex` are arrays of tables whose entries have their own rules.
- `clients::RULES` for `clients.toml`, the work of task 3 of `05-blocking-and-clients.md`:
  `client` with `Limit::Tables(MAX_CLIENTS)` and `group` with `Limit::Tables(MAX_GROUPS)`, and
  `raw::Client::RULES` and `raw::Group::RULES` for one entry of each. A name of a client and of a
  group has the length of `ClientName::MAX` and `Pattern(ID_PATTERN)`, and `mode` and
  `private_relay` of a group read `MODES` and `RELAY` of `blocking.rs`. The count of groups holds
  `default` whether the file writes it, so `group` takes the 64 that a file can write, and a file
  that leaves `default` out holds 63 others: the description says so. A rule of 63 refuses a file
  of 64 with `default` among them, which loads. The 64 selectors of a client are counted across
  `addresses`, `subnets` and `arrived_on`, so each list has `MostItems(MAX_SELECTORS)` alone and
  the description says the rest.

A `Pattern` is written only where the check is a pattern, such as `name`. An address or a URL keeps
its rule in its check and its description. A pattern for an IPv6 address with a port is a second
parser, and it drifts from the first.

The tables replaced the lists `DOCUMENTED_RANGES` of `Server`, `Node` and `Blocking`, which held
ranges for the test of the default files and nothing else. That test reads the `Range` limits of
`Server::RULES`, `zone_defaults::RULES`, `Node::RULES` and `Blocking::RULES`. It finds a key of
`[zones]` by the part after `zones.`, as it finds `retry` under `# [zones]`. It holds the floor of
`zones.expire` to the words "refresh plus retry" of its prose, and its top to the number. It skips
every other kind of limit, and the rules of an entry of an array of tables, which have no prose line
of their own. So there is one list of ranges, not two.

Every setting has a rule, with no limit where no keyword applies. A test compares the keys of each
table with the properties of the schema of its raw type, both ways. It covers `Server::RULES`,
`zone_defaults::RULES`, `Forward::RULES`, `NegativeTrustAnchor::RULES`, `Node::RULES`,
`Blocking::RULES`, the rules of one source, one block or allow entry and one regex,
`clients::RULES`, and the rules of one client and one group. So a new setting without a rule fails
the
build, and a rule of a removed setting fails it too. The property `zones` of `raw::Server` has no
rule in `Server::RULES`: it is a table, and its keys have their rules in `zone_defaults::RULES`,
under their dotted names.

The closed choices of today:

| Setting                        | File            | Choices                                   |
| ------------------------------ | --------------- | ----------------------------------------- |
| `resolution`                   | `server.toml`   | `forward`, `recurse`                      |
| `ipv6`                         | `server.toml`   | `enabled`, `disabled`, `preferred`        |
| `qname_minimization`           | `server.toml`   | `relaxed`, `strict`, `off`                |
| `ecs_accept`                   | `server.toml`   | `off`, `trusted`                          |
| `dnssec_sha1`                  | `server.toml`   | `insecure`, `validate`                    |
| `zones.serial`                 | `server.toml`   | `increment`, `unixtime`, `date`           |
| `dnssec` of `[[forward]]`      | `server.toml`   | `validate`, `insecure`                    |
| `acme_challenge`               | `node.toml`     | `http-01`, `tls-alpn-01`, `dns-01`        |
| `log_level`                    | `node.toml`     | `error`, `warn`, `info`, `debug`, `trace` |
| `log_format`                   | `node.toml`     | `text`, `json`                            |
| `mode`                         | `blocking.toml` | `zero`, `nodata`, `nxdomain`, `address`   |
| `private_relay`                | `blocking.toml` | `allow`, `block`                          |
| `exceptions` of `[[source]]`   | `blocking.toml` | `source`, `global`                        |
| `format` of `[[source]]`       | `blocking.toml` | `auto`, `abp`                             |
| `action` of `[[regex]]`        | `blocking.toml` | `block`, `allow`                          |
| `mode` of `[[regex]]`          | `blocking.toml` | `zero`, `nodata`, `nxdomain`, `address`   |
| `mode` of `[[group]]`          | `clients.toml`  | `zero`, `nodata`, `nxdomain`, `address`   |
| `private_relay` of `[[group]]` | `clients.toml`  | `allow`, `block`                          |

`ecs_send` takes `off` or a pair of prefix lengths, and `acme_directory` takes a name or a URL. Both
are open text, so they have no `Choices`.

Three settings have `Applies::SometimesAfterRestart`:

- `metrics_listen`: the recorder takes one address for the life of the process
  (`03-config-store-and-api/07-hot-reload.md`).
- `udp_workers`: an address that is served keeps its worker count.
- `clock_grace_minutes`: `ClockGate::shorten` only moves the end of the window earlier, so a longer
  window waits for the next start (`07-dnssec-validation/05-clock-sanity-gate.md`).

`console_listen` and `api_listen` apply at once: each commit binds the doors that the revision adds
and stops the ones it drops, and `01-console-listener.md` names no restart. Every other setting of
`node.toml` applies at once too. The commit sets the QUIC settings on each served endpoint, the HTTP
settings of the listeners, the outbound rules, the level of the log, and the cache snapshot, and it
binds or drops `http_socket`.

Some settings have a bound that another setting moves. `expire` of `[zones]` is at least `refresh`
plus `retry`. `minimum_ttl` and `prefetch_minimum_ttl` are at most `maximum_ttl`, and
`upstream_timeout_ms` is at most `resolution_deadline_ms`. `min_refresh_minutes` of
`blocking.toml` is at most the hours of `refresh_hours`. A schema keyword cannot say that, so
their limit is the fixed part alone, and the description says the rest. The test of the rules
writes the other setting at the end of its own range that lets each end pass. Two ends pass in no
file: the top of `zones.retry`, 2147483647, is more than any `expire` less a `refresh` of 60 at
least, and the bottom of `zones.expire`, 0, is below any `refresh`. The test holds each of them to
the refusal of `zones.expire` for "below refresh plus retry", and holds one past the other end of
each to its range.

### The defaults

The default of a setting of `server.toml` or `node.toml` comes from the code, not from a table. The
schema takes `raw::Server::from(&Server::default())` as JSON, and each property gets the value of
its key there as `default`. `raw::Node` and the `zones` object work the same way. A key whose value
is `null` there gets no `default`, because the value that applies is not one value: `root_hints`
gives the root servers built into the binary, and `name` of `node.toml` gives the host name
(`02-session-and-node.md`).

A key of one entry of an array of tables has no `Server::default()` to come from. Each rule of
`Forward::RULES` and `NegativeTrustAnchor::RULES` carries its `default` as TOML text, through
`with_default`: `dnssec` is `"validate"`, quotes included, `rebind_protection` is `true`, `probe`
is `true`. The required keys, `suffix`, `to` and `until`, and `note` have none. The test below
holds each of them to the check.

### The schema

`crates/api` adds a modifier of the document, `SettingRules`, which `ApiDoc` names beside
`HowToAuthenticate`. It lives in a module of its own, `crates/api/src/setting_rules.rs`, with
`NodePatch` and the tests of the document, because `routes.rs` is long already. It fills each
property of a component from its rule:

- `Range` gives `minimum` and `maximum`. `AtLeast` gives `minimum`, and replaces the 0 of an
  unsigned type.
- `Choices` gives `enum`. Where the property takes `null` too, as each property of a `PATCH` body
  now does, `enum` holds `null` as well.
- `Length` gives `minLength` and `maxLength`, `Pattern` gives `pattern`, and `Bytes` gives
  `x-max-bytes`.
- `LeastItems` gives `minItems`. `MostItems` and `Tables` give `maxItems`.
- `ItemChoices` gives `items.enum`, the closed words of each entry of a list, and
  `"uniqueItems": true`, because each word goes once. `Choices` would hold the whole list, so a
  list of words takes this one. `outbound_proxy_for` of `node.toml` is the first
  (`11-console-parity/08-outbound-proxy.md`, task 14).
- `SometimesAfterRestart` gives `"x-restart": true`, on the read and on the body alike. A setting
  that always applies at once has no `x-restart`.

It fills two sets of components differently:

| Components                                                         | Limits | `default` |
| ------------------------------------------------------------------ | ------ | --------- |
| The reads: `Server`, `ZoneDefaults`, `Node`, `Forward`, `NegativeTrustAnchor` | Yes | Yes |
| The bodies: `ServerPatch`, `NodePatch`                             | Yes    | No        |

`ServerPatch` exists already, built from the schema of `raw::Server` with the keys of `[zones]` by
their dotted names. `NodePatch` is new and built the same way from `raw::Node`, and the body of
`PATCH /api/node` refers to it instead of to `Node`. So `default` sits only where a key that is
left out means "the default applies". `Server.zones` refers to the component `ZoneDefaults`, so
`GET /api/server` gets the limits and the defaults of `[zones]` through it. For that, `zones` of
`raw::Server` drops `#[schema(inline)]`, and `ApiDoc` names `ZoneDefaults` and `NodePatch` among
its components. `ServerPatch` and `NodePatch` each get a description of their own, which says that
a key the body leaves out stays as it is.

A default of a read is the value of its key in the JSON of `raw::Server::from(&Server::default())`
or `raw::Node::from(&Node::default())`, so it is what the build runs with. A default of an entry
is the TOML text of its rule, read as a string, a boolean or a number.

`blocking.toml` has no component in the document yet, so `Blocking::RULES` reaches no schema. Its
routes and their components are the work of `05-blocking-and-clients.md`, which adds them to the
modifier.

The reference page reads the description of a property that is a `oneOf` of `null` and a
reference from the branch of the reference, where the derive writes it. So `zones` of `Server`
keeps its description as a link to `ZoneDefaults`, and the other such properties of the page gain
theirs.

The modifier changes the document, not the types. The description of each setting stays its doc
comment, which already states the range in words.

An example of what the document gives, for one property of `Server`:

```json
"max_retries": {"type": ["integer", "null"], "format": "int32",
                "minimum": 0, "maximum": 10, "default": 2,
                "description": "How many times to try another upstream..."}
```

The utoipa derive gives an `Option<Vec<T>>` and an `Option<u32>` either a type list with `null` or
a `oneOf`. The modifier finds the node that holds the type of the value in either shape. In a
type list, `enum` holds `null` too. In a `oneOf`, the branch of `null` takes `null`, so `enum` on
the other branch does not. The test of the schema below compares each keyword on the node that it
reads, and asserts that the branch of `null` of a `oneOf` carries none.

The answer of a read still fills in each default, and it does not say which values the file
writes. A form finds a value at its default by comparing it with `default`. It cannot tell a
default that the file leaves out from the same value written out. That half of gap C6 stays open.

### The settings that wait for a restart

The schema says which settings can wait. The answer of a change says which ones do. The process
knows what it serves, and `config` knows what a revision asks for, so each half stays where it is.

- `tadoru_core::Serving`: what the process serves that only a restart moves.

  ```rust
  pub struct Serving {
      /// The address of the metrics recorder, from its install to the end of the process.
      pub metrics: Option<SocketAddr>,
      /// The worker count of each UDP address that is served.
      pub udp_workers: BTreeMap<SocketAddr, usize>,
      /// The grace window that the clock gate holds, `ClockGate::window`, and not the window that
      /// the running revision asked for. A revision can shorten it and never lengthen it.
      pub clock_grace: Duration,
  }
  ```

  The binary writes it at the start and after each commit, into
  `ApiState::serving: Option<Arc<ArcSwap<Serving>>>`. A test that builds the state by hand gives
  `None`. Each field comes from what runs, not from the revision. `metrics` is set only once the
  recorder installed. `udp_workers` holds the count that each bind took: `Prepared` and `Running`
  of the listener set keep it, and an address whose bind failed is not in the map.
  `clock_grace` is `ClockGate::window`, the shortest window that the start and every revision
  asked for. The private `Serving` of the binary, the shared parts of one running server, is now
  `Parts`, so the two types do not meet under one name.
- `config::Node::waits_for_restart(&self, serving: &Serving) -> Vec<&'static str>` reads only
  the revision and `serving`, and the count of cores where `udp_workers` is 0. It gives
  `metrics_listen` where a recorder runs and the revision names another address or none. It gives
  `udp_workers` where an address of `listen` in the revision is served with another worker count.
  It gives `clock_grace_minutes` where the window of the revision is longer than the one that
  runs. A recorder that does not run yet starts at the commit, so turning the endpoint on applies
  at once. The names come in the order of `Node::RULES`. After the count of cores of the machine
  changes, a revision with `udp_workers = 0` names `udp_workers` for an address that is served,
  because a restart takes the new count.
- At the end of each commit, `Reload::commit` builds `Serving` and logs a warning for each name
  that the revision gives against it, with the setting named. Then it stores `Serving`. One
  function, `warn_restart`, words the four warnings, and the two warnings of the metrics endpoint
  moved there from the match that installs the recorder. A setting that still waits warns again at
  each later commit, as the metrics endpoint did before.
- `Applied` gains `waits_for_restart`, the list after the change, absent while empty. Every route
  that answers `Applied` gives it, the rollback too, because a rollback can move `udp_workers` as
  well. The API works the list out at each answer: `routes::waits_for_restart` reads
  `ApiState::serving` and the running snapshot, which the write path published before the submit
  returned. So the list is the one that stands at the answer. Another change that lands between
  this one and the answer moves it, and the field says so. A repeat of a keyed change answers the
  list of now too.
- `GET /api/info` gains the same list for the running revision (`02-session-and-node.md`), read at
  each request as `node` is. `Process::info` takes it as a third argument. That read needs a
  credential. The open half of `/api/health` holds no new field.
- The listener set keeps the count of each bind: `Sockets::Plain` of a `Prepared` holds `workers`,
  and `Running` holds `udp_workers`, `None` for every other kind. `Listeners::udp_workers` gives
  the map of the plain addresses that are served.

A test in `node.rs` holds `waits_for_restart` to the table. A list of the test gives one change of
each setting of `Node::RULES`, and the test holds its keys to those of the table both ways. For
every setting, the test changes the setting in a revision against a `Serving` of the revision
before it. A setting with `SometimesAfterRestart` must give its own name and nothing else, and any
other setting must give nothing. So a rule that loses its restart, or gains one, fails the test, and
so does a name of the answer that has no such rule.

Since task 14b of `11-console-parity/06-transport-settings.md`, the six DNS listen lists can wait
too. `Serving` gains `devices`: the device that each served DNS listener was bound to, `None` for
none, by its `tadoru_core::ListenList` and its address, from `Listeners::devices`. A list waits
where an address of it is served with another device, from none, to none or to another. So nine
settings carry `x-restart`. `warn_restart` words one more warning, which names each address with
the device it keeps.

### `null`: back to the default

A JSON `null` for a setting in a `PATCH` body takes the setting out of the file, so its default
applies. This is RFC 7396 section 2.

- `settings_payload` turns `"max_retries": null` into a new payload,
  `Payload::Unset { path, setting }`, and a value into `Payload::Set` as now. A `null` inside an
  array is still refused with 400.
- `Payload::Unset` goes through the command write path like `Set` (ADR-005). It hashes with the tag
  `unset`, so it is never the same command as a `Set`. Its summary reads "put max_retries back to
  its default in server.toml". It is a member of a `Batch` like any other change, so one body can
  set one setting and unset another as one revision.
- Each `match` of `Payload` gains its arm: `touched_paths`, `apply_payload`, `hash_payload`,
  `summarize` and the rest. The compiler finds each `match` with no wildcard arm. A `match` with
  one needs a reading by hand. At c1847881 these `match`es of a payload have a wildcard arm, and
  the task names each with what it does for an `Unset`:

  | Function                                       | For an `Unset` today | After           |
  | ---------------------------------------------- | -------------------- | --------------- |
  | `edited_paths` (`command/hand_edit.rs`)        | No path              | Its path        |
  | `is_hand_edit` (`command.rs`)                  | `false`              | `true`          |
  | `keep_name_and_kind` (`api/zone_changes.rs`)   | Let through          | Its key read    |
  | `holds_zone_update` (`command.rs`)             | `false`              | `false`         |
  | `deletions_in` (`command.rs`)                  | No deletion          | No deletion     |
  | The payload `match` of `stage_and_flip`        | The path of the rest | The same        |
  | The change `match` of `command/thaw.rs`        | Skipped              | Never met       |

  "After" is what a `Set` gives in the same place. A thaw holds whole files, so it never holds an
  `Unset`.
  The first two decide the check of a frozen zone and the check of a hand edit.
  `check_frozen` and `check_hand_edit` read `edited_paths`, not `touched_paths`. Without
  the change, `null` passes the refusal of a frozen zone and the rule of a dynamic zone. Each
  becomes a `match` with no wildcard arm, so the next variant meets the compiler.
- `keep_name_and_kind` reads only `Payload::Set`, and its wildcard arms let any other payload
  through. `PATCH /api/zones/{id}` builds its payload with `settings_payload`. So with the guard as
  it is, `{"kind": null}` takes `kind` out of `zone.toml`, and the default kind applies. ADR-087
  says that the route never changes `name` or `kind`. The guard becomes an exhaustive `match` that
  reads the key of a `Set` and of an `Unset` alike, and refuses both with 422 `zone-key`.
- `unset_in_text` in `command.rs` changes the text. The rule of the files is that a setting at its
  default is a commented line (`config::defaults`), so the change goes back to that form:
  - A key that the file does not hold leaves the text as it is. With no `Idempotency-Key`, the
    change spends no revision, the same as a `Set` of the value that runs.
  - A key whose line the default file documents, such as `# max_retries = 2`, becomes that
    commented line, in its place. The prose above it stays.
  - Any other key goes, and the comment lines above it stay where they are.
  - A key of a table, such as `zones.retry`, follows the same rule inside its table. The header of
    the table stays, also where the table is then empty.
  - An array of tables follows the rule of the next section.
- What tasks 7 and 8a built. `unset_in_text` cuts the text at the place that the parser gives the
  key and the value. The cut runs from the line of the key to the end of the line of the value, with
  the comment after the value. A byte order mark in front of the first line stays. It does not write
  a document out again: there the comment above a key belongs to the key, and goes with it. The
  commented lines come from `ConfigFile::default_text` of `server.toml`, `node.toml` or
  `blocking.toml`: the one place `# key =` before the first header, or under the header of the
  table, live or commented. A value over several lines comes back whole, up to the line where it
  reads. One test of a commented line of a key and one of a header serve this and the two
  `uncomment_` functions of a `Set`: `#`, blanks, the key, blanks and `=`. They come back only where
  the file holds no such line of its own. With two such lines, the next `Set` has no one line to
  bring to life. `zone.toml` has no default file, so its key just goes. Some keys are refused: a key
  of a table that the file writes as dotted keys, as an inline table or as an array of tables. A key
  deeper than one table is refused too. `names_a_table` refuses a key that names a table or an array
  of tables of the file, whether the file holds it or not. Such a key has a rule of `Limit::Tables`,
  such as `forward`, or rules of keys under it, such as `zones`. `update` of `zone.toml` is one too.
  Since task 9, an `Unset` of a setting of `arrays_of` goes to the blocks before this refusal, so
  it refuses `zones` and `update` alone. A key that only another table holds is not found. The
  Design did not say how a key that the file does not hold meets the refusal of an unknown key, so
  `check_known` was added. It reads the file
  with that key alone in it, through the `deny_unknown_fields` of its raw type. Only the refusal of
  an unknown field counts, so a key the file can hold is no change. In a frozen zone, a key that is
  not there is no change too, and answers 200 as a `Set` of the running value does. A key that the
  zone cannot hold meets the freeze first, as a `Set` of it does. `edited_paths` and `is_hand_edit`
  name every variant. `holds_zone_update` is `no_revision_reason` in the code. It, `deletions_in`,
  the payload `match` of `stage_and_flip` and the `match` of `command/thaw.rs` keep their wildcard
  arms. An `Unset` gets what the column "After" says through them. The `match` of `command/thaw.rs`
  never meets an `Unset`, because the `Thaw` arm of `apply_payload` refuses any member that is not a
  whole file.
- So an `Unset` that changes the text of a frozen `zone.toml` is refused as a `Set` of it is. An
  `Unset` that takes nothing out is no change and answers 200, frozen or not, as a `Set` of the
  running value does. An `Unset` of a key of a dynamic zone meets the rule of a hand edit as a
  `Set` does (`09-authoritative-zones/06-freeze-thaw.md`).

### An array of tables

A JSON array of objects for a setting replaces the whole array of tables of that setting. This is
RFC 7396 section 2 again: an array is replaced whole.

```json
{"forward": [{"suffix": "home.lan", "to": ["192.168.1.1"]},
             {"suffix": "1.168.192.in-addr.arpa", "to": ["192.168.1.1"], "dnssec": "insecure"}]}
```

- `json_as_value` turns an object inside an array into a TOML inline table. Each member of the
  object is a value as today: a string, a number, a boolean or an array of those. A member that is
  an object is refused with 400, and so is an array that mixes objects with other values. An object
  outside an array is still refused: `zones` goes by its dotted keys.
- An array of objects goes only to a setting that its rule marks `Limit::Tables`. For any other
  setting, `settings_payload` refuses it with 400, naming the setting, before a revision number is
  spent. It asks `config::rules::arrays_of(file)` for the settings that take one.
  `PATCH /api/zones/{id}` shares `settings_payload`, and `zone.toml` has no rule of that kind. So
  `"update.allow": [{...}]` there is refused, rather than written as an inline array that nobody
  designed.
- **An array equal to the one of the file changes nothing.** Equal means equal after the check,
  not equal as text. The check reads one value from many spellings. It reads `10.0.0.1` in `to` as
  `10.0.0.1:53`. It reads `until` as a TOML date and time with any offset, or as the same text in
  quotes, and `GET /api/server` answers it in UTC. So a comparison of the raw values rewrites
  an array that did not change. The write path compares the checked values instead: a new
  `config::same_tables(file, old_text, new_text, setting) -> bool` reads both texts with the check
  of the file, `Server::validate` for `server.toml`, and compares the checked entries of that one
  setting. Where they are equal, `apply_payload` keeps the old text. Where either text is refused,
  they are not equal, and the change goes on to the refusal of the check. The checked types of an
  entry, such as the forward and the negative trust anchor of `tadoru_core`, derive `PartialEq`
  where they do not yet. With no `Idempotency-Key`, an equal array spends no revision. A form that
  sends the list it read costs nothing and keeps every comment.
- Otherwise `set_in_text` writes the array as `[[forward]]` blocks. The phase 03 plan was to write
  `forward = [{ ... }]` inline (`03-config-store-and-api/09-http-api.md`). With that plan, a form
  turns each `[[forward]]` block that a person wrote into one long line. The default file and the
  manual teach the blocks, so the blocks stay.
- The keys of each block come in the order of the rules of its table, such as `suffix`, `to`,
  `dnssec`, `note` and `rebind_protection`. A JSON object has no order that survives `serde_json`.
  A block in the order of the manual reads the way a person writes one.
- A key whose value equals the `default` of its rule is left out of the block, unless the entry at
  the same place of the old array wrote it. So a form that sends `"dnssec": "validate"` does not add
  a line to each block.
- The comment lines above the n-th block of the file stay above the n-th new block, for each place
  that both arrays have. The comment lines inside a block are lost. An array that becomes empty
  keeps the comments above its first block. ADR-092 records
  that cost.
- An empty array, and `null`, take every block of the setting out of the file. The file then holds
  no block, and no `forward = []` line.
- The write path checks the new file as it checks any other (ADR-005): at most 32 entries, the
  checks of each entry, and the checks across the files. The body can send back a negative trust
  anchor unchanged. The running revision has that entry, so the rule of a new `until` does not
  apply to it (`07-dnssec-validation/04-trust-anchors.md`).
- `If-Match` is what keeps two forms from replacing each other's entries. The console sends it on
  every save (console ADR-023).

What task 9 built differs from the plan above in these places:

- `json_as_value` is as it was. `tables_as_toml` in `crates/api/src/routes.rs` turns a list of
  objects into the TOML text of a list of inline tables, which a `Payload::Set` of the setting
  carries. No new payload: a `Set` of a setting of `config::rules::arrays_of(file)` goes to
  `command/blocks.rs`, and so does an `Unset` of one. A member sent as `null` is left out of its
  entry, because `GET /api/server` answers `"note": null` for a forward with no note.
- `arrays_of` gives an `ArrayOfTables`: the setting, the rules of the keys of one entry, and
  `same`, a `rules::Same` with one variant per file that holds the comparison of two checked
  files. So an array cannot be added without its comparison, and `05-blocking-and-clients.md`
  adds a variant for each of its files. A test holds `arrays_of` to the settings of
  `Limit::Tables` of each file.
- `same_tables` is private to `command/blocks.rs`. It reads both texts with the check of the file
  that the variant of `same` names. The checked types already derived `PartialEq`.
- A key that no rule of the table names is refused before the write, by its place, such as
  `forward[0].nosuch`, with the keys that the block takes.
- The blocks are written in the text, not through a document of `toml_edit`. Each new block takes
  the place of the old block at its place, from its header line to the end of the line of its last
  value. A new block past the old ones goes at the end of the file, after a blank line, where no
  table follows the last block, so a comment below the last block stays below the blocks. Where a
  table follows, it goes after the last block. A file with no block gets the blocks at its end,
  after a blank line, so they stay below every commented setting of the file as it ships. A block
  that is taken out goes with the comment lines above it, except the first, which keeps its
  comments and loses the blank lines right above it. So blocks written to a file with none, and
  taken out again, give the file back byte for byte. The result must read as the old file with
  this one setting holding the blocks, or the change is refused.
- A setting that the file writes in another form, such as an inline `forward = [{ ... }]`, and a
  block that holds a table of its own, are refused with the advice to send the whole file. An
  empty list on an inline `forward = []` is no change.
- A refusal of a key of an entry in the API names its place, such as `forward[1].to`, as the
  check of the file does. A `null` inside a list of an entry gets the words of a `null` inside a
  list.
- An `until` sent as JSON is a string, so a changed one is written in quotes. The check reads it
  as the same moment.

The whole answer of `GET /api/server` does not go back through a `PATCH` unchanged, and this file
does not promise it. The answer carries `zones` as an object, which the body takes only by dotted
keys. A `Set` of a value that the file leaves at its default writes the key, which changes the text.
The console sends the changed settings alone (console ADR-023).

The same code serves the arrays of tables of `blocking.toml` and `clients.toml`, such as
`[[source]]` and `[[client]]`. Their rules and their routes are the work of
`05-blocking-and-clients.md`.

### The edit of one setting, for the fuzz target

`config::edit_text(file, text, &payload)` gives the text of a file after a `Set` or an `Unset`,
and refuses any other payload. It is all of the edit that `apply_payload` made for the two: the
blocks of an array of tables, `set_in_text`, and for an `Unset` the refusal of a table, the
commented line of the default file, `unset_in_text` and `check_known`. So the fuzz target
`setting_write` runs every path of the text that a `PATCH` can reach. `file` names the file in a
refusal, and the path of the payload chooses the rules. `apply_payload` keeps the read of the file
set and the refusal of a file that is not text. Before any edit, `edit_text` refuses a setting
of more than three dotted parts, the most that a file holds (`update.aging.refresh_interval` of
`zone.toml`), and names the number of parts with the start of the name alone. The other refusals
of a setting give the name whole, which the limit of the body bounds. `too_deep` shortens it,
because a name that a body of 8 MiB makes 100 000 parts long would otherwise come back whole in
its message. A test holds the bound to the schemas of the raw types. The rules that
the target holds live in `crates/config/tests/support/setting_write.rs`, which
`tests/regressions.rs` shares, so a replay under `cargo test` checks what the fuzzer checks.

### The read of a body, for the fuzz target

`api::routes::settings_payload(headers, file, body)` turns the JSON body of a `PATCH` into its
payload, or into the problem that the route answers. It reads no state, so it took no new
signature: it became `pub`, and the fuzz target `settings_body` calls it from a workspace of its
own in `crates/api/fuzz/`, since `config` cannot depend on `api`. The target holds each member to
one `Set` or `Unset` at the name sent, each value to TOML that reads back as the value sent, and a
problem to 415, 400 or 422 with a detail at most 512 bytes longer than the body. A JSON data
error gives 422. Syntax errors and payload refusals give 400. The model reads a JSON value
before it asks for an object, as the route does. The recorded raw-value tag inputs cover these
data errors. It does not hold
the name to a TOML key: the body passes the name on as sent, and `config::edit_text` refuses a
name that is no key, which `setting_write` covers. The rules live in
`crates/api/tests/support/settings_body.rs`, which `tests/regressions.rs` shares.

### A dry run

`POST /api/server/check` and `POST /api/node/check` check a change the way the write path checks
it, and record nothing. The promise is "the dry run says what the save says". So the check is not a
second list of steps beside the save. It is the first half of the save itself.

**The refactor of the save.** `stage_and_flip` splits into three steps:

1. `next_set(&command, current, now) -> Result<NextSet, CommandError>`: the check of a stale
   revision, then `next_files` or the file of a checkpoint. A set that does not build meets the
   check of a frozen zone first, as today. It takes `now`, because the serials of a rollback need
   it. `NextSet` holds the files, the paths that the generation deletes, the zone and head of a
   checkpoint, and the notes of the serials of a rollback. Task 5 of `04-revision-history.md` reads
   the deletions beside the files. It writes nothing.
2. `judge(&command, revision, current, &NextSet, now) -> Result<Judged, CommandError>`: the check
   of a frozen zone, `validate`, the rule of a new negative trust anchor and the check of a hand
   edit. Then `journal::marks`, `replay_for_generation`, which runs the rules of the set of the
   zones, and the room of the set (ADR-096), which binds nothing. `Judged` holds the snapshot, the
   marks, the replay, and the zones of a hand edit whose serial did not move, which the save warns
   of after the flip. It writes nothing, and the replay reads the journals with
   `ReadFor::Generation`.
3. The rest: the preflight, the stage, the fsync and the flip, as today.

Two effects of steps 1 and 2 stay in memory, as in the save, and the dry run has to deal with both.
`judge` notes each zone due for room through `note_room` where the room check refuses or warns. And
`next_set` of a checkpoint takes `checkpoints.prepared`, the build that `checkpoint` prepared.

What was built: `judge` takes a `Run`, the save or the dry run. A dry run gives the room check
`room::Check::Dry`. It refuses as the check of a save does, and it notes no zone due for room. The
plan pass found a third effect. The room count keeps the bound of each text that it counts, one per
zone. So a dry run of an edit of a zone puts the bound of the edited files in place of the bound of
the files that run. `Check::Dry` keeps no bound. `ConfigManager::check` takes a hand edit alone, as
a `PATCH` or a `PUT` makes it, and it refuses any other payload. So a dry run never reaches the arm
of a checkpoint. It takes the lock without the try of the owed results of zone updates, because a
try settles them in the ledger. So the dry run answers for the state that it found, and the try of
the save can change the answer both ways. A ledger that disagrees with an owed result stops the
zone where it is still there, so the save can refuse a change that the dry run passed. A ledger
that holds the settlement puts the head of the zone back. The zone then no longer counts a whole
file in the room of the set, so the save can pass a change that the dry run refused. `ConfigManager::check` judges the revision
that the save gets, the next number of the ledger, which `ControlStore::next_revision` reads and
does not take. `If-Match` refuses a change that lands in between.

The save runs step 1, writes what the set changed into the row of its command
(`04-revision-history.md`), then runs steps 2 and 3. So a refusal in step 2 or 3 keeps the record
of what the change tried. `ConfigManager::check` runs steps 1 and 2, then the check half of the
preflight below, and writes nothing.

**The preflight gains a check half, and keeps its hook.** Today the binary hands the manager one
hook, `Reload::bind_for`. Three callers run it: the save, the recovery of a staged command
(`ConfigManager::finish`), and the start in `main.rs`, which binds the first revision. Each needs
every check, and the bind needs what one check builds: the loaded certificate becomes the
`Certificate` that a `Candidate` of the listeners carries. So the hook does not split into two
hooks. It splits inside the binary:

- `check_for(&Snapshot) -> Result<Checked, String>` runs every refusal that binds nothing.
  These are `node_refusals`, with the refusal of `console_listen` and the other refusals of
  `node.toml`, and `trust.refusal` for the encrypted forwarders. Then `certificates::load`, and the
  build of the `Certificate` in `Listeners::certificate_for`, which gives it as a `Built`, an
  opaque wrapper of the `Certificate`. It gives `Checked`, which holds that `Built`. The check of `outbound_addresses` binds a socket on port 0 and closes it at once,
  so it holds no port, and it goes here too.
- `bind_checked(&Snapshot, Checked) -> Result<(), String>` binds the new listeners with the
  `Built` of `Checked`, and refuses nothing else. `Listeners::bind_checked` takes that `Built` in
  place of the loaded files that `Listeners::bind_for` took, so the build of the certificate runs
  once. The tests of the listeners keep a `bind_for` of their own, which runs
  `certificate_for` and then `bind_checked`.
- `bind_for` stays the hook of `with_preflight`, and becomes `check_for` and then `bind_checked`.
  So the save, the recovery and the start keep every check, and each runs it once.
- A new `with_check` hands the manager `check_for` with its `Checked` dropped. Only
  `ConfigManager::check` calls it.

So the one step that a dry run skips is `bind_checked`: a port in use, or a port that the process
has no right to. A dry run that binds one holds a port of the machine, and a dry run changes
nothing. The answer and the manual say so.

**The routes.**

- **Role:** `operator` or `admin`, through `auth::writer_or_socket`. These are configuration
  routes, and ADR-025 point 1 admits the kernel's word on the configuration routes as a group, so
  the socket counts here with no new decision. That serves `tadoru config validate` against a
  running server, which checked one file alone before (gap C5). A session must echo its forgery
  token. A dry run takes the lock of the write path, and another site must not make the server
  spend it.
- **Body:** a JSON object, which is checked as the `PATCH` of the same file builds it. Or the whole
  file as `text/plain`, which is checked as the `PUT`. The content type picks one. Each takes the
  refusals of its route: 400 for a body this cannot read, 415 for another content type.
- **Headers:** `If-Match` as a save reads it, so a stale revision answers 409 `stale-revision`.
  `Idempotency-Key` as a save reads it, because the console sends a key with every save, so a dry
  run answers as the save with that key would. The maintainer chose this on 2026-10-24 (DRY-001),
  in place of a dry run that did not read the key:
  - A key that is not valid, empty or not text, is refused with 400, as the save refuses it.
  - A key that already names a command answers with that command's outcome, as the save replays
    it: 200 with `unchanged` and `command` for a change that was applied, or the 409 of the save
    for one that was refused (`already-refused`), has not settled, or is no revision.
  - Any other key runs every check and skips the test of `unchanged`, as a save with a key does.
    The answer then says the save makes a revision even where the change writes what already
    runs.
  - Without a key, a change that writes what already runs is `unchanged`. Otherwise the check
    reads the ledger for the command that the save of the same request makes, the same body
    against the same revision, as `change_on` names it. So the repeat of a change that a save
    refused gets the 409 `already-refused` of the save, for a setting out of its range and for a
    stale `If-Match` alike. The review of the routes found the check answering 422 and
    `stale-revision` there, and the maintainer chose the read of the ledger in both modes.
  - A dry run records nothing, with a key or without, so the key stays free for the save.

  `ConfigManager::check` takes `if_changed`, as `submit_on` does: true for a request without a
  key, where `already_running` comes first, as in `submit_if_changed`. In both modes the check
  reads the ledger for its command after the refusal of a thaw that waits, which is where the
  record of a save meets its repeat.
- **Work:** `ConfigManager::check(&command, if_changed, now) -> DryRun`, which holds the
  `Result<CheckedChange, CommandError>` and `results_owed`, the flag below. It takes
  the lock of the write path. It runs `next_set`, then `judge` with the number that the save gets,
  which it reads and does not allocate, and then the hook of `with_check`. It records no row, takes
  no revision number, binds no listener, stages nothing and writes no file. The route takes a place
  in `ApiState::writing` first, as a save does, and the 503 `too-many-changes` follows.
  A check takes a place of `ApiState::checking` first, one of `CHECKING_AT_ONCE`, half of
  `WRITING_AT_ONCE`. Then it takes its place among the changes, and it holds both until it ends.
  A check that finds either taken answers the 503 `too-many-changes` at once, and it never takes a
  place among the changes and gives it back. So at most four checks wait at once, and a save keeps
  at least four of the eight places. Before, eight checks that waited for a held lock took every
  place, and a save that came next answered `too-many-changes` though no change waited. The plan
  pass of `POST /api/blocking/check` found it (PLAN-K01). Its review found the first fix, which
  took the place and then counted the free ones, holding the last place for a moment, and two
  checks refusing each other with places free (CK-A01, CK-A02). The rule is
  `dry_run::admit`, so it holds for every check route, and the checks and the saves still share
  the one bound of tasks that wait for the lock.
- **Answer 200:** `CheckedChange`. The name `Checked` is taken by a private enum of
  `routes.rs`.

  ```json
  {"revision": 41, "unchanged": false, "waits_for_restart": ["udp_workers"], "results_owed": false}
  ```

  `revision` is the revision the change was checked against. `unchanged` is true where the save
  makes no new revision. Without a key, that is a change that writes what already runs, the test
  of `submit_if_changed`. With a key, that is a key that names a change that was applied, and then
  `command` names that change and `revision` is the revision it became. Without a key, `command`
  is there too where the ledger holds the same body against the same revision as applied. `waits_for_restart` is the
  list of `Node::waits_for_restart` for the checked revision and the `Serving` of now, and for an
  `unchanged` answer, of the revision that runs, as the replay of a save gives it.
  `results_owed` is true where the try of the save can settle a result that a zone owes, the gate
  of `try_owed`: no entry holds every zone, and a zone owes a result of its own that is not an
  append that did not settle. The save tries that result first, and the try can change the answer
  both ways, so the console calls the answer provisional. The check reads it under the lock,
  after the read of the ledger, so an `unchanged` answer and a repeat carry false. It is still
  wider than it needs to be: an owed result of a zone that the change does not reach sets it
  too.
- **Refusals:** a 422 is the problem of the save, with `file`, `setting` and `line`. So the form
  shows it under the field, before "Save changes". A refusal of the checks that the try of the
  save can change, a 422, a 409 `zone-frozen` or `zone-state`, or a `file-exists` or
  `file-missing`, carries the member `"results_owed": true` where the flag holds, an extension of
  RFC 9457. A stale revision, a repeat, `stopping` and a failure of the ledger do not depend on the
  try, and carry none. A dry run says nothing about a change that lands
  between the check and the save: `If-Match` on the save refuses that.
- **Timeout:** after `WRITE_TIMEOUT` the answer is 503 `still-checking`: the check did not finish,
  and it changed nothing. The work ends by itself on its blocking thread.

The OpenAPI entries: `post` on both paths, with the tag `configuration`. The request body has both
content types: `ServerPatch` or `NodePatch` as JSON, and a string as `text/plain`. The answers are
the 200 with `CheckedChange`, and the 400, 401, 403, 409, 415, 422, 429, 500 and 503. `PATHS`
gains both paths.

The routes of `blocking.toml` and `clients.toml` in `05-blocking-and-clients.md` take the same
`/check` route, through the same `ConfigManager::check`.

### What changes in the OpenAPI document, by route

| Route                      | Change                                                          |
| -------------------------- | --------------------------------------------------------------- |
| `GET /api/server`, `/node` | The read components gain the keywords of "The schema" above     |
| `PATCH /api/server`        | `null` and arrays of objects in `ServerPatch`, with limits      |
| `PATCH /api/node`          | The body becomes `NodePatch`, with `null` and limits            |
| Each route with `Applied`  | `waits_for_restart`                                             |
| `GET /api/info`            | `waits_for_restart`                                             |
| `POST /api/server/check`   | New                                                             |
| `POST /api/node/check`     | New                                                             |

`Applied` and the body of `PATCH /api/node` change. So `info.version` of the OpenAPI document
moves, once for the phase, at the last task of the phase that changes a type.

## Tasks

The exit criterion "The schema gives each setting its default, its limits, its closed choices and
whether it waits for a restart. A test holds them to the values that `config` checks" needs tasks 1
to 5 for `server.toml` and `node.toml`. It also needs `blocking.toml`, whose schema comes with its
routes in `05-blocking-and-clients.md`.

Each task that adds a route or a field writes `manual/api.md` again in the same commit, with
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`, or `crates/api/src/reference.rs` fails
the build. It also updates the manual page that names the route or the setting.

- [x] `config::rules`, with `Rule`, `Limit` and `Applies`, and `Server::RULES` for the settings of
      `server.toml`. `Server::DOCUMENTED_RANGES` goes, and the test of the default files reads the
      rules. The test that holds each rule to `Server::validate`, and the test that each property
      of `raw::Server` has a rule.
- [x] `zone_defaults::RULES`, `Forward::RULES` and `NegativeTrustAnchor::RULES`, with the defaults
      of the entries, and their tests.
- [x] `Node::RULES` and `Blocking::RULES`, with their tests. `Node::DOCUMENTED_RANGES` and
      `Blocking::DOCUMENTED_RANGES` go.
- [x] A count limit of `forwarders` in `Server::validate`, `MAX_FORWARDERS`, for the reason of
      `MAX_DESTINATIONS`, and its rule.
- [x] The modifier `SettingRules` and the component `NodePatch` in `crates/api`: the limits on the
      reads and the bodies, `default` on the reads alone, and `x-restart`. The test of the document,
      and `manual/api.md` written again. (#329)
- [x] `tadoru_core::Serving` and `Node::waits_for_restart`, with the test that holds it to the
      rules. `clock_grace_minutes` has its rule of a restart from task 3.
- [x] The binary writes `Serving` at the start and after each commit, the commit warns for each
      setting that waits, and `waits_for_restart` goes in `Applied` and in `GET /api/info` (needs
      task 3 of `02-session-and-node.md`). `Prepared` and `Running` keep the worker count of each
      bind, and `Serving::udp_workers` comes from them, not from the revision. `clock_grace` comes
      from `ClockGate::window`. `manual/configuration.md` says where a restart is named,
      and that the log names each of the four changes that wait, which closes item 13 of section H
      of the gaps file. (#333)
- [x] `Payload::Unset` in `config`: the variant, its hash and its summary, every arm of every
      `match`, and the seven `match`es of the table above, with no wildcard arm in `edited_paths`
      and `is_hand_edit`. `unset_in_text` takes the key out and keeps the comment lines above it.
      Tests through a `Command`: the frozen zone, the dynamic zone, and the batch.
- [x] `unset_in_text` puts the documented commented line back, takes a key of a table, and
      `check_known` refuses a key the file cannot hold. Tests in `config`.
- [x] `null` in the API: `settings_payload` turns it into an `Unset`, and `keep_name_and_kind`
      becomes exhaustive and refuses an `Unset` of `name` or `kind`. `manual/api.md` written again,
      and `manual/configuration.md` and `manual/zones.md` say what `null` does. (#331)
- [x] `replace_blocks` writes the `[[name]]` blocks of a `Limit::Tables` setting: in the order of
      the rules, the keys at their default left out, the comments above each block by place, and
      an equal array changes nothing. An `Unset` takes every block out. Tests in `config`.
- [x] Arrays of tables in `PATCH`. Objects in an array go to a `Limit::Tables` setting alone, and
      an empty array or `null` takes every block out. This closes the open task of
      `03-config-store-and-api/09-http-api.md`, which the main agent ticks there with a note on the
      blocks. ADR-092 is in `docs/00-project/02-decisions.md`, and `05-storage-layout.md` gains its
      sentence. `manual/configuration.md` and `manual/api.md` say what a `PATCH` does to the
      comments of an entry. (#330)
- [x] A fuzz target, `setting_write`, in a new `crates/config/fuzz/` workspace, with its seeds and
      its `regressions/` folder. Its input is a file text, a setting and a TOML value or none. It
      calls `config::edit_text(file, text, &payload)`, a public function over `set_in_text` and
      `unset_in_text` that `apply_payload` calls too, so the target runs the code of the write path.
      `AGENTS.md` names it in the list of targets, with the crate that owns it.
- [x] A fuzz target, `settings_body`, in a new `crates/api/fuzz/` workspace: a JSON body through
      `settings_payload`, which becomes `pub`. It is a pure function from the headers, the file and
      the body to a payload or a problem. `config` cannot depend on `api` to reach it.
      `AGENTS.md` names it.
- [x] The three steps of the save in `config`: `next_set` and `judge` out of `stage_and_flip`,
      and the hook of `with_check`, which nothing calls yet but a test. No answer of a save changes:
      the tests of the write path pass as they are.
- [x] The check half of the preflight in the binary: `check_for`, `Checked` and `bind_checked`,
      `bind_for` as the two in order, and `with_check` handed in. Tests: a start with `console_listen`
      set refuses as today, and so does a start with a certificate file that does not read. The
      recovery of a staged command with that file gives the same unservable state as today. A save
      calls `check_for` once.
- [x] The dry run in `config`: `ConfigManager::check` and `CheckedChange`, which run the first two
      steps of the save and the `with_check` hook, and keep nothing: no zone due for room, no
      prepared checkpoint, no bound of the room count. Tests: a check and a save of each case give
      the same answer, and a check changes nothing on disk, in the ledger or in memory. (#332)
- [x] The routes of the dry run: `POST /api/server/check` and `POST /api/node/check` with the
      socket, the 503 `still-checking`, `PATHS`, and `manual/api.md` written again.
      `manual/troubleshooting.md` names `still-checking`. The answer says when a zone owes the
      result of a change of records (`owed_zones()` is not empty), so the console can call it
      provisional. Tests: the route pairs of the Testing table: the 403s, the socket 200, the text
      body, and no new row in `/api/revisions`. (#332)
- [x] `tadoru config validate` asks a running server through the dry run, and reads the file alone
      when no server answers. `manual/cli.md` says so. (#332)
- [x] The pinned console uses the schema, `null`, the arrays of tables and the dry run (needs a
      console release that does). The browser check of `01-console-listener.md` covers it.
      - Done on 2026-11-04 with the pin `0.1.0-alpha.2`, by a read of its code: the forms read
        the schema from `GET /api/openapi.json`, "Use the default" sends `null`, the lists go
        whole in one `PATCH /api/blocking`, and each form asks the `check` route first. The
        browser check of this release is in `99-reference/manual-tests.md`.

## Testing

- **Each range holds at both ends.** For each `Range` limit, a file with the setting at `least` and
  at `most` passes `Server::validate` or `Node::validate`. `least - 1` and `most + 1` are each
  refused, and the `ConfigError` names the setting. An end can meet a rule between two settings,
  such as `refresh` and `expire`, or `minimum_ttl` and `maximum_ttl`. The test then writes the
  other setting too, from its own list. The two ends that pass in no file, the top of
  `zones.retry` and the bottom of `zones.expire`, are each refused for `zones.expire` with "below
  refresh plus retry". One past each is held to the range: `zones.retry` at 2147483648 is refused
  for `zones.retry`, and the TOML type refuses -1 for `zones.expire`. Break used: change
  `Self::RETRIES` to `(0, 11)` and the test of the schema fails, then change the check to read
  `(0, 11)` and the test of the rule fails.
- **Each floor holds.** For each `AtLeast` limit, `least` passes and `least - 1` is refused.
- **Each choice is a word the check takes, and no other word passes.** For each `Choices` limit,
  every word passes, and `no-such-word` is refused with the setting named.
- **Each length, byte count and pattern holds.** A string at each end of a `Length` passes, and one
  character more or less is refused. A note of 255 bytes of `é` and `a` passes and one of 256 bytes
  is refused, though it holds fewer than 255 characters. A string that `Pattern` refuses is
  refused by the check, and the reverse. No crate of `config` reads a regular expression, so the
  test holds the check to strings written by hand for each pattern, with whether the pattern takes
  each, and holds the pattern to the one the strings were written for.
- **A check that needs another setting gets it.** A count of `acme_names` is checked with an order
  of one, so the text writes the terms, a TLS listener and `acme_http_listen` beside it. A skip of
  dns-01 needs `acme_challenge = "dns-01"`, and `refresh_hours` at 1 needs a shorter
  `min_refresh_minutes`.
- **Each list holds its count.** For each `LeastItems`, `MostItems` and `Tables` limit, the test
  makes that many distinct entries from a sample of its own, and they pass. One past each end is
  refused.
- **Each default of a table entry is the default of the check.** An entry with the key at its
  `default` checks to the same value as an entry without the key.
- **Each setting has a rule, and each rule a setting.** The keys of each table equal the property
  names of the schema of its raw type.
- **The schema says what the rule says.** The test reads `/api/openapi.json` and compares it with
  values written by hand:

  | Property                            | Holds                                                    |
  | ----------------------------------- | -------------------------------------------------------- |
  | `max_retries` of `Server`           | `minimum` 0, `maximum` 10, `default` 2                   |
  | `max_retries` of `ServerPatch`      | `maximum` 10, and no `default`                           |
  | `lame_interval_minutes` of `Server` | `minimum` 30, `maximum` 1440                             |
  | `resolution` of `Server`            | `enum` `forward`, `recurse`, `null`, `default` `forward` |
  | `retry` of `ZoneDefaults`           | `minimum` 0, `maximum` 2147483647, `default` 900         |
  | `udp_workers` of `Node`             | `x-restart` true                                         |
  | `listen` of `Node`                  | `minItems` 1, and no `x-restart`                         |
  | `forward` of `Server`               | `maxItems` 32                                            |
  | `note` of `Forward`                 | `x-max-bytes` 255                                        |
  | `root_hints` of `Server`            | No `default`                                             |

- **A restart is named where it is due.** Against a `Serving` with a recorder on
  `127.0.0.1:9153`: a revision with `metrics_listen = ""` names `metrics_listen`, and one with the
  same address names nothing. With no recorder, a revision that turns it on names nothing. A
  revision with another `udp_workers` for a served address names `udp_workers`, and one that only
  adds an address with that count names nothing. A longer `clock_grace_minutes` names it, and a
  shorter one names nothing. `Applied` and `GET /api/info` carry the list, and the open answer of
  `/api/health` does not.
- **`null` puts the default back, and keeps the prose.** A `server.toml` with `max_retries = 4`
  under its prose gets `"max_retries": null`. The file then holds `# max_retries = 2` where the
  line was, the prose above it, and `GET /api/server` answers 2. A second `null` with no key
  spends no revision.
- **`null` reaches a key of a table.** `"zones.retry": null` takes the key out of `[zones]` and
  leaves the header.
- **`null` in a batch is one revision.** `{"max_retries": 4, "minimum_ttl": null}` makes one
  revision with both changes, and a refusal of either leaves both undone.
- **`null` cannot take the name or the kind of a zone.** `{"kind": null}` and `{"name": null}` to
  `PATCH /api/zones/{id}` each answer 422 `zone-key`, and `zone.toml` stays as it was. Control:
  `{"zones.retry": null}` is not a key of `zone.toml`, so it gets the refusal of an unknown key, and
  `{"default_ttl": null}` applies.
- **A `null` of a frozen zone is refused** with 409 `zone-frozen` where it changes the text, as a
  `Set` of the same key is. A `null` that takes nothing out is no change and answers 200.
- **An unchanged array keeps the file.** A `server.toml` with two `[[forward]]` blocks, comments
  inside both, and no `dnssec` key, gets a `PATCH` of the two forwards as `GET /api/server` gave
  them, with `dnssec` and `rebind_protection` filled in. The bytes of the file stay the same, and
  no revision is spent.
- **A changed array writes blocks.** Two forwards sent as JSON come back from `GET /api/server` as
  sent. The file holds two `[[forward]]` blocks with `suffix` first, and no `dnssec` line for an
  entry at `validate`. Take a file with a comment above each of two blocks. A `PATCH` of two entries
  keeps both comments, and a `PATCH` of one entry keeps the first comment. An empty array and
  `null` each leave no block and no `forward =` line.
- **A bad array is refused with its place.** An entry with an unknown key, an entry with a nested
  object, and 33 entries are each refused. The first is a 422 that names `forward`, the second a
  400, the third a 422. An array of objects for `rebind_allow`, and for `update.allow` of a zone,
  each answer 400, and no revision is spent.
- **The dry run says what the save says.** The cases are each sent to the check and then to the
  save, and the two answers match:

  | Case                                                       | Both answer      |
  | ---------------------------------------------------------- | ---------------- |
  | A value out of its range                                    | 422, its setting |
  | A `[[forward]]` at a cut that an update of a zone removed  | 422              |
  | `console_listen` set where the server refuses it            | 422              |
  | A certificate file that does not read                       | 422              |
  | A stale `If-Match`                                          | 409              |
  | A good change                                               | 200              |

  After the check of the good change, `/api/revisions` has no new row, and the file is the same.
  The same body as text to the check of a `PUT` gives the same answer. A viewer gets 403, a session
  without its forgery token gets 403, and the socket with no credential gets 200.
- **The dry run writes nothing.** The files of the state root, the rows of `control.sqlite` and
  the journals are the same before and after a check.
- **The dry run binds nothing.** A check of a `node.toml` with a new listener on a port that the
  test holds answers 200, and the port stays the test's. The save of the same file answers 422.
- **The halves of the preflight keep their order.** A preflight whose check half refuses never
  calls its bind half, in a save and in a check. A save, a recovery and a start each run the check
  half once.
- **An equal array is equal after the check.** A file whose `[[forward]]` says `to =
  ["10.0.0.1"]` gets a `PATCH` with `"to": ["10.0.0.1:53"]`, and its bytes stay. A file whose
  negative trust anchor writes `until = 2026-10-21T08:00:00+02:00`, unquoted, gets a `PATCH` with
  `"until": "2026-10-21T06:00:00Z"`, and its bytes stay. Control: `"10.0.0.2"` writes blocks.
- **`null` meets the rules of a zone.** An `Unset` that changes the text of a frozen zone answers
  409 `zone-frozen`. An `Unset` of a key of a dynamic zone meets the refusal of a hand edit. A `Set` of
  the same key gets the same answer in both cases.
- **The fuzz targets never panic** in a bounded smoke run of 60 seconds each. For `setting_write`,
  an answer that is `Ok` reads as TOML, with the setting at the value sent or gone after an
  `Unset`. For `settings_body`, each member of a body is one change, at the name sent, with a
  value that reads back as the value sent.

## References

- `02-session-and-node.md` - `name` of `node.toml`, which has no `default` in the schema, and
  `GET /api/info`.
- `05-blocking-and-clients.md` - the routes of `blocking.toml` and `clients.toml`, which take the
  rules, the arrays of tables and the dry run from here.
- `03-config-store-and-api/02-config-files.md` - the files and their checks.
- `03-config-store-and-api/04-command-write-path.md` - `Set`, `Batch` and `submit_if_changed`.
- `03-config-store-and-api/07-hot-reload.md` - the settings that wait for a restart, and the
  preflight.
- `03-config-store-and-api/09-http-api.md` - `PATCH`, `PUT` and the open task of arrays of tables.
- `07-dnssec-validation/05-clock-sanity-gate.md` - the grace window.
- `09-authoritative-zones/07-zone-types.md` - `PATCH /api/zones/{id}`.
- `docs/99-reference/admin-portal-gaps.md` - gaps C3, C4, C5, C6 and C7.
- ADR-005 (the command write path), ADR-013 (generations), ADR-014 (hand edits), ADR-025 (the
  socket), ADR-087 (the zone routes).
- The console: `docs/04-server/01-forms.md`, console ADR-016, ADR-022 and ADR-023.
- [OpenAPI 3.1.0](https://spec.openapis.org/oas/v3.1.0) sections 4.8.24 and 4.9.
- [JSON Schema Validation 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation).
- [RFC 7396](https://datatracker.ietf.org/doc/html/rfc7396) section 2 - JSON Merge Patch.
