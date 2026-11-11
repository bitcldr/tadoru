# Blocking and Clients

Tracked in [#360](https://github.com/Tadoru-DNS/tadoru/issues/360).

## What

The API reads and writes `blocking.toml` and `clients.toml`, the way it reads and writes
`server.toml`. A write to one of the two files that the running generation does not hold creates
the file. Four more answers come with it:

- `GET /api/clients` gives the addresses, the subnets and the listening addresses that pick each
  client, and the file as the server runs it.
- `POST /api/blocking/refresh` reads every blocklist source in one request.
- `GET /api/blocking/search` says what the blocking test does with one name for one client: which
  rule decides, in which list, for which group, and the other rules that cover the name.
- The command line changes the two files on a running server, as it changes `server.toml`.

This file covers the console requests C1 and C11 of `docs/99-reference/admin-portal-gaps.md`, the
refresh of every source, the addresses of each device, and E6.

## Why

The blocklists page and the devices page of the console are read-only (console ADR-007). No route
writes a source, a rule, a client or a group. So a person opens a shell on the machine to add a list
or to name a device. The command line has the same limit: `tadoru config apply blocking.toml` is
refused while the server runs, because no route takes that file (`route_of` in
`tadoru/src/cli.rs`).

A route that writes the file is not enough by itself. `blocking.toml` and `clients.toml` can be
absent from a generation. `validate` in `crates/config/src/command.rs` requires `node.toml` and
`server.toml` alone. Before task 1 of this file, `ReplaceFile` and `Set` refused a file that the
generation did not hold, and only `CreateFile` added one (gap C11). So a first write from the
console failed on a server whose operator deleted `clients.toml`. Task 1 moved the rule into the
applier, as "A file that the generation does not hold" says.

"Refresh all" on the console sends one refresh after the other (console ADR-021). The timer of the
server can start a pass between two of them, and the next refresh then gets 409. A route that holds
the pass for the whole run ends that race.

The devices page cannot link a device to its queries. `GET /api/clients` gives the name and the
group of each client, and not the addresses that pick it.

A person told that a site is blocked asks which list blocks it. The query log answers for a query
that happened. Nothing answers for a name that nobody asked yet, or for another device. The command
line has `tadoru regex-test --running`, which covers the pattern rules alone.

## Spec

No RFC. HTTP follows the rules of `03-config-store-and-api/09-http-api.md`. A change takes
`If-Match` with the revision as the entity tag, `Idempotency-Key`, and `x-csrf-token` with a session
cookie. A failure is a problem document of [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457)
as `application/problem+json`.

## Design

### Every route

| Route                        | Handler role       | Does                                 |
| ---------------------------- | ------------------ | ------------------------------------ |
| `GET /api/blocking`          | `reader_or_socket` | `blocking.toml` as JSON, or its text |
| `PATCH /api/blocking`        | `writer_or_socket` | Changes the settings it names        |
| `PUT /api/blocking`          | `writer_or_socket` | Replaces the file with the body      |
| `POST /api/blocking/check`   | `writer_or_socket` | A dry run of a change of the file    |
| `GET /api/clients`           | `reader_or_socket` | The clients, groups and selectors    |
| `PATCH /api/clients`         | `writer_or_socket` | Changes `client` or `group`          |
| `PUT /api/clients`           | `writer_or_socket` | Replaces the file with the body      |
| `POST /api/clients/check`    | `writer_or_socket` | A dry run of a change of the file    |
| `POST /api/blocking/refresh` | `writer`           | One pass over every source           |
| `GET /api/blocking/search`   | `reader`           | What the test does with one name     |

The routes of the two files carry the tag `configuration`, apart from `GET /api/clients`, which
keeps its tag `clients`. The refresh and the search carry `blocking`. `reader` is any role, and
`writer` is `operator` or `admin`. `_or_socket` means that the kernel's
peer credential proves an operator on the Unix socket. ADR-025 admits it for `/api/server` and
`/api/node`, and the comment above `clients` in `crates/api/src/routes.rs` reads ADR-025 as those
two paths alone. So the eight routes of the two files need their own extension, in the shape of
ADR-031 and ADR-087: ADR-093. Its reason is the command line: `tadoru config apply`,
`config edit` and `config show` of the two files against a running server. The refresh and the
search have no command of the command line, so they take a credential on the socket too. A later
command that needs one of them brings its own decision.

Each route is in `routes::router`, in `PATHS`, and in the OpenAPI document with a
`#[utoipa::path]` that names every answer below. A route of this file that changes a type of the
document leaves `info.version` alone: it moves once for the phase, at the last task of the phase
that changes a type.

No probe of the console names these routes, because the console has no design for them yet. The
names follow the resources of `09-http-api.md`: `/api/blocking` is the resource that it reserved
for `blocking.toml`, and `/api/clients` for `clients.toml`. The sections of the refresh and of the
search say why their names were chosen.

### The answers that every change of the two files shares

The shared functions `patch_file`, `replace_file`, `dry_run::check_file` and `file_text` take the
file as `SettingsFile`, an enum of the four files that a route reads and writes whole. So the path
of a payload comes from the route, and never from the body.

Each change route answers as `PATCH /api/server` does today, and each answer is a declared response
of its `#[utoipa::path]`. A 200 is `application/json`, and every other answer is a `Problem` as
`application/problem+json`:

| Status | Body      | When                                                |
| ------ | --------- | --------------------------------------------------- |
| 200    | `Applied` | Applied, with the revision it became                |
| 400    | `Problem` | A body or a header this cannot read                 |
| 401    | `Problem` | No credential, or none this server knows            |
| 403    | `Problem` | A role that cannot change, or no forgery token      |
| 409    | `Problem` | A stale revision, or a change already refused       |
| 415    | `Problem` | A content type that this route does not take        |
| 422    | `Problem` | A setting or a file that the server cannot use      |
| 429    | `Problem` | Too many failed attempts with this credential       |
| 500    | `Problem` | Recording the change failed                         |
| 503    | `Problem` | `still-writing` past `WRITE_TIMEOUT`, or `stopping` |

The change headers are `If-Match` (optional, the revision as an entity tag), `Idempotency-Key`
(optional) and `x-csrf-token` (required with a session cookie). `Applied` is the type of
`03-settings-forms.md`, which carries `waits_for_restart`. Neither file has a setting that waits for
a restart, so it is false here.

### `GET /api/blocking`

- **Request:** no body. `Accept: text/plain` asks for the text. Any other `Accept` asks for JSON.
- **200, `application/json`:** `config::raw::Blocking`, built from the running snapshot by the
  `From<&Blocking> for raw::Blocking` that exists. Every setting, every `[[source]]`, `[[block]]`,
  `[[allow]]` and `[[regex]]`, and the notes. Header `ETag`.
- **200, `text/plain; charset=utf-8`:** the text of the file in the running generation, through
  `file_text_at` at the revision of the one snapshot that the handler reads, with its comments.
  Header `ETag`. A generation that does not hold the file answers empty text with the `ETag`,
  because an absent file is the empty file. So `tadoru config edit` starts from the empty text with
  the revision to send in `If-Match`. `file_text` keeps its 404 for every other file.
- **401, 429:** as above. **500:** the text alone, where the file of the running revision cannot
  be read, with the way out that `file_text_at` gives. The JSON comes from the running value and
  not from the disk, so it answers 200 where the copy on disk is damaged, as `GET /api/server`
  does.
- **The schema:** the component `Blocking`, and `BlockingSource`, `BlockingEntry` and
  `BlockingRegex` for the entries, named for the file so that a generic name such as `Entry` stays
  free. `id` of a source, `name` of an entry and `pattern` of a regex are `required`, through
  `Rule::required` of `config::rules`. The one of `url` and `path` that a source needs is in the
  description of both, because a keyword of the schema here cannot say it.

### `PATCH /api/blocking` and `PATCH /api/clients`

- **Request:** `Content-Type: application/json`. The body is an object of keys of the file. The
  schema of the body is `config::raw::Blocking` and `config::raw::Clients`, with every field
  optional, as `config::raw::Node` is the body of `PATCH /api/node`.
- **Work:** `patch_file`, as for `server.toml`. A scalar becomes one `Set`. The arrays of tables are
  `source`, `block`, `allow` and `regex` in `blocking.toml`, and `client` and `group` in
  `clients.toml`. Each one follows the rules of `03-settings-forms.md`: the array sent whole
  replaces the array, written as blocks, with the comments of each block kept with it. A body that
  names several keys becomes one `Batch` and one revision.
- **Answers:** the shared table. A key that the file does not take is 422, because the raw types
  deny unknown fields.

### `PUT /api/blocking` and `PUT /api/clients`

- **Request:** the whole file as the body, in any content type, as `PUT /api/server` takes it.
  `problem::text_of` checks no type, because `curl --data-binary @file` sends a form type, so the
  route declares no 415. A body labelled JSON is read as TOML and refused with 422. A body that is
  not UTF-8 is 400 `unreadable-body`.
- **Work:** `replace_file`. It becomes one `ReplaceFile`, and the generation holds the body byte for
  byte.
- **Answers:** the shared table, without the 415.
- **An absent file and an empty body.** A `PUT` of the empty body on a generation without the file
  adds an empty file, with one revision, while an `Unset` there adds nothing. A replace says "the
  file is this text", and the operator wrote that text as the file. An absent file and an empty one
  read the same, but they are two states on purpose: task 1 chose that a change of one setting adds
  no file where none is needed, and a replace names the file whole.

### `POST /api/blocking/check` and `POST /api/clients/check`

The dry run of `03-settings-forms.md`, which says that the routes of the two files take it.

- **Request:** a JSON object as `PATCH` takes it, or the whole file as `text/plain` as `PUT` takes
  it. `If-Match` and `Idempotency-Key` are read as a save reads them (DRY-001 in
  `03-settings-forms.md`). So a key that names a change answers with its outcome, and the repeat of
  a refused change gets the 409 `already-refused` of the save.
- **Work:** `ConfigManager::check`, which records no row and takes no revision.
- **Answers:** 200 with `CheckedChange` as `application/json`, and the 400, 401, 403, 409, 415, 422, 429,
  500 and 503 of the shared table, with `still-checking` for the 503.

### The rules of the two files in the schema

`03-settings-forms.md` gives each setting its default, its limits and its closed choices in the
schema, through a table of rules for each file. Its task 3 wrote `Blocking::RULES` for the ranges
of `blocking.toml`, and `Blocking::DOCUMENTED_RANGES` is gone. No component of the schema holds
`blocking.toml` yet, so the rules reach no schema. This file gives `Blocking::RULES` a rule for
every other setting of `blocking.toml`, from the checks of `blocking.rs`, and holds it to
`raw::Blocking` both ways. It writes the rules of each table of `clients.toml` from the checks of
`clients.rs`. They hold the
bound of 256 clients and of 64 groups, and the alphabet and the length of a name. They hold the
closed words of `mode` and `private_relay` too. The test of `03-settings-forms.md` that holds the
schema to the checks covers both files.

### A file that the generation does not hold

The rule sits in the command applier, under its lock, and not in the handler.

Where the generation does not hold `blocking.toml` or `clients.toml`, `apply_payload` treats that
file as present and empty:

- `Set` of such a file starts from empty text and goes through `edit_text`. It writes a setting of
  one value as a line with `set_in_text`, and an array of tables as blocks (ADR-092). Where the
  edit writes something, the file joins the generation with the scope that its name gives
  (`scope_of`). A `Set` of an empty list leaves the text empty, so no file joins and no revision
  is spent.
- `ReplaceFile` of such a file adds it.
- `Unset` of such a file is no change: every setting is at its default already, and no file joins
  the generation. It gets the refusals of the present file: a key that `blocking.toml` does not
  take is refused, and so is a key that `clients.toml` does not take, since task 3 gave that file
  its rules. The plan pass of task 1 chose this, because an `Unset` that adds an empty file spends
  a revision on nothing.
- `CreateFile` and `DeleteFile` keep their rules. Every other path keeps the refusal of today: a
  zone file still needs `CreateFile`, and a typing mistake in a path is still refused.

The reason is the storage layout: an absent file of either name means every default
(`00-project/05-storage-layout.md`), so an edit of it is an edit of the empty file. The applier
decides under its lock, so two writers that race see one outcome. The other way was a handler that
reads the generation and picks `CreateFile` or `ReplaceFile`. That way leaves a race between the
read and the lock. A second writer then gets a refusal about a file that the caller never saw.

`node.toml` and `server.toml` are not in the rule. `validate` refuses a generation without them, so
no running generation lacks them.

`03-config-store-and-api/04-command-write-path.md` gains a paragraph that says so, in the commit of
the task. The watcher is not changed: a file that an operator adds by hand arrives as `CreateFile`.

### `GET /api/clients`

- **Request:** no body. `Accept` as for `GET /api/blocking`.
- **200, `application/json`:** `ClientPolicy`, with `ETag`. Its fields are below.
- **200, `text/plain; charset=utf-8`:** the text of `clients.toml`, with `ETag`, and empty text for
  an absent file, as for `blocking.toml`.
- **401, 429:** as above. **500:** the file of the running revision cannot be read.

`ClientPolicy` keeps every field that the console reads today, and gains two things.

`ClientRow` gains the selectors that pick the client, as the running revision holds them:

| Field        | Holds                                                       |
| ------------ | ----------------------------------------------------------- |
| `addresses`  | The exact addresses, sorted, such as `192.168.1.20`         |
| `subnets`    | The prefixes, longest first, such as `192.168.20.0/24`      |
| `arrived_on` | The listening addresses of this server that pick the client |

Each one is empty for the `default` client, which is every query that no selector picks. The three
come from `tadoru_core::Clients`, which gains `Clients::selectors(id) -> Selectors`. The table holds
them in two maps and a vector, so the method walks them once for each client. A table holds 256
clients at most.

`ClientPolicy` gains `file: config::raw::Clients`, which is required. It is the file as the running
revision holds it, in the shape that `PATCH /api/clients` takes back. The route reads the text of
`clients.toml` in the revision of the snapshot with `ConfigManager::file_of`, as the text answer
does. It parses the text as `raw::Clients`. A conversion from the checked file cannot give it:
`GroupConfig::entries` holds the compiled rules of a group, and not the names as the file wrote
them. A generation without the file gives the empty `raw::Clients`, which is the same content. A
file that cannot be read or parsed answers 500, as the text read does. A partial answer lets a form
save an empty `client` array over every client.

The policy fields stay, because they answer what a query gets. `file` answers what the file says.
The two differ in three places. The policy view lists `default` as a client. It names the group of a
client that names none. It counts the entries of a group, and the file lists them.

So the devices page links a device to the query log with `client=<address>` where the device has one
address. For any device, `06-query-log.md` adds the filter `client_name`.

### `POST /api/blocking/refresh`

One pass over every source, now. The path is not under `/api/blocking/sources/`, because a source id
can be `refresh`, and `/api/blocking/sources/refresh` then reads as a route about that source.

`blocklist_sources::Refresher` gains `all(self: &Arc<Self>) -> RefreshedAll`, beside `one`:

1. It takes the pass guard with `try_hold`, once, for the whole run. A pass that runs already, of
   the timer or of a refresh of one source, answers `Busy`. The timer waits for the guard with
   `hold`, so it cannot start a pass in the middle of the run. It takes the guard before it reads
   the revision and the sources, so after the wait it sweeps the revision that runs then. A waiter
   in `hold` gets the guard before a later `try_hold`, so a run asked for as the last one ends
   answers `Busy`, and the timer goes first.
2. It reads the ids of the sources from one snapshot, in the order of `blocking.toml`.
3. It runs the pass of one source for each id, one after the other, as the sweep does. Each takes
   its own snapshot, as today. A source that fails does not stop the run, and its record says what
   happened. Each source gets one of these outcomes:
   - `ran`: the pass ran, with its record.
   - `superseded`: the id, the inputs, the origin or the limits of that source changed while its
     pass ran, so nothing was kept for it. The run goes on with the next source.
   - `removed`: the running revision no longer names the id (`Refreshed::Unknown`), before its
     pass or during it. The run goes on.

   So a source whose settings change before its turn runs under the new settings, and one whose
   settings change during its pass is `superseded`. Two sources with the same body are named as
   such in their records, as in a sweep, because every body of the run is fresh.
4. A source that the revision gains during the run is not read. The timer reads it.
5. It moves no due time, the same as `one`. A refresh that somebody asks for is extra.

The run owns its permit inside a task of its own, as `one` does. So a caller that goes away does not
stop a run in the middle of a publish. A panic inside the run ends that task, and the route answers
`pass-failed`. The sources before the panic keep what their passes did, and
`GET /api/blocking/sources` shows them.

- **Request:** no body. `x-csrf-token` with a session cookie. No `If-Match`: the run reads the
  sources of the revision that runs. A body past the 16 KiB of the guard is 413, and a smaller one
  is ignored.
- **200, `application/json`:** `RefreshAll { sources: Vec<SourceRun> }`, with no entity tag, as for
  the list of the sources (ADR-099 point 2). The plan named the `ETag` of the revision after the
  run, which that ADR rules out. `SourceRun` holds `id`, `outcome`, `attempt` and `report`.
  `outcome` is `SourceRunOutcome`, a schema enum of `ran`, `superseded` and `removed`.
  `attempt: Option<LastAttempt>` is the record that this run's pass wrote, for `ran` alone. It comes
  from the run and not from a store, so it is the run's own whatever a later pass writes. The
  maintainer chose it, after the plan pass found nothing else that ties the answer to the run.
  `report: Option<SourceReport>` is the row of `GET /api/blocking/sources` when the answer is built,
  for a source that the revision still names, and never for `removed`. The run frees the pass
  before it answers and the timer goes first, so a later pass can already show in it.
- **202, `application/problem+json`:** `pass-running`. The run outlasted `WRITE_TIMEOUT`. This
  request started it, and it goes on. `GET /api/blocking/sources` says what it did. With several
  sources behind URLs this is a common answer, and the console reads the list again.
- **409, `application/problem+json`:** `pass-running`. A pass runs already, so this request started
  nothing.
- **500, `application/problem+json`:** `pass-failed`. A pass inside the run panicked. The sources
  before it keep what their passes did. The timer is a task of its own, so it goes on. Where the
  same fault reaches the timer's sweep, that task ends, and the routes answer 503 until a restart.
- **503, `application/problem+json`:** `blocking-not-running`. No task keeps the lists current. It
  is checked before the pass guard, so a stopped task is never a 409.
- **401, 403, 429:** as on every change. The socket's word counts for nothing here (ADR-093).

The log line names the caller, as for a refresh of one source (ADR-031). It is not a command of the
write path, so it writes no audit row. ADR-031 bounds the refresh routes by the pass guard and not
by a rate, and that holds here: a caller who asks twice at once gets 409 the second time. One run
asks each publisher once.

### `GET /api/blocking/search`

What the blocking test does with one name for one client. The name follows the "Search lists" tool
of the console page map.

- **Request:** no body. The parameters:

| Parameter     | Holds                                                                |
| ------------- | -------------------------------------------------------------------- |
| `name`        | The name, in ASCII. An internationalized name is sent as its A-label |
| `client`      | An address. It picks the client as a query from it does              |
| `client_name` | A name from `clients.toml`, or `default`                             |
| `qtype`       | A type by name or number, `A` by default. A pattern rule reads it    |

Exactly one of `client` and `client_name` is required. An address picks the client by its exact
addresses and its subnets, in the order of `Clients::of`. An `arrived_on` selector needs the
listener that a query came to, which a search has not got, so a search does not read it. A name
picks the client and its group, and has no address for `bypass`.

- **200, `application/json`:** `Search`:

| Field      | Holds                                                            |
| ---------- | ---------------------------------------------------------------- |
| `name`     | The name, as the server read it                                  |
| `qtype`    | The type, as its number                                          |
| `client`   | The name of the client, and `default` where no selector picks it |
| `group`    | The group of that client                                         |
| `bypass`   | `listed`, `not-listed` or `not-tested`                           |
| `policy`   | `applied`, `bypassed`, `disabled` or `group-off`                 |
| `decision` | `blocked`, `allowed` or `unlisted`: what the rules answer        |
| `by`       | The rule that decided: `action`, `origin`, `list`, `rule`        |
| `matches`  | The rules that cover the name, each with its `effect`            |

- **400:** a parameter that this cannot read, or both or neither of `client` and `client_name`.
- **404:** `no-client`, a `client_name` that the running revision does not name.
- **429:** `search-busy`, with `Retry-After: 1`, where a search runs already. And the 429 of the
  credential limit.
- **503:** `search-unavailable`, where nothing answers the channel, or the answer did not come in
  `WRITE_TIMEOUT`.
- **401:** as on every route.

`by` is absent for `unlisted`. `bypass` is `not-tested` for a search by `client_name`. `policy` is
then what the query path gives the client where its address is not in `bypass`: the switch and the
group are still known. `policy` uses the words of the query log, so the search and the log read the
same.

`decision` is the answer of the rules even where `policy` says that they did not run. Blocking can
be off for a person. That person still wants to know what blocks the name after blocking is on.
`policy` says what a query gets now.

`matches` holds a bounded set, in the order of the test. Each tier and each source of the
group gives the allow rule and the block rule that cover the name, as each set finds it.
For the patterns, it holds the first pattern rule of each action. `blocklist::Rules` answers one
rule for each set, so a second rule of one set that also covers the name is not listed. The tiers
are the group entries and the baseline entries. A source that the group does not use is not read,
because it decides nothing for this client. So `matches` holds at most two entries for each tier
and each source of the group, and two for the patterns.

Each entry has `action` (`allow` or `block`), `origin` (the words of `block_origin`: `source`,
`baseline`, `group`, `regex`, `canary`, `private-relay`), `list`, `rule` and `effect`:

| `effect`    | Means                                                                      |
| ----------- | -------------------------------------------------------------------------- |
| `decides`   | This rule is `by`                                                          |
| `cancelled` | A block that an allow of its own source cancels                            |
| `cancels`   | An allow of one source that cancels the block of that source, and not `by` |
| `unused`    | Every other entry: the test reads it, and it changes nothing               |

`matches` gives each entry exactly one effect, by the first row of the table that holds for it. So
the four cover every entry. Exactly one entry `decides` where `decision` is not `unlisted`, and it
equals `by`. Take source-scoped exceptions: source A's allow cancels source A's block, and source
B's block then decides. `matches` lists A's allow as `cancels`, A's block as `cancelled`, and B's
block as `decides`. A block of a source read after the block that decides is `unused`. Where an
allow decides, every block is `unused`, apart from a block that its own source cancels.

The search tests the name asked. It does not resolve the name, so a block that a CNAME target causes
(`04-blocking-and-first-deploy/08-cname-cloaking.md`) is not in the answer. The query log row of
such a query holds `block_name` and `chain` for it. The schema text says so.

#### It asks the query path

The answer must be what the query path does, so it uses the functions of the query path. `api` must
not depend on `pipeline` (`00-project/01-architecture.md`). So the request travels over a channel to
a task of the binary, as the cache routes do (`06-advanced-cache/04-cache-api.md`).

- `pipeline` turns `hit_of` into `judged(name, qtype, group, blocking, held) -> Judged`, with
  `Judged::Blocked(Hit)`, `Judged::Allowed(Hit)` and `Judged::Unlisted`. `hit_of` becomes
  `judged(...).blocked()`, so the query path and the search share one function. The allow hit that
  `hit_of` drops today is what `Allowed` keeps.
- `blocklist::matches(entries, sources, key) -> Vec<Match>` sits beside `blocklist::decide`, and
  walks the tiers and the sources in the order of `decide`. It marks each match with its effect by
  the same rules that `decide` applies. A property test holds the `decides` entry of `matches` to
  the hit of `decide` for random tiers, sources and scopes.
  `matches` reads the sets alone, because the patterns live in `pipeline`. So `search` adds the
  two pattern entries, with the origin `regex`, in an entry type of its own. Where an allow pattern
  decides, the block that `matches` marked `decides` becomes `unused`, as the table says.
- `DnsService::search(&self, ask: &SearchAsk) -> Searched` runs the steps of `blocked` in its
  order: `bypass` where it has an address, the group switch `blocking`, the built-in names, then
  `judged`. It reads the setting `enabled` and the switch with `blocking_off_at`. That function
  writes nothing. `blocking_off` writes an expired timed disable back to `On`, and a read route
  writes nothing.
  It reads the compiled sets once, from the same pointer that a query holds.
  It tests the rules alone. A name that the server answers from a branch of its own before the
  rules, such as a name under `resolver.arpa`, gets the answer of the rules, not that branch. The
  search does not apply the recursion access list or the refusal of `AXFR` and `IXFR` either, so
  a client that the server refuses, or a transfer type, still gets the answer of the rules.
- `api` gains `SearchControl`, a channel of depth 1 and one permit, in the shape of `CacheControl`.
  The handler takes the permit with `try_acquire_owned`, and answers 429 `search-busy` where it is
  taken. So no queue of waiting searches builds up. `ApiState::search` is `None` where nothing
  answers, and the route then answers 503.

### The command line

`route_of` in `tadoru/src/cli.rs` maps `blocking.toml` to `/api/blocking` and `clients.toml` to
`/api/clients`. So `tadoru config apply`, `config edit` and `config show` work on a running server
for both files, by the rules of ADR-025 points 5 and 6. `config edit` of an absent file starts from
the empty text that the text read gives.

### What this file does not do

- A route that writes the list file of a source with `path`. That file is not a file of settings.
  `tadoru blocklist import` keeps that job (gap C10).
- Routes for one entry, such as one `[[block]]` line. The console reads the file, changes the array
  and sends it back with `If-Match`. A route per entry is a second write path for the same file.
- A search across every source, including the sources that no group uses.
- Commands of the command line for the refresh of every source and for the search.

## Tasks

Tasks 1, 4 to 7 and 10 to 12 are what an exit criterion needs: "Routes read and write
`blocking.toml` and `clients.toml`, and they create a file that the generation does not hold yet".
Each task that adds a route or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. It changes the manual page that names
the route too. Each task compiles and passes the full checks on its own.

- [x] `apply_payload` treats an absent `blocking.toml` or `clients.toml` as empty: `Set` starts from
      empty text and `ReplaceFile` adds the file. Tests of each payload on each kind of file, a zone
      path still refused, and a race of two writers. The paragraph in
      `03-config-store-and-api/04-command-write-path.md`.
- [x] `Blocking::RULES` for every setting of `blocking.toml`, not its ranges alone, in the
      mechanism of `03-settings-forms.md`: the rules of one source, one block or allow entry and
      one regex, `Same::Blocking`, and the arrays of tables of the file in the write path, with the
      test that holds the rules to the checks. This gives the exit criterion of the schema its
      third file.
- [x] The rules of `clients.toml`, of one client and of one group, `Same::Clients`, and the arrays
      of tables of the file in the write path, with the same test. `check_known` and
      `names_a_table` take the file, so an unknown key of `clients.toml` is refused.
- [x] The shared part, with no route: `patch_file`, `replace_file` and the dry run take the file
      that they serve, and read a body as `raw::Blocking` or `raw::Clients` for those two files. The
      text read of an absent file of the two answers empty text. Unit tests of each body.
- [x] `GET /api/blocking`, with the socket of ADR-093.
      `manual/blocking.md`.
- [x] `PATCH /api/blocking` (needs the arrays of tables of `03-settings-forms.md`).
      `manual/blocking.md` and `manual/troubleshooting.md`.
- [x] `PUT /api/blocking`. `manual/blocking.md`.
- [x] `POST /api/blocking/check` (needs the dry run of `03-settings-forms.md`).
      `manual/blocking.md`.
- [x] `tadoru_core::Clients::selectors`, with the property test of the selectors below.
- [x] `GET /api/clients` gains `addresses`, `subnets`, `arrived_on` and `file`, the text answer, the
      500 for a damaged file, and the socket. The comment above `clients` in
      `crates/api/src/routes.rs` changes with it. `manual/clients.md`. (#339)
- [x] `PATCH /api/clients`. `manual/clients.md` and `manual/troubleshooting.md`.
- [x] `PUT /api/clients`. `manual/clients.md`.
- [x] `POST /api/clients/check`. `manual/clients.md`. (#337)
- [x] `tadoru config apply`, `config edit` and `config show` for the two files on a running
      server, after the six routes of the two files, with `manual/cli.md`.
- [x] A refresh pass runs in a task of its own that holds the refresh permit, so a caller that goes
      away or a pass that panics frees it, and the timer takes the permit before it reads the
      revision. A refresh of one source keeps its behavior.
- [x] `Refresher::all`, with the timer held off for the whole run and each of the three outcomes.
- [x] `POST /api/blocking/refresh`, `RefreshAll`, `SourceRun` and `SourceRunOutcome`, with no
      socket (ADR-093). Every answer but the panic and the 202 is tested on a real `Refresher`.
      `manual/blocking.md` and `manual/troubleshooting.md`. (#338)
- [x] A `test-support` feature of `blocklist-sources` that makes a pass panic or wait. With it, a
      test of the 500 `pass-failed` of `POST /api/blocking/refresh`: the sources before the panic
      serve, the pass is free, and the timer runs. A test of the 202 after `WRITE_TIMEOUT`, where a
      second request answers 409 until the run ends. A test of `superseded` and `removed` in the
      answer.
- [x] `judged` in place of `hit_of`, with no change of behavior: every test of the blocking test
      passes unchanged.
- [x] `blocklist::matches` with its effects, and its property test against `decide`: each entry has
      one effect, and the hand-written table of the scoped example holds.
- [x] `DnsService::search`, with a test that `by` agrees with the query path for every origin.
- [x] Tests of `DnsService::search`: a timed disable that ended stays as it was, a search by name
      does not test `bypass`, an allow pattern that decides leaves the block `unused`, and a client
      that an `arrived_on` selector picks is not the client of a search by address.
- [x] The answer of the blocking search in `api`: `SearchControl`, `SearchAsk`, `Searched` and the
      schema types `Search`, `SearchRule`, `SearchMatch`, `SearchBypass` and `SearchDecision`, with
      `Effect::word`. Tests of the JSON of each answer. No route yet.
- [x] `GET /api/blocking/search`: its parameters, its row of the guard and `ApiState::search`,
      tested on a task of the tests. The binary holds `None`, so the route answers 503
      `search-unavailable` until the next task. `manual/api.md`.
- [x] The task of the binary that answers `SearchControl` from `DnsService::search`: the
      conversion, a search that panics, the end of the task, and the wiring.
      `manual/blocking.md` and `manual/troubleshooting.md`. (#343)
- [x] The console uses the routes: the edit controls of the blocklists page and of the devices page,
      "Refresh all" on the new route with a console ADR that supersedes console ADR-021, and the
      search page. The pin of `01-console-listener.md` moves to a console release that has them
      (needs the release workflow). Built from `console/` since ADR-351: the server embeds the
      console of the same checkout, which has all of them.
      - The pin `0.1.0-alpha.2` has the edit controls of the blocklists page and "Refresh all" on
        the new route (console ADR-044). It still reads the devices without an edit, and it has no
        search page. Both console tasks landed on 2026-11-05 and 2026-11-06 (the edit of the
        devices, and the Search lists page), so this line waited only for a console release that
        has them and for its pin. ADR-351 removed the pin, so a build from `just build-all` holds them.

## Testing

- **A write creates the file.** On a generation without `clients.toml`, `PATCH /api/clients` and
  `PUT /api/clients` each answer 200, and the next generation holds the file with the scope of its
  name. The same for `blocking.toml`. A `Set` of `zones/home/zone.toml` on a generation without it
  is still refused. Break: drop the check of the two names, and the zone test fails.
- **Two writers that race see one outcome.** Two `PUT` requests of different text with no
  `If-Match`, at once, on a generation without the file: both answer 200, and the file holds the
  text of the one that applied last. Neither gets a refusal about a file it did not see.
- **An absent file reads as empty.** The text read answers 200, empty text and the `ETag`, and a
  `PUT` with that `ETag` applies.
- **A read is what the server runs.** `GET /api/blocking` after a `PATCH` answers the new value and
  the new `ETag`.
- **A stale `If-Match` is 409** on every write route and on both check routes, and the file is
  unchanged. A check records no row.
- **The round trip holds.** `GET /api/clients`, then `PATCH /api/clients` with `file.client` as it
  came: the next `GET /api/clients` answers the same clients, groups and selectors.
- **A damaged file is 500.** A generation whose `clients.toml` does not match its manifest makes
  `GET /api/clients` answer 500, and not 200 without `file`.
- **The selectors are the ones that pick the client.** The property test builds a random table and,
  for each selector, an `Observed` identity: a source address and a listener address.
  - An exact address picks its client.
  - An address of a subnet that no exact address and no longer subnet covers picks its client.
  - An `arrived_on` address picks its client for a source address that no selector covers.
  - A case of each kind of shadowing picks the more specific client, which is the control.
- **Refresh all holds the pass.** A refresh of one source during the run answers 409, and a timer
  pass waits until the run ends. Two sources, one unreachable: the answer holds both as `ran`, and
  the reachable one serves its new body.
- **Each outcome of the run.** A source whose URL changes during its pass is `superseded`, and the
  next source still runs. A source that the revision drops is `removed`. A panic in a test pass is
  500 `pass-failed`.
- **The search answers what a query gets.** For each origin, a query for the name from the address
  and the search agree on `block_origin`, `block_list` and `block_rule`. A client in `bypass` reads
  `bypassed`. The same client by `client_name` reads `not-tested`, and still reads `group-off` for a
  group that tests nothing and `disabled` with the switch off.
- **A cancelled block is named.** Source A allows and blocks a name with source scope, and source B
  blocks it: `by` is B's rule, and `matches` holds A's allow as `cancels` and A's block as
  `cancelled`. Every entry of every answer of the test has one effect.
- **A search writes nothing.** With a timed disable that ended, a search leaves the switch as it
  was.
- **A second search is refused, not queued.** With the permit held, the route answers 429 with
  `Retry-After`.
- **A viewer reads and does not write.** A viewer gets 200 from both reads and the search, and 403
  from each write and each check.
- **The socket proves an operator** on the eight routes of the files, and not on the refresh or the
  search. A token on the socket wins over it.
- **Every route is in the schema**, by the test that walks `PATHS`.

## References

- `03-config-store-and-api/09-http-api.md` - the resources, `PATCH`, `PUT` and the socket.
- `03-config-store-and-api/04-command-write-path.md` - the payloads and the applier.
- `03-settings-forms.md` - the rules, the arrays of tables and the dry run.
- `04-blocking-and-first-deploy/02-atomic-list-compilation.md` - the pass guard and the refresh.
- `04-blocking-and-first-deploy/05-client-identity.md` and `06-client-groups.md` - the client table
  and the order of the test.
- `06-advanced-cache/04-cache-api.md` - a route that asks the query path over a channel.
- ADR-025, ADR-031, ADR-087 and ADR-093.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457) - problem details for HTTP APIs.
