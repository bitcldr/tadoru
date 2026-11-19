# Allow and Block Lists

Tracked in [#563](https://github.com/bitcldr/tadoru/issues/563).

## What

This feature adds the list functions of the console of the reference server that Tadoru lacks.
They extend the blocking routes of `10-web-console/05-blocking-and-clients.md`:

- A list file uploads through the API. `PUT /api/blocking/sources/{id}/list` writes the file into
  the config root as `blocklists/<id>.txt`, and adds a `[[source]]` that reads it, in one
  revision. A file of up to 16 MiB fits. `GET` reads the file back, and `DELETE` removes the
  source and its file in one revision.
- A source can allow its names. `action = "allow"` on a `[[source]]` reads every rule of its body
  as an allow rule, which cancels every block for the groups that use the source.
- The console offers a catalog of known lists. `GET /api/blocking/catalog` gives each list of a
  table that is built into the server: its address, its topic, its license, an estimate of its
  size, and what it does.
- Each row of `GET /api/blocking/sources` gives `next_at`, the time of the next read of the
  source.
- `enabled = false` in `blocking.toml` turns blocking off, as a revision that a restart keeps. The
  switch in memory of `04-blocking-and-first-deploy/04-blocking-responses.md` stays as it is.
  Each status, log line and metric names which of the two it reports.
- Gap C10 of `99-reference/admin-portal-gaps.md` closes. `POST /api/blocking/import` reads a file
  of names or of patterns into the operator's own entries, as `tadoru blocklist import` does.
  `GET /api/blocking/export` writes the entries out. `tadoru blocklist import` then works against
  a running server, through the socket.

A list file is the file of a source with a `path`. An uploaded list is a list file at the place of
an upload, `blocklists/<id>.txt`. An allow source is a source with `action = "allow"`. The
operator's own entries are the `[[block]]` and `[[allow]]` names of `blocking.toml`. The setting is
`enabled` of `blocking.toml`, and the switch is the switch in memory of `tadoru blocking disable`.

## Why

The Blocklists page of the console waits for these functions. One exit criterion of
`tadoru-console/docs/07-parity/00-phase.md` asks for four of them: an upload of a list file, an
allow list, a known list from a picker, and the time of the next refresh. Four rows of
`tadoru-console/docs/99-reference/server-requests.md` name the needs:

- "An upload of a list file (11.02)"
- "A source that allows its names, and the time of the next refresh (11.02)"
- "A catalog of known blocklists (11.02)"
- "One switch in `blocking.toml` that turns blocking on and off (11.02)"

Without them:

- A list that is on no web server reaches the server only through a shell. The operator copies
  the file into the config root and edits `blocking.toml` by hand.
- A published list of names to allow can only be typed in as `[[allow]]` entries, 10,000 at most.
  A source today blocks its names, and allows a name only through its own `@@` lines.
- The operator looks up the address of each list somewhere else and pastes it.
- The console cannot give the time of the next read of a list. `interval_minutes` says how
  often, and not at what time.
- Blocking stays off only until the next restart. The durable way is
  `bypass = ["0.0.0.0/0", "::/0"]`, which reads as a rule for some clients, not as a switch.
- `tadoru blocklist import` refuses while the server runs, and no route does what it does.

## Spec

No RFC. HTTP follows the rules of `03-config-store-and-api/09-http-api.md`. A change takes
`If-Match` with the revision as the entity tag, `Idempotency-Key`, and `x-csrf-token` with a
session cookie. A keyed repeat gets its first answer, whatever tag it sends (ADR-099 point 5). A
failure is a problem document of [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457) as
`application/problem+json`, with a stable rule token.

The lines of a list file follow the reader of `04-blocking-and-first-deploy/01-blocklist-engine.md`
and `03-abp-syntax.md`. This feature changes no rule of the reader. It changes what a rule of an
allow source does.

## Design

Crates: `blocklist` for the compile of an allow source and its gates. `config` for the keys
`action` and `enabled`, and for the bound and the digest of a list file. `config` also holds the
catalog and the import of names and patterns. `blocklist-sources` for the pass over a list file,
the load at a start, and the time of the next read. `pipeline` for `enabled` in each path of the
blocking test. `api` for the routes. `tadoru` for the wiring of the snapshot, the metrics, the
warnings and the command line.

Names. `[[regex]]` has the key `action` already, with the words `block` and `allow`. So a source
takes the same key and the same `blocklist::Action`. `zone.toml` says with `enabled` whether a zone
is served, so `blocking.toml` takes the same word. In code: `config::blocking::Source::action`,
`Source::list_digest`, `Source::scope`, `Blocking::enabled`, `config::MAX_LIST_FILE_BYTES`,
`config::catalog::BLOCKLISTS` with `KnownList`, and `config::list_import` for the import that
moves out of the binary. The routes say `list` for the file of a source. `source` is the
`[[source]]` entry, and `body` is the bytes of one read of a source.

### An allow source

```toml
[[source]]
id = "fixes"
url = "https://example.net/lists/allow-common-breakage.txt"
action = "allow"
```

`action` is `block` by default, which is every source of today. With `allow`:

- Every rule that the reader reads from the body allows its name. That is a plain name, a hosts
  line, `||name^` and `@@||name^` alike. A list of names to allow is a list of plain names. The
  reader reads a plain name as a block, so the action decides what a rule does, not the form of
  the line.
- A `$badfilter` line cancels the rule of its name inside the source, whichever side it names.
- The compile puts every rule into the two allow sets of the source. The two block sets stay
  empty.
- The source answers in the first allow tier, as a source with `exceptions = "global"` does today
  (decision 3). So a group that uses the source gets the normal answer for one of its names.
  Another list, the baseline `[[block]]` entries and the group's own `block` names do not change
  that. The built-in answers of `09-bypass-prevention.md` come earlier in the order. These are
  the canary and the Private Relay names, and an allow source does not change them.
- `blocklist::decide` and `blocklist::matches` need no change. `Source::scope()` gives
  `Exceptions::Global` for an allow source and `exceptions` for a block source. Every place that
  builds a `Compiled` takes the scope from it. Four callers read `source.exceptions()` for that
  today, and each moves to `scope()`: `load` and two places of the pass in `refresh.rs`, and the
  offline status in `cli.rs` (review AB-A-028). `exceptions()` keeps the value of the key, for the
  writer of the file and the report.
- `exceptions` on an allow source is refused (`422`). The refusal names the setting `exceptions`
  and the source id in its detail, as each refusal of a source does today (review AB-A-010). The
  key says whose blocks the allow rules of a source cancel, and an allow source cancels every
  block.
- A group uses an allow source the way it uses any source: `sources = "all"`, or its id in
  `sources = [...]`.
- The floor of `min_rules` counts the rules of the action: the unique allow rules of an allow
  source. Today it counts block rules alone (`gate.rs`, `admissible`), which an allow source has
  none of. The words of `TooFew` name the action. The gates of a stored set at a start
  (`admissible_stored`) take the same floor.
- The continuity gate does not change (review AB-A-003). It compares every rule of the four sets
  with the set that serves (`current.len()` and `overlap`), so it already holds an allow source to
  its allow rules. A block source with `@@` lines keeps the numbers of today.
- `Source::inputs()` adds a part `action-allow` for an allow source alone. So the fingerprint of
  every block source stays as it is, and no set on disk is compiled again at the upgrade. A set
  compiled as block never serves as allow, or the other way.

As built in task 3, in `blocklist`:

- `Reading` has `action`, which is `Action::Block` by default. The line reader does not read it.
  A line still answers with the side that it wrote, and `Compiler` moves each rule of an allow
  compile to the allow side. This includes the lines that `Compiler::add` takes. A
  `Line::Cancel` of either side takes out the allow rule of its name.
- `gate::admissible` and `gate::admissible_stored` take the action as an argument after
  `compiled`. `Artifact::compiled` takes the scope in the same way: the compiled set does not
  carry it, and the fingerprint binds it. The floor counts `Rules::rules_of(action)`.
- `Refusal::TooFew` has the field `action`, and its words say "allow rules" for an allow source.
  The record of a block source does not write the field. So `attempts.toml` keeps its bytes for
  a block source, and a record without the field reads as `block`.
- Until task 4, each caller outside `blocklist` passes `Action::Block`.
- The fuzz target `list_compile` holds the oracle exactly, for every body. For each shape, the
  allow sets equal the union of the sets of the block compile, without the names that a
  `$badfilter` line of either side cancels in that shape. The target reads those names itself,
  with `read_each`. Where the body has no `$badfilter` line and no name on both sides, the two
  compiles count the same rules. The counts of the lines are the same for both actions.

The count of rules. Six places count the block rules of a source today. Five count the rules of
the action of the source after this feature, and one stays a count of block rules:

| Place                                                       | Counts after this feature              |
| ----------------------------------------------------------- | -------------------------------------- |
| `serving.rules` of `GET /api/blocking/sources`              | The rules of the action                |
| `blocking_health` in `crates/api/src/routes.rs`             | A source serves where it holds a rule of its action |
| `dns_blocklist_rules`, sampled in `tadoru/src/main.rs`      | The rules of the action, with a label `action` |
| `tadoru blocklist status`, offline, in `tadoru/src/cli.rs`  | The rules of the action, and the action |
| The floor of the gates                                      | The rules of the action                |
| `tests_nothing`, the fast path of `pipeline`                | Block rules, as today                  |

So a working allow source is `ok` in the health, and its metric and its status are not zero.
`tests_nothing` answers a group at once where nothing of it can block, and an allow source blocks
nothing. So a group whose only source is an allow source takes the fast path, and answers as it
does with no source (review AB-A-008).

The exporter of the metrics never drops a series (`main.rs`). A change of the action of a source
leaves the series of the other action. So the sampler writes 0 to the series of the other action of
each source that it samples (review AB-A-020).
`GET /api/blocking/sources` gives `action` on each row. `GET /api/blocking/search` names a rule of
an allow source with the action `allow` and the origin `source`, as it names a global exception
today. `dns_blocked_total` is unchanged: a query that an allow source answers is not a blocked
answer.

As built in task 4:

- `config::blocking::Source` holds `action`, which the check sets to `block` for every source
  until task 5 reads the key. `Source::scope()` gives `exceptions` for a block source and
  `Exceptions::Global` for an allow source. `Source::reading()` takes the action from it.
  `Source::inputs()` does not change yet.
- `load`, the two places of the pass and the offline status build each `Compiled` with
  `scope()`, and the three gates and the offline status pass `action()`.
- The row of `GET /api/blocking/sources` has `action`, the enum `SourceAction` of the schema,
  with the words `block` and `allow`.
- The sampler of the binary is `sample_sets`. It writes `dns_blocklist_rules` with the labels
  `source` and `action`. It writes 0 for the other action of each source that the running
  revision names, from the action that the configuration gives, before it looks for a set (review
  LC-A-001). It writes the count of the action and `dns_blocklist_bytes` only where a set is held
  under the key of the source. So a source with no set under its key keeps the count of its own
  action of before, and a source that a revision removed keeps every value until the process
  ends, as `manual/blocking.md` says. `dns_blocklist_bytes` keeps its one label.
- `tadoru blocklist status` prints the action on a line `action` under `from`, so each line of
  today stays as it was for a block source. A row of a server that sends no `action` prints no
  such line.
- The test of the fast path is in `pipeline`, beside `tests_nothing`, and changes no code there.
  The fast path is not seen from outside that crate: a group that takes it answers as one that
  tests and finds no block.

As built in task 5:

- `raw::Source` has `action`, with the rule of the words `block` and `allow` and the default
  `block`, so the schema of `BlockingSource` gives the enum and the default. The check reads it
  before `exceptions`. A word that is neither is refused with the setting `action` and the id in
  its detail. `exceptions` on an allow source is refused whichever word it holds, with the setting
  `exceptions` and the id, before the word is read, as an answer on an allow rule of a
  `[[regex]]` is.
- `Source::inputs()` adds the part `action-allow` after the version of the reader, for an allow
  source alone. A test holds the fingerprint of a block source, for each `subtree`, `exceptions`
  and `format`, to the literal of the build of task 4.
- `From<&Blocking> for raw::Blocking` writes `action = "allow"` for an allow source and no
  `exceptions` for it, so the text reads back. It writes no `action` for a block source. So
  `GET /api/blocking` gives `null` there, and a file that a route writes back from it keeps no key
  that an older build refuses ("A downgrade", decision 343).
- The blocks that a `PATCH` writes leave `action` of a source out at `block`, even where the block
  of the file wrote the key (`Rule::left_out_at_default`). So a source turned back to block writes
  no `action = "block"`.
- The check reads `exceptions` by its presence, and the blocks leave `exceptions = "source"` out
  at its default. So a `PATCH` checks the entries as sent too, with every key that they wrote,
  before it compares them with the file, and a refusal of them alone is its answer (review
  LK-001). The same request gets the same refusal whatever the file held.
- The pass and `load` needed no change: task 4 had them compile with `reading()` and `scope()`, and
  the fingerprint makes a change of action due at once and leaves the stored set of the old action
  unloaded. `Source::with_action_for_tests` is gone, because a test now writes the key.

### The setting and the switch

`enabled = false` in `blocking.toml` turns blocking off for every client, as a revision. Absent,
it is `true`. Blocking is in force where the setting is `true` and the switch is on. Each place
that reports blocking says which of the three it reports: the setting, the switch, or blocking in
force (decision 4).

**Where the setting acts.** `pipeline::Blocking` gains `enabled`. The binary fills it from the
snapshot where it builds `pipeline::Blocking` today (`tadoru/src/main.rs`, the `blocking:` field of
the policy). Every place that reads the switch reads the setting too, from the same policy snapshot
as the query:

- the question test of `DnsService::blocked`, step 1 of the order of `06-client-groups.md`
- the test of the names in an answer (`08-cname-cloaking.md`)
- the blocking test of the target of a designated resolver under `resolver.arpa`
  (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`)
- the standing of a query under `resolver.arpa`, which the query log writes
- `DnsService::search`, whose `policy` reads `disabled`

So while the setting is false, no rule is tested, the two built-in answers are off, and no answer is
tested. That is what the switch does today. The switch is `DnsService::switch`, and `Policy` is
private, so the function sits on the service (review AB-A-007). Two functions, and each path calls
one of them, so no path can read one state alone:

- `DnsService::blocking_off(&self, blocking: &Blocking) -> bool`: the setting is false, or
  `switch_off()` says off. The four paths of a query call it. `switch_off` writes back a timed
  disable that ended, as before task 6. It runs first, whatever the setting says, so the switch
  keeps its own state. A timed disable can end while the setting is false. The next query then
  writes it back, and not the first query after the setting turns true.
- The line of that write is "the switch is on again: the timed disable ended". It names the
  switch, because blocking can stay off by the setting (review BE-A-001). Task 8 adds to it that
  the setting keeps blocking off, where the setting is false.
- `DnsService::blocking_off_at(&self, blocking: &Blocking, now: Instant) -> bool`: the same with
  `Switch::is_off(now)`, which writes nothing. The search calls it, as it reads the switch today
  (`search.rs`).

**What each place says.**

- The query log writes `policy = disabled` for such a query, the word of the switch. A new word
  needs a migration of `telemetry.sqlite`. `manual/query-log.md` says that `disabled` means the
  setting or the switch, and that the state route tells which.
- `GET /api/blocking/state` keeps `state` and `remaining_seconds` for the switch, and the schema
  text of `state` now says "the switch". It gains `enabled`, the setting of the running revision,
  and `in_force`, `on` or `off`, the two together.
- `PUT /api/blocking/state` changes the switch alone. While the setting is false, an enable answers
  `200` with `enabled: false` and `in_force: off`.
- `/api/health` gives `blocking_disabled`, a `BlockingState`, while blocking is not in force: the
  switch is off, or the setting is false. Today it is there while the switch is off alone. A
  monitor that alerts on the field then sees the setting too, and the field says which state is
  off (review AB-A-006). It does not depend on `blocking`, which is absent where no task keeps the
  lists current.
- `dns_blocking_disabled` keeps its meaning, the switch, and its row in `manual/observability.md`
  says "the switch in memory". A new gauge `dns_blocking_setting_disabled` is 1 while the setting is
  false. The manual says to alert on both. The commit of each revision writes it, the first one
  at a start included, because the setting changes only with a revision. The gauge of the switch
  stays on its clock of ten seconds.
- `tadoru blocking status` prints three lines: the switch, the setting, and blocking in force.
  `tadoru blocking enable` while the setting is false turns the switch on, and then prints that the
  setting of `blocking.toml` keeps blocking off. `disable` and `enable` print the same three
  lines, and the third one names what keeps blocking off. An answer with neither `enabled` nor
  `in_force` comes from a server of an older build, which runs until its restart after an
  upgrade. The command prints the switch and says that the server reports the switch alone.
  A part of the answer that it does not understand is refused after the lines that it can read,
  with a non-zero exit. After `disable` or `enable`, the refusal says that the server took the
  change of the switch (review BE7-A-002).
- The lines that `PUT /api/blocking/state` logs name the switch: "the switch turned blocking off
  for a while", "the switch turned blocking off until an enable", "the switch is on again".
- A start with the setting false writes a warning that names the setting. So does each revision
  that turns it off. The warnings of the switch name the switch. The commit of each revision
  compares the setting with the one that the pipeline ran before it, and the first commit of a
  start has none, so a restart that keeps the setting false warns once. A revision that turns it
  on again logs a line at info, and one that keeps it logs nothing. The line of a timed disable
  that ends while the setting is false says that the setting keeps blocking off (decision 400).
- The key `enabled` reads `true` where the file leaves it out. A JSON read of `GET /api/blocking`
  gives it as a bool, `true` or `false`, as it gives `block_report`, which the table of the routes
  above says (decision 406, which reverses decision 403). A `PATCH` of `"enabled": true` writes
  `enabled = true`, of `false` writes `enabled = false`, and of `null` takes the key out, so the
  default applies. So a whole JSON read sent back with `PATCH`, which an ordinary save of the
  console sends, writes `enabled = true` into a file that left it out. An older build refuses the
  key whatever it says, so step 3 of "A downgrade" takes it out, and `manual/configuration.md`
  says so. A whole file sent with `PUT`, a rollback and a restore keep the file as it is.
- A change made while the server is stopped records the setting and runs no commit: the warning
  comes at the next start. `tadoru config rollback` and `tadoru restore` print a line where the
  revision that they record has the setting false (review BK-C-003).
- The sources stay current while blocking is off. So `enabled = true` blocks at once with fresh
  sets.
- A cluster shares `blocking.toml`, so the setting turns blocking off on every node.

The setting adds no power. `bypass = ["0.0.0.0/0", "::/0"]` does the same today, durably, as
ADR-032 says. The setting gives it a plain name that the console shows as one field. The reason of
`04-blocking-responses.md` for a switch in memory was that a server which comes up with blocking off
is a server that nobody notices. The setting is a revision in the history, and the state route, the
health, its gauge and the log say it.

### The list file is configuration

An uploaded list goes into the config root, as the file of a source with a `path` (decision 1).

- A list file is already a file of the generation today. The walk of the config root takes every
  regular file, and a hand-written `path = "blocklists/ours.txt"` names one. So the generation
  holds it, a backup carries it, a rollback restores it, and a cluster converges on it. An uploaded
  list follows the same rules.
- ADR-022 gives the reason. The list and the source that names it must commit, restore and
  replicate together. A body in the state root has no source to come back from: a restore onto a
  new machine and a node that joins a cluster both lose it.
- The compiled set and its stored body stay state, in `STATE_ROOT/blocklists/`, as today. They
  compile again from the list file with no request to the network.
- A file under `blocklists/` of the config root gets a bound of its own: 16 MiB,
  `MAX_LIST_FILE_BYTES` (decision 2). That is the bound of a master file of a zone. A list file
  holds about 25 octets a name, so 16 MiB is about 600,000 names. Some published lists are larger,
  and they stay sources with a `url`. The other bounds stay as they are: 4 MiB for a list file at
  another place and for each other configuration file, and 16 MiB for a master file of a zone
  (`MAX_ZONE_FILE_BYTES`). The whole set keeps its bound of 256 MiB.
- The stage links an unchanged list file to the one of the generation before it, as it links an
  unchanged master file of a zone (`links_between_generations` in `generation.rs`). So ten kept
  generations hold one copy of a list that did not change. The stage makes a link only where the
  bytes are equal, and the read-back of the stage checks every file. So an edit of the checkout
  never reaches a linked file of a generation.
- A list file can hold bytes that are not UTF-8 (decision 419). The watcher takes such a file as
  bytes, with `Payload::ReplaceBytes` or `Payload::CreateBytes`, where a `path` source names it at
  its `list_path()`, exactly. The names come from the running `blocking.toml` and from the
  `blocking.toml` that the same walk found changed, read as raw TOML, so a refused `blocking.toml`
  does not hide a list that the running source reads (decision 423). A file that is not text and
  that no source names stays out after the first adoption, with its warning. The two payloads
  refuse a file that the server reads as text, a settings file or a file of a zone, and have
  command ids of their own (review LY-P-003).

### A list file serves the bytes of its revision

Today the pass reads a list file from the config root, the checkout. The projection writes a new
generation into the checkout late. First the snapshot is published and the refresher is woken
(`live.rs`, the send of `changed` after the store). Then the projection runs (`command.rs`, the
publish before `project`). So a pass that a revision wakes can read the file of the revision
before. A hand edit that the watcher
refuses is read too. And a start serves a stored set with no look at the file. An upload makes each
of these common.

**The read from the generation (review AB-A-001).** The pass reads a list file from the generation
of its revision, not from the checkout. `ConfigManager::file_of(revision, path)`
reads one file of a revision, and holds its bytes to the digest that the manifest records
(ADR-013). So the bytes are always the bytes of the revision, whatever the projection did.

- The binary hands the `ConfigManager` to `Refresher::new`, beside `Live`. `blocklist-sources`
  already depends on `config`, so no new edge comes.
- The revision is the revision of the snapshot that the pass read its source from: the snapshot of
  the sweep for the timer, and the snapshot of `pass_once` for a refresh that a person asks for.
- The read runs on a blocking thread, as the read of the checkout does today. It stops at the bound
  of the file, 16 MiB under `blocklists/` and 4 MiB elsewhere, below `max_source_bytes`.
- `file_of` answers `None` where the revision holds no file at the path. The pass records
  `unreachable` with the problem "revision N holds no file at <path>". As built in task 12b, it
  tries again at the ordinary interval of the source, because the revision does not change in half
  a minute, and the log warns once (review LA-A-006). The deadline stands for that revision alone,
  so another revision makes the source due at once (review RW-A-002).
- A stale generation (review AB-C-001, Zeus decision 259). The prune of the generations
  (`Generations::prune`) deletes the directory of an old revision and keeps its record in
  `control.sqlite`. So a long sweep can read a revision whose record `file_of` finds and whose
  directory is gone. `file_of` then answers an error of the read, not `None`. After any error of
  the read, the pass compares the revision of its snapshot with `live.revision()`:
  - Where the revision moved, the generation is stale. The pass publishes nothing and writes no
    record. It keeps no deadline of its own. It takes out the deadline of the source, so the source
    is due at once. The sweep reads it again under the snapshot that runs. A refresh that a
    person asks for answers `Superseded`, as after a change of its keys.
  - Where the revision still runs, the error is real. The pass records `unreachable` with the
    error. A fact of the generation waits the ordinary interval, as built in task 12b: bytes other
    than the recorded ones, a file that the manifest does not name, a revision with no record, a
    file past its bound, a link. Its deadline stands for that revision alone, so a rollback that
    brings the same bytes back is read at once. Any other error, such as a busy store, an error of
    the system or a read that did not finish, tries again after the half minute (reviews LA-A-006,
    RW-A-001 and RW-A-002).
  The digest of the source can stay the same across the prune, so the guard of the publish alone
  does not see this case. The rule above does. `kept` in `refresh.rs` is the rule, for the sweep
  and for a refresh that a person asks for alike.
- `tadoru blocklist refresh` with the server stopped reads the list file from the running
  revision too, and takes that revision for its snapshot. With no revision yet, a source with a
  `path` is refused with words that say the first start takes the files and reads the list. The
  pass no longer reads the checkout, so before the first start it has no file to read (task 12).
- The path that the read takes is `Source::list_path()`, the path of the source with each `./`
  step taken out (review AB-A-014). `file_of` answers `None` for a path with a step that is not a
  plain name, and `path_of` keeps `./` today. `origin()` keeps the path as the file writes it, so
  the reports and the records of today do not change. The upload, the read route and the check of
  a shared file compare `list_path()`.
- The walk of the config root by `openat` of ADR-030 no longer serves a list file. The read of a
  generation follows no link and waits on no pipe (`read_recorded`), so the guarantee stays. The
  race of a directory swapped under the checkout goes with the read of the checkout.

So the read never waits for the projection. The pass that an upload wakes reads the bytes of its
revision. The gates and the accept decide whether it publishes them. A hand edit serves only after the watcher takes it as a revision. A projection that fails
changes nothing that serves.

**The digest.** The check of a generation records the SHA-256 of the list file of each source. It
hashes the bytes of the set that it checks, at `list_path()`, once for each path, before the stage
writes the manifest. The stage hashes the same bytes with the same function, so the two agree.
`Source::list_digest()` gives it. A source whose path the set does not hold has none, and a path
that the set holds only in another case is refused, with the spelling of the set (review LP-C-001).
The digest says which file the revision named. It is no proof of the bytes that a pass reads:
task 12 reads the file with `file_of`, which holds it to the manifest, and never takes
`list_digest` in place of that read (review LP-A-004). The start of task 11 takes no `list_digest`
either. It can compare a stored body with the recorded manifest in place of the read, for the
reason that "The start" gives (decisions 427 and 429).

**A path that the watcher skips (review AB-C-004, decision 258).** The walk of the config root
skips some names (`watcher::skipped`). An editor's file is one. No revision holds such a file. Today
the pass reads the checkout, so a source with such a path, such as `.local-list` or `names.tmp`, can
serve rules. With the read from the generation it serves nothing. So the check of `blocking.toml`
refuses a `path` that the watcher skips. The message names the file, and says to rename it and to
change `path` to the new name:

```
blocking.toml, setting path: source home names .local-list, a name that the server skips as an
editor's file, so no revision can hold it. Rename the file, and change path to the new name
```

This is a new refusal of a key of today. "An upgrade" says what it does to a config root of
today. The refusals of a `path` hold for the generation that runs alone, as ADR-349 does for the
lists of proxies (decision 420). A restore takes an earlier generation that names such a path, and
a rollback to it is refused with words that say to choose another revision. A name that matches a
skipped one in another case, a path of `.` steps alone, a path that the zones directory does not
take, and a path that the set holds only in another case are refused too (reviews LP-C-001 and
LP-A-006). A restore checks the paths of the generation that it makes active against its whole
set before it replaces anything, so an archive with a path in another case is refused there, and
the same path in an earlier generation passes (decision 422, review LP-C2-001).

**The publish.** A pass can read file A under revision N, and revision N+1 can bring file B while A
compiles (review AB-P-001). Both guards of a publish, in `pass_once` and in `keep_current`, compare
the id, the inputs, the origin and the limits under `while_current` today. Each also compares
`list_digest` now, through one function of both, `names_as_read`. A pass can read a file that is
no longer the file of the running revision. Such
a pass publishes nothing and writes no record, as a pass after a change of its keys does. The
digest stays out of `inputs()`, so the set of the old file keeps serving until the new one is
compiled.

**The deadline.** A deadline stands for `list_digest` too. A revision with another file makes the
source due at once, so an upload is read by the pass that its revision wakes.

**The start (review AB-P-002).** `load` serves a stored set before the listeners bind. It takes
the `ConfigManager` and the revision that `verified_current` answered, with its `blocking.toml`
from `snapshot_of`. For a source with a URL, it keeps its rules. For a list file, it serves the
stored set only where the list file of that revision is the body of the set (review AB-A-029).
`artifact.record.body` is the blake3 checksum of that body, and `store::held` gives the stored body
only where it has that checksum. The rule is `blocklist_sources::RevisionFiles`, which the offline
status below follows too, so the two cannot disagree (review LS2-C3-002). It decides in one of two
ways (decision 427):

- Where the stored body is in memory, it compares its SHA-256 with the digest of the file in
  the recorded manifest of the revision (`recorded_digests`), and reads no file. A manifest with no
  file at the path serves nothing. The manifest is proof here, and not in the pass of task 12
  (review LP-A-004). A start runs `load` after `verified_current`, which checked every file of the
  generation against that manifest. A pass runs later, and a prune or a damage of the disk can
  change the generation under it. So the pass reads the file with `file_of`. `list_digest` is not
  the proof, because `snapshot_of` reads the generation again with no look at the manifest. A file
  replaced between the check and the snapshot is then what `list_digest` describes (review
  LS2-C2-001, decision 429). Where the manifest does not read, it reads the file.
- Otherwise it reads the file of the revision with `file_of`, and compares
  its blake3 with `record.body`. It reads each path of the set once, so sources that share a
  file cost one read (review LS2-C-001). Each source still compares its own body.

Where the file is not the body, `load` serves nothing for the source and logs why (`NotTheFile`:
no file at the path, a file that does not read, or another body). The first pass then reads the
file again at once, with no request to the network. Both ways run after the fingerprint and the
gates of a stored set, so a set that fails those costs no read. `load` runs each on a blocking
thread. So none of these serves:

- the stored set of the old file, after a crash between an upload and its pass
- a newer stored set, after a rollback to an older file
- the stored set of a hand edit that the watcher refused

The read costs one read of each list file at a start, 256 MiB at most in all. Where each stored
body is on disk, it costs none.

**The offline status (review AB-A-009).** With the server stopped, `tadoru blocklist status`
reported a stored set as `ok` from its inputs and `admissible_stored` alone (`cli.rs`). It takes
the rule of `load` too, through the same `RevisionFiles` over the running revision. So each row is
what the running revision serves (decision 428). The status does not run the check of
`verified_current`. A revision that fails that check stops a start, which says so. The status
reads the `blocking.toml` of the revision and checks its paths against the generation, not the
checkout. A person can put a link in the checkout in place of a list file, or of its directory.
That link is then a waiting edit, and no refusal of the revision (review LS2-C3-001).

The status does not guess what the next start does with a hand edit made while the server was
stopped (reviews LS2-C2-002 and LS2-C2-003). The reconcile of the start can take the edit. It can
also refuse it, for a reason of that file or of another. A refused walk starts the server on the
revision it had. So `RevisionFiles::edit_waits` compares the checkout with the recorded manifest
of the running revision, for `blocking.toml` and for the list file of each source. A damaged file
of the generation then hides no edit (review LS2-C3-003). Where the record does not read, it
compares the checkout with the file of the generation. It reads the checkout with no link followed
and to the bound of the file. A link or a file past the bound is an edit. An edit, a new file and
a deletion each make the two differ. Then the status prints a line on standard error: the hand
edit is waiting, and the next start judges it. It claims nothing from the checkout. With no
generation, nothing runs: a line says that the config root waits for the first start, and a source
with a `path` shows no stored set. A list file of the revision that does not read, where the rule
reads it, gives a line with the reason (review LS2-A-004).

**Reuse (review AB-P-003).** Equal bytes do not mean an equal set: `action`, `format`, `subtree`
and the limits change the compile or its judgment. So no shortcut by checksum comes with this
feature. A stored set serves only with the inputs of the revision (`inputs()`). It also passes the
gates of a stored set with the limits of the revision (`admissible_stored`), at a start as today.

**The gates (decision 6).** The continuity gate and the drift gate stay on for a list file, as
today. The digest proves which bytes a revision recorded. It does not prove that a person meant
them: the watcher can take a file that an editor saved half way. The upload offers the accept of a
smaller list in the same request (below).

### The upload

`PUT /api/blocking/sources/{id}/list` takes the text of a list as its body.

**The request.**

- The body is the text of the list, read as UTF-8 whatever its `Content-Type` says, as
  `PUT /api/blocking` reads its file. So `curl --data-binary @list.txt` works. A body that is not
  UTF-8 is `400 unreadable-body`. A list file that a person writes by hand into the config root
  is not held to UTF-8.
- The body is up to 16 MiB. The route takes the rules of a large body of ADR-150 points 7 and 8
  (review AB-P-016):
  - The guard checks the credential and the role before it reads a byte of the body. So a body
    with no credential gets `401`.
  - The route's row lets it take more than half of its budget, so each upload takes the one place
    of the large bodies, whatever its own size. A second large body waits 1 second, then answers
    `503 busy`. This includes a zone import.
  - A declared length past 16 MiB is `413` before the guard reads the body. A body with no declared
    length is read to one byte past the bound, then answers `413`.
  - The whole body arrives within 10 seconds of the head. The guard reads it before the handler
    runs.
- The query `action` is `block` or `allow`. Absent, a new source takes `block`, and a source that
  exists keeps its action.
- The query `accept` names the checksum of a smaller list, as `list-shrinks` gives it (below).
- `If-Match` takes the revision, and `Idempotency-Key` names the change, as on every change of a
  file.
- `{id}` is a source id: lower case letters, digits and hyphens, 40 octets at most. Another id is
  `404 not-found`, as on the refresh and the accept of a source today (review AB-A-011).

**The identity (review AB-P-004).** What the request asks for names the command of an upload, not
the state that it meets. The zone import does the same (`identity_of` in `zone_import.rs`). The
identity is a payload of four parts:

- the source id
- the SHA-256 of the body in place of the text (`sha256:<hex>`)
- the word of `action`, or its absence
- the checksum of `accept`, or its absence

So a key sent again with another text, another action or another accept names another command,
as for the zone import: the identifier of a key hashes the key with the identity, and only the
record change of ADR-095 answers `key-reused` (Zeus, plan of task 17, Q1). A creation and a
replacement of the same text are one identity. `list_upload::identity::identity_of` builds it as one
`Batch`, with a member for each part that the request names: a `ReplaceFile` of the place with
`sha256:<hex>`, a `Set` named `action` of `blocking.toml`, and a `Set` named `accept` of the place.
Nothing applies this payload. The route submits the batch of the upload under its id.

**The work.** One deadline starts at the head of the request, the deadline of a change (review
AB-P-006). Each step below runs by it:

1. The repeat first. With an `Idempotency-Key`, `list_upload::landing::repeat` reads the ledger for
   the command of the identity. A command that settled answers its first answer, whatever `If-Match` says and
   whatever the state is now (ADR-099 point 5).
2. The cheap checks: the id, the query, and an `If-Match` that does not name the revision of the
   snapshot, which is `409 stale-revision`. With a key, a refusal is recorded under it through
   `ConfigManager::refuse_on`, read by `list_upload::landing::refused`, so a retry gets the same
   refusal, and a try of the key that landed first is answered as a repeat.
3. The check of the list (below), on a blocking thread.
4. The `Batch`, built against the revision that the route read:
   - `CreateFile` of `blocklists/<id>.txt` where that revision holds no such file, and
     `ReplaceFile` where it holds one.
   - Where `blocking.toml` names no source `{id}`, a `Set` of the `source` array with the new
     entry at its end: `id`, `path = "blocklists/<id>.txt"`, and `action = "allow"` where the
     action is `allow`. Where it names the source, a `Set` of the array where `action` changes,
     and no `Set` where nothing in it changes.
   - An upload that turns a source to `allow` also takes `exceptions` out of its entry, because an
     allow source refuses the key (review AB-A-017). The `Set` names the whole array, so the
     revision shows the change. Its entries come from the checked file of the revision, so the
     applier writes every block again, as for a `PATCH` of `source`: the comment lines above each
     block stay, and those inside a block go (ADR-092, decision 470).
   - Before the check of the list, `list_upload::batch::planned` checks the file with the new
     array, as the applier does, without its entries and patterns, which change no source. So a
     65th source is the `422` of the applier before the list is read, and the check gets the
     source and its limits as the new revision names them. It looks at each step of each `path`
     source under the config root, 512 looks at most, so the route runs it on a blocking thread by
     the deadline (review UP-P-004).
5. The submit. The command takes the revision that the route read as its expected revision,
   whether the caller sent `If-Match` or not. So a change that lands between the read and the
   command is a `409`, and the route never writes over it. Every check of a revision applies, the
   bound of 64 sources and the cross-file check of the groups included. A command of the key that
   landed comes first, under the lock, so a repeat that races the request is answered as a repeat
   (reviews UP-P-001 and UP-P-002). `list_upload::landing::Landed` keeps the three outcomes apart
   up to the answer: applied by this request, a repeat, and unchanged.
6. The accept, where the request names one (below).

The deadline. A step that does not finish by the deadline answers `503`. It is `out-of-time`
where the route submitted nothing. It is `still-writing` where the command is submitted and has not
answered. A keyed retry then gets the first answer. A `Charge` of the guard holds the body. Each
blocking task that holds the body or the text keeps a clone of the `Charge`. That includes the
check and the detached writer of the command. So the place of the large bodies stays taken until
the last task that holds the body ends, even where the handler gave up.

**Who owns the file (review AB-P-012).** Source ids are unique, and paths are not. Another source
can read `blocklists/<id>.txt`. Each rule below compares `list_path()`, so `./blocklists/<id>.txt`
is the same file (review AB-A-014).

- A source `{id}` that reads a URL, or a path other than `blocklists/<id>.txt`, is
  `409 source-not-uploaded`: the source reads its list from somewhere else. This rule comes before
  the next one. A path in another case, such as `Blocklists/<id>.txt`, is not the place.
- Where another source reads `blocklists/<id>.txt`, the upload is `409 list-shared`, and the
  problem names that source. An upload never changes the input of another source.
- Where the revision holds a file at `blocklists/<id>.txt` that no source reads, the upload
  replaces it. The revision names the file, and a rollback restores it.

**The check of the list (review AB-P-007).** The route reads the body as the pass reads it. So the
route refuses a list that the pass refuses, before a revision is spent on it.

- `blocklist::Compiler` reads the body with the reading of the source as the revision will name it:
  `format`, `subtree` and the action.
- `blocklist::gate::admissible` judges it with the limits of the source as the revision will name
  them (`limits_for`). Its inputs are these:
  - `current`: the set that serves the source now, read once from the compiled sets that the
    refresher publishes. The key is the key of the source as the new revision names it: its id and
    its `inputs()` after the change of `action` (review AB-A-005). The pass reads `current` under
    that key too. Where no set serves under that key, `current` is the set on disk of the source,
    where it was compiled under those inputs, as the pass falls back to it (review UC-16-002). An
    upload can turn a block list into an allow list. It then has no `current`, so the continuity
    gate does not compare it with the old block set. None for a new source.
  - `declared`: the count that the header of the body declares, read by the same reader of the
    header as the pass.
  - `bytes`: the length of the body.
- The check is advisory. The pass judges the file again after the revision. The two can differ in
  two ways:
  - The limits change in between. The expected revision turns that into a `409`.
  - A pass publishes another set for the source between the check and the pass of the upload, such
    as a refresh that a person asks for. The pass of the upload then judges against that set. Where
    the gate refuses, the source is `refused`, with its numbers, as for any source.
- There is no permit of its own. The place of the large bodies admits one upload at a time.
- The caller says whether the continuity gate runs (`list_upload::check::Continuity`). Task 18
  skips it, because in that commit the gate refuses no upload, and the pass refuses a smaller list
  after the revision. From task 19, a request with no `accept` runs it, and a request with
  `accept` skips it. Every other gate runs in each case.

**A smaller list (decision 6).** Task 19 built this in three steps. 19a: the `409`, the query
`accept` and `422 accept-mismatch`, and an `accept` that lands the file. 19b:
`Refresher::accept_after` in `blocklist-sources`. 19c: the accept pass after the submit, and
`accepted` and `pass_running` in the answer. As built, an accept pass that does not start by the
deadline answers `200` with `accepted: false`, not `202`, because nothing more runs for the
request, and `202` with `pass_running: true` is for a pass that started and still runs (plan of
task 19, 8.1).

Where the continuity gate alone refuses the body, and the request
names no `accept`, the route answers `409 list-shrinks`. The problem carries the numbers of the gate
and `checksum`, the blake3 checksum of the body, in the form that `last_attempt.refused` uses. No
revision is made. The client sends the same request again with `accept=<checksum>`:

- A checksum that is not the checksum of the body is `422 accept-mismatch`.
- With `accept`, the check skips the continuity gate. It still applies the floor, the share of
  unreadable lines, the drift and the byte bounds to the same bytes.
- After the revision applies, the route runs the pass of the source with the accept of that
  checksum. A new function `Refresher::accept_after(id, revision, checksum, deadline)` waits for
  the pass guard with `hold_owned`, by the deadline, where `one` takes it with `try_hold`. The
  guard is owned, so the task of the pass holds it until the pass ends.
- `pass_once` with an accept today needs a record of a refusal of that checksum, and answers
  `NothingRefused` or `NotThatBody` otherwise (`refresh.rs`). The accept pass of an upload can take
  the guard before any pass of the timer refuses the file (review AB-A-004). So `accept_after`
  skips that look at the record: the check of the route was the refusal. It is pinned instead to
  the revision of the upload and to the checksum. It publishes nothing and answers `Superseded`
  where another revision runs, or where the file of the revision does not hash to the checksum.
- Its pass publishes the body with `Limits::accepted`. That lifts four content gates: the share of
  unreadable lines, the floor, the continuity gate and the drift (review AB-A-013). The check of
  the route applied the three other than continuity to the same bytes. The two byte bounds stay.
- Its record is the record of a pass that read and published, as an accept writes today. It
  clears the `refused` checksum of the record.
- As built in 19b: `accept_after` answers `Accepting::NotStarted` where the guard was not free by
  the deadline, with the clock read before the wait and once the guard is held, and
  `Accepting::Started(AcceptPass)` once its pass runs in a task of its own (reviews UA-P-004 and
  UA-P-005). The pass is pinned through the last check of the publish: the revision that runs
  must be the revision of the upload (review UA-P-001). Its body and artifact are written to their
  temporary names first, and renamed only where the set is published, so a pass that is not kept
  leaves the pair on disk as it was (`store::prepare`, review UA-P-002). A file that does not hash
  to the checksum is `Superseded`, with no record (review UA-P-006).
- The pin is checked, and the set swapped in memory, under the lock of the revision that runs.
  The renames and the flush of the directory, or the removal of a pair that is not kept, come
  after the lock, on a blocking thread, while the task of the pass still holds the guard, so no
  other pass writes the pair meanwhile (review UA2-001). Two plans were open: all of it on a
  blocking thread, or this one. This one keeps the lock as short as a swap in memory, and holds no
  file IO under a lock that a thread of the runtime waits for. A crash between the swap and the
  renames leaves the pair from before the accept on disk. Then the next start serves nothing for
  the source, and its first pass refuses the list against that pair, so the accept is asked
  again, as after a stop before the accept.
- A temporary file of a write that a server left at its stop carries the number of that process.
  The pass that removes the files of sources nobody names removes those too (review UA2-A-003).
- Where the pass does not finish by the deadline, the answer is `202` with `ListUploaded`: the
  revision and the command, or `unchanged: true`, and `pass_running: true`, with no `accepted`.
  The pass ends after the answer, and `GET /api/blocking/sources` says whether it published. The
  operator can still accept the body with `POST /api/blocking/sources/{id}/accept`, as for any
  refused body.
- A pass of the timer that reads the file first refuses it and records its checksum. The accept
  pass that follows publishes it, as an accept after a refusal does today.

**The answer (review AB-P-005).** `200` with `ListUploaded`:

- `revision` and `command`, as `Applied` gives them
- `source`, the id, from the identity
- `created`, true where the route added the `[[source]]`
- `counts`, the `SourceCounts` of the check
- `accepted`, where the request named `accept`: true where its pass published the body, and false
  where the pass did not publish it or did not start. `pass_running: true`, with `202`, where the
  pass still runs at the answer

`created`, `counts` and `accepted` come from the run of the request, and the ledger keeps
`Applied` alone. So the answer of a keyed repeat holds `revision`, `command` and `source`, and
`repeat: true` in place of the three. The schema says so.

The same text and the same source as they run (review AB-A-018):

- Without a key, the route makes no revision. The answer is `200` with `revision`, the revision that
  runs, `source`, `counts` and `unchanged: true`, and no `command`. The applier decides it, under its
  lock: the route submits the batch with no key against the revision that it read, and the
  applier answers that it writes what runs in that revision, in a generation that holds to its
  record. The route never answers `unchanged` from its snapshot alone (review UP-P-003). The ledger
  is read before the revision, so an equal request with no key against the same revision that
  landed first is answered as another revision, and that is the `409` of a moved revision: other
  changes can have landed after it (review UP-001).
- With a key, the route records the request as a revision of its own, as ADR-150 point 2 says of the
  zone import. The answer is the full answer, with `unchanged` absent.

**A malformed file.** An upload is a list, read as the pass reads a published list. So a line that
the reader cannot use is counted, not refused. The file is refused whole where a gate refuses it:

| Body                                                    | Answer                                             |
| ------------------------------------------------------- | -------------------------------------------------- |
| A declared length past 16 MiB, or a body past it        | `413 body-too-large`                               |
| Not UTF-8                                               | `400 unreadable-body`                              |
| Past the `max_source_bytes` of its source               | `422 list-unusable`, with the bytes, and no counts |
| No rule: empty, blank lines or comments alone           | `422 list-unusable`, with the counts               |
| More unreadable lines than `max_invalid_percent` allows | `422 list-unusable`, with the share and the counts |
| A compiled set past `max_compiled_bytes`                | `422 list-unusable`, with the bytes                |
| Fewer lines than its header declares, past the drift    | `422 list-unusable`, with both counts              |
| Fewer rules than the continuity gate allows             | `409 list-shrinks`, with the numbers and the checksum |
| A line past 1,024 octets, a name past 253 octets, a NUL | Counted as `invalid`, as in a published list       |
| Browser rules, regular expressions, URL rules           | Counted as `unsupported`, by their shape           |

The detail of each refusal names the gate and its numbers, in the words that
`last_attempt.problem` uses for the same refusal. The problem carries `counts` too, so the console
shows what the reader made of the file.

The members of the two problems are flat, beside the members of RFC 9457. The problems of the
record route have the same shape (decision 450). `list-unusable` names its gate in
`gate`: `too_large`, `not_a_list`, `too_few`, `too_big` or `drifted`. The numbers of that gate are
present, and the others are absent: `bytes` and `limit`, `invalid` and `candidates`, `rules` and
`floor`, or `declared`, `read` and `short`. `limit` is bytes for `too_large` and `too_big`, and a
percentage for the other two. `list-shrinks` has `rules`, `before`, `retained`, `kept`, `share`,
`checksum` and `counts`, always. A gate that refuses before the sort, `not_a_list`, leaves out
`duplicates`, `cancelled` and `cancels_unmatched` of its `counts`: the sort makes them, and it did
not run. The words of `gate` are API words in snake case, not the words of
`attempts.toml`. A list past the `max_source_bytes` of its source is `too_large`, as the pass
refuses it: the bound is a setting of the source, and `413` is the bound of the route (decision 449).

A keyed retry of a refused upload keeps the words of its first answer alone. It answers
`409 already-refused` with them as `detail`, as every keyed refusal of the API does (decision
448). A client can lose the first answer. To read the numbers and the checksum again, it sends the
request again, with a new key or with none. The manual says so with the route (task 18).

### The list file of a source: read and delete

**`GET /api/blocking/sources/{id}/list`** gives the list file of a source with a `path`. It reads
the file of the running revision through `ConfigManager::file_of` at `list_path()`, and gives the
`ETag` of the revision. Any role.

- The bytes are the bytes of the revision, never converted (review AB-P-017). The answer is
  `text/plain; charset=utf-8` where the bytes are UTF-8, and `application/octet-stream` where they
  are not. So a file that a person wrote by hand downloads as it is.
- One status for each token (review AB-A-011). A source with a URL is `409 no-list-file`. Three
  cases are each `404 not-found`, with the reason in the detail, as on the routes of a source
  today: an id that is not a source id, an id that the revision does not name, and a path that the
  revision does not hold.

**`DELETE /api/blocking/sources/{id}/list`** removes an uploaded list. `operator` or `admin`.

- One `Batch` of `DeleteFile` of `blocklists/<id>.txt` and a `Set` of the `source` array without
  the source, against the revision that it read, with the identity of the source id.
- A source with a URL or another path is `409 source-not-uploaded`.
- Another source that reads the same file makes it `409 list-shared`, naming that source.
- A group that names the source in `sources = [...]` makes the cross-file check refuse it, with
  `422` naming the group.
- A file at `blocklists/<id>.txt` that no source reads, where the revision names no source `{id}`,
  is an orphan (review AB-A-016). The delete removes it alone, with one `DeleteFile`. So a list file
  that a `PATCH` left behind has a way out.
- An id with neither a source nor a file is `404 not-found`.
- It answers `200` with `Applied`. A keyed repeat gets its first answer first, as the upload does.

As built in task 20, the read in 20a and the delete in 20b, after the Codex plan pass (LD-P-001
to LD-P-008):

- A read of a file larger than 1 MiB takes the one place of the large bodies
  (`guard::Budgets::large_answer`), 1 second at most, or `503 busy` (decision 520). A smaller file
  takes none, so it reads beside an upload. The size comes from the metadata of the file in the
  generation, and a size that does not read takes the place too.
- The charge moves into the blocking task of the read, and from there into the bytes that the watch
  of the connection holds (`logs::Watch` of task 8b1, with `register_by`). Its body gives the door
  chunks of 16 KiB, each a copy, so no buffer of the door holds the whole file. The place and the
  file go when the last chunk is out, when the body is dropped, or at the delivery deadline, 120
  seconds after the body is ready, in place of the 30 seconds of a page of the log. At the deadline
  the watch drops the bytes and the connection closes gracefully. A request with no watch, as from a
  router that a test calls, gets a watch of its own that a task empties at the deadline. A body that
  the watch holds counts as activity of its connection, so the idle close does not cut a slow
  download. Past the deadline the body ends with an error, so the client sees a cut answer and not
  a short file. 16 MiB in 120 seconds is about 140 KiB a second, which the manual states (reviews
  LD-A-001 to LD-A-003).
- One large body or large answer is in flight at a time. A read holds at most twice the 16 MiB
  bound while `read_to_end` grows its buffer, and the length of the file after it.
- One task reads the file and the identity of the record of its revision, by one deadline of 10
  seconds. A revision that stopped running and whose files went before the read is `409
  stale-revision`. A file of the running revision that does not read as its record says is `500
  storage`. A record that does not read where the revision runs leaves the answer untagged, as
  every tagged read does (ADR-099). No answer names a root of the server or holds the words of a
  `ConfigError`.
- The delete builds its change from the snapshot and touches no file. The applier checks the
  configuration that it makes, the groups among it. Every refusal of the route goes through the
  keyed refusal of the write path. A source that reads its place, where the revision holds no file
  there, goes alone. The last source out is an `Unset` of `source`, so the file keeps no empty
  array.
- A revision that moves between the read of the delete and its write is `409 stale-revision`, with
  the words of the delete, and the route does not read again, as the upload does not.
- No answer of the delete names a path of the machine, also where the data directory moved
  (decisions 534, 539 and 543, reviews LD-F-003 and LD-G-001 to LD-G-003). The ledger keeps the
  words of a refused change with no root: its file inside the config root, `configuration` for a
  refusal of the check of the binary, whose own words stay so the history keeps the reason, and a
  root that the words name alone by its name, such as "the state root". A root goes only where it
  is a whole path token, so a sibling such as `<root>+old` stays, and a root that the roots spell
  with a `/` at its end goes too (reviews LD-H-002 and LD-H-003). As built in 20c and 20d, the root
  is compared by its components, as `Path::components` reads them, and the words are read the same
  way: a `/` and any run of `/` and `./` after it is one step, a `..` is a component, and the rest
  keeps its own spelling. The start of a token comes from the original words, so a root that
  repeats inside a longer path stays, and the root is read only where a token starts, so the scan
  stays linear even for a long run of `/` (reviews LD-I-001, LD-I-002, LD-J-001 and LD-J-002). A
  relative root of a development run starts with its first component and no `/`. No log line
  quotes them
  (task 8s). This is `ConfigManager::recorded_words`, at the record of a failed `stage_and_flip`.
  The delete quotes none of them: a `422` of the applier or of the check gets fixed words with its
  `setting`, and a keyed repeat answers only words that the delete built itself, such as a list
  that another source reads, matched whole with each field checked (review LD-H-001), and
  otherwise fixed words that it was refused before.
- The write helpers of the upload give the delete its words through `landing::Act`, and the words
  of the upload are as they were. A task that panics is named by its id, and a failed write names
  its command and says that its outcome is not known.
- A projection of the delete that fails, or that stops after `blocking.toml` and before the list
  file, leaves the old list file in the checkout with its entry in the record of the projection. The
  watcher reads it as the server's own unfinished work, not as an added file, so it makes no
  command, and the reconcile takes the file out of the checkout. Two tests hold this.

A source that `PATCH /api/blocking` removes leaves its list file in the generation. The file blocks
nothing, and `GET /api/blocking/sources` no longer names it. A later upload of the same id replaces
it, where no other source reads it, and a delete of the id removes it. `manual/blocking.md` says to
remove an uploaded list with `DELETE`.

**`uploaded` (review AB-A-002).** `SourceReport` gains `uploaded`, true where `list_path()` is
`blocklists/<id>.txt`, the place of an upload. So it is true for a hand-written source at that
place too. The rows of `GET /api/blocking/sources` and the `report` of `POST /api/blocking/refresh`
both carry it, through `report_of`. The console offers "Upload a new version" and "Delete" on such
a row alone.

### The time of the next read

Each `SourceReport` gains `next_at`, in seconds since 1970: when the timer reads the source next.

- The timer keeps a deadline for each source on the monotonic clock, inside `keep_current`. At each
  deadline that it sets, it also publishes a `NextRead` in a new `ArcSwap<NextReads>` of
  `Refresher`, beside `reported` (review AB-P-014). A `NextRead` holds the monotonic time of the
  deadline and what the deadline stands for: the inputs, the origin, the limits and the
  `list_digest`. The map drops the ids that the revision no longer names, as `due` does.
  `NextRead` is the deadline itself, and a route reads the map through `Refresher::next_reads`, so
  no new handle is wired into the server.
- The route gives `next_at` only where the `NextRead` stands for the source as the snapshot of the
  route names it, and its monotonic time is still ahead. A revision can change the URL, the file
  or the limits of a source while the refresher still works on an earlier source. The old deadline
  then hides at once.
- `next_at` is absent before the first pass of a run over the source, and where the source is due
  now. The interval is a tenth longer at most, by the jitter, and `next_at` holds the jitter.
- A source that did not answer shows the half minute of its retry.
- A refresh that a person asks for moves no deadline, so it leaves `next_at` as it was.
- The route turns the deadline into a wall time when it reads it: the wall clock now, plus what is
  left of the deadline, rounded up to the next second (decision 438). So `next_at` follows a step of
  the wall clock at once, and it is never in the past while the deadline is ahead. The schema says
  that the time is an estimate.
- A change of `refresh_hours` or `min_refresh_minutes` leaves `next_at` as it was, because the
  deadline does not stand for the interval. The new interval counts from the read after it.
- `RefreshAll` reads its `report` through `report_of`, so it gains `next_at` too.

### The catalog

`GET /api/blocking/catalog` gives the known lists that the console offers in "Add a known list".
The table is built into the server, in `config::catalog::BLOCKLISTS`, so the route fetches nothing
(decision 5). A release changes it.

Each `KnownList` holds:

| Field       | Holds                                                                         |
| ----------- | ----------------------------------------------------------------------------- |
| `id`        | The source id that the console proposes, unique in the table                  |
| `title`     | The name of the list, as its publisher writes it                              |
| `publisher` | Who keeps it                                                                  |
| `url`       | The address of the list, `https`                                              |
| `homepage`  | The page of the project, `https`                                              |
| `license`   | The license of the list, as an SPDX identifier where it has one, or its name  |
| `topic`     | One word: `ads`, `privacy`, `security`, `adult`, `gambling`, `social` or `fixes` |
| `action`    | `block` or `allow`                                                            |
| `format`    | `auto` or `abp`, as the source takes it                                       |
| `subtree`   | Whether a plain name of it covers the names under it                          |
| `names`     | An estimate of how many names it held, at `as_of`                             |
| `as_of`     | The date of that estimate, `YYYY-MM-DD`                                       |
| `source`    | The id of the first source of the running revision that reads this `url`, where one does. The scheme and the host count without case, the rest byte for byte |

`source` comes from the running snapshot, so the console marks a list that is in use. The table has
no `id` that a source must take: the console proposes it, and the operator can change it. The
schema says that `names` is an estimate of its date, not the size of the list today.

The rules that a test holds:

- Each entry becomes a valid `[[source]]` through `Blocking::validate`, with its `id`, `url`,
  `action`, `format` and `subtree`.
- The ids and the URLs are unique. Each address and each home page is `https`, with a host and a
  port of 1 to 65535 where it names one. Each entry has a title, a publisher, a license and a count
  of names, and `as_of` is a real date that is not after the day of the test.
- An entry has the topic `fixes` where its action is `allow`, and only there.
- No text of the table holds the name of a rival product that the maintainer named (review
  AB-A-025). The test reads every text field, `url`, `homepage` and `license` included, and the
  comments of the evidence: it reads `catalog.rs` itself with `include_str!`. A list whose
  publisher is such a product stays out of the table, so a title stays as its publisher writes it.
  The test is in `catalog/tests.rs`, and it holds the names with each letter one on, so that file
  does not spell them either. A name that is also a word of English counts as a whole word alone.
  Another name counts inside a word, and across a hyphen, a space or a digit.
- At most 40 entries.

The fields of `KnownList` are private, and `BLOCKLISTS` is its only value, so each entry that a
route reads is one that the test held. `Topic` is an enum with a `word`, as `Action` has.

The rules that the evidence holds (review of question 5). A test cannot prove that a list is a DNS
list, that its publisher keeps it, or that its license lets a server read it. So the task that
writes the table records the evidence for each entry in a comment above it: the page of the license
and the date it was read, and the date and the count of the read of the list. The review of that
task reads the evidence.

The addresses (review AB-A-026). `extended-checks.yml` fetches addresses that it writes itself
today. A new test `catalog_lists_answer` in `blocklist-sources` reads each address of
`config::catalog::BLOCKLISTS` with the fetcher of the crate. It compiles each body with the reading
and the limits of the entry. `#[ignore]` keeps it out of `cargo test`. The nightly job runs it
with `cargo test -p blocklist-sources -- --ignored catalog_lists_answer`, and an operator of the
project runs the same command by hand. So a list that moves or stops answering is seen before a
release. It proves neither the license nor that the list still suits.

### The import and the export of the entries (gap C10)

`tadoru blocklist import` and `export` worked on the config root alone when this was written, and
the import refused while the server ran. Task 27 sends the import to a running server, as its As
built says. Their code is in `tadoru/src/cli.rs`. It moves into `config::list_import`
with no change of behavior, so the route and the offline command share it: `names_in`, `rules_in`,
`with_names`, `with_rules`, `exported` and their helpers. Four signatures change as they move
(review AB-A-019). `names_in` and `rules_in` answer a typed `list_import::Refused`, in place of a
`String` that holds the line. It holds the reason, and the line where one line is at fault. The
command line prints it as today. `exported` takes `&Blocking` and the list, in place of the roots.
So the route gives the entries of the running snapshot, and the command line those of the config
root. The command line builds its message with `Refused::said_of`, and the route builds the detail
of its `422` from the fields of `Refused`, `line <n> <reason>`, because a body has no file name.
`with_names` and `with_rules` answer a typed `list_import::Untaken`, `TooMany { total, bound }`,
`NoAddress { line }` or `Unreadable(String)`, in place of a `String` (decision 590). The route
builds the detail of its `422` for those with `said_of_names` or `said_of_rules`. The route reads
names with `distinct_names_in` and `with_distinct_names`, which keep each name once and stop at the
name past the bound (review IR-A-002).

**`POST /api/blocking/import?into=allow|block|regex`**

- The body is the file, whatever its `Content-Type`, up to 4 MiB, the bound of `blocking.toml`
  that it goes into. One byte more is `413`. The bytes go to the reader as they are, so a line that
  is not UTF-8 is refused as its line, and no body is refused whole as not text. The guard keeps the
  bytes of the body charged to its budget while a task of the import holds them (review IR-C-001).
- The identity is the word of `into` and the SHA-256 of the body, so a keyed repeat gets its first
  answer before any state is read, as for the upload.
- The work is the work of the offline import. It reads every line, and refuses the whole file at
  the first line that it cannot take, all or nothing. It adds each name or rule that the file does
  not hold yet. It makes one `ReplaceFile` of `blocking.toml`, against the revision that it read,
  as the upload does. So a change in between is a `409`. It runs on a blocking thread by the
  deadline of the change, as the upload does.
- `200` with `ListImported`: `revision`, `command`, `added`, `already`, and `address` where a
  `;reply=IP` rule takes the address of the file. The ledger keeps `Applied` alone, so a keyed
  repeat holds `revision`, `command` and `repeat: true`, and no counts.
- An import that adds nothing (reviews AB-A-018 and AB-C-003, Zeus decision 261):
  - Without a key, it submits nothing. The answer is `200` with the revision that runs,
    `added: 0`, `already` and `unchanged: true`, and no `command`. Before that answer, the
    applier holds under its lock that the revision still runs and that `If-Match` names it, and
    records nothing. A revision that moved is the `409` of the import (review IR-P-001).
  - With a key, it records its command, as a keyed upload of the same text does. It submits the
    `ReplaceFile` of the text that runs, which makes a revision of its own (ADR-150 point 2). The
    answer is the full answer, with `added: 0`. So a retry of the key gets that answer, also
    after a removal of the entry or a restart. The key sent again with another body, or with
    another `into`, is another import, as for the upload (decision 638, review IR-P-002).
- Refusals of one line: `422 invalid-import` with `line` and the reason of the offline command.
  A `;reply=IP` rule where `blocking.toml` names no address is one too, with its `line` and `file`
  `blocking.toml`, through `list_import::Untaken::NoAddress` (review IR-P-003). A file of more than
  200 new rules is refused at the rule past 200, as a line.
- Refusals of the whole file, with no `line`: `422 invalid-import` for a file with no name or no
  rule. `422 too-many-entries` past `MAX_ENTRIES` (10,000) for names, and past `MAX_PATTERNS` (200)
  for patterns. The `422` of the check of `blocking.toml`. `409` for a stale revision. `400` for a
  missing or unknown `into`.
- `writer_or_socket`: `tadoru blocklist import` uses it, so the kernel's word on the socket proves
  an operator for it (the ADR below).

**`GET /api/blocking/export?list=allow|block`** gives the entries of the running revision as
`tadoru blocklist export` writes them: one name a line, sorted, each note as `# ` lines above its
name. `text/plain; charset=utf-8`, with the `ETag` of the revision. Any role. No command uses it,
so it takes no socket. The offline `tadoru blocklist export` keeps reading the config root.

**`tadoru blocklist import` against a running server** sends the file to the route through the
socket. It follows ADR-150 point 9:

- one random `Idempotency-Key` for each run
- the same body and the same `If-Match` at each try
- up to four tries, a second apart, and a wait of 40 seconds for an answer

With no server, it keeps the offline path under the lock. A repeat answer has no counts, so the
command then prints the revision and says that an earlier try landed.

The import and the upload are two things. An import makes entries, at most 10,000 names or 200
patterns, all or nothing. An upload makes a list, of any size up to 16 MiB, and counts the lines
that it cannot use.

### The routes of this feature

| Method and path                            | Role                                   | What changes                                    | Console page                              |
| ------------------------------------------ | -------------------------------------- | ----------------------------------------------- | ----------------------------------------- |
| `PUT /api/blocking/sources/{id}/list`      | `operator` or `admin`                  | New: the upload of a list file, with its source | Blocklists, "Add list" from a file        |
| `GET /api/blocking/sources/{id}/list`      | Any role                               | New: the list file of a source                  | Blocklists, the row of a list             |
| `DELETE /api/blocking/sources/{id}/list`   | `operator` or `admin`                  | New: an uploaded list and its source go         | Blocklists, the row of a list             |
| `GET /api/blocking/catalog`                | Any role                               | New: the known lists                            | Blocklists, "Add a known list"            |
| `GET /api/blocking/sources`                | As today                               | `action`, `next_at`, `uploaded` on each row     | Blocklists, the table                     |
| `POST /api/blocking/refresh`               | As today                               | `action`, `next_at`, `uploaded` in `report`     | Blocklists, "Refresh all"                 |
| `GET`, `PATCH`, `PUT /api/blocking`, check | As today                               | `enabled`, and `action` of a source             | Blocklists, the field "Blocking", "Add list" |
| `GET`, `PUT /api/blocking/state`           | As today                               | `enabled` and `in_force` in the answer          | The blocking switch of the top bar        |
| `GET /api/health`                          | Open, as today                         | `blocking_disabled` while not in force          | The status of the top bar                 |
| `POST /api/blocking/import`                | `operator` or `admin`, or the socket   | New: names or patterns into the entries         | Rules, "Import from a file"               |
| `GET /api/blocking/export`                 | Any role                               | New: the entries as a file                      | Rules, "Export"                           |

`uploaded` is in "The list file of a source: read and delete".

Each change route takes the forgery token of a session, as every write route does. Only the import
takes the kernel's word on the socket. No command of the command line uses the upload, the read or
the delete of a list file. So they take none, by point 2 of ADR-093. An operator on the machine
copies a file into the config root, and the watcher applies it. Each route is in `routes::router`,
in `PATHS`, and in the OpenAPI document with a `#[utoipa::path]` that names every answer. A task
that changes a type of the document leaves `info.version` alone. It moves once for the phase, at
the last task of the phase that changes a type.

### What an operator sees

- "Add list" takes a file, with "Block these names" or "Allow these names". The list blocks or
  allows its names after the pass that its revision wakes, a second or two later. A shorter version
  of an uploaded list asks the operator to accept it, and the accept is one more request.
- `GET /api/blocking/sources` gives the action of each list, whether it is an upload, and the
  time of its next read.
- The field "Blocking" of the console writes `enabled`. The top bar, the health, the state route,
  `tadoru blocking status`, the gauges and the log each say whether they report the setting, the
  switch, or blocking in force.
- `tadoru blocklist import` works while the server runs.
- A list file serves the bytes of the running revision only, read from the generation. A hand
  edit of it in the config root serves after the watcher takes it as a revision. An edit that the
  watcher refuses never serves, and the old set stays.
- `tadoru blocklist refresh` with the server stopped reads the list file of the running revision
  too. Where the checkout differs from the revision, it says that a hand edit waits, as the status
  does. Before the first start, it refuses a source with a `path` (decision 434).
- The check refuses a source whose `path` names a file that the watcher skips, such as an
  editor's file. The message names the file and says to rename it. A config root of today with
  such a source does not start after the upgrade ("An upgrade").
- A list file can be 16 MiB, in place of 4 MiB.
- A start reads each list file once, to tie its stored set to the revision.
- `dns_blocklist_rules` gains the label `action`.
- `/api/health` gives `blocking_disabled` while the setting is false too, not only while the switch
  is off.
- The new refusals have their rows in `manual/troubleshooting.md`: `list-unusable`, `list-shrinks`,
  `accept-mismatch`, `list-shared`, `source-not-uploaded`, `no-list-file` and `too-many-entries`,
  and the refusal of `exceptions` on an allow source. An id or a source that is not there is the
  `404 not-found` of the routes of a source today.

### The backup boundary

The archive carries the generations (`manual/backup.md`). So it carries each list file, and each
uploaded list. The compiled sets stay out, as today. After a restore, the first pass compiles each
list file again, with no request to the network. A source with a URL still waits for its host.

### An upgrade

A config root of today needs one change before the upgrade, where a source names a file that the
watcher skips (decision 258). The new build refuses such a `path` at the check. So at the start the
running generation does not pass the check, and the server does not start. The log names
`blocking.toml`, the source and the file. This is how a rule that a build adds meets a
configuration that ran before, as for the rule of an ANAME behind a forward. The stored set of the
source does not serve either.

The way through: before the upgrade, rename the file to a name that the watcher reads, and change
`path` to it, as one revision. After an upgrade that stopped, stop the service, make the same change
with `tadoru config edit blocking.toml` and a rename of the file, and start the service again. The
first pass reads the renamed file from the generation and compiles it, with no request to the
network. `manual/troubleshooting.md` holds the row (task 10).

### A downgrade

An older build refuses `action` and `enabled`, because `blocking.toml` refuses a key that it does
not know (`deny_unknown_fields`). It refuses a list file past 4 MiB, because its bound of a
configuration file is 4 MiB. So it does not start on a config root that holds either (review
AB-P-013). The way back makes these changes while the newer build runs, so that it takes each one
as a revision and writes it into the config root:

1. For each allow source: remove the whole `[[source]]`, and its id from each `sources = [...]`
   of `clients.toml`. Do not remove `action` alone: the older build reads the source as a block
   list, and its names to allow become names to block. The older build has no allow list. Its
   nearest form is `[[allow]]` entries, 10,000 at most, or `exceptions = "global"` on a list in
   the `@@` form. Then remove every other `action` line of a `[[source]]`, such as an
   `action = "block"` that a hand edit wrote. A route writes no such line (decision 343).
2. For each file under `blocklists/` past 4 MiB, whether or not a source reads it: remove the file
   and the source that reads it, with its group references. A source without its file serves
   nothing.
3. Remove `enabled`. Where it is `false`, the older build blocks after the downgrade. Turn the
   switch off after its start, or write `bypass = ["0.0.0.0/0", "::/0"]`.

The way back cannot happen in place (decision 808). An older build from before allow lists is also
from before schema 24 of `control.sqlite`, so it refuses the state root of the newer build at the
open. So after the steps, stop the newer build and start the older one on a copy of the config root
with a new, empty state root, as "Going back to an older build" of `manual/backup.md` says. That
start is a first start. The accounts, the history of revisions, the journals and the rest of the
state root of the newer build stay behind, apart and unchanged. The plan of v1 had the older build
on the same state root, with a rollback and a restore that it refuses (reviews LB-C-001 and
LB-A-001). Schema 24 came later and made that path impossible.

Or restore an older archive, as for each change of a format. `manual/backup.md` says so. Task 29
tests the start and the answers of the older build after these steps.

### Failure and crash points

1. A crash after the flip of an upload, before its pass: `load` reads the file of the running
   revision from the generation. A stored set of the old file does not serve, and the first pass
   compiles the new file.
2. A projection that fails, such as on a full disk: the checkout lags, and nothing that serves
   changes, because the pass reads the generation. The next reconcile writes the checkout.
   (Review AB-A-001 removed the failure that v1 named here.)
3. A revision that changes a list file while its pass compiles: the guard of the publish sees the
   new digest, and the old pass publishes nothing.
   A prune of the generation of a long sweep is the stale generation of decision 259: no record,
   and the source is read again under the snapshot that runs.
4. A body that stops before its end, or past its 10 seconds: the guard answers, and nothing is
   written.
5. A client that goes away during the check or the write: the blocking tasks run to their end and
   keep the place of the large bodies until then. A check that nobody waits for stops at its next
   step: the read, the sort and the gates of the compiled set are its steps. A step that started
   runs to its end. A command that was submitted lands or not by the
   pointer, and a keyed retry gets its answer.
6. A check that passes, and a pass after the revision that refuses: the source is `refused`, with
   its gate and its numbers, as for any source.
7. An accept pass that outlasts the deadline: the answer is `202`, and the pass goes on in its own
   task, as a refresh does.
8. A crash during the command of an upload, an import or a delete: the pointer decides, as for
   every command (ADR-022). The command row settles against it.
9. A rollback to a revision before an upload: the file and the source go together, because they
   were one revision. A newer stored set of the file does not serve.
10. A hand edit of a list file past 16 MiB: the walk refuses the config root, the revision does
    not change, and the source serves the file of the running revision.
11. A pass that panics on a list file: the same as on any source
    (`10-web-console/05-blocking-and-clients.md`). The reader is fuzzed so that none does.

### The ADR this feature needs

Task 2 writes it into the log, with the next free number (ADR-337 at `b4c74a51`). Its title:

> A list file of a source is configuration and serves the bytes of its revision. An allow source
> cancels every block of its groups. `blocking.toml` turns blocking off. (Adds to ADR-012, ADR-025,
> ADR-093 and ADR-150, and supersedes part of ADR-030, of rule 1 of ADR-012, of point 6 of
> ADR-025, of point 4 of ADR-093 and of point 9 of ADR-150.)

Its points follow ADR-337 as it reads in the log, which has thirteen points. The log is the text
that counts. In short:

1. The list file of a source is configuration. An upload writes it as `blocklists/<id>.txt` in the
   generation, through the command write path, with its `[[source]]`, in one revision. A file
   under `blocklists/` has a bound of 16 MiB, and a list file at another path keeps 4 MiB. The
   stage links it while it does not change. The compiled set and its body stay state. This adds
   raw list text to the configuration of rule 1 of ADR-012, by the rule of ADR-022. It replaces
   the rule of `05-storage-layout.md` that the config holds the source URLs alone.
2. A pass reads a list file from the generation of its revision, with `ConfigManager::file_of`,
   and not from the checkout. The publish compares the SHA-256 that the running revision records.
   The load of a stored set at a start serves it only where the blake3 checksum of the file is the
   one that the set records. A new digest makes its source due. The gates of a list file stay as
   they are. This replaces the read of the checkout of `02-atomic-list-compilation.md`, and the
   walk of the checkout by `blocklist-sources`. `file_of` reads through the held walk of ADR-030,
   so the guarantee of ADR-030 stays. The pass that an upload wakes reads the bytes of its
   revision, and the gates and the accept decide whether it publishes them.
3. `action = "allow"` on a source reads every rule of its body as an allow rule, in the first
   allow tier, as `exceptions = "global"` does. It cancels every block of the groups that use it.
   The floor and each report count the rules of the action. The continuity gate compares all four
   sets, as today.
4. `enabled = false` in `blocking.toml` turns blocking off, in each path of the blocking test,
   beside the switch in memory of ADR-032, which stays memory. Blocking is in force where both say
   on. Each report names the state that it gives: the setting, the switch, or blocking in force.
   This amends the reason of `04-blocking-responses.md` that no durable switch exists.
5. The kernel's word on the socket proves an operator for `POST /api/blocking/import`, through
   `writer_or_socket`, for `tadoru blocklist import`, and for no other route of this feature. The
   rest of ADR-025 and ADR-093 applies unchanged: two uids, the role `operator`, a credential that
   arrives wins, the actor `uid:<n>`, and no such trust on a TCP door. The one departure is that
   `tadoru blocklist import` sends a random `Idempotency-Key` for each run, as ADR-150 point 9
   says of the zone import. It departs from point 6 of ADR-025 and point 4 of ADR-093.
6. The upload takes the rules of a large body of ADR-150 points 7 and 8, at 16 MiB. Its command is
   named by what the request asks for, with the digest of the text in place of the text. A smaller
   list takes its accept by checksum in the same request.
7. The catalog of known lists is a table built into the server, with the license of each list and
   a dated estimate of its size. It fetches nothing.

`AGENTS.md` says "Blocklist content, signed zones and cache snapshots are generated state". Zeus
changes that wording at the landing of task 2, to say that a list file of a source is
configuration.

### Decisions

The maintainer answered the seven questions of the plan on 2026-11-06, in Zeus decisions 246 to
252. Decisions 255 and 256 came after the review r1. Decisions 258 to 261 came after the check
r2.
The design above follows them.

1. Where an uploaded list lives. A list file in the config root, which a `[[source]]` with a
   `path` reads, in one revision with it. Entries in `blocking.toml` were refused, because they
   hold 10,000 names at most and lose the list that they came from. A body in the state root was
   refused, because no backup and no other node carries it (decision 246).
2. The bound of a list file. 16 MiB, the bound of a master file of a zone. 4 MiB was refused as too
   small for a real list. 64 MiB was refused, because each command reads the whole configuration
   (decision 247).
3. What an allow source beats. Every block of the groups that use it, as a source with
   `exceptions = "global"` does today. A place after the operator's own blocks was refused. It
   changes the test of every query, and it gives two kinds of allow rule two orders (decision
   248).
4. The setting and the switch. An enable turns the switch on, and says that the setting keeps
   blocking off. Every status, log line and label says which of the two states it shows. A refusal
   of the enable was refused, because scripts run it after each change (decision 249).
5. The catalog. A table built into the server, changed by a release. Its counts are dated
   estimates, and the license of each list is recorded. A file downloaded from the project was
   refused, because whoever controls it chooses the addresses that the console offers (decision
   250).
6. The gates of a list file. The continuity gate stays on by default, as Codex picked. The upload
   says that a list shrinks, and offers the accept by its checksum in one more request. Gates off
   for every list file were refused. A digest proves which bytes a revision holds, and not that a
   person meant them (decision 251).
7. Gap C10. It closes in this feature, with the import and the export routes and the socket rule,
   and the work takes a high-risk review (decision 252).
8. The size of this file. It lands as one file, with a size exception, as the file of feature 01
   did (decision 255).
9. Two names that an operator sees. The gauge `dns_blocking_setting_disabled`, and the label
   `action` on `dns_blocklist_rules` (decision 256).
10. A path that the watcher skips. The check refuses it, with a message that names the file and
    says to rename it. The upgrade notes and `manual/troubleshooting.md` say so (decision 258,
    review AB-C-004).
11. A stale generation. A read error of `file_of` under a revision that no longer runs writes no
    record, keeps no deadline of the failed pass, and reads the source again under the snapshot
    that runs (Zeus decision 259, review AB-C-001).
12. The order of the start and the read. The binding of a stored set at a start lands before the
    read from the generation, so no commit serves from the generation while `load` serves without
    the binding (Zeus decision 260, review AB-C-002).
13. A keyed import that adds nothing records its command, as a keyed upload of the same text does.
    The answer with no command is for a request with no key alone (Zeus decision 261, review
    AB-C-003).

## Tasks

Each task that adds a route or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. A task that adds a key of
`blocking.toml` gives it three things: a rule in `Blocking::RULES`, a row in
`manual/configuration.md`, and fresh seeds of `blocking_read`
(`TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`). A task updates every manual page that its
behavior changes, in its own commit. A task that adds a fuzz target adds it to the list of
`AGENTS.md`, which Zeus edits. Each task is one commit of about 400 changed lines of code and docs,
with its tests on top. A key or a route lands with its whole behavior and its reports. So no
commit on `main` accepts a key that does less than this file says (review AB-P-010). Where a key
needs reports, the reports land first and read a value that is fixed until the key comes (review
AB-A-021).

- [x] 1. Docs: this feature file, as one file, with the size exception of decision 255.
- [x] 2. Docs: the ADR of "The ADR this feature needs", in `docs/00-project/02-decisions.md`. In the
      same commit. What it built: ADR-337 with thirteen points and the decisions, "Superseded in
      part by ADR-337" marks on ADR-012, ADR-025, ADR-030, ADR-093 and ADR-150, and the edits
      below.
      - `00-project/05-storage-layout.md` (review AB-A-024): a row `blocklists/<id>.txt` in the
        table of the config root, same on every node, with what deleting it costs. The rule
        "Blocklist content is state, not config" names downloaded content and list files. Four
        places say that a compiled list comes back "from the source URL", and each names a list file
        too:
        - the content table
        - the row of `blocking.toml`
        - the row of `blocklists/<source-id>.body`
        - the paragraph of the backup on the promise of a source URL
      - `04-blocking-and-first-deploy/02-atomic-list-compilation.md`: a note that the read, the
        publish and the load of a list file follow the ADR.
      - `04-blocking-and-first-deploy/04-blocking-responses.md`: a note on the setting. Its line
        "the durable alternative was a configuration setting, which does not exist" gets a note
        that the setting now exists.
      - `00-project/01-architecture.md`: `blocklist-sources` reads a list file through the config
        manager.
      - `11-console-parity/00-phase.md`: the feature line of item 2, which names the import and
        the export of the entries as gap C10 (review AB-A-023).
      - `99-reference/glossary.md`: "List file", "Allow source".
      Zeus makes the edit of the `AGENTS.md` rule on blocklist content at the landing.
- [x] 3. `blocklist`: the action of a compile, with no key that reaches it yet. `Reading` gains
      `action`. In an allow compile every rule goes into the allow sets, and a `$badfilter` line
      cancels its name on either side. The floor of `admissible` and `admissible_stored` counts the
      rules of the action, through a new `Rules::rules_of(action)`, and `TooFew` names the action.
      The continuity gate does not change. A new fuzz target `list_compile` reads any body with each
      action and each reading. Its oracle (review AB-A-012) has three parts:
      - An allow compile has empty block sets.
      - Its allow sets, by shape, are a subset of the union of the four sets of the block compile
        of the same body. They are equal where the body has no `$badfilter` line and no name on
        both sides.
      - The gates answer without a panic.

      Tests, each against literal names and counts:
      - a body of plain names, hosts lines, `||name^` and `@@||name^`, compiled as allow
      - a `$badfilter` line in an allow source, on each side
      - an allow compile of 0 rules refused by the floor, with the words of the action
      - control: the block compile of a fixed body gives the literal sets of today, and a block
        source with `@@` lines gets the numbers of `Shrank` of today
      - mutations that the tests must catch: an allow compile that drops every rule, and one that
        keeps the block sets
- [x] 4. `config`, `blocklist-sources`, `api` and `tadoru`: the counts by action, with no key yet.
      `Source::action()`, `block` for every source until task 5, and `Source::scope()`. The four
      callers of `exceptions()` that build a `Compiled` take `scope()`. Each count of the table "The
      count of rules" reads the action: `serving.rules`, the health, `dns_blocklist_rules` with its
      label `action` and the 0 of the other action, and `tadoru blocklist status`. `tests_nothing`
      stays a count of block rules. `SourceReport` gains `action`. `manual/api.md`,
      `manual/observability.md` and `manual/cli.md`. Tests:
      - each count of today unchanged for a block source, with `action="block"` on the metric
      - a group with no source that can block takes the fast path, as today
- [x] 5. `config` and `blocklist-sources`: the key `action`, with its whole behavior. The key, its
      rule, its schema and the refusal of `exceptions` on an allow source, named as today.
      `Source::inputs()` adds `action-allow` for an allow source alone. The pass and `load` compile
      with the action and the scope. `manual/configuration.md` and `manual/blocking.md`, with the
      sentence "in both directions" corrected. Tests:
      - an allow source answers a name that a block source blocks, for a group that uses both, and
        the same name stays blocked for a group that uses the block source alone
      - a restart: the stored set of an allow source loads with the global scope
      - a working allow source is `ok` in the health, with a non-zero metric and status
      - a group whose only source is an allow source answers through the fast path
      - a change of action writes 0 to the series of the old action
      - the search names the allow rule as `decides`, with the origin `source`
      - the fingerprint of a block source equals a literal of today, and its stored set loads across
        the upgrade
- [x] 6. `pipeline`: `pipeline::Blocking` gains `enabled`. `DnsService::blocking_off` and
      `blocking_off_at` replace each read of the switch alone: the question test, the test of an
      answer, the target of a designated resolver, the standing under `resolver.arpa`, and the
      search. The binary sets `true`, so nothing changes yet. Tests: with `enabled` false in a
      policy built by hand, each of the five paths answers as with the switch off. The canary and
      the Private Relay tests use an upstream answer that differs from the built-in answer. The
      search writes back no timed disable that ended. Control: every test of the switch passes
      unchanged.
- [x] 7. `config`, `api` and `tadoru`: the reports of the two states, with no key yet (review
      AB-C-005). `config::blocking::Blocking` gains `enabled()`, which answers `true` until task 8
      reads the key. The binary fills `pipeline::Blocking::enabled` from it. The reports read it
      too. The state route gains `enabled` and
      `in_force`, and the text of `state` names the switch. `/api/health` gives `blocking_disabled`
      while blocking is not in force. `dns_blocking_setting_disabled`. `tadoru blocking status`
      prints three lines, and `enable` says what keeps blocking off. `manual/api.md`,
      `manual/observability.md` and `manual/cli.md`. Tests: each report with the switch on and off,
      with and without the task of the lists.
- [x] 8. `config` and `tadoru`: the key `enabled`, with its whole behavior. The key and its rule,
      read by `Blocking::enabled()`. The warnings at a start and at a revision that turns it
      off. The line of a timed disable that ended names the switch, and where the setting is
      false, it says that the setting keeps blocking off. `manual/configuration.md`, `manual/blocking.md` and
      `manual/query-log.md`. Tests:
      - each pair of the setting and the switch: what a query gets, the state route, the health and
        the two gauges
      - a timed disable that ends while the setting is false: still off in force
      - a reload that turns the setting on, and a restart that keeps it off
      - an enable while the setting is false answers `200`, `enabled: false`, `in_force: off`
      - the health with the setting false and no task of the lists
- [x] 9. `config`: the bound of a list file. `MAX_LIST_FILE_BYTES` (16 MiB) for a file under
      `blocklists/`, through `max_bytes_of`, `kind_of_file` ("one list file") and
      `set_within_bounds`, so the walk, a command and a restore apply it alike. The stage links an
      unchanged list file. The commit updates the paragraph of
      `09-authoritative-zones/04-zone-files.md` on linked files, and the comment on
      `links_between_generations` in `generation.rs`: a list file is linked too, and a damaged
      file is damaged in each kept generation that links it. `manual/configuration.md` and
      `manual/blocking.md`. Tests:
      - a list file of 16 MiB taken, and one byte more refused by the walk, a command and a restore
      - a file of 5 MiB at another place still refused, and a set at the total of 256 MiB
      - an unchanged list file linked across two generations, a changed one copied, and the copy
        where the link fails
      - an edit of the checkout leaves the files of each kept generation as they were
- [x] 10. `config`: `Source::list_path()` and `Source::list_digest()`. The check of a generation
      records the SHA-256 of the file at `list_path()` from the set. The check refuses a `path`
      that the watcher skips, with the message of "A path that the watcher skips".
      `manual/troubleshooting.md` gains the row of that refusal and the way through of "An
      upgrade". Tests:
      - a set with the file gives its digest, and a set without it gives none
      - `./blocklists/x.txt` and `blocklists/x.txt` give one `list_path()` and one digest, and
        `origin()` keeps the text of the file
      - a change of the file alone changes the snapshot
      - a config of today with a source whose path the watcher skips: the check refuses it, and
        the message names the file and the rename
      - a start on such a config root does not start, and names the file. After the rename, the
        start runs and the first pass serves the list
- [x] 10b. `config`: the watcher takes a list file that is not UTF-8 where a `path` source names
      it, so a list written by hand with a byte that is not text enters the next revision, as the
      design says (decision 419, review LP-A-002). Tests:
      - a list added by hand after the first boot, with a Latin-1 byte, enters a revision and has a
        digest
      - a file that is not text and that no source names is still left alone, with its warning
- [x] 10c. `config`: a pending edit of a watcher pass survives the projection of an earlier command
      of the same pass, and a restart. Today the projection of the first command rescues an edit
      that a later command of the pass carries, and a stop between the two leaves it in the rescue
      copy, for a text edit too (review LY-P-001). Tests: an interruption after the projection of
      the first command, for an added list and for a replaced list, then a reopen and a pass: the
      intended bytes enter a revision with no step by hand. As built (decision 634):
      `apply_all_with` gives each command the paths of every other command of the pass, earlier
      ones too, from `touched_paths`. The projection after that command leaves those files where
      they differ from the generation: it writes, removes and copies nothing for them, and keeps
      their entries of the record (`Projected::carried`). A file whose bytes are those of the
      generation is still recorded, as before. So a refused file beside an applied one keeps its
      text too, and a refused deletion comes back through `restore_missing`, as in a pass of one
      command. A command of the API or the command line passes no such set. The commands keep the
      order of their paths. One case stays as it was, and task 10d takes it (decision 644): a list
      that is not text, whose source the same save takes away, and a stop after `blocking.toml`
      and before the list. The next start then finds no source that names the list, and leaves it
      out. The tests are in `watcher/tests/pass.rs`, with a hook of a test before each command of
      a pass, which crashes or saves a file (WP-P-002, WP-P-003).
- [x] 10d. `config`: a pending list of bytes survives a stop between its command and the command
      that removes its source, by a record on disk of the pending list before its source goes
      (decision 644). Tests: the cases of reviews WP-P-001 and WP-K-001 to WP-K-003. A list of
      Latin-1 bytes whose source the save takes away, or replaces with another, and a stop
      between the two commands: the start takes the list. A deletion between `blocking.toml` and
      the list. A set near the bound of 256 MiB. A second source that names the list in another
      case. Each with a control that does not stop, and the same bytes at the end. As built
      (decisions 644, 651, plan pass PL10-P-001 to PL10-P-006, reviews PL10-A-001 to PL10-A-005
      and PL10-C-001 to PL10-C-003): the record is `STATE_ROOT/pending-lists.toml`, apart from
      `projected.toml`, so a record that does not read costs only itself. It holds a version, the
      revision that ran when it was written, the id of the command of that revision in
      `control.sqlite`, and the path and SHA-256 of each list. It names no device, which a reboot
      can change. The pass writes it before its first command where a list of bytes comes after a
      command that changes `blocking.toml`, in any case and in a batch too, and keeps each list that
      the record still owes, so a second stop keeps it. The write flushes the state root, and a
      write or a flush that fails starts no command. A record that readers see and that no flush
      confirmed is flushed before the next command. A list leaves the record once its command has
      an outcome, and once a walk finds its file gone, changed or running. Where that removal
      fails, the process takes the list as spent. A command that is no part of a pass, activated
      after the revision of the record, spends it, from its row in the ledger, also where recovery
      finished it. A record of a revision past the one that runs, or of another command at its
      revision, is of another history. A record that does not read, or of another history, holds
      every edit of a file, and the projection of a change of the API leaves every file that the
      server does not read as text, until `tadoru config recover-pending` sets the record aside. A
      read that fails now starts no command. A restore deletes the record under its mark, at each
      run, and refuses an archive that names it. The commands keep the order of their paths.
  - [x] 10d1. `config`: the record and its read, on Unix: a regular file alone, with no link
        followed and no wait on a special file, its bounds, and a read that fails now kept apart
        from a record that does not read. No caller yet, and its tests come with 10d2
  - [x] 10d2. `config`: the write of the record, which flushes the state root and says where that
        flush fails, and the record on a system that is not Unix. Tests: written and read back,
        the bounds of the write and of the read, each form that does not read, a link, a
        directory and a pipe, and two thousand damaged records that never panic
  - [x] 10d3. `state`, `tadoru` and `config`: a restore deletes the record and its new copy under
        its mark, refuses a name of the record that is no file before the mark, and refuses an
        archive that names it. `tadoru config recover-pending` moves a record aside. These come
        before any pass reads the record (review PL10-C-003). `manual/backup.md`, `manual/cli.md`
        and `manual/troubleshooting.md`
  - [x] 10d4. `config`: the command path reads the record against the ledger, takes a list out of
        it once its command has an outcome, keeps a spent list in the process, and leaves every
        file that can be a list where a record cannot be used, with no pass that writes it yet
  - [x] 10d5. `config`: the pass writes and reads the record. Tests in `watcher/tests/owed.rs`:
        each case of the task line, with a stop before the list, inside it before its row, its flip
        and its projection, and after its outcome, a second stop, a refusal, a list changed or
        deleted after the stop, a removal that fails, a write, a flush and a second flush that
        fail, a read that fails, a record that does not read or of another history, a copy of the
        data directory, and a change of the API that recovery finishes. The test near the bound of
        256 MiB runs in the suite `bounds` of the extended checks. `manual/configuration.md`,
        `manual/cli.md` and `manual/troubleshooting.md`
- [x] 10e. `config` and `tadoru`: the file limit of the config root agrees with what holds (decision
      645). The staged record of 1 MiB binds near 4,700 files before `MAX_FILES` (10,000), and an
      adoption past it is refused with "what was staged is ... bytes, over the 1048576 allowed". The
      plan of the task picks between raising the staged cap and lowering `MAX_FILES` and its text,
      with its cost. As built (decisions 680 to 683 and 696, plan pass FL-P-001 to FL-P-006, reviews
      FL-A-001 to FL-A-009, FL-X-001 and FL-X-002): the record grows with each path, six bytes for
      each character that TOML escapes, and with each deletion, so no count alone agrees with a
      bound of bytes. A new set holds 2,000 files (`command::MAX_FILES`): the set of a command and
      of its dry run, in the judgment, and the active set of a restore. What is measured is that
      2,000 files of paths of 71 bytes or less with no escape fit in 1 MiB with as many deletions
      and 200 zones at their most marks. A long list path or name of a zone file takes more. A set
      that is already recorded keeps the count of 10,000 (`MAX_FILES_READ`): the walk, a start, a
      recovery and the read-back of a stage, so a server that an older build left with more still
      starts. Such a set may keep its count or shrink, so its checkpoints, the moves of its serials
      and its edits go on, and it never grows (decision 683). A rollback has the same room, from
      the count that the ledger records for the running generation, so it stays the way out of a
      damaged one (decision 696). The judgment builds the record of the set with its deletions and
      its marks, the nonce at its longest, and refuses one past `state::MAX_GENERATION_BYTES`, so a
      dry run and a save refuse alike, both up to 32 bytes early. The stage checks its real record
      once more before the rename. A restore checks its active set before its mark: 2,000 files,
      or up to 10,000 that the ledger of the archive records (decision 696), and a bound with each
      zone at its longest marks and one move, and each move of that record, which the adoption
      carries (decision 682, review FL-X-001). So it fails safe: it can refuse an archive whose
      record fits, and never takes one that does not. A generation of the history past 2,000 files
      still travels in an archive. The digests of the set are made in the judgment and again in the
      stage, which a later change can share (review FL-A-009). Tests in `command/file_limit.rs`,
      `tadoru/src/cli.rs` and `crates/api`. `manual/troubleshooting.md`
- [x] 11. `blocklist-sources` and `tadoru`: the start and the offline status, before the read of
      the pass changes (review AB-C-002, Zeus decision 260). `load` takes the `ConfigManager`,
      and reads the list file of the running revision with `file_of`. It serves the stored set of
      a list file only where the blake3 of that file is `artifact.record.body`. `tadoru blocklist
      status` with the server stopped follows the same rule. The pass still reads the checkout, so
      this commit claims no read from the generation. `manual/blocking.md`. Tests:
      - a restart after the flip of an upload, a rollback with a newer stored set, and a stored set
        of a hand edit that the watcher refused: none serves, and the offline status agrees
      - a stored set with the same bytes and another action, `subtree`, `format` or `min_rules`:
        compiled or judged again
- [x] 12. `blocklist-sources` and `tadoru`: the pass reads a list file from the generation. This
      commit claims the serving of the bytes of the revision, and the start of task 11 holds it.
      `Refresher::new` takes the `ConfigManager`. The read by `file_of` at the revision of the
      snapshot of the pass, on a blocking thread. A file that the revision does not hold, and the
      stale generation of decision 259. Both guards of a publish compare `list_digest`, and a
      deadline stands for it. `manual/blocking.md` and `manual/troubleshooting.md`. Tests:
      - an upload with the projection held back past the pass that it wakes: the pass serves the new
        names, with no `unreachable` (review AB-A-001)
      - a hand edit that the watcher refuses is not served
      - a compile held in the middle while a revision changes the file alone: nothing publishes
      - a prune of the generation of a long sweep while the digest of the source stays the same.
        The pass writes no record and keeps no deadline. The sweep reads the source again under
        the snapshot that runs (review AB-C-001).
      - a restart after a revision that changed the file, with a stored set of the old file: the old
        set does not serve, and the first pass serves the new file
- [x] 12b. `blocklist-sources`: a file that an immutable revision does not hold, and a damaged
      list file of the running revision, are tried again at the ordinary interval of the source
      and warn once, not every half minute (review LA-A-006). As built: `Outcome::NoFile`, whose
      record stays `unreachable`, for the facts of the generation alone (review RW-A-001), with a
      deadline that stands for its revision alone (review RW-A-002), and `Warned`, which keeps the
      words of the last warning of each source and says it again only where the words change or
      the source did something else. Tests: a revision with no file at the
      path, and a damaged file of the running generation: the next read is at the interval, and
      the log says it once
- [x] 13. `blocklist-sources` and `api`: `next_at`. `Refresher` publishes `NextReads` with what each
      deadline stands for, and the route filters it against its snapshot and the monotonic clock.
      `manual/api.md` and `manual/blocking.md`. Tests:
      - `next_at` after a pass, within the jitter of the interval
      - absent before the first pass, and absent at once after a change of the URL or the file of a
        source, while the refresher is held on an earlier source
      - the half minute after a host that did not answer
      - a refresh asked for leaves it as it was
- [x] 14. `config`: `config::catalog::BLOCKLISTS` and `KnownList`, with the evidence of each entry
      in a comment and the tests of the rules that a test can hold, every text field and the
      comments included. Tests: each rule, and a broken entry for each rule, refused by the test.
      The review reads the evidence.
- [x] 15. `api`: `GET /api/blocking/catalog`, with `source` from the running snapshot.
      `manual/api.md` and `manual/blocking.md`. Tests: the answer holds every entry, `source` names
      a source with the same URL, and a viewer reads it.
- [x] 16. `api`: the check of a list for an upload, with no route. `Compiler` and
      `gate::admissible`, with the reading and the limits of the source as the new revision will
      name them. `current` is the serving set under the key of the new revision, and `declared` the
      count of the header. The caller says whether the continuity gate runs. It runs on a blocking
      thread by a deadline, and keeps a `Charge` until its task ends. A check that nobody waits for
      stops at its next step. Task 16b holds the schemas. Tests:
      - each row of the table of "A malformed file" that the check answers
      - the check and the pass agree on the same body and the same serving set, for each action
      - an explicit `min_share_percent` and `max_count_drift_percent`
      - a change of action: no `current`, so no continuity (review AB-A-005)
      - the continuity gate skipped, with every other gate still on
      - a set on disk that nothing serves: the baseline of the check and of the pass alike
      - the cheap gates before the sort, and counts of the sort that a refusal before it leaves
        unknown
      - a check past its deadline, a caller that goes away, a thread that starts after both, a last
        gate that crosses the deadline, and a verdict taken after it: the task ends later, and its
        `Charge` goes with it
      - a thread that panics, one that the runtime cancels, and a compile that fails
- [x] 16b. `api`: the problems `list-unusable` and `list-shrinks`, with no route: their schemas,
      the answer of each refusal of the check, and the words of the record for the detail. A list
      past the `max_source_bytes` of its source is `422 list-unusable` with the gate `too_large`.
      The counts of a refusal before the sort leave out the numbers of the sort. Tests: each
      document whole, against a literal, and each schema with its required members.
- [x] 17a. `api`: the identity of an upload and how its command stands, with no route.
      `list_upload::identity` (`ListText`, `Asked`, `identity_of`, `place_of`) and
      `list_upload::landing` (`Landed`, `Sent`, `repeat`, `applied`, `refused`): the look for a
      repeat, and the outcome of the submit and of the record of a refusal, with a repeat, a moved
      revision and an unchanged batch kept apart (reviews UP-P-001 to UP-P-003). Task 17 split in
      two, for its size. Tests:
      - one identity for each request, which holds no state of the revision, and another one for
        another id, text, action or accept, each pinned to the literal of its command id
      - a repeat found by the look, by the submit and by the record of a refusal, a refusal
        recorded under the key, and a ledger past the deadline
      - a moved revision: `409`, and a repeat before it
      - the same text with no key: unchanged by the applier, and never for a revision that moved,
        an equal request that landed first, or a damaged generation (review UP-001)
      - a command of the key that has not settled is no repeat for the look
- [x] 17b. `api`: who owns the list file and the batch of an upload, with no route.
      `list_upload::owner` (`owner_of`, `Owner`, `Unowned`) and `list_upload::batch` (`planned`,
      `Planned`, `Built`), with the change of `action` and the removal of `exceptions`. Tests of
      each part against a snapshot built by hand:
      - a new source, a new version, a change of action, and a change to allow over `exceptions`
      - a source with a URL, one with another path, a file that another source reads, an orphan
        file, and the same file written with `./`
      - a property over random files: a change of action keeps every other source and every
        other key (review UP-P-005), and through the applier, every other source and its limits
      - one identity for a creation and a replacement of one text (review UP-A-005)
      - a link on the way, a 65th source, and a plan past its deadline
      - each batch through the applier, with the text of `blocking.toml` that it writes
- [x] 18a. `api`: `uploaded` on `SourceReport`, through `report_of`, true where `list_path()` is
      `blocklists/<id>.txt`. `manual/api.md` and `manual/blocking.md`. Task 18 split in three, for
      its size. Tests: `uploaded` on a URL source, a hand-written path elsewhere, the place of an
      upload, the place written with `./`, and the place of another id, in the rows and in the
      `report` of a refresh of every source
- [x] 18b. `api`: the steps of the upload that wait, with no route yet (`list_upload::write`):
      the text and its digest, the stale check of `If-Match` by the deadline (review UR-P-002),
      the files of the base, the batch on a blocking thread (review UR-P-007), the submit and the
      record of a refusal. The outcome is `landing::Landed`, and `landing::refused` is generic over
      the refusal that stands. A thread that does not end answers its task id alone (decision
      469, review UR-P-003). Tests: a body that is not UTF-8, a panic whose text reaches neither
      the answer nor the log, a stale tag, a read of the record past the deadline, the files of a
      base that moved, the submit with and without a key, a write past the deadline that keeps its
      `Charge`, and a refusal that stands, is recorded, meets a repeat, or meets a moved base
- [x] 18c. `api`: `PUT /api/blocking/sources/{id}/list`, with no `accept` yet: its row of the
      large bodies with no socket, the head of the request marked by the guard of the role before
      the proof of the caller (review UR-P-001), one deadline of `WRITE_TIMEOUT` from it, and
      `ListUploaded` from `Landed` alone, never through the generic answer of `change_on` or
      `refuse_keyed`. `accepted` comes with task 19. In this commit the continuity gate refuses no
      upload. The revision lands, the pass refuses the file, and the operator takes it with
      `POST /api/blocking/sources/{id}/accept` and the checksum of `last_attempt.refused`. The
      manual says so until task 19, and says that an upload that adds a source or changes its
      action writes every `[[source]]` block again, and loses the comments inside them (decision
      470). `manual/api.md`, `manual/blocking.md` and `manual/troubleshooting.md`. Tests:
      - a new source: one revision with the file and the source, and the pass serves its names
      - a change between the read and the command: `409`
      - a keyed retry after the change landed, after another change, after a delete of the source,
        after a change of its action and after the prune of the generations, and the ledger of a
        manager opened again: each gets the first answer, with `repeat: true`
      - a keyed try that lands between the look and the submit, and between the look and the
        refusal; an equal upload with no key that lands first (`409`); a base that moves during a
        refusal, with a key and without (review UR-P-005)
      - the same text with no key, and with a key
      - a body of 16 MiB and one more byte, with and without a declared length
      - no credential (`401` before the body), and a viewer (`403`)
      - a body that is not UTF-8 and a query this route does not take: `400`, and nothing recorded
        (review UR-P-006). Each refusal of the route, and its keyed retry: `409 already-refused`
      - a 65th source, and the deadline from the head with the proof of the caller held
      - a second upload during the first, and an import (`503 busy`)
      - a client that goes away during the check and during the write, and the place of the large
        bodies free after a cut body, a body past its 10 seconds, an early refusal and a panic
- [x] 19a. `api`: the query `accept`, the check against the set that serves (`409 list-shrinks`
      without `accept`), and `422 accept-mismatch`. With `accept`, the continuity gate is not asked
      and the list lands. It runs no pass of its own yet: the pass that the revision wakes refuses
      it as smaller once more, and the old set serves until `POST /api/blocking/sources/{id}/accept`
      takes it. The manual says so until 19c. Task 19 split in three, as the plan of task 19 says
      (`blocklist-sources` waits for the audit of its files). `manual/api.md`, `manual/blocking.md`
      and `manual/troubleshooting.md`. Tests:
      - a list that keeps 74 of 100 rules at `min_share_percent = 75`: `409 list-shrinks` with
        its numbers and checksum, and its control of 75 that lands (review UA-P-007)
      - the same request with `accept`: it lands, the pass refuses it, and the accept serves it
      - a checksum of another list: `422`, and an `accept` that is not a checksum: `400`
      - a keyed `list-shrinks` and its retry: `409 already-refused`
- [x] 19b. `blocklist-sources`: `Refresher::accept_after`, pinned to the revision and the checksum
      through the last check before the publish (review UA-P-001), with the disk output of an
      accept prepared apart, and committed off the runtime where the pass publishes under the pin
      (reviews UA-P-002 and UA2-001). It waits for the guard
      by the deadline, with the clock read before and after (review UA-P-005), and answers that it
      did not start apart from a pass that it started (review UA-P-004). A checksum that the file
      of the revision does not hash to publishes nothing and records nothing (review UA-P-006).
      Tests: an accept pass before any pass of the timer, and one after the refusal of an older
      body (review AB-A-004); a revision that moves during the pass; the race of the disk output
      and a restart after it; a guard taken past its deadline, and one that comes free after it;
      a disk write held while the runtime runs on; a pass that panics; a rename that fails, and
      the temporary files of another process
- [x] 19c. `api`: the accept pass after the submit, `accepted` and `pass_running`, and the answers
      of each outcome. The unchanged form with `accept` runs the pass on the revision that runs,
      and a keyed repeat runs none. `manual/api.md`, `manual/blocking.md` and
      `manual/troubleshooting.md`. Tests:
      - a list that keeps less than its share: `409 list-shrinks`, then the same request with
        `accept` serves it, and the same again with no key is unchanged and accepted
      - a revision that moves before the accept pass: it publishes nothing
      - an accept pass past the deadline: `202`, and the pass publishes after it, and one that a
        revision supersedes after the `202`: it publishes nothing
      - a guard that another pass holds past the deadline: `200` with `accepted: false`
      - a keyed repeat with `accept` asks for no pass, by a count taken as each pass is asked
- [x] 20. `api`: `GET` and `DELETE /api/blocking/sources/{id}/list`. `manual/api.md`,
      `manual/blocking.md` and `manual/troubleshooting.md`. Tests:
      - the read of an uploaded list, and of a hand-written file that is not UTF-8, byte for byte
      - the read of a source with a URL, of a path that the revision does not hold, and of a path
        with `./`
      - a delete that takes the file and the source in one revision, and its keyed repeat
      - a delete of an orphan file that a `PATCH` left
      - a delete of a file that another source reads, and of a source that a group names: refused
      - a rollback after a delete brings both back, and the names serve before, stop, and serve
        again
      - the place of the large bodies held by the bytes of a read, a stale or a damaged revision,
        a revision between the file and the tag, a projection of a delete that failed or stopped
- [x] 20c. `config`: a root that the roots spell with doubled slashes, such as `/srv//state`, comes
      out of the stored words of a refusal too (review LD-I-001). Compare the normalized
      components of the path with those of the root, and keep the original spelling of the rest of
      the path. Test: root `/srv//state` and a certificate at `/srv//state/cert.pem`, which is
      stored as `cert.pem`.
- [x] 20d. `config`: a root that repeats inside a longer path is not taken out of it (review
      LD-I-002). Decide the boundaries of a path token from the original words, not from the
      words after an earlier match. Test: `/x/srv/state/srv/state/cert.pem`, with root `/srv/state`,
      stays as it is.
- [x] 21. `config` and `tadoru`: the import of names and the export move into `config::list_import`:
      `names_in` with the typed `Refused`, `with_names`, `exported(&Blocking, Which)`, `parsed`,
      `normalized` and the counts. The command line prints what it prints today. Tests: every test
      of the import of names and of the export passes unchanged, and each refusal of a line keeps
      its line in `Refused`. As built: `Refused` holds `line: Option<usize>` and `reason`, and
      `Refused::said_of(from)` gives the message the command printed. `names_in` no longer takes
      the name of the file, so the command line adds it. `Which` and `normalized` moved with
      `with_names`. `Written` and `parsed` moved too, because `with_rules` in `tadoru/src/cli.rs`
      uses them until tasks 22 to 24. `tadoru` keeps its `Which` for `clap`, and maps it to `list_import::Which`.
- [x] 22. `config` and `tadoru`: the read of patterns moves: `Pattern`, `rules_in` with the typed
      `Refused`, and `types_in`. Tests: every test of the import of patterns passes unchanged.
      As built: `Pattern` is public with public fields, because `with_rules` in `tadoru/src/cli.rs`
      reads them, and it stays in `tadoru` for now. `rules_in(body)` and `types_in(value, at)` answer `Refused`
      and no longer take the name of the file, so the command line adds it with `said_of`. The
      reason of a refused line ends in `, so nothing was imported`, and `holds no rules` has no
      line. New tests pin the text of each refusal. The refusal of a pattern that does not compile is
      pinned by its start and its end, because the middle is the message of `blocklist`.
- [x] 23. `config` and `tadoru`: the writer of patterns moves, 1 of 2: `fields`, `Same` and the
      texts of a type and an address. Tests: as today. As built: `fields`, `Same` (with `of` and
      `of_rule`) are public in `config::list_import`, because `with_rules` in `tadoru/src/cli.rs`
      calls them until task 24. The texts of a type and an address and `sorted` moved with
      `Same` and stay private. Two new tests pin the order of the keys of an entry and the
      comparison of a held rule with a rule to write.
- [x] 24. `config` and `tadoru`: the writer of patterns moves, 2 of 2: `with_rules`. Tests: as
      today, and the bound of 200 patterns at 200 and 201. `with_names` and `with_rules` then answer a
      typed error, `TooMany { total, bound }` or `Unreadable(String)`, in place of a `String`, so
      the route of task 26 picks its `422` by type and not by text (decision 590). As built: the error is
      `config::list_import::Untaken`. `Unreadable` holds the whole message of the old `String`.
      `TooMany` holds the two numbers only, and the two words of it differ by the list, so the
      command line asks `said_of_names(which)` or `said_of_rules()`, and prints what it printed.
      `tadoru` no longer holds the writer: it only reads the file, calls `list_import` and prints.
      `fields`, `Same` and `parsed` are private again, because nothing outside `list_import` calls them.
      The name `Untaken` avoids `zone_clock::Unwritten`, which `config` already has.
      New tests in `config` pin each message, the bound at 200 and 201, and a held entry written
      twice, which counts twice against the bound.
- [x] 25. `config`: a new fuzz target `list_import`, which changes no code that runs. It reads any
      file into each list. Its oracle: a refusal of one line names a line of the file. A refusal of
      the whole file names none. A file that the import takes, imported again into its result, adds
      nothing. The text of `blocking.toml` changes only where the import takes the file. Tests of
      four refusals of the whole file: the empty file, the bound of the entries, the bound of the
      patterns, and a `blocking.toml` that does not read. As built: the first byte of an input
      chooses the list, the bytes up to the first `0xFF` are `blocking.toml`, and the rest is the
      file. The oracle in `crates/config/tests/support/list_import.rs` also holds that the import
      counts each entry once, as added or held already, that a refusal past a bound names a total
      past it, and that an import that adds nothing leaves the same TOML. "Changes only where the
      import takes the file" is held as: the text differs where the import adds something. The
      seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`, and
      `the_four_refusals_of_the_whole_file_hold` in `tests/regressions.rs` holds the four refusals.
      The smoke run of 60 seconds found no crash.
- [x] 26. `api`: `POST /api/blocking/import` with `writer_or_socket`, and `GET
      /api/blocking/export`. `admin-portal-gaps.md` C10 reads "Built" for the routes.
      `manual/api.md`, `manual/blocking.md` and `manual/troubleshooting.md`. Tests:
      - an import of names, of patterns, and of a file with a bad line at line 5,000
      - the bound of 10,000 names, 200 patterns and 4 MiB
      - a file that adds nothing with no key: `unchanged`, and no command
      - a file that adds nothing with a key: a command and a revision. A retry of the key after the
        entry is removed, and after a restart, gets the first answer and imports nothing. The key
        with another body or another `into` is another import (decision 638, review AB-C-003)
      - a keyed retry after the change landed and after another change
      - the socket: root and the uid of the server prove an operator, and another uid does not
      - a token or a cookie on the socket wins over the kernel's word, and the actor is `uid:<n>`
      - a TCP door takes no word of the kernel, and a session needs its forgery token
      - an export with notes, and a viewer's export
- [x] 26a. `config` and `api`: the parts that the import shares, with no route yet.
      `config::list_import::Untaken` gains `NoAddress { line }`, so a `;reply=IP` rule where
      `blocking.toml` names no address keeps the line of the file that holds it, after comments
      and blank lines too (review IR-P-003), and the command line prints what it printed. The steps
      of the upload take an import: `list_upload::landing::Act::Import`, `write::stale_for`, and
      `write::confirm`, which holds a base and an `If-Match` under the lock of the applier and
      records nothing (review IR-P-001). The words of who owns a list file take their own
      `list_upload::owner::Act`, of the upload and the delete alone. A refusal recorded under a key
      can carry words of its own (`write::Request::summary`). Every body that the guard reads keeps
      its bytes in a `Charge`, a small one too, so a task that holds the body past the answer keeps
      them counted (review IR-C-001). `distinct_names_in` and `with_distinct_names` read and write
      each name once and stop at the name past the bound, and `with_names` refuses at that name too
      (review IR-A-002). Tests: the line of `NoAddress` and the stop at the bound in `config`, the
      oracle of `list_import` holds that line and that the two reads of names agree, and `confirm`
      against a base that moved and a stale `If-Match`.
- [x] 26b1. `api`: the parts of the import that its handler calls, with no route yet: the name of
      the command by `into` and the SHA-256 of the body, the digest and the plan on blocking threads
      that keep the charge of the body, the read of `blocking.toml` of the base, the refusals
      `invalid-import` and `too-many-entries`, and one title of `invalid-import` for this route, the
      zone import and the merge of records (review IR-A-001).
- [x] 26b2. `api`: `POST /api/blocking/import`. As built: the plan, the steps, the answers and the refusals are in
      `crates/api/src/list_import.rs`. The command is named by a batch of a `ReplaceFile` of
      `blocking.toml` with the SHA-256 of the body and a `Set` named `import` with the word of
      `into`, which no other route builds. The import reads `blocking.toml` from the generation of
      the base, and the bytes go to `names_in` and `rules_in` as they are, so a line that is not
      UTF-8 is refused as its line and no body is refused whole as `400`. The words of
      `invalid-import` are built from the fields of `Refused`, `line <n> <reason>`, since
      `said_of` names a file and a body has none. The steps of the upload are shared through
      the parts of task 26a. A repeat that the
      submit finds, after a try of the key landed while this one planned, omits the counts. The
      title of `invalid-import` is one for this route, the zone import and the merge of records
      (review IR-A-001). A refusal under a key records the words `import into <list> of
      blocking.toml` (review IR-A-003). A moved base is the `409` that records nothing, so the same
      keyed request lands when sent again (review IR-C-002). Tests: the list
      of task 26, the late repeat and the callers of decision 638, the no-op held to its base
      (IR-P-001), the credentials on the socket that prove nobody (IR-P-004), and the row of the
      guard.
- [x] 26c. `api`: `GET /api/blocking/export`, C10 of `admin-portal-gaps.md`, and the tick of task
      26. As built: `crates/api/src/list_import/export.rs` writes `list_import::exported` of the
      running snapshot, and the tag of the same revision, also where a revision lands between the
      two. Its row of the guard takes no socket. Tests: the content of each list against a file of
      every kind of entry, with notes of two lines and an edit of the config root that waits, an
      empty list, the refusals of the query and of a caller, the socket, and the tag.
- [x] 26d. `api`: every settings write made from a body passes its charge into `Change.keep`, so a
      write past its deadline keeps its bytes counted (review IR-K-001, decision 650). As built:
      `PATCH` and `PUT` of `/api/server`, `/api/node`, `/api/blocking` and `/api/clients` pass the
      charge through `patch_file`, `replace_file` and `apply` into `Change.keep`. The four checks,
      `POST /api/<file>/check`, keep it in the task of the check. `POST /api/zones` and
      `PATCH /api/zones/{id}` keep it in the change and in the record of a refusal under a key, which
      `routes::Refused::keep` carries. `POST /api/zones/{id}/records` and `.../records/import` keep it
      in the read, the lookup of a repeat and the write of the change. A rollback, the deletion of a
      zone and the freeze pass none, because their payload is made of the path. `apply_and_say`
      lost the two arguments that each caller set to the same value. Tests: for each of those 18
      requests, a write held behind the lock past its deadline answers `503`, keeps its bytes in the
      protected budget, and gives them back when it ends. A test hook holds the reads and the repeat
      lookups of the two record routes inside their tasks, and the charge stays until it lets go.
- [x] 26e. `api`: the small bodies of node secrets and of the account, token and password writes
      keep their charge in the task that holds them (review of 26d, decision 655). As built:
      `PUT /api/node/secrets/{name}` puts the charge in `node_secrets::ChangeAsk::keep`. The task of
      the binary drops it with the permit, once the change is answered and logged.
      `POST /api/setup`, `POST /api/accounts`, `PATCH /api/accounts/{account}`,
      `PUT /api/accounts/{account}/password` and `POST /api/tokens` keep it in their blocking task
      through `routes::Held`, and the setup also in its read of the token (review SC-A-001). The
      timeout of the request, or a client that goes away, drops those handlers while the task runs
      on. The three `DELETE` routes and the clear of a secret pass none, because their payload is
      made of the path. A login still gives its bytes back at the answer, in its read of the account
      and in its check of the password, as `10-web-console/01-console-listener.md` says.
      `guard::Budgets::protected_in_flight` reads the protected bytes in flight for the tests of the
      binary. Tests: a write of a secret held by the task past the wait of its handler answers
      `503 secret-uncertain` and keeps its bytes, and a clear keeps none. Each of the other five
      writes, stalled in its task by a test hook, answers the `503` of the timeout and keeps its
      bytes. Each gives them back when its task ends, within 30 seconds of the wall clock, because
      two of them hash a password (review SC-A-004). The read of the setup token, held at its gate,
      answers `accounts-busy` and keeps the bytes. A write held in the binary at its write keeps the
      bytes past the `503`, and the budget is whole once it ends (review SC-A-003).
- [x] 27. `tadoru`: `tadoru blocklist import` against a running server, through the socket, with a
      random key for each run and the retries of ADR-150 point 9. The offline path stays.
      `manual/cli.md`, and C10 reads "Built". Tests: an import against a running server, a retry
      after a lost answer that gets the first answer, and the offline path with no server.
      As built (decision 674): the online path is `tadoru/src/cli/blocklist_import.rs`. The probe of
      the socket chooses the path: a server that answers takes the import, nothing that answers
      sends the command to the path with no server, and a socket that this cannot judge, or a probe
      past 5 seconds (`Running::on_within`), is a refusal with no fallback. Where nothing answers
      and the state root is held, the words name the socket that was asked, and a server over the
      same roots with its socket in another runtime directory (IC-A-004). The socket of
      `--runtime-dir` chooses the server, and the roots of the config and the state choose where the path with no server
      writes. The command reads the file with the readers of `config::list_import` first, so a bad
      line is refused in the words of the path with no server, and nothing is sent. Every try sends
      the same bytes (`Running::change_keyed_bytes`), the same `into` and the key
      `blocklist-import-<32 hex digits>`, and no `If-Match`, because an import adds and the server
      plans it against the revision that runs. The tries are those of `zone change`
      (`zone_change::tries`): four, a lost answer, a 503 and a 500 that no row keeps sent again, from
      1 to 10 seconds apart by `Retry-After`. A `409 stale-revision` ends the run, which the server
      kept nothing of. Only a `200` that reads, a repeat, a `422` and `already-refused` settle a try
      whose answer was lost. Every other answer after such a try, `409 unfinished` on any try, and a
      run out of tries say that the import can have landed. Those words read what runs over the same
      socket (`GET /api/blocking`) and say how many of the entries of the file it holds, name each
      command that an answer named, and give the command to run again with each root of the run,
      `--config-dir`, `--state-dir` and `--runtime-dir`, and the file, each as an absolute path, so a
      run again from any directory after the server stopped writes to the same installation
      (reviews IC-X-001, IC-A-001 and IC-K-001). A try that gets no answer
      in 40 seconds is said as the time alone, and these words say what to read (IC-X-002).
      A keyed import that adds nothing makes a revision of its own (ADR-337 point 11), and the line
      says so. The repeat comes from the ledger in the state root of the server, so it holds across a
      restart of the server over the same roots. A server over other roots at the same socket never
      saw the first try, and takes the import as a new one (review IC-P-002). A comment that is not
      UTF-8 is refused by the reader, as with no server, so no body that is sent differs as text and
      as bytes. Tests: the request, the tries and the words against a fake server that keeps the
      bytes, the stale and unreachable sockets, a probe that never ends under a paused clock and a
      held root, and the built binary against a server, through a relay that drops the first answer, with and without a restart, and a
      relay that drops every answer, whose command to run again then lands with the server stopped.
- [x] 28. `blocklist-sources` and `ci`: the test `catalog_lists_answer`, kept out of `cargo test` by
      `#[ignore]`, and the run of it in `extended-checks.yml`. The test reads each address of the
      catalog and compiles its body. It changes no code that runs. Check: the command of "The
      catalog", by hand, once. As built: the test is in `crates/blocklist-sources/src/catalog_check.rs`,
      a module of the tests, because the fetch of the crate is not public. It fetches each entry at
      once with the real fetcher and its 60 second deadline, and tries a failed fetch up to three
      times, 5 seconds apart, keeping the cause of the last. It builds the source of the entry once
      (`Blocking::from_text`), takes its limits with `limits_for`, and reads the body through the
      gates of a first pass. The floor of a published list, 100 rules of its action, holds the
      count. It stops before the write of the pair, so it leaves no file and needs no root. It
      lists every list that failed, each as `id: cause`, before it fails. Two tests with no network
      hold the refusal of a page of HTML and of an empty body by the variant of the gate. The step
      is in the job `real-lists` of `extended-checks.yml`, runs even after a failed step, and fails
      unless the output says `1 passed`. By hand on 2026-11-19 both entries passed
      (`hagezi-pro` and `oisd-small`). With an address broken on purpose, the test named both.
- [x] 29. Tests and docs: the exit criteria of the phase through the routes, the backup boundary and
      the way back. It changes no code that runs. `manual/backup.md`. Tests:
      - an upload, then a query for one of its names: blocked after the pass of its revision
      - an allow source over a block source: the name answers normally
      - a backup with an uploaded list, and a restore onto a fresh root that serves it with no
        network
      - the way back of "A downgrade": the older build starts, an allow name is not blocked, and a
        source of a removed file is gone. The test is `#[ignore]`, and takes the older binary from
        `TADORU_OLD_BINARY`, as in feature 01.
      As built: the first three tests are in `tadoru/tests/lists_exit.rs`. The fourth is in
      `tadoru/tests/downgrade.rs`, so it runs with the tests of feature 01 at the check of a
      release. They share the helpers of `tadoru/tests/lists/mod.rs`. The upload test asks each
      name before the upload too. In the allow test, a client in a group of the block source alone
      still gets the blocked answer. That client is at 127.0.0.2, so this part runs on Linux alone.
      The restore test checks that the archive holds the list file in its generation and no
      compiled set. Its forwarder is a port that answers nothing. Each build without `action` is
      also from before schema 24 of `control.sqlite`, so it refuses the state root of this build.
      So the way back of the test takes a fresh state root, as "Going back to an older build" of
      `manual/backup.md` says. After the steps, the older build starts on a copy of the config root
      of this build, as a first start. The steps are three revisions through the routes. Two
      deletes remove the allow source and the large list, each with its file. One `PATCH` writes
      the `[[allow]]` entry and sends `enabled` as `null`, which leaves its line as a comment.
      First, the test checks that the older build refuses `action`, `enabled` and a list file past
      4 MiB. So `TADORU_OLD_BINARY` must be from before task 5, the key `action` (`b6dc7bf9c`),
      such as its parent. That build serves the tests of feature 01 too.
- [x] 30. `blocklist-sources`: the test `a_damaged_list_file_waits_its_interval_and_warns_once` of
      `refresh.rs` found no warning in its capture of the log, where it wants one. It failed once
      in the full run of the landing of 11.07 task 5 and 11.05 tasks 22 and 23, and passed 8 of 8
      reruns under the lock (decision 601). It failed again in the next landing, of 11.05 task 13.
      Find why the capture misses the warning under load, hold the test at a gate in place of
      time, and give each wait a deadline. [about 60] As built: the cause is in the capture of the
      tests, not in the code. `tracing` keeps one interest per log line for the whole process.
      Where the capture is the one subscriber registered, the first thread that meets a line
      decides its interest by its own subscriber. A thread of another test has none, so it decides
      "never", and the capture loses the line. `logging` and `logged_as` of `store.rs` now keep a
      second subscriber registered for the whole run, as `capture` of `crates/config/src/zones.rs`
      does. So every live subscriber decides each line met after the first capture registers. The
      sweep of the test waits at the gate `sweep_waits_at`, and the test then waits for the guard
      of the passes, in place of two polls. Each wait ends at 10 seconds. Tests: a capture holds a
      line that another thread met first, in a child process of the test binary, so its capture is
      the first subscriber there. Under a busy loop on each core, the tests of the crate at main
      db7920953 failed this test in 2 of 10 runs, and with this change passed 30 of 30 runs.
- [x] 31. `pipeline`, `resolver` and `tadoru`: the fix of task 30 for the other tests that capture a
      log with one subscriber alone, with one shared pattern (decision 607). The tests are in
      `crates/pipeline/src/lib.rs` (near lines 20917, 24345 and 24430),
      `crates/pipeline/src/transfer/tests/ixfr/answers.rs` (line 212),
      `crates/resolver/src/connections.rs` (lines 1185 and 1344), `tadoru/src/logging/file/tests.rs`
      (line 177) and `tadoru/src/logging/zone/tests.rs`. It changes no code that runs. Tests: in
      each crate, a capture holds a line that another thread met first, in a child process.
      As built: each crate keeps one function, `registered_beside`, that holds a second subscriber
      for the whole run, as task 30 did in `blocklist-sources`, and each capture of a test calls it
      first. In `pipeline` it is in the new test file `src/capture.rs`, with `logging(level)`, which
      the four captures use in place of four copies of a writer. In `resolver` it is in
      `scripted.rs`, which `logged` and the two captures of `connections.rs` call. In `tadoru` it
      is in `logging.rs`, which `logged_as`, `capture` of `logging/file/tests.rs` and `log_in` of
      `logging/zone/tests.rs` call. The test `a_capture_holds_a_line_that_another_thread_met_first`
      runs in a child process of its test binary in each of the three crates, with a deadline of a
      minute. In `resolver` the child runs the existing test of `scripted.rs` through `logged`. Without
      the second subscriber, it fails in each crate. In `tadoru`, `Captured` of the tests of
      `logging.rs`, the two pipe captures and `wait_for_warns_once_and_waits_on` of `main.rs` call
      `registered_beside` too. The captures through `aname`, and `Logged` of `listeners.rs`, hold
      a second subscriber of their own.

Notes for Zeus:

- 31 tasks: 2 of docs, 29 of code, tests and CI. Of high risk: 2 to 6, 8 to 12, 16 to 24, 26 and 27.
  Each touches one of these:
  - an ADR, or the compile of untrusted bodies
  - durable configuration and its bounds, or the pass that publishes the sets
  - each path of the blocking test, or an authorization
  - a body of 16 MiB, or a move of a parser that the API then reaches
  Of medium risk: 1, 7, 13, 14, 15, 25, 28, 29, 30 and 31. Tasks 25 and 28 to 31 change no code that
  runs, so each gets one Athena review. Task 7 adds reports that read a fixed value.
- Each task is near 400 changed lines of code and docs, with its tests on top. Task 1 is the size
  exception of decision 255.
- What the console needs, by task:
  - 5, 13, 18 and 19: "Add list" with "Block these names" or "Allow these names", the accept of a
    smaller list, and the column of the next read
  - 15: "Add a known list"
  - 7 and 8: the field "Blocking" and the top bar
  - 20: the row of an upload
  - 26: the Rules page, which has no console feature yet (`console-rows.md`)
- Two new fuzz targets: `list_compile` in `blocklist` (task 3) and `list_import` in `config` (task
  25). Each runs a smoke campaign of 60 seconds in its task.
- The manual says "Your own entries beat every list, in both directions". A source with
  `exceptions = "global"` already breaks it: its `@@` line beats a `[[block]]` entry. An allow
  source breaks it in the same way. Task 5 corrects the sentence in `manual/blocking.md`.

## Testing

- **An upload blocks its names.** `PUT /api/blocking/sources/home/list` with three names answers
  200 with one revision. The pass that the revision wakes serves the names, and a query for one is
  blocked. `GET /api/blocking/sources` names `home` with `uploaded: true`.
- **An allow source allows its names.** A block source holds `ads.example.com`, and an allow
  source holds it too. A group that uses both gets the answer of the upstream. A group that uses
  the block source alone gets the blocked answer. The health says that the allow source serves.
- **A list file serves the bytes of its revision.** With the projection held back past the pass
  that the revision wakes, the pass reads the new file from the generation and serves it, with no
  `unreachable`. A pass that a
  new file overtakes publishes nothing. A restart does not serve a stored set of another file.
- **A block source keeps its set across the upgrade.** Its fingerprint equals a literal of the
  build before, so no set compiles again.
- **The setting and the switch stay two states.** Each pair of the two gives the answer of a query,
  the state route, the health and the two gauges, and each names its state.
- **A malformed upload is refused whole, before a revision.** Each row of the table of "A
  malformed file". A smaller list asks for its accept, and the accept serves it.
- **A keyed retry gets its first answer**, on the upload, the delete and the import, after another
  change, a restart and a prune.
- **A change between the read and the command is a 409**, on the upload, the delete and the
  import. The file that landed is not written over.
- **A shared file stays with its other source.** An upload and a delete each refuse it.
- **The catalog holds its rules.** Each entry is a source that the check of `blocking.toml` takes.
- **`next_at` follows the timer.** It moves with each deadline, hides at once after a change of
  its source, and a refresh asked for does not move it.
- **An import works against a running server**, through the socket, and is all or nothing.
- **Fuzz.** `list_compile`, `list_import`, `read_line` and `blocking_read`, each with a smoke
  campaign of 60 seconds in its task.

## References

- `04-blocking-and-first-deploy/01-blocklist-engine.md` - the reader, the sources, the entries and
  the import.
- `04-blocking-and-first-deploy/02-atomic-list-compilation.md` - the pass, the gates and the
  deadlines.
- `04-blocking-and-first-deploy/04-blocking-responses.md` - the switch in memory.
- `04-blocking-and-first-deploy/06-client-groups.md` - the order of the blocking test.
- `04-blocking-and-first-deploy/08-cname-cloaking.md` - the test of an answer.
- `08-encrypted-transports/08-discovery-of-designated-resolvers.md` - the target of a designated
  resolver.
- `10-web-console/05-blocking-and-clients.md` - the routes of `blocking.toml`, the refresh of every
  source and the search.
- `09-authoritative-zones/04-zone-files.md` - the zone import, whose identity and large body this
  feature follows.
- `99-reference/admin-portal-gaps.md` - gap C10.
- `00-project/05-storage-layout.md` - the config root and the state root.
- ADR-012, ADR-013, ADR-022, ADR-025, ADR-029, ADR-030, ADR-031, ADR-032, ADR-092, ADR-093,
  ADR-099 and ADR-150 in `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` - where each function goes in the console.
- `tadoru-console/docs/99-reference/server-requests.md` - the rows marked 11.02.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457) - problem details for HTTP APIs.
