# Client Groups

Tracked in [#37](https://github.com/bitcldr/tadoru/issues/37).

## What

A group is a policy with a name, and a client belongs to one. The group says which
blocklist sources apply. It also says which names the operator allows or blocks for that
group alone, and what a blocked answer looks like for it.

One phase-04 exit criterion is two groups behaving differently. The example in it is a
`kids` group on a stricter list beside a `trusted` group with nothing blocked. This
feature is what makes that a file rather than two servers.

## Why

Blocking that is the same for the whole house is blocking somebody turns off. The
children's tablet wants a strict list and the work laptop wants none. A house with one
policy ends on the weakest one nobody complains about.

The other half is explainability. A blocked query's log row already has a column for the
group (`03-config-store-and-api/11-query-log.md`), and until this feature it holds
`default` and says nothing. With groups it answers the question an operator actually asks:
not "is this name blocked" but "why was it blocked for that machine".

## Spec

No RFC.

### Groups live beside the clients

`clients.toml` holds both, because a group is what a client is for. The API resource phase 03
reserved for them is one resource as well, which is `/api/clients`.

```toml
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]
group = "kids"

[[client]]
name = "work-laptop"
addresses = ["192.168.1.50"]
group = "trusted"

[[group]]
name = "kids"
sources = ["hagezi-pro", "hagezi-tif"]
block = ["socialmedia.example"]
mode = "nxdomain"

# Nothing is tested for this group at all.
[[group]]
name = "trusted"
sources = "all"
blocking = false

# Every source that is enabled, whichever ones those are tomorrow.
[[group]]
name = "default"
sources = "all"
```

A client names its group and a group does not name its clients. One direction, because a client
is the row an operator adds and a group is the policy they wrote once. Two directions let a file
disagree with itself.

A client with no `group` is in `default`. A `default` group that nobody declares behaves as
`sources = "all"` with the global blocking mode.

### `sources` says which, and `blocking` says whether

`sources` takes the word `all` or a list of source ids. `all` is not the absence of the key: it
is a value that says "every source that is enabled, including ones added later". A list freezes
the membership, which is what an operator wants for a group they tuned.

```toml
sources = "all"                       # every enabled source, now and later
sources = ["hagezi-pro"]              # this one
sources = []                          # no source lists
```

The first draft made the absence of the key mean `all` and an empty list mean none. Review was
right that this is a trap: two lines that differ by two characters meant opposite things, and
declaring `default` only to change its mode silently froze its source list.

`blocking = false` is the separate switch, and it is what the `trusted` group in the exit
criteria needs. `sources = []` removes the lists and leaves the manual entries, both the
group's own and the baseline ones. A group with an empty list therefore still blocks what
an operator typed. Nothing is tested at all for a group with `blocking = false`. Review
found the first draft claiming an empty list turned blocking off, which it does not.

`sources` is required even where `blocking = false`, and the `trusted` example above shows it.
An operator turns that switch back on. A group refused then, for a key nobody wrote, is a
refusal at the worst moment. One rule for every group is also one sentence to read. The first
draft of the example left the key out, and the implementation refused it.

### A group naming a source that does not exist is refused

`blocking.toml` defines the sources and `clients.toml` names them. A name in one that the other
does not define is a refused revision, and the message names the group and the source.

That check is the cross-file validation phase 03 deferred to this phase
(`03-config-store-and-api/03-generations.md`). It runs where a generation is checked, before it
becomes current, so a typo in a source name never reaches the query path. Both files are in one
generation, so the check has both in front of it.

The implementation is `crates/config/src/cross_file.rs`, and three places call it.
`command::validate` is the write path, and every command, every adoption and every start go
through it. It runs the check last, because each file has to be a file before it can disagree
with another. `load` in the same crate reads a configuration root as one set. `check_set` takes
names and text with no directory to read, which is what a restore has: it checks the staged
copy, so an archive this build cannot run on replaces nothing.

`tadoru config validate` reads one file, so it cannot see this refusal. The manual says so on
the page that lists it.

The message names the group, the id, and the ids `blocking.toml` defines. It cuts that list at
eight and counts the rest, because sixty-four ids of forty characters is over two kilobytes in
one log line.

A client naming a group that does not exist, and a group named twice, are both refused in
`clients.toml` alone. Neither needs a second file, so neither is here.

A source that exists and is **disabled** is not an error. A group keeps naming it, the group's
record says the source is off, and nothing is tested against it. Disabling a list for an
afternoon is a normal thing to do, and it must not need an edit in a second file.

Renaming a source needs both files to change together, and the way to do that is worth writing
down. A `Batch` payload is one revision over two files
(`03-config-store-and-api/04-command-write-path.md`). No route builds one yet, and that is an
open task in `09-http-api.md`. By hand it is three steps: add the new id
in `blocking.toml`, switch the groups in `clients.toml`, then delete the old id. The watcher
makes one revision per file it sees change, so a rename done as two edits has an intermediate
revision that fails this check. Review found that, and the answer is the sequence rather than a
looser check.

### What a group carries

| Key        | Holds                                                                    |
| ---------- | ------------------------------------------------------------------------ |
| `name`     | The name a log row and an API answer use                                 |
| `sources`  | `all`, or a list of source ids from `blocking.toml`. Required            |
| `blocking` | `false` turns every test off for this group. Defaults to `true`          |
| `allow`    | Names allowed for this group, above the baseline entries                 |
| `block`    | Names blocked for this group, above the baseline entries                 |
| `mode`     | `zero`, `nodata`, `nxdomain` or `address`. Absent, with both addresses absent, takes the global answer |
| `block_v4` | The A address, where `mode` is `address`                                  |
| `block_v6` | The AAAA address, where `mode` is `address`                               |
| `cname_blocking` | Whether the names inside an answer are tested. Absent takes the `blocking.toml` answer |
| `canary`   | Whether the canary domain is answered. Absent takes the `blocking.toml` answer     |
| `private_relay` | `allow` or `block`, for the Private Relay names. Absent takes the `blocking.toml` answer |

A group states its whole blocked answer or none of it. A group that writes any of the three
keys writes all of what it wants. A group that writes none takes the `blocking.toml` answer
whole. `blocking.toml` carries the same three keys as one answer.

An earlier version of this table gave each key its own global default. That cannot be checked
in `clients.toml`. `block_v4` alone waits for the other file to say whether the mode it inherits
is `address`. A mode nobody can see then decides whether that address is a value or a refusal.
Found by review, which read this table against the prose further down and found them different.

Two address keys rather than one `address`. `Blocked` needs a value per family and
`blocking.toml` already spells that as `block_v4` and `block_v6`
(`04-blocking-responses.md`). The same two names here make the group keys read like the
global ones. The implementation calls one checking function for both files, rather than a
copy of it. The first draft of this table wrote one `address` key, and it left `nodata` out
of the mode list.

`cname_blocking` resolves the same way as `blocked`: the group's key where it wrote one, and the
`blocking.toml` answer where it did not. It changes what the group is protected from, so it belongs
with the rest of the group's protection. `08-cname-cloaking.md` has the test itself, and the review
that moved the key here from `blocking.toml` alone.

`answer_ttl_seconds` stays global. A lifetime per group is a knob with no question behind it, and
every setting in a file is something somebody has to read.

`04-blocking-responses.md` holds the modes themselves. This feature is what makes the choice per
group, which that file promised.

### The order a request is tested in, in full

The top-level `[[allow]]` and `[[block]]` entries of `blocking.toml` are called **baseline**
entries here. They apply to every group that tests anything. Review found "global" doing two
jobs, one of which implied "unconditional", which they are not.

Per request, in this order:

1. The disable switch. Blocking off means the query is answered normally
   (`04-blocking-responses.md`). The setting `enabled` of `blocking.toml` is read with the switch
   at this step (`11-console-parity/02-allow-and-block-lists.md`).
2. The bypass list, by client address. A match answers normally.
3. The client's group. `blocking = false` answers normally.
4. The two built-in answers, which are the canary domain and the Private Relay start-up names.
   Only their own settings, `canary` and `private_relay`, turn them off
   (`09-bypass-prevention.md`). Before step 5, because an allow entry is a rule about advertising.
   These two answers are about which resolver a client uses. After step 3, because each step above
   is the operator withdrawing the policy. A server that filters nothing must not say it filters.
5. Allow, narrowest first: the group's own allow entries, the baseline allow entries, the allow
   entries of the group's sources that carry `exceptions = "global"`, and the group's `allow`
   regex rules (`07-regex-rules.md`). A hit at any step ends the test.
5. Block: the group's own block entries, the baseline block entries, the group's sources in the
   order the group names them, and the group's `block` regex rules. Each source answers for
   itself, with its own scoped exceptions inside it (`01-blocklist-engine.md`).

Steps 1 to 3 are three ways to answer without testing anything, and the first draft of this file
listed none of them. Step 5 gained the source exceptions that `01-blocklist-engine.md` had
already put in the first allow tier. Review found both gaps.

A group's allow entry beats a baseline block entry, and that is deliberate. It is the narrowest
statement anybody made: this name, for these machines. The word baseline is what keeps that from
reading as a contradiction, because a baseline is what applies where nothing more specific does.

The order of the block steps changes no answer, because a block is a block. It decides which rule
the log row names, and naming the operator's own entry before a list is what an operator expects
to read.

### The sets are shared, and a group holds keys

A group holds a `SourceKey` per source, which is the source id plus the fingerprint of the
settings it was compiled under (`02-atomic-list-compilation.md`). The compiled content lives in
one map that the refresh task owns, and the map holds the `Arc<Compiled>`. So two groups naming
one big list hold two keys that resolve to one entry.

That is the memory rule this phase is built on. A house with four groups and a two million name
list pays 59 megabytes once (`01-blocklist-engine.md`), not four times.

A request therefore loads two guards: the policy from the published configuration
snapshot, and the content map from the refresh task's own swap. The first draft said one
load gave a request everything, and review was right that it cannot. What makes two loads
safe is the key. Content compiled under settings this revision does not name is not found,
so no request mixes a group from one revision with content built for another.

A group's own allow and block entries are not a source, so they are not `Compiled`. That
type carries a source's identity, its counts and its exception scope. They are a `Rules`
value, which is the four sets and nothing else, and `Compiled` holds one of those beside
its identity (`01-blocklist-engine.md`). Review found the first draft giving a group a
source's type.

The cost is one search per source per request rather than one search over a merged set. A group
with three sources is three binary searches, and the benchmark task in
`01-blocklist-engine.md` is where that number stops being a guess.

### The cache stays out of it

Blocking is tested before the cache lookup (`01-blocklist-engine.md`), so a group changes
nothing about a cache key and ADR-004 holds. One answer for `example.com` serves the
trusted group, and the kids group never reaches the cache for a name its policy blocks.

That is the property that lets per-group policy be cheap. A policy in the cache key
multiplies the cache by the number of groups, and a homelab has one cache worth of memory.

### What the log row says

Two columns rather than one, and `04-blocking-responses.md` adds them both in this phase's
migration:

| Column         | Holds                                                                  |
| -------------- | ---------------------------------------------------------------------- |
| `block_origin` | `source`, `baseline`, `group`, `regex`, or a name a later feature adds |
| `block_list`   | The source id, where the origin is a source. Empty otherwise           |
| `block_group`  | The group whose policy applied                                         |
| `block_rule`   | The rule as this server holds it                                       |

The first draft put source ids, the word `manual` and group names in one column. Review
found two problems with that. A source called `manual` collides with the word. Phase 03
also built `block_list` to mean "which list matched", so a group name in it makes the
column mean two things. A typed origin beside the id answers both.

`store_clients = false` clears `block_group` and every column that names a group, for the reason
`05-client-identity.md` gives: a group of one machine is that machine's name. `store_names =
false` clears `block_rule`, because a rule is a name.

### Reading and changing it

`GET /api/clients` answers the clients and the groups of the running revision, with each
group's resolved source list. A reader role is enough, because this is policy rather than
content.

A change is a revision through the write path like any other (ADR-005). So adding a
machine to the kids group is one command, one audit row, and a rollback away.

## Design

Two shapes rather than one, because the checked configuration and the running policy are owned by
different crates.

`config` holds what a revision was checked as: the groups as written, with `sources` resolved to
ids, the entries compiled into `Rules`, and the mode as a value from `core`. Nothing in `config`
names a type inside `pipeline`, which is the dependency rule the crate map already sets.

`pipeline` holds what a request reads. The binary builds it from a published snapshot, which is
how `03-config-store-and-api/07-hot-reload.md` already turns a revision into a running policy.

```rust
// In `config`, as a revision was checked.
pub struct GroupConfig {
    pub name: GroupName,
    pub sources: Selection,
    pub blocking: bool,
    /// One value, because `Rules` is already the four sets: block and allow,
    /// each exact and subtree.
    pub entries: Arc<Rules>,
    /// `None` means the `blocking.toml` answer whole, which is another file's setting.
    pub blocked: Option<Blocked>,
}

/// Which sources a group uses. A value rather than an absent key.
pub enum Selection {
    AllEnabled,
    Only(Vec<SourceId>),
}

/// What `clients.toml` was checked as. One value, because it is one file and the
/// link between the two halves is checked here.
pub struct Checked {
    clients: Clients,
    groups: Vec<GroupConfig>,
}

// In `pipeline`, as a request reads it.
pub struct Groups {
    default: Group,
    /// Every group past the default one, in the order the ids number them.
    /// Index zero here is group id one.
    rest: Vec<Group>,
}

pub struct Group {
    pub name: GroupName,
    /// The keys that look content up in the refresh task's map.
    pub sources: Vec<SourceKey>,
    pub blocking: bool,
    pub entries: Arc<Rules>,
    pub blocked: Blocked,
}
```

Four things here changed while the configuration half was written, and three more while the
request half was.

`GroupConfig` carries one `entries` rather than an `allow` and a `block`. `Rules` is already
four sets, two of them allow sets, so two `Rules` values per group is one set of four unused.
The baseline entries of `blocking.toml` are one `Rules` for the same reason.

`blocked` is an `Option`, and it is the whole answer. The default is a setting of
`blocking.toml`, and `config` checks one file at a time, so `clients.toml` cannot read it. A
group with none of the three keys therefore says "the other file answers" rather than repeating
a value it cannot see. The key table above says why the default is not per key.

`Groups` has no `of_client` vector. Which group a client is in lives in
`tadoru_core::Clients`, beside the names, at the same index. `Clients::add` takes the group, so
one call puts a client in the table and in a group and the two vectors cannot differ in length.
A second vector somewhere else can have the wrong length, and nothing says so until a request
reads past its end. `core` is also where it has to be, because `pipeline` reads the client table
and cannot name a `config` type (`00-project/01-architecture.md`).

The first version of that had a `Clients::join(id, group)` beside `add`, and it ignored an id
past the end of the table. A caller with the wrong id got a client in the default group and no
error. Found by review.

`Snapshot` carries the whole `Checked`, not the client table alone. A `ClientId` resolves to a
`GroupId`, so a snapshot with the clients and no groups holds a number that names nothing. The
first version published the table alone, on the argument that `pipeline` cannot depend on
`config`. `Snapshot` is a `config` type and already carries `Blocking`, so that argument was
about the wrong crate. Found by review. What `pipeline` gets is still the table alone, built in
the binary, until the code that acts on a group is written.

`GroupName` and `GroupId` are in `core` for that reason as well. `GroupName` is not a
`ClientName`, because `default` is a group a file can declare and a client name this build
refuses.

`Rules` lives in `blocklist`, not `core`. It is four `Names` sets, and `Names` is a `blocklist`
type. `config` names it while it checks, and `pipeline` names it while it answers. Both depend on
`blocklist`, so that one home serves both. Feature 01 built it there. `Blocked` lives in `core`.
`Selection` is a value with two variants, so "every enabled source" is a thing a file says rather
than a thing a missing key implies.

The group of a client is an array read rather than a map lookup, because
`05-client-identity.md` hands out indexes into one table. So the lookups a request needs are one
address lookup and two array reads.

`Groups` carries the default group in its own field rather than as the first element of a
vector beside a `default: GroupId`. That id is always zero, so it says nothing a constant does
not, and a `Groups` with an empty vector makes the id name nothing. The field carries the
invariant instead of a comment that asks a builder to keep it.

Which sources a query tests moved out of `Blocking` and into `Group`. The first version held
one source list beside the baseline entries, which was the source list of the one group there
was. Two groups naming two lists cannot share one field, and the entries stay where they are,
because they are the baseline for every group.

`blocklist::decide` takes an ordered slice of entry tiers rather than one `Rules`. Narrowest
first, so the group's own entries come before the baseline ones, and every allow in every tier
is read before any block. That is what makes a group allow beat a baseline block, in the one
place that already knows the order. The alternative was a group tier composed outside
`decide`, out of the matcher primitives. That leaves `decide` with no production caller and the
order written twice.

A group's own entries are compiled while the generation is checked, the same as the baseline ones
(`01-blocklist-engine.md`). They are small: an operator writes tens of names, not millions.

### The origin is a property of the lookup

Each tier carries its own origin into `decide`, and a hit comes back stamped with it. A `Rules`
is four sets of names with no identity, and one type holds a source's rules, the baseline
entries and one group's entries. So the sets cannot say which of the three they are, and
whoever puts a set in a tier says it.

The caller states the order as well as the word. `pipeline` puts the group's entries first, so a
name in both tiers reports `group`. A test blocks one name in both and reads the row back.
Without it, a swapped pair of tiers writes the wrong word and nothing else notices. Found by
review.

Three shapes were rejected. A tier index handed back to the caller writes the order twice, once
in `decide` and once in whoever reads the number. A second result type beside `Matched`
duplicates the source id. A fourth variant meaning "nobody said" is a value that must never
reach a row, so that type allows what the column forbids.

`blocklist::Origin` borrows the `SourceId` of the source that answered, which is why it lives in
`blocklist` rather than in `core`. `state::telemetry::Origin` is the owned word the column
stores, because `state` cannot name a `blocklist` type
(`00-project/01-architecture.md`). `pipeline` maps one to the other in `origin_of`, and it is
the one crate that sees both. `blocklist::Origin::list` answers the source id for the one
variant that has one, which is what `block_list` and the metric label read.

`block_origin` follows neither privacy switch. It names a kind of rule rather than a machine or
a name, so `store_clients` and `store_names` leave it alone. With `store_names` off,
`block_rule` is empty and the column still says what matched.

`Settings` keeps the client table and the group list as two fields, and review asked for one
type that carries the link between them. Not taken. `config::clients::Checked` is that type,
and it is what the binary reads. The only caller that can put the two out of step is a test
that builds `Settings` by hand. The cost of the pairing is every such test rewritten, and the
answer to a mismatch is already the default group rather than a panic.

The group of a blocked answer is who asked, so `store_clients` governs it in four places:

- the row the request path makes,
- the row the writer stores, for a query that was already in flight,
- the count of what is still stored,
- the redaction that clears a column.

The metric label follows as well, and reads
`(hidden)` with the switch off (`03-config-store-and-api/12-privacy-levels.md`). Review found
the first version holding the request path alone. A row already queued and the counter both
carried the name the operator asked not to store.

## Tasks

- [x] `[[group]]` in `clients.toml`: `name`, `sources`, `blocking`, `allow`, `block`, `mode` and
      the two addresses, with rows in `manual/configuration.md`. The address key is `block_v4`
      and `block_v6` rather than one `address`, for the reason the key table now gives. The
      manual rows are a second table. Six of the keys are spelled the same as a
      `blocking.toml` setting, and the test refuses one key twice in one table.
- [x] `Selection` with `all` and a list, and the refusal for a group with no `sources` key.
- [x] `blocking = false`, which tests nothing at all for that group. The group keeps the lists
      it is not using, and a request tests none of them: not the group's own entries, not the
      baseline entries, and not the sources. The row reads `group-off` rather than `applied`,
      so a query log does not read like a name nobody listed.
- [x] `group` on a client, and the implicit `default` group behaving as `sources = "all"`.
      A `[[group]]` named `default` replaces that group rather than adding a second one.
- [x] The cross-file check: a group naming a source `blocking.toml` does not define, and the
      refusals that need both files in front of them. Each is a refused revision naming both
      sides. This closes the task phase 03 left in `03-generations.md`. The two refusals inside
      one file are done: a group named twice, and a client naming a group this file does not
      declare. The check is `cross_file.rs`. `command::validate` calls it before the flip and
      on every start. `load` calls it on a configuration root, and a restore calls
      `check_set` on the staged copy.
- [ ] A group naming a disabled source is not refused, and the group's record says the source is
      off (needs the disable switch from `02-atomic-list-compilation.md`). This build has no way
      to disable one source, so there is nothing yet for a group to name.
- [x] `GroupConfig` and `Selection` in `config`, `Group` and `Groups` in `pipeline`, `Rules` in
      `blocklist` and `Blocked` in `core`. Nothing in `config` names a type inside `pipeline`.
      `Checked` holds the clients and the groups of one file, and a `Snapshot` carries it whole.
      `GroupName` and `GroupId` are in `core` beside the client table. The binary resolves each
      group's `Selection` into `SourceKey` values where it builds the running settings, which is
      the one place that reads both files.
- [x] `Rules` split out of `Compiled`, so a group's own entries are not a source. Feature 01
      built it: `Compiled` holds a `Rules` beside its identity, and a group holds a `Rules`
      alone.
- [x] The five-step order, including the disable switch, the bypass list, `blocking = false`, and
      the source exceptions marked global. Every step is in `pipeline` and tested. The regex steps
      of 4 and 5 arrived with `07-regex-rules.md`, at the end of each half.
- [x] Per-group `mode`, `block_v4` and `block_v6` answered for a blocked name. The three keys
      are read and checked as one answer, and a group with none of them carries `None` for the
      global one. `Group` in `pipeline` carries the answer resolved rather than the `Option`,
      because the binary is where one file can read the other's default.
- [x] `block_origin` beside `block_list`, both in this phase's migration. `block_group` is
      done: a blocked row names the group whose policy applied, and `default` where no
      `[[group]]` claimed the client. The column is migration 6, nullable, and `regex` joins
      the three words with `07-regex-rules.md`. This line was wrong about `block_list`. Phase 03
      built that column into the query log's first schema, so migration 6 adds `block_origin`
      alone.
- [x] `store_clients = false` clears `block_group` and every group-owned column, and
      `store_names = false` clears `block_rule`. Four places, because the switch changes under
      a query in flight: the request path, the writer, the count of what is still stored, and
      the redaction. `state::telemetry::Column::Client` covers the group as well as the address
      and the client name. The metric label reads `(hidden)` with the switch off. Review found
      the first version holding the request path alone.
- [x] `GET /api/clients` answering clients and groups, with each group's resolved source list and
      its `Selection` as written. Two lists rather than a tree, because a tree repeats one policy
      under every machine that holds it. The word beside the list is `all` or `named`: the
      resolved ids alone cannot say whether the next revision changes the group. A reader role is
      enough. `Blocked::mode`, `Blocked::v4` and `Blocked::v6` in `core` are what keep this route
      and `config`'s render of `blocking.toml` spelling one setting one way.
- [x] `manual/clients.md` explains groups, the order, `blocking = false`, the rename sequence,
      and the two-group example from the exit criteria. The key tables stay in
      `manual/configuration.md`, and the refusal messages stay in `manual/troubleshooting.md`.
      Both pages had them already, so this page points at them rather than copying them.

## Testing

- **Two groups behave differently.** The exit criterion as a test: a kids client gets NXDOMAIN
  for a name on the strict list, and a trusted client gets the real answer for the same name in
  the same second.
- **`blocking = false` tests nothing.** A group with it set answers a name that the baseline
  block entries, its own entries and its sources all block.
- **`sources = []` still blocks the manual entries.** The group answers a name no list holds and
  blocks one the baseline entries name, which is the difference from `blocking = false`.
- **`sources = "all"` follows a new source.** Add a source in a later revision and assert the
  group blocks a name only that source holds, with no edit to `clients.toml`.
- **`sources = ["one"]` does not follow a new source**, which is what a frozen list means.
- **A group with no `sources` key is refused**, and the message names the group.
- **A group naming an unknown source is refused**, and so is a client naming an unknown group,
  and a group declared twice.
- **A group naming a disabled source is accepted**, blocks nothing from it, and says so in the
  record.
- **The five steps run in order.** A disable beats a bypass beats `blocking = false` beats an
  allow entry beats a block entry, tested one pair at a time.
- **A group allow entry beats a baseline block entry**, and a baseline allow entry beats a group
  block entry.
- **A source's global exception reaches the first allow tier**, and a source-scoped one does not
  leave its source.
- **The log names the origin and the list.** A source reports `source` with its id, a baseline
  entry reports `baseline` with no id, a group entry reports `group`, and a pattern reports
  `regex`.
- **A name in two tiers reports the first one.** Block the same name in the group's entries and
  in the baseline, and the row reads `group`.
- **Two groups share one compiled set.** Two `SourceKey` values for one source resolve to one
  entry in the content map, which is a pointer comparison in the test.
- **One cached answer serves both groups.** Ask as the trusted client, then as a kids client for
  a name the kids list allows, and assert the second answer came from the cache.
- **A blocked name never enters the cache**, whichever group asked.
- **A rename is one revision through the API**, and by hand the add-switch-delete sequence lands
  three revisions with no failed one in between.
- **A revision that moves a machine between groups takes effect on the next query**, with no
  restart, and a rollback puts it back.
- **With `store_clients = false` no column names a group**, and with `store_names = false`
  `block_rule` is empty while `block_origin` still says what matched.
- **`dig` from two addresses**, which is how an operator checks this by hand:

```bash
# From the kids tablet's address, blocked.
dig @127.0.0.1 -b 192.168.1.42 socialmedia.example A +short

# From the work laptop's address, answered.
dig @127.0.0.1 -b 192.168.1.50 socialmedia.example A +short
```

## References

- `01-blocklist-engine.md` - the compiled sets, the global entries, and the order an allow
  entry takes part in.
- `02-atomic-list-compilation.md` - the content map a group's ids look into.
- `04-blocking-responses.md` - the modes this feature makes per group.
- `05-client-identity.md` - the client table `of_client` is indexed by.
- `07-regex-rules.md` - the rules that attach to a group after this.
- `03-config-store-and-api/03-generations.md` - the cross-file validation task this closes.
- `03-config-store-and-api/09-http-api.md` - `/api/clients`, the resource this uses.
- `03-config-store-and-api/11-query-log.md` - the `block_group` column this fills.
- `00-project/02-decisions.md` - ADR-015 (per-client policy is core), ADR-004 (the cache stays
  policy-neutral), ADR-005 (every change through the write path).
