# Privacy Levels

Tracked in [#29](https://github.com/bitcldr/tadoru/issues/29).

## What

Three switches deciding what the query log stores: the domain asked for, the
client that asked, both, or neither. The redaction happens when the row is
written, not when it is read.

## Why

A DNS server sees every site every device on the network visits. That is the
most sensitive record a home network produces, and this server exists partly to
keep it off other people's machines. Writing it all down by default and hoping
nobody reads it would give away at the storage layer what the design gives back
at the network layer.

Redacting at ingestion rather than at query time is the whole decision. What is
not written cannot leak: not through a backup, not through a stolen disk, not
through an endpoint somebody adds in two years without reading this file, and
not through a bug in whatever does the redacting on the read path.

The cost is real and it is the right trade. A question about a name that was
never stored has no answer, and turning storage on does not recover yesterday.

## Spec

No RFC. This is a policy decision, and the rules make it enforceable.

### The three settings

| Setting          | Default | What it stores                                 |
| ---------------- | ------- | ---------------------------------------------- |
| `store_names`    | on      | The name the query asked for, the upstream that answered, and the path of the answer |
| `store_clients`  | on      | Who asked: the address, the client's name, its group |
| `retention_days` | 30      | How long any of it is kept (`11-query-log.md`) |

Both default to on, because a home server that cannot answer "why is this site
slow" is less useful and the data does not leave the machine. The defaults are
stated here rather than assumed: somebody reading this file is deciding whether
to change them.

### The writer checks the switches as well

The pipeline leaves out what is turned off as it makes the row. The writer leaves it
out again before the row reaches the disk. The second one is not belt and braces. A
query already in flight read the old settings and finishes after the change. Without
the second check, a row written a moment after `store_names` went off still carries a
name, and a redaction that ran in between has been undone. Found by review.

The writer reads the switches once for a whole row, not once per column. One switch covers
several columns, and two reads of it can differ. So a change landing between them wrote a row
that held the address and dropped the client name of one client. One row now answers from one
reading, and the next row sees the change. Found by review, twice: the first fix still read
once per switch.

### Redaction is not a shorter string

With `store_names` off, the name column is empty. Not truncated to the
registered domain, not hashed, not replaced by a length. The `upstream` column is empty
too: a `[[forward]]` sends one suffix, such as `home.lan`, to its own servers, so the address of
the upstream that answered tells which suffix the name was under. The `path` column is empty for
the same reason, and because the steps of a walk name the zones that it crossed. The writer
clears both from the one reading of the switches for each row, the redaction of `name` clears
both, and `carrying` counts both (`10-web-console/06-query-log.md`, "Privacy"). A forward or a
walk with names off builds no path at all.

Nor is it a free page. A redaction zeroes the cells that it drops and the pages that it frees in
its own commit, and then scrubs the file: it gives back the free pages and cuts the write-ahead
log (ADR-324, `10-web-console/06-query-log.md`, "The bytes of a redaction"). The unused space
inside pages still in use can keep copies of cleared values, in this build too, until a rewrite of
the whole file. An archive made before it and the blocks of the disk are out of its reach too.

A hash is not redaction: the space of names people visit is small enough to
enumerate, so a hashed log is a log with an extra step. A truncated name still
says which company. Empty is the only thing that means what it says.

The counts stay. A row with no name still records that a query happened, its
type, its response code and its latency, so the volume and the health of the
server are still visible with the content gone.

### With clients off, the row is still a row

Every query still produces a row, without the address. That keeps the totals
right and lets "how many queries an hour" work, while removing which machine.

The alternative, dropping the row, would make the log useless for the health
questions as well as the privacy ones.

One switch covers every column that holds the same fact. `store_clients` off leaves out the
address, the name in `client_name`, the relay in `via`, the group in `client_group` and in `block_group`, and the transport in `transport`. A row saying `kids-tablet`
still says which machine asked, and a group of one machine is that name again
(`04-blocking-and-first-deploy/05-client-identity.md`,
`04-blocking-and-first-deploy/06-client-groups.md`). On a network with one client of DNS over
HTTPS, `https` names that machine as well. The maintainer chose on 2026-11-02 that the transport
follows `store_clients`, and that the counts of an hour by transport stay after a redaction, as the
counts of queries do (`10-web-console/07-hourly-stats.md`). `store_names` off leaves
out the question's name, the rule that matched, the name that matched, the alias chain, the
upstream that answered and the path of the answer, for the same reason. So `state::telemetry::Column` has two variants and not one per column, and the
count of what is still stored asks about every column the redaction clears.

`block_origin` is one column neither switch covers
(`04-blocking-and-first-deploy/06-client-groups.md`). It holds `source`, `baseline`, `group` or
`regex`, which name a kind of rule rather than a machine or a name. `authoritative`, the AA bit of
the answer, is another: it says where the answer came from. A blocked row with `store_names` off
carries no rule and still says what kind of rule matched. That is the same reason `block_list`
stays: the id of a published list is a fact about the list, and the fact that a query was
blocked is already in the row.

Two later values of that column, `canary` and `private-relay`, are the one exception, and Codex
review found it (`04-blocking-and-first-deploy/09-bypass-prevention.md`). Each names a built-in
rule, and each built-in rule has one name. So a `canary` row says the query was for
`use-application-dns.net` even with `store_names` off. The column keeps them. Every Firefox and
every Apple device asks those names on every network it joins. So such a row says which device
features are on rather than what somebody read. The alternative is one word meaning "a built-in
rule, and which one is not stored". That takes the log's answer to "why did Firefox stop using DNS
over HTTPS" from the operator most likely to need it. The exception stops there: a reader of this
column must not assume a future value names a name.

`extended_errors` is the other (`07-dnssec-validation/06-extended-dns-errors.md`). It holds the
numbers of the Extended DNS Error codes the client received. The text of each code is not stored.
It holds a list name, a rule or an NTA note, and the columns above hold those under the switches.
A number names neither a machine nor a name.

### The switches reach the metric label too

`dns_blocked_total` counts blocked answers by group, and with `store_clients` off that label
reads `(hidden)` rather than the group's name. A counter per group is behavior per machine
where a group holds one machine, which is the reason the log column follows the same switch.
The label stays in place rather than going, because a series that loses a label is a graph
that breaks. Series labelled with a real group before the change keep their samples, the same
as the rows already written. Found by review, which read the counter as a way around the
switch.

### The log of the server is not the query log

`GET /api/logs` serves the recent lines of the log of the server, for an operator or an admin
(ADR-339). The three switches decide what the query log stores, and they do not reach the log as a
whole. A line of the log can hold the names of accounts, the addresses of clients and the paths of
files.

- A line names the question of a query only where `store_names` is on: the lines of an alias chain,
  and the line of a reply in another case (`11-console-parity/04-logs-and-stats.md`, task 3).
- At `trace`, the event `routing` names every query, whatever `store_names` says. A log at `trace`,
  its ring and its file then name every query, and the manual says so.
- The files of `STATE_ROOT/logs/` are owner-only, and no backup holds them.

### Changing the setting does not change the past

Turning storage off stops new rows carrying the value. It does not erase the
rows already written; that is what retention does, and `DELETE FROM` is what an
operator asks for explicitly.

Saying so matters because the opposite is a reasonable expectation. The API's
response to turning a setting off names how many existing rows still carry the
value and offers to delete them.

The count is taken **after** the change applies, so a row written between the
request and the change is in it. A column whose count cannot be read is still named,
without a number. Absent is not zero: an unread count leaves a column that still
holds something. Found by review.

### Aggregates follow the same rule, and the old ones are dealt with

`13-stats.md` builds top-domain and top-client lists. With the corresponding
setting off, those aggregates are not built from new rows.

That leaves the ones already built, and saying "no new aggregate is built" does
not remove them. Review caught that the same gap applies to the rows themselves.
So turning a setting off offers three things, and the operator picks one:

| Choice   | Does                                                        |
| -------- | ----------------------------------------------------------- |
| `keep`   | Stops new values. Old rows and aggregates stay.              |
| `redact` | Stops new values, and clears the column in existing rows.    |
| `purge`  | Stops new values, clears the column, and drops the aggregates that were built from it. |

A purge of `name` drops the list of names and the list of blocked names
(`10-web-console/07-hourly-stats.md`). A purge of `client` drops the list of
clients. No purge drops the counts by record type or by response code, because a
type and a code name neither a machine nor a name.

`keep` is the default, because deleting somebody's history because they changed
a setting is not a decision to make on their behalf. The API says how many rows
and how many buckets carry the value, so the choice is made with the number in
view.

`redact` and `purge` are one pass each and both are recorded in the audit log:
the thing that deletes history is as visible as the thing that wrote it.

## Design

Crate: `pipeline` applies it; `config` holds the setting.

The redaction is applied where the row is **made**, in the pipeline, from the
running snapshot:

```rust
let row = QueryRow {
    name: privacy.store_names.then(|| question.name.clone()),
    client: privacy.store_clients.then_some(ctx.client),
    // the rest is always recorded
};
```

Not in the writer task, and not in the store. Both are further from the decision
and each would be a second place that has to agree. The type carries `Option`,
so a column that is off is a `None` a reader has to handle rather than an empty
string that looks like a name nobody asked for.

### The setting is read from the snapshot, per query

A change takes effect on the next query, because the snapshot is read on the
query path (`07-hot-reload.md`). No restart, and no window where a change was
applied to the configuration and not to the log.

## Tasks

- [x] `store_names` and `store_clients` in `server.toml`, both on by default.
- [x] Redact in the pipeline, from the snapshot, when the row is made.
- [x] `Option` columns, so absent is a state and not an empty string.
- [x] Keep the row when a client is not stored.
- [x] The API says how many rows carry a value when the setting is turned off,
      and what to call to clear them. Buckets wait for `13-stats.md`, the file
      that builds one.
- [x] `keep`, `redact` and `purge`, with `keep` the default. Keeping is the
      absence of a call rather than a value to send.
- [x] `redact` clears the column in existing rows. `purge` takes the same path
      and drops the aggregates built from it, which is nothing until
      `13-stats.md` builds one.
- [x] Both are audited, in the query log's own `redactions` table: when, which
      column, how many rows, and who asked. There rather than in the
      configuration audit log, because that log records configuration commands
      and this changes state.
- [x] `13-stats.md` aggregates skip what is not stored, and a list built before the
      setting changed stays until a purge, the same way the rows do.
- [x] The defaults are in the commented default file, with a sentence about what
      each one means. `retention_days` is there too, because it is the third
      setting in the table above.

## Testing

- **With names off, the column is empty**, and no part of the name is anywhere
  in the row. Assert against the whole row rather than the column. Each switch is
  tested on its own as well, because they are separate decisions.
- **With names off, the counts still work.** Volume by hour is unchanged.
- **With clients off, the row still exists** and the total is right.
- **A row holds every column of a fact, or none of them.** With clients off, the
  address and the client name are both absent. The redaction and the count cover both
  as well.
- **A column under neither switch survives both.** With names off and clients off, a blocked
  row still carries `policy`, `block_origin` and `block_list`.
- **`keep` does not erase the past.** Write rows, turn it off, and assert the
  old rows still have their values.
- **`redact` clears the column** in old rows and leaves the rows.
- **`purge` drops the aggregates too**, and the totals that did not depend on
  the redacted value survive.
- **The change takes effect on the next query**, with no restart.
- **Aggregates skip what is not stored**, rather than reading old rows.
- **Nothing else logs it either.** With names off, assert the name does not
  appear in the tracing output at the default level, which is where a redaction
  most easily leaks. The routing event names every query at trace level
  (`01-wire-format-and-transports/07-request-pipeline.md`). The warning of a reply
  in another case and the debug line of a failed shortened name follow
  `store_names`. The zone name of a refused zone transfer is logged at debug.
  So where names must stay out, the log stays below debug for `resolver` and
  `pipeline`.
- **A row still on the queue is redacted too**, because a redaction goes through
  the writer's own queue and the rows ahead of it are written first.
- **A column this build does not know is refused**, rather than turned into a
  statement of somebody else's choosing.
- **A viewer cannot clear anything.**

## References

- `11-query-log.md` - the rows this decides the content of.
- `13-stats.md` - the aggregates that follow the same rule.
- `07-hot-reload.md` - why a change applies without a restart.
