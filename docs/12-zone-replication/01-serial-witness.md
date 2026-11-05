# The Serial Witness

Tracked in [#499](https://github.com/TadoruDNS/tadoru/issues/499).

## What

The serial of a zone is the version that a secondary compares. This feature holds two rules for
every apex that this server serves, inside one bound:

1. The serial that an apex serves never goes behind a serial that it served.
2. One serial never names two contents.

The bound is half the serial space. Each apex keeps the first serial that it ever served. Every
serial that it serves lies less than 2^31 ahead of that first serial. A move that reaches 2^31 past
it is refused. The zone then stops with a clear error, until an operator resets the history of that
apex on purpose (ADR-194).

A durable witness per apex holds three things: the first serial, the last serial that the apex
served, and a digest of the records that it served with it. The witness survives a restore, a
delete, and a zone made again under another id. Before a zone serves, its serial is judged against
the witness. Where the serial is behind, equal with other records, or exactly 2^31 away, the zone
moves its serial past the witness first. Where it cannot move the serial, the zone serves nothing,
an SOA query included.

This is ADR-095 Decision 12, with the bound of ADR-194, and the last exit criterion of the phase.

## Why

A secondary keeps a zone by its serial. It polls the SOA at the refresh time, and it transfers only
where the serial moved ahead (RFC 1034 section 4.3.5). Two faults of a primary split a secondary
from it with no word in a log:

- **A serial that goes back.** The secondary holds 500, and the primary now serves 100. The
  secondary keeps its copy of 500 and transfers nothing, until the primary passes 500 again by its
  own changes.
- **One serial with two contents.** The secondary holds 100 with the old records, and the primary
  now serves 100 with other records. The secondary sees no change, and keeps the old records.

Phase 09 has several ways to reach each fault:

| Path                                             | What happens to the serial                                |
| ------------------------------------------------ | --------------------------------------------------------- |
| A restore                                        | The zones serve the serials of the archive, behind what they served since |
| A rollback after a delete of the zone            | The rollback has no running zone to count from (case B of `08-zone-defaults.md`) |
| `tadoru zone journal cut` below the head         | The head goes back to a serial that the zone served before |
| `tadoru zone journal remake`                     | The zone goes back to its files, and the next update can repeat a serial |
| A zone deleted and made again, under any id      | `tadoru zone create` starts at serial 1                   |
| A hand edit that changes records and keeps the serial | One serial, two contents. Phase 09 logs a warning     |
| A change of the apex of a zone to an apex served before | The new apex starts at the serial of its file       |

No secondary followed a serial of this server before this phase, so phase 09 parked these cases
(ADR-095 Decision 12, case B of `09-authoritative-zones/08-zone-defaults.md`). The full transfer of
`02-axfr.md` is the first thing that a secondary follows, so this feature lands before it (ADR-191).

## Spec

### Serial arithmetic (RFC 1982)

A serial is a 32-bit number in a circle. Serial S2 is ahead of S1 where the difference S2 minus S1,
modulo 2^32, is between 1 and 2^31 - 1 (RFC 1982 section 3.2). A difference of exactly 2^31 is
undefined: neither serial is ahead. `zone::is_ahead(new, old)` holds this rule.

This order is not transitive over a long history (RFC 1982 section 3.2). After 2^31 moves of 1, the
newest serial is undefined against the first one. One move later it is behind the first one. After
2^32 moves, a serial comes back with other content. So no server can keep the two rules over an
unlimited history with 32-bit serials. They hold over an arc of the circle shorter than half of it,
and this feature holds them there.

### The serial of a zone (RFC 1035 section 3.3.13, RFC 1034 section 4.3.5)

The SERIAL field of the SOA is the version of the original copy of the zone. A change of the zone
moves the serial ahead. A secondary compares the serial of the primary with its own, and copies the
zone where the primary is ahead.

### One serial, one content (RFC 5936 section 3.2, RFC 1995)

A pair of a zone and a serial names one set of records. An incremental transfer (IXFR) sends the
difference between two serials, and depends on that rule. A client that took a zone by AXFR from one
server can take the next change by IXFR from another.

### ADR-095 Decision 12, as ADR-194 amends it

- The witness of an apex holds the last serial that the apex served, and a digest of the records
  that it served with it. ADR-194 adds the first serial that the apex served.
- It survives a restore, a delete and a zone made again under another id. So it is keyed by the
  apex, and not by the id of the zone.
- A zone serves first at a start, a restore or a generation. Before it serves, its candidate serial
  C is compared with the serial W of the witness:
  - C equals W, and the records match the digest: the zone serves as it is.
  - C is ahead of W: the zone serves, and the witness takes C and its digest.
  - C is behind W, C equals W with other records, or the distance is exactly 2^31: the serial moves
    past W by the scheme of the zone, and the witness takes the new serial.
  - Where the move cannot be made, the zone does not serve at all, an SOA query included.
- ADR-194 adds the bound: a serial less than 2^31 ahead of the first serial of the apex. A serial at
  or past the bound is refused, and the zone stops until an operator resets the history of the apex.
- A test asks the SOA of a restored zone, directly and for a transfer. A start with nothing changed
  moves no serial.

## Design

### Why the bound holds the two rules

Take F, the first serial that an apex served, and W, the last. The witness keeps every served serial
on the arc from F forward to W, and keeps that arc shorter than 2^31:

- Every served serial S lies on the arc, because each serial that the apex serves is ahead of the
  one before it, and none passes the bound.
- On an arc shorter than 2^31, RFC 1982 order is a total order. So W is ahead of every other S, and
  every S is behind W.
- So a serial that serves after W, and is ahead of W inside the arc, is ahead of every serial that
  the apex served. That is rule 1.
- A serial on the arc serves with one content at most: once the apex serves past it, the serial is
  behind W, and no later serial is behind W. The one serial that can serve again is W itself, and
  the digest holds it to one content. That is rule 2.

So the witness needs no list of history: F, W and the digest of W are enough.

The bound costs nothing in practice. `increment` reaches it after 2^31 changes, `unixtime` after 68
years, and `date` after about 200,000 years of changes in a day. A hand edit that jumps a serial
far ahead spends the arc faster. The check of the revision warns where less than an eighth of the
arc is left.

### The judgment (`zone::Witnessed`)

The rule is pure, so it lives in `zone`, beside `SerialScheme` and `is_ahead`.

```rust
/// What the witness holds for one apex.
pub struct Witnessed {
    first: u32,
    serial: u32,
    digest: Option<ContentDigest>,
    digest_version: u16,
    state: RowState,
}

pub enum RowState {
    /// The row says what this node served.
    Served,
    /// The row came from an archive onto a node with no witness of its own. The zone stops
    /// until `accept` or `raise` names it.
    Fenced,
}

pub enum Judgment {
    /// The serial and the records are the ones served last. Serve, and write nothing.
    Same,
    /// The serial is ahead of the row and inside the bound, or no row exists. Serve, and the row
    /// takes it.
    Ahead,
    /// The zone moves to `to` before it serves. `to` is `scheme.next(W, now)`, inside the bound.
    MovePast { to: u32, reason: MoveReason },
    /// The zone serves nothing until a person acts.
    Stop(WitnessStop),
}

pub enum MoveReason { Behind, SameSerialOtherRecords, Undefined, DigestVersion }

pub enum WitnessStop {
    /// The serial, or the serial of a move, reaches 2^31 past the first serial.
    Bound,
    /// The row is fenced by a restore onto a node with no witness.
    Fenced,
    /// The witness was lost, and this apex has no row.
    HistoryLost,
}

impl Witnessed {
    pub fn judge(
        row: Option<&Witnessed>,
        history_lost: bool,
        candidate: (u32, ContentDigest),
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Judgment;
}
```

The table of `judge`, with C the candidate, W the serial of the row and F its first serial. "Inside
the bound" means that the distance from F to the serial, modulo 2^32, is less than 2^31.

| Row                     | C against W            | Digest                        | Judgment                          |
| ----------------------- | ---------------------- | ----------------------------- | --------------------------------- |
| none, history known     | any                    | any                           | `Ahead`, and the row takes F = C  |
| none, history lost      | any                    | any                           | `Stop(HistoryLost)`               |
| `Fenced`                | any                    | any                           | `Stop(Fenced)`                    |
| `Served`                | C equals W             | equal, same version           | `Same`                            |
| `Served`                | C equals W             | another version, equal or not | `MovePast`, reason `DigestVersion` |
| `Served`                | C equals W             | differs with the same version, or the row has none | `MovePast`, reason `SameSerialOtherRecords` |
| `Served`                | `is_ahead(C, W)`, inside the bound | any               | `Ahead`                           |
| `Served`                | `is_ahead(C, W)`, at or past the bound | any           | `Stop(Bound)`                     |
| `Served`                | `is_ahead(W, C)`       | any                           | `MovePast`, reason `Behind`       |
| `Served`                | distance exactly 2^31  | any                           | `MovePast`, reason `Undefined`    |

A `MovePast` takes `scheme.next(W, now)` where that serial is inside the bound. Where the clock of
`unixtime` or `date` jumps past the bound, it takes W plus 1 where that is inside. Else it becomes
`Stop(Bound)`. The scheme always gives a serial ahead of W, because `SerialScheme::next` falls back
to W plus 1.

Two digests of two versions do not compare. So a row of another version at C equal to W moves once
with the reason `DigestVersion`, whatever its digest, as ADR-194 Decision 3 says. That covers a row
of a newer version, after a build goes back. A row with no digest moves with the reason
`SameSerialOtherRecords`, whatever its version.

`Witnessed::new` refuses a row whose W lies at or past the bound from its F with
`WitnessError::PastBound`, so no `Witnessed` holds one. The table of transitions never writes such a
row, so a row that reads as one is damaged. It never reads as an absent row: an absent row lets the
candidate start a new history, and that breaks both rules. The read of the store gives such a row
apart from the others, and the start stops the zone of the apex with `witness-bound`.

`SerialWitness` holds the rules a second time, below every writer and every command (SWA-07,
SWR-001). Each write names its kind, and the store allows only these changes of a row:

| Kind of write               | From          | Allowed change                                                  |
| --------------------------- | ------------- | --------------------------------------------------------------- |
| `serve`, by a writer        | no row        | A new row, `Served`, with F and W both the serial              |
| `serve`, by a writer        | `Served`      | W ahead of the old W and inside the bound. Or W equal, with an equal digest of the same version (SWE-001). F never changes |
| `raise`, by the command     | no row        | A new row, `Served`, with F and W both the raised serial        |
| `raise`, by the command     | `Served` or `Fenced` | W ahead of the old W, with W plus 1 still inside the bound, so the move past W has room (SWD-002). On a zone that is frozen or `freeze-uncertain`, W also stays less than 2^31 - 1 ahead of H. H is the head of its journal (SWD-004, SWF-005). F never changes. The state becomes `Served` |
| `accept`, by the command    | no row        | A new row, `Served`, with F and W both the serial of the zone. On a zone that is frozen or `freeze-uncertain`, that serial is H |
| `accept`, by the command    | `Served` or `Fenced` | W ahead of the old W and inside the bound. Or W equal to the old W, with an equal digest of the same version (SWD-001). On a zone that is frozen or `freeze-uncertain`, W also stays less than 2^31 - 1 ahead of H (SWF-005). F never changes. The state becomes `Served` |
| `import`, by a restore      | any           | The merge rules of "Backup and restore". F never moves forward. `Fenced` never becomes `Served`. At an equal W, the local digest and its version stay (SWE-001). In a store with `history_lost`, every row that the import adds or changes is `Fenced` (SWF-001) |
| `reset`, by the command     | any           | F becomes W, and the state becomes `Served`. With no zone at the apex, the row goes |

Every other change is refused. That covers a W that goes back, a W at or past the bound, and an F
that moves. It covers a `Fenced` row that a writer or a restore turns `Served`. Only `reset` moves
F. A writer that passed a wrong candidate then fails before its source, rather than writing a row
that goes back. An `accept` at an equal W with new content is refused, because one serial then names
two contents. The message names `raise` to a serial ahead, or `reset`.

In a store with `history_lost`, no writer and no start seeds a row: an apex with no row stops with
`witness-history-lost`. A row that a restore brings in, or raises, comes in `Fenced`. So every row
of such a store lifts a zone only after an audited `accept`, `raise` or `reset` (SWF-001).

**The audit of a command.** `accept`, `raise` and `reset` are audited, in this order (SWD-003):

1. The command writes an audit row in `control.sqlite` at `received`. It holds the id of the
   command, the actor, the kind, and for each apex the old row and the new row that it intends. It
   also holds the lineage of the witness that it writes to, and the fingerprint of its intent. It
   syncs.
2. It writes the witness rows in one transaction of `serials.sqlite`, and syncs. The same
   transaction writes the id, the lineage and the fingerprint into the table `applied` (SWE-002).
3. It settles the audit row as `applied`.

```sql
CREATE TABLE applied (
    command     BLOB PRIMARY KEY,  -- 16 random octets, the id of an audited command
    lineage     BLOB NOT NULL,     -- the lineage of the store that the command wrote
    fingerprint BLOB NOT NULL,     -- BLAKE3 of the kind, and of each apex with its old and new row
    at          INTEGER NOT NULL,
    settled     TEXT NOT NULL,     -- 'open', 'applied', 'failed' or 'unknown' (SWG-002)
    settled_at  INTEGER            -- seconds since 1970 of the settle, or NULL while open
);
```

The rules of `applied` (SWF-004):

- **The id.** Each audited command makes its id from 128 fresh random bits, as a command of ADR-157
  does. So an older `control.sqlite` that a restore brings back cannot make an id that `applied`
  already holds.
- **The fingerprint.** It binds the id to one intent: the kind, and each apex with the old and the
  new row. A settle checks the id and the fingerprint together.
- **The lineage.** `serials.sqlite` holds a lineage of 16 random octets, made with the file. A merge
  of a restore keeps the lineage of the local file. A file made again after a loss, or made by a
  restore onto a node with no witness, gets a new lineage (SWF-003).
- **A merge.** A restore takes the union of the two tables by id. Each local entry stays, and each
  archived entry comes in. An id in both with two fingerprints is a conflict: the restore fails
  before any merge, and names the id.
- **The settle in the entry.** Each entry holds its own settle and its time (SWG-002). A settle
  writes the audit row of `control.sqlite` first, then the entry. A crash between the two leaves an
  entry `open` with a settled audit row, and the next settle copies the state across. So the prune
  never needs `control.sqlite` to tell whether an entry is done.
- **An entry with no audit row.** A restore replaces `control.sqlite`, so a local entry can lose
  its audit row. Such an entry is terminal: the restore settles it `unknown`, with its time and a
  log line. It never counts as open again.
- **Retention.** An entry stays while it is `open`. Once settled, it stays 30 days, and then the
  prune deletes it. The start, the hourly tick and each audited command run the prune.
- **The size and its reserve.** The table holds at most 100,000 entries. A restore fills it to
  99,000 at most. The last 1,000 places belong to `accept`, `raise` and `reset`, so the cap never
  refuses a command of recovery. Each of those commands prunes first. Where the table is still full,
  it deletes the oldest settled entries, whatever their age, to make its place. At most one
  entry is `open` at a time: the lock of the state root runs one command at once, and every writer
  settles the open entries first. So a settled entry is always there to give way.
- **A restore in one transaction.** The restore runs its preflight of the union of `applied`, the
  prune of settled entries, the terminal settle of entries with no audit row, and the merge, in one
  transaction of `serials.sqlite`. A count over 99,000 after the prune fails the restore before
  that transaction commits, so nothing changes.

An audit row can be left at `received`. The settle reads the id, and compares no values. Another
writer can change the rows after the command, so a comparison of values can lie, and the id cannot.
The settle of a row left at `received`:

| The witness that the settle finds                                    | The audit row settles |
| -------------------------------------------------------------------- | --------------------- |
| The same lineage, the id with the same fingerprint                    | `applied`             |
| The same lineage, no id                                               | `failed`. The operator runs the command again |
| The same lineage, the id with another fingerprint                     | `unknown`, with a log line that names the command |
| Another lineage, or `history_lost` set after the audit row            | `unknown`, with a log line that names the command and its intended rows |

Absence proves failure only in the store that the command wrote. A store made again after a loss
lost its `applied` table too, so an absent id there proves nothing.

A restore works in this order. First it settles each audit row left at `received` in the local
`control.sqlite`, by the rules above. Then it replaces `control.sqlite`. The restored ledger can
hold its own audit rows at `received`, which belong to a ledger that the restore replaced. The
restore settles each of them `unknown`, with a log line, before it merges.

Every writer of the witness settles each audit row left at `received` before it writes (SWE-002):

- the start, before it seeds or judges a zone
- a restore, before it merges, and the revision of the restore
- the next run of `accept`, `raise` or `reset`

So no other write comes between a `received` audit row and its settle.

| Crash                          | The table `applied`      | The audit row settles                                 |
| ------------------------------ | ------------------------ | ----------------------------------------------------- |
| Before step 1                  | No id                    | No row: nothing happened                             |
| After step 1, before step 2    | No id, same lineage      | `failed`. The operator runs the command again         |
| After step 2, before step 3    | The id, same lineage     | `applied`                                             |
| After step 3                   | The id                   | Already settled                                       |
| After step 1, then a loss of the witness | Another lineage | `unknown`, with a log line                       |

The transaction of step 2 writes every row of the command and its id, or none of them, so a command
never lands in part.
So the witness never holds a lift of a fence or of a lost history without its audit row. And no
settled audit row names a lift that the witness does not hold.

Task 5 built the audit, and settled these points:

- Step 2 is `SerialWitness::record_command`: the rows of the command and its entry in `applied`, in
  one transaction. `reset` and its form with no zone go through it alone, as `accept` and `raise`
  do, and `SerialWitness::record` refuses each of them. A command refuses a write of a writer or a
  restore.
- Step 2 is bound to its audit row (RV-001). The command reads its intent from the store with
  `SerialWitness::intent_of`, a batch that is rolled back, and records it at step 1.
  `AppliedCommand` carries what step 2 holds of the audit row: the id, the kind, the lineage, the
  mark of a lost history and the fingerprint. Step 2 computes the intent again from the rows that
  it meets and writes, in its own transaction. Another fingerprint fails it with
  `StoreError::WitnessIntentMismatch`, a write of another kind is refused, and a mark of a lost
  history since step 1 fails it with `StoreError::WitnessHistoryChanged`. So a writer that came
  between the steps fails step 2, and nothing of it lands. The read of an intent leaves the seam
  of a failed write for the next write.
- A store of another lineage than the audit row names refuses the write with
  `StoreError::WitnessLineage`, so the audit row settles `unknown`.
- An open entry refuses the next command with `StoreError::WitnessCommandOpen`, because every
  writer settles the open entry first. An id that `applied` holds is refused with
  `StoreError::WitnessCommandTaken`.
- The prune deletes each settled entry whose settle is 30 days old or more. Where the table holds
  100,000 entries, the oldest settled entries, by the time of their settle, give way to the
  command. `MAX_RESTORED_APPLIED`, 99,000, is a constant of the store, and task 6 holds a restore
  to it.
- The table holds `settled_at` exactly where the entry is not `open`. A second settle with the same
  state changes nothing, and a settle with another state is refused.
- `WitnessWrite::Accept` and `WitnessWrite::Raise` carry `head`, a `FreezeHead`: `NotFrozen`,
  `FrozenAt(H)` where the zone is frozen or `freeze-uncertain`, or `Unknown` where the zone can be
  frozen and the head of its journal does not read. `Unknown` is refused, and names the cut or the
  remake (RVA-007). The bound from H is `W - H < 2^31 - 1` modulo 2^32, so W plus 1 is one step
  ahead of H. A W behind H fails it too, because a thaw from H could not reach W plus 1. The bound
  holds for a new row as well as for a row that exists, because a thaw needs the same step either
  way. Its refusal names the thaw and never `reset`.
- An `accept` carries the digest of the zone, and a `raise` carries none. An `accept` of a frozen
  zone with no row takes H itself.
- The audit rows live in a table of their own in `control.sqlite`, `witness_commands`, with
  migration 17, and not in `commands`. The recovery of a start discards a row of `commands` at
  `received`, and an audit row at `received` settles by its id instead. The mark `witness_since` is
  a table of one row, `witness_since`, in the same migration. A second write keeps the first time.
- `WitnessIntent` holds the kind and each apex with its old and new row, as `WitnessContent`: F, W,
  the digest, its version and the state. The audit row keeps it whole, one row of
  `witness_command_rows` per apex, under `intent_version` 1, so the intended rows read back after
  the entry of `applied` goes (RV-003). The read refuses an intent that does not give the
  fingerprint of its row. The summary in words names each side, the digest in hexadecimal
  included, and stops at 1,024 characters with the count of the rows that it leaves out (RVA-005).
  An intent holds at most 100,000 rows, the limit of the witness.
- One audit row waits at `received` at a time: the ledger refuses a second, which a writer settles
  first (RVA-008).
- The audit row keeps the mark of a lost history that the witness held at step 1. "A lost history
  set after the audit row" is a mark that differs from it, so the settle compares two values and
  no clocks.
- `settle_of` holds the table of the settle. It reads the entry of the id of the command alone: an
  entry of another id, lineage or fingerprint settles `unknown`. An entry that settled already
  gives its own state, so an audit row that a restore brings back at `received` does not lift an
  entry that settled `unknown` (RV-002). A settled audit row keeps its state.
- `settle_witness_commands` is the settle that every writer of the witness runs before it writes:
  the start, each audited command, a restore and its revision (RVA-001). It settles each audit row
  at `received` by `settle_of`, and then its open entry. It copies the state of a settled audit row
  into an entry left open. It settles `unknown`, for good, each open entry with no audit row. Such
  an entry lost its audit row with a `control.sqlite` made again, and it would hold every later
  command. It gives each settle for the log line, with the summary where there is an audit row.
- `new_command_id` draws 128 bits from the generator of the operating system. The ledger and
  `applied` each refuse an id that they hold.

### The digest (`zone::ContentDigest`)

`Zone::digest(&self) -> ContentDigest` is a BLAKE3 hash of 32 octets. It covers the snapshot that a
transfer sends, so that one serial names one content for every reader, a secondary included.
`zone` already depends on `blake3`, for the checksums of the journal (ADR-037).

- Its first part, the transferable part, covers every record that `Zone::holds` gives: the records
  of each name, the NS and DS sets of each cut, and the glue. That is the set that
  `Zone::transfer_order` of `02-axfr.md` sends. `Zone::transferable` gives that part alone, and a
  test of `02-axfr.md` holds it equal to the set of a transfer. The SOA is in, with its serial, so a
  moved serial is a new digest.
- Each record is in its uncompressed wire form, with the case of its names kept. A transfer keeps
  that case (RFC 5936 section 3.4), so two zones that differ only in case are two contents.
- Its second part covers the ANAME records of a zone, each as its owner, its lifetime and its
  target, after a type mark of its own. ADR-068 keeps such a zone out of every transfer, and its
  ANAME records are still content of the zone. A test of this file holds this part apart.
- The ANAME part takes the form in which the zone serves an ANAME, which task 1 found to be one set
  per owner. The zone keeps the smallest lifetime of the records of an owner, and each answer at the
  owner takes that lifetime. It keeps each target once, in the first spelling, and a target that
  differs from another in case alone is the same target. No answer carries the spelling of an
  ANAME name. So each ANAME form is the owner and the target in lower case, with the lifetime of
  the set. Two files that write one set in other lifetimes above the smallest, in other spellings or
  in another order give one digest, and a test shows that each such pair holds the same set. The
  transferable part keeps the case, because a transfer carries it.
- A record turned off with `;off` is out, because the zone does not serve it (ADR-069). The time of
  aging is out, because it is no part of a record on the wire (ADR-156).
- The forms are sorted, then hashed with a length in front of each. So the digest is the same
  whatever order the zone was built in.
- Each row stores `digest_version`, the version of these rules, 1 now. A build that changes the
  rules raises it. A row of another version with an equal serial moves the serial once, and the log
  says why (reason `DigestVersion`). A start after such an upgrade is the one start with nothing
  changed that moves a serial.

Phase 13 signs zones, and the records that signing makes are part of what a transfer sends. So
signing extends this digest to the records that it generates, and moves the serial before generated
DNSSEC records change (`13-dnssec-signing/00-phase.md`).

The digest runs once for each zone that a writer publishes, and once for each zone at a start. A
task measures it on zones of 1,000, 10,000 and 100,000 records, and records the numbers in
`docs/99-reference/benchmarks.md`. A first estimate is 50 milliseconds for 100,000 records, against
about 600 milliseconds for one build of such a zone (ADR-095). The maintainer chose this digest on
2026-10-28, in place of a digest that moves with each change.

### Where the witness lives (decided on 2026-10-28)

`STATE_ROOT/serials.sqlite` holds the witness: one SQLite store of the node, of one concern
(ADR-012, ADR-022). `state::SerialWitness` is its concrete type, as `ControlStore` is for
`control.sqlite`.

```sql
CREATE TABLE witness (
    apex           BLOB PRIMARY KEY,  -- the apex in lowercased wire form
    name           TEXT NOT NULL,     -- the apex as text, for a person
    first          INTEGER NOT NULL,  -- the first serial of the history of the apex
    serial         INTEGER NOT NULL,  -- the last serial served, 0 to 4294967295
    digest         BLOB,              -- 32 octets, or NULL for a row that `raise` wrote
    digest_version INTEGER NOT NULL,
    state          TEXT NOT NULL,     -- 'served' or 'fenced'
    zone_id        TEXT,              -- the id of the zone that served it last, for a person
    served_at      INTEGER NOT NULL   -- seconds since 1970, for a person
);
CREATE TABLE store (
    one          INTEGER PRIMARY KEY CHECK (one = 1),
    made_at      INTEGER NOT NULL,
    lineage      BLOB NOT NULL,      -- 16 random octets, made with the file (SWF-003)
    history_lost INTEGER             -- seconds since 1970 of the loss, or NULL
);
```

- It is keyed by the apex, so a delete, a new id and a change of `name` all meet the same row.
- A row stays after its zone goes, and a zone made again later under that apex counts from it. A
  row takes about 120 octets. The store holds at most 100,000 rows, and the limit holds for
  each way that a row comes in: a seed, a writer, a merge, `accept` and `raise`. Past that limit, a
  revision that makes a zone at a new apex is refused. `tadoru zone witness reset` drops the row of
  an apex that no secondary follows any more. The check warns at 80,000 rows.
- It runs in WAL mode with `synchronous = FULL`, so each write is one transaction and one sync.
- `config` writes it, as the one writer of the zones: the command applier and the generation path.
  `pipeline` never reads it. The query path reads only the zones that `config` published.
- The manager of the configuration keeps every row in memory, read once at the start, and writes
  through. A judgment reads no file.
- A `cfg(test)` seam in `SerialWitness` makes the next write fail, so a test reaches the refusal of
  a failed write on every platform, as root too (SWA-13).

Task 4 built the store, and settled these points, as its review left them:

- `state` holds its own types, `WitnessRow`, `WitnessState`, `WitnessFile` and `WitnessWrite`. It
  does not name `zone`, because no edge of `01-architecture.md` lets `state` depend on a DNS crate.
  So the store held the rules of RFC 1982 and of the bound a second time, as the table of
  transitions asks. Since then `state` reads `dns_proto::is_ahead` for the order, and keeps its
  own copy of the bound alone (the `is_ahead` line of `02-axfr.md`). `config` maps a `WitnessRow` to a `zone::Witnessed` and back. An apex is the
  octets of the lowercased wire form, and a write of another form is refused.
- The two tables are `STRICT`, with a check of the range of each serial, the digest version, the
  length of the digest and of the lineage, and the state. The bound is no check of the table. The
  code holds it on each write and each read, so a row past it reads as damaged, not as absent.
- Migration 1 makes the store row in the transaction of the tables, with `randomblob(16)` as the
  lineage (RS-001). So a file with its schema and no store row lost it, with its lineage and its
  mark of a lost history, and `SerialWitness::open` refuses it, with rows or without. The open
  says whether it made the store, `WitnessOpened::New`, or found one, `Existing`. It reads that
  from the schema version that the database held under the lock of its first migration, so of two
  openers only one sees `New`. A missing file, an empty file and a database with no schema are
  `New`. Task 7 reads `New` beside the mark `witness_since` as a lost witness. The mark of a lost
  history is task 7.
- `read_all` gives `WitnessRows`: the good rows, and in `past_bound` each row past the bound with
  its wire apex, F and W, in the order of the apex (RS-003). So the other rows still read, and task
  7 stops the zone of each such apex alone with `witness-bound`. The fix of review finding RW-002
  chose that such a row never reads as absent.
- A row whose apex is no lowercased name in wire form fails the read of the whole file with
  `StoreError::Unreadable` (RS-002). An apex in capitals is the clear case: the row of `home.arpa`
  then reads as absent. Task 7 treats a file that does not read as a lost witness. The read takes
  nothing from the column `name`, so a hand edit of that text misleads no message.
- A `serve` or an `import` over a row past the bound fails with `StoreError::WitnessPastBound`,
  which holds the text and the wire form of the apex, F and W. A `reset` takes such a row: F
  becomes W.
- A `serve` carries a digest and the state `Served`. A write that changes no serial, digest,
  version or state writes nothing, so the time and the zone of the row stay (RSA-004). A `reset`
  and its form with no zone, `WitnessWrite::Forget`, refuse an apex with no row. An `import` keeps
  F as it is: the merge of task 6 keeps the local F where two first serials meet. A change that an
  import makes is a change of W, the digest, its version or the state.
- A write carries no text of the apex. The store writes the column `name` from the apex, so the
  two never differ in a row that the store wrote (RS-002).
- The seam builds for the tests of `state`, and with the feature `test-support` in a build with
  debug assertions alone (RS-006). So no release build holds it, `--all-features` included. The
  tests of `config` in task 11 reach it. Each batch spends an armed seam at its start, so a batch
  that fails early leaves no seam for the next (RSA-009).
- Each refusal is `StoreError::WitnessRefused`, with the apex, the kind and the reason. A batch past
  the limit is `StoreError::WitnessFull`. Neither writes any part of the batch.
- `state` reads RFC 1982 order from `dns_proto::is_ahead`, and `state` and `zone` each hold the
  bound. A test of `config`,
  `crates/config/tests/witness_rules.rs`, holds the two to one answer at the edges of the circle
  (RS-005).

**The largest EXPIRE and the whole-zone time (ADR-195).** `03-ixfr.md` sends the differences of a
zone in place of the whole zone. After a new history of an apex, a serial of the new history can
reuse the number of an old one. A secondary that was cut off can still hold the old one. So after `reset`,
`accept` or `raise`, the apex sends the whole zone for every IXFR until a deadline. Migration 3 of
the store adds what that needs, after the table `applied` of migration 2. Its table is `STRICT`, as
the others are. Task 5a builds it:

```sql
ALTER TABLE witness ADD COLUMN max_expire INTEGER;  -- the largest SOA EXPIRE served, or NULL
CREATE TABLE quarantine (
    apex       BLOB PRIMARY KEY,  -- the apex in lowercased wire form
    name       TEXT NOT NULL,     -- the apex as text, for a person
    until      INTEGER NOT NULL,  -- seconds since 1970: no difference before this time
    max_expire INTEGER,           -- the EXPIRE that the deadline counts, in seconds
    command    BLOB NOT NULL,     -- the id of the audited command that set `until`
    old_first  INTEGER NOT NULL DEFAULT 1,  -- the arc of old serials, from old_first forward to
    old_last   INTEGER NOT NULL DEFAULT 0   -- old_last; 1 to 0 is every serial (migration 6)
);

CREATE TABLE uncovered (
    apex BLOB PRIMARY KEY  -- an apex whose serials before the first serial no quarantine row holds
);
```

- **`max_expire` of a row.** Each `serve` write raises it to the EXPIRE of the SOA that it serves,
  where that is larger, and never lowers it. A secondary holds its copy for the EXPIRE of the SOA
  that it took. So the largest value bounds every copy that this node gave out. `accept`, `raise`
  and `reset` keep it. An `import` keeps the larger of the two.
- **A quarantine row.** `reset`, `accept` and `raise` write one for each apex whose witness row they
  add, change or delete, in the transaction of the witness rows. A command that changes nothing
  writes none. `until` is the time of the command plus the largest of the `max_expire` of the
  witness row, the value that the operator states, and the `max_expire` of a quarantine row that
  stands, so a later `reset` counts an earlier statement before the fallback (R5AA-002). A later
  command never moves `until` back, and never lowers `max_expire`.
- **`accept` and `raise` keep `max_expire`** (R5A-001). The row of the write carries no EXPIRE,
  which keeps the stored one, or the stored one itself. Any other value is refused, so a statement
  never raises the witness row: it lives in the quarantine row. A row that holds no EXPIRE, a new
  row or an older one, needs a stated value, and is refused without one (R5A-002).
- **The statement of the operator** (decided on 2026-10-28). After a lost witness, no row says what
  EXPIRE this node gave out. So `accept` and `raise` take `--max-expire <seconds>`: the largest
  EXPIRE that a secondary can hold. `accept` takes it wherever it lifts a lost history or a fence.
  `raise` takes it where the apex has no row in a store with a lost history. The default is the
  EXPIRE of the SOA of the zone at the apex in the running revision. A `raise` of an apex that no
  zone holds needs the flag, and is refused without it. The server cannot check the value.
- **No value at all.** A deadline that no row, no statement and no quarantine row sets uses
  2^32 - 1 seconds, the largest EXPIRE of the field. Only an older row with no `max_expire`, met by
  a `reset`, meets it.
- **A `reset` with no zone** deletes the witness row, as the table of transitions says, and keeps
  the quarantine row. So a zone made again at the apex still waits for the deadline. The place of
  the witness row frees at once (ADR-177).
- **The audit.** The intent of the audit row of each command also holds the quarantine row that it
  writes and the stated `--max-expire`, beside the actor. The fingerprint covers both. A crash leaves
  the witness rows and the quarantine rows together, or neither. Task 5 built the intent with
  `intent_version` 1 in `witness_command_rows`. A migration of `control.sqlite` adds the columns of
  the quarantine row and the stated value, as `intent_version` 2. A row of version 1 keeps its
  fingerprint, so its settle reads it as before. Migration 22 adds the arc of old serials of the
  quarantine row before and after, and the arc that `raise` states, as `intent_version` 3
  (ADR-322 point 8). A row of version 1 or 2 holds none, and keeps its fingerprint.
- **The merge of a restore** takes the union of the quarantine rows by apex. For an apex in both,
  the later `until`, the larger `max_expire` and the shortest arc that holds both arcs stay. The
  union runs after the merge of the witness rows, because the prune below reads the witness rows of
  the merged store: a row of the copy whose deadline passed comes in where either side holds a
  witness row of its apex.
- **The old serials** (ADR-322, `03-ixfr.md` task 14b). Migration 6 adds `old_first` and `old_last`
  to each quarantine row: an arc of every serial that a secondary can still hold of the old
  histories of the apex. A row from before it holds every serial, the arc from 1 to 0. A `reset` of a
  covered row takes the shortest arc that holds the arc that stands and the first and last serial
  of the row. A `reset` of any other row, `accept`, and `raise` with no statement write every serial.
  `raise <apex> <serial> --old-serials A..B` writes `A..B` in place of the arc that stands. A row is
  covered where it is `Served` and its apex is not in the table `uncovered`, which migration 5 fills
  with every witness row that stands, and which an import that adds or changes a row, each mark of
  a restored copy and each row that the first start seeds add to (decision 122). The read of the
  file reads the table whole, and a copy without it does not merge. Each
  `reset`, `accept` and `raise` takes its apex out. The IXFR of the apex sends whole zones until the
  deadline passed and the zone serves a serial ahead of the arc, as `03-ixfr.md` says.
- **The command of a row** is the audited command that set its `until`, so it tells where the
  deadline came from (R6A-002). A later command that leaves `until` as it was leaves the id too,
  and so does a merge where the local row keeps its `until`. The migration of task 5a calls it
  the command that wrote the row last, and a migration that has shipped is never edited.
- **The prune.** The start, each audited command and the read of its intent, and a restore delete
  a quarantine row whose `until` is at or before the time and whose apex has no witness row, beside
  the prune of `applied` (ADR-322, which amends ADR-177). Any other row stays, also once the zone
  serves past its arc (IX14B-P-002). So a row that the prune deletes counts against no limit
  (R5AA-001).
- **The limits** (ADR-177, which amends ADR-195 point 6). The witness holds at most 100,000 rows,
  and the quarantine holds at most 100,000 rows of its own. A `reset` with no zone frees a place of
  the witness at once. A command that needs a new quarantine row while the quarantine is full is
  refused, before any change, with `StoreError::QuarantineFull`, whose message names the limit.
- `config` reads the quarantine rows with the witness rows once, in `open_witness` at the start
  (task 11a of `03-ixfr.md`). Every command that writes them runs with the server stopped, so the
  start after it reads them again. `pipeline` never reads them.

The content belongs to this node: it says what this node served. It is not replicated. That
holds for one node, and it does not hold for a cluster as it stands. A move depends on inputs that
belong to one node: the extra serial after a crash, a merge of a restore, `raise` and `accept`, and
the clock that `unixtime` and `date` read. Two nodes can then serve one content under two serials,
and the next change gives one serial two contents across the nodes. So phase 14 carries the chosen
apex, serial and digest in the replicated command of each change, and every node applies them as
they are. The other way is a shared witness (`14-clustering/00-phase.md`).

`docs/00-project/05-storage-layout.md` gains the row of the file:

| Path              | Holds                                 | Same on every node | If it goes                                    | Secret |
| ----------------- | ------------------------------------- | ------------------ | --------------------------------------------- | ------ |
| `serials.sqlite`  | The serial witness: per apex, the first and the last serial served, the digest of its records and the largest SOA EXPIRE served. The mark of a lost history. The quarantine row of each apex after a new history, with the deadline before IXFR sends differences and the id of the command that set it (ADR-195) | No | The history is lost. Every zone of the operator stops until `tadoru zone witness accept` or `raise` names it, with the server stopped. A restore merges the copy of its archive, and leaves this file otherwise as it is. The witness holds for the commands of the server alone: a copy, an edit or a rollback of this file by hand is outside it | No |

### What the guarantee covers (SWG-001)

The two rules hold for the commands that this server supports: the start, every generation, every
journal command, the commands of `tadoru zone witness`, `tadoru zone journal settle-freeze`,
`tadoru backup` and `tadoru restore`. They do not hold for a change of a file that goes round those
commands. Such a change is outside the guarantee, and the witness cannot see it:

- A hand copy of `serials.sqlite`, old or from another node, put into place. It keeps a lineage
  that reads as valid, and it brings back rows that miss what this node served since. A copy comes
  back the supported way alone: `tadoru restore` imports it into the store, and in a store with a
  lost history every row that it brings comes in `Fenced` (SWF-001).
- A snapshot of the whole state root put back, by a VM or a file system such as ZFS. It takes
  `control.sqlite`, the journals and the witness back together, so every zone judges `Same` and goes
  back with no word.
- An edit of `serials.sqlite` with a tool of SQLite.
- A lost state root with the configuration root kept. The next start reads as the first start of
  this build, and every file serial is taken as the start of a history. Its line is a warning where
  zones exist (SWA-08).

The storage row of the file, `manual/backup.md` and `manual/troubleshooting.md` each say this in a
line: "The serial witness holds for the commands of this server alone. Do not copy, edit or roll
back `serials.sqlite` by hand. Use `tadoru restore`."

A copy of the mark in `bootstrap.toml` catches the second loss, and is rejected: that file is owned
by root and read-only to the service, so the server cannot write it.

### When the witness moves (decided on 2026-10-28)

The row of an apex moves at each publish of a new content of that apex, and before the publish.
Every writer follows one order:

1. The writer builds the candidate zone, and judges it against the row.
2. On `MovePast`, the writer moves the serial of the candidate to the `to` of the judgment, as "How
   a serial moves" says. On `Stop`, the writer stops, as "Where a move cannot be made" says.
3. The row takes the serial and the digest of the candidate. The write syncs.
4. The writer commits its own source: the journal transaction, or the flip of the generation.
5. The writer publishes the zone to the query path.

A failure at step 3 refuses the change, and nothing else is written: the update gets SERVFAIL, the
change of records gets `503`, and the generation is refused with the reason. The zone keeps serving
the version that it served, which the row already covers.

The row is ahead of the source between steps 3 and 4. A crash there leaves a row with a serial that
no client saw. The next start then finds the zone behind its row, and moves it once more. That costs
one extra serial, and never a serial that goes back.

A `SerialMove` swaps steps 3 and 4 (ADR-198, decided on 2026-10-30). Its zone stays stopped from
before the move until its publish, so it commits its journal first, then writes the row, then
publishes. A crash between the two leaves the source ahead of the row, which the next start covers
before it serves ("How a serial moves").

A publish that changes no content writes no row: a freeze, a thaw that keeps the records, a
checkpoint, a prune of a journal, and a generation that changes another file. A change of the
times of aging alone keeps its serial, and its digest leaves the times out, so it writes no row
either (W11-001). A checkpoint of a zone whose row lies ahead of it, after a write of a journal
writer that committed and failed, keeps that row as it is: nothing served the serial of the row.

The witness moves at each publish, and not at each transfer. A serial that a client saw in an SOA
answer counts as served. A resolver, a monitor and a secondary that polls all read it, and only a
publish shows it to all of them at once.

The sync of step 3 adds to each update. A task measures the update path with it, at the 50th and the
99th percentile. It runs on an SSD, and on an SD card where one is at hand. A histogram exposes the
time of each sync (SWC-009).

### The serve gate

Every move of a zone from not serving to serving goes through one function,
`ConfigManager::serve_gate`. It runs the judgment and acts on it, so no path publishes a zone that
nobody judged (SWA-04). Its callers:

- the start, for each zone after its replay
- a generation, for each zone whose content changed, and for a zone turned on
- a thaw
- the settle of an owed result of a change of records (ADR-095), where the ledger takes the result
- each stop of ADR-170 and ADR-172 that lifts inside the process
- a `SerialMove` that lands, which lifts the stop `witness`

`Same` and `Ahead` publish. `MovePast` in a generation moves the staged text, where the
generation serves the zone at its files. `MovePast` anywhere else publishes the zone stopped with
the reason `witness`, and queues a `SerialMove`. That holds for a generation that serves a zone
from its journal too, as the maintainer chose on 2026-10-30 (D2 of task 9), since its text is not
what it serves. A zone whose journal holds no frame past the base that the generation marks serves
its files, which hold every transaction of it, so its text moves, with no frame and no stopped
window, as the maintainer chose the same day (R-W9A-002). `Stop` publishes the zone stopped with the reason of the stop.

Each path that brings a zone to serve, and the task that holds it to the gate (W8-007). The plan
pass of task 8 found that neither the settle of an owed result nor a stop of ADR-170 or ADR-172
publishes a zone or lifts a stop by itself: each stop lasts until the process ends, or until a
generation deletes the zone. So the settle wakes a waiting move, and no lift of a stop exists to
hold.

| Path                                                                  | Task |
| --------------------------------------------------------------------- | ---- |
| The start, for each zone after its replay                             | 8b   |
| A `SerialMove` that lands, and the wake of a move after an owed settle | 8c, 8d |
| A generation that publishes a zone that waits for its move            | 8b   |
| A hand edit, `tadoru config edit` or `apply`                          | 9    |
| `PATCH /api/zones/{id}`, `POST /api/zones`, an import                 | 9    |
| A zone made again under an id or an apex, and a zone turned on        | 9    |
| The revision of a restore                                             | 9, 17 |
| A rollback                                                            | 10   |
| A thaw, with or without `--serial-bump`                               | 10   |
| The journal writers: an update, a change of records, ACME, aging      | 11   |
| The start in its final order, and `freeze-uncertain`                  | 12   |

### Every writer of a serial

| Writer                                          | Source             | How its serial moves now                                   | With the witness                                     |
| ----------------------------------------------- | ------------------ | ---------------------------------------------------------- | ---------------------------------------------------- |
| An update of RFC 2136                            | The journal        | `scheme.next(head)`, or the SOA that the update sends      | `scheme.next(W)`. An SOA that the update sends is judged too (SWA-07) |
| A change of records through the API (ADR-095)   | The journal        | `scheme.next(head)`                                         | `scheme.next(W)`                                    |
| The record of an ACME challenge (ADR-082)       | The journal        | `scheme.next(head)`                                         | `scheme.next(W)`                                    |
| The aging sweep (ADR-156)                        | The journal        | `scheme.next(head)`                                         | `scheme.next(W)`                                    |
| A hand edit, `tadoru config edit` or `apply`    | A generation       | The serial that the operator wrote, with a warning where the records change and the serial stays | Judged. A move rewrites the SOA line of the staged `records.zone` |
| `PATCH /api/zones/{id}`, `POST /api/zones`, an import | A generation | The serial of the text, or `serial.next(0, now)` for a new zone | Judged, and moved in the staged text           |
| `tadoru zone thaw`, with or without `--serial-bump` | A generation    | Against the serial of the freeze                            | Against the row, in one step from the frozen head ("The thaw") |
| A rollback (`command/rollback.rs`)               | A generation       | Past the serials of the live zone, the running files and the journal, case A | The row joins the serials that the apex put back serves under any id, and each of the three cases that cannot choose a serial becomes a stop (ADR-304). Case B closes, but for a restore, which is task 17 |
| A checkpoint, quiet or by hand                   | A generation       | None: the file takes the head                               | `Same`, and no row is written                       |
| The revision of a restore                        | A generation, offline | The serials of the archive                               | Judged against the merged witness, and moved in its text |
| `tadoru zone journal cut` and `remake`           | The journal, offline | Back to the cut, or to the files                         | Nothing offline. The next start judges, and moves, or stops ("The freeze") |
| A freeze                                         | The journal        | None                                                        | No content change, no row                            |
| A zone turned off, then on                       | A generation       | None                                                        | Judged by the serve gate as it serves again          |

Every journal writer counts from the row rather than from the head. While a zone serves, its row
and its head hold the same serial, so this changes nothing on the common path. It changes the path
where a write failed between steps 3 and 4: the next writer then counts past the row, and one
serial still names one content.

An RFC 2136 update can name its own SOA, and phase 09 checks that serial against the head
(`zone::update`). It is now judged against the row too: a serial that is not ahead of the row is
replaced by `scheme.next(W)`, as RFC 2136 section 3.6 lets a server choose the serial.

The zones that this build serves itself, such as the private reverse zones, have no row: no
operator changes them, and no transfer sends them. A stub zone holds no SOA of this server, and has
no row. A secondary zone of `09-secondary-zone-types.md` takes its serial from its primary, and that
file decides what its witness does.

### How a serial moves (decided on 2026-10-28)

The move goes into the source that the writer commits, so the files and the journal always hold the
serial that the zone serves.

**In a generation.** The staging moves the SOA line of the staged `records.zone` with
`Document::apply`. It goes through `serial_moved`, which the thaw and the rollback share today. The
projection then writes that file into the configuration root, so the operator sees the serial that
the server serves. The log names the zone, the old serial and the new one.

The generation records the digest of the text that the move replaced, as `ThawRecord::bumped_from`
does for a thaw (SWA-05). A crash after the flip and before the projection leaves the old text in
the configuration root. The next start finds that record, and finishes the projection over that text
alone, rather than reading it as a new edit.

**Where no generation runs, such as a start.** The server sends `Payload::SerialMove`, with the
origin `ChangeOrigin::Witness { zone }`. It is a command of the ordered log (ADR-005) with no
revision (ADR-075), as the ACME record is (ADR-082). It is a full journal writer, the eighth
(SWC-004):

1. Under the lock of the replay, the start judges the zone and publishes it stopped, with the reason
   `witness`. It settles the recovery of the start (ADR-095 Decision 6, ADR-170), and releases the
   lock.
2. Then it submits the `SerialMove` through the command applier, as any writer. The applier tries
   the owed result first (`tried_barrier`), and checks the lineage of the journal. It builds the
   difference, and refuses the move where any stop of the zone other than `witness` stands.
3. The transaction removes the SOA and adds it with the moved serial. The move appends it and
   syncs, then writes the row and syncs, then publishes, which lifts the stop (ADR-198). The zone
   stays stopped through all three.

A journal transaction must move from C to a serial ahead of C, because the replay refuses one that
does not (`ReplayError::SerialNotAhead`). The target N is ahead of W, and C is behind W, so N is
ahead of C in most cases. It is not where C lies outside the arc from F to W: after a `raise`, or
after a reset of the history (SWA-01). Then the move writes up to three change transactions in its
one command, each less than 2^31 ahead of the one before: C to M1, M1 to M2, M2 to N. They append
together and sync once, and only N serves. Three steps always reach N, because three steps of up to
2^31 - 1 cover the circle. `MovePlan::new(c, to) -> Option<MovePlan>` gives the steps, and a property
test holds every step ahead of the one before it and the last one equal to `to`. It gives `None`
where C equals N, because nothing moves, and no judgment leads there: a `MovePast` never names its
own candidate.

The plan (decided with task 8, W8-001). With L = 2^31 - 1, the longest step, and D the distance from
C to N along the circle:

- one step, N, where D is at most L, so N is ahead of C;
- two steps, C + L and N, where D is at most 2L;
- else three steps, N + 2^31, N - 1 and N. That is D = 2^32 - 1 alone, where C is N + 1.

The steps append in one write and one sync, but a crash can still leave a whole prefix of them on
the disk, and the journal keeps every whole frame (ADR-079, ADR-151). The move writes the row only
after the append (ADR-198), so the next start judges the last whole step against the row as it was
before the move, before it serves. C is the candidate that the gate judged `MovePast`. The middle
step of two steps, C + L, lies behind N by at most L, so it is behind W, or between W and N, where
it is ahead of W inside the bound. A move of three steps has C = N + 1, which holds only where W = F
and N is F + 2^31 - 1: its first middle step, N + 2^31, is F - 1, behind W, and its second, N - 1,
is ahead of W inside the bound. The whole group is N, ahead of W inside the bound. So each state
that a crash leaves is a move past the row or a serial ahead of it, which the serve gate covers
with a row before the publish, and never a stop at the bound. The plan keeps each step before the
last behind N, or exactly 2^31 from it, too, so a prefix is never a serial ahead of N. This rule is
part of the design of ADR-194, and needs no decision of its own.

A recovered prefix counts as done (W8-010): the recovery of the start finds the frames of the command
in the journal and settles it `activated`, though it did not reach N. The next judgment then serves
the prefix where it is ahead of the row, or moves the zone again by a new `SerialMove`. Neither
costs a serial past N.

A middle step can name a serial that the apex served, with other content. Task 3 kept the middle
steps off the arc from F to W for that reason (RWA-004), and the rule above gives that up: every
`SerialMove` empties the list of differences of its zone (ADR-195), so no incremental answer starts
at, ends at or crosses a middle step. A secondary that holds the serial of a middle step holds no
`from` of the list, and gets the whole zone.

**A journal writer** already writes a transaction with a new serial. It counts from the row, so it
never needs a move of its own.

A generation moves a static zone in its text, and a start moves a zone by its journal. A start finds
a zone behind its row in two cases alone: the journal went back offline, or a crash came after the
row and before the source. A static zone that gets such a transaction takes no hand edit until its
quiet checkpoint, five minutes later (`06-freeze-thaw.md`). That cost falls on a rare path alone.

Some zones have files in the configuration root that differ from the running revision. The
generation of that edit judges such a zone, and it gets no `SerialMove` of its own (SWA-06). That
case is a crash after the rows of a hand edit and before its flip. The start then adopts the edit,
which moves the serial in its text. A journal frame there makes the edit wait for the quiet
checkpoint, so the start adopts the edits before it runs the moves, and writes none for such a
zone. Where the start refuses the adoption, for a cause of the machine or the build (ADR-199), the
zone serves the running revision, and a zone of it that is behind its row moves by a `SerialMove`.
Its edit then waits for the quiet checkpoint once it lands (D7 of task 12).

### The thaw (SWA-02)

A thaw is a generation, and the serve gate judges it against the row, as any generation. The thaw
stays one frame. The rules of phase 09 for the freeze and the thaw in the journal do not change
(`06-freeze-thaw.md`, ADR-079, ADR-095, ADR-170). The maintainer chose this on 2026-10-27
(SWD-004).

H is the serial of the head of the journal at the freeze. While a zone is frozen, no writer moves
its row. So its row W equals H, or a crash that spent a serial put W just ahead of it. Only `raise`
and `accept` can move W further. On a zone that is frozen, or that can be frozen, each keeps W less
than 2^31 - 1 ahead of H (SWE-003). A zone can be frozen where the start stops it with
`freeze-uncertain`: H is then the serial at the head of its current journal. Past that bound, each
is refused, and the message names the real way out: thaw the zone first, and then raise.

These refusals name no `reset` (SWF-007). `reset` moves F to W and keeps W, so it leaves W as far
from H as before and helps nothing. A reset that moves W back to H serves a serial behind the one
that the secondaries hold, which breaks rule 1 for them. So no such reset exists.

Three more paths can bring a frozen zone to serve, and each checks the same bound before it writes:

- `tadoru zone journal settle-freeze --frozen-at H` checks W of the row against H again, and
  refuses where the bound fails. Such a zone cannot be frozen at H with the serial that it served.
  The message names the two ways out: `--not-frozen`, where the operator knows that no freeze
  stands, or a restore of a backup.
- A restore refuses a zone of the running revision whose journal ends in a standing freeze. It goes
  on with a warning for some other frozen journals (`06-freeze-thaw.md`). Four kinds of journal get
  that warning, and the preflight covers each (SWF-006):

  - the journal of a zone that the running revision does not hold
  - a journal with a damaged frame after the freeze
  - a journal with a thaw that waits for the start
  - any frozen journal of a state root whose manager does not open

  A later revision or start can bring such a zone back frozen. So before any change, the restore
  checks each such journal (SWG-003):

  1. It takes the lock of the state root, as it does before any write today.
  2. It reads the zone id from the header of the journal, and H from its freeze frame. A freeze
     frame holds the serial of the zone at the freeze, and no record.
  3. It resolves the zone id through the staged zone metadata after the restore: the `zone.toml` of
     that id in the configuration that the restore stages, the one that the next start reads. That
     gives the apex that the zone serves after the restore. A frame of the journal never gives the
     apex, because phase 09 lets an apex change while a zone is frozen.
  4. It computes the merged W of that apex from the staged merge: the local row of `serials.sqlite`,
     opened read-only, and the row of the archive, by the rules of the merge.
  5. It checks the bound from H on that W.

  All of this reads files and no manager, so a state root whose manager does not open is checked
  the same way. The dry run runs the same steps and shows the result. The run with `--yes` runs them
  again under the lock, right before its first change, so a change between the two cannot slip
  through. Where the bound fails, the restore fails before any change, and names the zone and its
  way out: thaw it, or cut or remake its journal, with the server stopped. Where the staged
  configuration holds no zone of that id, the journal needs no check now: a later generation that
  makes a zone over it checks the bound, as the next point says. Where it cannot read H or the
  merged W, it fails before any change too, and names what it did not read.
- An import, a create or any generation that makes a zone over a kept journal that ends in a
  freeze checks the same bound in its staging, before it publishes. Where it fails, the generation
  is refused, and names the same ways out.

So one step from H always reaches past W:

- The target N is the serial that the judgment gives: the serial of the edited files where it is
  ahead of W inside the bound, and else `scheme.next(W, now)`.
- Where that N is not ahead of H in one step, N is W plus 1. The bound on `raise` and `accept` keeps
  W plus 1 ahead of H, and inside the bound from F. Where W lies behind H, N is H plus 1 (ADR-304).
  Where W plus 1 passes the bound, the thaw is refused with `tadoru zone witness reset`
  (`Witnessed::thaw_to`, W10-002). Where none of the three lies one step ahead of H, the thaw is
  refused. A cut or a remake does not drop a standing freeze, and a reset keeps W, so neither is the
  way out of that alone.
- The way out of a thaw that no frame reaches (ADR-312, task 13f). By RFC 1982 order, a serial one
  step ahead of H and ahead of W exists unless W - H, modulo 2^32, is 2^31 - 1, 2^31 or 2^31 + 1
  (`zone::thaw_reaches`). Where it exists, the bound from F is the cause, and the refusal names the
  reset, a start and the thaw again. Where it does not, the refusal names a thaw with the server
  stopped, `tadoru zone thaw <id> --serial-bump`, and a start. A command with the server stopped
  holds no witness, so the thaw lands in one frame by the rules of phase 09. The start then moves
  the serial past W with a `SerialMove` of up to three steps. With `Exhausted` there, the reset
  comes first. Where W lies 2^31 - 1 behind H and W is not F, a thaw that keeps H makes the first
  start stop the zone with `witness-bound`. That stop names the reset, and the start after it
  serves H.
- A thaw whose edit turns the zone off is not judged against the row, as the serve gate judges no
  zone turned off. Phase 09 refuses it, because a freeze takes no zone turned off (R-W102-002).
- A thaw that moves a frozen zone to an apex that a stop of the witness holds, a fenced row, a row
  past the bound or a lost history, is refused before its record with the reason of that stop
  (R-W10-002).
- The thaw transaction goes from H to N, one frame, as today. Its replay holds `is_ahead(N, H)`.
- A thaw that changes the records writes the row, as any generation that changes content.
- `--serial-bump` moves the serial past W, even where no record changed. A frozen zone that the
  witness stops then serves again after `tadoru zone thaw --serial-bump`. Today the bump moves
  nothing where the records match the freeze (`bumped_records`), and that rule changes.
- A plain thaw of a zone that is behind its row, or that the witness stops, is refused, with the
  command that bumps.

The two cases with no order of one step are refused at the `raise`, before any thaw: a raise of a
frozen zone to H plus 2^31, and to H plus 2^31 plus 1. A test holds each, and a raise to H plus
2^31 - 2 that the thaw then passes in one step.

### The freeze (decided on 2026-10-27)

A freeze holds back the writers of a zone. A `SerialMove` is a writer, so a frozen zone that is
behind its row stops, until `tadoru zone thaw --serial-bump` moves it.

The journal is the only record of a freeze, and phase 09 knows ways to lose it
(`06-freeze-thaw.md`): a freeze frame that is damaged, a journal that is gone, and a remake, which
drops a freeze. After such a loss, a frozen zone can come back free, and a `SerialMove` then
writes into a zone that the operator froze. So where the freeze state of a zone is not certain, the
zone stops with the reason `freeze-uncertain`:

- The current journal of the zone does not read whole from its header to its end.
- Something knows that the zone had a journal, and the journal is gone (ADR-079).
- A remake made the current journal, and it did not read the journal that it replaced to its end,
  or that journal ended in a freeze with no thaw after it. The remake records which of these held in
  its row of the ledger, so the start can tell.

That stop holds against every writer. Neither a `SerialMove`, nor a cut, nor a remake passes it,
because each of them is a way that the freeze can be lost. The typed witness of each freeze and
thaw, which `06-freeze-thaw.md` parks, can replace the statement below in a later design.

A zone whose freeze state is certain and not frozen goes on as above, a remade journal included.

Task 12 built it, as ADR-309 decides (`witness/freeze.rs`). "Passes" means "lifts": a cut and a
remake still run on such a zone with the server stopped, where phase 09 lets them, and the zone stays
`freeze-uncertain` after them.

- **The doubts of a start.** Each start reads, for each zone of the operator of the running revision,
  whether its freeze state is in doubt. The start finds the doubts whether or not it holds the serial
  witness, and stops a zone in doubt only where it holds it. Without the witness a zone serves as in
  phase 09, and the doubt logs at debug alone. With it, every publish of the process stops the zone
  with `freeze-uncertain`, by its id, until the process ends, a delete and a make again of the zone
  included (D13). The stop joins the stops of the witness, so a zone that a row stops too names both,
  the row's first. No serve gate judges such a zone, so it gets no seed, no wait and no
  `SerialMove`. Each start logs one error line for each such zone: "a zone serves nothing: its freeze
  state is not certain", with the zone, the cause and the way out.
- **A journal that does not read.** Each stop that the reading of the journal gives at the start
  adds the doubt, and its reason comes after the reason of the journal. One stop is no doubt (D12):
  the stop of a zone whose running generation commits a thaw that the start could not append. That
  generation holds its freeze state, thawed. Each later start tries the append again, and the zone
  stays stopped, with no doubt, until one lands. Every other stop of the journal is a doubt, under
  such a thaw too, since a freeze can follow the thaw. A torn append that the start cuts is no stop and so no doubt: it never
  synced, so nobody was told that it landed.
- **A journal that is gone.** A zone whose journal is missing while it serves its files, because
  ADR-079 does not read it as lost, is in doubt where the zone has a chain whose current journal
  took a place, or the running revision marks or lists it, or the ledger records a journal of the
  zone in place, as for a zone made again over the journal of its id. Phase 09 served such a zone and made its
  journal again at the next update. A zone that never had a journal is never in doubt, since a
  freeze makes the first journal.
- **A cut or a remake.** For a journal that reads whole, the start walks the ledger back from it:
  over each cut whose writer recorded `read` or `held`, to the journal that began its numbering. A
  first journal ends the walk with no doubt. A remake ends it with the reading of its writer. A cut
  or a remake whose writer recorded `unread` is a doubt, and so is one of an older build, which
  recorded nothing (D2), a journal that the ledger does not hold, a row on the way that names
  another zone, a row behind the current journal that names none, and a read of the ledger that
  fails. The reason names the journal of the cut or the
  remake.
- **What a writer records.** A cut and a remake record `read` only where they read the journal that
  they replaced whole to its known end, that journal was itself certain by the walk above, and the
  freeze state carried over: a remake keeps only a thawed state, or the freeze that a thaw of the
  running generation follows, and a cut keeps it where the frames that it drops hold no freeze and
  no thaw. A cut or a remake of a journal that the start stops for its journal never reads it whole.
  So `read` comes only from a cut or a remake of a zone that the start stops for a change of records
  (ADR-170), or a remake of a zone with no anchor. The command applier records `held` where it makes
  a missing journal again in a process whose start read the zone with no doubt, and `unread` where
  that start found the journal gone.

### The statement of a freeze state (decided on 2026-10-27)

The operator knows whether a zone was frozen, and the server does not. So the way out of
`freeze-uncertain` is a statement of the operator, with the server stopped:

```text
tadoru zone journal settle-freeze <zone-id> --not-frozen
tadoru zone journal settle-freeze <zone-id> --frozen-at <serial>
```

It takes the lock of the state root, as `tadoru zone journal cut` and `remake` do, and names one
zone by its id. It takes exactly one of the two flags.

- `--not-frozen` states that no freeze stands. The command writes no frame into the journal.
- `--frozen-at <serial>` states that the zone is frozen, at the version that its journal holds now.
  The serial must be the serial at the head of the current journal. The command appends one freeze
  frame there, as `tadoru zone freeze` writes one. The serial is the check that the operator froze
  the version that the zone now holds. A thaw then compares the edited files with that version.

The command is a writer of the journal, and follows the protocol of a journal command of ADR-079
(SWR-004). Task 15 built it as ADR-315 decides (`command/statement.rs`):

1. It finishes the work that a crash left: a `pending.jnl` is refused, an `updates.jnl.new` and a
   journal not recorded in place are finished, as `tadoru zone journal cut` does first. Then it
   settles its own earlier run: a statement at `received` whose freeze frame is at its place with
   the digest of its id settles `activated`, and one whose journal reads whole with no such frame
   settles `failed`.
2. It reads the zone as the start reads it, and refuses, before any write: a journal that does not
   read whole, a zone whose freeze state is certain, a change of records of ADR-170, any other
   command that the next start decides, and a thaw of the zone that waits.
3. `--frozen-at H` on a journal that does not end in a freeze records the command at `received`
   with the statement in one transaction, appends one freeze frame with the digest of the id of the
   command and syncs, then settles the command with the place of the frame and the highest
   sequence in one transaction. Where that settle fails, the highest sequence takes the place
   alone, and the next start or a run again settles it.
4. `--frozen-at H` on a journal that ends in a freeze at H that stands writes no frame and no row at
   `received`. One transaction holds the command `activated`, the statement at the sequence of the
   freeze and the highest sequence raised to it. The place of the freeze stays with the command
   that wrote it, and its frame keeps its digest (W15P-001).
5. `--not-frozen` writes no frame and no row at `received`: one transaction holds the command
   `activated`, the statement at the head of the journal, or at its floor where the journal is gone,
   and the highest sequence raised to it. A command at `received` that names the zone would make a
   gone journal read as lost (ADR-079).

**What a statement binds (ADR-315).** The journal: the journal that the reading of the start reads
whole, or for a journal that is gone, the journal of the zone that the ledger records last. The
row says which of the two it was made over (`bound`, `read` or `gone`). Its
sequence is a pair of the lost rule, so a journal that loses frames up to it reads as lost, and a
statement never lifts the doubt of a journal that does not read. The design first asked the journal
and the sequence to match at the next start. That fails after the first update, which moves the
head, so the zone would stop again at each start (P-1 of the plan).

The start reads the statements into the doubt of task 12. The walk of the ledger ends with no
doubt at a journal that an activated statement of the zone binds, after the checks of its row and
its zone. A gone journal is in no doubt where an activated statement made over a gone journal
binds the journal that the ledger records last for the zone. A statement made over a journal that
read never lifts the doubt that its journal went later: the frames that it took after the
statement went with its file, and they can hold a freeze (A-001 of the review). The zone then goes through the serve gate. A zone stated
`not-frozen` serves, and a move of its serial past the row runs as a `SerialMove`. A zone stated
`frozen-at` serves frozen. Where it is behind its row, it stops for the frozen case, until `tadoru
zone thaw --serial-bump`. The start logs at info "the freeze state of a zone is certain by the
statement of an operator", with the zone, the journal, the statement, the serial, the command and
the actor.

| Crash, `--frozen-at` with a frame          | The next run or start finds                  | Result                                   |
| ------------------------------------------ | -------------------------------------------- | ---------------------------------------- |
| Before the row at `received`               | No row                                       | The zone stays `freeze-uncertain`        |
| After the row, before the append, or during it | A row at `received`, no whole frame      | The row settles `failed`. The zone stays `freeze-uncertain`. A run again then states afresh |
| After the append, before the settle        | A row at `received`, the frame with its id at its place | The row settles `activated`, and the statement holds |
| After the settle                           | A settled row                                | The statement holds                      |

| Crash, a statement with no frame | Result                                                                |
| -------------------------------- | --------------------------------------------------------------------- |
| Before its transaction           | No row. The zone stays `freeze-uncertain`                              |
| After its transaction            | The statement holds. A freeze that stands keeps its place and its frame |

The settled row of the ledger holds:

| Field     | Holds                                                               |
| --------- | ------------------------------------------------------------------- |
| kind      | A row of `commands` of origin `api`, summary `zone journal settle-freeze <id> not-frozen` or `frozen-at <serial>`, and its row of `freeze_statements` |
| zone      | The id of the zone                                                  |
| journal   | The journal that it binds, and its sequence: the freeze frame, or the head, or the floor of a gone journal |
| statement | `not-frozen`, or `frozen-at` with the serial                        |
| actor     | `uid:<n>` of the operator who ran it, the real uid of the process (ADR-312 point 5) |
| time      | The time of the statement                                           |

It is a row of origin `api`, so the prune of the ledger keeps it (ADR-157).

A later loss makes a new uncertainty. A cut or a remake carries a statement exactly where it
records `read`, since a statement makes the journal that it replaced certain (ADR-309 point 2). A
cut or a remake of a damaged journal records `unread`, whatever the place of the statement, so
the zone needs a new statement: the frames that it dropped can hold a freeze made after the
statement. The design first carried a statement over a cut that kept its place, and dropped it
under a cut below it. That carried it over a lost freeze, and dropped one that held (P-2 of the
plan). A prune raises the base of the journal in place, with the same id (ADR-151), so the
statement still binds it.

A zone that was frozen when its journal went takes `--not-frozen` alone. It serves its files, and
a freeze refuses it until the first update makes its journal again. The operator finishes the
edits of its files first, since the next start takes them as an edit of a zone that is not frozen,
and freezes the zone again once the first update made its journal.

The command refuses, each with its message:

| Case                                                      | Message                                                         |
| --------------------------------------------------------- | --------------------------------------------------------------- |
| The server runs                                           | the lock of the state root is held: "this needs the state root to itself. Stop the server, run this again, and start it afterwards" |
| Neither flag, or both                                     | state one of --not-frozen or --frozen-at <serial>               |
| The zone is not `freeze-uncertain`                        | the freeze state of zone `<id>` is certain: nothing to settle   |
| A journal that does not read whole, either flag           | cut or remake the journal of zone `<id>` first, then state its freeze |
| `--frozen-at` with a serial that is not the head serial   | zone `<id>` holds serial `<head>` at the head of its journal    |
| `--frozen-at` that appends a frame, where no thaw frame from the head H passes W of the row, `!zone::thaw_reaches(H, W)` | zone `<id>` served serial `<W>`, too far past the head `<H>` to freeze there: state --not-frozen, or restore a backup |
| `--frozen-at` on a journal that is gone                   | the journal of zone `<id>` is gone, so no freeze can stand in it: state --not-frozen, or restore a backup |
| `--frozen-at` over updates past the files of the zone     | zone `<id>` holds updates past its files, and a freeze writes them into its files first, so it was not frozen at the head of its journal: state --not-frozen, or restore a backup |
| `--frozen-at` on a zone that serves its files             | zone `<id>` serves its files, because `<reason>`, so a freeze cannot stand at the head of its journal: state --not-frozen, or restore a backup |
| `--not-frozen` on a journal that ends in a freeze that stands | the journal of zone `<id>` ends in the freeze at serial `<s>`: state --frozen-at `<s>`, and thaw the zone once it serves. Where no thaw frame from `<s>` passes W: state --frozen-at `<s>`, then thaw it with the server stopped, `tadoru zone thaw <id> --serial-bump`, and start the server |
| A change of records, another command, or a thaw that waits | `<what>`, which the next start decides. Start the server once, stop it, and run this again |
| The ledger cannot be written                              | the statement was not recorded, and the zone stays stopped      |

`--frozen-at` at the serial of a freeze that stands writes no frame, so no bound from its head
refuses it: the gate of the start and the thaw of ADR-312 hold the zone. So the two refusals over a
freeze that stands never point at each other (C-001 of the review).

On success it prints the statement, the id of the journal and the serial at its head, and what the
next start does. A stop that the replay of the zone gives, such as a check across the files that
the replayed zone breaks, comes first. Then, as the serial witness reads now with the server
stopped: "the zone serves again
at the next start", "after its serial moves past serial `<W>` that it served", "frozen", or each
stop that remains, such as `witness-bound` or `witness-fenced`, with its way out. Each stop is the
text that the start gives it, from the same functions. Where the witness does not read now, it
says that the next start says which stops remain. A `--not-frozen` also says where an edit of the
files of the zone waits in the configuration root, by the comparison of the pass of the start: the
next start takes it in as an edit of a zone that is not frozen. The server cannot
check the statement. The manual says so, and the row names who made it.

### Where a move cannot be made

A zone that cannot move its serial serves nothing. It answers SERVFAIL for every name, an SOA query
included, and a transfer gets SERVFAIL too (`02-axfr.md`). Its stop has a reason of its own, which
the health report names with the way out.

| Reason                | Case                                                        | Way out                                         |
| --------------------- | ----------------------------------------------------------- | ----------------------------------------------- |
| `witness`             | A move waits for its `SerialMove`                           | None needed: it lifts as the move lands          |
| `witness-bound`       | A serial, or the serial of a move, at or past 2^31 from the first serial. Or a journal writer that found the history spent, which the mark `spent_at` of the row keeps across a restart from task 11g2 (ADR-308) | `tadoru zone witness reset <apex>` with the server stopped, on purpose |
| `witness-fenced`      | A restore onto a node with no witness of its own            | `accept` or `raise`, with the server stopped    |
| `witness-history-lost`| The witness was lost, and the apex has no row               | `raise <apex> <serial>`, or `accept` for a zone that serves now |
| `freeze-uncertain`    | "The freeze" above                                          | `tadoru zone journal settle-freeze`, with the server stopped, or a restore of a backup |
| `witness`, frozen     | A frozen zone behind its row                                | `tadoru zone thaw --serial-bump`                |
| `witness`, owed       | The zone owes a result of a change of records (ADR-095, ADR-170) | It lifts as the result settles, through the serve gate |
| `witness`, journal    | The journal does not take the transaction                   | The way out of the journal (ADR-079)             |
| `witness`, rollback   | A rollback or a restore cannot move a serial. The text cannot take it, or passes a bound. Or no served serial is ahead of the others, or the next serial is not ahead of each one (SWA-14). A zone whose apex changed counts from the row of the apex put back, and does not stop (ADR-304) | A restart, whose start judges the zone against the row alone. A hand edit of the serial before the restart |

A generation that is not a rollback or a restore is refused where its move cannot be made: a hand
edit that `$INCLUDE` splits, or whose text with the moved serial passes a bound. The refusal names
the serial to write. A rollback and a restore are the way out of a bad revision, so a serial never
refuses them, as today. Their zone stops instead, and the log says how to move the serial by hand.
Where `$INCLUDE` splits the text, a rollback and a restore write the export with the moved serial,
with a warning, as the rollback does today.

### A spent history (decided on 2026-11-01)

A journal writer needs a serial one step past W. Where W is F + 2^31 - 1, the last serial inside
the bound, no such serial exists, and the writer refuses the change and stops the zone with
`witness-bound` (task 11d). A row at that serial is a legal place to serve, so at a restart the
zone equals its row and would serve again. The row therefore keeps a mark of its own, `spent_at`,
from migration 4 of `serials.sqlite` (ADR-308):

| Write                       | The mark                                                                |
| --------------------------- | ----------------------------------------------------------------------- |
| `spend`, by a writer        | Set, where W plus 1 passes the bound. Refused on a row with room and on an apex with no row. A second one keeps the first time |
| `serve`, `accept`           | Kept where W stays. A write that moves W drops it                         |
| `raise`                     | Never reaches it: no W ahead keeps W plus 1 inside the bound             |
| `reset` with a zone         | Cleared: F becomes W, and the history has room again                      |
| `reset` with no zone        | Deleted with the row                                                      |
| `import`, by a restore      | A local mark stays. A mark of the copy comes by the rule below            |

The merge never changes a mark that the local file holds, whatever W wins. A mark of the copy
comes only where the local row has none, and the merged W is the last serial inside the bound
from the F of the merged row. The rule is the same for a new apex, one F or two, an equal W, a
copy ahead, and a store with a lost history or not. A mark of a copy lies at the last serial from
its own F, so across two F it never comes: the row is `Fenced`, and the zone stops for the fence.
The preview of a restore shows the mark of each merged row. An archive from before migration 4
holds no mark. A build before migration 4 refuses to open the file.

The column has a CHECK of 0 or more, in a `STRICT` table. A value that does not read as an integer
all the same reads as a mark at time 0, with a warning, and the file reads.

Task 11g1 builds the store. With task 11g2, a writer that finds no next serial writes `spend`
before it publishes its stop, and the start stops the apex of each row with a mark, whichever zone
serves it, until `tadoru zone witness reset <apex>` with the server stopped. A mark on a row with
room, which only a hand edit of the file makes, then reads as spent, with a warning, and moves no
file aside. A write of the mark that fails keeps the stop of the process, as task 11d built it.
Where that write did not commit, the start after it serves the zone, until the next change stops
it again. Where it committed before it failed, the start reads the mark and stops the zone.

### A hand edit that keeps the serial (decided on 2026-10-28)

Phase 09 takes such an edit and logs a warning. Under the witness, the edit is judged as any
generation. Its candidate serial equals the row, and its digest differs. So the staging moves the
serial in the staged text, and the projection writes it back into the configuration root. The log
says: "the records of zone `<id>` changed and its serial stayed, so the serial moved from `<W>` to
`<N>`". The operator who edits a file by hand needs to change no serial again.

A hand edit that moves the serial ahead serves as written, inside the bound. A hand edit that writes
a serial behind the row moves past the row, with the same line.

### The start

The start reads the witness before it serves any zone. The order is durable, and each step syncs
before the next (SWC-008). Task 12b set it as built:

1. It opens `serials.sqlite` (`open_witness`, before the recovery). Where the file does not exist
   and `control.sqlite` holds no mark, this is the first start of this build: it makes the file,
   with a new lineage. Then it settles each audit row of `accept`, `raise` or `reset` left at
   `received`. It reads the table `applied` and the lineage for that, and then runs the prune of
   `applied` and of the quarantine.
2. The recovery of the start, which finishes a staged generation with its rows and appends a thaw
   that the running generation commits.
3. The adoption of a state root with no revision, then the pass of the start over the
   configuration root, which adopts each edit that waits. Each is a generation, and its gate judges
   every zone that it serves, since nothing is published yet. A move goes into the text of the edit.
   A refused edit is judged again at the next start (ADR-199, ADR-200).
4. The replay of the journals. Where the file is new, it seeds a row for each zone that serves,
   from its serial and digest, and syncs. The line is a warning where zones exist: "made the serial
   witness, and N zones start their history at their serials now". It writes the mark
   `witness_since` into `control.sqlite`, and syncs. It runs the serve gate for each zone, writes
   the rows of `Ahead`, and publishes. A zone whose serial must move is published stopped with its
   wait.
5. The moves (`run_serial_moves`), right after the publish and before the updates are answered,
   each under its own hold of the lock of the applier. Each tick of the checkpoints runs them
   again, for a wait that a generation lets go or that the settle of an owed result wakes.

A crash before the mark of step 4 leaves a file with no mark. The next start reconciles that file: it keeps each
row, seeds the rows that are missing, and writes the mark. It never makes the file again and never
cuts it. No build before this one sent a transfer, so no secondary follows an older serial.

A start with nothing changed meets `Same` for every zone. It writes no row, no journal frame and no
revision. That is the test of the exit criterion.

### A lost or damaged witness (decided on 2026-10-27)

The mark says that the witness exists, and the file is gone or does not read. The server then cannot
tell which serials it served, for any apex, those of deleted zones included. It fails closed, as a
lost journal stops its zone (ADR-079) and a lost aging clock holds aging (ADR-156):

- A file that does not read moves aside as `serials.sqlite.damaged`.
- The start makes a new file and sets `history_lost`. That mark is durable, and stays for good.
- While `history_lost` is set, every apex with no row stops with `witness-history-lost`. The health
  report says so, and each start logs an error line.
- The ways out, each with the server stopped. A hand copy of the old file is not one of them: it is
  outside the guarantee. An archive comes back by `tadoru restore`, into the new store, fenced.
  - `tadoru zone witness accept` writes a row for each zone of the running revision, from its serial
    and its digest now (SWA-11). It lifts each of those zones. The start after it moves nothing. The
    operator states that no secondary holds a serial ahead of those. Where a row exists at the same
    serial with another digest, `accept` refuses that zone and names `raise` or `reset`.
  - `tadoru zone witness raise <apex> <serial>` writes a row for one apex with no row, with that
    serial as its first and its last serial and no digest. For an apex with a row it keeps the first
    serial. It moves only the last one, with room for one more step inside the bound. The next
    start moves the zone past it.
    The operator reads the serial from a secondary with `dig soa @secondary <apex>`.
- An apex with no row stays stopped after `accept`. That is a zone made later under a name that this
  node served before the loss, or a new name. Only a `raise` that names it lifts it, because nothing
  else says what its secondaries hold.

Task 7 built the start of the witness, and settled these points. Where the design left a choice,
the task chose the side that fails closed. The plan pass of Codex (P7-01 to P7-10) and the review
of Codex and Athena (RW7-001 to RW7-010, RW7A-001 to RW7A-008) shaped it:

- **The open.** `SerialWitness::open_at_start(state_root, control, now)` reads the mark
  `witness_since` and what stands under the name, and gives `WitnessFound`: `First` (no mark, and
  no file or a database with no schema), `Unmarked` (no mark, a store that reads), `Marked`,
  `Lost { moved }` (the mark and no store) or `Damaged { moved, problem }`. `moved` names each
  file that the start moved aside. It reads the file with no write of a schema first: a database
  that SQLite reads as none or as malformed, an integrity check that finds a fault, or a schema
  version that is no number, is damage (RW7-006). The integrity check, and not the quick one,
  holds each index to its table, so a damaged index of the apexes cannot hide a row (RW7-003). It
  runs at each start, and reads the whole file. Before it, a file that holds more octets with its
  `-wal` than `MAX_FILE_BYTES` is damage, so the check has a bound: room for 100,000 witness rows
  and 100,000 quarantine rows of 2 KiB with their index, and 100,000 entries of 512 octets
  (RW7C-001). The open then brings the schema to this build,
  and a table or a column of this build that is missing after the migrations is damage (P7-08,
  RW7A-002). So is `StoreError::Unreadable` from the open or the read of the rows. The read of the
  rows stops one row past the limit of 100,000, and such a file is damaged too, so a file that a
  hand edit filled costs no more memory than a full one (RW7-004).
- **What is no damage.** Any other failure, such as the permissions of the file, the disk, a
  schema of a newer build, or a failed migration, refuses the start and moves nothing. Moving the
  file aside would lose a history that a fix of the cause keeps. The operator can move it aside by
  hand, which the next start reads as a lost witness.
- **No mark, and a store that existed.** A damaged file, or a `-wal` or `-shm` with no file beside
  it, is a lost witness with or without the mark (P7-05). Where no mark stands, the start writes
  the mark first. So a crash after that reads as the same loss, and never as a first start.
- **The move aside.** The start chooses the first free name of `serials.sqlite.damaged`,
  `serials.sqlite.damaged.2` and on, and records it in `serials.sqlite.aside`, synced. The file
  goes there, and the directory syncs. Then its `-wal` and its `-shm` go to the same name, each with
  a sync of the directory (P7-04). A crash between the moves therefore never leaves the file under
  its name without its log. A start that a crash cut short reads the record, and moves the rest to
  the same name, so the group stays together (P7-07, RW7-009). The record stays until the new
  store opens, so a start that a crash cut short reports each file of the group, those that an
  earlier start moved too, and so does an error after the last rename (RW7C-002).
  A record whose name is taken for a file that still stands is stale, and a new name serves. No
  move takes a name that stands. SQLite drops a `-wal` that it cannot read as it closes the file,
  so the copy aside keeps what remains.
- **The new store.** The start makes it under `serials.sqlite.new` and sets `history_lost`. It
  takes the file out of write-ahead logging, which writes the whole log into the file, and reads
  the mark back from the file alone, by the path with no link in its directory, as every open
  does (RW7A-001). Then it syncs the file, renames it into place and syncs the directory (P7-06).
  So no file under the name ever lacks the mark after a loss. A start deletes a
  `serials.sqlite.new` that a crash left. A failure of the remake is
  `StoreError::WitnessRemake`, which names the step and each file moved aside by then (RW7-005).
- **The settle and the prune.** `ConfigManager::open_witness(now)` runs before the recovery of
  the start. After the open, it runs `state::settle_witness_commands` and the prune of `applied`.
  Each settle gets a log line with the id of the command and its intended rows: `applied` at info,
  `failed` at warning ("run it again"), and `unknown` at error. An entry whose audit row is gone
  has a line of its own, which says that its intended rows are gone with it (RW7-010). A store
  with `history_lost` logs the error line of a lost witness, with each file moved aside, at each
  start. A failed open, remake, settle or prune refuses the start, and `WitnessStartError` says
  which stage failed and what the start left (RW7A-004). A settle that fails after others stood
  names each of them, with their log lines (`state::settle_witness_commands_into`, RW7C-003).
- **The stops that need no candidate.** A row past the bound stops the zone of its apex with
  `witness-bound`. A fenced row stops it with `witness-fenced`, and an apex with no row in a store
  with `history_lost` with `witness-history-lost`. Each reason names its way out. The replay of the
  start adds them to its stops, so they last until the process ends, and each generation adds them
  through `keep_stops`, a zone that it makes included. A zone turned off gets none until a
  generation turns it on. The judgment of a candidate against a row, and each move, are task 8.
- **The seed.** Inside `replay_and_publish`, after the checks across the files and before the
  publish, a `First` or `Unmarked` store gets one batch of `serve` writes. It holds a row for each
  apex of a zone of the operator that is turned on, that no stop holds and that has no row: F and W
  at the serial of the replayed zone, and its digest. A row that exists stays as it is, so a
  reconcile never lowers or rewrites a row. A store with `history_lost` takes no seed. Then the mark
  `witness_since`. A failed seed or mark refuses the start, and the next start reconciles.
- **A publish before the seed (P7-01).** The reconcile of the start can publish a generation before
  the replay. While the seed is owed, each generation publishes each zone that the witness covers
  and whose apex has no row stopped, with the reason `witness`, in that snapshot alone. The replay
  publishes again after the seed. So no zone serves before its row at a first start.
- **What task 7 leaves.** A zone at an apex with no row after the first start, at a start or in a
  generation, gets its row from the serve gate of task 8 and the generation path of task 9 (P7-02).
  The judgment of a kept row against the zone that serves is the serve gate too (P7-03). Task 12
  owns the order of the start, the first publish included.
- **The binary waits (RW7-001, RW7-002).** Until the call of the binary lands, no start opens the
  witness, so the code of this task changes no start. The maintainer chose on 2026-10-29 that the
  call lands with task 13, which gives a lost witness its way out, and with task 17. A restore
  onto a new machine carries the mark in `control.sqlite`, and without a backup of
  `serials.sqlite` it would read as a lost witness and stop every zone. The plan pass of the batch
  that opens the witness (BP-001 to BP-003) set its shape on 2026-11-02 (decision 91): no command,
  no step of a backup or a restore and no step of the start changes before the call. The parts that
  no route reaches land before it, in `config` and `state`. The commit of the call adds the
  commands, the copy of a backup, the steps of a restore and the open at the start, with every
  page of `manual/` that they change. Zone transfers open in their own commit right after it.

### Backup and restore (decided on 2026-10-27)

The witness belongs to this node, and a restore must not take it back. An archive still carries a
copy, because a restore onto a new machine has no other source.

- `tadoru backup` copies `serials.sqlite` into the archive with the online backup of SQLite, as it
  copies `control.sqlite`.
- Before it merges anything, the restore counts the union of the apexes of the local rows and of
  the archive (SWR-005). Where the union passes the limit of 100,000 rows, the restore fails before
  any merge and before its revision. The message gives the count over the limit, and names
  `tadoru zone witness reset <apex>` for the apexes that the operator chooses to drop.
- `tadoru restore` never replaces a local file. It merges the copy of the archive into it, row by
  row:
  - The local file has no row for the apex: the row of the archive comes in with its first serial,
    its W and its digest. Its state stays as it was, except in a store with `history_lost`, where it
    comes in `Fenced` (SWF-001). A lost history can hold a serial of that apex that the archive does
    not know.
  - Both rows have one first serial: W becomes the one of the two that is ahead, and the digest
    goes with it.
  - Both rows have one first serial and one W, with another digest or another digest version: the
    local row stays as it is (SWE-001). The local row says what this node served at W.
  - A fence comes first (SWF-002). Where either row is `Fenced`, or the store has `history_lost`,
    the merged row is `Fenced`, whatever its digests say. The zone then stops, and the rule of the
    digests below does not run until an audited command lifts the fence.
  - In a store with `history_lost`, the table of transitions decides (RSA-005): each row that the
    import adds or changes comes in `Fenced`, and a merged row equal to the local row stays as it
    is. A local row that an audited command lifted after the loss so keeps its lift. ADR-194
    Decision 13 says "a lost history gives `Fenced`" in short. ADR-197, decided on 2026-10-28,
    replaces those words with this reading.
  - Where both rows are `Served`, the revision of the restore judges the restored text against the
    local row. A restored text with the local digest serves at W, which is the content that W
    named on this node. A restored text with another digest moves past W. So only the local
    content ever serves at W. A local row with no digest, after a `raise`, matches no text, so the
    restored zone moves past W.
  - The first serials differ: the row keeps the local first serial, and takes the W that is ahead
    where it is inside the bound. The state becomes `Fenced`, because two histories of one apex
    meet and only the operator can say which one the secondaries follow. Where the W of the
    archive lies at or past the bound from the local F, the row keeps the local W too, because the
    store holds no row past the bound. The zone then shows `witness-fenced`, and `accept`, `raise`
    or `reset` lifts it. The maintainer chose this on 2026-10-28 (RSA-006).
  - A state of `Fenced` on either side gives `Fenced` (SWR-002). A merge never turns `Fenced` into
    `Served`. Only an audited `accept`, `raise` or `reset` does.
  - `max_expire` takes the larger of the two rows. The quarantine rows come in by the union of
    their apexes, with the later `until` and the larger `max_expire` (ADR-195).
  - ADR-197 decides the lost history of a restore. In a store with `history_lost`, a row that the
    merge adds or changes comes in `Fenced`, and a row that it leaves as it was keeps its state.
    The copy of the archive can hold `history_lost` where the local store does not. The merge then
    sets it in the local store first, in the same transaction. Rows of a copy of another lineage come in
    `Fenced`. The merge returns the mark and the lineage of the copy to the restore.
- A restore onto a node with no witness of its own takes each row of the archive with the state
  `Fenced`, and sets `history_lost`. Each restored zone then stops until `accept` or `raise` names
  it (SWC-002). The archive is behind what the old node served after the backup, and only the
  operator can say how far. A later restore of a newer archive keeps every such row `Fenced`. A zone
  made again at a fenced apex, after a delete, stays stopped too.
- The revision that the restore writes judges each restored zone against the merged rows, and
  moves each serial in its staged text. The preview names each zone whose serial moves, with its old
  and its new serial, and each zone that a fence stops.
- The restore writes `witness_since` into the restored `control.sqlite`, so an archive from before
  this build does not read as a lost witness.

A restore that stops after the merge and runs again merges again with the same result, because the
merge only raises rows. The revision of the first run can raise some rows before the stop. The
second revision judges against them, so a zone can move one serial more than the first preview said
(SWA-12). The direction is always ahead.

Task 6 built the merge in `state`, and settled these points:

- ADR-197, decided on 2026-10-28, amends ADR-194 Decision 13. The words "a lost history gives
  `Fenced`" mean the reading of the table of transitions: in a store with `history_lost`, a row
  that the merge adds or changes comes in `Fenced`, and a row that it leaves as it was keeps its
  state (RSA-005).
- `SerialWitness::merge(copy, ledger, now)` merges the opened copy of the archive. `ledger` is the
  `control.sqlite` that the restore puts in place. `SerialWitness::preview_merge` gives the same
  answer and the same refusals from a transaction that is rolled back, for the preview. Each row
  of the result names its rule, `MergeKind`, with the local row, the row of the archive and the
  merged row. `MergeKind::TwoFirstsPastBound` is the case of RSA-006, so the preview takes the W of
  the archive from it. It holds only where that W is ahead of the local W, or exactly 2^31 from it.
  A W of the archive behind the local W is `TwoFirsts`, because the next serial passes it.
- The mark and the lineage of the copy (ADR-197). Where the copy holds `history_lost` and the
  local store does not, the merge sets the local mark at `now`, in its transaction and before the
  rows. A copy of another lineage fences each row that it adds or changes, as a lost history does.
  The result gives the store row of the copy, and whether the merge set the mark, to task 17.
- One transaction of `serials.sqlite` holds every step. First the preflight: the union of the
  apexes, past 100,000 `StoreError::WitnessFull`, an open entry of the local `applied`, and an id
  in both with two fingerprints, `StoreError::WitnessCommandConflict`. Then the union of `applied`,
  the prune, the settle of each open entry of the copy for good, the count, and the rows. Each
  refusal changes nothing. The merge spends an armed seam of a failed write, and a second merge
  changes nothing.
- An open local entry refuses the merge with `StoreError::WitnessCommandOpen` (RG-002). Its audit
  row is in the ledger that the restore replaces, so only `settle_witness_commands` on the local
  stores can prove it, and the restore runs that first. The preview comes before that settle and
  writes nothing, so it leaves such an entry out.
- The union of `applied` keeps each local entry with its settle, and takes each entry of the
  archive as it is. Then each open entry of the archive settles for good. It takes the state of
  its audit row in `ledger` where that row settled and names the command, the lineage and the
  fingerprint of the entry, and the lineage and the mark of the copy (RG-003). Else it settles
  `unknown`: no audit row, a row at `received`, or a row that names another intent. So no entry
  waits for an audit row of a ledger that the restore replaced.
- The count. Where the merge adds entries that the prune keeps, the table holds at most 99,000
  after it, or the merge fails with `StoreError::WitnessAppliedFull`. A table that holds more
  already, through the reserve of the commands, takes a merge that adds none (RGA-003).
- The order of a restore. It runs `settle_witness_commands` on the local stores before it replaces
  `control.sqlite`. It runs `settle_restored_witness_commands` on the restored ledger, which settles
  each audit row there at `received` as `unknown`, by its own rule. `settle_of` can read `failed`
  there, because an entry of the same lineage that settled and was pruned since the backup reads as
  no entry. Then it merges. The merge refuses a ledger that still holds a row at `received` with
  `StoreError::WitnessCommandOpen`, so the order holds. The preview reads such a row as `unknown`.
- A row of the copy at or past the bound fails the restore with `StoreError::WitnessCopyPastBound`.
  No write makes such a row, so the copy is damaged, and a row left out could start a new history
  for its apex. A local row past the bound that the copy names fails it with
  `StoreError::WitnessPastBound`. Each message names its way out: `tadoru zone witness reset
  <apex>` for the local row, and another archive, or a reset on the node of the archive, for the
  copy.

### Crash points

| Crash                                                    | What the next start sees                    | Result                                   |
| -------------------------------------------------------- | ------------------------------------------- | ---------------------------------------- |
| After step 1 or 2 of a writer, before the row             | The old source, the old row                 | `Same`. Nothing served changed           |
| After the row, before the journal append                  | The old head, a row ahead of it             | `MovePast` by a `SerialMove`: one extra serial |
| After the stage of a generation, before its rows          | The staged generation, the old rows          | The start finishes the generation, and its gate writes each row of `Ahead` before it serves |
| After the rows of a generation, before its flip           | The staged generation, rows at its serials   | The start finishes the generation, and its gate judges `Same` |
| The same, where the start cannot finish the generation    | The old generation, rows ahead of its zones  | A hand edit in the configuration root is adopted and moved once more; another change is moved by a `SerialMove`: one extra serial |
| After the flip of a moved generation, before its projection | The record of the replaced text           | The start finishes the projection        |
| After the journal append or the flip, before the publish  | The new source, the row equal to it         | `Same`, and the zone serves              |
| A change of records after its row, before its pending row | The old head, a row ahead of it, no row of the change | `MovePast` by a `SerialMove`: one extra serial. The same key lands later |
| A write of a writer's row that committed and failed, in the process | The rows read back: a row ahead of the zone | The next writer counts past it: one extra serial. A checkpoint keeps the row ahead, and lands |
| During a `SerialMove`, before its append                  | The old source, the old row                 | `MovePast` again: one move, no extra serial |
| During the append of a `SerialMove`, or after it and before its row | A prefix of its steps, or all of them, and the old row | The gate judges what the disk holds against the old row: `Ahead` writes the row and serves, `MovePast` moves once more (ADR-198) |
| After the row of a `SerialMove`, before its publish       | The source at N, the row at N               | `Same`, and the zone serves              |
| During the merge of a restore                             | The restore holds its mark (`restore-unfinished`) | The restore runs again, with the result of "Backup and restore" |
| During a thaw that moves past its row, after its stage    | The staged thaw, the row before it or at its serial | The start finishes the generation and appends the thaw. Its gate writes the row before it serves |
| The same, where the start cannot finish the generation    | The old frozen zone, the row at the serial of the thaw | The zone waits frozen, and the next bump writes the serial after it: one extra serial. Where the serial of the thaw was the last one inside the bound, the zone stops with `witness-bound` and the thaw is refused: it fails closed (R-W10A-002). The stop names the reset, and then the thaw with the server stopped and a start, which moves the serial past W in more than one step (ADR-312) |
| After the flip of a thaw, before its frame                | The thaw that the running generation records | The start appends the thaw, and judges `Same` (R-W10-006) |
| A rollback that stopped its zone, then a restart          | The files that the rollback put back, the row | The start judges the zone against the row alone, and serves or moves it |
| Before the mark of a first start                          | A file with no mark                         | The start reconciles the file, and writes the mark |
| A writer that finds the history spent, before its mark (task 11g2) | The row at its last serial, no mark | The zone serves. The next change stops it again, and writes the mark |
| The same, after its mark (task 11g2)                      | The mark `spent_at`                         | The zone stops with `witness-bound` until a reset (ADR-308) |

No crash leaves a zone that serves a serial behind its row. A crash can only make one extra serial,
never a lost one, and a crash of a `SerialMove` makes none.

### What an operator sees

**Log lines.**

| Level | Message                                                          | Fields                                     |
| ----- | ---------------------------------------------------------------- | ------------------------------------------ |
| warn  | `moved the serial of a zone past the serial it served`           | zone, apex, from, to, witness, reason      |
| error | `a zone serves nothing: its serial cannot move past the serial it served` | zone, apex, witness, reason, way out |
| error | `a zone serves nothing: its serial reaches half the serial space past its first serial` | zone, apex, first, serial, way out |
| warn  | `a zone has used most of its serial space`                       | zone, apex, first, serial, left            |
| error | `the serial witness is lost, and every zone with no row stops`   | path, way out                              |
| warn  | `made the serial witness, and the zones start their history now` | path, zones                                |
| error | `a write of the serial witness failed, so the change of a zone is refused` | zone, serial, error, read_back      |
| error | `a zone serves nothing: its freeze state is not certain`         | zone, journal, cause, way_out              |

The reason of a move is `behind`, `same-serial-other-records`, `undefined` or `digest-version`. The
cause of a freeze that is not certain is `unread`, `gone`, `cut`, `remake`, `older-build` or
`unknown`. The warning of a spent arc fires where less than an eighth of the arc is left: fewer than
2^28 serials past W inside 2^31 from F, which `left` counts. It fires once as a row passes that
line, from more room or from another F, and once at each start for each zone whose row lies past it.
The read back after a write that fails holds each row read to the row before it the same way, so a
write that commits and then fails warns too. A row with the mark of a spent history gets the line of
the bound instead. Each warning on each change of a zone past the line would fill the log of a busy
zone, which is why it fires once (task 19).

**The health report.** It names each zone that the witness stops, with its reason and its way out.
It names a zone with a lost journal the same way. It names a lost history. It reads these from the
stops of the zones that serve, so a lost history shows as the stop `witness-history-lost` of each
zone with no row, and the mark of the loss, which stays for good, adds no entry once each zone has
its row again (task 19).

**Metrics.** `manual/observability.md` lists them.

| Metric                             | Type      | Labels   | Counts                                             |
| ---------------------------------- | --------- | -------- | -------------------------------------------------- |
| `dns_zone_serial_moves_total`      | counter   | `reason` | Each move of a serial past the witness             |
| `dns_zone_witness_stops`           | gauge     | `reason` | The zones that the witness stops now               |
| `dns_zone_witness_failures_total`  | counter   | none     | Each write of the witness that failed              |
| `dns_zone_witness_sync_seconds`    | histogram | none     | The time of each write and sync of the witness     |
| `dns_zone_witness_rows`            | gauge     | none     | The rows of the store                              |

The store records the last three, below every writer: a failure is each batch of a writer or of an
audited command that does not commit or fails after its commit, a refusal of the table of
transitions included. The time runs from the start of the transaction to the end of its commit, in
buckets from 0.5 milliseconds to 5 seconds that the binary sets where it installs the exporter. The
rows follow each commit and each read. `config` records the first two: a move counts with its line,
and each publish of a new view of the zones sets all five reasons of a stop, 0 included, from the
first word of the published reason of each stopped zone, or the word after "The serial witness stops
it too:". It reads the published reason, and not the stops that the witness holds, because a stop of
a writer (a read back that failed, a row out of reach, a move that failed) goes in the stops of the
zone by its id with a reason of `witness:`, and the published reason holds every one. The same
publish sets the rows from the copy of the serials of the rows that the witness keeps, so the gauge
reaches a recorder that the publish of a start or a reload installs after the start read the witness
(task 19).

**API.** `GET /api/zones/{id}` gains `served_serial` and `first_serial`, from the row of its apex,
and the state `stopped` with its reason. `manual/api.md` is generated again. No route is new. Both
fields are absent where the apex has no row, or where the process holds no witness, and present for
a fenced row and a row past the bound too. The list of `GET /api/zones` carries neither. The route
takes no lock of the witness, which a writer holds through one write and its sync: it reads a copy
of the first and the last serial of each row, which the witness stores again whole at each change
of its rows, once for a batch, and at each read back after a failed write, a `SerialMove` included.
The two fields are that last published copy. A write in flight can leave them behind the row on
the disk for a moment, between its commit and the store of the copy. The copy can also be of a
moment after the view of the zones, and `served_serial` can be ahead of `serial`: a row is written
before its zone serves (task 19).

**Command line.** `manual/cli.md` lists five commands, each with the server stopped, under the lock
of the state root:

- `tadoru zone witness list` prints each row: the apex, the first and the last serial, whether it
  has a digest, its state, the id and the time. It also prints `max_expire`, and the end of the
  whole-zone time of each apex that has a quarantine row (ADR-195).
- `tadoru zone witness accept` writes a row for each zone of the running revision that the witness
  stops with `witness-fenced` or `witness-history-lost`, from its serial and its digest now. It
  lifts those stops (ADR-312). A zone with a served row is left to the start. A zone that it cannot
  write is left out with its reason and its way out. The rest land in one audited command, and the
  command exits 1.
  It keeps the first serial of a row that exists. It refuses a zone whose serial is behind its row
  or outside the bound, and names `raise`. It refuses a zone whose serial equals its row with
  another digest or another digest version. That refusal names `raise` to a serial ahead, or
  `reset`. On a zone that is frozen or `freeze-uncertain`, it writes H as the serial. It keeps the
  bound from H of "The thaw", and a refusal there names the thaw first.
- `tadoru zone witness raise <apex> <serial>` writes the row of one apex, with no digest. For an
  apex with no row, the serial is its first and its last serial. For an apex with a row, the first
  serial stays. The serial must be ahead of the row, with one more serial still inside the bound.
  From F at 0, the highest serial that it takes is 2^31 - 2. On a zone that is frozen or
  `freeze-uncertain`, the serial stays less than 2^31 - 1 ahead of the head of its journal. A
  refusal there names the thaw first. It refuses any other serial.
- `tadoru zone witness reset <apex>` starts the history of one apex again on purpose: the first
  serial becomes the serial of the row. With no zone at the apex, it deletes the row. The command
  prints what a secondary of the apex then needs: a fresh transfer, or a wait past its expire time.
- Each of `accept`, `raise` and `reset` writes its audit row first and settles it last, with a
  random id, the lineage and the fingerprint, as "The audit of a command" says.
- Each of `accept`, `raise` and `reset` writes the quarantine row of each apex that it changes, and
  prints the end of its whole-zone time (ADR-195). `accept` and `raise` take
  `--max-expire <seconds>` after a lost witness, as "The largest EXPIRE and the whole-zone time"
  says.
- `tadoru zone journal settle-freeze <zone-id>` states the freeze state of a zone that the start
  stops with `freeze-uncertain`, as "The statement of a freeze state" says.

**The configuration root.** A hand edit that keeps the serial gets the moved serial back in its own
`records.zone`, with the warning above.

**Manual pages.**

| Page                         | Gains                                                                          |
| ---------------------------- | ------------------------------------------------------------------------------ |
| `manual/zones.md`            | A section "The serial": the two rules and the bound. What moves a serial, and what a hand edit gets back. A hand edit that waits for the quiet checkpoint after a crash. In the section on the freeze: a freeze that a lost journal can drop, and the statement that restores it |
| `manual/troubleshooting.md`  | Each stop of the witness, a lost witness, and each way out. For `freeze-uncertain`: how to tell whether the zone was frozen, the two statements, and that the server cannot check them |
| `manual/backup.md`           | The copy in the archive, the merge, the fence on a new machine, and the two losses that the witness cannot see. A restore keeps the later whole-zone time of each apex |
| `manual/observability.md`    | The five metrics                                                               |
| `manual/cli.md`              | The four commands of `tadoru zone witness`, and `tadoru zone journal settle-freeze` with its two flags and its refusals. The flag `--max-expire` of `accept` and `raise`: its default, the refusal of a `raise` of an apex that no zone holds, and that the server cannot check it. The end of the whole-zone time that the commands print |
| `manual/api.md`              | Generated again                                                                |

### What later features rely on

- **AXFR (`02-axfr.md`).** It sends a published zone, which the witness covers, so it checks no
  serial of its own. A zone that the witness stops answers a transfer with SERVFAIL. It holds the
  transfer half of the test of Decision 12.
- **IXFR (`03-ixfr.md`).** A journal never holds a serial that went back while the zone served, so
  an incremental answer never names two contents with one serial. A `SerialMove` writes change
  transactions, and only its last step serves. A middle step can equal a served serial ("How a
  serial moves"). `03-ixfr.md` decided on 2026-10-28
  that every `SerialMove` empties the list of differences of its zone (ADR-195). So no incremental
  answer starts from a middle step or crosses one. After a new history, IXFR waits for the
  deadline of the quarantine row.
- **Secondary zone kinds (`09-secondary-zone-types.md`).** That file decides the witness of a zone
  whose serial comes from a primary.
- **DNSSEC signing (phase 13).** It extends the digest to the records that it generates, and moves
  the serial before they change.
- **Clustering (phase 14).** It carries the chosen apex, serial and digest in the replicated
  command, or makes the witness shared.

## RFC conformance and deviations

- **RFC 1982** keeps its status, `partial`. This feature uses `is_ahead` and adds no comparison.
- **The bound.** RFC 1982 section 3.2 leaves the order of serials 2^31 apart undefined, and the
  order is not transitive over a longer history. This server keeps the history of each apex shorter
  than half the space, and stops a zone at the bound. No RFC asks for the stop. It is the one way to
  keep the two rules with 32-bit serials.
- **RFC 1035 section 3.3.13 and RFC 1034 section 4.3.5.** The serial of each zone of the operator
  now moves ahead at each change that the server serves, a hand edit included. Phase 09 kept the
  serial of a hand edit as written. That was a gap, and this feature closes it.
- **RFC 2136 section 3.6.** An update that names a serial not ahead of the row gets the next serial
  in its place. The RFC lets a server choose the serial.
- **A choice where no RFC speaks.** A lost witness, a restore onto a new machine, and an uncertain
  freeze stop the zones that they touch until a person acts. For an uncertain freeze, that act is a
  statement that the server cannot check, and the ledger records who made it. No RFC asks for that.
  It is the strict reading of Decision 12, and the rule of a lost journal (ADR-079).

## Decisions

The maintainer decided five questions on 2026-10-27:

- The bound is half the serial space, from the first serial that each apex served. A move that
  reaches it is refused, and the zone stops with a clear error. ADR-194 amends the exit criterion
  and ADR-095 Decision 12 to state the bound.
- A lost witness leaves a durable mark of a lost history. `accept` lifts each current zone at its
  serial and its digest. A zone with no row stays stopped until a `raise` names it.
- A restore onto a machine with no witness of its own keeps each restored zone stopped until
  `accept` or `raise`.
- Where the freeze state of a zone is not certain, the zone stops. Neither a `SerialMove` nor a cut
  or a remake passes that stop. The typed freeze witness stays parked.
- The way out of that stop is a statement of the operator, with the server stopped: the zone is not
  frozen, or it is frozen at a given serial. The ledger records it, and the zone serves again at the
  next start.

On 2026-10-28 the maintainer decided the other questions. Each decision is the design that this file
describes:

- **Where the witness lives.** `STATE_ROOT/serials.sqlite`, a store of its own in `state`. It is not
  a text file written by rename, and not a table of `control.sqlite`, which a restore replaces.
- **Whose the witness is.** The node's, and not replicated now. Phase 14 carries the chosen apex,
  serial and digest in the replicated command of each change, or shares the witness.
- **When the witness moves.** Before each publish of a new content, so that every serial that a
  client saw is covered. It is not moved at each transfer alone.
- **The digest.** BLAKE3 over the sorted wire forms of the snapshot that a transfer sends, with the
  case kept, the ANAME records in, and a version per row. It is not a sum of hashes per record, and
  not the ZONEMD scheme of RFC 8976.
- **A hand edit that changes the records and keeps the serial.** The generation moves the serial in
  the text that it stages, and the projection writes it back, with a warning. The edit is not
  refused.
- **Where a move is written.** In the staged text for a generation, and as up to three journal
  transactions of one `SerialMove` where no generation runs. It is not always one of the two.
- **The order of the writes.** The row first, then the source, then the publish.
- **The rows of a deleted apex.** Kept, up to 100,000 rows, with a warning at 80,000, a refused new
  apex past the limit, and `reset` to drop a row on purpose. They are not kept with no limit, and
  not pruned by the expire time.

## Tasks

Each task is one commit of about 400 changed lines, tests included, in this order. Task 0 lands
ADR-191 and ADR-194 in the log, and every later task waits for it, because each one builds a part of
ADR-194. Tasks 1 to 3 add pure types of `zone` and change no durable format and nothing that an
operator sees. Each task from 4 on changes a durable format, a recovery path or what an operator
sees. Its line says so with "(ADR-194)".

- [x] 0. Documents. ADR-191 and ADR-194 in the log. The row of `serials.sqlite`, with the line of
      "What the guarantee covers", in `docs/00-project/05-storage-layout.md`. Case B of
      `09-authoritative-zones/08-zone-defaults.md` points here.
- [x] 1. `zone`: `ContentDigest`, `Zone::digest` and `Zone::transferable`, version 1.
      - The transferable part with the case kept, the ANAME part, the sort and the lengths.
      - Tests: a zone built in two orders gives one digest. A change of one record, of one lifetime,
        of the case of one name, and of the serial each gives another digest. A record turned off
        and a time of aging leave the digest alone. The ANAME part changes with an ANAME target and
        leaves the transferable part alone. Each test has its control.
      - A benchmark of zones of 1,000, 10,000 and 100,000 records, recorded in
        `docs/99-reference/benchmarks.md` with the commit hash.
- [x] 2. `zone`: `Witnessed`, `RowState`, `Judgment`, `MoveReason`, `WitnessStop` and
      `Witnessed::judge`.
      - Every row of the table, with the bound, the digest version and the fall back to W plus 1.
      - Tests: each row, with serials written by hand. A move whose next serial reaches the bound
        gives `Stop(Bound)`, and a clock that jumps past the bound gives W plus 1. A distance of
        exactly 2^31 gives `Undefined`, from both sides.
      - A property test over every pair of serials of a seeded sample: a `MovePast` leads to a
        serial ahead of the row and inside the bound.
- [x] 3. `zone`: `Witnessed::plan` and `MovePlan`, the steps of a journal move.
      - Up to three steps, each ahead of the one before, the last at the target.
      - A property test over seeded pairs of C and N, with the cases where one step cannot work:
        every step is ahead of the one before it, and the last one is N. Its control is a plan of
        one step, which the property must refuse for those cases.
      - Task 8a replaced the rule, as "How a serial moves" says (W8-001): `MovePlan::new(c, to)`
        keeps each step before the last behind N, and no longer keeps it off the arc.
- [x] 4. `state`: the store `SerialWitness` (ADR-194).
      - The tables `witness` and `store` with the lineage, the first migration, `read_all`, and
        `record` for a batch in one transaction.
      - The kinds `serve`, `import` and `reset` of the table of transitions, the bound, the limit of
        100,000 rows, and the `cfg(test)` seam of a failed write.
      - Tests: a batch is written whole or not at all. A reopened file gives the same rows and the
        same lineage. A row that goes back is refused, and so is a write that moves F, with its
        control. A `serve` at an equal W with another digest version is refused. Each way in past
        the limit is refused.
      - A stored row whose W lies at or past the bound from its F reads apart from the good rows,
        with its wire apex, F and W. It never reads as an absent row. Test: a file with two such
        rows and a good one, reopened. Task 7 stops the zone of each such apex with
        `witness-bound`.
- [x] 5. `state`: the audit of a command (ADR-194).
      - The kinds `accept` and `raise`, with the bound from H on a zone that is frozen or
        `freeze-uncertain`.
      - The table `applied` with the id, the lineage, the fingerprint, the settle and its time, its
        prune, its bound and its reserve of 1,000 places.
      - The mark `witness_since` and the audit rows of the commands in `control.sqlite`, with their
        migrations.
      - Tests: the prune keeps an open entry and one settled 29 days ago, and deletes one settled 31
        days ago. A full table still takes an `accept`, by the delete of the oldest settled entry.
        Two commands never share an id. An `accept` and a `raise` past H are refused.
- [x] 5a. `state`: migration 3, the column `max_expire` and the table `quarantine` (ADR-195,
      ADR-177).
      - A `serve` carries the EXPIRE of the SOA that it serves, and raises `max_expire`. `accept`,
        `raise` and `reset` write the quarantine row of each apex in the transaction of their
        witness rows. A `reset` with no zone keeps it. Each table has its own limit of 100,000
        (ADR-177). The prune of passed rows runs beside the prune of `applied`, at the start in
        `config` too.
      - Tests: a `serve` never lowers `max_expire`. A row's `until` never moves back. A `reset` of
        an apex with no zone deletes the witness row, keeps the quarantine row, and frees its place
        of the witness. A full quarantine refuses a new quarantine row. A row past its `until` is
        pruned, and one before it stays. A deadline with no `max_expire` and no stated value uses
        2^32 - 1 seconds. `accept` and `raise` keep `max_expire`, and a row with none needs a
        stated value. Each has its control.
      - What it built, beyond the line. `WitnessWrite::Accept` and `Raise` carry `stated_expire`.
        `SerialWitness::intent_of` takes the time of the command, so the read of the intent prunes
        and writes the quarantine rows as step 2 does, in a transaction that it rolls back. The
        fingerprint of the intent stays at version 1, and does not cover the quarantine row: task
        13 makes it version 2. A migration that fails on the schema that it meets, such as a table
        that is gone, is damage at a start, as a missing column is (R5AA-004).
      - The row of `serials.sqlite` in `docs/00-project/05-storage-layout.md` names the column and
        the table.
- [x] 6. `state`: the merge of a copy (ADR-194).
      - The rules of the rows: a new apex, one F, an equal W with another digest, two F, a fence
        first, and a store with `history_lost`. The reading of the table of transitions wins for a
        lost history: a row that the import adds or changes comes in `Fenced`, and an unchanged row
        stays (RSA-005). This task settles the wording of ADR-194 Decision 13 with it.
      - Two F where the W of the archive lies at or past the bound from the local F (RSA-006): the
        store holds no row past the bound, so the merged row keeps the local F and the local W and
        comes in `Fenced`. The zone shows `witness-fenced`, and `accept`, `raise` or `reset` lifts
        it. The preview names the zone and the W of the archive, which a `raise` or a `reset` must
        pass. The maintainer chose this on 2026-10-28.
      - The union of `applied` by id, a conflict of fingerprints, the terminal settle of an entry
        with no audit row, and the preflight and the prune in one transaction.
      - What task 5 left for this task. Before it replaces `control.sqlite`, the restore runs
        `state::settle_witness_commands` on the local stores. After, the local entries whose audit
        rows went with the old ledger are open entries with no audit row, which that settle makes
        `unknown`. The restored ledger can hold an audit row at `received` of its own. The design
        settles it `unknown` with a log line, by its own rule and not by `settle_of`, before the
        merge. The ledger keeps one row at `received` at a time, so that settle comes before any new
        command. The merge writes rows through `WitnessWrite::Import` alone, and holds `applied` to
        `MAX_RESTORED_APPLIED`, 99,000.
      - Tests: the merge raises a row and never lowers one, the 2^31 case included. A `Fenced` row
        merged with a newer `Served` row stays `Fenced`. Two F give `Fenced`. An apex with no local
        row in a store with `history_lost` comes in `Fenced`, from a `Served` row. An id with two
        fingerprints fails the merge before any change. A local entry with no audit row settles
        `unknown`. A union past 99,000 fails before the transaction commits.
- [x] 6a. `state`: the merge of the quarantine rows and of `max_expire` (ADR-195). It follows task
      6, and changes no rule of task 6 for the witness rows.
      - Where the merge keeps the local row, because its W is ahead or equal, the larger
        `max_expire` of the archive still comes in (R5AA-007). Task 5a left the merge keeping the
        local row whole, so a larger EXPIRE of the archive is lost there. The union holds the
        quarantine to its own limit (ADR-177), and a row whose deadline passed counts against it
        nowhere.
      - What it built, beyond the line. A larger `max_expire` alone is no change of what a row
        says, so it fences no row, in a store with `history_lost` or from a copy of another lineage
        too. The union runs right after the count of the witness rows. It deletes the passed local
        rows first, as the prune does, and leaves out each passed row of the copy. A union past
        100,000 rows fails before any change with `StoreError::QuarantineUnionFull`, which gives the
        count, the limit and the earliest deadline of the union, when a place frees. For an apex on
        both sides, the row keeps the id of the command whose `until` stays, the local one where
        the two are equal, and a command that does not move `until` keeps the id too (R6A-002). The
        union takes the rows of a copy of another lineage or with a lost history as well, because a
        later deadline only sends the whole zone longer. The merge writes no quarantine row of its
        own, and none for an apex whose row would not change.
      - A copy row whose `until` lies past the time of the merge plus 2^32 - 1 seconds fails the
        merge before any change with `StoreError::QuarantineCopyPastBound`, as damage of the copy
        (R6A-001). No write makes one, and it would hold a place that no command frees. The bound
        is not the time plus the `max_expire` of the row, because a reset of a row with no EXPIRE
        counts 2^32 - 1 seconds and a later `accept` that states one raises `max_expire` alone,
        and a union does the same. A test builds such a row with the commands and merges it.
      - The union of the quarantine rows by apex, the later `until` and the larger `max_expire`, in
        the transaction of the merge. A witness row keeps the larger `max_expire` of the two.
      - Tests: each with its control, and an apex with a quarantine row and no witness row on one
        side.
- [x] 7. `config` and `tadoru`: the first start, a reconcile, a lost witness, and the settle at a
      start (ADR-194). The call of the binary at the start landed under decision 91, after tasks
      11g, 12h and the parts of 13, 15, 17 and 18 that no route reaches. The maintainer chose 13
      and 17 on 2026-10-29, and 15 with D5 of task 12: once the binary opens the witness,
      `freeze-uncertain` stops zones, and only `settle-freeze` lifts it. 11g2 came with the plan
      pass of task 13 (W13P-001): without its mark, a restart serves a zone that a writer stopped
      at the end of its history. The tests after the call are in their own lines: 13h, 16c, 17e2,
      17f, 18b and 14 came in the commits after it. Decision 91 of 2026-11-02 (BP-001, BP-002): the
      commit of the call
      also adds the commands of tasks 13 and 15, the copy of task 17d and the restore of tasks 17e1
      and 18b, with each manual page and troubleshooting row that they change. Each of those tasks
      lands its part that no route reaches before the call. Two tests of the built binary in that
      commit fail when the call at the start goes: a fresh state root whose `raise` is refused until
      one start, and a zone backed up at 100 that serves 105 and answers past 105 after a restore.
      A test of `manual/backup.md` refuses its old sentence that the restore goes on over a frozen
      journal that no thaw takes.
      - What the call built (`tadoru`). `main.rs` calls `open_witness` after `ConfigManager::open`
        and before the first boot and the recovery, logs `opened the serial witness`, and names the
        step `witness` before `recovered` (`tests/start_order.rs`, `tests/skipped_name_start.rs`).
        `tests/witness_start.rs` holds the two tests of decision 91 and the lost witness: a fresh
        state root refuses `raise` until one start; a zone backed up at 100 that serves 105 after a
        hand edit answers a serial past 105 after a restore, with the control of no change since
        the backup at 100; a deleted file gives SERVFAIL and the line of a lost witness, with the
        control of two restarts that keep the serial, the rows and the revision. With the call
        removed, all three fail. With the call alone, before the commands and the restore, no
        other test of `tadoru` changed.
      - The durable order of the first start, with a new lineage, and the reconcile of a file with
        no mark.
      - An open of the store that reports `WitnessOpened::New` while the mark `witness_since`
        stands is a lost witness, and so is a file that does not read. Each row past the bound
        stops its zone with `witness-bound`.
      - A lost or damaged file: `serials.sqlite.damaged`, a new file with `history_lost`, and the
        stop of each apex with no row.
      - The settle of each audit row left at `received`, by `applied` and the lineage, before any
        other write: `state::settle_witness_commands`, with a log line for each settle that it
        gives. It also settles `unknown` each open entry of `applied` with no audit row, as with a
        fresh `control.sqlite`, so no orphan entry holds `accept`, `raise` or `reset` for good.
      - Tests with a fault at each step of the first start: the next start reconciles and never
        lowers a row. A deleted file stops every zone. A crash after step 1 of an `accept`, then a
        loss of the file, settles `unknown` with its log line. Its control, with the same file,
        settles `failed`.
- [x] 8. `config`: the serve gate and `Payload::SerialMove` (ADR-194). The plan pass of Codex
      (W8-001 to W8-010) split it into 8a to 8d, about 400 lines each, and the review of the code
      (R-W8-001 to R-W8-006, R-W8A-001 to R-W8A-011) split the writer into 8c and 8d.
      - Two tests of task 7 hold what the serve gate does not do yet, and this task turns them
        (RW7-001): in `config/src/command/witness/tests.rs`, the test of a fault at each step of
        the first start asserts that a kept row of `lab.test` stays while the zone serves serial 0
        with other records, and that a marked store gives `other.test` no row. The serve gate moves
        the first zone past its row and writes the row of the second. Tasks 8b and 8d turn them.
- [x] 8a. `zone`, `core`, `state` and `config`: the plan of a move, the origin `witness`, and the
      append of a group.
      - `MovePlan::new`, as "How a serial moves" says (W8-001), with a test of each prefix whose
        judgment against the row before the move is written by hand (ADR-198).
      - `ChangeOrigin::Witness { zone }`, label `witness`: the ledger records it with no revision,
        the prune of the ledger deletes a finished row of it by its origin (ADR-157), through
        migration 18 of `control.sqlite` (R-W8-006), the audit list shows it (W8-008), and a
        journal command refuses it.
      - The append of a group of change transactions: every sequence reserved and every frame
        encoded before anything is written, then one write and one sync (W8-005). Tests: a group
        cut at each byte reads back as its whole frames and a torn tail. A finished `witness` row
        is in the audit before its cutoff, and the prune deletes it after.
      - What it built, beyond the line. Migration 18 of `control.sqlite` makes the two partial
        indexes of the prune again with `witness` beside `dynamic-update`, `acme` and `aging`, and
        each query of the prune names it, so a finished move goes 7 days after it finishes, as an
        update does. `Journal::encode` checks and encodes a group, `Journal::append_encoded`
        writes it, and `Journal::append` is the two for one frame.
- [x] 8b. `config`: the serve gate at the start, and the waits.
      - The judgment of each zone after the replay: `Ahead` rows in one batch before the publish,
        and a failed write refuses the start. `MovePast` gives a wait, `Move` or `Frozen`. A
        candidate past the bound stops. A zone that another stop holds is not judged (W8-006).
      - A generation keeps each wait, and its zone stays stopped. The wait takes its candidate from
        the snapshot of the generation, and the move judges the zone again (R-W8A-009). A freeze
        refuses a waiting zone in both phases of its check, and the prune of a journal in both
        checks of its plans (W8-004).
      - Tests, each with its control: nothing changed writes no row, a failed batch refuses the
        start, a frozen zone behind its row queues no move, another stop holds the judgment, a
        marked store gives `other.test` its row (RW7-001), a freeze refuses a waiting zone, and the
        prune of a journal leaves a waiting zone held (R-W8A-010).
      - What it built, beyond the line. The gate judges inside `replay_and_publish`, before the
        stops take the records of the zones and before the checks across the files, so its stops
        count in those checks. It writes the rows of `Ahead` after the checks and the seed, before
        the publish. A zone with no row while the seed is owed is the seed's. The waits live with
        the witness that the manager holds, each with the zones that the replay or the generation
        built and the revision. `keep_stops` keeps each wait through a generation and takes its
        candidate from that generation. A zone that a generation deletes loses its wait. Until
        task 9, a generation of the reconcile of the start can publish a zone of a marked store
        unjudged before the replay. The test of the first fault turns its second half here, and
        its first half holds `lab.test` stopped by its wait, until task 8d moves it.
- [x] 8c. `config`: `Payload::SerialMove`, its checks, its lift and its wake.
      - Under one hold of the lock: the owed result first, the stop checks before and after the
        repair of a missing journal, so no stopped zone gets a journal made again (R-W8A-002), the
        candidate rebuilt where the head or the revision moved, then the checks again (Q8), and the
        judgment again. `Same` and `Ahead` lift the wait. `Stop(Bound)` takes the stop of the gate
        with its way out (R-W8A-006). A row of a change of records that a start leaves for a later
        start stops the zone with a reason that names it and its way out (R-W8A-004).
      - The kinds of a wait: `Move`, `Frozen`, `Owed`, `Off`, `Refused` and `Failed`. A generation
        that turns a waiting zone off makes it `Off`, which the queue skips, and one that turns it
        on makes it `Move` (R-W8-005). A thaw that lands turns `Frozen` into `Move` (R-W8A-007). A
        generation turns `Refused` into `Move` (R-W8-004). The settle of an owed result wakes the
        wait that names its command, and the move judges again (R-W8-003). The queue runs at the
        end of the start and at each tick of the checkpoints, never inside the lock (Q6).
      - Tests: a zone at its row lifts its wait with no frame. A waiting zone turned off takes no
        work of the queue, and turned on it moves. A thaw of a frozen waiting zone moves it at the
        next run. A stopped zone with no journal gets none made again. A row held for a later start
        stops the zone and names the way out.
      - What it built, beyond the line. `ConfigManager::submit_serial_move` moves one zone, and
        `ConfigManager::run_serial_moves` runs each wait of the kind `Move`. Their calls in the
        binary, at the end of the start and at each tick of the checkpoints, landed with task 12b. The wait keeps the candidate that the replay built, with
        its head and its revision. A generation takes the candidate of its own snapshot and clears
        the head, so a move of a zone with a journal reads the zone again (`zone_as_read`). A move
        that cannot be made, because the zone does not read or another check stops it, turns its
        wait into a stop that lasts until the process ends, so no later publish serves the zone
        unjudged. The repair of a missing journal skips only the stop of the wait itself. The
        thaw wakes its move in `finish_thaw`, once its frame is in the journal. Task 10e replaced
        that wake: the thaw moves past the row in its own frame, and its generation ends the
        wait. A row that a start left for a start, a command that it could not tell and a row
        that does not read never settle in the process, so the move stops the zone with the
        reason of `owed_barrier`. A wake after a generation queues the move, which then meets
        the head that the generation left unsettled for the zone that owed a result, as every
        writer of its journal does, and stops the zone until a start (ADR-095 Decision 6).
- [x] 8d. `config`: the write of a move.
      - The plan, the row of the ledger, the first journal of a zone that has none, the encode of
        the group, its append, the row of the witness, the publish and the finish of the ledger, in
        that order (ADR-198). The room counts the change from C to N (R-W8-002). The held zones of
        the checks replay (R-W8A-003). A refusal before any write of the source makes the wait
        `Refused`, and an unclear write `Failed`, which waits for a restart (Q4, R-W8-004).
      - Tests: `lab.test` moves past its row (RW7-001). A static zone gets its first journal. A
        plan of three steps serves N alone, and the next start judges `Same`. A failed write of the
        row stops the zone. A move whose serial grows by nine digits is held to the room of that
        change. No room, then a generation that makes room, then the next run moves with no
        restart. A held zone counts in the checks. A generation while a zone waits, then its move,
        which reads the zone again (R-W8A-010).
      - What it built, beyond the line. The write is `serial_move/write.rs`. A move takes an id of
        `witness:` and 128 random bits. `Zone::serial_steps` gives the change of each step, and
        `OpenJournal::encode_steps` and `append_steps` write the group. The room takes a change
        that removes the SOA at C and adds it at N. `Refused`, which a generation turns back into
        `Move`, comes from the checks across the zones, the room, the replay of the candidate and
        the read of the held zones. `Failed` comes from the row of the ledger and the first
        journal. A failed row of the witness after the append stops the zone until the process
        ends, with its head unsettled at the append, and the next start writes the row of the zone
        that its journal holds before it serves.
- [x] 8e. `config`: the crashes and the interactions of a move.
      - Tests: each crash point of a move, and a cut at every byte of its group, for two steps
        with C = 2^31 + 1000 and for three steps: each restart reaches a zone that serves with no
        reset of the witness, at one extra serial at most (ADR-198). An owed result holds the move
        until it settles, also with a generation between, and the settle then moves the zone with
        no unjudged answer (R-W8-003). A stop of every zone holds it. A cut and a remake before the
        start each lead to one move.
      - What it built, beyond the line. A test stops a move after the row of the ledger, after the
        append, after the row of the witness and after the publish. The test of the cut reads the
        journal at every octet of the group, and each reads as its whole frames and a short tail,
        so the start meets one state for each count of whole frames, with a tail or none. It
        restarts once for each state. With a crash, the three steps end at N, or at N - 1 where two
        frames are whole, which serves as it is: ahead of the row before the move, and no serial
        past N. The owed result of the test is a refused append that the ledger did not take, the
        kind that a try of this process settles. The cut and the remake come after a damaged tail
        that stops the zone, because a journal command takes a zone with an anchor only where the
        start stops it for its journal.
- [x] 9. `config`: the generation path (ADR-194). The plan pass of Codex (W9-001 to W9-009) and
      the decisions of 2026-10-30 split it into 9.0 to 9h. The plan is a generation that judges
      each zone that it brings to serving with new content, inside its checks, writes the rows
      after its stage and before its flip, and moves a serial that must move in its staged text.
      - Each zone whose content changed is judged in the staging. A move goes in the staged text
        through `serial_moved`, the rows are written before the flip in one batch, and the record of
        the replaced text goes with the generation.
      - A hand edit that cannot be moved, or that passes the bound, is refused with the serial to
        write. A generation over a kept frozen journal checks the bound from H. The start finishes
        the projection of a moved generation.
- [x] 9.0. `config`: the tests of the start gate write their edits with no witness held, as a
      command of the command line with the server stopped, so they keep testing the gate once a
      generation of a process that holds the witness judges its zones.
- [x] 9a. `config`: a generation judges each zone that it brings to serving, and writes the rows
      after its stage and before its flip.
      - The zones it judges: an operator's zone, turned on, that no stop, wait or owed seed holds,
        whose records or apex changed, or that the live snapshot does not serve at its id and
        apex. `Same` serves, `Ahead` puts its row in the batch, `MovePast` waits for a
        `SerialMove`, and a candidate past the bound refuses a change of the files and stops the
        zone of a rollback or a restore.
      - A write of the rows that fails can be on the disk all the same (W9-004): the rows read back
        from the store, and where that read fails, each zone of the batch stops.
      - What it built. `ConfigManager::judge_generation` (`witness/generation.rs`) runs inside
        `judge`, after the replay of the check and before the room, for a dry run and a save
        alike, and puts each wait and each stop into the snapshot that the check judges. A save
        writes the rows with `write_generation_rows` after `control.stage` and before the flip,
        and holds the waits and the stops with `hold_generation_gate` once it flips, before
        `keep_stops` publishes them. Each payload has a class, matched in full: a change of the
        files is refused at the bound, with a serial to write inside it where one is left, and else
        the reset; a rollback and a restore stop the zone until the process ends instead. Two zones
        of one change at one apex refuse it. A zone that the gate stops for a fenced row or a lost
        history never comes here: the stops of the witness hold it first. Tests: a new apex takes
        its row, a change of another file judges no zone, a zone made again at an apex that served
        40 serves 41 after its move, and an edit at the bound is refused with a serial to write.
      - The review of the code (R-W9-001 to R-W9-004, R-W9A-001 to R-W9A-010) and its short check
        (R-W92-001 to R-W92-004) changed it. A zone keeps its row unjudged only where its files are
        unchanged and the live snapshot served it at the same serial with the same digest, so a
        zone that served from a head of its journal and now serves at its files is judged
        (`keeps_its_row`, R-W9A-001, R-W92-001). A zone whose files a change of the files, a thaw
        or a checkpoint does not name is a bystander of it: nothing of it is refused and no text of
        it is written, so it waits for its move or stops, as at a start (R-W9A-005). Task 9b holds
        both.
- [x] 9b. `config`: tests of the order and the failures of the rows of a generation.
      - A hook right before the rename of the pointer reads the new row and the old pointer
        (W9-006). A failed write, before and after its commit, refuses the generation. A crash
        after the stage, before or after the rows, ends with one move.
      - What it built. `SerialWitness::fail_next_write_after_commit` is a seam of `state`, built as
        `fail_next_write` is: the next write commits and then gives an error. A test hook of
        `Generations::activate` runs right before the rename of `generations/current`. A crash
        after the rows where the start cannot finish the staged generation, because its directory
        lost a file, serves the old zone held by its wait, and its move serves one serial past the
        row.
      - The review added the tests of what 9a keeps unjudged and of its bystanders: the table of
        `keeps_its_row` (R-W9A-001), a zone that live serves with other records at the serial of
        its unchanged files, which waits for its move (R-W92-001), a candidate at the bound beside
        an edit of another file stops its zone while the edit lands (R-W9A-005), and a rollback
        past the bound lands with its zone stopped (R-W9A-007).
- [x] 9c. `config`: a generation moves a serial in its staged text, and records the text that the
      move replaced.
      - Only a zone that the replay of the generation serves at its files moves in its text
        (W9-002). The row of the command stores what it changed once, the moved bytes included
        (W9-001). The warning of phase 09 for a serial that stays goes for a zone that the witness
        judged.
      - Tests: a hand edit that keeps the serial moves it, and the configuration root holds the
        moved serial. A zone made again under another id counts past its old row.
      - What it built. The gate moves the text of a zone that `GenerationReplay::at_files` names,
        for a change of the files, a rollback and a restore, through `thaw::serial_moved`, and
        rebuilds the zone from the moved text. Task 9d says what a text that cannot take the serial
        does. A zone whose journal holds no frame past the base that the generation marks serves
        its files, which hold every transaction of it, so its hand edit moves in its text with no
        frame, as the maintainer chose on 2026-10-30 (R-W9A-002). A zone whose journal adds
        changes past its base serves its journal, and waits for a `SerialMove` (task 9e).
        `MoveRecord` and `ConfigGeneration::moves` hold each move, and
        `docs/03-config-store-and-api/03-generations.md` lists the field. An older build ignores
        it, so after a downgrade its start can read such an edit as a new one (W9-008). The row of
        the command takes what the set changes once, after the checks: `changes_for` reads it
        before the checks, with no write, and `store_changes` writes the set as the gate left it,
        the moved files named beside the payload, or the asked set where `judge` refuses it
        (W9-001). A crash during the checks leaves the row with none. The line `moved the serial
        of a zone past the serial it served` comes right before the flip, and the warning of phase
        09 for a serial that stays comes only for a zone that the gate did not judge and that holds
        no wait of the witness (R-W9A-006). Tests of the review: a zone after a freeze and its thaw,
        whose journal holds nothing past its base, moves its hand edit in its text with no frame,
        and a hand edit of a zone with a wait for a restart gets no warning.
- [x] 9d. `config`: a generation that cannot move a serial. A change of the files is refused with
      the serial to write, a rollback writes the export or stops the zone, and a thaw or a
      checkpoint that would need a move is refused until task 10. Task 10 moves a thaw in its one
      frame, and keeps the refusal of a checkpoint for good.
      - What it built. A text that cannot take the serial in place, or that passes the bound of a
        file with it, refuses a change of the files, and the refusal names the `records.zone` and
        the serial to write. A rollback and a restore write the export of the zone at the moved
        serial through `rollback::moved_text`, with a warning, and where that fails too, the zone
        stops until the process ends with a reason that names the serial. A thaw or a checkpoint
        whose zone would need a move is refused, and names a serial past the row to write before
        the thaw. Tests: an edit split by `$INCLUDE` is refused, the first adoption of a root whose
        apex served past its text writes the export at the moved serial, and a thaw behind the row
        is refused, each with its control.
      - The review changed it. A move counts the set as it leaves it, with the size of the text
        that it replaced taken off and its own added, so a move that shrinks a text leaves room for
        a later one (R-W92-003). A set past its bound refuses an edit or stops the zone of a
        rollback, as a file past its own bound does (R-W9-002). Each refusal names its way out: a
        text that cannot take the serial names the serial to write, a file or a set past its bound
        says to make it smaller first, and the refusal of a thaw names
        `tadoru zone thaw --serial-bump` and no restart (R-W9A-003). A bystander keeps its text and
        waits for its move (R-W9A-005). Tests: an edit past the bound of the set and of a file is
        refused with its way out, a rollback past the bound of the set lands with its zone stopped,
        a move that shrinks its text and one that grows another land together at the exact bound
        of the set, and a zone split by `$INCLUDE` beside an edit of another file at a start waits
        while the edit lands. A test lowers the two bounds (`LOWERED`).
- [x] 9e. `config`: the waits of a generation. A zone that the replay does not serve at its files
      waits for a `SerialMove` (D2). A generation that serves the staged text of a zone that waits
      `Move`, `Refused` or `Off` judges it, and the wait ends where it serves (D3).
      - What it built. The gate judges a waiting zone where the generation serves its files and
        changes its records or apex, for a wait `Move` or `Refused`, or turns it on, for a wait
        `Off`. Where the judgment serves it, moved in its text or not, `hold_generation_gate`
        drops the wait before `keep_stops`. A judgment that would wait again keeps the wait that
        stands. `Frozen`, `Owed` and `Failed` stay. So the test of R-W8A-010 that a generation gives
        a wait its candidate now holds a zone with a journal (`example.test`), and the test of a
        static zone holds the end of its wait. Tests: a dynamic zone turned on past its row waits
        and moves by a `SerialMove`, a hand edit of a waiting zone moves in its text with no frame,
        and a wait `Failed` stays, each with its control.
- [x] 9f. `config`: the start finishes the projection of a moved text. Tests: a crash between the
      flip and the projection, and a projection that fails and a reconcile after it.
      - What it built. `bound_by_thaws` is `bound_by_writes`: the text that a bumped thaw replaced
        and the text that each `MoveRecord` replaced, with the same one-shot rule. The projection
        after a command, the projection of the start, the write of the start with no record of
        what this server wrote (`project_bound`), the check of the command line for edits in the
        root and the pass of the watcher all take it. The watcher cannot meet a moved edit between
        the flip and the projection of its command in one process, because the command holds the
        lock across both (W9-007), so the tests take the two real paths: a crash with a restart, and
        a projection that fails before a reconcile. `06-freeze-thaw.md` says that the warning of a
        serial that stays gives way to the move.
      - The review changed it. A generation carries each move of the running generation whose
        moved text the record of the projection does not hold yet, where it stages that text
        unchanged, so an unrelated generation keeps the binding of an edit whose projection failed
        (`unprojected_moves`, R-W9-001). It carries it too where it moves the same zone again, and
        the path then binds the edit of each move (`BoundWrites`, R-W92-002). Tests: a moved edit
        whose projection fails, then an unrelated generation, or a second move of the same zone,
        whose projection fails too, and a reconcile that makes no revision, no serial and no frame
        of it.
- [x] 9g. `config`: a generation over a kept frozen journal checks the bound from H. Test: an import
      over a kept frozen journal past the bound is refused, with its control.
      - What it built. `zone::thaws_past(head, witness)` holds the rule: the row lies less than
        2^31 - 1 ahead of H, modulo 2^32. The gate checks it for each frozen zone that it judges,
        which is a zone that the generation makes or brings back: a zone that served frozen keeps
        its files until its thaw, so the gate does not meet it. A change of the files is refused,
        and names `tadoru zone journal cut` and `remake` with the server stopped. A rollback and a
        restore stop the zone instead. A frozen zone whose candidate is behind its row waits
        `Frozen`, published stopped and so thawed, until `--serial-bump`.
      - The review changed it. A row behind H passes, since any serial ahead of H is ahead of it
        (R-W9A-004), and a bystander stops rather than refuses (R-W9A-005). Tests: an import over a
        journal frozen at 100 whose apex served 3 lands frozen, and a rollback that brings back a
        zone over a kept frozen journal past the bound lands with the zone stopped (R-W9A-007).
- [x] 9h. `config`: the owed wake (ADR-300).
      - An owed result that settles after a generation wakes its move, but the generation left the
        head unsettled (ADR-095 Decision 6), so the move stops the zone until the next start.
        Reconcile the head before the wake queues the move, so the move rebuilds and judges again
        in the same process. The test `crashes.rs` asserts the stop today, and it then asserts the
        move. The short check of task 8 found it (R-W82-001). It fails safe: the zone answers
        SERVFAIL and serves nothing unjudged.
      - The wake of an owed move takes the owed part out of the stored wait, but the published stop
        keeps the old text. The test for the wait's own stop compares that text, so it misses. Then
        a missing journal is not made again, and the replays of other held zones are not counted.
        Publish the new reason after the witness lock is let go, and test an owed wake with another
        held zone (R-W82-002).
      - What it built. ADR-300, which the maintainer chose on 2026-10-30, amends ADR-095 Decision 6
        for a zone whose move waits on the result. Each generation keeps in the wait the head that
        its replay gave a zone whose head stays unsettled (`Wait::replayed`, W9-005), and the try
        that settles the result gives the head back from it where the command, the journal and its
        place, the history and the revision that runs all agree. The wake publishes the reason of
        the move again once the lock of the witness is let go, so the checks of the move read its
        stop as their own. Tests: the move lands after a generation, also where the generation came
        before the first move, a replay with another history keeps the stop, and the published stop
        is the reason of the wait after the wake, each with its control. The test of the stop of
        R-W82-002 holds the text that `held_replays` and `remake_missing` compare.
      - The review changed it. A stop that holds the zone until the process ends, such as one for
        its journal that a generation found, keeps its reason through the wake, and a wait no
        longer masks the stop that a generation's own reading gave its zone (R-W9-003). Tests: a
        journal damaged while the move waits for an owed result keeps the zone stopped for its
        journal through a generation and the settle, and after the wake the replays of the move
        count another held zone and the move lands (R-W9A-010). After the wake, the repair of a
        missing journal reads the same stop as its own and makes the journal again, for a zone
        whose journal a cut left with no frame. A zone whose journal holds a frame past its files
        reads as lost instead, and nothing is made again (R-W92-004).
- [x] 10. `config`: the rollback and the thaw (ADR-194). The plan pass of Codex (W10-001 to
      W10-008) split it into 10a to 10f.
      - The rollback counts from the row, and its cases that cannot choose a serial become stops.
        Case B closes in part: an update of a zone deleted since waits for task 11, and the zones
        of a restore for task 17 (R-W102-004).
      - The thaw judges against the row, and stays one frame from the frozen head H. A target that
        is not ahead of H in one step becomes W plus 1. `--serial-bump` moves with no record change,
        and a plain thaw of a zone behind its row is refused with the bump command.
- [x] 10a. `zone`: `Witnessed::thaw_to` and `ThawStop`, the serial of a thaw past a row in its one
      frame.
      - The first of the wanted serial, W plus 1 and H plus 1 that lies ahead of H, ahead of W and
        inside the bound from F. `ThawStop::Exhausted` where W plus 1 passes the bound, whose way
        out is `tadoru zone witness reset`, and `ThawStop::OutOfReach` where serials have room and
        none lies one step ahead of H (W10-002). A cut or a remake does not drop a standing freeze,
        and a reset keeps W, so `OutOfReach` has no way out in this build: task 13 owns it
        (R-W102-003).
      - Tests: the serials by hand, F = 0 with H = W = 2^31 - 1 exhausted, F = H + 100 with
        W = H + 2^31 - 1 out of reach, and a property test over a seeded sample.
- [x] 10b. `config`: a rollback counts from the row of the apex that it puts back (ADR-304).
      - With the witness held, the served serials are those of the apex put back, across every zone
        id: each live zone at that apex, the running files of each zone whose running `zone.toml`
        names it, and the marked head of each (W10-001). The row joins them. Where the row is ahead
        of every one, or equal, the gate moves the serial. Where one is ahead of the row, the
        rollback counts past them all, as case A does.
      - Tests: a rollback after a delete moves past the row. A rollback that puts back an apex
        counts from its row, and from a zone of another id that serves it now (zone A moves from X
        to Y, zone B serves X and takes an update, the rollback puts A back at X). With no witness,
        phase 09 as before.
      - What it built. `ConfigManager::witness_row_serials` gives F and W of the row of an apex, a
        row past the bound included, or says that the process holds no witness. `rollback.rs`
        collects what the apex serves (`AtApex`): each zone of the live snapshot at it, a stopped
        one with the SOA of its files, and the files and the marked head of each zone of the
        running revision whose `zone.toml` names it (`running_apexes`). `step_with_row` keeps the
        serial where the row is ahead of each served serial, or equal, and else runs the step of
        phase 09 over them and the row. Its next serial falls back to the serial after the last one
        where the scheme passes the bound from F (`next_inside`). With no witness, the rollback is
        the one of phase 09, the warning of another apex included. An update of a zone deleted
        since, of any id, stays out until task 11, which writes its row, so case B of
        `08-zone-defaults.md` closes there (R-W10-001, R-W10A-001). The review added the head of
        the journal that the zone put back kept after its delete, and the short check took it out
        again: that journal proves the id of the zone, not which zone of that id wrote it, so its
        head can belong to another apex (R-W102-001). The test of a kept journal holds that limit:
        with the row behind the update, the rollback serves the serial that it puts back.
- [x] 10c. `config`: a rollback that cannot choose a serial stops its zone.
      - No serial ahead of the others, a next serial not ahead of each, and a text that cannot take
        the serial stop the zone until the process ends, with a reason that names the restart. A
        stronger stop wins: a stop of the witness, a candidate at the bound, the frozen bound and a
        stop that the process holds (W10-003).
      - Tests: each case through the dry and the saved snapshot, and the precedence of each
        stronger stop.
      - What it built. `rollback_serials` gives each stop beside the notes, and `NextSet` carries
        it as `put_back_stops` into `judge` and `judge_generation`. The gate judges such a zone
        where it waits for a move. A wait `Frozen`, `Owed` or `Failed` keeps its own reason and way
        out, which a restart does not change (R-W10-004). A zone that another stop of the
        process, a fenced row, a row past the bound, a frozen bound or a judgment of `Stop` holds
        keeps that stop, and only else does the rollback's stop go in. `hold_generation_gate`
        never writes over a stop that the process holds. The texts of a text that cannot take its
        serial are one helper, `unmoved_why`, which the refusal of an edit and the stop of a
        rollback share. The tests build a serial that the apex holds and never served with a zone
        turned off at it, which counts as the stopped zone of phase 09 does. So each stop is the
        stop of fail closed that the plan accepted (D9). The restart advice goes into the two new
        reasons alone: a restart does not lift the frozen bound, and the stops of task 9d keep
        their words.
- [x] 10d. `config`: a thaw judges against the row and moves in its one frame.
      - The target from `Witnessed::thaw_to` before the record of the thaw. A plain thaw that needs
        a move is refused with the bump and its serial, and `--serial-bump` moves with no record
        change. `Exhausted` names the reset, and `OutOfReach` names no command (R-W102-003).
      - Tests: a thaw that changes content writes the row. A plain thaw behind the row is refused.
        A thaw sent by `submit` whose files are behind the row is refused by the gate before the
        stage (W10-004). Each failure of the target names its way out.
      - What it built. `ConfigManager::judge_thaw` (`witness/thaw.rs`) judges the zone that the
        edited files make against its row, under the lock of the witness alone, and gives
        `ThawJudged`: `Unjudged` where no witness is held or a stop of the witness holds the zone,
        `AsWritten`, `Move` with the serial from `Witnessed::thaw_to`, or `Stopped` with its
        `ThawStop`. `thaw_locked` takes it before `ThawRecord`, so `check_thaw`, the mark and the
        gate meet the final serial: a plain thaw that the row needs to move is refused, and
        `--serial-bump` writes the serial through `serial_moved` with `bumped_from`, with no record
        changed too. Where only the rule of phase 09 needs the move, a plain thaw keeps the
        refusal of phase 09, and the bump writes the serial that `thaw_to` gives from the scheme
        after H. A candidate past the bound takes the serial after the row where one has room
        (D7). A bump past the row logs "moved the serial of a zone past the serial it served" once
        its generation is active (D8). The refusal of a thaw in the gate stays as the backstop of
        a thaw that another path sends. The review changed it: an apex that a stop of the witness
        holds is `ThawJudged::Held`, refused with the reason of the stop before the record
        (R-W10-002). `ThawCause` says why a thaw moves: past the row, past the bound, whose plain
        refusal names the first serial and the bound (R-W10A-003), or the rule of phase 09
        alone. `OutOfReach` names no command, since neither a cut, a remake nor a reset is a way
        out of it (R-W10-003, R-W102-003). An edit that turns the zone off is not judged, and
        meets the refusal of phase 09 (R-W102-002). Until task 10e the gate passes over a zone
        that waits frozen, so after the bump of such a zone its wait is lifted by the queue, with
        no frame. The test of W10-004 needs that wait judged, so it lands with 10e.
- [x] 10e. `config`: the thaw of a zone that waits frozen ends its wait, and the wake of task 8c
      goes (W10-008).
      - Tests: a bump of a stopped frozen zone with no edit serves again, with no `SerialMove`. A
        plain thaw with an edit ahead of the row ends the wait.
      - What it built. `judge_generation` judges a zone that waits `Frozen` in the generation of
        its own thaw, and `gate.ended` drops the wait where the thaw serves. `wake_thawed_move`
        and its call in `finish_thaw` are gone, so a thaw is never followed by a `SerialMove`
        that it did not ask for. A wait `Frozen` outlives a thaw only where another stop holds
        the zone. The test of R-W8A-007 is now the pair of a bump with no edit and of a plain
        thaw with an edit ahead of the row. The test of W10-004 sends a thaw by `submit` whose
        record holds and whose files are behind the row: the gate refuses it before the stage.
- [x] 10f. `config`: the edges and the crashes of a thaw, and the checkpoint.
      - Tests: a frozen zone raised to H plus 2^31 - 2 thaws in one frame to H plus 2^31 - 1. The
        next start replays it, and the journal holds no frame between the freeze and the thaw. A
        clock of `unixtime` that jumps past one frame takes W plus 1. A thaw under `date` across
        midnight UTC, and one with the clock behind the row (W10-007). The crash points of a bump.
      - The checkpoint keeps its refusal of a move, and the quiet tick passes over a zone that
        waits for its move (W10-005).
      - What it built. The tick of the checkpoints passes over a zone that waits for the serial
        witness: its entry goes back one retry wait ahead, no failure is kept, and a line at debug
        says why. After the move lands, the tick reads the zone again. The refusal of a checkpoint
        that would need a move is the rule for good (D4). The crash points of a bump use the crash
        points of a generation and the seam of the append of a thaw. The test of the clock that
        jumps needs F after H, so it makes the zone over a kept frozen journal.
      - The review added: the tick passes over a waiting zone to the next due zone, which it
        checkpoints in the same tick (R-W10-005); a crash after the flip and before the append of
        the thaw (`CrashBefore::UnmovedWarning`, R-W10-006); and a crash of a bump to the last
        serial one frame from H, after which the start stops the zone with `witness-bound` and the
        thaw is refused with that stop (R-W10A-002). The stop names the reset, which keeps W and so
        does not free that zone: task 13 owns its way out (R-W102-003).
- [x] 11. `config`: the journal writers (ADR-194). The plan pass of Codex (W11-001, W11-002) split
      it into 11a to 11g.
      - The update, the change of records and the ACME record count from the row, and write the
        row before the append. An SOA that an update sends is judged. A change that keeps its
        serial changes the times of aging alone, and judges `Same`: it moves no SOA and writes no
        row (W11-001, ADR-156). A writer whose history has no next serial inside the bound stops
        its zone with `witness-bound` (W11-002, ADR-194 Decision 1).
      - The aging sweep has no writer yet: A6b of `10-dynamic-updates-later.md` is parked, and
        takes this duty with the helpers of 11b.
- [x] 11a. `zone`: `Applied::with_serial`, the change of a journal writer moved to the serial of the
      witness.
      - What it built. The change removes the SOA of the zone before and adds the SOA that it
        adds, with its fields and its lifetime, at the new serial. A change that holds no SOA
        gets both. The zone after is the moved change replayed onto the zone before, as the start
        replays its frame. A serial that is not ahead of the zone before is
        `UpdateError::Unreplayable` at the SOA. Tests: a move of an add, of a sent SOA, of a change
        with no SOA and of a record turned off, each with the replay of its frame, the refusal of a
        serial behind, and a property over a seeded sample of targets.
- [x] 11b. `config`: the update counts from the row, and writes it before its append.
      - `judge_writer` takes the rule of a thaw with the head at the serial of the zone before. A
        change that keeps its serial judges `Same` (W11-001). `write_writer_row` writes the row
        last before the append, and reads the rows back where the write fails.
      - Tests: an update moves past a row ahead of its head, with a control whose failed write did
        not commit. A failed row refuses the update with SERVFAIL before the append. An update that
        sends a serial behind the row gets the next serial. A time change alone at W = C judges
        `Same`, with an update that changes a record as its control. A property of the writer's
        serial. The test of a kept journal in `witness/tests/rollbacks.rs` serves 3 with no row
        written by hand (R-W102-001), the case of one zone of R-W10-001.
      - What it built. `witness/writer.rs`: `judge_writer` runs right after `Zone::update` in
        `apply_update`, before the room and the checks, so both count the serial that the zone
        serves. The update of an ACME record takes the same path. `AsWritten` gives the row of the
        candidate, or `Same` where the row holds it already, which writes nothing. `Move` moves
        the change with `Applied::with_serial`. A refusal is `UpdateFailed::Failed`, SERVFAIL.
        `write_writer_row` writes the row after `made_journal` and right before the append. A
        failed write reads every row back (`Held::reload`), and where that read fails, the zone
        stops until the process ends, as `write_generation_rows` does with the same helper. The
        line of a move comes after the publish. No client sends an SOA through the policy today,
        because a rule by address never covers the SOA of the apex, and A3b, which ages a client
        update, is parked. So the tests of a sent SOA and of a change of times alone judge the
        change itself.
- [x] 11c. `config`: the change of records and the ACME record count from the row.
      - The judgment after the engine, and the row between step 13 and step 14, so a failed row is a
        `503` that keeps nothing. An ACME record takes the path of an update.
      - Tests: each moves past a row ahead of its head, and a failed row refuses it: a `503` with no
        row of the ledger, and `RefusedRetry` for ACME. Each has its control.
      - What it built. `judge_writer` runs after `Zone::edit` gives a change, and a refusal of it
        is a `503` with no rule, which the API shows as `unavailable`. A move that does not replay
        is a `503` too, not the stored `500` `unreplayable`, because no row is kept before step
        14. `Landing` carries the row, which `land` writes after the journal of step 13. The line
        of a move comes after the publish. `LandStep::SerialWitness` is the crash step after the
        row. A change sent again under its key, after a row that committed and failed, carries the
        same records, so it judges `Same` at the serial of that row and writes no row: one serial,
        one content.
- [x] 11d. `config` and `state`: the edges and the crashes of a writer, a read-back that fails, and
      the checkpoint of a row ahead.
      - A writer with no next serial inside the bound stops its zone with `witness-bound`, and one
        whose row lies out of reach of one frame stops it with `witness` until a restart
        (W11-002). A clock past the bound takes the serial after the row. A crash between the row
        and the append costs one serial. A write whose rows do not read back stops its zone, for a
        writer and for a generation, through `SerialWitness::fail_next_read`. A checkpoint that
        builds the zone it serves keeps a row that lies ahead of it.
      - What it built. `judge_writer` stops the zone with the reason of its refusal where
        `Witnessed::thaw_to` gives `Exhausted` or `OutOfReach`. The stop of `Exhausted` is kept by
        the apex in the witness that the process holds, and every publish stops whichever zone
        serves that apex, so a zone made again there under another id stays stopped, and an id
        that serves another apex later does not take the stop (R-W11-001). The stop of
        `OutOfReach` holds the zone id until a restart. With the row at the zone, a clock of
        `unixtime` past the bound reaches the bound arm of the judgment, and the change takes W
        plus 1, as an SOA that the update sends past the bound does. A clock that is not ahead of
        the zone gives the serial after the zone, and where that is behind the row, the move past
        the row falls back to W plus 1 (R-W11A-001). `WriterCrash` stops an update after its row or after its
        append, and `LandStep::SerialWitness` stops a change of records after its row. A failed
        write whose rows do not read back stops the zone, through `SerialWitness::fail_next_read`
        for the test. In a checkpoint, a zone that the live snapshot serves with the same serial
        and digest, and whose row lies ahead of it (`MovePast` with the reason `Behind`), keeps its
        row and lands. Before this task no row was ever ahead of its zone, because an update wrote
        no row, so the checkpoint met no such zone.
- [x] 11e. `config`: a rollback counts past the update of a zone deleted since (R-W10-001).
      - Test: zone B serves an apex and takes an update, B is deleted, and a rollback puts back zone
        A at that apex. A serves past the serial of B's update, which the row now holds. Case B of
        `08-zone-defaults.md` closes, but for the zones of a restore, which are task 17.
      - What it built. The test `a_rollback_counts_past_the_update_of_a_zone_deleted_since` holds
        it, with no update as its control. The doc of `rollback.rs` and the case B text of
        `08-zone-defaults.md` say that the update counts through its row.
- [x] 11f. `config`: the remake of a missing journal moves the head of its zone.
      - After an owed wake, a move that makes a missing journal again (ADR-079) stopped its zone
        with "the journal ... is lost or differs": the head named the journal that a cut left, and
        the journal made again has a new id. `remake_missing` moves the head to the new journal.
        Test: an owed wake over a cut journal with no frame ends in a served move. The fix round of
        task 9 found it.
      - What it built. Where the zone holds `Head::At`, `remake_missing` sets it at the start of
        the journal that it makes, under the revision that runs. The test of R-W92-004 now asserts
        the move and the zone that serves its serial. An update does not meet the case: a start
        gives no head to a zone whose journal holds no frame past its files, and a journal with
        such a frame reads as lost where it goes, so nothing is made again.
- [x] 11g. `state` and `config`: the stop of a spent history across a restart (ADR-308). The
      maintainer decided on 2026-11-01: a mark of its own in `serials.sqlite`. The plan pass of
      Codex (WS-P01, WS-P05, WS-P08) split it into 11g1 and 11g2.
- [x] 11g1. `state`: migration 4, the column `spent_at` of `witness`, and the write `Spend`.
      - `WitnessRow` gains the mark, with a CHECK of 0 or more in the `STRICT` table. A value that
        does not read as an integer reads as a mark at time 0, with a warning. `Spend` sets the
        mark only where W plus 1 passes the bound, and a second one keeps the first time. A write
        that keeps W keeps it, a write that moves W drops it, `Reset` clears it, and `Forget`
        deletes it with the row. A merge never changes a local mark, and takes a mark of the copy
        only where the local row has none and the merged W is the last serial from the F of the
        merged row. `MergedRow` shows the mark, so a preview can name it.
      - The row of `serials.sqlite` in `docs/00-project/05-storage-layout.md`. ADR-308 in the log.
      - Tests: `Spend` on a row with room, on an apex with no row, in an audited command and on a
        row past the bound is refused, and a fenced row at its last serial takes it, with its
        control. A reopened store keeps the mark. `serve` and `accept` keep it, `raise` is refused
        at the bound, `reset` clears it, and a reset with no zone deletes it. A mark on a row with
        room reads as it stands, and a move of W drops it. The merge: a new apex, one F ahead and
        at an equal W, two F each side, a lost history, a local mark that never changes, and a
        copy from before migration 4, each with the preview equal to what the merge stores. An
        older build refuses the new schema, and leaves the mark. In `config`, the rows held keep
        the mark where W stays, and the store marks exactly where `Witnessed::thaw_to` gives
        `Exhausted`, over the edges of the circle.
- [x] 11g2. `config`: a writer writes the mark, and the start stops its apex from it. The call of
      the binary of task 7 waits for this task (W13P-001). Its part in `tadoru` was the preview of
      a restore, which the commit of the call prints from `restore_judgments` (decision 91).
      - The writer sends `Spend` before it publishes the stop. A failed write keeps the stop in
        memory, logs the line of a failed write, and reads the rows back. `open_witness` stops
        each apex with a mark with `witness-bound`, and warns once for each apex whose marked row
        has room or whose mark did not read. The start logs the line of 12a for each stop. Three
        places stop the zone on the mark in this one commit: the gate of the start and of a
        generation, the report of the next start that `settle-freeze` gives, and the preview of
        `tadoru restore`, which task 17c built to name the mark with no stop until then (C-002).
      - Tests: an update that meets a spent history stops the zone, a restart keeps it stopped,
        and so does a zone made again at the apex under another id. `reset` with the server
        stopped, then a start: the zone serves, and the next update lands. A failed write of the
        mark stops the zone until the end of the process, and the start after it serves. A write
        that commits and then fails reads the mark back. A marked row with room stops its zone
        with a warning. A preview of a restore names a marked row. The control: a thaw to the last
        serial serves after a restart (10f).
      - What it built. The writer's `spend` takes the time of the change and records
        `WitnessWrite::Spend` under the lock of the witness before it publishes the stop. The rows
        held take the mark. A write that fails logs the line of a failed write and reads the rows
        back, and where they do not read back the zone stops as for the row of a writer. The stop of
        the process stands either way. `Held::stop_of` gives a row with the mark the stop of a spent
        history, whose reason, `spent_reason`, names the mark, the first serial, the serial and the
        reset. It comes after a row past the bound and before a fence, since `accept` keeps the
        mark. The stop holds the apex and never a zone id: the start and each publish work it out
        again from the rows (`witness_spent_of`), so an id moved to another apex serves there, and a
        zone made again at the apex stops (R-SP-001). Where a zone holds another stop too, the two
        reasons join through `with_witness_stop`, the one helper of the start, a generation and the
        report of a statement (R-SP-002). Where the write of the mark fails and the rows do not read
        back either, the apex stops with one reason, the spent history and the failed read together,
        kept by the apex as every spent stop is (R-SPA-001, R-BAT3-001). `log_spent_at_start` gives
        the line of the bound of 12a for each such zone at the start, and one warning more where the
        marked row has room. The report of the next start that a statement gives (`next_start`) and
        `restore_judgments` give the same reason as a stop. `RestoreOutcome::Spent`, the note of
        task 17c, is gone. Tests (`witness/tests/spent.rs`): a spent history stops its apex across a
        restart, also for a zone made again under another id, and logs the line of the bound, with
        the control of a zone at its last serial with no refused change; a reset with the server
        stopped lets the next start serve and the next update land; a write of the mark that fails
        before and after its commit; and a mark on a row with room. The test of 17c's preview of a
        marked row now asserts the stop, which the start gives word for word, and the report of a
        statement names a marked row.
- [x] 12. `config` and `tadoru`: the start and the freeze (ADR-194, ADR-309). The plan pass of
      Codex found nothing, and the maintainer took each decision of the plan (D1 to D13, with D4 as
      B: the statement of a freeze state stays in task 15). It split the task into 12a to 12g.
      - The order of the start: the settle of the audit rows, the replay, the adoption of the edits
        that wait, the serve gate, then the moves.
      - `freeze-uncertain` from its three cases, and the field of the remake in the ledger.
      - Tests: a start with nothing changed writes no row, no journal frame and no revision, and
        each SOA keeps its serial. Its control: a record changed by hand with the server stopped and
        the serial kept, which the next start moves exactly once.
      - Tests: a dynamic zone 2^31 from its row moves by a plan of several steps. A frozen zone
        behind its row answers SERVFAIL for its SOA, and serves after `thaw --serial-bump`. A remade
        journal whose old journal did not read stops with `freeze-uncertain`, and a cut does not
        lift it.
- [x] 12a. `config`: the log line of a stop at the bound. A journal writer that stops its zone
      with `witness-bound`, and a `SerialMove` that stops it so, log only the line that every stop
      logs. They log the line of "What an operator sees", "a zone serves nothing: its serial
      reaches half the serial space past its first serial", with its fields: the zone, the apex,
      the first serial, the serial and the way out. Test: each of the two gives the line with its
      fields. The review of task 11 found it. The line of the start gate and of a rollback at the
      bound take the same fields (D10).
      - What it built. `BoundLine` (`witness/gate.rs`) logs the line with the fields `zone`,
        `apex`, `first`, `serial` and `way_out`, beside the line "the zone is stopped" that every
        stop logs. The serial is the candidate where it lies at or past 2^31 from the first serial,
        and else the serial of the row, which lies at the end of the history, so no move past it has
        room: a writer with no next serial, and a rollback that puts back a serial behind such a
        row. The start gate, a rollback or a restore (`hold_generation_gate`), a journal writer
        (`spend`) and a `SerialMove` whose judgment under the lock stops at the bound log it. The
        stops of the start gate and of a generation that are not at the bound log "a zone serves
        nothing: its serial cannot move past the serial it served". Tests: a writer at the end of
        its history, a candidate past the bound at a start, and a rollback past the bound each give
        the line with its fields, and each control gives none. No test reaches the bound in a
        `SerialMove`: the move judges the candidate that the gate judged against the same row, and
        no writer of this build moves the row or the candidate of a zone that waits stopped. A
        generation that changes it judges the zone itself. So the arm logs the line, and no test
        holds it.
- [x] 12b. `config` and `tadoru`: the moves at the end of the start and at each tick of the
      checkpoints. They do nothing until the call of the binary opens the witness (D6).
      - The binary runs `run_serial_moves` right after the publish of the start, at the step
        `moved`, and at each tick, after the checkpoint and the prune of a journal. A tick does not
        give way to a waiting update (D11). A zone whose adoption the start refused is moved by a
        `SerialMove` (D7).
      - Tests: a start with nothing changed writes no row, no journal frame and no revision, and
        each SOA keeps its serial. Its control: a record changed by hand with the server stopped and
        the serial kept, which the next start moves exactly once, in its text. A dynamic zone 2^31
        from its row moves at its start by a plan of two steps. A frozen zone behind its row stays
        stopped until `thaw --serial-bump`. A tick moves a wait that a generation let go. The order
        of the steps of a start.
      - What it built. `tadoru` calls `run_serial_moves` after the step `published`, logs the count
        of the moves where there are any, and names the step `moved` before `pruned`. The timer of
        the checkpoints calls it after the prune of a journal, in the same blocking task. The test
        helper `a_start` (`witness/tests/start.rs`) runs the order of the binary, the pass of the
        start over the configuration root included. Tests: the four zones of "Testing" through three
        starts with nothing changed, then a hand edit that moves once in its text and gets no
        frame; a dynamic zone 2^31 from its row that moves in two steps at its start, with its
        control ahead of its row; a frozen zone behind its row that stays stopped through the moves
        of its start until its bump, with its control at its row; a tick of the timer that moves a
        zone left waiting; and the step `moved` in `tadoru/tests/start_order.rs`.
- [x] 12c. `state`: migration 19 of `control.sqlite`, the field `freeze_read` of the row of a journal
      that a cut or a remake makes (ADR-309). Each writer records `unread` until task 12f.
      - Tests: a ledger of migration 18 keeps its journals with no reading, each reading is kept as
        it is written, and the ledger refuses a reading that it does not know.
      - What it built. `state::FreezeRead` (`Read`, `Unread`, `Held`) is an argument of
        `ControlStore::record_replacement` and `record_journal_command`, so every writer of a cut
        or a remake states one, and `JournalRow::freeze_read` reads it back, `None` for a first
        journal and for a row from before the migration. A text that the column holds and the type
        does not know reads as `StoreError::Unreadable`. The column is `TEXT` with a check of its
        three words. `docs/00-project/05-storage-layout.md` names it.
- [x] 12d. `config`: `freeze-uncertain` for a journal that does not read and a journal that is gone.
      The start always finds the doubt of each zone, and stops a zone with the witness held alone
      (D3). The stop lasts until the process ends, by the zone id, through a delete and a make
      again (D13). A thaw that the start could not append is no doubt (D12).
      - Tests: a journal that is gone stops its zone, a journal that does not read adds the stop to
        the stop of its journal, a generation keeps the stop, and a zone in doubt is neither judged
        nor seeded. Each has its control, and a start with no witness held serves as phase 09 does.
      - What it built. `FreezeDoubt` and `FreezeDoubts` (`witness/freeze.rs`), kept on the manager.
        `replay_journals_as` notes each zone that a start reads, and the doubt of each: a stop of
        its journal, other than the stop of a thaw of the running generation that the start could
        not append (`Stop::thaw_not_appended`), and `OneReplay::gone` of a journal that is missing
        and not lost. `replay_and_publish` keeps them before the stops
        of the witness. `witness_stops_of` adds the stop, so the start, `keep_stops` and each
        generation carry it, and `judge_generation` does not judge a zone in doubt. The plan named a
        torn append as the control of a journal that does not read. The test takes the whole journal
        instead, since a torn append whose update the ledger knows reads as lost. The test of a
        thaw that the start could not append fails the two appends of the recovery
        (`FAIL_RUNNING_THAWS`, `FAIL_THAW_APPEND`) after a thaw that stopped after its flip, and
        finds no doubt through two such starts, and a third start appends the thaw and serves the
        zone. Its control lands the thaw, freezes again, and damages the journal past
        that freeze: the running generation still commits the thaw, and the stop is a doubt. The
        review found the first build wider: it took every stop of a journal under a thaw of the
        running generation as no doubt (R-W12-003).
- [x] 12e. `config`: `freeze-uncertain` for a cut or a remake that did not read the journal that it
      replaced, and for one of an older build (D2).
      - Tests: a remade journal whose old journal did not read stops its zone, no `SerialMove`
        lifts it, and a cut does not lift it. A cut or a remake of an older build stops its zone. The
        walk of the ledger, with a property. The test of task 8e that a cut and a remake each lead
        to one move asserts the stop now, and task 16 brings its move back.
      - What it built. `ConfigManager::replacement_doubt` (`witness/freeze.rs`) walks the ledger
        for a zone, and the start calls it for each journal that its reading reads whole
        (`OneReplay::journal`). A row on the way back that names another zone is a doubt: the
        ledger refuses such a replacement, but a restore or a damaged ledger can leave one
        (R-W12-002). So is a row behind the current journal that names no zone, as a row from
        before migration 5: only the header of the current journal, which its caller read, says
        whose it is (R-W122-001).
        Until task 12f every cut and every remake records `unread`, so each reads as a doubt. Tests:
        a remade journal whose old journal did not read stops its zone through two starts with no
        move though its row lies ahead, and a cut of it after a damage keeps the stop, with the
        control of a first journal that moves; a remake whose row holds no reading stops its zone
        with `older-build`, and the same row set to `read` serves; the walk over the hand cases and
        a seeded sample of chains of up to six links, held to a second rule that folds the chain
        forward; a cut or the first journal behind it whose row names another zone, with the
        control of the same chain in the zone; and a first journal whose row names no zone behind
        a cut, with the controls of such a journal read as the current one and of a cut that names
        none. Two tests of task 8e and 11f changed: the test of a cut and a remake before the
        start now asserts the stop (`a_cut_and_a_remake_before_the_start_each_stop_the_zone_freeze_uncertain`),
        and the owed wake of 11f leaves its journal with no frame past its files by a checkpoint
        with the server stopped in place of a cut, so it keeps its check: the break of 11f, a
        remake that leaves the head, still fails it.
- [x] 12f. `config`: each writer of a replacement records what it read: the cut, the remake, and the
      two remakes of the command applier (D1).
      - Tests: a remake of a damaged journal records `unread`, and a remake of a whole journal with
        no anchor records `read`. A replacement of a journal in doubt records `unread`. An update
        that makes a missing journal again records `held`, and one in a process whose start found
        the journal gone records `unread`.
      - What it built. `witness::read_of` holds the rule, `ConfigManager::whole_state` reads a
        journal whole, and `Cut::freeze_read` and `Remake::freeze_read` carry what each decided into
        the ledger. `remake_missing` records `held` from `freeze_state_held`. Tests: the rule over
        its eight cases; a remake of a damaged journal records `unread`, and a remake of a listed
        zone's first journal records `read` and serves; a cut of a damaged tail records `unread`; a
        second remake of a listed zone records `unread` where the first recorded `unread`, and
        `read` where it recorded `read`; an update that makes a missing journal again records
        `held` and serves, and after a start that found the journal gone records `unread`, which a
        later start stops; the `SerialMove` of task 11f records `held`; and the cut and the remake
        of a zone that the start stops for a change of records record `read`
        (`record_recovery/tests/way_out.rs`). No test drops a freeze or a thaw by a cut that reads
        whole: such a cut needs a zone stopped for a change of records, and a freeze refuses a zone
        whose change did not settle, so no writer of this build puts a mark among the frames that
        it drops. The rule holds that case alone.
- [x] 12g. `config`: a generation finds the doubt of a zone under an id that the start did not read
      (D9).
      - Tests: a zone made again over a kept journal that a remake left unread stops, and so does
        one over a kept journal that is gone. An id that the start read keeps the answer of the
        start.
      - What it built. `replay_for_generation` reads the doubt of each zone under an id that the
        process has not read (`GenerationReplay::fresh`), and `judge_generation` stops such a zone
        in doubt before it judges it, for a dry run and a save alike. `hold_generation_gate` keeps
        the doubts and the ids, as the start does, so the stop lasts and the command applier knows
        the freeze state of the others. It keeps them for every zone under a fresh id, turned off,
        stopped or held back too, and with no witness held: the review found a zone made again
        turned off over an unread remake that served as certain once it was turned on, and a
        process with no witness that made a missing journal again as `unread` (R-W12-001). A zone that nothing places against a journal, whose journal
        the ledger records in place and that is gone, is in doubt: the reading of the start and of
        a generation served it at its files as one that never had a journal. The judgment of a
        generation reads every doubt before it takes the lock of the witness, as its comment asks
        (12d read the doubts of the process under it). Tests: each of the two zones made again,
        with the control of a first journal in place, and a generation after a journal that went
        while the server runs, whose zone serves on and whose next update records `held`. A zone
        made again turned off over an unread remake, then turned on, stops with no row and no wait,
        and the control over a first journal serves. A zone made again over a damaged kept journal
        keeps the doubt `unread`. A process with no witness makes the missing journal of a zone made
        again as `held`, and as `unread` over an unread remake. Before
        the call of the binary opens the witness, an update can make a first journal for a zone
        whose journal went, and a later start then reads that zone as certain. Phase 09 does the
        same, and no running server holds the witness before tasks 13, 15 and 17. The tests of a
        kept frozen journal (tasks 9g and 10f) wrote its file with no row of the ledger, which is
        now a doubt of the freeze state, so the helper records the journal in place as its writer
        does.
- [x] 12h. `config`: the start holds the edit of a frozen zone until the replay finds the doubt of
      its freeze state. The pass of the start adopts an edit that waits in the configuration root
      before the replay, so the edit of a zone whose freeze a remake dropped reaches a revision
      before the start finds the doubt (O-1 of the plan of task 15). A prerequisite of the batch
      that opens the witness (task 7).
      - Test: a frozen zone with an edit that waits, whose freeze a remake of a damaged journal
        dropped: no edit of the zone reaches the revision that the start adopts. The control: the
        same edit of a zone that was never frozen goes in.
      - What it built. `Held::Doubted` holds the files of a zone that its journal does not freeze
        and whose freeze state is in doubt, as `Held::Frozen` holds those of a frozen zone, where
        the process holds the serial witness (D7 of the plan of the batch). Before the first replay,
        a journal that is there holds the files as `Held::Unread` until the replay reads it, whole
        or not, since only the replay checks its chain, its marks and its base against the ledger
        (A-001, A-005). A journal that is not there holds them where the replay would read it as
        gone: the running revision marks or lists the zone, or the ledger records one in place
        (`had_journal`, which the replay shares), and no statement over a gone journal binds it
        (`gone_before_replay`). After a replay, the doubt that the process holds says, so a pass of
        the watcher takes the edit of a zone that the replay found certain, and holds the edit of a
        zone in doubt until a statement and a start (D7a). Every writer of the files of a zone meets
        the hold as it meets a freeze, before and after the replay: the pass over the configuration
        root, an edit, a delete, an import and a rollback, each refused with the way out of the stop
        (decision 93, which replaced D7b of the first build). So the test of R-W12-001 turns its
        zone on with the server stopped. Each wait logs once by its kind, so the doubt that the
        replay finds logs after the wait for the replay (A-006), and a vanished zone in doubt names
        the statement. Tests (`witness/tests/held_edits.rs`): the edit of a frozen static zone whose
        damaged freeze frame a remake dropped waits through the start and a pass of the watcher
        while the zone stops `freeze-uncertain`, with the control of the zone never frozen, whose
        edit moves its serial once; `settle-freeze --not-frozen` with the server stopped lets the
        next start take it, with the control of no statement; a journal deleted after a freeze holds
        the edit; a start with no witness held takes it, as phase 09 does; a whole thawed journal
        and a torn one hold the edit at the start and give it to the watcher after the replay, and
        an old journal put back over its cut holds it on; a command that edits or deletes a zone in
        doubt is refused, with the control after a statement; the line of the doubt logs once after
        the wait for the replay; before the replay, a delete, a change that does not build, a zone
        made while the directory is gone and a rollback are each refused, with the control after the
        replay; and a moved zone in doubt gets one line of its own, which names the statement.
- [x] 13. `tadoru`: the commands `list`, `accept`, `raise` and `reset` of `tadoru zone witness`
      (ADR-194, ADR-312). The plan pass of Codex (W13P-001 to W13P-007) split it into 13a to 13j.
      13a to 13f land before the call of the binary of task 7. No path of the binary reaches them,
      but after migration 20 of 13a an older binary refuses `control.sqlite`, as after migration
      19 (W13P-002). The commands and their manual text show only in the commit that opens the
      witness (W13P-007). So the words of 13g land before it in `config`, the commands, 13i, 13j
      and 13k land in it, and the tests of 13h come after it (decision 91).
- [x] 13a1. `state`: migration 20 of `control.sqlite`. It makes `witness_commands` again so that
      it takes an intent of version 2, with its index of the rows at `received`. It adds the
      columns of the quarantine row and of the stated value to `witness_command_rows`.
      - Tests: a ledger of migration 19 keeps every row and the index through migration 20, with a
        fresh ledger as the control. A build of migration 19 refuses the ledger after it.
- [x] 13a2. `state`: the intent of version 2, which covers the quarantine row and the stated EXPIRE
      (ADR-195).
      - Tests: an audit row of `intent_version` 1 left at `received` still settles by its own
        fingerprint. The fingerprint of version 2 changes with the stated value and with each side
        of the quarantine row. The id of the command does not change it. A quarantine row that
        changes between the read of the intent and step 2 refuses step 2. A row out of its form
        does not read.
- [x] 13b. `state` and `config`: the open of a command, and `list`. `list` writes nothing: it reads
      the file as immutable, under the lock of the state root, so it refuses while a server runs, and where the state root
      has no lock file yet. A
      log beside the file is pending until the next start or command folds it in (R-W13-001).
      `accept`, `raise` and `reset` need the mark `witness_since`, and open the store as a start
      does. Then they settle the audit rows left at `received`, and prune (ADR-312).
      - Each tells apart a first start that did not finish, a store that the next open recovers,
        and a real loss, each with its control (W13P-006).
      - Tests: with no mark, no command makes a file. A mark and no file: `list` moves nothing,
        and a command makes the store again with the mark of a lost history. An audit row left at
        `received` settles before the command. `list` gives a row past the bound apart. `list`
        changes no octet and no name of the store, a log beside it included, and the open of a
        command is the control that folds it in. `list` refuses while the lock is held. With no mark,
        a damaged file or an orphan log makes the commands refuse and change nothing, and `list`
        names a start first, since the store can hold a whole history whose mark alone was lost
        (R-W13B-001).
- [x] 13c. `config`: `reset`, and the audit steps that every command shares, with the actor.
      - A zone of the running revision at the apex, turned on or off, gets `Reset`. An apex with no
        zone gets `Forget`, which keeps its quarantine row.
      - The crash after the remake of a lost witness and before audit step 1 leaves the store with
        the mark of a lost history and no audit row, with a seam (W13P-003).
      - `reset` waits for a command or a thaw that the next start decides, as `accept` and `raise`
        do, since that start can serve a zone at the apex (R-W13-C2). A read of the rows that
        fails after step 3 leaves the command done, with the failed read in its answer (R-W13-C4).
      - Tests: `reset` lifts `witness-bound`, and deletes the row of an apex with no zone. `list`
        then gives its quarantine row with no witness row. A failed step 2 leaves the witness rows
        and the quarantine rows together, or neither. The crash before step 1 after a remake, with
        a healthy store as its control. A reset beside a staged command that adds the apex is
        refused, and the start after it never serves behind the row. A read that fails after step
        3 still gives the rows and an applied audit row.
- [x] 13d. `config`: `raise`, and the zones at their head read with the server stopped.
      - `accept` and `raise` read whether a zone is `freeze-uncertain` from the doubt of task 12,
        called with the server stopped (`witness/freeze.rs`), and add that caller.
      - What it built. `ConfigManager::zones_at_head` reads each zone as `tadoru zone export`
        reads one, and the reading of the journals now finds the doubt for every reader, not for
        the start alone. A frozen zone gives H from its freeze, a zone in doubt gives the serial
        at its head, and a zone in doubt whose journal does not read gives no head, which is
        refused. The bound from H is checked first, so a `raise` past it names the thaw.
      - Tests: from F at 0, a `raise` to 2^31 - 1 is refused, and a `raise` to 2^31 - 2 is taken.
        The next start moves the zone to 2^31 - 1 and serves it. A `raise` of a row that exists
        leaves F as it was. Delete the file, `raise` one apex, and the other zones stay stopped.
        Take a frozen zone, and a `freeze-uncertain` zone, with head H. A `raise` to H plus 2^31
        and to H plus 2^31 plus 1 is refused and names the thaw. A `raise` to H plus 2^31 - 2 is
        taken. No refusal of the bound from H names `reset`. A `raise` of an apex that no zone
        holds is refused without `--max-expire`.
- [x] 13e. `config`: `accept` (ADR-312).
      - Tests: the start after `accept` moves nothing. An `accept` of new content at the serial of
        its row is refused, and names `raise` and `reset`. Its control, the same content at that
        serial, is taken. An `accept` of a row that exists leaves F. An `accept` of a frozen zone
        writes H. An `accept` over a W 2^31 - 1 or more past H is refused, and names the thaw.
        After a lost witness, `accept` with no flag counts the EXPIRE of the current SOA.
        `accept --max-expire 3628800` counts 3,628,800. The audit row holds the value and the
        actor. A zone left out is named with its reason, and the others land.
- [x] 13f. `zone` and `config`: the way out of a thaw that no frame reaches (ADR-312, R-W10-003,
      R-W102-003). It adds `zone::thaw_reaches`. It changes three refusals: of a thaw, of the
      start gate at the bound of a frozen zone, and of a generation over a kept frozen journal.
      The last one named a cut or a remake (R-W102-005).
      - Tests: a property that holds `thaw_reaches` to `Witnessed::thaw_to` after a reset. A thaw
        refused with `Exhausted` names `tadoru zone witness reset` where W lies less than
        2^31 - 1 ahead of H, as F = 0 with H = W = 2^31 - 1. After the reset with the server
        stopped and a start, the thaw lands. `OutOfReach` where W lies 2^31 - 1 or 2^31 ahead of H names the
        thaw with the server stopped: that thaw and a start serve the zone past W. `Exhausted` with
        W 2^31 - 1 ahead of H names the reset and then that thaw. W 2^31 - 1 behind H with W not F
        takes two rounds. The first start stops the zone with `witness-bound`. After a reset, the
        second start serves H. The control, W = F, serves after the first start (W13P-004).
      - The way out of `accept` and `raise` for a row that a zone cannot pass (R-W13-C3, A1, A2):
        where a `raise` past W has room inside the bound and one thaw frame from H, they name that
        `raise`, a start and the thaw. Where it has none, they name the reset first, then the thaw
        with the server stopped or in the server, as `zone::thaw_reaches` says. A `raise` with no
        room past W names the reset. The room of a raise is one arc of serials, which can cross the
        wrap of 2^32 and begin at H where W lies behind H. A zone made over a kept frozen journal
        whose row has no room names the zone made with the server stopped, then the reset, then
        the thaw with the server stopped and a start. Tests run each printed way out until the
        zone serves, each with a control that has room, and a property holds the room of a raise
        to the serials that it takes.
- [x] 13g. `config` and `tadoru`: the commands of `tadoru zone witness` and `manual/cli.md`. Their
      words, the lines that each command prints and the exit status of `accept`, land before the
      call in `config`, where no route reaches them. The commands and `manual/cli.md` land in the
      commit of the call (task 7, W13P-007, decision 91).
      - The four commands, `--max-expire`, the rows of "Which commands need the server stopped",
        and the manual text that task 10 owes in `manual/cli.md`, which becomes true in that
        commit and not before (D13 of the plan of the batch): the rollback counts from the
        serial witness, a serial never refuses a rollback, and where no serial can be chosen its
        zone stops until a restart. `--serial-bump` moves past the serial witness with no change of
        a record. A plain thaw behind it is refused.
      - `accept` exits 1 where it left a zone out, and 0 where it wrote every zone or found none
        stopped.
      - What it built before the call (`witness/lines.rs`). `WitnessListing::lines`,
        `WitnessCommandDone::lines`, which reads the new field `kind`, `WitnessAccepted::lines` and
        `WitnessAccepted::exit`, and `command_settle_line`, which shares its words with
        `restore_settle_line`. A time is `YYYY-MM-DD HH:MM:SS UTC`, as the command line gives one.
        Tests (`witness/tests/lines.rs`): each case of `list`, a raise and the listing after it, a
        reset with a zone and without one with what a secondary needs, a store made again after a
        loss, the exit of `accept` with a zone left out, with every zone written and with none
        stopped and no audit row, and the settle lines of a command and of a restore. No line says
        what holds only while zone transfers are open, since the binary can open the witness while
        they stay shut (decision 91, C-003 of r-b14): the whole-zone time is the deadline of the
        quarantine row, and a fresh transfer is named only where a secondary transfers from this
        node.
      - What the call built (`tadoru/src/cli/witness.rs`). `ZoneCommand::Witness` with `list`,
        `accept` and `raise` with `--max-expire`, and `reset`. Each audited command takes the lock of
        the state root with no file made, checks the mark of a restore under it, and only then makes
        the roots, opens the manager and prints the lines of `config`, so a refusal changes no entry
        and no mode (R-B8-001 of r-b8). A state root with no lock file had no start, so it refuses
        with the words that no start made the witness. `list` takes the lock itself, so the mark is checked before
        and after it. The actor is `uid:<n>` from `getuid`. `accept` that left a zone out ends with
        an error line, so it exits 1. `manual/cli.md` has the four commands, `--max-expire`, the
        rows of "Which commands need the server stopped", and the rollback and thaw text of task 10.
- [x] 13h. `tadoru`: a test of the built binary, after the call: delete the file, start, `raise`
      one apex, and the other zones still answer SERVFAIL. `accept` lifts the rest, and the start
      after it moves nothing.
      - What it built (`tests/witness_commands.rs`, with the helpers of `tests/witness/mod.rs`).
        Three zones at 7: after the file is deleted, each answers SERVFAIL. `raise lab.test 10`
        serves `lab.test` past 10 at the next start, and the other two still answer SERVFAIL.
        `accept` writes those two alone and exits 0, and the start after it serves all three. A
        further start keeps the serials, the lines of `list` and the revision. The same file holds
        the tests of 13g through the binary: each of the four commands and `settle-freeze` refuses
        while the server runs, with the control of the same `raise` once it stopped; the audit row
        of a `raise` names `uid:<n>` with `USER` and `LOGNAME` set to another name; and an `accept`
        that leaves out a zone whose fenced row names other records exits 1, with the control of
        exit 0 where the other zone alone is fenced. Breaks run: an `accept` that also takes a
        served row, a command that does not refuse a held state root, the actor from `$USER`, and
        exit 0 where a zone is left out.
- [x] 13i. `manual/troubleshooting.md`, in the commit of the call (decision 91): the stop `witness`
      of a rollback, the refused plain thaw, a thaw refused with the reset where the history of the
      apex is spent, and a thaw that no frame reaches with its way out, without a cut or a remake
      (R-W102-005). The SERVFAIL of an update and the `503` `unavailable` of a change of records
      whose row of the witness cannot be written, and a zone that a change stops with
      `witness-bound` (task 11). Each refusal of `accept`, `raise` and `reset`, and a full
      quarantine (ADR-177).
- [x] 13j. `manual/zones.md`, in the commit of the call (decision 91): `--serial-bump` moves past
      the serial witness with no change of a record, a plain thaw behind it is refused, and a thaw
      that no frame reaches runs with the server stopped. The sentence on a hand edit that keeps its
      serial changes there too, where it becomes false.
- [x] 13k. `tadoru`: `accept`, `raise` and `reset` refuse while `restore-unfinished` stands, as
      `tadoru zone export` does, and write nothing. A gate of the commit that opens the witness: a
      command between two runs of a restore would write an audit row at `received` into the ledger
      that the next run settles `unknown` (ADR-317 point 4). `list` refuses too: the ledger that
      it reads can be the archive's (D4 of the plan of the batch).
      - Test: each of the four refuses under the mark and writes no row, with the control of a
        finished restore.
      - What it built: `cli/tests/witness_commands.rs` runs the four and `settle-freeze` under the
        mark, and compares the octets of `control.sqlite` and `serials.sqlite` with their logs,
        with the control of the same root once the mark is gone; and under a claim that another
        holds. Each also leaves every entry and mode of the data directory, and on a root that no
        start made each refuses before a root is made (R-B8-001).
- [x] 14. `tadoru`: the crashes of an audited command (ADR-194).
      - Tests: for each of `accept`, `raise` and `reset`, a crash through a seam at each row of the
        table of the audit. The next start settles the audit row by the id, the lineage and the
        fingerprint in `applied`. It never leaves a lift in the witness with no audit row.
      - Tests: a crash after step 1, then a restore: the restore settles the local audit row
        `failed` before it merges. A crash after step 2, then a restore that raises the same row:
        the audit row settles `applied` before the merge, by its id. An id with another fingerprint
        settles `unknown`. A restore settles each restored audit row at `received` as `unknown`.
      - Tests: a full `applied` with 1,000 places held for the commands, and each of the three
        commands is still taken.
      - What it built. The seam of task 13c, which only the tests of `config` reached, is now
        `config::WitnessCommandStop` and `config::stop_next_witness_command_for_tests`, built with
        debug assertions and the feature `test-support` alone, with a twin that fails a build
        without debug assertions where the gate is lost. The feature now turns on the hooks of
        `state` too, since the stops that fail step 2 use them. Three stops are new: a crash after
        step 1, after step 2, and inside step 3, after the settle of the audit row and before the
        settle of its entry. A crash returns a refusal that names it, and runs nothing past it.
        `SerialWitness::lock_for_tests` gives a test the connection of the store, as
        `ControlStore::lock_for_tests` does, to fill `applied` or to give an entry another
        fingerprint. The tests (`cli/tests/witness_crashes.rs`) run each command as the command
        line runs it. For each of the three, a crash before step 1 leaves no audit row; after step
        1 the next start settles `failed`, and `unknown` where `serials.sqlite` was lost since;
        after step 2 `applied`, and `unknown` for an entry with another fingerprint; inside step 3
        the entry takes the `applied` of its audit row; and the control runs to its end. The rows
        of the command stand in the witness exactly where its entry does. A restore of an archive
        with no ledger keeps the ledger here, so it shows the settle of the preflight: `failed`
        after step 1, with `applied` after step 2 as the control. A restore whose copy raises the
        row of `other.test` past a crash after step 2 keeps the entry `applied`, and `unknown` with
        another fingerprint. An archive taken after a crash after step 1 settles its restored audit
        row `unknown`, with a command that ran to its end as the control. `applied` at the 99,000
        entries that a restore leaves, and at its limit of 100,000, takes each of the three. Breaks
        run: a row with no entry settled `applied`, an open entry left open after its audit row
        settled, no settle of the ledger here in the preflight, which settles the row `unknown` or
        leaves the merge refused over the open entry, a restored row settled `failed`, and a full
        table that refuses a command.
- [x] 15. `tadoru`: the command `tadoru zone journal settle-freeze` (ADR-194, ADR-315). The plan
      pass of Codex (W15P-001) changed the statement over a freeze that stands, and split the task
      into 15a to 15f. 15a to 15d land before the call of the binary of task 7: no path of the
      binary reaches them, and after migration 21 of 15a an older build refuses `control.sqlite`, as
      after migration 20. The words of 15e land before the call in `config`. The command, 15f and
      15g land in the commit of the call, with 13g and 17 (decision 91).
- [x] 15a. `state`: migration 21 of `control.sqlite`, the table `freeze_statements` with the column
      `bound` (`read` or `gone`), and its writes and reads: a statement at `received` with its
      command, a statement `activated` with the highest sequence of its journal, and the statements
      of a zone with the settle of each.
      - Tests: a ledger of migration 20 keeps its commands and takes a statement, with a fresh
        ledger as the control. The table refuses a row out of its form, a `bound` that is neither
        word included. Each write lands whole or not at all. The highest sequence never goes down.
        The prune keeps a statement and deletes an update as old. A build of migration 20 refuses
        the ledger after it.
- [x] 15b. `config`: the statements in the doubt of task 12 (`witness/freeze.rs`). The walk ends at
      a journal that an activated statement binds, a gone journal is in no doubt where a statement
      made over a gone journal binds the journal that the ledger records last for the zone, and one
      function reads the doubt for the start, a generation of a fresh id and a command with the
      server stopped. The reasons of `freeze-uncertain` name the command with its flags.
      - Tests: a remade journal that did not read serves and moves where a statement binds it, and
        stops with no statement, with one at `received` and with one of another journal. A gone
        journal stated over the gone journal serves its files, its update makes the journal again
        `held`, and a later start serves it. A statement made over a journal that read does not
        lift the doubt that its journal went later, with the control of a statement over the gone
        journal (A-001), also after a freeze that came after the statement and a rollback that
        lists the zone with no anchor, as a restore leaves it. A zone made again over a stated journal takes the statement. The walk over
        hand cases and a seeded sample of chains with statements, held to a rule that folds
        forward. The reasons name the flags, and a gone journal names `--not-frozen` alone.
- [x] 15c. `config`: the decision of a statement and its refusals (`command/statement.rs`).
      - Tests: another serial is refused with the head serial. `--frozen-at` that appends where
        W - H is 2^31 - 1, 2^31 or 2^31 + 1 is refused, and 2^31 - 2 and a W one behind H are
        taken. A certain zone is refused. A journal that does not read is refused with either flag.
        Updates past the files refuse `--frozen-at`, and so does a zone that serves its files after
        a rollback. A gone journal takes `--not-frozen` alone. A journal that ends in a freeze that
        stands takes `--frozen-at` at its serial alone, and over it the two refusals never point at
        each other where W - H is 2^31 - 1 (C-001). An update, a command of no zone and a thaw that
        waits refuse a statement. Each has its control.
- [x] 15d. `config`: the steps of a statement and what it reports.
      - Tests: `--not-frozen` writes its row and no frame, and the next start serves. `--frozen-at`
        appends one frame with the digest of its id at its place, and the next start serves the
        zone frozen: an update is refused, and a thaw lands. Over a freeze that stands, the
        statement is `activated` with no place, the place and the frame of the freeze are
        unchanged, and a fault just before or after its transaction leaves no row or an
        `activated` one (W15P-001). The report names a row ahead, a fenced row, a row past the
        bound, a lost history and a frozen zone behind its row, each in the words of the start. A
        stop of the replay comes first. `--not-frozen` names an edit that waits in the
        configuration root, with the controls of an unchanged root and of `--frozen-at`.
- [x] 15e. `tadoru`: the command `tadoru zone journal settle-freeze <ZONE>` with `--not-frozen` and
      `--frozen-at <SERIAL>`, checked in the code with the message of the table, the actor
      `uid:<n>` from the kernel, the report with the edit that waits, and `manual/cli.md`. A cut
      and a remake that record `unread` print that the freeze state of the zone is not certain, and
      name the command for before the next start. Its words, the report, the message of the flags
      and the line of a cut and a remake, land before the call in `config`. The command and
      `manual/cli.md` land in the commit of the call (decision 91).
      - Tests: a running server refuses it and it writes nothing. Neither flag and both give the
        message. The actor of the row is the uid of the process. The line of a cut and a remake.
      - What it built before the call. `StatementMade::lines`, which reads the new field `zone`:
        the statement and its command, the journal that it binds with the serial at its head, what
        the next start does, and an edit that waits. `statement_finished_line` for a run that
        settled the statement of an earlier run. `stated_from_flags` gives the message of the
        table for neither flag and for both; it is a function of `config`, since `Stated` lives in
        `state`, which holds no words of the command line. `Cut::freeze_line` and
        `Remake::freeze_line` give the line of a cut or a remake that records `unread`, and none
        for `read`. Tests (`witness/tests/statement_lines.rs`): the flags, each kind of next start
        and the edit that waits, the line of a finished statement, and a cut and a remake of a
        damaged journal with the control of a remake that records `read`.
      - What the call built. `ZoneJournalCommand::SettleFreeze` with `--not-frozen` and
        `--frozen-at`, which clap takes together or neither, so `stated_from_flags` gives the
        message before any root is read. The command id is
        `zone-journal-settle-freeze:<id>:<time>`. A running server meets the claim of the state
        root, whose words are those of a cut and a remake, in place of the words of the table
        above. `cut` and `remake` print `freeze_line` last. Tests (`cli/tests/witness_commands.rs`,
        `main.rs`): the flags before a root, with the control of one flag; the claim held; a cut of
        a damaged journal and its line, then the statement with the actor `uid:<n>`; the parse of
        each command.
- [x] 15f. `manual/troubleshooting.md` and `manual/zones.md`: `freeze-uncertain`, its causes, how
      to tell whether the zone was frozen, the two statements, that the server cannot check them,
      that a cut or a remake of a damaged journal under the witness leaves the zone
      `freeze-uncertain` until a statement, that a lost journal stops its zone so, and the way out
      of a zone that was frozen when its journal went. It lands in the commit of the call
      (decision 91).
- [x] 15g. `tadoru`: `settle-freeze` refuses while `restore-unfinished` stands, and writes nothing.
      A gate of the commit that opens the witness, as 13k.
      - Test: it refuses under the mark and writes no statement, with the control of a finished
        restore.
- [ ] 16. `tadoru`: the crashes and the journal commands around `settle-freeze` (ADR-194,
      ADR-315). It waits for 16c and 16d.
- [x] 16a. `config`: the crashes of a statement.
      - Tests: a crash after the row and before the append settles `failed` at the next start, and
        a run again settles it first and states afresh. A torn frame settles `failed`. A crash
        after the append settles `activated` at the next start, which serves the zone frozen and
        refuses an update, and a run again answers that an earlier run stated it. A settle that
        fails after the append leaves the place in the highest sequence, and the next start
        settles it. A statement with no frame faulted before its transaction leaves a gone journal
        gone, and its control shows that a row at `received` would make it lost.
- [x] 16b. `config`: the journal commands around a statement.
      - Tests: a cut of a damaged tail that keeps the place of a statement, and a remake, each stop
        the zone again, with the control that serves. A cut and a remake before the start, each
        followed by `--not-frozen`, lead to one move, which task 12e turned. A stated gone journal
        refuses a freeze until an update makes it again, then takes it.
- [x] 16c. `tadoru`: a test of the built binary: a remade journal over a damaged one stops its zone
      at a start, `settle-freeze --not-frozen` with the server stopped, and the next start serves
      it. It comes after the commit of the call.
      - What it built (`tests/witness_freeze.rs`). An update over TCP makes the journal of
        `lab.test` and serves serial 2. With the server stopped, its last octet is damaged, and
        `zone journal remake` prints that the freeze state of the zone is not certain, with
        `settle-freeze lab-test --not-frozen`. The next start answers SERVFAIL and logs
        `freeze-uncertain`. After the statement, the start after it serves the zone ahead of 2,
        the serial that the witness holds. The control: a remake of the zone with no journal
        before it prints no such line, and the next start serves serial 1 at once. Break run: a
        remake that records `read` over the damaged journal.
- [ ] 16d. `config`: the tests of a statement that need fixtures the witness tests do not have yet.
      It waits for a fixture of a zone in doubt that a change of records also stops (ADR-170), which
      the tests of `record_recovery` build in their own module, and for a prune of a journal in
      doubt behind the floors of its kept revisions.
      - Tests: a pending change of records refuses a statement (t16a-6). A cut that records `read`
        after a statement, of a zone that a change of records stops, carries it, and the next start
        serves (t16b-1); the walk test of 15b holds the rule meanwhile. A prune of a stated journal
        keeps the statement (t16b-2).
- [ ] 17. Backup and restore (ADR-194, ADR-317). The plan pass of Codex (W17P-001 to W17P-007) split
      it into 17a1 to 17f. 17a1 to 17c land before the commit that opens the witness: no path of the
      binary reaches them but the refusal of the names of 17a1, which no archive of `tadoru backup`
      meets. The parts of 17d and 17e1 that no route reaches land before it too. The copy of `tadoru
      backup`, the steps of `tadoru restore` and every page of 17d to 17f land in it, with 13g, 15e
      and 18b. The tests of 17e2 and 17f come after it (decision 91). Before it, a restore onto a
      new machine carries the mark of the witness in `control.sqlite` and no `serials.sqlite`, which
      a start reads as a lost witness.
- [x] 17a1. `state`: the names of an archive (W17P-001). ADR-317 in the log. It applies to `main` as
      it stands: a path that names `.` passed beside the check of a name named twice and of a secret.
      - A manifest entry with a part that is `.` or empty, or whose first part starts with
        `serials.sqlite`, is refused before anything is staged. The review (r-w17) made every check
        of a path compare one identity folded to lowercase: a lock, a name of the witness, two
        entries that differ in case, and a name that a backup writes at the root spelled in another
        case, are each refused (C-001, A-002, A-003). A path whose first part is outside ASCII is
        refused before any other check, since APFS folds Unicode too (R-W17B-001). A part below
        the root can be outside ASCII (decision 89).
      - Tests: each spelling with `.` or an empty part is refused, with the control that stages; each
        name of the witness and a path below one is refused, in any case, with the control
        `witness-copy/serials.sqlite`, and the witness keeps its octets; a lock in another case, a
        database, the generations and a secret directory in another case, and two entries that
        differ in case alone are refused, with the controls of the archive as written and of a name
        below the root that keeps its case. `ſerials.sqlite`, `auth.locK` and `prune.locK` are
        refused at stage, and the witness and the lock keep their octets and inodes, with the
        control of `generations/1/notes-é.md`, which stages.
- [x] 17a2. `state`: the restore side of the store (W17P-002, W17P-003).
      - `SerialWitness::check_names` holds the three names of the store to a regular file of one name.
        `read_at_restore` reads what stands with no remake. `open_at_restore` opens as a start does,
        and where neither the mark nor a store stands it makes nothing with no copy, and with a copy
        writes the mark and makes a store with a lost history (`WitnessFound::Unowned`). `open_copy`
        opens a staged copy with the checks of a start. `lost_scratch` makes the target of a
        preflight where no store reads.
      - The review (r-w17) added the record `serials.sqlite.aside` to the names that `check_names`
        holds, and a start now writes that record new with no link followed and reads no record
        that is a link (R-W17-001). `open_copy` refuses a directory of the copy that is a link or no
        directory, and gives each name that is not the copy's alone as damage that names another
        archive (C-004, A-004).
      - Tests: a hard link, a link and a directory at each name of the store refuse the read and the
        open, and the file outside keeps its octets, with a regular file as the control. A link or a
        hard link at the record of the name aside refuses the open of a restore, and a start removes
        such a link and keeps the file outside, with a regular record as the control; a linked
        record chooses no name. A hard link, a link and a directory at each name of a copy, and a
        directory of the copy that is a link or a file, are damage of the copy, with a copy of one
        name as the control. The read
        moves and makes nothing for no store, the mark alone, a lone `-wal` or `-shm`, a damaged file
        and a store. A lone log is lost with or without a copy, and moves aside after the mark, with
        an empty directory as the control; a stop after each move ends at the next open. A copy that
        is no store, empty, overwritten, or past its size is refused and names another archive. The
        preview against a scratch store gives the rows of the merge into a store made for a node with
        no witness, with a store of the same lineage as the control.
- [x] 17a3. `state` or `config`: two names in one generation that alias each other on a volume
      that folds Unicode case and normalization, such as APFS, land on one file at a restore, and
      the content of that file depends on the order of the entries. The duplicate check of a
      manifest folds ASCII alone (decision 89). Fold Unicode for that check, or refuse such a name
      when a configuration file is made. Not a gate of the batch: such names live below the root,
      where a restore treats no name in a special way.
      - Test: `generations/1/ſ.md` beside `generations/1/s.md` is refused, with the control of two
        names that no volume aliases.
      - What it built. The maintainer chose to refuse new names (decision 106), and the plan pass of
        Codex (W17A3-P-001 to P-004) set the rule over the whole set. `config::check_set_names`
        (`command/set_names.rs`) runs in the write path after the payload changes the set of the
        running revision, so after the record of the command and the read of its base, and before
        the stage: a refusal is a failed row with its revision spent, the pointer where it was and
        no generation written. A path is taken where each of its parts outside ASCII names, at the
        same place, a file (the last part) or a directory (any other part) that the running
        revision holds. So a change beside a held name, its edit and its delete, and a new file
        below a held directory such as `notes-é/new.md` land, and a rename to another spelling
        outside ASCII is refused. With no revision running, at a first boot, no path is held, so a
        name outside ASCII is refused, and the start stops until the file has a name in ASCII.
        Two entries of the set that differ in ASCII case alone are refused too, files or the
        directories on the way to them, such as `Notes/a.md` beside `notes/b.md`, or a file
        `notes` beside `NOTES/a.md`, and the refusal names the new spelling (R-A3-001). One
        spelling as a file and a directory at once is not a matter of case, and the stage refuses
        it. A group of such entries that the running revision holds whole, each spelling with its
        kind, stays as it is or smaller, so a pair of an older build refuses no change beside it.
        A group that gains a spelling, or a held file taken as a directory, is refused (R-A3-002).
        So a rename of a path in ASCII that changes the case alone, a delete and a create, lands.
        A path outside ASCII has no such rename, since the new spelling is not held (R-A3-003).
        The pass of the config root carries the removal and the addition of a rename in ASCII case
        alone as one command (`watcher::grouped`), so a rename by hand lands in one pass. A rename
        is known by the first entry whose spelling changes, so a directory renamed with its files
        is one command, and a rename below it joins it. Two renames that share no such entry are
        two commands, so a refused one holds up no other (R-A3B-001). A rename with one side in a
        zone, such as `zones/` renamed to `Zones/`, goes in the command of the zones, so the zones
        are never removed without the other side, and the write path refuses the whole command
        (A-A3-003). A
        rollback and the revision of a restore put back a set that a build recorded, and are not
        held to the rule. The refusal is a `ConfigError` of the setting `payload`, which the API
        answers `422` `/problems/invalid-configuration`. `config::check_file_name`, the check of
        `tadoru config apply` and `edit` before a revision is spent, does not take the rule: it has
        no running revision.
      - One alias stays open by the choice of the maintainer: a held `ſ.md` beside a new ASCII
        `s.md`. Telling them apart needs the Unicode tables that the rule does without. The manual
        says so.
      - What happens to a pair that an older build wrote, as the code reads, not run on a volume
        that folds (W17A3-P-002). The check of a generation walks its directory and needs each
        entry of its manifest to be met, so one file for two entries fails it, with the same
        content too. On the node, a stage that collapses fails its check before the rename, so the
        command is refused and no generation is written. A running revision that collapses, such
        as after a move of the state root to such a volume, fails the check of a start, which
        stops until a rollback or a restore (`ConfigManager::verified_current`), and a rollback to
        it is refused (R-A3-004). At a restore, a
        staging directory that folds fails the checksums of the stage where the two contents
        differ, before the mark; with the same content the stage passes, and the revision of the
        restore fails its check after the files, with the mark standing. A state root that folds
        under a staging directory that does not fails after the files the same way. The duplicate
        check of a manifest still folds ASCII alone (decision 89).
      - Tests (`command/set_names/tests.rs`): the rule alone, with `ſ.md`, the Kelvin sign, a
        decomposed `é` and `notes/ſ.md` beside `s.md` refused and `t.md` as the control, which is
        the test of this line; the held names, a new file below a held directory, the gap named as
        such, a rename to another spelling and a held file taken as a directory; two paths that
        differ in case alone, with the case-only rename as the control and the case-only rename of
        a path outside ASCII refused; a directory or a file beside a directory in another case,
        with one spelling as the control; a held pair of files and of directories that stays, a
        group that gains a spelling and a held file taken as a directory. Through the write path:
        the refusal with its failed row, its spent revision, the pointer and the generations as
        they were; a revision of an older build with names outside ASCII, beside which a change,
        an edit, a delete, a new file below the held directory, the gap and a rollback land; a
        hand edit refused at the pass of a start and after it, with `t.md` as the control; a held
        pair of files and of directories in another case beside which a change, deletes and a new
        file in a held spelling land, while a new spelling is refused; one spelling as a file and
        a directory, refused by the stage and not as a case; a rename by hand that changes the
        case alone, its reverse and a directory renamed with two files, each in one pass; a first
        boot; a refused rename by hand beside a rename of a file and of a directory that land in
        the same pass; and a generation whose two names land on one file, made by the delete of
        one, which fails its check with the same content. In `watcher.rs`, the commands of a pass:
        a rename in case alone of a file, of a directory with a rename below it, two renames that
        share no entry, a rename across `zones/`, and the changes beside them. The API holds the
        refusal to `422`. Not run here:
        the restore and the start on a volume that folds. Breaks run: the first part alone held to
        ASCII, the rule for a command of the API alone, every path held to ASCII, no ASCII fold,
        the config root of a first boot taken as held, whole paths folded alone, every group of two
        spellings refused, the kind left out of a held group, one spelling as a file and a
        directory taken for two spellings, a part outside ASCII held by its ASCII fold, one
        command per file in the pass, one command for every rename of the pass, and a rename
        across `zones/` left out of the command of the zones.
- [x] 17b. `config`: the preflight and the merge of a restore, the order of the settles, the mark, and
      the way out of each refusal.
      - Each refusal of the merge comes in the preflight and names its way out:
        `tadoru zone witness reset <apex>` for a local row past the bound, and for a union of the
        witness rows past the limit with the count over it; another archive for a damaged copy row,
        a copy that does not read, or an id with two fingerprints. A union of the quarantine rows past
        its limit, `StoreError::QuarantineUnionFull`, frees no place by a reset: its way out is the
        earliest deadline, which the error gives, or another archive. A quarantine row of the copy
        past the latest deadline, `StoreError::QuarantineCopyPastBound`, is damage of the copy.
      - Tests: a local store of 60,000 apexes and an archive of 60,000 others fail the preflight with
        the count and the reset, and nothing changes, with 50,000 and 50,000 as the control. A crash
        after step 1 of `accept`, then the preflight, settles `failed`, with a crash after step 2 as
        the control. A run again over the archive's ledger settles its row at `received` as
        `unknown`. An archive whose copy holds `history_lost` restored onto a node with no such mark:
        each apex with no row stops until `accept` or `raise`. A node with no witness of its own and
        a copy: each restored zone stops until `accept`. No copy and no witness: no store and no mark.
      - What it built. `config::WitnessRestore` holds the state root, the ledger in place, the copy and
        the time. `preflight` settles the ledger in place first on a run again
        (`settle_restored_witness_commands`), then the audit rows of a store that reads, prunes, and
        runs `preview_merge` against that store or against `SerialWitness::lost_scratch`. It gives
        `WitnessPreflight`: what stands (`WitnessHereKind`), the settles, the preview, whether a
        witness stands after the restore, whether its history is lost, and the rows by apex, which
        task 18 reads. Where neither the mark nor a store stands and the archive carries no copy, a
        witness stands after it only where the staged ledger holds the mark. `merge` settles the
        restored ledger, opens the witness with `open_at_restore`, merges, and writes the mark where a
        store stands. `WitnessRestoreError::Merge` gives each refusal its way out, and
        `restore_settle_line` gives the line of each settle, since a restore has no log. ADR-317
        point 6 says that a restored ledger with the mark and no store is a lost witness, which the
        merge makes again, as a start does. Tests (`witness/tests/restores.rs`): the 60,000 and
        60,000 refusal with its control and an unchanged store, the way out of each refusal, the
        settles of a crash with and without its rows and of a run again, a copy with a lost history
        with its control, a node with no witness of its own with the control of its own node, and
        each of no store, a copy, a mark and a store with no mark. The review (r-w17) made a
        refusal `WitnessRestoreRefused`, which carries each settle written before it (C-003); where
        the witness of the node is lost, the preflight writes the mark into the staged ledger
        (A-001); and a name of the witness that is not the state root's alone names the way out of
        the stage of the restore, `RestoreStage` (A-004). Its tests: a lost witness
        over an archive with no mark and no copy stays lost, with a node with no mark as the
        control; the settles before a refusal come with it in the preflight and in the merge, with
        a copy that merges as the control; and the way out of each stage.
- [x] 17c. `config`: the revision of a restore over the merged rows, and the judgments of its preview.
      - The test of the exit criterion in `config`: a zone backed up at 100 serves 105, and is
        restored on the same node. The text of the revision holds 106, and a start serves it with no
        frame. Its control: no change since the backup moves nothing.
      - Tests: a second, newer archive restored before `accept` leaves each zone stopped. A zone made
        again at a fenced apex whose zone was deleted stays stopped until `accept` or `raise`. A lost
        witness, then a restore with a `Served` archive row of an apex with no local row: the zone
        stays stopped until `accept`. A merge of two `Served` rows with one F and one W and other
        digests keeps the local digest: a restored text with another digest serves past W, and one
        with the local digest serves at W. A local row with no digest makes the restored zone move
        past W. (ADR-195) an archive with a quarantine row restores it, and a local row with a later
        `until` stays. The preview names each move, each fence, each lost history and each mark of
        a spent history (ADR-308). A property over a seeded sample: no restored zone serves behind
        the local W or at it with other records.
      - What it built. `config::restore_judgments` judges each zone of the revision that a restore
        puts back against the rows of `WitnessPreflight`, with `zone::Witnessed::judge` and the
        scheme of the zone, and gives a `RestoreJudgment` for each zone that moves
        (`RestoreOutcome::Moves`, with the old serial, the new one and the W that it passes) or
        stops, with the words of the gate for a fence, a lost history and the bound. A mark of a
        spent history gets a note of its own and no stop, because the gate of this build served such
        a zone until task 11g2 (C-002). Task 11g2 made it a stop, as the start gives it. The
        revision itself needs no code: the gate of task 9 judges `Payload::Adopt` once the process
        holds the witness, which task 17e gives the restore. The tests (`witness/tests/restored.rs`)
        run the order of a restore over copies of the files: the exit criterion with its control,
        the digests and a row with no digest, a newer archive before `accept` with the control of an
        archive of this node, a lost witness with its control, a zone made again at a fenced apex
        with its control, the later whole-zone time, and a seeded property that the rows of a
        restore never lower a row of this node, and a row with the mark of a spent history, written
        by hand, that the preview names, with its control. Task 11g2 turned that test: the preview
        and the start now both stop the zone.
- [x] 17d. `state` and `tadoru`: the copy in the archive, `witness-copy/serials.sqlite`, copied after
      the generations, put in no place, and `manual/backup.md` for what an archive holds.
      - The restore takes the copy only from the manifest entry `witness-copy/serials.sqlite`, and
        prints the settles that a refusal carries (C-003, C-004).
      - Tests: a state root with the file carries the copy with its rows, and one without carries
        none. A row written after the generations is in the copy. No `witness-copy` file is placed
        in the state root or listed as written or replaced, and the staged copy reaches the merge.
      - Its `state` part lands before the call, with the copy off at every caller of
        `state::backup::write`. The commit of the call turns the copy on, with `manual/backup.md`
        (decision 91).
      - What it built before the call (`state`). `What::witness`, off at every caller: where it is
        on and the file stands, `write` copies `serials.sqlite` with the online backup after the
        generations, under `witness-copy/serials.sqlite`. A read of whether the file stands that
        fails for any cause but a missing file fails the backup (R-B14-001 of r-b14). The copy then
        opens as a restore opens it, and one that the restore would refuse, such as a database with
        no witness schema, stays out with why (`Backed::witness_left_out`, C-002).
        `Staged::witness_copy` gives the staged directory of the copy from its manifest entry
        alone. It refuses another entry under `witness-copy/`, and another name beside the copy in
        the staged directory, such as a `-wal` that no checksum covers and that would replay into
        the copy. A restore of this build still places and lists such an entry as any other file,
        as before this task, since nothing merges it yet: the commit of the call skips it, with the
        merge (C-001). Tests (`state/src/backup/witness_copy_tests.rs`): the copy with the flag and
        the file, and none without either; a row written between the generations and the copy is
        in it; a failed read of the file against a missing one; a database with no witness schema
        and an empty file stay out; a restore places the copy as before; and a name or an entry
        beside the copy is refused.
      - What the call built. `tadoru backup` turns the copy on and prints the line of
        `witness_left_out`. `put_in_place` and `would_replace` skip every entry under
        `witness-copy/`, and a stray copy stays: the test of a restore that placed the copy is now
        `a_restore_places_no_file_of_the_copy`. The restore takes the copy once, from
        `Staged::witness_copy`, before any open. Test: a restore onto a new machine brings the row
        of the copy in fenced with a lost history, with the control of an archive with no copy,
        which makes no witness (`cli/tests/restore_witness.rs`).
- [x] 17e1. `config` and `tadoru`: the restore runs the preflight before its mark, the dry run on
      scratch copies of the two databases, the merge after the files, the mark, and the revision
      with the witness held where a store stands (W17P-005, ADR-317 points 6 and 7). Each settle
      and each line of the merge is printed on its report. The dry run, the lines and whether the
      restore holds the witness land before the call in `config`; `tadoru restore` calls them in
      the commit of the call (decision 91).
      - Tests in `config`: the dry run leaves the octets of both databases and of the witness, a
        damaged witness file included, and its rows equal those of the run.
      - What it built before the call. `WitnessRestore::dry_run` holds the names of the witness
        here to a regular file of one name, copies `control.sqlite` and `serials.sqlite` of the
        state root, each with its `-wal` and `-shm`, and the ledger that the restore puts in place,
        into a scratch directory, and runs the preflight on the copies. The plan named the online
        backup of SQLite for those copies. Each copy is the file itself instead, opened with no
        link followed, under the lock of the state root that a restore holds: a damaged file, a
        lone log and a log that waits then read in the dry run as the preflight reads them, and
        nothing opens a store of the state root. An online backup opens the file in place and drops
        a lone log. `WitnessPreflight::lines` and `WitnessRestored::lines` give what stands here and
        what the restore makes of it, each settle, as what the dry run would settle where it is one
        (`WitnessPreflight::dry_run`), and each row that the merge changes by its rule, with the
        count of the rows that change nothing. `restore_holds_witness` says whether a store stands
        after the merge (D5). Tests (`witness/tests/dry_runs.rs`): the dry run changes no octet, name
        or inode of the state root or of the staged ledger for five kinds of witness here, and gives
        the rows of the run; a link at a name of the witness; the lines of a dry run and of the run;
        each rule of the preview; and the hold with and without a store.
      - The review r-b14 added: a refusal of the dry run says what the run would settle and names
        the files of the node and not their copies (`WitnessRestoreRefused::dry_run` and `lines`,
        A-001); a witness that does not read names its cause in the preflight and in the merge
        (`WitnessPreflight::lost_cause`, C-004); and a copy past the bound from the first serial
        here names commands that pass it. Where the copy lies 2^31 - 2 to 2^31 past the serial
        here, one reset and one raise cannot reach it, so the way out raises halfway and starts
        the server. The start moves the zone to any serial that its scheme gives inside 2^31 from
        the first serial, and the clock of `unixtime` or `date` can already pass the copy there:
        then the zone is done. Else a second reset and a raise to the copy plus 1 take it past
        (R-B14-002 and the short check of r-b14). Tests: the way out run to a serving zone for
        `increment`, `unixtime` and `date`, at exactly 2^31 and at 2^31 - 1 across the wrap of
        2^32, and 2^31 - 2 one below the clock of the first start, with 5 as the one-round
        control; a damaged file against a missing one; a refused dry run against the refused run;
        and an archive with no ledger for each kind of witness here (A-002).
      - What the call built (`tadoru/src/cli/restore_witness.rs`). The dry run runs after the claim,
        under the step `before the dry run`, into a scratch directory of the staging directory, and
        prints the preflight, the judgment of each zone of the staged revision
        (`config::snapshot_in`), and each refusal as `with --yes, ...`. With `--yes`, after the lock
        of the prune and the era of an archive with no ledger, the preflight runs, prints its
        settles first on a refusal, and then the staged ledger is closed with
        `ControlStore::close`, which folds its log into its file and fails where a frame stays
        (R-B14A-C01). The merge runs after the era, and the manager of the restore opens the
        witness where a store stands. The steps `after the preflight`, `after the merge` and
        `after the witness` are new. Tests: a mark that the preflight writes into the staged
        ledger reaches the state root, with the control of a witness that stands; a log that does
        not fold refuses before the mark, and the same archive then restores; a writer is refused
        the claim during the dry run (R-B14A-C02); `ControlStore::close` in `state`. The merge
        reports the kind of witness that the preflight found, so a new machine reads as a node with
        no witness of its own and not as a lost witness, with a deleted witness as the control
        (A-02 of r-b8).
- [x] 17e2. `tadoru`, after the call: the tests of the restore.
      - The dry run changes no database, no witness file and no installation file: a snapshot of
        the whole root allows only the roots and the locks of `manual/backup.md`, with an empty
        root as the control. The rows and the restored serials of the dry run equal those of the
        run. 60,000 and 60,000 refuse before the mark, and the octets of the root stay. A crash at
        each step of the restore, then the same archive again, ends with the rows of a run with no
        crash, except that a crash after the revision of the restore can end one serial further
        than the first preview, and never behind: the second revision judges against the row that
        the first one raised (SWA-12, D12 of the plan of the batch).
      - What it built (`cli/tests/restore_runs.rs`). The snapshot holds the mode, the inode, the
        time and the octets of each entry of the data directory. A node whose witness holds a
        command left after step 1 keeps every one through the dry run, which says what it would
        settle, and an empty data directory gets only the roots and the locks. The lines of the
        rows of the dry run are those of the merge of the run, and the serial that it gives the
        zone, 6 past a row at 5, is the serial of the restored text and of the row after a start.
        The 60,000 and 60,000 come from an archive of another node, since one store holds at most
        100,000 rows, with 50,000 and 49,999 and the row of the zone as the control. The run with
        `--yes` opens `control.sqlite` and `serials.sqlite` as a start does, and each open of this
        build moves the change counter of the header of SQLite, eight octets, and the time of the
        file, with no row written: the test leaves those out and holds every other octet. A stop
        at each of the ten steps of a run with `--yes`, then the same archive: the rows of a run
        with no stop, and after the adoption one serial further at most. Breaks run: the preflight
        on the stores in place of their copies, the revision without the witness, no preflight
        before the mark, and a run again without the copy.
- [x] 17f. `tadoru`: a test of the built binary, after the call: a zone backed up at 100 serves 105,
      and is restored on the same node. Its SOA answers 106 at once. A restore onto an empty state
      root stops each restored zone until `accept`. `manual/backup.md` with the line of "What the
      guarantee covers" and the two losses, and a node with no witness of its own, an archive of a
      node whose witness was lost, and the later whole-zone time that a restore keeps (ADR-195).
      `manual/troubleshooting.md` names each refusal of the merge. The pages land in the commit of
      the call, and the first test of this line is one of its two tests (decision 91). The call
      landed the pages and the first test (`tests/witness_start.rs`).
      - What came after the call (`tests/witness_restore.rs`). An archive of two zones at 7
        restored onto an empty data directory says that the node had no witness of its own. `list`
        then gives the mark of a lost history and each row of the copy fenced, each SOA answers
        SERVFAIL, and after `accept` each serves 7. The control: a state root with one adopted
        revision and no witness, as a build before the witness leaves it, backed up by this build,
        carries no copy and no mark, and on an empty data directory the restore says that the next
        start is a first start, which serves each zone at once. Break run: a store made again with
        no mark of a lost history.
- [x] 17g. `tadoru`: the dry run of a restore says what `--yes` does with each frozen journal here.
      `frozen_preview` (`cli.rs`) reads the files alone, so it says "with --yes, this restore is
      refused while zone X is frozen" for every whole frozen journal. With `--yes`, the orphan kind
      and the waiting kind of 18b only give a warning, and the restore goes on. It also prints with
      `println!`, not to the report of the restore. Judge the frozen preview with the manager over
      the scratch copy of the ledger that the dry run already opens, as the run judges it, and
      write each line to the report. Found by the review r-b9 (F4), older than the call.
      - Tests: the dry runs of the orphan kind and of the waiting kind say that the restore goes
        on, with the held kind as the control, which says that `--yes` refuses.
      - What it built. `ConfigManager::open_beside_ledger_at` opens a manager over the
        generations, the journals and the config root of the node, with the ledger of another
        directory. The dry run opens it over the scratch copy of the ledger that its dry run of the
        witness settled, and judges the frozen journals with `frozen_at_restore`, as the run does
        with `open_beside`. Both take their lines from `frozen_lines` (`cli.rs`), and both write
        them to the report of the restore: the dry run names a held zone as `with --yes, this
        restore is refused: ...`, and the other kinds with the warning of the run, which says that
        the restore goes on. A reason that the manager did not judge names the ledger of the node,
        not its copy. Test (`cli/tests/restore_frozen.rs`): inside the reach of a thaw, the dry run
        of the orphan, the damaged journal and the waiting thaw says that the restore goes on, and
        `--yes` goes on, with the held zone as the control, which says that `--yes` refuses and is
        refused; the dry run changes no octet of the ledger. Breaks run: the judgment from the files
        alone, and a manager over the ledger in place.
      - The review r-w14 added (R-W14-001, A-W14-001): where the dry run of the witness refuses, or
        the ledger here is refused, the run with `--yes` stops there before it judges a frozen
        journal, and the scratch copy of the ledger can be missing or empty. So the dry run judges
        nothing then, and names each frozen journal from its file with words that say that the
        refusal above stops the restore first, and none says that the restore goes on. Tests: a
        row of the witness past the bound with the orphan, the damaged journal and the waiting
        thaw, with the row inside the bound as the control; and a held journal where
        `serials.sqlite` is a link, which names the zone and no path of the ledger, with the store
        a file as the control. Breaks run: a judgment over the scratch ledger after the refusal, and
        no line after it.
      - The short check of r-w14b added: the run with `--yes` judges no frozen journal past a
        refusal, so the dry run judges them only where nothing above refuses the run (no entry
        that stops the sweep, the ledger here taken, the copy of the ledger settled, and no
        journal past the reach of a thaw), and where one journal refuses, it writes the refusal
        first and names each other journal with the words of a refusal above. The run with `--yes`
        writes no warning where a journal refuses. Test: two frozen journals, `home-arpa` past the
        reach, held, or beside a link that stops the sweep, and a waiting thaw of `lab-test`,
        which gets the words of a refusal above while `--yes` is refused, with `home-arpa` damaged
        inside the reach as the control, where `lab-test` says that the restore goes on. Breaks
        run: a judgment past each of the three refusals. A copy of the ledger that the dry run
        cannot make, such as on a full staging directory, still reads as a refusal above; that is
        an open line of its own.
- [x] 17h. `config`: the comment above the call of `verified_base` in `next_files` (`command.rs`)
      says that a start refuses a damaged generation and "serves the newest intact one instead". It
      does not: a start stops until a rollback or a restore (`ConfigManager::verified_current`,
      `a_damaged_running_generation_stops_the_start`). Correct the comment. Found by the review
      r-w17a3 (R-A3-004), older than task 17a3.
      - Done: that comment and the one in the projection at a start, which said the same, now say
        that the start stops until a rollback or a restore. Comments alone.
- [ ] 17i. `state`: the duplicate check of an archive (`folded` in `backup.rs`) folds whole paths
      alone, so `generations/1/Zones/a.md` beside `generations/1/zones/b.md` passes it. On a
      staging volume that ignores case, such an archive fails after its files are written, with
      the mark of the restore standing. Fold each part of the path with its kind, as task 17a3
      does for the configuration. Found by the review of task 17a3 (A-A3, older). Blocked: it
      needs a decision of the maintainer and an ADR. The plan pass (W17I-P-001) found that a
      refusal on every volume makes some archives that restore today unrestorable, also after a
      rename and a new backup, because the paired generation stays among the kept ones. So it
      needs a way to save such a node first: a backup that leaves out a conflicting older
      generation, or a restore of the running generation alone. The fold must also keep its memory
      linear in the manifest, with a trie of path parts or a limit of depth (W17I-P-002), and the
      manual must say which writes come before the check (W17I-P-003).
- [ ] 17j. `tadoru`: a node whose mark of an unfinished restore stands after a restore that failed on
      a pair of names has no way to finish: the same archive fails again, the mark refuses every
      other archive, and the server and a backup refuse the root. Give it a way out, and name it in
      `manual/backup.md`. Found by the plan pass of task 17i (W17I-P-004). The same holds for a node
      that a build before task 19e stranded on a thaw: its restore stopped after the files because
      a thaw of the restored revision waits beside a journal of the zone, and a run of the same
      archive now refuses before more is written, with the words "Keep the server stopped, and do
      not delete restore-unfinished by hand ... This build has no way to finish such a restore".
      The way out covers it too, and updates those words, the paragraph of `manual/backup.md` on
      the older build, and the row "zone Z: revision N, which this restore puts back, thaws the
      zone" of `manual/troubleshooting.md` (A-19E-003).
- [x] 18. The preflight of a restore for frozen journals (ADR-194). It reads the merged W of the
      preflight of 17b (W17P-004). Its check lands before the call (18a), and its call in the
      restore in the commit of the call (18b, decision 91).
- [x] 18a. `config`: the check. The zone id of the header, H from the freeze frame, the apex from
      the staged `zone.toml` of that id, and the merged W from the staged merge. It reads the files
      alone, so a state root whose manager does not open is checked too.
      - Tests: each frozen journal, whole or with a damaged frame after its freeze, is refused where
        its H lies 2^31 - 1 or more behind the merged W. A zone whose apex changed while it was
        frozen is checked against the apex of its staged `zone.toml`, not an older name. A journal
        of a zone id that the staged configuration does not hold is not checked, and a later import
        over it is. A journal whose H does not read fails the restore, and names it. Each has its
        control inside the bound.
      - What it built. `config::frozen_past_restore` (`witness/restore_frozen.rs`) takes the state
        root, the `Unserved` of the revision that the restore puts back, the `WitnessPreflight` and
        the manager where one opens, and gives each `FrozenPastRestore` with its way out. For each
        zone of the operator of that revision, turned on or off, whose apex has a row after the
        restore, past the bound or not (R-BAT1-002), it reads `zones/<id>/updates.jnl`. A journal
        that ends in a freeze refuses where no thaw frame from H passes the row and the row is not
        behind H, the rule of task 9g (`zone::thaws_past`, and a row behind H passes, R-W9A-004).
        Its way out is the thaw of the zone before the restore. Where a damaged frame follows the
        freeze, the start stops the zone for its journal, so the way out is the cut with the server
        stopped, `settle-freeze --frozen-at H`, a start, the thaw and the restore (A-002). A journal
        that does not say whether a freeze stands refuses with its path, and names a cut or a remake
        where it does not read and the statement of its freeze state, each with the server stopped,
        before the restore (D14 of the plan of the batch): a header that does not read, the journal
        of another zone, marks out of order, a thawed reading of whole frames before a damaged one,
        which can be a freeze (A-003), and a thawed journal that a cut or a remake made without
        reading what it replaced, as the start reads it from the ledger (C-A001). Where no manager
        opens, nothing reads the ledger, so every whole thawed journal refuses: that fails safe.
        Nothing is checked where no witness stands after the restore. Tests
        (`witness/tests/restore_frozen.rs`): a whole and a damaged frozen journal refused at 2^31 -
        1, each with its way out, and taken at 2^31 - 2, at H and one behind H; a row past the
        bound, with the control of one at H; a damaged freeze frame and a cut that recorded
        `unread`, with the control of a whole thawed journal read with the manager, which refuses
        where no manager opens; the apex that the restored `zone.toml` names, with the old apex as
        the control; a zone id that the restored revision does not hold; and a journal that does not
        read, with the controls of no row, no witness and no journal. The four kinds of 18b and the
        state root whose manager does not open are tests of 18b, through `tadoru restore`.
- [x] 18b. `tadoru`, in the commit of the call: the restore runs the check of 18a under the lock
      with `--yes` before its mark, and its dry run says what `--yes` refuses. The call wired it:
      with `--yes`, the check runs after the preflight with the manager of `open_beside` where it
      opens, before the check of the frozen zones of the running configuration, so a warning that
      the restore goes on comes only where nothing refuses it. The dry run runs it on the copies,
      with a manager over the copy of the ledger, and leaves its zones out of the lines of the
      frozen preview. Its tests below come after the call, with the tests of 17f (B12 of the plan
      of the batch).
      - Tests: the restore fails before any change for each of the four kinds of frozen journal that
        a restore meets (held, orphan, damaged and waiting), one of them from a state root whose
        manager does not open, each with its control inside the bound.
      - What came after the call. `cli/tests/restore_frozen.rs` freezes `home-arpa` at 1 after
        the backup, as each kind: held; orphan, thawed, rolled back to the revision before the zone
        and its frozen journal put back by hand, since no command deletes a frozen zone; damaged,
        with 64 octets after the freeze; and waiting, a thaw whose append failed. The row of the
        apex lies 2^31 - 1 past 1. The dry run says that `--yes` refuses, and `--yes` refuses with
        the zone, before the mark, with the pointer, the journal and the config root as they were;
        the damaged one names the cut and `--frozen-at 1`. The orphan runs where the manager of the
        check does not open, through a hook of the tests (`restore_witness::NO_MANAGER`): in the
        binary that manager opens the ledger that the preflight opened just before it. The control,
        2^31 - 2 past 1: the held zone meets the refusal of a zone frozen here, and the others
        restore. `tests/witness_restore.rs` runs the held kind through the built binary, with the
        same control. Breaks run: no check with `--yes`, and a check only where the manager opens.
- [x] 19. What an operator sees (ADR-194).
      - The log lines, the health report, the five metrics, and `served_serial` and `first_serial`
        with the state of `GET /api/zones/{id}`.
      - `manual/zones.md`, `manual/troubleshooting.md` with the line of "What the guarantee covers",
        `manual/observability.md`, and `manual/api.md` generated again.
      - Tests: each line and each metric for one move and one stop, and the fields of the API. The
        manual tests pass.
      - Split in three commits, 19g to 19i, to keep each under its size.
- [x] 19a. `tadoru`: a damaged frozen journal that is an orphan says that the next start stops its
      zone, but neither the running revision nor the restored one holds that zone. Say what the
      start does with it. Found by the review of task 17g (R-W14-003).
      - What it built. The start after a restore runs the restored revision, so the words follow
        that revision, read from the manifest of the archive (`restored_zones` in `cli.rs`). Where
        it holds the zone, the line still says that the start stops the zone. Where it does not,
        the line says that the restore goes on, the journal stays, and a zone made again at that id
        stops, as the check of that generation stops a zone made again over a damaged journal. The
        dry run and the run with `--yes` take the line from one place (`frozen_lines`).
      - Test (`cli/tests/restore_frozen.rs`): a damaged frozen journal of a zone that neither
        revision holds, in the dry run and with `--yes`, with the journal still there after, and
        the control of an archive whose revision holds the zone. Break run: the words of a held
        zone for every damaged journal.
- [x] 19b. `tadoru`: where the dry run of a restore cannot write its scratch copies of the stores,
      for example on a full staging disk, it says that a refusal above stops `--yes`. But `--yes`
      makes no such copy and can go on. Say that the dry run could not judge the frozen journals.
      Found by the short check of task 17g (decision 105). The writes on the copies after the copy
      step are task 19c.
      - What it built. A scratch copy that cannot be written, its directory, its file or its
        bytes, and the place of the merge of the dry run, are `WitnessRestoreError::Scratch` in
        `config`. A file of the node that does not open, is not a regular file or does not read
        stays a `Store` refusal, since the run meets it too: the copy goes through `copy_bytes`,
        which tells a failed read from a failed write (A-19-002). The dry run prints the words of
        `Scratch` with no "with --yes" in front: it judged neither the serial witness nor the
        frozen journals, and `--yes` makes no such copy. `restore_witness::DryLedger` says what
        came of the copies (settled, refused or unwritten), and `frozen_preview` names each frozen
        journal from its file. Both lines name the staging directory, a folder under TMPDIR, and
        the way to make room, in one wording (A-19-004). A refusal named above still comes first.
      - Tests. `cli/tests/restore_frozen.rs`: an orphan journal where the dry run cannot write the
        copy of the ledger, and where it cannot write the copy of `serials.sqlite` alone, through a
        hook of the tests (`restore_witness::NO_ROOM`) that puts a file where a copy goes. Each
        gives the two lines with the place, none says that a refusal stops `--yes`, and `--yes`
        goes on. The control, with room, says that the restore goes on. `witness/tests/dry_runs.rs`:
        `copy_bytes` with an unreadable source and with `/dev/full` as the target, each the other's
        control; and a dry run with a file where its merge goes, with the control of room. Breaks
        run: the failed copy taken for a refusal of the witness; a copy that cannot be written read
        as a store of the node; every failure of the copy taken for the target; and the place of
        the merge given as a store of the node.
- [x] 19c. `config`: the dry run of a restore writes on its scratch copies after it makes them: the
      open of a copy of `control.sqlite`, which can make its `-shm` or migrate it, the settles, and
      the prune of the applied entries and of the quarantine. A full staging disk there still gives
      a `Store` or a `Settle` refusal, with "with --yes" in front, though the run with `--yes`
      writes none of them. Map an error of no room on a write to a copy (os error 28, and SQLite
      "database or disk is full") to `WitnessRestoreError::Scratch`. Found by the review of task
      19b (A-19-001).
      - What it built. `WitnessRestore::dry_run` passes each refusal of a write after the copies,
        the open of each copy of `control.sqlite` and every refusal of the preflight on the copies,
        through `on_copies` (`witness/restore.rs`). A `Store`, `Settle` or `Merge` whose cause says
        no room, by the words of the system "(os error 28)" or of SQLite "database or disk is
        full", becomes `Scratch`; every other error keeps its kind. `StoreError` holds its cause as
        text, so the words are the test. The preflight of the run writes on the stores of the node,
        and is not mapped. `tadoru` takes `Scratch` from there as it does from the copy, so its two
        lines name the staging directory.
      - Test (`witness/tests/dry_runs.rs`): a fault of the tests at each of the four steps (the open
        of the copy, the settle, and the two prunes), each with a real error: a write to
        `/dev/full`, a database of one page that cannot grow, and as the control an error of the
        disk (os error 5), which stays `Store` or `Settle`. No room at the settle of the preflight
        of the run stays `Settle`. Break run: map no write after the copies.
- [x] 19d. `tadoru`: the warnings of a restore over a whole frozen journal that no thaw takes, the
      orphan and the waiting thaw (`frozen_lines` in `cli.rs`), follow the running revision alone.
      Where the restored revision holds the zone of an orphan journal, the zone is served frozen at
      once after the restore, but the warning says only that a zone made again at that id is
      frozen. Task 19a fixed this for the damaged journal alone. Make the orphan and the waiting
      warnings follow the restored revision as well. Found by the review of task 19a, older than it.
      - What it built. `frozen_lines` takes the running revision with the classification
        (`classify`) and the restored revision with its zones (`Restored`, from the manifest). Where
        the restored revision holds the zone of an orphan, the warning says what the start after
        the restore does (`frozen_after`): it serves the zone frozen where the restored ledger
        holds the history of the journal, and else stops it as freeze-uncertain until `tadoru zone
        journal settle-freeze` states the freeze. Which of the two is not known before the restore,
        so the words name both (A-19CD-003: a first form said "frozen at once", and a start showed
        the stop where the archive was taken before the freeze). Else the journal stays for a zone
        made again at that id. A waiting thaw is in the record of the running revision, so it waits
        for the start only where the restore puts back that revision, with the words of before.
        Else the warning names the revision that the restore replaces, and goes on as for the
        orphan.
      - Test (`cli/tests/restore_frozen.rs`): the orphan and the waiting thaw, each with an archive
        taken after the freeze, one taken with the zone before the freeze, and one taken before the
        zone, in the dry run and with `--yes`, with the journal still frozen after. A start after
        the restore then serves the zone frozen at serial 1 and refuses an update as frozen where
        the archive came after the freeze, and stops the zone with the way out of `settle-freeze`
        and refuses an update as stopped where it came before. And the waiting thaw with an
        archive of the running revision itself, in the dry run. Break run: the words of the running
        revision alone.
- [x] 19e. `config` or `tadoru`: a restore with `--yes` of an archive of the running revision, while
      a thaw of that revision waits for the start, fails after its files: "the files are restored
      and the revision could not be recorded: ... a thaw of zone Z waits for the start to append
      it ... Restart the server". The mark of the restore stands, a run of the same archive fails
      the same way, and the mark refuses another archive, so no run of a restore finishes it. The
      dry run says that the thaw waits for the start and the restore goes on.
      Refuse such a restore before its mark, or let the revision of the restore pass a thaw of
      the revision that it puts back. Found by the test of task 19d, older than it. With it: the
      words of 19d decide that the restore puts back the running revision by its number alone,
      and numbers repeat, on one node after a restore of an older archive and across nodes, so
      they decide it from the record of that revision in the ledger that the restore puts in place
      (A-19CD-002).
      - What it built (decision 117, way A of the plan). `ConfigManager::unheld_thaws_of` (thaw.rs)
        gives each thaw of the record of a revision that the journals here do not hold, by
        `thaw_resolved`, with the freeze that its journal here ends in where the thaw follows it.
        `waiting_thaw_record` shares its loop, so the two read one rule. A missing journal holds no
        thaw. The restore runs it before its mark (`restore_witness::unheld_thaws`) with a manager
        over the journals here and the ledger that it puts in place: the ledger of the archive, or
        the one here where the archive carries none. With `--yes` it reads that ledger while it is
        open and before its close folds it, after the preflight of the witness and before the
        check of the frozen journals. The dry run reads the scratch copies, and says "with --yes,
        this restore is refused" and judges nothing after it. The way out: where the journal here
        ends in the freeze of the thaw and the running revision here waits for that thaw, start the
        server first; else restore an archive of a later revision. While the mark of an earlier run
        stands, the words say to keep the server stopped and not to delete the mark by hand. The
        failure after the files, which an older build reaches, says the same in place of the
        "Restart the server" of the write path. The 19d waiting line drops its comparison of
        numbers: a restored revision whose record holds the waiting thaw is refused before. The
        node that an older build stranded waits for the rescue of task 17j.
      - The review round (decision 118, ADR-321, R-19E-001, R-19E-002, A-19E-001 to 003). A thaw
        whose zone has no journal file here passes: `unheld_thaws_of` passes over it, and the
        revision of the restore, an `Adopt`, passes such a thaw (`no_waiting_thaw_for`, the one
        line in `command.rs`), so a new machine takes the archive and no thaw waits after it. Its
        start stops the zone as for any journal that is gone, until `settle-freeze` states its
        freeze, beside the fence of the witness of a restore onto a new machine.
        "Start the server first" now needs a start here to append this very thaw
        (`appends_at_start`: the running record holds the same thaw and marks, the journal ends in
        its freeze with no damaged frame, and the ledger knows nothing past it). Else the words
        give an archive of another revision, or a machine with no journal of the zone. Every
        refusal of the check stops the dry run, one with no zone too.
      - The new machine decided how wide the case was: an archive of a revision that a thaw made
        refused there even when it was taken after the thaw was appended on its node, since the
        record of the revision holds the thaw and no journal there holds it. Decision 118 then let
        such a machine take it (ADR-321).
      - Tests (`cli/tests/restore_frozen.rs`): on the node of a thaw that waits, the dry run and
        `--yes` refuse with the way of a start, with no mark and no file changed; on a new machine
        the same archive, and one taken after the append, restore, with no thaw that waits after,
        a change that lands, and a start that stops the zone for its journal that is gone; after a start, the archive restores on its node; a damaged
        frame after the freeze, and the thaw of another node at the same sequence and serial, give
        the words of another archive; a record of the restored revision that does not read stops
        the dry run before the frozen journals, with the control of one that reads; an archive of
        another node at the same revision number gives the words of a replaced revision; and a node
        that an older build stranded, through a hook that skips the check once, is told to stay
        stopped, after the files and on the run again. Breaks run: no check with `--yes`; the
        ledger here in place of the one that the restore puts in place; a missing journal taken as
        one that holds the thaw; the number comparison of 19d kept; the words of the write path
        after the files; the revision of a restore held to a thaw with no journal; the old test of
        the zone and the freeze alone for a start first; and the ledger of the dry run left settled
        after a refusal with no zone. Not run: a cut after the backup on the same node (case 3 of
        the plan).
- [x] 19f. `config`: "Start the server first" is not given where a start would append the thaw but
      the journal has an earlier freeze and thaw out of order before its matching last freeze:
      `unheld_thaws_of` also requires `reading.state()` to succeed, and `append_waiting_thaw`
      does not. The words then send the operator to another archive. Return the result of
      `appends_at_start` alone, and test that order, with the damaged and the foreign journal as
      controls. Found by the short check of task 19e (R-19E-002, it fails safe).
      - What it built. `unheld_thaws_of` gives, for each zone, the sequence of the freeze after
        which a start here appends the thaw, from `appends_at_start` alone, so the marks before the
        last freeze are not read, as the append does not read them.
      - Test (`cli/tests/restore_frozen.rs`): a node with two updates, a freeze and a thaw whose
        append fails, whose first transaction is then written again as a thaw with no freeze
        before it. The dry run and `--yes` say to start the server first and change nothing. After
        one start no thaw waits, and the archive meets only the refusal of the marks out of order,
        with its own way out. The damaged and the foreign journal of 19e are the controls. Break
        run: the order of the marks held too.
- [x] 19g. `state` and `tadoru`: the metrics of the store, below every writer: the failed writes,
      the time of each write with its sync in a histogram with bucket edges of its own, and the
      rows. `manual/observability.md`. Tests: a write that lands, one that fails before its commit,
      one that fails after it and one that is refused; the buckets of the exporter.
- [x] 19h. `config`: the counter of the moves, the gauge of the stops from the published reasons
      (a zone turned off left out), the warning of a spent arc at its line, at each start and at
      the read back after a failed write, a `SerialMove` included, and the copy of the serials of
      the rows, which a new view of the zones counts. `manual/observability.md`,
      `manual/troubleshooting.md` and `manual/zones.md`. Tests: the line and the counter of one
      move, the line, the gauge and the health report of one lost witness, a stopped zone turned
      off, a late recorder, the warning, and the word of each reason of a stop.
- [x] 19i. `api`: `served_serial` and `first_serial` of `GET /api/zones/{id}`, from the copy, with
      no lock of the witness. `manual/api.md` generated again. Tests: no witness, no row, a seeded
      row and a later serial, a fenced row, a row past the bound, a stub zone, and reads while a
      writer holds the witness.
- [x] 20. Benchmarks of the cost.
      - The update path at the 50th and the 99th percentile and its rate, with and without the sync
        of the witness, on an SSD and on an SD card where one is at hand.
      - A start with a store of 100,000 rows.
      - `docs/99-reference/benchmarks.md` records them with the commit hash.
      - What it built. Two ignored tests in `command/witness/tests/cost.rs`, and the section "What
        the serial witness costs" of the benchmark page. The sync is turned off through the seam
        `SerialWitness::lock_for_tests`, which only a build with debug assertions holds, so the
        comparison runs in a release build with them on; no switch was added. The disk of the
        machine is an EBS volume built on SSDs, and its figures count for the SSD part, named as
        such (decision 153, the maintainer, 2026-11-04). No SD card is at hand.
        `99-reference/manual-tests.md` holds what is left: the SD card, a local SSD, and a cold
        start after a reboot on both.

## Testing

- **A start with nothing changed moves no serial.** A server with a static zone, a dynamic zone with
  three journal transactions, a zone with an `$INCLUDE` and a frozen zone stops and starts. Each SOA
  keeps its serial. The witness holds the same rows, no journal holds a new frame, and
  `control.sqlite` holds no new revision.
- **A restored zone serves past what it served.** A zone backed up at serial 100 serves 105, and the
  server restores the archive. `dig soa` answers 106 at once, by the scheme `increment`.
- **A restore onto a new machine waits for a person.** The same archive restored onto an empty state
  root answers SERVFAIL for the SOA of each restored zone, until `tadoru zone witness accept` or
  `raise`.
- **The bound stops.** A zone whose first serial is 1 and whose next move reaches 2^31 + 1 answers
  SERVFAIL with the reason `witness-bound`, and `reset` lifts it.
- **A move that cannot be made serves nothing.** A frozen zone behind its row answers SERVFAIL to an
  SOA query, and serves again after `thaw --serial-bump`.
- **An uncertain freeze holds.** A remade journal whose old journal did not read stops its zone with
  `freeze-uncertain`, and neither a `SerialMove` nor a cut lifts it.
- **A statement settles it.** `tadoru zone journal settle-freeze <id> --not-frozen`, with the server
  stopped, records its row in the ledger, and the next start serves the zone. `--frozen-at` with the
  head serial serves it frozen.
- **A hand edit gets its serial.** An edit that changes one record and keeps the serial serves the
  next serial, and the file of the configuration root holds it.
- **A zone made again counts from its apex.** A zone of `home.arpa` served 40 and was deleted. A new
  zone of `home.arpa` under another id serves 41.
- **The 2^31 case moves.** A static zone and a dynamic zone, each exactly 2^31 from its row, move
  past the row, the dynamic one by a plan of several steps.
- **A lost witness stops the zones.** A deleted `serials.sqlite` stops every zone of the operator. A
  `raise` of one apex lifts that zone alone, and `accept` lifts the rest that serve.
- **A failed write changes nothing.** A write that fails through the seam refuses an update with
  SERVFAIL, and the zone keeps its old serial and records.
- **The transfer half** of the test of Decision 12 lands with `02-axfr.md`: a restored zone
  transfers with the moved serial.

## References

- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial number arithmetic, and why its
  order holds over half the space alone.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5 - how a secondary follows
  a serial.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.3.13 - the SOA record and its
  serial.
- [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) section 3.6 - the serial of an update.
- [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) section 3.2 - one serial, one set of
  records.
- [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) - IXFR, which depends on that rule.
- `09-authoritative-zones/08-zone-defaults.md` - the schemes of a serial, and the rollback rule with
  its case B.
- `09-authoritative-zones/06-freeze-thaw.md` - the hand edit, the freeze, `--serial-bump`, and the
  parked typed witness of a freeze.
- `09-authoritative-zones/05-dynamic-updates.md` - the journal, the cut and the remake.
- `03-config-store-and-api/14-backup-restore.md` - what a backup carries and what a restore does.
- `00-project/05-storage-layout.md` - the files of the state root.
- ADR-005, ADR-007, ADR-012, ADR-022, ADR-037, ADR-068, ADR-069, ADR-070, ADR-075, ADR-079, ADR-082,
  ADR-095 Decisions 6 and 12, ADR-156, ADR-170, ADR-172, ADR-191, ADR-194, ADR-198 and ADR-300.
