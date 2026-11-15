# Incremental Zone Transfer (IXFR)

Tracked in [#501](https://github.com/bitcldr/tadoru/issues/501).

## What

This server answers an IXFR query with the changes since the serial of the client. That is an
incremental zone transfer, IXFR ([RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995)). Where
it holds no changes from that serial, it sends the whole zone.

The changes come from what a zone publishes while the server runs. Each change that a zone
publishes becomes one difference sequence, which the server keeps in memory beside the zone. The
writers are the journal writers of phase 09, such as an update of RFC 2136, and the generations,
such as a hand edit. A start begins with no differences.

This feature also teaches the reader of a transfer (`02-axfr.md`) the incremental form. And it
answers an IXFR over UDP with the SOA record alone. That answer tells the client to ask again over
TCP.

The design holds for one node. A cluster sends the whole zone for every IXFR until phase 14
replicates the serial and the digest of each change ("One node").

## Why

- `02-axfr.md` answers each IXFR behind the serial of the zone with the whole zone. A zone that DHCP
  updates every few minutes then costs each secondary the whole zone at each change.
- BIND asks for IXFR first, by default, as a secondary. NOTIFY (`04-notify.md`) makes a secondary
  ask at each change. Without incremental answers, each change costs the size of the zone, times the
  number of secondaries.
- The first exit criterion of the phase is a BIND secondary that stays in sync through AXFR, IXFR
  and NOTIFY.

## Spec

### The query (RFC 1995 section 3)

An IXFR query is a standard query of type IXFR (251) for the apex of the zone. Its authority
section holds one SOA record: the version of the zone that the client holds. Only its serial
matters to the server. `02-axfr.md` already checks the shape: exactly one SOA, at the name of the
question.

### The three forms of an answer (RFC 1995 sections 2 and 4)

| Form        | When                                          | What the answer holds                                  |
| ----------- | --------------------------------------------- | ------------------------------------------------------ |
| Current     | The client holds the serial of the server, or a newer one | One SOA record: the current version of the server |
| Whole       | The server holds no changes from the serial of the client | The form of AXFR: the SOA, every record, the SOA again. The question keeps the type IXFR |
| Incremental | The server holds the changes                  | The current SOA, then one or more difference sequences, then the current SOA again |

A difference sequence is one change of the zone, from one serial to the next (section 4):

1. The SOA record of the older version.
2. The records that the change deleted.
3. The SOA record of the newer version.
4. The records that the change added.

The rules of the incremental form:

- The sequences come oldest first, newest last. The first one starts at the serial of the client.
  Each next one starts where the one before ended, and the last one ends at the current serial.
- So an incremental answer begins with two SOA records: the current SOA, then the SOA of the client.
  A whole answer begins with the SOA and then a record that is not an SOA. A client tells the two
  forms apart that way.
- A changed record is a deletion of the old record and an addition of the new one.
- A record set can be partial: where one record of a set changes, only that record goes.
- A client replaces its copy only after it has read every difference whole.

### Purging and condensation (RFC 1995 sections 5 and 6)

- A server can drop old versions at any time. The RFC recommends to drop them where the
  incremental answer gets longer than the whole zone. So the storage stays at most twice the zone.
- A server can also drop versions older than the expire time of the SOA.
- A server can condense several sequences into one, and so drop the versions between them. A client
  cannot see it. A client that moves between two servers that condense in different ways then holds
  a serial that the other server does not know.
- A server that gets an IXFR for a serial it does not know sends the whole zone. It never answers
  with an error for that.

### IXFR over UDP (RFC 1995 section 2)

A client can send an IXFR over UDP first. The server can answer over UDP where the whole answer fits
in one message. Where it does not fit, the answer is the current SOA alone, and the client asks again
over TCP.

### Stable storage (RFC 1995 section 2)

A change goes to stable storage before any answer, IXFR or AXFR, sends it. Else a crash can leave a
secondary with data that the server lost.

### The expire time (RFC 1035 section 3.3.13, RFC 1034 section 4.3.5)

The EXPIRE field of the SOA is the time after which a secondary that cannot reach its primary stops
answering for the zone. After that time, no secondary still serves a copy that it took before.

### Serials (RFC 1982)

A serial is a 32-bit number in a circle. S2 is ahead of S1 where S2 minus S1, modulo 2^32, is
between 1 and 2^31 - 1. A distance of exactly 2^31 has no order. `is_ahead` holds the rule.
`01-serial-witness.md` keeps every serial that an apex serves on an arc shorter than 2^31 from its
first serial. On that arc, the order is total.

## Design

### What lands here, and what waits

| Part                                                                      | Feature                      |
| ------------------------------------------------------------------------- | ---------------------------- |
| The difference of two versions of a zone, `Zone::difference`              | This one                     |
| The differences of each zone, kept at each publish, under a total budget  | This one                     |
| The whole-zone time after a new history, in the witness store             | This one                     |
| The incremental answer over TCP, and the SOA over UDP                     | This one                     |
| The incremental form of the reader, with its fuzz target                  | This one                     |
| The BIND secondary test over IXFR                                         | This one                     |
| The modes of the reader, its empty messages and its end of stream (ADR-196) | `02-axfr.md`                 |
| The column `max_expire`, the table `quarantine` and the flag `--max-expire` | `01-serial-witness.md`, tasks 5a, 6a, 13 and 17 |
| The client exchange: UDP first, then TCP, then AXFR where IXFR fails      | `09-secondary-zone-types.md` |
| The apply of differences to the copy of a secondary, and its atomic load  | `09-secondary-zone-types.md` |
| Whether a secondary keeps differences, to serve IXFR of its own           | `09-secondary-zone-types.md` |
| A signature on each message                                               | `05-tsig.md`                 |
| IXFR over TLS and QUIC                                                    | `06-xfr-over-tls-quic.md`    |
| The records that signing makes, in a difference                           | Phase 13                     |
| Incremental answers in a cluster                                          | Phase 14                     |

Incremental answers stay off until the task that opens them ("The gate"). Each task before it lands
code that runs in tests alone. The BIND test and the fuzz campaign run in this file. The feature
needs `01-serial-witness.md` and `02-axfr.md` done.

### The crates

No crate is added, and no dependency rule changes.

| Crate       | Gains                                                                                   |
| ----------- | --------------------------------------------------------------------------------------- |
| `dns-proto` | `transfer::Difference`, and the incremental form of `Reader`                            |
| `zone`      | `Zone::difference`, `Owners`, `DifferenceError`, `Differences`, `Zones::with_published`, `Publish`, `Fresh`, and the test helper `testing::apply_strict` |
| `state`     | Nothing in this file. `01-serial-witness.md` builds `max_expire` and `quarantine`       |
| `config`    | The `Publish` of each publish (`command/lists.rs`), the switch `DifferenceLists`, and the whole-zone time of each apex |
| `pipeline`  | The kind `IxfrIncremental` of a `Transfer`, the IXFR answer over UDP, the gate `Settings::ixfr`, and the metrics |
| `tadoru`    | The gate set for one node. `01-serial-witness.md` builds `--max-expire`                 |

`dns-proto` stays the wire format with no IO. `is_ahead` moves to `dns-proto` in the reader task of
`02-axfr.md`, because the reader compares serials (ADR-196). `zone::is_ahead` stays as a re-export.

`pipeline` never reads a journal or a file. It reads the differences that `config` published beside
each zone, as it reads the zones (`01-architecture.md`). `server` does not change: the TCP loop of
02 writes the messages of any `Transfer`.

### One node

The differences rest on one rule: a client at serial C holds the content that this server served
at C. The serial witness holds that rule for one node (ADR-194). It is not replicated:
`01-serial-witness.md` says that two nodes can serve one content under two serials, and one serial
with two contents. A secondary that moves between two such nodes can then get from node B a
difference that it applies to the content of node A. It then holds a zone that no version had.

So incremental answers are for one node. `pipeline::Settings::ixfr` carries the choice:

```rust
pub enum Ixfr {
    /// Every IXFR gets the answers of `02-axfr.md`: the whole zone, or one SOA over TCP.
    Whole,
    /// The answers of this file.
    Incremental,
}
```

The default is `Whole`. The task that opens this feature sets `Incremental` for a server of one
node. A cluster keeps `Whole` until phase 14 carries the chosen apex, serial and digest of each
change in the replicated command. Then one serial names one content on every node, and phase 14
can open it. `14-clustering/00-phase.md` holds that duty.

### The differences of a zone

`Differences` is the list of difference sequences that a zone can send, oldest first. Each one is a
`dns_proto::transfer::Difference`. The last one ends at the SOA of the zone.

```rust
/// One difference sequence of RFC 1995 section 4: one change of a zone, from one serial to the next.
pub struct Difference {
    older: Record<'static>,  // the SOA of the older version
    newer: Record<'static>,  // the SOA of the newer version
    deleted: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
    older_serial: u32,
    newer_serial: u32,
    cuts: Vec<Name<'static>>, // the owners below the apex of its NS and DS records
}

/// The differences that a zone can send, oldest first, the last one ending at `soa`.
pub struct Differences {
    soa: Record<'static>,       // the SOA record of the zone, in full
    digest: ContentDigest,      // the digest of the zone (`01-serial-witness.md`)
    whole_octets: usize,        // the octets of the records of a whole answer
    octets: usize,              // the octets of the records of every difference
    span: u64,                  // the sum of the steps of the list, from each older serial to its newer one
    heap: usize,                // the memory of the list, by `heap_size`
    list: Box<[Arc<Difference>]>,
}
```

The list is a boxed slice, not a `VecDeque` as the plan first had it. Each change builds a new
list anyway, because the set of zones before it still shares the old one, so a `VecDeque` gains
nothing. A boxed slice holds exactly its length, so `heap_size` counts it exactly.

- `Difference::new` is the one way to make a difference. It gives a `transfer::SequenceError`, in
  this order: a record that is not an SOA as `older` or `newer` (`NotSoa`), an SOA of a class other
  than IN (`Class`), two SOA records at two owners (`TwoOwners`), and a `newer` that is not ahead of
  `older` (`NotAhead`). Then, for each record of the deleted list and then of the added list: a
  class other than IN (`Class`), an owner outside the apex (`OutOfZone`), a type that holds no
  data, as the reader holds it (`NotData`: 0, 65535, OPT, or 128 to 255), an SOA record
  (`SoaInList`), and a record twice in its list (`Twice`). Two records are one where their owner,
  type, class and data match in canonical form, without the TTL, as the reader drops copies. One
  record in both lists is a change, and is legal. So every `Difference` is a value that the reader
  can give. The error is not named `DifferenceError`, because `zone::DifferenceError` names the
  errors of `Zone::difference`.
- `older()`, `newer()`, `older_serial()` and `newer_serial()` take the words of RFC 1995 section 4,
  "the older SOA" and "the newer SOA". A method `from_serial(&self)` breaks a lint of clippy.
- `Difference::records()` gives the records in the order of RFC 1995: `older`, the deleted records,
  `newer`, the added records. `Difference::wire_len()` is the sum of their wire lengths,
  uncompressed. It takes the name that `Record`, `Name` and `RData` give the same count.
- `Difference::cuts()` gives the owners below the apex of the NS and DS records of both lists, each
  once, in the case and the order of its first record. The second guard of the pipeline reads it
  ("The decision in the pipeline").
- `Difference::heap_size()` is the memory that the difference holds, by the rule of the cache. Each
  record counts its size in place and the `heap_size` of its name and its data. The value adds its
  own size and the capacity of its two lists and of its cuts. A benchmark checks it against the
  allocator.
- `Difference::heap_bound()` is the upper bound of `Record::heap_bound`: each block at its
  capacity, rounded as the allocator rounds it. `RETAINED_BUDGET` must not undercount, and
  `heap_size` undercounts, so task 13 charges a transfer by `heap_bound`. Like
  `Record::heap_bound`, it leaves out the value itself. So task 13 charges the slots of the
  `Vec<Arc<Difference>>` and the block of each `Arc` apart.
- `whole_octets` counts the records that a whole answer sends: the SOA twice, and every other record
  of `Zone::transferable` once, each by its wire length, uncompressed.
- `Differences::since(&self, serial)` gives the differences from the one that starts at `serial` to
  the end, or `None`. The older serials lie in order on an arc shorter than 2^31, so a binary search
  by the distance from the oldest older serial finds it.
- Each `Difference` sits in an `Arc`, so a new list copies at most 1,000 pointers, and no record.

A list is set only by `Zones::with_published` ("One atomic publish"). Every other code builds an
empty list or reads one.

The list lives beside the zone, in `Zones`, by `ZoneId`, with the digest of the zone. It is not a
field of `Zone`, for two reasons. `Zone` compares equal by its records and its states, and `config`
compares two revisions that way. And a transfer of differences needs no `Arc<Zone>`.

### The difference of two versions (`Zone::difference`)

```rust
pub enum Owners<'a> {
    /// Every owner of both versions.
    All,
    /// Only these owners, and the apex. A record changes nowhere else.
    Of(&'a [Name<'static>]),
}

pub enum DifferenceError {
    /// The two versions have other apexes.
    OtherApex,
    /// One version is stopped, and holds no record, not even its SOA.
    Stopped,
    /// The serial of `after` is not ahead of this one.
    NotAhead,
    /// The difference passed `limit` octets, and the walk stopped there.
    TooLarge,
    /// `Difference::new` refused the parts. No two versions that compiled reach it.
    Sequence(SequenceError),
}

impl Zone {
    /// The change from this version to `after`, at `owners`, of `limit` octets at most.
    pub fn difference(&self, after: &Zone, owners: Owners<'_>, limit: usize)
        -> Result<Difference, DifferenceError>;
}
```

The difference compares the records of `Zone::transferable` at each owner, in both versions:

- A record of the version before that the version after does not hold is deleted. A record of the
  version after that the version before does not hold is added.
- Two records are one where their wire forms match, with the case of each name and the lifetime.
  So a change of a lifetime, or of the case of a name, is a deletion and an addition. A transfer
  keeps the case of a name (RFC 5936 section 3.4).
- The SOA records are `older` and `newer`, and in no list.
- What `Zone::transferable` leaves out is in no difference: a record turned off with `;off`, an
  ANAME, and the time of aging.
- The walk stops as soon as the difference passes `limit`, the octets that the list can still take.
  So a large edit costs the walk up to the bound, and no more, beside a fixed 128 KiB at most for
  the two buffers of its comparison ("What the walk allocates").
- The checks come in this order: the same apex (`OtherApex`), an SOA record in both versions
  (`Stopped`), the serial ahead (`NotAhead`), the walk within the limit (`TooLarge`), and the rules
  of `Difference::new` (`Sequence`). The variants `Stopped` and `Sequence` came with the plan of
  the task: `Zone::difference` is public and must not panic, and a stopped version holds no SOA
  record. Each set of a zone holds each record once, so `Sequence` is never met. The fuzz target
  `zone_differences` holds that.
- Each list is in canonical DNS order (RFC 4034 section 6.1). So two walks of one pair give one
  difference, whatever the order of the maps of the zones, and `Owners::Of` compares with
  `Owners::All`.
- `Owners::Of` walks the apex too, where the SOA changes.

**What the walk allocates** (IX2P-003 of the plan pass, R-IX5-001 of its review). The walk makes two
passes. The first counts the records of the difference and their octets, and keeps none. Only
where the difference fits the limit does the second keep them, in lists of exactly their counts,
which then sort in place. In each pass the records of each owner compare in place. The records that
both versions start with, and end with, in one exact form cost nothing, so one change in a large set
leaves a middle of one record. A middle with one empty side is deleted or added whole. Where both
sides hold at most 32 records, each record is looked for on the other side, with no index. A larger
middle goes into an index of 8 octets a record. The walk charges that index against `limit` before
it builds it and beside each record that it finds there, and gives the charge back after that
owner. So the limit is exact but for such an owner, where it is the difference and the index. A walk
that stops with `TooLarge` holds at most one index. A walk that gives a difference holds it, one
index, and the check of `Difference::new`, which keeps the identity of each record while it runs.
`tests/difference_memory.rs` holds both, by the peak of a child process: one change in a set of
99,000 records, a new lifetime of the whole set at a small limit, an addition of 50,000 records at
exactly its limit and one octet below, and a block of 1,000 retimed records at exactly its octets
and its index and one octet below. A walk at its limit holds at most twice the memory of the
difference and its index, and one octet below it holds nothing but the index. Beside what it
charges, a walk holds two buffers that a comparison writes the data of two records into, each of
the longest data that it compared, at most 65,535 octets: 128 KiB at most, whatever the zone. A
test of thirty records of 60,000 octets of data each, which do not change, holds the walk to those
buffers and 32 KiB (R-IX5-001 of the review, its short check). A walk of `Owners::Of` also holds
the key of each owner that it is given, outside the limit, built once before both passes and then
sorted and deduped: at most 254 octets each, so about the octets of the owners given, some 25 MiB
for 100,000 owners. The change of a journal command holds those owners already (R-IX9A-001 and
R-IX10-001 of the review of task 9a).

`Owners::Of` is the cheap path of a journal command. It is exact, for one reason. Every record of
`Zone::holds` is a record that a writer put in a set: the records of a name, the NS and DS sets of a
cut, and the glue. The compile of a zone refuses a record below a cut that no NS set names
(`ZoneError::BelowCut`), and drops none. A cut that an update adds or removes moves records between
the names, the cuts and the glue, and keeps the transferable set. So a change of records moves the
transferable set only at the owners of the records of the change. A property test holds
`Owners::Of` equal to `Owners::All`, with cases that make and remove a cut.

The difference reads the two versions, not the flags of a journal frame. A frame can add a record
that changes nothing a transfer sends: a record held off, or a record that the zone serves as
written, whose time of aging the frame sets (`zone::replay`). The flags alone cannot tell those from
a new record. The two versions can.

### The strict apply of a test (`zone::testing::apply_strict`)

Every test of a difference applies it with one helper, behind the feature `test-support` in a
build with debug assertions, as `tadoru/tests/hook_gates.rs` holds every test hook:

- It refuses a deletion of a record that the set does not hold, and an addition of a record that the
  set already holds.
- It checks that the deleted records lie in the set before and not in the set after, and that the
  added ones lie in the set after and not in the set before.

The set is `testing::Secondary`: the copy that a secondary holds, built from a zone with
`Secondary::of`. It holds each record of `Zone::transferable` by its identity (the owner in any
case, the type and the canonical data), with its exact form. A deletion, the older SOA included,
needs the exact form held, else `StrictError::Missing`. An addition, the newer SOA included, needs
the identity absent, else `StrictError::Present`. So an addition of a record that the copy holds in
another case or at another lifetime is refused, as a secondary refuses it. A new lifetime is legal,
because the deletion runs first. The two checks above then run by exact form, else
`StrictError::Kept`. `apply_strict(&copy, differences)` takes any iterator of `&Difference`, so it
reads a live list and the `Vec<Difference>` of `Transferred::Incremental` alike. The plan of the
task chose the two levels: a copy by exact form alone lets a difference add `WWW A` beside
`www A`.

The property tests of `Zone::difference`, the fuzz target `zone_differences` and the tests of the
pipeline all use it. A set apply that takes a deletion of a missing record lets a wrong difference
pass, so no test uses a set apply.

### One atomic publish (`Zones::with_published`)

The list of a zone changes only together with the zone, in one call:

```rust
pub struct Published<'a> {
    pub id: &'a ZoneId,
    pub how: Publish<'a>,
}

pub enum Publish<'a> {
    /// The publish of a journal command onto a zone that serves: an update, a change of records,
    /// an ACME record, the aging sweep.
    Journal { owners: &'a [Name<'static>] },
    /// A generation that changes the zone: a hand edit, a `PATCH`, an import, a thaw, a rollback.
    Generation,
    /// A publish that starts the list empty, whatever the zone before.
    Fresh(Fresh),
}

pub enum Fresh { Start, ServedNothing, Move, WholeZoneTime }

impl Zones {
    pub fn with_published(&self, before: &Zones, published: &[Published<'_>])
        -> Result<Publishing, PublishError>;
}
```

`self` is the set after, built and checked by any setter: `with_zone` on the journal path, the
check of a generation, the start (ADR-311). `before` is the set that serves now. The call decides
the list of each zone that `published` names, gives the set with those lists in
`Publishing::zones`, and names each list that started empty with its reason in
`Publishing::emptied`. A zone that it does not name keeps what `self` holds for it, but for the
total budget, which the call runs at its end over every list of the set ("The bounds"). A publish of a
zone that `self` does not hold as an operator's zone, or of one zone twice, is refused whole with
`PublishError`, before any list changes (IX2P-002 of the plan pass). The call computes the digest of
each zone after itself, but where the zone after is the zone before, the same `Arc` (IX2P-001). The
design first gave the call one zone, which it put in place through `with_zone`. That cannot publish
a generation, which can add, drop and change many zones at once.

`with_published` decides the list from the zone that `before` holds at the id, the zone before.
The zone before served where it is turned on, not stopped, and at the same apex. A frozen zone
serves. The rules, in this order of precedence:

0. A zone after that does not serve, stopped or turned off: no list.
1. `Fresh(_)`: an empty list at the new SOA.
2. No zone before, one that did not serve, or no list beside it: an empty list, with the reason
   `served-nothing`. One at another apex: an empty list, with the reason `apex`.
3. The same SOA record and the same digest as the list: the list as it is.
4. The same serial with another SOA record or another digest: an empty list, and a warning line. The
   witness never lets one through (`01-serial-witness.md`).
5. `Journal`: the list before, with `before.difference(after, Owners::Of(owners), limit)`.
6. `Generation`: the list before, with `before.difference(after, Owners::All, limit)`.
7. A `DifferenceError` of either: an empty list. `TooLarge`, and a difference past the room of the
   list, give the reason `bound`, and any other the reason `refused`. The limit of the walk is the
   room of a list that holds the new difference alone: the octets of a whole answer of the zone
   after, less its SOA twice. A journal publish counts those octets from the list before and the
   records at its owners, and a generation from one pass over the zone after.
8. Then the bounds of the zone, and then the total budget ("The bounds").

Every other setter of `Zones` that replaces or stops a zone drops its list: `with_zone`,
`with_zones`, `with_zones_from` and `with_stopped`. `with_frozen` keeps it, because a freeze changes
no record. A zone that leaves the set takes its list with it. So no path keeps a stale list.

The lists sit in a private field of `Zones`, by `ZoneId`, each behind an `Arc`, so a set built for
one change shares the list of each zone that it leaves alone. A set that `Zones::new`,
`Zones::unchecked` and `UncheckedZones::check` build has no list: a generation, a start and a check
build one so. `Zones::differences(zone)` reads the list beside a zone, through the zone that the
set holds and not through its id. A zone that this build serves itself never has one, even where an
operator's zone carries its id, and neither has a zone of another set (C-001 of the review).

The decision in the pipeline checks the list again, by the zone itself and its SOA: the list comes
through `Zones::differences`, for that very zone, and its SOA must equal the SOA record of the zone
in full ("The decision in the pipeline", ADR-318). It does not compute the digest again. Each list
carries the digest of its zone: `with_published` computes it from that zone, and `with_frozen`,
which gives a frozen zone a new `Arc`, keeps the list because a freeze changes no record.

### Each publish, and its `Publish`

`config` names the `Publish` at each publish. `Owners::Of` comes from one path alone: the publish of
the command applier after the append of a journal command onto a zone that serves. Every caller of
`ConfigManager::serve_gate` has its own row (`01-serial-witness.md`):

| Path                                                                  | `Publish`                 |
| --------------------------------------------------------------------- | ------------------------- |
| The command applier, after the append of a journal command onto a zone that serves | `Journal`, with the owners of the records of its frames |
| A change of times alone, at an equal serial                           | `Journal`. Rule 3 keeps the list. No writer of the applier makes one yet: the aging sweep of A6b will |
| The serve gate at the start, for each zone, and the first generation of a process | `Fresh(Start)` |
| The serve gate of a generation, for a zone whose content changed      | `Generation`. Rule 2 empties the list where the zone before did not serve |
| The serve gate of a generation, for a zone turned on                  | `Generation`. Rule 2 empties the list with `served-nothing`, as `Fresh(ServedNothing)` would |
| The serve gate of a thaw                                              | `Generation`. A thaw with no edit keeps its serial and the list, with `--serial-bump` too |
| The settle of an owed result of a change of records (ADR-095, ADR-170) | It wakes a waiting move, which lands as a `SerialMove` (`Fresh(Move)`) or as the lift of the wait (`Fresh(ServedNothing)`). The zone before was stopped |
| A stop of ADR-170 and ADR-172                                         | No path lifts one inside the process (W8-007 of `01-serial-witness.md`). The zone leaves and comes back through a later generation, where rule 2 empties the list, or a start |
| The serve gate of a `SerialMove` that lands                           | `Fresh(Move)`, always     |
| A generation that leaves the records of the zone as they were, a checkpoint included | `Generation`. Rule 3 keeps the list |
| A freeze                                                              | `Zones::with_frozen`, which keeps the list |
| Any publish of an apex inside its whole-zone time                     | `Fresh(WholeZoneTime)`, before every row above, `Move` included |
| A stop, a zone deleted, a zone turned off                             | `with_stopped`, or the zone leaves: no list |

The whole-zone time wins over `Move` too (IX5P-001 of the plan pass of task 11). Both empty the
list, but only `WholeZoneTime` sends the whole zone to a client at the serial of the zone or ahead
of it, and a new history can reuse that serial. Outside a whole-zone time, a `SerialMove` is
`Fresh(Move)` whatever the zone before. Its middle serials never served, and a
middle serial can land on a serial that the apex served with other content (`01-serial-witness.md`,
"How a serial moves"). No difference starts at, ends at or crosses a
middle serial, because the list starts empty at N. A client at the serial of a middle step holds no
older serial of the list, and gets the whole zone.

`with_published` computes the digest of each zone after itself, as ADR-311 decides, but where the
zone after is the zone before, the same `Arc`. So each publish computes the digest once beside the
one that `01-serial-witness.md` computes for the witness, which task 19 measures (C-002 of the
review). A generation walks every owner up to the bound. A benchmark measures that walk, and
how long it holds the lock of the publish ("Tasks").

**How `config` names them, as built** (task 9a, ADR-316). One helper, `ConfigManager::with_lists`
in `command/lists.rs`, decides the lists of each publish. Its caller says what the publish is, and
the helper names a `Publish` for every operator's zone of the set after. It reads the set that
serves now from `Live`, under the lock of the applier, which every publish of zones holds, so that
set is the one that the publish replaces.

- **The journal path**, `apply_update` and the admission of a change of records (task 9b),
  decides after `set_with`, before the journal, the row of the witness and the append. A panic there writes nothing, and a failure after it publishes nothing.
  `serve_append` publishes the set that it was given.
- **The zone of the command** is `Journal`, with `Change::owners`, only where the zone that serves
  is the zone that the change was applied to (pointer equality). The helper builds the owners only
  after it knows that it decides lists, so the switch `Off` costs nothing (R-IX9-001). Else it is `Generation`, which is
  exact for any two versions. Under the lock of the applier the two are always one.
- **The start** (task 9c): `replay_and_publish` names `Start` for every zone, just before its
  publish, so each list starts empty at the head that the start replays.
- **A generation** (task 10a): `apply_named` names `Generation` for every zone, after the stops of
  the process took the zones that they hold, just before `publish_after`. A zone turned on, or one
  that a stop held until it left and came back, gets its empty list from rule 2. The first
  generation of a process, which the reconcile of the start publishes onto nothing, names `Start`.
  A thaw with `--serial-bump` and no edit moves no serial, because the bump moves only records that
  changed, so the difference of the SOA alone needs a serial written ahead (IX3P-003 of the plan
  pass first named the bump for it).
- **Every other zone** is `Generation` (ADR-316). It is the zone that serves, the same `Arc`, so
  rule 3 keeps its list at the cost of two SOA records compared. `set_with` puts a held zone back
  with `with_zones_from`, which drops its list, and a held zone whose head did not settle still
  serves. With one `Published`, as ADR-311 forecast, that zone lost its list at each journal
  command of another zone.

The lines of the lists that start empty go out once the publish of their set lands: the helper
gives them with the set, and the caller logs them after its publish. A publish that fails after
its lists were decided logs nothing (R-IX9A-004).

The switch `DifferenceLists` is `Off` by default. Then the helper does nothing, and no list exists.
Task 15b turns it on with `Settings::ixfr`, so each task before it runs in tests alone, and a
cluster pays for no list that it never sends.

### The witness rules

`01-serial-witness.md` holds two rules for each apex: its serial never goes behind one that it
served, and one serial never names two contents. Both hold inside half the serial space from its
first serial. The differences rest on those rules, and add their own:

1. **Each difference goes from a served serial to the next served serial.** `with_published` adds a
   difference only where the zone before served and the zone after serves. Both are versions that
   the query path held. The witness took the serial and the digest of each one before its publish
   (step 3 of a writer). So no difference starts or ends at a serial that the witness does not
   cover.
2. **Nothing crosses a serial that did not serve.** Each publish of a zone that served nothing, and
   each `SerialMove`, empties the list. A difference never chains across such a gap.
3. **One serial names one content.** Inside one process, each served serial is one `Arc<Zone>`.
   Across the processes of one node, the witness holds the rule. So a client at serial C holds the
   content that this node served at C, and the difference from C applies to it.
4. **The arc.** Each difference moves ahead, and every serial of the list lies between the first
   serial of the apex and the serial of the zone. That arc is shorter than 2^31, so the order of
   `since` is total, and a client at a distance of 2^31 never matches.
5. **A new history waits for the expire time, and for a serial ahead of its old serials** ("The
   whole-zone time", ADR-322).

A client can hold a serial that this node never served: from another primary, from another node,
or from an older history of the apex. Rule 5 covers the older history. A serial of another primary
or node is no older serial of the list where its number differs. Where its number is equal, the
difference applies to another content. `manual/zones.md` says so: one zone has one primary, and a
cluster sends whole zones ("One node").

### The whole-zone time

Four commands start a new history of an apex: `tadoru zone witness reset`, `accept` and `raise`, and
the recovery from a lost witness, which needs `accept` or `raise`. After one of them, a serial of
the new history can reuse the number of a serial of the old one. A secondary that was cut off still
holds the old content under that number. A difference from that serial then applies to the wrong
content.

So after such a command, the apex sends the whole zone for every IXFR until two bounds pass. The
first is a deadline: the time of the command plus the largest SOA EXPIRE that the apex ever served.
By then, every secondary that stayed cut off dropped its copy (RFC 1034 section 4.3.5). The second
is a serial: the zone serves a serial ahead of every serial that a secondary can still hold of the
old history (ADR-322). A secondary that can reach this node, or one that comes back before the
deadline, checks the SOA, finds a serial equal to its own or behind it, keeps its old content, and
restarts its timers, so no deadline bounds its copy (IX5P-005, IX14B-P-001). Then the apex starts a
fresh list.

**The old serials** (ADR-322, decisions 120 and 121). Each quarantine row holds an arc of serials,
from `old_first` forward to `old_last` by RFC 1982 steps, written `A..B`. It holds every serial that
a secondary can still hold of the old histories of the apex. The arc from 1 to 0 holds every serial.

| Command                                        | The arc that it writes                          |
| ---------------------------------------------- | ----------------------------------------------- |
| `reset` with a zone, of a covered row          | The shortest arc that holds the arc that stands and the first and last serial of the row |
| `reset` with no zone, of a covered row         | The same, from the row that it deletes          |
| `reset` of a row that is not covered           | Every serial                                    |
| `accept`                                       | Every serial                                    |
| `raise` with no statement                      | Every serial                                    |
| `raise <apex> <serial> --old-serials A..B`     | `A..B`, in place of the arc that stands         |

- **A covered row** is `Served`, and its apex is not in the table `uncovered` of `serials.sqlite`.
  Migration 5 puts each witness row that stands there: a build before it pruned a quarantine row at
  its deadline, and so forgot the serials before the first serial of the row. An import that adds
  or changes a row puts its apex there, for a restore, a fenced row or a foreign history, and a
  restore brings each mark of the copy, also where its row changes nothing here. The first start of
  the witness puts each row that it seeds there: the zone served serials before it that no row
  holds (decision 122). `reset`, `accept` and `raise` take their apex out, because their quarantine
  row then holds what lies before the first serial. Any other serve with no row, in a store with no
  lost history, starts a covered history: an older history of the apex left a quarantine row, or
  left no copy (the prune below).
- **The first and the last serial, not the last alone.** A reset with a zone keeps every old serial
  off its own history: each later serial is less than 2^31 ahead of W, and each older one less than
  2^31 behind it. A later reset can bring one back, and a cut-off secondary can still hold it.
- **The statement.** `--old-serials A..B` of `raise` states that every serial that a secondary of
  the apex can still hold, reachable or cut off, lies from A to B. The server cannot check it, as it
  cannot check `--max-expire`. It refuses an arc that spans 2^31 - 1 steps or more, because no serial
  is ahead of it, one that does not hold the last serial of the row before the command, which a
  node served, and one that leaves out an end of a standing arc that some serial passes: such an
  arc is known, and a statement only replaces an arc that no serial passes or one inside it. `accept` takes no statement, because it writes every stopped zone at once: run
  `raise` with the statement after it, for each apex.
- **Ahead of an arc.** A serial is ahead of an arc where the arc spans fewer than 2^31 - 1 steps and
  the serial is ahead of both ends. Then it is ahead of every serial of the arc. The highest serial
  alone is not enough: an arc longer than half the circle holds serials ahead of it. A spent
  history (ADR-308) spans 2^31 - 1 steps, so a reset of one ends only with the statement.
- **The rule of a publish.** An apex with a quarantine row publishes `Fresh(WholeZoneTime)` unless
  the deadline passed and both the zone before and the zone after are ahead of the arc. So no
  difference starts or ends at a serial of the arc. The check of the zone before matters: at the
  publish that first passes the arc, the zone before can still serve an old serial. The check is
  pairwise, so a zone that passed and then moves 2^31 - 1 steps past the first end of the arc is
  inside the time again. That fails safe, and writes nothing at a publish.

**The largest EXPIRE served.** The table `witness` of `serials.sqlite` gains a column `max_expire`.
Each `serve` write raises it to the EXPIRE of the SOA that it serves, where that is larger, and never
lowers it. The merge of a restore keeps the larger of the two. A secondary holds its copy for the
EXPIRE of the SOA that it took. So the largest value that the apex served bounds every copy that
this node gave out.

**The quarantine table.** The deadline lives in a table of its own, beside `witness`:

```sql
CREATE TABLE quarantine (
    apex       BLOB PRIMARY KEY,  -- the apex in lowercased wire form
    name       TEXT NOT NULL,     -- the apex as text, for a person
    until      INTEGER NOT NULL,  -- seconds since 1970: no difference before this time
    max_expire INTEGER,           -- the largest EXPIRE served, in seconds, or NULL where none is known
    command    BLOB NOT NULL,     -- the id of the audited command that wrote it
    old_first  INTEGER NOT NULL DEFAULT 1,  -- the arc of old serials, from old_first forward to
    old_last   INTEGER NOT NULL DEFAULT 0   -- old_last; 1 to 0 is every serial (migration 6)
);

CREATE TABLE uncovered (
    apex BLOB PRIMARY KEY  -- an apex whose serials before the first serial no quarantine row holds
);
```

It is a table of its own because `reset` of an apex with no zone deletes its witness row
(`01-serial-witness.md`). A zone made again at that apex later starts a new row. The quarantine row
stays, so the new zone still waits for the deadline. The rules:

- **Who writes it.** `reset`, `accept` and `raise`, one row for each apex that they change, in the
  same transaction of `serials.sqlite` as the witness rows. The fingerprint of the audit covers it,
  so the settle of a command knows whether it landed. A crash leaves both or neither.
- **The value of the deadline.** `until` is the time of the command plus the `max_expire` of the quarantine row. That
  is the larger of two values: the `max_expire` of the witness row, and the value that the operator
  states. A later command never moves `until` back, and never lowers `max_expire`.
- **The statement of the operator, after a lost witness** (decided on 2026-10-28). A lost history
  leaves no row, so this node does not know what EXPIRE it gave out. The operator knows the
  secondaries, so the operator states the largest EXPIRE that a secondary can hold:

  ```text
  tadoru zone witness accept [--max-expire <seconds>]
  tadoru zone witness raise <apex> <serial> [--max-expire <seconds>]
  ```

  - `accept` takes the flag wherever it lifts a lost history or a fence. `raise` takes it where the
    apex has no row in a store with a lost history.
  - The default is the EXPIRE of the SOA of the zone at the apex in the running revision. A `raise`
    of an apex that no zone holds needs the flag, and is refused without it.
  - The value goes into the `max_expire` of the quarantine row, into the audit row of the command
    and into its fingerprint. The audit row also names the actor, so the ledger records who stated
    it, as for `settle-freeze`.
  - The server cannot check the statement. The manual says so, and says to give the largest EXPIRE
    that the zone ever had where the operator is not sure.
- **No value at all.** The fail-closed value stays for one case: a deadline that no witness row and
  no statement sets. That is an older row with no `max_expire`, met by a `reset` or a merge. Such a
  deadline uses 2^32 - 1 seconds, the largest EXPIRE of the field, because RFC 1035 section 3.3.13
  sets no smaller limit. AXFR still serves such an apex whole.
- **A restore.** `tadoru backup` copies the table with the file, as it copies `witness`. The merge
  of a restore takes the union by apex. For an apex in both, the later `until`, the larger
  `max_expire` and the shortest arc that holds both arcs stay. A copy from a build before ADR-322
  holds every serial in each row, as migration 6 sets it, and each of its witness rows is uncovered,
  as migration 5 sets it.
- **The prune** (ADR-322, which amends ADR-177). A row goes where its `until` passed and no witness
  row stands at its apex: no zone served there since the command, because a serve makes a row, so
  each secondary failed every refresh for the largest EXPIRE and dropped its copy. The start, each
  audited command and a restore run it. Any other row stays until a command replaces it, also once
  the served serial is ahead of its arc: a secondary that refreshed while the served serial was
  behind its own still holds its copy (IX14B-P-002).
- **The limit** (ADR-177, which amends ADR-195 point 6). The witness rows and the quarantine rows
  each have a limit of 100,000 apexes of their own. A `reset` with no zone deletes the witness row,
  which frees its place at once, and keeps the quarantine row. A command that needs a new quarantine
  row while the quarantine is full is refused with a message that names the limit. A row that the
  prune deletes counts against no limit: each command prunes first. An apex holds one row at most.
- **Who reads it.** `config` reads the table at the start and keeps each `until` and arc in memory, in a
  map of its own beside the witness rows, so a publish takes no lock of the witness (task 11a).
  Every command that writes the table runs with the server stopped, so the start after it reads
  it again. A publish of an apex inside its whole-zone time is `Fresh(WholeZoneTime)`, whatever
  else the publish is. The first publish after both bounds that changes the zone adds a difference
  again, from a zone that served after the arc. A zone that does not change after them keeps its
  empty list, and so the whole zone, until its next change, which fails safe.
- **What a client sees.** The whole zone, with the reason `whole-zone-time`.
- **The clock.** `until` is a time of the wall clock, because it must outlive a restart. A clock
  that jumps ahead ends the deadline early, and the arc does not read the clock. The commands print
  `until` and the arc, so an operator can check them.

`01-serial-witness.md` holds the rules of the store for the column and the table: the audit, the
merge, the backup, the prune and the limit. Its tasks 5a, 6a, 13 and 17 build them, task 14b of this
file adds the arc, and
`docs/00-project/05-storage-layout.md` names them in the row of `serials.sqlite`.

### A journal that a cut, a remake, a prune or a freeze broke

The list lives in memory and follows the publishes. It reads no frame from the disk. So each event
of the journal of phase 09 meets it this way:

- **A cut and a remake** (`tadoru zone journal cut`, `remake`) run with the server stopped. The next
  start begins with an empty list. A client behind the serial of the zone gets the whole zone once,
  and the next change gives it a difference again.
- **A prune** (ADR-151) drops frames at or below the base of the kept revisions. The list keeps what
  it holds, because it holds no frame. No prune rule changes.
- **A freeze** adds no difference while it stands. A frozen zone answers an IXFR from its list, as it
  answers any query. The thaw adds `before.difference(after, Owners::All, limit)`.
- **A lost journal, a damaged frame, and `freeze-uncertain`** stop the zone. A stopped zone answers
  SERVFAIL to a transfer (`02-axfr.md`), and its list goes. The lift of the stop empties the list.
- **A restore** runs with the server stopped, so the next start begins empty.

The journal stays the durable store of the changes of a zone (ADR-070). This feature writes no file
of its own. The witness store gains one column.

### The bounds

The list of each zone keeps the newest differences that fit two bounds:

- **Octets.** Twice the octets of the SOA, plus the octets of every difference, stay at or under
  `whole_octets`. That is the rule of RFC 1995 section 5, by the count of uncompressed octets. An
  incremental answer from any older serial is the SOA twice and a part of the list, so it is never longer
  than the whole answer. `with_difference` moves `whole_octets` by the deleted and the added records,
  and by the change of the SOA record, which it counts twice. A new MNAME or RNAME changes it.
- **Count.** At most `MAX_DIFFERENCES`, 1,000, the count of transactions of a checkpoint (ADR-070).
  A secondary that missed more changes takes the whole zone.
- **The arc.** The steps of the list, each from its older serial to its newer one, add up to less
  than 2^31. So the older serials climb on an arc shorter than half the circle, and the binary
  search of `since` is sound, whatever the witness holds. The plan of the task added it, so the
  type holds its own rule (ADR-011).

A small zone holds no difference. A difference fits only where the records of the zone before,
apart from its SOA, hold at least two SOA records, and twice the octets that it deletes. So a zone
of an SOA, one NS record and one A record sends the whole zone for every IXFR, with the reason
`bound`. The tests of later tasks use zones with enough records, and `manual/zones.md` says so
(task 16).

The lists of all zones share one total budget, `DIFFERENCES_BUDGET`, a fixed 64 MiB by `heap_size`.
That is the memory that the lists hold, which wire octets do not show: each record holds its name
and its data apart. After each publish, while the sum of the live lists passes the budget, the
oldest difference of the largest list goes first. A list that loses every difference this way is
empty at its SOA. The gauge `dns_zone_differences_bytes` shows the sum.

**How the largest list is found, as built** (R-IX8-001 of the review). `Zones` keeps an ordered set
beside the lists, a `BTreeSet<(usize, ZoneId)>`. Each pair holds the `heap` of a list and its
`ZoneId`. Each change of a list in `with_published` takes its old pair out and puts its new pair in,
in O(log z) for z lists. The eviction runs once at the end of each `with_published`, over every list
of the set, in two steps:

1. It plans, on a copy of the ordered set. It takes the last pair, the largest list, drops the next
   oldest difference of that list by the memory that it holds, and puts the pair back smaller. It
   repeats until the budget holds, or until the largest list has no difference left to drop. So the
   plan always takes from the list that is the largest now, one difference at a time.
2. It builds each list that the plan touched again once, without the differences that it drops,
   and puts its new pair in.

So one publish costs:

- O(log z) to keep the set in step
- O(e log z) to plan the e differences that the eviction drops, over the whole set
- for each list that the eviction touches, one rebuild of at most 1,000 pointers

e is at most the count of differences of all lists, and in the common case it is 0 or 1. The set
is part of the `Zones` value, so each publish copies it, as it copies the map of lists. The
benchmark of task 19 measures the worst case: many zones full of small differences, and one
publish of one large difference. The plan expected that difference to empty many lists. It
empties its own list alone, because that list is then the largest by far. The eviction drops the
small differences of that list, then the large one. The other lists keep every difference (task
19). The plan first had the eviction drop from one list until it was no longer the largest and
rebuild it each time it came back. Two lists of one size then took turns, one rebuild for each
difference (A-002 of the review).

The budget counts the live lists. A transfer that holds differences that the live lists dropped
counts them against `RETAINED_BUDGET` of `02-axfr.md`.

**What it counts, as built** (IX2P-004 of the plan pass). The sum is each list by `heap_size`, and
the tables that index the lists: the buckets of the map of lists, two blocks of each id, one in the
map and one in the ordered set, and the nodes of the ordered set, each at the size of an inner node.
A test holds the count to the memory that a thousand copies of the tables of 200 zones allocate:
at least that, and at most three times it. Of two lists of one size, the one of the larger id is the
larger, because the ordered set orders the pairs so. The eviction names each list that it empties
with the reason `budget`. Two lists of one size that take turns cost two rebuilds, not one for each
difference. `Zones::differences_count` and `Zones::differences_heap_size` give the two gauges.

### The decision in the pipeline

The order of the checks of `02-axfr.md` stays: the transport, the shape, the zone and the client,
the state of the zone, its descendants (ADR-303), and the limits. The answer to an IXFR that passes
them changes, where `Settings::ixfr` is `Incremental`. The serial of the client is C, and the serial
of the zone is Z.

| Case                                                                        | Kind              | Over TCP                     | Over UDP          |
| --------------------------------------------------------------------------- | ----------------- | ---------------------------- | ----------------- |
| C equals Z, or C is ahead of Z                                              | `IxfrCurrent`     | One message with the SOA     | The same          |
| C and Z exactly 2^31 apart                                                  | `IxfrWhole`       | The whole zone, reason `undefined` | The SOA alone |
| The list fits the zone, `since(C)` finds a difference, and the owners allow it | `IxfrIncremental` | The differences from C | The SOA alone     |
| Any other case                                                              | `IxfrWhole`       | The whole zone, with its reason | The SOA alone  |

- **The list fits the zone.** The decision takes the `Arc<Zone>` and its list from the same `Zones`
  value, through `Zones::differences`, which gives a list only for that very zone. The SOA of the
  list must equal the SOA record of the zone in full (`Differences::ends_at`). Else the list reads
  as empty, with the reason `stale`. `with_published` never publishes such a pair, so the check
  fails safe. The digest of the list was computed from that zone when the list was set, or from
  the zone that a freeze copied, whose records are the same, so the decision does not compute it
  again (ADR-318, as built in task 12b). A zone with no list reads as `empty`.
- **The descendants, and the owners of the differences.** `02-axfr.md` checks every descendant of
  the zone: each hosted zone of an operator below its apex, at a cut or not (ADR-303). A client
  that one of them refuses gets REFUSED with code 18 and the text of the descendant, before the
  answer to its IXFR is chosen. A cut that a difference adds or removes can sit between C and Z
  alone, and a hosted zone at its owner is a descendant too, so that check covers it. The decision
  still checks each owner below the apex of an NS or a DS record in the differences from C, as a
  second guard: where a hosted zone at that owner refuses the client, the answer is the whole zone
  with the reason `child`. While the descendant check stands, no client reaches it, because such a
  zone refused the client already. It stays so that a later change of the descendant check cannot
  open those owners without a word. Each `Difference` keeps the list of those owners as it is
  built, so the check reads no record. ADR-303 supersedes the child check of ADR-195 point 9.
- **The retained budget.** Where the footprint of the differences from C passes the room left in
  `RETAINED_BUDGET`, the answer is the whole zone, with the reason `budget`. The whole zone goes
  through the admission of its version, as an AXFR does. A version that a transfer holds already
  costs nothing more. Else the budget reserves it too (ADR-306), so the whole zone can get the
  SERVFAIL of a limit in its turn. The plan first said that the whole zone of the live version
  costs the budget nothing, which ADR-306 changed (D4 of the plan of tasks 12 to 14, as built in
  task 13).
- **The whole-zone time.** `zone::Differences::started` keeps the reason that a list last started
  empty. Where a list started with `Fresh(WholeZoneTime)` holds no difference yet
  (`Zones::in_whole_zone_time`), every IXFR gets the whole zone with the reason `whole-zone-time`,
  before the serial of the client is judged: a client at the serial of the zone or ahead of it
  too, because a new history can reuse the serial of an old content that it still holds. Over UDP
  such an answer sets TC with no record, so the client asks over TCP (task 14). Any other empty
  list gives `empty`. Task 11 then needs no change of the pipeline. As built in task 13 (C-001 of
  the review).
- **The reasons** of a whole answer: `undefined`, `empty` (the list holds no difference),
  `not-held` (it holds some, and none starts at C), `whole-zone-time`, `stale`, `child` and
  `budget`. No client reaches `child` while the descendant check of ADR-303 stands.
- An `IxfrIncremental` transfer is a `Transfer` of `02-axfr.md`. It takes a place, counts against the
  starts and the octets of its client, and has the deadline of 10 minutes.

`IxfrIncremental` holds the SOA of Z and a `Vec<Arc<Difference>>` of the differences that it sends,
and no `Arc<Zone>`. So it keeps no version of the zone alive, and it does not count against
`RETAINED_VERSIONS`. The footprint of its differences counts against `RETAINED_BUDGET`, all of it,
even where the live list shares them. That over-counts, and so fails safe.

Where `Settings::ixfr` is `Whole`, the pipeline answers as `02-axfr.md` does: the whole zone or one
SOA over TCP, and REFUSED over UDP. It reads no list.

### The messages of an incremental answer

`Transfer::messages` gives the records of the answer to `Pack` (`02-axfr.md`), in this order:

1. The SOA of Z.
2. For each difference from C: its `records()`.
3. The SOA of Z again.

The first SOA and the newer SOA of the last difference are the same record, because the list ends at the
SOA of the zone. `Pack` writes the messages as for AXFR: the question and the OPT record in the first
message alone, an aim of 16,000 octets, and `Oversized` for a record that fits no message. No message
holds a difference in a fixed place, and a difference can go across two messages, as RFC 1995 allows.

### IXFR over UDP

`02-axfr.md` refuses an IXFR over UDP, and its deviation 3 waits for this feature. Where
`Settings::ixfr` is `Incremental`:

- The check of the transport lets an IXFR over UDP through. An AXFR over UDP stays REFUSED, because
  RFC 5936 defines no AXFR over UDP. DNS over TLS, HTTPS and QUIC stay REFUSED with code 18, until
  `06-xfr-over-tls-quic.md`.
- The checks of the shape, the zone, the client, the state and the descendants run as over TCP, with
  the same codes. The Extended DNS Error goes out where the query carries an OPT record.
- Where the answer over TCP is one SOA, the answer over UDP is the same. Where it is a transfer, the
  answer over UDP is the SOA of Z alone, which tells the client to ask over TCP.
- The answer is a `Response`, never a `Transfer`. It stays outside the admission of a transfer: it
  takes no place, counts against no start and no octet budget, and reads no retained budget.
- The path does no work that depends on the differences. It calls no `Zones::differences`, walks no
  difference, prices no run, and keeps no `Arc` of a difference. It may read whether the list of
  its zone is empty and why it started empty, for the whole-zone time (ADR-318, as built in task
  14). Its answer is the SOA record and the question, about the size of an SOA answer. Its own
  allocations are those of an SOA answer.
- As built in task 14: the path spends no start of a transfer, and counts in no
  `dns_transfers_total`, because it is no transfer. A stopped zone gets SERVFAIL over UDP too. A
  refusal after the check of the transport carries the Extended DNS Error of TCP where the query
  holds an OPT record. The refusal of the transport itself, under the gate `Whole` or for an AXFR,
  keeps no code, as `02-axfr.md` has it. An SOA that does not fit the size of the client sets TC,
  as any answer over UDP does. Inside the whole-zone time of its apex, the answer sets TC with no
  record, whatever the serial of the client, so the client asks over TCP and gets the whole zone
  there (C-001 of the review). That check reads one reason of the list and no difference.

The trade: a stranger can send IXFR over UDP without spending the starts that TCP counts. Each such
query gets the one refusal of `02-axfr.md`: REFUSED for every name. So the probe learns nothing that
an SOA query does not tell. A forged address that a rule allows sends one SOA to the real holder of
that address, and spends no budget of the real secondary.

### Limits, timeouts and memory

Every limit of `02-axfr.md` holds for an incremental transfer: the places, the starts, the octets,
the retained budget, the deadline and the write timeout. This feature adds these values:

| Constant              | Value                       | Crate    | Why                                                       |
| --------------------- | --------------------------- | -------- | --------------------------------------------------------- |
| `MAX_DIFFERENCES`     | 1,000 differences a zone    | `zone`   | The count of a checkpoint                                 |
| The octet bound       | The octets of a whole answer | `zone`  | RFC 1995 section 5                                        |
| `DIFFERENCES_BUDGET`  | 64 MiB, by `heap_size`      | `zone`   | The memory of every list of the server. Decided on 2026-10-28 |
| The whole-zone time   | The larger of the largest EXPIRE that the apex served and the one that the operator stated, or 2^32 - 1 seconds where neither exists, and a served serial ahead of the arc of old serials | `state` | No secondary that stayed cut off keeps an old copy past the deadline, and no difference starts at a serial that a secondary can hold of the old history |

They are constants, and no key of a file sets them.

### The reader (`dns_proto::transfer::Reader`)

The reader of `02-axfr.md` learns the incremental form. A client cannot know the form of an answer
before it reads it. So the mode of an IXFR names the serial of the client, and the reader finds the
form in the answer (ADR-196). `02-axfr.md` holds these modes, and its reader task builds them:

```rust
pub enum Mode {
    /// An AXFR: SOA, records, the same SOA.
    Axfr,
    /// An IXFR from `serial`. `datagram` is true where the answer came over UDP, in one message.
    Ixfr { serial: u32, datagram: bool },
}

pub enum Transferred {
    /// The whole zone: an AXFR, or an IXFR in the form of AXFR.
    Whole { soa: Record<'static>, records: Vec<Record<'static>> },
    /// The server holds the serial of the client, or an older one.
    Current { soa: Record<'static> },
    /// RFC 1995 section 2: an answer over UDP that did not fit. Ask again over TCP.
    OverTcp { soa: Record<'static> },
    /// The changes since the serial of the client, oldest first. Added by this file.
    Incremental { soa: Record<'static>, differences: Vec<Difference> },
}

impl Reader {
    /// The end of the stream, where the transport has no more messages. A reader that still waits
    /// gives `Unfinished`.
    pub fn finish(self) -> TransferError;
}
```

`02-axfr.md` holds two rules for every mode (ADR-196). A message after the first must hold at
least one record in its answer section, or the reader gives `Empty`. And `Limits` counts the
messages and the octets of every whole message, beside the records. So a primary that sends empty
messages without end reaches a limit.

The form comes from the first records of the answer. Z is the serial of its first SOA, and C the
serial of the mode. The first row that matches decides. Where Z equals C, the answer `[SOA, SOA]`
matches the row of the same SOA and the row of an SOA at the serial C, so the row of the same SOA
comes first, as in `02-axfr.md` (F7 of the plan of the reader):

| The answer, after its first SOA                                        | Form                                    |
| ---------------------------------------------------------------------- | --------------------------------------- |
| Nothing, and Z equals C or C is ahead of Z                             | `Current`                               |
| Nothing, Z is ahead of C or 2^31 away, over UDP                        | `OverTcp`                               |
| Nothing in the first message, Z is ahead of C or 2^31 away, over TCP   | The answer goes on, in the next message |
| The same SOA as the first record, in full                              | Whole: a zone of one SOA                |
| An SOA of the apex with the serial C, and Z is ahead of C              | `Incremental`                           |
| An SOA of the apex with the serial C, and Z is not ahead of C          | `SerialOrder`                           |
| Another SOA of the apex                                                | `Sequence`                              |
| A record that is not an SOA of the apex                                | Whole, with the checks of `02-axfr.md`  |

"In full" means the same class, TTL and data, octet for octet, every name of the data in its case.
The owner compares in any case, because the check of its shape holds it to the apex already, and
the apex compares in any case (R-IXA-002 of the review). `Record ==` folds the case of the names of
the data (RFC 4343), so the reader compares by its own rule, `same_in_full`, for the same SOA, each
boundary, the newer SOA at Z and the closing SOA. Else a primary can send two SOA records that
differ only in the case of MNAME under one serial (IX-001 of the plan pass). The closing SOA of the
form of AXFR takes the same rule, so "in full" means one thing in the reader (D14 of the plan). A
closing SOA that differs from the first in the case of its owner alone reads, and one that differs
in the case of MNAME is `SoaMismatch`.

In the incremental form, every SOA of the apex ends a part. The other checks, each a variant of
`TransferError`, beside those of `02-axfr.md`:

| Check                                                                       | Error         |
| --------------------------------------------------------------------------- | ------------- |
| The first difference starts at serial C                                     | `Sequence`    |
| Each next difference starts with an SOA equal in full to the newer SOA of the one before: owner, class, lifetime and data | `Sequence` |
| Each difference ends at a serial ahead of where it starts, on the arc from C to Z | `SerialOrder` |
| The newer SOA of the last difference, at Z, equals the first record in full, and so does the closing SOA after it | `SoaMismatch` |
| No record follows the closing SOA in its message                            | `AfterEnd`    |
| Over UDP, the one message holds the whole answer                            | `Unfinished`  |
| The records, the messages and the octets received stay inside the limits, the SOA records included | `TooLarge` |
| Each owner is the apex or below it, and each class is IN                    | `OutOfZone`, `Class` |

The rule of the arc keeps a primary from sending a chain of differences around the circle. Each
difference moves ahead, and none passes Z, so the serials strictly climb on an arc shorter than
2^31. The limit of records bounds the count of differences, because each one holds two SOA records.
The equality of each boundary in full keeps one serial from naming two SOA records in one answer.

What the reader leaves alone, beside the list of `02-axfr.md`:

- A record twice in one list of one difference, which it drops by the canonical form. The first
  copy stays, in its case and its place, with the lowest TTL, as in the whole form.
- A record in both lists of one difference. That is a change, such as a new lifetime.
- Whether a deleted record exists in the copy of the client, and whether an added one does not. The
  reader holds no copy. `09-secondary-zone-types.md` applies the differences strictly, and falls
  back to AXFR where an apply fails.
- Whether the serial of a whole answer is ahead of C. `09-secondary-zone-types.md` refuses to load a
  copy behind the one it holds.
- The older SOA of the first difference beyond its serial. The reader holds no copy to compare it
  with. `09-secondary-zone-types.md` compares it with the SOA that it holds.
- A difference with no record but its two SOA records, such as the change of a record held off.
- An incremental answer over UDP that its one message holds whole. This server never sends one
  (ADR-195 point 10). Another server can (RFC 1995 section 2).

Each difference that the reader gives is a `transfer::Difference`, built with `Difference::new`.
The checks of the reader hold each rule of `new`, so it cannot refuse there. Where it does, the
answer fails with `Sequence`, and the fuzz target reports it as a failure.

### Failure and crash points

The list is memory alone, so no crash corrupts it, and no crash leaves a wrong difference. The
quarantine row of an apex is durable, and its deadline moves only ahead.

| Point                                                   | What happens                                             |
| ------------------------------------------------------- | -------------------------------------------------------- |
| The write of the witness fails                          | The change is refused, nothing publishes, the list stays |
| The append of the journal fails                         | The same                                                 |
| A crash after the append, before the publish            | The next start serves the head, with an empty list       |
| A crash at any other point                              | The next start begins with an empty list. A client behind Z gets the whole zone once |
| A crash in `reset`, `accept` or `raise`                 | The quarantine row is in the transaction of the witness rows, so both land or neither, under the audit of `01-serial-witness.md` |
| A `reset` of an apex with no zone, then a zone made there | The witness row is gone, the quarantine row stays, and the new zone sends whole zones until its deadline and until it serves past the old serials of the row |
| A crash in migration 5 or 6 of `serials.sqlite`, or in the migration of the intent of version 3 | Each is one transaction: the schema stays as it was, and the next open runs it again |
| A crash in a prune                                      | One transaction: the rows stay, which fails safe |
| A copy of an archive from a build before ADR-322        | Its rows hold every serial, and the union with a local row holds every serial |
| `Zone::difference` refuses, or a bound breaks           | The list starts empty at the new serial                  |
| The total budget is full                                | The oldest differences of the largest list go            |
| The zone changes during an incremental transfer         | The transfer sends the differences that it holds, to the old Z. The next poll of the client finds the new serial |
| The client closes the connection, or a limit cuts the stream | As in `02-axfr.md`. A client never applies a part of an answer (RFC 1995 section 4) |

The order of a publish meets the rule of stable storage of RFC 1995 section 2: the row of the
witness, then the journal or the generation, both synced, then the publish. Only a published zone
gives a difference.

### What an operator sees

**Settings.** None. IXFR answers wherever AXFR answers, under the same `[[transfer.allow]]` rules.

**Refusals.** The table of `02-axfr.md`, now over UDP too for an IXFR. A secondary that asks over UDP
gets the SOA, then asks over TCP.

**Command line.** `tadoru zone witness reset`, `accept` and `raise` print the end of the whole-zone
time of each apex that they change: the deadline, and the arc of old serials that the zone must
serve past. An arc that no serial passes names `raise` with `--old-serials`. `tadoru zone witness
list` shows the same line. `accept` and `raise` take `--max-expire <seconds>`, the largest EXPIRE
that a secondary can hold after a lost witness. `raise` takes `--old-serials A..B`, the serials that
a secondary can still hold (ADR-322).

**Log lines.** The kind of an IXFR answer takes the names `ixfr-whole`, `ixfr-incremental`,
`ixfr-current` and `ixfr-over-tcp`, in the log lines and in `dns_ixfr_answers_total`. The counter
`dns_transfers_total` of `02-axfr.md` keeps its kinds `axfr` and `ixfr`, so its dashboards do not
break (task 15a1, decided with the plan pass of task 15).

| Level | Message                                         | Fields                                        |
| ----- | ----------------------------------------------- | --------------------------------------------- |
| info  | `sent a zone transfer` (from `02-axfr.md`)      | Its field `kind` takes `ixfr-whole` or `ixfr-incremental` for an IXFR. It gains `from`, the serial of the client, `differences` for `ixfr-incremental`, and `reason` for `ixfr-whole` |
| debug | `answered an IXFR with the SOA`                 | zone, client, `from`, serial of the zone, transport, kind (`ixfr-current` or `ixfr-over-tcp`) |
| debug | `the differences of a zone start empty`         | zone, apex, serial, reason                    |
| info  | `an apex sends whole zones after a new history` | apex, until, old_first, old_last, command, and `way_out` where no serial passes the arc |
| warn  | `a zone published another content at its serial` | zone, apex, serial                           |

The reason of an empty list names its rule: `start`, `served-nothing`, `move`, `apex`,
`whole-zone-time`, `bound`, `budget`, `refused` or `digest`. It is a debug line, because every
start writes one per zone. The warning means a broken rule of the witness, which no path of this build reaches.

**Metrics.** `manual/observability.md` lists them.

| Metric                          | Type    | Labels                          | Counts                                          |
| ------------------------------- | ------- | ------------------------------- | ----------------------------------------------- |
| `dns_ixfr_answers_total`        | counter | `transport`, `kind`, `reason`   | Each IXFR answered. The transport is `tcp` or `udp`. The kind is `ixfr-incremental`, `ixfr-whole`, `ixfr-current` or `ixfr-over-tcp`. The reason is that of `ixfr-whole`, or `none` |
| `dns_zone_differences`          | gauge   | none                            | The differences that the live lists hold now   |
| `dns_zone_differences_bytes`    | gauge   | none                            | Their memory, by `heap_size`, against `DIFFERENCES_BUDGET` |
| `dns_zone_differences_emptied_total` | counter | `reason`                   | Each time a list started empty, by the reasons of the log line |

`dns_transfers_total` of `02-axfr.md` counts what it counted before, with its kind `ixfr`: each
IXFR answer that streams, and the SOA answer over TCP as `sent` (IX15-P-007 of the plan pass).
`dns_ixfr_answers_total` counts every IXFR answer, over UDP too: the form that the decision chose,
once it is admitted. It does not prove that the stream ended. A refusal, a FORMERR and a SERVFAIL
count nothing there. The SOA answer of the whole-zone time over UDP, TC with no record, counts as
`ixfr-over-tcp` with the reason `whole-zone-time`, and writes no `answered an IXFR with the SOA`
line, since it holds no SOA (IX15-P-005).

**Query log.** One row per IXFR query, as in `02-axfr.md`: `qtype` 251 and the code of the first
message. An IXFR over UDP is a row too. The row does not say whether an answer was incremental. The
log line and the metrics say it. `manual/query-log.md` says so.

**API.** No route and no field changes.

**Manual pages.**

| Page                        | Gains                                                                       |
| --------------------------- | --------------------------------------------------------------------------- |
| `manual/zones.md`           | In "Zone transfers", a part "Incremental transfers". It says what goes, and the cases where the whole zone goes. It says that a restart starts with no differences, and what the answer over UDP is. It says that one zone has one primary, and that a cluster sends whole zones |
| `manual/troubleshooting.md` | "A secondary gets the whole zone at each change", with each reason of the metric and what to check, the whole-zone time included |
| `manual/observability.md`   | The four metrics                                                            |
| `manual/query-log.md`       | The row of an IXFR over UDP                                                 |
| `manual/cli.md`             | None from this file. `01-serial-witness.md` task 13 adds the whole-zone time that the commands print and the flag `--max-expire` |
| `manual/backup.md`          | None from this file. `01-serial-witness.md` task 17 adds the quarantine rows of a backup and a restore |
| `manual/rfcs.md`            | RFC 1995: the serving side done, the secondary side with the secondary zones |

### Security

- **No new listener, port or setting.** An incremental answer goes to the clients that
  `[[transfer.allow]]` allows, inside `query_from` and that of each descendant, exactly as AXFR
  (ADR-303). A hosted zone at a cut that only a difference holds is a descendant too.
- **Deny first.** The tests of the decision start with a client that no rule allows, over TCP and
  over UDP. Each gets its refusal and no record, beside its control that gets the differences.
- **UDP and a forged address.** See "IXFR over UDP": one SOA to the real holder, no budget spent.
- **Bounded cost.** A list holds at most the octets of a whole answer and 1,000 differences. All
  lists together hold at most 64 MiB. A transfer holds its differences, and their footprint counts
  against the retained budget of `02-axfr.md`.
- **A hostile primary, for the reader.** Serials that loop, a chain without end, a boundary SOA that
  differs, empty messages, a stream that ends early, and a stream past the limits each fail the
  reader. The fuzz target checks each rule on its own.
- **Two primaries, or a cluster.** A secondary that takes one zone from two primaries can hold a
  serial of the other one, with the same number as an older serial of this one. No server can detect that.
  The manual says to give one zone one primary. A cluster sends whole zones ("One node").

### What later features add

- **NOTIFY (`04-notify.md`).** A secondary asks at each change, so it is rarely more than one
  difference behind.
- **TSIG (`05-tsig.md`).** A signature on each message of an incremental answer, as on AXFR, and on
  the SOA answer over UDP.
- **XoT (`06-xfr-over-tls-quic.md`).** IXFR over DNS over TLS and DNS over QUIC.
- **Secondary zone kinds (`09-secondary-zone-types.md`).** The client exchange, and the strict apply
  of `Transferred::Incremental` to the copy of a secondary. The fall back to AXFR where an apply
  fails. Whether a secondary keeps a list to serve IXFR of its own.
- **DNSSEC signing (phase 13).** The records that signing makes are part of `Zone::transferable`,
  so `Zone::difference` holds them. Phase 13 checks that the owners of a journal command still cover
  every record that a signature changes, or uses `Owners::All`.
- **Clustering (phase 14).** It sets `Settings::ixfr` to `Incremental` for a cluster only once each
  replicated change carries its apex, serial and digest. The whole-zone time travels with the
  witness then.

## RFC conformance and deviations

RFC 1995 stays `partial` in `docs/00-project/03-rfc-index.md`, with this file as its owner: the
serving side is whole, and the client applies differences in `09-secondary-zone-types.md`. RFC 1982
keeps its status.

1. **A choice: the differences live in memory.** RFC 1995 section 2 asks a server to keep several
   older versions. Section 5 lets it drop them at any time. This server keeps the changes that it
   published since its start, and a start begins with none. A secondary behind the serial at a start
   takes the whole zone once.
2. **Not a deviation: stable storage.** Each change is synced in the journal or in a generation, and
   in the witness, before any answer sends it (section 2).
3. **Not a deviation: IXFR over UDP.** An answer over UDP is the SOA alone, which section 2 allows
   for an answer that does not fit. This server sends no difference over UDP, even where one fits.
   Inside the whole-zone time of item 7 the answer is TC with no record, a choice: the SOA alone
   would tell a client at the serial of the zone that it is current, and a new history can reuse
   that serial (A-IX15-003 of the review of task 15).
4. **Not a deviation: no condensation.** Section 6 makes condensation optional. Each difference is
   one change that the zone served, so each serial between C and Z was served.
5. **Not a deviation: purging.** The list keeps the newest differences inside the size of a whole
   answer, which section 5 recommends, inside 1,000 differences, and inside the total budget.
6. **Not a deviation: an unknown serial.** It gets the whole zone, never an error (section 6).
7. **A choice where no RFC speaks: the whole-zone time.** After a new history of an apex, each IXFR
   gets the whole zone for one expire time, and until the zone serves a serial ahead of every
   serial that a secondary can still hold of the old history (ADR-322). Over UDP that is TC with
   no record, as item 3 says.
8. **A choice for the reader, where the RFC says nothing.** A difference must move ahead and stay on
   the arc from C to Z, each boundary SOA must be one record, and an empty message fails the stream.
9. **Closes deviations 3 and 4 of `02-axfr.md`,** once the gate opens. An IXFR over UDP is answered,
   and an IXFR over TCP gets the changes where they are held.

## Decisions

The maintainer decided the design questions on 2026-10-28. Each decision is the design above:

- **The differences across a restart.** Memory alone: a start begins with an empty list. Not a
  rebuild from the frames since the base, which needs a rule for each serial of the journal that
  never served. Not a durable file of differences, which is a second record of each change.
- **A generation that changes the records.** A difference over every owner, so a hand edit is
  incremental too. The list is not emptied after each generation.
- **Condensation.** None: one difference per change that served.
- **IXFR over UDP.** The SOA alone, unless the client is current. No difference goes over UDP, and
  the query is not refused.
- **The bounds.** The octets of a whole answer and 1,000 differences for each zone, and a total
  budget of 64 MiB for all lists, by `heap_size` as the cache measures memory. When the budget is
  full, the oldest differences of the largest list go first. A gauge shows the size.
- **A setting to turn IXFR off.** None.
- **A new history of an apex** (findings IX-002, IXC-001, IXC-002). After `reset`, `accept`, `raise`
  or a lost witness, the apex sends the whole zone until the time of the command plus the largest
  EXPIRE that the apex served. Then it starts a fresh list. The deadline is a row of the table
  `quarantine`, which a delete of the witness row does not touch.
- **A secondary that keeps an old copy past the deadline** (decisions 120 and 121, IX5P-005, the plan
  pass of task 14b). The apex also waits until it serves a serial ahead of every serial that a
  secondary can still hold of the old history. Where that range is not fully known, after `accept`,
  `raise` and a reset of a row that is not covered, it holds every serial, and the zone sends whole
  zones until `raise --old-serials` states the range. ADR-322.
- **The EXPIRE after a lost witness** (finding IXC-002). The operator states it with
  `--max-expire` of `accept` and `raise`. The default is the EXPIRE of the current SOA of the zone.
  The value is recorded in the quarantine row and in the audit. The value of 2^32 - 1 seconds stays
  only where no command ever stated one and no row holds one.
- **The total budget** (finding IXC-003). `DIFFERENCES_BUDGET` is a fixed 64 MiB, by `heap_size`.
  An ordered set of list sizes finds the largest list (finding IXC-004).
- **A cluster** (finding IX-001). This feature is for one node. A cluster sends whole zones until
  phase 14 replicates the chosen serial and digest of each change.
- **A `SerialMove`.** An IXFR never starts from a middle serial of a `SerialMove`. It never crosses
  a middle serial either, because such a serial did not serve. The `Fresh(Move)` rule holds it, and
  a test holds the case of W at C plus 2^31 - 1, where C is the serial before the move.

## Tasks

Each task is one commit of about 400 changed lines, tests included, in this order. Task 0a lands
before the reader task of `02-axfr.md`. The other tasks need `01-serial-witness.md` and `02-axfr.md`
done. `Settings::ixfr` stays `Whole` until task 15b, so no answer changes for an operator before it.
A task that needs an ADR says so.

- [x] 0a. Documents (ADR-196), before the reader task of `02-axfr.md`. ADR-196 in the log.
      `02-axfr.md` takes these:
      - the modes `Axfr` and `Ixfr`, and the enum `Transferred` with `Whole`, `Current` and `OverTcp`
      - the rule of an empty message, and the limit of messages and of whole-message octets
      - `Reader::finish`, and the rules of `Current` and `OverTcp` at 2^31
      - the move of `is_ahead` to `dns-proto` in its reader task
- [x] 0b. Documents (ADR-195). ADR-195 in the log. The changes of this design in `00-phase.md`,
      `01-serial-witness.md` with its tasks 5a, 6a, 13 and 17, `14-clustering/00-phase.md`,
      `09-authoritative-zones/06-freeze-thaw.md` and `docs/00-project/05-storage-layout.md`.
      `docs/99-reference/glossary.md` gains "Difference sequence", "Difference list" and "Whole-zone
      time".
- [x] 1. `dns-proto`: `transfer::Difference` with `new`, `records`, `wire_len`, `heap_size`,
      `heap_bound` and `cuts`, the owners of its NS and DS records, and `transfer::SequenceError`.
      - Tests on hand-written octets: the order of `records`, and `wire_len` of the two changes of
        the example of RFC 1995 section 7. Each refusal of `new` with its control, and the earlier
        check of two faults. `heap_size` grows with a longer name and with longer data, and
        `heap_bound` by the blocks of the allocator.
- [x] 2. `dns-proto`: the forms of an IXFR answer in `Reader`, and the reading of the incremental
      form with its checks (ADR-196).
      - The table of forms, with `Incremental` and `SerialOrder`, and the rules at 2^31. Where Z
        equals C, the answer `[SOA, SOA]` matches two rows of the table: "the same SOA as the first
        record" and "an SOA of the apex with the serial C". The first row that matches decides, and
        the row of the same SOA comes first, as `02-axfr.md` has it. The plan of the reader found it
        (F7).
      - "Equal in full" is octet for octet for the class, the TTL and the data, every name of the
        data in its case, and the owner in any case. It holds for the same SOA, each boundary, the
        newer SOA at Z and the closing SOA, in both forms. `Record ==` folds the case of the names
        of the data, so it does not decide (IX-001 of the plan pass).
      - The order of the checks in the module documentation and in `02-axfr.md`.
      - Tests: the four answers of the example of RFC 1995 section 7, written by hand. A lone SOA at
        C, behind C and 2^31 from C, over TCP and over UDP. A zone of one SOA. Each with its control.
      - The fuzz target reads the incremental form from task 4. Until then the target fails on an
        answer in that form, and no seed holds one, so the stack of tasks 2 to 4 lands as one.
- [x] 3. `dns-proto`: the tests of the checks of the incremental form (ADR-196).
      - `Sequence` with the equality of each boundary SOA in full, `SerialOrder`, `SoaMismatch`, and
        `Unfinished` over UDP.
      - Tests: a boundary SOA with the right serial and another lifetime fails, and so does one with
        another MNAME, and one that differs only in the case of a name. A newer SOA at Z or a
        closing SOA that differs only in case fails. A chain past Z and a chain that loops fail. A
        difference across two messages is read whole. Each error has its control. The pairs of two
        faults show the order of the checks.
- [x] 4. `dns-proto`: the fuzz target `transfer_read` reads the incremental form.
      - The target checks each rule of the incremental table on its own in a `Done`: the start at
        C, each boundary in full, the arc, the closing SOA, nothing after the end, and the limits. It
        feeds empty messages, and ends streams early through `finish`. `cargo test -p dns-proto
        seeds` writes its seeds in each form.
      - A 60-second smoke run.
- [x] 4b. `dns-proto`: a property test of the incremental form.
      - A property test with a seeded generator: random lists of differences go through `Pack` and
        back through `Reader`. Its control is a broken writer that drops one deleted record, and the
        property must catch it. Hand-written broken streams stand beside it.
- [x] 5a. `zone`: `Zone::difference`, `Owners`, `DifferenceError` and the limit of the walk
      (ADR-195).
      - Tests: a deleted record, an added one, a new lifetime, a new case of an owner, a record
        turned on and off, a time of aging changed alone, a cut made, a cut removed, and glue.
        Each has its control. A walk of exactly the limit gives the difference, and one octet
        less stops with `TooLarge`. Another apex, a serial not ahead and a stopped version each
        refuse, with a control.
      - The walk allocates no record before it knows that the difference fits the limit, and it
        charges each index that it builds against the limit. Beside the bound, it holds the two
        buffers of its comparison, a fixed 128 KiB at most. A set of about 100,000 records with
        one change, a large addition near the limit, a block of 1,000 retimed records near the
        limit, and thirty records of 60,000 octets of data each stay inside the bound and the
        buffers, by the peak measure of `tests/support/peak.rs` (IX2P-003 of the plan pass,
        R-IX5-001 of its review).
- [x] 5b. `zone`: `testing::apply_strict` behind the feature `test-support`, and the property
      test of `Zone::difference` (ADR-195).
      - Tests: each refusal of `apply_strict` with its control.
      - A property test over random changes from `Zone::update` and `Zone::edit`, cuts made and
        removed and records turned on and off included, through `apply_strict`: `Owners::Of` the
        owners of the change equals `Owners::All`, octet for octet. Applied to the set before,
        the difference gives the set after. Its control counts a time of aging as an add, and
        `apply_strict` must refuse it.
- [x] 6. `zone`: `Differences`, its bounds, `since` and `heap_size` (ADR-195).
      - Tests: the oldest difference drops past the octets of a whole answer and past 1,000. A
        difference larger than the room gives `Unfit::Bound`, with the octets of the whole answer
        after it. A change of MNAME moves
        `whole_octets` by twice its change. `since` finds each start and no other serial, across the
        wrap of 2^32. A list whose serials would pass half the circle drops its oldest difference.
      - The octet bound holds at the exact cost of the list, and one octet less drops the oldest
        difference (IX2P-005 of the plan pass).
- [x] 7a1. `zone`: the lists beside the zones in `Zones`, and what each setter does to them
      (ADR-195).
      - `with_zone`, `with_zones`, `with_zones_from` and `with_stopped` drop the list of each zone
        that they replace or stop, and keep the others. `with_frozen` keeps them all.
        `Zones::new`, `Zones::unchecked` and `UncheckedZones::check` start with none.
        `Zones::differences` reads one, through its zone.
      - Tests: each setter with its control.
- [x] 7a2. `zone`: `Zones::with_published`, `Published`, `Publish`, `Fresh` and the rules of
      precedence (ADR-195, ADR-311).
      - Each rule in order, through `apply_strict`, each with its control. A `Fresh(Move)` onto a
        zone that served still empties the list. The digest of the zone after is computed, not
        taken from the caller, so a stale digest at the same SOA empties the list (IX2P-001 of
        the plan pass). A publish that names one zone twice is refused whole (IX2P-002). A
        difference past the room of the list leaves the list empty, with the reason `bound`.
      - A seeded run of publishes and setters keeps every list beside a zone that serves, at its
        SOA and digest.
- [x] 7b. `zone`: the total budget and its ordered set of list sizes (ADR-195).
      - The set kept in step at each change of a list, and the eviction of the oldest differences of
        the largest list, with one rebuild per list that it touches.
      - The budget counts the indexes of the lists too: the table of the map, the nodes of the
        ordered set and the ids (IX2P-004 of the plan pass).
      - Tests: two zones over the budget lose from the larger one first. After every publish of a
        seeded run, the set equals the sizes of the lists, and the sum stays under the budget.
        The count of the indexes is held to the peak measure of `tests/support/peak.rs`.
- [x] 8. `zone`: the fuzz target `zone_differences`.
      - Its input is a zone and a run of changes. It applies each change with `Zone::update` and
        publishes it with `with_published`, and holds the transferable set of each version. For each
        start of the list, `apply_strict` of the differences from it gives the set of the zone.
      - Seeds from `cargo test -p zone seeds`. A 60-second smoke run.
        `01-wire-format-and-transports/08-fuzzing.md` lists the target, and `ci.yml` and
        `nightly-fuzz.yml` run it, in the same commit. Zeus adds it to `AGENTS.md`, which git does
        not track (IX2P-006 of the plan pass).
- [x] 9a. `config`: the lists of the journal path of an update (ADR-195, ADR-311, ADR-316).
      - `DifferenceLists` and `ConfigManager::with_difference_lists`, off by default.
        `command/lists.rs` with `ConfigManager::with_lists`, and `zone::Change::owners`, which the
        property test of `Owners::Of` and the fuzz target `zone_differences` take in place of their
        copies.
      - `apply_update` decides the lists after `set_with`: `Journal` with the owners of its change
        where the zone that serves is the zone that the change was applied to, and `Generation`
        else. Every other operator's zone is named `Generation`, so a zone that `set_with` puts
        back keeps its list (ADR-316).
      - Tests: an update adds one difference, through `apply_strict`. A zone whose head did not
        settle keeps its list through an update of another zone. A base that is not the zone that
        serves gives the exact difference. With the switch off, no list exists.
- [x] 9b. `config`: the lists of an ACME record and of a change of records (ADR-195).
      - The admission of a change of records decides after `set_with`, as an update does.
      - Tests: an ACME record and its removal, and a change of records, each add one difference.
        A change of times alone keeps the list.
      - An aging sweep waits for A6b of `09-authoritative-zones/10-dynamic-updates-later.md`, which
        publishes through the journal path of task 9a.
- [x] 9c. `config`: the lists of the start (ADR-195).
      - `replay_and_publish` names `Start` before its publish.
      - Tests: a start publishes an empty list at the head, with the reason `start`, and the next
        update adds one difference.
- [x] 10a. `config`: the lists of a generation (ADR-195).
      - `apply_named` names `Generation` for every operator's zone, and `Start` where nothing is
        published yet. A zone turned on gets an empty list from rule 2.
      - Tests: a hand edit of a static zone, a thaw and a rollback each add one difference over
        every owner. A thaw whose only edit is a serial written ahead adds the difference of the
        SOA alone. A thaw with no edit, with `--serial-bump` or not, keeps its serial and the list
        as it is.
- [x] 10b. `config`: the generations that keep or empty a list (ADR-195).
      - Tests: a checkpoint and a freeze keep the list. A zone turned off and on, a zone at a new
        apex, and a zone that a stop held until it left and came back each start empty. The first
        generation of a process names `start`.
- [x] 10c. `config`: the lists of a `SerialMove` and of the lift of a wait (ADR-195, ADR-316).
      - `write_move` names `Fresh(Move)`, and `lift` names `Fresh(ServedNothing)`, each after its
        `set_with` or `with_zone`. Every other zone is `Generation`, so it keeps its list. The
        settle of an owed result wakes a waiting move, which lands in one of the two.
      - Test: a `SerialMove` empties the list, with the reason `move`, and another zone, held
        because its head did not settle, keeps its list.
      - Test: a `SerialMove` from C with W at C plus 2^31 - 1 and N at W plus 1, whose middle step
        is W, a serial that the apex served. The list holds no difference that starts or ends at
        W, and `since(W)` finds none, so an IXFR from W gets the whole zone.
      - Test: the lift after a settled result empties the list, with `served-nothing`.
      - What it built: the first serial of the row in the middle-serial test is C plus 2, not C
        plus 1 as the plan said. At C plus 1 the serial after N lies 2^31 from it, so the witness
        refuses the update that the test makes after the move.
- [x] 11a. `config`: the deadlines of the whole-zone time at run time (ADR-195). It needs tasks 5a,
      6a and 13 of `01-serial-witness.md`, which build `max_expire`, the table `quarantine`, its
      merge, and the commands at the library level. The CLI flag `--max-expire` (13g), the backup
      of the table (17d to 17f) and the call of `open_witness` by the binary (task 7) come with the
      wiring batch. Until then the change is dark in the binary, as tasks 9 to 14 are.
      - `ConfigManager` keeps the `until` of each quarantine row in a map of its own, beside the
        witness, which `open_witness` fills at the start in one call. Every writer of a quarantine
        row runs with the server stopped (`reset`, `accept`, `raise`, a restore), so the start
        after each command reads it again, and nothing reads it in between.
      - `with_lists` names `Fresh(WholeZoneTime)` for each operator's zone whose apex is before
        its `until` at `wall_now()`, before every other `Publish`, `Move` and `ServedNothing`
        included.
      - Tests: after `reset`, a start empties the list with the reason `whole-zone-time`, and an
        update keeps it empty, so `Zones::in_whole_zone_time` holds, which the pipeline reads
        (task 13). Under a clock moved to `until`, the first change adds a difference again, and
        at `until - 1` it does not. A `SerialMove` inside the whole-zone time keeps the reason
        `whole-zone-time`. A zone at another apex keeps its list. Each has its control.
      - What it built. `ConfigManager::hold_whole_zone_times` fills the map, called on one line
        at the end of `open_witness`, once the witness opened. `with_lists` reads `wall_now()`
        first, then the leaf lock of the map. No caller of `with_lists` holds the lock of the
        checkpoints. The lift of a wait takes the same branch as the move, so its test is the
        move's. A reset writes a quarantine row only where it changes the row, so the tests serve
        one update first: a reset of a row whose F is W already writes none. The plan's test that
        no running writer touches the table was dropped (IX5P-003): the tests of task 5a hold it.
        A zone that serves already, the same `Arc`, inside its whole-zone time keeps its own
        `Publish`, so a publish of another zone walks it no more and logs no line for it
        (R-IX15A-002 of the review).
- [x] 11b. `config`: the tests of a reset with no zone and of the statement of `accept` (ADR-195).
      - Test of a reset with no zone: an apex served with EXPIRE 1,209,600 is deleted, `reset`
        drops its witness row, and a zone is made there again. Every publish leaves it in the
        whole-zone time until the deadline of the reset plus 1,209,600 seconds, and a change after
        it adds a difference. Its control, at the same time before the deadline, is the same apex
        with no quarantine row: the zone made again with no reset, whose next change adds a
        difference at once (IX5P-002 of the plan pass).
      - Test of the statement: after a lost witness and `accept_witness` with 3,628,800 seconds,
        every publish leaves the zone in the whole-zone time until the command time plus
        3,628,800 seconds, and a change after it adds a difference. Its control, `accept` with no
        value, counts the EXPIRE of the SOA. The CLI flag of 13g passes the value through.
      - What it built. The control of the reset with no zone keeps the clock before the deadline
        and drops the quarantine row by running no reset, so the witness row of the zone deleted
        stays, and the zone made again at 20, ahead of it, serves. The break of the statement is
        in `state`: a quarantine row written without the stated value ends the wait at the EXPIRE
        of the SOA.
- [x] 12a. `pipeline`: the gate `Settings::ixfr`, the kind `IxfrIncremental`, and a transfer that
      carries a run of differences (ADR-195).
      - `Ixfr` and `Settings::ixfr`, `Whole` by default and in the binary. A `Transfer` sends the
        whole zone or a run of differences with the SOA of its zone, and a run holds no
        `Arc<Zone>`. `Transfers::place` takes the places and the octets of any transfer, then
        `Held::with_run` holds the run, which shares the retained budget with every version held.
        Both kinds of IXFR keep the label `ixfr` until task 15.
      - Tests: an incremental transfer reads back through `Reader` and applies through
        `apply_strict`. It holds no version of its zone. With a whole version held, a run is
        admitted at a budget of both footprints exactly, and refused one octet below. The gate is
        `Whole` by default.
- [x] 12b. `pipeline`: the rows of the decision over TCP (ADR-195, ADR-318).
      - The rows of the table of the decision, the check that the list ends at the SOA record of
        its zone in full, and the reasons `undefined`, `empty`, `not-held` and `stale`. A zone with
        no list reads as `empty`.
      - Tests, the denial first: a client that no rule allows gets its refusal and no record.
      - Tests: a client at a start of the list gets the differences, read back through `Reader` and
        applied through `apply_strict`. One before the list, one at a serial never served, and one
        after an empty list each get the whole zone with its reason. A zone that changes after the
        decision still sends the old differences whole. With the gate at `Whole`, every answer is
        the answer of `02-axfr.md`.
- [x] 13. `pipeline`: the descendants, the owners of the differences and the retained budget
      (ADR-195, ADR-303).
      - The descendant check of `02-axfr.md` for an IXFR, the second guard at the NS and DS owners
        of the differences, and the fall back to the whole zone past `RETAINED_BUDGET`, through the
        admission of the version, which can give SERVFAIL. The reason `whole-zone-time` comes from
        the reason that the list started empty, which `zone::Differences` keeps, and holds for a
        client at any serial. A transfer takes its place before it reads a list.
      - Tests: a client that a descendant refuses gets REFUSED with code 18 and the text of the
        descendant, over TCP, for a descendant at a cut, one below a cut and one with no cut, and
        for a cut of a hosted zone that a difference adds and a later one removes. Each control, a
        client that the descendant allows, gets the differences. With the zone held by a whole
        transfer, differences one octet past the room left in the budget give the reason
        `budget`, and differences that fit it exactly go.
      - Test: the check of the owners alone, called with a hosted zone at an owner that refuses the
        client, gives the reason `child`. No test through the decision reaches it (ADR-303).
      - Test: a list that started empty for the whole-zone time gives `whole-zone-time`, to a
        client behind, at the serial of the zone and ahead of it.
- [x] 14. `pipeline`: IXFR over UDP (ADR-195).
      - The check of the transport behind the gate, the SOA alone in place of a transfer, outside the
        admission of a transfer, and the row of the query log. A refusal over UDP carries the codes
        of TCP where the OPT record of the query allows them (ADR-195 point 10).
      - Tests: over UDP, a client that no rule allows gets REFUSED, and a descendant that refuses
        the client gets REFUSED with code 18 and its text. An allowed client at the serial gets the
        SOA, and one behind gets the SOA alone. Seven queries a minute over UDP do not stop a
        transfer of the same address over TCP. An AXFR over UDP stays REFUSED.
      - Test of a large SOA over UDP: at 512 octets with no OPT record, and under a payload size of
        512 in the OPT record, the answer sets TC and holds no SOA.
      - Test: inside the whole-zone time, an IXFR over UDP at the serial of the zone, ahead of it
        and behind it sets TC with no record.
      - Test of zero work that depends on the differences, over a run of IXFR over UDP. A count of
        the calls of `Zones::differences`, the one accessor that hands out a list, stays at zero.
        The `Arc::strong_count` of each difference of the list is the same before and after the
        run. Its control, the same run over TCP, moves both. The path may read whether the list
        is empty and why it started empty, for the whole-zone time (ADR-318).
- [x] 14b1. Docs: ADR-322, "The whole-zone time", the storage layout and these lines. A reachable
      secondary that holds an old content at a serial that a new history reuses keeps it past
      `until`: RFC 1034 section 4.3.5 restarts its timers at each serial check that finds the serial
      unchanged, and a cut-off one can come back before `until` (IX5P-005 of the plan pass of task
      11, IX14B-P-001). The maintainer chose whole zones until the served serial is ahead of every
      serial that a secondary can still hold of the old history, and every serial where that range
      is not fully known (decisions 120, 121 and 122). Tasks 14b2 to 14b9 build it.
- [x] 14b2. `state`: the type `OldSerials`, with no use yet: "ahead of an arc" and the shortest arc
      that holds two arcs (ADR-322 points 1 and 3).
      - Tests: the edges of "ahead of an arc" at 2^31 - 2, 2^31 - 1 and 2^31 steps, and for every
        serial; the shortest arc that holds two arcs, across 0, one inside the other, and two that
        cover the circle; a sweep from a fixed seed; the text of an arc.
- [x] 14b3. `state`: the prune keeps a quarantine row while a witness row stands at its apex, the
      limit counts it, and the union of a restore runs after the merge of the witness rows, with
      the two refusals of the limit in `manual/troubleshooting.md` (ADR-322 point 5).
      - Tests: the prune keeps a row with a witness row after its deadline (IX14B-P-002) and
        deletes one with none, in `state` and at a start of `config`; the limit counts the kept
        rows; a passed row of the copy comes in where the copy brings the witness row of its apex.
- [x] 14b4. `state`: migration 5 of `serials.sqlite`, the table `uncovered` with each witness row
      that stood, read and checked with the rows; an import that adds or changes a row, each mark
      of a restored copy and each seed of a first start put their apex there, and each audited
      command takes its apex out (ADR-322 point 2, decision 122, R-14B-001, A-14B-001).
      - Tests: a file of schema 4 opens with its witness rows uncovered; an import that changes a
        row uncovers it; a mark of the copy over a row that changes nothing comes in; a copy with
        a damaged or missing table does not merge; the seeds of a first start are uncovered, and a
        row first served after the mark is not.
- [x] 14b5. `state`: migration 6 of `serials.sqlite`, the arc of old serials of each quarantine row,
      every serial for a row that stood; the arc of each command and the shortest arc of a merge
      (ADR-322 points 1, 2 and 6).
      - Tests: a file of schema 5 opens with every serial in its quarantine rows and its marks
        kept; a reset of a covered row with a zone, and with no zone, takes the hull of the arc that
        stands and the first and last serial of the row; a reset of an uncovered or fenced row and
        `accept` write every serial; the merge takes the hull; a copy of schema 4 through
        `open_copy` over a covered row, then a reset, writes every serial; a seed of a first start,
        then a reset, writes every serial, and a row first served after the mark writes F to W.
- [x] 14b6. `state`: the form of version 3 of an intent in `control.sqlite`: migration 22, with
      the arc of old serials of the quarantine row before and after and the stated arc, and the
      read and the write of those columns.
      - Tests: a ledger of migration 21 keeps its audit rows of version 2 through migration 22,
        and a row of version 3 reads back; a row out of its form does not read; a build of
        migration 21 refuses the ledger.
- [x] 14b7. `state`: the intent of version 3: its fingerprint covers the arcs, each command
      writes it, and its summary names the arc (ADR-322 point 8).
      - Tests: two intents that differ in the arc alone give two fingerprints; a row of version
        2 reads and settles as before; the summary names the arc.
- [x] 14b8. `config`: the rule of a publish, the deadlines that the start holds after its prune
      (R-14B-002), the lines of the commands and of the list, and `manual/cli.md` (the lines) and
      `manual/backup.md` (ADR-322 points 4 and 7).
      - Test of IX5P-005: an apex served 100 to 104 is deleted and reset, and a zone made again at
        101 never adds a difference that starts at a serial of 100 to 104, past `until` too. The
        change from 105 adds the first one. Its control, with no quarantine row, adds one at once.
      - Test of IX14B-P-001: after `accept` at 100, a secondary at 103 named in no statement. The
        zone serves 101 before `until`, then 102 to 105 after it, and no list holds a difference.
        Its control, the arc 100 to 103 written by hand as `raise --old-serials 100..103` writes
        it, adds the difference from 104 to 105.
      - Test of IX14B-P-002: a row stays through a start after its deadline while its witness row
        stands, and after a second reset a zone made again at an old serial of the first history
        stays `Fresh`. Its control, with no row before the second reset, adds a difference.
      - Test of the zone before: in the test of IX5P-005, the change from 104 to 105 is `Fresh`.
      - Test of R-14B-002: a passed row of every serial with no witness row goes at a start, and a
        zone made in the same process adds a difference at its first update.
      - Tests of IX14B-P-003: arcs of 2^31 - 1 and 2^31 steps name `raise`; one of 2^31 - 2 steps
        names its one passing serial.
- [x] 14b9. The statement `raise <apex> <serial> --old-serials A..B`: its rule in `state`, its
      parameter in `config`, its flag in `tadoru`, and its part of `manual/cli.md` (ADR-322 point
      2, A-14B-002, A-14B-005).
      - Tests: the statement replaces the arc; it refuses an arc of 2^31 - 1 steps, one without the
        last serial of the row, and one without an end of a passable standing arc, and takes one
        over an arc of every serial; the flag reaches the quarantine row and the audit; a value
        that is no arc is refused by the command line.
- [x] 15a1. `pipeline` and `config`: the counters and the gauges of an IXFR answer, with the gate
      still `Whole` in the binary (the plan pass of task 15 split 15 into 15a and 15b, IX15-P-001 to
      IX15-P-007, and the review split 15a in two).
      - `dns_ixfr_answers_total`, by `transport`, `kind` and `reason`: the form of the answer that
        the decision chose, counted after its admission. A refusal, a FORMERR and a SERVFAIL count
        nothing, and a count does not prove that the stream ended. `dns_transfers_total` keeps
        `axfr` and `ixfr` and what it counts, the SOA answer over TCP included (IX15-P-007). The
        labels `ixfr-whole` and `ixfr-incremental`, which the line `sent a zone transfer` takes too.
      - The two gauges, set by both paths that put a set of zones in force in the pipeline, from
        that very set, and again once the binary installs the recorder, since the start can publish
        before it (R-IX15-001). The counter of empty lists, `dns_zone_differences_emptied_total`,
        counted where the line of each list goes out, once its publish landed. `config` takes
        `metrics`. The binary describes the four metrics, and `manual/observability.md` lists them.
      - A publish whose lists are refused, which no input reaches, still starts each waiting zone
        `Fresh(WholeZoneTime)`, so it fails safe (A-IX15-004).
      - Tests: each form and its counts, each refusal that counts nothing, the old counter, the
        gauges of both paths and of a built server from its start, the counter of empty lists and
        a failed publish, and a refused publish. Each has a break.
- [x] 15a2. `pipeline` and `config`: the log lines of an IXFR answer.
      - The fields `from`, `differences` and `reason` of the line `sent a zone transfer`. The debug
        line `answered an IXFR with the SOA` for each answer of one SOA, which the writer logs only
        where the SOA went out: none for the empty TC answer of the whole-zone time (IX15-P-005),
        nor for that of an SOA too large for the client (R-IX15-002).
      - The info line `an apex sends whole zones after a new history`, with the apex, `until`,
        `old_first`, `old_last` and the command, once for each apex at the first publish that lands
        while it serves inside its whole-zone time, read from the set that the publish puts in
        force, so a zone stopped or turned off says it once it serves (R-IX15-003). Where no serial
        passes the arc, it names `tadoru zone witness raise` with `--old-serials` (ADR-322 point 7,
        IX15-P-003).
      - Tests: the fields of both lines, the large SOA over UDP, and the info line once, with its
        way out, a failed publish, a zone turned off and a zone at another apex. Each has a break.
- [x] 15b. `tadoru`: incremental answers open for one node (needs tasks 11a, 11b, 14b9, 15a1 and
      15a2, and task 7 of `01-serial-witness.md`, the call of `open_witness` at the start: before
      it, no zone enters its whole-zone time).
      - `tadoru` sets `Settings::ixfr` to `Incremental` and keeps the lists, from one constant, for a
        server of one node. The manual says what an IXFR gets, the restart, both bounds of the
        whole-zone time and that one zone has one primary, and deviations 3 and 4 of `02-axfr.md`
        close (ADR-195, IX15-P-004).
      - Tests through a built server, each with its control: a stranger is refused over TCP and
        UDP. An update, and `dig ixfr=<serial>` over TCP gets one difference, the SOA over UDP.
        After a restart, the same query gets the whole zone, and the next change a difference. A
        hand edit while the server runs gives one difference with the changed records (IX15-P-006).
      - Test of the whole-zone time (R-IX15A-001): the zone first served after the witness exists,
        so its row is covered, at 100 and 101, then `tadoru zone witness reset` with the server
        stopped, whose arc is 100..101. After a start, `dig ixfr=101` over TCP gets the whole zone
        with the reason `whole-zone-time`, and TC with no record over UDP. The control, with no
        reset, gets the SOA alone. A row that is not covered counts every serial (IX15-P-001).
      - Test of the whole-zone time with a move (IX5P-001, IX15-P-002): inside a whole-zone time, the
        zone is behind its row, and the `SerialMove` of the start lands at N, which the line of the
        moves of the start proves. An IXFR at N, and one ahead of N, gets the whole zone over TCP
        with the reason `whole-zone-time`, and TC over UDP. The control, with no reset, gets the
        SOA at N.
      - What it built. The row of the move test is moved ahead by hand with the server stopped, as
        a restore of an older copy leaves it. The plan named a restore, but a restore of a static
        zone moves the serial in the revision of the restore, which is a generation, so it proves
        no `SerialMove`. A zone that takes updates refuses a hand edit outside a freeze, so the
        tests of hand edits use a zone with a transfer rule alone. The dig of the test machine
        prints no header for an IXFR over UDP, so the tests read the TC bit from the answer
        itself, and dig asks over TCP alone (A-IX15-005 of the review). The move test runs in a
        build with debug assertions, which the hand-written row needs (A-IX15-001).
- [x] 16. The manual and the RFC index.
      - `manual/zones.md`, `manual/troubleshooting.md`, `manual/observability.md`,
        `manual/query-log.md` and `manual/rfcs.md`. The row of RFC 1995 names this file.
        Deviations 3 and 4 of `02-axfr.md` close in its text.
      - Tests: the manual tests pass.
      - What it built. Task 15b had already written the one-primary rule, the restart fallback, the
        whole-zone time, the choice of TC, and the closed deviations in `manual/zones.md`,
        `manual/observability.md`, `manual/query-log.md` and `manual/rfcs.md`. This task added
        the table of `reason` to `manual/troubleshooting.md`. The RFC index keeps RFC 1995 at
        `partial`, with this file as its owner: the client side waits for `09-secondary-zone-types.md`.
- [x] 17. The differential test over IXFR, `differential/run.sh --secondary`. It needs BIND, which
      the development machine does not have, so it moved to `99-reference/manual-tests.md`, where
      it stays open until a run passes (the maintainer, 2026-11-04).
      - After the first transfer, the run sends updates to a dynamic zone of the fixture and edits a
        static zone by hand. It calls `rndc refresh` for each.
      - BIND logs each transfer as incremental, at the debug level of the category `xfer-in`. Then
        both servers answer every question of `questions.txt` alike.
      - A difference that holds only its two SOA records, from a change of a record held off. BIND
        takes it.
      - A restart of this server, then one more update, gives BIND one whole zone and then
        differences again.
- [x] 18. `pipeline`: the fuzz target `pipeline` gains IXFR from each serial of the lists of its
      fixture, over TCP and UDP. Each answer reads back through `Reader`. A 60-second smoke run.
      - What it built: a first byte whose quotient by 20 is odd opens the gate in the stream mode,
        over UDP too (`crates/pipeline/src/transfer/fuzzing/ixfr.rs`, debug assertions alone). The
        fixture publishes `home.arpa` at four serials across the wrap of 2^32, a zone in its
        whole-zone time, and a zone below which a hosted zone refuses the client. A quotient by
        40 that is odd holds the version of `home.arpa` in a transfer and leaves room for the
        run from the newest start alone, so an older start gets `budget`. The oracle says what
        each query of the named client gets from the versions of the fixture, not from the
        lists. A run applies through `apply_strict` to the version at the serial of the client
        and gives the zone, one message reads back through `Reader`, and a query over UDP calls
        no `Zones::differences`. A transfer query that the oracle does not answer gets FORMERR,
        BADVERS, NOTAUTH or REFUSED with no record, and a transfer query that reads is never
        dropped (R-IX14A-001 and R-IX14A-002 of the review). Each check has a break in
        `each_check_has_a_break` or `a_query_that_the_fixture_does_not_answer_gets_a_refusal`,
        and 24 seeds hold the rows.
- [x] 19. Benchmarks of the cost.
      - `Zone::difference` with `Owners::Of` for one update, and with `Owners::All` for one
        generation, on zones of 1,000, 10,000 and 100,000 records. How long a generation holds the
        lock of the publish with it.
      - `heap_size` of a full list against the count of the allocator, for each zone.
      - The worst case of the eviction: 200 zones whose lists hold small differences up to the
        budget, then one publish of one difference of 16 MiB. The time of that publish and of the
        lock that it holds, against a publish that evicts nothing.
- [x] 19a. The benchmark of the eviction in task 19 runs on 200 real zones, the most that
      `MAX_ZONES` allows. The 10,000 zones that this line first named cannot be built. A
      benchmark of the ordered set alone can take more lists (the plan pass of tasks 5 to 8).
      - `docs/99-reference/benchmarks.md` records them with the commit hash.
      - What it measured: `crates/zone/benches/differences.rs` times the walks, the publishes,
        their digest and the eviction, and `crates/zone/tests/list_memory.rs` measures the memory
        of a full list. A journal publish costs about its digest, and the eviction adds about 5 ms
        to a publish of 81 ms. The large difference empties its own list alone, not many, so
        "The bounds" now says so. The allocator gives a list 13 to 20 percent more than
        `heap_size`. No number breaks a bound of the design.

## Testing

Log capture keeps a second dispatcher alive, so a parallel test cannot cache a debug line as unwanted.
A regression first reaches one callsite on a thread without a subscriber, then requires the capture to hear its own event.

- **A stranger gets nothing.** With no rule, `dig @127.0.0.1 -p 5300 example.com ixfr=1 +tcp` gets
  REFUSED with code 18 and no record, and so does the same query with `+notcp`.
- **One change, one difference.** A dynamic zone at serial 41 takes one update to 42.
  `dig @127.0.0.1 -p 5300 example.com ixfr=41 +tcp` gets the SOA of 42, the SOA of 41, the deleted
  records, the SOA of 42, the added records, and the SOA of 42.
- **Unknown serials go whole.** `ixfr=40`, older than the list, gets the whole zone with the question
  type IXFR, and so does a serial that this server never served.
- **Current is one SOA.** `ixfr=42` gets one message with the SOA of 42.
- **UDP asks for TCP.** `dig ... ixfr=41 +notcp` gets one message with the SOA of 42.
- **A start begins empty.** After a restart, `ixfr=41` gets the whole zone. After one more update,
  `ixfr=42` gets one difference.
- **A move is never a difference.** A zone behind its witness row starts, moves its serial by a
  `SerialMove`, and serves. An IXFR from the serial before the move, or from a middle serial, gets
  the whole zone.
- **A new history waits.** After `tadoru zone witness reset`, every IXFR gets the whole zone for one
  expire time.
- **A hand edit is a difference.** A static zone edited by hand gives `ixfr=<old serial>` one
  difference with exactly the changed records.
- **The differences match the zones.** The property tests of tasks 5 and 7 and the fuzz target
  `zone_differences` apply each answer through `apply_strict` to the set at its start, and compare
  the result with the set of the zone.
- **BIND follows.** `differential/run.sh --secondary` keeps BIND in sync over IXFR, and its answers
  match this server's.
- **Fuzz.** `transfer_read` in `crates/dns-proto/`, `zone_differences` in `crates/zone/`, and
  `pipeline` in `crates/pipeline/`, each for 60 seconds with no failure:

  ```bash
  cargo +nightly fuzz run zone_differences fuzz/corpus/zone_differences \
    fuzz/seeds/zone_differences fuzz/regressions/zone_differences -- -max_total_time=60
  ```

## References

- [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) - Incremental Zone Transfer in DNS.
  Sections 2 to 7.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - Serial Number Arithmetic.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5 and
  [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.3.13 - the expire time of a
  zone.
- [RFC 1912](https://datatracker.ietf.org/doc/html/rfc1912) section 2.2 - the usual range of the
  SOA timers.
- [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) - DNS Zone Transfer Protocol (AXFR),
  sections 2.2 and 3.4.
- [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) - DNS NOTIFY, `04-notify.md`.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Errors.
- `01-serial-witness.md` - the witness, the serve gate, the audit of a command and the `SerialMove`.
- `02-axfr.md` - the decision, the stream, `Pack`, the reader and the limits.
- `09-authoritative-zones/05-dynamic-updates.md` - the journal, its writers, the cut and the remake.
- `09-authoritative-zones/06-freeze-thaw.md` - the freeze, the thaw and the change of an apex.
- `09-authoritative-zones/07-zone-types.md` - records turned off.
- `06-advanced-cache/` - how the cache counts memory with `heap_size`.
- ADR-007, ADR-068, ADR-069, ADR-070, ADR-079, ADR-095, ADR-151, ADR-156, ADR-170, ADR-172,
  ADR-190, ADR-192, ADR-193, ADR-194, ADR-195, ADR-196, ADR-311 and ADR-316.
