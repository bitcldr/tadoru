# Zone Editing

Tracked in [#562](https://github.com/bitcldr/tadoru/issues/562).

## What

This feature adds the zone functions of the console of the reference server that Tadoru lacks.
They extend the zone routes of `09-authoritative-zones/07-zone-types.md`:

- A record carries a comment, which the API reads back and sets. The comment is the comment on the
  line of the record in `records.zone`, so a hand edit sets it too.
- A record carries an expiry time, in a zone that turns the expiry times on. At that time the
  server removes the record from the zone, as a transaction of the journal of the zone. The file
  holds the time as the mark `;expires=<time>`.
- `POST /api/zones/{id}/records` gains two lists: `replace`, which replaces the records of a name
  and a type with the records that the request adds, and `notes`, which sets the comment and the
  expiry time of a record.
- A new zone takes its serial scheme, in `POST /api/zones` and in the import of a new zone from a
  zone file.
- A new route, `POST /api/zones/{id}/records/import`, adds the records of a zone file to a zone
  that exists. With `replace=true`, each set that the file names takes the records of the file.
- `[zones]` of `server.toml`, and `zone.toml`, gain `ns_ttl`, the lifetime of an NS set that the
  server writes.
- The durable clock of aging (ADR-156 points 9 and 10) is built now, without the graces of aging,
  because the expiry sweep needs it.

A set is the records of one owner and one type (RFC 2181 section 5). A lifetime is the TTL (time to
live) of a record, in seconds.

## Why

The console of phase 06 waits for the zone functions (`console/docs/06-serve/00-phase.md`, the
exit criterion "A record carries a comment and an expiry time"). Its phase 07 waits for `ns_ttl`
of `[zones]`, on the Zones tab of the DNS page. Its record dialog has the "Replace the records"
box, and no Comment field or expiry time yet. The row "A comment and an expiry time of a record
(11.01)" of `console/docs/99-reference/server-requests.md` names the need. The parity plan of the
console puts each function on a page (`console/docs/07-parity/00-phase.md`, "Where each function
goes"). The table of the routes
below names that page.

Without them:

- An operator who wants to know why a record exists keeps the reason somewhere else. A comment
  that a person wrote by hand in `records.zone` does not reach the console.
- A record for a test, a migration or a guest stays until somebody removes it by hand.
- "Replace the records" takes three steps in the console today: read the set, remove each record,
  and add the new ones. A replace in one line is what an operator expects.
- A zone file adds to a zone only through `PUT /api/zones/{id}/import`, which replaces every
  record. A zone that takes dynamic updates refuses that route in every state (ADR-150).
- A new zone always takes the serial scheme of `[zones]`, and the NS set of a new zone always
  takes `default_ttl`.

## Spec

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5.1: in a master file, a `;`
  starts a comment that runs to the end of the line. A tool that does not know a mark reads it as
  a comment. The mark `;expires=` follows the rule of ADR-069: an extension that other tools read
  as a comment.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 5.2: the records of a set have
  one lifetime. A replace states the whole set, so the lifetime of its records becomes the lifetime
  of the set.
- [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) section 2.5.2 deletes a whole set in an
  update. A replace is the same removal followed by the adds, in one transaction. Section 3.4.2.4
  ignores a delete of the last NS record of the apex. The rule of the NS record with no expiry
  time below follows the same path.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982): the serial arithmetic of the schemes of
  `08-zone-defaults.md`. A removal at an expiry time moves the serial once, by the scheme of the
  zone.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457): each refusal is a problem with a stable
  rule token, as the record route gives today.

No RFC defines a comment or an expiry time of a record. Neither goes on the wire. A zone transfer,
an answer and the serial witness of `12-zone-replication/01-serial-witness.md` do not carry them.

## Design

Crates: `zone` for the reader, the export, the journal, the replay, the edit and the expiry sweep.
`config` for the writers, the checks of the configuration, the zone clock and `ns_ttl`. `state` for
the row of a key and the prune of the ledger. `api` for the fields and the routes. `tadoru` for the timer of the sweep, the metrics and the command line.

Names. The API says `comment` and `expires_at`. In code, `zone::RecordComment` is the comment of
one record and `zone::Expiry` is its expiry time. `zone::Notes` holds both for one record. The
names stay apart from two names that exist: `document::Comment` is the span of a comment in a
line, and `Zone::expire` is the sweep of aging (ADR-156). The expiry sweep is
`Zone::remove_expired`. Its origin says `expiry`, and its fuzz target is `record_expiry`, so the
name differs from `zone_expire` by more than one letter.

### The comment of a record

A record has a comment where the line on which the record ends holds a comment with text after its
marks (decision 1). The comment is that text, with the blanks at both ends removed:

```
nas  IN A  192.168.1.10 ; the NAS in the hall
www  IN A  192.168.1.80 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z test page
;off old IN A 192.168.1.11 ; before the move
```

The comments are `the NAS in the hall`, `test page` and `before the move`. A comment on a line of
its own belongs to no record. So does a comment inside the parentheses of a record that runs over
several lines. A record turned off takes the comment of its `;off` line in the same way.

- The reader keeps the comment of each record, served or off, by the identity of the record: the
  owner in any case, the type and the canonical data (ADR-307 point 1). `Zone` holds `Notes` beside
  each record that has one.
- The reader takes a comment of any length in a file. A file that runs today keeps loading, and its
  comments show in the console. Every writer keeps such a comment whole: the journal, the replay,
  the checkpoint and the export (review ZE-P-004). One case changes the text (decision 269, which
  replaces decision 244). On a line with a `;refreshed=` mark, a comment with a word that starts
  `;refreshed=` would read as a second mark. A file holds such a comment only on a record with no
  mark, which an update then gives a time. The export, and so a checkpoint that falls back to it,
  keeps the comment on the line of the record and writes each such word with a space after the
  `;`, as `; refreshed=`. It reads back as text of the comment, so it stays the note of the record
  through every export, and the checkpoint that writes it logs one warning that names the record.
  The bound of ADR-094 counts one more octet for each such word.
- The API and the import of a zone file set a comment of 1 to 1,024 octets of UTF-8. A control
  character (U+0000 to U+001F, U+007F, and U+0080 to U+009F) is refused. So is a blank at either
  end. So is a word that starts with `;refreshed=` or `;expires=`, which the reader reads as a second
  mark. The refusal is `422 comment-form`. A note that sets only the expiry time keeps a comment
  of any length.
- The export writes the comment after the marks of the line, or as `; <comment>` where the line has
  no mark. The export of today writes no comment, so each comment is new text in it.
- A checkpoint writes a new or changed comment in place, through `Document::apply`, and keeps the
  rest of the line and of the file (`04-zone-files.md`, rule 11, as built in task 9). Where it
  cannot keep the layout, it writes the whole zone as an export, which now holds every comment of
  a record.
- The bound of ADR-094 counts the octets of each comment and 3 more for `; `.
- The SOA. A zone has one SOA, and every move of the serial gives it a new identity. So the zone
  holds the comment of its SOA apart from the notes by identity. Every writer and every replay
  carries it to the new SOA (review ZE-P-012). The API never sets it, because the route refuses the SOA in
  each list. A hand edit sets it. The export and the checkpoint write it on the line where the SOA
  ends.
- A comment is not part of the data of the record, so it moves no `modified_at` (ADR-307 point 1).

### The expiry time of a record

The expiry times work only in a zone that turns them on with `record_expiry = true` in its
`zone.toml` (decision 7, review ZE-P-003). In any other zone, the text `;expires=` is comment text, as in the
build of today. So a file of today never deletes a record by itself after the upgrade.

- The key is valid on a primary whose records are one file. The check of the configuration refuses
  it on a stub and on a primary that `$INCLUDE` splits, because the sweep writes the journal and
  those zones take hand edits alone.
- The revision that turns the key on is refused where the zone holds an expiry time at or before
  the time of the check (`expiry-past-on`). The check reads the zone at its head: its files and its
  journal replayed, because a note of the API lives in the journal until the checkpoint (ADR-070,
  review ZE-A-001). So an old note can never delete a record at once. The refusal names the record,
  and the operator removes or changes its time first. It is a `422` of the type
  `/problems/expiry-past-on`, with `setting` `record_expiry` (decision 388).
- A rollback that turns the key on is such a revision, and meets the same refusal (review
  ZE-A-002).
- A turn on, a rollback included, is refused too while the clock gate says `Wrong` or
  `Unconfirmed`, as the check of a negative trust anchor is, because a clock far behind takes a
  time that has passed for one to come (decision 388, review RE-A-006). That refusal stays
  `invalid-configuration`. A start and a restore take what they find, and these rules of the key
  do not judge them. Every rule of a zone still runs on the files that they read, the rule of the
  NS of the apex below included (review NE-A-004).
- The revision that turns the key off, by a `PATCH` or by a hand edit, is refused while the zone at
  its head holds an expiry time (`expiry-held`, a `422` of the type `/problems/expiry-held`). The
  check replays the journal a second time, over the files read with the key on, so each note keeps
  where it came from (review RE-C-002). The operator clears the times first. So no expiry time
  waits in a zone without the key. When the key comes back, no old time comes back with it.
- A rollback to a revision without the key clears every expiry time of the zone in its transaction,
  because the zone takes the notes of the target files exactly, and those files hold none. A mark
  of those files stays there as the text of a comment, so a later turn on judges it as any turn
  on does (review RE-A-004).
- The replay, the checkpoint and the export keep the expiry times of a frame whatever the key, as
  data of the zone. The rules above keep the head of a zone without the key free of them.
- `GET /api/zones/{id}` gives `record_expiry`, so the console knows whether to offer the field.

The mark `;expires=<YYYY-MM-DDTHH:MM:SSZ>` gives a record its expiry time. It follows the form and
the range of `;refreshed=` (ADR-156 point 5): UTC, whole seconds, from `1970-01-01T00:00:01Z` to
`9999-12-31T23:59:59Z`.

- The mark is the first word of the comment on the line where the record ends, or the word right
  after a `;refreshed=` mark. So the order is fixed: `;refreshed=`, then `;expires=`, then the
  comment.
- In a zone with the key, these are refusals with their line:
  - another form, an offset, a zero time, or a time out of the range
  - a second `;expires=` mark, or one at the start of a later word of the comment
  - a mark where no record ends: on a line of its own, inside parentheses, or on a directive
  - a mark on the SOA or on an ANAME. The SOA leaves no zone, and an ANAME has no form in the
    journal, so the sweep cannot remove it.

  As built in task 6: the later word of the second bullet is a word of a comment that opens with a
  mark. So a comment that opens with a mark holds no later word that starts `;expires=` or
  `;refreshed=`, and a `;refreshed=` word after the `;expires=` mark is refused too, because the
  order is fixed. A comment that opens with no mark holds none, and `; note ;expires=<time>` is
  comment text, as `; note ;refreshed=<time>` is. So the export of every zone reads back: in a
  zone with the key, a word `;expires=` of a comment on a line with a mark goes out as
  `; expires=`, as a word `;refreshed=` does (decision 269).
- A mark on an `;off` line is valid. A record turned off keeps its expiry time and its comment, and
  the sweep removes it at its time all the same (decision 6). An `;off` line refuses `;refreshed=`, and
  takes `;expires=`. An operator who turns a record off to test the network still wants it gone at
  the time that the operator set.
- The apex keeps one NS record with no expiry time. This is a rule of the zone, so every writer and
  every check of a zone holds it, as the rule of the last NS of the apex is held (review ZE-P-010). The
  check of the configuration refuses a file that breaks it (`apex-ns-expiry`). So do the record
  change, the import and a rollback. An RFC 2136 update that deletes the last NS record with no
  expiry time ignores that delete. `Ignored::LastApexNs` ignores the delete of the last NS record in
  the same way today. A replay of a frame that breaks the rule is damage, because no writer of this build writes
  one.

  As built in task 11: the rule counts the NS records that the apex serves, so a record turned off
  does not count. It reads the expiry times of the zone, whatever its key, and the rules of task 10
  keep a zone without the key free of them. It runs at the end of the two builders of a zone: the
  read of its files, after their notes, and the rebuild after a change of records, after the notes
  of the frame or of the run. So the replay judges each frame with its notes, and the fold judges
  the end of the run, as it judges every rule of a zone. The refusal of a revision has the type
  `/problems/apex-ns-expiry`, with `setting` `zones` and the file `records.zone`. A zone with no
  expiry time on an NS of the apex is the zone of today. A revision that turns the key off reads
  its files once more with the key on. Where that read meets this rule, the files hold the expiry
  times of every NS of the apex, so the turn off is `expiry-held` (decision 396).
- The update. The working sets of an update know which NS records of the apex have an expiry
  time, by their identity, so a delete and an add of one of them keeps its time. A delete of the
  last NS of the apex with no expiry time is `Ignored::LastApexNsWithoutExpiry`, judged in the
  order of the section, after the rule of the last NS of all. The update answers `NOERROR`, and
  where it changes nothing else it moves no serial and writes no frame. This is a deviation from
  RFC 2136 section 3.4.2.4, which keeps the last NS record alone. Today no rule of an update policy
  covers the NS set of the apex, so an update over the network that names it is refused before the
  zone reads it (`policy.rs`). A rule by key name can cover the apex later, so the zone keeps the
  rule and its tests.
- The recovery (decision 391). The server repairs nothing by itself. A build before this rule could
  leave a zone that breaks it. Files that break it stop the start of the whole server, and the
  start refuses a hand edit over them, because the running revision does not read. A rollback with
  the server stopped, to a revision before, mends them. A frame that breaks it stops its zone alone
  for its journal, and `tadoru zone journal cut` drops it and each frame after it. A cut and a
  remake read the files of the revision, so they do not work while those break the rule. The way
  that loses nothing is to repair the zone with the build before, and checkpoint it, before the
  upgrade. `manual/troubleshooting.md` gives each case.
- An expiry time in the past, from a hand edit of a zone with the key, removes the record at the
  next sweep. That edit is an act of the operator. The API refuses an expiry time that is not after
  the time of the change (`422 expiry-time`).
- The bound of ADR-094 counts 32 octets more for each record with an expiry time, as for a time of
  aging.
- Aging and an expiry time are separate. A record can have both, and whichever comes first removes
  it. A refresh of aging does not move the expiry time.
- With the key off, a file holds no expiry time by the rules above. A text `;expires=` that a person
  writes there later is comment text.

### The notes in the journal

The journal carries the notes. A change through the API commits at its frame (ADR-070), and the
file takes the change only at the checkpoint.

- A frame gains an optional section of notes, after its adds: a count as a `u32`, then for each note
  the record, its comment and its expiry time. The comment is a length of a `u32` and its octets,
  and a length of 0 means no comment (review ZE-P-004). The frame bound of 512 MiB holds the length. The
  expiry time is seconds since 1970 as a `u64`, and 0 means none. Each note states the whole notes
  of its record after the frame, so a note with neither clears them. A comment is the text that the
  reader of a file keeps as it stands: text, with no blank at either end and no line feed. Any other
  comment, and a time past the range of a mark, is damage, because no comment and no time holds it
  (task 7).
- A frame with no note writes no section, so it is byte for byte the frame of today, and a build
  before this one reads it. A section with a count of 0 is damage, so each frame has one form, as
  the walk of the reader holds (ADR-171).
- The replay applies the notes after the removals and the adds of the frame. A note of a record
  that the zone does not hold after the frame, served or off, is damage. So is a second note of one
  identity in a frame. The reader reads that frame, and the replay refuses it, as it refuses a
  frame that adds one record twice (task 7). This keeps the readers of frames at one record and no
  index of each frame (ADR-171 point 4). An order of the notes by
  identity was refused, because it ties the octets of a frame to the canonical form of each type
  in `dns-proto`.
- The notes follow the identity. A record that a frame removes and adds again keeps its notes,
  where no note of the frame names it, as a time of aging does (ADR-156 point 7). A new lifetime, a
  turn off and a turn on keep them. A record that leaves the zone loses them. The comment of the SOA
  follows the SOA, as "The comment of a record" says.
- The serial (review ZE-P-005). A frame keeps the serial equal where it changes no record. It removes
  nothing, and each of its adds is a time change of aging (ADR-156 point 2). A time change names a
  record that the zone serves at the same lifetime. Its notes can be any. So a frame of times alone, a frame of notes
  alone and a frame of both keep the serial equal. Every other frame moves the serial. The replay
  and the fold check it, and a frame of times alone of today replays as before.
- As built in task 8: the replay checks each note against the sets after the removals and the
  adds, by identity, so the fold and the replay one by one judge it alike (`NotedNotHeld`). A
  note of the SOA is damage (`NotedSoa`), because the zone holds the comment of its SOA apart and
  no writer notes it. A note of a record of a class other than IN is damage, as an add of one is.
  A frame at an equal serial with neither an add nor a note is still refused. The fold keeps what
  the run did to the notes in one map, by identity, where it differs from the zone that the fold
  starts from, and applies it to the zone that it builds. So it holds no history, and it copies
  the notes of the zone once (review NR-A-001).
- A frame that keeps its serial is no reason for NOTIFY and no difference of IXFR (incremental zone
  transfer, ADR-195). The digest of the serial witness leaves the notes out, as it leaves out the
  times of aging. So the witness judges such a frame `Same` and writes no row (ADR-194).
- The records version of ADR-095 Decision 7 names the head of the journal, so it moves with each
  frame of notes. A console that holds a draft then meets a `409`, as after any other change.
- `record_times.sqlite` (ADR-307) reads no note. A frame of notes alone changes no row.

### A downgrade

No downgrade crosses this build (review ZE-A-005). Task 13 adds a migration of `control.sqlite`
for the new lists, the `kind` and the counts of the row of a key. Task 20 adds migration 24, which
gives the prune of the ledger the origin `expiry`. A build before it refuses a
`control.sqlite` of a newer schema, and names both versions (`crates/state/src/open.rs`). Each
earlier migration of the store holds the same rule. A build of schema 24 from before task 24, of
tasks 20 to 23, opens the store all the same, and cannot read the rows of a merge: a pending or
applied merge stops every zone at its start, and a key of an unchanged or refused merge is
`500 row-unread` (task 25b, review T25B-A-008). Its way back is the same.

An older build also refuses the new keys, because `zone.toml` and `server.toml` refuse a key that
they do not know (`deny_unknown_fields`, `crates/config/src/zones.rs`). And it reads a frame with a
section of notes as damage, wherever the frame is. It decodes every frame at a start, those below
the base too. The prune keeps each frame that a kept revision needs (ADR-151, review ZE-P-001).

So the way back takes the older binary and a fresh state root (review ZE-C-003). The older restore
opens the ledger of its state root before it replaces anything
(`tadoru/src/cli/restore_witness.rs`). So it refuses the upgraded root, whose ledger is newer. A
restore with this build upgrades the ledger of the archive again. The steps:

1. Stop the server of this build. Move its state root aside, and keep it unchanged.
2. Install the older binary.
3. With the older binary, restore an archive that the older build made into a new, empty state
   root and a new, empty config root.
4. Start the older server on the new roots.

The restore loses each change after that archive. The new root holds no journal, because the
archive carries none, so no frame with notes reaches the older build. Each zone that took updates
comes back listed, as on a new machine. It serves the records of the archive, and takes the way out
that `manual/backup.md` names for a new machine. The journals of the upgraded root stay in that
root, apart, and no build reads them. `manual/backup.md` says so (task 25).

A frame with no note stays byte for byte the frame of today. So the journal of a zone that never
took a note keeps its old form.

### The record change gains `replace` and `notes`

`POST /api/zones/{id}/records` takes two more lists. An absent list is empty, as today.

```json
{
  "add":     ["www.example.com. 300 IN A 192.0.2.10"],
  "replace": [{ "owner": "www.example.com.", "type": "A" }],
  "notes":   [{ "record": "www.example.com. IN A 192.0.2.10",
                "comment": "the web server", "expires_at": 1796083200 }]
}
```

`replace` names a set by its owner and its type. A served record of the set leaves the zone where
no line of `add`, `remove`, `turn_off` or `turn_on` of the request names it. So `add` plus `replace`
of the same set is "Replace the records" of the console. A `replace` with no add of its set removes
the served records of the set.

- A replace acts where the set holds such a record, or where the request gives the set another
  lifetime while a served record of it stays (decision 479). It is in effect otherwise.
- The records of the set that the zone holds off stay off. An operator turned them off on purpose,
  and only `remove` deletes one.
- The lifetime of a replaced set, as the request leaves it, is the first of these that gives one:
  1. the lifetime of the `set_ttl` item that names the set
  2. the lifetime of the adds of the set that state one, which must agree (`two-lifetimes`)
  3. the lifetime that the zone served the set with
  4. the default lifetime of an add (below, "The lifetime of an NS set")

  So in a replaced set, an add with a lifetime sets the lifetime of the set. A turn on states no
  lifetime there, and comes on at the lifetime of the set. In a set that no replace names, the
  rules of ADR-095 Decision 3 stand, and such an add is `lifetime-differs`.
- The engine takes the removals of a replace with the other removals, in step 2 of ADR-095
  Decision 3. Take a replaced set that no `set_ttl` item names, with a served record that stays.
  Where the request gives it another lifetime than the zone served it with, the replace retimes it
  in step 5, beside the `set_ttl` items. The add of a record that the zone serves stays in effect,
  and the replace acts (decision 479).
- Refusals: a set named twice in `replace` is `named-twice`. A replace of the type SOA is `soa`, of
  ANAME is `aname`, and of a type that a signer makes is `signer-type`. `last-apex-ns`,
  `apex-ns-expiry` and `replaces-record` hold as for any removal and add.

`notes` sets the notes of a record that the request leaves in the zone, served or off. `record`
names it by its identity, as a removal does, with or without its lifetime.

- `comment` absent keeps the comment, `null` clears it, and a string sets it. `expires_at` works the
  same way, in seconds since 1970.
- A note is in effect where the record already has those notes, and acts otherwise. A note in
  effect is never refused for its time. Nor is an expiry time that the note does not change: a
  note that keeps the time, or sets the time that the record has, can change the comment of a
  record past its time (decision 480).
- A record that the request adds and that no note names has no notes.
- A change whose only lines that act are notes keeps the serial, as a frame of notes alone does.
- Refusals: a record that the request does not leave in the zone is `absent`. One identity in two
  notes is `named-twice`. A note of the SOA is `soa`, and a note of an ANAME is `aname`. As in
  every list, a note of a type that a signer makes is `signer-type`. A comment of another form is
  `comment-form`. An expiry time in a zone without `record_expiry` is `expiry-off`. An expiry
  time past `9999-12-31T23:59:59Z` is `expiry-time`. So is a time that the note changes to one
  that is not after the time read under the lock. A change that leaves no NS record with no expiry
  time at the apex is `apex-ns-expiry`. Each names its list, its index and its excerpt, as every
  line refusal does.
- `apex-ns-expiry` names a note where one gives an expiry time to an NS record that had none and
  that the apex serves after the change. It names the note of the lowest rank among them, so two
  orders of one request name one note (reviews ZR-P-001 and ZR-A-001). A note that keeps or
  moves a time names no line, and neither does a change of the other lists.
- The text of a note for a refusal is
  `<owner> IN <TYPE> <data> comment=<state> expires_at=<state>`, rendered from the parsed item,
  as the text of a `set_ttl` item is. The state of the comment is `keep`, `clear` or `set`, so the
  text quotes no comment. The state of the time is `keep`, `clear` or its seconds. A note of an
  ANAME or of a type that a signer makes gives the record as sent in place of the three parts,
  because the route reads no record of it (review RL14-A-004).

The answer. `RecordOutcomes` gains `replace` and `notes`, one outcome for each item. Each is absent
where the request holds no such list. So the answer of a request of today keeps its octets, and a
stored answer of an older build still reads. `RecordList` gains `replace` and `notes`.

The bounds. The items of `replace` and `notes` count toward the 1,000 items of a request
(`MAX_UPDATE_RECORDS`), and the body stays within 1 MiB. The change that the engine makes stays
within 10,000 records and 1 MiB in the journal (`change-too-large`). Its notes count in both.

The fingerprint of ADR-095 Decision 4. Where `replace` and `notes` are both empty, the fingerprint
is the octets of `tadoru/record-change/v3` of today, so a repeat across the upgrade still matches.
Otherwise it is
`SHA-256("tadoru/record-change/v4" ‖ field(zone id) ‖ L(add) ‖ L(remove) ‖ L(turn_off) ‖ L(turn_on) ‖ L(set_ttl) ‖ L(replace) ‖ L(notes))`.
A replace item is the owner in lowercase wire form and the type as a `u16` little-endian. A note
item has three parts:

1. The record, as a removal writes it.
2. One octet for the comment: 0 for absent, 1 for a clear, 2 for a set, then `field` of its octets.
3. One octet for the expiry time: 0, 1 or 2 in the same way, then the time as a `u64` little-endian.

### The records page

Each `RecordLine` of `GET /api/zones/{id}/records` gains two fields:

- `comment`: the comment of the record, absent where it has none.
- `expires_at`: the expiry time, in seconds since 1970, absent where it has none or where the zone
  has no `record_expiry`.

Both are inside the records version, because they come from the files and the journal, so they
follow the rules of the version. This differs from `modified_at`, which is a note outside the
version (ADR-307 point 12, ADR-331).

### The zone clock

The expiry sweep reads a clock that a restart cannot fool (decision 2, review ZE-P-002). A hold kept
in memory is lost at a restart, which ADR-156 refused for aging. ADR-156 points 9 and 10
design that clock for aging, and its task A6a of `10-dynamic-updates-later.md` is parked. This
feature builds the clock half of A6a now, and leaves the graces of aging parked:

- The clock is anchored at a trusted wall reading, and moves with the boot-time clock of the host
  (`CLOCK_BOOTTIME` on Linux).
- A step is a change of more than 5 minutes of the wall time less the boot time, between two ticks.
  A step holds the clock, and so does a clock that runs more than 5 minutes away from the wall
  (ADR-354). After one quiet hour with the clock gate `Synchronized`, the anchor moves to the wall
  clock. Otherwise only the resume moves it. The gate `Wrong` refuses the resume.
- The state is durable, in `STATE_ROOT/aging.clock`, with a version: the time of the file, the
  hold, its start and the sum of its steps, and the running mark. The time of the file is the
  start of an open outage of expiry, and otherwise the last time of the clock (ADR-355). The writes follow ADR-156
  point 10: a `.new` file, a sync, a rename and a sync of the directory. A hold is on the disk
  before the step goes on. The end of a hold is on the disk before a sweep that it allows.
- A restart during a hold stays held. A start with the running mark set, or with a `.new` that a
  crash left, is held until one quiet hour or the resume.
- It fails closed. Where a zone has `record_expiry` and the file is missing, the clock is held until
  the resume. A file that does not read or has another version holds it until the resume on every
  node, and stays as it is. A write that fails holds it until the resume too. A node with no such
  zone and no file starts a new file.
- The per-zone fields of aging in the file, the outages and the graces, wait for A6a. The version of
  the file names which fields it holds, so A6a adds them as a new version.

**The file, version 1 (task 16a).** `config::zone_clock` reads and writes it. It is TOML:
`version = 1`, `time`, `running`, `held`, and a table `[hold]` with `since`, `steps` and `ends`
while the clock is held. `held` says whether the table follows, so a file cut before its hold does
not read as a clock that runs (review ZC-A-002). `ends` is `quiet` or `resume`, and the resume alone
ends a hold of `resume`, over a restart too. So a hold that fails closed stays one, and task 17 needs
no new version. Each time is a whole second in UTC, rounded down. `steps` is the sum of the forward
steps in whole seconds, rounded up. So the file never holds a later time or fewer steps than the
clock knows.

The reader first reads the line `version = <integer>`, before it reads the file as TOML. So a later
version is named as one and not as damage, whatever its size and its form (review ZC-A-004). Then it
takes at most 64 KiB. Each key must be there with its type, no other key is allowed, and `held` must
match the table. A reason names the part that does not read, and never quotes the text.

A write removes a `.new` that a crash left. It writes `aging.clock.new` with `create_new`, and sets
the mode 0644 through the handle, which the umask does not change. Then it syncs the file, renames it
over `aging.clock` and syncs the directory. A failure before the rename removes the `.new` and leaves the file. A failed sync
of the directory is a failed write, because ADR-156 point 10 says "cannot be written or synced". The
other writes of `config` (`atomic.rs`) only warn there. The new file is then in place, and a power loss
can bring back the file before it. The error says so, because some mounts refuse the sync of a
directory, and then every write fails.

**The boot-time clock (task 16a).** Linux reads `CLOCK_BOOTTIME`. macOS reads `CLOCK_MONOTONIC`,
which counts sleep there, while `Instant` does not. Both go through `rustix`, so no code is unsafe.
Another host falls back to `Instant`, and a suspend there reads as a step. No build of this
repository compiles the branch of macOS yet.

A sample reads the boot clock, the wall and the boot clock again (review ZC-001). It pairs the wall
with the second read of the boot clock. A pause before the read of the wall moves both clocks. A pause
after it puts the clock behind the wall, never ahead of it. Where the two reads of the boot
clock are more than one second apart, the sample tries again, three times at most. Then the sample is
incoherent, and the clock holds on it.

**The rules of the clock (task 16b).** `ZoneClock` keeps an anchor in memory: a wall reading that it
trusts, and the boot time of that reading. The clock time is the wall time of the anchor plus the boot
time since it. Only the start, the end of a hold and the resume move the anchor. So a correction of
the wall clock under 5 minutes moves the wall and not the clock (review ZC-P-001). Each call takes the
sample and the verdict of the gate, and no rule reads a clock itself.

- A tick compares the wall time less the boot time with the one of the last tick. A change of more
  than 300 seconds, in either direction, is a step.
- A step holds the clock with `ends = "quiet"`, or starts the quiet hour of a hold again. A forward
  step adds its size to `steps`, and a backward step adds nothing.
- A running clock more than 300 seconds away from the wall holds in the same way (ADR-354, decision
  508). So corrections that are no step each cannot add up to more than 5 minutes. Where the wall is
  ahead, the gap adds to `steps`.
- An incoherent sample holds the clock in the same way. The step test keeps the last coherent
  reading.
- The quiet hour counts boot time from the last step, or from the start for a hold that the start
  found.
- The hourly write writes the clock time into `time`, or keeps the start of an open outage there
  (task 17).

The start removes a `.new` that a crash left, and reads the file. The clock begins at the later of the
wall and the time of the file. The first rule that holds gives the hold:

1. A hold in the file stays, with its end.
2. The running mark set, or a `.new` found, holds for a quiet hour.
3. An incoherent sample holds for a quiet hour.
4. A wall more than 300 seconds before the time of the file holds for a quiet hour, as a step back
   across the stop. The ADRs name only the forward gap, which task 17 judges, so this rule is new.

Then the start writes the running mark. Before these rules, "Failing closed (task 17)" below decides
what a missing file and a file that does not read do.

A change that holds the clock takes effect first, and then it writes. The end of a hold, by its quiet
hour or by the resume, writes first. It takes effect only after a good write. The resume takes the wall
as it is, ends both kinds of hold, and the step test counts from its reading (review ZC-P-002). The
gate `Wrong` and an incoherent sample refuse it, and then nothing changes.

A write that fails at any step holds the clock with `ends = "resume"` in memory, and writes that hold
at once. This second write is the repair. Where it fails too, each tick tries again. A rename shows a
file to a process at once. Only the sync of the directory after it keeps the file over a power loss. Before a good write, a restart sees this:

| What failed                     | What a process restart sees | What a restart after a power loss sees |
| ------------------------------- | --------------------------- | -------------------------------------- |
| A step before the rename        | The file before the write   | The file before the write              |
| The sync of the directory       | The new file                | The new file, or a file before it      |
| The repair, before its rename   | The file of the first write | That file, or a file before it         |
| The repair, at its directory    | The repair                  | The repair, or a file before it        |

"A file before it" is any file since the last write whose sync of the directory succeeded. Every file
that a running server writes holds the running mark, so a restart holds for a quiet hour at least. Two
restarts run with no hold. The first finds the file of a stop, which holds the state at the stop. The
second finds the file of the stop before a start whose write of the mark failed, and that run swept
nothing.

A hold of the resume whose write was synced stays on the disk, with one exception. The resume can
clear it, reach its rename and fail at its directory. Then the repair can fail before its rename, or
at its directory. A restart can then see the clear, and it holds only for a quiet hour. The protocol
cannot hold more, because the rename shows the clear before the sync of the directory can fail.

**Failing closed (task 17).** The caller of the start says whether a zone relies on the clock
(`Reliance`). It reads that from the published configuration of the active generation, and a zone
with `record_expiry` that is frozen or stopped counts too.

| The file at the start                 | A zone relies on the clock              | No zone relies on it      |
| ------------------------------------- | --------------------------------------- | ------------------------- |
| Missing                               | A hold of the resume, in a new file     | A new clock, as task 16   |
| Damaged, of another version, unread   | A hold of the resume, and the file kept | The same                  |

A file that does not read stays as it is. The clock writes nothing over it, not the running mark, not
the hourly write and not the stop. So a damaged file stays for a person, and a file of a later version
keeps the state of that build. For a damaged file and a file of another version, the next start reads
it the same way and holds again. A read that the system refused can read at the next start. A node
where no zone relies on the clock keeps such a file too, so a zone that gains `record_expiry` later
waits for the resume.

The resume over a file that did not read moves it to `aging.clock.damaged` first, which replaces an
older copy, and syncs the directory. A file that is gone by then has nothing to move, and the resume
goes on. Where the copy is in the way, such as a directory under its name, the error names it. Then it writes the new file. A failed rename moves nothing, and
the next resume tries again. After the rename the file is the clock's own. A failed sync of the
directory there is a failed write: the clock holds until the resume and writes that hold. A second
resume then writes the new file, and does not move the copy again. A restart after that failure finds
the hold, or no file where the hold failed too. A power loss can bring back the old file.

**The outage (task 17).** The time of the file is the clock time of the last write of the server. A
start whose clock begins after it opens the outage of the stopped server, from that time. Every start
does, a short and clean stop included. While the outage is open,
each write keeps that time in the file: the mark of the start, the hourly write, a hold, a repair and
the stop. So a crash or a restart during the outage opens the same outage again. The limit of a sweep
is then the time of the file. The outage ends under the gate `Synchronized`. It ends at the tick that
ends a quiet hold, in the same write, or at a later tick of a clock that is not held. That tick comes
at least one hour of boot time after the last step or the start. The gate is read at that tick, and
need not say `Synchronized` for the whole hour. The resume ends it too. Its end writes the clock time
into the file before the limit moves to now.

A write of the end of the outage can fail. Before its rename, the file keeps the frozen time. At its
sync of the directory, the repair writes the hold of the resume with the frozen time again. Where the
repair fails before its rename, the file of the end stays. A restart then opens a new outage from the
time of that file, and the records before it go after its hold. A power loss can bring back any file
since the last synced one. In each case the run stays held until the resume.

`ZoneClock::limit` gives the limit of a sweep from the state on the disk. It checks the gate first,
then the clock, then the outage. The gate `Wrong` or `Unconfirmed` gives the reason `gate`. A held
clock or an incoherent sample gives `clock`. A record after the limit and at or before now gives
`outage`.

**The runtime (task 18a).** The server starts the clock once, after it publishes the active
generation, with `Reliance` from the zones of that generation. A frozen or stopped zone counts too.
A zone that gains `record_expiry` later runs on the clock as it is, and a reload never starts the
clock again. A task ticks it every 60 seconds. The clock of a running server sits behind one lock,
and each call samples the host and reads the gate under that lock. The stop takes the clock out
under the lock before the process ends, so no tick and no resume writes after it. The clock sets
`dns_zone_clock_held` at its start, at each tick and at each resume.

The resume with the server stopped starts the clock on its file, which writes the running mark,
then resumes it, then stops it. It starts as if a zone relied on the clock, so a missing file
starts with a hold of the resume (review ZC3-A-001). A damaged file goes aside before the end of
the hold, and a crash between them leaves no file, which holds until the resume. So the hold or the
mark stays on the disk until the end of the hold is renamed:

| A crash during                 | Before its rename          | After its rename            |
| ------------------------------ | -------------------------- | --------------------------- |
| The write of the mark          | The hold stays             | The hold stays              |
| The write of the end of a hold | The hold stays             | A hold for one quiet hour   |
| The clear of the mark          | A hold for one quiet hour  | The clock runs              |

A failed end of the hold is `Unwritten`, and the hold stays. A failed clear after a good end is
`Unfinished`. Where the clear failed before its rename, the mark stays, and the next start holds
for one quiet hour. Where it failed at the sync of its directory, the clear is in place, and the
next start runs, but a power loss can bring the mark back (review ZC3-003). A move aside that
fails names the move, not a write (review ZC3-004).

A panic under the lock of the clock breaks it for the rest of the run. Each tick, resume and stop
then says so: the loop and the stop log it as an error, and the route answers 500 `clock-broken`.
Nothing writes the file, so the next start finds the mark and holds for one quiet hour (review
ZC3-A-002).

**The resume (task 18b).** `POST /api/zone-clock/resume` and `tadoru zone clock resume` end any
hold and an open outage. The resume of a running server samples and judges under the lock of the
clock, so a resume that waited acts on the wall of the moment it acts. The gate `Wrong` refuses it,
and `Assumed` and `Unconfirmed` let it through, because the operator asks for it. A resume changes
the state of the clock of this node and no configuration. So it makes no command in the ledger, and
it has no durable audit and no replay by a key: its record is one line of the log at `info`, with
the caller. A second resume trusts the wall again, and says that no hold ended.

The outage of expiry. A stopped server cannot tell a real stop from a jump of the clock while it was
stopped. So at a start, a record whose expiry time falls after the last time of the file and at or
before now waits. It goes after one quiet hour with the gate `Synchronized`, or after the resume. A
record whose time came before the last time of the file was due while the server ran, so it goes at
the first sweep. The guarantee is this: no record goes early while the clock is held. The clock is trusted
again after its quiet hour with the gate `Synchronized`, or after the resume. Then each record past
its time goes. Expiry has no grace after that, as aging has. This outage rule is the rule of expiry
alone. Aging keeps its own graces of
ADR-156 point 11.

The names. ADR-156 point 15 names the resume `POST /api/aging/resume` and `tadoru zone aging resume`,
and point 18 names the gauge `dns_aging_clock_held`. None of them is built. ADR-334 gives them new
names, because the clock now serves both sweeps: `POST /api/zone-clock/resume`,
`tadoru zone clock resume` and `dns_zone_clock_held` (Zeus decisions 202 and 203). The route sits
outside `/api/zones/{id}`, because `clock` is a valid zone id (review ZE-A-017). The socket rule of
ADR-156 point 15 holds for the new name.

### The expiry sweep

A writer of the journal removes each record at its expiry time. The exit criterion of the phase
holds it: at the expiry time the record leaves the zone, and the journal holds the change. As built
in task 19, a record of a delegation leaves with its group, at the latest expiry time of the timed
records of the delegation (decision 496, below).

**The pure part.** `Zone::remove_expired(limit)` gives the change of one sweep: every record, served
or off, whose expiry time is at or before `limit`, oldest first, then in canonical order. The
limit is now, or the last time of `aging.clock` while the outage rule holds the records after it
(review ZE-A-006). One sweep
takes at most 1,000 records and 1 MiB in the journal, the bound of a sweep of aging (ADR-156
point 8). The rest waits for the next sweep, which follows at once. A served record leaves as
`Removal::Deleted`, and a record turned off as `Removal::DeletedWhileOff`. The serial moves once, by
the scheme of the zone. The SOA never leaves, and the reader already refuses its mark.

As built in task 19 (decision 496, review ZE-P-001): a sweep never splits a delegation. The timed
records of one delegation are one group: the NS and DS records of its cuts, and the glue below them
or that their NS records name. Cuts that share glue are one delegation. The group is due at the
latest expiry time of its members, so the glue of a cut that expires before its NS waits for it.
Each other record is a group alone. The groups go oldest first, then by their least member in
canonical order. A group goes whole or waits: the first group that does not fit stops the sweep,
and a first group past the bound goes alone. So the bound never cuts a delegation that its glue
ties into a zone that `DsPlace`, `BelowCut` or `NoGlue` refuses. The frame lists the records in the
order of the zone, as the sweep of aging does. A zone without `record_expiry` is
`NotSwept::ExpiryOff`, whatever a replay left in it.

The groups do not see every rule that ties two records. An MX whose target a wildcard CNAME covers
once the address of the target goes (`TargetIsAlias`, review ZE-A-001), and two cuts whose servers
sit below each other with no glue (`NoGlue`, review ZE-001), can fall on both sides of the bound.
So where the zone after a sweep breaks a rule and the bound left groups, the sweep tries each
shorter prefix of its groups, the longest first, and takes the first that passes (decisions 503 and
507). Whether a prefix passes is not monotone in its length: a prefix can pass between two that
fail, so a search that skips a prefix, such as a binary search, can miss every one that passes and
refuse the zone at each try (review ZE-F-001). The scan misses none. So where any prefix of the
groups passes, the sweep takes the longest, removes at least one group, and the next sweep starts
again from the oldest group that is left. Each prefix that it takes passes every rule of a zone in
the rebuild, so each sweep stays all or nothing. The scan costs up to 999 rebuilds of the zone more
than the sweep, once per try, and only where the bound left groups and the whole prefix breaks a
rule. Where no prefix passes, the sweep is refused with the change and the error of the whole
prefix, and is due again after 1 hour.
Where every due group fits and the zone after breaks a rule, the zone as the operator timed it
breaks the rule, such as a timed NS of a cut whose glue has no time. That sweep is refused, with no
scan, until the operator changes a time.

`Zone::next_expiry` gives the earliest due time of a group of the zone by the same groups: a record
alone at its expiry time, and a delegation at the latest expiry time of its timed records (review
ZE-A-002). The wakes and `next_at` below read it, so a delegation whose glue is past its time and
whose NS is not wakes no sweep that removes nothing.

**The writer.** `Payload::RecordExpiry` has the origin `expiry`. It goes through the journal path
under the lock of the applier, as the sweep of aging does (ADR-156 point 13). The task A6b of
`10-dynamic-updates-later.md` plans the same writer for aging:

- It computes its change before its row. An empty sweep records no row.
- Its command id is `expiry:` and 128 fresh random bits, and the ledger forgets it 7 days after it
  finishes, with the origins of ADR-157.
- It is all or nothing. Where a rule of the zone or a check across files refuses the zone after the
  sweep, the sweep removes nothing and records no row.
- It counts from the serial witness, and writes its row before its append, through `judge_writer`
  and `write_writer_row` (task 11 of `12-zone-replication/01-serial-witness.md`). Its publish adds
  one difference to the list of differences of its zone, so IXFR and NOTIFY follow it.
- It joins the writers that try an owed result first (ADR-095 Decision 6). It passes over a zone
  with a command at `received`, such as a sweep whose finish did not take (review SW-P-002).
- It reads the limit under the lock of the applier, and holds the lock of the zone clock from the
  limit through its publish, so no hold and no stop of the clock lands between them (review
  SW-P-001). The locks go in that order.

**The wakes (review ZE-P-009).** A task of `tadoru` keeps four kinds of wake, and sleeps until the
earliest of them:

1. The deadline of a zone, where the zone can sweep now: the earliest due time of a group
   (`Zone::next_expiry`) that the outage rule does not hold, but not before the retry time of the
   zone.
2. The retry of a zone: after a failure or a refusal (below).
3. The tick of the clock: every 60 seconds. It samples the clock for a step, reads the gate, and
   ends a hold that its quiet hour ended. The clock of aging ticks the same way.
4. A publish of the view of the zones, which can change a deadline or the state of a zone.

A zone that cannot sweep now gives no deadline. Such a zone is frozen, turned off, held stopped, at
its files, unsettled or listed, or has a command at `received` (ADR-156 point 14). Or the clock
blocks it. A record that the outage rule holds gives no deadline either. The end of the outage is
an event of the clock, which the tick sees. The task looks at each such zone again at each publish
and at each tick. So a past time of a frozen
zone never wakes the task in a loop. The task sees the end of a block within 60 seconds. A suspend of
the host is no step, because the boot-time clock counts it.

At a deadline, the task submits one sweep for each zone that is due, one zone at a time, in the
order of the time. A sweep gives way to waiting updates for up to ten minutes, by the rule of
ADR-081. So where the zone takes changes, the clock is not held and no update waits, the task
looks at a record within a second of its time. Under a load of updates it looks up to ten minutes
after it (review ZE-A-012). Then the sweep waits for the writer that holds the lock of the
applier, such as a checkpoint, so these bound the scheduling and not the end of the removal
(review SC21-P-007). The zones go one at a time, so a zone that falls due while the sweep of
another waits looks right after that sweep (review SC21-002). A backlog that the bound cuts into
several sweeps gives way to the updates once, for 10 minutes, and then drains (review SC21-A-005).
A refusal waits an hour, unless the serial or the expiry times of the zone change first (review
SC21-A-006). The task sleeps on the monotonic clock, so after a suspend of the host it
looks again at the next tick, within a minute.

A sweep can fail, such as at a write of the journal. The zone is then due again after 1 minute,
and after twice the wait each time, up to 1 hour. A zone that a rule refused is due again after 1 hour.

**What blocks a sweep (review ZE-P-013).** `expiry` of `GET /api/zones/{id}` holds `next_at`, the earliest
due time of a group of the zone (`Zone::next_expiry`). A record of a delegation can be past its
own time and wait for its group, and that is no block: `next_at` names the time of the group. A
group can be past its time and still in the zone. Then `blocked` names the first reason, and
`retry_at` gives the time of the next try where one is set:

- `gate`: the clock gate says `Wrong` or `Unconfirmed`
- `clock`: a step or a start holds the clock, and the quiet hour or the resume ends it
- `outage`: the record waits for the outage rule of the zone clock
- `state`: the zone is in a state that the sweep passes over, named in `state`
- `rule` or `cross-file`: a check refused the last sweep
- `failed`: the last sweep failed, with `retry_at`

The field `expiry` is absent where the zone has no `record_expiry`. The list `GET /api/zones` leaves
it out. `GET /api/zones/{id}` also gives `record_expiry`, and the `ns_ttl` of the zone (below).

As built (task 22, the plan pass ES22-P-001 to ES22-P-012, decision 545): the scheduler publishes
`tadoru_core::ExpiryReport` with one pointer swap after each read and after each outcome of a
sweep. Its reason of a zone comes from the facts of its timer: the typed block of the clock, the
parked state, the outcome that the writer gave (a state passed over or a block of the clock that
the read did not see), and the refusal or the failure while its retry waits. Each entry carries
the version of the records that the scheduler read, from the view of the very snapshot whose zones
it read, or none where the two differ; then it looks again a second later. The route gives its
reason only where the zone it serves has the same version, so a fix never shows the reason of the
zone before (reviews ES22-001, ES22-A-003). A writer outcome keeps that version only where the
live set is still the snapshot of the read after the writer, so the writer judged those records;
else the zone has no version until the next read (ES22-F-001). `checked_at` and `retry_at` are wall time from the
sample, while the limit judges the records (ES22-004), and `retry_at` comes with `rule`,
`cross-file` or `failed` alone. The task publishes its end, `Stopped` or `Failed`, from a guard
made before the spawn: an abort before its first poll, a panic and a broken clock included. After a
failure, each zone past its time reads `clock`, and the route says so too where no report is there.
The full health report, after a credential, names the zone clock and the gate once, and lists the
zones that a check refused or that failed. The zone clock shows where it holds a zone, where it or
the task broke, or where a write of `aging.clock` failed; an outage only where a zone waits for it
(ES22-A-001). An ended task shows where a live zone holds a timed record, read from the live
zones, so a task that died before its first report shows too (ES22-F-002). A terminal state comes
first, with the restart in its way out, and a failed write
adds the fix of its step beside it. An incoherent sample and a gate that a sweep met reach the
report of the node too (ES22-002). A state and the outage give no warning; the warnings of a zone
and a reason, of the gate and of the zone clock, and of a failed write of `aging.clock`, go once a
day, in place of once an hour (decision 535), and a write that takes ends the limit of its warning.
A sweep that panics still logs an error each time. The warning of a failed write, and `tadoru
health`, name the fix of the step before the resume.

### A new zone takes its serial scheme

`POST /api/zones` takes `serial`: `increment`, `unixtime` or `date`. The new primary writes it into
its `zone.toml`, and its first serial is the step of that scheme from 0 (`08-zone-defaults.md`).
Absent, the zone takes the scheme of `[zones]`, as today, and its `zone.toml` names none. A stub
takes no serial, so `serial` on a stub is `422 invalid-zone`.

`PUT /api/zones/{id}/import` takes the query `serial` with `name`. The new zone writes it into its
`zone.toml`. The SOA of the file keeps its serial, and the scheme moves it at the next change. A
`serial` without `name` is a `400`, because a replace keeps the `zone.toml` of the zone. `PATCH
/api/zones/{id}` already changes `serial` of a zone that exists.

The zone file stays on the import route (decision 4). ADR-150 gives the master file a route of its
own. Its "Why not a field of `POST /api/zones`" keeps the file out of that JSON. JSON escapes
the text, so the body can grow to twice the file. So item 1 of
`00-phase.md` names the import route for the zone file of a new zone.

### The lifetime of an NS set

`[zones]` of `server.toml` gains `ns_ttl`, and `zone.toml` gains the same key, which wins (decision 5). It is
0 to 2147483647 seconds. Absent, an NS set takes the lifetime of `default_ttl`, so every server of
today writes the same zones after the upgrade. The schema gives its limits and says that it waits
for no restart. Its default is the text "the value of `default_ttl`", because no fixed number keeps
the zones of today.

- The NS set of a primary that `POST /api/zones` makes takes `ns_ttl`. The addresses of the name
  server keep `default_ttl`. A static stub that the route makes takes `ns_ttl` for its NS set too.
- An add of an NS record through the API, to a set that the zone does not serve and with no
  lifetime of its own, takes the most specific key: `ns_ttl` of `zone.toml`, then `ns_ttl` of
  `[zones]`, then `default_ttl` of `zone.toml`, then `default_ttl` of `[zones]`. That is rule 4 of the
  lifetimes of ADR-095 Decision 3, for the type NS.
- An update of RFC 2136 states its own lifetimes, so `ns_ttl` does not touch it.
- The read (review ZE-P-014). `GET /api/zones/{id}` gives `ns_ttl`, with `set` (the key of `zone.toml`,
  null where the zone inherits) and `in_force` (the lifetime of a new NS set, one that the zone
  does not serve, where an add names none; an add to a served set keeps the lifetime of that set). So the console
  shows the override and tells it from the inherited value. A `PATCH` with `null` clears the
  override, as for the other keys of `zone.toml`.

### The import into a zone that exists

`POST /api/zones/{id}/records/import` adds the records of a zone file to a zone, through the journal
path, as one change of records (decision 3). So a zone that takes dynamic updates takes it too, unlike
`PUT /api/zones/{id}/import`, which writes a revision.

**The request.**

- The body is the text of a master file, read as UTF-8 whatever its `Content-Type` says, as the
  import of ADR-150 reads it. It is 1 MiB at most (`413 body-too-large`).
- The origin of the file is the apex of the zone. Relative names, `$TTL` and `$ORIGIN` read as in
  `records.zone`. An `$INCLUDE` line is `422 invalid-import`, as on the other import. A line that
  does not read is `invalid-import` with its line and its reason.
- The query `replace` is `false` by default. With `true`, each set that the file names is replaced,
  so the set takes the records of the file and its lifetime.
- `Idempotency-Key` is required, and `If-Match` takes the records version, as for the record change.

**The admission (reviews ZE-P-006 and ZE-A-003).** The import has a bound of its own, apart from the
1,000 items of `Edit::new`. `zone::RecordImport` holds the parsed file, with the notes and the
replaced sets that come from it. The name stays apart from `config::zone_import::Import`, the
import of a whole zone (review ZE-A-015).

- The parse stops past 10,000 records in all (`zone::MAX_IMPORT_RECORDS`), the skipped ones and
  the ANAME lines included: `413 too-many-records`, at the line of the record that passes them
  (review ZI-P-005). This bounds the work before the lock.
- `RecordImport::read` reads and checks the file alone, before the lock. Each record takes the
  lifetime that the reader gives it: its own, that of `$TTL`, or the last one stated (RFC 1035
  section 5.1). A record with none of the three is `invalid-import`, as in `records.zone`. A type
  that a signer makes is `invalid-import` with the reason of the reader. The rules of a record
  change that the file decides alone run there, at the line of the file: `comment-form` on the
  comment of every record that the merge adds, `expiry-time`, `named-twice`, `two-lifetimes` and
  `replaces-itself`. So the answer to them is the file's alone, whatever the zone holds.
- The planner takes an `Edit`. `Edit::of_import` builds one from a `RecordImport` under the lock:
  an add for each record, with `replace` a replace item for each set that the adds name, and the
  notes. Its bound is 30,000 lines, an add, a replace item and a note for each record, in place of
  the 1,000 lines of a request (review ZI-P-001). So every rule of the record change holds.
- The real limit is the cap of the change: `MAX_CHANGE_RECORDS` (10,000) records in its lists, the
  SOA before and after included, and `MAX_CHANGE_OCTETS` (1 MiB) in the frame, its notes included
  (`crates/zone/src/edit.rs`). So a file of plain records passes up to 9,998 adds. Each note writes
  its record again in the section of notes, so a file with many comments passes with fewer
  records. A file past the cap is `422 change-too-large`, which names the way out.

- The SOA of the file is skipped, because the zone keeps its own SOA and its serial moves by its
  scheme. A record turned off in the file is skipped, because a merge adds served records alone.
  A `;refreshed=` mark gives no time of aging, as for any add of the API (ADR-156 point 1). A
  skipped record names no set for `replace`, and its comment and its expiry time go with it
  (review ZI-P-006).
- A file whose records are all skipped is no refusal. It answers `200` with `result: unchanged`,
  and journals nothing. A file that holds no record at all, such as an empty body, is
  `422 invalid-import`, because it is the wrong file.
- An ANAME in the file is `aname`, at the line of the first one, after every refusal of the
  reader itself. An ANAME that the reader refuses, one turned off or one with a mark that the
  reader does not take on it, is `invalid-import` with its reason (review ZI-A-007). A record
  outside the zone is `outside-zone`.
- A `;expires=` mark on a record that the merge adds, in a zone without `record_expiry`, is
  `expiry-off`, whatever the zone serves and with or without `replace` (review ZI-P-002). The note
  that sets it goes to the planner, which refuses it in its own order of rules, after
  `outside-zone`, `turned-off` and the rules of the lifetimes.
- Each refusal names the line of the file in `line`, in place of a list and an index
  (`zone::ImportLines`).

**The notes (review ZE-P-007).** The import resolves the notes of the file against the zone under the
lock:

- A record that the zone does not hold takes the comment and the expiry time of the file.
- Without `replace`, a record that the zone serves keeps its own notes, whatever the file says.
- With `replace=true`, each record of a named set that stays takes the notes of the file. Where the
  file has no comment or no expiry time for it, the import writes a clear. So the set ends as the
  file states it.
- The work under the lock is the records of the file, the records that the zone serves at their
  names, one pass over the records turned off, and the zone after that the engine builds. The
  planner groups the records that each replace takes once (review ZI-P-003). It reads what an add
  of a WKS record replaces from a map of the WKS records that stay in its set, built once for the
  plan, where a walk of the set for each add was quadratic (review ZI-A-001). Two release checks,
  ignored by default, hold the cost: 4,000 replaced sets of 24 records each, 92,000 records taken
  and refused by the cap at the end, and 9,998 WKS records added to a set of 89,000 at one name.
  Each holds a bound of 10 seconds. One run measured 0.75 seconds and 0.99 seconds, and the WKS
  check took 204 seconds before the map.
- The count `removed` is `Outcomes::taken`, the served records that the replace items take. A
  retime takes none, and neither does the SOA that the serial moves (the plan of task 23, Q7).

**The answer and its recovery (review ZE-P-008).** The answer is `200` with an `ETag` of the version after
it, and the schema `RecordsImported`: `command`, `result` (`applied` or `unchanged`), `serial`,
`version`, and the counts `added`, `removed`, `in_effect` and `skipped`. `removed` counts the
records that a replace took away.

- The command is a `records:` command in `record_changes`, so one key names one row across the two
  routes. A key that a record change used and an import uses again is `key-reused`, and the other
  way too.
- The row gains `kind`, `change` or `import`, and the four counts, in the migration of task 13.
  A refusal of an import names the line of the file with the list `file`. The fingerprint of an
  import is
  `SHA-256("tadoru/record-import/v1" ‖ field(zone id) ‖ replace as one octet ‖ field(text))`.
- The pending row of an import keeps the four counts in place of the outcomes of a change. The
  planner gives them under the lock, before the append, and the row takes them in the transaction
  that writes it as pending. A trigger keeps `kind` and the four counts as the pending
  row wrote them until the row settles (review ZE-C-002). So a recovery after an append builds `RecordsImported` from the row,
  as it builds `RecordsChanged` from the outcomes today.
- A refusal that the key keeps holds the line of the file. A repeat gets it again.
- A restore closes the keys of an import as it closes the keys of a record change (ADR-095
  Decision 10).

### The routes of this feature

| Method and path                            | Role                  | What changes                                     | Console page                                                       |
| ------------------------------------------ | --------------------- | ------------------------------------------------ | ------------------------------------------------------------------ |
| `POST /api/zones/{id}/records`             | `operator` or `admin` | Lists `replace` and `notes`, and their outcomes  | The page of one zone: the record dialog and its review (phase 06)  |
| `GET /api/zones/{id}/records`              | Any role              | `comment` and `expires_at` on each `RecordLine`   | The page of one zone: the records table (phase 06)                 |
| `GET /api/zones/{id}`                      | Any role              | `record_expiry`, `expiry` and `ns_ttl`           | The page of one zone: its header and its form (phase 06)           |
| `PATCH /api/zones/{id}`                    | `operator` or `admin` | `record_expiry` and `ns_ttl` of `zone.toml`      | The page of one zone: its form (phase 06)                          |
| `POST /api/zones`                          | `operator` or `admin` | `serial`                                         | Zones, "Add zone" (phase 06)                                       |
| `PUT /api/zones/{id}/import`               | `operator` or `admin` | The query `serial`, with `name`                  | Zones, "Add zone" from a zone file (phase 06)                      |
| `POST /api/zones/{id}/records/import`      | `operator` or `admin` | New: the records of a zone file into a zone      | The page of one zone, "Import records from a file" (phase 06)      |
| `POST /api/zone-clock/resume`              | `operator` or `admin` | New: the resume of the zone clock (ADR-334) | The page of one zone, where `blocked` is `clock` or `outage` |
| `GET`, `PATCH /api/server` and the schema  | As today              | `zones.ns_ttl`                                   | DNS, Zones tab (phase 07, feature 01)                              |

Each write route also takes the server's own uid or root on the socket, as its neighbors do. For
the new import route and the resume, that is a change of authorization, which the ADR below names
(ADR-087, ADR-150, ADR-156 point 15). Each change route takes the forgery token of a session, as
every write route does.

### What an operator sees

- The console shows the comment and the expiry time of each record, and sets both in the record
  dialog. `tadoru zone records` and the export show them as the file writes them.
- `GET /api/zones/{id}` names the next expiry time, and why a record past its time is still there.
- The metrics: `dns_records_expired_total{zone}`, a counter.
  `dns_record_expiry_blocked{zone,reason}`, a gauge with the reasons of "What blocks a sweep".
  `dns_zone_clock_held`, 1 while the zone clock is held. ADR-334 gives the gauge of ADR-156 point
  18 that name, because one clock serves both sweeps. `manual/observability.md` names each.
- A warning per zone and reason at most once a day, and one warning at each step of the clock.
  `tadoru health` names a held clock, a gate that blocks, and a zone whose sweep a rule refused.
- Each sweep is a command of the origin `expiry` in the ledger, and its frame is in the journal.
- A downstream cache keeps a removed record for up to its lifetime. `manual/zones.md` says to give
  a record with an expiry time a short lifetime.

### The backup boundary (review ZE-P-011)

The archive carries the generations and no journal (`manual/backup.md`). So:

- A comment or an expiry time in the files of a generation is in the archive.
- A note that the journal took after the last checkpoint is not in the archive, as an update after
  the last checkpoint is not. A restore loses it.
- A restore lists a zone whose journal the restored revision cannot bind. A listed zone serves the
  restored files and takes no change, and the sweep passes over it, so a record past its time
  stays. The zone is at its files (`ZoneState::AtFiles`, and the sweep gives
  `PassedOver::AtFiles`), so `expiry` says `blocked: state`, with the state at its files.
- The way out is the way out of a listed zone today. A zone with its journal takes
  `tadoru zone checkpoint <zone>`. A zone with no journal, as after a restore onto a new machine,
  takes no checkpoint: its reason says that the journal is missing, and its way out is
  `tadoru zone journal remake <zone>`, then `tadoru zone journal settle-freeze <zone> --not-frozen`,
  and a start (decision 538). After it, the next sweep removes each record past its time. A record
  whose time fell inside the outage of a stopped server waits for the quiet hour or the resume, as
  "The zone clock" says.
- A restore keeps the `aging.clock` of the state root that it writes, and the archive carries none.
  So only a root with no such file, such as a new machine, starts with no clock file, and a zone
  with `record_expiry` then holds the clock until the resume, by the rule of failing closed
  (review T25A-A-005).

`manual/backup.md` says each of these.

### Failure and crash points

1. A crash after the append of a frame of notes, before the publish: the start reads the frame and
   replays it, as for any change (ADR-070).
2. A crash in a sweep before its row: nothing happened, and the next sweep starts again. After its
   row and before its append: the start settles the row as for every journal writer (ADR-095
   Decision 6). After its append: the start replays the frame.
3. A crash of an import after its pending row: the recovery builds `RecordsImported` from the
   counts of the row where the frame is in the journal, and settles the row as a record change
   otherwise.
4. A sweep that a rule or a check across files refuses: no row, no frame, every record stays, one
   warning, the gauge, and a new try after 1 hour.
5. A write of the journal that fails: the sweep fails, and the zone is due again after its wait.
6. A step of the wall clock: the clock is held, on the disk, until one quiet hour or the resume. A
   crash or a restart during the hold keeps it.
7. A crash during a write of `aging.clock`: the start deletes the `.new`, and holds the clock.
8. A missing or damaged `aging.clock` on a node with a zone of `record_expiry`: the clock is held
   until the resume.
9. A file whose `;expires=` mark does not read, in a zone with the key: the revision is refused with
   its line. A file that runs in a zone without the key holds the text as a comment.
10. An older build over this state root: a build before schema 24 refuses the newer
    `control.sqlite`, and a build of schema 24 from tasks 20 to 23 opens it and cannot read the rows
    of a merge, as "A downgrade" says.
11. A rollback or a restore takes the notes of its target files exactly. A rollback that turns
    `record_expiry` on over an expiry time in the past is refused. A rollback to a revision without
    the key clears the expiry times. A restore follows "The backup boundary".

### The ADR this feature needs

ADR-069 says that its marks are the only extension of the file format. Phase 11 says that the
comment and the mark of an expiry time need an ADR that supersedes that rule. Task 1 wrote it into
the log as ADR-334, with these points. ADR-334 also holds the decisions below and the names of the
zone clock. The ADRs that it supersedes in part carry a line that names it, and its header names
the ADRs that it adds to.

1. The comment on the line where a record ends, after its marks, is the comment of the record. The
   zone carries the comment of its SOA across each move of the serial. `;expires=` is a second
   mark, read only in a zone with `record_expiry`. This supersedes the last consequence of ADR-069,
   and amends ADR-156 point 5 for the order of the marks.
2. `record_expiry` turns the expiry times of a zone on. A revision that turns it on, a rollback
   included, is refused over an expiry time at or before now. A revision that turns it off is
   refused while the zone at its head holds an expiry time. A rollback to a revision without it
   clears the expiry times in its transaction.
3. A frame of the journal gains an optional section of notes. A frame that changes no record keeps
   its serial, whatever its times and its notes. The witness and the differences leave notes out.
   This adds to ADR-070, ADR-156 point 3, ADR-194 and ADR-195.
4. The bound of ADR-094 counts the octets of each comment and 3 more, and 32 octets for each
   expiry time. This adds to ADR-094.
5. The apex keeps one NS record with no expiry time, as a rule of the zone for every writer.
6. The clock half of ADR-156 points 9 and 10 lands before the graces of aging, under the name of
   the zone clock, with the outage rule of expiry. The resume is `POST /api/zone-clock/resume` and
   `tadoru zone clock resume`, and the gauge is `dns_zone_clock_held`. This amends ADR-156 points
   15 and 18. The resume sits outside `/api/zones/{id}`, because `clock` is a valid zone id
   (review ZE-A-017).
7. The expiry sweep is a writer of its own, of the origin `expiry`, on the zone clock. This adds to
   ADR-082, ADR-156 and ADR-157.
8. The record change gains `replace` and `notes`, with the lifetime of a replaced set and the
   fingerprint `v4`. Rule 4 of the lifetime of an add to a new set takes `ns_ttl` first for the
   type NS. This amends ADR-095 Decision 1, for the lists of the payload. It
   amends Decisions 2, 3 and 4, and Decision 6, for the row of a key and its outcomes.
9. `POST /api/zones/{id}/records/import` merges a zone file through the journal path, with its own
   admission, a `kind` and the counts in the row of its key. A restore closes its keys as it closes
   those of a record change. The kernel's word on the socket proves an operator for it. This
   extends ADR-087, ADR-150 and ADR-095 Decision 10.
10. No downgrade crosses this build, as for each migration of `control.sqlite`. A build of
    schema 24 from before the merge of a zone file opens the store and cannot read the rows of a
    merge, as "A downgrade" says.

The serial scheme of a new zone needs no ADR. The zone file stays out of `POST /api/zones`, as
ADR-150 decided in its "Why not a field of `POST /api/zones`".

### Decisions

The maintainer took option (a) of each of the seven questions of the plan, on 2026-11-05. The
design above follows them.

1. The comment of a record. The comment on the line where a record ends, after its marks, is
   the comment of the record. So the notes that operators wrote by hand show in the console. A
   mark of its own was refused, because it hides those notes. A file beside `records.zone` was
   refused, as ADR-069 and ADR-022 refuse it (the maintainer, 2026-11-05).
2. The clock of the expiry sweep. The sweep reads the durable zone clock, which this feature
   builds from the clock half of ADR-156 points 9 and 10. The graces of aging stay parked. A hold
   in memory was refused, because a forward jump and a restart then delete records early (the
   maintainer, 2026-11-05).
3. The import into a zone that exists. A new route merges a zone file through the journal path,
   with its own bound, the notes resolved against the zone, and its counts in the row of its key.
   A merge as a revision was refused, because a zone that takes updates refuses every revision of
   its files (the maintainer, 2026-11-05).
4. The zone file of a new zone. It stays on `PUT /api/zones/{id}/import?name=`, which gains
   `serial`. `POST /api/zones` gains `serial` alone, as ADR-150 keeps a master file out of its
   JSON (the maintainer, 2026-11-05).
5. `ns_ttl`. It is a key of `[zones]` and of `zone.toml`. It sets the NS set of a new zone and an
   NS record that the API adds to a new set without a lifetime. `GET /api/zones/{id}` reads it
   (the maintainer, 2026-11-05).
6. An expiry time on a record turned off. The record keeps its expiry time and its comment
   while off, and the sweep removes it at its time (the maintainer, 2026-11-05).
7. Old text in the files of today. Only a zone with `record_expiry = true` reads the mark
   `;expires=`, and the revision that turns the key on is refused over an expiry time in the past.
   So no file of today deletes a record by itself. A migration at the upgrade was refused for its
   states. A mark tied to the form of aging was refused, because it is easy to confuse (the
   maintainer, 2026-11-05).

## Tasks

The first task is the ADR. The decisions below and the Codex plan pass r0 came before it, and the
review r1 of Athena on the draft. The feature changes the journal, the format of a zone file, a
store, a durable clock and an authorization. Each task that adds a route or a field writes
`manual/api.md` again, in the same commit: `TADORU_WRITE_API_REFERENCE=1 cargo test -p api
reference`. Each task that changes a format refreshes its fuzz seeds in the same commit:
`TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`. Each task that adds a metric adds its row to
`manual/observability.md`, which `tadoru/tests/manual.rs` holds to the metrics. Each task is one
commit of about 400 changed lines of code and docs, with its tests on top.

- [x] 1. Docs: the ADR of "The ADR this feature needs", with the seven decisions, in
      `docs/00-project/02-decisions.md`. In the same commit, the renames that the ADR makes and
      the split of A6a (Zeus decision 202):
      - `10-dynamic-updates-later.md`: A6a keeps the graces of aging alone, needs tasks 16 to 18
        of this file, and names the resume `POST /api/zone-clock/resume` and
        `tadoru zone clock resume`. A6c names the gauge `dns_zone_clock_held` of task 18.
      - `05-dynamic-updates.md`: the resume of the clock of aging takes its new name.
      - `00-project/05-storage-layout.md`: the row of `aging.clock` names the zone clock, its
        resume, and the zones with `record_expiry`.
      - this file, as built from the decisions.

      What it built: ADR-334, with a line that names it on each ADR that it supersedes in part
      (ADR-069, ADR-095, ADR-156). Its header names the ADRs that it adds to. It also built the
      three renames, the split of A6a and the glossary term "Zone clock".
- [x] 2. `api` and `config`: `serial` of a new zone, in `POST /api/zones` and in the query of
      `PUT /api/zones/{id}/import` with `name`. The key goes into `zone.toml`, and the first serial
      of `POST /api/zones` follows the scheme. `serial` is part of the identity of a keyed request:
      `new_zone_identity` and the `identity_of` of the import take a new form only where `serial`
      is there. So a request of today keeps its identity (review ZE-A-014). `manual/zones.md`.
      Tests:
      - each scheme writes its key and its first serial
      - a stub with `serial` is `invalid-zone`, and `serial` without `name` is a `400`
      - one key with another `serial` is no repeat, on both routes
      - control: a request with no `serial` writes no key and keeps the identity of today

      What it built: the schema `SerialScheme` (`increment`, `unixtime`, `date`) for the body of
      `POST /api/zones` and the query of the import. `ZoneDefaults::new_zone_text` takes the scheme
      of the request for the first serial, and `zone_defaults::serial_word` writes the key. A
      request with `serial` takes form 4 of `new_zone_identity`, which is form 3 with the scheme
      at its end. The import names the key in the `zone.toml` of its identity, and a make with no
      `serial` writes the text of before. Two tests hold the command of a request of today to
      the literal that the build before gave. `new_zone` takes the clock as `now`, so a test
      holds the first serial to literal days. A word that is no scheme is a `422` of the body on
      `POST /api/zones` and a `400` of the query on the import, before the identity.
      `tadoru zone import` names no scheme yet: task 26 has the open line.
- [x] 3. `config` and `zone`: `ns_ttl` in `[zones]` and in `zone.toml`, with its bound, its schema
      and its row in `manual/configuration.md`. `ZoneDefaults::new_zone_text` writes the NS set of a
      primary and of a static stub at `ns_ttl`. Rule 4 of the lifetimes of an add takes the most
      specific key for the type NS. Tests:
      - a zone made with `ns_ttl`, and the control without it
      - the four levels of the keys for an NS add, and an A add that keeps `default_ttl`
      - a configuration of today that writes the same zone after the upgrade

      What it built: `ns_ttl` of `[zones]` and of `zone.toml`, from 0 to 2147483647, with the rule
      `zones.ns_ttl` for the schema and the body of `PATCH /api/server`. It has no fixed default, so
      the default `server.toml` names it in prose. A stub refuses it in `zone.toml`, as it refuses
      `default_ttl`. `zone::Overrides` carries it. `zone::AddLifetimes` gives rule 4 a lifetime
      for each type, the default and `ns` for an NS set, and `Zone::edit` takes it in place of one
      lifetime. The record change finds `ns` by the four keys. `new_zone_text` writes the NS line
      at `ns_ttl` where the table names one, and the line of before without it. The static stub
      of `POST /api/zones` writes its NS lines in the same way. A `PATCH /api/server` of a key
      that the shipped `server.toml` documents in prose alone, `ns_ttl` or `name_server`, brings
      the commented `# [zones]` to life and writes the key under its paragraph (review NT-A-001).
      The property test and the seeds of `zone_edit` draw NS sets and hold each to the lifetime
      that the rules give (review NT-001).
- [x] 4. `api`: `ns_ttl` in `GET /api/zones/{id}`, with `set` and `in_force`. `manual/api.md`.
      Tests: a zone that inherits, one that overrides, and a `PATCH` with `null` that clears the
      override and reads back as inherited.

      What it built: `ns_ttl` of the read of a primary zone is `{set, in_force}`, as `replication`
      is: present on `GET /api/zones/{id}` alone, absent from the list. `set` is the key of
      `zone.toml` or `null`; `in_force` is the lifetime of a new NS set, one that the zone does
      not serve. A stub has no `ns_ttl` in its read, as it takes none in `zone.toml`.
      `ZoneDefaults::ns_lifetime` holds the four levels, and the record change and the read both
      call it, so the two cannot differ.
- [x] 5. `zone`: the comment of a record, read. The reader keeps the comment of the line where each
      record ends, after its marks, for a served record and for an `;off` line. `Zone` holds `Notes`
      by identity, and the comment of its SOA apart. `Zone::export` writes each comment. The bound
      of ADR-094 counts it. The oracle of `zone_read` reads comments. `manual/zones.md`. Tests:
      - a comment after a record, after its marks, and on an `;off` line
      - a comment after the `)` of a record of several lines, inside the parentheses, and on a line
        of its own
      - a comment of 70,000 octets in a file that loads, and the comment of the SOA

      What it built: `zone::RecordComment` and `zone::Notes`, with `Zone::notes_of`,
      `Zone::comment_of`, `Zone::soa_comment` and `Zone::notes`. `master::File` gives the comment of
      each record by its place, and the comment of an ANAME or a directive is none. The export
      writes each comment after the marks, as `; <comment>` with none, and after the `)` of the SOA.
      On a line with a mark, a comment with a word that starts `;refreshed=` keeps its line, and the
      export writes that word as `; refreshed=` (decision 269, `Zone::comment_as_written`), and the
      checkpoint that writes it logs a warning that names the record. A zone with no comment exports
      as before. `Zone::text_bound` counts each comment and 3 more, and one more for each such word.
      The frame of the journal carries no note yet (task 7). The oracle
      `tests/support/comment_rules.rs` reads the comment of the last line of each entry, and the
      text without comments reads as the same zone. The operator texts of the checkpoint and of
      `zone export` say that the export keeps the comment of each record.

      With it, in the same commit (decision 268): the carry of the notes, taken from task 8 so
      that no writer drops a comment. Each change of records keeps the notes of the
      records that stay, served or off, and the comment of the SOA. The fold drops the notes of a
      record that left mid-run, as the replay one by one does, and tracks only the identities with
      notes (review CR-003). `Change::text_bound_after` counts the comment of each record that
      leaves or joins. The checkpoint compares the notes and the comment of the SOA, so a kept text
      that lost or brought back a comment gives way to the export, and it keeps the bound of the
      zone that its text reads back as (reviews CR-002, CR-A-001, CR-A-002). It compares each
      comment as the export writes it. The commit passes about 400 lines by a size exception
      (decision 268).
- [x] 6. `zone`: the mark `;expires=`, read and exported where the reader is told that the zone has
      `record_expiry`, with each refusal of "The expiry time of a record". The bound of ADR-094
      counts it. The oracle of `zone_read` reads it. Tests:
      - each refusal with its line, and the order of the two marks
      - an `;off` line with a mark
      - the same text without the key, which is comment text, with a past date
      - the round trip of the export

      What it built: `zone::Expiry` and the expiry time in `Notes`, with `Zone::expiry_of`.
      `Files::with_record_expiry` tells the reader that the zone has the key, and the zone keeps it
      as `Zone::record_expiry`, which the export reads for the words of a comment. Each refusal is
      a `Problem` of its own: `ExpiresForm`, `ExpiresTwice`, `ExpiresPlace`,
      `ExpiresBeforeRefreshed`, `ExpiresSoa` and `ExpiresAname`. The export writes the mark of a
      served and of an `;off` record after the `;refreshed=` mark, and `Notes::text_bound` counts
      32 octets for it. `Document::apply` keeps the mark where it sets, clears or moves the
      `;refreshed=` mark and where it turns the record off or on, and it puts no `;refreshed=` mark
      in front of a word `;expires=` of a comment with no mark in a zone with the key (review
      EX-001). Nothing in `config` sets the key
      yet, so no running zone reads the mark before task 10. The oracle of `zone_read` reads the
      key from the first byte of an input, and holds each expiry time to the mark of its line.
- [x] 7. `zone`: the section of notes of a frame of the journal: the writer, the walk, the length of
      a `u32`, the bounds and the one form. The fuzz target `journal_read` reads frames with notes.
      Tests:
      - a frame with no note equals a frame of today, octet by octet, against a literal
      - a note with a comment of 70,000 octets
      - damage: a section with a count of 0, and a second note of one identity

      What it built: `journal::Noted` is a record and its `Notes`, or `None` for a note that
      clears them, and `Transaction::noted` holds the notes of a frame. The writer writes the
      section after the adds where the frame holds a note, and none where it holds none. A test
      holds a frame with no note to the octets that the writer before this task wrote. The writer
      holds the frame to its bound before it copies the octets of a comment. The walk reads the
      section in each reader alike. A count of 0, a comment that `RecordComment::new` does not
      take as it stands, and a time that `Expiry::new` does not take are damage of the fields. The
      walk checks a comment in place, so the readers that keep no record copy none. Each comment
      holds that form, since `RecordComment::read` refuses a line feed too, so the writer never
      writes a frame that its readers refuse (reviews JN-A-001 and JN-A-002). A mark with a note is
      damage too, and the writer refuses it. A second note of one identity
      reads, and the replay refuses it as `ReplayError::NotedTwice`, as the Design says. Until
      task 8 applies the notes, the replay refuses each frame with notes as `ReplayError::Noted`,
      rather than lose them. No writer of this build writes one yet. The comment of `MAX_FRAME`
      counts the notes of the zone after, about 450 MiB in a frame. The fuzz target
      `journal_read` builds notes in its mode 2, and reads the section a second time.
- [x] 8. `zone`: the replay and the fold of notes, and the rule of the serial of "The notes
      in the journal". The carry of the notes through a change and the fold landed with task 5. The
      fuzz target `replay_fold` holds the notes to a model of its own. Tests:
      - a note applies after the removals and the adds
      - a record removed and added again keeps its notes, and a record that leaves loses them
      - a frame of times alone, of notes alone and of both keeps its serial
      - a literal frame of times alone of today replays and folds as before
      - the comment of the SOA after a move of the serial, in a read, an export, a checkpoint that
        falls back to the export, and a restart
      - in `config`: notes across a restart, a cut, a prune and a rollback

      Note (review EX-A-001 of task 6): `same_checkpoint_state` compares `expiry_of` in this
      task, with the first writer that can clear an expiry time. Otherwise a kept line keeps an
      `;expires=` mark that the head cleared, and the record goes at a time that was removed.

      What it built: `Zone::replay` and the fold apply the notes of a frame after its removals and
      its adds, and `ReplayError::Noted` is gone. A note of a record that the zone does not hold
      after them is `NotedNotHeld`, and a note of the SOA is `NotedSoa`, and
      `manual/troubleshooting.md` names both. The fold keeps what the run did to the notes in one
      map, and `Zone::forget_notes` is gone. A frame keeps its serial where it removes nothing and
      holds an add or a note, each add a time change. `same_checkpoint_state` compares the expiry
      time of each record. The checkpoint reads its text back without `record_expiry` until task 10,
      so a head with an expiry time from a frame finds no text that reads back as it, and its
      checkpoint is refused rather than lose the time, and a test holds it (review NR-A-003). No
      writer of this build writes such a frame. The fuzz target `replay_fold` holds the notes to a
      model of its own, and its bound of the text counts the notes of each frame. The tests of
      `config` write three frames of notes alone into a journal by hand, as the tests of aging do
      (`updates/tests/notes_chains.rs`).
- [x] 9. `zone` and `config`: the checkpoint writes the notes. `Document::apply` sets, changes and
      clears a comment and a mark of an expiry time in place, and keeps the rest of the line. The
      fuzz target `zone_rewrite` takes steps of notes. The digest of the witness and the list of
      differences leave the notes out. Tests:
      - each rewrite against a literal file
      - a checkpoint that falls back to the export and keeps every comment
      - a frame of notes alone writes no row of the witness and no difference
      - an expiry time set and cleared on a record whose comment passes 65,535 octets

      Note (review EX-A-004 of task 6): `zone_rewrite` also takes `record_expiry` from a bit of its
      input, and holds the text that it writes to the same notes, read back with the key.

      What it built: `zone::Change` carries notes, set through `Change::with_notes`, which refuses
      a note of the SOA and one identity twice (`NotesError`), as the replay does.
      `Transaction::change` writes them as the notes of its frame, `Change::is_empty` counts them,
      and `Change::text_bound_after` counts each note in place of the notes that its record had,
      and gives `None` where they pass the bound (review NW-001).
      `Zone::noted_to` gives the notes that take one zone to another, and `change_between` of the
      checkpoint carries them. `Document::apply` follows rule 11 of `04-zone-files.md`: a line that
      keeps its record takes its note in place, and a line that the change writes takes its note,
      or else the notes of the line of the same identity that went. So a record turned on in
      another case and a record of several lines turned off keep their comment in the kept text,
      where the export came before, and so does a SOA in the generic form whose serial moves
      (review NW-002). A comment of a note that ends in a backslash at the end of a text with no
      line end gets its line end (review NW-A-002). A note that no line holds gives `Canonical`: of the SOA, of a
      record that the text does not hold, an expiry time in a text read without the key, and a
      comment with a word of a mark after a mark, which the export writes with its warning. The
      digest of the witness and the list of differences already left the notes out, and tests
      now hold both for a frame of notes alone. The fuzz target `zone_rewrite` takes steps of
      notes after the byte 0xB1, with `record_expiry` from the byte after it. Its `hostile` step
      keeps the change with no times and no notes, as before. Until task 10, the checkpoint reads
      its text back without the key, so an expiry time of the head still finds no text, and the
      checkpoint is refused rather than lose it.
- [x] 10. `config` and `api`: `record_expiry` in `zone.toml`, its checks and its read. The check
      refuses the key on a stub and on a primary that `$INCLUDE` splits. It judges
      `expiry-past-on` and `expiry-held` on the zone at its head, the files and the journal
      replayed. A rollback that turns the key on meets `expiry-past-on`, and a rollback that turns
      it off clears the expiry times in its transaction. `GET /api/zones/{id}` gives
      `record_expiry`. `manual/configuration.md`, `manual/zones.md` and
      `manual/troubleshooting.md`. Tests:
      - the key on over a past mark in the files, refused, and over a future mark, taken
      - a journal with a frame that sets an expiry time, written by `Transaction::change`, then a
        `PATCH` that turns the key off: refused with `expiry-held`. The check reads the head
        (review ZE-A-001).
      - a rollback that turns the key on over a past time, refused, and one that turns it off,
        with no expiry time after it (review ZE-A-002)
      The scenarios through the route of the records come in task 14 (review ZE-C-004).

      Notes (reviews of task 6): `checkpoint_reads_as` reads the text back with the key of the
      zone, or no compare of the notes sees an expiry time. The turn-on of the key makes each
      future `;expires=` time of the files a deletion time, which was comment text before, so the
      revision names them, or warns. The warning of `Zone::respaced` names `;expires=` words too.

      What it built, in three commits (decision 388): `record_expiry` of `zone.toml`, off unless
      set. Every read of a zone gives its files the key, so `checkpoint_reads_as` reads a text
      back with it, and a checkpoint of a zone with the key writes the expiry time of a frame as a
      mark in place. A stub refuses the key with any value. A primary that `$INCLUDE` splits
      refuses `record_expiry = true`, and takes `false`. A change of the key alone keeps the zone
      unchanged for its journal, which still replays, and the room of the generation keys the
      bound of the zone by the `zone.toml` as staged and leaves it out of the lower bound of the
      running revision (review RE-C-001). The warning of a checkpoint that respaces a word names
      `;refreshed=`, `;expires=` or both (RE-C-003). `ConfigManager::judge` takes the turns of the
      key against the running generation before the journals replay
      (`command/record_expiry.rs`). A zone that the parent does not hold had the key off, and a
      `zone.toml` with the digest of the parent keeps its key, so no file of the parent is read.
      After the replay, a turn on is `expiry-past-on` where the zone at its head holds an expiry
      time at or before `now`, and is refused while the clock gate says `Wrong` or
      `Unconfirmed`. A turn on that is taken logs a warning that names the first five records with
      a later time and their count, once the generation is active. A turn off reads the files of
      the revision once more with the key on, and replays the journal over them with the reader
      of the generation, so the head with the key has the notes of the journal and of the files
      as each came. A turn off is `expiry-held` while that head holds a time. A rollback that
      turns the key off judges the head alone, which holds the notes of the files that it puts
      back, so it clears the times. A turn over a zone stopped for its journal is refused,
      because nothing reads its head. A start and a restore (`Payload::Adopt`) are not judged.
      `config::Rule` names the two rules on `ConfigError`, and the API gives them the types
      `/problems/expiry-past-on` and `/problems/expiry-held` with `setting` `record_expiry`. The
      other refusals of the key stay `invalid-configuration`. Each names five records at most
      with their times. `GET /api/zones/{id}` gives `record_expiry` for a primary alone.
      `manual/zones.md` gains "The expiry time of a record", and `manual/troubleshooting.md` the
      refusals of the mark and of the key.
- [x] 11. `zone`: the rule of the NS record with no expiry time, in the rules of a zone that every
      writer and every check share. The update path ignores the delete of the last such record.
      Tests:
      - an RFC 2136 update that deletes the NS record with no expiry time, and keeps a timed one
      - the same rule in a rollback and a hand edit. The record change tests it in task 14, and
        the import in task 24.
      - control: the same update in a zone without `record_expiry`

      What it built, in two commits (the plan pass of task 11, decision 391):
      `ZoneError::ApexNsExpiry`, judged at the end of the read of files and of the rebuild after a
      change, with the notes of the frame or of the run (`NotesAfter`), so the replay judges each
      frame and the fold the end of its run. `config::Rule::ApexNsExpiry` gives a refusal of a
      revision the type `/problems/apex-ns-expiry`. The working sets of an update ignore the
      delete as `Ignored::LastApexNsWithoutExpiry`. No rule of an update policy covers the NS set of
      the apex, so the test of the update is a test of `Zone::update`. The planner of a record
      change refuses `apex-ns-expiry` after `last-apex-ns` and before the rules of the engine, and
      the engine maps the refusal of the zone to it as a guard. A turn off of the key whose files
      read with the key meet the rule is `expiry-held` (decision 396).
      `zone::testing::without_apex_ns_expiry` lets a test of another crate
      make a revision as the build before took it. The tests of `config` hold the hand edit, the
      turn on of the key, the rollback, the start over bad files, which fails for the whole server
      until a rollback with the server stopped, and the start over a bad frame, which stops that
      zone alone until a cut. The fuzz targets `zone_update`, `zone_edit`, `zone_read` and
      `replay_fold` read the rule, and the first two read a zone with the key where its text holds
      a line `;record_expiry`.
- [x] 12. `zone`: `zone::Edit` gains `replace` and `notes`, with the rules of "The record change
      gains `replace` and `notes`": the planner, the lifetime of a replaced set, the order of the
      steps and each refusal. The fuzz target `zone_edit` covers both lists. In two commits (the
      plan pass of task 12):
      - [x] 12a. `replace`. Tests:
            - a replace that acts, and one in effect
            - a replaced set with records turned off
            - each level of the lifetime of a replaced set, and a turn on that states none there
            - each refusal of a replace with its index

            What it built: `EditList::Replace`, `zone::Replace` and `Lists::replace`.
            `EditList::ALL` holds every list in the order of fingerprint v4, and `EditList::V3` the
            five of v3, which `config` hashes. The request alone refuses a replace of a SOA, of a
            type that a signer makes or of a type that no zone holds. It refuses one set twice in
            `replace`, and the sets of `set_ttl` are apart. The text of a replace item is `<owner>
            <TYPE>`. Its octets are its owner in lowercase wire form, then its type as a `u16`
            little-endian. After the table of the lists, the planner takes each served record of a
            replaced set that no record line names. The rules `absent` of `set_ttl`,
            `replaces-record`, `last-apex-ns` and `apex-ns-expiry` count those records. The retime
            of decision 479 is an `Act::SetTtl` of step 5. `config` and `api` name no list `replace`
            yet: `record_list` and `RecordList::of` give `None` for it until tasks 13 and 14, so a
            request of today keeps its fingerprint, its answer and its row. The fuzz target
            `zone_edit` reads a replace from the tag `p`. It holds each replaced set to the records
            that its adds and its turns on name.
      - [x] 12b. `notes`. Tests:
            - a note on a record that the same request adds, and on one that it turns off
            - each refusal of a note with its index, `apex-ns-expiry` that a note causes included
            - an expiry time that a note keeps in the past, against another time in the past, on a
              served record and on one turned off

            What it built: `EditList::Notes`, `zone::Note`, `zone::NoteField` (`Keep`, `Clear`,
            `Set`) and `Lists::notes`. The request alone refuses a comment of another form
            (`RequestError::CommentForm`) and a time that no mark holds
            (`RequestError::ExpiryTime`). One identity in two notes is `named-twice`, and the
            identities of the record lines are apart. The planner judges the notes after
            `replaces-record` and before `last-apex-ns`: `absent`, then `expiry-off`, then
            `expiry-time`, each over every note in rank order. `EditRefusal::ApexNsExpiry` holds the
            line of a note that gives an NS of the apex its first time (review ZR-A-001). Each note
            that acts becomes a `journal::Noted`, its record as the zone after holds it: at the
            lifetime of its set (review ZR-P-003), and, for a record that an add brings, in the case
            of the add (reviews ZR-001 and ZR-A-002). The notes go into the change in the order of
            their octets. A change of notes alone keeps the serial, and the zone after takes the
            notes of the frame. The cap counts each note as a record. `Lists::text` gives the text
            of every line, and `config` reads it. The fuzz target `zone_edit` reads a note from the
            tag `N`. It holds the notes after a change to a model of keep, clear and set. It
            compares a zone with the key to the zone without it only for a request with no note
            (review ZR-P-002). For a request with notes in a zone with the key, it models the NS
            records that the apex keeps and their times. It holds `apex-ns-expiry` and its line to
            that model (review ZR-A-003).
- [x] 13. `state`: the migration of `record_changes` (reviews ZE-A-004, ZE-C-001 and ZE-C-002).
      SQLite changes no `CHECK` in place, so the migration builds the table again in one
      transaction. It takes the next free number. No table names `record_changes` by a foreign key,
      so the copy moves no child row. The steps:
      - It makes `record_changes_new` with every column of today, the two columns of migration 11
        (`counts_shared_quotas` and `era`) included, and the new columns below. It copies each row
        with every value as it is, so an era of a restore and a flag of the quotas stay.
      - It drops the old table, renames the new one, and makes again every trigger and every index
        that the drop removed: the ten triggers of migration 10, and the two triggers on the table
        and the indexes `record_changes_caller`, `record_changes_shared`, `record_changes_window`
        and `record_changes_pending` of migration 11. `commands_records_audit` is on `commands`,
        and the three triggers of migration 11 on `record_change_era` name no row of the table, so
        they stay. The queries that read an index `INDEXED BY` then still find it.
      The new table takes:
      - `list` among `add`, `remove`, `turn_off`, `turn_on`, `set_ttl`, `replace`, `notes` and
        `file`. `line` stays 0 to 999 for a list of a request. For `file`, the line of a zone file of
        an import, it is 1 to 4294967295.
      - `kind`, `change` or `import`, `change` for every row that the migration copies.
      - `added`, `removed`, `in_effect` and `skipped`, which a row of an import holds in place of
        `outcomes`, with the checks that tie each to its `kind` and its result.
      `record_change_settles_once` gains the new columns: `kind` never changes. The four counts
      stay as the pending row wrote them, through `pending` and `applied`, as `outcomes` and
      `serial` stay today. A settlement to `failed` or `unknown` clears them. Tests in SQL:
      - an upgraded database with an era past 1 and a flag of the quotas at 0 keeps both, with
        every trigger and index of migrations 10 and 11 in `sqlite_master`
      - each query with `INDEXED BY` on the table runs after the migration
      - an update of `kind`, and an update of a count of a pending import, each refused
      - a settlement to `applied` that keeps the counts, and one to `failed` that clears them
      - a stored refusal of `notes`, and an import refusal at line 5,000
      - a row of today read back unchanged

      What it built, in one commit (the plan pass of task 13, reviews RC-P-001 to RC-P-006):
      migration 23 in `crates/state/src/control/record_changes/rebuild.rs`. The rename refuses
      while a trigger on another table names the table that is gone, so the seven triggers of
      migration 10 on `commands`, `command_zones` and `journal_places` go before the drop, each
      with `IF EXISTS`, and come back after it. The copy keeps the rowid of each row, which names a
      row whose key does not read. It runs with `ignore_check_constraints` on, and the pragma goes
      off after the copy, so a row that damage left against a `CHECK` comes across as it is
      (decision of Zeus, Q1). `kind` has the default `change`, so the insert of today stays as it
      is. Each count is in the range of a `u32`, and the zone holds the bound of 10,000. An
      `unchanged` import adds and removes nothing. The remade triggers keep their order among
      themselves, but they now come after those of migrations 12 and 14 on `commands`. So an update
      of a command that breaks the prefix rule and the state rule raises the message of the state
      rule now, and both refuse it. `state::RecordList` keeps its five lists: task 14 adds `replace`
      and `notes` and their outcome octets, and task 24 the reading of `kind` and the counts. The
      tests add each of the 16 sets of the four counts for each kind and result, a kill of the
      process at the commit of the step, a table in the way of the new one, and a damaged row.
      Before the copy, the step refuses a row with a value of another class than its column, by
      its rowid and its columns, because `STRICT` would change a `REAL` 1.0 or 0.0 into an integer
      in silence (review RC-A-003). After the step commits, the open of the store gives the pages
      of the old table back with `incremental_vacuum`, in chunks, and empties the write-ahead log,
      best effort (review RC-A-002). `manual/troubleshooting.md` names the free disk of the step.
- [x] 14. `api` and `config`: the route takes the two lists and answers their outcomes. It computes
      the fingerprint `v4` where they are not empty. `manual/api.md`, `manual/zones.md` and
      `manual/troubleshooting.md` for each new rule token. Tests:
      - a request of today keeps its fingerprint and its answer, octet by octet
      - a repeat of a key with notes, and `key-reused` across the two versions
      - on, a note of the API with an expiry time, a `PATCH` that turns the key off: refused with
        `expiry-held`
      - on, a note, a clear, off, the time passes, on again: taken, and nothing goes
      - a change that leaves no NS record with no expiry time at the apex: `apex-ns-expiry`

      In two commits that land together:
      - [x] 14a. `state` and `config`: the outcome octets of `replace` and `notes` in a row, the
            fingerprint `v4` with `v3` kept for a change of neither list, the body that holds
            their outcomes, the titles of the new rules, a note alone through a crash after its
            append, and the tests of the expiry key above.
      - [x] 14b. `api`: the two lists in the body, each item read apart and refused at its index,
            their outcomes in the answer and their schemas, the 1,000 items across seven lists,
            and the three manual pages.
- [x] 15. `api`: `comment` and `expires_at` on each `RecordLine`. `manual/api.md` and
      `manual/zones.md` (the comment, the expiry time and "Replace the records"). Tests: a page with
      both fields, a record with neither, and `expires_at` absent in a zone without the key.
- [x] 16. `config`: the zone clock, 1 of 3: the clock on the boot-time clock, the step, the quiet
      hour with the gate, and `aging.clock` at its first version, with its writes and its running
      mark (review ZE-A-013). Tests:
      - a forward step and a backward step, each held
      - a crash during a hold, and a crash after each step of a write
      - a write of `aging.clock` that fails, and a write of the running mark that fails, after
        which the start runs no sweep (ADR-156 point 10)
      - a suspend

      In two commits that land together: 16a, the file of `aging.clock` and the boot-time clock;
      16b, the clock, with ADR-354 (a running clock more than 5 minutes from the wall holds, as
      after a step; decision 508).
- [x] 17. `config`: the zone clock, 2 of 3: failing closed, the outage rule of expiry at a start, and
      the end of a hold before the sweep that it allows. Tests:
      - a missing file, a damaged file and a file of a newer version
      - a forward jump while stopped, with a record inside the outage and one before it
      - a crash and a restart before the real deadline
- [x] 18. `api` and `tadoru`: the zone clock, 3 of 3: `POST /api/zone-clock/resume` with the socket
      rule, `tadoru zone clock resume`, and `dns_zone_clock_held`. `manual/api.md`,
      `manual/cli.md`, `manual/observability.md` and `manual/troubleshooting.md`. Tests: a resume
      refused under the gate `Wrong`, a resume that ends a hold, and a caller with no role.
      `manual/troubleshooting.md` also names a resume refused because the directory of the state
      root refuses a sync (some mounts, such as some network file systems, refuse it): the error
      names the sync, every write of `aging.clock` fails there, so the clock stays held, and the
      way out is a state root on a file system that syncs a directory (review ZC-A-008).
      Task 18 also runs the clock: its start, its tick once a minute and its clean stop, which
      moved here from task 21 (Zeus, after the plan pass ZC3-P). In two commits that land together:
      - [x] 18a. `config` and `tadoru`: the runtime of the clock, the gauge, and the resume with the
            server stopped.

            What it built: `config::zone_clock::SharedClock` holds the clock of a running server
            behind one lock, with the sampler of the host and the verdict of the gate. A tick and a
            resume sample and judge under the lock, so a call that waited never acts on an older
            reading (ZC3-P-002). The stop takes the clock out under the same lock, so no tick and
            no resume writes after it (ZC3-P-001). `tadoru/src/zone_clock.rs` starts the clock once,
            with `Reliance` from the zones of the active generation. It ticks it every 60 seconds
            on the blocking pool, and logs what each start and tick did. It stops it before the
            process ends. The clock sets `dns_zone_clock_held` at its start, at each tick and at each
            resume (ZC3-P-005). `resume_stopped` starts the clock on its file, which writes the
            running mark, then resumes it and stops it. So the mark stays on the disk until the
            end of the hold is synced (ZC3-P-003). A failed write carries its step in
            `Unwritten` and `Failed`. `Unwritten::detail` names a failed sync of the directory in
            the words of the server (ZC3-P-004). A hook of the tests fails the next sync of the
            directory of one state root, on any thread (ZC3-P-006). Tests:
            - a resume that waits while the wall moves below the floor
            - no write after the stop, in each order of the calls
            - the gauge after a recorder comes
            - the stopped resume: refused, over a missing and a damaged file, a crash after each
              step of its three writes, a failed end and a failed clear
            - the hook of a state root on another thread
            - the loop with a controlled host (ZC3-P-008): a step, the quiet hour under
              `Synchronized` and not under `Assumed`, the end of an outage, the hourly write, a
              write again after a failed one, and the stop
            - after the review: a resume at a rendezvous right before the lock (ZC3-002), a
              retry that only the retry of a failed write gives (ZC3-001), a stopped resume over
              a missing and a damaged file with a crash after each step, a clear that fails at
              its directory, a failed move aside, a poisoned lock, and the start with its
              interval
      - [x] 18b. `api` and `tadoru`: the route with the socket rule, the command, and the manual
            pages.

            What it built: `POST /api/zone-clock/resume`, role `operator` or `admin`, with the
            kernel's word on the socket, in `crates/api/src/zone_clock_resume.rs`. It answers 200
            `ZoneClockResumed { resumed_at, held_before }`, 409 `clock-wrong`, 503
            `clock-unsampled` with `Retry-After: 1`, 500 `clock-unwritten` with the detail of the
            failed step, 500 `clock-broken` after a panic, and 503 `clock-off`. `ApiState` gains `zone_clock`. `tadoru zone clock
            resume` goes over the socket where a server answers, and with the server stopped it
            takes the state root and calls `resume_stopped`, judged by the floor of the build. A
            resume logs one line with the caller and makes no command in the ledger. The manual
            pages `api.md`, `cli.md` and `troubleshooting.md` name the route, the command, each
            refusal and the directory that refuses a sync. Tests: a resume that ends a hold, the
            gate `Wrong`, a caller with no role at each door with each credential that wins over
            the socket (ZC3-P-007), a session without its forgery token on the socket, a failed
            sync of the directory through the routed request, an incoherent sample, a missing
            clock, a broken clock (`clock-broken`), and the binary: a held clock at the start with the gauge at 1, the resume over
            the socket with the gauge at 0, the clean stop, and the resume with the server stopped.
            The console row of the page of one zone waits for task 22, which gives the reasons
            `clock` and `outage`. Task 18 gives it the route.
- [x] 19. `zone`: `Zone::remove_expired(limit)`, pure: the records served and off whose expiry time
      is at or before `limit`, oldest first, the bound of one sweep, and the serial. A new fuzz
      target `record_expiry` holds it to a model of its own, with seeds from
      `cargo test -p zone seeds`. `AGENTS.md` lists the target. Tests:
      - a record due at `limit`, and one a second later
      - a zone past the bound, and a record turned off
      - a record with a time of aging and an expiry time

      In two commits that land together (the review of task 19):
      - [x] 19a. The sweep: the groups, the order and the bound.

            What it built: `Zone::remove_expired(limit: Expiry, scheme, serial_now)` gives
            `ExpirySweep`: a `SweepOutcome` of the sweep of aging, `left`, the due records past the
            bound, and `bound`, those that the journal format cannot hold. It shares `select` and
            the count of the frame with the sweep of aging. It groups the records as the Design
            says (decision 496), and the plan pass found the cases that a split refuses forever
            (ZE-P-001). A record turned off leaves as `DeletedWhileOff`. A record that leaves loses
            its notes and its time of aging, and the change holds no note and no time.
            `NotSwept::ExpiryOff` refuses a zone without the key. Tests: each case of the task
            line, the order across the bound of 1,000 records, a record of the bound of 1 MiB that
            does not fit before one that fits, a delegation with its DS across the bound, two NS
            records of a cut with their glue, glue that expires before its NS, cuts that share
            glue, every timed NS of the apex, a refusal, and each `NotSwept`. The fuzz target
            `record_expiry` holds the sweep to a model of its own, with a second sweep after a
            removal and the same refusal again after a refusal (ZE-P-002), and the notes and the
            times of each record checked apart from the replay (ZE-P-003).
      - [x] 19b. The shrink of a refused prefix (decision 503, reviews ZE-001 and ZE-A-001), and
            `Zone::next_expiry`, the due time of the earliest group, for the wakes of task 21 and
            `next_at` of task 22 (ZE-A-002).

            What it built: a refused sweep whose bound left groups scans its shorter prefixes, the
            longest first, and takes the first that passes, as the Design says (decision 507, in
            place of the binary search that review ZE-F-001 found can miss every prefix that
            passes), and `Zone::next_expiry` reads the groups of the sweep. Tests: an MX whose target a wildcard CNAME covers, and two cuts
            with no glue, each across the bound with the control of 998 records, a prefix that
            passes between two that fail (ZE-F-001), a prefix that never passes, the next expiry
            time of a delegation, and glue below one cut that the NS of another names (ZE-A-005).
            The fuzz target holds a shrink and a refusal to every prefix between them and the
            bound, and a refusal to its own change and frame (ZE-002, ZE-A-004, ZE-F-001).
- [x] 20. `config` and `state`: the writer of the sweep, `Payload::RecordExpiry` of the origin
      `expiry`. It computes its change before its row, writes no row for an empty sweep, and is all
      or nothing with the checks across files. It writes its row of the witness before its append,
      and adds its difference. The prune of the ledger takes the origin `expiry` beside `aging`
      (`crates/state/src/control/ledger_prune.rs`). Tests:
      - each crash point of "Failure and crash points" for a sweep, and each injected failure
      - a sweep that a check across files refuses
      - the prune of a finished row of `expiry` after 7 days, and the control of a newer one

      In three commits (the plan pass of task 20, SW-P-001 to SW-P-006, and decision 526):
      - [x] 20a. The origin `expiry` and the prune.

            What it built: `ChangeOrigin::Expiry { zone }`, of the label `expiry`, and the word
            `expiry` of `RevisionOrigin` in the API, which no revision has. Migration 24 of
            `control.sqlite` makes the two indexes of the prune again with the origin `expiry`, and
            the three queries of the prune name it. The ledger takes a row of the origin without a
            revision, and refuses it as a journal command. Tests: the prune of finished sweeps
            through its three steps, the cutoff, a newer row, a row at `received` and a row with a
            revision; migration 24 on a ledger at 23, which keeps every row of every table; a build
            at 23 that refuses the ledger and changes nothing; the refusal of a journal command of
            the origin.
      - [x] 20b. The outcome and the payload.

            What it built: `ExpiryOutcome` and its reasons, `ClockBlock`, `PassedOver` with the word
            of `state`, `SweepCheck`, `SweepRecorded` and `SweepFinished`, named from `config` for
            tasks 21 and 22 (review SW-001). `Payload::RecordExpiry { zone, through, removed }`,
            which every other path refuses, with its summary and its hash.
            `SharedClock::with_limit` runs a closure with the limit of a sweep under the lock of the
            clock, and lets the lock go before a panic of the closure goes on, so a panic leaves
            the clock whole (review SW-A-001).
      - [x] 20c. The writer.

            What it built: `ConfigManager::submit_record_expiry(id, &SharedClock, now)`. Under the
            lock of the applier it tries the owed result, passes over a zone with a command at
            `received` (review SW-P-002) and each state of ADR-156 point 14, makes a missing journal
            again, and reads the replays of the held zones. A record of the revision that does not
            read fails the sweep (review SW-A-003). Then, under the lock of the clock too, it takes
            the limit, the change of `Zone::remove_expired`, the serial witness, the room, the
            checks across files and the list of differences. It encodes the frame and holds it to
            the bound of the writer, and only then writes the row of the ledger, the first journal
            of a zone with none, the row of the witness, the append, the publish and the finish. The
            selection of a sweep holds a group to the same bound, `MAX_FRAME` of the journal, in
            place of the limit of a u32 (review SW-002). A frame past it, and due records that no
            frame holds with nothing else, are a refusal of the reason `rule`, tried again after an
            hour, with nothing written (decision 522). A refusal counts every due record that it
            keeps, those that the bound left included (review SW-A-004). A settle or a finish that
            fails says what the ledger holds (review SW-P-003). The serial counts by the wall clock
            of the process, as for every writer. Tests: the sweep of a served and a turned-off
            record in one frame, an empty sweep, the list of differences, a refusal of a check
            across files, of a rule and of the bound of the writer, a refusal with records left,
            each block of the clock, the lock of the clock before the row and after the publish, a
            panic in the publish, each zone passed over with a control (at its files, unsettled, off,
            frozen, without the key), the serial of a date zone after midnight with a row ahead, a
            crash after each of five steps with the next start, and a failed row, first journal,
            settle, row of the witness (three ways, review SW-P-004), finish, taken id, and append:
            refused by the journal, failed at its write, failed at its sync, and torn or whole with
            the tail that a crash keeps (reviews SW-003, SW-A-006). A listed zone has no test of
            its own: the state needs a revision whose record lists the zone, and the check is one
            arm of the same match as at its files.
- [x] 21. `tadoru`: the scheduler of the sweep: the four wakes, the deadline of a zone with its
      retry and its outage, the limit of a sweep, the order of the zones and the waits after a
      failure (review ZE-A-006, ZE-A-011). The clock itself, its start, its tick and its stop, runs
      from task 18. The scheduler reads its limit, and takes a note of each tick of the clock for
      its wake of the clock. Tests with a fake clock:
      - a record leaves within a second of its time, and the journal holds the frame
      - a failed sweep with a past record tries again once after 1 minute, with no loop between
      - a frozen zone with a past time and no publish wakes the task once a tick, and its record
        goes after the thaw
      - a record inside the outage, and one before it, at the same start
      - a step during a long sleep, seen at the next tick

      What it built (the plan pass of task 21, SC21-P-001 to SC21-P-011, decision 535): the task
      of `tadoru/src/expiry_sweep/`, which `run()` starts after `begin()` and stops before the zone
      clock, once the sweep in flight returns. `SharedClock::changes` is the note of the clock: it
      moves after each tick, each resume and the stop, a panic included. At each wake the task
      reads the clock, then the zones, on the blocking pool, and its pure schedule gives each zone
      one timer: its records with no outage, or at once for those before the limit of an outage,
      after its retry; none while the zone is parked or the clock blocks. A publish waits a second
      at most, so a storm costs one read a second. The due zones go one at a time by the time of
      their records, with the stop read before each, and a round that swept reads again at once.
      A zone gives way to waiting updates for 10 minutes at most. The waits after failures are 1,
      2, 4, 8, 16, 32 and 60 minutes, and an hour after a refusal; a warning of a zone and a reason
      goes once an hour at the most. The fix round (reviews SC21-001 to SC21-004, SC21-A-001 to
      SC21-A-009): a publish or a clock event during a round is taken as such; the states of the
      zones are read at a start, a publish, a clock event and after a round, not at a poll; a
      backlog gives way once; a change of the serial, the next due time or the expiry times of the
      zone ends the wait of a refusal, and a change of a comment alone does not (SC21-G-001). The
      short checks (SC21-F-001 to SC21-F-005, SC21-G-001 to SC21-G-003): the task takes each count
      of the clock and of the publishes and marks it seen in one step, and compares it with the
      count before. `manual/zones.md` says when a record leaves. Tests: the five of the task line, a busy queue, a resume, a
      publish during a round, the stop during a sweep and between three zones, a zone due during a
      slow sweep, a storm of publishes, the fix of a refusal by a hand edit and by the record
      command, comments that keep the wait of a refusal, a publish right after the counts, the stop before the first read, and a broken
      clock, each stop under a deadline; the schedule pure, at its bounds.
- [x] 22. `api` and `tadoru`: what blocks a sweep. `expiry` of `GET /api/zones/{id}` with each
      reason, `dns_records_expired_total` and `dns_record_expiry_blocked`, the warnings and
      `tadoru health`. `manual/zones.md`, `manual/api.md`, `manual/observability.md` and
      `manual/troubleshooting.md`. `manual/zones.md` also says that the timed records of a
      delegation leave together, at the latest of their times, and that `next_at` names that time
      (decision 496, review ZE-A-003). Tests: each of these gives its reason in the API, the gauge
      and the health report.
      `tadoru health` and the warning also name a write of `aging.clock` that fails at the sync of
      its directory, with the way out of task 18 (review ZC-A-008).
      - the gates `Wrong` and `Unconfirmed`, and a held clock
      - an outage, and a listed zone
      - a refusal, and a failed write

      What it built: "What blocks a sweep" above, as built. `SharedClock::snapshot` gives the
      hold, the outage, the step of the last failed write, a broken lock and the stop with no lock,
      and `SharedClock::with_limit_and_wall` gives the wall time of its sample where the clock
      blocks. `ConfigManager::expiry_states` gives the states that the sweep passes over, `listed`
      and `received` among them. `api::expiry` turns the report and the snapshot into the words of
      the routes, `tadoru health` names them, and the gauge sets the reason of each zone at each
      report and its reason before to 0, and each gauge to 0 at a stop. Tests: each reason, with
      competing reasons, in the pure report; a fix that ends a refusal at the next read; the times
      of the report; the route with the version of the zone it serves, the list without `expiry`,
      and the health report only after a credential; the task from its start to its stop with the
      gauge and the counter, an abort before its first poll and after a report, a panic and a
      broken clock; a route that reads what the scheduler saw; and the warnings once a day, of a
      sweep that keeps failing and of a write of `aging.clock` that keeps failing. The fix round
      (reviews ES22-001 to ES22-007, ES22-A-001 to ES22-A-011) adds: a publish between the read of
      the zones and of their versions, at a hook; a comment that moves the version; each outcome
      seen at a rendezvous before the next zone; wall time apart from the zone clock; the clock
      shown only where it holds a zone; a terminal state before a hold, with a failed write beside
      it; a panic under the lock of a read of the limit; a stop that ends a failure; a heal that
      ends the limit of a warning; and the console door with no credential. The short check
      (ES22-F-001 to ES22-F-003, decision 548) adds: an edit between the read and the writer, with
      a rendezvous after the publish of the outcome, where the row of the older version gets no
      reason; an abort before the first poll with a due zone, which health names as ended; and a
      panic test that waits for the first report.
- [x] 23. `zone` and `config`: the import, 1 of 2: `zone::RecordImport` and its admission, the
      skipped records, the resolution of the notes, and `Edit::of_import`, the edit of the planner
      for an import (review ZE-A-003, ZE-A-015). Tests:
      - the largest file of plain records that passes, 9,998, and one more, `change-too-large`
      - a file with comments that passes 1 MiB in the journal, `change-too-large`
      - a file of skipped records alone, which answers `unchanged`, and a file with no record
      - each mix of a present and an absent comment and expiry time, on a record that the zone
        holds and one that it does not, with and without `replace`

      In two commits that land together (decision 519):
      - [x] 23a. The reader and `RecordImport::read`, before the lock.

            What it built: `zone::RecordImport::read(text, apex, replace)` reads the file with
            the reader of a master file, with a record limit of 10,000 and the line of each
            record, both off for every read of a zone. It refuses `$INCLUDE`, a line that does not
            read, the record past 10,000 at its line, an ANAME after the refusals of the reader,
            and a file with no record (`ImportRefusal`). It skips and counts each SOA and each
            record turned off. It checks the rules of the request alone on the edit of the file
            (`Edit::within`, with its own bound, and an edit of no line), so the answer to them is
            the file's alone. `Zone::check_new_text` shares its check of the text. Tests: the
            parse bound at its line after a directive, a blank line, a record of three lines and
            skipped records; each refusal of the parse at its line; the skipped records; the
            lifetime of each record from `$TTL` and from the last record that states one; and the
            notes of the file.
      - [x] 23b. `Edit::of_import`, the notes, the planner and the fuzz target `record_import`.

            What it built: `Edit::of_import(&RecordImport, &Zone)` gives the edit and
            `ImportLines`, the line of the file of each line of the edit. The notes follow the
            table of the Design, and in a zone without `record_expiry` an expiry time always goes
            to the planner as `expiry-off` (review ZI-P-002). The planner groups the records that
            each replace takes, finds the record of a note by an index, and reads what a WKS add
            replaces from a map built once (review ZI-A-001), and `Outcomes::taken` gives the
            count `removed`. Tests: each case of the task line, with and without `replace`; a file
            already in effect; the lifetimes, the retime and the records taken; the refusals of the
            zone at the line of the file; `expiry-off` against an earlier rule; the apex NS set;
            a merge into a set without `replace` that keeps every member; the same file again; and
            two release stress checks. The fuzz target `record_import` holds the whole zone after
            to the zone before and the file, and files that it builds to be valid must merge
            (reviews ZI-001 and ZI-002).
- [x] 24. `api` and `config`: the import, 2 of 2: the route, its `kind` and its counts in the row of
      task 13, the recovery, the answer `RecordsImported` and the socket's word.
      `manual/api.md`, `manual/zones.md` and `manual/troubleshooting.md`. Tests:
      - a crash before and after the append, and the answer that the recovery builds
      - an exact retry, and `key-reused` across the import and the record change
      - a refusal that names the line of the file, and its repeat
      - a zone that takes updates, a caller with no role, and the socket's uid
      - a file that leaves no NS record with no expiry time at the apex: `apex-ns-expiry`

      In three commits that land together (reviews ZI24-005, ZI24-A-009):
      - [x] 24a1. `state`: the kind and the counts of a row, a refused line of the file, and their
            reads and writes.

            What it built: `state::RecordOutcomes` holds the outcome of each line of a change or the
            four counts of a merge (`RecordCounts`), so each type that held outcomes holds either,
            in place of the `RecordEffect` of the plan; its `kind` names the route, and the store
            refuses an effect, or a line, of the other route than its request. `RefusedLine` holds a
            `LinePlace` of a list or of the file. Both reads of a row read `kind` and the counts, and
            a row that breaks their pairing does not read, an unchanged merge that adds or removes
            among them.
      - [x] 24a2. `config`: the command of a merge, its plan under the lock, and the recovery.

            What it built: `config::RecordWork` is the lines, a file that the route did not read, or
            an `ImportWork`, which only `ImportWork::read` makes. `RecordSubmission::import` names a
            merge by `import_fingerprint` of the text as sent, and `read_import` reads it against the
            apex. Under the lock, a zone that came after the read, and an apex that moved, are a
            `503` with no row. `change_body` writes `RecordsImported` for a row with counts, so the
            live recovery and the recovery of a start build it from the row with no code of their
            own. `record_answer_now` gives the answer of the row of a key whatever the bound of the
            lookups.
      - [x] 24b. `api`: the route, its guard and router lines, the problem of a line of the file,
            and the three manual pages. A refusal of the file asks the row of the key first, so a
            settled exact retry gets its stored answer whatever the apex now (review ZI24-001).
- [x] 25. Tests and docs: the backup boundary, and the way back of "A downgrade". It changes no code
      that runs, but the fix below, which its test found. `manual/backup.md` says what "The backup
      boundary" and "A downgrade" say. Tests:
      - [x] The fix of decision 538: a zone that the revision lists as unmarked and that has no
            journal, as after a restore onto a new machine, gives the reason whose way out is a
            remake (`the journal is missing, and the revision lists the zone as unmarked`), not the
            one that names a checkpoint, which such a zone refuses. So does the `409`
            `zone-listed` of a change of records. `manual/troubleshooting.md` and
            `manual/backup.md` name the steps, in their order. Test: a restore onto a new root, the reason, the
            checkpoint refused, the sweep passing over the zone, then the remake, the statement, a
            start and the resume of the clock, and the sweep removes the record.
      - [x] 25a. The tests in process, in `tadoru/src/cli/tests/restore_notes.rs`: a backup before and
            after a checkpoint of a note, a restore onto another state root that holds the clock
            until the resume, the listed zone of the fix above, and a check that `manual/backup.md`
            says each point. `manual/backup.md` gains "Notes, expiry times and the way back".
      - [x] 25b. The release tests, `#[ignore]`, in `tadoru/tests/downgrade.rs`, which take the
            older binaries from `TADORU_OLD_BINARY` and `TADORU_OLD_BINARY_BEFORE_T24`: the way back
            through a start, a build before schema 24 that refuses the root at the open, and the
            build of schema 24 before task 24 below (decision 537), with its paragraph of
            `manual/backup.md`. "Testing" says how to build the two binaries.
      - a backup before and after a checkpoint of a note, and what the restore holds
      - a restore onto another state root, which holds the clock until the resume
      - a listed zone with a record past its time, which stays, and goes after the way out of its
        reason: a checkpoint for a zone with its journal, and a remake for a zone with none
      - the way back, through a start of the server (review ZE-C-003). The older build makes an
        archive, and this build upgrades a copy of its root. The older binary then restores the
        archive into a fresh state root, and the older server starts on it. The upgraded root
        stays apart and unchanged. The test is `#[ignore]`, and takes the older binary from
        `TADORU_OLD_BINARY`, so it runs at the check of a release.
      - a build before schema 24, such as a build of schema 23 before task 14, over a root that
        this build wrote (reviews RL14-P-002, T25A-A-001). This build writes schema 24 of
        `control.sqlite` (task 20), and such a build refuses the store at the open and names both
        versions, so it never reads a row of `replace`, `notes` or a merge. The way back is the one
        of "A downgrade": a fresh state root, never the upgraded one. The test of the release
        asserts the refusal on a copy of an upgraded root. This task changes no rule of the
        recovery.
      - a build of schema 24 before task 24, of tasks 20 to 23, over a root that this build wrote
        (reviews ZI24-A-008, T25A-A-001). A build of schema 23 refuses the root at the open, as the
        line above says, so only such a build opens it. It reads a row of kind `import` as a change.
        A pending or applied merge has no outcomes, so it does not read in the scan of the placed
        rows, and the start stops every zone (review T25B-A-001). Such a build has no merge route,
        so a change of records under the key of an unchanged merge, which has no outcomes, or of a
        refused one, which names the list `file`, is `500 row-unread`, and that run then holds every
        zone until the next start. A row of a merge with no outcomes and no
        line, not held, failed and unknown, reads. The way back is the same fresh state root. The
        test of the release makes the rows through the merge route of this build where it can, and
        a pending, a failed and an unknown row at the next place of the journal of the zone.
- [x] 26. `tadoru`: `tadoru zone change` gains `--replace <owner> <type>`, `--comment <record> <text>`,
      `--no-comment <record>`, `--expires <record> <time>` and `--no-expires <record>`.
      `tadoru zone import` gains `--merge` and `--merge --replace-sets`, through the socket.
      `manual/cli.md`. Tests: each flag builds its item, and a merge against a running server.
      Three commits (decision 541):
      - [x] 26a. `zone change` gains the five options. The options of one record make one note,
            and two options that set one field of one record are refused before any request. A
            time is seconds since 1970 or RFC 3339 in UTC, such as `2099-01-01T00:00:00Z`.
      - [x] 26b. `zone import --merge` and `--merge --replace-sets`, through the merge route of
            task 24. A merge needs the server running, and is refused before the read of the file
            where it is stopped.
      - [x] `tadoru zone import --name` gains `--serial <scheme>`, which writes `serial` into the
            `zone.toml` of the new zone, as the query `serial` of the import route does (task 2,
            decision 220). Tests: each scheme writes its key, and `--serial` without `--name` is
            refused.

Notes for Zeus:

- 26 tasks: 1 of docs, 25 of code and tests. Of high risk: 1, 2, 3, 5 to 14, 16 to 21, 23 and 24.
  Each touches the reader of a zone file, the journal or a store. Or it touches durable
  configuration, the idempotency of a route, the removal of records, or the clock that deletes
  (reviews ZE-A-009 and ZE-C-005). Task 1 is an ADR. Of medium risk: 4, 15, 22, 25 and 26. Task 25 changes only tests
  and docs.
- The order lets each task pass its checks where it lands (review ZE-C-004). The journal carries
  notes in tasks 7 to 9, before the checks of `record_expiry` at the head in task 10. The
  scenarios that send notes through the route come in task 14.
- The console needs tasks 6, 10, 14 and 15 before its record dialog shows the comment and the
  expiry time: the fields of a page, the lists of the route, and `record_expiry`. Its "Add zone"
  needs task 2, and its "Import records from a file" needs task 24. `console-rows.md` beside this
  draft lists each need for `server-requests.md`.
- The file passes the size of one commit. Zeus takes a size exception for this design file
  (decision 205, review ZE-C-006).

## Testing

- **The way back, at the check of a release.** `tadoru/tests/downgrade.rs` takes two older builds,
  and each of its tests fails where its variable is not set. Build each in a worktree of its
  commit: `git worktree add <dir> <commit>`, then `cargo build -p tadoru` there.
  `TADORU_OLD_BINARY` is a build before schema 24. It must also come from before `b6dc7bf9c`, the
  key `action` of a blocklist source, such as its parent, because the way back of the lists of
  `02-allow-and-block-lists.md` takes the same variable (decision 808). One build then serves both
  tests. `TADORU_OLD_BINARY_BEFORE_T24` is a build of schema 24 from before the merge of a
  zone file, the parent of task 24a1. Then run
  `cargo test -p tadoru --test downgrade -- --ignored` with both variables set.
- **A comment comes back.** A record line with a comment in `records.zone` gives `comment` in the
  page. A change through the API sets another, and the page gives it at once. After the checkpoint
  the file holds it on the line of the record.
- **A file of today keeps loading, and deletes nothing.** Every zone file of the tests of
  `04-zone-files.md` reads as before, and its comments after a record now show. A long comment
  loads. A file with a valid `;expires=` text in the past, in a zone without `record_expiry`,
  keeps its record after many sweeps.
- **A record leaves at its time.** With a fake clock, in a zone with the key, a record with an
  expiry time is served one second before the time and is gone one second after it. The journal
  holds a frame of the origin `expiry`, and the serial moved once. A restart replays the frame.
- **The sweep keeps the zone whole.** The check refuses a zone where every NS of the apex has an
  expiry time. An update cannot take away the last NS without one. A sweep that a check across
  files refuses removes nothing, and the gauge names the reason.
- **A clock that jumps removes nothing early.** A step of 10 minutes forward holds the clock, on the
  disk. A crash and a restart keep the hold. A forward jump while the server is stopped holds the
  records inside the outage. The gate `Wrong` runs no sweep.
- **A frame that changes no record keeps its serial.** It moves the records version, makes no
  difference of IXFR, sends no NOTIFY, and writes no row of the witness. A frame of times alone of
  today still replays.
- **A frame with no note is the frame of today.** Its octets equal a literal written before this
  feature, so the journal of a zone that never took a note keeps its old form.
- **"Replace the records" is one change.** A set of three records, a request with two adds and a
  replace of the set: the zone serves the two, the third is gone, and the set has the lifetime of
  the adds. A record of the set turned off stays off.
- **The key of the expiry times guards the head.** On, a note with an expiry time, then a `PATCH`
  that turns the key off: refused. A rollback that turns the key on over a past time: refused.
- **The import holds the cap of the change.** A file of 9,998 plain records passes, and one more is
  `change-too-large`.
- **A request of today answers as today.** The fingerprint and the answer of a request with the five
  old lists are the octets of the build before.
- **A merge works on a zone that takes updates**, where the replace of `PUT /api/zones/{id}/import`
  is refused. The SOA of the file is skipped, and the serial moves by the scheme of the zone. A
  crash after its append gives the same `RecordsImported` at the retry.
- **A new zone keeps its scheme.** `POST /api/zones` with `serial = "date"` gives today's
  `YYYYMMDD00`, and the next change moves it by the date scheme.
- **`ns_ttl` sets the NS set alone.** A zone made with `ns_ttl = 86400` serves its NS set at 86400
  and the address of its name server at `default_ttl`.
- **Fuzz.** `zone_read`, `journal_read`, `replay_fold`, `zone_rewrite` and `zone_edit` cover the
  notes, and `record_expiry` covers the sweep. Each runs a smoke campaign of 60 seconds in its task.

## References

- `09-authoritative-zones/04-zone-files.md` - the reader of a master file and the rewrite of a
  checkpoint.
- `09-authoritative-zones/05-dynamic-updates.md` - the journal and its writers.
- `09-authoritative-zones/07-zone-types.md` - the zone routes, the record change and the time a
  record last changed.
- `09-authoritative-zones/08-zone-defaults.md` - `[zones]`, the schemes of the serial and the
  lifetime of an add.
- `09-authoritative-zones/10-dynamic-updates-later.md` - aging, its sweep and its clock.
- `12-zone-replication/01-serial-witness.md` - the row of a journal writer.
- ADR-069, ADR-070, ADR-079, ADR-087, ADR-094, ADR-095, ADR-150, ADR-151, ADR-156, ADR-157,
  ADR-171, ADR-173, ADR-194, ADR-195, ADR-307 and ADR-331 in `00-project/02-decisions.md`.
- `tadoru-console/docs/06-serve/01-zones.md`, `02-zone-files-and-stubs.md` and
  `03-record-fields.md` - the pages that use these routes.
- `tadoru-console/docs/07-parity/00-phase.md` - where each function goes in the console.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5.1 - the master file.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 5.2 - one lifetime for a set.
- [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) sections 2.5.2 and 3.4.2.4 - the
  removal of a set, and the last NS of the apex.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial number arithmetic.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457) - problem details for HTTP APIs.
