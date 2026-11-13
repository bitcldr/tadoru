# Replace the Records, Comments and Expiry Times

> This design is a draft for the review of the maintainer. It extends "Change the records" of
> `01-zones.md` and the dialog of `03-record-fields.md`, and it reuses their code. The maintainer
> kept the recommended options of its seven questions (decision 533). ADR-074 holds its rules.

## What

"Add record" gets the box "Replace the records of this name and type". With it, the new records
take the place of the records of that name and type that the zone serves now. A record also gets
a comment, which says why the record exists, and an expiry time, at which the record is to leave
the zone. The records table shows both, and the record dialog sets them. Each change goes into
the draft of the page, and the review sends the whole draft as one request, as today (ADR-038).

## Why

- To move `www` to a new address today, the user removes each old record and adds the new one, in
  three steps. "Replace the records" does it in one step, and the user cannot forget an old record.
- A user who wants to know why a record exists keeps the reason somewhere else. A comment that a
  person wrote in `records.zone` does not reach the console.
- A record for a test or a guest has no end. The user must remember to remove it.

## Routes

Server feature 11.01 (`11-console-parity/01-zone-editing.md`) adds the two lists and their read.

| Route                          | Role                  | Change                                          | State                   |
| ------------------------------ | --------------------- | ----------------------------------------------- | ----------------------- |
| `POST /api/zones/{id}/records` | `operator` or `admin` | The lists `replace` and `notes`, and outcomes   | On `main`, task 14      |
| `GET /api/zones/{id}/records`  | Any role              | `comment` and `expires_at` on each `RecordLine` | On `main`, task 15      |
| `GET /api/zones/{id}`          | Any role              | `record_expiry` of a primary zone               | On `main`, task 10      |
| The sweep of expiry times      | None                  | The server removes a record at its expiry time  | On `main`, tasks 20, 21 |

- `replace` is a list of `ReplaceItem`, `{ owner, type }`, with an absolute owner. A record that
  the zone serves in that set leaves it where no line of `add`, `remove`, `turn_off` or `turn_on`
  names it. A note is no such line. So `add` and `replace` of one set make the set hold exactly
  the records of the adds. The records of the set that are off stay off.
- The lifetime of a replaced set is the TTL of its `set_ttl` item, else the TTL of its adds that
  state one, else the TTL that the zone served it with, else the default of a new set. The adds
  that state a TTL must agree with each other and with the `set_ttl` item (`two-lifetimes`). An
  add with a TTL in a replaced set gets no `lifetime-differs`.
- `notes` is a list of `NoteItem`, `{ record, comment?, expires_at? }`. `record` names a record
  that the change leaves in the zone, served or off, as a removal names it. For each field, absent
  keeps it, `null` clears it, and a value sets it. `expires_at` is in seconds since 1970, and
  needs a zone with `record_expiry`.
- A record that the request adds and that no note names has no notes. A record with new data is a
  new record. An edit of data is a removal and an add. So the new line loses the comment and the
  expiry time of the old record, unless a note names the new line.
- A change whose only lines that act are notes keeps the serial.
- `RecordsChanged.outcomes` gains `replace` and `notes`, one outcome for each item, absent where
  the request holds none. `RecordList` gains `replace` and `notes`.
- The 1,000 lines of one request count the items of all seven lists (413 `too-many-lines`).

### What the reader keeps and the API refuses

The reader of a zone file keeps a comment that the API does not take. A carry of such a value to a
new line is a refusal. So the dialog judges each carried value as a new value:

| Value in `records.zone`                                                                                                        | Refusal        |
| ------------------------------------------------------------------------------------------------------------------------------ | -------------- |
| A comment longer than 1,024 octets of UTF-8                                                                                    | `comment-form` |
| A comment with a control character, such as a tab or U+0085                                                                    | `comment-form` |
| A comment with a word that starts `;refreshed=` or `;expires=`, such as the mark `;expires=` in a zone without `record_expiry` | `comment-form` |
| An expiry time at or before the time of the change                                                                             | `expiry-time`  |

The reader removes the blanks at both ends of a comment, so a carried comment has none.

### What waits

`GET /api/zones/{id}/records` gave the comment and the expiry time from task 15 of server feature
11.01 on. A dialog that cannot read the comment of a record shows the user wrong values, so the
comment and the expiry time stayed out of the pages until that read landed (ADR-007). The replace
needed no new read, so its tasks came first. The row "A comment and an expiry time of a record
(11.01)" of `docs/99-reference/server-requests.md` went with task 7.

The server keeps the comment of a record since task 5 of 11.01. Until task 5 below landed, an
"Edit" of the data of a record dropped its comment and its expiry time, because the console sent a
removal and an add and could not see them. Tasks 4 and 5 carry them to the new data, and they
landed before the table showed them (task 6).

The field that sets an expiry time waited for the sweep, tasks 20 and 21 of 11.01, because a field
that promises a removal that does not happen is wrong. The sweep is on `main`, and task 7 adds the
field. Before it, the console showed the expiry time of a record, and an edit of data carried it.

## Design

### Replace the records in "Add record"

```
+---------------------------------------------------+
| Add a record                                      |
|                                                   |
| Name      [ www                                 ] |
| Type      [ A                                 v ] |
| TTL       [ 300                                 ] |
|           In seconds. Every record of this name   |
|           and type takes this TTL after the ...   |
| [x] Replace the records of this name and type     |
|     The records of this name and type that the    |
|     zone serves now leave, and the new records    |
|     of your changes take their place. ...         |
|                                                   |
| IPv4 address [ 192.0.2.20                       ] |
|                                                   |
| The line of this record:                          |
| Name www.home.arpa.  TTL 300  Type A              |
| Data 192.0.2.20                                   |
|                         [Cancel] [Add to changes] |
+---------------------------------------------------+
```

- "Add record" gets the checkbox "Replace the records of this name and type", under TTL, with its
  help under it. It starts off. "Edit" does not get it: "Edit" changes one record, and the box
  acts on all records of a name and type.
- Where the draft already replaces the set of the name and the type in the form, the box gives way
  to the line "Your changes replace the records of this name and type. This record joins the new
  records." The set follows Name and Type as the user types.
- With the box on, or with that line, the help of TTL is `zones.replaceSet.ttlHelp`.
- "Add to changes" with the box on puts two things in the draft: the add, and a replace of its
  set. A set has one replace at most.
- The box counts as a change for the armed Cancel of ADR-049.

The TTL of a replaced set:

- `draftTtl(draft, owner, type)` of `features/zones/records-draft.ts` gives the TTL that the draft
  holds for a set: its new TTL, else, for a replaced set, the TTL of the first add of the set that
  states one. "Edit" of a row opens TTL with it, else with the TTL of the row.
- The server takes one TTL for a set in one request. Each add that states a TTL and the new TTL of
  the set must agree, whether or not the set is replaced, else it refuses them as
  `two-lifetimes`. `ttlCheck(draft, owner, type, row, ttl)` holds the dialog to that rule, and the
  closure `ttlOf` of the page calls it. "Add record" takes the new TTL of the set, else the TTL
  that another add of the set states. "Edit" sets the new TTL itself, so it takes the TTL that an
  add of the set states. An Edit that keeps the TTL of the row, or leaves it empty, sends no new
  TTL, so it has no check. Another TTL gets `zones.form.ttlSet`. In a replaced set, a TTL that
  differs from the records that leave is no error.
- Keeping the TTL that the adds of a replaced set give it adds no new TTL of the set
  (`withSetTtl`).

### The replace in the draft

```ts
export type RecordsDraft = {
  edits: readonly RecordEdit[]
  ttls: readonly SetTtl[]
  // The sets whose served records leave, one entry for each set, by setKey.
  // Each one has at least one add of its set in `edits`.
  replaces: readonly ReplaceItem[]
  pending: Pending<RecordChange> | null
}
```

- `withReplace(draft, owner, type)` adds the entry once. `replaceId(set)` gives the id of the
  entry, for "Undo" and for a refusal, as `ttlId` does for a new TTL.
- A replace always has an add of its set from "Add record". When `withoutEdit` drops the last add
  of a set, it drops the replace of the set too. An edit of a row does not keep a replace. A
  replace with only the add of an edit removes every other record of the set, and the user did not
  ask for that. A replace with no add removes the whole set, and "Remove" already does that.
- `replacedLines(draft, read)` gives the lines of the read that leave: served, of a replaced set,
  and named by no edit of the draft. A row that the draft removes, turns off or edits keeps its own
  mark, because its own line names it. A row that an add of the draft names stays, because the
  server reads that add as `in_effect`. The add names the row where `sameData` holds for the two.
- A change of the comment of a row is no line that keeps the row. So a replace drops the comment
  change of each row that leaves, as the next section says.
- `replaceWhole(read, set)` is true where the read holds every line of the zone, or where the
  loaded lines hold a line of the set and, after its last one, a line of another set. The server
  sorts the lines by owner in lower case, then type, then text, and the pages load in that order.
  So the set is then whole. Else the set can run on to a page that is not loaded.
- `changeCount` counts each replace as one change, as it counts a new TTL. An add with the box is
  two changes, because each has its own "Undo".
- `changeBody` sends `replace` after `set_ttl`, in the order of the draft, with one `Origin` for
  each item. `lineCount` counts the items of all seven lists.

### Replace the records on the page

- A list "Names and types to replace" shows above "New records", in the form of "New TTLs": each
  set as Name and Type in labeled parts (`shownSet`), with its own "Undo". A line under the title
  says "The records of each name and type that the zone serves now leave. The new records of your
  changes take their place."
- "Undo" of a replace keeps its adds, which become plain adds. A plain add that states a TTL must
  have the TTL of its set, so an add of the set can then state another TTL than a loaded served
  row of the set, as a plain add can at any time. Each such add shows the line
  `zones.edit.ttlDiffers` under it in "New records", which says what to do.
  `ttlConflicts(draft, read)` gives those adds. Where no served row of the set is loaded, the
  server judges the TTL alone. When the list empties, the focus goes to "Add record". Else it goes
  to the title of the list.
- A row that leaves shows "Replaced" in gray at its end, and its text struck through, as a removed
  row. Its "Undo" undoes the replace of its set, as the "Undo" of the list does. Its name for a
  screen reader says so: "Undo the replace of www A". The focus goes to the menu of the row. A row
  that is off shows no mark, because it stays off.
- The set of changed lines that the page gives `changedPages` holds the rows that leave, so
  "Changes on pages" names their pages.
- `rowMark(edit, replaced)` of `features/zones/row-marks.ts` gives the mark of a row: the word of
  its own change, else "Replaced" for a row that `replacedLines` gives, with the "Undo" of each.
  `changedLines(draft, read)` gives the lines for `changedPages`.
- A row that an add of a replaced set names stays, and takes the TTL of the replace: the table
  shows it as a new TTL, from `draftTtls(draft)`. A row that leaves shows no new TTL.

The review:

```
Add                      Name www.home.arpa.  TTL 300  Type A  Data 192.0.2.20
Replace the records of   Name www  Type A
  These records leave:
  Name www  TTL 3600  Type A  Data 192.0.2.10
  Name www  TTL 3600  Type A  Data 192.0.2.11
```

- A replace is a row of the review with the verb "Replace the records of" and its set. Under it,
  "These records leave:" and each line of `replacedLines` in labeled parts, relative to the zone.
- Where no loaded line leaves, `replaceWhole` holds, and the zone serves no record of the set but
  those that an add names, the line under the set says "The zone serves no other record of this
  name and type now." Where no loaded line leaves for another reason, such as a removal of each
  served record of the set in the same draft, the line says "No loaded record of this name and
  type leaves."
- Where `replaceWhole` does not hold, a line follows the list: "Records of this name and type on
  pages that are not loaded can leave too." A list of the loaded lines alone looks complete, and
  it is not (ADR-015.2). The save does not wait for the other pages, because a zone of 50,000 records
  takes 50 reads.
- The rows of the review keep the order of the body: the edits, the new TTLs, then the replaces.

### The comment and the expiry time in the draft

The comment and the expiry time of a record belong to the change that names the record. So they
follow that change through each "Undo", each second edit and each read again:

```ts
// The comment and the expiry time that a change gives one record. A field
// that stays is absent, a cleared one is null, and a new one is its value.
export type NoteChange = { comment?: string | null; expires_at?: number | null }

export type RecordEdit =
  | { kind: "add"; line: string; notes?: NoteChange }
  | { kind: "remove"; line: string }
  | { kind: "turnOff"; line: string; notes?: NoteChange }
  | { kind: "turnOn"; line: string; notes?: NoteChange }
  | { kind: "edit"; old: string; line: string; notes?: NoteChange }
  // A change of the comment or the expiry time of a row, and nothing else.
  | { kind: "notes"; line: string; notes: NoteChange }
```

- A row has one change at most, as today, by `editId`. A change of the comment alone of a row is
  the edit `notes`, and it counts as one change. So a draft that holds only a new comment has a
  save bar, asks before the page closes, and saves. `changedPages` finds its row by `rowEdits`.
- `notes` of an add, an edit, a turn off and a turn on rides on that change, and counts as no
  second change.
- A new change of a row takes the `notes` of the change that it replaces. A turn off after a new
  comment keeps the comment. Take a second edit of the data, from A to B and then to C. It keeps
  the notes of the first, because both edits have the id of row A. A removal drops them, because the record
  leaves. A turn off or on after an edit of data drops the edit with its notes, because it names
  the old record, which keeps the notes of the read.
- "Undo" of a row drops its change and its notes together.
- Two changes can name one record, such as an add that keeps a served record and a change of the
  notes of its row. `changeBody` sends them as one note, and the later change wins for each field
  that it sets, because the server refuses two notes of one record as `named-twice`.
- New data that another served record of the read has already carries nothing: the add is in
  effect, and that record keeps its own notes.
- An edit of data carries the comment and the expiry time of the old record to the new line. The
  dialog starts from the notes of the change that the draft holds for the row, else from the read.
  The `notes` of the edit then hold every value that the new line keeps, because the new line has
  none: a comment that is not empty, and an expiry time. A value of the read that the user did not
  touch goes as the read gave it, to the second.
- For the edit `notes` and for a turn off or on, `notes` hold only what differs from the read. A
  comment whose text equals the read is unchanged. An expiry time is unchanged where the text of
  the field equals the text that the console formats from the read (RN-A-005). The field shows
  minutes, and the read can hold seconds. A clock that goes back an hour repeats a local time too.
  So an untouched time never goes as the value of the field. An unchanged field is absent, and
  an edit `notes` with no field left goes.
- A replace drops the edit `notes` of each row that leaves. `dropReplacedNotes(draft, read)` runs
  after each change of the draft (`withDraft` of `records-save.ts`) and gives them as `Dropped` of
  the kind `note`, with the line `zones.replaceSet.droppedNote` in the review. The
  "Edit" of a row that leaves has no Comment field. The line `zones.replaceSet.noComment` takes
  its place. An edit of its data still carries its comment, because the add names the new line.
- `dropStale` drops a note only with its change, as it drops an edit of a row that is now off. It
  also drops the edit `notes` of a row that a read of every line no longer holds, with the line
  `zones.notes.dropped` in the review. The server refuses such a note as `absent`. It never drops
  the notes of an add.
- `changeBody` sends one `NoteItem` for each change with `notes`, in the list `notes`, after the
  replaces. The item names the add line for an add, the new line for an edit, and the line of the
  row for the rest. Its `Origin` has the id of its change, so a refusal shows under that change.
- `lineCount` counts the items of `notes`, so an edit of data with its carry takes three lines.
  `01-zones.md` ("Change the records") and `zones.edit.tooMany` say so from task 5.

### The comment and the expiry time in the dialogs

```
+---------------------------------------------------+
| Edit a record                                     |
| ...                                               |
| IPv4 address [ 192.168.1.91                     ] |
|                                                   |
| Comment      [ the test page                    ] |
|              Words for people, such as why the    |
|              record exists. ...                   |
| Expiry time  2026-11-01 00:00                     |
|              This time has passed, so the edited  |
|              record cannot keep it. ...           |
|              [Clear the expiry time]              |
|                                                   |
| The line of this record:                          |
| ...                                               |
+---------------------------------------------------+
```

- "Add record" and "Edit" get "Comment" under the data part, and above "The line of this record".
  It is one line of text in the interface face, at most 1,024 octets. "Edit" fills it as the draft
  section says.
- Before task 7, "Edit" of a record with an expiry time shows the time as text, with "Clear the
  expiry time". Where the time is in the past and the data changes, the line `zones.notes.carryPast`
  shows under it, and "Add to changes" waits for the clear.
- From task 7, a zone with `record_expiry` gets the field "Expiry time" in place of the text: a
  native input of `type="datetime-local"`, in the zone of the browser, to the minute. "Clear the
  expiry time" empties it. A zone without `record_expiry` shows no field. The read gives no time
  there, so there is nothing to show. `expiryValue` gives the text of the field, and
  `expiryFromText` the expiry time of a new text: an empty field clears a time of the read, and the
  text of the time of the read keeps it to the second.
- An empty Comment is no comment, and an empty Expiry time is no expiry time. The console trims
  the blanks at both ends of a comment before it checks and sends it.
- An off row gets "Edit comment" in its menu, after "Turn on" (decision 533, Q4). It opens the
  drawer "Edit the comment of a record", with Name, Type, TTL and Data as text that the user cannot
  change, and Comment alone. `withRowNotes` puts the change in the draft: the notes alone, on the
  change that the draft holds for the row, and never a change of its data or of the TTL of its set.
  So a row that another change turned on since keeps its TTL. "Edit" of a row that another change
  turned off stays a no-op, as before. From task 7, a zone with `record_expiry` names the item
  "Edit comment and expiry time". Its drawer, "Edit the comment and expiry time of a record", shows
  both.
- `noteErrors(read, fields, full, now)` of `features/zones/notes.ts` checks before "Add to
  changes", by the rules of the server. It judges a new value, and each value that an add or an
  edit of data carries (`full`):
  - a comment longer than 1,024 octets of UTF-8 (`zones.notes.commentLong`)
  - a control character, such as a tab or U+0085 (`zones.notes.commentControl`)
  - a word that starts with `;refreshed=` or `;expires=` (`zones.notes.commentMark`)
  - an expiry time that is not after now by the clock of the browser (`zones.notes.expiryPast`)
  - an expiry time past `9999-12-31T23:59:59Z` (`zones.notes.expiryFar`)
  - a time that the clock of the browser does not hold, such as an hour that a clock change
    skips (`zones.notes.expiryUnread`), and a half-typed field, which the browser gives as no text
    with `validity.badInput` (`zones.notes.expiryIncomplete`). Neither is ever a clear.
- An untouched value of the edit `notes` is never an error, because the server does not judge
  what a note keeps. The server checks a new time with its own clock. Its `expiry-time` shows under
  the change in the review.

### The comment and the expiry time on the page

```
| Name   Type  TTL   Data                                                   |
| nas    A     300   192.168.1.10                                       ... |
|                    Comment      the NAS in the hall                       |
| test   A     60    192.168.1.90                                       ... |
|                    Expiry time  2026-12-01 00:00                          |
|                    Comment      the test page                             |
| old    A     300   192.168.1.11                              Off      ... |
|                    Expiry time  2026-11-01 00:00  Past its expiry time    |
```

- The table shows them under the data of their row, in the Data column, as labeled values:
  "Expiry time", then "Comment". The labels use the interface face in `muted-foreground` at 400,
  as the labels of the data fields do. The comment is body text in the interface face, because it
  is the words of a person and not data. It wraps with `wrap-anywhere`, and the page never scrolls
  sideways. A record with neither shows no line, so the table of today stays as it is.
- The expiry time shows the date and the time of day in the zone of the browser, to the minute,
  as `2026-12-01 00:00` (`formatHourOfDate`). Its tip gives the time in UTC, to the second, as the
  zone file writes it, such as `2026-12-01T00:00:00Z`.
- A time at or before the time of the read shows "Past its expiry time" in `ochre` after it. The
  record waits to leave. The word is the state, so the color is not alone.
- A record that is off shows them in `muted-foreground`, as the rest of its text.
- On a phone, they stack under the data, with their labels.
- `noteLines(read, edit, readAt)` of `features/zones/notes.ts` gives the labeled values of a row:
  the values of the read, and the change of the draft over them, so the table and "New records"
  use one source. `RowNotes` of `features/zones/row-notes.tsx` draws them.
- A row whose change carries notes shows them over the read: the old comment struck through, with
  the new comment under it, as an edit of data shows. A new expiry time shows the same way. A
  cleared value shows struck through, with "No comment" or "No expiry time" under it. A change of
  the notes alone has the word "Changed" at the end of its row. A row whose notes leave with it, by
  a removal, a replace or new data that another served record has, shows its notes struck through
  and nothing new.
- A row of "New records" shows the comment and the expiry time of its add under the record.
- Where the draft holds changes of comments and expiry times alone, the help of the review is
  `zones.edit.reviewHelpNotes` in place of `zones.edit.reviewHelp`, because the serial stays
  (`reviewHelpKey`).
- The review gives the edit `notes` the verb "Change the comment of", "Change the expiry time of",
  or "Change the comment and expiry time of", by what changes. The record in labeled parts follows,
  then "New comment:" and "New expiry time:", or "No comment" and "No expiry time" for a clear. An
  add shows its values under its record. An edit of data shows them only where the user changed
  them.

### The outcome of a save

`recordsStep` keeps its table in `01-zones.md`. Three rows change:

| Answer                     | What the page does                                                                                     |
| -------------------------- | ------------------------------------------------------------------------------------------------------ |
| 200 with lines `in_effect` | The toast "Changes saved", with "1 change was in effect already." Items of `replace` and `notes` count |
| 200 where only notes acted | The toast "Changes saved to lab.test. The serial stays at 4." (`zones.edit.savedSameSerial`)           |
| 422 that names a line      | The review stays open. The words of the server go under the change of that line                        |

- A replace is in effect where the set holds only the records that the request names, at the TTL
  that the request gives it.
- "Only notes acted" means that `outcomes.notes` holds an `applied`, and each outcome of the other
  six lists is `in_effect`. The server then keeps the serial.
- A refusal with no line shows above the list of the review, as today.

The 422 rules that this feature adds, and the line that each names:

| Rule              | The line that it names                                                                          |
| ----------------- | ----------------------------------------------------------------------------------------------- |
| `named-twice`     | The second `replace` item of a set, or the second note of a record                              |
| `soa`, `aname`    | The `replace` item or the note of that type                                                     |
| `signer-type`     | The `replace` item or the note of a type that a signer makes                                    |
| `two-lifetimes`   | The add or the `set_ttl` item whose TTL differs, never the `replace` item                       |
| `replaces-record` | The add, never the `replace` item                                                               |
| `last-apex-ns`    | No line                                                                                         |
| `apex-ns-expiry`  | The note that gives an NS record of the apex a time, else no line, as for a replace of that set |
| `absent`          | The note of a record that the change does not leave in the zone                                 |
| `comment-form`    | The note                                                                                        |
| `expiry-off`      | The note, in a zone that turned `record_expiry` off since the read                              |
| `expiry-time`     | The note                                                                                        |

The console sends no SOA, ANAME or signer type in a replace or a note. "Add record" does not offer
those types, and their rows have no menu (`recordMenu`). Tests hold `two-lifetimes` under the add.

### Words on the screen

These keys are new. The keys of `01-zones.md` and `03-record-fields.md` stay as they are, and so
does the key `zones.replace` of "Replace records from a file". The words test holds `common.json`
to this table. Each task adds the keys that it uses.

| Key                            | Text                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.replaceSet.box`         | Replace the records of this name and type                                                                                                                                                                                                                                                                                                                      |
| `zones.replaceSet.help`        | The records of this name and type that the zone serves now leave, and the new records of your changes take their place. For example, with the name www and the type A, the old addresses of www go, and the address of this record stays. A record that is off stays off.                                                                                      |
| `zones.replaceSet.already`     | Your changes replace the records of this name and type. This record joins the new records.                                                                                                                                                                                                                                                                     |
| `zones.replaceSet.ttlHelp`     | In seconds. Every record of this name and type takes this TTL after the replace. An empty TTL takes the new TTL that Edit gives this name and type, else the TTL of your other new records of it. Without either, it keeps the TTL that the zone serves now, or the default of the zone.                                                                       |
| `zones.replaceSet.listTitle`   | Names and types to replace                                                                                                                                                                                                                                                                                                                                     |
| `zones.replaceSet.listHelp`    | The records of each name and type that the zone serves now leave. The new records of your changes take their place.                                                                                                                                                                                                                                            |
| `zones.replaceSet.undoLabel`   | Undo the replace of {{set}}                                                                                                                                                                                                                                                                                                                                    |
| `zones.replaceSet.replaced`    | Replaced                                                                                                                                                                                                                                                                                                                                                       |
| `zones.replaceSet.reviewVerb`  | Replace the records of                                                                                                                                                                                                                                                                                                                                         |
| `zones.replaceSet.leave`       | These records leave:                                                                                                                                                                                                                                                                                                                                           |
| `zones.replaceSet.noneLeave`   | The zone serves no other record of this name and type now.                                                                                                                                                                                                                                                                                                     |
| `zones.replaceSet.morePages`   | Records of this name and type on pages that are not loaded can leave too.                                                                                                                                                                                                                                                                                      |
| `zones.replaceSet.noneLoaded`  | No loaded record of this name and type leaves.                                                                                                                                                                                                                                                                                                                 |
| `zones.edit.ttlDiffers`        | This record must have the TTL of the other records of this name and type, else the save is refused. Undo it, and add it again with an empty TTL or their TTL.                                                                                                                                                                                                  |
| `zones.replaceSet.noComment`   | This record leaves with the replace of its name and type, so it takes no comment. Undo the replace to change its comment.                                                                                                                                                                                                                                      |
| `zones.replaceSet.droppedNote` | This record leaves with the replace of its name and type, so the change of its comment and expiry time is dropped:                                                                                                                                                                                                                                             |
| `zones.edit.savedSameSerial`   | Changes saved to {{name}}. The serial stays at {{serial}}.                                                                                                                                                                                                                                                                                                     |
| `zones.edit.reviewHelpNotes`   | Save changes sends them as one change of the zone. A comment and an expiry time do not move the serial.                                                                                                                                                                                                                                                        |
| `zones.notes.comment`          | Comment                                                                                                                                                                                                                                                                                                                                                        |
| `zones.notes.commentHelp`      | Words for people, such as why the record exists or who asked for it. The comment goes into no answer and no copy of the zone on another server, and it does not move the serial.                                                                                                                                                                               |
| `zones.notes.expiry`           | Expiry time                                                                                                                                                                                                                                                                                                                                                    |
| `zones.notes.expiryHelp`       | The time at which the server removes the record from the zone, in the time zone of this computer. The server can remove it later, while it holds removals, such as for a frozen zone. Use it for a record that you need for a short time, such as a test or a guest. Give such a record a short TTL, because other servers can keep a copy until its TTL ends. |
| `zones.notes.clearExpiry`      | Clear the expiry time                                                                                                                                                                                                                                                                                                                                          |
| `zones.notes.carryPast`        | This time is in the past, so the edited record cannot keep it. Pick a later time, or click "Clear the expiry time".                                                                                                                                                                                                                                            |
| `zones.notes.noExpiry`         | No expiry time                                                                                                                                                                                                                                                                                                                                                 |
| `zones.notes.noComment`        | No comment                                                                                                                                                                                                                                                                                                                                                     |
| `zones.notes.past`             | Past its expiry time                                                                                                                                                                                                                                                                                                                                           |
| `zones.notes.editComment`      | Edit comment                                                                                                                                                                                                                                                                                                                                                   |
| `zones.notes.editBoth`         | Edit comment and expiry time                                                                                                                                                                                                                                                                                                                                   |
| `zones.notes.editTitle`        | Edit the comment of a record                                                                                                                                                                                                                                                                                                                                   |
| `zones.notes.editBothTitle`    | Edit the comment and expiry time of a record                                                                                                                                                                                                                                                                                                                   |
| `zones.notes.reviewComment`    | Change the comment of                                                                                                                                                                                                                                                                                                                                          |
| `zones.notes.reviewExpiry`     | Change the expiry time of                                                                                                                                                                                                                                                                                                                                      |
| `zones.notes.reviewBoth`       | Change the comment and expiry time of                                                                                                                                                                                                                                                                                                                          |
| `zones.notes.newComment`       | New comment:                                                                                                                                                                                                                                                                                                                                                   |
| `zones.notes.newExpiry`        | New expiry time:                                                                                                                                                                                                                                                                                                                                               |
| `zones.notes.dropped`          | This record is gone from the zone, so the change of its comment and expiry time is dropped:                                                                                                                                                                                                                                                                    |
| `zones.notes.commentLong`      | This comment is longer than 1024 bytes. Make it shorter.                                                                                                                                                                                                                                                                                                       |
| `zones.notes.commentControl`   | This comment holds a tab, a line end or another control character. Take it out.                                                                                                                                                                                                                                                                                |
| `zones.notes.commentMark`      | The zone file reads a word of this comment as a time. Put a space after the semicolon at the start of that word.                                                                                                                                                                                                                                               |
| `zones.notes.expiryPast`       | This time is in the past. Pick a time that is still to come.                                                                                                                                                                                                                                                                                                   |
| `zones.notes.expiryFar`        | This time is after the year 9999. Pick an earlier time.                                                                                                                                                                                                                                                                                                        |
| `zones.notes.expiryUnread`     | This time does not exist on the clock of this computer, such as an hour that a clock change skips. Pick another time.                                                                                                                                                                                                                                          |
| `zones.notes.expiryIncomplete` | Give the whole date and time, or clear the field.                                                                                                                                                                                                                                                                                                              |

## Tasks

Each task is one commit of about 400 lines, and its tests come on top. Tasks 4 and 5 land
together, and before task 6, so the console carries a comment before it shows one.

- [x] 1. Write the replace in the draft by points 1 and 2 of ADR-074, with no change on the
      screen. Write the API types and `tests/fixtures/openapi.json` from the server on `main`.
      Write `replaces` of `RecordsDraft`, `withReplace`, `replaceId`, `replacedLines`,
      `replaceWhole`, `draftTtl` and `ttlConflicts` in `features/zones/records-draft.ts`. Add the
      replace to `withoutEdit`, `changeCount`, `changeBody` and `lineCount`. Count `in_effect`
      across the seven lists in `records-outcome.ts`. Write their tests. About 300 lines.
- [x] 2. Add the box to "Add record": the box and its line, the TTL help, and the checks of TTL by
      `draftTtl` in "Add record" and in "Edit", with the words test. Update `manual/zones.md`
      ("Change the records", the add). About 250 lines.
- [x] 3. Show the replace on the page: the list "Names and types to replace" with its "Undo" and
      the line `zones.edit.ttlDiffers`, the mark "Replaced" with its "Undo", the replace
      in `changedPages`, and its rows in the review, with the words test. Update `manual/zones.md`.
      Take "a replace flag" out of the row of `server-requests.md`. Say in `01-zones.md` and in
      `03-record-fields.md` that the replace has its route. Check the flow in Chrome against a
      scratch Tadoru, with screenshots before and after, in both themes and at 360 px. About 350
      lines.
- [x] 4. Write the comment and the expiry time in the draft, with no change on the screen, by
      ADR-074 points 3 to 5 (needs server 11.01 task 15). Write the API types, `NoteChange`
      on the changes of `RecordEdit`, the edit `notes`, and the carry of an edit of data. Add the
      notes to `withEdit`, `withRowDialog`, `dropStale`, `changeBody` and its origins, and
      `lineCount`, and write `dropReplacedNotes` for a replace. Write `noteErrors` and the rule of an unchanged time in
      `features/zones/notes.ts`. Write their tests. About 350 lines.
- [x] 5. Add "Comment" to "Add record" and "Edit" (needs server 11.01 task 15). Add the field
      with the carried value, and the expiry time as text with "Clear the expiry time". Add the
      line of a row that leaves, the rows of the review, and the toast
      `zones.edit.savedSameSerial`, with the words test. Fix the line count of an edit in `01-zones.md` and `zones.edit.tooMany`. Update
      `manual/zones.md`, and take out its sentence that an edit drops the comment. Check in
      Chrome, with screenshots in both themes and at 360 px. About 400 lines.
- [x] 6. Show the comment and the expiry time on the page (needs server 11.01 task 15). Write
      `noteLines`. Add the lines in the records table, "Past its expiry time" and the tip in UTC.
      Add the marks of the edit `notes`, the values in "New records", and "Edit comment" of an off
      row, with the words test. Update `manual/zones.md` ("The records"). Check in Chrome, with
      screenshots. About 400 lines.
- [x] 7. Add the field "Expiry time" (needs server 11.01 tasks 15, 20 and 21, the read and the
      sweep). The field takes the place of the text in a zone with `record_expiry`. Add "Edit
      comment and expiry time", and the checks of a new time in `noteErrors`, with the words
      test. Update
      `manual/zones.md`. Remove the row of `server-requests.md`, and tick the exit criterion of
      `00-phase.md`. Check in Chrome, with screenshots. About 300 lines.

## Testing

- `tests/features/zones/records-draft.test.ts`:
  - An add with the box gives the add and one replace. A second add to the set gives no second
    replace. The count of an add with the box is 2.
  - "Undo" of the last add of a set drops its replace. "Undo" of one of two adds keeps it. An
    edit of a row never keeps a replace.
  - `replacedLines` leaves out a row that is off. It leaves out a row that the draft removes,
    turns off or edits, and a row that an add names by `sameData`.
  - `replaceWhole` of a complete read, and of a set that another set follows. Also of a set at the
    end of the loaded lines, and of a set with no loaded line.
  - `changeBody` sends `replace` after `set_ttl`. A refusal at `replace` index 1 finds its entry.
  - `lineCount` counts the seven lists, so 999 adds and 2 replaces block the save.
  - `draftTtl` gives the new TTL of a set, else the stated TTL of an add of a replaced set, and
    nothing for a plain set. "Edit" of a row of a replaced set opens with it.
  - `ttlConflicts` after "Undo" of a replace gives the add whose TTL differs from a loaded row.
- `tests/features/zones/notes.test.ts`:
  - A draft with only the edit `notes` counts 1 and saves. Its row is in `changedPages`.
  - An edit of data with its carry counts 1, and its body holds a removal, an add and a note.
  - A comment and then "Remove" sends no note. A turn off after a comment keeps the comment.
  - An edit from A to B and then to C names C in its note, with the values of A.
  - `dropStale` after a read of every line keeps the notes of an add and of an edit of data. It
    drops the edit `notes` of a row that is gone.
  - A replace drops the edit `notes` of a row that leaves, and gives it as dropped.
  - The carry of a comment of 1,025 octets, of a tab, of U+0085, and of `;expires=` in a zone
    without the key each gives its error. So does the carry of a past time, before task 7.
  - An untouched time of `00:00:30` sends no `expires_at`. Neither does an untouched time in the
    hour that a clock change repeats.
  - `noteErrors` of a comment of 1,024 octets of UTF-8, of a time one minute ago, and of the year 10000.
  - `noteLines` of a record with both values, with one, and with none. Also of a time in the past.
- `tests/features/zones/records-outcome.test.ts`:
  - A replace and a note `in_effect` count toward "was in effect already".
  - A save where only notes acted gives `zones.edit.savedSameSerial`. A save where a note and an
    add acted gives `zones.edit.saved`.
  - A 422 at `notes` index 0 stays in the review under its change. A `two-lifetimes` shows under
    the add.
- `tests/features/zones/words.test.ts`: holds `common.json` to the table above.
- By hand, against a scratch Tadoru of server `main`:
  - Replace the two A records of `www` with one, with a TTL and without one. The zone gets one new
    serial, and the old records are gone.
  - Replace a set with a record that is off. That record stays off.
  - Replace a set in a zone of more than 1000 records, and see the line of the pages not loaded.
  - Undo a replace, and undo an add.
  - From task 5 on: a comment and an expiry time that a person wrote in `records.zone`, and an
    edit of data that keeps them. A comment with a tab, which the dialog asks to fix.
  - Every state at 1280 px and 360 px, in both themes, and with the keyboard only.
