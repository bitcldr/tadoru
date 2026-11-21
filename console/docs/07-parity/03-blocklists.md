# The Blocklists of Phase 07

This file adds the list functions of server feature 11.02 to the Blocklists page, the Rules page,
the Blocking settings page and the top bar. The source writes of server feature 10.05 came first.
`03-filter/02-blocklists.md` holds them: the table, "Add a list" with a web address or a file in the
configuration folder, the draft of the sources, and its review. This file holds only what 11.02
adds. Server 11.02 tasks 1 to 15, 18, 19 and 20 are on the server main, apart from 10c and 12b. Tasks 0, 1,
2, 3, 4a, 4b, 5a, 5b, 5c, 6, 7a, 7b, 8 and 9 of this file are done. Each other task names the server task that it waits
for. ADR-069 gives the rules of the three writes that use their own routes after a review in the
drawer. ADR-070 gives the form of the picker of a catalog. "Decisions" at the end holds what the
maintainer decided.

## What

- "Add a list" gets a third place, "A file from this computer". The console uploads the file, and
  the server writes it with its source as one revision.
- Each list, from any place, gets the choice "What the list does": "Block these names" or "Allow
  these names". An allow list cancels every block of the groups that use it.
- "Add a known list" opens a picker of the lists that the server knows. Each entry gives its topic,
  its publisher, its license and the size of the list on a date. A pick fills the form of a new
  list.
- The table gets a column "Next read", with the time of the next read of each list.
- The row of an uploaded list offers "Download the file", "Upload a new version" and "Delete".
- The setting `enabled` of `blocking.toml` is a field "Blocking", saved as a revision. While it is
  off, the Blocklists page, the top bar and the status icon of the overview say so. The top bar then
  offers no timed switch.
- The Rules page gets "Import from a file" and "Export".

## Why

- A list that is on no web server reaches the server today only through a shell. The user copies the
  file into the configuration folder and adds the source by hand.
- A published list of names to allow fits only as entries of the Rules page, 10,000 at most.
- The user looks up the address of each list somewhere else and pastes it.
- The page says how often the server reads a list. It does not give the time of the next read.
- The top bar turns blocking off until the next restart only. The only durable way is a bypass of
  every address, which reads as a rule for some devices, not as a switch.
- A user with a file of names to block or allow types each name on the Rules page.

## What the server has now

| Server 11.02 task | What it adds                                                  | On the server main |
| ----------------- | ------------------------------------------------------------- | ------------------ |
| 4 and 5           | `action` of a source, and `action` of each `SourceReport`     | Yes (`b6dc7bf9c`)  |
| 7                 | `enabled` and `in_force` of the state route and of the health | Yes (`07ba841fc`)  |
| 8                 | The key `enabled` of `blocking.toml`                          | Yes (`22fc8f279`)  |
| 13                | `next_at` of each `SourceReport`                              | Yes (`81e3e930b`)  |
| 14 and 15         | `GET /api/blocking/catalog`                                   | Yes (`92a32e967`)  |
| 18                | `PUT /api/blocking/sources/{id}/list`, and `uploaded`         | Yes (`8e7638515`)  |
| 19                | `accept` of the upload, and `409 list-shrinks`                | Yes (`09e3311d3`)  |
| 19                | The accept pass of the upload, `accepted` and the `202`       | Yes (`1bf38cd45`)  |
| 20                | `GET` and `DELETE /api/blocking/sources/{id}/list`            | Yes (`a95b15ab4`)  |
| 26                | `POST /api/blocking/import` and `GET /api/blocking/export`    | No                 |

Tasks 4 and 5 already change what the console reads. `serving.rules` of an allow source counts its
allow rules. The search names a rule of an allow source with the action `allow` and the origin
`source`, and Search lists already shows it so.

## Routes

| Route                                    | Role                  | What the page does with the answer                                     | Server task |
| ---------------------------------------- | --------------------- | ---------------------------------------------------------------------- | ----------- |
| `GET /api/blocking`                      | Any role              | `action` of each source, and `enabled`                                 | 5, 8        |
| `PATCH /api/blocking`                    | `operator` or `admin` | Saves `action` in the list. The Blocking settings page saves `enabled` | 5, 8        |
| `POST /api/blocking/check`               | `operator` or `admin` | Checks the same change in the review                                   | 5, 8        |
| `GET /api/blocking/sources`              | Any role              | `action`, `next_at` and `uploaded` of each row                         | 4, 13, 18   |
| `GET /api/blocking/catalog`              | Any role              | The entries of "Add a known list"                                      | 15          |
| `PUT /api/blocking/sources/{id}/list`    | `operator` or `admin` | Uploads a list file, with its source                                   | 18, 19      |
| `GET /api/blocking/sources/{id}/list`    | Any role              | "Download the file"                                                    | 20          |
| `DELETE /api/blocking/sources/{id}/list` | `operator` or `admin` | "Delete" of an uploaded list                                           | 20          |
| `GET`, `PUT /api/blocking/state`         | As today              | `enabled` and `in_force` for the top bar                               | 7           |
| `GET /api/health`                        | Open, as today        | `blocking_disabled` while not in force                                 | 7           |
| `POST /api/blocking/import`              | `operator` or `admin` | "Import from a file" of the Rules page                                 | 26          |
| `GET /api/blocking/export`               | Any role              | "Export" of the Rules page                                             | 26          |

Each change takes `x-csrf-token` with the session cookie, as every change does. The generated client
sends it through `call` of `lib/api/client.ts`.

### The action of a source (on the server main)

- `BlockingSource` has `action`: `block`, the default, or `allow`. `GET /api/blocking` gives `allow`
  for an allow source and `null` for a block source.
- An allow source takes no `exceptions`. The server refuses `exceptions` on it with 422, whichever
  word it holds, and names the setting `exceptions` and the id in the detail. `GET /api/blocking`
  gives `null` for its `exceptions`.
- A `PATCH` leaves `action` out of the file at `block`, so a list turned back to block writes no
  key.
- `SourceReport` has `action`, the enum `SourceAction`, `block` or `allow`. `serving.rules` counts
  the rules of that action.
- `min_rules` counts the rules of the action: block rules for a block source, and allow rules for an
  allow source.

### The time of the next read (11.02 task 13, on the server main)

- `SourceReport` gains `next_at`, in seconds since 1970. It is an estimate that holds the jitter of
  the interval, up to a tenth longer. The server makes it from its clock when it answers, plus the
  time left, so it is never in the past while the read is ahead.
- `next_at` is absent before the timer first reads the source after a start, and while the source
  is due now, so also while the timer's own pass over it runs. It also goes at once after a change of the
  address, the list file, the compile settings or the limits of the gate of a source, and where no
  refresher runs. A change of `refresh_hours` or `min_refresh_minutes` leaves it.
- A refresh that the user asks for does not move it. A source whose host did not answer shows the
  half minute of its retry.
- `POST /api/blocking/sources/{id}/refresh` gives it in its row, and `POST /api/blocking/refresh` in
  `report`.

### The catalog (11.02 tasks 14 and 15)

`GET /api/blocking/catalog` gives the known lists, 40 at most. The table is built into the server,
and the route fetches nothing. Each entry, the schema `CatalogEntry`, which `lib/api/blocklists.ts`
names `KnownList`, has:

- `id`: the source id that the console proposes. The user can change it.
- `title`, as the publisher writes it, `publisher`, `url` and `homepage`, both `https`.
- `license`: an SPDX identifier where the list has one, or the name of its license.
- `topic`: `ads`, `privacy`, `security`, `adult`, `gambling`, `social` or `fixes`. The schema gives
  a string, so the page has a word for an unknown value too.
- `action`, `format` and `subtree`, as the source takes them.
- `names`: an estimate of how many names the list held on `as_of`, a date `YYYY-MM-DD`.
- `source`: the id of the first source of the running revision that reads the same `url`, where one
  does. The server compares the scheme and the host with no case, and the rest byte for byte.

### The upload (11.02 tasks 18 and 19)

`PUT /api/blocking/sources/{id}/list` takes the text of a list as its body.

- The body is read as UTF-8, up to 16 MiB. A body that is not UTF-8 is `400 unreadable-body`. A
  larger body is `413 body-too-large`.
- The query `action` is `block` or `allow`. Absent, a new source takes `block`, and a source that
  exists keeps its action.
- The query `accept` names the checksum of a smaller list, as `409 list-shrinks` gives it. Task 19
  adds it.
- It takes `If-Match` with the tag of the read, and `Idempotency-Key`. A keyed repeat gets its first
  answer.
- `{id}` is a source id: lower case letters, digits and hyphens, 40 octets at most. Another id is
  `404 not-found`.
- The server writes `blocklists/<id>.txt` in the configuration folder. Where `blocking.toml` names
  no source `{id}`, it adds a `[[source]]` with `id`, `path` and the action at the end of the list.
  An upload that turns a source to allow also takes `exceptions` out of its entry. All of it is one
  revision.
- The answer is `200` with `ListUploaded`: `revision`, `command`, `source`, `created` and `counts`
  (the `SourceCounts` of the check of the server). With `accept`, it also holds `accepted`. A keyed
  repeat holds `revision`, `command`, `source` and `repeat: true` alone.
- The same text as the running file, with no key, makes no revision. The answer then has
  `unchanged: true` and no `command`.
- The refusals:
  - `409 stale-revision`: the tag of the read does not run now.
  - `409 source-not-uploaded`: the source `{id}` reads a web address, or another path.
  - `409 list-shared`: another source reads the same file. The problem names that source.
  - `422 list-unusable`: no rule, too many lines that the server cannot read, a compiled set past
    its bound, or fewer lines than the header of the list declares. The problem carries `counts`.
  - `409 list-shrinks` (task 19): only the continuity gate refuses the list. The problem carries the
    numbers of the gate and `checksum`. No revision is made.
  - `422 accept-mismatch` (task 19): `accept` names another checksum than that of the body.
  - `503 busy`: another large body, such as another upload or a zone import, holds the place.
  - The answers of every change: `401`, `403` for a viewer, `408`, `429` and `503`.
- The answers of an upload with `accept` (task 19, `1bf38cd45`): the revision lands, and the
  request runs the pass that takes the list.
  - `200` with `accepted: true`: the pass published the new list.
  - `200` with `accepted: false`: the pass did not publish it. Another pass can hold the lists, or no
    refresher runs. The pass that the revision wakes then refuses the list as smaller, and "Accept
    this copy" of the row takes it.
  - `202` with `ListUploaded` and `pass_running: true`: the pass still runs at the answer. It is not
    a problem document. `GET /api/blocking/sources` says later whether it published.
- Until task 19, the continuity gate refuses no upload. The revision lands, the pass refuses the
  file, and "Accept this copy" of the row serves it.

### The list file of a source (11.02 tasks 18 and 20)

- `SourceReport` gains `uploaded`, true where the source reads `blocklists/<id>.txt`. That is also
  true for a source that a person wrote by hand at that place.
- `GET /api/blocking/sources/{id}/list` gives the file of the running revision, byte for byte:
  `text/plain; charset=utf-8` where it is UTF-8, else `application/octet-stream`. A source with a
  web address is `409 no-list-file`. An unknown id, and a path that the revision does not hold, are
  `404 not-found`.
- `DELETE /api/blocking/sources/{id}/list` removes the file and the source in one revision. It takes
  `If-Match` and `Idempotency-Key`, and answers `200` with `Applied`. A source with a web address or
  another path is `409 source-not-uploaded`. A file that another source reads is `409 list-shared`.
  A group that names the source makes the check refuse it, with `422` that names the group.

### The setting and the switch (11.02 tasks 7 and 8)

- `enabled = false` in `blocking.toml` turns blocking off for every device, as a revision that a
  restart keeps. Absent, it is `true`. It is a single setting of `Blocking` and `BlockingPatch`.
- Blocking is in force where the setting is `true` and the switch of the top bar is on.
- `BlockingState` of `GET` and `PUT /api/blocking/state` keeps `state` and `remaining_seconds` for
  the switch. It gains `enabled`, the setting of the running revision, and `in_force`, `on` or
  `off`.
- `PUT /api/blocking/state` changes the switch alone. While the setting is false, a turn on answers
  `200` with `enabled: false` and `in_force: off`.
- `/api/health` gives `blocking_disabled`, a `BlockingState`, while blocking is not in force: the
  switch is off, or the setting is false.
- Until task 8 reads the key, `enabled` is always `true`. A server before task 7 sends neither
  field, and the console then reads the setting as on.

### The import and the export (11.02 task 26)

- `POST /api/blocking/import?into=allow|block|regex` takes the file as its body, read as UTF-8, up
  to 4 MiB. It takes `Idempotency-Key`, and works against the revision that it read, so a change in
  between is a `409`.
  - A file of names reads a plain name, `*.name`, and a hosts line to `0.0.0.0`, `127.0.0.1` or
    `::1`. A file of patterns reads one rule a line, with the modifiers `;querytype=`, `;reply=` and
    `;invert`.
  - It adds each name or rule that the list does not hold yet, all or nothing.
  - `200` with `ListImported`: `revision`, `command`, `added`, `already`, and `address` where a
    `;reply=IP` rule takes the address of the file. A keyed repeat holds `revision`, `command` and
    `repeat: true` alone. A file that adds nothing, with no key, answers `unchanged: true` and no
    `command`.
  - `422 invalid-import` with `line` and its reason for one bad line. `422 invalid-import` with no
    `line` for a file with no name or no rule. `422 too-many-entries` past 10,000 names or 200
    patterns. `413` past 4 MiB.
- `GET /api/blocking/export?list=allow|block` gives the names of the running revision: one name a
  line, sorted, each note as `# ` lines above its name. `text/plain; charset=utf-8`. Any role. The
  server exports no patterns.

### Rows of `server-requests.md`

Each task that uses a server change removes its row in the same commit:

- Task 1 removes "A source that allows its names" from the row "A source that allows its names, and
  the time of the next refresh (11.02)". The row keeps "The time of the next refresh", and task 3
  removes it.
- Task 4b removes "A catalog of known blocklists (11.02)".
- Task 5c removes "An upload of a list file (11.02)", task 6 "The accept of a smaller list in the
  same upload", and task 7b "The read and the delete of an uploaded list, and `uploaded` (11.02)".
- Task 8 removes "`enabled` and `in_force` of the blocking state and the health (11.02)". Task 0 of
  `01-new-settings.md` removed "One switch in `blocking.toml` that turns blocking on and off
  (11.02)", so task 9 has no row to remove.
- Task 10b removes the two rows of the import and the export of the Rules page (C10).

This feature needs nothing that the server does not plan, so it adds no row.

## Design

```
+----------------------------------------------------------------------------------------+
| Blocklists  4 lists, 224,572 block rules, 1,240 allow rules, 5.3 MB in memory          |
|                           [Read again] [Refresh all] [Add a known list] [Add a list]   |
+----------------------------------------------------------------------------------------+
| blocking.toml turns blocking off, so no list blocks now.  Open the setting            |
+----------------------------------------------------------------------------------------+
| List                   State     Rules     Size     Last read          Next read       |
| hagezi-pro             Serving   224,572   5.2 MB   10-18 21:40 Read   10-19 05:47     |
|  https://cdn.../pro.txt                                                      [Refresh] |
| fixes   Allows names   Serving   1,240     40 KB    10-18 21:40 Read   10-19 21:52     |
|  https://example.net/allow.txt                                         [Refresh] [...] |
| ours    Uploaded       Serving   312       8 KB     10-18 21:41 Read   10-19 21:44     |
|  blocklists/ours.txt                                                   [Refresh] [...] |
+----------------------------------------------------------------------------------------+
```

The design stays small, so a change after the review is cheap.

### What the list does

- The form of a source gets a field "What the list does", with the choices "Block these names"
  (`block`) and "Allow these names" (`allow`). It comes after "Where the list is", and before "Read
  as". It shows for each place: a web address, a file in the configuration folder, and a file from
  this computer.
- The field shows on every server, because the server that builds the console knows the key
  (ADR-089).
- `action` joins `SOURCE_MEMBERS` of `features/blocklists/sources.ts`, as a choice with the fallback
  `block`. The test of the members holds it to `BlockingSource` of the fixture. A new entry leaves
  it out at `block`, and an entry of the read keeps its `null`, as for `exceptions` today.
- "Its allow rules cancel" (`exceptions`) stands right under "What the list does". With "Allow
  these names", it is grayed out in place (disabled), and its description names the help of the
  action (07.04 task 8i, decision 841). The entry then has no `exceptions`: `null` where the read
  held the key, and no key for a new entry. The form keeps what the user picked there, so a switch
  back to "Block these names" loses nothing. The pattern form of the Rules page does the same
  with `mode` and the two addresses for "Allow": they are grayed out in place, and their
  description names the short help of "What a match does", "An allow rule takes no answer and no
  address."
- Some words of the form and of the questions follow the action, because an allow list blocks
  nothing. `actionWords(action)` of `sources.ts` gives the keys:
  - The line under the title of the form: `blocklists.dialog.about` or
    `blocklists.dialog.aboutAllow`. Neither says "Save changes" any more, because an upload saves at
    once. The line of the upload gives the time of the save.
  - The switch `subtree`: `blocklists.dialog.subtree` or `blocklists.dialog.subtreeAllow`, each with
    its help, `blocklists.dialog.help.subtree` or `blocklists.dialog.help.subtreeAllow`.
  - The question of "Remove": `blocklists.askRemoveDetail` or `blocklists.askRemoveDetailAllow`,
    because the names of an allow list can be blocked again.
  - The tip of "Refused" in "State": `blocklists.stateInfo.refused` or
    `blocklists.stateInfo.refusedAllow`. `stateInfoKey(word, action)` gives it.
- The help of "Fewest rules" says "rules of its action" in place of "block rules".
- An allow list carries the label "Allows names" beside its id, in gray small text, with the word
  and no state color. A block list has no label, because a list blocks by default.
- "Rules" counts `serving.rules`, so the rules of the action of the list.
- The header line sums the rules by `action`. Where no list allows, it says "224,572 rules", as
  today. Where a list allows, it says "224,572 block rules" and "1,240 allow rules". The rules of a
  row with no report count in neither.
- The review names the change of the action as it names any member: "Change fixes: action".
- The card "Rules on lists" of the overview keeps the sum of `serving.rules`. An allow rule is a
  rule on a list too.

### The column "Next read"

- A column "Next read" after "Last read", with `next_at` in `formatDayClock`, as "Last read" shows
  its time.
- The column shows on every server (ADR-089).
- The header of the column has a `CodeTip`: "When the server reads this list next, by its interval.
  It is an estimate. A refresh that you ask for does not move it.".
- An absent `next_at` shows "Soon", because the server then reads the list at its next chance. A
  time that passed while the page was open shows "Soon" too. The page does not poll (ADR-009), so it
  gets the new time at its next read.
- A row with no report shows nothing in the column, because "State unknown" or "Not read yet" says
  why.
- `nextReadOf(source, now)` of `features/blocklists/view.ts` gives the phrase.
- At 360 px, the row stacks as today, and "Next read" is a labeled line under "Last read".

### Add a known list

```
+----------------------------------------------------------+
| Add a known list                                    [x]  |
| Lists that this release of Tadoru knows. Each size is an |
| estimate of its date.                                    |
| Find a list [ads                                    ]    |
|                                                          |
| Lists                                                    |
| (o) Example ads list        Topic Ads and tracking       |
| ( ) Example fixes list      Topic Fixes for sites        |
|                             In use as fixes              |
|                                                          |
| Example ads list                                         |
|   Action Blocks names                                    |
|   Publisher example.org   License MIT                    |
|   Size About 220,000 names on 2026-10-01                 |
|   Home page (a link)                                     |
|                            [Cancel] [Use this list]      |
+----------------------------------------------------------+
```

The picker follows ADR-070, the form of a picker of a catalog of the server. The forwarders picker
of `02-forwarders.md` follows it too. Each feature keeps its own code (ADR-048).

- "Add a known list" sits in the header, before "Add a list", for an `operator` and an `admin`. It opens the picker in the form drawer
  (ADR-049).
- When the picker opens, it reads `GET /api/blocking/catalog`. `catalogQuery()` in
  `features/blocklists/reads.ts` holds the read under `keys.blockingCatalog`,
  `["blocking", "catalog"]`. A save of `blocking.toml` marks it stale with the family `blocking`. So
  `source` follows the running list. The picker reads only while it is open, and does not poll.
- The picker has no `<form>` element. Enter in "Find a list" sends nothing and picks nothing.
- "Find a list" filters the rows in the browser, as the user types. Each word of the search must be
  in the title, the publisher or the word of the topic, so "oisd ads" finds a list by its title and
  its topic. The match ignores case and accents. The rows keep the order of the server. A search
  that hides the picked row clears the pick.
- The rows are one radio group, "Lists". Each radio gives the title, and the word of its topic after
  the label "Topic". The part of the picked row comes after the group, outside it, with the title as
  its heading and a labeled line for each value:
  - "Action": "Blocks names" or "Allows names".
  - "Publisher" and "License".
  - "Size": "About 220,000 names on 2026-10-01", in tabular figures.
  - The link "Home page". `safeLink` keeps it only where `URL` reads it with the protocol `https:`.
    It opens in a new tab with `rel="noopener noreferrer"`.
- A row whose `source` names a source carries "In use as fixes", and it cannot be picked. So does a
  row whose `url` a source of the draft holds, as "In your changes as fixes". The console compares
  the two addresses as the server compares `source`: after a trim of the spaces at their ends, the
  scheme and the host with its port in lower case, and the rest byte for byte (`addressKey`).
- A click on "Use this list" with no row picked shows "Pick a list." under the group.
- The picker and the form of a new source are two views of the one drawer (ADR-070.3):
  - "Use this list" puts the form of a new source in the place of the picker. The form holds "A web
    address", and the `url`, the `id`, the action, `format` and `subtree` of the row. The title of
    the drawer becomes "Add a list".
    - The form refuses an id that the draft or the read holds already (`blocklists.dialog.idTaken`),
      so the user then types another name.
  - "Where the list is" stays at "A web address", and the form offers no other place. So "Done" is
    its only button of the write, and the review of an upload never opens from the picker.
    `placesOf(true)` of `sources.ts` gives that one place, and the form shows it as text.
  - "Done" puts the entry at the end of the draft, as "Add a list" does. It clears the pick, and the
    picker shows again with its search and its rows. The row reads "In your changes". The focus goes
    to "Find a list", which ADR-070.3 records as an exception to ADR-050. On a phone, it goes to the
    drawer, as the open of the drawer does, so the keyboard does not cover the rows. Nothing goes to
    the server before "Review and save".
  - The footer of the form gives "Back" in place of Cancel. "Back", Escape, a click outside, the
    close button and a swipe go back to the picker (`onBack`, ADR-070.3). The back keeps the pick
    and the search, and the focus goes to "Use this list".
  - The back loses the inputs of the form, so the form also gives `backLoses`. Where the form holds
    a change, the first close then arms the button, as ADR-049.4 asks. The second step of
    `closeStep` and of `cancelStep` goes back to the picker, and never closes the drawer.
  - The armed button has its own words (ADR-054): "Discard and go back", with the line "Click again
    to go back without your changes." (`BACK_WORDS` of `catalog.ts`).
  - The back gesture of Android closes the drawer at once.
- In the picker view, Cancel, Escape, a click outside, the close button and a swipe close the drawer
  at once, because the picker holds no text other than the search (ADR-070.2). The focus goes back
  to "Add a known list".
- `knownView(event)` of `features/blocklists/catalog.ts` holds the rule of the two views. The events
  are `use`, `done` and `back`. `use` gives `form`, and `done` and `back` give `picker`. A close of
  the form by the user is the step `back` of `closeStep` (ADR-049.4), and a close of the picker
  closes the drawer, so neither is an event of `knownView`.
- The states of the picker:
  - Loading: three gray rows, with "Loading the known lists" for a screen reader. "Use this list" is
    off until the answer comes, and while no row that the search shows can be picked.
  - An empty answer: "This server knows no lists. Add a list by its address.". The footer gives
    Cancel alone.
  - A search that finds no row: "No known list matches. Try another word.".
  - A failed read: the line "The known lists did not load." in `crimson`, the words of the server
    under it (`problemText`), and "Try again", in one `role="alert"`, as the forwarders picker shows
    it.
- `topicWord(topic)` of `catalog.ts` gives the word of each topic, and the word of the server for an
  unknown one. `catalogRows(catalog, draft, search, t)` gives the rows with their state.
  `knownEntry(list)` gives the entry that "Use this list" puts in the form.

### Upload a list from this computer

```
+----------------------------------------------------------+
| Add a list                                          [x]  |
| Where the list is                                        |
| ( ) A web address                                        |
| ( ) A file in the config root                            |
| (o) A file from this computer                            |
| Name        [ours                    ]                   |
| File        [Choose a file]  ours.txt, 8.2 KiB           |
| What the list does                                       |
| (o) Block these names  ( ) Allow these names             |
| After you click "Upload and save" in the review, the     |
| upload saves as a new revision. It does not wait for     |
| Save changes.                                            |
|                              [Cancel] [Review and save]  |
+----------------------------------------------------------+
```

```
+----------------------------------------------------------+
| Review your changes                                 [x]  |
| +------------------------------------------------------+ |
| | Add ours                                             | |
| |   List ours                                          | |
| |   What the list does Block these names               | |
| |   File ours.txt, 8.2 KiB                             | |
| |   Where blocklists/ours.txt                          | |
| +------------------------------------------------------+ |
|                               [Back] [Upload and save]   |
+----------------------------------------------------------+
```

ADR-069 gives the rules of a write of its own route. The upload, the delete of an uploaded list and
the import of the Rules page are such writes. ADR-069 is an exception to ADR-008 for these three
routes. A review in the drawer comes before each, as ADR-016 asks (decision 381). "The review of a
write" below gives it.

- "Where the list is" gets the third choice "A file from this computer". It shows only for an
  `operator` and an `admin` (ADR-007).
- The choice shows three fields: "Name", "File" and "What the list does". The upload writes only
  `id`, `path` and `action`. The other members take their defaults, and "Edit" of the row changes
  them after the upload, through the draft.
- "Name" has the rules of the name of a new source, and the form checks them before any request:
  - An empty name gives the error of `settings.table.required`.
  - A name that is not lower case letters, digits and hyphens, or that is longer than 40, gives "Use
    lower case letters, digits and hyphens, 40 at most.".
    - A name that the read or the draft holds already gives "Another list has this name."
      (`blocklists.dialog.idTaken`). The one exception is a request that a pending key covers
      (`pendingFor`): the same id, action, `accept` and text as the upload of an unknown outcome.
      That upload landed or not, and the resend with the kept key gets its first answer. So the
      check skips that id. A change of the file or of the action gives a new key, so the check
      runs again, and a new upload never replaces a list. This holds for an uploaded list, a
      list at a web address and a list that is only in the draft. So "Add a list" never replaces a
      list. Only "Upload a new version" of a row sends the name of a list that exists (decision
      367).
- "File" is the file field of the zone import, moved to the core in task 2. It shows the name and
  the size of the chosen file. With no file, it says "Choose a file.". The field refuses four
  files, and none of them sends a request:
  - A file past 16 MiB: "This file is larger than 16 MiB, the most that the server takes.".
  - A file that is not UTF-8: "This file is not text in UTF-8.".
  - An empty file: "This file is empty.".
  - A file that the browser cannot read: "The browser cannot read this file. Choose it again.".
- The button of the footer is "Review and save" in place of "Done". The line over it is "After you
  click "Upload and save" in the review, the upload saves as a new revision. It does not wait for
  Save changes.". "Review and save" runs the checks of the name and of the file. Then it shows the
  review of the upload, which has the button "Upload and save".
- The upload waits while the draft of the sources holds a change, while "Refresh all" runs, and
  while a save runs (ADR-069.4, decision 366). "Review and save" and "Upload and save" are then off,
  and one line names the cause:
  - A change in the draft: "An upload saves at once. Save or discard the changes of the list
    first.".
  - "Refresh all": "This waits until "Refresh all" ends.".
  - A save: "This waits until the save ends.".
- `writeWaits(draft, running, saving)` of `features/blocklists/upload.ts` gives the key of the line,
  or null. The draft comes first, then "Refresh all", then the save. "Upload a new version" and
  "Delete" use it too, with `blocklists.changesFirst` for the draft.
- The request: `uploadList(id, text, choice, guard)` in `lib/api/blocklists.ts`. It sends the text
  of the file with `text/plain; charset=utf-8`, the query `action`, the tag of the read of
  `GET /api/blocking` in `If-Match`, and an `Idempotency-Key`. It goes through `sendGuarded` of
  `lib/drafts/save.ts`, with the key rule of ADR-069.3 (decision 372):
  - The key stays only while the outcome is unknown: a `503 still-writing`, a network problem, the
    deadline, or a `409 unfinished`. The resend sends the same request with the same key, twice at
    most.
  - Every other answer settles the key: a `200`, each refusal, and a `409 stale-revision`. A refusal
    that ADR-023.5 counts as `failed`, such as a `409 list-shared`, settles it too. The server
    records each keyed refusal of the route under its key. So a retry after a fix is a new change.
  - The pending identity of the key is the id, the action, `accept` and the text. A change of any of
    them gives a new key, so a new name after a refusal never meets `key-reused`.
    - `writeKey(pending, request)` of `lib/drafts/write.ts` gives the key, and `keySettles(answer)`
      says whether an answer settles it.
  - A `409 already-refused` replay shows the words of the server under the review.
- The answers come in the review. Each refusal shows under the lines of the review, in `crimson`,
  with `role="alert"`. Where the list below names a field, "Back" moves the refusal under that
  field. The field then gets the focus, as in the review of a draft (ADR-040.6).
- The answers:
  - `200`: the drawer closes, and the `saved` toast says "ours is saved as revision 12. The server
    reads it in a moment.". A replay with `repeat: true` gives the same toast, with its revision.
    The page reads both answers again, through the change `settings` of the file `blocking`.
  - An upload of the file that runs makes a revision too, because the console always sends a key. So
    the server never answers `unchanged` to the console, and the console has no toast for it.
  - `409 stale-revision`: the page reads `GET /api/blocking` again, and the drawer stays open. Then
    `uploadCheck` runs again on the new read:
    - In "Add a list", where the other change added the same name, the line under "Name" is
      `blocklists.dialog.idTaken`.
    - In "Upload a new version", `isUploaded` of the entry in the new read can be false. Then the
      line under the review is `blocklists.deleteGone`, and "Upload and save" is off. A new version
      never brings back a list that another change deleted.
    - Else the line is "Another change of blocking.toml came first. Upload again to send the file
      over it.". The next click sends the new tag and a new key.
  - `409 source-not-uploaded`: under "Name", "The list ours reads a web address or another file, so
    it takes no upload. Pick another name.".
  - `409 list-shared`: under "Name". Where the problem has a string member `source`, the line is
    "The list tiny reads blocklists/ours.txt too. Pick another name.". Else it is "Another list
    reads the file of this name. Pick another name.", with the words of the server under it. The
    console reads no name from `detail` (ADR-040.6).
  - In "Upload a new version", the name is fixed, so no refusal shows under "Name". A
    `409 list-shared` shows under the review: "Change the path of tiny first." where the problem
    has `source`, else "Change the path of the other list first.", with the words of the server
    under it. A `409 source-not-uploaded` and a `404` there show the words of the server under the
    review.
  - `404 not-found`: under "Name", with the words of the server.
  - `422 list-unusable`: under "File", the words of the server, and the counts of the problem as
    lines, with the keys `blocklists.counts` of the "Details" of a row.
  - `409 list-shrinks`: "A list shrinks" below.
  - `413`, `400 unreadable-body`: under "File", the words of the server.
  - `503 busy`: under the review, "The server takes one large file at a time. Try again in a
    moment.".
  - The unknown outcome, after the resends or a `409 unfinished`: under the review, "The server did
    not say whether the upload landed. Read the list again before you upload again.", with "Read
    again". The key stays, so a second click gets the first outcome.
  - Any other problem: under the review, the words of the server. "Back" gives the form as it was.
- `uploadProblem(problem)` of `upload.ts` gives the place and the phrase of each refusal, and
  `uploadPhrase(answer, id)` the toast.

### The review of a write

The upload, the delete of an uploaded list and the import each show a review in the drawer before
they send (ADR-069.2, decision 381). The review has the order and the words of `ListsReview` of
`components/forms/list-parts.tsx`, so it reads like the review of a draft.

- `WriteReview` of `components/forms/write-review.tsx` draws it, and both pages use it (ADR-048.3).
  It takes the change line, the facts, the button of the write, the state of the send and the focus
  after a close. Each feature gives only its own line and facts: `uploadReview(request, before)` of
  `features/blocklists/upload.ts`, `deleteReview(entry, groups)` of `features/blocklists/view.ts`,
  and `importReview(into, file, text, state, lang, t)` of `features/rules/import.ts`. Each gives
  phrases.
- The title is "Review your changes" (`settings.reviewTitle`). The body comes in this order, as in
  `ListsReview`:
  1. A refusal of the server that names no field, through `RefusalLines`, in `crimson`, with
     `role="alert"`. The focus moves to it.
  2. The line of an unknown outcome or of a stale read, in `ochre`, so it is in view. An example is
     `blocklists.upload.unknown`. "Read again" follows the line of an unknown outcome.
  3. The change, as one item of a bordered list. Its line is in the form of the lines of
     `settings.list`: "Add ours" for a new upload, "Change ours: file, action, exceptions" for a new
     version, "Delete ours and its file" for a delete, and "Import blocked-names.txt into Blocked
     names" for an import. A refusal that names a field also shows under the line, in `crimson`.
  4. The facts, under the line, each with its label:
     - "List": the id, in the mono face. "What the list does": "Block these names" or "Allow these
       names". For a new version that changes it, the value is "Allow these names, in place of Block
       these names" (`blocklists.review.actionChange`).
     - For an upload: "File", the name and the size of the file, such as "ours.txt, 8.2 KiB", and
       "Where", `blocklists/ours.txt`.
     - For a new version that turns a list with `exceptions` to allow: "Its allow rules cancel",
       with the value "Removed". The server takes the key out, because an allow list takes none.
     - For a delete: "Where", and the text and the groups of "The row of an uploaded list" below.
     - For an import: the facts of "The Rules page: import and export" below.
- The review shows no line about a check, because no route has a dry run (ADR-036.6). It shows no
  line about comments either, because the console sends no list of `blocking.toml`.
- The footer gives "Back" (`FormDrawerCancel word="back"`) and the button of the write: "Upload and
  save", "Delete list and file" or "Import and save".
- "Back", Escape, a click outside, the close button and a swipe:
  - After a form, they go back to the form with its inputs (`onBack`). The review loses nothing that
    the user typed, so it gives no `backLoses`. In the form, a close follows ADR-049.4: it arms
    "Discard changes" where the form is edited.
  - In the review of a delete, which has no form, they close the drawer, as a review from a save bar
    does.
  - The back gesture of Android closes the drawer at once.
- The states of the review:
  - Busy: while the write sends, its button says "Saving" (`settings.saving`) and is off. "Back" is
    off, and nothing but the back gesture of Android closes the drawer, as ADR-049.4 says of a form
    that sends.
  - A refusal of the server: as items 1 and 3 above. "Back" moves a refusal that names a field under
    that field. The button of the write stays on, so a fix of the cause can send again.
  - A lost connection: after the resends of ADR-069.3, the line of item 2. The key stays, so a
    second click gets the first outcome and never writes twice.
- `writeView(view, event)` of `lib/drafts/write.ts` gives the view: `form`, `review` or `closed`.
  - The events are the ones that the drawer gives. The drawer runs ADR-049.4 itself: it holds and
    arms an edited form, and it gives a close only once it has decided it.
  - `review` from the form gives `review`.
  - `back` is a close of the review that the drawer holds: the button "Back", or the `onBack` of
    the drawer. It gives `form` after a form, and `closed` in the review of a delete.
  - `close` is a close that the drawer has decided: a form with no change, the second click on
    "Discard changes", or the back gesture of Android. It gives `closed` in every view.
  - `sent` with a `200` gives `closed`. `sent` with a refusal or an unknown outcome keeps `review`.
- The key. `writeKey(pending, request)` and `keySettles(answer)` of `lib/drafts/write.ts` hold the
  rule of ADR-069.3. The page keeps the pending key by its identity, not the drawer, so a close of
  the drawer keeps it. `pendingFor(pending, request)` says whether a pending key covers a request:
  it is true only where `writeKey` keeps the key.

### A list shrinks

Server task 19 adds it.

- A `409 list-shrinks` keeps the review open. Above the change, it shows the line of
  `blocklists.upload.shrinks`. The words of the server follow, with the numbers of the gate.
- Under them, the button "Upload it anyway" sends the same request again, with `accept` set to the
  `checksum` of the problem. The server names a change by its `accept` too, so the request with
  `accept` gets a new key. A problem with no `checksum` shows the line with no button.
- The server counts how many of the rules of the list before the file still keeps, not how many
  rules the file has. So the line names the rules that the file keeps (decision 525).
- After the click, each send of the same review carries `accept`, also "Upload and save" after an
  unknown outcome, which keeps the key. A new review after "Back" can be for the same name, action
  and file as the pending upload. It then takes the `accept` of that upload (`acceptOf`), so the
  resend keeps its key too. Any other new review starts without it.
- A `422 accept-mismatch` drops the `accept` (`acceptAfter`). The next "Upload and save" sends
  without it, and a new `409 list-shrinks` gives the checksum of this file.
- A keyed resend of a refused upload replays the refusal as `409 already-refused`, with no
  `checksum`. The review then shows the words of the server with the numbers of the check and no
  button. The refusal settles the key, so "Upload and save" sends again with a new key and gets
  the `409 list-shrinks` with its checksum.
- A `200` with `accepted: true` gives the `saved` toast "ours is saved as revision 12, and the
  server serves the new list.", with "Show in History".
- A `200` with `accepted: false` gives the `saved` toast "ours is saved as revision 12, but the
  server does not serve the new list yet. The row of the list says why.", with "Show in History"
  (decisions 524 and 525).
- A `202` with `pass_running: true` gives the `info` toast "ours is saved. The server still reads
  it. Read again in a minute.". The drawer closes, as after a `200`.
- A keyed repeat holds no `accepted`, so it gives the `saved` toast of the upload.
- A `422 accept-mismatch` shows above the change with the words of the server.
- Before task 19, the server makes the revision and refuses the file in its pass. The row then shows
  "Refused" with "Accept this copy", as for any refused copy.

### The row of an uploaded list

Server task 20 adds the read and the delete of the file. Task 18 adds `uploaded`.

- An uploaded list is an entry of `GET /api/blocking` whose `path` is `blocklists/<id>.txt`, after
  a trim and after each `.` step and each empty step is taken out, as `list_path()` of the server
  does. So `./blocklists/ours.txt` and `blocklists//ours.txt` are uploaded lists. The steps of a
  path of Rust drop an empty step, so the server takes `blocklists//ours.txt` for the place of the
  upload too (task 5b found this). `isUploaded(entry)` of
  `features/blocklists/sources.ts` gives it. The rule needs no report, so a failed read of
  `GET /api/blocking/sources` changes nothing. Where the report has `uploaded`, the two agree, and
  the entry decides where they differ.
- An uploaded row carries the label "Uploaded" beside its id, as an allow list carries "Allows
  names". A row can carry both.
- The menu of the row gets three items:
  - "Download the file" saves the file of the running revision as `<id>.txt`. Each row with a `path`
    gets it, also a row that a person wrote by hand. A viewer sees a menu with that item alone
    (ADR-007), because the read is open to every role.
  - "Upload a new version" opens the drawer of the upload with the name of the row fixed and its
    action picked. The rules of the upload above apply, but the check of a taken name does not. For
    an `operator` and an `admin`.
  - "Delete" opens the review of the delete in the drawer, which names the list (decision 367,
    decision 381). For an `operator` and an `admin`.
- Each item uses its route of `/api/blocking/sources/{id}/list`: `GET`, `PUT` or `DELETE`. Every
  server has the three (ADR-089).
- An uploaded row has no "Remove" (ADR-069.6). A removal through the draft leaves the file in the
  configuration folder. "Edit" of an uploaded row keeps "Where the list is" and the path read-only.
  So an edit cannot move the list to a web address or to another file and leave its file.
  `sourceInputs` gives such an entry the flag `fixedOrigin`, and `sourceOf` keeps its `path`.
- `rowMenu(read, place, role)` of `features/blocklists/view.ts` gives the items of the menu of
  each row, from the entry of the read. A writer gets "Edit" and the moves. An uploaded row always
  gets "Upload a new version" and "Delete", and never "Remove". Another row gets "Remove". A row
  with a path in the read gets "Download the file", for every role. The menu does not wait for the
  OpenAPI document (ADR-089).
- The review of "Delete" opens the drawer with no form before it, as a review from a save bar does
  (ADR-069.2). It follows "The review of a write" above:
  - Its line is "Delete ours and its file" (`blocklists.review.deleteLine`), not the "Remove" of the
    draft, because the delete also removes the file. Under the line come the facts "List", "What the
    list does" and "Where", such as `blocklists/ours.txt`.
  - Its text is "The server stops blocking the names of this list at once. History can roll the
    delete back.", or for an allow list "The server stops allowing the names of this list at once,
    so other lists can block them. History can roll the delete back.".
  - A group that names the list adds "The group kids names this list. The server refuses the delete
    until it stops naming it." (`blocklists.askDeleteGroups`).
  - Its buttons are "Back" and "Delete list and file", the destructive one. "Back", Escape, a click
    outside, the close button and a swipe close it at once, because it holds nothing that the user
    typed.
  - "Delete list and file" sends `deleteList(id, guard)`, with the tag of the read and a key,
    through `sendGuarded`. The key follows ADR-069.3, as for the upload, with the id as its
    identity.
  - After a `200`, the row and its menu button are gone. So the focus goes to "Add a list" in the
    header (`finalFocus`). After a close with no send, it goes back to the menu button of the row.
- "Upload a new version" and "Delete" wait for the same causes as the upload, with the line of
  `writeWaits`. The menu item still shows, and its drawer gives the line.
- The answers of the delete:
  - `200`: the `saved` toast "ours is deleted.", with "Show in History", as the upload gives. The
    review closes.
  - `409 list-shared`, and a `422` that names a group: the review stays open, with the words of the
    server under its lines. A `422` about `clients.toml` adds the link to the Devices page.
  - `409 stale-revision`: the page reads the file again. The review stays open with the line of
    `blocklists.deleteStale`.
  - `404 not-found`: the `info` toast "ours is gone already.", the review closes, and the page
    reads both answers again. The focus goes to "Add a list", as after a `200`.
  - The unknown outcome: the review stays open with "The server did not say whether the delete
    landed. Read the list again before you delete again.". The key stays until a read of
    `blocking.toml` moves from the tag of the key, or holds no uploaded list of that id
    (`deleteKept`). The server names the command by the id alone, so a later delete of a new list
    of the same name then takes a new key, also where another session uploaded it before the read.
  - Any other problem: the review stays open, with the words of the server.
- "Download the file" reads `readListFile(id)` and saves it through the download of task 2. A failed
  read shows the `failed` toast "The file of ours did not download.", with the words of the server.
  A `404` or a `409 no-list-file` reads the page again too, because the revision moved.
- Where the form offers "A file from this computer", the help of "A file in the configuration
  folder" is `blocklists.dialog.help.pathUpload`. It says that the file must be in the folder
  already, and that "A file from this computer" uploads one. Elsewhere, such as in "Edit" of a
  row, it stays `blocklists.dialog.help.path`.

### The setting Blocking and the top bar

The field "Blocking" goes on the Blocking settings page (ADR-069.7, decision 365).

- `enabled` is a switch in a new first section "Blocking" of the tab Answers of the Blocking page
  (`05-blocking-settings.md`). Feature 01 owns the table of `lib/drafts/fields.ts` and the tests
  that hold it to the schemas (`01-new-settings.md`). So its task 0 adds the entry and its words,
  and this file gives the spec below. Task 9 of this file waits for that entry.

  | Part                                   | Spec                                                                                                                                                                                                                                                          |
  | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | Entry                                  | `flag("enabled")`, file `blocking`, first in a new section `enabled`, first in the tab `answers`                                                                                                                                                              |
  | `settingsSections.blocking.enabled`    | Blocking                                                                                                                                                                                                                                                      |
  | `settingsFields.blocking.enabled`      | Label "Blocking". Short text, one sentence (decision 318): "Off stops every rule for every device, and a restart keeps it off."                                                                                                                               |
  | `settingsFields.blocking.enabled.help` | Off turns blocking off for every device, as a saved change that History lists and a restart keeps. The switch of the top bar turns blocking off for a while, and a restart turns it on again. For example, turn this off on a server that only answers names. |

- The save is the save of the Blocking page: the review, the dry run and a revision. History rolls
  it back.
- Off sends `false`. On sends `null`, which takes the key out, because on is the default (decision
  410 of `01-new-settings.md`). So `blocking.toml` never holds `enabled = true` from a save of the
  console, and a server older than the key reads the file while blocking is on.
- The Blocklists page reads `enabled` from `GET /api/blocking`, which it reads already. While it is
  `false`, a line above the table gives the text of `blocklists.settingOff`. The link "Open the
  setting" follows it, to `/settings/blocking/?setting=enabled` (ADR-064). The line is in `ochre`,
  with the icon of the off switch. `settingOffShown(blocking)` of `features/blocklists/view.ts` is
  true for `enabled: false` alone, so an absent key and `true` show no line.
- The top bar reads `enabled` and `in_force` of `BlockingState`:
  - `switchOf(state, now)` gives a new kind `{ kind: "setting-off"; inner: Switch }` where `enabled`
    is `false`. `inner` is the switch in memory, as `switchOf` gives it today. An absent `enabled`
    reads as `true`.
  - The switch of the top bar then shows the shield with a cross in `ochre`, "Blocking off" and, in
    small muted text, "Set in blocking.toml". It shows no countdown, and offers no timed choice.
  - A click opens a popover with the title "blocking.toml turns blocking off" and the text of
    `blocking.setting.detail`. Under it is the link "Open the setting".
  - Where `inner` is off too, the popover adds "The switch of this bar is off too, until 21:40." or
    "The switch of this bar is off too, until you turn it on.". An `operator` and an `admin` then
    get "Turn the switch on", so blocking runs as soon as the setting turns on.
  - The toast of each change comes from the answer of the `PUT`, not from the change alone. The
    state of the bar can be 15 seconds old (ADR-020), so a timed off can meet a setting that is off
    already. `changedPhrase(change, answer)` gives `{ phrase, kind }`:
    - With `enabled: false` in the answer, an `on` change gives `blocking.changed.onSettingOff`,
      "The switch is on. blocking.toml still turns blocking off.". An `off` or an `off-until-on`
      change gives `blocking.changed.offSettingOff`, "The switch is off. blocking.toml also turns
      blocking off, so blocking stays off after the switch turns on.". Each is the `info` toast.
    - Else each change gives its phrase of today, and the `saved` toast.
  - A viewer sees the same popover, with no button.
  - At 360 px, "Blocking off" and "Set in blocking.toml" are `sr-only`, as the words of the switch
    are today. The icon opens the popover.
- The status icon of the overview: `healthProblems` gives "Blocking is off in blocking.toml" for a
  `setting-off` switch, and for a `blocking_disabled` with `enabled: false`. That problem links to
  the setting, as each problem with a link does, because the switch of the top bar cannot fix it.
  ADR-020.5 keeps no link for the switch alone. Its line of help,
  `overview.health.help.blockingSetting`, is in the table of `02-monitor/02-overview.md` with the
  help of each problem of the icon (decision 241).
- Server tasks 7 and 8 are on the server main, so the server reads the key and sends it. So task 8
  of this file also writes the manual pages of the top bar and the status icon (decision 411).
  Task 0 of `01-new-settings.md` writes the section of the setting in `manual/settings.md`, and
  task 9 the other manual pages that name the setting.
- Search lists already shows `policy: disabled`. The server gives it for the switch and for the
  setting, so its line says "Blocking is off", not "Blocking is off for now". The setting is not for
  now alone.

### The Rules page: import and export

```
+----------------------------------------------------------------------------+
| Rules            12 blocked names, 3 allowed names, 2 patterns             |
|                                       [Export v] [Import from a file]      |
+----------------------------------------------------------------------------+
```

- The header of the Rules page gets "Import from a file", for an `operator` and an `admin`, and
  "Export", for every role (ADR-089).
- "Import from a file" opens a form in the form drawer:
  - "Into": "Blocked names", "Allowed names" or "Patterns". It starts at the tab that shows.
  - "File": the file field of task 2, up to 4 MiB, with the errors of the upload and its own bound.
  - A help for each choice. Names: "One name on each line, such as ads.example.com. A line such as
    0.0.0.0 ads.example.com and a line such as *.example.com work too. A line that starts with # is
    skipped.". Patterns: "One pattern on each line, with `;querytype=`, `;reply=` and `;invert`
    where the rule needs them.".
  - The line "An import adds the entries that the list does not hold. After you click "Import and
    save" in the review, it saves as a new revision. One bad line refuses the whole file.".
  - The button "Review and save". It runs the checks of the file, and then shows the review of the
    import, with the button "Import and save".
- The review of the import follows "The review of a write" below. Its line is "Import
  blocked-names.txt into Blocked names". Its facts are "File", with the name and the size, and two
  counts that the page can tell without the reader of the server:
  - "Lines to read": the lines that the server reads, by the rules of the import of the server.
    `linesToRead(text, into)` trims the white space of each line, a final `\r` too: the ASCII
    white space for a file of names, and the white space of Unicode for a file of patterns, as each
    reader does. It skips a blank line and a line that starts with `#`. For a file of names, it also
    skips a line that starts with `!` or `[`, as the reader of names does. An example is
    `[Adblock Plus 2.0]`.
  - "Now in the list": the entries of the list in the running revision.
  - A line under them says "The server reads each line. Its answer says how many entries it added.".
    The page does not guess the count of new entries, because only the server reads a hosts line, a
    `*.` name or a pattern.
- The import waits while the draft of the Rules page holds a change, while its save runs, and after
  the save until the page reads `blocking.toml` again, because the import needs the tag of that read
  for `If-Match`. The upload waits the same way on the Blocklists page (ADR-069.4, decision 366).
  One line names the cause: `rules.import.waits` for the draft, `blocklists.waitsSave` for the save,
  and `blocklists.waitsRead` for the read. `importWaits(draft, saving, read)` of
  `features/rules/import.ts` gives the key, or null.
- The request: `importEntries(into, text, guard)` in `lib/api/rules.ts`, with the tag of the read
  where the route takes it, and a key. It goes through `sendGuarded`, with the key rule of
  ADR-069.3, as for the upload. The pending identity is `into` and the text.
- The answers come in the review, as for the upload. Each refusal shows under its lines, and "Back"
  moves a refusal of the file under "File".
- The answers:
  - `200`: the drawer closes, and the `saved` toast "12 names added. Already in the list: 3.", or "2
    patterns added. Already in the list: 1." for patterns. With `address`, the toast adds "The
    patterns that answer an address answer 192.0.2.1.". The page reads the file again, and opens the
    tab of the list.
  - `200` with `added: 0`: the `info` toast `rules.import.unchanged`, "The list holds every entry of
    this file already. Nothing changed.". The console sends a key, so the server makes a revision
    for it all the same, and History lists it.
  - A replay with `repeat: true` has no counts. Its `saved` toast says "The file is imported, as
    revision 12.".
  - `422 invalid-import` with a number `line`: under the line of the review, the words of the
    server, then the label "Line" and the number, before the file and the setting that the problem
    names (`places` of `WriteRefusal`). After "Back", the words of the server show under "File".
    The console puts no line number into a sentence, because the words of the server hold it.
  - `422 invalid-import` with no `line`, `422 too-many-entries`, `422 invalid-configuration` and
    `413`: under "File", the words of the server, as for the upload. The file and the setting that
    the problem names show as for each refusal, such as `blocking.toml` for a `;reply=IP` rule.
  - `409 stale-revision`: the page reads the file again. The review stays open with "Another change
    of blocking.toml came first. Import again to add the file over it.", and "Now in the list" takes
    the new read.
  - The unknown outcome: under the review, "The server did not say whether the import landed. Read
    the lists again before you import again.". The key stays.
  - Any other problem: under the review, the words of the server.
- `importReview(into, file, text, state, lang, t)` of `import.ts` gives the line, the facts and the
  line under them, and `linesToRead(text, into)` the first count. `importHelp(into)` gives the help,
  `importFileError(file)` the error of the file, `importPhrase(answer, into)` the toast, and
  `importProblem(problem)` the place of each refusal. `STALE_LINE` and `UNKNOWN_LINE` are the two
  lines under the review.
- "Export" is a menu with "Export blocked names" and "Export allowed names". Each reads
  `exportEntries(list)` and saves the text as `blocked-names.txt` or `allowed-names.txt`, through
  the download of task 2. The server exports no patterns, so the menu has no item for them.
- A failed export shows the `failed` toast "The list did not download.", with the words of the
  server.
- The export gives the running revision, not the draft. While the draft holds a change, the menu
  says "The file holds the saved lists, not your changes.".

### A change from another session

The wait of ADR-069.4 covers the draft of this page alone. Another tab or another user can upload a
list while this page holds a change.

- The read after the save of the other session then gives a newer revision, and the merge of ADR-042
  shows the conflict of the list.
- Where the newer list holds an uploaded source that the read before it and the draft do not hold
  as uploaded sources, the conflict adds the line "Revision 12 adds the uploaded list ours. "Keep
  your list" removes it, and its file stays in the config root." (ADR-069.5).
  `addedUploads(theirs, base, draft)` of `features/blocklists/edits.ts` gives the ids. A list of
  the read before that the draft removed is no list that the revision adds.
- A file that no source reads blocks nothing. `DELETE /api/blocking/sources/{id}/list` removes it,
  and the manual says so with `curl`, because the page lists no such file.
- `manual/blocklists.md` says this under "Change the lists".

### The code

- `lib/api/blocklists.ts`: `uploadList`, `readListFile` and `deleteList`, beside `readBlocklists`.
  `uploadList` gives `Result<Uploaded>`: `{ kind: "done"; answer: ListUploaded }` for a `200`, and
  `{ kind: "running" }` for a `202`, as `PassAnswer` does.
- `lib/api/rules.ts`: `importEntries` and `exportEntries`, and the types `ImportInto` and
  `ListImported` (task 10a).
- `lib/api/blocking.ts`: no new function. `BlockingState` gains its fields with the generated type.
- `lib/drafts/write.ts`: `writeView`, `writeKey`, `keySettles`, `pendingFor`, `PendingSend`,
  `nextSend`, `nextPending` and `writeOutcome`, the rules that the upload, the delete and the import
  share (ADR-048.3).
- `components/forms/write-review.tsx`: `WriteReview`, the review of a write.
- `lib/blocking/switch.ts`: the kind `setting-off` of `Switch`, `switchOf` and `switchAt` for it,
  and `changedPhrase(change, answer)`.
- `features/blocklists/view.ts`: `deleteReview`, `nextReadOf`, the labels of a row (`rowLabels`),
  `rowMenu`, `settingOffShown`, and the totals by action.
- `features/blocklists/sources.ts`: the member `action`, the rule of `exceptions` for an allow
  source, `actionWords` and `isUploaded`.
- `features/blocklists/catalog.ts`: `topicWord`, `catalogRows`, `knownEntry` and `knownView`.
  `catalog-drawer.tsx`: the picker.
- `features/blocklists/upload.ts`: `uploadReview`, `uploadCheck`, the checks of the file and the
  name, with the names that the read and the draft hold. `writeWaits`, `uploadProblem` and
  `uploadPhrase`. `upload-form.tsx`: the fields of the third place in the form of a source.
- `features/blocklists/edits.ts`: `addedUploads`.
- `features/rules/import.ts` and `import-drawer.tsx`: the form and its review, `importReview`,
  `linesToRead(text, into)`, `importWaits`, `importPhrase` and `importProblem`.
- The core gets, in task 2, `components/forms/file-field.tsx` and `lib/file-text.ts` from the zone
  import, and `lib/download.ts` from "Download zone file" (ADR-048.3). It gets `onBack` and
  `backLoses` of `components/forms/form-drawer.tsx` and the step `back` of `lib/form-close.ts` from
  task 3a of `02-forwarders.md`. Task 4 of this file uses them.
- `lib/api/keys.ts`: `keys.blockingCatalog`. An upload, a delete and an import are the change
  `{ kind: "settings", file: "blocking" }`, because each makes a revision of `blocking.toml`. Its
  actions mark the family `blocking`, the health and History, so the sources, the catalog, the
  switch and each search read again.

### Words on the screen

| Key                                 | Text                                                                                                                                                                      | Task |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- |
| `blocklists.totalBlockRules`        | {{count, number}} block rules                                                                                                                                             | 1    |
| `blocklists.totalAllowRules`        | {{count, number}} allow rules                                                                                                                                             | 1    |
| `blocklists.label.allows`           | Allows names                                                                                                                                                              | 1    |
| `blocklists.label.actionOther`      | Action {{action}}                                                                                                                                                         | 1    |
| `blocklists.dialog.aboutAllow`      | A list that the server reads. It answers each name of the list as usual, whatever another list blocks.                                                                    | 1    |
| `blocklists.dialog.subtreeAllow`    | Allow the names under each name                                                                                                                                           | 1    |
| `blocklists.askRemoveDetailAllow`   | After the save, the server stops allowing the names of this list, so other lists can block them.                                                                          | 1    |
| `blocklists.label.uploaded`         | Uploaded                                                                                                                                                                  | 7a   |
| `blocklists.nextRead`               | Next read                                                                                                                                                                 | 3    |
| `blocklists.nextReadInfo`           | When the server reads this list next, by its interval. It is an estimate. A refresh that you ask for does not move it.                                                    | 3    |
| `blocklists.nextReadSoon`           | Soon                                                                                                                                                                      | 3    |
| `blocklists.settingOff`             | blocking.toml turns blocking off, so no list blocks now.                                                                                                                  | 9    |
| `blocklists.openSetting`            | Open the setting                                                                                                                                                          | 9    |
| `blocklists.dialog.action`          | What the list does                                                                                                                                                        | 1    |
| `blocklists.dialog.actionOf.block`  | Block these names                                                                                                                                                         | 1    |
| `blocklists.dialog.actionOf.allow`  | Allow these names                                                                                                                                                         | 1    |
| `blocklists.dialog.upload`          | A file from this computer                                                                                                                                                 | 5b   |
| `blocklists.dialog.uploadFile`      | File                                                                                                                                                                      | 5b   |
| `blocklists.dialog.uploadAbout`     | After you click "Upload and save" in the review, the upload saves as a new revision. It does not wait for Save changes.                                                   | 5b   |
| `blocklists.dialog.uploadWaits`     | An upload saves at once. Save or discard the changes of the list first.                                                                                                   | 5b   |
| `blocklists.waitsRefresh`           | This waits until "Refresh all" ends.                                                                                                                                      | 5b   |
| `blocklists.waitsSave`              | This waits until the save ends.                                                                                                                                           | 5b   |
| `blocklists.waitsRead`              | This waits until the page reads blocking.toml again.                                                                                                                      | 5c   |
| `blocklists.dialog.uploadButton`    | Upload and save                                                                                                                                                           | 5b   |
| `blocklists.review.list`            | List                                                                                                                                                                      | 5b   |
| `blocklists.review.file`            | File                                                                                                                                                                      | 5b   |
| `blocklists.review.fileValue`       | {{file}}, {{size}}                                                                                                                                                        | 5b   |
| `blocklists.review.where`           | Where                                                                                                                                                                     | 5b   |
| `blocklists.review.fileMember`      | file                                                                                                                                                                      | 5b   |
| `blocklists.review.actionChange`    | {{new}}, in place of {{old}}                                                                                                                                              | 5b   |
| `blocklists.review.deleteLine`      | Delete {{id}} and its file                                                                                                                                                | 7b   |
| `blocklists.review.removed`         | Removed                                                                                                                                                                   | 5b   |
| `blocklists.dialog.fileTooLarge`    | This file is larger than 16 MiB, the most that the server takes.                                                                                                          | 5b   |
| `blocklists.dialog.fileNotText`     | This file is not text in UTF-8.                                                                                                                                           | 5b   |
| `blocklists.dialog.fileEmpty`       | This file is empty.                                                                                                                                                       | 5b   |
| `blocklists.dialog.fileUnread`      | The browser cannot read this file. Choose it again.                                                                                                                       | 5b   |
| `blocklists.dialog.fileNeeded`      | Choose a file.                                                                                                                                                            | 5b   |
| `blocklists.dialog.idInvalid`       | Use lower case letters, digits and hyphens, 40 at most.                                                                                                                   | 5b   |
| `blocklists.upload.saved`           | {{id}} is saved as revision {{revision}}. The server reads it in a moment.                                                                                                | 5b   |
| `blocklists.upload.accepted`        | {{id}} is saved as revision {{revision}}, and the server serves the new list.                                                                                             | 6    |
| `blocklists.upload.notAccepted`     | {{id}} is saved as revision {{revision}}, but the server does not serve the new list yet. The row of the list says why.                                                   | 6    |
| `blocklists.upload.running`         | {{id}} is saved. The server still reads it. Read again in a minute.                                                                                                       | 6    |
| `blocklists.upload.stale`           | Another change of blocking.toml came first. Upload again to send the file over it.                                                                                        | 5b   |
| `blocklists.upload.notUploaded`     | The list {{id}} reads a web address or another file, so it takes no upload. Pick another name.                                                                            | 5b   |
| `blocklists.upload.shared`          | The list {{other}} reads blocklists/{{id}}.txt too. Pick another name.                                                                                                    | 5b   |
| `blocklists.upload.sharedPlain`     | Another list reads the file of this name. Pick another name.                                                                                                              | 5b   |
| `blocklists.upload.sharedPath`      | Change the path of {{other}} first.                                                                                                                                       | 5b   |
| `blocklists.upload.sharedPathPlain` | Change the path of the other list first.                                                                                                                                  | 5b   |
| `blocklists.upload.unknown`         | The server did not say whether the upload landed. Read the list again before you upload again.                                                                            | 5b   |
| `blocklists.upload.conflictAdds`    | Revision {{revision}} adds the uploaded list {{id}}. "Keep your list" removes it, and its file stays in the config root.                                                  | 5b   |
| `blocklists.upload.busy`            | The server takes one large file at a time. Try again in a moment.                                                                                                         | 5b   |
| `blocklists.upload.shrinks`         | This file keeps fewer of the rules of the list before it than the list asks for, and the server asks before it serves it.                                                 | 6    |
| `blocklists.upload.anyway`          | Upload it anyway                                                                                                                                                          | 6    |
| `blocklists.download`               | Download the file                                                                                                                                                         | 7a   |
| `blocklists.uploadNew`              | Upload a new version                                                                                                                                                      | 7a   |
| `blocklists.delete`                 | Delete                                                                                                                                                                    | 7b   |
| `blocklists.askDeleteDetail`        | The server stops blocking the names of this list at once. History can roll the delete back.                                                                               | 7b   |
| `blocklists.askDeleteDetailAllow`   | The server stops allowing the names of this list at once, so other lists can block them. History can roll the delete back.                                                | 7b   |
| `blocklists.askDeleteGroups_one`    | The group {{groups}} names this list. The server refuses the delete until it stops naming it.                                                                             | 7b   |
| `blocklists.askDeleteGroups`        | The groups {{groups}} name this list. The server refuses the delete until they stop naming it.                                                                            | 7b   |
| `blocklists.askDeleteButton`        | Delete list and file                                                                                                                                                      | 7b   |
| `blocklists.deleted`                | {{id}} is deleted.                                                                                                                                                        | 7b   |
| `blocklists.deleteStale`            | Another change of blocking.toml came first. Delete again to delete over it.                                                                                               | 7b   |
| `blocklists.deleteGone`             | {{id}} is gone already.                                                                                                                                                   | 5b   |
| `blocklists.deleteUnknown`          | The server did not say whether the delete landed. Read the list again before you delete again.                                                                            | 7b   |
| `blocklists.downloadFailed`         | The file of {{id}} did not download.                                                                                                                                      | 7a   |
| `blocklists.changesFirst`           | Save or discard the changes of the list first.                                                                                                                            | 5b   |
| `blocklists.known.open`             | Add a known list                                                                                                                                                          | 4a   |
| `blocklists.known.title`            | Add a known list                                                                                                                                                          | 4a   |
| `blocklists.known.about`            | Lists that this release of Tadoru knows. Each size is an estimate of its date.                                                                                            | 4a   |
| `blocklists.known.find`             | Find a list                                                                                                                                                               | 4a   |
| `blocklists.known.noMatch`          | No known list matches. Try another word.                                                                                                                                  | 4a   |
| `blocklists.known.topic`            | Topic                                                                                                                                                                     | 4a   |
| `blocklists.known.lists`            | Lists                                                                                                                                                                     | 4a   |
| `blocklists.known.actionLabel`      | Action                                                                                                                                                                    | 4a   |
| `blocklists.known.pick`             | Pick a list.                                                                                                                                                              | 4a   |
| `blocklists.known.loading`          | Loading the known lists                                                                                                                                                   | 4a   |
| `blocklists.known.unread`           | The known lists did not load.                                                                                                                                             | 4a   |
| `blocklists.known.backArmed`        | Discard and go back                                                                                                                                                       | 4a   |
| `blocklists.known.backAgain`        | Click again to go back without your changes.                                                                                                                              | 4a   |
| `blocklists.known.topicOf.ads`      | Ads and tracking                                                                                                                                                          | 4a   |
| `blocklists.known.topicOf.privacy`  | Privacy                                                                                                                                                                   | 4a   |
| `blocklists.known.topicOf.security` | Malware and phishing                                                                                                                                                      | 4a   |
| `blocklists.known.topicOf.adult`    | Adult sites                                                                                                                                                               | 4a   |
| `blocklists.known.topicOf.gambling` | Gambling                                                                                                                                                                  | 4a   |
| `blocklists.known.topicOf.social`   | Social media                                                                                                                                                              | 4a   |
| `blocklists.known.topicOf.fixes`    | Fixes for sites that break                                                                                                                                                | 4a   |
| `blocklists.known.topicOf.other`    | {{topic}}                                                                                                                                                                 | 4a   |
| `blocklists.known.blocks`           | Blocks names                                                                                                                                                              | 4a   |
| `blocklists.known.allows`           | Allows names                                                                                                                                                              | 4a   |
| `blocklists.known.publisher`        | Publisher                                                                                                                                                                 | 4a   |
| `blocklists.known.license`          | License                                                                                                                                                                   | 4a   |
| `blocklists.known.sizeLabel`        | Size                                                                                                                                                                      | 4a   |
| `blocklists.known.size`             | About {{count, number}} names on {{date}}                                                                                                                                 | 4a   |
| `blocklists.known.homepage`         | Home page                                                                                                                                                                 | 4a   |
| `blocklists.known.use`              | Use this list                                                                                                                                                             | 4a   |
| `blocklists.known.inUse`            | In use as {{id}}                                                                                                                                                          | 4a   |
| `blocklists.known.inDraft`          | In your changes as {{id}}                                                                                                                                                 | 4a   |
| `blocklists.known.empty`            | This server knows no lists. Add a list by its address.                                                                                                                    | 4a   |
| `blocking.settingOff`               | Set in blocking.toml                                                                                                                                                      | 8    |
| `blocking.setting.title`            | blocking.toml turns blocking off                                                                                                                                          | 8    |
| `blocking.setting.detail`           | The setting Blocking of the Blocking page turns blocking off for every device, and a restart keeps it off. The switch of this bar cannot turn it on.                      | 8    |
| `blocking.setting.open`             | Open the setting                                                                                                                                                          | 8    |
| `blocking.setting.innerTill`        | The switch of this bar is off too, until {{time}}.                                                                                                                        | 8    |
| `blocking.setting.innerUntilOn`     | The switch of this bar is off too, until you turn it on.                                                                                                                  | 8    |
| `blocking.setting.turnInnerOn`      | Turn the switch on                                                                                                                                                        | 8    |
| `blocking.changed.onSettingOff`     | The switch is on. blocking.toml still turns blocking off.                                                                                                                 | 8    |
| `blocking.changed.offSettingOff`    | The switch is off. blocking.toml also turns blocking off, so blocking stays off after the switch turns on.                                                                | 8    |
| `overview.health.blockingSetting`   | Blocking is off in blocking.toml                                                                                                                                          | 8    |
| `rules.import.open`                 | Import from a file                                                                                                                                                        | 10a  |
| `rules.import.title`                | Import from a file                                                                                                                                                        | 10a  |
| `rules.import.into`                 | Into                                                                                                                                                                      | 10a  |
| `rules.import.intoOf.block`         | Blocked names                                                                                                                                                             | 10a  |
| `rules.import.intoOf.allow`         | Allowed names                                                                                                                                                             | 10a  |
| `rules.import.intoOf.regex`         | Patterns                                                                                                                                                                  | 10a  |
| `rules.import.file`                 | File                                                                                                                                                                      | 10a  |
| `rules.import.helpNames`            | One name on each line, such as ads.example.com. A line such as 0.0.0.0 ads.example.com and a line such as *.example.com work too. A line that starts with # is skipped.   | 10a  |
| `rules.import.helpPatterns`         | One pattern on each line, with `;querytype=`, `;reply=` and `;invert` where the rule needs them.                                                                          | 10a  |
| `rules.import.about`                | An import adds the entries that the list does not hold. After you click "Import and save" in the review, it saves as a new revision. One bad line refuses the whole file. | 10a  |
| `rules.import.waits`                | An import saves at once. Save or discard your changes first.                                                                                                              | 10a  |
| `rules.import.button`               | Import and save                                                                                                                                                           | 10a  |
| `rules.import.review.line`          | Import {{file}} into {{list}}                                                                                                                                             | 10a  |
| `rules.import.review.lines`         | Lines to read                                                                                                                                                             | 10a  |
| `rules.import.review.now`           | Now in the list                                                                                                                                                           | 10a  |
| `rules.import.review.serverCounts`  | The server reads each line. Its answer says how many entries it added.                                                                                                    | 10a  |
| `rules.import.fileTooLarge`         | This file is larger than 4 MiB, the most that the server takes.                                                                                                           | 10a  |
| `rules.import.added`                | {{count, number}} names added. Already in the list: {{already, number}}.                                                                                                  | 10a  |
| `rules.import.addedPatterns`        | {{count, number}} patterns added. Already in the list: {{already, number}}.                                                                                               | 10a  |
| `rules.import.address`              | The patterns that answer an address answer {{address}}.                                                                                                                   | 10a  |
| `rules.import.unchanged`            | The list holds every entry of this file already. Nothing changed.                                                                                                         | 10a  |
| `rules.import.repeat`               | The file is imported, as revision {{revision}}.                                                                                                                           | 10a  |
| `rules.import.lineLabel`            | Line                                                                                                                                                                      | 10a  |
| `rules.import.unknown`              | The server did not say whether the import landed. Read the lists again before you import again.                                                                           | 10a  |
| `rules.import.stale`                | Another change of blocking.toml came first. Import again to add the file over it.                                                                                         | 10a  |
| `rules.export.open`                 | Export                                                                                                                                                                    | 10a  |
| `rules.export.block`                | Export blocked names                                                                                                                                                      | 10a  |
| `rules.export.allow`                | Export allowed names                                                                                                                                                      | 10a  |
| `rules.export.saved`                | The file holds the saved lists, not your changes.                                                                                                                         | 10a  |
| `rules.export.failed`               | The list did not download.                                                                                                                                                | 10a  |

Each help of the table below says what its field means for a user who does not know DNS well. It
ends with an example where that helps (decision 241).

| Key                                   | Text                                                                                                                                                                                                                                                                                                              | Task |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- |
| `blocklists.dialog.help.action`       | "Block these names" blocks each name of the list. "Allow these names" answers each name of the list as usual, for each group that uses the list. Another list and your own blocked names do not change that. For example, a list of the names of shops that ads lists break.                                      | 1    |
| `blocklists.dialog.help.subtreeAllow` | A rule for example.com also allows ads.example.com and every other name under it. For example, a fix for a shop allows its image servers too.                                                                                                                                                                     | 1    |
| `blocklists.stateInfo.refusedAllow`   | The list allows nothing now, so other lists can block its names. A check of the server refused the copy that it read, and no older copy of the list serves now. The line under the row says which check. For example, a list from a web address with 3 rules fails "Fewest rules", which asks for 100 by default. | 1    |
| `blocklists.dialog.help.upload`       | A list file of up to 16 MiB, one name or rule on each line. The server keeps it in its config root as blocklists/ and the name, so a backup and History hold it. For example, a list that you keep yourself.                                                                                                      | 5b   |
| `blocklists.dialog.help.pathUpload`   | A file in the config root of the server, such as lists/mine.txt. The config root is the directory that holds the settings files of the server. The file must be there already. "A file from this computer" uploads one.                                                                                           | 5c   |

A text with a count also has a form for one, in the key that ends in `_one`, such as
`blocklists.totalBlockRules_one`: "{{count, number}} block rule".

These keys of other files change. The commit that changes one moves its row from the table of its
old file to the table below. So each key has one table, and each words test holds its own rows:

| Key                                     | Text                                                                                                                                                                                                                                                                             | Old file                     | Task |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- | ---- |
| `blocklists.dialog.help.min_rules`      | The fewest rules of its action that a copy of this list must give: block rules for a list that blocks, and allow rules for a list that allows. Empty takes "Fewest rules" of the Blocking settings, 100 by default. For example, a small list of 40 names needs 40 or less here. | `03-filter/02-blocklists.md` | 1    |
| `blocklists.dialog.help.min_rules_path` | The fewest rules of its action that a copy must hold. Empty means 1 for a file.                                                                                                                                                                                                  | `03-filter/02-blocklists.md` | 1    |
| `blocklists.dialog.about`               | A list that the server reads and blocks from.                                                                                                                                                                                                                                    | `03-filter/02-blocklists.md` | 1    |
| `search.policy.disabled`                | Group {{group}}. Blocking is off                                                                                                                                                                                                                                                 | `07-parity/04-tools.md`      | 9    |

The manual names each control by these words.

## Tasks

Tasks 0, 1, 2, 3, 4a, 4b, 5a, 5b, 5c, 8 and 9 are done. Each other task waits for the server task that
it names, and lands after the commit of that server task is on the server main. Each task that
changes a type of the OpenAPI document starts with a regeneration of its own, as task 0 says.

- [x] 0. Regenerate `lib/api/gen/` and `tests/fixtures/openapi.json` with `pnpm api:types` against
      the server main, as a commit of its own before task 1 (decision 371). Lane C4 made it from
      server main `e5595ac2`, and it landed as `a5ad84d3` before this file. It brought
      `SourceAction`, `BlockingSource.action` and `SourceReport.action`. It changed no code by hand.
      It gave the fixtures of `SourceReport` the action `block`, and put
      `NOT_YET_MEMBERS = ["action"]` in `tests/features/blocklists/sources.test.ts`. A later task
      that needs a newer document starts with the same kind of commit. Zeus gives its order against
      the lanes of features 01 and 02.
- [x] 1. The action of a source, now. About 300 lines.
  - Add `action` to `SOURCE_MEMBERS`, with the choice "What the list does" in the form, its gate
    `offersAction(spec)`, and the rule of `exceptions` for an allow source. Take `action` out of
    `NOT_YET_MEMBERS` of `sources.test.ts`, which task 0 put there.
  - `actionWords`, the label "Allows names", and the totals by action. Change the help of "Fewest
    rules" and the line of the form.
  - Update `manual/blocklists.md`. Take "A source that allows its names" out of its row of
    `server-requests.md`.
  - Tests of `tests/features/blocklists/sources.test.ts`: the member against the fixture. A new
    allow entry has no `exceptions`. An entry of the read turned to allow sends `exceptions: null`.
    A switch back to block keeps the pick of `exceptions`. `actionWords` of each action.
    `offersAction` with and without `action` in `BlockingSource`.
  - Tests of `tests/features/blocklists/view.test.ts`: the totals with and without an allow list,
    and the labels of a row. `stateInfoKey` of "Refused" for a block list and for an allow list. The
    rows of task 1 in `parity-words.test.ts`.
  - As built: `totalsOf` gives `byAction`, null where every list blocks, and `ruleParts(totals)`
    gives the parts of the header. A report with no action, from an older server, blocks. The
    rules of an action that the console does not know count in `rules`, the sum of every list, and
    in neither part of the header, as the rules of a row with no report count in neither. Its row
    shows `blocklists.label.actionOther` with the word. `rowLabels(entry)` reads the action of the
    draft entry, so a list turned to allow shows its label before the save. `actionOf(value)`
    reads an action of the form, and a word that it does not know blocks.
  - As built: the form takes the entry of the read, `readEntry(state, key)` of `edits.ts`, and none
    for a source that the draft added. `sourceInputs` takes `exceptions` from it for an allow entry,
    and `sourceOf` gives back the value of the read for `action` and `exceptions` where the inputs
    equal it. So a list turned to allow, then back to block in a second open, equals the read.
    The question of "Remove" takes the action of the read, else of the report, and the action of
    the draft only for a source that the draft added (`removalAction`).
  - As built: `taskWordsTable` of `tests/helpers.ts` reads the column "Task". The rows of
    `blocklists.dialog.about` and of the two helps of "Fewest rules" left the words table of
    `03-filter/02-blocklists.md`.
- [x] 2. Move to the core what the upload and the import share with the zones page (ADR-048.3). A
      `refactor` commit of about 200 lines.
  - The file field goes from `features/zones/zone-file-field.tsx` to
    `components/forms/file-field.tsx`. The caller gives its label, its help and its errors.
  - `zoneText`, `fileSize` and the bound go from `features/zones/import.ts` to `lib/file-text.ts`.
    The bound becomes an argument.
  - The save through a `Blob` goes from `features/zones/zone-page.tsx` to `lib/download.ts`.
  - The tests move with them, and the zones page does not change.
  - As built: `FileField` takes the label, the help, the bound (`maxBytes`) and the error, a
    `Phrase` or the words of the server. `zoneText` became `fileText(file, maxBytes)`, which also
    runs the order of `importText`: no file, too large, then the read.
    `fileValues(file, lang, maxBytes)` gives the name and the size, rounded up over the bound. So
    the line of a chosen file over the bound now rounds up also where no error shows. Before, it
    rounded up only with the error "too large". `errorKey` of `lib/phrase.ts` keys the move of the
    focus, so a new `Phrase` at each render does not move it again.
    `downloadText(text, fileName)` takes the page and `URL` as an argument with a default, so a
    test runs it. The words
    "Choose a file" and the line of the chosen file move from `zones.file.choose` and
    `zones.file.chosen` to `forms.file.choose` and `forms.file.chosen`, in the table of
    `01-foundation/04-feedback.md`. `fileProblem(error, file, lang)` of `features/zones/import.ts`
    gives the words of a zone file.
- [x] 3. The column "Next read" (11.02 task 13). About 150 lines.
  - `nextReadOf`, `showsNextRead(spec)`, the column, its tip, and its line at 360 px.
  - Update `manual/blocklists.md`. Remove the rest of the row of the next refresh.
  - Tests of `view.test.ts`, inside `withZone("America/New_York", ...)`: a time, an absent time, a
    time in the past, and a row with no report. `showsNextRead` with and without `next_at` in
    `SourceReport`.
  - As built: lane C33 regenerated `lib/api/gen/` and the fixture from server main `81e3e930b`,
    which adds only `next_at` and a new description of `interval_minutes`.
    `nextReadOf(source, nowMs, receivedAtMs)` takes the report or null, and gives the time as a
    string, the phrase `blocklists.nextReadSoon`, or null for a row with no report. A time is
    "Soon" only where it passed while the page was open: after the answer came (`receivedAtMs`, the
    `dataUpdatedAt` of the query of the reports) and at `nowMs` or before. A time that was already
    behind the browser clock when the answer came shows as a time, because the two clocks can
    differ. The table reads `showsNextRead` from `useApi`. `BlocklistTable` takes `receivedAt` and
    gives it to the cells through a context, not through the columns. Each cell sets one timer to
    the time of its read, with the wait of `nextReadWait`, at most 2^31 - 1 ms, and none once the
    time has passed. Columns that change with a read or a clock would make TanStack Table mount
    each cell again and close its open tip. At 360 px, the cell takes a line of its own
    (`max-md:basis-full`), a row with no report has no such line (`max-md:empty:hidden`), and its
    `PhoneLabel` opens the tip of the header. `tests/components/phone-label.test.ts` lists
    `blocklists.nextRead`, and `LANDED` of `parity-words.test.ts` holds task 3.
- [x] 4a. The pure rules of "Add a known list" (11.02 task 15). About 250 lines. No entry point
      shows yet.
  - `readCatalog`, `catalogQuery`, `keys.blockingCatalog`, `features/blocklists/catalog.ts` with
    `BACK_WORDS` (ADR-070.3), `placesOf`, and the words of the picker.
  - Tests of `tests/features/blocklists/catalog.test.ts`: each topic and an unknown one, a row in
    use, a row in the draft, the search and a search that hides the pick, and the entry that a pick
    gives. A search of two words, and an address of the draft with its host in another case.
    `knownView` of each event. "Done" clears the pick, and a back keeps it. The form of a known list
    offers only "A web address".
  - Tests of `tests/lib/api/keys.test.ts`: a save of `blocking.toml` marks the catalog stale. Tests
    of `tests/lib/api/blocklists.test.ts`: the read of the route.
  - As built: lane C35 regenerated `lib/api/gen/` and the fixture from server main `84dc1082b`,
    which adds `CatalogEntry`, `CatalogFormat`, `CatalogTopic` and the route `read_catalog`.
    `readCatalog` of `lib/api/blocklists.ts` reads the route through the generated `readCatalog`,
    which it imports under another name, and `catalogQuery` of `reads.ts` holds it under
    `keys.blockingCatalog`.
  - As built: `offersCatalog(spec)` of `catalog.ts` holds the gate of `hasRoute`. `catalogRows`
    takes `t` as its fourth argument, for the word of the topic in the search, and matches each
    word of `wordsOf` of `lib/places/match.ts`, which it exports now. `addressKey` gives an address
    as the server compares it, and a text that `URL` cannot read stays as it is. `shownPick` gives
    the pick that a search keeps, and `keptPick` clears it on `done`. `knownFacts(list)` gives the
    action, the size and the home page. `knownView` takes the event alone, because no event depends
    on the view.
  - As built: `placesOf(fromCatalog)` of `sources.ts` gives the places of "Where the list is", in
    place of a flag of `sourceInputs`. The Cancel of the form says "Back" with `feedback.back`, so
    the words table has no key `blocklists.known.back`.
- [x] 4b. The picker and the form that a pick fills (11.02 task 15, and task 3a of
      `02-forwarders.md` for `onBack`). About 400 lines.
  - The button "Add a known list", `catalog-drawer.tsx`, and the view of the form that a pick
    fills. It uses `backLoses` of `02-forwarders.md` task 3a, with `BACK_WORDS`.
  - Update `manual/blocklists.md` and the row of Blocklists in `05-page-map.md`. Remove the row of
    the catalog.
  - A test that the form of a known list gives `backLoses` with `BACK_WORDS`, and a test that the
    button and the drawer sit under `writer` and `offersCatalog(api.spec)`.
  - As built: `SourceForm` of `source-dialog.tsx` is the second view, with `start`, `places` and
    `back`. With `back`, its footer gives `onBack`, `backLoses` and `BACK_WORDS`, and its Cancel says
    "Back". Where `places` holds one place, the form shows "Where the list is" and "A web address"
    as text, with no choice. `CatalogDrawer` keeps the view, the search, the pick and the list of
    the form, and reads the catalog with `enabled` while it is open. The `onClose` of the drawer
    always closes it, as the back gesture of Android does.
  - As built: a failed read and an empty answer give no search, and Cancel alone in the footer. A
    row that cannot be picked has its radio off. "Use this list" is off while no row of the search
    can be picked, which also covers the load. The link "Home page" says "(opens in a new tab)" to
    a screen reader.
  - As built: after "Done" on a phone, the focus goes to the drawer, as its open does, so the
    keyboard of the phone does not rise over the rows. On a wide screen it goes to "Find a list"
    (Zeus decided this after the review).
- [x] 5a. Move to the core the parts that the upload, the delete and the import share, before any of
      them (ADR-048.3, decision 383). About 300 lines.
  - `lib/drafts/write.ts`: `writeView`, `writeKey`, `keySettles` and `pendingFor`.
  - `components/forms/write-review.tsx`: `WriteReview`, in the order of `ListsReview`, with its busy
    state, its refusal, its unknown line and its `finalFocus`. No page uses it yet, so the commit
    changes nothing that a user sees.
  - Tests of `tests/lib/drafts/write.test.ts`:
    - `writeView` of each event in each view. These are `review` from a form, and `back` and `close`
      from a review after a form. Also `back` and `close` from the review of a delete with no form,
      and `sent` with a `200`, a refusal and an unknown outcome. Also `close` in each view.
    - `writeKey` and `keySettles` (decision 372): the same key after a `503 still-writing`, a
      network problem, the deadline and a `409 unfinished`. A new key after a `200`, and after a
      refusal that ADR-023.5 counts as `failed`. A new key after a change of the id, the action,
      `accept` or the body.
    - `pendingFor` of a request that a pending key covers, of another id, and of the same id with
      another body, action or `accept`.
  - As built: a view is `{ kind: "review", afterForm }`, so the review knows whether a form came
    before it. `PendingWrite<Request>` holds the key and the request. `writeKey(pending, request)`
    and `pendingFor(pending, request)` compare the whole request. `keySettles` takes the outcome of
    `sendKeyed`. An abort of the page keeps the key too, because the write can have landed.
    `WriteReview` takes `from`: `form` with `open` and `onBack`, in the drawer of the form, or
    `alone` with its own drawer, `open`, `onClose` and `finalFocus`. The drawer of a delete gives
    the line of the change as its description, so a screen reader reads it. A refusal has
    `field`, a `phrase` of the console, more `lines`, the file and the setting that it names, and
    an `action` under it, such as a link. `blocked` gives the line of a wait and turns the button
    off. The review adds no words of its own. "Back" after a form is still a button that calls
    `onBack`, and Escape still closes the drawer, until task 5c gives `onBack` to the footer. Task
    5c waits for task 3a of `02-forwarders.md`, which is now done, and for its server task, 11.02
    task 18 (console-lead, 2026-11-07).
- [x] 5b. The pure rules of the upload (11.02 task 18). About 300 lines.
  - `uploadCheck`, `writeWaits`, `addedUploads`, `uploadReview`, `uploadProblem` and `uploadPhrase`,
    with their words. No entry point shows yet.
  - Tests of `tests/features/blocklists/upload.test.ts`:
    - A name of an uploaded list, of a list at a web address and of a list that is only in the draft
      each give `idTaken`. A name that is too long or has an upper case letter gives `idInvalid`. A
      name that a pending key covers gives no `idTaken`.
    - A large, an empty, a non-UTF-8 and an unreadable file.
    - `writeWaits` with a change in the draft, with "Refresh all" running, with a save running, and
      with none. Each cause gives its own line, and the draft comes first.
    - `uploadReview` of a new upload ("Add ours"), of a new version ("Change ours: file"), of a new
      version that changes the action ("Change ours: file, action"), and of a new version from a
      block list with `exceptions` to allow ("Change ours: file, action, exceptions", with the fact
      "Removed"). Each fact with its label, and the size of the file.
    - The place of each refusal. `list-shared` with a member `source` and without one.
    - A `409 stale-revision`: a name that the new read holds gives `idTaken`, and a new version of a
      list that the new read does not hold gives `deleteGone`.
    - Each toast, the line of the unknown outcome, and `addedUploads` of a newer list with and
      without a new upload.
  - As built: lane C39 wrote the rules before server task 18 landed (decision 486), so no type of
    the route is generated yet. `UploadedAnswer` and `UploadProblem` of `upload.ts` are narrow
    local types that name only what the rules read: `revision` of `ListUploaded`, and `source` and
    `counts` of the problems. Task 5c replaces them. `ListUploaded` and the `counts` of
    `ListUnusable` come generated through `lib/api/blocklists.ts`, after task 18 and
    `pnpm api:types`. `source` of `409 list-shared` is in no task of the server (its row in
    `server-requests.md`), and `Problem` is written by hand, so `source` goes into `Problem` and
    `readProblem` of `lib/api/problem.ts`, and stays there until the server sends it. Until then
    the page shows `blocklists.upload.sharedPlain` or `blocklists.upload.sharedPathPlain`.
  - As built: `uploadCheck(form, held, pending)` takes the inputs (`kind` `add` or `version`, the
    id, the action and the outcome of `fileText`), the entries of the read and of the draft, and
    the pending key. It gives `ready` with the request, `errors` under "Name" and "File", or `gone`
    for a new version of a list that the read no longer holds as an uploaded list. No file gives
    `blocklists.dialog.fileNeeded`, as the zone import says "Choose a zone file.".
    `writeWaits(draft, running, saving, from)`
    gives a `Phrase`, the `blocked` of `WriteReview`, and `from` `row` gives
    `blocklists.changesFirst`. `uploadReview(request, file, before, lang, t)` takes `t` for the
    member "file" and the words of `blocklists.review.actionChange`.
    `uploadProblem(problem, id, kind)` gives the field, the phrase and the lines of the counts, as
    those of "Details" of a row. The `kind` of the form puts a refusal of the fixed name of a new
    version under the review.
    `staleLine(check)` gives the line of a stale read where the check of the new read is `ready`.
    `UNKNOWN_LINE` is the line of the unknown outcome.
  - As built: `isUploaded` and `uploadPlace` are in `sources.ts`. `addedUploads` takes the entries
    of the newer read, of the read before it (the base of the draft) and of the draft. A draft
    entry of the same id that reads another place does not keep the upload, so its id counts too.
    The row of
    `blocklists.dialog.help.path` moved to task 5c, because its new text names "A file from this
    computer", which shows only from task 5c on.
- [x] 5c. Upload a list from this computer (11.02 task 18). About 400 lines.
  - The third place of the form, which shows from this task on, its review through `WriteReview`,
    `uploadList`, and the pending key on the page.
  - Update `manual/blocklists.md`. Remove the row of the upload.
  - Tests of `tests/lib/api/blocklists.test.ts`: the path with the id encoded, the query `action`,
    the text body with its type, `If-Match` and the key. A `200`, a replay, and each refusal.
  - Tests of `upload.test.ts`: an unknown outcome, then a read that holds the id, then the same
    request gives the kept key and no `idTaken`. The pending key stays after a close of the drawer.
  - Replace `UploadedAnswer` and `UploadProblem` of task 5b. `readProblem` keeps `source` and
    `counts`. A test of `blocklists.test.ts`: a body of `409 list-shared` with `source` reaches
    `uploadProblem`, which gives `blocklists.upload.shared` with that name.
  - As built: lane C42 regenerated `lib/api/gen/` and the fixture from server main `9d5eb90fb`.
    Task 18 (`8e7638515`) adds the route `upload`, `ListUploaded`, `ListUnusable`, `ListCounts`,
    `UnusableGate`, `UploadAction` and `uploaded` of `SourceReport`. Task 19 (`9d5eb90fb`) adds
    the query `accept` and `ListShrinks`, which task 6 uses. The fixtures of `SourceReport` in the tests
    gained `uploaded: false`. `uploadList(request, guard)` gives `Result<ListUploaded>`, and task 6
    adds the `202`. `Problem` gains `source` and `counts`, and `readProblem` keeps a string
    `source` and an object `counts`. `offersUpload(spec)` of `upload.ts` holds the gate of
    `hasRoute`, and `placesOf(fromCatalog, upload)` gives the third place `upload` of the type
    `Place`. `uploadChange` of `reads.ts` sends through `sendKeyed`, with no signal of the page, so
    an upload that the server got runs to its end. `useUpload(etag)` of `use-upload.ts` keeps the
    pending key on the page, and `nextPending` of `upload.ts` gives the key after each outcome.
    `UploadForm` of `upload-form.tsx` holds the fields, the review and the answers. While the
    review shows, it runs `uploadCheck` again on each read, so a name that another change took is
    the `blocked` line `blocklists.dialog.idTaken`, and "Back" moves it under "Name". The title of
    the drawer is `settings.reviewTitle` in the review. `WriteReview` after a form now gives
    `onBack` to `FormDrawerFooter`, so Escape, a click outside, the close button and a swipe go
    back to the form too. `Row` of the form moved to `form-row.tsx`. A refusal of the file keeps
    its counts in the review only: under "File", after "Back", the field shows one line.
  - As built after the review (UP-A-001 to 011): the pending upload is `PendingUpload` of
    `upload.ts`, with the tag of its first try. `nextSend(pending, request, readTag)` gives the
    key and the tag of a send, so the resend after an unknown outcome sends the first tag and
    never writes over a list that another session uploaded. `uploadOutcome` takes each `500` of
    the route as an unknown outcome (decision 510, ADR-072). `writeWaits` takes `read`, and with
    no tag of a read, such as after a save, the line is `blocklists.waitsRead`. The line of the
    wait is the first line of the form. Where the form offers an upload, the help of a path is
    `blocklists.dialog.help.pathUpload`, so `blocklists.dialog.help.path` keeps its text. After
    "Back", the field that the refusal names takes the focus, else "Review and save". A move of
    "Where the list is" keeps the focus on its select. After a `200`, the review stops its check
    of the name while the drawer closes.
- [x] 6. A list shrinks (11.02 task 19). About 150 lines.
  - The query `accept`, "Upload it anyway", the `202`, and their words.
  - Update `manual/blocklists.md`. Remove the row of the accept.
  - Tests of `upload.test.ts` and `blocklists.test.ts`: a `409 list-shrinks` gives the button. The
    resend carries `accept` and a new key. `accepted` and a `202` give their toasts. Tasks 7a and 7b
    land as one stack, so `main` never holds an uploaded row with neither "Remove" nor "Delete"
    (decision 383).
  - As built: lane C43 regenerated `lib/api/gen/` and the fixture from a scratch server of main
    `78c32137f`. Server `1bf38cd45` came after the design: the upload with `accept` runs the pass
    that takes the list. So its `202` is a `ListUploaded` with `pass_running: true`, not a problem
    document, and a `200` has `accepted`. `uploadList` sends the query `accept` where the request
    has one. `Problem` and `readProblem` keep a string `checksum`. `UploadRequest` and `UploadForm`
    take an optional `accept`, so `pendingFor` and `writeKey` tell the request with it from the
    request without it. `uploadProblem` gives a `409 list-shrinks` its line and `accept`, the
    checksum. `uploadPhrase` gives `running` as an `info` toast, then `accepted` or `notAccepted`
    (decision 524), else `saved`. In `UploadForm`, the refusal gets "Upload it anyway" as its
    `action`. Its click keeps the checksum for the review, so a resend after an unknown outcome
    carries it with the same key. `useUpload` shows the `info` toast with no "Show in History".
  - As built after the review (UA6-A-001 to 005): `acceptOf(pending, request)` gives a new review
    of the file of a pending accept its checksum, so "Back" and "Review and save" keep the key of an
    unknown outcome. `acceptAfter(accept, problem)` drops the accept after a `422 accept-mismatch`.
    A replayed refusal, `409 already-refused`, has no checksum and no button, and the next send
    takes a new key. The line and the toasts name the rules that the file keeps and "the new list",
    because the server counts the rules of the list before that the file still keeps (decision
    525).

- [x] 7a. The row of an uploaded list (11.02 tasks 18 and 20). About 250 lines.
  - `rowMenu`, the label "Uploaded", "Download the file", and "Upload a new version", which opens
    the form and the review of task 5c. Such a row has no "Remove", and its form keeps "Where the
    list is" and the path read-only.
  - Update `manual/blocklists.md` and the page map.
  - Task 5b added `isUploaded` and its tests, because `addedUploads` and the check of a new version
    use it. `sourceInputs` of an uploaded entry gives `fixedOrigin`, and `sourceOf` keeps its `path`
    whatever the inputs hold.
  - Tests of `view.test.ts`: `rowMenu` of an uploaded row, a row with another path and a row at a
    web address, for a viewer and an operator. An uploaded row with no report has no "Remove". A
    document without each route gives no item of it.
  - Tests of `blocklists.test.ts`: `readListFile` keeps the bytes of a file that is not UTF-8, and a
    failed download gives its toast.
  - As built: the SDK has `readListFile` and `deleteListFile` since the types that lane C48
    generated from a scratch server of main `e73276cd4` (`1284137cd`). Lane C47 generated the same
    files. `rowMenu(read, place, role, spec)` takes the entry of the read in place of the report, because
    the rule needs no report, and a row that the draft added has no file on the server yet. So such
    a row keeps "Remove" and gets no item of the list file, also at the place of an upload. It gives
    the items as `RowItem` words, and `SourceMenu` draws them. A viewer gets the menu of
    "Download the file" alone, so the page gives a row its actions for each role. `sourceInputs`
    gives `fixedOrigin` where the entry of the read (`base`) is uploaded, for the same reason.
    `readListFile(id)` gives a `Blob`, which `downloadBlob` of `lib/download.ts` saves.
    `downloadProblem(problem, id)` of `view.ts` gives the toast and whether the page reads again.
    "Upload a new version" is the form of the upload with the kind `version`: `SourceDialog` takes
    `version`, the title is `blocklists.uploadNew`, the place is the one place `upload`, and "Name"
    is text. `gone` of `uploadCheck` shows under "Name" in the form, and blocks the review. The
    review names the change against the entry of the newest read.
- [x] 7b. The delete of an uploaded list and its review (11.02 task 20). About 250 lines.
  - `deleteReview`, the review of the delete through `WriteReview`, `deleteList`, its answers, and
    the focus on "Add a list" after a `200`.
  - Update `manual/blocklists.md`. Remove the row of the read and the delete.
  - Tests of `view.test.ts`: `deleteReview` of a block list and of an allow list, with no group, one
    group and two groups. Its line is `blocklists.review.deleteLine`. Each fact with its label.
  - Tests of `blocklists.test.ts`: `deleteList` sends the tag and a key. Each answer of the delete:
    a `200`, a `404`, a `409`, a `422`, and the unknown outcome with the same key.
  - As built: `deleteAnswer(outcome, id)` of `view.ts` gives the place of each answer: `deleted`,
    `gone` for a `404`, `notice` for a stale read and an unknown outcome, `refused` and `aborted`.
    The delete takes the rules of ADR-072: `uploadOutcome` makes each `500` unknown, and
    `nextSend` and `PendingSend` of `upload.ts` are generic now, so the resend keeps the key and
    the tag of its first try. `deleteChange` of `reads.ts` and `useDelete` of `use-delete.ts` send
    it, and `DeleteReview` of `edit-parts.tsx` draws it through `WriteReview`. A `200` gives the
    `saved` toast with "Show in History", as the upload does. A `404` gives the `info` toast,
    reads both answers again and closes the review. Both put the focus on "Add a list". A row that
    goes while the review shows closes it. `actionWords` gained `askDeleteDetail`.
- [x] 8. The top bar and the status icon (11.02 task 7). About 300 lines.
  - The kind `setting-off` of `Switch`, the popover of the top bar, `changedPhrase(change, answer)`,
    and the problem of the status icon. Update `manual/the-console.md` and `manual/overview.md`, because
    the server already reads the key (decision 411).
  - Remove the row of `enabled` and `in_force`.
  - Tests of `tests/lib/blocking/switch.test.ts`: `switchOf` with `enabled` false, absent and true,
    each with the switch on and off. `switchAt` of a timed off that ends under the setting.
    `changedPhrase` of an `on`, an `off` and an `off-until-on` change, each with an answer of
    `enabled: false` and of `enabled: true`. Each gives its phrase and its toast kind.
  - Tests of `tests/features/overview/health.test.ts`: the problem and its link. The words test of
    the switch.
- [x] 9. The setting Blocking (11.02 task 8, and task 0 of `01-new-settings.md`). About 200 lines.
  - `settingOffShown`, the line of the Blocklists page, and the new text of
    `search.policy.disabled`.
  - Update `manual/blocklists.md` and `manual/search-lists.md`. Task 8 wrote the top bar in
    `manual/the-console.md` and the status icon in `manual/overview.md` (decision 411). Task 0 of
    `01-new-settings.md` wrote the section of the setting in `manual/settings.md` and removed the
    row of the switch of `blocking.toml`.
  - Tests: `settingOffShown` of `enabled: false`, `true` and absent. The words tests of Search lists
    and of this file.
- [x] 10a. The pure rules of the import of the Rules page (11.02 task 26). About 250 lines.
  - `importWaits`, `importReview`, `linesToRead(text, into)`, `importPhrase` and `importProblem`,
    with their words. No entry point shows yet.
  - Tests of `tests/features/rules/import.test.ts`:
    - The help of each choice, and the bound of 4 MiB. `importWaits` with each cause.
    - `importReview` of each list, with its line, its file and its two counts.
    - `linesToRead` of a file with CRLF ends and a blank CRLF line, an indented `# note`, a last
      line with no newline, a `!` line and a `[Adblock Plus 2.0]` line. The last two count for
      patterns and not for names.
    - The place of a refusal with and without `line`. The toasts with and without `address`, and the
      toast of a replay with no counts. `added: 0` gives `rules.import.unchanged`.
  - As built: lane C67 generated `lib/api/gen/` and the fixture from a scratch server of main
    `61dee82fe`, whose server code is that of `52585ea83`. So the SDK has `importEntries` and
    `exportEntries`.
    `lib/api/rules.ts` names `ImportInto` and `ListImported` for the feature. `importProblem` also
    puts a `422 invalid-configuration` and a `413` under "File", as the upload does for a refusal of
    its file. The file field uses the words of the upload, with `rules.import.fileTooLarge` for the
    bound. The help of patterns has no code marks, because the screen shows no Markdown.
- [x] 10b. The import and the export of the Rules page (11.02 task 26). About 400 lines.
  - "Import from a file" and "Export", which show from this task on. The form, its review through
    `WriteReview`, `importEntries`, `exportEntries`, the menu of the export, and the toasts.
  - Update `manual/rules.md` and the row of Rules in the page map. Remove the two rows of C10.
  - Tests of `tests/lib/api/rules.test.ts`: the queries `into` and `list`, the text body, the key,
    and each answer. A failed export.
  - As built, in two commits (decision 623). The first moves `nextSend`, `nextPending` and
    `PendingSend` from `features/blocklists/upload.ts` to `lib/drafts/write.ts`, and `uploadOutcome`
    there as `writeOutcome`, because a feature cannot import another (ADR-048). The second adds the
    import and the export. `importChange` of `features/rules/import.ts` sends through
    `sendKeyed` with the key rule of the upload, and `use-import.ts` keeps the pending key on the
    page. The drawer sends the decoded text of the file, so a byte order mark never goes to the
    server. `offersImport`, `offersExport` and `EXPORTS` hold the routes and the two files of the
    menu. The help of the chosen list is the help of "File". The tests of the page and of the
    drawer read their source, because the tests run no browser.

## Testing

- `tests/features/blocklists/page.test.tsx` and `tests/features/rules/page.test.tsx` render the two
  pages under Vitest (ADR-088), with the OpenAPI document of the fixture, while it loads and after
  its read failed. In each, the blocklists page shows "Add a known list", the column "Next read", the
  items of an uploaded list file, and "What the list does" and "A file from this computer" in "Add
  a list". The rules page shows "Import from a file", and "Export" with an item for each list of
  names (ADR-089).
- `tests/features/blocklists/parity-words.test.ts`: holds `common.json` to the tables of "Words on
  the screen" of this file. Each row names the task that adds its key, in the column "Task". The
  test holds a list `LANDED` of the tasks that landed, and each task adds its number to it. For each
  row of a landed task, the test checks what the other words tests check:
  - The key has the text of the table.
  - No key is both a text and the parent of other keys.
  - A text with a count has a form for one.
- `wordsTable` of `tests/helpers.ts` reads the first two columns, so the column "Task" needs a
  helper that reads the fourth or the third cell. Task 1 adds it.
- Each test of a time runs inside `withZone("America/New_York", ...)`.
- By hand, against a scratch server built from the server branch of each task:
  - Add a list from a web address with "Allow these names", and see that Search lists says that it
    allows a name that another list blocks.
  - Pick a known list, change its name, and click "Done". See the picker again with "In your
    changes". Save, and see "In use as" in the picker. Go back from the form with and without an
    edit.
  - Upload a file, a file of 16 MiB and one byte, a file that is not UTF-8, an empty file, and a
    file half as long as the one that serves. Upload during a save of the DNS page (409).
  - Type the name of a list that exists in "Add a list", and see "Another list has this name." with
    no request. Upload from a second tab while the first tab holds a change, and see the line of the
    conflict in the first tab.
  - Download the file of an uploaded list and of a list that a person wrote by hand, then delete the
    uploaded list with a group that names it, and without.
  - Turn the setting off, and see the line of the Blocklists page, the top bar, the status icon, and
    a turn on of the switch that leaves blocking off, with its toast. Restart the server, and see it
    stay off.
  - Import a file of names, a file with a bad line, a file of patterns with `;reply=IP`, and the
    same file twice. Export each list, and import the export again.
- Check the review of each write by hand: an upload, a new version that changes the action, a delete
  with a group that names the list, and an import of names and of patterns. In each, read the line
  and the facts. Press Escape and see the form with its inputs. Click the button and see "Saving"
  with "Back" off. Make the server refuse, and see its words under the review. Stop the server
  during a send, and see the line of the unknown outcome. Then click again, and see that History
  holds one revision.
- Look at each page as a viewer and as an operator, with the keyboard, in both themes and at 360 px.
  Check the picker, the upload form and the popover of the top bar at 360 px. Run the download and
  the export under `pnpm serve:csp`, and see no policy violation.

## Decisions

The maintainer settled these on 2026-11-07. Each took the option that this design recommended,
except decision 381, which took option B.

1. The field "Blocking" goes on the Blocking settings page, in a first section of the tab Answers.
   The Blocklists page shows a line with a link while the setting is off (decision 365). A switch in
   the draft of the Blocklists page was rejected, because it waits for "Review and save" beside
   "Refresh", which acts at once. ADR-069.7 records it.
2. An upload, an import and a delete wait while the draft of the page holds a change, with a line
   that names the cause (decision 366). A run and a merge after it was rejected, because "Keep your
   list" can then drop the uploaded source and leave its file. ADR-069.4 records it.
3. An uploaded list leaves through "Delete", which removes the list and its file after a review that
   names the list. Its row has no "Remove" (decision 367). ADR-069.6 records it.
4. The three writes of their own routes and the picker of a catalog each get an ADR: ADR-069 and
   ADR-070 (decision 370).
5. The regeneration of the API types is a commit of its own, before task 1 (decision 371).
6. For the three writes, every answer settles the key except a `503 still-writing`, a network
   problem, the deadline and a `409 unfinished`. The pending identity of the key covers the id,
   `action` and `accept` with the body (decision 372). ADR-069.3 records it.
7. A review in the drawer comes before each of the three writes, so every save of the console has
   one look (decision 381). It names the list and its action. For an upload it names the file and
   its size, and for an import the counts that the page can tell. It has no dry run of the server.
   The writes still use their own routes, so ADR-069 is an exception to ADR-008, and it meets
   ADR-016. The options rejected were the writes with no review (option A), and the three routes
   left out of the console (option C). ADR-069.2 records it.
8. Zeus decided the findings of the last check of this design as decision 383. The parts that the
   upload, the delete and the import share move to the core first (task 5a). Each entry point shows
   only in the task that sends, and tasks 7a and 7b land as one stack. The review follows the order
   of `ListsReview` and shows no line about a check (ADR-036.6). The delete review has its own line,
   and ADR-069 extends ADR-049 for it.
