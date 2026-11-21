# The Zones Pages

> The Zones row of the page map follows ADR-012. The rest of this design is a draft for the review
> of the maintainer.

## What

The Zones page lists the local zones of the server, with their kind, their state, their serial and
the count of their records. An `operator` or an `admin` adds a primary zone, removes a zone, turns
a zone off and on, and freezes and thaws it. The page of one zone shows its records, page by page,
and downloads them as a zone file. A `viewer` reads both pages.

## Why

A local zone is a name that this server answers for itself, such as `home.arpa` for the machines
of a house. Without these pages, the user makes a zone with `curl` or edits its files on the
server, and cannot see which records the server serves.

## Routes

Each route is on `main` of the server, from `09-authoritative-zones/07-zone-types.md`.

| Route                          | Role                  | What the page does with the answer           |
| ------------------------------ | --------------------- | -------------------------------------------- |
| `GET /api/zones`               | Any role              | Shows the rows. The list has no `ETag`       |
| `POST /api/zones`              | `operator` or `admin` | Adds a primary zone, then reads the list     |
| `DELETE /api/zones/{id}`       | `operator` or `admin` | Removes the zone, then reads the list        |
| `GET /api/zones/{id}`          | Any role              | Shows the zone, and keeps the `ETag`         |
| `PATCH /api/zones/{id}`        | `operator` or `admin` | Turns the zone off or on, sets `ns_ttl`      |
| `GET /api/zones/{id}/records`  | Any role              | Shows the records, one page after another    |
| `POST /api/zones/{id}/records` | `operator` or `admin` | Saves the draft of records, then reads again |
| `GET /api/zones/{id}/export`   | Any role              | Saves the zone file to the computer          |
| `POST /api/zones/{id}/freeze`  | `operator` or `admin` | Freezes the zone, then reads it again        |
| `POST /api/zones/{id}/thaw`    | `operator` or `admin` | Thaws the zone, then reads it again          |

- `lib/api/zones.ts` holds `readZones`, `readZone`, `addZone`, `removeZone`, `changeZone`,
  `readRecords`, `changeRecords`, `exportZone`, `freezeZone` and `thawZone`. The id goes in the
  path with `encodeURIComponent`.
- `changeRecords` sends a `RecordChange`: the lists `add`, `remove`, `turn_off`, `turn_on` and
  `set_ttl`. It sends the key and the ETag of the first page of the records in `If-Match`, the
  version of the records. The answer is `RecordsChanged`: `result` is `applied` or `unchanged`,
  with the new `serial` and one outcome for each line. A refusal names its `rule`, and the `list`,
  `index` and `excerpt` of the line that caused it. `Problem` keeps those fields.
- The list carries no `ETag`, because the states of its rows move with no new revision. The read
  of one zone carries the tag of its revision, as `"<revision>.<record>"`. A change sends that tag
  back in `If-Match` as it came (ADR-029).
- `changeZone` and `removeZone` take the `Guard` of `04-server/01-forms.md`, with `ifMatch`. A
  removal always sends the tag of a read of the zone. So a stale list never removes a zone that
  changed or came again under the same id. `addZone` takes a `KeyGuard`, with no `ifMatch`, and
  sends no `If-Match`, because the list has no tag. `POST /api/zones` takes `If-Match` as
  optional. The three answer `Applied`.
- `freezeZone` and `thawZone` send an `Idempotency-Key` and no `If-Match`, because the two routes
  refuse `If-Match` with 400. They take `{ idempotencyKey, signal? }`. A freeze answers `Frozen`,
  `{ zone, serial, since }`. A thaw answers `Thawed`, `{ zone, revision, command }`.
- When the user asks for it, a thaw sends `{ "serial_bump": true }`. Otherwise it sends no body.
- A `ZoneRow` has `id`, `name`, `kind`, `enabled` and `state`. It can also have `serial`,
  `records`, `records_off`, `serving`, `reason` and `frozen_since`. `GET /api/zones/{id}` adds
  `stub` for a stub zone and `anames` for a zone with ANAME records.
- `kind` is `primary` or `stub`. `state` is `dynamic`, `static` or `frozen`. `serving` is `off`,
  `stopped`, `at_files` or `unsettled`, and it is absent for a zone that serves as usual.
- `POST /api/zones` takes `{ id, name, name_server?, addresses?, serial? }`. It makes a
  primary zone with the defaults of the `[zones]` table of `server.toml`. `serial` is a
  `SerialScheme`: `increment`, `unixtime` or `date`. The zone writes it into its `zone.toml`, and
  its first serial is the first step of that scheme. A stub with `serial` is a 422
  `invalid-zone`.
- `GET /api/zones/{id}/records` gives at most 1000 lines a page. A page after the first sends
  `from` and `version` of the page before. A 409 says that the records moved. A line is the text
  of a master file, such as `www.home.arpa. 300 IN A 192.168.1.10`, and `off` marks a line that
  `;off` turns off.
- `exportZone` asks for `text/dns` and gives the text. It asks the SDK to read the body as text,
  whatever the `Content-Type` of the answer says.

These functions have no route yet. Each stays out of the pages until its route lands (ADR-007).
`docs/99-reference/server-requests.md` names each one:

- A read of the settings of `zone.toml`: `default_ttl`, `serial`, `query_from` and the rules of
  `[[update.allow]]`. `PATCH` writes them, but no route reads them. A form with values that it
  cannot read shows the user wrong values. So the page offers `enabled` alone, which `ZoneRow`
  carries.
- A filter of the records by name and by type. ADR-015.2 forbids a filter of the loaded rows in
  the browser. Such a filter gives an answer that looks complete, and it is not.

A new stub zone, a new zone from a zone file, the replace of the records of a zone from a zone file
and the import of the records of a zone file into a zone have their routes now.
`02-zone-files-and-stubs.md` designs them. The replace of the records of a name and
type has its route too, and so do the comment and the expiry time of a record.
`05-replace-and-notes.md` designs them, with the field that sets an expiry time.

## Design

```
+----------------------------------------------------------------------------+
| Zones                                              [Read again] [Add zone] |
| The names this server answers for itself.                                  |
+----------------------------------------------------------------------------+
| Name             Kind      State                 Records   Serial          |
| home.arpa        Primary   Takes updates         14        2026102103  ... |
| lab.test         Primary   Frozen for 2 days     3         7           ... |
|                  A forgotten freeze refuses every update of the zone.      |
| corp.example     Stub      Stub                  -         -               |
| old.lan          Primary   Off                   9, 1 off  12          ... |
+----------------------------------------------------------------------------+
```

### The list

- `zoneRows(zones, now, lang)` in `features/zones/view.ts` gives the rows, sorted by name whatever its
  case. The server sorts by id, and the user looks for a name. `lang` is the language of i18next,
  for the time of a freeze. Each text is a `Phrase`.
- The name is a link to the page of the zone, in the mono font, without its final dot. The menu
  of the row is a cell of its own, beside the link and not inside it.
- Kind: "Primary" or "Stub". Another kind shows the word of the server, through
  `zones.kindWord.other`.
- Records: `records`, and "9, 1 off" where `records_off` is more than 0. A dash where the server
  gives no count. A zone that is stopped for its journal has no count until a restart.
- Serial: the number, with tabular figures, or a dash for a stub.
- On a phone, each row stacks in two lines: the name and the state, then the kind, the records
  and the serial.
- An empty list says "No zones yet. A zone holds the names of your network, such as
  home.arpa." An `operator` or an `admin` gets "Add zone" there too.

`zoneState(row, now, lang)` gives the State column, by the first rule that holds:

1. `kind` is `stub`: "Stub", in gray. A stub holds no records here, and its `state` of `static`
   does not mean that it serves files. Its page shows the state of its servers.
2. `serving` is set: "Off" for `off`, in gray. "Stopped" for `stopped`, and "Journal failed" for
   `at_files`, in `crimson`. "Unsettled" for `unsettled`, in `ochre`. The `reason` of the server
   goes under the row. A zone that is frozen too adds ", frozen for 2 days" to the word. Each
   state has a key of its own for that, such as `zones.alsoFrozen.off`.
3. `state` is `frozen`: "Frozen for 2 days", from `frozen_since`, in `ochre`.
4. `state` is `dynamic`: "Takes updates", in `pine`. `static`: "Serves its files", in `pine`.
5. Another value shows the word of the server, through `zones.stateWord.other`, in `ochre`.

A freeze of more than 24 hours adds a line under the row, in rule 2 or 3. The line says "A
forgotten freeze refuses every update of the zone." `GET /api/health` gives the same note.

### The outcome of a change

Each change goes through `sendKeyed` of `lib/drafts/save.ts`, with the resend rule and the key
of ADR-023. `sendKeyed` takes any answer, and its `saved` outcome carries it. It sends `If-Match`
only where it gets an `etag`, so the freeze and the thaw send none. `sendGuarded` of the forms and
the rollback wraps it, and keeps its behavior and its tests.

`settled` gives `failed` for a 409 or a 404 that it does not know. `zoneOutcome(action, outcome,
name)`
in `features/zones/outcome.ts` then gives what the page shows. `name` is the name of the zone, for the
toasts:

| Action                     | Answer                                 | What the page shows                                                                               |
| -------------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Add                        | 409 `zone-exists`                      | The words of the server under Id                                                                  |
| Add                        | 422 `invalid-zone` or `new-zone`       | The words of the server above the fields                                                          |
| Remove, Turn               | 409 `stale-revision`                   | The question closes, and the list or the zone reads again                                         |
| Remove, Turn               | 409 `zone-frozen`                      | The `failed` toast "Thaw the zone first."                                                         |
| Remove, Turn, Freeze, Thaw | 404                                    | The list or the zone reads again, with the toast "{{name}} is gone. Another change removed it."   |
| Remove, Turn               | 422                                    | The `failed` toast with the words of the server                                                   |
| Freeze, Thaw               | 409 `zone-frozen` or `zone-not-frozen` | The zone reads again, with the info toast "Another change froze {{name}} first", or "thawed"      |
| Freeze                     | 422                                    | The `failed` toast with the words of the server. The zone stays as it was                         |
| Thaw                       | 422                                    | The words of the server in the dialog. The zone stays frozen                                      |
| Add, Thaw                  | `unknown`                              | The line of a form in its drawer or dialog: the same action sends the same key                    |
| Remove, Turn, Freeze       | `unknown`                              | The `failed` toast with the words of the server. The next try of the same zone sends the same key |
| Add                        | `failed`                               | The words of the server above the fields, and the drawer stays open                               |
| Every other action         | `failed`                               | The `failed` toast with the words of the server                                                   |

The console always sends a key. So a resend after a lost answer gets the 200 of the first try, not
a 409. An add sends no `If-Match`, so it never gets a 409 `stale-revision`. A 409 `zone-frozen` of
a freeze means that another change froze the zone first.

`fieldOfZoneProblem(problem)` gives the field of the Add form: Id for `zone-exists`. Every other
problem shows above the fields.

The key of each action follows `keyFor` and `pendingAfter` of `lib/drafts/key.ts`. The page keeps
one `pending` for each zone and action, such as the freeze of `home-arpa`. After `unknown`, the
same action of the same zone sends the same key, and the server answers with the first outcome.

### Add a zone

The code is in `features/zones/add.ts`: `withName` and `withId` keep Id in step with Name, `addBody`
builds the body, and `sentFor`, `startPending` and `keepPending` keep the key. `startPending` sets
the pending change before the send, so a second click during the first try sends the same key. The
form shows no toast of its own: a failure of the server, `zone-exists` excepted, shows above the
fields, and a refusal moves the focus to Id or to those lines.

"Add zone" opens the form drawer of ADR-049 with one column, beside the list. With a change, the
first Cancel arms (`addEdited`), and while the add is in flight nothing closes the drawer. Only
the back gesture of a phone closes it then: the add still runs to its outcome, and a saved zone
still shows its toast. The form has one column:

- Name: the apex, such as `home.arpa`. The form sends what the user typed, and the server checks
  it.
- Id: `idFromName(name)` fills it as the user types the name. It is lower case. Dots become
  hyphens, other characters go, a hyphen at either end goes, and it stops at 40. `home.arpa.`
  gives `home-arpa`. The user can change it. Help text: "The name of its folder on the server. If
  the name changes, the id stays the same."
- Name server: help text "Leave it empty to use the name server of the DNS settings."
- Addresses of the name server: up to 16 lines, one address on each.
  `needsAddresses(name, nameServer)` shows the field for an empty Name server, and for a name
  server inside the zone. The console cannot read the default name server, and it can be inside
  the zone. Help text: "If the name server is inside the zone, the server needs its addresses.
  When the name server is outside the zone, leave it empty."
- Serial number scheme: a primary alone, under the fields of its records, for a zone of the
  defaults and for a zone from a file. `SchemeChoice` of `features/zones/scheme-choice.tsx` is a
  radio group of four choices, each with one line under it. "The scheme of the DNS settings" is
  the first choice, and the panel then sends no `serial`, so the zone follows `zones.serial` of
  `server.toml`, also after a change of it. `increment`, `unixtime` and `date` are the words of
  `zone.toml`, in the mono type. `addBody` sends the scheme in the body of a primary, and never in
  the body of a stub, which the server refuses. `importBody` keeps it, and `importQuery` gives the
  query `{ name, serial? }` of the import. So a change of the scheme gives a new key. The choice
  counts as a change for `addEdited`. The server gives a refusal of `serial` no `setting` (see
  `server-requests.md`), so a 422 `invalid-zone` and a 400 show above the fields, as every other
  refusal of an add does. The maintainer asked for the choice on 2026-11-06, in the panel of
  today and not in a dialog.
- The final dot of each name goes first. Then inside the zone means the name of the zone, or a
  name that ends with a dot and the name of the zone. So `ns.home.arpa` is inside `home.arpa`, and
  `myhome.arpa` is not.
- The action "Add zone" sends `addZone` with the key and no `If-Match`, because the list has no
  tag. `saved`: the toast "Zone home.arpa added" links to the revision in History, and the list
  reads again.

### Remove a zone

The code is in `features/zones/remove.ts` (`afterZoneRead`), `features/zones/use-remove-zone.ts` and, for who sees
the menu, `rowMenu` of `features/zones/view.ts`, which builds on `canChangeZone`. A frozen primary row
shows "Thaw the zone first." as a disabled menu item.

- "Remove zone" is in the menu of a primary row, and in the menu of the page of the zone. A stub
  has no "Remove zone", because the route refuses it.
- It asks with `Ask`: "Remove the zone home.arpa?" The description says "The server stops
  answering for home.arpa. The server deletes the files of the zone and keeps its journal." The
  action is "Remove zone".
- A frozen zone has no "Remove zone". Its menu shows the line "Thaw the zone first." in its place.
- "Remove zone" in the list first reads the zone with `GET /api/zones/{id}`, because the list has
  no tag. `askRemoval` of `features/zones/reads.ts` reads it through `zoneQuery(id)` at each ask.
  The question then opens with that zone. A 404 of that read gives the toast "home.arpa is gone.
  Another change removed it.", and the list reads again. A read that the page or the cache
  cancels shows nothing.
- The removal sends `removeZone` with the key and the tag of the read of the zone in `If-Match`.
  From the list, that is the read before the question. From the page of the zone, it is the read
  that the page shows. The toast says "Zone home.arpa removed" and links to the revision.
- A 409 `stale-revision` says that the zone changed after its read. The question closes, and the
  list or the zone reads again. The user looks at the zone again, then asks to remove it again.

### The page of one zone

The page is `/zones/home-arpa/`. It takes the id from the path, because the id of a zone holds no
`.` (ADR-047). An old address, `/zones/zone/?id=home-arpa`, opens `/zones/home-arpa/` in its place
(`06-single-page-app.md`).

```
+----------------------------------------------------------------------------+
| home.arpa                               [Download zone file] [Read again] [...] |
| Primary. Takes updates. Serial 2026102103. 14 records, 1 off.              |
+----------------------------------------------------------------------------+
| Name        Type    TTL     Data                                           |
| @           SOA     3600    Primary name server  ns.home.arpa              |
|                     (1h)    Responsible person   hostmaster@home.arpa      |
|                             Serial               2026102103                |
|                             Refresh              900 (15m)                 |
|                             ...                                            |
| @           NS      3600    Name server          ns.home.arpa              |
| ns          A       3600    192.168.1.2                                    |
| printer     A       300     192.168.1.40                         Off       |
| ...                                                                        |
| 1–10 of 230          Rows per page [10 v]          [< Previous] [Next >]  |
| Changes on pages [3] [5]                                                   |
|                                          [Load the next 1000 records]      |
+----------------------------------------------------------------------------+
```

- The header line: the kind, the state of the list, the serial, and the count of records. A stub
  has its own header, such as "Stub, learned from its primaries.", with no state and no serial.
- `splitRecord(line, apex)` in `lib/record-line.ts` gives `{ owner, ttl, type, data }`. The first
  four fields are the owner, the TTL, the class and the type. The data is the rest of the line
  after the type, as the server wrote it, with its quotes and its spaces. A line with fewer than
  five fields shows whole in the Data column.
- The owner is relative to the apex: `@` for the apex, `ns` for `ns.home.arpa.`. A name outside
  the zone stays absolute. The class `IN` is left out. A line of another class keeps it in the
  Type column, such as `CH TXT`.
- The Data column shows labeled fields where the type has them, from `dataView(type, data, apex)` in
  `features/zones/data-fields.ts`. An SOA has "Primary name server", "Responsible person", "Serial",
  "Refresh", "Retry", "Expire" and "Minimum". The responsible person shows as an email address: the
  first dot that no backslash escapes becomes `@`. An NS has "Name server", an MX "Preference" and
  "Mail server", an SRV "Priority", "Weight", "Port" and "Target", a CAA "Flags", "Tag" and "Value",
  and an HINFO "Hardware" and "Operating system". CNAME, DNAME, PTR and ANAME show their name with
  no label. Every name in the data is absolute, without its final dot, because it can be outside the
  zone. A name with no final dot, which a draft edit in text can hold, is under the apex, as the
  server reads it (`absoluteName`). The generic form of RFC 3597 (`\#`), other types, and data that
  does not fit its type, show as the server wrote it. The labels use the interface face in
  `muted-foreground` at the body weight, and the values the mono face. The maintainer asked for the
  fields on 2026-11-01.
- Each time in seconds has its short form after it, such as `900 (15m)` and `604800 (1w)`. The TTL
  shows it under the number, such as `3600` and `(1h)` (`durationText`). `Intl.DurationFormat`
  writes it in the language of the console, and the unit form of `Intl.NumberFormat` where a
  browser lacks it.
- An off record shows "Off" in gray at the end of its row, and its text in `muted-foreground`.
- On a phone, each record stacks in two lines: the owner and the type, then the TTL and the data.
  The type and the TTL carry the labels "Type" and "TTL" (`PhoneLabel`). Data that is one value
  carries the label "Data", and data in fields has the label of each field. The data wraps, and
  the page does not scroll sideways.
- The table shows 10 records a page, the same at every width. "Rows per page" by the pager picks 10,
  20, 50 or 100 (`PAGE_SIZES`). The choice stays in the state of the page of the zone, through "Read
  again" and a save, and goes when the user leaves the page: web storage holds only the theme
  (`01-architecture.md`). After a new size, the page that holds the first record of the old page
  shows (`pageOfStart`), so that record stays on the page that shows. The table pages over the
  records that the page loaded, as the next section says. The maintainer asked for pages in place of
  one long table that scrolls in its own box, on 2026-10-31, and for 10 records a page and the
  choice of the size on 2026-11-01.
- "Download zone file" saves the text of `exportZone` as `home.arpa.zone`, the name without its
  final dot.

### The NS records of a zone

An NS record names a name server of a zone. `ns_ttl` of `zone.toml` is the lifetime of a new NS
set of the zone: the NS records that an add puts at a name that has none, where the add names no
lifetime. An add to an NS set that the zone serves, the apex included, keeps the lifetime of that
set. The NS records that the zone has keep their lifetimes. The maintainer asked for the field on
2026-11-06 (decision 239), after `zones.ns_ttl` on the DNS page.

`GET /api/zones/{id}` of a primary zone carries `ns_ttl`, an `NsTtlRow`: `set` is the key of
`zone.toml`, or `null` where the zone inherits it, and `in_force` is the lifetime that a new NS set
gets. The server takes `set`, else `ns_ttl` of `[zones]`, else the `default_ttl` of the zone, else
`default_ttl` of `[zones]`. A stub has no `ns_ttl`, and `PATCH` refuses the key for a stub with 422.

A panel "NS records" shows under "Transfers and NOTIFY". It is a panel of its own, because its
setting is not a transfer and not a NOTIFY. The words of the panel of the transfers stay as they
are.

```
+----------------------------------------------------------------------------+
| NS records                                                          [Edit] |
| Lifetime of the NS records   Not set                                       |
|                              In force: 86400 seconds, from the DNS         |
|                              settings or the default time to live of the   |
|                              zone                                          |
|                              DNS settings                                  |
+----------------------------------------------------------------------------+
```

- `nsTtlRow(zone)` of `features/zones/ns-ttl.ts` gives the row where the read carries `ns_ttl`.
  Else there is no panel, so a stub never shows one. The range of the field comes from the OpenAPI
  document, so while it loads the panel shows a gray row, and it does not show if the document
  fails (ADR-007).
- The value is "3600 seconds", or "Not set" where `set` is `null` (`nsTtlValue`).
- The line under it is `inForceLine`: "In force: 3600 seconds, from this zone", or "In force: 86400
  seconds, from the DNS settings or the default time to live of the zone". The read does not say
  which link of the chain gives the value, so the second line names both places. A zone that
  inherits also has the link "DNS settings" to `/settings/dns/?tab=zones`.
- The label has a tooltip with the help of the field, and the title a tooltip that says what an
  NS record is. The help follows decision 241: it gives enough context and a plain example, with
  the facts of the help of `zones.ns_ttl` on the DNS page.
- "Edit" and "Thaw the zone first." follow `transfersEdit`, as in the panel of the transfers.
  `useThawFocus` of `features/zones/use-thaw-focus.ts` moves the focus to the line in both panels.
  One read takes "Edit" away from both panels at once, so only the panel whose "Edit" held the
  focus moves it. A `focusin` listener of the page marks that button. Where the read comes before
  the drawer closes, `finalFocus` of the drawer gives the line in place of "Edit", in both panels.

"Edit" opens the form drawer "Lifetime of the NS records of home.arpa" (ADR-049):

- One field, "Lifetime of the NS records", a whole number of seconds. It opens with `set`, or
  empty with the placeholder "Not set". The line of the value in force is under the input, then
  the help and the range of `zones.ns_ttl` of `ServerPatch` (`nsTtlLimits`, ADR-031).
- "Use the inherited value" empties the field. Where the read has a value, the line "The save
  takes this setting out, so the zone inherits the value." shows, and the save sends
  `"ns_ttl": null`.
- `nsTtlError` checks before the review: a whole number, inside the range of the schema.
  `nsTtlEdited` compares the value of the text with the read, so a value that the user takes back
  is no change, also in another text such as `03600` over `3600`. A text that does not read is a
  change, so the check can name it.
- `nsTtlBody` sends `ns_ttl` only where the value changes. The review lists "Lifetime of the NS
  records" with "Old value" and "New value" (`nsTtlReview`). After an unknown outcome, the body
  that went can hold the value of the new read. The review then shows no line, and "Save changes"
  stays on and sends the body again, as in the drawer of the transfers.
- The save is `useZoneSettingsSave` of `features/zones/use-zone-settings-save.ts`, which the drawer
  of the transfers uses too: `changeZone` with the tag of the read in `If-Match`, and the key rule
  of `transfersPendingAfter`. `nsTtlStep` gives the steps of `transfersStep`, with the toast
  "Lifetime of the NS records of home.arpa saved as revision 45". A refusal that names the setting
  `ns_ttl` shows under the field, and any other refusal above it. A replay shows above it too.
- After a 409, `nsTtlRebase` keeps a changed value over the new read, and a field that holds the
  value of the old read takes the new value (ADR-051), so it never sends the old value back. After `unknown`, `nsTtlSaveBody` sends the same body
  again.

### The pages of the records

`features/zones/paging.ts` holds the rule of the pages, as pure functions:

- `firstPage()` asks with no `from` and no `version`.
- `nextPage(page)` asks with `from` of `page.next` and `version` of `page.version`. Where `next`
  is absent, it gives `null`, and "Load the next 1000 records" goes.
- The pages are the infinite query `recordsQuery(id)` of `features/zones/reads.ts`, under
  `["zones", "records", id]`, with `{ from, version }` as the page parameter. The tag of the first
  page is the version of the records, which a save sends in `If-Match`.
- `recordsView(data)` gives the lines, whether the server holds more, the size of the last page
  and the tag of the first page. `loadNextRecords` reads the next page. A 409 of a page
  (`recordsMoved`) resets the query, so the lines go and the first page reads again, with the line "The records changed while they loaded. They are read again from the
  start." The page of the zone keeps that line, and the next page, "Read again" and a save clear
  it. "Read again" and a save that lands reset the query too, so the records show their loading
  rows until the first page comes.
- The button says "Load the next N records". N is the size of the page that came last. The server
  sends at most 1000 lines, and only the last page is short. When the next page loads, the line
  about a restart goes.

The table shows the loaded records 10 at a time, or the size that the user picked. A page of the
table is a slice of the loaded lines, not a read of the route. The draft needs every loaded line.
With them, it drops a stale edit and finds a set that no record keeps (`RecordsRead`). So the route
keeps its pages of 1000, and one page of the route fills 100 pages of 10 records.
`features/zones/record-pages.ts` holds the rules, with `pagePlace`, `pageMoves` and `pageOfStart` of
`lib/pages.ts`, which the devices table uses too:

- `pagePlace(index, total, size)` gives the first and the last record of the page and the count of
  pages. A page past the end is the last page. This is only a defence. The table goes back to the
  first page because it mounts again on each new read. "Read again" and a save give the records a
  new key, and a 409 empties the list and shows the loading state. So a moved version starts again
  from the first page, as `paging.ts` does. A load of the next 1000 records keeps the page.
- `pagerShows(total, more)`: for more than 10 records, or for more records on the server, a line
  shows under the table. So "Rows per page" stays after the user picks a larger size. It says
  "1–10 of 230", or "1–10 of 1000 loaded" while the server holds more (`placePhrase`). It has
  "Previous" and "Next". `pageMoves(place)` gives the page of each button. For a button that cannot
  go, it gives `null`, and the button is disabled.
- `changedPages(lines, edits, shown, size)` gives each other page that holds a record that the draft
  changes. A line under the pager says "Changes on pages", with a button for each page number. So
  each change of the draft stays one click away. A new TTL is not in it, because "New TTLs" lists
  each one with its own "Undo".
- A move to another page moves the focus to the table, because the button that moved can be
  disabled or gone. Did the page scroll past the top of the table? Then the move scrolls back to
  it.
- The table has no scroll box of its own. The page scrolls, and the header row sticks to the top of
  the window. Its box clips its round corners with `overflow: clip`, which makes no scroll box, so
  the header still sticks.
- A page holds at most 20 rows, so the table needs no TanStack Virtual. `06-typescript-style.md`
  says that a long table uses it. A table with pages is not a long table.

### Turn off, freeze, thaw

The menu of the page holds "Turn off" or "Turn on", "Freeze" or "Thaw", and "Remove zone". A
`viewer` sees no menu. A stub has no menu, because the routes refuse a stub.

- "Turn off" asks: "Turn off home.arpa?" The description says "The server stops answering for
  home.arpa, and keeps its records. The names go to the next zone or to the upstream." It sends
  `changeZone({ enabled: false })` with `If-Match` of the zone.
- "Turn on" sends `enabled: true` with `If-Match` of the zone, and with no question. The server
  checks the zone against the other zones then, and a 422 shows its words in a toast.
- The toast of each says "Zone home.arpa turned off" or "turned on", and links to the revision.
- "Freeze" asks: "Freeze home.arpa?" The description says "The server writes the updates of the
  zone into its files and takes no update until you thaw it. Use this to edit the files of the
  zone on the server." It sends `freezeZone`. The toast says "Zone home.arpa frozen at serial
  2026102103".
- "Thaw" opens a dialog: "Thaw home.arpa?", with the text "The server reads the files of the zone
  again and serves them." It has one checkbox, "Move the serial forward". Its help text says "When
  you changed the records and not the serial, turn this on." It sends `thawZone`. The toast says
  "Zone home.arpa thawed as revision 44".

The code is `zoneMenu(zone, role)` in `features/zones/view.ts`, `features/zones/change.ts` (`ReadZone`,
`questionKeys`, `pageStep`), `features/zones/use-zone-change.ts`, `features/zones/zone-menu.tsx` and
`features/zones/thaw-dialog.tsx`.

- The read of the page is the query `zoneQuery` of `features/zones/reads.ts`. The list is
  `zonesQuery` of `lib/api/zones.ts`, because the search box of the shell reads it too
  (`01-foundation/09-search.md`). The read of the page keeps `etag` (`ReadZone`). "Turn off", "Turn on" and "Remove zone" send
  it in `If-Match`. A read with no tag fails them with the `failed` toast, as the list does.
  "Freeze" and "Thaw" send a key and no tag.
- `zoneMenu` gives the items by `enabled` and `state`, in this order: "Turn off" or "Turn on",
  "Freeze", "Remove zone". "Import records from a file", for a zone that is on, and "Replace
  records from a file" come after "Freeze". See `02-zone-files-and-stubs.md`. A frozen zone gets "Thaw" and the disabled line "Thaw the zone first."
  in place of
  the turn and the removal. The server refuses both for a frozen zone. A
  `viewer` and a stub get no items, so the page shows no menu.
- "Remove zone" on the page asks like the list and sends the tag of the page. On success it goes
  back to the
  list with `router.push`. It does not read the zone again.
- Each change keeps one pending key for its zone and action (`turnOff` and `turnOn` are two
  actions). `pageStep(action, outcome, name)` turns `zoneOutcome` into what the page does. A 404
  gives `gone` (a result of `zoneOutcome`, not a toast), which the page shows as the toast
  "{{name}} is gone. Another change removed it." and goes back to the list.
  A 422 of a thaw and an unknown thaw stay in the dialog, the second with the line
  `zones.thawUnknown`. Every other 422 and unknown outcome shows the `failed` toast. The replace of a zone follows a thaw
  here: see `02-zone-files-and-stubs.md`.
- Each action is the mutation `zoneChange()` of `features/zones/reads.ts`, with the change of
  `lib/api/keys.ts` that `changeOf(action, id, place)` gives. After the outcome it reads once
  what the action changed (`readsAfter`). On the page, a turn, a freeze and a removal read the
  zone and the list, and not the records. A thaw and a replace read the records too, from the
  first page, and drop the line about a move of the records (`resetsRecords`). From the list, an
  add and a removal read the list alone.
- A refusal and an answer that never came read too, so a stale tag gets the tag of the new
  revision. A 404 of the zone on its page reads nothing, because the page goes back to the list.
  A 404 of a removal from the list reads the list, so the row goes. After each outcome the
  mutation lets its variables go (`reset`), so no text of a zone file stays in the cache.
- "Download zone file" is the mutation `exportChange(id)`, which keeps no text in the cache.
- One change at a time: `useZoneChange` keeps a `busy` state from the send to the outcome. The
  menu button is off while a change or a read of the page is in flight, and a click that comes
  anyway does nothing.
- On the page, a 409 `zone-frozen` of a turn or a removal shows "Thaw the zone first." and also
  reads the zone again, because the page is behind the server. The list only shows the toast.
- A refusal or an unknown outcome in the Thaw dialog moves the focus to the words of the server,
  as the Add form does.

### A stub zone

A stub zone sends the questions under its name to other servers, and this server knows their
names. Its page has no records table, no download and no menu. It shows the panel of `stub`:

- Source: "Learned from its primaries" for `learned`, "From its files" for `static`.
- Primaries: the addresses in `primaries`, for a learned stub.
- Servers: each name with its addresses. An empty list says "No servers yet."
- Last refresh: the time of `refreshed`, or "Not yet". A static stub never refreshes, so it has no
  such row.
- State: a word for each value of `state`, where it is present, in pine for `fresh`, ochre for `due`
  and `pending`, and crimson for `expired` and `unlearned`. The server answers SERVFAIL under a
  stub in both of those. A value that the console does not know
  shows as the server gave it, in ochre.
- Timers: refresh, retry and expire, in the largest whole unit that fits: days, hours or minutes.
- Times show with the date and the time of day, because a year matters for an old refresh.
- A stub that `zone.toml` turns off has the `reason` of the server under the header, like any zone
  with a `reason`.

### ANAME records

An ANAME is a record that puts the addresses of another name at a name. It has no standard, and
only this server reads it. A zone with ANAME records has `anames` on `GET /api/zones/{id}`. The
page shows a small table under the header: the owner, the state, "Last looked at" from `checked`,
and "Last found" from `succeeded`. A time that is absent shows a dash. On a phone each row stacks in
two lines, as the records do: the
name and the state, then the two times with small labels. The state is a word and a
color: pine for `fresh`, ochre for `stale` and `pending`, and crimson for `missing`. A value that
the console does not know shows as the server gave it, in ochre.

### Change the records

An `operator` or an `admin` changes the records of a primary zone that is on and not frozen
(`canChangeRecords`). The changes go into a draft on the page. "Review and save" sends the whole
draft as one request (ADR-038).

```
+----------------------------------------------------------------------------+
| lab.test               [Add record] [Download zone file] [Read again] [...] |
| Primary. Serves its files. Serial 3. 6 records.                            |
+----------------------------------------------------------------------------+
| New records                                                                |
| Name printer.lab.test.  Type A  Data 192.0.2.40                     Undo   |
+----------------------------------------------------------------------------+
| Name   Type  TTL   Data                                                    |
| ns     A     3600  192.0.2.53                      Turning off  Undo  ...  |
| txt    TXT   3600  "hello world" (struck through)  Changed      Undo  ...  |
|                    "hello again"                                           |
| www    A     300   192.0.2.10 (struck through)     Removed      Undo  ...  |
+----------------------------------------------------------------------------+
| 3 changes                                       [Discard] [Review and save] |
+----------------------------------------------------------------------------+
```

- The menu of a row has "Edit", "Turn off" and "Remove", or "Turn on" and "Remove" for a record
  that is off (`recordMenu`). An edit of a record that is off turns it on. The SOA, an ANAME
  and the types that a signer makes (RRSIG, NSEC, DNSKEY, NSEC3 and NSEC3PARAM) have no menu,
  because the route refuses them. "Turn off", "Turn on" and "Remove" go into the draft at once.
  The review is their question.
- A row with a change shows its word in gray at its end, and "Undo": "Removed", "Changed", "Turning
  off" or "Turning on". A removed row is struck through. An edited row strikes the old data or TTL
  through, and shows the new value under it. Each row of a set whose TTL changes shows the new TTL.
  A new record is in the list "New records" above the table, with the parts of the line that the
  review sends. A new TTL is in the list "New TTLs", as the name, the TTL and the type of its set,
  with its own "Undo". A line of a record labels each part, "Name", "TTL" with its tip, "Type" with
  the tip of the type, and "Data" for the whole data, in the interface face before each value
  (`LabeledRecord`). An empty part has no label. The parts wrap, so a line fits 360 px. The
  maintainer asked for the labels on 2026-11-04, in place of one value under its heading. After
  "Undo", the focus goes to the menu of the row, or to the heading "New records", or to "Add record"
  when that list empties.
- "Add record" opens the form drawer of ADR-049 with Name, Type, TTL and Data, in the mono face. Type is a select of
  the 21 types that the server writes, SOA left out. An empty TTL takes the TTL of the set, or the
  default of the zone for a new set. `recordFieldErrors` checks for an empty name, a space in the
  name, empty data, and a TTL from 0 to 2,147,483,647. It also checks the final dot of a name in the
  data of NS, CNAME, DNAME, PTR, MX and SRV. The server checks the rest. A name can end with the
  name of the zone and have no final dot. Then a note gives the whole name that the server gets
  (`nameHint`). "Add to changes" puts the record in the draft. A, AAAA, CNAME, DNAME, PTR, NS
  and MX give fields for their data in place of Data, and "Write the data as text" opens Data. In
  the fields, a name in the data with no final dot goes under the zone. `03-record-fields.md`
  designs the fields of each type.
- "Add to a zone" of the DNS client hands the lines of the records that the user picked to the
  page of their zone, through `RecordsHandoff` of `contexts/records-handoff.tsx` (ADR-080). The page
  takes them once, after the zone loaded and where `canChangeRecords` holds (`handoffStep` of
  `lib/records-handoff.ts`), as adds of its draft (`withAdds`), and they show under "New records".
  A line that the draft adds already comes once. The review and the refusals of the server judge
  them as any add. A zone that cannot take them gets none, and the gray line over the records
  says why: `zones.edit.handoff.frozen`, `.off`, `.kind` or `.role`. A zone that is gone shows
  its page of a missing zone, and the lines go.
- "Edit" opens the same drawer with Name and Type fixed, filled from the change that the draft holds
  for the row, else from the record (`editFields`). New data is a removal and an add with no TTL.
  Data that differs only in the case of a name, or in the form of an address, is no change
  (`sameData`). The TTL is an entry of the set in the draft, apart from the changes of its rows
  (`withRowDialog`, `withSetTtl`). The field starts from the entry, else from the server, and the
  TTL of the server clears it. The body sends one `set_ttl` item for each entry, and the review
  shows it once. A read again that shows a row turned off drops the edit of that row, and the review
  says so with `zones.edit.droppedOff`, and the record in labeled parts under it. After a read of
  every line, a new TTL of a set that no record serves goes too (`zones.edit.droppedTtl`,
  `dropStale`). The read can hold every line, with no record of a set with a new TTL that stays
  served. Then the save waits (`emptySets`, `saveBlock`), with `zones.edit.emptySet` under the
  entry. The review shows `zones.edit.emptySetLead`, the set in labeled parts, then
  `zones.edit.emptySetUndo`. An add at another TTL than the new TTL of its set gets the field error
  `zones.form.ttlSet`.
- The save bar of the forms shows the count, "Discard" and "Review and save". `useUnsaved` gets the
  count, so the shell asks before it leaves the page. A zone that froze or went off cannot take the
  draft now. The draft keeps its bar with a line by the reason (`draftWaits`):
  `zones.edit.waitsKind`, `zones.edit.waitsFrozen`, `zones.edit.waitsOff` or `zones.edit.waitsRole`.
  "Review and save" waits. After a save with no answer, the bar keeps the line
  `zones.edit.unknownShort` until the next save or a change of the body. "Discard" then reads the
  records again, because the save can have landed.
- "Review and save" opens the review in the form drawer of ADR-049, beside the records. The review
  lists each change with its verb and its record in labeled parts, the name relative to the zone. A
  new record shows its whole name. A change of a TTL shows the name and the type. An edit adds "New
  data:" and "New TTL of every record of this name and type:". "Save changes" sends `changeRecords`.
  The review cannot save while the records load, or past 1000 lines. An edit of data takes two
  lines, a removal and an add, and a third where it keeps a comment or an expiry time.
- The review opens from the save bar, not from a form, so "Back" (`feedback.back`) in place of
  Cancel closes the drawer and keeps the draft on the page. The review holds no change of its
  own, so "Back", Escape, a click outside, the close button and a swipe close it at once, with no
  "Discard changes". While the save sends, nothing closes the drawer, and "Back" and "Save
  changes" are off. The back gesture of a phone cannot be held, but the page keeps the review
  open until the outcome of the save (`setOpen` of `useRecordsSave` waits while it sends). The
  outcome of the save decides whether it closes.
- A zone that is off shows its records with no edit control. A line says "Turn the zone on to
  change its records.", with "Turn on" beside it.
- The code is in `features/zones/records-draft.ts`, `records-outcome.ts`, `review-rows.ts` and
  `records-save.ts`, `features/zones/use-records-save.ts`, and `features/zones/record-actions.tsx`,
  `record-dialog.tsx`, `new-records.tsx` and `records-review.tsx`. `LabeledRecord` is in the
  core, in `components/records/labeled-record.tsx`, with `splitRecord`, `labeledParts` and
  `relativeOwner` in `lib/record-line.ts`, because the Cache page shows record lines too.
  `records-save.ts` holds the state around a save as pure functions, and the hook runs their
  effects. The save is the mutation `recordsChange(id)`. The page takes the outcome first, and where
  the outcome asks for a read, the mutation reads the zone, the list and the first page of the
  records again. The draft stays.

`recordsStep(outcome, name, origins)` gives what the page does with each answer. The key rule
is `recordsPendingAfter` (ADR-038).

| Answer                                                            | What the page does                                                                               |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| 200 `applied`                                                     | The toast "Changes saved to lab.test, serial 4". The draft empties, and the page reads again     |
| 200 with lines `in_effect`                                        | The same toast, with "1 change was in effect already."                                           |
| 200 `unchanged`                                                   | The info toast "lab.test already had these records. Nothing changed."                            |
| 422, and 400, 413 or 415                                          | The review stays open. The words of the server go under the change of their line                 |
| 409 `version-moved`                                               | The review closes, and the records read again. The draft stays, with the line `zones.edit.moved` |
| 409 `zone-frozen`                                                 | The toast "Thaw the zone first.", and the zone reads again                                       |
| 409 `zone-off`, `zone-listed`, `journal-lost`                     | The `failed` toast with the words of the server, and the zone reads again                        |
| 404                                                               | The toast "lab.test is gone. Another change removed it.", and the page goes to the list          |
| 500 `not-in-journal`, `unknown`, `append-refused`, `unreplayable` | The `failed` toast, and the records read again                                                   |
| Every other failure, such as 429 or 503                           | The `failed` toast with the words of the server                                                  |
| No answer after the resends of `sendKeyed`                        | The review stays open with the line `zones.edit.unknown`. The same save sends the same key       |

### The states of the pages

- Both pages read on open, on "Read again", and after a change. They do not poll (ADR-009). A
  freeze or a thaw on the server shows at the next read.
- Loading: gray rows. An error: the words of the server and "Try again".
- A 404 or a 400 of the page of a zone: "No zone has the id home-arpa." and a link "Back to
  zones". A 400 is an id that the server cannot read, so "Try again" cannot help.

### The sidebar and the breadcrumb

A Serve group comes after Filter, with Zones (`/zones/`), as ADR-012 says: "Serve returns with
zones and DHCP". DHCP joins the group with server phase 15.

The page of one zone is not in the sidebar. An item of `lib/navigation.ts` gets an optional
`children` list of patterns, and Zones lists `/zones/$id/`. `findPage` gives the item for a path
that matches a pattern of its `children`. `/` and `/account/` stay as they are. Zones is marked
in the sidebar.

On the page of one zone, "Zones" in the breadcrumb of the top bar is always a link back to the
list, never the current page. While the zone loads, after a failed read, and for a zone that is
gone, the breadcrumb reads "Serve > Zones". When the zone is read, it reads
"Serve > Zones > home.arpa", and the name is the current page. The top bar knows only the path,
and the name of the zone comes from the read of the page. So the page gives the name to the
shell with `useCrumb` of `contexts/crumb.tsx`, a core context in the dashboard layout, and
`topCrumbs` of `lib/navigation.ts` places it. The page gives the name of its title, with no
final dot. The name is in the mono face, and it ends in "..." when the bar has no room for it.
`useCrumb` keeps the path of the page with the name, and `topCrumbs` shows the name only on that
path. So after Back, Forward or a typed address, the name of another zone never shows, not even
for a moment. The maintainer asked for the name on
2026-11-01. The feature cannot reach the top bar itself (ADR-048), so the core holds the slot and
the feature fills it. Another page of one object can use the same slot.

### Words on the screen

The labels of a record line, such as a line of "New records", are `recordLine.*` of "Record lines"
in `01-foundation/01-shell.md`. `zones.owner`, `zones.type`, `zones.ttl` and `zones.data` below are
the header of the records table and the fields of the record dialog.

| Key                            | Text                                                                                                                                               |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nav.serve`                    | Serve                                                                                                                                              |
| `nav.zones`                    | Zones                                                                                                                                              |
| `zones.title`                  | Zones                                                                                                                                              |
| `zones.intro`                  | The names this server answers for itself.                                                                                                          |
| `zones.readAgain`              | Read again                                                                                                                                         |
| `zones.add`                    | Add zone                                                                                                                                           |
| `zones.empty`                  | No zones yet. A zone holds the names of your network, such as home.arpa.                                                                           |
| `zones.name`                   | Name                                                                                                                                               |
| `zones.id`                     | Id                                                                                                                                                 |
| `zones.kind`                   | Kind                                                                                                                                               |
| `zones.state`                  | State                                                                                                                                              |
| `zones.records`                | Records                                                                                                                                            |
| `zones.serial`                 | Serial                                                                                                                                             |
| `zones.kindWord.primary`       | Primary                                                                                                                                            |
| `zones.kindWord.stub`          | Stub                                                                                                                                               |
| `zones.kindWord.other`         | {{kind}}                                                                                                                                           |
| `zones.stateWord.stub`         | Stub                                                                                                                                               |
| `zones.stateWord.dynamic`      | Takes updates                                                                                                                                      |
| `zones.stateWord.static`       | Serves its files                                                                                                                                   |
| `zones.stateWord.frozen`       | Frozen for {{time}}                                                                                                                                |
| `zones.alsoFrozen.off`         | Off, frozen for {{time}}                                                                                                                           |
| `zones.alsoFrozen.stopped`     | Stopped, frozen for {{time}}                                                                                                                       |
| `zones.alsoFrozen.atFiles`     | Journal failed, frozen for {{time}}                                                                                                                |
| `zones.alsoFrozen.unsettled`   | Unsettled, frozen for {{time}}                                                                                                                     |
| `zones.stateWord.off`          | Off                                                                                                                                                |
| `zones.stateWord.stopped`      | Stopped                                                                                                                                            |
| `zones.stateWord.atFiles`      | Journal failed                                                                                                                                     |
| `zones.stateWord.unsettled`    | Unsettled                                                                                                                                          |
| `zones.stateWord.other`        | {{state}}                                                                                                                                          |
| `zones.forgottenFreeze`        | A forgotten freeze refuses every update of the zone.                                                                                               |
| `zones.recordsOff`             | {{records}}, {{off}} off                                                                                                                           |
| `zones.header`                 | {{kind}}. {{state}}. Serial {{serial}}.                                                                                                            |
| `zones.headerStub`             | Stub.                                                                                                                                              |
| `zones.headerLearned`          | Stub, learned from its primaries.                                                                                                                  |
| `zones.headerStatic`           | Stub, from its files.                                                                                                                              |
| `zones.headerRecords_one`      | {{count}} record.                                                                                                                                  |
| `zones.headerRecords`          | {{count}} records.                                                                                                                                 |
| `zones.headerRecordsOff`       | {{records}}, {{off}} off.                                                                                                                          |
| `zones.addTitle`               | Add a zone                                                                                                                                         |
| `zones.idHelp`                 | The name of its folder on the server. If the name changes, the id stays the same.                                                                  |
| `zones.nameServer`             | Name server                                                                                                                                        |
| `zones.addresses`              | Addresses of the name server                                                                                                                       |
| `zones.serialScheme`           | Serial number scheme                                                                                                                               |
| `zones.serialSchemeHelp`       | How the server changes the serial number of the zone at each change. A zone from a file keeps the number of its SOA record until the first change. |
| `zones.schemeWord.default`     | The scheme of the DNS settings                                                                                                                     |
| `zones.schemeWord.increment`   | increment                                                                                                                                          |
| `zones.schemeWord.unixtime`    | unixtime                                                                                                                                           |
| `zones.schemeWord.date`        | date                                                                                                                                               |
| `zones.schemeInfo.default`     | The zone uses the scheme of the DNS settings, also after a change of those settings.                                                               |
| `zones.schemeInfo.increment`   | Adds one at each change.                                                                                                                           |
| `zones.schemeInfo.unixtime`    | The time of the change, in seconds since 1 January 1970. If that number is not higher than the old one, the server adds one to the old one.        |
| `zones.schemeInfo.date`        | The date of the change in UTC, then two digits, such as 2026110600. A second change on the same day adds one.                                      |
| `zones.added`                  | Zone {{name}} added                                                                                                                                |
| `zones.addUnknown`             | The server did not say whether it added the zone. Click "Add zone" to ask again. The same request cannot apply twice.                              |
| `zones.rowActions`             | More actions for {{name}}                                                                                                                          |
| `zones.actions`                | Actions                                                                                                                                            |
| `zones.remove`                 | Remove zone                                                                                                                                        |
| `zones.removeTitle`            | Remove the zone {{name}}?                                                                                                                          |
| `zones.removed`                | Zone {{name}} removed                                                                                                                              |
| `zones.thawFirst`              | Thaw the zone first.                                                                                                                               |
| `zones.gone`                   | {{name}} is gone. Another change removed it.                                                                                                       |
| `zones.download`               | Download zone file                                                                                                                                 |
| `zones.loadMore_one`           | Load the next {{count}} record                                                                                                                     |
| `zones.loadMore`               | Load the next {{count}} records                                                                                                                    |
| `zones.recordsMoved`           | The records changed while they loaded. They are read again from the start.                                                                         |
| `zones.pages.label`            | Pages of records                                                                                                                                   |
| `zones.pages.place`            | {{first}}–{{last}} of {{total}}                                                                                                                    |
| `zones.pages.placeMore`        | {{first}}–{{last}} of {{total}} loaded                                                                                                             |
| `zones.pages.previous`         | Previous                                                                                                                                           |
| `zones.pages.next`             | Next                                                                                                                                               |
| `zones.pages.changed_one`      | Changes on page                                                                                                                                    |
| `zones.pages.changed`          | Changes on pages                                                                                                                                   |
| `zones.pages.goTo`             | Go to page {{page}}                                                                                                                                |
| `zones.pages.size`             | Rows per page                                                                                                                                      |
| `zones.soa.primary`            | Primary name server                                                                                                                                |
| `zones.soa.responsible`        | Responsible person                                                                                                                                 |
| `zones.soa.refresh`            | Refresh                                                                                                                                            |
| `zones.soa.retry`              | Retry                                                                                                                                              |
| `zones.soa.expire`             | Expire                                                                                                                                             |
| `zones.soa.minimum`            | Minimum                                                                                                                                            |
| `zones.off`                    | Off                                                                                                                                                |
| `zones.owner`                  | Name                                                                                                                                               |
| `zones.type`                   | Type                                                                                                                                               |
| `zones.ttl`                    | TTL                                                                                                                                                |
| `zones.ttlInfo`                | Time to live: how long other servers can keep the record in their cache                                                                            |
| `zones.data`                   | Data                                                                                                                                               |
| `zones.turnOff`                | Turn off                                                                                                                                           |
| `zones.turnOn`                 | Turn on                                                                                                                                            |
| `zones.turnOffTitle`           | Turn off {{name}}?                                                                                                                                 |
| `zones.turnOffDescription`     | The server stops answering for {{name}}, and keeps its records. The names go to the next zone or to the upstream.                                  |
| `zones.turnedOff`              | Zone {{name}} turned off                                                                                                                           |
| `zones.turnedOn`               | Zone {{name}} turned on                                                                                                                            |
| `zones.freeze`                 | Freeze                                                                                                                                             |
| `zones.freezeTitle`            | Freeze {{name}}?                                                                                                                                   |
| `zones.frozen`                 | Zone {{name}} frozen at serial {{serial}}                                                                                                          |
| `zones.frozenFirst`            | Another change froze {{name}} first                                                                                                                |
| `zones.thaw`                   | Thaw                                                                                                                                               |
| `zones.thawTitle`              | Thaw {{name}}?                                                                                                                                     |
| `zones.thawDescription`        | The server reads the files of the zone again and serves them.                                                                                      |
| `zones.serialBump`             | Move the serial forward                                                                                                                            |
| `zones.thawUnknown`            | The server did not say whether it thawed the zone. Click "Thaw" to ask again. The same request cannot apply twice.                                 |
| `zones.thawed`                 | Zone {{name}} thawed as revision {{revision}}                                                                                                      |
| `zones.thawedFirst`            | Another change thawed {{name}} first                                                                                                               |
| `zones.notFound`               | No zone has the id {{id}}.                                                                                                                         |
| `zones.backToZones`            | Back to zones                                                                                                                                      |
| `zones.stub.source`            | Source                                                                                                                                             |
| `zones.stub.learned`           | Learned from its primaries                                                                                                                         |
| `zones.stub.static`            | From its files                                                                                                                                     |
| `zones.stub.primaries`         | Primaries                                                                                                                                          |
| `zones.stub.servers`           | Servers                                                                                                                                            |
| `zones.stub.addresses`         | Addresses                                                                                                                                          |
| `zones.stub.noServers`         | No servers yet.                                                                                                                                    |
| `zones.stub.refreshed`         | Last refresh                                                                                                                                       |
| `zones.stub.notYet`            | Not yet                                                                                                                                            |
| `zones.stub.state`             | State                                                                                                                                              |
| `zones.stub.timers`            | Timers                                                                                                                                             |
| `zones.stub.refresh`           | Refresh                                                                                                                                            |
| `zones.stub.retry`             | Retry                                                                                                                                              |
| `zones.stub.expire`            | Expire                                                                                                                                             |
| `zones.stub.stateOf.fresh`     | Fresh                                                                                                                                              |
| `zones.stub.stateOf.due`       | Due for refresh                                                                                                                                    |
| `zones.stub.stateOf.expired`   | Expired                                                                                                                                            |
| `zones.stub.stateOf.unlearned` | Not learned yet                                                                                                                                    |
| `zones.stub.stateOf.pending`   | Pending                                                                                                                                            |
| `zones.stub.stateOf.other`     | {{state}}                                                                                                                                          |
| `zones.aname.title`            | ANAME records                                                                                                                                      |
| `zones.aname.owner`            | Name                                                                                                                                               |
| `zones.aname.state`            | State                                                                                                                                              |
| `zones.aname.checked`          | Last looked at                                                                                                                                     |
| `zones.aname.succeeded`        | Last found                                                                                                                                         |
| `zones.aname.stateOf.fresh`    | Fresh                                                                                                                                              |
| `zones.aname.stateOf.stale`    | Stale                                                                                                                                              |
| `zones.aname.stateOf.missing`  | Missing                                                                                                                                            |
| `zones.aname.stateOf.pending`  | Pending                                                                                                                                            |
| `zones.aname.stateOf.other`    | {{state}}                                                                                                                                          |
| `zones.edit.add`               | Add record                                                                                                                                         |
| `zones.edit.actions`           | More actions for {{record}}                                                                                                                        |
| `zones.edit.edit`              | Edit                                                                                                                                               |
| `zones.edit.remove`            | Remove                                                                                                                                             |
| `zones.edit.removed`           | Removed                                                                                                                                            |
| `zones.edit.changed`           | Changed                                                                                                                                            |
| `zones.edit.turningOff`        | Turning off                                                                                                                                        |
| `zones.edit.turningOn`         | Turning on                                                                                                                                         |
| `zones.edit.undo`              | Undo                                                                                                                                               |
| `zones.edit.undoLabel`         | Undo the change of {{record}}                                                                                                                      |
| `zones.edit.newTitle`          | New records                                                                                                                                        |
| `zones.edit.turnOnFirst`       | Turn the zone on to change its records.                                                                                                            |
| `zones.edit.saved`             | Changes saved to {{name}}, serial {{serial}}                                                                                                       |
| `zones.edit.inEffect_one`      | {{count}} change was in effect already.                                                                                                            |
| `zones.edit.inEffect`          | {{count}} changes were in effect already.                                                                                                          |
| `zones.edit.unchanged`         | {{name}} already had these records. Nothing changed.                                                                                               |
| `zones.edit.reviewTitle`       | Review the changes to {{name}}                                                                                                                     |
| `zones.edit.reviewHelp`        | Save changes sends them as one change of the zone, and its serial moves forward once.                                                              |
| `zones.edit.reviewAdd`         | Add                                                                                                                                                |
| `zones.edit.reviewRemove`      | Remove                                                                                                                                             |
| `zones.edit.reviewTurnOff`     | Turn off                                                                                                                                           |
| `zones.edit.reviewTurnOn`      | Turn on                                                                                                                                            |
| `zones.edit.reviewChange`      | Change                                                                                                                                             |
| `zones.edit.newData`           | New data:                                                                                                                                          |
| `zones.edit.newTtl`            | New TTL of every record of this name and type:                                                                                                     |
| `zones.edit.unknown`           | The server did not say whether it saved the changes. Click "Save changes" to ask again. The same request cannot apply twice.                       |
| `zones.edit.noTag`             | The records are still loading. Save when they have loaded.                                                                                         |
| `zones.edit.tooMany`           | One save sends at most 1000 lines. An edit of a record takes two, and three with its comment or expiry time. Undo some changes, then save.         |
| `zones.edit.moved`             | The records changed since you read them. They are read again. Check your changes, then save again.                                                 |
| `zones.edit.unknownShort`      | The server did not say whether it saved these changes.                                                                                             |
| `zones.edit.waitsFrozen`       | These changes wait. Thaw the zone to save them.                                                                                                    |
| `zones.edit.waitsOff`          | These changes wait. Turn the zone on to save them.                                                                                                 |
| `zones.edit.waitsRole`         | Your role can no longer change records. Ask an operator.                                                                                           |
| `zones.edit.droppedOff`        | Another change turned this record off, so its edit is dropped:                                                                                     |
| `zones.edit.newTtlsTitle`      | New TTLs                                                                                                                                           |
| `zones.edit.undoTtlLabel`      | Undo the TTL of {{set}}                                                                                                                            |
| `zones.edit.reviewSetTtl`      | Set the TTL of                                                                                                                                     |
| `zones.edit.droppedTtl`        | No record of this name and type is served now, so its new TTL is dropped:                                                                          |
| `zones.edit.emptySet`          | No record of this name and type stays, so its new TTL cannot apply. Undo the TTL or a removal.                                                     |
| `zones.edit.emptySetLead`      | No record of this name and type stays, so its new TTL cannot apply:                                                                                |
| `zones.edit.emptySetUndo`      | Undo the TTL or a removal.                                                                                                                         |
| `zones.edit.waitsKind`         | These changes wait. This kind of zone takes no change of records.                                                                                  |
| `zones.edit.handoff.kind`      | The records from the DNS client did not go into your changes, because this kind of zone takes no change of records.                                |
| `zones.edit.handoff.role`      | The records from the DNS client did not go into your changes, because your role cannot change records.                                             |
| `zones.edit.handoff.frozen`    | The records from the DNS client did not go into your changes, because the zone is frozen. Thaw it, then add them again.                            |
| `zones.edit.handoff.off`       | The records from the DNS client did not go into your changes, because the zone is off. Turn it on, then add them again.                            |
| `zones.form.addTitle`          | Add a record                                                                                                                                       |
| `zones.form.editTitle`         | Edit a record                                                                                                                                      |
| `zones.form.fixed`             | To change the name or the type, remove the record and add a new one.                                                                               |
| `zones.form.nameHelp`          | Write @ for the zone itself, a name in the zone such as www, or a whole name with a final dot.                                                     |
| `zones.form.ttlHelp`           | In seconds. Leave it empty to use the TTL of the other records of this name and type. A new name and type gets the default of the zone.            |
| `zones.form.ttlSetHelp`        | In seconds. Every record of this name and type takes this TTL.                                                                                     |
| `zones.form.dataHelp`          | Write the data as in a zone file.                                                                                                                  |
| `zones.form.example`           | For example:                                                                                                                                       |
| `zones.form.dataNameHelp`      | Write each name with a final dot.                                                                                                                  |
| `zones.form.addToChanges`      | Add to changes                                                                                                                                     |
| `zones.form.nameEmpty`         | Enter a name.                                                                                                                                      |
| `zones.form.nameSpace`         | A name has no spaces.                                                                                                                              |
| `zones.form.ttlNumber`         | Enter a whole number of seconds, from 0 to 2147483647.                                                                                             |
| `zones.form.dataEmpty`         | Enter the data of the record.                                                                                                                      |
| `zones.form.dataName`          | Write the name in the data with a final dot.                                                                                                       |
| `zones.form.nameDoubled`       | This name becomes {{name}}. End it with a dot to keep it as it is.                                                                                 |
| `zones.form.ttlSet`            | Your changes give this name and type the TTL {{ttl}}. Leave TTL empty, or write {{ttl}}.                                                           |

Each help and each question of the table below says what its field or its action means for a user
who does not know DNS well, with an example where that helps (decision 241).

| Key                       | Text                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.nameServerHelp`    | The name of the server that answers for the zone, such as ns1.home.arpa, for the NS record of the new zone. A name, not an address. Leave it empty to use "Primary name server" of the DNS settings.                                                                                                                                                                   |
| `zones.addressesHelp`     | The addresses of the name server, one on each line. A name server inside the zone needs them, because a resolver must reach the server before it can ask it anything. For example, ns1.home.arpa in the zone home.arpa needs its address here, such as 192.168.1.2. A name server outside the zone takes none, so leave the field empty.                               |
| `zones.removeDescription` | The server stops answering for {{name}}. The server deletes the files of the zone, and keeps its journal: the file where it writes the changes of the zone.                                                                                                                                                                                                            |
| `zones.freezeDescription` | The server writes the updates of the zone into its files, and refuses updates and changes from this console until you thaw it. An update is a change that a program sends over DNS, such as a DHCP server that adds the name of a new laptop. The zone still answers questions. Use this to edit the files of the zone on the server.                                  |
| `zones.serialBumpHelp`    | Turn this on when you changed the records in the files and not the serial of the SOA record. A secondary server, a server that keeps a copy of the zone, copies the zone again only when the serial is higher. With this on, the server moves the serial by the scheme of the zone, such as from 7 to 8 with increment. It keeps the rest of the file as you wrote it. |

The panel "NS records" and its drawer use these words, and also `settings.notSet`,
`settings.wholeNumber`, `settings.wholeTooLarge`, `settings.limits.rangeUnit`,
`zones.transfers.dnsSettings`, `zones.transfers.moved` and `zones.transfers.review`.

| Key                                | Text                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.nsTtl.title`                | NS records                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `zones.nsTtl.titleInfo`            | An NS record names a name server of the zone: a server that answers for the names of the zone. Other servers find those name servers through the NS records.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `zones.nsTtl.label`                | Lifetime of the NS records                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `zones.nsTtl.help`                 | An NS record names a name server of the zone: a server that answers for the names of the zone. The lifetime, or time to live, is how long other servers keep a copy of a record before they ask again. This setting gives the lifetime of NS records that you add without a lifetime at a name that has none yet, such as a delegation to a child zone. A new NS record beside the NS records of its name takes their lifetime, so a new name server of the zone itself does too. The NS records that the zone already has keep their lifetime. Name servers seldom change, so a long lifetime is usual, such as 86400 seconds (one day). If this setting is not set, the zone uses "Lifetime of the NS records" of the DNS settings, or else a default time to live. |
| `zones.nsTtl.seconds_one`          | {{count}} second                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `zones.nsTtl.seconds`              | {{count}} seconds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `zones.nsTtl.inForceOwn_one`       | In force: {{count}} second, from this zone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `zones.nsTtl.inForceOwn`           | In force: {{count}} seconds, from this zone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `zones.nsTtl.inForceInherited_one` | In force: {{count}} second, from the DNS settings or the default time to live of the zone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `zones.nsTtl.inForceInherited`     | In force: {{count}} seconds, from the DNS settings or the default time to live of the zone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `zones.nsTtl.range`                | Enter a whole number from {{least}} to {{most}}.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `zones.nsTtl.saved`                | Lifetime of the NS records of {{name}} saved as revision {{revision}}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `zones.nsTtl.titleOf`              | Lifetime of the NS records of {{name}}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `zones.nsTtl.useInherited`         | Use the inherited value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `zones.nsTtl.goesToInherited`      | The save takes this setting out, so the zone inherits the value.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |

## Tasks

- [x] Write the API types from the OpenAPI document of the server on `main`, and `lib/api/zones.ts`
      with its tests. Add `sendKeyed` under `sendGuarded`, with its tests, and keep the tests of the
      forms and the rollback. Name it in `04-server/01-forms.md` and in a note under ADR-023.
- [x] Write `zoneRows`, `zoneState`, `idFromName`, `needsAddresses`, `splitRecord` and
      `canChangeZone(row, role)` in `features/zones/view.ts`, with their tests.
- [x] Write `zoneOutcome` and `fieldOfZoneProblem` in `features/zones/outcome.ts`, and
      `features/zones/paging.ts`, with their tests.
- [x] Add the Serve group, Zones and the parent page rule to `lib/navigation.ts`, and Zones to the
      table of the page map. Build the Zones page with the list and the loading, empty and error
      states. Write the words test and `manual/zones.md`, and add the page to `manual/README.md`.
- [x] Add "Add zone" and "Remove zone" to the Zones page. "Remove zone" reads the zone first for its
      tag. Update `manual/zones.md`.
- [x] Build the page of one zone: the header, the records table with its pages, and "Download zone
      file". Update `manual/zones.md`.
- [x] Add the stub panel and the ANAME table to the page of one zone. Update `manual/zones.md`.
- [x] Add "Turn off", "Turn on", "Freeze" and "Thaw" to the page of one zone. Update
      `manual/zones.md`.
- [x] Check both pages in Chrome against a scratch Tadoru, and write what the check found under
      Testing.
- [x] Write the API types of the record change, `changeRecords`, and the fields of a refusal in
      `Problem`, with their tests.
- [x] Write the draft, the outcome and the key rule of a change of records in
      `features/zones/records-draft.ts` and `records-outcome.ts`, and `canChangeRecords`,
      `turnOnToEdit` and `recordMenu` in `features/zones/view.ts`, with their tests.
- [x] Add the menu of a record, the marks of a change, "New records" and the dialog of "Add
      record" and "Edit" to the page of one zone, with the words test.
- [x] Add the save bar, the leave guard and the review, and show each answer of the route.
- [x] Write ADR-038 and `manual/zones.md`, remove the request of the route from
      `server-requests.md`, and check the flow in Chrome against a scratch Tadoru.
- [x] Show the records of a zone in a table with pages, with "Previous" and "Next" and the place
      in the list, in place of one long table that scrolls. The maintainer asked for it on
      2026-10-31.
- [x] Name the zone in the breadcrumb of the top bar, as "Serve > Zones > home.arpa", with Zones
      as a link back to the list: `contexts/crumb.tsx` and `topCrumbs` in `lib/navigation.ts`,
      with their tests. The maintainer asked for it on 2026-11-01.
- [x] Show 10 records a page, with "Rows per page" to pick 10, 20, 50 or 100. The maintainer
      asked for it on 2026-11-01.
- [x] Show the data of the SOA, NS, MX, SRV, CAA and HINFO as labeled fields, with the short form
      of each time and of the TTL, and ask the server for the time of the last answer and of the
      last change of each record. The maintainer asked for it on 2026-11-01.
- [x] The note "name becomes" ends with one dot, not two: `www.home.arpa.home.arpa.`, not
      `www.home.arpa.home.arpa..`. The check of the record dialog in Chrome found it. About 40 lines.
- [x] Label each part of a record that shows as a line of a zone file: "Name", "TTL", "Type" and
      "Data", in "New records", "New TTLs", the review and the line of the record dialog. The
      maintainer asked for it on 2026-11-04.
- [x] Offer the serial scheme of a new primary in the Add zone panel, and send it in `POST
/api/zones` and in the import of a new zone: the API types from the server on `main`,
      `importZone` with its query, `serial` of `AddDraft`, `addBody`, `importBody`, `importQuery`
      and `SchemeChoice`, with their tests. Remove the request from `server-requests.md`, and
      update `manual/zones.md`. The maintainer asked for it on 2026-11-06, in the panel and not in
      a dialog.
- [x] Show the lifetime of the NS records of a primary zone, `ns_ttl` of its `zone.toml`, in the
      panel "NS records" of the page of the zone, with the value in force: the API types from the
      server on `main`, and `nsTtlRow`, `nsTtlValue` and `inForceLine` of
      `features/zones/ns-ttl.ts` with their tests. Remove the request from `server-requests.md`,
      and update `manual/zones.md`. Route: `GET /api/zones/{id}` with `ns_ttl`, on `main`. The
      maintainer asked for it on 2026-11-06 (decision 239).
- [x] Write `nsTtlError`, `nsTtlBody`, `nsTtlEdited`, `nsTtlReview`, `nsTtlRebase`,
      `nsTtlSaveBody` and `nsTtlStep` in `features/zones/ns-ttl.ts`, with their tests, and make
      the save of the transfers a save of any setting of `zone.toml`. No screen changes. Route:
      `PATCH /api/zones/{id}` with `ns_ttl`, on `main`.
- [x] Add "Edit" to the panel "NS records": the form drawer, "Use the inherited value", the
      review and the save. Update `manual/zones.md`. Route: `PATCH /api/zones/{id}` with
      `ns_ttl`, on `main`.
- [x] Give the helps of a new zone and the questions of "Remove", "Freeze" and "Thaw" more
      context: an example of a name server and of its address, what the journal and an update
      are, and why a secondary server needs a higher serial (the maintainer, 2026-11-06, decision
      241).

## Testing

- `tests/lib/api/zones.test.ts`: each function sends its method and its path, with the id encoded. A
  change sends `Idempotency-Key` and the forgery token. `changeZone` sends the tag of the zone in
  `If-Match`, and so does `removeZone`, which has no call shape without it. `addZone`, a freeze and
  a thaw send a key and no `If-Match`. When the user asks for it, a thaw sends
  `serial_bump`. Otherwise it sends no body. `readRecords` sends `from` and `version` for a page
  after the first. `exportZone` asks for `text/dns` and gives the text. A 404, a 409 and a 422 each
  give the problem of the server.
- `tests/features/zones/add.test.ts`: a primary sends the chosen serial scheme, and "The scheme
  of the DNS settings" sends none. A stub never sends one. A change of the scheme gives a new key,
  and the choice counts as a change.
- `tests/features/zones/import.test.ts`: `importBody` keeps the chosen scheme, and a new scheme
  gives a new key. `importQuery` gives `serial` only for a chosen scheme.
- `tests/lib/api/zones.test.ts`: `importZone` puts `serial` in the query beside `name`, and no
  `serial` without one. `addZone` sends the scheme in the body.
- `tests/features/zones/outcome.test.ts`: a 400 of an add shows above the fields.
- `tests/features/zones/ns-ttl.test.ts`: `nsTtlRow` of a read with `set` and with `null`, and no
  row for a stub. `inForceLine` of a zone that sets the value and
  of one that inherits it. `nsTtlError` of a text, of a decimal, of a number past 2^53 and of each
  end of the range. `nsTtlEdited` of `03600` over `3600` is no change. `nsTtlBody`: "Use the
  inherited value" sends `null`, and a value that stays sends no key. `nsTtlReview` gives no line
  for a body that the read holds. `nsTtlRebase` and `nsTtlSaveBody` after a 409 and after `unknown`. `nsTtlStep`: a
  refusal with the setting `ns_ttl` shows under the field, a replay and any other refusal above
  it, and the toast names the lifetime of the NS records.
- `tests/features/zones/words.test.ts`: each choice of `SERIAL_CHOICES` has its word and its line,
  and the choices hold each `SerialScheme` of the generated types.
- `tests/lib/drafts/save.test.ts`: the `saved` outcome of `sendKeyed` carries the answer, and a
  change with no `etag` sends no `If-Match`. The tests of the forms and the rollback still pass.
- `tests/features/zones/view.test.ts`: `zoneState` of a stub, of each `serving`, of each `state`, of an
  unknown word, and of a zone that is off and frozen. A freeze of 23 hours has no line, and one of
  25 hours has the line of a forgotten freeze. The sort by name. `idFromName` of `home.arpa`, of
  `home.arpa.` and of a name with capitals. `idFromName` of a name with characters that an id
  refuses, of one with no character that an id takes, and of one longer than 40. `needsAddresses`
  of an empty name server, of `ns.home.arpa`, of `myhome.arpa`, and of names with and without a
  final dot. `canChangeZone` of each role, of a stub and of a frozen zone.
- `tests/lib/record-line.test.ts`: `splitRecord` of the apex, of a name in the zone and of a name
  outside it. `splitRecord` of an SOA line, of a TXT line with quotes and spaces, and of a generic
  line of RFC 3597 (`\# 4 0a000001`). `splitRecord` of a line of the class `CH`, and of a line with
  fewer than five fields. `lineTypeInfoKey` of `MX`, of `CH TXT`, which gives the description of
  `TXT`, and of a type with none. `relativeOwner` and `withoutFinalDot`.
- `tests/features/zones/outcome.test.ts`: each row of the table of outcomes, and `fieldOfZoneProblem`
  of `zone-exists`, and of an `invalid-zone` and a `new-zone`, which show above the fields.
- `tests/features/zones/add.test.ts`: Id follows the name until the user edits it. An empty name server
  and
  an empty list are left out of the body. A name server outside the zone drops the addresses. The
  same body of the same zone and action keeps its key, and a different one does not.
  A second `sentFor` during flight gives the same key. A known outcome drops the key.
- `tests/features/zones/remove.test.ts`: `afterZoneRead` with a tag, with a 404, with another failure and
  with no tag. `rowMenu` is in `view.test.ts`: each role, a stub and a frozen zone.
- `tests/features/zones/change.test.ts`: `questionKeys` of each question.
  `pageStep` of `gone` (back to the list), of the 409 of another change, of a stale tag and of a
  frozen zone, which reads again. `pageStep` of a 422 and of an unknown outcome, in a thaw and in
  the other actions. `zoneMenu` is in
  `view.test.ts`: each role, a stub, a frozen zone and `enabled`.
- `tests/features/zones/paging.test.ts`: the first page, the next page with `from` and `version`, no
  next page without `next`, and a 409 that starts again from the first page.
- `tests/features/zones/record-pages.test.ts`: 10 records a page, and the sizes 10, 20, 50 and 100.
  The first and the last page of 92 records, a page past the end and before the start, and no
  records. A new size keeps the first record of the page on the page that shows. More records keep the page.
  When the pager shows. Where "Previous" and "Next" can go. The place with and without "loaded".
  `changedPages` in order, once each, without the page that shows.
- `tests/features/zones/data-fields.test.ts`: the short form of a time, and none for zero. A name
  without its final dot, the root and an escaped final dot. The responsible person of an SOA as an
  email address, with an escaped dot. The fields of an SOA, an NS, an MX, an SRV, a CAA and an
  HINFO. A name type with no label, a simple type as written, and data that does not fit its type
  as written.
- `tests/features/zones/header.test.ts`: the header of a primary zone, of a stub and of a zone with no
  count. The file name of the download. The link target of `zoneHref`.
  `zoneGone` of a 404, a 400 and another status. `loadMoreCount` is in `paging.test.ts`.
- `tests/features/session/next-path.test.ts`: the login returns to a child page such as
  `/zones/home-arpa/`, and to the old address, which the route of a zone then opens at the new one.
- `tests/lib/navigation.test.ts`: `findPage("/zones/home-arpa/")` gives Serve and Zones.
  `oldZoneAddress` gives the id of an old address, and `null` for `/zones/zone/` with no `?id=`.
  `findPage("/account/")` stays `null`, and `/` matches itself alone.
- `tests/lib/record-line.test.ts` also: `splitRecord` of a line with no TTL, and with no apex,
  which keeps the whole name. `labeledParts` of a full line, of a line with no TTL, of a set with no
  data, and of a line that does not read. `tests/features/zones/review-rows.test.ts`: `shownSet`
  gives the name and the type. `newRecordParts` and `newRecordLine` are in `records-draft.test.ts`.
  `tests/components/labels.test.ts` finds `LabeledRecord` with its labels in "New records", "New
  TTLs", the review and the record dialog.
- `tests/features/zones/words.test.ts`: holds `common.json` to the table above.
- `tests/features/zones/zone-page.test.tsx` renders the page of a zone under Vitest (ADR-088). A
  new first page of the records lands while the review is open, and "Save changes" right after it
  sends the tag of that page in `If-Match`. The panels "NS records" and "Transfers and NOTIFY" show
  with the OpenAPI document of the fixture, show gray rows while it loads, and do not show after its
  read failed (ADR-089 point 3).
- By hand: add a zone with and without a name server, add one with an id in use, remove one, and
  remove a frozen one. Turn a zone off and on, freeze it, edit its file on the server, and thaw it
  with and without "Move the serial forward". Load a zone of more than 1000 records, and change it
  from a second tab while the pages load. A `viewer` with no "Add zone" and no menu. Both pages at
  360 px and wide, in both themes, and with the keyboard only.
- Task 8 checked both pages in headless Chrome against a scratch Tadoru of server contract 2, with
  the content security policy of the build:
  - An admin added `printers.lan`, and the id filled as `printers-lan`. An id in use put the words
    of the server under Id and moved the focus there. A removal asked first and gave "Show in
    History". A frozen zone showed "Thaw the zone first." as a disabled item.
  - Turn off, Turn on, Freeze and Thaw each changed the header and gave their toast. A thaw of a
    zone with a broken file kept the dialog open with "line is not a record type". The menu was
    disabled while a change was in flight.
  - A zone of 2503 records loaded in three pages, and the virtual table drew 31 rows at a time.
    Before the last page, the button said "Load the next 1000 records" for 503 records, because
    it counts by the page before.
  - A `viewer` saw no "Add zone", no row menu and no zone menu.
  - With the keyboard only, Tab reached each control of both pages in order, each with a focus
    ring, and the records box took the focus to scroll.
  - Both pages showed no sideways scroll at 1280 px and 360 px, in both themes. "Download zone
    file" saved `home.arpa.zone`.
  - An import of a changed zone file between two pages made the next page restart, with "The
    records changed while they loaded. They are read again from the start."
- The tasks of the change of records checked the page in headless Chrome against a scratch Tadoru
  of server main, on the zone `lab-test`, with the content security policy of the build:
  - One save of an edit of data and TTL, a turn off, a removal and a new record landed as one
    change, at one new serial, with the toast "Changes saved to lab.test, serial 25".
  - An add at a TTL that its set does not have kept the review open, with the words of the
    server under that change (`lifetime-differs`).
  - A change from another session between the read and the save gave `version-moved`. The page
    read the records again and kept the draft, and the next save landed under a new key.
  - A freeze between the read and the save gave "Thaw the zone first." The page read the zone
    again, and the edit controls went.
  - A zone that is off showed its records, no control, and "Turn on" beside the line.
  - Each state showed no sideways scroll at 1280 px and 360 px, in both themes.
