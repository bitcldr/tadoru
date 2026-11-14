# Zone Files and Stub Zones

> This design is a draft for the review of the maintainer. It extends the pages of `01-zones.md`,
> and it reuses their code.

## What

"Add zone" makes three kinds of zone. The first is a primary zone with an SOA and an NS record. The
second is a primary zone from a zone file. The third is a stub zone. A zone file is the text of a
master file, such as the file that "Download zone file" saves. A stub zone sends the questions under
its name to other servers. On the page of one zone, "Replace records from a file" replaces every
record of the zone with the records of a zone file. "Import records from a file" adds the records
of a zone file to the zone. It can also replace the records of each name and type in the file. An `operator` or an `admin` does each of these. A `viewer` sees none of them.

## Why

Without this feature, a user moves a zone from another server with `tadoru zone import` on the
server. A user who restores a zone from a downloaded copy needs the server too. A user who sends the
names of an Active Directory domain to its domain controllers writes the `zone.toml` of a stub by
hand. A user with 40 new hosts in a file adds them one at a time with "Add record". The other way is
to replace the whole zone, which drops each record that the file does not hold.

## Routes

Each route is on `main` of the server, in API contract 2.

| Route                                 | Role                  | What the page does with the answer                                                          |
| ------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------- |
| `POST /api/zones`                     | `operator` or `admin` | Adds a primary or a stub, then reads the list                                               |
| `PUT /api/zones/{id}/import`          | `operator` or `admin` | With `name`, adds a zone from the file, with its `serial`. Without it, replaces the records |
| `POST /api/zones/{id}/records/import` | `operator` or `admin` | Adds the records of the file to the zone, then reads the zone and its records again         |

`POST /api/zones` now takes `kind`, `primaries` and `servers`:

- `kind` is `primary`, the default, or `stub`.
- A primary takes `name_server` and `addresses`, as in `01-zones.md`. A primary takes no `primaries`
  and no `servers`, not even an empty list.
- A stub takes `primaries` or `servers`, never both, and never an empty list. A stub takes no
  `name_server` and no `addresses`, not even an empty list.
- `primaries` holds one to eight addresses. An address without a port means port 53. A stub with
  `primaries` learns its servers from them.
- `servers` holds one to eight `NewStubServer` items: a `name` and its `addresses`. A static stub
  keeps them in its `records.zone`.
- A server inside the zone takes one to eight `addresses`. A server outside the zone takes none, and
  the server refuses one with an address. Its address comes from a lookup.
- The server refuses a static stub only where no server is reachable. Beside a reachable server, a
  server inside the zone with no address gives a warning in the log alone. `Applied` does not carry
  it. So the console refuses such a server before the send.
- Each name is absolute. So `dc1` is the name `dc1.`, and not a server inside `corp.example`.
- The body is 16 KiB at most (413 `body-too-large`). A 422 `invalid-zone` names a body that the
  server cannot use. A 409 `zone-exists` names an id in use.

`PUT /api/zones/{id}/import` takes the text of a master file as `text/plain`:

- With the query `name`, it makes the primary zone `id` at that apex, in one revision. Its
  `zone.toml` takes the kind `primary`, and its `records.zone` takes the text. A 409 `zone-exists`
  names an id in use, also the id of a stub.
- The query `serial` goes with `name` alone: `increment`, `unixtime` or `date`. The new
  `zone.toml` takes it as its `serial`, and the SOA of the text keeps its serial until the first
  change. A 400 names a `serial` that is no scheme, or a `serial` without `name`. Without
  `serial`, the zone takes `zones.serial` of `server.toml`.
- Without `name`, the text replaces every record of the zone `id`. Every other master file of the
  zone goes, so a zone of several files becomes one `records.zone`. A 404 names an id with no
  primary zone, also the id of a stub.
- The text holds every record of the zone, the SOA and the NS set too. The server refuses an
  `$INCLUDE` line, because the file that it names is on another machine.
- `If-Match` is optional. The console sends the tag of the zone for a replace (ADR-029). It sends no
  `If-Match` for a new zone, because the list has no tag.
- The body is 16 MiB at most (413 `body-too-large`). The server reads it as UTF-8, and it answers
  400 for a body that is not UTF-8.
- The whole body must arrive within 10 seconds of the head (408 `body-too-slow`). 16 MiB needs about
  13.4 Mbit/s. A slow link to a TCP door does not reach that speed.
- A 503 `busy` says that another large import was in flight, and the server read nothing of this
  one. The user sends it again.
- A 422 `invalid-import` names a text that is no zone of this apex. Its `detail` often starts with
  the line, such as `line 7: an $INCLUDE names a file on the machine this zone came from`. A fault
  of the whole zone has no line. The problem has no `line` field for it. A 422 `invalid-zone` names
  a `name` that is no domain name.
- A frozen zone refuses a replace with 409 `zone-frozen`. A zone that takes dynamic updates refuses
  it with a 422.
- With a key, every request is a revision of its own, also the same text again. The console always
  sends a key (ADR-023). So a second replace with the same file makes a new revision with the same
  records.

`lib/api/zones.ts` gets two functions on the one route. Their names follow `addZone` and
`removeZone`. Each takes the guard of its rule, as those two do:

```ts
// Makes the primary zone `id` at the apex `name` of the query from the text
// of a master file, with the scheme `serial` of the query where it names one.
// The list has no tag, so the import sends a key and no If-Match.
export function importZone(
  id: string,
  query: NewImport,
  text: string,
  guard: KeyGuard,
  send?: typeof fetch,
): Promise<Result<Applied>>

// Replaces every record of the zone `id` with the text of a master file. It
// sends the tag of a read of the zone in If-Match.
export function replaceRecords(id: string, text: string, guard: Guard, send?: typeof fetch): Promise<Result<Applied>>
```

- `importZone` puts `name` in the query, and `serial` where the query names one. `NewImport` is
  the query type of the generated `ImportData`, with `name` required. `replaceRecords` sends no
  query. The SDK puts the id in the path with `encodeURIComponent`.
- Both send the string as plain text in UTF-8: the content type is `text/plain` with
  `charset=utf-8`. They call `import_` of the SDK, which sends the string as it is. The first
  design gave `request` an option `text`, and that function is gone (`07-server-state.md`).
- `addZone` stays as it is. `NewZone` of the OpenAPI document already holds `kind`, `primaries` and
  `servers`. `lib/api/zones.ts` adds the aliases `NewStubServer` and `NewZoneKind`, as
  `components["schemas"]["NewStubServer"]` and `components["schemas"]["NewZoneKind"]`.

These routes are not in the pages:

- `POST /api/zones/{id}/checkpoint` writes the journal of a zone into its `records.zone`. The server
  runs a checkpoint by itself at a limit of the journal. A zone without an update rule also gets a
  checkpoint five minutes after its last change. So a user waits five minutes at most. Today the
  console makes no such change. The record editor makes one, so the route can join the page of one
  zone with that editor. The other use of the route is the recovery of a zone that the server no
  longer binds to its files. That recovery also needs `tadoru zone journal cut` and `remake`, which
  have no route. So the recovery stays on the server.
- `dnssec` and `rebind_protection` of a stub. `POST /api/zones` does not take them. `PATCH
/api/zones/{id}` changes them, but no route reads them. A form with values that it cannot read
  shows the user wrong values (`01-zones.md`). `docs/99-reference/server-requests.md` has the
  request for the read.

## Design

### Why a zone file is not a TOML editor

ADR-008 keeps configuration out of text editors in the console. A zone file is not configuration. It
is the records of the zone, in the standard text of RFC 1035. The server parses the whole file,
tests it against the other zones, and refuses it whole with its line. The console does not edit the
text. It sends a file that the user chose, as the file is. The import writes `zone.toml` from the
defaults of the server and the serial scheme that the user chose, and the console never sends
TOML.

### The Add dialog

```
+--------------------------------------------------+
| Add a zone                                       |
|                                                  |
| Kind      [ Primary | Stub ]                     |
| Name      [home.arpa                    ]        |
| Id        [home-arpa                    ]        |
|                                                  |
| Records   (o) Start with an SOA and an NS record |
|           ( ) From a zone file                   |
|                                                  |
| Name server            [                    ]    |
| Addresses of the name server                     |
|                        [                    ]    |
|                                                  |
| Serial number scheme                             |
|           (o) The scheme of the DNS settings     |
|           ( ) increment                          |
|           ( ) unixtime                           |
|           ( ) date                               |
|                              [Cancel] [Add zone] |
+--------------------------------------------------+
```

The dialog stays one action, "Add zone", with one key rule and one outcome rule. The choices go
first, and the fields of the choice follow. A choice keeps the text of the fields that it hides, but
the body holds only the fields that show.

- Kind is a segmented control of two parts, "Primary" and "Stub". It is a `RadioGroup` of
  `components/ui/radio-group.tsx`, drawn as one bar of two equal parts, so the keys of a radio group
  work. A tab list is wrong here, because the choice is a value of the form and not a page.
- Name and Id come next, as in `01-zones.md`. Both kinds need them.
- For a primary, Records is a vertical radio group with two choices. They are "Start with an SOA and
  an NS record" and "From a zone file". The first shows Name server and its addresses, as now. The
  second shows the file field.
- For a primary, Serial number scheme follows, for both choices of Records. `01-zones.md`, "Add a
  zone", has the field.
- For a stub, Source is a vertical radio group with two choices: "Learned from its primaries" and
  "Servers that you list". Each choice has one line of help under it. The help of the second says
  that the server keeps the servers in the files of the zone. So the word "From its files" on the
  page of the zone matches what the user chose. The dialog names the choice by what the user does,
  and the page names it by where the servers are. The help takes that word as `{{word}}`, from
  `zones.stub.static`, so the two screens cannot drift apart.
- A vertical group fits long words on a phone. The bar of Kind fits two short words at 360 px.
- The form opens in the form drawer of ADR-049, 32rem wide from 768 px and from the bottom below,
  so the list stays in view beside it. Its fields scroll, and the buttons stay in view.
  `addEdited(draft)` says whether the form holds a change: each field that the user sees counts,
  the rows of the servers and a chosen file too, and a change that the user takes back does not.
  With a change, Cancel arms first. While the add is in flight, nothing closes the drawer, and
  Cancel is off. The back gesture of a phone still closes it. The add then runs to its outcome, a
  saved zone shows its toast, and the page keeps no pending key (`pendingAfterSend`). The add in
  flight belongs to `AddZoneDialog`, which stays on the page, so a drawer that opens again waits
  for the outcome before it sends.
- The default is Primary with "Start with an SOA and an NS record". So the form opens as the
  dialog did before.

`AddDraft` of `features/zones/add.ts` gets `kind`, `records`, `source`, `primaries` and `servers`. The
component keeps the chosen `File` apart from the draft, because a `File` is not text that a test can
compare. `addBody(draft)` gives the body of `POST /api/zones` for a primary with defaults and for a
stub. The body of a primary stays as it is today, with no `kind`, so the request of today does not
change. For an import, the component reads the file first. Then `importBody(draft, text)` gives
`{ id, name, text, serial? }`, which is the body that the key compares. So a new scheme gives a new
key. `importQuery(body)` gives the query `{ name, serial? }` of `importZone`.

### A stub that learns its servers

- Primaries: a text area, one address on each line. Help text: "One address on each line, such as
  192.168.1.2 or 192.168.1.2:5353. One to eight." `lines` of `features/zones/add.ts` gives the list.
- The body is `{ id, name, kind: "stub", primaries }`. The server tests each address and the count.

### A stub with servers that you list

```
| Source    ( ) Learned from its primaries         |
|           (o) Servers that you list              |
|                                                  |
| Server 1  [dc1.corp.example             ] [x]    |
|   Addresses                                      |
|           [10.0.0.53                    ]        |
| Server 2  [ns.elsewhere.example         ] [x]    |
|           [Add a server]                         |
```

- Each server is a row: Name, and Addresses under it where the name is inside the zone. The
  addresses are a text area, one address on each line. The row starts with one server.
- "Add a server" adds a row. At eight rows, the button goes. Each row has a remove button with the
  label "Remove server 2". With one row left, the button goes.
- `insideZone(name, apex)` in `features/zones/view.ts` gives true for the apex and for a name below it.
  The final dot of each name goes first. `needsAddresses` keeps its own rule of an empty name
  server, and calls `insideZone` for the rest.
- `serversBody(rows, apex)` drops each row with an empty name, and the addresses of a server outside
  the zone. The body is `{ id, name, kind: "stub", servers }`.
- `missingAddress(rows, apex)` gives the first row with a server inside the zone and no address, or
  `null`. It looks only at rows whose name is not empty after a trim, as `serversBody` does. The
  server takes such a server beside a reachable one, and only writes a warning in its log. So before
  the send, the dialog refuses it. The Addresses field of that row shows "dc1.corp.example is inside
  the zone, so it needs an address.", and takes the focus. The dialog sends nothing.
- A name of one label, such as `dc1`, is a name of its own at the root. The console sends what the
  user typed. `oneLabel(name, apex)` gives the name inside the zone to suggest, such as
  `dc1.corp.example`, and `null` for every other name. It gives `null` too while Name is empty. With
  a name to suggest, the row shows a hint in `ochre` under the name: "dc1 is a name of its own,
  outside the zone. For a server inside the zone, write dc1.corp.example." The hint does not stop
  the add.
- A note under Source gives the defaults of a new stub: "A new stub tests its answers with DNSSEC,
  and refuses answers with private addresses, such as 10.0.0.53. The console cannot change that yet.
  Change rebind_protection and dnssec in its zone.toml on the server." Both choices of Source show
  it. No route reads the two keys, so the console offers no field for them. The answers of a home
  domain controller hold private addresses, so the user needs this fact before the first question
  fails.

### A primary from a zone file

```
| Records   ( ) Start with an SOA and an NS record |
|           (o) From a zone file                   |
|                                                  |
| Zone file [Choose a file] home.arpa.zone, 12 KiB |
|           A master file with every record of the |
|           zone, the SOA and NS records too.      |
|           16 MiB at most.                        |
```

- The field is `FileField` of `components/forms/file-field.tsx`, in the core since 07.03 task 2
  (ADR-048.3), because the upload and the import of the blocking lists use it too. The dialog
  gives its label, its help, its bound and its error. `fileProblem(error, file, lang)` of
  `features/zones/import.ts` gives the words of the error, with the name and the size of the file.
- The field is a `Button`, "Choose a file", that opens an `<input type="file">`. The input is
  visually hidden, so the button carries the focus ring of the console. The input has no `accept`
  filter, because zone files have many names, such as `db.home` and `home.arpa.zone`.
- After the choice, the field shows the name of the file and its size. The button points to that
  line with `aria-describedby`, so a screen reader reads the chosen file with the button.
- Each error of the field is a line under it with `role="alert"`. The four errors are no file, a
  file too large, a file that is not UTF-8 text, and a file that the browser cannot read. With each
  error, the focus goes to the button.
- The dialog has no text area to paste into. A text area of a large zone is slow in the browser. It
  can also change the tabs and the line ends of the file.
- Before it reads the file, the dialog tests its size with `File.size`.
  `fileTooLarge(size, maxBytes)` of `lib/file-text.ts` gives true over the bound, here
  `IMPORT_LIMIT` of `features/zones/import.ts` (16 MiB, 16,777,216 bytes). Then the field says "home.arpa.zone is
  20.3 MiB. The server takes a zone file of 16 MiB at most." The dialog sends nothing.
- The dialog reads the file with `File.arrayBuffer()` at the click of "Add zone".
  `fileText(file, maxBytes)` of `lib/file-text.ts` runs the three tests in order: no file, too
  large, then the read. It decodes the file with `TextDecoder("utf-8", { fatal: true })`, which
  also drops a byte order mark. It gives `{ ok: true, text }` or `{ ok: false, error }`.
  `importText(file)` gives it the bound of a zone file. The dialog sets its busy state before the
  read, so Cancel and a second click do nothing while it runs. A file that is not UTF-8 gives
  `notText`, and the field says "home.arpa.zone is not UTF-8 text. Save it as UTF-8, then choose it
  again." A file that moved gives "The browser cannot read home.arpa.zone. Choose it again."
- A click of "Add zone" with no file shows "Choose a zone file." under the field.
- The browser reads the file, and the component gives the string to `importZone`. No other code
  sends it. The console sends the bytes of the file to its own server alone, as the page sends every
  request.
- `nameFromFile(fileName)` fills Name from a file name that ends with `.zone`, such as
  `home.arpa.zone`, which "Download zone file" saves. Name then fills Id, as it does as the user
  types. A name that the user typed stays. Another file name fills nothing.
- The send is `importZone(id, importQuery(body), text, { idempotencyKey })`, through `sendKeyed`
  with no `etag`.
  A resend after a lost answer sends the same text with the same key.
- The import sends the serial scheme of the panel in the query `serial`, and no `serial` for "The
  scheme of the DNS settings". The server writes it into the `zone.toml` of the new zone, and the
  SOA of the file keeps its serial until the first change. `01-zones.md`, "Add a zone", has the
  field. A `PATCH` of `serial` after the add is a later feature, because no route reads the key.
- `fileSize(bytes, lang)` of `lib/file-text.ts` gives the size in KiB or MiB, with one decimal at
  any size, by `Intl.NumberFormat`. A file under 1 KiB shows its bytes, such as "6 B", and never
  "0 KiB". The units match the limit of the server. `fileValues(file, lang, maxBytes)` gives the
  name and the size to the line of the field and to its errors. It rounds up the size of a file
  over the bound, so a file one byte over 16 MiB reads "16.1 MiB" and never "16 MiB".
- The key of the add holds the text of the file, so a resend of the same file keeps its key. The
  dialog drops the slot `add:` at its close. So the text does not stay in memory.

### The outcome of an add

An add from a zone file is the action `add`, as the other two forms are. So it keeps the slot `add:`
of `ZonePending`, and `zoneOutcome` and `fieldOfZoneProblem` give the same results. The key compares
the whole body, so a change of kind, of a field or of the file gives a new key.

| Answer                               | What the dialog shows                                          |
| ------------------------------------ | -------------------------------------------------------------- |
| 409 `zone-exists`                    | The words of the server under Id                               |
| 422 `invalid-zone` or `new-zone`     | The words of the server above the fields                       |
| 422 `invalid-import`                 | "home.arpa.zone: line 7: ..." above the fields                 |
| 413, 408 `body-too-slow`, 503 `busy` | The words of the server above the fields                       |
| `unknown`                            | The line `zones.addUnknown`. The same click sends the same key |
| `saved`                              | The toast "Zone home.arpa added", and the list reads again     |

- `importProblem(problem, fileName)` in `features/zones/import.ts` gives the line of a refusal of an
  import. For `invalid-import`, it is the name of the file, a colon, and the `detail` of the server.
  Every other problem keeps its own words. The console does not parse the line number out of
  `detail`. The file name in front is data that the console joins to the line of the server. It is
  not a word of the screen, so it has no key.
- A 408 shows the words of the server. `manual/zones.md` says to run `tadoru zone import` on the
  server for a large file over a slow link.
- A stub and a primary with defaults keep the outcomes of `01-zones.md`.

### Replace the records of a zone

```
+--------------------------------------------------+
| Replace the records of home.arpa?                |
|                                                  |
| The server deletes every record of home.arpa,    |
| and serves the records of the file in their      |
| place. A record that the file does not hold is   |
| gone, also a record that is off. The serial      |
| comes from the file.                             |
| [Download zone file] Download the zone file      |
| first to keep a copy.                            |
|                                                  |
| Zone file [Choose a file] home.arpa.zone, 12 KiB |
|                       [Cancel] [Replace records] |
+--------------------------------------------------+
```

- "Replace records from a file" is in the menu of the page of one zone, after "Freeze" and before
  "Remove zone". It is not in the menu of a row of the list. A replace needs the tag of a read of
  the zone, and the user sees the records on the page before replacing them.
- `zoneMenu` gives `replace` for a primary in the state `static`, for an `operator` or an `admin`. A
  zone that is off gets it too, because the server imports into a zone that is off. The zone then
  stays off with its new records. A frozen zone has no `replace`. Its menu already shows the line
  "Thaw the zone first.", and the server refuses the import with 409 `zone-frozen`.
- A zone in the state `dynamic` takes dynamic updates, so it has no `replace`. Its journal holds
  records that its files lack, and the server refuses an import with a 422. A freeze does not help,
  because a frozen zone refuses the import too. So `zoneMenu` gives `updatesOnServer` in its place.
  It is a disabled line, as "Thaw the zone first." is. Its words are "Takes updates: replace its
  records on the server." The way is on the server: freeze the zone, copy the file to its
  `records.zone`, and thaw it. `manual/zones.md` says so.
- The form is `features/zones/replace-dialog.tsx`, in the form drawer of ADR-049, beside the
  records of the page. A chosen file is its change, so Cancel arms first. While the file is read
  or sent, nothing closes the drawer, and Cancel is off. The back gesture of a phone still closes
  it: the replace runs to its outcome, a saved replace shows its toast, and the page keeps no
  pending key. The armed Cancel keeps the outline with red text, because the action of the form is
  destructive (ADR-049). It names what goes, as the design system asks
  of a destructive question. It holds `FileField` of `components/forms/file-field.tsx`, the file
  field of the Add dialog, with the same tests of size and text. The action is "Replace
  records", with the `destructive` variant of the button. The menu item "Replace records from a
  file" has the `destructive` variant too, as "Remove zone" has. Both lead to a question that
  removes records.
- "Download zone file" in the dialog saves the export, as the button of the page does. So the user
  keeps a copy of the records before they go.
- The send is `replaceRecords(id, text, { ifMatch, idempotencyKey })`, with the tag of the read of
  the page. A read with no tag fails the replace with the `failed` toast, as "Turn off" does, and
  the dialog stays open.
- A zone without an update rule can take a change, such as a TXT record of an ACME challenge. For
  five minutes after that change, the server refuses the replace with a 422, and its words say to
  wait. The dialog shows those words.

`ZoneAction` gets `replace`, and `features/zones/use-zone-change.ts` keeps one pending key for the replace of
each zone. In `features/zones/outcome.ts`, `refused()` gives `form` for `replace`, as it does for an add
and a thaw. `failed()` gives "Thaw the zone first." for a 409 `zone-frozen` of a `replace`, as it
does for a turn and a removal.

The `dialog` step of `PageStep` in `features/zones/change.ts` becomes this:

```ts
// The words of the server in the Thaw or the Replace dialog, or a line of the
// console there. With `reload`, the zone reads again while the dialog stays.
| { kind: "dialog"; problem: Problem | null; line: "unknown" | "stale" | null; reload: boolean }
```

A thaw gives `line: "unknown"` where it gave `unknown: true`, and `reload: false`.
`pageStep("replace", outcome, name)` follows the thaw in each row but two:

- A 409 `stale-revision` gives `{ kind: "dialog", problem: null, line: "stale", reload: true }`. A
  thaw never meets it, because a thaw sends no tag.
- A 409 `zone-frozen` gives the toast "Thaw the zone first." with a read again. A thaw gets the info
  toast of another change instead, because a frozen zone is what a thaw expects.

The table of a replace:

| Answer               | What the page shows                                                                                                           |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `saved`              | The toast "Records of home.arpa replaced", with a link to the revision in History. The zone and its records read again        |
| 409 `stale-revision` | The dialog stays open with its file and shows `zones.replaceStale`. The zone reads again, so the next click sends the new tag |
| 409 `zone-frozen`    | The toast "Thaw the zone first.", and the zone reads again                                                                    |
| 404                  | The toast "home.arpa is gone. Another change removed it.", and the list                                                       |
| 422                  | `importProblem` in the dialog. The zone stays as it was                                                                       |
| `unknown`            | The line `zones.replaceUnknown` in the dialog. The same click sends the same key                                              |
| 413, 408, 503 `busy` | The `failed` toast with the words of the server. The dialog stays open with its file                                          |
| `failed`             | The `failed` toast with the words of the server. The dialog stays open with its file                                          |

A stale tag of a removal closes its question (`01-zones.md`). A replace keeps its dialog open
instead, because the user chose a file, and a closed dialog loses it. The line says what changed,
and the user decides whether to send the file again. The lines `zones.replaceStale` and
`zones.replaceUnknown` take the focus, as the words of the server do.

The import changes the records, and so the records table starts again from its first page. The
paging of `features/zones/paging.ts` already does that after the read again.

### Import records into a zone

Server feature 11.01 (task 24) adds `POST /api/zones/{id}/records/import`. It merges the records of
a zone file into a zone that exists, as one change of the records of the zone. It does not make a
revision, as `PUT /api/zones/{id}/import` does. ADR-075 holds the rules of this section.

The route:

- The body is the text of a zone file, read as UTF-8, with the apex of the zone as its origin. So
  `www` is `www.home.arpa.`, and `$TTL` and `$ORIGIN` work. An `$INCLUDE` line is refused. The body
  is 1 MiB at most. The file holds 10,000 records at most, the skipped ones counted. One change holds at most 10,000 records, the SOA before and after it included. So a file of
  plain records adds 9,998 at most (`change-too-large`). So the help says "about 10,000".
- Each record of the file is an add, with the TTL that the file gives it: its own, that of `$TTL`, or
  the last one stated. A record with no TTL is refused.
- The server skips each SOA record of the file, because the zone keeps its own SOA. The serial moves
  by the serial number scheme of the zone. The server also skips each record that is off in the
  file. The answer counts both as `skipped`.
- The query `replace` is `false` by default. Without it, an add to a name and type that the zone
  serves must have the TTL of those records (`lifetime-differs`). A record that the zone serves
  already keeps its comment and expiry time.
- With `replace=true`, each name and type of a record of the file that is not skipped ends as the
  file states it. Its served records
  that the file does not hold leave, and the set takes the TTL, the comments and the expiry times of
  the file. Its records that are off stay off. A name and type that the file does not hold keeps
  its records.
- A zone that takes updates takes the merge too, because the merge goes through the journal. A
  zone that is off (409 `zone-off`) or frozen (409 `zone-frozen`) refuses it.
- `Idempotency-Key` is required. `If-Match` takes the version of the records, as the save of the
  draft does. The server names the merge by the id, `replace` and the text. The same key with the
  same request gets the first answer for 24 hours.
- The answer is `RecordsImported`: `result` (`applied` or `unchanged`), `serial`, `version`, and the
  counts `added`, `removed`, `in_effect` and `skipped`. Its ETag is the new version of the records.
- A refusal of a record of the file has `list` `file`, the `line` where the record starts, and the
  `excerpt` of that line.

```
+--------------------------------------------------+
| Import records into home.arpa                    |
| The server adds the records of a zone file to    |
| home.arpa, as one change of its records.         |
|                                                  |
| Zone file [Choose a file] hosts.zone, 2.1 KiB    |
|           A text file of records, such as the    |
|           line nas 300 IN A 192.168.1.10. ...    |
|                                                  |
| [ ] Replace the records of each name and type    |
|     in the file                                  |
|     The records of each name and type in the     |
|     file that the zone serves now leave. ...     |
|                                                  |
|                       [Cancel] [Review and save] |
+--------------------------------------------------+
```

The place on the page:

- "Import records from a file" is an item of the menu of the page of one zone. It comes after
  "Freeze", and before "Replace records from a file" or the line "Takes updates: replace its
  records on the server.".
- `zoneMenu` gives `importRecords` where `canChangeRecords` holds: a primary zone that is on and not
  frozen, for an `operator` or an `admin`. A zone that takes updates gets it too. A zone that is off
  gets none, because the server refuses the merge. Its page already shows "Turn the zone on to
  change its records.". A frozen zone, a stub and a `viewer` get none.
- The item has the plain style, not the `destructive` one, because the import adds records by
  default.
- The item is off from the click of "Import records" to the outcome, as the other items are while
  a change of the page runs. So no answer comes to a form that the user opened again.
- A zone that froze, went off or lost the right of the user closes the drawer (`importOpen`). So
  the drawer does not open by itself after a later Thaw or Turn on.
- The item is in the menu, not in the header. The header already holds "Add record", "Download zone
  file" and "Read again". A fourth button wraps the header at 360 px, and an import is rarer than an
  add.
- The console ships with its server (ADR-071), so the item checks no route in the OpenAPI document.

The form:

- It is `features/zones/records-import-form.tsx`, in the form drawer of ADR-049, beside the records.
  Its title is "Import records into home.arpa", and its description says what the import does.
- First comes the line of a wait, in `ochre`, where `importWaits(count, saving, records)` gives one,
  as ADR-069.4 does for the upload of a list. `records` is the state of the read of the records:
  `ready` with its tag, `reading`, or `failed`. "Review and save" is off while a line shows, and so
  is "Import records" in the review. The import waits:
  - while the draft of the records holds a change: `zones.importRecords.waitsDraft`. The merge moves
    the version of the records. The save of the draft then gets 409 `version-moved`, and the lines
    that the review of the draft shows as removed are stale.
  - while the save of the draft runs: `zones.importRecords.waitsSave`.
  - while the records read, also the read again after a 409 `version-moved`, and while the page
    has no tag of the records: `zones.importRecords.waitsRead`.
  - after a read of the records that failed: `zones.importRecords.waitsReadFailed`, with "Read
    again" (`settings.readAgain`) beside it, which reads the records again. The form keeps the file.
    The review has no slot for a button, so its line names no button that it does not show
    (decision 566). `reviewWaits` gives `zones.importRecords.waitsReadFailedReview` there, which
    says to go back and read the records again.
- "Zone file" is `FileField` of `components/forms/file-field.tsx`, with the bound
  `RECORDS_IMPORT_LIMIT` of `features/zones/records-import.ts`, 1 MiB (1,048,576 bytes). The tests
  of size and text are those of the Add dialog, through `fileText` of `lib/file-text.ts`. A file
  over the bound gives `zones.importRecords.tooLarge`, which names 1 MiB. The other errors keep
  `zones.file.needed`, `zones.file.notText` and `zones.file.unread`. `fileProblem` of
  `features/zones/import.ts` takes the bound and the key of a file too large, so both fields share
  it.
- The box "Replace the records of each name and type in the file" comes under the file field, with
  its help under it. It starts off. With the box on, the line `zones.replaceCopy` and "Download zone
  file" show under the help, as in the Replace panel. So the user can keep a copy.
- The form holds a change where a file is chosen or the box is on, so Cancel arms first (ADR-049.4).
  The armed Cancel is the plain "Discard changes" in the destructive style, because the action of
  the form is "Review and save", which removes nothing.
- "Review and save" (`settings.review`) reads the file and shows the review in the same drawer
  (`writeView` of `lib/drafts/write.ts`). The title then reads "Review your changes". While the
  file is read, nothing closes the drawer, and a second click does nothing.

The review:

```
+--------------------------------------------------+
| Review your changes                              |
|                                                  |
| +----------------------------------------------+ |
| | Import the records of hosts.zone into        | |
| | home.arpa                                    | |
| |   File                   hosts.zone, 2.1 KiB | |
| |   Records that the zone  Stay. The file adds | |
| |   has                    to them.            | |
| |   Records in the zone    14, 1 off           | |
| |   Serial now             2026102103          | |
| | The server reads the file, and checks each   | |
| | record against the zone. ...                 | |
| +----------------------------------------------+ |
|                          [Back] [Import records] |
+--------------------------------------------------+
```

- It is `WriteReview` of `components/forms/write-review.tsx`, from the form (ADR-069.2), with the
  order of `ListsReview`. A refusal that names no record of the file comes first. The line of a
  stale read or of an unknown outcome follows, in `ochre`. The change comes last.
- The line of the change is `zones.importRecords.reviewLine`, or
  `zones.importRecords.reviewLineReplace` with the box on. Each names the file and the zone.
- The facts under it, each with its label:
  - "File": the name and the size of the file, such as "hosts.zone, 2.1 KiB".
  - "Records that the zone has": "Stay. The file adds to them." without the box, and
    "Leave at each name and type that the file adds to." with it.
  - "Records in the zone now": the count of the read of the zone, such as "14, 1 off", as the list
    gives it. The fact goes where the read has no count.
  - "Serial now": the serial of the read of the zone.
- Two lines follow the facts. `zones.importRecords.reviewHelp` says that the server reads the file,
  skips its SOA and its records that are off, and moves the serial by the scheme of the zone. Then
  `zones.importRecords.keepHelp` or `zones.importRecords.replaceHelp` says what happens to the
  records that the zone has.
- The review does not list the records of the file. The console has no reader of zone files, with
  `$TTL`, `$ORIGIN`, a record over several lines in parentheses, and escapes. The server owns that
  reader, and the route has no dry run. A count of the lines of the text is wrong for a record
  over several lines. So the review gives the facts that the page knows, and the answer gives the
  counts. The review shows no line about a check (ADR-036.6).
- The button is "Import records" (`zones.importRecords.action`). It has the `destructive` style
  with the box on. "Back" goes back to the form, with the file and the box as they were.
- While the import sends, the button says "Saving", "Back" is off, and nothing but the back
  gesture of a phone closes the drawer. The import then runs to its outcome, and a toast still
  shows.
- `importReview(file, replace, zone, lang)` of `features/zones/records-import.ts` gives the line,
  the facts and the two lines.

The request:

- `importRecords(id, text, replace, guard)` in `lib/api/zones.ts` calls `merge` of the SDK. It sends
  the query `replace` as `true` or `false`, the text as `text/plain; charset=utf-8`, the key, and the
  version of the records in `If-Match`. It answers `Result<RecordsImported>`.
- The send goes through `sendKeyed` with the tag of the first page of the records, as the save of
  the draft does. So a change of another session since the read is a 409 `version-moved`.
- The pending identity of the key is `{ replace, digest }`, where `digest` is the SHA-256 of the
  text in hex (`importIdentity`, through `crypto.subtle`). So the page keeps no text of a file
  after its drawer closes. A browser on plain HTTP from another host has no `crypto.subtle`. There
  the digest is a 64-bit FNV-1a of the text with its length. A clash of two files there fails
  safe, because the server refuses a key that it knows with another body (422 `key-reused`).
- `importSend(pending, identity, tag, serial)` gives the next send. The page keeps one pending
  import for each identity until its outcome is known, so a send of another file never drops the
  key of a file sent before it. A send of a pending identity keeps the key, the tag and the serial
  of its first try, as ADR-072 says of the upload. A send of another identity takes a new key, the
  tag of the last read and the serial of the read of the zone. `importsAfter` keeps or drops the
  send after its outcome.
- After an outcome, the key follows the rule of a records change, `recordsPendingAfter` (ADR-038),
  not ADR-069.3. The server keeps a refusal of the zone under the key. A refusal of the file alone
  is kept nowhere (`manual/api.md`), and so is an answer with a status of `KEPT_NOWHERE`. So the key
  stays after no answer, an abort, and a 408, 429 or 503. Every other answer settles it, and so does
  a 503 `recovery-owed`. `recordsPendingAfter` takes the type of its pending send as a parameter,
  so the import uses it with its own.
- The page keeps the pending keys, not the drawer, so a close of the drawer keeps them (ADR-069.3).
  After no answer, the first try can land later. A new key with the newest tag can then, with the
  box on, remove a record that another session added since the first try. The first key with the
  first tag gets the first outcome, or a 409 `version-moved` where the first try did not land. A
  key goes at a known outcome. Every key goes at a move to another page.
- The send never fails in silence. Where the browser cannot make the digest, or any other defect
  stops the send before the request, the `failed` toast says `zones.importRecords.failedStart`.
- The import is the mutation `recordsImport(id)` of `features/zones/reads.ts`. After each outcome
  but an abort and a 404, it reads the zone, the list and the first page of the records again. The
  save of the draft does the same. The line about a move of the records goes. The mutation lets its
  variables go after the outcome, so the text does not stay in the cache.

The answers. `importStep(outcome, name, open)` of `features/zones/records-import.ts` gives what
the page does, and `importPhrase(answer, name, file, replace, serial)` gives the toast. `open` says
whether the drawer is still open. `serial` is the serial of the read of the zone at the first try
of the send. A replay after no answer can come after a read that shows the new serial already. The
serial of that read then says, by mistake, that the serial stays.

| Answer                                                            | What the page shows                                                                                                     |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| 200 `applied`                                                     | The drawer closes. The toast "Records imported into home.arpa, serial 2026102104", with the counts under it             |
| 200 `applied` with the serial of the read                         | The same, with the title "Records imported into home.arpa. The serial stays at 2026102103."                             |
| 200 `unchanged` with `in_effect` more than 0                      | The drawer closes. The info toast "home.arpa holds every record of hosts.zone already. Nothing changed."                |
| 200 `unchanged` with `in_effect` 0                                | The drawer closes. The info toast "Nothing changed in home.arpa.", with the skipped count under it                      |
| 422 or 413 with `list` `file`                                     | The review stays. The words of the server, with the line of the file, under the change. "Back" puts them under the file |
| 422 `invalid-import`, 413 `too-many-records` or `body-too-large`  | The same, without the line where the server gives none                                                                  |
| 422 of a rule with no line, such as `change-too-large`            | The same, without the line                                                                                              |
| 400 `unreadable-body`                                             | The review stays. The words of the server under the change. "Back" puts them under the file                             |
| 400 `bad-request`, 422 `key-reused`                               | The review stays, with the words of the server above the change                                                         |
| 409 `version-moved`                                               | The review stays with the line `zones.importRecords.stale`. The records read again. The next click sends a new key      |
| 409 `zone-frozen`                                                 | The drawer closes. The toast "Thaw the zone first.", and the zone reads again                                           |
| 409 `zone-off`, `zone-listed`, `journal-lost`                     | The drawer closes. The `failed` toast with the words of the server, and the zone reads again                            |
| 404                                                               | The toast "home.arpa is gone. Another change removed it.", and the page goes to the list                                |
| 500 `not-in-journal`, `unknown`, `append-refused`, `unreplayable` | The review stays, with the words of the server above the change. The records read again. The next click sends a new key |
| 503 `recovery-owed`                                               | The review stays, with the words of the server above the change. The next click sends a new key                         |
| 408, 429, every other 503                                         | The review stays, with the words of the server above the change. The next click sends the same key                      |
| Every other failure                                               | The review stays, with the words of the server above the change                                                         |
| No answer after the resends of `sendKeyed`                        | The review stays with the line `zones.importRecords.unknown`. The next click sends the same key                         |

- A change of the TTL, the comments or the expiry times alone, with the box on, is `applied` with
  `added` 0 and `removed` 0. Where only comments and expiry times change, the serial stays, as for
  a change of notes in the draft. So the toast compares the serial of the answer with the serial
  of the read, as `savedStep` does with `zones.edit.savedSameSerial`.
- Where the back gesture of a phone closed the drawer during the send, a row where the review
  stays gives a toast in its place. A refusal and a stale read give the `failed` toast with the
  words of the server. No answer gives the `failed` toast `zones.importRecords.unknownClosed`, which
  says to open the import again with the same file and box.
  The key follows the same rule, so the next import of the same file sends the same key.
- The toast of an `applied` import has the counts under its title, one sentence each: "Added: 2.",
  "Removed: 1." with the box on, "Already in the zone: 5.", and "Skipped: 1, each an SOA record or
  a record that is off." where `skipped` is more than 0. The toast of an `unchanged` import has the
  skipped count alone, where it is more than 0. The counts are sentences with a label, so the toast
  needs no plural forms and no list joined with dots.
- A refusal of a record of the file shows the place under the words of the server: "Line" with the
  number, and "Text of the line" with the excerpt in the mono face. `fileLine(problem)` gives the two,
  or null where the problem has no `list` `file`. The console puts no line number into a sentence,
  because the words of the server can hold it too.
- `importStep` takes the problem of a file as `field`, so `WriteReview` shows it under the change.
  After "Back", the form shows the same words under "Zone file", and the focus moves to them. A new
  file clears them.
- The line of a stale read and the line of no answer take the focus, as `WriteReview` does with a
  notice.

The phone:

- The drawer rises from the bottom, and only its fields scroll. The help of the box wraps under it.
- The facts of the review keep their two columns, as on the Blocklists page. A long file name
  breaks inside its value.

### Words on the screen

These keys are new. The keys of `01-zones.md` stay as they are. Kind reuses `zones.kind`,
`zones.kindWord.primary` and `zones.kindWord.stub`. Source reuses `zones.stub.source` and
`zones.stub.learned`. Records reuses `zones.records`. Primaries reuses `zones.stub.primaries`.

| Key                                         | Text                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.fromDefaults`                        | Start with an SOA and an NS record                                                                                                                                                                                                                                                                                                                  |
| `zones.fromFile`                            | From a zone file                                                                                                                                                                                                                                                                                                                                    |
| `zones.stub.listed`                         | Servers that you list                                                                                                                                                                                                                                                                                                                               |
| `zones.stub.listedHelp`                     | This server keeps the servers in the files of the zone. The page of the zone then says "{{word}}".                                                                                                                                                                                                                                                  |
| `zones.stub.defaults`                       | A new stub tests its answers with DNSSEC, and refuses answers with private addresses, such as 10.0.0.53. The console cannot change that yet. Change rebind_protection and dnssec in its zone.toml on the server.                                                                                                                                    |
| `zones.stub.primariesHelp`                  | One address on each line, such as 192.168.1.2 or 192.168.1.2:5353. One to eight.                                                                                                                                                                                                                                                                    |
| `zones.stub.server`                         | Server {{number}}                                                                                                                                                                                                                                                                                                                                   |
| `zones.stub.serverHelp`                     | The full name, such as dc1.corp.example.                                                                                                                                                                                                                                                                                                            |
| `zones.stub.serverAddresses`                | Addresses                                                                                                                                                                                                                                                                                                                                           |
| `zones.stub.addressesHelp`                  | One address on each line, such as 10.0.0.53. No port.                                                                                                                                                                                                                                                                                               |
| `zones.stub.needsAddress`                   | {{name}} is inside the zone, so it needs an address.                                                                                                                                                                                                                                                                                                |
| `zones.stub.oneLabel`                       | {{name}} is a name of its own, outside the zone. For a server inside the zone, write {{inside}}.                                                                                                                                                                                                                                                    |
| `zones.stub.addServer`                      | Add a server                                                                                                                                                                                                                                                                                                                                        |
| `zones.stub.removeServer`                   | Remove server {{number}}                                                                                                                                                                                                                                                                                                                            |
| `zones.file.label`                          | Zone file                                                                                                                                                                                                                                                                                                                                           |
| `zones.file.needed`                         | Choose a zone file.                                                                                                                                                                                                                                                                                                                                 |
| `zones.file.tooLarge`                       | {{file}} is {{size}}. The server takes a zone file of 16 MiB at most.                                                                                                                                                                                                                                                                               |
| `zones.file.notText`                        | {{file}} is not UTF-8 text. Save it as UTF-8, then choose it again.                                                                                                                                                                                                                                                                                 |
| `zones.file.unread`                         | The browser cannot read {{file}}. Choose it again.                                                                                                                                                                                                                                                                                                  |
| `zones.replace`                             | Replace records from a file                                                                                                                                                                                                                                                                                                                         |
| `zones.updatesOnServer`                     | Takes updates: replace its records on the server.                                                                                                                                                                                                                                                                                                   |
| `zones.replaceTitle`                        | Replace the records of {{name}}?                                                                                                                                                                                                                                                                                                                    |
| `zones.replaceDescription`                  | The server deletes every record of {{name}}, and serves the records of the file in their place. A record that the file does not hold is gone, also a record that is off. The serial comes from the file.                                                                                                                                            |
| `zones.replaceCopy`                         | Download the zone file first to keep a copy.                                                                                                                                                                                                                                                                                                        |
| `zones.replaceAction`                       | Replace records                                                                                                                                                                                                                                                                                                                                     |
| `zones.replaced`                            | Records of {{name}} replaced                                                                                                                                                                                                                                                                                                                        |
| `zones.replaceStale`                        | {{name}} changed after the page read it. Look at its records, then click "Replace records" again.                                                                                                                                                                                                                                                   |
| `zones.replaceUnknown`                      | The server did not say whether it replaced the records. Click "Replace records" to ask again. The same request cannot apply twice.                                                                                                                                                                                                                  |
| `zones.importRecords.menu`                  | Import records from a file                                                                                                                                                                                                                                                                                                                          |
| `zones.importRecords.title`                 | Import records into {{name}}                                                                                                                                                                                                                                                                                                                        |
| `zones.importRecords.description`           | The server adds the records of a zone file to {{name}}, as one change of its records.                                                                                                                                                                                                                                                               |
| `zones.importRecords.fileHelp`              | A text file of records, such as the line nas 300 IN A 192.168.1.10. A name with no final dot is under the zone. 1 MiB and about 10,000 records at most.                                                                                                                                                                                             |
| `zones.importRecords.tooLarge`              | {{file}} is {{size}}. The server imports a file of 1 MiB at most.                                                                                                                                                                                                                                                                                   |
| `zones.importRecords.box`                   | Replace the records of each name and type in the file                                                                                                                                                                                                                                                                                               |
| `zones.importRecords.boxHelp`               | Without this box, the import only adds records, and each record of the zone keeps its TTL, comment and expiry time. With it, the zone keeps only the records of the file at each name and type that the file adds to. For example, with the line www 300 IN A 192.0.2.20 in the file, the other addresses of www go. Records that are off stay off. |
| `zones.importRecords.waitsDraft`            | Save or discard your changes to the records first. The import is a change of its own.                                                                                                                                                                                                                                                               |
| `zones.importRecords.waitsSave`             | Your changes to the records are being saved. Wait for the save to end.                                                                                                                                                                                                                                                                              |
| `zones.importRecords.waitsRead`             | The records are loading. Wait for them to show.                                                                                                                                                                                                                                                                                                     |
| `zones.importRecords.waitsReadFailed`       | The records did not load, so the import cannot start. Click "Read again".                                                                                                                                                                                                                                                                           |
| `zones.importRecords.waitsReadFailedReview` | The records did not load, so the import cannot start. Click "Back", then "Read again".                                                                                                                                                                                                                                                              |
| `zones.importRecords.reviewLine`            | Import the records of {{file}} into {{name}}                                                                                                                                                                                                                                                                                                        |
| `zones.importRecords.reviewLineReplace`     | Import the records of {{file}} into {{name}}, and replace each name and type that it holds                                                                                                                                                                                                                                                          |
| `zones.importRecords.file`                  | File                                                                                                                                                                                                                                                                                                                                                |
| `zones.importRecords.fileValue`             | {{file}}, {{size}}                                                                                                                                                                                                                                                                                                                                  |
| `zones.importRecords.same`                  | Records that the zone has                                                                                                                                                                                                                                                                                                                           |
| `zones.importRecords.sameKeep`              | Stay. The file adds to them.                                                                                                                                                                                                                                                                                                                        |
| `zones.importRecords.sameReplace`           | Leave at each name and type that the file adds to.                                                                                                                                                                                                                                                                                                  |
| `zones.importRecords.recordsNow`            | Records in the zone now                                                                                                                                                                                                                                                                                                                             |
| `zones.importRecords.serialNow`             | Serial now                                                                                                                                                                                                                                                                                                                                          |
| `zones.importRecords.reviewHelp`            | The server reads the file, and checks each record against the zone. The zone keeps its own SOA record, so the server skips the SOA of the file and each record that is off in it. The serial moves by the serial number scheme of the zone.                                                                                                         |
| `zones.importRecords.keepHelp`              | Each record of the file must have the TTL that the zone serves for its name and type. Else the server refuses the file. A record that the zone serves already keeps its comment and expiry time.                                                                                                                                                    |
| `zones.importRecords.replaceHelp`           | Each name and type that the file adds to keeps only the records of the file. They take the TTL, the comments and the expiry times of the file. Records that are off stay off. A name and type that the file does not add to keeps its records.                                                                                                      |
| `zones.importRecords.action`                | Import records                                                                                                                                                                                                                                                                                                                                      |
| `zones.importRecords.saved`                 | Records imported into {{name}}, serial {{serial}}                                                                                                                                                                                                                                                                                                   |
| `zones.importRecords.savedSameSerial`       | Records imported into {{name}}. The serial stays at {{serial}}.                                                                                                                                                                                                                                                                                     |
| `zones.importRecords.added`                 | Added: {{number}}.                                                                                                                                                                                                                                                                                                                                  |
| `zones.importRecords.removed`               | Removed: {{number}}.                                                                                                                                                                                                                                                                                                                                |
| `zones.importRecords.inEffect`              | Already in the zone: {{number}}.                                                                                                                                                                                                                                                                                                                    |
| `zones.importRecords.skipped`               | Skipped: {{number}}, each an SOA record or a record that is off.                                                                                                                                                                                                                                                                                    |
| `zones.importRecords.unchanged`             | {{name}} holds every record of {{file}} already. Nothing changed.                                                                                                                                                                                                                                                                                   |
| `zones.importRecords.nothingChanged`        | Nothing changed in {{name}}.                                                                                                                                                                                                                                                                                                                        |
| `zones.importRecords.line`                  | Line                                                                                                                                                                                                                                                                                                                                                |
| `zones.importRecords.excerpt`               | Text of the line                                                                                                                                                                                                                                                                                                                                    |
| `zones.importRecords.stale`                 | The records of {{name}} changed after the page read them. Look at them, then click "Import records" again.                                                                                                                                                                                                                                          |
| `zones.importRecords.unknown`               | The server did not say whether it imported the records. Click "Import records" to ask again. The same request cannot apply twice.                                                                                                                                                                                                                   |
| `zones.importRecords.unknownClosed`         | The server did not say whether it imported the records. Open "Import records from a file" again, with the same file and box, to ask again.                                                                                                                                                                                                          |
| `zones.importRecords.failedStart`           | The console did not send the import. Read the page again, then try again.                                                                                                                                                                                                                                                                           |

The button "Choose a file" and the line of the chosen file are the words of `FileField`:
`forms.file.choose` and `forms.file.chosen`, in the table of `01-foundation/04-feedback.md`.

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                      | Text                                                                                                                                                                                                                                                                         |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.stub.learnedHelp` | The primaries are the servers that hold the zone, such as the DNS servers of an office domain. This server asks them for the servers of the zone, and asks again at each refresh. For example, when the office adds a DNS server, this server learns it at the next refresh. |
| `zones.file.help`        | A zone file: a text file with every record of the zone, the SOA and NS records too, such as the line nas 300 IN A 192.168.1.10. 16 MiB at most.                                                                                                                              |

## Tasks

- [x] Add the Kind bar and a stub that learns its servers to the Add dialog: Source and Primaries.
      Extend `AddDraft` and `addBody`, and add the aliases `NewStubServer` and `NewZoneKind`, with
      their tests. Add the words, and extend `tests/features/zones/words.test.ts` to this table. Update
      `manual/zones.md`.
- [x] Turn Source into the choice of two sources: task 1 shows it as text, with one source.
      Add the rows of the servers of a static stub. Write `insideZone`, `oneLabel`, `serversBody`
      and `missingAddress`, with their tests. Update `manual/zones.md`.
- [x] Write the `text` option of `request`, and `importZone` and `replaceRecords` in
      `lib/api/zones.ts`, with their tests.
- [x] Add "From a zone file" to the Add dialog, with the shared field
      `features/zones/zone-file-field.tsx` and `features/zones/import.ts` (`fileTooLarge`, `zoneText`,
      `nameFromFile`, `fileSize`, `importProblem`), with their tests. Update `manual/zones.md`.
- [x] Prepare the page of one zone for the replace: the new `dialog` step of `PageStep`, `replace`
      in `outcome.ts` and in `pageStep`, and `replace` and `updatesOnServer` in `zoneMenu`. Adjust
      `features/zones/thaw-dialog.tsx` and `features/zones/use-zone-change.ts` to the new step, with their
      tests.
- [x] Add "Replace records from a file" to the page of one zone:
      `features/zones/replace-dialog.tsx` and the replace path of `features/zones/use-zone-change.ts`.
      Update `manual/zones.md`.
- [x] Check the three forms of an add and the replace in Chrome against a scratch Tadoru. Read
      `manual/zones.md` whole against the screens, and write what the check found under Testing.
- [x] Say what the primaries of a stub and a zone file are, with an example each (the
      maintainer, 2026-11-06, decision 241).
- [x] Write the rules of "Import records from a file", with no change on the screen (server 11.01
      task 24, decision 556). Write `importRecords` in `lib/api/zones.ts`, and
      `features/zones/records-import.ts`: `RECORDS_IMPORT_LIMIT`, `importWaits`, `importIdentity`,
      `importSend`, `importsAfter`, `reviewWaits`, `importOpen`, `importReview`, `importStep`,
      `importPhrase` and `fileLine`. Give `fileProblem`
      its bound and its key, and `recordsPendingAfter` the type of its pending send. Write their
      tests. About 250 lines.
- [ ] Add "Import records from a file" to the page of one zone: `importRecords` in `zoneMenu` and
      the menu, the mutation `recordsImport`, and the form and its review in
      `features/zones/records-import-form.tsx`. Add the words, the words test, and the item to the
      order of the menu in `01-zones.md`. Update `manual/zones.md` ("Change a zone"). Remove the row
      "An import of records into a zone that exists (11.01)" of
      `docs/99-reference/server-requests.md`. Check in Chrome against a scratch Tadoru, with
      screenshots before and after, in both themes and at 360 px. About 350 lines.

## Testing

- `tests/lib/api/zones.test.ts`: a text body goes as it is, as plain text in UTF-8. A JSON body
  still goes as JSON.
- `tests/lib/api/zones.test.ts`: `importZone` sends `PUT` with the id encoded in the path and `name`
  in the query, and `serial` beside it where the query names one. It sends a key and no
  `If-Match`. `replaceRecords` sends no query, and the tag in
  `If-Match`. Both send the forgery token and the text. A 409, a 413 and a 422 give the problem of
  the server.
- `tests/features/zones/view.test.ts`: `insideZone` of the apex, of `dc1.corp.example`, of
  `mycorp.example` and of names with and without a final dot. `needsAddresses` keeps its tests.
  `oneLabel` of `dc1` gives `dc1.corp.example`. `oneLabel` of `dc1.`, of `dc1.corp.example` and of
  `dc1` with an empty Name gives `null`. `zoneMenu` gives `replace` for a static primary, also one
  that is off, and for each writing role. It gives `updatesOnServer` for a dynamic zone. It gives
  neither for a frozen zone, a stub and a `viewer`.
- `tests/features/zones/add.test.ts`: the body of each kind. A stub has `kind`, and no `name_server` and
  no `addresses`. A learned stub has `primaries` alone, and a static stub has `servers` alone. A
  primary has no `kind`, as today. The fields that a choice hides stay out of the body.
  `serversBody` drops an empty row, and the addresses of a server outside the zone. It keeps the
  addresses of a server inside the zone. `missingAddress` gives the row of a server inside the zone
  with no address, also beside a reachable server. It gives `null` where each such server has one,
  for a blank row and for a row of spaces. A change of kind gives a new key.
- `tests/features/zones/import.test.ts`: `fileTooLarge` at 16 MiB and one byte over it.
  `nameFromFile` of `home.arpa.zone`, of `db.home` and of `.zone`. `importText` in its order.
  `fileProblem` with the size rounded up over 16 MiB. `importProblem` of an `invalid-import`, and of
  a 408 that keeps its words.
- `tests/lib/file-text.test.ts`, since 07.03 task 2: `fileText` of UTF-8 text, of text with a byte
  order mark, of bytes that are not UTF-8 and of a file that the browser cannot read. `fileSize` in
  B, in KiB, in MiB and rounded up over the bound. `fileValues` below, at and over the bound.
- `tests/features/zones/change.test.ts`: `pageStep("replace")` of each row of the table of a replace.
  `pageStep("thaw")` keeps its results, with `line` in place of `unknown`.
- `tests/features/zones/outcome.test.ts`: a 422 of a `replace` gives `form`, and a 409 `zone-frozen` of a
  `replace` gives "Thaw the zone first.".
- `tests/features/zones/words.test.ts`: holds `common.json` to the tables of `01-zones.md` and of this
  file. No key is in both tables.
- The import of records into a zone:
  - `tests/lib/api/zones.test.ts`: `importRecords` sends `POST` to
    `/api/zones/home-arpa/records/import` with `replace=false` or `replace=true` in the query, the
    text as `text/plain; charset=utf-8`, the key, the tag in `If-Match` and the forgery token. A
    200 gives `RecordsImported`, and a 422 gives `line`, `list` and `excerpt` in the problem.
  - `tests/features/zones/view.test.ts`: `zoneMenu` gives `importRecords` after `freeze` for a
    static and a dynamic primary that is on, for each writing role. It gives none for a zone that
    is off or frozen, a stub and a `viewer`.
  - `tests/features/zones/records-import.test.ts`: `importWaits` of a draft with a change, of a
    save that runs, of records that read, of a failed read, of no tag, and of none. `importReview`
    with and without the box, and without a count of records. `fileProblem` of a file one byte over
    1 MiB names 1 MiB. `importStep` of each row of the table of the answers, with the drawer open
    and closed. `importPhrase` of `applied` with and without the box, and with the serial of the read. Also
    with a skipped count of 0 and of 1, and of `unchanged` with and without records in effect.
    `fileLine` of a refusal with `list` `file`, of one without an excerpt, and of a refusal of a
    records change.
  - `importIdentity` gives the same digest for the same text and another for one more byte, with
    and without `crypto.subtle`. `importSend` of a pending import keeps its key, its first tag and
    its first serial after no answer, also with a newer tag. A new file or a new state of the box
    takes a new key and the newest tag. File A with no answer, then file B, then A again: A keeps
    its key and its first tag. A replay of an import that landed compares the serial of its first
    try. `reviewWaits` of a failed read, and `importOpen` of a zone that froze or went off.
  - `tests/features/zones/records-outcome.test.ts`: `recordsPendingAfter` of the identity of an
    import keeps the key after no answer and after a 503. It settles the key after a 422, a 409,
    a 500 `not-in-journal` and a 503 `recovery-owed`.
  - By hand, against a scratch Tadoru of server `main`: import a file of new hosts into a static
    zone and into a zone that takes updates. Import the file that "Download zone file" saved, and
    read the toast of `unchanged`. Import a file with another TTL for a served set, without and
    with the box. Import a file with a CNAME beside an A record, and read the line of the file.
    Make a change in a second tab, then import, and read the stale line. Add a record to the draft,
    and read the wait line. Look at the form and the review at 360 px and 1280 px, in both themes,
    and with the keyboard only.
- By hand, against a scratch Tadoru of contract 2:
  - Add a learned stub with two primaries. Add a static stub with one server inside the zone and one
    outside it. Add a stub with `dc1` as a server, and read the hint. Add a stub with a server
    inside the zone and no address, and read the refusal of the dialog. Add a stub with both rows
    empty, and read the refusal of the server.
  - Add a zone from the file that "Download zone file" saved, and from a file with an `$INCLUDE`
    line. Choose a file of 17 MiB, a file in UTF-16 and a file with CRLF line ends. Add a zone
    from a file with an id in use.
  - Replace the records of a static zone, then look at the records and at History. Replace from a
    second tab after a change in the first. Freeze the zone, and see that the item goes. Look at the
    menu of a zone with an update rule. Replace the records of a zone that is off.
  - Send a file of 15 MiB with the network throttled to 3G in Chrome DevTools, and read the 408.
  - Look at the dialogs at 360 px and wide, in both themes, and with the keyboard only. Tab and the
    arrow keys reach Kind, Records and Source.
- Task 7 checked the dialogs in headless Chrome against a scratch Tadoru of contract 2, with the
  content security policy of the build, and read `manual/zones.md` against the screens:
  - A learned stub with two primaries, a static stub with one server inside the zone and one
    outside it, and a stub with `dc1` and its hint were added. A server inside the zone with no
    address was refused in the dialog, with the focus on its Addresses. A stub with both rows
    empty got the refusal of the server above the fields.
  - A zone came from a file with LF line ends, and one from a file with CRLF line ends, each with
    the serial of its file. A file with an `$INCLUDE` line, a file of 17 MiB and a file in UTF-16
    were each refused with their line. An id in use went under Id.
  - A replace of a static zone gave its toast with "Show in History" and the new serial. A replace
    after another change kept the dialog and its file, read the zone again and focused the line.
    A zone that is off kept its state with its new records. A frozen zone offered no replace, and
    a zone with an update rule showed the disabled line.
  - A file of 3 MiB over a network held to about 90 KB per second ended in the 408 of the server
    above the fields, with the file kept.
  - With the keyboard alone, the dialog opened on "Primary", the right arrow chose "Stub", Tab
    reached Source, and the down arrow chose "Servers that you list".
  - The dialogs fit 360 px and 1280 px in both themes, and their fields scroll inside them.
  - The check found one defect: a file of a few bytes read as "0 KiB". The fix shows its bytes.
