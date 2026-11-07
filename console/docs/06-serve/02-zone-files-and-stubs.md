# Zone Files and Stub Zones

> This design is a draft for the review of the maintainer. It extends the pages of `01-zones.md`,
> and it reuses their code.

## What

"Add zone" makes three kinds of zone. The first is a primary zone with an SOA and an NS record. The
second is a primary zone from a zone file. The third is a stub zone. A zone file is the text of a
master file, such as the file that "Download zone file" saves. A stub zone sends the questions under
its name to other servers. On the page of one zone, "Replace records from a file" replaces every
record of the zone with the records of a zone file. An `operator` or an `admin` does each of these.
A `viewer` sees none of them.

## Why

Without this feature, a user moves a zone from another server with `tadoru zone import` on the
server. A user who restores a zone from a downloaded copy needs the server too. A user who sends the
names of an Active Directory domain to its domain controllers writes the `zone.toml` of a stub by
hand.

## Routes

Each route is on `main` of the server, in API contract 2.

| Route                        | Role                  | What the page does with the answer                                                          |
| ---------------------------- | --------------------- | ------------------------------------------------------------------------------------------- |
| `POST /api/zones`            | `operator` or `admin` | Adds a primary or a stub, then reads the list                                               |
| `PUT /api/zones/{id}/import` | `operator` or `admin` | With `name`, adds a zone from the file, with its `serial`. Without it, replaces the records |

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

### Words on the screen

These keys are new. The keys of `01-zones.md` stay as they are. Kind reuses `zones.kind`,
`zones.kindWord.primary` and `zones.kindWord.stub`. Source reuses `zones.stub.source` and
`zones.stub.learned`. Records reuses `zones.records`. Primaries reuses `zones.stub.primaries`.

| Key                          | Text                                                                                                                                                                                                             |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.fromDefaults`         | Start with an SOA and an NS record                                                                                                                                                                               |
| `zones.fromFile`             | From a zone file                                                                                                                                                                                                 |
| `zones.stub.listed`          | Servers that you list                                                                                                                                                                                            |
| `zones.stub.listedHelp`      | This server keeps the servers in the files of the zone. The page of the zone then says "{{word}}".                                                                                                               |
| `zones.stub.defaults`        | A new stub tests its answers with DNSSEC, and refuses answers with private addresses, such as 10.0.0.53. The console cannot change that yet. Change rebind_protection and dnssec in its zone.toml on the server. |
| `zones.stub.primariesHelp`   | One address on each line, such as 192.168.1.2 or 192.168.1.2:5353. One to eight.                                                                                                                                 |
| `zones.stub.server`          | Server {{number}}                                                                                                                                                                                                |
| `zones.stub.serverHelp`      | The full name, such as dc1.corp.example.                                                                                                                                                                         |
| `zones.stub.serverAddresses` | Addresses                                                                                                                                                                                                        |
| `zones.stub.addressesHelp`   | One address on each line, such as 10.0.0.53. No port.                                                                                                                                                            |
| `zones.stub.needsAddress`    | {{name}} is inside the zone, so it needs an address.                                                                                                                                                             |
| `zones.stub.oneLabel`        | {{name}} is a name of its own, outside the zone. For a server inside the zone, write {{inside}}.                                                                                                                 |
| `zones.stub.addServer`       | Add a server                                                                                                                                                                                                     |
| `zones.stub.removeServer`    | Remove server {{number}}                                                                                                                                                                                         |
| `zones.file.label`           | Zone file                                                                                                                                                                                                        |
| `zones.file.needed`          | Choose a zone file.                                                                                                                                                                                              |
| `zones.file.tooLarge`        | {{file}} is {{size}}. The server takes a zone file of 16 MiB at most.                                                                                                                                            |
| `zones.file.notText`         | {{file}} is not UTF-8 text. Save it as UTF-8, then choose it again.                                                                                                                                              |
| `zones.file.unread`          | The browser cannot read {{file}}. Choose it again.                                                                                                                                                               |
| `zones.replace`              | Replace records from a file                                                                                                                                                                                      |
| `zones.updatesOnServer`      | Takes updates: replace its records on the server.                                                                                                                                                                |
| `zones.replaceTitle`         | Replace the records of {{name}}?                                                                                                                                                                                 |
| `zones.replaceDescription`   | The server deletes every record of {{name}}, and serves the records of the file in their place. A record that the file does not hold is gone, also a record that is off. The serial comes from the file.         |
| `zones.replaceCopy`          | Download the zone file first to keep a copy.                                                                                                                                                                     |
| `zones.replaceAction`        | Replace records                                                                                                                                                                                                  |
| `zones.replaced`             | Records of {{name}} replaced                                                                                                                                                                                     |
| `zones.replaceStale`         | {{name}} changed after the page read it. Look at its records, then click "Replace records" again.                                                                                                                |
| `zones.replaceUnknown`       | The server did not say whether it replaced the records. Click "Replace records" to ask again. The same request cannot apply twice.                                                                               |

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
