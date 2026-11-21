# Public Forwarders

"Add a public forwarder" fills the field "Forwarders" of the DNS page from a catalog of public DNS
services that the server knows. The same picker fills "Servers" of a forward by name. The catalog
comes with server feature 11.05, task 20, which is on the server main. "Decisions" at the end of
this file gives the three choices that Zeus, the main agent, made on 2026-11-07.

## What

The field "Forwarders" of the Resolving tab gets the button "Add a public forwarder". It opens a
picker in the form drawer. The picker lists the services of `GET /api/forwarders/catalog`. Each
service names its operator, what it filters and the transports that it offers. It also says
whether it checks DNSSEC, and whether it sends a part of the address of a device onward. The user
picks a service and a transport. The picker puts the entries of that transport into the field, in
the form of the transport, such as `tls://` or `https://`. The user saves through "Review and
save", as for every other change. A forward by name gets the same picker for its member "Servers"
(`to`).

## Why

Today a user who wants a public resolver finds its addresses on the site of its operator. For an
encrypted transport, the user also needs the name on its certificate and the form of the entry,
such as `tls://dns.example.net (192.0.2.1, 192.0.2.2)`. A typo gives a refusal, or a forwarder
that fails each query. The user also cannot see in the console what a service filters, or what it
keeps. The picker gives the entries as the server reads them, with the facts of each service.

## Routes

| Route                         | Role                  | What the page does with the answer                        |
| ----------------------------- | --------------------- | --------------------------------------------------------- |
| `GET /api/forwarders/catalog` | Any role              | Lists the services of the picker, and marks those in use  |
| `PATCH /api/server`           | `operator` or `admin` | Saves the field, as today, through the review list        |
| `POST /api/server/check`      | `operator` or `admin` | Checks the change as the review opens, as today (ADR-036) |

`GET /api/forwarders/catalog` comes with server feature 11.05, task 20. Task 19 writes its table,
`config::catalog::FORWARDERS`. Both are on the server main. `pnpm api:types` gives the generated
function `readForwarderCatalog` and the schema `ForwarderCatalogEntry`. `lib/api/forwarders.ts`
names them `readForwarderCatalog`, `ForwarderCatalog` and `ForwarderProfile`
(`06-typescript-style.md`, "Types").

Each profile of the answer holds these members (server `11-console-parity/05-resolver-and-forwarders.md`,
"A service profile"):

- `id`: a name of the profile, unique in the table, such as `quad9-secure`.
- `operator`: who runs it. `service`: the name of the service, as its operator writes it.
- `filters`: what it refuses to answer, a set of `malware`, `adult` and `ads`. Empty means none of
  them.
- `dnssec` and `ecs`: `yes`, `no` or `unknown`. `dnssec` says whether it checks DNSSEC.
  `ecs` says whether it sends EDNS Client Subnet onward. EDNS Client Subnet is a part of the
  address of the device in the question. `unknown` means that the evidence does not say.
- `entries`: for each transport that it offers, an object with `transport` and `entries`, the list
  of entries of `forwarders` that reaches it. A plain or `tcp://` service has one entry for each
  address. An encrypted one has one entry with its addresses, such as
  `tls://dns.quad9.net (9.9.9.9, 149.112.112.112)`.
- `privacy` and `homepage`: two `https` pages. `as_of`: the date of the read of the evidence, as
  `YYYY-MM-DD`.
- `in_use`: the transports whose entries the running revision holds already, in `forwarders` or in
  the `to` of one `[[forward]]`. The order does not count, and a part of the list is not in use.
- `needs`: `"socks5"` on the profile of the onion resolver, which server feature 12 of phase 18
  adds (11.08 task 16 before decision 830). The server reaches that service only through a SOCKS5 proxy, such as the SOCKS port
  of a Tor client.
- A mark of each profile that this node can reach now, such as `usable`. No server task makes it
  yet. Decision 360 asks for it, and the server chooses its name. The sixth row below names it.

The transports are the words of `transport` in `entries`, and of `in_use`. The schema
`ForwarderTransport` names them: `udp` for a plain entry, `tcp`, `tls`, `https`, `quic`, and `h3`
for DoH on HTTP/3, which server 11.05 task 21 added. Task 1 checked the first five against the
schema, and a test holds each word of the schema to the words of the console. A word that the
console does not know shows as the server writes it, with the description "A transport that this
console does not know.". The answer is the list of the profiles, with no
object around it.

The forms of an entry:

| Form        | Transport                                     | Server task        |
| ----------- | --------------------------------------------- | ------------------ |
| `192.0.2.1` | Plain DNS over UDP, and TCP for a long answer | On the server main |
| `tls://`    | DNS over TLS (DoT), port 853                  | On the server main |
| `https://`  | DNS over HTTPS (DoH) over HTTP/2, port 443    | On the server main |
| `quic://`   | DNS over QUIC (DoQ), port 853                 | On the server main |
| `tcp://`    | Plain DNS over TCP alone                      | On the server main |
| `h3://`     | DoH on HTTP/3, port 443                       | On the server main |

The picker never writes an entry itself. It takes each entry from the answer as it is. So the
console needs no rule of the forms. The server checks each entry in the dry run and in the save.

A forward by name is a `[[forward]]` table. `PATCH` takes the whole list of such tables since gap C3
of server 10.03 closed (`04-server/02-dns.md`, ADR-033). So the picker of "Servers" needs nothing
more than the catalog.

`docs/99-reference/server-requests.md` holds six rows for this feature. Zeus adds the sixth at the
landing of this file:

- "A catalog of public forwarders (11.05)"
- "`in_use`, the profiles and the lists of entries of `GET /api/forwarders/catalog` (11.05)"
- "The forms `tcp://` and `h3://` of an entry of `forwarders` and of the `to` of a `[[forward]]` (11.05)"
- "An encrypted forwarder with no addresses, and an `.onion` name, through a SOCKS5 proxy (11.08)"
- "The profile of the hidden resolver in the catalog of forwarders, with `needs: "socks5"` (11.08)"
- "A mark on each profile of `GET /api/forwarders/catalog` that this node can reach now, such as
  `usable` (decision 360)". The maintainer chooses the server phase that takes it.

Task 2b added a seventh row: "The catalog writes plain entries as the server shows them (11.05)".
The catalog wrote a plain entry with no port, such as `9.9.9.9`, and the field shows a saved one
with its port, `9.9.9.9:53`. So "Add to the forwarders" added the addresses of a plain service in
use again. Server 11.05 task 25 (decision 654) now writes each plain entry with its port, such as
`9.9.9.9:53` and `[2620:fe::fe]:53`. Task 6 removed the row, the two sentences of the manual that
said so, and the test of `nextList` that recorded it.

The task that uses each server change removes its row.

## Design

```
+----------------------------------------------------------------------------+
| Resolution                                                                 |
| Forwarders (i)                 | 9.9.9.9:53                                |
| The resolvers that get each    | 149.112.112.112:53                        |
| question in the forward mode,  |                                           |
| one on each line.              | [+ Add a public forwarder] Use the default |
+----------------------------------------------------------------------------+
```

The picker opens in the form drawer (ADR-049), from the right on a wide screen. The list of
services comes first. The part of the picked service comes after the list, outside it:

```
+------------------------------------------------+
| Add a public forwarder                      [x] |
| Public DNS services that this release of       |
| Tadoru knows. Pick a service and a transport.  |
| Nothing is saved until Review and save.        |
+------------------------------------------------+
| Find a service                                 |
| [ A service or its operator              ]     |
|                                                |
| Services                                       |
| ( ) Quad9 Secure       Operator Quad9          |
| (o) Example DNS Family Operator Example Inc.   |
| ( ) Another DNS        Operator Another Ltd.   |
|                                                |
| Example DNS Family                             |
| Filters        Malware, Adult content          |
| DNSSEC         Checks the signatures of DNSSEC |
| Client subnet  Does not send a part of the ... |
| Facts as of 2026-11-01                         |
| Privacy policy   Home page                     |
|                                                |
| Transport                                      |
| (o) DNS over TLS (DoT)               In use    |
|     Encrypted, on port 853.                    |
| ( ) DNS over HTTPS (DoH)                       |
|     Encrypted, on port 443, over HTTP/2.       |
| ( ) Plain DNS                                  |
|     UDP, and TCP for a long answer. ...        |
|                                                |
| These entries go into Forwarders:              |
| tls://family.dns.example (192.0.2.1,           |
|   192.0.2.2)                                   |
|                                                |
| What to do with the forwarders there now       |
| (o) Replace the forwarders                     |
| ( ) Add to the forwarders                      |
+------------------------------------------------+
|                    [Cancel] [Use this forwarder]|
+------------------------------------------------+
```

On a phone, the drawer rises from the bottom, full width. The name of a service and its operator
go on two lines. Each label goes over its value. An entry breaks at any character, because an
encrypted entry is long. The title, the search box and the footer stay in place, and the list and
the part of the picked service scroll together.

### The button

- "Add a public forwarder" is an outline button with the icon `RiAddLine`, under the input of
  "Forwarders", before "Use the default".
- `offersPicker(target, place, writer)` of `features/settings/catalog.ts` says whether it
  shows. `target` is `forwarders` for the field, and `forward` for the entry form. `place` is the
  field, or the table and the key of the member. It is true only where each of these holds:
  - The field is `forwarders` of `server.toml`, or the member `to` of the table `forward`.
  - The user is an `operator` or an `admin`. A `viewer` sees the value as text, as today
    (ADR-007).
  - The field is not read-only.
- Every server that builds the console has `GET /api/forwarders/catalog`, so no probe asks for it
  (ADR-089).
- The button opens the drawer, and the catalog loads then, not with the page.
- The search box of the shell (ADR-064) finds "Forwarders" as today. The picker adds no setting.

### The picker

- The drawer has the title "Add a public forwarder" and a line under it that says what the
  picker does. The picker is `ForwarderPicker` of `features/settings/forwarder-picker.tsx`. Its
  rules are pure functions of `features/settings/catalog.ts`, so a test reaches them.
- The picker has no `<form>` element. Enter in "Find a service" sends nothing and picks nothing.
- "Find a service" filters the list by `service` and `operator`, as the user types, with no
  request. The match ignores case and accents. An empty box shows every service.
- A search that hides the picked service clears the pick, and the part of the picked service goes.
  So "Use this forwarder" never puts in the entries of a service that the user does not see.
- The services are one radio group, "Services", in the order of the server. The group holds the
  radios alone. Each radio gives the service, and its operator after the label "Operator", as the
  rule of labels asks. On a phone, the operator goes under the service. Arrow keys move the pick,
  as in any radio group.
- The part of the picked service comes after the group, outside it, with the name of the service
  as its heading. So an arrow key in the groups of this part never changes the service. It gives a
  label for each value (`03-design-system.md`, "Words"):
  - "Filters": the words of `filters`, joined with commas. An empty set gives "None of malware,
    adult content or ads". An unknown word shows as the server writes it.
  - "DNSSEC" and "Client subnet": a plain sentence for each of `yes`, `no` and `unknown`. Another
    value gives the sentence of `other`, with the value as the server writes it.
  - "Facts as of", and the date of `as_of` as the server writes it. The date is a fact of the
    evidence of the server, so the picker does not change its form.
  - "Privacy policy" and "Home page": two links that open in a new tab with
    `rel="noopener noreferrer"`. `safeLink` of `catalog.ts` keeps a link only where `URL` reads it
    with the protocol `https:`. A link that fails it does not show.
  - "Transport": a radio group of the transports of `entries`, in the order of the console:
    `tls`, `https`, `quic`, `h3`, `tcp`, `udp`, then any key that the console does not know. Each
    has a label and a description beside it, so an abbreviation such as DoT is never alone. When
    the user picks a service, its first transport is picked too. So the first pick is encrypted
    where the service offers it.
  - "In use" beside each transport of `in_use`. Its tip says that the running revision holds those
    entries. The tip opens on a tap, a click, Enter or Space, as each tip does.
  - "These entries go into Forwarders:", and the entries of the transport, in the mono face, one
    on each line.
  - Where the field holds entries, the radio group "What to do with the forwarders there now",
    with "Replace the forwarders", picked first, and "Add to the forwarders" (decision 358). The
    field holds entries where `shownInput` of `lib/drafts/values.ts` gives a line that is not
    blank. So after "Use the default", the field holds what its default holds. A line under "Add
    to the forwarders" names two refusals of the server: a list that mixes plain and encrypted
    entries, and a list of more than 8 addresses.
  - Where the draft has "Resolution mode" at `recurse`, a line in `ochre` with its icon says that
    the server refuses forwarders in that mode, and that the pick also sets it to `forward`
    (decision 359).
- "Use this forwarder" puts the entries in the input of the field. `pickChanges` of `catalog.ts`
  gives each input that changes:
  - "Replace" gives the entries of the transport, one on each line.
  - "Add" starts from `shownInput` of the field. It keeps its lines that are not blank, and adds
    each entry that is not one of them as written. `nextList` holds this rule, a compare of the
    text of each line. A plain entry of the catalog has its port, as the field shows a saved one,
    so an add of a service whose entries the field shows already adds nothing. Two texts for one
    server are two entries for the add, and the add keeps both: a line that the user typed with no
    port, such as `9.9.9.9`, and an encrypted entry with its addresses in another order, such as
    `tls://one.one.one.one (1.0.0.1, 1.1.1.1)`. "In use" of the server can mark such a service,
    and the add still gives a second line. The console does not read the forms of an entry,
    because the server owns that rule.
  - Where the line of `recurse` shows, the same click puts `forward` in the input of "Resolution
    mode". `form.tsx` gives the setting "Forwarders" the input of "Resolution mode" in the draft.
    `Setting` passes it to `pickChanges`, and calls `onInput` for each change.
  - The drawer closes, the focus goes back to the button, and the field shows its mark of a
    change. The save bar counts the change. Nothing goes to the server until "Review and save".
- The review list shows the change of "Forwarders", and of "Resolution mode" where the pick set
  it. The dry run of ADR-036 shows a refusal under its field. Examples are a mixed list, a list of
  more than 8 addresses, and an encrypted entry on a server with no trust store.
- A click on "Use this forwarder" with no service picked shows "Pick a service." under the list.
  The button stays on, so a screen reader hears why nothing happened.
- The picker of the field holds no text that the user typed, except the search. So Cancel, Escape,
  a click outside, the close button and a swipe close it at once, with no "Discard changes"
  (ADR-049, point 4). A pick is one click to make again.

### The picker of a forward by name

- The entry form of a forward (`features/settings/table-field.tsx`) gets "Pick a public
  forwarder", a link button under "Servers". `offersPicker` with the target `forward` says whether
  it shows.
- A form does not open another form (ADR-050). So the picker takes the place of the entry form in
  the same drawer, as the review takes the place of a form (ADR-049, point 5). The title and the
  line of the drawer stay those of the entry form. So the picker gives its own line at its top,
  above "Find a service", as ADR-070.1 asks of a picker: `settings.catalog.aboutForward`. It also
  shows where the catalog did not load or is empty.
- The switch happens inside `EntryForm`. It keeps `opened` and `inputs` in its state as today, and
  gains the state of the view, `form` or `picker`. In the view `picker`, it renders
  `ForwarderPicker` in place of the `<form>` element, not inside it. So the inputs stay, and Enter
  in "Find a service" does not send the entry form.
- In the view `picker`, the footer gives "Back" and "Use this forwarder". "Back" is the button of
  the drawer, `FormDrawerCancel` with `word="back"`, so its words are `feedback.back`, as in a
  review. The footer still tells the drawer `edited = entryEdited(table, opened, inputs)`, as the
  entry form does.
- "Back" goes to the entry form with each input as the user left it. "Use this forwarder" puts the
  entries in "Servers" by the rules of the field, and goes back to the entry form. The forward goes
  into the list only with "Done", as today.
- The focus. The button that opens the picker goes with the entry form, so the picker takes the
  focus as it shows: "Find a service" on a wide screen, and the drawer on a phone, as an open of
  the drawer does, and where no search shows. After "Back", "Use this forwarder" or a close in the picker, the focus goes to
  "Pick a public forwarder" (ADR-070.3). Each show of the picker starts with no search and no
  pick.
- In the view `picker`, Escape, a click outside, the close button and a swipe act as "Back". They
  hold the drawer open, and go back to the entry form with its inputs. In the entry form, the next
  close follows ADR-049, point 4: it arms Cancel where the entry is edited, and closes where it is
  not. The back gesture of Android cannot be held, so it closes the drawer at once, as ADR-049
  says for every form.
- The drawer gets a way to give a close to the form. `FormLink` of
  `components/forms/form-drawer.tsx` gains `onBack`. Where the form gives it, a close by the user
  runs it and holds the drawer, before the rule of ADR-049, point 4. `closeStep` of
  `lib/form-close.ts` gains the step `back` for it. Every other form gives no `onBack`, so its close
  does not change.
- `pickerView(view, event)` of `catalog.ts` holds the rule of the view. The events are `pick`,
  `back`, `use` and `close`. A `close` in the view `picker` gives `form`. A `close` in the view
  `form` gives `drawer`, which means that the drawer applies ADR-049, point 4. The entry form sends
  only `pick`, `back` and `use`: the drawer runs `onBack` for each close in the picker, and handles
  each close in the form itself.
- `pickerFocus` says where the focus goes as the picker shows, `pickerFooter` gives the word,
  `edited` and `onBack` of its footer, and `afterUse` gives the inputs of the entry form after "Use
  this forwarder".
- The words name "Servers", not "Forwarders": "These entries go into Servers:", "What to do with
  the servers there now", "Replace the servers" and "Add to the servers". There is no line of
  `recurse`, because a forward by name works in both modes.
- The entry form tells the drawer of a change by its inputs, as today (`entryEdited`). So entries
  that the picker put in "Servers" arm Cancel, as typed entries do.
- The states of this view follow "The states" below, with "Back" in place of Cancel. An empty
  catalog and a failed read give "Back" alone. While the catalog loads, "Back" stays on.

### The onion resolver

The profile with `needs: "socks5"` shows only where a SOCKS5 proxy covers the forwarders of this
node (server 11.08, decision 336). The server's mark of each profile says it (decision 360), so the
console copies no rule of the proxy. `shownProfiles` shows each profile that the mark does not
exclude. Where the answer has no mark, as from a server before the sixth row, every profile shows.

Where the profile shows, its part says "Needs Tor. The server reaches it only through the SOCKS
port of a Tor client.", because a SOCKS5 proxy is not proof of Tor. Its entry has no addresses,
which only a SOCKS5 route allows (11.08 tasks 14 and 15). A value of `needs` that the console does
not know gives the line "Needs {{value}}.". The profile still shows by the mark of the server.

### The read

- `readForwarderCatalog` of `lib/api/forwarders.ts` calls the generated function through `call`,
  with `Accept: application/json`. It gives a `Result`, as each route function does.
- `forwarderCatalogQuery()` of `features/settings/reads.ts` reads it under the key
  `keys.forwarderCatalog`, `["forwarders", "catalog"]`, a plain family. The picker reads it only
  while it is open, and does not poll (ADR-009). The table changes only with a release.
- `in_use` follows the running revision, and the mark of decision 360 follows the proxy of the
  node. So a save of `server.toml` or of `node.toml` invalidates the key, and a rollback
  invalidates it with every other key. The table "Changes" of `01-foundation/07-server-state.md`
  gains it.
- `in_use` is a fact of the running revision, not of the draft. The picker does not compare the
  entries of the draft with those of a profile, because only the server reads an entry.

### The states

- Loading: three gray rows (`Skeleton`) in the list, with "Loading the public forwarders" for a
  screen reader. "Use this forwarder" is off until the answer comes.
- An empty catalog: "This server knows no public forwarders.", with no list. The footer gives
  Cancel alone.
- No match for the search: "No service matches. Try another word." under the box.
- A failed read: the line "The public forwarders did not load." in `crimson`, the words of the
  server under it (`problemText`), and "Try again" (`feedback.tryAgain`), in one `role="alert"`.
  The DNS entries of `features/zones/transfers-panel.tsx` show a failure the same way. `Failure`
  is not used, because it has no place for the line of the picker. A 429 shows the same way.
- A 401 ends the session, as on every page.
- A viewer gets no button (ADR-007).
- A refusal of the save shows in the review and under the field, as today.

### The code

- `lib/api/forwarders.ts`: `readForwarderCatalog`, and the names `ForwarderCatalog` and
  `ForwarderProfile`.
- `lib/api/keys.ts`: `keys.forwarderCatalog`, its family, and the actions of `afterChange`.
- `features/settings/reads.ts`: `forwarderCatalogQuery`.
- `features/settings/catalog.ts`, the pure rules:
  - `offersPicker`: whether the button shows.
  - `shownProfiles`: the search, the pick that a search hides, and the server's mark.
  - `transportsOf`: the order of the transports and the keys that the console knows.
    `chosenTransport` gives the transport that shows picked.
  - `outcomeOfUse`: what a click on "Use this forwarder" does, the inputs that change or "Pick a
    service.".
  - `profileFacts`: the label and the words of each value.
  - `safeLink`, and `nextList` for a replace or an add. `holdsEntries` says whether the field
    holds entries, and `draftInput` gives the input of a field in the draft, as `form.tsx` does.
  - `pickChanges`: the inputs that a pick sets, with "Resolution mode". `setsForward` says whether
    the line of `recurse` shows, and `resolutionInput` gives the input of "Resolution mode" that
    `form.tsx` passes to the setting "Forwarders".
  - `pickerView`: the view of the entry form, `form` or `picker`, and its close. `pickerFocus`,
    `pickerFooter` and `afterUse`: the focus, the footer and the inputs of the picker as the
    second view.
- `features/settings/forwarder-picker.tsx`: the picker, for the field and for the entry form.
- `features/settings/field.tsx`: the button of the field, and the input of "Resolution mode" that
  it passes to `pickChanges`.
- `features/settings/form.tsx`: the input of "Resolution mode" for the setting "Forwarders".
- `features/settings/table-field.tsx`: the button of the entry form, and the view `picker`.
- `components/forms/form-drawer.tsx` and `lib/form-close.ts`: `onBack` and the step `back`.

### The help of the two fields

The help of "Forwarders" (`settingsFields.server.forwarders.help`) and of "Servers" of a forward
(`settingsTableMembers.forward.to.help`) are rows of the words table below. The words test holds
the rows to `common.json` at each commit. So task 1 wrote the two rows with the text of today, and
the table holds the text of the tasks that landed. Each of tasks 2b, 4 and 5 adds its part to
`common.json` and to the row in one commit. The parts are:

- Task 2b adds, after the sentence on the fastest: "\"Add a public forwarder\" fills the list from
  the services that Tadoru knows."
- Task 4 adds `tcp://` and `h3://`: one sentence on `tcp://` before the sentence on `tls://`, and
  `h3://` in that sentence with a sentence after it. It adds `tcp://` and `h3://` to the help of
  "Servers" too.
- Task 5 adds, after the sentence on `h3://`: "Through a SOCKS5 proxy, an encrypted entry can leave
  out its addresses, and can name an onion service."

### Words on the screen

| Key                                       | Text                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `settings.catalog.open`                   | Add a public forwarder                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.openForward`            | Pick a public forwarder                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.title`                  | Add a public forwarder                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.about`                  | Public DNS services that this release of Tadoru knows. Pick a service and a transport. Nothing is saved until Review and save.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `settings.catalog.aboutForward`           | Public DNS services that this release of Tadoru knows. Pick a service and a transport. The entries go into Servers, and the forward goes into the list with Done.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `settings.catalog.find`                   | Find a service                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `settings.catalog.findPlaceholder`        | A service or its operator                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.services`               | Services                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `settings.catalog.loading`                | Loading the public forwarders                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `settings.catalog.empty`                  | This server knows no public forwarders.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.noMatch`                | No service matches. Try another word.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `settings.catalog.failed`                 | The public forwarders did not load.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `settings.catalog.operator`               | Operator                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `settings.catalog.filters`                | Filters                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.filter.malware`         | Malware                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.filter.adult`           | Adult content                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `settings.catalog.filter.ads`             | Ads                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `settings.catalog.filter.none`            | None of malware, adult content or ads                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `settings.catalog.dnssec`                 | DNSSEC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.dnssecValue.yes`        | Checks the signatures of DNSSEC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `settings.catalog.dnssecValue.no`         | Does not check the signatures of DNSSEC                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.dnssecValue.unknown`    | Not known                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.dnssecValue.other`      | {{value}}, a value that this console does not know                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.ecs`                    | Client subnet                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `settings.catalog.ecsValue.yes`           | Sends a part of the address of a device to other DNS servers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `settings.catalog.ecsValue.no`            | Does not send a part of the address of a device to other DNS servers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `settings.catalog.ecsValue.unknown`       | Not known                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.ecsValue.other`         | {{value}}, a value that this console does not know                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.asOf`                   | Facts as of {{date}}                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `settings.catalog.privacy`                | Privacy policy                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `settings.catalog.homepage`               | Home page                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.needsTor`               | Needs Tor. The server reaches it only through the SOCKS port of a Tor client.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `settings.catalog.needsOther`             | Needs {{value}}.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `settings.catalog.transport`              | Transport                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.transports.udp.label`   | Plain DNS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `settings.catalog.transports.udp.about`   | UDP, and TCP for a long answer. Anybody on the path can read the names.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.transports.tcp.label`   | Plain DNS over TCP                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.transports.tcp.about`   | TCP alone, for a network that blocks UDP. Anybody on the path can read the names.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `settings.catalog.transports.tls.label`   | DNS over TLS (DoT)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.transports.tls.about`   | Encrypted, on port 853.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `settings.catalog.transports.https.label` | DNS over HTTPS (DoH)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `settings.catalog.transports.https.about` | Encrypted, on port 443, over HTTP/2.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `settings.catalog.transports.h3.label`    | DNS over HTTPS on HTTP/3                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `settings.catalog.transports.h3.about`    | Encrypted, on port 443, over QUIC.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.transports.quic.label`  | DNS over QUIC (DoQ)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `settings.catalog.transports.quic.about`  | Encrypted, on port 853, over QUIC.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.transports.other`       | A transport that this console does not know.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `settings.catalog.inUse`                  | In use                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.inUseHelp`              | The running revision holds these entries, in Forwarders or in a forward by name.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `settings.catalog.entries.forwarders`     | These entries go into Forwarders:                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `settings.catalog.entries.forward`        | These entries go into Servers:                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `settings.catalog.mode.forwarders`        | What to do with the forwarders there now                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `settings.catalog.mode.forward`           | What to do with the servers there now                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `settings.catalog.replace.forwarders`     | Replace the forwarders                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.replace.forward`        | Replace the servers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `settings.catalog.add.forwarders`         | Add to the forwarders                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `settings.catalog.add.forward`            | Add to the servers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settings.catalog.addHelp`                | The server refuses a list that mixes plain and encrypted entries, or that holds more than 8 addresses.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `settings.catalog.recurse`                | Resolution mode is recurse, and the server refuses forwarders in that mode. This pick also sets it to forward.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `settings.catalog.pickService`            | Pick a service.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `settings.catalog.use`                    | Use this forwarder                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `settingsFields.server.forwarders.help`   | The resolvers, DNS servers that find answers for others, that get each question in the forward mode, one on each line, such as your router or a public DNS service. A plain entry is an address, such as 192.0.2.1 or 192.0.2.1:5353, and takes no name. Without a port, the server uses port 53. An address after tcp://, such as tcp://192.0.2.1, gets its questions over TCP alone, with no encryption. An entry that starts with tls://, https://, quic:// or h3:// names the server and its addresses, such as tls://dns.example.net (192.0.2.1). An h3:// entry asks DNS over HTTPS on HTTP/3, which runs on UDP, and needs a path, as https:// does, such as h3://dns.example.net/dns-query (192.0.2.1). With more than one, the server asks the fastest most often. "Add a public forwarder" fills the list from the services that Tadoru knows. Empty by default, and then every name that no zone and no entry of "Forwarding by name" holds gets NXDOMAIN, the answer that the name does not exist. |
| `settingsTableMembers.forward.to.help`    | One server on each line, such as 192.168.1.1 or 192.168.1.1:5353. A tcp:// server, such as tcp://192.168.1.1, gets its questions over TCP alone. A tls://, https://, quic:// or h3:// server works too. Up to 8 addresses.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

## Tasks

Each task but tasks 3a and 4 waits for server feature 11.05 task 20, the route of the catalog.
Where a task waits for more, it says so. Task 3a waits for no server task. Tasks 4 and 5 can land
before task 3b, as their server tasks land.

| Task | Server tasks                                                                | On the server main now |
| ---- | --------------------------------------------------------------------------- | ---------------------- |
| 1    | 11.05 tasks 19 and 20                                                       | Yes                    |
| 2a   | 11.05 task 20                                                               | Yes                    |
| 2b   | 11.05 task 20                                                               | Yes                    |
| 3a   | None                                                                        | -                      |
| 3b   | 11.05 task 20, and C3 of 10.03                                              | Yes                    |
| 4    | 11.05 tasks 14, 16 and 17                                                   | Yes                    |
| 5    | 11.08 task 15, feature 12 of server phase 18, and the mark of the sixth row | No                     |
| 6    | 11.05 task 25                                                               | Yes                    |

Feature 1 of this phase (`01-new-settings.md`) also changes `features/settings/field.tsx` and
`features/settings/table-field.tsx`, for its rows with "Allow" or "Deny". Its tasks on those two
files come first. Tasks 2a, 2b and 3b here come after them, and rebase on them. This feature adds no
entry to `lib/drafts/fields.ts`, because "Forwarders" and "Servers" stay the fields that they are.
Its keys of `common.json` are under `settings.catalog.` alone, beside the two help texts.

- [x] 1. The read and the rules. Run `pnpm api:types` against a server with 11.05 task 20, and
      check the keys of `entries` against the schema. Write `lib/api/forwarders.ts` and
      `forwarderCatalogQuery`. Add `keys.forwarderCatalog`, its family, its actions, and its row of
      the table "Changes" of `07-server-state.md`. Write each function of
      `features/settings/catalog.ts`. Add the keys `settings.catalog.*` of the table to
      `common.json`. About 350 lines. Tests: `tests/lib/api/forwarders.test.ts`,
      `tests/lib/api/keys.test.ts`, `tests/features/settings/catalog.test.ts` and
      `tests/features/settings/words.test.ts`.
- [x] 2a. The picker on "Forwarders" with "Replace" alone: `features/settings/forwarder-picker.tsx`,
      the button in `features/settings/field.tsx` by `offersPicker`, the list, the search, the part
      of the picked service and each state. Write the part "Add a public forwarder" of the DNS page
      in `manual/settings.md`. Remove the rows "A catalog of public forwarders (11.05)" and
      "`in_use`, the profiles and the lists of entries" from `server-requests.md`. About 300
      lines. Tests: the cases of `offersPicker` and `shownProfiles` in `catalog.test.ts`.
- [x] 2b. "Add to the forwarders", its line, the line of `recurse`, and the input of "Resolution
      mode" from `features/settings/form.tsx`. The sentence of task 2b in the help of
      "Forwarders". Update `manual/settings.md`. Tick the exit criterion of the forwarders field in
      `00-phase.md` where task 4 landed already. About 150 lines. Tests: the cases of `nextList`
      and `pickChanges` in `catalog.test.ts`, and the row of the help in `words.test.ts`.
- [x] 3a. `onBack` of `components/forms/form-drawer.tsx` and the step `back` of
      `lib/form-close.ts`, with `backLoses` of ADR-070.3 for an edited view, which task 4 of
      `03-blocklists.md` then only uses. `closeStep` and `cancelStep` give `back`. The armed button
      of a view with `backLoses` has its own words (ADR-054), which the view gives. No page uses
      them yet. Tests: `closeStep` and `cancelStep` with and without `onBack`, and with
      `backLoses`, in `tests/lib/form-close.test.ts`.
- [x] 3b. The picker of a forward by name: the button in the entry form of
      `features/settings/table-field.tsx`, the view `picker` in place of the `<form>` element,
      "Back", and the close that acts as "Back". Update the part "Lists of entries" of
      `manual/settings.md`. About 250 lines. Tests: the cases of `pickerView`, `pickerFocus`,
      `pickerFooter` and `afterUse` in `catalog.test.ts`, and the row of
      `settings.catalog.aboutForward` in `words.test.ts`.
- [x] 4. The help of "Forwarders" and "Servers" with `tcp://` and `h3://`, as "The help of the two
      fields" gives it. It waits for 11.05 tasks 14, 16 and 17 alone, not for the catalog. Update
      `manual/settings.md`. Remove the row "The forms `tcp://` and `h3://`" from
      `server-requests.md`. Tick the exit criterion of the forwarders field where task 2b landed
      already. About 40 lines. Tests: the two rows of the help in `words.test.ts`. As built: the
      manual gets a section "The forms of a forwarder" before "Add a public forwarder", with each
      form, the path of `https://` and `h3://`, and the lists that the server refuses, because the
      help of a field is too short for them. A test of `words.test.ts` reads the sentences of the
      two helps, so a sentence on `tcp://` or `h3://` that goes away, or moves, fails it. The catalog
      of the server offers `udp`, `tls` and `https` alone, so the picker cannot offer `tcp://`,
      `quic://` or `h3://`. So the exit criterion of the forwarders field stays open, and task 4
      added the row "Catalog profiles that offer `tcp://`, `quic://` or `h3://` (11.05)" to
      `server-requests.md`.
- [ ] 5. The onion resolver: the server's mark in `shownProfiles`, the lines "Needs Tor" and
      "Needs {{value}}", and the sentence of task 5 in the help of "Forwarders". It waits for 11.08
      task 15, for feature 12 of server phase 18 (decision 830), and for the mark of the sixth row. Update `manual/settings.md`. Remove the
      two rows of 11.08 for the forwarders field and the sixth row from `server-requests.md`. About
      120 lines. Tests of `shownProfiles`: a profile that the mark excludes, one that it keeps, an
      answer with no mark, and an unknown value of `needs`. The row of the
      help in `words.test.ts`.
- [x] 6. The plain entries of the catalog as the server shows them: a follow-up of tasks 2b and
      3b. Run `pnpm api:fetch` and `pnpm api:types` against a server with 11.05 task 25. Drop the
      sentences of the manual that an add of a plain service in use adds its addresses again.
      Remove the row "The catalog writes plain entries as the server shows them (11.05)" from
      `server-requests.md`. No code changes. Tests: the plain entries of `catalog.test.ts` in the
      form of the server, an add of a service in the list that adds nothing, and the example of the
      route in the fixture.

## Testing

- `tests/features/settings/form.test.tsx`: the DNS page shows "Add a public forwarder" in the row of
  Forwarders, with the OpenAPI document of the fixture, while it loads and after its read failed
  (ADR-089).
- `tests/lib/api/forwarders.test.ts`: the read sends `GET` to the route with
  `Accept: application/json`. A 200 gives the profiles, and a 429 or a 500 gives the problem.
- `tests/lib/api/keys.test.ts`: a save of `server.toml` and of `node.toml` invalidates
  `["forwarders", "catalog"]`, and a save of `blocking.toml` does not.
- `tests/features/settings/catalog.test.ts`:
  - `offersPicker`: a writer gets it for `forwarders` and for the `to` of a forward. A viewer, a
    read-only field and another field do not.
  - `shownProfiles`: an empty search, a match of the service and of the operator, a match with
    another case and with an accent, and no match. A search that hides the picked service clears
    the pick, and one that keeps it keeps the pick. The cases of the mark come with task 5.
  - `transportsOf`: the order of the console, a service with one transport, and a key that the
    console does not know, which comes last with the words of `transports.other`.
  - `profileFacts`: each word of `filters`, an empty set, and an unknown word. Each of `yes`, `no`
    and `unknown` of `dnssec` and of `ecs`, and a new value of each, such as `partial`, which gives
    the sentence of `other`.
  - `safeLink`: an `https` page, an `http` page, a `javascript:` text, and a text that is not an
    address.
  - `nextList`: a replace of an empty input and of a full one, an add that keeps the old lines, an
    add of an entry that the input holds already, and blank lines in the input. An input of `null`
    after "Use the default": the add starts from the default, and "holds entries" follows it. An
    add of a service in the list, as the server shows it, adds nothing, and an add of one in the
    list in part adds the rest. A bare line and an encrypted entry with its addresses in another
    order give a second line. Each plain entry of the example of the route in
    `tests/fixtures/openapi.json` has its port.
  - `pickChanges`: with "Resolution mode" at `forward`, at `recurse`, and changed in the draft but
    not saved. The picker of a forward never sets "Resolution mode".
  - `pickerView`: `pick` from the form, `back` and `use` from the picker, `close` in the view
    `picker`, which gives `form`, and `close` in the view `form`, which gives `drawer`.
  - `pickerFocus`: no move in a first view; the search on a wide screen, and the drawer on a phone
    or with no search, in a second view.
  - `pickerFooter`: Cancel with no edit in a first view, and "Back" with the edit of the entry form
    and its `onBack` in a second view.
  - `afterUse`: the inputs that the pick changes, the others kept, and no change of the old inputs.
- `tests/lib/form-close.test.ts`: a close by the user with `onBack` gives `back` and holds the
  drawer, with and without an edit. Without `onBack`, each step stays as today. The back gesture
  closes in both cases.
- `tests/features/settings/words.test.ts`: a new test holds `common.json` to the table above,
  with the two rows of the help.
- `tests/features/settings/forwarder-picker.test.tsx`, rendered (task 5b of
  `07-parity/07-audit-fixes.md`): Enter in "Find a service" sends nothing, picks nothing and keeps
  the drawer open. The picker has no form element, also with a picked service, and each link that
  opens a new tab has `rel="noopener noreferrer"`.
- By hand, against a scratch server with 11.05 task 20:
  - Pick a service and each of its transports, with "Replace" and with "Add". Open the review,
    and see the change of "Forwarders" and the result of the dry run. Save, open the picker
    again, and see "In use".
  - Add an encrypted entry to a plain list, and see the refusal of the dry run under the field.
    Add past 8 addresses, and see that refusal too.
  - Set "Resolution mode" to recurse, pick a service, and see both changes in the review.
  - Click "Use the default" on "Forwarders", then open the picker, and see the choice of
    "Replace" and "Add" by the default.
  - Pick a service, then type a search that hides it, and see the pick go.
  - In a forward by name, type a suffix and a note, open the picker, and press Escape. See the
    entry form with its inputs. Press Escape again, and see "Discard changes". Do the same with a
    click outside and with the close button. Go "Back", and press Enter in the search first, and
    see that nothing is sent.
  - See each state: loading, an empty search, a failed read, a viewer, and a server without the
    route. See them in the picker of a forward too, with "Back" alone.
  - Use the keyboard alone: arrow keys in each radio group, the tip of "In use" with Enter, and
    Escape. An arrow key in "Transport" and in "What to do with the forwarders there now" does not
    change the service. Use a screen reader on the part of the picked service and on "Pick a
    service.".
  - Look at the field and the picker in both themes and at 360 px, with screenshots before and
    after.

## Decisions

Zeus, the main agent, made these choices on 2026-11-07, on autopilot, with the option that this
design recommended. The maintainer reviews each of them.

1. A pick offers "Replace" and "Add", with "Replace" picked first, where the field holds entries
   (decision 358). The server refuses a list that mixes plain and encrypted entries, and a list of
   more than 8 addresses, so an add fails often. A replace keeps one policy. The add keeps the use
   of two services in one step, and the dry run shows a refusal before the save. Replace alone and
   add alone were rejected.
2. A pick while "Resolution mode" is `recurse` also sets the mode to `forward`, with a line in the
   picker that says so (decision 359). The review list shows both changes before the save, so
   nothing changes in silence. A pick that the dry run refuses, with no hint, was rejected.
3. The console learns that a SOCKS5 proxy covers the forwarders from a mark of the server on each
   profile, such as `usable` (decision 360). The server owns every rule, and its bypass list and
   its routes decide where a request goes. Server feature 12 of phase 18 adds only `needs: "socks5"`, and
   11.08 leaves the offer of the profile to the console. No server task makes the mark yet, so it
   is a new server request, the sixth row. The maintainer chooses the server phase that takes it.
   A console rule that reads `outbound_proxy` and `outbound_proxy_for` of `GET /api/node` was
   rejected, because it copies a rule of the server and misses the bypass list.
