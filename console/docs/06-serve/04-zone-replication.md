# Zone Transfers and NOTIFY

> The maintainer approved this design on 2026-11-03. It waits for routes of server phase 12, and
> each task names the route that it uses. "Decisions" at the end gives the answers to the
> questions of the first draft, and ADR-051 records two of them.

## What

A zone transfer copies a whole zone of this server to another server, a secondary, which then
answers for the zone too. AXFR is the full transfer (RFC 5936). IXFR is the incremental transfer,
which sends only the changes (RFC 1995). Both follow the same rules. NOTIFY is a short message that
tells a secondary that a zone changed, so the secondary asks for the new version at once. Two places
hold the settings of both. `[zones]` of `server.toml` holds the rules of every zone that names none
of its own. `zone.toml` of one primary zone holds the rules of that zone, in place of those of
`[zones]`.

The DNS page shows and changes the settings of `[zones]`. The page of one zone shows the settings
of that zone, and an `operator` or an `admin` changes them in a form drawer. The page of a zone
also shows the two serials that the serial witness keeps for its apex. The serial witness is the
record of the serials that a zone served, so that a serial never goes back. A `viewer` reads every
value.

## Why

A secondary keeps a copy of a zone. If this server is down, the names of the zone still answer.
Today the user writes `[[transfer.allow]]` and `notify` by hand in the files of the server, or with
`tadoru config edit`. The console shows the rules of `[zones]` only as JSON text under "Other
settings", and it shows nothing of the rules of one zone. A user who cannot see the rules cannot
tell why a secondary gets REFUSED, or why it does not hear of a change. REFUSED is the answer that
says that the server does not do what the secondary asked.

## Routes

| Route                    | Role                  | What the console does with the answer                            | State on the server       |
| ------------------------ | --------------------- | ---------------------------------------------------------------- | ------------------------- |
| `GET /api/server`        | Any role              | Shows `zones.transfer` and `zones.notify` of `[zones]`           | On `main`                 |
| `PATCH /api/server`      | `operator` or `admin` | Saves `zones.notify` and `zones.transfer.allow`                  | On `main`                 |
| `POST /api/server/check` | `operator` or `admin` | Checks the change in the review of the DNS page                  | On `main`, with the rules |
| `GET /api/zones/{id}`    | Any role              | Shows the rules, the notify list and the two serials of the zone | On `main`                 |
| `PATCH /api/zones/{id}`  | `operator` or `admin` | Saves `notify` and `transfer.allow` of `zone.toml`               | On `main`                 |
| `GET /api/revisions`     | Any role              | Gives the word of a revision that the serial witness made        | On `main`                 |

The server files are in `docs/12-zone-replication/` of the server repository. These facts of the
routes shape the design:

- `GET /api/server` answers `zones.transfer` as `{ "allow": [{ "from": ["192.0.2.53"] }] }`, or
  `null` where `server.toml` holds no rule. It answers `zones.notify` as a list, each entry with
  its port, such as `192.0.2.53:53`. The list is empty by default.
- No rule means that nobody can transfer a zone, loopback included. That is the opposite of
  `query_from`, where an empty list means every address. The words of the page say it.
- A client can transfer a zone where a rule names its address, and where the `query_from` of the
  zone and of each zone below it hold the address too. The server decides that. The console shows
  the rules, and does not judge an address.
- `PATCH /api/server` takes `zones.notify` as one key. A list replaces the list, and `null` puts
  the default back. It takes `zones.transfer.allow` as one whole list of rules. In `server.toml`,
  an empty list and `null` both take every rule out, because no rule is the default there. The
  route refuses the table `zones.transfer` by its own name with 400, and 17 rules with 422.
- `PATCH /api/zones/{id}` gives each key three meanings (server ADR-310 and ADR-313). A list names
  the rules or the servers of the zone. An empty list closes the zone: nobody, whatever `[zones]`
  says. `null` takes the key out, so the zone takes the value of `[zones]` again. The route answers
  404 for a stub zone, and 409 `zone-frozen` for a frozen zone.
- A refusal of the server names the place of the entry, such as `transfer.allow[1].from`,
  `notify[1]` or `zones.transfer.allow[0].from`. Places count from 0.
- The schema gives the limits, and the console reads them at run time (ADR-031): 16 rules
  (`ZoneTransfer.allow`), 1 to 64 networks in a rule (`TransferAllow.from`), and 16 servers to
  notify.
- `GET /api/zones/{id}` on `main` answers the rules and the notify list of `zone.toml`, as the
  object `replication` of `ZoneRow`. The tasks "`api`: `GET /api/zones/{id}` answers the rules of
  `[[transfer.allow]]` of the zone" of `02-axfr.md` and "`api`: `GET /api/zones/{id}` answers the
  notify list of the zone" of `04-notify.md` added it. Task 19, "What an operator sees", of
  `01-serial-witness.md` added `served_serial` and `first_serial`, from the row of the apex.
- `replication` (the schema `ReplicationRow`) has two fields. Both are required, and both can be
  `null`:
  - `transfer`: `null` where the zone takes the rules of `[zones]`. Else `{ "allow": [...] }`,
    the schema `TransferRow`, with one `TransferRuleRow` (`{ "from": [...] }`) for each rule.
    `{ "allow": [] }` is a closed zone.
  - `notify`: `null` where the zone takes the list of `[zones]`. `[]` notifies nobody. Else a list
    of addresses, each with its port, such as `192.0.2.53:53`.
- A primary zone read by its id always carries `replication`. The list of `GET /api/zones` and the
  read of a stub zone carry none.
- `served_serial` and `first_serial` are integers, and both are absent where the apex of the
  zone has no row in the serial witness, such as a stub, or a zone that never served. The route
  reads the row whether the zone is on or not. `served_serial` can be ahead of `serial` while the
  server serves a new serial, and for as long as the zone is stopped. Both can also lag for a
  moment behind a change that the server is still writing, because the server copies its record
  after each write.
- `PATCH /api/zones/{id}` keeps its first refusal under the key of the request, the 404, 409 and
  422 of its checks included (server `manual/api.md`, the 409 of the route). So a resend with the
  same key gets the same refusal again.
- A zone that the serial witness stops already shows on `main`: `serving` is `stopped`, and
  `reason` starts with its cause, such as `witness-fenced:`. The page of one zone shows the
  word "Stopped" and the reason today (`01-zones.md`).
- No route answers the warnings of a revision, such as a rule open to every address of IPv4, or a
  server to notify that no rule allows. The server writes them to its log. No route checks a
  change of `zone.toml` in a dry run either. `docs/99-reference/server-requests.md` asks for both.

## Design

### What the console never does

- It never judges an address against the rules, and never computes the warnings of the server. A
  copy of those rules in the browser goes stale with each release of the server.
- It never offers the text of `zone.toml` (ADR-008). Each change is a `PATCH` of one key.
- It offers no command of `tadoru zone witness`. Each one runs on the server, with the server
  stopped.

### The DNS page

The Zones tab gets a second section, "Transfers and NOTIFY", after "Zone defaults". It holds
`zones.transfer.allow` and `zones.notify`. `zones.notify` moves there from "Zone defaults", so the
two settings of the secondaries stand together.

```
+----------------------------------------------------------------------------+
| Transfers and NOTIFY                                                       |
|                                                                            |
| Who can transfer the zones         From 192.0.2.53, 2001:db8::53   ...    |
| The zones that name no rules of    From 198.51.100.0/28            ...    |
| their own use these rules. No      [Add a rule]                            |
| rule means nobody.                                                         |
| ---------------------------------------------------------------------------|
| Servers to notify                  192.0.2.53:53                           |
| ...                                [2001:db8::53]:5300                     |
+----------------------------------------------------------------------------+
```

- `zones.transfer.allow` is a `table` field (ADR-033). `flatten` of `lib/drafts/values.ts` gives
  it from `zones.transfer` of the answer: the list `allow`, or an empty list for `null`. So
  `zones.transfer` no longer shows under "Other settings".
- `TABLE_MEMBERS` of `lib/drafts/tables.ts` gains `zones.transfer.allow`, with one member:
  `from`, a `list`, required. A test holds it to the schema `TransferAllow`, as it holds the other
  tables to theirs.
- Each rule is a row, "From 192.0.2.53, 2001:db8::53", with the networks in the mono face. A long
  list wraps. With no rule, the field says "Nobody can transfer a zone."
- Until `PATCH /api/server` took the key, the field was `readOnly` for every role (ADR-007), with
  the line "Change these rules on the server, in server.toml." under it. The tests of
  `tests/lib/drafts/fields.test.ts` then read the field from the read schema, and a test failed
  once `ServerPatch` gained `zones.transfer.allow`. Task 4 turned the field editable in the release
  that adds the route, and the field now reads `ServerPatch`, as every other field does. A table
  field has no "Use the default".
- A writer gets "Edit" and "Remove" on each rule, and "Add a rule" under the list.
  The entry form has one input, "Networks", one network on each line. "Done" puts the rule in the
  list of the form, as for a forward. The save sends the whole list. After the last "Remove", it
  sends an empty list, and the server takes every rule out.
- The review names a rule by its networks: "The rule from 192.0.2.53, 2001:db8::53", with the
  networks in the mono face. With no rule, the review says "Nobody can transfer a zone."
  `valueShape` of `lib/drafts/values.ts` gives both from the field, so the conflict of a field
  after a 409 shows the same words.
- The words of a table go by the key of the table: `settings.table.add`, `settings.table.editTitle`,
  `settings.table.about` and `settings.table.emptyOf`, each with `zones.transfer.allow` under it.
  Where a table has no `emptyOf`, the field says `settings.table.empty`, as today.
- `entryName(table, entry)` of `lib/drafts/tables.ts` gives the name of an entry: the suffix of a
  forward or of an anchor, and the networks of a rule, joined with ", ". The row and the title of
  the entry form use it. The labels of "Edit" and "Remove" for a screen reader use it too, such as
  "Edit 192.0.2.53, 2001:db8::53". `tests/features/settings/words.test.ts` holds each table to its
  keys.
- A refusal with the setting `zones.transfer.allow[1].from` shows under the field.
  `fieldOfProblem` takes the place and the member away, as for `forward[0].to`.
- "Servers to notify" keeps its field. Its help changes, because the server now sends NOTIFY.

### The page of one zone

A panel "Transfers and NOTIFY" shows under the header of a primary zone. A stub zone has no panel,
because it takes neither key.

The schema decides each row, not the read (ADR-013). `transfersRows(spec)` asks `hasField` of
`lib/api/capabilities.ts`. The rows of the transfers and of NOTIFY need
`hasField(spec, "ZoneRow", "replication")`, and then `hasField(spec, "ReplicationRow", "transfer")`
or `hasField(spec, "ReplicationRow", "notify")` for each row. The two serial rows need
`hasField(spec, "ZoneRow", "served_serial")` or `"first_serial"`. `transfersRows` gives the names
of the rows that show, in the order of the panel: `transfer`, `notify`, `servedSerial` and
`firstSerial`. The panel shows where it has one row at least. While the OpenAPI document loads, the panel shows gray rows. If the document fails,
`probeView` gives `waiting`, and the panel does not show (ADR-007). A primary zone read by its id
always carries `replication`, so the panel reads `replication.transfer` and `replication.notify` as
they come. A read without `served_serial` or `first_serial` shows a dash in its row.
`serialLines(rows, zone)` gives the two serial rows, and `showsPanel` gives no panel where the
read fills no row, so serial rows with a dash alone show no panel.

```
+----------------------------------------------------------------------------+
| Transfers and NOTIFY                                                [Edit] |
| Who can transfer      The rules of the DNS settings                        |
|                       From 192.0.2.53, 2001:db8::53                        |
| Servers to notify     Only these servers                                   |
|                       192.0.2.53:53                                        |
| Last serial served    2026102104                                           |
| First serial          2026010101                                           |
| This zone holds ANAME records. No transfer carries them, so the server     |
| refuses every transfer of it and sends no NOTIFY.                          |
+----------------------------------------------------------------------------+
```

`transferChoice(replication.transfer)` and `notifyChoice(replication.notify)` in
`features/zones/transfers.ts` give one of three choices from the value of the read: `dns`,
`nobody` or `these`. Each row shows the words of its choice:

| Value of the read                    | Who can transfer                       | Servers to notify                        |
| ------------------------------------ | -------------------------------------- | ---------------------------------------- |
| `null`                               | "The rules of the DNS settings"        | "The list of the DNS settings"           |
| `{ "allow": [] }`, or `[]` of notify | "Nobody"                               | "Nobody"                                 |
| Rules in `allow`, or a list          | "Only these rules", then one line each | "Only these servers", then one line each |

- Under "The rules of the DNS settings", the row shows the rules of `zones.transfer` of
  `GET /api/server`, or "Nobody" where `[zones]` has none. The list of the DNS settings shows the
  same way. A link "DNS settings" opens `/settings/dns/?tab=zones`.
- The panel reads `GET /api/server` only where a row takes the value of `[zones]`. The read goes
  through `lib/api/settings.ts` and the query key of `lib/api/keys.ts`, so the DNS page and the
  panel share one cache entry. A feature never imports another feature (ADR-048).
- "Last serial served" is `served_serial`, and "First serial" is `first_serial`, with tabular
  figures. Each label has a help tooltip that touch and keyboard can open (`03-design-system.md`,
  "Words").
- The title has a tooltip with the plain meaning of a zone transfer and of NOTIFY.
- "Read again" in the header of the page also reads `GET /api/server`, where a row takes the
  value of `[zones]`.
- `transfersNote(zone)` gives one line under the rows, by the first rule that holds:
  1. `serving` is `off`: "The zone is off. It transfers to nobody and sends no NOTIFY."
  2. `serving` is `stopped`: "The zone is stopped. A transfer gets SERVFAIL, the answer that says
     that the server failed, and the zone sends no NOTIFY."
  3. The read carries `anames`: "This zone holds ANAME records. No transfer carries them, so the
     server refuses every transfer of it and sends no NOTIFY."
  4. Else, no line. The server documents no rule for the other values of `serving`, so the panel
     says nothing for them.
- On a phone, each row stacks in two lines: the label, then the value.

### Change the transfers of a zone

An `operator` or an `admin` changes the two settings of a primary zone that is not frozen
(`canChangeTransfers`). A frozen zone has no "Edit", because the route refuses a frozen zone.
Where `canWrite(role)` holds, the panel shows the line "Thaw the zone first." in its place. A
`viewer` gets no line. A zone that is off keeps "Edit". `transfersEdit(zone, role)` gives what the
header of the panel shows: `edit`, `thawFirst` or `none`, as `rowMenu` of `view.ts` does for a row
of the list.

"Edit" opens the form drawer of ADR-049, beside the page: "Transfers and NOTIFY of home.arpa".

```
+--------------------------------------------+
| Transfers and NOTIFY of home.arpa          |
|                                            |
| Who can transfer this zone                 |
| ( ) The rules of the DNS settings          |
| ( ) Nobody                                 |
| (o) Only these rules                       |
|     Rule 1                                 |
|     Networks  [192.0.2.53              ]   |
|               [Remove rule]                |
|     Rule 2                                 |
|     Networks  [198.51.100.0/28         ]   |
|               [Remove rule]                |
|     [Add a rule]                           |
|                                            |
| Servers to notify                          |
| (o) The list of the DNS settings           |
| ( ) Nobody                                 |
| ( ) Only these servers                     |
|                                            |
|                       [Cancel] [Review]    |
+--------------------------------------------+
```

- Each setting is a group of three radio buttons in a fieldset, with its legend. The form opens
  with the choice of the read.
- The rules show only with "Only these rules". The servers, a text area with one server on each
  line, show only with "Only these servers". A switch to another choice keeps what the user typed
  until the drawer closes. The body sends only the choice that shows.
- "Only these rules" from another choice starts with one empty rule.
- The form edits the rules in the drawer, because a form does not open another form (ADR-049.7,
  ADR-050, ADR-051). Each rule has "Networks", one network on each line, and "Remove rule". "Add a
  rule" goes at the limit of rules of the schema. "Remove rule" asks nothing, because the review is
  the question.
- A rule keeps each member that the console does not know, such as a later `key` (ADR-033.4). Such
  a rule shows the line "This rule has more conditions, which the console does not show." The body
  sends them back as they came.
- `transfersInputs(replication)` gives the inputs from the read: the choice of each setting, the
  networks of each rule and the servers, one on each line. A read with no rule gives one empty
  rule, `EMPTY_RULE`, so "Only these rules" from another choice starts with it.
- `transfersErrors(inputs, limits)` checks before the review: a rule with no network, "Only these
  rules" with no rule, "Only these servers" with no server, and each count over the limit of the
  schema. It checks only the choice that shows. The server checks the form of each address and
  network.
- `transfersLimits(spec)` gives the limits at run time (ADR-031). `zone.toml` takes the limits of
  `[zones]`, so the limits of the rules and of the servers are those of `zones.transfer.allow` and
  `zones.notify` in `ServerPatch`, as `rulesOf` of `lib/drafts/rules.ts` reads them. The limit of
  the networks of one rule is that of `TransferAllow.from`. A limit that the schema does not give
  is left to the server.
- The footer holds Cancel and "Review". Cancel follows ADR-049.4: with a change, the first click
  arms "Discard changes". "Review" is off while `transfersEdited` is false, as the save bar of the
  records shows only with a change.
- `transfersEdited(read, inputs)` tells the drawer whether the form holds a change. It compares the
  choice and the entries of the choice that shows with the read. A change that the user takes back
  counts as no change (ADR-049.4). Text under a choice that does not show counts as no change too,
  because the body does not send it.

The review takes the place of the form in the drawer (ADR-049.5). `transfersReview` lists each
changed setting under its label, with "Old value" and "New value" (`settings.reviewOld` and
`settings.reviewNew`). Each value is the word of its choice, then its rules or its servers, such as
"Only these rules", then "From 192.0.2.53" and "From 198.51.100.0/28". The footer holds Cancel,
"Back" and "Save changes". Cancel stays in the review, so a close that arms it shows on it, and the
arm ends when the focus moves to "Back" (ADR-049.4). "Back" returns to the form with what the user
typed, and puts the focus on "Review". The server has no dry run of `zone.toml`, so the review
shows no line about a check (ADR-036.6).

- `transfersBody(read, inputs)` holds only the keys that changed. It compares with
  `replication.transfer.allow` and `replication.notify` of the read. The PATCH key
  `transfer.allow` is the list of rules, an empty list for "Nobody", or `null` for the rules of the
  DNS settings. `notify` is the
  list of servers, an empty list, or `null`. A list equal by text to the read is no change. The
  server also compares the checked lists, so `192.0.2.53` against the read `192.0.2.53:53` changes
  nothing there.
- `transfersSaveBody(rows, read, inputs, sent)` gives the body that "Save changes" sends: the keys
  of `transfersBody` for the rows that the drawer shows, and no other key. After `unknown`, it
  gives `sent`, the body that went, so "Save changes" sends it again with its key, also where the
  new read already holds the change. The server then gives the first answer under the key again.
- The save sends `changeZone` with the body, the tag of the read of the zone in `If-Match`, and a
  key through `sendKeyed`. The key takes the rule of ADR-038.3, because the route keeps its first
  refusal under the key. `keyFor` gives the key of the pending save while the body is the same.
  After an outcome, `transfersPendingAfter` keeps the key only after `unknown`, `aborted`, and a
  failure with the status 0, 408, 429 or 503. Every other outcome takes a new key next time. So a
  save after a 409 `zone-frozen` and a thaw does not get the old refusal again. The rule is the
  one of `recordsPendingAfter` without its exception for `recovery-owed`, which only the route of
  the records answers. The tag of the read does not go in the body of the key.
- After each outcome, the page reads the zone and the list, and not the records, as a turn does
  (`readsAfter`).

`transfersStep(outcome, name)` gives what the drawer does with each answer:

| Answer                           | What the drawer does                                                                          |
| -------------------------------- | --------------------------------------------------------------------------------------------- |
| `saved`                          | It closes. The toast "Transfers of home.arpa saved as revision 45" links to the revision      |
| 409 `stale-revision`             | It stays on the form with the inputs, on the new read. The line `zones.transfers.moved` shows |
| 409 `zone-frozen`                | It closes, with the `failed` toast "Thaw the zone first."                                     |
| 404                              | It closes. The toast "{{name}} is gone. Another change removed it." The page goes to the list |
| 422 with `transfer.allow[i]...`  | It goes back to the form. The words of the server show under the Networks of rule i + 1       |
| 422 with `notify` or `notify[i]` | It goes back to the form. The words of the server show under the servers                      |
| Another 422, a 400 or a 403      | It goes back to the form. The words of the server show above the fields                       |
| Any other `failed`               | It goes back to the form. The words of the server show above the fields, and the drawer stays |
| `unknown`                        | It stays on the review, with the line of a form. "Save changes" sends the same body and key   |
| `aborted`                        | Nothing shows, because the page went away. The key stays for the next save                    |

After a 409 `stale-revision`, the page reads the zone again. The drawer keeps the read that the
form opened from. `transfersRebase(opened, read, inputs)` moves each setting that the user did not
change against that read onto the new read. A setting that the user changed keeps the inputs, as
the records draft does (ADR-038.2, ADR-051). So a save never sends an old value back over the other
change, and only a setting that both users changed is written over. The review compares the inputs
with the new read, so for such a setting it shows the value of the other change as the old value.
The drawer shows no pick of two values, as the settings form does (ADR-043). The focus moves to the
line or to the words of the server, as in the Add form of `01-zones.md`. "Any other `failed`"
covers a 500, a 408, a 429, a 503 and a failure with no answer, the status 0.

- The line `zones.transfers.moved` names the newer of two revisions: that of the 409, and that of
  the tag of the read that follows it.
- A refusal at a place that the form does not show, such as a rule that is not there, shows above
  the fields, so the words of the server are never lost.
- The drawer stays while a read freezes the zone, so a save then gets the 409 `zone-frozen` of the
  server. When a read takes "Edit" away, the focus that it held goes to the line "Thaw the zone
  first.".

### The History page

A revision with the origin `witness` says "Serial witness" where the page names who made it, in
place of the word of the server. The serial witness makes such a revision: it writes a moved
serial into the files of a zone. `revisions.origin.witness` holds the word, and `whoOf` of
`features/history/view.ts` gives it, as for `filesystem` and `cluster`.

Two more origins with nobody behind them have a word too. A revision with the origin
`dynamic-update` says "Dynamic update": a DNS message changed the records of a zone (RFC 2136).
A revision with the origin `acme` says "Certificate order (ACME)": the server wrote the record of
a DNS check into a zone, to get its own certificate. For these three origins, the server gives the
zone as the `actor`, and the page shows the word in its place.

The header line of a settings form names the same three origins. `headerPhrase` of
`features/settings/header.ts` gives `settings.header.byUpdate`, `settings.header.byAcme` and
`settings.header.byWitness`, as it gives `settings.header.byCluster` for `cluster`.

### The states

- The DNS page has the loading, error and conflict states of the settings form (`01-forms.md`).
- The panel loads with the page of the zone, and shows the error of the page with it.
- While `GET /api/server` loads, a row that takes the value of `[zones]` shows a gray line under
  its choice. If the read fails, the row says "The DNS settings did not load.", with "Try again".
- Empty: "Nobody" is a value, not an empty state. A primary zone with none of the four fields in its
  read has no panel.
- Refused: a `viewer` sees no "Edit". A refusal of the save shows as the table above says.

### Words on the screen

| Key                                                    | Text                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `settingsSections.server.transfers`                    | Transfers and NOTIFY                                                                                                                                                                                                                                                                    |
| `settingsFields.server.zones.transfer.allow.label`     | Who can transfer the zones                                                                                                                                                                                                                                                              |
| `settingsFields.server.zones.transfer.allow.help`      | The zones that name no rules of their own use these rules. A rule lists the networks of a secondary server. No rule means nobody, this server included.                                                                                                                                 |
| `settingsFields.server.zones.notify.help`              | At each change of its serial, a zone tells these secondary servers. One on each line, such as 192.0.2.53 or [2001:db8::53]:5300. Without a port, the server uses port 53. A zone that has its own list uses that list. Empty means nobody.                                              |
| `settingsTableMembers.zones.transfer.allow.from.label` | Networks                                                                                                                                                                                                                                                                                |
| `settingsTableMembers.zones.transfer.allow.from.help`  | The addresses or networks of a secondary, one on each line, such as 192.0.2.53 or 198.51.100.0/28.                                                                                                                                                                                      |
| `settings.table.add.zones.transfer.allow`              | Add a rule                                                                                                                                                                                                                                                                              |
| `settings.table.editTitle.zones.transfer.allow`        | Edit the rule from {{suffix}}                                                                                                                                                                                                                                                           |
| `settings.table.about.zones.transfer.allow`            | A secondary server at one of these networks can transfer the zones.                                                                                                                                                                                                                     |
| `settings.table.emptyOf.zones.transfer.allow`          | Nobody can transfer a zone.                                                                                                                                                                                                                                                             |
| `settings.table.ruleFrom`                              | From <networks>{{networks}}</networks>                                                                                                                                                                                                                                                  |
| `settings.table.theRule`                               | The rule from <networks>{{networks}}</networks>                                                                                                                                                                                                                                         |
| `zones.transfers.title`                                | Transfers and NOTIFY                                                                                                                                                                                                                                                                    |
| `zones.transfers.titleOf`                              | Transfers and NOTIFY of {{name}}                                                                                                                                                                                                                                                        |
| `zones.transfers.titleInfo`                            | A zone transfer copies the whole zone to a secondary server, which then answers for it too. NOTIFY tells a secondary server that the zone changed, so it asks for the new version at once.                                                                                              |
| `zones.transfers.who`                                  | Who can transfer                                                                                                                                                                                                                                                                        |
| `zones.transfers.whoThisZone`                          | Who can transfer this zone                                                                                                                                                                                                                                                              |
| `zones.transfers.notify`                               | Servers to notify                                                                                                                                                                                                                                                                       |
| `zones.transfers.fromDns`                              | The rules of the DNS settings                                                                                                                                                                                                                                                           |
| `zones.transfers.listFromDns`                          | The list of the DNS settings                                                                                                                                                                                                                                                            |
| `zones.transfers.nobody`                               | Nobody                                                                                                                                                                                                                                                                                  |
| `zones.transfers.theseRules`                           | Only these rules                                                                                                                                                                                                                                                                        |
| `zones.transfers.theseServers`                         | Only these servers                                                                                                                                                                                                                                                                      |
| `zones.transfers.rule`                                 | Rule {{number}}                                                                                                                                                                                                                                                                         |
| `zones.transfers.networks`                             | Networks                                                                                                                                                                                                                                                                                |
| `zones.transfers.networksHelp`                         | One address or network on each line, such as 192.0.2.53 or 198.51.100.0/28.                                                                                                                                                                                                             |
| `zones.transfers.servers`                              | Servers                                                                                                                                                                                                                                                                                 |
| `zones.transfers.serversHelp`                          | One server on each line, such as 192.0.2.53 or [2001:db8::53]:5300. Without a port, the server uses port 53.                                                                                                                                                                            |
| `zones.transfers.addRule`                              | Add a rule                                                                                                                                                                                                                                                                              |
| `zones.transfers.removeRule`                           | Remove rule                                                                                                                                                                                                                                                                             |
| `zones.transfers.moreConditions`                       | This rule has more conditions, which the console does not show.                                                                                                                                                                                                                         |
| `zones.transfers.dnsSettings`                          | DNS settings                                                                                                                                                                                                                                                                            |
| `zones.transfers.dnsFailed`                            | The DNS settings did not load.                                                                                                                                                                                                                                                          |
| `zones.transfers.servedSerial`                         | Last serial served                                                                                                                                                                                                                                                                      |
| `zones.transfers.servedSerialInfo`                     | The newest serial that the server wrote down for the name of this zone. The zone never serves a serial below it. While a change is served, or while the zone is stopped, it can be ahead of the serial in the header. A secondary is up to date when it holds the serial in the header. |
| `zones.transfers.firstSerial`                          | First serial                                                                                                                                                                                                                                                                            |
| `zones.transfers.firstSerialInfo`                      | The serials of the zone stay less than 2^31 ahead of this one. At that point the zone stops until a command on the server starts a new history.                                                                                                                                         |
| `zones.transfers.off`                                  | The zone is off. It transfers to nobody and sends no NOTIFY.                                                                                                                                                                                                                            |
| `zones.transfers.stopped`                              | The zone is stopped. A transfer gets SERVFAIL, the answer that says that the server failed, and the zone sends no NOTIFY.                                                                                                                                                               |
| `zones.transfers.aname`                                | This zone holds ANAME records. No transfer carries them, so the server refuses every transfer of it and sends no NOTIFY.                                                                                                                                                                |
| `zones.transfers.noNetwork`                            | Add a network, or remove the rule.                                                                                                                                                                                                                                                      |
| `zones.transfers.noRule`                               | Add a rule, or pick Nobody.                                                                                                                                                                                                                                                             |
| `zones.transfers.noServer`                             | Add a server, or pick Nobody.                                                                                                                                                                                                                                                           |
| `zones.transfers.tooManyRules_one`                     | A zone holds {{count, number}} rule at most. Remove a rule.                                                                                                                                                                                                                             |
| `zones.transfers.tooManyRules`                         | A zone holds {{count, number}} rules at most. Remove a rule.                                                                                                                                                                                                                            |
| `zones.transfers.tooManyNetworks_one`                  | A rule holds {{count, number}} network at most. Remove a network, or add a rule.                                                                                                                                                                                                        |
| `zones.transfers.tooManyNetworks`                      | A rule holds {{count, number}} networks at most. Remove a network, or add a rule.                                                                                                                                                                                                       |
| `zones.transfers.tooManyServers_one`                   | A zone notifies {{count, number}} server at most. Remove a server.                                                                                                                                                                                                                      |
| `zones.transfers.tooManyServers`                       | A zone notifies {{count, number}} servers at most. Remove a server.                                                                                                                                                                                                                     |
| `zones.transfers.review`                               | Review                                                                                                                                                                                                                                                                                  |
| `zones.transfers.saved`                                | Transfers of {{name}} saved as revision {{revision}}                                                                                                                                                                                                                                    |
| `zones.transfers.moved`                                | Another change came first. The review now compares your values with revision {{revision}}.                                                                                                                                                                                              |
| `revisions.origin.witness`                             | Serial witness                                                                                                                                                                                                                                                                          |
| `revisions.origin.dynamic-update`                      | Dynamic update                                                                                                                                                                                                                                                                          |
| `revisions.origin.acme`                                | Certificate order (ACME)                                                                                                                                                                                                                                                                |
| `settings.header.byUpdate`                             | Running revision {{revision}}, from a dynamic update: {{summary}}                                                                                                                                                                                                                       |
| `settings.header.byAcme`                               | Running revision {{revision}}, from a certificate order (ACME): {{summary}}                                                                                                                                                                                                             |
| `settings.header.byWitness`                            | Running revision {{revision}}, by the serial witness: {{summary}}                                                                                                                                                                                                                       |

The keys `zones.thawFirst`, `zones.gone`, `feedback.back`, `settings.showInHistory`,
`settings.table.editLabel` and `settings.table.removeLabel` exist already. `{{suffix}}` of the table
keys takes the name that `entryName` gives. The help of `zones.notify` replaces the old text, which
said that the server does not send the notice yet.

### What this feature does not do

- Secondary zones, the NOTIFY that this server gets, and `notify_from`, wait for server feature
  12.09. The TSIG keys, and the condition `key` of a rule, wait for 12.05. TSIG (transaction
  signatures, RFC 8945) signs a DNS message with a key that two servers share. A transfer over TLS
  (Transport Layer Security, the encryption of HTTPS) waits for 12.06. Each gets its own feature
  file.
- The counts of transfers and of NOTIFY rounds are metrics of the server, and no route answers
  them. The query log already shows a transfer as a row with the type AXFR or IXFR.

## Tasks

- [x] Write the API types and `tests/fixtures/openapi.json` from the OpenAPI document of the server
      on `main`. Fix the code and the tests that the enums of the new schema refuse, and the tests
      of the probes of the overview whose fields the schema now has. Route: `GET /api/openapi.json`,
      on `main`. (about 160 lines by hand)
- [x] Add the section "Transfers and NOTIFY" to the Zones tab of the DNS page, with
      `zones.notify` and a read-only `zones.transfer.allow`: `flatten`, `TABLE_MEMBERS`,
      `entryName`, the row of a rule and the words. Make the fields tests read the field from the
      read schema, and add the test that fails once `ServerPatch` gains the key. Extend the tables
      and words tests. Update `manual/settings.md`. Route:
      `GET /api/server`, on `main`. (about 250 lines)
- [x] Give the origin `witness` its word on the History page, with its test. Update
      `manual/history.md`. Route: `GET /api/revisions`, on `main`. (about 40 lines)
- [x] Let a writer add, change and remove the rules of `[zones]` on the DNS page: the field is no
      longer `readOnly`, with the entry form, the review line and the place of a refusal. Update
      `manual/settings.md`, and remove the row of the route from `server-requests.md`. Route:
      `PATCH /api/server` with `zones.transfer.allow` (needs the task "`config` and `api`:
      `PATCH /api/server` takes `zones.transfer.allow`" of server `02-axfr.md`). (about 250
      lines)
- [x] Write the API types of the read of a zone with `replication`, its rules and its notify list.
      Write `transfersRows`, `transferChoice`, `notifyChoice`, `transfersNote` and
      `canChangeTransfers`, with `transfersEdit`, in `features/zones/transfers.ts`, with their
      tests. Route:
      `GET /api/zones/{id}` (needs the task "`api`: `GET /api/zones/{id}` answers the rules of
      `[[transfer.allow]]`" of server `02-axfr.md`, and the task "`api`: `GET /api/zones/{id}`
      answers the notify list" of server `04-notify.md`). (about 250 lines)
- [x] Add the panel "Transfers and NOTIFY" to the page of one zone, read-only, with the read of
      `GET /api/server` and its states. Extend `tests/features/zones/words.test.ts` to this file.
      Update `manual/zones.md`, and remove the rows of the read from `server-requests.md`. Routes:
      `GET /api/zones/{id}` (needs the task above) and `GET /api/server`. (about 300 lines)
- [x] Write `transfersErrors`, `transfersEdited`, `transfersBody`, `transfersStep` and
      `transfersPendingAfter` in `features/zones/transfers.ts`, with their tests. Route:
      `PATCH /api/zones/{id}` with `notify`, on `main`, and with `transfer.allow` (needs the task
      "`config` and `api`: ... `PATCH /api/zones/{id}` takes `transfer.allow`" of server
      `02-axfr.md`). (about 350 lines)
- [x] Write `transfersReview`, `transfersRebase` and `transfersSaveBody` in
      `features/zones/transfers.ts`, with their tests, the body of the transfers in `ZoneChange`,
      and the save of the drawer in `features/zones/use-transfers-save.ts`. No screen changes.
      Route: `PATCH /api/zones/{id}`, on `main`. (about 200 lines, the first part of the task of
      the drawer)
- [x] Add "Edit" to the panel: the form drawer, the review and the save of "Servers to notify", in
      `features/zones/transfers-form.tsx`. Update `manual/zones.md`. Route:
      `PATCH /api/zones/{id}` with `notify`, on `main`. (about 450 lines, the second part)
- [x] Add "Who can transfer this zone" to the drawer, with the rules in place: "Networks", "Remove
      rule", "Add a rule", the checks of each rule and the place of a refusal under the Networks
      of its rule. Update `manual/zones.md`, and remove the row of `transfer.allow` from
      `server-requests.md`. Route: `PATCH /api/zones/{id}` with `transfer.allow`, on `main`.
      (about 190 lines, the third part)
- [x] Add "Last serial served" and "First serial" to the panel, with their tests. Update
      `manual/zones.md`, and remove the row from `server-requests.md`. Route: `GET /api/zones/{id}`
      with `served_serial` and `first_serial` (needs task 19, "What an operator sees", of server
      `01-serial-witness.md`). (about 150 lines)
- [x] Check the DNS page, the panel and the drawer in Chrome against a scratch Tadoru, with a BIND
      secondary. Read `manual/settings.md` and `manual/zones.md` whole against the screens, and
      write what the check found under Testing.
      It needs BIND, which the development machine does not have, so it moved to
      `99-reference/manual-tests.md`, where it stays open until a run passes (the maintainer,
      2026-11-04).

Five lines that this design found, and that it does not change:

- [x] `docs/07-parity/00-phase.md`, the table "Functions of later server phases": the rows of the
      TSIG keys, the secondary zones and the conversion of a zone still give the numbers of server
      phase 12 from before server ADR-191. The TSIG keys are now 12.05, the secondary zones 12.07
      and 12.09, and the conversion 12.09. The row of the local copy of the root zone had the same
      fault, and it is now 12.10.
- [x] The History page shows the words of the server for the origins `dynamic-update` and `acme`.
      Give each a word, as task 3 does for `witness`. The header line of a settings form
      (`headerPhrase` of `features/settings/header.ts`) shows the word of the server for
      `witness`, `dynamic-update` and `acme`. Give each its line there too.
- [x] Give the title of `PanelSection` and of the ANAME table the weight 600 that
      `03-design-system.md` gives every heading (the maintainer, 2026-11-03). Both used 500, as did
      the headings of the Cache, Accounts and History pages and the group titles of the review of
      the Blocklists and Rules pages. They all use 600 now. The small gray title of a card stays
      at 400, because it is the label of a number and not a heading (`03-design-system.md`).
- [x] Take the screenshots of the panel titles at 600, both themes and 360 px.
      The maintainer takes them by hand, so they moved to `99-reference/manual-tests.md` (the
      maintainer, 2026-11-04).
- [x] `FormDrawerCancel` drops the arm when it unmounts, so a change of view never shows an armed
      Cancel. Safari and Firefox on macOS do not focus a clicked button, so the blur of Cancel does
      not end the arm when the review goes back to the form.

The first three tasks need no new route. The tasks that need a route wait for it, in the order of
this list. The task of the two serials can land before task 5 where its route comes first: it
then adds the panel with the two serial rows alone.

## Testing

- `tests/lib/drafts/values.test.ts`: `flatten` gives `zones.transfer.allow` from a `zones.transfer`
  with rules, an empty list for `null`, and no `zones.transfer` key.
- `tests/lib/drafts/tables.test.ts`: the members of `zones.transfer.allow` match `TransferAllow` of
  the fixture.
- `tests/lib/drafts/fields.test.ts`: the section `transfers` holds `zones.transfer.allow` and
  `zones.notify`, and `zones` no longer holds `zones.notify`. The field reads `ServerPatch`, and
  `readOnly` holds for `api_listen` and `console_listen` alone.
- `tests/lib/drafts/draft.test.ts`: `fieldOfProblem` of `zones.transfer.allow[1].from` gives the
  field. A changed list of rules is the whole list in the body, and the last "Remove" sends `[]`.
- `tests/lib/drafts/values.test.ts`: `valueShape` with the field gives the networks of each rule,
  and "Nobody" for no rule.
- `tests/lib/drafts/tables.test.ts`: `entryName` of a forward, of an anchor and of a rule with two
  networks.
- `tests/features/settings/words.test.ts`: each table has `add`, `editTitle` and `about`, and the
  rule has `emptyOf`.
- `tests/features/history/view.test.ts`: the origin `witness` gives its word, and an unknown origin
  still gives the word of the server.
- `tests/features/zones/transfers.test.ts`:
  - `transfersRows` of a copy of the fixture with `replication` in `ZoneRow` and `transfer` in
    `ReplicationRow`: a read with `replication.transfer` set to `null` shows "The rules of the DNS
    settings". Controls: with no `replication` in `ZoneRow`, no row of the transfers and of NOTIFY
    shows. With no `transfer` in `ReplicationRow`, that row does not show. The same for `notify`,
    and for the two serials in `ZoneRow`.
  - `serialLines` gives each serial of the read, 0 included, and `null` for a read without it,
    which shows a dash. A served serial ahead of the serial of the zone shows as it comes.
    `showsPanel` gives no panel where only serial rows with a dash would show.
  - `transferChoice` of `null`, of `{ "allow": [] }` and of rules. `notifyChoice` of `null`, of
    `[]` and of a list.
  - `transfersBody` maps `replication.transfer.allow` to the PATCH key `transfer.allow`.
  - `transfersNote` of a zone that is off, stopped, with `anames`, and of a zone at its files,
    which gives no line. A zone that is off and holds ANAME records gives the line of the zone that
    is off.
  - `canChangeTransfers` of each role, of a frozen zone, of a zone that is off and of a stub.
    `transfersEdit` gives an `operator` of a frozen zone the line "Thaw the zone first.", and a
    `viewer` no line.
  - `transfersErrors` of an empty rule, of "Only these rules" with no rule, of 17 rules and of 65
    networks against the limits of the fixture, and of "Only these servers" with no server.
  - `transfersEdited`: a change of the choice is a change. A change that the user takes back is
    none. Text typed under a choice that does not show is none.
  - `transfersBody` of each choice from each choice of the read: a list, `[]` and `null`. A choice
    that did not change leaves its key out. A rule with a member `key` keeps it.
  - `transfersStep` of each row of the table of the answers, the row of any other `failed` and the
    row of `aborted` included. A 422 with `transfer.allow[1].from` gives rule 2.
  - `transfersPendingAfter`: after a 409 `zone-frozen`, the same body takes a new key. After
    `unknown`, `aborted` and a 503, the key stays.
  - `transfersRebase` and `transfersSaveBody`: after a 409, a change of the notify list alone
    sends and reviews the notify list alone, and a setting that the user changed keeps the
    inputs. The body holds only the rows of the drawer. After `unknown`, the same body goes
    again, also to a read that holds it.
- `tests/features/zones/words.test.ts`: holds `common.json` to the table of this file too. No key
  is in two tables.
- By hand, against a scratch Tadoru on the server `main` with the routes of each task:
  - The DNS page with no rule, with two rules, and with a rule of 64 networks. Add, change and
    remove a rule, and save. Send `0.0.0.0/0`, and read the warning in the log of the server. Send
    a network in a wrong form, and read the refusal under the field.
  - The page of a zone that takes the rules of `[zones]`, of a closed zone, and of a zone with its
    own rules. Change each one to each other choice, and read the file `zone.toml` after each save.
  - Save from a second tab after a change in the first, and read the line of the 409. Freeze the
    zone, and see that "Edit" goes.
  - With BIND as a secondary: allow its address, and run `dig axfr` from its machine. Add it to the
    notify list, change a record, and see that BIND moves to the new serial in seconds.
  - A zone with an ANAME record, a zone that is off, and a stub.
  - Each screen at 360 px and wide, in both themes, and with the keyboard only. Tab and the arrow
    keys reach each radio button. After the drawer closes, the focus is on "Edit".

## Decisions

The review of the first draft asked seven questions. Zeus, who leads the work, answered them on
2026-11-03, while the maintainer was away. The maintainer can change each answer.

1. The settings of one zone go in a panel on the page of the zone, with a form drawer from its
   "Edit" (ADR-049). The draft row of phase 07 now says so, in place of a Transfers tab.
2. "Servers to notify" moves from "Zone defaults" to the new section "Transfers and NOTIFY".
3. The rules of the DNS page turn editable in a console task, in the release of the route (ADR-007,
   ADR-013.4). The console does not read the schema of a `PATCH` to decide it.
4. The drawer edits the rules in place, and the DNS page keeps its entry form (ADR-033). ADR-051
   records it.
5. The panel does not show how much serial space is left. The server owns that rule.
6. The console does not read the cause of a witness stop from the words of `reason`.
   `docs/99-reference/server-requests.md` asks for a code of the cause in a field of its own.
7. After a 409, the drawer keeps the inputs over the new read, with no pick of two values
   (ADR-038.2). ADR-051 records it.
