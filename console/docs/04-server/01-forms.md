# The Settings Forms

## What

A settings form shows one settings file of the server and changes it. The DNS page shows
`server.toml`, and the This node page shows `node.toml`. Both pages are the same form with
another file. Each save goes through a review list and one `PATCH` with `If-Match` and an
`Idempotency-Key`. As the review list opens, the server checks the change with no save, so a
refused value shows before any revision exists. A save that meets another change keeps the edits of the user on top of the
newer revision. The form asks only where both changes touched the same setting.

## Why

Without the form, an `operator` or an `admin` must edit the TOML files on the server, with no
check before the server reads them. One wrong DNS setting can stop name lookups for the whole
network. So every save shows its changes first (ADR-016), and a save can never apply twice.

## Routes

| Route                    | Role                  | What the form does with the answer                             |
| ------------------------ | --------------------- | -------------------------------------------------------------- |
| `GET /api/server`        | Any role              | Shows `server.toml`, with the tag from `ETag`                  |
| `PATCH /api/server`      | `operator` or `admin` | Saves the changed settings of `server.toml`                    |
| `POST /api/server/check` | `operator` or `admin` | Shows in the review what the save of `server.toml` will answer |
| `GET /api/node`          | Any role              | Shows `node.toml`, with the tag from `ETag`                    |
| `PATCH /api/node`        | `operator` or `admin` | Saves the changed settings of `node.toml`                      |
| `POST /api/node/check`   | `operator` or `admin` | Shows in the review what the save of `node.toml` will answer   |

- `lib/api/settings.ts` holds six functions, three for each file:

  | Function                                   | Route                    |
  | ------------------------------------------ | ------------------------ |
  | `readServerSettings(signal?, send?)`       | `GET /api/server`        |
  | `changeServerSettings(body, guard, send?)` | `PATCH /api/server`      |
  | `checkServerSettings(body, guard, send?)`  | `POST /api/server/check` |
  | `readNodeSettings(signal?, send?)`         | `GET /api/node`          |
  | `changeNodeSettings(body, guard, send?)`   | `PATCH /api/node`        |
  | `checkNodeSettings(body, guard, send?)`    | `POST /api/node/check`   |

- `guard` is `{ ifMatch: string; idempotencyKey: string; signal?: AbortSignal }`. A change of a
  settings file always sends all three. So does its check.
- A read gives `{ settings, etag }` as its data. The form reads it with `settingsQuery(file)`,
  under the key `["settings", file]`. The data of a query has no tag of its own, so the tag
  travels inside the data. Each new answer runs `takeRead` of `features/settings/reads.ts`.
- Every setting is in the answer, with its default filled in. `root_hints` is the one exception.
  It is `null` while the file leaves it out.
- The body of a `PATCH` is a JSON object of settings. A setting of `[zones]` goes by its dotted
  name, such as `zones.default_ttl`. An object and an empty body each answer 400. A `null` puts
  the setting back to its default (ADR-032). The server refuses an unknown key.
- The type of the body is `Record<string, SettingValue>`. `SettingValue` is a boolean, a number,
  a string, an array of numbers and strings, or `null`. So the type itself keeps an object out of
  the body.
- After a save, the draft takes the saved values as its base until the read again. A `null` of
  the body takes the default of the rules there, so the read again finds no conflict.
- One `PATCH` is one revision. A success answers 200 with `Applied`: `{ revision, command,
still_stored? }`. `still_stored` lists `{ column, rows?, clear_with }` for each privacy setting
  that the change turned off. `column` is `name` or `client`.
- One revision counter covers every settings file. So a change of `node.toml` makes the
  `If-Match` of the DNS form stale too.
- The answers of a `PATCH` that the form handles:

  | Answer                                | Meaning                                                         |
  | ------------------------------------- | --------------------------------------------------------------- |
  | 200                                   | Saved. A replay of a known key gives the first success again    |
  | 409 `/problems/stale-revision`        | Another change came first. `current_revision` holds the new one |
  | 409 `/problems/already-refused`       | The replay of a first try that the server refused, in `detail`  |
  | 409 `/problems/unfinished`            | The outcome of this key is not settled yet                      |
  | 409 `/problems/not-a-revision`        | The tag in `If-Match` is not a revision                         |
  | 422 `/problems/invalid-configuration` | A refused value, with `file`, `setting` and sometimes `line`    |
  | 503 `/problems/still-writing`         | No outcome after 20 seconds. The work goes on                   |
  | 503 `/problems/stopping`              | The server stops, and changed nothing                           |
  | 503 `/problems/too-many-changes`      | 8 changes wait, and the server changed nothing                  |
  | 400, 401, 403, 415, 429, 500          | The problem of the server, with its words                       |

- The server hashes the key with the body, and leaves the revision out. So the same key with the
  same body is the same command. A 200 replay has an empty `still_stored`.
- `setting` of a 422 is the name in the file, such as `max_retries`, `forwarders[2]` or
  `zones.retry`.
- A check takes the body of the `PATCH` as JSON, with the `If-Match` and the `Idempotency-Key`
  that the save reads. It runs every check of the save that binds nothing, and records nothing.
  So the key stays free for the save, and the server answers the check as it answers the save of
  the same key. A success answers 200 with `CheckedChange`: `{ revision?, unchanged, command?,
waits_for_restart, results_owed }`.
- `unchanged` with `command` means that the key names a change that the server applied. The
  save then gives that revision again. With any other key, `unchanged` is false.
- `results_owed` is true where a zone owes the result of a change of records. The save tries it
  first, so the save can answer otherwise, and the answer of the check is provisional. A 422, a
  409 `zone-frozen` and a 409 `zone-state` can carry `"results_owed": true` too. `Problem` in
  `lib/api/problem.ts` keeps it.
- A refusal of a check is the refusal of the save: a 422 with `setting`, or a 409 such as
  `stale-revision` or `already-refused`. A 503 `still-checking` comes after 20 seconds, and a
  503 `too-many-changes` while 8 changes wait. Both say that the check did not finish.
- A check cannot see the bind of a listener. A port in use passes the check, and the save
  refuses it.
- Five changes apply only after a restart: a move of `metrics_listen`, turning it off, a new
  `udp_workers`, a longer `clock_grace_minutes`, and a change of the device of a served DNS listen
  address (server 11.06 task 14, `07-parity/01-new-settings.md`, task 9). Turning `metrics_listen`
  on applies at once. The schema marks these settings with `x-restart`, the six listen lists among
  them (ADR-031).

## Design

The page map approves the design in "The settings forms" (`05-page-map.md`). This file follows
it. The choices below go past the page map, and the maintainer reviews them:

- The sections are topics, not the tables of the file. Both files are mostly plain keys. So a
  section for each table gives one section of 42 fields. `[zones]` keeps a section of its own.
- A `viewer` sees each value as text, with no input and no save bar.
- A save with no answer is sent again by a fixed rule: two resends, 2 seconds apart.
- The key belongs to the draft, not to one click. It stays until the outcome is known or the body
  changes.
- The merge after a conflict follows a table of four rows. "Read again" with edits runs it too.
- The header gives the name of the page and the file, with "Read again" on the right. It shows no
  line of the running revision, because the summary of a revision can be a long list. The History
  page shows each revision and what it changed. The maintainer asked for this on 2026-11-06
  (decision 225), in place of the line "Running revision 41, by dana: ..." of task 18.
- The sections are in tabs that group related sections (ADR-024). The maintainer asked for the
  tabs on 2026-10-18.
- On a wide screen, each setting is a row of two columns (ADR-025). The maintainer asked for
  them on 2026-10-18. A short text of one sentence goes under the label, and the whole help opens
  from an info button beside the label (ADR-067). The maintainer asked for this on 2026-11-06
  (decision 318). The drawing below shows the narrow layout, with `(i)` for the button.

```
+----------------------------------------------------------------------------+
| DNS                                                         [Read again]   |
| File server.toml, shared by every node                                     |
+----------------------------------------------------------------------------+
| [Resolving /] [Cache and DNSSEC] [Safety] [Query log and privacy] [Zones]  |
| Resolution                                                                 |
|   Resolution mode (i)       [Forward v]                                    |
|   Short text.                                                              |
|   Default: forward.                                                        |
| | Retries after a failure   [ 4 ]                                          |
| | From 0 to 10. Default: 2.                                                |
| Upstreams                                                                  |
|   ...                                                                      |
+----------------------------------------------------------------------------+
| 2 changes                              [Discard]  [Review and save]        |
+----------------------------------------------------------------------------+
```

### The field table

`lib/drafts/fields.ts` describes each setting of `server.toml` and `node.toml` in a table
(ADR-022). An entry is data. The rules of a setting come from the schema of the server at run
time, and `withRules` puts them on the field (ADR-031):

| Part       | Holds                                                                                  |
| ---------- | -------------------------------------------------------------------------------------- |
| `key`      | The name in the body of a `PATCH`, such as `cache_bytes` or `zones.retry`              |
| `file`     | `server` or `node`                                                                     |
| `section`  | The id of its section on the page                                                      |
| `kind`     | `switch`, `whole`, `text`, `choice`, `list`, `ports` or `table`                        |
| `unit`     | `bytes`, `seconds`, `milliseconds`, `minutes`, `days` or `percent`                     |
| `readOnly` | True for `api_listen` and `console_listen`                                             |
| `least`    | From the rules: the smallest number, count of entries, or count of characters or bytes |
| `most`     | From the rules: the largest number, count of entries, or count of characters or bytes  |
| `fallback` | From the rules: the default of a number or a text                                      |
| `choices`  | From the rules: the closed words of a `choice`, such as `forward`                      |
| `restart`  | From the rules: true where the schema says `x-restart`                                 |
| `bytes`    | From the rules: true where the schema says `x-max-bytes`, so the text counts bytes     |

- `whole` is a whole number. `list` is a list of text, one entry on each line. `ports` is
  `exclude_ports`: a number for one port, or text such as `8000-8100` for a range. `table` is a
  list of tables, edited one entry at a time (`02-dns.md`, "Lists of tables", ADR-033).
- The label, the short text and the help of a field are keys of `common.json`, such as
  `settingsFields.server.cache_bytes.label`, `settingsFields.server.cache_bytes.short` and
  `settingsFields.server.cache_bytes.help`. The console writes them in plain words. They are not
  the description of the schema. The short text is one sentence of at most 16 words, from the
  help with no new fact (decision 318).
- `limitsPhrase(field)` gives the line under the short text: "From 1 to 300 seconds. Default: 60." The
  numbers come from the rules, so the words in `common.json` never repeat them. A field with a
  default and no limit gives "Default: 60." alone.
- `limitsPhrase(field)` gives the line as a list of parts, one `Phrase` for each sentence. A field
  with no limit and no default gives an empty list. The value `unit` is the id of the unit, such
  as `seconds`, and the component puts the words of `settings.unit.seconds` there.
- A list counts its entries, "Up to 64 entries.", and a text field counts its characters, "From 1
  to 63 characters.". A text whose schema gives `x-max-bytes` counts bytes of UTF-8 in place of
  characters, with `x-max-bytes` as its upper limit, "From 1 to 255 bytes." (`settings.limits.bytes`),
  because the server counts bytes there, as for `outbound_proxy_user`. A lower limit of 0 says
  nothing, so it goes.
- `fallback` is on a `whole`, a `choice` or a `text` field. A switch or a list gives its default
  in words, such as "On by default", so it has no `fallback`.
- `rulesOf(spec, file)` reads the body schema, `ServerPatch` or `NodePatch`, for the limits, the
  closed words and `x-restart`. It reads the read schema, `Server` or `Node`, for the default. A
  setting of `[zones]` takes its default from the schema that `zones` refers to. A document with
  no rules gives empty rules, and a `choice` with no closed words becomes a `text` field. If the
  document did not load, the form says "The console cannot read the rules of the server. Limits,
  defaults and restart marks are missing." above the tabs.
- A `table` counts its entries too: "Up to 32 entries."
- A test reads `ServerPatch` and `NodePatch` from the fixture. Each name of the schema is in the
  table, and each key of the table is in the schema. The kind matches the type of the schema:

  | Kind             | Type of the schema      |
  | ---------------- | ----------------------- |
  | `switch`         | A boolean               |
  | `whole`          | An integer              |
  | `text`, `choice` | A string                |
  | `list`           | An array of strings     |
  | `ports`          | An array of `PortEntry` |
  | `table`          | An array of objects     |

- The choices of today, from the `enum` of each property:

  | Setting              | Choices                                   |
  | -------------------- | ----------------------------------------- |
  | `resolution`         | `forward`, `recurse`                      |
  | `ipv6`               | `enabled`, `disabled`, `preferred`        |
  | `qname_minimization` | `relaxed`, `strict`, `off`                |
  | `ecs_accept`         | `off`, `trusted`                          |
  | `dnssec_sha1`        | `insecure`, `validate`                    |
  | `zones.serial`       | `increment`, `unixtime`, `date`           |
  | `acme_challenge`     | `http-01`, `tls-alpn-01`, `dns-01`        |
  | `log_level`          | `error`, `warn`, `info`, `debug`, `trace` |
  | `log_format`         | `text`, `json`                            |
  | `mode`               | `zero`, `nodata`, `nxdomain`, `address`   |
  | `private_relay`      | `allow`, `block`                          |

- `ecs_send` and `acme_directory` take open text, so they are `text` fields. Their help names the
  usual words, such as `off` or `24/56`.
- If the value of a `choice` is not in its list, the field keeps that value as one more choice,
  with the word of the server. A newer server can add a word.

### The values of a field

`lib/drafts/values.ts` holds the rules of one value:

- `flatten(answer)` turns the `zones` object of the answer into the `zones.*` keys. It keeps
  the other keys as they are.
- `inputOf(field, value)` gives the text of the input, or a boolean for a `switch`. A list joins
  its entries with a line break. A `null` gives an empty input, and the field says "Not set".
- `valueOf(field, input)` gives `{ ok: true, value }` or `{ ok: false, problem: Phrase }`:
  - `whole`: digits only, with an optional minus sign. Else "Enter a whole number".
  - `list`: one entry for each line that is not blank, trimmed.
  - `ports`: a line of digits becomes a number, and any other line stays text.
  - `text` and `choice`: the text as it is. `switch`: the boolean.
- The console checks the shape only. The server checks the range, because its rules decide and a
  copy can drift. The check of the review shows a range error before "Save changes" (ADR-036).
- `sameValue(a, b)` compares two values in depth. A list compares entry by entry, in order.

### The draft

`lib/drafts/draft.ts`. A draft is `{ base, etag, revision, edits, pending }`:

- `base` is the flat copy of the answer that the form shows. `etag` is the `ETag` of that read,
  such as `"41.9f86d081884c7d659a2feaa0c55ad015"`. The form sends it back in `If-Match` as it
  came, and no code builds a tag (ADR-029).
- `revision` is the revision of `base`, for the merge and the toasts. A read takes it from its
  tag. A save gives it from `Applied` until the next read.
- `pending` is `{ key, body }` of the last save with no known outcome, or `null`.
- `checked` is `{ key, body }` of the last check of the review, or absent ("The check in the
  review").
- `edits` maps a key to the input of the user. If an input gives the value of `base` again, it
  is no change, and its key leaves `edits`.
- An empty input on a field whose `base` is `null` is no change. An input of `null` puts the
  setting back to its default, and `bodyOf` sends it as `null` (ADR-032). A `null` input on a
  `null` value is no change.
- `changesOf(draft, rules)` gives one entry for each changed key, in the order of the table:
  `{ key, old, new, restart }`. `restart` comes from the rules. An input that does not parse gives
  a field error and no change.
- `bodyOf(changes)` gives the body of the `PATCH`: only the changed keys, with their values. The
  form never sends back the whole answer.
- `restartPhrase(changes)` gives "1 setting applies only after a restart of the server." With no
  restart setting among the changes, it gives nothing.
- `fieldOfProblem(file, problem)` removes an index such as `[2]` from the end of the setting and
  finds the field. `forwarders[2]` gives `forwarders`. Only a field of the file of the form counts
  (ADR-027). A setting of the other file, or a problem whose `file` names the other file, gives
  `null`. A setting that no editable field holds, such as `forward[0].to`, gives `null` too.
- `revisionOf(etag)` reads the revision of a tag of contract 2, `"<revision>.<record>"` with 32
  lowercase hexadecimal digits. `"41.9f86d081884c7d659a2feaa0c55ad015"` gives 41. Any other tag
  gives `null`, and so does a bare revision such as `"41"`.

### The form

- `features/settings/use-settings-form.ts` wires the rules for one file. It keeps the state of the
  form with `useReducer` over `formStep` of `features/settings/form-steps.ts`, the steps of a read,
  an edit, a pick, "Discard", the check and the save. `features/settings/` draws the form: the
  header, the sections, the fields, the save bar, the review list and a field in conflict.
- The header names the file and says whether every node shares it. "Read again" is on its
  right, as on the History page. Where the row has no room for it, the button goes under the name
  of the file.
- The form reads no list of revisions. The tag of the read stays on the draft, and the save sends
  it in `If-Match` as before (ADR-029).
- The sections are one column under the tabs. Each section has a heading and an id. "The tabs"
  below gives the rules of the tabs.
- The form is a container (`@container`). When it is 56rem wide or more (`@4xl`), each setting
  is a grid of two columns (ADR-025, ADR-067). The left column is at most 26rem wide and holds
  the label with its button, the short text, the limits and the error. The right column holds
  the input over both lines and fills the rest. A `text`, a `choice`, a `list`, `ports` and a
  `table` fill the column. A `switch` keeps its size at the start, and a `whole` field keeps its
  width with its unit. The conflict choice stays above the input in the right column. Beside a
  tall input, the label stays at the top. A thin line separates two rows. Under 56rem, a setting
  is one column, as before. The order of the parts in the page is the same in both layouts.
- Each field shows its label with the button of its help, its input, its short text, the line of
  its limits and its error, in that order (`03-design-system.md`). A `whole` field shows its unit
  after the input. The four large sizes in bytes, `cache_bytes`, `delegation_bytes`,
  `max_source_bytes` and `max_compiled_bytes`, carry `inWords` in `lib/drafts/fields.ts` and also
  show the size in words, such as "67.1 MB", with `formatBytes`. A size of a message, such as
  `edns_answer_payload`, stays in bytes.
- A `choice` is a native select. A `switch` is a switch. A `list` and `ports` are a text area
  with one entry on each line.
- A changed field has a mark at its left edge in the color `primary`, and "Changed" for screen
  readers. A state color is not used, because a change is not a fault.
- A `table` field shows one row for each entry, with "Edit" and "Remove", and a button that adds
  an entry. `02-dns.md` has the design, under "Lists of tables" (C3, ADR-033).
- If the answer holds a setting that the table does not know, it shows in a last tab, "Other
  settings". The section is read-only, with the name and the value as JSON text in the mono face.
- The save bar sticks to the bottom while the draft has changes. It says "2 changes", and offers
  "Discard" and "Review and save". "Discard" asks first with `Ask`: "Discard 2 changes?"
- "Read again" keeps the edits of the draft. It reads the file and runs `mergeAfterConflict`, as
  after a conflict. If the revision changed, the toast of the merge shows. With no edits, "Read
  again" only replaces `base`.
- The button of the help is an info icon beside the label, outside the `<label>` element, so a
  click on the label still focuses the input. Its name is `settings.about`, such as "About Cache
  size". A tap, a click, Enter or Space opens a popover, as the popup of a donut legend does, with
  the label as its title and the help as its text, 24rem wide and never wider than the screen. A
  pointer that rests on the button opens nothing. On a phone, the popup opens above the button,
  so it does not cover the input. On a wide row, a switch starts 3 px lower, so it meets the
  middle of the line of the label. Escape closes it and gives the focus back to
  the button. The input names the short text and the limits in `aria-describedby`. Where the help
  is the short text alone, the row has no button (ADR-067).
- A `viewer` sees each value as text with its label, its short text, the button of its help and
  its limits, in the same columns as an input. `ValueView` in `features/settings/value.tsx` shows the value by
  `valueShape`, as the review list and a field in conflict do. A switch says "On" or "Off", and
  a value that the file leaves out, an empty list and an empty text say "Not set". A select of
  a setting with no value starts on "Not set", so the first word is a real choice. The form shows no
  input, no save bar and no "Review and save". Inputs that refuse to type are a disabled
  stand-in, which ADR-007 refuses.
- The loading state is gray rows in the shape of the sections. A failed first read shows
  `Failure` with "Try again".
- No form polls (ADR-009). Each reads on open, on "Read again", and after each save.

### The tabs

The maintainer asked for the tabs on 2026-10-18 (ADR-024). They replace the list of section links
at the side.

- `TABS` in `lib/drafts/fields.ts` holds the tabs of each file: the id, the key of the label and
  the sections. Each section of `SECTIONS` sits in one tab, in the order of the page.
  `02-dns.md` and `03-this-node.md` give the groups.
- `lib/drafts/tabs.ts` holds the rules. `tabsOf` gives the tabs of a file. If the answer has a
  setting that the table does not know, "Other settings" is the last tab. `tabOf` gives the tab
  of a setting. `tabMarks` gives the mark of each tab from the draft. `parseTab` reads `?tab=`.
- The form uses the `tabs` primitive of shadcn. Inside a tab, each section keeps its heading.
- The form keeps one draft for all its tabs. The save bar counts the changes of every tab, and
  "Review and save" lists them all.
- A tab that holds a change, a field error or a conflict shows a mark after its label. The mark
  is an icon in a color, and the icon has words for a screen reader. One tab shows one mark:
  - An error: a field that does not parse, or the field that the server refused. A warning icon
    in `crimson`, with "Has an error".
  - A conflict: a setting that waits for a pick. A question icon in `ochre`, with "Has a
    conflict".
  - A change: an edit of the draft. A pencil icon in `primary`, with "Has changes".
- After a save, a field that the server refused opens its tab and takes the focus. After a
  merge, the first setting in conflict does the same.
- The active tab is `?tab=<id>` in the address, such as `?tab=privacy`. The form reads it from the
  search of the router. An id that no tab has, or no parameter, gives the first tab. A click on a
  tab replaces the address through `useOpenTab` of `hooks/use-address-tab.ts`, so "Back" leaves
  the page and does not go through the tabs.
- The list of tabs has the name "Groups of settings". The arrow keys move between the tabs, as
  the primitive does it. Enter or Space opens the tab that has the focus. Each tab has a visible
  focus ring.
- On a phone, the list of tabs scrolls sideways inside its own box. The page does not scroll
  sideways.

### The leave guard

- `contexts/unsaved.tsx` holds whether the page has changes. `UnsavedProvider` sits in the
  dashboard layout, and `useUnsaved` tells it the count of changes.
- With changes, `useBlocker` of the router stops a move to another path, and asks with `Ask`:
  "Leave this page?" The description says "Your 2 changes are not saved." A link, a move of code,
  and the Back and Forward buttons of the browser all ask
  (`docs/01-foundation/06-single-page-app.md`).
- "Log out" in the user menu is a button, not a `Link`. With changes, it asks first with the same
  words. The logout runs only after "Leave".
- The browser asks before a reload or a close, through `enableBeforeUnload` of the blocker.

### Review and save

- "Review and save" opens the review in the form drawer (ADR-049), with "Back" in place of
  "Cancel". "Back" closes the drawer, and the draft stays on the form. The review has one row for
  each change: the label of the setting, the old value and the new value. A list shows its
  entries, one on each line, in the mono face. `valueShape` in `lib/drafts/values.ts` gives the
  shape of each value. A switch says "On" or "Off". No value, an empty list and an empty text say
  "Not set": an empty `metrics_listen` turns the metrics off.
- A setting that applies only after a restart has "Applies after a restart" in its row. The line
  of `restartPhrase` is above the list.
- As the review opens, it sends the check of the server. "The check in the review" below gives
  the rules.
- "Save changes" takes the key of `keyFor` through `saveRequest` and runs `sendGuarded`. While it
  runs, the review says "Saving", its buttons wait, and nothing closes the drawer (`reviewFooter`
  of `lib/form-close.ts`).
- "Review and save" and "Save changes" wait while a field has an error. A draft with no tag cannot
  save, because `If-Match` needs the tag of a read. That is a read with no `ETag`, and the draft
  after a save until the next read answers. The review then says "The form waits for a new read
  of the file before it can save. If the read does not come, click "Read again"."
- The key is 16 random bytes in hexadecimal, from `crypto.getRandomValues`. `crypto.randomUUID`
  needs a secure context, and the console can run on plain HTTP until A1.
- After a save, the toast says "Changes saved as revision 42", with the action "Show in History".
  The action opens `/settings/history/?revision=42`. With a new change in the form, it asks first
  with the leave guard. Until the next read, the draft shows the saved values with the new
  revision, and keeps an edit made during the save (ADR-027). `Applied` carries no tag. So the
  draft has none, and the form cannot save until the next read gives it (ADR-029). The form then
  reads the file again. So the server stays the source of truth.
- `saved(message, action?)` in `lib/feedback/toast.ts` takes an optional `{ label, onClick }`.
  The page gives `onClick`, because `lib/` cannot use the router.
- For each entry of `still_stored`, an `info` toast says "The query log still holds the names of
  4,120 rows". With no count, it says "the names of some rows". No action clears them, because a
  clear of the query log needs a design of its own.
- A replayed success has an empty `still_stored`. So a save that succeeds only on a resend shows
  no `info` toast.
- When `waits_for_restart` of `Applied` is not empty, one `info` toast says "1 saved setting of
  This node waits for a restart of the server." (`restartNotices`). The list is of the revision
  that runs, so it can name a setting of an earlier save. A rollback on the History page shows
  the same toast.

### The check in the review

The maintainer decided on 2026-10-25 that "Review and save" sends the dry run of the server as
it opens (ADR-036). The review shows each refusal before any revision exists. "Save changes"
stays one click, and no new button comes.

- The steps of the check are pure functions of `lib/drafts/check.ts`, and
  `useSettingsForm` only wires them. A run is `{ token, open, check }`. Each step that ends a
  check gives a new token, so a late answer of an older check never shows.

  | Function                               | Step                                                       |
  | -------------------------------------- | ---------------------------------------------------------- |
  | `checkStart(run, draft, conflicts)`    | The review opens, or a read lands while it is open         |
  | `afterCheck(run, token, file, result)` | The answer comes. An answer of an ended check is dropped   |
  | `dropCheck(run, open)`                 | An edit, "Discard", and a save, which closes the review    |
  | `closeCheck(run, refusal)`             | The review closes with no save                             |
  | `checkSignal(signals, deadline?)`      | The signal of the request, with the deadline of 25 seconds |

- `checkStart` takes the key and the body of `saveRequest`, as the save does. It keeps the key
  in `checked` of the draft, never in `pending`. `draftKey(draft, body)` in
  `lib/drafts/outcome.ts` gives the key of a save or a check: the key of `pending` while its
  body is the same, then the key of `checked` while its body is the same, else a new key. So
  "Save changes" sends the key of the check, and the server answers the check as it answers that
  save. A save with no answer keeps its key, also after a check of another body (ADR-023). A
  check records nothing, so its key stays free. Each outcome of a save removes `checked`, and so
  does "Discard".
- A form that cannot save sends no check: a draft with no tag, a field that does not parse, or a
  conflict that waits for a pick.
- The check has the deadline of one try of a save, 25 seconds, and no resend. A closed review,
  an edit and a save each stop a check that runs, and its answer never shows. A read that lands
  while the review is open runs the check again on the new revision, but only while the new
  draft can save: `afterReadRun(run, draft, conflicts)`. A read that leaves no change, no tag, a
  field that does not parse or a conflict that waits closes the run. A save that cannot start
  closes the run too. The review closes the run when the form removes it while it is open,
  such as after a read that leaves no change or a new role.
- `checkOutcome(file, result)` in `lib/drafts/check.ts` gives the state of the check:

  | State       | When                                                                                   |
  | ----------- | -------------------------------------------------------------------------------------- |
  | `checking`  | The check runs                                                                         |
  | `accepted`  | A 200. It holds `already`, `waits` and `provisional`                                   |
  | `refused`   | A 422 with the field of `fieldOfProblem`, or a 400, 403, 409, 413 or 415 with no field |
  | `stale`     | A 409 `stale-revision`: another change came first                                      |
  | `unsettled` | A 503, a network problem or the deadline: the check did not finish                     |
  | `failed`    | Any other problem, such as a 500, a 408, a 429 or a 409 `unfinished`                   |

- A 404 or a 405 means that the server has no dry run, and `checkOutcome` gives `null`. The
  review then shows no line about a check, as before the dry run, and the save works as before.
  The console sends no probe of the OpenAPI document for the check routes.
- A `failed` check shows the title and the detail of the server above the list, and no line of
  the console.
- `provisional` is `results_owed` of the answer or of the problem. `already` is the revision of
  an answer with `unchanged` and `command`.
- `checkLines(check, count)` gives the lines above the list, each with a tone: the answer, then
  the line of a provisional answer. The tone is the state color and its icon:

  | Tone      | Icon                                   | Lines                                                 |
  | --------- | -------------------------------------- | ----------------------------------------------------- |
  | `busy`    | A turning circle in `muted-foreground` | "Checking the change with the server"                 |
  | `pine`    | A check mark in `pine`                 | Accepted, and saved before                            |
  | `crimson` | A warning icon in `crimson`            | Refused                                               |
  | `ochre`   | A clock in `ochre`                     | Provisional, another change first, and did not finish |

- The lines sit in a region with `role="status"`, so a screen reader reads the answer when it
  comes. The turning circle stops under `prefers-reduced-motion`.
- A refused field shows the words of the server in a row of its own under its change, as wide as
  the list.
  `shownProblem(check, changes)` gives the problem that shows above the list, with its title and
  its detail: a refusal with no row in the list, and a `failed` check. A setting of the other
  file and a 403 are examples.
- `labeledProblem(file, check, changes, t)` gives that problem with the label of the refused
  field before its detail, as "Fixed client network: names a network, ..." (`settings.check.named`),
  where the refusal names a field of the form with no row. The words of the server start with a
  verb, so the label gives them their subject (decision 616). With no field, the problem stays
  as it is.
- "Back" after a refused check makes it the refusal of the form, and the check goes. The words
  of the server show under the field, the tab gets the error mark, the tab opens, and the field
  takes the focus, as after a refused save.
- A `stale` check says "Another change came first. A save reads it again and keeps your changes
  on top of it." The save gets the same 409, and runs the merge.
- An unsettled check shows the title and the detail of its problem under its line, from
  `problemMessage`. A network problem and the deadline give the words of the console, with the
  words of the browser as the detail.
- An accepted check of `node.toml` gives the settings that wait for a restart. The rows say
  "Applies after a restart" from that list, and the line above the list counts it:
  `restartLine(file, check, changes)` and `waitsForRestart(file, check, change)`. Before the
  answer, and on the DNS form, the rows keep the marks of the schema.
- No answer of the check locks "Save changes". A save after a refused check gets the answer of
  the save, and the form handles it as before. A port in use passes the check, and the save
  refuses it.

### Use the default

The read fills a key that the file leaves out with its default. So the console cannot tell a
default from a value that the file holds. A `null` in a `PATCH` puts a setting back to its
default, and the server writes its documented line back into the file (C6, ADR-032).

- `canReset(field, value)` in `lib/drafts/values.ts` is true when the schema gave the rules of
  the field, the form can change it, and the value differs from the default. A setting with no
  default, such as `name`, needs a value that is not empty. A read-only field and a table give
  false. So does a switch with `onIsDefault`, such as `enabled` of `blocking.toml`: its on sends
  `null` (`bodyOf`), so the switch itself puts the setting back (decision 410 of
  `07-parity/01-new-settings.md`).
- When it is true, "Use the default" shows under the input. A click puts the input `null` in the
  draft. The input then shows the default (`shownInput`), and a line says "The save puts this
  setting back to its default." "Keep the value" puts the value of the server back, which is no
  change. A new input of the user replaces the `null`.
- A setting with no default, such as `name` or `zones.ns_ttl`, goes back to no value. Its input
  is then empty with the placeholder "Not set" (`showsNotSet`), and the line says "The save takes
  this setting out, so it is not set." (`resetLine`).
- The review list and a field in conflict show the `null` as "The default".

### When the server refuses

`sendGuarded(change, etag, key, options)` in `lib/drafts/save.ts` gives one outcome (ADR-023).
The change function holds the body, so each resend sends the same body. `sendGuarded` wraps
`sendKeyed(change, etag, key, options)`, which takes any answer and an optional `etag`. Its
`saved` outcome carries the answer of the server. The zones pages use it
(`06-serve/01-zones.md`):

| Outcome    | When                                                                         |
| ---------- | ---------------------------------------------------------------------------- |
| `saved`    | A 200, also a 200 replay. It holds `{ revision, stillStored, waits? }`       |
| `refused`  | A 422, with the field of `fieldOfProblem`. A 409 `already-refused`, no field |
| `conflict` | A 409 `/problems/stale-revision`                                             |
| `unknown`  | No outcome after the last resend, or a 409 `/problems/unfinished`            |
| `failed`   | Any other problem, such as a 409 `not-a-revision` or a 503 `stopping`        |
| `aborted`  | The page closed during a try                                                 |

The resend rule:

- Each try has a deadline of 25 seconds: the 20 seconds of the server and a margin.
- Each try sends `AbortSignal.any([page, deadline])`. The client (`call`) turns any
  abort into the network problem. So after a network problem, the sequence reads the signal of the page first. If the
  page aborted, the outcome is `aborted`, with no resend.
- A 503 `still-writing`, a network problem or the deadline makes the outcome unknown. The
  sequence then waits 2 seconds and sends the same body with the same key.
- It sends at most two resends. Then it gives `unknown`.
- A 503 `stopping` or `too-many-changes` is `failed`, with no resend. The server took no change,
  and the user saves again.
- A 409 `unfinished` gives `unknown` at once, because only the recovery of the server settles it.
- The change, the wait, the deadline and the signal of the page are parameters. So a test reaches
  each branch with no timer and no network.

The rule of the key:

- `keyFor(draft, body, random)` in `lib/drafts/key.ts` reuses `pending.key` while
  `pending.body` is the same as `body`. Else it makes a new key with `newKey`.
- Before the first try, the form sets `pending` to `{ key, body }`.
- After `saved`, `refused` or `conflict`, the outcome is known, and `pending` goes back to
  `null`. The next save makes a new key.
- `pendingAfter(outcome, pending)` in `lib/drafts/key.ts` gives `pending` after an outcome, by
  this rule and the next one.
- After `unknown`, `failed` or `aborted`, `pending` stays. The next "Save changes" of the same
  body sends the same key, and the server answers with the first outcome. The change cannot apply
  twice (ADR-016).
- An edit that changes the body gives a new key at the next save. "Discard" empties `edits`, and
  `pending` goes with them.

What the form shows:

- `refused`: the `detail` of the server goes under its field, and the form keeps every value. The
  form opens the tab of that field and focuses it. A problem with no field of this form shows
  above the tabs, with the words of the server. Examples are `already-refused` and a setting of
  the other file.
- `afterSave` in `lib/drafts/outcome.ts` gives the state after each outcome, and its tests hold
  it.
- `unknown`: the `failed` toast with the words of the server, and a line above the form: "The
  server did not say whether it saved your changes. Save them again to ask. The same changes
  cannot apply twice." The form keeps the edits and the key.
- `conflict`: the form reads the file again and runs the merge.
- `failed`: the `failed` toast with the words of the server. The form keeps the edits.

### The merge after a conflict

`mergeAfterConflict(base, theirs, edits)` in `lib/drafts/merge.ts` gives
`{ base, edits, conflicts }`. `base` is the copy that the form first read, and `theirs` is the
new read:

| The user changed it | The other revision changed it | Result                                  |
| ------------------- | ----------------------------- | --------------------------------------- |
| No                  | No or yes                     | The form shows the value of `theirs`    |
| Yes                 | No                            | The edit stays                          |
| Yes                 | Yes, to the value of the edit | The edit goes, because it is no change  |
| Yes                 | Yes, to another value         | A conflict: the field shows both values |

- The new `base` is `theirs`, and the new `etag` is the tag of the new read. When the new tag
  differs from the tag of the draft, the toast of the merge shows. So a restore that brings a
  revision number back with a new record shows it too. The draft after a save has no tag. It
  compares the revision of the save instead (ADR-029).
- A field in conflict shows "Your value" and "Value of revision 43" as two choices, with each
  value. The user picks one. The pick of "Value of revision 43" removes the edit.
- "Review and save" waits until each conflict has a pick. The save bar then says "Pick a value for
  1 setting first".
- The rules of the pick are in `lib/drafts/conflicts.ts`. A conflict keeps the input of the
  user, so a pick of "Your value" after a pick of the revision puts the edit back. The user can
  change the pick until the save.
- The choices are a radio group above the input of the field. An edit of the field is the value
  of the user, and counts as a pick of "Your value".
- A read of the same revision keeps each conflict with its pick. A newer read gives a new pick to
  each new conflict. It keeps an old conflict while its edit stays or its pick is the revision. A
  read that leaves no edit leaves no conflict.
- A setting that waits for a pick has an `ochre` mark at its left edge. After a merge, the first
  choice of the first conflict takes the focus. A later pick moves no focus.
- A toast says "Another change came first. Your changes are kept on top of revision 43." With one
  conflict or more, it adds "Pick a value for 1 setting."
- Only `stale-revision` runs the merge. A 409 `already-refused` is `refused`, and a 409
  `unfinished` is `unknown`. Another 409 type is `failed`.

### Words on the screen

These are the words of the frame of the form. The words of each page, section and field are in
`02-dns.md` and `03-this-node.md`.

| Key                               | Text                                                                                                               |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `settings.readAgain`              | Read again                                                                                                         |
| `settings.fileLabel`              | File                                                                                                               |
| `settings.tabs`                   | Groups of settings                                                                                                 |
| `settings.tabMark.changed`        | Has changes                                                                                                        |
| `settings.tabMark.error`          | Has an error                                                                                                       |
| `settings.tabMark.conflict`       | Has a conflict                                                                                                     |
| `settings.notSet`                 | Not set                                                                                                            |
| `settings.useDefault`             | Use the default                                                                                                    |
| `settings.keepValue`              | Keep the value                                                                                                     |
| `settings.goesToDefault`          | The save puts this setting back to its default.                                                                    |
| `settings.goesToNotSet`           | The save takes this setting out, so it is not set.                                                                 |
| `settings.defaultValue`           | The default                                                                                                        |
| `settings.noRules`                | The console cannot read the rules of the server. Limits, defaults and restart marks are missing.                   |
| `settings.changed`                | Changed                                                                                                            |
| `settings.about`                  | About {{label}}                                                                                                    |
| `settings.on`                     | On                                                                                                                 |
| `settings.off`                    | Off                                                                                                                |
| `settings.otherSettings`          | Other settings                                                                                                     |
| `settings.otherHelp`              | The console does not know these settings yet. Edit them in the file on the server.                                 |
| `settings.wholeNumber`            | Enter a whole number                                                                                               |
| `settings.wholeTooLarge`          | This number is too large                                                                                           |
| `settings.limits.range`           | From {{least}} to {{most}}.                                                                                        |
| `settings.limits.rangeUnit`       | From {{least}} to {{most}} {{unit}}.                                                                               |
| `settings.limits.least`           | At least {{least}}.                                                                                                |
| `settings.limits.leastUnit`       | At least {{least}} {{unit}}.                                                                                       |
| `settings.limits.most`            | At most {{most}}.                                                                                                  |
| `settings.limits.mostUnit`        | At most {{most}} {{unit}}.                                                                                         |
| `settings.limits.fallback`        | Default: {{value}}.                                                                                                |
| `settings.limits.items.range`     | From {{least, number}} to {{most, number}} entries.                                                                |
| `settings.limits.items.least_one` | At least {{count, number}} entry.                                                                                  |
| `settings.limits.items.least`     | At least {{count, number}} entries.                                                                                |
| `settings.limits.items.most_one`  | Up to {{count, number}} entry.                                                                                     |
| `settings.limits.items.most`      | Up to {{count, number}} entries.                                                                                   |
| `settings.limits.chars.range`     | From {{least, number}} to {{most, number}} characters.                                                             |
| `settings.limits.chars.least_one` | At least {{count, number}} character.                                                                              |
| `settings.limits.chars.least`     | At least {{count, number}} characters.                                                                             |
| `settings.limits.chars.most_one`  | Up to {{count, number}} character.                                                                                 |
| `settings.limits.chars.most`      | Up to {{count, number}} characters.                                                                                |
| `settings.unit.bytes`             | bytes                                                                                                              |
| `settings.unit.MiB`               | MiB                                                                                                                |
| `settings.unit.seconds`           | seconds                                                                                                            |
| `settings.unit.milliseconds`      | milliseconds                                                                                                       |
| `settings.unit.minutes`           | minutes                                                                                                            |
| `settings.unit.hours`             | hours                                                                                                              |
| `settings.unit.days`              | days                                                                                                               |
| `settings.unit.percent`           | percent                                                                                                            |
| `settings.changes_one`            | {{count, number}} change                                                                                           |
| `settings.changes`                | {{count, number}} changes                                                                                          |
| `settings.discard`                | Discard                                                                                                            |
| `settings.discardAsk_one`         | Discard {{count, number}} change?                                                                                  |
| `settings.discardAsk`             | Discard {{count, number}} changes?                                                                                 |
| `settings.discardDescription`     | The form goes back to the values of the server.                                                                    |
| `settings.review`                 | Review and save                                                                                                    |
| `settings.reviewTitle`            | Review your changes                                                                                                |
| `settings.reviewSetting`          | Setting                                                                                                            |
| `settings.reviewOld`              | Old value                                                                                                          |
| `settings.reviewNew`              | New value                                                                                                          |
| `settings.restartRow`             | Applies after a restart                                                                                            |
| `settings.restartLine_one`        | {{count, number}} setting applies only after a restart of the server.                                              |
| `settings.restartLine`            | {{count, number}} settings apply only after a restart of the server.                                               |
| `settings.waitsRestart_one`       | {{count, number}} saved setting of This node waits for a restart of the server.                                    |
| `settings.waitsRestart`           | {{count, number}} saved settings of This node wait for a restart of the server.                                    |
| `settings.save`                   | Save changes                                                                                                       |
| `settings.saving`                 | Saving                                                                                                             |
| `settings.check.checking_one`     | Checking the change with the server                                                                                |
| `settings.check.checking`         | Checking the changes with the server                                                                               |
| `settings.check.accepted_one`     | The server accepts this change.                                                                                    |
| `settings.check.accepted`         | The server accepts these changes.                                                                                  |
| `settings.check.already`          | The server already saved these changes as revision {{revision}}. A save gives that revision again.                 |
| `settings.check.refused_one`      | The server refuses this change. You can fix it, or save to get the answer of the save.                             |
| `settings.check.refused`          | The server refuses these changes. You can fix them, or save to get the answer of the save.                         |
| `settings.check.provisional`      | This answer can change. The save first finishes an earlier change of the records of a zone.                        |
| `settings.check.unsettled`        | The server did not finish the check. You can still save the changes.                                               |
| `settings.check.stale`            | Another change came first. A save reads it again and keeps your changes on top of it.                              |
| `settings.check.waits_one`        | After this save, {{count, number}} setting of This node waits for a restart of the server.                         |
| `settings.check.waits`            | After this save, {{count, number}} settings of This node wait for a restart of the server.                         |
| `settings.savedAs`                | Changes saved as revision {{revision}}                                                                             |
| `settings.showInHistory`          | Show in History                                                                                                    |
| `settings.stillStored.name_one`   | The query log still holds the names of {{count, number}} row                                                       |
| `settings.stillStored.name`       | The query log still holds the names of {{count, number}} rows                                                      |
| `settings.stillStored.nameSome`   | The query log still holds the names of some rows                                                                   |
| `settings.stillStored.client_one` | The query log still holds the addresses of {{count, number}} row                                                   |
| `settings.stillStored.client`     | The query log still holds the addresses of {{count, number}} rows                                                  |
| `settings.stillStored.clientSome` | The query log still holds the addresses of some rows                                                               |
| `settings.stillStored.other`      | The query log still holds {{column}} in some rows                                                                  |
| `settings.unknown`                | The server did not say whether it saved your changes. Save them again to ask. The same changes cannot apply twice. |
| `settings.noRevision`             | The form waits for a new read of the file before it can save. If the read does not come, click "Read again".       |
| `settings.merged`                 | Another change came first. Your changes are kept on top of revision {{revision}}.                                  |
| `settings.pickCount_one`          | Pick a value for {{count, number}} setting.                                                                        |
| `settings.pickCount`              | Pick a value for {{count, number}} settings.                                                                       |
| `settings.pickFirst_one`          | Pick a value for {{count, number}} setting first                                                                   |
| `settings.pickFirst`              | Pick a value for {{count, number}} settings first                                                                  |
| `settings.yourValue`              | Your value                                                                                                         |
| `settings.theirValue`             | Value of revision {{revision}}                                                                                     |
| `unsaved.title`                   | Leave this page?                                                                                                   |
| `unsaved.description_one`         | Your {{count, number}} change is not saved.                                                                        |
| `unsaved.description`             | Your {{count, number}} changes are not saved.                                                                      |
| `unsaved.leave`                   | Leave                                                                                                              |

## Tasks

- [x] Write the four routes of the settings files, `SettingValue` and the type of `guard`, with
      their tests (task 2).
- [x] Write the field table with its names, kinds, sections, units, choices and flags, with its
      tests. Write ADR-022 (task 5).
- [x] Add the defaults and the limits to the table, and write `limitsPhrase`, with their tests
      (task 6).
- [x] Write `flatten`, `inputOf`, `valueOf` and `sameValue`, with their tests (task 7).
- [x] Write the draft: `changesOf`, `bodyOf`, `restartPhrase`, `fieldOfProblem` and
      `revisionOf`, with their tests (task 8).
- [x] Write `mergeAfterConflict` and the words of its toast, with their tests (task 9).
- [x] Write `saveSettings`, `newKey` and `keyFor`, with their tests. Write ADR-023 (task 10).
      Note: `saveSettings` is now `sendGuarded`, because the rollback uses it too.
- [x] Add the `native-select`, `switch`, `textarea` and `dialog` primitives. Give `saved` its
      action. Write the leave guard, also for "Log out" and `beforeunload` (task 11).
- [x] Write `useSettingsForm`, the form, each kind of field, the view of a `viewer` and the save
      bar, with the words of the frame (task 12).
- [x] Write the review dialog and the save, with the outcomes, the key on the draft and the
      toasts. Write the words test of the frame (task 14).
- [x] Group the sections into tabs, with `TABS`, the rules of `lib/drafts/tabs.ts` and their
      tests. Write ADR-024 (task 14a).
- [x] Write the field in conflict, the merge after a 409 and the wait of the save bar (task 15).
- [x] Put each setting in two columns on a wide screen, also for a viewer. Write ADR-025
      (task 15a).
- [x] Put the help, the limits and the error of a wide setting under its label and its input,
      across the row, up to 64rem. Write ADR-065, with the tests of the grid classes and of the
      order of the parts in `tests/features/settings/field.test.ts`. The maintainer asked for
      this on 2026-11-06 (decision 274). Note: ADR-067 superseded this layout, as the next task
      says.
- [x] Put a short text of one sentence under the label of each setting, in the left column of
      ADR-025 again, and open the whole help from an info button beside the label. Write the
      short texts of all 120 settings, ADR-067, and the tests of the short texts, the button, the
      popup, the order of the parts and the search box. The maintainer asked for this on
      2026-11-06 (decision 318).
- [x] Give the header the who and the summary of the running revision (task 18). Note: the line
      went on 2026-11-06, as the last task says.
- [x] Check the forms in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Read the limits, the defaults, the closed words and the restart mark from the schema of the
      server, with `rulesOf` and `withRules` and their tests. Write ADR-031.
- [x] Give the toast of `waits_for_restart` after a save and a rollback, with its tests.
- [x] Write "Use the default", with `canReset`, `shownInput` and a `null` input, and their tests.
      Write ADR-032.
- [x] Send the dry run of the server as "Review and save" opens, with the key of the draft. Show
      the answer, each refusal under its field and the settings that wait for a restart, with
      `checkOutcome`, `checkLines` and their tests. Write ADR-036 (C5).
- [x] Remove the line of the running revision from the header, with `headerPhrase`, its keys and
      the read of the newest revisions. Keep "Read again" and the tag of the save. Test that the
      words hold no `settings.header` and that no query key reads the newest revisions. The
      maintainer asked for this in feedback on 2026-11-06 (decision 225).
- [x] Keep a short value whole in the column "Old value" of the review table. A narrow column
      breaks a value inside its token, such as `24/5` and `6` for the `24/56` of "Network of a
      client" next to a refusal (review RF-A-004 of 07.01 task 10a, screenshot
      `/tmp/tadoru-review/console-rate-fields/v1/shots/edit-1-bad-prefix-review.png`). Break a
      long value only where it must, and test it at 1280 px and 360 px. As built: a value breaks at any
      letter, so with the automatic layout a long refusal or list in one column cut the other
      columns to one letter. "New value" had the same fault beside a long old list. Now the table
      has a fixed layout, so on a wide drawer each column takes a third of it, about 15 characters
      of a value. On a phone, the label takes its own line over the two values, so each value has
      half of the drawer, about 16 characters. A longer value, such as `192.168.100.10:5353` at
      360 px, still breaks. A refusal takes its own row under its change. An entry of a list that
      wraps has a hanging indent in the review only. The label breaks a word only where it does
      not fit.

## Testing

- `tests/lib/api/settings.test.ts`: each read sends `GET` with `Accept: application/json` and
  gives `{ settings, etag }`. Each change sends `PATCH` with the forgery token, `If-Match`,
  `Idempotency-Key` and the JSON body, and gives `Applied`. A 409 keeps `current_revision`, a 422
  keeps `setting` and `file`, and a 503 keeps its type. A 400, a 403 and a network failure each
  give their problem.
- `tests/lib/drafts/fields.test.ts`: each property of `ServerPatch` and `NodePatch` has an
  entry, and each entry names a property. Each kind matches the type of the schema. Each section
  holds its keys. `readOnly` matches the table above. `limitsPhrase` gives a range with its unit
  and default, a lower limit alone, a default alone, a count of entries and of characters, and
  nothing. A field before its rules gives nothing.
- `tests/lib/drafts/rules.test.ts`: `rulesOf` takes the limits from the body schema and the
  default from the read schema, the closed words without `null`, the default of a `[zones]`
  setting, and `x-restart` on its settings. Each choice field has closed words, and each
  default of a whole field is within its limits. A document with no schemas gives no rules.
  `withRules` puts the rules on a field, keeps a field with no rules, and makes a choice with no
  closed words a text field.
- `tests/lib/drafts/values.test.ts`: `valueOf` of `null`. `canReset` of a value that differs
  from the default, of the default, of a setting with no default, with no rules, of a read-only
  field and of a table. `shownInput` of a `null` input. `flatten` of `zones`. `inputOf` and `valueOf` of each
  kind, both ways, with a `null`. `valueOf` refuses "12a" and "1.5" for a `whole` field, drops
  blank lines, and reads `8000-8100` as text and `53` as a number for `ports`. `sameValue` of
  equal lists, lists in another order, and a number and its text.
- `tests/lib/drafts/draft.test.ts`: an edit back to the old value and an empty input on a `null`
  are no change. `changesOf` keeps the order of the table, marks the restart settings and gives a
  field error. `bodyOf` holds only the changed keys, a `null` for a reset, and `zones.retry` by its dotted
  name. `fieldOfProblem` of `max_retries`, `forwarders[2]`, `zones.retry` and `forward[0].to`.
  `revisionOf` of a tag of contract 2, of a bare revision such as `"41"`, and of each tag with one
  character changed. A new digit of the record keeps the revision. A new digit of the revision gives
  the new number. Any other character gives `null` (ADR-029).
- `tests/lib/drafts/merge.test.ts`: each row of the merge table, with a whole number and with a
  list. Two conflicts and one kept edit give the right counts. "Read again" with edits, of the
  same revision and of a newer one.
- `tests/lib/drafts/conflicts.test.ts`: each conflict of a merge waits for a pick with the input
  of the user. A pick of each side, and a pick back. An edit counts as a pick. A read of the same
  revision keeps the picks, a newer read gives new conflicts, and a read with no edit leaves none.
  The line of the save bar with no conflict, one and two.
- `tests/lib/drafts/save.test.ts` and `key.test.ts`: `waits` from `waits_for_restart`, and none
  for an empty list. Each outcome, the resends with the same
  key and body, a page abort and a deadline abort, and the three replays. `keyFor` with no
  `pending`, with the same body and with another body. The key across two saves.
- `tests/lib/drafts/check.test.ts`: `checkStart` sends the body and the guard of the save, keeps
  the key in `checked` and leaves `pending`, and the save then sends that key. An edit gives a new
  key. A save with no answer of B, a check of B', then B again: the save and the check send the
  first key. Each outcome of a save drops `checked`. A form that cannot save sends no check.
  `afterCheck` shows the answer of the check that runs, and drops a late answer after an edit, a
  read, a close and a save, and a second answer. `dropCheck` and `closeCheck` end and close the
  run. `closeCheck` turns a refused field into the refusal of the form, and keeps the refusal of
  the form for a refusal with no field. `checkSignal` asks for the deadline of 25 seconds and
  follows each signal. `checkOutcome` of a pass, of `results_owed`, of `waits_for_restart`, and of
  a key of an applied change. A 422 with its field, of the other file and with no setting. A
  refusal with `results_owed`, also a 409 `zone-state`. A 409 other than `stale-revision` and
  `unfinished`, a 403, a 400, a 413 and a 415, each with no field. A 409 `stale-revision` and its
  line. A 503 of each type, a network problem and a timeout give `unsettled`. A 404 and a 405
  give no check and no line. A 409 `unfinished`, a 500, a 408 and a 429 give `failed`.
  `shownProblem`, `labeledProblem`, `checkRefusal`, `checkLines` of each state, and `restartLine` and
  `waitsForRestart` with and without an answer of `node.toml`. `afterReadRun` runs the check again only while the review is open and the draft can save. The hook only wires these
  functions, and no test renders it.
- `tests/lib/api/settings.test.ts` also holds the checks: each sends `POST` with the forgery
  token, `If-Match`, `Idempotency-Key` and the JSON body, and gives `CheckedChange`. A 422 keeps
  `results_owed`, and a 503 keeps `still-checking`.
- `tests/lib/drafts/outcome.test.ts`: after `saved`, the draft has the new revision and no tag.
  The form cannot save until the read again gives the tag. That read shows no toast of a merge
  for the revision of the save (ADR-029).
- `tests/lib/drafts/tabs.test.ts`: each section of `SECTIONS` sits in one tab, in the order of
  the page. Each tab has a label with English text. The groups match the request of the
  maintainer. If the answer has an unknown setting, `tabsOf` adds "Other settings" last, and
  otherwise not. `tabOf` of a setting on each tab, and of a key that no field holds. `tabMarks`
  gives no mark, a change, and an error before a conflict before a change. `parseTab` of a known id, no id, an unknown id and `other`.
- `tests/lib/feedback/toast.test.ts`: `saved` with an action and with none.
- `tests/features/settings/field.test.tsx`, rendered: from 56rem of form, the label and the
  short text are in the left column, and the input spans both lines of the right column
  (ADR-067). The label, its button, the input and the short text keep their order in the page,
  and the button is not in the label. The input names the short text and the limits in
  `aria-describedby`, and the help shows only in the popup, from the button `settings.about`.
  The mark of a change follows `changedKeys`. `tests/components/forms/help-tip.test.tsx` holds
  the button: a tap and a key open it and a hover does not, it opens above on a phone, and it
  gives the focus back after Escape.
- `tests/features/settings/review.test.tsx`, rendered: the review table has a fixed layout and
  no column of its own width, with or without a prefix. On a phone, the label takes its own line
  over the two values. The label of a row breaks a word only where it must. A refusal is a row of
  its own under its change, once. An entry of a list has a hanging indent in the review, and not
  in the viewer or the conflict view. A long list or text still breaks inside its column. The
  review of a page shows the words of a set in the order of the schema.
- `tests/features/settings/form-header.test.tsx`, rendered: the header names the page, then
  "File" and the name of its file.
- `tests/features/settings/words.test.ts`: each field of `FIELDS` has a short text of one sentence
  with at most 16 words, no longer than its help.
- `tests/features/settings/words.test.ts`: holds `common.json` to the table above.
  `tests/lib/plurals.test.ts` checks each text with a count for its `_one` form.
- `tests/features/settings/form.test.tsx` renders the DNS page under Vitest (ADR-088). A refusal
  of a field on another tab opens that tab and gives the field the focus. A merge opens the tab of
  its first conflict and gives the focus to its first choice, "Your value". After the focus, a
  click on another tab stays on that tab. With the OpenAPI document of the fixture, while it loads
  and after its read failed, "Add a public forwarder" shows in the row of Forwarders, and only the
  failed read gives the line `settings.noRules`.
- By hand: two browser tabs. A change of another setting keeps the edits, and a change of the same
  setting shows both values. "Read again" with edits. The leave guard on a link, on "Log out"
  and on a reload. The form at 360 px and wide, in both themes, and with the keyboard only.
- Task 14a tested the tabs of the DNS page in headless Chrome against a scratch Tadoru, at
  1280 px and 360 px in both themes. A change on one tab marks that tab and counts in the save
  bar. A change on a second tab keeps the first, and the review lists both. A value that does not
  parse marks its tab with the error icon. A value that the server refused, saved from another
  tab, opens its tab and focuses the field. `?tab=privacy` opens Privacy, and an unknown id opens
  Resolving. The arrow keys move the focus between the tabs, with a visible ring. At 360 px the
  list of tabs scrolls in its box, and the page does not scroll sideways. No CSP violation showed.
- Task 15 tested the conflict on the DNS page in headless Chrome against a scratch Tadoru. A
  second session of the check script saved through the API, as a second browser tab does. A
  change of another setting kept the edit, and the next save worked. A change of the same setting
  showed both values, opened Resolving and gave the focus to "Your value". The save bar said "Pick
  a value for 1 setting first", and "Review and save" waited. A pick of the revision dropped the
  edit, and an arrow key picked "Your value" again. The save then sent the value of the user.
  "Read again" with edits kept them, a read of the same revision kept the conflict, and an edit
  counted as a pick. "Discard" cleared the conflict. The page did not scroll sideways at 360 px,
  and no CSP violation showed.
- Task 24 tested the two forms in headless Chrome against a new scratch Tadoru, made with
  `POST /api/setup`, with the accounts `admin`, `keeper` (operator) and `watcher` (viewer). Its
  `Server` and `Node` schemas are the same as in the fixture. A save sent one `PATCH` with
  `If-Match` and a key. Its review row held the old and the new value, and the toast "Show in
  History" opened the row of the revision. A 422 showed its words under the field, with the
  focus on it. A change of another setting in a second tab kept the edit after "Read again", with
  the toast of the merge. A change of the same setting showed both values. A 503 `still-writing`
  from the CDP Fetch domain gave a resend with the same key and body, then the save. Three gave
  the unknown line, and the next save sent the same key. The dialog said "Saving" while it
  waited. Each page showed its loading rows while a held read waited. "Log out" with a change
  asked "Leave this page?": "Cancel" kept the edit, and "Leave" opened the login page. A
  `viewer` saw no input and no "Review and save". No CSP violation showed, and the console held
  only the expected 422 and 503 answers.
- The check of task 24 found that the review list showed an empty old value of `metrics_listen`
  as an empty cell. It now says "Not set". `tests/lib/drafts/form.test.ts` checks
  `reviewShape` of no value, an empty list, an empty text, a switch, a list and a text. Note:
  that function is now `valueShape` in `lib/drafts/values.ts`, and
  `tests/lib/drafts/values.test.ts` checks it.
- The check found that a toast covered "Review and save" in the save bar. Sonner keeps a toast
  while the pointer is on it, so a pointer on the button kept the toast. The toasts now sit above
  the save bar.
- The check of the dry run tested both forms in headless Chrome against a scratch Tadoru of the
  branch of the dry run routes. "Review and save" sent `POST /api/server/check`, and "Save
  changes" then sent the `PATCH` with the same `Idempotency-Key` and `If-Match`. A value out of
  range showed the words of the server in its row, marked the tab, and "Cancel" focused the
  field. A save after it got the 422 of the save. On This node, `udp_workers` said "Applies after
  a restart" from the answer. The CDP Fetch domain held a check for the turning circle, answered
  `results_owed: true` for the provisional line, and answered 503 `still-checking` for the line
  of a check that did not finish. Each state was checked at 1280 px and 360 px in both themes.
