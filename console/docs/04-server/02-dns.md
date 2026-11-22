# The DNS Page

## What

The DNS page is the settings form of `server.toml`, which every node shares. It holds the
resolver, the upstreams, the cache, DNSSEC, the rate limits, the privacy of the query log and the
zone defaults. An `operator` or an `admin` changes it. A `viewer` reads it. The form itself, its
save and its merge are in `01-forms.md`.

## Why

`server.toml` decides how every node answers a query. Without this page, a change of the cache
size or of a forwarder needs a shell on the server. The user then edits the TOML text.

## Routes

| Route                    | Role                  | What the page does with the answer                           |
| ------------------------ | --------------------- | ------------------------------------------------------------ |
| `GET /api/server`        | Any role              | Shows each setting, and keeps the tag of `ETag` for the save |
| `PATCH /api/server`      | `operator` or `admin` | Saves the changed settings                                   |
| `POST /api/server/check` | `operator` or `admin` | Checks the changes in the review, and saves nothing          |

- `readServerSettings`, `changeServerSettings` and `checkServerSettings` in `lib/api/settings.ts`
  call them.
- `server.toml` is a list of plain settings, one `[zones]` table, and two arrays of tables:
  `[[forward]]` and `[[negative_trust_anchor]]`.
- The answer holds `zones` as an object. A `PATCH` sends a setting of `[zones]` by its dotted
  name, such as `zones.retry` (the schema `ServerPatch`).

The server could not do four things when this page was built. Each one shapes this page:

- C3: done. `PATCH` takes a list of tables whole, and a read sent back as it came is no change.
  It still refuses a `null` for a list of tables. The form never sends back the whole answer
  (ADR-008), but it sends the whole list of a table that changed (ADR-033).
- C4: done. The schema gives the limits, the defaults and the closed choices, and the form reads
  them at run time (ADR-031).
- C5: the dry run comes in the next release of the server. "Review and save" sends
  `POST /api/server/check` as it opens, so a refused value shows before "Save changes"
  (`01-forms.md`, "The check in the review", ADR-036).
- C6: done. A `null` in a `PATCH` puts a setting back to its default, and "Use the default" sends
  it (ADR-032).

## Design

The page is the form of `01-forms.md` with the file `server`. The header says "DNS" and
"server.toml, shared by every node".

### The sections

The sections are topics, not the tables of the file (ADR-022). `[zones]` is a
section of its own.

| Section                   | Settings                                                                                                                                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resolution                | `resolution`, `forwarders`, `forwarder_timeout_ms`, `forwarder_retries`, `forwarder_concurrency`, `root_hints`, `qname_minimization`, `ipv6`, `local_zones`                                                                           |
| Upstreams                 | `max_retries`, `upstream_timeout_ms`, `resolution_deadline_ms`, `latency_alpha`, `hedge`, `recursion_parallel`, `case_randomization`, `max_concurrent_resolutions`, `lame_interval_minutes`                                           |
| Message size over UDP     | `edns_answer_payload`, `edns_upstream_payload`                                                                                                                                                                                        |
| Forwarding by name        | `forward`                                                                                                                                                                                                                             |
| Cache                     | `cache_bytes`, `delegation_bytes`, `minimum_ttl`, `maximum_ttl`, `failure_ttl`, `denial_without_soa_ttl`, `prefetch_minimum_ttl`, `prefetch_trigger_percent`, `stale_ttl`, `stale_answer_ttl`, `stale_max_wait_ms`, `stale_reset_ttl` |
| DNSSEC                    | `dnssec_validation`, `dnssec_sha1`, `aggressive_nsec`, `negative_trust_anchor`                                                                                                                                                        |
| Client subnet             | `ecs_accept`, `ecs_send`, `ecs_network`, `ecs_exclude`                                                                                                                                                                                |
| Rebinding protection      | `rebind_protection`, `rebind_allow`, `rebind_inside`, `rebind_nat64`                                                                                                                                                                  |
| Rate limits               | `rate_queries_per_minute`, `rate_resolutions_per_minute`, `rate_resolutions_in_flight`, `rate_connections`, `rate_window_minutes`, `rate_prefix`                                                                                      |
| Query log and privacy     | `store_names`, `store_clients`, `retention_days`, `retention_mib`, `stats_retention_days`                                                                                                                                             |
| Zone defaults (`[zones]`) | Each `zones.*` setting but `zones.notify` and `zones.transfer.allow`                                                                                                                                                                  |
| Transfers and NOTIFY      | `zones.transfer.allow` and `zones.notify` (`06-serve/04-zone-replication.md`)                                                                                                                                                         |

- `root_hints` is `null` while the file leaves it out. The field then says "Not set".
- `zones.ns_ttl` is the lifetime of a new NS set: the NS records of a zone that `POST /api/zones`
  makes from its fields, and NS records that come without a lifetime at a name that has none
  yet, such as a delegation. A new NS record beside an NS set takes the lifetime of that set, and
  a zone from a zone file keeps the lifetimes of its file. A zone with its own `ns_ttl` uses it.
  The schema gives no default, because without it a new NS set takes the `default_ttl` of the
  zone, or else `zones.default_ttl`. So the read gives `null` while the file leaves it out, the
  field says "Not set", and its line of limits gives the range alone. Its help names "Default
  time to live", and the help of `zones.default_ttl` names this field. "Use the default" sends
  `null`, which takes the key out. The input then says "Not set" again, and the line under it
  says that the save takes the setting out (`01-forms.md`, "Use the default").
- `forward`, `negative_trust_anchor` and `zones.transfer.allow` are lists of tables. Each entry
  is a row, and a form in the form drawer edits it. See "Lists of tables" below.
- `cache_bytes` and `delegation_bytes` show the size in words, such as "64 MiB".

### Lists of tables

`forward` (`[[forward]]`), `negative_trust_anchor` (`[[negative_trust_anchor]]`) and
`zones.transfer.allow` (`[[zones.transfer.allow]]`) hold one table for each entry. A `PATCH`
takes the whole list, and the server writes the `[[name]]` blocks of the file again (C3,
ADR-033). An empty list of `zones.transfer.allow` takes every rule out, and no rule means that
nobody can transfer a zone (`06-serve/04-zone-replication.md`).

- `lib/drafts/tables.ts` names the members of each entry: their kind, the required ones, the
  closed words and the value of the server where an entry leaves a member out. A test holds them
  to the schemas `Forward`, `NegativeTrustAnchor` and `TransferAllow`.
- The input of the field in the draft is the JSON text of the list. So the draft, the review
  list, the merge after a 409 and the save treat it as one value, and a list sent back as it came
  is no change.
- Each entry is a row: the name that `entryName` gives in the mono face, and one line that says
  where its names go, "To 192.168.1.1, 10.0.0.1", or when it ends, "No checks until 2026-10-25
  18:00". A rule of `zones.transfer.allow` is one line, "From 192.0.2.53, 2001:db8::53". A writer
  has "Edit" and "Remove" on each row, and "Add a forward", "Add a suffix" or "Add a rule" under
  the list. A viewer sees the rows alone. With no entry, the field says "No entries.", or the text
  of `settings.table.emptyOf.<table>` where the table has one.
- "Edit" and "Add" open the entry form in the form drawer (ADR-049), with one input for each
  member. "Done" puts the entry in the list of the form. Nothing goes to the server until "Review
  and save".
- The entry form tells the drawer whether it holds a change: `entryEdited` of
  `lib/drafts/tables.ts` compares the inputs that "Done" sends with those that the form opened
  with, so a note that a validated forward hides does not count. With a change, the first
  Cancel, Escape or click outside arms "Discard changes", as "The form drawer" of
  `01-foundation/04-feedback.md` says. The field keeps the entry that the form opened with while
  the drawer slides out (`nextShown`), and "Done" puts the entry in the list only while the form
  is open (`takesDone`).
- `entryOf` starts from the entry that the form opened, so a member that the console does not
  know stays. An empty text or list leaves its member out. A switch or a choice at the value of
  the server leaves it out too, unless the entry held it.
- The note of a forward goes only with `dnssec = "insecure"`, so the form shows it only then.
- The end of an anchor is a `datetime-local` input in the time of the browser. The entry holds it
  in UTC, such as `2026-10-25T18:00:00Z`. The server refuses an end in the past or more than 7
  days ahead, and names the member, such as `negative_trust_anchor[0].until`. `fieldOfProblem`
  takes the index and the member away, so the refusal shows under the field.

### The tabs

The maintainer asked for these tabs on 2026-10-18 (ADR-024). `01-forms.md` gives the rules of the
tabs.

| Tab                   | Sections                                                         |
| --------------------- | ---------------------------------------------------------------- |
| Resolving             | Resolution, Upstreams, Message size over UDP, Forwarding by name |
| Cache and DNSSEC      | Cache, DNSSEC, Client subnet                                     |
| Safety                | Rebinding protection, Rate limits                                |
| Query log and privacy | Query log and privacy                                            |
| Zones                 | Zone defaults, Transfers and NOTIFY                              |

### The privacy settings

The five privacy settings are on this page, because `server.toml` holds them: `store_names`,
`store_clients`, `retention_days`, `retention_mib` and `stats_retention_days`. The last two came
with server main 4bfd1487. `retention_mib` has the unit `MiB`, a unit of its own, because the
schema says "in MiB".

The page map puts privacy under This node, and so did feature 3 of `00-phase.md`. That is a
conflict with the file of the server. The console follows the file, and does not change the
approved page map. The maintainer decides where privacy belongs in the page map.

A save that turns `store_names` or `store_clients` off gives `still_stored` in its answer. The
form then shows an `info` toast for each column, as `01-forms.md` says. No action clears the
rows.

### Words on the screen

The label, the short text and the help of each field are not in this table. Each field has
`settingsFields.server.<key>.label`, `settingsFields.server.<key>.short` and
`settingsFields.server.<key>.help`, such as `settingsFields.server.zones.retry.label`. A member of
an entry of a list of tables has `settingsTableMembers.<table>.<member>.label` and `.help`. The
words test makes sure that each field has the three keys and each member has both of its keys, and
that none is empty. The short text is one sentence of at most 16 words that says what the setting
does, with no fact that the help does not hold (decision 318). Each help says in plain words what
the setting does, defines each term at its first use, such as upstream, time to live (TTL) and
secondary server, and ends with an example that starts with "For example" where that helps
(decision 241). Each fact comes from the manual of the server, or from its code where the manual
is silent.

| Key                                              | Text                                                                                   |
| ------------------------------------------------ | -------------------------------------------------------------------------------------- |
| `settings.dns.title`                             | DNS                                                                                    |
| `settings.dns.file`                              | server.toml, shared by every node                                                      |
| `settingsSections.server.resolution`             | Resolution                                                                             |
| `settingsSections.server.upstreams`              | Upstreams                                                                              |
| `settingsSections.server.forwarding`             | Forwarding by name                                                                     |
| `settingsSections.server.cache`                  | Cache                                                                                  |
| `settingsSections.server.dnssec`                 | DNSSEC                                                                                 |
| `settingsSections.server.subnet`                 | Client subnet                                                                          |
| `settingsSections.server.rebinding`              | Rebinding protection                                                                   |
| `settingsSections.server.rateLimits`             | Rate limits                                                                            |
| `settingsSections.server.privacy`                | Query log and privacy                                                                  |
| `settingsSections.server.zones`                  | Zone defaults                                                                          |
| `settingsTabs.server.resolving`                  | Resolving                                                                              |
| `settingsTabs.server.cacheAndDnssec`             | Cache and DNSSEC                                                                       |
| `settingsTabs.server.safety`                     | Safety                                                                                 |
| `settingsTabs.server.privacy`                    | Query log and privacy                                                                  |
| `settingsTabs.server.zones`                      | Zones                                                                                  |
| `settings.table.empty`                           | No entries.                                                                            |
| `settings.table.add.forward`                     | Add a forward                                                                          |
| `settings.table.add.negative_trust_anchor`       | Add a suffix                                                                           |
| `settings.table.editTitle.forward`               | Edit the forward of {{suffix}}                                                         |
| `settings.table.editTitle.negative_trust_anchor` | Edit the checks of {{suffix}}                                                          |
| `settings.table.about.forward`                   | The names under the suffix go to these servers instead of the forwarders.              |
| `settings.table.about.negative_trust_anchor`     | The server does not check the signatures of names under the suffix until the end time. |
| `settings.table.edit`                            | Edit                                                                                   |
| `settings.table.remove`                          | Remove                                                                                 |
| `settings.table.editLabel`                       | Edit {{suffix}}                                                                        |
| `settings.table.removeLabel`                     | Remove {{suffix}}                                                                      |
| `settings.table.done`                            | Done                                                                                   |
| `settings.table.required`                        | Fill this in.                                                                          |
| `settings.table.forwardTo`                       | To {{to}}                                                                              |
| `settings.table.forwardInsecure`                 | To {{to}}, not validated                                                               |
| `settings.table.until`                           | No checks until {{time}}                                                               |
| `settings.table.untilUnknown`                    | No end time                                                                            |

## Tasks

- [x] Build the DNS page with `useSettingsForm("server")`. Add the label and the help of each
      field and the names of the sections, and remove `emptyPage.dns`. Write the words test and
      `manual/settings.md` (task 13).
- [x] Group the sections into five tabs (task 14a).
- [x] Check the page in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Edit `forward` and `negative_trust_anchor` as lists of entries, each in a dialog, with
      `lib/drafts/tables.ts` and its tests. Write ADR-033.
- [x] Add `retention_mib` and `stats_retention_days` to "Query log and privacy", with the unit
      `MiB`, their words and `manual/settings.md`. Rename the tab "Privacy" to "Query log and
      privacy" (the maintainer, 2026-11-03). Route: `PATCH /api/server`, on server main
      4bfd1487.
- [x] Add `zones.ns_ttl` to "Zone defaults" on the Zones tab, as a whole number in seconds, with
      its words and `manual/settings.md`. The maintainer asked for it on 2026-11-06 (decision
      239). Route: `PATCH /api/server`, on server main 3bb16260. A setting with no default says
      "Not set" after "Use the default", with `showsNotSet` and `resetLine`. The lifetime of the
      NS records of one zone waits for its read in `GET /api/zones/{id}`.
- [x] Give the help of the settings more context, with each term defined at its first use and an
      example of when the setting matters, such as the router of `home.lan` for "Forwarding by
      name" (the maintainer, 2026-11-06, decision 241). "Who can ask the zones" now says that an
      empty list refuses every device, and the probe of "Names not checked" says what it does.

## Testing

- `tests/lib/drafts/tables.test.ts`: the members against the fixture, the inputs of a new
  entry and of a read one, an entry built back, a member kept or taken out, the required errors,
  the end of an anchor in UTC, and the summary of each kind.

- `tests/lib/drafts/fields.test.ts`: each section of the table above holds its keys. The line of
  limits of `zones.ns_ttl` gives its range in seconds and no default.
- `tests/lib/drafts/values.test.ts` and `tests/lib/drafts/draft.test.ts`: `zones.ns_ttl` offers
  "Use the default" only while it holds a value, an empty input on its `null` is no change, and a
  reset sends `"zones.ns_ttl": null`. `showsNotSet` and `resetLine` say "Not set" and that the
  save takes the setting out, for a field with no default.
- `tests/features/settings/field.test.tsx`, rendered: an input says "Not set" while the file
  leaves its value out, and "Use the default" names what the save does, for a field with a default
  and for one with none. A wide row puts the label, the short text, the limits and the error on
  the left and the input on the right, keeps the order of the parts, and opens the help from the
  button beside the label (ADR-067).
- `tests/features/settings/words.test.ts`: holds `common.json` to the table above. It checks by key
  that each `server.toml` field has a label, a short text and a help that are not empty. For each
  field of `FIELDS`, the short text is one sentence of at most 16 words, no longer than its help.
- By hand: a save with its review list and its link to History, a 422 under its field, a turned
  off `store_names` with its `info` toast, and a `viewer` with no inputs. The page at 360 px and
  wide, in both themes, and with the keyboard only.
- Task 24 checked the page in headless Chrome against a scratch Tadoru, at 1280 px and 360 px in
  both themes, with no sideways scroll. A save of `rate_queries_per_minute` gave its review row,
  the toast with the revision and "Show in History". `max_retries` set to 99 gave the 422 "99 is
  outside 0 to 10" under the field. With rows in the query log, a turned off `store_names` gave
  its `info` toast. A `viewer` saw no input.
