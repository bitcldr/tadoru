# What the Console Needs from the Server

Each row is a change in the Tadoru server that a page of the console waits for. The IDs in the gap
column are the IDs of `docs/99-reference/admin-portal-gaps.md` in the server repository. A number
such as (11.02) names the phase and the feature of the server that plans the request. The
maintainer decides where each request goes there. This file only tracks what the console waits for.

| Request                                                                    | Gap     | Needed by                             |
| -------------------------------------------------------------------------- | ------- | ------------------------------------- |
| `console_listen` with TLS, and the console embedded behind a Cargo feature | A1, A2  | Every page                            |
| SHA-256 of inline scripts in `script-src`, Sonner's style in `style-src`   | none    | Every page                            |
| `immutable` for the files of `assets/`, as for `_next/static/` (ADR-045)   | none    | Every page, after the move to Vite    |
| A dry run of a change: the forms use it, and wait for the server release   | C5      | The forms of phase 04                 |
| What each revision changed: History uses it, and waits for the release     | C8      | The What column of the History page   |
| What a rollback changes: History uses it, and waits for the release        | C8      | The question of a History rollback    |
| Paging of the account history: the page uses it, and waits for the release | E14     | The Accounts page                     |
| Reads and writes of `clients.toml`                                         | C1, C11 | The devices page                      |
| A field that says a pass runs, in `GET /api/blocking/sources` (ADR-044)    | none    | Refresh all after a 202               |
| The addresses that pick each device, in `GET /api/clients`                 | none    | A link from a device to the query log |
| Query log filters by name, type, response and group, and a cursor          | D4, D5  | The query log                         |
| Sort of the query log by time taken (10.06 sort)                           | none    | The query log                         |
| The servers that recursion asked, in each row of the query log             | none    | The path of one answer                |
| Routes that forward a per-node request to another node (14.09)             | none    | Phase 05                              |
| Which list or rule blocks a name for a device (10.05)                      | E6      | Search lists                          |
| Top blocked names                                                          | D7      | The overview                          |
| Active devices per hour                                                    | D8      | The overview                          |
| Queries per hour by record type                                            | D9      | The overview                          |
| Queries per hour by transport: UDP, TCP, DoT, DoH, DoQ                     | none    | The overview                          |
| Queries per hour by source: authoritative, resolved, forwarded             | none    | The overview                          |
| The settings of `zone.toml` in `GET /api/zones/{id}`                       | none    | The page of one zone                  |
| A filter of the records of a zone by name and by type                      | none    | The page of one zone                  |
| Per record, the time of its last change (09.07)                            | none    | The records table of a zone           |
| Per record, the time of its last answer                                    | none    | The records table of a zone           |
| The entity tag of the new revision in `Applied`                            | none    | A form after a save                   |
| The body key of a refusal of `POST /api/zones`, in `setting`               | none    | The Add zone dialog                   |
| A read of `dnssec` and `rebind_protection` of a stub                       | none    | The Add zone dialog, a stub page      |
| The current hour in `GET /api/stats/hourly` and `GET /api/stats/top`       | none    | The overview                          |
| A comment, an expiry time and a replace flag of a record (11.01)           | none    | Phase 06                              |
| ipv4hint and ipv6hint of SVCB and HTTPS from the A and AAAA of the target  | none    | The record dialog                     |
| An upload of a list file (11.02)                                           | C10     | The Blocklists page                   |
| An add or a removal of one `[[block]]` or `[[allow]]` name, by its name    | none    | The Rules page and the query log      |
| The place of an entry, such as `source[2].url`, in each of its refusals    | none    | The three blocking screens            |
| The keys of the read schema `Blocking` marked `required`                   | none    | The blocking screens                  |
| The defaults of the gates in the schema, with 1 for `min_rules` of a path  | none    | The Blocking page, the source dialog  |
| A source that allows its names, and the time of the next refresh (11.02)   | none    | The Blocklists page                   |
| A catalog of known blocklists (11.02)                                      | none    | Add a known list                      |
| One switch in `blocking.toml` that turns blocking on and off (11.02)       | none    | The blocking switch                   |
| A DNS client that asks any server over any transport (11.03)               | none    | The DNS client page                   |
| The recent lines of the server log, by level and by time (11.04)           | D15     | The Server log page                   |
| A catalog of public forwarders (11.05)                                     | none    | The forwarders field                  |
| The new settings of features 04 to 09 in the schema (11.04 to 11.09)       | none    | The settings forms                    |
| A write of a secret setting: a PKCS #12 or a proxy password (11.07, 11.08) | none    | The This node page                    |
| The newest release that the update check found (11.09)                     | none    | The health line                       |
| TSIG keys (12.05), and catalog and secondary zones (12.07, 12.09)          | none    | Phase 06                              |
| `zones.transfer.allow` in `PATCH /api/server` (12.02)                      | none    | The DNS page, "Transfers and NOTIFY"  |
| Transfer rules, `replication` of `GET /api/zones/{id}` (12.02)             | none    | The page of one zone, its transfers   |
| Notify list, `replication` of `GET /api/zones/{id}` (12.04)                | none    | The page of one zone, its transfers   |
| `transfer.allow` in `PATCH /api/zones/{id}` (12.02)                        | none    | The page of one zone, its transfers   |
| `served_serial` and `first_serial` in `GET /api/zones/{id}` (12.01)        | none    | The page of one zone, its transfers   |
| The warnings of a revision in the answers of a check and of a save         | none    | The reviews of the settings forms     |
| A dry run of a change of `zone.toml`, as `POST /api/server/check` does     | none    | The review of the transfers of a zone |
| A code for the cause of a witness stop in its own field, beside `reason`   | none    | The page of one zone, its state       |
| A conversion of a zone to another kind, and the local root (12.09, 12.10)  | none    | Phase 06                              |
| The signing of a zone and its keys (13.01, 13.03)                          | none    | Phase 06                              |
| Start a cluster, and join, promote and remove a node (14.01)               | none    | Phase 05                              |
| Groups, and permissions by section and by zone (16.01)                     | none    | The Accounts page                     |
| The sessions of every account, and a token for another account (16.02)     | E11     | The Accounts page                     |
| 2FA, OIDC and LDAP login (16.03, 16.04, 16.07)                             | none    | Log in, Your account, Sign-in         |
| A query of the audit log (16.05)                                           | none    | The History page                      |

## The cache of the console files

The move to Vite (console ADR-045) writes the files with a hash in their names under `assets/`, not
under `_next/static/`. `cache_control` in `crates/api/src/console.rs` marks only `_next/static/` as
`immutable`. Until it marks `assets/` too, the browser asks for each file again on each load, and
gets a 304. The server change also updates three places of `docs/10-web-console/01-console-listener.md`:

- The lines on the export with `trailingSlash` and the 308, at about 1121 to 1125.
- The line on `Cache-Control`, at about 1146.
- The request for a map of script hashes per page, at about 1182 to 1189. The console
  of ADR-045 has no inline script, so that request can close.

## What phase 02 learned

A fresh server answers `[]` to `GET /api/stats/hourly` and to `GET /api/stats/top` at first. It
writes the rows of the query log at once. It adds them to the hourly totals at the end of each
hour. So the overview shows "No queries in this range" for up to one hour, while the query log
already shows rows. The row "The current hour" above asks the server to count the current hour
too.

The console finds a later server through probes of the OpenAPI document (ADR-013, ADR-015). Each
probe guesses a name, because these requests have no design yet. The server can adopt a name as it
is. If it chooses another name, the maintainer decides, and the probe changes in one line.

| Request                | Probe of the console                    | Where                          |
| ---------------------- | --------------------------------------- | ------------------------------ |
| D4, filter by name     | Parameter `name` of `GET /api/queries`  | `lib/polling/log-filters.ts`   |
| D4, filter by type     | Parameter `qtype` of `GET /api/queries` | `lib/polling/log-filters.ts`   |
| D4, filter by response | Parameter `rcode` of `GET /api/queries` | `lib/polling/log-filters.ts`   |
| D7                     | Route `GET /api/stats/top-blocked`      | `features/overview/waiting.ts` |
| D8                     | Field `devices` of the schema `Hour`    | `features/overview/waiting.ts` |
| D9                     | Field `qtypes` of the schema `Hour`     | `features/overview/waiting.ts` |
| By transport           | Field `transports` of the schema `Hour` | `features/overview/waiting.ts` |
| By source              | Field `forwarded` of the schema `Hour`  | `features/overview/waiting.ts` |

The filter by group of D4 has no probe yet. The shapes of these answers are not known, so the
console cannot draw them yet. A panel or a filter with a ready probe still shows its waiting line
or its waiting chip. A change of the console follows each server change.

## What phase 03 learned

The server had no route that refreshes every source of a blocklist in one request. So "Refresh
all" sent one refresh after the other, and a pass of the timer of the server could stop the run
with a 409 (ADR-021). The server then added `POST /api/blocking/refresh`, and ADR-044 superseded
ADR-021.

`GET /api/clients` gives the name and the group of each device, but not the addresses that pick
it. The query log filters by address. So the devices page cannot link a device to its queries.
If the answer holds the addresses, each row of the devices page can open the query log for that
device.

The blocklists page and the devices page are read-only. The server has no form read or write of
`blocking.toml` (C1) or of `clients.toml` (C11). So the console cannot add a source or a rule, and
it cannot name a device or change a group (ADR-007). The edit controls come in the release of the
server that writes these files. Note: the server now reads and writes `blocking.toml` with
`GET` and `PATCH /api/blocking`, and three screens use it (ADR-040). So the row of C1 and C11 now
names `clients.toml` alone.

The live check of 2026-10-25 against `PATCH /api/blocking` found these facts:

- A refusal that the parser makes names the place of the entry, such as `source[0].nosuch` or
  `regex[0].pattern`. A refusal by a rule of the server names the member alone, such as `id` or
  `url`. Or it names the list alone, such as `source` or `block`. The `detail` then names the entry. The
  row "The place of the entry" above asks for the place in each refusal.
- An address with the mode `zero` is refused with the setting `mode`.
- A refused change spends no revision, and a list sent back as it came changes nothing.
- A `null` inside an entry is the same as a member left out.
- The server reads a new source at once. Its first pass ends less than one second after the save.

The live checks of the phase found these facts about the server. They need no server change:

- A refresh or an accept that takes longer than 20 seconds answers 202 with a problem body of type
  `/problems/pass-running`. The console tells it apart from a report in the route function.
- `GET /api/blocking/state` gives `remaining_seconds`, not the time at which a timed off ends. The
  console adds it to the time of the read, in the clock of the browser.
- The server takes a request on its socket with no credential as an `operator`. So a check of a
  role through a bridge to the socket is valid only with the cookie of an account.
- The server refuses a blocklist source with a plain `http` URL.

## What phase 04 learned

The server keeps the 10 generations before the one that runs. At first no route listed them, so
the History page guessed from the list which revisions a rollback can reach (ADR-026). Note: the
server now marks each row that a rollback can reach with `restorable`, and the page offers "Roll
back to this" on those rows only (ADR-035). A server without the field keeps the guess.

A row of `GET /api/revisions` holds a summary in the words of the server, but not the files or
the settings that the revision changed. A `PUT` or an edit by hand says only "replace
server.toml". So the History page could not show what a rollback restores. Note: the server now
names the files and the settings of each row in `changed`, and
`GET /api/revisions/{revision}/difference` gives what a rollback changes, with both values of each
setting. The question of a rollback shows it (ADR-039). `GET /api/revisions` now gives the list in
pages, and the History page reads older rows with `before` (ADR-034).
`GET /api/accounts/history` held only the newest 200 changes, with no paging, so an older change
could not be reached. Note: the server now gives the account history in pages, and the Accounts
page reads older changes with `before` (ADR-037).

The schema then gave no default, no limit and no closed choices of a setting (C4), and did not
say which settings wait for a restart (C7). So the console copied them by hand (ADR-022). The
server added them, and the console now reads them from the schema at run time (ADR-031).

An `admin` makes a token only for their own account (E11). So the Accounts page lists and revokes
the tokens of every account, but offers no new token for another account. This needs no new row
until the maintainer asks for it.

The live checks of the phase found these facts about the server. They need no server change:

- The live `Server`, `Node` and `ServerPatch` schemas and every path are the same as in
  `tests/fixtures/openapi.json`.
- A `PATCH` that waits more than 20 seconds answers 503 `still-writing`, and a resend with the
  same key and body gets the first outcome. The check made the 503 with the Fetch domain of
  Chrome DevTools, because a real save is faster.
- A rollback from a stale list answers 409, and the server records it as a refused revision. So
  the list shows a new "Refused" row after it.
- `GET /api/revisions` sends no `ETag`. The running revision is the newest applied row, and a
  rollback sends it in `If-Match`. Note: since contract 2, a rollback sends the `tag` of that row
  (ADR-029). Note: the server now marks that row with `running` (ADR-034).
- The server trusts the owner of its socket. A read through a bridge to the socket works with no
  cookie, so a check of a role through the bridge is valid only with the cookie of an account.
