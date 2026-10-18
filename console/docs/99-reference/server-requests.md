# What the Console Needs from the Server

Each row is a change in the Tadoru server that a page of the console waits for. The IDs in the gap
column are the IDs of `docs/99-reference/admin-portal-gaps.md` in the server repository. The
maintainer decides where each request goes there. This file only tracks what the console waits for.

| Request                                                                    | Gap     | Needed by                             |
| -------------------------------------------------------------------------- | ------- | ------------------------------------- |
| `console_listen` with TLS, and the console embedded behind a Cargo feature | A1, A2  | Every page                            |
| `GET /api/session`: the account, the role, the expiry, the forgery token   | E3      | A reload that keeps the session       |
| An open answer that says whether setup is still needed                     | E5      | Setup and login                       |
| The version, the build, the start time and the node name                   | D6      | The top bar, the overview             |
| SHA-256 of inline scripts in `script-src`, Sonner's style in `style-src`   | none    | Every page                            |
| Defaults, limits and closed choices of each setting in the schema          | C4      | The forms of phase 04                 |
| `PATCH` of an array of tables, such as `[[forward]]`                       | C3      | Forwarders                            |
| `PATCH` that puts a setting back to its default                            | C6      | The forms of phase 04                 |
| A dry run of a change                                                      | C5      | The forms of phase 04                 |
| Which settings apply only after a restart, in the schema                   | C7      | The review list of a save             |
| The revisions that a rollback can still reach                              | C8      | Roll back on the History page         |
| The files and the settings that each revision changed                      | C8      | The What column of the History page   |
| Paging of `GET /api/revisions` and of `GET /api/accounts/history`          | C8, E14 | The History page, the Accounts page   |
| Reads and writes of `blocking.toml` and `clients.toml`                     | C1, C11 | The blocklists and devices pages      |
| A route that refreshes every blocklist source in one request (ADR-021)     | none    | Refresh all of the blocklists page    |
| The addresses that pick each device, in `GET /api/clients`                 | none    | A link from a device to the query log |
| Query log filters by name, type, response and group, and a cursor          | D4, D5  | The query log                         |
| The servers that recursion asked, in each row of the query log             | none    | The path of one answer                |
| Routes that forward a per-node request to another node                     | none    | Phase 05                              |
| Which list or rule blocks a name for a device                              | E6      | Search lists                          |
| Top blocked names                                                          | D7      | The overview                          |
| Active devices per hour                                                    | D8      | The overview                          |
| Queries per hour by record type                                            | D9      | The overview                          |
| Queries per hour by transport: UDP, TCP, DoT, DoH, DoQ                     | none    | The overview                          |
| Queries per hour by source: authoritative, resolved, forwarded             | none    | The overview                          |
| Zone routes                                                                | C2      | Phase 06                              |
| The current hour in `GET /api/stats/hourly` and `GET /api/stats/top`       | none    | The overview                          |

## What phase 02 learned

A fresh server answers `[]` to `GET /api/stats/hourly` and to `GET /api/stats/top` at first. It
writes the rows of the query log at once. It adds them to the hourly totals at the end of each
hour. So the overview shows "No queries in this range" for up to one hour, while the query log
already shows rows. The row "The current hour" above asks the server to count the current hour
too.

The console finds a later server through probes of the OpenAPI document (ADR-013, ADR-015). Each
probe guesses a name, because these requests have no design yet. The server can adopt a name as it
is. If it chooses another name, the maintainer decides, and the probe changes in one line.

| Request                | Probe of the console                    | Where                     |
| ---------------------- | --------------------------------------- | ------------------------- |
| D4, filter by name     | Parameter `name` of `GET /api/queries`  | `lib/queries/filters.ts`  |
| D4, filter by type     | Parameter `qtype` of `GET /api/queries` | `lib/queries/filters.ts`  |
| D4, filter by response | Parameter `rcode` of `GET /api/queries` | `lib/queries/filters.ts`  |
| D7                     | Route `GET /api/stats/top-blocked`      | `lib/overview/waiting.ts` |
| D8                     | Field `devices` of the schema `Hour`    | `lib/overview/waiting.ts` |
| D9                     | Field `qtypes` of the schema `Hour`     | `lib/overview/waiting.ts` |
| By transport           | Field `transports` of the schema `Hour` | `lib/overview/waiting.ts` |
| By source              | Field `forwarded` of the schema `Hour`  | `lib/overview/waiting.ts` |

The filter by group of D4 has no probe yet. The shapes of these answers are not known, so the
console cannot draw them yet. A panel or a filter with a ready probe still shows its waiting line
or its waiting chip. A change of the console follows each server change.

`POST /api/queries/redact` exists in the server. The console does not use it yet, because a
destructive action needs a design of its own (`02-monitor/03-query-log.md`). This needs no server
change.

## What phase 03 learned

The server has no route that refreshes every source of a blocklist in one request. So "Refresh
all" sends one refresh after the other. A pass of the timer of the server can stop the run with a
409 (ADR-021). A route of the server that refreshes every source ends this sequence, and
then a new ADR supersedes ADR-021.

`GET /api/clients` gives the name and the group of each device, but not the addresses that pick
it. The query log filters by address. So the devices page cannot link a device to its queries.
If the answer holds the addresses, each row of the devices page can open the query log for that
device.

The blocklists page and the devices page are read-only. The server has no form read or write of
`blocking.toml` (C1) or of `clients.toml` (C11). So the console cannot add a source or a rule, and
it cannot name a device or change a group (ADR-007). The edit controls come in the release of the
server that writes these files.

The live checks of the phase found these facts about the server. They need no server change:

- A refresh or an accept that takes longer than 20 seconds answers 202 with a problem body of type
  `/problems/pass-running`. The console tells it apart from a report in the route function.
- `GET /api/blocking/state` gives `remaining_seconds`, not the time at which a timed off ends. The
  console adds it to the time of the read, in the clock of the browser.
- The server takes a request on its socket with no credential as an `operator`. So a check of a
  role through a bridge to the socket is valid only with the cookie of an account.
- The server refuses a blocklist source with a plain `http` URL.

## What phase 04 learned

The server keeps the 10 generations before the one that runs, but no route lists them. So the
History page guesses from the list which revisions a rollback can reach (ADR-026). It offers "Roll
back to this" on the 10 newest applied rows below the running revision. A server that keeps a
different count makes the guess wrong, and its 422 then tells the user. A route that lists the
revisions that a rollback can reach replaces the guess.

A row of `GET /api/revisions` holds a summary in the words of the server, but not the files or
the settings that the revision changed. A `PUT` or an edit by hand says only "replace
server.toml". So the History page cannot show what a rollback restores. The list holds the newest
200 revisions, and `GET /api/accounts/history` holds the newest 200 changes. Neither has paging,
so an older row cannot be reached.

The schema still gives no default, no limit and no closed choices of a setting (C4). So the
console keeps a table of each setting, copied by hand from the descriptions of the server
(ADR-022). A test holds the table to the schema. A default or a limit that the server changes in
its code and not in its description is not found. The schema also does not say which settings
wait for a restart (C7), so the table keeps that flag too.

`GET /api/session` is still missing (E3). After a reload, the forms, the History page and the
Accounts page open the login page, and an edit that was not saved is lost. The leave guard asks
before a reload, but it cannot keep the session.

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
  rollback sends it in `If-Match`.
- The server trusts the owner of its socket. A read through a bridge to the socket works with no
  cookie, so a check of a role through the bridge is valid only with the cookie of an account.
