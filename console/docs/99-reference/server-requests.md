# What the Console Needs from the Server

Each row is a change in the Tadoru server that a page of the console waits for. The IDs in the gap
column are the IDs of `docs/99-reference/admin-portal-gaps.md` in the server repository. The
maintainer decides where each request goes there. This file only tracks what the console waits for.

| Request                                                                    | Gap     | Needed by                       |
| -------------------------------------------------------------------------- | ------- | ------------------------------- |
| `console_listen` with TLS, and the console embedded behind a Cargo feature | A1, A2  | Every page                      |
| `GET /api/session`: the account, the role, the expiry, the forgery token   | E3      | A reload that keeps the session |
| An open answer that says whether setup is still needed                     | E5      | Setup and login                 |
| The version, the build, the start time and the node name                   | D6      | The top bar, the overview       |
| SHA-256 of inline scripts in `script-src`, Sonner's style in `style-src`   | none    | Every page                      |
| Defaults, limits and closed choices of each setting in the schema          | C4      | The forms of phase 04           |
| `PATCH` of an array of tables, such as `[[forward]]`                       | C3      | Forwarders                      |
| `PATCH` that puts a setting back to its default                            | C6      | The forms of phase 04           |
| A dry run of a change                                                      | C5      | The forms of phase 04           |
| Which settings apply only after a restart, in the schema                   | none    | The review list of a save       |
| Reads and writes of `blocking.toml` and `clients.toml`                     | C1, C11 | Rules, devices, groups          |
| Query log filters by name, type, response and group, and a cursor          | D4, D5  | The query log                   |
| The servers that recursion asked, in each row of the query log             | none    | The path of one answer          |
| Routes that forward a per-node request to another node                     | none    | Phase 05                        |
| Which list or rule blocks a name for a device                              | E6      | Search lists                    |
| Top blocked names                                                          | D7      | The overview                    |
| Active devices per hour                                                    | D8      | The overview                    |
| Queries per hour by record type                                            | D9      | The overview                    |
| Queries per hour by transport: UDP, TCP, DoT, DoH, DoQ                     | none    | The overview                    |
| Queries per hour by source: authoritative, resolved, forwarded             | none    | The overview                    |
| Zone routes                                                                | C2      | Phase 06                        |
| The current hour in `GET /api/stats/hourly` and `GET /api/stats/top`       | none    | The overview                    |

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
