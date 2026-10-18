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
| The SHA-256 of the inline scripts in `script-src`                          | none    | Every page                      |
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
