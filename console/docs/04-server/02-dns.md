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

| Route                | Role                  | What the page does with the answer                  |
| -------------------- | --------------------- | --------------------------------------------------- |
| `GET /api/server`    | Any role              | Shows each setting, with the revision from `ETag`   |
| `PATCH /api/server`  | `operator` or `admin` | Saves the changed settings                          |
| `GET /api/revisions` | Any role              | Gives who made the running revision, for the header |

- `readServerSettings` and `changeServerSettings` in `lib/api/settings.ts` call them.
- `server.toml` is a list of plain settings, one `[zones]` table of ten settings, and two arrays
  of tables: `[[forward]]` and `[[negative_trust_anchor]]`.
- The answer holds `zones` as an object. A `PATCH` sends a setting of `[zones]` by its dotted
  name, such as `zones.retry` (the schema `ServerPatch`).

The server cannot do four things yet. Each one shapes this page:

- C3: `PATCH` refuses an array of tables and a `null`. So `forward` and `negative_trust_anchor`
  are read-only tables, and the form never sends back the whole answer (ADR-008).
- C4: the schema gives no default, no maximum and no closed choices. Its only minimum is the 0 of
  an unsigned type. So the field table of the console describes each setting (`01-forms.md`).
- C5: no dry run. A refused value shows only after "Save changes".
- C6: no `PATCH` puts a setting back to its default, and the answer does not mark a default. So
  no control resets a setting, and an empty input on a `null` value is no change.

## Design

The page is the form of `01-forms.md` with the file `server`. The header says "DNS" and
"server.toml, shared by every node".

### The sections

The sections are topics, not the tables of the file (ADR-022, written in task 5). `[zones]` is a
section of its own.

| Section                   | Settings                                                                                                                                                                                                    |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resolution                | `resolution`, `forwarders`, `root_hints`, `qname_minimization`, `ipv6`, `local_zones`                                                                                                                       |
| Upstreams                 | `max_retries`, `upstream_timeout_ms`, `resolution_deadline_ms`, `latency_alpha`, `hedge`, `case_randomization`, `max_concurrent_resolutions`, `lame_interval_minutes`                                       |
| Forwarding by name        | `forward` (read-only)                                                                                                                                                                                       |
| Cache                     | `cache_bytes`, `delegation_bytes`, `minimum_ttl`, `maximum_ttl`, `failure_ttl`, `prefetch_minimum_ttl`, `prefetch_trigger_percent`, `stale_ttl`, `stale_answer_ttl`, `stale_max_wait_ms`, `stale_reset_ttl` |
| DNSSEC                    | `dnssec_validation`, `dnssec_sha1`, `aggressive_nsec`, `negative_trust_anchor` (read-only)                                                                                                                  |
| Client subnet             | `ecs_accept`, `ecs_send`, `ecs_exclude`                                                                                                                                                                     |
| Rebinding protection      | `rebind_protection`, `rebind_allow`, `rebind_inside`, `rebind_nat64`                                                                                                                                        |
| Rate limits               | `rate_queries_per_minute`, `rate_resolutions_per_minute`, `rate_resolutions_in_flight`, `rate_connections`                                                                                                  |
| Query log and privacy     | `store_names`, `store_clients`, `retention_days`                                                                                                                                                            |
| Zone defaults (`[zones]`) | The ten `zones.*` settings                                                                                                                                                                                  |

- `root_hints` is `null` while the file leaves it out. The field then says "Not set".
- `forward` and `negative_trust_anchor` show their entries in small read-only tables, with "Edit
  these in server.toml on the server. The console cannot change them yet."
- `cache_bytes` and `delegation_bytes` show the size in words, such as "64 MiB".

### The tabs

The maintainer asked for these tabs on 2026-10-18 (ADR-024). `01-forms.md` gives the rules of the
tabs.

| Tab              | Sections                                  |
| ---------------- | ----------------------------------------- |
| Resolving        | Resolution, Upstreams, Forwarding by name |
| Cache and DNSSEC | Cache, DNSSEC, Client subnet              |
| Safety           | Rebinding protection, Rate limits         |
| Privacy          | Query log and privacy                     |
| Zones            | Zone defaults                             |

### The privacy settings

The three privacy settings are on this page, because `server.toml` holds them: `store_names`,
`store_clients` and `retention_days`.

The page map puts privacy under This node, and so did feature 3 of `00-phase.md`. That is a
conflict with the file of the server. The console follows the file, and does not change the
approved page map. The maintainer decides where privacy belongs in the page map.

A save that turns `store_names` or `store_clients` off gives `still_stored` in its answer. The
form then shows an `info` toast for each column, as `01-forms.md` says. No action clears the
rows.

### Words on the screen

The label and the help of each field are not in this table. Each field has
`settingsFields.server.<key>.label` and `settingsFields.server.<key>.help`, such as
`settingsFields.server.zones.retry.label`. The words test makes sure that each field has both
keys, and that neither is empty.

| Key                                  | Text                              |
| ------------------------------------ | --------------------------------- |
| `settings.dns.title`                 | DNS                               |
| `settings.dns.file`                  | server.toml, shared by every node |
| `settingsSections.server.resolution` | Resolution                        |
| `settingsSections.server.upstreams`  | Upstreams                         |
| `settingsSections.server.forwarding` | Forwarding by name                |
| `settingsSections.server.cache`      | Cache                             |
| `settingsSections.server.dnssec`     | DNSSEC                            |
| `settingsSections.server.subnet`     | Client subnet                     |
| `settingsSections.server.rebinding`  | Rebinding protection              |
| `settingsSections.server.rateLimits` | Rate limits                       |
| `settingsSections.server.privacy`    | Query log and privacy             |
| `settingsSections.server.zones`      | Zone defaults                     |
| `settingsTabs.server.resolving`      | Resolving                         |
| `settingsTabs.server.cacheAndDnssec` | Cache and DNSSEC                  |
| `settingsTabs.server.safety`         | Safety                            |
| `settingsTabs.server.privacy`        | Privacy                           |
| `settingsTabs.server.zones`          | Zones                             |

## Tasks

- [x] Build the DNS page with `useSettingsForm("server")`. Add the label and the help of each
      field and the names of the sections, and remove `emptyPage.dns`. Write the words test and
      `manual/settings.md` (task 13).
- [x] Group the sections into five tabs (task 14a).
- [ ] Check the page in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).

## Testing

- `tests/lib/settings/fields.test.ts`: each section of the table above holds its keys.
- `tests/lib/settings/words.test.ts`: holds `common.json` to the table above. It checks by key
  that each `server.toml` field has a label and a help that are not empty.
- By hand: a save with its review list and its link to History, a 422 under its field, a turned
  off `store_names` with its `info` toast, and a `viewer` with no inputs. The page at 360 px and
  wide, in both themes, and with the keyboard only.
- Task 24 checked the page in headless Chrome against a scratch Tadoru, at 1280 px and 360 px in
  both themes, with no sideways scroll. A save of `rate_queries_per_minute` gave its review row,
  the toast with the revision and "Show in History". `max_retries` set to 99 gave the 422 "99 is
  outside 0 to 10" under the field. With rows in the query log, a turned off `store_names` gave
  its `info` toast. A `viewer` saw no input.
