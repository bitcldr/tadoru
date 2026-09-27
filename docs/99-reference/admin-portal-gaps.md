# Admin portal: gaps in the management API

A web portal in a container beside the server can manage part of Ariadne today. It can edit
`server.toml` and `node.toml`, manage accounts, and show hourly statistics and the query log. It
cannot edit blocklists, clients, groups or zones, because no route writes them. It reaches the API
only through the shared Unix socket, and every live number is outside the API. This file lists
each gap, what state it is in, and which phase plans to close it.

This file is an analysis, not a plan, and no phase file points to it. It reads the working tree
of 2026-09-26, just after the commit that added prefetch. Later work can move the line numbers.

## How to read this file

The portal here is a SPA ([single-page application](https://en.wikipedia.org/wiki/Single-page_application))
and a reverse proxy, in one container beside the server's container. Paths are relative to the
repository root. An ADR ([architecture decision record](https://en.wikipedia.org/wiki/Architectural_decision))
is an entry in `docs/00-project/02-decisions.md`, cited by its number.

Each gap has a state:

| State        | Meaning                                                   |
| ------------ | --------------------------------------------------------- |
| Built        | The server does this today. The gap is in what it does.    |
| Designed     | A file in `docs/` designs the fix, and nothing is built.  |
| Not designed | No file in `docs/` designs a fix.                         |

Each gap also has a rank:

| Rank         | Meaning                                                           |
| ------------ | ----------------------------------------------------------------- |
| Blocker      | The portal cannot offer the function at all.                      |
| Important    | The portal can work around the gap, at a cost to users or to security. |
| Nice to have | The portal works without it.                                      |

## Summary

One gap blocks a portal outright. No route writes `blocking.toml` or `clients.toml`, and no route
serves the zones. So the portal cannot edit a source, a rule, a client, a group or a local zone
(C1, C2). `GET /api/blocking/sources` and `GET /api/clients` show what runs, but no route gives
the text of either file.

Three more gaps have workarounds, and each workaround has a cost:

1. The API has no network listener, so the portal must run on the same host and share the socket.
   The server refuses `api_listen` until the listener has TLS
   ([Transport Layer Security](https://datatracker.ietf.org/doc/html/rfc8446)), under ADR-018.
   The phase 08 plan has no task that adds that listener (A1, A2).
2. The uid of the proxy decides what a request without a credential can do. If the proxy runs as
   root or as the server's user, that request acts as `operator` on the configuration, revision
   and blocking routes. A page on another site can then roll back the configuration (S1).
3. The statistics routes count whole hours only. Live numbers, and every measure of the cache, the
   upstreams and the resolver, are on the Prometheus endpoint only. That endpoint has no credential
   and is not part of the API (D1, D2).

The vision says a UI ([user interface](https://en.wikipedia.org/wiki/User_interface)) "can be
added later with zero server changes" (`docs/00-project/00-vision.md:25-26`). C1 and C2 are
server changes, so the claim is not true today.

## What a portal can do today

With the deployment shape of the next section, a portal can already do these things:

- Create the first administrator with `POST /api/setup`, and log in and out with `/api/session`.
- Show `/api/health`, the hourly totals of `/api/stats/hourly`, the top lists of `/api/stats/top`
  and the rows of `/api/queries`.
- Clear the names or the client addresses in query log rows already written, with
  `POST /api/queries/redact`.
- Show the blocklist sources, refresh one, accept content that the gate held back, and turn
  blocking off for a time.
- Show each client's name and group, and the counts of each group, from `GET /api/clients`.
- Edit `server.toml` and `node.toml` as a form (`PATCH`) or as text (`PUT` with `If-Match`).
- List the revisions and roll back to one.
- Manage accounts and tokens, as an administrator.

## The deployment shape that works today

The browser must load the portal and call the API from one origin. The server has no CORS
([cross-origin resource sharing](https://en.wikipedia.org/wiki/Cross-origin_resource_sharing))
support, and its cookie is `Path=/api; HttpOnly; SameSite=Strict`. A reverse proxy in the portal
container serves the SPA at `/` and forwards `/api` to the socket.

The socket is `/run/ariadne/api.sock`, at mode 0660, owned by uid and gid 65532 (the
[user and group identifiers](https://en.wikipedia.org/wiki/User_identifier) of the server). The
image keeps `/run/ariadne` on its own layer, and another container cannot mount that. A named
volume at `/run/ariadne` in both containers shares it (ADR-036,
`docs/00-project/02-decisions.md:1140-1141`).

```yaml
services:
  ariadne:
    # The service in packaging/compose.yaml, with one more volume.
    volumes:
      - ./data:/data
      - api-socket:/run/ariadne
  portal:
    image: ariadne-portal       # the SPA and a reverse proxy
    user: "1000:65532"          # not uid 0 and not uid 65532, but in group 65532
    depends_on: [ariadne]
    volumes:
      - api-socket:/run/ariadne
    ports:
      - "8443:8443"             # TLS, which the proxy terminates
volumes:
  api-socket:
```

Three rules make this shape safe:

- The proxy runs as a uid that is not 0 and not 65532, in group 65532. With uid 0 or 65532, a
  request without a credential acts as `operator` on the configuration, revision and blocking
  routes (S1).
- The proxy terminates TLS. The cookie has no `Secure` flag yet, and anybody on the network path
  can reuse a session cookie sent over plain HTTP (S3).
- The proxy keeps the `/api` prefix, because the cookie path is `/api`.

Nobody ran this compose file. Two parts of it come from how Docker documents named volumes, and
they need a test:

- Docker copies the image's `/run/ariadne`, with its owner, into an empty named volume at the
  first mount. The compose file uses `depends_on` so that the server's container starts first. If
  the portal container mounts the volume first, the directory comes from the portal image. Then
  the directory needs write access for uid 65532. Without it, the server cannot bind its socket.
- A named volume on Docker Desktop for macOS lives in the Linux virtual machine, so it can hold a
  socket. A bind mount from macOS cannot hold one (ADR-036).

After phase 08, the proxy can forward `/api` to the TLS listener instead of the socket. The socket
trust of ADR-025 "does not travel with it" (`docs/00-project/02-decisions.md:677-678`). So S1 goes
away on that path, and the fixes for S2 and S3 become possible.

## A. Access and deployment

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| A1 | The API has no network listener, and the server refuses `api_listen`. A portal on another host cannot reach the server. A portal on the same host needs the shared socket. | Designed (ADR-018) | Important, and a blocker on another host | `crates/api/src/lib.rs:523-538`, `crates/config/src/raw.rs:59-61` |
| A2 | ADR-018 says "Phase 08 lifts the refusal by giving the listener TLS". The phase 08 file has no feature, task or exit criterion for it. Its eight features are DNS transports, ACME ([Automatic Certificate Management Environment](https://datatracker.ietf.org/doc/html/rfc8555)), the PROXY protocol and DDR ([Discovery of Designated Resolvers](https://datatracker.ietf.org/doc/html/rfc9462)). | Designed (ADR-018 only), not planned | Important | `docs/00-project/02-decisions.md:336-340`, `docs/08-encrypted-transports/00-phase.md:13-39` |
| A3 | The server has no CORS. `tower-http` has only the `limit` and `timeout` features, and `OPTIONS` answers 405. A SPA on another origin cannot call the API, before or after phase 08. | Not designed | Important | `Cargo.toml:50`, `crates/api/src/lib.rs:151-163` |
| A4 | The shipped compose file gives `/run/ariadne` no volume. As shipped, a second container cannot reach the socket. | Built | Important | `packaging/Dockerfile:36-45`, `packaging/compose.yaml` |
| A5 | The open half of `/api/health` names the listen addresses and the last failure. Through a proxy, anybody who reaches the portal reads it. Phase 08 makes it smaller only on the TLS listener. | Designed | Nice to have | `docs/03-config-store-and-api/09-http-api.md:360-363` |

## B. Security of a portal behind a proxy

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| S1 | A socket peer with the server's uid or root, and no credential, acts as `operator` on the configuration, revision and blocking routes. No forgery token is asked for. `SameSite=Strict` keeps the cookie off a request from another site, so that request carries no credential. Through a proxy that runs as root, a form on another site can post to `/api/revisions/{n}/rollback`, which takes no body. A proxy with any other uid does not get this trust. | Built | Important | `crates/api/src/auth.rs:156-203`, `crates/api/src/lib.rs:406-408`, `crates/api/src/routes.rs:3943-3972` |
| S2 | Failed logins count under the key `uid:{uid} {name}`. Behind one proxy, all users share one count for each name. Anybody who reaches the login form can lock `admin` out for 60 seconds, again and again. The command line on the host keeps its own count. The designed fix is a limit per address, which waits for phase 08 and `X-Forwarded-For`. | Built (the defect), Designed (the fix) | Important | `crates/api/src/routes.rs:2400-2406`, `crates/api/src/auth.rs:416-420`, `docs/03-config-store-and-api/10-auth-tokens.md:527-530` |
| S3 | The session cookie has no `Secure` flag. A proxy on plain HTTP sends a cookie that anybody on the path can reuse. The flag arrives with the TLS listener. | Designed | Important | `crates/api/src/routes.rs:2531-2536`, `docs/03-config-store-and-api/10-auth-tokens.md:516-518` |
| S4 | A token never expires, and each request with it acts with the full current role of its owner. Any role can make one. A retried `POST /api/tokens` makes a second token, because the route takes no `Idempotency-Key`. A portal that uses one service token loses the audit trail of each user. | Built | Important | `crates/api/src/routes.rs:3632-3661`, `docs/03-config-store-and-api/10-auth-tokens.md:188-196` |
| S5 | An accept error ends the API listener, and then `main.rs` ends the process. A process out of file descriptors gets such an error. The open task names a second cause: a caller that dies between its connect and the accept. A portal adds a steady stream of connections, and nothing limits their number. | Designed (open task, no phase) | Important | `crates/api/src/lib.rs:330`, `docs/03-config-store-and-api/09-http-api.md:350-356` |
| S6 | Refresh, accept, the blocking switch and the planned cache flush are not commands. They write a log line and no audit row. Audit rows carry no client address. Phase 14 audits every command, so these actions stay outside it. | Not designed | Important | `docs/00-project/02-decisions.md:902-904, 965-969, 1279-1281`, `docs/14-authn-authz/00-phase.md:28-29` |
| S7 | The metrics listener has no credential, no allowlist and no TLS, and it accepts a wildcard address. Its default is `127.0.0.1:9153`, which a portal on a bridge network cannot reach. An address the portal can reach opens the metrics to that whole network. | Built | Important | `ariadne/src/main.rs:1617-1631`, `crates/config/src/node.rs:240-260, 334` |
| S8 | A wrong current password on a password change answers 401 `unauthenticated`. A SPA that logs the user out on every 401 does so here. | Built | Nice to have | `crates/api/src/routes.rs:1661-1668` |

ADR-025 names the risk of S1: "A container that shares the runtime directory without the state
root gains a write path it does not have offline. Nothing ships such an arrangement"
(`docs/00-project/02-decisions.md:674-676`). A portal container is that arrangement.

## C. Configuration

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| C1 | No route reads or writes `blocking.toml` or `clients.toml`. The portal cannot change the blocking mode, the sources, `[[block]]`, `[[allow]]`, `[[regex]]`, `bypass`, `[[client]]` or `[[group]]`. It cannot read the selectors of a client either. The command line has the same limit while the server runs, and `blocklist import` needs the server stopped. | Designed as a table row, with no route design | Blocker | `crates/api/src/routes.rs:31-74`, `docs/03-config-store-and-api/09-http-api.md:40-41`, `ariadne/src/cli.rs:2031-2034, 3170-3182` |
| C2 | No zone routes. The HTTP API design plans `GET`, `POST` and `DELETE` on `/api/zones` for phase 09, and the first `Batch` of two files. Until then, the local zones of phase 04 are files that an operator edits by hand. | Designed (for phase 09) | Blocker | `docs/03-config-store-and-api/09-http-api.md:364-375` |
| C3 | `PATCH` refuses an array of tables, so `[[forward]]` changes only through a `PUT` of the whole text. `PATCH` refuses a null as well. A form that sends back what it read gets 400 by default, because the answer carries `"root_hints": null`. Once one forward exists, `forward` gets 400 too. | Designed in part (open task for the arrays) | Important | `crates/api/src/routes.rs:1190-1193, 4040-4053, 4082`, `crates/config/src/server.rs:1692-1695, 1758-1762`, `docs/03-config-store-and-api/09-http-api.md:406-413` |
| C4 | The schema gives no default, maximum or enum for a setting, and every field is optional. Its only minimum is the 0 that utoipa gives an unsigned type, and a setting can start higher: `lame_interval_minutes` starts at 30. Five settings with a closed set of words are plain strings: `resolution`, `ipv6`, `qname_minimization`, `ecs_accept` and the `dnssec` of a forward. The schema holds `raw::Server` and `raw::Node` only. So a form cannot take its fields, limits or choices from the schema. | Not designed (the enum task covers answers only) | Important | `crates/config/src/raw.rs:99-169, 257-283`, `crates/api/src/routes.rs:4349-4377`, `docs/03-config-store-and-api/09-http-api.md:414-419`, utoipa-gen 5.5.0 `src/component.rs:1151-1159` |
| C5 | No dry run. `check_file` and `check_set` exist, and only the command line calls them. A form cannot show a refusal before it saves. | Not designed | Important | `crates/config/src/lib.rs:181-287` |
| C6 | `PATCH` cannot put a setting back to its default. A JSON `null` answers 400, with the message about tables. Only a `PUT` of the whole text without the key does it. The JSON answer fills in every default except `root_hints`, and it does not mark them. So the portal cannot tell a written value from a default. | Not designed | Important | `crates/api/src/routes.rs:1165, 2046-2050, 4049-4052, 4082`, `crates/config/src/command.rs:49-99` |
| C7 | The API does not say that a change waits for a restart. Three changes do: moving `metrics_listen`, turning it off, and `udp_workers` on an address already served. `GET /api/node` then answers the new value while the process serves the old one. The `udp_workers` case writes no log line. | Not designed | Important | `docs/03-config-store-and-api/07-hot-reload.md:247-253`, `crates/api/src/routes.rs:3975-3990`, `ariadne/src/listeners.rs:103-113` |
| C8 | `GET /api/revisions` answers at most 200 rows, with no paging and no filter. A row holds no file text and no difference. No route says which revisions a rollback can still reach, and the server keeps 10. A `PUT` or an edit by hand reads only "replace server.toml". So the portal cannot show what a rollback restores. | Not designed | Important | `crates/api/src/routes.rs:3834-3883`, `crates/config/src/generation.rs:35-40`, `crates/config/src/command.rs:407-410, 2047` |
| C9 | If `Accept` contains `text/plain` anywhere, `GET /api/server` and `GET /api/node` answer TOML text. Axios sends `application/json, text/plain, */*` by default, so an axios client gets TOML where it expects JSON. The schema declares only the JSON answer. | Built | Important | `crates/api/src/routes.rs:1115-1120, 1159-1167` |
| C10 | No route does what `config validate`, `regex-test`, `blocklist import`, `blocklist export` or `backup` do. `config show` prints every file, and the API reads two of them. | Not designed | Nice to have | `ariadne/src/cli.rs:1230-1251, 3427-3460` |
| C11 | No route writes a `server.toml` or `node.toml` that the generation does not hold. `PUT` and `PATCH` refuse it, and no route sends `CreateFile`. | Not designed | Nice to have | `crates/config/src/command.rs:1533-1536, 1545-1546, 1747-1753` |
| C12 | Only `PATCH` reports `still_stored`. A `PUT` that turns `store_names` off does not say what the query log still holds. | Built | Nice to have | `crates/api/src/routes.rs:1837, 4111-4118` |

## D. Statistics, metrics and the query log

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| D1 | The statistics routes count whole hours only, and the newest hour lags up to five minutes. A tile for queries per second, or a chart of the last ten minutes, has no statistics route. The stats design sends a live dashboard to `/metrics` and refuses a stream. A portal can scrape `/metrics`, at the cost of S7. | Not designed (refused on purpose) | Important | `docs/03-config-store-and-api/13-stats.md:141-145`, `crates/state/src/telemetry.rs:3544` |
| D2 | Only the metrics count cache hits, misses, evictions, stale answers, refreshes and prefetch skips, upstream latency, and the resolver's lame servers and throttling. A prefetch writes no query log row, so no route counts prefetches. `GET /api/cache` is designed, and it gives sizes, not rates. No counter and no route gives the failures of one upstream, because `dns_upstream_failures_total` has no address label. The metrics hold that number only as `dns_upstream_chosen_total` minus the count of `dns_upstream_duration_seconds`. | Designed (the cache view), Not designed (the rest) | Important | `crates/cache/src/telemetry.rs:9-65`, `crates/resolver/src/telemetry.rs:23-24, 80-149`, `crates/resolver/src/health.rs:174-205`, `docs/06-advanced-cache/04-cache-api.md:118-157` |
| D3 | The metrics endpoint holds current values only. To draw a chart from it, the portal must scrape it and keep the samples, or run Prometheus. No `process_` metric exists, so memory, processor time and start time are missing. | Built | Important | `ariadne/src/main.rs:1617-1631` |
| D4 | The query log filters by time and client address only. No filter exists for the name, the type, the response code, the source, the policy or the group. The index `queries_by_name` exists, and no route uses it. | Not designed | Important | `crates/api/src/routes.rs:2812-2829`, `crates/state/src/telemetry.rs:480-482`, `docs/03-config-store-and-api/11-query-log.md:145-151` |
| D5 | Paging skips rows. The documented step moves `to` to one millisecond before the oldest row, so rows of that millisecond past the limit never appear. The answer has no row id, no cursor and no total. A `limit` above 1000 becomes 1000 with no sign. The design promises each row once. | Built (the defect) | Important | `crates/api/src/routes.rs:2922-2928, 2982`, `docs/03-config-store-and-api/11-query-log.md:248-249` |
| D6 | No route gives the server's version, build, start time or uptime. `info.version` in the schema is the contract number. The version is only in one log line at start. | Not designed | Important | `crates/api/src/routes.rs:103-131, 4435`, `ariadne/src/main.rs:1441` |
| D7 | No top list of blocked names. `/api/stats/top` sorts by total queries, and each hour keeps its top 1000 names by total. A blocked name outside an hour's top 1000 goes into `other`, and no later list can find it. | Not designed | Important | `crates/state/src/telemetry.rs:3605-3613, 3911-3920` |
| D8 | No statistics for a client name or a group. `stats_clients` is keyed by address. Blocked counts per group exist only in the metric `dns_blocked_total{group, source}`. | Not designed | Important | `crates/state/src/telemetry.rs:559-566`, `crates/blocklist/src/telemetry.rs:48` |
| D9 | The API has no split by query type. Of the response codes, it counts only SERVFAIL, as the hourly `failed`. The other codes are a metric only. | Not designed | Nice to have | `crates/pipeline/src/telemetry.rs:19-22`, `crates/state/src/telemetry.rs:3799-3803`, `crates/api/src/routes.rs:3178-3179` |
| D10 | No live tail. A portal that polls `/api/queries` misses rows. The server writes a row after its answer, but `at` holds the time the query arrived. So a slow answer lands behind a poll that already passed its time. A batch also waits up to 500 ms. | Not designed | Nice to have | `crates/state/src/telemetry.rs:46-50, 581-586` |
| D11 | A stale answer counts in `queries` and in no other hourly total, because `cached` counts `source = 'cache'` only. The API text for `source` does not list `stale`. No serve-stale task covers either one. | Built | Nice to have | `crates/state/src/telemetry.rs:3799-3803`, `crates/api/src/routes.rs:2854`, `docs/06-advanced-cache/01-serve-stale.md:699` |
| D12 | The health of the query log is a metric only: rows written, rows dropped and bytes. The API gives `dropped_in_range` for one range. | Built | Nice to have | `crates/state/src/telemetry.rs:1920-1927` |
| D13 | Buckets are hours in UTC ([Coordinated Universal Time](https://en.wikipedia.org/wiki/Coordinated_Universal_Time)), with no day bucket and no time zone. A `from` inside an hour leaves that hour out, and a `to` inside an hour takes all of it. No doc says so. A time zone with a half-hour offset cannot build its local days. | Not designed | Nice to have | `crates/state/src/telemetry.rs:3566, 3606` |
| D14 | Units differ. Times are seconds in health, revisions, accounts and blocking, and milliseconds in the log and the stats. Latency is in microseconds and `declared_expiry` in minutes. Each description names its unit in words, and no field carries a unit that a program can read. | Built | Nice to have | `crates/api/src/routes.rs:177-178, 349-357, 393-395, 2834-2835, 2852-2853` |
| D15 | No export as CSV ([comma-separated values](https://en.wikipedia.org/wiki/Comma-separated_values)) or NDJSON ([newline-delimited JSON](https://github.com/ndjson/ndjson-spec)). No route serves the server's own log. A JSON log file and OTLP ([OpenTelemetry Protocol](https://opentelemetry.io/docs/specs/otlp/)) are promised, and no task tracks either. | Not designed | Nice to have | `docs/01-wire-format-and-transports/09-observability-skeleton.md:6-7, 46-55`, `docs/00-project/00-vision.md:42` |

## E. Managed objects and actions

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| E1 | No cache view and no flush. The cache API design has `GET /api/cache` and `POST /api/cache/flush`, and every build task is open. ADR-041 extends the socket trust of S1 to both routes. | Designed (phase 06) | Important | `docs/06-advanced-cache/04-cache-api.md:105-116, 515-531`, `docs/00-project/02-decisions.md:1266-1277` |
| E2 | One source cannot be turned off. The design keeps the files of a turned-off source, but `blocking.toml` has no such flag. A route for it also needs C1. | Designed | Important | `docs/04-blocking-and-first-deploy/02-atomic-list-compilation.md:485-487`, `docs/04-blocking-and-first-deploy/06-client-groups.md:467-469` |
| E3 | No route answers who is logged in, because `/api/session` has no `GET`. The role and the forgery token come only in the login answer, and the cookie is `HttpOnly`. After a reload or in a new tab, every change answers 403. The SPA must keep the token in web storage or ask for the password again. The login answer gives no expiry, and a session ends at eight hours whatever the user does. | Not designed | Important | `crates/api/src/routes.rs:53, 2120-2158, 2364-2547`, `crates/api/src/auth.rs:40, 357-360` |
| E4 | No route lists sessions or ends one by its id. Sessions have their own table, and the token routes never read it. So `GET /api/tokens` lists no session, and `DELETE /api/tokens/{token}` answers 404 for one. Phase 14 names `02-sessions-and-tokens.md`, and that file does not exist. | Designed (one line) | Important | `crates/api/src/routes.rs:3603, 3764-3766`, `crates/state/src/auth.rs:131, 184`, `docs/14-authn-authz/00-phase.md:22-24` |
| E5 | No open route says that no administrator exists yet. So the portal cannot choose between the setup screen and the login screen. | Not designed | Important | `crates/api/src/routes.rs:103-131` |
| E6 | No route says whether a name is blocked for a client, and by which list, rule and group. `regex-test` exists on the command line only. | Not designed | Important | `ariadne/src/cli.rs:1230-1251`, `docs/04-blocking-and-first-deploy/04-blocking-responses.md:145-160` |
| E7 | Long operations have no status. A refresh or accept past the 20-second write timeout answers 202, and a second one answers 409. No job id, running flag or next run time exists. After `still-writing`, the command id is only in the prose of `detail`. | Not designed | Important | `crates/api/src/routes.rs:786-819, 4221-4234` |
| E8 | No route says which client and group an address maps to. A portal that copies the matching rules drifts from the server. | Not designed | Nice to have | `crates/api/src/routes.rs:2628-2631` |
| E9 | No backup download. Every backup task is a command-line task. A restore needs the server stopped (ADR-027), so a restore route needs a new ADR. | Not designed | Nice to have | `docs/03-config-store-and-api/14-backup-restore.md:347-383`, `docs/00-project/02-decisions.md:755-756` |
| E10 | Blocking cannot be turned off for one group or one client. The switch covers the whole server, and a restart ends it. | Not designed | Nice to have | `crates/api/src/routes.rs:888-898` |
| E11 | A token has no expiry and no time of last use. `TokenRow` holds `id`, `label`, `account` and `created_at`. | Not designed | Nice to have | `crates/api/src/routes.rs:3549-3560` |
| E12 | No diagnostics: resolve a name now with a trace, test an upstream, show the health of each upstream, show the rate-limit state. Phase 16 names `07-dns-client.md`, and that file does not exist. | Not designed | Nice to have | `docs/16-ops-polish/00-phase.md:25-26`, `crates/api/src/routes.rs:113-114`, `docs/05-recursive-resolver/07-rate-limiting.md:270-275` |
| E13 | No status route for trust anchors (phase 07), certificates (phase 08) or zone transfers (phase 10). Phase 13 names no route for DHCP ([Dynamic Host Configuration Protocol](https://datatracker.ietf.org/doc/html/rfc2131)). | Not designed | Nice to have | the `00-phase.md` of each phase |

## F. API contract quality

| ID | Gap | State | Rank | Evidence |
| -- | --- | ----- | ---- | -------- |
| F1 | More than 20 closed vocabularies are plain strings in answers. Examples are the source states, the roles, `source`, `policy`, `block_origin`, and the `origin` and `state` of a revision. The open task counts eight. `TopKind` is the only enum, so a generated client gets almost no enums. | Designed (in part) | Important | `docs/03-config-store-and-api/09-http-api.md:414-419`, `crates/api/src/routes.rs:3207-3214` |
| F2 | In a problem document, `type` is a relative `/problems/<kind>` that no route serves. No list names the 35 or so kinds. Titles differ inside one kind, although `problem.rs` promises one title for each. The wait of `too-many-attempts` is only in prose, and no answer sets `Retry-After`. The timeout answers a bare 503, and the body limit a bare 413. | Built | Important | `crates/api/src/problem.rs:16-49`, `crates/api/src/auth.rs:486-493`, `crates/api/src/lib.rs:122-142` |
| F3 | Only the configuration routes take `If-Match` and `Idempotency-Key`. On the account routes, two administrators can overwrite each other's changes. The ETag is the one global revision, so a change to `node.toml` makes an edit of `server.toml` conflict. | Built | Important | `crates/api/src/routes.rs:1280-1542, 4121-4163` |
| F4 | The `If-Match` parser strips the quotes and reads a number, so a weak tag `W/"12"` answers 400. If nginx compresses an answer, it makes the tag weak. A stale tag answers 409, where RFC 9110 uses 412, and the design chose that. No read takes `If-None-Match`. Accounts, account history, tokens, revisions, queries, stats and the blocking state carry no ETag. | Built | Important | `crates/api/src/routes.rs:4280-4298`, `docs/03-config-store-and-api/09-http-api.md:377, 405` |
| F5 | Names and status codes differ between routes. `Identity` says `user` where `AccountRow` says `name`. `actor` is a name in `Revision` and an id in `AccountChangeRow`. `POST /api/accounts` answers 201, and `POST /api/tokens` answers 200. | Built | Nice to have | `crates/api/src/routes.rs:1289, 1686, 2130, 3646` |
| F6 | The schema is wrong in three places. `DELETE /api/session` declares a `cookie` header that a browser script cannot set. Refresh, accept and `PUT /api/blocking/state` do not declare `x-csrf-token`, and a session needs it on all three. The three `/api/blocking/sources` routes declare their problems as `application/json`. | Built | Nice to have | `crates/api/src/routes.rs:469-470, 605, 609-616, 649, 654-662, 984, 2566-2574` |
| F7 | No live updates. No SSE ([server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html)), WebSocket or long poll exists. The listener serves HTTP/1 without upgrades, and the 30-second timeout ends any stream. | Not designed (refused for stats) | Nice to have | `crates/api/src/lib.rs:176, 347`, `docs/03-config-store-and-api/13-stats.md:141-145` |
| F8 | The contract number never moved from `"1"`. Only a test that compares the document with the constant holds it. ADR-020 names "a client this project does not ship and cannot update" as a reason to reverse it. A portal on its own release cycle is that client. | Built | Important for a portal that ships on its own | `crates/api/src/routes.rs:4435, 4583`, `docs/00-project/02-decisions.md:372-389` |

## G. What later phases already plan

| Phase | API work planned for it | Gaps it closes |
| ----- | ----------------- | -------------- |
| 06 advanced cache, in progress | `GET /api/cache` and `POST /api/cache/flush`. Each serve-stale and prefetch setting is in `server.toml`, so `/api/server` carries it. | E1, part of D2 |
| 07 DNSSEC ([DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4033)) validation | No route. The clock gate reports on the health endpoint. | None |
| 08 encrypted transports | The TLS listener, the `Secure` flag, a login limit per address, `X-Forwarded-For` from listed proxies, and a smaller `/health`. ADR-018 and two phase 03 files send this work here, and the phase 08 file names none of it. | A1 after A2, S2, S3, A5 |
| 09 authoritative zones | `GET`, `POST` and `DELETE` on `/api/zones`, and the first `Batch`, from the HTTP API design of phase 03. The phase 09 file adds zones and records turned on and off. | C2 |
| 10 zone replication | Management of TSIG ([transaction signature](https://datatracker.ietf.org/doc/html/rfc8945)) keys through secret commands | None of the above |
| 11 DNSSEC signing | Keys made, imported, published and retired through the API, and the DS ([delegation signer](https://datatracker.ietf.org/doc/html/rfc4034)) record for the parent | None of the above |
| 12 clustering | Initialize, join, leave, promote, and node health. A write on any node goes to the primary. A token works on every node, and a session only on its own. | None of the above |
| 13 DHCP, deferred | No route | None |
| 14 authentication and authorization | A session API, token listing and revocation, and an audit query API. Logins with TOTP ([time-based one-time password](https://datatracker.ietf.org/doc/html/rfc6238)) and [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html). Permissions per section and per object. | E4, part of S6 |
| 15 plugins | Plugins installed, updated and configured through the API | None of the above |
| 16 ops polish | A DNS client API, IDN ([internationalized domain names](https://datatracker.ietf.org/doc/html/rfc5891)) in the API, and names from MAC ([media access control](https://en.wikipedia.org/wiki/MAC_address)) addresses for a dashboard | Part of E12 |

No phase plans a fix for these blockers and important gaps: A2, A3, A4, S1, S4, S5, S7, C1, C3
to C9, D1, D3 to D8, E2, E3, E5 to E7, F1 to F4 and F8. Phases 06 and 14 close only part of D2
and S6. C3, S5 and F1 are open tasks of phase 03, which is done. E2 has a design in phase 04, but
no task builds the switch.

## H. Docs that disagree with the code

1. `docs/00-project/00-vision.md:25-26` says a UI needs "zero server changes". Every blocker in
   this file is a server change.
2. `docs/03-config-store-and-api/09-http-api.md:364-367` says `blocking` and `clients` are served
   "from phase 04". Their reads and the source actions are served, and no write is.
3. The resource table at `docs/03-config-store-and-api/09-http-api.md:36-53` names `/api/blocking`,
   `/api/clients` and `/api/zones` as configuration. It leaves out routes that exist:
   `/api/openapi.json`, `/api/accounts/{account}`, `/api/accounts/history`, `/api/tokens/{token}`,
   the rollback route and the four `/api/blocking/*` routes.
4. `docs/03-config-store-and-api/09-http-api.md:405` ticks "An `ETag` on every read". Eight reads
   carry none (F4), and neither does `GET /api/openapi.json`.
5. `docs/03-config-store-and-api/09-http-api.md:385-387` ticks `application/problem+json` on every
   failure. The three `/api/blocking/sources` routes declare `application/json` (F6).
6. `docs/04-blocking-and-first-deploy/12-reverse-forwarding.md:391-393` says that `[[source]]`,
   `[[client]]`, `[[group]]` and `[[regex]]` "work that way today" as file text. No route takes
   those files.
7. `docs/04-blocking-and-first-deploy/08-cname-cloaking.md:334` ticks a field of
   `GET /api/clients/groups`. That route does not exist. The field is in `GET /api/clients`.
8. `docs/04-blocking-and-first-deploy/02-atomic-list-compilation.md:439` says a source record holds
   whether the source is turned on. `SourceReport` has no such field (`crates/api/src/routes.rs:309-336`).
9. `docs/06-advanced-cache/04-cache-api.md:528` says the socket trust "needs a decision that
   extends ADR-025". ADR-041 is that decision.
10. `docs/01-wire-format-and-transports/09-observability-skeleton.md:6-7, 46-47, 51-55` promises
    OTLP, a JSON log file, and `/metrics` on the API server, all in phase 03. None of the three
    exists, and no task tracks them.
11. `crates/api/src/routes.rs:2712` tells a reader of `GET /api/clients` to send the ETag back "to
    write against it". No route takes that write.
12. `crates/api/src/setup.rs:12` says an operator reads the setup token with
    `docker exec ariadne cat /data/state/setup-token`. The image is distroless and has no `cat`.
    `manual/install.md:179` gives the command that works, on the host.
13. `manual/configuration.md:8-10` says the log names a change that needs a restart. A
    `udp_workers` change on an address already served logs nothing (C7).
14. `manual/cli.md:39-40` says `config apply` and `config edit` work while the server runs. It does
    not say that they refuse every file except `server.toml` and `node.toml`.
15. The accept example at `manual/api.md:1288-1289` sends no body, so it leaves out the required
    checksum. The page takes each body from the `example` of a request body, and the accept route
    gives none (`crates/api/src/routes.rs:652`, `crates/api/src/reference.rs:334-339`).

## I. Decisions that come before code

Six questions need an answer from the maintainer, and some need an ADR:

1. Does a portal come before phase 08? If it does, the shared socket is the only way in. ADR-018
   then loses its premise that "nothing reaches the socket through a proxy". The login limit of S2
   rests on that premise.
2. How does the server keep a proxy from inheriting the socket trust? A deployment rule is one
   answer. A setting that turns the trust off is another. A third refuses the trust for a request
   that carries `Origin` or `Sec-Fetch-Site`, which the command line never sends. Any of the
   three changes ADR-025.
3. Where do live numbers come from? The options are a JSON copy of the counters behind a viewer
   credential, buckets of one minute in the stats store, or a portal that scrapes Prometheus. The
   stats design refuses a stream (`docs/03-config-store-and-api/13-stats.md:141-145`).
4. Does the portal ship with the server? If it ships on its own, ADR-020's reason to reverse applies
   (F8). The contract number then needs a rule that a test holds.
5. Does a backup download belong in the API? A restore route contradicts ADR-027.
6. Which phase owns C1? Phase 04 made both files and is still in progress.

## J. A possible order of work

1. Make a proxy safe and steady: S5, E3, E5, D6, and decision 2.
2. Close C1 with its schema, and C3 with it. Routes for `blocking.toml` and `clients.toml` are the
   largest gap for a home network portal.
3. Give forms what they need: C4, C5, C6 and C9.
4. Add live numbers, query log filters and a cursor: D1, D4 and D5.
5. Build the cache API that phase 06 designs (E1), and a status for long operations (E7).
6. Add the TLS listener to the phase 08 plan (A2), with S2, S3 and a CORS decision (A3).
