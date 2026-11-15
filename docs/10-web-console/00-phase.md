# Phase 10: Web Console

Milestone: [10 Web console](https://github.com/bitcldr/tadoru/milestone/17). Its checklist is tracked in [#352](https://github.com/bitcldr/tadoru/issues/352).

## Goal

Tadoru serves its web console from its own binary, on a listener with TLS. The API gives the
console every answer that its pages wait for. The console lives in [`console/`](../../console) of
this repository, which ADR-351 moved here. This phase is the server side of it.
ADR-086 puts it here. "Console ADR-NNN" names an entry of the
[decision log of the console](../../console/docs/00-project/02-decisions.md).

## Exit criteria

- [x] A build with the `console` feature serves the pinned console on `console_listen` over TLS.
      Each page loads with no violation of the content security policy, and the browser calls the
      API on the origin of the page.
- [x] A build without the feature holds no console file. An empty `console_listen` binds no port.
- [x] `api_listen` serves the API over TLS to a script on another host, with an API token.
- [x] A reload of a page keeps the session. An open route says whether setup is still needed.
      Before a login, the console calls no route that needs a session, except the read of the
      session itself (`GET /api/session` answers 401 with no session, ADR-091).
      - Done on 2026-11-04 with the pin `0.1.0-alpha.2`, by a read of its code (see
        `02-session-and-node.md`). The browser check is in `99-reference/manual-tests.md`.
- [x] The schema gives each setting its default, its limits, its closed choices and whether it
      waits for a restart. A test holds them to the values that `config` checks.
- [x] Routes read and write `blocking.toml` and `clients.toml`, and they create a file that the
      generation does not hold yet.
- [x] Each request of features 02 to 07 is a route or a field of the OpenAPI document, and the
      embedded console uses it. Three requests are outside this phase: the zone routes (#349), the
      routes between nodes (#342) and the DHCP routes (#351).
      - Done on 2026-11-14. An audit found the routes and fields of every request in the document.
        The console then took the last four into use: the filters of the query log (#340), the
        servers that a resolution asked (#341), the response codes of an hour (#346) and the count
        of failed queries of an hour.

## Features

1. `01-console-listener.md` - `console_listen` and `api_listen` with TLS, the console files in the
   binary behind a Cargo feature, the build of `console/` (ADR-351), and the hashes of the console
   in the content security policy. A request over TCP gets none of the trust of the socket. Issues
   #324 and #328.
2. `02-session-and-node.md` - `GET /api/session` after a reload, an open answer that says whether
   setup is still needed, and the version, the build, the start time and the name of the node.
   Issues #325, #326 and #327.
3. `03-settings-forms.md` - each default, limit and closed choice in the schema, `PATCH` of an
   array of tables, `PATCH` back to a default, a dry run, and the settings that wait for a restart.
   Issues #329, #330, #331, #332 and #333.
4. `04-revision-history.md` - the revisions that a rollback can still reach, the files and the
   settings that each revision changed, and paging of the revisions and of the account history.
   Issues #334, #335 and #336.
5. `05-blocking-and-clients.md` - reads and writes of `blocking.toml` and `clients.toml`, and a
   refresh of every source in one request. The answers also give the addresses that pick each
   device, and which list or rule blocks a name for a device. Issues #337, #338, #339 and #343.
6. `06-query-log.md` - filters by name, type, response, source, policy and group, a cursor that
   gives each row once, and the servers that recursion or forwarding asked, with the answer of each.
   Issues #340 and #341.
7. `07-hourly-stats.md` - the top blocked names, the active devices, and the queries by record type,
   by response code, by transport and by source, each per hour, with the current hour included.
   Issues #344, #345, #346, #347, #348 and #350.

The phase ends with the last task of `01-console-listener.md`: the console of the same tree uses
the routes and fields of features 02 to 07, after the last task of the phase that changes a type,
and `info.version` of the OpenAPI document moves once for the phase. Since ADR-351 the server
embeds the build of `console/`, so this is no second pin. Seven feature files and ADR-088 to
ADR-093 were written on 2026-10-19, and each went through a review by Codex and by Nemesis and a
short check.

Three requests of the console wait for the engine of another phase, so they stay with it (ADR-086):

- The zone routes (#349) are tasks of `09-authoritative-zones/07-zone-types.md`. The routes of a
  freeze and a thaw are a task of `09-authoritative-zones/06-freeze-thaw.md`. Phase 09 comes first in the work order, so the zone editor of the console has its routes before this phase ends.
- The routes that forward a request to another node (#342) belong to `14-clustering/`.
- The DHCP scope and lease routes (#351) belong to `15-dhcp/`.

## Key design notes

- **One binary, as RustFS does it.** RustFS embeds a static export of its console in the server,
  and serves it on a second port beside its S3 port. That second port serves the API routes too. So
  the browser calls the API on its own origin, with no CORS (cross-origin resource sharing).
  Tadoru does the same with `console_listen`. `api_listen` serves the API alone, for scripts.
- **The build is pinned, not "latest".** At build time, RustFS takes the newest console release.
  Tadoru kept the version and the SHA-256 of one console release in a file of this repository.
  Since ADR-351 the console is in `console/`, and `just build-all` builds it, then the server that embeds
  it.
- **No prefix and no rewrite.** RustFS rewrites the bytes of each asset in memory to move the
  console under a prefix. The console of Tadoru takes `/` with absolute paths (console ADR-002).
  So the server serves each file as it is. A path under `/api` answers as `api_listen` does, and an
  unknown route there answers 404 with a problem document. Outside `/api`, a path with a file
  extension and no file answers 404, and every other unknown path answers `index.html`.
- **A strict content security policy.** The server sends no policy today, because it serves no
  page. The console files get `default-src 'self'` with `frame-ancestors 'none'`, the policy that
  the console tests against. The console build writes the SHA-256 of each inline style to
  `csp-hashes.json` (console ADR-017), and it has no inline script. The server adds those hashes to
  `style-src`, refuses a hash in `script-src` (ADR-351), and never adds `'unsafe-inline'`.
- **TLS, then the network.** ADR-018 holds: a listener on the network carries TLS. The listener
  takes its certificate from the same place as DNS over TLS, from files or from ACME. The session
  cookie gets `Secure` on it. DNS over HTTPS can want the same port, 443, and its certificate names
  the resolver. Feature 01 says whether the console shares that address and that certificate.
- **The socket stays.** The command line keeps the socket and its trust of the owner. A request
  over TCP has no such trust. A protected route needs a session or a token on it. The console
  files, the login, the setup and the other open routes keep the rules that they have on the
  socket.
- **The address of a caller.** The limit on failed logins counts per address as well on TCP, which
  ADR-018 left unbuilt. The listener trusts no address that a proxy forwards, by default. Behind a
  reverse proxy, every user then has the address of the proxy. Feature 01 names the setting that
  trusts a proxy, before a count per address means anything there.
- **Each change is a route of the API.** The console calls nothing that a script cannot call. The
  console reads the OpenAPI document at start, and it finds each new answer there. So each route or
  field of this phase lands in the document, and the console follows it.
