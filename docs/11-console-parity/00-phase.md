# Phase 11: Console Parity

Milestone: [11 Console parity](https://github.com/bitcldr/tadoru/milestone/18). Its checklist is tracked in [#386](https://github.com/bitcldr/tadoru/issues/386).

## Goal

Each function of the console of the reference server that the server lacks works in Tadoru, and the API
serves it to `tadoru-console`. ADR-101 puts these functions here. A function that needs the
engine of a later phase stays with that phase, and the list at the end of this file names them.

## Exit criteria

- [x] A record carries a comment and an expiry time through the API, in a zone that turns the
      expiry times on. At the expiry time, the record leaves the zone, and the journal of the zone
      holds the change. A record of a delegation leaves with the last timed record of the
      delegation (decision 496). After a jump of the clock or a restart, no record leaves before its time
      until the clock ends a quiet hour with a time client or the operator resumes it.
- [x] A zone file imports through the API, as a new zone and into a zone that exists.
- [x] A list file uploads through the API and blocks its names in the next revision. A source of
      plain names allows those names.
- [x] The DNS client of the API asks a named server over UDP, TCP, DoT (DNS over TLS), DoH
      (DNS over HTTPS) and DoQ (DNS over QUIC). It answers with the message and the time it took. `tadoru dig` does the same from the command line.
- [x] The console reads the recent lines of the server log through the API, by level and by time.
- [ ] The downloads of blocklists, the requests of ACME, the update check and the encrypted
      forwarders go through an HTTP or [SOCKS5](https://datatracker.ietf.org/doc/html/rfc1928) proxy. A name of the bypass list goes direct. A
      request that the proxy cannot carry fails, and does not go direct.
- [ ] A test changes each setting of features 05 and 06, and the next request shows the change.
      An example is a smaller EDNS payload size in the OPT record of the next query.
- [ ] The console answers over HTTP/3. A new certificate file serves the next handshake without
      a restart. A PKCS #12 file and a self-signed certificate each serve a listener.
- [ ] The statistics drop the hours past their setting. The update check names a newer release
      of a fake release feed, and makes no request while it is off.
- [ ] Each new setting has a row in `manual/configuration.md`. The schema of the API gives its
      default, its limits, its closed choices and whether it waits for a restart
      (`10-web-console/03-settings-forms.md`).
- [ ] Each route and field of this phase is in the OpenAPI document.
- [ ] The console uses each route of this phase.
- [ ] Each Major finding of the audit of 2026-11-20 is fixed (`10-audit-fixes.md`, decision 851).

## Features

1. `01-zone-editing.md` - the fields of a record that the reference server has and Tadoru lacks: a
   comment, an expiry time for one record, and a flag that replaces the records of the same name
   and type. The serial scheme of a new zone, in `POST /api/zones` and in the import of a new
   zone from a zone file. The zone file of a new zone stays on `PUT /api/zones/{id}/import`
   (ADR-150). An import into a zone that exists, through the journal, so a zone that takes
   updates takes it too. A default TTL for NS records. The record routes are tasks of
   `09-authoritative-zones/07-zone-types.md`, and this feature extends them.
   The expiry time of one record is a design of its own beside the aging of ADR-156. A zone turns
   the expiry times on with a key of its `zone.toml`, so the text of a file of today deletes no
   record. The expiry sweep reads the durable clock of ADR-156, and this feature builds that
   clock before the graces of aging. A comment that the API reads back and a mark of an expiry
   time extend the master file. ADR-069 says that its marks are the only extension, so this
   feature needs an ADR that supersedes that rule.
2. `02-allow-and-block-lists.md` - an upload of a list file through the API, as a file of the
   config root that a source reads, up to 16 MiB. A source of plain names that allows them. A
   catalog of known lists that the console offers. The time of the next refresh of each source.
   One switch in `blocking.toml` that turns blocking on and off, beside the switch in memory. The
   import and the export of the operator's own entries through the API, which is gap C10 of
   `99-reference/admin-portal-gaps.md`. The routes of `blocking.toml` are tasks of
   `10-web-console/05-blocking-and-clients.md`, and this feature extends them. A list file as
   configuration, its read from the generation and the switch need an ADR that extends ADR-012,
   ADR-025, ADR-093 and ADR-150, and supersedes part of ADR-030.
3. `03-dns-client.md` - a route that asks any server over any transport that the server speaks,
   and `tadoru dig`. It answers with the message, the transport, the server and the time it took.
   An answer can go into a zone as records, through the record change. Only an operator or an
   admin asks, one query at a time for the whole server and 60 in a minute, and the route refuses
   loopback, link-local, multicast and broadcast targets but the listeners of this server. Its
   ADR says what the route can reach. This was feature 07 of ops polish.
4. `04-logs-and-stats.md` - the server keeps the recent lines of its log in a ring in memory, and
   a route reads them by level and by time, for an operator or an admin. One log file a day,
   owner-only, in `logs/` of the state root, with a number of days and a total size to keep, off by
   default. Settings that drop four lines of a fault of one answer and that write local time. The
   days to keep statistics are the setting `stats_retention_days` that exists. Statistics in memory
   only put the whole telemetry store on a verified memory mount, and telemetry is off where there
   is none. The log file needs an ADR that supersedes the rule of standard output alone. Statistics
   in memory only need an ADR that supersedes part of rule 4 of ADR-012, which keeps the
   statistics in `telemetry.sqlite` of the state root. That ADR says what a restart keeps.
5. `05-resolver-and-forwarders.md` - a timeout and retries for forwarders apart from those of
   recursion. Concurrent forwarding to two upstreams, where a reply wins only after it passes
   validation and rebinding protection. A count of parallel queries for the first exchange of the
   walk with a zone, beside `hedge`. Background work keeps one query at a time. A TTL for a denial
   without an SOA, off by default, capped by `maximum_ttl`, never stale and never in a snapshot. A
   `tcp://` forwarder that reuses its connection, and an `h3://` forwarder of DoH over HTTP/3. An
   ECS ([EDNS Client Subnet](https://datatracker.ietf.org/doc/html/rfc7871)) network that an
   operator declares, which the walk sends where the client sends no option. A catalog of public
   forwarders that the console offers, at `GET /api/forwarders/catalog`. Concurrent forwarding is
   the open task of `02-forwarder-and-cache/05-latency-based-selection.md`, and this feature does
   it. Its ADR is ADR-341.
6. `06-transport-settings.md` - two EDNS payload sizes, for the answers to clients and for the
   queries sent upstream. The idle, read and write waits of TCP, and a backlog for TCP listeners.
   The UDP socket buffers, which apply to the sockets that run. A listener bound to an interface or
   a VRF (a virtual routing and forwarding table), by a suffix `@device` of its entry. A device
   needs Linux 5.7 or later. Query limits with a window of minutes, a prefix length, and a lower bar
   for UDP. Deny entries (`!`) in `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and
   `http_trust`, where the longest prefix decides. `http_trust` refuses a list that trusts a whole
   address family, as `api_trust` does. The socket buffers are the open task of
   `01-wire-format-and-transports/05-udp-transport.md`, and this feature does it. Its ADR is
   ADR-342.
7. `07-web-service.md` - `tls_server_name` names the certificate that the server makes and the help
   page of DoH, and a new zone keeps its explicit name server. HTTP/3 for the doors of the console,
   with no 0-RTT, and the rules of a proxy of ADR-089. A help page for a browser on the path of DoH.
   A watch that serves a new certificate file within about a minute. One port for plain DoH and the
   HTTP-01 challenge of ACME. [PKCS #12](https://datatracker.ietf.org/doc/html/rfc7292)
   certificates, read by a reader of our own over the parts of RustCrypto. The password is a secret
   of the node, which a route and a command write. A self-signed certificate
   for a node with no other source, from its first start. Its ADRs are ADR-343, ADR-344 and ADR-345.
8. `08-outbound-proxy.md` - an HTTP or SOCKS5 proxy for the requests of the server: the lists, ACME,
   the update check, and the forwarders where the operator adds them. A bypass list, and a request
   that the proxy cannot carry fails, never direct. DNS over Tor, with an encrypted forwarder that
   is an onion service, such as the hidden resolver of Cloudflare. Its ADR is ADR-346. This was
   feature 03 of ops polish.
9. `09-update-check.md` - a check against the GitHub releases, off by default, that the console
   shows after a login. It asks about once a day, on the route of the kind `updates` of feature 08,
   and `GET /api/info` gives the result to any role. It never downloads or installs a release. Its
   ADR is ADR-347, which waits for the name of the public repository. This was feature 08 of ops
   polish.
10. `10-audit-fixes.md` - the fixes of the audit of 2026-11-20 that fall to the server and its manual
    (decision 851). The reports are in `docs/99-reference/audit-2026-11-20/`. The tasks run first, beside
    the last open tasks of the phase, and the phase closes only when each Major finding is fixed.
    ARCH-2 is in scope in full: its stages L1 to L3 (sub-tasks 22l to 22n) stay in this phase, and it closes by
    its exit criteria E1 to E7, not by decision 873 (ADR-379, decision 902).

## Functions that stay with a later phase

These functions of the console of the reference server need an engine that a later phase builds. ADR-101 puts
each with that phase:

- Secondary and catalog zones of each kind, zone transfer and NOTIFY: `12-zone-replication/`.
  The same phase holds the TSIG ([transaction signature](https://datatracker.ietf.org/doc/html/rfc8945)) keys and the local root zone of RFC 8806.
- A signed zone and its keys: `13-dnssec-signing/`.
- The start of a cluster and the join of a node: `14-clustering/`.
- Groups of accounts, and permissions for each section and each zone: `16-authn-authz/`. The
  same phase holds the sessions of every account, and a token for another account. It also holds
  2FA (two-factor login), OIDC ([OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html)) and LDAP
  ([Lightweight Directory Access Protocol](https://datatracker.ietf.org/doc/html/rfc4511)).

## Key design notes

- **Both sides, in one release each.** The console calls nothing that the API does not serve. So
  each feature here ends with its routes and fields in the OpenAPI document, and the console
  follows in its own repository. The console builds its forms from `lib/settings/fields.ts`, so a
  new setting shows read-only there until the console adds it.
- **Tadoru names, not the names of the reference server.** A setting takes the name and the unit that fit the
  settings beside it. For example, the cache limit stays `cache_bytes` rather than a count of
  entries. The console labels each one for the operator.
- **The function, not the screen.** Parity means that the console offers each function, not that
  it copies the forms of the reference server. The console groups, names and orders its pages for its own
  UX (user experience). Its plan for this phase names each function and the page that offers it.
  So the console knows each route of this phase before the route lands.
- **Each change goes through the command write path.** A comment, an expiry time and an upload
  are commands (ADR-005, ADR-013). Every change of a setting is one too.
- **The refusals that stay.** A pool of UDP sockets and the share of limited queries answered
  with TC stay refused. So do a plain HTTP port for the console, a setting for the content
  security policy, paths for the Unix sockets, and HMAC-MD5. The documents that refuse them stand.
