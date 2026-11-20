# Phase 07: Parity

## Goal

The console offers each function that phase 11 of the server adds for parity with the console of the reference
server. It does not copy its forms. Each function joins the page that fits its
task, with the groups and the words of `05-page-map.md`.

This phase waits for `11-console-parity/` of the server, and for the writes of
`10-web-console/` that it builds on. A control comes in the release of the server that adds its
route (ADR-007). The plan is a draft for the review of the maintainer.

## Exit criteria

- [ ] Each new setting of server phase 11 is a field in a tab of the DNS page or the This node
      page. A secret setting is a field that never shows its value.
- [x] "Review and save" sends the dry run of the server as it opens, and shows each refusal under
      its field before a revision exists. Note: phase 04 built it as a follow-up, with no new
      button (ADR-036).
- [ ] The forwarders field adds a public forwarder from a picker, over each transport that the
      server speaks (needs catalog profiles that offer `tcp://`, `quic://` or `h3://`, server
      11.05).
- [x] The Blocklists page uploads a list file, adds an allow list, adds a known list from a
      picker, and shows the time of the next refresh. Note: tasks 5c, 6, 7a and 7b of
      `03-blocklists.md` give the upload, the accept of a smaller list, and the row of an
      uploaded list with "Delete" and no "Remove" (ADR-069.6).
- [x] The DNS client page asks a server over UDP, TCP, DoT (DNS over TLS), DoH (DNS over HTTPS)
      and DoQ (DNS over QUIC). It shows the answer and the time it took.
- [x] The Search lists page says which rule blocks a name for a device. Note: it came ahead of the
      rest of this phase (decision 175).
- [x] The Server log page reads the recent lines of the log by level and by time.
- [ ] After a login, the console names a newer release of Tadoru while the update check is on.
- [ ] Each function of server phase 11 has a page or a field in this phase, or a row in "Where
      each function goes" that names the console phase that takes it.
- [ ] Each Major finding of the audit of 2026-11-20 that falls to the console is fixed
      (`07-audit-fixes.md`, decision 851).

## Features

1. `01-new-settings.md` - the settings of server features 11.01 and 11.04 to 11.09, as fields in the
   tabs that exist (ADR-024). The table of `lib/drafts/fields.ts` gets an entry for each. A deny
   entry of `allow_recursion`, `encrypted_allow_recursion`, `api_trust` or `http_trust` is a row
   with the choice "Allow" or "Deny", not a `!` that the user types. The review list already sends the dry run of server
   feature 10.03 as it opens (ADR-036). A secret setting, such as the password of a PKCS #12 file (a
   certificate file with its key), goes through its own write route, never through `PATCH` (server
   ADR-012).
2. `02-forwarders.md` - "Add a public forwarder" on the `forwarders` field, which the DNS page
   already edits. It opens a picker from the catalog of server feature 11.05. Each entry names its
   operator, what it filters and its transports. The picker fills the address in the form of the
   transport, such as `tls://` or `https://`, and the user saves through the review list.
   The same picker fills the `to` of a `[[forward]]` table.
3. `03-blocklists.md` - the parity functions of server feature 11.02 on the Blocklists page.
   "Add a list" takes an address or an uploaded file, and the choice "Block these names" or
   "Allow these names". "Add a known list" opens a picker from the catalog of the server, with the
   size and the topic of each list. A column gives the time of the next refresh. The source writes
   of server feature 10.05 come first. The switch of `blocking.toml` is a field "Blocking" on the
   Blocking settings page (ADR-040), saved as a revision, and the Blocklists page links to it. An
   upload, the delete of an uploaded list and an import write at once, after a review in the drawer
   (ADR-069). The switch of the top bar stays on its route of ADR-020, and a restart still ends it.
   When the field is off, the top bar says so and offers no timed switch.
4. `04-tools.md` - a new sidebar group, Tools, with two pages. DNS client (`/tools/dns-client/`)
   asks a server that the user names, over a transport that the user picks, with server feature
   11.03. It shows the sections of the answer, the response code and the time it took. "Add to a
   zone" opens the record dialog of phase 06 with the records of the answer. Search lists
   (`/tools/search-lists/`) says which list or rule blocks a name for a device, with server
   feature 10.05. Search lists comes ahead of the rest of this phase, because its route is in the
   server now. The maintainer chose this on 2026-11-05 (decision 175). The file holds its design,
   and the design of the DNS client joins it with server feature 11.03.
5. `05-server-log.md` - a Monitor page, Server log (`/logs/`), with `GET /api/logs` of server
   feature 11.04. The server filters by level and by time, and the console never filters the
   loaded lines in the browser (ADR-015). The page polls while the tab is visible (ADR-009), and
   moves one page at a time, as the query log does (ADR-053, ADR-073). Only an operator and an
   administrator see it, because a line can name an account.
6. `06-update-notice.md` - the update check of server feature 11.09. While the check is on and
   a newer release exists, the popup of the status icon names it, with a link to its release notes.
7. `07-audit-fixes.md` - the console fixes of the audit of 2026-11-20 (decision 851), beside
   `docs/11-console-parity/10-audit-fixes.md` of the server. The reports are in
   `docs/99-reference/audit-2026-11-20/` of the server tree.

## Where each function goes

A number such as 11.02 names a server phase and its feature. The tab of a setting follows its
topic. If the server puts a setting in the other file, its field goes to the tab of that topic on
the other page.

| Function of the server                                                                             | Page in the console                                    | Waits for    |
| -------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | ------------ |
| A comment and an expiry time on a record, and "Replace the records"                                | Zones, the record dialog (phase 06)                    | 11.01        |
| A new zone from a zone file, with its serial scheme                                                | Zones, "Add zone" (phase 06)                           | 11.01        |
| An import into a zone that exists                                                                  | Zones, the zone page (phase 06)                        | 11.01        |
| A default TTL of NS records                                                                        | DNS, Zones tab (done, decision 239)                    | 11.01        |
| A default TTL of NS records of one zone                                                            | Zones, the zone page, its form (phase 06)              | 11.01        |
| The switch of the expiry times of a zone, `record_expiry`                                          | Zones, the zone page, its form (phase 06)              | 11.01        |
| The state of the expiry sweep of a zone, and the resume of the zone clock                          | Zones, the zone page, its header (phase 06)            | 11.01        |
| An upload of a list file, and a source that allows its names                                       | Blocklists, "Add list"                                 | 11.02, 10.05 |
| The catalog of known lists                                                                         | Blocklists, "Add a known list"                         | 11.02        |
| The import and the export of your own allow and block entries                                      | Rules, Import from a file and Export                   | 11.02        |
| The time of the next refresh                                                                       | Blocklists, a column                                   | 11.02        |
| One switch that turns blocking on and off                                                          | Blocking settings, the field "Blocking"                | 11.02        |
| The DNS client, and an answer into a zone                                                          | Tools, DNS client                                      | 11.03, 09.07 |
| The recent lines of the server log                                                                 | Monitor, Server log                                    | 11.04        |
| The log file, its days, resolver errors, local time                                                | This node, Logging and clock tab                       | 11.04        |
| The days to keep statistics                                                                        | DNS, Query log and privacy tab                         | 11.04        |
| Statistics in memory only                                                                          | This node, Disk and API tab, section "Query log store" | 11.04        |
| Retries and a timeout of forwarders, concurrent forwarding                                         | DNS, Resolving tab                                     | 11.05        |
| Parallel queries of recursion, and the EDNS (the extension of DNS for larger answers) payload size | DNS, Resolving tab                                     | 11.05, 11.06 |
| A TTL for a denial without an SOA, and a fixed ECS (EDNS Client Subnet) network                    | DNS, Cache and DNSSEC tab                              | 11.05        |
| `tcp://` forwarders, DoH forwarders on HTTP/3, public forwarders                                   | DNS, the forwarders field                              | 11.05        |
| Query limits by UDP and TCP, with a prefix length and a window                                     | DNS, Safety tab                                        | 11.06        |
| TCP timeouts and backlog, UDP buffers, an interface or a VRF (a virtual routing table)             | This node, Listening tab                               | 11.06        |
| Deny entries in `allow_recursion`, `encrypted_allow_recursion`, `api_trust` and `http_trust`       | This node, Listening and Disk and API tabs             | 11.06        |
| One domain name, a certificate reload, PKCS #12, self-signed certificates                          | This node, Encryption tab                              | 11.07        |
| One port for plain DoH and HTTP-01, and the help page of DoH                                       | This node, Encryption and Listening tabs               | 11.07        |
| HTTP/3 for the console                                                                             | This node, Disk and API tab                            | 11.07        |
| The outbound proxy and its bypass list, Tor, the hidden resolver                                   | This node, Listening tab, "Outbound proxy"             | 11.08        |
| The update check                                                                                   | This node, Disk and API tab, the status icon           | 11.09        |

The server refuses some functions of the reference server on purpose, so they have no page. They are a pool of
UDP sockets and a share of limited queries answered with TC. A plain HTTP port for the console and
a setting of the content security policy are refused too. So are paths of Unix sockets, HMAC-MD5,
a count of resolver stack levels, and the update of DNS apps. HMAC-MD5 is an old algorithm of
TSIG, a shared key that signs DNS messages.

## Functions of later server phases

Zone functions join phase 06, and cluster functions join phase 05. The account functions need a
phase of their own, Access, after this one. Server phase 16 comes after phases 12 to 15 in the work
order. A feature list here that waits for it keeps the exit criteria of this phase open for that
whole time. The account functions also share one task, who can do what, so they fit one phase.

| Function                                                                                       | Console phase and page                          | Waits for           |
| ---------------------------------------------------------------------------------------------- | ----------------------------------------------- | ------------------- |
| TSIG keys, with a secret that the server makes or the user gives                               | 06, Serve, Shared keys (new)                    | 12.05               |
| Secondary, secondary forwarder, catalog and secondary catalog zones                            | 06, Zones, "Add zone"                           | 12.07, 12.09        |
| Zone transfer and NOTIFY of one zone                                                           | 06, the zone page, panel "Transfers and NOTIFY" | 12.02, 12.04        |
| The networks for transfer and NOTIFY, the least refresh and retry                              | 06, DNS, Zones tab                              | 12.02, 12.04, 12.09 |
| A conversion of a zone to another kind                                                         | 06, the zone page, "Change kind"                | 12.09               |
| A local copy of the root zone                                                                  | 06, Zones, "Add zone"                           | 12.10               |
| The signing of a zone, its keys, and the DS (delegation signer) record for the parent          | 06, the zone page, Signing tab                  | 13.01, 13.03        |
| Start a cluster, and join, promote and remove a node                                           | 05, Settings, Cluster (new)                     | 14.01               |
| The node selector                                                                              | 05, the top bar                                 | 14.09               |
| Groups, and permissions by section and by zone                                                 | Access, Accounts, Groups tab                    | 16.01               |
| The sessions of every account, and a token for another account                                 | Access, Accounts                                | 16.02               |
| 2FA (two-factor login)                                                                         | Access, Your account and Log in                 | 16.03               |
| OIDC (OpenID Connect) and LDAP (a directory login), with their sign-up switches and group maps | Access, Settings, Sign-in (new), and Log in     | 16.04, 16.07        |
| The audit log                                                                                  | Access, Settings, History                       | 16.05               |

## Key design notes

- **The function, not the screen.** The reference server has a settings tab per topic of its code, such as
  "Optional Protocols" or "Proxy & Forwarders". The console keeps the five tabs of the DNS page and
  the four of the This node page, and adds no tab for parity.
- **Where the console does better than the reference server.**
  - A change is checked before it is saved: "Review and save" sends the dry run of the server.
  - A save is a revision, and History rolls it back. When server feature 10.04 lands, History
    shows what a rollback restores before it runs.
  - Plain names with a unit: "Wait for a forwarder" in milliseconds, not "Forwarder Timeout". A
    deny entry is the word "Deny", not a `!`. An allow list is a choice, not a `!` before its
    address.
  - One blocking switch in the top bar, not a setting beside a field "temporarily disabled till".
  - A catalog is a picker that says what each entry does, not a list of addresses to paste.
  - A secret never returns to the browser. The field says "Set" or "Not set", and offers "Change".
  - The DNS client puts an answer into a zone in one step.
- **A new setting shows before its field.** Until the table of `lib/drafts/fields.ts` has an
  entry, a new setting shows read-only on the "Other settings" tab (ADR-022).
- **ADR-028 decides the order.** A phase of the console that waits for the server does not stop
  the next one, so this phase can start before phases 05 and 06 end. The account functions get a
  phase of their own, Access. The Tools group joins the sidebar beside Monitor, Filter and
  Settings, and changes the three groups of ADR-012.
