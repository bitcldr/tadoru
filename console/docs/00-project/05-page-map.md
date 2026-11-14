# Page Map

The maintainer approved this map on 2026-10-17 (ADR-012).

Paths end in `/`, because the router uses `trailingSlash`. A page about one object takes the object
from the path, where its id cannot hold a `.`, such as the page of one zone, `/zones/<id>/`. A view
of a page, such as a tab, a range, a filter or a name of the cache, stays in the query string
(ADR-047).

## The sidebar

| Group    | Page         | Path                   | What the API allows today                                                                             |
| -------- | ------------ | ---------------------- | ----------------------------------------------------------------------------------------------------- |
| Monitor  | Overview     | `/`                    | Health, hourly statistics, top lists                                                                  |
| Monitor  | Query log    | `/queries/`            | Read, filter by time and device, clear names or addresses                                             |
| Monitor  | Cache        | `/cache/`              | Browse and flush                                                                                      |
| Monitor  | Server log   | `/logs/`               | The recent lines of the log, by level and by time, for an operator or admin                           |
| Filter   | Blocklists   | `/blocklists/`         | Sources: read, refresh, accept, add, add a known list, change, move, remove, upload, download, delete |
| Filter   | Rules        | `/rules/`              | Names and patterns: read, add, change, remove                                                         |
| Filter   | Devices      | `/devices/`            | Read devices, names and groups                                                                        |
| Serve    | Zones        | `/zones/`              | Zones, their state and their records                                                                  |
| Tools    | Search lists | `/tools/search-lists/` | Which list or rule blocks a name for a device                                                         |
| Settings | DNS          | `/settings/dns/`       | `server.toml`, shared by every node: resolver, cache, DNSSEC                                          |
| Settings | This node    | `/settings/node/`      | `node.toml` of this node: listeners, TLS, logging, privacy                                            |
| Settings | Blocking     | `/settings/blocking/`  | The single settings of `blocking.toml`: answers, lists                                                |
| Settings | Accounts     | `/settings/accounts/`  | Accounts, roles, tokens and their history (administrator)                                             |
| Settings | History      | `/settings/history/`   | Every revision of the settings, and the rollback                                                      |

A user who is not an administrator does not see Accounts. A viewer cannot open the Server log,
because its lines can name accounts.

On 2026-10-25, the maintainer approved two more pages (ADR-040). Rules (`/rules/`) comes after
Blocklists in the Filter group, and holds the names and the patterns of `blocking.toml`. Blocking
(`/settings/blocking/`) comes after This node in the Settings group, and holds the single settings
of `blocking.toml`. A test holds the sidebar to this table, so each page joins the table in the
task that builds it.

A note of 2026-10-18 names a conflict for the maintainer. This table lists privacy under This
node, but the server keeps the three privacy settings in `server.toml`. So the DNS page shows
them, on its tab "Query log and privacy" (ADR-022.4, ADR-024). The table is not changed. The
maintainer decides where privacy belongs.

## The top bar

- The blocking switch. It shows whether blocking is on. One click turns it off for a time that the
  user picks: 5 minutes, 30 minutes, 1 hour, or until turned on. While it is off, it counts down,
  and one click turns it on again.
- The node selector. It is hidden on a server that reports one node (ADR-005). Until it comes,
  the same place shows the name of this node as text, such as "Node dns1".
- The name of the current page, and the button that shows or hides the sidebar.
- The button "Search", before the blocking switch. It opens the search box, which finds a page, a
  tab, a setting or a zone. Cmd+K on a Mac and Ctrl+K elsewhere open it too (ADR-064, ADR-066).

The user menu is at the bottom of the sidebar: Your account (`/account/`, your password and your
tokens), the theme, and Log out. Above it, the link "Help" opens <https://tadorudns.com/> in a new
tab. Under it, the last line of the sidebar gives the version of the server in small gray
type (ADR-061).

## The overview

Read on 2026-10-17 against `crates/api/src/routes.rs` of the server. The time range is a control
above the page: 24 hours by default, then 7 days and 30 days. The server counts whole hours, so
each point of a chart is one hour.

```
+--------------------------------------------------------------------------+
| Overview (o)   (o) is the status icon, and its popup names each problem  |
+--------------------------------------------------------------------------+
| Queries      | Blocked            | Answered from cache | Rules on lists |
| 48 210       | 8 690  (18.0 %)    | 61 %                | 412 930        |
+--------------------------------------------------------------------------+
| Queries per hour, by answer               [24 h | 7 d | 30 d]            |
|  stacked bars: cache / resolved / blocked / failed                       |
+--------------------------------------------------------------------------+
| Active devices per hour (its own chart, same time axis)                  |
+--------------------------------------------------------------------------+
| Top names        | Top blocked names     | Top devices                   |
+--------------------------------------------------------------------------+
| How answered (donut) | Record types (donut) | Transports (donut)          |
+--------------------------------------------------------------------------+
```

### The status icon

One icon beside the title. Its popup says "All systems normal", or it names each problem with a
link to the page that fixes it. It comes from `/api/health`. This keeps ADR-006: the first glance
answers "is it healthy". (ADR-014, ADR-056)

### The cards

| Card                | Source today                          | Note                                     |
| ------------------- | ------------------------------------- | ---------------------------------------- |
| Queries             | Sum of `queries` of the hours         | Ready                                    |
| Blocked             | Sum of `blocked`, and the share       | One card holds the count and the percent |
| Answered from cache | `cached` over `queries`               | Ready. Replaces a separate percent card  |
| Rules on lists      | Sum of `serving.rules` of each source | Ready. A rule in two lists counts twice  |

The fifth card is the time of the slowest answers (`p95_us`), because slow DNS is what a person
notices first.

### The charts

- Queries per hour, as stacked bars by how each was answered. One axis.
- Active devices per hour is a second chart with the same time axis. It cannot share the first
  chart, because two scales on one chart mislead (a dual axis). It comes from `devices` of
  `/api/stats/hourly` (D8).

### The tables

Top names and top devices come from `/api/stats/top`. Top blocked names come from
`/api/stats/top-blocked` (D7).

### The donuts

Each donut shows at most six parts, with the number and the percent of each in its legend.

| Donut        | Parts                                                                       | Source today                                                                       |
| ------------ | --------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| How answered | Cached, authoritative, written by this server, blocked, forwarded, resolved | The sources of `/api/stats/hourly`. Failed is a line under the ring (decision 140) |
| Record types | A, AAAA, HTTPS, PTR, TXT, Other                                             | `qtypes` of `/api/stats/hourly` (D9)                                               |
| Transports   | UDP, TCP, DoT, DoH, DoQ                                                     | `transports` of `/api/stats/hourly`                                                |

Transports is better than UDP and TCP alone: with the encrypted listeners, it shows how many
queries use an encrypted transport. It does not say which devices use one.

A panel that waits for the server keeps its place and says "Arrives with a later Tadoru release"
(ADR-013).

## The query log

Read on 2026-10-17 against `GET /api/queries` of the server. A row has the time, the device, its
name and group, the question and its type. It also has the response code, the count of records,
the time taken, the source of the answer and the policy. A blocked query adds the rule, the list
and the alias chain.

```
+----------------------------------------------------------------------------+
| [Last hour v] [Device: any v] [Name...] [Type v] [Result v]    (Paused) ⟳  |
+----------------------------------------------------------------------------+
| 3 new queries. Show the newest                                             |
+----------------------------------------------------------------------------+
| Time      Device          Name                     Type  Result     Time   |
| 21:40:12  laptop          github.com               A     Cached     0.1 ms |
| 21:40:11  tv (10.0.0.7)   ads.example.net          AAAA  Blocked    0.2 ms |
| 21:40:09  phone           home.arpa                A     Local      0.1 ms |
| ...                                                                        |
| Rows per page [100 v]               [Back to newest] [< Newer] [Older >]   |
+----------------------------------------------------------------------------+
```

### The table

- Columns: time, device (its name, and the address on hover), name, type, result, time taken.
  Names and addresses use the mono face.
- The result is a word and a color: Answered, Cached, Local, Blocked, Failed. A failed row names
  its response code, such as SERVFAIL.
- The table is virtual, so ten thousand rows scroll as fast as ten.
- The table shows one page of 50, 100 or 250 rows. "Newer" and "Older" under it move one page, on
  the cursor `before` of the server, and "Back to newest" goes to the newest page (ADR-053).
- A row that a privacy setting cleared says "Hidden by privacy settings" in place of the name or
  the device.
- When the server dropped rows in the time range, a line above the table says how many.

### The filters

The server filters by time and by device today. The name, type and result filters wait for the
server (D4). Each one keeps its place in the bar and says "Arrives with a later Tadoru release"
(ADR-015). The console does not filter the loaded rows in the browser. Such a filter covers only
the rows on the page. Its answer looks complete, but it is not.

### New rows

Polling adds new rows at the top only while the user is at the top. Further down, a line says "3
new queries. Show them", and the table does not move under the reader.

### The path of one answer

A click on a row opens a panel at the side. The panel draws the path that the query took through
Tadoru, as a line of stops:

```
laptop ── group: kids ── blocking applied ── blocked by ads.example.net in StevenBlack ── NXDOMAIN, 0.2 ms
```

- Device: the name, the address, and the proxy that relayed it.
- Group and policy: the group that applied, and whether blocking ran.
- Decision: the rule, its list and the alias chain for a block, or the cache, the local zone, or
  the upstream for an answer.
- Answer: the response code, the count of records, the time taken, and the extended errors.

The log does not record the servers that recursion asked, so the path ends at "resolved". A trace
from the root down is a later server feature. Under the path, the panel offers "Show queries of
this device". "Allow this name" and "Block this name" are a later task. The server now writes
`blocking.toml` with `PATCH /api/blocking`, so each can add the name to its list (ADR-040).

### On a phone

Each row becomes two lines: the name and the result on top, and the device, the type and the time
below. The panel of the path opens as a full screen.

## Outside the shell

- Setup (`/setup/`): the first administrator.
- Log in (`/login/`).

## Not in the map yet

The server cannot read these yet, so they are not in the navigation (ADR-007):

- DHCP, in the Serve group, with Zones. It arrives with phase 15 of the server. Shared keys
  (`/settings/keys/`), the TSIG keys of zone transfers and updates, arrive with its phase 12. They
  are not under `/zones/`, because each part of a path there is the id of a zone (ADR-047).
- Cluster (`/settings/cluster/`), in the Settings group: start a cluster, and join, promote and
  remove a node. It arrives with phase 14 of the server.
- "DNS client" (`/tools/dns-client/`), in the Tools group after Search lists: it asks any server
  over any transport, with phase 11 of the server. Search lists came ahead of the rest of phase 07
  (decision 175, 2026-11-05), and its row is in the sidebar table.
- Sign-in (`/settings/sign-in/`), in the Settings group: OIDC and LDAP for an administrator. It
  arrives with phase 16 of the server, as do groups and permissions on the Accounts page.

These additions are a draft of 2026-10-21 for the review of the maintainer
(`07-parity/00-phase.md`).

Forwards of one suffix are `[[forward]]` tables. The DNS page edits each entry in a form drawer, and the
save sends the whole list (ADR-033).

## The settings forms

Read on 2026-10-17 against `09-http-api.md` and `07-hot-reload.md` of phase 03 of the
server. A read answers with the revision in `ETag`. A `PATCH` sends the changed fields with
`If-Match`. A stale revision answers 409 with the current revision. A refused value answers a
problem document that names the setting.

```
+----------------------------------------------------------------------------+
| DNS                                                         [Read again]   |
| File server.toml, shared by every node                                     |
+----------------------------------------------------------------------------+
| [Resolving] [Cache and DNSSEC *] [Safety] [Query log and privacy] [Zones]  |
| Cache                                                                      |
|   Largest entry count (i) [ 100000 ]                                       |
|   Short text, then the default: 50000                                      |
| Resolver                                                                   |
|   ...                                                                      |
+----------------------------------------------------------------------------+
| 2 changes                       [Discard]  [Review and save]               |
+----------------------------------------------------------------------------+
```

### The page

- The header names the file and says whether every node shares it. The maintainer changed this
  part on 2026-11-06 (decision 225). The header gives no revision, and the History page shows
  each one.
- The maintainer changed this part on 2026-10-18 (ADR-024). The sections are in tabs, and each
  tab groups related sections. Inside a tab, each section keeps its heading. A tab with a change,
  an error or a conflict shows a mark. The address keeps the active tab, such as `?tab=privacy`.
- The maintainer changed this part on 2026-10-18 (ADR-025). On a wide screen, each setting is a
  row of two columns. The label, a short text of one sentence, the limits and the error are on
  the left. The input is on the right and fills the rest of the row. On a narrow screen, each
  setting is one column. A viewer sees the same two columns, with the value as text.
- The maintainer changed this part on 2026-11-06 (ADR-067, decision 318). The `(i)` beside the
  label is an info button. It opens the whole help of the setting, with its context and its
  example, in a popup.
- A changed field has a mark at its edge. The save bar appears at the bottom with the count of
  changes, and it stays until the user saves or discards.
- Leaving the page with changes asks first.

### Review and save

Every save goes through a review list (ADR-016).

"Review and save" opens a list of each change: the setting, the old value and the new value. One
setting that applies only after a restart says so here. Today these are the address of the
metrics endpoint and the UDP worker count. "Save changes" sends one `PATCH` with an
`Idempotency-Key`. The toast says "Changes saved as revision 42", and links to it in History.

### When the server refuses

- A refused value: the problem document names the setting, so the error appears under that field,
  and the form keeps every value the user typed.
- Another change came first (409): the console reads the file again and compares it with the copy
  it first read. If the other change touched other settings, the form loads the new revision and
  keeps the edits of the user. If it touched the same setting, that field shows both values, and
  the user picks one before saving again.
- No answer after 20 seconds: the console sends the same request again with the same key, and the
  server gives the first outcome. It never saves twice.
