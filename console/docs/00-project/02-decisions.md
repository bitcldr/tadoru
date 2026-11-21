# Decision Log

Append-only. Newest at the bottom. Each entry gives the context, the decision and the consequences.
To change a decision, append a new entry that supersedes it, and name the old entry in its title.
The entries below were made on 2026-10-17 with the maintainer, before the first line of a page.

## ADR-001: Next.js 16 as a static export, with shadcn/ui on Base UI (the framework and the limit on route segments superseded by ADR-045, the test runner for components and hooks by ADR-088)

- **Context:** The console is a set of files that Tadoru embeds and serves. RustFS builds its
  console the same way, with Next.js and shadcn/ui, and that console works.
- **Decision:** Next.js 16 with the App Router and `output: "export"`, React 19, TypeScript 6 in
  strict mode, Tailwind CSS 4, and shadcn/ui on Base UI with the `nova` preset. Remix Icon,
  `next-themes`, TanStack Table and Virtual, Recharts, Sonner, i18next and `date-fns`. pnpm, and
  Node 24 or later. Tests use the test runner of Node.
- **Consequences:** No feature that needs a Node server: no route handlers, no server actions, no
  middleware, no dynamic route segment. The AWS SDK of RustFS and its request signing are not
  needed. One date library, not two.

## ADR-002: The console is served at `/`, with no base path

- **Context:** RustFS serves its console under a prefix that an operator sets, and it rewrites the
  bytes of each asset in memory to change the prefix. A relative base path avoids the rewrite, but
  it breaks a deep link under history routing: `./assets/app.js` on `/zones/edit/` loads from
  `/zones/edit/assets/app.js`.
- **Decision:** The console has a listener of its own, so it takes `/` with absolute paths. There
  is no prefix setting. A reverse proxy that wants a sub-path rewrites paths itself.
- **Consequences:** The server serves the files as they are. A path with a file extension and no
  file answers 404. Every other unknown path answers `index.html`.

## ADR-003: The session is a cookie that the server keeps (the reload consequence superseded by ADR-030)

- **Context:** RustFS keeps an access key, a secret and a session token in `localStorage`, and
  signs each request in the browser. A script that runs in the page can read them. Tadoru already
  has sessions: an `HttpOnly` cookie, a forgery token and a failed-attempt limit.
- **Decision:** The console logs in with `POST /api/session` and uses the cookie `tadoru_session`.
  The forgery token stays in memory and goes in `x-csrf-token` on each change. Nothing secret goes
  to web storage.
- **Consequences:** A reload loses the forgery token until the server adds `GET /api/session`. Until
  then, a reload opens the login page. The console sends `Accept: application/json` on every read,
  because `text/plain` in `Accept` makes some routes answer TOML.

## ADR-004: Two listeners, and the console build is pinned (the pinned release superseded by ADR-071)

- **Context:** RustFS serves its API on one port and its console on a second port. The second port
  serves the API routes too, so the browser calls the API on its own origin. A switch turns the
  console off. Its release takes the "latest" console, so one commit of the server can ship two
  different consoles.
- **Decision:** The server gets `api_listen` for the API and `console_listen` for the console with
  the API routes. An empty `console_listen` serves nothing. This repository publishes each release
  as a zip file with its SHA-256. The server repository records the version and the digest, and a
  commit there changes them.
- **Consequences:** The decision on the server side is an ADR in the server repository, and it wins
  where the two disagree. The console checks the contract number of the API (`info.version`) at
  start, and shows a mismatch rather than failing on a route.

## ADR-005: A cluster is one console, and the server forwards per-node requests

- **Context:** The reference server lets a user log in to one node and manage the cluster from there. A
  node selector makes that node forward a request to another node, and the dashboard can add up
  every node. Tadoru keeps sessions on the node that issued them.
- **Decision:** The same model. A per-node page has a node selector. The request names the node, and
  the logged-in node forwards it as the logged-in account. The overview has a cluster choice.
- **Consequences:** The browser holds one session and talks to one origin. The forwarding routes,
  and the identity of each node, are work for the server.

## ADR-006: The first screen answers "is it healthy", and pages group by task (groups superseded by ADR-012)

- **Context:** A homelab operator opens the console most often to see that DNS works.
- **Decision:** The overview opens with the health of the server, then the query rate and the
  blocked share. The navigation has four groups: Monitor, Filter, Serve and Server.
- **Consequences:** The page map in `05-page-map.md` follows these groups.

## ADR-007: A page without its write route is read-only

- **Context:** The server cannot yet write blocklist rules, devices, groups or zones.
- **Decision:** A page shows what the API can read, and adds edit controls in the release that adds
  the route. No disabled button stands in for a missing route. A page that the API cannot read at
  all is not in the navigation.
- **Consequences:** Each missing route is a request to the server, in
  `99-reference/server-requests.md`.

## ADR-008: Configuration is edited in forms only (an exception for three routes in ADR-069)

- **Context:** The server accepts a `PATCH` with the changed fields as JSON, and a `PUT` with the
  whole TOML text.
- **Decision:** Forms only, with `PATCH`. No TOML editor.
- **Consequences:** A setting that `PATCH` refuses cannot be edited. Today that is every array of
  tables, such as `[[forward]]`, and a reset to the default. Both are server requests. A form needs
  defaults, limits and choices from the OpenAPI document, which is a server request too.

## ADR-009: Data polls while the tab is visible

- **Context:** The server has no stream. Its statistics count whole hours, and the query log is
  read page by page.
- **Decision:** The overview and the query log read again every 15 seconds while the tab is visible,
  and stop while it is hidden. The user can pause polling. The page shows the time of the last
  read.
- **Consequences:** A number of the last minutes waits for a server decision on live numbers.

## ADR-010: A sidebar shell, and status cards on the overview

- **Context:** Three layouts were drawn: an icon rail with a health strip, a sidebar with status
  cards, and tabs in the top bar.
- **Decision:** A sidebar with the group headings and the page names always visible, and a top bar
  with the node selector and the user. The overview opens with a row of status cards: DNS, blocking,
  upstreams, the certificate and the revision.
- **Consequences:** On a narrow screen, the sidebar collapses into a menu. The design system in
  `03-design-system.md` sets the cards apart by their content, not by one shadow on each.

## ADR-011: Two documentation trees, in plain English

- **Context:** The server repository splits its design from its manual, and writes both in plain
  English with the `simple-english` skill.
- **Decision:** `docs/` is the design, for whoever changes the code. `manual/` is for whoever uses
  the console. The two trees do not link to each other. Every page, comment, commit message and
  reply to the maintainer follows `04-doc-style.md`.
- **Consequences:** A manual page says what to click and what happens. Design history stays in
  `docs/`.

## ADR-012: Settings is one section, and the blocking switch is in the top bar (supersedes part of ADR-006, sidebar groups and the count of Settings pages superseded by ADR-028)

- **Context:** ADR-006 put the pages in four groups: Monitor, Filter, Serve and Server. The draft map
  then had a Resolution page for `server.toml`, and three Server pages: Settings, Revisions and
  Accounts. The maintainer asked why Resolution exists, and whether the other three belong to
  Settings. A common blocker has one Settings section for DNS, DHCP, privacy, its password and its backup.
  It also keeps the switch that turns blocking off within one click of every page.
- **Decision:**
  1. The sidebar has three groups: Monitor, Filter and Settings. Serve returns with zones and DHCP.
  2. Settings has four pages. DNS edits `server.toml`, which every node shares. This node edits the
     `node.toml` of one node. Accounts is for administrators. History lists the revisions and
     rolls back.
  3. The switch that turns blocking off and on is in the top bar, on every page.
  4. The console has no switch between basic and expert settings. Its users are experts, and the
     design must make every setting clear without hiding any.
- **Consequences:**
  - The two settings pages say which file they change and whether every node shares it. That
    difference matters in a cluster, and the page names carry it.
  - A save links to its revision in History, so the undo is one click away.
  - The first screen still answers "is it healthy". That part of ADR-006 stands.

## ADR-013: The overview shows a panel that waits for the server, and says so (supersedes part of ADR-007, superseded by ADR-089)

- **Context:** The maintainer chose the panels of the overview: cards, a chart of queries, a chart
  of device activity, three top lists and three donuts. The API of today fills the cards, the
  chart of queries, the top names and the top devices. Top blocked names, device activity, record
  types, transports, and part of "How answered" need server changes. ADR-007 hides what the server
  cannot do, and that leaves holes in the one page that shows the shape of the console.
- **Decision:**
  1. On the overview, a panel that the server cannot fill keeps its place. It shows its title and
     one line: "Arrives with a later Tadoru release."
  2. The console decides from the OpenAPI document of the server, not from its own version. A
     panel fills itself in the release of the server that adds its route or its field.
  3. A panel that the server fills only in part shows the parts it has, and names the parts that
     wait.
  4. The rest of ADR-007 stands. Other pages still hide what the server cannot do, and no edit
     control stands in for a missing route.
- **Consequences:** The console needs one helper that answers "does the server have this route or
  field" from the OpenAPI document. A test holds each waiting panel to that answer.

## ADR-014: A health line replaces the status cards of the overview (supersedes part of ADR-010, the line superseded by ADR-056)

- **Context:** ADR-010 opened the overview with five status cards. The maintainer then chose cards
  of numbers: queries, blocked, and more. A card for each healthy part is noise on a normal day.
- **Decision:** One line above the cards says "All systems normal", or names each problem with a
  link to the page that fixes it. It reads `/api/health`.
- **Consequences:** The first glance still answers "is it healthy" (ADR-006). The cards hold
  numbers: queries, blocked with its share, answered from cache, rules on lists, and the time of
  the slowest answers.

## ADR-015: The query log shows its waiting filters (extends ADR-013, point 1 no longer holds since the server gave the filters and builds the console, ADR-071, superseded by ADR-089)

- **Context:** The server filters the query log by time and by device only (D4). The maintainer
  approved a filter bar with name, type and result too. A filter in the browser covers only the
  1,000 rows on the page. Its answer looks complete, but it is not.
- **Decision:**
  1. The name, type and result filters keep their place in the bar. Each one says "Arrives with a
     later Tadoru release", as a panel of the overview does (ADR-013).
  2. The console never filters the loaded rows in the browser.
  3. Each filter turns on in the release of the server that adds it to the OpenAPI document.
- **Consequences:** ADR-013 now covers the overview and the filters of the query log. Every other
  page still hides what the server cannot do (ADR-007).

## ADR-016: Every save of the settings goes through a review list (a consequence superseded by ADR-031, extended by ADR-069)

- **Context:** One wrong DNS setting can stop name lookups for the whole network. Two settings
  apply only after a restart: the address of the metrics endpoint and the UDP worker count. A
  `PATCH` with a stale `If-Match` answers 409 with the current revision.
- **Decision:**
  1. "Review and save" opens a list of each change, with the old value and the new value. It names
     each setting that applies only after a restart. "Save changes" sends one `PATCH`.
  2. On a 409, the console reads the file again and keeps the edits of the user on top of the new
     revision. Where both changed one setting, the field shows both values, and the user picks one.
  3. A save with no answer is sent again with the same `Idempotency-Key`.
- **Consequences:** A save takes one more click. The console keeps the copy of the file that it
  first read, to compare it with the new revision. The list of restart settings is in the console
  until the schema carries it, which is a server request.

## ADR-017: Style hashes in the content security policy, and no inline styles of our own (point 4 superseded by ADR-045)

- **Context:** The server sends this policy:
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`. Task 9 of phase 01 built
  the console and read the files in `out/`. It found four styles that the policy blocks:
  1. When its code loads, Sonner adds a `<style>` element with the styles of its toasts.
  2. `next-themes` adds a `<style>` element on each change of theme, because the provider sets
     `disableTransitionOnChange`.
  3. The default "not found" page of Next.js has a `<style>` element and four `style` attributes.
  4. When the console fails, the default error page of Next.js adds a `<style>` element.
- **Decision:**
  1. The console keeps Sonner and the strict policy.
  2. The build writes the SHA-256 of the fixed CSS text of Sonner to `out/csp-hashes.json`, under
     `"style-src"`, beside the script hashes. A hash source of the policy matches the text of a
     `<style>` element. This is also true for an element that a script adds. So the policy needs
     no `'unsafe-hashes'` and no `'unsafe-inline'`.
  3. The theme provider does not set `disableTransitionOnChange`.
  4. The console has its own `app/not-found.tsx`, `app/error.tsx` and `app/global-error.tsx`. They
     use Tailwind classes and i18next strings, with no `style` attribute and no `<style>` element.
  5. RustFS (`rustfs/console` at `d627565`) also uses Sonner 2 and `next-themes`. Its server sends
     no content security policy, so it does not meet this problem.
- **Consequences:**
  - The server adds the `style-src` hashes of `csp-hashes.json` to the policy, as it adds the
    `script-src` hashes.
  - An upgrade of Sonner can change its CSS text, and so its hash. If the hash no longer matches
    the installed Sonner, a test fails.
  - The console never writes a `style` attribute or a `<style>` element itself. A style that
    script sets through the DOM stays legal, because the policy does not block it.

## ADR-018: The colors of the parts of the chart of queries (the colors of the donuts of categories superseded by ADR-058, the parts of the donut "How answered" by ADR-059)

- **Context:** The chart "Queries per hour, by answer" stacks four parts: Cached, Answered,
  Blocked and Failed. Crimson already means "blocked or failed" (03-design-system.md). Most
  queries are cached or answered, so those parts are the normal mass of each bar. The palette
  check of the `dataviz` skill is `validate_palette.js`. It found a problem in the dark theme: a
  reader who cannot see red (protan) cannot tell a dark gray from a dark red.
- **Decision:**
  1. Four tokens in `app/globals.css`: `--series-cached`, `--series-answered`, `--series-blocked`
     and `--series-failed`. Tailwind gives each one as a color, such as `bg-series-blocked`.
  2. Cached is `muted-foreground`. Answered is a step of gray toward the page: `#b0b0b0` in the
     light theme, and `#5e5e5e` in the dark theme.
  3. Failed is the full `crimson`. Blocked is a pale step of crimson: `#d9707f` in the light
     theme, and `#fbc6cc` in the dark theme. In the dark theme, the pale step is lighter than
     crimson, so it stays apart from the dark gray of Answered.
  4. The legend and the tip of a bar give the word of each part, so a color is never alone.
  5. In the range of 24 hours, a thin line of the page color parts the pieces of a bar.
- **Consequences:** The check passes the color-blind and the normal-vision separation of each
  pair of parts in both themes. It still names the two grays (no hue, by design), and a contrast
  below 3:1 for the paler parts. The legend, the words of the tip and the counts of the cards are
  the relief for that. The colors `chart-1` to `chart-5` stay for the donuts that wait for the
  server.

## ADR-019: The paging rule of the query log, with one millisecond of overlap (superseded by ADR-053)

- **Context:** `GET /api/queries` has no cursor (request D5). It takes `from` and `to` in
  milliseconds, with both ends inside the range. It sends the rows in the order
  `at DESC, rowid DESC`, at most 1,000 in one answer. Many rows can have the same millisecond. If
  the console moves `to` to one millisecond before its oldest row, it loses the rows of that
  millisecond that did not fit in the page. If it keeps `to` at that millisecond, the answer
  starts with rows that the console already holds.
- **Decision:**
  1. The first page and the poll for new rows send no `to`. The server then reads up to its own
     clock, so a browser clock that is behind the server does not hide the newest rows.
  2. A read of older rows sets `to` to the `at` of the oldest row that the console holds. That
     millisecond stays inside the range. The read also counts the rows of that millisecond that
     the console holds, as `skip`.
  3. The server sends the rows of one millisecond in a fixed order. So the first `skip` rows of
     that millisecond in the answer are the known rows, and the console drops them.
  4. If the console holds 1,000 rows or more of the oldest millisecond, a read with the same `to`
     cannot give a new row. The next read then moves `to` one millisecond back.
  5. The poll for new rows sets `from` to the `at` of the newest row. A new row of that
     millisecond has a larger `rowid`, so the known rows of that millisecond come last in the
     answer, and the console drops the last `skip` rows of it.
  6. The rules are pure functions in `lib/queries/paging.ts`: `olderPage`, `takeOlder`,
     `newerRead`, `takeNewer` and `mergeNewRows`.
- **Consequences:**
  - The console loses no row inside one millisecond, unless that millisecond holds more than
    1,000 rows.
  - A slow answer that the server writes after a newer row can have an older `at`. The poll does
    not see it until the next first page. A cursor of the server (D5) ends both limits, and then
    this ADR is superseded.

## ADR-020: The blocking switch polls on every page (extends ADR-009)

- **Context:** The blocking switch is in the top bar of every page (ADR-012). Its state can change
  without the user: a timed off ends, another user changes it, or a restart of the server turns
  blocking on. ADR-009 names only the overview and the query log as pages that poll.
- **Decision:**
  1. `BlockingProvider` in `contexts/blocking.tsx` sits in the dashboard layout, around the top bar
     and the page. It reads `GET /api/blocking/state` every 15 seconds while the tab is visible,
     on every page. So every page shares one copy of the state.
  2. A change takes the answer of the `PUT` as the new state, with no second read. A read that
     started before the change drops its answer, because that answer is older.
  3. If the provider has a state, the health line of the overview uses it. Else the health line
     uses `blocking_disabled` of `/api/health`. So a change of the switch shows in the health line
     at once.
  4. The switch poll has no pause and no `PollBar`, unlike the polls of ADR-009. The top bar has no
     room for a `PollBar`. A paused switch also shows a stale state of a control that changes what
     the server blocks.
  5. Deviation from ADR-014: "Blocking is off" in the health line has no link. The switch that
     fixes it is in the top bar of the same page.
- **Consequences:**
  - Each open tab sends one small read every 15 seconds, also on a page with no other poll.
  - The state of the switch is never more than about 15 seconds old while the tab is visible.
  - The overview reads the state twice in each cycle: once in `/api/health`, and once in the
    switch poll. The console does not compare the times of the two reads.

## ADR-021: "Refresh all" is a sequence of refreshes in the console (superseded by ADR-044)

- **Context:** An `operator` or an `admin` can refresh one blocklist with
  `POST /api/blocking/sources/{id}/refresh`, and accept a refused copy with
  `POST /api/blocking/sources/{id}/accept`. The server has no route that refreshes every source in
  one request. It runs one pass at a time, so a second refresh during a pass gets a 409 of type
  `/problems/pass-running`. A pass that takes longer than 20 seconds gives a 202, and goes on.
- **Decision:**
  1. "Refresh all" sends one refresh after the other, in the order of the page. It never sends two
     at once. The rule is `refreshAll` in `lib/blocklists/refresh-all.ts`. The page gives it the
     refresh function, an abort signal and a progress callback.
  2. The run stops at the first failure, and names the source and the problem. A 409 from a pass
     that the timer of the server started stops it too. The console does not try the source again.
  3. A 202 stops the run, because the next refresh gets a 409 while that pass goes on.
  4. An aborted signal stops the run before the next source. Leaving the page aborts it, and then
     no toast shows. A signal that stops during the last refresh also gives an aborted run.
  5. At the end, one toast gives the count: "3 lists refreshed", or "2 of 3 lists refreshed.
     far-away stopped the run." Then the page reads the list again.
  6. "Accept this copy" asks first with `Ask`, because the accept skips four gates of the server
     for that one copy.
- **Consequences:**
  - A run of many lists takes as long as all their passes, one after the other.
  - A pass of the timer of the server can stop a run. The user then presses "Refresh all" again.
  - A route of the server that refreshes every source (in `docs/99-reference/server-requests.md`)
    ends this sequence, and then a new ADR supersedes this one.

## ADR-022: The fields of a settings form come from a table in the console (points 1 and 6 superseded in part by ADR-031)

- **Context:** The DNS page and the This node page are forms for `server.toml` and `node.toml`.
  The schemas `ServerPatch` and `Node` give the name and the type of each setting. They give no
  default, no maximum and no closed choices (C4). Their only minimum is the 0 of an unsigned type.
  The schema does not say which settings wait for a restart (C7). `server.toml` holds the three
  privacy settings, and the page map puts privacy under This node.
- **Decision:**
  1. `lib/settings/fields.ts` holds one entry for each setting of the two files: its key, its
     file, its section, its kind, its unit, its choices and two flags, `restart` and `readOnly`.
     The forms draw their fields from this table. The label and the help of a field are keys of
     `common.json`, not text in the table.
  2. A test holds the table to `tests/fixtures/openapi.json`. Each property of `ServerPatch` and
     `Node` has an entry, each entry names a property, and the kind of each entry matches the type
     of its property.
  3. The sections are topics, not the tables of the file. `[zones]` is a section of its own, and
     its settings go by their dotted names, such as `zones.retry`.
  4. The three privacy settings are on the DNS page, because `server.toml` holds them. The page map
     is not changed, and the maintainer decides where privacy belongs.
  5. A setting of the answer that the table does not know shows read-only in a last section,
     "Other settings", with its name and its value. A newer server can add a setting.
  6. The table keeps the default of each setting, and a limit only where the description of the
     server states it. The values are copied by hand from that description, so a test finds each
     of them as text in the description of its property. The server still checks every range.
- **Consequences:**
  - A new setting of the server shows in "Other settings" until the table has its entry. A new
    fixture with that setting makes the test fail, so the table follows it.
  - A default or a limit that the server changes in its code and not in its description is not
    found by the test. The server checks the range, so the form only shows an old line of help.
  - A schema with defaults, limits and choices (C4) ends most of this table, and then a new ADR
    supersedes this one.

## ADR-023: The save of a settings form, its resends and its key (extends ADR-016)

- **Context:** ADR-016 says that a save with no answer is sent again with the same
  `Idempotency-Key`. It does not give the time of a resend, the count of resends, or the life of
  the key. The server hashes the key with the body, and leaves the revision out. So the same key
  with the same body is the same command. After 20 seconds, the server answers 503
  `still-writing`, and the work goes on. A resend of a known key gets a replay of the first
  outcome. The replay is one of three answers:
  - a 200 with an empty `still_stored`
  - a 409 `already-refused` with the first refusal in `detail`
  - a 409 `unfinished` while the outcome is not settled

  A 503 `stopping` or `too-many-changes` means that the server took no change.

- **Decision:** This decision extends ADR-016.
  1. The body holds only the changed settings, a `[zones]` setting by its dotted name. The form
     never sends back the whole answer.
  2. `saveSettings` in `lib/settings/save.ts` sends the body with `If-Match` and the key. Each try
     has a deadline of 25 seconds: the 20 seconds of the server and a margin. The signal of a try
     is `AbortSignal.any` of the signal of the page and the deadline.
  3. A 503 `still-writing`, a network problem or the deadline makes the outcome unknown. The
     sequence waits 2 seconds and sends the same body with the same key. It sends at most two
     resends, and then gives `unknown`.
  4. `request` turns any abort into the network problem. So after each try, the sequence reads the
     signal of the page first. If the page aborted, the outcome is `aborted`, never a resend.
  5. The outcomes are `saved`, `refused`, `conflict`, `unknown`, `failed` and `aborted`. A 200 is
     `saved`, and a 200 replay is `saved` too. A 422 is `refused` with its field. A 409
     `stale-revision` is `conflict`. Any other problem is `failed`, also a 503 `stopping` or
     `too-many-changes`, with no resend.
  6. The three replays: a 409 `already-refused` is `refused` with no field, and the form shows the
     `detail` of the server above the first section. A 409 `unfinished` is `unknown` at once, with
     no more resends, because only the recovery of the server settles it. A 200 replay is
     `saved`.
  7. A replayed success has an empty `still_stored`. So a save that succeeds only on a resend shows
     no `info` toast about the rows that the log still holds.
  8. The key is 16 random bytes in hexadecimal, from `crypto.getRandomValues`. `crypto.randomUUID`
     needs a secure context, and the console can run on plain HTTP.
  9. The key stays on the draft until the outcome is known or the body changes. Before the first
     try, the form keeps `{ key, body }` as `pending`. `keyFor` gives the key of `pending` while
     its body is the same as the new body.
  10. A save after `unknown` sends the same key, so the change never applies twice (ADR-016.3).
      The same is true after `failed` and `aborted`. A new key comes only after `saved`,
      `refused`, `conflict` or an edit that changes the body. "Discard" removes `pending` with the
      edits.
  11. After `saved`, the form reads the file again, and the draft starts empty. So the server stays
      the source of truth. After `conflict`, the form reads the file again and runs the merge of
      ADR-016.2.
- **Consequences:**
  - A save can take up to about 80 seconds before it gives `unknown`: three tries of 25 seconds
    and two waits of 2 seconds.
  - A user who saves again after `unknown` gets the first outcome of the server, not a second
    change.
  - A user who changes the body after `unknown` sends a new command. If the first command applied
    in the meantime, the new one meets a 409 `stale-revision`, and the merge shows it.
  - The rows that a privacy setting leaves in the log show no `info` toast after a replayed
    success. The History page still shows the revision.
  - Note, from the second review of phase 04: `saveSettings` is now `sendGuarded`. It takes one
    change function that holds the body, so a rollback (ADR-026) sends no stand-in body. The rule
    of this ADR stays the same.
  - Note, from the zones pages of phase 06: `sendGuarded` wraps `sendKeyed`, which takes any
    answer and sends `If-Match` only where it gets an `etag`. A freeze and a thaw of a zone send
    no `If-Match`. The rule of this ADR stays the same.

## ADR-024: The settings pages group their sections into tabs

- **Context:** The approved design of the settings forms in `05-page-map.md` is one column with a
  list of section links at the side. The DNS page has 54 settings in ten sections, and the page is
  long. On 2026-10-18, the maintainer asked for tabs that group the related sections.
- **Decision:** This decision supersedes the part "one column, with a list of section links at
  the side" of the settings forms design. The rest of that design stays.
  1. Each settings page shows its sections in tabs. `TABS` in `lib/settings/fields.ts` holds the
     groups of each file: the id of the tab, the key of its label, and its sections in the order
     of the page.
  2. The DNS page has five tabs: Resolving, Cache and DNSSEC, Safety, Privacy and Zones. The This
     node page has four tabs: Listening, Encryption, Logging and clock, and Disk and API. "Other
     settings" is a last tab, only when the answer has a setting that the table does not know.
  3. Inside a tab, each section keeps its heading. The section links go.
  4. The form keeps one draft for all its tabs. The save bar counts the changes of every tab, and
     "Review and save" lists them all.
  5. A tab that holds a change, a field error or a conflict shows a mark: an icon in a color, with
     words for a screen reader. An error comes first, then a conflict, then a change.
  6. A field that the server refused, or the first setting in conflict, opens its tab and takes the
     focus.
  7. The active tab is `?tab=<id>` in the address. An id that no tab has gives the first tab. A
     click on a tab replaces the address, so "Back" leaves the page.
  8. A refusal with no field shows above the tabs. This changes ADR-023.6, which puts it above
     the first section.
  9. "Other settings" is a last tab, as point 2 says. This changes ADR-022.5, which makes it a
     last section.
- **Consequences:**
  - A change on a hidden tab stays visible through the mark of its tab and the count of the save
    bar.
  - A link can open a page on one tab, for example `/settings/dns/?tab=privacy`.
  - On a phone, the list of tabs scrolls sideways inside its own box.
  - The order of the sections of `node.toml` changes: "Behind a proxy" moves before "Encrypted
    DNS", so that each tab holds its sections in the order of the page.

## ADR-025: Each setting has two columns on a wide screen (point 2 and its consequence on the help superseded in part by ADR-065, point 2 holds again by ADR-067 with a short text in place of the help, its last consequence has an exception in ADR-082 and ADR-083)

- **Context:** The settings forms are one column, at most 48rem wide. On a wide screen, the
  inputs are narrow and most of the page is empty. On 2026-10-18, the maintainer asked for two
  columns in each row of a settings form. `03-design-system.md` said that a form is one column.
- **Decision:** This decision supersedes the rule "a form is one column" for the settings forms.
  The tabs of ADR-024 stay.
  1. When the form is 56rem (896 px) wide or more, each setting is a row of two columns. The
     form is a container, and each row reads its width with the container query `@4xl`. So the
     rows follow the width of the content, not the width of the screen.
  2. The left column holds the label, the help, the line of the limits and the error. It is at
     most 26rem wide, about 60 characters of help text, so a line stays under 80 characters.
  3. The right column holds the input and fills the rest of the row. A text field, a select, a
     text area and a read-only table fill the column. A switch keeps its size at the start of the
     column. A number field keeps its width, with its unit after it. The choice of a conflict
     ("Your value" or "Value of revision 43") stays above the input, in the right column.
  4. The viewer view uses the same two columns, with the value as text in the right column.
  5. A thin line of the color `border` separates two rows. The mark of a change or a conflict
     stays at the left edge of the whole row.
  6. Under 56rem, each setting is one column, as before: the label, the input, the help, the
     limits and the error. The order of the parts in the page is the same in both layouts.
     So a screen reader and the Tab key meet them in the same order.
  7. Tailwind classes make the layout. No `style` attribute and no `<style>` element
     (ADR-017).
- **Consequences:**
  - At 1440 px and 1280 px with the sidebar open, the rows have two columns. At 1024 px and on a
    phone, they have one column.
  - The help text of a wide row wraps after about 60 characters, so a row with long help is
    taller than its input.
  - A form other than the settings forms stays one column.

## ADR-026: The running revision and the revisions that a rollback can reach (point 2 superseded by ADR-029, point 1 by ADR-034, point 3 superseded in part and point 4 by ADR-035)

- **Context:** The History page rolls the settings back to an older revision. A rollback needs
  the running revision in `If-Match`. `GET /api/revisions` gives the newest 200 rows with no
  `ETag`, and no route lists the revisions that a rollback can reach (C8). The server keeps the
  10 generations before the one that runs (`KEEP` in `crates/config/src/generation.rs`). An
  older revision, a refused one and the running one answer 422.
- **Decision:**
  1. The running revision is the newest `activated` row of the list. A newer row can be
     `failed`, `staged` or `received`, and then the older `activated` row still runs. With no
     `activated` row, no revision runs, and no row offers a rollback.
  2. A rollback sends the running revision in `If-Match`. So the user rolls back from the list
     that they see. If a newer change came first, the server answers 409, and the page reads the
     list again.
  3. Only an `operator` or an `admin` sees "Roll back to this". It shows only on the 10 newest
     `activated` rows below the running revision. A `failed` row and an interrupted row do not
     count.
  4. The 10 rows are a guess from the list. If the server no longer keeps one of them, it answers
     422, and the page shows the words of the server. The 422 stays the fallback of the rule.
  5. A rollback uses the resend rule and the key rule of the settings forms (ADR-023). If the
     outcome of a rollback is unknown, the page keeps its key for that revision. A second "Roll
     back" of the same revision then sends the same key, so it never applies twice.
- **Consequences:**
  - The rules are in `lib/revisions/view.ts`: `runningRevision`, `canRollBack` and
    `afterRollBack`. A rollback uses `keyFor` and `pendingAfter` of `lib/settings/key.ts`, with
    the revision as the body of its pending save. So the form and the rollback share one key
    rule.
  - A server that keeps a different count of generations makes the guess wrong. The 422 then
    tells the user, and a later route that lists the generations replaces the guess.

## ADR-027: The state of a settings form after a save (extends ADR-023, point 3 superseded in part by ADR-029)

- **Context:** A review of phase 04 found three gaps in the save of ADR-023. A check across both
  files can refuse a save of `node.toml` with a setting of `server.toml`, such as `forwarders[0]`.
  The form looked for that name in the fields of both files, so the This node page showed the
  refusal nowhere. After `saved`, the draft took the base and the `ETag` of the old read until the
  next read. So the form showed the old values, and a failed read left the old revision for the
  next `If-Match`. The state change after each outcome was in the hook, with no test.
- **Decision:**
  1. `fieldOfProblem(file, problem)` finds only a field of the file of the form. A problem whose
     `file` names the other file gives no field. A refusal with no field shows above the tabs.
  2. A `refused` outcome says whether it is a replay. A replay (`already-refused`) never has a
     field, as ADR-023.6 says.
  3. After `saved`, the draft takes the saved values as its base and the new revision as its
     `ETag`. An edit made during the save stays. Then the form reads the file again. This changes
     ADR-023.11, where the draft starts from the old read.
  4. `saveRequest` and `afterSave` in `lib/settings/outcome.ts` hold the state before and after
     a save as pure functions, and the hook calls them. `afterRollBack` in
     `lib/revisions/view.ts` holds the same for a rollback. Both give their toasts as notices,
     which `notify` of `lib/feedback/toast.ts` shows.
  5. When the page closed before the first try, `saveSettings` gives `aborted` with no try.
- **Consequences:**
  - A test holds the key rule, the refusal, the line of no answer and the read again of each
    outcome. So the hook and its tests cannot drift apart.
  - If the server changes a value as it saves it, the form shows the sent value until the read
    again answers.
  - Note, from the second review of phase 04: point 5 names `saveSettings`, which is now
    `sendGuarded` (ADR-023). The merge toast after a read is a notice too, from `afterRead`.

## ADR-028: Parity is phase 07, accounts get a later phase, and Tools joins the sidebar (supersedes parts of ADR-012)

- **Context:** The maintainer asked that each function of the console of the reference server work in Tadoru
  and in the console. Server ADR-101 puts most of them in server phase 11. It moves zone
  replication to 12, signing to 13, clustering to 14, DHCP to 15 and accounts to 16. Console
  phases 05 and 06 wait for server phases 14, 09, 12, 13 and 15. Server phase 11 comes before
  most of them. ADR-012 gives the sidebar three groups, and Serve returns with zones.
- **Decision:**
  1. Phase 07, `07-parity/`, offers the functions of server phase 11. A console phase that waits
     for the server does not stop the next one. So phase 07 can start before 05 and 06 end.
  2. Zone functions of server phases 11 to 13 join phase 06. Cluster functions join phase 05.
  3. The account functions of server phase 16 get a later console phase, Access. They are groups,
     permissions, the sessions of every account and a token for another account. 2FA (two-factor
     login), OIDC (OpenID Connect), LDAP (a directory login) and the audit log join them. OIDC and LDAP get a Settings page, Sign-in (`/settings/sign-in/`).
     Cluster gets one too, in phase 05. So Settings grows past the four pages of ADR-012.2.
  4. The sidebar gets a Tools group, with DNS client and Search lists. Monitor gets Server log.
  5. Parity adds no tab to the settings pages. Each new setting joins the tab of its topic
     (ADR-024).
- **Why not account functions in phase 07:** server phase 16 lands after 12 to 15. Phase 07 then
  stays open for that whole time, for functions that share no task with it.
- **Why not reopen phase 04:** a phase that is done stays done, and its exit criteria do not grow.
- **Consequences:** The directory order is no longer the strict work order. `docs/README.md`
  says which phase waits for which server phase.

## ADR-029: The console reads entity tags as opaque (contract 2, supersedes ADR-026.2 and part of ADR-027.3, point 1 superseded by ADR-055)

- **Context:** Server ADR-099 makes the `ETag` of a read of a settings file `"<revision>.<record>"`.
  The record is 32 lowercase hexadecimal digits that name the record of the revision. A restore can
  bring a revision number back for other files, and the record tells the two apart. Only a read of a
  settings file or of a zone carries the tag of a revision: `/api/server` and `/api/node`, as JSON
  and as text, `/api/clients` and `/api/zones/{id}`. The pages of the records of a zone and its
  export carry the version of its records as their `ETag`. Only the cursor of the pages sends it
  back. Health, the list of the zones and the blocklist sources carry no tag. `If-Match` takes such
  tags, also as a list. A bare revision such as `"42"` matches nothing, and the server answers 409
  `stale-revision`. A row of `GET /api/revisions` carries its tag in `tag`. A change that made no
  generation has none. `Applied`, the answer of a change, has no tag. The contract of the API goes
  from 1 to 2. Before, the console built a tag from a revision number with `etagOf`. It did that
  after a save, and for the `If-Match` of a rollback.
- **Decision:**
  1. The console supports contract 2 alone. `SUPPORTED_CONTRACT` is `"2"`.
  2. A tag is opaque. The console sends a tag back in `If-Match` as the server gave it, and no code
     builds a tag from a revision number. `etagOf` goes.
  3. `revisionOf(etag)` reads the revision of a tag of the form `"<revision>.<record>"`. Any other
     tag gives `null`. The console uses that number only to show it and to compare it, never to
     send it.
  4. A draft of a settings form keeps the revision of its base apart from its tag. After `saved`,
     the draft takes the revision of `Applied` and has no tag. A draft with no tag cannot save, so
     a save before the read again is not possible. The read again after `saved` (ADR-023.11,
     ADR-027.3) gives the tag. This supersedes the part of ADR-027.3 that gives the draft the new
     revision as its `ETag`.
  5. A rollback sends the `tag` of the running row in `If-Match`. With no `tag` on the running row,
     no row offers "Roll back to this". This supersedes ADR-026.2, which sent the running revision.
  6. The list of the zones has no tag. An add of a zone sends a key and no `If-Match`. A removal
     always sends the tag of a read of the zone. So a stale list never removes a zone that changed
     or came again under the same id. A removal from the list reads the zone first. A turn off and a
     turn on send the tag of the read of the zone.
  7. The toast of the merge compares the tags of two reads, not their revision numbers. A restore
     can bring a number back with a new record. The draft after a save has no tag, so it compares
     the revision of the save. An empty `ETag` is no tag.
- **Why no rollback without a tag:** the rollback needs a tag, and a guess from a revision number
  is the defect that ADR-099 removes. A server of contract 2 tags every `activated` row. So a
  running row with no tag means a fault of the server, and the page then offers what it offers
  with no running row: nothing.
- **Consequences:**
  - A console of contract 2 shows the contract line against a server of contract 1, and the other
    way around.
  - After a save, "Save changes" waits for the read again. The read takes one request, and the
    dialog says why the save waits. A failed read leaves the form without a tag until "Read
    again". `docs/99-reference/server-requests.md` asks for the tag in `Applied`, which removes
    that wait.
  - A tag read from one node does not match on another (server ADR-099). Today the console reads
    and changes through one server, so each tag goes back to the node that gave it. Phase 05
    decides what a forwarded change sends.

## ADR-030: The console reads the session back after a reload (supersedes a consequence of ADR-003)

- **Context:** The server answers `GET /api/session` now (E3). The route reads the session of the
  cookie and answers the identity, the forgery token and `expires_at`, the end of the session. A
  read does not move that end. A session ends eight hours after its login. The login answer also
  carries `expires_at`. Before, a reload lost the forgery token, and the console opened the login
  page after each reload (ADR-003).
- **Decision:**
  1. When the page loads, the console sends `GET /api/session` once. The store starts in the state
     `reading`. The dashboard shows its loading state and opens no page until the answer comes.
     The read waits 10 seconds at most.
  2. An answer with an identity fills the store as a login does. The forgery token stays in memory
     only, as ADR-003 says.
  3. A network failure, a read past its deadline and a server error (5xx) give the state
     `unreachable`. The session can still be open, so the dashboard shows the problem and "Try
     again", and does not open the login page.
  4. Any other refusal, a 401 included, leaves the store empty with the reason `start`. The 401 handler
     is not called. A server of contract 2 that is older than the route also refuses. So the console needs no probe of the OpenAPI document.
  5. A login or a setup that starts while the read runs wins. The answer of the read then changes
     nothing.
  6. The user menu says when the server ends the session, from `expires_at`. The console does not
     end the session itself at that time. The browser clock can differ from the clock of the
     server, and the next answer of the server is the authority.
- **Consequences:**
  - A reload, a link and a new tab keep the session. Each tab has its own copy of the forgery
    token, which it read from the server.
  - A login in one tab still replaces the cookie of the other tabs. The other tab finds out at its
    next change, as `03-session.md` says.
  - A user who does not save a form for eight hours still loses the changes. The line in the user
    menu tells the user when that happens.

## ADR-031: The rules of each setting come from the schema of the server (supersedes parts of ADR-022 and ADR-016)

- **Context:** The schema of the server now gives the rules of each setting of `server.toml` and
  `node.toml` (C4). A property of the body schemas `ServerPatch` and `NodePatch` holds `minimum`,
  `maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`, `pattern` and `enum`. It holds
  `x-restart: true` on a setting some changes of which wait for the next start (C7). A property
  of the read schemas `Server` and `Node` holds `default`. Before, the console copied the
  defaults, the limits, the closed words and the restart flag by hand (ADR-022, point 6).
- **Decision:**
  1. `lib/settings/rules.ts` reads the rules from the OpenAPI document that the console already
     reads at start (ADR-013). `rulesOf(spec, file)` gives the rules of each setting by its name
     in the body. A setting of `[zones]` takes its default from the schema that the `zones`
     property of `Server` refers to.
  2. The field table keeps the key, the file, the section, the kind, the unit and `readOnly`. It
     no longer holds `least`, `most`, `fallback`, `choices` or `restart`. `withRules` puts the
     rules on a field when the form draws it.
  3. The line under the help gives the limits of a number, the count of entries of a list, and
     the count of characters of a text field. A lower limit of 0 entries or characters says
     nothing, so it goes. A default shows for a number or a text. A list default stays in the
     help, because it can be long.
  4. A field marked `x-restart` says "Applies after a restart" in the review list, as ADR-016
     says.
  5. A server with no rules in its schema gives empty rules. The form then shows no line of
     limits. A choice with no closed words becomes a text field, so the user can still type a
     value. The server checks every value. If the OpenAPI document did not load, a line above the
     form says that the limits, the defaults and the restart marks are missing.
- **Consequences:**
  - A default or a limit that the server changes reaches the form with no change of the console.
  - The test of the table no longer reads the defaults and the limits from the descriptions of
    the server. It still finds the unit of each number there. It holds the kinds to the schema,
    and each choice field to an `enum`.
  - Before the OpenAPI document loads, a field has no line of limits.

## ADR-032: "Use the default" sends a null, and shows where the value differs from the default

- **Context:** The server takes a `null` in a `PATCH` as a setting back to its default (C6). It
  takes the key out of the file and puts the documented line back. A read fills a key that the
  file leaves out with its default, so the console cannot tell whether the file holds a value.
- **Decision:**
  1. A setting shows "Use the default" when the schema gave its rules and its value differs from
     the default of the schema. A setting with no default shows it when it holds a value that is
     not empty. A read-only field and a table never show it.
  2. A click puts a `null` input in the draft, and the body of the save sends `null`. The input
     shows the default until the save, and "Keep the value" undoes the click.
  3. The review list and a field in conflict show the `null` as "The default".
- **Consequences:**
  - A file that holds a value equal to the default shows no button. The value runs the same, but
    the file keeps the line, so a new default of a later release does not reach it.
  - Before the OpenAPI document loads, or when it fails, no setting shows the button.

## ADR-033: A list of tables is one value of the form, edited one entry at a time

- **Context:** `server.toml` holds two lists of tables, `[[forward]]` and
  `[[negative_trust_anchor]]`. The server now takes such a list in a `PATCH` (C3). It writes the
  blocks of the file again from the list, and a read sent back as it came is no change. Before,
  the DNS page showed both lists read-only.
- **Decision:**
  1. The list is one value of the draft, kept as JSON text. A save sends the whole list of a
     table that changed. The form still sends no other setting that did not change (ADR-008).
  2. Each entry is a row of the field. A dialog edits one entry, and "Done" puts it in the list
     of the form. "Remove" takes it out. Nothing goes to the server before "Review and save".
  3. The members of each entry are in `lib/settings/tables.ts`. A test holds them to the schemas
     of the server.
  4. An entry keeps the members that the console does not know, and leaves out a member at the
     value of the server unless the entry held it.
- **Consequences:**
  - A conflict after a 409 is on the whole list, not on one entry. The user picks one list.
  - A new member of an entry in a later server stays as it was, and has no input until the
    console adds it.

## ADR-034: The server marks the running revision, and the History page reads the list in pages (supersedes ADR-026.1, point 4 superseded by ADR-035, extended by ADR-037)

- **Context:** ADR-026.1 guessed the running revision: the newest `activated` row of the list.
  `GET /api/revisions` gave only the newest 200 rows, so an older row could not be reached (C8).
  The server now marks the row of the revision that runs with `running`, and gives the list in
  pages: `before` asks for the rows with a smaller revision, and `limit` takes 1 to 1000.
- **Decision:**
  1. The running revision is the row with `running`. With no such row in the rows loaded, no row
     offers a rollback. If no row carries the field at all, as from an older server of contract
     2, the console keeps the guess of ADR-026.1: the newest `activated` row.
  2. The History page reads 200 rows at a time. "Load older revisions" reads the page below the
     smallest revision loaded. Only an empty page, or a page with no new row, ends the list,
     because the server promises no more. A server with no `running` field has no pages, so the
     page offers no older rows there.
  3. "Read again" and a rollback read the first page again, and the older pages go. So the
     running row and the rows that offer a rollback come from the rows loaded since the last read
     of the first page.
  4. Points 3 to 5 of ADR-026 stay. The 10 generations that a rollback can reach are still a
     guess from the rows loaded, with a 422 of the server as the fallback.
- **Consequences:**
  - `runningRevision` in `lib/revisions/view.ts` reads `running`. The rules of the pages are in
    `lib/revisions/paging.ts`. Note: ADR-037 extends these rules to the account history, and
    they now live in `lib/older-pages.ts`, with `lib/revisions/paging.ts` as a thin layer on top.
  - The server added `running` without a new contract number, so the fallback keeps an older
    server of contract 2 working.

## ADR-035: The server marks the revisions that a rollback can reach (supersedes in part ADR-026.3, supersedes ADR-026.4 and ADR-034.4)

- **Context:** ADR-026.3 and ADR-026.4 guessed the revisions that a rollback can reach: the 10
  newest `activated` rows below the running one. ADR-034.4 kept that guess. The server now marks
  each row that a rollback can reach with `restorable`. If it cannot list the generations that it
  keeps, `GET /api/revisions` answers 500 `/problems/storage`, never a page where every row reads
  false.
- **Decision:**
  1. Only an `operator` or an `admin` sees "Roll back to this", and only on a row with
     `restorable: true`, on every page loaded. A row with `restorable: false` offers nothing, and
     no disabled stand-in (ADR-007).
  2. If no row carries the field at all, as from an older server of contract 2, the console keeps
     the guess of ADR-026.3.
  3. A 422 of the server stays the fallback in both cases, because a prune can remove a generation
     between the read and the rollback.
  4. A 500 `/problems/storage` of the list shows the words of the server, as every read error
     does. The page does not fall back to the guess then.
- **Consequences:**
  - `canRollBack` in `lib/revisions/view.ts` reads `restorable`, and `marksRestorable` tells an
    older server apart.
  - The server added `restorable` without a new contract number, so the fallback keeps an older
    server of contract 2 working.

## ADR-036: The review checks the change with the server before the save (extends ADR-016 and ADR-023, extended by ADR-069)

- **Context:** ADR-016 shows each change in a review list before the save. The server checked a
  value only in the save, so a value out of range showed after "Save changes", and the server
  recorded a refused revision (C5). The server now has a dry run: `POST /api/server/check` and
  `POST /api/node/check` take the body of the `PATCH` with its `If-Match` and its
  `Idempotency-Key`. They run every check of the save that binds nothing, and record nothing.
  A check of a key answers as the save of that key: a key of an applied change gives
  `unchanged` with its `command`, and a key of a refused change gives 409 `already-refused`. The
  answer is provisional where `results_owed` is true. A check cannot see the bind of a listener.
  Phase 07 planned a "Test this change" button. On 2026-10-25, the maintainer decided that the
  review runs the check as it opens, with no new button.
- **Decision:**
  1. "Review and save" sends the check as the dialog opens. The dialog shows "Checking the change
     with the server", then the answer above the list.
  2. The check takes the key and the body of `saveRequest`, and keeps the key in a slot of its
     own on the draft, `checked`. It never writes `pending`. A save or a check takes the key of
     `pending` while its body is the same, then the key of `checked` while its body is the same,
     else a new key. So "Save changes" after a check of the same body sends the key of the check,
     and the check answers as that save. A save with no answer keeps its key, also after a check
     of another body, so the rule of ADR-023 stays. Each outcome of a save removes `checked`.
  3. A refused setting shows the words of the server in its row. "Cancel" makes it the refusal
     of the form and removes the check: the words show under the field, the tab gets the error
     mark, the tab opens and the field takes the focus. A 409 `stale-revision` is no refusal. It
     says that another change came first, and that the save reads it and keeps the edits.
  4. No answer of the check locks "Save changes". A save after a refused check gets the answer of
     the save, and the form handles it as ADR-023 says. A port in use passes the check, so the
     save keeps its own refusal handling.
  5. A check has one try with the deadline of one try of a save, and no resend. The refusals of
     the save are a 422, a 409 other than `unfinished`, and a 400, 403, 413 or 415. Only a 503,
     such as `still-checking` or `too-many-changes`, a network problem and the deadline say that
     the check did not finish. Any other problem, such as a 500, a 408, a 429 or a 409
     `unfinished`, shows the words of the server and no line of the console. The save stays
     open in each case.
  6. A 404 or a 405 of a check route means that the server has no dry run. The review then shows
     no line about a check, and the save works as before. The console sends no probe of the
     OpenAPI document for the check routes.
  7. `results_owed` on the answer or on the refusal adds a line that says the answer can change.
  8. On `node.toml`, the rows and the line of the restart follow `waits_for_restart` of an
     accepted check. Before the answer, and on `server.toml`, they follow the marks of the
     schema (ADR-031).
  9. An edit, "Discard", a closed dialog and a save each stop a check that runs, and drop its
     answer, because the answer is for the body that it checked. A read that lands while the
     dialog is open runs the check again on the new revision, but only while the new draft can
     save. Else the run closes. A save that cannot start closes the run, and so does the review
     when the form removes it with the dialog open. So no read sends a check that nobody asked
     for. A token on each check drops a late
     answer. These steps are pure functions of `lib/settings/check.ts`, and the hook only wires
     them.
- **Consequences:**
  - Each review sends one more request. A check takes the lock of the changes of the server as a
    save does, so a slow check can delay a save of another user.
  - A server without the check routes answers 404 or 405. The review then looks as it did before
    this decision, and the save works as before. Note: the console needs the routes only in the
    release that ships them, so `server-requests.md` keeps row C5 until then.
  - Phase 07 gets no "Test this change" button.

## ADR-037: The account history reads in pages (extends ADR-034; the hook `useOlderPages` superseded by ADR-046, and the path of its rules by ADR-048)

- **Context:** `GET /api/accounts/history` gave only the newest 200 changes, so an older change
  could not be reached (E14). The server now gives the history in pages. Each row has `seq`, a
  number that grows with each change and never moves while the server runs. `before` asks for
  the rows with a smaller `seq`, and `limit` takes 1 to 1000. An empty page is the end. After a
  restore, the history of the backup comes back, and a reader starts again at the first page.
- **Decision:**
  1. The Accounts page reads the history 200 rows at a time. "Load older changes" reads the page
     below the smallest `seq` loaded. The rules of ADR-034.2 hold: only an empty page, or a page
     with no new row, ends the list, and a row that is loaded already does not come twice.
  2. A server whose rows carry no `seq` is an older server with no pages. The page shows the
     newest 200 rows and no "Load older changes".
  3. "Read again" and each change on the page read the first page again, and the older pages go.
     An older page that comes after that read goes too. So the rows after a restore never mix
     with the rows before it.
  4. The rows keep the order of the server, the order of the writes. The console does not sort
     them by time, because a clock that stepped back gives a newer change an older time.
- **Consequences:**
  - The History page and the account history share one set of rules, in `lib/older-pages.ts`,
    and one hook, `useOlderPages` in `components/feedback/older-pages.tsx`. It draws the button,
    the problem of a failed page and the line at the end, and moves the focus as ADR-034 asks.
  - The rules of the account history are in `lib/accounts/paging.ts`.
  - The server added `seq` without a new contract number, so the fallback keeps an older server
    working.

## ADR-038: The records of a zone change through a draft and one review, and the key stays only where the server kept nothing (extends ADR-016 and ADR-023, points 1 and 4 extended by ADR-074, point 1 excepted by ADR-075)

- **Context:** `POST /api/zones/{id}/records` of the server changes the records of one zone in
  one request: adds, removals, turns off, turns on, and `set_ttl`, the TTL of a whole set. Each
  line states a record that the user wants. A line that is already true reads `in_effect`, so the
  same request again changes nothing. The change moves the serial once. The route needs an
  `Idempotency-Key`. `If-Match` is optional and takes the ETag of `GET /api/zones/{id}/records`,
  the version of the records. Unlike the settings routes, the route keeps each refusal by the zone
  and each answer of a landed change under the key for 24 hours. Such a 409, 404, 422 or 500 sent
  again with the same key gives the same answer, also with a new `If-Match`. A refusal of the
  request alone keeps nothing: a 400, a 413, a 415 and the 422 rules `named-twice`,
  `two-lifetimes`, `soa`, `aname`, `signer-type` and `replaces-itself`. A 429, a 503 and a
  request with no answer keep nothing too. An add with a TTL must have the TTL of its set, or
  the server refuses it as `lifetime-differs`. On 2026-10-25, the maintainer decided points 1, 3,
  4 and 5.
- **Decision:**
  1. The page of a zone keeps a draft of the changes of its records: what the user adds, edits,
     removes, turns off and turns on. A row has one change at most, and "Undo" removes it. "Review
     and save" lists each change. "Save changes" sends the whole draft as one request. A settings
     form saves the same way (ADR-016).
  2. Each save sends the ETag of the first page of the records in `If-Match`, as it came
     (ADR-029). A draft with no tag cannot save. A 409 `version-moved` reads the records again and
     keeps the draft. Each line states a wanted record, so it still means the same on the new
     records.
  3. The key follows `keyFor` of ADR-023: the key of the pending save while the body is the same.
     After an outcome, the key stays only where the server kept nothing under it: `unknown`,
     `aborted`, and a failure with the status 0, 408, 429 or 503. A 503 `recovery-owed` is the
     exception: an earlier change under the key waits for its recovery, and the server says to
     send the change under a new key. Every other outcome takes a new key next time.
     `recordsPendingAfter` in `lib/zones/records-outcome.ts` holds the rule.
  4. "Edit" changes the data and the TTL of a record that is served, and never its name or its type.
     A record that is off has no "Edit", because a removal of its line and an add of a served line
     turn it on. New data is a removal of the old record and an add of the new one with no TTL. So
     the record keeps the TTL of its set. A set has one TTL, so a new TTL is an entry of the set in
     the draft, apart from the changes of its rows. The body sends one `set_ttl` item for each
     entry, and the dialog says that every record of the name and the type takes it. The TTL field
     starts from the entry, else from the server, and the TTL of the server clears the entry. A
     removal, a turn off and an "Undo" of a row leave the entry alone. The entry has its own "Undo",
     in the list "New TTLs". A second edit of a row starts from the first. A read again that shows a
     row turned off by another change drops the edit of that row, and the review names it. After a
     read of every line, a new TTL of a set that no record serves goes the same way. The read can
     hold a set whole, and each record of it can go or turn off. Then the server refuses its
     `set_ttl` as `absent`, so the save waits, with a line under the entry. A read that can miss
     rows of the set does not hold the save. An add at another TTL than the new TTL of its set gets
     a field error, because the server refuses it as `lifetime-differs`. A change of an edit or a
     TTL keeps its place. An Edit that changes nothing keeps the draft as it is, so the body and the
     waiting key stay. To change a name or a type, the user removes the record and adds a new one.
  5. A zone that is off keeps its records readable and shows no edit control (ADR-007). A line says
     "Turn the zone on to change its records.", with "Turn on" beside it. A frozen zone, a stub and
     a viewer get no edit control and no line. A draft that the zone cannot take now stays, with its
     bar and a line that gives the reason: a zone of another kind, a freeze, a zone that is off, or
     a role that lost the right. Leaving the page asks first.
  6. The line of a save with no answer stays in the bar until the next save or a change of the
     body. "Discard" while that key waits reads the records again, because the save can have
     landed.
- **Why not one request per action:** a removal and an add of an edit then go in two requests,
  with two serials, and the zone serves neither record between them. Each action also needs a
  question of its own.
- **Why not keep the key after every failure, as ADR-023 does:** a save after a stored 409 or 500
  sends the same key, and the server gives the same refusal again, whatever the new tag.
- **Consequences:**
  - The SOA, an ANAME and the types that a signer makes have no menu, because the route refuses
    them.
  - A save after a 500 `not-in-journal`, `unknown`, `append-refused` or `unreplayable` reads the
    records again and sends under a new key. A line that landed reads `in_effect`, so nothing
    applies twice.
  - The route has no dry run, so the review cannot say before the save that a line is refused.
  - `docs/06-serve/01-zones.md` designs the screens, under "Change the records".

## ADR-039: The question of a rollback shows what the rollback changes (extends ADR-026, keeps ADR-029.5)

- **Context:** The question of "Roll back to this" said only that every settings file goes back to
  revision N. The user could not see what that changes (C8). The server now has
  `GET /api/revisions/{revision}/difference`. It gives, a page of files at a time, each file that
  a rollback changes, and each setting with the value that runs and the value that comes back. Its
  `tag` is the entity tag of the running revision. A rollback sent with it answers 409 where
  anything changed after the preview. The preview does not check a frozen zone or a thaw that
  waits, and does not show a zone serial that the rollback moves. A server without the route
  answers 404, and so does a revision that the server no longer keeps.
- **Decision:**
  1. "Roll back to this" opens the question at once, and the question reads the first page of
     the preview, 200 files, as it opens. Each question reads again, and closing it stops the
     read. "Show more files" reads the next page. A next page with another running revision or
     another tag, or a 503 `unavailable`, starts the preview again at the first page.
  2. The rollback still sends the tag of the running row of the list in `If-Match`, as ADR-026.2
     and ADR-029.5 say: the user rolls back from the list that they see. The `tag` of the preview
     must equal that tag. Then a change after the preview gets the 409. Where the two differ, a
     change landed after the list was read. The question then names both running revisions,
     "Roll back" waits, and "Read the list again" closes the question and reads the list. A
     rollback with the tag of the preview would undo changes that the list never showed. "Roll
     back" also waits while the preview reads, and after a failed preview. The words of the
     server and "Try again" say why.
  3. A 404 or a 405 means that the server shows no preview. The question says so, with the
     `detail` of the server where the 404 has one, and the rollback sends the tag of the list,
     as before. A revision that the server no longer keeps then gets the 422 of the rollback, or
     the 409 where a change came first. The console sends no probe of the OpenAPI document, as
     ADR-036.6 does not.
  4. A value shows as the JSON of the server, in the mono face, so a string keeps its quotes. An
     absent value says "Default". A file of records shows its line alone. A line under the list
     says that a zone serial does not show, and that the server can still refuse the rollback.
- **Consequences:**
  - The rules are in `lib/revisions/preview.ts`, and the question is
    `components/revisions/roll-back.tsx`. The question no longer uses `Ask`, because its action
    waits for the preview.
  - Each question sends one more read. The server compares two revisions at a time, so a third
    question can get 503 `busy-comparing`, and "Try again".
  - A server that keeps an older contract still rolls back, with no preview.

## ADR-040: Three screens change `blocking.toml`, each through one scope of one settings form (extends ADR-033, point 3 superseded in part by ADR-041, extended by ADR-069)

- **Context:** The server now reads `blocking.toml` with `GET /api/blocking` and changes it with
  `PATCH /api/blocking` (C1). The file holds four lists of tables, `[[source]]`, `[[block]]`,
  `[[allow]]` and `[[regex]]`, and 17 single settings. A `PATCH` takes a list whole and replaces
  every block of it (server ADR-092). The comment lines above the n-th block stay above the n-th new
  block, and the comment lines inside a block are lost. A read sent back whole writes every default
  into the file, so a change sends only what changed. The `ETag` names a revision of the whole
  configuration, so a save of any file makes an older tag answer 409. The server builds a dry run
  for this file, `POST /api/blocking/check`, as task 8 of its feature 10.05. A refusal of an entry
  names its place, such as `regex[0].pattern`, only in two cases: a key that the block does not
  take, and a value that the parser refuses. A rule of the server names the member alone, such as
  `id` or `url`, or the list alone, such as `block`. Its `detail` then names the entry. A member of
  an entry can have the name of a single setting, such as `refresh_hours` of a source or `mode` of a
  pattern. On 2026-10-25, the maintainer chose three screens.
- **Decision:**
  1. Three screens change the file. The Blocklists page changes `source`. A new Rules page in the
     Filter group, `/rules/`, changes `block`, `allow` and `regex`. A new Blocking page in the
     Settings group, `/settings/blocking/`, changes the single settings.
  2. Each screen is one scope of the settings form of the file `blocking`: the keys that the screen
     shows. A screen keeps its own draft, its own key and its own merge (ADR-016, ADR-023). A save
     sends only the keys of its scope that changed, and a list only where it changed (ADR-033.1).
  3. Each entry of a list in the draft has a key of the console. The draft sets it at the read or at
     the add, and never sends it. The review matches the entries of the read and of the draft by
     that key, and lists each change by entry: an add, a change with its members, a move and a
     removal. A move is a change of order among the entries that stay: the entries outside the
     longest common subsequence of the keys. So a removal moves no other entry. The draft records
     the keys of the entries that "Move up" and "Move down" moved. Where more than one longest
     common subsequence exists, the review takes one that leaves out those entries. So it keeps the
     order of the entries that the user did not move. A move line gives "from", the place in the
     read, and "to", the place in the sent list, both counted from 1. A new read keeps the keys:
     where a list of the new read equals the old base by value, with the keys left out, the new base
     keeps the old keys. The merge and the test of a change compare the lists without their keys.
     The entries of the draft take the keys of the new read only where the user takes "Value of
     revision N" in a conflict of a list. The review names a source by its `id`, a blocked or
     allowed name by its `name`, and a pattern by its pattern. Under a changed list, one line says
     that the comments of the file stay at their place. It also says that the comments inside an
     entry are lost.
  4. The order of `[[source]]` is the order in which the server tries the lists, so a source has
     "Move up" and "Move down". The other three lists keep the order of the file, a new entry goes
     at the end, and an entry has no move.
  5. The id of a source does not change after its add. A rename is an add, a change of the groups in
     `clients.toml`, and a removal, as the server teaches.
  6. A refusal marks a field or a row only where it names a key of the scope of the screen: a single
     setting of the scope, or a place in a list of the scope, such as `source[2].url`. A place marks
     the entry at that place of the sent list. Every other refusal shows above the list or the tabs,
     with the words of the server. That covers a member alone and a list alone. It covers a member
     that has the name of a single setting, a setting of another scope, and a setting of another
     file. The console does not guess the entry from the `detail`. A place in a refusal of the check
     marks the line of the review for the entry at that place of the sent list. "Cancel" then marks
     the row of that entry and moves the focus to its menu button. Every other refusal of the check
     shows above the list of the review.
  7. On the Blocking page, the two addresses show only while the mode is `address`. A change of the
     mode away from `address`, also "Use the default" on the mode, puts `null` in the draft for each
     address that holds a value. The server refuses an address with another mode.
- **Why not one page with tabs:** the tabs then mix a status table, two lists of up to 10,000 names
  and a form. **Why not every list in the Blocking form:** a source then sits apart from its state.
  A list of 10,000 names does not fit the list field of ADR-033. **Why not match entries by place:**
  a removal of the first entry then reads as a change of every entry after it.
- **Consequences:**
  - A save on one of the three screens makes the next save of another answer 409, and its merge
    keeps the edits. That costs one more read.
  - The review sends `POST /api/blocking/check` as it opens. Until the server ships it, the route
    answers 404 and the review shows no line about a check (ADR-036.6).
  - A list of 10,000 names goes whole with each change, and a body over the limit of the route gets
    a 413. The limit is 1 MiB on the server of today. From the server release with task 7 of its
    feature 10.05, it is 4 MiB, the limit of one file of `blocking.toml`. `server-requests.md` asks
    for a change of one name.
  - The page map adds Rules and Blocking. "Block this name" and "Allow this name" of the query log
    can use the same route in a later task.

## ADR-041: The review counts a move among the entries that stay, and searches no move in a list the console does not reorder (supersedes ADR-040.3 in part)

- **Context:** ADR-040.3 gave a move line "from", the place in the read, and "to", the place in the
  sent list. A removal above an entry then shifts both numbers, so a move line can name places that
  the user did not change. ADR-040.3 also searched for moves in every list, with a longest common
  subsequence that costs time and memory in the product of the two lengths. The lists `block` and
  `allow` hold up to 10,000 entries each, and the console never reorders them, nor `regex`. On
  2026-10-25, Zeus decided both rules, in the review of the second task of `02-blocklists.md`.
- **Decision:** This decision supersedes the move rules of ADR-040.3. The rest of ADR-040.3 stays.
  1. A move line gives "from", the place among the entries of the read that stay, and "to", the
     place among the sent entries that stay. Both count from 1. So a, b, c with a removed and b
     moved below c gives "Move b from 1 to 2". A line whose "from" equals its "to" does not show.
  2. The search for moves runs only between the keys that both orders share at their start and at
     their end. A list that the console never reorders, `block`, `allow` or `regex`, runs no search
     and gives no move line: an entry outside the order of the read is an add or a removal.
- **Consequences:**
  - The review of a list of 10,000 names costs one pass over the list.
  - The sources hold 64 entries at most, so the search that remains is small.

## ADR-042: "Keep your list" matches the entries of the new read by value, then by id (extends ADR-040.3)

- **Context:** A read of another list over the edits of the sources waits for a pick (ADR-040.3).
  "Take the list of revision N" takes the new read with new keys. "Keep your list" keeps the draft
  over the new read. Where the entries of the new read take new keys, the review shows every entry
  as removed and added. On 2026-10-26, Zeus decided the rule in the review of the third task of
  `02-blocklists.md`.
- **Decision:**
  1. Until the pick, the rows, the count and the review keep the old base. The new read waits apart,
     with its tag.
  2. Under "Keep your list", each entry of the new read that equals an entry of the draft by value
     takes the key of that entry, each draft entry once and in order.
  3. An entry of the new read that no value matched takes the key of the draft entry with the same
     `id` that no value matched, because the id of a source never changes (ADR-040.5). The rest take
     new keys.
  4. A new read that equals the draft by value is no conflict: the draft becomes the read, with the
     keys of the draft.
- **Consequences:**
  - "Keep your list" makes the draft win. The review then shows every difference between the newer
    revision and the draft: the changes of the draft, and each change of the other writer that the
    draft does not hold, such as an added source as a removal.
  - An entry that both sides changed shows as a change of its members, not as a removal and an add.

## ADR-043: Each list of a draft has its own conflict and its own pick, under one tag (extends ADR-040.3 and ADR-042)

- **Context:** The Rules page changes three lists of `blocking.toml`, `block`, `allow` and `regex`,
  with one tag, one save and one review (ADR-040). The draft of the sources had one list, so a
  conflict was one conflict and one pick (ADR-042). A read of another revision can now change one
  list over the edits and leave another one alone. On 2026-10-26, Zeus decided the rules in the
  review of task 2a of `04-rules.md`, which moved the draft of the Blocklists page into a draft of
  lists in `lib/settings/lists-draft.ts`.
- **Decision:**
  1. Each list of the draft has its own base, its own conflict and its own pick, under one tag, one
     save and one review. A save sends each list that changed, and only those.
  2. A read over the edits treats each list on its own, as ADR-040.3 and ADR-042 say. A list with
     no edit takes the new read at once, before any pick. The old tag stays while any list waits for
     a pick, so the save waits too.
  3. The tag of the new read comes with the last pick. It also comes where the last waiting list
     ends its conflict with no pick: an edit or an "Undo" that leaves that list with no change, or
     "Discard". Such a list takes the read that waited, and each of its entries that equals an entry
     of the old base by value keeps the key of that entry.
- **Consequences:**
  - A conflict in one list does not stop the user from seeing the new read of another list.
  - The Blocklists page is the case of one list, and behaves as before. Where its conflict ends
    with no pick, it now takes the newer read and its tag, so the next save does not answer 409.
  - The Devices page can use the same draft for the lists of `clients.toml`.

## ADR-044: "Refresh all" is one request to the server, with reads after a 202 (supersedes ADR-021)

- **Context:** The server now has `POST /api/blocking/refresh`, for an `operator` or an `admin`. It
  reads every source, one after the other, in the order of `blocking.toml`, under one permit. A 200
  gives one `SourceRun` for each source, with the `outcome` `ran`, `superseded` or `removed`. After
  20 seconds the server answers 202 `pass-running`, and the run goes on. A 409 `pass-running` means
  that a pass runs already and the request started nothing. A 500 `pass-failed` means that a pass
  panicked: the sources before it keep what they read. ADR-021 sent one refresh per source, and a
  pass of the timer could stop that run between two sources. On 2026-10-26, the maintainer accepted
  that after a 202 the console says that the run goes on and reads the list until it ends.
- **Decision:**
  1. "Refresh all" sends one `POST /api/blocking/refresh`. The rule is `refreshAll` in
     `lib/blocklists/refresh-run.ts`. The page gives it the refresh, the read and an abort signal.
  2. It reads the list first, so it knows the time of the last pass of each source.
  3. After a 202, it shows that the run goes on, and reads the list every 5 seconds, 120 times at
     most. The run ends when each source shows a newer pass or is gone. Each read fills the table.
     A read that fails for good ends the reads with the words of the server: a 503
     `blocking-not-running`, a 401 or a 403. A network failure or a 429 can pass, so the reads go
     on. These reads are no poll of ADR-009: they end with the run, and the page polls no more
     after.
  4. After a 500, it reads the list once, and the toast counts the sources with a newer pass. A
     count of every source gives the words with no count, because a pass of the timer can have
     read one after the fault.
  5. A 409 says "No list was refreshed. Try again in a moment.", and a 503 says "No list was
     refreshed.", each with the words of the server.
  6. At the end, one toast says what the run did, and the page reads the list again. Leaving the
     page stops the reads with no toast. The run goes on in the server.
  7. While the run goes on, "Read again", the actions of each row and the save of the page wait
     for it.
  8. "Accept this copy" still asks first with `Ask`, as ADR-021.6 said.
- **Consequences:**
  - A pass of the timer cannot stop a run in its middle any more.
  - The page cannot say which source the server reads now. After a 202, the button gives the
    place of the next source: one more than the sources with a newer pass, and at most their
    count. After one source, it says "Refreshing 2 of 3".
  - The read of the list does not say that a pass runs. So the page guesses the end of a run from
    the times of the last passes. A field of the server that says that a pass runs, such as
    `running` in `GET /api/blocking/sources`, would end the reads at once. It is a row of
    `docs/99-reference/server-requests.md`.
  - A pass of the timer between the first read and the run can count as a pass of the run. The
    toast can then come before the run ends, and "Read again" shows the rest.
  - A run that takes more than 10 minutes ends the reads with "The run still goes on. Read again
    in a minute."

## ADR-045: A Vite single-page app with TanStack Router (supersedes the framework of ADR-001, its limit on route segments, and point 4 of ADR-017, the test runner of point 10 superseded for components and hooks by ADR-088)

- **Context:** ADR-001 chose Next.js 16 with `output: "export"`, after a reference console that
  uses Next.js. The evaluation of 2026-10-30 found that the console uses no feature that needs
  Next.js. Every page draws in the browser, and the frame of the dashboard draws nothing before
  the read of the session. The server already answers `index.html` for each unknown path with no
  `.` in its last part, and `404.html` for one with a `.` (ADR-002). Next.js puts about four inline
  scripts in each page. Their hashes bring the policy to about 3.7 KB. The server warns at
  4 KiB, because a proxy with a buffer of 4 KiB refuses a longer header. Some code exists only for
  the export. Examples are the Suspense wrappers, the rewrite of `/api` in development and the
  build ID. Others are the scan of `scripts/inline-styles.ts` and the rule that a chart draws after
  its data. Next.js is about 0.9 MB of the 2.85 MiB of `out/`. On 2026-10-30, the maintainer
  decided to move now, before more pages, and to use TanStack Router for its typed parameters.
- **Decision:**
  1. Vite 8 builds the console as a single-page app into `out/`. `out/index.html` is the one page.
     `out/404.html` is a copy of it. `out/csp-hashes.json` keeps its form, so the server reads it
     as now. Vite inlines no file as a `data:` address, because the policy refuses one.
  2. TanStack Router 1 routes in the browser, from one route table in code, `app/router.tsx`. It
     uses `trailingSlash: "always"`, so the addresses keep their last `/`. A path without it opens
     the same page, and the address takes the `/`.
  3. A route can have a path parameter. This supersedes the consequence of ADR-001 that forbids a
     dynamic route segment. ADR-047 says where the console uses one.
  4. The router reads and writes the query string as plain text. Each route checks its search
     parameters with the parser of `lib/` that it has now, and gives only the keys of the address.
  5. No inline script. `pnpm build` stops on an inline script in `out/`, and `script-src` of
     `csp-hashes.json` is an empty list. `style-src` keeps the hashes of Sonner (ADR-017.2).
  6. `index.html` loads `/theme.js`, a file of `public/`, before the first paint. A provider of the
     console replaces `next-themes`, and keeps its key `theme` in `localStorage`. The scan for web
     storage allows that one key in that one file.
  7. Two `@font-face` rules replace `next/font/local`, with the same two files.
  8. The router draws the "not found" page and the error page of the console, as its defaults and
     on the root route, with Tailwind classes and i18next strings. They replace
     `app/not-found.tsx`, `app/error.tsx` and `app/global-error.tsx`. This supersedes ADR-017.4.
     The rule of ADR-017 stays: the console writes no `style` attribute and no `<style>` element.
  9. The leave guard uses the blocker of the router. It asks on a change of the path or of a key
     that names what the page edits, such as `id`, also on the Back and Forward buttons. It does
     not ask on a change of a view key alone, such as a tab or a filter. A move that code
     starts after an action, with nothing left to save, does not ask.
  10. React 19, TypeScript 6, Tailwind CSS 4, shadcn/ui on Base UI, TanStack Table and Virtual,
      Recharts, Sonner, i18next, `date-fns`, pnpm, Node 24 and the test runner of Node stay, as
      ADR-001 says.
- **Why not React Router:** it is the smaller move, but its search parameters are strings with no
  type. The maintainer chose typed routes and typed search parameters.
- **Why not keep Next.js:** the hash list grows with each page, and it passes the warning of the
  server in about two pages. Then the only way out is a move under pressure.
- **Consequences:**
  - No page needs a Suspense boundary for its query string.
  - The page is blank until the code runs. The frame then shows its gray bars, as now. On a local
    server, that is a few milliseconds.
  - `scripts/inline-styles.ts`, `scripts/build-id.ts`, `next.config.ts` and `eslint-config-next`
    go. ESLint takes `typescript-eslint` and the hooks plugin of React.
  - The server serves the new build with no change of its code. But it marks only the files of
    `_next/static/` as `immutable`. Until it marks `assets/` the same way, the browser asks for each
    file of `assets/` again on each load, and gets a 304. A row of
    `docs/99-reference/server-requests.md` asks for the change. The console keeps the name
    `assets/`.
  - The branch of the PEM record fields waits, and is done again after the path addresses.
  - `docs/01-foundation/06-single-page-app.md` holds the design and the tasks.

## ADR-046: TanStack Query holds the answers, and Hey API generates the client (extends ADR-003, ADR-009, ADR-020, ADR-023 and ADR-029, point 9 changed by ADR-048, point 11 by ADR-053 and ADR-073)

- **Context:** Each page holds its reads in its own state, with its own abort and its own rule for
  the data after a failed read. A change on one page does not tell another page that its answer is
  stale. The paths of the API are strings in `lib/api/`, and only the types of the answers come from
  the OpenAPI document. On 2026-10-30, the maintainer decided to use TanStack Query for every read
  and change of the server. Hey API generates the client and the types.
- **Decision:**
  1. `@hey-api/openapi-ts`, at an exact version, generates the types, an SDK of one function per
     route, and the fetch client into `lib/api/gen/`. `pnpm api:types` runs it. Nobody edits the
     output, and a test compares a new run on the fixture with it. Its imports end in `.ts`, so
     Node runs it in the tests.
  2. Only `lib/api/` imports `lib/api/gen/`. So only `lib/api/` calls `fetch`, as the hard rule of
     `AGENTS.md` says, and every call goes through the interceptors of `lib/api/client.ts`.
  3. Interceptors of the client add `Accept`, the forgery token from the session store on a change,
     and the 401 handler with the generation of the request. The forgery token stays in memory
     (ADR-003).
  4. A route function of the console keeps its name and its `Result`. `call` catches every throw of
     the SDK and turns it into a `Problem`, so a route function never throws. Broken JSON gives
     `console/bad-body`, and every other throw gives `console/network`. `Problem` stays written by
     hand, with the `console/` problem types.
  5. Every read is a query with a key of `lib/api/keys.ts`. A query function throws the `Problem`
     of a failed read. Every change is a mutation. `afterChange` gives its actions: mark a plain
     query stale, reset an infinite query, or set the answer, each on an exact key or a prefix.
  6. The defaults: no retry of a query and no resend of a mutation, no read on focus or on
     reconnect, `networkMode: "always"` for both, data stale at once, and `gcTime: 0`, in memory only. No persister. A mutation of a secret or a password keeps nothing in the cache.
  7. At the end of a session, the console first leaves the dashboard, then removes every answer but
     the session. So no page reads again with no session.
  8. A page opened again shows its loading state until its new read lands, as today. With `gcTime: 0`,
     a query goes after the last component that watches it unmounts. So no answer from the cache
     shows. The maintainer
     chose this on 2026-10-30. A new read under a draft with edits runs the merge of "Read again",
     and the base and the tag of the draft change together.
  9. The rules of today stay in `lib/` and keep their tests. A save mutation returns the outcome of
     `sendGuarded`. The key of a save stays on the draft (ADR-023, ADR-038). A tag goes back as it
     came (ADR-029). The dry run is a mutation, and its token stays (ADR-036).
  10. The History, the account history, the records of a zone and the names below a name of the
      cache are infinite queries. A reset drops the older pages (ADR-034, ADR-037).
  11. Polls keep `usePolling` and `decide` (ADR-009). The read step of a poll refetches the active
      queries of the page. No query sets `refetchInterval`. The query log is the one exception: its
      poll reads the newer rows and merges them into its query, after a cancel of that query
      (ADR-019).
  12. The change of the blocking switch cancels the reads of the switch first. A read that started
      before the last change drops its answer (ADR-020.2).
- **Why not the TanStack Query plugin of Hey API:** its query functions give the data without the
  `ETag`. Its keys are objects of the generator. A family of them can be matched only with a
  function over those objects, and the console wants short keys that a reader can see. It also
  throws the body of the server, not a `Problem`.
- **Consequences:**
  - A page opened again looks as it does today: its loading state, then its answer.
  - A change marks stale the answers that a mounted component watches, such as the blocking switch
    of the top bar after a save of `blocking.toml`.
  - The helpers of `fetch` in `tests/helpers.ts` learn a `Request`, because the client sends one.
  - `lib/api/schema.d.ts`, `openapi-typescript`, `request` and `nextPanel` go.
  - `docs/01-foundation/07-server-state.md` holds the design and the tasks. It replaces the design
    of `02-api-client.md` once its last task lands.

## ADR-047: A page about one object takes the object from the path (uses point 3 of ADR-045)

- **Context:** The export had no path parameter, so the page of one zone was
  `/zones/zone/?id=<id>`. ADR-045 removes that limit. On 2026-10-30, the maintainer decided to use
  path parameters, and to accept that a saved link can change.
- **Decision:**
  1. A page about one object takes its id from the path, but only where the id cannot hold a `.`.
     The server answers `404.html` for a last segment with a `.` and no last `/`, and it refuses a
     segment `.`. The page of a zone is `/zones/<id>/`, because the id of a zone has only
     lower-case letters, digits and hyphens.
  2. A view of a page stays in the query string: a tab, a range, a filter, a mark of a row, and
     `next` of the login page. The cache keeps `?name=`, because a DNS name holds dots, and the
     root is `.`.
  3. An old address `/zones/zone/?id=<id>` redirects, with `replace`, to `/zones/<id>/`. The route
     of a zone declares `id` as an optional search parameter for it. If the path parameter is
     `zone` and the query string has `id`, the route redirects. A zone whose id is `zone` opens at
     `/zones/zone/`.
  4. Every other address stays the same.
- **Why a redirect, not "not found":** it costs about ten lines and one test, and every saved link
  to a zone keeps working.
- **Consequences:**
  - A page of the future about one object, such as a device or an account, uses the path where its
    id cannot hold a `.`. Else it uses the query string.
  - `05-page-map.md` loses its rule that an object goes in the query string.

## ADR-048: A folder per feature, with a small shared core (changes "Layers of the code" and the place of the rules in point 9 of ADR-046)

- **Context:** The code of one page sits in four or five folders: `components/<feature>/`,
  `lib/<feature>/`, `hooks/`, `tests/lib/<feature>/` and the route table. Of the 117 components of
  the console outside `components/ui/`, 16 are the top component of a page, and about 75 are parts
  that one page uses. Of the 103 files of `lib/` outside `lib/api/`, 74 sit in a folder of one
  feature. On 2026-10-30, after a study of the layout, the maintainer decided to group the code by
  feature.
- **Decision:**
  1. `features/<feature>/` holds the page of one feature, its parts, its hooks and its pure rules.
     The features are `accounts`, `blocklists`, `cache`, `devices`, `history`, `overview`,
     `query-log`, `rules`, `session`, `settings` and `zones`. Two names change in the move:
     `revisions` becomes `history`, and `queries` becomes `query-log`. They are the words of the
     screen, and `query-log` does not clash with the queries of TanStack Query.
  2. A small shared core stays outside `features/`: `lib/api/` as one folder, `components/ui/`,
     `lib/utils.ts` and `hooks/use-mobile.ts` (the aliases of shadcn), the shell, the feedback,
     the navigation, the polling, the providers, the contexts, and the shared hooks and helpers.
     The draft and the save of a configuration file leave `lib/settings/` for a shared folder of
     their own, `lib/drafts/`. The parts of a form that several pages use go to
     `components/forms/`.
  3. `app/` imports everything, and only `app/` imports `app/`. A feature imports the core and its
     own folder. A feature never imports another feature, and the core never imports a feature.
     `i18n/` is part of the core. A part that two features need moves to the core first.
  4. ESLint enforces point 3 with `import/no-restricted-paths` of `eslint-plugin-import` 2.32.0,
     which the lint registers already. The rule skips an import that it cannot resolve, so the lint
     gets the resolver of TypeScript for the `@/` alias. A test lints a fixture tree of its own
     with the same zones, and expects the error of each kind.
  5. The route table stays whole in `app/router.tsx`, as `06-single-page-app.md` says.
  6. Tests stay in `tests/`, in the shape of the source: `tests/features/<feature>/`,
     `tests/lib/`.
  7. The rule of the code that Node runs names files, not folders. A pure file is a `.ts` file of
     `lib/` or `scripts/`, or a `.ts` file of `features/` whose name does not start with `use-`. A
     source scan holds the rule. It refuses value imports only: type stripping removes an
     `import type`, so that can name any file.
  8. A pure file and a component of one feature never have one name. The component keeps the
     name, and the pure file takes the name of what it gives.
  9. The move is one series of commits after PRs #82 to #89 and task 4 of `07-server-state.md`
     merge, and before task 5. `01-foundation/08-feature-folders.md` holds the map of every file
     and the commits. Tasks 5 to 14 of `07-server-state.md` then use the new paths.
- **Options rejected:**
  - File-based routes of TanStack Router. The folder tree becomes the tree of the addresses, so
    History and Accounts sit under `settings/`, though they are other features. A change of the
    page map moves files. It needs the router plugin of Vite and a generated route tree, and it
    reverses the route table in one file of `06-single-page-app.md`, which ADR-045 and ADR-047 use.
    It solves the same problem as a folder per feature, and it only adds the tie to the addresses.
  - A folder of pages only. The top components go to `pages/`, and the rules go beside the parts
    in `components/<feature>/`. The page still sits apart from its parts, and `components/` stops
    meaning the interface.
  - A move of one feature before each task of `07-server-state.md`. One move gives the remaining
    tasks one layout, and no task mixes a rename with a rewrite.
  - Tests beside the code. They need a new glob for the test runner and a skip of `*.test.ts` in
    every source scan, and half of each folder would be tests. The tests reach only the pure files,
    not the components, so the gain is small.
- **Consequences:**
  - "Layers of the code" in `01-architecture.md` names `features/` and the core.
  - The lint has one zone per feature, one zone for the core and one zone for `app/`. A new feature
    adds its name to the list of the features, and a test fails for a folder of `features/` that
    is not in it. `eslint-import-resolver-typescript` joins the development dependencies at an
    exact version.
  - `lib/drafts/` takes 16 of the 17 files of `lib/settings/`. The table of the fields, its limits,
    the merge after a conflict and the problems of a list go too, because the draft and the dry run
    read them. Only `lib/settings/blocking.ts` goes to `features/settings/`.
  - Point 9 of ADR-046 said that the rules of today stay in `lib/`. They stay pure functions with
    their tests, but the rules of one feature now sit in its folder.
  - `components.json`, `tsconfig.json` and the alias of Vite stay the same. Each alias names a
    folder of the core, and `@/` still names the root.
  - The commit scopes `revisions` and `queries` become `history` and `query-log`.

## ADR-049: A form that adds or edits an item opens in a drawer, and a question stays a dialog (point 7 changed by ADR-050, point 4 extended by ADR-052, points 3 and 4 extended by ADR-054, extended by ADR-069, ADR-070 and ADR-075)

- **Context:** Each form that adds or edits one item, such as a record, a zone, a source, a pattern
  or an account, opens in a dialog in the middle of the screen. The dialog and the blur of its
  backdrop hide the table that the item belongs to. A long form, such as an MX or an SVCB record,
  grows past the screen, and its buttons scroll out of sight. On 2026-11-02 the maintainer asked
  for a drawer in place of the dialog, with a light dim and no blur behind it, so that the table
  stays readable beside the form.
- **Decision:**
  1. A form that adds or edits an item opens in a drawer, `FormDrawer` of
     `components/forms/form-drawer.tsx`. On a screen 768 px wide or more, it slides in from the
     right, beside the table, 32rem wide and full height. On a narrower screen, it rises from the
     bottom, full width, with a handle, and it stays above the keyboard of the phone.
  2. The drawer is the Drawer of shadcn in the `base-nova` style, on the Drawer of Base UI. It adds
     no package. Its backdrop dims the page a little, with no blur. The Sheet stays for a panel
     that only shows facts, such as the path of an answer.
  3. The title and the footer stay in place, and only the fields scroll. The footer holds Cancel
     and the action of the form.
  4. Cancel, Escape, a click outside, the close button and a swipe close a form with no change at
     once. When the form holds a change, the confirmation stays in the drawer, with no dialog over
     it, as the maintainer asked on 2026-11-02. The first click on Cancel arms it: the button says
     "Discard changes", in the destructive style, and a line beside it says "Click again to close
     without your changes.", which a screen reader reads. In a form whose own action is
     destructive, such as "Replace records", the armed button keeps the outline and only its text
     turns red, so the footer does not show two red actions. The maintainer chose this on
     2026-11-02. While the form sends, nothing but the back gesture of Android closes it, and
     Cancel is off. The second click discards and closes.
     Escape, a click outside, the close button and a swipe do not close an edited form: they arm
     the same button and move the focus to it, so a second Escape, a click on it or a click outside
     discards. The armed button says "Cancel" again when the focus moves to another control, such
     as a field. It has no timer. A button that changes the form, such as "Add a string", counts
     as a change. A change that the user takes back does not. The back gesture of Android cannot
     be held, so it closes the form at once.
  5. The review before a save shows in the same drawer: it takes the place of the form, and "Back"
     returns to the form with what the user typed. "Replace records from a file" moves to the
     drawer too. The forms and reviews move in later tasks.
  6. A question before an action stays a small dialog in the middle: `Ask`, the discard question
     of the save bar, a rollback and Thaw.
  7. The aim: a form does not open another form, and a form that opens from a panel, such as a
     name from the path of an answer, stacks on the panel, and Escape closes the top one only. The
     task that moves that form checks it.
- **Options rejected:**
  - A dialog on a wide screen and a drawer on a phone, as the docs of shadcn show. It keeps the
    hidden table and the cut footer on a wide screen, which the maintainer asked to change.
  - The Sheet for forms. It has no swipe, no stack of nested panels and no care for the keyboard of
    a phone.
  - The drawer of the vaul package. The `base-nova` style has its own drawer on Base UI, which the
    console already ships.
  - A page for each form. It loses the table beside the form, and it needs a route for each form.
  - A review in a dialog over the drawer. It hides the form again, and it puts a dialog on a
    drawer for each save.
  - A question "Discard this new record?" in a dialog over the drawer, with "Discard" and "Keep
    editing". The first build of the pilot had it. The maintainer found it heavy: it hides the
    form for one decision that the button can take.
  - A timer that ends the armed state. The design system names no timer, and a user who reads
    the line slowly would lose it.
- **Consequences:**
  - "Layout" in `03-design-system.md` names the drawer for forms and reviews, and the dialog for
    questions.
  - Each form moves in its own commit. Until the last one lands, some forms are still dialogs.
  - A form tells the drawer whether it holds a change, by a comparison with the values it opened
    with, such as `formEdited` of the record form.
  - The manual pages say "panel" for a form drawer, as the query log says for the path of an
    answer.
  - It supersedes no ADR. The word "dialog" for a form or a review in the design notes of a
    feature, such as ADR-038 and ADR-036, now means the form drawer.

## ADR-050: A form that opens from a panel shows alone (changes point 7 of ADR-049, extended by ADR-070)

- **Context:** Point 7 of ADR-049 aimed to stack a form on the panel it came from, such as the name
  form on the path of an answer. The maintainer tried the stack with the name form, in a narrower
  drawer over a dimmed strip of the path, and did not want one drawer over another.
- **Decision:** A form that opens from a panel shows alone. The panel hides while the form is on
  screen, and shows again, where it was, when the form has slid out, whatever closed it. The
  focus goes back to the button that opened the form. The form drawer has no `stacked` mode.
- **Options rejected:**
  - A narrower form drawer over a dimmed strip of the path, which showed where the form came
    from. It is the stack that ADR-049 aimed for, and it shows one drawer over another.
- **Consequences:** The rule of what shows when is the pure function `pathView` of
  `features/query-log/path-view.ts`. Point 7 of ADR-049 stands for the rest: a form does not open
  another form.

## ADR-051: The transfers of a zone change in a drawer with the rules in place, and a 409 keeps the inputs (extends ADR-049 and ADR-038.2)

- **Context:** The page of one zone shows who can transfer the zone and which servers it notifies
  (`docs/06-serve/04-zone-replication.md`). `PATCH /api/zones/{id}` changes both keys of
  `zone.toml`. A zone holds up to 16 transfer rules, and each rule is an entry with its own list of
  networks. The DNS page edits an entry of a list of tables in an entry form (ADR-033). In a form
  drawer, a form does not open another form (ADR-049.7, ADR-050). The settings form shows a pick
  of two values after a 409 (ADR-043). The drawer holds two settings only. Zeus decided this on
  2026-11-03, while the maintainer was away, and the maintainer can change it.
- **Decision:**
  1. "Edit" in the panel "Transfers and NOTIFY" of the page of a zone opens a form drawer
     (ADR-049). The drawer edits the rules in place: each rule has its own "Networks" and "Remove
     rule", and "Add a rule" adds one. No entry form opens from the drawer.
  2. The DNS page keeps the entry form of ADR-033 for the rules of `[zones]`.
  3. After a 409 `stale-revision`, the drawer keeps the inputs over the new read, as the draft of
     the records does (ADR-038.2). The review compares the inputs with the new read. The drawer
     shows no pick of two values.
- **Options rejected:**
  - An entry form for one rule over the drawer. It is a form that opens another form.
  - A Transfers tab on the page of a zone, with its own save bar. The page has no tabs, and a
    second save bar beside the bar of the records confuses which change a save sends.
  - The pick of two values of ADR-043. For two settings, the review shows the same facts.
- **Consequences:**
  - One kind of value, a list of transfer rules, has two editors: an entry form on the DNS page,
    and rules in place in the drawer of a zone.
  - A save after a 409 can write over a change of the same setting by another user. The review
    shows that change as the old value before the save.

## ADR-052: A change of view ends the armed Cancel (extends point 4 of ADR-049)

- **Context:** Point 4 of ADR-049 ends the armed Cancel when the focus moves to another control.
  The review of the transfers of a zone keeps Cancel in its footer, so Escape there arms it.
  Safari and Firefox on macOS do not focus a clicked button. A click on "Back" thus gives no blur
  to a control, the arm stays, and the form comes back with "Discard changes" in place of
  "Cancel".
- **Decision:** A change of view in a form drawer, such as from a review back to its form, ends
  the armed state too. Each `FormDrawerCancel` ends the arm as it unmounts (`afterGone` of
  `lib/form-close.ts`), before the browser paints the Cancel that comes next. A form with two
  views gives each view its own key, so that each change of view mounts a new Cancel.
- **Options rejected:**
  - Focus "Back" on its click. It fixes only the one button, and the next form with two views can
    miss it.
  - Rely on the root elements of the two views being of different types. It holds only by chance,
    and a later change to one view can break it in silence.
- **Consequences:** A form with two views needs a key on each view. The comments of
  `components/forms/form-drawer.tsx` and `docs/01-foundation/04-feedback.md` say so.

## ADR-053: The query log shows one page at a time, on the cursors of the server (supersedes ADR-019, changes point 11 of ADR-046, point 6 amended for the server log by ADR-073)

- **Context:** The query log read up to 1,000 rows on open, and "Load older queries" added 1,000
  more below them (ADR-019). The maintainer found that the page took too long to load, and asked
  for pages on 2026-11-03. The server now gives the cursors `before` and `after` in every order
  (request D5, and 10.06 of the server). The same `before` gives the same rows, and each row comes
  once across the pages of one walk. `after` gives the rows written since an answer, and a row
  that the server wrote late too. ADR-019 waited for this cursor to end its two limits.
- **Decision:**
  1. The table shows one page of rows: 50, 100 or 250, and 100 by default. `?size=` holds the
     size, as the query string holds the other filters.
  2. "Newer" and "Older" under the table move one page, and "Back to newest" goes to the newest
     page. There are no page numbers. "Older" sends the `before` of the page that shows.
  3. The console keeps the cursors of the pages from the newest to the one that shows, in memory,
     and keeps those pages in the cache while the walk holds them. So "Newer" shows a page again
     with no read.
  4. Only the newest page takes new rows, in the order newest first, while the reader sees its
     top. The poll then reads that page again. The rows past the size go to the next page, so the
     page loses no new row.
  5. Further down the newest page, on an older page, and in any other order, the rows do not
     move. The poll counts the new rows with `after`, and a line offers to show the newest. A count
     that fills a page stops the count until the newest page reads again.
  6. A refused cursor ends the walk, and the newest page shows, with no message.
  7. The paging by time with one millisecond of overlap goes, with `olderPage`, `takeOlder`,
     `newerRead`, `takeNewer` and `mergeNewRows`.
- **Options rejected:**
  - A smaller first page under "Load older queries". The list still grows with each click, and
    the maintainer asked for pages.
  - Numbered pages. The server gives no count of the rows, and a cursor cannot jump to a page
    further on.
  - The cursor in the address. A cursor can stop working, such as after a restore of the query
    log, and a link to an older page shows other rows a day later.
  - The new rows of `after` merged into the newest page, as before. The page grows past its size,
    and its `before` then no longer starts under its last row.
- **Consequences:**
  - At the top of the newest page, each poll reads up to a full page, not only the new rows.
  - "Newer" back to the newest page shows it as it was, until the next poll reads it again.
  - Point 11 of ADR-046: the poll of the query log reads its newest page through its query. The
    count of new rows is the one read of the log that goes around a query function.
  - Point 2 of ADR-015 stays: the console never filters the rows in the browser.

## ADR-054: A view that shows a secret once says Close and arms with its own words (extends points 3 and 4 of ADR-049)

- **Context:** "New token" on Your account moves to the form drawer (ADR-049). After the server
  makes the token, the drawer shows it once. The server never shows it again, so a close by
  mistake loses it. The footer of a form holds Cancel, and an armed Cancel says "Discard changes"
  with "Click again to close without your changes." (point 4 of ADR-049). Under a token that the
  server already made, nothing is left to cancel, and a close does not revoke the token. The
  coordinator chose the words below on 2026-11-03, while the maintainer was away, and the
  maintainer can change them.
- **Decision:**
  1. A view that shows what the server shows only once, such as a new token, says "Close"
     (`feedback.close`) in place of Cancel: `FormDrawerCancel word="close"`. The word of Cancel is
     one of "cancel", "back" and "close" (`IdleWord` of `lib/form-close.ts`).
  2. The view counts as a change, so a close arms the button, as in a form with a change. The
     armed button says "Close without copying", and the line beside it says "The server shows this
     token only once. Click again to close. The token works until you revoke it." The view gives
     these words to its footer (`armed` of `FormDrawerFooter`, `ArmedWords`, `TOKEN_ARMED` of
     `features/accounts/view.ts`). A form that gives none keeps the words of point 4 of ADR-049.
  3. Once "Copy" worked and says "Copied", the user has the token, so the view no longer counts
     as a change, and "Close" closes at once (`newTokenEdited`).
- **Options rejected:**
  - "Cancel" under the token. It reads as an undo of the token, which a close does not do.
  - The usual words "Discard changes" and "Click again to close without your changes." They read
    as a revoke of the token, and the token keeps working after the close.
  - A close with no arm, as the old dialog did on Escape. A key press loses a token that the user
    did not copy.
- **Consequences:**
  - The footer of the form drawer takes the armed words as a prop, with "Discard changes" as the
    default. `cancelWord` and `armedLine` give the keys of `common.json`.
  - A user who copies the token by hand, with no click on "Copy", still gets the arm.

## ADR-055: The console supports contract 3, whose top list is an object (supersedes point 1 of ADR-029)

- **Context:** The server makes the answer of `GET /api/stats/top` an object, `TopList`, with
  the list in `ranks` and a new `names_since`. Before, the answer was the list alone. This breaks
  a client of the route, so the server takes the contract of the API from 2 to 3 (server
  ADR-020). `names_since` comes from server ADR-320: the top lists have a share of the size of
  the query log, and the oldest hours lose their lists first and keep their counts.
  `GET /api/stats/top-blocked` gains `names_since` too. The tags of contract 2 stay as ADR-029
  says.
- **Decision:**
  1. The console supports contract 3 alone. `SUPPORTED_CONTRACT` is `"3"`.
  2. `readTop` gives the whole answer, `TopRanks`. The top lists of the overview and the busiest
     devices that the device filter of the query log offers read its `ranks`. The cache keeps
     `names_since`, but no page shows it yet.
  3. A body without `ranks` gives a problem of the type `console/bad-body`.
- **Consequences:**
  - A console of contract 3 shows the contract line against a server of contract 2, and the other
    way around. Against a server of contract 2, the top lists of the overview show the problem,
    and the query log offers no busy device.
  - The fallbacks for an older server of contract 2, such as a history row with no `running`
    (ADR-034, ADR-035), stay in the code. They cost little, and the contract line already warns.

## ADR-056: A status icon beside the title replaces the health line, and the version moves to the sidebar (supersedes the line of ADR-014, the place of the version superseded by ADR-061)

- **Context:** The health line of ADR-014 took a box above the cards on every visit, also on a
  normal day. Under its problems, it gave the version, the build and the start of the server. On
  2026-11-04 the maintainer asked for one icon with a hover card in its place, and for the
  version in the shell: under "Help", at the bottom of the sidebar, or beside "Tadoru".
- **Decision:**
  1. One icon beside the title of the overview gives the health. A check mark in `pine` is
     normal, a warning sign in `ochre` is degraded, and a cross in `crimson` is failing. Its name
     gives the summary, such as "Health of the server: All systems normal".
  2. Its popup gives the summary, each problem with its link, and "Running since 2026-10-24
     08:11". A resting pointer opens it, as a hover card does, and a tap, a click, Enter and Space
     open it too. It is a popover with `openOnHover`, as `CodeTip` is. The hover card of shadcn
     (the preview card of Base UI) does not open on a tap, and its content is out of reach of the
     keyboard and of a screen reader, so the links of the problems would be lost.
  3. Before the first read, the icon is a gray circle. A failed first read gives a question mark
     in `crimson`, the color of an error, and a polite live line beside the icon says it to a
     screen reader. Its popup names the problem and has "Try again".
  4. The version and the build go under "Help" in the sidebar, in small gray type: "Version 0.1.0
     (build c1847881)". The version is fine print beside the help. Beside "Tadoru", it would be
     part of the name of the link to the overview.
- **Consequences:** The first glance still answers "is it healthy" (ADR-006), with the icon at the
  start of the page. A problem is a color and a shape, and its words take one more step: a
  pointer that rests, a tap or a key. Every page shows the version, not only the overview.

## ADR-057: The chart of devices has a gray of its own (extends ADR-018)

- **Context:** The chart "Active devices per hour" has one series, under the chart of queries.
  ADR-018 gives the tokens of the parts of the chart of queries, and keeps `chart-1` to `chart-5`
  for the donuts. `muted-foreground` is the color of Cached. A count of devices is not a state, so
  a state color does not fit. The review of the panel found that a bar of devices in the color of
  Cached says "cached" to a reader who moves between the two charts.
- **Decision:**
  1. One token in `app/globals.css`: `--series-devices`, `#525252` in the light theme and `#d4d4d4`
     in the dark theme. Tailwind gives it as `bg-series-devices`. It is a step darker than Cached in
     the light theme, and a step lighter in the dark theme.
  2. An hour that was not counted has a band in `muted` over its whole height, and no bar. The
     legend names the bars "Devices" and the band "Not counted".
  3. The legend sits in the title row, as on the chart of queries, though the chart has one series.
- **Consequences:** The palette check of the `dataviz` skill passes the separation of the bars and
  the band in both themes. It names both as grays with no hue, by design, as ADR-018 does. The
  band is below 3:1 against the page, on purpose: it is a faint background, and the legend and the
  tip name it.

## ADR-058: The donuts of record types and transports take six colors of their own, five hues and a gray for Other (supersedes the colors of the donuts in ADR-018)

- **Context:** ADR-018 kept `chart-1` to `chart-5` of shadcn for the donuts of record types and
  transports. The palette check of the `dataviz` skill fails those colors: in the light theme, the
  orange of `chart-5` and the yellow of `chart-4` are hard to tell apart even with full color
  vision, and the orange of `chart-1` is close to `crimson`. These donuts have one part for each
  category, such as AAAA or DNS over TLS, not a state. So their colors must also stay apart from
  `pine` (hue 160), `ochre` (hue 72 to 81), `crimson` and `series-blocked` (hue 11 to 18).
- **Decision:**
  1. Six tokens in `app/globals.css`: `--category-1` to `--category-5` and `--category-other`.
     Tailwind gives each one as a color, such as `bg-category-1`. Each theme has its own steps.

     | Token            | Hue            | Light     | Dark      |
     | ---------------- | -------------- | --------- | --------- |
     | `category-1`     | Blue           | `#2a6fd0` | `#3987e5` |
     | `category-2`     | Second blue    | `#7cc4f0` | `#1f5a9e` |
     | `category-3`     | Purple-magenta | `#9a3fb8` | `#c06ad8` |
     | `category-4`     | Cyan           | `#22b8c2` | `#178a9e` |
     | `category-5`     | Violet         | `#5b45cc` | `#8f84ec` |
     | `category-other` | Gray           | `#8c8c8c` | `#737373` |

     The second blue has the hue of the first, and stands apart by its lightness: lighter in the
     light theme, darker in the dark theme.

  2. A donut of categories keeps its parts in one order, not sorted by size, so each category
     keeps its place on the ring and its color at each read. The record types are A, AAAA, HTTPS,
     PTR, TXT and Other. The transports are UDP, TCP, DoT, DoH and DoQ.
  3. The order of the tokens is the order on the ring. Each pair of parts side by side, with the
     last next to the first, passes the check in both themes: at least 9.4 for a reader who cannot
     see red or green, and 15.9 for full color vision (OKLab times 100).
  4. No hue is green, yellow, orange or red. The check of each of the five hues against `pine`,
     `ochre`, `crimson` and `series-blocked` (`series-failed` is `crimson`) in its theme gives at
     least 15 for full color vision and at least 6 for a reader who cannot see red or green. The
     lowest is the dark cyan against the dark `crimson`, at 6.0.
- **Consequences:** Two parts that are not side by side can be close in color: purple and violet
  in the light theme (3.3 for a reader who cannot see red or green), and blue and violet in the
  dark theme (1.8). A part of 0 leaves the ring, and then its neighbors meet. The legend with
  words, the numbers, the tip and the line of the page color between the parts keep each part
  apart. The gray of Other is near `ochre` and `series-blocked` in the light theme, and its words
  name it. Below 3:1 against the page are the second blue and the cyan in the light theme, and the
  second blue in the dark theme, so the legend with its numbers is the relief. The second blue of
  the light theme is a little lighter than the band of the check. `chart-1` to `chart-5` keep their
  shadcn values and have no use in the console.

## ADR-059: "How answered" has six parts by source, and Failed is a line under the ring (supersedes the parts of the donut in ADR-018, point 5 superseded by ADR-089)

- **Context:** The donut "How answered" had the four parts of the chart of queries: Cached,
  Answered, Blocked and Failed. Answered was what was left of the queries, and a cached failure
  counted in two parts, so the parts could add up to more than the queries. The server now counts
  each query in one source: `cached`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` and
  `blocked`, and `authoritative` is the part of `local` with the AA bit. Failed (SERVFAIL) is a
  response code, and it overlaps the sources. The maintainer chose the parts on 2026-11-04
  (decision 140).
- **Decision:**
  1. Six parts that add up to the queries, in this order on the ring: Cached (`cached`, `stale`
     and `synthesized`), Authoritative, Written by this server (`local` less `authoritative`),
     Blocked, Forwarded, and Resolved (`recursed`).
  2. Failed is no part. A line under the ring says "3 queries failed with SERVFAIL.".
  3. Cached and Blocked keep the colors of the chart, `series-cached` and `series-blocked`.
     Authoritative takes `category-1`, Written by this server `category-2`, Forwarded
     `category-5` and Resolved `category-4`. No new token, no color of a state, and no color of
     another part of the chart above.
  4. The order keeps each pair of parts side by side apart, with the last next to the first. The
     check of the `dataviz` skill gives at least 15.6 for a reader who cannot see red or green and
     16.5 for full color vision in the light theme, and 10.0 and 15.9 in the dark theme. A part of 0
     leaves the ring, and its neighbors meet. The check of the rings with Authoritative, Written by
     this server, Forwarded or Resolved at 0 passes too. Its worst pair is Blocked next to Resolved
     at 9.6 in the light theme, where Forwarded is 0, and Forwarded next to Cached at 15.6 for full
     color vision in the dark theme, where Resolved is 0.
  5. A server without the sources keeps the four parts of the chart, and the line that names the
     parts that wait (ADR-013).
- **Consequences:** The donut no longer shows the parts of the chart above it: the chart keeps
  Cached, Answered, Blocked and Failed. The Cached of the donut also holds the stale and the
  synthesized answers, so it can be more than the cached answers of the card "Answered from cache"
  and of the chart. The colors of Authoritative, Written by this server, Forwarded and Resolved are
  also the colors of A, AAAA, TXT and PTR in the donut of record types, and of UDP, TCP, DoQ and DoH
  in the donut of transports. Each donut has its own legend with words. The second blue of Written
  by this server and the cyan of Resolved are below 3:1 against the page in the light theme, so the
  legend with its numbers is the relief. Rings with two parts or more at 0 were not checked. An
  hour that an older build counted has no sources, so its queries other than cached and blocked
  have no part, and a line says how many.

## ADR-060: Group the overview summary and use neutral donut colors (supersedes the colors of ADR-058 and ADR-059)

- **Context:** The maintainer approved groups that reflect the meaning of the five summary figures.
  The category hues of the donuts also differ from the neutral charts on the same page.
- **Decision:**
  1. Three cards replace five separate cards: Query activity, Response time and Blocklists.
     Query activity keeps the query count, blocked count and share, and cache share.
     Blocklists keeps the current rule count, independent of the selected time range.
  2. Response time shows p50, p95 and p99 from the latest recorded hour, with its start time.
     The API already returns these fields. The console does not add p90.
     A separate line keeps the highest hourly p95 in the selected range and its hour.
     The console does not average hourly percentiles or label them as percentiles of the whole range.
  3. Explicit links open the query log, the query log sorted by duration, or blocklists.
     Query links preserve 24 hours, 7 days or 30 days. The query log adds Last 30 days.
  4. Category tokens use neutral gray ramps in both themes:

     | Token            | Light     | Dark      |
     | ---------------- | --------- | --------- |
     | `category-1`     | `#333333` | `#eeeeee` |
     | `category-2`     | `#606060` | `#c5c5c5` |
     | `category-3`     | `#858585` | `#9a9a9a` |
     | `category-4`     | `#adadad` | `#737373` |
     | `category-5`     | `#c8c8c8` | `#505050` |
     | `category-other` | `#dedede` | `#353535` |

     The source math, fixed order and token mappings of ADR-059 stay the same.
     Cached and Blocked keep `series-cached` and `series-blocked`. The chart of queries and state colors stay the same.
- **Consequences:** Hour labels identify the scope of each response time, including older recorded hours.
  Normal categories use gray, while crimson keeps its meaning for blocked or failed queries.
  Adjacent gray shades can be close, so legends, numbers, tips and separators remain necessary.
  The separation measurements of the old hue palette no longer apply.
- **Superseded:** ADR-063 supersedes point 2 and the hour labels of the consequences. Response
  time shows percentiles of the whole range as bands.

## ADR-061: The version is the last line of the sidebar, under the user menu (supersedes the place of the version in ADR-056, the consequence on a sidebar with icons only superseded by ADR-068)

- **Context:** ADR-056 put the version and the build under "Help", in the group of the help link.
  On 2026-11-04 the maintainer asked for the line at the very bottom of the sidebar, apart from
  "Help", in a font that is smaller than the font of the other items (decision 147).
- **Decision:**
  1. The version line is the last line of the footer of the sidebar, under the user menu. The
     group of "Help" holds the link alone.
  2. The line is gray (`muted-foreground`) at weight 400, in `text-xs` (12 px), where the items
     of the sidebar are `text-sm` (14 px). The version and the build stay on one line, as
     "Version 0.1.0 (build c1847881)".
  3. The data source stays the same: the shared `infoQuery` of `GET /api/info`.
- **Consequences:** "Help" is one link with nothing under it, and the version is fine print at
  the edge of the sidebar. The sidebar hides fully and has no state with icons only, so the line
  needs no rule of its own for that state. Before the answer, the line keeps its height, so the
  user menu does not move.

## ADR-062: The devices page edits `clients.toml` through one draft of lists, and a group keeps its name (extends ADR-040.6 and ADR-043)

- **Context:** The server now reads `clients.toml` with `GET /api/clients`, checks a change with
  `POST /api/clients/check`, and changes the file with `PATCH /api/clients`. The file holds two
  lists of tables, `[[client]]` and `[[group]]`. A `PATCH` takes a list whole, as for
  `blocking.toml`. The read also has `file`, the two lists in the shape that `PATCH` takes back.
  `PUT /api/clients` replaces the whole file with TOML text. A refusal of a group can name the
  group by its name, such as `group.kids.sources`, and not by its place. On 2026-11-04, the
  maintainer chose the five points of the design in `03-devices.md` (decisions 154 to 158).
- **Decision:**
  1. The devices page edits the devices and the groups in phase 03 (decision 154). Both lists of
     `clients.toml`, `client` and `group`, go into one draft of lists (ADR-043). Each list has its
     own base, conflict and pick, under one tag, one save and one review. The bases come from
     `file` of the read.
  2. The page never uses `PUT /api/clients`, nor the text that `GET /api/clients` answers with
     `Accept: text/plain`, because the console edits configuration in forms with `PATCH` only
     (ADR-008).
  3. `useListsEdit` takes the file as a parameter: its query, its change, its check, the place of
     its lists in the read, and its name for the refusals. The Blocklists and Rules pages pass
     `blocking.toml` and do not change.
  4. A group that devices of the draft are in cannot go. The dialog of its removal names those
     devices and offers no removal (decision 155).
  5. The name of a group does not change after its add, as the id of a source (ADR-040.5). A
     rename is a new group, an edit of each device of the group, and a removal, in one save
     (decision 156).
  6. Each address of a device that the read holds links to the query log with `?device=`. A
     subnet and a listening address have no link, because the query log filters by one address
     (decision 157).
  7. The form of a group edits its own blocked and allowed names in two text areas, one name on
     each line (decision 158).
  8. This point extends ADR-040.6. A refusal `group.<name>.<member>` of `clients.toml` marks the
     group of that name in the sent list. The server writes the name, and a name is unique in the
     list, so the console guesses nothing. A place, such as `client[1].subnets`, marks the entry at
     that place, as ADR-040.6 says. Every other refusal shows above the devices table.
- **Why not move the devices to `default` on the removal of their group:** the policy of those
  devices then changes in silence. **Why not a rename that rewrites the devices:** a group then has
  no stable name in the merge after a 409, and a pattern of `blocking.toml` that names the group
  breaks. **Why not a link by the device name:** a name changes, and the query log of old queries
  keeps the old name. **Why not a form for each name:** a group can hold 1000 names in each list.
- **Consequences:**
  - A save of `clients.toml` makes the next save of `blocking.toml` answer 409, and the merge
    keeps the edits, as between the three screens of ADR-040.
  - The server refuses a group that a pattern of `blocking.toml` still names. The question before
    the removal names the pattern where `GET /api/blocking` answers.
  - Most refusals of a device name only the list or the member today. They show above the table
    until the server names the place (`server-requests.md`).

## ADR-063: Response time shows percentiles of the whole range as bands (supersedes point 2 and the hour labels of ADR-060, point 5 superseded by ADR-089)

- **Context:** ADR-060 showed p50, p95 and p99 of the latest recorded hour, because percentiles
  of hours do not add up. On 2026-11-04 the maintainer asked to name that hour beside the title,
  and the slowest hour of the range under the figures, until the server gives percentiles of a
  range (decision 150). The server now has `GET /api/stats/latency`. Each hour keeps how many of
  its answers took each of 42 bands of time, and the bands of a range add up. So the answer gives
  the band that holds each percentile of the whole range. Every range of the overview ends now,
  so each range had the same latest hour, and a change of the range did not change the figures.
- **Decision:**
  1. Response time shows p50, p95 and p99 of the whole selected range, from
     `GET /api/stats/latency`. Beside the title, a gray line names the range, such as "Last 24
     hours". The latest hour and the line of the slowest hour go, because the chart of queries
     shows each hour (decision 179).
  2. Each figure is the upper edge of its band after "<", rounded up so that the sign stays true,
     such as "<1.8 ms" for the band from 1.33 ms to 1.78 ms. The last band, 10 s and more, shows
     "≥10 s". A figure has four signs at most, so the three figures fit their columns at 1280 px
     with the sidebar open and at 360 px (decision 184).
  3. Where the server left hours out, a note says so. Where `since` is later than the first hour of
     the range, the note names it: "The times count from 14:00 on" (decision 161). Else the note
     names no hour. The card has no note of `counting`, because an hour of a range that ends now is
     nearly always still being counted.
  4. Query activity names its range beside its title in the same way. Blocklists shows a current
     count, which the range does not change, and names no range (decision 185).
  5. The page reads the times only where the OpenAPI document has the route. A server without it
     keeps the card in its place with the waiting line (ADR-013).
- **Why not both edges, such as "1.4-1.8 ms":** two edges do not fit a column of about 80 px, and
  neither does a word, such as "under 1.8 ms". The page already shows "<0.1 ms" for a time under
  0.05 ms. **Why not the middle of the band:** it can be above the real time, and a figure must
  not claim more than the server knows.
- **Consequences:** The figures change with the range, and they agree with the query log of the
  same range. A figure can be up to about a third above the real time, and more where the
  rounding to four signs adds to it, such as "<0.2 ms" for an edge of 0.133 ms. The exact
  percentiles of each hour stay in `GET /api/stats/hourly`, and the console no longer shows them.

## ADR-064: A search box of the shell opens a page, a tab or a setting, and `?setting=` names the setting (extends ADR-045.9 and ADR-047.2)

- **Context:** The three settings pages hold about 120 settings on 11 tabs. On 2026-11-06, the
  maintainer asked for a search box like the one of the documentation site of shadcn. The box
  shows the setting or the place that matches, with its group where two places share a label, and
  a choice opens it. The maintainer chose Cmd+K on a Mac, Ctrl+K elsewhere, and a button in the
  top bar (decision 253). Zeus chose the `Dialog` and the `Combobox` of Base UI that the console
  has, with no new package (decision 254).
- **Decision:**
  1. The shell owns the box, in `components/shell/search-box.tsx`, so it shows on each page of
     the frame. It is a `Dialog` with an inline `Combobox`, and it does no filter of its own.
  2. The places are data of the core, in `lib/places/table.ts`: each page of `navigation`, Your
     account, the tabs of the settings pages, of Rules and of Your account, and each field of
     `FIELDS`. The labels are the keys that the pages show. The core cannot import a feature
     (ADR-048), so the table copies the tabs of Rules and Your account, and a test holds the copy
     to the features.
  3. `searchPlaces` in `lib/places/match.ts` ranks the places with a score per word of the query:
     the label and the key score high, the trail less, and the start of a word of the help least.
     The words can come in any order. A place matches only where each word matches.
  4. The box lists only the places that `canOpen` lets the role open, as the sidebar does.
     The shortcut does nothing while another dialog, question or drawer is open (decision 267),
     and the page behind the box gets the dim of a drawer, with no blur (decision 264).
  5. A move to a setting takes `?setting=<key>` in the address. The three settings routes read
     it, and the leave guard counts it as a view key. The form opens the tab of the setting,
     takes the key out of the address with `replace`, then scrolls the setting into view, focuses
     it, and marks its row for 1.6 seconds. The mark does not fade under `prefers-reduced-motion`.
- **Why not `cmdk`:** it is a new package, and the stack prefers what it has
  (`06-typescript-style.md`, "Dependencies"). Base UI has a combobox that renders its list inline, with the keyboard rules of a
  combobox of ARIA. **Why not the hash of the address:** the router scrolls to the hash before
  the tab of the setting shows, and the hash stays after the scroll. **Why not the state of the
  history:** a link of another page, such as a problem of the overview, cannot carry it, and the
  leave guard reads only the path and the query string.
- **Consequences:**
  - A new tab of a feature must join the copy of the table, or the test fails.
  - Another page can link to a setting with the same address.
  - The design is in `docs/01-foundation/09-search.md`.

## ADR-065: The help of a wide setting goes across the row, under the label and the input (supersedes in part point 2 of ADR-025 and its consequence on the help, superseded by ADR-067)

Note: ADR-067 supersedes this decision. The help now opens from a button beside the label.

- **Context:** ADR-025 put the help, the line of the limits and the error in the left column of
  a wide settings row, at most 26rem wide. On 2026-11-06, the maintainer saw that a long help,
  such as the help of "Cache size", wraps after about 55 characters into a tall block, while the
  space under the input stays empty (decision 274). The maintainer asked for the help to use the
  width of the row, under the label and the input. The label and the input stay on the first
  line.
- **Decision:** This decision supersedes the part of point 2 of ADR-025 that puts the help, the
  limits and the error in the left column. It also supersedes the consequence of ADR-025 that the
  help of a wide row wraps after about 60 characters. The rest of ADR-025 stays.
  1. When the form is 56rem wide or more, the row is a grid of two lines. The first line holds
     the label in the left column, at most 26rem wide, and the input in the right column. The
     second line holds the help, the line of the limits and the error, across both columns.
  2. The help stops at 64rem (`max-w-5xl`). At 1366 px with the sidebar open, the row is about
     63rem wide, so the help fills the whole row, as the picture of the maintainer shows. A line
     there holds about 155 characters of `text-sm`. On a wider screen, the help stops at 64rem,
     about 160 characters. Zeus chose this cap on 2026-11-06 while the maintainer was away
     (decision 277), for the review of the maintainer.
  3. Beside a tall input, such as a text area of a list, a list of tables or the choice of a
     conflict, the label stays at the top of the first line, and the help starts under the
     input.
  4. The order of the parts in the page stays the same: the label, the input, the help, the
     limits and the error. The help keeps its id, so `aria-describedby` of the input still
     names it.
  5. Under 56rem, each setting is one column, as before.
- **Why not the whole row with no cap:** at 1920 px, the row is about 98rem wide, and a line of
  the help of "Cache size" holds about 240 characters. The eye loses its place on the way back
  to the start of the next line. The cap changes nothing at 1366 px and keeps the lines of a wide
  screen near the length of 1366 px.
- **Why not a cap of 48rem:** the first version of this change stopped the help at 48rem, about
  120 characters. At 1366 px, the help then ended about a quarter of the row before its right
  edge, and the maintainer had asked for the width of the row.
- **Why not the help in the right column, under the input:** the help then starts at a different
  place on each row, after a short input or a tall one. The help under both columns starts at the
  left edge of the row, under its label, on every row.
- **Consequences:**
  - A row with a long help and a short input is much shorter. The help of "Cache size" takes 3
    lines at 1366 px, where it took 7.
  - The help of a row with a tall input starts under the input, lower than the label.
  - The forms of the drawers stay one column. A field of a list of tables, in its drawer, keeps
    its help under its input.

## ADR-066: The search box finds the zones of the server (extends ADR-064)

- **Context:** ADR-064 made the places of the search box data of the core: the pages, the tabs
  and the settings. The page of one zone was no place, because its id is data of the server. The
  maintainer chose to keep the task of the zones as places (decision 262). On 2026-11-06, while
  the maintainer was away, the lane chose the plain path, and Zeus logged it for the maintainer.
- **Decision:**
  1. The box reads `GET /api/zones` each time it opens. Each role can read it. The part of the box
     that reads it mounts only while the box is open, so the cache drops the list when the box
     closes, unless the Zones page holds it. A list in the cache serves as it is, with no new read.
  2. The query is `zonesQuery` of `lib/api/zones.ts`, in the core, because the shell cannot import
     a feature (ADR-048). The Zones page reads the same query, so one key holds one shape of
     answer.
  3. `zonePlaces` of `lib/places/table.ts` makes a place of kind `zone` for each zone: its name
     with no final dot, or "." for the root zone, the trail "Serve > Zones", and the address
     `/zones/<id>/`. It scores with the rules of the other places. A word of the query loses its
     final dot (decision 294).
  4. The groups keep a fixed order: Pages, Settings, Zones. The zones come last, so the list never
     moves the results above it when it comes in. The box shows each zone that matches, with no
     limit.
  5. While the first read runs, and after a failed read with no list, a line under the results
     says so. The pages and the settings still match. The box has no button to read again: the
     next open reads again.
- **Why not the groups by their best score:** the list comes in after the user starts to type, so
  the results under the highlight would move. **Why not a copy of the query in the shell:** two
  query functions under one key give two shapes of answer, and each page would read the other's.
- **Consequences:**
  - The Zones page and the box share one read where both are open.
  - A server with many zones gives a long list for a short query. The list scrolls.
  - The design is in `docs/01-foundation/09-search.md`, under "The zones".

## ADR-067: A short text goes under the label of a setting, and the whole help opens from a button beside it (supersedes ADR-065)

- **Context:** Decision 241 gave the help of each setting its context and an example, so most
  help texts are now three to six sentences long. ADR-065 put that help across the row, under the
  label and the input. On 2026-11-06, the maintainer found the rows still long, and asked for two
  changes (decision 318). The text under the label goes back to the left column, where it was
  before ADR-065, but it is one short sentence. The whole help, with its context and its example,
  opens in a popup from an info button beside the label.
- **Decision:** This decision supersedes ADR-065. Point 2 of ADR-025 holds again, with the short
  text in place of the help: the left column of a wide row holds the label, the short text, the
  line of the limits and the error.
  1. Each setting of `FIELDS` has a short text, `settingsFields.<file>.<key>.short`: one sentence
     of at most 16 words that says what the setting does. It holds no fact that the help does not
     hold. The help, `settingsFields.<file>.<key>.help`, does not change.
  2. The short text shows under the label, in place of the help. The order of the parts in the
     page is the label, the button, the input, the short text, the limits and the error. The
     input names the short text and the limits in `aria-describedby`, as it named the help
     before.
  3. An info button (`RiInformationLine`, 16 px, `muted-foreground`, a ghost button of 24 px)
     stands beside the label, outside the `<label>` element. A click on the label still focuses
     the input. The name of the button is "About" and the label, such as "About Cache size".
  4. The button opens a popover on a tap, a click, Enter or Space, as the popup of a donut legend
     does. A pointer that rests on it opens nothing, so a pointer that crosses a long form opens
     no popup (Zeus, review HP-A-002). The popup has the label as its title at 600 and the help in
     `text-sm`. It is 24rem wide, as the popup of a donut legend is, and never wider than the
     screen, so at 360 px it is the width of the screen less a margin. On a screen under 768 px,
     it opens above the button, and below it where the space above is too small, so it does not
     cover the input under the label. A popup taller than the screen scrolls inside. Escape, a
     click outside and a second click close it. After Escape, the focus goes back to the button.
  5. Where the help is that one sentence and the short text is the same, the row has no button,
     because the popup would say nothing more. On 2026-11-06 three settings were so:
     `quic_idle_timeout_seconds`, `api_client_header` and `refresh_hours`.
  6. The search box matches the short text and the help, one after the other, with the score of
     the help (ADR-064).
  7. The rows go back to the grid of ADR-025: the input spans both lines of the right column, and
     the left column is at most 26rem wide. The label stays at the top beside a tall input, as in
     point 3 of ADR-065. The label and its button share a line 24 px high, which starts 4 px lower
     beside an input, so the line meets the middle of the input. A switch, 18 px high, starts
     3 px lower, so its middle meets the middle of the line.
- **Why not the label as the trigger:** a click on a label must focus its input. A button of its
  own is reachable by the Tab key, and a screen reader hears its name.
- **Why not the help across the row, cut to its first sentence:** ADR-065 keeps a second line in
  each row, and a cut sentence can stop in the middle of a fact. A short text of its own is
  written to stand alone.
- **Why not a link "More" under the short text:** it puts one more line in each row, and its name
  says nothing to a screen reader without the label.
- **Consequences:**
  - A row is about as tall as its input again. At 1366 px, the row of "Cache size" is 97 px high,
    where it was 147 px with ADR-065.
  - The context and the example of a setting take one more step: a tap, a click or a key on the
    button.
  - `CodeTip` stays a short gloss of a code, at most 20rem wide (`max-w-xs`), and still opens on
    a pointer that rests on it.
  - The members of a list of tables keep their help under their input, in their drawer, with no
    short text.
  - A new setting needs a short text, or the words test fails.

## ADR-068: On a wide screen, the sidebar folds to a rail of icons (supersedes the consequence of ADR-061 on a sidebar with icons only)

- **Context:** On 2026-11-01 the maintainer chose the inset sidebar of shadcn, which hid fully on a
  wide screen (`collapsible="offcanvas"`). A hidden sidebar left no way to open a page with one
  click. On 2026-11-06 the maintainer asked for the fold to icons of the shadcn sidebar
  (decision 319).
- **Decision:**
  1. The sidebar stays inset, and folds with `collapsible="icon"` of the primitive. The rail is
     3rem wide.
  2. The rail shows the Tadoru mark, the icon of each page, the icon of "Help" and the first
     letter of the user. Each page and "Help" give their name in a tooltip, on a hover and on a
     focus. The group labels fade out and the version line hides.
  3. The button of the top bar and Ctrl+B or Cmd+B fold and open it, as before. The button is
     named "Sidebar", and `aria-expanded` gives its state. The phone keeps its sheet.
  4. The choice stays in the cookie `sidebar_state` that the primitive writes, as the hidden
     state did. It is a choice of the browser, not a secret (ADR-003), and the console keeps no
     copy of its own in `localStorage`.
- **Why not a key of the console in `localStorage`:** the primitive writes its cookie on each
  toggle anyway, and a second store could disagree with it.
- **Consequences:**
  - The rail stays on the screen, so it is not `inert`, and Ctrl+B moves no focus.
  - The cookie lasts 7 days after the last toggle, as the primitive sets it. After that, the
    sidebar opens in full again.
  - The design is in `docs/01-foundation/01-shell.md`, under "The layout".

## ADR-069: Three writes of `blocking.toml` use their own routes after a review in the drawer, and the field Blocking goes on the Blocking settings page (an exception to ADR-008 for three routes, extends ADR-016, ADR-036, ADR-040 and ADR-049, point 3 amended by ADR-072, points 2 and 4 extended by ADR-075)

- **Context:** Server feature 11.02 adds three routes that change `blocking.toml` with a revision of
  their own. `PUT /api/blocking/sources/{id}/list` uploads a list file and adds its source.
  `DELETE /api/blocking/sources/{id}/list` removes an uploaded list and its file.
  `POST /api/blocking/import` adds the names or the patterns of a file to the own entries. None of
  them goes through `PATCH`, and none has a dry run. ADR-008 says that configuration changes in
  forms with `PATCH` alone. ADR-016 says that every save goes through a review list. ADR-040.2 says
  that each screen changes the file through one draft of its own. ADR-036 says that the review
  checks a change with the server before its save. Server ADR-337 makes a list file configuration,
  so these routes change configuration. Server 11.02 also adds the setting `enabled` of
  `blocking.toml`. The phase file of 07 put its field on the Blocklists page. ADR-040.1 puts every
  single setting of the file on the Blocking settings page. On 2026-11-07 the maintainer settled the
  questions of `docs/07-parity/03-blocklists.md` (decisions 365 to 367, 372 and 381) and asked for
  this record (decision 370).
- **Decision:** This decision is an exception to ADR-008 for three routes alone, and extends
  ADR-016, ADR-036, ADR-040 and ADR-049. Every other change of configuration keeps the form, the
  `PATCH` and the review list.
  1. Three writes send their own routes, not a `PATCH`: the upload of a list file, the delete of an
     uploaded list, and the import of a file into the Rules page. Each makes one revision, which
     History lists and rolls back, also where it sends the text that runs, because each sends a key.
     A TOML editor stays refused.
  2. A review in the drawer comes before each write, as ADR-016 asks of a save (decision 381). It
     takes the place of the form, as ADR-049.5 says. The delete has no form, so its review opens the
     drawer by itself, as a review from a save bar does. That delete review takes the place of the
     question dialog of ADR-049.6 for this one write. The review has the order of `ListsReview` of
     `components/forms/list-parts.tsx`: a refusal of the server, the line of an unknown or a stale
     outcome in `ochre`, then the change in a bordered list. The change is a line in the form of the
     lines of `settings.list`. The facts of the write come under it, each with its label. It names
     the list and its action, and every member that the write changes. For an upload it names the
     file and its size, and for an import the counts that the page can tell. Its button names the
     write, such as "Upload and save", and "Back" goes back to the form. The server has no dry run
     of these routes, so the review shows no line about a check (ADR-036.6). The server checks the
     write itself. The core holds the parts that both pages use: `lib/drafts/write.ts` and
     `components/forms/write-review.tsx` (ADR-048.3).
  3. Each write goes through `sendGuarded`, with the tag of the read in `If-Match` and a key. Its
     key stays only while the outcome is unknown: a `503 still-writing`, a network problem, the
     deadline, or a `409 unfinished`. Every other answer settles the key, also a refusal that
     ADR-023.5 counts as `failed`. The server records each keyed refusal of these routes under its
     key. The pending identity of the key covers what the server names the command by. For the
     upload, that is the id of the path, `action` and `accept` with the body. For the delete, it is
     the id, and for the import, `into` with the body. A change of any of them gives a new key
     (decision 372). The pending key lives on the page, not in the drawer, so a close of the drawer
     keeps it. While a pending key covers an id, the check of a taken name skips that id, so the
     resend gets the first outcome.
  4. Each of the three waits while the draft of its page holds a change, while a save of that page
     runs, and, on the Blocklists page, while "Refresh all" runs. A line names the cause, one line
     for each, and the button of the write is off (decision 366). The draft keeps its own save,
     review and dry run, as ADR-040 and ADR-036 say.
  5. A change of another session can still land while the draft holds a change. The newer revision
     can add an uploaded list that the draft does not hold. The conflict of ADR-042 then says so,
     and says that "Keep your list" removes the list and leaves its file.
  6. An uploaded list is a source whose `path` is `blocklists/<id>.txt`, after each `./` step is
     taken out, as `list_path()` of the server reads it. Its row has "Delete", whose review names
     the list, and no "Remove". Its form keeps "Where the list is" and the path read-only. So the
     draft never leaves its file behind (decision 367).
  7. The setting `enabled` is a field "Blocking" of the Blocking settings page, in a first section
     of the tab Answers, saved through its draft and its review as ADR-040.1 says. While it is off,
     the Blocklists page shows a line with a link to the field. The switch of the top bar then says
     that `blocking.toml` keeps blocking off, and offers no timed choice (decision 365). The switch
     keeps its route and its poll of ADR-020.
- **Options rejected:**
  - The three writes with no review, each sent from its form at once. It breaks ADR-016, and the
    console then has two looks of a save (decision 381).
  - The three routes left out of the console. The exit criterion of phase 07 for the upload is then
    not met, and gap C10 stays open in the console.
  - The upload and the import join the draft, and "Save changes" sends them. A save is then several
    requests that can fail half way, against one revision for each write.
  - The three writes run while the draft holds a change, and the draft merges after them. Where the
    draft changed the same list, "Keep your list" drops the uploaded source and leaves its file.
  - "Remove" through the draft for an uploaded list, with a delete of the files that no source
    reads. No route lists such files, so the console cannot find them.
  - The field "Blocking" in the draft of the Blocklists page. It needs a single setting in a draft
    of lists, and it waits for "Review and save" beside "Refresh", which acts at once.
  - The key rule of ADR-023.10 for these routes. It keeps the key after a `failed` refusal, and the
    server then replays that refusal after the user fixed its cause.
- **Consequences:**
  - The hard rule of `tadoru-console/AGENTS.md`, "Configuration is edited in forms with `PATCH`,
    never as TOML text (ADR-008)", names the three routes of this ADR.
  - A user with unsaved edits saves or discards them before an upload, a delete or an import.
  - The rollback of History stays a question of ADR-049.6. It changes no list and no file that a
    review of this kind can name, and ADR-039 already shows what it changes.
  - The review of a write shows no check of the server. A refusal shows under the review, with the
    words of the server.
  - An upload of the file that runs, and an import that adds nothing, still make a revision.
  - Item 3 of `docs/07-parity/00-phase.md` names the field "Blocking" on the Blocking settings page.
  - The design is in `docs/07-parity/03-blocklists.md`.

## ADR-070: A picker of a catalog of the server is a view of the form drawer, and a form that it fills is a second view of the same drawer (extends ADR-049 and ADR-050)

- **Context:** Phase 07 adds two pickers of a catalog that is built into the server. "Add a public
  forwarder" fills the forwarders field and "Servers" of a forward by name
  (`docs/07-parity/02-forwarders.md`). "Add a known list" fills the form of a new blocklist source
  (`docs/07-parity/03-blocklists.md`). ADR-049.7 and ADR-050 say that a form does not open another
  form. A panel hides while its form shows, and shows again after it. On 2026-11-07 the console team
  agreed one form for both pickers, and the maintainer asked for this record (decision 370).
- **Decision:** This decision extends ADR-049 and ADR-050.
  1. The form of a picker. It opens in the form drawer (ADR-049), with a title and a line that says
     what it does. It has no `<form>` element, so Enter in its search sends nothing. A search box
     filters the rows in the browser, with no request, and ignores case and accents. A search that
     hides the picked row clears the pick. The rows are one radio group in the order of the server,
     each with its name and one fact after a label. The part of the picked row comes after the
     group, outside it, with a label for each value. A link opens in a new tab with
     `rel="noopener noreferrer"`, and only where `URL` reads it with the protocol `https:`. The
     footer gives Cancel, or "Back" where the picker is the second view. Its action says what it
     uses, such as "Use this forwarder" or "Use this list". The picker reads its catalog only while
     it is open, and does not poll. It has four states. It shows three gray rows while it loads, a
     line for an empty catalog, and a line for a search with no match. A failed read shows a line in
     `crimson`, the words of the server and "Try again" in one `role="alert"`.
  2. A picker that opens first, from a button of a page or of a field, holds no text that the user
     typed except its search. So Cancel, Escape, a click outside, the close button and a swipe close
     it at once, with no "Discard changes". The focus goes back to the button that opened it.
  3. A picker and a form never share a screen as two drawers. Where one leads to the other, they are
     two views of the one drawer, as the review takes the place of a form (ADR-049.5). The view that
     opens second takes the place of the first. In the second view, "Back", Escape, a click outside,
     the close button and a swipe go back to the first view and hold the drawer. `FormLink` of
     `components/forms/form-drawer.tsx` gives this as `onBack`. `closeStep` and `cancelStep` of
     `lib/form-close.ts` give the step `back`. The back gesture of Android cannot be held, so it
     closes the drawer at once.
     - Where the back loses what the user typed in the second view, that view also gives
       `backLoses`. Then the first close of an edited view arms the button, as ADR-049.4 asks. The
       second step of `closeStep` and of `cancelStep` gives `back`, never `discard`. The armed
       button has its own words (ADR-054), because it goes back and does not close: "Discard and go
       back", with the line "Click again to go back without your changes.".
     - A forward by name: the entry form is the first view, and the picker the second. "Use this
       forwarder" fills "Servers" and goes back to the form, which keeps its inputs. The picker
       gives no `backLoses`, so each close goes back at once.
     - A known list: the picker is the first view, and the form of a new source the second. "Use
       this list" shows the form with the values of the row. "Done" puts the entry in the draft,
       clears the pick, and shows the picker again, as ADR-050 says of a panel after its form. A
       back keeps the pick and the search.
     - The focus. After a back, it goes to the button that opened the second view, as ADR-050 says.
       After "Done" of a known list, it goes to the search box of the picker. That is an exception
       to ADR-050: the pick is clear, so the button "Use this list" does nothing until the next
       pick.
  4. Each feature keeps its own picker, its words and its pure rules (ADR-048). The core holds only
     `onBack`, `backLoses` and the step `back`.
- **Options rejected:**
  - A form drawer of the form over the drawer of the picker. It is the stack that ADR-050 rejected.
  - A picker that closes after "Done" of the form it filled. ADR-050 shows a panel again after its
    form, and a user who adds several known lists then opens the picker again for each.
  - One shared picker component for both catalogs. The two catalogs have other facts and other
    actions, and a feature imports no other feature (ADR-048).
- **Consequences:**
  - A later picker of a catalog follows this form, and its feature file cites this ADR.
  - `closeStep` gains the step `back` with task 3 of `02-forwarders.md`, and the flag `backLoses`
    with task 4 of `03-blocklists.md`.

## ADR-071: The server builds the console from `console/`, and the console has no release of its own (supersedes the release of ADR-004)

- **Context:** The server and the console are one repository since decision 461 of the maintainer.
  ADR-004 had this repository publish each release as a zip file with its SHA-256, and the server
  pinned that digest. Server ADR-351 now builds the console from `console/` and embeds `out/`, so
  the server no longer reads a zip.
- **Decision:** The console has no release of its own (decision 465). `pnpm release`,
  `scripts/release.ts`, its test and the release workflow go. `pnpm build` still writes `out/` and
  `out/csp-hashes.json`, and the server checks both as it builds (server ADR-351). The two
  listeners of ADR-004 stay.
- **Consequences:**
  - A console change reaches the server in the same commit, with no release and no pin.
  - `script-src` of `csp-hashes.json` must stay empty, because the server refuses a script hash.
  - No workflow builds the console two times to show that the build is reproducible. The build of
    the server prints a digest of `out/`. Two local builds of one tree gave one digest, but no
    gate holds it (server ADR-351). A build in the image gave another digest than a local one,
    because Tailwind scans `tests/`, `docs/` and `manual/`, which the image leaves out. A task of
    `01-foundation/06-single-page-app.md` names the sources of Tailwind.

## ADR-072: A `500` of the upload of a list file is an unknown outcome, and the resend keeps the tag of its first try (amends point 3 of ADR-069)

- **Context:** ADR-069.3 keeps the key of a write only after a `503 still-writing`, a network
  problem, the deadline or a `409 unfinished`. `PUT /api/blocking/sources/{id}/list` also answers
  `500` where the thread of its write did not end. That answer says that the outcome of the command
  is not known, and asks for a resend with the same key. It names the command in its `detail`
  alone, and its other `500`, where nothing was submitted, has the same type
  (`/problems/internal`). A review of task 5c of `docs/07-parity/03-blocklists.md` also found that
  the resend after an unknown outcome sent the tag of the newest read. Another session can upload
  a list of the same name in between, and the resend could then write over it (UP-A-001). Zeus
  decided the `500` as decision 510.
- **Decision:**
  1. Every `500` of the upload is an unknown outcome. The page keeps the key and shows the line of
     an unknown outcome with "Read again". The console reads no name from `detail` (ADR-040.6), so
     it cannot tell the two `500` apart. The other one recorded nothing, so the resend with the same
     key is a new try.
  2. The pending write of the upload keeps the tag of its first try with its key. The resend of the
     same request sends both. The server then gives the first outcome, or `409 stale-revision`
     where the first try did not land and the configuration moved. So a resend never writes over a
     list that another change added.
- **Options rejected:**
  - A `500` as a refusal that settles the key. A write that landed would then need a new key, and
    the next click could write a second revision.
  - The tag of the newest read on the resend. It can turn the resend into a new version of a list
    that another session uploaded.
- **Consequences:**
  - `uploadOutcome` and `nextSend` of `features/blocklists/upload.ts` hold the two rules. The delete
    and the import of ADR-069 take the same rules when they land.
  - A server that names the command in a member of the problem would let the console tell the two
    `500` apart. `docs/99-reference/server-requests.md` lists it.

## ADR-073: The server log pages and polls as the query log does, and a restart of the server shows a note (extends ADR-009 and ADR-053, amends point 11 of ADR-046 and point 6 of ADR-053)

- **Context:** Server feature 11.04 serves `GET /api/logs`: the ring of the recent lines of the
  server log, newest first, by level and by time, with the cursors `before` and `after`. A cursor
  of another run of the server gives the newest lines, with `reset`. A restart empties the ring.
  ADR-053 pages the query log. Its point 6 ends the walk on a refused cursor with no message.
  ADR-046.11 makes the count of new rows of the query log the one read of a poll that goes around
  a query function. The design is in `docs/07-parity/05-server-log.md`. The maintainer took each
  option that the design recommended (decision 533).
- **Decision:**
  1. The Server log page shows one page of lines, newest first, with "Newer", "Older" and "Back to
     newest", as points 1 to 5 of ADR-053 say. A page holds 100, 200 or 500 lines, and 200 by
     default.
  2. The page polls every 15 seconds while the tab is visible (ADR-009). At the top of the newest
     page, the poll reads that page again through its query. Elsewhere, the poll counts the new
     lines with `after`, from the cursor that the count before gave, until the count fills a page.
  3. That count is a second read of a poll that goes around a query function, beside the count of
     the query log (amends ADR-046.11).
  4. A `reset` on a page with a cursor or on a count ends the walk, as ADR-053.6 does: the pages
     with a cursor go with no read, and the newest page reads again. Unlike ADR-053.6, a note says
     that the server started again, because the lines from before the start are gone (amends
     ADR-053.6). A new read of the newest page whose newest `seq` is below the one that the page
     held gives the same note.
  5. The console never filters the loaded lines in the browser (ADR-015.2).
- **Options rejected:**
  - A list that grows under "Load older lines". It grows with each click, and the maintainer
    asked for pages in the query log.
  - New lines of `after` added on top of the newest page. A cursor is opaque, so the console cannot
    make the `older` of a page that it cut to its size.
  - A poll every 5 seconds. It needs more reads of a route that runs two reads at a time for the
    whole server.
- **Consequences:**
  - The page does not use `gap`: no line is missing between two pages that it shows, and a line
    that left the ring is gone from every page.
  - A new run of the server that already passed the old `seq` before the next poll gives no note.
    Its lines show on top as new lines. A new newest page with no line gives no note either, such
    as a new run that wrote no line at the level of Error or Warning yet. The console reads a
    cursor as opaque, so it cannot tell that run from the old one.
  - The walk and the pager of the query log move to the core, so both pages use them (ADR-048).

## ADR-074: A replace of a set rides on its adds, and the comment and the expiry time of a record ride on its change (extends points 1 and 4 of ADR-038)

- **Context:** Server feature 11.01 gives `POST /api/zones/{id}/records` the lists `replace` and
  `notes`. A replace removes each served record of a set that no line of the request names. A
  note sets the comment and the expiry time of a record that the request leaves in the zone. A
  note is no line that keeps a record. A record that the request adds has no notes unless a note
  names it. An edit of data is a removal and an add (ADR-038.4). So the new line loses the comment
  and the expiry time of the old record. The reader of a zone file keeps a comment that the API
  refuses, such as one with a tab. The maintainer kept the seven options of the design in
  `docs/06-serve/05-replace-and-notes.md` (decision 533).
- **Decision:**
  1. "Replace the records of this name and type" is a box of "Add record" alone. A replace in the
     draft always has an add of its set from "Add record". When the last such add goes, the
     replace goes too, so an "Undo" never leaves a replace that removes a whole set. An edit of a
     row keeps no replace. A replace and its add are two changes, because each has its own "Undo".
  2. The review lists the loaded records that a replace removes. Where the set can run on to a
     page that is not loaded, a line says that those records leave too, and the save goes.
  3. The comment and the expiry time of a record ride on the change that names the record: an
     add, an edit, a turn off or a turn on. A change of them alone is a change of its own of the
     row, and it counts as one change. A new change of a row takes them over, and a removal drops
     them. "Undo" of the row drops them with its change.
  4. An edit of data carries the comment and the expiry time of the old record to the new line,
     with a note. The dialog judges each carried value as the API judges a new one. A value that the
     API refuses stops "Add to changes" with its error. A value that the user did not touch
     goes as the read gave it, to the second, never as the text of the field.
  5. A replace drops a change of the comment of a row that leaves, and the review says so. A row
     that leaves takes no new comment.
  6. A record that is off gets "Edit comment" in its menu, which changes its comment and nothing
     else. An "Edit" of an off record stays out, as ADR-038.4 says.
  7. The comment and the expiry time show only from the release that reads them (ADR-007). The
     field that sets an expiry time waits for the release where the server removes a record at
     its time.
- **Options rejected:**
  - A replace box in "Edit". An edit of one record then removes its neighbors.
  - A save that waits until every page of the records is loaded. A zone of 50,000 records then
    takes 50 reads before each save.
  - A list of notes beside the edits. A comment and then a removal, or a second edit of the data,
    then sends a note that the server refuses as `absent`.
  - The field of an expiry time before the sweep, with a help that says that nothing is removed
    yet. The field then promises a removal that does not happen.
- **Consequences:**
  - `RecordsDraft` gains `replaces`, and `RecordEdit` gains `notes` on its changes and the kind
    `notes`. `changeBody` sends `replace` and `notes` after `set_ttl`, and an edit of data with its
    carry takes three lines of the 1,000 of a request.
  - Until the console carries them, an "Edit" of the data of a record drops its comment and its
    expiry time. `manual/zones.md` says so.

## ADR-075: The import of records into a zone is a write of its own route, after a review in the drawer (an exception to point 1 of ADR-038, extends ADR-049 and points 2 and 4 of ADR-069)

- **Context:** Server feature 11.01 (task 24) adds `POST /api/zones/{id}/records/import`. It merges
  the records of a zone file into a zone as one change of the journal. It takes a key, and the
  version of the records in `If-Match`. With the query `replace`, each name and type of the file ends as
  the file states it. ADR-038 sends every change of the records as one draft, and the route of the
  draft takes lines, not a file. ADR-069 gives a write of its own route a review in the drawer, but
  it covers three writes of `blocking.toml` alone. The route has no dry run. The design is in
  `docs/06-serve/02-zone-files-and-stubs.md`, under "Import records into a zone" (decision 556).
- **Decision:**
  1. "Import records from a file" is an item of the menu of the page of one zone, for a zone that
     can take a change of its records. It sends its own route, not the draft.
  2. A review in the drawer comes before the send, as ADR-069.2 says, through `WriteReview`. It
     names the file, the choice of the replace, and the count and the serial of the zone. It does
     not list the records of the file, because only the server reads a zone file.
  3. The import waits while the draft of the records holds a change, while its save runs, and
     while the records read or their read failed, as ADR-069.4 says. A line names the cause. An
     import with no tag of the records cannot send, as ADR-038.2 says of a draft.
  4. The key follows the rule of a change of records (ADR-038), not ADR-069.3. The server keeps a
     refusal of the zone under its key. A refusal of the file alone, and an answer that the server
     keeps nowhere, keep nothing. After those, and after no answer, the key stays. A resend of the
     same request keeps the tag of its first try, as ADR-072 says. The page keeps the key, not the
     drawer, with a digest of the text in place of the text: its SHA-256, or a 64-bit FNV-1a where
     the browser has no `crypto.subtle`. It keeps one pending import for each file and box until
     its outcome is known. After no answer, a close of the drawer keeps the key, and so does a send
     of another file.
- **Options rejected:**
  - The records of the file as adds in the draft, sent by "Save changes". The console then needs a
    reader of zone files, with `$TTL`, `$ORIGIN`, parentheses and escapes, and the server owns that
    reader. The draft also takes 1,000 lines a request, and a file takes 10,000 records.
  - A list of the records of the file in the review, from a reader in the console. A reader that
    differs from the server shows records that the server does not add.
  - The import with no review. It breaks ADR-016, and the Replace panel and the import then look
    like two kinds of save.
  - The import beside the draft, with the draft sent after it. The save of the draft then gets a
    409 `version-moved`, and its review of the records that a replace removes is stale.
  - A button in the header. The header already holds three buttons, and a fourth wraps it at 360 px.
- **Consequences:**
  - `zoneMenu` gains `importRecords`, and `lib/api/zones.ts` gains `importRecords`.
  - `recordsPendingAfter` takes the type of its pending send as a parameter, so the draft and the import
    share it.
  - The import makes no revision, so its toast has no link to History. The toast of the draft has
    none either.

## ADR-076: A choice from a closed list is a Combobox, never a native select

- **Context:** The forms and the filters of the console picked from a closed list with the native
  `select` of `components/ui/native-select.tsx`: the role of an account, a level of the server
  log, the type of a record, a word of a setting, the size of a page and others, 19 places in 16
  files outside the query log. The browser draws the list of a native select. So its list does not follow the theme, a
  value in the monospace font of the design system shows in the font of the system, and a long
  list, such as the record types, has no search. The query log already picks a device in a
  Combobox. On 2026-11-14 the maintainer chose that every native select of the console becomes a
  shadcn Combobox (decision 620).
- **Decision:**
  1. A choice from a closed list is `ChoiceBox` of `components/forms/choice-box.tsx`. No page and
     no component draws `NativeSelect` or a `select` element. `tests/components/choice-box.test.ts`
     holds it.
  2. `ChoiceBox` is the shadcn Combobox in the pattern "Popup" of its docs: an outline button
     shows the choice, and the search box is inside the list that opens. Every box has its search
     box, also a box of two choices. The Base UI docs say to use a Select, not a Combobox, where no
     input shows, and the console does not use a second part for short lists.
  3. The box keeps the keys of a select. A click, Enter, Space or an arrow key on the button opens
     the list, and its search box takes the focus. A text narrows the list and marks its first
     choice, and Enter picks it. A letter on the closed button picks the next choice that starts
     with it. Escape closes the list and gives the focus back to the button.
  4. The box keeps the value of a form as a string, as the select did. A value that no choice
     holds shows the placeholder of the caller, such as "Not set" or "Pick one", which is not a
     choice of the list. A choice that is a name, a key or a record type takes the monospace font.
  5. The button is as wide as the longest choice, as a select is, and the list is as wide as the
     button, at least 12rem, and never wider than the screen.
- **Options rejected:**
  - The shadcn Select for a list of two or three choices. Two parts for one job look and work in
    two ways, and the maintainer asked for the Combobox.
  - The search box as the field itself, as the device of the query log has it. A field that the
    user can type in suggests a free text, and its words go back to the choice on a blur. The
    button keeps the look of the field that the select had.
  - A wrapper for each feature. One part gives one set of keys and one look.
- **Consequences:**
  - The form drawer gives its first focus to a choice box too, as it did to a select.
  - `forms.choice.search`, `forms.choice.searchOf` and `forms.choice.none` are the words of every
    box. The list and its search box take the name of the field, so a screen reader names them.

## ADR-077: The search box matches a word fuzzily with fuzzysort, after the rules of the words (extends point 3 of ADR-064)

- **Context:** The search box of the shell matches a word of the query at the start of a word of
  the label, inside the label, in the key, the trail or the help (ADR-064, ADR-067). So "sl" found
  no "Server log", because no word of it starts with "sl". On 2026-11-16 the maintainer asked for
  [fuzzysort](https://github.com/farzher/fuzzysort), so that "sl" finds "Server log" (decision
  684). The console had no fuzzy match, and `06-typescript-style.md` asks for a reason for each
  new package.
- **Decision:**
  1. `fuzzysort` 4 is a dependency of the console. `lib/places/match.ts` imports `prepare` and
     `single` of it, and no other file does.
  2. The rules of the words stay as they are. A word that no rule matches gets the score of
     `single` in the label and in the key, from 0 to 1. A score under 0.5 is no match. The help and
     the trail do not match fuzzily.
  3. In each group, the places that the rules match come first, by their score. Then come at most
     ten places where a word matched only fuzzily, by their score. A tie keeps the order of the
     table. `docs/01-foundation/09-search.md` gives the counts behind 0.5 and ten.
- **Why fuzzysort:** the maintainer named it. It ranks a match at the starts of words and a run of
  letters above letters that hide inside words, which is the line between "sl" in "Server log"
  (0.72) and "sl" in "Resolving" (0.35). It has no dependency of its own. Its license is MIT. Its
  code that the build keeps adds 8,985 bytes to `out/assets/index-*.js`, 4,022 bytes with gzip.
  It runs in the browser on the strings that it gets, with no network, no storage and no timer
  for `single`. It is an ES module, so the tests of Node load it with no build step.
- **Why version 4:** it is the current major version and an ES module, and it removes Latin
  accents, as `fold` does. Its score runs from 0 to 1, as in version 3, with 1 for the whole text.
  `shadcn` brings version 3.1.0 for its command line, which the build does not hold.
- **Options rejected:**
  - fuzzysort in place of the rules. It cannot score the help by the starts of its words, the key
    typed whole, or a zone with its final dot, which ADR-067 and decision 294 hold.
  - `go` of fuzzysort for the limit. Its heap does not keep the order of the table for a tie.
  - A threshold of 0.3, which would find "fwd" in "Forwarders". It also adds about 45 places for
    "sl", such as "Resolving", because most labels hold two letters in some order.
  - A limit for all groups together. A zone that matches fuzzily could then push out a page.
- **Consequences:**
  - The box finds more places for a short query. The matches of the rules keep their rank.
  - `prepare` makes a target of fuzzysort with no cache, so the cache of fuzzysort holds only
    the queries, at most 512 of them.

## ADR-078: A seventh gray, `category-6`, for the donut of transports, with DoH3 as its own part (extends ADR-060)

- **Context:** Server 11.05 task 21 gives DNS over HTTPS on HTTP/3 its own transport, `h3`, and
  `HourTransports` of `GET /api/stats/hourly` gains the required field `h3`. The donut of
  transports then has six parts and Other: UDP, TCP, DoT, DoH, DoH3 and DoQ. ADR-060 gives five
  shades and the gray of Other, so one part has no shade. On 2026-11-17 decision 700 chose a new
  token, in place of a shade that two parts share or a pattern.
- **Decision:**
  1. A token `--category-6` in `app/globals.css`, `#d3d3d3` in the light theme and `#434343` in
     the dark theme, with `--color-category-6` for Tailwind. It sits between `category-5` and
     `category-other`, so the ramp still grows lighter in the light theme and darker in the dark
     theme, in the order of the ring.
  2. The transports keep one order on the ring: UDP, TCP, DoT, DoH, DoH3, DoQ and Other. DoH3
     follows DoH, so the two parts of DNS over HTTPS stand side by side. DoH3 takes `category-5`,
     and DoQ moves from `category-5` to `category-6`.
  3. Only the donut of transports takes `category-6`. The record types, the response codes and the
     sources keep the tokens of ADR-059 and ADR-060.
- **Contrast** (WCAG ratios; the donut stands on the page background, white in the light theme
  and `oklch(0.145 0 0)`, about `#0a0a0a`, in the dark theme):

  | Pair                                      | Light | Dark |
  | ----------------------------------------- | ----- | ---- |
  | `category-6` and the background           | 1.50  | 2.00 |
  | `category-5` and `category-6`             | 1.12  | 1.23 |
  | `category-6` and `category-other`         | 1.11  | 1.24 |
  | `category-other` and the background       | 1.35  | 1.61 |
  | `category-5` and `category-other`, before | 1.24  | 1.52 |

  The closest pair before was `category-5` and `category-other`. The new neighbors, 1.12 and 1.11
  in the light theme and 1.23 and 1.24 in the dark theme, are closer than any pair before.
  Decision 700 accepts this, because the legend, the numbers, the tips and the gaps of the ring
  name each part, as ADR-060 says. The new shade stands further from the background than the
  gray of Other.

- **Options rejected:**
  - DoH3 in the shade of DoH. Two parts side by side would then differ by their gap alone.
  - A pattern on one part. The page has no pattern, and the design system gives none.
  - DoH3 after DoQ, so that DoQ keeps its shade. The two parts of DNS over HTTPS would then stand
    apart in the legend and on the ring.
  - A new spacing of the whole ramp. It changes the shades of the record types and the response
    codes too, which gain no part.
- **Consequences:** DoQ is a step lighter in the light theme and a step darker in the dark theme
  than before. A further transport needs a further shade, or goes to Other.

## ADR-079: The DNS client keeps nothing of a query outside the state of its page (an exception to point 2 of ADR-047)

- **Context:** Server feature 11.03 adds `POST /api/dns-client` for an operator and an
  administrator. The `200` answer shows the host name, the name of the certificate and the path
  of a DoH server as the user wrote them, and a DoH path can hold a token. Every other page keeps
  its view in the query string (ADR-047.2), reads through a query key, and can show a toast. Any of
  these would keep the text of a server in the history of the browser, in the cache of queries or
  on the screen after the page. On 2026-11-17 decision 727 accepted the design of
  `docs/07-parity/04-tools.md`.
- **Decision:**
  1. The page `/tools/dns-client/` has no query string, and no link leads into it with a server.
     The form and the answer live in the state of the page alone. A move away, a reload and a log
     out lose them.
  2. The ask is a mutation of TanStack Query with `gcTime` 0, not a query, so no part of it is in
     a query key, and the cache drops it as soon as the page goes.
  3. The page makes no toast and no `console` call, and writes no storage. "Server" has
     `autoComplete="off"`. A source scan of `features/dns-client/` in its words test holds these
     rules.
  4. The page is in the sidebar for an operator and an administrator alone, as the route takes
     those two roles. A viewer who opens its path sees that it is closed, as on the Server log.
- **Options rejected:**
  - The fields in the query string, as on Search lists. A link and a reload would show the
    answer, but the address of a DoH server with its token would go into the history.
  - A query with the body in its key, as other reads have. The cache of queries would then hold
    the text of the server.
  - The name and the type alone in the query string. It is a later option (decision 727, item 13),
    for a link from another page.
- **Consequences:** Back from another page shows an empty form. "Add to a zone" hands on the line
  for a zone of each record that the user picks, and nothing of the server (task 7b).

## ADR-080: "Add to a zone" hands the picked lines to the page of the zone, which adds them to its draft (extends ADR-038 and ADR-048)

- **Context:** The DNS client shows the records of a reply, and server feature 11.03 gives each
  record that a zone can hold its `zone_line`, the line of `add` of `POST /api/zones/{id}/records`.
  The page of a zone already sends a change of records with its key, `If-Match` and a refusal per
  line (ADR-038). A feature imports no other feature (ADR-048.3), and the DNS client keeps nothing
  of a query in the address (ADR-079). On 2026-11-17 decision 727, item 11, chose this design.
- **Decision:**
  1. "Add to a zone" in the heading of "Records" opens a form drawer. It offers each record that
     has `zone_line`, with the records of "Answer" picked, and the zones that can take a change of
     their records (`canChangeRecords` of `lib/zone-rights.ts`). Until the user picks a zone, the
     field takes the zone with the longest name that holds every picked name. Each record with
     `not_addable` shows under the field with its reason.
  2. The drawer sends nothing. It hands `{ zone, lines }`, the id of the zone and the `zone_line`
     of each picked record, to `RecordsHandoff` of `contexts/records-handoff.tsx`, and opens
     `/zones/<id>/`. The context holds the lines in memory alone, for the session that handed
     them: a log out, or another account, drops them (`forOwner` of `lib/records-handoff.ts`).
     The words test holds the type `RecordsHanded` of that file to those two fields.
  3. The page of the zone takes the lines once, after its zone loaded, where the role can change
     its records (`handoffStep` of `lib/records-handoff.ts`), as adds of its draft (`withAdds` of
     `features/zones/records-draft.ts`). They show under "New records", and the user reviews and
     saves them as any change of the records. A line that the draft holds already comes once. A
     zone that is frozen, off or of another kind, or a role that cannot change records, takes no
     line, and a gray line over the records says why. Either way the context lets the lines go,
     and a newer hand-over stays.
- **Options rejected:**
  - The drawer sends the record change itself. The DNS client would need a copy of the rules of the
    key, of `If-Match` and of the refusals of the page of a zone.
  - The lines in the query string of the page of the zone. The address would hold records of the
    reply, and a reload would add them again.
- **Consequences:** The lines keep the TTL of the reply. A move to the zone page with the leave
  guard, a refusal such as `outside-zone`, and the save itself work as on the page of the zone. A
  log out drops lines that no page took, also for the same account when it logs in again.

## ADR-081: A field of free text with suggestions is an Autocomplete of Base UI, wrapped outside `components/ui/` (extends ADR-076)

- **Context:** The field "Server" of the DNS client takes any server, and the maintainer asked for
  a list of known servers under it (decision 740). ADR-076 makes a choice from a closed list a
  `ChoiceBox`, on the shadcn `Combobox`. The docs of Base UI 1.9 say that its `Combobox` "does not
  allow free-form text input", and send such a field to `Autocomplete`. The shadcn registry has no
  part for `Autocomplete`: the style `base-nova` has `combobox` alone. On 2026-11-17 decision 741
  chose this design.
- **Decision:**
  1. A field whose value is free text, with suggestions that the user can pick or ignore, is built
     from the parts of `@base-ui/react/autocomplete`, in a component of the feature or of the core,
     never in `components/ui/`. It takes the classes of `components/ui/combobox.tsx` and
     `components/ui/input-group.tsx`, so it looks like a `ChoiceBox`. The first such field is
     `ServerBox` of `features/dns-client/server-box.tsx`.
  2. The input keeps the rules of the text field that it replaces: its id, its label, its error,
     `autoComplete` and `spellCheck`. The root has no `name`, so the form holds no hidden copy of
     the text.
  3. A click in the input opens nothing. A button with the arrow at the end opens the whole list,
     and typing opens the matches. A pick puts the text of the entry in the field, and the user can
     change it. Enter on a highlighted entry picks it and does not send the form.
  4. A closed list stays a `ChoiceBox` (ADR-076).
- **Options rejected:**
  - The shadcn `Combobox` with an entry that takes the typed text, as in its example "Creatable".
    The typed text becomes an item of the list, and the field of a server can hold a token.
  - A `ChoiceBox` of known servers beside a text field. Two controls set one value.
  - A part for `Autocomplete` in `components/ui/` written by hand. The shadcn CLI owns that folder.
- **Consequences:** A later field of free text with suggestions, such as a name, follows this
  pattern. If the shadcn registry adds an `Autocomplete`, a new ADR can move the field to it.

## ADR-082: The Options of the DNS client take two columns on a wide form (an exception to a consequence of ADR-025, the container of point 1 and point 6 superseded by ADR-083, the cap of point 1 superseded by ADR-085, the cells of points 1 to 3 and the row of DO and the payload size superseded by ADR-086)

- **Context:** ADR-025 says that a form other than the settings forms stays one column, and
  `03-design-system.md` says that a form is one column. "Options" of the DNS client holds eight
  fields: "Class", five switches and two number fields. In one column, the open Options is about
  660 px high at 1440 px, and the right half of the form is empty. On 2026-11-18 the
  maintainer asked for the options in two columns, "because we don't use the real estate on the
  page". Decision 779 chose this ADR, and decision 781 set its widths after the review.
- **Decision:** This decision makes an exception to that consequence of ADR-025 for the Options of
  the DNS client alone.
  1. The part of Options is a container. When it is 56rem wide or more (`@4xl`), the width of the
     two columns of the settings forms, the fields of Options are a grid of two equal columns.
     The grid is at most 64rem wide (`@4xl:max-w-5xl`), so the two fields of a row stay close on
     a wide screen. The width that counts is the width of the form, not the width of the screen.
  2. The grid reads across. It fills each row from left to right, in the order of the source. No
     class moves a field out of that order, so the eye, the Tab key and a screen reader meet the
     fields in one order.
  3. Each cell starts at the top of its row, so the label of a switch is on the line of the label
     of the field beside it.
  4. Where the form is under 56rem wide, Options is one column, at most 42rem wide, as before.
     A phone is under it, also held sideways: at 932 px with the sidebar folded to its rail, the
     form is about 49rem wide. A tablet held sideways can reach 56rem, such as at 1180 px with
     the rail, and then Options has two columns.
  5. Each field keeps its label, its info button, its input, its short help and its error, in
     that order.
  6. Every other form stays one column, as ADR-025 says. The first two rows of the DNS client
     form, with "Transport", "Name", "Type" and "Ask" side by side, stay as decision 740 and
     `docs/07-parity/04-tools.md` give them.
- **Options rejected:**
  - A grid that reads down, column by column. It needs a fixed count of rows. "Send EDNS" hides
    two fields and changes the count, so fields then jump from one column to the other.
  - The two columns from a width of the screen, such as `sm:`. With the sidebar open at 1024 px,
    the form is about 45rem wide, and a column of about 21rem wraps the long label of each switch.
  - Two columns from 48rem of the form, the first build. The label of the switch of TCP needs
    about 55rem of form, so it wrapped between 48rem and 55rem.
  - No cap on the grid. At 1920 px, the second field of a row then starts about 50rem to the
    right of the first.
  - Three columns, as in the first row of the form. A column is then too narrow for the label of
    a switch at 1280 px with the sidebar open.
- **Consequences:**
  - At 1920 px, 1440 px and 1280 px with the sidebar open, Options has two columns and is about
    four rows high. At 1024 px with the sidebar open, it has one column.
  - "Ask for DNSSEC records" and "Payload size" are the fifth and sixth fields, so they fill one
    row. "Send EDNS" adds or takes that whole row, and no field changes its column.
  - A new field of Options goes in the order of the source. Where it hides with another field, the
    two go in one row, or a field changes its column when they hide.

## ADR-083: The main fields of the DNS client take two rows of two columns on a wide form (supersedes point 6 of ADR-082, replaces the rows of decision 740, the cap of point 1 superseded by ADR-085, the gap of point 3 superseded by ADR-086)

- **Context:** Decision 740 put "Transport", "Name", "Type" and "Ask" in the first row of the DNS
  client form, and "Server" alone in the second row, at the full width. ADR-082 put the fields of
  "Options" in two columns from 56rem of the form, and its point 6 kept the rows of decision 740.
  So the main fields had four columns and Options had two, and the columns did not line up. On
  2026-11-18 the maintainer asked for "two column layout for inputs; first row: name and server;
  second row: transport and type". Decision 787 put "Ask" at the end of the second row.
- **Decision:** This decision supersedes point 6 of ADR-082 for the main fields of the DNS client
  form, and the container of its point 1. Every other form stays one column, as ADR-025 says.
  1. The form is the container, in place of the part of Options that point 1 of ADR-082 names.
     The part of Options fills the width of the form, so Options reads the same width as before,
     and the main fields read that width too. When the form is 56rem wide or more (`@4xl`), the
     main fields are a grid of two equal columns, at most 64rem wide (`@4xl:max-w-5xl`), as
     Options is. "Name" and "Server" fill the first row, and "Transport" and "Type" the second.
  2. "Ask" sits at the end of the second row, after "Type", in the same column. "Type" takes the
     rest of the column. "Ask" keeps its size, and an empty line as high as a label puts it on the
     line of the input of "Type".
  3. The gap between the two columns is 3rem: the 2rem gap of Options and the 1rem indent of
     Options. So the columns of the main fields are as wide as the columns of Options, and the
     second column of the main fields starts on the line of the second column of Options, at every
     width from 56rem up. The first columns do not start on one line: the first column of Options
     starts after its border and its indent.
  4. The grid reads across. The order of the source is "Name", "Server", "Transport", "Type",
     "Ask", then "Options", so the eye, the Tab key and a screen reader meet the fields in one
     order. No class moves a field out of that order. The focus of a refusal follows the same
     order (`FORM_ORDER`).
  5. Where the form is under 56rem wide, the main fields and "Ask" stand in one column, at most
     42rem wide, as Options does. "Ask" comes under "Type", and takes the full width under 40rem of
     the screen, as before.
  6. "Options" opens under the grid, so its opening never moves "Ask".
  7. Each field keeps its label, its info button, its input, its short help and its error, in that
     order. "Server" stays the combobox of ADR-081, at the width of its column.
- **Options rejected:**
  - "Ask" in a row of its own under the two rows. It adds a row to the form for one button.
  - "Ask" beside "Server", at the end of the first row. The keyboard then reaches "Ask" before
    "Transport" and "Type", or the grid moves it out of the order of the source.
  - "Ask" in a third column of the grid. The two columns of the main fields then do not line up
    with the two columns of Options.
  - The columns of the main fields with the 2rem gap of Options. The second column then starts
    0.5rem to the left of the second column of Options.
  - One column at the full width of the form under 56rem. The main fields are then wider than
    the fields of Options under them, which stop at 42rem.
- **Consequences:**
  - At 1920 px, 1440 px and 1280 px with the sidebar open, the main fields take two rows. At
    1024 px with the sidebar open, and on a phone, they take four rows and "Ask" a fifth.
  - The input of "Type" is narrower than the input of "Transport" by the width of "Ask" and its
    gap. A type is a short word, so it fits.
  - The list of "Server" opens under its input, as wide as its column, and covers "Type" and
    "Ask" while it is open. A click on the place of "Ask" then picks the known server under it,
    and the pick sets "Transport" to "From the server". Escape or a click outside the list closes
    it first. The manual says so.
  - A new main field goes in the order of the source, and fills the next cell of the grid.

## ADR-084: "Transport" of the DNS client follows the scheme of "Server" (an exception to "the console does not read the text" of a target)

- **Context:** The server owns the syntax of a target, so the form of the DNS client sends the text
  of "Server" as the user typed it, and does not read it (`docs/07-parity/04-tools.md`). On
  2026-11-18 the maintainer found that "Transport" offered UDP beside `tcp://1.1.1.1`. The server
  refuses such a pair under "Transport", but only after "Ask". A form with a scheme takes that
  transport, so `transport` must be absent or the same word (`manual/dns-client.md` of the server).
  The server reads five schemes, `tcp`, `tls`, `https`, `quic` and `h3`, in lower case alone
  (`Forwarder::parse` of `crates/core/src/forwarder.rs`). Decisions 792 and 794 chose this design.
- **Decision:**
  1. The form reads one part of the text of "Server": the scheme at its start, after the trim that
     the body takes. `schemeTransport(server)` of `features/dns-client/ask.ts` gives the transport
     of `tcp://`, `tls://`, `https://`, `quic://` or `h3://`, in lower case, or null. It reads no
     other part of the text.
  2. While a scheme gives a transport, "Transport" shows that transport and is disabled. The line
     under it says that the scheme of "Server" sets it, and names the transport, in place of its
     short help. The body sends no `transport`.
  3. The choice of the user stays in the form, and shows again when the scheme goes. A pick of a
     known server with a scheme keeps it too. A pick of a known server with no scheme sets "From
     the server".
  4. Text with no such scheme keeps the choices: a plain address, a host name, a scheme in
     capitals and `udp://`. The server still reads the whole text, and still refuses a bad target
     and a transport that does not agree with it, under the field that its refusal names.
- **Options rejected:**
  - A refusal of the form before "Ask" where the choice does not agree with the scheme. The user
    can still make the conflict, and must undo it by hand.
  - A rewrite of the scheme of "Server" when the user picks a transport. The form then changes
    text that the user typed, and must know how each form of the text takes each scheme.
  - Every scheme in any case, and `udp://`, as the first brief asked. The form then says that a
    scheme sets the transport where the server refuses that scheme.
- **Consequences:**
  - The form holds a list of the schemes that the server reads. A new scheme of the server, or a
    scheme that the server reads in any case, needs a change of the list, with its test. A row of
    `docs/99-reference/server-requests.md` asks: "The forwarders and the DNS client read a scheme
    in any case, such as `TCP://` (`Forwarder::parse`, decision 794)".
  - No other part of the console reads the text of a target. A later need to read more of it
    needs its own ADR.

## ADR-085: A form can lay out its fields in equal columns that stretch to its width, and the DNS client does (supersedes the cap of 64rem of point 1 of ADR-082 and of point 1 of ADR-083, the gaps of point 6 and point 8 superseded by ADR-086)

- **Context:** ADR-082 and ADR-083 put the main fields and the Options of the DNS client in two
  columns from 56rem of the form, in a grid at most 64rem wide (`@4xl:max-w-5xl`). The answer
  under the form takes the full width of the content area. So at 1920 px the right edge of the
  fields stops about 36rem before the right edge of the answer, and at 2560 px about 76rem
  before it. On 2026-11-18 the maintainer found the space at the right of "Server" and of "Ask"
  empty, and asked that the fields "stretch to it evenly" (decision 800). The maintainer then
  asked for a shared layout of columns, where each field fills its column, as a form of two
  fields side by side does in a common design system of the web (decision 802).
- **Decision:**
  1. `ColumnLayout` of `components/forms/column-layout.tsx` takes a count of columns: 2, 3 or 4.
     Each count starts at its own width of the nearest container, so more columns wait for more
     width: two from 56rem (`@4xl`), the width of the two columns of the settings forms
     (ADR-025), three from 72rem (`@6xl`) and four from 80rem (`@7xl`). From that width, the
     fields stand in that many equal columns, which share the full width of the layout. A column
     is `minmax(0, 1fr)`, so a long word does not make it wider than the others. Under that width,
     the fields stand in one column. `columnClasses(count)` of `lib/columns.ts` gives the classes
     from one table, so a test reaches them.
  2. The layout reads the width of the nearest element with `@container`, such as the form or a
     `FieldGroup`, not the width of the screen. Two layouts of one count in one container change
     their count of columns at one width. A test finds each file that renders `ColumnLayout`, and
     fails where the file has no `@container` and no `FieldGroup`.
  3. The layout fills each row from left to right, in the order of the source. No class of the
     layout moves a field out of that order, so the eye, the Tab key and a screen reader meet the
     fields in one order. Each cell starts at the top of its row.
  4. The caller can add classes: a cap of the one column, such as `max-w-2xl`, a gap of the
     columns, or a border. From the width of its count, the layout lifts a cap of the one column,
     such as `@4xl:max-w-none`, so the columns reach the full width. `cn` keeps the last of two
     classes of one property at one width, so a caller that sets `@4xl:max-w-*` or
     `@4xl:grid-cols-*` replaces the cap or the columns of the layout. The caller must not set
     them, and a test holds the classes of the DNS client to it.
  5. Each field keeps its label, its info button, its input, its short help and its error, in
     that order, as `03-design-system.md` says. The short help stays under the input.
  6. The main fields and the Options of the DNS client are each a `ColumnLayout` of two columns.
     Both lose the cap of 64rem, so their right edge is the right edge of the answer. Their gaps
     stay, so their columns keep the line-up of point 3 of ADR-083. Under 56rem, both stay one
     column, at most 42rem wide.
  7. From 56rem, each field of the DNS client fills its column. "Class", "Payload size" and "Time
     of one attempt" were 20rem and 10rem wide, and fill their column too. Under 56rem of the
     form, they keep those widths from 40rem of the screen (`sm:`), and fill the one column on a
     narrower screen.
  8. "Class" fills the first column of Options. That column starts and ends 1rem and 1 px to the
     right of the first main column, because of the border and the indent of Options. So the
     right edge of "Class" is not on the line of the right edge of "Name" and "Transport". The
     maintainer asked for an even stretch, so "Class" fills its column all the same.
  9. A form other than the settings forms and the DNS client still stays one column (ADR-025). A
     new form that puts fields side by side uses `ColumnLayout`, and an ADR names the form.
- **Options rejected:**
  - A wider cap, such as 80rem. The space at the right of the fields then comes back at 2560 px.
  - The short help above the input, as in the example of the maintainer. It changes every form of
    the console, so it waits for a decision of the maintainer.
  - A layout that is its own container. The Options then read a width that is narrower by their
    border and their indent, and they change their count of columns at another width than the
    main fields.
  - A layout with any count of columns. Tailwind finds only whole class names, so each count
    needs its class in the source. Two, three and four cover a form.
  - One width for every count, 56rem. Four columns of a form of 56rem are then about 13rem each,
    too narrow for a label and its input.
- **Consequences:**
  - At 1920 px with the sidebar open, a column of the DNS client is about 48rem wide, and at
    2560 px about 68rem. The input of "Type" and the box of "Payload size" are long for a short
    value. The maintainer chose the even stretch.
  - "Ask" stays at the end of the second row, so on a wide screen it sits at the right edge of
    the form, on the line of the right edge of the answer.
  - The labels of the switches fit on one line in their column at every width from 56rem up.

## ADR-086: The Options of the DNS client stand in three groups, each a whole cell of the columns of the main fields (supersedes the cells of points 1 to 3 of ADR-082 and its row of DO and the payload size, point 3 of ADR-083, and the gaps of points 6 and 8 of ADR-085)

- **Context:** ADR-082 put each of the eight fields of Options in its own cell of two columns, read
  across. So related fields landed far apart: "Payload size" sat in the other column from "Send
  EDNS", which it needs, and the switch of TCP sat alone at the bottom of the first column. A
  number field beside a switch left a hole under the switch. Each switch sat 3 px above the line
  of its label, because the switch is 18 px high and the line of the label is 24 px. Options had a
  border and an indent of 1rem, so "Class" was wider than "Name" and did not start on its line
  (point 8 of ADR-085). On 2026-11-19 the maintainer found the labels of the switches unaligned
  and the fields "chaotically placed", and asked for a better layout of Options.
- **Decision:**
  1. Options stands in three groups, in this order: "The question" (RD, CD, "Class"), "Extensions
     (EDNS)" ("Send EDNS", DO, "Payload size") and "Attempts" (the switch of TCP, "Time of one
     attempt"). Each group is a `FieldSet` with its heading in a `FieldLegend` of shadcn, so a
     screen reader names the group of each field.
  2. The groups are the cells of the `ColumnLayout` of Options, of two columns from 56rem of the
     form (ADR-085). Each cell is one whole group. The grid reads across, so "The question" and
     "Extensions (EDNS)" share the first row, and "Attempts" takes the first column of the second
     row. The order of the source stays the order of the eye, the Tab key and a screen reader.
     Narrower, the groups stand in one column.
  3. In each group, the switches come first, and the field with an input last. So the switches
     form one list with one edge, and the two groups of the first row line up row by row.
  4. Each switch sits in the middle of a box as high as the first line of its label, so the switch,
     its label and its info button share that line. A label that wraps keeps the switch on its
     first line. The short help starts under the label.
  5. DO and "Payload size" stand under "Send EDNS", indented to the start of its label, because
     they live in the OPT record. While "Send EDNS" is off, they are disabled, not hidden, so no
     field moves. The query does not send them, they do not count in "Options (N changed)", and
     an error under them from an earlier ask does not show until EDNS is on again. A refusal of
     one of them that lands while it is locked shows under the form.
  6. Options has no border and no indent, and the gap of columns of the main fields, 3rem. So its
     two columns are the two main columns, and "Class" starts and ends on the lines of "Name".
- **Options rejected:**
  - DO in "The question", as the brief proposed. The DO bit is a flag of the OPT record, and the
    server refuses it without EDNS, so it belongs with EDNS.
  - DO and "Payload size" hidden without EDNS, as before. A switch of EDNS then changes the height
    of its group, and the user does not see what EDNS turns on.
  - Three columns, one for each group. The columns of Options then do not line up with the two
    main columns, and three columns start only at 72rem of the form (ADR-085).
  - A grid that reads down, with "Attempts" under "Extensions (EDNS)". The first column then holds
    one group and the second two, and the order of the Tab key differs from the order of the rows.
  - "Class" first in "The question". The switches of the two groups of the first row then do not
    line up.
- **Consequences:**
  - From 56rem of the form, Options is two groups high. The second column of the second row stays
    empty, at the end of the flow, as the last line of a paragraph does.
  - A disabled switch and a disabled input leave the order of the Tab key, as "Transport" under a
    scheme does (ADR-084). Their info buttons stay in it.
  - `FORM_ORDER` follows the groups, so "Class" comes after CD for the focus of a refusal.
  - A new option goes into the group of its meaning, switches before inputs. A new group is a new
    cell of the grid.

## ADR-087: DO and the payload size of the DNS client stand on the edge of "Send EDNS", with no indent (supersedes the indent of point 5 of ADR-086)

- **Context:** ADR-086 indented DO and "Payload size" by the width of a switch and its gap, so
  they started where the label of "Send EDNS" starts. The switch of DO then stood under the label
  of "Send EDNS", and its own label stood further in. On 2026-11-19 the maintainer found the two
  fields not aligned with "Send EDNS", and asked to align them.
- **Decision:** DO and "Payload size" stand under "Send EDNS" in one block with no indent. The
  switch of DO and the input of "Payload size" start on the edge of the switch of "Send EDNS", and
  the three labels start on one line. The rest of point 5 of ADR-086 holds: without EDNS the two
  are disabled, not hidden, and the query does not send them. The design system says the same of
  each field that needs another one.
- **Options rejected:**
  - The indent of ADR-086. It said that the two need EDNS, but the maintainer read it as a fault
    of alignment.
  - A smaller indent. It lines up with nothing.
- **Consequences:**
  - The group "Extensions (EDNS)" and the order of its fields say that DO and "Payload size" need
    EDNS. Their disabled state says it while EDNS is off.
  - The two groups of the first row of Options share one edge in each column, row by row.
  - Task 8i follows this rule for the other forms with a switch.

## ADR-088: Vitest with happy-dom and Testing Library runs the tests of components and hooks, and the test runner of Node keeps the pure files (supersedes the test runner of ADR-001 and of point 10 of ADR-045, for components and hooks, point 7 amended by ADR-090)

- **Context:** ADR-001 chose the test runner of Node, and ADR-045 kept it. Node loads a `.ts`
  file with type stripping, but it cannot load JSX, the `@/` alias or a CSS import. So no test
  rendered a component or ran a hook. On main `b924d293d`, 59 test files read the code of the
  console. Eight of them scan it for a hard rule, and one more scans the picker of the public
  forwarders. Two read it for another reason:
  `tests/lib/theme.test.ts` runs `public/theme.js`, and `tests/eslint-layout.test.ts` lints its
  fixture tree. The other 48 match the text of a component, a page or a hook with a regular
  expression. Such a test fails on a rename and passes on wrong behavior. The hooks with the most
  state, `hooks/use-lists-edit.ts` and `features/settings/use-settings-form.ts`, have no test that
  runs them. The audit of 2026-11-20 made this its finding UI-1 (Major). The maintainer chose the
  runner in decision 881 (DU1 of the triage).
- **Decision:**
  1. Vitest runs each test file that ends in `.test.tsx`, in the DOM of happy-dom. Such a test
     renders a component with `render`, or runs a hook with `renderHook`, of
     `@testing-library/react`. It acts as a user does, with `@testing-library/user-event`, and it
     finds an element by its role and its name, as a screen reader does.
  2. The test runner of Node keeps each test file that ends in `.test.ts`: the tests of the pure
     files, of `scripts/`, of the words and of the scans. Each runner takes only its own ending.
     The rules of "Code that Node runs" in `06-typescript-style.md` hold for the pure files, as
     before.
  3. `vitest.config.ts` merges `vite.config.ts`, so a test resolves `@/`, JSX and the JSON
     imports as the build does. Its setup file loads the English words of `i18n/` and unmounts
     each render after its test.
  4. `pnpm test:run` runs the two runners one after the other, each with `TZ=UTC` and a limit of
     60 seconds for each test. It fails where one of them fails. So the five checks stay the same.
  5. A hook test reaches the server only through the API client. It puts `stubFetch` or
     `heldFetch` of `tests/helpers.ts` in place of the global `fetch`, so each call goes through
     the generated client and `call` of `lib/api/client.ts`, as in the browser. Each test gets a
     new client of `makeQueryClient`, the client of the console.
  6. A test asserts with `node:assert/strict` under both runners, so the tests read alike. A
     Vitest test takes `test` and `vi` from `vitest`, and no matcher of `expect`. It compares a
     text, a number or a boolean of an element, and never the element: a failed assert prints its
     values, and an element of happy-dom is too large to print.
  7. A source scan stays where it holds a hard rule. A test that matches the text of a component,
     a page or a hook goes when a test that runs the code holds the same behavior. The commit that
     removes it names the test that replaces it.
  8. The scan of the picker of the public forwarders in `tests/features/settings/catalog.test.ts`
     (no form element, and `rel="noopener noreferrer"` on each link to a new tab) holds behavior,
     not a hard rule. Task 5 of `07-parity/07-audit-fixes.md` replaces it with a rendered test of
     the `rel` of each link with `target="_blank"` and of Enter that sends nothing. Until then it
     stays.
- **Options rejected:**
  - All the tests under Vitest. The 250 test files of today would move with no gain, and the rule
    that Node loads each pure file with no build step would lose its check.
  - The test runner of Node with a loader for JSX and the alias, and a DOM from a package. The
    loader is a second build of the code beside Vite, and the alias and the CSS imports need their
    own work. Vitest uses the configuration of Vite as it is.
  - jsdom in place of happy-dom. It is larger and slower, and the tests need no part of the DOM
    that happy-dom lacks.
  - A real browser, such as the browser mode of Vitest. A check then needs a browser binary on each
    machine, and a run takes longer.
  - The matchers of `@testing-library/jest-dom`. A test asserts with `node:assert/strict`, and one
    more dependency gives the same checks under other names.
- **Consequences:**
  - Five dev dependencies come in: `vitest`, `happy-dom`, `@testing-library/react`,
    `@testing-library/dom` and `@testing-library/user-event`.
  - The count of tests in the checks is the sum of the two runners.
  - A rule still goes in a pure file where a test must reach it. A rendered test holds what the
    component adds: the roles, the names, the focus, the keys and the calls.
  - Tasks 3 to 5 of `07-parity/07-audit-fixes.md` replace the 48 files of source text and the
    scan of the picker. The eight scans of hard rules stay, and `06-typescript-style.md` names them.

## ADR-089: A page counts on every route and field of the server that builds it, and probes none (supersedes ADR-013, ADR-015, point 5 of ADR-059 and point 5 of ADR-063)

- **Context:** Since ADR-071, one commit builds the server and the console from `console/`, so
  the console always runs with the server that it ships with. The server has no build feature
  that turns a route of the API off: the feature `console` only adds the files of the console,
  and the other features are hooks of tests. So no probe of the OpenAPI document could find a
  route or a field missing. The probes still held seven panels of the overview, the buttons of
  the known lists, of an upload, of the import and of the export, the picker of the public
  forwarders, "What the list does", the column "Next read", the items of a list file and two
  panels of a zone. While the document of about 900 KB loaded, each of them showed gray bars or
  nothing, and a document that failed hid them (console audit UI-14).
- **Decision:** (decision 883 of the maintainer)
  1. No page asks the OpenAPI document whether a route or a field is there. Each panel, button,
     column and field shows on every server, for the roles that ADR-007 lets see it. The one
     exception is in point 3: two panels of a zone need the rules of the document.
  2. A probe comes back only for a route that a build feature of the server can turn off. Its
     panel then keeps its place with a waiting line where the route is absent. No such route
     exists now.
  3. The console still reads the document, for the line of the contract and for the rules of the
     forms: `rulesOf` of `lib/drafts/rules.ts`, and `nsTtlLimits` and `transfersLimits` of
     `features/zones/`, which give the limits of the drawers of the panels "NS records" and
     "Transfers and NOTIFY". Those two panels show gray rows while the document loads, and do not
     show where its read failed, because their drawers cannot check a value without the limits.
  4. Under `pnpm dev` against an older server, a missing route fails the read of its panel with
     the problem of the 404, as any read that fails does.
- **Consequences:** `lib/api/capabilities.ts`, `features/overview/waiting.ts`,
  `features/overview/waiting-panel.tsx`, the `offers*` gates, `showsNextRead` and their words go.
  The reads of the top blocked names and of the response times start with the page. A route that
  a later build feature turns off brings its probe back in the same commit.

## ADR-090: A scan that holds one rule of the design system over every file stays (amends point 7 of ADR-088)

- **Context:** ADR-088 point 7 keeps a source scan only where it holds a hard rule, and retires
  each test that matches the text of a component once a test that runs the code holds the same
  behavior. Task 5b of `07-parity/07-audit-fixes.md` found scans of another kind: each holds one
  rule of `03-design-system.md` over every file of the console, such as "no text has the weight
  500". A rendered test of one page holds the rule on that page alone, and a new page escapes it.
  The maintainer decided on 2026-11-21 (decision 917).
- **Decision:**
  1. A scan that holds one rule of the design system over every file stays, beside the scans of
     the hard rules. It names the rule, and it fails with the file that breaks it.
  2. "Tests" of `06-typescript-style.md` lists each such scan by the name of its test. A new scan
     of this kind needs a rule of `03-design-system.md` that it holds, and a line in that list.
  3. A scan that holds one component or one page is no such scan. It goes as point 7 of ADR-088
     says.
- **Options rejected:**
  - A rendered test of each page for each rule. It holds only the pages that the test names, and
    each new page needs a new test.
  - A lint rule for each scan. Each rule would need its own plugin code, and the scans already
    work as tests.
- **Consequences:** The list in `06-typescript-style.md` is the one record of these scans, so a
  review of a new scan reads it there.
