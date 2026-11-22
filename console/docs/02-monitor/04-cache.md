# The Cache

> This design is a draft for the review of the maintainer. The page map does not change until the
> maintainer approves it.

## What

The cache page shows what the server keeps in its cache for one name, and the names below it.
An `operator` or an `admin` can flush one name, a name with every name below it, or the whole
cache. The page does not poll.

## Why

A user who changed a record upstream needs to see the old answer that the server still serves,
and to remove it. Without this page, the user must wait for the time to live to end.

## Routes

| Route                   | Role                  | What the page does with the answer              |
| ----------------------- | --------------------- | ----------------------------------------------- |
| `GET /api/cache`        | Any role              | Shows the entries of a name and the names below |
| `POST /api/cache/flush` | `operator` or `admin` | Flushes, then shows the counts in a toast       |

- `GET /api/cache?name&limit&after`: `name` is ASCII, and the root `.` by default. `limit` is 1
  to 1,000, and 100 by default. `after` is the `more` of the page before.
- It answers `CacheView`: `name`, `entries`, `does_not_exist`, `denied_by`, `tailored`,
  `delegation`, `below`, `more`, `names_hidden`, `totals` and `forward`. `forward` is the suffix of
  the validating forwarder whose part of the cache holds the name. Each entry can carry its own
  `forward`. Both are absent for the other parts of the cache, and where `store_names` is off.
- A second browse while one runs answers 429.
- `POST /api/cache/flush` takes `x-csrf-token`. The body is `{ name }`, `{ name, below: true }`
  or `{ all: true }`. It answers `{ flushed: { answers, tailored, delegations, links, spans } }`.
- A second flush while one runs answers 429.
- The type `snapshot-not-removed` with status 500 means that the memory is flushed, and the file
  on disk is not.
- A 503 means that the outcome is not known. A second flush is safe.

## Design

```
+----------------------------------------------------------------------------+
| Cache                                          [Read again] [Flush all]    |
| +-- Whole cache -----------------------------------------------------+     |
| | 4,120 names   3.4 MB in memory                                     |     |
| | 12 answers for client networks   40 zone cuts   3 zones with ...   |     |
| +--------------------------------------------------------------------+     |
| Browse                                                                     |
| Look up a name                                                             |
| [example.com.                      ] [Look up]                             |
| All names > com                                                            |
| example.com.                       [Flush this name] [Flush with below]    |
| [Names below 2] [Answers 2] [Zone cut 2]   (only the tabs with something)  |
|                                                                            |
| Answers (the default tab of a name with answers):                          |
| Type   What        TTL     DNSSEC    Records                               |
| A      Records     3 min 32 s  Secure    Name example.com.  TTL 212        |
|                                          Type A  Data 93.184.215.14        |
| AAAA   No records  40 s        Insecure  (SOA, with the same labels)       |
|                                                                            |
| Names below (the default tab of the root and of a name with no answers):   |
| www   3 names                                                              |
| mail  1 name                                                               |
| [Show more]                                                                |
+----------------------------------------------------------------------------+
```

The design stays small, so a change after the review is cheap. The flush buttons show only for
`operator` and `admin`.

### The layout

The maintainer chose this layout on 2026-11-11 (decision 502). Before, the name field came first,
then a row with the breadcrumb and four buttons, then the numbers of the whole cache with no label.
Those numbers looked like the numbers of the open name. The four buttons mixed three scopes: the
page, the open name and the whole cache. The name showed three times: in the field, in the
breadcrumb and in the heading.

- The title "Cache" comes first, with "Read again" and "Flush all" on its right. Both act on the
  page as a whole. Where the row is too narrow, the buttons wrap under the title.
- The numbers of the whole cache come next, in a box with the label "Whole cache"
  (`PanelSection` of `components/feedback/states.tsx`). Before the first read, the box shows gray
  rows. If the first read fails, the box shows the problem and "Try again". The one read gives
  both the numbers and the name, so the box holds the one error of that read. A later failure
  keeps the numbers, and its line shows in the box above them.
- "Browse" is a section with its own heading. It holds the field, the breadcrumb, the heading of
  the name with its flushes, and the tabs. Before the first read, the tabs show gray rows. If the
  first read fails, the section holds the field alone, because the box above names the problem.
- The heading names the name. So the breadcrumb lists only the names above it, as the way up
  (`crumbsAbove`), and the root, with nothing above it, shows no breadcrumb. The field keeps the
  name of the address, as before, so a name can be changed in place (decision 505). A name that
  is not valid stays in the field with its error, and the page shows the title and "Browse" alone.
- "Flush this name" and "Flush with below" sit on the right of the heading of the name. At the
  root, "Flush with below" does not show, because there it flushes the whole cache, as "Flush all"
  does. "Flush this name" stays at the root, for what the root holds of its own (decision 504,
  `nameFlushes`). Each flush asks its question as before.
- The heading levels: "Cache" is level 1, "Whole cache" and "Browse" are level 2, the name is
  level 3, and the label of one tab is level 4. "Whole cache", "Browse", the name and the label of
  one tab are all at the size of the body, so no heading is drawn larger than the one above it.

### The route functions

- `browseCache({ name, after, limit }, signal?, send?)` in `lib/api/cache.ts`. It leaves out each
  parameter that the caller does not give.
- `flushCache(target, send?)` takes `{ kind: "name"; name }`, `{ kind: "below"; name }` or
  `{ kind: "all" }`. It builds the body that the server accepts. So the console never sends
  `name` with `all`.

### The name

- `?name=` holds the name. The root `.` is the default. The page reads it inside `<Suspense>`.
- `toAsciiName(text)` in `lib/dns-name.ts` turns a Unicode name into its A-label with the `URL` API.
  An empty or broken name gives an error under the field, and no read. The page gives the words of
  the error, because `toAsciiName` gives none.
- A label of "Names below" or of the breadcrumb comes from the server, in the presentation
  form of DNS. It can hold an escape such as `\032`, or a character that `toAsciiName` refuses.
  `cacheHref(name, true)` then adds `server=1` to the address. The page reads such a name with
  `serverName(text)`: printable ASCII, and labels that `nameLabels` reads. It goes to the server
  as it is, with no `URL` API.
- The tests of `toAsciiName` cover these edges:
  - `_dns.resolver.arpa`, with its label that starts with `_`.
  - A trailing dot, which stays.
  - The root `.`, which stays the root.
  - A last label of digits only, such as `example.123`. `URL` parses that host as IPv4, and can
    change it: `0x7f.1` becomes `127.0.0.1`. So the helper refuses a last label of digits only,
    or of `0x` and hex digits.
- The helper also refuses a name that `URL` cuts or decodes, such as one with a path, a port
  or a `%`. It refuses an empty label, a label of more than 63 octets, and a name of more than
  253 octets.
- `nameLabels(text)` in `lib/dns-name.ts` gives the labels of a name in the presentation form of
  RFC 1035 section 5.1. A dot that no backslash escapes ends a label. One trailing dot ends the
  name. Each label keeps the text as it came, escapes included. So the labels joined with dots
  are the name again. A backslash escapes the character after it:
  - `\.` is a dot inside a label, and `\\` is a backslash.
  - `\DDD` with three digits is the byte DDD, such as `\032` for a space.
  - Any other character after a backslash is that character, so `\q` is the letter `q`.
- `nameLabels` counts the octets of the wire form, where each escape is one byte. So a name of
  escapes is longer in characters than in octets. It refuses:
  - Text with no label, and an empty label where the text is not the root.
  - A backslash with nothing after it.
  - A byte escape that is not three digits, or that is over 255.
  - A label of more than 63 octets, and a name of more than 255 octets.
- `serverName` counts the length of a name with `nameLabels` alone, in the octets of the wire
  form, as the server does (decision 555). A name with no escape still passes at 253 characters
  without the trailing dot, and fails at 254. The wire form adds the length octet of the first
  label and the octet of the root to the text. A name with escapes passes up to its 255 octets, however many characters
  its text has. Before, the page also counted 253 characters of text, and so refused a long name
  of escapes that the server can write.
- `crumbsOf(name)` reads the name with `nameLabels` and gives its labels from the root down, each
  with its own name. A crumb shows the text of its label, escapes included. `crumbsAbove(name)`
  leaves out the last, the name itself, for the links of the breadcrumb. The breadcrumb shows the
  root as "All names", in the sans face, not as a dot.
- At the root, the heading is "All names", with one short line that says what the root is. The
  line points at "Names below" only when the page shows it (`rootHelp(view)`). An empty root
  shows no empty box. Another empty name shows the box with a line that says how an answer gets
  into the cache.

### The tabs

The maintainer chose the tabs on 2026-11-10 (decision 482). Before, the root showed its NS
records, then the zone cut with the same root servers, and the list of the names below came last.
The list is the main way to move through the cache, so it now has a tab of its own.

- Under the heading of the name, and under the line of the root, three tabs: "Names below",
  "Answers" and "Zone cut". The field and the breadcrumb stay above the heading, in "Browse".
- "Names below" holds the list of the labels below the name, with "Show more", or, at the root,
  the line "Hidden by privacy settings". "Answers" holds the line of the forwarder, the denial of a name
  above (`denied_by`), the denial of the whole name, the entries table and the answers for client
  networks. "Zone cut" holds the time left of the cut, the line of a failing zone, and the servers
  with their addresses.
- `tabsOf(view)` of `features/cache/tabs.ts` gives the tabs that show, in this order. A tab with
  nothing in it does not show. "Names below" shows where `below` lists a label, and at the root
  where `names_hidden` is true, because the line of the root points at it. "Answers" shows where
  it counts one thing or more. "Zone cut" shows where the view has a `delegation`, also with no
  server.
- Where `names_hidden` is true at a name other than the root (`belowHidden`), the page shows the
  line "Names below" with "Hidden by privacy settings" under the heading of the name, as the line
  of the forwarder. That line is not the content of a tab, so an empty name still gets the empty
  state, and a name with answers alone gets no tab bar.
- Each tab shows a count in gray, with tabular figures. "Answers" counts the entries, the answers
  for client networks, and each denial (`answerCount`). "Zone cut" counts the servers of the cut.
  "Names below" counts the labels that the page has read. While the server has `more`, the page
  cannot know how many labels there are, so the count says "100+" (`cache.countMore`). "Show
  more" makes it grow. With `names_hidden`, the tab has no count.
- With `names_hidden`, the server also sends the cut with an empty `servers` list
  (`crates/api/src/cache.rs` of the server). So "Zone cut" has no count then, and in place of the
  servers the tab says "Hidden by privacy settings". Where the names show, a cut with no server
  counts 0.
- `activeTab(requested, tabs, name)` gives the tab that opens. The tab of the address opens when
  it shows. Else the default opens: "Answers" on a name with answers, and the first tab that shows
  at the root and on a name with no answers. At the root, it opens on the first tab that shows,
  so on "Names below" when names are below it. A name with no answers opens on "Names below", or
  on "Zone cut" where no name is below.
- The tab is `?tab=below`, `?tab=answers` or `?tab=cut` in the address (ADR-047.2), and
  `cacheSearch` of `features/cache/view.ts` is the `validateSearch` of the route. A value that
  no tab has, or a tab that does not show, gives the default. A click on a tab replaces the
  address, as on the settings pages (ADR-024.7), so Back leaves the name and does not walk through
  the tabs. Back to a name opens the tab that it had.
- A link of "Names below", of the breadcrumb and of the name field carries no tab
  (`cacheHref`). So a new name opens on its own default tab, not on the tab of the name before.
- `partsOf(view, requested)` gives the layout. With no tab, the page shows the empty state of the
  name (the root shows none). With one tab, the page shows no tab bar: the label of the tab and its
  count are a heading over its content. With two or three, the page shows the tab bar and the
  active tab.
- The line of the forwarder goes in "Answers". Where "Answers" does not show, the line shows
  under the heading of the name, because it says where the answers go, not what the cache holds.
- The tabs are `Tabs` of `components/ui/tabs.tsx` with `PageTab`, as on the rules page. The arrow
  keys move the focus between the tabs, Enter or Space opens one, and the focus ring shows. The
  open panel is the next focus stop after the tabs (Base UI gives it `tabIndex` 0), so it shows
  the ring of focus too. On a phone, the tab bar scrolls sideways inside its own box.
- "Answers for client networks" is a heading at `text-sm`, one level below what is above it: level
  4 in a tab, under the heading of the name, and level 5 under the label of the one tab.

### The entries

- The entries table uses TanStack Table. Its columns are the type, what the entry holds (Records,
  No records, Failed), the time to live, and DNSSEC. The records are last, one line each.
- For an entry "No records", the records cell shows the SOA that came with the answer, in gray.
  Where the answer came with no SOA, the cell is empty. The server stores such an entry from 11.05
  task 12 on.
- Each record line labels each part, "Name", "TTL" with its tip, "Type" with the tip of the type,
  and "Data" for the whole data. "Record lines" of `01-foundation/01-shell.md` holds the part and
  its words. The labels are in the interface face, and the values in the mono face. The name
  stays whole, because the cache names no zone. The TTL of a line is the time to live that is
  left, with the tip `cache.ttlInfo`. A stale entry and a stale denial go out with the TTL of a
  stale answer, so their lines carry that TTL, with the tip `cache.staleTtlInfo`. The parts wrap, and a long value, such as the strings of a TXT record, wraps anywhere. The
  records of an entry stack, one line each. The same lines show for the records of an answer for a
  client network and for the SOA of a denial. The maintainer asked for the labels on 2026-11-04.
- Each time of the page is a time left: the TTL of an entry, of a denial and of an answer for a
  client network, and the time left of a zone cut. Each shows in its two largest units, such as
  "23 h 56 min", "5 d 23 h" or "45 s", not as a count of seconds such as "86,200 s" (the
  maintainer, 2026-11-11, decision 502). `spanParts` of `lib/format.ts` gives the units, and
  `spanText` of `features/cache/view.ts` gives their words. Each part rounds down, because a time
  left must not say more than is left, and a second part of 0 is left out. The units are keys of
  `common.json`, because the words of the zones page ("1h 30m", "6 hours") are a feature that the
  cache page cannot import (ADR-048).
- A record line keeps its TTL as a count of seconds: the same time left, in the form of a line of
  a zone file. For a stale value, it is the TTL that goes out with the answer.
- On a narrow screen, the entries table scrolls sideways inside its box, and the page does not.
- A stale entry shows "Stale" in `ochre`. DNSSEC shows Secure in `pine`, Bogus in `crimson`, and
  the other states as words.
- The word DNSSEC, in the header of the table and beside the DNSSEC of a denial, opens
  `DnssecTip` of `features/cache/dnssec-tip.tsx`. It is a popup of help text, as the design system
  says ("Words"), with the line `cache.dnssecTip` as its title, then one line for each state, its
  word and what it means, in the order of `VALIDATION_STATES` of `features/cache/view.ts`. The maintainer asked for a line for each state on 2026-11-07, in place
  of one paragraph in `CodeTip`. A tap, a click, Enter or Space opens it, and a resting pointer
  opens nothing, as for every popup of help (decision 536).
- A name under a validating forwarder shows a line with the suffix of that forwarder, above the
  entries. If the cache holds nothing for the name, the line still shows, because it says where
  the answers go, not what the cache holds. An entry in another part of the cache than the name
  names that part under its kind, in small text: the suffix of its forwarder, or the main cache.
  Each suffix is in the mono face.
- A denial of the whole name, `denied_by` and the answers for client networks are short sections
  of "Answers". The zone cut has its own tab. The page shows only the sections that the answer
  holds.
- A denial of the whole name shows its SOA row only where the denial has an SOA (`denialSoa` of
  `features/cache/view.ts`). Where the server sends a denial with no SOA, the key `soa` is absent,
  and the section shows the line of the denial, its TTL and its DNSSEC state, with no SOA row and
  no label. The server stores such a denial from 11.05 task 12 on.
- "Names below" lists each label with its count. A click opens that name. "Show more" reads the
  next page with `after`. If `names_hidden` is true, the tab says "Hidden by privacy settings".
- The first line of "Whole cache" uses `totals.answers`. The other three stores show as small text
  under it.
- The read is an infinite query under `["cache", name]`, in `features/cache/reads.ts`, and each
  page of "Show more" is a page of it. "Read again" reads the name and each page again, and keeps
  the view on the screen while it reads. A failed page of "Show more" gives a toast, and the view
  stays.
- The page reads on open, on "Read again", and after a flush. It does not poll, because ADR-009
  names only the overview and the query log, and the server refuses a second browse while one
  runs.
- A 429 of a browse says that another browse runs. A browse that the page stopped, such as for a
  new name, still runs on the server. So after the first 429 of a read, the page waits one second
  and reads once more (`busyRetryMs` of `lib/busy-retry.ts`). A second 429 shows. The rule is the `retry` of the query,
  so it covers a page of "Show more" too.
- While "Read again" runs, the red line in "Whole cache" hides the problem of the read before, and
  a failed page of "Show more" never shows there (`alertProblem`).

### The flush

- The flush buttons show only for `operator` and `admin`. The server refuses the flush for any
  other role.
- "Flush all" sits beside "Read again", on the right of the title, in the red style of a
  destructive button. "Flush this name" and "Flush with below" sit on the right of the heading of
  the name, and the root shows only "Flush this name". On a narrow screen, each row wraps. While a read of the name runs,
  the buttons are disabled, because the server refuses a flush during a browse.
- `useFlushes(view)` of `features/cache/flush.tsx` holds the one flush and the one question that
  both rows share, so one flush runs at a time.
- `flushQuestion(target, view)` gives `{ key, values }` for the question, and the key of the
  button. `Ask` asks it before the flush.
- `flushSummary(counts)` gives a list of `{ key, values }` for the toast. A part of 0 is left out.
  Each part has a `count`, so its text has a form for one, such as "1 zone cut".
- `flushedMessage(counts, t, language)` joins the parts in the form of the language, such as "3
  answers and 2 links of trust". A flush that removed nothing says "The cache held nothing to
  flush.".
- After a flush, the page drops the view, shows its loading rows and reads the first page of the
  name again: the flush resets `["cache"]` (`07-server-state.md`, "Changes"). It also reads again
  after a 500 or a 503, because the cache can differ then. A 429 changed nothing, so the page does
  not read again.
- A flush can end after the user left the page. Its toast still says what went, because the flush
  happened. The page reads nothing again.
- A 429, a 500 of type `snapshot-not-removed` and a 503 each give the `failed` toast with the
  words of the server.

### Words on the screen

The labels of a record line are `recordLine.*` of "Record lines" in `01-foundation/01-shell.md`.

| Key                              | Text                                                              |
| -------------------------------- | ----------------------------------------------------------------- |
| `cache.title`                    | Cache                                                             |
| `cache.totals`                   | {{count, number}} names                                           |
| `cache.totalSize`                | {{size}} in memory                                                |
| `cache.storeTailored`            | {{count, number}} answers for client networks                     |
| `cache.storeCuts`                | {{count, number}} zone cuts                                       |
| `cache.storeSpans`               | {{count, number}} zones with proven gaps                          |
| `cache.lookUp`                   | Look up a name                                                    |
| `cache.lookUpButton`             | Look up                                                           |
| `cache.nameInvalid`              | Type a valid domain name.                                         |
| `cache.whole`                    | Whole cache                                                       |
| `cache.browse`                   | Browse                                                            |
| `cache.crumbs`                   | The names above this name                                         |
| `cache.readAgain`                | Read again                                                        |
| `cache.empty`                    | The cache holds nothing for this name.                            |
| `cache.emptyHelp`                | A device that asks for the name puts its answer here.             |
| `cache.root`                     | All names                                                         |
| `cache.type`                     | Type                                                              |
| `cache.what`                     | What                                                              |
| `cache.ttl`                      | TTL                                                               |
| `cache.ttlInfo`                  | Time to live: how long the answer stays in the cache              |
| `cache.span.day`                 | {{n, number}} d                                                   |
| `cache.span.hour`                | {{n, number}} h                                                   |
| `cache.span.minute`              | {{n, number}} min                                                 |
| `cache.span.second`              | {{n, number}} s                                                   |
| `cache.timeLeft`                 | Time left                                                         |
| `cache.soa`                      | Record of the zone (SOA)                                          |
| `cache.dnssec`                   | DNSSEC                                                            |
| `cache.records`                  | Records                                                           |
| `cache.noRecords`                | No records                                                        |
| `cache.failed`                   | Failed                                                            |
| `cache.kindOther`                | {{kind}}                                                          |
| `cache.validation.unchecked`     | Unchecked                                                         |
| `cache.validation.secure`        | Secure                                                            |
| `cache.validation.insecure`      | Insecure                                                          |
| `cache.validation.bogus`         | Bogus                                                             |
| `cache.validation.indeterminate` | Indeterminate                                                     |
| `cache.validation.other`         | {{state}}                                                         |
| `cache.stale`                    | Stale                                                             |
| `cache.staleSent`                | Stale, sent with a TTL of {{span}}                                |
| `cache.doesNotExist`             | The name does not exist, for any type.                            |
| `cache.deniedBy`                 | The cache holds a denial of {{name}}, which covers this name too. |
| `cache.forward`                  | The cache keeps names under <name>{{name}}</name> apart.          |
| `cache.entryForward`             | Kept for <name>{{name}}</name>                                    |
| `cache.entryMain`                | Kept in the main cache                                            |
| `cache.tailored`                 | Answers for client networks                                       |
| `cache.network`                  | Network                                                           |
| `cache.delegation`               | Zone cut                                                          |
| `cache.servers`                  | Servers                                                           |
| `cache.addresses`                | Addresses                                                         |
| `cache.failing`                  | Every server of this zone fails now.                              |
| `cache.tabs`                     | What the cache holds for this name                                |
| `cache.namesBelow`               | Names below                                                       |
| `cache.answers`                  | Answers                                                           |
| `cache.count`                    | {{total, number}}                                                 |
| `cache.countMore`                | {{total, number}}+                                                |
| `cache.belowCount`               | {{count, number}} names                                           |
| `cache.more`                     | Show more                                                         |
| `cache.hidden`                   | Hidden by privacy settings                                        |
| `cache.busy`                     | Another browse of the cache runs. Wait, then read again.          |
| `cache.flushName`                | Flush this name                                                   |
| `cache.flushBelow`               | Flush with below                                                  |
| `cache.flushAll`                 | Flush all                                                         |
| `cache.askName`                  | Flush {{name}} from the cache?                                    |
| `cache.askBelow`                 | Flush {{name}} and every name below it from the cache?            |
| `cache.askAll`                   | Flush the whole cache? It holds {{count, number}} names.          |
| `cache.flushed`                  | Cache flushed: {{parts}}                                          |
| `cache.flushedNone`              | The cache held nothing to flush.                                  |
| `cache.flushedPart.answers`      | {{count, number}} answers                                         |
| `cache.flushedPart.tailored`     | {{count, number}} answers for client networks                     |
| `cache.flushedPart.delegations`  | {{count, number}} zone cuts                                       |
| `cache.flushedPart.links`        | {{count, number}} links of trust                                  |
| `cache.flushedPart.spans`        | {{count, number}} zones with proven gaps                          |

The line of the root and each tip of the table below say what their word means for a user who
does not know DNS well, with an example where that helps (decision 241).

| Key                                  | Text                                                                                                                                                                                                                                                                      |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cache.rootHelp`                     | The root <dot>.</dot> is the top of DNS, above com, org and net. Open a name below.                                                                                                                                                                                       |
| `cache.rootHelpAlone`                | The root <dot>.</dot> is the top of DNS, above com, org and net. Look up a name above.                                                                                                                                                                                    |
| `cache.staleTtlInfo`                 | The time to live that a device gets with a stale answer. A stale answer is past its own time to live, and the server sends it when no upstream answers in time, such as during an outage. "Lifetime of an old answer" in the DNS settings sets it, 30 seconds by default. |
| `cache.dnssecTip`                    | Whether DNSSEC signatures prove that the answer is real.                                                                                                                                                                                                                  |
| `cache.validationInfo.secure`        | A chain of signatures runs from the root to the answer.                                                                                                                                                                                                                   |
| `cache.validationInfo.insecure`      | The zone is not signed, or the server does not check it.                                                                                                                                                                                                                  |
| `cache.validationInfo.bogus`         | The chain must be there, and it is broken.                                                                                                                                                                                                                                |
| `cache.validationInfo.indeterminate` | The server cannot decide now, for example because of its clock.                                                                                                                                                                                                           |
| `cache.validationInfo.unchecked`     | The check is off.                                                                                                                                                                                                                                                         |

A text with a count also has a form for one, in the key that ends in `_one`, such as
`cache.totals_one`: "{{count, number}} name". The format `number` of i18next groups the thousands
in the form of the language, such as "4,120".

## Tasks

- [x] Write `browseCache` and `flushCache`, with their tests.
- [x] Write `toAsciiName`, `crumbsOf`, the keys of the entries, `flushQuestion` and
      `flushSummary`, with their tests.
- [x] Build the page with the name field, the breadcrumb, the totals line, the entries and "Below
      this name". Write `manual/cache.md`.
- [x] Write the flush, with its question, its toast and its errors.
- [x] Show the forwarder whose part of the cache holds the name, and an entry of another forwarder.
- [x] Name the root "All names" in the breadcrumb and the heading, with a line that says what the
      root is. Give the empty box of a name a line that says how an answer gets in.
- [x] Label each part of a record line in "Records": "Name", "TTL", "Type" and "Data", as
      `03-design-system.md` asks since 2026-11-04. `LabeledRecord`, `splitRecord`,
      `labeledParts`, `lineTypeInfoKey` and the names of a zone moved from `features/zones/` to
      `components/records/` and `lib/record-line.ts` first (ADR-048). The records of an answer for
      a client network and the SOA of a denial take the labels too.
- [x] Give the tips of the root, of a stale TTL and of DNSSEC more context: the root is the top of
      DNS, a stale answer is past its time to live and goes out during an outage, and each DNSSEC
      state says what it means (the maintainer, 2026-11-06, decision 241).
- [x] Show each state of the DNSSEC tip on a line of its own, under the line of what DNSSEC tells
      (the maintainer, 2026-11-07).
- [x] Put what the cache holds for a name in the tabs "Names below", "Answers" and "Zone cut",
      with a count each, the tab in `?tab=`, and no tab bar for one tab (the maintainer,
      2026-11-10, decision 482).
- [x] Show each time left in its two largest units, such as "23 h 56 min", in place of a count of
      seconds (the maintainer, 2026-11-11, decision 502).
- [x] Lay out the page in the order of decision 502: the title with "Read again" and "Flush all",
      the numbers in a box "Whole cache" with its own loading and error states, then "Browse"
      with the field, the breadcrumb of the names above, and the name with its flushes. The root
      keeps "Flush this name" and hides "Flush with below" (decision 504), and the field keeps
      the name (decision 505). The maintainer chose these on 2026-11-11.
- [x] Open the tip of the word DNSSEC on a tap, a click or a key alone, and no longer on a
      resting pointer, as for every popup of help (the maintainer, decision 536).
- [x] Read a name by its labels, with the escapes of the text form, in place of a split on every
      dot. The server writes a dot inside a label as `\.` and a backslash as `\\`, so a name such
      as `a\.b.com.` breaks today: the breadcrumb shows `com`, `b` and `a\`, and each of those
      links opens a name that the cache does not hold. The same split makes `serverName` refuse a
      name whose label is an escaped dot, which the server can write. The page reads the labels as
      the server does, and the tests cover a dot, a backslash and a byte escape such as `\032` in
      a label, in the breadcrumb and in the name field. The maintainer reported it on 2026-11-13.
- [x] Show the SOA row of a denial of the whole name only where the denial has an SOA. From 11.05
      task 11 of the server on, `NameDenied.soa` of `GET /api/cache` is absent for a denial with
      no SOA, and the row would show its label over an empty line.

## Testing

- `tests/lib/api/cache.test.ts`: the parameters of a browse, the three bodies of a flush with the
  forgery token, and the problem of a 429 and of a 500 of type `snapshot-not-removed`.
- `tests/lib/dns-name.test.ts`: `toAsciiName` with each edge above, and a name of 253 and of 254
  octets. `tests/lib/busy-retry.test.ts`: `isBusy` and `busyRetryMs`.
- `tests/features/cache/view.test.ts`: `serverName`, `crumbsOf`, `entryPart`, the keys of each
  entry kind and validation state, `flushQuestion` for each target, `flushSummary` without the
  parts of 0, `flushedMessage` with one, two and three parts, and `appendBelow`.
- `tests/features/cache/tabs.test.ts`: the tabs that show and their order, a tab with nothing
  in it, a zone cut with no server, names that the privacy settings hide, the count with `more`,
  the count of "Answers", a cut whose servers the privacy settings hide, hidden names at the root
  and below another name, the default tab of the root, of a name with answers and of a name with
  none, the tab of the address, a bad tab, and the layout with no tab, one tab and two.
  `tests/features/cache/view.test.ts` also holds `cacheSearch` and a `cacheHref` with no tab.
- `tests/features/cache/view.test.ts` holds `denialSoa` with an SOA, with no SOA and with an empty
  line. `tests/features/cache/tabs.test.ts` counts a denial with no SOA in "Answers".
- `tests/lib/format.test.ts` holds `spanParts`: two units, a second part of 0, and a time under one
  second. `tests/features/cache/view.test.ts` holds `spanPhrases` and the words of `spanText`.
  `tests/features/cache/times.test.ts` holds that no word of the page is a count of seconds.
- `tests/features/cache/view.test.ts` holds `crumbsAbove` and `nameFlushes`.
- `tests/features/cache/page.test.tsx`, rendered: the order of the parts, a name that is not
  valid, the label of "Whole cache" with its loading and error states and Try again, the flushes
  of the name beside its heading and none with below at the root, the field that holds the name,
  "Browse" with the field alone after a failed first read, and the sizes and levels of the
  headings. Each time of the entries, of a client network, of a denial and of a cut is a time left
  in words. The label and the line of the SOA show only where `denialSoa` gives a record, and a
  stale denial says so. The word DNSSEC opens its title and each state in a popup of help. Each
  record is a line with its labels, its TTL has the tip of a stale answer where it is stale, a
  description of a TTL shows only in its tip, and the type of an entry opens its description.
- `tests/features/cache/dnssec-tip.test.tsx`, rendered alone: the word DNSSEC opens on Enter and
  Space, and not on a pointer that rests on it.
- `tests/features/cache/reads.test.ts`: the next page reads after the `more` of the page before.
  "Read again" reads each page with the `more` of the new pages, and stops where the new first page
  has none. A failed "Show more" keeps the view, and its problem shows in no alert, also while
  "Read again" runs. A 429 of a read and of "Show more" is read once more after a second. A flush
  reads the first page again, a 429 flush reads nothing, and a flush that answers after the
  session ended reads nothing.
- `tests/lib/record-line.test.ts`: `splitRecord` of the lines of a cache entry with no apex, of
  the class `CH`, and of long data. `labeledParts` gives the four labels of an SOA line.
  `tests/features/cache/words.test.ts` holds the labels of a record line to a copy of the rows of
  the table of the shell.
- By hand: the page at 360 px and wide, in both themes, and with the keyboard only. Check the
  loading, empty and error states, and a flush as `viewer` and as `operator`.
- Check in Chrome on 2026-10-18 (task 24 of the plan): headless Chrome read a fresh
  Tadoru of its own (DNS on port 5399, metrics off, one block rule, the accounts `admin`,
  `keeper` as `operator` and `watcher` as `viewer`, queries sent with `dig`). `pnpm serve:csp`
  served `out/` with the policy and sent `/api` to the server through `TADORU_API_URL`. The
  screenshots are in `screens24/` of the scratch folder of the run, with names that start with
  `c24-`. The browser console showed no violation of the policy and no error.
  - At 1280 px and 360 px, in light and dark: the totals and the names below the root show, and
    the page does not scroll to the side.
  - Loading: with `/api/cache` held for 8 seconds, the page shows gray rows.
  - Error: a 503 shows the words of the server and "Try again". "Try again" reads the name, and
    the page shows again.
  - Empty: `nothing-here.example.` gives "The cache holds nothing for this name."
  - As `viewer`: the page shows, and no flush button shows.
  - As `operator`: the three flush buttons show. "Flush this name" asks "Flush example.com. from
    the cache?", sends one `POST /api/cache/flush`, shows "Cache flushed: 1 answer and 1 link
    of trust", and reads the name again.
