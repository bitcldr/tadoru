# The query log

An answered query, or a dynamic update, becomes a row of the query log. The log is a tree of files,
`telemetry/` in the [state root](glossary.md#state-root). You read the rows back over the API by
time range, client and limit. Two settings decide what a row carries. The server redacts at the
moment of writing, not at the moment of reading.

The server writes in batches through a bounded queue. A burst larger than the queue drops rows
and does not slow the answers down. A read says how many rows it dropped inside the range you
asked for.

Set `telemetry_storage = "memory"` in `node.toml` to keep the query log and the statistics on a
tmpfs at the [runtime root](glossary.md#runtime-root). No file of them is on a disk. A reboot
empties them. A restart of the packaged service keeps them.

Its room, `telemetry_memory_mib`, holds the log in two halves: the hourly counts take one half,
and the rows the other half, or `retention_mib` where that is less. Any `stats_retention_days`
goes with any room. Both settings wait for a restart
([The query log in memory](configuration.md#the-query-log-in-memory)). The `telemetry` field of the
health says where the log is asked to run and where it runs, and why it is off or full.

The log bounds the memory that it takes, on the disk and in memory alike. Each part of it has a
fixed bound. The queue holds 4096 items and 16 MiB at most. All that waits for a sync to the disk
holds 8 MiB at most. Past a bound, an item drops and is counted, a read answers 429 `busy`, or a
figure of the statistics becomes an estimate. So a burst of long rows never grows the memory of
the server.

The bounds of all the parts add up to about 698 MiB, under the worst rows that the settings allow
and the default five years of hourly counts. A test of the build measures the whole store under such
rows, as the peak resident memory (`VmHWM`) of a test process. That figure leaves out memory that
the store allocates and never touches. The log holds three segments of 64 MiB, two of them sealed,
with frames at their bound and rows whose paths of 1,200 bytes do not compress, and the month files
of five worst years. The writer waits in a sync, the queue fills to its bytes, four reads of pages
run at once, and two merges pass their bound. In the steady state the peak of the process was 112.0
MiB, 70.3 MiB over its setup, and the reads took 50.6 MiB of that. With the queue full as the store
started, the setup is a store that is not placed yet, so the rise holds the start of the store too:
the peak was 120.7 MiB, 105.7 MiB over its setup, and the reads took 49.7 MiB. Each figure is the
highest of three runs. The test fails where the store rises past 663 MiB, or the reads alone past
238 MiB.

## While the log opens

The server opens the query log beside its start, and answers DNS before the log is open. On most
starts that takes a moment. It takes these steps, in this order:

- It reads the month files of the counts, `rollups/YYYY-MM.rollup`, and the last seal of an hour
  in them.
- It reads the first frame, the head, of each segment under `log/`. A segment is a file of the
  rows of one UTC day at most.
- It reads the index of each sealed segment from the trailer at its end.
- It reads every frame of the open segment, and of a segment whose seal did not end. It cuts a
  last frame that a crash left half written. It seals again each other segment whose seal did not
  end.
- It counts the frames past the last seal of the counts into the hours that they meet, from the
  segments that hold them, sealed ones too. That is the hour that is open on a common start, and
  more after a run that sealed no hour. So a restart loses none of the counts that reached the
  disk.

Where the log is over its target, `retention_mib` less a reserve of five segments, the start first
deletes the oldest segments, as [How long a row is kept](#how-long-a-row-is-kept) says. Where a
step of the start finds no room, the start waits. The log then says `the start of the query log waits for room: it prunes and tries
again each minute, and where the seals cover no segment that can go, it needs a larger
retention_mib`. While a backup holds the log, the start says `the start of the query log waits for a
backup`, and tries again each second.

An upgrade from a build that kept the log in `telemetry.sqlite` copies nothing. The new log starts
empty, and the counts start empty too. This build never reads, writes, copies or deletes
`telemetry.sqlite`, its side files, or a `telemetry.sqlite.damaged-<time>` file. A warning at each
start names each such file that it finds. To keep the old rows for `sqlite3`, move those files out
of the state root. Else delete them.
[Going back to an older build](backup.md#going-back-to-an-older-build) says what an older build
does with the state root.

Until the open ends, the routes of the log answer 503 `query-log-starting`. The rows of the queries
wait in memory, 4096 of them at most. Past that, a row is lost and counted. A crash loses the rows
that wait. So does a stop that comes while the log still opens, where the start does not end within
the 5 seconds that a stop waits. Each such row is counted. Where a redaction did not end before the
last stop, the start goes on with it. The routes of the log then answer 503 `still-clearing` until
it ends.
[The query log answers query-log-starting](troubleshooting.md#the-query-log-answers-query-log-starting)
has more.

The health report says where the log is, in the `query_log` field of `GET /api/health` and in the
line of `tadoru health`:

- `opening` is the wait above.
- `ready` means the log is open and the routes of the log answer. A later write that fails shows
  as lost rows in the server log and the loss counter, not in this field. The field `telemetry` of
  the health says more, such as `full`, `writes_stopped` or `damaged`.
- `off` means the log did not open, and the server logs why. It stays off until the next
  start. The rows of its queries are counted as lost, and the routes of the log answer 503
  `unavailable`.

The log is off too in two cases:

- A start cannot write or sync `telemetry.place` in the state root, where the place of the query
  log, or its directory in memory, changes.
- A start cannot sync the state root after it reads that file.

So the file names the place of each store that took rows, or its pending record, for the backup
and the restore. In both cases, free room on the disk of the state root, or fix its owner, and
start again.

Where `telemetry.place` does not read, the place is not known. On the disk the log still runs in
the state root. No backup carries it and no restore replaces it until the file is reset. None of the
three makes `tadoru health` fail, because the server answers DNS.

### A damaged log before the upgrade

An older build kept the query log in `telemetry.sqlite`. Where a check found that file damaged, it
moved the file aside as `telemetry.sqlite.damaged-<time>`, such as
`telemetry.sqlite.damaged-20261124T101530Z`. This build leaves such a file alone, as it leaves
`telemetry.sqlite`. It never reads or deletes it, and the file takes its full size on the disk
until you delete it. `sqlite3 .recover` still reads it. Run the command as the account of the
server:

```bash
sudo -u tadoru sh -c 'umask 077; sqlite3 /var/lib/tadoru/telemetry.sqlite.damaged-20261124T101530Z .recover | sqlite3 /var/lib/tadoru/telemetry.sqlite.damaged-20261124T101530Z.recovered'
```

`sudo -u tadoru` gives the new file the owner of the server, and `umask 077` keeps it readable by
that account alone, as the store is.
[A damaged query log was moved aside](troubleshooting.md#a-damaged-query-log-was-moved-aside)
says more.

### A damaged file of the log

A damage of the log stays inside one frame, because the server checks each frame on its own. A
frame is a block of the rows of one write, or of the counts, with a check sum of its own. So the
rest of the log still reads:

- A frame of a sealed segment that does not read is passed over. A read of its range counts its
  rows in `unreadable`, because the index of the segment still names them.
- Damaged bytes between two good frames hold rows of an unknown count.
- An index at the end of a segment that does not read is built again from the frames, and the
  segment is sealed again.
- A segment with no good frame moves into the folder `set-aside/` of the tree, and the warning `a
  segment of the query log with no valid frame is set aside` names it. Its new name holds its old
  path, such as `set-aside/log-2026-12-02-001.seg.damaged-<time>`.
- A month file of the counts with no good frame also takes a name in `set-aside/`. The start then
  writes the month file again with a mark that its month is not exact.
- A frame of a month file that does not read, or a month file that a crash cut, marks each day of
  that month as not exact. An hour that loses its seal is absent from the statistics, or keeps the
  part that it still has.

The health lists each damage under `telemetry.damaged`. An entry holds the path of the file under
`telemetry/`, its kind and its place in the file. Where an index names the rows that it lost, the
entry holds their count. The list holds 64 entries at most, and `damaged_more` counts the rest.
`telemetry.set_aside` lists each file that the start set aside, 32 at most, and each one that it
had to leave in place, with the reason. The metric `dns_querylog_damaged_frames_total` counts each
damaged frame that an index names, once in a run.

`set-aside/` holds 16 files at most, and an eighth of the room of the log. Its files count in that
room. Retention never deletes them. A redaction deletes them, because no build can clear a value
from them. Where the folder holds more than its eighth, as after a lower `retention_mib`, the start
deletes its oldest files down to it.

## What a row holds

A row holds six facts: when the query arrived, which client asked, what was asked for, what was
answered, how long this server took, and where the answer came from. The source is `cache`,
`stale`, `synthesized`, `forwarded`, `recursed`, `local` or `blocked`.

The name is written in lower case. DNS does not tell `WWW.Example.COM` from `www.example.com`, so
the log keeps one form, and the busiest names count the two as one name. Only the letters A to Z
change. A byte outside ASCII is written as `\` and three digits, such as `\195`, and it stays as it
is. Some resolvers mix the case of the names they ask on purpose, and the log does not keep that
case.

`recursed` is an answer the server walked to from the root. `stale` is an answer from the cache
past its time to live, because no current answer came in time. Its rows show which names an outage
touched. `synthesized` is an answer the server built from the proof of a signed zone that a range
of names does not exist. It is an NXDOMAIN, an empty answer or a wildcard answer, and no query went
upstream. The cache hit count leaves it out, because the cache held no answer under the name asked.

A refresh that the server makes on its own, to renew an answer before it expires, writes no row. So
an upstream sees more queries than the log holds.

Which client asked is two columns: the address, and the name that `clients.toml` gives the client.
An entry matches by address, by subnet, or by the address the query arrived on. So the two columns
can tell you different things. A query that no entry names reads `client_name` as `default`, the
client that every other query falls back to. The column holds the name and not a number, so a row
still reads the same after you rewrite the file. A row written before this column existed has no
name at all, because nothing recorded one. [The three ways to recognize a client](clients.md#the-three-ways-to-recognize-a-client) has the
entries that give a name. [Which entry wins](clients.md#which-entry-wins) gives the order they are
read in.

Each query and each dynamic update also keeps `client_group`. It is the group whose policy the
client ran under, and `default` for a client that no group claims. A blocked row repeats it in
`block_group`. A blocked row that an older build wrote has `block_group` and no `client_group`.
`store_clients` off leaves both out of new rows, and a redaction of `client` clears both from every
row.

A query that came through a load balancer or a proxy has a third column, `via`:

- A load balancer in `proxy_protocol_from` names the client in a PROXY header.
- A proxy in `http_trust` names the client in an HTTP header.
- The address column then holds that client, and `via` holds the machine that relayed the query.

A query that came straight from its client has no `via`. A request on `doh.sock` has none either,
because a peer on that socket has no address. A row written before this column existed has none.

A blocked row carries four more things:

- The kind of rule that matched. It is `source` for a list, and `baseline` for an entry at the top
  of `blocking.toml`. It is `group` for an entry of the client's own group, and `regex` for a
  pattern rule.
- The list that holds the rule. It is empty for one of your own entries and for a pattern rule,
  because neither is a list's.
- The rule as this server compiled it. For a pattern rule, the column holds the pattern, written
  the way you wrote it.
- The group whose policy applied. It is the group the client is in, and `default` where no group
  claims it.

With `store_names` off, the rule is left out as well as the name. A rule is a name, and a server
that must not store one must not store the other.

Two more kinds name no rule at all. `canary` is the Firefox canary domain, and `private-relay` is
an Apple Private Relay start-up name. This server answers both from a table of its own and not
from a list. The list, the rule and the name are all empty on such a row.
[Keeping a device on this server](blocking.md#keeping-a-device-on-this-server) has the two settings that turn them on and off.

These two kinds stay in the row with `store_names` off, and each of them names its name. Every
Firefox and every Apple device asks these names on every network it joins. So the row says which
device features are on, and not what somebody read.

A row blocked for a name inside its answer carries two more:

- `block_name` is the name in the alias chain that matched.
- `chain` is the whole walk as a list of names, with the name asked for first.

Both are empty for a row that the name asked for blocked. That is how a row says which of the two
tests fired. Both follow `store_names`, because both are names. A chain too long for one column is
left out whole, and `block_name` still says what matched. The API answers `chain` as a list of
names, so `jq` reads it without a second parse.

Every row also carries `policy`. It says whether the blocking test ran at all:

- `applied` is a query that the test ran for, whether or not a rule matched it. It also covers a
  query that the test never reached: a malformed one, and one from a client this server does not
  resolve for. Neither had a rule skipped for it, which is what the other three values say.
- `bypassed` is a client in `bypass`, which the test skipped entirely.
- `disabled` is a query while blocking is off for every client. Either the switch of
  `tadoru blocking disable` is off, or the setting `enabled = false` of `blocking.toml` says so.
  `GET /api/blocking/state` tells which of the two, and so does `tadoru blocking status`.
- `group-off` is a group with `blocking = false`, which tests nothing for the machines in it.

The three columns above can be empty under `applied` too, so `policy` names only one reason among
them. A row written before this column existed reads `applied`, because nothing recorded what a
build that old did not know to ask.

Every row carries `dnssec`, the state that the signature check reached:

- `secure` means a chain of signatures runs from the keys of the root to the answer.
- `insecure` means a proof says the zone is not signed.
- `bogus` means a chain has to run to the answer and is broken. Such a row went out as SERVFAIL,
  unless the client set the CD bit to ask for the data anyway.
- `indeterminate` means this server cannot decide: it does not trust its clock, or it lost a trust
  point.
- `unchecked` means nobody looked. It is the state of a server with `dnssec_validation` off.

The column is empty for an answer that this server wrote itself: a zone it holds, a blocked name,
and a refusal.

Every row carries `extended_errors`, the Extended DNS Error codes that the client received, in the
order they went out. The API answers them as a list of numbers, for example `[6]` for an answer
that failed its signature check. The list is empty where the answer carried no code, and for a
query with no OPT record, because the codes go in that record. A row that an older build wrote
has no such field, because that build did not record its codes. The text of each code is not kept.
Neither privacy setting clears the numbers, because a number names neither a machine nor a name.
[An `EDE:` line in `dig`](troubleshooting.md#an-ede-line-in-dig) says what each code means.

`upstream` names the upstream that answered a forwarded query. It is its address and port, such as
`9.9.9.9:853`. For a forwarder with no addresses that a SOCKS5 proxy reaches by its name, it is the
name and port, such as `dns.example:853`. It is the server whose reply the client got. Where every
upstream failed, it is the one whose failure code the client got, and not one that stayed silent
after it.

These queries have no `upstream`:

- A query that no upstream replied to.
- An answer from the cache or from a zone of this server.
- A recursed query whose walk failed, because the SERVFAIL is this server's.
- A recursed query whose walk had more steps than the log keeps.
- A row that an older build wrote.

For a recursed query, `upstream` is the name server whose reply ended the walk, and not the servers
that sent the walk on to it.

`path` shows how the server got the answer. It lists each exchange that forwarding or recursion had
with a server for the query, in the order they started. Each step holds:

- the server, as an address and a port or a name and a port, as `upstream` does, and its transport
- the zone that the walk asked, which is absent when forwarding
- the name and the type that went out
- the reply
- the number of queries sent
- the time it took, in microseconds
- what it was for

The reply is one of these words:

- `answer`, `referral`, `nodata` or `nxdomain`
- `unusable` for a reply that the server does not use
- `timeout`
- `failed` for a connection that failed
- `lost` for the slower half of two servers asked at once
- the name of another response code, such as `SERVFAIL`

What a step was for is one of these:

- `answer` for the question itself
- `lookup` for the address of a name server
- `chain` for a DNSSEC key or signature that the answer needed
- `probe` for the server's own check of an upstream that was resting

A truncated reply that the server asked again over TCP is one step with 2 queries.

The log keeps 64 steps for one query and 8 KiB of text for one path. Past either, it keeps the
first steps and counts the rest in `left_out`. Queries that waited for the same answer all show the
path of the one resolution that answered them. A stale answer that went out because its refresh
failed shows the path of that refresh.

These answers have no path:

- A stale answer that went out while its refresh still ran.
- A stale answer whose refresh did not start.
- A stale answer held after a failure.
- An answer from the cache or from a zone of this server.
- A row that an older build wrote.

Turning `store_names` off also stops the server from building a path at all.

`transport` says how the query came:

- `udp` or `tcp`
- `tls` for DNS over TLS
- `https` for DNS over HTTPS on HTTP/2 or HTTP/1.1
- `quic` for DNS over QUIC
- `h3` for DNS over HTTPS on HTTP/3

A query that a proxy sent on the local socket of DNS over HTTPS is `https`. Rows from before this
version say `https` for DNS over HTTPS on HTTP/3 too, and they keep that word. `store_clients`
covers the column, because on a network with one client of DNS over HTTPS, `https` names that
machine.

`authoritative` is `true` where the answer has the AA bit, which a zone of this server sets. An
alias in a zone that leads to a name outside it keeps the bit, though an upstream answered the
rest. That row is `forwarded` or `recursed`, and `authoritative`. It is `false` for these answers:

- an answer from the cache or from upstream alone, though the upstream set the bit
- a failure or a refusal that this server wrote
- an update

Neither privacy setting clears it. Rows that an older build wrote have neither field.

## Updates

A dynamic update is a row too, with `kind` set to `update`. Its `name` is the zone it changes, and
its `qtype` is 6 (SOA). Its `rcode` is the code that answered it:

- `REFUSED` for a sender outside the policy or outside `query_from`
- `NOTAUTH` for a zone this server does not hold
- `SERVFAIL` for a zone that is stopped

An update that could not be read has no name. `source` is `local`, and `policy` means nothing for
an update. Every other row, and every row from before this version, is `query`.

An update whose client goes away before the answer still has its row. The row shows the code that
the server came to, or SERVFAIL where the server dropped the update without applying it. A message
that the rate limit stops has no row.

Updates are left out of the statistics, and an hour that held only updates has no hourly
statistics. The metric `dns_updates_total` counts each update once by what the server did:
`applied`, `unchanged`, `refused`, `failed` or `unknown`.

For a signed zone, a row with SERVFAIL can mean that the client got no answer. The server sends
nothing if it does not know whether a change of that zone took effect. The metric counts such an
update as `unknown`. For any other zone the client gets SERVFAIL, and the update can still have
applied ([An update that is refused](troubleshooting.md#an-update-that-is-refused)).

## Zone transfers

A zone transfer request is a row too, with `kind` set to `query`, as for any query. Its `qtype` is
252 (AXFR) or 251 (IXFR). Its `rcode` is the code of its first message: `NOERROR` for a transfer,
or the code of its refusal, such as `REFUSED`. The row of a transfer has `source` set to `local`.

The server writes the row as the transfer starts, so the row does not say whether the transfer
went on to its end. The log line `sent a zone transfer` or `cut a zone transfer` says that. So
does the metric `dns_transfers_total`, which [Logs and metrics](observability.md) lists.

## NOTIFY

A primary sends a NOTIFY to tell a secondary zone of this server that the zone changed. A NOTIFY
that gets an answer is a row, with `kind` set to `query`, as a zone transfer is. Its `name` is the
apex of the zone, and its `qtype` is 6 (SOA). Its `rcode` is the code of the answer: `NOERROR` where
the zone took the NOTIFY, `REFUSED` for a sender or a transport that the server refuses,
`FORMERR` for a NOTIFY that does not read, and the code of a TSIG error. `authoritative` is true
for `NOERROR` alone, because only that answer carries the AA bit. `source` is `local`.

A request whose TSIG record the server refuses gets a TSIG error, and the error is a row with its
code: `NOTAUTH` for BADKEY, BADSIG, BADTIME and BADTRUNC, `FORMERR` for a record that does not read,
and `SERVFAIL` where the book of replays is full. Its `name` and its `qtype` are those of the
question that the error copies, such as 1 (A) for a query of A or 252 (AXFR) for a transfer. An
update and a NOTIFY name the SOA of their zone. Where the error copies no question, the row has no
name and no type. Each such row is kept, whatever the sample of the log. A refusal over UDP that
the server drops is no row.

A NOTIFY that gets no answer has no row. Over UDP that is every refusal but a signed TSIG error
(BADTIME, BADTRUNC), because the source of a datagram can be forged, and a row for each would let
anybody fill the log. A signed TSIG error goes only to a NOTIFY that passed the check of its MAC,
so it goes out over UDP and is a row. The metric
`dns_notify_received_total` counts every NOTIFY, as [Logs and metrics](observability.md) says. A
NOTIFY is always a row, as an update is, and does not move the counter of `keep_one_row_in`.

## Reading it

```bash
S=./data/run/api.sock
A="authorization: Bearer $TOK"

# The last hundred rows, newest first.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?limit=100"

# One client, between two moments, in milliseconds since the Unix epoch.
curl -s --unix-socket $S -H "$A" \
  "http://localhost/api/queries?client=192.0.2.10&from=1788900000000&to=1788999999999"

# Why each blocked row was blocked.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?limit=100" \
  | jq '.rows[] | select(.source=="blocked")
        | {client_name, name, block_group, block_origin, block_list, block_rule,
           block_name, chain}'

# Hour by hour for the last 31 days, and the busiest names.
curl -s --unix-socket $S -H "$A" http://localhost/api/stats/hourly
curl -s --unix-socket $S -H "$A" "http://localhost/api/stats/top?kind=domains&limit=20"
```

Those eight fields answer "why was this name blocked for that machine". `block_group` is the
policy that ran. [What a query is tested against](clients.md#what-a-query-is-tested-against) says
what each group tests against.

A `viewer` reads the log and the statistics too. [API Reference](api.md) has each parameter, its
range, and what the answer carries.

Filters narrow the rows. A row has to match each filter that you send. A filter takes several
values separated by commas, 16 at most. A row matches if it matches one of them:

```bash
# The failed answers of one device, for a name and the names under it.
curl -s --unix-socket $S -H "$A" \
  "http://localhost/api/queries?client_name=kids-tablet&name=example.com&subtree=true&failure=true"

# Every name that holds "ads", such as ads.example.com. and myads.example.net.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?name_contains=ads"

# Two response codes, and then the blocked rows of one group.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?rcode=SERVFAIL,REFUSED"
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?group=kids&source=blocked"
```

`failure=true` finds the answers that failed: a query that was not blocked, with a code other
than NOERROR and NXDOMAIN. `name` finds the name in any case, and `subtree=true` adds the names
under it. Send a name with letters outside ASCII in its `xn--` form, such as
`xn--mnchen-3ya.de`. The server refuses `name=münchen.de`.

`name_contains` finds each name that holds a text, in any case. It is a plain substring with no
wildcard, so `%` and `_` are characters too. It matches the name as the log shows it: in lower
case, with its last dot, and with each byte outside ASCII as its escape. So search the ASCII text
of the log:

- A name with letters outside ASCII that a client sent in its `xn--` form holds that form, such as
  `xn--mnchen-3ya.de.`.
- A name that a client sent with those bytes holds their escapes, such as `m\195\188nchen.de.`.
- Neither text finds the other.

The text takes 1 to 255 characters from `!` to `~`. That is a limit of the search, not of DNS. A
name with many escapes can be longer. To find it, send a part of it. `name_contains=.` finds every
row that holds a name. `name_contains` combines with `name`, `subtree` and every other filter, and
`name` and `subtree` work as before. A server of an earlier version does not know `name_contains`,
and answers as if it was not sent. In a URL, `+` is a space, so `name_contains=a+b` is refused.

`name_contains` uses no index, so each answer can count up to 65 536 rows that it reads and does
not give. These reads count them too:

- each other filter, `name` and `client` included
- a page sorted by duration with no `after`
- a page with `before`
- a read with `after` that sends a filter, a `from` above 0 or a `to` below 9223372036854775807

A read with `after`, no filter, no `from` above 0 and no lower `to` waits for nothing, whatever its
`sort`. The server runs two such reads at once, and the others wait in turn. A read that gets no
place within a second gets `429` with the type `/problems/busy` and `Retry-After: 1`. Ask again a
second later. [The query log refuses a filter](troubleshooting.md#the-query-log-refuses-a-filter)
lists these reads.

`qtype` and `rcode` take a name, such as `AAAA` or `SERVFAIL`, or a number. A filter does not find a
new row that was written with its privacy setting off:

- With `store_names` off, `name` and `name_contains` find no new row.
- With `store_clients` off, `client`, `client_name` and `group` find no new row.

Older rows keep those values until a redaction clears them, as [Privacy](#privacy) says. A row from
before this version has no group, so `group` does not find it. A value that does not read is a
`400`, and the problem says what the filter takes.

An answer holds 1000 rows at most, and `limit` in the answer says how many it holds at most. To read
more, page with the cursors of the answer, and do not move `to`:

```bash
# The next page, older rows newest first: send back the before of the answer, as it came.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?limit=100&before=$BEFORE"

# The rows written since: send back its after. Ask again at once while caught_up is false.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?after=$AFTER"
```

Each row comes once across the pages, while the server writes new rows. A row that the server wrote
late, with an older `at` than rows already read, comes with `after`. An answer without `before` is
the last page. The `after` of a `before` answer is that of the first page, so a poll keeps the
`after` of its own last answer.

A cursor carries no filter. If you change a filter, `from` or `to`, the read starts at the place of
the cursor with the new filter. Send `before` or `after`, not both. Both is a `400`. So is a cursor
that this server did not write, with the type `/problems/bad-cursor`. After a restore of the query
log, start again without a cursor. `unreadable` counts the rows that this build cannot read and
passed over.

One answer reads 65 536 rows of the log at most, whether they match or not. Where it stops there,
it holds the rows that it found and a cursor at the place it reached. So an answer can hold fewer
rows than `limit`, or none, and still carry `before`. Send it back to go on. An `after` read that
stops there answers `caught_up` as `false`, so ask again at once. A filter that few rows match, over
a long range, takes a few answers.

The answer says how many rows were dropped inside the range, so an incomplete answer says so and
does not look complete. A log with gaps and no way to know is worse than one that reports what it
lost.

The hourly buckets carry the counts and the latency at the middle and at the tail. A bucket is kept
for `stats_retention_days` after the hour it counts, five years (1826 days) by default, so it
outlives the rows it was counted from. A question about last month has an answer after those rows
are gone.

The counts live in the month files, `rollups/YYYY-MM.rollup`, one for each UTC month. They are
apart from `retention_mib`, so the counts never push the rows out. A month file goes once the last
day of its month is past `stats_retention_days`.

Each hour also keeps lists: its busiest names, its busiest clients and its most blocked names, 1000
of each at most. At the close of the hour, the server writes them into the segment of the log that
is open. So they go when retention deletes that segment, and the hour keeps its counts. Once a UTC
day is past, the server also merges the lists of its hours into the daily lists of that day, and
writes them into the month file. The daily lists stay as long as the counts do.

A top list reads its range day by day, in UTC. Where each hour of a day inside the range has its
list, the day takes those lists. Else, where the day has its daily lists, it takes them whole, and
the answer says `"rounded_to_days": true`. The list then counts the hours of that day outside the
range too. Else the day takes the hourly lists that it has. `rounded_to_days` is absent where no
day of the range took its daily lists.

Both top lists say how far back they name anything. The answer of `/api/stats/top` is
`{ "ranks": [...], "names_since": 1789134000000, "names_missing": false }`. It holds:

- the list
- the start of the oldest hour of the range whose list names a key, in milliseconds since the Unix
  epoch
- whether a later hour lost its names

The questions of an older hour are in `other` alone.

`names_since` is absent where no hour of the range names one, as in these cases:

- a range with no question
- a range whose hourly lists went with their segments, on days that have no daily lists
- a range after a purge of `name`, until a later hour holds names
- a range that the server counted with `store_names` off

A later `names_since` does not always mean lost names, because a quiet hour has no list. Names were
lost only in two cases. Either `/api/stats/hourly` shows an hour with questions before
`names_since`, or it shows a later hour with questions that the list does not name.

`names_missing` says the second. It is true where an hour after `names_since` had questions and its
list names nothing. The cause is one of these: the setting was off then, a purge cleared the list,
the list of the hour went with its segment, or its questions named nothing. It is false where
`names_since` is absent.

`/api/stats/top-blocked` has both fields too, for the blocked names. For `kind=clients`, both follow
the clients, and `store_clients` and a purge of `client` move them. An earlier release answered the
list alone, so a script that reads it needs `.ranks` now.

One answer of `/api/stats/hourly` holds 744 hours (31 days) at most. Both ends of a range are
inside, so the hour that starts at `to` is in the answer. With no `from`, it answers the 744 hours
that end with the hour of `to`, or of now. A range that holds more hours is refused with 400 and
the type `/problems/range-too-long`. Ask for a long range, such as a year, in parts of 744 hours at
most. Start each part at the start of the hour after the hour of the `to` of the part before. If
that `to` is 12:30, the next part starts at 13:00. The `detail` of the 400 names the timestamps.

Each hour also says how the questions were answered and how they came:

- `devices` counts the devices that asked. A client that `clients.toml` names counts once, whatever
  addresses it used. A client with no name counts once for each address, so a phone with temporary
  IPv6 addresses can count more than once. An hour has no `devices` where no question names a
  client, or where the server first counted the hour with `store_clients` off. An hour that it
  counted before you turned the setting off keeps its count.
- `forwarded`, `recursed`, `local`, `stale` and `synthesized` count the answers of each source, as
  the `source` of a row says. `authoritative` counts the `local` answers from a zone of this server,
  so it is at most `local`.
- `failures` counts the answers that `failure=true` finds. `failed` counts SERVFAIL alone.
- `transports` counts the questions that came over `udp`, `tcp`, `tls`, `https`, `quic` and `h3`.
  A row written with `store_clients` off has no transport, so the sum can be less than `queries`.
  When you turn `store_clients` off, a question that waits has no transport either, with a row or
  without one. It waits until the writer accepts the encoded frame of its row or of its count. An
  on again before then does not give the transport back.
- `qtypes` counts the questions by record type, such as `A`, `AAAA` or `TYPE65280` for a type with
  no name. `rcodes` counts them by response code, such as `NOERROR` or `RCODE23`. Each hour holds
  its 32 most frequent types, or its 16 most frequent codes. `other` holds the rest, so each sums
  to `queries`. No privacy setting covers them, and no purge drops them.

The server counts the hour that is open in memory. The writer counts each frame of rows, and each
frame of the counts of skipped questions, right after it writes the frame to the disk. It writes
the rows that wait every 60 seconds, or sooner where 4,096 rows or 4 MiB of rows wait. At the close
of the hour, it seals the counts of the hour into the month file, in one frame. No pass reads the
rows again. A start counts the frames past the last seal again, so a restart loses no count that
reached the disk.

The routes read the sealed hours from the month files, and the hour that is open from a view that
the writer publishes. The writer publishes a new view at most every 5 seconds, and less often on a
slow machine. So the hour that is open can be about a minute behind the rows of `GET /api/queries`,
which show a new row within a second.

Three hours carry `"counting": true`: the hour of the clock, the hour that the log has open, and the
hour after it. Every other hour carries `false`. A sealed hour can still change, where a question
of that hour comes late, as after a step of the clock back. It then counts in a correction of that
hour, in the next seal. `behind` is always `false`, because each hour answers every question that
the log counted.

Where `devices` or a percentile of an hour is an estimate, the hour carries `"estimated": true`.
That is an hour of more than 65,536 devices, or of more than 1,048,576 answers, whose percentiles
then come from its bands of time. It is also an hour of more than one seal, as one that a redaction
sealed early, and an hour with a correction. So is an hour after a purge of `client`, an hour that
lost a seal to damage, and an hour of a day that is not exact. `estimated` is absent where it is
false.

### The response time of a range

The 50th, 95th and 99th percentiles of each hour are exact up to 1,048,576 answers, but the
percentiles of two hours do not add up to those of both. `/api/stats/latency` gives the three for a
whole range of hours:

```bash
# The response time of the last 7 days, in milliseconds since the Unix epoch.
curl -s --unix-socket $S -H "$A" "http://localhost/api/stats/latency?from=$(( ($(date +%s) - 7*86400) * 1000 ))"
```

It takes `from` and `to` as `/api/stats/top` does, with no limit on the number of hours, and every
role reads it. The answer:

```json
{"answers": 51234, "queries": 51300, "since": 1789134000000, "counting": true, "behind": false,
 "p50": {"from_us": 0, "to_us": 100}, "p95": {"from_us": 31600, "to_us": 42200},
 "p99": {"from_us": 10000000}}
```

Each figure is a band of time, in microseconds: the answers that took at least `from_us` and less
than `to_us`. The exact percentile of the same answers is inside the band. Each hour counts its
answers in 42 bands: one under 0.1 ms, eight in each tenfold step from 0.1 ms to 10 s, and one of
10 s and more. The last has no `to_us`. Within those 10 s, the upper edge of a band is at most 34 %
above its lower edge. So `"p50": {"from_us": 0, "to_us": 100}` says that half of the answers took
less than 0.1 ms, and nothing finer. That is common for a network whose answers come from the
cache.

An hour whose bands do not read, such as after damage of its month file, is left out of the
figures. `answers` counts the answers that the figures cover, and `queries` counts all the
questions of the range. The two differ where some hours are left out. `since` is the oldest hour
with bands. The figures are absent where no answer is covered.

`counting` is true where the range holds an hour that is still being counted, as on
`/api/stats/hourly`. `behind` is always `false`.

### The most blocked names

`/api/stats/top` ranks names by the questions asked. A name that is blocked often and asked less
than your busiest names is not in its first rows. `/api/stats/top-blocked` ranks by the blocked
questions instead:

```bash
curl -s --unix-socket $S -H "$A" "http://localhost/api/stats/top-blocked?limit=20"
```

It takes `from`, `to` and `limit` as `/api/stats/top` does, and a `viewer` reads it too. The answer is
`{ "names": [...], "exact": true, "names_since": 1789134000000, "names_missing": false }`. Each
name has its `key` and its `blocked` count, the most blocked first. `names_since` is the oldest hour
that names a blocked name, as on `/api/stats/top`.

`names_missing` is true where a later hour had blocked questions and its list names none. The cause
is one of these: `store_names` was off then, a purge of `name` cleared the list, the list of the
hour went with its segment, or its blocked questions named nothing. An hour with questions and no blocked
question loses no blocked name. One `other` row holds the blocked questions that the list leaves
out, so the rows add up to the blocked questions of the range.

Both top lists take the hour that is open from the view of the writer, as `/api/stats/hourly`
does. So the open hour can be about a minute behind the rows. The writer keeps 262,144 keys of
each list of that hour at most, and 32 MiB for the three. Past them, a new key goes to `other`. With
`store_names` off, a new question of the hour names nothing, and `other` takes it.
`store_clients` does the same for `/api/stats/top?kind=clients`.

Each hour keeps its 1000 most blocked names. A name that is 1001st in every hour of a long range can
still have the most blocks in the range. It is then not in the list. So `exact` says whether the list is
the whole truth. It is `false` in these cases:

- any hour of the range has more than 1000 blocked names
- the server counted an hour with `store_names` off
- a redaction of `name` cleared the names of an hour
- an hour of the range lost its list or a seal, as to retention or to damage
- an hour of the range has a correction, or its day is not exact
- the open hour passed the bounds of its lists
- the names of the range passed the 16 MiB that one answer merges

A home network blocks tens or hundreds of names an hour, so `exact` is `true` in the normal case. An
hour that the server counts with `store_names` off adds no name, and its blocked questions are in
`other`. Hours that it counted with the setting on keep their names.

`exact` and `names_missing` answer two questions. `exact` says whether the list can be wrong. An hour with more than 1000 blocked names makes it
`false`. So does an hour before `names_since` that had blocked questions. `names_missing` says whether names are gone after `names_since`. So
`exact: false` with `names_missing: false` means a list that can miss a name, and no later hour
that lost its names. Where `names_missing` is `true`, `exact` is `false`.

### Sort by time taken

The rows come newest first. `sort=duration` sorts them by the time that the answer took, and
`order=asc` turns any sort round:

```bash
# The slowest answers of one hour first.
curl -s --unix-socket $S -H "$A" \
  "http://localhost/api/queries?sort=duration&order=desc&from=1788900000000&to=1788903600000"
```

`sort` takes `time`, the default, or `duration`. `order` takes `desc`, the default, or `asc`.
Answers of the same duration come newest first with `desc`, and oldest first with `asc`. The answer
names the `sort` and `order` that it used. Filters work with every sort. No other column sorts.

The cursors work in every order, and each row still comes once. Send `before` back with the same
`sort` and `order`. A `before` of another sort is a `400` with the type `/problems/bad-cursor`. When
you change the sort, start again without a cursor. `after` works in every order too. It takes the
rows written since, in the order that the server wrote them, `limit` at a time. It sorts each
answer in the order that you ask for.

With `sort=duration`, a page gives a row only where no part of the log that it did not read holds
a row before it. Many parts of the log can hold answers of the same time taken. So a page can reach
its bound of rows or of time with no row to give, on a first page too. It then
answers 429 with the type `/problems/busy` and keeps the cursor where it was. The same request
answers 429 again. Ask for a narrower range.

## Privacy

`store_names` and `store_clients` decide what a row carries, and both are on by default. Turning
one off stops new rows from carrying that value. What is not written cannot leak: not through a
backup, not through a stolen disk, and not through a route somebody adds in two years.

`store_names` off also keeps the name out of a line that the server logs at `warn`. The server logs
that line when a reply comes back in another letter case. The line names the question only for the
client's own question and the steps of its walk, and only with `store_names` on. A log at `debug` or `trace` is
different:

- A debug line names the zone of a refused transfer.
- `trace` names every query, whatever `store_names` says, in the ring and in the file as well.

Where names must stay out, keep `resolver` and `pipeline` below `debug`.
[Logs and metrics](observability.md) says how.

`store_names` off also turns the cache snapshot off and deletes its file, because the file holds the
names the house asked. When the setting comes back on, the next snapshot leaves out every answer
that arrived while it was off.

Each of the two covers every column that holds the same fact:

- `store_clients` off leaves out the address, the client name, `via`, the group of the client, the
  group of a blocked row, and the transport. The address of a load balancer can name one machine
  as well. So can `https` on a network with one client of DNS over HTTPS. A row that says
  `kids-tablet` still says which machine asked, and a group of one machine says it again.
- `store_names` off leaves out the name asked for and the rule that matched it. It also leaves out
  the name and the chain of a blocked alias, the upstream that answered, and the path of the
  answer. A `[[forward]]` sends
  one suffix, such as `home.lan`, to its own servers, so its address tells which suffix the name was
  under. The steps of a walk name the zones it crossed.

Clearing `name` clears the upstream and the path as well. The count of rows that still carry the
name counts a row that holds an upstream or a path alone.

When you turn `store_clients` off, a row that waits loses each value that `store_clients` covers:
the address, the client name, `via`, the group of the client, the group of a blocked row, and the
transport. A row waits from its making until the writer accepts its encoded frame. An update waits
from its arrival. An on again before then does not give the values back. A page can hide the client
of a row whose frame the writer accepted before the off, until the sync of that frame. After the
sync, the page shows that client again, from the disk.

When you turn `store_names` off, a row that waits loses each value that `store_names` covers: the
name, the rule and the name of a block, the chain, the upstream and the path. For an update, the
name is its zone, and the update waits from its arrival. An on again before the writer accepts the
frame does not give the values back. A page can hide the names of a row whose frame the writer
accepted before the off, until the sync of that frame. After the sync, the page shows them again,
from the disk.

A row made before the server reads its first configuration keeps no name and no client.

Turning a setting off does not erase the rows already there. The answer to that change says how
many rows still carry the value. Saying nothing leaves you believing the rows are clean. To clear
them as well:

```bash
curl -s -X POST --unix-socket $S -H "$A" \
  -H 'content-type: application/json' -d '{"column":"name","purge":true}' \
  http://localhost/api/queries/redact
```

`purge` drops the aggregates built from that column too. A cleared row and a kept top list leave the
value readable in the list. Somebody who asks for a value to be gone means the list as well. A purge
of `name` drops the lists of the busiest names and of the most blocked names. The counts of each
hour by record type and by response code stay, because a type and a code name no machine and no
name.

A redaction of `client`, with or without `purge`, keeps the hourly counts of `devices` and of
`transports`. A count names no address, so the statistics of the overview stay right after a
redaction. But a count can still say something about one machine. On a network with one client of
DNS over HTTPS, the `https` count of an hour says when that machine asked, and how much. The
redaction does not clear that.

A redaction of `client` keeps those counts by a seal of the hour that is open, before it clears
any row. The seal holds the counts by the privacy settings. Before the query log has read those
settings, a redaction of `client` answers 503 with the type `/problems/privacy-not-read`. Nothing is
cleared, and no record is written. A running server reads the settings before it serves the API, so
it does not send this answer. The answer is a guard.
[A redaction answers privacy-not-read](troubleshooting.md#a-redaction-answers-privacy-not-read)
says what to do where it comes. A redaction of `name` keeps no counts, so it does not wait.

The clearing is written down in the query log's own record: when, which column, how many rows, and
who asked. Clearing a column is a thing somebody did, so it is a thing the record holds. The record
also names each file that the redaction deleted. It keeps the newest 10,000 redactions.

Do not go back to an older build while a redaction is in work. Once the job deletes a file of
the log that held questions, or one that it could not read, the file of the job names that file.
A build before this one cannot read a job file that names a file. It then clears the names and
the clients from every file with purge, and its counts of each hour leave out the rows of the
files that the job deleted.

A redaction runs alone. While it runs, every route of the log and of the statistics answers 503
`still-clearing` with `Retry-After: 1`. The redaction first waits for each read that runs to end.
Then it takes these steps:

1. It deletes each file that no build can clear: each file of `set-aside/`, each `.new` file that
   an earlier job left, and each segment of a later version or that this build cannot read in full.
   A month file of a later version goes at the end of the job. The record names each file that the
   job deleted, and the server log names those of the later steps.
2. It seals the open segment, and it seals the hour that is open, so the counts of the hour are on
   the disk before any row is cleared. With `purge`, it first takes the values of the column out of
   the lists of that hour.
3. It writes each segment up to that seal again, as `<file>.new`, with the column cleared. Then it
   renames the new file over the old one. A frame that does not read stays out of the new file,
   because no build can clear a value from it. With `purge`, it does the same to the month files.

In step 3 a new file needs room in the log beside the old one. The rows after the request can take
that room first, and the prune cannot take the rows of the open hour and of the hour before, as no
seal covers them yet. The job then waits for room, and counts no failure. The health says
`segment N of the query log waits for room` under `telemetry.redaction_waits`, and the routes
answer 503 `still-clearing` all the while. The wait usually ends within three hours, once the seal
two closes later covers the old rows and the prune frees their room. A full disk or quota waits the
same way, and ends once the disk has space again. The wait has no bound where the seals do not move:
the rollups are off, a seal waits for room, or a month file is locked. Then the wait ends only when
room comes: a prune by age, the unlock of the month file, which lets the seals and the prune go on, or
a larger `retention_mib`, which a restart takes. A restart alone frees no room: the job goes on, and
waits again.

A new row after the request carries a value only where the privacy setting keeps it, as before. A
request that comes while a redaction runs joins it where the job has not sealed the log yet. Else it
waits for the job to end, and runs in the next one. A second request of the same column by the same
user takes the request that waits.

An hour that a redaction sealed before its end has more than one seal, so it carries
`"estimated": true` in `/api/stats/hourly`. A UTC day takes 8 such early seals at most. A ninth
redaction in a day pauses the log and seals its open segment at once, as any redaction does, but
it does not seal an hour early. Where the hour that is open holds a question from before the
pause, it waits for the ordinary close of that hour, up to an hour. Where a question of the next
hour came before the pause, it waits for the close of that next hour, up to two hours. With no
question in either hour, it does not wait. The routes answer 503 meanwhile, and the clear of the
files after the wait can make the 503 last longer. A question of the next hour counts in that next
hour. A row that comes after the pause comes after the redaction, so it keeps a value only where
the privacy setting keeps it, also in the same hour. A request that comes during the wait runs in
the next job. Where that next job is a ninth redaction of the same UTC day too, it can wait for
the close of its own hour, so the routes can answer 503 for about two hours. Where the disk has no
room for the seal of the hour, the redaction tries again each minute. After 60 tries it stops, and
`telemetry.redaction_stopped` in the health says why. A restart goes on with it.

The redaction first checks the room of the log. It refuses where the log has no room within its
bound for one more segment, past what it holds now. The answer is 507 with the type
`/problems/no-room`. Nothing is cleared, and no record is written. In memory, a purge also needs
room in the half of `telemetry_memory_mib` that the counts take.

Where the writer does not take the request within 20 seconds, as while a backup holds the log, the
answer is 429 `busy` with `Retry-After: 1`, and nothing is cleared. Ask again. Where the writer took
the request and the job does not end within 20 seconds, the answer is 503 `still-clearing`. Do not ask
again: the job goes on. When it ends, the server log says `the job of a redaction ended`, and a read
of `/api/queries` says whether the column is clear.

### What a redaction clears from the file

The answer of a redaction means two things. The values are cleared from every row of every file of
the log that came before the redaction paused the log, and the change is on the disk. With
`purge`, the same holds for the lists of the hours and of the days. A segment that a redaction
wrote again holds no copy of a cleared value. The redaction wrote a new file, and did not change
the old one in place.

A redaction cannot reach these:

- a backup archive, or any copy of the files, made before it
- the blocks of the disk itself: the old file that the rename replaced, a file that was deleted, a
  snapshot of the file system, the way an SSD moves its blocks, and swap. The server does not
  overwrite the old file. It gives its blocks back to the file system.
- the copy of the log at an old place, after a change of `telemetry_storage`, until you delete it
- `telemetry.sqlite` of an older build, its side files, and a `telemetry.sqlite.damaged-<time>`
  file. This build never opens them. Delete them to clear their values.

Only an operator, an administrator, or an account with the [right](accounts.md#groups-and-rights) `delete` on
`queries` clears a column.

## Keeping one row in N

`keep_one_row_in` in `server.toml` keeps one question in N as a row of the log. It is 1 by default,
which keeps every question, and it takes 1 to 1000. The other questions are not written as rows.
The writer counts them in memory and adds the counts to the statistics. So a busy server writes
fewer rows, and the log keeps up with more queries.

The server keeps one question of each N that it answers, by one counter that every listener shares.
Updates, zone transfers and NOTIFY are always rows, and they do not move the counter. A change of the
setting applies to the next question, with no restart, and does not start the count again.

Some figures stay exact for every question. These are the questions of an hour, and the blocked,
cached and failed ones. So are how they were answered, the transports, the record types, the
response codes and the bands of time. So `GET /api/stats/hourly` and `GET /api/stats/latency` count every question.

These come from the kept rows:

- The busiest names, the busiest clients and the most blocked names. Each kept row stands for the N
  questions of its sample, and the list of an hour sums to its exact counts. The figure of each
  name is an estimate.
- `devices`, which counts the devices of the kept rows alone, so it can be lower than the truth.
- The 50th, 95th and 99th percentiles, which stay inside the right band of time: a question that no
  row holds counts at the mean time of the counted questions of its band.

An hour of more than 256 record types counts the rest in one row. So its 32 most frequent types can
miss a type that came late in a flood. The list of the most blocked names of a
sampled hour is never `exact`. An hour that holds counts and no kept row has a list of `other`
alone. So `names_missing` is true for it, as for an hour whose names a switch or a purge took.

`GET /api/stats/top` and `GET /api/stats/top-blocked` say how the rows of their range were kept, in
`kept`, and each hour of `GET /api/stats/hourly` says it for its devices and its percentiles:

- `all`: every question is a row, so nothing is estimated.
- `one_in`: each row was kept as one question in N, and `one_in` gives N.
- `mixed`: the rows were kept under more than one N, or beside questions skipped under an N that no
  row shows. A range whose rows were kept under more than one N reads `mixed`.
- `counts_alone`: no row holds an N, so the questions are in `other` alone.

The counts of each hour (queries, blocked, the parts, the types and the codes) and
`GET /api/stats/latency` carry no such mark, as they count every question.

A change from one N above 1 to another does not start the count of the questions again. So at each
such change, up to (old N - 1) + (new N - 1) questions can be counted in an hour whose rows show the
other N, or in an hour of counts alone. The first hour reads `one_in` with the N of its rows. A range
that holds the hour of counts alone and hours of the other N reads `one_in` with that N.

`GET /api/queries` and the log page show the kept rows: one question in N, and every update and
transfer. A search by name or by client finds kept rows alone.

The counts go to the disk with the rows, in each write of the writer: every 60 seconds, or sooner
where 4,096 rows or 4 MiB of rows wait. So a crash loses the counts of about a minute at most,
while the disk keeps up. A clean stop writes them. Where the log has no room for them, they drop,
and `dns_querylog_dropped_total` counts them under `store_full`.

## How long a row is kept

`retention_days` is 30 by default, and it takes 1 to 3650. Pruning has a size bound as well. It is
`retention_mib`, 1024 MiB by default, the room of the segments of the rows, and it takes 64 to
262,144 MiB. So a busy server does not fill a disk before the days run out. The hourly counts and
the daily lists are apart from it, and are kept for `stats_retention_days`, five years by default.
The lists of each hour are in the segments, so they go with the rows.
[`server.toml`: how this server resolves](configuration.md#servertoml-how-this-server-resolves) has
the settings.

A row of an answer that came from upstream carries its path, so it is larger than the others. On a
server that forwards or walks most of its queries, the size bound can end the log before
`retention_days` does.

Retention deletes whole segments, the oldest first. A segment is a file of the rows of one UTC day
at most, under `log/YYYY/MM/DD/`. The segment that takes the new rows, the open one, never goes.
Three bounds take a segment:

- **By age.** A segment goes once its newest row is older than `retention_days`. A segment spans 24
  hours at most, so a row can stay one day past `retention_days`.
- **By size.** The size is the room of the segment files on the disk, by their blocks. It counts the
  files of `set-aside/`, and a deleted file that a read still holds. While the size is over its
  target, the oldest segment goes.
- **By count.** The log holds 32,768 segment files at most. Past that, the oldest segment goes, and
  no new segment opens until one went.

The target of the size keeps room for five segments under `retention_mib`: the room that the open
segment takes as it grows, and the segments that the reads still hold. A segment seals at a
sixty-fourth of `retention_mib`, rounded down to a multiple of 8 MiB, and between 8 and 64 MiB.
At the default of 1024 MiB, a segment seals at 16 MiB, and the log keeps about 944 MiB of
segments. Each write checks the room first. A write that does not fit drops its rows and counts
them under `store_full`, and the health says `full`.

A segment goes only once the seals of the counts cover each of its frames. The seal of an hour comes
at its close, so a segment can wait up to two closes of an hour for its delete. So on a flood of
queries with a small `retention_mib`, the rows of the hour that is open can fill the room alone.
Rows then drop and count until a later seal covers those segments. A segment that this build cannot
read in full never goes by retention, so the log can then fill. A redaction deletes such a segment.

The writer prunes after each of its writes. The log says `a segment of the query log went by
retention` for each segment that went. The health says which bound took the last one, under
`telemetry.retention`: `days`, `size` or `count`, with the time of the oldest row that the log
holds.

The log keeps the values of `retention_days`, `retention_mib` and `stats_retention_days` that it
started with. A new value takes effect at the next start, and `waits_for_restart` names it until
then. Where the free room of the disk does not hold both bounds, the start says `the disk of the
store has less room than the bounds of the query log and the rollups`.

A larger machine raises `retention_days` and `retention_mib` together, so that the rows of those
days fit.

### How fast the log keeps up

A query never waits for the log. Its row goes into a queue of 4096 items and 16 MiB. One writer
thread takes the rows from there. It writes them to the disk every 60 seconds, or sooner where
4,096 rows or 4 MiB of rows wait. One sync to the disk covers each write. Where the disk is slower
than the queries, the rows that wait reach their bound of 8 MiB, the queue fills, and new rows drop.

You see the dropped rows in `dns_querylog_dropped_total{reason="queue_full"}`, and a read of a
range says how many rows it dropped. `dns_querylog_sync_seconds` gives the time of each sync of the
writer. If the counter grows on a busy server, raise `keep_one_row_in`.
[Keeping one row in N](#keeping-one-row-in-n) says what it keeps.
